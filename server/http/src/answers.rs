//! How answers get to clients that may be slow on purpose.

use std::any::Any;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::BoxError;
use axum::body::{Body, Bytes};
use axum::response::Response;
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use tokio::time::Instant;

use crate::clients::Entry;

/// Small enough that little is left in buffers after the last one.
const PIECE: usize = 16 << 10;
/// How long a client may keep the server waiting while it takes an answer.
const PATIENCE: Duration = Duration::from_secs(60);
/// It gets the time back that it needs at this speed, in bytes per second.
const MIN_SPEED: u32 = 8 << 10;

/// Something that is kept until the client has taken the answer, as an
/// extension of the response.
#[derive(Clone)]
pub struct Hold {
    _value: Arc<dyn Any + Send + Sync>,
}

impl Hold {
    pub fn new(value: impl Any + Send + Sync) -> Self {
        Hold {
            _value: Arc::new(value),
        }
    }
}

/// Goes out in pieces, so that it is only gone when the client has almost all
/// of it.
struct Answer {
    body: Body,
    rest: Bytes,
    _held: (Arc<Entry>, Option<Hold>),
}

pub(crate) fn hold(mut answer: Response, entry: Arc<Entry>) -> Response {
    let held = (entry, answer.extensions_mut().remove::<Hold>());
    answer.map(|body| {
        Body::new(Answer {
            body,
            rest: Bytes::new(),
            _held: held,
        })
    })
}

impl HttpBody for Answer {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        while self.rest.is_empty() {
            let frame = ready!(Pin::new(&mut self.body).poll_frame(context));
            match frame.map(|frame| frame.map(Frame::into_data)) {
                Some(Ok(Ok(data))) => self.rest = data,
                Some(Ok(Err(other))) => return Poll::Ready(Some(Ok(other))),
                Some(Err(error)) => return Poll::Ready(Some(Err(error.into()))),
                None => return Poll::Ready(None),
            }
        }
        let length = self.rest.len().min(PIECE);
        // A copy, because a part of the whole would keep all of it.
        let piece = Bytes::copy_from_slice(&self.rest.split_to(length));
        Poll::Ready(Some(Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty() && self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let (rest, body) = (self.rest.len() as u64, self.body.size_hint());
        let mut hint = SizeHint::new();
        hint.set_lower(body.lower() + rest);
        if let Some(upper) = body.upper() {
            hint.set_upper(upper + rest);
        }
        hint
    }
}

/// How much longer a client may keep the server waiting. Taking single bytes
/// does not make it longer.
pub(crate) struct Patience {
    left: Duration,
    waiting_since: Option<Instant>,
}

impl Patience {
    pub(crate) fn new() -> Self {
        Patience {
            left: PATIENCE,
            waiting_since: None,
        }
    }

    /// The client takes nothing at the moment. Returns when it is too late.
    pub(crate) fn wait(&mut self) -> Instant {
        *self.waiting_since.get_or_insert_with(Instant::now) + self.left
    }

    pub(crate) fn has_taken(&mut self, length: usize) {
        let waited = self.waiting_since.take();
        let waited = waited.map_or(Duration::ZERO, |since| since.elapsed());
        let earned = Duration::from_secs(1) * length as u32 / MIN_SPEED;
        self.left = (self.left.saturating_sub(waited) + earned).min(PATIENCE);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use http_body_util::BodyExt;

    use super::*;
    use crate::clients::Clients;

    #[tokio::test]
    async fn answers_are_complete() {
        let clients = Arc::new(Clients::new(1, 1));
        let entry = Arc::new(clients.enter([192, 0, 2, 1].into()));
        let value = Arc::new(());
        let mut answer = Response::new(Body::from(vec![7; 2 * PIECE + 1]));
        let hold_value = Hold::new(value.clone());
        answer.extensions_mut().insert(hold_value);
        let mut body = super::hold(answer, entry).into_body();
        let mut length = 0;
        while let Some(frame) = body.frame().await {
            assert_eq!(Arc::strong_count(&value), 2);
            let data = frame.unwrap().into_data().unwrap();
            assert!(data.len() <= PIECE);
            length += data.len();
            let left = (2 * PIECE + 1 - length) as u64;
            assert_eq!(body.size_hint().exact(), Some(left));
        }
        assert!(length == 2 * PIECE + 1 && body.is_end_stream());
        drop(body);
        assert_eq!(Arc::strong_count(&value), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn single_bytes_do_not_help() {
        let mut patience = Patience::new();
        let start = Instant::now();
        let mut rounds = 0;
        while patience.wait() > Instant::now() + Duration::from_secs(25) {
            tokio::time::sleep(Duration::from_secs(25)).await;
            patience.has_taken(1);
            rounds += 1;
        }
        assert_eq!(rounds, 2);
        assert!(start.elapsed() <= PATIENCE);

        // Someone with a slow connection has all the time they need.
        let mut patience = Patience::new();
        for _ in 0..1000 {
            assert!(patience.wait() > Instant::now() + Duration::from_secs(10));
            tokio::time::sleep(Duration::from_secs(10)).await;
            patience.has_taken(10 * MIN_SPEED as usize);
        }
    }
}
