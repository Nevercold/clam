//! Accepts connections for the server, the key server and the relay, and keeps
//! single clients from using all of them.

mod answers;
mod clients;
mod connections;
mod limits;

use std::time::Duration;

use axum::body::{Body, Bytes};
use http_body_util::BodyExt;
use tokio::time::Instant;

pub use answers::Hold;
pub use clients::Client;
pub use connections::serve;
pub use limits::{Network, Proxies, RateLimit, site};

/// Slower clients are cut off, in bytes per second. The first is for the largest
/// body of a call, the second for what has arrived.
const MIN_SPEED: usize = 64 << 10;
const MIN_PROGRESS: usize = 16 << 10;
/// For the rest of a body that nobody needs.
const DISCARD_TIME: Duration = Duration::from_secs(10);

/// How long a client may take to send a body. Someone who sends nothing does
/// not get the time of a large body.
fn body_time(limit: usize, received: usize) -> Duration {
    let seconds = (limit / MIN_SPEED).min(received / MIN_PROGRESS);
    Duration::from_secs(30 + seconds as u64)
}

/// Reads a body. Returns nothing if it is too large or takes too long.
pub async fn read_body(body: Body, limit: usize) -> Option<Bytes> {
    read_body_with(body, limit, |_| true).await
}

/// Also asks `admit` before it keeps more, with the new length.
pub async fn read_body_with(
    mut body: Body,
    limit: usize,
    mut admit: impl FnMut(usize) -> bool,
) -> Option<Bytes> {
    let start = Instant::now();
    let mut contents = Vec::new();
    loop {
        let deadline = start + body_time(limit, contents.len());
        let frame = tokio::time::timeout_at(deadline, body.frame()).await.ok()?;
        let Some(frame) = frame else {
            return Some(contents.into());
        };
        if let Ok(data) = frame.ok()?.into_data() {
            let length = contents.len() + data.len();
            if length > limit || !admit(length) {
                discard_body(body, limit).await;
                return None;
            }
            contents.extend_from_slice(&data);
        }
    }
}

/// Reads a body without keeping it. Clients that are still sending would not
/// see the answer otherwise.
pub async fn discard_body(mut body: Body, limit: usize) {
    let read = async {
        let mut length = 0;
        while let Some(Ok(frame)) = body.frame().await {
            length += frame.data_ref().map_or(0, Bytes::len);
            if length > limit {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(DISCARD_TIME, read).await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn time_grows_with_what_has_arrived() {
        let seconds = |limit, received| body_time(limit, received).as_secs();
        assert_eq!(seconds(32 << 20, 0), 30);
        assert_eq!(seconds(32 << 20, 1 << 20), 94);
        assert_eq!(seconds(32 << 20, 32 << 20), 542);
        assert_eq!(seconds(1000, 1000), 30);
    }

    #[tokio::test]
    async fn bodies_have_a_limit() {
        let read = |length: usize| read_body(Body::from(vec![7; length]), 1000);
        assert_eq!(read(1000).await.unwrap().len(), 1000);
        assert!(read(1001).await.is_none());
        assert!(read(0).await.unwrap().is_empty());
    }
}
