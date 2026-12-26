use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Sleep;
use tower_service::Service;

use crate::clients::{Client, Clients, Entry};
use crate::limits::{Proxies, network};

/// Connections, or open requests behind a proxy. Each device keeps one open
/// while it waits for changes.
const MAX_CLIENTS: usize = 10_000;
/// The same for one client.
const MAX_PER_ADDRESS: usize = 500;
/// Also counts connections that are about to end, and those of a proxy that it
/// does not use at the moment.
const MAX_CONNECTIONS: u32 = 12_000;
/// For the start of a request, and between two of them.
const HEADER_TIME: Duration = Duration::from_secs(60);
/// How long a client may take none of the answer.
const WRITE_TIME: Duration = Duration::from_secs(60);
const WARNING_PAUSE: Duration = Duration::from_secs(60 * 60);
/// For requests that are not finished when the server stops.
const GRACE: Duration = Duration::from_secs(2);

/// Runs until the process is asked to stop.
pub async fn serve(listener: TcpListener, router: Router, proxies: Proxies) -> io::Result<()> {
    let clients = Arc::new(Clients::new(MAX_CLIENTS, MAX_PER_ADDRESS));
    run(listener, router, proxies, clients).await
}

async fn run(
    listener: TcpListener,
    router: Router,
    proxies: Proxies,
    clients: Arc<Clients>,
) -> io::Result<()> {
    let proxies = Arc::new(proxies);
    let mut stop = pin!(stop_signal()?);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS as usize));
    let (stopping, stopped) = watch::channel(());
    loop {
        let (stream, peer, slot) = tokio::select! {
            accepted = accept(&listener, &slots) => accepted,
            () = &mut stop => break,
        };
        let source = if proxies.contain(peer.ip()) {
            Source::Proxy(peer.ip(), proxies.clone(), clients.clone())
        } else {
            // Health checks come from this machine.
            if !matches!(*proxies, Proxies::None) && !peer.ip().is_loopback() {
                warn_about(peer.ip());
            }
            match clients.enter(network(peer.ip())) {
                Some(entry) => Source::Client(Arc::new(entry)),
                None => continue,
            }
        };
        let (router, stopped) = (router.clone(), stopped.clone());
        tokio::spawn(async move {
            answer(stream, router, source, stopped).await;
            drop(slot);
        });
    }
    drop((listener, stopped));
    stopping.send_replace(());
    let _ = tokio::time::timeout(GRACE, slots.acquire_many(MAX_CONNECTIONS)).await;
    Ok(())
}

async fn accept(
    listener: &TcpListener,
    slots: &Arc<Semaphore>,
) -> (TcpStream, SocketAddr, OwnedSemaphorePermit) {
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return std::future::pending().await;
        };
        match listener.accept().await {
            Ok((stream, peer)) => return (stream, peer, slot),
            Err(error) => {
                // Probably too many open files.
                tracing::error!("cannot accept a connection: {error}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

/// Who is at the other end of a connection.
#[derive(Clone)]
enum Source {
    /// Has one place for the whole connection.
    Client(Arc<Entry>),
    /// Each request has a place.
    Proxy(IpAddr, Arc<Proxies>, Arc<Clients>),
}

impl Source {
    fn enter(&self, request: &hyper::Request<Incoming>) -> Option<Arc<Entry>> {
        let (peer, proxies, clients) = match self {
            Source::Client(entry) => return Some(entry.clone()),
            Source::Proxy(peer, proxies, clients) => (peer, proxies, clients),
        };
        let client = proxies.client(request.headers());
        // Health checks do not come through the proxy.
        if client.is_none() && request.uri().path() != "/healthz" {
            warn_about(*peer);
        }
        let entry = clients.enter(network(client.unwrap_or(*peer)));
        entry.map(Arc::new)
    }

    /// Waits until the connection has to make room for another one.
    async fn ended(&self) {
        match self {
            Source::Client(entry) => entry.ended().await,
            Source::Proxy(..) => std::future::pending().await,
        }
    }
}

/// Tells the operator about wrong settings, but not with every request.
fn warn_about(peer: IpAddr) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    if last.is_some_and(|last| last.elapsed() < WARNING_PAUSE) {
        return;
    }
    *last = Some(Instant::now());
    tracing::warn!(
        "a request from {peer} did not come through a trusted proxy that sets X-Forwarded-For, so \
         everyone behind this address counts as one client"
    );
}

async fn answer(
    stream: TcpStream,
    router: Router,
    source: Source,
    mut stopped: watch::Receiver<()>,
) {
    let _ = stream.set_nodelay(true);
    let requests = source.clone();
    let service = service_fn(move |mut request: hyper::Request<Incoming>| {
        let entry = requests.enter(&request);
        let is_proxy = matches!(requests, Source::Proxy(..));
        let answer = entry.map(|entry| {
            let client = Client::new(entry.clone());
            request.extensions_mut().insert(client);
            (router.clone().call(request), entry)
        });
        async move {
            match answer {
                Some((answer, entry)) if is_proxy => answer_client(answer, entry).await,
                Some((answer, _)) => answer.await,
                None => Ok(too_many_requests()),
            }
        }
    });
    let stream = TokioIo::new(Connection {
        stream,
        stalled: None,
    });
    let mut connection = pin!(
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIME)
            .serve_connection(stream, service)
    );
    // Errors are up to the client, for example when it has gone away.
    tokio::select! {
        _ = &mut connection => return,
        () = source.ended() => return,
        _ = stopped.changed() => connection.as_mut().graceful_shutdown(),
    }
    let _ = connection.await;
}

/// Answers a request behind a proxy, unless someone else gets its place. The
/// place is only free again when the whole answer is written.
async fn answer_client<E>(
    answer: impl Future<Output = Result<Response, E>>,
    entry: Arc<Entry>,
) -> Result<Response, E> {
    let answer = tokio::select! {
        answer = answer => answer?,
        () = entry.ended() => return Ok(too_many_requests()),
    };
    Ok(answer.map(|body| {
        Body::new(body.map_frame(move |frame| {
            let _place = &entry;
            frame
        }))
    }))
}

/// Also ends the connection, so that nobody reads the body.
fn too_many_requests() -> Response {
    let headers = [
        (header::CONNECTION, "close"),
        (header::CONTENT_TYPE, "application/json"),
    ];
    let body = r#"{"error":"too_many_requests"}"#;
    (StatusCode::TOO_MANY_REQUESTS, headers, body).into_response()
}

fn stop_signal() -> io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    })
}

/// Ends when the client takes no data for a while.
struct Connection {
    stream: TcpStream,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl Connection {
    fn watch<T>(
        &mut self,
        context: &mut Context,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.stalled = None;
            return result;
        }
        let stalled = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(WRITE_TIME)));
        stalled
            .as_mut()
            .poll(context)
            .map(|()| Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context,
        buffer: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(context, data);
        self.watch(context, result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::body::Body;
    use axum::routing::{get, post};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::Instant;

    use super::*;

    async fn start(proxies: Proxies, limit: usize) -> SocketAddr {
        let read = |body: Body| async {
            let body = crate::read_body(body, 1000).await;
            body.map_or("refused".into(), |body| body.len().to_string())
        };
        let router = Router::new()
            .route("/", get(|| async { "hello" }))
            .route("/read", post(read));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let clients = Arc::new(Clients::new(limit, 2));
        tokio::spawn(run(listener, router, proxies, clients));
        address
    }

    async fn send(address: SocketAddr, request: &str) -> String {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        answer
    }

    #[tokio::test]
    async fn slow_clients_are_cut_off() {
        let address = start(Proxies::None, 10).await;
        let complete = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        assert!(send(address, complete).await.ends_with("hello"));

        // The clock jumps ahead while there is nothing else to do.
        tokio::time::pause();
        let start = Instant::now();
        assert!(
            !send(address, "GET / HTTP/1.1\r\nHost:")
                .await
                .contains("hello")
        );
        assert!(start.elapsed() < HEADER_TIME * 2);

        let start = Instant::now();
        let request =
            "POST /read HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 9\r\n\r\nabc";
        assert!(send(address, request).await.ends_with("refused"));
        assert!(start.elapsed() < HEADER_TIME * 2);
    }

    #[tokio::test]
    async fn clients_behind_a_proxy_have_a_limit() {
        let address = start(Proxies::Private, 10).await;
        let request = |client: &str| {
            format!("GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: {client}\r\n\r\n")
        };
        let mut open = Vec::new();
        for _ in 0..2 {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let start = request("192.0.2.1").replace("GET /", "POST /read");
            let start = start.replace("\r\n\r\n", "\r\nContent-Length: 9\r\n\r\n");
            stream.write_all(start.as_bytes()).await.unwrap();
            open.push(stream);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The connection ends, although the client did not ask for that.
        let refused = send(address, &request("192.0.2.1")).await;
        assert!(refused.starts_with("HTTP/1.1 429"));
        let other = request("192.0.2.2").replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
        assert!(send(address, &other).await.ends_with("hello"));
    }

    #[tokio::test]
    async fn new_connections_replace_idle_ones() {
        let address = start(Proxies::None, 1).await;
        let mut idle = TcpStream::connect(address).await.unwrap();
        idle.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let request = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        assert!(send(address, request).await.ends_with("hello"));
        let mut buffer = [0; 10];
        let end = tokio::time::timeout(Duration::from_secs(5), idle.read(&mut buffer));
        assert_eq!(end.await.unwrap().unwrap_or(0), 0);
    }

    #[tokio::test]
    async fn new_requests_replace_open_ones_behind_a_proxy() {
        let address = start(Proxies::Private, 1).await;
        let request = "POST /read HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 192.0.2.1\r\n\
                       Content-Length: 9\r\n\r\n";
        let open = tokio::spawn(async move { send(address, request).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let other = "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 192.0.2.2\r\n\
                     Connection: close\r\n\r\n";
        assert!(send(address, other).await.ends_with("hello"));
        let answer = tokio::time::timeout(Duration::from_secs(5), open).await;
        assert!(answer.unwrap().unwrap().starts_with("HTTP/1.1 429"));
    }

    #[tokio::test]
    async fn strangers_count_as_themselves() {
        let listed = Proxies::new(true, vec!["192.0.2.0/24".parse().unwrap()]);
        let address = start(listed, 10).await;
        let mut open = Vec::new();
        for _ in 0..2 {
            open.push(TcpStream::connect(address).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        // They have used up what they can, whatever they claim to be.
        let mut stream = TcpStream::connect(address).await.unwrap();
        let request = "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 192.0.2.9\r\n\r\n";
        let _ = stream.write_all(request.as_bytes()).await;
        assert_eq!(stream.read(&mut [0; 10]).await.unwrap_or(0), 0);
    }
}
