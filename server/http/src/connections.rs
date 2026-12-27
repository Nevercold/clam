use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Sleep;
use tower_service::Service;

use crate::answers::{self, Patience};
use crate::clients::{Client, Clients, Entry};
use crate::limits::{Proxies, network};

/// Connections, or open requests behind a proxy. Each device keeps one open
/// while it waits for changes.
const MAX_CLIENTS: usize = 10_000;
/// Those without a session from one address.
const MAX_PER_ADDRESS: usize = 500;
/// Also counts connections that are about to end, and those of a proxy that it
/// does not use at the moment.
const MAX_CONNECTIONS: u32 = 12_000;
/// For the start of a request, and between two of them.
const HEADER_TIME: Duration = Duration::from_secs(60);
/// What is kept of requests and answers for each connection.
const BUFFER: usize = 64 << 10;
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
            Source::Client(Arc::new(clients.enter(network(peer.ip()))))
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

/// The place of the answer that a proxy takes at the moment.
type Current = watch::Sender<Option<Arc<Notify>>>;

impl Source {
    fn enter(&self, request: &hyper::Request<Incoming>) -> Arc<Entry> {
        let (peer, proxies, clients) = match self {
            Source::Client(entry) => return entry.clone(),
            Source::Proxy(peer, proxies, clients) => (peer, proxies, clients),
        };
        let client = proxies.client(request.headers());
        // Health checks do not come through the proxy.
        if client.is_none() && request.uri().path() != "/healthz" {
            warn_about(*peer);
        }
        Arc::new(clients.enter(network(client.unwrap_or(*peer))))
    }

    /// Waits until the connection has to make room for another one.
    async fn ended(&self, current: &Current) {
        if let Source::Client(entry) = self {
            return entry.ended().await;
        }
        let mut current = current.subscribe();
        loop {
            let end = current.borrow_and_update().clone();
            let ended = async {
                match end {
                    Some(end) => end.notified().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = ended => return,
                _ = current.changed() => {}
            }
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
    let current = Arc::new(Current::new(None));
    let answers = current.clone();
    let service = service_fn(move |mut request: hyper::Request<Incoming>| {
        let entry = requests.enter(&request);
        let is_proxy = matches!(requests, Source::Proxy(..));
        request.extensions_mut().insert(Client::new(entry.clone()));
        let answer = router.clone().call(request);
        let answers = answers.clone();
        async move {
            let answer = if is_proxy {
                // Before that, others can use the connection for something else.
                answers.send_replace(None);
                let answer = tokio::select! {
                    answer = answer => answer?,
                    () = entry.ended() => return Ok(too_many_requests()),
                };
                answers.send_replace(Some(entry.end.clone()));
                answer
            } else {
                answer.await?
            };
            Ok::<_, Infallible>(answers::hold(answer, entry))
        }
    });
    let stream = TokioIo::new(Connection {
        stream,
        patience: Patience::new(),
        stalled: None,
    });
    let mut connection = pin!(
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIME)
            .max_buf_size(BUFFER)
            .serve_connection(stream, service)
    );
    // Errors are up to the client, for example when it has gone away.
    tokio::select! {
        _ = &mut connection => return,
        () = source.ended(&current) => return,
        _ = stopped.changed() => connection.as_mut().graceful_shutdown(),
    }
    let _ = connection.await;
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

/// Ends when the client takes data too slowly.
struct Connection {
    stream: TcpStream,
    patience: Patience,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl Connection {
    fn watch(
        &mut self,
        context: &mut Context,
        result: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if let Poll::Ready(written) = &result {
            self.stalled = None;
            self.patience.has_taken(*written.as_ref().unwrap_or(&0));
            return result;
        }
        let end = self.patience.wait();
        let stalled = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(end)));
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
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::sync::LazyLock;

    use axum::Extension;
    use axum::body::Body;
    use axum::routing::{get, post};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::Instant;

    use super::*;
    use crate::Hold;

    static HELD: LazyLock<Arc<()>> = LazyLock::new(Arc::default);

    async fn start(proxies: Proxies, limit: usize) -> SocketAddr {
        let read = |body: Body| async {
            let body = crate::read_body(body, 1000).await;
            body.map_or("refused".into(), |body| body.len().to_string())
        };
        // More than fits into the buffers of the system.
        let large = || async {
            let held = Hold::new(HELD.clone());
            (Extension(held), vec![7; 32 << 20])
        };
        let router = Router::new()
            .route("/large", get(large))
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

    /// One test after the other, because they share what is held.
    #[tokio::test]
    async fn large_answers_do_not_stay_forever() {
        let request = "GET /large HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n";
        let open = async |address| {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            stream.read_exact(&mut [0; 100]).await.unwrap();
            assert_eq!(Arc::strong_count(&HELD), 2);
            stream
        };
        let gone = async || {
            while Arc::strong_count(&HELD) > 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        for proxies in [Proxies::None, Proxies::Private] {
            let address = start(proxies, 1).await;
            // Whoever takes all of it gets it.
            let mut stream = open(address).await;
            let mut rest = 32 << 20;
            let mut buffer = vec![0; 1 << 20];
            while rest > 0 {
                rest -= stream.read(&mut buffer).await.unwrap().min(rest);
            }
            gone().await;

            // Someone else gets the place of a client that takes nothing.
            let _stalled = open(address).await;
            let other = "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 192.0.2.2\r\n\
                         Connection: close\r\n\r\n";
            assert!(send(address, other).await.ends_with("hello"));
            let wait = tokio::time::timeout(Duration::from_secs(5), gone());
            wait.await.unwrap();

            // It has to go in any case after a while.
            let mut slow = open(address).await;
            tokio::time::pause();
            let start = Instant::now();
            while Arc::strong_count(&HELD) > 1 {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let _ = slow.read(&mut [0; 1]).await;
            }
            // What fits into the buffers of the system counts as taken, but the
            // whole answer would have more than an hour.
            assert!(start.elapsed() < Duration::from_secs(600));
            tokio::time::resume();
        }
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
        // The oldest one ends, although the client did not ask for that.
        let new = request("192.0.2.1").replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
        assert!(send(address, &new).await.ends_with("hello"));
        let mut refused = String::new();
        open[0].read_to_string(&mut refused).await.unwrap();
        assert!(refused.starts_with("HTTP/1.1 429"));
        let mut buffer = [0; 1];
        let end = open[1].read(&mut buffer);
        let end = tokio::time::timeout(Duration::from_millis(100), end);
        assert!(end.await.is_err());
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
        // They replace their own connections, whatever they claim to be.
        let request = "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 192.0.2.9\r\n\
                       Connection: close\r\n\r\n";
        assert!(send(address, request).await.ends_with("hello"));
        assert_eq!(open[0].read(&mut [0; 10]).await.unwrap_or(0), 0);
    }
}
