use std::time::Duration;

use serde::{Deserialize, Serialize};
use ureq::http::{HeaderName, HeaderValue};
use ureq::tls::{RootCerts, TlsConfig};
use url::{Host, Url};
use vault_protocol::{Bytes, Call, ErrorCode, Failure, Hash, Info, MAX_BODY, RegisterPush};

use crate::Error;

/// Sends requests to one server.
pub trait Transport: Send + Sync {
    /// Sends a GET request if there is no body, and a POST request otherwise.
    /// Returns the status and the body of the response.
    fn send(
        &self,
        path: &str,
        token: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), Error>;
}

/// What a proxy in front of a server wants to see before it lets anyone through.
/// It is sent with each request, but only to this server.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessHeader {
    name: String,
    value: String,
}

/// Set by the client itself, or by the library for each connection.
const RESERVED: [&str; 11] = [
    "accept-encoding",
    "authorization",
    "connection",
    "content-encoding",
    "content-length",
    "content-type",
    "expect",
    "host",
    "te",
    "transfer-encoding",
    "upgrade",
];

impl AccessHeader {
    pub fn new(name: &str, value: &str) -> Result<AccessHeader, Error> {
        let (name, value) = (name.trim(), value.trim());
        let is_valid = HeaderName::from_bytes(name.as_bytes())
            .is_ok_and(|name| !RESERVED.contains(&name.as_str()))
            && HeaderValue::from_str(value).is_ok_and(|value| !value.is_empty());
        if !is_valid || name.len() + value.len() > 4096 {
            return Err(Error::InvalidHeader);
        }
        Ok(AccessHeader {
            name: name.to_owned(),
            value: value.to_owned(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn value(&self) -> &str {
        &self.value
    }
}

/// Where a server is, and how to get past the proxy in front of it.
#[derive(Clone)]
pub struct ServerAddress {
    pub url: String,
    pub header: Option<AccessHeader>,
}

impl From<&str> for ServerAddress {
    fn from(url: &str) -> Self {
        ServerAddress {
            url: url.to_owned(),
            header: None,
        }
    }
}

impl From<&String> for ServerAddress {
    fn from(url: &String) -> Self {
        url.as_str().into()
    }
}

/// Uses the certificate store of the operating system, so that servers can
/// have certificates from a private authority.
pub struct Http {
    server: String,
    header: Option<AccessHeader>,
    agent: ureq::Agent,
}

impl Http {
    pub fn new(server: impl Into<ServerAddress>) -> Result<Http, Error> {
        let ServerAddress { url, header } = server.into();
        let server = parse_address(&url).ok_or(Error::InsecureServer)?;
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_global(Some(Duration::from_secs(120)))
            .tls_config(tls)
            .build()
            .new_agent();
        Ok(Http {
            server: server.as_str().trim_end_matches('/').to_owned(),
            header,
            agent,
        })
    }
}

/// Unencrypted connections are only allowed within the same machine. Addresses
/// come from links and QR codes too, so nothing in them may hide the host.
fn parse_address(server: &str) -> Option<Url> {
    let url = Url::parse(server.trim()).ok()?;
    let is_local = match url.host()? {
        Host::Domain(name) => name == "localhost",
        Host::Ipv4(address) => address.is_loopback(),
        Host::Ipv6(address) => address.is_loopback(),
    };
    let is_plain = url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    let is_secure = url.scheme() == "https" || url.scheme() == "http" && is_local;
    (is_plain && is_secure).then_some(url)
}

impl Transport for Http {
    fn send(
        &self,
        path: &str,
        token: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), Error> {
        let url = format!("{}{path}", self.server);
        let result = match body {
            None => {
                let mut request = self.agent.get(&url);
                if let Some(AccessHeader { name, value }) = &self.header {
                    request = request.header(name, value);
                }
                request.call()
            }
            Some(body) => {
                let mut request = self
                    .agent
                    .post(&url)
                    .header("Content-Type", "application/json");
                if let Some(AccessHeader { name, value }) = &self.header {
                    request = request.header(name, value);
                }
                if let Some(token) = token {
                    request = request.header("Authorization", format!("Bearer {token}"));
                }
                request.send(body)
            }
        };
        let mut response = result.map_err(|e| Error::Network(e.to_string()))?;
        let body = response
            .body_mut()
            .with_config()
            // More than everything that a server stores for an account besides
            // items, which are fetched one after the other.
            .limit(8 * MAX_BODY as u64)
            .read_to_vec()
            .map_err(|e| Error::Network(e.to_string()))?;
        Ok((response.status().as_u16(), body))
    }
}

pub(crate) fn call<C: Call>(
    transport: &dyn Transport,
    token: Option<&Hash>,
    request: &C,
) -> Result<C::Response, Error> {
    let body = serde_json::to_vec(request).map_err(|_| Error::Response)?;
    let token = token.map(Hash::to_string);
    let (status, body) = transport.send(C::PATH, token.as_deref(), Some(&body))?;
    parse(status, &body)
}

/// Most parts of a list that are fetched. No server can keep a client busy
/// forever.
const MAX_PAGES: usize = 200;
/// Servers allow 128 MiB for each account. Without a limit, they could fill the
/// memory of the client.
const MAX_PAGES_LENGTH: usize = 512 << 20;

/// Fetches a list that comes in several parts. `fetch` gets how many entries are
/// there already. `list` returns the entries of an answer, and whether there are
/// more. The last answer has the complete list then.
pub(crate) fn all_pages<T>(
    mut fetch: impl FnMut(u64) -> Result<T, Error>,
    list: impl Fn(&mut T) -> (&mut Vec<Bytes>, bool),
) -> Result<T, Error> {
    let (mut entries, mut length) = (Vec::new(), 0);
    for _ in 0..MAX_PAGES {
        let mut answer = fetch(entries.len() as u64)?;
        let (page, more) = list(&mut answer);
        length += page.iter().map(|entry| entry.0.len()).sum::<usize>();
        if length > MAX_PAGES_LENGTH || (more && page.is_empty()) {
            break;
        }
        entries.append(page);
        if !more {
            *page = entries;
            return Ok(answer);
        }
    }
    Err(Error::Response)
}

/// Puts the lists of all answers but the last one into the last one. They are
/// part of what [`all_pages`] fetches, but nobody has to ask for more of them.
pub(crate) fn with_approvals<T>(
    fetch: impl Fn(u64) -> Result<T, Error>,
    list: impl Fn(&mut T) -> (&mut Vec<Bytes>, bool),
    approvals: impl Fn(&mut T) -> &mut Vec<Bytes>,
) -> Result<T, Error> {
    let (mut found, mut length) = (Vec::new(), 0);
    let mut last = all_pages(
        |known| {
            let mut answer = fetch(known)?;
            let page = approvals(&mut answer);
            length += page.iter().map(|entry| entry.0.len()).sum::<usize>();
            if length > MAX_PAGES_LENGTH {
                return Err(Error::Response);
            }
            found.append(page);
            Ok(answer)
        },
        list,
    )?;
    *approvals(&mut last) = found;
    Ok(last)
}

/// Asks a relay for a handle for this device. See [`crate::Client::set_push`].
pub fn push_handle(relay: &str, token: String, sandbox: bool) -> Result<String, Error> {
    let request = RegisterPush { token, sandbox };
    Ok(call(&Http::new(relay)?, None, &request)?.handle)
}

/// Asks a server for its version and whether it accepts registrations.
pub fn server_info(server: impl Into<ServerAddress>) -> Result<Info, Error> {
    let (status, body) = Http::new(server)?.send("/api/info", None, None)?;
    parse(status, &body)
}

fn parse<T: for<'de> serde::Deserialize<'de>>(status: u16, body: &[u8]) -> Result<T, Error> {
    if status == 200 {
        return serde_json::from_slice(body).map_err(|_| Error::Response);
    }
    let failure: Result<Failure, _> = serde_json::from_slice(body);
    match (status, failure) {
        (_, Ok(failure)) => Err(Error::Refused(failure.error)),
        (429, _) => Err(Error::Refused(ErrorCode::TooManyRequests)),
        // Our servers always say why. This was someone in front of them, who
        // refuses the request or wants to show a login.
        (300..=399 | 401 | 403 | 407, _) => Err(Error::Blocked),
        (502..=504, _) => Err(Error::Network(format!("status {status}"))),
        _ => Err(Error::Response),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn long_lists_come_in_parts() {
        let entry = |n: u64| Bytes(vec![n as u8]);
        let answer = |known: u64, length: u64| {
            let page = (known..length).take(2).map(entry).collect();
            Ok::<(Vec<Bytes>, bool), Error>((page, known + 2 < length))
        };
        for length in 0..6 {
            let (list, _) = all_pages(|known| answer(known, length), |a| (&mut a.0, a.1)).unwrap();
            let expected: Vec<u8> = (0..length as u8).collect();
            let list: Vec<u8> = list.into_iter().flat_map(|entry| entry.0).collect();
            assert_eq!(list, expected);
        }
        let endless = all_pages(|_| answer(0, 9), |a| (&mut a.0, a.1));
        assert!(matches!(endless, Err(Error::Response)));

        for (entries, length, most) in [(0, 0, 1), (4, 32 << 20, 5)] {
            let calls = std::cell::Cell::new(0);
            let fetch = |_| {
                calls.set(calls.get() + 1);
                Ok((vec![Bytes(vec![0; length]); entries], true))
            };
            let result: Result<(Vec<Bytes>, bool), _> = all_pages(fetch, |a| (&mut a.0, a.1));
            assert!(matches!(result, Err(Error::Response)));
            assert_eq!(calls.get(), most);
        }
    }

    #[test]
    fn approvals_count_towards_the_length_of_all_parts() {
        let calls = std::cell::Cell::new(0);
        let fetch = |_| {
            calls.set(calls.get() + 1);
            let approvals = vec![Bytes(vec![0; 32 << 20]); 4];
            Ok((vec![Bytes(vec![1])], true, approvals))
        };
        let result = with_approvals(fetch, |a| (&mut a.0, a.1), |a| &mut a.2);
        assert!(matches!(result, Err(Error::Response)));
        assert_eq!(calls.get(), 5);
    }

    #[test]
    fn proxies_get_their_header() {
        for (name, value) in [
            ("", "x"),
            ("X-Access", " "),
            ("X Access", "x"),
            ("X-Access:", "x"),
            ("X-Access", "a\r\nb: c"),
            ("X-Access", "ä"),
            ("Authorization", "x"),
            ("content-length", "1"),
        ] {
            let header = AccessHeader::new(name, value);
            assert!(matches!(header, Err(Error::InvalidHeader)), "{name}");
        }
        assert!(AccessHeader::new("X-Access", &"x".repeat(5000)).is_err());

        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = ServerAddress {
            url: format!("http://{}", listener.local_addr().unwrap()),
            header: Some(AccessHeader::new(" X-Access ", "secret 1 ").unwrap()),
        };
        let proxy = std::thread::spawn(move || {
            let answer = |status: &str| {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                    let mut part = [0; 1024];
                    let length = stream.read(&mut part).unwrap();
                    request.extend_from_slice(part.get(..length).unwrap());
                }
                let head = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
                let rest = "Location: https://login.example.org\r\nContent-Length: 6\r\n\r\n<html>";
                stream.write_all((head + rest).as_bytes()).unwrap();
                // Closing it before the client has sent everything breaks the answer.
                stream.shutdown(std::net::Shutdown::Write).unwrap();
                let _ = std::io::copy(&mut stream, &mut std::io::sink());
                String::from_utf8(request).unwrap().to_lowercase()
            };
            ["302 Found", "401 Unauthorized", "403 Forbidden", "200 OK"].map(answer)
        });
        let token = Hash::from([7; 32]);
        let results = [
            server_info(address.clone()).err(),
            server_info(address.clone()).err(),
            call(
                &Http::new(address.clone()).unwrap(),
                Some(&token),
                &vault_protocol::GetAccount {},
            )
            .err(),
            server_info(address).err(),
        ];
        assert!(matches!(
            results,
            [
                Some(Error::Blocked),
                Some(Error::Blocked),
                Some(Error::Blocked),
                Some(Error::Response)
            ]
        ));
        let requests = proxy.join().unwrap();
        for request in &requests {
            assert!(request.contains("\r\nx-access: secret 1\r\n"), "{request}");
        }
        assert!(requests[2].contains("\r\nauthorization: bearer "));
    }

    #[test]
    fn hybrid_key_exchange_is_offered_first() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let first = provider.kx_groups.first().map(|group| group.name());
        assert_eq!(first, Some(rustls::NamedGroup::X25519MLKEM768));
    }

    #[test]
    fn only_local_servers_may_be_unencrypted() {
        for server in [
            "https://vault.example.org",
            "http://localhost:8080/",
            "http://127.0.0.1",
            "http://[::1]:80",
            "https://example.org:8443/vault/",
        ] {
            assert!(Http::new(server).is_ok(), "{server}");
        }
        for server in [
            "http://vault.example.org",
            "http://localhost.example.org",
            "http://localhost:x@example.org",
            "vault.example.org",
            "ftp://localhost",
            "https://vault.example.org@example.com",
            r"https://vault.example.org\@example.com?x",
            "https://example.org/?x",
            "https://example.org/#x",
            "https://",
        ] {
            assert!(Http::new(server).is_err(), "{server}");
        }
    }
}
