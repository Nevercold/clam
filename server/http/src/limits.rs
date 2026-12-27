use std::collections::HashMap;
use std::hash::Hash;
use std::net::SocketAddr;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;

/// Old entries are removed when there are this many.
const PRUNE: usize = 10_000;

/// Counts events per key in fixed windows.
pub struct RateLimit<K> {
    limit: u32,
    window: Duration,
    counts: Mutex<Counts<K>>,
}

struct Counts<K> {
    entries: HashMap<K, (Instant, u32)>,
    prune_at: usize,
}

impl<K: Eq + Hash> RateLimit<K> {
    pub fn new(limit: u32, window: Duration) -> Self {
        RateLimit {
            limit,
            window,
            counts: Mutex::new(Counts {
                entries: HashMap::new(),
                prune_at: PRUNE,
            }),
        }
    }

    pub fn allow(&self, key: K) -> bool {
        let now = Instant::now();
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.entries.len() >= counts.prune_at {
            counts
                .entries
                .retain(|_, (start, _)| now - *start < self.window);
            // If most of them are recent, the next call must not try it again.
            counts.prune_at = PRUNE.max(2 * counts.entries.len());
        }
        let (start, count) = counts.entries.entry(key).or_insert((now, 0));
        if now - *start >= self.window {
            (*start, *count) = (now, 0);
        }
        *count = count.saturating_add(1);
        *count <= self.limit
    }

    /// Whether the next event would be refused, without counting one.
    pub fn is_spent(&self, key: &K) -> bool {
        let counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = counts.entries.get(key);
        entry.is_some_and(|(start, count)| start.elapsed() < self.window && *count >= self.limit)
    }
}

/// Addresses with the same first bits, such as `10.0.0.0/8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    length: u32,
}

impl FromStr for Network {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let invalid = || format!("{text} is not an address or a network");
        let (address, length) = match text.trim().split_once('/') {
            Some((address, length)) => (address, Some(length)),
            None => (text.trim(), None),
        };
        let address: IpAddr = address.parse().map_err(|_| invalid())?;
        let longest = if address.is_ipv4() { 32 } else { 128 };
        let length = match length {
            Some(length) => length.parse().map_err(|_| invalid())?,
            None => longest,
        };
        if length > longest {
            return Err(invalid());
        }
        Ok(Network { address, length })
    }
}

impl Network {
    fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(own), IpAddr::V4(other)) => {
                let different = own.to_bits() ^ other.to_bits();
                different.leading_zeros() >= self.length
            }
            (IpAddr::V6(own), IpAddr::V6(other)) => {
                let different = own.to_bits() ^ other.to_bits();
                different.leading_zeros() >= self.length
            }
            _ => false,
        }
    }
}

/// Whose `X-Forwarded-For` counts.
#[derive(Debug, Clone, Default)]
pub enum Proxies {
    /// There is no proxy, so the header is ignored.
    #[default]
    None,
    /// One proxy on this machine or in a private network.
    Private,
    /// These, which can also pass requests on to each other.
    Listed(Vec<Network>),
}

impl Proxies {
    /// From the settings of a server.
    pub fn new(behind_proxy: bool, listed: Vec<Network>) -> Self {
        match (behind_proxy, listed.is_empty()) {
            (_, false) => Proxies::Listed(listed),
            (true, true) => Proxies::Private,
            (false, true) => Proxies::None,
        }
    }

    pub(crate) fn contain(&self, address: IpAddr) -> bool {
        match self {
            Proxies::None => false,
            Proxies::Private => is_local(address),
            Proxies::Listed(networks) => networks.iter().any(|n| n.contains(address)),
        }
    }

    /// Who sent a request that came from one of the proxies. Each proxy adds
    /// the address it got the request from, so only entries behind the last
    /// one that is no proxy are true. Returns nothing without such an entry.
    pub(crate) fn client(&self, headers: &HeaderMap) -> Option<IpAddr> {
        let values = headers.get_all("x-forwarded-for").iter().rev();
        let mut entries = values.flat_map(|value| text(value.as_bytes()).rsplit(','));
        let mut last = None;
        loop {
            let Some(address) = entries.next().and_then(parse_address) else {
                return last;
            };
            let is_proxy = matches!(self, Proxies::Listed(_)) && self.contain(address);
            if !is_proxy {
                return Some(address);
            }
            last = Some(address);
        }
    }
}

/// Nothing before the last comma can hide what the proxy has added.
fn text(value: &[u8]) -> &str {
    let start = value.iter().rposition(|byte| !byte.is_ascii());
    let ascii = value.get(start.map_or(0, |start| start + 1)..);
    ascii
        .and_then(|ascii| str::from_utf8(ascii).ok())
        .unwrap_or("")
}

/// Some proxies add the port.
fn parse_address(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    let bare = text.strip_prefix('[').and_then(|t| t.strip_suffix(']'));
    let address = bare.unwrap_or(text).parse().ok();
    address.or_else(|| text.parse().ok().map(|address: SocketAddr| address.ip()))
}

fn is_local(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(address) => {
            let [first, second, ..] = address.octets();
            // The last one is for carriers, and used by overlay networks.
            address.is_loopback()
                || address.is_private()
                || address.is_link_local()
                || first == 100 && second & 0xc0 == 64
        }
        IpAddr::V6(address) => {
            address.is_loopback() || address.is_unique_local() || address.is_unicast_link_local()
        }
    }
}

/// Everyone with IPv6 has at least a /64, so its addresses count as one client.
pub(crate) fn network(address: IpAddr) -> IpAddr {
    first_bits(address, 64)
}

/// One customer of a provider can have this many networks. Everyone with IPv4 is
/// a site of their own.
pub fn site(address: IpAddr) -> IpAddr {
    first_bits(address, 48)
}

fn first_bits(address: IpAddr, length: u32) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => {
            Ipv6Addr::from_bits(address.to_bits() & !(u128::MAX >> length)).into()
        }
        address => address,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn limits_reset_after_the_window() {
        let limit = RateLimit::new(2, Duration::from_millis(50));
        assert!(limit.allow("a") && limit.allow("a"));
        assert!(!limit.allow("a"));
        assert!(limit.allow("b"));
        std::thread::sleep(Duration::from_millis(60));
        assert!(limit.allow("a"));
    }

    #[test]
    fn old_entries_are_removed() {
        let limit = RateLimit::new(1, Duration::from_millis(50));
        for key in 0..PRUNE {
            assert!(limit.allow(key));
        }
        std::thread::sleep(Duration::from_millis(60));
        assert!(limit.allow(PRUNE));
        assert_eq!(limit.counts.lock().unwrap().entries.len(), 1);
    }

    #[test]
    fn a_network_counts_as_one_client() {
        let network = |address: &str| super::network(address.parse().unwrap());
        assert_eq!(network("2001:db8::1"), network("2001:db8::ffff:0:0:2"));
        assert_ne!(network("2001:db8::1"), network("2001:db8:0:1::1"));
        assert_ne!(network("192.0.2.1"), network("192.0.2.2"));
        assert_eq!(network("::ffff:192.0.2.1"), network("192.0.2.1"));
    }

    #[test]
    fn spent_limits_are_visible() {
        let limit = RateLimit::new(1, Duration::from_millis(50));
        assert!(!limit.is_spent(&"a"));
        assert!(limit.allow("a"));
        assert!(limit.is_spent(&"a") && !limit.is_spent(&"b"));
        std::thread::sleep(Duration::from_millis(60));
        assert!(!limit.is_spent(&"a"));
    }

    fn client(proxies: &Proxies, values: &[&str]) -> Option<String> {
        let mut headers = HeaderMap::new();
        for value in values {
            let value = HeaderValue::from_bytes(value.as_bytes()).unwrap();
            headers.append("x-forwarded-for", value);
        }
        proxies.client(&headers).map(|address| address.to_string())
    }

    #[test]
    fn only_the_entry_of_the_proxy_counts() {
        let contain = |proxies: &Proxies, peer: &str| proxies.contain(peer.parse().unwrap());
        for proxy in ["127.0.0.1", "172.18.0.1", "100.64.0.1", "::1", "fd00::1"] {
            assert!(contain(&Proxies::Private, proxy));
            assert!(!contain(&Proxies::None, proxy));
        }
        // Someone who gets around the proxy cannot choose an address.
        assert!(!contain(&Proxies::Private, "192.0.2.3"));
        assert!(!contain(&Proxies::Private, "100.128.0.1"));

        let client = |values: &[&str]| client(&Proxies::Private, values).unwrap_or_default();
        assert_eq!(client(&["192.0.2.1, 192.0.2.2"]), "192.0.2.2");
        assert_eq!(client(&["192.0.2.1", "192.0.2.2"]), "192.0.2.2");
        // A client in the same network is not another proxy.
        assert_eq!(client(&["192.0.2.1, 10.0.0.7"]), "10.0.0.7");
        for text in ["192.0.2.2:4711", "192.0.2.2"] {
            assert_eq!(client(&[text]), "192.0.2.2");
        }
        for text in ["2001:db8::1", "[2001:db8::1]", "[2001:db8::1]:4711"] {
            assert_eq!(client(&[text]), "2001:db8::1");
        }
        assert_eq!(client(&["192.0.2.1, unknown"]), "");
        assert_eq!(client(&["\u{e4}, 192.0.2.2"]), "192.0.2.2");
        assert_eq!(client(&["192.0.2.2, \u{e4}"]), "");
        assert_eq!(client(&[]), "");
    }

    #[test]
    fn listed_proxies_pass_requests_on() {
        let networks = ["198.51.100.0/24", "2001:db8:1::/48", "10.0.0.1"];
        let networks = networks.map(|network| network.parse().unwrap());
        let proxies = Proxies::new(false, networks.to_vec());
        for (address, is_listed) in [
            ("198.51.100.9", true),
            ("::ffff:198.51.100.9", true),
            ("198.51.101.9", false),
            ("2001:db8:1:2::3", true),
            ("2001:db8:2::3", false),
            ("10.0.0.1", true),
            ("10.0.0.2", false),
        ] {
            assert_eq!(proxies.contain(address.parse().unwrap()), is_listed);
        }
        let client = |value| client(&proxies, &[value]).unwrap();
        assert_eq!(client("192.0.2.1, 192.0.2.2, 198.51.100.9"), "192.0.2.2");
        assert_eq!(client("198.51.100.9, 10.0.0.1"), "198.51.100.9");
        assert_eq!(client("unknown, 10.0.0.1"), "10.0.0.1");

        let all: Network = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("192.0.2.1".parse().unwrap()));
        for invalid in ["", "10.0.0.0/33", "10.0.0/8", "::/129", "a/8", "10.0.0.0/"] {
            assert!(invalid.parse::<Network>().is_err());
        }
        assert!(matches!(Proxies::new(true, Vec::new()), Proxies::Private));
        assert!(matches!(Proxies::new(false, Vec::new()), Proxies::None));
    }
}
