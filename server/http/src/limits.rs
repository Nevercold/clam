use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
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
}

/// Who sent a request, for limits. Behind a proxy, this is the last entry of
/// `X-Forwarded-For`, which is the one the proxy has added. The proxy has to be
/// on this machine or in a private network.
pub fn client_address(peer: IpAddr, headers: &HeaderMap, behind_proxy: bool) -> IpAddr {
    let forwarded = || {
        let value = headers.get_all("x-forwarded-for").iter().next_back()?;
        value.to_str().ok()?.rsplit(',').next()?.trim().parse().ok()
    };
    if !behind_proxy {
        return network(peer);
    }
    let address = is_local(peer).then(forwarded).flatten();
    // Health checks have no header.
    if address.is_none() && !peer.is_loopback() && !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            "a request from {peer} did not come through a proxy in a private network that sets \
             X-Forwarded-For, so everyone behind this address counts as one client"
        );
    }
    network(address.unwrap_or(peer))
}

static WARNED: AtomicBool = AtomicBool::new(false);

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
    match address.to_canonical() {
        IpAddr::V6(address) => {
            Ipv6Addr::from_bits(address.to_bits() & !u128::from(u64::MAX)).into()
        }
        address => address,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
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
    fn only_the_entry_of_the_proxy_counts() {
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "192.0.2.1, 192.0.2.2".parse().unwrap());
        let address = |peer: &str, behind_proxy| {
            client_address(peer.parse().unwrap(), &headers, behind_proxy).to_string()
        };
        for proxy in ["127.0.0.1", "172.18.0.1", "100.64.0.1", "::1", "fd00::1"] {
            assert_eq!(address(proxy, true), "192.0.2.2");
        }
        assert_eq!(address("172.18.0.1", false), "172.18.0.1");
        // Someone who gets around the proxy cannot choose an address.
        assert_eq!(address("192.0.2.3", true), "192.0.2.3");
        assert_eq!(address("100.128.0.1", true), "100.128.0.1");
    }
}
