//! Who is connected, and who has to make room for others.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

use crate::limits::site;

/// Open connections, or open requests behind a proxy. When all places are
/// taken, a new one gets the place of another one, so that a few clients cannot
/// keep everyone else out.
pub(crate) struct Clients {
    limit: usize,
    limit_per_address: usize,
    open: Mutex<Open>,
}

#[derive(Default)]
struct Open {
    next: u64,
    places: HashMap<u64, Place>,
    by_address: HashMap<IpAddr, usize>,
    by_site: HashMap<IpAddr, usize>,
}

struct Place {
    address: IpAddr,
    has_session: bool,
    end: Arc<Notify>,
}

/// One place, which is free again when this is dropped.
pub(crate) struct Entry {
    clients: Arc<Clients>,
    id: u64,
    address: IpAddr,
    end: Arc<Notify>,
}

/// Who sent a request. Handlers get it as an extension.
#[derive(Clone)]
pub struct Client {
    /// For limits. Everyone in the same IPv6 network has the same one.
    pub address: IpAddr,
    entry: Arc<Entry>,
}

impl Client {
    pub(crate) fn new(entry: Arc<Entry>) -> Self {
        Client {
            address: entry.address,
            entry,
        }
    }

    /// Someone with a session only has to make room if all others have one too.
    pub fn has_session(&self) {
        let mut open = self.entry.clients.open();
        if let Some(place) = open.places.get_mut(&self.entry.id) {
            place.has_session = true;
        }
    }
}

impl Clients {
    pub(crate) fn new(limit: usize, limit_per_address: usize) -> Self {
        Clients {
            limit,
            limit_per_address,
            open: Mutex::default(),
        }
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn enter(self: &Arc<Self>, address: IpAddr) -> Option<Entry> {
        let mut open = self.open();
        let count = open.by_address.get(&address).copied().unwrap_or(0);
        if count >= self.limit_per_address {
            return None;
        }
        if open.places.len() >= self.limit {
            let id = open.dispensable(address)?;
            if let Some(place) = open.remove(id) {
                place.end.notify_one();
            }
        }
        let id = open.next;
        open.next += 1;
        let end = Arc::new(Notify::new());
        let place = Place {
            address,
            has_session: false,
            end: end.clone(),
        };
        open.places.insert(id, place);
        *open.by_address.entry(address).or_insert(0) += 1;
        *open.by_site.entry(site(address)).or_insert(0) += 1;
        Some(Entry {
            clients: self.clone(),
            id,
            address,
            end,
        })
    }
}

impl Open {
    /// The oldest one of the site that has the most, counting the new one.
    /// Those with a session come last.
    fn dispensable(&self, new: IpAddr) -> Option<u64> {
        let oldest = self.places.iter().max_by_key(|(id, place)| {
            let from = site(place.address);
            let count = self.by_site.get(&from).copied().unwrap_or(0);
            let count = count + usize::from(from == site(new));
            (!place.has_session, count, Reverse(**id))
        });
        oldest.map(|(id, _)| *id)
    }

    fn remove(&mut self, id: u64) -> Option<Place> {
        let place = self.places.remove(&id)?;
        decrease(&mut self.by_address, place.address);
        decrease(&mut self.by_site, site(place.address));
        Some(place)
    }
}

fn decrease(counts: &mut HashMap<IpAddr, usize>, address: IpAddr) {
    if let Some(count) = counts.get_mut(&address) {
        *count -= 1;
        if *count == 0 {
            counts.remove(&address);
        }
    }
}

impl Entry {
    /// Waits until someone else has got the place.
    pub(crate) async fn ended(&self) {
        self.end.notified().await;
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.clients.open().remove(self.id);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn is_open(entry: &Entry) -> bool {
        entry.clients.open().places.contains_key(&entry.id)
    }

    #[test]
    fn one_client_cannot_use_all_places() {
        let clients = Arc::new(Clients::new(10, 2));
        let (one, other) = (address("192.0.2.1"), address("192.0.2.2"));
        let mut entries: Vec<_> = (0..2).map(|_| clients.enter(one).unwrap()).collect();
        assert!(clients.enter(one).is_none());
        assert!(clients.enter(other).is_some());
        entries.pop();
        assert!(clients.enter(one).is_some());
        entries.clear();
        let open = clients.open();
        assert!(open.places.is_empty() && open.by_address.is_empty() && open.by_site.is_empty());
    }

    #[test]
    fn those_who_have_the_most_make_room() {
        let clients = Arc::new(Clients::new(6, 3));
        let enter = |from: &str| clients.enter(address(from)).unwrap();
        let known = enter("192.0.2.1");
        Client::new(Arc::new(known)).has_session();
        let single = enter("192.0.2.2");
        // Many networks of the same site.
        let many: Vec<_> = (1..=4)
            .map(|n| enter(&format!("2001:db8:0:{n}::")))
            .collect();

        let new = enter("192.0.2.3");
        assert!(is_open(&single) && is_open(&new));
        let left = |many: &[Entry]| many.iter().filter(|entry| is_open(entry)).count();
        assert!(left(&many) >= 3);
        // More of them only replace each other.
        let more: Vec<_> = (5..=9)
            .map(|n| enter(&format!("2001:db8:0:{n}::")))
            .collect();
        assert!(is_open(&single) && is_open(&new));
        assert!(left(&many) + left(&more) <= 4);
    }

    #[tokio::test]
    async fn sessions_keep_their_place_longer() {
        let clients = Arc::new(Clients::new(3, 3));
        let enter = |from: &str| Arc::new(clients.enter(address(from)).unwrap());
        let sessions = ["192.0.2.1", "192.0.2.2", "192.0.2.2"].map(enter);
        for entry in &sessions[..2] {
            Client::new(entry.clone()).has_session();
        }
        let new = enter("192.0.2.3");
        sessions[2].ended().await;
        assert!(is_open(&sessions[0]) && is_open(&sessions[1]) && is_open(&new));

        // Someone with an account cannot keep others out either.
        let clients = Arc::new(Clients::new(3, 3));
        let enter = |from: &str| Arc::new(clients.enter(address(from)).unwrap());
        let sessions = ["192.0.2.1", "192.0.2.2", "192.0.2.2"].map(enter);
        for entry in &sessions {
            Client::new(entry.clone()).has_session();
        }
        let _new = enter("192.0.2.3");
        sessions[1].ended().await;
        assert!(is_open(&sessions[0]) && is_open(&sessions[2]));
    }
}
