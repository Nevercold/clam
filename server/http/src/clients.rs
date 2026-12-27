//! Who is connected, and who has to make room for others.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

use crate::limits::site;

/// Whom a session belongs to.
type Account = [u8; 16];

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
    /// Those without a session.
    addresses: Groups<IpAddr>,
    sites: Groups<IpAddr>,
    accounts: Groups<Account>,
    account_sites: Groups<IpAddr>,
    /// The accounts at each site.
    by_site: HashMap<IpAddr, Groups<Account>>,
}

struct Place {
    address: IpAddr,
    account: Option<Account>,
    end: Arc<Notify>,
}

/// Places that belong together. Knows which group has the most.
struct Groups<K> {
    count: usize,
    ids: HashMap<K, BTreeSet<u64>>,
    /// By size. Of those with the same size, the one with the oldest place is
    /// last.
    order: BTreeSet<(usize, Reverse<u64>, K)>,
}

impl<K> Default for Groups<K> {
    fn default() -> Self {
        Groups {
            count: 0,
            ids: HashMap::new(),
            order: BTreeSet::new(),
        }
    }
}

impl<K: Copy + Hash + Ord> Groups<K> {
    fn change(&mut self, key: K, change: impl FnOnce(&mut BTreeSet<u64>) -> bool) {
        let rank = |ids: &BTreeSet<u64>| ids.first().map(|id| (ids.len(), Reverse(*id), key));
        let ids = self.ids.entry(key).or_default();
        if let Some(rank) = rank(ids) {
            self.order.remove(&rank);
        }
        self.count -= ids.len();
        change(ids);
        self.count += ids.len();
        match rank(ids) {
            Some(rank) => {
                self.order.insert(rank);
            }
            None => {
                self.ids.remove(&key);
            }
        }
    }

    fn insert(&mut self, key: K, id: u64) {
        self.change(key, |ids| ids.insert(id));
    }

    fn remove(&mut self, key: K, id: u64) {
        self.change(key, |ids| ids.remove(&id));
    }

    /// The oldest place of those who have the most.
    fn dispensable(&self) -> Option<u64> {
        self.order.last().map(|(_, id, _)| id.0)
    }

    /// Who has the most, and how many that are.
    fn most(&self) -> Option<(usize, K)> {
        self.order.last().map(|(count, _, key)| (*count, *key))
    }
}

/// One place, which is free again when this is dropped.
pub(crate) struct Entry {
    clients: Arc<Clients>,
    id: u64,
    address: IpAddr,
    pub(crate) end: Arc<Notify>,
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

    /// From now on, the place counts for the account and not for the address.
    pub fn has_session(&self, account: Account) {
        self.entry.clients.open().assign(self.entry.id, account);
    }

    /// Ends the request, also while the client is sending it or takes the
    /// answer.
    pub fn end(&self) {
        self.entry.end.notify_one();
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

    pub(crate) fn enter(self: &Arc<Self>, address: IpAddr) -> Entry {
        let mut open = self.open();
        let id = open.next;
        open.next += 1;
        let end = Arc::new(Notify::new());
        let place = Place {
            address,
            account: None,
            end: end.clone(),
        };
        open.places.insert(id, place);
        open.addresses.insert(address, id);
        open.sites.insert(site(address), id);
        if let Some(other) = open.dispensable(address, self) {
            open.end(other);
        }
        Entry {
            clients: self.clone(),
            id,
            address,
            end,
        }
    }
}

impl Open {
    /// Who has to go after someone has come, if that is too many.
    fn dispensable(&self, new: IpAddr, limits: &Clients) -> Option<u64> {
        let same = self.addresses.ids.get(&new)?;
        if same.len() > limits.limit_per_address.max(1) {
            return same.first().copied();
        }
        if self.places.len() <= limits.limit {
            return None;
        }
        // People who log in need some places, however many sessions there are.
        // Everything above that is taken from those without a session first.
        let reserved = (limits.limit / 5).max(1);
        if self.sites.count > reserved {
            self.sites.dispensable()
        } else {
            self.dispensable_session()
        }
    }

    /// Someone with many accounts is found by the site, and someone at many
    /// sites by the account.
    fn dispensable_session(&self) -> Option<u64> {
        let (most, _) = self.accounts.most()?;
        let (most_at_site, site) = self.account_sites.most()?;
        if most >= most_at_site {
            self.accounts.dispensable()
        } else {
            self.by_site.get(&site)?.dispensable()
        }
    }

    fn assign(&mut self, id: u64, account: Account) {
        let Some(place) = self.places.get_mut(&id) else {
            return;
        };
        if place.account == Some(account) {
            return;
        }
        let (address, old) = (place.address, place.account.replace(account));
        self.leave(id, address, old);
        let site = site(address);
        self.accounts.insert(account, id);
        self.account_sites.insert(site, id);
        self.by_site.entry(site).or_default().insert(account, id);
    }

    fn leave(&mut self, id: u64, address: IpAddr, account: Option<Account>) {
        let site = site(address);
        if let Some(account) = account {
            self.accounts.remove(account, id);
            self.account_sites.remove(site, id);
            if let Some(accounts) = self.by_site.get_mut(&site) {
                accounts.remove(account, id);
                if accounts.count == 0 {
                    self.by_site.remove(&site);
                }
            }
        } else {
            self.addresses.remove(address, id);
            self.sites.remove(site, id);
        }
    }

    fn end(&mut self, id: u64) {
        if let Some(place) = self.remove(id) {
            place.end.notify_one();
        }
    }

    fn remove(&mut self, id: u64) -> Option<Place> {
        let place = self.places.remove(&id)?;
        self.leave(id, place.address, place.account);
        Some(place)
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

    fn is_open(entry: &Entry) -> bool {
        entry.clients.open().places.contains_key(&entry.id)
    }

    fn enter(clients: &Arc<Clients>, address: &str) -> Arc<Entry> {
        Arc::new(clients.enter(address.parse().unwrap()))
    }

    fn session(clients: &Arc<Clients>, address: &str, account: u8) -> Arc<Entry> {
        let entry = enter(clients, address);
        Client::new(entry.clone()).has_session([account; 16]);
        entry
    }

    fn left(entries: &[Arc<Entry>]) -> usize {
        entries.iter().filter(|entry| is_open(entry)).count()
    }

    #[test]
    fn one_address_only_replaces_itself() {
        let clients = Arc::new(Clients::new(10, 2));
        let other = enter(&clients, "192.0.2.2");
        let entries = [(); 5].map(|()| enter(&clients, "192.0.2.1"));
        assert_eq!(left(&entries), 2);
        assert!(is_open(&entries[4]) && is_open(&other));
        // Many people with a session can share an address.
        let sessions: Vec<_> = (0..6).map(|n| session(&clients, "192.0.2.1", n)).collect();
        assert_eq!(left(&sessions), 6);
        drop((entries, sessions, other));
        let open = clients.open();
        assert!(open.places.is_empty() && open.addresses.ids.is_empty());
        assert!(open.sites.order.is_empty() && open.accounts.order.is_empty());
        assert_eq!(open.sites.count + open.accounts.count, 0);
        assert!(open.account_sites.ids.is_empty() && open.by_site.is_empty());
    }

    #[test]
    fn those_who_have_the_most_make_room() {
        let clients = Arc::new(Clients::new(6, 3));
        let known = session(&clients, "192.0.2.1", 1);
        let single = enter(&clients, "192.0.2.2");
        // Many networks of the same site.
        let networks = (1..=9).map(|n| format!("2001:db8:0:{n}::"));
        let networks: Vec<_> = networks.collect();
        let many: Vec<_> = networks[..4].iter().map(|n| enter(&clients, n)).collect();

        let new = enter(&clients, "192.0.2.3");
        assert!(is_open(&single) && is_open(&new));
        assert_eq!(left(&many), 3);
        // More of them only replace each other.
        let more: Vec<_> = networks[4..].iter().map(|n| enter(&clients, n)).collect();
        assert!(is_open(&single) && is_open(&new) && is_open(&known));
        assert_eq!(left(&many) + left(&more), 3);
    }

    #[tokio::test]
    async fn sessions_keep_their_place_longer() {
        let clients = Arc::new(Clients::new(3, 3));
        let sessions = [
            session(&clients, "192.0.2.1", 1),
            session(&clients, "192.0.2.2", 2),
        ];
        let old = enter(&clients, "192.0.2.2");
        let new = enter(&clients, "192.0.2.3");
        old.ended().await;
        assert!(left(&sessions) == 2 && is_open(&new));
    }

    #[tokio::test]
    async fn sessions_leave_places_for_others() {
        // Someone with an account opens as many as they can, from everywhere.
        let clients = Arc::new(Clients::new(20, 20));
        let friend = session(&clients, "192.0.2.1", 1);
        let waiting: Vec<_> = (2..5)
            .map(|n| enter(&clients, &format!("192.0.2.{n}")))
            .collect();
        let many: Vec<_> = (0..100)
            .map(|n| session(&clients, &format!("198.51.{n}.1"), 9))
            .collect();
        assert!(is_open(&friend));
        assert_eq!(left(&waiting), 3);
        assert_eq!(left(&many), 16);
        many[0].ended().await;
        assert!(is_open(&enter(&clients, "192.0.2.9")));
    }

    #[test]
    fn many_accounts_do_not_replace_others() {
        let clients = Arc::new(Clients::new(20, 20));
        // The oldest ones, and only a few.
        let honest: Vec<_> = (1..4).map(|n| session(&clients, "192.0.2.1", n)).collect();
        let many: Vec<_> = (0..100)
            .map(|n| session(&clients, "198.51.100.1", 100 + n))
            .collect();
        assert_eq!(left(&honest), 3);
        assert!(left(&many) >= 13);
    }

    #[test]
    fn a_connection_can_change_its_account() {
        let clients = Arc::new(Clients::new(20, 20));
        let entry = session(&clients, "192.0.2.1", 1);
        let client = Client::new(entry.clone());
        client.has_session([1; 16]);
        client.has_session([2; 16]);
        assert_eq!(clients.open().accounts.count, 1);
        clients.open().end(entry.id);
        client.has_session([3; 16]);
        assert_eq!(clients.open().accounts.count, 0);
    }
}
