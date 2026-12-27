use std::collections::{BTreeSet, HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How many requests of each user or address are open at the moment.
pub(crate) struct Waiting<K>(Mutex<HashMap<K, usize>>);

pub(crate) struct WaitingGuard<K: Eq + Hash> {
    waiting: Arc<Waiting<K>>,
    key: K,
}

impl<K> Default for Waiting<K> {
    fn default() -> Self {
        Waiting(Mutex::default())
    }
}

impl<K: Copy + Eq + Hash> Waiting<K> {
    pub fn enter(self: &Arc<Self>, key: K, limit: usize) -> Option<WaitingGuard<K>> {
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(key).or_insert(0);
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(WaitingGuard {
            waiting: self.clone(),
            key,
        })
    }
}

impl<K: Eq + Hash> Drop for WaitingGuard<K> {
    fn drop(&mut self) {
        let mut counts = self
            .waiting
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

/// Remembers from where people have logged in, until the server is restarted.
/// Those who do it often do not take the place of others.
pub(crate) struct Known {
    lifetime: Duration,
    capacity: usize,
    places_each: usize,
    entries: Mutex<KnownEntries>,
}

#[derive(Default)]
struct KnownEntries {
    /// The newest place is last.
    by_name: HashMap<String, VecDeque<(Instant, IpAddr)>>,
    order: BTreeSet<(Instant, String)>,
}

impl Known {
    pub fn new(lifetime: Duration, capacity: usize, places_each: usize) -> Self {
        Known {
            lifetime,
            capacity,
            places_each,
            entries: Mutex::default(),
        }
    }

    pub fn insert(&self, name: String, place: IpAddr) {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entries = &mut *entries;
        let places = entries.by_name.entry(name.clone()).or_default();
        if let Some((time, _)) = places.back() {
            entries.order.remove(&(*time, name.clone()));
        }
        places.retain(|(_, other)| *other != place);
        if places.len() >= self.places_each {
            places.pop_front();
        }
        places.push_back((now, place));
        entries.order.insert((now, name));
        if entries.by_name.len() > self.capacity
            && let Some((_, oldest)) = entries.order.pop_first()
        {
            entries.by_name.remove(&oldest);
        }
    }

    pub fn contains(&self, name: &str, place: IpAddr) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let places = entries.by_name.get(name).into_iter().flatten();
        let mut found = places.filter(|(_, other)| *other == place);
        found.any(|(time, _)| time.elapsed() < self.lifetime)
    }
}

/// Short-lived entries that can be taken once.
pub(crate) struct Pending<K, V> {
    lifetime: Duration,
    capacity: usize,
    entries: Mutex<Entries<K, V>>,
}

struct Entries<K, V> {
    by_key: HashMap<K, (Instant, V)>,
    /// Oldest first. Also has those that were taken.
    order: VecDeque<(Instant, K)>,
}

impl<K: Clone + Eq + Hash, V> Pending<K, V> {
    pub fn new(lifetime: Duration, capacity: usize) -> Self {
        Pending {
            lifetime,
            capacity,
            entries: Mutex::new(Entries {
                by_key: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    /// Drops the oldest entry if there are too many. Refusing new ones would let
    /// a few clients block everyone else for the whole lifetime.
    pub fn insert(&self, key: K, value: V) {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some((created, _)) = entries.order.front() {
            if now - *created < self.lifetime && entries.by_key.len() < self.capacity {
                break;
            }
            if let Some((created, oldest)) = entries.order.pop_front()
                && entries.by_key.get(&oldest).is_some_and(|e| e.0 == created)
            {
                entries.by_key.remove(&oldest);
            }
        }
        entries.order.push_back((now, key.clone()));
        entries.by_key.insert(key, (now, value));
    }

    pub fn take(&self, key: &K) -> Option<V> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let (created, value) = entries.by_key.remove(key)?;
        (created.elapsed() < self.lifetime).then_some(value)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn waiting_requests_are_limited_per_user() {
        let waiting = Arc::new(Waiting::default());
        let first = waiting.enter([1; 16], 1);
        assert!(first.is_some());
        assert!(waiting.enter([1; 16], 1).is_none());
        assert!(waiting.enter([2; 16], 1).is_some());
        drop(first);
        assert!(waiting.enter([1; 16], 1).is_some());
        assert!(waiting.0.lock().unwrap().is_empty());
    }

    #[test]
    fn known_places_expire() {
        let place = |last: u8| IpAddr::from([192, 0, 2, last]);
        let known = Known::new(Duration::from_millis(50), 2, 2);
        known.insert("ada".into(), place(1));
        // Someone else from everywhere.
        for last in 0..100 {
            known.insert("eve".into(), place(last));
        }
        assert!(known.contains("ada", place(1)) && !known.contains("ada", place(2)));
        assert!(known.contains("eve", place(98)) && !known.contains("eve", place(97)));
        // The oldest person has to go, not the new one.
        known.insert("ben".into(), place(1));
        assert!(!known.contains("ada", place(1)) && known.contains("ben", place(1)));
        std::thread::sleep(Duration::from_millis(60));
        assert!(!known.contains("ben", place(1)));
        let entries = known.entries.lock().unwrap();
        assert_eq!((entries.by_name.len(), entries.order.len()), (2, 2));
    }

    #[test]
    fn pending_entries_are_taken_once_and_expire() {
        let pending = Pending::new(Duration::from_millis(50), 1);
        pending.insert(1, "x");
        assert_eq!(pending.take(&1), Some("x"));
        assert_eq!(pending.take(&1), None);
        pending.insert(2, "y");
        pending.insert(3, "z");
        assert_eq!(pending.take(&2), None);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(pending.take(&3), None);
    }
}
