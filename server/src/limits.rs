use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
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

/// Memory for requests that are not complete yet. Everyone can use a quarter of
/// what is free, so a few clients cannot use up all of it. What everyone needs
/// for ordinary requests is always there, even if many clients work together.
pub(crate) struct Memory<K> {
    size: usize,
    guaranteed: usize,
    used: Mutex<HashMap<K, usize>>,
}

/// The part of one request.
pub(crate) struct Share<K: Copy + Eq + Hash> {
    memory: Arc<Memory<K>>,
    key: K,
    length: usize,
}

impl<K: Copy + Eq + Hash> Memory<K> {
    pub fn new(size: usize, guaranteed: usize) -> Arc<Self> {
        Arc::new(Memory {
            size,
            guaranteed,
            used: Mutex::default(),
        })
    }

    pub fn enter(self: &Arc<Self>, key: K) -> Share<K> {
        Share {
            memory: self.clone(),
            key,
            length: 0,
        }
    }
}

impl<K: Copy + Eq + Hash> Share<K> {
    pub fn grow(&mut self, length: usize) -> bool {
        let more = length.saturating_sub(self.length);
        let used = &self.memory.used;
        let mut used = used.lock().unwrap_or_else(PoisonError::into_inner);
        let free = self.memory.size.saturating_sub(used.values().sum());
        let own = used.get(&self.key).copied().unwrap_or(0) + more;
        if own > self.memory.guaranteed.max(free / 4) {
            return false;
        }
        used.insert(self.key, own);
        self.length += more;
        true
    }
}

impl<K: Copy + Eq + Hash> Drop for Share<K> {
    fn drop(&mut self) {
        let used = &self.memory.used;
        let mut used = used.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(own) = used.get_mut(&self.key) {
            *own = own.saturating_sub(self.length);
            if *own == 0 {
                used.remove(&self.key);
            }
        }
    }
}

/// Remembers things for a while, until the server is restarted.
pub(crate) struct Known<K> {
    lifetime: Duration,
    capacity: usize,
    entries: Mutex<HashMap<K, Instant>>,
}

impl<K: Eq + Hash> Known<K> {
    pub fn new(lifetime: Duration, capacity: usize) -> Self {
        Known {
            lifetime,
            capacity,
            entries: Mutex::default(),
        }
    }

    pub fn insert(&self, key: K) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= self.capacity {
            entries.retain(|_, time| time.elapsed() < self.lifetime);
        }
        if entries.len() < self.capacity || entries.contains_key(&key) {
            entries.insert(key, Instant::now());
        }
    }

    pub fn contains(&self, key: &K) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let time = entries.get(key);
        time.is_some_and(|time| time.elapsed() < self.lifetime)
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
    fn known_entries_expire() {
        let known = Known::new(Duration::from_millis(50), 1);
        known.insert(1);
        known.insert(2);
        assert!(known.contains(&1) && !known.contains(&2));
        std::thread::sleep(Duration::from_millis(60));
        assert!(!known.contains(&1));
        known.insert(2);
        assert!(known.contains(&2));
    }

    #[test]
    fn nobody_uses_all_the_memory() {
        let memory = Memory::new(1000, 5);
        let mut shares: Vec<_> = (0..200).map(|client| memory.enter(client)).collect();
        // Everyone takes as much as they get.
        for share in &mut shares {
            while share.grow(share.length + 1) {}
        }
        assert!(shares.iter().all(|share| share.length > 0));
        assert!(memory.enter(1000).grow(5) && !memory.enter(1000).grow(6));
        // More requests of one client do not help.
        let mut more = memory.enter(0);
        assert!(!more.grow(200));
        drop((shares, more));
        assert!(memory.used.lock().unwrap().is_empty());
        assert!(memory.enter(0).grow(250) && !memory.enter(0).grow(251));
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
