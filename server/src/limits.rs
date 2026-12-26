use std::collections::HashMap;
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

/// Short-lived entries that can be taken once.
pub(crate) struct Pending<K, V> {
    lifetime: Duration,
    capacity: usize,
    entries: Mutex<HashMap<K, (Instant, V)>>,
}

impl<K: Clone + Eq + Hash, V> Pending<K, V> {
    pub fn new(lifetime: Duration, capacity: usize) -> Self {
        Pending {
            lifetime,
            capacity,
            entries: Mutex::default(),
        }
    }

    /// Drops the oldest entry if there are too many. Refusing new ones would let
    /// a few clients block everyone else for the whole lifetime.
    pub fn insert(&self, key: K, value: V) {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, (created, _)| now - *created < self.lifetime);
        if entries.len() >= self.capacity {
            let oldest = entries.iter().min_by_key(|(_, (created, _))| *created);
            if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
                entries.remove(&oldest);
            }
        }
        entries.insert(key, (now, value));
    }

    pub fn take(&self, key: &K) -> Option<V> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let (created, value) = entries.remove(key)?;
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
