use std::collections::{BTreeSet, HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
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

/// Memory for requests and answers that a client has not sent or taken
/// completely yet. When it is full, whoever has the most loses some of it, so
/// that everyone else can go on.
pub(crate) struct Memory<K> {
    size: usize,
    used: Mutex<Used<K>>,
}

struct Used<K> {
    total: usize,
    next: u64,
    holders: HashMap<K, Holder>,
    /// By what they have.
    order: BTreeSet<(usize, K)>,
}

#[derive(Default)]
struct Holder {
    total: usize,
    shares: HashMap<u64, Part>,
}

struct Part {
    length: usize,
    /// Ends the request.
    end: Box<dyn Fn() + Send + Sync>,
}

/// The part of one request.
pub(crate) struct Share<K: Copy + Hash + Ord> {
    memory: Arc<Memory<K>>,
    key: K,
    id: u64,
}

impl<K: Copy + Hash + Ord> Memory<K> {
    pub fn new(size: usize) -> Arc<Self> {
        Arc::new(Memory {
            size,
            used: Mutex::new(Used {
                total: 0,
                next: 0,
                holders: HashMap::new(),
                order: BTreeSet::new(),
            }),
        })
    }

    fn used(&self) -> MutexGuard<'_, Used<K>> {
        self.used.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `end` has to stop the request, and is called at most once.
    pub fn enter(self: &Arc<Self>, key: K, end: impl Fn() + Send + Sync + 'static) -> Share<K> {
        let mut used = self.used();
        let id = used.next;
        used.next += 1;
        let part = Part {
            length: 0,
            end: Box::new(end),
        };
        let holder = used.holders.entry(key).or_default();
        holder.shares.insert(id, part);
        Share {
            memory: self.clone(),
            key,
            id,
        }
    }
}

impl<K: Copy + Hash + Ord> Used<K> {
    /// Returns false if there is no such part anymore.
    fn set(&mut self, key: K, id: u64, length: usize) -> bool {
        let Some(holder) = self.holders.get_mut(&key) else {
            return false;
        };
        let Some(part) = holder.shares.get_mut(&id) else {
            return false;
        };
        self.order.remove(&(holder.total, key));
        self.total = self.total - part.length + length;
        holder.total = holder.total - part.length + length;
        part.length = length;
        if holder.total > 0 {
            self.order.insert((holder.total, key));
        }
        true
    }

    fn remove(&mut self, key: K, id: u64) -> Option<Part> {
        self.set(key, id, 0);
        let holder = self.holders.get_mut(&key)?;
        let part = holder.shares.remove(&id);
        if holder.shares.is_empty() {
            self.holders.remove(&key);
        }
        part
    }

    /// Ends the largest request of whoever has the most, if that is more than
    /// `own`.
    fn make_room(&mut self, own: usize) -> bool {
        let Some((total, key)) = self.order.last().copied() else {
            return false;
        };
        let shares = self.holders.get(&key).map(|holder| &holder.shares);
        let largest = shares.and_then(|s| s.iter().max_by_key(|(_, part)| part.length));
        let Some(id) = largest.map(|(id, _)| *id) else {
            return false;
        };
        if total <= own {
            return false;
        }
        if let Some(part) = self.remove(key, id) {
            (part.end)();
        }
        true
    }
}

impl<K: Copy + Hash + Ord> Share<K> {
    /// Makes room for `length` bytes in total. Nobody can use more than a
    /// quarter.
    pub fn grow(&mut self, length: usize) -> bool {
        let size = self.memory.size;
        let mut used = self.memory.used();
        let Some(holder) = used.holders.get(&self.key) else {
            return false;
        };
        let Some(part) = holder.shares.get(&self.id) else {
            return false;
        };
        if length <= part.length {
            return true;
        }
        let more = length - part.length;
        let own = holder.total + more;
        if own > size / 4 {
            return false;
        }
        while used.total + more > size {
            if !used.make_room(own) {
                return false;
            }
        }
        used.set(self.key, self.id, length)
    }
}

impl<K: Copy + Hash + Ord> Drop for Share<K> {
    fn drop(&mut self) {
        self.memory.used().remove(self.key, self.id);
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
    use std::sync::atomic::{AtomicUsize, Ordering};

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
    fn nobody_uses_all_the_memory() {
        let memory = Memory::new(1000);
        let ended = Arc::new(AtomicUsize::new(0));
        let enter = |key: usize| {
            let ended = ended.clone();
            memory.enter(key, move || {
                ended.fetch_add(1, Ordering::Relaxed);
            })
        };
        let mut alone = enter(1);
        assert!(alone.grow(250) && !alone.grow(251) && !enter(1).grow(1));
        // Many work together and take as much as they get.
        let mut greedy: Vec<_> = (2..5).map(enter).collect();
        assert!(greedy.iter_mut().all(|share| share.grow(250)));
        assert_eq!(memory.used().total, 1000);
        // Others get the same as each of them.
        let mut small = enter(9);
        assert!(small.grow(200));
        assert_eq!(ended.load(Ordering::Relaxed), 1);
        let mut more: Vec<_> = (10..30).map(enter).collect();
        assert!(more.iter_mut().all(|share| share.grow(40)));
        assert!(memory.used().total <= 1000);
        // Whoever was ended gets nothing, and the largest cannot grow.
        assert!(!greedy.iter_mut().any(|share| share.grow(251)));
        drop((alone, greedy, small, more));
        let used = memory.used();
        assert!(used.total == 0 && used.holders.is_empty() && used.order.is_empty());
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
