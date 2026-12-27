//! Memory for requests and answers that a client has not sent or taken
//! completely yet. When it is full, whoever has the most loses some of it, so
//! that everyone else can go on.

use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Counts for each account and for each site. Someone with many accounts is
/// found by the site, and someone at many sites by the account.
pub(crate) struct Memory<K> {
    size: usize,
    used: Mutex<Used<K>>,
}

struct Used<K> {
    total: usize,
    next: u64,
    parts: HashMap<u64, Part<K>>,
    accounts: Groups<K>,
    sites: Groups<IpAddr>,
    /// What the accounts have at each site.
    by_site: HashMap<IpAddr, Groups<K>>,
}

struct Part<K> {
    account: K,
    site: IpAddr,
    length: usize,
    /// Ends the request.
    end: Box<dyn Fn() + Send + Sync>,
}

struct Groups<K> {
    by_key: HashMap<K, Group>,
    order: BTreeSet<(usize, K)>,
}

#[derive(Default)]
struct Group {
    total: usize,
    /// Lengths and ids.
    parts: BTreeSet<(usize, u64)>,
}

impl<K> Default for Groups<K> {
    fn default() -> Self {
        Groups {
            by_key: HashMap::new(),
            order: BTreeSet::new(),
        }
    }
}

impl<K: Copy + Hash + Ord> Groups<K> {
    fn change(&mut self, key: K, id: u64, old: usize, new: usize) {
        let group = self.by_key.entry(key).or_default();
        self.order.remove(&(group.total, key));
        group.parts.remove(&(old, id));
        group.total = group.total - old + new;
        if new > 0 {
            group.parts.insert((new, id));
        }
        if group.total > 0 {
            self.order.insert((group.total, key));
        } else {
            self.by_key.remove(&key);
        }
    }

    fn total(&self, key: &K) -> usize {
        self.by_key.get(key).map_or(0, |group| group.total)
    }

    /// Who has the most, and how much that is.
    fn most(&self) -> Option<(usize, K)> {
        self.order.last().copied()
    }

    fn largest_part(&self, key: &K) -> Option<u64> {
        let (_, id) = self.by_key.get(key)?.parts.last()?;
        Some(*id)
    }
}

/// The part of one request.
pub(crate) struct Share<K: Copy + Hash + Ord> {
    memory: Arc<Memory<K>>,
    id: u64,
}

impl<K: Copy + Hash + Ord> Memory<K> {
    pub fn new(size: usize) -> Arc<Self> {
        Arc::new(Memory {
            size,
            used: Mutex::new(Used {
                total: 0,
                next: 0,
                parts: HashMap::new(),
                accounts: Groups::default(),
                sites: Groups::default(),
                by_site: HashMap::new(),
            }),
        })
    }

    fn used(&self) -> MutexGuard<'_, Used<K>> {
        self.used.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `end` has to stop the request, and is called at most once.
    pub fn enter(
        self: &Arc<Self>,
        account: K,
        site: IpAddr,
        end: impl Fn() + Send + Sync + 'static,
    ) -> Share<K> {
        let mut used = self.used();
        let id = used.next;
        used.next += 1;
        let part = Part {
            account,
            site,
            length: 0,
            end: Box::new(end),
        };
        used.parts.insert(id, part);
        Share {
            memory: self.clone(),
            id,
        }
    }
}

impl<K: Copy + Hash + Ord> Used<K> {
    /// Returns false if there is no such part anymore.
    fn set(&mut self, id: u64, length: usize) -> bool {
        let Some(part) = self.parts.get_mut(&id) else {
            return false;
        };
        let (account, site) = (part.account, part.site);
        let old = std::mem::replace(&mut part.length, length);
        self.total = self.total - old + length;
        self.accounts.change(account, id, old, length);
        self.sites.change(site, id, old, length);
        let accounts = self.by_site.entry(site).or_default();
        accounts.change(account, id, old, length);
        if accounts.by_key.is_empty() {
            self.by_site.remove(&site);
        }
        true
    }

    fn remove(&mut self, id: u64) -> Option<Part<K>> {
        self.set(id, 0);
        self.parts.remove(&id)
    }

    /// The request that has to end before an account at a site gets more.
    /// `own` is what the account has then, and `at_site` what the site has.
    fn dispensable(&self, site: &IpAddr, own: usize, at_site: usize) -> Option<u64> {
        let (most, account) = self.accounts.most()?;
        let (most_at_site, other) = self.sites.most()?;
        if most.max(most_at_site) > own.max(at_site) {
            if most >= most_at_site {
                return self.accounts.largest_part(&account);
            }
            let accounts = self.by_site.get(&other)?;
            return accounts.largest_part(&accounts.most()?.1);
        }
        // Nobody else has more than this site, so its accounts have to share.
        let accounts = self.by_site.get(site)?;
        let (most, account) = accounts.most()?;
        if most > own {
            accounts.largest_part(&account)
        } else {
            None
        }
    }
}

impl<K: Copy + Hash + Ord> Share<K> {
    /// Makes room for `length` bytes in total. No account can use more than a
    /// quarter.
    pub fn grow(&mut self, length: usize) -> bool {
        let size = self.memory.size;
        let mut used = self.memory.used();
        loop {
            let Some(part) = used.parts.get(&self.id) else {
                return false;
            };
            if length <= part.length {
                return true;
            }
            let more = length - part.length;
            let own = used.accounts.total(&part.account) + more;
            if own > size / 4 {
                return false;
            }
            if used.total + more <= size {
                return used.set(self.id, length);
            }
            let site = part.site;
            let at_site = used.sites.total(&site) + more;
            let Some(other) = used.dispensable(&site, own, at_site) else {
                return false;
            };
            if let Some(part) = used.remove(other) {
                (part.end)();
            }
        }
    }
}

impl<K: Copy + Hash + Ord> Drop for Share<K> {
    fn drop(&mut self) {
        self.memory.used().remove(self.id);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct Test {
        memory: Arc<Memory<usize>>,
        ended: Arc<AtomicUsize>,
    }

    impl Test {
        fn new() -> Self {
            Test {
                memory: Memory::new(1000),
                ended: Arc::default(),
            }
        }

        fn enter(&self, account: usize, site: usize) -> Share<usize> {
            let ended = self.ended.clone();
            let site = IpAddr::from([10, 0, (site / 256) as u8, (site % 256) as u8]);
            self.memory.enter(account, site, move || {
                ended.fetch_add(1, Ordering::Relaxed);
            })
        }

        fn ended(&self) -> usize {
            self.ended.load(Ordering::Relaxed)
        }

        fn is_empty(&self) -> bool {
            let used = self.memory.used();
            used.total == 0
                && used.parts.is_empty()
                && used.accounts.order.is_empty()
                && used.sites.by_key.is_empty()
                && used.by_site.is_empty()
        }
    }

    #[test]
    fn nobody_uses_all_the_memory() {
        // At one site, or each at their own.
        for spread in [0, 1] {
            let test = Test::new();
            let enter = |account: usize| test.enter(account, account * spread);
            let mut alone = enter(1);
            assert!(alone.grow(250) && !alone.grow(251) && !enter(1).grow(1));
            // Many work together and take as much as they get.
            let mut greedy: Vec<_> = (2..5).map(enter).collect();
            assert!(greedy.iter_mut().all(|share| share.grow(250)));
            assert_eq!(test.memory.used().total, 1000);
            // Others get the same as each of them.
            let mut small = enter(9);
            assert!(small.grow(200));
            assert_eq!(test.ended(), 1);
            let mut more: Vec<_> = (10..30).map(enter).collect();
            assert!(more.iter_mut().all(|share| share.grow(40)));
            assert!(test.memory.used().total <= 1000);
            // Whoever was ended gets nothing, and the largest cannot grow.
            assert!(!greedy.iter_mut().any(|share| share.grow(251)));
            drop((alone, greedy, small, more));
            assert!(test.is_empty());
        }
    }

    #[test]
    fn many_accounts_are_no_advantage() {
        let test = Test::new();
        let mut many: Vec<_> = (100..200).map(|account| test.enter(account, 1)).collect();
        assert!(many.iter_mut().all(|share| share.grow(10)));
        // Much more than each of them has.
        let mut honest = test.enter(1, 2);
        assert!(honest.grow(200));
        assert_eq!(test.ended(), 20);
        // They only take it from each other.
        let mut more: Vec<_> = (200..300).map(|account| test.enter(account, 1)).collect();
        for share in &mut more {
            share.grow(10);
        }
        assert!(honest.grow(201));
        drop((many, honest, more));
        assert!(test.is_empty());
    }

    #[test]
    fn many_sites_are_no_advantage() {
        let test = Test::new();
        let mut many: Vec<_> = (0..200).map(|n| test.enter(n % 4, 100 + n)).collect();
        assert!(many.iter_mut().all(|share| share.grow(5)));
        let mut honest = test.enter(9, 1);
        assert!(honest.grow(150));
        assert_eq!(test.ended(), 30);
        assert!(!many.iter_mut().any(|share| share.grow(200)));
        assert!(honest.grow(151));
    }
}
