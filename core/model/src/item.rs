use std::collections::BTreeMap;

use vault_crypto::{ItemRef, SealedItem, VaultKey};
use vault_state::cbor::{Value, record};

use crate::padding::{MAX_ITEM, pad, unpad};
use crate::{Clock, ClockSource, Error};

/// Number of older writes kept per field.
pub const HISTORY: usize = 20;

fn is_written_once(name: &str) -> bool {
    name.starts_with("passkey.")
}

/// Drops the writes that do not count. The result only depends on the set of
/// writes, not on their order of arrival.
fn limit(name: &str, writes: &mut BTreeMap<Clock, Value>) {
    if is_written_once(name) {
        let first = |removed: bool| {
            let mut writes = writes.iter();
            writes
                .find(|(_, value)| (**value == Value::Null) == removed)
                .map(|(clock, _)| *clock)
        };
        let (written, removed) = (first(false), first(true));
        writes.retain(|clock, _| {
            Some(*clock) == removed
                || Some(*clock) == written && removed.is_none_or(|removed| *clock < removed)
        });
    }
    while writes.len() > HISTORY + 1 {
        writes.pop_first();
    }
}

/// An item as a set of writes per field. Merging is a set union, so all
/// devices converge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Item {
    fields: BTreeMap<String, BTreeMap<Clock, Value>>,
}

impl Item {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        let (_, value) = self.fields.get(name)?.last_key_value()?;
        (*value != Value::Null).then_some(value)
    }

    pub fn text(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Value::Text(text)) => Some(text),
            _ => None,
        }
    }

    /// Current fields in the order of their names.
    pub fn fields(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.fields
            .keys()
            .filter_map(|name| Some((name.as_str(), self.get(name)?)))
    }

    /// Names of all fields, also of those that were removed.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.fields.keys().map(String::as_str)
    }

    /// Older values of a field, newest first.
    pub fn history(&self, name: &str) -> impl Iterator<Item = (&Clock, &Value)> {
        self.fields
            .get(name)
            .into_iter()
            .flat_map(|writes| writes.iter().rev().skip(1))
            .filter(|(_, value)| **value != Value::Null)
    }

    /// Writes a field. `clock` has to come from a source that observed this
    /// item.
    pub fn set(&mut self, name: &str, value: Value, clock: Clock) -> Result<(), Error> {
        if is_written_once(name) && value != Value::Null && self.fields.contains_key(name) {
            return Err(Error::PasskeyExists);
        }
        let latest = self.fields.get(name).and_then(|w| w.keys().next_back());
        if latest.is_some_and(|latest| *latest >= clock) {
            return Err(Error::Clock);
        }
        self.insert(name, clock, value);
        Ok(())
    }

    pub fn remove(&mut self, name: &str, clock: Clock) -> Result<(), Error> {
        if self.get(name).is_none() {
            return Ok(());
        }
        self.set(name, Value::Null, clock)
    }

    /// Gives writes of a field that are too far ahead of the local time a new
    /// clock. Nobody could replace them otherwise.
    pub fn repair_clocks(
        &mut self,
        name: &str,
        source: &mut ClockSource,
        now_millis: u64,
    ) -> Result<(), Error> {
        let Some(writes) = self.fields.get_mut(name) else {
            return Ok(());
        };
        let wrong: Vec<Clock> = writes
            .keys()
            .filter(|clock| !clock.is_plausible(now_millis))
            .copied()
            .collect();
        for clock in wrong {
            if let Some(value) = writes.remove(&clock) {
                writes.insert(source.tick(now_millis)?, value);
            }
        }
        Ok(())
    }

    /// Also applies the rules for the writes of each field, whoever made them.
    pub fn merge(&mut self, other: &Item) {
        for (name, writes) in &other.fields {
            for (clock, value) in writes {
                self.insert(name, *clock, value.clone());
            }
        }
    }

    fn insert(&mut self, name: &str, clock: Clock, value: Value) {
        let writes = self.fields.entry(name.to_owned()).or_default();
        match writes.get(&clock) {
            Some(existing) if existing.encode() >= value.encode() => {}
            _ => {
                writes.insert(clock, value);
            }
        }
        limit(name, writes);
    }

    /// Removes all writes that are also in `other`.
    pub fn without(mut self, other: &Item) -> Item {
        for (name, writes) in &mut self.fields {
            if let Some(known) = other.fields.get(name) {
                writes.retain(|clock, value| known.get(clock) != Some(value));
            }
        }
        self.fields.retain(|_, writes| !writes.is_empty());
        self
    }

    /// Only the fields whose names start with `prefix`.
    pub fn with_prefix(&self, prefix: &str) -> Item {
        let mut item = self.clone();
        item.fields.retain(|name, _| name.starts_with(prefix));
        item
    }

    /// Only the current value of each field.
    pub fn without_history(mut self) -> Item {
        for writes in self.fields.values_mut() {
            while writes.len() > 1 {
                writes.pop_first();
            }
        }
        self
    }

    /// Time of the newest write of any field, in milliseconds.
    pub fn last_write(&self) -> Option<u64> {
        let clocks = self.fields.values().flat_map(BTreeMap::keys);
        clocks.map(|clock| clock.millis).max()
    }

    /// Writes one field again, so that this counts as the newest change. An
    /// item without a field that can change gets an empty title.
    pub fn touch(&mut self, clock: Clock) -> Result<(), Error> {
        let mut fields = self.fields().filter(|(name, _)| !is_written_once(name));
        let (name, value) = match fields.next() {
            Some((name, value)) => (name.to_owned(), value.clone()),
            None => ("title".to_owned(), Value::Text(String::new())),
        };
        drop(fields);
        self.set(&name, value, clock)
    }

    pub fn observe(&self, source: &mut ClockSource, now_millis: u64) {
        self.fields
            .values()
            .flat_map(BTreeMap::keys)
            .for_each(|clock| source.observe(clock, now_millis));
    }

    pub fn encode(&self) -> Vec<u8> {
        let fields = self.fields.iter().map(|(name, writes)| {
            let writes = writes.iter().map(|(clock, value)| {
                record([
                    Value::Uint(clock.millis),
                    Value::Uint(clock.counter),
                    Value::Bytes(clock.device_id.to_vec()),
                    value.clone(),
                ])
            });
            record([Value::Text(name.clone()), Value::Array(writes.collect())])
        });
        record([Value::Uint(1), Value::Array(fields.collect())]).encode()
    }

    pub fn decode(input: &[u8]) -> Result<Item, Error> {
        let [version, entries] = Value::decode(input)?.fields()?;
        if version.uint()? != 1 {
            return Err(vault_state::Error::Version.into());
        }
        let mut fields = BTreeMap::new();
        for entry in entries.array()? {
            let [name, entries] = entry.fields()?;
            let Value::Text(name) = name else {
                return Err(Error::InvalidItem);
            };
            let mut writes = BTreeMap::new();
            for entry in entries.array()? {
                let [millis, counter, device_id, value] = entry.fields()?;
                let clock = Clock {
                    millis: millis.uint()?,
                    counter: counter.uint()?,
                    device_id: device_id.fixed()?,
                }
                .check()?;
                if writes
                    .last_key_value()
                    .is_some_and(|(last, _)| *last >= clock)
                {
                    return Err(Error::InvalidItem);
                }
                writes.insert(clock, value);
            }
            let sorted = fields.last_key_value().is_none_or(|(last, _)| *last < name);
            if !sorted || writes.is_empty() || writes.len() > HISTORY + 1 {
                return Err(Error::InvalidItem);
            }
            limit(&name, &mut writes);
            fields.insert(name, writes);
        }
        Ok(Item { fields })
    }

    pub fn seal(&self, vault_key: &VaultKey, position: &ItemRef) -> Result<SealedItem, Error> {
        let encoded = zeroize::Zeroizing::new(self.encode());
        let padded = pad(&encoded, MAX_ITEM)?;
        Ok(SealedItem::seal(vault_key, position, &padded)?)
    }

    pub fn open(
        sealed: &SealedItem,
        vault_key: &VaultKey,
        position: &ItemRef,
    ) -> Result<Item, Error> {
        let padded = sealed.open(vault_key, position)?;
        Item::decode(unpad(&padded, MAX_ITEM)?)
    }
}
