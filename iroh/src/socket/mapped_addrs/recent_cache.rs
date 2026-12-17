//! A bounded cache of recently received mapped addresses.

use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
};

use iroh_base::{CustomAddr, EndpointId, RelayUrl};

use super::{CustomMappedAddr, MappedAddrHandle, RelayMappedAddr};

/// Maximum number of entries per group in a [`RecentCache`].
///
/// A relay or custom transport forging source addresses can only evict entries of its
/// own group.
pub(crate) const MAX_RECENT_PER_GROUP: usize = 1024;

/// Maximum number of groups in a [`RecentCache`].
pub(crate) const MAX_RECENT_GROUPS: usize = 64;

/// Handles of recently received mapped addresses, bounded per group.
///
/// Groups are evicted least recently used first, and entries within a group oldest first.
#[derive(Debug)]
pub(crate) struct RecentCache<G, K: Eq + Hash, V: Eq + Hash> {
    groups: HashMap<G, Group<K, V>>,
    /// Counter incremented on every [`RecentCache::insert`].
    tick: u64,
}

impl<G, K: Eq + Hash, V: Eq + Hash> Default for RecentCache<G, K, V> {
    fn default() -> Self {
        Self {
            groups: Default::default(),
            tick: 0,
        }
    }
}

impl<G, K, V> RecentCache<G, K, V>
where
    G: Eq + Hash + Clone,
    K: Eq + Hash + Clone,
    V: Eq + Hash + Copy,
{
    /// Keeps `handle` alive in `group`, evicting older entries past the bounds.
    pub(crate) fn insert(&mut self, group: &G, handle: MappedAddrHandle<K, V>) {
        self.tick += 1;
        if !self.groups.contains_key(group) && self.groups.len() >= MAX_RECENT_GROUPS {
            self.evict_group();
        }
        let tick = self.tick;
        let entries = self.groups.entry(group.clone()).or_default();
        entries.last_used = tick;
        entries.insert(handle);
    }

    /// Returns the number of entries.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.groups.values().map(|group| group.live.len()).sum()
    }

    fn evict_group(&mut self) {
        let oldest = self
            .groups
            .iter()
            .min_by_key(|(_, group)| group.last_used)
            .map(|(key, _)| key.clone());
        if let Some(oldest) = oldest {
            self.groups.remove(&oldest);
        }
    }
}

/// Recently received relay and custom transport mapped addresses.
#[derive(Debug, Default)]
pub(crate) struct RecentAddrs {
    /// Relay entries, grouped by relay.
    pub(crate) relay: RecentCache<RelayUrl, (RelayUrl, EndpointId), RelayMappedAddr>,
    /// Custom transport entries, grouped by transport ID.
    pub(crate) custom: RecentCache<u64, CustomAddr, CustomMappedAddr>,
}

#[derive(Debug)]
struct Group<K: Eq + Hash, V: Eq + Hash> {
    /// Handles with the sequence number they were pushed with, oldest first.
    ///
    /// Records whose sequence number differs from the one in `live` are stale and skipped.
    records: VecDeque<(MappedAddrHandle<K, V>, u64)>,
    /// The sequence number of each key's live record.
    live: HashMap<K, u64>,
    /// The sequence number of the most recently pushed record.
    pushed: u64,
    /// The [`RecentCache::tick`] at which this group last received an entry.
    last_used: u64,
}

impl<K: Eq + Hash, V: Eq + Hash> Default for Group<K, V> {
    fn default() -> Self {
        Self {
            records: Default::default(),
            live: Default::default(),
            pushed: 0,
            last_used: 0,
        }
    }
}

impl<K, V> Group<K, V>
where
    K: Eq + Hash + Clone,
    V: Eq + Hash + Copy,
{
    fn insert(&mut self, handle: MappedAddrHandle<K, V>) {
        if let Some(seq) = self.live.get(handle.key()) {
            // An entry is refreshed only past the midpoint, so most datagrams add no record.
            if self.pushed - seq <= MAX_RECENT_PER_GROUP as u64 / 2 {
                return;
            }
        }
        self.pushed += 1;
        self.live.insert(handle.key().clone(), self.pushed);
        self.records.push_back((handle, self.pushed));
        while self.live.len() > MAX_RECENT_PER_GROUP {
            let Some((handle, seq)) = self.records.pop_front() else {
                break;
            };
            if self.live.get(handle.key()) == Some(&seq) {
                self.live.remove(handle.key());
            }
        }
        if self.records.len() > 2 * MAX_RECENT_PER_GROUP {
            let live = &self.live;
            self.records
                .retain(|(handle, seq)| live.get(handle.key()) == Some(seq));
        }
    }
}

#[cfg(test)]
mod tests {
    use iroh_base::SecretKey;

    use super::*;
    use crate::socket::mapped_addrs::AddrMap;

    type RelayMap = AddrMap<(RelayUrl, EndpointId), RelayMappedAddr>;

    fn relay_url(n: u16) -> RelayUrl {
        format!("https://relay{n}.example").parse().unwrap()
    }

    fn endpoint_id(n: u32) -> EndpointId {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&n.to_le_bytes());
        SecretKey::from_bytes(&bytes).public()
    }

    fn insert(
        cache: &mut RecentCache<RelayUrl, (RelayUrl, EndpointId), RelayMappedAddr>,
        map: &RelayMap,
        url: &RelayUrl,
        n: u32,
    ) {
        let handle = map.get(&(url.clone(), endpoint_id(n))).unwrap();
        cache.insert(url, handle);
    }

    fn map_addr(map: &RelayMap, url: &RelayUrl, n: u32) -> RelayMappedAddr {
        map.get(&(url.clone(), endpoint_id(n))).unwrap().addr()
    }

    #[test]
    fn test_group_bound() {
        let map = RelayMap::default();
        let mut cache = RecentCache::default();
        let url = relay_url(0);
        let first = map_addr(&map, &url, 0);
        for n in 0..(3 * MAX_RECENT_PER_GROUP as u32) {
            insert(&mut cache, &map, &url, n);
        }
        assert_eq!(cache.len(), MAX_RECENT_PER_GROUP);
        assert_eq!(map.len(), MAX_RECENT_PER_GROUP);
        assert!(map.lookup(&first).is_none());
    }

    #[test]
    fn test_group_count_bound() {
        let map = RelayMap::default();
        let mut cache = RecentCache::default();
        for group in 0..(2 * MAX_RECENT_GROUPS as u16) {
            insert(&mut cache, &map, &relay_url(group), 0);
        }
        assert_eq!(cache.len(), MAX_RECENT_GROUPS);
        assert_eq!(map.len(), MAX_RECENT_GROUPS);
    }

    #[test]
    fn test_evicts_least_recently_used_group() {
        let map = RelayMap::default();
        let mut cache = RecentCache::default();
        let active = relay_url(0);
        let addr = map_addr(&map, &active, 0);
        insert(&mut cache, &map, &active, 0);
        for group in 1..(2 * MAX_RECENT_GROUPS as u16) {
            insert(&mut cache, &map, &relay_url(group), 0);
            insert(&mut cache, &map, &active, 0);
        }
        assert!(map.lookup(&addr).is_some());
        assert_eq!(map.len(), MAX_RECENT_GROUPS);
    }

    #[test]
    fn test_held_entry_survives_eviction() {
        let map = RelayMap::default();
        let mut cache = RecentCache::default();
        let url = relay_url(0);
        let held = map.get(&(url.clone(), endpoint_id(0))).unwrap();
        cache.insert(&url, held.clone());
        for n in 1..(3 * MAX_RECENT_PER_GROUP as u32) {
            insert(&mut cache, &map, &url, n);
        }
        assert_eq!(map.lookup_key(&held.addr()), Some(held.key().clone()));
    }

    #[test]
    fn test_evicted_entry_keeps_addr() {
        let map = RelayMap::default();
        let mut cache = RecentCache::default();
        let url = relay_url(0);
        let addr = map_addr(&map, &url, 0);
        insert(&mut cache, &map, &url, 0);
        for n in 1..(3 * MAX_RECENT_PER_GROUP as u32) {
            insert(&mut cache, &map, &url, n);
        }
        assert!(map.lookup(&addr).is_none());
        assert_eq!(map_addr(&map, &url, 0), addr);
    }

    #[test]
    fn test_refresh_keeps_active_entry() {
        let map = RelayMap::default();
        let mut cache = RecentCache::default();
        let url = relay_url(0);
        let addr = map_addr(&map, &url, 0);
        for n in 1..(3 * MAX_RECENT_PER_GROUP as u32) {
            insert(&mut cache, &map, &url, 0);
            insert(&mut cache, &map, &url, n);
        }
        assert!(map.lookup(&addr).is_some());
        assert_eq!(cache.len(), MAX_RECENT_PER_GROUP);
    }
}
