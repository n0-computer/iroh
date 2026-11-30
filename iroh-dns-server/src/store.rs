//! Pkarr packet store used to resolve DNS queries.

use std::{collections::BTreeMap, num::NonZeroUsize, path::Path, sync::Arc, time::Duration};

use hickory_server::proto::{
    ProtoError,
    rr::{LowerName, Name, RecordSet, RecordType, RrKey},
};
use iroh_dns::pkarr::{SignedPacket, SignedPacketVerifyError, Timestamp};
use lru::LruCache;
use n0_error::{Result, StdResultExt};
use n0_mainline::{Dht, DhtBuilder, MutableItem};
pub(crate) use signed_packets::Options;
use tokio::sync::Mutex;
use tracing::{debug, trace, warn};
use ttl_cache::TtlCache;

use self::signed_packets::SignedPacketStore;
use crate::{
    config::BootstrapOption,
    metrics::Metrics,
    util::{PublicKeyBytes, signed_packet_to_hickory_records_without_origin},
};

mod signed_packets;

/// Cache up to 1 million pkarr zones by default
const DEFAULT_CACHE_CAPACITY: usize = 1024 * 1024;
/// Default TTL for DHT cache entries
const DHT_CACHE_TTL: Duration = Duration::from_secs(300);

/// The answer of the pkarr zones to a DNS query.
#[derive(Debug)]
pub(crate) enum ZoneLookup {
    /// The records of the queried name and type.
    Found(Arc<RecordSet>),
    /// The name exists, but has no records of the queried type.
    NoData,
    /// The name does not exist.
    NxDomain,
}

/// Where a new pkarr packet comes from
pub(crate) enum PacketSource {
    /// Received via HTTPS relay PUT
    PkarrPublish,
}

/// A store for pkarr signed packets.
///
/// Packets are stored in the persistent `SignedPacketStore`, and cached on-demand in an in-memory LRU
/// cache used for resolving DNS queries.
#[derive(Debug, Clone)]
pub(crate) struct ZoneStore {
    cache: Arc<Mutex<ZoneCache>>,
    store: Arc<SignedPacketStore>,
    dht: Option<Dht>,
    metrics: Arc<Metrics>,
}

impl ZoneStore {
    /// Create a persistent store
    pub(crate) fn persistent(
        path: impl AsRef<Path>,
        options: Options,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let packet_store = SignedPacketStore::persistent(path, options, metrics.clone())?;
        Ok(Self::new(packet_store, metrics))
    }

    /// Create an in-memory store.
    #[cfg(test)]
    pub(crate) fn in_memory(options: Options, metrics: Arc<Metrics>) -> Result<Self> {
        let packet_store = SignedPacketStore::in_memory(options, metrics.clone())?;
        Ok(Self::new(packet_store, metrics))
    }

    /// Configure a mainline DHT client for resolution of packets as a fallback.
    ///
    /// This will be used only as a fallback if there is no local info available.
    ///
    /// Optionally set custom bootstrap nodes. If `bootstrap` is empty it will use the default
    /// mainline bootstrap nodes.
    pub(crate) fn with_mainline_fallback(self, bootstrap: BootstrapOption) -> Self {
        let mut builder = DhtBuilder::default();
        if let BootstrapOption::Custom(ref nodes) = bootstrap {
            builder.bootstrap(nodes);
        }
        let dht = builder.build().expect("failed to build DHT node");
        Self {
            dht: Some(dht),
            ..self
        }
    }

    /// Create a new zone store.
    fn new(store: SignedPacketStore, metrics: Arc<Metrics>) -> Self {
        let zone_cache = ZoneCache::new(DEFAULT_CACHE_CAPACITY, metrics.clone());
        Self {
            store: Arc::new(store),
            cache: Arc::new(Mutex::new(zone_cache)),
            dht: None,
            metrics,
        }
    }

    /// Resolve a DNS query.
    #[tracing::instrument("resolve", skip_all, fields(pubkey=%pubkey,name=%name,typ=%record_type))]
    pub(crate) async fn resolve(
        &self,
        pubkey: &PublicKeyBytes,
        name: &Name,
        record_type: RecordType,
    ) -> Result<ZoneLookup> {
        trace!("store resolve");

        // Check cache first (short lock scope)
        {
            let mut cache = self.cache.lock().await;
            // A miss in a cached zone falls through, because the store may hold a newer packet.
            if let Some(ZoneLookup::Found(rset)) = cache.resolve(pubkey, name, record_type) {
                debug!(
                    len = rset.records_without_rrsigs().count(),
                    "resolved from cache"
                );
                return Ok(ZoneLookup::Found(rset));
            }
        }

        // Check persistent store
        if let Some(packet) = self.store.get(pubkey).await? {
            trace!(packet_timestamp = ?packet.timestamp(), "store hit");
            let mut cache = self.cache.lock().await;
            let result = cache.insert_and_resolve(&packet, name, record_type);
            return match result {
                Ok(Some(ZoneLookup::Found(rset))) => {
                    debug!(
                        len = rset.records_without_rrsigs().count(),
                        "resolved from store"
                    );
                    Ok(ZoneLookup::Found(rset))
                }
                Ok(Some(lookup)) => {
                    debug!(?lookup, "resolved to zone, but no matching records in zone");
                    Ok(lookup)
                }
                Ok(None) => {
                    debug!("resolved to zone, but no matching records in zone");
                    Ok(ZoneLookup::NxDomain)
                }
                Err(err) => {
                    warn!("failed to retrieve zone after inserting in cache: {err:#?}");
                    Err(err)
                }
            };
        };

        if let Some(dht) = self.dht.as_ref() {
            debug!("DHT resolve {}", pubkey.to_z32());
            let maybe_item = dht.get_mutable_most_recent(pubkey.as_bytes(), None).await?;
            if let Some(item) = maybe_item
                && let Ok(packet) = mutable_item_to_signed_packet(&item)
            {
                debug!("DHT resolve successful {:?}", packet);
                return self
                    .cache
                    .lock()
                    .await
                    .insert_and_resolve_dht(&packet, name, record_type);
            }
            debug!("DHT resolve failed");
        }
        Ok(ZoneLookup::NxDomain)
    }

    /// Get the latest signed packet for a pubkey.
    // allow unused async: this will be async soon.
    #[allow(clippy::unused_async)]
    pub(crate) async fn get_signed_packet(
        &self,
        pubkey: &PublicKeyBytes,
    ) -> Result<Option<SignedPacket>> {
        self.store.get(pubkey).await
    }

    /// Insert a signed packet into the cache and the store.
    ///
    /// Returns whether this produced an update, i.e. whether the packet is the newest for its
    /// pubkey.
    // allow unused async: this will be async soon.
    #[allow(clippy::unused_async)]
    pub(crate) async fn insert(
        &self,
        signed_packet: SignedPacket,
        _source: PacketSource,
    ) -> Result<bool> {
        let pubkey = PublicKeyBytes::from_signed_packet(&signed_packet);
        if self.store.upsert(signed_packet).await? {
            self.metrics.pkarr_publish_update.inc();
            self.cache.lock().await.remove(&pubkey);
            Ok(true)
        } else {
            self.metrics.pkarr_publish_noop.inc();
            Ok(false)
        }
    }
}

/// Convert a mainline [`MutableItem`] to a [`SignedPacket`].
fn mutable_item_to_signed_packet(
    item: &MutableItem,
) -> Result<SignedPacket, SignedPacketVerifyError> {
    SignedPacket::from_parts_unchecked(
        item.key(),
        item.signature(),
        Timestamp::from_micros(item.seq() as u64),
        item.value(),
    )
}

#[derive(derive_more::Debug)]
struct ZoneCache {
    /// Cache for explicitly added entries
    cache: LruCache<PublicKeyBytes, CachedZone>,
    /// Cache for DHT entries, this must have a finite TTL
    /// so we don't cache stale entries indefinitely.
    ///
    /// Every entry must have [`DHT_CACHE_TTL`] for the size hint of `iter` to be exact.
    #[debug("dht_cache")]
    dht_cache: TtlCache<PublicKeyBytes, CachedZone>,
    #[debug("metrics")]
    metrics: Arc<Metrics>,
}

impl ZoneCache {
    fn new(cap: usize, metrics: Arc<Metrics>) -> Self {
        let cache =
            LruCache::sparse(NonZeroUsize::new(cap).expect("capacity must be larger than 0"));
        let dht_cache = TtlCache::new(cap);
        Self {
            cache,
            dht_cache,
            metrics,
        }
    }

    fn resolve(
        &mut self,
        pubkey: &PublicKeyBytes,
        name: &Name,
        record_type: RecordType,
    ) -> Option<ZoneLookup> {
        let zone = if let Some(zone) = self.cache.get(pubkey) {
            trace!("cache hit {}", pubkey.to_z32());
            zone
        } else {
            let zone = self.dht_cache.get(pubkey)?;
            trace!("dht cache hit {}", pubkey.to_z32());
            zone
        };
        Some(zone.resolve(name, record_type))
    }

    fn insert_and_resolve(
        &mut self,
        signed_packet: &SignedPacket,
        name: &Name,
        record_type: RecordType,
    ) -> Result<Option<ZoneLookup>> {
        let pubkey = PublicKeyBytes::from_signed_packet(signed_packet);
        self.insert(signed_packet)?;
        Ok(self.resolve(&pubkey, name, record_type))
    }

    fn insert_and_resolve_dht(
        &mut self,
        signed_packet: &SignedPacket,
        name: &Name,
        record_type: RecordType,
    ) -> Result<ZoneLookup> {
        let pubkey = PublicKeyBytes::from_signed_packet(signed_packet);
        let zone = CachedZone::from_signed_packet(signed_packet).anyerr()?;
        let res = zone.resolve(name, record_type);
        self.dht_cache.insert(pubkey, zone, DHT_CACHE_TTL);
        self.update_dht_cache_metric();
        Ok(res)
    }

    fn insert(&mut self, signed_packet: &SignedPacket) -> Result<()> {
        let pubkey = PublicKeyBytes::from_signed_packet(signed_packet);
        if self
            .cache
            .peek(&pubkey)
            .map(|old| old.is_newer_than(signed_packet))
            .unwrap_or(false)
        {
            trace!("insert skip: cached is newer");
            Ok(())
        } else {
            self.cache.put(
                pubkey,
                CachedZone::from_signed_packet(signed_packet).anyerr()?,
            );
            self.metrics.cache_zones.set(self.cache.len() as i64);
            trace!("inserted into cache");
            Ok(())
        }
    }

    fn remove(&mut self, pubkey: &PublicKeyBytes) {
        self.cache.pop(pubkey);
        self.dht_cache.remove(pubkey);
        self.metrics.cache_zones.set(self.cache.len() as i64);
        self.update_dht_cache_metric();
    }

    /// Sets the `cache_zones_dht` metric to the number of unexpired zones in the DHT cache.
    fn update_dht_cache_metric(&mut self) {
        // All entries have the same TTL, so `iter` drops every expired entry and its size hint is
        // exact. Counting the iterator would walk the whole cache under the lock of every lookup.
        let len = self.dht_cache.iter().size_hint().0;
        self.metrics.cache_zones_dht.set(len as i64);
    }
}

#[derive(Debug)]
struct CachedZone {
    timestamp: Timestamp,
    records: BTreeMap<RrKey, Arc<RecordSet>>,
}

impl CachedZone {
    fn from_signed_packet(signed_packet: &SignedPacket) -> Result<Self, ProtoError> {
        let (_label, records) =
            signed_packet_to_hickory_records_without_origin(signed_packet, |_| true)?;
        Ok(Self {
            records,
            timestamp: signed_packet.timestamp(),
        })
    }

    fn is_newer_than(&self, signed_packet: &SignedPacket) -> bool {
        self.timestamp > signed_packet.timestamp()
    }

    fn resolve(&self, name: &Name, record_type: RecordType) -> ZoneLookup {
        trace!(name=%name, typ=%record_type, "resolve in zone");
        let key = RrKey::new(name.into(), record_type);
        if let Some(rset) = self.records.get(&key) {
            return ZoneLookup::Found(rset.clone());
        }
        // A name with records of other types, or with names below it, exists (RFC 8020).
        let name = LowerName::from(name);
        if self.records.keys().any(|key| name.zone_of(key.name())) {
            ZoneLookup::NoData
        } else {
            ZoneLookup::NxDomain
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use iroh_base::SecretKey;
    use n0_error::StdResultExt;

    use super::*;

    #[test]
    fn dht_zone_insert_cost_is_independent_of_cache_size() -> Result {
        const CACHED_ZONES: u64 = 50_000;
        const INSERTS: u32 = 1_000;
        let secret_key = SecretKey::generate();
        let packet =
            SignedPacket::from_txt_strings(&secret_key, "_iroh", ["relay=https://relay"], 30)?;
        let name = Name::from_labels(["_iroh"]).anyerr()?;
        let mut empty = ZoneCache::new(DEFAULT_CACHE_CAPACITY, Default::default());
        let mut full = ZoneCache::new(DEFAULT_CACHE_CAPACITY, Default::default());
        for i in 0..CACHED_ZONES {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&i.to_be_bytes());
            let zone = CachedZone {
                timestamp: Timestamp::now(),
                records: BTreeMap::new(),
            };
            let pubkey = PublicKeyBytes::new_unchecked(key);
            full.dht_cache.insert(pubkey, zone, DHT_CACHE_TTL);
        }

        let timed_insert = |cache: &mut ZoneCache| -> Result<Duration> {
            let start = Instant::now();
            cache.insert_and_resolve_dht(&packet, &name, RecordType::TXT)?;
            Ok(start.elapsed())
        };
        let mut empty_time = Duration::ZERO;
        let mut full_time = Duration::ZERO;
        for _ in 0..INSERTS {
            empty_time += timed_insert(&mut empty)?;
            full_time += timed_insert(&mut full)?;
        }
        assert!(
            full_time < 3 * empty_time,
            "{INSERTS} inserts took {full_time:?} with {CACHED_ZONES} cached DHT zones, \
             {empty_time:?} with none"
        );
        Ok(())
    }

    #[test]
    fn dht_cache_metric_counts_zones() -> Result {
        let metrics = Arc::new(Metrics::default());
        let mut cache = ZoneCache::new(DEFAULT_CACHE_CAPACITY, metrics.clone());
        let name = Name::from_labels(["_iroh"]).anyerr()?;
        let mut packets = Vec::new();
        for _ in 0..3 {
            let secret_key = SecretKey::generate();
            let packet =
                SignedPacket::from_txt_strings(&secret_key, "_iroh", ["relay=https://relay"], 30)?;
            cache.insert_and_resolve_dht(&packet, &name, RecordType::TXT)?;
            packets.push(packet);
        }
        assert_eq!(metrics.cache_zones_dht.get(), 3);

        cache.insert_and_resolve_dht(&packets[0], &name, RecordType::TXT)?;
        assert_eq!(metrics.cache_zones_dht.get(), 3);

        cache.remove(&PublicKeyBytes::from_signed_packet(&packets[1]));
        assert_eq!(metrics.cache_zones_dht.get(), 2);
        Ok(())
    }
}
