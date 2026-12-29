//! Pkarr packet store used to resolve DNS queries.

use std::{collections::BTreeMap, num::NonZeroUsize, path::Path, sync::Arc, time::Duration};

use hickory_server::proto::rr::{LowerName, Name, RecordSet, RecordType, RrKey};
use iroh_dns::pkarr::{SignedPacket, SignedPacketVerifyError, Timestamp};
use lru::LruCache;
use n0_error::{Result, anyerr};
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
    /// Every DNS lookup locks the zone cache first.
    ///
    /// Decode a packet into a [`CachedZone`] before taking the lock, so that the decode does not
    /// stall other lookups.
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
            // Every store update removes the zone from the cache, so a cached zone answers misses too.
            if let Some(cached) = cache.resolve(pubkey, name, record_type) {
                let lookup = cached?;
                let len = match &lookup {
                    ZoneLookup::Found(rset) => rset.records_without_rrsigs().count(),
                    ZoneLookup::NoData | ZoneLookup::NxDomain => 0,
                };
                debug!(len, "resolved from cache");
                return Ok(lookup);
            }
        }

        // Check persistent store
        if let Some(packet) = self.store.get(pubkey).await? {
            trace!(packet_timestamp = ?packet.timestamp(), "store hit");
            let zone = CachedZone::from_signed_packet(&packet);
            let mut cache = self.cache.lock().await;
            let result = cache.insert_and_resolve(*pubkey, zone, name, record_type);
            return match result {
                Ok(ZoneLookup::Found(rset)) => {
                    debug!(
                        len = rset.records_without_rrsigs().count(),
                        "resolved from store"
                    );
                    Ok(ZoneLookup::Found(rset))
                }
                Ok(lookup) => {
                    debug!(?lookup, "resolved to zone, but no matching records in zone");
                    Ok(lookup)
                }
                Err(err) => {
                    // The decode of the zone already logged a warning with the decode error.
                    debug!("failed to retrieve zone after inserting in cache: {err:#?}");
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
                let zone = CachedZone::from_signed_packet(&packet);
                let mut cache = self.cache.lock().await;
                return cache.insert_and_resolve_dht(*pubkey, zone, name, record_type);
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

    /// Returns `None` if no zone is cached.
    ///
    /// Returns `Some(Err(_))` if the cached zone came from a packet that cannot be decoded. The
    /// caller answers such lookups with `REFUSED` and does not decode the packet again.
    fn resolve(
        &mut self,
        pubkey: &PublicKeyBytes,
        name: &Name,
        record_type: RecordType,
    ) -> Option<Result<ZoneLookup>> {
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
        pubkey: PublicKeyBytes,
        zone: CachedZone,
        name: &Name,
        record_type: RecordType,
    ) -> Result<ZoneLookup> {
        self.insert(pubkey, zone);
        self.resolve(&pubkey, name, record_type)
            .unwrap_or(Ok(ZoneLookup::NxDomain))
    }

    fn insert_and_resolve_dht(
        &mut self,
        pubkey: PublicKeyBytes,
        zone: CachedZone,
        name: &Name,
        record_type: RecordType,
    ) -> Result<ZoneLookup> {
        let res = zone.resolve(name, record_type);
        self.dht_cache.insert(pubkey, zone, DHT_CACHE_TTL);
        self.update_dht_cache_metric();
        res
    }

    /// Takes a decoded zone and not a packet, so that callers decode outside the cache lock.
    fn insert(&mut self, pubkey: PublicKeyBytes, zone: CachedZone) {
        if self
            .cache
            .peek(&pubkey)
            .map(|old| old.is_newer_than(&zone))
            .unwrap_or(false)
        {
            trace!("insert skip: cached is newer");
        } else {
            self.cache.put(pubkey, zone);
            self.metrics.cache_zones.set(self.cache.len() as i64);
            trace!("inserted into cache");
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
    records: Option<BTreeMap<RrKey, Arc<RecordSet>>>,
}

impl CachedZone {
    fn from_signed_packet(signed_packet: &SignedPacket) -> Self {
        // An undecodable packet is cached without records, so it is not decoded again per query.
        let records = signed_packet_to_hickory_records_without_origin(signed_packet, |_| true)
            .map(|(_label, records)| records)
            .inspect_err(|err| warn!("failed to decode signed packet into zone: {err:#?}"))
            .ok();
        Self {
            records,
            timestamp: signed_packet.timestamp(),
        }
    }

    fn is_newer_than(&self, other: &CachedZone) -> bool {
        self.timestamp > other.timestamp
    }

    fn resolve(&self, name: &Name, record_type: RecordType) -> Result<ZoneLookup> {
        trace!(name=%name, typ=%record_type, "resolve in zone");
        let records = self
            .records
            .as_ref()
            .ok_or_else(|| anyerr!("the packet of the zone cannot be decoded"))?;
        let key = RrKey::new(name.into(), record_type);
        if let Some(rset) = records.get(&key) {
            return Ok(ZoneLookup::Found(rset.clone()));
        }
        // A name with records of other types, or with names below it, exists (RFC 8020).
        let name = LowerName::from(name);
        if records.keys().any(|key| name.zone_of(key.name())) {
            Ok(ZoneLookup::NoData)
        } else {
            Ok(ZoneLookup::NxDomain)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        time::Instant,
    };

    use hickory_server::{
        net::xfer::Protocol,
        proto::{
            op::{Message, Query, ResponseCode},
            serialize::binary::BinDecodable,
        },
        server::Request,
    };
    use iroh_base::{PublicKey, SecretKey};
    use n0_error::StdResultExt;
    use n0_tracing_test::traced_test;
    use simple_dns::{
        CLASS, Packet, ResourceRecord,
        rdata::{NULL, RData},
    };
    use tracing::Instrument;

    use super::*;
    use crate::{config::Config, dns::DnsHandler};

    /// Decodes `packet` and inserts the zone into the DHT cache.
    fn insert_dht(cache: &mut ZoneCache, packet: &SignedPacket, name: &Name) -> Result<ZoneLookup> {
        let pubkey = PublicKeyBytes::from_signed_packet(packet);
        let zone = CachedZone::from_signed_packet(packet);
        cache.insert_and_resolve_dht(pubkey, zone, name, RecordType::TXT)
    }

    /// Builds a packet that simple-dns accepts and hickory cannot decode.
    fn undecodable_packet(public_key: &PublicKey) -> Result<SignedPacket> {
        let mut dns_packet = Packet::new_reply(0);
        dns_packet.answers.push(ResourceRecord::new(
            simple_dns::Name::new_unchecked(&public_key.to_z32()).into_owned(),
            CLASS::IN,
            30,
            RData::NULL(RecordType::TLSA.into(), NULL::new(b"x").anyerr()?),
        ));
        let packet = SignedPacket::from_parts_unchecked(
            public_key.as_bytes(),
            &[0u8; 64],
            Timestamp::now(),
            &dns_packet.build_bytes_vec().anyerr()?,
        )?;
        assert!(signed_packet_to_hickory_records_without_origin(&packet, |_| true).is_err());
        Ok(packet)
    }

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
                records: Some(BTreeMap::new()),
            };
            let pubkey = PublicKeyBytes::new_unchecked(key);
            full.dht_cache.insert(pubkey, zone, DHT_CACHE_TTL);
        }

        let timed_insert = |cache: &mut ZoneCache| -> Result<Duration> {
            let start = Instant::now();
            insert_dht(cache, &packet, &name)?;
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
            insert_dht(&mut cache, &packet, &name)?;
            packets.push(packet);
        }
        assert_eq!(metrics.cache_zones_dht.get(), 3);

        insert_dht(&mut cache, &packets[0], &name)?;
        assert_eq!(metrics.cache_zones_dht.get(), 3);

        cache.remove(&PublicKeyBytes::from_signed_packet(&packets[1]));
        assert_eq!(metrics.cache_zones_dht.get(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn missing_record_lookup_keeps_cached_zone() -> Result {
        let store = ZoneStore::in_memory(Options::default(), Arc::new(Metrics::default()))?;
        let secret_key = SecretKey::generate();
        let packet = SignedPacket::from_txt_strings(
            &secret_key,
            "_iroh",
            ["relay=https://relay.example"],
            30,
        )?;
        let pubkey = PublicKeyBytes::from_signed_packet(&packet);
        let name = Name::from_labels(["_iroh"]).anyerr()?;
        store.insert(packet, PacketSource::PkarrPublish).await?;

        let cached = store.resolve(&pubkey, &name, RecordType::TXT).await?;
        let missing = store.resolve(&pubkey, &name, RecordType::A).await?;
        let after = store.resolve(&pubkey, &name, RecordType::TXT).await?;

        assert!(matches!(missing, ZoneLookup::NoData));
        let (ZoneLookup::Found(cached), ZoneLookup::Found(after)) = (cached, after) else {
            panic!("the zone has a TXT record");
        };
        assert!(
            Arc::ptr_eq(&cached, &after),
            "a lookup of a missing record rebuilt the cached zone"
        );
        Ok(())
    }

    #[tokio::test]
    async fn undecodable_packet_gets_refused_and_stays_in_cache() -> Result {
        let metrics = Arc::new(Metrics::default());
        let store = ZoneStore::in_memory(Options::default(), metrics.clone())?;
        let dns_handler = DnsHandler::new(store.clone(), &Config::default().dns, metrics)?;
        let public_key = SecretKey::generate().public();
        let packet = undecodable_packet(&public_key)?;
        let pubkey = PublicKeyBytes::from_signed_packet(&packet);
        store.insert(packet, PacketSource::PkarrPublish).await?;
        let name = Name::from_utf8(format!("{}.irohdns.example.", public_key.to_z32())).anyerr()?;
        let mut query = Message::query();
        query.add_query(Query::query(name, RecordType::TLSA));
        let query = query.to_vec().anyerr()?;
        let request = || {
            Request::from_bytes(
                query.clone(),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
                Protocol::Udp,
            )
            .anyerr()
        };

        // The first lookup decodes the packet and caches the zone without records.
        let response = dns_handler.answer_request(request()?).await?;

        let response = Message::from_bytes(&response).anyerr()?;
        assert_eq!(response.metadata.response_code, ResponseCode::Refused);
        assert!(
            matches!(
                store
                    .cache
                    .lock()
                    .await
                    .resolve(&pubkey, &Name::root(), RecordType::TLSA),
                Some(Err(_))
            ),
            "the undecodable zone was not cached"
        );

        // The second lookup gets its answer from the cached zone.
        let response = dns_handler.answer_request(request()?).await?;
        let response = Message::from_bytes(&response).anyerr()?;
        assert_eq!(response.metadata.response_code, ResponseCode::Refused);
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn cache_miss_decodes_outside_the_cache_lock() -> Result {
        let store = ZoneStore::in_memory(Options::default(), Arc::new(Metrics::default()))?;
        let packet = undecodable_packet(&SecretKey::generate().public())?;
        let pubkey = PublicKeyBytes::from_signed_packet(&packet);
        store.insert(packet, PacketSource::PkarrPublish).await?;

        // The lookup queues on the lock and the test queues behind it. The lookup releases the
        // lock after its cache check, so the test holds it while the lookup reads the store.
        let guard = store.cache.lock().await;
        let lookup = tokio::spawn({
            let store = store.clone();
            async move {
                store
                    .resolve(&pubkey, &Name::root(), RecordType::TLSA)
                    .await
            }
            .in_current_span()
        });
        tokio::task::yield_now().await;
        drop(guard);
        let guard = store.cache.lock().await;

        // The decode of this packet logs a warning. The warning must appear while the test holds
        // the lock.
        tokio::time::timeout(Duration::from_secs(10), async {
            while !logs_contain("failed to decode signed packet into zone") {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .std_context("the lookup did not decode the packet while the cache was locked")?;
        drop(guard);
        assert!(lookup.await.anyerr()?.is_err());
        Ok(())
    }
}
