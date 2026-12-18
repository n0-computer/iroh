//! The various mapped addresses we use.

//! We use non-IP transports to carry datagrams.  Yet Noq needs to address those
//! transports using IPv6 addresses.  These defines mappings of several IPv6 Unique Local
//! Address ranges we use to keep track of the various "fake" address types we use.

use std::{
    collections::HashMap,
    fmt,
    hash::Hash,
    marker::PhantomData,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6},
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
};

use iroh_base::{CustomAddr, EndpointId, RelayUrl};
use n0_error::{e, stack_error};
use rand::Rng;
use rustc_hash::FxHashMap;
use tracing::{trace, warn};

pub(crate) use self::recent_cache::RecentAddrs;

mod recent_cache;

/// The Prefix/L of all Unique Local Addresses.
const ADDR_PREFIXL: u8 = 0xfd;

/// The Global ID used in n0's Unique Local Addresses.
const ADDR_GLOBAL_ID: [u8; 5] = [0x15, 0x07, 0x0a, 0x51, 0x0b];

/// The domain separator for deriving mapped addresses.
const ADDR_DOMAIN: &[u8] = b"iroh mapped addr v1";

/// A default fake addr, using the maximum addr that the internal fake addrs could be using.
pub(crate) const DEFAULT_FAKE_ADDR: SocketAddrV6 = SocketAddrV6::new(
    Ipv6Addr::new(
        u16::from_be_bytes([ADDR_PREFIXL, 21]),
        u16::from_be_bytes([7, 10]),
        u16::from_be_bytes([81, 11]),
        u16::from_be_bytes([0, 0]),
        u16::MAX,
        u16::MAX,
        u16::MAX,
        u16::MAX,
    ),
    MAPPED_PORT,
    0,
    0,
);

/// The dummy port used for all mapped addresses.
///
/// We map each entity, usually an [`crate::EndpointId`], to an IPv6 address.  But socket addresses
/// involve ports, so we use a dummy fixed port when creating socket addresses.
const MAPPED_PORT: u16 = 12345;

/// A subnet of n0's Unique Local Address range, one per kind of [`MappedAddr`].
pub(crate) trait Subnet: Copy + Ord + Hash {
    /// The subnet ID.
    const SUBNET: [u8; 2];
    /// The name of the address type, used in [`fmt::Debug`] and [`fmt::Display`].
    const NAME: &'static str;
}

/// The subnet fd15:70a:510b::/64 of [`EndpointIdMappedAddr`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum EndpointIdSubnet {}

impl Subnet for EndpointIdSubnet {
    const SUBNET: [u8; 2] = [0x00, 0x00];
    const NAME: &'static str = "EndpointIdMappedAddr";
}

/// The subnet fd15:70a:510b:1::/64 of [`RelayMappedAddr`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum RelaySubnet {}

impl Subnet for RelaySubnet {
    const SUBNET: [u8; 2] = [0x00, 0x01];
    const NAME: &'static str = "RelayMappedAddr";
}

/// The subnet fd15:70a:510b:3::/64 of [`CustomMappedAddr`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum CustomSubnet {}

impl Subnet for CustomSubnet {
    const SUBNET: [u8; 2] = [0x00, 0x03];
    const NAME: &'static str = "CustomMappedAddr";
}

/// An IPv6 Unique Local Address in the subnet `S`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct MappedAddr<S: Subnet>(Ipv6Addr, PhantomData<S>);

impl<S: Subnet> MappedAddr<S> {
    /// Returns the address in `S` with the given interface ID.
    pub(crate) fn from_interface_id(interface_id: [u8; 8]) -> Self {
        let [g0, g1, g2, g3, g4] = ADDR_GLOBAL_ID;
        let [s0, s1] = S::SUBNET;
        let [i0, i1, i2, i3, i4, i5, i6, i7] = interface_id;
        let addr = Ipv6Addr::from([
            ADDR_PREFIXL,
            g0,
            g1,
            g2,
            g3,
            g4,
            s0,
            s1,
            i0,
            i1,
            i2,
            i3,
            i4,
            i5,
            i6,
            i7,
        ]);
        Self(addr, PhantomData)
    }

    /// Returns a consistent [`SocketAddr`] for the mapped addr.
    ///
    /// This socket address does not have a routable IP address.  It uses a fake but
    /// consistent port number, since the port does not play a role in the addressing.  This
    /// socket address is only to be used to pass into Noq.
    pub(crate) fn private_socket_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::from(self.0), MAPPED_PORT)
    }
}

impl<S: Subnet> fmt::Debug for MappedAddr<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", S::NAME, self.0)
    }
}

impl<S: Subnet> fmt::Display for MappedAddr<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", S::NAME, self.0)
    }
}

impl<S: Subnet> TryFrom<Ipv6Addr> for MappedAddr<S> {
    type Error = MappedAddrError;

    fn try_from(value: Ipv6Addr) -> Result<Self, Self::Error> {
        let [prefix, g0, g1, g2, g3, g4, s0, s1, ..] = value.octets();
        if prefix == ADDR_PREFIXL && [g0, g1, g2, g3, g4] == ADDR_GLOBAL_ID && [s0, s1] == S::SUBNET
        {
            return Ok(Self(value, PhantomData));
        }
        Err(e!(MappedAddrError))
    }
}

impl<S: Subnet> TryFrom<IpAddr> for MappedAddr<S> {
    type Error = MappedAddrError;

    fn try_from(value: IpAddr) -> Result<Self, Self::Error> {
        match value {
            IpAddr::V4(_) => Err(e!(MappedAddrError)),
            IpAddr::V6(addr) => addr.try_into(),
        }
    }
}

/// Can occur when converting an IP address to a [`MappedAddr`].
#[stack_error(derive, add_meta)]
#[error("Failed to convert")]
pub(crate) struct MappedAddrError;

/// An address used to address a endpoint on any or all paths.
///
/// This is only used for initially connecting to a remote endpoint.  We instruct Noq to
/// send to this address, and duplicate all packets for this address to send on all paths we
/// might want to send the initial on:
///
/// - If this the first connection to the remote endpoint we don't know which path will work
///   and send to all of them.
///
/// - If there already is an active connection to this endpoint we now which path to use.
///
/// In our QUIC-facing socket APIs like [`noq::AsyncUdpSocket`] it comes in as the inner
/// [`Ipv6Addr`], in those interfaces we have to be careful to do the conversion to this type.
pub(crate) type EndpointIdMappedAddr = MappedAddr<EndpointIdSubnet>;

/// An Ipv6 ULA address, identifying a relay path for a [`crate::EndpointId`].
///
/// Since iroh endpoint are reachable via a relay server we have a network path indicated by
/// the `(EndpointId, RelayUrl)`.  However Noq can only handle socket addresses, so we use
/// IPv6 addresses in a private IPv6 Unique Local Address range, which map to a unique
/// `(EndointId, RelayUrl)` pair.
pub(crate) type RelayMappedAddr = MappedAddr<RelaySubnet>;

/// An Ipv6 ULA address, identifying a custom transport path.
///
/// Custom transports allow user-defined transport mechanisms. However Noq can only handle
/// socket addresses, so we use IPv6 addresses in a private IPv6 Unique Local Address range,
/// which map to a unique [`iroh_base::CustomAddr`].
pub(crate) type CustomMappedAddr = MappedAddr<CustomSubnet>;

/// A key of an [`AddrMap`].
pub(crate) trait MappedAddrKey {
    /// Feeds an unambiguous encoding of the key to `hasher`.
    ///
    /// Equal keys must feed equal bytes.
    fn hash_into(&self, hasher: &mut blake3::Hasher);
}

impl MappedAddrKey for EndpointId {
    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        hasher.update(self.as_bytes());
    }
}

impl MappedAddrKey for (RelayUrl, EndpointId) {
    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        // `RelayUrl` equality compares the serialized URL.
        let url = self.0.as_str().as_bytes();
        hasher.update(&(url.len() as u64).to_le_bytes());
        hasher.update(url);
        hasher.update(self.1.as_bytes());
    }
}

impl MappedAddrKey for CustomAddr {
    fn hash_into(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.id().to_le_bytes());
        hasher.update(&(self.data().len() as u64).to_le_bytes());
        hasher.update(self.data());
    }
}

/// An enum encompassing all the mapped and unmapped addresses.
///
/// This is essentially a slightly-stronger typed version of the IPv6 mapped addresses that
/// we use on the Noq side.  It categorises the addressed in what kind of mapped or
/// unmapped addresses they are.
///
/// It does not guarantee that a mapped address exists in the mapping.  Or that a particular
/// address is even supported on this platform.  Hence no wasm exceptions here.
#[derive(Clone, Debug)]
pub(crate) enum MultipathMappedAddr {
    /// An address for a [`crate::EndpointId`], via one or more paths.
    Mixed(EndpointIdMappedAddr),
    /// An address for a particular [`crate::EndpointId`] via a particular relay.
    Relay(RelayMappedAddr),
    /// An IP based transport address.
    Ip(SocketAddr),
    /// Custom transport address.
    Custom(CustomMappedAddr),
}

impl From<SocketAddr> for MultipathMappedAddr {
    fn from(value: SocketAddr) -> Self {
        match value.ip() {
            IpAddr::V4(_) => Self::Ip(value),
            IpAddr::V6(addr) => {
                if let Ok(addr) = EndpointIdMappedAddr::try_from(addr) {
                    return Self::Mixed(addr);
                }
                if let Ok(addr) = RelayMappedAddr::try_from(addr) {
                    return Self::Relay(addr);
                }
                if let Ok(addr) = CustomMappedAddr::try_from(addr) {
                    return Self::Custom(addr);
                }
                Self::Ip(value)
            }
        }
    }
}

/// A bi-directional map between a key and a [`MappedAddr`].
///
/// Addresses are derived from the key with a secret random key, so they are stable for the
/// lifetime of the map but unpredictable from the outside.
///
/// An entry lives as long as a [`MappedAddrHandle`] to it exists.
///
/// The forward map uses the standard library's randomly seeded hasher because keys may be
/// chosen by remotes whereas the reverse map uses `FxHashMap` because mapped addresses are
/// unpredictable.
#[derive(Debug, Clone)]
pub(super) struct AddrMap<K: Eq + Hash, V: Eq + Hash> {
    secret: [u8; 32],
    inner: Arc<Mutex<AddrMapInner<K, V>>>,
}

// Manual impl because derive ends up requiring T: Default.
impl<K: Eq + Hash, V: Eq + Hash> Default for AddrMap<K, V> {
    fn default() -> Self {
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        Self {
            secret,
            inner: Default::default(),
        }
    }
}

impl<K, S> AddrMap<K, MappedAddr<S>>
where
    K: MappedAddrKey + Eq + Hash + Clone + fmt::Debug,
    S: Subnet,
{
    /// Returns a handle to the entry for `key`, inserting it if needed.
    ///
    /// Returns `None` if the address derived for `key` already belongs to another key.
    pub(super) fn get(&self, key: &K) -> Option<MappedAddrHandle<K, MappedAddr<S>>> {
        let mut inner = lock(&self.inner);
        if let Some(entry) = inner.addrs.get(key).and_then(Weak::upgrade) {
            return Some(MappedAddrHandle(entry));
        }
        let addr = self.derive_addr(key);
        if let Some(other) = inner.lookup.get(&addr).and_then(Weak::upgrade) {
            warn!(?addr, ?key, other = ?other.key, "mapped address collision");
            return None;
        }
        let entry = Arc::new(Entry {
            key: key.clone(),
            addr,
            map: Arc::downgrade(&self.inner),
        });
        inner.addrs.insert(key.clone(), Arc::downgrade(&entry));
        inner.lookup.insert(addr, Arc::downgrade(&entry));
        trace!(?addr, ?key, "inserted new addr");
        Some(MappedAddrHandle(entry))
    }

    /// Returns a handle to the entry for `addr`, if one exists.
    pub(super) fn lookup(
        &self,
        addr: &MappedAddr<S>,
    ) -> Option<MappedAddrHandle<K, MappedAddr<S>>> {
        let inner = lock(&self.inner);
        let entry = inner.lookup.get(addr).and_then(Weak::upgrade)?;
        Some(MappedAddrHandle(entry))
    }

    /// Returns the key for `addr`, if an entry exists.
    pub(super) fn lookup_key(&self, addr: &MappedAddr<S>) -> Option<K> {
        self.lookup(addr).map(|handle| handle.key().clone())
    }

    /// Returns the number of entries.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        lock(&self.inner).addrs.len()
    }

    /// Derives a new addr for the key.
    ///
    /// Addresses need to be derived from the key in a reproducible way, so that some
    /// stateless QUIC operations like Retry packets can remain stateless: we can forget
    /// about the mapped address once responded and the next packet from that source will
    /// get the same address.
    ///
    /// Only the local part of the IPv6 address is derived like this, it semantically
    /// `BLAKE3-keyed(secret, "iroh mapped addr v1" || subnet || encode(key))[0..8]`.
    fn derive_addr(&self, key: &K) -> MappedAddr<S> {
        let mut hasher = blake3::Hasher::new_keyed(&self.secret);
        hasher.update(ADDR_DOMAIN);
        hasher.update(&S::SUBNET);
        key.hash_into(&mut hasher);
        let mut interface_id = [0u8; 8];
        hasher.finalize_xof().fill(&mut interface_id);
        MappedAddr::from_interface_id(interface_id)
    }
}

#[derive(Debug)]
struct AddrMapInner<K: Eq + Hash, V: Eq + Hash> {
    addrs: HashMap<K, Weak<Entry<K, V>>>,
    lookup: FxHashMap<V, Weak<Entry<K, V>>>,
}

// Manual impl because derive ends up requiring T: Default.
impl<K: Eq + Hash, V: Eq + Hash> Default for AddrMapInner<K, V> {
    fn default() -> Self {
        Self {
            addrs: Default::default(),
            lookup: Default::default(),
        }
    }
}

/// A reference keeping an [`AddrMap`] entry alive.
///
/// The entry is removed from the map when the last handle is dropped.
pub(crate) struct MappedAddrHandle<K: Eq + Hash, V: Eq + Hash>(Arc<Entry<K, V>>);

impl<K: Eq + Hash, V: Eq + Hash + fmt::Debug> fmt::Debug for MappedAddrHandle<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("MappedAddrHandle")
            .field(&self.0.addr)
            .finish()
    }
}

impl<K: Eq + Hash, V: Eq + Hash> Clone for MappedAddrHandle<K, V> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<K: Eq + Hash, V: Eq + Hash + Copy> MappedAddrHandle<K, V> {
    /// Returns the key of the entry.
    pub(crate) fn key(&self) -> &K {
        &self.0.key
    }

    /// Returns the mapped address of the entry.
    pub(crate) fn addr(&self) -> V {
        self.0.addr
    }
}

/// A handle to a [`RelayMappedAddr`] entry.
pub(crate) type RelayAddrHandle = MappedAddrHandle<(RelayUrl, EndpointId), RelayMappedAddr>;

/// A handle to a [`CustomMappedAddr`] entry.
pub(crate) type CustomAddrHandle = MappedAddrHandle<CustomAddr, CustomMappedAddr>;

/// A handle to an [`EndpointIdMappedAddr`] entry.
pub(crate) type EndpointIdAddrHandle = MappedAddrHandle<EndpointId, EndpointIdMappedAddr>;

/// A handle to a mapped address entry.
///
/// Once this handle is dropped it is removed again from the address map. So it must be kept
/// alive for the duration the entry is expected to stay in the map.
#[derive(Debug, Clone)]
pub(crate) enum MappedAddrEntry {
    /// A relay entry.
    Relay(RelayAddrHandle),
    /// A custom transport entry.
    Custom(#[allow(dead_code, reason = "only kept alive")] CustomAddrHandle),
}

#[derive(Debug)]
struct Entry<K: Eq + Hash, V: Eq + Hash> {
    key: K,
    addr: V,
    map: Weak<Mutex<AddrMapInner<K, V>>>,
}

impl<K: Eq + Hash, V: Eq + Hash> Drop for Entry<K, V> {
    fn drop(&mut self) {
        let Some(map) = self.map.upgrade() else {
            return;
        };
        let mut inner = lock(&map);
        // `get` may have replaced this entry with a new one for the same key while this
        // drop waited for the lock.
        let this: *const Self = self;
        if inner
            .addrs
            .get(&self.key)
            .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), this))
        {
            inner.addrs.remove(&self.key);
        }
        if inner
            .lookup
            .get(&self.addr)
            .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), this))
        {
            inner.lookup.remove(&self.addr);
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use iroh_base::SecretKey;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    struct CollidingKey(u8);

    impl MappedAddrKey for CollidingKey {
        fn hash_into(&self, _hasher: &mut blake3::Hasher) {}
    }

    fn relay_key(n: u8) -> (RelayUrl, EndpointId) {
        let url: RelayUrl = "https://relay.example".parse().expect("valid url");
        (url, SecretKey::from_bytes(&[n; 32]).public())
    }

    #[test]
    fn test_get_is_deterministic() {
        let map = AddrMap::<_, RelayMappedAddr>::default();
        let handle = map.get(&relay_key(1)).unwrap();
        assert_eq!(map.get(&relay_key(1)).unwrap().addr(), handle.addr());
        assert_ne!(map.get(&relay_key(2)).unwrap().addr(), handle.addr());
        assert_eq!(map.lookup_key(&handle.addr()), Some(relay_key(1)));
    }

    #[test]
    fn test_get_differs_between_maps() {
        let a = AddrMap::<_, RelayMappedAddr>::default();
        let b = AddrMap::<_, RelayMappedAddr>::default();
        assert_ne!(
            a.get(&relay_key(1)).unwrap().addr(),
            b.get(&relay_key(1)).unwrap().addr()
        );
    }

    #[test]
    fn test_get_refuses_collision() {
        let map = AddrMap::<_, CustomMappedAddr>::default();
        let handle = map.get(&CollidingKey(1)).unwrap();
        assert!(map.get(&CollidingKey(2)).is_none());
        assert_eq!(map.lookup_key(&handle.addr()), Some(CollidingKey(1)));
    }

    #[test]
    fn test_get_after_drop_reuses_collided_addr() {
        let map = AddrMap::<_, CustomMappedAddr>::default();
        let addr = map.get(&CollidingKey(1)).unwrap().addr();
        let handle = map.get(&CollidingKey(2)).unwrap();
        assert_eq!(handle.addr(), addr);
    }

    #[test]
    fn test_drop_last_handle_removes_entry() {
        let map = AddrMap::<_, RelayMappedAddr>::default();
        let handle = map.get(&relay_key(1)).unwrap();
        let clone = handle.clone();
        let addr = handle.addr();
        drop(handle);
        assert_eq!(map.len(), 1);
        drop(clone);
        assert_eq!(map.len(), 0);
        assert!(map.lookup(&addr).is_none());
    }

    #[test]
    fn test_drop_keeps_recreated_entry() {
        let map = AddrMap::<_, RelayMappedAddr>::default();
        let old = map.get(&relay_key(1)).unwrap();
        let entry = Arc::into_inner(old.0).unwrap();
        // The old entry is dead but its drop has not run yet, as when it waits for the lock.
        let new = map.get(&relay_key(1)).unwrap();
        drop(entry);
        assert_eq!(map.lookup_key(&new.addr()), Some(relay_key(1)));
        assert_eq!(map.len(), 1);
    }
}
