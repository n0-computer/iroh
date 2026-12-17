//! The various mapped addresses we use.

//! We use non-IP transports to carry datagrams.  Yet Noq needs to address those
//! transports using IPv6 addresses.  These defines mappings of several IPv6 Unique Local
//! Address ranges we use to keep track of the various "fake" address types we use.

use std::{
    collections::HashMap,
    fmt,
    hash::Hash,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6},
    sync::{Arc, Mutex, PoisonError},
};

use iroh_base::{CustomAddr, EndpointId, RelayUrl};
use n0_error::{e, stack_error};
use rand::Rng;
use rustc_hash::FxHashMap;
use tracing::{trace, warn};

/// The Prefix/L of all Unique Local Addresses.
const ADDR_PREFIXL: u8 = 0xfd;

/// The Global ID used in n0's Unique Local Addresses.
const ADDR_GLOBAL_ID: [u8; 5] = [0x15, 0x07, 0x0a, 0x51, 0x0b];

/// The domain separator for deriving mapped addresses.
const ADDR_DOMAIN: &[u8] = b"iroh mapped addr v1";

/// The Subnet ID for [`RelayMappedAddr]: fd15:70a:510b:1::/64.
const RELAY_MAPPED_SUBNET: [u8; 2] = [0x00, 0x01];

/// The Subnet ID for [`CustomMappedAddr`]: fd15:70a:510b:3::/64.
const CUSTOM_MAPPED_SUBNET: [u8; 2] = [0x00, 0x03];

/// The Subnet ID for [`EndpointIdMappedAddr`]: fd15:70a:510b::/64.
const ENDPOINT_ID_SUBNET: [u8; 2] = [0x00, 0x00];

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

/// Generic mapped address.
///
/// Allows implementing [`AddrMap`].
pub(crate) trait MappedAddr: Sized {
    /// The subnet ID of this address type.
    const SUBNET: [u8; 2];

    /// Wraps an address in [`Self::SUBNET`] without checking it.
    fn from_ipv6(addr: Ipv6Addr) -> Self;

    /// Returns a consistent [`SocketAddr`] for the mapped addr.
    ///
    /// This socket address does not have a routable IP address.  It uses a fake but
    /// consistent port number, since the port does not play a role in the addressing.  This
    /// socket address is only to be used to pass into Noq.
    fn private_socket_addr(&self) -> SocketAddr;

    /// Returns the address in [`Self::SUBNET`] with the given interface ID.
    fn from_interface_id(interface_id: [u8; 8]) -> Self {
        let [g0, g1, g2, g3, g4] = ADDR_GLOBAL_ID;
        let [s0, s1] = Self::SUBNET;
        let [i0, i1, i2, i3, i4, i5, i6, i7] = interface_id;
        Self::from_ipv6(Ipv6Addr::from([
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
        ]))
    }
}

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
/// It is but a newtype around an IPv6 Unique Local Addr.  And in our QUIC-facing socket
/// APIs like [`noq::AsyncUdpSocket`] it comes in as the inner [`Ipv6Addr`], in those
/// interfaces we have to be careful to do the conversion to this type.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub(crate) struct EndpointIdMappedAddr(Ipv6Addr);

impl MappedAddr for EndpointIdMappedAddr {
    const SUBNET: [u8; 2] = ENDPOINT_ID_SUBNET;

    fn from_ipv6(addr: Ipv6Addr) -> Self {
        Self(addr)
    }

    /// Returns a consistent [`SocketAddr`] for the [`EndpointIdMappedAddr`].
    ///
    /// This socket address does not have a routable IP address and port.
    ///
    /// This uses a made-up port number, since the port does not play a role in the
    /// addressing.  This socket address is only to be used to pass into Noq.
    fn private_socket_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::from(self.0), MAPPED_PORT)
    }
}

impl std::fmt::Display for EndpointIdMappedAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "EndpointIdMappedAddr({})", self.0)
    }
}

impl TryFrom<Ipv6Addr> for EndpointIdMappedAddr {
    type Error = EndpointIdMappedAddrError;

    fn try_from(value: Ipv6Addr) -> Result<Self, Self::Error> {
        let octets = value.octets();
        if octets[0] == ADDR_PREFIXL
            && octets[1..6] == ADDR_GLOBAL_ID
            && octets[6..8] == ENDPOINT_ID_SUBNET
        {
            return Ok(Self(value));
        }
        Err(e!(EndpointIdMappedAddrError))
    }
}

/// Can occur when converting a [`SocketAddr`] to an [`EndpointIdMappedAddr`]
#[stack_error(derive, add_meta)]
#[error("Failed to convert")]
pub(crate) struct EndpointIdMappedAddrError;

/// An Ipv6 ULA address, identifying a relay path for a [`crate::EndpointId`].
///
/// Since iroh endpoint are reachable via a relay server we have a network path indicated by
/// the `(EndpointId, RelayUrl)`.  However Noq can only handle socket addresses, so we use
/// IPv6 addresses in a private IPv6 Unique Local Address range, which map to a unique
/// `(EndointId, RelayUrl)` pair.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub(crate) struct RelayMappedAddr(Ipv6Addr);

impl MappedAddr for RelayMappedAddr {
    const SUBNET: [u8; 2] = RELAY_MAPPED_SUBNET;

    fn from_ipv6(addr: Ipv6Addr) -> Self {
        Self(addr)
    }

    /// Returns a consistent [`SocketAddr`] for the [`RelayMappedAddr`].
    ///
    /// This socket address does not have a routable IP address and port.
    ///
    /// This uses a made-up port number, since the port does not play a role in the
    /// addressing.  This socket address is only to be used to pass into Noq.
    fn private_socket_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::from(self.0), MAPPED_PORT)
    }
}

impl TryFrom<Ipv6Addr> for RelayMappedAddr {
    type Error = RelayMappedAddrError;

    fn try_from(value: Ipv6Addr) -> std::result::Result<Self, Self::Error> {
        let octets = value.octets();
        if octets[0] == ADDR_PREFIXL
            && octets[1..6] == ADDR_GLOBAL_ID
            && octets[6..8] == RELAY_MAPPED_SUBNET
        {
            return Ok(Self(value));
        }
        Err(e!(RelayMappedAddrError))
    }
}

/// Can occur when converting a [`SocketAddr`] to an [`RelayMappedAddr`]
#[stack_error(derive, add_meta)]
#[error("Failed to convert")]
pub(crate) struct RelayMappedAddrError;

impl std::fmt::Display for RelayMappedAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "RelayMappedAddr({})", self.0)
    }
}

/// An Ipv6 ULA address, identifying a custom transport path.
///
/// Custom transports allow user-defined transport mechanisms. However Noq can only handle
/// socket addresses, so we use IPv6 addresses in a private IPv6 Unique Local Address range,
/// which map to a unique [`iroh_base::CustomAddr`].
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub(crate) struct CustomMappedAddr(Ipv6Addr);

impl MappedAddr for CustomMappedAddr {
    const SUBNET: [u8; 2] = CUSTOM_MAPPED_SUBNET;

    fn from_ipv6(addr: Ipv6Addr) -> Self {
        Self(addr)
    }

    /// Returns a consistent [`SocketAddr`] for the [`CustomMappedAddr`].
    ///
    /// This socket address does not have a routable IP address and port.
    ///
    /// This uses a made-up port number, since the port does not play a role in the
    /// addressing.  This socket address is only to be used to pass into Noq.
    fn private_socket_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::from(self.0), MAPPED_PORT)
    }
}

impl TryFrom<IpAddr> for CustomMappedAddr {
    type Error = CustomMappedAddrError;

    fn try_from(value: IpAddr) -> std::result::Result<Self, Self::Error> {
        match value {
            IpAddr::V4(_) => Err(e!(CustomMappedAddrError)),
            IpAddr::V6(addr) => addr.try_into(),
        }
    }
}

impl TryFrom<Ipv6Addr> for CustomMappedAddr {
    type Error = CustomMappedAddrError;

    fn try_from(value: Ipv6Addr) -> std::result::Result<Self, Self::Error> {
        let octets = value.octets();
        if octets[0] == ADDR_PREFIXL
            && octets[1..6] == ADDR_GLOBAL_ID
            && octets[6..8] == CUSTOM_MAPPED_SUBNET
        {
            return Ok(Self(value));
        }
        Err(e!(CustomMappedAddrError))
    }
}

/// Can occur when converting a [`SocketAddr`] to a [`CustomMappedAddr`]
#[stack_error(derive, add_meta)]
#[error("Failed to convert")]
pub(crate) struct CustomMappedAddrError;

impl std::fmt::Display for CustomMappedAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "CustomMappedAddr({})", self.0)
    }
}

/// A bi-directional map between a key and a [`MappedAddr`].
///
/// Addresses are derived from the key with a secret random key, so they are stable for the
/// lifetime of the map but unpredictable from the outside.
///
/// The forward map uses the standard library's randomly seeded hasher because keys may be
/// chosen by remotes whereas the reverse map uses `FxHashMap` because mapped addresses are
/// unpredictable.
#[derive(Debug, Clone)]
pub(super) struct AddrMap<K, V> {
    secret: [u8; 32],
    inner: Arc<Mutex<AddrMapInner<K, V>>>,
}

// Manual impl because derive ends up requiring T: Default.
impl<K, V> Default for AddrMap<K, V> {
    fn default() -> Self {
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        Self {
            secret,
            inner: Default::default(),
        }
    }
}

impl<K, V> AddrMap<K, V>
where
    K: MappedAddrKey + Eq + Hash + Clone + fmt::Debug,
    V: MappedAddr + Eq + Hash + Copy + fmt::Debug,
{
    /// Returns the [`MappedAddr`] for `key`, inserting it if needed.
    ///
    /// Returns `None` if the address derived for `key` already belongs to another key.
    pub(super) fn get(&self, key: &K) -> Option<V> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(addr) = inner.addrs.get(key) {
            return Some(*addr);
        }
        let addr = self.derive_addr(key);
        if let Some(other) = inner.lookup.get(&addr) {
            warn!(?addr, ?key, ?other, "mapped address collision");
            return None;
        }
        inner.addrs.insert(key.clone(), addr);
        inner.lookup.insert(addr, key.clone());
        trace!(?addr, ?key, "inserted new addr");
        Some(addr)
    }

    /// Performs the reverse lookup.
    pub(super) fn lookup(&self, addr: &V) -> Option<K> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.lookup.get(addr).cloned()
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
    fn derive_addr(&self, key: &K) -> V {
        let mut hasher = blake3::Hasher::new_keyed(&self.secret);
        hasher.update(ADDR_DOMAIN);
        hasher.update(&V::SUBNET);
        key.hash_into(&mut hasher);
        let mut interface_id = [0u8; 8];
        hasher.finalize_xof().fill(&mut interface_id);
        V::from_interface_id(interface_id)
    }
}

#[derive(Debug)]
struct AddrMapInner<K, V> {
    addrs: HashMap<K, V>,
    lookup: FxHashMap<V, K>,
}

// Manual impl because derive ends up requiring T: Default.
impl<K, V> Default for AddrMapInner<K, V> {
    fn default() -> Self {
        Self {
            addrs: Default::default(),
            lookup: Default::default(),
        }
    }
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
        let addr = map.get(&relay_key(1)).unwrap();
        assert_eq!(map.get(&relay_key(1)), Some(addr));
        assert_ne!(map.get(&relay_key(2)), Some(addr));
        assert_eq!(map.lookup(&addr), Some(relay_key(1)));
    }

    #[test]
    fn test_get_differs_between_maps() {
        let a = AddrMap::<_, RelayMappedAddr>::default();
        let b = AddrMap::<_, RelayMappedAddr>::default();
        assert_ne!(a.get(&relay_key(1)), b.get(&relay_key(1)));
    }

    #[test]
    fn test_get_refuses_collision() {
        let map = AddrMap::<_, CustomMappedAddr>::default();
        let addr = map.get(&CollidingKey(1)).unwrap();
        assert_eq!(map.get(&CollidingKey(2)), None);
        assert_eq!(map.lookup(&addr), Some(CollidingKey(1)));
    }
}
