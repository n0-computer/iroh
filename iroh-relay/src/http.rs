//! HTTP-specific constants for the relay server and client.

use http::{HeaderName, HeaderValue};
use n0_error::stack_error;

#[cfg(feature = "server")]
pub(crate) const WEBSOCKET_UPGRADE_PROTOCOL: &str = "websocket";
#[cfg(feature = "server")] // only used in the server for now
pub(crate) const SUPPORTED_WEBSOCKET_VERSION: &str = "13";

/// The HTTP path under which the relay accepts relaying connections.
///
/// Relaying connections are made over websockets and a custom upgrade protocol.
#[deprecated(
    since = "1.4.0",
    note = "Use `RELAY_RELATIVE_PATH`, joined onto the relay URL"
)]
pub const RELAY_PATH: &str = "/relay";
/// The HTTP path under which the relay allows doing latency queries for testing.
#[deprecated(
    since = "1.4.0",
    note = "Use `RELAY_PROBE_RELATIVE_PATH`, joined onto the relay URL"
)]
pub const RELAY_PROBE_PATH: &str = "/ping";

/// The path relaying connections are made on, relative to the relay URL.
///
/// Clients join it onto the relay URL, so a relay served under a path prefix
/// keeps it: `https://example.com/prefix/` gives `https://example.com/prefix/relay`.
pub const RELAY_RELATIVE_PATH: &str = "relay";
/// The path latency probes are made on, relative to the relay URL.
///
/// It is joined onto the relay URL in the same way as [`RELAY_RELATIVE_PATH`].
pub const RELAY_PROBE_RELATIVE_PATH: &str = "ping";

/// The HTTP header name for relay client authentication
pub const CLIENT_AUTH_HEADER: HeaderName = HeaderName::from_static("x-iroh-relay-client-auth-v1");

/// The URL query parameter name used to pass the authorization token when
/// HTTP headers are not available (notably, in browsers).
#[cfg(any(wasm_browser, feature = "server"))]
pub(crate) const AUTH_TOKEN_URL_QUERY_PARAM: &str = "token";

/// The relay protocol version negotiated between client and server.
///
/// Sent as the websocket sub-protocol header `Sec-Websocket-Protocol` from
/// the client. The server picks the best supported version and replies with it.
///
/// Variants are ordered by preference (highest first), so the [`Ord`] impl
/// can be used during negotiation to pick the best version.
///
/// [`ProtocolVersion::default()`] returns [`V2`](Self::V2), not the newest version, for
/// backwards compatibility. It is considered deprecated, but cannot be marked as such:
/// prefer naming the version you need instead, for example [`Self::V3`] or [`Self::OLDEST`].
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Default,
    strum::EnumString,
    strum::Display,
    strum::IntoStaticStr,
)]
// Only used by the `all_is_exhaustive` to validate that `Self::ALL` is up to date.
#[cfg_attr(test, derive(strum::EnumCount, test_strategy::Arbitrary))]
#[strum(parse_err_ty = UnsupportedRelayProtocolVersion, parse_err_fn = strum_err_fn)]
#[non_exhaustive]
// Needs to be ordered with newest version last, so that the `Ord` impl orders by latest version as max.
pub enum ProtocolVersion {
    /// Version 1 (the only version supported until iroh 0.98.0)
    #[strum(serialize = "iroh-relay-v1")]
    V1,
    /// Version 2 (added in iroh 0.98.0)
    /// - Removed `Health` frame (id 11)
    /// - Added `Status` frame (id 13)
    #[default]
    #[strum(serialize = "iroh-relay-v2")]
    V2,
    /// Version 3 (added in iroh-relay 1.6.0)
    /// - The handshake challenge signature also covers the canonical relay URL the client dialed,
    ///   preventing a malicious relay from replaying a client's signature to another relay.
    ///
    /// Relay servers only offer this version when configured with their relay URLs.
    #[strum(serialize = "iroh-relay-v3")]
    V3,
}

impl ProtocolVersion {
    /// All supported protocol versions, in order of preference (newest first).
    //
    // This list needs to be maintained by hand; the `all_is_exhaustive` test in this module
    // asserts that the length matches the actual variant count via a `cfg(test)`-only
    // `strum::EnumCount` derive.
    pub const ALL: &'static [Self] = &[Self::V3, Self::V2, Self::V1];

    /// Versions supported by the deprecated legacy handshake, newest first.
    const LEGACY: &'static [Self] = &[Self::V2, Self::V1];

    /// Returns the identifiers of protocol versions before v3, in order of preference.
    ///
    /// Excludes v3 and later because servers advertising them must run
    /// `handshake::serverside_url_bound` with configured relay URLs.
    #[deprecated(
        since = "1.6.0",
        note = "Only lists versions before v3. Use `ProtocolVersion::ALL` or `at_least` instead"
    )]
    pub fn all() -> impl Iterator<Item = &'static str> {
        Self::LEGACY.iter().map(ProtocolVersion::to_str)
    }

    /// The oldest supported protocol version.
    pub const OLDEST: Self = Self::V1;

    /// Returns all supported protocol versions at or above `min`, newest first.
    pub fn at_least(min: Self) -> impl Iterator<Item = Self> {
        Self::ALL
            .iter()
            .copied()
            .filter(move |version| *version >= min)
    }

    /// Returns a comma-separated string of the version identifiers from [`Self::all`].
    #[deprecated(
        since = "1.6.0",
        note = "Only lists versions before v3. Use `ProtocolVersion::ALL` or `at_least` instead"
    )]
    pub fn all_joined() -> String {
        Self::join(Self::LEGACY.iter().copied())
    }

    /// Joins `versions` into a comma-separated list of protocol identifiers, suitable for
    /// a `Sec-WebSocket-Protocol` header, for example `"iroh-relay-v3, iroh-relay-v2"`.
    pub(crate) fn join(versions: impl IntoIterator<Item = Self>) -> String {
        versions
            .into_iter()
            .map(|version| version.to_str())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Returns [`Self::all_joined`] as an HTTP header value.
    #[deprecated(
        since = "1.6.0",
        note = "Only lists versions before v3. Use `ProtocolVersion::ALL` or `at_least` instead"
    )]
    #[allow(deprecated)]
    pub fn all_as_header_value() -> HeaderValue {
        HeaderValue::from_bytes(Self::all_joined().as_bytes()).expect("valid header name")
    }

    /// Returns whether this version binds the handshake signature to the relay URL.
    pub(crate) fn binds_relay_url(self) -> bool {
        self >= Self::V3
    }

    /// Returns the protocol version identifier string.
    pub fn to_str(&self) -> &'static str {
        self.into()
    }

    /// Tries to parse a [`ProtocolVersion`] from `s`.
    ///
    /// Returns `None` if `s` is not a valid protocol version string.
    pub fn match_from_str(s: &str) -> Option<Self> {
        Self::try_from(s).ok()
    }

    /// Returns this protocol version as an HTTP header value.
    pub fn to_header_value(&self) -> HeaderValue {
        HeaderValue::from_static(self.to_str())
    }
}

/// Error returned when the relay protocol version is not recognized.
#[stack_error(derive)]
#[error("Relay protocol version is not supported")]
pub struct UnsupportedRelayProtocolVersion;

fn strum_err_fn(_item: &str) -> UnsupportedRelayProtocolVersion {
    UnsupportedRelayProtocolVersion::new()
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use strum::EnumCount;

    use super::*;

    #[test]
    fn paths_join_onto_the_relay_url() {
        let join = |base: &str, path| {
            url::Url::parse(base)
                .unwrap()
                .join(path)
                .unwrap()
                .to_string()
        };
        assert_eq!(
            join("https://example.com", RELAY_RELATIVE_PATH),
            "https://example.com/relay"
        );
        assert_eq!(
            join("https://example.com/", RELAY_PROBE_RELATIVE_PATH),
            "https://example.com/ping"
        );
        assert_eq!(
            join("https://example.com/prefix/", RELAY_RELATIVE_PATH),
            "https://example.com/prefix/relay"
        );
        assert_eq!(
            join("https://example.com/a/b/", RELAY_PROBE_RELATIVE_PATH),
            "https://example.com/a/b/ping"
        );
    }

    #[test]
    fn all_is_exhaustive() {
        // `EnumCount::COUNT` is the actual variant count, derived at compile
        // time. If a new variant is added without being listed in `ALL`, the
        // lengths diverge and this test fails.
        assert_eq!(ProtocolVersion::ALL.len(), ProtocolVersion::COUNT);
        for &v in ProtocolVersion::ALL {
            assert_eq!(ProtocolVersion::from_str(v.to_str()).unwrap(), v);
        }
    }
}
