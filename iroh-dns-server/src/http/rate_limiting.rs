use std::{
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use governor::{clock::QuantaInstant, middleware::NoOpMiddleware};
use http::Request;
use serde::{Deserialize, Serialize};
use tower_governor::{
    GovernorError, GovernorLayer,
    governor::GovernorConfigBuilder,
    key_extractor::{KeyExtractor, PeerIpKeyExtractor, SmartIpKeyExtractor},
};

/// Bits of an IPv6 address naming its /64 network.
const IPV6_NETWORK_MASK: u128 = u128::MAX << 64;

/// Rate limiting strategy for the HTTP server.
#[derive(Debug, Deserialize, Default, Serialize, Clone)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum RateLimitConfig {
    /// Disables rate limiting entirely.
    Disabled,
    /// Rate limits by the connection's peer IP address, or its /64 network for IPv6.
    ///
    /// See [`PeerIpKeyExtractor`].
    ///
    /// [`PeerIpKeyExtractor`]: https://docs.rs/tower_governor/latest/tower_governor/key_extractor/struct.PeerIpKeyExtractor.html
    #[default]
    Simple,
    /// Rate limits by the client IP, extracted from reverse-proxy headers, or its /64 network for
    /// IPv6.
    ///
    /// Uses the headers commonly set by reverse proxies (for example
    /// `X-Forwarded-For`) to extract the original client IP, falling back to the
    /// connection's peer IP address. See [`SmartIpKeyExtractor`].
    ///
    /// Clients can set these headers themselves. Use this mode only behind a reverse proxy
    /// that sets them.
    ///
    /// [`SmartIpKeyExtractor`]: https://docs.rs/tower_governor/latest/tower_governor/key_extractor/struct.SmartIpKeyExtractor.html
    Smart,
}

impl Default for &RateLimitConfig {
    fn default() -> Self {
        &RateLimitConfig::Simple
    }
}

/// Keys requests by the client's IPv4 address or IPv6 /64 network.
///
/// The client IP is the peer address, or for [`Self::Smart`] the one a reverse proxy reports.
#[derive(Debug, Clone, Copy)]
pub(super) enum ClientIpKeyExtractor {
    Peer,
    Smart,
}

impl KeyExtractor for ClientIpKeyExtractor {
    type Key = IpAddr;

    fn extract<T>(&self, req: &Request<T>) -> Result<Self::Key, GovernorError> {
        let ip = match self {
            Self::Peer => PeerIpKeyExtractor.extract(req)?,
            Self::Smart => SmartIpKeyExtractor.extract(req)?,
        };
        // A listener on `::` reports IPv4 peers as IPv4-mapped IPv6 addresses.
        let key = match ip.to_canonical() {
            IpAddr::V4(addr) => IpAddr::V4(addr),
            IpAddr::V6(addr) => IpAddr::V6(Ipv6Addr::from_bits(addr.to_bits() & IPV6_NETWORK_MASK)),
        };
        Ok(key)
    }
}

/// Create the default rate-limiting layer.
///
/// This spawns a background thread to clean up the rate limiting cache.
pub(super) fn create<RespBody>(
    rate_limit_config: &RateLimitConfig,
) -> Option<GovernorLayer<ClientIpKeyExtractor, NoOpMiddleware<QuantaInstant>, RespBody>> {
    let key_extractor = match rate_limit_config {
        RateLimitConfig::Disabled => {
            tracing::info!("Rate limiting disabled");
            return None;
        }
        RateLimitConfig::Simple => ClientIpKeyExtractor::Peer,
        RateLimitConfig::Smart => ClientIpKeyExtractor::Smart,
    };

    tracing::info!("Rate limiting enabled ({rate_limit_config:?})");

    // Configure rate limiting:
    // * allow bursts with up to five requests per IP address
    // * replenish one element every two seconds
    let mut governor_conf_builder = GovernorConfigBuilder::default().key_extractor(key_extractor);
    // governor_conf_builder.use_headers()
    governor_conf_builder.per_second(4);
    governor_conf_builder.burst_size(2);

    let governor_conf = governor_conf_builder
        .finish()
        .expect("failed to build rate-limiting governor");

    let governor_conf = Arc::new(governor_conf);

    // The governor needs a background task for garbage collection (to clear expired records)
    let gc_interval = Duration::from_secs(60);
    let governor_limiter = governor_conf.limiter().clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(gc_interval);
            tracing::debug!("rate limiting storage size: {}", governor_limiter.len());
            governor_limiter.retain_recent();
        }
    });

    Some(GovernorLayer::new(governor_conf))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};

    use axum::{
        body::Body,
        extract::{ConnectInfo, Request},
        handler::Handler,
    };
    use http::{HeaderValue, StatusCode};

    use super::*;

    #[tokio::test]
    async fn ipv6_addresses_of_one_prefix_share_rate_limit() {
        let handler = (|| async {}).layer(create(&RateLimitConfig::Simple).expect("enabled"));
        let mut statuses = Vec::new();
        for peer in [
            "2001:db8:bad:cafe::1",
            "2001:db8:bad:cafe::2",
            "2001:db8:bad:cafe::3",
        ] {
            let peer: IpAddr = peer.parse().expect("valid address");
            let mut request = Request::new(Body::empty());
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(peer, 1234)));
            statuses.push(handler.clone().call(request, ()).await.status());
        }
        assert_eq!(
            statuses,
            [
                StatusCode::OK,
                StatusCode::OK,
                StatusCode::TOO_MANY_REQUESTS
            ]
        );
    }

    #[tokio::test]
    async fn smart_rate_limit_keys_on_forwarded_address() {
        let handler = (|| async {}).layer(create(&RateLimitConfig::Smart).expect("enabled"));
        let proxy = SocketAddr::from(([192, 0, 2, 1], 1234));
        let mut statuses = Vec::new();
        for forwarded_for in [
            "203.0.113.66",
            "203.0.113.66",
            "203.0.113.66",
            "198.51.100.7",
        ] {
            let mut request = Request::new(Body::empty());
            request.extensions_mut().insert(ConnectInfo(proxy));
            request
                .headers_mut()
                .insert("x-forwarded-for", HeaderValue::from_static(forwarded_for));
            statuses.push(handler.clone().call(request, ()).await.status());
        }
        assert_eq!(
            statuses,
            [
                StatusCode::OK,
                StatusCode::OK,
                StatusCode::TOO_MANY_REQUESTS,
                StatusCode::OK
            ]
        );
    }

    #[tokio::test]
    async fn simple_rate_limit_ignores_forwarded_address() {
        let handler = (|| async {}).layer(create(&RateLimitConfig::Simple).expect("enabled"));
        let peer = SocketAddr::from(([192, 0, 2, 1], 1234));
        let mut statuses = Vec::new();
        for forwarded_for in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
            let mut request = Request::new(Body::empty());
            request.extensions_mut().insert(ConnectInfo(peer));
            request
                .headers_mut()
                .insert("x-forwarded-for", HeaderValue::from_static(forwarded_for));
            statuses.push(handler.clone().call(request, ()).await.status());
        }
        assert_eq!(
            statuses,
            [
                StatusCode::OK,
                StatusCode::OK,
                StatusCode::TOO_MANY_REQUESTS
            ]
        );
    }

    fn peer_key(peer: &str) -> IpAddr {
        let peer: IpAddr = peer.parse().expect("valid address");
        let mut request = Request::new(Body::empty());
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(peer, 1234)));
        ClientIpKeyExtractor::Peer
            .extract(&request)
            .expect("peer address")
    }

    #[test]
    fn ipv4_mapped_peers_keep_their_own_key() {
        assert_eq!(peer_key("::ffff:192.0.2.1"), peer_key("192.0.2.1"));
        assert_ne!(peer_key("::ffff:192.0.2.1"), peer_key("::ffff:192.0.2.2"));
    }

    #[test]
    fn ipv6_networks_keep_their_own_key() {
        assert_eq!(
            peer_key("2001:db8:bad:cafe::1"),
            peer_key("2001:db8:bad:cafe:8000::1")
        );
        assert_ne!(
            peer_key("2001:db8:bad:cafe::1"),
            peer_key("2001:db8:bad:caff::1")
        );
    }
}
