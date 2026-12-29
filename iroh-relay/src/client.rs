//! Exposes [`Client`], which allows to establish connections to a relay server.
//!
//! Based on tailscale/derp/derphttp/derphttp_client.go

use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{self, Poll},
};

use conn::Conn;
use iroh_base::{RelayUrl, SecretKey};
#[cfg(not(wasm_browser))]
use iroh_dns::dns::{DnsError, DnsResolver};
#[cfg(wasm_browser)]
use n0_error::StdResultExt;
use n0_error::{AnyError, e, stack_error};
use n0_future::{
    Sink, Stream,
    split::{SplitSink, SplitStream, split},
    time,
};
use tracing::{debug, trace};
use url::Url;

pub use self::conn::{RecvError, SendError};
#[cfg(not(wasm_browser))]
use crate::socket::ConfigureSocket;
use crate::{
    KeyCache,
    http::{ProtocolVersion, RELAY_RELATIVE_PATH},
    protos::{
        handshake,
        relay::{ClientToRelayMsg, RelayToClientMsg},
    },
};

pub(crate) mod conn;
#[cfg(not(wasm_browser))]
pub(crate) mod streams;
#[cfg(not(wasm_browser))]
mod tls;
#[cfg(not(wasm_browser))]
mod util;

/// Connection errors.
///
/// `ConnectError` contains `DialError`, errors that can occur while dialing the
/// relay, as well as errors that occur while creating or maintaining a connection.
#[stack_error(derive, add_meta, from_sources)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum ConnectError {
    #[error("Invalid URL for websocket: {url}")]
    InvalidWebsocketUrl { url: Url },
    #[error("Invalid relay URL: {url}")]
    InvalidRelayUrl { url: Url },
    /// Error returned from the underlying WebSocket stream while establishing the connection.
    ///
    /// The concrete error type is `tokio_websockets::Error` on native targets and
    /// `ws_stream_wasm::WsErr` on `wasm_browser` targets. Use [`AnyError::downcast_ref`] to
    /// recover it. Note that the concrete downcast type is not covered by any semver
    /// guarantees and may change between releases.
    #[error(transparent)]
    Websocket { source: AnyError },
    #[error(
        "Server replied with invalid iroh-relay version header: {}",
        server_version.as_deref().unwrap_or("<empty>")
    )]
    BadVersionHeader { server_version: Option<String> },
    /// The relay server supports none of the protocol versions the client offered.
    ///
    /// The client offers the versions at or above [`ClientBuilder::min_protocol_version`].
    /// Relay servers reject a client offering none of their versions with HTTP 426 Upgrade
    /// Required since iroh-relay 1.6.0. Older relays reject it with HTTP 400 instead, which
    /// surfaces as an unspecific [`ConnectError::Websocket`].
    ///
    /// `wasm_browser` builds also surface this error as [`ConnectError::Websocket`],
    /// because the browser WebSocket API hides the HTTP status.
    #[error(
        "Relay server supports none of the offered protocol versions: {}",
        ProtocolVersion::join(ProtocolVersion::at_least(*min_version))
    )]
    NoCommonProtocolVersion { min_version: ProtocolVersion },
    #[error("Authorization token set to a string that is not a valid HTTP header value")]
    InvalidAuthToken,
    #[error(transparent)]
    Handshake {
        #[error(std_err)]
        source: handshake::Error,
    },
    #[error(transparent)]
    Dial { source: DialError },
    #[error("Unexpected status during upgrade: {code}")]
    UnexpectedUpgradeStatus { code: hyper::StatusCode },
    #[error("Failed to upgrade response")]
    Upgrade {
        #[error(std_err)]
        source: hyper::Error,
    },
    #[error("Invalid TLS servername")]
    InvalidTlsServername {},
    #[error("No local address available")]
    NoLocalAddr {},
    #[error("tls connection failed")]
    Tls {
        #[error(std_err)]
        source: std::io::Error,
    },
    #[error(
        "No rustls crypto provider configured while both ring and aws-lc-rs feature flags are disabled"
    )]
    MissingCryptoProvider,
    #[cfg(wasm_browser)]
    #[error("The relay protocol is not available in browsers")]
    RelayProtoNotAvailable {},
}

/// Errors that can occur while dialing the relay server.
#[stack_error(derive, add_meta, from_sources)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum DialError {
    #[error("Invalid target port")]
    InvalidTargetPort {},
    #[error(transparent)]
    #[cfg(not(wasm_browser))]
    Dns { source: DnsError },
    #[error(transparent)]
    Timeout {
        #[error(std_err)]
        source: time::Elapsed,
    },
    #[error(transparent)]
    Io {
        #[error(std_err)]
        source: std::io::Error,
    },
    #[error("Invalid URL: {url}")]
    InvalidUrl { url: Url },
    #[error("Failed proxy connection: {status}")]
    ProxyConnectInvalidStatus { status: hyper::StatusCode },
    #[error("Invalid Proxy URL {proxy_url}")]
    ProxyInvalidUrl { proxy_url: Url },
    #[error("failed to establish proxy connection")]
    ProxyConnect {
        #[error(std_err)]
        source: hyper::Error,
    },
    #[error("Invalid proxy TLS servername: {proxy_hostname}")]
    ProxyInvalidTlsServername { proxy_hostname: String },
    #[error("Invalid proxy target port")]
    ProxyInvalidTargetPort {},
}

/// Build a Client.
#[derive(derive_more::Debug, Clone)]
pub struct ClientBuilder {
    /// Default is None
    #[debug("address family selector callback")]
    address_family_selector: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// Server url.
    url: RelayUrl,
    /// TLS verification config.
    tls_config: Option<rustls::ClientConfig>,
    /// HTTP Proxy
    proxy_url: Option<Url>,
    /// The secret key of this client.
    secret_key: SecretKey,
    /// Optional authorization token.
    ///
    /// Sent as an `Authorization: Bearer` header on native targets and as
    /// a `?token=` query parameter under Wasm. See [`ClientBuilder::auth_token`].
    auth_token: Option<String>,
    /// Minimum relay protocol version to negotiate.
    min_protocol_version: ProtocolVersion,
    #[cfg(not(wasm_browser))]
    dns_resolver: DnsResolver,
    /// Cache for public keys of remote endpoints.
    key_cache: KeyCache,
    /// Hook run on the dialed socket before it connects.
    #[cfg(not(wasm_browser))]
    #[debug(skip)]
    configure_socket: Option<ConfigureSocket>,
}

impl ClientBuilder {
    /// Create a new [`ClientBuilder`]
    pub fn new(
        url: impl Into<RelayUrl>,
        secret_key: SecretKey,
        #[cfg(not(wasm_browser))] dns_resolver: DnsResolver,
    ) -> Self {
        ClientBuilder {
            address_family_selector: None,
            url: url.into(),
            tls_config: None,
            proxy_url: None,
            secret_key,
            #[cfg(not(wasm_browser))]
            dns_resolver,
            key_cache: KeyCache::new(128),
            auth_token: None,
            min_protocol_version: ProtocolVersion::OLDEST,
            #[cfg(not(wasm_browser))]
            configure_socket: None,
        }
    }

    /// Sets a hook to configure the socket used for the relay connection.
    ///
    /// Use it to set `SO_MARK` or `SO_BINDTODEVICE` on Linux, or `IP_BOUND_IF`
    /// on Apple platforms. On Windows, `IP_UNICAST_IF` selects an outgoing IPv4
    /// interface and `IPV6_UNICAST_IF` selects an outgoing IPv6 interface;
    /// both take an interface index. The hook's target identifies the family.
    #[cfg(not(wasm_browser))]
    pub fn configure_socket(mut self, configure: ConfigureSocket) -> Self {
        self.configure_socket = Some(configure);
        self
    }

    /// Sets a custom TLS config.
    ///
    /// This is a required option.
    ///
    /// You can construct a [`rustls::ClientConfig`] by combining a [`rustls::crypto::CryptoProvider`]
    /// with a [`tls::CaTlsConfig`] using [`tls::CaTlsConfig::client_config`], for example:
    ///
    /// ```no_run
    /// use std::sync::Arc;
    ///
    /// use iroh_relay::tls::CaTlsConfig;
    ///
    /// let crypto_provider: rustls::crypto::CryptoProvider = todo!();
    /// let client_config = CaTlsConfig::default().client_config(Arc::new(crypto_provider));
    /// ```
    ///
    /// If you enable the tls-ring or tls-aws-lc-rs feature, you can use the enabled crypto provider
    /// by using [`tls::default_provider`].
    ///
    /// [`tls::CaTlsConfig`]: crate::tls::CaTlsConfig
    /// [`tls::CaTlsConfig::client_config`]: crate::tls::CaTlsConfig::client_config
    /// [`tls::default_provider`]: crate::tls::default_provider
    pub fn tls_client_config(mut self, tls_config: rustls::ClientConfig) -> Self {
        self.tls_config = Some(tls_config);
        self
    }

    /// Sets a callback hinting whether to prefer IPv6 when dialing the relay.
    ///
    /// The callback runs on each dial. When it returns `true`, IPv6 addresses
    /// are tried first and IPv4 dials are held back slightly, biasing the
    /// happy-eyeballs race towards IPv6; when it returns `false`, IPv4 is
    /// preferred. Only return `true` when IPv6 is expected to work, since
    /// otherwise the bias just delays the connection.
    pub fn address_family_selector<S>(mut self, selector: S) -> Self
    where
        S: Fn() -> bool + Send + Sync + 'static,
    {
        self.address_family_selector = Some(Arc::new(selector));
        self
    }

    /// Set an explicit proxy url to proxy all HTTP(S) traffic through.
    pub fn proxy_url(mut self, url: Url) -> Self {
        self.proxy_url.replace(url);
        self
    }

    /// Sets an authorization token.
    ///
    /// On native targets, the token is sent as an `Authorization: Bearer TOKEN`
    /// header on the WebSocket upgrade request that establishes the relay
    /// connection. The token must be a valid HTTP header field value, if not
    /// [`Self::connect`] will return [`ConnectError::InvalidAuthToken`].
    ///
    /// When compiled to WebAssembly the token is sent as a `?token=TOKEN`
    /// query parameter on the upgrade URL, since browsers don't allow setting
    /// headers on WebSocket requests.
    pub fn auth_token(mut self, token: impl Into<String>) -> Self {
        self.auth_token = Some(token.into());
        self
    }

    /// Sets the minimum relay protocol version allowed during negotiation.
    ///
    /// Defaults to [`ProtocolVersion::OLDEST`]. Only versions at or above `version` are
    /// offered, and connecting fails if the server selects anything older. A relay server
    /// supporting none of them fails with [`ConnectError::NoCommonProtocolVersion`].
    ///
    /// Requiring [`ProtocolVersion::V3`] prevents a malicious relay from replaying this
    /// client's handshake signature to another relay, but prevents connecting to relays
    /// that do not support v3 (such as iroh-relay older than 1.6.0).
    pub fn min_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.min_protocol_version = version;
        self
    }

    /// Returns the enabled relay protocol versions, newest first.
    fn protocol_versions(&self) -> impl Iterator<Item = ProtocolVersion> {
        ProtocolVersion::at_least(self.min_protocol_version)
    }

    /// Parses and validates the protocol version selected by the server.
    ///
    /// Rejects missing, unknown, or downgraded (below `self.min_protocol_version`)
    /// versions. Checked on the WebSocket upgrade response before the relay handshake
    /// starts, so the client never signs a challenge under a downgraded version.
    fn selected_protocol_version(
        &self,
        server_version: Option<&str>,
    ) -> Result<ProtocolVersion, ConnectError> {
        server_version
            .and_then(ProtocolVersion::match_from_str)
            .filter(|version| *version >= self.min_protocol_version)
            .ok_or_else(|| {
                e!(ConnectError::BadVersionHeader {
                    server_version: server_version.map(ToOwned::to_owned)
                })
            })
    }

    /// Returns the canonical relay URL to bind the handshake to, if `version` requires it.
    fn bound_relay_url(&self, version: ProtocolVersion) -> Result<Option<String>, ConnectError> {
        if !version.binds_relay_url() {
            return Ok(None);
        }
        let url = self.url.signature_canonical().ok_or_else(|| {
            e!(ConnectError::InvalidRelayUrl {
                url: (*self.url).clone()
            })
        })?;
        Ok(Some(url))
    }

    /// Set the capacity of the cache for public keys.
    pub fn key_cache_capacity(mut self, capacity: usize) -> Self {
        self.key_cache = KeyCache::new(capacity);
        self
    }

    /// Establishes a new connection to the relay server.
    #[cfg(not(wasm_browser))]
    pub async fn connect(&self) -> Result<Client, ConnectError> {
        use http::header::{AUTHORIZATION, HeaderValue, SEC_WEBSOCKET_PROTOCOL};
        use n0_error::StdResultExt;
        use tls::MaybeTlsStreamBuilder;
        use tokio_websockets::upgrade;

        use crate::{
            http::CLIENT_AUTH_HEADER,
            protos::{handshake::KeyMaterialClientAuth, relay::MAX_FRAME_SIZE},
        };

        let mut dial_url = self.url.join(RELAY_RELATIVE_PATH).map_err(|_| {
            e!(ConnectError::InvalidRelayUrl {
                url: (*self.url).clone()
            })
        })?;
        // The relay URL is exchanged with the http(s) scheme in tickets and similar.
        // We need to use the ws:// or wss:// schemes when connecting with websockets, though.
        dial_url
            .set_scheme(match self.url.scheme() {
                "http" => "ws",
                "ws" => "ws",
                _ => "wss",
            })
            .map_err(|_| {
                e!(ConnectError::InvalidWebsocketUrl {
                    url: dial_url.clone()
                })
            })?;

        debug!(%dial_url, "Dialing relay by websocket");

        let tls_config = self
            .tls_config
            .clone()
            .ok_or_else(|| e!(ConnectError::MissingCryptoProvider))?;

        #[allow(unused_mut)]
        let mut builder =
            MaybeTlsStreamBuilder::new(dial_url.clone(), self.dns_resolver.clone(), tls_config)
                .prefer_ipv6(self.prefer_ipv6())
                .proxy_url(self.proxy_url.clone())
                .configure_socket(self.configure_socket.clone());

        let stream = builder.connect().await?;
        let local_addr = stream
            .as_ref()
            .local_addr()
            .map_err(|_| e!(ConnectError::NoLocalAddr))?;

        let mut builder = tokio_websockets::ClientBuilder::new()
            .uri(dial_url.as_str())
            .map_err(|_| {
                e!(ConnectError::InvalidRelayUrl {
                    url: dial_url.clone()
                })
            })?
            .add_header(
                SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_str(&ProtocolVersion::join(self.protocol_versions()))
                    .expect("protocol identifiers are valid header values"),
            )
            .expect("valid header name and value")
            .limits(tokio_websockets::Limits::default().max_payload_len(Some(MAX_FRAME_SIZE)))
            // We turn off automatic flushing after a threshold (the default would be after 8KB).
            // This means we need to flush manually, which we do by calling `Sink::send_all` or
            // `Sink::send` (which calls `Sink::flush`) in the `ActiveRelayActor`.
            .config(tokio_websockets::Config::default().flush_threshold(usize::MAX));

        if let Some(token) = self.auth_token.as_ref() {
            let value = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| e!(ConnectError::InvalidAuthToken))?;
            builder = builder
                .add_header(AUTHORIZATION, value)
                .expect("valid header name");
        }

        if let Some(client_auth) = KeyMaterialClientAuth::new(&self.secret_key, &stream) {
            debug!("Using TLS key export for relay client authentication");
            builder = builder
                .add_header(CLIENT_AUTH_HEADER, client_auth.into_header_value())
                .expect(
                    "impossible: CLIENT_AUTH_HEADER isn't a disallowed header value for websockets",
                );
        }
        let (conn, response) = match builder.connect_on(stream).await {
            Err(tokio_websockets::Error::Upgrade(upgrade::Error::DidNotSwitchProtocols(
                status,
            ))) if hyper::StatusCode::UPGRADE_REQUIRED == status => {
                return Err(e!(ConnectError::NoCommonProtocolVersion {
                    min_version: self.min_protocol_version
                }));
            }
            result => result.anyerr()?,
        };

        n0_error::ensure!(
            response.status() == hyper::StatusCode::SWITCHING_PROTOCOLS,
            ConnectError::UnexpectedUpgradeStatus {
                code: response.status()
            }
        );

        let protocol_version_str = response
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|s| s.to_str().ok());
        let protocol_version = self.selected_protocol_version(protocol_version_str)?;

        let conn = Conn::new(
            conn,
            self.key_cache.clone(),
            &self.secret_key,
            protocol_version,
            self.bound_relay_url(protocol_version)?.as_deref(),
        )
        .await?;

        trace!("connect done");

        Ok(Client {
            conn,
            local_addr: Some(local_addr),
        })
    }

    /// Reports whether IPv4 dials should be slightly
    /// delayed to give IPv6 a better chance of winning dial races.
    /// Implementations should only return true if IPv6 is expected
    /// to succeed. (otherwise delaying IPv4 will delay the connection
    /// overall)
    #[cfg(not(wasm_browser))]
    fn prefer_ipv6(&self) -> bool {
        match self.address_family_selector {
            Some(ref selector) => selector(),
            None => false,
        }
    }

    /// Establishes a new connection to the relay server.
    #[cfg(wasm_browser)]
    pub async fn connect(&self) -> Result<Client, ConnectError> {
        use crate::http::AUTH_TOKEN_URL_QUERY_PARAM;

        let mut dial_url = self.url.join(RELAY_RELATIVE_PATH).map_err(|_| {
            e!(ConnectError::InvalidRelayUrl {
                url: (*self.url).clone()
            })
        })?;
        // The relay URL is exchanged with the http(s) scheme in tickets and similar.
        // We need to use the ws:// or wss:// schemes when connecting with websockets, though.
        dial_url
            .set_scheme(match self.url.scheme() {
                "http" => "ws",
                "ws" => "ws",
                _ => "wss",
            })
            .map_err(|_| {
                e!(ConnectError::InvalidWebsocketUrl {
                    url: dial_url.clone()
                })
            })?;

        if let Some(token) = self.auth_token.as_ref() {
            dial_url
                .query_pairs_mut()
                .append_pair(AUTH_TOKEN_URL_QUERY_PARAM, token);
        }

        debug!(%dial_url, "Dialing relay by websocket");

        let (ws_meta, ws_stream) = ws_stream_wasm::WsMeta::connect(
            dial_url.as_str(),
            Some(
                self.protocol_versions()
                    .map(|version| version.to_str())
                    .collect(),
            ),
        )
        .await
        .anyerr()?;

        let protocol_version = self.selected_protocol_version(Some(&ws_meta.protocol()))?;

        let conn = Conn::new(
            ws_stream,
            self.key_cache.clone(),
            &self.secret_key,
            protocol_version,
            self.bound_relay_url(protocol_version)?.as_deref(),
        )
        .await?;

        trace!("connect done");

        Ok(Client {
            conn,
            local_addr: None,
        })
    }
}

/// A relay client.
#[derive(Debug)]
pub struct Client {
    conn: Conn,
    local_addr: Option<SocketAddr>,
}

impl Client {
    /// Splits the client into a sink and a stream.
    pub fn split(self) -> (ClientStream, ClientSink) {
        let (sink, stream) = split(self.conn);
        (
            ClientStream {
                stream,
                local_addr: self.local_addr,
            },
            ClientSink { sink },
        )
    }
}

impl Stream for Client {
    type Item = Result<RelayToClientMsg, RecvError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.conn).poll_next(cx)
    }
}

impl Sink<ClientToRelayMsg> for Client {
    type Error = SendError;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.conn).poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: ClientToRelayMsg) -> Result<(), Self::Error> {
        Pin::new(&mut self.conn).start_send(item)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.conn).poll_flush(cx)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.conn).poll_close(cx)
    }
}

/// The send half of a relay client.
#[derive(Debug)]
pub struct ClientSink {
    sink: SplitSink<Conn, ClientToRelayMsg>,
}

impl Sink<ClientToRelayMsg> for ClientSink {
    type Error = SendError;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.sink).poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, item: ClientToRelayMsg) -> Result<(), Self::Error> {
        Pin::new(&mut self.sink).start_send(item)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.sink).poll_flush(cx)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.sink).poll_close(cx)
    }
}

/// The receive half of a relay client.
#[derive(Debug)]
pub struct ClientStream {
    stream: SplitStream<Conn>,
    local_addr: Option<SocketAddr>,
}

impl ClientStream {
    /// Returns the local address of the client.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }
}

impl Stream for ClientStream {
    type Item = Result<RelayToClientMsg, RecvError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.stream).poll_next(cx)
    }
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use std::{net::Ipv4Addr, time::Duration};

    use n0_future::{SinkExt, StreamExt};
    use rand::{RngExt, SeedableRng};

    use super::*;
    use crate::{
        protos::relay::{Datagrams, MAX_PACKET_SIZE},
        server::{RelayConfig, Server, ServerConfig},
        tls::{CaTlsConfig, default_provider},
    };

    #[tokio::test]
    async fn oversized_payload_does_not_disconnect_recipient() {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0);
        let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
        relay.key_cache_capacity = Some(1024);
        let server = Server::spawn(ServerConfig {
            relay: Some(relay),
            quic: None,
            metrics_addr: None,
        })
        .await
        .unwrap();
        let url: RelayUrl = format!("http://{}", server.http_addr().unwrap())
            .parse()
            .unwrap();
        let tls = CaTlsConfig::default()
            .client_config(default_provider())
            .unwrap();
        let mut clients = Vec::new();
        for _ in 0..3 {
            let secret = SecretKey::from_bytes(&rng.random());
            let key = secret.public();
            let c = ClientBuilder::new(url.clone(), secret, DnsResolver::new())
                .tls_client_config(tls.clone())
                .connect()
                .await
                .unwrap();
            clients.push((c, key));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (mut c, _) = clients.pop().unwrap();
        let (mut b, b_key) = clients.pop().unwrap();
        let (mut a, _) = clients.pop().unwrap();

        // Frame type (1), endpoint id (32), and ECN (1) take up 34 bytes of the frame, so a
        // payload of MAX_PACKET_SIZE - 33 is one byte over. Written raw to bypass the client check.
        let msg = ClientToRelayMsg::Datagrams {
            dst_endpoint_id: b_key,
            datagrams: Datagrams::from(vec![0u8; MAX_PACKET_SIZE - 33]),
        };
        a.conn.conn.send(msg.to_bytes().freeze()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(3), a.next()).await;
        assert!(
            matches!(got, Ok(None | Some(Err(_)))),
            "A should be disconnected, got {got:?}"
        );

        let got = tokio::time::timeout(Duration::from_millis(500), b.next()).await;
        assert!(got.is_err(), "B should see nothing, got {got:?}");

        // B should still receive traffic from other clients.
        c.send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: b_key,
            datagrams: Datagrams::from(b"still here"),
        })
        .await
        .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(3), b.next()).await;
        assert!(
            matches!(got, Ok(Some(Ok(RelayToClientMsg::Datagrams { .. })))),
            "got {got:?}"
        );
    }

    /// Verifies protocol negotiation against a real relay server (v3 requires relay URLs).
    #[tokio::test]
    async fn protocol_negotiation() -> n0_error::Result {
        use std::net::Ipv4Addr;

        use ProtocolVersion::{V1, V2, V3};

        use crate::{
            server::{RelayConfig, RelayUrls, Server, ServerConfig},
            tls::{CaTlsConfig, default_provider},
        };

        let spawn = |server_min, relay_urls| {
            let mut relay = if relay_urls {
                let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                let mut relay = RelayConfig::from_http_listener(listener).unwrap();
                let url = format!("http://{}", relay.http_bind_addr);
                relay.relay_urls = Some(RelayUrls::new([url.parse().unwrap()]).unwrap());
                relay
            } else {
                RelayConfig::new((Ipv4Addr::LOCALHOST, 0))
            };
            relay.min_protocol_version = server_min;
            Server::spawn(ServerConfig {
                relay: Some(relay),
                quic: None,
                metrics_addr: None,
            })
        };
        // (client minimum, server minimum, server has relay URLs, negotiated version)
        for (client_min, server_min, relay_urls, expected) in [
            (V1, V1, false, Some(V2)),
            (V1, V1, true, Some(V3)),
            (V1, V2, false, Some(V2)),
            (V1, V3, true, Some(V3)),
            (V3, V1, true, Some(V3)),
            (V3, V1, false, None),
        ] {
            let case = format!("client {client_min}, server {server_min}, relay URLs {relay_urls}");
            let server = spawn(server_min, relay_urls).await?;
            let url =
                format!("http://{}", server.http_addr().expect("relay")).parse::<RelayUrl>()?;
            let result =
                ClientBuilder::new(url, SecretKey::from_bytes(&[7; 32]), DnsResolver::new())
                    .tls_client_config(CaTlsConfig::default().client_config(default_provider())?)
                    .min_protocol_version(client_min)
                    .connect()
                    .await;
            match expected {
                Some(version) => assert_eq!(result?.conn.protocol_version, version, "{case}"),
                None => assert!(
                    matches!(
                        result,
                        Err(ConnectError::NoCommonProtocolVersion { min_version, .. })
                            if min_version == client_min
                    ),
                    "{case}"
                ),
            }
            server.shutdown().await?;
        }
        // A server can't require v3 without relay URLs.
        assert!(spawn(V3, false).await.is_err());
        Ok(())
    }

    /// A malicious relay that selects a version below the client's minimum is rejected
    /// before the client signs the challenge.
    #[tokio::test]
    async fn rejects_downgrade_before_signing() -> n0_error::Result {
        use http::header::SEC_WEBSOCKET_PROTOCOL;

        use crate::{
            protos::streams::WsBytesFramed,
            tls::{CaTlsConfig, default_provider},
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?).parse::<RelayUrl>()?;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (_, io) = tokio_websockets::ServerBuilder::new()
                .add_header(
                    SEC_WEBSOCKET_PROTOCOL,
                    ProtocolVersion::V2.to_header_value(),
                )
                .unwrap()
                .accept(streams::MaybeTlsStream::Raw(stream))
                .await
                .unwrap();
            // Sends a challenge, then fails because the client hangs up without signing it.
            let mut io = WsBytesFramed::new(io);
            handshake::serverside_inner(&mut io, None, None).await
        });
        let result = ClientBuilder::new(url, SecretKey::from_bytes(&[7; 32]), DnsResolver::new())
            .tls_client_config(CaTlsConfig::default().client_config(default_provider())?)
            .min_protocol_version(ProtocolVersion::V3)
            .connect()
            .await;
        assert!(matches!(
            result.unwrap_err(),
            ConnectError::BadVersionHeader { .. }
        ));
        assert!(server.await.unwrap().is_err());
        Ok(())
    }
}
