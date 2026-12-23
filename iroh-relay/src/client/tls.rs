//! Functionality related to lower-level tls-based connection establishment.
//!
//! Primarily to support [`ClientBuilder::connect`].
//!
//! This doesn't work in the browser - thus separated into its own file.

// Based on tailscale/derp/derphttp/derphttp_client.go

use std::{collections::VecDeque, net::IpAddr};

use bytes::Bytes;
use data_encoding::BASE64;
use http_body_util::Empty;
use hyper::{Request, upgrade::Parts};
use hyper_util::rt::TokioIo;
use n0_error::e;
use n0_future::{
    FuturesUnordered, MaybeFuture, StreamExt, task,
    time::{self},
};
use percent_encoding::percent_decode_str;
use rustls::{client::Resumption, pki_types::ServerName};
use tokio::net::TcpStream;
use tracing::{Instrument, error, info_span};

use super::{
    streams::{MaybeTlsStream, ProxyStream},
    *,
};
use crate::defaults::timeouts::*;

#[derive(Debug, Clone)]
pub(super) struct MaybeTlsStreamBuilder {
    url: Url,
    dns_resolver: DnsResolver,
    proxy_url: Option<Url>,
    prefer_ipv6: bool,
    tls_config: rustls::ClientConfig,
}

impl MaybeTlsStreamBuilder {
    pub(super) fn new(
        url: Url,
        dns_resolver: DnsResolver,
        tls_config: rustls::ClientConfig,
    ) -> Self {
        Self {
            url,
            dns_resolver,
            proxy_url: None,
            prefer_ipv6: false,
            tls_config,
        }
    }

    pub(super) fn proxy_url(mut self, proxy_url: Option<Url>) -> Self {
        self.proxy_url = proxy_url;
        self
    }

    pub(super) fn prefer_ipv6(mut self, prefer: bool) -> Self {
        self.prefer_ipv6 = prefer;
        self
    }

    pub(super) async fn connect(self) -> Result<MaybeTlsStream<ProxyStream>, ConnectError> {
        let mut config = self.tls_config.clone();
        config.resumption = Resumption::default();
        let tls_connector: tokio_rustls::TlsConnector = Arc::new(config).into();

        let tcp_stream = self.dial_url(&tls_connector).await?;

        let local_addr = tcp_stream
            .local_addr()
            .map_err(|_| e!(ConnectError::NoLocalAddr))?;

        debug!(server_addr = ?tcp_stream.peer_addr(), %local_addr, "TCP stream connected");

        if self.use_tls() {
            trace!("Starting TLS handshake");
            let hostname =
                tls_server_name(&self.url).ok_or_else(|| e!(ConnectError::InvalidTlsServername))?;
            let tls_stream = tls_connector
                .connect(hostname, tcp_stream)
                .await
                .map_err(|err| e!(ConnectError::Tls, err))?;
            trace!("tls_connector connect success");
            Ok(MaybeTlsStream::Tls(tls_stream))
        } else {
            trace!("Starting handshake");
            Ok(MaybeTlsStream::Raw(tcp_stream))
        }
    }

    fn use_tls(&self) -> bool {
        // only disable tls if we are explicitly dialing a http url
        #[allow(clippy::match_like_matches_macro)]
        match self.url.scheme() {
            "http" => false,
            "ws" => false,
            _ => true,
        }
    }

    async fn dial_url(
        &self,
        tls_connector: &tokio_rustls::TlsConnector,
    ) -> Result<ProxyStream, DialError> {
        if let Some(ref proxy) = self.proxy_url {
            let stream = self.dial_url_proxy(proxy.clone(), tls_connector).await?;
            Ok(ProxyStream::Proxied(stream))
        } else {
            let stream =
                dial_happy_eyeballs(&self.dns_resolver, &self.url, self.prefer_ipv6).await?;
            Ok(ProxyStream::Raw(stream))
        }
    }

    async fn dial_url_proxy(
        &self,
        proxy_url: Url,
        tls_connector: &tokio_rustls::TlsConnector,
    ) -> Result<util::Chain<std::io::Cursor<Bytes>, MaybeTlsStream<tokio::net::TcpStream>>, DialError>
    {
        debug!(%self.url, proxy_url = %with_password_masked(&proxy_url), "dial url via proxy");

        let tcp_stream = dial_happy_eyeballs(&self.dns_resolver, &proxy_url, self.prefer_ipv6)
            .await
            .map_err(|err| match err {
                DialError::InvalidTargetPort { meta } => DialError::ProxyInvalidTargetPort { meta },
                err => err,
            })?;

        // Setup TLS if necessary
        let io = if proxy_url.scheme() == "http" {
            MaybeTlsStream::Raw(tcp_stream)
        } else {
            let host = proxy_url.host_str().ok_or_else(|| {
                e!(DialError::ProxyInvalidUrl {
                    proxy_url: proxy_url.clone()
                })
            })?;
            let hostname = tls_server_name(&proxy_url).ok_or_else(|| {
                e!(DialError::ProxyInvalidTlsServername {
                    proxy_hostname: host.to_string()
                })
            })?;
            let tls_stream = tls_connector.connect(hostname, tcp_stream).await?;
            MaybeTlsStream::Tls(tls_stream)
        };
        let io = TokioIo::new(io);

        let target_host = self.url.host_str().ok_or_else(|| {
            e!(DialError::InvalidUrl {
                url: self.url.clone()
            })
        })?;

        let port = url_port(&self.url).ok_or_else(|| e!(DialError::InvalidTargetPort))?;

        // Establish Proxy Tunnel
        let mut req_builder = Request::builder()
            .uri(format!("{target_host}:{port}"))
            .method("CONNECT")
            .header("Host", target_host)
            .header("Proxy-Connection", "Keep-Alive");
        if !proxy_url.username().is_empty() {
            // Passthrough authorization
            // https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Proxy-Authorization
            debug!(
                "setting proxy-authorization: username={}",
                proxy_url.username()
            );
            // `Url` keeps the username and password percent-encoded.
            let mut to_encode: Vec<u8> = percent_decode_str(proxy_url.username()).collect();
            to_encode.push(b':');
            to_encode.extend(percent_decode_str(proxy_url.password().unwrap_or_default()));
            let encoded = BASE64.encode(&to_encode);
            let mut value = http::HeaderValue::try_from(format!("Basic {encoded}"))
                .expect("base64 is a valid header value");
            // Keeps the credentials out of the request's `Debug` output.
            value.set_sensitive(true);
            req_builder = req_builder.header("Proxy-Authorization", value);
        }
        let req = req_builder
            .body(Empty::<Bytes>::new())
            .expect("fixed config");

        debug!("Sending proxy request: {:?}", req);

        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|err| e!(DialError::ProxyConnect, err))?;
        task::spawn(async move {
            if let Err(err) = conn.with_upgrades().await {
                error!("Proxy connection failed: {:?}", err);
            }
        });

        let res = sender
            .send_request(req)
            .await
            .map_err(|err| e!(DialError::ProxyConnect, err))?;
        if !res.status().is_success() {
            return Err(e!(DialError::ProxyConnectInvalidStatus {
                status: res.status()
            }));
        }

        let upgraded = hyper::upgrade::on(res)
            .await
            .map_err(|err| e!(DialError::ProxyConnect, err))?;
        let Parts { io, read_buf, .. } = upgraded
            .downcast::<TokioIo<MaybeTlsStream<tokio::net::TcpStream>>>()
            .expect("only this upgrade used");

        let res = util::chain(std::io::Cursor::new(read_buf), io.into_inner());

        Ok(res)
    }
}

/// Resolves `url` and races TCP connections across the resulting addresses,
/// Happy Eyeballs style (RFC 8305).
///
/// IPv4 and IPv6 addresses stream in as their lookups resolve and are appended
/// to a single queue. The loop dials them one at a time, [`pop_family`] taking
/// the next address interleaved by family, the preferred one (`prefer_ipv6`)
/// first:
///
/// - the first attempt waits a [`RESOLUTION_DELAY`] head start for the preferred
///   family while only the other family has resolved, and starts immediately
///   once the preferred family resolves;
/// - each later attempt starts [`CONNECTION_ATTEMPT_DELAY`] after the previous
///   one, or as soon as the last in-flight attempt fails, whichever comes first;
/// - every attempt is itself capped at [`DIAL_ENDPOINT_TIMEOUT`].
///
/// The first connection to succeed is returned; the rest are dropped, which
/// cancels them.
async fn dial_happy_eyeballs(
    dns_resolver: &DnsResolver,
    url: &Url,
    prefer_ipv6: bool,
) -> Result<TcpStream, DialError> {
    let port = url_port(url).ok_or_else(|| e!(DialError::InvalidTargetPort))?;

    // Stream of resolved addresses.
    let resolve_stream = dns_resolver.resolve_host_all(url, DNS_TIMEOUT);
    tokio::pin!(resolve_stream);
    // Set to `true` once `resolve_stream` yielded `None`, to not poll it again after completion.
    let mut resolve_stream_finished = false;
    // Addresses resolved but not yet tried, in arrival order.
    let mut queue: VecDeque<IpAddr> = VecDeque::new();
    // Family to dial next, toggled to interleave.
    let mut next_prefer_v6 = prefer_ipv6;
    // In-progress connection attempts.
    let mut dials = FuturesUnordered::new();
    // Whether the first connection attempt has been started yet.
    let mut started = false;
    // Last error that occurred, returned if no connection attempt succeeded.
    let mut last_err: Option<DialError> = None;
    // Timer after which to start the next connection attempt, or `None` for immediately.
    let next_dial_delayed_until = MaybeFuture::None;
    tokio::pin!(next_dial_delayed_until);

    loop {
        if resolve_stream_finished && queue.is_empty() && dials.is_empty() {
            // Nothing left to resolve, attempt, or wait on.
            return Err(last_err.unwrap_or_else(|| e!(DnsError::NoResponse).into()));
        }

        // The next dial is due and an address is waiting: dial the next address,
        // interleaved by family, and set the timer for the next attempt.
        if next_dial_delayed_until.is_none()
            && let Some(ip) = pop_family(&mut queue, &mut next_prefer_v6)
        {
            let addr = SocketAddr::new(ip, port);
            dials.push(
                async move {
                    trace!("connecting TCP stream");
                    let stream = time::timeout(DIAL_ENDPOINT_TIMEOUT, TcpStream::connect(addr))
                        .await
                        .map_err(DialError::from)
                        .and_then(|res| res.map_err(DialError::from))
                        .inspect_err(|err| debug!("failed to connect: {err:#}"))?;
                    trace!("TCP stream connected");
                    stream.set_nodelay(true)?;
                    Ok(stream)
                }
                .instrument(info_span!("connect", %addr)),
            );
            started = true;
            next_dial_delayed_until
                .as_mut()
                .set_future(time::sleep(CONNECTION_ATTEMPT_DELAY));
        }

        // All three arms are guarded, but it is guaranteed that at least one arm
        // is enabled, otherwise the check at the top of the loop returns.
        tokio::select! {
            biased;
            // Yields when a dial attempt completed.
            Some(res) = dials.next(), if !dials.is_empty() => match res {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    last_err = Some(err);
                    if dials.is_empty() {
                        // Fail fast: start the next attempt now rather than waiting it out.
                        next_dial_delayed_until.as_mut().set_none();
                    }
                }
            },
            // Yields when the next address is resolved.
            addr = resolve_stream.next(), if !resolve_stream_finished => {
                match addr {
                    Some(Ok(ip)) => {
                        queue.push_back(ip);
                        if !started {
                            // If no connection attempt has been started, and a non-preferred
                            // address is resolved, delay the connect by `RESOLUTION_DELAY`.
                            // If a preferred address arrives later but before this delay expires,
                            // it will be dialed instead.
                            if prefer_ipv6 == ip.is_ipv6() {
                                next_dial_delayed_until.as_mut().set_none();
                            } else if next_dial_delayed_until.is_none() {
                                next_dial_delayed_until.as_mut().set_future(time::sleep(RESOLUTION_DELAY));
                            }
                        }
                    }
                    Some(Err(err)) => {
                        last_err = Some(err.into());
                    }
                    None => {
                        resolve_stream_finished = true;
                        if !started {
                            next_dial_delayed_until.as_mut().set_none();
                        }
                    }
                }
            }
            // Yields when the next dial attempt is due, if the timer is set.
            () = &mut next_dial_delayed_until, if next_dial_delayed_until.is_some() => {},
        }
    }
}

/// Removes the next address to attempt, preferring `*next_is_v6`'s family and
/// flipping it so families interleave; falls back to whatever is available.
fn pop_family(addrs: &mut VecDeque<IpAddr>, next_is_v6: &mut bool) -> Option<IpAddr> {
    let idx = addrs
        .iter()
        .position(|ip| ip.is_ipv6() == *next_is_v6)
        .unwrap_or(0);
    let addr = addrs.remove(idx)?;
    *next_is_v6 = !*next_is_v6;
    Some(addr)
}

/// Returns the TLS server name for the host of `url`.
fn tls_server_name(url: &Url) -> Option<ServerName<'static>> {
    // `ServerName` rejects the brackets `Url::host_str` keeps around an IPv6 address.
    match url.host()? {
        url::Host::Domain(name) => ServerName::try_from(name.to_string()).ok(),
        url::Host::Ipv4(ip) => Some(ServerName::from(IpAddr::V4(ip))),
        url::Host::Ipv6(ip) => Some(ServerName::from(IpAddr::V6(ip))),
    }
}

fn url_port(url: &Url) -> Option<u16> {
    if let Some(port) = url.port() {
        return Some(port);
    }

    match url.scheme() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

/// Returns `url` with its password, if it has one, replaced by `***`, so it can be logged.
fn with_password_masked(url: &Url) -> Url {
    let mut url = url.clone();
    if url.password().is_some() {
        // Cannot fail: a URL that has a password can have one set.
        url.set_password(Some("***")).ok();
    }
    url
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use tokio::net::TcpListener;

    use super::*;
    use crate::test_utils::static_resolver;

    fn relay_url(port: u16) -> Url {
        format!("http://relay.test:{port}")
            .parse()
            .expect("valid url")
    }

    /// An unreachable IPv4 address (RFC 5737 TEST-NET-1).
    fn dead_v4(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, n)
    }

    /// An unreachable IPv6 address (RFC 3849 documentation prefix).
    fn dead_v6(n: u16) -> Ipv6Addr {
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n)
    }

    /// Tests that all addresses are tried until one succeeds.
    #[tokio::test]
    async fn tries_addresses_until_one_connects() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let addrs = (1..5).map(dead_v4).chain([Ipv4Addr::LOCALHOST]).collect();
        let resolver = static_resolver(addrs, vec![]);
        let stream = dial_happy_eyeballs(&resolver, &relay_url(port), false)
            .await
            .expect("should skip the invalid addrs and still connect");
        assert_eq!(stream.peer_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
    }

    /// Tests if the preferred family is unreachable the non-preferred family is used.
    #[tokio::test]
    async fn falls_back_from_unreachable_preferred_family() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let resolver = static_resolver(vec![Ipv4Addr::LOCALHOST], vec![dead_v6(1), dead_v6(2)]);

        let stream = dial_happy_eyeballs(&resolver, &relay_url(port), true)
            .await
            .expect("falls back to IPv4");
        assert!(stream.peer_addr().unwrap().is_ipv4());
    }

    #[tokio::test]
    async fn errors_when_all_addresses_unreachable() {
        let resolver = static_resolver(vec![dead_v4(1), dead_v4(2)], vec![dead_v6(1)]);
        let err = dial_happy_eyeballs(&resolver, &relay_url(80), true)
            .await
            .expect_err("nothing reachable");
        dbg!(&err);
        assert!(matches!(
            err,
            DialError::Io { .. } | DialError::Timeout { .. }
        ));
    }

    #[tokio::test]
    async fn errors_when_nothing_resolves() {
        let resolver = static_resolver(vec![], vec![]);
        let err = dial_happy_eyeballs(&resolver, &relay_url(80), false)
            .await
            .expect_err("no addresses to dial");
        assert!(matches!(err, DialError::Dns { .. }));
    }

    /// Dials through a fake proxy with the given userinfo and returns the
    /// `Proxy-Authorization` header the proxy received.
    ///
    /// The proxy reads the `CONNECT` request and hangs up, so the dial fails.
    #[cfg(with_crypto_provider)]
    async fn proxy_authorization_for(userinfo: &str) -> String {
        use std::time::Duration;

        use tokio::io::AsyncReadExt;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy = task::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            String::from_utf8(head).unwrap()
        });

        let proxy_url = format!("http://{userinfo}@proxy.test:{port}")
            .parse()
            .expect("valid url");
        let resolver = static_resolver(vec![Ipv4Addr::LOCALHOST], vec![]);
        let res = MaybeTlsStreamBuilder::new(
            relay_url(443),
            resolver,
            crate::tls::make_dangerous_client_config(),
        )
        .proxy_url(Some(proxy_url))
        .connect()
        .await;
        assert!(res.is_err(), "the proxy never opens the tunnel");

        let head = time::timeout(Duration::from_secs(5), proxy)
            .await
            .expect("the proxy received no request")
            .unwrap();
        head.lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("proxy-authorization")
                    .then(|| value.trim().to_string())
            })
            .expect("no Proxy-Authorization header")
    }

    /// Tests that the proxy credentials use the standard base64 alphabet (RFC 7617).
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn proxy_authorization_uses_standard_base64() {
        // The URL-safe alphabet gives "dXNlcjpzM2NyZXR-fg==".
        assert_eq!(
            proxy_authorization_for("user:s3cret~~").await,
            "Basic dXNlcjpzM2NyZXR+fg=="
        );
    }

    /// Tests that the proxy credentials are percent-decoded before they are encoded.
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    async fn proxy_authorization_decodes_credentials() {
        // `Url` keeps these passwords as "s3cret%3E%3E" and "p%40ss".
        assert_eq!(
            proxy_authorization_for("user:s3cret>>").await,
            "Basic dXNlcjpzM2NyZXQ+Pg=="
        );
        assert_eq!(
            proxy_authorization_for("user:p%40ss").await,
            "Basic dXNlcjpwQHNz"
        );
    }

    /// Tests that the proxy password stays out of the debug log, in the proxy
    /// URL and in the `Proxy-Authorization` header, while the username is kept.
    #[cfg(with_crypto_provider)]
    #[tokio::test]
    #[n0_tracing_test::traced_test]
    async fn proxy_credentials_are_not_logged() {
        proxy_authorization_for("user:s3cret").await;
        assert!(logs_contain("dial url via proxy"));
        assert!(logs_contain("Sending proxy request"));
        assert!(logs_contain("user:***@proxy.test"));
        assert!(!logs_contain("s3cret"));
        // "user:s3cret" in base64.
        assert!(!logs_contain("dXNlcjpzM2NyZXQ="));
    }

    #[cfg(all(feature = "server", with_crypto_provider))]
    async fn setup_ipv6_tls() -> (TcpListener, tokio_rustls::TlsAcceptor, rustls::ClientConfig) {
        let (certs, server_config) = crate::server::testing::self_signed_tls_certs_and_config();
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(certs);
        let client_config =
            rustls::ClientConfig::builder_with_provider(crate::tls::default_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        let listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        (listener, acceptor, client_config)
    }

    #[cfg(all(feature = "server", with_crypto_provider))]
    #[tokio::test]
    async fn connects_tls_to_ipv6_relay_url() {
        let (listener, acceptor, client_config) = setup_ipv6_tls().await;
        let port = listener.local_addr().unwrap().port();
        let server = task::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            acceptor.accept(stream).await.map(|_| ())
        });

        let url = format!("https://[::1]:{port}").parse().unwrap();
        let resolver = static_resolver(vec![], vec![]);
        let stream = MaybeTlsStreamBuilder::new(url, resolver, client_config)
            .connect()
            .await
            .unwrap();
        assert!(matches!(stream, MaybeTlsStream::Tls(_)));
        server.await.unwrap().unwrap();
    }

    #[cfg(all(feature = "server", with_crypto_provider))]
    #[tokio::test]
    async fn connects_tls_to_ipv6_proxy_url() {
        use tokio::io::AsyncReadExt;

        let (listener, acceptor, client_config) = setup_ipv6_tls().await;
        let port = listener.local_addr().unwrap().port();
        let proxy = task::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            String::from_utf8(head).unwrap()
        });

        let relay_url = "https://[2001:db8::1]".parse().unwrap();
        let proxy_url = format!("https://[::1]:{port}").parse().unwrap();
        let resolver = static_resolver(vec![], vec![]);
        let res = MaybeTlsStreamBuilder::new(relay_url, resolver, client_config)
            .proxy_url(Some(proxy_url))
            .connect()
            .await;
        assert!(res.is_err(), "the proxy never opens the tunnel");

        let head = proxy.await.unwrap();
        assert!(
            head.starts_with("CONNECT [2001:db8::1]:443 HTTP/1.1\r\n"),
            "{head}"
        );
    }
}
