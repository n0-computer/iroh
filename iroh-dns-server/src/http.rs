//! HTTP server part of iroh-dns-server

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    handler::Handler,
    http::Method,
    middleware::{self, Next},
    response::IntoResponse,
    routing::get,
};
use hyper_util::{
    rt::{TokioExecutor, TokioTimer},
    server::conn::auto,
};
use n0_error::{Result, StdResultExt, anyerr, bail_any};
use serde::{Deserialize, Serialize};
use socket2::{SockRef, TcpKeepalive};
use tokio::{net::TcpSocket, task::JoinSet};
use tower_http::{
    cors::{self, CorsLayer},
    timeout::RequestBodyDeadlineLayer,
    trace::TraceLayer,
};
use tracing::{Level, info, span, warn};

mod doh;
mod error;
mod pkarr;
mod rate_limiting;
mod tls;

pub use self::{rate_limiting::RateLimitConfig, tls::CertMode};
use crate::state::AppState;

/// How long a connection may be idle before keepalive probing starts.
const TCP_KEEPALIVE_TIME: Duration = Duration::from_mins(1);

/// Interval between keepalive probes once probing starts.
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Enable TCP keepalive on `listener`, which accepted connections inherit.
///
/// Without it, connections whose peer vanished without closing are never
/// reaped: they accumulate for the lifetime of the process until it is
/// OOM-killed.
fn set_keepalive(listener: &std::net::TcpListener) -> std::io::Result<()> {
    let keepalive = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    SockRef::from(listener).set_tcp_keepalive(&keepalive)
}

/// Listen backlog when none is configured.
/// Tokio and std default to 128, which
/// overflows under bursts of slow handshakes.
const DEFAULT_LISTEN_BACKLOG: u32 = 1024;

/// Bind a TCP listener on `addr` with a listen queue of `backlog`.
fn bind_listener(addr: SocketAddr, backlog: u32) -> std::io::Result<std::net::TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };

    #[cfg(not(windows))]
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(backlog)?.into_std()
}

/// How long a connection may take to send the headers of its next request.
///
/// This also closes keep-alive connections that stay idle after a request.
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a client may take to send a request body.
const REQUEST_BODY_TIMEOUT: Duration = Duration::from_secs(30);

/// Enable hyper's HTTP/1 header read timeout.
///
/// hyper ignores its default timeout unless a timer is set and
/// idle connections then stay open forever.
fn set_header_read_timeout(builder: &mut auto::Builder<TokioExecutor>) {
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
}

/// Configuration for the HTTP listener.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[non_exhaustive]
pub struct HttpConfig {
    /// Port to bind the HTTP listener to.
    pub port: u16,
    /// Address to bind the HTTP listener to (defaults to `::`, i.e. IPv6 wildcard which also covers IPv4).
    pub bind_addr: Option<IpAddr>,
    /// Listen queue length (defaults to 1024, capped by `net.core.somaxconn` on Linux).
    pub listen_backlog: Option<u32>,
}

/// Configuration for the HTTPS listener.
///
/// Certificates are obtained according to [`Self::cert_mode`].
#[derive(Debug, Serialize, Deserialize, Clone)]
#[non_exhaustive]
pub struct HttpsConfig {
    /// Port to bind the HTTPS listener to.
    pub port: u16,
    /// Address to bind the HTTPS listener to (defaults to `::`, i.e. IPv6 wildcard which also covers IPv4).
    pub bind_addr: Option<IpAddr>,
    /// Listen queue length (defaults to 1024, capped by `net.core.somaxconn` on Linux).
    pub listen_backlog: Option<u32>,
    /// Domains for which TLS certificates are issued or loaded.
    pub domains: Vec<String>,
    /// Strategy used to obtain TLS certificates.
    pub cert_mode: CertMode,
    /// Contact email address passed to Let's Encrypt.
    ///
    /// Required when [`Self::cert_mode`] is [`CertMode::LetsEncrypt`]; ignored
    /// otherwise.
    pub letsencrypt_contact: Option<String>,
    /// Whether to use the Let's Encrypt production endpoint instead of staging.
    ///
    /// Only applies when [`Self::cert_mode`] is [`CertMode::LetsEncrypt`]. When
    /// unset, the ACME staging endpoint is used.
    pub letsencrypt_prod: Option<bool>,
}

/// The HTTP(S) server part of iroh-dns-server
#[derive(Debug)]
pub(crate) struct HttpServer {
    tasks: JoinSet<std::io::Result<()>>,
    http_addr: Option<SocketAddr>,
    https_addr: Option<SocketAddr>,
}

impl HttpServer {
    /// Spawn the server
    pub(crate) async fn spawn(
        http_config: Option<HttpConfig>,
        https_config: Option<HttpsConfig>,
        rate_limit_config: RateLimitConfig,
        state: AppState,
        cert_cache_dir: PathBuf,
    ) -> Result<HttpServer> {
        if http_config.is_none() && https_config.is_none() {
            bail_any!("Either http or https config is required");
        }

        let app = create_app(state, &rate_limit_config);

        let mut tasks = JoinSet::new();

        // launch http
        let http_addr = if let Some(config) = http_config {
            let bind_addr = SocketAddr::new(
                config.bind_addr.unwrap_or(Ipv6Addr::UNSPECIFIED.into()),
                config.port,
            );
            let app = app.clone();
            let backlog = config.listen_backlog.unwrap_or(DEFAULT_LISTEN_BACKLOG);
            let listener = bind_listener(bind_addr, backlog).anyerr()?;
            let bound_addr = listener.local_addr().anyerr()?;
            set_keepalive(&listener).anyerr()?;
            let mut server = axum_server::from_tcp(listener)?;
            set_header_read_timeout(server.http_builder());
            let fut = server.serve(app.into_make_service_with_connect_info::<SocketAddr>());
            info!("HTTP server listening on {bind_addr}");
            tasks.spawn(fut);
            Some(bound_addr)
        } else {
            None
        };

        // launch https
        let https_addr = if let Some(config) = https_config {
            let bind_addr = SocketAddr::new(
                config.bind_addr.unwrap_or(Ipv6Addr::UNSPECIFIED.into()),
                config.port,
            );
            let acceptor = {
                tokio::fs::create_dir_all(&cert_cache_dir)
                    .await
                    .with_std_context(|_| {
                        format!(
                            "failed to create cert cache dir at {}",
                            cert_cache_dir.display()
                        )
                    })?;
                config
                    .cert_mode
                    .build(
                        config.domains,
                        cert_cache_dir,
                        config.letsencrypt_contact,
                        config.letsencrypt_prod.unwrap_or(false),
                    )
                    .await?
            };
            let backlog = config.listen_backlog.unwrap_or(DEFAULT_LISTEN_BACKLOG);
            let listener = bind_listener(bind_addr, backlog).anyerr()?;
            let bound_addr = listener.local_addr().anyerr()?;
            set_keepalive(&listener).anyerr()?;
            let mut server = axum_server::from_tcp(listener)?.acceptor(acceptor);
            set_header_read_timeout(server.http_builder());
            let fut = server.serve(app.into_make_service_with_connect_info::<SocketAddr>());
            info!("HTTPS server listening on {bind_addr}");
            tasks.spawn(fut);
            Some(bound_addr)
        } else {
            None
        };

        Ok(HttpServer {
            tasks,
            http_addr,
            https_addr,
        })
    }

    /// Get the bound address of the HTTP socket.
    pub(crate) fn http_addr(&self) -> Option<SocketAddr> {
        self.http_addr
    }

    /// Get the bound address of the HTTPS socket.
    pub(crate) fn https_addr(&self) -> Option<SocketAddr> {
        self.https_addr
    }

    /// Shutdown the server and wait for all tasks to complete.
    pub(crate) async fn shutdown(mut self) -> Result<()> {
        // TODO: Graceful cancellation.
        self.tasks.abort_all();
        self.run_until_done().await?;
        Ok(())
    }

    /// Wait for all tasks to complete.
    ///
    /// Runs forever unless tasks fail.
    pub(crate) async fn run_until_done(mut self) -> Result<()> {
        let mut final_res: Result<()> = Ok(());
        while let Some(res) = self.tasks.join_next().await {
            match res {
                Ok(Ok(())) => {}
                Err(err) if err.is_cancelled() => {}
                Ok(Err(err)) => {
                    warn!(?err, "task failed");
                    final_res = Err(anyerr!(err, "task"));
                }
                Err(err) => {
                    warn!(?err, "task panicked");
                    final_res = Err(anyerr!(err, "join"));
                }
            }
        }
        final_res
    }
}

/// Health check response
#[derive(Serialize)]
struct Health {
    status: &'static str,
    version: &'static str,
    git_hash: &'static str,
}

async fn healthz() -> Json<Health> {
    Json(Health {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        git_hash: "unknown",
    })
}

pub(crate) fn create_app(state: AppState, rate_limit_config: &RateLimitConfig) -> Router {
    // configure cors middleware
    let cors = CorsLayer::new()
        // allow `GET` and `POST` when accessing the resource
        .allow_methods([Method::GET, Method::POST, Method::PUT])
        // allow requests from any origin
        .allow_origin(cors::Any);

    // configure tracing middleware
    let trace = TraceLayer::new_for_http().make_span_with(|request: &http::Request<_>| {
        let conn_info = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .expect("connectinfo extension to be present");
        let span = span!(
        Level::DEBUG,
            "http_request",
            method = ?request.method(),
            uri = ?request.uri(),
            src = %conn_info.0,
            );
        span
    });

    // configure rate limiting middleware
    let rate_limit = rate_limiting::create(rate_limit_config);

    // configure routes
    //
    // only the pkarr::put route gets a rate limit
    let router = Router::new()
        .route(
            "/dns-query",
            get(doh::get)
                .post(doh::post)
                .layer(DefaultBodyLimit::max(doh::MAX_BODY_SIZE)),
        )
        .route(
            "/pkarr/{key}",
            if let Some(rate_limit) = rate_limit {
                get(pkarr::get).put(pkarr::put.layer(rate_limit))
            } else {
                get(pkarr::get).put(pkarr::put)
            }
            .layer(DefaultBodyLimit::max(pkarr::MAX_BODY_SIZE)),
        )
        // Deprecated: use /healthz instead
        .route("/healthcheck", get(|| async { "OK" }))
        .route("/healthz", get(healthz))
        .route("/", get(|| async { "Hi!" }))
        .with_state(state.clone());

    // configure app
    router
        .layer(RequestBodyDeadlineLayer::new(REQUEST_BODY_TIMEOUT))
        .layer(cors)
        .layer(trace)
        .route_layer(middleware::from_fn_with_state(state, metrics_middleware))
}

/// Record request metrics.
// TODO:
// * Request duration would be much better tracked as a histogram.
// * It would be great to attach labels to the metrics, so that the recorded metrics
// can filter by method etc.
//
// See also
// https://github.com/tokio-rs/axum/blob/main/examples/prometheus-metrics/src/main.rs#L114
async fn metrics_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> impl IntoResponse {
    let start = Instant::now();
    let response = next.run(req).await;
    let latency = start.elapsed().as_millis();
    let status = response.status();
    state
        .metrics
        .http_requests_duration_ms
        .inc_by(latency as u64);
    state.metrics.http_requests.inc();
    if status.is_success() {
        state.metrics.http_requests_success.inc();
    } else {
        state.metrics.http_requests_error.inc();
    }
    response
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use axum::{
        body::Body,
        extract::{ConnectInfo, Request},
    };
    use bytes::Bytes;
    use http::StatusCode;
    use iroh::{
        RelayUrl, SecretKey,
        address_lookup::{EndpointInfo, PkarrRelayClient},
        dns::{DNS_TIMEOUT, DnsResolver, NameserverConfig},
        tls::{CaTlsConfig, default_provider},
    };
    use iroh_dns::pkarr::SignedPacket;
    use n0_error::StdResultExt;
    use n0_tracing_test::traced_test;
    use rand::{RngExt, SeedableRng};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };
    use tower::ServiceExt;

    use super::RateLimitConfig;
    use crate::{
        config::Config,
        dns::DnsHandler,
        http::HttpsConfig,
        metrics::Metrics,
        server::Server,
        state::AppState,
        store::{Options, ZoneStore},
    };

    struct ReadBuffer {
        data: [u8; 8192],
        live: Arc<AtomicUsize>,
    }

    impl AsRef<[u8]> for ReadBuffer {
        fn as_ref(&self) -> &[u8] {
            &self.data
        }
    }

    impl Drop for ReadBuffer {
        fn drop(&mut self) {
            self.live.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Linux completes at most `backlog + 1` handshakes that are not yet accepted,
    /// then drops further SYNs, so a sequential connect beyond that times out.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[traced_test]
    async fn test_listen_backlog() -> n0_error::Result {
        const BACKLOG: u32 = 4;
        const MAX_CLIENTS: u32 = 64;

        let listener = super::bind_listener((Ipv4Addr::LOCALHOST, 0).into(), BACKLOG).anyerr()?;
        let addr = listener.local_addr().anyerr()?;

        let mut streams = Vec::new();
        while streams.len() < MAX_CLIENTS as usize {
            let connect = tokio::net::TcpStream::connect(addr);
            match tokio::time::timeout(std::time::Duration::from_millis(250), connect).await {
                Ok(stream) => streams.push(stream.anyerr()?),
                Err(_elapsed) => break,
            }
        }
        assert!(
            (BACKLOG..=BACKLOG + 1).contains(&(streams.len() as u32)),
            "accept queue held {} connections for backlog {BACKLOG}",
            streams.len()
        );
        Ok(())
    }

    /// Real time the server gets to close a connection once its clock has been advanced.
    const CLOSE_DEADLINE: Duration = Duration::from_secs(2);

    async fn assert_closed_after(stream: &mut TcpStream, timeout: Duration) -> n0_error::Result {
        assert_open(stream).await;

        advance(timeout - Duration::from_secs(1)).await;
        assert_open(stream).await;

        advance(Duration::from_secs(2)).await;
        let mut buf = [0; 1];
        let read = tokio::time::timeout(CLOSE_DEADLINE, stream.read(&mut buf))
            .await
            .std_context("server did not close the connection")?;
        match read {
            Ok(0) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => Ok(()),
            other => panic!("expected the server to close the connection: {other:?}"),
        }
    }

    async fn assert_open(stream: &mut TcpStream) {
        let mut buf = [0; 1];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), stream.read(&mut buf))
                .await
                .is_err(),
            "connection closed before its timeout"
        );
    }

    async fn advance(duration: Duration) {
        tokio::time::pause();
        tokio::time::advance(duration).await;
        tokio::time::resume();
    }

    async fn send_unfinished_request(
        addr: SocketAddr,
        request_line: &str,
        content_length: usize,
        sent: usize,
    ) -> n0_error::Result<TcpStream> {
        let mut stream = TcpStream::connect(addr).await.anyerr()?;
        let head = format!(
            "{request_line} HTTP/1.1\r\nhost: localhost\r\ncontent-length: {content_length}\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.anyerr()?;
        stream.write_all(&vec![0; sent]).await.anyerr()?;
        Ok(stream)
    }

    async fn assert_request_ends(stream: &mut TcpStream) -> n0_error::Result {
        let mut status = [0; 12];
        let read = tokio::time::timeout(CLOSE_DEADLINE, stream.read(&mut status))
            .await
            .std_context("server still holds the unfinished request")?;
        match read {
            Ok(len) => {
                let status = String::from_utf8_lossy(&status[..len]);
                assert!(
                    len == 0 || status.starts_with("HTTP/1.1 4"),
                    "unexpected response {status:?}"
                );
            }
            Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset),
        }
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn server_rejects_unfinished_request_body() -> n0_error::Result {
        let dir = tempfile::tempdir()?;
        let server = Server::spawn_for_tests(dir.path()).await?;
        let addr = server.http_addr().expect("http is bound");
        let pkarr_put = format!("PUT /pkarr/{}", SecretKey::generate().public().to_z32());

        for (request_line, max_body) in [
            (pkarr_put.as_str(), SignedPacket::MAX_BYTES),
            ("POST /dns-query", usize::from(u16::MAX)),
        ] {
            let mut oversized =
                send_unfinished_request(addr, request_line, 1 << 21, max_body + 1).await?;
            assert_request_ends(&mut oversized).await?;

            let mut stalled = send_unfinished_request(addr, request_line, 1000, 999).await?;
            assert_open(&mut stalled).await;
            advance(super::REQUEST_BODY_TIMEOUT).await;
            assert_request_ends(&mut stalled).await?;
        }

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_idle_connection_closed() -> n0_error::Result {
        let dir = tempfile::tempdir()?;
        let server = Server::spawn_for_tests(dir.path()).await?;
        let addr = server.http_addr().expect("http is bound");

        let mut stream = TcpStream::connect(addr).await.anyerr()?;
        stream
            .write_all(b"GET /healthcheck HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .await
            .anyerr()?;
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\nOK") {
            let mut chunk = [0; 1024];
            let n = tokio::time::timeout(CLOSE_DEADLINE, stream.read(&mut chunk))
                .await
                .std_context("no response from server")?
                .anyerr()?;
            assert!(n > 0, "connection closed before the response");
            response.extend_from_slice(&chunk[..n]);
        }
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));
        assert_closed_after(&mut stream, super::HTTP1_HEADER_READ_TIMEOUT).await?;

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_doh() -> n0_error::Result {
        let mut rng = rand_chacha::ChaCha12Rng::seed_from_u64(0);
        let dir = tempfile::tempdir()?;
        let https_config = HttpsConfig {
            port: 0,
            bind_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            listen_backlog: None,
            domains: vec!["localhost".to_string()],
            cert_mode: crate::http::CertMode::SelfSigned,
            letsencrypt_contact: None,
            letsencrypt_prod: None,
        };
        let server =
            Server::spawn_for_tests_with_options(dir.path(), None, None, Some(https_config))
                .await?;

        const RELAY_URL: &str = "https://relay.example./";
        let (name_z32, signed_packet) = {
            let secret_key = SecretKey::from_bytes(&rng.random());
            let endpoint_id = secret_key.public();
            let relay_url: RelayUrl = RELAY_URL.parse().expect("valid url");
            let endpoint_info = EndpointInfo::new(endpoint_id).with_relay_url(relay_url.clone());
            (
                secret_key.public().to_z32(),
                endpoint_info.to_pkarr_signed_packet(&secret_key, 30)?,
            )
        };

        let http_url = server.http_url().expect("http is bound");
        let tls_config = CaTlsConfig::default()
            .client_config(default_provider())
            .expect("infallible");
        let pkarr = PkarrRelayClient::new(
            format!("{http_url}pkarr").parse().anyerr()?,
            tls_config,
            DnsResolver::default(),
        );
        pkarr.publish(&signed_packet).await?;

        // Create a reqwest client that does not verify certificates.
        let client = reqwest::Client::builder()
            .http2_prior_knowledge()
            .use_preconfigured_tls(self::tls::insecure_tls_config())
            .build()
            .anyerr()?;

        // Fetch as JSON via HTTP.
        let url = format!(
            "{http_url}dns-query?name={}&type=txt",
            format_args!("_iroh.{name_z32}."),
        );
        let res = client
            .get(url)
            .header("accept", "application/dns-json")
            .send()
            .await
            .anyerr()?
            .json::<super::doh::response::DnsResponse>()
            .await
            .anyerr()?;
        assert_eq!(res.answer.len(), 1);
        assert_eq!(res.answer[0].name, format!("_iroh.{name_z32}."));
        assert_eq!(res.answer[0].data, format!("relay={RELAY_URL}"));

        // Fetch as JSON via HTTPS.
        let https_url = server.https_url().expect("https is bound");
        let url = format!(
            "{https_url}dns-query?name={}&type=txt",
            format_args!("_iroh.{name_z32}."),
        );
        let res = client
            .get(url)
            .header("accept", "application/dns-json")
            .send()
            .await
            .anyerr()?
            .json::<super::doh::response::DnsResponse>()
            .await
            .anyerr()?;
        assert_eq!(res.answer.len(), 1);
        assert_eq!(res.answer[0].name, format!("_iroh.{name_z32}."));
        assert_eq!(res.answer[0].data, format!("relay={RELAY_URL}"));

        // Fetch over DNS-over-HTTPS.
        let resolver = {
            let https_addr = server.https_addr().expect("https is bound");
            DnsResolver::builder()
                .add_nameserver_config(
                    NameserverConfig::https(https_addr.ip())
                        .with_port(https_addr.port())
                        .with_tls_server_name("localhost"),
                )
                .tls_client_config(self::tls::insecure_tls_config())
                .disable_fallback()
                .build()
        };

        let records: Vec<_> = resolver
            .lookup_txt(format!("_iroh.{name_z32}."), DNS_TIMEOUT)
            .await?
            .collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].to_string(), format!("relay={RELAY_URL}"));

        server.shutdown().await?;
        Ok(())
    }

    /// Runs a TLS handshake with a test DNS server's self-signed HTTPS listener, using a client
    /// with `provider`, and returns the negotiated key exchange group.
    async fn https_key_exchange_group(
        provider: rustls::crypto::CryptoProvider,
    ) -> n0_error::Result<rustls::NamedGroup> {
        let dir = tempfile::tempdir()?;
        let https_config = HttpsConfig {
            port: 0,
            bind_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            listen_backlog: None,
            domains: vec!["localhost".to_string()],
            cert_mode: crate::http::CertMode::SelfSigned,
            letsencrypt_contact: None,
            letsencrypt_prod: None,
        };
        let server =
            Server::spawn_for_tests_with_options(dir.path(), None, None, Some(https_config))
                .await?;

        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            self::tls::insecure_tls_config_with_provider(provider),
        ));
        let stream = TcpStream::connect(server.https_addr().expect("https is bound")).await?;
        let server_name = rustls::pki_types::ServerName::try_from("localhost").anyerr()?;
        let stream = connector.connect(server_name, stream).await?;
        let group = stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| group.name());

        server.shutdown().await?;
        Ok(group.expect("a key exchange group was negotiated"))
    }

    /// A client with the server's own crypto provider negotiates the post-quantum hybrid key
    /// exchange.
    #[cfg(any(feature = "tls-ring-ml-kem", feature = "tls-aws-lc-rs"))]
    #[tokio::test]
    #[traced_test]
    async fn test_https_key_exchange_post_quantum_hybrid() -> n0_error::Result {
        let provider = Arc::unwrap_or_clone(super::tls::crypto_provider());
        assert_eq!(
            https_key_exchange_group(provider).await?,
            rustls::NamedGroup::X25519MLKEM768
        );
        Ok(())
    }

    /// A client that only offers X25519 can still connect.
    #[tokio::test]
    #[traced_test]
    async fn test_https_key_exchange_classical_client() -> n0_error::Result {
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: vec![rustls::crypto::ring::kx_group::X25519],
            ..rustls::crypto::ring::default_provider()
        };
        assert_eq!(
            https_key_exchange_group(provider).await?,
            rustls::NamedGroup::X25519
        );
        Ok(())
    }

    #[tokio::test]
    async fn pkarr_put_body_releases_read_buffers() -> n0_error::Result {
        let metrics = Arc::new(Metrics::default());
        let store = ZoneStore::in_memory(Options::default(), metrics.clone())?;
        let dns_handler = DnsHandler::new(store.clone(), &Config::default().dns, metrics.clone())?;
        let state = AppState {
            store,
            dns_handler,
            metrics,
        };
        let app = super::create_app(state, &RateLimitConfig::Disabled);
        let live = Arc::new(AtomicUsize::new(0));
        let chunks = (0..1000).map(move |_| {
            let held = live.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                held, 0,
                "read buffers of earlier body chunks are still held"
            );
            let buffer = ReadBuffer {
                data: [0; 8192],
                live: live.clone(),
            };
            Ok::<_, Infallible>(Bytes::from_owner(buffer).slice(..1))
        });
        let key = SecretKey::generate().public().to_z32();
        let mut request = Request::put(format!("/pkarr/{key}"))
            .body(Body::from_stream(tokio_stream::iter(chunks)))
            .anyerr()?;
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 1234))));

        let response = app.oneshot(request).await.anyerr()?;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    mod tls {
        use std::sync::Arc;

        use rustls::{
            DigitallySignedStruct, RootCertStore,
            client::{
                ClientConfig,
                danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            },
            crypto::{
                CryptoProvider, ring::default_provider, verify_tls12_signature,
                verify_tls13_signature,
            },
            pki_types::{CertificateDer, ServerName, UnixTime},
        };

        #[derive(Debug)]
        struct NoCertificateVerification(CryptoProvider);

        impl Default for NoCertificateVerification {
            fn default() -> Self {
                Self(default_provider())
            }
        }

        impl ServerCertVerifier for NoCertificateVerification {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp: &[u8],
                _now: UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                verify_tls12_signature(
                    message,
                    cert,
                    dss,
                    &self.0.signature_verification_algorithms,
                )
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &self.0.signature_verification_algorithms,
                )
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                self.0.signature_verification_algorithms.supported_schemes()
            }
        }

        pub(super) fn insecure_tls_config() -> ClientConfig {
            insecure_tls_config_with_provider(default_provider())
        }

        /// Like [`insecure_tls_config`], but negotiates with `provider`'s algorithms.
        pub(super) fn insecure_tls_config_with_provider(provider: CryptoProvider) -> ClientConfig {
            let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
            cfg.dangerous()
                .set_certificate_verifier(Arc::new(NoCertificateVerification::default()));
            cfg
        }
    }
}
