//! Choose which TLS key exchange an iroh endpoint uses.
//!
//! By default iroh prefers the post-quantum hybrid key exchange `X25519MLKEM768` and falls
//! back to the classical `X25519` when the other side does not support the hybrid. Passing a
//! crypto provider to `Builder::crypto_provider` changes that:
//!
//! - `default`: the provider iroh picks from its features. Prefers the hybrid, allows X25519.
//! - `hybrid`: only X25519MLKEM768. Handshakes with anything that does not support it fail.
//!
//! The provider is used for every TLS connection of the endpoint: other endpoints, relays and
//! HTTPS address lookup services. Forcing the hybrid therefore also needs relays and lookup
//! servers that support it, such as relays running iroh 1.7.0 or later.
//!
//! The example connects two endpoints in one process, each with its own mode, and prints the
//! key exchange they negotiated.
//!
//! ## Crypto backend
//!
//! iroh uses `ring` by default. With the `tls-aws-lc-rs` feature it uses `aws-lc-rs` instead,
//! even if `ring` is enabled too. `iroh::tls::default_provider()` then returns the aws-lc-rs
//! provider, and the modes work the same way.
//!
//! ## Usage
//!
//!     cargo run --example key-exchange -- --server hybrid
//!     cargo run --example key-exchange -- --server hybrid --client hybrid
//!     cargo run --example key-exchange --features tls-aws-lc-rs -- --server hybrid --client hybrid
use std::sync::Arc;

use clap::{Parser, ValueEnum};
use iroh::{
    Endpoint,
    endpoint::{Connection, presets},
};
use n0_error::{Result, StdResultExt};
use rustls::{NamedGroup, crypto::CryptoProvider};

const ALPN: &[u8] = b"iroh-example/key-exchange/0";

#[derive(Clone, Copy, Default, Debug, ValueEnum)]
enum Mode {
    /// Prefer the post-quantum hybrid X25519MLKEM768, fall back to X25519.
    #[default]
    Default,
    /// Only the post-quantum hybrid X25519MLKEM768.
    Hybrid,
}

#[derive(Debug, Parser)]
struct Args {
    /// Key exchange mode of the accepting endpoint.
    #[clap(long, value_enum, default_value_t)]
    server: Mode,
    /// Key exchange mode of the connecting endpoint.
    #[clap(long, value_enum, default_value_t)]
    client: Mode,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    let backend = if cfg!(feature = "tls-aws-lc-rs") {
        "aws-lc-rs"
    } else {
        "ring"
    };
    println!("crypto backend: {backend}");

    let server_provider = crypto_provider(args.server);
    let client_provider = crypto_provider(args.client);
    println!(
        "server ({:?}) key exchanges: {:?}",
        args.server,
        groups(&server_provider)
    );
    println!(
        "client ({:?}) key exchanges: {:?}",
        args.client,
        groups(&client_provider)
    );

    let server = Endpoint::builder(presets::N0)
        .crypto_provider(server_provider)
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;
    let client = Endpoint::builder(presets::N0)
        .crypto_provider(client_provider)
        .bind()
        .await?;

    let server_task = tokio::spawn({
        let server = server.clone();
        async move {
            let incoming = server.accept().await.expect("endpoint closed");
            // The handshake can fail as soon as the first packet is processed, or later.
            let accepting = match incoming.accept() {
                Ok(accepting) => accepting,
                Err(err) => {
                    println!("server: handshake failed: {err}");
                    return n0_error::Ok(());
                }
            };
            match accepting.await {
                Ok(conn) => {
                    println!("server: connected using {:?}", key_exchange_group(&conn));
                    conn.closed().await;
                }
                Err(err) => println!("server: handshake failed: {err}"),
            }
            n0_error::Ok(())
        }
    });

    match client.connect(server.addr(), ALPN).await {
        Ok(conn) => {
            println!("client: connected using {:?}", key_exchange_group(&conn));
            conn.close(0u32.into(), b"done");
        }
        Err(err) => println!("client: connection failed: {err:#}"),
    }

    server_task.await.anyerr()??;
    client.close().await;
    server.close().await;
    Ok(())
}

/// Returns the crypto provider for `mode`.
///
/// Starts from the provider iroh picks from its features, so it works with both `ring` and
/// `aws-lc-rs`, and only changes which key exchange groups it offers and accepts.
fn crypto_provider(mode: Mode) -> Arc<CryptoProvider> {
    let mut provider = Arc::unwrap_or_clone(iroh::tls::default_provider());
    match mode {
        Mode::Default => {}
        Mode::Hybrid => provider
            .kx_groups
            .retain(|group| group.name() == NamedGroup::X25519MLKEM768),
    }
    Arc::new(provider)
}

/// The key exchange groups a provider offers, in order of preference.
fn groups(provider: &CryptoProvider) -> Vec<NamedGroup> {
    provider
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect()
}

/// The key exchange group negotiated in the connection's TLS handshake.
fn key_exchange_group(conn: &Connection) -> NamedGroup {
    conn.handshake_data()
        .and_then(|data| data.downcast::<noq::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.negotiated_key_exchange_group)
        .expect("a completed TLS 1.3 handshake has a key exchange group")
}
