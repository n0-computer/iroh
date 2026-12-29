//! Require the post-quantum hybrid TLS key exchange on an `iroh` endpoint.
//!
//! By default `iroh` prefers the post-quantum hybrid key exchange `X25519MLKEM768` and falls
//! back to the classical `X25519` when the other side does not support the hybrid. Passing a
//! crypto provider to `Builder::crypto_provider` can change that. This example keeps only
//! `X25519MLKEM768` in the provider, so handshakes that only support classical key exchange fail.
//!
//! The provider is used for every TLS connection of the endpoint: other endpoints, relays, and
//! HTTPS address lookup services. Requiring the hybrid therefore also needs relays and lookup
//! servers that support it.
//!
//! The example connects an endpoint that requires the hybrid with one that uses `iroh`'s
//! default provider, and prints the key exchange they negotiated.
//!
//! ## Crypto backend
//!
//! `iroh` uses `ring` by default. With the `tls-aws-lc-rs` feature it uses `aws-lc-rs` instead,
//! even if `ring` is enabled too. `iroh::tls::default_provider()` then returns the aws-lc-rs
//! provider, and the example works the same way.
//!
//! ## Usage
//!
//!     cargo run --example hybrid-key-exchange-only
//!     cargo run --example hybrid-key-exchange-only --features tls-aws-lc-rs
use std::sync::Arc;

use iroh::{
    Endpoint,
    endpoint::{Connection, presets},
};
use n0_error::{Result, StdResultExt};
use rustls::NamedGroup;

const ALPN: &[u8] = b"iroh-example/hybrid-key-exchange-only/0";

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    // To require only the post-quantum hybrid keys, start from the default crypto provider.
    // With default features, this will include the `ring` crypto backend.
    // With the `tls-aws-lc-rs` feature, this will include the `aws-lc-rs`, which is faster but requires a C toolchain to build, and does not work
    // in browsers.
    let mut provider = Arc::unwrap_or_clone(iroh::tls::default_provider());
    // Keep only the post-quantum hybrid group. This will reject any TLS connections that only have the
    // classical groups.
    provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519MLKEM768);

    // This endpoint only accepts the hybrid keys.
    let server = Endpoint::builder(presets::N0)
        .crypto_provider(Arc::new(provider))
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;
    // This endpoint uses `iroh`'s default provider, which prefers the hybrid group, but does not enforce it.
    let client = Endpoint::builder(presets::N0).bind().await?;

    let server_task = tokio::spawn({
        let server = server.clone();
        async move {
            let conn = server
                .accept()
                .await
                .expect("endpoint closed")
                .accept()
                .anyerr()?
                .await
                .anyerr()?;
            println!("server: connected using {:?}", key_exchange_group(&conn));
            conn.closed().await;
            n0_error::Ok(())
        }
    });

    let conn = client.connect(server.addr(), ALPN).await?;
    println!("client: connected using {:?}", key_exchange_group(&conn));
    conn.close(0u32.into(), b"done");

    server_task.await.anyerr()??;
    client.close().await;
    server.close().await;
    Ok(())
}

/// The key exchange group negotiated in the connection's TLS handshake.
fn key_exchange_group(conn: &Connection) -> NamedGroup {
    conn.handshake_data()
        .and_then(|data| data.downcast::<noq::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.negotiated_key_exchange_group)
        .expect("a completed TLS 1.3 handshake has a key exchange group")
}
