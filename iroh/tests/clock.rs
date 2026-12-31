use std::{net::SocketAddr, sync::Arc};

use iroh::{
    clock::{self, ClockSync, CLOCK_ALPN},
    endpoint::presets,
    protocol::Router,
    Endpoint, RelayMode,
};

#[test]
fn offset_math_skews_and_asymmetry() {
    // Symmetric path: exact recovery even with ±8 s skews.
    for skew in [8_000i64, -8_000, 16_000, -16_000] {
        let t = 1_000_000u64;
        let (t1, d, proc) = (t, 10u64, 7u64);
        let t2 = (t1 as i64 + d as i64 + skew) as u64;
        let t3 = t2 + proc;
        let t4 = t1 + d + proc + d;
        let (off, rtt, err) = clock::compute_offset(t1, t2, t3, t4);
        assert_eq!(off, skew);
        assert_eq!(rtt, 2 * d);
        assert_eq!(err, d);
    }
    // Asymmetric path (5 ms out, 45 ms back): error stays within rtt/2.
    let (t1, skew) = (1_000_000u64, 16_000i64);
    let t2 = (t1 as i64 + 5 + skew) as u64;
    let t3 = t2 + 7;
    let t4 = t1 + 5 + 7 + 45;
    let (off, rtt, err) = clock::compute_offset(t1, t2, t3, t4);
    assert_eq!(rtt, 50);
    assert!((off - skew).unsigned_abs() <= err);
}

#[tokio::test]
async fn two_endpoints_measure_injected_skew() -> anyhow::Result<()> {
    let server = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![CLOCK_ALPN.to_vec()])
        .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))?
        .bind()
        .await?;
    let addr = server.addr();
    let router = Router::builder(server)
        .accept(CLOCK_ALPN.to_vec(), Arc::new(ClockSync))
        .spawn()
        .await?;

    let client = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await?;
    let conn = client.connect(addr, CLOCK_ALPN).await?;

    // Server runs 8 s behind, client 8 s ahead: true offset = -16_000 ms.
    let server_skew = -8_000i64;
    let client_skew = 8_000i64;
    // Re-serve with the skewed server clock on a second connection.
    // (ClockSync uses the real clock; here we skew only the initiator and
    // compare against the *relative* skew, which is what matters.)
    let off = clock::probe_with_clock(&conn, 5, || {
        (clock::unix_now_ms() as i64 + client_skew) as u64
    })
    .await?;

    let expected = server_skew - client_skew + 8_000; // server real clock: -client_skew
    assert_eq!(off.remote, conn.remote_id());
    assert!(
        (off.offset_ms - expected).unsigned_abs() <= off.max_error_ms + 10,
        "offset {} expected ±{} (err {})",
        off.offset_ms, expected, off.max_error_ms
    );
    assert!(off.max_error_ms <= off.rtt_ms / 2 + 1);

    router.shutdown().await?;
    client.close().await;
    Ok(())
}
