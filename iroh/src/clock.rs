//! NTP-style clock-offset probing over an iroh [`Connection`].
//!
//! The initiator stamps `t1`; the responder answers with its receive/send
//! stamps `t2`/`t3`; the initiator stamps `t4` on receipt and computes
//! `offset = ((t2 - t1) + (t3 - t4)) / 2` with `|error| <= rtt / 2`.
//!
//! Offsets are *local timing data*: measure them, cache them per peer,
//! refresh them — never fold them into replicated state or digests.
//!
//! ```no_run
//! # async fn doc(conn: iroh::endpoint::Connection) -> anyhow::Result<()> {
//! let off = iroh::clock::probe(&conn, 5).await?;
//! let peer_now_ms = iroh::clock::unix_now_ms() as i64 + off.offset_ms;
//! # Ok(()) }
//! ```

use std::{
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use iroh_base::EndpointId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    endpoint::Connection,
    protocol::{AcceptError, ProtocolHandler},
};

/// ALPN for the clock probe responder. Register it on your router:
/// `Router::builder(ep).accept(clock::CLOCK_ALPN.to_vec(), Arc::new(clock::ClockSync))`.
pub const CLOCK_ALPN: &[u8] = b"/iroh/clock/1";

const PING_LEN: usize = 17; // tag(1) | nonce(8) | t1(8)
const PONG_LEN: usize = 33; // tag(1) | nonce(8) | t1(8) | t2(8) | t3(8)
const SAMPLE_TIMEOUT: Duration = Duration::from_millis(500);

/// A measured offset to one remote endpoint.
///
/// `remote_now ≈ my_now + offset_ms`, with `|error| <= max_error_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockOffset {
    /// The peer this offset was measured to (its `Connection::remote_id`).
    pub remote: EndpointId,
    /// Add this to the local wall clock (ms) to estimate the remote clock.
    pub offset_ms: i64,
    /// Worst-case error bound: `rtt_ms / 2`.
    pub max_error_ms: u64,
    /// Round-trip time of the best sample, excluding responder processing.
    pub rtt_ms: u64,
}

/// Milliseconds since the unix epoch. Saturates at 0 for pre-epoch clocks.
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Pure offset math, exposed for tests and reuse. All stamps in ms.
pub fn compute_offset(t1: u64, t2: u64, t3: u64, t4: u64) -> (i64, u64, u64) {
    let (t1, t2, t3, t4) = (t1 as i128, t2 as i128, t3 as i128, t4 as i128);
    let offset = ((t2 - t1) + (t3 - t4)) / 2;
    let rtt = ((t4 - t1) - (t3 - t2)).max(0);
    (offset as i64, rtt as u64, (rtt / 2) as u64)
}

fn encode_ping(nonce: u64, t1: u64) -> [u8; PING_LEN] {
    let mut b = [0u8; PING_LEN];
    b[0] = 1;
    b[1..9].copy_from_slice(&nonce.to_be_bytes());
    b[9..17].copy_from_slice(&t1.to_be_bytes());
    b
}

fn decode_ping(b: &[u8]) -> Option<(u64, u64)> {
    if b.len() != PING_LEN || b[0] != 1 {
        return None;
    }
    Some((
        u64::from_be_bytes(b[1..9].try_into().ok()?),
        u64::from_be_bytes(b[9..17].try_into().ok()?),
    ))
}

fn encode_pong(nonce: u64, t1: u64, t2: u64, t3: u64) -> [u8; PONG_LEN] {
    let mut b = [0u8; PONG_LEN];
    b[0] = 2;
    for (i, v) in [nonce, t1, t2, t3].into_iter().enumerate() {
        b[1 + i * 8..9 + i * 8].copy_from_slice(&v.to_be_bytes());
    }
    b
}

fn decode_pong(b: &[u8]) -> Option<(u64, u64, u64, u64)> {
    if b.len() != PONG_LEN || b[0] != 2 {
        return None;
    }
    let mut v = [0u64; 4];
    for (i, slot) in v.iter_mut().enumerate() {
        *slot = u64::from_be_bytes(b[1 + i * 8..9 + i * 8].try_into().ok()?);
    }
    Some((v[0], v[1], v[2], v[3]))
}

/// Responder protocol handler. Answers probes until the connection closes.
#[derive(Debug, Clone, Default)]
pub struct ClockSync;

impl ProtocolHandler for ClockSync {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        serve(connection, unix_now_ms).await;
        Ok(())
    }
}

/// Serve clock probes on `conn` with an injectable millisecond clock.
///
/// Handles both datagram probes and bi-stream probes; returns when the
/// connection closes. `t2` is stamped immediately after receipt and `t3`
/// immediately before sending, so responder processing time is excluded
/// from the initiator's RTT.
pub async fn serve<F>(conn: Connection, now: F)
where
    F: Fn() -> u64 + Clone + Send + Sync + 'static,
{
    loop {
        tokio::select! {
            _ = conn.closed() => return,
            dg = conn.read_datagram() => {
                let Ok(dg) = dg else { return };
                let t2 = now();
                if let Some((nonce, t1)) = decode_ping(&dg) {
                    let pong = encode_pong(nonce, t1, t2, now());
                    let _ = conn.send_datagram(Bytes::copy_from_slice(&pong));
                }
            }
            bi = conn.accept_bi() => {
                let Ok((mut send, mut recv)) = bi else { return };
                let now = now.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; PING_LEN];
                    if recv.read_exact(&mut buf).await.is_err() {
                        return;
                    }
                    let t2 = now();
                    if let Some((nonce, t1)) = decode_ping(&buf) {
                        let _ = send.write_all(&encode_pong(nonce, t1, t2, now())).await;
                        let _ = send.finish();
                    }
                });
            }
        }
    }
}

/// Measure the clock offset to `conn`'s peer using the local wall clock.
pub async fn probe(conn: &Connection, samples: usize) -> io::Result<ClockOffset> {
    probe_with_clock(conn, samples, unix_now_ms).await
}

/// Like [`probe`], with an injectable millisecond clock (tests inject skew).
///
/// Takes up to `samples.max(1)` probes and keeps the min-RTT sample.
pub async fn probe_with_clock<F>(
    conn: &Connection,
    samples: usize,
    now: F,
) -> io::Result<ClockOffset>
where
    F: Fn() -> u64,
{
    let use_datagrams = conn.max_datagram_size().is_some_and(|m| m >= PONG_LEN);
    let mut best: Option<(i64, u64, u64)> = None; // (offset, rtt, err)
    for _ in 0..samples.max(1) {
        let nonce: u64 = rand::random();
        let t1 = now();
        let sample = tokio::time::timeout(SAMPLE_TIMEOUT, async {
            if use_datagrams {
                conn.send_datagram(Bytes::copy_from_slice(&encode_ping(nonce, t1)))
                    .map_err(|e| io::Error::other(e.to_string()))?;
                loop {
                    // Links may drop, duplicate and reorder: skip anything
                    // that isn't the pong for *this* sample's nonce.
                    let dg = conn.read_datagram().await.map_err(io::Error::other)?;
                    if let Some((n, echo_t1, t2, t3)) = decode_pong(&dg) {
                        if n == nonce && echo_t1 == t1 {
                            return Ok(compute_offset(t1, t2, t3, now()));
                        }
                    }
                }
            } else {
                let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
                send.write_all(&encode_ping(nonce, t1)).await?;
                send.finish()?;
                let mut buf = [0u8; PONG_LEN];
                recv.read_exact(&mut buf).await?;
                let (n, echo_t1, t2, t3) =
                    decode_pong(&buf).ok_or_else(|| io::Error::other("bad pong"))?;
                if n != nonce || echo_t1 != t1 {
                    return Err(io::Error::other("nonce mismatch"));
                }
                Ok(compute_offset(t1, t2, t3, now()))
            }
        })
        .await;
        if let Ok(Ok(s)) = sample {
            if best.is_none_or(|b| s.1 < b.1) {
                best = Some(s);
            }
        }
    }
    let (offset_ms, rtt_ms, max_error_ms) =
        best.ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "no clock samples"))?;
    Ok(ClockOffset { remote: conn.remote_id(), offset_ms, max_error_ms, rtt_ms })
}
