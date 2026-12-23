//! Relay-forward two-node drill (2026-12-22, rework batch): the
//! follower->ordering hit forward path must settle in seconds, not minutes.
//! =====================================================================
//! Two stall shapes were measured on the production path, and this drill
//! pins BOTH fixes from the OUTSIDE (real follower + ordering processes
//! over TLS, real hits):
//!
//!   1. Ordering read-thread stall (the minutes-scale shape): the
//!      pre-rework ordering ran the FULL acceptance (accept_and_measure,
//!      GPU measure queue included) INLINE inside the gossip read thread
//!      — one relayed hit stalled the connection minutes (seed0: six
//!      probe frames lagged 2m38s-7m23s) and later frames aged unread in
//!      the kernel buffer. The fix moves the acceptance onto a
//!      per-connection FIFO worker behind a bounded in-flight queue: the
//!      read loop only decodes and enqueues, so it is never blocked by a
//!      walk and stale frames drain fast (quick height-rejects) instead
//!      of aging.
//!   2. Follower read-loop parking (the seconds-scale shape): the
//!      follower's TLS read used a TIP_CADENCE_S blocking timeout while
//!      HOLDING the session mutex the uplink writers share, so a silent
//!      ordering parked every hit forward (point B) behind the read. The
//!      fix short-polls the read loop like the ordering side already
//!      does; the TIP cadence is kept by hand on the idle ticks.
//!
//! What the drill proves (rework R1/R2d/R3 + F1-①):
//!   - Every forwarded hit in a pipelined burst settles END-TO-END within
//!     5s — measured from its hitr submission to the ordering's `hitfwd D
//!     done` line, asserted per frame (the three-frame floor of the
//!     original incident signature; the burst exceeds it). The burst is
//!     pipelined (all rpc requests fired down one connection before any
//!     answer is read), so frames overlap in flight instead of the old
//!     submit-settle-submit serial shape; the per-connection serial face
//!     keeps the wire order, which the height chain requires.
//!   - All four instrumentation points print for every frame:
//!     `hitfwd A recv` (follower stdout), `hitfwd B sent` (follower
//!     stdout), `hitfwd C enq` + `hitfwd D done` (ordering stdout).
//!   - Backpressure is REAL on the queue: the ordering runs with
//!     TN_HIT_INFLIGHT=1, under which a printed qdepth=2 means exactly
//!     "1 job queued + 1 read-thread frame parked in a blocking send" —
//!     the read thread verifiably paused at least once (qdepth>1).
//!   - A follower that sat IDLE for longer than TIP_CADENCE_S still
//!     settles its first post-silence hit within 5s (the read-loop
//!     de-block face).
//!   - A follower fed with a CONTINUOUS non-TIP frame stream keeps its
//!     TIP cadence (the loop-head cadence check, F1-①) — the pre-rework
//!     reader went TIP-silent for the whole stream window, which would
//!     starve the template freshness gate's static anchor.
//!
//! Boundary (honest scope): TN_TEST_SKIP_GPU=1 makes every accept
//! millisecond-fast, so a pre-rework INLINE accept would ALSO pass the
//! 5s cap. This drill proves the forward path, the queue semantics and
//! the read-path de-block — it does NOT prove the production
//! minutes-scale effect is gone (that is S2's judge domain: live
//! re-measure against the Phase 0 baseline, with the walk's own ~57s
//! cuda scale excluded from the <=10s lag reading, which is the
//! read-path de-block lag only).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, AssembleParams, BodyV03,
};
use tnet_core::{tx, START_BITS};

// shared fleet-drill helpers (FleetLock / wait_listening_port): tests/common/mod.rs
mod common;

const LAG_CAP_MS: u64 = 5_000;
/// Concurrent burst size. Six = the original incident signature (six probe
/// frames) AND more than the ordering's production queue depth, so the
/// backpressure face has material to work with under TN_HIT_INFLIGHT=1.
const FRAMES: usize = 6;
/// Idle-follower drill: silence must exceed the shipped TIP cadence (10s)
/// by enough to cross at least one cadence tick on the short-poll loop.
const IDLE_SECS: u64 = 12;
/// Non-TIP frame stream (F1-①): 30 chained in-sequence blocks — below the
/// first retarget epoch boundary adjustment (bits stay START_BITS for
/// h <= EPOCH2_BLOCKS) and below the first state-root checkpoint
/// (STATE_ROOT_EVERY = 50), so plain START_BITS faces ride the whole stream.
const STREAM_FRAMES: usize = 30;
/// Stream pacing: ~400ms between accepted blocks — every gap is far below
/// the pre-rework TIP_CADENCE_S blocking read (so the old reader NEVER idles
/// during the stream) while keeping the whole window above TIP_CADENCE_S.
const STREAM_PACE_MS: u64 = 390;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_secs()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "relaylag_{}_{}_{}",
        label,
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).expect("create temp data dir");
    dir
}

fn wait_file_contains(path: &Path, needle: &str, secs: u64) -> String {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Ok(s) = std::fs::read_to_string(path) {
            if let Some(line) = s.lines().find(|l| l.contains(needle)) {
                return line.to_string();
            }
        }
        if Instant::now() >= deadline {
            panic!("needle {:?} not found in {:?} within {}s", needle, path, secs);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Read the FIRST unix-ms stamp out of a hitfwd line's `ts=` field.
fn ts_ms_of(line: &str) -> u64 {
    let pos = line
        .find("ts=")
        .unwrap_or_else(|| panic!("hitfwd line carries a ts stamp: {line}"));
    let rest = &line[pos + 3..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits
        .parse::<u64>()
        .unwrap_or_else(|_| panic!("hitfwd ts stamp parses as unix ms: {line}"))
}

/// Max `qdepth=` value over every `hitfwd C enq` line in the ordering's
/// stdout so far. Under TN_HIT_INFLIGHT=1 a value of 2 means one queued job
/// plus one read-thread frame parked in a blocking send — the backpressure
/// actually engaged.
fn max_c_qdepth(path: &Path) -> u64 {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("hitfwd C enq"))
        .filter_map(|l| {
            let pos = l.find("qdepth=")?;
            let rest = &l[pos + 7..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<u64>().ok()
        })
        .max()
        .unwrap_or(0)
}

/// Count stdout lines carrying `needle` (the ordering logs one
/// `gossip: tip request from` line per follower tip request — the TIP
/// cadence observable).
fn count_lines_containing(path: &Path, needle: &str) -> usize {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains(needle))
        .count()
}

static NODE_SEQ: AtomicUsize = AtomicUsize::new(0);

struct NodeProc {
    child: Child,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

// A panic mid-test must not orphan the spawned nodes (a failed drill
// leaves live-but-unowned processes behind otherwise).
impl Drop for NodeProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_node(
    mode: &str,
    data_dir: &Path,
    rpc_addr: &str,
    gossip_addr_opt: Option<&str>,
    peer_addr_opt: Option<&str>,
    pin_opt: Option<&str>,
    extra_env: &[(&str, &str)],
) -> NodeProc {
    let seq = NODE_SEQ.fetch_add(1, Ordering::SeqCst);
    let stdout_path = data_dir.join(format!("node_{}_{}.out.log", seq, mode));
    let stderr_path = data_dir.join(format!("node_{}_{}.err.log", seq, mode));
    let out_file = std::fs::File::create(&stdout_path)
        .unwrap_or_else(|e| panic!("create stdout log {:?}: {}", stdout_path, e));
    let err_file = std::fs::File::create(&stderr_path)
        .unwrap_or_else(|e| panic!("create stderr log {:?}: {}", stderr_path, e));

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
    cmd.arg("--mode")
        .arg(mode)
        .arg("--data")
        .arg(data_dir)
        .arg("--rpc")
        .arg(rpc_addr);
    if let Some(gossip) = gossip_addr_opt {
        cmd.arg("--gossip").arg(gossip);
    }
    if let Some(peer) = peer_addr_opt {
        cmd.arg("--peer").arg(peer);
    }
    if let Some(pin) = pin_opt {
        cmd.arg("--pin").arg(pin);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.env("TN_TEST_SKIP_GPU", "1");
    cmd.stdout(Stdio::from(out_file));
    cmd.stderr(Stdio::from(err_file));

    let child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("spawn vidid-genesis (mode {}): {}", mode, e));
    NodeProc {
        child,
        stdout_path,
        stderr_path,
    }
}

fn kill_node(node: &mut NodeProc) {
    let _ = node.child.kill();
    let _ = node.child.wait();
}

fn rpc_call(addr: &str, request: &str) -> Value {
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc {}: {}", addr, e));
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok();
    stream
        .write_all(request.as_bytes())
        .expect("write rpc request");
    stream.write_all(b"\n").expect("write rpc newline");
    stream.flush().expect("flush rpc request");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("read rpc response from {}: {}", addr, e));
    let line = line.trim();
    if line.is_empty() {
        panic!("empty rpc response from {}", addr);
    }
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("bad rpc json from {}: {} ({})", addr, line, e))
}

fn ordering_pin(stdout_path: &PathBuf, stderr_path: &PathBuf) -> String {
    let line =
        common::wait_listening_port(stdout_path, "tls: gossip plane TLS 1.3 fingerprint=", stderr_path);
    line.split_whitespace()
        .next()
        .expect("fingerprint token on the tls boot line")
        .to_string()
}

fn tip_of(addr: &str) -> (u64, String) {
    let resp = rpc_call(addr, r#"{"tip":null}"#);
    let tip = resp
        .get("tip")
        .unwrap_or_else(|| panic!("rpc {} returned no tip field: {}", addr, resp));
    let height = tip
        .get("height")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("rpc {} tip has no height: {}", addr, resp));
    let hash = tip
        .get("hash")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("rpc {} tip has no hash: {}", addr, resp))
        .to_string();
    (height, hash)
}

fn wait_tip_height(addr: &str, height: u64) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let tip = tip_of(addr);
        if tip.0 >= height {
            return;
        }
        if Instant::now() >= deadline {
            panic!("tip did not reach {} within 15s (now {:?})", height, tip);
        }
        thread::sleep(Duration::from_millis(300));
    }
}

fn miner_with_body(body: u8) -> [u8; 33] {
    let mut m = [body; 33];
    m[0] = 0x01;
    m
}

/// Build an empty v0.3 block for `height` on top of `prev_hex`; returns the
/// hit face (wire hex) and the block hash hex.
fn build_empty_face(height: u64, prev_hex: &str, ts: u64, miner: [u8; 33]) -> (String, String) {
    let prev_bytes = tx::hex_to_bytes(prev_hex).expect("parse prev hash hex");
    assert_eq!(prev_bytes.len(), 32, "prev hash hex must decode to 32 bytes");
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&prev_bytes);

    let params = AssembleParams {
        height,
        prev,
        ts,
        bits: START_BITS as u8,
        miner,
        state_root: None,
        base_fee: common::drill_block_base_fee(height),
        fee_burned: 0,
    };
    let body = BodyV03 { service_vouches: vec![],
        txs: Vec::new(),
        seals: Vec::new(),
        vouches: Vec::new(),
        seal_votes: Vec::new(),
    };
    let mut block = assemble_block(&params, &body).expect("assemble empty v0.3 block");
    block.header.unit.seed =
        tnet_core::v03::pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let hash = block_hash_v03(&block).expect("block hash");
    let wire = encode_block_v03(&block).expect("encode v0.3 block wire");
    (to_hex(&wire), to_hex(&hash[..]))
}

/// Build `count` locally-chained frames on top of the current tip: frame
/// i+1's prev is frame i's hash (computed locally — no waiting on the
/// chain), so the whole burst can be submitted CONCURRENTLY and every frame
/// remains chain-valid in FIFO accept order. Timestamps step +1s per frame
/// to keep the ts-monotonicity rule happy (back-to-back builds land in the
/// same wall-clock second; 600s future skew dwarfs the step).
fn build_chained_frames(
    rpc_o: &str,
    count: usize,
) -> Vec<(u64, String)> {
    let (mut anchor_h, mut anchor) = tip_of(rpc_o);
    let mut last_ts = 0u64;
    let mut frames = Vec::with_capacity(count);
    for _ in 0..count {
        let target = anchor_h + 1;
        let ts = std::cmp::max(now_unix(), last_ts + 1);
        last_ts = ts;
        let (face, hash_hex) = build_empty_face(target, &anchor, ts, miner_with_body(0x71));
        frames.push((target, face));
        anchor_h = target;
        anchor = hash_hex;
    }
    frames
}

/// Fire every frame's rpc request down ONE rpc connection back-to-back
/// (pipelined — no answer read until all requests are written), then read
/// the answers in order. The follower's rpc face serves one session
/// serially, so the frames hit the uplink in submission order (the height
/// chain survives) while OVERLAPPING in flight — frame k+1 is decoded and
/// queued while frame k is still under acceptance, which is what engages
/// the ordering's queue backpressure. (Concurrent per-frame rpc CONNECTIONS
/// would race the shared uplink writer mutex and reorder the wire — the
/// ordering's fast height-reject drain would then eat the stragglers, by
/// design; the in-flight-overlap face this drill needs comes from the
/// pipelining itself.)
fn submit_frames_pipelined(
    rpc_f: &str,
    frames: Vec<(u64, String)>,
) -> Vec<(u64, Value, Instant)> {
    let mut stream = common::node_tls::dial(rpc_f).expect("dial follower rpc");
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok();
    let mut subs = Vec::with_capacity(FRAMES);
    for (target, face) in &frames {
        let t = Instant::now();
        stream
            .write_all(format!(r#"{{"hit":{{"face":"{}"}}}}"#, face).as_bytes())
            .expect("write hit request");
        stream.write_all(b"\n").expect("write hit newline");
        subs.push((*target, t));
    }
    stream.flush().expect("flush pipelined requests");

    let mut reader = BufReader::new(stream);
    let mut results = Vec::with_capacity(FRAMES);
    for (target, started) in subs {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("read pipelined hit response: {e}"));
        let resp: Value = serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("bad pipelined hit json ({e}): {line}"));
        results.push((target, resp, started));
    }
    results.sort_by_key(|(h, _, _)| *h);
    results
}

#[test]
fn relay_forward_settles_three_frames_within_cap() {
    let _fleet = common::FleetLock::acquire("relay-lag");
    let dir_o = unique_dir("ordering");
    let dir_f = unique_dir("follower");

    // ---- phase 1: ordering up; learn both addresses off its own boot lines
    // TN_HIT_INFLIGHT=1: with a queue depth of 1, a printed qdepth=2 is the
    // exact blocking-send proof (1 queued + 1 read-thread frame parked) —
    // the backpressure face is observable instead of racing a fast worker.
    // The production default (4) is pinned by the genesis unit tests.
    let mut ordering = spawn_node(
        "ordering",
        &dir_o,
        "127.0.0.1:0",
        Some("127.0.0.1:0"),
        None,
        None,
        &[("TN_HIT_INFLIGHT", "1")],
    );
    let rpc_o = common::wait_listening_port(
        &ordering.stdout_path,
        "node rpc listening on ",
        &ordering.stderr_path,
    );
    let gossip_o = common::wait_listening_port(
        &ordering.stdout_path,
        "gossip listening on ",
        &ordering.stderr_path,
    );
    common::node_tls::register(&dir_o, &[&rpc_o]);
    let pin = ordering_pin(&ordering.stdout_path, &ordering.stderr_path);
    let pin_arg = format!("ordering={}", pin);

    // ---- phase 2: follower joins; readiness = its own connected line
    let mut follower = spawn_node(
        "follower",
        &dir_f,
        "127.0.0.1:0",
        None,
        Some(gossip_o.as_str()),
        Some(pin_arg.as_str()),
        &[],
    );
    let rpc_f = common::wait_listening_port(
        &follower.stdout_path,
        "node rpc listening on ",
        &follower.stderr_path,
    );
    common::node_tls::register(&dir_f, &[&rpc_f]);
    wait_file_contains(&follower.stdout_path, "gossip: connected to ordering", 30);

    // ---- phase 3: pipelined burst, every frame timed end to end
    let frames = build_chained_frames(&rpc_o, FRAMES);
    let results = submit_frames_pipelined(&rpc_f, frames);

    for (i, (target, resp, started)) in results.iter().enumerate() {
        let hitr = resp
            .get("hitr")
            .unwrap_or_else(|| panic!("follower hit response has no hitr field: {}", resp));
        assert_eq!(
            hitr.get("ok").and_then(Value::as_bool),
            Some(true),
            "frame {} must forward ok:true: {}",
            i + 1,
            resp
        );
        assert_eq!(
            hitr.get("forwarded").and_then(Value::as_bool),
            Some(true),
            "frame {} must ride the forwarded face: {}",
            i + 1,
            resp
        );

        // the settlement line names THIS frame's height
        let needle = format!("hitfwd D done h={}", target);
        let d_line = wait_file_contains(&ordering.stdout_path, &needle, 15);
        // END-TO-END (rework R1): submission -> the ordering's D line, per
        // frame. This is the assertion the previous batch cut — the module
        // header always promised it.
        let lag_wall = started.elapsed().as_millis() as u64;
        assert!(
            lag_wall <= LAG_CAP_MS,
            "frame {} end-to-end {}ms exceeds the {}ms cap — the forward path stalled",
            i + 1,
            lag_wall,
            LAG_CAP_MS
        );

        // C->D gap straight from the wall-clock stamps (same host, no skew)
        let c_needle = format!("hitfwd C enq h={}", target);
        let c_line = wait_file_contains(&ordering.stdout_path, &c_needle, 5);
        let cd_gap = ts_ms_of(&d_line).saturating_sub(ts_ms_of(&c_line));

        // the follower face printed both of its points for this frame
        let a_line = wait_file_contains(
            &follower.stdout_path,
            &format!("hitfwd A recv h={}", target),
            5,
        );
        let b_line = wait_file_contains(
            &follower.stdout_path,
            &format!("hitfwd B sent h={}", target),
            5,
        );

        // the relay-path lag: from the moment the frame LEFT the follower
        // (B) to the moment the ordering settled the verdict (D) — the
        // follower->ordering forward face itself. The A->B region is the
        // follower's local pre-send cost (rpc face warmup on a cold node
        // included) and is printed, not gated: it predates this fix and
        // this drill pins the forward path, not the rpc handshake.
        let b_ts = ts_ms_of(&b_line);
        let d_ts = ts_ms_of(&d_line);
        let bd_gap = d_ts.saturating_sub(b_ts);

        println!(
            "frame {}: h={} lag_wall={}ms b2d_gap={}ms c2d_gap={}ms\n  A: {a_line}\n  B: {b_line}\n  C: {c_line}\n  D: {d_line}",
            i + 1,
            target,
            lag_wall,
            bd_gap,
            cd_gap
        );
        assert!(
            bd_gap <= LAG_CAP_MS,
            "frame {} B->D gap {}ms exceeds the cap — the forward path stalled",
            i + 1,
            bd_gap
        );
        assert!(
            cd_gap <= LAG_CAP_MS,
            "frame {} C->D gap {}ms exceeds the cap — enqueue and settlement drifted apart again",
            i + 1,
            cd_gap
        );

        // the verdict is a real accept, not just a settled reject: the tip
        // advanced onto this frame
        wait_tip_height(&rpc_o, *target);
    }

    let final_h = tip_of(&rpc_o).0;
    assert_eq!(final_h as usize, FRAMES, "every burst frame lands on the chain");

    // Backpressure PROOF (rework R3): with the queue depth at 1, a printed
    // qdepth=2 means one job queued AND one read-thread frame parked in a
    // blocking send — the read thread verifiably paused at least once.
    let max_q = max_c_qdepth(&ordering.stdout_path);
    assert!(
        max_q >= 2,
        "no C line ever showed qdepth>1 under TN_HIT_INFLIGHT=1 — the concurrent \
         burst never engaged the queue backpressure (max qdepth={max_q})"
    );
    println!("backpressure proof: max C-line qdepth={} (queue depth 1)", max_q);

    kill_node(&mut follower);
    kill_node(&mut ordering);
    std::fs::remove_dir_all(&dir_o).ok();
    std::fs::remove_dir_all(&dir_f).ok();
}

// Idle-follower face (rework R2d): a follower that sat silent longer than
// the TIP cadence must still settle its FIRST post-silence hit within the
// cap. Pre-rework, the follower's TLS reader parked up to TIP_CADENCE_S per
// blocking read while holding the session mutex the uplink writer needs — a
// hit submitted right after a cadence tick waited the remaining window
// (~8s at the 12s mark, over the cap). The short-poll loop releases the
// mutex between polls, so the first hit after silence moves in ms.
#[test]
fn idle_follower_first_hit_settles_within_cap() {
    let _fleet = common::FleetLock::acquire("relay-idle");
    let dir_o = unique_dir("idle-ordering");
    let dir_f = unique_dir("idle-follower");

    // production faces all around: no TN_HIT_INFLIGHT override here
    let mut ordering = spawn_node(
        "ordering",
        &dir_o,
        "127.0.0.1:0",
        Some("127.0.0.1:0"),
        None,
        None,
        &[],
    );
    let rpc_o = common::wait_listening_port(
        &ordering.stdout_path,
        "node rpc listening on ",
        &ordering.stderr_path,
    );
    let gossip_o = common::wait_listening_port(
        &ordering.stdout_path,
        "gossip listening on ",
        &ordering.stderr_path,
    );
    common::node_tls::register(&dir_o, &[&rpc_o]);
    let pin = ordering_pin(&ordering.stdout_path, &ordering.stderr_path);
    let pin_arg = format!("ordering={}", pin);

    let mut follower = spawn_node(
        "follower",
        &dir_f,
        "127.0.0.1:0",
        None,
        Some(gossip_o.as_str()),
        Some(pin_arg.as_str()),
        &[],
    );
    let rpc_f = common::wait_listening_port(
        &follower.stdout_path,
        "node rpc listening on ",
        &follower.stderr_path,
    );
    common::node_tls::register(&dir_f, &[&rpc_f]);
    wait_file_contains(&follower.stdout_path, "gossip: connected to ordering", 30);

    // the silence: longer than TIP_CADENCE_S, crossing at least one cadence
    // tick. On the pre-rework read loop the tick at ~10s re-arms a fresh
    // TIP_CADENCE_S blocking read, so a hit at the 12s mark parks its B
    // point behind the reader for ~8s; on the short-poll loop the reader
    // releases the session mutex every 200ms and the same hit moves free.
    thread::sleep(Duration::from_secs(IDLE_SECS));

    // single frame after silence — the first-hit case
    let frames = build_chained_frames(&rpc_o, 1);
    let (target, face) = frames.into_iter().next().expect("one frame built");
    let started = Instant::now();
    let resp = rpc_call(&rpc_f, &format!(r#"{{"hit":{{"face":"{}"}}}}"#, face));
    let hitr = resp
        .get("hitr")
        .unwrap_or_else(|| panic!("follower hit response has no hitr field: {}", resp));
    assert_eq!(
        hitr.get("ok").and_then(Value::as_bool),
        Some(true),
        "post-silence hit must forward ok:true: {}",
        resp
    );
    assert_eq!(
        hitr.get("forwarded").and_then(Value::as_bool),
        Some(true),
        "post-silence hit must ride the forwarded face: {}",
        resp
    );

    let needle = format!("hitfwd D done h={}", target);
    let d_line = wait_file_contains(&ordering.stdout_path, &needle, 15);
    let lag_wall = started.elapsed().as_millis() as u64;
    assert!(
        lag_wall <= LAG_CAP_MS,
        "the first hit after {}s of silence settled end-to-end in {}ms (cap {}ms) \
         — the read loop is parking forwards again",
        IDLE_SECS,
        lag_wall,
        LAG_CAP_MS
    );

    let c_needle = format!("hitfwd C enq h={}", target);
    let c_line = wait_file_contains(&ordering.stdout_path, &c_needle, 5);
    let a_line = wait_file_contains(
        &follower.stdout_path,
        &format!("hitfwd A recv h={}", target),
        5,
    );
    let b_line = wait_file_contains(
        &follower.stdout_path,
        &format!("hitfwd B sent h={}", target),
        5,
    );
    let bd_gap = ts_ms_of(&d_line).saturating_sub(ts_ms_of(&b_line));
    let cd_gap = ts_ms_of(&d_line).saturating_sub(ts_ms_of(&c_line));
    println!(
        "idle follower first hit: h={} lag_wall={}ms b2d_gap={}ms c2d_gap={}ms\n  A: {a_line}\n  B: {b_line}\n  C: {c_line}\n  D: {d_line}",
        target,
        lag_wall,
        bd_gap,
        cd_gap
    );
    assert!(
        bd_gap <= LAG_CAP_MS,
        "post-silence B->D gap {}ms exceeds the cap",
        bd_gap
    );
    assert!(
        cd_gap <= LAG_CAP_MS,
        "post-silence C->D gap {}ms exceeds the cap",
        cd_gap
    );
    wait_tip_height(&rpc_o, target);
    assert_eq!(tip_of(&rpc_o).0, target, "the post-silence frame lands");

    kill_node(&mut follower);
    kill_node(&mut ordering);
    std::fs::remove_dir_all(&dir_o).ok();
    std::fs::remove_dir_all(&dir_f).ok();
}

// Non-TIP frame stream face (F1-①): a follower fed with a CONTINUOUS stream
// of in-sequence BLOCK frames never reaches the read loop's idle tick — the
// pre-rework reader (TIP_CADENCE_S blocking timeout, tip only on Ok(None))
// went TIP-silent for the WHOLE stream window, and the template freshness
// gate's static arm (upstream S4) reads the last tip-request anchor: a
// stream-fed healthy follower must keep requesting tips at the shipped
// cadence. The cadence check now runs on EVERY loop iteration, so the tips
// keep flowing under any frame rate (the idle-tick arm alone only covers
// gaps above the 200ms poll period — fine for the admissible BLOCK/TXS/
// VOUCH rate caps, not guaranteed in general).
//
// Stream shape: 30 in-sequence accepted blocks paced ~400ms apart (~12s
// window > TIP_CADENCE_S). Each accepted block broadcasts one BLOCK frame
// to the follower; the follower's in-sequence accept arm requests nothing.
// Heights stay under 30, so bits stay START_BITS (the first retarget epoch
// boundary adjustment would land at 31) and no state-root checkpoint (first
// at 50) is hit. Observable: the ordering logs `gossip: tip request from`
// per follower tip request; the assertion counts them across the window.
#[test]
fn tip_cadence_survives_non_tip_frame_stream() {
    let _fleet = common::FleetLock::acquire("relay-tipstream");
    let dir_o = unique_dir("tipstream-ordering");
    let dir_f = unique_dir("tipstream-follower");

    // production faces all around (no env overrides)
    let mut ordering = spawn_node(
        "ordering",
        &dir_o,
        "127.0.0.1:0",
        Some("127.0.0.1:0"),
        None,
        None,
        &[],
    );
    let rpc_o = common::wait_listening_port(
        &ordering.stdout_path,
        "node rpc listening on ",
        &ordering.stderr_path,
    );
    let gossip_o = common::wait_listening_port(
        &ordering.stdout_path,
        "gossip listening on ",
        &ordering.stderr_path,
    );
    common::node_tls::register(&dir_o, &[&rpc_o]);
    let pin = ordering_pin(&ordering.stdout_path, &ordering.stderr_path);
    let pin_arg = format!("ordering={}", pin);

    let mut follower = spawn_node(
        "follower",
        &dir_f,
        "127.0.0.1:0",
        None,
        Some(gossip_o.as_str()),
        Some(pin_arg.as_str()),
        &[],
    );
    let rpc_f = common::wait_listening_port(
        &follower.stdout_path,
        "node rpc listening on ",
        &follower.stderr_path,
    );
    common::node_tls::register(&dir_f, &[&rpc_f]);
    wait_file_contains(&follower.stdout_path, "gossip: connected to ordering", 30);

    // baseline AFTER connect: the handshake tip request is already logged
    let tip_needle = "gossip: tip request from";
    let baseline = count_lines_containing(&ordering.stdout_path, tip_needle);

    // the stream: 30 chained blocks, each accepted by the ordering and
    // broadcast to the follower, paced to span more than TIP_CADENCE_S
    let frames = build_chained_frames(&rpc_o, STREAM_FRAMES);
    let t_stream = Instant::now();
    for (target, face) in &frames {
        let resp = rpc_call(&rpc_o, &format!(r#"{{"hit":{{"face":"{}"}}}}"#, face));
        assert_eq!(
            resp.get("hitr")
                .and_then(|h| h.get("ok"))
                .and_then(Value::as_bool),
            Some(true),
            "stream block h={target} must be accepted: {resp}"
        );
        thread::sleep(Duration::from_millis(STREAM_PACE_MS));
    }
    let stream_secs = t_stream.elapsed().as_secs();
    assert!(
        stream_secs > 10,
        "the stream window must exceed TIP_CADENCE_S (ran {}s)",
        stream_secs
    );

    // cadence kept under the stream: at least one tip request inside the
    // window (pre-rework: zero — the reader never idled)
    let during = count_lines_containing(&ordering.stdout_path, tip_needle) - baseline;
    assert!(
        during >= 1,
        "zero tip requests across a {}s non-TIP frame stream — the TIP cadence \
         starved and the static freshness anchor would go stale",
        stream_secs
    );
    println!(
        "tip cadence under stream: {}s window, {} tip request(s)",
        stream_secs, during
    );

    // the stream genuinely landed on BOTH faces (every frame was a real
    // in-sequence accept — none of them rode a tip-requesting arm)
    wait_tip_height(&rpc_o, STREAM_FRAMES as u64);
    wait_tip_height(&rpc_f, STREAM_FRAMES as u64);

    kill_node(&mut follower);
    kill_node(&mut ordering);
    std::fs::remove_dir_all(&dir_o).ok();
    std::fs::remove_dir_all(&dir_f).ok();
}
