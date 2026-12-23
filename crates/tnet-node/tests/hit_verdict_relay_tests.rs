//! S2 verdict-relay two-node drills (D1-D4, D7, D8) + boot-refusal pins.
//! =====================================================================
//! Follower(TN_HIT_RELAY=rpc) + ordering over the compiled TLS faces, real
//! miner-rpc hits: the follower submits the SAME hit object over its
//! pooled ordering RPC connection and relays the ordering's REAL verdict
//! line verbatim.
//!
//! What the drills prove:
//!   D1 verdict_relay_accepted   — a chain-valid hit comes back ok:true
//!     with the SAME hash the chain accepted (no "forwarded" field — that
//!     rollback marker is gone in rpc mode), and the tip propagates to the
//!     follower through ordinary gossip.
//!   D2 verdict_relay_rejected_stale — a stale hit comes back ok:false
//!     carrying the ordering's own refusal words ("prev != tip hash"); the
//!     chain tip does not move. The miner finally SEES the refusal.
//!   D3 uplink_down_fail_closed  — a dead ordering RPC endpoint answers
//!     the exact fail-closed face ("uplink unavailable") and NEVER an
//!     ok:true.
//!   D4 slow_walk_heartbeat_rearm — with the ordering's accept
//!     artificially stalled (drill env, test-world only), the miner sees
//!     >= 2 hitp heartbeat lines (5s beat) BEFORE the verdict — the 12s
//!     miner quiet window never fires.
//!   D7 rollback_gossip_mode_unchanged — the DEFAULT (gossip) mode keeps
//!     the S1 byte-for-byte behavior: the forwarded ok:true face, the
//!     hitfwd A/B points on the follower, C/D on the ordering.
//!   D8 wire_and_core_zero_gate  — tnet-core has ZERO diff against HEAD
//!     (staged and unstaged) and PROTOCOL_VERSION is pinned.
//!
//! Boundary (honest scope): TN_TEST_SKIP_GPU=1 makes every accept
//! millisecond-fast, so the drills prove the relay mechanics, the face
//! vocabulary and the fail-closed matrix — not the production minutes-
//! scale walk itself (that is the fleet's live re-measure, S6).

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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, AssembleParams, BodyV03,
};
use tnet_core::{tx, START_BITS};

// shared fleet-drill helpers (node_tls::dial / wait_listening_port)
mod common;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_secs()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "s2relay_{}_{}_{}",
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
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[allow(dead_code)] // kept for parity with the sibling drill file's toolbox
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

// A panic mid-test must not orphan the spawned nodes.
impl Drop for NodeProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[allow(clippy::too_many_arguments)]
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

fn ordering_pin(stdout_path: &PathBuf, stderr_path: &PathBuf) -> String {
    let line = common::wait_listening_port(
        stdout_path,
        "tls: gossip plane TLS 1.3 fingerprint=",
        stderr_path,
    );
    line.split_whitespace()
        .next()
        .expect("fingerprint token on the tls boot line")
        .to_string()
}

fn rpc_call(addr: &str, request: &str) -> Value {
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc {}: {}", addr, e));
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(300)))
        .ok();
    stream
        .write_all(request.as_bytes())
        .expect("write rpc request");
    stream.write_all(b"\n").expect("write rpc newline");
    stream.flush().expect("flush rpc request");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        reader
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("read rpc response from {}: {}", addr, e));
        let t = line.trim();
        if t.is_empty() {
            panic!("empty rpc response from {}", addr);
        }
        // hitp heartbeat lines ride the SAME connection ahead of the
        // verdict (rpc relay mode heartbeats unconditionally); a single-line
        // reader must skip them exactly like the miner's own loop does.
        if t.contains("\"hitp\"") && !t.contains("\"hitr\"") {
            continue;
        }
        break;
    }
    let line = line.trim();
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("bad rpc json from {}: {} ({})", addr, line, e))
}

/// Streaming variant: every line until (and including) the verdict.
/// Returns (hitp heartbeat count seen before the verdict, verdict line).
fn rpc_call_streaming(addr: &str, request: &str) -> (usize, String) {
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc {}: {}", addr, e));
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(300)))
        .ok();
    stream
        .write_all(request.as_bytes())
        .expect("write rpc request");
    stream.write_all(b"\n").expect("write rpc newline");
    stream.flush().expect("flush rpc request");
    let mut reader = BufReader::new(stream);
    let mut hitp = 0usize;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("stream read from {}: {}", addr, e));
        if n == 0 {
            panic!("connection closed before a verdict from {}", addr);
        }
        let t = line.trim();
        if t.contains("\"hitp\"") && !t.contains("\"hitr\"") {
            hitp += 1;
            continue;
        }
        if t.contains("\"hitr\"") {
            return (hitp, t.to_string());
        }
        // anything else: keep reading (bounded by the read timeout)
    }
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
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn miner_with_body(body: u8) -> [u8; 33] {
    let mut m = [body; 33];
    m[0] = 0x01;
    m
}

/// Build an empty v0.3 block for `height` on top of `prev_hex`; returns
/// (hit face hex, block hash hex).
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
    let body = BodyV03 {
        service_vouches: vec![],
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

/// Locally-chained faces on top of the current tip (+1s per ts).
#[allow(dead_code)] // kept for parity with the sibling drill file's toolbox
fn build_chained_faces(rpc: &str, count: usize, miner: [u8; 33]) -> Vec<(u64, String)> {
    let (mut anchor_h, mut anchor) = tip_of(rpc);
    let mut last_ts = 0u64;
    let mut faces = Vec::with_capacity(count);
    for _ in 0..count {
        let target = anchor_h + 1;
        let ts = std::cmp::max(now_unix(), last_ts + 1);
        last_ts = ts;
        let (face, hash_hex) = build_empty_face(target, &anchor, ts, miner);
        faces.push((target, face));
        anchor_h = target;
        anchor = hash_hex;
    }
    faces
}

struct TwoNodes {
    _ordering: NodeProc,
    _follower: NodeProc,
    rpc_o: String,
    rpc_f: String,
    /// the ordering's gossip endpoint — carried for symmetry with the
    /// follower's --peer wiring (D7 spawns its pair by hand)
    #[allow(dead_code)]
    gossip_o: String,
}

/// Ordering + follower(rpc relay mode) wired to it.
fn spawn_relay_pair(follower_env: &[(&str, &str)]) -> TwoNodes {
    let dir_o = unique_dir("o");
    let dir_f = unique_dir("f");
    let ordering = spawn_node(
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

    let mut env: Vec<(&str, &str)> = vec![("TN_HIT_RELAY", "rpc")];
    env.push(("TN_HITRL_UPLINK_RPC", rpc_o.as_str()));
    env.extend_from_slice(follower_env);
    let follower = spawn_node(
        "follower",
        &dir_f,
        "127.0.0.1:0",
        None,
        Some(gossip_o.as_str()),
        Some(pin_arg.as_str()),
        &env,
    );
    let rpc_f = common::wait_listening_port(
        &follower.stdout_path,
        "node rpc listening on ",
        &follower.stderr_path,
    );
    common::node_tls::register(&dir_f, &[&rpc_f]);
    // readiness: the boot line names the relay mode and the uplink
    wait_file_contains(&follower.stdout_path, "hit relay: mode=rpc", 30);
    wait_file_contains(&follower.stdout_path, "gossip: connected to ordering", 30);

    TwoNodes {
        _ordering: ordering,
        _follower: follower,
        rpc_o,
        rpc_f,
        gossip_o,
    }
}

fn hit_request(face_hex: &str) -> String {
    format!(r#"{{"hit":{{"face":"{}"}}}}"#, face_hex)
}

// ---------------------------------------------------------------------------

/// D1 verdict_relay_accepted: a chain-valid hit submitted through the
/// follower comes back ok:true with the SAME hash the chain accepted, no
/// "forwarded" marker, and the tip propagates to the follower.
#[test]
fn d1_verdict_relay_accepted() {
    let nodes = spawn_relay_pair(&[]);
    let (tip_h, tip_hash) = tip_of(&nodes.rpc_o);
    let (face, hash_hex) = build_empty_face(tip_h + 1, &tip_hash, now_unix() + 1, miner_with_body(0x71));

    let resp = rpc_call(&nodes.rpc_f, &hit_request(&face));
    let hitr = resp
        .get("hitr")
        .unwrap_or_else(|| panic!("follower hit response has no hitr field: {}", resp));
    assert_eq!(
        hitr.get("ok").and_then(Value::as_bool),
        Some(true),
        "the ordering's real accept reached the miner: {}",
        resp
    );
    assert_eq!(
        hitr.get("hash").and_then(Value::as_str),
        Some(hash_hex.as_str()),
        "ok:true carries the chain-accepted hash: {}",
        resp
    );
    assert_eq!(
        hitr.get("height").and_then(Value::as_u64),
        Some(tip_h + 1),
        "ok:true carries the height: {}",
        resp
    );
    assert!(
        hitr.get("forwarded").is_none(),
        "the rollback 'forwarded' marker never appears in rpc mode: {}",
        resp
    );
    assert!(
        hitr.get("degraded").is_none(),
        "the rollback 'degraded' marker never appears in rpc mode: {}",
        resp
    );
    // the accepted block propagates through ordinary gossip
    wait_tip_height(&nodes.rpc_o, tip_h + 1);
    wait_tip_height(&nodes.rpc_f, tip_h + 1);
    // the verdict relay instrumentation printed on the follower
    wait_file_contains(&nodes._follower.stdout_path, "hitrl V verdict", 15);
    wait_file_contains(&nodes._follower.stdout_path, "hitrl S sent", 15);
}

/// D2 verdict_relay_rejected_stale: a stale hit comes back ok:false with
/// the ordering's own refusal words; the chain tip does not move.
#[test]
fn d2_verdict_relay_rejected_stale() {
    let nodes = spawn_relay_pair(&[]);
    let (tip_h, tip_hash) = tip_of(&nodes.rpc_o);
    // accept one block first so the stale face's prev is genuinely old
    let (face1, _) = build_empty_face(tip_h + 1, &tip_hash, now_unix() + 1, miner_with_body(0x71));
    let r1 = rpc_call(&nodes.rpc_f, &hit_request(&face1));
    assert_eq!(r1["hitr"]["ok"], Value::Bool(true), "warm-up accept: {}", r1);
    wait_tip_height(&nodes.rpc_o, tip_h + 1);

    // stale: the face rides the NEW tip height but names the OLD tip as
    // its prev — the height rule passes, the prev rule fails with the
    // ordering's own refusal words (height == tip+1 of the post-warm-up
    // chain, prev == the pre-warm-up tip hash)
    let (stale_face, _) =
        build_empty_face(tip_h + 2, &tip_hash, now_unix() + 2, miner_with_body(0x72));
    let resp = rpc_call(&nodes.rpc_f, &hit_request(&stale_face));
    let hitr = resp
        .get("hitr")
        .unwrap_or_else(|| panic!("no hitr field: {}", resp));
    assert_eq!(
        hitr.get("ok").and_then(Value::as_bool),
        Some(false),
        "the stale hit must answer ok:false: {}",
        resp
    );
    let err = hitr
        .get("err")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("ok:false without err: {}", resp))
        .to_string();
    assert!(
        err.contains("prev != tip hash"),
        "the ordering's own refusal words relay verbatim: {err}"
    );
    // the chain tip did not move
    let (now_h, _) = tip_of(&nodes.rpc_o);
    assert_eq!(now_h, tip_h + 1, "the stale hit never joined the chain");
}

/// D3 uplink_down_fail_closed: a dead ordering RPC endpoint answers the
/// exact fail-closed face and never an ok:true.
#[test]
fn d3_uplink_down_fail_closed() {
    // the follower dials a port where nothing listens (port 1 is closed)
    let nodes = spawn_relay_pair(&[("TN_HITRL_UPLINK_RPC", "127.0.0.1:1")]);
    let (tip_h, tip_hash) = tip_of(&nodes.rpc_o);
    let (face, _) = build_empty_face(tip_h + 1, &tip_hash, now_unix() + 1, miner_with_body(0x73));
    let resp = rpc_call(&nodes.rpc_f, &hit_request(&face));
    let hitr = resp
        .get("hitr")
        .unwrap_or_else(|| panic!("no hitr field: {}", resp));
    assert_eq!(
        hitr.get("ok").and_then(Value::as_bool),
        Some(false),
        "fail-closed: {}",
        resp
    );
    assert_eq!(
        hitr.get("err").and_then(Value::as_str),
        Some("uplink unavailable"),
        "the exact row-2/3 face: {}",
        resp
    );
    // the follower's own transport metrics counted it (status face)
    let st = rpc_call(&nodes.rpc_f, r#"{"status":null}"#);
    let transport = st["status"]["metrics"]["hitrl"]["transport_errors_total"]
        .as_u64()
        .unwrap_or_else(|| panic!("hitrl transport counter missing in status: {}", st));
    assert!(transport >= 1, "the transport failure is status-visible");
}

/// D4 slow_walk_heartbeat_rearm: with the ordering's accept stalled by
/// the drill env (test-world only), the miner receives >= 2 hitp
/// heartbeat lines (5s beat) BEFORE the verdict — the 12s miner quiet
/// window never fires on the same connection.
#[test]
fn d4_slow_walk_heartbeat_rearm() {
    // the ordering below carries the artificial accept delay
    let dir_o = unique_dir("o4");
    let dir_f = unique_dir("f4");
    let ordering = spawn_node(
        "ordering",
        &dir_o,
        "127.0.0.1:0",
        Some("127.0.0.1:0"),
        None,
        None,
        &[("TN_DRILL_ACCEPT_DELAY_MS", "12000")],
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
    let follower = spawn_node(
        "follower",
        &dir_f,
        "127.0.0.1:0",
        None,
        Some(gossip_o.as_str()),
        Some(pin_arg.as_str()),
        &[
            ("TN_HIT_RELAY", "rpc"),
            ("TN_HITRL_UPLINK_RPC", rpc_o.as_str()),
        ],
    );
    let rpc_f = common::wait_listening_port(
        &follower.stdout_path,
        "node rpc listening on ",
        &follower.stderr_path,
    );
    common::node_tls::register(&dir_f, &[&rpc_f]);
    wait_file_contains(&follower.stdout_path, "gossip: connected to ordering", 30);


    let (tip_h, tip_hash) = tip_of(&rpc_o);
    let (face, hash_hex) = build_empty_face(tip_h + 1, &tip_hash, now_unix() + 1, miner_with_body(0x74));

    let started = Instant::now();
    let (hitp_count, verdict) = rpc_call_streaming(&rpc_f, &hit_request(&face));
    let elapsed = started.elapsed();
    assert!(
        hitp_count >= 2,
        ">=2 hitp heartbeats must precede the verdict (5s beat over a 12s stall), got {hitp_count}"
    );
    assert!(
        verdict.contains("\"ok\":true") && verdict.contains(&hash_hex),
        "the delayed verdict still relays ok:true with the accepted hash: {verdict}"
    );
    assert!(
        elapsed >= Duration::from_secs(11),
        "the wait covered the artificial stall (elapsed {elapsed:?})"
    );
    // the heartbeat stream is the follower's own (hitrl, unconditional in
    // rpc mode); the relay V point closes the path
    wait_file_contains(&follower.stdout_path, "hitrl V verdict", 15);
}

/// D7 rollback_gossip_mode_unchanged: the DEFAULT (gossip) mode keeps the
/// S1 behavior byte for byte — the forwarded ok:true face with the local
/// hash echo, the hitfwd A/B points on the follower, C/D on the ordering.
#[test]
fn d7_rollback_gossip_mode_unchanged() {
    let dir_o = unique_dir("o7");
    let dir_f = unique_dir("f7");
    let ordering = spawn_node(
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
    // NO TN_HIT_RELAY at all: the shipped default is the rollback mode
    let follower = spawn_node(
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
    wait_file_contains(&follower.stdout_path, "hit relay: mode=gossip", 30);
    wait_file_contains(&follower.stdout_path, "gossip: connected to ordering", 30);


    let (tip_h, tip_hash) = tip_of(&rpc_o);
    let (face, hash_hex) = build_empty_face(tip_h + 1, &tip_hash, now_unix() + 1, miner_with_body(0x75));
    let resp = rpc_call(&rpc_f, &hit_request(&face));
    let hitr = resp
        .get("hitr")
        .unwrap_or_else(|| panic!("no hitr field: {}", resp));
    assert_eq!(hitr.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(
        hitr.get("forwarded").and_then(Value::as_bool),
        Some(true),
        "the rollback mode keeps the forwarded marker: {}",
        resp
    );
    assert_eq!(
        hitr.get("hash").and_then(Value::as_str),
        Some(hash_hex.as_str()),
        "the forwarded ack echoes the local hash: {}",
        resp
    );
    // the S1 four-point instrumentation survives untouched
    wait_file_contains(&follower.stdout_path, "hitfwd A recv", 15);
    wait_file_contains(&follower.stdout_path, "hitfwd B sent", 15);
    wait_file_contains(&ordering.stdout_path, "hitfwd C enq", 15);
    wait_file_contains(&ordering.stdout_path, "hitfwd D done", 30);
}

/// D8 wire_and_core_zero_gate: tnet-core carries ZERO diff against HEAD
/// (staged AND unstaged) and the gossip PROTOCOL_VERSION is pinned.
#[test]
fn d8_wire_and_core_zero_gate() {
    // repo root = CARGO_MANIFEST_DIR/../../.. (crates/tnet-node -> vidi-node -> root)
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .expect("repo root above vidi-node/crates/tnet-node")
        .to_path_buf();
    let out = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["diff", "--stat", "HEAD", "--", "vidi-node/crates/tnet-core"])
        .output()
        .expect("git diff runs");
    assert!(
        out.status.success(),
        "git diff exits 0 (stderr: {})",
        String::from_utf8_lossy(&out.stderr)
    );
    let staged = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        staged.trim().is_empty(),
        "staged tnet-core diff must be EMPTY, got:\n{}",
        staged
    );
    let out = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["diff", "--stat", "--", "vidi-node/crates/tnet-core"])
        .output()
        .expect("git diff (unstaged) runs");
    let unstaged = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        unstaged.trim().is_empty(),
        "unstaged tnet-core diff must be EMPTY, got:\n{}",
        unstaged
    );
    // the wire version pin: PROTOCOL_VERSION == 3 (PROTOCOL_VERSION_DRAW)
    assert_eq!(
        tnet_core::wire_bin::PROTOCOL_VERSION,
        3u8,
        "the gossip wire version is unchanged by this batch"
    );
}

// ---------------------------------------------------------------------------
// boot-refusal pins (the exit-2 faces of U1/U2 against the real process)
// ---------------------------------------------------------------------------

fn boot_exit_code(extra_env: &[(&str, &str)]) -> Option<i32> {
    let dir = unique_dir("boot");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
    cmd.arg("--mode").arg("follower").arg("--data").arg(&dir);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("spawn boot-refusal node: {e}"));
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match child.try_wait().expect("wait boot node") {
            Some(status) => return status.code(),
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

#[test]
fn boot_refuses_bad_hit_relay_value() {
    assert_eq!(
        boot_exit_code(&[("TN_HIT_RELAY", "websocket"), ("TN_TEST_SKIP_GPU", "1")]),
        Some(2),
        "an unknown TN_HIT_RELAY value refuses the boot with the typed exit 2"
    );
}

#[test]
fn boot_refuses_rpc_mode_without_uplink() {
    assert_eq!(
        boot_exit_code(&[("TN_HIT_RELAY", "rpc"), ("TN_TEST_SKIP_GPU", "1")]),
        Some(2),
        "rpc relay mode without --uplink-rpc/TN_HITRL_UPLINK_RPC refuses the boot with exit 2"
    );
}
