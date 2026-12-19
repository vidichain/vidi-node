//! Node-level negative drill: a candidate branch whose rollback depth
//! exceeds D = MAX_REORG_DEPTH (the gate: "reorg deeper than D is refused")
//! must be REFUSED by a real follower process, keeping its own (deeper) chain.
//!
//! Self-contained method (temp dirs + ephemeral ports + TN_TEST_SKIP_GPU=1; no remote
//! machine is ever touched):
//!   1. Follower spawned FIRST, --peer pointed at an ordering gossip address
//!      that is not listening yet (fc7 pattern) -> degraded local acceptance.
//!   2. 25 empty blocks are degraded-mined locally on the follower (h1..h25;
//!      heights <= 30 so bits stays START_BITS; STATE_ROOT_EVERY=50 keeps
//!      state_root None legal).
//!   3. The ordering node comes up and builds a one-block branch (o1) on the
//!      same genesis anchor.
//!   4. On reconnect the ordering's TIP makes the follower GET height 1; the
//!      served BLKS branch (fork at 0) demands rolling back 25 local blocks —
//!      25 > 20 — and the follower must log the exact refusal line
//!      `reorg refused: depth 25 > 20 (keeping local chain)` (genesis.rs
//!      PlanError::TooDeep -> Outcome::Keep) on stderr, keeping its own tip.
//!   5. Both tips re-asserted unchanged: the follower still holds h25 with its
//!      degraded hash; the ordering still holds h1 (the ordering point never
//!      pulls peer branches).
//!
//! Unit-level FC-4 lives in tnet-core `fork_choice::tests::fc4_reorg_guards`
//! (plan_reorg TooDeep); this drill pins the NODE wiring of the same refusal
//! (the log line, the keep, and the tips) end to end.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::tx;
use tnet_core::v03::{genesis_anchor, AssembleParams, BodyV03};
use tnet_core::START_BITS;

// shared fleet-drill helpers (FleetLock / wait_listening_port): tests/common/mod.rs
mod common;

const DEGRADED_HEIGHT: u64 = 25; // must exceed MAX_REORG_DEPTH (= 20) and stay <= 30

// ---------------- small utilities ----------------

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
        "fc4depth_{}_{}_{}",
        label,
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).expect("create temp data dir");
    dir
}

fn read_file_to_string(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read log file {:?}: {}", path, e))
}

// ---------------- node process handling ----------------

struct NodeProc {
    child: Child,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl Drop for NodeProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// the rpc side always rides `:0` — the caller learns the
/// real address off the node's own listening line (bind precedes the print;
/// the reserve->drop->spawn window is gone by construction).
fn spawn_node(mode: &str, data_dir: &Path, peer: Option<&str>, pin: Option<&str>) -> NodeProc {
    let stdout_path = data_dir.join(format!("{mode}.out.log"));
    let stderr_path = data_dir.join(format!("{mode}.err.log"));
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
        .arg("127.0.0.1:0");
    if let Some(p) = peer {
        cmd.arg("--peer").arg(p);
    }
    if let Some(pin) = pin {
        // mainnet identity: a gossip dial is fail-closed without a pin
        cmd.arg("--pin").arg(pin);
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

/// The ordering's pinned-cert fingerprint, read off its own boot stdout
/// (`tls: gossip plane TLS 1.3 fingerprint=<sha16> ...`). Mainnet identity:
/// a follower's gossip dial is fail-closed without `--pin`.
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

/// Poll a log file until it contains `needle`; returns the full text.
fn wait_file_contains(path: &Path, needle: &str, secs: u64) -> String {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            if text.contains(needle) {
                return text;
            }
        }
        if Instant::now() >= deadline {
            panic!(
                "log file {} never contained {needle:?} within {secs}s; content:\n{}",
                path.display(),
                read_file_to_string(path)
            );
        }
        thread::sleep(Duration::from_millis(250));
    }
}

// ---------------- rpc helpers ----------------

fn rpc_call(addr: &str, request: &str) -> Value {
    // TLS-only rpc face (mainnet identity): pinned TLS 1.3 dial via the
    // registered data dir; TLS has no half-close, so no shutdown/drain —
    // the node closes when the stream drops.
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc {}: {}", addr, e));
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok();
    stream.write_all(request.as_bytes()).expect("write rpc request");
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

// ---------------- block construction (fc8 pattern) ----------------

fn miner_with_body(body: u8) -> [u8; 33] {
    let mut m = [body; 33];
    m[0] = 0x01;
    m
}

/// Build an empty v0.3 block, return the full block wire as lowercase hex.
fn build_empty_face(height: u64, prev: [u8; 32], ts: u64, miner: [u8; 33]) -> String {
    let params = AssembleParams {
        height,
        prev,
        ts,
        // heights stay <= 30, so the retarget schedule still yields START_BITS
        bits: START_BITS as u8,
        miner,
        // heights stay < STATE_ROOT_EVERY (= 50), so no state root is required
        state_root: None,
        // the header's fee face follows the same schedule the
        // node's accept path demands (0 in the legacy era); an empty body
        // burns nothing
        base_fee: common::drill_block_base_fee(height),
        fee_burned: 0,
    };
    let body = BodyV03 { service_vouches: vec![],
        txs: Vec::new(),
        seals: Vec::new(),
        vouches: Vec::new(),
        seal_votes: Vec::new(),
    };
    let mut block = assemble_empty(&params, &body);
    // honest envelope->seed binding (the node recomputes it from the header)
    block.header.unit.seed =
        tnet_core::v03::pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let wire = tnet_core::v03::encode_block_v03(&block).expect("encode v0.3 block wire");
    to_hex(&wire)
}

fn assemble_empty(
    params: &AssembleParams,
    body: &BodyV03,
) -> tnet_core::v03::BlockV03 {
    tnet_core::v03::assemble_block(params, body).expect("assemble empty v0.3 block")
}

/// Submit a degraded hit to the follower rpc; bounded retry absorbs any
/// residual connection window (fc8 pattern). Returns hitr.
fn submit_hit_expect_degraded(addr: &str, face: &str, label: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let resp = rpc_call(addr, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
        let hitr = resp
            .get("hitr")
            .unwrap_or_else(|| panic!("{} hit response has no hitr field: {}", label, resp));
        let ok = hitr.get("ok").and_then(Value::as_bool);
        let degraded = hitr.get("degraded").and_then(Value::as_bool);
        if ok == Some(true) && degraded == Some(true) {
            return hitr.clone();
        }
        if ok == Some(false) {
            panic!("{} degraded hit rejected: {}", label, resp);
        }
        if Instant::now() >= deadline {
            panic!(
                "{} hit never accepted in degraded mode within 20s (last response: {})",
                label, resp
            );
        }
        thread::sleep(Duration::from_millis(500));
    }
}

/// Submit a plain (non-degraded) hit to the ordering rpc; must be ok:true.
fn submit_hit_ok(addr: &str, face: &str, label: &str) {
    let resp = rpc_call(addr, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    let hitr = resp
        .get("hitr")
        .unwrap_or_else(|| panic!("{} hit response has no hitr field: {}", label, resp));
    assert_eq!(
        hitr.get("ok").and_then(Value::as_bool),
        Some(true),
        "{} ordering hit must be ok:true (response: {})",
        label,
        resp
    );
    assert_ne!(
        hitr.get("degraded"),
        Some(&Value::Bool(true)),
        "{} ordering hit must NOT be degraded",
        label
    );
}

// ---------------- the drill ----------------

#[test]
fn fc4_depth_refusal_keeps_the_local_chain() {
    // Loud, patient arbitration against a concurrent cargo-test invocation
    // running another fleet drill (see common::FleetLock).
    let _fleet = common::FleetLock::acquire("fc4_depth_refusal");

    // ---- phase 0: ports + dirs; follower FIRST (peer not yet listening) ----
    // PRE-KNOWN PEER ADDRESS exemption: gossip_o keeps its
    // reserve. the follower spawns FIRST with --peer already pointing at
    // this address while nobody listens on it — that IS the drill's premise
    // — and the held reservation guards the address against external theft
    // across the multi-minute degraded mining phase. `:0`+learn cannot
    // express this; the reservation is dropped only right before the
    // ordering spawns on it.
    let gossip_o_r = common::reserve_port();
    let gossip_o = format!("127.0.0.1:{}", gossip_o_r.port());

    let dir_f = unique_dir("follower");
    let dir_o = unique_dir("ordering");

    // Harvest the ordering's pinned-cert fingerprint BEFORE the follower
    // spawns: the degraded premise needs the peer ABSENT at follower boot,
    // but under the mainnet identity the follower's gossip dial is
    // fail-closed without --pin. Boot the ordering once on a throwaway `:0`
    // gossip port (the reserved peer address stays untouched), read the
    // fingerprint off its boot line, stop it — the real ordering spawn below
    // reloads the byte-identical cert from the same data dir.
    let boot = spawn_ordering_with_gossip(&dir_o, "127.0.0.1:0");
    let ordering_pin_arg = format!(
        "ordering={}",
        ordering_pin(&dir_o.join("ordering.out.log"), &dir_o.join("ordering.err.log"))
    );
    drop(boot); // kill + reap; the reserved peer address was never bound

    let follower_args_peer = gossip_o.clone();
    let follower = spawn_node("follower", &dir_f, Some(&follower_args_peer), Some(&ordering_pin_arg));
    // From here on the follower is guarded (Drop kills it on panic).
    // rpc rides `:0`; learning the listening line IS the
    // readiness gate.
    let rpc_f = common::wait_listening_port(
        &follower.stdout_path,
        "node rpc listening on ",
        &follower.stderr_path,
    );
    // TLS-only rpc face (mainnet identity): pin the data dir's cert
    common::node_tls::register(&dir_f, &[&rpc_f]);
    wait_file_contains(&follower.stderr_path, "TEST MODE", 10);
    wait_file_contains(&follower.stderr_path, "NEVER deploy", 10);
    println!("fc4depth: follower up in degraded-ready state (peer {gossip_o} not listening, rpc on :0)");

    // ---- phase 1: degraded-mine h1..h25 on the follower ----
    let anchor = genesis_anchor().expect("genesis anchor");
    let miner = miner_with_body(0xE1);
    let mut ts = now_unix();
    let mut prev = anchor;
    for h in 1..=DEGRADED_HEIGHT {
        ts += 2; // strictly increasing, inside the future-skew allowance
        let face = build_empty_face(h, prev, ts, miner);
        let hitr = submit_hit_expect_degraded(&rpc_f, &face, &format!("d{h}"));
        assert_eq!(hitr.get("height").and_then(Value::as_u64), Some(h));
        let (th, thash) = tip_of(&rpc_f);
        assert_eq!(th, h, "follower tip must advance one per degraded hit");
        let prev_vec = tx::hex_to_bytes(&thash).expect("tip hash hex");
        assert_eq!(prev_vec.len(), 32, "tip hash must decode to 32 bytes");
        prev.copy_from_slice(&prev_vec);
    }
    let (f_h, f_hash) = tip_of(&rpc_f);
    assert_eq!(f_h, DEGRADED_HEIGHT, "follower must hold the full degraded chain");
    println!("fc4depth: degraded chain h{f_h} mined (tip {})", &f_hash[..16.min(f_hash.len())]);

    // ---- phase 2: ordering comes up and builds a one-block branch ----
    drop(gossip_o_r);
    let ordering = spawn_ordering_with_gossip(&dir_o, &gossip_o);
    let rpc_o = common::wait_listening_port(
        &ordering.stdout_path,
        "node rpc listening on ",
        &ordering.stderr_path,
    );
    common::node_tls::register(&dir_o, &[&rpc_o]);
    wait_file_contains(&ordering.stderr_path, "TEST MODE", 10);
    ts += 2;
    let o1 = build_empty_face(1, anchor, ts, miner_with_body(0xE2));
    submit_hit_ok(&rpc_o, &o1, "o1");
    let (o_h, o_hash) = tip_of(&rpc_o);
    assert_eq!(o_h, 1, "ordering must hold exactly its own height-1 block");
    println!("fc4depth: ordering up at h1 ({})", &o_hash[..16.min(o_hash.len())]);

    // ---- phase 3: the follower must REFUSE the >D rollback and keep its chain ----
    // TIP cadence is 10s (TIP_CADENCE_S); the follower sees h=1 < h=25, GETs
    // height 1, receives the ordering branch (fork at 0), and plan_reorg
    // returns TooDeep{25} -> `reorg refused: depth 25 > 20 (keeping local
    // chain)` on stderr (eprintln path of Outcome::Keep).
    wait_file_contains(
        &follower.stderr_path,
        "reorg refused: depth 25 > 20 (keeping local chain)",
        90,
    );
    println!("fc4depth: follower logged the exact TooDeep refusal");

    // ---- phase 4: tips unchanged on both sides after the refusal ----
    // A settle window so any wrongly-executed reorg would have moved the tip.
    thread::sleep(Duration::from_secs(12));
    let (f_h2, f_hash2) = tip_of(&rpc_f);
    assert_eq!(
        (f_h2, f_hash2.as_str()),
        (f_h, f_hash.as_str()),
        "follower must KEEP its degraded 25-block chain after the TooDeep refusal"
    );
    let (o_h2, o_hash2) = tip_of(&rpc_o);
    assert_eq!(
        (o_h2, o_hash2.as_str()),
        (o_h, o_hash.as_str()),
        "ordering must keep its own one-block branch (it never pulls peer branches)"
    );
    println!("fc4depth: tips unchanged (follower h{f_h2}, ordering h{o_h2}); drill complete");
}

/// Ordering spawn with its gossip address (separate helper so the follower
/// spawn above can pass None cleanly).
/// the rpc side rides `:0` (the caller learns the real
/// address off the listening line); the GOSSIP address stays an explicit
/// parameter — the PRE-KNOWN PEER ADDRESS exemption (see the reserve site
/// in the drills).
fn spawn_ordering_with_gossip(data_dir: &Path, gossip: &str) -> NodeProc {
    let stdout_path = data_dir.join("ordering.out.log");
    let stderr_path = data_dir.join("ordering.err.log");
    let out_file = std::fs::File::create(&stdout_path)
        .unwrap_or_else(|e| panic!("create stdout log {:?}: {}", stdout_path, e));
    let err_file = std::fs::File::create(&stderr_path)
        .unwrap_or_else(|e| panic!("create stderr log {:?}: {}", stderr_path, e));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
    cmd.arg("--mode")
        .arg("ordering")
        .arg("--data")
        .arg(data_dir)
        .arg("--rpc")
        .arg("127.0.0.1:0")
        .arg("--gossip")
        .arg(gossip);
    cmd.env("TN_TEST_SKIP_GPU", "1");
    cmd.stdout(Stdio::from(out_file));
    cmd.stderr(Stdio::from(err_file));
    let child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("spawn vidid-genesis (ordering): {e}"));
    NodeProc {
        child,
        stdout_path,
        stderr_path,
    }
}

// ---------------- charter gate FC-7: the depth == D boundary ----------------

/// The mirror of the refusal above at the boundary: a degraded chain of
/// EXACTLY D = 20 blocks is inside MAX_REORG_DEPTH, so the same shape that
/// fc4 refuses at 25 must APPLY here — and the completion line now
/// carries the apply wall clock, recorded (no budget line, numbers only).
#[test]
fn fc4_depth20_boundary_reorg_applies_with_wall_clock() {
    let _fleet = common::FleetLock::acquire("fc4_depth20_apply");
    const DEGRADED: u64 = 20; // == MAX_REORG_DEPTH: allowed, applied

    // PRE-KNOWN PEER ADDRESS exemption: gossip_o keeps its
    // reserve (follower first with --peer, held across the degraded phase).
    let gossip_o_r = common::reserve_port();
    let gossip_o = format!("127.0.0.1:{}", gossip_o_r.port());

    let dir_f = unique_dir("d20-follower");
    let dir_o = unique_dir("d20-ordering");

    // same harvest as the depth-25 test: boot the ordering on a throwaway
    // `:0` gossip port, read the cert fingerprint, stop it — the follower
    // spawns FIRST below (degraded premise) and needs the pin at boot
    let boot = spawn_ordering_with_gossip(&dir_o, "127.0.0.1:0");
    let ordering_pin_arg = format!(
        "ordering={}",
        ordering_pin(&dir_o.join("ordering.out.log"), &dir_o.join("ordering.err.log"))
    );
    drop(boot); // kill + reap; the reserved peer address was never bound

    let follower_args_peer = gossip_o.clone();
    let follower = spawn_node("follower", &dir_f, Some(&follower_args_peer), Some(&ordering_pin_arg));
    // rpc rides `:0`; the learn IS the readiness gate.
    let rpc_f = common::wait_listening_port(
        &follower.stdout_path,
        "node rpc listening on ",
        &follower.stderr_path,
    );
    common::node_tls::register(&dir_f, &[&rpc_f]);

    // degraded-mine h1..h20 on the follower (offline, peer not listening yet)
    let anchor = genesis_anchor().expect("genesis anchor");
    let miner = miner_with_body(0xD1);
    let mut ts = now_unix();
    let mut prev = anchor;
    for h in 1..=DEGRADED {
        ts += 2;
        let face = build_empty_face(h, prev, ts, miner);
        let hitr = submit_hit_expect_degraded(&rpc_f, &face, &format!("d{h}"));
        assert_eq!(hitr.get("height").and_then(Value::as_u64), Some(h));
        let (th, thash) = tip_of(&rpc_f);
        prev.copy_from_slice(&tx::hex_to_bytes(&thash).expect("hex"));
        let _ = th;
    }
    let (f_h, f_hash) = tip_of(&rpc_f);
    assert_eq!(f_h, DEGRADED);

    // ordering: one honest block on the same anchor
    drop(gossip_o_r);
    let ordering = spawn_ordering_with_gossip(&dir_o, &gossip_o);
    let rpc_o = common::wait_listening_port(
        &ordering.stdout_path,
        "node rpc listening on ",
        &ordering.stderr_path,
    );
    common::node_tls::register(&dir_o, &[&rpc_o]);
    ts += 2;
    let o1 = build_empty_face(1, anchor, ts, miner_with_body(0xD2));
    submit_hit_ok(&rpc_o, &o1, "o1");
    let (o_h, o_hash) = tip_of(&rpc_o);
    assert_eq!(o_h, 1);

    // on reconnect: authority override, fork at 0, depth EXACTLY 20 <= 20 —
    // the reorg must APPLY and the completion line must carry the wall clock
    let f_out = wait_file_contains(
        &follower.stdout_path,
        &format!("REORG apply: fork=0 depth={DEGRADED} blocks=1 wall="),
        90,
    );
    let line = f_out
        .lines()
        .find(|l| l.contains("REORG apply: fork=0 depth=20"))
        .expect("the REORG apply line");
    println!("fc4d20: {line}");

    // the follower now holds the ordering's branch: tip == (1, o1 hash)
    thread::sleep(Duration::from_secs(2));
    let (f_h2, f_hash2) = tip_of(&rpc_f);
    assert_eq!(f_h2, 1, "the depth-20 reorg must have applied");
    assert_eq!(f_hash2, o_hash, "follower tip must be the ordering's h1");
    let _ = f_hash;
    println!("fc4d20: applied — follower now at the ordering branch ({})", &o_hash[..16.min(o_hash.len())]);
}
