//! FC-8: local three-replica disconnect drill (ordering + two followers, all on localhost).
//! =========================================================================
//! Self-contained method: temp dirs + ephemeral ports + TN_TEST_SKIP_GPU=1; no remote machine
//! is ever touched. The drill exercises the full degraded-acceptance -> reconnect
//! -> authority-override convergence cycle:
//!   1. Ordering node up (test-mode banner discipline checked on stderr).
//!   2. Two followers join; both check banner + follower startup line.
//!   3. Normal sync: two empty blocks submitted via the ordering rpc reach both
//!      followers (equal tips at height 2). Base hash recorded.
//!   4. Ordering killed; its rpc port must refuse connections.
//!   5. Divergent degraded accepts: each follower locally accepts a DIFFERENT
//!      height-3 block (hitr ok:true + degraded:true, loud stderr line); tips diverge.
//!   6. Ordering respawned from the SAME data dir (ledger replay line on stdout).
//!   7. Both followers converge BACK to the ordering branch via the authority
//!      override (REORG log lines; all three tips equal at height 2 again).
//!   8. All children stopped.
//!      Blocks are empty v0.3 blocks assembled with tnet_core (heights < 30 so bits is
//!      START_BITS; unit stays zeroed, which is fine under TN_TEST_SKIP_GPU=1).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::v03::{assemble_block, encode_block_v03, AssembleParams, BodyV03};
use tnet_core::{tx, START_BITS};

// shared fleet-drill helpers (FleetLock / wait_listening_port): tests/common/mod.rs
mod common;

// ---------------- small utilities ----------------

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
    let dir = std::env::temp_dir().join(format!("fc8_{}_{}_{}", label, std::process::id(), nanos));
    std::fs::create_dir_all(&dir).expect("create temp data dir");
    dir
}

fn read_file_to_string(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read log file {:?}: {}", path, e))
}

// ---------------- node process handling ----------------

static NODE_SEQ: AtomicUsize = AtomicUsize::new(0);

struct NodeProc {
    child: Child,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

/// Spawn one vidid-genesis node with stdout/stderr redirected to files inside the
/// data dir (so assertions can read them even while the child is running) and
/// TN_TEST_SKIP_GPU=1 in the environment.
fn spawn_node(
    mode: &str,
    data_dir: &Path,
    rpc_addr: &str,
    gossip_addr_opt: Option<&str>,
    peer_addr_opt: Option<&str>,
    pin_opt: Option<&str>,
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

/// Kill our own spawned child and reap it (no zombie).
fn kill_node(node: &mut NodeProc) {
    let _ = node.child.kill();
    let _ = node.child.wait();
}

// ---------------- readiness / rpc helpers ----------------

/// Poll the node's rpc port until connects FAIL (the process is gone), 10s cap.
fn wait_rpc_down(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect(addr).is_err() {
            return;
        }
        if Instant::now() >= deadline {
            panic!(
                "rpc {} still accepting 10s after the child was killed",
                addr
            );
        }
        thread::sleep(Duration::from_millis(200));
    }
}

/// One JSON-line rpc call: connect, write one line, read one line back.
/// The rpc face is TLS-only under the mainnet identity — pinned TLS 1.3
/// dial via the registered data dir; TLS has no half-close, so no
/// shutdown/drain: the node closes when the stream drops.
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
        .unwrap_or_else(|e| panic!("read rpc response from {} for {}: {}", addr, request, e));
    let line = line.trim();
    if line.is_empty() {
        panic!("empty rpc response from {} for {}", addr, request);
    }
    serde_json::from_str(line).unwrap_or_else(|e| {
        panic!(
            "bad rpc json from {} for {}: {} ({})",
            addr, request, line, e
        )
    })
}

/// The ordering's pinned-cert fingerprint, read off its own boot stdout
/// (`tls: gossip plane TLS 1.3 fingerprint=<sha16> ...`). Mainnet identity:
/// a follower's gossip dial is fail-closed without `--pin`, so every peer
/// spawn below carries this pin.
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

/// Current chain tip of a node as (height, hash-hex).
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

/// Poll until the node's tip reaches the given height (10s cap); returns the tip.
fn wait_tip_height(addr: &str, height: u64) -> (u64, String) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let tip = tip_of(addr);
        if tip.0 == height {
            return tip;
        }
        if Instant::now() >= deadline {
            panic!(
                "tip at {} did not reach height {} within 10s (last: {:?})",
                addr, height, tip
            );
        }
        thread::sleep(Duration::from_millis(200));
    }
}

/// Poll a condition until true or the timeout elapses; returns whether it held.
fn poll_until_within(timeout_secs: u64, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        if cond() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(500));
    }
}

// ---------------- block construction ----------------

/// Miner address bytes: [0x01, body, body, ..., body] (33 bytes, distinct bodies
/// give distinct miners).
fn miner_with_body(body: u8) -> [u8; 33] {
    let mut m = [body; 33];
    m[0] = 0x01;
    m
}

/// Build an empty v0.3 block for `height` on top of `prev_hex` at unix `ts`,
/// return the full block wire as lowercase hex (the rpc hit "face").
fn build_empty_face(height: u64, prev_hex: &str, ts: u64, miner: [u8; 33]) -> String {
    let prev_bytes = tx::hex_to_bytes(prev_hex).expect("parse prev hash hex");
    assert_eq!(
        prev_bytes.len(),
        32,
        "prev hash hex must decode to 32 bytes"
    );
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&prev_bytes);

    let params = AssembleParams {
        height,
        prev,
        ts,
        // Heights in this drill stay below 30, so the retarget function still
        // yields START_BITS.
        bits: START_BITS as u8,
        miner,
        // Heights here are below STATE_ROOT_EVERY, so no state root is required.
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
    let mut block = assemble_block(&params, &body).expect("assemble empty v0.3 block");
    // honest envelope->seed binding (the node recomputes it from the header)
    block.header.unit.seed =
        tnet_core::v03::pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let wire = encode_block_v03(&block).expect("encode v0.3 block wire");
    to_hex(&wire)
}

/// Submit a block face to a node's rpc; returns the full hitr object.
fn submit_hit(addr: &str, face: &str) -> Value {
    let req = format!(r#"{{"hit":{{"face":"{}"}}}}"#, face);
    rpc_call(addr, &req)
}

/// Submit a block face to a follower rpc and require degraded local acceptance
/// (hitr ok:true + degraded:true). A bounded retry absorbs the small window
/// where the follower still holds a half-open ordering connection and answers
/// forwarded:true instead; a hard ok:false rejection fails immediately.
fn submit_hit_expect_degraded(addr: &str, face: &str, label: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let resp = submit_hit(addr, face);
        let hitr = resp
            .get("hitr")
            .unwrap_or_else(|| panic!("{} hit response has no hitr field: {}", label, resp));
        let ok = hitr.get("ok").and_then(Value::as_bool);
        let degraded = hitr.get("degraded").and_then(Value::as_bool);
        if ok == Some(true) && degraded == Some(true) {
            return resp;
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
        let forwarded = hitr.get("forwarded").and_then(Value::as_bool);
        println!(
            "fc8: {} hit not degraded yet (forwarded={:?}), retrying",
            label, forwarded
        );
        thread::sleep(Duration::from_millis(500));
    }
}

// ---------------- the drill ----------------

#[test]
fn fc8_three_replica_disconnect_drill() {
    // Loud, patient arbitration against a concurrent cargo-test invocation
    // running another fleet drill (see common::FleetLock).
    let _fleet = common::FleetLock::acquire("fc8");
    // ---- phase 1: spawn the ordering node and check banner discipline ----
    let dir_o = unique_dir("ordering");
    let dir_f1 = unique_dir("follower1");
    let dir_f2 = unique_dir("follower2");

    // the ordering rides `:0` on BOTH ports and BOTH
    // addresses are learned off its own listening lines (bind precedes the
    // print — the learn IS the readiness). both followers' --peer will point
    // at the learned gossip, and the phase-6 restart REUSES this learned
    // pair (same-port restart — the fc6 class, NOT a
    // reserve->drop->spawn window).
    let mut ordering = spawn_node("ordering", &dir_o, "127.0.0.1:0", Some("127.0.0.1:0"), None, None);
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

    let o_err = read_file_to_string(&ordering.stderr_path);
    assert!(
        o_err.contains("TEST MODE"),
        "ordering stderr must carry the loud test-mode banner (TEST MODE); stderr:\n{}",
        o_err
    );
    assert!(
        o_err.contains("NEVER deploy"),
        "ordering stderr must warn NEVER deploy under the test-mode banner; stderr:\n{}",
        o_err
    );
    let o_out = read_file_to_string(&ordering.stdout_path);
    assert!(
        o_out.contains("gossip listening on"),
        "ordering stdout must announce gossip listening; stdout:\n{}",
        o_out
    );
    println!(
        "fc8: phase 1 ordering up (rpc {}, gossip {}, logs {:?})",
        rpc_o, gossip_o, ordering.stdout_path
    );

    // ---- phase 2: two followers join via --peer to the ordering gossip addr ----
    // the followers' rpc ports ride `:0` and are learned off
    // their own listening lines; `--peer` is the ordering's LEARNED gossip
    // address (learned in phase 1, before the followers spawn).
    // TLS-only faces (mainnet identity): pin each node's data dir under the
    // rpc address the drill dials (the ordering's gossip is consumed by the
    // follower processes themselves, not by test code). The followers'
    // outbound gossip dial is fail-closed without a pin, so harvest the
    // ordering's fingerprint and pin it on both follower spawns.
    common::node_tls::register(&dir_o, &[&rpc_o]);
    let pin_o = ordering_pin(&ordering.stdout_path, &ordering.stderr_path);
    let pin_arg = format!("ordering={pin_o}");
    let mut f1 = spawn_node("follower", &dir_f1, "127.0.0.1:0", None, Some(&gossip_o), Some(&pin_arg));
    let rpc_f1 = common::wait_listening_port(
        &f1.stdout_path,
        "node rpc listening on ",
        &f1.stderr_path,
    );
    common::node_tls::register(&dir_f1, &[&rpc_f1]);
    let mut f2 = spawn_node("follower", &dir_f2, "127.0.0.1:0", None, Some(&gossip_o), Some(&pin_arg));
    let rpc_f2 = common::wait_listening_port(
        &f2.stdout_path,
        "node rpc listening on ",
        &f2.stderr_path,
    );
    common::node_tls::register(&dir_f2, &[&rpc_f2]);

    for (label, node) in [("F1", &f1), ("F2", &f2)] {
        let err = read_file_to_string(&node.stderr_path);
        assert!(
            err.contains("TEST MODE") && err.contains("NEVER deploy"),
            "{} stderr must carry the loud test-mode banner; stderr:\n{}",
            label,
            err
        );
        let out = read_file_to_string(&node.stdout_path);
        assert!(
            out.contains("mode=follower"),
            "{} stdout startup line must say mode=follower; stdout:\n{}",
            label,
            out
        );
    }
    println!(
        "fc8: phase 2 followers up (F1 rpc {}, F2 rpc {})",
        rpc_f1, rpc_f2
    );

    // ---- phase 3: normal sync of two empty blocks through the ordering node ----
    let base_ts = now_unix();
    let miner_sync = miner_with_body(0xC1);

    let (h0, prev1_hex) = tip_of(&rpc_o);
    assert_eq!(h0, 0, "ordering must start at height 0");
    let face1 = build_empty_face(1, &prev1_hex, base_ts + 1, miner_sync);
    let r1 = submit_hit(&rpc_o, &face1);
    assert_eq!(
        r1.get("hitr")
            .and_then(|h| h.get("ok"))
            .and_then(Value::as_bool),
        Some(true),
        "ordering hitr for block 1 must be ok:true (response: {})",
        r1
    );
    let tip1 = wait_tip_height(&rpc_o, 1);

    let face2 = build_empty_face(2, &tip1.1, base_ts + 2, miner_sync);
    let r2 = submit_hit(&rpc_o, &face2);
    assert_eq!(
        r2.get("hitr")
            .and_then(|h| h.get("ok"))
            .and_then(Value::as_bool),
        Some(true),
        "ordering hitr for block 2 must be ok:true (response: {})",
        r2
    );
    let tip2 = wait_tip_height(&rpc_o, 2);
    let base_hash = tip2.1;

    let synced = poll_until_within(60, || {
        let o = tip_of(&rpc_o);
        let t1 = tip_of(&rpc_f1);
        let t2 = tip_of(&rpc_f2);
        o.0 == 2 && t1 == o && t2 == o
    });
    assert!(
        synced,
        "followers did not sync to the ordering tip within 60s (O={:?} F1={:?} F2={:?})",
        tip_of(&rpc_o),
        tip_of(&rpc_f1),
        tip_of(&rpc_f2)
    );
    println!("fc8: phase 3 sync ok at height 2 (base hash {})", base_hash);

    // ---- phase 4: disconnect — kill the ordering child ----
    kill_node(&mut ordering);
    wait_rpc_down(&rpc_o);
    println!("fc8: phase 4 ordering down (rpc port {} refuses)", rpc_o);

    // ---- phase 5: divergent degraded accepts at height 3 ----
    let miner_da = miner_with_body(0xD1);
    let miner_db = miner_with_body(0xD2);
    let face_da = build_empty_face(3, &base_hash, base_ts + 100, miner_da);
    let face_db = build_empty_face(3, &base_hash, base_ts + 200, miner_db);
    assert_ne!(face_da, face_db, "the two degraded faces must differ");

    let resp_da = submit_hit_expect_degraded(&rpc_f1, &face_da, "F1");
    assert_eq!(
        resp_da
            .get("hitr")
            .and_then(|h| h.get("degraded"))
            .and_then(Value::as_bool),
        Some(true),
        "F1 hitr must carry degraded:true (response: {})",
        resp_da
    );
    let f1_err = read_file_to_string(&f1.stderr_path);
    assert!(
        f1_err.contains("DEGRADED local acceptance"),
        "F1 stderr must log the degraded local acceptance; stderr:\n{}",
        f1_err
    );
    let t1 = wait_tip_height(&rpc_f1, 3);

    let resp_db = submit_hit_expect_degraded(&rpc_f2, &face_db, "F2");
    assert_eq!(
        resp_db
            .get("hitr")
            .and_then(|h| h.get("degraded"))
            .and_then(Value::as_bool),
        Some(true),
        "F2 hitr must carry degraded:true (response: {})",
        resp_db
    );
    let f2_err = read_file_to_string(&f2.stderr_path);
    assert!(
        f2_err.contains("DEGRADED local acceptance"),
        "F2 stderr must log the degraded local acceptance; stderr:\n{}",
        f2_err
    );
    let t2 = wait_tip_height(&rpc_f2, 3);

    assert_ne!(
        t1.1, t2.1,
        "the two followers must hold divergent height-3 tips"
    );
    println!(
        "fc8: phase 5 divergence captured: F1 h={} {} vs F2 h={} {}",
        t1.0, t1.1, t2.0, t2.1
    );

    // ---- phase 6: reconnect — respawn ordering on the SAME learned ports ----
    // exception (the fc6 same-port-restart class): both followers
    // are still alive and dial the OLD gossip port to converge; a fresh `:0`
    // bind would hand the ordering a new port their --peer can never reach
    // and phase 7 would hang. this is a same-port restart on the LEARNED
    // addresses — not a reserve->drop->spawn window (nothing is reserved and
    // dropped). the listening-line learn doubles as the readiness gate and
    // is pinned to equal the learned pair.
    let mut ordering2 = spawn_node("ordering", &dir_o, &rpc_o, Some(&gossip_o), None, None);
    let rpc_o2 = common::wait_listening_port(
        &ordering2.stdout_path,
        "node rpc listening on ",
        &ordering2.stderr_path,
    );
    assert_eq!(
        rpc_o2, rpc_o,
        "the same-port restart must rebind the learned rpc address"
    );
    let gossip_o2 = common::wait_listening_port(
        &ordering2.stdout_path,
        "gossip listening on ",
        &ordering2.stderr_path,
    );
    assert_eq!(
        gossip_o2, gossip_o,
        "the same-port restart must rebind the learned gossip address"
    );
    let o_out2 = read_file_to_string(&ordering2.stdout_path);
    assert!(
        o_out2.contains("genesis ledger replay:"),
        "respawned ordering stdout must contain the ledger replay line; stdout:\n{}",
        o_out2
    );
    println!("fc8: phase 6 ordering respawned from its ledger (same data dir)");

    // ---- phase 7: authority override converges both followers back ----
    let converged = poll_until_within(90, || {
        let o = tip_of(&rpc_o);
        let t1 = tip_of(&rpc_f1);
        let t2 = tip_of(&rpc_f2);
        o.0 == 2 && t1 == o && t2 == o
    });
    assert!(
        converged,
        "replicas did not converge to the ordering branch within 90s (O={:?} F1={:?} F2={:?})",
        tip_of(&rpc_o),
        tip_of(&rpc_f1),
        tip_of(&rpc_f2)
    );

    let o_final = tip_of(&rpc_o);
    let f1_final = tip_of(&rpc_f1);
    let f2_final = tip_of(&rpc_f2);
    assert_eq!(o_final.0, 2, "ordering branch must win at height 2");
    assert_eq!(
        o_final.1, base_hash,
        "ordering tip must be the pre-disconnect base hash (degraded height-3 blocks discarded)"
    );
    assert_eq!(f1_final.1, o_final.1, "F1 must hold the ordering tip hash");
    assert_eq!(f2_final.1, o_final.1, "F2 must hold the ordering tip hash");

    let f1_out = read_file_to_string(&f1.stdout_path);
    assert!(
        f1_out.contains("REORG authority-override"),
        "F1 stdout must log the authority override; stdout:\n{}",
        f1_out
    );
    assert!(
        f1_out.contains("taking ordering branch"),
        "F1 stdout must say it takes the ordering branch; stdout:\n{}",
        f1_out
    );
    let f2_out = read_file_to_string(&f2.stdout_path);
    assert!(
        f2_out.contains("REORG authority-override"),
        "F2 stdout must log the authority override; stdout:\n{}",
        f2_out
    );
    assert!(
        f2_out.contains("taking ordering branch"),
        "F2 stdout must say it takes the ordering branch; stdout:\n{}",
        f2_out
    );
    println!(
        "fc8: phase 7 converged on the ordering branch at height 2 (hash {})",
        o_final.1
    );

    // ---- phase 8: stop all children ----
    kill_node(&mut f1);
    kill_node(&mut f2);
    kill_node(&mut ordering2);
    println!("fc8: phase 8 all three children stopped; drill complete");
}
