//! Follower forwarded-ack interop regression (companion to the miner's
//! wire-equality gate, vidi-mine v0.2.1 / vidi-node v0.1.5).
//! =====================================================================
//! A third-party miner behind a follower stopped on its first hit: the
//! follower answered `{"hitr":{"ok":true,"forwarded":true}}` with no
//! `hash` field, and the miner's gate judged ok:true against the echoed
//! hash — a wire-face mismatch, exit 6. This drill pins the fixed shape:
//!   1. Ordering node up (localhost, TN_TEST_SKIP_GPU=1).
//!   2. Follower joins via --peer + pin; readiness = its own
//!      "gossip: connected to ordering" stderr line.
//!   3. A valid empty v0.3 hit submitted THROUGH the follower rpc must
//!      answer ok:true + forwarded:true + hash == block_hash_v03(face)
//!      + height == 1 — the miner-side gate accepts exactly this shape.
//!   4. The ordering actually accepts the block (tip advances to 1):
//!      forwarded:true must never be a silent drop.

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
        "fwdack_{}_{}_{}",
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
        thread::sleep(Duration::from_millis(300));
    }
}

static NODE_SEQ: AtomicUsize = AtomicUsize::new(0);

struct NodeProc {
    child: Child,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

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
        if tip.0 == height {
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
/// hit face (wire hex) and the block hash hex — the exact value the
/// forwarded ack must echo.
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

#[test]
fn follower_forwarded_ack_carries_hash() {
    let _fleet = common::FleetLock::acquire("fwd-ack");
    let dir_o = unique_dir("ordering");
    let dir_f = unique_dir("follower");

    // ---- phase 1: ordering up; learn both addresses off its own boot lines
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
    );
    let rpc_f = common::wait_listening_port(
        &follower.stdout_path,
        "node rpc listening on ",
        &follower.stderr_path,
    );
    common::node_tls::register(&dir_f, &[&rpc_f]);
    // "gossip: connected to ordering" prints on the follower's STDOUT
    // (println in the gossip connect loop), not stderr.
    wait_file_contains(&follower.stdout_path, "gossip: connected to ordering", 30);

    // ---- phase 3: the hit through the follower — the fixed ack shape
    let (anchor_h, anchor) = tip_of(&rpc_o);
    assert_eq!(anchor_h, 0, "ordering starts at the genesis anchor");
    let (face, hash_hex) = build_empty_face(1, &anchor, now_unix(), miner_with_body(0x71));
    let resp = rpc_call(
        &rpc_f,
        &format!(r#"{{"hit":{{"face":"{}"}}}}"#, face),
    );
    let hitr = resp
        .get("hitr")
        .unwrap_or_else(|| panic!("follower hit response has no hitr field: {}", resp));
    assert_eq!(
        hitr.get("ok").and_then(Value::as_bool),
        Some(true),
        "forwarded hit must be ok:true: {}",
        resp
    );
    assert_eq!(
        hitr.get("forwarded").and_then(Value::as_bool),
        Some(true),
        "hit must ride the forwarded face: {}",
        resp
    );
    let echoed = hitr
        .get("hash")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("forwarded ack carries no hash: {}", resp));
    assert_eq!(
        echoed, hash_hex,
        "forwarded ack hash must equal block_hash_v03(face)"
    );
    assert_eq!(
        hitr.get("height").and_then(Value::as_u64),
        Some(1),
        "forwarded ack carries the height: {}",
        resp
    );

    // ---- phase 4: forwarded never means dropped — the ordering accepts
    wait_tip_height(&rpc_o, 1);

    kill_node(&mut follower);
    kill_node(&mut ordering);
}
