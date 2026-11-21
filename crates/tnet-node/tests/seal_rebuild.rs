// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! C4 seal-memory surface drills: {"block":{"h":N}} and {"mine":{miner,from,to}}.
//!
//! The chain is authoritative for "which blocks are mine" — the miner's
//! mined_blocks.jsonl is a cache rebuilt from the `mine` verb. These drills
//! pin the node side of that contract with alternating miner addresses:
//! per-miner (height, hash) pairs must round-trip exactly, the face verb must
//! return a re-hashable block, and the bounds must fail closed.
//!
//! Escrow-release reconciliation against harness-side independent bookkeeping
//! already lives in tx_template_seals_release_and_checkpoint (expected
//! coinbase sums vs the acct face); this file does not duplicate it.

use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    assemble_block, block_hash_v03, decode_block_v03, encode_block_v03, pow_seed_v03,
    AssembleParams, BodyV03,
};
use tnet_core::START_BITS;

mod common;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_secs()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "sreb-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("sreb: create temp dir: {e}"));
    dir
}

fn spawn_node(exe: &str, args: &[String], data: &Path, tag: &str) -> (ChildGuard, PathBuf) {
    let stdout_log = data.join(format!("{tag}-stdout.log"));
    let stderr_log = data.join(format!("{tag}-stderr.log"));
    let out_f =
        File::create(&stdout_log).unwrap_or_else(|e| panic!("sreb: create {tag} stdout: {e}"));
    let err_f =
        File::create(&stderr_log).unwrap_or_else(|e| panic!("sreb: create {tag} stderr: {e}"));
    let child = Command::new(exe)
        .args(args)
        .env("TN_TEST_SKIP_GPU", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .unwrap_or_else(|e| panic!("sreb: spawn {tag}: {e}"));
    (ChildGuard { child }, stdout_log)
}

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_rpc_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("sreb: rpc {addr} not ready within 30s");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn rpc_call(addr: &str, body: &str) -> Result<Value, String> {
    let stream = TcpStream::connect(addr).map_err(|e| format!("rpc connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| format!("rpc {addr}: timeout: {e}"))?;
    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("rpc {addr}: try_clone: {e}"))?;
    writeln!(writer, "{body}").map_err(|e| format!("rpc {addr}: send: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("rpc {addr}: flush: {e}"))?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("rpc {addr}: read: {e}"))?;
    // 34m: drain to EOF before dropping - the node then closes first, so
    // this client never lands in TIME_WAIT on its ephemeral port (Windows
    // reuses the same source port for the next connect to the same node
    // port -> WSAEADDRINUSE under gate pressure; 34l-fix doctrine).
    {
        use std::io::Read as _;
        loop {
            let mut sink = [0u8; 4096];
            match reader.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
    if n == 0 {
        return Err(format!("rpc {addr}: closed without a response"));
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("rpc {addr}: decode: {e}"))
}

fn get_tip(addr: &str) -> (u64, String) {
    let resp = rpc_call(addr, "{\"tip\":null}").expect("sreb: tip rpc");
    let tip = &resp["tip"];
    (
        tip["height"].as_u64().expect("sreb: tip height"),
        tip["hash"].as_str().expect("sreb: tip hash").to_string(),
    )
}

/// Fixed 33-byte miner addresses (fc6 convention: ver byte + filler byte).
fn miner_addr(fill: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = fill;
    }
    a
}

/// Assemble one empty skip-GPU block for `miner` on top of (tip_height, tip_hash).
fn build_block(height: u64, tip_hash: &str, miner: [u8; 33]) -> (String, String) {
    let prev_bytes = hex_to_bytes(tip_hash).expect("sreb: tip hex");
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&prev_bytes);
    let params = AssembleParams {
        height,
        prev,
        ts: now_unix() + height,
        bits: START_BITS as u8,
        miner,
        state_root: None,
        // batch 34i M2b: the header's fee face follows the same schedule the
        // node's accept path demands (0 in the legacy era); an empty body
        // burns nothing
        base_fee: common::drill_block_base_fee(height),
        fee_burned: 0,
    };
    let body = BodyV03 {
        txs: Vec::new(),
        seals: Vec::new(),
        vouches: Vec::new(),
    };
    let mut block =
        assemble_block(&params, &body).unwrap_or_else(|e| panic!("sreb: assemble: {e}"));
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce)
        .unwrap_or_else(|e| panic!("sreb: seed: {e}"));
    let face = encode_block_v03(&block).unwrap_or_else(|e| panic!("sreb: encode: {e}"));
    let hash = block_hash_v03(&block).unwrap_or_else(|e| panic!("sreb: hash: {e}"));
    (to_hex(&face), to_hex(&hash))
}

fn submit_hit(rpc: &str, face_hex: &str) -> Value {
    rpc_call(rpc, &format!(r#"{{"hit":{{"face":"{face_hex}"}}}}"#)).expect("sreb: hit rpc")
}

#[test]
fn sreb_mine_and_block_verbs_roundtrip() {
    let _fleet = common::FleetLock::acquire("sreb");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");

    let dir = unique_temp_dir("ordering");
    let rpc_r = common::reserve_port();
    let gossip_r = common::reserve_port();
    let rpc = format!("127.0.0.1:{}", rpc_r.port());
    let args = vec![
        "--mode".into(),
        "ordering".into(),
        "--data".into(),
        dir.to_string_lossy().into_owned(),
        "--rpc".into(),
        rpc.clone(),
        "--gossip".into(),
        format!("127.0.0.1:{}", gossip_r.port()),
    ];
    drop(rpc_r);
    drop(gossip_r);
    let (mut node, _log) = spawn_node(exe, &args, &dir, "ordering");
    wait_rpc_ready(&rpc);

    // six blocks, alternating miners: A=even heights, B=odd heights
    let a = miner_addr(0xA1);
    let b = miner_addr(0xB2);
    let mut hashes: std::collections::BTreeMap<u64, String> = std::collections::BTreeMap::new();
    for h in 1..=6u64 {
        let (tip_h, tip_hash) = get_tip(&rpc);
        assert_eq!(
            tip_h,
            h - 1,
            "sreb: tip must advance one per accepted block"
        );
        let miner = if h % 2 == 0 { a } else { b };
        let (face, hash) = build_block(h, &tip_hash, miner);
        let hitr = submit_hit(&rpc, &face);
        assert_eq!(
            hitr["hitr"]["ok"].as_bool(),
            Some(true),
            "sreb: block h{h} must be accepted: {hitr}"
        );
        hashes.insert(h, hash);
    }
    let (tip_h, _) = get_tip(&rpc);
    assert_eq!(tip_h, 6, "sreb: tip must sit at 6");

    // ---- mine verb: per-miner pairs round-trip exactly ----
    let mine_pairs = |fill: u8| -> Vec<(u64, String)> {
        let resp = rpc_call(
            &rpc,
            &format!(
                r#"{{"mine":{{"miner":"{}","from":1,"to":{tip_h}}}}}"#,
                to_hex(&miner_addr(fill))
            ),
        )
        .expect("sreb: mine rpc");
        let pairs = resp["mine"]["pairs"].as_array().expect("sreb: pairs array");
        pairs
            .iter()
            .map(|p| {
                (
                    p[0].as_u64().expect("sreb: pair height"),
                    p[1].as_str().expect("sreb: pair hash").to_string(),
                )
            })
            .collect()
    };
    let got_a = mine_pairs(0xA1);
    let want_a: Vec<(u64, String)> = vec![
        (2, hashes[&2].clone()),
        (4, hashes[&4].clone()),
        (6, hashes[&6].clone()),
    ];
    assert_eq!(
        got_a, want_a,
        "sreb: A's pairs must be exactly the even heights"
    );
    let got_b = mine_pairs(0xB2);
    let want_b: Vec<(u64, String)> = vec![
        (1, hashes[&1].clone()),
        (3, hashes[&3].clone()),
        (5, hashes[&5].clone()),
    ];
    assert_eq!(
        got_b, want_b,
        "sreb: B's pairs must be exactly the odd heights"
    );

    // ---- mine verb: an address with no blocks yields empty pairs ----
    let got_c = mine_pairs(0xC3);
    assert!(got_c.is_empty(), "sreb: unknown miner must get empty pairs");

    // ---- block verb: face re-decodes to the same hash ----
    for h in [1u64, 3, 6] {
        let resp = rpc_call(&rpc, &format!(r#"{{"block":{{"h":{h}}}}}"#)).expect("sreb: block rpc");
        let face_hex = resp["block"]["face"].as_str().expect("sreb: block face");
        let face = hex_to_bytes(face_hex).expect("sreb: face hex");
        let block = decode_block_v03(&face).expect("sreb: face must decode");
        assert_eq!(
            to_hex(&block_hash_v03(&block).unwrap()),
            hashes[&h],
            "sreb: block verb face must re-hash to the accepted hash at h{h}"
        );
        assert_eq!(block.header.height, h, "sreb: block verb height echo");
    }

    // ---- bounds fail closed ----
    let r0 = rpc_call(&rpc, r#"{"block":{"h":0}}"#).unwrap();
    assert!(r0.get("err").is_some(), "sreb: h=0 must error: {r0}");
    let r9 = rpc_call(&rpc, r#"{"block":{"h":99}}"#).unwrap();
    assert!(
        r9.get("err").is_some(),
        "sreb: h beyond tip must error: {r9}"
    );
    let rb = rpc_call(&rpc, r#"{"mine":{"miner":"zz","from":1,"to":6}}"#).unwrap();
    assert!(
        rb.get("err").is_some(),
        "sreb: malformed miner hex must error: {rb}"
    );
    // to beyond tip clamps silently (the paging contract)
    let rclamp = rpc_call(
        &rpc,
        &format!(
            r#"{{"mine":{{"miner":"{}","from":1,"to":100000}}}}"#,
            to_hex(&a)
        ),
    )
    .unwrap();
    assert!(
        rclamp.get("err").is_none()
            && rclamp["mine"]["pairs"].as_array().map(|p| p.len()) == Some(3),
        "sreb: oversized range must clamp to the tip, not error: {rclamp}"
    );

    drop(node);
    fs::remove_dir_all(&dir).ok();
}
