// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Late-join catch-up drill: a follower that starts AFTER the ordering
//! has already produced blocks must backfill to parity over the gossip
//! MSG_GET -> MSG_BLKS path, then keep following live blocks.
//!
//! The catch-up machinery itself (follower_on_tip -> send_get -> the
//! ordering's SYNC_WINDOW batch -> follower_on_blks sequential apply) already
//! existed; this pins the late-join shape explicitly: fresh follower at tip 0
//! vs an ordering sitting at tip 5, plain extension all the way (fork-choice
//! safety net must stay untouched - no authority-override logs in the
//! follower's stderr).

use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, pow_seed_v03, AssembleParams, BodyV03,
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
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "late_join-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("late_join: create temp dir: {e}"));
    dir
}

fn spawn_node(
    exe: &str,
    args: &[String],
    data: &Path,
    tag: &str,
) -> (ChildGuard, PathBuf, PathBuf) {
    let stdout_log = data.join(format!("{tag}-stdout.log"));
    let stderr_log = data.join(format!("{tag}-stderr.log"));
    let out_f =
        File::create(&stdout_log).unwrap_or_else(|e| panic!("late_join: create {tag} stdout: {e}"));
    let err_f =
        File::create(&stderr_log).unwrap_or_else(|e| panic!("late_join: create {tag} stderr: {e}"));
    let child = Command::new(exe)
        .args(args)
        .env("TN_TEST_SKIP_GPU", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .unwrap_or_else(|e| panic!("late_join: spawn {tag}: {e}"));
    (ChildGuard { child }, stdout_log, stderr_log)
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

fn rpc_call(addr: &str, body: &str) -> Result<Value, String> {
    // TLS-only RPC face (mainnet identity): pinned TLS 1.3 dial via the
    // registered data dir; no half-close on TLS, so no plaintext
    // drain-to-EOF dance — the node closes when the stream drops.
    let mut stream =
        common::node_tls::dial(addr).map_err(|e| format!("rpc connect {addr}: {e}"))?;
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| format!("rpc {addr}: timeout: {e}"))?;
    stream
        .write_all(body.as_bytes())
        .map_err(|e| format!("rpc {addr}: send: {e}"))?;
    stream
        .write_all(b"\n")
        .map_err(|e| format!("rpc {addr}: send: {e}"))?;
    stream.flush().map_err(|e| format!("rpc {addr}: flush: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("rpc {addr}: read: {e}"))?;
    if n == 0 {
        return Err(format!("rpc {addr}: closed without a response"));
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("rpc {addr}: decode: {e}"))
}

/// The sha256[:16] fingerprint of a node's data-dir TLS certificate — the
/// value a follower's `--pin peer=<fp>` must carry to dial it on the
/// TLS-only network.
fn cert_fp(data_dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    let der = std::fs::read(data_dir.join("tls-cert.der")).expect("read tls-cert.der");
    format!("{:x}", Sha256::digest(&der))[..16].to_string()
}

fn get_tip(addr: &str) -> (u64, String) {
    let resp = rpc_call(addr, "{\"tip\":null}").expect("late_join: tip rpc");
    (
        resp["tip"]["height"].as_u64().expect("late_join: tip height"),
        resp["tip"]["hash"]
            .as_str()
            .expect("late_join: tip hash")
            .to_string(),
    )
}

fn wait_tips_equal(
    ordering_rpc: &str,
    follower_rpc: &str,
    at_least: u64,
    cap_secs: u64,
) -> (u64, String) {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        if Instant::now() >= deadline {
            panic!("late_join: tips did not converge within {cap_secs}s (ordering vs follower)");
        }
        let (oh, ohash) = get_tip(ordering_rpc);
        let (fh, fhash) = get_tip(follower_rpc);
        if oh == fh && oh >= at_least && ohash == fhash {
            return (oh, ohash);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn miner_addr(fill: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = fill;
    }
    a
}

fn build_block(height: u64, tip_hash: &str) -> (String, String) {
    let prev_bytes = hex_to_bytes(tip_hash).expect("late_join: tip hex");
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&prev_bytes);
    let params = AssembleParams {
        height,
        prev,
        ts: now_unix() + height,
        bits: START_BITS as u8,
        miner: miner_addr(0x34),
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
    let mut block = assemble_block(&params, &body).unwrap_or_else(|e| panic!("late_join: assemble: {e}"));
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce)
        .unwrap_or_else(|e| panic!("late_join: seed: {e}"));
    let face = encode_block_v03(&block).unwrap_or_else(|e| panic!("late_join: encode: {e}"));
    let hash = block_hash_v03(&block).unwrap_or_else(|e| panic!("late_join: hash: {e}"));
    (to_hex(&face), to_hex(&hash))
}

#[test]
fn late_follower_backfills_then_follows() {
    let _fleet = common::FleetLock::acquire("late_join");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");

    let dir_o = unique_temp_dir("ordering");
    let dir_f = unique_temp_dir("late-follower");
    // the ordering rides `:0` on both ports and BOTH
    // addresses are learned off its own listening lines (bind precedes the
    // print — the learn IS the readiness); the follower's --peer points at
    // the learned gossip.
    let ordering_args: Vec<String> = vec![
        "--mode".into(),
        "ordering".into(),
        "--data".into(),
        dir_o.to_string_lossy().into_owned(),
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
    ];
    let (ordering, olog, oerr) = spawn_node(exe, &ordering_args, &dir_o, "ordering");
    let rpc_o = common::wait_listening_port(&olog, "node rpc listening on ", &oerr);
    common::node_tls::register(&dir_o, &[&rpc_o]);
    let gossip_o = common::wait_listening_port(&olog, "gossip listening on ", &oerr);

    // ---- the ordering runs alone for five blocks ----
    for h in 1..=5u64 {
        let (tip_h, tip_hash) = get_tip(&rpc_o);
        assert_eq!(tip_h, h - 1);
        let (face, _hash) = build_block(h, &tip_hash);
        let hitr = rpc_call(&rpc_o, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#)).unwrap();
        assert_eq!(
            hitr["hitr"]["ok"].as_bool(),
            Some(true),
            "late_join: hit h{h}: {hitr}"
        );
    }
    let (five_h, five_hash) = get_tip(&rpc_o);
    assert_eq!(five_h, 5);

    // ---- NOW the late follower joins, empty at tip 0 ----
    // the follower's rpc rides `:0` and is learned off its
    // own listening line; its gossip listener has no consumer and rides
    // `:0` explicitly (no hardcoded-default race); --peer is the ordering's
    // LEARNED gossip address. On the TLS-only network a dial without a pin
    // is refused fail-closed, so the follower pins the ordering's
    // data-dir certificate fingerprint.
    let follower_args: Vec<String> = vec![
        "--mode".into(),
        "follower".into(),
        "--data".into(),
        dir_f.to_string_lossy().into_owned(),
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
        "--peer".into(),
        gossip_o.clone(),
        "--pin".into(),
        format!("peer={}", cert_fp(&dir_o)),
    ];
    let (follower, _flog, ferr) = spawn_node(exe, &follower_args, &dir_f, "late-follower");
    let rpc_f = common::wait_listening_port(&_flog, "node rpc listening on ", &ferr);
    common::node_tls::register(&dir_f, &[&rpc_f]);

    // backfill: TIP cadence -> GET -> BLKS -> parity at 5 with the same hash
    let (h, hash) = wait_tips_equal(&rpc_o, &rpc_f, 5, 60);
    assert_eq!(h, 5, "late_join: late follower must backfill to the ordering tip");
    assert_eq!(hash, five_hash, "late_join: parity must be hash-identical");
    println!(
        "late_join: late follower backfilled to h={h} (hash {})",
        &hash[..8.min(hash.len())]
    );

    // ---- and keeps following live blocks ----
    let (_tip_h, tip_hash) = get_tip(&rpc_o);
    let (face, _hash6) = build_block(6, &tip_hash);
    let hitr = rpc_call(&rpc_o, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#)).unwrap();
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "late_join: hit h6: {hitr}"
    );
    let (h2, hash2) = wait_tips_equal(&rpc_o, &rpc_f, 6, 60);
    assert_eq!(h2, 6, "late_join: both nodes must advance past the backfill");
    assert_eq!(hash2, get_tip(&rpc_o).1);
    println!("late_join: live block followed to h={h2}");

    // ---- fork-choice safety net untouched: plain extension only ----
    let f_err = fs::read_to_string(&ferr).unwrap_or_default();
    assert!(
        !f_err.contains("authority override") && !f_err.contains("plan_reorg"),
        "late_join: plain backfill must not trip the fork-choice safety net; stderr:\n{f_err}"
    );

    drop(ordering);
    drop(follower);
    fs::remove_dir_all(&dir_o).ok();
    fs::remove_dir_all(&dir_f).ok();
}
