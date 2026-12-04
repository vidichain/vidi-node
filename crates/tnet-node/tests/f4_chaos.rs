// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! F4 chaos drill: disk-full semantics on the commit path.
//!
//! Contract under test: when the ledger append fails (disk full, here
//! simulated with a read-only ledger file — the same "write refused" class),
//! commit_row must fail BEFORE any in-memory mutation (atomicity), the hit
//! must be rejected loudly, the chain must refuse to advance, and after the
//! condition clears the SAME block must commit cleanly with zero corruption.
//!
//! The other F4 faces are covered by existing drills: kill-mid-append and
//! bad-ledger-row by e1_ledger_integrity, gossip disconnect/rejoin by fc8
//! (ordering down, degraded, authority override on reconnect) and p34
//! (late-join backfill), follower restart by fc6 phase B. The 2026-11-18
//! expansion adds four dedicated drills: hostile peers on the wire (rpc +
//! gossip garbage/oversized/malformed frames) in f4_malicious_peer, a
//! partition with a tx in flight (ordering keeps serving, rejoined follower
//! backfills, no mempool catch-up) in f4_partition, mempool-WAL append
//! refusal (loud reject, recover, WAL replay) in f4_wal_refusal, and
//! external ledger tampering while live (garbage tail -> refuse-to-start,
//! truncation -> tail quarantine) in f4_ledger_live_tamper.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::ledger_vldg;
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

/// Count complete VLDG records (34z-9) — panics on any malformed record,
/// which is what these drills want from a well-formed ledger read.
fn record_count(bytes: &[u8]) -> usize {
    let mut n = 0;
    let mut off = 0usize;
    while off < bytes.len() {
        let (_, used) = ledger_vldg::decode_record(&bytes[off..]).expect("f4: record decodes");
        off += used;
        n += 1;
    }
    n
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
        "f4-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("f4: create temp dir: {e}"));
    dir
}

fn spawn_node(exe: &str, args: &[String], data: &Path, tag: &str) -> (ChildGuard, PathBuf) {
    let stdout_log = data.join(format!("{tag}-stdout.log"));
    let stderr_log = data.join(format!("{tag}-stderr.log"));
    let out_f =
        File::create(&stdout_log).unwrap_or_else(|e| panic!("f4: create {tag} stdout: {e}"));
    let err_f =
        File::create(&stderr_log).unwrap_or_else(|e| panic!("f4: create {tag} stderr: {e}"));
    let child = Command::new(exe)
        .args(args)
        .env("TN_TEST_SKIP_GPU", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .unwrap_or_else(|e| panic!("f4: spawn {tag}: {e}"));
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

fn rpc_call(addr: &str, body: &str) -> serde_json::Value {
    let stream = TcpStream::connect(addr).expect("f4: rpc connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut writer = stream.try_clone().expect("f4: try_clone");
    writeln!(writer, "{body}").expect("f4: rpc send");
    writer.flush().unwrap();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("f4: rpc read");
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
    serde_json::from_str(line.trim()).expect("f4: rpc decode")
}

fn get_tip(addr: &str) -> (u64, String) {
    let t = &rpc_call(addr, "{\"tip\":null}")["tip"];
    (
        t["height"].as_u64().unwrap(),
        t["hash"].as_str().unwrap().to_string(),
    )
}

fn build_block(height: u64, tip_hash: &str) -> (String, String) {
    let prev_bytes = hex_to_bytes(tip_hash).expect("f4: tip hex");
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&prev_bytes);
    let params = AssembleParams {
        height,
        prev,
        ts: now_unix() + height,
        bits: START_BITS as u8,
        miner: {
            let mut a = [0u8; 33];
            a[0] = 0x01;
            a
        },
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
    let mut block = assemble_block(&params, &body).unwrap_or_else(|e| panic!("f4: assemble: {e}"));
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce)
        .unwrap_or_else(|e| panic!("f4: seed: {e}"));
    let face = encode_block_v03(&block).unwrap_or_else(|e| panic!("f4: encode: {e}"));
    let hash = block_hash_v03(&block).unwrap_or_else(|e| panic!("f4: hash: {e}"));
    (to_hex(&face), to_hex(&hash))
}

#[test]
fn f4_ledger_write_refusal_is_atomic_and_recoverable() {
    let _fleet = common::FleetLock::acquire("f4");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");

    let dir = unique_temp_dir("ordering");
    let args = vec![
        "--mode".into(),
        "ordering".into(),
        "--data".into(),
        dir.to_string_lossy().into_owned(),
        // batch 34n 2b-i: rpc and gossip both ride `:0` — the old
        // reserve->drop->spawn handoff windows are gone by construction, and
        // this drill never needs the gossip address (no peer, no consumer).
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
    ];
    let (node, log) = spawn_node(exe, &args, &dir, "ordering");
    // `:0` + learn the real address off the node's own listening line (bind
    // precedes the print — the learn IS the readiness gate)
    let rpc = common::wait_listening_port(
        &log,
        "node rpc listening on ",
        &dir.join("ordering-stderr.log"),
    );

    // two clean blocks
    for h in 1..=2u64 {
        let (_tip_h, tip_hash) = get_tip(&rpc);
        let (face, _hash) = build_block(h, &tip_hash);
        let hitr = rpc_call(&rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
        assert_eq!(
            hitr["hitr"]["ok"].as_bool(),
            Some(true),
            "f4: hit h{h}: {hitr}"
        );
    }
    let ledger = dir.join("genesis_ledger.vldg");
    assert_eq!(record_count(&fs::read(&ledger).unwrap()), 2);

    // ---- chaos: the ledger refuses writes (the disk-full class) ----
    let mut perms = fs::metadata(&ledger).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ledger, perms.clone()).unwrap();

    let (_tip_h, tip_hash2) = get_tip(&rpc);
    let (face3, _hash3) = build_block(3, &tip_hash2);
    let hitr3 = rpc_call(&rpc, &format!(r#"{{"hit":{{"face":"{face3}"}}}}"#));
    assert_eq!(
        hitr3["hitr"]["ok"].as_bool(),
        Some(false),
        "f4: the commit must fail loudly under write refusal: {hitr3}"
    );
    let err3 = hitr3["hitr"]["err"].as_str().unwrap_or("");
    assert!(
        err3.contains("ledger"),
        "f4: the rejection must name the ledger write (got {err3:?})"
    );
    // the chain refused to advance
    let (tip_h_after, tip_hash_after) = get_tip(&rpc);
    assert_eq!(
        tip_h_after, 2,
        "f4: tip must not advance under write refusal"
    );
    assert_eq!(
        record_count(&fs::read(&ledger).unwrap()),
        2,
        "f4: ledger untouched"
    );
    assert_eq!(tip_hash_after, tip_hash2, "f4: tip hash unchanged");

    // ---- recovery: writability restored -> the same block commits cleanly ----
    #[allow(clippy::permissions_set_readonly_false)] // keep: set_readonly(false) 即测试对象本体,34zP123
    perms.set_readonly(false);
    fs::set_permissions(&ledger, perms).unwrap();
    let hitr3b = rpc_call(&rpc, &format!(r#"{{"hit":{{"face":"{face3}"}}}}"#));
    assert_eq!(
        hitr3b["hitr"]["ok"].as_bool(),
        Some(true),
        "f4: the same block must commit after recovery: {hitr3b}"
    );
    let (tip_h_final, _) = get_tip(&rpc);
    assert_eq!(tip_h_final, 3, "f4: tip advances after recovery");
    assert_eq!(
        record_count(&fs::read(&ledger).unwrap()),
        3,
        "f4: exactly three records"
    );
    let _replay = wait_file_contains(&log, "genesis ledger replay:", 1); // log exists; replay check happens on restart below

    // restart: the recovered ledger replays fully (no quarantine, no loss)
    drop(node);
    let (node2, log2) = spawn_node(exe, &args, &dir, "restart");
    // batch 34n 2b-i: the restart rebinds a fresh `:0` port — learning the
    // listening line IS the readiness gate; no rpc consumer exists after
    // the restart, so the learned address is intentionally discarded
    let _rpc_restart = common::wait_listening_port(
        &log2,
        "node rpc listening on ",
        &dir.join("restart-stderr.log"),
    );
    let replay = wait_file_contains(&log2, "genesis ledger replay:", 15);
    assert!(
        replay.contains("3 blocks ok (tip=3)"),
        "f4: the recovered ledger must replay clean (no quarantine): {replay}"
    );
    assert!(
        !fs::read_to_string(&log2)
            .unwrap_or_default()
            .contains("LEDGER TAIL QUARANTINE"),
        "f4: a clean recovery must not quarantine anything"
    );

    drop(node2);
    fs::remove_dir_all(&dir).ok();
}

fn wait_file_contains(path: &Path, needle: &str, cap_secs: u64) -> String {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        if let Ok(content) = fs::read_to_string(path) {
            if content.contains(needle) {
                return content;
            }
        }
        if Instant::now() >= deadline {
            return fs::read_to_string(path).unwrap_or_default();
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
