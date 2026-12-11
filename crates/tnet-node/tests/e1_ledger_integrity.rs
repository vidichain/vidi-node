// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! E1 ledger-integrity drills (34z-9 VLDG face): fsync'd record appends
//! with a height->offset index, torn-tail quarantine, mid-file fail-closed,
//! and the index-mismatch boot refusal.
//!
//! The crash window being drilled is kill-mid-append: a truncated final
//! RECORD in the binary ledger. The replay contract (34z-9):
//!   - a truncated final record -> quarantine the raw tail bytes to
//!     genesis_ledger.vldg.corrupt, truncate the ledger to the good prefix,
//!     LOUD log, replay proceeds
//!   - a final record failing REPLAY (state-level) -> same quarantine
//!   - any truncated/mis-decoding failure EARLIER, or any checksum failure
//!     anywhere (tampering, not tearing), or a mid-file replay failure ->
//!     panic (fail-closed, never auto-dropped)
//!   - a present-but-mismatched .idx REFUSES the boot (fail-closed, names
//!     the recovery: delete the .idx and reboot); a missing .idx self-heals

use std::fs::{self, File};
use std::io::Write;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{io::BufRead, io::BufReader};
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

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

static DIR_SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "e1-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("e1: create temp dir: {e}"));
    dir
}

fn spawn_node(exe: &str, args: &[String], data: &Path, tag: &str) -> (ChildGuard, PathBuf) {
    let stdout_log = data.join(format!("{tag}-stdout.log"));
    let stderr_log = data.join(format!("{tag}-stderr.log"));
    let out_f =
        File::create(&stdout_log).unwrap_or_else(|e| panic!("e1: create {tag} stdout: {e}"));
    let err_f =
        File::create(&stderr_log).unwrap_or_else(|e| panic!("e1: create {tag} stderr: {e}"));
    let child = Command::new(exe)
        .args(args)
        .env("TN_TEST_SKIP_GPU", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .unwrap_or_else(|e| panic!("e1: spawn {tag}: {e}"));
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

fn kill_and_reap(guard: &mut ChildGuard, tag: &str) {
    guard
        .child
        .kill()
        .unwrap_or_else(|e| panic!("e1: kill {tag}: {e}"));
    guard
        .child
        .wait()
        .unwrap_or_else(|e| panic!("e1: reap {tag}: {e}"));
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
            panic!(
                "e1: {} missing {needle:?} within {cap_secs}s",
                path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Spawn a node that must REFUSE to boot; returns (exit ok?, combined logs).
fn spawn_refused(exe: &str, args: &[String], data: &Path, tag: &str) -> (bool, String, String) {
    let out_f = File::create(data.join(format!("{tag}-stdout.log")))
        .expect("e1: create refused stdout");
    let err_f = File::create(data.join(format!("{tag}-stderr.log")))
        .expect("e1: create refused stderr");
    let mut child = Command::new(exe)
        .args(args)
        .env("TN_TEST_SKIP_GPU", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .expect("e1: spawn refused node");
    let st = child.wait().expect("e1: wait refused node");
    let out = fs::read_to_string(data.join(format!("{tag}-stdout.log"))).unwrap_or_default();
    let err = fs::read_to_string(data.join(format!("{tag}-stderr.log"))).unwrap_or_default();
    (st.success(), out, err)
}

fn rpc_call(addr: &str, body: &str) -> serde_json::Value {
    let stream = TcpStream::connect(addr).expect("e1: rpc connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut writer = stream.try_clone().expect("e1: try_clone");
    writeln!(writer, "{body}").expect("e1: rpc send");
    writer.flush().unwrap();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("e1: rpc read");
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
    serde_json::from_str(line.trim()).expect("e1: rpc decode")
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
    let prev_bytes = hex_to_bytes(tip_hash).expect("e1: tip hex");
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&prev_bytes);
    let params = AssembleParams {
        height,
        prev,
        ts: now_unix() + height,
        bits: START_BITS as u8,
        miner: miner_addr(0xE1),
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
    let mut block = assemble_block(&params, &body).unwrap_or_else(|e| panic!("e1: assemble: {e}"));
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce)
        .unwrap_or_else(|e| panic!("e1: seed: {e}"));
    let face = encode_block_v03(&block).unwrap_or_else(|e| panic!("e1: encode: {e}"));
    let hash = block_hash_v03(&block).unwrap_or_else(|e| panic!("e1: hash: {e}"));
    (to_hex(&face), to_hex(&hash))
}

fn ledger_of(dir: &Path) -> PathBuf {
    dir.join("genesis_ledger.vldg")
}

fn idx_of(dir: &Path) -> PathBuf {
    dir.join("genesis_ledger.vldg.idx")
}

fn record_count(bytes: &[u8]) -> usize {
    let mut n = 0;
    let mut off = 0usize;
    while off < bytes.len() {
        let (_, used) = ledger_vldg::decode_record(&bytes[off..]).expect("e1: record decodes");
        off += used;
        n += 1;
    }
    n
}

#[test]
fn e1_ledger_torn_tail_index_refusal_and_self_heal() {
    let _fleet = common::FleetLock::acquire("e1");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");

    let dir = unique_temp_dir("ordering");
    // batch 34n 2b-ii: rpc and gossip both ride `:0` — the old
    // reserve->drop->spawn handoff windows are gone by construction; this
    // drill has no gossip-address consumer, and the phase-3 restart has no
    // same-port consumer either (fresh `:0`, relearned, no pin needed)
    let args = vec![
        "--mode".into(),
        "ordering".into(),
        "--data".into(),
        dir.to_string_lossy().into_owned(),
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
    ];

    // ---- phase 1: three accepted blocks ----
    let (mut node, log) = spawn_node(exe, &args, &dir, "ordering");
    let rpc = common::wait_listening_port(
        &log,
        "node rpc listening on ",
        &dir.join("ordering-stderr.log"),
    );
    let mut hashes: Vec<String> = Vec::new();
    for h in 1..=3u64 {
        let resp = rpc_call(&rpc, "{\"tip\":null}");
        let tip_h = resp["tip"]["height"].as_u64().unwrap();
        let tip_hash = resp["tip"]["hash"].as_str().unwrap().to_string();
        assert_eq!(tip_h, h - 1, "e1: tip must advance per block");
        let (face, hash) = build_block(h, &tip_hash);
        let hitr = rpc_call(&rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
        assert_eq!(
            hitr["hitr"]["ok"].as_bool(),
            Some(true),
            "e1: hit h{h}: {hitr}"
        );
        hashes.push(hash);
    }
    kill_and_reap(&mut node, "ordering");
    let good_ledger = fs::read(ledger_of(&dir)).expect("e1: ledger after phase 1");
    assert_eq!(
        record_count(&good_ledger),
        3,
        "e1: three committed blocks = three ledger records"
    );
    let idx_before = fs::read(idx_of(&dir)).expect("e1: idx after phase 1");
    assert_eq!(
        idx_before.len(),
        24,
        "e1: index must carry three u64 offsets"
    );

    // ---- phase 2: torn final record + damaged index ----
    // a real torn write: a partial copy of the would-be NEXT record (magic +
    // version + flags + len + the first bytes of the hash), never a newline
    let next = ledger_vldg::encode_record(&[0xEF; 32], false, &[7u8; 100]);
    let torn_tail = &next[..21];
    let mut torn = good_ledger.clone();
    torn.extend_from_slice(torn_tail);
    fs::write(ledger_of(&dir), &torn).unwrap();
    // index damaged: only one entry survives — under the 34z-9 contract a
    // present-but-mismatched index REFUSES the boot (fail-closed); the
    // recovery is named in the refusal: delete the .idx and reboot.
    fs::write(idx_of(&dir), &idx_before[..8]).unwrap();

    // ---- phase 2b: the mismatched index refuses the boot ----
    let (ok, out2, err2) = spawn_refused(exe, &args, &dir, "idxrefuse");
    assert!(!ok, "e1: a mismatched .idx must refuse the boot (stdout: {out2})");
    let combined2 = format!("{out2}{err2}");
    assert!(
        combined2.contains("refusing to boot") && combined2.contains("delete the .idx"),
        "e1: the refusal must name the failure and the recovery: {combined2}"
    );

    // ---- phase 3: delete the index -> quarantine + clean replay + rebuild ----
    fs::remove_file(idx_of(&dir)).expect("e1: delete the damaged index");
    let (mut node2, log2) = spawn_node(exe, &args, &dir, "restart");
    let rpc = common::wait_listening_port(
        &log2,
        "node rpc listening on ",
        &dir.join("restart-stderr.log"),
    );
    let replay_log = wait_file_contains(&log2, "genesis ledger replay:", 15);
    assert!(
        replay_log.contains("3 blocks ok (tip=3)"),
        "e1: the good prefix must replay intact: {replay_log}"
    );
    assert!(
        replay_log.contains("LEDGER TAIL QUARANTINE"),
        "e1: the torn tail must be quarantined loudly: {replay_log}"
    );
    let tip = rpc_call(&rpc, "{\"tip\":null}");
    assert_eq!(
        tip["tip"]["height"].as_u64(),
        Some(3),
        "e1: tip must sit at 3"
    );
    assert_eq!(
        tip["tip"]["hash"].as_str(),
        Some(hashes[2].as_str()),
        "e1: zero silent loss - the tip hash must match the pre-kill chain"
    );
    // the torn bytes are preserved raw
    let corrupt = fs::read(dir.join("genesis_ledger.vldg.corrupt"))
        .expect("e1: quarantine file must exist");
    assert!(
        corrupt.starts_with(torn_tail),
        "e1: torn bytes preserved raw ({} B)", corrupt.len()
    );
    // the ledger is truncated back to the good prefix
    let healed = fs::read(ledger_of(&dir)).unwrap();
    assert_eq!(
        healed, good_ledger,
        "e1: ledger truncated to the good prefix"
    );
    // the index self-healed: three offsets, each pointing at a record start
    let idx_after = fs::read(idx_of(&dir)).expect("e1: idx rebuilt");
    assert_eq!(
        idx_after.len(),
        24,
        "e1: index rebuilt with three u64 offsets"
    );
    for (i, chunk) in idx_after.as_chunks::<8>().0.iter().enumerate() {
        let off = u64::from_le_bytes(*chunk) as usize;
        assert_eq!(
            &healed[off..off + 4],
            b"VLDG",
            "e1: offset {i} must point at a record start"
        );
    }
    assert_eq!(
        idx_after[..8],
        idx_before[..8],
        "e1: first offset unchanged"
    );
    kill_and_reap(&mut node2, "restart");

    // ---- phase 4: mid-file corruption stays fail-closed (two shapes) ----
    // (a) garbage that is not a record at all
    let dir2 = unique_temp_dir("midcorrupt");
    fs::create_dir_all(&dir2).unwrap();
    let mut bad = Vec::new();
    bad.extend_from_slice(&good_ledger[..good_ledger.len() / 3]);
    bad.extend_from_slice(b"GARBAGE NOT A RECORD");
    bad.extend_from_slice(&good_ledger[2 * (good_ledger.len() / 3)..]);
    fs::write(ledger_of(&dir2), &bad).unwrap();
    let mut args2 = args.clone();
    for i in 0..args2.len() - 1 {
        if args2[i] == "--data" {
            args2[i + 1] = dir2.to_string_lossy().into_owned();
        }
    }
    let (ok, out3, err3) = spawn_refused(exe, &args2, &dir2, "midgarbage");
    assert!(!ok, "e1: mid-file garbage must refuse to start (stdout: {out3})");
    assert!(
        (format!("{out3}{err3}")).contains("a mid-file failure is fail-closed"),
        "e1: the panic must name the fail-closed rule"
    );

    // (b) a checksum flip INSIDE a mid-file record (tampering, not tearing —
    // even at the final record position a checksum failure is corruption)
    let dir3 = unique_temp_dir("midflip");
    fs::create_dir_all(&dir3).unwrap();
    let mut flipped = good_ledger.clone();
    // flip one bit inside the MIDDLE record's face region (record 1's
    // extent + a delta past its fixed prefix) — mid-file by construction
    let mid = good_ledger.len() / 3 + 20;
    flipped[mid] ^= 0x01;
    fs::write(ledger_of(&dir3), &flipped).unwrap();
    let mut args3 = args.clone();
    for i in 0..args3.len() - 1 {
        if args3[i] == "--data" {
            args3[i + 1] = dir3.to_string_lossy().into_owned();
        }
    }
    let (ok, out4, err4) = spawn_refused(exe, &args3, &dir3, "midflip");
    assert!(!ok, "e1: a mid-file checksum flip must refuse to start (stdout: {out4})");
    let combined = format!("{out4}{err4}");
    assert!(
        combined.contains("checksum mismatch"),
        "e1: the panic must name the checksum failure: {combined}"
    );

    // (c) R-3: a flipped LENGTH field inside a MID-FILE record. Its decode
    // fails "truncated" — the same text a torn FINAL record produces — but
    // the later records are intact. Classification must be structural (a
    // complete record follows), so the boot panics fail-closed instead of
    // silently truncating the good tail as a "torn record".
    let dir4 = unique_temp_dir("midlen");
    fs::create_dir_all(&dir4).unwrap();
    let mut record_offsets: Vec<usize> = Vec::new();
    {
        let mut o = 0usize;
        while o < good_ledger.len() {
            record_offsets.push(o);
            let (_, used) = ledger_vldg::decode_record(&good_ledger[o..]).expect("records decode");
            o += used;
        }
    }
    assert!(record_offsets.len() >= 3, "need a middle record to corrupt");
    let mut lenflip = good_ledger.clone();
    let mid_off = record_offsets[1];
    lenflip[mid_off + 6..mid_off + 14].copy_from_slice(&(u64::MAX / 2).to_le_bytes());
    fs::write(ledger_of(&dir4), &lenflip).unwrap();
    let mut args4 = args.clone();
    for i in 0..args4.len() - 1 {
        if args4[i] == "--data" {
            args4[i + 1] = dir4.to_string_lossy().into_owned();
        }
    }
    let (ok, out5, err5) = spawn_refused(exe, &args4, &dir4, "midlen");
    assert!(!ok, "e1: a mid-file flipped length must refuse to start (stdout: {out5})");
    let combined = format!("{out5}{err5}");
    assert!(
        combined.contains("a mid-file failure is fail-closed")
            && combined.contains("a complete record decodes at byte"),
        "e1: the R-3 structural refusal must name the following complete record: {combined}"
    );
    assert!(
        !combined.contains("LEDGER TAIL QUARANTINE"),
        "e1: mid-file corruption must not be misread as a torn tail: {combined}"
    );
    assert_eq!(
        fs::read(ledger_of(&dir4)).expect("ledger readable"),
        lenflip,
        "e1: a refused boot must leave the ledger bytes untouched"
    );

    fs::remove_dir_all(&dir).ok();
    fs::remove_dir_all(&dir2).ok();
    fs::remove_dir_all(&dir3).ok();
    fs::remove_dir_all(&dir4).ok();
}
