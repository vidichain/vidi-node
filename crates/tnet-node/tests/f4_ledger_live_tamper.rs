//! F4 chaos drill: EXTERNAL ledger tampering while the node is LIVE.
//!
//! Coverage map (F4 chaos matrix, quadrant "bad ledger, runtime face"). e1
//! covers the OFFLINE faces (kill-mid-append torn tail -> quarantine;
//! mid-file bad row -> refuse to start; index self-heal). This drill takes
//! the differential face: the ledger is tampered with BEHIND A RUNNING
//! NODE, then the next append and the restart are pinned down.
//!   Phase A — tail garbage while live: with 2 committed blocks, a foreign
//!   process appends a garbage line. MEASURED: the node is unaware (the
//!   ledger opens per-append, no validation of foreign tail bytes), the
//!   next block commits ok and the in-memory tip advances. Bounded-ness is
//!   delivered at RESTART: the garbage line is now MID-FILE (the h3 line
//!   sits after it), so the replay refuses to start — loud, fail-closed,
//!   named line number, non-zero exit.
//!   Phase B — truncation while live: with 3 committed blocks, a foreign
//!   process truncates the ledger to its first line. MEASURED: the node
//!   keeps its in-memory tip and the next block commits ok (appended after
//!   the surviving line). At restart the h4 line fails prev-mismatch AS THE
//!   LAST LINE -> LEDGER TAIL QUARANTINE: raw bytes preserved in
//!   .jsonl.corrupt, ledger truncated to the good prefix, replay announces
//!   `1 blocks ok (tip=1)`, the rpc tip rewinds to 1 — loud, never a
//!   silent swallow. A second restart replays the same prefix clean with
//!   no quarantine.
//!
//! The other F4 faces: ledger commit-path write refusal in f4_chaos,
//! hostile peers in f4_malicious_peer, partition with tx in flight in
//! f4_partition, mempool-WAL write refusal in f4_wal_refusal.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate.
use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::ledger_vldg;
use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, pow_seed_v03, AssembleParams, BodyV03,
};
use tnet_core::START_BITS;

mod common;

// ---------------- small utilities ----------------

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_secs()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "f4lt-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("f4lt: create temp dir: {e}"));
    dir
}

fn ledger_of(dir: &Path) -> PathBuf {
    dir.join("genesis_ledger.vldg")
}

fn idx_of(dir: &Path) -> PathBuf {
    dir.join("genesis_ledger.vldg.idx")
}

/// Count complete VLDG records (34z-9) — panics on any malformed record,
/// which is what these drills want from a well-formed ledger read.
fn record_count(bytes: &[u8]) -> usize {
    let mut n = 0;
    let mut off = 0usize;
    while off < bytes.len() {
        let (_, used) = ledger_vldg::decode_record(&bytes[off..]).expect("f4lt: record decodes");
        off += used;
        n += 1;
    }
    n
}

// ---------------- node process handling ----------------

struct NodeProc {
    child: Child,
    stdout_path: PathBuf,
}

/// Owns every spawned node; Drop kills and reaps them all, so a panic
/// mid-test cannot leak a vidid-genesis exe (which would lock the target
/// binary on Windows and break the next build with os error 5).
struct Kids {
    nodes: Vec<NodeProc>,
}

impl Kids {
    fn new() -> Kids {
        Kids { nodes: Vec::new() }
    }
    // batch 34n 2b-ii: rpc and gossip both ride `:0` — the old
    // reserve->drop->spawn handoff windows are gone by construction, and
    // this drill has no gossip-address consumer.
    fn spawn(&mut self, data_dir: &Path, tag: &str) -> usize {
        let stdout_path = data_dir.join(format!("{tag}-stdout.log"));
        let stderr_path = data_dir.join(format!("{tag}-stderr.log"));
        let out_file = std::fs::File::create(&stdout_path)
            .unwrap_or_else(|e| panic!("f4lt: create stdout log: {e}"));
        let err_file = std::fs::File::create(&stderr_path)
            .unwrap_or_else(|e| panic!("f4lt: create stderr log: {e}"));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode")
            .arg("ordering")
            .arg("--data")
            .arg(data_dir)
            .arg("--rpc")
            .arg("127.0.0.1:0")
            .arg("--gossip")
            .arg("127.0.0.1:0");
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("f4lt: spawn vidid-genesis ({tag}): {e}"));
        self.nodes.push(NodeProc {
            child,
            stdout_path,
        });
        self.nodes.len() - 1
    }
    fn stdout_path_of(&self, i: usize) -> &PathBuf {
        &self.nodes[i].stdout_path
    }
}

impl Drop for Kids {
    fn drop(&mut self) {
        for n in self.nodes.iter_mut() {
            let _ = n.child.kill();
            let _ = n.child.wait();
        }
    }
}

fn kill_and_reap(kids: &mut Kids, i: usize, tag: &str) {
    kids.nodes[i]
        .child
        .kill()
        .unwrap_or_else(|e| panic!("f4lt: kill {tag}: {e}"));
    kids.nodes[i]
        .child
        .wait()
        .unwrap_or_else(|e| panic!("f4lt: reap {tag}: {e}"));
}

/// Spawn a node that must REFUSE to start (replay panic). Returns when the
/// process has exited; the caller asserts the exit status and the logs.
/// batch 34n 2b-ii: this probe asserts a STARTUP FAILURE, so it needs no
/// learned address at all — both ports ride the `:0` literal.
fn spawn_expect_refusal(data_dir: &Path, tag: &str) -> Child {
    let stdout_log = data_dir.join(format!("{tag}-stdout.log"));
    let stderr_log = data_dir.join(format!("{tag}-stderr.log"));
    let out_f = File::create(&stdout_log).unwrap_or_else(|e| panic!("f4lt: create stdout: {e}"));
    let err_f = File::create(&stderr_log).unwrap_or_else(|e| panic!("f4lt: create stderr: {e}"));
    Command::new(env!("CARGO_BIN_EXE_vidid-genesis"))
        .arg("--mode")
        .arg("ordering")
        .arg("--data")
        .arg(data_dir)
        .arg("--rpc")
        .arg("127.0.0.1:0")
        .arg("--gossip")
        .arg("127.0.0.1:0")
        .env("TN_TEST_SKIP_GPU", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .unwrap_or_else(|e| panic!("f4lt: spawn {tag}: {e}"))
}

fn wait_exit(mut child: Child, tag: &str) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.try_wait().expect("f4lt: try_wait") {
            Some(st) => return st,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("f4lt: {tag} neither started nor exited within 30s");
                }
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

// ---------------- rpc helpers ----------------

fn rpc_call(addr: &str, request: &str) -> Value {
    let stream =
        TcpStream::connect(addr).unwrap_or_else(|e| panic!("f4lt: connect node rpc {addr}: {e}"));
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut stream = stream;
    stream
        .write_all(request.as_bytes())
        .expect("f4lt: write rpc request");
    stream.write_all(b"\n").expect("f4lt: write rpc newline");
    stream.flush().expect("f4lt: flush rpc request");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("f4lt: read rpc response from {addr}: {e}"));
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
    let line = line.trim();
    if line.is_empty() {
        panic!("f4lt: empty rpc response from {addr} for {request}");
    }
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("f4lt: bad rpc json from {addr} for {request}: {e} ({line})"))
}

fn tip_height(addr: &str) -> u64 {
    rpc_call(addr, r#"{"tip":null}"#)["tip"]["height"]
        .as_u64()
        .expect("f4lt: tip height")
}

fn submit_hit(addr: &str, face: &str) -> Value {
    rpc_call(addr, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#))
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
                "f4lt: {} missing {needle:?} within {cap_secs}s (content: {})",
                path.display(),
                fs::read_to_string(path).unwrap_or_default()
            );
        }
        thread::sleep(Duration::from_millis(200));
    }
}

// ---------------- block construction (same shape as f4_chaos) ----------------

fn build_block(height: u64, tip_hash: &str) -> (String, String) {
    let prev_bytes = hex_to_bytes(tip_hash).expect("f4lt: tip hex");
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
    let mut block = assemble_block(&params, &body).unwrap_or_else(|e| panic!("f4lt: assemble: {e}"));
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce)
        .unwrap_or_else(|e| panic!("f4lt: seed: {e}"));
    let face = encode_block_v03(&block).unwrap_or_else(|e| panic!("f4lt: encode: {e}"));
    let hash = block_hash_v03(&block).unwrap_or_else(|e| panic!("f4lt: hash: {e}"));
    (to_hex(&face), to_hex(&hash))
}

fn tip_hash_of(addr: &str) -> String {
    rpc_call(addr, r#"{"tip":null}"#)["tip"]["hash"]
        .as_str()
        .expect("f4lt: tip hash")
        .to_string()
}

fn commit_blocks(addr: &str, upto: u64) -> Vec<String> {
    let mut hashes = Vec::new();
    for h in 1..=upto {
        let prev = tip_hash_of(addr);
        let (face, hash) = build_block(h, &prev);
        let hitr = submit_hit(addr, &face);
        assert_eq!(
            hitr["hitr"]["ok"].as_bool(),
            Some(true),
            "f4lt: hit h{h}: {hitr}"
        );
        assert_eq!(tip_height(addr), h, "f4lt: tip must advance to h{h}");
        hashes.push(hash);
    }
    hashes
}

// ---------------- the drill ----------------

#[test]
fn f4_external_ledger_tampering_while_live_is_bounded() {
    let _fleet = common::FleetLock::acquire("f4_ledger_live_tamper");
    let mut kids = Kids::new();

    // ================= Phase A: tail garbage appended while live ============
    let dir_a = unique_temp_dir("tail-garbage");
    // batch 34n 2b-ii: rpc rides `:0`; the address is learned off the node's
    // own listening line (bind precedes the print — the learn IS readiness)
    let ia = kids.spawn(&dir_a, "ordering");
    let rpc_a = common::wait_listening_port(
        kids.stdout_path_of(ia),
        "node rpc listening on ",
        &dir_a.join("ordering-stderr.log"),
    );
    commit_blocks(&rpc_a, 2);
    assert_eq!(record_count(&fs::read(ledger_of(&dir_a)).unwrap()), 2);

    // the tampering: a foreign process appends garbage behind the live node
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(ledger_of(&dir_a))
            .expect("f4lt: foreign append open");
        f.write_all(b"GARBAGE NOT JSON\n")
            .expect("f4lt: foreign append write");
        f.sync_all().expect("f4lt: foreign append sync");
    }

    // MEASURED: the node does not re-read the ledger tail — the next block
    // commits ok and the in-memory tip advances (runtime acceptance and the
    // on-disk tail are decoupled until restart)
    let prev3 = tip_hash_of(&rpc_a);
    let (face3, hash3) = build_block(3, &prev3);
    let hash3_raw = hex_to_bytes(&hash3).expect("f4lt: h3 hash hex");
    let hitr3 = submit_hit(&rpc_a, &face3);
    assert_eq!(
        hitr3["hitr"]["ok"].as_bool(),
        Some(true),
        "f4lt: MEASURED phase A: the live node accepts the next block despite foreign tail garbage: {hitr3}"
    );
    assert_eq!(tip_height(&rpc_a), 3);
    assert!(
        kids.nodes[ia]
            .child
            .try_wait()
            .expect("f4lt: try_wait")
            .is_none(),
        "f4lt: the node must survive foreign tail garbage"
    );
    // the h3 record landed AFTER the garbage bytes on disk (raw hash present)
    let tampered = fs::read(ledger_of(&dir_a)).unwrap();
    assert!(
        tampered.windows(32).any(|w| w == hash3_raw.as_slice()),
        "f4lt: the committed h3 block must be on disk past the garbage"
    );
    // the block landed AFTER the garbage line on disk
    let garbage = b"GARBAGE NOT JSON";
    assert!(
        tampered.windows(garbage.len()).any(|w| w == garbage),
        "f4lt: the garbage bytes must still be on disk"
    );
    println!("f4lt: phase A runtime face measured: foreign tail garbage, node unaware, h3 committed after it");

    // restart: the garbage line is now MID-FILE -> fail-closed refusal
    kill_and_reap(&mut kids, ia, "ordering");
    let refused = spawn_expect_refusal(&dir_a, "refused-restart");
    let st = wait_exit(refused, "refused-restart");
    assert!(
        !st.success(),
        "f4lt: a mid-file foreign garbage line must refuse to start (exit status: {st})"
    );
    let err_text = fs::read_to_string(dir_a.join("refused-restart-stderr.log")).unwrap_or_default();
    let out_text = fs::read_to_string(dir_a.join("refused-restart-stdout.log")).unwrap_or_default();
    assert!(
        (err_text.clone() + &out_text).contains("a mid-file failure is fail-closed"),
        "f4lt: the refusal must name the fail-closed rule; stderr: {err_text:?} stdout: {out_text:?}"
    );
    println!("f4lt: phase A restart face: refuse-to-start, loud mid-file replay failure");

    // ================= Phase B: ledger truncated while live =================
    let dir_b = unique_temp_dir("truncate-live");
    // batch 34n 2b-ii: rpc rides `:0` and is learned
    let ib = kids.spawn(&dir_b, "ordering");
    let rpc_b = common::wait_listening_port(
        kids.stdout_path_of(ib),
        "node rpc listening on ",
        &dir_b.join("ordering-stderr.log"),
    );
    let hashes_b = commit_blocks(&rpc_b, 3);
    let good = fs::read(ledger_of(&dir_b)).expect("f4lt: ledger before truncation");
    assert_eq!(record_count(&good), 3);

    // the tampering: truncate the ledger to its first committed record
    let first_record_end = {
        let (_, used) = ledger_vldg::decode_record(&good).expect("f4lt: first record decodes");
        used
    };
    fs::write(ledger_of(&dir_b), &good[..first_record_end])
        .expect("f4lt: foreign truncation write");
    assert_eq!(
        record_count(&fs::read(ledger_of(&dir_b)).unwrap()),
        1,
        "f4lt: the ledger now holds only record 1"
    );

    // MEASURED: the live node keeps its in-memory chain and commits the next
    // block AFTER the surviving line (its append opens at the current end)
    let prev4 = tip_hash_of(&rpc_b);
    let (face4, hash4) = build_block(4, &prev4);
    let hitr4 = submit_hit(&rpc_b, &face4);
    assert_eq!(
        hitr4["hitr"]["ok"].as_bool(),
        Some(true),
        "f4lt: MEASURED phase B: the live node accepts the next block despite foreign truncation: {hitr4}"
    );
    assert_eq!(tip_height(&rpc_b), 4);
    let on_disk = fs::read(ledger_of(&dir_b)).unwrap();
    assert_eq!(
        record_count(&on_disk),
        2,
        "f4lt: the h4 record landed after the surviving record 1"
    );
    println!("f4lt: phase B runtime face measured: foreign truncation, in-memory tip kept, h4 committed after record 1");

    // restart: the h4 record fails prev-mismatch AS THE LAST RECORD ->
    // quarantine. But the foreign truncation left the live node's index
    // (4 entries) disagreeing with the truncated ledger (2 records) — and
    // under the 34z-9 contract a mismatched index REFUSES the boot first
    // (fail-closed, named recovery). The drill walks that exact path:
    // refuse -> delete the .idx -> boot -> quarantine + honest rewind.
    // batch 34n 2b-ii: the restart chain (ib2/ib3) has no external peer and
    // no same-port consumer — the PLAIN class: each restart takes a fresh
    // `:0` and relearns (learning = readiness), overwriting rpc_b, no pin.
    kill_and_reap(&mut kids, ib, "ordering");
    let refused_b = spawn_expect_refusal(&dir_b, "idx-refuse");
    let st_b = wait_exit(refused_b, "idx-refuse");
    assert!(
        !st_b.success(),
        "f4lt: the mismatched index must refuse the boot (exit status: {st_b})"
    );
    let err_b = fs::read_to_string(dir_b.join("idx-refuse-stderr.log")).unwrap_or_default();
    let out_b = fs::read_to_string(dir_b.join("idx-refuse-stdout.log")).unwrap_or_default();
    assert!(
        (err_b.clone() + &out_b).contains("refusing to boot"),
        "f4lt: the refusal must name the index disagreement"
    );
    fs::remove_file(idx_of(&dir_b)).expect("f4lt: delete the mismatched index");
    let ib2 = kids.spawn(&dir_b, "restart");
    let rpc_b = common::wait_listening_port(
        kids.stdout_path_of(ib2),
        "node rpc listening on ",
        &dir_b.join("restart-stderr.log"),
    );
    let out2 = wait_file_contains(
        &kids.nodes[ib2].stdout_path,
        "genesis ledger replay:",
        15,
    );
    assert!(
        out2.contains("LEDGER TAIL QUARANTINE"),
        "f4lt: the truncated tail must be quarantined loudly; stdout:\n{out2}"
    );
    assert!(
        out2.contains("1 blocks ok (tip=1)"),
        "f4lt: only the surviving line 1 must replay; stdout:\n{out2}"
    );
    assert_eq!(
        tip_height(&rpc_b),
        1,
        "f4lt: the rpc tip must honestly rewind to the surviving prefix"
    );
    // the rolled-back h4 bytes are preserved, never silently dropped
    let corrupt = fs::read(dir_b.join("genesis_ledger.vldg.corrupt"))
        .expect("f4lt: quarantine file must exist");
    let hash4_raw = hex_to_bytes(&hash4).expect("f4lt: h4 hash hex");
    assert!(
        corrupt.windows(32).any(|w| w == hash4_raw.as_slice()),
        "f4lt: the quarantined h4 record must carry its raw hash in .corrupt"
    );
    // the ledger is truncated back to exactly the surviving prefix
    let healed = fs::read(ledger_of(&dir_b)).unwrap();
    assert_eq!(
        healed,
        good[..first_record_end],
        "f4lt: the ledger must be truncated to the good prefix"
    );
    println!("f4lt: phase B restart face: TAIL QUARANTINE, corrupt bytes preserved, tip rewound to 1");

    // second restart: the same prefix replays clean, no quarantine
    kill_and_reap(&mut kids, ib2, "restart");
    let ib3 = kids.spawn(&dir_b, "restart-clean");
    let rpc_b = common::wait_listening_port(
        kids.stdout_path_of(ib3),
        "node rpc listening on ",
        &dir_b.join("restart-clean-stderr.log"),
    );
    let out3 = wait_file_contains(
        &kids.nodes[ib3].stdout_path,
        "genesis ledger replay:",
        15,
    );
    assert!(
        out3.contains("1 blocks ok (tip=1)"),
        "f4lt: the healed prefix must replay clean; stdout:\n{out3}"
    );
    assert!(
        !fs::read_to_string(&kids.nodes[ib3].stdout_path)
            .unwrap_or_default()
            .contains("LEDGER TAIL QUARANTINE"),
        "f4lt: a clean replay must not quarantine anything"
    );
    assert_eq!(tip_height(&rpc_b), 1);
    let _ = hashes_b; // the pre-tamper lineage is recorded for diagnostics only

    kill_and_reap(&mut kids, ib3, "restart-clean");
    fs::remove_dir_all(&dir_a).ok();
    fs::remove_dir_all(&dir_b).ok();
    println!("f4lt: drill complete");
}
