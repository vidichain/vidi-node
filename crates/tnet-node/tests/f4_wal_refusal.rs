//! F4 chaos drill: disk-full semantics on the mempool-WAL append path.
//!
//! Coverage map (F4 chaos matrix, quadrant "disk full, second face"). The
//! f4_chaos drill covers the LEDGER commit path (read-only ledger file ->
//! commit fails before any in-memory mutation, same block commits after
//! recovery); tx_pool covers the WAL happy path. This drill takes the WAL
//! face of the same "write refused" class:
//!   1. `mempool.wal` pre-created READ-ONLY before the node starts (the
//!      startup replay tolerates it: compaction cannot replace a read-only
//!      target on Windows and logs it, the pool starts empty and alive).
//!   2. First submit: the WAL open fails -> the tx is rejected LOUDLY
//!      (`{"err": "wal open ..."}`) and the pool stays empty — the node
//!      never acknowledges a tx a restart would lose (fail-closed).
//!   3. Recovery: writability restored -> the SAME tx commits cleanly.
//!   4. Measured semantics (recorded, then asserted): the refusal lives at
//!      HANDLE-OPEN time, not write time — `wal_write_line` caches the
//!      append handle on first use, so a re-read-only file does NOT stop
//!      later submits in the same process (the handle was opened while the
//!      file was writable). The next process (restart) sees the full WAL.
//!   5. Restart: the WAL replays exactly — `mempool WAL: 2 line(s) replayed,
//!      2 tx(s) live, 0 skipped` — and the pool is restored.
//!
//! The other F4 faces: ledger commit-path refusal in f4_chaos, hostile
//! peers in f4_malicious_peer, partition with tx in flight in f4_partition,
//! live external ledger tampering in f4_ledger_live_tamper.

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
use tnet_core::keys;
use tnet_core::v03::{
    addr_bytes_of_pk, encode_tx_v03, tx_id_v03, tx_sign_msg, TxV03, TX_KIND_LOCK,
};

mod common;

// ---------------- small utilities ----------------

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
        "f4wr-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("f4wr: create temp dir: {e}"));
    dir
}

fn set_readonly(path: &Path, ro: bool) {
    let mut perms = fs::metadata(path)
        .unwrap_or_else(|e| panic!("f4wr: metadata {}: {e}", path.display()))
        .permissions();
    perms.set_readonly(ro);
    fs::set_permissions(path, perms)
        .unwrap_or_else(|e| panic!("f4wr: set_permissions ro={ro} on {}: {e}", path.display()));
}


// ---------------- node process handling (kill on every exit path) ----------------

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
    fn spawn(&mut self, data_dir: &Path, tag: &str) -> usize {
        let stdout_path = data_dir.join(format!("{tag}-stdout.log"));
        let stderr_path = data_dir.join(format!("{tag}-stderr.log"));
        let out_file = std::fs::File::create(&stdout_path)
            .unwrap_or_else(|e| panic!("f4wr: create stdout log: {e}"));
        let err_file = std::fs::File::create(&stderr_path)
            .unwrap_or_else(|e| panic!("f4wr: create stderr log: {e}"));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        // batch 34n 2b-i: rpc and gossip both ride `:0` — the old
        // reserve->drop->spawn handoff windows are gone by construction, and
        // this drill never needs the gossip address (no peer, no consumer).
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
            .unwrap_or_else(|e| panic!("f4wr: spawn vidid-genesis ({tag}): {e}"));
        self.nodes.push(NodeProc {
            child,
            stdout_path,
        });
        self.nodes.len() - 1
    }
    fn stdout_path_of(&self, i: usize) -> &PathBuf {
        &self.nodes[i].stdout_path
    }
    fn stdout_of(&self, i: usize) -> String {
        fs::read_to_string(&self.nodes[i].stdout_path).unwrap_or_default()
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
        .unwrap_or_else(|e| panic!("f4wr: kill {tag}: {e}"));
    kids.nodes[i]
        .child
        .wait()
        .unwrap_or_else(|e| panic!("f4wr: reap {tag}: {e}"));
}

// ---------------- rpc helpers ----------------

fn rpc_call(addr: &str, request: &str) -> Value {
    let stream =
        TcpStream::connect(addr).unwrap_or_else(|e| panic!("f4wr: connect node rpc {addr}: {e}"));
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut stream = stream;
    stream
        .write_all(request.as_bytes())
        .expect("f4wr: write rpc request");
    stream.write_all(b"\n").expect("f4wr: write rpc newline");
    stream.flush().expect("f4wr: flush rpc request");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("f4wr: read rpc response from {addr}: {e}"));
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
        panic!("f4wr: empty rpc response from {addr} for {request}");
    }
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("f4wr: bad rpc json from {addr} for {request}: {e} ({line})"))
}

fn node_alive(kids: &mut Kids, i: usize, phase: &str) {
    assert!(
        kids.nodes[i].child.try_wait().expect("f4wr: try_wait").is_none(),
        "f4wr: the node process DIED during phase [{phase}]"
    );
}

fn pool_ids(addr: &str) -> Vec<String> {
    let resp = rpc_call(addr, r#"{"pool":null}"#);
    let pool = resp
        .get("pool")
        .unwrap_or_else(|| panic!("f4wr: rpc {addr} returned no pool field: {resp}"));
    pool["ids"]
        .as_array()
        .unwrap_or_else(|| panic!("f4wr: pool has no ids array: {pool}"))
        .iter()
        .map(|v| v.as_str().unwrap_or_default().to_string())
        .collect()
}

fn wait_pool_ids(addr: &str, want: &[&str], cap_secs: u64) -> Vec<String> {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    let want: Vec<String> = want.iter().map(|s| s.to_string()).collect();
    loop {
        let ids = pool_ids(addr);
        let mut sorted = ids.clone();
        sorted.sort();
        let mut want_sorted = want.clone();
        want_sorted.sort();
        if sorted == want_sorted {
            return ids;
        }
        if Instant::now() >= deadline {
            panic!(
                "f4wr: pool at {addr} never became {want_sorted:?} within {cap_secs}s (last: {ids:?})"
            );
        }
        thread::sleep(Duration::from_millis(300));
    }
}

// ---------------- tx construction ----------------

/// Build and properly sign one v0.3 zero-amount lock tx from a fresh
/// deterministic key (admits with zero balance, same shape tx_pool drills).
/// Batch 34k M1: the fee floor refuses fee=0 txs — stamp the exact h=1-face
/// charge before signing (the fee is preimage input). The txs only ride the
/// pool/WAL; the fee never meets a block. CRITICAL for phase 2: the first
/// submit must get PAST the floor to reach the WAL open failure it exists to
/// exercise.
fn signed_lock0(seed_byte: u8) -> (String, String) {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&[seed_byte; 8]);
    let (sk, pk) = keys::keypair_from_seed(&seed);
    let mut t = TxV03 {
        htlc: None,
        kind: TX_KIND_LOCK,
        from: addr_bytes_of_pk(&pk),
        nonce: 0,
        fee: 0,
        to: [0u8; 33],
        amount: 0,
        ops: vec![],
        gov: None,
        first_pk: Some(pk.clone()),
        sig: Vec::new(),
    };
    t.fee = common::fee_for(tnet_core::v03::FEE_BASE_INITIAL, &t);
    let msg = tx_sign_msg(&t).expect("f4wr: tx sign msg");
    t.sig = keys::sign_checked(&sk, &pk, &msg).expect("f4wr: sign tx");
    let face_hex = to_hex(&encode_tx_v03(&t).expect("f4wr: encode tx"));
    let id_hex = to_hex(&tx_id_v03(&t).expect("f4wr: tx id"));
    (face_hex, id_hex)
}

fn submit(kids_rpc: &str, face_hex: &str) -> Value {
    rpc_call(kids_rpc, &format!(r#"{{"submit":{{"tx":"{face_hex}"}}}}"#))
}

// ---------------- the drill ----------------

#[test]
fn f4_mempool_wal_write_refusal_is_loud_and_recoverable() {
    let _fleet = common::FleetLock::acquire("f4_wal_refusal");
    let mut kids = Kids::new();

    let dir = unique_temp_dir("ordering");
    let wal = dir.join("mempool.wal");
    // 34zP24: block the WAL PATH itself — a directory occupies mempool.wal,
    // so the lazy append open fails with "Is a directory" on every platform
    // (the unopenable-target class of write refusal). The earlier shape (a
    // read-only FILE) only bound on Windows: on POSIX the boot compaction's
    // tmp+rename replaces a read-only file (rename needs just a writable
    // directory) and the face never fired — the 221 first run accepted the
    // tx where \"wal open\" was expected. A directory also survives the boot
    // replay: read_to_string fails with EISDIR -> empty pool, ORIGINAL
    // PRESERVED, compaction skipped (read_ok=false refuses to compact).
    fs::create_dir(&wal).unwrap_or_else(|e| panic!("f4wr: occupy wal path with dir: {e}"));

    // batch 34n 2b-i: `:0` + learn the real address off the node's own
    // listening line (bind precedes the print — the learn IS the readiness;
    // the reserve->drop->spawn window is gone by construction)
    let inode = kids.spawn(&dir, "ordering");
    let rpc = common::wait_listening_port(
        kids.stdout_path_of(inode),
        "node rpc listening on ",
        &dir.join("ordering-stderr.log"),
    );

    // startup: the blocked WAL is tolerated — the read fails, so the pool
    // starts empty and the compaction SKIPS (the honest face prints on
    // stderr; a read-fail day has no replay summary on stdout).
    let err0 = fs::read_to_string(dir.join("ordering-stderr.log")).unwrap_or_default();
    assert!(
        err0.contains("mempool WAL: read failed")
            && err0.contains("ORIGINAL FILE PRESERVED, compaction skipped"),
        "f4wr: the blocked WAL must be tolerated loudly on stderr; stderr:\n{err0}"
    );
    assert_eq!(
        pool_ids(&rpc).len(),
        0,
        "f4wr: a blocked WAL must start with an empty pool"
    );
    node_alive(&mut kids, inode, "startup with blocked WAL");
    println!("f4wr: phase 1 node up with the WAL path occupied by a directory");

    // ---- face: submit while the WAL refuses writes -> LOUD rejection ----
    let (face1, id1) = signed_lock0(0xD1);
    let resp1 = submit(&rpc, &face1);
    assert!(
        resp1["err"].as_str().unwrap_or("").contains("wal open"),
        "f4wr: the tx must be rejected loudly naming the WAL open failure: {resp1}"
    );
    assert_eq!(
        pool_ids(&rpc).len(),
        0,
        "f4wr: a WAL-refused tx must NOT enter the pool"
    );
    node_alive(&mut kids, inode, "WAL-refused submit");
    println!("f4wr: phase 2 submit rejected loudly under WAL write refusal (err=wal open ...)");

    // ---- recovery: the path unblocked -> the SAME tx commits ----
    // remove the occupying directory and lay down a fresh writable WAL; the
    // node's lazy append handle was never opened (every attempt failed), so
    // the next submit opens it cleanly.
    fs::remove_dir(&wal).unwrap_or_else(|e| panic!("f4wr: remove occupying dir: {e}"));
    File::create(&wal).unwrap_or_else(|e| panic!("f4wr: create fresh wal: {e}"));
    let resp1b = submit(&rpc, &face1);
    assert_eq!(
        resp1b["ok"].as_bool(),
        Some(true),
        "f4wr: the same tx must pool after recovery: {resp1b}"
    );
    wait_pool_ids(&rpc, &[&id1], 10);
    println!("f4wr: phase 3 recovered: the same tx pooled cleanly");

    // ---- measured semantics: the refusal is an OPEN-time face ----
    // wal_write_line caches the append handle on first use; a re-read-only
    // file does not revoke an already-open handle (Windows and POSIX agree),
    // so tx2 still pools. Recorded here as behavior, asserted as such.
    set_readonly(&wal, true);
    let (face2, id2) = signed_lock0(0xD2);
    let resp2 = submit(&rpc, &face2);
    assert_eq!(
        resp2["ok"].as_bool(),
        Some(true),
        "f4wr: MEASURED: with the handle already open, a re-read-only WAL file does not stop the next submit (open-time face): {resp2}"
    );
    wait_pool_ids(&rpc, &[&id1, &id2], 10);
    node_alive(&mut kids, inode, "re-read-only submit with cached handle");
    println!("f4wr: phase 4 measured: cached handle keeps serving past a re-read-only chmod");
    set_readonly(&wal, false);

    // ---- restart: the WAL replays exactly, pool restored ----
    kill_and_reap(&mut kids, inode, "ordering");
    let inode2 = kids.spawn(&dir, "restart");
    // the restart rebinds a fresh `:0` port — learning the listening line
    // IS the readiness gate
    let rpc2 = common::wait_listening_port(
        kids.stdout_path_of(inode2),
        "node rpc listening on ",
        &dir.join("restart-stderr.log"),
    );
    let out2 = kids.stdout_of(inode2);
    assert!(
        out2.contains("mempool WAL: 2 line(s) replayed, 2 tx(s) live, 0 skipped"),
        "f4wr: the WAL must replay both adds exactly; stdout:\n{out2}"
    );
    wait_pool_ids(&rpc2, &[&id1, &id2], 10);
    println!("f4wr: phase 5 restart: WAL replayed 2/2, pool restored");

    kill_and_reap(&mut kids, inode2, "restart");
    fs::remove_dir_all(&dir).ok();
    println!("f4wr: drill complete");
}
