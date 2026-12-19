//! TX-POOL integration test (2026-11-17).
//! =========================================================================
//! Self-contained method (temp dirs + ephemeral ports + TN_TEST_SKIP_GPU=1, no remote
//! machine): one ordering node + one follower on localhost. Choreography:
//!   1. Ordering node up; follower joins via --peer (connection observed on
//!      the ordering stdout BEFORE any tx is submitted — MSG_TXS is a push,
//!      there is no mempool catch-up on connect).
//!   2. Two properly signed txs (send nonce 0, lock nonce 1) submitted to the
//!      ordering rpc via {"submit":{"tx":"<hex>"}}; both answer
//!      {"ok":true,"tx_id":...} and the tx_id matches tx_id_v03.
//!   3. Ordering {"pool"} shows size=2, the two ids, and the new "txs" hex
//!      array (size/ids old shape intact); each hex decodes back to a tx whose
//!      tx_id re-derives identically (wire face is consensus-stable).
//!   4. The follower's pool converges to the same two txs (MSG_TXS relay),
//!      each exactly once — tx_id dedupe keeps the relay loop-free.
//!   5. Resubmitting tx1 (ordering AND follower) answers an error and pools
//!      stay at 2 — duplicates never double-count and never re-relay.
//!   6. Negatives fail closed with {"err":...}: bad hex, truncated wire,
//!      over-cap buffer, a duplicate re-submit of a pooled tx.
//!   7. All children stopped — on every exit path, via a Drop guard (a leaked
//!      vidid-genesis exe would lock the target binary on Windows).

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
use tnet_core::keys;
use tnet_core::tx;
use tnet_core::v03::{
    addr_bytes_of_pk, decode_tx_v03, encode_tx_v03, tx_id_v03, tx_sign_msg, TxV03, TX_KIND_LOCK,
    TX_KIND_SEND, TX_MAX_BYTES,
};

// shared fleet-drill helpers (reserve_port / FleetLock): tests/common/mod.rs
mod common;

// ---------------- small utilities ----------------

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("txpool_{}_{}_{}", label, std::process::id(), nanos));
    std::fs::create_dir_all(&dir).expect("create temp data dir");
    dir
}

fn read_file_to_string(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read log file {:?}: {}", path, e))
}

// ---------------- node process handling (kill on every exit path) ----------------

struct NodeProc {
    child: Child,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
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
    fn spawn(
        &mut self,
        mode: &str,
        data_dir: &Path,
        rpc_addr: &str,
        gossip_addr_opt: Option<&str>,
        peer_addr_opt: Option<&str>,
        pin_opt: Option<&str>,
    ) -> usize {
        let stdout_path = data_dir.join(format!("node_{}.out.log", self.nodes.len()));
        let stderr_path = data_dir.join(format!("node_{}.err.log", self.nodes.len()));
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
        self.nodes.push(NodeProc {
            child,
            stdout_path,
            stderr_path,
        });
        self.nodes.len() - 1
    }
    fn stdout_of(&self, i: usize) -> String {
        read_file_to_string(&self.nodes[i].stdout_path)
    }
    // Kept for post-mortem reads of a failed node's stderr: the assertions
    // in this file only consume `stdout_of`, so this reader stays allow-ed
    // until a drill needs it.
    #[allow(dead_code)]
    fn stderr_of(&self, i: usize) -> String {
        read_file_to_string(&self.nodes[i].stderr_path)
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

// ---------------- readiness / rpc helpers ----------------

/// Poll the ordering stdout until the follower handshake is registered (the
/// fan writer exists from that moment on, so later tx broadcasts reach it).
fn wait_follower_connected(kids: &Kids, ordering_idx: usize) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if kids.stdout_of(ordering_idx).contains("connected role=") {
            return;
        }
        if Instant::now() >= deadline {
            panic!(
                "ordering never registered the follower connection within 30s; stdout:\n{}",
                kids.stdout_of(ordering_idx)
            );
        }
        thread::sleep(Duration::from_millis(200));
    }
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

fn pool_of(addr: &str) -> Value {
    rpc_call(addr, r#"{"pool":null}"#)
        .get("pool")
        .unwrap_or_else(|| panic!("rpc {} pool response missing pool object", addr))
        .clone()
}

/// Poll until the node's pool holds exactly `n` txs; returns the pool object.
fn wait_pool_size(addr: &str, n: usize) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let pool = pool_of(addr);
        if pool.get("size").and_then(Value::as_u64) == Some(n as u64) {
            return pool;
        }
        if Instant::now() >= deadline {
            panic!(
                "pool at {} never reached size {} within 30s (last: {})",
                addr, n, pool
            );
        }
        thread::sleep(Duration::from_millis(300));
    }
}

// ---------------- tx construction ----------------

fn fixed_addr(tag: u8) -> [u8; 33] {
    let mut a = [tag; 33];
    a[0] = 0x01;
    a
}

/// Build and properly sign one v0.3 tx (ML-DSA-87 over chain_id||DOMAIN_TX||body).
fn signed_tx(sk: &[u8], pk: &[u8], t: &mut TxV03) {
    let msg = tx_sign_msg(t).expect("tx sign msg");
    let sig = keys::sign_checked(sk, pk, &msg).expect("sign tx");
    t.sig = sig;
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

// ---------------- the drill ----------------

#[test]
fn tx_pool_rpc_submit_gossip_relay_and_dedupe() {
    // Loud, patient arbitration against a concurrent cargo-test invocation
    // running another fleet drill (see common::FleetLock).
    let _fleet = common::FleetLock::acquire("tx_pool");
    let mut kids = Kids::new();

    // ---- phase 1: ordering + follower up, follower connected BEFORE submits ----
    // every listener rides `:0` and the REAL addresses are
    // learned off the node's own listening lines (bind precedes the print,
    // so the learn is the readiness). The follower's --peer target is the
    // ordering's LEARNED gossip address — spawning order makes it exact.
    let dir_o = unique_dir("ordering");
    let dir_f = unique_dir("follower");
    let io = kids.spawn("ordering", &dir_o, "127.0.0.1:0", Some("127.0.0.1:0"), None, None);
    let rpc_o = common::wait_listening_port(
        &kids.nodes[io].stdout_path,
        "node rpc listening on ",
        &kids.nodes[io].stderr_path,
    );
    let gossip_o = common::wait_listening_port(
        &kids.nodes[io].stdout_path,
        "gossip listening on ",
        &kids.nodes[io].stderr_path,
    );
    // TLS-only rpc face (mainnet identity): pin each node's data dir under
    // the rpc address the drill dials (the ordering's gossip is consumed by
    // the follower process itself, not by test code)
    common::node_tls::register(&dir_o, &[&rpc_o]);
    // the follower's outbound gossip dial is fail-closed without a pin on
    // the mainnet identity — carry the ordering's fingerprint
    let pin_o = ordering_pin(&kids.nodes[io].stdout_path, &kids.nodes[io].stderr_path);
    let pin_arg = format!("ordering={pin_o}");
    let _if = kids.spawn("follower", &dir_f, "127.0.0.1:0", None, Some(&gossip_o), Some(&pin_arg));
    let rpc_f = common::wait_listening_port(
        &kids.nodes[_if].stdout_path,
        "node rpc listening on ",
        &kids.nodes[_if].stderr_path,
    );
    common::node_tls::register(&dir_f, &[&rpc_f]);
    wait_follower_connected(&kids, io);
    let o_out = kids.stdout_of(io);
    assert!(
        o_out.contains("gossip listening on"),
        "ordering stdout must announce gossip listening; stdout:\n{}",
        o_out
    );
    println!(
        "txpool: phase 1 ordering (rpc {}) + follower (rpc {}) connected",
        rpc_o, rpc_f
    );

    // ---- phase 2: two signed txs submitted via the ordering rpc ----
    // the node's admission fee floor refuses fee=0 txs, so
    // fleet txs stamp the exact charge off the h=1 schedule face (a fresh
    // node's intake face is FEE_BASE_INITIAL; the shared fixed-point helper
    // absorbs the fee's own varint growth). These txs only ever ride the
    // pool — the overpay face never meets a block.
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let (sk, pk) = keys::keypair_from_seed(&seed);
    let from = addr_bytes_of_pk(&pk);

    let mut tx1 = TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from,
        nonce: 0,
        fee: 0,
        to: fixed_addr(0xA1),
        amount: 1_000,
        ops: vec![],
        gov: None,
        first_pk: Some(pk.clone()),
        sig: Vec::new(),
        challenge: None,
    };
    tx1.fee = common::fee_for(tnet_core::v03::FEE_BASE_INITIAL, &tx1);
    signed_tx(&sk, &pk, &mut tx1);
    let mut tx2 = TxV03 {
        htlc: None,
        kind: TX_KIND_LOCK,
        from,
        nonce: 1,
        fee: 0,
        to: [0u8; 33],
        amount: 500,
        ops: vec![],
        gov: None,
        first_pk: None,
        sig: Vec::new(),
        challenge: None,
    };
    tx2.fee = common::fee_for(tnet_core::v03::FEE_BASE_INITIAL, &tx2);
    signed_tx(&sk, &pk, &mut tx2);

    let id1 = to_hex(&tx_id_v03(&tx1).expect("tx1 id"));
    let id2 = to_hex(&tx_id_v03(&tx2).expect("tx2 id"));
    let face1 = encode_tx_v03(&tx1).expect("encode tx1");
    let face2 = encode_tx_v03(&tx2).expect("encode tx2");

    let r1 = rpc_call(
        &rpc_o,
        &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&face1)),
    );
    assert_eq!(
        r1.get("ok").and_then(Value::as_bool),
        Some(true),
        "submit tx1 must be ok (response: {})",
        r1
    );
    assert_eq!(r1.get("tx_id").and_then(Value::as_str), Some(id1.as_str()));
    let r2 = rpc_call(
        &rpc_o,
        &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&face2)),
    );
    assert_eq!(
        r2.get("ok").and_then(Value::as_bool),
        Some(true),
        "submit tx2 must be ok (response: {})",
        r2
    );
    assert_eq!(r2.get("tx_id").and_then(Value::as_str), Some(id2.as_str()));
    println!("txpool: phase 2 both txs accepted by the ordering rpc");

    // ---- phase 3: ordering pool shows both, old shape intact + new txs face ----
    let pool = wait_pool_size(&rpc_o, 2);
    let ids = pool
        .get("ids")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("pool missing ids: {}", pool));
    assert_eq!(ids.len(), 2, "pool ids must list both txs");
    let got_ids: std::collections::HashSet<&str> = ids.iter().filter_map(Value::as_str).collect();
    assert!(got_ids.contains(id1.as_str()) && got_ids.contains(id2.as_str()));
    let txs_hex = pool
        .get("txs")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("pool missing txs array (T1-node face): {}", pool));
    assert_eq!(txs_hex.len(), 2, "pool txs must carry both wire faces");
    for h in txs_hex.iter().filter_map(Value::as_str) {
        let face = tx::hex_to_bytes(h).unwrap_or_else(|e| panic!("pool txs hex bad: {e}"));
        let t =
            decode_tx_v03(&face).unwrap_or_else(|e| panic!("pool txs entry does not decode: {e}"));
        let id = to_hex(&tx_id_v03(&t).expect("pooled tx id"));
        assert!(
            id == id1 || id == id2,
            "pooled wire face re-derives an unexpected tx_id {}",
            id
        );
    }
    println!("txpool: phase 3 ordering pool verified (size/ids old shape + txs wire faces)");

    // ---- phase 4: the follower converges to the same two txs, each once ----
    let fpool = wait_pool_size(&rpc_f, 2);
    let fids: std::collections::HashSet<String> = fpool
        .get("ids")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("follower pool missing ids: {}", fpool))
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert!(
        fids.contains(&id1) && fids.contains(&id2) && fids.len() == 2,
        "follower pool must hold exactly tx1 and tx2 (got {:?})",
        fids
    );
    println!("txpool: phase 4 follower pool converged via MSG_TXS, no duplicates");

    // ---- phase 5: resubmission is rejected and never double-counts ----
    let dup_o = rpc_call(
        &rpc_o,
        &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&face1)),
    );
    assert!(
        dup_o
            .get("err")
            .and_then(Value::as_str)
            .map(|e| e.contains("duplicate"))
            == Some(true),
        "ordering resubmit must answer a duplicate error (response: {})",
        dup_o
    );
    let dup_f = rpc_call(
        &rpc_f,
        &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&face1)),
    );
    assert!(
        dup_f
            .get("err")
            .and_then(Value::as_str)
            .map(|e| e.contains("duplicate"))
            == Some(true),
        "follower resubmit must answer a duplicate error (response: {})",
        dup_f
    );
    thread::sleep(Duration::from_secs(2)); // give any (wrongful) relay time to land
    assert_eq!(
        pool_of(&rpc_o).get("size").and_then(Value::as_u64),
        Some(2),
        "ordering pool must stay at 2 after the duplicate submit"
    );
    assert_eq!(
        pool_of(&rpc_f).get("size").and_then(Value::as_u64),
        Some(2),
        "follower pool must stay at 2 after the duplicate submit"
    );
    println!("txpool: phase 5 dedupe holds on both nodes");

    // ---- phase 6: negatives fail closed with {"err":...} ----
    let bad_hex = rpc_call(&rpc_o, r#"{"submit":{"tx":"zz.not-hex"}}"#);
    assert!(
        bad_hex.get("err").is_some(),
        "bad hex must err: {}",
        bad_hex
    );
    let mut trunc = face1.clone();
    trunc.truncate(trunc.len() - 10);
    let trunc_resp = rpc_call(
        &rpc_o,
        &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&trunc)),
    );
    assert!(
        trunc_resp.get("err").is_some(),
        "truncated wire must err: {}",
        trunc_resp
    );
    let oversized = vec![0u8; TX_MAX_BYTES + 1];
    let over_resp = rpc_call(
        &rpc_o,
        &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&oversized)),
    );
    assert!(
        over_resp.get("err").is_some(),
        "over-cap wire must err: {}",
        over_resp
    );
    // the old negative here was a nonzero fee leaning on the
    // compile-time inactive gate, which the flip retires (and a bad-signature
    // tx is not an admission negative — signatures die at apply, admission
    // pools them; a bad version byte cannot even build a sign message). The
    // surviving negative in the same family: re-submitting a pooled tx —
    // admission-rejected with a typed duplicate err under either constant,
    // and none of the negatives touch the pool.
    let dup_resp = rpc_call(
        &rpc_o,
        &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&face1)),
    );
    assert!(
        dup_resp.get("err").is_some(),
        "a duplicate submit must be rejected with an err (response: {})",
        dup_resp
    );
    assert_eq!(
        pool_of(&rpc_o).get("size").and_then(Value::as_u64),
        Some(2),
        "none of the negatives may touch the pool"
    );
    println!("txpool: phase 6 negatives all fail closed");

    // ---- phase 7: kids Drop kills every child on this AND the panic path ----
    println!("txpool: phase 7 done; children stopped by the Drop guard");
}

// ---- scripted duplicate-submit sequence (the methodology:
// sequenced attacks over random single shots). Wiring-order fact: the submit
// rate limiter sits BEFORE the tx_id dedupe, so duplicates consume submit
// budget; this drill pins the DEDUPE semantics under repetition — the pool
// set never mutates, ids never change, and a duplicate of a pooled tx is
// denied with the same typed err before and after new admissions.
#[test]
fn duplicate_submit_sequence_never_mutates_the_pool() {
    let _fleet = common::FleetLock::acquire("tx_pool");
    let mut kids = Kids::new();
    let dir_o = unique_dir("ordering-dupseq");
    let io = kids.spawn("ordering", &dir_o, "127.0.0.1:0", None, None, None);
    let rpc_o = common::wait_listening_port(
        &kids.nodes[io].stdout_path,
        "node rpc listening on ",
        &kids.nodes[io].stderr_path,
    );
    // TLS-only rpc face (mainnet identity): pin the data dir's cert
    common::node_tls::register(&dir_o, &[&rpc_o]);

    let seed: [u8; 32] = std::array::from_fn(|i| (i as u8) + 7);
    let (sk, pk) = keys::keypair_from_seed(&seed);
    let from = addr_bytes_of_pk(&pk);
    let mk = |nonce: u64, amount: u64, tag: u8| -> (String, String) {
        let mut t = TxV03 {
            htlc: None,
            kind: TX_KIND_SEND,
            from,
            nonce,
            fee: 0,
            to: fixed_addr(tag),
            amount,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
            challenge: None,
        };
        // stamp the admission floor's exact charge (fresh node
        // -> the h=1 intake face) BEFORE signing — the fee is preimage input
        t.fee = common::fee_for(tnet_core::v03::FEE_BASE_INITIAL, &t);
        signed_tx(&sk, &pk, &mut t);
        (
            to_hex(&tx_id_v03(&t).expect("tx id")),
            to_hex(&encode_tx_v03(&t).expect("encode tx")),
        )
    };

    let submit = |face: &str| -> Value {
        rpc_call(&rpc_o, &format!(r#"{{"submit":{{"tx":"{face}"}}}}"#))
    };

    let (id1, face1) = mk(0, 1_000, 0xB1);
    let r = submit(&face1);
    assert_eq!(
        r.get("ok").and_then(Value::as_bool),
        Some(true),
        "first admit must succeed: {r}"
    );
    let pool = wait_pool_size(&rpc_o, 1);
    assert_eq!(pool["ids"][0].as_str(), Some(id1.as_str()));

    // storm: 20 exact duplicates of tx1 — every one the same typed deny
    // (the deny reply is {"err": …} with NO ok key — assert the err directly)
    for i in 0..20 {
        let r = submit(&face1);
        assert!(
            r.get("ok").and_then(Value::as_bool).is_none(),
            "duplicate #{i} must not carry ok=true: {r}"
        );
        assert!(
            r["err"]
                .as_str()
                .unwrap_or("")
                .starts_with("duplicate:"),
            "duplicate #{i} must carry the typed dedupe err: {r}"
        );
    }
    let pool = wait_pool_size(&rpc_o, 1);
    assert_eq!(
        pool["ids"][0].as_str(),
        Some(id1.as_str()),
        "pool holds exactly tx1 after the storm"
    );

    // a distinct tx inside the storm window must still admit: dedupe denies
    // never poison the pool or the admission path
    let (id2, face2) = mk(1, 2_000, 0xB2);
    let r = submit(&face2);
    assert_eq!(
        r.get("ok").and_then(Value::as_bool),
        Some(true),
        "distinct tx must admit after the storm: {r}"
    );
    wait_pool_size(&rpc_o, 2);

    // duplicates of BOTH pooled txs deny identically; the pool set is
    // byte-identical to {id1, id2} — nothing evicted, nothing reordered away
    for face in [&face1, &face2] {
        let r = submit(face);
        assert!(
            r.get("ok").and_then(Value::as_bool).is_none()
                && r["err"]
                    .as_str()
                    .unwrap_or("")
                    .starts_with("duplicate:"),
            "re-duplicate must deny with the typed dedupe err: {r}"
        );
    }
    let pool = wait_pool_size(&rpc_o, 2);
    let ids: std::collections::HashSet<&str> = pool["ids"]
        .as_array()
        .unwrap_or_else(|| panic!("pool missing ids: {pool}"))
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        ids.contains(id1.as_str()) && ids.contains(id2.as_str()) && ids.len() == 2,
        "pool ids must still be exactly the two admitted txs: {pool}"
    );
    println!("txpool: duplicate sequence done — the pool set never mutated");
}
