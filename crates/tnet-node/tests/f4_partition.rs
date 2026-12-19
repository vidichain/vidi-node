//! F4 chaos drill: network partition with a tx in flight.
//!
//! Coverage map (F4 chaos matrix, quadrant "partition"). fc8 already covers
//! the ORDERING-side outage (degraded accepts + authority override on
//! reconnect), fc6 covers a plain follower restart, late_join covers late-join
//! backfill from empty. This drill takes the DIFFERENTIAL face: the follower
//! is cut away while the ordering keeps working, with txs in the pipe:
//!   1. Ordering + follower sync at height 2; tx1 relayed to BOTH pools
//!      (baseline: the relay path works before the cut).
//!   2. Partition: the follower process is killed (its uplink socket dies
//!      with it — the same observable state a network cut produces).
//!   3. During the partition the ordering must keep serving: tx2 pools,
//!      blocks h3 and h4 still commit through the ordering rpc, the tip
//!      advances, and the dead fan-out writer is dropped without ceremony.
//!   4. Rejoin: the follower respawns from its own data dir (WAL replay
//!      restores tx1), backfills h3+h4 from the live ordering, and NEW tx
//!      relays resume (tx3 reaches the follower pool).
//!   5. Measured semantics (recorded, then asserted): tx2 — pooled on the
//!      ordering DURING the partition — is NOT pushed to the rejoined
//!      follower (MSG_TXS is a push on insert, there is no mempool
//!      catch-up on connect), so the pools legitimately differ:
//!      ordering={tx1,tx2,tx3}, follower={tx1,tx3}. Both tips are equal at
//!      height 4.
//!
//! The other F4 faces: hostile peers in f4_malicious_peer, mempool-WAL
//! write refusal in f4_wal_refusal, live external ledger tampering in
//! f4_ledger_live_tamper.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate.
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::keys;
use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, encode_block_v03, encode_tx_v03, pow_seed_v03, tx_id_v03,
    tx_sign_msg, AssembleParams, BodyV03, TxV03, TX_KIND_SEND,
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
        "f4pt-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("f4pt: create temp dir: {e}"));
    dir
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
    fn spawn(
        &mut self,
        mode: &str,
        data_dir: &Path,
        rpc_addr: &str,
        gossip_addr_opt: Option<&str>,
        peer_addr_opt: Option<&str>,
        pin_opt: Option<&str>,
        tag: &str,
    ) -> usize {
        let stdout_path = data_dir.join(format!("{tag}-stdout.log"));
        let stderr_path = data_dir.join(format!("{tag}-stderr.log"));
        let out_file = std::fs::File::create(&stdout_path)
            .unwrap_or_else(|e| panic!("f4pt: create stdout log: {e}"));
        let err_file = std::fs::File::create(&stderr_path)
            .unwrap_or_else(|e| panic!("f4pt: create stderr log: {e}"));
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
            .unwrap_or_else(|e| panic!("f4pt: spawn vidid-genesis (mode {mode}): {e}"));
        self.nodes.push(NodeProc {
            child,
            stdout_path,
        });
        self.nodes.len() - 1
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

/// Kill one of our own children and reap it (no zombie, port released).
fn kill_and_reap(kids: &mut Kids, i: usize, tag: &str) {
    kids.nodes[i]
        .child
        .kill()
        .unwrap_or_else(|e| panic!("f4pt: kill {tag}: {e}"));
    kids.nodes[i]
        .child
        .wait()
        .unwrap_or_else(|e| panic!("f4pt: reap {tag}: {e}"));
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

// ---------------- readiness / rpc helpers ----------------

/// Poll the node's rpc port until TCP connects FAIL (the process is gone, so
/// the TLS listener's socket is closed with it), 10s cap.
fn wait_rpc_down(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect(addr).is_err() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("f4pt: rpc {addr} still accepting 10s after the child was killed");
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn rpc_call(addr: &str, request: &str) -> Value {
    // TLS-only rpc face (mainnet identity): pinned TLS 1.3 dial via the
    // registered data dir; TLS has no half-close, so no shutdown/drain —
    // the node closes when the stream drops.
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("f4pt: connect node rpc {addr}: {e}"));
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok();
    stream
        .write_all(request.as_bytes())
        .expect("f4pt: write rpc request");
    stream.write_all(b"\n").expect("f4pt: write rpc newline");
    stream.flush().expect("f4pt: flush rpc request");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("f4pt: read rpc response from {addr}: {e}"));
    let line = line.trim();
    if line.is_empty() {
        panic!("f4pt: empty rpc response from {addr} for {request}");
    }
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("f4pt: bad rpc json from {addr} for {request}: {e} ({line})"))
}

fn tip_of(addr: &str) -> (u64, String) {
    let resp = rpc_call(addr, r#"{"tip":null}"#);
    let tip = resp
        .get("tip")
        .unwrap_or_else(|| panic!("f4pt: rpc {addr} returned no tip field: {resp}"));
    let height = tip
        .get("height")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("f4pt: rpc {addr} tip has no height: {resp}"));
    let hash = tip
        .get("hash")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("f4pt: rpc {addr} tip has no hash: {resp}"))
        .to_string();
    (height, hash)
}

fn wait_tip_height(addr: &str, height: u64, cap_secs: u64) -> (u64, String) {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        let tip = tip_of(addr);
        if tip.0 == height {
            return tip;
        }
        if Instant::now() >= deadline {
            panic!(
                "f4pt: tip at {addr} did not reach height {height} within {cap_secs}s (last: {:?})",
                tip_of(addr)
            );
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn pool_ids(addr: &str) -> Vec<String> {
    let resp = rpc_call(addr, r#"{"pool":null}"#);
    let pool = resp
        .get("pool")
        .unwrap_or_else(|| panic!("f4pt: rpc {addr} returned no pool field: {resp}"));
    pool["ids"]
        .as_array()
        .unwrap_or_else(|| panic!("f4pt: pool has no ids array: {pool}"))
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
                "f4pt: pool at {addr} never became {want_sorted:?} within {cap_secs}s (last: {ids:?})"
            );
        }
        thread::sleep(Duration::from_millis(300));
    }
}

// ---------------- block + tx construction ----------------

fn miner_addr(fill: u8) -> [u8; 33] {
    let mut a = [fill; 33];
    a[0] = 0x01;
    a
}

/// Build an empty v0.3 block for `height` on top of `prev_hex` (heights < 30
/// so bits stays START_BITS under TN_TEST_SKIP_GPU=1).
fn build_empty_face(height: u64, prev_hex: &str, ts: u64) -> String {
    let prev_bytes = hex_to_bytes(prev_hex).expect("f4pt: parse prev hash hex");
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&prev_bytes);
    let params = AssembleParams {
        height,
        prev,
        ts,
        bits: START_BITS as u8,
        miner: miner_addr(0xC7),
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
    let mut block = assemble_block(&params, &body).expect("f4pt: assemble empty v0.3 block");
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("f4pt: seed");
    let wire = encode_block_v03(&block).expect("f4pt: encode v0.3 block wire");
    to_hex(&wire)
}

fn submit_hit(addr: &str, face: &str) -> Value {
    rpc_call(addr, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#))
}

/// Build and properly sign one v0.3 send tx from a fresh deterministic key.
/// The fee floor refuses fee=0 txs, so the tx stamps the exact
/// charge off the h=1 schedule face before signing. The schedule DECAYS while
/// underweight, so the h=1 face clears every floor this drill's tips (2..=4)
/// produce; the txs only ever ride pools, the overpay never meets a block.
fn signed_send(seed_byte: u8, nonce: u64) -> (TxV03, String, String) {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&[seed_byte; 8]);
    let (sk, pk) = keys::keypair_from_seed(&seed);
    let mut t = TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from: addr_bytes_of_pk(&pk),
        nonce,
        fee: 0,
        to: miner_addr(0xB7),
        amount: 1_000,
        ops: vec![],
        gov: None,
        first_pk: Some(pk.clone()),
        sig: Vec::new(),
        challenge: None,
    };
    t.fee = common::fee_for(tnet_core::v03::FEE_BASE_INITIAL, &t);
    let msg = tx_sign_msg(&t).expect("f4pt: tx sign msg");
    t.sig = keys::sign_checked(&sk, &pk, &msg).expect("f4pt: sign tx");
    let face_hex = to_hex(&encode_tx_v03(&t).expect("f4pt: encode tx"));
    let id_hex = to_hex(&tx_id_v03(&t).expect("f4pt: tx id"));
    (t, face_hex, id_hex)
}

// ---------------- the drill ----------------

#[test]
fn f4_partition_follower_cut_ordering_unaffected_rejoin_catches_up() {
    let _fleet = common::FleetLock::acquire("f4_partition");
    let mut kids = Kids::new();

    // ---- phase 1: ordering + follower up and connected ----
    // `:0` + learn from the listening lines. The follower's
    // --peer is the ordering's LEARNED gossip address; spawn order makes
    // the handoff exact (no reserve->drop->spawn window anywhere).
    let dir_o = unique_temp_dir("ordering");
    let dir_f = unique_temp_dir("follower");
    let io = kids.spawn("ordering", &dir_o, "127.0.0.1:0", Some("127.0.0.1:0"), None, None, "ordering");
    let rpc_o = common::wait_listening_port(
        &kids.nodes[io].stdout_path,
        "node rpc listening on ",
        &dir_o.join("ordering-stderr.log"),
    );
    let gossip_o = common::wait_listening_port(
        &kids.nodes[io].stdout_path,
        "gossip listening on ",
        &dir_o.join("ordering-stderr.log"),
    );
    // TLS-only rpc face (mainnet identity): pin each node's data dir under
    // the rpc address the drill dials (the ordering's gossip is consumed by
    // the follower process itself, not by test code)
    common::node_tls::register(&dir_o, &[&rpc_o]);
    // the follower's outbound gossip dial is fail-closed without a pin on
    // the mainnet identity — carry the ordering's fingerprint
    let pin_o = ordering_pin(&kids.nodes[io].stdout_path, &dir_o.join("ordering-stderr.log"));
    let pin_arg = format!("ordering={pin_o}");
    let ifol = kids.spawn("follower", &dir_f, "127.0.0.1:0", None, Some(&gossip_o), Some(&pin_arg), "follower");
    let rpc_f = common::wait_listening_port(
        &kids.nodes[ifol].stdout_path,
        "node rpc listening on ",
        &dir_f.join("follower-stderr.log"),
    );
    common::node_tls::register(&dir_f, &[&rpc_f]);
    // the fan writer must exist on the ordering before any relayed traffic
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if kids.stdout_of(io).contains("connected role=") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "f4pt: ordering never registered the follower connection; stdout:\n{}",
            kids.stdout_of(io)
        );
        thread::sleep(Duration::from_millis(200));
    }
    println!("f4pt: phase 1 ordering ({rpc_o}) + follower ({rpc_f}) connected");

    // ---- phase 2: sync two blocks, then baseline relay of tx1 ----
    let base_ts = now_unix();
    let (h0, prev_hex) = tip_of(&rpc_o);
    assert_eq!(h0, 0, "f4pt: ordering must start at height 0");
    let face1 = build_empty_face(1, &prev_hex, base_ts + 1);
    assert_eq!(
        submit_hit(&rpc_o, &face1)["hitr"]["ok"].as_bool(),
        Some(true),
        "f4pt: hit h1"
    );
    let tip1 = wait_tip_height(&rpc_o, 1, 10);
    let face2 = build_empty_face(2, &tip1.1, base_ts + 2);
    assert_eq!(
        submit_hit(&rpc_o, &face2)["hitr"]["ok"].as_bool(),
        Some(true),
        "f4pt: hit h2"
    );
    let tip2 = wait_tip_height(&rpc_o, 2, 10);

    let (_t1, face_tx1, id1) = signed_send(0xA1, 0);
    assert_eq!(
        rpc_call(&rpc_o, &format!(r#"{{"submit":{{"tx":"{face_tx1}"}}}}"#))["ok"]
            .as_bool(),
        Some(true),
        "f4pt: tx1 must pool on the ordering"
    );
    // baseline: the relay path works BEFORE the cut — tx1 reaches the follower
    wait_pool_ids(&rpc_f, &[&id1], 30);
    let f_synced = {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if tip_of(&rpc_f) == tip2 {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(300));
        }
    };
    assert!(
        f_synced,
        "f4pt: follower never synced to the ordering tip at h2 (O={:?} F={:?})",
        tip_of(&rpc_o),
        tip_of(&rpc_f)
    );
    println!("f4pt: phase 2 synced at h2; tx1 relayed to both pools");

    // ---- phase 3: PARTITION — the follower is cut away (process killed; its
    // uplink socket dies with it, the same observable a network cut gives) --
    kill_and_reap(&mut kids, ifol, "follower");
    wait_rpc_down(&rpc_f);
    println!("f4pt: phase 3 partition: follower down (rpc {rpc_f} refuses)");

    // ---- phase 4: during the partition the ordering must keep serving ----
    let (_t2, face_tx2, id2) = signed_send(0xA2, 0);
    let sub2 = rpc_call(&rpc_o, &format!(r#"{{"submit":{{"tx":"{face_tx2}"}}}}"#));
    assert_eq!(
        sub2["ok"].as_bool(),
        Some(true),
        "f4pt: tx2 must pool on the ordering DURING the partition: {sub2}"
    );
    let face3 = build_empty_face(3, &tip2.1, base_ts + 3);
    assert_eq!(
        submit_hit(&rpc_o, &face3)["hitr"]["ok"].as_bool(),
        Some(true),
        "f4pt: the ordering must keep accepting blocks while its only fan is dead"
    );
    let tip3 = wait_tip_height(&rpc_o, 3, 10);
    let face4 = build_empty_face(4, &tip3.1, base_ts + 4);
    assert_eq!(
        submit_hit(&rpc_o, &face4)["hitr"]["ok"].as_bool(),
        Some(true),
        "f4pt: hit h4 during partition"
    );
    let tip4 = wait_tip_height(&rpc_o, 4, 10);
    wait_pool_ids(&rpc_o, &[&id1, &id2], 10);
    println!(
        "f4pt: phase 4 ordering unaffected during partition: tip={} pool={{tx1,tx2}}",
        tip4.0
    );

    // ---- phase 5: REJOIN — respawn the follower from its own data dir ----
    let ifol2 = kids.spawn("follower", &dir_f, "127.0.0.1:0", None, Some(&gossip_o), Some(&pin_arg), "follower-rejoin");
    let rpc_f2 = common::wait_listening_port(
        &kids.nodes[ifol2].stdout_path,
        "node rpc listening on ",
        &dir_f.join("follower-rejoin-stderr.log"),
    );
    common::node_tls::register(&dir_f, &[&rpc_f2]);
    let f_out = fs::read_to_string(&kids.nodes[ifol2].stdout_path).unwrap_or_default();
    assert!(
        f_out.contains("genesis ledger replay: 2 blocks ok (tip=2)"),
        "f4pt: the rejoined follower must replay its own 2-block ledger; stdout:\n{f_out}"
    );
    // WAL replay restores tx1 (it was fsynced there on admission)
    let f_out2 = fs::read_to_string(&kids.nodes[ifol2].stdout_path).unwrap_or_default();
    assert!(
        f_out2.contains("mempool WAL: 1 line(s) replayed, 1 tx(s) live, 0 skipped"),
        "f4pt: the rejoined follower must restore tx1 from its WAL; stdout:\n{f_out2}"
    );
    // backfill h3+h4 from the LIVE ordering (no process on either side restarted)
    let f_tip = wait_tip_height(&rpc_f2, 4, 60);
    assert_eq!(f_tip.1, tip4.1, "f4pt: the rejoined follower must hold the ordering tip hash");
    println!("f4pt: phase 5 follower rejoined and backfilled to h4");

    // ---- phase 6: relays resume — tx3 reaches the rejoined follower ----
    let (_t3, face_tx3, id3) = signed_send(0xA3, 0);
    assert_eq!(
        rpc_call(&rpc_o, &format!(r#"{{"submit":{{"tx":"{face_tx3}"}}}}"#))["ok"]
            .as_bool(),
        Some(true),
        "f4pt: tx3 must pool on the ordering after the rejoin"
    );
    wait_pool_ids(&rpc_f2, &[&id1, &id3], 30);
    println!("f4pt: phase 6 relay resumed: tx3 reached the rejoined follower");

    // ---- phase 7: measured semantics — the pools legitimately differ ----
    // tx2 was pooled on the ordering DURING the partition; MSG_TXS is a push
    // on insert and there is no mempool catch-up on connect, so the rejoined
    // follower never receives it. Ordering={tx1,tx2,tx3}, follower={tx1,tx3}.
    let o_ids = wait_pool_ids(&rpc_o, &[&id1, &id2, &id3], 10);
    let f_ids = pool_ids(&rpc_f2);
    let mut f_sorted = f_ids.clone();
    f_sorted.sort();
    let mut f_expected = vec![id1.clone(), id3.clone()];
    f_expected.sort();
    assert_eq!(
        f_sorted, f_expected,
        "f4pt: the follower pool must hold exactly its WAL-restored tx1 + the post-rejoin tx3 (tx2 has no catch-up path): {f_ids:?}"
    );
    assert_eq!(o_ids.len(), 3, "f4pt: ordering pool holds all three txs");
    assert_ne!(
        f_sorted.len(),
        o_ids.len(),
        "f4pt: the pools must legitimately differ (tx2 stranded on the ordering)"
    );
    let final_f = tip_of(&rpc_f2);
    assert_eq!(final_f, tip4, "f4pt: both tips equal at height 4");

    kill_and_reap(&mut kids, io, "ordering");
    kill_and_reap(&mut kids, ifol2, "follower-rejoin");
    fs::remove_dir_all(&dir_o).ok();
    fs::remove_dir_all(&dir_f).ok();
    println!("f4pt: drill complete");
}
