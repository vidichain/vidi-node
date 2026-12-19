// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! E2E soak drill: the full fleet lifecycle in ONE hermetic
//! choreography — the last local rehearsal before the next deployment window.
//! One ordering node + one fast-sync replica, real processes, real wire,
//! `TN_TEST_SKIP_GPU=1`, ephemeral ports only, no live chain touched.
//!
//! Choreography (every phase asserts before the next begins):
//!
//!   phase 1 — ordering mines h=1..=32 from live templates (M's income is all
//!             escrow: balance 0, one escrow entry per mined height).
//!   phase 2 — seal surface: M's aggregation seal over [1..=32] (== the
//!             `SEAL_RUN_MAX` run) rides the h=33 template, the block is
//!             ACCEPTED, and the escrow release is asserted account-atom by
//!             account-atom (fc7/tx_template construction, nothing hand-made).
//!   phase 3 — tx surface: M's exact-integer SEND (wallet semantics: u64
//!             atoms, zero fee) enters through {"submit"}, the h=34 template
//!             pins it as the byte-exact prefix face, the block carries it,
//!             and inclusion + conservation are asserted (sender debit ==
//!             recipient credit, nonce 0->1, mempool drains). Then 35..=50
//!             plain — the h=50 checkpoint crosses `STATE_ROOT_EVERY=50`
//!             (non-null template root) and the snapshot is served LIVE at the
//!             checkpoint tip — then 51..=52 plain (the drill's h>=51 floor).
//!   phase 4 — snapshot/catch-up: the ordering re-serves the h=50 snapshot on
//!             the replay path (byte-identical to the live serve); a second
//!             node installs it on an EMPTY chain ({snapshot_apply}), re-serves
//!             the envelope byte-identically (cross-process state equality at
//!             the checkpoint), then restarts as a follower and BLKS-catches-up
//!             over gossip to the ordering tip — heights AND hash equal.
//!   phase 5 — stop/restart: two more txs are pooled (never in a block), the
//!             ordering is killed, its ports are confirmed released, and it
//!             respawns on the SAME data dir + SAME addresses (fc6 same-port
//!             contract). The restart must replay the ledger exactly
//!             (`... blocks ok (tip=52)`), restore the pool from the mempool
//!             WAL (`4 line(s) replayed, 2 tx(s) live, 0 skipped`), and sit at
//!             the pre-kill tip hash — zero silent loss, nothing applied twice.
//!   phase 6 — re-follow + WAL flush: the replica (whose uplink died with the
//!             kill) reconnects and follows the ordering again; the flushed
//!             h=53 block pins the RESTORED pool's txs byte-exactly, proving
//!             the recovered pool is the pre-kill pool, usable post-restart.
//!   phase 7 — soak top-up loop: mine 54..=100 with two more txs sprinkled in
//!             (h=70, h=90); the replica follows every block; h=100 is the
//!             closing checkpoint (non-null template root).
//!   phase 8 — final ledger: cross-process state equality at h=100 (snapshot
//!             roots identical on both nodes AND equal to the h=100 template
//!             root; the replica correctly refuses to serve the pre-snapshot
//!             h=50 rows), and the full conservation ledger off the RPC
//!             surface: every minted miner-share atom reconciled as
//!             released + outstanding + burned (the state module's escrow
//!             identity), the 70/30/0 split pinned (minted == miner share +
//!             stake share, no third sink), recipient balances exact, and
//!             the account state byte-identical across both processes.
//!
//! KNOWN EXCLUSION (measured 2026-11-19): the caught-up tail
//! [51..=tip] must stay SEAL-FREE. A seal riding a tail block FAILS the
//! replica's catch-up replay fail-closed — with the snapshot at h=50 and a
//! seal over [1..=32] riding h=53, the replica died at startup with
//!   "gossip: catch-up replay failed at h=53: seal replay failed: seal
//!    rejected: seal count mismatch: claimed 32 but chain shows 0 blocks by
//!    this miner in range — restart reinstalls the marker state and
//!    re-catches-up (fail-closed)"
//! because seal validation counts the miner's blocks in the covered range
//! from HELD rows, and a fast-sync replica holds none below the snapshot.
//! Safe (no wrong state ever installs) but fatal for the replica: until this
//! is closed, a deployment with fast-sync peers must not mine seals across a
//! snapshot boundary. The drill therefore releases the seal at h=33, BEFORE
//! the snapshot height, matching the relay_catchup/snapshot_sync fleet
//! convention.
//!
//! Determinism: ts = prev_ts + 1 from 0, every identity from a fixed seed,
//! no randomness — two runs of this file must produce identical block hashes
//! and identical ledger numbers (that is the stability evidence the batch
//! ships with).

mod common;

use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::keys;
use tnet_core::tx;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, block_hash_v03, coinbase_for, decode_tx_v03,
    encode_block_v03, encode_seal_v03, encode_tx_v03, genesis_anchor, merkle_root, pow_seed_v03,
    reward_at, seal_leaf, sign_seal, tx_id_v03, tx_sign_msg, AssembleParams, BodyV03, SealV03,
    TxV03, TX_KIND_SEND,
};

/// Exact-integer SEND amounts (wallet accounting: u64 atoms, no floats anywhere).
const A1: u64 = 1_000_000;
const A2: u64 = 2_500_000;
const A3: u64 = 750_000;
const A4: u64 = 4_000_000;
const A5: u64 = 1_250_000;

/// The seal run mined before release: exactly the SEAL_RUN_MAX=32 run [1..=32],
/// released by the block at h=33 (carrying height strictly above the range).
const SEAL_LAST: u64 = 32;
/// tx1 rides this block (the first height after the seal release funds M).
const TX1_H: u64 = 34;
/// The snapshot/checkpoint height (STATE_ROOT_EVERY=50).
const SNAPSHOT_H: u64 = 50;
/// The ordering tip when the replica joins (h>=51 floor: past the checkpoint).
const JOIN_H: u64 = 52;
/// The post-restart block that flushes the WAL-restored pool.
const FLUSH_H: u64 = 53;
/// The closing checkpoint of the soak.
const FINAL_H: u64 = 100;

// ---------------- node process handling (kill on every exit path) ----------------

struct NodeProc {
    child: Child,
}

/// Owns the spawned node; Drop kills and reaps it, so a panic mid-test cannot
/// leak a vidid-genesis exe (which would lock the target binary on Windows).
struct Kid {
    node: Option<NodeProc>,
}

impl Kid {
    fn new() -> Kid {
        Kid { node: None }
    }

    /// Spawn one vidid-genesis process with redirected logs `<tag>-stdout.log`
    /// / `<tag>-stderr.log` inside the data dir (distinct tags per spawn keep
    /// same-dir restarts' logs apart). Returns both log paths. The rpc
    /// address stays a parameter because the phase-5 restart is a SAME-PORT
    /// restart (fc8 class): it must rebind the LEARNED pair, not a fresh
    /// `:0` — ordinary spawns pass "127.0.0.1:0". `pin` carries the peer's
    /// cert fingerprint (`--pin <host>=<sha16>`) for follower spawns: the
    /// mainnet identity boots the gossip plane TLS-only and a node refuses
    /// to dial an unpinned peer (fail-closed).
    fn spawn(
        &mut self,
        mode: &str,
        data_dir: &Path,
        rpc: &str,
        gossip: Option<&str>,
        peer: Option<&str>,
        pin: Option<&str>,
        tag: &str,
    ) -> (PathBuf, PathBuf) {
        let stdout_path = data_dir.join(format!("{tag}-stdout.log"));
        let stderr_path = data_dir.join(format!("{tag}-stderr.log"));
        let out_file = std::fs::File::create(&stdout_path)
            .unwrap_or_else(|e| panic!("create stdout log {:?}: {}", stdout_path, e));
        let err_file = std::fs::File::create(&stderr_path)
            .unwrap_or_else(|e| panic!("create stderr log {:?}: {}", stderr_path, e));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode").arg(mode).arg("--data").arg(data_dir);
        if let Some(g) = gossip {
            cmd.arg("--gossip").arg(g);
        } else {
            // a node without --gossip would bind the
            // hardcoded 127.0.0.1:9212 default, and two coexisting nodes race
            // it — the loser now exits 2 (fail-fast listeners).
            // the no-consumer case rides `:0` directly.
            cmd.arg("--gossip").arg("127.0.0.1:0");
        }
        if let Some(p) = peer {
            cmd.arg("--peer").arg(p);
        }
        if let Some(pin) = pin {
            cmd.arg("--pin").arg(pin);
        }
        cmd.arg("--rpc").arg(rpc);
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn vidid-genesis (mode {mode}, tag {tag}): {e}"));
        self.node = Some(NodeProc { child });
        (stdout_path, stderr_path)
    }

    fn kill(&mut self) {
        if let Some(mut n) = self.node.take() {
            let _ = n.child.kill();
            let _ = n.child.wait();
        }
    }
}

impl Drop for Kid {
    fn drop(&mut self) {
        self.kill();
    }
}

// ---------------- rpc helpers ----------------

/// One JSON-line rpc call: connect, write one line, read one line back.
fn rpc_raw(addr: &str, request: &str) -> Value {
    // TLS-only rpc face (mainnet identity): pinned TLS 1.3 dial through the
    // registered data dir. TLS has no half-close — no shutdown(Write) and no
    // drain-to-EOF dance; the node closes when the stream drops.
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc: {e}"));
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
        .unwrap_or_else(|e| panic!("read rpc response for {request}: {e}"));
    let line = line.trim();
    if line.is_empty() {
        panic!("empty rpc response for {request}");
    }
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("bad rpc json for {request}: {e} ({line})"))
}

/// Block until the address stops accepting TLS connections (fc6 same-port
/// respawn contract: the OS must have released the port before the rebind).
/// The probe is a pinned TLS dial, not a bare TcpStream::connect: on the
/// TLS-only mainnet identity a plaintext connect SUCCEEDS at the TCP level
/// against a live listener, so only the handshake outcome says "serving".
fn wait_port_closed(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if common::node_tls::dial(addr).is_err() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("{addr} still accepting 10s after the child was killed");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn u64_field(v: &Value, key: &str, ctx: &str) -> u64 {
    v.get(key)
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("{ctx}: field {key:?} missing or not u64 in {v}"))
}

/// `{"tip":null}` -> (height, hash hex); answered at every height including 0.
fn tip_of(addr: &str) -> (u64, String) {
    let v = rpc_raw(addr, r#"{"tip":null}"#);
    let tip = v
        .get("tip")
        .cloned()
        .unwrap_or_else(|| panic!("tip response missing tip object: {v}"));
    (
        u64_field(&tip, "height", "tip"),
        tip.get("hash")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("tip missing hash: {tip}"))
            .to_string(),
    )
}

/// Poll until the node's tip reaches `want_h`; returns the tip hash.
fn wait_tip(addr: &str, want_h: u64, cap_secs: u64, label: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        let (h, hash) = tip_of(addr);
        if h >= want_h {
            return hash;
        }
        if Instant::now() >= deadline {
            panic!("{label}: tip stuck at {h}, wanted {want_h} within {cap_secs}s");
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn acct_obj(addr: &str, a_hex: &str) -> Value {
    rpc_raw(addr, &format!(r#"{{"acct":{{"a":"{a_hex}"}}}}"#))
        .get("acct")
        .cloned()
        .unwrap_or_else(|| panic!("acct response missing acct object"))
}

fn pool_obj(addr: &str) -> Value {
    rpc_raw(addr, r#"{"pool":null}"#)
        .get("pool")
        .cloned()
        .unwrap_or_else(|| panic!("pool response missing pool object"))
}

/// Poll a log file until it contains `needle`; returns the full content.
fn wait_file_contains(path: &Path, needle: &str, cap_secs: u64) -> String {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        if let Ok(content) = std::fs::read_to_string(path) {
            if content.contains(needle) {
                return content;
            }
        }
        if Instant::now() >= deadline {
            let content = std::fs::read_to_string(path).unwrap_or_default();
            panic!(
                "file {} did not contain {needle:?} within {cap_secs}s; content:\n{content}",
                path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

// ---------------- hex / identity helpers ----------------

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).unwrap_or_else(|e| panic!("bad hex32 {s}: {e}"));
    <[u8; 32]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("hex32 not 32B: {s}"))
}

/// sha256[:16] of a node's tls-cert.der — the value a `--pin` consumer pins
/// (the mainnet identity boots the gossip plane TLS-only and a node refuses
/// to dial an unpinned peer, fail-closed).
fn peer_pin_of(dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    let cert = std::fs::read(dir.join("tls-cert.der")).expect("peer tls-cert.der");
    format!("{:x}", Sha256::digest(&cert))[..16].to_string()
}

/// A syntactically valid address (ver byte 0x01 + filler); no keys behind it.
fn synth_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = tag;
    }
    a
}

// ---------------- tx / seal / block construction (honest miner flow) ----------------

/// Exact-integer signed SEND. `landing_h` stamps the fee for that height's
/// schedule demand BEFORE signing — the fee is preimage input (the
/// legacy era stamps 0). The wallet accounting is u64 atoms — nothing here
/// goes near a float.
fn signed_send(
    sk: &[u8],
    pk: &[u8],
    nonce: u64,
    to: [u8; 33],
    amount: u64,
    first: bool,
    landing_h: u64,
) -> TxV03 {
    let mut t = TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from: addr_bytes_of_pk(pk),
        nonce,
        fee: 0,
        to,
        amount,
        ops: vec![],
        gov: None,
        first_pk: if first { Some(pk.to_vec()) } else { None },
        sig: Vec::new(),
        challenge: None,
    };
    common::stamp_drill_fee(landing_h, &mut t);
    let msg = tx_sign_msg(&t).expect("tx sign msg");
    t.sig = keys::sign_checked(sk, pk, &msg).expect("sign tx");
    t
}

/// {"submit"} entry: the tx face must pool, and the echoed tx_id must be the
/// locally computed one. Returns the tx_id hex.
fn submit_tx_ok(addr: &str, t: &TxV03, label: &str) -> String {
    let face = encode_tx_v03(t).expect("encode tx");
    let id = tx_id_v03(t).expect("tx id");
    let resp = rpc_raw(addr, &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&face)));
    assert_eq!(
        resp.get("ok").and_then(Value::as_bool),
        Some(true),
        "{label}: submit must pool the tx (response: {resp})"
    );
    assert_eq!(
        resp.get("tx_id").and_then(Value::as_str),
        Some(to_hex(&id).as_str()),
        "{label}: the echoed tx_id must be the locally computed one"
    );
    to_hex(&id)
}

/// {"template"} request with the miner identity + optional seal wire hexes.
fn template_call(addr: &str, miner_hex: &str, seals_hex: &[&str]) -> Value {
    let mut parts: Vec<String> = vec![format!(r#""miner":"{miner_hex}""#)];
    if !seals_hex.is_empty() {
        let list: Vec<String> = seals_hex.iter().map(|s| format!(r#""{s}""#)).collect();
        parts.push(format!(r#""seals":[{}]"#, list.join(",")));
    }
    let resp = rpc_raw(addr, &format!(r#"{{"template":{{{}}}}}"#, parts.join(",")));
    resp.get("template")
        .cloned()
        .unwrap_or_else(|| panic!("template response missing template object (err?): {resp}"))
}

/// Assemble a block exactly the way a miner would from the template: template
/// fields verbatim (miner echo, retargeted bits, checkpoint root included),
/// body = the pinned tx prefix + the caller's seals, unit zeroed then seed
/// recomputed (honest envelope binding, accepted under TN_TEST_SKIP_GPU=1).
fn template_to_face(
    tpl: &Value,
    txs: Vec<TxV03>,
    seals: Vec<SealV03>,
    ts: u64,
) -> (String, [u8; 32]) {
    let height = u64_field(tpl, "height", "template");
    let prev = hex32(
        tpl.get("prev")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("template prev missing")),
    );
    let bits = u64_field(tpl, "bits", "template") as u8;
    let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    let miner_hex = tpl
        .get("miner")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("template miner echo missing"));
    let miner: [u8; 33] = tx::hex_to_bytes(miner_hex)
        .expect("miner hex")
        .try_into()
        .expect("miner 33B");
    // the template carries the schedule's demand and the
    // header's fee_burned claim — echo both into the assembled header
    let base_fee = tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0);
    let fee_burned = tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0);
    let params = AssembleParams {
        height,
        prev,
        ts,
        bits,
        miner,
        state_root,
        base_fee,
        fee_burned,
    };
    let mut block = assemble_block(
        &params,
        &BodyV03 { service_vouches: vec![],
            txs,
            seals,
            vouches: vec![],
            seal_votes: vec![],
        },
    )
    .unwrap_or_else(|e| panic!("assemble template block h{height}: {e}"));
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let hash = block_hash_v03(&block).expect("block hash");
    let face = encode_block_v03(&block).expect("encode block");
    (to_hex(&face), hash)
}

/// One template -> assemble -> hit cycle, the honest miner flow end to end:
/// the template's pinned tx prefix is asserted BYTE-EXACT against
/// `expect_txs` (what was submitted is what the block carries, in mempool
/// order), the checkpoint rule pins state_root null-ness per height, and the
/// seal echo is the byte-exact wire face. Returns (block hash, checkpoint
/// root when this height carries one).
#[allow(clippy::too_many_arguments)]
fn mine_from_template(
    addr: &str,
    miner_hex: &str,
    height: u64,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    seals: Vec<SealV03>,
    expect_txs: &[String],
    label: &str,
) -> ([u8; 32], Option<[u8; 32]>) {
    let seal_wires: Vec<String> = seals.iter().map(seal_wire_hex).collect();
    let seal_refs: Vec<&str> = seal_wires.iter().map(|s| s.as_str()).collect();
    let tpl = template_call(addr, miner_hex, &seal_refs);
    assert_eq!(
        tpl.get("height").and_then(Value::as_u64),
        Some(height),
        "{label}: template height must be tip+1 ({tpl})"
    );
    assert_eq!(
        tpl.get("prev").and_then(Value::as_str),
        Some(to_hex(prev).as_str()),
        "{label}: template prev must be the tip hash"
    );
    assert_eq!(
        tpl.get("prev_ts").and_then(Value::as_u64),
        Some(*prev_ts),
        "{label}: template prev_ts must be the last block ts"
    );
    let root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    if height.is_multiple_of(50) {
        assert!(
            root.is_some(),
            "{label}: h={height} is a checkpoint: state_root must be present ({tpl})"
        );
    } else {
        assert!(
            root.is_none(),
            "{label}: h={height} is no checkpoint: state_root must be null ({tpl})"
        );
    }
    let echo: Vec<String> = tpl
        .get("seals_echo")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
        .unwrap_or_else(|| panic!("{label}: seals_echo missing ({tpl})"));
    assert_eq!(
        echo, seal_wires,
        "{label}: seals_echo must be the byte-exact faces of the input seals"
    );
    let tpl_txs: Vec<String> = tpl
        .get("txs")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
        .unwrap_or_else(|| panic!("{label}: template txs missing ({tpl})"));
    assert_eq!(
        tpl_txs.len(),
        expect_txs.len(),
        "{label}: pinned prefix length (template {:?}, want {:?})",
        tpl_txs,
        expect_txs
    );
    for (i, got) in tpl_txs.iter().enumerate() {
        assert_eq!(
            got, &expect_txs[i],
            "{label}: pinned prefix [{i}] must be the byte-exact submitted wire face"
        );
    }
    let body_txs: Vec<TxV03> = tpl_txs
        .iter()
        .map(|h| {
            decode_tx_v03(&tx::hex_to_bytes(h).expect("tx hex")).expect("template tx decode")
        })
        .collect();
    let ts = *prev_ts + 1;
    let (face, hash) = template_to_face(&tpl, body_txs, seals, ts);
    let hit = rpc_raw(addr, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(true),
        "{label}: h={height} block must be accepted (response: {hit})"
    );
    assert_eq!(
        hit.pointer("/hitr/hash").and_then(Value::as_str),
        Some(to_hex(&hash).as_str()),
        "{label}: hitr hash must echo the locally computed hash"
    );
    assert_eq!(
        hit.pointer("/hitr/height").and_then(Value::as_u64),
        Some(height),
        "{label}: hitr height must echo the accepted height"
    );
    *prev = hash;
    *prev_ts = ts;
    (hash, root)
}

fn seal_wire_hex(s: &SealV03) -> String {
    to_hex(&encode_seal_v03(s).expect("encode seal"))
}

/// fc7/tx_template-style seal: leaves = seal_leaf(h, header_hash) per covered
/// height, root = merkle_root, inline pk (carries_pk), signed by the miner.
fn make_seal(
    sk: &[u8],
    pk: &[u8],
    miner: &[u8; 33],
    hashes: &BTreeMap<u64, [u8; 32]>,
) -> SealV03 {
    let first = *hashes.keys().next().expect("non-empty seal range");
    let last = *hashes.keys().next_back().expect("non-empty seal range");
    let count = hashes.len() as u32;
    let leaves: Vec<[u8; 32]> = hashes
        .iter()
        .map(|(h, hash)| seal_leaf(*h, hash))
        .collect();
    let mut seal = SealV03 {
        carries_pk: true,
        miner: *miner,
        first_height: first,
        last_height: last,
        count,
        block_root: merkle_root(&leaves),
        pk: Some(pk.to_vec()),
        sig: Vec::new(),
    };
    sign_seal(sk, pk, &mut seal).expect("seal signs");
    seal
}

// ---------------- the drill ----------------

#[test]
fn e2e_soak_drill_full_fleet() {
    let t0 = Instant::now();
    let _lock = common::FleetLock::acquire("e2e_soak_drill_full_fleet");

    // ---- phase 0: identities, ports, dirs ----
    // M: one real ML-DSA-87 keypair — miner of every block AND the only tx
    // sender (its income funds the sends). Recipients are synthetic addresses.
    let seed_m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(7));
    let (m_sk, m_pk) = keys::keypair_from_seed(&seed_m);
    let m_addr = addr_bytes_of_pk(&m_pk);
    let miner_hex = to_hex(&m_addr);
    let r1 = synth_addr(0xA1);
    let r2 = synth_addr(0xB2);
    let r1_hex = to_hex(&r1);
    let r2_hex = to_hex(&r2);

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("e2esoak_{}_{}", std::process::id(), uniq));
    std::fs::create_dir_all(&base).expect("temp base dir");
    let dir_ord = base.join("ordering");
    let dir_rep = base.join("replica");
    std::fs::create_dir_all(&dir_ord).expect("ordering data dir");
    std::fs::create_dir_all(&dir_rep).expect("replica data dir");

    // the ordering rides `:0` on both ports and BOTH
    // addresses are learned off its own listening lines (bind precedes the
    // print — the learn IS the readiness). the learned pair has two real
    // consumers below: rep-follow's --peer, and the phase-5 same-port
    // restart.
    let anchor = genesis_anchor().expect("genesis anchor");
    let mut prev: [u8; 32] = anchor;
    let mut prev_ts: u64 = 0;
    let mut hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    let mut sr50: Option<[u8; 32]> = None;
    let mut sr100: Option<[u8; 32]> = None;

    // ---- phase 1: ordering up, mine h=1..=32 (the seal's full run) ----
    let mut ord = Kid::new();
    let (ord_out, ord_err) = ord.spawn(
        "ordering",
        &dir_ord,
        "127.0.0.1:0",
        Some("127.0.0.1:0"),
        None,
        None,
        "ord-1",
    );
    let rpc_a = common::wait_listening_port(&ord_out, "node rpc listening on ", &ord_err);
    let gossip_a = common::wait_listening_port(&ord_out, "gossip listening on ", &ord_err);
    // TLS-only faces: pin the ordering's data dir under both learned ports
    // (rpc is dialed throughout; the gossip port is the replica's peer target
    // and the port-closed probe's subject in phase 5)
    common::node_tls::register(&dir_ord, &[&rpc_a, &gossip_a]);
    let ord_pin = format!("vidi-peer={}", peer_pin_of(&dir_ord));
    assert_eq!(
        tip_of(&rpc_a),
        (0, to_hex(&anchor)),
        "fresh ordering must sit at the genesis anchor"
    );
    for h in 1..=SEAL_LAST {
        let (hash, _) = mine_from_template(
            &rpc_a, &miner_hex, h, &mut prev, &mut prev_ts, vec![], &[], "mine",
        );
        hashes.insert(h, hash);
    }
    assert_eq!(
        tip_of(&rpc_a),
        (SEAL_LAST, to_hex(&prev)),
        "ordering tip after phase 1"
    );
    // M's income is all escrow at this point: balance 0, one entry per height.
    let acct_m = acct_obj(&rpc_a, &miner_hex);
    assert_eq!(u64_field(&acct_m, "balance", "acct M (h=32)"), 0);
    assert_eq!(
        u64_field(&acct_m, "escrow", "acct M (h=32)"),
        (1..=SEAL_LAST).map(|h| coinbase_for(h).0).sum::<u64>(),
        "unreleased miner shares must sit in escrow"
    );
    assert_eq!(
        u64_field(&acct_m, "escrow_entries", "acct M (h=32)"),
        SEAL_LAST,
        "one escrow entry per mined height"
    );
    println!(
        "soak: phase 1 ok — ordering at h={SEAL_LAST}, M escrowed 32/32 heights"
    );

    // ---- phase 2: seal surface — release [1..=32] (a full SEAL_RUN_MAX run) ----
    let seal_range: BTreeMap<u64, [u8; 32]> = hashes
        .range(1..=SEAL_LAST)
        .map(|(h, hash)| (*h, *hash))
        .collect();
    let seal = make_seal(&m_sk, &m_pk, &m_addr, &seal_range);
    let seal_h = SEAL_LAST + 1;
    let (h_seal, _) = mine_from_template(
        &rpc_a,
        &miner_hex,
        seal_h,
        &mut prev,
        &mut prev_ts,
        vec![seal],
        &[],
        "seal block",
    );
    hashes.insert(seal_h, h_seal);
    let released_1_32: u64 = (1..=SEAL_LAST).map(|h| coinbase_for(h).0).sum::<u64>();
    let acct_m = acct_obj(&rpc_a, &miner_hex);
    assert_eq!(
        u64_field(&acct_m, "balance", "acct M (post seal)"),
        released_1_32,
        "the seal over [1..=32] must release exactly the miner shares of those heights"
    );
    assert_eq!(
        u64_field(&acct_m, "escrow", "acct M (post seal)"),
        coinbase_for(seal_h).0,
        "escrow must hold exactly the seal block's own fresh coinbase (releases run \
         before the coinbase credit inside the transition)"
    );
    assert_eq!(
        u64_field(&acct_m, "escrow_entries", "acct M (post seal)"),
        1,
        "all 32 covered entries released; one fresh entry at the carrying height"
    );
    println!(
        "soak: phase 2 ok — seal h={seal_h} released {released_1_32} atoms (balance exact, escrow exact)"
    );

    // ---- phase 3: tx surface + mine to the h=50 checkpoint and past it ----
    let tx1 = signed_send(&m_sk, &m_pk, 0, r1, A1, true, TX1_H);
    submit_tx_ok(&rpc_a, &tx1, "tx1");
    assert_eq!(u64_field(&pool_obj(&rpc_a), "size", "pool (tx1)"), 1);
    let tx1_wire = to_hex(&encode_tx_v03(&tx1).expect("tx1 encode"));
    let (h_tx1, _) = mine_from_template(
        &rpc_a,
        &miner_hex,
        TX1_H,
        &mut prev,
        &mut prev_ts,
        vec![],
        std::slice::from_ref(&tx1_wire),
        "tx block",
    );
    hashes.insert(TX1_H, h_tx1);
    assert_eq!(u64_field(&pool_obj(&rpc_a), "size", "pool (post tx1)"), 0);
    assert_eq!(
        u64_field(&acct_obj(&rpc_a, &r1_hex), "balance", "acct R1 (post tx1)"),
        A1,
        "recipient credited the exact integer amount"
    );
    let acct_m = acct_obj(&rpc_a, &miner_hex);
    assert_eq!(
        u64_field(&acct_m, "balance", "acct M (post tx1)"),
        released_1_32 - A1 - tx1.fee,
        "sender debited the exact integer amount plus the stamped fee (0 in the legacy era)"
    );
    assert_eq!(u64_field(&acct_m, "nonce", "acct M (post tx1)"), 1);
    // 35..=50 plain; the h=50 template carries the checkpoint root
    for h in (TX1_H + 1)..=SNAPSHOT_H {
        let (hash, root) = mine_from_template(
            &rpc_a, &miner_hex, h, &mut prev, &mut prev_ts, vec![], &[], "mine",
        );
        hashes.insert(h, hash);
        if h == SNAPSHOT_H {
            sr50 = root;
        }
    }
    let sr50 = sr50.expect("h=50 checkpoint root captured");
    assert_eq!(tip_of(&rpc_a).0, SNAPSHOT_H);
    // LIVE serve at the checkpoint tip
    let snap_live = rpc_raw(&rpc_a, &format!(r#"{{"snapshot":{{"height":{SNAPSHOT_H}}}}}"#));
    assert_eq!(
        snap_live.pointer("/snapshot/ok").and_then(Value::as_bool),
        Some(true),
        "live serve at the checkpoint tip: {snap_live}"
    );
    assert_eq!(
        snap_live
            .pointer("/snapshot/state_root")
            .and_then(Value::as_str),
        Some(to_hex(&sr50).as_str()),
        "served root must be the checkpoint template's root"
    );
    let envelope = snap_live
        .pointer("/snapshot/envelope")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("snapshot missing envelope"))
        .to_string();
    let root50_hex = to_hex(&sr50);
    let anchor50 = snap_live
        .pointer("/snapshot/anchor")
        .cloned()
        .unwrap_or_else(|| panic!("snapshot missing anchor: {snap_live}"));
    assert_eq!(anchor50.get("height").and_then(Value::as_u64), Some(SNAPSHOT_H));
    assert_eq!(
        anchor50.get("hash").and_then(Value::as_str),
        Some(to_hex(hashes.get(&SNAPSHOT_H).expect("h=50 hash")).as_str()),
        "served anchor hash must be the real tracked h=50 header hash"
    );
    // mine 51..=52 plain (the drill floor: tip strictly past the checkpoint)
    for h in (SNAPSHOT_H + 1)..=JOIN_H {
        let (hash, _) = mine_from_template(
            &rpc_a, &miner_hex, h, &mut prev, &mut prev_ts, vec![], &[], "mine",
        );
        hashes.insert(h, hash);
    }
    assert_eq!(
        tip_of(&rpc_a),
        (JOIN_H, to_hex(&prev)),
        "ordering tip after phase 3"
    );
    println!("soak: phase 3 ok — tx1 included at h={TX1_H} (exact atoms both sides), snapshot served live at h=50, mined to h={JOIN_H}");

    // ---- phase 4: snapshot install -> byte-identical serve -> BLKS catch-up ----
    // replay-path serve below the moved tip must be byte-identical to the live serve
    let snap_replay = rpc_raw(&rpc_a, &format!(r#"{{"snapshot":{{"height":{SNAPSHOT_H}}}}}"#));
    assert_eq!(
        snap_replay
            .pointer("/snapshot/envelope")
            .and_then(Value::as_str),
        Some(envelope.as_str()),
        "live serve and replay serve must be byte-identical (canonical encoding)"
    );
    // replica: install on an EMPTY chain, then prove cross-process serve
    // equality at the checkpoint before any tail replay happens.
    // the replica's rpc rides `:0` and is learned; gossip
    // None rides `:0` (no consumer in the install phase)
    let mut rep = Kid::new();
    let (rep_out, rep_err) =
        rep.spawn("ordering", &dir_rep, "127.0.0.1:0", None, None, None, "rep-install");
    let rpc_r = common::wait_listening_port(&rep_out, "node rpc listening on ", &rep_err);
    common::node_tls::register(&dir_rep, &[&rpc_r]);
    let apply_req = format!(
        r#"{{"snapshot_apply":{{"envelope":"{envelope}","root":"{root50_hex}","anchor":{anchor50}}}}}"#
    );
    let applied = rpc_raw(&rpc_r, &apply_req);
    assert_eq!(
        applied
            .pointer("/snapshot_apply/ok")
            .and_then(Value::as_bool),
        Some(true),
        "snapshot_apply must succeed on an empty chain: {applied}"
    );
    assert_eq!(
        applied
            .pointer("/snapshot_apply/height")
            .and_then(Value::as_u64),
        Some(SNAPSHOT_H)
    );
    let resnap = rpc_raw(&rpc_r, &format!(r#"{{"snapshot":{{"height":{SNAPSHOT_H}}}}}"#));
    assert_eq!(
        resnap
            .pointer("/snapshot/envelope")
            .and_then(Value::as_str),
        Some(envelope.as_str()),
        "replica re-serve must be byte-identical to the ordering's serve"
    );
    assert_eq!(
        resnap
            .pointer("/snapshot/state_root")
            .and_then(Value::as_str),
        Some(root50_hex.as_str()),
        "cross-process state equality at the h=50 checkpoint"
    );
    // restart as a follower pinned to the ordering: BLKS catch-up to the tip.
    // second spawn on the same data dir — a fresh `:0` rpc
    // port, learned anew; --peer is the ordering's LEARNED gossip address and
    // --pin its cert fingerprint (TLS-only gossip: a node refuses to dial an
    // unpinned peer).
    rep.kill();
    let (rep_out2, rep_err2) = rep.spawn(
        "follower",
        &dir_rep,
        "127.0.0.1:0",
        None,
        Some(&gossip_a),
        Some(&ord_pin),
        "rep-follow",
    );
    let rpc_r = common::wait_listening_port(&rep_out2, "node rpc listening on ", &rep_err2);
    common::node_tls::register(&dir_rep, &[&rpc_r]);
    let rep_hash = wait_tip(&rpc_r, JOIN_H, 90, "replica BLKS catch-up to the ordering tip");
    assert_eq!(
        rep_hash,
        tip_of(&rpc_a).1,
        "replica must reach the ordering tip (height and hash) through gossip only"
    );
    println!("soak: phase 4 ok — snapshot installed (byte-identical serve), replica caught up to h={JOIN_H}");

    // ---- phase 5: pool 2 txs, kill the ordering, restart on the SAME ports ----
    let tx2 = signed_send(&m_sk, &m_pk, 1, r2, A2, false, FLUSH_H);
    let tx3 = signed_send(&m_sk, &m_pk, 2, r1, A3, false, FLUSH_H);
    let id2 = submit_tx_ok(&rpc_a, &tx2, "tx2");
    let id3 = submit_tx_ok(&rpc_a, &tx3, "tx3");
    let pool = pool_obj(&rpc_a);
    assert_eq!(u64_field(&pool, "size", "pool (pre-kill)"), 2);
    assert_eq!(
        pool.get("ids").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>()),
        Some(vec![id2.clone(), id3.clone()]),
        "pool order must be admission order (tx2 then tx3): {pool}"
    );
    let (pre_h, pre_hash) = tip_of(&rpc_a);
    assert_eq!(pre_h, JOIN_H);
    ord.kill();
    wait_port_closed(&rpc_a);
    wait_port_closed(&gossip_a);
    println!("soak: phase 5 — ordering killed at h={pre_h}, ports released");
    // exception (the fc8/fc6 same-port-restart class): rep-follow
    // is still alive and dials gossip_a, and every later phase keeps using
    // rpc_a — the restart rebinds the SAME learned ports explicitly, it does
    // not take fresh `:0` binds. This is a same-port restart, not a
    // reserve->drop->spawn window (the port was released by the dead
    // process, pinned by wait_port_closed above). The listening-line learn
    // is the restart's readiness gate and is pinned to equal the pair.
    let (ord_out2, ord_err2) =
        ord.spawn("ordering", &dir_ord, &rpc_a, Some(&gossip_a), None, None, "ord-restart");
    let rpc_a2 = common::wait_listening_port(&ord_out2, "node rpc listening on ", &ord_err2);
    assert_eq!(
        rpc_a2, rpc_a,
        "the same-port restart must rebind the learned rpc address"
    );
    // same ports, same data dir: the registration (and the pinned cert) carry
    // over — re-register is a no-op kept for shape symmetry
    common::node_tls::register(&dir_ord, &[&rpc_a, &gossip_a]);
    let gossip_a2 = common::wait_listening_port(&ord_out2, "gossip listening on ", &ord_err2);
    assert_eq!(
        gossip_a2, gossip_a,
        "the same-port restart must rebind the learned gossip address"
    );
    let replay_text = wait_file_contains(&ord_out2, "genesis ledger replay:", 15);
    let replay_line = replay_text
        .lines()
        .find(|l| l.contains("genesis ledger replay:"))
        .expect("replay line present");
    assert!(
        replay_line.contains(&format!("{pre_h} blocks ok (tip={pre_h})")),
        "the restart must replay the ledger exactly to the pre-kill tip: {replay_line}"
    );
    let wal_text = wait_file_contains(&ord_out2, "mempool WAL:", 15);
    assert!(
        wal_text.contains("mempool WAL: 4 line(s) replayed, 2 tx(s) live, 0 skipped"),
        "the WAL must replay add(tx1) del(tx1) add(tx2) add(tx3) to exactly the 2 live txs: {wal_text}"
    );
    assert_eq!(
        tip_of(&rpc_a),
        (pre_h, pre_hash.clone()),
        "tip continuity: same height AND same hash as before the kill (zero silent loss)"
    );
    let pool = pool_obj(&rpc_a);
    assert_eq!(u64_field(&pool, "size", "pool (post-restart)"), 2);
    assert_eq!(
        pool.get("ids").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>()),
        Some(vec![id2, id3]),
        "the restored pool must be exactly the pre-kill pool in order: {pool}"
    );
    assert_eq!(
        u64_field(&acct_obj(&rpc_a, &r2_hex), "balance", "acct R2 (post-restart)"),
        0,
        "a pooled-but-unapplied tx must NOT have applied twice or at all"
    );
    println!("soak: phase 5 ok — restart replayed tip={pre_h}, WAL restored 2/2 txs, tip hash continuous");

    // ---- phase 6: re-follow + flush the restored pool at h=53 ----
    let tx2_wire = to_hex(&encode_tx_v03(&tx2).expect("tx2 encode"));
    let tx3_wire = to_hex(&encode_tx_v03(&tx3).expect("tx3 encode"));
    let (h_flush, _) = mine_from_template(
        &rpc_a,
        &miner_hex,
        FLUSH_H,
        &mut prev,
        &mut prev_ts,
        vec![],
        &[tx2_wire, tx3_wire],
        "WAL flush block",
    );
    hashes.insert(FLUSH_H, h_flush);
    assert_eq!(u64_field(&pool_obj(&rpc_a), "size", "pool (post flush)"), 0);
    assert_eq!(
        u64_field(&acct_obj(&rpc_a, &r2_hex), "balance", "acct R2 (post flush)"),
        A2
    );
    assert_eq!(
        u64_field(&acct_obj(&rpc_a, &r1_hex), "balance", "acct R1 (post flush)"),
        A1 + A3
    );
    assert_eq!(
        u64_field(&acct_obj(&rpc_a, &miner_hex), "nonce", "acct M (post flush)"),
        3
    );
    // the replica's uplink died with the kill: it must reconnect and follow again
    let rep_hash = wait_tip(&rpc_r, FLUSH_H, 120, "replica re-follow after ordering restart");
    assert_eq!(
        rep_hash,
        to_hex(&h_flush),
        "replica must sit exactly on the post-restart block"
    );
    println!("soak: phase 6 ok — restored pool flushed at h={FLUSH_H} (pinned byte-exact), replica re-followed");

    // ---- phase 7: soak top-up loop to the h=100 checkpoint ----
    for h in (FLUSH_H + 1)..=69 {
        let (hash, _) = mine_from_template(
            &rpc_a, &miner_hex, h, &mut prev, &mut prev_ts, vec![], &[], "soak",
        );
        hashes.insert(h, hash);
    }
    let tx4 = signed_send(&m_sk, &m_pk, 3, r2, A4, false, 70);
    let tx4_wire = to_hex(&encode_tx_v03(&tx4).expect("tx4 encode"));
    submit_tx_ok(&rpc_a, &tx4, "tx4");
    let (h70, _) = mine_from_template(
        &rpc_a, &miner_hex, 70, &mut prev, &mut prev_ts, vec![], &[tx4_wire], "soak tx block",
    );
    hashes.insert(70, h70);
    for h in 71..=89 {
        let (hash, _) = mine_from_template(
            &rpc_a, &miner_hex, h, &mut prev, &mut prev_ts, vec![], &[], "soak",
        );
        hashes.insert(h, hash);
    }
    let tx5 = signed_send(&m_sk, &m_pk, 4, r1, A5, false, 90);
    let tx5_wire = to_hex(&encode_tx_v03(&tx5).expect("tx5 encode"));
    submit_tx_ok(&rpc_a, &tx5, "tx5");
    let (h90, _) = mine_from_template(
        &rpc_a, &miner_hex, 90, &mut prev, &mut prev_ts, vec![], &[tx5_wire], "soak tx block",
    );
    hashes.insert(90, h90);
    for h in 91..=FINAL_H {
        let (hash, root) = mine_from_template(
            &rpc_a, &miner_hex, h, &mut prev, &mut prev_ts, vec![], &[], "soak",
        );
        hashes.insert(h, hash);
        if h == FINAL_H {
            sr100 = root;
        }
    }
    let sr100 = sr100.expect("h=100 checkpoint root captured");
    let ord_hash = tip_of(&rpc_a).1;
    let rep_hash = wait_tip(&rpc_r, FINAL_H, 90, "replica follows the soak loop");
    assert_eq!(rep_hash, ord_hash, "replica must have followed every soak block");
    assert_eq!(tip_of(&rpc_a).0, FINAL_H);
    println!("soak: phase 7 ok — soak loop to h={FINAL_H} (tx4@70, tx5@90), replica followed to the tip");

    // ---- phase 8: final ledger — cross-process equality + conservation ----
    // Cross-process state equality at the closing checkpoint: both nodes
    // serve identical roots AND the root equals the h=100 template root.
    let asnap = rpc_raw(&rpc_a, &format!(r#"{{"snapshot":{{"height":{FINAL_H}}}}}"#));
    let rsnap = rpc_raw(&rpc_r, &format!(r#"{{"snapshot":{{"height":{FINAL_H}}}}}"#));
    assert_eq!(
        asnap.pointer("/snapshot/ok").and_then(Value::as_bool),
        Some(true),
        "ordering serve at the checkpoint tip: {asnap}"
    );
    assert_eq!(
        rsnap.pointer("/snapshot/ok").and_then(Value::as_bool),
        Some(true),
        "replica serve at ITS checkpoint tip: {rsnap}"
    );
    let a_root = asnap
        .pointer("/snapshot/state_root")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("ordering serve missing root"))
        .to_string();
    let r_root = rsnap
        .pointer("/snapshot/state_root")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("replica serve missing root"))
        .to_string();
    assert_eq!(a_root, to_hex(&sr100), "ordering serve == the h=100 header root");
    assert_eq!(r_root, a_root, "cross-process state equality at h=100");
    // the replica holds only the post-snapshot tail: the pre-snapshot height refuses
    let old = rpc_raw(&rpc_r, &format!(r#"{{"snapshot":{{"height":{SNAPSHOT_H}}}}}"#));
    assert_eq!(
        old.pointer("/snapshot/ok").and_then(Value::as_bool),
        Some(false),
        "post-catch-up serve at the snapshot height must refuse, not mis-serve: {old}"
    );
    assert!(
        old.pointer("/snapshot/err")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .contains("predates"),
        "refusal must name the held-rows boundary: {old}"
    );
    // account state byte-identical across both processes
    let acct_m_ord = acct_obj(&rpc_a, &miner_hex);
    let acct_m_rep = acct_obj(&rpc_r, &miner_hex);
    assert_eq!(
        acct_m_ord, acct_m_rep,
        "M's account must be identical on ordering and replica"
    );

    // ---- the conservation ledger (all RPC-read, all exact integers) ----
    let sum_reward: u64 = (1..=FINAL_H).map(reward_at).sum();
    let sum_miner: u64 = (1..=FINAL_H).map(|h| coinbase_for(h).0).sum();
    let sum_stake: u64 = (1..=FINAL_H).map(|h| coinbase_for(h).1).sum();
    // 70/30/0: minted == miner share + stake share, and NO third sink exists
    assert_eq!(
        sum_miner + sum_stake,
        sum_reward,
        "every minted atom must be allocated 70/30 with no developer slice"
    );
    let released: u64 = (1..=SEAL_LAST).map(|h| coinbase_for(h).0).sum();
    // escrow burn sweep (age > 64): entries credited at 33..=35 expire by h=100
    let burned_expected: u64 = ((SEAL_LAST + 1)..=35)
        .map(|h| coinbase_for(h).0)
        .sum();
    let outstanding_expected: u64 = (36..=FINAL_H).map(|h| coinbase_for(h).0).sum();
    assert_eq!(
        released + burned_expected + outstanding_expected,
        sum_miner,
        "escrow identity: claimed + outstanding + burned == coinbase_miner_total"
    );
    let sent_total = A1 + A2 + A3 + A4 + A5;
    let fees_total = tx1.fee + tx2.fee + tx3.fee + tx4.fee + tx5.fee;
    assert_eq!(
        u64_field(&acct_m_ord, "balance", "acct M (final)"),
        released - sent_total - fees_total,
        "M's balance = released shares minus the five exact sends minus the stamped fees (0 in the legacy era)"
    );
    assert_eq!(
        u64_field(&acct_m_ord, "escrow", "acct M (final)"),
        outstanding_expected,
        "M's outstanding escrow = the unexpired unclaimed shares [36..=100]"
    );
    assert_eq!(
        u64_field(&acct_m_ord, "escrow_entries", "acct M (final)"),
        FINAL_H - 35,
        "65 entries survive ([1..=32] released, [33..=35] burned)"
    );
    assert_eq!(u64_field(&acct_m_ord, "nonce", "acct M (final)"), 5);
    assert_eq!(
        u64_field(&acct_m_ord, "locked", "acct M (final)"),
        0,
        "no stake was locked: the 30% side never entered a balance"
    );
    assert_eq!(
        u64_field(&acct_obj(&rpc_a, &r1_hex), "balance", "acct R1 (final)"),
        A1 + A3 + A5,
        "R1 received exactly A1+A3+A5"
    );
    assert_eq!(
        u64_field(&acct_obj(&rpc_a, &r2_hex), "balance", "acct R2 (final)"),
        A2 + A4,
        "R2 received exactly A2+A4"
    );
    assert_eq!(
        u64_field(&acct_obj(&rpc_a, &r1_hex), "locked", "acct R1 (final)"),
        0
    );
    assert_eq!(
        u64_field(&acct_obj(&rpc_a, &r2_hex), "locked", "acct R2 (final)"),
        0
    );
    // fleet-observable conservation: balances + escrow + escrow-expiry burn
    // + fee burn == the 70% side — stamped fees leave supply entirely
    // (burned), so they are their own accounting term
    let balances_total = u64_field(&acct_m_ord, "balance", "x")
        + u64_field(&acct_obj(&rpc_a, &r1_hex), "balance", "x")
        + u64_field(&acct_obj(&rpc_a, &r2_hex), "balance", "x");
    let fees_burned = tx1.fee + tx2.fee + tx3.fee + tx4.fee + tx5.fee;
    assert_eq!(
        balances_total + outstanding_expected + burned_expected + fees_burned,
        sum_miner,
        "every minted miner-share atom is accounted: balances + escrow + escrow-expiry burn + fee burn"
    );
    assert_eq!(
        balances_total,
        released - fees_burned,
        "tx amounts net to zero inside balances; the stamped fees burned out"
    );
    // mempool drained; both nodes alive and answering
    assert_eq!(u64_field(&pool_obj(&rpc_a), "size", "pool (final)"), 0);
    assert!(rpc_raw(&rpc_a, r#"{"status":{}}"#).get("status").is_some());
    assert!(rpc_raw(&rpc_r, r#"{"status":{}}"#).get("status").is_some());
    println!(
        "soak: phase 8 ok — final ledger at h={FINAL_H}: minted miner share {sum_miner}, stake share {sum_stake} (total {sum_reward}); released {released} / burned {burned_expected} / escrow {outstanding_expected}; balances {balances_total}"
    );
    println!(
        "soak: e2e_soak_drill_full_fleet PASS in {:.1}s (deterministic: fixed seeds, ts=prev_ts+1, no randomness)",
        t0.elapsed().as_secs_f64()
    );
}
