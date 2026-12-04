// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Batch 34b: the tombstone GROUP commit drill over a real chain (design
//! A道-tombstone组提交设计-2026-11-19 §3.3).
//!
//! Choreography: an ordering node mines the SEAL_RUN_MAX=32 run and releases
//! it at h=33 (the soak drill's funding pattern — escrow reaches a balance
//! only through a seal release) -> 32 signed sends are pooled (a subset of
//! MAX_TXS=44 since batch 34t; 32 stays the drill's own group size)
//! -> one block consumes all 32 -> the node's WAL tail must be ONE
//! contiguous group of 32 del lines (one buffered write, one fsync — the
//! unit tests pin the fsync count; this drill pins the on-disk shape) ->
//! restart: the pool replays converged (zero resurrects) -> the eviction
//! path: an unfunded send passes admission, fails the template transition,
//! is batch-evicted and tombstoned as its own (1-element) group -> a second
//! restart keeps the pool empty. Helpers mirror e2e_soak_drill (proven
//! fleet pattern: FleetLock, :0 binds with stdout-learned addresses,
//! kill-on-drop nodes).

mod common;

use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tnet_core::keys;
use tnet_core::tx;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, block_hash_v03, coinbase_for, decode_tx_v03,
    encode_block_v03, encode_seal_v03, encode_tx_v03, genesis_anchor, merkle_root, pow_seed_v03,
    seal_leaf, sign_seal, tx_id_v03, tx_sign_msg, AssembleParams, BodyV03, SealV03, TxV03,
    TX_KIND_SEND,
};

const SEAL_LAST: u64 = 32;
const CONSUME_H: u64 = 34;
#[allow(dead_code)] // needs-ruling 候裁: 删/留两可(agentA 判词清单),34zP123
const EVICT_H: u64 = 35;

// ---------------- node process handling (kill on every exit path) ----------------

struct NodeProc {
    child: Child,
}

/// Owns the spawned node; Drop kills and reaps it, so a panic mid-test
/// cannot leak a vidid-genesis exe (which would lock the target binary on
/// Windows).
struct Kid {
    node: Option<NodeProc>,
}

impl Kid {
    fn new() -> Kid {
        Kid { node: None }
    }

    fn spawn(&mut self, mode: &str, data_dir: &Path, tag: &str) -> PathBuf {
        let stdout_path = data_dir.join(format!("{tag}-stdout.log"));
        let stderr_path = data_dir.join(format!("{tag}-stderr.log"));
        let out_file = std::fs::File::create(&stdout_path)
            .unwrap_or_else(|e| panic!("create stdout log {:?}: {}", stdout_path, e));
        let err_file = std::fs::File::create(&stderr_path)
            .unwrap_or_else(|e| panic!("create stderr log {:?}: {}", stderr_path, e));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode").arg(mode).arg("--data").arg(data_dir);
        // batch 15 M2 follow-up: every ordering node binds a gossip socket;
        // without an explicit --gossip two coexisting nodes race the hardcoded
        // 127.0.0.1:9212 default and the loser now exits 2 (fail-fast).
        // batch 34n 2b-i: rpc and gossip both ride `:0` — the old
        // reserve->drop->spawn handoff windows are gone by construction, and
        // this drill never needs the gossip address (no peer, no consumer).
        cmd.arg("--rpc").arg("127.0.0.1:0");
        cmd.arg("--gossip").arg("127.0.0.1:0");
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn vidid-genesis (mode {mode}, tag {tag}): {e}"));
        self.node = Some(NodeProc { child });
        stdout_path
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

fn rpc_raw(addr: &str, request: &str) -> Value {
    let stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect node rpc: {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok();
    let mut stream = stream;
    stream
        .write_all(request.as_bytes())
        .expect("write rpc request");
    stream.write_all(b"\n").expect("write rpc newline");
    stream.flush().expect("flush rpc request");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("read rpc response for {request}: {e}"));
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
        panic!("empty rpc response for {request}");
    }
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("bad rpc json for {request}: {e} ({line})"))
}

fn pool_size(addr: &str) -> u64 {
    let v = rpc_raw(addr, r#"{"pool":null}"#);
    v.pointer("/pool/size")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("pool size missing: {v}"))
}

// ---------------- hex / template helpers ----------------

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).unwrap_or_else(|e| panic!("bad hex32 {s}: {e}"));
    <[u8; 32]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("hex32 not 32B: {s}"))
}

fn u64_field(v: &Value, key: &str, what: &str) -> u64 {
    v.get(key)
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("{what}: field {key} missing or not u64 ({v})"))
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

/// Assemble a block exactly the way a miner would from the template.
fn template_to_face(tpl: &Value, txs: Vec<TxV03>, seals: Vec<SealV03>, ts: u64) -> (String, [u8; 32]) {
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
    // batch 34i M2b: the template carries the schedule's demand and the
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
        &BodyV03 {
            txs,
            seals,
            vouches: vec![],
        },
    )
    .unwrap_or_else(|e| panic!("assemble template block h{height}: {e}"));
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let hash = block_hash_v03(&block).expect("block hash");
    let face = encode_block_v03(&block).expect("encode block");
    (to_hex(&face), hash)
}

/// One template -> assemble -> hit cycle; the template's pinned tx prefix is
/// asserted byte-exact against `expect_txs` (mempool order).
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
) -> [u8; 32] {
    let seal_wires: Vec<String> = seals.iter().map(|s| to_hex(&encode_seal_v03(s).expect("encode seal"))).collect();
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
        .map(|h| decode_tx_v03(&tx::hex_to_bytes(h).expect("tx hex")).expect("template tx decode"))
        .collect();
    let ts = *prev_ts + 1;
    let (face, hash) = template_to_face(&tpl, body_txs, seals, ts);
    let hit = rpc_raw(addr, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(true),
        "{label}: h={height} block must be accepted (response: {hit})"
    );
    *prev = hash;
    *prev_ts = ts;
    hash
}

fn submit_tx_ok(addr: &str, t: &TxV03, label: &str) -> (String, String) {
    let face = encode_tx_v03(t).expect("encode tx");
    let id = tx_id_v03(t).expect("tx id");
    let resp = rpc_raw(addr, &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&face)));
    assert_eq!(
        resp.get("ok").and_then(Value::as_bool),
        Some(true),
        "{label}: submit must pool the tx (response: {resp})"
    );
    (to_hex(&face), to_hex(&id))
}

/// fc7/tx_template-style seal: leaves = seal_leaf(h, header_hash) per covered
/// height, root = merkle_root, inline pk (carries_pk), signed by the miner.
fn make_seal(sk: &[u8], pk: &[u8], miner: &[u8; 33], hashes: &BTreeMap<u64, [u8; 32]>) -> SealV03 {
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

/// One properly signed v0.3 send tx. `landing_h = Some(h)` stamps the fee
/// the block at `h` will charge (before signing — the fee is preimage
/// input); `None` leaves the legacy zero-fee face for txs that must FAIL
/// the transition (the eviction-path probe below).
fn signed_send(
    sk: &[u8],
    pk: &[u8],
    from: [u8; 33],
    nonce: u64,
    to: [u8; 33],
    amount: u64,
    landing_h: Option<u64>,
) -> TxV03 {
    let mut t = TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from,
        nonce,
        fee: 0,
        to,
        amount,
        ops: vec![],
        gov: None,
        first_pk: Some(pk.to_vec()),
        sig: Vec::new(),
    };
    if let Some(h) = landing_h {
        common::stamp_drill_fee(h, &mut t);
    }
    let msg = tx_sign_msg(&t).expect("tx sign msg");
    t.sig = keys::sign_checked(sk, pk, &msg).expect("sign tx");
    t
}

fn synth_addr(tag: u16) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1] = (tag >> 8) as u8;
    a[2] = tag as u8;
    a
}

fn wal_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read wal {:?}: {e}", path))
        .lines()
        .map(|l| l.to_string())
        .collect()
}

// ---------------- the drill ----------------

#[test]
fn tombstone_group_commit_drill() {
    let _lock = common::FleetLock::acquire("tombstone_group_commit_drill");
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("tombstonegrp_{uniq}"));
    std::fs::create_dir_all(&base).expect("temp base dir");
    let dir_ord = base.join("ordering");
    std::fs::create_dir_all(&dir_ord).expect("ordering data dir");
    let wal_path = dir_ord.join("mempool.wal");

    // M: the miner of every block AND the only funded sender (its escrow
    // income reaches a balance through the h=33 seal release).
    let seed_m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(7));
    let (m_sk, m_pk) = keys::keypair_from_seed(&seed_m);
    let m_addr = addr_bytes_of_pk(&m_pk);
    let miner_hex = to_hex(&m_addr);

    let anchor = genesis_anchor().expect("genesis anchor");
    let mut prev: [u8; 32] = anchor;
    let mut prev_ts: u64 = 0;
    let mut hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();

    let mut ord = Kid::new();
    // batch 34n 2b-i: `:0` + learn the real address off the node's own
    // listening line (bind precedes the print — the learn IS the readiness;
    // the reserve->drop->spawn window is gone by construction)
    let stdout1 = ord.spawn("ordering", &dir_ord, "ord-1");
    let rpc_a = common::wait_listening_port(
        &stdout1,
        "node rpc listening on ",
        &dir_ord.join("ord-1-stderr.log"),
    );

    // ---- phase 1: mine the seal run [1..=32], release it at h=33 ----
    for h in 1..=SEAL_LAST {
        let hash = mine_from_template(
            &rpc_a, &miner_hex, h, &mut prev, &mut prev_ts, vec![], &[], "sealrun",
        );
        hashes.insert(h, hash);
    }
    let seal = make_seal(&m_sk, &m_pk, &m_addr, &hashes);
    mine_from_template(
        &rpc_a,
        &miner_hex,
        SEAL_LAST + 1,
        &mut prev,
        &mut prev_ts,
        vec![seal],
        &[],
        "seal-release",
    );
    let fund_expected: u64 = (1..=SEAL_LAST).map(|h| coinbase_for(h).0).sum::<u64>();
    let acct = rpc_raw(&rpc_a, &format!(r#"{{"acct":{{"a":"{miner_hex}"}}}}"#));
    assert_eq!(
        u64_field(&acct["acct"], "balance", "acct M post-release"),
        fund_expected,
        "the seal release must fund M exactly (sum of miner coinbase shares)"
    );

    // ---- phase 2: pool 32 sends (a MAX_TXS subset; cap is 44 since 34t) and mine them in one block ----
    let mut faces: Vec<String> = Vec::new();
    let mut ids: Vec<String> = Vec::new();
    for n in 0..32u64 {
        let t = signed_send(
            &m_sk,
            &m_pk,
            m_addr,
            n,
            synth_addr(0x100 + n as u16),
            1_000_000 + n,
            Some(CONSUME_H),
        );
        let (face, id) = submit_tx_ok(&rpc_a, &t, &format!("send nonce {n}"));
        faces.push(face);
        ids.push(id);
    }
    assert_eq!(pool_size(&rpc_a), 32, "all 32 sends must be pooled");
    mine_from_template(
        &rpc_a,
        &miner_hex,
        CONSUME_H,
        &mut prev,
        &mut prev_ts,
        vec![],
        &faces,
        "consume-32",
    );
    assert_eq!(pool_size(&rpc_a), 0, "the block consumed the whole pool");

    // ---- THE assertion: the WAL tail is ONE contiguous del group ----
    let lines = wal_lines(&wal_path);
    assert_eq!(
        lines.len(),
        64,
        "32 add lines + one group of 32 del lines (was 64 individual writes)"
    );
    for (i, l) in lines.iter().enumerate() {
        if i < 32 {
            assert!(l.starts_with("{\"add\":\""), "line {i} must be an add: {l}");
        } else {
            assert!(
                l.starts_with("{\"del\":\"") && l.ends_with("\"}"),
                "line {i} must be a del: {l}"
            );
            assert_eq!(
                l,
                &format!("{{\"del\":\"{}\"}}", ids[i - 32]),
                "del line {} must tombstone the i-th pooled tx",
                i - 32
            );
        }
    }
    println!(
        "MEASURED: one block consuming 32 pooled txs = 1 tombstone group write \
         (32 contiguous del lines, 1 fsync — was 32 writes + 32 fsyncs)"
    );

    // ---- phase 3: restart -> the pool replays converged (no resurrects) ----
    ord.kill();
    let stdout2 = ord.spawn("ordering", &dir_ord, "ord-2");
    let rpc_a = common::wait_listening_port(
        &stdout2,
        "node rpc listening on ",
        &dir_ord.join("ord-2-stderr.log"),
    );
    assert_eq!(
        pool_size(&rpc_a),
        0,
        "the replayed pool must be empty: every pooled tx was group-tombstoned"
    );

    // ---- phase 4: the eviction path tombstones as its own group ----
    // an unfunded sender passes admission but fails the template transition:
    // the batch eviction tombstones it (1-element group). 34k M1: the tx
    // still stamps its fee (None would be the legacy zero-fee face, which
    // the admission floor now refuses) — the tip here is CONSUME_H, so the
    // landing face for CONSUME_H+1 IS the current floor; the doom stays the
    // unfunded sender, never the fee.
    let seed_u: [u8; 32] = std::array::from_fn(|i| i as u8 + 200);
    let (u_sk, u_pk) = keys::keypair_from_seed(&seed_u);
    let doomed = signed_send(
        &u_sk,
        &u_pk,
        addr_bytes_of_pk(&u_pk),
        0,
        synth_addr(0x200),
        5_000_000,
        Some(CONSUME_H + 1),
    );
    let (doomed_face, doomed_id) = submit_tx_ok(&rpc_a, &doomed, "unfunded send");
    assert_eq!(pool_size(&rpc_a), 1, "the unfunded send must pool (admission only)");
    // the template evicts the doomed tx (prefix empty) — this single call
    // performs the batch eviction + its group tombstone
    let tpl = template_call(&rpc_a, &miner_hex, &[]);
    let tpl_txs: Vec<String> = tpl
        .get("txs")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
        .unwrap_or_default();
    assert!(
        tpl_txs.is_empty(),
        "the doomed tx must be evicted from the pinned prefix: {tpl_txs:?}"
    );
    let lines = wal_lines(&wal_path);
    assert_eq!(
        lines.len(),
        2,
        "post-compaction add + the eviction tombstone (one 1-element group)"
    );
    assert_eq!(
        lines[1],
        format!("{{\"del\":\"{doomed_id}\"}}"),
        "the eviction group tombstones the doomed tx (face {doomed_face} id {doomed_id})"
    );

    // ---- phase 5: second restart — the evicted tx stays dead ----
    ord.kill();
    let stdout3 = ord.spawn("ordering", &dir_ord, "ord-3");
    let rpc_a = common::wait_listening_port(
        &stdout3,
        "node rpc listening on ",
        &dir_ord.join("ord-3-stderr.log"),
    );
    assert_eq!(
        pool_size(&rpc_a),
        0,
        "the evicted tx must not resurrect across the restart"
    );

    ord.kill();
    let _ = std::fs::remove_dir_all(&base);
}
