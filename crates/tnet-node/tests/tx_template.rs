//! TX-TEMPLATE integration test: the miner block template verb (T1-node
//! template + C1 seals-in-state-root, 2026-11-17).
//! =========================================================================
//! Fixed ports per dispatch assignment (T1-miner owns 19200+, W2a owns
//! 1911x/1951x): test A (empty-seal regression + shape + eviction) on
//! 19520/19521, test B (seals participating in the state root, escrow
//! release) on 19522/19523. Single ordering node each, TN_TEST_SKIP_GPU=1,
//! temp data dir, Drop guard kills the child on every exit path.
//!
//! Test A choreography:
//!   1. Template at h=1: full response shape — height, prev (genesis anchor),
//!      bits, prev_ts, state_root null (h % 50 != 0), txs empty, seals_echo
//!      empty, miner echo of the placeholder identity.
//!   2. Negatives: undecodable seal hex is rejected with the seal indexed;
//!      a malformed miner hex is rejected.
//!   3. Pinned-prefix truncation + eviction is REAL: a fresh-address send tx
//!      (validly signed, admission passes) is rejected by the acceptance
//!      transition (zero balance), so the template returns an empty txs
//!      prefix and the mempool is back to 0 — the prefix runs through the
//!      same state machine acceptance uses, not a shape-only stub.
//!   4. Fifty blocks mined purely from templates: template -> assemble
//!      (miner = the identity the template echoed, bits/prev/prev_ts+1 from
//!      the template, unit seed recomputed) -> hit accepted. h=50 is a
//!      checkpoint: its template carries a non-null state_root and the block
//!      built on it is accepted — template root and acceptance root are the
//!      same computation for the same miner identity.
//!   5. tip == 50.
//!
//! Test B choreography (C1: seals in the state root):
//!   1. Miner M (real ML-DSA-87 keypair) mines h=1..=4 via templates; its
//!      balance stays 0 (coinbase sits in escrow, keyed by miner identity).
//!   2. Negative: a seal whose last_height reaches the carrying height is
//!      rejected by the circularity guard (template err names seal[0]); a
//!      wrong-count seal is rejected with a count mismatch.
//!   3. Legal seal over [1..=4] (seal_leaf/sign_seal, fc7-style): template
//!      accepts it, seals_echo is the byte-exact wire face, and the block
//!      built from that template (seals included) is ACCEPTED. acct asserts
//!      the escrow release actually landed: balance = sum of miner coinbase
//!      shares for h in 1..=4.
//!   4. h=6..=49 mined empty; at the h=50 CHECKPOINT two disjoint seals
//!      ([5..=36], [37..=49]) ride in the template: state_root is non-null
//!      and computed WITH their releases; the block carrying both is
//!      accepted; balance = sum of miner shares for h in 1..=49.
//!   5. Negative: replaying the [1..=4] seal overlaps a sealed range with
//!      the same root — "duplicate seal" rejection.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::keys;
use tnet_core::tx;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, coinbase_for, encode_block_v03, encode_seal_v03, merkle_root,
    pow_seed_v03, seal_leaf, sign_seal, tx_sign_msg, AssembleParams, BodyV03, SealV03, TxV03,
    TX_KIND_SEND,
};

// shared fleet-drill helpers (FleetLock / fee_for): tests/common/mod.rs
mod common;

const RPC_A: &str = "127.0.0.1:19520";
const GOSSIP_A: &str = "127.0.0.1:19521";
const RPC_B: &str = "127.0.0.1:19522";
const GOSSIP_B: &str = "127.0.0.1:19523";

// ---------------- node process handling (kill on every exit path) ----------------

struct NodeProc {
    child: Child,
    // Log paths stay alive for post-mortem forensics: a failed drill's output
    // must remain readable after the node is reaped; nothing reads them in-code.
    #[allow(dead_code)]
    stdout_path: PathBuf,
    #[allow(dead_code)]
    stderr_path: PathBuf,
}

/// Owns the spawned node; Drop kills and reaps it, so a panic mid-test cannot
/// leak a vidid-genesis exe (which would lock the target binary on Windows).
struct Kid {
    node: Option<NodeProc>,
}

impl Kid {
    fn spawn(&mut self, data_dir: &Path, rpc: &str, gossip: &str) {
        let stdout_path = data_dir.join("node.out.log");
        let stderr_path = data_dir.join("node.err.log");
        let out_file = std::fs::File::create(&stdout_path)
            .unwrap_or_else(|e| panic!("create stdout log {:?}: {}", stdout_path, e));
        let err_file = std::fs::File::create(&stderr_path)
            .unwrap_or_else(|e| panic!("create stderr log {:?}: {}", stderr_path, e));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode")
            .arg("ordering")
            .arg("--data")
            .arg(data_dir)
            .arg("--rpc")
            .arg(rpc)
            .arg("--gossip")
            .arg(gossip);
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn vidid-genesis: {e}"));
        self.node = Some(NodeProc {
            child,
            stdout_path,
            stderr_path,
        });
    }
}

impl Drop for Kid {
    fn drop(&mut self) {
        if let Some(mut n) = self.node.take() {
            let _ = n.child.kill();
            let _ = n.child.wait();
        }
    }
}

// ---------------- rpc helpers ----------------

fn wait_rpc_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("rpc {} not ready within 30s", addr);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// One JSON-line rpc call: connect, write one line, read one line back.
/// The rpc face is TLS-only under the mainnet identity — pinned TLS 1.3
/// dial via the registered data dir; TLS has no half-close, so no
/// shutdown/drain: the node closes when the stream drops.
fn rpc_call(addr: &str, request: &str) -> Value {
    let mut stream =
        common::node_tls::dial(addr).unwrap_or_else(|e| panic!("connect node rpc: {e}"));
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

fn pool_size(addr: &str) -> u64 {
    rpc_call(addr, r#"{"pool":null}"#)
        .get("pool")
        .and_then(|p| p.get("size"))
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("pool response missing size"))
}

/// {"template"} request with optional miner + seals wire hexes.
fn template_call(addr: &str, miner_hex: Option<&str>, seals_hex: &[&str]) -> Value {
    let mut parts: Vec<String> = Vec::new();
    if let Some(m) = miner_hex {
        parts.push(format!(r#""miner":"{m}""#));
    }
    if !seals_hex.is_empty() {
        let list: Vec<String> = seals_hex.iter().map(|s| format!(r#""{s}""#)).collect();
        parts.push(format!(r#""seals":[{}]"#, list.join(",")));
    }
    let resp = rpc_call(addr, &format!(r#"{{"template":{{{}}}}}"#, parts.join(",")));
    resp.get("template")
        .cloned()
        .unwrap_or_else(|| panic!("template response missing template object: {resp}"))
}

fn acct(addr: &str, miner_hex: &str) -> Value {
    rpc_call(addr, &format!(r#"{{"acct":{{"a":"{miner_hex}"}}}}"#))
        .get("acct")
        .cloned()
        .unwrap_or_else(|| panic!("acct response missing acct object"))
}

// ---------------- tx / block construction ----------------

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).unwrap_or_else(|e| panic!("bad hex32 {s}: {e}"));
    <[u8; 32]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("hex32 not 32B: {s}"))
}

fn signed_send(sk: &[u8], pk: &[u8]) -> TxV03 {
    let mut t = TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from: addr_bytes_of_pk(pk),
        nonce: 0,
        fee: 0,
        to: {
            let mut a = [0xaau8; 33];
            a[0] = 0x01;
            a
        },
        amount: 1,
        ops: vec![],
        gov: None,
        first_pk: Some(pk.to_vec()),
        sig: Vec::new(),
        challenge: None,
    };
    // the admission fee floor refuses fee=0 txs — stamp the
    // exact charge off the h=1 intake face (a fresh node) BEFORE signing;
    // the tx is doomed at the transition anyway (zero balance), admission
    // must still take it.
    t.fee = common::fee_for(tnet_core::v03::FEE_BASE_INITIAL, &t);
    let msg = tx_sign_msg(&t).expect("tx sign msg");
    t.sig = keys::sign_checked(sk, pk, &msg).expect("sign tx");
    t
}

/// Assemble a block exactly the way a miner would from the template face:
/// template fields verbatim (miner echo included), body = caller's seals,
/// unit zeroed then seed recomputed (honest envelope binding, accepted under
/// TN_TEST_SKIP_GPU=1).
fn assemble_from_template(tpl: &Value, seals: Vec<SealV03>, ts: u64) -> String {
    let height = tpl
        .get("height")
        .and_then(Value::as_u64)
        .expect("template height");
    let prev = hex32(
        tpl.get("prev")
            .and_then(Value::as_str)
            .expect("template prev"),
    );
    let bits = tpl
        .get("bits")
        .and_then(Value::as_u64)
        .expect("template bits") as u8;
    let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    let base_fee = tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0);
    let fee_burned = tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0);
    let miner_hex = tpl
        .get("miner")
        .and_then(Value::as_str)
        .expect("template miner echo");
    let miner: [u8; 33] = tx::hex_to_bytes(miner_hex)
        .expect("miner hex")
        .try_into()
        .expect("miner 33B");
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
            txs: vec![],
            seals,
            vouches: vec![],
            seal_votes: vec![],
        },
    )
    .expect("assemble template block");
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    to_hex(&encode_block_v03(&block).expect("encode block"))
}

fn submit_hit_ok(addr: &str, face: &str, height: u64) -> [u8; 32] {
    let hit = rpc_call(addr, &format!(r#"{{"hit":{{"face":"{}"}}}}"#, face));
    assert_eq!(
        hit.get("hitr")
            .and_then(|x| x.get("ok"))
            .and_then(Value::as_bool),
        Some(true),
        "h={height}: block built from the template must be accepted (response: {hit})"
    );
    hex32(
        hit.get("hitr")
            .and_then(|x| x.get("hash"))
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("h={height}: hitr missing hash")),
    )
}

/// One template -> assemble -> hit cycle for a plain empty-body block.
/// `miner_hex` pins the identity (None = placeholder); the template's
/// checkpoint rule (state_root null unless h % 50 == 0) is asserted here.
/// Returns (new tip hash, template response).
fn mine_from_template(
    addr: &str,
    miner_hex: Option<&str>,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    height: u64,
) -> Value {
    let tpl = template_call(addr, miner_hex, &[]);
    assert_eq!(
        tpl.get("height").and_then(Value::as_u64),
        Some(height),
        "template height must be tip+1"
    );
    assert_eq!(
        tpl.get("prev").and_then(Value::as_str),
        Some(to_hex(prev).as_str()),
        "template prev must be the tip hash"
    );
    assert_eq!(
        tpl.get("prev_ts").and_then(Value::as_u64),
        Some(*prev_ts),
        "template prev_ts must be the last block ts"
    );
    let state_root = tpl.get("state_root");
    if height.is_multiple_of(50) {
        assert!(
            state_root.map(Value::is_null) == Some(false),
            "h={height} is a checkpoint: state_root must be present ({tpl})"
        );
    } else {
        assert!(
            state_root.map(Value::is_null) == Some(true),
            "h={height} is no checkpoint: state_root must be null ({tpl})"
        );
    }
    let face = assemble_from_template(&tpl, vec![], *prev_ts + 1);
    let hash = submit_hit_ok(addr, &face, height);
    *prev = hash;
    *prev_ts += 1;
    tpl
}

fn genesis_anchor_hex() -> String {
    // the node's tip at h=0 is the genesis anchor (spec §7.3); derive it the
    // same way the node does instead of pinning a literal
    use tnet_core::v03::{block_hash_v03, genesis_header};
    let block = tnet_core::v03::BlockV03 {
        header: genesis_header(),
        body: BodyV03 { service_vouches: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
            seal_votes: vec![],
        },
    };
    to_hex(&block_hash_v03(&block).expect("genesis anchor"))
}

/// fc7-style seal construction: leaves = seal_leaf(h, header_hash) per mined
/// height, root = merkle_root, carries_pk with the inline pk, signed.
fn make_seal(
    sk: &[u8],
    pk: &[u8],
    miner: &[u8; 33],
    first: u64,
    hashes: &std::collections::BTreeMap<u64, [u8; 32]>,
) -> SealV03 {
    let last = *hashes.keys().next_back().expect("non-empty seal range");
    let count = hashes.len() as u32;
    let leaves: Vec<[u8; 32]> = hashes.iter().map(|(h, hash)| seal_leaf(*h, hash)).collect();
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

fn seal_wire(s: &SealV03) -> String {
    to_hex(&encode_seal_v03(s).expect("encode seal"))
}

// ---------------- test A: shape + eviction + empty-seal checkpoint mining ----------------

#[test]
fn tx_template_shape_eviction_and_checkpoint_mining() {
    let mut kid = Kid { node: None };
    let dir = std::env::temp_dir().join(format!(
        "txtemplate_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp data dir");
    kid.spawn(&dir, RPC_A, GOSSIP_A);
    wait_rpc_ready(RPC_A);
    // TLS-only rpc face (mainnet identity): pin the data dir's cert under
    // the fixed drill port before the first rpc_call
    common::node_tls::register(&dir, &[RPC_A]);

    // ---- phase 1: shape at h=1 ----
    let tpl = template_call(RPC_A, None, &[]);
    assert_eq!(
        tpl.get("height").and_then(Value::as_u64),
        Some(1),
        "height = tip+1"
    );
    let anchor = genesis_anchor_hex();
    assert_eq!(
        tpl.get("prev").and_then(Value::as_str),
        Some(anchor.as_str())
    );
    assert!(
        tpl.get("bits").and_then(Value::as_u64).is_some(),
        "bits must be present"
    );
    assert_eq!(
        tpl.get("prev_ts").and_then(Value::as_u64),
        Some(0),
        "no blocks yet"
    );
    assert!(
        tpl.get("state_root").map(Value::is_null) == Some(true),
        "h=1 is no checkpoint: state_root must be null ({tpl})"
    );
    assert_eq!(
        tpl.get("txs").and_then(Value::as_array).map(|a| a.len()),
        Some(0)
    );
    assert_eq!(
        tpl.get("seals_echo")
            .and_then(Value::as_array)
            .map(|a| a.len()),
        Some(0)
    );
    let miner_hex = tpl
        .get("miner")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("miner echo missing"));
    assert_eq!(miner_hex.len(), 66, "miner echo is a 33B hex identity");
    println!("txtemplate: phase 1 shape ok at h=1 (prev=anchor)");

    // ---- phase 2: negatives (undecodable seal indexed, bad miner hex) ----
    let bad_seal = rpc_call(RPC_A, r#"{"template":{"seals":["aabb"]}}"#);
    let bad_seal_err = bad_seal.get("err").and_then(Value::as_str).unwrap_or("");
    assert!(
        bad_seal_err.starts_with("seal[0]"),
        "undecodable seal must be rejected with its index (response: {bad_seal})"
    );
    let empty_seals = template_call(RPC_A, None, &[]);
    assert_eq!(
        empty_seals
            .get("seals_echo")
            .and_then(Value::as_array)
            .map(|a| a.len()),
        Some(0),
        "empty seals stay fully compatible: echo empty"
    );
    let bad_miner = rpc_call(RPC_A, r#"{"template":{"miner":"zz.not-hex"}}"#);
    assert!(
        bad_miner.get("err").is_some(),
        "malformed miner hex must err: {bad_miner}"
    );
    println!("txtemplate: phase 2 negatives ok (indexed seal decode err, bad miner err)");

    // ---- phase 3: pinned-prefix truncation + eviction is real ----
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let (sk, pk) = keys::keypair_from_seed(&seed);
    let t = signed_send(&sk, &pk);
    let face = tnet_core::v03::encode_tx_v03(&t).expect("encode tx");
    let sub = rpc_call(
        RPC_A,
        &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&face)),
    );
    assert_eq!(
        sub.get("ok").and_then(Value::as_bool),
        Some(true),
        "admission must pass for a well-formed signed tx (response: {sub})"
    );
    assert_eq!(pool_size(RPC_A), 1, "tx pooled before the template call");
    // the transition runs for real: zero balance -> the tx cannot be the
    // pinned prefix -> it is evicted, response txs stays empty
    let tpl2 = template_call(RPC_A, None, &[]);
    assert_eq!(
        tpl2.get("txs").and_then(Value::as_array).map(|a| a.len()),
        Some(0),
        "zero-balance tx must be truncated out of the pinned prefix: {tpl2}"
    );
    assert_eq!(
        pool_size(RPC_A),
        0,
        "the rejected tx must be evicted from the mempool"
    );
    println!("txtemplate: phase 3 transition-backed truncation + eviction ok");

    // ---- phase 4: fifty blocks mined purely from templates ----
    let mut prev = hex32(&anchor);
    let mut prev_ts: u64 = 0;
    for h in 1..=50u64 {
        mine_from_template(RPC_A, None, &mut prev, &mut prev_ts, h);
    }
    let tip = rpc_call(RPC_A, r#"{"tip":null}"#)
        .get("tip")
        .and_then(|t| t.get("height"))
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("tip response missing height"));
    assert_eq!(tip, 50, "fifty template-mined blocks must land");
    println!("txtemplate: phase 4 mined 1..=50 from templates; h=50 checkpoint root accepted");

    // ---- phase 5: Kid Drop stops the child on this AND the panic path ----
    println!("txtemplate: done; child stopped by the Drop guard");
}

// ---------------- test B: seals in the state root (C1) ----------------

#[test]
fn tx_template_seals_release_and_checkpoint() {
    let mut kid = Kid { node: None };
    let dir = std::env::temp_dir().join(format!(
        "txtemplate_seals_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp data dir");
    kid.spawn(&dir, RPC_B, GOSSIP_B);
    wait_rpc_ready(RPC_B);
    common::node_tls::register(&dir, &[RPC_B]);

    // miner identity: a real keypair whose blocks (and seals) all match
    let seed: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(7));
    let (sk, pk) = keys::keypair_from_seed(&seed);
    let miner = addr_bytes_of_pk(&pk);
    let miner_hex = to_hex(&miner);

    // ---- phase 1: M mines h=1..=4; coinbase lands in escrow, balance 0 ----
    let anchor = genesis_anchor_hex();
    let mut prev = hex32(&anchor);
    let mut prev_ts: u64 = 0;
    let mut hashes: std::collections::BTreeMap<u64, [u8; 32]> = std::collections::BTreeMap::new();
    for h in 1..=4u64 {
        mine_from_template(RPC_B, Some(&miner_hex), &mut prev, &mut prev_ts, h);
        hashes.insert(h, prev);
    }
    assert_eq!(
        acct(RPC_B, &miner_hex)
            .get("balance")
            .and_then(Value::as_u64),
        Some(0),
        "coinbase sits in escrow (keyed by miner), not in the balance"
    );
    let expected_1_4: u64 = (1..=4).map(|h| coinbase_for(h).0).sum();
    println!("txtemplate-seals: phase 1 mined 1..=4 by M (escrowed, balance 0)");

    // ---- phase 2: negatives — circularity guard, count mismatch ----
    let circular = SealV03 {
        carries_pk: true,
        miner,
        first_height: 1,
        last_height: 5, // == carrying height 5 -> circularity guard
        count: 5,
        block_root: [0u8; 32],
        pk: Some(pk.clone()),
        sig: Vec::new(),
    };
    let mut circ = circular;
    sign_seal(&sk, &pk, &mut circ).expect("sign circular seal");
    // negatives answer {"err":...} with no template object — raw rpc here
    let resp = rpc_call(
        RPC_B,
        &format!(
            r#"{{"template":{{"miner":"{miner_hex}","seals":["{}"]}}}}"#,
            seal_wire(&circ)
        ),
    );
    let err = resp.get("err").and_then(Value::as_str).unwrap_or("");
    assert!(
        err.contains("seal[0]") && err.contains("circularity"),
        "circular seal must be rejected naming seal[0] (response: {resp})"
    );
    let mut wrong_count = make_seal(&sk, &pk, &miner, 1, &hashes);
    wrong_count.count = 3; // chain shows 4 leaves in [1..=4]
    sign_seal(&sk, &pk, &mut wrong_count).expect("sign wrong-count seal");
    let resp = rpc_call(
        RPC_B,
        &format!(
            r#"{{"template":{{"miner":"{miner_hex}","seals":["{}"]}}}}"#,
            seal_wire(&wrong_count)
        ),
    );
    let err = resp.get("err").and_then(Value::as_str).unwrap_or("");
    assert!(
        err.contains("seal[0]") && err.contains("count mismatch"),
        "wrong-count seal must be rejected with a count reason (response template: {resp})"
    );
    println!("txtemplate-seals: phase 2 negatives ok (circularity, count mismatch)");

    // ---- phase 3: legal seal [1..=4] rides the template and lands in a block ----
    let seal1 = make_seal(&sk, &pk, &miner, 1, &hashes);
    let seal1_hex = seal_wire(&seal1);
    let tpl5 = template_call(RPC_B, Some(&miner_hex), &[seal1_hex.as_str()]);
    assert!(
        tpl5.get("err").is_none(),
        "legal seal must pass the template gate (response template: {tpl5})"
    );
    assert_eq!(
        tpl5.get("height").and_then(Value::as_u64),
        Some(5),
        "template must be for h=5"
    );
    assert_eq!(
        tpl5.get("seals_echo")
            .and_then(Value::as_array)
            .map(|a| a.len()),
        Some(1),
        "seals_echo must be a real echo of one seal ({tpl5})"
    );
    assert_eq!(
        tpl5.get("seals_echo")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str),
        Some(seal1_hex.as_str()),
        "seals_echo must be the byte-exact encode_seal_v03 face of the input"
    );
    assert!(
        tpl5.get("state_root").map(Value::is_null) == Some(true),
        "h=5 is no checkpoint: state_root null"
    );
    let face5 = assemble_from_template(&tpl5, vec![seal1], prev_ts + 1);
    let hash5 = submit_hit_ok(RPC_B, &face5, 5);
    hashes.insert(5, hash5);
    prev = hash5;
    prev_ts += 1;
    // escrow release actually happened: balance = sum of M's coinbase shares 1..=4
    assert_eq!(
        acct(RPC_B, &miner_hex)
            .get("balance")
            .and_then(Value::as_u64),
        Some(expected_1_4),
        "seal release must credit the released escrow to the miner balance"
    );
    println!(
        "txtemplate-seals: phase 3 seal block ACCEPTED at h=5; escrow released {} atoms",
        expected_1_4
    );

    // ---- seal-state face: the mine answer names the covered heights ----
    // seal1 covers 1..=4; h=5 (the carrying block) and beyond stay unsealed.
    // Window clipping must hold, and a miner with no seals must answer an
    // empty list (additive key, old clients unaffected).
    let resp = rpc_call(
        RPC_B,
        &format!(r#"{{"mine":{{"miner":"{miner_hex}","from":1,"to":6}}}}"#),
    );
    let sealed: Vec<u64> = resp["mine"]["sealed"]
        .as_array()
        .expect("sealed array rides the mine answer")
        .iter()
        .map(|v| v.as_u64().expect("sealed heights are u64"))
        .collect();
    assert_eq!(
        sealed,
        vec![1, 2, 3, 4],
        "sealed must be exactly seal1's covered heights in ascending order ({resp})"
    );
    let resp = rpc_call(
        RPC_B,
        &format!(r#"{{"mine":{{"miner":"{miner_hex}","from":2,"to":3}}}}"#),
    );
    let clipped: Vec<u64> = resp["mine"]["sealed"]
        .as_array()
        .expect("sealed array in clipped window")
        .iter()
        .map(|v| v.as_u64().expect("sealed heights are u64"))
        .collect();
    assert_eq!(
        clipped,
        vec![2, 3],
        "a narrow window must clip the sealed set to its own slice"
    );
    let other_seed: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_add(101));
    let (_sk2, pk2) = keys::keypair_from_seed(&other_seed);
    let other_hex = to_hex(&addr_bytes_of_pk(&pk2));
    let resp = rpc_call(
        RPC_B,
        &format!(r#"{{"mine":{{"miner":"{other_hex}","from":1,"to":6}}}}"#),
    );
    assert!(
        resp["mine"]["pairs"].as_array().map(|a| a.is_empty()) == Some(true),
        "a miner that mined nothing has no pairs ({resp})"
    );
    assert!(
        resp["mine"]["sealed"].as_array().map(|a| a.is_empty()) == Some(true),
        "a miner with no seals answers an empty sealed list ({resp})"
    );
    println!("txtemplate-seals: seal-state face ok (exact, clipped, empty-for-other)");

    // ---- phase 4: mine 6..=49 empty, then the h=50 checkpoint with two seals ----
    for h in 6..=49u64 {
        mine_from_template(RPC_B, Some(&miner_hex), &mut prev, &mut prev_ts, h);
        hashes.insert(h, prev);
    }
    let range = |from: u64, to: u64| -> std::collections::BTreeMap<u64, [u8; 32]> {
        hashes
            .range(from..=to)
            .map(|(h, hash)| (*h, *hash))
            .collect()
    };
    let seal2 = make_seal(&sk, &pk, &miner, 5, &range(5, 36)); // 32 = SEAL_RUN_MAX
    let seal3 = make_seal(&sk, &pk, &miner, 37, &range(37, 49));
    let seal2_hex = seal_wire(&seal2);
    let seal3_hex = seal_wire(&seal3);
    let tpl50 = template_call(
        RPC_B,
        Some(&miner_hex),
        &[seal2_hex.as_str(), seal3_hex.as_str()],
    );
    assert!(
        tpl50.get("err").is_none(),
        "both checkpoint seals must pass the gate (response template: {tpl50})"
    );
    assert_eq!(tpl50.get("height").and_then(Value::as_u64), Some(50));
    let root_hex = tpl50
        .get("state_root")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("h=50 checkpoint must carry a non-null state_root ({tpl50})"));
    assert_eq!(root_hex.len(), 64, "state_root is a 32B hex");
    let echo = tpl50
        .get("seals_echo")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("seals_echo missing ({tpl50})"));
    let echo_hexes: Vec<&str> = echo.iter().filter_map(Value::as_str).collect();
    assert_eq!(
        echo_hexes,
        vec![seal2_hex.as_str(), seal3_hex.as_str()],
        "seals_echo must be the byte-exact faces of both seals in order"
    );
    let face50 = assemble_from_template(&tpl50, vec![seal2, seal3], prev_ts + 1);
    let hash50 = submit_hit_ok(RPC_B, &face50, 50);
    let _ = hash50;
    // releases for 5..=36 and 37..=49 landed on top of 1..=4
    let expected_1_49: u64 = (1..=49).map(|h| coinbase_for(h).0).sum();
    assert_eq!(
        acct(RPC_B, &miner_hex)
            .get("balance")
            .and_then(Value::as_u64),
        Some(expected_1_49),
        "checkpoint seal releases must complete the balance to sum(1..=49)"
    );
    println!(
        "txtemplate-seals: phase 4 checkpoint h=50 ACCEPTED with 2 seals; balance = {expected_1_49}"
    );

    // ---- seal-state face after the checkpoint: both ranges union, the
    // carrying height stays out ----
    let resp = rpc_call(
        RPC_B,
        &format!(r#"{{"mine":{{"miner":"{miner_hex}","from":1,"to":50}}}}"#),
    );
    let sealed: std::collections::BTreeSet<u64> = resp["mine"]["sealed"]
        .as_array()
        .expect("sealed array after checkpoint")
        .iter()
        .map(|v| v.as_u64().expect("sealed heights are u64"))
        .collect();
    let expected: std::collections::BTreeSet<u64> = (1..=49).collect();
    assert_eq!(
        sealed, expected,
        "after both seals every mined height 1..=49 is covered; h=50 (the carrier) stays unsealed"
    );

    // ---- phase 5: duplicate-seal overlap rejected at the template ----
    let resp = rpc_call(
        RPC_B,
        &format!(
            r#"{{"template":{{"miner":"{miner_hex}","seals":["{}"]}}}}"#,
            seal1_hex
        ),
    );
    let err = resp.get("err").and_then(Value::as_str).unwrap_or("");
    assert!(
        err.contains("seal[0]") && err.contains("duplicate"),
        "replayed overlapping seal must be rejected as duplicate (response: {resp})"
    );
    println!("txtemplate-seals: phase 5 duplicate-seal rejection ok");

    println!("txtemplate-seals: done; child stopped by the Drop guard");
}
