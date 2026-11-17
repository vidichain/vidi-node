//! TX-TEMPLATE integration test: the miner block template verb (T1-node
//! template, 2026-11-17).
//! =========================================================================
//! Fixed ports 19520 (rpc) / 19521 (gossip) per dispatch assignment
//! (T1-miner owns 19200+, W2a owns 1911x/1951x). Single ordering node,
//! TN_TEST_SKIP_GPU=1, temp data dir, Drop guard kills the child on every
//! exit path. Choreography:
//!   1. Template at h=1: full response shape — height, prev (genesis anchor),
//!      bits, prev_ts, state_root null (h % 50 != 0), txs empty, seals_echo
//!      empty, miner echo of the placeholder identity.
//!   2. Negatives: a request carrying seals is EXPLICITLY rejected (no
//!      standalone seal decode on the pub face yet — never silently
//!      ignored); a malformed miner hex is rejected.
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
    addr_bytes_of_pk, assemble_block, encode_block_v03, pow_seed_v03, tx_sign_msg, AssembleParams,
    BodyV03, TxV03, TX_KIND_SEND,
};

const RPC_ADDR: &str = "127.0.0.1:19520";
const GOSSIP_ADDR: &str = "127.0.0.1:19521";

// ---------------- node process handling (kill on every exit path) ----------------

struct NodeProc {
    child: Child,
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
    fn spawn(&mut self, data_dir: &Path) {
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
            .arg(RPC_ADDR)
            .arg("--gossip")
            .arg(GOSSIP_ADDR);
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd.spawn().unwrap_or_else(|e| panic!("spawn vidid-genesis: {e}"));
        self.node = Some(NodeProc { child, stdout_path, stderr_path });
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
fn rpc_call(request: &str) -> Value {
    let stream =
        TcpStream::connect(RPC_ADDR).unwrap_or_else(|e| panic!("connect node rpc: {e}"));
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut stream = stream;
    stream.write_all(request.as_bytes()).expect("write rpc request");
    stream.write_all(b"\n").expect("write rpc newline");
    stream.flush().expect("flush rpc request");
    let _ = stream.shutdown(std::net::Shutdown::Write);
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

fn pool_size() -> u64 {
    rpc_call(r#"{"pool":null}"#)
        .get("pool")
        .and_then(|p| p.get("size"))
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("pool response missing size"))
}

// ---------------- tx / block construction ----------------

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn signed_send(sk: &[u8], pk: &[u8]) -> TxV03 {
    let mut t = TxV03 {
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
        first_pk: Some(pk.to_vec()),
        sig: Vec::new(),
    };
    let msg = tx_sign_msg(&t).expect("tx sign msg");
    t.sig = keys::sign_checked(sk, pk, &msg).expect("sign tx");
    t
}

/// Assemble a block exactly the way a miner would from the template face:
/// template fields verbatim, empty body, unit zeroed then seed recomputed
/// (honest envelope binding, accepted under TN_TEST_SKIP_GPU=1).
fn build_from_template(
    height: u64,
    prev: [u8; 32],
    ts: u64,
    bits: u8,
    state_root: Option<[u8; 32]>,
    miner: [u8; 33],
) -> String {
    let params = AssembleParams {
        height,
        prev,
        ts,
        bits,
        miner,
        state_root,
        base_fee: 0,
        fee_burned: 0,
    };
    let mut block =
        assemble_block(&params, &BodyV03 { txs: vec![], seals: vec![], vouches: vec![] })
            .expect("assemble template block");
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    to_hex(&encode_block_v03(&block).expect("encode block"))
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).unwrap_or_else(|e| panic!("bad hex32 {s}: {e}"));
    <[u8; 32]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("hex32 not 32B: {s}"))
}

// ---------------- the drill ----------------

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
    kid.spawn(&dir);
    wait_rpc_ready(RPC_ADDR);

    // ---- phase 1: shape at h=1 ----
    let r1 = rpc_call(r#"{"template":null}"#);
    let tpl = r1
        .get("template")
        .unwrap_or_else(|| panic!("template response missing template object: {r1}"));
    assert_eq!(tpl.get("height").and_then(Value::as_u64), Some(1), "height = tip+1");
    let anchor = genesis_anchor_hex();
    assert_eq!(tpl.get("prev").and_then(Value::as_str), Some(anchor.as_str()));
    assert!(tpl.get("bits").and_then(Value::as_u64).is_some(), "bits must be present");
    assert_eq!(tpl.get("prev_ts").and_then(Value::as_u64), Some(0), "no blocks yet");
    assert!(
        tpl.get("state_root").map(Value::is_null) == Some(true),
        "h=1 is no checkpoint: state_root must be null ({tpl})"
    );
    assert_eq!(tpl.get("txs").and_then(Value::as_array).map(|a| a.len()), Some(0));
    assert_eq!(tpl.get("seals_echo").and_then(Value::as_array).map(|a| a.len()), Some(0));
    let miner_hex =
        tpl.get("miner").and_then(Value::as_str).unwrap_or_else(|| panic!("miner echo missing"));
    assert_eq!(miner_hex.len(), 66, "miner echo is a 33B hex identity");
    println!("txtemplate: phase 1 shape ok at h=1 (prev=anchor)");

    // ---- phase 2: explicit negatives (seals, bad miner hex) ----
    let seals_resp = rpc_call(r#"{"template":{"seals":["aabb"]}}"#);
    assert!(
        seals_resp
            .get("err")
            .and_then(Value::as_str)
            .map(|e| e.contains("seals not supported"))
            == Some(true),
        "seals-carrying request must be explicitly rejected: {seals_resp}"
    );
    let bad_miner = rpc_call(r#"{"template":{"miner":"zz.not-hex"}}"#);
    assert!(
        bad_miner.get("err").is_some(),
        "malformed miner hex must err: {bad_miner}"
    );
    println!("txtemplate: phase 2 negatives ok (seals rejected, bad miner rejected)");

    // ---- phase 3: pinned-prefix truncation + eviction is real ----
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let (sk, pk) = keys::keypair_from_seed(&seed);
    let t = signed_send(&sk, &pk);
    let face = tnet_core::v03::encode_tx_v03(&t).expect("encode tx");
    let sub = rpc_call(&format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&face)));
    assert_eq!(
        sub.get("ok").and_then(Value::as_bool),
        Some(true),
        "admission must pass for a well-formed signed tx (response: {sub})"
    );
    assert_eq!(pool_size(), 1, "tx pooled before the template call");
    // the transition runs for real: zero balance -> the tx cannot be the
    // pinned prefix -> it is evicted, response txs stays empty
    let tpl2 = rpc_call(r#"{"template":null}"#)
        .get("template")
        .unwrap_or_else(|| panic!("missing template object"))
        .clone();
    assert_eq!(
        tpl2.get("txs").and_then(Value::as_array).map(|a| a.len()),
        Some(0),
        "zero-balance tx must be truncated out of the pinned prefix: {tpl2}"
    );
    assert_eq!(pool_size(), 0, "the rejected tx must be evicted from the mempool");
    println!("txtemplate: phase 3 transition-backed truncation + eviction ok");

    // ---- phase 4: fifty blocks mined purely from templates ----
    let miner = tx::hex_to_bytes(miner_hex).expect("miner echo hex");
    let miner: [u8; 33] = miner.try_into().expect("miner echo 33B");
    let mut prev = hex32(&anchor);
    let mut prev_ts: u64 = 0;
    for h in 1..=50u64 {
        let rt = rpc_call(r#"{"template":null}"#);
        let tpl = rt
            .get("template")
            .unwrap_or_else(|| panic!("h={h}: missing template object: {rt}"));
        assert_eq!(tpl.get("height").and_then(Value::as_u64), Some(h));
        assert_eq!(tpl.get("prev").and_then(Value::as_str), Some(to_hex(&prev).as_str()));
        assert_eq!(tpl.get("prev_ts").and_then(Value::as_u64), Some(prev_ts));
        let bits = tpl
            .get("bits")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("h={h}: bits missing")) as u8;
        let state_root = match tpl.get("state_root").and_then(Value::as_str) {
            Some(s) => Some(hex32(s)),
            None => None,
        };
        if h % 50 == 0 {
            assert!(
                state_root.is_some(),
                "h={h} is a checkpoint: template must carry the state root ({tpl})"
            );
        } else {
            assert!(
                state_root.is_none(),
                "h={h} is no checkpoint: template state_root must be null ({tpl})"
            );
        }
        let face = build_from_template(h, prev, prev_ts + 1, bits, state_root, miner);
        let hit = rpc_call(&format!(r#"{{"hit":{{"face":"{}"}}}}"#, face));
        assert_eq!(
            hit.get("hitr").and_then(|x| x.get("ok")).and_then(Value::as_bool),
            Some(true),
            "h={h}: block built from the template must be accepted (response: {hit})"
        );
        prev = hex32(hit.get("hitr").and_then(|x| x.get("hash")).and_then(Value::as_str).unwrap_or_else(
            || panic!("h={h}: hitr missing hash"),
        ));
        prev_ts += 1;
    }
    let tip = rpc_call(r#"{"tip":null}"#)
        .get("tip")
        .and_then(|t| t.get("height"))
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("tip response missing height"));
    assert_eq!(tip, 50, "fifty template-mined blocks must land");
    println!("txtemplate: phase 4 mined 1..=50 from templates; h=50 checkpoint root accepted");

    // ---- phase 5: Kid Drop stops the child on this AND the panic path ----
    println!("txtemplate: done; child stopped by the Drop guard");
}

fn genesis_anchor_hex() -> String {
    // the node's tip at h=0 is the genesis anchor (spec §7.3); derive it the
    // same way the node does instead of pinning a literal
    use tnet_core::v03::{block_hash_v03, genesis_header};
    let block = tnet_core::v03::BlockV03 {
        header: genesis_header(),
        body: BodyV03 { txs: vec![], seals: vec![], vouches: vec![] },
    };
    to_hex(&block_hash_v03(&block).expect("genesis anchor"))
}
