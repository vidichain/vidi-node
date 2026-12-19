//! FC-7 — reorg semantics after an authority-override convergence (v0.3 testnet node).
//!
//! One end-to-end choreography against two real `vidid-genesis` processes:
//!
//! 1. A follower is spawned first, pointing at an ordering peer that is NOT yet
//!    listening, so its hit submissions degrade to local acceptance
//!    (`{"hitr":{"ok":true,...,"degraded":true}}` + a loud stderr line).
//! 2. The degraded branch (d1..d4) is mined by M; d4 carries M's aggregation seal
//!    over heights 1..3, which releases M's coinbase escrow into M's spendable
//!    balance. That balance is asserted BEFORE the split is resolved.
//! 3. An ordering node then comes up and builds a competing branch (o1..o4) of
//!    EQUAL sum-of-work. On reconnect the follower ALWAYS converges to the
//!    ordering branch (authority override) by truncating its ledger, replaying,
//!    and requeuing the orphaned txs. Assertions after convergence:
//!    - the follower logged the pure sum-of-work comparison line
//!      (`REORG authority-override: ... -> taking ordering branch ...`);
//!    - the stale seal's release left NO residue: M's balance is 0;
//!    - the mempool holds exactly M's three rolled-back txs, in original block
//!      order; P's rolled-back tx is absent because its (from, nonce) was already
//!      applied on the surviving branch (o2 is P's first spend).
//! 4. o5 flushes the same three M txs through the ordering branch. Assertions:
//!    mempool drains to 0, M's nonce is 3, Q is registered (P's first spend on
//!    the surviving chain), R is NOT registered (P's rolled-back tx was dropped).
//!
//! Zero-amount SEND txs from fresh addresses carrying `first_pk` are valid
//! first-spend registrations under the frozen v0.3 face (the registry entry is
//! written before the tx's own ops run), so recipients can stay synthetic
//! 33-byte arrays with no keys of their own.
//!
//! `TN_TEST_SKIP_GPU=1` skips the GPU recompute and target checks, so blocks can
//! be assembled with a zeroed PoW unit and submitted over the `{"hit"}` RPC.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::keys;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, block_hash_v03, coinbase_for, encode_block_v03,
    genesis_anchor, merkle_root, seal_leaf, sign_seal, tx_id_v03, tx_sign_msg, AssembleParams,
    BodyV03, SealV03, TxV03, TX_KIND_SEND,
};

// shared fleet-drill helpers (FleetLock / wait_listening_port): tests/common/mod.rs
mod common;

// ---------------- small helpers ----------------

/// Lowercase hex (wire form used by every RPC string field).
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|x| format!("{x:02x}")).collect()
}

/// A syntactically valid address v2 (ver byte 0x01 + filler identity); no keys.
fn synth_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = tag;
    }
    a
}

/// Read a u64 out of a JSON object field with a loud failure.
fn u64_field(v: &serde_json::Value, key: &str, ctx: &str) -> u64 {
    v[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{ctx}: field {key:?} missing or not u64 in {v}"))
}

/// Child process handle that is killed (and reaped) on drop, so an assertion
/// failure never leaks listening test nodes.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Spawn one vidid-genesis node with stdout/stderr redirected to log files.
fn spawn_node(args: &[String], out_path: &Path, err_path: &Path) -> KillOnDrop {
    let out = std::fs::File::create(out_path).expect("create stdout log file");
    let err = std::fs::File::create(err_path).expect("create stderr log file");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
    cmd.env("TN_TEST_SKIP_GPU", "1");
    for a in args {
        cmd.arg(a);
    }
    cmd.stdout(out).stderr(err);
    KillOnDrop(cmd.spawn().expect("spawn vidid-genesis"))
}

/// The ordering's pinned-cert fingerprint, read off its own boot stdout
/// (`tls: gossip plane TLS 1.3 fingerprint=<sha16> ...`). Mainnet identity:
/// a follower's gossip dial is fail-closed without `--pin`.
fn ordering_pin(stdout_path: &Path, stderr_path: &Path) -> String {
    let line = common::wait_listening_port(
        &stdout_path.to_path_buf(),
        "tls: gossip plane TLS 1.3 fingerprint=",
        &stderr_path.to_path_buf(),
    );
    line.split_whitespace()
        .next()
        .expect("fingerprint token on the tls boot line")
        .to_string()
}

/// One JSON-line RPC round trip on a fresh TLS link: the node's rpc face is
/// TLS-only under the mainnet identity, so this dials through the pinned
/// rustls face of the registered data dir; TLS has no half-close, so there
/// is no shutdown/drain — the node closes when the stream drops.
fn rpc_call(addr: &str, req: &serde_json::Value) -> serde_json::Value {
    let mut s = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("rpc connect {addr} failed: {e}"));
    s.sock
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("read timeout");
    s.sock
        .set_write_timeout(Some(Duration::from_secs(10)))
        .expect("write timeout");
    s.write_all(req.to_string().as_bytes()).expect("rpc write");
    s.write_all(b"\n").expect("rpc write newline");
    s.flush().expect("rpc flush");
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).expect("rpc read");
    serde_json::from_str(line.trim())
        .unwrap_or_else(|e| panic!("rpc decode from {addr} failed: {e}; raw line: {line:?}"))
}

/// Poll a log file until it contains `needle`; returns the full text.
fn wait_file_contains(path: &Path, needle: &str, secs: u64) -> String {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            if text.contains(needle) {
                return text;
            }
        }
        if Instant::now() >= deadline {
            panic!(
                "log file {} never contained {needle:?} within {secs}s",
                path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// `{"tip":null}` -> (height, hash hex).
fn tip_of(addr: &str) -> (u64, String) {
    let resp = rpc_call(addr, &serde_json::json!({"tip": null}));
    let tip = &resp["tip"];
    (
        u64_field(tip, "height", "tip response"),
        tip["hash"]
            .as_str()
            .unwrap_or_else(|| panic!("tip response missing hash: {resp}"))
            .to_string(),
    )
}

/// `{"acct":{"a":hex}}` -> the inner acct object.
fn acct_of(addr: &str, a: &[u8; 33]) -> serde_json::Value {
    let resp = rpc_call(addr, &serde_json::json!({"acct": {"a": to_hex(&a[..])}}));
    resp["acct"].clone()
}

/// `{"pool":null}` -> the inner pool object ({size, ids}).
fn pool_of(addr: &str) -> serde_json::Value {
    let resp = rpc_call(addr, &serde_json::json!({"pool": null}));
    resp["pool"].clone()
}

/// Submit a block face via `{"hit"}` and assert the verdict shape. When
/// `want_degraded` is set the response must carry `degraded:true` (degraded
/// local acceptance on the follower); otherwise it must NOT.
fn submit_hit(rpc: &str, face: &[u8], want_height: u64, want_degraded: bool, label: &str) {
    let resp = rpc_call(rpc, &serde_json::json!({"hit": {"face": to_hex(face)}}));
    let hitr = &resp["hitr"];
    assert!(
        hitr["ok"] == serde_json::Value::Bool(true),
        "{label}: hit must be accepted, got {resp}"
    );
    if want_degraded {
        assert!(
            hitr["degraded"] == serde_json::Value::Bool(true),
            "{label}: hit must be a DEGRADED local acceptance, got {resp}"
        );
    } else {
        assert_ne!(
            hitr.get("degraded"),
            Some(&serde_json::Value::Bool(true)),
            "{label}: hit must NOT be degraded, got {resp}"
        );
    }
    assert_eq!(
        u64_field(hitr, "height", label),
        want_height,
        "{label}: accepted height mismatch"
    );
}

/// Poll both nodes until their tips agree at exactly `want_height`.
fn wait_tips_match(a: &str, b: &str, want_height: u64, secs: u64) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        let ta = tip_of(a);
        let tb = tip_of(b);
        if ta.0 == want_height && tb.0 == want_height && ta.1 == tb.1 {
            return;
        }
        if Instant::now() >= deadline {
            panic!(
                "chains did not converge at height {want_height} within {secs}s: a={ta:?} b={tb:?}"
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Signed zero-amount (or funded) SEND tx. `first` marks a registry first
/// spend (first_pk witness). `landing_h` stamps the fee for that height's
/// schedule demand BEFORE signing — the fee is preimage input.
#[allow(clippy::too_many_arguments)]
fn make_send(
    sk: &[u8],
    pk: &[u8],
    from: [u8; 33],
    nonce: u64,
    to: [u8; 33],
    amount: u64,
    first: bool,
    landing_h: u64,
) -> TxV03 {
    let mut t = TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from,
        nonce,
        fee: 0,
        to,
        amount,
        ops: Vec::new(),
        gov: None,
        first_pk: if first { Some(pk.to_vec()) } else { None },
        sig: Vec::new(),
        challenge: None,
    };
    common::stamp_drill_fee(landing_h, &mut t);
    let msg = tx_sign_msg(&t).expect("tx sign message builds");
    t.sig = keys::sign(sk, &msg).expect("tx signature");
    t
}

/// Assemble + encode a v0.3 block with a zeroed PoW unit (valid under
/// TN_TEST_SKIP_GPU=1). Returns (wire face, header hash). Heights stay <= 30,
/// so bits is constant START_BITS; state_root stays None below the checkpoint
/// interval.
fn build_block(
    height: u64,
    prev: [u8; 32],
    ts: u64,
    miner: [u8; 33],
    txs: Vec<TxV03>,
    seals: Vec<SealV03>,
) -> (Vec<u8>, [u8; 32]) {
    let params = AssembleParams {
        height,
        prev,
        ts,
        bits: tnet_core::START_BITS as u8,
        miner,
        state_root: None,
        // the header's fee face follows the same schedule the
        // node's accept path demands (0 in the legacy era); fee_burned
        // claims the Σ base charge of the txs riding this block
        base_fee: common::drill_block_base_fee(height),
        fee_burned: common::drill_fee_burned(height, &txs),
    };
    let body = BodyV03 { service_vouches: vec![],
        txs,
        seals,
        vouches: Vec::new(),
        seal_votes: Vec::new(),
    };
    let mut block = assemble_block(&params, &body).expect("block assembles");
    // honest envelope->seed binding (the node recomputes it from the header)
    block.header.unit.seed = tnet_core::v03::pow_seed_v03(&block.header, block.header.unit.nonce)
        .expect("seed recomputes");
    let hash = block_hash_v03(&block).expect("block hash computes");
    let face = encode_block_v03(&block).expect("block encodes");
    (face, hash)
}

// ---------------- the test ----------------

#[test]
fn fc7_reorg_semantics() {
    // Loud, patient arbitration against a concurrent cargo-test invocation
    // running another fleet drill (see common::FleetLock).
    let _fleet = common::FleetLock::acquire("fc7");
    // ---- phase 0: identities, ports, dirs, spawn the follower first ----
    // M: the degraded-branch miner (escrow + seal); P: a second spender whose
    // nonce-0 tx exists on BOTH branches in different forms.
    let (m_sk, m_pk) = keys::keypair_from_seed(&[1u8; 32]);
    let m_addr = addr_bytes_of_pk(&m_pk);
    let (p_sk, p_pk) = keys::keypair_from_seed(&[2u8; 32]);
    let p_addr = addr_bytes_of_pk(&p_pk);
    // Recipients are synthetic addresses (ver byte + filler); they receive 0.
    let addr_a = synth_addr(0xA1);
    let addr_b = synth_addr(0xB2);
    let addr_c = synth_addr(0xC3);
    let addr_r = synth_addr(0x52);
    let addr_q = synth_addr(0x51);
    // M2: the ordering-branch miner, a real identity distinct from M (it
    // signs the o-branch seal that funds its own spend under fees).
    let (m2_sk, m2_pk) = keys::keypair_from_seed(&[3u8; 32]);
    let m2 = addr_bytes_of_pk(&m2_pk);

    // PRE-KNOWN PEER ADDRESS exemption: ordering_gossip keeps
    // its HELD reservation — the follower spawns FIRST with --peer already
    // pointing at this address while nobody listens on it (that IS the
    // degraded-mode setup), and the held reservation must survive the whole
    // multi-minute degraded sequence below without an outside process
    // claiming it. `:0`+learn cannot express this. Both RPC ports ride `:0`
    // and are learned off each node's own listening line.
    let ordering_gossip_r = common::reserve_port();
    let ordering_gossip = format!("127.0.0.1:{}", ordering_gossip_r.port());

    let uniq = format!(
        "fc7_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    );
    let base = std::env::temp_dir().join(uniq);
    std::fs::create_dir_all(&base).expect("temp base dir");
    let follower_data = base.join("follower");
    let ordering_data = base.join("ordering");
    std::fs::create_dir_all(&follower_data).expect("follower data dir");
    std::fs::create_dir_all(&ordering_data).expect("ordering data dir");
    let follower_out = base.join("follower.out.log");
    let follower_err = base.join("follower.err.log");
    let ordering_out = base.join("ordering.out.log");
    let ordering_err = base.join("ordering.err.log");
    println!("fc7: temp base dir = {}", base.display());

    // One strictly increasing clock shared by both chains; every ts stays
    // strictly above the chain's previous ts and within the future-skew bound.
    let mut ts_clock = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let anchor = genesis_anchor().expect("genesis anchor");

    // The follower points at the ordering gossip address before it exists; the
    // follower retries forever — that is exactly the setup for degraded mode.
    // Harvest the ordering's pinned-cert fingerprint BEFORE the follower
    // spawns: the degraded premise needs the peer ABSENT at follower boot,
    // but under the mainnet identity the follower's gossip dial is
    // fail-closed without --pin. Boot the ordering once on a throwaway `:0`
    // gossip port (the reserved peer address stays untouched), read the
    // fingerprint off its boot line, stop it — the phase-3 ordering spawn
    // reloads the byte-identical cert from the same data dir.
    let boot_args = vec![
        "--mode".to_string(),
        "ordering".to_string(),
        "--data".to_string(),
        ordering_data.display().to_string(),
        "--rpc".to_string(),
        "127.0.0.1:0".to_string(),
        "--gossip".to_string(),
        "127.0.0.1:0".to_string(),
    ];
    let boot_out = base.join("ordering-boot.out.log");
    let boot_err = base.join("ordering-boot.err.log");
    let boot = spawn_node(&boot_args, &boot_out, &boot_err);
    let ordering_pin_arg = format!("ordering={}", ordering_pin(&boot_out, &boot_err));
    drop(boot); // kill + reap; the reserved peer address was never bound
    println!("phase 0: ordering cert pin harvested ({ordering_pin_arg}), boot node stopped");
    println!("phase 0: spawn follower (peer {ordering_gossip} not yet listening)");
    let follower_args = vec![
        "--mode".to_string(),
        "follower".to_string(),
        "--data".to_string(),
        follower_data.display().to_string(),
        "--rpc".to_string(),
        "127.0.0.1:0".to_string(),
        "--peer".to_string(),
        ordering_gossip.clone(),
        "--pin".to_string(),
        ordering_pin_arg,
    ];
    let follower = spawn_node(&follower_args, &follower_out, &follower_err);
    // the learn IS the readiness gate (bind precedes print)
    let follower_rpc = common::wait_listening_port(&follower_out, "node rpc listening on ", &follower_err);
    // TLS-only rpc face (mainnet identity): pin the data dir's cert
    common::node_tls::register(&follower_data, &[&follower_rpc]);
    wait_file_contains(&follower_err, "TEST MODE", 10);
    wait_file_contains(&follower_err, "NEVER deploy", 10);

    // ---- phase 1: degraded branch d1..d5 on the follower rpc ----
    // (a fee-bearing tx debits the sender's balance, which
    // only a seal-released escrow can fund — so M first mines three empty
    // blocks, d4's seal releases their escrow, and d5 carries the txs.)
    println!("phase 1: degraded branch d1..d5 (miner = M)");
    let mut d_prev = anchor;
    let mut hash_d = [anchor, [0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]];
    for h in 1..=3u64 {
        ts_clock += 5;
        let (face, hash) = build_block(h, d_prev, ts_clock, m_addr, vec![], vec![]);
        submit_hit(&follower_rpc, &face, h, true, "d-empty");
        wait_file_contains(&follower_err, "DEGRADED local acceptance", 15);
        hash_d[h as usize] = hash;
        d_prev = hash;
    }

    // d4: the seal block. The seal covers heights 1..3, all mined by M on this
    // branch; count = 3, last_height < carrying block height (strict), signed
    // by M with the inline pk (carries_pk). The release funds M's balance
    // exactly enough to pay the fees the d5 txs carry.
    let leaves = vec![
        seal_leaf(1, &hash_d[1]),
        seal_leaf(2, &hash_d[2]),
        seal_leaf(3, &hash_d[3]),
    ];
    let seal_root = merkle_root(&leaves);
    let mut seal = SealV03 {
        carries_pk: true,
        miner: m_addr,
        first_height: 1,
        last_height: 3,
        count: 3,
        block_root: seal_root,
        pk: Some(m_pk.clone()),
        sig: Vec::new(),
    };
    sign_seal(&m_sk, &m_pk, &mut seal).expect("seal signs");
    ts_clock += 5;
    let (face_d4, hash_d4) = build_block(4, d_prev, ts_clock, m_addr, vec![], vec![seal]);
    submit_hit(&follower_rpc, &face_d4, 4, true, "d4");
    wait_file_contains(&follower_err, "DEGRADED local acceptance", 15);
    d_prev = hash_d4;

    {
        let (fh, fhash) = tip_of(&follower_rpc);
        assert_eq!(fh, 4, "follower tip height after d4");
        assert_eq!(fhash, to_hex(&hash_d4[..]), "follower tip hash after d4");
    }

    // ---- phase 2: the seal released M's escrow on the degraded branch ----
    // Miner coinbase goes to escrow, not spendable balance; the seal covering
    // 1..3 releases exactly the miner shares of coinbase_for(1..3).
    println!("phase 2: assert M's escrow release on the degraded branch");
    let expected_released = coinbase_for(1).0 + coinbase_for(2).0 + coinbase_for(3).0;
    let acct_m = acct_of(&follower_rpc, &m_addr);
    assert_eq!(
        u64_field(&acct_m, "balance", "acct M (degraded branch)"),
        expected_released,
        "seal over 1..3 must release the miner shares of coinbase_for(1)+coinbase_for(2)+coinbase_for(3)"
    );

    // d5: the funded txs. Every M tx carries its pk witness: after the
    // authority override the surviving chain has NEVER seen the degraded
    // registration, so the flush block must be able to (re-)register M from
    // its own body. Body order matters — P's funding send lands BEFORE P's
    // first spend, so the sequential in-block apply credits P's balance
    // before p_tx_r's fee debit.
    let m_tx_a = make_send(&m_sk, &m_pk, m_addr, 0, addr_a, 0, true, 5);
    let m_tx_b = make_send(&m_sk, &m_pk, m_addr, 1, addr_b, 0, true, 5);
    let m_fund_p = make_send(&m_sk, &m_pk, m_addr, 2, p_addr, 2_000_000, false, 5);
    let m_tx_c = make_send(&m_sk, &m_pk, m_addr, 3, addr_c, 0, true, 5);
    let p_tx_r = make_send(&p_sk, &p_pk, p_addr, 0, addr_r, 0, true, 5);
    ts_clock += 5;
    let (face_d5, hash_d5) = build_block(
        5,
        d_prev,
        ts_clock,
        m_addr,
        vec![
            m_tx_a.clone(),
            m_tx_b.clone(),
            m_fund_p.clone(),
            m_tx_c.clone(),
            p_tx_r.clone(),
        ],
        vec![],
    );
    submit_hit(&follower_rpc, &face_d5, 5, true, "d5");
    wait_file_contains(&follower_err, "DEGRADED local acceptance", 15);
    {
        let (fh, fhash) = tip_of(&follower_rpc);
        assert_eq!(fh, 5, "follower tip height after d5");
        assert_eq!(fhash, to_hex(&hash_d5[..]), "follower tip hash after d5");
    }

    // ---- phase 3: spawn the ordering node; build the competing branch ----
    println!("phase 3: spawn ordering node (rpc on :0, gossip {ordering_gossip})");
    let ordering_args = vec![
        "--mode".to_string(),
        "ordering".to_string(),
        "--data".to_string(),
        ordering_data.display().to_string(),
        "--rpc".to_string(),
        "127.0.0.1:0".to_string(),
        "--gossip".to_string(),
        ordering_gossip.clone(),
    ];
    drop(ordering_gossip_r);
    let ordering = spawn_node(&ordering_args, &ordering_out, &ordering_err);
    let ordering_rpc =
        common::wait_listening_port(&ordering_out, "node rpc listening on ", &ordering_err);
    common::node_tls::register(&ordering_data, &[&ordering_rpc]);
    wait_file_contains(&ordering_err, "TEST MODE", 10);

    println!("phase 4: ordering branch o1..o5 (miner = M2; equal sum-of-work)");
    // o1..o3 empty (escrow grows), o4's seal releases M2's escrow, o5 funds
    // P and M on the SURVIVING chain (body order: P's funding lands BEFORE
    // P's first spend so the sequential apply credits P before its fee).
    let mut o_prev = anchor;
    let mut hash_o = [anchor, [0u8; 32], [0u8; 32], [0u8; 32]];
    for h in 1..=3u64 {
        ts_clock += 5;
        let (face, hash) = build_block(h, o_prev, ts_clock, m2, vec![], vec![]);
        submit_hit(&ordering_rpc, &face, h, false, "o-empty");
        hash_o[h as usize] = hash;
        o_prev = hash;
    }
    let leaves_o = vec![
        seal_leaf(1, &hash_o[1]),
        seal_leaf(2, &hash_o[2]),
        seal_leaf(3, &hash_o[3]),
    ];
    let mut seal_o = SealV03 {
        carries_pk: true,
        miner: m2,
        first_height: 1,
        last_height: 3,
        count: 3,
        block_root: merkle_root(&leaves_o),
        pk: Some(m2_pk.clone()),
        sig: Vec::new(),
    };
    sign_seal(&m2_sk, &m2_pk, &mut seal_o).expect("ordering seal signs");
    ts_clock += 5;
    let (face_o4, hash_o4) = build_block(4, o_prev, ts_clock, m2, vec![], vec![seal_o]);
    submit_hit(&ordering_rpc, &face_o4, 4, false, "o4");
    o_prev = hash_o4;

    // o5: P's first spend on the SURVIVING chain (nonce 0 -> Q). This is what
    // later makes P's rolled-back degraded tx un-requeueable.
    let m2_fund_p = make_send(&m2_sk, &m2_pk, m2, 0, p_addr, 10_000_000, false, 5);
    let m2_fund_m = make_send(&m2_sk, &m2_pk, m2, 1, m_addr, 10_000_000, false, 5);
    let p_tx_q = make_send(&p_sk, &p_pk, p_addr, 0, addr_q, 0, true, 5);
    ts_clock += 5;
    let (face_o5, hash_o5) = build_block(
        5,
        o_prev,
        ts_clock,
        m2,
        vec![m2_fund_p, m2_fund_m, p_tx_q.clone()],
        vec![],
    );
    submit_hit(&ordering_rpc, &face_o5, 5, false, "o5");

    {
        let (oh, ohash) = tip_of(&ordering_rpc);
        assert_eq!(oh, 5, "ordering tip height after o5");
        assert_eq!(ohash, to_hex(&hash_o5[..]), "ordering tip hash after o5");
    }

    // ---- phase 5: authority-override convergence + post-reorg assertions ----
    println!("phase 5: wait for the follower to converge to the ordering branch");
    wait_tips_match(&follower_rpc, &ordering_rpc, 5, 90);

    // The follower must have logged the pure sum-of-work comparison and the
    // authority-override decision.
    let ftxt = wait_file_contains(&follower_out, "REORG authority-override", 15);
    assert!(
        ftxt.contains("taking ordering branch"),
        "override log must declare the ordering branch decision"
    );
    for line in ftxt
        .lines()
        .filter(|l| l.contains("REORG authority-override"))
    {
        println!("  follower log: {line}");
    }

    // (a) no residue: the stale seal's release must NOT survive the reorg.
    //     The surviving chain funds M exactly once — o5's m2_fund_m carries
    //     10M atoms; a stale-seal residue would be billions of released
    //     coinbase atoms on top of that.
    let acct_m = acct_of(&follower_rpc, &m_addr);
    assert_eq!(
        u64_field(&acct_m, "balance", "acct M (after reorg)"),
        10_000_000,
        "surviving balance must be exactly the o5 funding — the stale seal release left no residue"
    );

    // (b)+(c) mempool requeue: M's four rolled-back txs in original block
    // order; P's nonce-0 tx is dropped because o5 already applied
    // (P, nonce 0) on the surviving chain.
    let pool = pool_of(&follower_rpc);
    assert_eq!(
        u64_field(&pool, "size", "pool (after reorg)"),
        4,
        "exactly M's four rolled-back txs must be requeued"
    );
    let ids: Vec<String> = pool["ids"]
        .as_array()
        .unwrap_or_else(|| panic!("pool ids must be an array, got {pool}"))
        .iter()
        .map(|v| v.as_str().expect("pool id is a string").to_string())
        .collect();
    let id_a = tx_id_v03(&m_tx_a).expect("tx id (M n0)");
    let id_b = tx_id_v03(&m_tx_b).expect("tx id (M n1)");
    let id_fund = tx_id_v03(&m_fund_p).expect("tx id (M n2 fund)");
    let id_c = tx_id_v03(&m_tx_c).expect("tx id (M n3)");
    let want_ids = vec![
        to_hex(&id_a[..]),
        to_hex(&id_b[..]),
        to_hex(&id_fund[..]),
        to_hex(&id_c[..]),
    ];
    assert_eq!(
        ids, want_ids,
        "requeue must preserve original block order: M n0 (d5), M n1 (d5), M n2 fund (d5), M n3 (d5)"
    );
    let id_p = tx_id_v03(&p_tx_r).expect("tx id (P n0 degraded)");
    assert!(
        !ids.contains(&to_hex(&id_p[..])),
        "P's nonce-0 tx must NOT be requeued: (from, nonce) already applied on the surviving chain"
    );

    // ---- phase 6: flush o6 with the requeued txs; drain + registry checks ----
    println!("phase 6: flush o6 carrying the four requeued M txs");
    ts_clock += 5;
    let (face_o6, hash_o6) = build_block(
        6,
        hash_o5,
        ts_clock,
        m2,
        vec![
            m_tx_a.clone(),
            m_tx_b.clone(),
            m_fund_p.clone(),
            m_tx_c.clone(),
        ],
        vec![],
    );
    submit_hit(&ordering_rpc, &face_o6, 6, false, "o6");
    {
        let (oh, ohash) = tip_of(&ordering_rpc);
        assert_eq!(oh, 6, "ordering tip height after o6");
        assert_eq!(ohash, to_hex(&hash_o6[..]), "ordering tip hash after o6");
    }
    wait_tips_match(&follower_rpc, &ordering_rpc, 6, 90);

    let pool = pool_of(&follower_rpc);
    assert_eq!(
        u64_field(&pool, "size", "pool (after o6)"),
        0,
        "the mempool must drain once o6 applies the requeued txs"
    );
    let acct_m = acct_of(&follower_rpc, &m_addr);
    assert_eq!(
        u64_field(&acct_m, "nonce", "acct M (after o6)"),
        4,
        "M's four txs must have applied in array order inside o6"
    );
    // registration is a SENDER concept (first-spend pk registry): P spent on
    // the surviving chain via o5, so P — not the recipient Q — must be
    // registered; Q only carries a zero-value balance entry
    let acct_p = acct_of(&follower_rpc, &p_addr);
    assert_eq!(
        acct_p["registered"],
        serde_json::Value::Bool(true),
        "P must be registered via its first spend on the surviving chain (o5)"
    );
    let acct_r = acct_of(&follower_rpc, &addr_r);
    assert_eq!(
        acct_r["registered"],
        serde_json::Value::Bool(false),
        "R must NOT be registered: P's degraded tx was dropped from the requeue"
    );

    // ---- phase 7: tear down ----
    println!("phase 7: killing both nodes");
    drop(ordering);
    drop(follower);
    println!("fc7_reorg_semantics: PASS");
}
