// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//!
//! The lifetime miss-ladder escalation drill (the miss-ladder face of the
//! phase-2 verifier redesign) — harness idioms mirror
//! `cross_tool_double_offense.rs` exactly: the `VIDID_GENESIS_EXE` seam, a
//! spawned ordering-mode node on a reserved port, the ledger built through
//! real RPC blocks, then the SAME ledger audited by this crate's own
//! binary.
//!
//!   h=1..8    plain blocks (the funder's coinbase lands in escrow)
//!   h=9       honest seal [1..=8] -> releases the escrow into the funder's
//!             balance
//!   h=10      Send txs: funder -> X 42 tVIDI, -> Y 41, -> Z 41
//!   h=11      Lock txs: X/Y/Z lock 40 tVIDI each (draw-eligible stake)
//!   h=12..PIN-1  plain blocks (lock age accrues far past LOCK_AGE_MIN)
//!   h=PIN..PIN+72  draw-regime blocks carrying ONLY Y's and Z's seal
//!             votes — the offender X never votes:
//!               misses at PIN..PIN+2      -> trigger 1, D(1) = 64
//!               (suspended -> X drops out of the draw until PIN+66, and a
//!                trigger's own draw-entry skip outlasts the 20-block
//!                window, so the second window starts clean)
//!               misses at PIN+66..PIN+68  -> trigger 2, D(2) = 128
//!   h=PIN+69..PIN+72  history blocks
//!
//! Node-side witness: the greppable VERIFIER-SUSPEND journal lines carry
//! "suspended 64 blocks" then "suspended 128 blocks" for X's address, in
//! order. Auditor-side witness: the audit must stay CLEAN — the replay is
//! bit-exact, so the escalated `suspended_until` values are pinned by root
//! parity (a second 64-block window would split every later checkpoint
//! root) — and the replay counters report exactly 6 miss events, 2
//! suspensions and 2 fixed 1-tVIDI fines.
//!
//! RUNTIME PRECONDITIONS (loud error, never a skip — the harness
//! convention):
//!   * the node binary at `VIDID_GENESIS_EXE` is the FUSED exe with all
//!     three pins (VERIFIER_MIN_LOCK_HEIGHT / VERIFY_DRAW_HEIGHT /
//!     VERIFY_DISPUTE_HEIGHT) set to the SAME height `PIN` below — the
//!     go-live same-window rule; the shipped-None pins never arm the
//!     draw regime, so a pre-pin exe cannot drive this drill;
//!   * the fused node template accepts the draw-regime seal votes through
//!     the `"seal_votes"` request face.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use tnet_core::keys;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, block_hash_v03, encode_block_v03, encode_seal_v03,
    encode_tx_v03, genesis_anchor, merkle_root, pow_seed_v03, seal_leaf, seal_vote_face_bytes,
    seal_vote_sign, sign_seal, tx_sign_msg, verify_schedule_pins_consistent, AssembleParams,
    BodyV03,
    SealV03, TxV03, TX_KIND_LOCK, TX_KIND_SEND,
};

/// The pinned height: the fused exe must carry all three pins equal to
/// this value (the go-live pin the fleet arm window ships at).
const PIN: u64 = 750;

fn node_exe() -> PathBuf {
    match std::env::var("VIDID_GENESIS_EXE") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => panic!(
            "VIDID_GENESIS_EXE is not set - build the node \
             (vidi-node: cargo build -p tnet-node --bin vidid-genesis) and point \
             the variable at vidid-genesis.exe"
        ),
    }
}

mod common;
use common::{rpc_raw, wait_rpc_ready};

/// Owns the spawned node; kill+reap on EVERY exit path (a panic mid-drill
/// must not leak a node holding its port).
struct NodeGuard(Option<std::process::Child>);
impl NodeGuard {
    fn stop_now(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
impl Drop for NodeGuard {
    fn drop(&mut self) {
        self.stop_now();
    }
}

fn reserve_port() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind :0");
    let port = l.local_addr().expect("addr").port();
    drop(l);
    format!("127.0.0.1:{port}")
}

use tnet_core::hex_encode as to_hex;

fn hex32(s: &str) -> [u8; 32] {
    let b = tnet_core::tx::hex_to_bytes(s).expect("hex");
    <[u8; 32]>::try_from(b.as_slice()).expect("32B")
}

fn fx_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1] = tag;
    a
}

/// One honest ok=true seal vote cast by `a` for height `h` — the same
/// well-formed shape the tnet-core B4 suite signs.
fn vote(a: &Actor, h: u64) -> tnet_core::v03::SealVoteV03 {
    seal_vote_sign(
        &a.sk,
        &a.pk,
        [a.addr[1]; 32],
        a.addr[1] as u64,
        h,
        fx_addr(0x40),
        true,
        [1, 2, 3, 4],
        [a.addr[1]; 32],
        [a.addr[1]; 32],
        [a.addr[1]; 32],
        vec![],
        3_000,
    )
    .expect("vote signs")
}

struct Actor {
    sk: Vec<u8>,
    pk: Vec<u8>,
    addr: [u8; 33],
}

fn actor(tag: u8) -> Actor {
    let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
    let addr = addr_bytes_of_pk(&pk);
    Actor { sk, pk, addr }
}

/// A signed Send/Lock tx (fee 0 — the block's base charge applies the
/// schedule; the genesis face carries fee 0).
fn make_tx(kind: u8, a: &Actor, to: [u8; 33], amount: u64, nonce: u64) -> TxV03 {
    let mut t = TxV03 {
        kind,
        from: a.addr,
        nonce,
        fee: 0,
        to,
        amount,
        ops: vec![],
        gov: None,
        htlc: None,
        challenge: None,
        first_pk: None,
        sig: vec![],
    };
    let msg = tx_sign_msg(&t).expect("tx sign msg");
    t.sig = keys::sign(&a.sk, &msg).expect("tx signs");
    t
}

/// Assemble a block from a template's header facts with the CALLER's body
/// (txs / seal votes), grind the seed, submit through hit.
fn hit_body(
    rpc: &str,
    tpl: &serde_json::Value,
    body: BodyV03,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    h: u64,
) {
    let params = AssembleParams {
        height: h,
        prev: hex32(tpl.get("prev").and_then(serde_json::Value::as_str).expect("prev")),
        ts: *prev_ts + 1,
        bits: tpl.get("bits").and_then(serde_json::Value::as_u64).expect("bits") as u8,
        miner: tnet_core::tx::hex_to_bytes(
            tpl.get("miner").and_then(serde_json::Value::as_str).expect("miner"),
        )
        .expect("hex")
        .try_into()
        .expect("33B"),
        state_root: tpl
            .get("state_root")
            .and_then(serde_json::Value::as_str)
            .map(hex32),
        base_fee: tpl
            .get("base_fee")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        fee_burned: tpl
            .get("fee_burned")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    };
    let mut block = assemble_block(&params, &body).expect("assemble");
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let hash = block_hash_v03(&block).expect("hash");
    let face = to_hex(&encode_block_v03(&block).expect("face"));
    let hit = rpc_raw(rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(serde_json::Value::as_bool),
        Some(true),
        "h={h} accepted: {hit}"
    );
    *prev = hash;
    *prev_ts = params.ts;
}

fn template_of(rpc: &str, miner_hex: &str, seal_votes_hex: &[String]) -> serde_json::Value {
    let votes = serde_json::Value::Array(
        seal_votes_hex
            .iter()
            .map(|v| serde_json::Value::String(v.clone()))
            .collect(),
    );
    rpc_raw(
        rpc,
        &format!(
            r#"{{"template":{{"miner":"{miner_hex}","seals":[],"seal_votes":{votes}}}}}"#,
        ),
    )
    .get("template")
    .cloned()
    .expect("template")
}

fn mine_plain(rpc: &str, miner_hex: &str, prev: &mut [u8; 32], prev_ts: &mut u64, h: u64) {
    let tpl = template_of(rpc, miner_hex, &[]);
    hit_body(
        rpc,
        &tpl,
        BodyV03 {
            seal_votes: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
            service_vouches: vec![],
        },
        prev,
        prev_ts,
        h,
    );
}

/// A draw-regime block: the committee's votes ride the template so the
/// node's preview state root (checkpoint heights) and the assembled body
/// agree, then the same votes ride the assembled body through hit.
fn mine_draw_block(
    rpc: &str,
    miner_hex: &str,
    votes: &[tnet_core::v03::SealVoteV03],
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    h: u64,
) {
    let votes_hex: Vec<String> = votes
        .iter()
        .map(|v| to_hex(&seal_vote_face_bytes(v).expect("vote face")))
        .collect();
    let tpl = template_of(rpc, miner_hex, &votes_hex);
    hit_body(
        rpc,
        &tpl,
        BodyV03 {
            seal_votes: votes.to_vec(),
            txs: vec![],
            seals: vec![],
            vouches: vec![],
            service_vouches: vec![],
        },
        prev,
        prev_ts,
        h,
    );
}

/// Submit a tx to the mempool, then mine it into a block.
fn mine_txs(
    rpc: &str,
    miner_hex: &str,
    txs: &[TxV03],
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    h: u64,
) {
    for t in txs {
        let face = to_hex(&encode_tx_v03(t).expect("tx face"));
        let sub = rpc_raw(rpc, &format!(r#"{{"submit":{{"tx":"{face}"}}}}"#));
        assert!(
            sub.get("err").is_none() && sub.pointer("/submit/err").is_none(),
            "h={h} tx submit refused: {sub}"
        );
    }
    let tpl = template_of(rpc, miner_hex, &[]);
    hit_body(
        rpc,
        &tpl,
        BodyV03 {
            seal_votes: vec![],
            txs: txs.to_vec(),
            seals: vec![],
            vouches: vec![],
            service_vouches: vec![],
        },
        prev,
        prev_ts,
        h,
    );
}

fn make_seal(
    sk: &[u8],
    pk: &[u8],
    miner: &[u8; 33],
    leaves_of: &std::collections::BTreeMap<u64, [u8; 32]>,
    carries_pk: bool,
) -> SealV03 {
    let first = *leaves_of.keys().next().expect("range");
    let last = *leaves_of.keys().next_back().expect("range");
    let ordered: Vec<[u8; 32]> = leaves_of.iter().map(|(h, bh)| seal_leaf(*h, bh)).collect();
    let mut seal = SealV03 {
        carries_pk,
        miner: *miner,
        first_height: first,
        last_height: last,
        count: ordered.len() as u32,
        block_root: merkle_root(&ordered),
        pk: if carries_pk { Some(pk.to_vec()) } else { None },
        sig: Vec::new(),
    };
    sign_seal(sk, pk, &mut seal).expect("sign");
    seal
}

fn seal_template_hit(
    rpc: &str,
    miner_hex: &str,
    seal: &SealV03,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    h: u64,
) {
    // the seal rides the template request the node previews with — the
    // double-offense drill's exact request shape
    let tpl = rpc_raw(
        rpc,
        &format!(
            r#"{{"template":{{"miner":"{miner_hex}","seals":["{}"]}}}}"#,
            to_hex(&encode_seal_v03(seal).expect("enc"))
        ),
    )
    .get("template")
    .cloned()
    .expect("seal template");
    hit_body(
        rpc,
        &tpl,
        BodyV03 {
            seal_votes: vec![],
            txs: vec![],
            seals: vec![seal.clone()],
            vouches: vec![],
            service_vouches: vec![],
        },
        prev,
        prev_ts,
        h,
    );
}

/// Every VERIFIER-SUSPEND journal line for `addr_hex`, as (h, duration)
/// pairs — the journal face the miss writer prints with `println!` (so it
/// lands on the node's captured STDOUT log, the greppable line the
/// operators and the tests read).
fn suspend_lines(stdout_path: &std::path::Path, addr_hex: &str) -> Vec<(u64, u64)> {
    let text = std::fs::read_to_string(stdout_path).expect("node stdout readable");
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.starts_with("VERIFIER-SUSPEND at h=") || !line.contains(addr_hex) {
            continue;
        }
        let h: u64 = line["VERIFIER-SUSPEND at h=".len()..]
            .split(':')
            .next()
            .expect("h field")
            .trim()
            .parse()
            .expect("h parses");
        let d: u64 = line
            .split("suspended ")
            .nth(1)
            .expect("suspended field")
            .split(" blocks")
            .next()
            .expect("duration")
            .parse()
            .expect("duration parses");
        out.push((h, d));
    }
    out
}

#[test]
#[ignore = "requires a pins-Some-EQUAL post-activation node exe — run before pin activation (D-1/activation-gate obligation); unrunnable pre-activation by design, loud-fail preserved for explicit pinned-exe runs"]
fn lifetime_escalation_two_windows_replays_in_both_tools() {
    // the fused exe must carry the three pins on the SAME window — the
    // go-live same-window rule. The shipped-None exe never arms the draw
    // regime, so a pre-pin binary cannot drive this drill (loud error,
    // never a skip).
    if verify_schedule_pins_consistent().is_err() {
        panic!(
            "the lifetime drill requires the FUSED exe with VERIFIER_MIN_LOCK_HEIGHT / \
             VERIFY_DRAW_HEIGHT / VERIFY_DISPUTE_HEIGHT all Some and equal ({PIN}) — \
             the shipped-None pins never arm the draw regime"
        );
    }

    let seed_m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(83).wrapping_add(19));
    let (m_sk, m_pk) = keys::keypair_from_seed(&seed_m);
    let m_addr = addr_bytes_of_pk(&m_pk);
    let miner_hex = to_hex(&m_addr);
    let funder = Actor {
        sk: m_sk,
        pk: m_pk.clone(),
        addr: m_addr,
    };
    // the offender and the two honest committee members
    let x = actor(41);
    let y = actor(42);
    let z = actor(43);
    let tVIDI: u64 = 1_000_000_000;

    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("p1clad_{}_{}", std::process::id(), uniq));
    std::fs::create_dir_all(&dir).expect("tmp dir");
    let rpc = reserve_port();
    let mut cmd = Command::new(node_exe());
    cmd.arg("--mode")
        .arg("ordering")
        .arg("--data")
        .arg(&dir)
        .arg("--rpc")
        .arg(&rpc);
    cmd.env("TN_TEST_SKIP_GPU", "1");
    let out = std::fs::File::create(dir.join("ord-stdout.log")).expect("log");
    let err = std::fs::File::create(dir.join("ord-stderr.log")).expect("log");
    cmd.stdout(Stdio::from(out));
    cmd.stderr(Stdio::from(err));
    let mut node = NodeGuard(Some(cmd.spawn().expect("spawn node")));
    common::register(&dir, &[&rpc]);
    wait_rpc_ready(&rpc, &dir.join("ord-stderr.log"));

    let anchor = genesis_anchor().expect("anchor");
    let mut prev: [u8; 32] = anchor;
    let mut prev_ts: u64 = 0;
    let mut hashes: std::collections::BTreeMap<u64, [u8; 32]> = std::collections::BTreeMap::new();

    // h=1..8: plain blocks fund the funder's escrow
    for h in 1..=8u64 {
        mine_plain(&rpc, &miner_hex, &mut prev, &mut prev_ts, h);
        hashes.insert(h, prev);
    }
    // h=9: the honest seal releases the escrow into the funder's balance
    let real: std::collections::BTreeMap<u64, [u8; 32]> =
        hashes.range(1..=8).map(|(h, hash)| (*h, *hash)).collect();
    let honest = make_seal(&funder.sk, &funder.pk, &funder.addr, &real, true);
    seal_template_hit(&rpc, &miner_hex, &honest, &mut prev, &mut prev_ts, 9);
    hashes.insert(9, prev);

    // h=10: Send txs fund X/Y/Z (X carries 2 tVIDI of spare balance so the
    // two fixed fines actually burn)
    let sends = vec![
        make_tx(TX_KIND_SEND, &funder, x.addr, 42 * tVIDI, 0),
        make_tx(TX_KIND_SEND, &funder, y.addr, 41 * tVIDI, 1),
        make_tx(TX_KIND_SEND, &funder, z.addr, 41 * tVIDI, 2),
    ];
    mine_txs(&rpc, &miner_hex, &sends, &mut prev, &mut prev_ts, 10);
    hashes.insert(10, prev);

    // h=11: Lock txs make X/Y/Z draw-eligible stakers
    let locks = vec![
        make_tx(TX_KIND_LOCK, &x, [0u8; 33], 40 * tVIDI, 0),
        make_tx(TX_KIND_LOCK, &y, [0u8; 33], 40 * tVIDI, 0),
        make_tx(TX_KIND_LOCK, &z, [0u8; 33], 40 * tVIDI, 0),
    ];
    mine_txs(&rpc, &miner_hex, &locks, &mut prev, &mut prev_ts, 11);
    hashes.insert(11, prev);

    // h=12..PIN-1: plain blocks age the locks far past LOCK_AGE_MIN
    for h in 12..PIN {
        mine_plain(&rpc, &miner_hex, &mut prev, &mut prev_ts, h);
        hashes.insert(h, prev);
    }

    // h=PIN..PIN+72: draw-regime blocks. Y and Z attend every height; X
    // never votes, so every block that draws X records a miss.
    for h in PIN..=(PIN + 72) {
        let votes = vec![vote(&y, h), vote(&z, h)];
        mine_draw_block(&rpc, &miner_hex, &votes, &mut prev, &mut prev_ts, h);
        hashes.insert(h, prev);
    }

    // node replay witness: exactly two suspensions for X, D(1) = 64 then
    // D(2) = 128, at the expected heights
    let lines = suspend_lines(&dir.join("ord-stdout.log"), &to_hex(&x.addr));
    assert_eq!(
        lines,
        vec![(PIN + 2, 64), (PIN + 66 + 2, 128)],
        "the node journal must show the D(1)=64 then D(2)=128 escalation at the \
         two-window choreography's heights"
    );

    // stop the node, then audit the very same ledger with THIS tool
    node.stop_now();
    let ledger = dir.join("genesis_ledger.vldg");
    assert!(ledger.exists(), "the ledger must exist: {dir:?}");
    let out = Command::new(env!("CARGO_BIN_EXE_vidi-verify"))
        .arg(&ledger)
        .arg("--json")
        .output()
        .expect("run vidi-verify");
    assert!(
        out.status.success(),
        "the audit must be CLEAN on the escalation ledger (root parity is the \
         auditor's escalation witness — a second 64-block window would split \
         every post-trigger checkpoint root): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("audit json");
    assert_eq!(
        report
            .get("miss_events_replayed")
            .and_then(serde_json::Value::as_u64)
            .expect("miss_events_replayed"),
        6,
        "exactly six drawn-and-absent duties: three misses per window, two windows"
    );
    assert_eq!(
        report
            .get("suspensions_replayed")
            .and_then(serde_json::Value::as_u64)
            .expect("suspensions_replayed"),
        2,
        "exactly two triggers across the two windows"
    );
    assert_eq!(
        report
            .get("miss_fine_replayed")
            .and_then(serde_json::Value::as_u64)
            .expect("miss_fine_replayed"),
        2 * tVIDI,
        "two fixed 1-tVIDI fines — the fine never escalates, only the time does"
    );

    println!(
        "p1clad: lifetime drill - node journal shows D(1)=64 at h={} then D(2)=128 at h={} \
         for the same offender; the auditor replays the ledger CLEAN with {} miss \
         events / {} suspensions / {} fine atoms (two real windows, same address, \
         bit-exact escalation through root parity)",
        PIN + 2,
        PIN + 66 + 2,
        6,
        2,
        2 * tVIDI
    );
}
