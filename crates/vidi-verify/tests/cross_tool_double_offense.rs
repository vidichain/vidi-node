// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! The same-address RE-OFFENSE caliber drill (mirror of the
//! cross_tool_status_slash choreography, extended to TWO confiscations of one
//! miner on a hermetic node):
//!
//!   h=1..8   plain blocks (every coinbase lands in the miner's escrow)
//!   h=9      honest seal [1..=8]  -> releases escrow 1..8 into the balance,
//!            pk registered
//!   h=10     conflicting OVERLAPPING seal [5..=9] (different root, assembled
//!            directly) -> DoubleSeal, confiscation #1 (t1 = Σ c(1..=8))
//!   h=11..16 plain blocks (the conflicting seal released nothing, so escrow
//!            for 9..16 is still outstanding)
//!   h=17     honest seal [9..=16] -> re-funds the balance (t2 = Σ c(9..=16))
//!   h=18     conflicting OVERLAPPING seal [12..=16] -> DoubleSeal,
//!            confiscation #2 (t2) — SAME address, the reason map row is
//!            REPLACED
//!   h=19     plain block (post-event history on the ledger)
//!
//! The node's `{"status"}.slashing` counters are the recorded-state caliber
//! (derived from the reason maps — one row per address, replace semantics),
//! so after the second confiscation they report 1 event / the LATEST total.
//! This auditor reports the same recorded-state aggregation (pinned equal to
//! the node, semantics unchanged — `slashed_events`/`slashed_atoms`), PLUS
//! the per-event replay cumulative (`slashing_events_replayed`/
//! `slashing_atoms_replayed` — both events, re-offenses included). The sound
//! invariant is `slashing_atoms_replayed == slashing_burned`, and the audit
//! must stay CLEAN: the old Σ-map == burned self-check flagged exactly this
//! shape as a finding (the historical defect this drill pins shut).
//!
//! Needs the node binary at `VIDID_GENESIS_EXE` (loud error, never a skip);
//! this crate's own binary rides `CARGO_BIN_EXE_vidi-verify`.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use tnet_core::keys;
use tnet_core::tx;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, block_hash_v03, coinbase_for, encode_block_v03,
    encode_seal_v03, genesis_anchor, merkle_root, pow_seed_v03, seal_leaf, sign_seal,
    AssembleParams, BodyV03, SealV03,
};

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
/// must not leak a node holding its port — the 2026-11-21 gate hang was
/// exactly this leak wedging every later test).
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
    let b = tx::hex_to_bytes(s).expect("hex");
    <[u8; 32]>::try_from(b.as_slice()).expect("32B")
}

fn mine_plain(rpc: &str, miner_hex: &str, prev: &mut [u8; 32], prev_ts: &mut u64, h: u64) {
    let tpl = rpc_raw(rpc, &format!(r#"{{"template":{{"miner":"{miner_hex}"}}}}"#))
        .get("template")
        .cloned()
        .unwrap_or_else(|| panic!("h={h}: template refused"));
    hit_from_template(rpc, &tpl, vec![], prev, prev_ts, h);
}

/// Assemble a block from a plain template's header facts but with the
/// CALLER's seals (the template gate refuses non-Valid seals, so a
/// double-seal block must be assembled directly and submitted through hit).
fn hit_with_seals_direct(
    rpc: &str,
    miner_hex: &str,
    miner: &[u8; 33],
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    h: u64,
    seals: Vec<SealV03>,
) {
    let tpl = rpc_raw(rpc, &format!(r#"{{"template":{{"miner":"{miner_hex}"}}}}"#))
        .get("template")
        .cloned()
        .expect("plain template");
    hit_from_template(rpc, &tpl, seals, prev, prev_ts, h);
    let _ = miner;
}

fn hit_from_template(
    rpc: &str,
    tpl: &serde_json::Value,
    seals: Vec<SealV03>,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    h: u64,
) {
    let params = AssembleParams {
        height: h,
        prev: hex32(tpl.get("prev").and_then(serde_json::Value::as_str).expect("prev")),
        ts: *prev_ts + 1,
        bits: tpl.get("bits").and_then(serde_json::Value::as_u64).expect("bits") as u8,
        miner: tx::hex_to_bytes(tpl.get("miner").and_then(serde_json::Value::as_str).expect("miner"))
            .expect("hex")
            .try_into()
            .expect("33B"),
        state_root: tpl.get("state_root").and_then(serde_json::Value::as_str).map(hex32),
        // The template carries the schedule's demand and the
        // header's fee_burned claim — echo both into the assembled header
        base_fee: tpl
            .get("base_fee")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        fee_burned: tpl
            .get("fee_burned")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
    };
    let mut block = assemble_block(
        &params,
        &BodyV03 {
            seal_votes: Vec::new(),
            txs: vec![],
            seals,
            vouches: vec![],
            service_vouches: vec![],
        },
    )
    .expect("assemble");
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

fn make_seal(
    sk: &[u8],
    pk: &[u8],
    miner: &[u8; 33],
    leaves_of: &BTreeMap<u64, [u8; 32]>,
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
    hit_from_template(rpc, &tpl, vec![seal.clone()], prev, prev_ts, h);
}

#[test]
fn same_address_double_offense_replays_two_events() {
    let seed_m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(83).wrapping_add(19));
    let (m_sk, m_pk) = keys::keypair_from_seed(&seed_m);
    let m_addr = addr_bytes_of_pk(&m_pk);
    let miner_hex = to_hex(&m_addr);

    // the two confiscation totals the choreography below must produce:
    let t1: u64 = (1..=8u64).map(|h| coinbase_for(h).0).sum();
    let t2: u64 = (9..=16u64).map(|h| coinbase_for(h).0).sum();
    assert!(t1 > 0 && t2 > 0);

    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("xtoff_{}_{}", std::process::id(), uniq));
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
    let mut hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    for h in 1..=8u64 {
        mine_plain(&rpc, &miner_hex, &mut prev, &mut prev_ts, h);
        hashes.insert(h, prev);
    }

    // h=9: the honest seal [1..=8] rides the block (releases escrow 1..8
    // into the balance, registers the pk)
    let real: BTreeMap<u64, [u8; 32]> =
        hashes.range(1..=8).map(|(h, hash)| (*h, *hash)).collect();
    let honest = make_seal(&m_sk, &m_pk, &m_addr, &real, true);
    seal_template_hit(&rpc, &miner_hex, &honest, &mut prev, &mut prev_ts, 9);
    hashes.insert(9, prev);

    // h=10: the conflicting OVERLAPPING seal [5..=9] (different root),
    // assembled directly: DoubleSeal verdict, confiscation #1
    let overlap1: BTreeMap<u64, [u8; 32]> =
        hashes.range(5..=9).map(|(h, hash)| (*h, *hash)).collect();
    let conflicting1 = make_seal(&m_sk, &m_pk, &m_addr, &overlap1, false);
    hit_with_seals_direct(
        &rpc,
        &miner_hex,
        &m_addr,
        &mut prev,
        &mut prev_ts,
        10,
        vec![conflicting1],
    );
    hashes.insert(10, prev);

    // h=11..16: plain blocks — the conflicting seal released nothing, so
    // escrow for 9..16 accrues outstanding
    for h in 11..=16u64 {
        mine_plain(&rpc, &miner_hex, &mut prev, &mut prev_ts, h);
        hashes.insert(h, prev);
    }

    // h=17: the honest seal [9..=16] re-funds the slashed balance
    let real2: BTreeMap<u64, [u8; 32]> =
        hashes.range(9..=16).map(|(h, hash)| (*h, *hash)).collect();
    let honest2 = make_seal(&m_sk, &m_pk, &m_addr, &real2, true);
    seal_template_hit(&rpc, &miner_hex, &honest2, &mut prev, &mut prev_ts, 17);
    hashes.insert(17, prev);

    // h=18: the SECOND overlapping seal [12..=16] (different root) — the
    // same address re-offends; its reason-map row gets REPLACED
    let overlap2: BTreeMap<u64, [u8; 32]> =
        hashes.range(12..=16).map(|(h, hash)| (*h, *hash)).collect();
    let conflicting2 = make_seal(&m_sk, &m_pk, &m_addr, &overlap2, false);
    hit_with_seals_direct(
        &rpc,
        &miner_hex,
        &m_addr,
        &mut prev,
        &mut prev_ts,
        18,
        vec![conflicting2],
    );
    hashes.insert(18, prev);

    // h=19: one more plain block so the ledger carries post-event history
    mine_plain(&rpc, &miner_hex, &mut prev, &mut prev_ts, 19);

    // the node's side of the pinned equality: recorded-state caliber — the
    // re-offense REPLACED the row, so the node reports ONE event carrying
    // the LATEST total (a monotonic counter is a state-root semantics
    // change, user-gated — genesis.rs slashing_counters)
    let st = rpc_raw(&rpc, r#"{"status":null}"#)
        .get("status")
        .cloned()
        .expect("status");
    let node_events = st
        .pointer("/slashing/events")
        .and_then(serde_json::Value::as_u64)
        .expect("events");
    let node_atoms = st
        .pointer("/slashing/atoms_total")
        .and_then(serde_json::Value::as_u64)
        .expect("atoms");
    assert_eq!(node_events, 1, "recorded state: the row was replaced");
    assert_eq!(node_atoms, t2, "recorded state: the LATEST confiscation only");
    assert!(t2 < t1 + t2, "the recorded-state sum provably undercounts");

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
        "the audit must be CLEAN on this re-offense ledger (the old Σ-map == \
         burned self-check flagged exactly this shape): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("audit json");

    // recorded-state caliber: unchanged semantics, pinned equal to the node
    let audit_events = report
        .get("slashed_events")
        .and_then(serde_json::Value::as_u64)
        .expect("slashed_events");
    let audit_atoms = report
        .get("slashed_atoms")
        .and_then(serde_json::Value::as_u64)
        .expect("slashed_atoms");
    assert_eq!(node_events, audit_events, "event counts must line up");
    assert_eq!(node_atoms, audit_atoms, "atom totals must line up");

    // the replayed caliber: BOTH events, re-offense included, and the sound
    // invariant holds against the state counter
    let replayed_events = report
        .get("slashing_events_replayed")
        .and_then(serde_json::Value::as_u64)
        .expect("slashing_events_replayed");
    let replayed_atoms = report
        .get("slashing_atoms_replayed")
        .and_then(serde_json::Value::as_u64)
        .expect("slashing_atoms_replayed");
    let burned = report
        .get("slashing_burned")
        .and_then(serde_json::Value::as_u64)
        .expect("slashing_burned");
    assert_eq!(replayed_events, 2, "both confiscations counted");
    assert_eq!(replayed_atoms, t1 + t2, "both confiscation totals summed");
    assert_eq!(burned, t1 + t2);
    assert_eq!(
        replayed_atoms, burned,
        "sound invariant: slashing_atoms_replayed == slashing_burned"
    );

    // the detail row is the REPLACED (latest) event
    let ds = report
        .get("slashed_double_seal")
        .and_then(serde_json::Value::as_array)
        .expect("double-seal events");
    assert_eq!(ds.len(), 1, "replace semantics: exactly one detail row");
    assert_eq!(ds[0].get("total").and_then(serde_json::Value::as_u64), Some(t2));
    assert_eq!(
        ds[0].get("height").and_then(serde_json::Value::as_u64),
        Some(18)
    );
    assert_eq!(
        ds[0].get("addr").and_then(serde_json::Value::as_str),
        Some(miner_hex.as_str())
    );

    println!(
        "xtoff: re-offense drill - node recorded state (1 event / {t2} atoms) == auditor \
         recorded state; auditor replayed caliber counts BOTH events: {replayed_events} \
         events / {replayed_atoms} atoms == burned {burned} (19 blocks, two real \
         cross-block confiscations, same address)"
    );
}
