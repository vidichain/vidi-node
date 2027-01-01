// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Cross-tool drill: the node's `{"status"}.slashing` numbers
//! and this auditor's numbers must be pinned EQUAL by execution, not by
//! definition. The choreography lands one real cross-block double-seal
//! confiscation on a hermetic node (the 2026-11-18 incident shape: an
//! overlapping re-seal over a recorded range), reads the node's counters
//! off `{"status"}`, stops the node, runs THIS binary over the very same
//! ledger, and asserts the four numbers line up — aggregates equal and the
//! event detail equal to its own total.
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
    addr_bytes_of_pk, assemble_block, block_hash_v03, encode_block_v03, encode_seal_v03,
    genesis_anchor, merkle_root, pow_seed_v03, seal_leaf, sign_seal, AssembleParams, BodyV03,
    SealV03,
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

#[test]
fn status_slash_counters_equal_the_auditor_on_the_same_ledger() {
    let seed_m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(83).wrapping_add(19));
    let (m_sk, m_pk) = keys::keypair_from_seed(&seed_m);
    let m_addr = addr_bytes_of_pk(&m_pk);
    let miner_hex = to_hex(&m_addr);

    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("xtaudit_{}_{}", std::process::id(), uniq));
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

    // the honest seal [1..=8] rides h=9 (releases escrow into balance)
    let real: BTreeMap<u64, [u8; 32]> =
        hashes.range(1..=8).map(|(h, hash)| (*h, *hash)).collect();
    let honest = make_seal(&m_sk, &m_pk, &m_addr, &real, true);
    let tpl = rpc_raw(&rpc, &format!(r#"{{"template":{{"miner":"{miner_hex}","seals":["{}"]}}}}"#, to_hex(&encode_seal_v03(&honest).expect("enc"))))
        .get("template")
        .cloned()
        .expect("seal template");
    hit_from_template(&rpc, &tpl, vec![honest], &mut prev, &mut prev_ts, 9);

    // the conflicting OVERLAPPING seal [5..=9] rides h=10, assembled directly:
    // DoubleSeal verdict, offender rejected singly, the miner confiscated
    let overlap: BTreeMap<u64, [u8; 32]> =
        hashes.range(5..=9).map(|(h, hash)| (*h, *hash)).collect();
    let conflicting = make_seal(&m_sk, &m_pk, &m_addr, &overlap, false);
    hit_with_seals_direct(&rpc, &miner_hex, &m_addr, &mut prev, &mut prev_ts, 10, vec![conflicting]);

    // two more plain blocks so the ledger carries post-event history too
    mine_plain(&rpc, &miner_hex, &mut prev, &mut prev_ts, 11);
    mine_plain(&rpc, &miner_hex, &mut prev, &mut prev_ts, 12);

    // the node's side of the equality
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
    assert_eq!(node_events, 1, "exactly one recorded confiscation");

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
        "the audit must be CLEAN on this ledger: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("audit json");

    // THE equality, by execution: the node's counters == the auditor's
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
    assert!(audit_atoms > 0, "the drill must have actually confiscated");

    // the event detail equals its own aggregate (single event: the one
    // double-seal row carries the entire confiscated total)
    let ds = report
        .get("slashed_double_seal")
        .and_then(serde_json::Value::as_array)
        .expect("double-seal events");
    assert_eq!(ds.len(), 1, "exactly one double-seal detail row");
    assert_eq!(
        ds[0].get("total").and_then(serde_json::Value::as_u64),
        Some(audit_atoms),
        "detail == aggregate"
    );
    // the auditor's own supply identity term: on this ledger the recorded
    // events must explain every burned atom
    assert_eq!(
        report.get("slashing_burned").and_then(serde_json::Value::as_u64),
        Some(audit_atoms)
    );
    println!(
        "xtaudit: node {{status}} == vidi-verify on the same ledger - events {} \
         atoms {} (12 blocks, one real cross-block confiscation)",
        audit_events, audit_atoms
    );
}
