// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Batch 34i M2b step-5 live drill (#[ignore] — manual evidence run): the
//! REAL wallet binary pays on a REAL node with fees active, and the ledger
//! replays byte-conservingly across a restart.
//!
//!   VIDID_GENESIS_EXE — the node binary (loud error, never a skip)
//!   VIDID_WALLET_EXE  — the wallet binary (loud error, never a skip)
//!
//!   phase F — funding: the wallet's key mines h=1..=4 (coinbase -> escrow),
//!             seals [1..=4] at h=5, releasing the balance
//!   phase W — THE WALLET PATH: `vidi-wallet send` prices from the node's
//!             {"status"} face (fee_from_status, 2 blocks of headroom),
//!             signs LAST, submits; the tx pools with fee > 0
//!   phase M — the tx is mined at h=6 through the template (echo face);
//!             burn == landing base × weight, tip = fee - burn > 0 (W mines)
//!   phase A — per-atom accounting: recipient == amount, payer ==
//!             funded - amount - fee + tip, global conservation over the
//!             ACTUAL burn
//!   phase R — RESTART: the node is killed and respawned on the SAME data
//!             dir; the boot IS the replay (a red replay fails readiness),
//!             and tip/balances must come back identical
//!
//! The full transcript (status face, wallet stdout/stderr, per-phase
//! numbers) is println'd for the evidence record.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use tnet_core::keys;
use tnet_core::tx;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, block_hash_v03, coinbase_for, decode_tx_v03,
    encode_block_v03, encode_seal_v03, genesis_anchor, merkle_root, pow_seed_v03, seal_leaf,
    sign_seal, AssembleParams, BodyV03, SealV03,
};

fn exe_of(var: &str, what: &str) -> PathBuf {
    match std::env::var(var) {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => panic!(
            "{var} is not set - build the binary first and point the variable \
             at it ({what})"
        ),
    }
}

/// Owns the spawned node; kill+reap on EVERY exit path (the 2026-11-21 gate
/// hang was a leaked node wedging every later test).
struct NodeGuard(Option<std::process::Child>);

impl NodeGuard {
    fn spawn(dir: &Path, rpc: &str, tag: &str) -> (NodeGuard, PathBuf) {
        let stdout_path = dir.join(format!("{tag}-stdout.log"));
        let out = std::fs::File::create(&stdout_path).expect("stdout log");
        let err = std::fs::File::create(dir.join(format!("{tag}-stderr.log"))).expect("stderr log");
        let mut cmd = Command::new(exe_of("VIDID_GENESIS_EXE", "the node"));
        cmd.arg("--mode").arg("ordering").arg("--data").arg(dir);
        // batch 34n 2b-ii: the gossip side previously rode the hardcoded
        // 127.0.0.1:9212 default (no --gossip was passed at all) — the
        // no-consumer case rides `:0` directly. the rpc address stays a
        // parameter: the phase-R restart is a SAME-PORT restart (fc8 class)
        // and rebinds the LEARNED address explicitly.
        cmd.arg("--gossip").arg("127.0.0.1:0");
        cmd.arg("--rpc").arg(rpc);
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out));
        cmd.stderr(Stdio::from(err));
        let child = cmd.spawn().expect("spawn vidid-genesis");
        (NodeGuard(Some(child)), stdout_path)
    }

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

fn rpc_raw(addr: &str, request: &str) -> serde_json::Value {
    let stream = TcpStream::connect(addr).expect("connect node rpc");
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut stream = stream;
    stream.write_all(request.as_bytes()).expect("write rpc");
    stream.write_all(b"\n").expect("write newline");
    stream.flush().expect("flush rpc");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read rpc response");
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
    serde_json::from_str(line.trim()).expect("rpc json")
}

fn u64_field(v: &serde_json::Value, pointer: &str, ctx: &str) -> u64 {
    v.pointer(pointer)
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_else(|| panic!("{ctx}: {pointer} missing/not u64 in {v}"))
}

fn acct(addr: &str, hex66: &str) -> serde_json::Value {
    rpc_raw(addr, &format!(r#"{{"acct":{{"a":"{hex66}"}}}}"#))
        .get("acct")
        .cloned()
        .expect("acct object")
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).expect("hex32");
    <[u8; 32]>::try_from(b.as_slice()).expect("32B")
}

/// One template -> assemble -> hit cycle; returns (hash, base_fee,
/// fee_burned) — the template's fee face is the node's own pricing for this
/// exact body, echoed byte-exact into the header.
#[allow(clippy::too_many_arguments)] // fix-form: allow 优先,e2e_soak:472 在案先例,struct 备选候窗,34zP123
fn mine_from_template(
    rpc: &str,
    miner_hex: &str,
    height: u64,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    seals: Vec<SealV03>,
    expect_txs: &[String],
    label: &str,
) -> ([u8; 32], u64, u64) {
    let seal_wires: Vec<String> = seals
        .iter()
        .map(|s| to_hex(&encode_seal_v03(s).expect("encode seal")))
        .collect();
    let seal_refs: Vec<&str> = seal_wires.iter().map(|s| s.as_str()).collect();
    let tpl = rpc_raw(rpc, &format!(r#"{{"template":{{"miner":"{miner_hex}","seals":{}}}}}"#, serde_json::to_string(&seal_refs).expect("seal refs")))
        .get("template")
        .cloned()
        .unwrap_or_else(|| panic!("{label}: template refused at h={height}"));
    assert_eq!(u64_field(&tpl, "/height", "template"), height, "{label}: template height");
    let body_txs: Vec<tnet_core::v03::TxV03> = tpl
        .get("txs")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(|h| {
                    decode_tx_v03(&tx::hex_to_bytes(h).expect("tx hex")).expect("template tx decode")
                })
                .collect()
        })
        .expect("template txs");
    assert_eq!(body_txs.len(), expect_txs.len(), "{label}: pinned prefix length");
    for (i, (got, want)) in body_txs.iter().zip(expect_txs).enumerate() {
        let got_hex = to_hex(&tnet_core::v03::encode_tx_v03(got).expect("re-encode"));
        assert_eq!(&got_hex, want, "{label}: pinned prefix [{i}] byte-exact");
    }
    let base_fee = u64_field(&tpl, "/base_fee", "template");
    let fee_burned = u64_field(&tpl, "/fee_burned", "template");
    let params = AssembleParams {
        height,
        prev: hex32(tpl.get("prev").and_then(serde_json::Value::as_str).expect("prev")),
        ts: *prev_ts + 1,
        bits: u64_field(&tpl, "/bits", "template") as u8,
        miner: tx::hex_to_bytes(tpl.get("miner").and_then(serde_json::Value::as_str).expect("miner"))
            .expect("miner hex")
            .try_into()
            .expect("33B"),
        state_root: tpl.get("state_root").and_then(serde_json::Value::as_str).map(hex32),
        base_fee,
        fee_burned,
    };
    let mut block = assemble_block(
        &params,
        &BodyV03 {
            txs: body_txs,
            seals,
            vouches: vec![],
        },
    )
    .unwrap_or_else(|e| panic!("{label}: assemble h{height}: {e}"));
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let hash = block_hash_v03(&block).expect("block hash");
    let face = to_hex(&encode_block_v03(&block).expect("encode block"));
    let hit = rpc_raw(rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(serde_json::Value::as_bool),
        Some(true),
        "{label}: h={height} accepted (response: {hit})"
    );
    *prev = hash;
    *prev_ts = params.ts;
    (hash, base_fee, fee_burned)
}

fn make_seal(
    sk: &[u8],
    pk: &[u8],
    miner: &[u8; 33],
    hashes: &BTreeMap<u64, [u8; 32]>,
) -> SealV03 {
    let first = *hashes.keys().next().expect("range");
    let last = *hashes.keys().next_back().expect("range");
    let ordered: Vec<[u8; 32]> = hashes.iter().map(|(h, bh)| seal_leaf(*h, bh)).collect();
    let mut seal = SealV03 {
        carries_pk: true,
        miner: *miner,
        first_height: first,
        last_height: last,
        count: ordered.len() as u32,
        block_root: merkle_root(&ordered),
        pk: Some(pk.to_vec()),
        sig: Vec::new(),
    };
    sign_seal(sk, pk, &mut seal).expect("sign seal");
    seal
}

#[test]
#[ignore = "manual live drill: needs VIDID_GENESIS_EXE + VIDID_WALLET_EXE (batch 34i M2b step-5 evidence)"]
fn fees_live_wallet_pays_per_status_and_the_ledger_replays() {
    let _lock = common::FleetLock::acquire("fees_live_wallet_drill");

    // ---- identities: W = wallet/miner (its sk is handed to the wallet CLI
    // as a key file), R = recipient
    let seed_w: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(47).wrapping_add(11));
    let (w_sk, w_pk) = keys::keypair_from_seed(&seed_w);
    let w_addr = addr_bytes_of_pk(&w_pk);
    let w_hex66 = tx::hex(&w_addr);
    let seed_r: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(53).wrapping_add(23));
    let (_r_sk, r_pk) = keys::keypair_from_seed(&seed_r);
    let r_addr = addr_bytes_of_pk(&r_pk);
    let r_disp = keys::addr_of_pk(&r_pk); // the vidi1… display form the CLI takes

    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fees_wallet_{}_{}", std::process::id(), uniq));
    std::fs::create_dir_all(&dir).expect("temp dir");

    // the wallet's key file: exactly what cmd_keygen writes (bytes_save of
    // the 4896B sk), plus the same ACL tightening
    let key_file = dir.join("wallet.key");
    keys::bytes_save(&key_file, &w_sk).expect("write wallet key file");
    #[cfg(windows)]
    {
        let _ = Command::new("icacls")
            .arg(&key_file)
            .args([
                "/inheritance:r",
                "/grant:r",
                &format!("{}:F", std::env::var("USERNAME").unwrap_or_default()),
            ])
            .output();
    }

    // ---- fleet: the REAL node
    // batch 34n 2b-ii: rpc rides `:0` and the address is learned off the
    // node's own listening line (bind precedes the print — the learn IS the
    // readiness); gossip rides `:0` via the spawn-side literal
    let (mut node, stdout1) = NodeGuard::spawn(&dir, "127.0.0.1:0", "ord-1");
    let rpc = common::wait_listening_port(
        &stdout1,
        "node rpc listening on ",
        &dir.join("ord-1-stderr.log"),
    );
    let anchor = genesis_anchor().expect("genesis anchor");
    assert_eq!(
        u64_field(&rpc_raw(&rpc, r#"{"tip":null}"#), "/tip/height", "tip"),
        0,
        "fresh chain"
    );

    // ---- phase F: funding — W mines 1..=4 (coinbase -> escrow), seals
    // [1..=4] at h=5 (release into the balance)
    let miner_hex = to_hex(&w_addr);
    let mut prev: [u8; 32] = anchor;
    let mut prev_ts: u64 = 0;
    let mut hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    for h in 1..=4u64 {
        let (hash, base, burned) =
            mine_from_template(&rpc, &miner_hex, h, &mut prev, &mut prev_ts, vec![], &[], "mine");
        assert_eq!(base, common::drill_base_fee(h), "h={h}: the template prices the schedule");
        assert_eq!(burned, 0, "h={h}: empty body burns nothing");
        hashes.insert(h, hash);
    }
    let funded: u64 = (1..=4u64).map(|h| coinbase_for(h).0).sum();
    let seal = make_seal(&w_sk, &w_pk, &w_addr, &hashes);
    let (_, _, _) = mine_from_template(&rpc, &miner_hex, 5, &mut prev, &mut prev_ts, vec![seal], &[], "seal block");
    let bal0 = u64_field(&acct(&rpc, &w_hex66), "/balance", "W funded");
    assert_eq!(bal0, funded, "W balance == the released escrow sum");
    println!("F: funded W with {funded} atoms (mined 1..=4, sealed at h=5)");

    // ---- phase W: THE WALLET PATH — price from the status face, sign last
    let status = rpc_raw(&rpc, r#"{"status":null}"#);
    println!("W: status face the wallet prices from: {status}");
    assert!(
        status.pointer("/status/base_fee").and_then(serde_json::Value::as_u64).unwrap_or(0) > 0,
        "fees must be ACTIVE on this chain (the whole point of the drill)"
    );
    // funded ≈ 81M atoms (~0.081 tVIDI — the v0.3 ramp starts small): the
    // spend must fit the released escrow with room for its own fee
    let amount: u64 = 40_000_000; // 0.04 tVIDI, exact in atoms
    assert!(amount < funded, "the spend must fit the released escrow");
    let wallet_exe = exe_of("VIDID_WALLET_EXE", "the wallet CLI");
    let out = Command::new(wallet_exe)
        .arg("send")
        .arg(&key_file)
        .arg(&rpc)
        .arg(&r_disp)
        .arg("0.04")
        .output()
        .expect("run vidi-wallet send");
    println!("W: vidi-wallet stdout:\n{}", String::from_utf8_lossy(&out.stdout));
    println!("W: vidi-wallet stderr:\n{}", String::from_utf8_lossy(&out.stderr));
    assert!(
        out.status.success(),
        "vidi-wallet send must succeed (exit {:?})",
        out.status.code()
    );

    // the payment sits in the mempool with a REAL fee
    let pool = rpc_raw(&rpc, r#"{"pool":null}"#);
    let faces: Vec<String> = pool
        .pointer("/pool/txs")
        .and_then(serde_json::Value::as_array)
        .map(|a| a.iter().filter_map(serde_json::Value::as_str).map(String::from).collect())
        .expect("pool txs");
    assert_eq!(faces.len(), 1, "exactly the wallet's payment is pooled");
    let pay_tx = decode_tx_v03(&tx::hex_to_bytes(&faces[0]).expect("face hex")).expect("decode");
    assert_eq!(pay_tx.amount, amount, "the wallet sends the exact amount");
    assert_eq!(pay_tx.to, r_addr, "the wallet pays the requested recipient");
    assert_eq!(pay_tx.from, w_addr, "the wallet spends from the key file identity");
    assert!(
        pay_tx.fee > 0,
        "THE FLIP: the wallet prices a nonzero fee from the status face"
    );
    assert_eq!(pay_tx.nonce, 0, "first spend of W");
    println!("W: payment pooled with fee {} (stamped by the wallet CLI)", pay_tx.fee);

    // ---- phase M: the payment is mined at h=6 through the template. The
    // wallet prices with TWO blocks of compound headroom (fee_from_status
    // margin 2) against a DECAYING schedule, so the stamped fee OVERPAYS the
    // landing charge — the overpay is the miner's tip, and W mines h=6
    // itself, so the tip lands right back in W's balance (the c9 lesson,
    // batch 34i M2b)
    let (_hash6, base6, burned6) =
        mine_from_template(&rpc, &miner_hex, 6, &mut prev, &mut prev_ts, vec![], &faces, "pay block");
    let tip = pay_tx.fee - burned6;
    assert_eq!(
        burned6,
        base6.saturating_mul(tnet_core::v03::tx_weight(&pay_tx).expect("pay weight")),
        "the burn is exactly the landing base × the tx weight (node-verified face)"
    );
    assert!(
        tip > 0,
        "the margin-2 wallet fee must overpay the decaying schedule (tip > 0)"
    );
    println!("M: h=6 mined, base_fee {base6}, fee {} = burn {burned6} + tip {tip}", pay_tx.fee);

    // ---- phase A: per-atom accounting
    let bal_w = u64_field(&acct(&rpc, &w_hex66), "/balance", "W after");
    let bal_r = u64_field(&acct(&rpc, &tx::hex(&r_addr)), "/balance", "R after");
    assert_eq!(bal_r, amount, "recipient holds the exact amount");
    assert_eq!(
        bal_w,
        funded - amount - pay_tx.fee + tip,
        "payer = funded - amount - fee + the tip it mined back (W is the miner)"
    );
    assert_eq!(u64_field(&acct(&rpc, &w_hex66), "/nonce", "W nonce"), 1);
    // global conservation: everything minted at 1..=6 is exactly the balances
    // + the burn + W's still-outstanding escrow (coinbase at 5..=6)
    let escrow_w = u64_field(&acct(&rpc, &w_hex66), "/escrow", "W outstanding");
    let minted: u64 = (1..=6u64).map(|h| coinbase_for(h).0).sum();
    assert_eq!(
        bal_w + bal_r + burned6 + escrow_w,
        minted,
        "minted(1..=6) == balances + ACTUAL burn + outstanding escrow, atom-exact \
         (the tip is already inside bal_w — burned6, not the stamped fee, is \
         what leaves the supply)"
    );
    println!("A: bal_w {bal_w} + bal_r {bal_r} + burn {burned6} + escrow {escrow_w} == minted {minted}");

    // ---- phase R: RESTART — kill, respawn the SAME data dir; the boot IS
    // the replay (a red replay fails readiness with the stderr tail).
    // batch 34n 2b-ii: SAME-PORT restart (fc8 class) — every later assertion
    // keeps using rpc, so the respawn rebinds the LEARNED address
    // explicitly; the listening-line learn doubles as the readiness gate
    // and is pinned to equal it.
    node.stop_now();
    let (mut node2, stdout2) = NodeGuard::spawn(&dir, &rpc, "ord-2");
    let rpc2 = common::wait_listening_port(
        &stdout2,
        "node rpc listening on ",
        &dir.join("ord-2-stderr.log"),
    );
    assert_eq!(
        rpc2, rpc,
        "the same-port restart must rebind the learned rpc address"
    );
    assert_eq!(
        u64_field(&rpc_raw(&rpc, r#"{"tip":null}"#), "/tip/height", "tip after restart"),
        6,
        "the replayed chain keeps the tip"
    );
    assert_eq!(u64_field(&acct(&rpc, &tx::hex(&r_addr)), "/balance", "R replayed"), amount);
    assert_eq!(
        u64_field(&acct(&rpc, &w_hex66), "/balance", "W replayed"),
        funded - amount - pay_tx.fee + tip
    );
    assert_eq!(
        u64_field(&acct(&rpc, &w_hex66), "/escrow", "W escrow replayed"),
        escrow_w
    );
    println!("R: restart replay green — tip 6, balances/escrow byte-identical");
    node2.stop_now();
}
