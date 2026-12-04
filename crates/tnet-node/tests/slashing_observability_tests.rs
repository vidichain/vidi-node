// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! N-1 slashing observability drill (batch 11): a cross-block double-seal
//! confiscation must be (a) logged on the live accept path — the in-block
//! evidence path has logged since the 2026-11-18 incident, the cross-block
//! path was silent until now — (b) visible in {"status"} as derived
//! counters, and (c) restart-consistent: the counters are derived from the
//! state's own reason maps, so a boot replay reconstructs them exactly,
//! without any replay-side counting.
//!
//! Choreography: mine 1..=9 plain; the honest seal over [1..=8] rides h=9
//! (releases the miner's escrow into balance — something to confiscate);
//! a conflicting seal over the SAME heights with a forged root rides h=10 —
//! the offender is rejected SINGLY and the block survives (§4.3), the miner
//! is confiscated. Assert the log line, the status face, the zeroed balance,
//! then kill + respawn on the same data dir and assert the counters survive.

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
    addr_bytes_of_pk, assemble_block, block_hash_v03, coinbase_for, encode_block_v03,
    encode_seal_v03, genesis_anchor, merkle_root, pow_seed_v03, seal_leaf, sign_seal,
    AssembleParams, BodyV03, SealV03,
};

struct NodeProc {
    child: Child,
}

#[derive(Default)]
struct Kid {
    node: Option<NodeProc>,
}

impl Kid {
    fn spawn(&mut self, dir: &Path, rpc: &str, tag: &str) -> PathBuf {
        let out = std::fs::File::create(dir.join(format!("{tag}-stdout.log"))).expect("log");
        let err = std::fs::File::create(dir.join(format!("{tag}-stderr.log"))).expect("log");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode")
            .arg("ordering")
            .arg("--data")
            .arg(dir)
            .arg("--rpc")
            .arg(rpc);
        // batch 15 M2 follow-up: every ordering node binds a gossip socket;
        // without an explicit --gossip two coexisting nodes race the hardcoded
        // 127.0.0.1:9212 default and the loser now exits 2 (fail-fast).
        // batch 34n 2b-i: the gossip side also rides `:0` — the old
        // reserve->drop->spawn handoff window is gone by construction, and
        // this drill never needs the gossip address (no peer, no consumer).
        cmd.arg("--gossip").arg("127.0.0.1:0");
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out));
        cmd.stderr(Stdio::from(err));
        self.node = Some(NodeProc {
            child: cmd.spawn().expect("spawn node"),
        });
        dir.join(format!("{tag}-stdout.log"))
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

fn rpc_raw(addr: &str, request: &str) -> Value {
    let stream = TcpStream::connect(addr).expect("connect rpc");
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut stream = stream;
    stream.write_all(request.as_bytes()).expect("write");
    stream.write_all(b"\n").expect("newline");
    stream.flush().expect("flush");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read");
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
    serde_json::from_str(line.trim()).expect("json")
}

fn u64_field(v: &Value, key: &str, ctx: &str) -> u64 {
    v.get(key)
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("{ctx}: {key:?} missing in {v}"))
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).expect("hex");
    <[u8; 32]>::try_from(b.as_slice()).expect("32B")
}

fn mine_plain(
    rpc: &str,
    miner_hex: &str,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    h: u64,
) -> [u8; 32] {
    mine_with_seals(rpc, miner_hex, prev, prev_ts, h, vec![])
}

fn mine_with_seals(
    rpc: &str,
    miner_hex: &str,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    h: u64,
    seals: Vec<SealV03>,
) -> [u8; 32] {
    let seal_wires: Vec<String> = seals
        .iter()
        .map(|s| to_hex(&encode_seal_v03(s).expect("enc")))
        .collect();
    let parts = if seals.is_empty() {
        format!(r#""miner":"{miner_hex}""#)
    } else {
        let quoted: Vec<String> = seal_wires.iter().map(|s| format!(r#""{s}""#)).collect();
        format!(r#""miner":"{miner_hex}","seals":[{}]"#, quoted.join(","))
    };
    let resp = rpc_raw(rpc, &format!(r#"{{"template":{{{parts}}}}}"#));
    let tpl = resp
        .get("template")
        .cloned()
        .unwrap_or_else(|| panic!("h={h}: template refused: {resp}"));
    assert_eq!(tpl.get("height").and_then(Value::as_u64), Some(h));
    let tprev = hex32(tpl.get("prev").and_then(Value::as_str).expect("prev"));
    let bits = tpl.get("bits").and_then(Value::as_u64).expect("bits") as u8;
    let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    let miner: [u8; 33] = tx::hex_to_bytes(
        tpl.get("miner").and_then(Value::as_str).expect("miner"),
    )
    .expect("hex")
    .try_into()
    .expect("33B");
    let ts = *prev_ts + 1;
    // batch 34i M2b: the template carries the schedule's demand and the
    // header's fee_burned claim — echo both into the assembled header
    let base_fee = tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0);
    let fee_burned = tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0);
    let params = AssembleParams {
        height: h,
        prev: tprev,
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
            txs: vec![],
            seals,
            vouches: vec![],
        },
    )
    .expect("assemble");
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let hash = block_hash_v03(&block).expect("hash");
    let face = to_hex(&encode_block_v03(&block).expect("face"));
    let hit = rpc_raw(rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(true),
        "h={h} accepted: {hit}"
    );
    *prev = hash;
    *prev_ts = ts;
    hash
}

/// A seal over the (height, hash) pairs given — the caller decides whether
/// those are the real chain hashes (a valid seal) or fakes (valid face,
/// forged root).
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
#[allow(unused_assignments)] // keep: 循环携带态末轮存储固有,34zP123(函数级:表达式属性 E0658 不达)
fn cross_block_double_seal_is_logged_counted_and_restart_consistent() {
    let _fleet = common::FleetLock::acquire("slashing_observability");
    let seed_m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(71).wrapping_add(17));
    let (m_sk, m_pk) = keys::keypair_from_seed(&seed_m);
    let m_addr = addr_bytes_of_pk(&m_pk);
    let miner_hex = to_hex(&m_addr);

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("slashobs_{}_{}", std::process::id(), uniq));
    std::fs::create_dir_all(&dir).expect("tmp dir");

    // batch 34n 2b-i: `:0` + learn the real address off the node's own
    // listening line (bind precedes the print — the learn IS the readiness;
    // the reserve->drop->spawn window is gone by construction)
    let mut ord = Kid::default();
    let stdout1 = ord.spawn(&dir, "127.0.0.1:0", "ord-1");
    let rpc = common::wait_listening_port(
        &stdout1,
        "node rpc listening on ",
        &dir.join("ord-1-stderr.log"),
    );

    let anchor = genesis_anchor().expect("anchor");
    let mut prev: [u8; 32] = anchor;
    let mut prev_ts: u64 = 0;
    let mut hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    for h in 1..=8u64 {
        let hash = mine_plain(&rpc, &miner_hex, &mut prev, &mut prev_ts, h);
        hashes.insert(h, hash);
    }

    // the honest seal [1..=8] rides h=9 — releases escrow into balance
    let real: BTreeMap<u64, [u8; 32]> =
        hashes.range(1..=8).map(|(h, hash)| (*h, *hash)).collect();
    let honest = make_seal(&m_sk, &m_pk, &m_addr, &real, true);
    mine_with_seals(&rpc, &miner_hex, &mut prev, &mut prev_ts, 9, vec![honest]);
    let released_1_8: u64 = (1..=8).map(|h| coinbase_for(h).0).sum::<u64>();
    let acct = rpc_raw(&rpc, &format!(r#"{{"acct":{{"a":"{miner_hex}"}}}}"#))
        .get("acct")
        .cloned()
        .expect("acct");
    assert_eq!(u64_field(&acct, "balance", "pre-slash"), released_1_8);

    // status before: no slashing events
    let st = rpc_raw(&rpc, r#"{"status":null}"#)
        .get("status")
        .cloned()
        .expect("status");
    assert_eq!(st.pointer("/slashing/events").and_then(Value::as_u64), Some(0));
    assert_eq!(st.pointer("/slashing/atoms_total").and_then(Value::as_u64), Some(0));

    // the CONFLICTING seal: an OVERLAPPING range [5..=9] that is fully valid
    // against the current chain (count/root/sig all pass — the 2026-11-18
    // incident shape: an overlapping re-seal, not a forged root — a forged
    // root would die at the root check before the overlap judgment ever
    // fires). The template gate refuses any non-Valid seal, so this block is
    // assembled DIRECTLY from a plain template's header facts and submitted
    // through {"hit"}: the seal is judged DoubleSeal against the recorded
    // [1..=8], the offender is rejected SINGLY, the BLOCK survives, and the
    // miner is confiscated.
    let overlap: BTreeMap<u64, [u8; 32]> =
        hashes.range(5..=9).map(|(h, hash)| (*h, *hash)).collect();
    let conflicting = make_seal(&m_sk, &m_pk, &m_addr, &overlap, false);
    {
        // assemble directly: plain template for the header facts, my seal in
        // the body
        let tpl = rpc_raw(&rpc, &format!(r#"{{"template":{{"miner":"{miner_hex}"}}}}"#))
            .get("template")
            .cloned()
            .expect("plain template");
        let ts = prev_ts + 1;
        // batch 34i M2b: the template carries the schedule's demand and the
        // header's fee_burned claim — echo both into the assembled header
        let base_fee = tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0);
        let fee_burned = tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0);
        let params = AssembleParams {
            height: 10,
            prev: hex32(tpl.get("prev").and_then(Value::as_str).expect("prev")),
            ts,
            bits: tpl.get("bits").and_then(Value::as_u64).expect("bits") as u8,
            miner: m_addr,
            state_root: tpl.get("state_root").and_then(Value::as_str).map(hex32),
            base_fee,
            fee_burned,
        };
        let mut block = assemble_block(
            &params,
            &BodyV03 {
                txs: vec![],
                seals: vec![conflicting],
                vouches: vec![],
            },
        )
        .expect("assemble the double-seal block");
        block.header.unit.seed =
            pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
        let face = to_hex(&encode_block_v03(&block).expect("face"));
        let hit = rpc_raw(&rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
        assert_eq!(
            hit.pointer("/hitr/ok").and_then(Value::as_bool),
            Some(true),
            "the block must SURVIVE its offending seal (rejected singly): {hit}"
        );
        prev = block_hash_v03(&block).expect("hash");
        prev_ts = ts;
    }

    // (a) the live accept path logged the confiscation
    let stdout = std::fs::read_to_string(dir.join("ord-1-stdout.log")).expect("stdout log");
    let want_line = format!("confiscation: height=10 addr={miner_hex} reason=double_seal burned={released_1_8}");
    assert!(
        stdout.contains(&want_line),
        "the confiscation log line must appear verbatim ({want_line}); log tail:\n{}",
        stdout.lines().rev().take(20).collect::<Vec<_>>().join("\n")
    );

    // (b) the status face carries the derived counters
    let st = rpc_raw(&rpc, r#"{"status":null}"#)
        .get("status")
        .cloned()
        .expect("status");
    assert_eq!(st.pointer("/slashing/events").and_then(Value::as_u64), Some(1));
    assert_eq!(
        st.pointer("/slashing/atoms_total").and_then(Value::as_u64),
        Some(released_1_8)
    );

    // (c) the miner's balance+locked are gone
    let acct = rpc_raw(&rpc, &format!(r#"{{"acct":{{"a":"{miner_hex}"}}}}"#))
        .get("acct")
        .cloned()
        .expect("acct");
    assert_eq!(u64_field(&acct, "balance", "post-slash"), 0);

    // (d) restart consistency: the counters derive from the state maps, so a
    // boot replay reconstructs them exactly — no replay-side counting.
    ord.kill();
    let mut ord2 = Kid::default();
    let stdout2 = ord2.spawn(&dir, "127.0.0.1:0", "ord-2");
    let rpc = common::wait_listening_port(
        &stdout2,
        "node rpc listening on ",
        &dir.join("ord-2-stderr.log"),
    );
    let st = rpc_raw(&rpc, r#"{"status":null}"#)
        .get("status")
        .cloned()
        .expect("status");
    assert_eq!(st.pointer("/slashing/events").and_then(Value::as_u64), Some(1));
    assert_eq!(
        st.pointer("/slashing/atoms_total").and_then(Value::as_u64),
        Some(released_1_8)
    );
    // the replay path stayed SILENT about the slash (no boot spam): the
    // second boot's stdout has no confiscation line
    let stdout2 = std::fs::read_to_string(dir.join("ord-2-stdout.log")).expect("stdout log 2");
    assert!(
        !stdout2.contains("confiscation:"),
        "the replay path must not log confiscations; log:\n{stdout2}"
    );
    println!(
        "slashobs: cross-block double-seal logged + counted + restart-consistent \
         (1 event, {released_1_8} atoms)"
    );
}

