// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! D3 cone RPC drill (hermetic, real processes): prove at a checkpoint on a
//! node that holds the state, then verify on a node that holds NOTHING — the
//! verify side is state-free by design (checkpoint + queries + proofs fold
//! to the checkpoint root). Tampered claim or wrong root verifies false.
//!
//! Trust boundary: the module's — the checkpoint root is anchored only by
//! the header chain; the drill proves the mechanics, not a new trust root.

mod common;

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::tx;
use tnet_core::v03::{
    assemble_block, encode_block_v03, pow_seed_v03, AssembleParams, BodyV03,
};

struct NodeProc {
    child: Child,
}

struct Kid {
    node: Option<NodeProc>,
}

impl Kid {
    fn spawn(&mut self, data_dir: &Path, rpc: &str) {
        let out_file = std::fs::File::create(data_dir.join("node.out.log"))
            .expect("create stdout log");
        let err_file = std::fs::File::create(data_dir.join("node.err.log"))
            .expect("create stderr log");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode").arg("ordering").arg("--data").arg(data_dir);
        cmd.arg("--rpc").arg(rpc);
        // batch 15 M2 follow-up: every ordering node binds a gossip socket;
        // without an explicit --gossip two coexisting nodes race the hardcoded
        // 127.0.0.1:9212 default and the loser now exits 2 (fail-fast).
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve gossip port");
        let gossip = format!("127.0.0.1:{}", l.local_addr().expect("gossip addr").port());
        drop(l);
        cmd.arg("--gossip").arg(gossip);
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn vidid-genesis: {e}"));
        self.node = Some(NodeProc { child });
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

fn wait_rpc_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("rpc {addr} not ready within 30s");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).unwrap_or_else(|e| panic!("bad hex32 {s}: {e}"));
    <[u8; 32]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("hex32 not 32B: {s}"))
}

fn template_call(addr: &str, miner_hex: &str) -> Value {
    rpc_raw(
        addr,
        &format!(r#"{{"template":{{"miner":"{miner_hex}"}}}}"#),
    )
    .get("template")
    .cloned()
    .unwrap_or_else(|| panic!("template response missing template object"))
}

fn assemble_from_template(tpl: &Value, ts: u64) -> String {
    let height = tpl.get("height").and_then(Value::as_u64).expect("template height");
    let prev = hex32(tpl.get("prev").and_then(Value::as_str).expect("template prev"));
    let bits = tpl.get("bits").and_then(Value::as_u64).expect("template bits") as u8;
    let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    let base_fee = tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0);
    let fee_burned = tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0);
    let miner = {
        let b = tx::hex_to_bytes(tpl.get("miner").and_then(Value::as_str).expect("miner echo"))
            .expect("miner hex");
        <[u8; 33]>::try_from(b.as_slice()).expect("miner not 33B")
    };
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
            txs: vec![],
            seals: vec![],
            vouches: vec![],
        },
    )
    .unwrap_or_else(|e| panic!("assemble template block h{height}: {e}"));
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    to_hex(&encode_block_v03(&block).expect("encode block"))
}

#[test]
fn cone_prove_then_statefree_verify_drill() {
    let _lock = common::FleetLock::acquire("cone_prove_then_statefree_verify_drill");
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir_a = std::env::temp_dir().join(format!("cone_a_{uniq}"));
    let dir_v = std::env::temp_dir().join(format!("cone_v_{uniq}"));
    std::fs::create_dir_all(&dir_a).expect("source data dir");
    std::fs::create_dir_all(&dir_v).expect("verifier data dir");

    let guard_a = common::reserve_port();
    let guard_v = common::reserve_port();
    let addr_a = format!("127.0.0.1:{}", guard_a.port());
    let addr_v = format!("127.0.0.1:{}", guard_v.port());

    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
    let miner_hex = to_hex(&miner);

    let mut src = Kid { node: None };
    drop(guard_a);
    src.spawn(&dir_a, &addr_a);
    wait_rpc_ready(&addr_a);

    // mine to the h=50 checkpoint (the miner accumulates escrow entries)
    let mut prev_ts = 0u64;
    for _ in 1..=50u64 {
        let tpl = template_call(&addr_a, &miner_hex);
        let ts = tpl
            .get("prev_ts")
            .and_then(Value::as_u64)
            .map(|p| p + 1)
            .unwrap_or_else(|| prev_ts + 1);
        let face = assemble_from_template(&tpl, ts);
        let hit = rpc_raw(&addr_a, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
        assert_eq!(
            hit.get("hitr").and_then(|x| x.get("ok")).and_then(Value::as_bool),
            Some(true),
            "h={} accept: {hit}",
            tpl["height"].as_u64().unwrap_or(0)
        );
        prev_ts = ts;
    }

    // prove the miner's h=50 escrow entry at the checkpoint
    let q_escrow = format!(
        r#"{{"addr":"{miner_hex}","field":"escrow","credited_height":50}}"#
    );
    let prove = rpc_raw(
        &addr_a,
        &format!(r#"{{"cone":{{"op":"prove","height":50,"queries":[{q_escrow}]}}}}"#),
    );
    let c = prove
        .get("cone")
        .cloned()
        .unwrap_or_else(|| panic!("cone response missing: {prove}"));
    assert_eq!(c.get("ok").and_then(Value::as_bool), Some(true), "prove ok: {c}");
    let root = c
        .get("state_root")
        .and_then(Value::as_str)
        .expect("state_root")
        .to_string();
    assert_eq!(
        c.pointer("/checkpoint/height").and_then(Value::as_u64),
        Some(50)
    );
    assert_eq!(c.pointer("/checkpoint/state_root").and_then(Value::as_str), Some(root.as_str()));
    let proofs = c.get("proofs").and_then(Value::as_array).expect("proofs").clone();
    assert_eq!(proofs.len(), 1);
    // the escrow claim reveals credited height + amount; amount > 0 (mined)
    assert_eq!(proofs[0].pointer("/claim/kind").and_then(Value::as_str), Some("escrow"));
    assert_eq!(proofs[0].pointer("/claim/credited_height").and_then(Value::as_u64), Some(50));
    assert!(
        proofs[0].pointer("/claim/amount").and_then(Value::as_u64).unwrap_or(0) > 0,
        "the h=50 escrow entry must carry the mined reward"
    );

    // missing account is a typed hard error on the prove side (miner balance
    // is zero at the checkpoint — everything is in escrow)
    let q_balance = format!(r#"{{"addr":"{miner_hex}","field":"balance"}}"#);
    let miss = rpc_raw(
        &addr_a,
        &format!(r#"{{"cone":{{"op":"prove","height":50,"queries":[{q_balance}]}}}}"#),
    );
    assert_eq!(miss.pointer("/cone/ok").and_then(Value::as_bool), Some(false));
    assert!(
        miss.pointer("/cone/err")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .contains("MissingAccount"),
        "missing account must be typed: {miss}"
    );

    // verify on the ordering itself (self-check)
    let vreq = |ck_root: &str, prs: &Value| {
        format!(
            r#"{{"cone":{{"op":"verify","height":50,"checkpoint":{{"height":50,"state_root":"{ck_root}"}},"queries":[{q_escrow}],"proofs":{prs}}}}}"#
        )
    };
    let self_check = rpc_raw(&addr_a, &vreq(&root, &c["proofs"]));
    assert_eq!(
        self_check.pointer("/cone/verified").and_then(Value::as_bool),
        Some(true),
        "self-check must verify: {self_check}"
    );

    // verify on a node that holds NOTHING (fresh data dir, never saw the
    // chain): the verify side is state-free
    let mut ver = Kid { node: None };
    drop(guard_v);
    ver.spawn(&dir_v, &addr_v);
    wait_rpc_ready(&addr_v);
    let far = rpc_raw(&addr_v, &vreq(&root, &c["proofs"]));
    assert_eq!(
        far.pointer("/cone/verified").and_then(Value::as_bool),
        Some(true),
        "state-free verifier must verify the honest proof: {far}"
    );

    // tampered claim (amount bumped) must verify FALSE on the far node
    let mut tampered = proofs.clone();
    tampered[0]["claim"]["amount"] =
        Value::from(tampered[0].pointer("/claim/amount").and_then(Value::as_u64).unwrap_or(0) + 1);
    let bad = rpc_raw(&addr_v, &vreq(&root, &Value::Array(tampered)));
    assert_eq!(
        bad.pointer("/cone/verified").and_then(Value::as_bool),
        Some(false),
        "tampered claim must fail verification: {bad}"
    );

    // wrong checkpoint root must verify FALSE
    let mut wrong = root.clone();
    wrong.replace_range(..2, "00");
    let wrong_root = rpc_raw(&addr_v, &vreq(&wrong, &c["proofs"]));
    assert_eq!(
        wrong_root.pointer("/cone/verified").and_then(Value::as_bool),
        Some(false),
        "wrong checkpoint root must fail verification: {wrong_root}"
    );
}
