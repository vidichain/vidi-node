// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Vouch receive face drill (batch 34u-2a). =========================================================================
//! G4 method (temp dir + ephemeral ports + TN_TEST_SKIP_GPU=1): one ordering
//! node on localhost. With `VOUCH_ACTIVATION_HEIGHT=None` the `{"vouch"}`
//! verb must be fail-closed at EVERY height — and the gate must precede ALL
//! decode work: a perfectly signed, perfectly encoded vouch face, garbage
//! hex, and a missing face field all draw the SAME typed refusal. The node
//! must keep serving normally afterwards.
//!
//! The ACTIVATED path is covered by the buffer's unit tests
//! (`vouch_buffer::tests`, explicit tip/target heights — the shipped
//! constant is None and no test flips it) and by `check_vouch_one` /
//! `decode_vouch_v03` unit tests in tnet-core.
//!
//! RUN MODE: `cargo test --test vouch_rpc_tests` (debug is fine).

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tnet_core::v03::{
    addr_bytes_of_pk, encode_vouch_v03, genesis_anchor, sign_vouch, VouchV03,
};

mod common;

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vouchrpc_{}_{}_{}",
        label,
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).expect("create temp data dir");
    dir
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

struct NodeProc {
    child: Child,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

struct Kids {
    nodes: Vec<NodeProc>,
}

impl Kids {
    fn new() -> Kids {
        Kids { nodes: Vec::new() }
    }
    fn spawn(&mut self, data_dir: &Path, rpc_addr: &str, tag: &str) -> usize {
        let stdout_path = data_dir.join(format!("node_{tag}.out.log"));
        let stderr_path = data_dir.join(format!("node_{tag}.err.log"));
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
            .arg(rpc_addr);
        cmd.arg("--gossip").arg("127.0.0.1:0");
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn vidid-genesis (ordering): {}", e));
        self.nodes.push(NodeProc {
            child,
            stdout_path,
            stderr_path,
        });
        self.nodes.len() - 1
    }
}

impl Drop for Kids {
    fn drop(&mut self) {
        for n in self.nodes.iter_mut() {
            let _ = n.child.kill();
            let _ = n.child.wait();
        }
    }
}

/// One JSON-line rpc call: connect, write one line, read one line back,
/// drain to EOF (34m doctrine).
fn rpc_call(addr: &str, request: &str) -> Value {
    let stream =
        TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect node rpc {}: {}", addr, e));
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut stream = stream;
    stream
        .write_all(request.as_bytes())
        .unwrap_or_else(|e| panic!("write rpc request [{}…]: {e}", &request[..request.len().min(60)]));
    stream
        .write_all(b"\n")
        .unwrap_or_else(|e| panic!("write rpc newline [{}…]: {e}", &request[..request.len().min(60)]));
    stream.flush().expect("flush rpc request");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("read rpc response from {} for {}: {}", addr, request, e));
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
        panic!("empty rpc response from {} for {}", addr, request);
    }
    serde_json::from_str(line).unwrap_or_else(|e| {
        panic!(
            "bad rpc json from {} for {}: {} ({})",
            addr, request, line, e
        )
    })
}

const INACTIVE_ERR: &str = "vouches are not active at this height";

/// The inactive gate must fire identically — and before ANY decode work —
/// for a REAL signed face, garbage hex, and a missing face field; the node
/// keeps serving normal verbs afterwards.
#[test]
fn vouch_rpc_is_fail_closed_while_inactive() {
    let _fleet = common::FleetLock::acquire("vouch_rpc_tests");
    let mut kids = Kids::new();
    let dir = unique_dir("ordering");
    let io = kids.spawn(&dir, "127.0.0.1:0", "ord-1");
    let rpc = common::wait_listening_port(
        &kids.nodes[io].stdout_path,
        "node rpc listening on ",
        &kids.nodes[io].stderr_path,
    );

    // a perfectly valid vouch face (real keypair, real signature over the
    // genesis anchor) — the ACTIVATION GATE must refuse it sight-unseen
    let (sk, pk) = tnet_core::keys::keypair_from_seed(&[0xD1u8; 32]);
    let mut v = VouchV03 {
        signer: addr_bytes_of_pk(&pk),
        block_hash: genesis_anchor().expect("genesis anchor"),
        sig: vec![],
    };
    sign_vouch(&sk, &pk, &mut v).expect("vouch sign");
    let face_hex = to_hex(&encode_vouch_v03(&v).expect("encode vouch"));
    let resp = rpc_call(&rpc, &format!(r#"{{"vouch":{{"face":"{face_hex}"}}}}"#));
    assert_eq!(
        resp.pointer("/vouch/ok").and_then(Value::as_bool),
        Some(false),
        "an inactive verb must refuse: {resp}"
    );
    assert_eq!(
        resp.pointer("/vouch/err").and_then(Value::as_str),
        Some(INACTIVE_ERR),
        "the inactive refusal text is exact: {resp}"
    );

    // garbage bytes hit the SAME gate (no decode path runs pre-activation)
    let resp2 = rpc_call(&rpc, r#"{"vouch":{"face":"deadbeef"}}"#);
    assert_eq!(
        resp2.pointer("/vouch/err").and_then(Value::as_str),
        Some(INACTIVE_ERR),
        "garbage must draw the gate, not a decode error: {resp2}"
    );

    // a missing face field — still the gate
    let resp3 = rpc_call(&rpc, r#"{"vouch":{}}"#);
    assert_eq!(
        resp3.pointer("/vouch/err").and_then(Value::as_str),
        Some(INACTIVE_ERR),
        "missing face must draw the gate: {resp3}"
    );

    // the node kept serving: {"tip"} answers normally after the battery
    let tip = rpc_call(&rpc, r#"{"tip":null}"#);
    assert!(
        tip.get("tip").is_some() || tip.get("height").is_some(),
        "tip must answer after the hostile battery: {tip}"
    );
    println!("vouchrpc: gate precedes decode on all three faces; verb and node healthy");
}
