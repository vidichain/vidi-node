// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Vouch receive face drill. =========================================================================
//! Self-contained method (temp dir + ephemeral ports + TN_TEST_SKIP_GPU=1): one ordering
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
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tnet_core::v03::{
    addr_bytes_of_pk, encode_vouch_v03, genesis_anchor, sign_vouch, CHAIN_ID_TESTNET, VouchV03,
};
use tnet_core::wire_bin::{frame, hello_encode, unframe, MSG_HELLO, MSG_VOUCH,
    PROTOCOL_VERSION, ROLE_FOLLOWER};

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

/// One JSON-line rpc call: connect, write one line, read one line back.
/// The RPC face is TLS-only under the mainnet identity, so the dial rides
/// the shared pinned TLS helper (no half-close, no plaintext drain).
fn rpc_call(addr: &str, request: &str) -> Value {
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc {}: {}", addr, e));
    stream.sock.set_read_timeout(Some(Duration::from_secs(30))).ok();
    stream
        .write_all(request.as_bytes())
        .unwrap_or_else(|e| panic!("write rpc request [{}…]: {e}", &request[..request.len().min(60)]));
    stream
        .write_all(b"\n")
        .unwrap_or_else(|e| panic!("write rpc newline [{}…]: {e}", &request[..request.len().min(60)]));
    stream.flush().expect("flush rpc request");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("read rpc response from {} for {}: {}", addr, request, e));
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
    common::node_tls::register(&dir, &[&rpc]);

    // a perfectly valid vouch face (real keypair, real signature over the
    // genesis anchor) — the ACTIVATION GATE must refuse it sight-unseen
    let (sk, pk) = tnet_core::keys::keypair_from_seed(&[0xD1u8; 32]);
    let mut v = VouchV03 {
        signer: addr_bytes_of_pk(&pk),
        block_hash: genesis_anchor().expect("genesis anchor"),
        work_nonce: [0u8; 32],
        work_logits: [0u8; 32],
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

/// One gossip wire frame reader (mempool_dos_drill's shape): 4-byte LE
/// length, then the body; unframe splits ver/mtype/payload. A socket read
/// timeout normalizes to a "silence" error — Windows maps SO_RCVTIMEO to
/// TimedOut (10060) with a localized message, posix to WouldBlock. Generic
/// over the session stream: the TLS dial face and any other Read+Write
/// session (the gossip plane is TLS-only under the mainnet identity).
fn gossip_read_frame<S: std::io::Read>(s: &mut S) -> Result<(u8, Vec<u8>), String> {
    let mut lenb = [0u8; 4];
    if let Err(e) = s.read_exact(&mut lenb) {
        return if matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) {
            Err("SILENCE: no frame within the window".into())
        } else {
            Err(format!("frame len: {e}"))
        };
    }
    let len = u32::from_le_bytes(lenb) as usize;
    if len < 2 {
        return Err("frame length under 2".into());
    }
    let mut body = vec![0u8; len + 4];
    body[..4].copy_from_slice(&lenb);
    s.read_exact(&mut body[4..])
        .map_err(|e| format!("frame body: {e}"))?;
    let (_ver, mtype, payload) = unframe(&body).map_err(|e| format!("frame decode: {e}"))?;
    Ok((mtype, payload.to_vec()))
}

/// The gossip face of the same fail-closed shape — a handshaked
/// peer sends ONE MSG_VOUCH frame while the activation height is None and
/// the node must drop it SILENTLY (no NAK, no relay, no parse — the gate
/// precedes decode on the wire face too), keep the connection healthy, and
/// keep answering RPC. A hostile payload that would fail decode proves the
/// silence is the GATE, not luck.
#[test]
fn vouch_gossip_frame_is_silently_dropped_while_inactive() {
    let _fleet = common::FleetLock::acquire("vouch_rpc_tests");
    let mut kids = Kids::new();
    let dir = unique_dir("ordering-gossip");
    let io = kids.spawn(&dir, "127.0.0.1:0", "ord-1");
    let rpc = common::wait_listening_port(
        &kids.nodes[io].stdout_path,
        "node rpc listening on ",
        &kids.nodes[io].stderr_path,
    );
    let gossip = common::wait_listening_port(
        &kids.nodes[io].stdout_path,
        "gossip listening on ",
        &kids.nodes[io].stderr_path,
    );
    // both dialled faces are TLS-only (mainnet identity): pin the cert
    common::node_tls::register(&dir, &[&rpc, &gossip]);

    // gossip handshake: HELLO out, HELLO back (the ordering loop only
    // processes frames from registered fans)
    let mut s = common::node_tls::dial(&gossip).expect("connect gossip");
    s.sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let hello = hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER);
    s.write_all(&frame(MSG_HELLO, &hello)).expect("send hello");
    s.flush().expect("flush hello");
    let (mtype, _) = gossip_read_frame(&mut s).expect("read hello reply");
    assert_eq!(mtype, MSG_HELLO, "expected the node's hello reply");

    // the probe frame: a payload that would FAIL decode if the node parsed
    // it — silence can only come from the activation gate
    s.write_all(&frame(MSG_VOUCH, &[0xff; 64]))
        .expect("send vouch frame");
    s.flush().expect("flush vouch frame");
    // NO response of any kind within the window (a NAK or any relay would
    // land here; the gate drops silently, counts, moves on)
    s.sock.set_read_timeout(Some(Duration::from_millis(1200))).ok();
    match gossip_read_frame(&mut s) {
        Err(e) => assert!(
            e.contains("SILENCE"),
            "expected a read timeout (silence), got: {e}"
        ),
        Ok((m, _)) => panic!("an inactive node must not answer a MSG_VOUCH frame, got mtype {m}"),
    }
    println!("vouchgossip: MSG_VOUCH dropped silently — the gate precedes the parse");

    // the node is healthy and the connection still works: {"tip"} via RPC
    let tip = rpc_call(&rpc, r#"{"tip":null}"#);
    assert!(
        tip.get("tip").is_some(),
        "tip must answer after the silent drop: {tip}"
    );
    println!("vouchgossip: node alive after the drop; RPC untouched");
}

/// The template face carries the NEW `vouches_echo` field as a
/// PRESENT, EMPTY array while vouches are inactive — additive and
/// byte-compatible for pre-vouch miners (a missing field and an empty field
/// mean the same thing on the miner side, but the field is always served).
#[test]
fn template_carries_empty_vouches_echo_while_inactive() {
    let _fleet = common::FleetLock::acquire("vouch_rpc_tests");
    let mut kids = Kids::new();
    let dir = unique_dir("ordering-tpl");
    let io = kids.spawn(&dir, "127.0.0.1:0", "ord-1");
    let rpc = common::wait_listening_port(
        &kids.nodes[io].stdout_path,
        "node rpc listening on ",
        &kids.nodes[io].stderr_path,
    );
    common::node_tls::register(&dir, &[&rpc]);
    let tpl = rpc_call(&rpc, r#"{"template":{}}"#);
    let echo = tpl
        .pointer("/template/vouches_echo")
        .expect("template must carry vouches_echo");
    assert!(
        echo.is_array(),
        "vouches_echo must be an array: {tpl}"
    );
    assert!(
        echo.as_array().expect("array").is_empty(),
        "vouches_echo must be empty while inactive: {tpl}"
    );
    // the seals echo contract is untouched
    assert!(
        tpl.pointer("/template/seals_echo")
            .expect("seals_echo still served")
            .is_array(),
        "seals_echo unchanged: {tpl}"
    );
    println!("vouchtpl: template serves vouches_echo as a present, empty array");
}
