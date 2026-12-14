//! Dynamic-port drill: `--rpc/--gossip 127.0.0.1:0`
//! must bind REAL ports, print them in the listening lines (already
//! `local_addr()`-based), and report those resolved addresses in the
//! {"status"} listeners face — the request string (`127.0.0.1:0`) must
//! never leak into the status answer. =========================================================================
//! Self-contained method (temp dirs + TN_TEST_SKIP_GPU=1, one ordering node):
//!   1. spawn with `:0` on both listeners;
//!   2. learn BOTH addresses off the stdout listening lines
//!      (`wait_listening_port` — the line is printed after the bind, so a
//!      match implies the port is bound: address discovery IS readiness);
//!   3. both ports are non-zero and the learned rpc actually serves
//!      ({"tip":null} over it — the mainnet identity boots the rpc plane
//!      TLS-only, so the drill dials through the pinned node_tls face);
//!   4. {"status"} listeners.rpc / listeners.gossip equal the LEARNED
//!      addresses (the ctx-level local_addr backfill) — port 0 appears
//!      nowhere in the status face;
//!   5. kill via the Drop guard.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod common;

struct Kid {
    node: Option<Child>,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl Kid {
    fn spawn(data_dir: &std::path::Path) -> Kid {
        let stdout_path = data_dir.join("node.out.log");
        let stderr_path = data_dir.join("node.err.log");
        let out_file = std::fs::File::create(&stdout_path).expect("create stdout log");
        let err_file = std::fs::File::create(&stderr_path).expect("create stderr log");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode")
            .arg("ordering")
            .arg("--data")
            .arg(data_dir)
            .arg("--rpc")
            .arg("127.0.0.1:0")
            .arg("--gossip")
            .arg("127.0.0.1:0");
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let node = cmd.spawn().expect("spawn vidid-genesis (ordering, :0)");
        Kid {
            node: Some(node),
            stdout_path,
            stderr_path,
        }
    }
}

impl Drop for Kid {
    fn drop(&mut self) {
        if let Some(mut c) = self.node.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn rpc_raw(addr: &str, request: &str) -> Value {
    // TLS-only rpc face (mainnet identity): pinned TLS 1.3 dial through the
    // registered data dir. TLS has no half-close, so no plaintext
    // shutdown(Write) and no drain-to-EOF dance — write the line, read the
    // answer, drop the stream (the node closes when the stream drops).
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc {addr}: {e}"));
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok();
    stream.write_all(request.as_bytes()).expect("write rpc");
    stream.write_all(b"\n").expect("write newline");
    stream.flush().expect("flush rpc");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read rpc response");
    serde_json::from_str(line.trim()).expect("rpc json")
}

fn port_of(addr: &str) -> u16 {
    addr.rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or(0)
}

#[test]
fn dynamic_zero_ports_bind_real_and_status_reports_resolved() {
    let _fleet = common::FleetLock::acquire("dynamic_port_tests");
    let dir = std::env::temp_dir().join(format!(
        "dynport_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let kid = Kid::spawn(&dir);

    // ---- learn both real addresses off the listening lines ----
    let rpc = common::wait_listening_port(
        &kid.stdout_path,
        "node rpc listening on ",
        &kid.stderr_path,
    );
    let gossip = common::wait_listening_port(
        &kid.stdout_path,
        "gossip listening on ",
        &kid.stderr_path,
    );
    println!("dynport: learned rpc={rpc} gossip={gossip}");
    // TLS-only faces: pin the node's data dir (tls-cert.der) under every
    // address this drill dials (both learned ports, so either is dialable).
    common::node_tls::register(&dir, &[&rpc, &gossip]);
    assert_ne!(port_of(&rpc), 0, "the rpc listening line must carry a REAL port");
    assert_ne!(
        port_of(&gossip),
        0,
        "the gossip listening line must carry a REAL port"
    );

    // ---- the learned rpc actually serves ----
    let tip = rpc_raw(&rpc, r#"{"tip":null}"#);
    assert!(
        tip.get("tip").and_then(|t| t.get("height")).is_some(),
        "the learned rpc port must serve: {tip}"
    );

    // ---- the status face reports the RESOLVED addresses ----
    let st = rpc_raw(&rpc, r#"{"status":null}"#);
    let listeners = st
        .pointer("/status/listeners")
        .cloned()
        .unwrap_or_else(|| panic!("status missing listeners: {st}"));
    assert_eq!(
        listeners.get("rpc").and_then(Value::as_str),
        Some(rpc.as_str()),
        "listeners.rpc must be the resolved (learned) address, not the :0 request string"
    );
    assert_eq!(
        listeners.get("gossip").and_then(Value::as_str),
        Some(gossip.as_str()),
        "listeners.gossip must be the resolved (learned) address, not the :0 request string"
    );
    assert!(
        !serde_json::to_string(&listeners).unwrap().contains(":0\""),
        "port 0 must not appear anywhere in the listeners face: {listeners}"
    );
    println!("dynport: status listeners resolved (rpc={rpc}, gossip={gossip}) — done; child stopped by Drop");
}
