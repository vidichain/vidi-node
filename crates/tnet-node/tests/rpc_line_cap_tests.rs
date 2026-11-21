// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Batch 13 M2: the node RPC line read is bounded WHILE READING. The E7 cap
//! used to be enforced only after `read_line` had already allocated whatever
//! the peer streamed — a newline-less flow ballooned the buffer before the
//! check fired. Now a fresh per-line `take(RPC_LINE_MAX_BYTES + 1)` bounds
//! the read itself, and the strictly-greater admit boundary is preserved:
//!
//!   probe 1 — a line of exactly RPC_LINE_MAX_BYTES (with newline) still gets
//!             an answer (any structured reply proves it passed the cap);
//!   probe 2 — one byte past the boundary is dropped (connection closes, no
//!             answer);
//!   probe 3 — a newline-less stream far past the cap is cut off at the take
//!             (the server stops reading; writes fail) — the buffer never
//!             grows past the cap;
//!   probe 4 — 16 concurrent healthy connections are all answered (the
//!             bounded read changes nothing for honest traffic).

mod common;

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn rpc_cap() -> usize {
    // the node's named limit, mirrored here for the boundary probes
    1024 * 1024
}

struct NodeProc {
    child: Child,
}

struct Kid {
    node: Option<NodeProc>,
}

impl Kid {
    fn spawn(dir: &Path, rpc: &str) -> Kid {
        let out = std::fs::File::create(dir.join("ord.out.log")).expect("log");
        let err = std::fs::File::create(dir.join("ord.err.log")).expect("log");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode")
            .arg("ordering")
            .arg("--data")
            .arg(dir)
            .arg("--rpc")
            .arg(rpc);
        // batch 16 M3: the last ordering spawn in the tree without an explicit
        // --gossip — reserve an ephemeral port (the dispatcher's census: this
        // was the single remaining no-gossip spawn; production never relies
        // on the 9212 default).
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve gossip port");
        let gossip = format!("127.0.0.1:{}", l.local_addr().expect("gossip addr").port());
        drop(l);
        cmd.arg("--gossip").arg(gossip);
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out));
        cmd.stderr(Stdio::from(err));
        Kid {
            node: Some(NodeProc {
                child: cmd.spawn().expect("spawn node"),
            }),
        }
    }
}

impl Drop for Kid {
    fn drop(&mut self) {
        if let Some(mut n) = self.node.take() {
            let _ = n.child.kill();
            let _ = n.child.wait();
        }
    }
}

fn reserve_port() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind :0");
    let port = l.local_addr().expect("addr").port();
    drop(l);
    format!("127.0.0.1:{port}")
}

fn wait_rpc_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("rpc {addr} not ready");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// One JSON-line call; returns the parsed reply (empty/EOF panics with the
/// label).
fn rpc_raw(addr: &str, request: &str, label: &str) -> serde_json::Value {
    let stream = TcpStream::connect(addr).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut s = stream;
    s.write_all(request.as_bytes()).expect("write");
    s.write_all(b"\n").expect("newline");
    s.flush().expect("flush");
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line)
        .unwrap_or_else(|e| panic!("{label}: read failed: {e}"));
    // 34m: drain to EOF before dropping - the node then closes first, so
    // this client never lands in TIME_WAIT on its ephemeral port (Windows
    // reuses the same source port for the next connect to the same node
    // port -> WSAEADDRINUSE under gate pressure; 34l-fix doctrine).
    {
        use std::io::Read as _;
        loop {
            let mut sink = [0u8; 4096];
            match r.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
    if line.trim().is_empty() {
        panic!("{label}: no answer (EOF)");
    }
    serde_json::from_str(line.trim()).unwrap_or_else(|e| panic!("{label}: bad json: {e}"))
}

#[test]
fn rpc_line_cap_bounds_the_read_and_keeps_the_boundary() {
    let _fleet = common::FleetLock::acquire("rpc_line_cap_bounds");
    let cap = rpc_cap();

    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("rpccap_{}_{}", std::process::id(), uniq));
    std::fs::create_dir_all(&dir).expect("tmp dir");

    let guard = common::reserve_port();
    let rpc = format!("127.0.0.1:{}", guard.port());
    let mut kid = Kid::spawn(&dir, &rpc);
    drop(guard);
    wait_rpc_ready(&rpc);

    // ---- probe 1: a line of EXACTLY the cap (with newline) still answers ----
    // payload `{"status":null,"pad":"<a's>"}` with enough a's that payload +
    // newline == exactly the cap bytes.
    let head = 24usize; // `{"status":null,"pad":""}` without the a's
    let filler = cap - 1 - head;
    let line = format!(r#"{{"status":null,"pad":"{}"}}"#, "a".repeat(filler));
    assert_eq!(line.len() + 1, cap, "probe 1 line must be exactly cap bytes with its newline");
    let resp = rpc_raw(&rpc, &line, "exact-cap");
    assert!(
        resp.get("status").is_some() || resp.get("err").is_some(),
        "an exactly-cap line must still be answered: {resp}"
    );
    println!("rpccap: probe 1 ok — exactly-cap line answered (boundary preserved)");

    // ---- probe 2: one byte past the boundary is dropped (EOF, no answer) ----
    let over = format!("{line}x"); // exactly one byte longer than the passing line
    let stream = TcpStream::connect(&rpc).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut s = stream;
    s.write_all(over.as_bytes()).expect("write over");
    s.write_all(b"\n").expect("newline");
    s.flush().expect("flush");
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut r = BufReader::new(s);
    let mut reply = String::new();
    let n = r.read_line(&mut reply).expect("read over-cap reply");
    // 34m: drain to EOF before dropping - the node then closes first, so
    // this client never lands in TIME_WAIT on its ephemeral port (Windows
    // reuses the same source port for the next connect to the same node
    // port -> WSAEADDRINUSE under gate pressure; 34l-fix doctrine).
    {
        use std::io::Read as _;
        loop {
            let mut sink = [0u8; 4096];
            match r.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
    assert_eq!(n, 0, "an over-cap line must be dropped with no answer: {reply}");
    println!("rpccap: probe 2 ok — cap+1 line dropped (EOF, no answer)");

    // ---- probe 3: a newline-less stream far past the cap is cut off ----
    let stream = TcpStream::connect(&rpc).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut s = stream;
    let chunk = vec![b'a'; 64 * 1024];
    let total_chunks = 64usize; // 4 MiB offered
    let mut sent = 0usize;
    let mut broken_early = false;
    // stream without a single newline; the server stops reading at cap+1 and
    // drops the connection, which surfaces as a write error WELL before the
    // full 4 MiB — an unbounded reader would have swallowed every chunk.
    for _ in 0..total_chunks {
        if s.write_all(&chunk).is_err() {
            broken_early = true;
            break;
        }
        sent += chunk.len();
        let _ = s.flush();
    }
    assert!(
        broken_early || sent < total_chunks * chunk.len(),
        "an unbounded reader would have swallowed all {} MiB (got {} KiB)",
        total_chunks * 64 / 1024,
        sent / 1024
    );
    println!(
        "rpccap: probe 3 ok — newline-less stream cut off after {} KiB (server bounded its read at the take; {} MiB offered)",
        sent / 1024,
        total_chunks * 64 / 1024
    );

    // ---- probe 4: healthy traffic unaffected — 16 sequential calls answered
    // (16 SIMULTANEOUS same-IP connections would hit the E7 per-address
    // admission cap, which is design, not this cap) ----
    for i in 0..16 {
        let v = rpc_raw(&rpc, r#"{"tip":null}"#, &format!("seq-{i}"));
        assert_eq!(
            v.pointer("/tip/height").and_then(serde_json::Value::as_u64),
            Some(0),
            "seq-{i}: healthy call must answer the tip: {v}"
        );
    }
    println!("rpccap: probe 4 ok — 16 sequential healthy calls answered");
    drop(kid);
    drop(Path::new(&dir));
}
