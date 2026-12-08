// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! E6 RPC TLS e2e faces (34zW35 Q2/Q3, dispatcher-ruled C1-B/C2/C3/C5).
//! Every face spawns the REAL binary. The client side of the TLS faces is
//! the node's own transport_tls module, path-included — the same verifier a
//! pinned consumer runs, so these prove the real protocol, not a lookalike.
//!
//! Faces:
//!   1. TLS roundtrip answers tip (the happy path over the transition port)
//!   2. wrong pin refuses typed (the verdict names the pin list)
//!   3. plaintext punched at the TLS RPC face never gets an answer (no
//!      fallback), and the node stays alive and keeps answering
//!   4. the 1 MiB line cap bites through TLS too, and the server survives
//!   5. `--rpc-tls` without `--tls` refuses to boot, typed (exit 2)
//!   6. one fingerprint covers both planes (C2: rpc line == gossip line ==
//!      the persisted cert file)
//!   7. without `--tls` the plaintext window is untouched (one listener, no
//!      tls lines, plain rpc answered — the B-shape no-flag baseline)

#[allow(dead_code)]
#[path = "../src/transport_tls.rs"]
mod transport_tls;

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

mod common;

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, AtomicOrdering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "rpctls-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("rpctls: create temp dir: {e}"));
    dir
}

fn spawn_node(args: &[String], data: &Path, tag: &str) -> ChildGuard {
    let out_f = File::create(data.join(format!("{tag}-stdout.log"))).expect("rpctls: stdout log");
    let err_f = File::create(data.join(format!("{tag}-stderr.log"))).expect("rpctls: stderr log");
    let child = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"))
        .args(args)
        .env("TN_TEST_SKIP_GPU", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .unwrap_or_else(|e| panic!("rpctls: spawn {tag}: {e}"));
    ChildGuard { child }
}

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn assert_alive(&mut self, phase: &str) {
        assert!(
            self.child.try_wait().expect("rpctls: try_wait").is_none(),
            "rpctls: the node process DIED during phase [{phase}]"
        );
    }

    fn wait_exit_code(&mut self, want: i32, cap_secs: u64, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(cap_secs);
        loop {
            if let Some(status) = self.child.try_wait().expect("rpctls: try_wait") {
                assert_eq!(
                    status.code(),
                    Some(want),
                    "rpctls: {what}: expected exit {want}, got {status}"
                );
                return;
            }
            assert!(
                Instant::now() < deadline,
                "rpctls: {what}: the node never exited within {cap_secs}s"
            );
            std::thread::sleep(Duration::from_millis(150));
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_for_line(path: &Path, needle: &str, cap_secs: u64, what: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        if let Ok(text) = fs::read_to_string(path) {
            for line in text.lines() {
                if line.contains(needle) {
                    return line.to_string();
                }
            }
        }
        if Instant::now() >= deadline {
            panic!("rpctls: line with {needle:?} never appeared within {cap_secs}s ({what})");
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn wait_absent(path: &Path, needle: &str, quiet_secs: u64, what: &str) {
    std::thread::sleep(Duration::from_secs(quiet_secs));
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            assert!(
                !line.contains(needle),
                "rpctls: forbidden line appeared ({what}): {line}"
            );
        }
    }
}

/// Spawn the node with the TLS transition window on (`--tls` + `--rpc-tls`
/// on an ephemeral port) and wait for BOTH rpc listeners (bind precedes the
/// receipt line, so the line IS the readiness). Returns the guard, the
/// stdout log, the plaintext addr, the TLS addr and the plane fingerprint.
fn spawn_tls_node(data: &Path, tag: &str) -> (ChildGuard, PathBuf, String, String, String) {
    let args = vec![
        "--mode".into(),
        "ordering".into(),
        "--data".into(),
        data.to_string_lossy().into_owned(),
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
        "--tls".into(),
        "--rpc-tls".into(),
        "127.0.0.1:0".into(),
    ];
    let kid = spawn_node(&args, data, tag);
    let out = data.join(format!("{tag}-stdout.log"));
    let line = wait_for_line(
        &out,
        "tls: rpc plane TLS 1.3 fingerprint=",
        60,
        "rpc tls receipt",
    );
    let fp = line
        .split("fingerprint=")
        .nth(1)
        .unwrap_or_else(|| panic!("rpctls: no fingerprint in: {line}"))
        .split(' ')
        .next()
        .unwrap()
        .to_string();
    let suffix = line
        .split("transition window: plaintext ")
        .nth(1)
        .unwrap_or_else(|| panic!("rpctls: no transition suffix in: {line}"))
        .to_string();
    let mut parts = suffix.splitn(2, " + TLS ");
    let plain = parts.next().unwrap_or_default().trim().to_string();
    let tls_addr = parts
        .next()
        .unwrap_or_else(|| panic!("rpctls: no TLS addr in: {line}"))
        .trim_end_matches(')')
        .to_string();
    (kid, out, plain, tls_addr, fp)
}

fn cert_fingerprint(cert_path: &Path) -> String {
    let der = fs::read(cert_path).expect("read tls-cert.der");
    format!("{:x}", Sha256::digest(&der))[..16].to_string()
}

/// One TLS JSON-line call with the given pins; returns the reply line.
fn tls_call(addr: &str, pins: &[String], request: &str) -> String {
    let face = transport_tls::client_face(pins, "vidi/test").expect("rpctls: client face");
    let sock = TcpStream::connect(addr).expect("rpctls: connect");
    let mut stream =
        transport_tls::client_handshake(sock, &face.config).expect("rpctls: handshake");
    let _ = stream.sock.set_read_timeout(Some(Duration::from_secs(30)));
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(b"\n"))
        .expect("rpctls: write request");
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    r.read_line(&mut line).expect("rpctls: read reply");
    line
}

/// Face 1: the happy path — pinned TLS client, handshake, tip answered.
#[test]
fn rpc_tls_roundtrip_answers_tip() {
    let _fleet = common::FleetLock::acquire("rpctls_roundtrip");
    let dir = unique_temp_dir("roundtrip");
    let (mut kid, _out, _plain, tls_addr, fp) = spawn_tls_node(&dir, "rt");
    kid.assert_alive("roundtrip");
    let line = tls_call(&tls_addr, &[fp], r#"{"tip":null}"#);
    let v: serde_json::Value = serde_json::from_str(line.trim())
        .unwrap_or_else(|e| panic!("rpctls: invalid json over tls: {e}: {line:?}"));
    assert!(
        v.get("tip").and_then(|t| t.get("height")).is_some(),
        "tip face must answer over TLS: {v}"
    );
}

/// Face 2: a client pinning the wrong fingerprint is refused, typed, before
/// any request leaves the handshake.
#[test]
fn rpc_tls_wrong_pin_refuses_typed() {
    let _fleet = common::FleetLock::acquire("rpctls_wrongpin");
    let dir = unique_temp_dir("wrongpin");
    let (mut kid, _out, _plain, tls_addr, _fp) = spawn_tls_node(&dir, "wp");
    kid.assert_alive("wrongpin");
    let face = transport_tls::client_face(&["0000000000000000".to_string()], "vidi/test")
        .expect("rpctls: client face");
    let sock = TcpStream::connect(&tls_addr).expect("rpctls: connect");
    let err = transport_tls::client_handshake(sock, &face.config).unwrap_err();
    assert!(
        format!("{err}").contains("not in the pin list"),
        "wrong pin must refuse typed: {err}"
    );
}

/// Face 3: plaintext bytes punched at the TLS face get no JSON answer (the
/// handshake kills the conn — no fallback), and the node stays alive and
/// keeps answering pinned clients.
#[test]
fn rpc_tls_plaintext_never_gets_an_answer() {
    let _fleet = common::FleetLock::acquire("rpctls_plainpunch");
    let dir = unique_temp_dir("plainpunch");
    let (mut kid, _out, _plain, tls_addr, fp) = spawn_tls_node(&dir, "pp");
    kid.assert_alive("plainpunch");
    let s = TcpStream::connect(&tls_addr).expect("rpctls: connect");
    s.set_read_timeout(Some(Duration::from_secs(15))).ok();
    let mut s = s;
    // the write itself may succeed (kernel buffers) — the ANSWER is the
    // verdict: a plaintext fallback would reply with tip JSON
    s.write_all(b"{\"tip\":null}\n").expect("rpctls: plain write");
    let mut r = BufReader::new(s);
    let mut line = String::new();
    let _ = r.read_line(&mut line);
    assert!(
        !line.contains("\"tip\""),
        "plaintext must never get a JSON answer from the TLS face: {line:?}"
    );
    kid.assert_alive("plaintext-punch");
    let again = tls_call(&tls_addr, &[fp], r#"{"tip":null}"#);
    assert!(
        again.contains("\"tip\""),
        "the TLS face must keep answering after a plaintext punch: {again:?}"
    );
}

/// Face 4: the 1 MiB RPC line cap bites through TLS (a newline-less stream
/// one byte past the cap is cut off), and the server survives.
#[test]
fn rpc_tls_line_cap_bites_and_server_survives() {
    let _fleet = common::FleetLock::acquire("rpctls_cap");
    let dir = unique_temp_dir("cap");
    let (mut kid, _out, _plain, tls_addr, fp) = spawn_tls_node(&dir, "cap");
    kid.assert_alive("cap");
    let face =
        transport_tls::client_face(&[fp.clone()], "vidi/test").expect("rpctls: client face");
    let sock = TcpStream::connect(&tls_addr).expect("rpctls: connect");
    let mut stream =
        transport_tls::client_handshake(sock, &face.config).expect("rpctls: handshake");
    let _ = stream.sock.set_read_timeout(Some(Duration::from_secs(15)));
    // 1 MiB + 1 newline-less bytes: the read-side take cuts the conn at the
    // cap; our writes may fail once the server stops reading — either way
    // the connection never answers tip JSON.
    let total = 1024 * 1024 + 1usize;
    let chunk = vec![b'a'; 64 * 1024];
    let mut sent = 0usize;
    while sent < total {
        let n = (total - sent).min(chunk.len());
        if stream.write_all(&chunk[..n]).is_err() {
            break;
        }
        sent += n;
    }
    let _ = stream.flush();
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    let _ = r.read_line(&mut line);
    assert!(
        !line.contains("\"tip\""),
        "an over-cap stream must never get an answer over TLS: {line:?}"
    );
    kid.assert_alive("cap-bite");
    let again = tls_call(&tls_addr, &[fp.clone()], r#"{"tip":null}"#);
    assert!(
        again.contains("\"tip\""),
        "the server must survive a cap cut: {again:?}"
    );
}

/// Face 5: `--rpc-tls` without `--tls` refuses to boot, typed (exit 2).
#[test]
fn rpc_tls_flag_without_tls_refuses_to_boot() {
    let _fleet = common::FleetLock::acquire("rpctls_noflag");
    let dir = unique_temp_dir("noflag");
    let args = vec![
        "--mode".into(),
        "ordering".into(),
        "--data".into(),
        dir.to_string_lossy().into_owned(),
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
        // the transition flag WITHOUT --tls on the testnet
        "--rpc-tls".into(),
        "127.0.0.1:0".into(),
    ];
    let mut kid = spawn_node(&args, &dir, "noflag");
    kid.wait_exit_code(2, 30, "--rpc-tls without --tls must exit 2");
    let err = fs::read_to_string(dir.join("noflag-stderr.log")).unwrap_or_default();
    assert!(
        err.contains("--rpc-tls"),
        "the refusal must name the flag: {err}"
    );
}

/// Face 6 (C2): one fingerprint covers both planes — the rpc receipt line,
/// the gossip receipt line and the persisted cert file all agree.
#[test]
fn rpc_tls_fingerprint_shared_between_planes() {
    let _fleet = common::FleetLock::acquire("rpctls_fp");
    let dir = unique_temp_dir("fp");
    let (mut kid, out, _plain, _tls_addr, rpc_fp) = spawn_tls_node(&dir, "fp");
    kid.assert_alive("fingerprint");
    let text = fs::read_to_string(&out).expect("rpctls: stdout log");
    let gossip_fp = text
        .lines()
        .find_map(|l| l.split("fingerprint=").nth(1))
        .unwrap_or_else(|| panic!("rpctls: no gossip fingerprint line in log"))
        .split(' ')
        .next()
        .unwrap()
        .to_string();
    assert_eq!(
        rpc_fp, gossip_fp,
        "rpc and gossip planes must share the cert (C2)"
    );
    assert_eq!(
        rpc_fp,
        cert_fingerprint(&dir.join("tls-cert.der")),
        "the receipt fingerprint must match the persisted cert bytes"
    );
}

/// Face 7: without `--tls` the plaintext window is untouched — exactly one
/// rpc listener, no tls lines, plain rpc answered (the B-shape baseline the
/// existing consumers rely on).
#[test]
fn rpc_tls_plaintext_window_untouched_without_flag() {
    let _fleet = common::FleetLock::acquire("rpctls_window");
    let dir = unique_temp_dir("window");
    let args = vec![
        "--mode".into(),
        "ordering".into(),
        "--data".into(),
        dir.to_string_lossy().into_owned(),
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
    ];
    let mut kid = spawn_node(&args, &dir, "win");
    let out = dir.join("win-stdout.log");
    let line = wait_for_line(&out, "node rpc listening on", 60, "plain rpc ready");
    let addr = line
        .rsplit(' ')
        .next()
        .unwrap()
        .trim()
        .to_string();
    // no TLS face at all: no gossip fingerprint line, no rpc plane line
    wait_absent(&out, "tls: gossip plane", 2, "no --tls means no tls face");
    wait_absent(&out, "tls: rpc plane", 0, "no --tls means no rpc tls face");
    // exactly ONE rpc listener line (no transition twin)
    let text = fs::read_to_string(&out).expect("rpctls: stdout log");
    let listeners = text
        .lines()
        .filter(|l| l.contains("node rpc listening on"))
        .count();
    assert_eq!(listeners, 1, "one rpc listener without --tls, got {listeners}");
    // and it answers plaintext, as always
    let mut s = TcpStream::connect(&addr).expect("rpctls: plain connect");
    s.set_read_timeout(Some(Duration::from_secs(30))).ok();
    s.write_all(b"{\"tip\":null}\n").expect("rpctls: plain write");
    let mut r = BufReader::new(s);
    let mut reply = String::new();
    r.read_line(&mut reply).expect("rpctls: plain read");
    assert!(
        reply.contains("\"tip\""),
        "plaintext window must answer as before: {reply:?}"
    );
    kid.assert_alive("plaintext-window");
}
