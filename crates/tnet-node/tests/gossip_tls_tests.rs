// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! Gossip-TLS e2e faces (the TLS design's five pins, node level).
//! Every face spawns the REAL binary; node-side TLS behavior is judged from
//! logs, files and wire behavior — no TLS library on the test side is needed
//! for these faces (the module unit tests cover the crypto core in-process).
//! Since the network identity flipped to vidi/mainnet, TLS is the DEFAULT on
//! every plane (the --tls flag is now redundant but still accepted), and
//! pin enforcement without pins is RefuseDial (fail-closed) instead of the
//! testnet transition WarnAllow.
//!
//! Faces:
//!   1. KAT + receipt: first boot generates tls-cert.der/tls-key.der (0600
//!      class on unix), the startup line names the fingerprint, a restart
//!      reloads the SAME fingerprint byte-for-byte, and enforcement reads
//!      RefuseDial (no pins on a TLS-only network).
//!   2. Downgrade drop: plaintext bytes punched at a TLS-only gossip port
//!      die as a typed TLS handshake error with the no-fallback verdict —
//!      the connection drops and the node stays alive (S7/D-e1).
//!   3. Wrong pin refuses (node dialer): a follower with --pin <wrong> dials
//!      a real TLS ordering node and the handshake is refused typed ("not in
//!      the pin list"); the uplink never comes up.
//!   4. Right pin connects (control): the same follower with the correct
//!      fingerprint reaches "connected to ordering" and the fan lives.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

mod common;

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, AtomicOrdering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "gossiptls-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("gossiptls: create temp dir: {e}"));
    dir
}

fn spawn_node(args: &[String], data: &Path, tag: &str) -> ChildGuard {
    let out_f =
        File::create(data.join(format!("{tag}-stdout.log"))).expect("gossiptls: stdout log");
    let err_f =
        File::create(data.join(format!("{tag}-stderr.log"))).expect("gossiptls: stderr log");
    let child = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"))
        .args(args)
        .env("TN_TEST_SKIP_GPU", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .unwrap_or_else(|e| panic!("gossiptls: spawn {tag}: {e}"));
    ChildGuard { child }
}

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn assert_alive(&mut self, phase: &str) {
        assert!(
            self.child.try_wait().expect("gossiptls: try_wait").is_none(),
            "gossiptls: the node process DIED during phase [{phase}]"
        );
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
            panic!("gossiptls: line with {needle:?} never appeared within {cap_secs}s ({what})");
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
                "gossiptls: forbidden line appeared ({what}): {line}"
            );
        }
    }
}

fn wait_eof(mut stream: TcpStream, what: &str, cap_secs: u64) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    let mut sink = [0u8; 4096];
    loop {
        match stream.read(&mut sink) {
            Ok(0) => return,
            Ok(_) => {}
            Err(_) => {}
        }
        if Instant::now() >= deadline {
            panic!("gossiptls: connection was NOT dropped after {what} within {cap_secs}s");
        }
    }
}

fn cert_fingerprint(cert_path: &Path) -> String {
    let der = fs::read(cert_path).expect("read tls-cert.der");
    format!("{:x}", Sha256::digest(&der))[..16].to_string()
}

/// Faces 1: cert KAT across restart + startup receipt line + WarnAllow.
#[test]
fn tls_cert_kat_and_restart_fingerprint_stability() {
    let _fleet = common::FleetLock::acquire("gossiptls_kat");
    let dir = unique_temp_dir("kat");
    let args = vec![
        "--mode".into(),
        "ordering".into(),
        "--data".into(),
        dir.to_string_lossy().into_owned(),
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
        "--tls".into(),
    ];
    let stdout_log = dir.join("n-stdout.log");
    let stderr_log = dir.join("n-stderr.log");
    let mut node = spawn_node(&args, &dir, "n");
    let _rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    let receipt = wait_for_line(
        &stdout_log,
        "tls: gossip plane TLS 1.3 fingerprint=",
        20,
        "first boot receipt",
    );
    let fp1 = cert_fingerprint(&dir.join("tls-cert.der"));
    assert!(
        receipt.contains(&format!("fingerprint={fp1}")),
        "receipt names the on-disk cert fingerprint: {receipt}"
    );
    assert!(receipt.contains("pins=0"), "no pins configured: {receipt}");
    assert!(
        receipt.contains("RefuseDial"),
        "TLS-only network (mainnet identity) with no pins must refuse to dial, \
         not the testnet WarnAllow transition: {receipt}"
    );
    node.assert_alive("kat first boot");
    drop(node); // stop; restart on the SAME data dir

    let stdout2 = dir.join("n2-stdout.log");
    let stderr2 = dir.join("n2-stderr.log");
    let mut node2 = spawn_node(&args, &dir, "n2");
    let _ = common::wait_listening_port(&stdout2, "node rpc listening on ", &stderr2);
    let receipt2 = wait_for_line(
        &stdout2,
        "tls: gossip plane TLS 1.3 fingerprint=",
        20,
        "restart receipt",
    );
    assert!(
        receipt2.contains(&format!("fingerprint={fp1}")),
        "restart must reload the SAME cert (fingerprint stable): {receipt2}"
    );
    node2.assert_alive("kat restart");
}

/// Face 2: plaintext bytes at a TLS-only gossip port die typed, no fallback.
#[test]
fn tls_plaintext_downgrade_drops_typed() {
    let _fleet = common::FleetLock::acquire("gossiptls_downgrade");
    let dir = unique_temp_dir("downgrade");
    let args = vec![
        "--mode".into(),
        "ordering".into(),
        "--data".into(),
        dir.to_string_lossy().into_owned(),
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
        "--tls".into(),
    ];
    let stdout_log = dir.join("n-stdout.log");
    let stderr_log = dir.join("n-stderr.log");
    let mut node = spawn_node(&args, &dir, "n");
    let _rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    let gossip = common::wait_listening_port(&stdout_log, "gossip listening on ", &stderr_log);

    // punch PLAINTEXT at the TLS-only port: the TLS server must read garbage,
    // fail the handshake typed, drop the connection and KEEP SERVING
    let mut s = TcpStream::connect(&gossip).expect("gossiptls: connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(b"junkjunkjunk")
        .expect("gossiptls: send plaintext junk");
    wait_eof(s, "plaintext at a TLS port", 10);
    let verdict = wait_for_line(
        &stderr_log,
        "never falling back to plaintext",
        10,
        "no-fallback verdict",
    );
    assert!(
        verdict.contains("tls: handshake"),
        "the verdict is a TLS handshake error: {verdict}"
    );
    node.assert_alive("after plaintext downgrade attempt");

    // the port still serves TLS afterwards: a second junk connect drops the
    // same way (no permanent wedge)
    let mut s2 = TcpStream::connect(&gossip).expect("gossiptls: reconnect");
    s2.write_all(b"more junk").expect("gossiptls: send more junk");
    wait_eof(s2, "second plaintext probe", 10);
    node.assert_alive("after second downgrade attempt");
}

/// Integration face: a follower with NO --peer runs the DNS seed
/// bootstrap; with the seed TXT records not yet published the lookups find
/// nothing, zero candidates survive, and the start refuses TYPED — eclipse
/// defense layer 3 manifest (exit 2, the verdict names the manual --peer
/// face). This is the first e2e touch of the genesis.rs bootstrap path.
#[test]
fn follower_without_peer_types_the_eclipse_exit() {
    let _fleet = common::FleetLock::acquire("gossiptls_nopeer");
    let dir = unique_temp_dir("nopeer");
    let args = vec![
        "--mode".into(),
        "follower".into(),
        "--data".into(),
        dir.to_string_lossy().into_owned(),
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
        "--tls".into(),
        // no --peer; the seeds point at the RFC-reserved .invalid TLD —
        // guaranteed fast NXDOMAIN on any resolver, so the bootstrap's
        // empty-candidate face is deterministic on every box (the built-in
        // dual-domain default stays live-DNS territory: the production TXT
        // records are still unpublished, and this
        // box's resolver path runs through a DNS-intercepting proxy)
        "--dns-seed".into(),
        "seed-a.invalid".into(),
        "--dns-seed".into(),
        "seed-b.invalid".into(),
    ];
    let stdout_log = dir.join("f-stdout.log");
    let stderr_log = dir.join("f-stderr.log");
    let mut follower = spawn_node(&args, &dir, "f");
    // the bootstrap face: the "bootstrapping" line is STDOUT (printed
    // before the lookups); seed-skip/verdict lines land in stderr after
    wait_for_line(&stdout_log, "dns_seed: bootstrapping from", 60, "bootstrap started");
    wait_for_line(
        &stderr_log,
        "dns_seed: seed seed-a.invalid skipped",
        60,
        "first seed typed skip",
    );
    let verdict = wait_for_line(
        &stderr_log,
        "eclipse defense layer 3",
        120,
        "layer-3 typed verdict",
    );
    assert!(
        verdict.contains("no --peer"),
        "the verdict names the manual peer face: {verdict}"
    );
    // typed exit: the process must be GONE with exit code 2
    let deadline = Instant::now() + Duration::from_secs(30);
    let code = loop {
        match follower.child.try_wait().expect("gossiptls: try_wait") {
            Some(st) => break st.code(),
            None => {
                if Instant::now() >= deadline {
                    panic!("gossiptls: follower must exit after the layer-3 verdict");
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    };
    assert_eq!(code, Some(2), "typed exit 2 (eclipse defense layer 3)");
}

/// Faces 3+4: a follower's dial is pinned — wrong fingerprint refuses typed
/// (uplink never comes up), right fingerprint connects.
#[test]
fn tls_follower_pin_gates_the_dial() {
    let _fleet = common::FleetLock::acquire("gossiptls_pins");
    let odir = unique_temp_dir("ordering");
    let oargs = vec![
        "--mode".into(),
        "ordering".into(),
        "--data".into(),
        odir.to_string_lossy().into_owned(),
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
        "--tls".into(),
    ];
    let ostdout = odir.join("o-stdout.log");
    let ostderr = odir.join("o-stderr.log");
    let mut ordering = spawn_node(&oargs, &odir, "o");
    let _ = common::wait_listening_port(&ostdout, "node rpc listening on ", &ostderr);
    let gossip = common::wait_listening_port(&ostdout, "gossip listening on ", &ostderr);
    let fp = cert_fingerprint(&odir.join("tls-cert.der"));

    // WRONG pin: the dial is refused typed, the uplink never comes up
    let fdir = unique_temp_dir("follower-wrong");
    let fargs = vec![
        "--mode".into(),
        "follower".into(),
        "--data".into(),
        fdir.to_string_lossy().into_owned(),
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
        "--tls".into(),
        "--pin".into(),
        format!("peer={}", "0".repeat(16)),
        "--peer".into(),
        gossip.clone(),
    ];
    let fstdout = fdir.join("f-stdout.log");
    let fstderr = fdir.join("f-stderr.log");
    let mut follower = spawn_node(&fargs, &fdir, "f");
    let refused = wait_for_line(
        &fstderr,
        "not in the pin list",
        25,
        "wrong-pin typed refusal",
    );
    assert!(
        refused.contains("tls: peer cert fingerprint"),
        "the refusal names the fingerprint face: {refused}"
    );
    wait_absent(
        &fstdout,
        "connected to ordering",
        4,
        "wrong pin must not connect",
    );
    follower.assert_alive("wrong pin: follower alive (refused dial, not crash)");
    ordering.assert_alive("wrong pin: ordering alive");
    drop(follower);

    // RIGHT pin (control): the same dial now reaches the ordering node
    let fdir2 = unique_temp_dir("follower-right");
    let fargs2 = vec![
        "--mode".into(),
        "follower".into(),
        "--data".into(),
        fdir2.to_string_lossy().into_owned(),
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
        "--tls".into(),
        "--pin".into(),
        format!("peer={fp}"),
        "--peer".into(),
        gossip.clone(),
    ];
    let fstdout2 = fdir2.join("f2-stdout.log");
    let mut follower2 = spawn_node(&fargs2, &fdir2, "f2");
    wait_for_line(
        &fstdout2,
        "connected to ordering",
        25,
        "right-pin control connects",
    );
    follower2.assert_alive("right pin: follower alive and connected");
    ordering.assert_alive("right pin: ordering alive");
}
