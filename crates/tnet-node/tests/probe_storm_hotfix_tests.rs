// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! v0.4.5.1 probe-storm hotfix faces (2026-12-22 mirror diagnosis, owner
//! ruling: hotfix release A same day).
//!
//! The pre-hotfix gossip accept loop ran the TLS handshake INLINE on the
//! accept thread: one silent probe pinned the listener for a full
//! handshake read timeout, a probe storm then filled the kernel backlog
//! (seed0 gossip Recv-Q 129/128) and legit dials starved behind scanners.
//! The hotfix moves the handshakes (TLS + hello) onto the per-connection
//! thread — the accept loop only scores, admits and spawns, and the
//! per-connection thread doubles as the dumb-probe pen (minimal tarpit).
//! These faces pin the hotfix from the OUTSIDE (wire + logs, no TLS
//! library on the test side):
//!   1. silent probe holds NO accept thread: while the first connection
//!      hangs in its handshake, the next connection still reaches its
//!      typed TLS verdict promptly;
//!   2. probe storm keeps accept live: probes arriving faster than
//!      followers redial cannot stack the backlog — every redial
//!      stand-in resolves promptly while the storm holds its sockets.
//!
//! Connection caps are lifted via env for these faces: admission is a
//! different mechanism (limits_tests owns it), and a refused socket would
//! EOF instantly here, faking a pass for the wrong reason.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod common;

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, AtomicOrdering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hotfix451-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("hotfix451: create temp dir: {e}"));
    dir
}

fn spawn_node(args: &[String], data: &Path, tag: &str) -> ChildGuard {
    let out_f =
        File::create(data.join(format!("{tag}-stdout.log"))).expect("hotfix451: stdout log");
    let err_f =
        File::create(data.join(format!("{tag}-stderr.log"))).expect("hotfix451: stderr log");
    // Caps lifted: these faces measure accept-thread behavior, not the
    // admission caps (a refused socket would EOF instantly and fake a pass).
    let child = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"))
        .args(args)
        .env("TN_TEST_SKIP_GPU", "1")
        .env("TN_GOSSIP_MAX_CONNS", "256")
        .env("TN_GOSSIP_MAX_CONNS_PER_ADDR", "256")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .unwrap_or_else(|e| panic!("hotfix451: spawn {tag}: {e}"));
    ChildGuard { child }
}

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn assert_alive(&mut self, phase: &str) {
        assert!(
            self.child.try_wait().expect("hotfix451: try_wait").is_none(),
            "hotfix451: the node process DIED during phase [{phase}]"
        );
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Read until EOF (the typed drop closes the socket). Panics once the cap
/// elapses — the cap IS the timing assertion.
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
            panic!("hotfix451: connection was NOT dropped after {what} within {cap_secs}s");
        }
    }
}

fn spawn_ordering_node(dir: &Path) -> (ChildGuard, String) {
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
    let mut node = spawn_node(&args, dir, "n");
    let _rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    let gossip = common::wait_listening_port(&stdout_log, "gossip listening on ", &stderr_log);
    (node, gossip)
}

/// Face 1 (fix 1: handshake off the accept thread): a silent probe must
/// not burn the accept thread. The pre-hotfix shape served the second
/// connection only after the first probe's handshake read timeout
/// (~10s); the hotfix serves it promptly.
#[test]
fn silent_probe_holds_no_accept_thread_next_conn_still_served() {
    let _fleet = common::FleetLock::acquire("hotfix451_silent_probe");
    let dir = unique_temp_dir("silent-probe");
    let (mut node, gossip) = spawn_ordering_node(&dir);

    // probe 1: connects, then stays silent forever
    let probe1 = TcpStream::connect(&gossip).expect("hotfix451: connect probe1");
    std::thread::sleep(Duration::from_millis(500)); // the accept loop picks probe 1 up

    // probe 2: plaintext junk — its typed TLS verdict must not wait
    // behind probe 1 (pre-hotfix: ~HANDSHAKE_TIMEOUT_SECS + epsilon)
    let started = Instant::now();
    let mut probe2 = TcpStream::connect(&gossip).expect("hotfix451: connect probe2");
    probe2
        .write_all(b"junkjunkjunk")
        .expect("hotfix451: send junk");
    wait_eof(probe2, "second connection behind a silent probe", 5);
    let served_in = started.elapsed();
    assert!(
        served_in < Duration::from_secs(5),
        "the second connection must be served while the first hangs, took {served_in:?}"
    );
    node.assert_alive("after silent probe + junk probe");
    drop(probe1);
    fs::remove_dir_all(&dir).ok();
}

/// Face 2 (fix 3: probe pen, minimal tarpit): a probe storm arriving
/// faster than followers redial must leave the accept loop live — every
/// redial stand-in reaches its typed verdict promptly while the storm
/// holds its sockets. The pre-hotfix shape serialized every probe
/// through the accept thread (~10s each), stacking the kernel backlog
/// until legit dials starved.
#[test]
fn probe_storm_keeps_accept_live_backlog_never_stacks() {
    let _fleet = common::FleetLock::acquire("hotfix451_storm");
    let dir = unique_temp_dir("storm");
    let (mut node, gossip) = spawn_ordering_node(&dir);

    // the storm: 8 silent probes at 120ms spacing (~8/s arrival — far
    // above any follower redial cadence)
    let mut probes = Vec::new();
    for _ in 0..8 {
        probes.push(TcpStream::connect(&gossip).expect("hotfix451: storm connect"));
        std::thread::sleep(Duration::from_millis(120));
    }

    // redial stand-ins: followers keep redialing during the storm; each
    // attempt must reach its typed verdict within the cap
    for i in 0..3 {
        let started = Instant::now();
        let mut dial = TcpStream::connect(&gossip).expect("hotfix451: redial connect");
        dial.write_all(b"junkjunkjunk")
            .expect("hotfix451: redial junk");
        wait_eof(dial, &format!("redial {i} during storm"), 6);
        let served_in = started.elapsed();
        assert!(
            served_in < Duration::from_secs(6),
            "redial {i} resolved late during the storm: {served_in:?}"
        );
    }
    node.assert_alive("after probe storm");
    drop(probes);
    fs::remove_dir_all(&dir).ok();
}
