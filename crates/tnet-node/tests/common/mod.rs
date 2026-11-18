// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Shared helpers for the multi-process fleet drills (fc6/fc7/fc8, tx_pool).
//!
//! Serialization contract
//! ======================
//! cargo runs test EXECUTABLES one at a time (libtest parallelism is
//! thread-parallelism WITHIN one binary only), and every fleet drill file
//! declares exactly one `#[test]`. Under a single `cargo test` invocation
//! at most one fleet is alive at any moment — that is the baseline this
//! module documents and relies on.
//!
//! What cargo cannot protect against is a SECOND concurrent cargo-test
//! invocation (the classic accident: a forgotten background run from an
//! earlier debugging session still holds a fleet while a fresh run spawns
//! nodes onto colliding ports — this exact incident produced the
//! "isolated green, full run black" confusion on 2026-11-17). `FleetLock`
//! turns that accident into a loud, patient wait: the second invocation
//! blocks for up to 120s, then panics naming the lock file. A lock left
//! stale by a crashed run is stolen after 10 quiet minutes.
//!
//! Fleet tests inside ONE binary (tx_template's A/B port pairs) must use
//! disjoint port spaces; FleetLock arbitrates across processes only and
//! passes through re-entrant acquires from the holding process.

use std::fs::OpenOptions;
use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

/// A port reserved by binding 127.0.0.1:0 and HELD until the guard drops.
///
/// TOCTOU fix over the old per-file probe-and-drop `free_port()`: the
/// listener stays open while the caller builds args, data dirs and log
/// files, so (a) the kernel cannot hand the same port to a second
/// reservation coexisting at that moment — held probes are forced distinct
/// — and (b) no process outside can claim the port during the probe→spawn
/// window. The old probe-and-drop shape had fc7 holding its ordering port
/// UNRESOLVED across the entire minutes-long degraded-mode sequence.
///
/// Call [`ReservedPort::port`] freely while building arguments; the guard's
/// last act is being dropped at the statement immediately before
/// `Command::spawn()` — the child then binds a port that has been idle for
/// microseconds. Same-port respawns after a kill (fc6 Phase B, fc8 phase 6)
/// do NOT use this type: they reuse the recorded address after an explicit
/// release check, which is their own contract.
pub struct ReservedPort {
    port: u16,
    _listener: TcpListener, // held open: the reservation IS the open socket
}

impl ReservedPort {
    /// The port number, valid to embed in `--rpc`/`--gossip` arguments.
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Bind an ephemeral port and hold it until the returned guard drops.
pub fn reserve_port() -> ReservedPort {
    let listener = TcpListener::bind("127.0.0.1:0").expect("reserve_port: bind 127.0.0.1:0");
    let port = listener
        .local_addr()
        .expect("reserve_port: local_addr")
        .port();
    ReservedPort {
        port,
        _listener: listener,
    }
}

static FLEET_HELD_IN_PROCESS: AtomicBool = AtomicBool::new(false);

/// Cross-invocation fleet lock: at most one cargo-test process may run a
/// fleet drill at a time, however many terminals are involved.
///
/// In-process reentrancy: if this process already holds the lock (two fleet
/// tests racing inside one binary), a second acquire is a no-op
/// pass-through — in-binary fleet tests are responsible for using disjoint
/// port spaces (tx_template's A/B pairs do).
pub struct FleetLock {
    path: PathBuf,
    noop: bool,
}

impl FleetLock {
    pub fn acquire(label: &str) -> FleetLock {
        if FLEET_HELD_IN_PROCESS.swap(true, AtomicOrdering::SeqCst) {
            return FleetLock {
                path: PathBuf::new(),
                noop: true,
            };
        }
        let path = std::env::temp_dir().join("tnet-node-fleet-drill.lock");
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            match OpenOptions::new().create_new(true).write(true).open(&path) {
                Ok(mut f) => {
                    let _ = writeln!(f, "{label} pid={}", std::process::id());
                    return FleetLock { path, noop: false };
                }
                Err(_) if Instant::now() < deadline => {
                    // A lock older than 10 minutes is a crashed run's
                    // leftover; steal it rather than punish the innocent.
                    let stale = std::fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|m| m.elapsed().ok())
                        .is_some_and(|age| age > Duration::from_secs(600));
                    if stale {
                        let _ = std::fs::remove_file(&path);
                        continue;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(_) => panic!(
                    "fleet lock {:?} is held by another fleet drill (a \
                     concurrent cargo-test invocation?) and stayed fresh for \
                     120s — wait for it to finish, then rerun. If nothing is \
                     actually running, delete the stale lock file.",
                    path
                ),
            }
        }
    }
}

impl Drop for FleetLock {
    fn drop(&mut self) {
        if !self.noop {
            let _ = std::fs::remove_file(&self.path);
        }
        FLEET_HELD_IN_PROCESS.store(false, AtomicOrdering::SeqCst);
    }
}
