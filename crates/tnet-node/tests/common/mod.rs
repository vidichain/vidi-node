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

// This module is #[path]-shared across test targets (tnet-node's own fleet
// drills, vidi-light's reorg_drill, ...). Each target compiles the WHOLE
// file but consumes only its own subset, so per-item dead_code here is
// inclusion noise, not dead weight — every item is exercised by at least
// one including target. Allow, don't trim.
#![allow(dead_code, clippy::duplicated_attributes)] // keep: 模块文档钦定 Allow, don't trim,34zP123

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

/// Learn a node's REAL bound address from its own stdout listening line
/// (batch 34n stage 1). The node prints `node rpc listening on <addr>` /
/// `gossip listening on <addr>` from `listener.local_addr()` AFTER the bind
/// succeeded (genesis.rs:2959-2963/:4396-4400), so a line match implies the
/// port is bound and connectable — this is readiness AND address discovery
/// in one wait, with no reserve→drop→spawn window for the kernel to lose.
///
/// Deadline-bounded with the stdout/stderr tails on timeout (the 34i
/// lesson: a bare wait hangs the gate and a bare panic names nothing).
/// `marker` is the full line prefix, e.g. `"node rpc listening on "`.
pub fn wait_listening_port(stdout_path: &PathBuf, marker: &str, stderr_path: &PathBuf) -> String {
    // 60s covers every standard boot; heavy drills (10k/50k-block replays)
    // use the explicit-cap variant below (batch 34n 2b-ii).
    wait_listening_port_within(stdout_path, marker, stderr_path, 60)
}

/// Additive variant: the same learner with an explicit deadline cap, for
/// drills whose boot/replay phase legitimately runs longer than the standard
/// 60s (scale_numbers 10k/50k-block boots, soak30 role rotations).
pub fn wait_listening_port_within(
    stdout_path: &PathBuf,
    marker: &str,
    stderr_path: &PathBuf,
    cap_secs: u64,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        if let Ok(text) = std::fs::read_to_string(stdout_path) {
            for line in text.lines() {
                if let Some(addr) = line.strip_prefix(marker) {
                    let addr = addr.trim();
                    if !addr.is_empty() {
                        return addr.to_string();
                    }
                }
            }
        }
        if Instant::now() >= deadline {
            let tail = |p: &PathBuf| -> String {
                std::fs::read_to_string(p)
                    .unwrap_or_default()
                    .lines()
                    .rev()
                    .take(20)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            panic!(
                "'{marker}' never appeared in stdout within {cap_secs}s — stdout tail:\n{}\n--- stderr tail:\n{}",
                tail(stdout_path),
                tail(stderr_path)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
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

/// Batch 34i M2b — the shared tx-fee helper the dispatcher ordered: the fee a
/// fleet-drill tx must carry to be acceptable in a block whose header base
/// fee is `base_fee`. FEES_ACTIVE=false → 0 (the legacy byte-identical era);
/// FEES_ACTIVE=true → the exact base charge at the FIXED POINT — the fee's
/// own varint length feeds tx_weight (the body embeds the fee), so the value
/// is iterated until it stops moving, exactly like the SDK's
/// `fee_from_status` (converges in <= 3 steps; a single pass underpays by
/// base × the varint growth and the node's exact check rejects it). Fleet
/// txs are stamped with this so the same drill binary runs under either
/// constant.
pub fn fee_for(base_fee: u64, tx: &tnet_core::v03::TxV03) -> u64 {
    if !tnet_core::v03::FEES_ACTIVE {
        return 0;
    }
    let mut fee = 0u64;
    for _ in 0..4 {
        let mut probe = tx.clone();
        probe.fee = fee;
        let w = tnet_core::v03::tx_weight(&probe)
            .unwrap_or_else(|e| panic!("fee_for: invalid tx shape: {e}"));
        let charge = base_fee.saturating_mul(w);
        if charge == fee {
            return fee;
        }
        fee = charge;
    }
    fee
}

/// Batch 34i M2b — the drill-level schedule: the base fee a block at
/// `height` carries, walking from FEE_BASE_INITIAL at h=1 with the drill
/// bodies' (underweight) weight. Fleet drills mine sequentially, so the
/// walk from a zero-prior through underweight blocks is exactly what the
/// node's check_fee_schedule demands.
pub fn drill_base_fee(height: u64) -> u64 {
    let mut f = 0u64; // the genesis header's base_fee
    for h in 1..=height {
        f = tnet_core::v03::expected_base_fee(h, f, 0);
    }
    f
}

/// Stamp a drill tx with its block's fee (the shared helper's mut form):
/// sets `tx.fee = fee_for(drill_base_fee(height), tx)` in place.
pub fn stamp_drill_fee(height: u64, tx: &mut tnet_core::v03::TxV03) {
    let base = drill_base_fee(height);
    tx.fee = fee_for(base, tx);
}

/// Batch 34i M2b — the base_fee a drill-ASSEMBLED block at `height` carries:
/// the schedule's demand under the active regime, 0 in the legacy era
/// (byte-identical pre-fee blocks). The walk (`drill_base_fee`) matches the
/// node's own schedule check exactly for drill chains: every drill body is
/// underweight, and the underweight arm moves the base by max(1, base>>3)
/// regardless of the body's exact weight.
pub fn drill_block_base_fee(height: u64) -> u64 {
    if !tnet_core::v03::FEES_ACTIVE {
        return 0;
    }
    drill_base_fee(height)
}

/// The header's fee_burned claim for `txs` landing at `height` (Σ base
/// charge per tx, saturating; 0 in the legacy era — matches what the node's
/// own template and accept paths compute under the same constant).
pub fn drill_fee_burned(height: u64, txs: &[tnet_core::v03::TxV03]) -> u64 {
    if !tnet_core::v03::FEES_ACTIVE {
        return 0;
    }
    let base = drill_base_fee(height);
    txs.iter()
        .map(|t| fee_for(base, t))
        .fold(0u64, |a, f| a.saturating_add(f))
}
