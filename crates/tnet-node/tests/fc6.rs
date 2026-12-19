// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! FC-6 integration test: replica consistency and restart recovery for the
//! v0.3 genesis node (`vidid-genesis`).
//!
//! Choreography (one test, two phases):
//!   Phase A - spawn one ordering node and two followers, each with its own
//!             data dir; submit three empty blocks to the ordering node
//!             through its RPC `{"hit":...}` endpoint; wait until both
//!             followers converge to the ordering tip (equal height AND
//!             equal hash).
//!   Phase B - kill follower1, respawn it on the same data dir and the same
//!             RPC address, assert its startup log carries the frozen
//!             `genesis ledger replay:` line with tip=3, and wait until it
//!             reconverges with the ordering tip.
//!
//! The test targets the frozen vidid-genesis CLI/RPC contract (sections
//! 1/2/3/8): CLI argument names, log-line prefixes and RPC JSON shapes are
//! asserted exactly as pinned there. All nodes run with TN_TEST_SKIP_GPU=1,
//! so the target check and the GPU recompute step of the acceptance chain
//! are skipped and blocks assembled with a zeroed PoW unit are accepted.
//!
//! Why tip-hash equality is enough: a v0.3 block hash covers its own `prev`
//! field, so two replicas reporting the same (height, hash) pair at the tip
//! necessarily share a byte-identical block lineage all the way back to the
//! genesis anchor. We therefore never compare individual historical blocks.
//!
//! Blocks are assembled locally with `tnet_core::v03::assemble_block` (empty
//! body, bits = START_BITS for heights <= 30, monotonically increasing
//! timestamps within the future-skew allowance) and submitted as hex of the
//! full v0.3 wire encoding. `prev` for each block is read from the live tip
//! RPC rather than hardcoded, so the test tracks whatever the node pins at
//! height 0.

use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{assemble_block, block_hash_v03, encode_block_v03, AssembleParams, BodyV03};
use tnet_core::START_BITS;

// shared fleet-drill helpers (reserve_port / FleetLock): tests/common/mod.rs
mod common;

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// Seconds since the unix epoch (test-local clock, same host as the nodes).
fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_secs()
}

/// Lowercase hex encoding of a byte slice.
fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// First 8 hex chars of a hash string, for compact progress output only.
fn short_hash(h: &str) -> String {
    h.chars().take(8).collect()
}

/// Monotonic counter so simultaneous dir creations inside this process can
/// never collide even with identical nanosecond timestamps.
static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Create a unique temp dir under std::env::temp_dir() named with the process
/// id, a nanosecond timestamp and a monotonic counter, so parallel test runs
/// (other processes) and sibling calls (this process) never collide.
fn unique_temp_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "fc6-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir)
        .unwrap_or_else(|e| panic!("fc6: create temp dir {}: {e}", dir.display()));
    dir
}

/// Read a file to a string; on failure return a diagnostic placeholder so the
/// text can still be embedded into assert/panic messages.
fn read_file_to_string(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| format!("<could not read {}: {e}>", path.display()))
}

/// Spawn one vidid-genesis node process.
///
/// `args` is the full CLI argument list. All nodes get TN_TEST_SKIP_GPU=1
/// (test-only switch: target check + GPU recompute skipped), a null stdin and
/// stdout/stderr redirected to `<data>/<tag>-stdout.log` / `-stderr.log` for
/// later assertions. Rust's stdout is line-buffered, so log lines land in the
/// files promptly even though they are regular files.
fn spawn_node(
    exe: &str,
    args: &[String],
    data: &Path,
    tag: &str,
) -> (ChildGuard, PathBuf, PathBuf) {
    let stdout_log = data.join(format!("{tag}-stdout.log"));
    let stderr_log = data.join(format!("{tag}-stderr.log"));
    let out_f =
        File::create(&stdout_log).unwrap_or_else(|e| panic!("fc6: create {tag} stdout log: {e}"));
    let err_f =
        File::create(&stderr_log).unwrap_or_else(|e| panic!("fc6: create {tag} stderr log: {e}"));
    let child = Command::new(exe)
        .args(args)
        .env("TN_TEST_SKIP_GPU", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .unwrap_or_else(|e| panic!("fc6: spawn {tag}: {e}"));
    (ChildGuard { child }, stdout_log, stderr_log)
}

/// Kill-on-drop backstop for spawned nodes: a test panic (failed assert,
/// timeout) must not leave orphaned node processes behind.
struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Kill a node explicitly and reap it (only ever our own spawned children).
fn kill_and_reap(guard: &mut ChildGuard, tag: &str) {
    guard
        .child
        .kill()
        .unwrap_or_else(|e| panic!("fc6: kill {tag}: {e}"));
    guard
        .child
        .wait()
        .unwrap_or_else(|e| panic!("fc6: reap {tag}: {e}"));
}

/// Block until the node RPC at `addr` accepts TCP connections.
/// Readiness signal per the frozen contract, section 8 (200ms interval, 30s cap).
fn wait_rpc_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        if Instant::now() >= deadline {
            panic!(
                "fc6: rpc {addr} not ready within 30s (node may have panicked at startup; \
                 inspect its stdout/stderr log files in the data dir)"
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Block until the RPC port at `addr` stops accepting connections (used after
/// killing follower1 to confirm the OS released the port before respawn).
fn wait_port_closed(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect(addr).is_err() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("fc6: rpc {addr} still accepting 10s after the child was killed");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Block until the file at `path` contains `needle`; returns the full content.
/// Doubles as the stdout log-line assert (panic on timeout embeds the content
/// seen so far). 200ms interval, generous 10s default at call sites.
fn wait_file_contains(path: &Path, needle: &str, cap_secs: u64) -> String {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        if let Ok(content) = fs::read_to_string(path) {
            if content.contains(needle) {
                return content;
            }
        }
        if Instant::now() >= deadline {
            let content = read_file_to_string(path);
            panic!(
                "fc6: file {} did not contain {needle:?} within {cap_secs}s; content:\n{content}",
                path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The ordering's pinned-cert fingerprint, read off its own boot stdout
/// (`tls: gossip plane TLS 1.3 fingerprint=<sha16> ...`). Mainnet identity:
/// a follower's gossip dial is fail-closed without `--pin`, so every peer
/// spawn below carries this pin.
fn ordering_pin(stdout_path: &PathBuf, stderr_path: &PathBuf) -> String {
    let line = common::wait_listening_port(
        stdout_path,
        "tls: gossip plane TLS 1.3 fingerprint=",
        stderr_path,
    );
    line.split_whitespace()
        .next()
        .expect("fingerprint token on the tls boot line")
        .to_string()
}

/// One JSON-line RPC round trip over the node's TLS-only rpc face (mainnet
/// identity): pinned TLS 1.3 dial via the registered data dir, send
/// `<body>\n`, read one line back, parse as JSON. Errors are returned (not
/// panicked) so poll loops can retry transient failures; strict call sites
/// panic with context. TLS has no half-close, so there is no plaintext
/// shutdown/drain dance — the node closes when the stream drops.
fn rpc_call(addr: &str, body: &str) -> Result<Value, String> {
    let mut stream =
        common::node_tls::dial(addr).map_err(|e| format!("rpc connect {addr}: {e}"))?;
    // 30s (the node's own CONN_READ_TIMEOUT): on the TLS gossip plane a hit's
    // synchronous fan write serializes against the per-connection reader loop
    // holding the shared session mutex (each follower wakes it at the 10s TIP
    // cadence) — two followers can legitimately delay one hit answer ~20s,
    // which the plaintext try_clone face never contended with.
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| format!("rpc {addr}: set read timeout: {e}"))?;
    stream
        .sock
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| format!("rpc {addr}: set write timeout: {e}"))?;
    stream
        .write_all(body.as_bytes())
        .map_err(|e| format!("rpc {addr}: send: {e}"))?;
    stream
        .write_all(b"\n")
        .map_err(|e| format!("rpc {addr}: send newline: {e}"))?;
    stream.flush().map_err(|e| format!("rpc {addr}: flush: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("rpc {addr}: read: {e}"))?;
    if n == 0 {
        return Err(format!("rpc {addr}: connection closed without a response"));
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("rpc {addr}: decode {line:?}: {e}"))
}

/// Query `{"tip":null}` and return (height, hash-hex) from the response.
///
/// Per the frozen contract, section 3, the response always carries the tip
/// object (an empty chain is height 0 with the 64-zero hash), so a missing or
/// malformed tip is treated as an error rather than silently defaulted. This
/// keeps the poll loops below from ever false-passing on a broken RPC.
fn get_tip(addr: &str) -> Result<(u64, String), String> {
    let resp = rpc_call(addr, "{\"tip\":null}")?;
    let tip = &resp["tip"];
    if !tip.is_object() {
        return Err(format!(
            "rpc {addr}: tip response has no tip object: {resp}"
        ));
    }
    let height = tip["height"]
        .as_u64()
        .ok_or_else(|| format!("rpc {addr}: tip height not u64: {resp}"))?;
    let hash = tip["hash"]
        .as_str()
        .ok_or_else(|| format!("rpc {addr}: tip hash not a string: {resp}"))?
        .to_string();
    Ok((height, hash))
}

/// Poll until every follower RPC tip equals the ordering RPC tip (equal height
/// AND equal hash), 200ms interval, `cap_secs` cap. Returns the common tip.
///
/// Tip-hash equality at equal height proves the whole prefix chain: each block
/// hash covers its prev field, so identical (height, hash) at the tip implies
/// byte-identical lineage back to genesis without comparing history explicitly.
fn wait_tips_equal(
    ordering_rpc: &str,
    follower_rpcs: &[&str],
    cap_secs: u64,
    phase: &str,
) -> (u64, String) {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    let mut last_observed = String::from("(no poll completed)");
    loop {
        if Instant::now() >= deadline {
            panic!(
                "fc6 {phase}: tips did not converge within {cap_secs}s; last observed: {last_observed}"
            );
        }
        let (o_height, o_hash) = match get_tip(ordering_rpc) {
            Ok(t) => t,
            Err(e) => {
                last_observed = format!("ordering rpc error: {e}");
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
        };
        let mut all_equal = true;
        let mut observed = format!("ordering=({}, {})", o_height, short_hash(&o_hash));
        for rpc in follower_rpcs {
            match get_tip(rpc) {
                Ok((f_height, f_hash)) => {
                    observed.push_str(&format!(
                        "  {}=({}, {})",
                        rpc,
                        f_height,
                        short_hash(&f_hash)
                    ));
                    if f_height != o_height || f_hash != o_hash {
                        all_equal = false;
                    }
                }
                Err(e) => {
                    observed.push_str(&format!("  {}=err({})", rpc, e));
                    all_equal = false;
                }
            }
        }
        last_observed = observed;
        if all_equal {
            return (o_height, o_hash);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

// ---------------------------------------------------------------------------
// the test
// ---------------------------------------------------------------------------

#[test]
fn fc6_replica_consistency_and_restart() {
    // Loud, patient arbitration against a concurrent cargo-test invocation
    // running another fleet drill (see common::FleetLock).
    let _fleet = common::FleetLock::acquire("fc6");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    println!("fc6: starting fc6_replica_consistency_and_restart");

    // ---- Phase A, step 1: three unique data dirs --------------------------
    let dir_o = unique_temp_dir("ordering");
    let dir_f1 = unique_temp_dir("follower1");
    let dir_f2 = unique_temp_dir("follower2");
    println!(
        "fc6: data dirs: {} | {} | {}",
        dir_o.display(),
        dir_f1.display(),
        dir_f2.display()
    );

    // ---- Phase A, step 2: reserve ports ------------------------------------
    // Three RPC ports plus the ordering gossip port (four reservations). Each
    // reservation is a HELD listener (common::reserve_port): the kernel cannot
    // re-hand a co-held port and no outside process can take it during the
    // probe→spawn window; every guard drops at the statement immediately
    // before its node's spawn. (The old probe-and-drop free_port documented
    // and accepted the reuse race per the frozen contract, section 8 — the
    // race is closed, the contract note retired with it.)
    let rpc_o_r = common::reserve_port();
    let rpc_f1_r = common::reserve_port();
    let rpc_f2_r = common::reserve_port();
    let gossip_o_r = common::reserve_port();
    let rpc_o = format!("127.0.0.1:{}", rpc_o_r.port());
    let rpc_f1 = format!("127.0.0.1:{}", rpc_f1_r.port());
    let rpc_f2 = format!("127.0.0.1:{}", rpc_f2_r.port());
    let gossip_o = format!("127.0.0.1:{}", gossip_o_r.port());
    println!(
        "fc6: ports: ordering rpc={rpc_o} gossip={gossip_o} | f1 rpc={rpc_f1} | f2 rpc={rpc_f2}"
    );

    // ---- Phase A, step 3: spawn ordering + two followers ------------------
    // Per contract section 1: the ordering node binds its gossip address; each
    // follower dials out to exactly one peer (the ordering gossip address) and
    // binds no gossip port of its own. Blocks reach the followers exclusively
    // as gossip broadcasts from the ordering node.
    let ordering_args: Vec<String> = vec![
        "--mode".into(),
        "ordering".into(),
        "--data".into(),
        dir_o.to_string_lossy().into_owned(),
        "--rpc".into(),
        rpc_o.clone(),
        "--gossip".into(),
        gossip_o.clone(),
    ];
    let mut follower1_args: Vec<String> = vec![
        "--mode".into(),
        "follower".into(),
        "--data".into(),
        dir_f1.to_string_lossy().into_owned(),
        "--rpc".into(),
        rpc_f1.clone(),
        "--peer".into(),
        gossip_o.clone(),
    ];
    let mut follower2_args: Vec<String> = vec![
        "--mode".into(),
        "follower".into(),
        "--data".into(),
        dir_f2.to_string_lossy().into_owned(),
        "--rpc".into(),
        rpc_f2.clone(),
        "--peer".into(),
        gossip_o.clone(),
    ];

    drop(rpc_o_r);
    drop(gossip_o_r);
    let (mut ordering_node, ordering_stdout, _ordering_stderr) =
        spawn_node(exe, &ordering_args, &dir_o, "ordering");
    // the followers' outbound gossip dial is fail-closed without a pin on
    // the mainnet identity — harvest the ordering's fingerprint and pin it
    let pin_o = ordering_pin(&ordering_stdout, &_ordering_stderr);
    let pin_arg = format!("ordering={pin_o}");
    follower1_args.push("--pin".into());
    follower1_args.push(pin_arg.clone());
    follower2_args.push("--pin".into());
    follower2_args.push(pin_arg);
    drop(rpc_f1_r);
    let (mut follower1_node, follower1_stdout, _follower1_stderr) =
        spawn_node(exe, &follower1_args, &dir_f1, "follower1");
    drop(rpc_f2_r);
    let (mut follower2_node, follower2_stdout, _follower2_stderr) =
        spawn_node(exe, &follower2_args, &dir_f2, "follower2");
    // From here on every spawned node is guarded: any panic kills them all.

    // ---- Phase A, step 4: readiness ---------------------------------------
    wait_rpc_ready(&rpc_o);
    wait_rpc_ready(&rpc_f1);
    wait_rpc_ready(&rpc_f2);
    // TLS-only rpc face (mainnet identity): pin each node's data dir under
    // the rpc address the drill dials — the cert lands at boot, before any
    // rpc_call below
    common::node_tls::register(&dir_o, &[&rpc_o]);
    common::node_tls::register(&dir_f1, &[&rpc_f1]);
    common::node_tls::register(&dir_f2, &[&rpc_f2]);
    println!("fc6: all three rpc endpoints ready");

    // ---- Phase A, step 5: startup log lines -------------------------------
    let ordering_log = wait_file_contains(&ordering_stdout, "vidid-genesis v0.3 mode=ordering", 10);
    assert!(
        ordering_log.contains("vidid-genesis v0.3 mode=ordering"),
        "ordering startup line missing"
    );
    let f1_log = wait_file_contains(&follower1_stdout, "vidid-genesis v0.3 mode=follower", 10);
    assert!(
        f1_log.contains("vidid-genesis v0.3 mode=follower"),
        "follower1 startup line missing"
    );
    let f2_log = wait_file_contains(&follower2_stdout, "vidid-genesis v0.3 mode=follower", 10);
    assert!(
        f2_log.contains("vidid-genesis v0.3 mode=follower"),
        "follower2 startup line missing"
    );
    println!("fc6: startup lines verified (1 ordering, 2 followers)");

    // ---- Phase A, step 6: build and submit three empty blocks -------------
    // Fixed 33-byte miner address (address v2 binary: version byte 0x01, then
    // filler identity bytes; no key material involved).
    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    for b in miner.iter_mut().skip(1) {
        *b = 0xA1;
    }

    let (h0, _hash0) = get_tip(&rpc_o).unwrap_or_else(|e| panic!("fc6: ordering initial tip: {e}"));
    assert_eq!(h0, 0, "ordering chain must start empty");
    // The empty-chain tip hash is deliberately not pinned here (the contract's
    // 64-zero hash vs the genesis-anchor hash is a node-side question); prev is
    // always taken from the live tip RPC, so the test tracks whatever the node
    // pins at height 0.

    for height in 1u64..=3 {
        // Strictly sequential: each block needs the fresh tip as its prev.
        let (tip_height, tip_hash) =
            get_tip(&rpc_o).unwrap_or_else(|e| panic!("fc6: ordering tip before h{height}: {e}"));
        assert_eq!(
            tip_height,
            height - 1,
            "ordering tip must advance one per accepted block"
        );

        let prev_bytes =
            hex_to_bytes(&tip_hash).unwrap_or_else(|e| panic!("fc6: tip hash hex: {e}"));
        assert_eq!(prev_bytes.len(), 32, "tip hash must decode to 32 bytes");
        let mut prev = [0u8; 32];
        prev.copy_from_slice(&prev_bytes);

        // Monotonically increasing unix seconds, within the +600s future-skew
        // allowance; strictly greater than the parent's ts (genesis ts is 0).
        let ts = now_unix() + height;

        let params = AssembleParams {
            height,
            prev,
            ts,
            bits: START_BITS as u8, // heights <= 30 always require START_BITS
            miner,
            state_root: None, // heights 1..3 are not state-root checkpoints
            // the header's fee face follows the same schedule
            // the node's accept path demands (0 in the legacy era); an empty
            // body burns nothing
            base_fee: common::drill_block_base_fee(height),
            fee_burned: 0,
        };
        let body = BodyV03 { service_vouches: vec![],
            txs: Vec::new(),
            seals: Vec::new(),
            vouches: Vec::new(),
            seal_votes: Vec::new(),
        };
        let mut block = assemble_block(&params, &body)
            .unwrap_or_else(|e| panic!("fc6: assemble h{height}: {e}"));
        // honest envelope->seed binding: the node recomputes the seed from the
        // header at acceptance (cheap layer; NOT skipped by TN_TEST_SKIP_GPU),
        // so a zeroed prototype unit would be rejected
        block.header.unit.seed =
            tnet_core::v03::pow_seed_v03(&block.header, block.header.unit.nonce)
                .unwrap_or_else(|e| panic!("fc6: seed h{height}: {e}"));
        let face =
            encode_block_v03(&block).unwrap_or_else(|e| panic!("fc6: encode h{height}: {e}"));
        let hash = block_hash_v03(&block).unwrap_or_else(|e| panic!("fc6: hash h{height}: {e}"));

        let req = format!(r#"{{"hit":{{"face":"{}"}}}}"#, to_hex(&face));
        let resp = rpc_call(&rpc_o, &req).unwrap_or_else(|e| panic!("fc6: hit h{height}: {e}"));
        let hitr = &resp["hitr"];
        assert_eq!(
            hitr["ok"].as_bool(),
            Some(true),
            "fc6: hit h{height} not accepted: {resp}"
        );
        assert_eq!(
            hitr["height"].as_u64(),
            Some(height),
            "fc6: hit h{height} height mismatch: {resp}"
        );
        assert_eq!(
            hitr["hash"].as_str(),
            Some(to_hex(&hash).as_str()),
            "fc6: hit h{height} hash mismatch: {resp}"
        );
        println!(
            "fc6: block h{height} accepted by ordering (hash {})",
            short_hash(&to_hex(&hash))
        );
    }

    // ---- Phase A, step 7: both followers converge to the ordering tip -----
    let (a_height, a_hash) = wait_tips_equal(&rpc_o, &[&rpc_f1, &rpc_f2], 60, "phase A");
    assert_eq!(a_height, 3, "phase A must converge at height 3");
    // Tip-hash equality at equal height proves the entire prefix chain (see
    // wait_tips_equal docs): block hashes cover their prev fields.
    println!(
        "fc6: phase A converged at height {a_height} (tip {})",
        short_hash(&a_hash)
    );

    // ---- Phase B, step 8: kill follower1, confirm its rpc port is gone ----
    kill_and_reap(&mut follower1_node, "follower1");
    wait_port_closed(&rpc_f1);
    println!("fc6: follower1 killed, rpc port {rpc_f1} released");

    // ---- Phase B, step 9: respawn follower1 on the same data dir ----------
    // Same rpc address and same --peer. The follower binds no gossip port, so
    // only the rpc port needs to be free again after the kill. The restart
    // writes a fresh log pair (tag "follower1-restart") and the replay line is
    // asserted on the new stdout file.
    let (mut follower1_reborn, f1_reborn_stdout, _f1_reborn_stderr) =
        spawn_node(exe, &follower1_args, &dir_f1, "follower1-restart");
    wait_rpc_ready(&rpc_f1);

    let reborn_log = wait_file_contains(&f1_reborn_stdout, "genesis ledger replay:", 10);
    let replay_line = reborn_log
        .lines()
        .find(|l| l.contains("genesis ledger replay:"))
        .unwrap_or_else(|| panic!("fc6: replay line missing in:\n{reborn_log}"))
        .to_string();
    // Frozen log format: `genesis ledger replay: <n> blocks ok (tip=<n>)`.
    assert!(
        replay_line.contains(" blocks ok (tip="),
        "fc6: replay line does not match the frozen format: {replay_line}"
    );
    let tip_idx = replay_line
        .find("(tip=")
        .expect("fc6: replay line carries (tip=");
    let digits: String = replay_line[tip_idx + "(tip=".len()..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let replayed_tip: u64 = digits
        .parse()
        .unwrap_or_else(|e| panic!("fc6: replay tip parse from {replay_line:?}: {e}"));
    assert_eq!(replayed_tip, 3, "fc6: follower1 must replay to tip 3");
    println!("fc6: follower1 restarted, ledger replayed to tip {replayed_tip} ({replay_line})");

    // ---- Phase B, step 10: follower1 reconverges with the ordering tip ----
    let (b_height, b_hash) = wait_tips_equal(&rpc_o, &[&rpc_f1], 60, "phase B");
    assert_eq!(b_height, 3, "phase B must reconverge at height 3");
    println!(
        "fc6: phase B converged at height {b_height} (tip {})",
        short_hash(&b_hash)
    );

    // ---- Phase B, step 11: stop the fleet ---------------------------------
    kill_and_reap(&mut ordering_node, "ordering");
    kill_and_reap(&mut follower1_reborn, "follower1-restart");
    kill_and_reap(&mut follower2_node, "follower2");
    println!("fc6: all three nodes stopped; fc6_replica_consistency_and_restart PASSED");
}
