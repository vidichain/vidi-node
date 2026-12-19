// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Performance profile drill (numbers only — no optimization in
//! scope; the order is a distribution survey over the fleet
//! lifecycle phases, at chain level, release profile).
//!
//! Run it explicitly, on a quiet machine, in RELEASE (an earlier run's
//! lesson: a dev-profile number is a different, meaningless number):
//!
//! ```text
//! cargo test --release -p tnet-node --test perf_profile_drill -- --ignored --nocapture
//! ```
//!
//! Phases, each timed at the RPC surface of a real hermetic ordering node:
//!   mine        — per-block template+hit round trip, h=1..=60 (60 samples;
//!                 this covers the node's accept path too: decode, roots,
//!                 seals, advance, state_root)
//!   snapshot    — {"snapshot":{"height":50}} serve at the checkpoint tip
//!                 and again from the replay path below a moved tip
//!   apply       — {"snapshot_apply"} on a fresh replica (decode, verify,
//!                 marker write)
//!   catch_up    — follower respawn to BLKS-caught-up tip (51..=60), wall
//!                 from spawn to tip observed (300 ms poll granularity)
//!   boot_replay — ordering kill + respawn on the same data dir: boot to
//!                 rpc-ready and to the pre-kill tip (ledger replay of all
//!                 held blocks)
//! The whole drill repeats 3 times (fresh data dirs) so the tails have some
//! substance; every number is printed as p50/p95/max.

mod common;

use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::keys;
use tnet_core::tx;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, block_hash_v03, pow_seed_v03, AssembleParams, BodyV03,
};

struct NodeProc {
    child: Child,
}

struct Kid {
    node: Option<NodeProc>,
}

impl Kid {
    /// rpc always rides `:0` and the caller learns the real
    /// address off the returned stdout path (bind precedes the print — the
    /// learn IS the readiness); gossip None rides `:0` directly, Some passes
    /// the LEARNED ordering gossip through (it is rep-follow's peer target).
    /// `pin` carries the peer's cert fingerprint (`--pin <host>=<sha16>`) for
    /// follower spawns: the mainnet identity boots the gossip plane TLS-only
    /// and a node refuses to dial an unpinned peer (fail-closed).
    fn spawn(dir: &Path, gossip: Option<&str>, peer: Option<&str>, pin: Option<&str>, tag: &str) -> (Kid, PathBuf) {
        let stdout_path = dir.join(format!("{tag}-stdout.log"));
        let out = std::fs::File::create(&stdout_path).expect("log");
        let err = std::fs::File::create(dir.join(format!("{tag}-stderr.log"))).expect("log");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode")
            .arg(if peer.is_some() { "follower" } else { "ordering" })
            .arg("--data")
            .arg(dir)
            .arg("--rpc")
            .arg("127.0.0.1:0");
        if let Some(g) = gossip {
            cmd.arg("--gossip").arg(g);
        } else {
            // a node without --gossip would bind the
            // hardcoded 127.0.0.1:9212 default, and two coexisting nodes race
            // it (the loser now exits 2, fail-fast listeners).
            // the no-consumer case rides `:0` directly.
            cmd.arg("--gossip").arg("127.0.0.1:0");
        }
        if let Some(p) = peer {
            cmd.arg("--peer").arg(p);
        }
        if let Some(pin) = pin {
            cmd.arg("--pin").arg(pin);
        }
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out));
        cmd.stderr(Stdio::from(err));
        let kid = Kid {
            node: Some(NodeProc {
                child: cmd.spawn().expect("spawn node"),
            }),
        };
        (kid, stdout_path)
    }

    fn kill(&mut self) {
        if let Some(mut n) = self.node.take() {
            let _ = n.child.kill();
            let _ = n.child.wait();
        }
    }
}

impl Drop for Kid {
    fn drop(&mut self) {
        self.kill();
    }
}

fn rpc_raw(addr: &str, request: &str) -> Value {
    // TLS-only rpc face (mainnet identity): pinned TLS 1.3 dial through the
    // registered data dir. TLS has no half-close — no shutdown(Write) and no
    // drain-to-EOF dance; the node closes when the stream drops.
    let mut stream = common::node_tls::dial(addr).expect("connect rpc");
    stream.sock.set_read_timeout(Some(Duration::from_secs(30))).ok();
    stream.write_all(request.as_bytes()).expect("write");
    stream.write_all(b"\n").expect("newline");
    stream.flush().expect("flush");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read");
    serde_json::from_str(line.trim()).expect("json")
}

fn tip_height_opt(addr: &str) -> Option<u64> {
    let mut stream = common::node_tls::dial(addr).ok()?;
    stream.sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.write_all(br#"{"tip":null}"#).ok()?;
    stream.write_all(b"\n").ok()?;
    stream.flush().ok()?;
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    v.pointer("/tip/height")?.as_u64()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).expect("hex");
    <[u8; 32]>::try_from(b.as_slice()).expect("32B")
}

/// sha256[:16] of a node's tls-cert.der — the value a `--pin` consumer pins
/// (the mainnet identity boots the gossip plane TLS-only and a node refuses
/// to dial an unpinned peer, fail-closed).
fn peer_pin_of(dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    let cert = std::fs::read(dir.join("tls-cert.der")).expect("peer tls-cert.der");
    format!("{:x}", Sha256::digest(&cert))[..16].to_string()
}

/// One template -> assemble -> hit cycle; returns the elapsed of the WHOLE
/// round trip (the node side is the accept path: decode, roots, seals,
/// advance, state_root).
fn mine_one(rpc: &str, miner_hex: &str, prev: &mut [u8; 32], prev_ts: &mut u64, h: u64) -> Duration {
    let t0 = Instant::now();
    let tpl = rpc_raw(rpc, &format!(r#"{{"template":{{"miner":"{miner_hex}"}}}}"#))
        .get("template")
        .cloned()
        .expect("template");
    let tprev = hex32(tpl.get("prev").and_then(Value::as_str).expect("prev"));
    let bits = tpl.get("bits").and_then(Value::as_u64).expect("bits") as u8;
    let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    let miner: [u8; 33] = tx::hex_to_bytes(
        tpl.get("miner").and_then(Value::as_str).expect("miner"),
    )
    .expect("hex")
    .try_into()
    .expect("33B");
    let ts = *prev_ts + 1;
    // the template carries the schedule's demand and the
    // header's fee_burned claim — echo both into the assembled header
    let params = AssembleParams {
        height: h,
        prev: tprev,
        ts,
        bits,
        miner,
        state_root,
        base_fee: tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0),
        fee_burned: tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0),
    };
    let mut block = assemble_block(
        &params,
        &BodyV03 { service_vouches: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
            seal_votes: vec![],
        },
    )
    .expect("assemble");
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let hash = block_hash_v03(&block).expect("hash");
    let face = to_hex(&tnet_core::v03::encode_block_v03(&block).expect("face"));
    let hit = rpc_raw(rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(true),
        "h={h} accepted: {hit}"
    );
    *prev = hash;
    *prev_ts = ts;
    t0.elapsed()
}

fn pct(samples: &mut [Duration]) -> (Duration, Duration, Duration) {
    samples.sort();
    let p50 = samples[samples.len() / 2];
    let p95 = samples[(samples.len() as f32 * 0.95).ceil() as usize - 1];
    (p50, p95, samples[samples.len() - 1])
}

fn ms(d: Duration) -> String {
    format!("{:.2}", d.as_secs_f64() * 1000.0)
}

#[test]
#[ignore = "performance profile: run explicitly in release on a quiet machine"]
fn perf_profile_fleet_lifecycle() {
    let _fleet = common::FleetLock::acquire("perf_profile_fleet_lifecycle");
    let seed_m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(61).wrapping_add(13));
    let (m_sk, m_pk) = keys::keypair_from_seed(&seed_m);
    let _ = m_sk;
    let m_addr = addr_bytes_of_pk(&m_pk);
    let miner_hex = to_hex(&m_addr);

    let mut mine_all: Vec<Duration> = Vec::new();
    let mut snap_all: Vec<Duration> = Vec::new();
    let mut apply_all: Vec<Duration> = Vec::new();
    let mut catchup_all: Vec<Duration> = Vec::new();
    let mut boot_all: Vec<Duration> = Vec::new();

    for round in 0..3u32 {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("perfprof_{round}_{}_{}", std::process::id(), uniq));
        std::fs::create_dir_all(&base).expect("tmp");
        let dir_ord = base.join("ordering");
        let dir_rep = base.join("replica");
        std::fs::create_dir_all(&dir_ord).expect("dir");
        std::fs::create_dir_all(&dir_rep).expect("dir");

        // the ordering rides `:0` on both ports and BOTH
        // addresses are learned off its own listening lines (bind precedes
        // the print — the learn IS the readiness); rep-follow's --peer
        // points at the learned gossip below.
        let anchor = tnet_core::v03::genesis_anchor().expect("anchor");
        let mut prev: [u8; 32] = anchor;
        let mut prev_ts: u64 = 0;
        let mut hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();

        let (mut ord, stdout_ord) = Kid::spawn(&dir_ord, Some("127.0.0.1:0"), None, None, "ord");
        let rpc = common::wait_listening_port(
            &stdout_ord,
            "node rpc listening on ",
            &dir_ord.join("ord-stderr.log"),
        );
        let gossip = common::wait_listening_port(
            &stdout_ord,
            "gossip listening on ",
            &dir_ord.join("ord-stderr.log"),
        );
        // TLS-only faces: pin the ordering's data dir under both learned
        // ports (rpc is dialed below; the gossip port is rep-follow's peer
        // target once the follower's uplink dials it)
        common::node_tls::register(&dir_ord, &[&rpc, &gossip]);
        let order_pin = format!("vidi-peer={}", peer_pin_of(&dir_ord));

        // mine h=1..=60, per-block timing
        for h in 1..=60u64 {
            let d = mine_one(&rpc, &miner_hex, &mut prev, &mut prev_ts, h);
            hashes.insert(h, prev);
            mine_all.push(d);
        }

        // snapshot serve at the checkpoint tip
        let t0 = Instant::now();
        let snap = rpc_raw(&rpc, r#"{"snapshot":{"height":50}}"#);
        assert_eq!(snap.pointer("/snapshot/ok").and_then(Value::as_bool), Some(true));
        let envelope = snap.pointer("/snapshot/envelope").and_then(Value::as_str).expect("env").to_string();
        let root50_hex = snap.pointer("/snapshot/state_root").and_then(Value::as_str).expect("root").to_string();
        let anchor50 = snap.pointer("/snapshot/anchor").cloned().expect("anchor");
        snap_all.push(t0.elapsed());

        // replay-serve below a moved tip must stay cheap
        let t0 = Instant::now();
        let snap2 = rpc_raw(&rpc, r#"{"snapshot":{"height":50}}"#);
        assert_eq!(
            snap2.pointer("/snapshot/envelope").and_then(Value::as_str),
            Some(envelope.as_str())
        );
        snap_all.push(t0.elapsed());

        // replica apply
        // the replica's rpc rides `:0` and is learned; its
        // gossip has no consumer and rides `:0` via None
        let (mut rep, stdout_ri) = Kid::spawn(&dir_rep, None, None, None, "rep-install");
        let rpc_r = common::wait_listening_port(
            &stdout_ri,
            "node rpc listening on ",
            &dir_rep.join("rep-install-stderr.log"),
        );
        common::node_tls::register(&dir_rep, &[&rpc_r]);
        let t0 = Instant::now();
        let applied = rpc_raw(
            &rpc_r,
            &format!(
                r#"{{"snapshot_apply":{{"envelope":"{envelope}","root":"{root50_hex}","anchor":{anchor50}}}}}"#
            ),
        );
        assert_eq!(
            applied.pointer("/snapshot_apply/ok").and_then(Value::as_bool),
            Some(true),
            "apply ok: {applied}"
        );
        apply_all.push(t0.elapsed());

        // catch-up: follower respawn, wall from spawn to tip 60
        rep.kill();
        let t0 = Instant::now();
        // second spawn on the same data dir — a fresh `:0`
        // rpc, learned anew; --peer is the ordering's LEARNED gossip and
        // --pin the ordering's cert fingerprint (TLS-only gossip: a node
        // refuses to dial an unpinned peer)
        let (mut rep, stdout_rf) = Kid::spawn(&dir_rep, None, Some(&gossip), Some(&order_pin), "rep-follow");
        let rpc_r = common::wait_listening_port(
            &stdout_rf,
            "node rpc listening on ",
            &dir_rep.join("rep-follow-stderr.log"),
        );
        common::node_tls::register(&dir_rep, &[&rpc_r]);
        let deadline = t0 + Duration::from_secs(60);
        loop {
            if tip_height_opt(&rpc_r).is_some_and(|h| h >= 60) {
                break;
            }
            if Instant::now() >= deadline {
                panic!("catch-up did not reach h=60 in 60s");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        catchup_all.push(t0.elapsed());
        rep.kill();

        // boot replay: ordering kill + respawn on the same dir, to ready + tip
        let (pre_h, _pre_hash) = {
            let v = rpc_raw(&rpc, r#"{"tip":null}"#);
            (
                v.pointer("/tip/height").and_then(Value::as_u64).expect("h"),
                v.pointer("/tip/hash").and_then(Value::as_str).expect("hash").to_string(),
            )
        };
        ord.kill();
        let t0 = Instant::now();
        // the boot-replay restart is the PLAIN class — rep
        // is ALREADY DEAD here (killed after catch-up), so no gossip consumer
        // remains: fresh `:0` on both ports, rpc relearned (learning =
        // readiness), no same-port pin needed
        let (mut ord, stdout_or) = Kid::spawn(&dir_ord, Some("127.0.0.1:0"), None, None, "ord-restart");
        let rpc = common::wait_listening_port(
            &stdout_or,
            "node rpc listening on ",
            &dir_ord.join("ord-restart-stderr.log"),
        );
        // fresh `:0` rpc on the restarted node — relearned and re-registered
        common::node_tls::register(&dir_ord, &[&rpc]);
        loop {
            if tip_height_opt(&rpc).is_some_and(|h| h >= pre_h) {
                break;
            }
            if Instant::now() >= t0 + Duration::from_secs(30) {
                panic!("boot replay did not restore tip {pre_h}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        boot_all.push(t0.elapsed());
        ord.kill();
    }

    println!("\n==== PERF PROFILE (release, hermetic, 3 rounds) ====");
    let (p50, p95, mx) = pct(&mut mine_all);
    println!("mine/accept per block : n={:<3} p50={:>8}ms p95={:>8}ms max={:>8}ms", mine_all.len(), ms(p50), ms(p95), ms(mx));
    let (p50, p95, mx) = pct(&mut snap_all);
    println!("snapshot serve        : n={:<3} p50={:>8}ms p95={:>8}ms max={:>8}ms", snap_all.len(), ms(p50), ms(p95), ms(mx));
    let (p50, p95, mx) = pct(&mut apply_all);
    println!("snapshot apply        : n={:<3} p50={:>8}ms p95={:>8}ms max={:>8}ms", apply_all.len(), ms(p50), ms(p95), ms(mx));
    let (p50, p95, mx) = pct(&mut catchup_all);
    println!("catch-up to tip (wall): n={:<3} p50={:>8}ms p95={:>8}ms max={:>8}ms", catchup_all.len(), ms(p50), ms(p95), ms(mx));
    let (p50, p95, mx) = pct(&mut boot_all);
    println!("boot replay to tip    : n={:<3} p50={:>8}ms p95={:>8}ms max={:>8}ms", boot_all.len(), ms(p50), ms(p95), ms(mx));
    println!("=====================================================");
}
