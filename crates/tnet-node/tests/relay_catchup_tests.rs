// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! D4 header-first relay wiring drills (hermetic, real processes, real wire).
//!
//! Drill 1 — stalled follower catches up header-first: a follower node holds
//! h=1..=50, the ordering mines ahead, and the follower's batch application
//! runs through the header-first gate (bound at the follower's tip header)
//! before any state moves. Outcome assertions: follower tip reaches the
//! ordering tip (height and hash) through gossip only.
//!
//! Drill 2 — snapshot replica tail replay: a replica installs a checkpoint
//! snapshot (envelope + pinned root + checkpoint header anchor) on an empty
//! chain, survives a restart from the marker, then catches the tail up over
//! gossip through the seeded catch-up path — headers validated by the relay
//! decision core from the pinned anchor, bodies advanced by the ledger
//! replay row, every checkpoint height's state_root asserted against the
//! recomputed state. Cross-process state equality: replica and ordering
//! serve identical snapshot roots at the shared tip. Negative drill: a
//! replica installed with a TAMPERED anchor hash refuses every catch-up
//! window (fail-closed, stays alive, tip never moves) — the anchor is
//! trusted exactly as much as the envelope, and a wrong anchor cannot drag
//! the tail anywhere.
//!
//! Trust boundary: the module's, not the drill's — nothing here makes the
//! snapshot more trustworthy than the checkpoint header chain.

mod common;

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::tx;
use tnet_core::v03::{
    assemble_block, block_hash_v03, decode_block_v03, encode_block_v03, genesis_header,
    pow_seed_v03, AssembleParams, BodyV03,
};

// ---------------- node process handling (kill on every exit path) ----------------

struct NodeProc {
    child: Child,
}

/// Owns the spawned node; Drop kills and reaps it, so a panic mid-test
/// cannot leak a vidid-genesis exe (which would lock the target binary on
/// Windows).
struct Kid {
    node: Option<NodeProc>,
}

impl Kid {
    fn spawn(
        &mut self,
        mode: &str,
        data_dir: &Path,
        gossip: Option<&str>,
        peer: Option<&str>,
    ) -> std::path::PathBuf {
        let stdout_path = data_dir.join("node.out.log");
        let stderr_path = data_dir.join("node.err.log");
        let out_file = std::fs::File::create(&stdout_path)
            .unwrap_or_else(|e| panic!("create stdout log {:?}: {}", stdout_path, e));
        let err_file = std::fs::File::create(&stderr_path)
            .unwrap_or_else(|e| panic!("create stderr log {:?}: {}", stderr_path, e));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode").arg(mode).arg("--data").arg(data_dir);
        if let Some(g) = gossip {
            cmd.arg("--gossip").arg(g);
        } else {
            // a node without --gossip would bind the
            // hardcoded 127.0.0.1:9212 default, and two coexisting nodes race
            // it — the loser now exits 2 (fail-fast listeners).
            // the no-consumer case rides `:0` directly.
            cmd.arg("--gossip").arg("127.0.0.1:0");
        }
        if let Some(p) = peer {
            cmd.arg("--peer").arg(p);
            // mainnet identity: an outbound gossip dial is refused without a
            // pin (fail-closed); the peer's cert lives in its registered dir
            if let Some(fp) = common::node_tls::pin_for(p) {
                cmd.arg("--pin").arg(format!("peer={fp}"));
            }
        }
        // the rpc side always rides `:0` — the caller learns
        // the real address off the node's own listening line (bind precedes
        // the print; the reserve->drop->spawn window is gone by construction)
        cmd.arg("--rpc").arg("127.0.0.1:0");
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn vidid-genesis: {e}"));
        self.node = Some(NodeProc { child });
        stdout_path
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

// ---------------- rpc helpers ----------------

/// One JSON-line rpc call: connect, write one line, read one line back.
fn rpc_raw(addr: &str, request: &str) -> Value {
    // TLS-only RPC face (mainnet identity): pinned TLS 1.3 dial via the
    // registered data dir; no half-close on TLS, so no plaintext drain.
    let mut stream = common::node_tls::dial(addr).unwrap_or_else(|e| panic!("connect node rpc: {e}"));
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok();
    stream
        .write_all(request.as_bytes())
        .expect("write rpc request");
    stream.write_all(b"
").expect("write rpc newline");
    stream.flush().expect("flush rpc request");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("read rpc response for {request}: {e}"));
    let line = line.trim();
    if line.is_empty() {
        panic!("empty rpc response for {request}");
    }
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("bad rpc json for {request}: {e} ({line})"))
}

fn tip_of(addr: &str) -> (u64, String) {
    let v = rpc_raw(addr, r#"{"status":{}}"#);
    let tip = v
        .get("status")
        .and_then(|s| s.get("tip"))
        .cloned()
        .unwrap_or_else(|| panic!("status missing tip"));
    (
        tip.get("height")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("status tip missing height")),
        tip.get("hash")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("status tip missing hash"))
            .to_string(),
    )
}

/// Poll until the node's tip reaches `want_h`; returns the tip hash.
fn wait_tip(addr: &str, want_h: u64, label: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let (h, hash) = tip_of(addr);
        if h >= want_h {
            return hash;
        }
        if Instant::now() >= deadline {
            panic!("{label}: tip stuck at {h}, wanted {want_h} within 90s");
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

// ---------------- hex / template helpers ----------------

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).unwrap_or_else(|e| panic!("bad hex32 {s}: {e}"));
    <[u8; 32]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("hex32 not 32B: {s}"))
}

fn hex32_miner(s: &str) -> [u8; 33] {
    let b = tx::hex_to_bytes(s).unwrap_or_else(|e| panic!("bad miner hex: {e}"));
    <[u8; 33]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("miner not 33B"))
}

fn template_call(addr: &str, miner_hex: &str) -> Value {
    rpc_raw(
        addr,
        &format!(r#"{{"template":{{"miner":"{miner_hex}"}}}}"#),
    )
    .get("template")
    .cloned()
    .unwrap_or_else(|| panic!("template response missing template object"))
}

/// Assemble one empty-body block the way a miner would from the template
/// face (honest envelope binding, accepted under TN_TEST_SKIP_GPU=1).
fn assemble_from_template(tpl: &Value, ts: u64) -> String {
    let height = tpl.get("height").and_then(Value::as_u64).expect("template height");
    let prev = hex32(tpl.get("prev").and_then(Value::as_str).expect("template prev"));
    let bits = tpl.get("bits").and_then(Value::as_u64).expect("template bits") as u8;
    let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    let base_fee = tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0);
    let fee_burned = tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0);
    let miner = hex32_miner(tpl.get("miner").and_then(Value::as_str).expect("template miner echo"));
    let params = AssembleParams {
        height,
        prev,
        ts,
        bits,
        miner,
        state_root,
        base_fee,
        fee_burned,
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
    .unwrap_or_else(|e| panic!("assemble template block h{height}: {e}"));
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    to_hex(&encode_block_v03(&block).expect("encode block"))
}

fn submit_hit_ok(addr: &str, face: &str, height: u64) -> [u8; 32] {
    let hit = rpc_raw(addr, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(
        hit.get("hitr")
            .and_then(|x| x.get("ok"))
            .and_then(Value::as_bool),
        Some(true),
        "h={height}: block built from the template must be accepted (response: {hit})"
    );
    hex32(
        hit.get("hitr")
            .and_then(|x| x.get("hash"))
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("h={height}: hitr missing hash")),
    )
}

fn genesis_anchor_hex() -> String {
    let block = tnet_core::v03::BlockV03 {
        header: genesis_header(),
        body: BodyV03 { service_vouches: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
            seal_votes: vec![],
        },
    };
    to_hex(&block_hash_v03(&block).expect("genesis anchor"))
}

/// Mine one block from the live template; returns the accepted hash.
fn mine_one(addr: &str, miner_hex: &str, prev_hex: &str, prev_ts: &mut u64) -> [u8; 32] {
    let tpl = template_call(addr, miner_hex);
    let ts = tpl
        .get("prev_ts")
        .and_then(Value::as_u64)
        .map(|p| p + 1)
        .unwrap_or_else(|| *prev_ts + 1);
    let height = tpl.get("height").and_then(Value::as_u64).expect("tpl height");
    assert_eq!(
        tpl.get("prev").and_then(Value::as_str),
        Some(prev_hex),
        "h={height}: template prev must be the tip hash"
    );
    let face = assemble_from_template(&tpl, ts);
    let hash = submit_hit_ok(addr, &face, height);
    *prev_ts = ts;
    hash
}

fn fresh_dir(tag: &str, uniq: u128) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("{tag}_{uniq}"));
    std::fs::create_dir_all(&d).expect("temp data dir");
    d
}

// ---------------- drill 1: stalled follower catches up header-first ----------------

#[test]
fn header_first_follower_catchup_drill() {
    let _lock = common::FleetLock::acquire("header_first_follower_catchup_drill");
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir_a = fresh_dir("relayord", uniq);
    let dir_f = fresh_dir("relayfol", uniq);

    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
    let miner_hex = to_hex(&miner);

    // the ordering rides `:0` on both ports and BOTH
    // addresses are learned off its own listening lines (bind precedes the
    // print — the learn IS the readiness); the followers' --peer points at
    // the learned gossip below.
    let mut src = Kid { node: None };
    let stdout_a = src.spawn("ordering", &dir_a, Some("127.0.0.1:0"), None);
    let addr_a = common::wait_listening_port(
        &stdout_a,
        "node rpc listening on ",
        &dir_a.join("node.err.log"),
    );
        common::node_tls::register(&dir_a, &[&addr_a]);
    let gossip_a = common::wait_listening_port(
        &stdout_a,
        "gossip listening on ",
        &dir_a.join("node.err.log"),
    );
        common::node_tls::register(&dir_a, &[&gossip_a]);
    // ordering mines ahead BEFORE the follower exists (the follower is born behind)
    let mut prev_hex = genesis_anchor_hex();
    let mut prev_ts = 0u64;
    for _ in 1..=50u64 {
        let hash = mine_one(&addr_a, &miner_hex, &prev_hex, &mut prev_ts);
        prev_hex = to_hex(&hash);
    }
    assert_eq!(tip_of(&addr_a).0, 50, "ordering at h=50 before the follower joins");

    // follower joins 50 behind: its first sync pull runs genesis-anchored
    // (no trusted header yet — per-block acceptance validates everything),
    // then the header-first gate takes over from its first local tip header.
    // the follower's rpc rides `:0` and is learned; gossip
    // None rides `:0`; each restart relearns its fresh port.
    let mut fol = Kid { node: None };
    let stdout_f = fol.spawn("follower", &dir_f, None, Some(&gossip_a));
    let addr_f = common::wait_listening_port(
        &stdout_f,
        "node rpc listening on ",
        &dir_f.join("node.err.log"),
    );
        common::node_tls::register(&dir_f, &[&addr_f]);
    let f_hash = wait_tip(&addr_f, 50, "follower initial sync");
    let a_hash = tip_of(&addr_a).1;
    assert_eq!(f_hash, a_hash, "follower must land on the ordering tip after initial sync");

    // Segment 1 — clean gate pass: restart the follower so its next sync is a
    // BLKS batch (51..=58: no retarget boundary inside, the schedule carries
    // exactly), which must pass the header-first gate bound at its h=50 tip.
    fol.kill();
    for _ in 51..=58u64 {
        let hash = mine_one(&addr_a, &miner_hex, &prev_hex, &mut prev_ts);
        prev_hex = to_hex(&hash);
    }
    let stdout_f2 = fol.spawn("follower", &dir_f, None, Some(&gossip_a));
    let addr_f = common::wait_listening_port(
        &stdout_f2,
        "node rpc listening on ",
        &dir_f.join("node.err.log"),
    );
        common::node_tls::register(&dir_f, &[&addr_f]);
    let f_hash1 = wait_tip(&addr_f, 58, "gated BLKS batch (clean window)");
    assert_eq!(f_hash1, tip_of(&addr_a).1, "clean window must apply through the gate");

    // Segment 2 — the documented one-epoch blind spot: 59..=70 crosses the
    // retarget boundary at h=61 whose span (30..60) predates the h=50 anchor,
    // so the carried schedule skips the adjustment the real chain made. The
    // gate rejects with BitsMismatch and the prescribed fallback applies —
    // the follower still reaches the ordering tip through full acceptance.
    fol.kill();
    for _ in 59..=70u64 {
        let hash = mine_one(&addr_a, &miner_hex, &prev_hex, &mut prev_ts);
        prev_hex = to_hex(&hash);
    }
    let stdout_f3 = fol.spawn("follower", &dir_f, None, Some(&gossip_a));
    let addr_f = common::wait_listening_port(
        &stdout_f3,
        "node rpc listening on ",
        &dir_f.join("node.err.log"),
    );
        common::node_tls::register(&dir_f, &[&addr_f]);
    let f_hash2 = wait_tip(&addr_f, 70, "blind-spot fallback window");
    assert_eq!(f_hash2, tip_of(&addr_a).1, "fallback window must still reach the ordering tip");
}

// ---------------- drill 2: snapshot replica tail replay over gossip ----------------

#[test]
fn snapshot_replica_tail_replay_drill() {
    let _lock = common::FleetLock::acquire("snapshot_replica_tail_replay_drill");
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir_a = fresh_dir("snaprel_a", uniq);
    let dir_r = fresh_dir("snaprel_r", uniq);
    let dir_bad = fresh_dir("snaprel_bad", uniq);

    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
    let miner_hex = to_hex(&miner);

    // the ordering rides `:0` on both ports and BOTH
    // addresses are learned off its own listening lines; the replicas'
    // --peer points at the learned gossip below.
    let mut src = Kid { node: None };
    let stdout_a = src.spawn("ordering", &dir_a, Some("127.0.0.1:0"), None);
    let addr_a = common::wait_listening_port(
        &stdout_a,
        "node rpc listening on ",
        &dir_a.join("node.err.log"),
    );
        common::node_tls::register(&dir_a, &[&addr_a]);
    let gossip_a = common::wait_listening_port(
        &stdout_a,
        "gossip listening on ",
        &dir_a.join("node.err.log"),
    );
        common::node_tls::register(&dir_a, &[&gossip_a]);
    // ordering mines to the h=50 checkpoint
    let mut prev_hex = genesis_anchor_hex();
    let mut prev_ts = 0u64;
    let mut h50_hash = [0u8; 32];
    for h in 1..=50u64 {
        let hash = mine_one(&addr_a, &miner_hex, &prev_hex, &mut prev_ts);
        prev_hex = to_hex(&hash);
        if h == 50 {
            h50_hash = hash;
        }
    }

    // fetch the snapshot at h=50 WITH the checkpoint header anchor
    let snap = rpc_raw(&addr_a, r#"{"snapshot":{"height":50}}"#);
    let s = snap
        .get("snapshot")
        .cloned()
        .unwrap_or_else(|| panic!("snapshot response missing"));
    assert_eq!(s.get("ok").and_then(Value::as_bool), Some(true), "snapshot serve ok: {s}");
    let envelope = s
        .get("envelope")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("snapshot missing envelope"))
        .to_string();
    let root = s
        .get("state_root")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("snapshot missing state_root"))
        .to_string();
    let anchor = s
        .get("anchor")
        .cloned()
        .unwrap_or_else(|| panic!("snapshot missing anchor object"));
    assert_eq!(anchor.get("height").and_then(Value::as_u64), Some(50));
    assert_eq!(
        anchor.get("hash").and_then(Value::as_str),
        Some(to_hex(&h50_hash).as_str()),
        "served anchor hash must be the real h=50 header hash the test tracked"
    );
    assert!(anchor.get("ts").and_then(Value::as_u64).is_some());
    assert!(anchor.get("bits").and_then(Value::as_u64).is_some());

    // replica installs (empty chain only), then restarts — the marker must
    // re-install the state identically (anchor included)
    let apply_req = format!(
        r#"{{"snapshot_apply":{{"envelope":"{envelope}","root":"{root}","anchor":{anchor}}}}}"#
    );
    let mut rep = Kid { node: None };
    // the replica's rpc rides `:0` and is learned; gossip
    // None rides `:0` (no consumer in the install phase)
    let stdout_r = rep.spawn("ordering", &dir_r, None, None);
    let addr_r = common::wait_listening_port(
        &stdout_r,
        "node rpc listening on ",
        &dir_r.join("node.err.log"),
    );
        common::node_tls::register(&dir_r, &[&addr_r]);
    let applied = rpc_raw(&addr_r, &apply_req);
    assert_eq!(
        applied
            .get("snapshot_apply")
            .and_then(|x| x.get("ok"))
            .and_then(Value::as_bool),
        Some(true),
        "snapshot_apply must succeed on an empty chain: {applied}"
    );
    let resnap = rpc_raw(&addr_r, r#"{"snapshot":{"height":50}}"#);
    assert_eq!(
        resnap.pointer("/snapshot/envelope").and_then(Value::as_str),
        Some(envelope.as_str()),
        "installed replica must re-serve a byte-identical envelope"
    );
    rep.kill();
    // the marker-restart rebinds a fresh `:0` port, learned
    // anew (no external consumer — only this test dials it)
    let stdout_r2 = rep.spawn("ordering", &dir_r, None, None);
    let addr_r = common::wait_listening_port(
        &stdout_r2,
        "node rpc listening on ",
        &dir_r.join("node.err.log"),
    );
        common::node_tls::register(&dir_r, &[&addr_r]);
    let resnap2 = rpc_raw(&addr_r, r#"{"snapshot":{"height":50}}"#);
    assert_eq!(
        resnap2.pointer("/snapshot/envelope").and_then(Value::as_str),
        Some(envelope.as_str()),
        "restart must reinstall from the marker byte-identically (anchor included)"
    );

    // Negative A — tampered anchor TRIPLE (hash field edited, face untouched):
    // the installer derives hash/ts/bits from the face and cross-checks the
    // readable triple, so this refuses AT INSTALL, fail-closed.
    let mut bad_anchor = anchor.clone();
    bad_anchor["hash"] = Value::String("11".repeat(32));
    let bad_req = format!(
        r#"{{"snapshot_apply":{{"envelope":"{envelope}","root":"{root}","anchor":{bad_anchor}}}}}"#
    );
    let mut rep_bad = Kid { node: None };
    // the tampered replica's install phase is rpc-only
    let stdout_bad = rep_bad.spawn("ordering", &dir_bad, None, None);
    let addr_bad = common::wait_listening_port(
        &stdout_bad,
        "node rpc listening on ",
        &dir_bad.join("node.err.log"),
    );
        common::node_tls::register(&dir_bad, &[&addr_bad]);
    let applied_bad = rpc_raw(&addr_bad, &bad_req);
    assert_eq!(
        applied_bad
            .get("snapshot_apply")
            .and_then(|x| x.get("ok"))
            .and_then(Value::as_bool),
        Some(false),
        "tampered anchor triple must refuse at install: {applied_bad}"
    );
    assert!(
        applied_bad
            .pointer("/snapshot_apply/err")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .contains("inconsistent"),
        "refusal must name the cross-check: {applied_bad}"
    );

    // Negative B — SELF-CONSISTENT fake anchor (ts edited inside the face,
    // hash recomputed so the cross-check passes): the install cannot detect
    // it in isolation, so the refusal must come from the tail binding — the
    // fake checkpoint header cannot collect the real tail's first block, the
    // replica stays at tip 0, and the node stays alive.
    let mut carrier = decode_block_v03(
        &tx::hex_to_bytes(anchor.get("face").and_then(Value::as_str).expect("anchor face"))
            .expect("face hex"),
    )
    .expect("anchor face decode");
    carrier.header.ts += 1;
    let fake_face = to_hex(&encode_block_v03(&carrier).expect("fake face encode"));
    let fake_hash = to_hex(&block_hash_v03(&carrier).expect("fake face hash"));
    let mut fake_anchor = anchor.clone();
    fake_anchor["face"] = Value::String(fake_face);
    fake_anchor["hash"] = Value::String(fake_hash);
    fake_anchor["ts"] = Value::from(carrier.header.ts);
    let fake_req = format!(
        r#"{{"snapshot_apply":{{"envelope":"{envelope}","root":"{root}","anchor":{fake_anchor}}}}}"#
    );
    let applied_fake = rpc_raw(&addr_bad, &fake_req);
    assert_eq!(
        applied_fake
            .get("snapshot_apply")
            .and_then(|x| x.get("ok"))
            .and_then(Value::as_bool),
        Some(true),
        "self-consistent fake anchor installs (detection is the tail binding's job): {applied_fake}"
    );
    rep_bad.kill();
    // the follower re-role rides `:0` (learned anew); its
    // --peer is the ordering's LEARNED gossip address
    let stdout_bad2 = rep_bad.spawn("follower", &dir_bad, None, Some(&gossip_a));
    let addr_bad = common::wait_listening_port(
        &stdout_bad2,
        "node rpc listening on ",
        &dir_bad.join("node.err.log"),
    );
        common::node_tls::register(&dir_bad, &[&addr_bad]);

    // both replicas connect as followers; ordering mines the tail 51..=100
    rep.kill();
    let stdout_r3 = rep.spawn("follower", &dir_r, None, Some(&gossip_a));
    let addr_r = common::wait_listening_port(
        &stdout_r3,
        "node rpc listening on ",
        &dir_r.join("node.err.log"),
    );
        common::node_tls::register(&dir_r, &[&addr_r]);

    for _ in 51..=100u64 {
        let hash = mine_one(&addr_a, &miner_hex, &prev_hex, &mut prev_ts);
        prev_hex = to_hex(&hash);
    }

    // good replica: tail replays through the seeded path; h=100 is a
    // checkpoint, so the catch-up asserted the header root against the
    // recomputed state on the way (exit(2) would have killed the node).
    let r_hash = wait_tip(&addr_r, 100, "snapshot replica tail catch-up");
    let a_hash = tip_of(&addr_a).1;
    assert_eq!(r_hash, a_hash, "replica must reach the ordering tip");

    // cross-process state equality at the shared tip
    let rsnap = rpc_raw(&addr_r, r#"{"snapshot":{"height":100}}"#);
    let asnap = rpc_raw(&addr_a, r#"{"snapshot":{"height":100}}"#);
    assert_eq!(
        rsnap.pointer("/snapshot/state_root").and_then(Value::as_str),
        asnap.pointer("/snapshot/state_root").and_then(Value::as_str),
        "replica and ordering must serve identical roots at h=100"
    );
    // post-catch-up honesty: the replica no longer holds pre-snapshot rows,
    // so the snapshot height itself refuses instead of mis-serving the tip state
    let old = rpc_raw(&addr_r, r#"{"snapshot":{"height":50}}"#);
    assert_eq!(
        old.pointer("/snapshot/ok").and_then(Value::as_bool),
        Some(false),
        "post-catch-up serve at the snapshot height must refuse, not mis-serve: {old}"
    );
    let err = old
        .pointer("/snapshot/err")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    assert!(
        err.contains("predates"),
        "refusal must name the held-rows boundary: {err}"
    );

    // live-block continuation: the replica keeps following through the same
    // seeded path (acceptance guard stays on; the tip still moves)
    for _ in 101..=105u64 {
        let hash = mine_one(&addr_a, &miner_hex, &prev_hex, &mut prev_ts);
        prev_hex = to_hex(&hash);
    }
    let r_hash2 = wait_tip(&addr_r, 105, "replica live-block continuation");
    assert_eq!(r_hash2, tip_of(&addr_a).1, "replica must keep following live blocks");

    // tampered replica: tip never moved, node still alive (fail-closed refusal)
    std::thread::sleep(Duration::from_secs(3));
    let (bad_h, _) = tip_of(&addr_bad);
    assert_eq!(
        bad_h, 0,
        "tampered-anchor replica must refuse every catch-up window (tip stays 0)"
    );
    let still = rpc_raw(&addr_bad, r#"{"status":{}}"#);
    assert!(
        still.get("status").is_some(),
        "tampered replica must stay alive and responsive"
    );
}
