// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! D1 snapshot-sync replica drill (module-first, hermetic).
//!
//! Choreography: mine 100 cheap template blocks on a source node (h=50 and
//! h=100 are checkpoints whose templates carry the state_root) -> serve the
//! snapshot at h=50 twice, once live at the checkpoint tip and once from
//! replay after the chain moved on, and require the two envelopes
//! byte-identical -> install the snapshot on a fresh replica node pinned to
//! the checkpoint header root -> the replica re-serves a byte-identical
//! envelope, refuses tampered/wrong-root installs, refuses a second install,
//! refuses block acceptance while fast-synced, and survives a restart from
//! the durable marker -> replay the block tail 51..=100 onto the decoded
//! snapshot state in-process and land on the h=100 header root exactly.
//!
//! The trust boundary is the module's, not the drill's: the replica pins the
//! root it took from a header it accepted; nothing here makes a snapshot
//! more trustworthy than the header chain itself.

mod common;

#[path = "../src/snapshot.rs"]
mod snapshot;

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::state_v03::state_root_v03;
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
    fn spawn(&mut self, data_dir: &Path, rpc: &str, gossip: Option<&str>) {
        let stdout_path = data_dir.join("node.out.log");
        let stderr_path = data_dir.join("node.err.log");
        let out_file = std::fs::File::create(&stdout_path)
            .unwrap_or_else(|e| panic!("create stdout log {:?}: {}", stdout_path, e));
        let err_file = std::fs::File::create(&stderr_path)
            .unwrap_or_else(|e| panic!("create stderr log {:?}: {}", stderr_path, e));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode").arg("ordering").arg("--data").arg(data_dir);
        if let Some(g) = gossip {
            cmd.arg("--gossip").arg(g);
        } else {
            // batch 15 M2 follow-up: an ordering node without --gossip would
            // bind the hardcoded 127.0.0.1:9212 default, and two coexisting
            // nodes race it — the loser now exits 2 (fail-fast listeners).
            // Reserve an ephemeral port per spawn; followers ignore the flag.
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve gossip port");
            let g = format!("127.0.0.1:{}", l.local_addr().expect("gossip addr").port());
            drop(l);
            cmd.arg("--gossip").arg(g);
        }
        cmd.arg("--rpc").arg(rpc);
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn vidid-genesis: {e}"));
        self.node = Some(NodeProc { child });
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
    let stream = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect node rpc: {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok();
    let mut stream = stream;
    stream
        .write_all(request.as_bytes())
        .expect("write rpc request");
    stream.write_all(b"\n").expect("write rpc newline");
    stream.flush().expect("flush rpc request");
    let _ = stream.shutdown(std::net::Shutdown::Write);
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

fn wait_rpc_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("rpc {addr} not ready within 30s");
        }
        std::thread::sleep(Duration::from_millis(200));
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
/// face: template fields verbatim (miner echo included), unit zeroed then
/// seed recomputed (honest envelope binding, accepted under
/// TN_TEST_SKIP_GPU=1).
fn assemble_from_template(tpl: &Value, ts: u64) -> String {
    let height = tpl.get("height").and_then(Value::as_u64).expect("template height");
    let prev = hex32(tpl.get("prev").and_then(Value::as_str).expect("template prev"));
    let bits = tpl.get("bits").and_then(Value::as_u64).expect("template bits") as u8;
    let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    let miner = hex32_miner(tpl.get("miner").and_then(Value::as_str).expect("template miner echo"));
    let params = AssembleParams {
        height,
        prev,
        ts,
        bits,
        miner,
        state_root,
        base_fee: 0,
        fee_burned: 0,
    };
    let mut block = assemble_block(
        &params,
        &BodyV03 {
            txs: vec![],
            seals: vec![],
            vouches: vec![],
        },
    )
    .unwrap_or_else(|e| panic!("assemble template block h{height}: {e}"));
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    to_hex(&encode_block_v03(&block).expect("encode block"))
}

fn hex32_miner(s: &str) -> [u8; 33] {
    let b = tx::hex_to_bytes(s).unwrap_or_else(|e| panic!("bad miner hex: {e}"));
    <[u8; 33]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("miner not 33B"))
}

fn submit_hit(addr: &str, face: &str) -> Value {
    rpc_raw(addr, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#))
}

fn submit_hit_ok(addr: &str, face: &str, height: u64) -> [u8; 32] {
    let hit = submit_hit(addr, face);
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
    // the node's tip at h=0 is the genesis anchor (spec §7.3); derive it the
    // same way the node does instead of pinning a literal
    let block = tnet_core::v03::BlockV03 {
        header: genesis_header(),
        body: BodyV03 {
            txs: vec![],
            seals: vec![],
            vouches: vec![],
        },
    };
    to_hex(&block_hash_v03(&block).expect("genesis anchor"))
}

// ---------------- the drill ----------------

#[test]
fn snapshot_sync_replica_drill() {
    let _lock = common::FleetLock::acquire("snapshot_sync_replica_drill");
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir_a = std::env::temp_dir().join(format!("snapsrc_{uniq}"));
    let dir_b = std::env::temp_dir().join(format!("snaprep_{uniq}"));
    std::fs::create_dir_all(&dir_a).expect("source data dir");
    std::fs::create_dir_all(&dir_b).expect("replica data dir");

    let guard_a = common::reserve_port();
    let guard_g = common::reserve_port();
    let guard_b = common::reserve_port();
    let addr_a = format!("127.0.0.1:{}", guard_a.port());
    let gossip_a = format!("127.0.0.1:{}", guard_g.port());
    let addr_b = format!("127.0.0.1:{}", guard_b.port());

    let mut src = Kid { node: None };
    drop(guard_a);
    drop(guard_g);
    src.spawn(&dir_a, &addr_a, Some(&gossip_a));
    wait_rpc_ready(&addr_a);

    // fixed miner identity: version byte + filler, 33B
    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
    let miner_hex = to_hex(&miner);

    // ---- phase 1: mine h=1..=100 via templates (checkpoints at 50 and 100) ----
    let mut prev_hex = genesis_anchor_hex();
    let mut prev_ts = 0u64;
    // per-height (index 0 = h=1): faces and header hashes
    let mut faces: Vec<String> = Vec::new();
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    let mut sr50: Option<[u8; 32]> = None;
    let mut sr100: Option<[u8; 32]> = None;
    let mut env_at_50 = String::new();
    for h in 1..=100u64 {
        let tpl = template_call(&addr_a, &miner_hex);
        assert_eq!(tpl["height"].as_u64(), Some(h), "template height = tip+1");
        assert_eq!(
            tpl["prev"].as_str(),
            Some(prev_hex.as_str()),
            "template prev must be the tip hash"
        );
        if h % 50 == 0 {
            assert!(
                !tpl["state_root"].is_null(),
                "h={h} is a checkpoint: state_root must be present ({tpl})"
            );
            let sr = hex32(tpl["state_root"].as_str().expect("state_root hex"));
            if h == 50 {
                sr50 = Some(sr);
            } else {
                sr100 = Some(sr);
            }
        } else {
            assert!(
                tpl["state_root"].is_null(),
                "h={h} is no checkpoint: state_root must be null ({tpl})"
            );
            // 31b-a: at a NON-checkpoint tip (rows held, including the h=50
            // checkpoint row) the status pair resolves to the NEAREST
            // checkpoint — height 50, root sr50 — pinned once at h=53.
            if h == 53 {
                let r = rpc_raw(&addr_a, r#"{"status":null}"#);
                assert_eq!(
                    r.pointer("/status/state_root_height")
                        .and_then(Value::as_u64),
                    Some(50),
                    "non-checkpoint tip 53 must name the nearest checkpoint height: {r}"
                );
                assert_eq!(
                    r.pointer("/status/state_root").and_then(Value::as_str),
                    Some(to_hex(&sr50.expect("sr50 captured at h=50")).as_str()),
                    "non-checkpoint tip 53 must carry the nearest checkpoint root: {r}"
                );
            }
        }
        let face = assemble_from_template(&tpl, prev_ts + 1);
        let hash = submit_hit_ok(&addr_a, &face, h);
        faces.push(face);
        hashes.push(hash);
        prev_hex = to_hex(&hash);
        prev_ts += 1;
        if h == 50 {
            // live-path serve at the checkpoint tip
            let resp = rpc_raw(&addr_a, r#"{"snapshot":{"height":50}}"#);
            assert_eq!(
                resp["snapshot"]["ok"].as_bool(),
                Some(true),
                "live serve at tip: {resp}"
            );
            assert_eq!(
                resp["snapshot"]["state_root"].as_str(),
                Some(to_hex(&sr50.expect("checkpoint root")).as_str()),
                "served root must be the checkpoint template's root"
            );
            env_at_50 = resp["snapshot"]["envelope"]
                .as_str()
                .expect("envelope hex")
                .to_string();
        }
    }
    let sr50 = sr50.expect("checkpoint root captured at h=50");
    let sr100 = sr100.expect("checkpoint root captured at h=100");

    // ---- phase 2: replay-path serve at h=50 with tip=100 is byte-identical,
    //      and the live-path serve at the h=100 checkpoint tip carries sr100 ----
    let resp = rpc_raw(&addr_a, r#"{"snapshot":{"height":50}}"#);
    assert_eq!(
        resp["snapshot"]["ok"].as_bool(),
        Some(true),
        "replay serve below tip: {resp}"
    );
    assert_eq!(
        resp["snapshot"]["envelope"].as_str(),
        Some(env_at_50.as_str()),
        "live serve and replay serve must be byte-identical (canonical encoding)"
    );
    let env = env_at_50.clone();
    // D4: the served anchor (checkpoint header facts + carrier face) rides
    // with the envelope — the installer derives the triple from the face and
    // cross-checks, so installs forward the served anchor verbatim.
    let anchor = resp["snapshot"]["anchor"].clone();
    assert_eq!(anchor["height"].as_u64(), Some(50));
    assert!(anchor["face"].as_str().is_some(), "serve must carry the anchor face");
    let resp = rpc_raw(&addr_a, r#"{"snapshot":{"height":100}}"#);
    assert_eq!(
        resp["snapshot"]["ok"].as_bool(),
        Some(true),
        "live serve at the h=100 tip: {resp}"
    );
    assert_eq!(
        resp["snapshot"]["state_root"].as_str(),
        Some(to_hex(&sr100).as_str()),
        "h=100 serve must carry the header root"
    );

    // ---- phase 3: serve refusals on the source ----
    for (h, why) in [
        (99u64, "tip is no checkpoint"),
        (47, "below the first checkpoint"),
        (53, "mid checkpoint window"),
        (101, "beyond the tip"),
    ] {
        let r = rpc_raw(&addr_a, &format!(r#"{{"snapshot":{{"height":{h}}}}}"#));
        assert_eq!(
            r["snapshot"]["ok"].as_bool(),
            Some(false),
            "{why}: height {h} must refuse ({r})"
        );
    }

    // ---- phase 4: replica install + verification matrix ----
    let mut rep = Kid { node: None };
    drop(guard_b);
    rep.spawn(&dir_b, &addr_b, None);
    wait_rpc_ready(&addr_b);

    // a fresh replica serves nothing at h=50 (nothing installed yet)
    let r = rpc_raw(&addr_b, r#"{"snapshot":{"height":50}}"#);
    assert_eq!(
        r["snapshot"]["ok"].as_bool(),
        Some(false),
        "fresh replica must refuse to serve: {r}"
    );

    // 31b-a genesis boundary: a fresh replica (tip 0, no rows) reports the
    // null pair — the keys are always present, values null, never omitted
    let r = rpc_raw(&addr_b, r#"{"status":null}"#);
    assert_eq!(
        r.pointer("/status/state_root"),
        Some(&Value::Null),
        "fresh replica state_root must be null: {r}"
    );
    assert_eq!(
        r.pointer("/status/state_root_height"),
        Some(&Value::Null),
        "fresh replica state_root_height must be null: {r}"
    );

    // tampered envelope refuses (one payload byte flipped)
    let mut env_bytes = tx::hex_to_bytes(&env).expect("envelope hex");
    let flip = env_bytes.len() - 33; // last payload byte, checksum untouched
    env_bytes[flip] ^= 0x01;
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_apply":{{"envelope":"{}","root":"{}","anchor":{}}}}}"#,
            to_hex(&env_bytes),
            to_hex(&sr50),
            anchor
        ),
    );
    assert_eq!(
        r["snapshot_apply"]["ok"].as_bool(),
        Some(false),
        "tampered envelope must refuse: {r}"
    );

    // wrong pinned root refuses
    let mut wrong_root = sr50;
    wrong_root[0] ^= 0xff;
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_apply":{{"envelope":"{env}","root":"{}","anchor":{anchor}}}}}"#,
            to_hex(&wrong_root)
        ),
    );
    assert_eq!(
        r["snapshot_apply"]["ok"].as_bool(),
        Some(false),
        "wrong pinned root must refuse: {r}"
    );

    // the honest install succeeds
    let apply = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_apply":{{"envelope":"{env}","root":"{}","anchor":{anchor}}}}}"#,
            to_hex(&sr50)
        ),
    );
    assert_eq!(
        apply["snapshot_apply"]["ok"].as_bool(),
        Some(true),
        "honest install must succeed: {apply}"
    );
    assert_eq!(apply["snapshot_apply"]["height"].as_u64(), Some(50));

    // 32c (idempotency audit): re-applying the SAME envelope on the now
    // installed replica must be a typed reject — the one-install-per-data-dir
    // guard (marker presence) fires before anything else, so a repeated
    // request can never reinstall or double-write the marker (dispatch rule:
    // the second send is side-effect-free).
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_apply":{{"envelope":"{env}","root":"{}","anchor":{anchor}}}}}"#,
            to_hex(&sr50)
        ),
    );
    assert_eq!(
        r["snapshot_apply"]["ok"].as_bool(),
        Some(false),
        "re-apply on an installed replica must refuse: {r}"
    );
    assert!(
        r["snapshot_apply"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("already installed"),
        "re-apply must cite the one-install guard: {r}"
    );

    // 31b-a honest fast-sync limitation (spec: rows scan only): right after
    // the install the replica holds NO rows — the h=50 checkpoint row is not
    // among them, so the pair is null even though the marker knows the root.
    let r = rpc_raw(&addr_b, r#"{"status":null}"#);
    assert_eq!(
        r.pointer("/status/state_root"),
        Some(&Value::Null),
        "fast-sync replica before tail replay: state_root null (rows scan only): {r}"
    );
    assert_eq!(
        r.pointer("/status/state_root_height"),
        Some(&Value::Null),
        "fast-sync replica before tail replay: state_root_height null: {r}"
    );

    // re-serve: byte-identical to what it installed (canonical cross-process)
    let r = rpc_raw(&addr_b, r#"{"snapshot":{"height":50}}"#);
    assert_eq!(
        r["snapshot"]["envelope"].as_str(),
        Some(env.as_str()),
        "replica re-serve must be byte-identical to the install"
    );

    // a second install refuses
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_apply":{{"envelope":"{env}","root":"{}"}}}}"#,
            to_hex(&sr50)
        ),
    );
    assert_eq!(
        r["snapshot_apply"]["ok"].as_bool(),
        Some(false),
        "double install must refuse: {r}"
    );

    // ---- batch 31a scripted sequence: a hostile apply AFTER the install
    //      must refuse and leave the installed marker byte-identical (the
    //      refusal rides the one-install rule, never a corruption-driven
    //      rewrite), with the original snapshot still served byte-identical
    //      afterwards.
    let marker_b = dir_b.join("snapshot_state.json");
    let marker_before =
        std::fs::read(&marker_b).expect("marker must exist after the install");
    let mut tampered2 = tx::hex_to_bytes(&env).expect("envelope hex");
    let last = tampered2.len() - 1;
    tampered2[last] ^= 0x80;
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_apply":{{"envelope":"{}","root":"{}","anchor":{}}}}}"#,
            to_hex(&tampered2),
            to_hex(&sr50),
            anchor
        ),
    );
    assert_eq!(
        r["snapshot_apply"]["ok"].as_bool(),
        Some(false),
        "hostile apply after install must refuse: {r}"
    );
    let marker_after =
        std::fs::read(&marker_b).expect("marker must survive the hostile apply");
    assert_eq!(
        marker_before, marker_after,
        "a refused apply must not touch the installed marker"
    );
    let r = rpc_raw(&addr_b, r#"{"snapshot":{"height":50}}"#);
    assert_eq!(
        r["snapshot"]["envelope"].as_str(),
        Some(env.as_str()),
        "original snapshot must still be served byte-identical after the hostile apply"
    );

    // block acceptance refuses while fast-synced: the stale h=1 hit would
    // pass every shape check, so the refusal must name the snapshot guard
    let r = submit_hit(&addr_b, &faces[0]);
    assert_eq!(
        r["hitr"]["ok"].as_bool(),
        Some(false),
        "stale hit must refuse on a fast-synced replica: {r}"
    );
    assert!(
        r.to_string().contains("snapshot"),
        "refusal must name the snapshot guard: {r}"
    );

    // account state at h=50 on the replica: 50 blocks of coinbase escrow
    // accrued for the miner before the checkpoint — a concrete, non-trivial
    // readback proving the installed state is the real checkpoint state
    let acct_rep = rpc_raw(&addr_b, &format!(r#"{{"acct":{{"a":"{miner_hex}"}}}}"#));
    assert_eq!(
        acct_rep["acct"]["escrow_entries"].as_u64(),
        Some(50),
        "50 blocks of escrow must be in the snapshot state: {acct_rep}"
    );
    assert!(
        acct_rep["acct"]["escrow"].as_u64().unwrap_or(0) > 0,
        "escrow outstanding must be positive: {acct_rep}"
    );

    // restart: the durable marker re-verifies and restores the state
    rep.kill();
    rep.spawn(&dir_b, &addr_b, None);
    wait_rpc_ready(&addr_b);
    let acct_rep2 = rpc_raw(&addr_b, &format!(r#"{{"acct":{{"a":"{miner_hex}"}}}}"#));
    assert_eq!(
        acct_rep2["acct"], acct_rep["acct"],
        "state must survive a restart from the marker"
    );
    let r = rpc_raw(&addr_b, r#"{"snapshot":{"height":50}}"#);
    assert_eq!(
        r["snapshot"]["envelope"].as_str(),
        Some(env.as_str()),
        "re-serve after restart must be byte-identical"
    );

    // ---- phase 5: tail replay 51..=100 onto the decoded snapshot state,
    //      landing exactly on the h=100 HEADER root (the honest anchor: the
    //      comparison target comes from the block the source accepted, not
    //      from any side channel) ----
    let raw = tx::hex_to_bytes(&env).expect("envelope hex");
    let dec = snapshot::decode_snapshot(&raw, Some(&sr50)).expect("decode pinned snapshot");
    assert_eq!(dec.height, 50);
    let mut st = dec.state;
    for (i, face) in faces[50..].iter().enumerate() {
        let h = 51 + i as u64;
        let block = decode_block_v03(&tx::hex_to_bytes(face).expect("face hex"))
            .unwrap_or_else(|e| panic!("decode tail block h{h}: {e}"));
        assert_eq!(block.header.height, h);
        assert_eq!(
            block.header.prev,
            hashes[h as usize - 2],
            "tail prev must chain onto the snapshot window"
        );
        st.advance_block_v03(
            h,
            block.header.miner,
            &block.body.txs,
            block.header.base_fee,
            &[],
        )
        .unwrap_or_else(|e| panic!("tail advance h{h}: {e}"));
    }
    assert_eq!(
        state_root_v03(&st),
        sr100,
        "snapshot + tail replay must land exactly on the h=100 header root"
    );

    // ---- 31b-a: the SOURCE (tip 100 — a checkpoint, all rows retained)
    //      reports the checkpoint pair: (sr100, 100).
    let r = rpc_raw(&addr_a, r#"{"status":null}"#);
    assert_eq!(
        r.pointer("/status/state_root_height").and_then(Value::as_u64),
        Some(100),
        "source state_root_height must be 100: {r}"
    );
    assert_eq!(
        r.pointer("/status/state_root").and_then(Value::as_str),
        Some(to_hex(&sr100).as_str()),
        "source state_root must be the h=100 root: {r}"
    );
}

#[test]
fn chunked_transfer_audit_regressions() {
    // Batch 34a audit regressions, through the REAL rpc face:
    // P0 — a put with total=0 (or an out-of-range index) is a typed
    //      refusal, never a panic, and the node keeps answering.
    // P1 — an honestly-served envelope staged under a RELABELED height
    //      directory must commit to a typed refusal (the installed height
    //      is the envelope's own, never the directory's), leaving the
    //      marker absent and the staging area intact — and the honest
    //      transfer under its true height still commits afterwards.
    let _lock = common::FleetLock::acquire("chunked_transfer_audit_regressions");
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir_a = std::env::temp_dir().join(format!("chunksrc_{uniq}"));
    let dir_b = std::env::temp_dir().join(format!("chunkrep_{uniq}"));
    std::fs::create_dir_all(&dir_a).expect("source data dir");
    std::fs::create_dir_all(&dir_b).expect("replica data dir");

    let guard_a = common::reserve_port();
    let guard_g = common::reserve_port();
    let guard_b = common::reserve_port();
    let addr_a = format!("127.0.0.1:{}", guard_a.port());
    let gossip_a = format!("127.0.0.1:{}", guard_g.port());
    let addr_b = format!("127.0.0.1:{}", guard_b.port());

    let mut src = Kid { node: None };
    drop(guard_a);
    drop(guard_g);
    src.spawn(&dir_a, &addr_a, Some(&gossip_a));
    wait_rpc_ready(&addr_a);

    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
    let miner_hex = to_hex(&miner);
    let mut prev_hex = genesis_anchor_hex();
    let mut prev_ts = 0u64;
    for h in 1..=50u64 {
        let tpl = template_call(&addr_a, &miner_hex);
        let face = assemble_from_template(&tpl, prev_ts + 1);
        let hash = submit_hit_ok(&addr_a, &face, h);
        prev_hex = to_hex(&hash);
        prev_ts += 1;
    }

    // serve the h=50 checkpoint both ways; the anchor must be identical on
    // both faces (the chunked metadata carries the same face authority)
    let serve = rpc_raw(&addr_a, r#"{"snapshot":{"height":50}}"#);
    assert_eq!(serve["snapshot"]["ok"].as_bool(), Some(true), "serve: {serve}");
    let root = serve["snapshot"]["state_root"].as_str().expect("root").to_string();
    let anchor = serve["snapshot"]["anchor"].clone();
    let meta = rpc_raw(&addr_a, r#"{"snapshot_chunk":{"height":50}}"#);
    assert_eq!(
        meta["snapshot_chunk"]["ok"].as_bool(),
        Some(true),
        "chunk metadata: {meta}"
    );
    let total = meta["snapshot_chunk"]["total"].as_u64().expect("total");
    let croot50 = meta["snapshot_chunk"]["chunk_root"]
        .as_str()
        .expect("chunk_root")
        .to_string();
    assert_eq!(meta["snapshot_chunk"]["anchor"], anchor, "anchor identical on both faces");
    let mf: Vec<[u8; 32]> = meta["snapshot_chunk"]["manifest"]
        .as_array()
        .expect("manifest")
        .iter()
        .map(|m| hex32(m.as_str().expect("manifest hex")))
        .collect();
    assert_eq!(mf.len() as u64, total);
    let root_bytes = hex32(&root);

    // fetch chunk 0 and stage it honestly under h=50
    let c0 = rpc_raw(
        &addr_a,
        &format!(r#"{{"snapshot_chunk":{{"height":50,"index":0}}}}"#),
    );
    assert_eq!(c0["snapshot_chunk"]["ok"].as_bool(), Some(true), "chunk 0: {c0}");
    assert_eq!(c0["snapshot_chunk"]["total"].as_u64(), Some(total));
    let chunk_hex = c0["snapshot_chunk"]["chunk"].as_str().expect("chunk").to_string();

    let mut rep = Kid { node: None };
    drop(guard_b);
    rep.spawn(&dir_b, &addr_b, None);
    wait_rpc_ready(&addr_b);

    // ---- P0 probe: total=0 is a typed refusal, not a panic ----
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_chunk_put":{{"height":50,"root":"{root}","chunk_root":"{croot50}","index":0,"total":0,"chunk":"aa","manifest":[]}}}}"#
        ),
    );
    assert_eq!(
        r["snapshot_chunk_put"]["ok"].as_bool(),
        Some(false),
        "total=0 put must refuse: {r}"
    );
    assert!(
        r["snapshot_chunk_put"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("outside 1..="),
        "total=0 refusal must cite the bounds: {r}"
    );
    // ...and an out-of-range index on the same shared path
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_chunk_put":{{"height":50,"root":"{root}","chunk_root":"{croot50}","index":9,"total":1,"chunk":"aa"}}}}"#
        ),
    );
    assert_eq!(
        r["snapshot_chunk_put"]["ok"].as_bool(),
        Some(false),
        "index>=total put must refuse: {r}"
    );
    assert!(
        r["snapshot_chunk_put"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("out of range"),
        "index refusal must cite the range: {r}"
    );
    // the node is still alive and no staging junk was created
    let r = rpc_raw(&addr_b, r#"{"status":null}"#);
    assert!(r.get("status").is_some(), "node must survive the refusals: {r}");
    assert!(
        !dir_b.join("snapshot_parts").exists(),
        "refused puts must not create staging directories"
    );

    // ---- honest put under h=50 ----
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_chunk_put":{{"height":50,"root":"{root}","chunk_root":"{croot50}","index":0,"total":{total},"chunk":"{chunk_hex}","manifest":{}}}}}"#,
            meta["snapshot_chunk"]["manifest"]
        ),
    );
    assert_eq!(
        r["snapshot_chunk_put"]["ok"].as_bool(),
        Some(true),
        "honest h=50 put must succeed: {r}"
    );

    // ---- P1: relabel the SAME honest envelope under a directory named
    //      h=100. The binding is recomputed honestly for (manifest, root,
    //      100) — the put face accepts it by design (it cannot know which
    //      height is "right"); the COMMIT must refuse it. ----
    let croot100 = to_hex(&snapshot::chunk_root(&mf, &root_bytes, 100));
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_chunk_put":{{"height":100,"root":"{root}","chunk_root":"{croot100}","index":0,"total":{total},"chunk":"{chunk_hex}","manifest":{}}}}}"#,
            meta["snapshot_chunk"]["manifest"]
        ),
    );
    assert_eq!(
        r["snapshot_chunk_put"]["ok"].as_bool(),
        Some(true),
        "self-consistent relabeled put is accepted by the staging face: {r}"
    );
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_chunk_commit":{{"height":100,"root":"{root}","chunk_root":"{croot100}","anchor":{anchor}}}}}"#
        ),
    );
    assert_eq!(
        r["snapshot_chunk_commit"]["ok"].as_bool(),
        Some(false),
        "relabeled commit must refuse: {r}"
    );
    assert!(
        r["snapshot_chunk_commit"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("envelope height"),
        "refusal must name the height mismatch: {r}"
    );
    assert!(
        !dir_b.join("snapshot_state.json").exists(),
        "a refused commit must leave no marker"
    );
    assert!(
        dir_b
            .join("snapshot_parts")
            .join(format!("100-{root}-{croot100}"))
            .is_dir(),
        "the refused transfer's staging area must stay intact"
    );

    // ---- the honest transfer under its true height still commits ----
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_chunk_commit":{{"height":50,"root":"{root}","chunk_root":"{croot50}","anchor":{anchor}}}}}"#
        ),
    );
    assert_eq!(
        r["snapshot_chunk_commit"]["ok"].as_bool(),
        Some(true),
        "honest commit must succeed: {r}"
    );
    assert_eq!(
        r["snapshot_chunk_commit"]["height"].as_u64(),
        Some(50),
        "the installed height is the envelope's own: {r}"
    );
    assert_eq!(
        r["snapshot_chunk_commit"]["state_root"].as_str(),
        Some(root.as_str()),
        "installed root is the served checkpoint root"
    );
    let marker = std::fs::read(dir_b.join("snapshot_state.json")).expect("marker exists");
    let marker_v: Value = serde_json::from_slice(&marker).expect("marker json");
    assert_eq!(marker_v["height"].as_u64(), Some(50), "marker height = envelope height");
    // the honest commit consumed its staging area; the relabeled one is
    // untouched by design (only the committing transfer is cleaned)
    assert!(
        !dir_b
            .join("snapshot_parts")
            .join(format!("50-{root}-{croot50}"))
            .exists(),
        "a successful commit consumes its own staging directory"
    );
    // a second commit refuses (one install per data dir, chunked face too)
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_chunk_commit":{{"height":50,"root":"{root}","chunk_root":"{croot50}","anchor":{anchor}}}}}"#
        ),
    );
    assert_eq!(
        r["snapshot_chunk_commit"]["ok"].as_bool(),
        Some(false),
        "re-commit must refuse after the install: {r}"
    );
}
