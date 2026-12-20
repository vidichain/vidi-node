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
#[path = "../src/limits.rs"]
mod limits;

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::state_v03::{state_root_v03_at, StateV03};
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
    fn spawn(&mut self, data_dir: &Path, gossip: Option<&str>) -> PathBuf {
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
            // an ordering node without --gossip would
            // bind the hardcoded 127.0.0.1:9212 default, and two coexisting
            // nodes race it — the loser now exits 2 (fail-fast listeners).
            // the no-consumer case rides `:0` directly.
            cmd.arg("--gossip").arg("127.0.0.1:0");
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
/// The RPC face is TLS-only under the mainnet identity, so the dial rides
/// the shared pinned TLS helper (no half-close, no plaintext drain).
fn rpc_raw(addr: &str, request: &str) -> Value {
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc {}: {}", addr, e));
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok();
    stream
        .write_all(request.as_bytes())
        .expect("write rpc request");
    stream.write_all(b"\n").expect("write rpc newline");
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
        body: BodyV03 { service_vouches: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
            seal_votes: vec![],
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

    // rpc rides `:0` and the address is learned off the
    // node's own listening line (the learn IS the readiness); this fleet
    // has no gossip-address consumer, so gossip rides `:0` via None
    let mut src = Kid { node: None };
    let stdout_a = src.spawn(&dir_a, None);
    let addr_a = common::wait_listening_port(
        &stdout_a,
        "node rpc listening on ",
        &dir_a.join("node.err.log"),
    );
    common::node_tls::register(&dir_a, &[&addr_a]);

    // fixed miner identity: version byte + filler, 33B
    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
    let miner_hex = to_hex(&miner);

    // ---- phase 1: mine h=1..=100 via templates (checkpoints at 50 and 100) ----
    let mut prev_hex = genesis_anchor_hex();
    // per-height (index 0 = h=1): faces and header hashes
    let mut faces: Vec<String> = Vec::new();
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    let mut sr50: Option<[u8; 32]> = None;
    let mut sr100: Option<[u8; 32]> = None;
    let mut env_at_50 = String::new();
    for (prev_ts, h) in (1u64..=100u64).enumerate() {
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
        let face = assemble_from_template(&tpl, prev_ts as u64 + 1);
        let hash = submit_hit_ok(&addr_a, &face, h);
        faces.push(face);
        hashes.push(hash);
        prev_hex = to_hex(&hash);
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
    let stdout_b = rep.spawn(&dir_b, None);
    let addr_b = common::wait_listening_port(
        &stdout_b,
        "node rpc listening on ",
        &dir_b.join("node.err.log"),
    );
    common::node_tls::register(&dir_b, &[&addr_b]);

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

    // ---- scripted sequence: a hostile apply AFTER the install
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

    // restart: the durable marker re-verifies and restores the state —
    // a fresh `:0` port, learned anew
    rep.kill();
    let stdout_b2 = rep.spawn(&dir_b, None);
    let addr_b = common::wait_listening_port(
        &stdout_b2,
        "node rpc listening on ",
        &dir_b.join("node.err.log"),
    );
    common::node_tls::register(&dir_b, &[&addr_b]);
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
        state_root_v03_at(&st, 100),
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
    // Audit regressions, through the REAL rpc face:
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

    // rpc rides `:0` and the address is learned off the
    // node's own listening line; no gossip-address consumer, gossip None
    let mut src = Kid { node: None };
    let stdout_a = src.spawn(&dir_a, None);
    let addr_a = common::wait_listening_port(
        &stdout_a,
        "node rpc listening on ",
        &dir_a.join("node.err.log"),
    );
    common::node_tls::register(&dir_a, &[&addr_a]);

    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
    let miner_hex = to_hex(&miner);
    for (prev_ts, h) in (1u64..=50u64).enumerate() {
        let tpl = template_call(&addr_a, &miner_hex);
        let face = assemble_from_template(&tpl, prev_ts as u64 + 1);
        submit_hit_ok(&addr_a, &face, h);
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
        r#"{"snapshot_chunk":{"height":50,"index":0}}"#,
    );
    assert_eq!(c0["snapshot_chunk"]["ok"].as_bool(), Some(true), "chunk 0: {c0}");
    assert_eq!(c0["snapshot_chunk"]["total"].as_u64(), Some(total));
    let chunk_hex = c0["snapshot_chunk"]["chunk"].as_str().expect("chunk").to_string();

    let mut rep = Kid { node: None };
    let stdout_b = rep.spawn(&dir_b, None);
    let addr_b = common::wait_listening_port(
        &stdout_b,
        "node rpc listening on ",
        &dir_b.join("node.err.log"),
    );
    common::node_tls::register(&dir_b, &[&addr_b]);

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

// ---------------- the rest of the synthetic-state matrix ----------------
//
// These tests need a MULTI-CHUNK transfer, which the honest testnet state
// (a few KB) cannot produce — the synthetic-state technique instead:
// build a fully valid VSNAP1 envelope over a synthetic state test-side and
// feed it through the real put/commit/apply faces. The staging faces accept
// any self-consistent binding by design (the trust boundary is the header
// chain, not the staging area), and decode re-verifies everything at commit,
// so a synthetic envelope exercises the real path end to end.

/// A synthetic state big enough for a ≥3-chunk transfer (4,000 addresses ≈
/// ~590 KiB payload → 3 chunks at the ratified 256 KiB size) — the I3/I4
/// scenarios need a MIDDLE chunk to be missing.
fn synthetic_big_state(addrs: usize) -> StateV03 {
    let mut st = StateV03::default();
    for i in 0..addrs {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = (i >> 16) as u8;
        a[2] = (i >> 8) as u8;
        a[3] = i as u8;
        st.balances.insert(a, 1_000 + i as u64);
        st.nonces.insert(a, (i % 7) as u64);
    }
    st
}

/// A synthetic checkpoint anchor for the commit/apply faces: an empty-body
/// carrier block assembled over the given root (the faces cross-check the
/// readable triple against the face itself — self-consistent by
/// construction, exactly as hostile-or-honest servers may present).
fn synthetic_anchor(height: u64, root: [u8; 32]) -> Value {
    let params = AssembleParams {
        height,
        prev: [0u8; 32],
        ts: 1_700_000_000 + height,
        bits: 4,
        miner: [1u8; 33],
        state_root: Some(root),
        base_fee: 0,
        fee_burned: 0,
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
    .expect("synthetic anchor block");
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let face = encode_block_v03(&block).expect("anchor face encode");
    let hash = block_hash_v03(&block).expect("anchor hash");
    serde_json::json!({
        "height": height,
        "hash": to_hex(&hash),
        "ts": block.header.ts,
        "bits": block.header.bits as u64,
        "face": to_hex(&face),
    })
}

/// Shared chunked-transfer material at checkpoint height `height`, over a
/// synthetic state of `addrs` addresses. I1 uses 3,000 (2 chunks, still
/// small enough for the single-shot apply face's 512 KiB envelope cap);
/// the resume tests use 4,000 (≥3 chunks, so a MIDDLE chunk can be missing).
type ChunkMaterial = (Vec<u8>, [u8; 32], Vec<Vec<u8>>, Vec<[u8; 32]>, [u8; 32], Value);
fn chunk_material(height: u64, addrs: usize) -> ChunkMaterial {
    let st = synthetic_big_state(addrs);
    let env = snapshot::encode_snapshot(height, &st, &Default::default(), &[]).expect("encode synthetic envelope");
    // the pinned root rides the height-aware face at the checkpoint height
    // (the face encode_snapshot and the node's apply face derive with —
    // the heightless tip posture turned with the draw pin)
    let root = state_root_v03_at(&st, height);
    let (chunks, manifest) =
        snapshot::chunk_envelope(&env, limits::SNAPSHOT_CHUNK_MAX_BYTES).expect("chunk envelope");
    assert!(
        chunks.len() >= 2,
        "the synthetic state must produce a multi-chunk transfer (got {})",
        chunks.len()
    );
    let croot = snapshot::chunk_root(&manifest, &root, height);
    let anchor = synthetic_anchor(height, root);
    (env, root, chunks, manifest, croot, anchor)
}

fn manifest_json(manifest: &[[u8; 32]]) -> String {
    let arr: Vec<String> = manifest.iter().map(|m| to_hex(m)).collect();
    serde_json::to_string(&arr).expect("manifest json")
}

fn put_request(height: u64, root_hex: &str, croot_hex: &str, index: u64, total: u64, chunk_hex: &str, manifest: Option<&str>) -> String {
    let m = manifest.map(|m| format!(r#","manifest":{m}"#)).unwrap_or_default();
    format!(
        r#"{{"snapshot_chunk_put":{{"height":{height},"root":"{root_hex}","chunk_root":"{croot_hex}","index":{index},"total":{total},"chunk":"{chunk_hex}"{m}}}}}"#
    )
}

fn commit_request(height: u64, root_hex: &str, croot_hex: &str, anchor: &Value) -> String {
    format!(
        r#"{{"snapshot_chunk_commit":{{"height":{height},"root":"{root_hex}","chunk_root":"{croot_hex}","anchor":{anchor}}}}}"#
    )
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// I1 (33e matrix): the chunked install and the single-shot apply, fed the
/// SAME envelope on two fresh replicas, must write BYTE-IDENTICAL markers —
/// chunking is transport-only, down to the last byte of the durable record.
#[test]
fn chunked_install_marker_bytes_equal_single_shot() {
    let _lock = common::FleetLock::acquire("chunked_marker_i1");
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let (env, root, chunks, manifest, croot, anchor) = chunk_material(50, 3_000);
    // the single-shot apply face caps envelopes at 512 KiB binary (the 1 MiB
    // hex input cap / 2) — the I1 material must ride BOTH faces
    assert!(
        env.len() <= 512 * 1024,
        "I1 material must fit the single-shot apply face ({} B)",
        env.len()
    );
    let root_hex = to_hex(&root);
    let croot_hex = to_hex(&croot);
    let total = chunks.len() as u64;

    // replica A: the chunked path — every chunk staged, then commit
    // rpc rides `:0`, address learned off the listening line
    let dir_a = std::env::temp_dir().join(format!("chunki1_{uniq}"));
    std::fs::create_dir_all(&dir_a).expect("chunked replica dir");
    let mut a = Kid { node: None };
    let stdout_a = a.spawn(&dir_a, None);
    let addr_a = common::wait_listening_port(
        &stdout_a,
        "node rpc listening on ",
        &dir_a.join("node.err.log"),
    );
    common::node_tls::register(&dir_a, &[&addr_a]);
    let mf = manifest_json(&manifest);
    for (i, c) in chunks.iter().enumerate() {
        let r = rpc_raw(&addr_a, &put_request(50, &root_hex, &croot_hex, i as u64, total, &to_hex(c), if i == 0 { Some(&mf) } else { None }));
        assert_eq!(
            r["snapshot_chunk_put"]["ok"].as_bool(),
            Some(true),
            "chunk {i} put: {r}"
        );
    }
    let r = rpc_raw(&addr_a, &commit_request(50, &root_hex, &croot_hex, &anchor));
    assert_eq!(
        r["snapshot_chunk_commit"]["ok"].as_bool(),
        Some(true),
        "chunked commit: {r}"
    );
    a.kill();

    // replica B: the single-shot path — same envelope, same anchor, one apply
    let dir_b = std::env::temp_dir().join(format!("chunki1ss_{uniq}"));
    std::fs::create_dir_all(&dir_b).expect("single-shot replica dir");
    let mut b = Kid { node: None };
    let stdout_b = b.spawn(&dir_b, None);
    let addr_b = common::wait_listening_port(
        &stdout_b,
        "node rpc listening on ",
        &dir_b.join("node.err.log"),
    );
    common::node_tls::register(&dir_b, &[&addr_b]);
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_apply":{{"envelope":"{}","root":"{root_hex}","anchor":{anchor}}}}}"#,
            to_hex(&env)
        ),
    );
    assert_eq!(
        r["snapshot_apply"]["ok"].as_bool(),
        Some(true),
        "single-shot apply: {r}"
    );
    assert_eq!(r["snapshot_apply"]["height"].as_u64(), Some(50));
    b.kill();

    // THE invariant: byte-identical durable records
    let marker_a = std::fs::read(dir_a.join("snapshot_state.json")).expect("chunked marker");
    let marker_b = std::fs::read(dir_b.join("snapshot_state.json")).expect("apply marker");
    assert_eq!(
        marker_a, marker_b,
        "I1: the chunked install and the single-shot apply must write byte-identical \
         markers (chunking is transport-only)"
    );
    let mv: Value = serde_json::from_slice(&marker_a).expect("marker json");
    assert_eq!(mv["height"].as_u64(), Some(50));
    assert_eq!(mv["root"].as_str(), Some(root_hex.as_str()));
    assert_eq!(
        mv["envelope"].as_str(),
        Some(to_hex(&env).as_str()),
        "the marker carries the full envelope, chunks reassembled byte-exact"
    );
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

/// I2/I3/I4 + resume queries + the one-install gate (33e matrix): a
/// multi-chunk transfer on one replica — missing-chunk commit refuses by
/// name, status tracks the real .part set (exact and multi-match), staging
/// survives a mid-transfer kill and resumes, a tampered part is caught by
/// the manifest hash at commit (and at put), the honest transfer installs,
/// and the one-install gate then refuses put and commit alike.
#[test]
fn chunked_resume_crash_tamper_and_gates() {
    let _lock = common::FleetLock::acquire("chunked_resume_i24");
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("chunkres_{uniq}"));
    std::fs::create_dir_all(&dir).expect("replica dir");
    let (_, root, chunks, manifest, croot, anchor) = chunk_material(50, 4_000);
    assert!(
        chunks.len() >= 3,
        "the resume scenario needs a MIDDLE chunk to be missing (got {})",
        chunks.len()
    );
    let root_hex = to_hex(&root);
    let croot_hex = to_hex(&croot);
    let total = chunks.len() as u64;
    let mf = manifest_json(&manifest);

    // rpc rides `:0`, address learned off the listening line
    let mut rep = Kid { node: None };
    let stdout_r = rep.spawn(&dir, None);
    let addr = common::wait_listening_port(
        &stdout_r,
        "node rpc listening on ",
        &dir.join("node.err.log"),
    );
    common::node_tls::register(&dir, &[&addr]);

    // ---- I3: commit with the MIDDLE chunks missing -> typed refusal ----
    // chunk 0 must come first (it stages the manifest — an index>0 put
    // without it is correctly refused); then the last chunk. The commit
    // must name the missing middle set and write nothing.
    let last = total - 1;
    let r = rpc_raw(
        &addr,
        &put_request(50, &root_hex, &croot_hex, 0, total, &to_hex(&chunks[0]), Some(&mf)),
    );
    assert_eq!(r["snapshot_chunk_put"]["ok"].as_bool(), Some(true), "chunk 0 put: {r}");
    let r = rpc_raw(
        &addr,
        &put_request(50, &root_hex, &croot_hex, last, total, &to_hex(&chunks[last as usize]), None),
    );
    assert_eq!(r["snapshot_chunk_put"]["ok"].as_bool(), Some(true), "last-chunk put: {r}");
    let r = rpc_raw(&addr, &commit_request(50, &root_hex, &croot_hex, &anchor));
    assert_eq!(
        r["snapshot_chunk_commit"]["ok"].as_bool(),
        Some(false),
        "missing-chunk commit must refuse: {r}"
    );
    let err = r["snapshot_chunk_commit"]["err"].as_str().unwrap_or("");
    let expect_missing: Vec<u64> = (1..last).collect();
    assert!(
        err.contains("missing chunk indexes")
            && err.contains(&format!("{expect_missing:?}")),
        "refusal must name the missing middle set {expect_missing:?}: {r}"
    );
    assert!(
        !dir.join("snapshot_state.json").exists(),
        "a refused commit writes no marker"
    );

    // ---- status accuracy + multi-match refusal ----
    // a second staged directory with the same (height, root), a different
    // chunk_root — fresh stamp so the sweep keeps it
    let croot_other = to_hex(&snapshot::chunk_root(&manifest, &root, 51));
    let other_dir = dir
        .join("snapshot_parts")
        .join(format!("50-{root_hex}-{croot_other}"));
    std::fs::create_dir_all(&other_dir).expect("second staging dir");
    std::fs::write(
        other_dir.join("stamp.json"),
        format!("{{\"ts\":{}}}", unix_now()),
    )
    .expect("stamp");
    let r = rpc_raw(
        &addr,
        &format!(r#"{{"snapshot_chunk_status":{{"height":50,"root":"{root_hex}"}}}}"#),
    );
    assert_eq!(
        r["snapshot_chunk_status"]["ok"].as_bool(),
        Some(false),
        "ambiguous (height, root) status must refuse: {r}"
    );
    assert!(
        r["snapshot_chunk_status"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("multiple staged transfers"),
        "multi-match refusal text: {r}"
    );
    // the exact query resolves one transfer and reports the real part set
    let r = rpc_raw(
        &addr,
        &format!(
            r#"{{"snapshot_chunk_status":{{"height":50,"root":"{root_hex}","chunk_root":"{croot_hex}"}}}}"#
        ),
    );
    assert_eq!(r["snapshot_chunk_status"]["ok"].as_bool(), Some(true), "exact status: {r}");
    assert_eq!(r["snapshot_chunk_status"]["total"].as_u64(), Some(total));
    let have: Vec<u64> = r["snapshot_chunk_status"]["have"]
        .as_array()
        .expect("have")
        .iter()
        .map(|v| v.as_u64().expect("have idx"))
        .collect();
    let missing: Vec<u64> = r["snapshot_chunk_status"]["missing"]
        .as_array()
        .expect("missing")
        .iter()
        .map(|v| v.as_u64().expect("missing idx"))
        .collect();
    assert_eq!(have, vec![0, last], "have must mirror the real .part set");
    let middle: Vec<u64> = (1..last).collect();
    assert_eq!(missing, middle, "missing must be the exact complement");

    // ---- I4: kill mid-transfer, restart, resume to success —
    // a fresh `:0` port, learned anew
    rep.kill();
    let stdout_r2 = rep.spawn(&dir, None);
    let addr = common::wait_listening_port(
        &stdout_r2,
        "node rpc listening on ",
        &dir.join("node.err.log"),
    );
    common::node_tls::register(&dir, &[&addr]);
    let r = rpc_raw(
        &addr,
        &format!(
            r#"{{"snapshot_chunk_status":{{"height":50,"root":"{root_hex}","chunk_root":"{croot_hex}"}}}}"#,
        ),
    );
    assert_eq!(
        r["snapshot_chunk_status"]["have"]
            .as_array()
            .expect("have after restart")
            .len(),
        2,
        "staging must survive the restart (fresh stamps): chunk 0 + last"
    );
    assert!(
        !dir.join("snapshot_state.json").exists(),
        "a restart with staged chunks but no marker boots as a fresh replica"
    );
    // resume: stage everything but chunk 0 and chunk 1
    for i in 1..total {
        if i == last {
            continue; // already staged
        }
        let r = rpc_raw(
            &addr,
            &put_request(50, &root_hex, &croot_hex, i, total, &to_hex(&chunks[i as usize]), None),
        );
        assert_eq!(r["snapshot_chunk_put"]["ok"].as_bool(), Some(true), "resume put {i}: {r}");
    }

    // ---- I2: tamper a staged part on disk -> commit catches it by index ----
    let part1 = dir
        .join("snapshot_parts")
        .join(format!("50-{root_hex}-{croot_hex}"))
        .join("1.part");
    let mut bytes = std::fs::read(&part1).expect("part 1");
    let flip = bytes.len() - 1;
    bytes[flip] ^= 0x01;
    std::fs::write(&part1, &bytes).expect("tamper part 1");
    let r = rpc_raw(&addr, &commit_request(50, &root_hex, &croot_hex, &anchor));
    assert_eq!(
        r["snapshot_chunk_commit"]["ok"].as_bool(),
        Some(false),
        "tampered part must refuse at commit: {r}"
    );
    assert!(
        r["snapshot_chunk_commit"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("chunk 1 fails its manifest hash"),
        "tamper refusal names the index: {r}"
    );
    assert!(!dir.join("snapshot_state.json").exists(), "tamper commit writes no marker");
    // the put face also catches tampered bytes on the way in
    let mut bad = chunks[0].clone();
    let n = bad.len() - 1;
    bad[n] ^= 0x01;
    let r = rpc_raw(
        &addr,
        &put_request(50, &root_hex, &croot_hex, 0, total, &to_hex(&bad), Some(&mf)),
    );
    assert_eq!(
        r["snapshot_chunk_put"]["ok"].as_bool(),
        Some(false),
        "tampered put must refuse: {r}"
    );
    assert!(
        r["snapshot_chunk_put"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("fails its manifest hash"),
        "put-time tamper refusal names the manifest hash: {r}"
    );
    // repair: the honest re-put overwrites the tampered part (idempotent)
    let r = rpc_raw(
        &addr,
        &put_request(50, &root_hex, &croot_hex, 1, total, &to_hex(&chunks[1]), None),
    );
    assert_eq!(r["snapshot_chunk_put"]["ok"].as_bool(), Some(true), "repair put 1: {r}");
    // chunk 0 was never successfully staged (tampered request refused) — stage it
    let r = rpc_raw(
        &addr,
        &put_request(50, &root_hex, &croot_hex, 0, total, &to_hex(&chunks[0]), Some(&mf)),
    );
    assert_eq!(r["snapshot_chunk_put"]["ok"].as_bool(), Some(true), "honest put 0: {r}");

    // ---- the complete transfer commits ----
    let r = rpc_raw(&addr, &commit_request(50, &root_hex, &croot_hex, &anchor));
    assert_eq!(
        r["snapshot_chunk_commit"]["ok"].as_bool(),
        Some(true),
        "resumed commit: {r}"
    );
    assert!(dir.join("snapshot_state.json").exists(), "marker after resume");

    // ---- one-install gate: put AND commit both refuse afterwards ----
    let r = rpc_raw(
        &addr,
        &put_request(50, &root_hex, &croot_hex, 0, total, &to_hex(&chunks[0]), Some(&mf)),
    );
    assert_eq!(
        r["snapshot_chunk_put"]["ok"].as_bool(),
        Some(false),
        "put after install must refuse: {r}"
    );
    assert!(
        r["snapshot_chunk_put"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("already installed"),
        "post-install put refusal cites the one-install rule: {r}"
    );
    let r = rpc_raw(&addr, &commit_request(50, &root_hex, &croot_hex, &anchor));
    assert_eq!(
        r["snapshot_chunk_commit"]["ok"].as_bool(),
        Some(false),
        "commit after install must refuse: {r}"
    );
    assert!(
        r["snapshot_chunk_commit"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("already installed"),
        "post-install commit refusal cites the one-install rule: {r}"
    );
    rep.kill();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Quota and TTL hygiene (33e matrix I8): an over-quota put clears the
/// staging area and refuses typed; expired directories are swept; fresh
/// ones survive; an in-flight transfer's stamp is refreshed by its puts.
#[test]
fn chunked_quota_and_ttl_hygiene() {
    let _lock = common::FleetLock::acquire("chunked_quota_ttl");
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("chunkq_{uniq}"));
    std::fs::create_dir_all(&dir).expect("replica dir");
    // rpc rides `:0`, address learned off the listening line
    let mut rep = Kid { node: None };
    let stdout_q = rep.spawn(&dir, None);
    let addr = common::wait_listening_port(
        &stdout_q,
        "node rpc listening on ",
        &dir.join("node.err.log"),
    );
    common::node_tls::register(&dir, &[&addr]);

    let root_hex = "ab".repeat(32);
    let croot_hex = "cd".repeat(32);

    // ---- over-quota: junk up to the cap, then any put clears + refuses ----
    let junk = dir.join("snapshot_parts").join("junkdir");
    std::fs::create_dir_all(&junk).expect("junk dir");
    // a fresh stamp: the sweep must leave the junk alone so the QUOTA fires
    // (a stampless directory is crash residue and is swept before the check)
    std::fs::write(junk.join("stamp.json"), format!("{{\"ts\":{}}}", unix_now())).expect("stamp");
    let file_bytes = 13 * 1024 * 1024usize; // 11 x 13 MiB = 143 MiB > 128 MiB cap
    let buf = vec![0u8; file_bytes];
    for i in 0..11 {
        std::fs::write(junk.join(format!("{i}.bin")), &buf).expect("junk file");
    }
    let r = rpc_raw(
        &addr,
        &put_request(50, &root_hex, &croot_hex, 1, 2, "aa", None),
    );
    assert_eq!(
        r["snapshot_chunk_put"]["ok"].as_bool(),
        Some(false),
        "over-quota put must refuse: {r}"
    );
    assert!(
        r["snapshot_chunk_put"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("staging quota exceeded"),
        "quota refusal text: {r}"
    );
    assert!(
        !dir.join("snapshot_parts").exists() || {
            std::fs::read_dir(dir.join("snapshot_parts"))
                .map(|mut it| it.next().is_none())
                .unwrap_or(true)
        },
        "an over-quota refusal clears the staging area"
    );

    // ---- TTL: an expired directory is swept, a fresh one survives ----
    let stale = dir.join("snapshot_parts").join("50-x-expired");
    std::fs::create_dir_all(&stale).expect("stale dir");
    std::fs::write(
        stale.join("stamp.json"),
        format!("{{\"ts\":{}}}", unix_now().saturating_sub(2 * limits::SNAPSHOT_PARTS_TTL_SECS)),
    )
    .expect("stale stamp");
    let fresh = dir.join("snapshot_parts").join("50-y-fresh");
    std::fs::create_dir_all(&fresh).expect("fresh dir");
    std::fs::write(fresh.join("stamp.json"), format!("{{\"ts\":{}}}", unix_now())).expect("fresh stamp");
    let r = rpc_raw(
        &addr,
        &format!(r#"{{"snapshot_chunk_status":{{"height":50,"root":"nope{}","chunk_root":"{}"}}}}"#, "0".repeat(64 - 4), "ff".repeat(32)),
    );
    assert_eq!(
        r["snapshot_chunk_status"]["exists"].as_bool(),
        Some(false),
        "status on an unknown transfer: {r}"
    );
    assert!(!stale.exists(), "expired directory must be swept");
    assert!(fresh.exists(), "fresh directory must survive the sweep");

    // ---- stamp refresh: a staged transfer's put bumps its stamp forward ----
    // hand-stage a valid transfer: the manifest entries are the REAL chunk
    // hashes, the binding is recomputed from them, and the stamp is
    // back-dated but still fresh (TTL 24h)
    let c0 = vec![1u8; 32];
    let c1 = vec![2u8; 32];
    let m0 = sha256_of(&c0);
    let m1 = sha256_of(&c1);
    let mf_arr = [m0, m1];
    let real_root = [9u8; 32];
    let real_croot = snapshot::chunk_root(&mf_arr, &real_root, 50);
    let tdir_name = format!("50-{}-{}", to_hex(&real_root), to_hex(&real_croot));
    let tdir = dir.join("snapshot_parts").join(&tdir_name);
    std::fs::create_dir_all(&tdir).expect("staged dir");
    let mv = serde_json::json!({
        "total": 2,
        "chunk_root": to_hex(&real_croot),
        "manifest": mf_arr.iter().map(|m| to_hex(m)).collect::<Vec<_>>(),
    });
    std::fs::write(tdir.join("manifest.json"), mv.to_string()).expect("manifest");
    let backdated = unix_now() - 3_600; // fresh (TTL 24h) but visibly old
    std::fs::write(tdir.join("stamp.json"), format!("{{\"ts\":{backdated}}}")).expect("stamp");
    let r = rpc_raw(
        &addr,
        &put_request(50, &to_hex(&real_root), &to_hex(&real_croot), 1, 2, &to_hex(&c1), None),
    );
    assert_eq!(r["snapshot_chunk_put"]["ok"].as_bool(), Some(true), "refresh put: {r}");
    let stamp_raw = std::fs::read_to_string(tdir.join("stamp.json")).expect("stamp after put");
    let stamp_v: Value = serde_json::from_str(&stamp_raw).expect("stamp json");
    let new_ts = stamp_v["ts"].as_u64().expect("ts");
    assert!(
        new_ts > backdated,
        "an index>0 put must refresh the stamp (in-flight transfers are never swept): \
         {backdated} -> {new_ts}"
    );
    rep.kill();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Marker-atomicity drill — REAL processes, not unit mocks:
/// (a) NEGATIVE CONTROL pinning today's behavior: a zero-byte marker at the
///     final path makes boot fail LOUDLY (parse panic) — the node never
///     silently treats garbage as "no marker";
/// (b) an honest install through the atomic writer leaves zero `.tmp`
///     residue, the marker parses across a restart, and a second apply is
///     refused;
/// (c) a hand-placed `snapshot_state.tmp` (crash residue) is swept at boot
///     and the node boots fresh — residue can never be mistaken for a marker.
#[test]
fn marker_atomicity_drill() {
    let _lock = common::FleetLock::acquire("marker_atomicity_drill");
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();

    // ---- (a) negative control: zero-byte marker → loud boot failure ----
    let dir_a = std::env::temp_dir().join(format!("markerzero_{uniq}"));
    std::fs::create_dir_all(&dir_a).expect("data dir");
    std::fs::write(dir_a.join("snapshot_state.json"), b"").expect("zero-byte marker");
    // this probe ASSERTS a startup failure, so it needs no
    // learned address at all — the reserve section is gone and `--gossip`
    // rides the `:0` literal
    let stderr_path = dir_a.join("probe-stderr.log");
    let stdout_path = dir_a.join("probe-stdout.log");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
    cmd.arg("--mode")
        .arg("ordering")
        .arg("--data")
        .arg(&dir_a)
        .arg("--gossip")
        .arg("127.0.0.1:0")
        .env("TN_TEST_SKIP_GPU", "1")
        .stdout(Stdio::from(std::fs::File::create(&stdout_path).expect("stdout log")))
        .stderr(Stdio::from(std::fs::File::create(&stderr_path).expect("stderr log")));
    let mut probe = cmd.spawn().expect("spawn zero-marker probe");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if probe.try_wait().expect("wait probe").is_some() {
            break;
        }
        if Instant::now() >= deadline {
            probe.kill().expect("kill stuck probe");
            panic!("the zero-byte marker must fail boot within 30s (it never did)");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let code = probe.wait().expect("probe status").code();
    assert_ne!(code, Some(0), "a zero-byte marker must fail boot loudly");
    let err = std::fs::read_to_string(&stderr_path).unwrap_or_default();
    assert!(
        err.contains("snapshot marker parse"),
        "the panic must name the marker parse (fail-closed boot): {err}"
    );
    println!("drill (a): zero-byte marker → boot refused loudly, pinned");
    let _ = std::fs::remove_dir_all(&dir_a);

    // ---- (c)+(b): residue sweep + honest install through the atomic writer ----
    let dir_b = std::env::temp_dir().join(format!("markeratom_{uniq}"));
    std::fs::create_dir_all(&dir_b).expect("data dir");
    // hand-placed crash residue: a torn .tmp from a dead process, no marker
    std::fs::write(dir_b.join("snapshot_state.tmp"), b"torn bytes from a dead process")
        .expect("crash residue");

    // rpc rides `:0`, address learned off the listening line
    let mut rep = Kid { node: None };
    let stdout_m = rep.spawn(&dir_b, None);
    let addr = common::wait_listening_port(
        &stdout_m,
        "node rpc listening on ",
        &dir_b.join("node.err.log"),
    );
    common::node_tls::register(&dir_b, &[&addr]);
    assert!(
        !dir_b.join("snapshot_state.tmp").exists(),
        "boot must sweep the crash residue"
    );
    assert!(
        !dir_b.join("snapshot_state.json").exists(),
        "the sweep must not conjure a marker"
    );

    // honest single-shot install of a small synthetic checkpoint
    let st = synthetic_big_state(10);
    let env = snapshot::encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
    let root = state_root_v03_at(&st, 50);
    let anchor = synthetic_anchor(50, root);
    let apply = rpc_raw(
        &addr,
        &format!(
            r#"{{"snapshot_apply":{{"envelope":"{}","root":"{}","anchor":{}}}}}"#,
            to_hex(&env),
            to_hex(&root),
            anchor
        ),
    );
    assert_eq!(
        apply["snapshot_apply"]["ok"].as_bool(),
        Some(true),
        "honest install through the atomic writer: {apply}"
    );
    assert!(
        !dir_b.join("snapshot_state.tmp").exists(),
        "the atomic write leaves no .tmp residue"
    );
    let marker_bytes = std::fs::read(dir_b.join("snapshot_state.json")).expect("marker");
    serde_json::from_slice::<Value>(&marker_bytes).expect("the installed marker parses");

    // restart: the marker parses at boot (the atomic write is boot-clean) —
    // a fresh `:0` port, learned anew
    rep.kill();
    let stdout_m2 = rep.spawn(&dir_b, None);
    let addr = common::wait_listening_port(
        &stdout_m2,
        "node rpc listening on ",
        &dir_b.join("node.err.log"),
    );
    common::node_tls::register(&dir_b, &[&addr]);
    let acct = rpc_raw(&addr, r#"{"status":null}"#);
    assert!(acct.get("status").is_some(), "boot after the atomic write: {acct}");

    // re-apply refused (one-install gates — the writer's own refuse is
    // defense-in-depth behind them, pinned by the unit test)
    let r = rpc_raw(
        &addr,
        &format!(
            r#"{{"snapshot_apply":{{"envelope":"{}","root":"{}","anchor":{}}}}}"#,
            to_hex(&env),
            to_hex(&root),
            anchor
        ),
    );
    assert_eq!(
        r["snapshot_apply"]["ok"].as_bool(),
        Some(false),
        "second apply must refuse: {r}"
    );
    rep.kill();
    let _ = std::fs::remove_dir_all(&dir_b);
}

fn sha256_of(b: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(b);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}
