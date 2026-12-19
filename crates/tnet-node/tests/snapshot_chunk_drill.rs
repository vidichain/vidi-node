// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! The chunked-snapshot E2E drill over a REAL chain.
//!
//! Choreography: an ordering node mines a real chain to the h=50 checkpoint
//! -> the chunked serve face returns the manifest / transfer anchor of the
//! REAL checkpoint state, anchor-identical to the single-shot face -> a
//! fresh replica stages and commits the real transfer (a
//! wrong-chunk_root first put is refused before anything lands on disk) -> a
//! second replica crashes between staging and commit, restarts, resumes from
//! status and installs the same checkpoint -> the source mines ahead; the
//! fast-synced replica catches the tail up over gossip (tip hash equality,
//! proving the marker's anchor bound the tail correctly) -> with rows now
//! held, the staging gates refuse put AND commit with "chain not empty"
//! (the third one-install gate, exercised on the live face) -> the old
//! single-shot face re-serves the checkpoint byte-identically across both
//! nodes. Timings are printed for the report (measured, not estimated).

mod common;

#[path = "../src/snapshot.rs"]
mod snapshot;

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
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
        data_dir: &std::path::Path,
        gossip: Option<&str>,
        peer: Option<&str>,
        pin: Option<&str>,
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
            // hardcoded default and two coexisting nodes race it.
            // the no-consumer case rides `:0` directly, for
            // both ordering and follower spawns.
            cmd.arg("--gossip").arg("127.0.0.1:0");
        }
        if let Some(p) = peer {
            cmd.arg("--peer").arg(p);
        }
        if let Some(pin) = pin {
            // TLS-only network: a follower dial without a pin is refused
            // fail-closed, so every dialing follower carries its peer pin
            cmd.arg("--pin").arg(pin);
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

/// The sha256[:16] fingerprint of a node's data-dir TLS certificate — the
/// value a follower's `--pin peer=<fp>` must carry to dial it on the
/// TLS-only network.
fn cert_fp(data_dir: &std::path::Path) -> String {
    use sha2::{Digest, Sha256};
    let der = std::fs::read(data_dir.join("tls-cert.der")).expect("read tls-cert.der");
    format!("{:x}", Sha256::digest(&der))[..16].to_string()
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

// ---------------- the drill ----------------

#[test]
fn chunked_snapshot_e2e_drill() {
    let _lock = common::FleetLock::acquire("chunked_snapshot_e2e_drill");
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir_a = fresh_dir("e2esrc", uniq);
    let dir_b = fresh_dir("e2echunk", uniq);
    let dir_c = fresh_dir("e2eresume", uniq);

    // the source rides `:0` on both ports and BOTH addresses
    // are learned off its own listening lines (bind precedes the print — the
    // learn IS the readiness). the gossip address has a real consumer below
    // (the rep_c follower's `--peer`), so it must be learned, not guessed.
    let mut src = Kid { node: None };
    let stdout_a = src.spawn("ordering", &dir_a, Some("127.0.0.1:0"), None, None);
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

    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
    let miner_hex = to_hex(&miner);
    let mut prev_hex = genesis_anchor_hex();
    let mut prev_ts = 0u64;
    for _h in 1..=50u64 {
        let hash = mine_one(&addr_a, &miner_hex, &prev_hex, &mut prev_ts);
        prev_hex = to_hex(&hash);
    }

    // ---- the REAL checkpoint, served by both faces ----
    let serve = rpc_raw(&addr_a, r#"{"snapshot":{"height":50}}"#);
    assert_eq!(serve["snapshot"]["ok"].as_bool(), Some(true), "serve: {serve}");
    let env_hex = serve["snapshot"]["envelope"].as_str().expect("envelope").to_string();
    let root_hex = serve["snapshot"]["state_root"].as_str().expect("root").to_string();
    let anchor = serve["snapshot"]["anchor"].clone();
    let meta = rpc_raw(&addr_a, r#"{"snapshot_chunk":{"height":50}}"#);
    assert_eq!(
        meta["snapshot_chunk"]["ok"].as_bool(),
        Some(true),
        "chunk metadata: {meta}"
    );
    assert_eq!(meta["snapshot_chunk"]["anchor"], anchor, "anchor identical on both faces");
    let total = meta["snapshot_chunk"]["total"].as_u64().expect("total");
    let croot_hex = meta["snapshot_chunk"]["chunk_root"]
        .as_str()
        .expect("chunk_root")
        .to_string();
    let mf = meta["snapshot_chunk"]["manifest"].clone();
    println!(
        "MEASURED real h=50 checkpoint: envelope {} B hex, {} chunk(s), chunk_root {}..",
        env_hex.len(),
        total,
        &croot_hex[..16]
    );
    let chunk0 = rpc_raw(
        &addr_a,
        r#"{"snapshot_chunk":{"height":50,"index":0}}"#,
    );
    assert_eq!(chunk0["snapshot_chunk"]["ok"].as_bool(), Some(true), "chunk 0: {chunk0}");
    let chunk0_hex = chunk0["snapshot_chunk"]["chunk"].as_str().expect("chunk").to_string();

    // ---- replica B: wrong-root probe, then the honest chunked install ----
    // the replica's rpc rides `:0` and is learned off its
    // own listening line; its gossip listener has no consumer (None rides
    // `:0`)
    let mut rep_b = Kid { node: None };
    let stdout_b = rep_b.spawn("ordering", &dir_b, None, None, None);
    let addr_b = common::wait_listening_port(
        &stdout_b,
        "node rpc listening on ",
        &dir_b.join("node.err.log"),
    );
    common::node_tls::register(&dir_b, &[&addr_b]);
    // E2: a manifest bound to the WRONG height is refused on the first put,
    // before anything lands on disk
    let croot_wrong = {
        let mf_bytes: Vec<[u8; 32]> = mf
            .as_array()
            .expect("manifest")
            .iter()
            .map(|m| hex32(m.as_str().expect("mf hex")))
            .collect();
        to_hex(&snapshot::chunk_root(&mf_bytes, &hex32(&root_hex), 100))
    };
    let t0 = Instant::now();
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_chunk_put":{{"height":50,"root":"{root_hex}","chunk_root":"{croot_wrong}","index":0,"total":{total},"chunk":"{chunk0_hex}","manifest":{mf}}}}}"#
        ),
    );
    assert_eq!(
        r["snapshot_chunk_put"]["ok"].as_bool(),
        Some(false),
        "wrong-chunk_root first put must refuse: {r}"
    );
    assert!(
        r["snapshot_chunk_put"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("does not bind to chunk_root"),
        "the wrong-root refusal must cite the binding: {r}"
    );
    assert!(
        !dir_b.join("snapshot_parts").exists(),
        "the refused put must leave no staging directory"
    );
    // the honest install
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_chunk_put":{{"height":50,"root":"{root_hex}","chunk_root":"{croot_hex}","index":0,"total":{total},"chunk":"{chunk0_hex}","manifest":{mf}}}}}"#
        ),
    );
    assert_eq!(r["snapshot_chunk_put"]["ok"].as_bool(), Some(true), "honest put: {r}");
    // swap-root probe: a fully self-consistent anchor triple whose
    // HEADER commits a different state_root must be refused — the envelope
    // root is not what the anchor header promises. Before the fix the anchor
    // header's root was never compared, so this installed.
    let swapped = {
        let mut a = anchor.clone();
        let face_hex = a["face"].as_str().expect("anchor face").to_string();
        let face = tx::hex_to_bytes(&face_hex).expect("anchor face hex");
        let mut carrier = decode_block_v03(&face).expect("anchor face decode");
        assert_eq!(
            carrier.header.state_root,
            Some(hex32(&root_hex)),
            "fixture: the served anchor must already commit the envelope root"
        );
        carrier.header.state_root = Some([0xAAu8; 32]);
        let h = block_hash_v03(&carrier).expect("swapped anchor hash");
        a["hash"] = Value::from(to_hex(&h));
        a["ts"] = Value::from(carrier.header.ts);
        a["bits"] = Value::from(carrier.header.bits as u64);
        a["face"] = Value::from(to_hex(&encode_block_v03(&carrier).expect("swapped face")));
        a
    };
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_chunk_commit":{{"height":50,"root":"{root_hex}","chunk_root":"{croot_hex}","anchor":{swapped}}}}}"#
        ),
    );
    assert_eq!(
        r["snapshot_chunk_commit"]["ok"].as_bool(),
        Some(false),
        "swap-root anchor must refuse: {r}"
    );
    assert!(
        r["snapshot_chunk_commit"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("state_root"),
        "the swap-root refusal must name the root binding: {r}"
    );
    let r = rpc_raw(
        &addr_b,
        &format!(
            r#"{{"snapshot_chunk_commit":{{"height":50,"root":"{root_hex}","chunk_root":"{croot_hex}","anchor":{anchor}}}}}"#
        ),
    );
    assert_eq!(
        r["snapshot_chunk_commit"]["ok"].as_bool(),
        Some(true),
        "chunked install over a real serve: {r}"
    );
    assert_eq!(r["snapshot_chunk_commit"]["height"].as_u64(), Some(50));
    assert_eq!(r["snapshot_chunk_commit"]["state_root"].as_str(), Some(root_hex.as_str()));
    let install_ms = t0.elapsed().as_millis();
    println!("MEASURED chunked install (probe+put+commit) on replica B: {install_ms} ms");
    // I6: the installed replica re-serves the checkpoint byte-identically
    let r = rpc_raw(&addr_b, r#"{"snapshot":{"height":50}}"#);
    assert_eq!(
        r["snapshot"]["envelope"].as_str(),
        Some(env_hex.as_str()),
        "replica B re-serve must be byte-identical to the source serve"
    );
    rep_b.kill();
    let _ = std::fs::remove_dir_all(&dir_b);

    // ---- replica C: crash between staging and commit, resume, install ----
    // each spawn rides `:0` and learns its fresh port anew
    let mut rep_c = Kid { node: None };
    let stdout_c = rep_c.spawn("ordering", &dir_c, None, None, None);
    let addr_c = common::wait_listening_port(
        &stdout_c,
        "node rpc listening on ",
        &dir_c.join("node.err.log"),
    );
    common::node_tls::register(&dir_c, &[&addr_c]);
    let r = rpc_raw(
        &addr_c,
        &format!(
            r#"{{"snapshot_chunk_put":{{"height":50,"root":"{root_hex}","chunk_root":"{croot_hex}","index":0,"total":{total},"chunk":"{chunk0_hex}","manifest":{mf}}}}}"#
        ),
    );
    assert_eq!(r["snapshot_chunk_put"]["ok"].as_bool(), Some(true), "stage before crash: {r}");
    // CRASH: kill mid-transfer (staged, not committed)
    rep_c.kill();
    // restart: boots as a fresh replica (marker absent), staging intact —
    // a fresh `:0` port, learned anew
    let stdout_c2 = rep_c.spawn("ordering", &dir_c, None, None, None);
    let addr_c = common::wait_listening_port(
        &stdout_c2,
        "node rpc listening on ",
        &dir_c.join("node.err.log"),
    );
    common::node_tls::register(&dir_c, &[&addr_c]);
    let r = rpc_raw(
        &addr_c,
        &format!(
            r#"{{"snapshot_chunk_status":{{"height":50,"root":"{root_hex}","chunk_root":"{croot_hex}"}}}}"#
        ),
    );
    assert_eq!(r["snapshot_chunk_status"]["exists"].as_bool(), Some(true), "status after crash: {r}");
    let have: Vec<u64> = r["snapshot_chunk_status"]["have"]
        .as_array()
        .expect("have")
        .iter()
        .map(|v| v.as_u64().expect("idx"))
        .collect();
    assert_eq!(have, vec![0], "the staged chunk must survive the restart: {r}");
    assert!(
        !dir_c.join("snapshot_state.json").exists(),
        "no marker before the resumed commit"
    );
    // resume: commit the surviving transfer
    let t1 = Instant::now();
    let r = rpc_raw(
        &addr_c,
        &format!(
            r#"{{"snapshot_chunk_commit":{{"height":50,"root":"{root_hex}","chunk_root":"{croot_hex}","anchor":{anchor}}}}}"#
        ),
    );
    assert_eq!(
        r["snapshot_chunk_commit"]["ok"].as_bool(),
        Some(true),
        "resumed commit: {r}"
    );
    let resume_ms = t1.elapsed().as_millis();
    println!("MEASURED resume (status+commit) after crash: {resume_ms} ms");

    // ---- the source mines ahead; the fast-synced replica catches up ----
    for _h in 51..=60u64 {
        let hash = mine_one(&addr_a, &miner_hex, &prev_hex, &mut prev_ts);
        prev_hex = to_hex(&hash);
    }
    let (a_tip, a_hash) = tip_of(&addr_a);
    assert_eq!(a_tip, 60, "source tip");
    let t2 = Instant::now();
    rep_c.kill();
    // the follower rides `:0` on rpc (learned anew) and its
    // `--peer` is the source's LEARNED gossip address. On the TLS-only
    // network a dial without a pin is refused fail-closed, so the follower
    // pins the source's data-dir certificate fingerprint.
    let stdout_c3 = rep_c.spawn(
        "follower",
        &dir_c,
        None,
        Some(&gossip_a),
        Some(&format!("peer={}", cert_fp(&dir_a))),
    );
    let addr_c = common::wait_listening_port(
        &stdout_c3,
        "node rpc listening on ",
        &dir_c.join("node.err.log"),
    );
    common::node_tls::register(&dir_c, &[&addr_c]);
    let c_hash = wait_tip(&addr_c, 60, "fast-synced replica tail catch-up");
    let catchup_ms = t2.elapsed().as_millis();
    assert_eq!(
        c_hash, a_hash,
        "the replica's caught-up tip must be the source's tip (same chain, \
         marker anchor bound the tail)"
    );
    println!("MEASURED tail catch-up 50->60 over gossip: {catchup_ms} ms");

    // ---- I5, the third gate: rows held -> put AND commit refuse ----
    let r = rpc_raw(
        &addr_c,
        &format!(
            r#"{{"snapshot_chunk_put":{{"height":50,"root":"{root_hex}","chunk_root":"{croot_hex}","index":0,"total":{total},"chunk":"{chunk0_hex}","manifest":{mf}}}}}"#
        ),
    );
    assert_eq!(
        r["snapshot_chunk_put"]["ok"].as_bool(),
        Some(false),
        "put with rows held must refuse: {r}"
    );
    assert!(
        r["snapshot_chunk_put"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("chain not empty"),
        "the rows gate must be the refusal: {r}"
    );
    let r = rpc_raw(
        &addr_c,
        &format!(
            r#"{{"snapshot_chunk_commit":{{"height":50,"root":"{root_hex}","chunk_root":"{croot_hex}","anchor":{anchor}}}}}"#
        ),
    );
    assert_eq!(
        r["snapshot_chunk_commit"]["ok"].as_bool(),
        Some(false),
        "commit with rows held must refuse: {r}"
    );
    assert!(
        r["snapshot_chunk_commit"]["err"]
            .as_str()
            .unwrap_or("")
            .contains("chain not empty"),
        "the rows gate must be the refusal: {r}"
    );

    rep_c.kill();
    src.kill();
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_c);
}
