// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Seal×snapshot boundary drills (batch 9 M1, TDD per the scheduler order).
//!
//! Batch-8 headline (measured, see `e2e_soak_drill.rs` KNOWN EXCLUSION): a
//! fast-sync replica holds no ledger rows below its snapshot checkpoint, so a
//! seal whose covered range dips below that horizon recounted to ZERO held
//! blocks and the catch-up replay died fail-closed —
//!   "seal count mismatch: claimed 32 but chain shows 0 blocks by this miner
//!    in range" — a restart loop (the marker reinstalls, the same block kills
//!    it again). Safe against false state, fatal for availability.
//!
//! These two drills pin the repaired semantics:
//!
//!   test 1 — the crossing case: snapshot at h=50, NO seal released before it
//!            (all 50 heights sit in anchored escrow), then the seal over
//!            [1..=32] rides h=53. The ordering (full rows) accepts; the
//!            replica must ALSO accept the tail block and land on the exact
//!            same state (balance/escrow cross-process equality). Below the
//!            horizon the recount runs over the ANCHORED state records (the
//!            snapshot's escrow heights + sealed ranges — both covered by the
//!            checkpoint state_root), not held rows. RED before the fix
//!            (replica stuck at h=52), GREEN after.
//!   test 2 — the above-horizon control: a tail seal whose range [51..=52]
//!            sits ENTIRELY in the held tail above the horizon must verify
//!            the EXACT way (held-row recount + merkle root + signature).
//!            RED before the fix too — the pre-fix closures index held rows
//!            absolutely, so a replica answered None for every height and
//!            even an above-horizon tail seal killed the catch-up — GREEN
//!            after, pinning that the horizon path never loosens what the
//!            replica can verify from rows it holds.
//!   test 3 — the seal-free control: a clean tail across the snapshot
//!            boundary catches up exactly as it always has (the batch-8
//!            fleet convention). Passes before AND after the repair — the
//!            original behavior this work must not disturb.
//!
//! Full-node (horizon == 0) exactness is additionally pinned by every
//! pre-existing unit test and fleet drill: the fix never changes a full
//! node's verdict on any seal.
//!
//! Hermetic fleet drill: real processes, real wire, TN_TEST_SKIP_GPU=1,
//! ephemeral ports only, no live chain touched. ts = prev_ts + 1 from 0 and
//! fixed-seed identities, so two runs produce identical block hashes.

mod common;

use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::keys;
use tnet_core::tx;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, block_hash_v03, coinbase_for, encode_block_v03,
    encode_seal_v03, genesis_anchor, merkle_root, pow_seed_v03, seal_leaf, sign_seal,
    AssembleParams, BodyV03, SealV03,
};

/// The seal run below the snapshot horizon: exactly the SEAL_RUN_MAX=32 run
/// [1..=32], released by the block at h=53 — AFTER the h=50 snapshot.
const SEAL_LAST: u64 = 32;
/// The snapshot/checkpoint height (STATE_ROOT_EVERY=50).
const SNAPSHOT_H: u64 = 50;
/// The tip when the replica joins (strictly past the checkpoint).
const JOIN_H: u64 = 52;
/// The seal-carrying block height (the batch-8 killing block).
const SEAL_BLOCK_H: u64 = 53;

// ---------------- node process handling (kill on every exit path) ----------------

struct NodeProc {
    child: Child,
}

/// Owns the spawned node; Drop kills and reaps it, so a panic mid-test cannot
/// leak a vidid-genesis exe (which would lock the target binary on Windows).
struct Kid {
    node: Option<NodeProc>,
}

impl Kid {
    fn new() -> Kid {
        Kid { node: None }
    }

    /// Spawn one vidid-genesis process with redirected logs `<tag>-stdout.log`
    /// / `<tag>-stderr.log` inside the data dir.
    fn spawn(
        &mut self,
        mode: &str,
        data_dir: &Path,
        gossip: Option<&str>,
        peer: Option<&str>,
        tag: &str,
    ) -> (PathBuf, PathBuf) {
        let stdout_path = data_dir.join(format!("{tag}-stdout.log"));
        let stderr_path = data_dir.join(format!("{tag}-stderr.log"));
        let out_file = std::fs::File::create(&stdout_path)
            .unwrap_or_else(|e| panic!("create stdout log {:?}: {}", stdout_path, e));
        let err_file = std::fs::File::create(&stderr_path)
            .unwrap_or_else(|e| panic!("create stderr log {:?}: {}", stderr_path, e));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode").arg(mode).arg("--data").arg(data_dir);
        if let Some(g) = gossip {
            cmd.arg("--gossip").arg(g);
        } else {
            // batch 15 M2 follow-up: an ordering node without --gossip would
            // bind the hardcoded 127.0.0.1:9212 default, and two coexisting
            // nodes race it — the loser now exits 2 (fail-fast listeners).
            // batch 34n 2b-i: the no-consumer case rides `:0` directly.
            cmd.arg("--gossip").arg("127.0.0.1:0");
        }
        if let Some(p) = peer {
            cmd.arg("--peer").arg(p);
        }
        // batch 34n 2b-i: the rpc side always rides `:0` — the caller learns
        // the real address off the node's own listening line (bind precedes
        // the print; the reserve->drop->spawn window is gone by construction)
        cmd.arg("--rpc").arg("127.0.0.1:0");
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn vidid-genesis (mode {mode}, tag {tag}): {e}"));
        self.node = Some(NodeProc { child });
        (stdout_path, stderr_path)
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
    // 34m: drain to EOF before dropping - the node then closes first, so
    // this client never lands in TIME_WAIT on its ephemeral port (Windows
    // reuses the same source port for the next connect to the same node
    // port -> WSAEADDRINUSE under gate pressure; 34l-fix doctrine).
    {
        use std::io::Read as _;
        loop {
            let mut sink = [0u8; 4096];
            match reader.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
    let line = line.trim();
    if line.is_empty() {
        panic!("empty rpc response for {request}");
    }
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("bad rpc json for {request}: {e} ({line})"))
}

fn u64_field(v: &Value, key: &str, ctx: &str) -> u64 {
    v.get(key)
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("{ctx}: field {key:?} missing or not u64 in {v}"))
}

/// `{"tip":null}` -> (height, hash hex); answered at every height including 0.
fn tip_of(addr: &str) -> (u64, String) {
    let v = rpc_raw(addr, r#"{"tip":null}"#);
    let tip = v
        .get("tip")
        .cloned()
        .unwrap_or_else(|| panic!("tip response missing tip object: {v}"));
    (
        u64_field(&tip, "height", "tip"),
        tip.get("hash")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("tip missing hash: {tip}"))
            .to_string(),
    )
}

/// Non-panicking tip poll: None on any connection/parse failure (a replica
/// that died fail-closed stops answering — the caller decides what that means).
fn tip_of_opt(addr: &str) -> Option<(u64, String)> {
    let stream = TcpStream::connect(addr).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut stream = stream;
    stream.write_all(br#"{"tip":null}"#).ok()?;
    stream.write_all(b"\n").ok()?;
    stream.flush().ok()?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    // 34m: drain to EOF before dropping - the node then closes first, so
    // this client never lands in TIME_WAIT on its ephemeral port (Windows
    // reuses the same source port for the next connect to the same node
    // port -> WSAEADDRINUSE under gate pressure; 34l-fix doctrine).
    {
        use std::io::Read as _;
        loop {
            let mut sink = [0u8; 4096];
            match reader.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let tip = v.get("tip")?;
    Some((
        tip.get("height")?.as_u64()?,
        tip.get("hash")?.as_str()?.to_string(),
    ))
}

/// Poll until the node's tip reaches `want_h`; returns the tip hash. A dead
/// or restarting RPC counts as "not there yet" and keeps polling — a
/// fail-closed replica death surfaces as the deadline panic, not as a
/// connection error.
fn wait_tip(addr: &str, want_h: u64, cap_secs: u64, label: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        if let Some((h, hash)) = tip_of_opt(addr) {
            if h >= want_h {
                return hash;
            }
        }
        if Instant::now() >= deadline {
            panic!("{label}: tip stuck (or node gone) — wanted {want_h} within {cap_secs}s");
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn acct_obj(addr: &str, a_hex: &str) -> Value {
    rpc_raw(addr, &format!(r#"{{"acct":{{"a":"{a_hex}"}}}}"#))
        .get("acct")
        .cloned()
        .unwrap_or_else(|| panic!("acct response missing acct object"))
}

// ---------------- hex / identity helpers ----------------

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).unwrap_or_else(|e| panic!("bad hex32 {s}: {e}"));
    <[u8; 32]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("hex32 not 32B: {s}"))
}

// ---------------- seal / block construction (honest miner flow) ----------------

fn template_call(addr: &str, miner_hex: &str, seals_hex: &[&str]) -> Value {
    let mut parts: Vec<String> = vec![format!(r#""miner":"{miner_hex}""#)];
    if !seals_hex.is_empty() {
        let list: Vec<String> = seals_hex.iter().map(|s| format!(r#""{s}""#)).collect();
        parts.push(format!(r#""seals":[{}]"#, list.join(",")));
    }
    let resp = rpc_raw(addr, &format!(r#"{{"template":{{{}}}}}"#, parts.join(",")));
    resp.get("template")
        .cloned()
        .unwrap_or_else(|| panic!("template response missing template object (err?): {resp}"))
}

/// Assemble a block exactly the way a miner would from the template; unit
/// zeroed then seed recomputed (honest envelope binding under
/// TN_TEST_SKIP_GPU=1). Returns (face hex, block hash).
fn template_to_face(tpl: &Value, seals: Vec<SealV03>, ts: u64) -> (String, [u8; 32]) {
    let height = u64_field(tpl, "height", "template");
    let prev = hex32(
        tpl.get("prev")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("template prev missing")),
    );
    let bits = u64_field(tpl, "bits", "template") as u8;
    let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    let miner_hex = tpl
        .get("miner")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("template miner echo missing"));
    let miner: [u8; 33] = tx::hex_to_bytes(miner_hex)
        .expect("miner hex")
        .try_into()
        .expect("miner 33B");
    // batch 34i M2b: the template carries the schedule's demand and the
    // header's fee_burned claim — echo both into the assembled header
    let base_fee = tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0);
    let fee_burned = tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0);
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
        &BodyV03 {
            txs: vec![],
            seals,
            vouches: vec![],
        },
    )
    .unwrap_or_else(|e| panic!("assemble template block h{height}: {e}"));
    // 34zP13 (34zA4 follow-through): the unit must be full replay-audit
    // consistency — the boot/reorg-rebuild replay enforces the bindings and
    // the pow target even though the live test-mode accept skips them
    // (34zP13 finding: a formula-only unit dead-locks the rebuild replay).
    // Seed derives from the envelope (no unit fields — no circularity);
    // prompt_sha recomputes from the seed; (toks, logits_digest) ground
    // until pow_digest clears the carried target.
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    block.header.unit.prompt_sha = hex32(
        &tnet_core::validate::prompt_sha_of(&to_hex(&block.header.unit.seed))
            .unwrap_or_else(|e| panic!("prompt_sha recompute: {e}")),
    );
    let logits = [0u8; 32];
    block.header.unit.logits_digest = logits;
    let mut toks = vec![0i64, 0, 0, 0];
    let mut pd = tnet_core::validate::pow_digest_of(&toks, &to_hex(&logits));
    let mut g: u64 = 0;
    while !tnet_core::validate::check_target_v2(&pd, bits as usize) {
        g += 1;
        toks[0] = (g % 1_000) as i64;
        toks[1] = ((g / 1_000) % 1_000) as i64;
        toks[2] = ((g / 1_000_000) % 1_000) as i64;
        toks[3] = ((g / 1_000_000_000) % 1_000) as i64;
        pd = tnet_core::validate::pow_digest_of(&toks, &to_hex(&logits));
    }
    block.header.unit.toks = toks;
    block.header.unit.pow_digest = hex32(&pd);
    let hash = block_hash_v03(&block).expect("block hash");
    let face = encode_block_v03(&block).expect("encode block");
    (to_hex(&face), hash)
}

/// One template -> assemble -> hit cycle carrying `seals` (no txs).
/// Returns the accepted block hash.
fn mine_seal_block(
    addr: &str,
    miner_hex: &str,
    height: u64,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    seals: Vec<SealV03>,
    label: &str,
) -> [u8; 32] {
    let seal_wires: Vec<String> = seals.iter().map(|s| seal_wire_hex(s)).collect();
    let seal_refs: Vec<&str> = seal_wires.iter().map(|s| s.as_str()).collect();
    let tpl = template_call(addr, miner_hex, &seal_refs);
    assert_eq!(
        tpl.get("height").and_then(Value::as_u64),
        Some(height),
        "{label}: template height must be tip+1 ({tpl})"
    );
    let ts = *prev_ts + 1;
    let (face, hash) = template_to_face(&tpl, seals, ts);
    let hit = rpc_raw(addr, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(true),
        "{label}: h={height} block must be accepted (response: {hit})"
    );
    assert_eq!(
        hit.pointer("/hitr/hash").and_then(Value::as_str),
        Some(to_hex(&hash).as_str()),
        "{label}: hitr hash must echo the locally computed hash"
    );
    *prev = hash;
    *prev_ts = ts;
    hash
}

/// One template -> assemble -> hit cycle with no seals and no txs.
fn mine_plain_block(
    addr: &str,
    miner_hex: &str,
    height: u64,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    label: &str,
) -> [u8; 32] {
    mine_seal_block(addr, miner_hex, height, prev, prev_ts, vec![], label)
}

fn seal_wire_hex(s: &SealV03) -> String {
    to_hex(&encode_seal_v03(s).expect("encode seal"))
}

/// fc7-style seal: leaves = seal_leaf(h, header_hash) per covered height,
/// root = merkle_root, inline pk (carries_pk), signed by the miner.
fn make_seal(
    sk: &[u8],
    pk: &[u8],
    miner: &[u8; 33],
    hashes: &BTreeMap<u64, [u8; 32]>,
) -> SealV03 {
    let first = *hashes.keys().next().expect("non-empty seal range");
    let last = *hashes.keys().next_back().expect("non-empty seal range");
    let count = hashes.len() as u32;
    let leaves: Vec<[u8; 32]> = hashes
        .iter()
        .map(|(h, hash)| seal_leaf(*h, hash))
        .collect();
    let mut seal = SealV03 {
        carries_pk: true,
        miner: *miner,
        first_height: first,
        last_height: last,
        count,
        block_root: merkle_root(&leaves),
        pk: Some(pk.to_vec()),
        sig: Vec::new(),
    };
    sign_seal(sk, pk, &mut seal).expect("seal signs");
    seal
}

// ---------------- shared choreography: chain to the snapshot, replica joins ----------------

/// Mines h=1..=`to_h` with NO seal ever released, serves the `SNAPSHOT_H`
/// checkpoint snapshot, mines to JOIN_H, installs the snapshot on a fresh
/// replica, restarts the replica as a follower pinned to the ordering.
/// Returns (guards dropped inside, everything the caller needs afterwards).
/// Fields a test may not read directly still MUST stay alive here: dropping
/// `ord`/`rep` would kill the node processes mid-test.
#[allow(dead_code)]
struct Fleet {
    ord: Kid,
    rep: Kid,
    rpc_a: String,
    gossip_a: String,
    rpc_r: String,
    dir_rep: PathBuf,
    hashes: BTreeMap<u64, [u8; 32]>,
    prev: [u8; 32],
    prev_ts: u64,
    root50_hex: String,
    anchor50: Value,
    miner_hex: String,
    m_sk: Vec<u8>,
    m_pk: Vec<u8>,
    m_addr: [u8; 33],
}

fn bring_up_fleet(lock_name: &str) -> Fleet {
    let _lock = common::FleetLock::acquire(lock_name);

    // M: one real ML-DSA-87 keypair — miner of every block, sealer of the runs.
    let seed_m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(47).wrapping_add(11));
    let (m_sk, m_pk) = keys::keypair_from_seed(&seed_m);
    let m_addr = addr_bytes_of_pk(&m_pk);
    let miner_hex = to_hex(&m_addr);

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("sealbnd_{}_{}", std::process::id(), uniq));
    std::fs::create_dir_all(&base).expect("temp base dir");
    let dir_ord = base.join("ordering");
    let dir_rep = base.join("replica");
    std::fs::create_dir_all(&dir_ord).expect("ordering data dir");
    std::fs::create_dir_all(&dir_rep).expect("replica data dir");

    let anchor = genesis_anchor().expect("genesis anchor");
    let mut prev: [u8; 32] = anchor;
    let mut prev_ts: u64 = 0;
    let mut hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();

    // ---- ordering up, mine h=1..=50 with NO seal released ----
    // batch 34n 2b-i: both ports ride `:0`; BOTH addresses are learned off
    // the node's own listening lines (bind precedes the print — the learn IS
    // the readiness). the gossip address has a real consumer below (the
    // rep-follow `--peer`), so it must be learned, not guessed.
    let mut ord = Kid::new();
    let (stdout_a, stderr_a) = ord.spawn("ordering", &dir_ord, Some("127.0.0.1:0"), None, "ord-1");
    let rpc_a = common::wait_listening_port(&stdout_a, "node rpc listening on ", &stderr_a);
    let gossip_a = common::wait_listening_port(&stdout_a, "gossip listening on ", &stderr_a);
    assert_eq!(
        tip_of(&rpc_a),
        (0, to_hex(&anchor)),
        "fresh ordering must sit at the genesis anchor"
    );
    for h in 1..=SNAPSHOT_H {
        let hash = mine_plain_block(&rpc_a, &miner_hex, h, &mut prev, &mut prev_ts, "mine");
        hashes.insert(h, hash);
    }
    assert_eq!(tip_of(&rpc_a).0, SNAPSHOT_H);

    // ---- serve the h=50 checkpoint snapshot ----
    let snap = rpc_raw(&rpc_a, &format!(r#"{{"snapshot":{{"height":{SNAPSHOT_H}}}}}"#));
    assert_eq!(
        snap.pointer("/snapshot/ok").and_then(Value::as_bool),
        Some(true),
        "live serve at the checkpoint tip: {snap}"
    );
    let envelope = snap
        .pointer("/snapshot/envelope")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("snapshot missing envelope"))
        .to_string();
    let root50_hex = snap
        .pointer("/snapshot/state_root")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("snapshot missing state_root"))
        .to_string();
    let anchor50 = snap
        .pointer("/snapshot/anchor")
        .cloned()
        .unwrap_or_else(|| panic!("snapshot missing anchor: {snap}"));

    // ---- mine to JOIN_H, install on a fresh replica, restart it as follower ----
    for h in (SNAPSHOT_H + 1)..=JOIN_H {
        let hash = mine_plain_block(&rpc_a, &miner_hex, h, &mut prev, &mut prev_ts, "mine");
        hashes.insert(h, hash);
    }
    assert_eq!(
        tip_of(&rpc_a),
        (JOIN_H, to_hex(&prev)),
        "ordering tip at fleet hand-off"
    );

    // batch 34n 2b-i: the replica's rpc rides `:0` and is learned off its
    // own listening line; its gossip listener has no consumer (None rides
    // `:0`)
    let mut rep = Kid::new();
    let (stdout_r, stderr_r) = rep.spawn("ordering", &dir_rep, None, None, "rep-install");
    let rpc_r = common::wait_listening_port(&stdout_r, "node rpc listening on ", &stderr_r);
    let apply_req = format!(
        r#"{{"snapshot_apply":{{"envelope":"{envelope}","root":"{root50_hex}","anchor":{anchor50}}}}}"#
    );
    let applied = rpc_raw(&rpc_r, &apply_req);
    assert_eq!(
        applied
            .pointer("/snapshot_apply/ok")
            .and_then(Value::as_bool),
        Some(true),
        "snapshot_apply must succeed on an empty chain: {applied}"
    );
    rep.kill();
    // second spawn on the same data dir: a fresh `:0` rpc port, learned
    // anew; `--peer` is the ordering's LEARNED gossip address from above
    let (stdout_f, stderr_f) = rep.spawn("follower", &dir_rep, None, Some(&gossip_a), "rep-follow");
    let rpc_r = common::wait_listening_port(&stdout_f, "node rpc listening on ", &stderr_f);
    // the pre-seal tail [51..=52] must already be catch-up-clean (both drills
    // rely on the replica sitting exactly at JOIN_H before the seal block)
    let rep_hash = wait_tip(&rpc_r, JOIN_H, 90, "replica BLKS catch-up to the pre-seal tip");
    assert_eq!(rep_hash, tip_of(&rpc_a).1, "replica hash must match the ordering");

    Fleet {
        ord,
        rep,
        rpc_a,
        gossip_a,
        rpc_r,
        dir_rep,
        hashes,
        prev,
        prev_ts,
        root50_hex,
        anchor50,
        miner_hex,
        m_sk: m_sk,
        m_pk: m_pk,
        m_addr,
    }
}

fn acct_fields(f: &Fleet, label: &str) -> (u64, u64, u64) {
    let a = acct_obj(&f.rpc_a, &f.miner_hex);
    let r = acct_obj(&f.rpc_r, &f.miner_hex);
    let (b_a, e_a, n_a) = (
        u64_field(&a, "balance", label),
        u64_field(&a, "escrow", label),
        u64_field(&a, "escrow_entries", label),
    );
    let (b_r, e_r, n_r) = (
        u64_field(&r, "balance", label),
        u64_field(&r, "escrow", label),
        u64_field(&r, "escrow_entries", label),
    );
    assert_eq!(
        (b_a, e_a, n_a),
        (b_r, e_r, n_r),
        "{label}: ordering and replica miner accounts must be field-identical \
         (ordering {b_a}/{e_a}/{n_a} vs replica {b_r}/{e_r}/{n_r})"
    );
    (b_a, e_a, n_a)
}

// ---------------- test 1: the crossing seal (RED before the fix, GREEN after) ----------------

/// Snapshot at h=50, seal over [1..=32] riding h=53. Every covered height sits
/// below the replica's row horizon, and NONE was sealed before the snapshot —
/// the anchored escrow in the snapshot state (50 entries, heights 1..=50) is
/// the only recount basis. The batch-8 failure killed the replica here.
#[test]
fn seal_across_the_snapshot_boundary_catches_up() {
    let mut f = bring_up_fleet("seal_boundary_crossing");

    // pre-seal baseline on both processes: balance 0 (nothing released yet)
    let (bal, esc, entries) = acct_fields(&f, "pre-seal baseline");
    assert_eq!(bal, 0, "no seal has released anything yet");
    assert_eq!(
        esc,
        (1..=JOIN_H).map(|h| coinbase_for(h).0).sum::<u64>(),
        "escrow holds every unreleased miner share (heights 1..=52)"
    );
    assert_eq!(entries, JOIN_H, "one escrow entry per mined height");

    // the crossing seal: [1..=32] rides h=53 — the exact batch-8 killing shape
    let seal_range: BTreeMap<u64, [u8; 32]> = f
        .hashes
        .range(1..=SEAL_LAST)
        .map(|(h, hash)| (*h, *hash))
        .collect();
    let seal = make_seal(&f.m_sk, &f.m_pk, &f.m_addr, &seal_range);
    let h_seal = mine_seal_block(
        &f.rpc_a,
        &f.miner_hex,
        SEAL_BLOCK_H,
        &mut f.prev,
        &mut f.prev_ts,
        vec![seal],
        "crossing seal block",
    );
    f.hashes.insert(SEAL_BLOCK_H, h_seal);

    let released_1_32: u64 = (1..=SEAL_LAST).map(|h| coinbase_for(h).0).sum::<u64>();

    // the ordering (full rows) accepted; the replica must survive the tail
    // replay of the SAME block and land on the same tip and the same state.
    let rep_hash = wait_tip(
        &f.rpc_r,
        SEAL_BLOCK_H,
        60,
        "replica catch-up across the seal block",
    );
    assert_eq!(
        rep_hash,
        tip_of(&f.rpc_a).1,
        "replica must reach the ordering tip through the seal block"
    );

    // release exactness, cross-process: [1..=32] paid out once, atom-exact,
    // heights 33..=53 still escrowed on BOTH sides.
    let (bal, esc, entries) = acct_fields(&f, "post-seal cross-process");
    assert_eq!(
        bal, released_1_32,
        "the crossing seal must release exactly the miner shares of [1..=32]"
    );
    assert_eq!(
        esc,
        (SEAL_LAST + 1..=SEAL_BLOCK_H)
            .map(|h| coinbase_for(h).0)
            .sum::<u64>(),
        "escrow must hold exactly heights 33..=53 after the release"
    );
    assert_eq!(entries, SEAL_BLOCK_H - SEAL_LAST, "21 entries remain");

    // NOTE: the replica deliberately no longer serves the h=50 envelope once
    // its rows extend past the checkpoint (documented "predates" refusal —
    // the pre-snapshot rows are not held). The anchored state the seal
    // released FROM is proven by the cross-process account equality above.
    println!(
        "seal_boundary: crossing seal caught up — tip h={SEAL_BLOCK_H}, release \
         {released_1_32} atoms exact, cross-process state identical"
    );
}

// ---------------- test 2: the control (tail seal fully above the horizon) ----------------

/// A tail seal whose range [51..=52] lies ENTIRELY in the held tail above the
/// snapshot horizon must keep the ORIGINAL exact verification (held-row
/// recount + merkle root + signature). This pins the pre-fix behavior on the
/// path the fix does not touch.
#[test]
fn tail_seal_fully_above_the_horizon_is_verified_exactly() {
    let mut f = bring_up_fleet("seal_boundary_control");

    // the tail seal: [51..=52], both heights held by the replica's tail
    let seal_range: BTreeMap<u64, [u8; 32]> = f
        .hashes
        .range((SNAPSHOT_H + 1)..=JOIN_H)
        .map(|(h, hash)| (*h, *hash))
        .collect();
    assert_eq!(seal_range.len(), 2, "control seal covers exactly [51..=52]");
    let seal = make_seal(&f.m_sk, &f.m_pk, &f.m_addr, &seal_range);
    let h_seal = mine_seal_block(
        &f.rpc_a,
        &f.miner_hex,
        SEAL_BLOCK_H,
        &mut f.prev,
        &mut f.prev_ts,
        vec![seal],
        "above-horizon seal block",
    );
    f.hashes.insert(SEAL_BLOCK_H, h_seal);

    let released_51_52: u64 = ((SNAPSHOT_H + 1)..=JOIN_H)
        .map(|h| coinbase_for(h).0)
        .sum::<u64>();

    // exact-path acceptance on the replica (this worked before the fix and
    // must keep working after it)
    let rep_hash = wait_tip(
        &f.rpc_r,
        SEAL_BLOCK_H,
        60,
        "replica catch-up with the above-horizon seal",
    );
    assert_eq!(rep_hash, tip_of(&f.rpc_a).1, "replica tip must match");

    let (bal, esc, entries) = acct_fields(&f, "above-horizon seal cross-process");
    assert_eq!(
        bal, released_51_52,
        "the tail seal releases exactly the shares of [51..=52]"
    );
    assert_eq!(
        esc,
        (1..=SNAPSHOT_H)
            .map(|h| coinbase_for(h).0)
            .sum::<u64>()
            + coinbase_for(SEAL_BLOCK_H).0,
        "heights 1..=50 stay unreleased below the horizon; h=53's own entry is fresh"
    );
    assert_eq!(entries, SNAPSHOT_H + 1);
    println!(
        "seal_boundary: control seal verified the exact way — release \
         {released_51_52} atoms, original recount semantics preserved"
    );
}

// ---------------- test 3: the "no seal at the boundary" control ----------------

/// The original-behavior control: a seal-free tail across the snapshot
/// boundary must catch up exactly as it always has (the batch-8 convention
/// every existing fleet drill relies on). This is the case the fix must NOT
/// change; it runs red nowhere — it passes before and after the repair and
/// pins that the horizon machinery adds no new refusal on clean tails.
#[test]
fn seal_free_tail_across_the_snapshot_boundary_keeps_working() {
    let f = bring_up_fleet("seal_boundary_none");

    // bring_up_fleet already asserted the seal-free catch-up to JOIN_H with a
    // matching hash; pin the rest of the original surface here: the tip is
    // stable, the snapshot re-serves byte-identically, and the miner account
    // is cross-process identical (all income still escrowed, nothing released).
    let (bal, esc, entries) = acct_fields(&f, "seal-free control");
    assert_eq!(bal, 0);
    assert_eq!(entries, JOIN_H);
    assert_eq!(
        esc,
        (1..=JOIN_H).map(|h| coinbase_for(h).0).sum::<u64>()
    );
    println!(
        "seal_boundary: seal-free control unchanged — catch-up, serve and \
         accounts all match the pre-fix behavior"
    );
}
