// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Verification-cone INTEGRATION drill: snapshot anchor + BLKS
//! tail catch-up + fork-choice reorg, combined, real processes, real wire.
//!
//! The unit surfaces are already pinned elsewhere (`cone_tests.rs` for the
//! prove/verify mechanics, `cone_rpc_tests.rs` for the single-node prove ->
//! state-free verify RPC round-trip). This drill composes them across four
//! processes and a reorg — the thing only an integration test can show: a
//! cone proof is bound to a checkpoint ROOT, the root is anchored by the
//! header chain (PROTOCOL §4.4), and when fork choice replaces the chain the
//! orphaned checkpoint's proofs become detectably stale.
//!
//! Choreography (hermetic: temp dirs, ephemeral ports, TN_TEST_SKIP_GPU=1,
//! ts = prev_ts + 1 from 0 and fixed identities, so runs are deterministic):
//!   phase 1 — ordering A mines 1..=52 through the h=50 checkpoint; snapshot
//!             serve at h=50; cone prove at h=50 for the miner's escrow
//!             entry; the checkpoint root must equal BOTH the served snapshot
//!             root and the h=50 header's state_root (the template's carried
//!             root) — proof root anchored to the header.
//!   phase 2 — replica R installs the snapshot (`snapshot_apply`) on an empty
//!             chain and, while its tip still equals the checkpoint, proves
//!             the SAME query: proof bytes must be identical to A's
//!             (canonical determinism across processes); cross-verifies pass.
//!   phase 3 — R restarts as a follower of A and catches the tail 51..=52 via
//!             BLKS (hash parity + account parity). After the catch-up the
//!             replica can no longer PROVE at h=50 (typed "predates"
//!             refusal: a fast-sync replica does not hold pre-snapshot rows)
//!             but still VERIFIES state-free — the light-client surface
//!             survives the horizon, the prove surface does not.
//!   phase 4 — ordering B builds a chain sharing A's prefix 1..=40 (re-mined
//!             with the same miner/timestamps — hash parity asserted) then
//!             diverges 41..=56 under a second miner; its h=50 checkpoint
//!             root necessarily differs from A's.
//!   phase 5 — A extends to 54; full follower F (no snapshot) joins A and
//!             backfills 1..=54; its pre-reorg prove at h=50 matches A's
//!             proof byte-for-byte.
//!   phase 6 — F is switched to B (respawn --peer B): B's taller tip triggers
//!             get(55) -> prev mismatch -> get(1) full branch pull -> fork
//!             scan at 40 -> plan_reorg (depth 14 <= MAX_REORG_DEPTH=20) ->
//!             authority override. F ends on B's tip, hash-identical to B.
//!   phase 7 — the point of the drill: post-reorg, F's prove at h=50 produces
//!             B's root and B's proof bytes (the checkpoint moved WITH the
//!             chain; F's h=50 anchor face is byte-identical to B's and
//!             differs from A's); the OLD proof fails against the NEW
//!             checkpoint root (stale-proof detection), the new proof
//!             verifies, and the reorged-away entry is a typed miss.
//!   phase 8 — the documented unreachable path: the fast-synced replica R
//!             CANNOT be reorged by gossip — follower_on_tip short-circuits
//!             to catch-up pagination for snapshot replicas and the foreign
//!             branch is refused on the anchor ParentMismatch forever. Two
//!             facts pin the immobility across the restart: catch-up rows
//!             are in-memory only (the durable state is the marker), so the
//!             restarted replica sits at tip (0, genesis anchor), and pointed
//!             at B no row ever matches its pinned A50 anchor — the marker
//!             keeps serving A's envelope. A chain switch for a fast-sync
//!             replica requires installing that chain's snapshot (by design,
//!             fail-closed).
//!
//! Trust boundary: the module's own — a checkpoint root is anchored only by
//! the header chain; nothing here invents a new trust root. Verify is
//! checkpoint-bound, not chain-bound: the OLD proof still folds TRUE against
//! its OWN old root even after the reorg (asserted) — detectability comes
//! from the anchoring step, which is exactly why the drill checks the proof
//! root against the h=50 header root of whichever chain a node actually
//! holds.

mod common;

use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::tx;
use tnet_core::v03::{
    assemble_block, block_hash_v03, coinbase_for, encode_block_v03, pow_seed_v03, AssembleParams,
    BodyV03,
};

/// The checkpoint period (STATE_ROOT_EVERY): headers at h % CP == 0 carry the
/// state_root that anchors snapshot serves and cone checkpoints alike.
const CP: u64 = 50;
/// Ordering A's baseline tip (crosses the h=50 checkpoint).
const A_BASE_H: u64 = 52;
/// The shared prefix both orderings re-mine identically (the fork point).
const FORK_H: u64 = 40;
/// A's final tip: reorg depth 54 - 40 = 14 <= MAX_REORG_DEPTH (20).
const A_TIP_H: u64 = 54;
/// B's final tip: the taller ordering whose branch wins the override.
const B_TIP_H: u64 = 56;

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
    fn new() -> Kid {
        Kid { node: None }
    }

    /// Spawn one vidid-genesis process with redirected logs `<tag>-stdout.log`
    /// / `<tag>-stderr.log` inside the data dir. Returns the log paths so
    /// assertions can pin stdout/stderr lines (REORG banners, refusals).
    /// the rpc address STAYS a parameter because this drill
    /// has three same-port restarts (rep-follow-1, rep-follow-2, fol-reorg)
    /// whose followers' tip assertions keep using the learned rpc — the
    /// restarts pass the LEARNED address explicitly, ordinary spawns pass
    /// "127.0.0.1:0" and learn the real one off the listening line. `pin`
    /// carries the peer's cert fingerprint (`--pin <host>=<sha16>`) for
    /// follower spawns: the mainnet identity boots the gossip plane TLS-only
    /// and a node refuses to dial an unpinned peer (fail-closed).
    fn spawn(
        &mut self,
        mode: &str,
        data_dir: &Path,
        rpc: &str,
        gossip: Option<&str>,
        peer: Option<&str>,
        pin: Option<&str>,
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
        cmd.arg("--rpc").arg(rpc);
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
    // TLS-only rpc face (mainnet identity): pinned TLS 1.3 dial through the
    // registered data dir. TLS has no half-close — no shutdown(Write) and no
    // drain-to-EOF dance; the node closes when the stream drops.
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc: {e}"));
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

/// Poll the node's rpc port until the pinned TLS dial FAILS (the process is
/// gone), 10s cap — the release check before a same-port respawn (fc6/fc8
/// convention). A bare TcpStream::connect would SUCCEED against a live
/// TLS-only listener, so the handshake outcome is the honest probe.
fn wait_rpc_down(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if common::node_tls::dial(addr).is_err() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("rpc {addr} still accepting 10s after the child was killed");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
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

/// Non-panicking tip poll: None on any connection/parse failure. TLS-only
/// rpc face (mainnet identity): the pinned dial IS the connection probe.
fn tip_of_opt(addr: &str) -> Option<(u64, String)> {
    let mut stream = common::node_tls::dial(addr).ok()?;
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(5)))
        .ok();
    stream.write_all(br#"{"tip":null}"#).ok()?;
    stream.write_all(b"\n").ok()?;
    stream.flush().ok()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let tip = v.get("tip")?;
    Some((
        tip.get("height")?.as_u64()?,
        tip.get("hash")?.as_str()?.to_string(),
    ))
}

/// Poll until the node's tip reaches `want_h`; returns the tip hash. A dead
/// or restarting RPC counts as "not there yet" and keeps polling.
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

/// Poll a log file until it contains `needle` (bounded); the child's stdout
/// is line-buffered into the log, so a completed action's banner lands
/// promptly. Returns the full log text for follow-up assertions.
fn wait_log_contains(path: &Path, needle: &str, cap_secs: u64, label: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        if let Ok(s) = std::fs::read_to_string(path) {
            if s.contains(needle) {
                return s;
            }
        }
        if Instant::now() >= deadline {
            panic!(
                "{label}: log {:?} never contained {needle:?} within {cap_secs}s",
                path
            );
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

/// Escrow conservation for a miner that mined heights 1..=tip_h on the
/// chain the node holds: no txs and no seals exist anywhere in this drill,
/// so the miner's entire income sits in escrow — balance 0, one entry per
/// mined height, escrow exactly the sum of the per-height miner shares.
fn assert_acct_miner_share(addr: &str, a_hex: &str, tip_h: u64, label: &str) {
    let a = acct_obj(addr, a_hex);
    let bal = u64_field(&a, "balance", label);
    let esc = u64_field(&a, "escrow", label);
    let entries = u64_field(&a, "escrow_entries", label);
    assert_eq!(bal, 0, "{label}: no seal exists, balance must be 0: {a}");
    assert_eq!(entries, tip_h, "{label}: one escrow entry per mined height: {a}");
    let want: u64 = (1..=tip_h).map(|h| coinbase_for(h).0).sum();
    assert_eq!(
        esc, want,
        "{label}: escrow must hold exactly the miner shares of 1..={tip_h}: {a}"
    );
}

fn assert_acct_parity(addr_a: &str, addr_b: &str, a_hex: &str, label: &str) {
    let a = acct_obj(addr_a, a_hex);
    let b = acct_obj(addr_b, a_hex);
    assert_eq!(
        a, b,
        "{label}: accounts must be field-identical across processes"
    );
}

// ---------------- hex / identity helpers ----------------

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).unwrap_or_else(|e| panic!("bad hex32 {s}: {e}"));
    <[u8; 32]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("hex32 not 32B: {s}"))
}

/// sha256[:16] of a node's tls-cert.der — the value a `--pin` consumer pins
/// (the mainnet identity boots the gossip plane TLS-only and a node refuses
/// to dial an unpinned peer, fail-closed).
fn peer_pin_of(dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    let cert = std::fs::read(dir.join("tls-cert.der")).expect("peer tls-cert.der");
    format!("{:x}", Sha256::digest(&cert))[..16].to_string()
}

/// Fixed 33-byte address: version byte + one repeated filler byte. Distinct
/// fillers give distinct miners (and divergent chains).
fn miner_addr(fill: u8) -> [u8; 33] {
    let mut m = [fill; 33];
    m[0] = 0x01;
    m
}

// ---------------- block construction (honest miner flow, deterministic) ----

fn template_call(addr: &str, miner_hex: &str) -> Value {
    rpc_raw(
        addr,
        &format!(r#"{{"template":{{"miner":"{miner_hex}"}}}}"#),
    )
    .get("template")
    .cloned()
    .unwrap_or_else(|| panic!("template response missing template object"))
}

/// Assemble one empty-body block the way a miner would from the template:
/// template fields verbatim (miner echo, bits, checkpoint state_root), unit
/// zeroed then seed recomputed (honest envelope binding, accepted under
/// TN_TEST_SKIP_GPU=1). Deterministic in (template, ts): two nodes holding
/// the same prefix produce the same block bytes.
fn template_to_face(tpl: &Value, ts: u64) -> (String, [u8; 32]) {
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
    // the template carries the schedule's demand and the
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
    let hash = block_hash_v03(&block).expect("block hash");
    let face = encode_block_v03(&block).expect("encode block");
    (to_hex(&face), hash)
}

/// One template -> assemble -> hit cycle. ts = prev_ts + 1 (deterministic).
/// Returns (accepted hash, face hex, the template's checkpoint state_root if
/// the height is a checkpoint). Asserts template shape (height/prev/
/// state_root presence rule) and the hitr hash echo.
fn mine_block(
    addr: &str,
    miner_hex: &str,
    height: u64,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    label: &str,
) -> ([u8; 32], String, Option<String>) {
    let tpl = template_call(addr, miner_hex);
    assert_eq!(
        tpl.get("height").and_then(Value::as_u64),
        Some(height),
        "{label}: template height must be tip+1 ({tpl})"
    );
    assert_eq!(
        tpl.get("prev").and_then(Value::as_str),
        Some(to_hex(prev).as_str()),
        "{label}: template prev must be the tracked tip hash ({tpl})"
    );
    let tpl_root = if height.is_multiple_of(CP) {
        let sr = tpl
            .get("state_root")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{label}: h={height} is a checkpoint, template must carry state_root ({tpl})"))
            .to_string();
        Some(sr)
    } else {
        assert!(
            tpl.get("state_root").map(Value::is_null).unwrap_or(false),
            "{label}: h={height} is no checkpoint, template state_root must be null ({tpl})"
        );
        None
    };
    let ts = *prev_ts + 1;
    let (face, hash) = template_to_face(&tpl, ts);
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
    (hash, face, tpl_root)
}

// ---------------- cone rpc helpers ----------------

fn q_escrow(addr_hex: &str, credited_height: u64) -> String {
    format!(r#"{{"addr":"{addr_hex}","field":"escrow","credited_height":{credited_height}}}"#)
}

fn q_balance(addr_hex: &str) -> String {
    format!(r#"{{"addr":"{addr_hex}","field":"balance"}}"#)
}

fn cone_prove(addr: &str, h: u64, queries: &[String]) -> Value {
    rpc_raw(
        addr,
        &format!(
            r#"{{"cone":{{"op":"prove","height":{h},"queries":[{}]}}}}"#,
            queries.join(",")
        ),
    )
    .get("cone")
    .cloned()
    .unwrap_or_else(|| panic!("cone prove response missing cone object"))
}

fn cone_verify(
    addr: &str,
    cp_h: u64,
    cp_root_hex: &str,
    queries: &[String],
    proofs: &Value,
) -> bool {
    let resp = rpc_raw(
        addr,
        &format!(
            r#"{{"cone":{{"op":"verify","height":{cp_h},"checkpoint":{{"height":{cp_h},"state_root":"{cp_root_hex}"}},"queries":[{}],"proofs":{proofs}}}}}"#,
            queries.join(",")
        ),
    );
    resp.pointer("/cone/verified")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| panic!("cone verify response missing verified: {resp}"))
}

/// The checkpoint triple every honest prove must carry; returns the root.
fn assert_checkpoint_shape(c: &Value, h: u64) -> String {
    assert_eq!(
        c.get("ok").and_then(Value::as_bool),
        Some(true),
        "prove must succeed: {c}"
    );
    assert_eq!(c.get("height").and_then(Value::as_u64), Some(h));
    assert_eq!(
        c.pointer("/checkpoint/height").and_then(Value::as_u64),
        Some(h),
        "checkpoint must name the height: {c}"
    );
    let root = c
        .get("state_root")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("prove missing state_root: {c}"))
        .to_string();
    assert_eq!(
        c.pointer("/checkpoint/state_root").and_then(Value::as_str),
        Some(root.as_str()),
        "checkpoint root must equal the served root: {c}"
    );
    root
}

/// The escrow entry minted by mining height h: claimed by the proof.
fn assert_escrow_claim(proofs: &Value, credited_h: u64, label: &str) {
    let p = proofs
        .as_array()
        .unwrap_or_else(|| panic!("{label}: proofs not an array: {proofs}"));
    assert_eq!(p.len(), 1, "{label}: exactly one proof expected");
    assert_eq!(
        p[0].pointer("/claim/kind").and_then(Value::as_str),
        Some("escrow"),
        "{label}: claim kind: {proofs}"
    );
    assert_eq!(
        p[0].pointer("/claim/credited_height").and_then(Value::as_u64),
        Some(credited_h),
        "{label}: claim credited height: {proofs}"
    );
    assert_eq!(
        p[0].pointer("/claim/amount").and_then(Value::as_u64),
        Some(coinbase_for(credited_h).0),
        "{label}: the escrow entry must carry exactly the h={credited_h} miner share: {proofs}"
    );
}

fn prove_err_contains(c: &Value, needle: &str, label: &str) {
    assert_eq!(
        c.get("ok").and_then(Value::as_bool),
        Some(false),
        "{label}: prove must fail: {c}"
    );
    let err = c
        .get("err")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{label}: typed error required: {c}"));
    assert!(
        err.contains(needle),
        "{label}: error must name {needle:?}: {c}"
    );
}

// ---------------- the drill ----------------

#[test]
fn cone_snapshot_tail_reorg_end_to_end() {
    let _fleet = common::FleetLock::acquire("cone_cone_integration");
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base = std::env::temp_dir().join(format!("coneint_{}_{}", std::process::id(), uniq));
    std::fs::create_dir_all(&base).expect("temp base dir");
    let dir_a = base.join("ordering_a");
    let dir_b = base.join("ordering_b");
    let dir_r = base.join("replica");
    let dir_f = base.join("follower");
    for d in [&dir_a, &dir_b, &dir_r, &dir_f] {
        std::fs::create_dir_all(d).expect("data dir");
    }

    // Fixed identities: miner A builds A's chain (and the shared prefix),
    // miner B builds B's divergent tail — different coinbase escrow means
    // the two branches' h=50 checkpoint roots necessarily differ.
    let miner_a = miner_addr(0xA7);
    let miner_b = miner_addr(0xB9);
    let ma_hex = to_hex(&miner_a);
    let mb_hex = to_hex(&miner_b);

    // ================= phase 1: ordering A baseline (1..=52) =================
    // ordering A rides `:0` on both ports and BOTH addresses
    // are learned off its own listening lines (bind precedes the print — the
    // learn IS the readiness); F and R's --peer point at the learned gossip.
    let mut node_a = Kid::new();
    let (out_a, err_a) =
        node_a.spawn("ordering", &dir_a, "127.0.0.1:0", Some("127.0.0.1:0"), None, None, "ord-a");
    let rpc_a = common::wait_listening_port(&out_a, "node rpc listening on ", &err_a);
    let gossip_a = common::wait_listening_port(&out_a, "gossip listening on ", &err_a);
    // TLS-only faces: pin A's data dir under both learned ports (rpc is
    // dialed throughout; gossip is the followers' peer target), and carry
    // A's cert fingerprint for every follower that dials it (--pin)
    common::node_tls::register(&dir_a, &[&rpc_a, &gossip_a]);
    let pin_a = format!("vidi-peer={}", peer_pin_of(&dir_a));
    let (h0, anchor_hex) = tip_of(&rpc_a);
    assert_eq!(h0, 0, "fresh ordering must sit at height 0");

    let mut prev_a: [u8; 32] = hex32(&anchor_hex);
    let mut ts_a: u64 = 0;
    let mut a_hashes: std::collections::BTreeMap<u64, [u8; 32]> = std::collections::BTreeMap::new();
    let mut sr50a_hex = String::new();
    for h in 1..=A_BASE_H {
        let (hash, _face, tpl_root) =
            mine_block(&rpc_a, &ma_hex, h, &mut prev_a, &mut ts_a, "mine-a");
        a_hashes.insert(h, hash);
        if let Some(sr) = tpl_root {
            assert_eq!(h, CP, "only the h=50 template carries a root in this drill");
            sr50a_hex = sr;
        }
    }
    let (tip_h, tip_hash) = tip_of(&rpc_a);
    assert_eq!(tip_h, A_BASE_H);
    assert_eq!(
        tip_hash,
        to_hex(&a_hashes[&A_BASE_H]),
        "tracking must match the node's own tip hash"
    );

    // snapshot serve at the checkpoint: the served root IS the h=50 header's
    // state_root (the template carried it into the header at accept), and the
    // anchor names the checkpoint header (height + face of the carrier block)
    let snap_a = rpc_raw(&rpc_a, &format!(r#"{{"snapshot":{{"height":{CP}}}}}"#));
    assert_eq!(
        snap_a.pointer("/snapshot/ok").and_then(Value::as_bool),
        Some(true),
        "live serve at the checkpoint tip: {snap_a}"
    );
    assert_eq!(
        snap_a.pointer("/snapshot/state_root").and_then(Value::as_str),
        Some(sr50a_hex.as_str()),
        "served snapshot root must be the h=50 header root"
    );
    let env50 = snap_a
        .pointer("/snapshot/envelope")
        .and_then(Value::as_str)
        .expect("snapshot envelope")
        .to_string();
    let anchor50 = snap_a
        .pointer("/snapshot/anchor")
        .cloned()
        .expect("snapshot anchor object");
    assert_eq!(anchor50.get("height").and_then(Value::as_u64), Some(CP));
    assert!(
        anchor50.get("face").and_then(Value::as_str).is_some(),
        "serve must carry the checkpoint header carrier face: {anchor50}"
    );
    let anchor50_face_a = anchor50
        .get("face")
        .and_then(Value::as_str)
        .expect("anchor face")
        .to_string();

    // cone prove on A at h=50: the miner's escrow entry from mining h=50.
    // THE ANCHORING ASSERTION: the cone checkpoint root equals the h=50
    // header's state_root — the proof is bound to a header, not to a rumor.
    let q_ma50 = q_escrow(&ma_hex, CP);
    let prove_a = cone_prove(&rpc_a, CP, std::slice::from_ref(&q_ma50));
    let root_a_hex = assert_checkpoint_shape(&prove_a, CP);
    assert_eq!(
        root_a_hex, sr50a_hex,
        "cone checkpoint root must be the h=50 header state_root (PROTOCOL §4.4 anchoring)"
    );
    let proofs_a = prove_a.get("proofs").cloned().expect("proofs array");
    assert_escrow_claim(&proofs_a, CP, "prove-a");

    // typed fail-closed surface on the prove side (checkpoint-time facts)
    let miss_bal = cone_prove(&rpc_a, CP, &[q_balance(&ma_hex)]);
    prove_err_contains(&miss_bal, "MissingAccount", "miner balance is escrowed");
    let miss_b = cone_prove(&rpc_a, CP, &[q_escrow(&mb_hex, CP)]);
    // entry-qualified fields ALWAYS miss as MissingEntry (cone.rs Escrow arm):
    // whether the account is wholly absent or merely lacks the entry is not
    // distinguishable from the type — the addr and field carry the context.
    prove_err_contains(&miss_b, "MissingEntry", "miner B absent from A's branch");

    // ================= phase 2: replica install + cross-process cone ========
    // The fast-sync replica can prove at its checkpoint height ONLY while its
    // tip still equals the checkpoint (genesis.rs state-selection: snapshot
    // state is live while tip <= snapshot height) — this is the cross-process
    // prove window used here.
    // the replica's rpc rides `:0` and is learned off its
    // own listening line; its gossip has no consumer and rides `:0` (None)
    let mut node_r = Kid::new();
    let (out_r, err_r) =
        node_r.spawn("ordering", &dir_r, "127.0.0.1:0", None, None, None, "rep-install");
    let rpc_r = common::wait_listening_port(&out_r, "node rpc listening on ", &err_r);
    common::node_tls::register(&dir_r, &[&rpc_r]);
    let apply = rpc_raw(
        &rpc_r,
        &format!(
            r#"{{"snapshot_apply":{{"envelope":"{env50}","root":"{sr50a_hex}","anchor":{anchor50}}}}}"#
        ),
    );
    assert_eq!(
        apply.pointer("/snapshot_apply/ok").and_then(Value::as_bool),
        Some(true),
        "snapshot install on an empty chain must succeed: {apply}"
    );
    assert_eq!(
        apply.pointer("/snapshot_apply/height").and_then(Value::as_u64),
        Some(CP)
    );
    // NOTE: the replica's `{"tip"}` height stays 0 here (tip_height reads the
    // last HELD row's header; rows only exist after the tail catch-up) — the
    // checkpoint state lives in the durable marker, not in rows. The honest
    // install probe is the canonical re-serve: byte-identical envelope.
    let reserve = rpc_raw(&rpc_r, &format!(r#"{{"snapshot":{{"height":{CP}}}}}"#));
    assert_eq!(
        reserve.pointer("/snapshot/envelope").and_then(Value::as_str),
        Some(env50.as_str()),
        "installed replica must re-serve the envelope byte-identically"
    );

    // cross-process proof byte equality: the same state + the same query
    // must produce the same claim/leaf/index/path on both processes.
    let prove_r = cone_prove(&rpc_r, CP, std::slice::from_ref(&q_ma50));
    let root_r_hex = assert_checkpoint_shape(&prove_r, CP);
    assert_eq!(root_r_hex, sr50a_hex, "replica proves the same checkpoint root");
    let proofs_r = prove_r.get("proofs").cloned().expect("proofs array");
    assert_eq!(
        proofs_r, proofs_a,
        "proof bytes must be identical across processes (canonical determinism)"
    );
    // cross-verifies: each process verifies the other's proof state-free
    assert!(
        cone_verify(&rpc_r, CP, &sr50a_hex, std::slice::from_ref(&q_ma50), &proofs_a),
        "replica must verify the ordering's proof"
    );
    assert!(
        cone_verify(&rpc_a, CP, &sr50a_hex, std::slice::from_ref(&q_ma50), &proofs_r),
        "ordering must verify the replica's proof"
    );
    assert_acct_miner_share(&rpc_r, &ma_hex, CP, "replica install-time conservation");

    // ================= phase 3: BLKS tail catch-up to the ordering tip ======
    // SAME-PORT restart (the fc8/fc6 class) —
    // the later tip assertions keep using rpc_r, so the respawn rebinds the
    // LEARNED address explicitly; the listening-line learn doubles as the
    // readiness gate and is pinned to equal it.
    node_r.kill();
    wait_rpc_down(&rpc_r);
    let (r_out1, r_err1) = node_r.spawn(
        "follower",
        &dir_r,
        &rpc_r,
        None,
        Some(&gossip_a),
        Some(&pin_a),
        "rep-follow-1",
    );
    let rpc_r1 = common::wait_listening_port(&r_out1, "node rpc listening on ", &r_err1);
    assert_eq!(
        rpc_r1, rpc_r,
        "the same-port restart must rebind the learned rpc address"
    );
    // same port, same data dir: the pinned cert carries over (re-register
    // is a no-op kept for shape symmetry)
    common::node_tls::register(&dir_r, &[&rpc_r]);
    let rep_hash = wait_tip(&rpc_r, A_BASE_H, 90, "replica BLKS catch-up to A's tip");
    assert_eq!(
        rep_hash,
        to_hex(&a_hashes[&A_BASE_H]),
        "replica must catch up to A's exact tip hash"
    );
    assert_acct_parity(&rpc_a, &rpc_r, &ma_hex, "post-catch-up account parity");
    assert_acct_miner_share(&rpc_r, &ma_hex, A_BASE_H, "post-catch-up conservation");

    // the typed horizon: the fast-sync replica no longer holds pre-snapshot
    // rows, so PROVE at the checkpoint height refuses — but VERIFY stays
    // state-free and keeps working (the light-client surface survives).
    let late_prove = cone_prove(&rpc_r, CP, std::slice::from_ref(&q_ma50));
    prove_err_contains(&late_prove, "predates", "fast-sync prove horizon");
    assert!(
        cone_verify(&rpc_r, CP, &sr50a_hex, std::slice::from_ref(&q_ma50), &proofs_a),
        "state-free verify must keep working past the horizon"
    );

    // ================= phase 4: ordering B — shared prefix + divergent tail =
    // ordering B rides `:0` on both ports and BOTH addresses
    // are learned off its own listening lines (after the reorg F dials the
    // learned gossip_b).
    let mut node_b = Kid::new();
    let (out_b, err_b) =
        node_b.spawn("ordering", &dir_b, "127.0.0.1:0", Some("127.0.0.1:0"), None, None, "ord-b");
    let rpc_b = common::wait_listening_port(&out_b, "node rpc listening on ", &err_b);
    let gossip_b = common::wait_listening_port(&out_b, "gossip listening on ", &err_b);
    // TLS-only faces: pin B's data dir under both learned ports and carry
    // B's cert fingerprint for the phase-6/8 followers that dial it
    common::node_tls::register(&dir_b, &[&rpc_b, &gossip_b]);
    let pin_b = format!("vidi-peer={}", peer_pin_of(&dir_b));
    let (bh0, b_anchor_hex) = tip_of(&rpc_b);
    assert_eq!(bh0, 0);
    assert_eq!(
        b_anchor_hex, anchor_hex,
        "both orderings share the genesis anchor"
    );

    // shared prefix: B re-mines A's 1..=40 with the SAME miner and the SAME
    // deterministic timestamps — the assembly is a pure function of
    // (template, ts), so the hashes must come out identical.
    let mut prev_b: [u8; 32] = hex32(&b_anchor_hex);
    let mut ts_b: u64 = 0;
    for h in 1..=FORK_H {
        let (hash, _face, _root) = mine_block(&rpc_b, &ma_hex, h, &mut prev_b, &mut ts_b, "mine-b-prefix");
        assert_eq!(
            hash, a_hashes[&h],
            "shared prefix must be hash-identical at h={h}"
        );
    }
    assert_eq!(
        tip_of(&rpc_b).1,
        to_hex(&a_hashes[&FORK_H]),
        "fork point witness: B's tip equals A's block at the fork height"
    );

    // divergent tail: miner B, heights 41..=56, own checkpoints
    let mut sr50b_hex = String::new();
    for h in (FORK_H + 1)..=B_TIP_H {
        let (hash, _face, tpl_root) =
            mine_block(&rpc_b, &mb_hex, h, &mut prev_b, &mut ts_b, "mine-b-tail");
        assert_ne!(
            Some(hash),
            a_hashes.get(&h).copied(),
            "tail blocks must diverge from A's chain"
        );
        if let Some(sr) = tpl_root {
            sr50b_hex = sr;
        }
    }
    assert!(!sr50b_hex.is_empty(), "B must have mined its own h=50 checkpoint");
    assert_ne!(
        sr50b_hex, sr50a_hex,
        "different miners => different checkpoint states => different roots"
    );
    let (b_tip_h, b_tip_hash) = tip_of(&rpc_b);
    assert_eq!(b_tip_h, B_TIP_H);

    // B's own checkpoint proof; the cross-branch staleness mirror: each
    // branch's proof fails against the OTHER branch's checkpoint root.
    let q_mb50 = q_escrow(&mb_hex, CP);
    let prove_b = cone_prove(&rpc_b, CP, std::slice::from_ref(&q_mb50));
    let root_b_hex = assert_checkpoint_shape(&prove_b, CP);
    assert_eq!(
        root_b_hex, sr50b_hex,
        "B's cone root must be B's h=50 header root"
    );
    let proofs_b = prove_b.get("proofs").cloned().expect("proofs array");
    assert_escrow_claim(&proofs_b, CP, "prove-b");
    assert!(
        !cone_verify(&rpc_b, CP, &sr50a_hex, std::slice::from_ref(&q_mb50), &proofs_b),
        "B's proof must fail against A's checkpoint root"
    );
    assert!(
        !cone_verify(&rpc_a, CP, &sr50b_hex, std::slice::from_ref(&q_ma50), &proofs_a),
        "A's proof must fail against B's checkpoint root"
    );

    // ================= phase 5: A extends; full follower F joins A ==========
    for h in (A_BASE_H + 1)..=A_TIP_H {
        let (hash, _face, _root) = mine_block(&rpc_a, &ma_hex, h, &mut prev_a, &mut ts_a, "mine-a-tail");
        a_hashes.insert(h, hash);
    }
    let (a_tip_h, a_tip_hash) = tip_of(&rpc_a);
    assert_eq!(a_tip_h, A_TIP_H);
    assert_eq!(a_tip_hash, to_hex(&a_hashes[&A_TIP_H]));

    // F's rpc rides `:0` and is learned off its own
    // listening line; gossip None rides `:0`; --peer is A's LEARNED gossip
    // and --pin A's cert fingerprint (TLS-only gossip: a node refuses to
    // dial an unpinned peer).
    let mut node_f = Kid::new();
    let (f_out1, f_err1) = node_f.spawn(
        "follower",
        &dir_f,
        "127.0.0.1:0",
        None,
        Some(&gossip_a),
        Some(&pin_a),
        "fol-join",
    );
    let rpc_f = common::wait_listening_port(&f_out1, "node rpc listening on ", &f_err1);
    common::node_tls::register(&dir_f, &[&rpc_f]);
    let f_hash = wait_tip(&rpc_f, A_TIP_H, 90, "full follower F backfill from A");
    assert_eq!(f_hash, a_tip_hash, "F must hold A's exact tip");

    // pre-reorg: F proves at h=50 and produces A's proof bytes — the proof
    // is a function of the held state, not of who answers.
    let prove_f_pre = cone_prove(&rpc_f, CP, std::slice::from_ref(&q_ma50));
    let root_f_pre = assert_checkpoint_shape(&prove_f_pre, CP);
    assert_eq!(root_f_pre, sr50a_hex, "pre-reorg F holds A's checkpoint");
    assert_eq!(
        prove_f_pre.get("proofs").cloned().expect("proofs array"),
        proofs_a,
        "pre-reorg F proof must equal A's proof bytes"
    );
    assert_acct_parity(&rpc_a, &rpc_f, &ma_hex, "pre-reorg F/A account parity");
    assert_acct_miner_share(&rpc_f, &ma_hex, A_TIP_H, "pre-reorg F conservation");

    // ================= phase 6: the reorg — F switches to the taller B ======
    // Mechanism (genesis.rs): follower_on_tip sees B's taller tip ->
    // send_get(55); the batch's first prev does not chain onto A's tip ->
    // fork resolution demands the whole branch -> send_get(1) full pull;
    // the fork scan finds the shared prefix at 40; plan_reorg depth
    // 54-40=14 <= MAX_REORG_DEPTH; authority override executes the reorg.
    node_f.kill();
    wait_rpc_down(&rpc_f);
    // SAME-PORT restart — the post-reorg tip assertions keep
    // using rpc_f, so the respawn rebinds the LEARNED address explicitly
    // (now pointed at B's learned gossip); the learn pins the rebind.
    let (f_out2, f_err2) = node_f.spawn(
        "follower",
        &dir_f,
        &rpc_f,
        None,
        Some(&gossip_b),
        Some(&pin_b),
        "fol-reorg",
    );
    let rpc_f2 = common::wait_listening_port(&f_out2, "node rpc listening on ", &f_err2);
    assert_eq!(
        rpc_f2, rpc_f,
        "the same-port restart must rebind the learned rpc address"
    );
    common::node_tls::register(&dir_f, &[&rpc_f]);
    let f_hash2 = wait_tip(&rpc_f, B_TIP_H, 90, "F reorg onto B's taller branch");
    assert_eq!(
        f_hash2, b_tip_hash,
        "post-reorg F must hold B's exact tip hash"
    );
    let f_log = wait_log_contains(&f_out2, "REORG apply:", 30, "reorg banner");
    assert!(
        f_log.contains("REORG authority-override"),
        "the switch must ride the authority override; log:\n{f_log}"
    );
    assert!(
        f_log.contains(&format!("REORG apply: fork={FORK_H}")),
        "the fork point must be the shared prefix height; log:\n{f_log}"
    );
    // convergence invariants: A untouched, B untouched, F == B
    assert_eq!(tip_of(&rpc_a), (a_tip_h, a_tip_hash), "A must be untouched");
    assert_eq!(tip_of(&rpc_b), (b_tip_h, b_tip_hash.clone()), "B must be untouched");
    assert_eq!(tip_of(&rpc_f), (B_TIP_H, b_tip_hash), "F holds B's branch");

    // conservation after the reorg: heights 1..=40 belong to miner A (shared
    // prefix), 41..=56 to miner B — the union is exactly the full income.
    let esc_a: u64 = (1..=FORK_H).map(|h| coinbase_for(h).0).sum();
    let esc_b: u64 = (FORK_H + 1..=B_TIP_H).map(|h| coinbase_for(h).0).sum();
    let total: u64 = (1..=B_TIP_H).map(|h| coinbase_for(h).0).sum();
    let acct_fa = acct_obj(&rpc_f, &ma_hex);
    let acct_fb = acct_obj(&rpc_f, &mb_hex);
    assert_eq!(u64_field(&acct_fa, "balance", "F/MA"), 0);
    assert_eq!(u64_field(&acct_fa, "escrow_entries", "F/MA"), FORK_H);
    assert_eq!(u64_field(&acct_fa, "escrow", "F/MA"), esc_a);
    assert_eq!(u64_field(&acct_fb, "balance", "F/MB"), 0);
    assert_eq!(u64_field(&acct_fb, "escrow_entries", "F/MB"), B_TIP_H - FORK_H);
    assert_eq!(u64_field(&acct_fb, "escrow", "F/MB"), esc_b);
    assert_eq!(
        esc_a + esc_b,
        total,
        "miner escrow must sum to the total issued income after the reorg"
    );
    assert_acct_parity(&rpc_b, &rpc_f, &ma_hex, "post-reorg MA parity F/B");
    assert_acct_parity(&rpc_b, &rpc_f, &mb_hex, "post-reorg MB parity F/B");

    // ================= phase 7: post-reorg cone — proofs bind roots =========
    // F now holds B's chain segment below/at the checkpoint: its h=50 state
    // is B's state, its checkpoint root is B's header root.
    let prove_f_post = cone_prove(&rpc_f, CP, std::slice::from_ref(&q_mb50));
    let root_f_post = assert_checkpoint_shape(&prove_f_post, CP);
    assert_eq!(
        root_f_post, sr50b_hex,
        "post-reorg F proves against B's h=50 header root"
    );
    let proofs_f_post = prove_f_post.get("proofs").cloned().expect("proofs array");
    assert_eq!(
        proofs_f_post, proofs_b,
        "post-reorg F proof must equal B's proof bytes (checkpoint moved WITH the chain)"
    );

    // the reorged-away entry is a typed miss on the surviving chain
    let gone = cone_prove(&rpc_f, CP, std::slice::from_ref(&q_ma50));
    prove_err_contains(&gone, "MissingEntry", "miner A's h=50 entry died with the old branch");

    // the header anchor moved: F's h=50 snapshot serve carries B's header
    // carrier face — byte-identical to B's, different from A's orphaned one.
    let serve_f = rpc_raw(&rpc_f, &format!(r#"{{"snapshot":{{"height":{CP}}}}}"#));
    assert_eq!(
        serve_f.pointer("/snapshot/ok").and_then(Value::as_bool),
        Some(true),
        "replay serve below F's tip: {serve_f}"
    );
    assert_eq!(
        serve_f.pointer("/snapshot/state_root").and_then(Value::as_str),
        Some(sr50b_hex.as_str()),
        "F's h=50 serve must carry B's header root"
    );
    let serve_b = rpc_raw(&rpc_b, &format!(r#"{{"snapshot":{{"height":{CP}}}}}"#));
    let face_f = serve_f
        .pointer("/snapshot/anchor/face")
        .and_then(Value::as_str)
        .expect("F serve anchor face")
        .to_string();
    let face_b = serve_b
        .pointer("/snapshot/anchor/face")
        .and_then(Value::as_str)
        .expect("B serve anchor face")
        .to_string();
    assert_eq!(
        face_f, face_b,
        "F's h=50 header must be byte-identical to B's after the reorg"
    );
    assert_ne!(
        face_f, anchor50_face_a,
        "F's h=50 header must differ from A's orphaned checkpoint header"
    );

    // THE core assertions — proof binds root, root moved, old proof void:
    assert!(
        !cone_verify(&rpc_f, CP, &sr50b_hex, std::slice::from_ref(&q_ma50), &proofs_a),
        "STALE PROOF: A's pre-reorg proof must FAIL against the post-reorg \
         checkpoint root — this is the integration payoff"
    );
    assert!(
        cone_verify(&rpc_f, CP, &sr50b_hex, std::slice::from_ref(&q_mb50), &proofs_b),
        "FRESH PROOF: B's proof must verify against the post-reorg checkpoint"
    );
    assert!(
        cone_verify(&rpc_f, CP, &sr50a_hex, std::slice::from_ref(&q_ma50), &proofs_a),
        "the old proof still folds TRUE against its own old root: verify is \
         checkpoint-bound, so detection comes from the ANCHORING step (which \
         header is the chain's h=50 header), not from the fold itself"
    );

    // ================= phase 8: fast-sync replica cannot be reorged ========
    // Documented unreachable path: for a snapshot replica, follower_on_tip
    // short-circuits to catch-up pagination (no hash comparison) and every
    // BLKS batch goes through catchup_apply, where a foreign branch fails
    // the anchor prev-binding (ParentMismatch) and is refused — forever.
    // Two facts pin the fail-closed immobility across the restart:
    //   (a) catch-up rows are IN-MEMORY ONLY (replay_row never writes a
    //       ledger line; the durable state is the marker), so the restarted
    //       replica sits at tip height 0 on the genesis anchor until its
    //       uplink serves rows its anchor accepts;
    //   (b) pointed at B, the pull (B51..=56) never matches the pinned A50
    //       anchor, so no row ever lands: the tip stays (0, anchor) and the
    //       marker keeps serving A's envelope. A chain switch requires
    //       installing B's snapshot — by design.
    node_r.kill();
    wait_rpc_down(&rpc_r);
    // SAME-PORT restart — the immobility observations below
    // keep polling rpc_r, so the respawn rebinds the LEARNED address
    // explicitly (now pointed at B's learned gossip); the learn pins it.
    let (r_out2, r_err2) = node_r.spawn(
        "follower",
        &dir_r,
        &rpc_r,
        None,
        Some(&gossip_b),
        Some(&pin_b),
        "rep-follow-2",
    );
    let rpc_r2 = common::wait_listening_port(&r_out2, "node rpc listening on ", &r_err2);
    assert_eq!(
        rpc_r2, rpc_r,
        "the same-port restart must rebind the learned rpc address"
    );
    common::node_tls::register(&dir_r, &[&rpc_r]);
    let observe = Instant::now() + Duration::from_secs(12);
    while Instant::now() < observe {
        match tip_of_opt(&rpc_r) {
            Some((h, hash)) => assert_eq!(
                (h, hash.as_str()),
                (0, anchor_hex.as_str()),
                "fast-sync replica must NOT take the gossip'd taller branch \
                 (and must not die): tip moved to h{h}/{hash}"
            ),
            None => panic!("fast-sync replica died while refusing the foreign branch"),
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    // the marker is intact: still A's checkpoint envelope, byte-identical
    let reserve2 = rpc_raw(&rpc_r, &format!(r#"{{"snapshot":{{"height":{CP}}}}}"#));
    assert_eq!(
        reserve2.pointer("/snapshot/envelope").and_then(Value::as_str),
        Some(env50.as_str()),
        "the pinned marker must still be A's h=50 snapshot (no chain switch)"
    );
    assert_eq!(
        reserve2.pointer("/snapshot/state_root").and_then(Value::as_str),
        Some(sr50a_hex.as_str()),
        "the pinned marker must still carry A's checkpoint root"
    );

    // ---- stop all children ----
    node_a.kill();
    node_b.kill();
    node_r.kill();
    node_f.kill();
    std::fs::remove_dir_all(&base).ok();
}
