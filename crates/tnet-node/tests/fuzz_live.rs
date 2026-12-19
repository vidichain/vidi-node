// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Black-box fuzz over the bin-private
//! wire faces of `vidid-genesis` — real processes, real sockets, deterministic
//! scripted corpora.
//!
//! Surface A (verify delegation line loop): the ordering's `rpc_call_verify`
//! reads a LINE LOOP where `{"vrb":...}` heartbeats re-arm the quiet
//! deadline and the `{"vr":...}` answer returns. The drills point the
//! endpoint chain (hit-carried primary, `--miner-rpc`, `--verify-pool`) at
//! hostile scripted endpoints — heartbeat flood, half JSON, non-JSON lines,
//! multi-MiB junk lines, invalid UTF-8, permanent silence — and assert the
//! chain WALKS on every transport failure to a typed outcome, the wall time
//! respects the `TN_VERIFY_QUIET_SECS` budget (set to 2 s here), and the
//! node never hangs or dies. Positive controls: heartbeats genuinely re-arm
//! (the call outlives the first quiet window) and garbage lines do NOT kill
//! a healthy primary.
//!
//! Surface B ({"snapshot"}/{"snapshot_apply"}/{"cone"} RPC verbs): a real
//! ordering mines to the h=50 checkpoint, then hostile envelope / marker /
//! claim / proof corpora must each get ONE typed error line, the bad
//! snapshots must never install (no marker on disk), the bad proofs must
//! collapse to `verified: false` (never a panic — including the
//! usize::MAX merkle index), and the honest controls (snapshot serve +
//! apply + prove + state-free verify) must all pass untouched.
//!
//! Fleet contract: one binary, five tests, FleetLock + ReservedPort on every
//! spawn; children are killed and reaped on every exit path.

mod common;

use serde_json::{json, Value};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, pow_seed_v03, AssembleParams, BodyV03,
};
use tnet_core::validate::check_target_v2;
use tnet_core::START_BITS;

// ---------------- node process handling (kill on every exit path) ----------------

struct Kid {
    node: Option<Child>,
}

#[allow(clippy::too_many_arguments)]
impl Kid {
    /// Spawn one vidid-genesis. `gpu_active = false` sets TN_TEST_SKIP_GPU=1
    /// (cheap CPU-only acceptance); `gpu_active = true` REMOVES it (the
    /// verify delegation chain runs for real — no GPU work happens, the
    /// recompute is delegated to the scripted endpoints).
    /// rpc always rides `:0` (the caller learns the real
    /// address off the returned stdout path); gossip None rides `:0`
    /// directly (no consumer anywhere in this file).
    fn spawn(
        &mut self,
        mode: &str,
        data: &Path,
        gossip: Option<&str>,
        miner_rpc: Option<&str>,
        extra: &[String],
        gpu_active: bool,
        envs: &[(&str, String)],
    ) -> PathBuf {
        let stdout_log = data.join("node.out.log");
        let stderr_log = data.join("node.err.log");
        let out_f =
            File::create(&stdout_log).unwrap_or_else(|e| panic!("create stdout log: {e}"));
        let err_f =
            File::create(&stderr_log).unwrap_or_else(|e| panic!("create stderr log: {e}"));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode").arg(mode).arg("--data").arg(data);
        cmd.arg("--rpc").arg("127.0.0.1:0");
        if let Some(g) = gossip {
            cmd.arg("--gossip").arg(g);
        } else {
            // a node without --gossip would bind the
            // hardcoded 127.0.0.1:9212 default, and two coexisting nodes race
            // it (the loser now exits 2, fail-fast listeners).
            // the no-consumer case rides `:0` directly.
            cmd.arg("--gossip").arg("127.0.0.1:0");
        }
        if let Some(m) = miner_rpc {
            cmd.arg("--miner-rpc").arg(m);
        }
        // these drills pin the SINGLE-endpoint serial
        // delegation, so they opt into the explicit legacy spelling (the
        // production default is committee=2).
        cmd.arg("--verify-committee").arg("1");
        cmd.args(extra);
        if gpu_active {
            cmd.env_remove("TN_TEST_SKIP_GPU");
        } else {
            cmd.env("TN_TEST_SKIP_GPU", "1");
        }
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::from(out_f));
        cmd.stderr(Stdio::from(err_f));
        let child = cmd.spawn().unwrap_or_else(|e| panic!("spawn vidid-genesis: {e}"));
        self.node = Some(child);
        stdout_log
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.node.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for Kid {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Process must still be running AND the rpc loop must still answer status.
fn assert_alive(kid: &mut Kid, addr: &str, phase: &str) {
    let still_running = match kid.node.as_mut().map(|c| c.try_wait()) {
        Some(Ok(status)) => status.is_none(),
        Some(Err(e)) => panic!("assert_alive: try_wait: {e}"),
        None => panic!("assert_alive: node not spawned"),
    };
    assert!(still_running, "the node process DIED during [{phase}]");
    let v = rpc_call(addr, r#"{"status":null}"#, Duration::from_secs(30));
    assert!(
        v.get("status").is_some(),
        "the node rpc stopped answering status during [{phase}]: {v}"
    );
}

// ---------------- rpc + readiness helpers ----------------

fn rpc_call(addr: &str, body: &str, read_timeout: Duration) -> Value {
    // TLS-only RPC face (mainnet identity): pinned TLS 1.3 dial via the
    // registered data dir; no half-close on TLS, so no plaintext
    // drain-to-EOF dance — the node closes when the stream drops.
    let mut stream =
        common::node_tls::dial(addr).unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    stream.sock.set_read_timeout(Some(read_timeout)).ok();
    stream
        .sock
        .set_write_timeout(Some(Duration::from_secs(30)))
        .ok();
    stream
        .write_all(body.as_bytes())
        .unwrap_or_else(|e| panic!("rpc send {addr}: {e}"));
    stream
        .write_all(b"\n")
        .unwrap_or_else(|e| panic!("rpc send {addr}: {e}"));
    stream.flush().ok();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("rpc read {addr} for {body}: {e}"));
    let line = line.trim();
    assert!(!line.is_empty(), "rpc {addr}: empty answer for {body}");
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("rpc {addr}: bad json for {body}: {e} ({line})"))
}

fn read_log(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_secs()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = hex_to_bytes(s).unwrap_or_else(|e| panic!("bad hex32: {e}"));
    <[u8; 32]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("hex32 not 32B"))
}

fn fresh_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_nanos();
    let d = std::env::temp_dir().join(format!("fz_{label}_{}", nanos));
    std::fs::create_dir_all(&d).expect("temp data dir");
    d
}

/// An address that (almost certainly) refuses connections: bind a listener
/// on `:0`, read the port, then DROP the listener — nothing listens there
/// afterwards, and that is the POINT (this is the node's `--miner-rpc` in
/// the A/B drill: a deliberately-dead upstream the node must survive). This
/// is a semantic dead address, not a spawn port — the release race is the
/// feature, so it is implemented locally instead of via the fleet reserve
/// helper.
fn dead_port() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("dead-port bind");
    let addr = l.local_addr().expect("dead-port addr").to_string();
    drop(l);
    addr
}

// ---------------- scripted verify endpoints ----------------

/// What an honest endpoint answers for the CURRENT block under test; filled
/// after the block is built (the endpoint is spawned before the node).
#[derive(Clone)]
struct Answer {
    toks: Vec<i64>,
    ld: String,
    ps: String,
}

type AnswerCell = Arc<Mutex<Option<Answer>>>;

struct EpCfg {
    /// Raw line payloads written after the request is read (a newline is
    /// appended to each), `delay_ms` apart.
    lines: Vec<Vec<u8>>,
    delay_ms: u64,
    /// When set (and the cell holds an Answer), an honest `{"vr":...}` line
    /// follows the scripted lines.
    honest: Option<AnswerCell>,
}

struct EpHandle {
    addr: String,
    requests: Arc<AtomicUsize>,
    release: Option<mpsc::Sender<()>>,
}

impl Drop for EpHandle {
    fn drop(&mut self) {
        if let Some(r) = self.release.take() {
            drop(r); // Disconnected ends the responder's hold loop
        }
        // wake the accept loop so the thread observes the release
        let _ = TcpStream::connect(&self.addr);
    }
}

/// Direct-bind a free `:0` port and serve the scripted answers until the
/// guard drops — the bound socket IS the address (an in-process fake
/// endpoint, nothing to race; the old reserve->drop->bind handoff is gone).
fn spawn_endpoint(cfg: EpCfg) -> EpHandle {
    let listener =
        TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("ep bind: {e}"));
    let addr = listener
        .local_addr()
        .expect("ep local_addr")
        .to_string();
    let requests = Arc::new(AtomicUsize::new(0));
    let (rel_tx, rel_rx) = mpsc::channel::<()>();
    let req_c = requests.clone();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_t = done.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if done_t.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = stream else { break };
            req_c.fetch_add(1, Ordering::SeqCst);
            let mut req_line = String::new();
            {
                let mut reader = BufReader::new(stream.try_clone().expect("ep try_clone"));
                if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
                    continue;
                }
            }
            let req: Value = serde_json::from_str(req_line.trim()).unwrap_or(Value::Null);
            let mut w = stream;
            for l in &cfg.lines {
                std::thread::sleep(Duration::from_millis(cfg.delay_ms));
                let _ = w.write_all(l);
                let _ = w.write_all(b"\n");
                let _ = w.flush();
            }
            let mut answered = false;
            if let Some(cell) = &cfg.honest {
                let a = cell.lock().expect("answer lock").clone();
                if let Some(a) = a {
                    // an unsigned ok is now a typed refusal, so the
                    // honest endpoint signs with the drill-key keypair.
                    let (sk, pk) = drill_keypair();
                    let resp = signed_vr(&req, &a.toks, &a.ld, &a.ps, true, &sk, &pk);
                    let _ = w.write_all(format!("{resp}\n").as_bytes());
                    let _ = w.flush();
                    answered = true;
                }
            }
            if answered {
                continue; // the ordering got its answer; serve the next conn
            }
            // hold the connection open until the guard drops: a silent or
            // garbage-only script must keep the ordering's read parked until
            // the quiet deadline fires on ITS side (that is the semantics
            // under test).
            loop {
                match rel_rx.try_recv() {
                    Ok(_) | Err(mpsc::TryRecvError::Disconnected) => break,
                    Err(mpsc::TryRecvError::Empty) => {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        }
    });
    EpHandle { addr, requests, release: Some(rel_tx) }
}

fn l(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

fn giant_json_line(mib: usize) -> Vec<u8> {
    let mut v = l("{\"junk\":\"");
    v.extend(std::iter::repeat_n(b'A', mib * 1024 * 1024));
    v.extend_from_slice(b"\"}");
    v
}

// ---------------- honest block builder (verify-delegated shape) ----------------

/// The honest fake must SIGN its verdict (committee=1 refuses
/// unsigned answers now), so the drill miner is a real keypair — the block's
/// miner field is that key's address and the response carries its pk/sig.
fn drill_keypair() -> (Vec<u8>, Vec<u8>) {
    tnet_core::keys::keypair_from_seed(&[0xB2u8; 32])
}

fn drill_miner() -> [u8; 33] {
    let (_sk, pk) = drill_keypair();
    tnet_core::v03::addr_bytes_of_pk(&pk)
}

/// The fixture signs over the PRODUCT pow-digest formula
/// (`tnet_core::validate::pow_digest_of`) — the exact bytes the node's
/// cheap-layer recompute checks and the endpoint must echo. The pow domain
/// tag moved with the network identity (vidi/test -> vidi/mainnet), so this
/// wrapper calls the product code instead of hand-rolling the serialization:
/// a hand-rolled copy drifts exactly when the identity flips.
fn pow_digest_of(ld_hex: &str, toks: &[i64]) -> String {
    tnet_core::validate::pow_digest_of(toks, ld_hex)
}

/// A signed `{"vr":…}` verdict over the request's block fields.
fn signed_vr(
    req: &Value,
    toks: &[i64],
    ld: &str,
    ps: &str,
    ok: bool,
    sk: &[u8],
    pk: &[u8],
) -> Value {
    let v = &req["verify"];
    let seed_b = hex_to_bytes(v["seed"].as_str().unwrap_or("")).unwrap_or_default();
    let miner_b = hex_to_bytes(v["miner"].as_str().unwrap_or("")).unwrap_or_default();
    let nonce = v["nonce"].as_u64().unwrap_or(0);
    let height = v["height"].as_u64().unwrap_or(0);
    let pd = if ok { pow_digest_of(ld, toks) } else { String::new() };
    let mut vr = json!({
        "ok": ok,
        "err": if ok { Value::Null } else { Value::from("simulated rejection") },
        "toks": if ok { Value::from(toks.to_vec()) } else { Value::Null },
        "logits_digest": if ok { Value::from(ld.to_string()) } else { Value::Null },
        "pow_digest": if ok { Value::from(pd.clone()) } else { Value::Null },
        "prompt_sha": if ok { Value::from(ps.to_string()) } else { Value::Null },
    });
    if seed_b.len() == 32 && miner_b.len() == 33 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&seed_b);
        let mut miner = [0u8; 33];
        miner.copy_from_slice(&miner_b);
        let fields = tnet_core::keys::VrSignFields {
            seed: &seed,
            nonce,
            height,
            miner: &miner,
            ok,
            toks: if ok { toks } else { &[] },
            logits_digest_hex: if ok { ld } else { "" },
            pow_digest_hex: if ok { pd.as_str() } else { "" },
            prompt_sha_hex: if ok { ps } else { "" },
            extra: &[],
        };
        if let Ok(sig) = tnet_core::keys::vr_sig_sign(sk, &fields) {
            vr["pk"] = Value::from(to_hex(pk));
            vr["sig"] = Value::from(to_hex(&sig));
        }
    }
    json!({ "vr": vr })
}

/// Build one v0.3 block whose cheap layers are fully honest (seed recompute,
/// pow target at START_BITS) and whose GPU layer (toks / logits_digest /
/// prompt_sha) is chosen BY THE TEST — the returned values are exactly what
/// an honest endpoint must echo for the recompute comparison to pass.
fn build_hit_block(
    height: u64,
    prev_hex: &str,
    miner: [u8; 33],
    toks: [i64; 4],
) -> (String, String, String, String, Vec<i64>) {
    let prev_bytes = hex_to_bytes(prev_hex).expect("prev hex");
    assert_eq!(prev_bytes.len(), 32, "tip hash must decode to 32 bytes");
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&prev_bytes);
    let params = AssembleParams {
        height,
        prev,
        ts: now_unix() + height,
        bits: START_BITS as u8,
        miner,
        state_root: None,
        // the header's fee face follows the same schedule the
        // node's accept path demands (0 in the legacy era); an empty body
        // burns nothing
        base_fee: common::drill_block_base_fee(height),
        fee_burned: 0,
    };
    let body = BodyV03 { service_vouches: vec![], txs: Vec::new(), seals: Vec::new(), vouches: Vec::new(), seal_votes: Vec::new()};
    let mut block =
        assemble_block(&params, &body).unwrap_or_else(|e| panic!("assemble h{height}: {e}"));
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce)
        .unwrap_or_else(|e| panic!("seed h{height}: {e}"));
    // the unit's prompt_sha is bound to the seed — the fixture
    // DERIVES it and puts it in the unit (earlier it echoed the zero field).
    let ps_bytes: [u8; 32] = {
        let v = tnet_core::validate::prompt_sha_of(&to_hex(&block.header.unit.seed))
            .unwrap_or_else(|e| panic!("prompt_sha_of h{height}: {e}"));
        let raw = hex_to_bytes(&v).expect("ps hex");
        let mut a = [0u8; 32];
        a.copy_from_slice(&raw);
        a
    };
    block.header.unit.prompt_sha = ps_bytes;
    let ps_hex = to_hex(&ps_bytes);
    // logits_digest derives from a salted hash so the pow digest can be
    // re-mined cheaply until it meets START_BITS
    let ld_base = format!("fz-ld-{height}");
    let toks_vec = toks.to_vec();
    let (ld_hex, pd_hex) = {
        let mut salt: u32 = 0;
        loop {
            let ld_hex = to_hex(&{
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(ld_base.as_bytes());
                h.update(salt.to_le_bytes());
                h.finalize()
            });
            let pd_hex = pow_digest_of(&ld_hex, &toks_vec);
            if check_target_v2(&pd_hex, START_BITS as usize) {
                break (ld_hex, pd_hex);
            }
            salt = salt.wrapping_add(1);
        }
    };
    block.header.unit.toks = toks_vec.clone();
    block.header.unit.logits_digest = hex_to_bytes(&ld_hex).expect("ld hex").try_into().expect("ld 32B");
    block.header.unit.pow_digest = hex_to_bytes(&pd_hex).expect("pd hex").try_into().expect("pd 32B");
    let face = encode_block_v03(&block).unwrap_or_else(|e| panic!("encode h{height}: {e}"));
    let hash = block_hash_v03(&block).unwrap_or_else(|e| panic!("hash h{height}: {e}"));
    (to_hex(&face), to_hex(&hash), ld_hex, ps_hex, toks_vec)
}

fn submit_hit(addr: &str, face: &str, verify_rpc: &str) -> Value {
    let req = format!(r#"{{"hit":{{"face":"{face}","verify_rpc":"{verify_rpc}"}}}}"#);
    rpc_call(addr, &req, Duration::from_secs(120))
}

fn get_tip(addr: &str) -> (u64, String) {
    let v = rpc_call(addr, r#"{"tip":null}"#, Duration::from_secs(30));
    let tip = v.get("tip").cloned().unwrap_or_else(|| panic!("tip response missing: {v}"));
    (
        tip.get("height").and_then(Value::as_u64).expect("tip height"),
        tip.get("hash").and_then(Value::as_str).expect("tip hash").to_string(),
    )
}

/// The quiet-deadline budget the drills run under: TN_VERIFY_QUIET_SECS=2 on
/// every spawned ordering.
const QUIET: Duration = Duration::from_secs(2);

/// the verify node rides `:0` on rpc and `:0` on gossip
/// (no gossip consumer); the caller learns the rpc address off the
/// returned (stdout, stderr) pair — the learn IS the readiness gate.
fn spawn_verify_node(kid: &mut Kid, miner_rpc: &str, extra: &[String]) -> (PathBuf, PathBuf) {
    let dir = fresh_dir(&format!("v{}", now_unix() % 100_000));
    let stdout = kid.spawn(
        "ordering",
        &dir,
        None,
        Some(miner_rpc),
        extra,
        true, // GPU path ACTIVE: the verify delegation chain must run
        &[("TN_VERIFY_QUIET_SECS", QUIET.as_secs().to_string())],
    );
    (stdout, dir.join("node.err.log"))
}

// ===========================================================================
// Surface A drills
// ===========================================================================

/// Chain walk over three hostile flavors to an honest tail: silent primary,
/// garbage-then-silence fallback, multi-MiB junk pool endpoint, honest pool
/// endpoint. Every transport failure falls back exactly once, the block is
/// accepted via the honest tail, and the total wall time is bounded by the
/// quiet budget (nothing hangs toward the legacy 600 s wedge).
#[test]
fn verify_chain_walks_hostile_endpoints_to_honest_tail() {
    let _fleet = common::FleetLock::acquire("verify_chain_walks_hostile_endpoints_to_honest_tail");

    // hostile primary: accepts, reads, never answers
    let ep_silent = spawn_endpoint(EpCfg {
        lines: Vec::new(),
        delay_ms: 0,
        honest: None,
    });
    // hostile fallback: junk lines (non-JSON, unrelated JSON, half JSON)
    // then eternal silence
    let ep_garbage = spawn_endpoint(EpCfg {
        lines: vec![
            l("totally not json"),
            l("{\"nope\":1}"),
            l("{\"vrb\":123}"), // valid JSON heartbeat shape, then silence
            l("{\"vr\":{\"ok\":tr"), // half JSON: unparseable, must be skipped
        ],
        delay_ms: 60,
        honest: None,
    });
    // hostile pool[0]: a valid 2 MiB JSON line without vr/vrb keys, then silence
    let ep_giant = spawn_endpoint(EpCfg {
        lines: vec![giant_json_line(2)],
        delay_ms: 100,
        honest: None,
    });
    // honest pool[1]: answers once the block under test is known
    let honest_cell: AnswerCell = Arc::new(Mutex::new(None));
    let ep_honest = spawn_endpoint(EpCfg {
        lines: Vec::new(),
        delay_ms: 0,
        honest: Some(honest_cell.clone()),
    });

    let pool = format!("{},{}", ep_giant.addr, ep_honest.addr);
    let mut kid = Kid { node: None };
    // rpc rides `:0` — the learn IS the readiness gate;
    // gossip has no consumer and rides `:0` inside the spawn.
    let (stdout_log, stderr_log) = {
        let m = ep_garbage.addr.clone(); // chain: silent -> garbage -> pool
        let p = pool.clone();
        spawn_verify_node(&mut kid, &m, &["--verify-pool".to_string(), p])
    };
    let rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    // the RPC face is TLS-only (mainnet identity): pin the data-dir cert
    common::node_tls::register(stdout_log.parent().expect("data dir"), &[&rpc]);

    let (tip_height, tip_hash) = get_tip(&rpc);
    assert_eq!(tip_height, 0, "the chain must start empty");
    let (face, _hash, ld_hex, ps_hex, toks_v) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), [11, 22, 33, 44]);
    *honest_cell.lock().expect("cell") =
        Some(Answer { toks: toks_v, ld: ld_hex, ps: ps_hex });

    let t0 = Instant::now();
    let hitr = submit_hit(&rpc, &face, &ep_silent.addr);
    let elapsed = t0.elapsed();
    assert_eq!(
        hitr.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(true),
        "the chain must walk every hostile endpoint to the honest tail: {hitr}"
    );
    assert_eq!(hitr.pointer("/hitr/height").and_then(Value::as_u64), Some(1));
    // every hostile endpoint was contacted exactly once, the honest tail once
    assert_eq!(ep_silent.requests.load(Ordering::SeqCst), 1, "silent primary");
    assert_eq!(ep_garbage.requests.load(Ordering::SeqCst), 1, "garbage fallback");
    assert_eq!(ep_giant.requests.load(Ordering::SeqCst), 1, "giant pool endpoint");
    assert_eq!(ep_honest.requests.load(Ordering::SeqCst), 1, "honest pool endpoint");
    // the wall time must respect the quiet budget: 3 hostile hops x quiet
    // (2 s) plus honest round trip — far from the legacy 600 s wedge
    assert!(
        elapsed < Duration::from_secs(45),
        "the chain walk took {elapsed:?} — the quiet deadline did not fire"
    );
    // the log must show exactly the three transport fallbacks
    let log = read_log(&stdout_log);
    assert_eq!(
        log.matches("falling back").count(),
        3,
        "exactly three transport-failure hops expected; log:\n{log}"
    );
    assert!(
        log.contains("test_skip_gpu=false"),
        "this drill must run the GPU acceptance path ACTIVE:\n{log}"
    );
    assert_alive(&mut kid, &rpc, "after the hostile chain walk");
    kid.kill();
    std::fs::remove_dir_all(
        stdout_log.parent().expect("data dir"),
    )
    .ok();
}

/// Heartbeat flood: twenty `{"vrb":...}` lines at 150 ms outlive the first
/// 2 s quiet window (re-arm works — the call does NOT cut at ~2 s), then the
/// silence after the flood is cut by the deadline and the chain walks to the
/// honest fallback. Two-sided wall-time bound pins both semantics.
#[test]
fn verify_heartbeat_flood_rearms_then_quiet_cuts() {
    let _fleet = common::FleetLock::acquire("verify_heartbeat_flood_rearms_then_quiet_cuts");

    let flood_lines: Vec<Vec<u8>> = (0..20)
        .map(|i| l(&format!("{{\"vrb\":{{\"phase\":\"spin\",\"i\":{i}}}}}")))
        .collect();
    let ep_flood = spawn_endpoint(EpCfg {
        lines: flood_lines,
        delay_ms: 150, // 20 x 150 ms = 3 s of liveness
        honest: None,
    });
    let honest_cell: AnswerCell = Arc::new(Mutex::new(None));
    let ep_honest = spawn_endpoint(EpCfg {
        lines: Vec::new(),
        delay_ms: 0,
        honest: Some(honest_cell.clone()),
    });

    let mut kid = Kid { node: None };
    // rpc rides `:0` — the learn IS the readiness gate;
    // gossip has no consumer and rides `:0` inside the spawn.
    let (stdout_log, stderr_log) = {
        let m = ep_honest.addr.clone(); // chain: flood (primary) -> honest
        spawn_verify_node(&mut kid, &m, &[])
    };
    let rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    // the RPC face is TLS-only (mainnet identity): pin the data-dir cert
    common::node_tls::register(stdout_log.parent().expect("data dir"), &[&rpc]);

    let (tip_height, tip_hash) = get_tip(&rpc);
    let (face, _hash, ld_hex, ps_hex, toks_v) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), [1, 2, 3, 4]);
    *honest_cell.lock().expect("cell") =
        Some(Answer { toks: toks_v, ld: ld_hex, ps: ps_hex });

    let t0 = Instant::now();
    let hitr = submit_hit(&rpc, &face, &ep_flood.addr);
    let elapsed = t0.elapsed();
    assert_eq!(
        hitr.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(true),
        "the flood must be survived via the honest fallback: {hitr}"
    );
    // LOWER bound: without re-arm the quiet deadline would have cut at ~2 s;
    // the call must have outlived the whole 3 s flood.
    assert!(
        elapsed >= Duration::from_millis(4500),
        "the call returned after {elapsed:?} — heartbeats did NOT re-arm the deadline"
    );
    // UPPER bound: the silence after the flood must be cut by the deadline,
    // not held forever.
    assert!(
        elapsed < Duration::from_secs(35),
        "the call took {elapsed:?} — the post-flood silence was not cut"
    );
    assert_eq!(ep_flood.requests.load(Ordering::SeqCst), 1, "flood primary");
    assert_eq!(ep_honest.requests.load(Ordering::SeqCst), 1, "honest fallback");
    let log = read_log(&stdout_log);
    let hb = log.matches("verify heartbeat").count();
    assert!(
        hb >= 10,
        "the ordering must log the heartbeats it consumed (got {hb}); log:\n{log}"
    );
    assert_eq!(
        log.matches("falling back").count(),
        1,
        "exactly one transport failure (post-flood deadline); log:\n{log}"
    );
    assert_alive(&mut kid, &rpc, "after the heartbeat flood");
    kid.kill();
    std::fs::remove_dir_all(stdout_log.parent().expect("data dir")).ok();
}

/// All-hostile chain: invalid UTF-8 (fast transport error), junk lines then
/// silence, permanent silence, giant junk line — the block is rejected with
/// the typed delegation-failure error, nothing panics, the node stays alive,
/// and the wall time respects 4 hops x quiet budget.
#[test]
fn verify_all_hostile_chain_rejects_typed() {
    let _fleet = common::FleetLock::acquire("verify_all_hostile_chain_rejects_typed");

    // invalid UTF-8: read_line errors immediately (fast transport error)
    let ep_utf8 = spawn_endpoint(EpCfg {
        lines: vec![vec![0xff, 0xfe, b'x', b'y', 0x00]],
        delay_ms: 20,
        honest: None,
    });
    let ep_junk = spawn_endpoint(EpCfg {
        lines: vec![l("garbage"), l("{\"vr\":{\"ok\":tr")],
        delay_ms: 40,
        honest: None,
    });
    let ep_silent = spawn_endpoint(EpCfg {
        lines: Vec::new(),
        delay_ms: 0,
        honest: None,
    });
    let ep_giant = spawn_endpoint(EpCfg {
        lines: vec![giant_json_line(1)],
        delay_ms: 50,
        honest: None,
    });

    let pool = format!("{},{}", ep_silent.addr, ep_giant.addr);
    let mut kid = Kid { node: None };
    // rpc rides `:0` — the learn IS the readiness gate;
    // gossip has no consumer and rides `:0` inside the spawn.
    let (stdout_log, stderr_log) = {
        let m = ep_junk.addr.clone(); // chain: utf8 -> junk -> silent -> giant
        let p = pool.clone();
        spawn_verify_node(&mut kid, &m, &["--verify-pool".to_string(), p])
    };
    let rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    // the RPC face is TLS-only (mainnet identity): pin the data-dir cert
    common::node_tls::register(stdout_log.parent().expect("data dir"), &[&rpc]);

    let (tip_height, tip_hash) = get_tip(&rpc);
    let (face, _hash, _ld, _ps, _toks) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), [5, 6, 7, 8]);

    let t0 = Instant::now();
    let hitr = submit_hit(&rpc, &face, &ep_utf8.addr);
    let elapsed = t0.elapsed();
    assert_eq!(
        hitr.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(false),
        "an all-hostile chain must reject the block: {hitr}"
    );
    let err = hitr.pointer("/hitr/err").and_then(Value::as_str).unwrap_or_default();
    assert!(
        err.contains("GPU verify delegation failed"),
        "the typed transport boundary must surface: {err:?}"
    );
    assert_eq!(ep_utf8.requests.load(Ordering::SeqCst), 1);
    assert_eq!(ep_junk.requests.load(Ordering::SeqCst), 1);
    assert_eq!(ep_silent.requests.load(Ordering::SeqCst), 1);
    assert_eq!(ep_giant.requests.load(Ordering::SeqCst), 1);
    assert!(
        elapsed < Duration::from_secs(45),
        "the all-hostile walk took {elapsed:?} — a deadline did not fire"
    );
    let log = read_log(&stdout_log);
    assert_eq!(log.matches("falling back").count(), 3, "three hops, then dry; log:\n{log}");
    assert!(
        log.contains("no endpoint left"),
        "the chain must name its exhaustion loudly; log:\n{log}"
    );
    assert_alive(&mut kid, &rpc, "after the all-hostile walk");
    kid.kill();
    std::fs::remove_dir_all(stdout_log.parent().expect("data dir")).ok();
}

/// Wire-forward tolerance: a primary that sends non-JSON lines, an unrelated
/// JSON object, a 1 MiB junk JSON line, a half-JSON `{vr` line and a
/// non-object heartbeat, and THEN the honest answer — must be accepted via
/// that same primary with NO fallback. The garbage must not kill the line
/// loop; the answer must still land.
#[test]
fn verify_garbage_lines_then_honest_answer_accepted() {
    let _fleet = common::FleetLock::acquire("verify_garbage_lines_then_honest_answer_accepted");

    let honest_cell: AnswerCell = Arc::new(Mutex::new(None));
    let ep_mixed = spawn_endpoint(EpCfg {
        lines: vec![
            l("totally not json"),
            l("{\"nope\":1}"),
            giant_json_line(1),
            l("{\"vr\":{\"ok\":tr"),       // half JSON: skipped, not fatal
            l("{\"vrb\":\"spin\"}"),        // heartbeat keeps it alive
        ],
        delay_ms: 40,
        honest: Some(honest_cell.clone()),
    });

    let mut kid = Kid { node: None };
    // rpc rides `:0` — the learn IS the readiness gate;
    // gossip has no consumer and rides `:0` inside the spawn.
    let (stdout_log, stderr_log) = {
        let d = dead_port(); // the fallback must NEVER be contacted
        spawn_verify_node(&mut kid, &d, &[])
    };
    let rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    // the RPC face is TLS-only (mainnet identity): pin the data-dir cert
    common::node_tls::register(stdout_log.parent().expect("data dir"), &[&rpc]);

    let (tip_height, tip_hash) = get_tip(&rpc);
    let (face, hash, ld_hex, ps_hex, toks_v) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), [9, 10, 11, 12]);
    *honest_cell.lock().expect("cell") =
        Some(Answer { toks: toks_v, ld: ld_hex, ps: ps_hex });

    let hitr = submit_hit(&rpc, &face, &ep_mixed.addr);
    assert_eq!(
        hitr.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(true),
        "garbage lines must not kill a healthy primary: {hitr}"
    );
    assert_eq!(hitr.pointer("/hitr/hash").and_then(Value::as_str), Some(hash.as_str()));
    assert_eq!(ep_mixed.requests.load(Ordering::SeqCst), 1, "primary serves the one verify");
    let log = read_log(&stdout_log);
    assert!(
        !log.contains("falling back"),
        "garbage tolerance must not fall back; log:\n{log}"
    );
    assert!(log.contains("verify heartbeat"), "the heartbeat line must be consumed; log:\n{log}");
    assert_alive(&mut kid, &rpc, "after the garbage tolerance drill");
    kid.kill();
    std::fs::remove_dir_all(stdout_log.parent().expect("data dir")).ok();
}

// ===========================================================================
// Surface B drills: {"snapshot"} / {"snapshot_apply"} / {"cone"}
// ===========================================================================

// -- mining helpers (skip_gpu template -> assemble -> hit), panic_dos shape --

fn template_call(addr: &str, miner_hex: &str) -> Value {
    rpc_call(addr, &format!(r#"{{"template":{{"miner":"{miner_hex}"}}}}"#), Duration::from_secs(30))
        .get("template")
        .cloned()
        .unwrap_or_else(|| panic!("template response missing template object"))
}

fn assemble_from_template(tpl: &Value, ts: u64) -> String {
    let height = tpl.get("height").and_then(Value::as_u64).expect("template height");
    let prev = hex32(tpl.get("prev").and_then(Value::as_str).expect("template prev"));
    let bits = tpl.get("bits").and_then(Value::as_u64).expect("template bits") as u8;
    let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    let base_fee = tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0);
    let fee_burned = tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0);
    let miner = {
        let b = hex_to_bytes(tpl.get("miner").and_then(Value::as_str).expect("miner echo"))
            .expect("miner hex");
        <[u8; 33]>::try_from(b.as_slice()).expect("miner not 33B")
    };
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
        &BodyV03 { service_vouches: vec![], txs: vec![], seals: vec![], vouches: vec![], seal_votes: vec![]},
    )
    .unwrap_or_else(|e| panic!("assemble template block h{height}: {e}"));
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    to_hex(&encode_block_v03(&block).expect("encode block"))
}

/// The {"snapshot"} corpus must refuse every hostile height with one typed
/// error line; the {"cone"} corpus must refuse every hostile op/query/proof
/// shape, collapse bad proofs to `verified: false` (never a panic — including
/// the usize::MAX merkle index), and the honest controls must all pass.
#[test]
fn snapshot_and_cone_verb_corpus() {
    let _fleet = common::FleetLock::acquire("snapshot_and_cone_verb_corpus");

    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
    let miner_hex = to_hex(&miner);

    // ---- node A: mine to the h=50 checkpoint -----------------------------
    // rpc rides `:0` — the learn IS the readiness gate;
    // gossip rides `:0` (no consumer); --miner-rpc is the deliberately-dead
    // address (dead_port's whole point).
    let dir_a = fresh_dir("node_a");
    let mut a = Kid { node: None };
    let (stdout_a, stderr_a) = (
        a.spawn(
            "ordering",
            &dir_a,
            None,
            Some(&dead_port()),
            &[],
            false, // TN_TEST_SKIP_GPU=1: CPU-only chain build
            &[],
        ),
        dir_a.join("node.err.log"),
    );
    let addr_a = common::wait_listening_port(&stdout_a, "node rpc listening on ", &stderr_a);
    common::node_tls::register(&dir_a, &[&addr_a]);
    let mut prev_ts = 0u64;
    for h in 1..=50u64 {
        let tpl = template_call(&addr_a, &miner_hex);
        let ts = tpl
            .get("prev_ts")
            .and_then(Value::as_u64)
            .map(|p| p + 1)
            .unwrap_or_else(|| prev_ts + 1);
        let face = assemble_from_template(&tpl, ts);
        let hit = rpc_call(&addr_a, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#), Duration::from_secs(30));
        assert_eq!(
            hit.pointer("/hitr/ok").and_then(Value::as_bool),
            Some(true),
            "h={h} accept: {hit}"
        );
        prev_ts = ts;
    }
    assert_eq!(get_tip(&addr_a).0, 50, "node A must sit at the h=50 checkpoint");

    // ---- {"snapshot"} hostile corpus -------------------------------------
    let snap_bad: Vec<(String, String)> = vec![
        (r#"{"snapshot":{}}"#.into(), "missing height".into()),
        (r#"{"snapshot":{"height":null}}"#.into(), "missing height".into()),
        (r#"{"snapshot":{"height":"50"}}"#.into(), "missing height".into()),
        (r#"{"snapshot":{"height":-50}}"#.into(), "missing height".into()),
        (r#"{"snapshot":{"height":1.5}}"#.into(), "missing height".into()),
        (r#"{"snapshot":{"height":true}}"#.into(), "missing height".into()),
        (r#"{"snapshot":{"height":0}}"#.into(), "not a checkpoint".into()),
        (r#"{"snapshot":{"height":49}}"#.into(), "not a checkpoint".into()),
        (r#"{"snapshot":{"height":51}}"#.into(), "not a checkpoint".into()),
        (r#"{"snapshot":{"height":100}}"#.into(), "not servable".into()),
        (r#"{"snapshot":{"height":18446744073709551615}}"#.into(), "not a checkpoint".into()),
        // u64::MAX % 50 == 15, so it refuses as non-checkpoint; a multiple of
        // 50 beyond the tip hits the servability wall instead
        (r#"{"snapshot":{"height":18446744073709551600}}"#.into(), "not servable".into()),
    ];
    let mut snap_refusals = 0usize;
    for (body, needle) in &snap_bad {
        let v = rpc_call(&addr_a, body, Duration::from_secs(30));
        assert_eq!(
            v.pointer("/snapshot/ok").and_then(Value::as_bool),
            Some(false),
            "snapshot corpus {body}: must refuse"
        );
        let err = v.pointer("/snapshot/err").and_then(Value::as_str)
            .unwrap_or_else(|| panic!("snapshot corpus {body}: err must be typed text: {v}"));
        assert!(err.contains(needle.as_str()), "snapshot corpus {body}: err {err:?} lacks {needle:?}");
        snap_refusals += 1;
    }

    // ---- {"cone"} hostile corpus (decode-shape refusals) ------------------
    let escrow_q = format!(r#"{{"addr":"{miner_hex}","field":"escrow","credited_height":50}}"#);
    let zeros32 = "00".repeat(32);
    let verify_shell = |cp_root: &str, proofs_js: &str| {
        format!(
            r#"{{"cone":{{"op":"verify","height":50,"checkpoint":{{"height":50,"state_root":"{cp_root}"}},"queries":[{escrow_q}],"proofs":{proofs_js}}}}}"#
        )
    };
    let cone_bad: Vec<(String, String)> = vec![
        (r#"{"cone":{}}"#.into(), "missing op".into()),
        (r#"{"cone":{"op":"prove"}}"#.into(), "missing height".into()),
        (r#"{"cone":{"height":50,"queries":[]}}"#.into(), "missing op".into()),
        (r#"{"cone":{"op":"nope","height":50}}"#.into(), "unknown cone op".into()),
        (r#"{"cone":{"op":"prove","height":50}}"#.into(), "missing queries array".into()),
        (r#"{"cone":{"op":"prove","height":50,"queries":"nope"}}"#.into(), "missing queries array".into()),
        (
            format!(r#"{{"cone":{{"op":"prove","height":51,"queries":[{escrow_q}]}}}}"#),
            "not a checkpoint".into(),
        ),
        (
            r#"{"cone":{"op":"prove","height":50,"queries":[{"addr":"zz","field":"balance"}]}}"#.into(),
            "query:".into(),
        ),
        (
            r#"{"cone":{"op":"prove","height":50,"queries":[{"addr":"aabb","field":"balance"}]}}"#.into(),
            "not 33B".into(),
        ),
        (
            format!(r#"{{"cone":{{"op":"prove","height":50,"queries":[{{"addr":"{miner_hex}","field":"wat"}}]}}}}"#),
            "unknown cone field".into(),
        ),
        (
            format!(r#"{{"cone":{{"op":"prove","height":50,"queries":[{{"addr":"{miner_hex}","field":"unlocking"}}]}}}}"#),
            "unlocking query needs mature".into(),
        ),
        // verify with NO checkpoint object at all
        (
            format!(r#"{{"cone":{{"op":"verify","height":50,"queries":[{escrow_q}],"proofs":[]}}}}"#),
            "checkpoint missing height".into(),
        ),
        (
            verify_shell("zz", "[]"),
            "checkpoint root hex".into(),
        ),
        (
            verify_shell("aabb", "[]"),
            "checkpoint root not 32B".into(),
        ),
        // checkpoint present but the proofs KEY is absent entirely
        (
            format!(
                r#"{{"cone":{{"op":"verify","height":50,"checkpoint":{{"height":50,"state_root":"{zeros32}"}},"queries":[{escrow_q}]}}}}"#
            ),
            "missing proofs array".into(),
        ),
        (
            verify_shell(&zeros32, r#"[{"claim":{"kind":"wat"},"leaf":"00000000000000000000000000000000","index":0,"path":[]}]"#),
            "unknown cone claim kind".into(),
        ),
        (
            verify_shell(&zeros32, r#"[{"claim":{"kind":"scalar","value":1},"leaf":"zz","index":0,"path":[]}]"#),
            "leaf hex".into(),
        ),
        (
            // leaf is a valid 32B but the path entry is not hex
            verify_shell(&zeros32, &format!(
                r#"[{{"claim":{{"kind":"scalar","value":1}},"leaf":"{}","index":0,"path":["nothex"]}}]"#,
                "00".repeat(32)
            )),
            "path".into(),
        ),
    ];
    let mut cone_refusals = 0usize;
    for (body, needle) in &cone_bad {
        let v = rpc_call(&addr_a, body, Duration::from_secs(30));
        assert_eq!(
            v.pointer("/cone/ok").and_then(Value::as_bool),
            Some(false),
            "cone corpus {body}: must refuse with a typed error"
        );
        let err = v.pointer("/cone/err").and_then(Value::as_str)
            .unwrap_or_else(|| panic!("cone corpus {body}: err must be typed text: {v}"));
        assert!(err.contains(needle.as_str()), "cone corpus: err {err:?} lacks {needle:?}");
        cone_refusals += 1;
    }

    // ---- proofs that DECODE but lie: must collapse to verified:false,
    //      never a panic and never a refusal -------------------------------
    let zeros32_c = zeros32.clone();
    let bad_decode_proofs: Vec<(String, String)> = vec![
        // escrow-shaped claim + zero leaf + nonzero index + empty path: the
        // fold runs on garbage and must answer false
        (
            format!(
                r#"{{"cone":{{"op":"verify","height":50,"checkpoint":{{"height":50,"state_root":"{zeros32_c}"}},"queries":[{escrow_q}],"proofs":[{{"claim":{{"kind":"escrow","credited_height":50,"amount":1}},"leaf":"{zeros32_c}","index":7,"path":[]}}]}}}}"#
            ),
            "zero path".into(),
        ),
        // scalar claim with one real 32B sibling: parity lies, folds to false
        (
            format!(
                r#"{{"cone":{{"op":"verify","height":50,"checkpoint":{{"height":50,"state_root":"{zeros32_c}"}},"queries":[{escrow_q}],"proofs":[{{"claim":{{"kind":"scalar","value":1}},"leaf":"{zeros32_c}","index":0,"path":["{}"]}}]}}}}"#,
                "aa".repeat(32)
            ),
            "parity lie".into(),
        ),
    ];
    let mut verified_false = 0usize;
    for (body, label) in &bad_decode_proofs {
        let v = rpc_call(&addr_a, body, Duration::from_secs(30));
        assert_eq!(
            v.pointer("/cone/ok").and_then(Value::as_bool),
            Some(true),
            "bad proof ({label}) must be a typed answer, not a refusal: {v}"
        );
        assert_eq!(
            v.pointer("/cone/verified").and_then(Value::as_bool),
            Some(false),
            "bad proof ({label}) must verify false: {v}"
        );
        verified_false += 1;
    }

    // ---- honest controls on A --------------------------------------------
    let snap = rpc_call(
        &addr_a,
        r#"{"snapshot":{"height":50}}"#,
        Duration::from_secs(30),
    );
    assert_eq!(snap.pointer("/snapshot/ok").and_then(Value::as_bool), Some(true),
        "the legal snapshot serve must pass: {snap}");
    let envelope = snap.pointer("/snapshot/envelope").and_then(Value::as_str)
        .expect("envelope").to_string();
    let root = snap.pointer("/snapshot/state_root").and_then(Value::as_str)
        .expect("state_root").to_string();
    let anchor = snap.pointer("/snapshot/anchor").cloned().expect("anchor object");
    assert_eq!(anchor.get("height").and_then(Value::as_u64), Some(50));

    let prove = rpc_call(
        &addr_a,
        &format!(r#"{{"cone":{{"op":"prove","height":50,"queries":[{escrow_q}]}}}}"#),
        Duration::from_secs(30),
    );
    assert_eq!(prove.pointer("/cone/ok").and_then(Value::as_bool), Some(true),
        "the legal prove must pass: {prove}");
    let proofs = prove.pointer("/cone/proofs").cloned().expect("proofs");
    assert_eq!(proofs.as_array().map(Vec::len), Some(1));
    assert_eq!(prove.pointer("/cone/state_root").and_then(Value::as_str), Some(root.as_str()),
        "the cone root must equal the snapshot root at the same checkpoint");

    let verify_req = |ck_root: &str, prs: &Value| {
        format!(
            r#"{{"cone":{{"op":"verify","height":50,"checkpoint":{{"height":50,"state_root":"{ck_root}"}},"queries":[{escrow_q}],"proofs":{prs}}}}}"#
        )
    };
    let self_check = rpc_call(&addr_a, &verify_req(&root, &proofs), Duration::from_secs(30));
    assert_eq!(
        self_check.pointer("/cone/verified").and_then(Value::as_bool),
        Some(true),
        "the honest proof must self-verify: {self_check}"
    );
    // post-prove hostile probes: the LEGAL proof with one mutated field each,
    // so the leaf genuinely matches the recomputed claim and the verifier
    // actually walks the merkle fold — every probe must answer
    // ok:true/verified:false, never a panic (the usize::MAX index folds
    // through merkle_verify's shift loop).
    let mut huge_index = proofs.clone();
    huge_index[0]["index"] = json!(18446744073709551615u64);
    let v = rpc_call(&addr_a, &verify_req(&root, &huge_index), Duration::from_secs(30));
    assert_eq!(v.pointer("/cone/ok").and_then(Value::as_bool), Some(true), "huge index: {v}");
    assert_eq!(
        v.pointer("/cone/verified").and_then(Value::as_bool),
        Some(false),
        "usize::MAX index must fold to false, never panic: {v}"
    );
    verified_false += 1;

    let duplicated = json!([proofs[0].clone(), proofs[0].clone()]);
    let v = rpc_call(&addr_a, &verify_req(&root, &duplicated), Duration::from_secs(30));
    assert_eq!(
        v.pointer("/cone/verified").and_then(Value::as_bool),
        Some(false),
        "queries/proofs length mismatch must be false: {v}"
    );
    verified_false += 1;

    let mut tampered = proofs.clone();
    tampered[0]["claim"]["amount"] =
        json!(tampered[0].pointer("/claim/amount").and_then(Value::as_u64).unwrap_or(0) + 1);
    let v = rpc_call(&addr_a, &verify_req(&root, &tampered), Duration::from_secs(30));
    assert_eq!(
        v.pointer("/cone/verified").and_then(Value::as_bool),
        Some(false),
        "tampered claim amount must verify false: {v}"
    );
    verified_false += 1;

    let mut no_path = proofs.clone();
    no_path[0]["path"] = json!([]);
    let v = rpc_call(&addr_a, &verify_req(&root, &no_path), Duration::from_secs(30));
    assert_eq!(
        v.pointer("/cone/verified").and_then(Value::as_bool),
        Some(false),
        "a stripped path must fold to false: {v}"
    );
    verified_false += 1;

    assert_alive(&mut a, &addr_a, "after the snapshot/cone corpus");

    // ---- node B: fresh replica; apply corpus BEFORE any legal install ------
    // same `:0` + learn as node A.
    let dir_b = fresh_dir("node_b");
    let marker = dir_b.join("snapshot_state.json");
    let mut b = Kid { node: None };
    let (stdout_b, stderr_b) = (
        b.spawn(
            "ordering",
            &dir_b,
            None,
            Some(&dead_port()),
            &[],
            false,
            &[],
        ),
        dir_b.join("node.err.log"),
    );
    let addr_b = common::wait_listening_port(&stdout_b, "node rpc listening on ", &stderr_b);
    common::node_tls::register(&dir_b, &[&addr_b]);

    // state-free control on the EMPTY node: verify needs no state
    let far = rpc_call(&addr_b, &verify_req(&root, &proofs), Duration::from_secs(30));
    assert_eq!(
        far.pointer("/cone/verified").and_then(Value::as_bool),
        Some(true),
        "a node holding NOTHING must still verify the honest proof: {far}"
    );

    let _a_face = anchor.get("face").and_then(Value::as_str).expect("anchor face").to_string();
    let a_hash = anchor.get("hash").and_then(Value::as_str).expect("anchor hash").to_string();
    let a_ts = anchor.get("ts").and_then(Value::as_u64).expect("anchor ts");
    let a_bits = anchor.get("bits").and_then(Value::as_u64).expect("anchor bits");

    let apply_req = |envelope: &str, root: &str, anchor_js: &Value| {
        format!(
            r#"{{"snapshot_apply":{{"envelope":"{envelope}","root":"{root}","anchor":{anchor_js}}}}}"#
        )
    };
    let legal_anchor = anchor.clone();

    // hostile apply corpus: every refusal must leave NO marker on disk
    let mut apply_refusals = 0usize;
    let mut refuse = |label: &str, body: String, b: &mut Kid, addr: &str, marker: &Path| {
        let v = rpc_call(addr, &body, Duration::from_secs(60));
        assert_eq!(
            v.pointer("/snapshot_apply/ok").and_then(Value::as_bool),
            Some(false),
            "apply corpus {label}: must refuse: {v}"
        );
        let err = v.pointer("/snapshot_apply/err").and_then(Value::as_str)
            .unwrap_or_else(|| panic!("apply corpus {label}: typed err required: {v}"));
        assert!(!err.is_empty(), "apply corpus {label}: empty err");
        assert!(
            !marker.exists(),
            "apply corpus {label}: a refused snapshot MUST NOT install a marker"
        );
        assert_alive(b, addr, &format!("apply corpus {label}"));
        apply_refusals += 1;
    };

    refuse("missing envelope", r#"{"snapshot_apply":{}}"#.to_string(), &mut b, &addr_b, &marker);
    refuse(
        "missing root",
        format!(r#"{{"snapshot_apply":{{"envelope":"{envelope}"}}}}"#),
        &mut b, &addr_b, &marker,
    );
    refuse(
        "envelope hex",
        apply_req("zz", &root, &legal_anchor),
        &mut b, &addr_b, &marker,
    );
    refuse(
        "root not 32B",
        apply_req(&envelope, "aabb", &legal_anchor),
        &mut b, &addr_b, &marker,
    );
    refuse(
        "root wrong 32B",
        apply_req(&envelope, &"00".repeat(32), &legal_anchor),
        &mut b, &addr_b, &marker,
    );
    {
        let no_anchor = json!({});
        refuse(
            "anchor missing",
            apply_req(&envelope, &root, &no_anchor),
            &mut b, &addr_b, &marker,
        );
    }
    {
        let bad_face = json!({"face": "zz", "height": 50, "hash": a_hash, "ts": a_ts, "bits": a_bits});
        refuse(
            "anchor face hex",
            apply_req(&envelope, &root, &bad_face),
            &mut b, &addr_b, &marker,
        );
    }
    {
        let garbage_face = json!({"face": "00".repeat(100), "height": 50, "hash": a_hash, "ts": a_ts, "bits": a_bits});
        refuse(
            "anchor face garbage",
            apply_req(&envelope, &root, &garbage_face),
            &mut b, &addr_b, &marker,
        );
    }
    {
        let mut tampered = legal_anchor.clone();
        tampered["height"] = json!(40); // face decode says 50
        refuse(
            "anchor height lie",
            apply_req(&envelope, &root, &tampered),
            &mut b, &addr_b, &marker,
        );
    }
    {
        let mut tampered = legal_anchor.clone();
        tampered["hash"] = json!("11".repeat(32).to_string());
        refuse(
            "anchor hash lie",
            apply_req(&envelope, &root, &tampered),
            &mut b, &addr_b, &marker,
        );
    }
    {
        let mut tampered = legal_anchor.clone();
        tampered["ts"] = json!(a_ts + 1);
        refuse(
            "anchor ts lie",
            apply_req(&envelope, &root, &tampered),
            &mut b, &addr_b, &marker,
        );
    }
    {
        let mut tampered = legal_anchor.clone();
        tampered["bits"] = json!(a_bits + 1);
        refuse(
            "anchor bits lie",
            apply_req(&envelope, &root, &tampered),
            &mut b, &addr_b, &marker,
        );
    }
    {
        // swap-root probe: a fully self-consistent anchor triple whose
        // HEADER commits a different state_root must refuse — the envelope
        // root is not what the anchor header promises.
        let mut swapped = legal_anchor.clone();
        let face = hex_to_bytes(
            swapped
                .get("face")
                .and_then(Value::as_str)
                .expect("anchor face"),
        )
        .expect("anchor face hex");
        let mut carrier =
            tnet_core::v03::decode_block_v03(&face).expect("anchor face decode");
        carrier.header.state_root = Some([0xAAu8; 32]);
        let h = tnet_core::v03::block_hash_v03(&carrier).expect("swapped anchor hash");
        swapped["hash"] = Value::from(to_hex(&h));
        swapped["ts"] = Value::from(carrier.header.ts);
        swapped["bits"] = Value::from(carrier.header.bits as u64);
        swapped["face"] = Value::from(to_hex(
            &tnet_core::v03::encode_block_v03(&carrier).expect("swapped anchor face"),
        ));
        refuse(
            "anchor root swap",
            apply_req(&envelope, &root, &swapped),
            &mut b, &addr_b, &marker,
        );
    }

    // ---- the legal install -------------------------------------------------
    let applied = rpc_call(&addr_b, &apply_req(&envelope, &root, &legal_anchor), Duration::from_secs(60));
    assert_eq!(
        applied.pointer("/snapshot_apply/ok").and_then(Value::as_bool),
        Some(true),
        "the legal install must pass: {applied}"
    );
    assert_eq!(applied.pointer("/snapshot_apply/height").and_then(Value::as_u64), Some(50));
    assert_eq!(
        applied.pointer("/snapshot_apply/state_root").and_then(Value::as_str),
        Some(root.as_str()),
        "the installed root must be the served root"
    );
    assert!(marker.exists(), "the legal install must write its marker");

    // re-apply: one install per data dir, typed refusal
    let again = rpc_call(&addr_b, &apply_req(&envelope, &root, &legal_anchor), Duration::from_secs(60));
    assert_eq!(
        again.pointer("/snapshot_apply/ok").and_then(Value::as_bool),
        Some(false),
        "a second install must refuse: {again}"
    );

    // the replica re-serves its installed checkpoint; hostile heights refuse
    let re_serve = rpc_call(&addr_b, r#"{"snapshot":{"height":50}}"#, Duration::from_secs(30));
    assert_eq!(re_serve.pointer("/snapshot/ok").and_then(Value::as_bool), Some(true),
        "the replica must re-serve its installed checkpoint: {re_serve}");
    assert_eq!(
        re_serve.pointer("/snapshot/state_root").and_then(Value::as_str),
        Some(root.as_str()),
        "the re-served root must be byte-identical to the install"
    );
    let re_bad = rpc_call(&addr_b, r#"{"snapshot":{"height":51}}"#, Duration::from_secs(30));
    assert_eq!(re_bad.pointer("/snapshot/ok").and_then(Value::as_bool), Some(false));

    assert_alive(&mut b, &addr_b, "after the apply corpus and legal install");

    println!(
        "==== FUZZ REPORT [snapshot-cone-verbs] snap_refusals={snap_refusals} \
         cone_refusals={cone_refusals} bad_proofs_false={verified_false} \
         apply_refusals={apply_refusals} installs=1 reapply_refused=1 panics=0 ===="
    );
    a.kill();
    b.kill();
    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
}

// ===========================================================================
// Hostile nominee corpus over the self-nomination allowlist gate
// ===========================================================================

/// Every corpus hit is honestly buildable and the configured fallback is
/// armed with its honest answer — the ONLY variable is the hit-carried
/// nominee string. Expected outcomes, pinned from the gate's own code:
/// allowlist DROPS (one `verify nominee dropped:` line + one drop-counter
/// bump) for foreign hosts — exact-string comparison catches case, padding
/// and oversize — and `hit: malformed verify_rpc` lines + one malformed-
/// counter bump for shape failures (counter split: `nominee_dropped_total`
/// counts allowlist drops, `nominee_malformed_total` counts shape failures,
/// each never the other). Every hit must still be accepted via the
/// fallback, the fallback serves every verify, and the node never panics or
/// hangs (liveness re-asserted mid-corpus and at the end).
#[test]
fn nominee_allowlist_gate_hostile_corpus_never_kills_the_hit() {
    let _fleet = common::FleetLock::acquire(
        "nominee_allowlist_gate_hostile_corpus_never_kills_the_hit",
    );

    // the honest configured fallback: adjudicates every corpus hit
    let honest_cell: AnswerCell = Arc::new(Mutex::new(None));
    let ep_honest = spawn_endpoint(EpCfg {
        lines: Vec::new(),
        delay_ms: 0,
        honest: Some(honest_cell.clone()),
    });

    let mut kid = Kid { node: None };
    // rpc rides `:0` — the learn IS the readiness gate;
    // gossip has no consumer and rides `:0` inside the spawn.
    let (stdout_log, stderr_log) = {
        let m = ep_honest.addr.clone(); // allow set = {127.0.0.1}
        spawn_verify_node(&mut kid, &m, &[])
    };
    let rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    // the RPC face is TLS-only (mainnet identity): pin the data-dir cert
    common::node_tls::register(stdout_log.parent().expect("data dir"), &[&rpc]);

    // fresh node: both counters start at zero (segment always present)
    let st = rpc_call(&rpc, r#"{"status":null}"#, Duration::from_secs(30));
    assert_eq!(
        st["status"]["metrics"]["verify_delegation"]["nominee_dropped_total"]
            .as_u64(),
        Some(0),
        "the drop counter must start at zero: {st}"
    );
    assert_eq!(
        st["status"]["metrics"]["verify_delegation"]["nominee_malformed_total"]
            .as_u64(),
        Some(0),
        "the malformed counter must start at zero: {st}"
    );

    // (label, nominee, is_allowlist_drop): drop=true → the gate's member
    // check refuses it (counter bumps); drop=false → the shape check refuses
    // it first (malformed line, counter untouched).
    let corpus: Vec<(&str, String, bool)> = vec![
        ("a foreign host", "evil.example:9222".to_string(), true),
        ("b uppercase host", "LOCALHOST:9222".to_string(), true),
        ("c leading space", " 127.0.0.1:9222".to_string(), true),
        ("d second colon", "127.0.0.1:9222:extra".to_string(), false),
        ("e missing port", "127.0.0.1".to_string(), false),
        ("f empty host", ":9222".to_string(), false),
        ("g port overflow", "127.0.0.1:99999".to_string(), false),
        ("h ipv6 bracket", "[::1]:9222".to_string(), false),
        ("i 4096-char host", format!("{}:9222", "A".repeat(4096)), true),
    ];

    let mut expect_drops = 0usize;
    let mut expect_malformed = 0usize;
    for (i, (label, nominee, dropped)) in corpus.iter().enumerate() {
        let (tip_height, tip_hash) = get_tip(&rpc);
        let (face, _hash, ld_hex, ps_hex, toks_v) =
            build_hit_block(tip_height + 1, &tip_hash, drill_miner(), [11, 22, 33, 44]);
        *honest_cell.lock().expect("cell") =
            Some(Answer { toks: toks_v, ld: ld_hex, ps: ps_hex });

        let hitr = submit_hit(&rpc, &face, nominee);
        assert_eq!(
            hitr.get("hitr").and_then(|h| h.get("ok")).and_then(Value::as_bool),
            Some(true),
            "[{label}] the hit must be accepted regardless of the nominee: {hitr}"
        );
        if *dropped {
            expect_drops += 1;
        } else {
            expect_malformed += 1;
        }
        assert_eq!(
            ep_honest.requests.load(Ordering::SeqCst),
            i + 1,
            "[{label}] the configured fallback must have served verify #{}",
            i + 1
        );
        if i % 3 == 2 {
            assert_alive(&mut kid, &rpc, &format!("after corpus item {i}"));
        }
    }

    // liveness after the whole corpus: process up, rpc answering
    assert_alive(&mut kid, &rpc, "after the full corpus");

    // the counters split EXACTLY: dropped = allowlist drops (never shape
    // failures), malformed = shape failures (never allowlist drops)
    let st = rpc_call(&rpc, r#"{"status":null}"#, Duration::from_secs(30));
    assert_eq!(
        st["status"]["metrics"]["verify_delegation"]["nominee_dropped_total"]
            .as_u64(),
        Some(expect_drops as u64),
        "the drop counter must equal the allowlist-drop count ({expect_drops}), never the malformed count: {st}"
    );
    assert_eq!(
        st["status"]["metrics"]["verify_delegation"]["nominee_malformed_total"]
            .as_u64(),
        Some(expect_malformed as u64),
        "the malformed counter must equal the shape-failure count ({expect_malformed}), never the drop count: {st}"
    );

    // stderr reconciliation: drop lines and malformed lines, per bucket
    let err = read_log(&stderr_log);
    let drops = err
        .lines()
        .filter(|l| l.contains("verify nominee dropped:"))
        .count();
    let malformed = err
        .lines()
        .filter(|l| l.contains("hit: malformed verify_rpc"))
        .count();
    assert_eq!(
        drops, expect_drops,
        "drop-line count must equal the drop corpus: stderr:\n{err}"
    );
    assert_eq!(
        malformed, expect_malformed,
        "malformed-line count must equal the shape-failure corpus: stderr:\n{err}"
    );
    // every dropped nominee is echoed verbatim in its own drop line
    for (label, nominee, _dropped) in corpus.iter().filter(|(_, _, d)| *d) {
        assert!(
            err.contains(nominee.as_str()),
            "[{label}] the drop line must echo the nominee verbatim"
        );
    }
}
