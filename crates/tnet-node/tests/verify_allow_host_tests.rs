// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! V2-3b self-nomination allowlist drills (batch 21): the hit-carried
//! `verify_rpc` nominee must name a host the node actually trusts — the
//! hosts of `--miner-rpc`, every `--verify-pool` entry, and every
//! `--verify-allow-host` entry, matched exactly at host level (no DNS). A
//! foreign nominee degrades to the configured chain with exactly ONE loud
//! line — and the hit itself is still adjudicated end to end by the real
//! recompute face (dropping a nomination is never a block rejection).
//!
//! Matrix = design appendix §4, one drill per row (batch 21 dispatch):
//! - row 1: nominee host = miner_rpc host -> accepted, nominee heads the chain
//! - row 2: nominee host = verify_pool entry host -> same
//! - row 3: foreign host -> degrade + pinned loud line exactly once; hit flows
//! - row 4: malformed nominee -> the existing malformed path, unchanged
//! - row 5: --verify-allow-host admits a host -> the nominee is ATTEMPTED (its
//!   dial fails on a refused port, the transport fallback fires — the
//!   dial itself is the proof of admission; 127.0.0.2 keeps it
//!   DNS-free and instant)
//! - row 6: empty pool + default --miner-rpc -> 127.0.0.1 is in the set
//! - row 7: TN_TEST_SKIP_GPU=1 -> the gate fires (loud line) but the hit is
//!   accepted on the cheap layers; the verify face is skipped entirely
//! - row 8: same host, other port -> passes (host-level semantics)
//! - row 9: foreign nominee + dishonest block -> still adjudicated and
//!   REJECTED by the real recompute face (+ loud line)
//! - row 10 (regression, no drill here): verify_delegation + fuzz_c8_live
//!   stay green in the FULL gate — their fixtures nominate 127.0.0.1
//!   endpoints, naturally inside the default set.
//! - row 11 (batch 23): the E5 status counter counts dropped nominees —
//!   {"status"}.metrics.verify_delegation.nominee_dropped_total == 2 after
//!   two foreign-nominee hits (exactly two loud lines), unchanged by a
//!   third hit with an in-set nominee; every hit is adjudicated end to end.
//! - row 12 (batch 27): the E5b counter nominee_malformed_total counts
//!   shape failures (1 -> 3 across three broken shapes) while
//!   nominee_dropped_total stays 0; one foreign-host hit then flips the
//!   drop counter to 1 with the malformed counter unmoved — the two
//!   counters never cross-count.
//!
//! Pure-logic unit tests (host extraction, allow-set seed, host-level
//! matching) live beside `v2_verify_chain_tests` in genesis.rs. Helper shapes
//! are file-local by design (fc6 convention, same as verify_delegation.rs).

use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, pow_seed_v03, AssembleParams, BodyV03,
};
use tnet_core::validate::check_target_v2;
use tnet_core::START_BITS;

mod common;

// ---------------------------------------------------------------------------
// shared helpers (same shapes as verify_delegation — file-local by design)
// ---------------------------------------------------------------------------

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_secs()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vah-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir)
        .unwrap_or_else(|e| panic!("vah: create temp dir {}: {e}", dir.display()));
    dir
}

fn read_file_to_string(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| format!("<could not read {}: {e}>", path.display()))
}

/// The canned honest-shape answer every fake serves (cfg values chosen by the
/// drill: toks/ld/ps must match the block for the comparison to pass).
#[derive(Clone)]
struct FakeCfg {
    toks: Vec<i64>,
    ld: String, // logits_digest hex, must match the block header for Ok paths
    ps: String, // prompt_sha hex, must match the block header for Ok paths
}

/// A blank cfg slot the drill arms (with the block's own values) after the
/// block is built — the fake reads the slot per request, so arming order is
/// free (same shape as verify_delegation's FakeCfg::honest + later mutation).
fn honest_slot() -> Arc<Mutex<FakeCfg>> {
    Arc::new(Mutex::new(FakeCfg {
        toks: Vec::new(),
        ld: String::new(),
        ps: String::new(),
    }))
}

/// The pinned loud line (batch 21): stable text, asserted verbatim by the
/// drills. `<endpoint>` is the advertised verify_rpc string as sent.
fn loud_line(endpoint: &str) -> String {
    format!("verify nominee dropped: {endpoint} not in the allow set (miner_rpc/verify_pool/--verify-allow-host)")
}

/// Count loud drop lines in the node's stderr log (eprintln -> stderr file).
fn loud_count(dir: &Path) -> usize {
    let stderr_log = dir.join("ordering-stderr.log");
    read_file_to_string(&stderr_log)
        .lines()
        .filter(|l| l.contains("verify nominee dropped:"))
        .count()
}

/// Spawn one vidid-genesis ordering node. `skip_gpu = true` sets
/// TN_TEST_SKIP_GPU=1 (cheap CPU-only acceptance); false REMOVES it (the
/// verify delegation chain runs for real — no GPU work happens, the recompute
/// is delegated to the fake endpoints below).
fn spawn_ordering(exe: &str, args: &[String], data: &Path, tag: &str, skip_gpu: bool) -> ChildGuard {
    let out_f = File::create(data.join(format!("{tag}-stdout.log")))
        .unwrap_or_else(|e| panic!("vah: create {tag} stdout log: {e}"));
    let err_f = File::create(data.join(format!("{tag}-stderr.log")))
        .unwrap_or_else(|e| panic!("vah: create {tag} stderr log: {e}"));
    let mut cmd = Command::new(exe);
    cmd.args(args);
    if skip_gpu {
        cmd.env("TN_TEST_SKIP_GPU", "1");
    } else {
        cmd.env_remove("TN_TEST_SKIP_GPU");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f));
    let child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("vah: spawn {tag}: {e}"));
    ChildGuard { child }
}

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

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
                "vah: file {} did not contain {needle:?} within {cap_secs}s; content:\n{content}",
                path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// One JSON-line RPC round trip with an explicit read-timeout budget.
fn rpc_call_to(addr: &str, body: &str, read_timeout: Duration) -> Result<Value, String> {
    let stream = TcpStream::connect(addr).map_err(|e| format!("rpc connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|e| format!("rpc {addr}: set read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| format!("rpc {addr}: set write timeout: {e}"))?;
    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("rpc {addr}: try_clone: {e}"))?;
    writeln!(writer, "{body}").map_err(|e| format!("rpc {addr}: send: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("rpc {addr}: flush: {e}"))?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("rpc {addr}: read: {e}"))?;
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
    if n == 0 {
        return Err(format!("rpc {addr}: connection closed without a response"));
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("rpc {addr}: decode {line:?}: {e}"))
}

fn get_tip(addr: &str) -> Result<(u64, String), String> {
    let resp = rpc_call_to(addr, "{\"tip\":null}", Duration::from_secs(10))?;
    let tip = &resp["tip"];
    if !tip.is_object() {
        return Err(format!("rpc {addr}: tip response has no tip object: {resp}"));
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

// ---------------------------------------------------------------------------
// fake miner verify server (canned honest answers only — every drill's
// semantic intent is set by what the slot echoes vs what the block carries)
// ---------------------------------------------------------------------------

struct FakeMiner {
    addr: String,
    requests: Arc<AtomicUsize>,
}

impl Drop for FakeMiner {
    fn drop(&mut self) {
        // close the listener by connecting once (the incoming() loop wakes
        // and exits when the Arcs drop)
        let _ = TcpStream::connect(&self.addr);
    }
}

/// Direct-bind a free `:0` port and serve one canned verify answer per
/// request until the guard drops. batch 34n 2b-ii: the reserve->drop->bind
/// handoff is gone — the bound socket IS the address (an in-process fake
/// endpoint, nothing to race).
fn spawn_fake_miner(cfg: Arc<Mutex<FakeCfg>>) -> FakeMiner {
    let listener = TcpListener::bind("127.0.0.1:0")
        .unwrap_or_else(|e| panic!("vah: fake miner bind: {e}"));
    let addr = listener
        .local_addr()
        .expect("vah: fake miner local_addr")
        .to_string();
    let requests = Arc::new(AtomicUsize::new(0));
    let req_c = requests.clone();
    let cfg_t = cfg.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            if req_c.fetch_add(1, Ordering::SeqCst) == usize::MAX {
                break;
            }
            let mut req_line = String::new();
            {
                let mut reader = BufReader::new(stream.try_clone().expect("vah: fake try_clone"));
                if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
                    continue;
                }
            }
            let req: Value = serde_json::from_str(req_line.trim()).unwrap_or(Value::Null);
            let cfg = cfg_t.lock().expect("vah: cfg lock").clone();
            // 34zA2 R-1: the verdict must be attributable — sign it with the
            // drill-key keypair (the block miner is that key's address).
            let (sk, pk) = drill_keypair();
            let resp = signed_vr(&req, &cfg.toks, &cfg.ld, &cfg.ps, &sk, &pk);
            let mut w = stream;
            let _ = w.write_all(format!("{resp}\n").as_bytes());
            let _ = w.flush();
        }
    });
    FakeMiner { addr, requests }
}

/// An address that (almost certainly) refuses connections: bind a listener
/// on `:0`, read the port, then DROP the listener — nothing listens there
/// afterwards, and that is the point (this is the configured fallback the
/// drills must never need). A semantic dead address, not a spawn port — the
/// release race is the feature, implemented locally instead of via the
/// fleet reserve helper (batch 34n 2b-ii).
fn dead_port() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("vah: dead-port bind");
    let addr = l.local_addr().expect("vah: dead-port addr").to_string();
    drop(l);
    addr
}

// ---------------------------------------------------------------------------
// block builder: honest cheap layers, self-consistent GPU layer
// (same shape as verify_delegation's build_hit_block)
// ---------------------------------------------------------------------------

fn build_hit_block(
    height: u64,
    prev_hex: &str,
    miner: [u8; 33],
    toks: [i64; 4],
) -> (String, String, String, String, Vec<i64>) {
    let prev_bytes = hex_to_bytes(prev_hex).expect("vah: prev hex");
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
        // batch 34i M2b: the header's fee face follows the same schedule the
        // node's accept path demands (0 in the legacy era); an empty body
        // burns nothing
        base_fee: common::drill_block_base_fee(height),
        fee_burned: 0,
    };
    let body = BodyV03 {
        txs: Vec::new(),
        seals: Vec::new(),
        vouches: Vec::new(),
    };
    let mut block =
        assemble_block(&params, &body).unwrap_or_else(|e| panic!("vah: assemble h{height}: {e}"));
    // honest envelope binding (unit fields do not feed the envelope hash)
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce)
        .unwrap_or_else(|e| panic!("vah: seed h{height}: {e}"));
    let ps_bytes: [u8; 32] = {
        let v = tnet_core::validate::prompt_sha_of(&to_hex(&block.header.unit.seed))
            .unwrap_or_else(|e| panic!("vah: prompt_sha_of h{height}: {e}"));
        let raw = hex_to_bytes(&v).expect("vah: ps hex");
        let mut a = [0u8; 32];
        a.copy_from_slice(&raw);
        a
    };
    block.header.unit.prompt_sha = ps_bytes;
    let ps_hex = to_hex(&ps_bytes);

    // GPU layer: logits_digest derives from a salted hash so the pow digest
    // can be re-mined cheaply until it meets START_BITS.
    let ld_base = format!("vah-ld-{height}");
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
    block.header.unit.logits_digest = hex_to_bytes(&ld_hex)
        .expect("vah: ld hex")
        .try_into()
        .expect("vah: ld 32B");
    block.header.unit.pow_digest = hex_to_bytes(&pd_hex)
        .expect("vah: pd hex")
        .try_into()
        .expect("vah: pd 32B");

    let face = encode_block_v03(&block).unwrap_or_else(|e| panic!("vah: encode h{height}: {e}"));
    let hash = block_hash_v03(&block).unwrap_or_else(|e| panic!("vah: hash h{height}: {e}"));
    (to_hex(&face), to_hex(&hash), ld_hex, ps_hex, toks_vec)
}

/// Submit one hit with a hit-carried verify_rpc; returns the parsed hitr.
fn submit_hit(
    ordering_rpc: &str,
    face_hex: &str,
    verify_rpc: Option<&str>,
    read_timeout: Duration,
) -> Result<Value, String> {
    let vr = verify_rpc
        .map(|a| format!(r#","verify_rpc":"{a}""#))
        .unwrap_or_default();
    let req = format!(r#"{{"hit":{{"face":"{face_hex}"{vr}}}}}"#);
    rpc_call_to(ordering_rpc, &req, read_timeout)
}

// ---------------------------------------------------------------------------
// rigs
// ---------------------------------------------------------------------------

fn base_toks() -> [i64; 4] {
    [11, 22, 33, 44]
}

/// 34zA2 R-1: committee=1 refuses unsigned verdicts now, so the drill miner
/// is a real keypair — the block's miner field is that key's address and the
/// honest fake signs the verdict with it.
fn drill_keypair() -> (Vec<u8>, Vec<u8>) {
    tnet_core::keys::keypair_from_seed(&[0xB2u8; 32])
}

fn drill_miner() -> [u8; 33] {
    let (_sk, pk) = drill_keypair();
    tnet_core::v03::addr_bytes_of_pk(&pk)
}

/// The test fixture pow_digest formula (fixture domain) — the same bytes
/// the block builder mines and the verifier signs over.
fn pow_digest_of(ld_hex: &str, toks: &[i64]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"vidi/test/v0/fx/v1|");
    h.update(format!("vidi/test/v0/pow/v1|{ld_hex}").as_bytes());
    h.update(b"|int64|(4,)|");
    for t in toks {
        h.update(t.to_le_bytes());
    }
    h.update(b";");
    to_hex(&h.finalize())
}

/// A signed `{"vr":…}` verdict over the request's block fields (34zA2 R-1).
fn signed_vr(
    req: &Value,
    toks: &[i64],
    ld: &str,
    ps: &str,
    sk: &[u8],
    pk: &[u8],
) -> Value {
    let v = &req["verify"];
    let seed_b = hex_to_bytes(v["seed"].as_str().unwrap_or("")).unwrap_or_default();
    let miner_b = hex_to_bytes(v["miner"].as_str().unwrap_or("")).unwrap_or_default();
    let nonce = v["nonce"].as_u64().unwrap_or(0);
    let height = v["height"].as_u64().unwrap_or(0);
    let pd = pow_digest_of(ld, toks);
    let mut vr = serde_json::json!({
        "ok": true,
        "err": Value::Null,
        "toks": toks,
        "logits_digest": ld,
        "pow_digest": pd,
        "prompt_sha": ps,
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
            ok: true,
            toks,
            logits_digest_hex: ld,
            pow_digest_hex: pd.as_str(),
            prompt_sha_hex: ps,
        };
        if let Ok(sig) = tnet_core::keys::vr_sig_sign(sk, &fields) {
            vr["pk"] = Value::from(to_hex(pk));
            vr["sig"] = Value::from(to_hex(&sig));
        }
    }
    serde_json::json!({ "vr": vr })
}

struct Rig {
    node: Option<ChildGuard>,
    ordering_rpc: String,
    stdout_log: PathBuf,
    dir: PathBuf,
}

/// One fresh ordering node (GPU path active) + optional fallback miner.
fn rig(exe: &str, fallback: Option<&FakeMiner>) -> Rig {
    rig_with(exe, fallback, &[], false)
}

/// Rig variant with extra CLI args (`--verify-pool`, `--verify-allow-host`)
/// and an optional TN_TEST_SKIP_GPU=1 node.
/// batch 34n 2b-ii: rpc rides `:0` and the address is learned off the node's
/// own listening line (the learn IS the readiness); gossip has no consumer
/// and rides `:0`.
fn rig_with(exe: &str, fallback: Option<&FakeMiner>, extra: &[String], skip_gpu: bool) -> Rig {
    let dir = unique_temp_dir("ordering");
    let mut args = vec![
        "--mode".to_string(),
        "ordering".to_string(),
        "--data".to_string(),
        dir.to_string_lossy().into_owned(),
        "--rpc".to_string(),
        "127.0.0.1:0".to_string(),
        "--gossip".to_string(),
        "127.0.0.1:0".to_string(),
    ];
    match fallback {
        Some(m) => {
            args.push("--miner-rpc".to_string());
            args.push(m.addr.clone());
        }
        None => {
            args.push("--miner-rpc".to_string());
            args.push(dead_port());
        }
    }
    args.extend_from_slice(extra);
    // 34zA2 R-1 default flip: the rows pin the single-endpoint nomination
    // set; the production default is committee=2, so opt into the explicit
    // legacy serial spelling.
    args.push("--verify-committee".to_string());
    args.push("1".to_string());
    let node = spawn_ordering(exe, &args, &dir, "ordering", skip_gpu);
    let rpc = common::wait_listening_port(
        &dir.join("ordering-stdout.log"),
        "node rpc listening on ",
        &dir.join("ordering-stderr.log"),
    );
    let stdout_log = dir.join("ordering-stdout.log");
    let log = wait_file_contains(&stdout_log, "vidid-genesis v0.3 mode=ordering", 15);
    if skip_gpu {
        assert!(
            log.contains("test_skip_gpu=true"),
            "vah: drill must run with TN_TEST_SKIP_GPU=1 (banner said otherwise):\n{log}"
        );
    } else {
        assert!(
            log.contains("test_skip_gpu=false"),
            "vah: drill must run with the GPU acceptance path ACTIVE (banner said otherwise):\n{log}"
        );
    }
    Rig {
        node: Some(node),
        ordering_rpc: rpc,
        stdout_log,
        dir,
    }
}

/// Row 6 rig: NO --miner-rpc flag at all — the node runs on the built-in
/// default (127.0.0.1:9222), and the allowlist must still admit 127.0.0.1
/// nominees via that default. (batch 34n 2b-ii: the rpc/gossip ports ride
/// `:0` + learn like every other rig; the 9222 MINER default is untouched.)
fn rig_no_miner_flag(exe: &str) -> Rig {
    let dir = unique_temp_dir("ordering-nominer");
    let args = vec![
        "--mode".to_string(),
        "ordering".to_string(),
        "--data".to_string(),
        dir.to_string_lossy().into_owned(),
        "--rpc".to_string(),
        "127.0.0.1:0".to_string(),
        "--gossip".to_string(),
        "127.0.0.1:0".to_string(),
        // R-1 default flip: row 6 is a single-endpoint drill
        "--verify-committee".to_string(),
        "1".to_string(),
    ];
    let node = spawn_ordering(exe, &args, &dir, "ordering", false);
    let rpc = common::wait_listening_port(
        &dir.join("ordering-stdout.log"),
        "node rpc listening on ",
        &dir.join("ordering-stderr.log"),
    );
    let stdout_log = dir.join("ordering-stdout.log");
    let log = wait_file_contains(&stdout_log, "vidid-genesis v0.3 mode=ordering", 15);
    assert!(
        log.contains("test_skip_gpu=false"),
        "vah: row 6 drill must run with the GPU acceptance path ACTIVE:\n{log}"
    );
    Rig {
        node: Some(node),
        ordering_rpc: rpc,
        stdout_log,
        dir,
    }
}

/// Fill a fake miner's cfg slot with the (toks, ld, ps) the block carries, so
/// its honest echo passes the recompute comparison.
fn arm_honest(slot: &Mutex<FakeCfg>, block: &(String, String, String, String, Vec<i64>)) {
    let (_, _, ld_hex, ps_hex, toks_v) = block;
    let mut c = slot.lock().unwrap();
    c.toks = toks_v.clone();
    c.ld = ld_hex.clone();
    c.ps = ps_hex.clone();
}

fn cleanup(mut rig: Rig) {
    rig.node = None; // explicit stop before guard drop noise
    std::fs::remove_dir_all(&rig.dir).ok();
}

// ---------------------------------------------------------------------------
// the drills — one per design-appendix §4 row (rows 1-9; row 10 = gate)
// ---------------------------------------------------------------------------

/// Row 1: nominee host = miner_rpc host -> accepted; the nominee heads the
/// chain (today's behavior unchanged).
#[test]
fn vah_row1_miner_rpc_host_nominee_is_accepted() {
    let _fleet = common::FleetLock::acquire("vah");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let cfg = honest_slot();
    let primary = spawn_fake_miner(cfg.clone());
    let rig = rig(exe, Some(&primary)); // --miner-rpc = primary.addr (127.0.0.1)

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vah r1: initial tip: {e}"));
    let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    arm_honest(&cfg, &block);

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &block.0,
        Some(&primary.addr),
        Duration::from_secs(120),
    )
    .unwrap_or_else(|e| panic!("vah r1: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vah r1: in-set nominee must be accepted: {hitr}"
    );
    assert_eq!(
        hitr["hitr"]["hash"].as_str(),
        Some(block.1.as_str()),
        "vah r1: hash mismatch"
    );
    assert_eq!(
        primary.requests.load(Ordering::SeqCst),
        1,
        "vah r1: the nominee must head the chain and serve the one verify"
    );
    let stdout = read_file_to_string(&rig.stdout_log);
    assert!(
        stdout.contains(&format!("verify delegate: primary {} h=1", primary.addr)),
        "vah r1: nominee must be the delegated primary; log:\n{stdout}"
    );
    assert_eq!(
        loud_count(&rig.dir),
        0,
        "vah r1: no drop line may appear for an in-set nominee"
    );
    cleanup(rig);
}

/// Row 2: nominee host = a --verify-pool entry's host -> accepted the same way.
#[test]
fn vah_row2_verify_pool_host_nominee_is_accepted() {
    let _fleet = common::FleetLock::acquire("vah");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let cfg = honest_slot();
    let pool_fake = spawn_fake_miner(cfg.clone());
    let rig = rig_with(
        exe,
        None, // fallback dead: must never be needed
        &["--verify-pool".to_string(), pool_fake.addr.clone()],
        false,
    );

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vah r2: initial tip: {e}"));
    let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    arm_honest(&cfg, &block);

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &block.0,
        Some(&pool_fake.addr),
        Duration::from_secs(120),
    )
    .unwrap_or_else(|e| panic!("vah r2: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vah r2: verify_pool-host nominee must be accepted: {hitr}"
    );
    assert_eq!(
        pool_fake.requests.load(Ordering::SeqCst),
        1,
        "vah r2: the pool-host nominee must serve the one verify"
    );
    assert_eq!(
        loud_count(&rig.dir),
        0,
        "vah r2: no drop line may appear for a verify_pool-host nominee"
    );
    cleanup(rig);
}

/// Row 3: foreign host -> degrade to the configured chain + the pinned loud
/// line exactly once; the hit itself flows (accepted via the fallback).
#[test]
fn vah_row3_foreign_host_nominee_dropped_with_pinned_loud_line() {
    let _fleet = common::FleetLock::acquire("vah");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let cfg = honest_slot();
    let fallback = spawn_fake_miner(cfg.clone());
    let rig = rig(exe, Some(&fallback)); // allow set = {127.0.0.1}

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vah r3: initial tip: {e}"));
    let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    arm_honest(&cfg, &block);

    // "localhost" != "127.0.0.1" as an exact string (no DNS aliasing) — the
    // foreign-host attack shape. The nominee is never dialed: the drop
    // happens at extraction.
    let hitr = submit_hit(
        &rig.ordering_rpc,
        &block.0,
        Some("localhost:59999"),
        Duration::from_secs(120),
    )
    .unwrap_or_else(|e| panic!("vah r3: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vah r3: dropping a nomination must NOT reject the hit: {hitr}"
    );
    assert_eq!(
        fallback.requests.load(Ordering::SeqCst),
        1,
        "vah r3: the configured fallback must serve the one verify"
    );
    let stderr = read_file_to_string(&rig.dir.join("ordering-stderr.log"));
    let want = loud_line("localhost:59999");
    assert!(
        stderr.contains(&want),
        "vah r3: pinned loud line must appear verbatim; stderr:\n{stderr}"
    );
    assert_eq!(
        loud_count(&rig.dir),
        1,
        "vah r3: exactly ONE drop line; stderr:\n{stderr}"
    );
    let stdout = read_file_to_string(&rig.stdout_log);
    assert!(
        !stdout.contains("verify delegate: primary localhost:59999"),
        "vah r3: the dropped nominee must never head the chain; log:\n{stdout}"
    );
    cleanup(rig);
}

/// Row 4: malformed nominee -> the EXISTING malformed degrade path, unchanged
/// (no allowlist line may fire for a value the shape check already refuses).
#[test]
fn vah_row4_malformed_nominee_keeps_existing_path() {
    let _fleet = common::FleetLock::acquire("vah");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let cfg = honest_slot();
    let fallback = spawn_fake_miner(cfg.clone());
    let rig = rig(exe, Some(&fallback));

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vah r4: initial tip: {e}"));
    let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    arm_honest(&cfg, &block);

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &block.0,
        Some("not-an-endpoint"),
        Duration::from_secs(120),
    )
    .unwrap_or_else(|e| panic!("vah r4: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vah r4: malformed degrade must not reject the hit: {hitr}"
    );
    assert_eq!(
        fallback.requests.load(Ordering::SeqCst),
        1,
        "vah r4: the fallback must serve the one verify"
    );
    let stderr = read_file_to_string(&rig.dir.join("ordering-stderr.log"));
    assert_eq!(
        stderr
            .lines()
            .filter(|l| l.contains("hit: malformed verify_rpc"))
            .count(),
        1,
        "vah r4: the existing malformed loud line, exactly once; stderr:\n{stderr}"
    );
    assert_eq!(
        loud_count(&rig.dir),
        0,
        "vah r4: the allowlist drop line must NOT fire behind the shape check"
    );
    cleanup(rig);
}

/// Row 5: --verify-allow-host admits a host — proven by the nominee being
/// ATTEMPTED: its dial fails on the refused 127.0.0.2 port (instant, DNS-
/// free), the transport fallback fires, the hit lands on the fallback.
#[test]
fn vah_row5_verify_allow_host_flag_admits_nominee() {
    let _fleet = common::FleetLock::acquire("vah");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let cfg = honest_slot();
    let fallback = spawn_fake_miner(cfg.clone());
    let rig = rig_with(
        exe,
        Some(&fallback),
        &[
            "--verify-allow-host".to_string(),
            "127.0.0.2".to_string(),
        ],
        false,
    );

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vah r5: initial tip: {e}"));
    let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    arm_honest(&cfg, &block);

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &block.0,
        Some("127.0.0.2:59999"),
        Duration::from_secs(120),
    )
    .unwrap_or_else(|e| panic!("vah r5: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vah r5: admitted nominee's transport failure must fall back: {hitr}"
    );
    assert_eq!(
        loud_count(&rig.dir),
        0,
        "vah r5: an admitted host must NOT produce a drop line"
    );
    let stdout = read_file_to_string(&rig.stdout_log);
    assert!(
        stdout.contains("verify delegate: primary 127.0.0.2:59999 h=1"),
        "vah r5: the admitted nominee must head the chain; log:\n{stdout}"
    );
    assert!(
        stdout.contains("transport failure") && stdout.contains("falling back"),
        "vah r5: the nominee must be attempted (transport fallback proof); log:\n{stdout}"
    );
    assert_eq!(
        fallback.requests.load(Ordering::SeqCst),
        1,
        "vah r5: the fallback must serve the one verify"
    );
    cleanup(rig);
}

/// Row 6: empty pool + the built-in default --miner-rpc -> 127.0.0.1 is in
/// the allow set (the default keeps the set from ever being empty).
#[test]
fn vah_row6_default_miner_rpc_host_is_in_set_without_any_flag() {
    let _fleet = common::FleetLock::acquire("vah");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let cfg = honest_slot();
    let primary = spawn_fake_miner(cfg.clone());
    let rig = rig_no_miner_flag(exe);

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vah r6: initial tip: {e}"));
    let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    arm_honest(&cfg, &block);

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &block.0,
        Some(&primary.addr),
        Duration::from_secs(120),
    )
    .unwrap_or_else(|e| panic!("vah r6: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vah r6: 127.0.0.1 nominee must be admitted via the default --miner-rpc host: {hitr}"
    );
    assert_eq!(
        primary.requests.load(Ordering::SeqCst),
        1,
        "vah r6: the nominee must serve the one verify"
    );
    let stdout = read_file_to_string(&rig.stdout_log);
    assert!(
        !stdout.contains("falling back"),
        "vah r6: no fallback may fire; log:\n{stdout}"
    );
    assert_eq!(loud_count(&rig.dir), 0, "vah r6: no drop line");
    cleanup(rig);
}

/// Row 7: TN_TEST_SKIP_GPU=1 — the extraction gate still fires (loud line,
/// it is unconditional), but the verify face is skipped wholesale and the hit
/// is accepted on the cheap layers alone (no endpoint is ever contacted: the
/// configured fallback here is a dead port and acceptance still lands).
#[test]
fn vah_row7_skip_gpu_gate_is_harmless_hit_still_accepted() {
    let _fleet = common::FleetLock::acquire("vah");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let rig = rig_with(exe, None, &[], true); // skip node, dead fallback

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vah r7: initial tip: {e}"));
    let (face, _hash, _ld, _ps, _toks) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &face,
        Some("localhost:59999"),
        Duration::from_secs(60),
    )
    .unwrap_or_else(|e| panic!("vah r7: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vah r7: under skip the hit must be accepted on the cheap layers: {hitr}"
    );
    assert_eq!(
        loud_count(&rig.dir),
        1,
        "vah r7: the extraction gate is unconditional — one drop line expected"
    );
    cleanup(rig);
}

/// Row 8: same host, other port -> passes (host-level semantics; the
/// port-level residual is the documented honest boundary).
#[test]
fn vah_row8_same_host_other_port_passes() {
    let _fleet = common::FleetLock::acquire("vah");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let nominee_cfg = honest_slot();
    let fallback_cfg = honest_slot();
    let nominee = spawn_fake_miner(nominee_cfg.clone());
    let fallback = spawn_fake_miner(fallback_cfg.clone());
    let rig = rig(exe, Some(&fallback)); // allow set = {127.0.0.1}

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vah r8: initial tip: {e}"));
    let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    arm_honest(&nominee_cfg, &block);
    // the fallback would also answer honestly if contacted — the drill then
    // proves it was NOT contacted, i.e. the nominee truly headed the chain.
    arm_honest(&fallback_cfg, &block);

    // different PORT than miner_rpc's, same host: admitted.
    let hitr = submit_hit(
        &rig.ordering_rpc,
        &block.0,
        Some(&nominee.addr),
        Duration::from_secs(120),
    )
    .unwrap_or_else(|e| panic!("vah r8: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vah r8: same-host different-port nominee must pass: {hitr}"
    );
    assert_eq!(
        nominee.requests.load(Ordering::SeqCst),
        1,
        "vah r8: the other-port nominee must serve the one verify"
    );
    assert_eq!(
        fallback.requests.load(Ordering::SeqCst),
        0,
        "vah r8: the configured fallback must NOT be contacted"
    );
    assert_eq!(loud_count(&rig.dir), 0, "vah r8: no drop line");
    cleanup(rig);
}

/// Row 9 (black box): foreign nominee + dishonest GPU layer -> the block is
/// still adjudicated by the real recompute face (the configured chain serves,
/// the semantic comparison rejects) — nomination-independent — plus the
/// pinned loud line. Divergence shape = T6 (toks +1, ld/ps honest).
#[test]
fn vah_row9_foreign_nominee_block_still_adjudicated_and_rejected() {
    let _fleet = common::FleetLock::acquire("vah");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let cfg = honest_slot();
    let fallback = spawn_fake_miner(cfg.clone());
    let rig = rig(exe, Some(&fallback));

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vah r9: initial tip: {e}"));
    let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    {
        // ld/ps honest, toks divergent: pin the rejection to the toks mismatch
        let (_, _, ld_hex, ps_hex, toks_v) = &block;
        let mut c = cfg.lock().unwrap();
        c.toks = toks_v.iter().map(|t| t + 1).collect(); // diverge
        c.ld = ld_hex.clone();
        c.ps = ps_hex.clone();
    }

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &block.0,
        Some("localhost:59999"),
        Duration::from_secs(120),
    )
    .unwrap_or_else(|e| panic!("vah r9: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(false),
        "vah r9: the dishonest block must be rejected regardless of the dropped nominee: {hitr}"
    );
    let err = hitr["hitr"]["err"].as_str().unwrap_or("");
    assert!(
        err.contains("toks divergence"),
        "vah r9: the rejection must name the divergence (got {err:?})"
    );
    assert_eq!(
        fallback.requests.load(Ordering::SeqCst),
        1,
        "vah r9: the configured chain must have adjudicated the block"
    );
    assert_eq!(
        loud_count(&rig.dir),
        1,
        "vah r9: one drop line for the foreign nominee"
    );
    cleanup(rig);
}

/// Row 11 (batch 23): the status counter counts dropped nominees. Two
/// foreign-nominee hits -> {"status"}.metrics.verify_delegation.
/// nominee_dropped_total == 2 (exactly two loud lines); a third hit with an
/// IN-SET nominee leaves the counter at 2 (an admitted nominee is never
/// counted). Every hit is adjudicated end to end: all three accepted, the
/// fake serves all three verifies.
#[test]
fn vah_row11_status_counter_counts_dropped_nominees() {
    let _fleet = common::FleetLock::acquire("vah");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let cfg = honest_slot();
    let fallback = spawn_fake_miner(cfg.clone());
    let rig = rig(exe, Some(&fallback)); // allow set = {127.0.0.1}

    let counter = |rig: &Rig| -> u64 {
        let resp = rpc_call_to(
            &rig.ordering_rpc,
            "{\"status\":null}",
            Duration::from_secs(10),
        )
        .unwrap_or_else(|e| panic!("vah r11: status rpc: {e}"));
        resp["status"]["metrics"]["verify_delegation"]["nominee_dropped_total"]
            .as_u64()
            .unwrap_or_else(|| {
                panic!(
                    "vah r11: verify_delegation.nominee_dropped_total missing/not u64: {resp}"
                )
            })
    };

    // Fresh node: the segment is always present, starting at zero.
    assert_eq!(
        counter(&rig),
        0,
        "vah r11: nominee_dropped_total must start at zero"
    );

    // Two foreign-nominee hits: each drops the nominee (one loud line, one
    // counter bump) and still lands via the configured fallback.
    for i in 1..=2u64 {
        let (tip_height, tip_hash) = get_tip(&rig.ordering_rpc)
            .unwrap_or_else(|e| panic!("vah r11: tip before hit {i}: {e}"));
        let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
        arm_honest(&cfg, &block);
        let hitr = submit_hit(
            &rig.ordering_rpc,
            &block.0,
            Some("localhost:59999"),
            Duration::from_secs(120),
        )
        .unwrap_or_else(|e| panic!("vah r11: hit {i} rpc: {e}"));
        assert_eq!(
            hitr["hitr"]["ok"].as_bool(),
            Some(true),
            "vah r11: foreign-nominee hit {i} must still be accepted: {hitr}"
        );
        assert_eq!(
            counter(&rig),
            i,
            "vah r11: counter must read {i} after foreign-nominee hit {i}"
        );
        assert_eq!(
            loud_count(&rig.dir),
            i as usize,
            "vah r11: exactly {i} loud drop line(s) after hit {i}"
        );
    }
    assert_eq!(
        fallback.requests.load(Ordering::SeqCst),
        2,
        "vah r11: the configured fallback must serve both dropped-nominee verifies"
    );

    // Third hit, IN-SET nominee (the fallback itself, host 127.0.0.1):
    // admitted — the counter stays at 2 and no new loud line appears.
    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vah r11: tip before hit 3: {e}"));
    let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    arm_honest(&cfg, &block);
    let hitr = submit_hit(
        &rig.ordering_rpc,
        &block.0,
        Some(&fallback.addr),
        Duration::from_secs(120),
    )
    .unwrap_or_else(|e| panic!("vah r11: hit 3 rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vah r11: in-set-nominee hit 3 must be accepted: {hitr}"
    );
    assert_eq!(
        counter(&rig),
        2,
        "vah r11: an admitted nominee must NOT move the counter"
    );
    assert_eq!(
        loud_count(&rig.dir),
        2,
        "vah r11: no drop line may fire for an admitted nominee"
    );
    assert_eq!(
        fallback.requests.load(Ordering::SeqCst),
        3,
        "vah r11: the admitted nominee must serve the third verify"
    );
    cleanup(rig);
}

/// Row 12 (batch 27): the E5b status counter counts shape failures. Three
/// malformed-nominee hits (missing port / empty host / port overflow) drive
/// {"status"}.metrics.verify_delegation.nominee_malformed_total 1 -> 2 -> 3
/// while nominee_dropped_total stays 0 (the drop counter sits BEHIND the
/// shape check, so a shape refusal can never reach it). One foreign-host
/// hit then moves nominee_dropped_total to 1 with the malformed counter
/// unmoved — the two counters never cross-count. Every hit is still
/// accepted via the configured fallback (degrade, not reject).
#[test]
fn vah_row12_malformed_counter_counts_shape_failures_only() {
    let _fleet = common::FleetLock::acquire("vah");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let cfg = honest_slot();
    let fallback = spawn_fake_miner(cfg.clone());
    let rig = rig(exe, Some(&fallback)); // allow set = {127.0.0.1}

    let counters = |rig: &Rig| -> (u64, u64) {
        let resp = rpc_call_to(
            &rig.ordering_rpc,
            "{\"status\":null}",
            Duration::from_secs(10),
        )
        .unwrap_or_else(|e| panic!("vah r12: status rpc: {e}"));
        let vd = &resp["status"]["metrics"]["verify_delegation"];
        let dropped = vd["nominee_dropped_total"].as_u64().unwrap_or_else(|| {
            panic!("vah r12: nominee_dropped_total missing/not u64: {resp}")
        });
        let malformed = vd["nominee_malformed_total"]
            .as_u64()
            .unwrap_or_else(|| {
                panic!("vah r12: nominee_malformed_total missing/not u64: {resp}")
            });
        (dropped, malformed)
    };

    // Fresh node: both counters zero (segment always present).
    assert_eq!(
        counters(&rig),
        (0, 0),
        "vah r12: both counters must start at zero"
    );

    // Three shape-broken nominees: each fires the malformed loud line and
    // the malformed counter — never the drop counter, never a drop line.
    let shapes = ["127.0.0.1", ":9222", "127.0.0.1:99999"];
    for (i, nominee) in shapes.iter().enumerate() {
        let n = i + 1;
        let (tip_height, tip_hash) = get_tip(&rig.ordering_rpc)
            .unwrap_or_else(|e| panic!("vah r12: tip before hit {n}: {e}"));
        let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
        arm_honest(&cfg, &block);
        let hitr = submit_hit(
            &rig.ordering_rpc,
            &block.0,
            Some(nominee),
            Duration::from_secs(120),
        )
        .unwrap_or_else(|e| panic!("vah r12: hit {n} rpc: {e}"));
        assert_eq!(
            hitr["hitr"]["ok"].as_bool(),
            Some(true),
            "vah r12: malformed-nominee hit {n} must still be accepted: {hitr}"
        );
        assert_eq!(
            counters(&rig),
            (0, n as u64),
            "vah r12: after shape-failure hit {n}: dropped stays 0, malformed must be {n}"
        );
        assert_eq!(
            loud_count(&rig.dir),
            0,
            "vah r12: no allowlist drop line may fire behind the shape check"
        );
    }

    // One foreign-host hit: the drop counter moves, the malformed counter
    // does not (the counters never cross-count).
    let (tip_height, tip_hash) = get_tip(&rig.ordering_rpc)
        .unwrap_or_else(|e| panic!("vah r12: tip before foreign hit: {e}"));
    let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    arm_honest(&cfg, &block);
    let hitr = submit_hit(
        &rig.ordering_rpc,
        &block.0,
        Some("localhost:59999"),
        Duration::from_secs(120),
    )
    .unwrap_or_else(|e| panic!("vah r12: foreign hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vah r12: foreign-nominee hit must still be accepted: {hitr}"
    );
    assert_eq!(
        counters(&rig),
        (1, 3),
        "vah r12: foreign hit moves dropped to 1 and leaves malformed at 3"
    );
    assert_eq!(
        loud_count(&rig.dir),
        1,
        "vah r12: exactly one allowlist drop line for the foreign hit"
    );
    // the fallback served every verify (3 malformed + 1 foreign = 4)
    assert_eq!(
        fallback.requests.load(Ordering::SeqCst),
        4,
        "vah r12: the configured fallback must serve all four verifies"
    );
    cleanup(rig);
}

/// Row 13 (batch 31a): the gate is STATELESS per hit — a scripted
/// same-host variant sequence (exact -> padded -> port-zero -> exact ->
/// trailing-space -> exact) must keep admits as admits and drops as drops
/// with no carry-over: a hostile variant never poisons a later exact
/// nominee, and an admitted nominee never relaxes the check for later
/// variants. Every hit is still adjudicated end to end via the configured
/// fallback.
#[test]
fn vah_row13_same_host_variant_sequence_never_poisons_the_gate() {
    let _fleet = common::FleetLock::acquire("vah");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let cfg = honest_slot();
    let fallback = spawn_fake_miner(cfg.clone());
    let rig = rig(exe, Some(&fallback)); // allow set = {127.0.0.1}

    let counters = |rig: &Rig| -> (u64, u64) {
        let resp = rpc_call_to(
            &rig.ordering_rpc,
            "{\"status\":null}",
            Duration::from_secs(10),
        )
        .unwrap_or_else(|e| panic!("vah r13: status rpc: {e}"));
        let vd = &resp["status"]["metrics"]["verify_delegation"];
        let dropped = vd["nominee_dropped_total"].as_u64().unwrap_or_else(|| {
            panic!("vah r13: nominee_dropped_total missing/not u64: {resp}")
        });
        let malformed = vd["nominee_malformed_total"]
            .as_u64()
            .unwrap_or_else(|| {
                panic!("vah r13: nominee_malformed_total missing/not u64: {resp}")
            });
        (dropped, malformed)
    };

    // variants over the fallback's own host:port (in-set by construction).
    // Shape semantics pinned here: a LEADING space stays inside the host
    // field (well-formed, allowlist drop), while a TRAILING space lands in
    // the port field and breaks the u16 parse (malformed path, never a
    // drop) — the sequence proves the two refusal classes never blur.
    let exact = fallback.addr.clone(); // in set -> nominee admitted
    let padded = format!(" {exact}"); // host " 127.0.0.1" -> well-formed, allowlist drop
    let padded2 = format!("{exact} "); // port "59336 " -> u16 parse fails -> MALFORMED
    let port_zero = "127.0.0.1:0"; // same host, port 0 -> host-level admit (row 8)
    let seq = [
        (exact.clone(), 0, 0),
        (padded, 1, 0),
        (port_zero.to_string(), 1, 0),
        (exact.clone(), 1, 0), // legal AGAIN after a hostile variant
        (padded2, 1, 1),       // trailing space = malformed, not a drop
        (exact.clone(), 1, 1), // legal again: still admitted
    ];
    // OBSERVABLE (the degrade semantics — same lesson as rows 3/9): the HIT
    // is accepted regardless (ok=true every step); the gate verdict lives in
    // the drop counter + loud line (and the malformed counter for shape
    // failures), and the fake miner serves exactly one verify per hit
    // whether the nominee was admitted (primary) or dropped (fallback walk).

    for (i, (nominee, want_drops, want_malformed)) in seq.iter().enumerate() {
        let n = i + 1;
        let (tip_height, tip_hash) = get_tip(&rig.ordering_rpc)
            .unwrap_or_else(|e| panic!("vah r13: tip before hit {n}: {e}"));
        let block = build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
        arm_honest(&cfg, &block);
        let hitr = submit_hit(
            &rig.ordering_rpc,
            &block.0,
            Some(nominee.as_str()),
            Duration::from_secs(120),
        )
        .unwrap_or_else(|e| panic!("vah r13: hit {n} rpc: {e}"));
        assert_eq!(
            hitr["hitr"]["ok"].as_bool(),
            Some(true),
            "vah r13: hit {n} must be accepted regardless of the nominee (degrade): {hitr}"
        );
        assert_eq!(
            counters(&rig),
            (*want_drops, *want_malformed),
            "vah r13: after hit {n} dropped must be {want_drops}, malformed {want_malformed}"
        );
        assert_eq!(
            fallback.requests.load(Ordering::SeqCst),
            i + 1,
            "vah r13: the fake miner serves exactly one verify per hit"
        );
        assert_eq!(
            loud_count(&rig.dir),
            *want_drops as usize,
            "vah r13: one loud drop line per dropped variant"
        );
    }
    cleanup(rig);
}
