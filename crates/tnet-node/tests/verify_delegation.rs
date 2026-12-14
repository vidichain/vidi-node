// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! L2 verify-delegation drills: the hit-carried `verify_rpc` routing.
//!
//! Drives the REAL `vidid-genesis` ordering binary with the GPU acceptance
//! path ACTIVE (no `TN_TEST_SKIP_GPU`) and FAKE miner verify servers
//! answering the `{"verify":...}` RPC. Zero GPU is involved anywhere: the
//! ordering's cheap layers (envelope seed binding, `check_target_v2` on the
//! pow digest, roots) are pure CPU, and the recompute itself is delegated to
//! a canned line-JSON responder configured with the exact (toks,
//! logits_digest, prompt_sha) the test embedded in the block, so the
//! semantic-comparison layers pass or fail exactly as each drill intends.
//!
//! The pow digest is CPU-mineable because the test chooses toks and
//! logits_digest freely and hashes the same domain string the real miner
//! uses (`vidi/test/v0/fx/v1|vidi/test/v0/pow/v1|<ld>|int64|(4,)|<toks>;`);
//! unit fields do not feed the envelope hash, so the seed binding from the
//! fc6 choreography is unaffected.
//!
//! Error-class routing under test (the two classes are the
//! explicit `rpc_call` Result boundary — Transport — vs the body checks —
//! Semantic; never string-matched):
//! - T1 primary ok            -> accepted; fallback never contacted
//! - T2 semantic reject       -> rejected; NO fallback (semantic is final)
//! - T3 transport failure     -> exactly one fallback attempt -> accepted
//! - T4 both unreachable      -> rejected (fail-closed)
//! - T5 in-flight guard       -> a duplicate candidate is refused WHILE
//!   the first attempt is in flight; a first attempt that ends PENDING
//!   releases the height and the fresh candidate is accepted
//! - T6 recompute divergence  -> rejected (toks mismatch)

use serde_json::Value;
use std::fs::{self, File};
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

mod common;

// ---------------------------------------------------------------------------
// shared helpers (same shapes as fc6 — file-local by design)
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
        "vdel-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir)
        .unwrap_or_else(|e| panic!("vdel: create temp dir {}: {e}", dir.display()));
    dir
}

fn read_file_to_string(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| format!("<could not read {}: {e}>", path.display()))
}

/// Spawn one vidid-genesis ordering node with the GPU acceptance path ACTIVE
/// (no TN_TEST_SKIP_GPU anywhere in the environment). Verify work is
/// delegated to the fake miners below — nothing GPU ever runs.
fn spawn_ordering(exe: &str, args: &[String], data: &Path, tag: &str) -> (ChildGuard, PathBuf) {
    let stdout_log = data.join(format!("{tag}-stdout.log"));
    let stderr_log = data.join(format!("{tag}-stderr.log"));
    let out_f =
        File::create(&stdout_log).unwrap_or_else(|e| panic!("vdel: create {tag} stdout log: {e}"));
    let err_f =
        File::create(&stderr_log).unwrap_or_else(|e| panic!("vdel: create {tag} stderr log: {e}"));
    let child = Command::new(exe)
        .args(args)
        .env_remove("TN_TEST_SKIP_GPU")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .unwrap_or_else(|e| panic!("vdel: spawn {tag}: {e}"));
    (ChildGuard { child }, stdout_log)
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
                "vdel: file {} did not contain {needle:?} within {cap_secs}s; content:\n{content}",
                path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// One JSON-line RPC round trip with an explicit read-timeout budget (the
/// ordering answers `hitr` only after its verify delegation completes, which
/// the stale-race drill intentionally stretches past the default).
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
    // drain to EOF before dropping - the node then closes first, so
    // this client never lands in TIME_WAIT on its ephemeral port (Windows
    // reuses the same source port for the next connect to the same node
    // port -> WSAEADDRINUSE under gate pressure; drain-first doctrine).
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

// ---------------------------------------------------------------------------
// fake miner verify servers
// ---------------------------------------------------------------------------

/// What the fake miner answers for every `{"verify":...}` request.
#[derive(Clone)]
struct FakeCfg {
    ok: bool,
    err: String,
    toks: Vec<i64>,
    ld: String, // logits_digest hex, must match the block header for Ok paths
    ps: String, // prompt_sha hex, must match the block header for Ok paths
}

impl FakeCfg {
    fn honest(toks: Vec<i64>, ld: String, ps: String) -> Arc<Mutex<FakeCfg>> {
        Arc::new(Mutex::new(FakeCfg {
            ok: true,
            err: String::new(),
            toks,
            ld,
            ps,
        }))
    }
    fn reject() -> Arc<Mutex<FakeCfg>> {
        Arc::new(Mutex::new(FakeCfg {
            ok: false,
            err: "fake semantic reject".into(),
            toks: Vec::new(),
            ld: String::new(),
            ps: String::new(),
        }))
    }
}

struct FakeMiner {
    addr: String,
    requests: Arc<AtomicUsize>,
    /// Send `()` to release a parked (stalling) response — the stale-race
    /// drill's primary holds its answer until the chain has moved on.
    release: Option<mpsc::Sender<()>>,
}

impl Drop for FakeMiner {
    fn drop(&mut self) {
        // unblock a parked responder so its thread can exit
        if let Some(r) = &self.release {
            let _ = r.send(());
        }
        // close the listener by connecting once (incoming() loop wakes and
        // the thread sees the closed cfg channel on drop of its Arcs)
        let _ = TcpStream::connect(&self.addr);
    }
}

/// Direct-bind a free `:0` port and serve canned verify answers until the
/// guard drops. The reserve->drop->bind handoff is gone —
/// the bound socket IS the address (an in-process fake endpoint, nothing
/// to race).
fn spawn_fake_miner(cfg: Arc<Mutex<FakeCfg>>, park: bool) -> FakeMiner {
    spawn_fake_miner_hb(cfg, park, 0)
}

/// V2-2 variant: stream `heartbeats` `{"vrb":...}` progress lines before the
/// canned answer — exercises the ordering's line-loop reader.
fn spawn_fake_miner_hb(
    cfg: Arc<Mutex<FakeCfg>>,
    park: bool,
    heartbeats: u32,
) -> FakeMiner {
    let listener = TcpListener::bind("127.0.0.1:0")
        .unwrap_or_else(|e| panic!("vdel: fake miner bind: {e}"));
    let addr = listener
        .local_addr()
        .expect("vdel: fake miner local_addr")
        .to_string();
    let requests = Arc::new(AtomicUsize::new(0));
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let gate: Arc<Mutex<Option<mpsc::Receiver<()>>>> =
        Arc::new(Mutex::new(if park { Some(release_rx) } else { None }));
    let req_c = requests.clone();
    let cfg_t = cfg.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            if req_c.fetch_add(1, Ordering::SeqCst) == usize::MAX {
                break;
            }
            let mut req_line = String::new();
            {
                let mut reader =
                    BufReader::new(stream.try_clone().expect("vdel: fake try_clone"));
                if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
                    continue;
                }
            }
            let req: Value = serde_json::from_str(req_line.trim()).unwrap_or(Value::Null);
            // Park here if configured (stale-race primary): the ordering's
            // rpc_call waits up to 600s, the drill releases in ~seconds.
            if let Some(rx) = gate.lock().expect("vdel: gate lock").take() {
                let _ = rx.recv();
            }
            // V2-2: stream heartbeats before the answer when configured.
            for _ in 0..heartbeats {
                let _ = stream
                    .write_all(b"{\"vrb\":{\"phase\":\"recompute\"}}\n");
                let _ = stream.flush();
                std::thread::sleep(Duration::from_millis(150));
            }
            let cfg = cfg_t.lock().expect("vdel: cfg lock").clone();
            // the verdict must be attributable — sign it with the
            // drill-key keypair (the block miner is that key's address).
            let (sk, pk) = drill_keypair();
            let resp = signed_vr(&req, &cfg, &sk, &pk);
            let mut w = stream;
            let _ = w.write_all(format!("{resp}\n").as_bytes());
            let _ = w.flush();
        }
    });
    FakeMiner {
        addr,
        requests,
        release: if park { Some(release_tx) } else { None },
    }
}

/// A parked fake that, once released, CLOSES the connection WITHOUT
/// answering — the transport-failure face (the leg went silent).
///
/// The amended T5 needs the first attempt to end PENDING (no attributable
/// verdict) so the in-flight guard releases the height and the newer
/// candidate can take it.
fn spawn_fake_miner_silent() -> FakeMiner {
    let listener = TcpListener::bind("127.0.0.1:0")
        .unwrap_or_else(|e| panic!("vdel: fake miner bind: {e}"));
    let addr = listener
        .local_addr()
        .expect("vdel: fake miner local_addr")
        .to_string();
    let requests = Arc::new(AtomicUsize::new(0));
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let gate: Arc<Mutex<Option<mpsc::Receiver<()>>>> = Arc::new(Mutex::new(Some(release_rx)));
    let req_c = requests.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            if req_c.fetch_add(1, Ordering::SeqCst) == usize::MAX {
                break;
            }
            let mut req_line = String::new();
            {
                let mut reader =
                    BufReader::new(stream.try_clone().expect("vdel: fake try_clone"));
                if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
                    continue;
                }
            }
            // Park until the drill releases, then go SILENT: the connection
            // closes with no verdict at all — the transport-failure face.
            if let Some(rx) = gate.lock().expect("vdel: gate lock").take() {
                let _ = rx.recv();
            }
            drop(stream);
        }
    });
    FakeMiner {
        addr,
        requests,
        release: Some(release_tx),
    }
}

/// An address that (almost certainly) refuses connections: bind a listener
/// on `:0`, read the port, then DROP the listener — nothing listens there
/// afterwards, and that is the point (the configured fallback the drills
/// must never need). A semantic dead address, not a spawn port — the
/// release race is the feature, implemented locally instead of via the
/// fleet reserve helper. A would-be listener is still
/// caught by the request-count assertions.
fn dead_port() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("vdel: dead-port bind");
    let addr = l.local_addr().expect("vdel: dead-port addr").to_string();
    drop(l);
    addr
}

// ---------------------------------------------------------------------------
// block builder: honest cheap layers, self-consistent GPU layer
// ---------------------------------------------------------------------------

/// Build one v0.3 block whose cheap layers are fully honest (seed recompute,
/// pow target at START_BITS) and whose GPU layer (toks / logits_digest /
/// prompt_sha) is chosen BY THE TEST — the returned values are exactly what
/// an honest fake miner must echo for the recompute comparison to pass.
/// Returns (face-hex, block-hash-hex, ld-hex, ps-hex, toks).
fn build_hit_block(
    height: u64,
    prev_hex: &str,
    miner: [u8; 33],
    toks: [i64; 4],
) -> (String, String, String, String, Vec<i64>) {
    let prev_bytes = hex_to_bytes(prev_hex).expect("vdel: prev hex");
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
    let body = BodyV03 {
        txs: Vec::new(),
        seals: Vec::new(),
        vouches: Vec::new(),
    };
    let mut block =
        assemble_block(&params, &body).unwrap_or_else(|e| panic!("vdel: assemble h{height}: {e}"));
    // honest envelope binding (unit fields do not feed the envelope hash)
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce)
        .unwrap_or_else(|e| panic!("vdel: seed h{height}: {e}"));
    // the unit's prompt_sha is bound to the seed — the fixture
    // DERIVES it and puts it in the unit (earlier it echoed the zero field).
    let ps_bytes: [u8; 32] = {
        let v = tnet_core::validate::prompt_sha_of(&to_hex(&block.header.unit.seed))
            .unwrap_or_else(|e| panic!("vdel: prompt_sha_of h{height}: {e}"));
        let raw = hex_to_bytes(&v).expect("vdel: ps hex");
        let mut a = [0u8; 32];
        a.copy_from_slice(&raw);
        a
    };
    block.header.unit.prompt_sha = ps_bytes;
    let ps_hex = to_hex(&ps_bytes);

    // GPU layer, chosen by the test. logits_digest derives from a salted hash
    // so the pow digest can be re-mined cheaply until it meets START_BITS.
    let ld_base = format!("vdel-ld-{height}");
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
        .expect("vdel: ld hex")
        .try_into()
        .expect("vdel: ld 32B");
    block.header.unit.pow_digest = hex_to_bytes(&pd_hex)
        .expect("vdel: pd hex")
        .try_into()
        .expect("vdel: pd 32B");

    let face = encode_block_v03(&block).unwrap_or_else(|e| panic!("vdel: encode h{height}: {e}"));
    let hash = block_hash_v03(&block).unwrap_or_else(|e| panic!("vdel: hash h{height}: {e}"));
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
// the drills
// ---------------------------------------------------------------------------

/// Committee=1 refuses unsigned verdicts, so the drill miner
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

/// A signed `{"vr":…}` verdict over the request's block fields.
/// `ok=false` signs the zeroed verdict shape the node rebuilds for a reject.
fn signed_vr(req: &Value, cfg: &FakeCfg, sk: &[u8], pk: &[u8]) -> Value {
    let v = &req["verify"];
    let seed_b = hex_to_bytes(v["seed"].as_str().unwrap_or("")).unwrap_or_default();
    let miner_b = hex_to_bytes(v["miner"].as_str().unwrap_or("")).unwrap_or_default();
    let nonce = v["nonce"].as_u64().unwrap_or(0);
    let height = v["height"].as_u64().unwrap_or(0);
    let ok = cfg.ok;
    let pd = if ok {
        pow_digest_of(&cfg.ld, &cfg.toks)
    } else {
        String::new()
    };
    let mut vr = serde_json::json!({
        "ok": ok,
        "err": if ok { serde_json::Value::Null } else { Value::from(cfg.err.clone()) },
        "toks": if ok { Value::from(cfg.toks.clone()) } else { Value::Null },
        "logits_digest": if cfg.ld.is_empty() { Value::Null } else { Value::from(cfg.ld.clone()) },
        "pow_digest": if ok { Value::from(pd.clone()) } else { Value::Null },
        "prompt_sha": if cfg.ps.is_empty() { Value::Null } else { Value::from(cfg.ps.clone()) },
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
            toks: if ok { cfg.toks.as_slice() } else { &[] },
            logits_digest_hex: if ok { cfg.ld.as_str() } else { "" },
            pow_digest_hex: if ok { pd.as_str() } else { "" },
            prompt_sha_hex: if ok { cfg.ps.as_str() } else { "" },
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
    rig_with(exe, fallback, &[])
}

/// Rig variant with extra CLI args (V2 drills: `--verify-pool`, env gates).
/// rpc rides `:0` and the address is learned off the node's
/// own listening line (the learn IS the readiness); gossip has no consumer
/// and rides `:0`.
fn rig_with(exe: &str, fallback: Option<&FakeMiner>, extra: &[String]) -> Rig {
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
    // default flip: these drills pin the single-endpoint serial
    // delegation; the production default is committee=2, so opt into the
    // explicit legacy spelling.
    args.push("--verify-committee".to_string());
    args.push("1".to_string());
    let (node, stdout_log) = spawn_ordering(exe, &args, &dir, "ordering");
    let stderr_log = dir.join("ordering-stderr.log");
    let rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    let log = wait_file_contains(&stdout_log, "vidid-genesis v0.3 mode=ordering", 15);
    assert!(
        log.contains("test_skip_gpu=false"),
        "vdel: drill must run with the GPU acceptance path ACTIVE (banner said otherwise):\n{log}"
    );
    Rig {
        node: Some(node),
        ordering_rpc: rpc,
        stdout_log,
        dir,
    }
}

fn base_toks() -> [i64; 4] {
    // toks are vocabulary-range token ids now (was [11, -22, 33, -44])
    [11, 22, 33, 44]
}

/// The same rig WITHOUT any --verify-committee flag: the node runs the
/// production default (committee 2 since the owner flip).
fn rig_default_committee(
    exe: &str,
    fallback: Option<&FakeMiner>,
) -> Rig {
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
    let (node, stdout_log) = spawn_ordering(exe, &args, &dir, "ordering");
    let stderr_log = dir.join("ordering-stderr.log");
    let rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    let log = wait_file_contains(&stdout_log, "vidid-genesis v0.3 mode=ordering", 15);
    assert!(
        log.contains("test_skip_gpu=false"),
        "vdel: default-committee drill must run GPU-active:\n{log}"
    );
    Rig {
        node: Some(node),
        ordering_rpc: rpc,
        stdout_log,
        dir,
    }
}

/// DEFAULT-FLIP regression (owner decision 2026-12-11): with NO
/// --verify-committee flag the production default is 2. One honest SIGNED
/// endpoint is ONE signing key, never a quorum — the hit must stay unjudged
/// with the typed incomplete-quorum text (independence by default), not be
/// accepted on a self-nomination.
#[test]
fn vdel_default_committee_two_needs_two_signing_keys() {
    let _fleet = common::FleetLock::acquire("vdel");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let primary_cfg = FakeCfg::honest(Vec::new(), String::new(), String::new());
    let primary = spawn_fake_miner(primary_cfg.clone(), false);
    let mut rig = rig_default_committee(exe, None);
    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vdel default: initial tip: {e}"));
    let (face, _hash, ld_hex, ps_hex, toks_v) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    {
        let mut c = primary_cfg.lock().unwrap();
        c.toks = toks_v;
        c.ld = ld_hex;
        c.ps = ps_hex;
    }
    let hitr = submit_hit(
        &rig.ordering_rpc,
        &face,
        Some(&primary.addr),
        Duration::from_secs(60),
    )
    .unwrap_or_else(|e| panic!("vdel default: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(false),
        "the default committee=2 must refuse a single signed endpoint: {hitr}"
    );
    let err = hitr["hitr"]["err"].as_str().unwrap_or("");
    assert!(
        (err.contains("committee incomplete") || err.contains("liveness degraded"))
            && err.contains("1/2"),
        "the refusal must be a typed quorum face (1/2): {err:?}"
    );
    rig.node = None;
    std::fs::remove_dir_all(&rig.dir).ok();
}

/// T1: primary answers ok -> accepted; fallback never contacted.
#[test]
fn vdel_t1_primary_ok_accepts_without_fallback() {
    let _fleet = common::FleetLock::acquire("vdel");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let toks = base_toks();

    let primary_cfg = FakeCfg::honest(Vec::new(), String::new(), String::new()); // filled below
    let primary = spawn_fake_miner(primary_cfg.clone(), false);
    let mut rig = rig(exe, None); // fallback: dead port — must never be hit

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vdel t1: initial tip: {e}"));
    assert_eq!(tip_height, 0, "vdel t1: chain must start empty");

    let (face, hash, ld_hex, ps_hex, toks_v) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), toks);
    {
        let mut c = primary_cfg.lock().unwrap();
        c.toks = toks_v.clone();
        c.ld = ld_hex.clone();
        c.ps = ps_hex.clone();
    }

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &face,
        Some(&primary.addr),
        Duration::from_secs(120),
    )
    .unwrap_or_else(|e| panic!("vdel t1: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vdel t1: hit must be accepted: {hitr}"
    );
    assert_eq!(hitr["hitr"]["height"].as_u64(), Some(1), "vdel t1: height");
    assert_eq!(
        hitr["hitr"]["hash"].as_str(),
        Some(hash.as_str()),
        "vdel t1: hash mismatch"
    );
    assert_eq!(
        primary.requests.load(Ordering::SeqCst),
        1,
        "vdel t1: primary must serve exactly the one verify"
    );
    let log = read_file_to_string(&rig.stdout_log);
    assert!(
        log.contains(&format!("verify delegate: primary {} h=1", primary.addr)),
        "vdel t1: ordering must log the delegated primary target; log:\n{log}"
    );
    assert!(
        !log.contains("falling back"),
        "vdel t1: no fallback may fire on a healthy primary; log:\n{log}"
    );
    rig.node = None; // explicit stop before guard drop noise
    std::fs::remove_dir_all(&rig.dir).ok();
}

/// T2: primary answers ok=false (semantic) -> rejected, NO fallback attempt.
#[test]
fn vdel_t2_semantic_reject_is_final() {
    let _fleet = common::FleetLock::acquire("vdel");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let primary = spawn_fake_miner(FakeCfg::reject(), false);
    let fallback_cfg = FakeCfg::honest(Vec::new(), String::new(), String::new());
    let fallback = spawn_fake_miner(fallback_cfg.clone(), false);
    let mut rig = rig(exe, Some(&fallback));

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vdel t2: initial tip: {e}"));
    let (face, _hash, ld_hex, ps_hex, toks_v) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    {
        let mut c = fallback_cfg.lock().unwrap();
        c.toks = toks_v;
        c.ld = ld_hex;
        c.ps = ps_hex;
    }

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &face,
        Some(&primary.addr),
        Duration::from_secs(60),
    )
    .unwrap_or_else(|e| panic!("vdel t2: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(false),
        "vdel t2: semantic reject must reject the block: {hitr}"
    );
    let err = hitr["hitr"]["err"].as_str().unwrap_or("");
    assert!(
        err.contains("GPU verify rejected"),
        "vdel t2: error must surface the semantic rejection: {err:?}"
    );
    assert_eq!(
        primary.requests.load(Ordering::SeqCst),
        1,
        "vdel t2: primary must have been asked once"
    );
    assert_eq!(
        fallback.requests.load(Ordering::SeqCst),
        0,
        "vdel t2: SEMANTIC reject must NOT fall back (final)"
    );
    let log = read_file_to_string(&rig.stdout_log);
    assert!(
        !log.contains("falling back"),
        "vdel t2: no fallback line may appear; log:\n{log}"
    );
    rig.node = None;
    std::fs::remove_dir_all(&rig.dir).ok();
}

/// T3: primary unreachable (transport) -> exactly one fallback attempt ->
/// accepted by the fallback.
#[test]
fn vdel_t3_transport_failure_falls_back() {
    let _fleet = common::FleetLock::acquire("vdel");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let fallback_cfg = FakeCfg::honest(Vec::new(), String::new(), String::new());
    let fallback = spawn_fake_miner(fallback_cfg.clone(), false);
    let mut rig = rig(exe, Some(&fallback));

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vdel t3: initial tip: {e}"));
    let (face, _hash, ld_hex, ps_hex, toks_v) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    {
        let mut c = fallback_cfg.lock().unwrap();
        c.toks = toks_v;
        c.ld = ld_hex;
        c.ps = ps_hex;
    }

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &face,
        Some(&dead_port()),
        Duration::from_secs(60),
    )
    .unwrap_or_else(|e| panic!("vdel t3: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vdel t3: transport failure must fall back to the configured verifier: {hitr}"
    );
    assert_eq!(
        fallback.requests.load(Ordering::SeqCst),
        1,
        "vdel t3: fallback must serve exactly one verify"
    );
    let log = read_file_to_string(&rig.stdout_log);
    assert!(
        log.contains("transport failure") && log.contains("falling back"),
        "vdel t3: ordering must log the transport-class fallback loudly; log:\n{log}"
    );
    rig.node = None;
    std::fs::remove_dir_all(&rig.dir).ok();
}

/// T4: primary unreachable AND fallback unreachable -> rejected (fail-closed).
#[test]
fn vdel_t4_both_unreachable_rejects() {
    let _fleet = common::FleetLock::acquire("vdel");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let mut rig = rig(exe, None); // fallback: dead port

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vdel t4: initial tip: {e}"));
    let (face, _hash, _ld, _ps, _toks) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &face,
        Some(&dead_port()),
        Duration::from_secs(60),
    )
    .unwrap_or_else(|e| panic!("vdel t4: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(false),
        "vdel t4: both-unreachable must reject (fail-closed): {hitr}"
    );
    // transport exhaustion is the PENDING face — a distinct
    // operator text (no attributable verdict; the block is left unjudged),
    // with the honest-stall reason preserved inside.
    let err = hitr["hitr"]["err"].as_str().unwrap_or("");
    assert!(
        err.contains("GPU verify unavailable (no attributable verdict"),
        "vdel t4: transport exhaustion must surface the PENDING face: {err:?}"
    );
    assert!(
        err.contains("failed on every endpoint"),
        "vdel t4: the honest-stall reason must survive: {err:?}"
    );
    rig.node = None;
    std::fs::remove_dir_all(&rig.dir).ok();
}

/// T5 (amended 2026-12-14 — the in-flight height guard).
///
/// OLD semantics ("stale race loses after chain advances"): the primary
/// stalls mid-verify, another hit advances the chain, and the released
/// primary's Ok still loses with the stale error. That shape is gone: the
/// in-flight guard refuses a duplicate candidate BEFORE any committee
/// window is spent, so a second candidate can no longer win the height
/// while the first one is parked.
///
/// NEW semantics:
///   1. while the first attempt is in flight, a duplicate candidate for the
///      same height is REFUSED with the typed "duplicate height in flight"
///      error, and the duplicate never reaches the committee;
///   2. when the first attempt's verify ends PENDING (its leg went silent —
///      no attributable verdict), the RAII guard releases the height;
///   3. the fresh candidate for that height is then ACCEPTED — the liveness
///      property survives as the budget-expiry takeover.
#[test]
fn vdel_t5_duplicate_refused_in_flight_then_pending_release_admits_the_fresh_candidate() {
    let _fleet = common::FleetLock::acquire("vdel");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let toks = base_toks();

    // The primary parks and then goes SILENT: its verify must end PENDING.
    let primary = spawn_fake_miner_silent();
    let mut rig = rig(exe, None); // fallback dead: the pending face comes from the primary alone

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vdel t5: initial tip: {e}"));

    // Block A (slow): parked at the fake primary, never answered.
    let (face_a, _hash_a, _ld_a, _ps_a, _toks_a) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), toks);
    // Block B (fast): same height, same prev — its verify is served instantly.
    let (face_b, _hash_b, ld_b, ps_b, toks_b) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), toks);
    let b_cfg = FakeCfg::honest(toks_b, ld_b, ps_b);
    let fast = spawn_fake_miner(b_cfg, false);

    // Submit A in the background; wait until the primary has parked on it.
    let rpc_o = rig.ordering_rpc.clone();
    let face_a_c = face_a.clone();
    let primary_addr = primary.addr.clone();
    let a_handle = std::thread::spawn(move || {
        submit_hit(
            &rpc_o,
            &face_a_c,
            Some(&primary_addr),
            Duration::from_secs(180),
        )
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while primary.requests.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "vdel t5: primary never received block A's verify"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // The primary holds its answer; give the responder a beat to reach the
    // park point before the duplicate arrives.
    std::thread::sleep(Duration::from_millis(300));

    // (1) The duplicate arrives while A is in flight: refused, typed, and it
    // never reaches the committee.
    let hitr_b = submit_hit(
        &rig.ordering_rpc,
        &face_b,
        Some(&fast.addr),
        Duration::from_secs(60),
    )
    .unwrap_or_else(|e| panic!("vdel t5: hit B rpc: {e}"));
    assert_eq!(
        hitr_b["hitr"]["ok"].as_bool(),
        Some(false),
        "vdel t5: the duplicate must be refused while the first attempt is in flight: {hitr_b}"
    );
    let err_b = hitr_b["hitr"]["err"].as_str().unwrap_or("");
    assert!(
        err_b.contains("duplicate height in flight"),
        "vdel t5: the refusal must be typed (got {err_b:?})"
    );
    assert_eq!(
        fast.requests.load(Ordering::SeqCst),
        0,
        "vdel t5: the refused duplicate must not spend a committee window"
    );

    // (2) Release A: the leg goes silent, so its verify ends PENDING (no
    // attributable verdict) and the RAII guard releases the height.
    if let Some(r) = &primary.release {
        let _ = r.send(());
    }
    let hitr_a = a_handle
        .join()
        .unwrap_or_else(|e| panic!("vdel t5: hit A thread panicked: {e:?}"))
        .unwrap_or_else(|e| panic!("vdel t5: hit A rpc: {e}"));
    assert_eq!(
        hitr_a["hitr"]["ok"].as_bool(),
        Some(false),
        "vdel t5: the stalled attempt must not be accepted: {hitr_a}"
    );
    let err_a = hitr_a["hitr"]["err"].as_str().unwrap_or("");
    assert!(
        err_a.contains("GPU verify unavailable (no attributable verdict"),
        "vdel t5: the stalled attempt must end as PENDING (got {err_a:?})"
    );

    // (3) The fresh candidate takes the released height and is accepted.
    // Its own honest fake answers it: a fresh block's prompt_sha differs
    // from B's, so the canned verdict must match C's own header values.
    let (face_c, _hash_c, ld_c, ps_c, toks_c) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), toks);
    let fast_c = spawn_fake_miner(FakeCfg::honest(toks_c, ld_c, ps_c), false);
    let hitr_c = submit_hit(
        &rig.ordering_rpc,
        &face_c,
        Some(&fast_c.addr),
        Duration::from_secs(60),
    )
    .unwrap_or_else(|e| panic!("vdel t5: hit C rpc: {e}"));
    assert_eq!(
        hitr_c["hitr"]["ok"].as_bool(),
        Some(true),
        "vdel t5: the fresh candidate must be accepted after the pending release: {hitr_c}"
    );
    let (tip_after, _hash_after) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vdel t5: tip after C: {e}"));
    assert_eq!(
        tip_after,
        tip_height + 1,
        "vdel t5: the accepted candidate must have advanced the chain"
    );
    rig.node = None;
    std::fs::remove_dir_all(&rig.dir).ok();
}

/// T6: primary answers ok with DIVERGENT toks -> rejected on the comparison.
#[test]
fn vdel_t6_recompute_divergence_rejects() {
    let _fleet = common::FleetLock::acquire("vdel");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let primary_cfg = FakeCfg::honest(Vec::new(), String::new(), String::new());
    let primary = spawn_fake_miner(primary_cfg.clone(), false);
    let mut rig = rig(exe, None);

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vdel t6: initial tip: {e}"));
    let (face, _hash, ld_hex, ps_hex, toks_v) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    {
        let mut c = primary_cfg.lock().unwrap();
        c.toks = toks_v.iter().map(|t| t + 1).collect(); // diverge
        c.ld = ld_hex;
        c.ps = ps_hex;
    }

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &face,
        Some(&primary.addr),
        Duration::from_secs(60),
    )
    .unwrap_or_else(|e| panic!("vdel t6: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(false),
        "vdel t6: toks divergence must reject: {hitr}"
    );
    let err = hitr["hitr"]["err"].as_str().unwrap_or("");
    assert!(
        err.contains("toks divergence"),
        "vdel t6: error must name the divergence (got {err:?})"
    );
    rig.node = None;
    std::fs::remove_dir_all(&rig.dir).ok();
}

/// T7 (V2-3, the 2026-11-18 live fleet scenario): the hit-carried primary AND
/// the configured `--miner-rpc` are dead (the secondary tunnel carried both), but a
/// `--verify-pool` third endpoint is alive -> the chain walks two transport
/// failures and the pool endpoint accepts the block.
#[test]
fn vdel_t7_pool_endpoint_recovers_dead_primary_and_fallback() {
    let _fleet = common::FleetLock::acquire("vdel");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");

    let pool_cfg = FakeCfg::honest(Vec::new(), String::new(), String::new());
    let pool = spawn_fake_miner(pool_cfg.clone(), false);
    let extra = vec!["--verify-pool".to_string(), pool.addr.clone()];
    let mut rig = rig_with(exe, None, &extra); // --miner-rpc: dead port

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vdel t7: initial tip: {e}"));
    let (face, _hash, ld_hex, ps_hex, toks_v) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), base_toks());
    {
        let mut c = pool_cfg.lock().unwrap();
        c.toks = toks_v;
        c.ld = ld_hex;
        c.ps = ps_hex;
    }

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &face,
        Some(&dead_port()),
        Duration::from_secs(120),
    )
    .unwrap_or_else(|e| panic!("vdel t7: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vdel t7: the pool endpoint must rescue a dead primary+fallback chain: {hitr}"
    );
    assert_eq!(
        pool.requests.load(Ordering::SeqCst),
        1,
        "vdel t7: the pool endpoint must serve exactly one verify"
    );
    let log = read_file_to_string(&rig.stdout_log);
    assert_eq!(
        log.matches("falling back").count(),
        2,
        "vdel t7: exactly two transport-failure hops (primary -> miner_rpc -> pool); log:\n{log}"
    );
    assert!(
        !log.contains("no endpoint left"),
        "vdel t7: the chain must not run dry; log:\n{log}"
    );
    rig.node = None;
    std::fs::remove_dir_all(&rig.dir).ok();
}

/// T8 (V2-2): a primary that streams `{"vrb":...}` heartbeats and then answers
/// ok — the line-loop reader treats progress as liveness and accepts via the
/// primary; no fallback fires.
#[test]
fn vdel_t8_heartbeating_primary_accepts_without_fallback() {
    let _fleet = common::FleetLock::acquire("vdel");
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let toks = base_toks();

    let primary_cfg = FakeCfg::honest(Vec::new(), String::new(), String::new());
    let primary = spawn_fake_miner_hb(primary_cfg.clone(), false, 3);
    let mut rig = rig(exe, None); // fallback: dead port — must never be hit

    let (tip_height, tip_hash) =
        get_tip(&rig.ordering_rpc).unwrap_or_else(|e| panic!("vdel t8: initial tip: {e}"));
    let (face, _hash, ld_hex, ps_hex, toks_v) =
        build_hit_block(tip_height + 1, &tip_hash, drill_miner(), toks);
    {
        let mut c = primary_cfg.lock().unwrap();
        c.toks = toks_v;
        c.ld = ld_hex;
        c.ps = ps_hex;
    }

    let hitr = submit_hit(
        &rig.ordering_rpc,
        &face,
        Some(&primary.addr),
        Duration::from_secs(60),
    )
    .unwrap_or_else(|e| panic!("vdel t8: hit rpc: {e}"));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "vdel t8: heartbeats must keep the primary alive to its answer: {hitr}"
    );
    assert_eq!(
        primary.requests.load(Ordering::SeqCst),
        1,
        "vdel t8: primary serves exactly the one verify"
    );
    let log = read_file_to_string(&rig.stdout_log);
    assert!(
        log.contains("verify heartbeat"),
        "vdel t8: the ordering must log the received heartbeats; log:\n{log}"
    );
    assert!(
        !log.contains("falling back"),
        "vdel t8: heartbeats must NOT trigger a fallback; log:\n{log}"
    );
    rig.node = None;
    std::fs::remove_dir_all(&rig.dir).ok();
}
