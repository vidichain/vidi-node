// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! End-to-end tests for verifier committee hedging/failover/liveness,
//! condvar hit-heartbeat wakeup, and off-accept gossip handshakes against
//! the real `vidid-genesis` binary.

use serde_json::Value;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::keys;
use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, encode_block_v03, pow_seed_v03, AssembleParams, BodyV03,
};
use tnet_core::validate::check_target_v2;
use tnet_core::START_BITS;

mod common;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn fresh_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vidi-perf-fp-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct ChildGuard {
    child: Child,
    dir: PathBuf,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        fs::remove_dir_all(&self.dir).ok();
    }
}

fn spawn_node(
    args: &[String],
    envs: &[(&str, &str)],
    skip_gpu: bool,
    dir: PathBuf,
) -> (ChildGuard, PathBuf, PathBuf) {
    let exe = env!("CARGO_BIN_EXE_vidid-genesis");
    let stdout_log = dir.join("node-stdout.log");
    let stderr_log = dir.join("node-stderr.log");
    let out_f = File::create(&stdout_log).expect("create stdout log");
    let err_f = File::create(&stderr_log).expect("create stderr log");
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f));
    if skip_gpu {
        cmd.env("TN_TEST_SKIP_GPU", "1");
    } else {
        cmd.env_remove("TN_TEST_SKIP_GPU");
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let child = cmd.spawn().expect("spawn vidid-genesis");
    (ChildGuard { child, dir }, stdout_log, stderr_log)
}

fn rpc_call(addr: &str, body: &str, timeout: Duration) -> Value {
    let mut stream = common::node_tls::dial(addr).expect("tls dial rpc");
    stream.sock.set_read_timeout(Some(timeout)).expect("read timeout");
    stream.sock.set_write_timeout(Some(timeout)).expect("write timeout");
    stream.write_all(body.as_bytes()).expect("write body");
    stream.write_all(b"\n").expect("write nl");
    stream.flush().expect("flush");
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read rpc line");
        assert!(n > 0, "unexpected EOF waiting for RPC answer");
        let v: Value = serde_json::from_str(line.trim()).expect("parse rpc json");
        if v.get("hitp").is_some() {
            continue;
        }
        return v;
    }
}

fn get_tip(rpc: &str) -> (u64, String) {
    let v = rpc_call(rpc, r#"{"tip":{}}"#, Duration::from_secs(10));
    let h = v["tip"]["height"].as_u64().expect("tip height");
    let hash = v["tip"]["hash"].as_str().expect("tip hash").to_string();
    (h, hash)
}

#[derive(Clone)]
struct CannedAnswer {
    toks: Vec<i64>,
    logits_digest_hex: String,
    prompt_sha_hex: String,
    pow_digest_hex: String,
}

fn mine_cpu_block(
    height: u64,
    prev_hex: &str,
    miner: [u8; 33],
    ts: u64,
) -> (String, CannedAnswer) {
    let prev_bytes = hex_to_bytes(prev_hex).expect("prev hex");
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&prev_bytes);
    let mut blk = assemble_block(
        &AssembleParams {
            height,
            prev,
            ts,
            bits: START_BITS as u8,
            miner,
            state_root: None,
            base_fee: common::drill_block_base_fee(height),
            fee_burned: 0,
        },
        &BodyV03 {
            service_vouches: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
            seal_votes: vec![],
        },
    )
    .expect("assemble block");
    blk.header.unit.nonce = 42 + height;
    blk.header.unit.seed = pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
    let prompt_sha_hex = tnet_core::validate::prompt_sha_of(&to_hex(&blk.header.unit.seed))
        .expect("prompt_sha_of");
    let prompt_sha: [u8; 32] = hex_to_bytes(&prompt_sha_hex)
        .expect("prompt_sha hex")
        .try_into()
        .expect("prompt_sha 32B");
    let toks = vec![7, 101, 202, 303];
    let mut logits_digest = [0u8; 32];
    let mut pow_digest = [0u8; 32];
    let mut found = false;
    for k in 0u64..2_000_000 {
        logits_digest[..8].copy_from_slice(&k.to_le_bytes());
        logits_digest[8..16].copy_from_slice(&height.to_le_bytes());
        let pd_hex = tnet_core::validate::pow_digest_of(&toks, &to_hex(&logits_digest));
        if check_target_v2(&pd_hex, START_BITS as usize) {
            pow_digest = hex_to_bytes(&pd_hex)
                .expect("pow_digest hex")
                .try_into()
                .expect("pow_digest 32B");
            found = true;
            break;
        }
    }
    assert!(found, "failed to find CPU pow_digest under START_BITS");
    blk.header.unit.toks = toks.clone();
    blk.header.unit.logits_digest = logits_digest;
    blk.header.unit.prompt_sha = prompt_sha;
    blk.header.unit.pow_digest = pow_digest;
    let face = to_hex(&encode_block_v03(&blk).expect("encode block"));
    let ans = CannedAnswer {
        toks,
        logits_digest_hex: to_hex(&logits_digest),
        prompt_sha_hex: to_hex(&prompt_sha),
        pow_digest_hex: to_hex(&pow_digest),
    };
    (face, ans)
}

struct FakeVerifyServer {
    addr: String,
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
}

impl Drop for FakeVerifyServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
    }
}

fn spawn_signed_verifier(
    listener: TcpListener,
    sk: Vec<u8>,
    pk: Vec<u8>,
    answer: Arc<Mutex<Option<CannedAnswer>>>,
) -> FakeVerifyServer {
    let addr = listener.local_addr().expect("local_addr").to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(AtomicUsize::new(0));
    let stop_t = Arc::clone(&stop);
    let reqs_t = Arc::clone(&requests);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_t.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut s) = stream else { break };
            reqs_t.fetch_add(1, Ordering::SeqCst);
            let mut line = String::new();
            {
                let mut r = BufReader::new(s.try_clone().expect("clone"));
                if r.read_line(&mut line).is_err() || line.is_empty() {
                    continue;
                }
            }
            let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
            let v = &req["verify"];
            let seed_bytes = hex_to_bytes(v["seed"].as_str().unwrap_or("")).unwrap_or_default();
            let miner_bytes = hex_to_bytes(v["miner"].as_str().unwrap_or("")).unwrap_or_default();
            if seed_bytes.len() != 32 || miner_bytes.len() != 33 {
                continue;
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&seed_bytes);
            let mut miner = [0u8; 33];
            miner.copy_from_slice(&miner_bytes);
            let nonce = v["nonce"].as_u64().unwrap_or(0);
            let height = v["height"].as_u64().unwrap_or(0);
            let Some(ans) = answer.lock().expect("answer lock").clone() else {
                continue;
            };
            let fields = keys::VrSignFields {
                seed: &seed,
                nonce,
                height,
                miner: &miner,
                ok: true,
                toks: &ans.toks,
                logits_digest_hex: &ans.logits_digest_hex,
                pow_digest_hex: &ans.pow_digest_hex,
                prompt_sha_hex: &ans.prompt_sha_hex,
                extra: &[],
            };
            let sig = keys::vr_sig_sign(&sk, &fields).expect("vr sign");
            let resp = serde_json::json!({
                "vr": {
                    "ok": true,
                    "err": Value::Null,
                    "toks": ans.toks,
                    "logits_digest": ans.logits_digest_hex,
                    "pow_digest": ans.pow_digest_hex,
                    "prompt_sha": ans.prompt_sha_hex,
                    "pk": to_hex(&pk),
                    "sig": to_hex(&sig),
                }
            });
            let _ = writeln!(s, "{resp}");
            let _ = s.flush();
        }
    });
    FakeVerifyServer {
        addr,
        stop,
        requests,
    }
}

fn spawn_silent_verifier(listener: TcpListener) -> FakeVerifyServer {
    let addr = listener.local_addr().expect("local_addr").to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(AtomicUsize::new(0));
    let stop_t = Arc::clone(&stop);
    let reqs_t = Arc::clone(&requests);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_t.load(Ordering::SeqCst) {
                break;
            }
            let Ok(s) = stream else { break };
            reqs_t.fetch_add(1, Ordering::SeqCst);
            let stop_c = Arc::clone(&stop_t);
            std::thread::spawn(move || {
                let mut r = BufReader::new(s);
                let mut line = String::new();
                let _ = r.read_line(&mut line);
                // Hold connection silently open until test drops the server.
                while !stop_c.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(50));
                }
            });
        }
    });
    FakeVerifyServer {
        addr,
        stop,
        requests,
    }
}

fn read_log(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

/// Committee=2 with 1 blackholed/silent leg (sorted FIRST in `--verify-map`)
/// and 2 fast signed legs:
/// - Block 1 hedges onto the standby fast leg and accepts in < 3s (no 90s
///   quiet stall, no false `VERIFY LIVENESS DEGRADED`).
/// - Block 2 benefits from integer-ms EWMA health ordering and accepts in
///   < 800ms without hitting the 1s hedge delay at all.
#[test]
fn committee_two_hedges_blackholed_leg_and_promotes_fast_legs() {
    let _fleet = common::FleetLock::acquire("committee_two_hedges_blackholed_leg");

    // Bind 3 ephemeral listeners and sort by address string so we know which
    // endpoint `verify_endpoints_committee` places FIRST.
    let mut listeners: Vec<(String, TcpListener)> = (0..3)
        .map(|_| {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind verifier");
            let a = l.local_addr().expect("addr").to_string();
            (a, l)
        })
        .collect();
    listeners.sort_by(|a, b| a.0.cmp(&b.0));
    let (silent_addr, silent_l) = listeners.remove(0);
    let (fast1_addr, fast1_l) = listeners.remove(0);
    let (fast2_addr, fast2_l) = listeners.remove(0);

    let (sk0, pk0) = keys::keypair_from_seed(&[0x31u8; 32]);
    let (sk1, pk1) = keys::keypair_from_seed(&[0x32u8; 32]);
    let (sk2, pk2) = keys::keypair_from_seed(&[0x33u8; 32]);
    let _ = sk0;
    let addr0 = addr_bytes_of_pk(&pk0);
    let addr1 = addr_bytes_of_pk(&pk1);
    let addr2 = addr_bytes_of_pk(&pk2);

    let answer_cell: Arc<Mutex<Option<CannedAnswer>>> = Arc::new(Mutex::new(None));
    let _ep_silent = spawn_silent_verifier(silent_l);
    let ep_fast1 = spawn_signed_verifier(fast1_l, sk1, pk1.clone(), Arc::clone(&answer_cell));
    let ep_fast2 = spawn_signed_verifier(fast2_l, sk2, pk2.clone(), Arc::clone(&answer_cell));

    let verify_map_arg = format!(
        "{}={}={},{}={}={},{}={}={}",
        to_hex(&addr0),
        to_hex(&pk0),
        silent_addr,
        to_hex(&addr1),
        to_hex(&pk1),
        fast1_addr,
        to_hex(&addr2),
        to_hex(&pk2),
        fast2_addr,
    );

    let dir = fresh_dir("hedge");
    let args = vec![
        "--mode".to_string(),
        "ordering".to_string(),
        "--data".to_string(),
        dir.to_string_lossy().to_string(),
        "--rpc".to_string(),
        "127.0.0.1:0".to_string(),
        "--gossip".to_string(),
        "127.0.0.1:0".to_string(),
        "--miner-rpc".to_string(),
        silent_addr.clone(),
        "--verify-committee".to_string(),
        "2".to_string(),
        "--verify-map".to_string(),
        verify_map_arg,
    ];
    let (_guard, stdout_log, stderr_log) = spawn_node(
        &args,
        &[
            ("TN_VERIFY_HEDGE_SECS", "1"),
            ("TN_VERIFY_QUIET_SECS", "90"),
        ],
        false,
        dir.clone(),
    );
    let rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    common::node_tls::register(&dir, &[&rpc]);

    // Block 1: silent leg is endpoints[0]; hedge at 1s launches fast2 and accepts in < 3s.
    let (tip_h, tip_hash) = get_tip(&rpc);
    assert_eq!(tip_h, 0);
    let ts1 = now_unix();
    let (face1, ans1) = mine_cpu_block(1, &tip_hash, addr1, ts1);
    *answer_cell.lock().expect("set answer 1") = Some(ans1);

    let t0 = Instant::now();
    let hitr1 = rpc_call(
        &rpc,
        &format!(r#"{{"hit":{{"face":"{face1}"}}}}"#),
        Duration::from_secs(15),
    );
    let elapsed1 = t0.elapsed();
    assert_eq!(
        hitr1["hitr"]["ok"].as_bool(),
        Some(true),
        "block 1 must accept via hedged fast legs: {hitr1}"
    );
    assert!(
        elapsed1 < Duration::from_secs(3),
        "committee=2 with 1 silent leg must accept in < 3s, took {elapsed1:?}"
    );
    let log1 = read_log(&stdout_log);
    assert!(
        log1.contains("hedging to standby"),
        "expected standby hedge log line; log:\n{log1}"
    );
    assert!(
        !log1.contains("VERIFY LIVENESS DEGRADED"),
        "must not emit false VERIFY LIVENESS DEGRADED; log:\n{log1}"
    );

    // Block 2: fast1 and fast2 now have measured EWMA latency and sort ahead of
    // silent_addr, so Block 2 completes well before the 1s hedge window.
    let (tip_h2, tip_hash2) = get_tip(&rpc);
    assert_eq!(tip_h2, 1);
    let (face2, ans2) = mine_cpu_block(2, &tip_hash2, addr2, ts1 + 1);
    *answer_cell.lock().expect("set answer 2") = Some(ans2);

    let t1 = Instant::now();
    let hitr2 = rpc_call(
        &rpc,
        &format!(r#"{{"hit":{{"face":"{face2}"}}}}"#),
        Duration::from_secs(15),
    );
    let elapsed2 = t1.elapsed();
    assert_eq!(
        hitr2["hitr"]["ok"].as_bool(),
        Some(true),
        "block 2 must accept via EWMA-promoted fast legs: {hitr2}"
    );
    assert!(
        elapsed2 < Duration::from_millis(800),
        "EWMA-promoted block 2 should complete before 1s hedge, took {elapsed2:?}"
    );
    assert_eq!(ep_fast1.requests.load(Ordering::SeqCst), 2);
    assert_eq!(ep_fast2.requests.load(Ordering::SeqCst), 2);
}

/// Regression pin for the `configured_failed` HashSet fix:
/// 1 dead configured endpoint failing 3x (initial + 2 retries) out of 3
/// configured endpoints while the other 2 endpoints share a single signing key
/// must report `verify committee incomplete`, NEVER `VERIFY LIVENESS DEGRADED`.
#[test]
fn committee_two_single_dead_endpoint_never_triggers_false_liveness_degraded() {
    let _fleet = common::FleetLock::acquire("committee_two_no_false_degraded");

    // Pick a dead port (bind and immediately close).
    let dead_port = TcpListener::bind("127.0.0.1:0")
        .expect("bind dead")
        .local_addr()
        .expect("dead addr")
        .to_string();

    let l1 = TcpListener::bind("127.0.0.1:0").expect("bind live1");
    let l2 = TcpListener::bind("127.0.0.1:0").expect("bind live2");
    let live1_addr = l1.local_addr().expect("live1").to_string();
    let live2_addr = l2.local_addr().expect("live2").to_string();

    // Both live endpoints sign with the SAME miner key (hit's own miner key,
    // unregistered in verify-map so self-bind accepts both, yielding 1 distinct key).
    let (sk, pk) = keys::keypair_from_seed(&[0x44u8; 32]);
    let miner = addr_bytes_of_pk(&pk);
    let answer_cell: Arc<Mutex<Option<CannedAnswer>>> = Arc::new(Mutex::new(None));
    let _ep1 = spawn_signed_verifier(l1, sk.clone(), pk.clone(), Arc::clone(&answer_cell));
    let _ep2 = spawn_signed_verifier(l2, sk, pk, Arc::clone(&answer_cell));

    let dir = fresh_dir("no-false-degraded");
    let args = vec![
        "--mode".to_string(),
        "ordering".to_string(),
        "--data".to_string(),
        dir.to_string_lossy().to_string(),
        "--rpc".to_string(),
        "127.0.0.1:0".to_string(),
        "--gossip".to_string(),
        "127.0.0.1:0".to_string(),
        "--miner-rpc".to_string(),
        dead_port,
        "--verify-pool".to_string(),
        format!("{live1_addr},{live2_addr}"),
        "--verify-committee".to_string(),
        "2".to_string(),
    ];
    let (_guard, stdout_log, stderr_log) = spawn_node(&args, &[], false, dir.clone());
    let rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    common::node_tls::register(&dir, &[&rpc]);

    let (_tip_h, tip_hash) = get_tip(&rpc);
    let (face, ans) = mine_cpu_block(1, &tip_hash, miner, now_unix());
    *answer_cell.lock().expect("set answer") = Some(ans);

    let hitr = rpc_call(
        &rpc,
        &format!(r#"{{"hit":{{"face":"{face}"}}}}"#),
        Duration::from_secs(15),
    );
    assert_eq!(hitr["hitr"]["ok"].as_bool(), Some(false));
    let err = hitr["hitr"]["err"].as_str().unwrap_or("");
    assert!(
        err.contains("verify committee incomplete") && err.contains("1/2"),
        "expected verify committee incomplete 1/2, got: {err}"
    );
    assert!(
        !err.contains("liveness degraded"),
        "must not falsely report liveness degraded: {err}"
    );
    let log = read_log(&stdout_log);
    assert!(
        !log.contains("VERIFY LIVENESS DEGRADED"),
        "stdout must not contain VERIFY LIVENESS DEGRADED; log:\n{log}"
    );
}

/// With `TN_HIT_HEARTBEAT=1`, Condvar wakeup ensures instant rejects and fast
/// accepts return in < 200ms instead of sleeping up to 5.0s in `hb_thread`.
#[test]
fn hit_heartbeat_condvar_instant_reject_and_fast_accept_under_200ms() {
    let _fleet = common::FleetLock::acquire("hit_heartbeat_condvar");

    let dir = fresh_dir("hb-condvar");
    let args = vec![
        "--mode".to_string(),
        "ordering".to_string(),
        "--data".to_string(),
        dir.to_string_lossy().to_string(),
        "--rpc".to_string(),
        "127.0.0.1:0".to_string(),
        "--gossip".to_string(),
        "127.0.0.1:0".to_string(),
    ];
    let (_guard, stdout_log, stderr_log) =
        spawn_node(&args, &[("TN_HIT_HEARTBEAT", "1")], true, dir.clone());
    let rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    common::node_tls::register(&dir, &[&rpc]);

    // 1. Instant reject (bad hex) must return in < 200ms (never 5.0s).
    let t0 = Instant::now();
    let bad = rpc_call(&rpc, r#"{"hit":{"face":"zz_not_hex"}}"#, Duration::from_secs(10));
    let bad_elapsed = t0.elapsed();
    assert_eq!(bad["hitr"]["ok"].as_bool(), Some(false));
    assert!(
        bad_elapsed < Duration::from_millis(200),
        "TN_HIT_HEARTBEAT=1 instant reject must return in < 200ms, took {bad_elapsed:?}"
    );

    // 2. Fast accept (skip-gpu) must also return in < 200ms (never 5.0s).
    let (_tip_h, tip_hash) = get_tip(&rpc);
    let (_sk, pk) = keys::keypair_from_seed(&[0x55u8; 32]);
    let miner = addr_bytes_of_pk(&pk);
    let (face, _) = mine_cpu_block(1, &tip_hash, miner, now_unix());
    let t1 = Instant::now();
    let ok = rpc_call(
        &rpc,
        &format!(r#"{{"hit":{{"face":"{face}"}}}}"#),
        Duration::from_secs(10),
    );
    let ok_elapsed = t1.elapsed();
    assert_eq!(ok["hitr"]["ok"].as_bool(), Some(true), "fast accept: {ok}");
    assert!(
        ok_elapsed < Duration::from_millis(200),
        "TN_HIT_HEARTBEAT=1 fast accept must return in < 200ms, took {ok_elapsed:?}"
    );
}

/// Off-accept gossip handshake: a silent peer parked mid-TLS handshake must
/// NEVER freeze the gossip accept loop for a second peer completing TLS + HELLO.
#[test]
fn gossip_off_accept_handshake_does_not_stall_second_peer() {
    let _fleet = common::FleetLock::acquire("gossip_off_accept_handshake");

    let dir = fresh_dir("off-accept-gossip");
    let args = vec![
        "--mode".to_string(),
        "ordering".to_string(),
        "--data".to_string(),
        dir.to_string_lossy().to_string(),
        "--rpc".to_string(),
        "127.0.0.1:0".to_string(),
        "--gossip".to_string(),
        "127.0.0.1:0".to_string(),
    ];
    let (_guard, stdout_log, stderr_log) = spawn_node(
        &args,
        &[("TN_HANDSHAKE_TIMEOUT_SECS", "30")],
        true,
        dir.clone(),
    );
    let rpc = common::wait_listening_port(&stdout_log, "node rpc listening on ", &stderr_log);
    let gossip = common::wait_listening_port(&stdout_log, "gossip listening on ", &stderr_log);
    common::node_tls::register(&dir, &[&rpc, &gossip]);

    // Peer 1 connects raw TCP and sends ZERO bytes (stalls mid-TLS handshake).
    let _stalled_peer = TcpStream::connect(&gossip).expect("connect stalled peer");
    std::thread::sleep(Duration::from_millis(100));

    // Peer 2 immediately dials via pinned TLS and receives ordering's MSG_HELLO.
    let t0 = Instant::now();
    let mut healthy_peer = common::node_tls::dial(&gossip).expect("peer 2 TLS handshake");
    healthy_peer
        .sock
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let mut hdr = [0u8; 4];
    healthy_peer
        .read_exact(&mut hdr)
        .expect("peer 2 reads MSG_HELLO length");
    let len = u32::from_le_bytes(hdr) as usize;
    let mut body = vec![0u8; len];
    healthy_peer
        .read_exact(&mut body)
        .expect("peer 2 reads MSG_HELLO body");
    let elapsed = t0.elapsed();
    assert_eq!(body[1], 1, "expected MSG_HELLO (mtype=1)");
    assert!(
        elapsed < Duration::from_secs(1),
        "second peer must complete TLS + receive HELLO in < 1s despite stalled peer 1, took {elapsed:?}"
    );
}
