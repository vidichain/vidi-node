// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Batch 14 lane-C scale numbers drill (numbers only — no optimization in
//! scope). Three independent `#[ignore]`d tests, each run EXPLICITLY, in
//! RELEASE, on a quiet machine, ONE AT A TIME (FleetLock is re-entrant
//! inside one process, so `--exact` serialization is part of the run
//! recipe — concurrent drills would contend for CPU and pollute tails):
//!
//! ```text
//! cargo test --release -p tnet-node --test scale_numbers_drill sync_replay_10k -- --ignored --exact --nocapture
//! cargo test --release -p tnet-node --test scale_numbers_drill snapshot_100k_leaf_install -- --ignored --exact --nocapture
//! cargo test --release -p tnet-node --test scale_numbers_drill seal_dense_1000_max -- --ignored --exact --nocapture
//! ```
//!
//! What each drill measures:
//!
//! 1. `sync_replay_10k` — 10000 empty blocks assembled OFFLINE (deterministic
//!    ts=h; bits from the REAL v2 retarget schedule via `bits_for_height_v03`;
//!    checkpoint `state_root`s through the real `advance_block_v03`
//!    transition), written as genesis ledger jsonl, replayed by REAL node
//!    boots (`load_chain`): one boot per 1000-block prefix gives the
//!    cumulative replay curve and per-1000 deltas; an empty-dir boot is the
//!    process-init baseline. No gossip anywhere.
//!
//! 2. `snapshot_100k_leaf_install` — a SYNTHETIC large state (50k balances +
//!    50k nonces = 100k leaves; CONSTRUCTED, not chain-achieved — every
//!    printed line says so): real `encode_snapshot` / `decode_snapshot` /
//!    `state_root_v03` timings in-process (the node's own snapshot.rs,
//!    compiled in via the standard module-first `#[path]` include, the same
//!    device snapshot_sync_tests uses). The INSTALL faces at 100k leaves are
//!    then probed for real, not assumed: both fail closed by design (the
//!    node's 1 MiB rpc request-line cap and the 1 MiB hex-input cap of
//!    `tx::hex_to_bytes` on the marker envelope), and the drill copies the
//!    node's own refusals verbatim, bisects the largest state each install
//!    face accepts, and times both installs at their boundaries.
//!
//! 3. `seal_dense_1000_max` — the DENSEST LEGAL seal face on a 1000-block
//!    hermetic chain, mined through the honest
//!    `{"template"}` -> assemble -> `{"hit"}` flow with per-block accept
//!    timing (p50/p95/max). §4.2 legality arithmetic, which is why the
//!    nominal "4 seals in EVERY one of 1000 blocks" cannot exist and what
//!    runs instead:
//!    - every accepted seal needs `count >= 1` blocks MINED BY ITS MINER
//!      inside its range (the held-row recount) — a seal consumes at least
//!      one strictly-past height (circularity guard), and
//!    - one miner's sealed ranges must stay pairwise disjoint (any overlap is
//!      a duplicate reject or a DoubleSeal slash), and
//!    - each accepted block adds exactly one mined height,
//!      therefore total valid seals over a 1000-block chain <= 999. The drill
//!      seals every height exactly once with single-height seals (count=1,
//!      span=1) in rolling order, at the per-block cap MAX_SEALS=4 whenever
//!      four fresh heights exist: blocks 5,9,...,997 carry 4 seals each
//!      (249 blocks), block 1000 carries the last 3, the other 750 carry none.
//!      Every seal is a real ML-DSA-87 signature over the real recount leaves;
//!      nothing is rejected. The SEAL_RUN_MAX=32 cap itself is checked on
//!      every validation but its boundary value is not exercised here — that
//!      would cost seal count (32-height windows yield only ~31 seals), and
//!      ML-DSA verify count is the dominant acceptance cost this drill surveys.
//!
//! Gate note: all three drills are `#[ignore]`d, so the normal gate run of
//! this file executes only the unit tests carried in by the `#[path]`
//! snapshot include — the same five fast tests snapshot_sync_tests already
//! runs; no drill workload ever runs uninvited.
//!
//! Every number below is printed straight from a measured `Duration` or a
//! byte count; nothing is hand-derived.

mod common;

#[path = "../src/snapshot.rs"]
mod snapshot;

use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::keys;
use tnet_core::ledger_vldg;
use tnet_core::state_v03::{state_root_v03, StateV03};
use tnet_core::tx;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, bits_for_height_v03, block_hash_v03, encode_block_v03,
    encode_seal_v03, genesis_anchor, merkle_root, pow_seed_v03, seal_leaf, sign_seal, AssembleParams,
    BodyV03, SealV03, STATE_ROOT_EVERY,
};

// ---------------- node process handling (kill on every exit path) ----------------

struct NodeProc {
    child: Child,
}

/// Owns the spawned node; Drop kills and reaps it, so a panic mid-test
/// cannot leak a vidid-genesis exe (which would lock the target binary on
/// Windows). Test-mode nodes only (TN_TEST_SKIP_GPU=1): no GPU is ever
/// touched, so a hard kill is the same safe shape the other fleet drills use.
struct Kid {
    node: Option<NodeProc>,
    log_path: PathBuf,
    err_path: PathBuf,
}

impl Kid {
    /// batch 34n 2b-ii: rpc AND gossip both ride `:0` — the old reserve->drop
    /// windows are gone by construction; the caller learns the real rpc
    /// address off `log_path` via `common::wait_listening_port_within`
    /// (heavy boots use caps of 120-300s). No gossip-address consumer exists
    /// in this file.
    fn spawn(data_dir: &Path, tag: &str) -> Kid {
        let log_path = data_dir.join(format!("{tag}-stdout.log"));
        let out = std::fs::File::create(&log_path).expect("stdout log");
        let err_path = data_dir.join(format!("{tag}-stderr.log"));
        let err = std::fs::File::create(&err_path).expect("stderr log");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode").arg("ordering");
        cmd.arg("--data").arg(data_dir);
        // batch 15 M2 follow-up: every ordering node binds a gossip socket;
        // without an explicit --gossip two coexisting nodes race the hardcoded
        // 127.0.0.1:9212 default and the loser now exits 2 (fail-fast).
        // batch 34n 2b-ii: the no-consumer case rides `:0` directly.
        cmd.arg("--rpc").arg("127.0.0.1:0");
        cmd.arg("--gossip").arg("127.0.0.1:0");
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out));
        cmd.stderr(Stdio::from(err));
        Kid {
            node: Some(NodeProc {
                child: cmd.spawn().expect("spawn vidid-genesis"),
            }),
            log_path,
            err_path,
        }
    }

    fn kill(&mut self) {
        if let Some(mut n) = self.node.take() {
            let _ = n.child.kill();
            let _ = n.child.wait();
        }
    }

    /// Some(_) iff the child process has exited (e.g. a fail-closed boot
    /// panic); None while it is still running.
    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.node
            .as_mut()
            .and_then(|n| n.child.try_wait().ok().flatten())
    }

    /// Whole stdout log as one string (small files only).
    fn stdout_log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    /// Whole stderr log as one string (small files only).
    fn stderr_log(&self) -> String {
        std::fs::read_to_string(&self.err_path).unwrap_or_default()
    }
}

impl Drop for Kid {
    fn drop(&mut self) {
        self.kill();
    }
}

// ---------------- rpc / timing helpers (perf-drill pattern) ----------------

fn rpc_raw(addr: &str, request: &str) -> Value {
    let stream = TcpStream::connect(addr).expect("connect rpc");
    stream.set_read_timeout(Some(Duration::from_secs(120))).ok();
    let mut stream = stream;
    stream.write_all(request.as_bytes()).expect("write rpc");
    stream.write_all(b"\n").expect("write rpc newline");
    stream.flush().expect("flush rpc");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read rpc response");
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
    serde_json::from_str(line.trim()).expect("rpc json")
}

fn tip_height_opt(addr: &str) -> Option<u64> {
    let stream = TcpStream::connect(addr).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut s = stream;
    s.write_all(br#"{"tip":null}"#).ok()?;
    s.write_all(b"\n").ok()?;
    s.flush().ok()?;
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    // 34m: drain to EOF before dropping - the node then closes first, so
    // this client never lands in TIME_WAIT on its ephemeral port (Windows
    // reuses the same source port for the next connect to the same node
    // port -> WSAEADDRINUSE under gate pressure; 34l-fix doctrine).
    {
        use std::io::Read as _;
        loop {
            let mut sink = [0u8; 4096];
            match r.read(&mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    v.pointer("/tip/height")?.as_u64()
}

fn wait_tip(addr: &str, want_h: u64, cap_secs: u64) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        if let Some(h) = tip_height_opt(addr) {
            if h >= want_h {
                return h;
            }
        }
        if Instant::now() >= deadline {
            panic!("tip never reached {want_h} within {cap_secs}s");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Spawn->"genesis ledger replay: N blocks ok" appears in the node's stdout.
/// The node flushes that line right after `load_chain` returns (before the
/// WAL restore and the rpc bind), so this is the tightest externally
/// observable replay-done timestamp. `want_blocks = 0` for the empty-dir
/// baseline (the marker is the "node rpc listening" line instead).
fn wait_log_line(kid: &Kid, t0: Instant, needle: &str, cap_secs: u64) -> Duration {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        if kid.stdout_log().contains(needle) {
            return t0.elapsed();
        }
        if Instant::now() >= deadline {
            panic!("log line \"{needle}\" never appeared within {cap_secs}s");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One JSON-line rpc call, tolerating a server that drops the connection
/// without a reply (the over-cap-line face: the node refuses a request line
/// beyond the 1 MiB wire cap silently on that connection).
fn rpc_raw_tolerant(addr: &str, request: &str) -> Result<Value, String> {
    let stream = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut stream = stream;
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    stream.write_all(b"\n").map_err(|e| format!("write nl: {e}"))?;
    stream.flush().ok();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("read: {e}"))?;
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
    if line.trim().is_empty() {
        return Err("connection closed with no reply".into());
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("bad json reply: {e}"))
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).expect("hex");
    <[u8; 32]>::try_from(b.as_slice()).expect("32B")
}

fn pct(samples: &mut [Duration]) -> (Duration, Duration, Duration) {
    samples.sort();
    let p50 = samples[samples.len() / 2];
    let p95 = samples[(samples.len() as f32 * 0.95).ceil() as usize - 1];
    (p50, p95, samples[samples.len() - 1])
}

fn stats_line(label: &str, samples: &mut [Duration]) {
    let n = samples.len();
    let (p50, p95, mx) = pct(samples);
    println!(
        "{label:<34}: n={n:<5} p50={:>9}ms p95={:>9}ms max={:>9}ms",
        ms(p50),
        ms(p95),
        ms(mx)
    );
}

fn ms(d: Duration) -> String {
    format!("{:.2}", d.as_secs_f64() * 1000.0)
}

fn mib(b: u64) -> String {
    format!("{:.2}", b as f64 / (1024.0 * 1024.0))
}

fn uniq_dir(prefix: &str) -> PathBuf {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let d = std::env::temp_dir().join(format!(
        "{prefix}_{}_{}",
        std::process::id(),
        uniq
    ));
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

/// Coarse process working-set probe (a "process tick" via one PowerShell
/// child). Returns None when the probe is unavailable; callers print "n/a".
/// Coarse by nature — used only for the MiB-scale deltas a 100k-leaf state
/// must show, never for small numbers.
fn working_set_bytes() -> Option<u64> {
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("(Get-Process -Id {}).WorkingSet64", std::process::id()),
        ])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().ok()
}

fn ws_or_na() -> String {
    working_set_bytes().map(|b| format!("{:.1}MiB", b as f64 / (1024.0 * 1024.0))).unwrap_or_else(|| "n/a".into())
}

// ---------------- drill 1: 10000-block offline construct + load_chain replay ----------------

#[test]
#[ignore = "scale numbers: run explicitly in release, one drill at a time (--exact)"]
fn sync_replay_10k() {
    let _fleet = common::FleetLock::acquire("sync_replay_10k");
    const N: u64 = 10_000;

    let seed_m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(83).wrapping_add(29));
    let (_m_sk, m_pk) = keys::keypair_from_seed(&seed_m);
    let m_addr = addr_bytes_of_pk(&m_pk);

    // ---- offline construction: 10000 blocks in memory (ts=h, real bits
    // schedule, real checkpoint state_roots through the real advance) ----
    let t0 = Instant::now();
    let anchor = genesis_anchor().expect("anchor");
    let mut prev: [u8; 32] = anchor;
    let mut st = StateV03::default();
    let mut faces: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(N as usize); // (hash, face bytes)
    for h in 1..=N {
        // deterministic ts=h means the retarget window elapsed is always
        // 30s << 3/4 ideal -> the schedule ramps +1 bit per 30-block epoch
        // until BITS_MAX; this is the REAL schedule, not a constant.
        let bits = bits_for_height_v03(h, |hh| hh) as u8;
        let state_root = (h % STATE_ROOT_EVERY == 0).then(|| state_root_v03(&st));
        let params = AssembleParams {
            height: h,
            prev,
            ts: h,
            bits,
            miner: m_addr,
            state_root,
            // batch 34i M2b: the offline walk must carry the REAL schedule
            // demand per height (the node's replay checks it on import)
            base_fee: common::drill_base_fee(h),
            fee_burned: 0,
        };
        let mut block = assemble_block(&params, &BodyV03 {
            txs: vec![],
            seals: vec![],
            vouches: vec![],
        })
        .unwrap_or_else(|e| panic!("assemble h{h}: {e}"));
        block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
        let hash = block_hash_v03(&block).expect("hash");
        st.advance_block_v03(h, m_addr, &[], 0, &[])
            .unwrap_or_else(|e| panic!("advance h{h}: {e}"));
        prev = hash;
        let face = encode_block_v03(&block).expect("face");
        faces.push((hash.to_vec(), face));
    }
    let construct = t0.elapsed();

    // ---- process-init baseline: boot on an empty dir (no ledger) ----
    let base = uniq_dir("scale10k");
    let dir_base = base.join("baseline");
    let dir_data = base.join("data");
    std::fs::create_dir_all(&dir_base).expect("dir");
    std::fs::create_dir_all(&dir_data).expect("dir");
    let t0 = Instant::now();
    let mut kid = Kid::spawn(&dir_base, "base");
    // batch 34n 2b-ii: `:0` + learn the real address off the node's own
    // listening line (bind precedes the print — the learn IS readiness);
    // wait_log_line above/below keeps timing the same line for the report.
    let base_log = wait_log_line(&kid, t0, "node rpc listening on", 120);
    let rpc_base = common::wait_listening_port_within(
        &kid.log_path,
        "node rpc listening on ",
        &kid.err_path,
        120,
    );
    let base_ready = t0.elapsed();
    assert_eq!(wait_tip(&rpc_base, 0, 30), 0);
    kid.kill();

    // ---- incremental replay curve: append 1000 lines, boot, measure ----
    let ledger = dir_data.join("genesis_ledger.vldg");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&ledger)
        .expect("ledger open");
    let mut ledger_bytes: u64 = 0;
    let mut write_ms_total = 0.0f64;
    let mut bind_walls: Vec<Duration> = Vec::new();
    let mut tip_walls: Vec<Duration> = Vec::new();

    println!("\n==== SCALE NUMBERS: sync_replay_10k (release, hermetic, TN_TEST_SKIP_GPU=1) ====");
    println!(
        "construct {} blocks offline (assemble+seed+hash+encode+advance+checkpoint roots): {} ms",
        N,
        ms(construct)
    );
    println!("empty-dir boot (process-init baseline, no ledger): rpc_bind_log={} ms connect={} ms", ms(base_log), ms(base_ready));

    for k in 1..=10u64 {
        let t0 = Instant::now();
        for (hash, face) in &faces[((k - 1) * 1000) as usize..(k * 1000) as usize] {
            // 34z-9: the ledger is VLDG binary records now
            let rec = ledger_vldg::encode_record(
                &<[u8; 32]>::try_from(hash.as_slice()).expect("hash 32B"),
                false,
                face,
            );
            ledger_bytes += rec.len() as u64;
            f.write_all(&rec).expect("ledger write");
        }
        f.sync_all().expect("ledger sync");
        let write = t0.elapsed();
        // 34z-9: the hand-appended records leave the previous boot's index
        // stale — under the mismatch-refusal contract the boot would refuse,
        // so drop the .idx (the operator recovery the refusal names) and let
        // the boot rebuild it.
        drop(std::fs::remove_file(dir_data.join("genesis_ledger.vldg.idx")));
        write_ms_total += write.as_secs_f64() * 1000.0;

        let t0 = Instant::now();
        let mut kid = Kid::spawn(&dir_data, &format!("boot{k:02}"));
        let t_log = wait_log_line(
            &kid,
            t0,
            &format!("genesis ledger replay: {} blocks ok", k * 1000),
            300,
        );
        let t_bind = wait_log_line(&kid, t0, "node rpc listening on", 300);
        let rpc = common::wait_listening_port_within(
            &kid.log_path,
            "node rpc listening on ",
            &kid.err_path,
            300,
        );
        let ready = t0.elapsed();
        let h = wait_tip(&rpc, k * 1000, 120);
        let tip = t0.elapsed();
        let log = kid.stdout_log();
        assert!(
            log.contains(&format!("genesis ledger replay: {} blocks ok", k * 1000)),
            "boot {k}: replay log line missing (tip poll said {h})"
        );
        kid.kill();
        let marginal = t_bind
            .checked_sub(bind_walls.last().copied().unwrap_or(base_log))
            .unwrap_or(Duration::ZERO);
        println!(
            "boot {:>2}: blocks={:<5} ledger={:>8} replay_log_done={:>9} ms rpc_bind_log={:>9} ms connect={:>9} ms tip_confirmed={:>9} ms per-1000-marginal={:>9} ms write_batch={:>7} ms",
            k,
            k * 1000,
            format!("{:.2}MiB", ledger_bytes as f64 / (1024.0 * 1024.0)),
            ms(t_log),
            ms(t_bind),
            ms(ready),
            ms(tip),
            ms(marginal),
            ms(write)
        );
        bind_walls.push(t_bind);
        tip_walls.push(tip);
    }
    drop(f);
    println!(
        "ledger total: {} bytes in 10 append batches, write total {:.2} ms",
        ledger_bytes, write_ms_total
    );
    let (p50, p95, mx) = pct(&mut tip_walls);
    println!(
        "boot spawn->tip-confirmed cumulative: n=10 p50={} ms p95={} ms max={} ms (max == the full 10000-block replay + boot)",
        ms(p50),
        ms(p95),
        ms(mx)
    );
    println!("columns: replay_log_done = the node's own \"genesis ledger replay\" line (load_chain complete); rpc_bind_log = \"node rpc listening\" (rpc serving); connect = first accepted TCP probe; tip_confirmed = tip poll echoes the expected height. In one earlier run the connect probe lagged the bind by ~0.5s (first SYN to a closed loopback port riding retransmit backoff); connect is the legacy gate other drills use — the bind and replay columns are the boot timeline of record.");
    println!("==============================================================================");
    let _ = tip_walls;
    std::fs::remove_dir_all(&base).ok();
}

// ---------------- drill 2: snapshot encode/decode/install at ~100k leaves ----------------

/// 33-byte synthetic address: ver byte + little-endian index (distinct per i).
fn synthetic_addr(i: u64) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1..9].copy_from_slice(&i.to_le_bytes());
    a
}

#[test]
#[ignore = "scale numbers: run explicitly in release, one drill at a time (--exact)"]
fn snapshot_100k_leaf_install() {
    let _fleet = common::FleetLock::acquire("snapshot_100k_leaf_install");
    const HALF: u64 = 50_000; // 50k balances + 50k nonces = 100k leaves

    // ---- SYNTHETIC large state (constructed, not chain-achieved) ----
    let t0 = Instant::now();
    let mut st = StateV03::default();
    for i in 0..HALF {
        st.balances.insert(synthetic_addr(i), i % 1_000 + 1);
        st.nonces.insert(synthetic_addr(HALF + i), i % 7);
    }
    let construct = t0.elapsed();
    let (bal, non) = (st.balances.len(), st.nonces.len());
    assert_eq!((bal + non) as u64, 2 * HALF);

    let ws_before = ws_or_na();
    let t0 = Instant::now();
    let root = state_root_v03(&st);
    let t_root = t0.elapsed();

    // ---- real encode (checkpoint height 50) ----
    let t0 = Instant::now();
    let env = snapshot::encode_snapshot(50, &st).expect("encode");
    let t_encode = t0.elapsed();
    let ws_after_encode = ws_or_na();
    let payload_bytes = env.len() as u64 - 86; // 54B header + 32B checksum

    // ---- real decode (checksum + strict parse + canonical re-encode +
    // state rebuild + state_root recompute), pinned to the source root ----
    let t0 = Instant::now();
    let dec = snapshot::decode_snapshot(&env, Some(&root)).expect("decode");
    let t_decode = t0.elapsed();
    let ws_after_decode = ws_or_na();
    assert_eq!(dec.height, 50);
    assert_eq!(dec.state_root, root);
    assert_eq!(dec.state, st, "decoded state must equal the source state");

    // ---- install faces at 100k leaves: BOTH real surfaces, probed for real ----
    // The two install surfaces are DoS-bounded by design: the RPC wire cap
    // (limits::RPC_LINE_MAX_BYTES = 1 MiB per request line) and the hex-input
    // cap (tx::hex_to_bytes HEX_MAX_INPUT = 1 MiB of hex, i.e. ~0.5 MiB of
    // envelope). A 100k-leaf envelope (~14.8 MB of hex) exceeds both, so the
    // drill does not ASSUME a number — it probes both faces, copies the
    // node's own verdicts verbatim, bisects the largest state the marker
    // install face actually accepts, brackets the rpc apply face just below
    // it, and times both installs at their boundaries.
    let base = uniq_dir("scale100k");

    // A self-consistent anchor face for a marker (what a checkpoint header
    // would carry): height 50, the envelope root, schedule bits, synthetic
    // unit. The node re-derives hash/ts/bits from this face and requires the
    // stored triple to agree; there is no chain on a fast-sync node, so the
    // anchor is the snapshot-source trust the module documents.
    let seed_m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(71));
    let (_m_sk, m_pk) = keys::keypair_from_seed(&seed_m);
    let m_addr = addr_bytes_of_pk(&m_pk);
    let anchor_face_of = |root: &[u8; 32]| -> Value {
        let params = AssembleParams {
            height: 50,
            prev: genesis_anchor().expect("anchor"),
            ts: 50,
            bits: bits_for_height_v03(50, |hh| hh) as u8,
            miner: m_addr,
            state_root: Some(*root),
            // batch 34i M2b: a checkpoint header carries the schedule's
            // demand for its height — the marker face must be a shape a
            // real node would accept (empty-body walk, burned 0)
            base_fee: common::drill_base_fee(50),
            fee_burned: 0,
        };
        let mut carrier = assemble_block(&params, &BodyV03 {
            txs: vec![],
            seals: vec![],
            vouches: vec![],
        })
        .expect("anchor face");
        carrier.header.unit.seed =
            pow_seed_v03(&carrier.header, carrier.header.unit.nonce).expect("seed");
        let anchor_hash = block_hash_v03(&carrier).expect("anchor hash");
        serde_json::json!({
            "height": 50u64,
            "hash": to_hex(&anchor_hash),
            "ts": 50u64,
            "bits": carrier.header.bits as u64,
            "face": to_hex(&encode_block_v03(&carrier).expect("anchor face enc")),
        })
    };
    let write_marker = |dir: &Path, env_bytes: &[u8], root: &[u8; 32]| -> u64 {
        std::fs::create_dir_all(dir).expect("marker dir");
        let marker = serde_json::json!({
            "height": 50,
            "root": to_hex(root),
            "envelope": to_hex(env_bytes),
            "anchor": anchor_face_of(root),
        });
        let path = dir.join("snapshot_state.json");
        std::fs::write(&path, marker.to_string()).expect("marker write");
        std::fs::metadata(&path).expect("marker stat").len()
    };
    // Boot outcome: Ok(boot wall) or Err((wall at death, node stderr)) —
    // a fail-closed install refusal is a boot panic, not an rpc. Readiness is
    // judged by the node's own "node rpc listening" stdout line (flushed
    // right after bind) rather than a TCP probe: a connect attempt at a
    // not-yet-bound loopback port can ride a ~0.5s SYN retransmit backoff on
    // this box, which would smear every probe by half a second.
    let wait_boot = |kid: &mut Kid, t0: Instant| -> Result<Duration, (Duration, String)> {
        loop {
            if let Some(_st) = kid.try_wait() {
                return Err((t0.elapsed(), kid.stderr_log()));
            }
            if kid.stdout_log().contains("node rpc listening on") {
                return Ok(t0.elapsed());
            }
            if t0.elapsed() > Duration::from_secs(30) {
                kid.kill();
                panic!("boot neither died nor came up within 30s");
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    };

    // (a) marker install @ 100k: the node must refuse to boot, loudly.
    // batch 34n 2b-ii: this node never serves an rpc call (the boot must
    // PANIC), so no address is learned at all.
    let dir_100k = base.join("install100k");
    let marker_bytes_100k = write_marker(&dir_100k, &env, &root);
    let t0 = Instant::now();
    let mut kid_a = Kid::spawn(&dir_100k, "install100k");
    let (died_at, stderr_a) = match wait_boot(&mut kid_a, t0) {
        Ok(_) => panic!("100k marker install unexpectedly came up — cap model wrong"),
        Err(e) => e,
    };
    kid_a.kill();
    assert!(
        stderr_a.contains("panicked at") && stderr_a.contains("exceeds the"),
        "expected the fail-closed boot panic; stderr: {stderr_a}"
    );

    // (b) rpc snapshot_apply @ 100k on a fresh empty node: the over-cap line
    // is dropped server-side without a reply; record both ends verbatim.
    let dir_rpc = base.join("installrpc");
    std::fs::create_dir_all(&dir_rpc).expect("dir");
    let mut kid_b = Kid::spawn(&dir_rpc, "rpcinstall");
    let _ = wait_log_line(&kid_b, Instant::now(), "node rpc listening on", 120);
    let rpc_b = common::wait_listening_port_within(
        &kid_b.log_path,
        "node rpc listening on ",
        &kid_b.err_path,
        120,
    );
    let req_100k = serde_json::json!({
        "snapshot_apply": {
            "envelope": to_hex(&env),
            "root": to_hex(&root),
            "anchor": anchor_face_of(&root),
        }
    })
    .to_string();
    let rpc_verdict = rpc_raw_tolerant(&rpc_b, &req_100k);
    let stderr_b = kid_b.stderr_log();
    kid_b.kill();

    // (c) install boundary bisect (marker face): k balances + k nonces per
    // probe; envelope bytes are monotone in k and the hex-input cap is the
    // only gate on this face, so up/down is monotone in k.
    let big_state = |k: u64| -> (Vec<u8>, [u8; 32]) {
        let mut s = StateV03::default();
        for i in 0..k {
            s.balances.insert(synthetic_addr(i), i % 1_000 + 1);
            s.nonces.insert(synthetic_addr(1_000_000 + i), i % 7);
        }
        let r = state_root_v03(&s);
        let e = snapshot::encode_snapshot(50, &s).expect("probe encode");
        (e, r)
    };
    let dir_bis = base.join("bisect");
    let probe_marker = |k: u64| -> (bool, u64) {
        let (e, r) = big_state(k);
        let env_len = e.len() as u64;
        write_marker(&dir_bis, &e, &r);
        let t0 = Instant::now();
        let mut kid = Kid::spawn(&dir_bis, &format!("probe{k}"));
        let out = wait_boot(&mut kid, t0);
        kid.kill();
        (out.is_ok(), env_len)
    };
    let lo_start = 1000u64;
    let hi_start = HALF; // proven dead by (a); re-probed for the ladder record
    let (lo_ok, lo_env) = probe_marker(lo_start);
    assert!(lo_ok, "bisect lower bound must install");
    let (hi_ok, hi_env) = probe_marker(hi_start);
    assert!(!hi_ok, "bisect upper bound must be refused");
    let (mut lo, mut hi) = (lo_start, hi_start);
    let mut ladder: Vec<String> = vec![
        format!("k={lo_start:>6} envelope={:>9}B -> up", lo_env),
        format!("k={hi_start:>6} envelope={:>9}B -> died", hi_env),
    ];
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        let (ok, env_len) = probe_marker(mid);
        ladder.push(format!(
            "k={mid:>6} envelope={:>9}B -> {}",
            env_len,
            if ok { "up" } else { "died" }
        ));
        if ok {
            lo = mid;
        } else {
            hi = mid;
        }
    }

    // (d) boundary marker install timing: fresh dir, fresh boot.
    let (env_b, root_b) = big_state(lo);
    let dir_bound = base.join("boundary");
    let marker_bytes_b = write_marker(&dir_bound, &env_b, &root_b);
    let t0 = Instant::now();
    let mut kid_d = Kid::spawn(&dir_bound, "boundary");
    let t_install = wait_boot(&mut kid_d, t0)
        .unwrap_or_else(|e| panic!("boundary install must come up: {}", e.1));
    assert!(kid_d.stdout_log().contains("snapshot fast-sync state installed at h=50"));
    kid_d.kill();

    // (e) rpc snapshot_apply boundary bracket + timing: the request line adds
    // the anchor face and JSON overhead on top of the envelope hex, so the
    // rpc face caps slightly BELOW the marker face. Walk down from the
    // marker boundary in 16-leaf steps until an apply is accepted, then time
    // it end to end on a fresh node (an install is one-shot per node).
    let mut rpc_ladder: Vec<String> = Vec::new();
    let mut k_dead = lo;
    let k_up = loop {
        let (e, r) = big_state(k_dead);
        let dir = base.join(format!("rpcprobe{k_dead}"));
        std::fs::create_dir_all(&dir).expect("dir");
        let mut kid = Kid::spawn(&dir, &format!("rpc{k_dead}"));
        let _ = wait_boot(&mut kid, Instant::now());
        let addr = common::wait_listening_port_within(
            &kid.log_path,
            "node rpc listening on ",
            &kid.err_path,
            120,
        );
        let req = serde_json::json!({
            "snapshot_apply": {
                "envelope": to_hex(&e),
                "root": to_hex(&r),
                "anchor": anchor_face_of(&r),
            }
        })
        .to_string();
        let line_len = req.len() as u64;
        let ok = rpc_raw_tolerant(&addr, &req)
            .ok()
            .and_then(|v| v.pointer("/snapshot_apply/ok").and_then(Value::as_bool))
            .unwrap_or(false);
        kid.kill();
        rpc_ladder.push(format!(
            "k={k_dead:>6} envelope={:>9}B request_line={:>9}B -> {}",
            e.len(),
            line_len,
            if ok { "applied" } else { "refused" }
        ));
        if ok {
            break k_dead;
        }
        if k_dead < 16 {
            panic!("rpc apply face refused even a tiny state");
        }
        k_dead -= 16;
    };
    let (env_e, root_e) = big_state(k_up);
    let dir_e = base.join(format!("rpcapply{k_up}"));
    std::fs::create_dir_all(&dir_e).expect("dir");
    let mut kid_e = Kid::spawn(&dir_e, &format!("apply{k_up}"));
    let _ = wait_log_line(&kid_e, Instant::now(), "node rpc listening on", 120);
    let rpc_e = common::wait_listening_port_within(
        &kid_e.log_path,
        "node rpc listening on ",
        &kid_e.err_path,
        120,
    );
    let req_e = serde_json::json!({
        "snapshot_apply": {
            "envelope": to_hex(&env_e),
            "root": to_hex(&root_e),
            "anchor": anchor_face_of(&root_e),
        }
    })
    .to_string();
    let t0 = Instant::now();
    let applied = rpc_raw_tolerant(&rpc_e, &req_e)
        .unwrap_or_else(|e| panic!("boundary rpc snapshot_apply must succeed: {e}"));
    let t_apply = t0.elapsed();
    assert_eq!(
        applied.pointer("/snapshot_apply/ok").and_then(Value::as_bool),
        Some(true),
        "boundary rpc apply: {applied}"
    );
    kid_e.kill();

    println!("\n==== SCALE NUMBERS: snapshot @ 100k leaves (release; SYNTHETIC state, NOT chain-achieved) ====");
    println!(
        "state construct: {} balances + {} nonces = {} leaves (constructed in-test): {} ms",
        bal,
        non,
        bal + non,
        ms(construct)
    );
    println!(
        "process working set (coarse tick): before_encode={} after_encode={} after_decode={}",
        ws_before, ws_after_encode, ws_after_decode
    );
    println!("state_root_v03 over {} leaves: {} ms", bal + non, ms(t_root));
    println!(
        "encode_snapshot(h=50): {} ms -> envelope {} bytes (payload {} bytes, {} MiB; hex {} bytes)",
        ms(t_encode),
        env.len(),
        payload_bytes,
        mib(payload_bytes),
        env.len() * 2
    );
    println!(
        "decode_snapshot(pinned root): {} ms (checksum+strict parse+canonical re-encode+state rebuild+state_root)",
        ms(t_decode)
    );
    println!("roundtrip: decoded state == source state ok; root pinned ok");
    println!(
        "install faces @ 100k leaves (marker file {} bytes): both refuse, fail-closed:",
        marker_bytes_100k
    );
    println!(
        "  marker path: node refused to boot (boot panic) after {} ms; node stderr verbatim:",
        ms(died_at)
    );
    for line in stderr_a.lines() {
        println!("    | {line}");
    }
    println!(
        "  rpc snapshot_apply path: client got: {:?}; node stderr verbatim:",
        rpc_verdict.err()
    );
    if let Some(line) = stderr_b.lines().find(|l| l.contains("rpc:")) {
        println!("    | {line}");
    } else {
        println!("    | <no rpc stderr line captured>");
    }
    println!("install boundary bisect (marker face; k balances + k nonces per probe; up/down monotone in k):");
    for l in &ladder {
        println!("  {l}");
    }
    println!(
        "largest installable state (marker face): k={} per map ({} leaves total), envelope {} bytes (payload {} bytes); boundary marker install (real boot): ready={} ms (marker file {} bytes)",
        lo,
        2 * lo,
        env_b.len(),
        env_b.len() - 86,
        ms(t_install),
        marker_bytes_b
    );
    println!("rpc snapshot_apply boundary bracket (fresh node per probe; installs are one-shot):");
    for l in &rpc_ladder {
        println!("  {l}");
    }
    println!(
        "rpc snapshot_apply at k={} (largest verified installable via rpc): round trip {} ms, ok=true",
        k_up,
        ms(t_apply)
    );
    println!("bounds behind the refusals: limits::RPC_LINE_MAX_BYTES=1048576 (rpc request line) and tx::hex_to_bytes HEX_MAX_INPUT=1048576 (marker envelope hex input); a 100k-leaf state is measurable in-process but not installable, by design");
    println!("=====================================================================================================");
    std::fs::remove_dir_all(&base).ok();
}

// ---------------- drill 3: densest-legal seal acceptance face over 1000 blocks ----------------

/// The seals block `h` carries under the max-density legal plan: blocks
/// 5,9,...,997 (h-1 divisible by 4) seal the four heights h-4..=h-1
/// (single-height seals); block 1000 seals the remaining 997..=999.
/// Every height is sealed exactly once by its miner; ranges stay disjoint
/// forever (see the §4.2 legality note in the module header).
fn seal_plan_for(h: u64) -> Vec<u64> {
    if (5..1000).contains(&h) && (h - 1).is_multiple_of(4) {
        ((h - 4)..h).collect()
    } else if h == 1000 {
        vec![997, 998, 999]
    } else {
        vec![]
    }
}

fn template_call(addr: &str, miner_hex: &str, seals_hex: &[String]) -> Value {
    let mut parts: Vec<String> = vec![format!(r#""miner":"{miner_hex}""#)];
    if !seals_hex.is_empty() {
        let list: Vec<String> = seals_hex.iter().map(|s| format!(r#""{s}""#)).collect();
        parts.push(format!(r#""seals":[{}]"#, list.join(",")));
    }
    rpc_raw(addr, &format!(r#"{{"template":{{{}}}}}"#, parts.join(",")))
        .get("template")
        .cloned()
        .unwrap_or_else(|| panic!("template response missing template object"))
}

/// fc7-style single-height seal: one recount leaf, inline pk, real signature.
fn make_single_seal(sk: &[u8], pk: &[u8], miner: &[u8; 33], height: u64, hash: &[u8; 32]) -> SealV03 {
    let leaves = vec![seal_leaf(height, hash)];
    let mut seal = SealV03 {
        carries_pk: true,
        miner: *miner,
        first_height: height,
        last_height: height,
        count: 1,
        block_root: merkle_root(&leaves),
        pk: Some(pk.to_vec()),
        sig: Vec::new(),
    };
    sign_seal(sk, pk, &mut seal).expect("seal signs");
    seal
}

#[test]
#[ignore = "scale numbers: run explicitly in release, one drill at a time (--exact)"]
fn seal_dense_1000_max() {
    let _fleet = common::FleetLock::acquire("seal_dense_1000_max");
    const N: u64 = 1000;

    let seed_m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(61).wrapping_add(13));
    let (m_sk, m_pk) = keys::keypair_from_seed(&seed_m);
    let m_addr = addr_bytes_of_pk(&m_pk);
    let miner_hex = to_hex(&m_addr);

    let base = uniq_dir("scaleseal");
    std::fs::create_dir_all(&base).expect("dir");
    let mut kid = Kid::spawn(&base, "ord");
    let rpc = common::wait_listening_port_within(
        &kid.log_path,
        "node rpc listening on ",
        &kid.err_path,
        120,
    );

    let anchor = genesis_anchor().expect("anchor");
    let mut prev: [u8; 32] = anchor;
    let mut prev_ts: u64 = 0;
    let mut hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();

    let mut build_all = Vec::new();
    let mut hit_all = Vec::new();
    let mut hit_empty = Vec::new();
    let mut hit_seal4 = Vec::new();
    let mut hit_seal3 = Vec::new();
    let mut seals_total = 0usize;

    let t_chain = Instant::now();
    for h in 1..=N {
        // ---- miner-side build (template + sign + assemble), timed apart ----
        let t0 = Instant::now();
        let heights = seal_plan_for(h);
        let seals: Vec<SealV03> = heights
            .iter()
            .map(|hh| make_single_seal(&m_sk, &m_pk, &m_addr, *hh, &hashes[hh]))
            .collect();
        let seal_wires: Vec<String> = seals.iter().map(|s| to_hex(&encode_seal_v03(s).expect("seal enc"))).collect();
        let tpl = template_call(&rpc, &miner_hex, &seal_wires);
        assert_eq!(tpl.get("height").and_then(Value::as_u64), Some(h), "template height");
        let tprev = hex32(tpl.get("prev").and_then(Value::as_str).expect("prev"));
        assert_eq!(tprev, prev, "template prev must be the local tip hash");
        let bits = tpl.get("bits").and_then(Value::as_u64).expect("bits") as u8;
        let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
        let ts = prev_ts + 1;
        let params = AssembleParams {
            height: h,
            prev: tprev,
            ts,
            bits,
            miner: m_addr,
            state_root,
            // batch 34i M2b: echo the template's fee face
            base_fee: tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0),
            fee_burned: tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0),
        };
        let mut block = assemble_block(&params, &BodyV03 {
            txs: vec![],
            seals,
            vouches: vec![],
        })
        .unwrap_or_else(|e| panic!("assemble h{h}: {e}"));
        block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
        let hash = block_hash_v03(&block).expect("hash");
        let face = to_hex(&encode_block_v03(&block).expect("face"));
        let build = t0.elapsed();

        // ---- accept: hit round trip (send face -> hitr ok) ----
        let t0 = Instant::now();
        let hit = rpc_raw(&rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
        let hit_d = t0.elapsed();
        assert_eq!(
            hit.pointer("/hitr/ok").and_then(Value::as_bool),
            Some(true),
            "h={h} must be accepted ({} seals): {hit}",
            seal_wires.len()
        );
        assert_eq!(
            hit.pointer("/hitr/hash").and_then(Value::as_str),
            Some(to_hex(&hash).as_str()),
            "hitr hash echo"
        );

        seals_total += seal_wires.len();
        build_all.push(build);
        hit_all.push(hit_d);
        match seal_wires.len() {
            0 => hit_empty.push(hit_d),
            4 => hit_seal4.push(hit_d),
            3 => hit_seal3.push(hit_d),
            other => panic!("unexpected seal count {other} at h={h}"),
        }
        hashes.insert(h, hash);
        prev = hash;
        prev_ts = ts;
    }
    let chain_wall = t_chain.elapsed();
    assert_eq!(wait_tip(&rpc, N, 60), N);
    let tip_wall = chain_wall; // tip confirms immediately post-chain; wall already covers it
    kid.kill();

    let build_total: Duration = build_all.iter().sum();
    println!("\n==== SCALE NUMBERS: seal-dense acceptance, {N} blocks (release, hermetic, real {{\"hit\"}} accept) ====");
    println!(
        "seals: {seals_total} total (legal max on this chain; single-height, disjoint, all accepted) — 249 blocks carry 4, 1 block carries 3, {} carry 0",
        hit_empty.len()
    );
    println!("miner-side build+sign total (excluded from accept): {} ms", ms(build_total));
    stats_line("accept per block (hit round trip) ALL", &mut hit_all);
    stats_line("accept per block, 0-seal blocks", &mut hit_empty);
    stats_line("accept per block, 4-seal blocks", &mut hit_seal4);
    stats_line("accept per block, the 3-seal block (h=1000)", &mut hit_seal3);
    println!("chain wall (first template -> tip {} confirmed): {} ms", N, ms(tip_wall));
    println!("================================================================================================");
    std::fs::remove_dir_all(&base).ok();
}
