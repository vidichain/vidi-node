//! MEMPOOL/TEMPLATE DoS drill (2026-11-19).
//! =========================================================================
//! Self-contained method (temp dirs + ephemeral ports + TN_TEST_SKIP_GPU=1, no remote
//! machine), ordering nodes on localhost, one fleet at a time. Attack
//! surfaces under drill — everything here is the NODE face; tnet-core is
//! read-only and no consensus surface is exercised beyond the template's
//! honest transition:
//!
//!   1. TEMPLATE POISON — the mempool holds MEMPOOL_CAP junk txs that pass
//!      admission (canonical decode, fee rule + fee floor [the junk
//!      carries JUNK_FEE], tx_id dedupe, cap) but FAIL
//!      the acceptance transition (garbage ML-DSA witness / unregistered
//!      sender / same-nonce cluster). Admission does not run the transition,
//!      so the pool is seeded deterministically through the mempool WAL
//!      (LCG, seed pinned in this header) — no 120/min rpc submit budget is
//!      burned. Every miner template request then walks the poisoned prefix
//!      UNDER THE CHAIN LOCK.
//!      Pre-hardening shape: the pinned-prefix loop re-ran the full
//!      acceptance transition once per prefix length and evicted exactly ONE
//!      doomed tx per request — O(bad prefix) full transitions per template,
//!      ~MEMPOOL_CAP requests to drain a full pool.
//!      Hardened shape: one full-head probe (the honest case ends there),
//!      binary search on the monotone failure boundary, then a single tail
//!      scan that batch-evicts every tx doomed after the surviving prefix
//!      (still the longest passing prefix; batch count logged).
//!   2. ADMISSION DEDUPE — at-cap duplicate submit exercises the tx_id
//!      rescan path (per-submit O(pool) id recompute pre-hardening vs the
//!      incremental id index post-hardening). Latency printed for the
//!      report; the hard asserts stay structural.
//!   3. GOSSIP MSG_TXS FLOOD — raw wire frames straight into the gossip
//!      socket (the rpc submit rate cap does not see them). Post-hardening:
//!      a per-peer-ip window cap at the rpc-submit magnitude, a typed NAK
//!      per over-cap frame, and peer-score events that cross the ban
//!      threshold under a sustained flood.
//!
//! Determinism: every junk byte derives from LCG_SEED below; junk class is
//! `i % 4` (0/1 garbage witness, 2 same-nonce cluster, 3 unregistered
//! sender); to/amount vary so every body — and tx_id — is unique. The
//! asserted numbers are structural (evictions per request, drain calls,
//! pooled flood count, NAK/ban presence); wall-clock latencies are printed
//! for the report and asserted only against generous budgets.
//!
//! RUN MODE: `cargo test --release --test mempool_dos_drill`. The poison is
//! deliberately ML-DSA-heavy; in a debug build one ML-DSA-87 verify is
//! orders of magnitude slower and every latency budget here is meaningless.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::keys;
use tnet_core::v03::{encode_tx_v03, TxV03, TX_KIND_SEND, MAX_TXS};
use tnet_core::wire_bin::{
    frame, hello_encode, unframe, MSG_HELLO, MSG_NAK, MSG_TXS,
};
use tnet_core::v03::CHAIN_ID_TESTNET;
use tnet_core::wire_bin::{PROTOCOL_VERSION, ROLE_FOLLOWER};

// shared fleet-drill helpers (FleetLock / wait_listening_port): tests/common/mod.rs
mod common;

/// Determinism: every junk byte in this drill derives from this LCG seed.
/// Change it and the whole drill changes with it — do not casually.
const LCG_SEED: u64 = 0xD055_EED0_0001;

/// MEMPOOL_CAP in the node (genesis.rs) — the poison fills the pool to cap.
const POISON_TXS: usize = 4096;
/// The junk fee — junk must still PASS ADMISSION (the fee-era
/// floor refuses fee=0 txs at the door) so the drill keeps testing its
/// actual subject, the TEMPLATE face under a poisoned prefix. The poison is
/// never mined (the transition evicts it), so the fee never burns; 1e12
/// atoms clear any floor this drill can produce (the h=1 face tops out at
/// 1000 x ~7.4K weight ≈ 7.4e6 for the heavy witness class) by orders of
/// magnitude. A constant, not LCG bytes: the seed's determinism contract
/// stays byte-for-byte intact.
const JUNK_FEE: u64 = 1_000_000_000_000;
/// The template prefix cap = tnet-core MAX_TXS (the current cap) — one
/// hardened template call batch-evicts exactly this many doomed txs off a
/// fully-poisoned head. Derived, not hand-pinned: if the cap moves again,
/// this drill follows it.
const PREFIX_CAP: usize = MAX_TXS;
/// Gossip MSG_TXS window cap wired by the hardening (rpc-submit magnitude:
/// 120 events / 60 s per peer ip) — the flood sends past it.
const GOSSIP_TXS_WINDOW_CAP: usize = 120;
const FLOOD_FRAMES: usize = GOSSIP_TXS_WINDOW_CAP + 30;

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        // high byte only: an LCG's LOW bits have tiny periods (bit k flips
        // with period 2^(k+1)), which already produced two body collisions
        // in the 4096-tx seed — the high bits are the well-behaved ones.
        (0..n).map(|_| (self.next() >> 56) as u8).collect()
    }
}

// ---------------- node process handling (kill on every exit path) ----------------

struct NodeProc {
    child: Child,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

/// Owns every spawned node; Drop kills and reaps them all, so a panic
/// mid-test cannot leak a vidid-genesis exe (which would lock the target
/// binary on Windows and break the next build with os error 5).
struct Kids {
    nodes: Vec<NodeProc>,
}

impl Kids {
    fn new() -> Kids {
        Kids { nodes: Vec::new() }
    }
    fn spawn(&mut self, data_dir: &Path, gossip_addr_opt: Option<&str>) -> usize {
        let stdout_path = data_dir.join(format!("node_{}.out.log", self.nodes.len()));
        let stderr_path = data_dir.join(format!("node_{}.err.log", self.nodes.len()));
        let out_file = std::fs::File::create(&stdout_path)
            .unwrap_or_else(|e| panic!("create stdout log {:?}: {}", stdout_path, e));
        let err_file = std::fs::File::create(&stderr_path)
            .unwrap_or_else(|e| panic!("create stderr log {:?}: {}", stderr_path, e));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        // the rpc side always rides `:0` — the caller learns
        // the real address off the node's own listening line (bind precedes
        // the print; the reserve->drop->spawn window is gone by construction)
        cmd.arg("--mode")
            .arg("ordering")
            .arg("--data")
            .arg(data_dir)
            .arg("--rpc")
            .arg("127.0.0.1:0");
        if let Some(gossip) = gossip_addr_opt {
            cmd.arg("--gossip").arg(gossip);
        } else {
            // an ordering node without --gossip would
            // bind the hardcoded 127.0.0.1:9212 default, and two coexisting
            // nodes race it — the loser now exits 2 (fail-fast listeners).
            // the no-consumer case rides `:0` directly.
            cmd.arg("--gossip").arg("127.0.0.1:0");
        }
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn vidid-genesis (ordering): {}", e));
        self.nodes.push(NodeProc {
            child,
            stdout_path,
            stderr_path,
        });
        self.nodes.len() - 1
    }
    fn stdout_path_of(&self, i: usize) -> &PathBuf {
        &self.nodes[i].stdout_path
    }
    fn stderr_path_of(&self, i: usize) -> &PathBuf {
        &self.nodes[i].stderr_path
    }
    fn stdout_of(&self, i: usize) -> String {
        std::fs::read_to_string(&self.nodes[i].stdout_path)
            .unwrap_or_else(|e| panic!("read stdout log: {e}"))
    }
    fn stderr_of(&self, i: usize) -> String {
        std::fs::read_to_string(&self.nodes[i].stderr_path)
            .unwrap_or_else(|e| panic!("read stderr log: {e}"))
    }
}

impl Drop for Kids {
    fn drop(&mut self) {
        for n in self.nodes.iter_mut() {
            let _ = n.child.kill();
            let _ = n.child.wait();
        }
    }
}

// ---------------- helpers ----------------

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "dosdrill_{}_{}_{}",
        label,
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).expect("create temp data dir");
    dir
}

/// One JSON-line rpc call; returns the parsed response. The read side has no
/// line cap (this drill never calls the {"pool"} verb, whose face would blow
/// past the node's inbound line cap on a full pool). The RPC face is
/// TLS-only under the mainnet identity, so the dial rides the shared pinned
/// TLS helper (no half-close, no plaintext drain).
fn rpc_call(addr: &str, request: &str) -> Value {
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc {}: {}", addr, e));
    stream.sock.set_read_timeout(Some(Duration::from_secs(60))).ok();
    stream
        .write_all(request.as_bytes())
        .expect("write rpc request");
    stream.write_all(b"\n").expect("write rpc newline");
    stream.flush().expect("flush rpc request");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("read rpc response from {} for {}: {}", addr, request, e));
    let line = line.trim();
    if line.is_empty() {
        panic!("empty rpc response from {} for {}", addr, request);
    }
    serde_json::from_str(line).unwrap_or_else(|e| {
        panic!(
            "bad rpc json from {} for {}: {} ({})",
            addr, request, line, e
        )
    })
}

/// Pooled-tx count from the {"status"} face (tiny response, cheap enough to
/// poll between template calls).
fn pool_len(addr: &str) -> usize {
    let st = rpc_call(addr, r#"{"status":null}"#);
    st.get("status")
        .and_then(|s| s.get("mempool"))
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("status mempool gauge missing: {st}")) as usize
}

fn wait_pool_len(addr: &str, n: usize) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if pool_len(addr) == n {
            return;
        }
        if Instant::now() >= deadline {
            panic!(
                "pool at {} never reached {} within 30s (last: {})",
                addr,
                n,
                pool_len(addr)
            );
        }
        thread::sleep(Duration::from_millis(300));
    }
}

/// One template request, wall-clock timed. Returns (response, millis).
fn template_call(addr: &str) -> (Value, u128) {
    let t0 = Instant::now();
    let r = rpc_call(addr, r#"{"template":{}}"#);
    (r, t0.elapsed().as_millis())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

// ---------------- junk generation (deterministic) ----------------

/// One junk tx: canonical face, fee JUNK_FEE (the fee-era admission
/// floor refuses fee=0 txs — the poison must clear the DOOR to keep testing
/// the template), real shape — doomed by the acceptance
/// transition, never by admission. Class by `i % 4`:
///   0/1 — garbage ML-DSA witness (inline 2592B pk + 4627B sig): the heavy
///         class; every transition probe pays real ML-DSA-87 verifies for it;
///   2   — one-sender cluster: one FIXED from with an INCREMENTING nonce per
///         frame (admission refuses a (from, nonce) twin already
///         pooled — one tx per nonce — so the cluster spreads over nonces;
///         distinct to/amount keep the bodies — and tx_ids — distinct, so
///         admission never eats them);
///   3   — unregistered sender without an inline pk (the cheap doom: the
///         transition dies in pk resolution, before any signature work).
fn junk_tx(rng: &mut Lcg, i: usize) -> TxV03 {
    let class = i % 4;
    let from = match class {
        2 => {
            let mut a = [0x42u8; 33];
            a[0] = 0x01;
            a
        }
        _ => junk_addr(rng),
    };
    let to = junk_addr(rng);
    TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from,
        // a pooled (from, nonce) twin is refused at admission — the
        // one-sender class must spread over nonces to keep every frame live
        nonce: if class == 2 { (i / 4) as u64 } else { 0 },
        fee: JUNK_FEE,
        to,
        amount: rng.next() % 1_000_000,
        ops: vec![],
        gov: None,
        first_pk: if class == 3 {
            None
        } else {
            Some(rng.bytes(keys::PK_LEN))
        },
        sig: rng.bytes(keys::SIG_LEN),
        challenge: None,
    }
}

/// A well-formed (decode-clean) address: ver byte 0x01 + random bytes. The
/// node's tx decode fails closed on any other version byte, so the junk
/// must carry the honest surface everywhere EXCEPT the witness/registry
/// state the transition checks.
fn junk_addr(rng: &mut Lcg) -> [u8; 33] {
    let mut a = [0u8; 33];
    a.copy_from_slice(&rng.bytes(33));
    a[0] = 0x01;
    a
}

/// Seed `dir/mempool.wal` with `n` junk add records. The node's boot replay
/// runs the same admission surface as the live gate MINUS the fee floor
/// (replay is floor-independent — the poison lands via the WAL
/// either way; these txs carry JUNK_FEE and would pass the live floor too).
/// Returns the generated txs (index-aligned with the WAL order).
fn seed_poison_wal(dir: &Path, n: usize) -> Vec<TxV03> {
    let mut rng = Lcg(LCG_SEED);
    let mut txs = Vec::with_capacity(n);
    let mut body = String::with_capacity(n * 16_000);
    for i in 0..n {
        let t = junk_tx(&mut rng, i);
        let face = encode_tx_v03(&t).unwrap_or_else(|e| panic!("junk tx {i} encode: {e}"));
        body.push_str(&format!("{{\"add\":\"{}\"}}\n", to_hex(&face)));
        txs.push(t);
    }
    let path = dir.join("mempool.wal");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)
        .unwrap_or_else(|e| panic!("open wal {:?}: {e}", path));
    f.write_all(body.as_bytes()).expect("write poison wal");
    f.sync_all().expect("sync poison wal");
    txs
}

// ---------------- gossip raw-wire client ----------------

/// The gossip plane is TLS-only under the mainnet identity: the flood
/// client dials through the shared pinned TLS helper and rides one
/// full-duplex session (StreamOwned has no try_clone — the hello write and
/// the reply read are sequenced through &mut).
struct GossipClient {
    stream: common::node_tls::Link,
}

impl GossipClient {
    fn connect(addr: &str) -> GossipClient {
        let mut s = common::node_tls::dial(addr)
            .unwrap_or_else(|e| panic!("connect gossip {addr}: {e}"));
        s.sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let hello = hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER);
        s.write_all(&frame(MSG_HELLO, &hello))
            .expect("send gossip hello");
        s.flush().expect("flush gossip hello");
        let (mtype, _) = read_frame(&mut s).expect("read gossip hello reply");
        assert_eq!(mtype, MSG_HELLO, "expected hello reply from the node");
        GossipClient { stream: s }
    }

    fn send_txs(&mut self, faces: &[Vec<u8>]) {
        let mut buf = Vec::new();
        for f in faces {
            buf.extend_from_slice(&frame(MSG_TXS, f));
        }
        self.stream.write_all(&buf).expect("send tx flood");
        self.stream.flush().expect("flush tx flood");
    }

    /// Read frames for up to `budget`; returns (tx echoes, NAK reasons).
    /// Stops early once `want_naks` NAKs arrived (the node answers every
    /// over-cap frame with exactly one).
    fn read_frames(&mut self, budget: Duration, want_naks: usize) -> (usize, Vec<String>) {
        let deadline = Instant::now() + budget;
        let mut echoes = 0usize;
        let mut naks = Vec::new();
        while Instant::now() < deadline && naks.len() < want_naks {
            match read_frame(&mut self.stream) {
                Ok((MSG_TXS, _)) => echoes += 1,
                Ok((MSG_NAK, payload)) => {
                    naks.push(String::from_utf8_lossy(&payload).into_owned())
                }
                Ok((_, _)) => {}
                Err(_) => break,
            }
        }
        (echoes, naks)
    }
}

/// Read one framed message (u32 LE len, ver, mtype, payload). Generic over
/// the session stream: the TLS dial face is Read+Write like any session.
fn read_frame<S: std::io::Read>(s: &mut S) -> Result<(u8, Vec<u8>), String> {
    let mut lenb = [0u8; 4];
    s.read_exact(&mut lenb).map_err(|e| format!("frame len: {e}"))?;
    let len = u32::from_le_bytes(lenb) as usize;
    if len < 2 {
        return Err("frame length under 2".into());
    }
    let mut body = vec![0u8; len + 4];
    body[..4].copy_from_slice(&lenb);
    s.read_exact(&mut body[4..])
        .map_err(|e| format!("frame body: {e}"))?;
    let (_ver, mtype, payload) = unframe(&body).map_err(|e| format!("frame decode: {e}"))?;
    Ok((mtype, payload.to_vec()))
}

// ---------------- the drill ----------------

#[test]
fn mempool_template_dos_drill() {
    let _fleet = common::FleetLock::acquire("mempool_dos_drill");
    let mut kids = Kids::new();

    // ================ phase 0: honest baseline ================
    let dir_honest = unique_dir("honest");
    let ih = kids.spawn(&dir_honest, None);
    // `:0` + learn the real address off the node's own
    // listening line (bind precedes the print — the learn IS the readiness)
    let rpc_h = common::wait_listening_port(
        kids.stdout_path_of(ih),
        "node rpc listening on ",
        kids.stderr_path_of(ih),
    );
    common::node_tls::register(&dir_honest, &[&rpc_h]);
    let mut honest_ms = Vec::new();
    for _ in 0..5 {
        let (_, ms) = template_call(&rpc_h);
        honest_ms.push(ms);
    }
    let honest_avg = honest_ms.iter().sum::<u128>() / honest_ms.len().max(1) as u128;
    println!(
        "[A13] honest template baseline: {:?} ms, avg {} ms (node {ih}, empty pool)",
        honest_ms, honest_avg
    );
    assert!(
        honest_avg < 1_000,
        "honest empty-pool template must stay sub-second (avg {} ms)",
        honest_avg
    );

    // ================ phase 1: poison the pool to cap ================
    let dir_poison = unique_dir("poison");
    let faces = seed_poison_wal(&dir_poison, POISON_TXS);
    let ip = kids.spawn(&dir_poison, None);
    let rpc_p = common::wait_listening_port(
        kids.stdout_path_of(ip),
        "node rpc listening on ",
        kids.stderr_path_of(ip),
    );
    common::node_tls::register(&dir_poison, &[&rpc_p]);
    let boot = Instant::now();
    wait_pool_len(&rpc_p, POISON_TXS);
    println!(
        "[A13] poisoned pool seeded: {} junk txs live (boot+verify {:.1}s, node {ip})",
        POISON_TXS,
        boot.elapsed().as_secs_f32()
    );

    // ================ phase 2: admission probes at cap ================
    // Duplicate tx_id at a full pool: the dedupe gate (per-submit id rescan
    // pre-hardening, index hit post-hardening).
    let dup_face = encode_tx_v03(&faces[7]).expect("encode dup face");
    let dup_t0 = Instant::now();
    let dup = rpc_call(
        &rpc_p,
        &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&dup_face)),
    );
    let dup_ms = dup_t0.elapsed().as_millis();
    let dup_err = dup.get("err").and_then(Value::as_str).unwrap_or("");
    println!(
        "[A13] duplicate submit at cap (pool {}): {} ms, err={:?}",
        POISON_TXS, dup_ms, dup_err
    );
    assert!(
        dup_err.contains("duplicate"),
        "a resubmitted pooled tx must hit the dedupe gate (response: {dup})"
    );
    // Fresh tx at cap: the capacity gate, no pool growth.
    let mut rng_cap = Lcg(LCG_SEED ^ 0xCA7);
    let fresh_face = encode_tx_v03(&junk_tx(&mut rng_cap, 0)).expect("encode fresh face");
    let fresh_t0 = Instant::now();
    let fresh = rpc_call(
        &rpc_p,
        &format!(r#"{{"submit":{{"tx":"{}"}}}}"#, to_hex(&fresh_face)),
    );
    let fresh_ms = fresh_t0.elapsed().as_millis();
    let fresh_err = fresh.get("err").and_then(Value::as_str).unwrap_or("");
    println!(
        "[A13] fresh submit at cap: {} ms, err={:?}",
        fresh_ms, fresh_err
    );
    assert!(
        fresh_err.contains("mempool at cap"),
        "a fresh tx at MEMPOOL_CAP must be rejected by the cap (response: {fresh})"
    );

    // ================ phase 3: poisoned template + chain-lock probe ================
    let pool_before = pool_len(&rpc_p);
    let (tpl1, ms1) = template_call(&rpc_p);
    let pool_after_1 = pool_len(&rpc_p);
    let evicted_1 = pool_before - pool_after_1;
    let txs1 = tpl1
        .pointer("/template/txs")
        .and_then(Value::as_array)
        .map(|a| a.len())
        .unwrap_or_else(|| panic!("template response missing txs: {tpl1}"));
    println!(
        "[A13] poisoned template call 1: {} ms, evicted {} tx(s), template carries {} tx(s)",
        ms1, evicted_1, txs1
    );
    // core assert: the whole doomed head (PREFIX_CAP junk txs) leaves in
    // ONE template request. Pre-hardening this is exactly 1.
    assert_eq!(
        evicted_1, PREFIX_CAP,
        "one poisoned template call must batch-evict the whole doomed {PREFIX_CAP}-tx head (evicted {evicted_1}; template carried {txs1} txs)"
    );
    assert_eq!(
        txs1, 0,
        "an all-junk head must produce an empty template tx list"
    );

    // chain-lock occupancy probe: churn templates in the background and time
    // {"status"} answers from a second connection while the lock is hot.
    let probe_stop = Arc::new(AtomicBool::new(false));
    let stop2 = probe_stop.clone();
    let probe_addr = rpc_p.clone();
    let probe = thread::spawn(move || {
        let mut worst = 0u128;
        while !stop2.load(AtomicOrdering::Relaxed) {
            let t0 = Instant::now();
            let _ = rpc_call(&probe_addr, r#"{"status":null}"#);
            worst = worst.max(t0.elapsed().as_millis());
            // ~50 probes/s is far above any honest status cadence while
            // keeping the ephemeral-port churn bounded — the drain phase now
            // runs ~60s under the template gate, and an unpaced probe loop
            // exhausts Windows ephemeral ports (WSAEADDRINUSE) mid-drain.
            thread::sleep(Duration::from_millis(20));
        }
        worst
    });
    let mut drain_ms = Vec::new();
    let mut calls = 0usize;
    let mut gated = 0usize;
    let mut pool = pool_after_1;
    let drain_start = Instant::now();
    while pool > 0 {
        let (resp, ms) = template_call(&rpc_p);
        drain_ms.push(ms);
        // the 60/min template gate (2026-12-12 audit hardening) NAKs
        // over-cap calls with a typed {"err":"rate limit ..."} reply —
        // production template demand is one call per block cadence, an
        // order of magnitude under the gate. A gated call is a pause, not
        // progress: pace to the gate cadence and spend wall-clock budget,
        // never the effective-call budget.
        if resp
            .get("err")
            .and_then(Value::as_str)
            .map(|e| e.contains("rate limit"))
            .unwrap_or(false)
        {
            gated += 1;
            assert!(
                gated <= 400,
                "template gate stayed shut too long ({gated} gated replies)"
            );
            thread::sleep(Duration::from_millis(1200));
            continue;
        }
        calls += 1;
        pool = pool_len(&rpc_p);
        assert!(
            calls <= POISON_TXS / PREFIX_CAP + 8,
            "pool did not drain within {} hardened template calls (at call {}, pool {})",
            POISON_TXS / PREFIX_CAP + 8,
            calls,
            pool
        );
    }
    probe_stop.store(true, AtomicOrdering::Relaxed);
    let worst_status_ms = probe.join().expect("probe thread");
    let drain_avg = drain_ms.iter().sum::<u128>() / drain_ms.len().max(1) as u128;
    let drain_max = drain_ms.iter().copied().max().unwrap_or(0);
    println!(
        "[A13] drain: {} template calls for {} txs ({} evictions/call), avg {} ms, max {} ms, total {:.1}s",
        calls,
        POISON_TXS,
        POISON_TXS / calls.max(1),
        drain_avg,
        drain_max,
        drain_start.elapsed().as_secs_f32()
    );
    println!(
        "[A13] chain-lock probe: worst concurrent status answer during churn: {} ms",
        worst_status_ms
    );
    assert!(
        drain_avg <= 300,
        "hardened poisoned template latency must stay in budget (avg {} ms > 300 ms)",
        drain_avg
    );
    assert!(
        worst_status_ms <= 2_000,
        "chain-lock occupancy during churn must stay bounded (worst concurrent status: {} ms)",
        worst_status_ms
    );
    // post-drain template is the honest path again
    let (_, ms_clean) = template_call(&rpc_p);
    println!(
        "[A13] post-drain template: {} ms (honest avg {} ms)",
        ms_clean, honest_avg
    );
    assert!(
        ms_clean <= honest_avg * 10 + 250,
        "post-drain template must return to the honest envelope ({} ms vs honest avg {} ms)",
        ms_clean,
        honest_avg
    );
    let node_log = kids.stdout_of(ip);
    assert!(
        node_log.contains("batch-evicted"),
        "hardened template must log the batch eviction count; stdout:\n{}",
        node_log
    );

    // ================ phase 4: gossip MSG_TXS flood ================
    let dir_flood = unique_dir("flood");
    let ifl = kids.spawn(&dir_flood, Some("127.0.0.1:0"));
    let rpc_f = common::wait_listening_port(
        kids.stdout_path_of(ifl),
        "node rpc listening on ",
        kids.stderr_path_of(ifl),
    );
    // the flood node's gossip address HAS a consumer (the raw-wire
    // GossipClient below) — learn it off the same listening lines
    let gossip_f = common::wait_listening_port(
        kids.stdout_path_of(ifl),
        "gossip listening on ",
        kids.stderr_path_of(ifl),
    );
    common::node_tls::register(&dir_flood, &[&rpc_f, &gossip_f]);
    wait_pool_len(&rpc_f, 0);
    let mut rng2 = Lcg(LCG_SEED ^ 0xF100);
    let mut flood_faces = Vec::with_capacity(FLOOD_FRAMES);
    for i in 0..FLOOD_FRAMES {
        let t = junk_tx(&mut rng2, i);
        flood_faces.push(encode_tx_v03(&t).expect("flood face encode"));
    }
    let flood_t0 = Instant::now();
    let mut client = GossipClient::connect(&gossip_f);
    client.send_txs(&flood_faces);
    let want_naks = FLOOD_FRAMES - GOSSIP_TXS_WINDOW_CAP;
    let (echoes, naks) = client.read_frames(Duration::from_secs(15), want_naks);
    println!(
        "[A13] gossip flood: {} frames in {:.1}s, {} tx echo(s), {} typed NAK(s), first={:?}",
        FLOOD_FRAMES,
        flood_t0.elapsed().as_secs_f32(),
        echoes,
        naks.len(),
        naks.first().map(String::as_str).unwrap_or("")
    );
    let flooded = pool_len(&rpc_f);
    println!(
        "[A13] gossip flood pooled: {} txs (window cap = {})",
        flooded, GOSSIP_TXS_WINDOW_CAP
    );
    assert_eq!(
        flooded, GOSSIP_TXS_WINDOW_CAP,
        "the MSG_TXS window cap must pool exactly the first {GOSSIP_TXS_WINDOW_CAP} flood frames (got {flooded})"
    );
    assert_eq!(
        naks.len(),
        want_naks,
        "every over-cap frame must draw exactly one typed NAK (got {} of {})",
        naks.len(),
        want_naks
    );
    assert!(
        naks.iter().all(|n| n.contains("tx rate limited")),
        "every over-cap NAK must carry the typed reason (got {:?})",
        naks
    );
    // the flood keeps scoring: -10 per over-cap frame crosses the ban
    // threshold at the 10th — the node log must show the transition.
    let err_log = kids.stderr_of(ifl);
    assert!(
        err_log.contains("peer-score:") && err_log.contains("BANNED"),
        "a sustained MSG_TXS flood must reach a peer-score ban; stderr:\n{}",
        err_log
    );

    // ---- children stopped by the Drop guard on every exit path ----
    println!("[A13] drill complete; children stopped by the Drop guard");
}
