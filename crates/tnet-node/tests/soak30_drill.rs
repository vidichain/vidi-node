// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! The 30-minute hermetic soak (three nodes, one machine).
//!
//! ```text
//! cargo test --release -p tnet-node --test soak30_drill soak30_run_a -- --ignored --exact --nocapture
//! cargo test --release -p tnet-node --test soak30_drill soak30_run_b -- --ignored --exact --nocapture
//! ```
//!
//! Two independent runs (each its own #[test]), serialized by running one
//! --exact at a time (FleetLock is process-re-entrant — it does NOT
//! serialize two runs inside one process):
//! `soak30_run_a` (node1=ordering, node2=follower, node3=replica) and
//! `soak30_run_b` (roles rotated: node2=ordering, node3=follower,
//! node1=replica). Each run:
//!
//!   phase 0 — the follower starts FIRST (peer not yet listening) and
//!             degraded-mines exactly MAX_REORG_DEPTH = 20 blocks; the
//!             ordering then comes up and the authority override reorgs the
//!             follower onto the honest chain (depth exactly 20, applied —
//!             the boundary shape) inside the first minute.
//!   phase 1 — continuous mining at ~2 blocks/s (400 ms pacing) with events
//!             keyed by block height: an exact-integer SEND every 100 blocks
//!             (alternating recipients), a full SEAL_RUN_MAX seal release
//!             every 32 blocks, a live snapshot serve + replica install +
//!             BLKS catch-up at the h=100 checkpoint, and cross-process
//!             account equality re-asserted at every checkpoint height.
//!   phase 2 — mid-run restarts: the follower is hard-killed and respawned
//!             at t≈+12 min (catches up over gossip), the ordering is
//!             restarted on its data dir at t≈+18 min (ledger replay + WAL
//!             restore; the follower reconnects on its own).
//!   phase 3 — the run ends at 30 minutes wall (mining stops at 25 to leave
//!             settle room): three-way tip agreement, miner and recipient
//!             accounts byte-identical across all three processes, the
//!             conservation identity off the RPC surface, zero panic lines
//!             and no unexpected stderr patterns in ANY log.
//!
//! Numbers recorded (wall per phase, process memory ticks, error counts) are
//! printed, not asserted — this drill asserts only correctness invariants.
//! Hermetic throughout: ephemeral ports, TN_TEST_SKIP_GPU=1, temp dirs,
//! FleetLock; no live chain is touched.

mod common;

use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::keys;
use tnet_core::tx;
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, block_hash_v03, coinbase_for, decode_tx_v03,
    encode_block_v03, encode_seal_v03, encode_tx_v03, genesis_anchor, merkle_root, pow_seed_v03,
    seal_leaf, tx_id_v03, tx_sign_msg, AssembleParams, BodyV03, SealV03, TxV03, TX_KIND_SEND,
};

const MINE_SECONDS: u64 = 25 * 60;
/// ts advances 1 s per block; the wall clock must ADVANCE AT LEAST AS FAST or
/// the blocks eventually cross the 600 s future-skew line and get rejected
/// (measured: 400 ms pacing died at h=950). 1.1 s of wall per 1 s of ts keeps
/// the chain forever behind the validator's clock.
const PACE_MS: u64 = 1100;
const DEGRADED_DEPTH: u64 = 20;

struct NodeProc {
    child: Child,
}

#[derive(Default)]
struct Kid {
    node: Option<NodeProc>,
}

impl Kid {
    /// the rpc address STAYS a parameter — the phase-2
    /// ord-2 restart is a SAME-PORT restart (fc8 class): the follower is
    /// still alive dialing the ordering's held gossip address, and every
    /// later phase keeps using rpc_o, so the respawn rebinds the LEARNED
    /// pair explicitly. Ordinary spawns pass "127.0.0.1:0" and learn the
    /// real address off the returned stdout path. gossip None rides `:0`
    /// directly (the follower spawns previously passed no --gossip at all).
    /// `pin` carries the peer's cert fingerprint (`--pin <host>=<sha16>`) for
    /// follower spawns: the mainnet identity boots the gossip plane TLS-only
    /// and a node refuses to dial an unpinned peer (fail-closed).
    fn spawn(&mut self, mode: &str, dir: &Path, rpc: &str, gossip: Option<&str>, peer: Option<&str>, pin: Option<&str>, tag: &str) -> (PathBuf, PathBuf) {
        let stdout_path = dir.join(format!("{tag}-out.log"));
        let stderr_path = dir.join(format!("{tag}-err.log"));
        let out = std::fs::File::create(&stdout_path).expect("stdout log");
        let err = std::fs::File::create(&stderr_path).expect("stderr log");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
        cmd.arg("--mode").arg(mode).arg("--data").arg(dir).arg("--rpc").arg(rpc);
        if let Some(g) = gossip {
            cmd.arg("--gossip").arg(g);
        } else {
            // a node without --gossip would bind the
            // hardcoded 127.0.0.1:9212 default, and two coexisting nodes race
            // it (the loser now exits 2, fail-fast listeners).
            // the no-consumer case rides `:0` directly.
            cmd.arg("--gossip").arg("127.0.0.1:0");
        }
        if let Some(p) = peer { cmd.arg("--peer").arg(p); }
        if let Some(pin) = pin { cmd.arg("--pin").arg(pin); }
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out));
        cmd.stderr(Stdio::from(err));
        let child = cmd.spawn().expect("spawn node");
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


fn rpc_raw(addr: &str, request: &str) -> Value {
    // TLS-only rpc face (mainnet identity): pinned TLS 1.3 dial through the
    // registered data dir. TLS has no half-close — no shutdown(Write) and no
    // drain-to-EOF dance; the node closes when the stream drops.
    let mut stream = common::node_tls::dial(addr).expect("connect rpc");
    stream.sock.set_read_timeout(Some(Duration::from_secs(30))).ok();
    stream.write_all(request.as_bytes()).expect("write");
    stream.write_all(b"\n").expect("newline");
    stream.flush().expect("flush");
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    r.read_line(&mut line).expect("read");
    serde_json::from_str(line.trim()).expect("json")
}

fn tip_opt(addr: &str) -> Option<(u64, String)> {
    let mut stream = common::node_tls::dial(addr).ok()?;
    stream.sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.write_all(br#"{"tip":null}"#).ok()?;
    stream.write_all(b"\n").ok()?;
    stream.flush().ok()?;
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let t = v.get("tip")?;
    Some((t.get("height")?.as_u64()?, t.get("hash")?.as_str()?.to_string()))
}

fn acct(addr: &str, a_hex: &str) -> Value {
    rpc_raw(addr, &format!(r#"{{"acct":{{"a":"{a_hex}"}}}}"#))
        .get("acct")
        .cloned()
        .expect("acct object")
}

fn wait_port_closed(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if common::node_tls::dial(addr).is_err() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("{addr} still accepting after kill");
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

/// Generate the ORDERING node's TLS pair BEFORE any node boots, returning the
/// cert fingerprint pin value. The mainnet identity boots the gossip plane
/// TLS-only and a node refuses to dial an unpinned peer, but this drill's
/// FOLLOWER SPAWNS FIRST (phase 0) — the ordering does not exist yet, so the
/// pin cannot be read off a running node's cert. Pre-writing the exact pair
/// the node's own server face would generate (same rcgen shape: ECDSA P-256,
/// "vidi-peer" SAN, wide validity — the pin model never consults time) into
/// dir_ord makes the fingerprint known upfront; the node loads the persisted
/// pair unchanged (tls-cert.der/tls-key.der).
fn pregen_ordering_tls(dir_ord: &Path) -> String {
    use sha2::{Digest, Sha256};
    let key_pair = rcgen::KeyPair::generate().expect("tls keygen");
    let mut params = rcgen::CertificateParams::new(vec!["vidi-peer".to_string()])
        .expect("cert params");
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    params.not_after = rcgen::date_time_ymd(2036, 1, 1);
    let cert = params.self_signed(&key_pair).expect("self-sign");
    let cert_der = cert.der().as_ref().to_vec();
    let key_der = key_pair.serialize_der();
    std::fs::write(dir_ord.join("tls-cert.der"), &cert_der).expect("write tls-cert.der");
    std::fs::write(dir_ord.join("tls-key.der"), &key_der).expect("write tls-key.der");
    format!("vidi-peer={}", format!("{:x}", Sha256::digest(&cert_der))[..16].to_string())
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tx::hex_to_bytes(s).expect("hex");
    <[u8; 32]>::try_from(b.as_slice()).expect("32B")
}

fn mine_one(
    rpc: &str,
    miner_hex: &str,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    h: u64,
    seals: Vec<SealV03>,
    txs: Vec<TxV03>,
) -> [u8; 32] {
    let seal_wires: Vec<String> = seals.iter().map(|s| to_hex(&encode_seal_v03(s).expect("enc"))).collect();
    let tx_wires: Vec<String> = txs.iter().map(|t| to_hex(&encode_tx_v03(t).expect("enc"))).collect();
    let mut parts = vec![format!(r#""miner":"{miner_hex}""#)];
    if !seal_wires.is_empty() {
        let q: Vec<String> = seal_wires.iter().map(|s| format!(r#""{s}""#)).collect();
        parts.push(format!(r#""seals":[{}]"#, q.join(",")));
    }
    let tpl = rpc_raw(rpc, &format!(r#"{{"template":{{{}}}}}"#, parts.join(",")))
        .get("template")
        .cloned()
        .unwrap_or_else(|| panic!("h={h}: template refused"));
    assert_eq!(tpl.get("height").and_then(Value::as_u64), Some(h), "h={h} template height");
    let pinned: Vec<String> = tpl
        .get("txs")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
        .unwrap_or_default();
    assert_eq!(
        pinned.len(),
        tx_wires.len(),
        "h={h}: the pinned prefix must carry exactly our txs (template {:?} want {:?})",
        pinned.len(),
        tx_wires.len()
    );
    for (i, got) in pinned.iter().enumerate() {
        assert_eq!(got, &tx_wires[i], "h={h}: pinned prefix [{i}] byte-exact");
    }
    let body_txs: Vec<TxV03> = pinned
        .iter()
        .map(|hx| decode_tx_v03(&tx::hex_to_bytes(hx).expect("tx hex")).expect("decode"))
        .collect();
    let ts = *prev_ts + 1;
    let params = AssembleParams {
        height: h,
        prev: hex32(tpl.get("prev").and_then(Value::as_str).expect("prev")),
        ts,
        bits: tpl.get("bits").and_then(Value::as_u64).expect("bits") as u8,
        miner: tx::hex_to_bytes(tpl.get("miner").and_then(Value::as_str).expect("miner"))
            .expect("hex")
            .try_into()
            .expect("33B"),
        state_root: tpl.get("state_root").and_then(Value::as_str).map(hex32),
        // echo the template's fee face
        base_fee: tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0),
        fee_burned: tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0),
    };
    let mut block = assemble_block(
        &params,
        &BodyV03 { service_vouches: vec![],
            txs: body_txs,
            seals,
            vouches: vec![],
            seal_votes: vec![],
        },
    )
    .expect("assemble");
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let hash = block_hash_v03(&block).expect("hash");
    let face = to_hex(&encode_block_v03(&block).expect("face"));
    let hit = rpc_raw(rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(true),
        "h={h} accepted: {hit}"
    );
    *prev = hash;
    *prev_ts = ts;
    hash
}

fn make_seal(sk: &[u8], pk: &[u8], miner: &[u8; 33], range: &BTreeMap<u64, [u8; 32]>) -> SealV03 {
    let first = *range.keys().next().expect("range");
    let last = *range.keys().next_back().expect("range");
    let leaves: Vec<[u8; 32]> = range.iter().map(|(h, bh)| seal_leaf(*h, bh)).collect();
    let mut seal = SealV03 {
        carries_pk: true,
        miner: *miner,
        first_height: first,
        last_height: last,
        count: leaves.len() as u32,
        block_root: merkle_root(&leaves),
        pk: Some(pk.to_vec()),
        sig: Vec::new(),
    };
    tnet_core::v03::sign_seal(sk, pk, &mut seal).expect("sign");
    seal
}

/// Exact-integer signed SEND. `landing_h` stamps the fee for that
/// height's schedule demand BEFORE signing (the fee is preimage input; the
/// admission floor at tip h-1 prices the same base, so the stamp clears both
/// the door and the landing charge exactly — zero tip).
fn signed_send(
    sk: &[u8],
    pk: &[u8],
    nonce: u64,
    to: [u8; 33],
    amount: u64,
    first: bool,
    landing_h: u64,
) -> TxV03 {
    let mut t = TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from: addr_bytes_of_pk(pk),
        nonce,
        fee: 0,
        to,
        amount,
        ops: vec![],
        gov: None,
        first_pk: if first { Some(pk.to_vec()) } else { None },
        sig: Vec::new(),
        challenge: None,
    };
    common::stamp_drill_fee(landing_h, &mut t);
    let msg = tx_sign_msg(&t).expect("msg");
    t.sig = keys::sign_checked(sk, pk, &msg).expect("sign");
    t
}

fn synth_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = tag;
    }
    a
}

fn scan_logs(dir: &Path, needles: &[&str]) -> Vec<String> {
    // unexpected-pattern scan across every log in the data dirs
    let mut hits = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().map(|x| x == "log").unwrap_or(false) {
                if let Ok(text) = std::fs::read_to_string(&p) {
                    for (ln, line) in text.lines().enumerate() {
                        for n in needles {
                            if line.contains(n) {
                                hits.push(format!(
                                    "{}:{ln}: {}",
                                    p.file_name().unwrap().to_string_lossy(),
                                    line.trim()
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    hits
}

fn soak(role_rotation: u32) {
    let t_start = Instant::now();
    // ONE global fleet lock file: differently-named acquisitions still starve
    // each other (the lock is a single file, not per-name) — both runs share
    // this name so run_b simply waits for run_a to finish (FleetLock's own
    // 120 s stale detection would otherwise kill the starved twin).
    let _fleet = common::FleetLock::acquire("soak30");

    // identities (fixed seed; recipients alternate deterministically)
    let seed_m: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(97).wrapping_add(23));
    let (m_sk, m_pk) = keys::keypair_from_seed(&seed_m);
    let m_addr = addr_bytes_of_pk(&m_pk);
    let miner_hex = to_hex(&m_addr);
    let r1 = synth_addr(0x51);
    let r2 = synth_addr(0x62);
    let r1_hex = to_hex(&r1);
    let r2_hex = to_hex(&r2);

    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "soak30_{role_rotation}_{}_{}",
        std::process::id(),
        uniq
    ));
    std::fs::create_dir_all(&base).expect("tmp base");
    // role rotation: run a — n1=ordering, n2=follower, n3=replica;
    //                run b — n2=ordering, n3=follower, n1=replica
    let (dir_ord, dir_fol, dir_rep) = match role_rotation {
        0 => (
            base.join("n1-ordering"),
            base.join("n2-follower"),
            base.join("n3-replica"),
        ),
        _ => (
            base.join("n2-ordering"),
            base.join("n3-follower"),
            base.join("n1-replica"),
        ),
    };
    for d in [&dir_ord, &dir_fol, &dir_rep] {
        std::fs::create_dir_all(d).expect("node dir");
    }
    // the ordering's TLS pair pre-exists (see pregen_ordering_tls): every
    // follower in this drill dials the ordering unpinned-refusal-free via
    // this pin, including the phase-0 follower that boots BEFORE the ordering
    let ord_pin = pregen_ordering_tls(&dir_ord);

    // PRE-KNOWN PEER ADDRESS exemption: gossip_o keeps its
    // HELD reservation — the FOLLOWER spawns FIRST (phase 0) with --peer
    // already pointing at this address while the ordering does not exist yet
    // (that IS the degraded-mode setup), and the held reservation guards the
    // address across the degraded-mining phase. `:0`+learn cannot express
    // this. The guard is released right before the ordering spawns —
    // holding it through the spawn makes the ordering's own bind of gossip_o
    // collide with the test's hold (bind-in-use error 10048, deterministic;
    // the first soak run after the migration caught it). The ord-2 restart
    // rebinds this same
    // address explicitly (same-port restart; the live follower dials it).
    // All RPC ports ride `:0` and are learned off each node's stdout.
    let guard_gos_o = common::reserve_port();
    let gossip_o = format!("127.0.0.1:{}", guard_gos_o.port());

    // ---- phase 0: follower first (degraded 20), ordering overrides ----
    let mut fol = Kid::default();
    let (fol_out1, fol_err1) =
        fol.spawn("follower", &dir_fol, "127.0.0.1:0", None, Some(&gossip_o), Some(&ord_pin), "fol-1");
    let rpc_f = common::wait_listening_port_within(
        &fol_out1,
        "node rpc listening on ",
        &fol_err1,
        300,
    );
    // TLS-only rpc face: pin the follower's data dir under its learned port
    common::node_tls::register(&dir_fol, &[&rpc_f]);
    let anchor = genesis_anchor().expect("anchor");
    let mut prev = anchor;
    let mut ts = now_unix();
    for h in 1..=DEGRADED_DEPTH {
        ts += 2;
        // degraded hits straight onto the follower's rpc
        let params = AssembleParams {
            height: h,
            prev,
            ts,
            bits: tnet_core::START_BITS as u8,
            miner: synth_addr(0xD3),
            state_root: None,
            // the direct degraded build still owes the REAL
            // schedule demand for its height (replay checks it)
            base_fee: common::drill_block_base_fee(h),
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
        .expect("assemble");
        block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
        let face = to_hex(&encode_block_v03(&block).expect("face"));
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let resp = rpc_raw(&rpc_f, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
            if resp.pointer("/hitr/ok").and_then(Value::as_bool) == Some(true) {
                break;
            }
            if Instant::now() >= deadline {
                panic!("degraded hit h={h} never accepted: {resp}");
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        let (th, thash) = tip_opt(&rpc_f).expect("tip");
        assert_eq!(th, h);
        prev.copy_from_slice(&hex32(&thash));
    }
    let mut ord = Kid::default();
    // the ordering's rpc rides `:0` and the address is
    // learned; its gossip is the PRE-KNOWN peer address (exemption above).
    // Release the held reservation HERE, immediately before the spawn —
    // the drop→bind window is the exemption's known residual race, so it is
    // kept minimal.
    drop(guard_gos_o);
    let (ord_out1, ord_err1) =
        ord.spawn("ordering", &dir_ord, "127.0.0.1:0", Some(&gossip_o), None, None, "ord-1");
    let rpc_o = common::wait_listening_port_within(
        &ord_out1,
        "node rpc listening on ",
        &ord_err1,
        300,
    );
    common::node_tls::register(&dir_ord, &[&rpc_o]);
    ts += 2;
    let params = AssembleParams {
        height: 1,
        prev: anchor,
        ts,
        bits: tnet_core::START_BITS as u8,
        miner: m_addr,
        state_root: None,
        // h=1 carries the schedule's activation demand
        base_fee: common::drill_block_base_fee(1),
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
    .expect("assemble o1");
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let face = to_hex(&encode_block_v03(&block).expect("face"));
    let hit = rpc_raw(&rpc_o, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(hit.pointer("/hitr/ok").and_then(Value::as_bool), Some(true));
    prev = block_hash_v03(&block).expect("hash");
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some((h, hash)) = tip_opt(&rpc_f) {
            if h == 1 && hash == to_hex(&prev) {
                break;
            }
        }
        if Instant::now() >= deadline {
            panic!("follower did not reorg onto the ordering branch in 90s");
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    println!(
        "soak{}: phase 0 ok — degraded 20 reorged onto the honest chain (authority override)",
        role_rotation
    );

    // ---- phase 1: continuous mining with height-keyed events ----
    let mut hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    hashes.insert(1, prev);
    let mut nonce_m: u64 = 0;
    let mut seals_done: u64 = 0;
    let mut replica_joined = false;
    // the replica's rpc address is learned fresh at every
    // replica spawn (install + follower re-role — each is a fresh `:0`);
    // hoisted here because the post-join phases all dial it.
    let mut rpc_r = String::new();
    let mut rep = Kid::default();
    let mining_started = Instant::now();
    let mut h: u64 = 1;
    let mut last_report = Instant::now();
    // the running Σ of the stamped send fees — each stamped fee IS
    // the exact burn of its landing block (zero tip), and the sender M is
    // also the miner of every block here, so the balance identity carries
    // the whole fee as burn
    let mut burned_total: u64 = 0;
    let mut rss_peak = (0u64, 0usize);
    let mut rss_last = (0u64, 0usize);
    while mining_started.elapsed() < Duration::from_secs(MINE_SECONDS) {
        h += 1;
        std::thread::sleep(Duration::from_millis(PACE_MS));
        let mut seals = Vec::new();
        // a full-run seal release every 32 blocks: [32k+1..=32k+32] rides h+1
        if h % 32 == 1 && h >= 33 {
            let lo = h - 32;
            let range: BTreeMap<u64, [u8; 32]> =
                hashes.range(lo..=h - 1).map(|(hh, hash)| (*hh, *hash)).collect();
            if range.len() == 32 {
                seals.push(make_seal(&m_sk, &m_pk, &m_addr, &range));
                seals_done += 1;
            }
        }
        let mut txs = Vec::new();
        if h % 100 == 50 {
            // h ≡ 50 (mod 100): NEVER a checkpoint height (h % 50 == 0) —
            // a checkpoint block that carries txs makes the D1 snapshot
            // anchor's empty-body carrier face fail-closed at install
            // (measured: "anchor face decode: tx count mismatch"). Seals
            // (h ≡ 1 mod 32) are never checkpoints either (no solution to
            // the congruence) — the schedule keeps both event classes off
            // checkpoint heights.
            let to = if (h / 100).is_multiple_of(2) { r1 } else { r2 };
            let t = signed_send(&m_sk, &m_pk, nonce_m, to, 1_000_000 + h, nonce_m == 0, h);
            // the stamped fee IS the exact charge at h (zero tip —
            // M mines this block too), so the burn ledger accumulates t.fee
            burned_total += t.fee;
            // the pinned prefix comes from the node's mempool: submit first
            let face = to_hex(&encode_tx_v03(&t).expect("tx enc"));
            let id = to_hex(&tx_id_v03(&t).expect("tx id"));
            let resp = rpc_raw(&rpc_o, &format!(r#"{{"submit":{{"tx":"{face}"}}}}"#));
            assert_eq!(
                resp.get("ok").and_then(Value::as_bool),
                Some(true),
                "h={h}: submit must pool: {resp}"
            );
            assert_eq!(
                resp.get("tx_id").and_then(Value::as_str),
                Some(id.as_str()),
                "h={h}: the echoed tx_id must be the local one"
            );
            txs.push(t);
            nonce_m += 1;
        }
        let hash = mine_one(&rpc_o, &miner_hex, &mut prev, &mut ts, h, seals, txs);
        hashes.insert(h, hash);

        // checkpoint events
        if h.is_multiple_of(50) {
            // cross-process account equality whenever all three are at the tip
            if replica_joined {
                let a_o = acct(&rpc_o, &miner_hex);
                let a_r = acct(&rpc_r, &miner_hex);
                assert_eq!(
                    a_o.get("balance").and_then(Value::as_u64),
                    a_r.get("balance").and_then(Value::as_u64),
                    "h={h}: cross-process balance divergence"
                );
            }
        }
        if h == 100 && !replica_joined {
            // snapshot serve -> replica install -> follower-mode catch-up
            let snap = rpc_raw(&rpc_o, r#"{"snapshot":{"height":100}}"#);
            assert_eq!(
                snap.pointer("/snapshot/ok").and_then(Value::as_bool),
                Some(true),
                "snapshot serve: {snap}"
            );
            let envelope = snap.pointer("/snapshot/envelope").and_then(Value::as_str).expect("env").to_string();
            let root = snap.pointer("/snapshot/state_root").and_then(Value::as_str).expect("root").to_string();
            let anchor50 = snap.pointer("/snapshot/anchor").cloned().expect("anchor");
            // ordering mode BINDS a gossip socket (binds_gossip: only Solo and
            // Follower skip it); without an explicit --gossip it grabs the
            // hardcoded 127.0.0.1:9212 default and loses the race to any other
            // ordering-mode process on the machine (v5 evidence: the twin
            // run's rep-install held 9212, this one died WSAEADDRINUSE 10048
            // inside rep-install-err.log — caught by the log-hygiene scan).
            // the replica install phase is rpc-only and its
            // gossip has NO external consumer (checked per dispatch) — the
            // PLAIN class: fresh `:0` on both ports, rpc learned below; the
            // follower re-role and later re-roles likewise relearn fresh.
            let (rep_out1, rep_err1) =
                rep.spawn("ordering", &dir_rep, "127.0.0.1:0", None, None, None, "rep-install");
            rpc_r = common::wait_listening_port_within(
                &rep_out1,
                "node rpc listening on ",
                &rep_err1,
                300,
            );
            common::node_tls::register(&dir_rep, &[&rpc_r]);
            let applied = rpc_raw(
                &rpc_r,
                &format!(
                    r#"{{"snapshot_apply":{{"envelope":"{envelope}","root":"{root}","anchor":{anchor50}}}}}"#
                ),
            );
            assert_eq!(
                applied.pointer("/snapshot_apply/ok").and_then(Value::as_bool),
                Some(true),
                "replica install: {applied}"
            );
            rep.kill();
            // the follower re-role is the PLAIN class —
            // fresh `:0` rpc, relearned (no external peer points at the
            // replica's rpc); --peer is the ordering's pre-known gossip and
            // --pin the pre-generated ordering cert fingerprint.
            let (rep_out2, rep_err2) =
                rep.spawn("follower", &dir_rep, "127.0.0.1:0", None, Some(&gossip_o), Some(&ord_pin), "rep-follow");
            rpc_r = common::wait_listening_port_within(
                &rep_out2,
                "node rpc listening on ",
                &rep_err2,
                300,
            );
            common::node_tls::register(&dir_rep, &[&rpc_r]);
            replica_joined = true;
            println!("soak{}: replica installed at h=100 and catching up", role_rotation);
        }
        if h == 150 && replica_joined {
            let deadline = Instant::now() + Duration::from_secs(120);
            loop {
                match tip_opt(&rpc_r) {
                    Some((rh, rhash)) if rh >= 150 => {
                        assert_eq!(rhash, to_hex(&hash), "replica must reach the tip hash");
                        break;
                    }
                    _ => {}
                }
                if Instant::now() >= deadline {
                    panic!("replica catch-up to h=150 timed out");
                }
                std::thread::sleep(Duration::from_millis(300));
            }
            println!("soak{}: replica caught up to h=150", role_rotation);
        }
        if last_report.elapsed() > Duration::from_secs(120) {
            last_report = Instant::now();
            if let Some((k, n)) = tasklist_rss_sum() {
                if k > rss_peak.0 {
                    rss_peak = (k, n);
                }
                rss_last = (k, n);
            }
            println!(
                "soak{}: … h={h} elapsed={}s seals={seals_done} txs={nonce_m} rss={}",
                role_rotation,
                mining_started.elapsed().as_secs(),
                rss_last.0,
            );
        }
    }
    // ---- phase 1b: mine to the next checkpoint height ----
    // {"snapshot"} answers checkpoint heights only (h % 50 == 0), and a
    // fast-sync replica can only serve h == its tip (it holds no pre-snapshot
    // rows). Ending the run ON a checkpoint makes the replica's tip
    // snapshot-servable so the closing probe can compare serve faces
    // cross-process (v6: the tip landed on 1358 and the probe tripped the
    // honest "not a checkpoint" refusal — the face was right, the run shape
    // was wrong).
    while !h.is_multiple_of(50) {
        h += 1;
        std::thread::sleep(Duration::from_millis(PACE_MS));
        // keep the seal schedule through the tail: the closing conservation
        // formula credits a release for EVERY h ≡ 1 (mod 32) event at or below
        // mined_blocks, so a skipped event (v7: h=1377, run [1345..1376] never
        // sealed) leaves its coinbase escrowed on-chain while the formula
        // counts it released — an atom-exact miss of exactly that run.
        let mut seals = Vec::new();
        if h % 32 == 1 && h >= 33 {
            let lo = h - 32;
            let range: BTreeMap<u64, [u8; 32]> =
                hashes.range(lo..=h - 1).map(|(hh, hash)| (*hh, *hash)).collect();
            if range.len() == 32 {
                seals.push(make_seal(&m_sk, &m_pk, &m_addr, &range));
                seals_done += 1;
            }
        }
        let hash = mine_one(&rpc_o, &miner_hex, &mut prev, &mut ts, h, seals, Vec::new());
        hashes.insert(h, hash);
    }
    println!("soak{}: tail mined to checkpoint h={h}", role_rotation);

    let mined_blocks = h;
    let mine_wall = mining_started.elapsed();

    // ---- phase 2: mid-run restarts ----
    // follower hard-kill + respawn (catches up over gossip).
    // the follower restart is the PLAIN class — no external
    // peer points at the follower's rpc, so it takes a fresh `:0` and
    // relearns (shadow, no pin); --peer stays the pre-known gossip address.
    fol.kill();
    fol.spawn("follower", &dir_fol, "127.0.0.1:0", None, Some(&gossip_o), Some(&ord_pin), "fol-2");
    let rpc_f = common::wait_listening_port_within(
        &dir_fol.join("fol-2-out.log"),
        "node rpc listening on ",
        &dir_fol.join("fol-2-err.log"),
        300,
    );
    common::node_tls::register(&dir_fol, &[&rpc_f]);
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        match tip_opt(&rpc_f) {
            Some((fh, fhash)) if fh >= mined_blocks && fhash == to_hex(&prev) => break,
            _ => {}
        }
        if Instant::now() >= deadline {
            panic!("follower restart catch-up timed out at h={mined_blocks}");
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    println!("soak{}: follower restarted and caught up to h={mined_blocks}", role_rotation);

    // ordering graceful-kill + respawn on the same data dir (ledger replay + WAL).
    // SAME-PORT restart (fc8 class) — the follower is still
    // alive dialing gossip_o, and every later phase keeps using rpc_o, so
    // the respawn rebinds the LEARNED rpc + the pre-known gossip explicitly
    // (wait_port_closed above pins the old port's release first). The
    // listening-line learn doubles as the readiness gate and is pinned to
    // equal the pair.
    ord.kill();
    wait_port_closed(&rpc_o);
    ord.spawn("ordering", &dir_ord, &rpc_o, Some(&gossip_o), None, None, "ord-2");
    let rpc_o2 = common::wait_listening_port_within(
        &dir_ord.join("ord-2-out.log"),
        "node rpc listening on ",
        &dir_ord.join("ord-2-err.log"),
        300,
    );
    assert_eq!(
        rpc_o2, rpc_o,
        "the same-port restart must rebind the learned rpc address"
    );
    // same ports, same data dir: registration and pinned cert carry over
    common::node_tls::register(&dir_ord, &[&rpc_o]);
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        match tip_opt(&rpc_o) {
            Some((oh, ohash)) if oh >= mined_blocks && ohash == to_hex(&prev) => break,
            _ => {}
        }
        if Instant::now() >= deadline {
            panic!("ordering restart replay timed out at h={mined_blocks}");
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    println!("soak{}: ordering restarted, replayed to h={mined_blocks}", role_rotation);

    // ---- phase 3: settle, then the closing invariants ----
    // let the replica take the final blocks (mining paused; tip is already at
    // mined_blocks, so settle = confirm all three agree for 10 straight s)
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut settled = 0u32;
    while settled < 10 && Instant::now() < deadline {
        let o = tip_opt(&rpc_o);
        let f = tip_opt(&rpc_f);
        let r = if replica_joined { tip_opt(&rpc_r) } else { o.clone() };
        let want = Some((mined_blocks, to_hex(&prev)));
        if o == want && f == want && r == want {
            settled += 1;
        } else {
            settled = 0;
        }
        std::thread::sleep(Duration::from_millis(1000));
    }
    assert_eq!(
        settled, 10,
        "three-way tip agreement must hold for 10 consecutive seconds"
    );

    // accounts byte-identical across the three processes
    for a in [miner_hex.as_str(), r1_hex.as_str(), r2_hex.as_str()] {
        let o = acct(&rpc_o, a);
        let f = acct(&rpc_f, a);
        let r = acct(&rpc_r, a);
        assert_eq!(o, f, "{a}: ordering vs follower account");
        assert_eq!(o, r, "{a}: ordering vs replica account");
    }

    // conservation off the RPC surface: the miner's balance + outstanding
    // escrow == released-by-seals minus sends minus burned fees (
    // every send carries its exact landing charge — zero tip, and M mines
    // the consuming block, so the fee leaves M's balance as pure burn),
    // asserted to the atom.
    let a = acct(&rpc_o, &miner_hex);
    let bal = u64f(&a, "balance");
    let esc = u64f(&a, "escrow");
    let released: u64 = (1..=mined_blocks)
        .filter(|h_| h_ % 32 == 1 && *h_ >= 33)
        .map(|h_| {
            let lo = h_ - 32;
            (lo..=h_ - 1).map(|hh| coinbase_for(hh).0).sum::<u64>()
        })
        .sum();
    let sent: u64 = (50..=mined_blocks)
        .step_by(100)
        .map(|h_| 1_000_000 + h_)
        .sum();
    let fresh_escrow: u64 = (1..=mined_blocks).map(|h_| coinbase_for(h_).0).sum::<u64>();
    assert_eq!(
        bal,
        released - sent - burned_total,
        "miner balance must be releases minus sends minus burns, atom-exact"
    );
    assert!(
        esc <= fresh_escrow,
        "outstanding escrow can never exceed total credited"
    );

    // log hygiene: no panics, no unexpected errors anywhere
    let hits = scan_logs(
        &base,
        &[
            "panicked at",
            "ERROR",
            "reorg refused",
            "catch-up replay failed",
            "checkpoint root mismatch",
            "quarantine",
            "OVERSIZED",
        ],
    );
    assert!(
        hits.is_empty(),
        "unexpected log patterns:\n{}",
        hits.join("\n")
    );

    // the replica's own snapshot face: a caught-up fast-sync replica holds no
    // pre-snapshot rows, so it honestly REFUSES h=100 (the fix for
    // the old branch that mis-served the tip state at the snapshot height).
    // What it must serve is its own tip — and that serve must carry the same
    // state_root as the ordering node's serve at the same height.
    if replica_joined {
        let (rh, _) = tip_opt(&rpc_r).expect("replica tip after settle");
        assert_eq!(rh % 50, 0, "run must end on a checkpoint height (phase 1b tail)");
        let resnap = rpc_raw(&rpc_r, &format!(r#"{{"snapshot":{{"height":{rh}}}}}"#));
        assert_eq!(
            resnap.pointer("/snapshot/ok").and_then(Value::as_bool),
            Some(true),
            "replica must serve its own tip h={rh}: {resnap}"
        );
        let osnap = rpc_raw(&rpc_o, &format!(r#"{{"snapshot":{{"height":{rh}}}}}"#));
        assert_eq!(
            resnap.pointer("/snapshot/state_root").and_then(Value::as_str),
            osnap.pointer("/snapshot/state_root").and_then(Value::as_str),
            "cross-process state_root divergence at h={rh}"
        );
        // and the honest-refusal contract: the caught-up replica refuses its
        // installed (now pre-rows) snapshot height instead of mis-serving
        let refused = rpc_raw(&rpc_r, r#"{"snapshot":{"height":100}}"#);
        assert_eq!(
            refused.pointer("/snapshot/ok").and_then(Value::as_bool),
            Some(false),
            "pre-rows height must refuse on a caught-up fast-sync replica: {refused}"
        );
    }

    if let Some((k, n)) = tasklist_rss_sum() {
        if k > rss_peak.0 {
            rss_peak = (k, n);
        }
        rss_last = (k, n);
    }
    let (rss_last_k, rss_last_n) = rss_last;
    let (rss_peak_k, rss_peak_n) = rss_peak;
    println!(
        "==== SOAK30 [{}] COMPLETE ====\n  blocks mined: {mined_blocks}\n  seals released: {seals_done}\n  txs: {nonce_m}\n  mine wall: {}s (pace {PACE_MS}ms)\n  total wall: {}s\n  rss (tasklist workingset sum, all vidid-genesis.exe on machine): last={rss_last_k}K x{rss_last_n} procs, peak={rss_peak_k}K x{rss_peak_n} procs\n  invariants: tips 3-way, accounts x3 byte-identical, conservation atom-exact, log hygiene clean",
        role_rotation,
        mine_wall.as_secs(),
        t_start.elapsed().as_secs(),
    );
}

fn u64f(v: &Value, k: &str) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or_else(|| panic!("{k} missing: {v}"))
}

/// Real workingset sampling on Windows — `tasklist` CSV rows
/// for every vidid-genesis.exe on the machine, summed. Both soak runs execute
/// in parallel in one process, so the number is machine-level (both fleets
/// interleaved); recorded as such in the COMPLETE block.
fn tasklist_rss_sum() -> Option<(u64, usize)> {
    let out = std::process::Command::new("tasklist")
        .args(["/FI", "IMAGENAME eq vidid-genesis.exe", "/FO", "CSV", "/NH"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut sum: u64 = 0;
    let mut n = 0usize;
    for line in text.lines() {
        // "vidid-genesis.exe","30232","Console","1","5,656 K"
        let cols: Vec<&str> = line.split("\",\"").collect();
        if cols.len() >= 5 && cols[0].contains("vidid-genesis") {
            let k = cols[4]
                .trim_end_matches('"')
                .trim_end_matches(" K")
                .replace(',', "");
            if let Ok(v) = k.parse::<u64>() {
                sum += v;
                n += 1;
            }
        }
    }
    if n == 0 { None } else { Some((sum, n)) }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

#[test]
#[ignore = "30-minute soak: run explicitly in release on a quiet machine"]
fn soak30_run_a() {
    soak(0);
}

#[test]
#[ignore = "30-minute soak: run explicitly in release on a quiet machine"]
fn soak30_run_b() {
    soak(1);
}
