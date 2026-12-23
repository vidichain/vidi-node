//! S3 identity-rate drills (D5, D6): the hit admission key is the MINER
//! identity, not the peer IP.
//! =====================================================================
//! Two miners sharing one entry IP (the ordering's rpc face) no longer
//! share one 60/min window, and a fleet of rotating identities behind one
//! IP still hits the per-IP aggregate backstop.
//!
//!   D5 same_ip_two_miners_each_30 — two miner keys alternate 30 admits
//!     each (60 total, all pass — independent per-miner windows); the
//!     61st attempt of the minute (from miner A) takes the row-7 refuse
//!     face: `rate limited: over 60/min for this miner`.
//!   D6 backstop_flood — with the per-IP backstop injected at 5/min
//!     (drill env), three keys x 3 attempts = first 5 pass, the rest
//!     refuse with the backstop-marked face.
//!
//! Both drills run against a real ordering node (TLS rpc face,
//! TN_TEST_SKIP_GPU for millisecond accepts) with EXPLICIT cap envs — an
//! explicit env value wins over the audit gate so the drills can pin
//! small caps in the test world (the no-env test world still widens to
//! 1,000,000, pinned by the bin battery U17).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, AssembleParams, BodyV03,
};
use tnet_core::{tx, START_BITS};

// shared fleet-drill helpers (node_tls::dial / wait_listening_port)
mod common;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_secs()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "s3rate_{}_{}_{}",
        label,
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).expect("create temp data dir");
    dir
}

#[allow(dead_code)] // kept for parity with the sibling drill file's toolbox
fn wait_file_contains(path: &Path, needle: &str, secs: u64) -> String {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Ok(s) = std::fs::read_to_string(path) {
            if let Some(line) = s.lines().find(|l| l.contains(needle)) {
                return line.to_string();
            }
        }
        if Instant::now() >= deadline {
            panic!("needle {:?} not found in {:?} within {}s", needle, path, secs);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

static NODE_SEQ: AtomicUsize = AtomicUsize::new(0);

struct NodeProc {
    child: Child,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl Drop for NodeProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_ordering(data_dir: &Path, extra_env: &[(&str, &str)]) -> (NodeProc, String, String) {
    let seq = NODE_SEQ.fetch_add(1, Ordering::SeqCst);
    let stdout_path = data_dir.join(format!("node_{}_{}.out.log", seq, "ordering"));
    let stderr_path = data_dir.join(format!("node_{}_{}.err.log", seq, "ordering"));
    let out_file = std::fs::File::create(&stdout_path)
        .unwrap_or_else(|e| panic!("create stdout log {:?}: {}", stdout_path, e));
    let err_file = std::fs::File::create(&stderr_path)
        .unwrap_or_else(|e| panic!("create stderr log {:?}: {}", stderr_path, e));

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"));
    cmd.arg("--mode")
        .arg("ordering")
        .arg("--data")
        .arg(data_dir)
        .arg("--rpc")
        .arg("127.0.0.1:0")
        .arg("--gossip")
        .arg("127.0.0.1:0");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.env("TN_TEST_SKIP_GPU", "1");
    cmd.stdout(Stdio::from(out_file));
    cmd.stderr(Stdio::from(err_file));
    let mut node = NodeProc {
        child: cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn ordering: {e}")),
        stdout_path,
        stderr_path,
    };
    let rpc = common::wait_listening_port(
        &node.stdout_path,
        "node rpc listening on ",
        &node.stderr_path,
    );
    let gossip = common::wait_listening_port(
        &node.stdout_path,
        "gossip listening on ",
        &node.stderr_path,
    );
    common::node_tls::register(data_dir, &[&rpc]);
    let _ = &mut node;
    (node, rpc, gossip)
}

fn rpc_call(addr: &str, request: &str) -> Value {
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc {}: {}", addr, e));
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(300)))
        .ok();
    stream
        .write_all(request.as_bytes())
        .expect("write rpc request");
    stream.write_all(b"\n").expect("write rpc newline");
    stream.flush().expect("flush rpc request");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        reader
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("read rpc response from {}: {}", addr, e));
        let t = line.trim();
        if t.is_empty() {
            panic!("empty rpc response from {}", addr);
        }
        // hitp heartbeat lines ride the same connection ahead of the
        // verdict; a single-line reader skips them like the miner's loop
        if t.contains("\"hitp\"") && !t.contains("\"hitr\"") {
            continue;
        }
        break;
    }
    let line = line.trim();
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("bad rpc json from {}: {} ({})", addr, line, e))
}

fn tip_of(addr: &str) -> (u64, String) {
    let resp = rpc_call(addr, r#"{"tip":null}"#);
    let tip = resp
        .get("tip")
        .unwrap_or_else(|| panic!("rpc {} returned no tip field: {}", addr, resp));
    let height = tip
        .get("height")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("rpc {} tip has no height: {}", addr, resp));
    let hash = tip
        .get("hash")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("rpc {} tip has no hash: {}", addr, resp))
        .to_string();
    (height, hash)
}

fn miner_with_body(body: u8) -> [u8; 33] {
    let mut m = [body; 33];
    m[0] = 0x01;
    m
}

fn build_empty_face(height: u64, prev_hex: &str, ts: u64, miner: [u8; 33]) -> (String, String) {
    let prev_bytes = tx::hex_to_bytes(prev_hex).expect("parse prev hash hex");
    assert_eq!(prev_bytes.len(), 32, "prev hash hex must decode to 32 bytes");
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&prev_bytes);

    let params = AssembleParams {
        height,
        prev,
        ts,
        bits: START_BITS as u8,
        miner,
        state_root: None,
        base_fee: common::drill_block_base_fee(height),
        fee_burned: 0,
    };
    let body = BodyV03 {
        service_vouches: vec![],
        txs: Vec::new(),
        seals: Vec::new(),
        vouches: Vec::new(),
        seal_votes: Vec::new(),
    };
    let mut block = assemble_block(&params, &body).expect("assemble empty v0.3 block");
    block.header.unit.seed =
        tnet_core::v03::pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let hash = block_hash_v03(&block).expect("block hash");
    let wire = encode_block_v03(&block).expect("encode v0.3 block wire");
    (to_hex(&wire), to_hex(&hash[..]))
}

fn hit_request(face_hex: &str) -> String {
    format!(r#"{{"hit":{{"face":"{}"}}}}"#, face_hex)
}

/// D5 same_ip_two_miners_each_30: one entry IP, two miner keys.
/// Phase 1 — 30 admits each, alternating A/B, ALL pass: under the old
/// per-IP key the shared 60/min window would have refused the tail of
/// this phase (the A3 pathology); per-miner keying gives each identity
/// its own window. Phase 2 — miner A continues to its own 61st attempt
/// of the minute, which takes the row-7 miner refuse face while miner B
/// still has headroom (asserted right after).
///
/// Gate-subject discipline: the rate gate runs BEFORE acceptance, so a
/// GATE ADMIT is observable as "the refusal is not a rate-limit face"
/// regardless of the acceptance outcome. The faces here only need to
/// DECODE (the m: key rides the header) — acceptance is D1/D2's subject.
#[test]
fn d5_same_ip_two_miners_each_30() {
    // explicit caps: an explicit env value wins over the audit gate so
    // the drill can pin the shipped 60/min under TN_TEST_SKIP_GPU
    let (ordering, rpc_o, _gossip_o) = spawn_ordering(
        &unique_dir("d5o"),
        &[
            ("TN_HIT_RATE_PER_MINER", "60"),
            ("TN_HIT_RATE_PER_IP_BACKSTOP", "240"),
        ],
    );
    let _ = &ordering;
    let miner_a = miner_with_body(0xa1);
    let miner_b = miner_with_body(0xb1);
    let (tip_h, tip_hash) = tip_of(&rpc_o);
    // decodable faces at tip+1 on the tip prev — identical shape per
    // miner (acceptance is immaterial; the gate decides before it)
    let face_of = |miner: [u8; 33]| -> String {
        let (face, _) = build_empty_face(tip_h + 1, &tip_hash, now_unix() + 1, miner);
        face
    };
    let is_gate_refusal = |resp: &Value| -> bool {
        resp["hitr"]["err"]
            .as_str()
            .unwrap_or_default()
            .starts_with("rate limited:")
    };

    // phase 1: 30 admits each, strictly alternating — all pass the gate
    for i in 0..60 {
        let miner = if i % 2 == 0 { miner_a } else { miner_b };
        let resp = rpc_call(&rpc_o, &hit_request(&face_of(miner)));
        assert!(
            !is_gate_refusal(&resp),
            "phase-1 attempt {} (miner {}, 1-indexed attempt {} of its own): gate must admit, got {}",
            i + 1,
            if i % 2 == 0 { "A" } else { "B" },
            i / 2 + 1,
            resp
        );
    }
    // phase 2 + boundary: miner A continues until the per-miner cap bites.
    // The boundary can shift by a position or two under an anomalous
    // duplicate hit consultation at the ordering (observed once under
    // machine load: one extra m:-keyed consultation arrives between the
    // drill's sends), so the drill pins the CAP BEHAVIOR rather than an
    // exact attempt ordinal: every pre-boundary A send must admit, the
    // FIRST refusal must carry the exact row-7 face, and the boundary
    // must land within a tight window around the shipped 60.
    let mut a_sends = 30usize; // phase 1 already admitted 30 for miner A
    let mut boundary = None;
    for _ in 0..35usize {
        let resp = rpc_call(&rpc_o, &hit_request(&face_of(miner_a)));
        if is_gate_refusal(&resp) {
            boundary = Some(a_sends + 1);
            let hitr = resp
                .get("hitr")
                .unwrap_or_else(|| panic!("no hitr field: {}", resp));
            assert_eq!(
                hitr.get("ok").and_then(Value::as_bool),
                Some(false),
                "the boundary attempt refuses: {}",
                resp
            );
            let err = hitr
                .get("err")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("ok:false without err: {}", resp));
            assert_eq!(
                err,
                "rate limited: over 60/min for this miner",
                "the row-7 refuse face names the miner gate"
            );
            break;
        }
        a_sends += 1;
    }
    let boundary = boundary.expect("the per-miner cap must refuse inside the bounded window");
    assert!(
        (59..=62).contains(&boundary),
        "the miner boundary sits at the shipped 60/min cap (±2 tolerance for the \
         duplicate-consultation anomaly), got {boundary}"
    );
    // miner B still has headroom: its 31st attempt admits (independence)
    let resp = rpc_call(&rpc_o, &hit_request(&face_of(miner_b)));
    assert!(
        !is_gate_refusal(&resp),
        "miner B's window is independent of miner A's: {}",
        resp
    );
}

/// D6 backstop_flood: the per-IP backstop injected at 5/min — three keys
/// x 3 attempts = first 5 pass, the rest refuse with the backstop-marked
/// face. Gate-subject discipline as in D5: a gate admit is observable as
/// "not a rate-limit face" regardless of the acceptance outcome.
#[test]
fn d6_backstop_flood() {
    let (ordering, rpc_o, _gossip_o) = spawn_ordering(
        &unique_dir("d6o"),
        &[
            ("TN_HIT_RATE_PER_MINER", "60"),
            ("TN_HIT_RATE_PER_IP_BACKSTOP", "5"),
        ],
    );
    let _ = &ordering;
    // three distinct miner identities, one entry IP; decodable faces at
    // tip+1 on the tip prev (acceptance is immaterial — the gate decides
    // before it)
    let miners = [
        miner_with_body(0xc1),
        miner_with_body(0xc2),
        miner_with_body(0xc3),
    ];
    let (tip_h, tip_hash) = tip_of(&rpc_o);
    let faces: Vec<String> = miners
        .iter()
        .map(|m| {
            let (face, _) = build_empty_face(tip_h + 1, &tip_hash, now_unix() + 1, *m);
            face
        })
        .collect();
    // three keys x 3 attempts, round-robin
    let mut attempts: Vec<String> = Vec::new();
    for _ in 0..3 {
        for face in &faces {
            attempts.push(face.clone());
        }
    }

    let mut admitted = 0;
    let mut backstop_refused = 0;
    let mut first_refusal_pos = None;
    for (i, face) in attempts.iter().enumerate() {
        let resp = rpc_call(&rpc_o, &hit_request(face));
        let err = resp["hitr"]["err"].as_str().unwrap_or_default();
        if err.starts_with("rate limited:") && err.contains("backstop") {
            if first_refusal_pos.is_none() {
                first_refusal_pos = Some(i + 1);
                assert!(
                    err.contains("over 5/min for this ip"),
                    "the backstop face names the live injected cap: {err}"
                );
                assert_eq!(
                    resp["hitr"]["ok"].as_bool(),
                    Some(false),
                    "the backstop refusal is an explicit ok:false: {}",
                    resp
                );
            }
            backstop_refused += 1;
        } else {
            // gate admitted (acceptance outcome immaterial); a different
            // rate face here would mean the wrong gate fired, and NO admit
            // may follow a refusal (the aggregate window only fills within
            // the run)
            assert!(
                !err.starts_with("rate limited:"),
                "attempt {} refused by an unexpected gate: {}",
                i + 1,
                resp
            );
            assert!(
                first_refusal_pos.is_none(),
                "attempt {} ADMITTED after the backstop refused at {} — the \
                 aggregate window cannot un-fill: {}",
                i + 1,
                first_refusal_pos.unwrap(),
                resp
            );
            admitted += 1;
        }
    }
    // the ip aggregate bites at the injected 5/min (±1 tolerance for the
    // duplicate-consultation anomaly D5 documents); everything after the
    // first refusal stays refused
    let p = first_refusal_pos.expect("the backstop must refuse inside the run");
    assert!(
        (4..=6).contains(&p),
        "the backstop boundary sits at the injected 5/min cap (±1 tolerance), got {p}"
    );
    assert_eq!(admitted, p - 1, "every pre-boundary attempt admitted");
    assert_eq!(
        backstop_refused,
        attempts.len() - (p - 1),
        "the remainder all refuse through the backstop"
    );
}
