//! Block-index by-hash drill (batch 34k M2 — 34g §2, D-g2: pure cache,
//! boot-rebuilt, never persisted). =========================================================================
//! G4 method (temp dirs + ephemeral ports + TN_TEST_SKIP_GPU=1): one ordering
//! node on localhost, three blocks mined from live templates, then the
//! {"block"} verb's TWO faces are driven against the same chain:
//!
//!   1. BY HASH — for every held block (h=1..=3): {"block":{"hash":<64 hex>}}
//!      answers the byte-identical face {"block":{"h":h,"face":...}} the
//!      by-height path answers for the same block (one surface, no drift).
//!   2. FAIL-CLOSED — unknown hash (typed err), malformed hex (wrong length,
//!      non-hex chars), and the h+hash ambiguity (refused, no silent pick).
//!   3. RESTART REBUILD — the node is killed and respawned on the same data
//!      dir; the map is NOT persisted (D-g2), so the same by-hash queries
//!      must work again purely off the boot replay — that IS the rebuild
//!      proof. The by-height face is re-pinned too (the old path is intact).
//!
//! RUN MODE: `cargo test --test block_index_by_hash` (debug is fine — no
//! heavy crypto on this path beyond the template's honest transition).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::v03::{
    block_hash_v03, decode_block_v03, encode_block_v03, genesis_anchor, pow_seed_v03,
    assemble_block, AssembleParams, BodyV03,
};

// shared fleet-drill helpers (reserve_port / FleetLock): tests/common/mod.rs
mod common;

// ---------------- small utilities ----------------

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "blkidx_{}_{}_{}",
        label,
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).expect("create temp data dir");
    dir
}

fn addr_of(port: u16) -> String {
    format!("127.0.0.1:{}", port)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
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
    fn spawn(&mut self, data_dir: &Path, rpc_addr: &str, tag: &str) -> usize {
        let stdout_path = data_dir.join(format!("node_{tag}.out.log"));
        // 34k-fix F2: stderr lands in a FILE, not the null device — a node
        // that never comes up must leave its panic/bind error behind for
        // the readiness timeout to print (cross_tool stderr-tail pattern)
        let stderr_path = data_dir.join(format!("node_{tag}.err.log"));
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
            .arg(rpc_addr);
        // an ordering node without --gossip would bind the hardcoded
        // 127.0.0.1:9212 default and race a coexisting fleet — reserve one
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve gossip port");
        let g = format!("127.0.0.1:{}", l.local_addr().expect("gossip addr").port());
        drop(l);
        cmd.arg("--gossip").arg(g);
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
}

impl Drop for Kids {
    fn drop(&mut self) {
        for n in self.nodes.iter_mut() {
            let _ = n.child.kill();
            let _ = n.child.wait();
        }
    }
}

fn kill_and_reap(kids: &mut Kids, i: usize, tag: &str) {
    kids.nodes[i]
        .child
        .kill()
        .unwrap_or_else(|e| panic!("{tag}: kill: {e}"));
    kids.nodes[i]
        .child
        .wait()
        .unwrap_or_else(|e| panic!("{tag}: reap: {e}"));
}

// ---------------- readiness / rpc helpers ----------------

/// 34k-fix F2: deadline-bounded readiness with the node's stderr tail on
/// timeout (the cross_tool pattern — "rpc not ready" alone tells nothing;
/// the bind failure / panic that kept the port closed does).
fn wait_rpc_ready(addr: &str, stderr_path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        if Instant::now() >= deadline {
            let tail = std::fs::read_to_string(stderr_path).unwrap_or_default();
            let tail = tail
                .lines()
                .rev()
                .take(20)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            panic!(
                "rpc {} not ready within 60s — node stderr tail:\n{}",
                addr,
                if tail.is_empty() { "<stderr empty>" } else { &tail }
            );
        }
        thread::sleep(Duration::from_millis(200));
    }
}

/// One JSON-line rpc call: connect, write one line, read one line back.
fn rpc_call(addr: &str, request: &str) -> Value {
    let stream =
        TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect node rpc {}: {}", addr, e));
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let mut stream = stream;
    stream
        .write_all(request.as_bytes())
        .unwrap_or_else(|e| panic!("write rpc request [{}…]: {e}", &request[..request.len().min(60)]));
    stream
        .write_all(b"\n")
        .unwrap_or_else(|e| panic!("write rpc newline [{}…]: {e}", &request[..request.len().min(60)]));
    stream.flush().expect("flush rpc request");
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("read rpc response from {} for {}: {}", addr, request, e));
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
        panic!("empty rpc response from {} for {}", addr, request);
    }
    serde_json::from_str(line).unwrap_or_else(|e| {
        panic!(
            "bad rpc json from {} for {}: {} ({})",
            addr, request, line, e
        )
    })
}

// ---------------- template mining (honest miner flow) ----------------

/// Assemble a block exactly the way a miner would from the template face:
/// template fields verbatim (miner echo, fee face echo — 34i M2b), body
/// empty, unit zeroed then seed recomputed.
fn assemble_from_template(tpl: &Value, ts: u64) -> String {
    let height = tpl
        .get("height")
        .and_then(Value::as_u64)
        .expect("template height");
    let prev = hex32(tpl.get("prev").and_then(Value::as_str).expect("template prev"));
    let bits = tpl.get("bits").and_then(Value::as_u64).expect("template bits") as u8;
    let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    let base_fee = tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0);
    let fee_burned = tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0);
    let miner_hex = tpl
        .get("miner")
        .and_then(Value::as_str)
        .expect("template miner echo");
    let miner: [u8; 33] = tnet_core::tx::hex_to_bytes(miner_hex)
        .expect("miner hex")
        .try_into()
        .expect("miner 33B");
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
            seals: vec![],
            vouches: vec![],
        },
    )
    .expect("assemble template block");
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    to_hex(&encode_block_v03(&block).expect("encode block"))
}

fn hex32(s: &str) -> [u8; 32] {
    let b = tnet_core::tx::hex_to_bytes(s).unwrap_or_else(|e| panic!("bad hex32 {s}: {e}"));
    <[u8; 32]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("hex32 not 32B: {s}"))
}

fn submit_hit_ok(addr: &str, face: &str, height: u64) -> [u8; 32] {
    let hit = rpc_call(addr, &format!(r#"{{"hit":{{"face":"{}"}}}}"#, face));
    assert_eq!(
        hit.get("hitr")
            .and_then(|x| x.get("ok"))
            .and_then(Value::as_bool),
        Some(true),
        "h={height}: block built from the template must be accepted (response: {hit})"
    );
    hex32(
        hit.get("hitr")
            .and_then(|x| x.get("hash"))
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("h={height}: hitr missing hash")),
    )
}

/// One template -> assemble -> hit cycle for a plain empty-body block.
fn mine_from_template(
    addr: &str,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    height: u64,
) -> [u8; 32] {
    let tpl = rpc_call(addr, r#"{"template":{}}"#)
        .get("template")
        .cloned()
        .unwrap_or_else(|| panic!("h={height}: template refused"));
    assert_eq!(
        tpl.get("height").and_then(Value::as_u64),
        Some(height),
        "template height must be tip+1"
    );
    assert_eq!(
        tpl.get("prev").and_then(Value::as_str),
        Some(to_hex(prev).as_str()),
        "template prev must be the tip hash"
    );
    let face = assemble_from_template(&tpl, *prev_ts + 1);
    let hash = submit_hit_ok(addr, &face, height);
    *prev = hash;
    *prev_ts += 1;
    hash
}

/// The header hash of the block a {"block"} face carries — the SAME way the
/// node derived the index key.
fn face_hash(face_hex: &str) -> String {
    let raw = tnet_core::tx::hex_to_bytes(face_hex).expect("face hex");
    let blk = decode_block_v03(&raw).expect("face decodes");
    to_hex(&block_hash_v03(&blk).expect("block hash"))
}

// ---------------- the drill ----------------

#[test]
fn block_index_by_hash_matches_height_and_survives_restart() {
    let _fleet = common::FleetLock::acquire("block_index_by_hash");
    let mut kids = Kids::new();
    let dir = unique_dir("ordering");
    let rpc_r = common::reserve_port();
    let rpc = addr_of(rpc_r.port());
    drop(rpc_r);
    let io = kids.spawn(&dir, &rpc, "ord-1");
    wait_rpc_ready(&rpc, &kids.nodes[io].stderr_path);

    // ---- phase 1: mine three blocks from live templates ----
    let mut prev = genesis_anchor().expect("genesis anchor");
    let mut prev_ts: u64 = 0;
    let mut hashes: std::collections::BTreeMap<u64, String> = std::collections::BTreeMap::new();
    for h in 1..=3u64 {
        let hash = mine_from_template(&rpc, &mut prev, &mut prev_ts, h);
        hashes.insert(h, to_hex(&hash));
    }
    println!("blkidx: phase 1 mined h=1..=3 (prev_ts={prev_ts})");

    // ---- phase 2: by-hash answers the byte-identical face, per block ----
    for (h, hash_hex) in &hashes {
        let by_h = rpc_call(&rpc, &format!(r#"{{"block":{{"h":{h}}}}}"#));
        let face_by_h = by_h
            .pointer("/block/face")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("by-height response missing face: {by_h}"))
            .to_string();
        assert_eq!(
            by_h.pointer("/block/h").and_then(Value::as_u64),
            Some(*h),
            "by-height h echo: {by_h}"
        );
        // the face's own header hash must BE the index key we are about to
        // query with (self-consistency before the lookup)
        assert_eq!(face_hash(&face_by_h).as_str(), hash_hex.as_str(), "h={h}: face/hash mismatch");
        let by_hash = rpc_call(&rpc, &format!(r#"{{"block":{{"hash":"{hash_hex}"}}}}"#));
        assert_eq!(
            by_hash.pointer("/block/h").and_then(Value::as_u64),
            Some(*h),
            "by-hash must resolve the same height: {by_hash}"
        );
        assert_eq!(
            by_hash.pointer("/block/face").and_then(Value::as_str),
            Some(face_by_h.as_str()),
            "h={h}: by-hash and by-height must answer the byte-identical face"
        );
    }
    println!("blkidx: phase 2 by-hash == by-height for all three blocks");

    // ---- phase 3: fail-closed faces ----
    let unknown = format!("ab{}", "cd".repeat(31)); // 64 hex, no such block
    let unk = rpc_call(&rpc, &format!(r#"{{"block":{{"hash":"{unknown}"}}}}"#));
    assert!(
        unk["err"]
            .as_str()
            .unwrap_or("")
            .starts_with("unknown block hash"),
        "an unknown hash must be a typed err: {unk}"
    );
    let short = "ab".repeat(31); // 62 hex — not a 32B hash
    let short_resp = rpc_call(&rpc, &format!(r#"{{"block":{{"hash":"{short}"}}}}"#));
    assert!(
        short_resp["err"]
            .as_str()
            .unwrap_or("")
            .contains("64 hex chars"),
        "a short hash must err naming the shape: {short_resp}"
    );
    let bad = "zz".repeat(32); // right length, not hex
    let bad_resp = rpc_call(&rpc, &format!(r#"{{"block":{{"hash":"{bad}"}}}}"#));
    assert!(
        bad_resp.get("err").is_some(),
        "non-hex must err: {bad_resp}"
    );
    let both = rpc_call(
        &rpc,
        &format!(r#"{{"block":{{"h":1,"hash":"{}"}}}}"#, hashes[&1]),
    );
    assert!(
        both["err"]
            .as_str()
            .unwrap_or("")
            .contains("ambiguous"),
        "h+hash together must be refused as ambiguous: {both}"
    );
    // the negatives answered nothing — the chain face is untouched
    let still = rpc_call(&rpc, &format!(r#"{{"block":{{"hash":"{}"}}}}"#, hashes[&2]));
    assert_eq!(
        still.pointer("/block/h").and_then(Value::as_u64),
        Some(2),
        "the fail-closed probes must not disturb the index: {still}"
    );
    println!("blkidx: phase 3 unknown/bad-hex/ambiguous all typed-rejected");

    // ---- phase 3b: the adversarial battery (34l L4) ----
    // every hostile input must draw a typed {"err":...}, never a panic,
    // never a silent success — and the verb must keep serving afterwards
    let battery: Vec<(&str, Value, String)> = vec![
        (
            "non-ASCII bytes in the hash",
            serde_json::json!({"block": {"hash": "中文测试"}}),
            "bad block hash hex".into(),
        ),
        (
            "emoji in the hash",
            serde_json::json!({"block": {"hash": "🦀🦀"}}),
            "bad block hash hex".into(),
        ),
        (
            "63 hex (one short — odd length dies in unhex)",
            serde_json::json!({"block": {"hash": "ab".repeat(31) + "a"}}),
            "bad block hash hex".into(),
        ),
        (
            "66 hex (even length, not 32 bytes)",
            serde_json::json!({"block": {"hash": "ab".repeat(32) + "aa"}}),
            "64 hex chars".into(),
        ),
        (
            "64 non-hex chars",
            serde_json::json!({"block": {"hash": "zz".repeat(32)}}),
            "bad block hash hex".into(),
        ),
        (
            "empty hash string",
            serde_json::json!({"block": {"hash": ""}}),
            "64 hex chars".into(),
        ),
        (
            "h as a string",
            serde_json::json!({"block": {"h": "1"}}),
            "no block at h=0".into(),
        ),
        (
            "h as a float",
            serde_json::json!({"block": {"h": 1.5}}),
            "no block at h=0".into(),
        ),
        (
            "h negative",
            serde_json::json!({"block": {"h": -1}}),
            "no block at h=0".into(),
        ),
        (
            "hash: null (falls back to the h face, h absent)",
            serde_json::json!({"block": {"hash": null}}),
            "no block at h=0".into(),
        ),
    ];
    for (label, req, want) in &battery {
        let resp = rpc_call(&rpc, &req.to_string());
        let err = resp["err"]
            .as_str()
            .unwrap_or_else(|| panic!("{label}: must be a typed err, got {resp}"));
        assert!(
            err.contains(want.as_str()),
            "{label}: err must name the real shape (want '{want}', got '{err}')"
        );
    }
    // near the rpc line cap (limits::RPC_LINE_MAX_BYTES = 1_048_576,
    // strictly-greater): a ~1 MiB hash string must still be ANSWERED (the
    // line parses; only lines OVER the cap are dropped connection-side) —
    // typed err, no panic ("ab" is two chars: repeat n/2 times for n bytes)
    let near_cap_len = (1_048_576usize - 4_096) / 2;
    let huge = format!("{{\"block\":{{\"hash\":\"{}\"}}}}", "ab".repeat(near_cap_len));
    let huge_resp = rpc_call(&rpc, &huge);
    assert!(
        huge_resp["err"]
            .as_str()
            .unwrap_or("")
            .contains("64 hex chars"),
        "a near-cap hash line must be typed-rejected, not dropped: {}",
        serde_json::to_string(&huge_resp).map(|s| s.chars().take(120).collect::<String>()).unwrap_or_default()
    );
    // the verb still serves after every hostile input
    let alive = rpc_call(&rpc, &format!(r#"{{"block":{{"hash":"{}"}}}}"#, hashes[&3]));
    assert_eq!(
        alive.pointer("/block/h").and_then(Value::as_u64),
        Some(3),
        "legal queries must survive the battery: {alive}"
    );
    println!("blkidx: phase 3b adversarial battery — {} inputs, all typed, verb alive", battery.len() + 1);

    // ---- phase 4: RESTART — the map is boot-rebuilt, not persisted ----
    kill_and_reap(&mut kids, 0, "ord-1");
    let rpc2_r = common::reserve_port();
    let rpc2 = addr_of(rpc2_r.port());
    drop(rpc2_r);
    let io2 = kids.spawn(&dir, &rpc2, "ord-2");
    wait_rpc_ready(&rpc2, &kids.nodes[io2].stderr_path);
    // the boot replay line proves the ledger reloaded (the map's only source)
    let out = std::fs::read_to_string(&kids.nodes[io2].stdout_path).expect("ord-2 stdout");
    assert!(
        out.contains("genesis ledger replay: 3 blocks ok (tip=3)"),
        "the restart must replay the three blocks; stdout:\n{out}"
    );
    for (h, hash_hex) in &hashes {
        let by_hash = rpc_call(&rpc2, &format!(r#"{{"block":{{"hash":"{hash_hex}"}}}}"#));
        assert_eq!(
            by_hash.pointer("/block/h").and_then(Value::as_u64),
            Some(*h),
            "h={h}: by-hash must work after the restart (boot rebuild): {by_hash}"
        );
        let by_h = rpc_call(&rpc2, &format!(r#"{{"block":{{"h":{h}}}}}"#));
        assert_eq!(
            by_h.pointer("/block/face").and_then(Value::as_str),
            by_hash.pointer("/block/face").and_then(Value::as_str),
            "h={h}: post-restart faces agree across both paths"
        );
    }
    println!("blkidx: phase 4 restart rebuilt the index; both paths agree");

    // ---- phase 5: Kids Drop stops the child on this AND the panic path ----
    println!("blkidx: done; children stopped by the Drop guard");
}
