// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! F4 chaos extension (tests only — zero src changes): four
//! chaos dimensions layered on the hermetic fleet base, each converging on the
//! same invariants — the chain does not fork (every node lands on the same tip
//! height AND hash), a restarted node catches up, and the conservation ledger
//! stays intact (70/30/0 split, escrow identity).
//!
//! Drill 1 — the chaos proxy: an in-test TCP proxy thread sits between a
//! gossip peer and the ordering and injects delay, one frame DROP (a mined
//! block broadcast vanishes) and one frame SWAP (a GET answered after a TIP
//! that jumped the queue) while both ends stay unaware. While the proxy is
//! degrading the peer's link the ordering must keep mining and answering RPC
//! (a slow peer never drags the honest node), and once the proxy turns clean
//! the peer must pull the missing blocks and land byte-exact on the
//! ordering's chain (heights, hashes, prev linkage — no fork, no hole).
//!
//! Drill 2 — the hard-kill restart: a follower is killed with
//! TerminateProcess (the kill -9 class), the ordering keeps mining a gap over
//! the corpse, and the respawn on the SAME data dir + SAME port must replay
//! the committed ledger prefix exactly (`genesis ledger replay: ... blocks ok
//! (tip=...)`, no tail quarantine), sit on the pre-kill tip before any gossip
//! arrives, then catch up over gossip to the ordering and converge to the
//! h=50 checkpoint: cross-process state_root equality (both nodes AND the
//! h=50 template root) and the full conservation identity
//! (minted == miner share + stake share; balances + escrow + burned == the
//! miner share; escrow entries exact) — the e2e_soak phase-8 shape, seal-less.
//!
//! Drill 3 — clock boundaries: the node's own clock has NO injection point
//! (every wall-clock use site in genesis.rs reads SystemTime directly; the
//! only env knobs are TN_TEST_SKIP_GPU / TN_VERIFY_QUIET_SECS /
//! TN_HIT_HEARTBEAT — none shifts time), so the node side of a clock offset
//! is NOT injectable without a src change (documented, not faked). What IS
//! injectable from the wire is the block's own ts: a block stamped beyond the
//! future-skew wall (TS_FUTURE_SKEW_S=600) and a block stamped at/below
//! prev_ts must each be rejected with the typed ts error, leave the tip
//! untouched, cost nothing else, and be followed by the honest-ts block that
//! lands cleanly — the externally observable half of clock-offset chaos.
//!
//! Drill 4 — bad-frame session recovery (the stateful complement of the
//! single-frame fuzz drills): ONE gossip session that takes damage and
//! must keep serving on the same socket. A GET frame dribbled across three
//! TCP writes (a half-frame that stays open) must be reassembled and served;
//! a garbage-payload GET must NAK typed ("height beyond tip") and a
//! garbage-payload HIT must NAK typed ("decode failed", one decode_failed
//! metric, score -30, no throttle); an honest GET right after must still be
//! served on the SAME connection. Then a frame-boundary poison (a length
//! prefix beyond MAX_FRAME) must kill exactly that connection (EOF at the
//! peer, fail-closed) while the node itself stays alive and a fresh dial is
//! served — the blast radius of unparseable framing is one socket, never the
//! node.
//!
//! Fleet contract: one binary, four tests, FleetLock + ReservedPort on every
//! spawn (disjoint port spaces inside the binary), children killed and reaped
//! on every exit path, TN_TEST_SKIP_GPU=1 everywhere, deterministic chains
//! (fixed identity seeds, ts = prev_ts + 1 from 0).
//!
//! TLS note (mainnet identity): the node boots the RPC and gossip planes
//! TLS-only on every face including localhost. Every dial here rides the
//! shared pinned TLS helper (`common::node_tls`: the spawned node's data dir
//! is registered under each dialled address, and `dial` pins the node's own
//! tls-cert.der fingerprint through a TLS 1.3 handshake); a follower node
//! that dials a peer needs `--pin <host>=<sha16>` of that peer's cert (the
//! TLS-only identity refuses unpinned outbound dials, fail-closed).

mod common;

use serde_json::Value;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    assemble_block, block_hash_v03, coinbase_for, decode_block_v03, encode_block_v03,
    genesis_anchor, pow_seed_v03, reward_at, AssembleParams, BodyV03, BlockV03,
    CHAIN_ID_TESTNET,
};
use tnet_core::wire_bin::{
    frame, hello_decode, hello_encode, unframe, MAX_FRAME, MSG_BLKS, MSG_BLOCK, MSG_GET,
    MSG_HELLO, MSG_HIT, MSG_NAK, MSG_TIP, PROTOCOL_VERSION, ROLE_FOLLOWER, ROLE_ORDERING,
};

/// Per-frame forwarding delay while the chaos proxy is degraded.
const PROXY_DELAY: Duration = Duration::from_millis(250);
/// Window granted to a probe that must produce NO wire reaction.
const SILENT_WINDOW: Duration = Duration::from_millis(1200);
/// The checkpoint height (STATE_ROOT_EVERY=50) the restart drill converges on.
const CHECKPOINT_H: u64 = 50;

// ---------------- node process handling (kill on every exit path) ----------------

struct NodeProc {
    child: Child,
}

/// Owns the spawned node; Drop kills and reaps it, so a panic mid-test
/// cannot leak a vidid-genesis exe (which would lock the target binary on
/// Windows).
struct Kid {
    node: Option<NodeProc>,
    extra_env: Vec<(String, String)>,
}

impl Kid {
    fn new() -> Kid {
        Kid {
            node: None,
            extra_env: Vec::new(),
        }
    }

    /// Queue one extra environment variable for the NEXT spawn (drill
    /// fixtures tune node-local knobs, e.g. raising the handshake deadline
    /// across a delaying proxy so scheduler starvation on a loaded build
    /// box cannot masquerade as a slow peer).
    fn env(&mut self, key: &str, value: &str) {
        self.extra_env.push((key.to_string(), value.to_string()));
    }

    /// Spawn one vidid-genesis process with redirected logs `<tag>-stdout.log`
    /// / `<tag>-stderr.log` inside the data dir (distinct tags per spawn keep
    /// same-dir restarts' logs apart). Returns the stdout log path.
    /// the rpc address STAYS a parameter because drill 2's
    /// fol-restart is a SAME-PORT restart (fc8 class) — the later tip and
    /// parity assertions keep using the learned rpc; restarts pass the
    /// learned address explicitly, ordinary spawns pass "127.0.0.1:0" and
    /// learn the real one off the listening line. `pin` carries the peer's
    /// cert fingerprint (`--pin <host>=<sha16>`) for follower spawns: the
    /// mainnet identity boots the gossip plane TLS-only and a node refuses
    /// to dial an unpinned peer (fail-closed).
    fn spawn(
        &mut self,
        mode: &str,
        data_dir: &Path,
        rpc: &str,
        gossip: Option<&str>,
        peer: Option<&str>,
        pin: Option<&str>,
        tag: &str,
    ) -> PathBuf {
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
        for (k, v) in &self.extra_env {
            cmd.env(k, v);
        }
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn vidid-genesis (mode {mode}, tag {tag}): {e}"));
        self.node = Some(NodeProc { child });
        stdout_path
    }

    /// Hard kill: std Child::kill on Windows is TerminateProcess — the
    /// kill -9 class. No grace, no cleanup, exactly the drill's premise.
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

/// Process must still be running AND the rpc loop must still answer status.
fn assert_alive(kid: &mut Kid, addr: &str, phase: &str) {
    let still_running = match kid.node.as_mut().map(|n| n.child.try_wait()) {
        Some(Ok(status)) => status.is_none(),
        Some(Err(e)) => panic!("assert_alive: try_wait: {e}"),
        None => panic!("assert_alive: node not spawned"),
    };
    assert!(still_running, "the node process DIED during [{phase}]");
    let v = rpc_raw(addr, r#"{"status":null}"#);
    assert!(
        v.get("status").is_some(),
        "the node rpc stopped answering status during [{phase}]: {v}"
    );
}

// ---------------- rpc helpers ----------------

/// One JSON-line rpc call: connect, write one line, read one line back.
fn rpc_raw(addr: &str, request: &str) -> Value {
    // TLS-only rpc face (mainnet identity): pinned TLS 1.3 dial through the
    // registered data dir. TLS has no half-close — no shutdown(Write) and no
    // drain-to-EOF dance; the node closes when the stream drops.
    //
    // Read budget: a hit's answer serializes behind its own block broadcast,
    // and on the TLS gossip plane the node's session reader holds the shared
    // session mutex across its blocking read (GOSSIP_IDLE_TIMEOUT = 60s), so
    // a fan write to a fully silent TLS peer waits behind that window (the
    // FAN_WRITE_TIMEOUT cap bounds socket stalls, not this mutex wait). The
    // drill's worst case — the chaos proxy's peer sends nothing for the whole
    // degraded act — therefore needs the 60s idle window + the 10s fan write
    // + margin, not the plaintext-era 30s.
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc: {e}"));
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(90)))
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

/// Block until the address stops accepting TLS connections (fc6 same-port
/// respawn contract: the OS must have released the port before the rebind).
/// The probe is a pinned TLS dial, not a bare TcpStream::connect: on the
/// TLS-only mainnet identity a plaintext connect SUCCEEDS at the TCP level
/// against a live listener, so only the handshake outcome says "serving".
fn wait_port_closed(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if common::node_tls::dial(addr).is_err() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("{addr} still accepting 10s after the child was killed");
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

/// Poll until the node's tip reaches `want_h`; returns the tip hash.
fn wait_tip(addr: &str, want_h: u64, cap_secs: u64, label: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        let (h, hash) = tip_of(addr);
        if h >= want_h {
            return hash;
        }
        if Instant::now() >= deadline {
            panic!("{label}: tip stuck at {h}, wanted {want_h} within {cap_secs}s");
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

/// Poll a log file until it contains `needle`; returns the full content.
fn wait_file_contains(path: &Path, needle: &str, cap_secs: u64) -> String {
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    loop {
        if let Ok(content) = std::fs::read_to_string(path) {
            if content.contains(needle) {
                return content;
            }
        }
        if Instant::now() >= deadline {
            let content = std::fs::read_to_string(path).unwrap_or_default();
            panic!(
                "file {} did not contain {needle:?} within {cap_secs}s; content:\n{content}",
                path.display()
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

// ---------------- dirs / hex ----------------

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn fresh_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, AtomicOrdering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "chaosf4-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create temp dir: {e}"));
    dir
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = hex_to_bytes(s).unwrap_or_else(|e| panic!("bad hex32 {s}: {e}"));
    <[u8; 32]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("hex32 not 32B: {s}"))
}

fn hex33_miner(s: &str) -> [u8; 33] {
    let b = hex_to_bytes(s).unwrap_or_else(|e| panic!("bad miner hex: {e}"));
    <[u8; 33]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("miner not 33B"))
}

/// sha256[:16] of a node's tls-cert.der — the value a `--pin` consumer pins
/// (the mainnet identity boots the gossip plane TLS-only and a node refuses
/// to dial an unpinned peer, fail-closed).
fn peer_pin_of(dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    let cert = std::fs::read(dir.join("tls-cert.der")).expect("peer tls-cert.der");
    format!("vidi-peer={}", format!("{:x}", Sha256::digest(&cert))[..16].to_string())
}

/// The drill's miner identity: one synthetic ordering-point address (no keys
/// needed — coinbase lands in escrow and stays there without a seal).
fn drill_miner_hex() -> String {
    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    for b in miner.iter_mut().skip(1) {
        *b = 0xB9;
    }
    to_hex(&miner)
}

// ---------------- deterministic mining (template -> assemble -> hit) ----------------

fn template_call(addr: &str, miner_hex: &str) -> Value {
    rpc_raw(addr, &format!(r#"{{"template":{{"miner":"{miner_hex}"}}}}"#))
        .get("template")
        .cloned()
        .unwrap_or_else(|| panic!("template response missing template object"))
}

/// Assemble one empty-body block the way a miner would from the template
/// (honest envelope binding, accepted under TN_TEST_SKIP_GPU=1), with the
/// caller's ts — deterministic chains use ts = prev_ts + 1 from 0.
fn assemble_from_template(tpl: &Value, ts: u64) -> String {
    let height = tpl
        .get("height")
        .and_then(Value::as_u64)
        .expect("template height");
    let prev = hex32(
        tpl.get("prev")
            .and_then(Value::as_str)
            .expect("template prev"),
    );
    let bits = u64_field(tpl, "bits", "template") as u8;
    let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    let base_fee = tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0);
    let fee_burned = tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0);
    let miner = hex33_miner(
        tpl.get("miner")
            .and_then(Value::as_str)
            .expect("template miner echo"),
    );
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
    to_hex(&encode_block_v03(&block).expect("encode block"))
}

/// One honest mine at `height`: template pinned to the tip, ts = prev_ts + 1
/// (deterministic), face accepted through the hit verb. Returns the accepted
/// hash; the checkpoint root (present exactly at h % 50 == 0) is returned too.
fn mine_one(
    addr: &str,
    miner_hex: &str,
    height: u64,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
) -> ([u8; 32], Option<[u8; 32]>) {
    let tpl = template_call(addr, miner_hex);
    assert_eq!(
        tpl.get("height").and_then(Value::as_u64),
        Some(height),
        "template height must be tip+1 at h={height}"
    );
    assert_eq!(
        tpl.get("prev").and_then(Value::as_str),
        Some(to_hex(prev).as_str()),
        "template prev must be the tip hash at h={height}"
    );
    let root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    if height.is_multiple_of(50) {
        assert!(
            root.is_some(),
            "h={height} is a checkpoint: template must carry the state root"
        );
    } else {
        assert!(
            root.is_none(),
            "h={height} is no checkpoint: template root must be null"
        );
    }
    let ts = *prev_ts + 1;
    let face = assemble_from_template(&tpl, ts);
    let hit = rpc_raw(addr, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(true),
        "h={height} must be accepted (response: {hit})"
    );
    let hash = hex32(
        hit.pointer("/hitr/hash")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("h={height}: hitr missing hash")),
    );
    *prev = hash;
    *prev_ts = ts;
    (hash, root)
}

/// Mine heights from..=to; returns every accepted hash in order (index
/// h-from). The caller keeps the full map when it needs prev-linkage checks.
fn mine_to(
    addr: &str,
    miner_hex: &str,
    from: u64,
    to: u64,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    for h in from..=to {
        let (hash, _) = mine_one(addr, miner_hex, h, prev, prev_ts);
        out.push(hash);
    }
    out
}

// ---------------- wire helpers ----------------
// The frame helpers are generic over Read/Write so the SAME code drives a
// plaintext peer socket and the node's pinned TLS gossip link
// (`common::node_tls::Link`): on the TLS-only mainnet identity every gossip
// session is a TLS 1.3 stream whose Read/Write faces behave like a socket's.

/// Socket-level read timeout on either link type (a rustls session exposes
/// its socket as `sock`; a plain TcpStream IS the socket).
trait LinkTimeout {
    fn set_link_read_timeout(&self, d: Duration);
}

impl LinkTimeout for TcpStream {
    fn set_link_read_timeout(&self, d: Duration) {
        self.set_read_timeout(Some(d))
            .expect("set read timeout");
    }
}

impl LinkTimeout for common::node_tls::Link {
    fn set_link_read_timeout(&self, d: Duration) {
        self.sock
            .set_read_timeout(Some(d))
            .expect("set read timeout");
    }
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn varint(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    put_varint(&mut out, v);
    out
}

fn take_varint_at(buf: &[u8], pos: &mut usize) -> u64 {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf
            .get(*pos)
            .unwrap_or_else(|| panic!("varint overruns payload {buf:?}"));
        *pos += 1;
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return v;
        }
        shift += 7;
    }
}

fn read_exact_n<S: Read>(stream: &mut S, n: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

/// Read one full framed message ([u32 LE len][ver][mtype][payload]).
fn read_frame<S: Read>(stream: &mut S) -> std::io::Result<(u8, Vec<u8>)> {
    let hdr = read_exact_n(stream, 4)?;
    let len = u32::from_le_bytes(hdr.as_slice().try_into().expect("4-byte length")) as usize;
    let rest = read_exact_n(stream, len)?;
    let mut buf = hdr;
    buf.extend_from_slice(&rest);
    let (_ver, mtype, payload) = unframe(&buf).expect("unframe a frame we just framed");
    Ok((mtype, payload.to_vec()))
}

fn read_frame_expect<S: Read + LinkTimeout>(
    stream: &mut S,
    secs: u64,
    what: &str,
) -> (u8, Vec<u8>) {
    stream.set_link_read_timeout(Duration::from_secs(secs));
    match read_frame(stream) {
        Ok(f) => f,
        Err(e) => panic!("{what}: expected a frame within {secs}s, got io error: {e}"),
    }
}

fn write_frame<S: Write>(sock: &mut S, mtype: u8, payload: &[u8]) {
    sock.write_all(&frame(mtype, payload))
        .unwrap_or_else(|e| panic!("write frame mtype={mtype}: {e}"));
}

/// Read the link until the node drops the connection; panic if it is STILL
/// open after cap_secs (used where the node must have dropped a connection).
/// Over TLS an abrupt drop (no close_notify) surfaces as a read ERROR, not
/// Ok(0) — both are the dropped verdict; only a read timeout (the link is
/// still alive) keeps the loop running.
fn wait_eof<S: Read + LinkTimeout>(mut stream: S, what: &str, cap_secs: u64) {
    stream.set_link_read_timeout(Duration::from_millis(300));
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    let mut sink = [0u8; 4096];
    loop {
        match stream.read(&mut sink) {
            Ok(0) => return, // clean TLS close: the node dropped the connection
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {}
            Err(_) => return, // abrupt TCP close under TLS: UnexpectedEof class
        }
        if Instant::now() >= deadline {
            panic!("{what}: connection was NOT dropped within {cap_secs}s");
        }
    }
}

/// BLKS payload parser: varint(count) then varint(len) || face per block.
/// Every face must decode; the payload must have no trailing bytes.
fn parse_blks(payload: &[u8], what: &str) -> Vec<BlockV03> {
    let mut pos = 0usize;
    let count = take_varint_at(payload, &mut pos);
    let mut out = Vec::new();
    for i in 0..count {
        let len = take_varint_at(payload, &mut pos) as usize;
        let end = pos + len;
        assert!(
            end <= payload.len(),
            "{what}: BLKS block {i} length {len} overruns the payload"
        );
        let face = &payload[pos..end];
        pos = end;
        out.push(
            decode_block_v03(face)
                .unwrap_or_else(|e| panic!("{what}: BLKS block {i} face decode: {e}")),
        );
    }
    assert_eq!(
        pos,
        payload.len(),
        "{what}: BLKS payload must be fully consumed"
    );
    out
}

/// Connect to the ordering gossip port through the pinned TLS face and
/// complete the hello handshake (the node speaks first on inbound
/// connections). Returns the live session link (TLS-only mainnet gossip).
fn dial_ordering(gossip_addr: &str) -> common::node_tls::Link {
    let mut sock = common::node_tls::dial(gossip_addr)
        .unwrap_or_else(|e| panic!("dial gossip (pinned TLS): {e}"));
    sock.set_link_read_timeout(Duration::from_secs(10));
    let (mtype, payload) = read_frame_expect(&mut sock, 10, "node Hello");
    assert_eq!(mtype, MSG_HELLO, "first gossip frame from the node must be Hello");
    let (cid, ver, _role) =
        hello_decode(&payload).unwrap_or_else(|e| panic!("node hello payload: {e}"));
    assert_eq!(cid, CHAIN_ID_TESTNET, "node hello chain_id");
    assert_eq!(ver, PROTOCOL_VERSION, "node hello wire version");
    write_frame(
        &mut sock,
        MSG_HELLO,
        &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER),
    );
    sock
}

// ---------------- the chaos proxy (drill 1) ----------------

/// Shared state of the in-test TCP proxy. The proxy is a pair of pump threads
/// (peer->node and node->peer) that forward WHOLE frames (4-byte length
/// prefix + body) so delay / drop / swap act on protocol frames, not random
/// byte slices. The node and the peer are both unaware: the peer dials the
/// proxy's port, the proxy dials the ordering's gossip port.
struct ProxyShared {
    /// When set, every forwarded frame (both directions) eats PROXY_DELAY.
    chaos_on: AtomicBool,
    /// When set, the NEXT peer->node frame is held and the one after it goes
    /// first (app-level reorder). One shot; re-armed by the test.
    swap_armed: AtomicBool,
    /// When set, the NEXT node->peer MSG_BLOCK is silently dropped. One shot.
    drop_next_block: AtomicBool,
    /// Human-readable event log (fwd/drop/swap/eof), asserted by the test.
    events: Mutex<Vec<String>>,
    /// Upstream (ordering gossip) address to dial on peer connect.
    upstream: Mutex<Option<String>>,
    /// Set by `proxy_pump_peer_to_node` while waiting to lock the shared TLS
    /// session mutex so `proxy_pump_node_to_peer` yields instead of lock-barging
    /// on non-fair Linux futexes.
    writer_waiting: AtomicBool,
}

impl ProxyShared {
    fn new() -> Arc<ProxyShared> {
        Arc::new(ProxyShared {
            chaos_on: AtomicBool::new(true),
            swap_armed: AtomicBool::new(false),
            drop_next_block: AtomicBool::new(false),
            events: Mutex::new(Vec::new()),
            upstream: Mutex::new(None),
            writer_waiting: AtomicBool::new(false),
        })
    }

    fn log(&self, e: String) {
        self.events.lock().expect("proxy events").push(e);
    }

    fn events_snapshot(&self) -> Vec<String> {
        self.events.lock().expect("proxy events").clone()
    }
}

/// Read `len` payload bytes after the 4-byte length prefix, forwarding the
/// raw frame bytes verbatim. Frames are read with a generous timeout: this is
/// a test-side forwarder whose endpoints are the test and the node. The peer
/// leg legitimately goes quiet for the whole of chaos act A — the h=4 hit
/// answer serializes behind the block broadcast, and on the TLS gossip plane
/// that fan write waits behind the node's 60s session-reader window (see the
/// rpc_raw note) — so the timeout must cover that worst case, not the
/// plaintext-era 30s.
fn proxy_read_frame(r: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let hdr = read_exact_n(r, 4)?;
    let len = u32::from_le_bytes(hdr.as_slice().try_into().expect("4-byte length")) as usize;
    if !(2..=MAX_FRAME).contains(&len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "proxy: frame length out of range",
        ));
    }
    let rest = read_exact_n(r, len)?;
    let mut buf = hdr;
    buf.extend_from_slice(&rest);
    let (_ver, mtype, _payload) = unframe(&buf).expect("proxy: unframe");
    Ok((mtype, buf)) // the FULL raw frame bytes, verbatim-forwarded
}

/// Pull one complete raw frame off the head of an accumulated byte buffer
/// (None while the buffer holds only a partial frame). Errors on an
/// out-of-range length prefix, exactly like the blocking reader above.
fn proxy_try_take_frame(buf: &mut Vec<u8>) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_le_bytes(buf[..4].try_into().expect("4-byte length")) as usize;
    if !(2..=MAX_FRAME).contains(&len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "proxy: frame length out of range",
        ));
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let raw: Vec<u8> = buf.drain(..4 + len).collect();
    let (_ver, mtype, _payload) = unframe(&raw).expect("proxy: unframe");
    Ok(Some((mtype, raw)))
}

/// One direction of the proxy over the TLS-only upstream. `node_to_peer`
/// selects which leg owns which one-shot chaos rule (drop lives on the
/// node->peer leg, swap on the peer->node leg); the delay applies to both
/// while chaos is on. The upstream is the node's pinned TLS gossip link
/// shared through an Arc<Mutex> (a rustls session cannot be try_clone'd);
/// the reader polls with a short socket timeout so it never holds the
/// session mutex long enough to starve the writer.
fn proxy_pump_node_to_peer(
    tls: Arc<Mutex<common::node_tls::Link>>,
    mut to_peer: TcpStream,
    sh: Arc<ProxyShared>,
) {
    let dir = "n2p";
    {
        let g = tls.lock().unwrap_or_else(|p| p.into_inner());
        let _ = g.sock.set_read_timeout(Some(Duration::from_millis(300)));
    }
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        while sh.writer_waiting.load(AtomicOrdering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        {
            let mut g = tls.lock().unwrap_or_else(|p| p.into_inner());
            match g.read(&mut tmp) {
                Ok(0) => {
                    sh.log(format!("eof {dir}"));
                    return;
                }
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {}
                Err(_) => {
                    sh.log(format!("eof {dir}"));
                    return;
                }
            }
        }
        // forward every whole frame the buffer now holds
        loop {
            let (mtype, raw) = match proxy_try_take_frame(&mut buf) {
                Ok(Some(x)) => x,
                Ok(None) => break,
                Err(_) => {
                    sh.log(format!("eof {dir}"));
                    return;
                }
            };
            if sh.chaos_on.load(AtomicOrdering::SeqCst) {
                std::thread::sleep(PROXY_DELAY);
            }
            // one-shot drop: the next block broadcast vanishes (node->peer only)
            if mtype == MSG_BLOCK && sh.drop_next_block.swap(false, AtomicOrdering::SeqCst) {
                sh.log("drop BLOCK".to_string());
                continue;
            }
            if to_peer.write_all(&raw).and_then(|_| to_peer.flush()).is_err() {
                sh.log(format!("eof {dir} write"));
                return;
            }
            sh.log(format!("fwd {dir} mtype{mtype}"));
        }
    }
}

/// The peer->node leg: whole-frame reads off the plain peer socket, the
/// one-shot swap rule, and TLS writes into the upstream session (the lock is
/// held only for the duration of each frame write).
fn proxy_pump_peer_to_node(
    mut from_peer: TcpStream,
    tls: Arc<Mutex<common::node_tls::Link>>,
    sh: Arc<ProxyShared>,
) {
    let dir = "p2n";
    // 90s, not 30s: act A's hit answer rides the node's TLS fan serialization
    // (up to the 60s session-reader window + 10s fan write) and the peer leg
    // sends nothing during it — a 30s timeout here kills the peer->node pump
    // mid-drill and strands act B's GET+TIP in the socket buffer.
    let _ = from_peer.set_read_timeout(Some(Duration::from_secs(90)));
    loop {
        let (mtype, raw) = match proxy_read_frame(&mut from_peer) {
            Ok(x) => x,
            Err(_) => {
                sh.log(format!("eof {dir}"));
                return;
            }
        };
        if sh.chaos_on.load(AtomicOrdering::SeqCst) {
            std::thread::sleep(PROXY_DELAY);
        }
        // one-shot swap: hold this frame, forward the next one first
        // (peer->node only; the test drives both frames back-to-back so the
        // second read cannot stall)
        if sh.swap_armed.swap(false, AtomicOrdering::SeqCst) {
            let (mtype2, raw2) = match proxy_read_frame(&mut from_peer) {
                Ok(x) => x,
                Err(_) => {
                    sh.log(format!("eof {dir} mid-swap"));
                    return;
                }
            };
            if sh.chaos_on.load(AtomicOrdering::SeqCst) {
                std::thread::sleep(PROXY_DELAY);
            }
            sh.writer_waiting.store(true, AtomicOrdering::SeqCst);
            let write_ok = {
                let mut g = tls.lock().unwrap_or_else(|p| p.into_inner());
                g.write_all(&raw2)
                    .and_then(|_| g.flush())
                    .and_then(|_| g.write_all(&raw))
                    .and_then(|_| g.flush())
                    .is_ok()
            };
            sh.writer_waiting.store(false, AtomicOrdering::SeqCst);
            if !write_ok {
                sh.log(format!("eof {dir} swap-write"));
                return;
            }
            sh.log(format!("swap mtype{mtype2} before mtype{mtype}"));
            continue;
        }
        sh.writer_waiting.store(true, AtomicOrdering::SeqCst);
        let write_ok = {
            let mut g = tls.lock().unwrap_or_else(|p| p.into_inner());
            g.write_all(&raw).and_then(|_| g.flush()).is_ok()
        };
        sh.writer_waiting.store(false, AtomicOrdering::SeqCst);
        if !write_ok {
            sh.log(format!("eof {dir} write"));
            return;
        }
        sh.log(format!("fwd {dir} mtype{mtype}"));
    }
}

/// Bind the proxy listener on a reserved port, dial the ordering's gossip
/// through the pinned TLS face (the node's gossip plane is TLS-only on the
/// mainnet identity), and pump both directions until either side dies. The
/// held reservation drops on THIS line before the bind (the fc6-accepted
/// microsecond-window shape). The returned guard owns the listener thread's
/// lifetime; dropping it closes the sockets (the pumps observe EOF and log
/// it). The test-side peer leg stays plaintext: the proxy is the TLS
/// endpoint, the peer talks plain TCP to it.
fn spawn_chaos_proxy(port_r: common::ReservedPort, upstream: String) -> (String, Arc<ProxyShared>) {
    let port = port_r.port();
    drop(port_r);
    let listener =
        TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| panic!("proxy bind {port}: {e}"));
    let addr = format!("127.0.0.1:{port}");
    let sh = ProxyShared::new();
    *sh.upstream.lock().expect("upstream") = Some(upstream.clone());
    let sh_t = sh.clone();
    std::thread::spawn(move || {
        // exactly one peer session is expected; further dials are accepted
        // and immediately dropped so the backlog never wedges
        let (sock, _) = match listener.accept() {
            Ok(x) => x,
            Err(_) => return,
        };
        let sh = sh_t;
        // dial the upstream through the pinned TLS face (retry: the ordering
        // binds gossip early, but do not race a still-starting node)
        let deadline = Instant::now() + Duration::from_secs(10);
        let up = loop {
            match common::node_tls::dial(&upstream) {
                Ok(s) => break Arc::new(Mutex::new(s)),
                Err(e) => {
                    if Instant::now() >= deadline {
                        sh.log(format!("proxy upstream dial failed: {e}"));
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        };
        let peer2 = match sock.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        };
        sh.log("proxy session up".to_string());
        let sh_a = sh.clone();
        let sh_b = sh.clone();
        let up_a = Arc::clone(&up);
        let up_b = Arc::clone(&up);
        let t1 = std::thread::spawn(move || proxy_pump_peer_to_node(sock, up_a, sh_a)); // peer -> node
        let t2 = std::thread::spawn(move || proxy_pump_node_to_peer(up_b, peer2, sh_b)); // node -> peer
        let _ = t1.join();
        let _ = t2.join();
        sh.log("proxy session down".to_string());
    });
    (addr, sh)
}

// ===========================================================================
// Drill 1: the chaos proxy — a degraded gossip peer never drags the ordering
// ===========================================================================

#[test]
fn chaos_slow_peer_proxy_never_drags_the_ordering() {
    let _lock = common::FleetLock::acquire("chaos_slow_peer_proxy_never_drags_the_ordering");
    let miner_hex = drill_miner_hex();
    let dir = fresh_dir("proxy");

    // the ordering rides `:0` on both ports and BOTH
    // addresses are learned off its own listening lines — the proxy dials
    // the learned gossip, the test drives the learned rpc. the PROXY's own
    // reserve->drop->bind is an in-process fake endpoint (no spawn window)
    // and stays as is — its direct-bind cleanup is 2b-ii, per dispatch.
    let guard_proxy = common::reserve_port();

    // ordering up first: the proxy dials its gossip port when the peer dials
    let mut kid = Kid::new();
    // the chaos proxy delays every frame by design; raise the ordering's
    // handshake deadline so a loaded build box (thread starvation between
    // our Hello and the proxy's forwarding pass) cannot trip the 10s
    // fail-closed disconnect and masquerade as a slow peer. The node's
    // shipped default stays 10s — this fixture widens only its own window.
    kid.env("TN_HANDSHAKE_TIMEOUT_SECS", "60");
    let stdout1 = kid.spawn("ordering", &dir, "127.0.0.1:0", Some("127.0.0.1:0"), None, None, "ord");
    let rpc = common::wait_listening_port(&stdout1, "node rpc listening on ", &dir.join("ord-stderr.log"));
    let gossip = common::wait_listening_port(&stdout1, "gossip listening on ", &dir.join("ord-stderr.log"));
    // TLS-only faces: pin the ordering's data dir under both learned ports
    // (rpc is dialed throughout; the proxy dials the learned gossip)
    common::node_tls::register(&dir, &[&rpc, &gossip]);
    let anchor = genesis_anchor().expect("genesis anchor");
    assert_eq!(
        tip_of(&rpc),
        (0, to_hex(&anchor)),
        "fresh ordering must sit at the genesis anchor"
    );

    // a stable chain below the chaos window: h=1..=3
    let mut prev = anchor;
    let mut prev_ts = 0u64;
    let chain = mine_to(&rpc, &miner_hex, 1, 3, &mut prev, &mut prev_ts);
    assert_eq!(tip_of(&rpc).0, 3);

    // the peer dials the PROXY; the proxy dials the ordering. Chaos is ON
    // from the first frame (the handshake itself rides delayed forwarding).
    let (proxy_addr, proxy) = spawn_chaos_proxy(guard_proxy, gossip.clone());
    let mut peer = TcpStream::connect(&proxy_addr).unwrap_or_else(|e| panic!("dial proxy: {e}"));
    peer.set_read_timeout(Some(Duration::from_secs(30)))
        .expect("peer read timeout");
    let (mtype, payload) = read_frame_expect(&mut peer, 30, "node Hello through the proxy");
    assert_eq!(mtype, MSG_HELLO, "the node's Hello must arrive through the proxy");
    let (cid, ver, role) =
        hello_decode(&payload).expect("node hello payload through the proxy");
    assert_eq!(cid, CHAIN_ID_TESTNET);
    assert_eq!(ver, PROTOCOL_VERSION);
    assert_eq!(role, ROLE_ORDERING);
    write_frame(
        &mut peer,
        MSG_HELLO,
        &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER),
    );
    // give the proxy a moment to log the session
    std::thread::sleep(Duration::from_millis(600));
    assert!(
        proxy
            .events_snapshot()
            .iter()
            .any(|e| e == "proxy session up"),
        "the proxy session must be up: {:?}",
        proxy.events_snapshot()
    );
    // The hello crosses a delayed TLS proxy: wait until the ORDERING has
    // actually finished the gossip handshake (its log line) before mining —
    // a fan slot registered after act A would make the broadcast legitimately
    // fanless and the drill vacuously green.
    let reg_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let log = std::fs::read_to_string(&stdout1).unwrap_or_default();
        if log.contains("gossip: peer") {
            break;
        }
        assert!(
            Instant::now() < reg_deadline,
            "ordering never completed the gossip handshake: {:?}",
            proxy.events_snapshot()
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // ---- chaos act A: mine h=4; its broadcast PUSH is dropped by the proxy.
    // The ordering must accept the block and answer RPC normally — a peer
    // hanging mid-gossip never slows the authority.
    proxy.drop_next_block.store(true, AtomicOrdering::SeqCst);
    let (h4, _) = mine_one(&rpc, &miner_hex, 4, &mut prev, &mut prev_ts);
    assert_eq!(tip_of(&rpc), (4, to_hex(&h4)), "ordering mined h=4 while the peer link degraded");
    assert_alive(&mut kid, &rpc, "chaos act A (dropped broadcast)");
    // nothing was pushed through to the peer: no BLOCK frame within the window
    {
        peer.set_read_timeout(Some(SILENT_WINDOW)).ok();
        let deadline = Instant::now() + SILENT_WINDOW;
        let mut saw_block = false;
        while Instant::now() < deadline {
            match read_frame(&mut peer) {
                Ok((m, _)) if m == MSG_BLOCK => {
                    saw_block = true;
                    break;
                }
                Ok(_) => {}
                Err(_) => {} // quiet timeout
            }
        }
        peer.set_read_timeout(Some(Duration::from_secs(30))).ok();
        assert!(
            !saw_block,
            "the dropped broadcast must NOT have reached the peer"
        );
    }
    assert!(
        proxy.events_snapshot().iter().any(|e| e == "drop BLOCK"),
        "the proxy must record the one-shot drop: {:?}",
        proxy.events_snapshot()
    );

    // ---- chaos act B: app-level reorder. The peer pipelines GET(1) + TIP;
    // the proxy swaps them, so the node answers TIP first. Both answers must
    // land and the session must stay healthy under reordered requests.
    proxy.swap_armed.store(true, AtomicOrdering::SeqCst);
    write_frame(&mut peer, MSG_GET, &varint(1));
    write_frame(&mut peer, MSG_TIP, &[]);
    let (m1, p1) = read_frame_expect(&mut peer, 30, "first swapped answer");
    let (m2, p2) = read_frame_expect(&mut peer, 30, "second swapped answer");
    assert!(
        proxy
            .events_snapshot()
            .iter()
            .any(|e| e.starts_with("swap ")),
        "the proxy must record the swap: {:?}",
        proxy.events_snapshot()
    );
    // TIP jumped the queue: it must arrive first, the BLKS answer second
    assert_eq!(m1, MSG_TIP, "the reordered TIP answer must arrive first");
    assert_eq!(m2, MSG_BLKS, "the GET answer must follow");
    // the jumped-queue TIP must still be the honest tip (height 4, the
    // dropped-broadcast block's hash)
    assert_eq!(p1.first().copied(), Some(4), "TIP answer height byte: {p1:?}");
    assert_eq!(p1.len(), 33, "TIP answer is varint(height) || hash(32B)");
    assert_eq!(&p1[1..], &h4, "TIP answer hash must be the h=4 block hash");
    {
        let blocks = parse_blks(&p2, "swapped GET(1) answer");
        assert_eq!(blocks.len(), 4, "GET(1) at tip 4 must answer blocks 1..=4");
        let want = [&chain[0], &chain[1], &chain[2], &h4];
        for (i, b) in blocks.iter().enumerate() {
            assert_eq!(
                block_hash_v03(b).expect("swapped batch hash"),
                *want[i],
                "swapped GET answer block {} must be the recorded chain block",
                i + 1
            );
        }
    }
    // the reorder must not have poisoned the ordering: alive and still mining
    assert_alive(&mut kid, &rpc, "chaos act B (reordered requests)");

    // ---- chaos act C: mine h=5; its broadcast is only DELAYED (chaos still
    // on) and must reach the peer intact.
    let (h5, _) = mine_one(&rpc, &miner_hex, 5, &mut prev, &mut prev_ts);
    let (mtype, payload) = read_frame_expect(&mut peer, 30, "delayed h=5 broadcast");
    assert_eq!(mtype, MSG_BLOCK, "the delayed broadcast must be the h=5 block");
    let pushed = decode_block_v03(
        &payload,
    )
    .unwrap_or_else(|e| panic!("delayed broadcast face decode: {e}"));
    assert_eq!(
        block_hash_v03(&pushed).expect("pushed hash"),
        h5,
        "the delayed push must be byte-honest (the exact h=5 block)"
    );
    assert_alive(&mut kid, &rpc, "chaos act C (delayed broadcast)");

    // ---- recovery: chaos OFF; the peer PULLS the blocks the drop ate and
    // must land byte-exact on the ordering chain (no fork, no hole).
    proxy.chaos_on.store(false, AtomicOrdering::SeqCst);
    write_frame(&mut peer, MSG_GET, &varint(2));
    let (mtype, payload) = read_frame_expect(&mut peer, 30, "recovery GET(2) answer");
    assert_eq!(mtype, MSG_BLKS);
    {
        let blocks = parse_blks(&payload, "recovery GET(2) answer");
        assert_eq!(blocks.len(), 4, "GET(2) at tip 5 must answer blocks 2..=5");
        let want = [&chain[1], &chain[2], &h4, &h5];
        let mut prev_hash = chain[0];
        for (i, b) in blocks.iter().enumerate() {
            assert_eq!(
                block_hash_v03(b).expect("recovery batch hash"),
                *want[i],
                "recovery block {} must be the recorded chain block",
                i + 2
            );
            assert_eq!(
                b.header.prev, prev_hash,
                "recovery block {} must chain onto its predecessor (no fork)",
                i + 2
            );
            prev_hash = *want[i];
        }
    }
    // the ordering's own surface: tip 5, hash exact, pool empty, alive —
    // the invariant "the honest node never degraded" holds end to end.
    assert_eq!(tip_of(&rpc), (5, to_hex(&h5)));
    assert_alive(&mut kid, &rpc, "after recovery");
    // no session died inside the proxy: both pumps still forwarded
    let events = proxy.events_snapshot();
    assert!(
        !events.iter().any(|e| e.starts_with("eof")),
        "the proxied session must have stayed alive the whole drill: {events:?}"
    );
    assert!(
        events.iter().any(|e| e == "fwd n2p mtype8"),
        "the recovery BLKS must have crossed the proxy: {events:?}"
    );

    // static 70/30/0 identity over the mined window (red-line 1 face)
    let sum_reward: u64 = (1..=5u64).map(reward_at).sum();
    let sum_miner: u64 = (1..=5u64).map(|h| coinbase_for(h).0).sum();
    let sum_stake: u64 = (1..=5u64).map(|h| coinbase_for(h).1).sum();
    assert_eq!(
        sum_miner + sum_stake,
        sum_reward,
        "every minted atom is 70/30 split with no developer slice"
    );

    kid.kill();
    let _ = std::fs::remove_dir_all(&dir);
}

// ===========================================================================
// Drill 2: follower hard kill (TerminateProcess) -> same-dir restart ->
// exact ledger replay -> gossip catch-up -> cross-process checkpoint equality
// ===========================================================================

#[test]
fn chaos_follower_hard_kill_restart_replays_and_catches_up() {
    let _lock = common::FleetLock::acquire("chaos_follower_hard_kill_restart_replays_and_catches_up");
    let miner_hex = drill_miner_hex();
    let dir_ord = fresh_dir("ord");
    let dir_fol = fresh_dir("fol");

    // the ordering rides `:0` on both ports and BOTH
    // addresses are learned off its own listening lines — the follower's
    // --peer points at the learned gossip_a.
    let mut ord = Kid::new();
    let stdout_a =
        ord.spawn("ordering", &dir_ord, "127.0.0.1:0", Some("127.0.0.1:0"), None, None, "ord");
    let rpc_a =
        common::wait_listening_port(&stdout_a, "node rpc listening on ", &dir_ord.join("ord-stderr.log"));
    let gossip_a =
        common::wait_listening_port(&stdout_a, "gossip listening on ", &dir_ord.join("ord-stderr.log"));
    // TLS-only faces: pin the ordering's data dir under both learned ports
    // (rpc is dialed throughout; gossip is the follower's --peer target)
    common::node_tls::register(&dir_ord, &[&rpc_a, &gossip_a]);

    // the follower joins via --peer BEFORE any block exists, so the very
    // first block already exercises the gossip push path.
    // the follower's rpc rides `:0` and is learned. --pin carries the
    // ordering's cert fingerprint: the TLS-only mainnet gossip refuses
    // unpinned outbound dials (fail-closed).
    let mut fol = Kid::new();
    let stdout_f =
        fol.spawn("follower", &dir_fol, "127.0.0.1:0", None, Some(&gossip_a), Some(&peer_pin_of(&dir_ord)), "fol-1");
    let rpc_f =
        common::wait_listening_port(&stdout_f, "node rpc listening on ", &dir_fol.join("fol-1-stderr.log"));
    common::node_tls::register(&dir_fol, &[&rpc_f]);

    let anchor = genesis_anchor().expect("genesis anchor");
    let mut prev = anchor;
    let mut prev_ts = 0u64;
    let mut hashes: std::collections::BTreeMap<u64, [u8; 32]> = std::collections::BTreeMap::new();
    let first8 = mine_to(&rpc_a, &miner_hex, 1, 8, &mut prev, &mut prev_ts);
    for (i, h) in first8.iter().enumerate() {
        hashes.insert((i + 1) as u64, *h);
    }
    // the follower followed the live pushes to h=8, byte-exact
    let fol_hash8 = wait_tip(&rpc_f, 8, 60, "follower follows to h=8");
    assert_eq!(
        fol_hash8,
        tip_of(&rpc_a).1,
        "follower must sit on the ordering tip at h=8 (chain not forked)"
    );

    // ---- the hard kill (TerminateProcess: the kill -9 class, no cleanup) ----
    fol.kill();
    wait_port_closed(&rpc_f);
    println!("chaos-restart: follower hard-killed at h=8");

    // ---- the gap grows over the corpse: 9..=12 mine with NO follower up ----
    let tail = mine_to(&rpc_a, &miner_hex, 9, 12, &mut prev, &mut prev_ts);
    for (i, h) in tail.iter().enumerate() {
        hashes.insert((9 + i) as u64, *h);
    }
    assert_eq!(tip_of(&rpc_a).0, 12);

    // ---- respawn on the SAME data dir + SAME rpc address ----
    // SAME-PORT restart (the fc8 class) — the
    // later tip/parity assertions keep using rpc_f, so the respawn rebinds
    // the LEARNED address explicitly (--peer stays the ordering's learned
    // gossip); the listening-line learn doubles as the readiness gate and is
    // pinned to equal it.
    let fol_out2 = fol.spawn("follower", &dir_fol, &rpc_f, None, Some(&gossip_a), Some(&peer_pin_of(&dir_ord)), "fol-restart");
    let rpc_f2 =
        common::wait_listening_port(&fol_out2, "node rpc listening on ", &dir_fol.join("fol-restart-stderr.log"));
    assert_eq!(
        rpc_f2, rpc_f,
        "the same-port restart must rebind the learned rpc address"
    );
    // same port, same data dir: registration and pinned cert carry over
    common::node_tls::register(&dir_fol, &[&rpc_f]);
    // the ledger replay pin: exactly the committed prefix (8 blocks, tip 8)
    // — nothing applied twice, nothing lost, no tail quarantine (the kill
    // landed at rest, between commits)
    let replay_text = wait_file_contains(&fol_out2, "genesis ledger replay:", 15);
    let replay_line = replay_text
        .lines()
        .find(|l| l.contains("genesis ledger replay:"))
        .expect("replay line present");
    assert!(
        replay_line.contains("8 blocks ok (tip=8)"),
        "the restart must replay exactly the pre-kill prefix: {replay_line}"
    );
    let restart_log = std::fs::read_to_string(&fol_out2).unwrap_or_default();
    assert!(
        !restart_log.contains("LEDGER TAIL QUARANTINE"),
        "a clean at-rest kill must not quarantine anything: {restart_log}"
    );
    // tip continuity: the replay-line pin above IS the deterministic
    // pre-kill-state assertion (the node logged its replayed tip=8 before any
    // gossip could land). The direct tip probe races with the connector's
    // catch-up (it can legitimately reach 12 within a second), so the honest
    // race-tolerant form is the no-fork invariant: whatever height the probe
    // observes must carry the honest chain's hash for that height.
    {
        let (h, hash) = tip_of(&rpc_f);
        assert!(
            (8..=12).contains(&h),
            "the restarted follower's tip must be within [8, 12], got h={h}"
        );
        assert_eq!(
            hash,
            to_hex(&hashes[&h]),
            "the restarted follower must sit on the honest chain (no fork at any observed height)"
        );
    }

    // ---- gossip catch-up over the gap: 9..=12, byte-exact ----
    let fol_hash12 = wait_tip(&rpc_f, 12, 90, "restarted follower catches up over the gap");
    assert_eq!(
        fol_hash12,
        tip_of(&rpc_a).1,
        "the restarted follower must land on the ordering tip after the gap"
    );

    // ---- mine on to the h=50 checkpoint; the follower follows throughout ----
    let mut sr50: Option<[u8; 32]> = None;
    for h in 13..=CHECKPOINT_H {
        let (hash, root) = mine_one(&rpc_a, &miner_hex, h, &mut prev, &mut prev_ts);
        hashes.insert(h, hash);
        if h == CHECKPOINT_H {
            sr50 = root;
        }
    }
    let sr50 = sr50.expect("h=50 checkpoint root captured");
    let ord_hash = tip_of(&rpc_a).1;
    let fol_hash50 = wait_tip(
        &rpc_f,
        CHECKPOINT_H,
        120,
        "follower follows the post-restart chain to the checkpoint",
    );
    assert_eq!(
        fol_hash50, ord_hash,
        "chain not forked: follower and ordering sit on the same tip hash at h=50"
    );

    // ---- cross-process state_root equality at the checkpoint ----
    let asnap = rpc_raw(&rpc_a, &format!(r#"{{"snapshot":{{"height":{CHECKPOINT_H}}}}}"#));
    let fsnap = rpc_raw(&rpc_f, &format!(r#"{{"snapshot":{{"height":{CHECKPOINT_H}}}}}"#));
    assert_eq!(
        asnap.pointer("/snapshot/ok").and_then(Value::as_bool),
        Some(true),
        "ordering serves the checkpoint: {asnap}"
    );
    assert_eq!(
        fsnap.pointer("/snapshot/ok").and_then(Value::as_bool),
        Some(true),
        "the full follower serves the checkpoint it holds: {fsnap}"
    );
    let a_root = asnap
        .pointer("/snapshot/state_root")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("ordering serve missing root"))
        .to_string();
    let f_root = fsnap
        .pointer("/snapshot/state_root")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("follower serve missing root"))
        .to_string();
    assert_eq!(
        a_root,
        to_hex(&sr50),
        "the ordering's served root must equal the h=50 template root"
    );
    assert_eq!(
        f_root, a_root,
        "cross-process state equality: follower root == ordering root at h=50"
    );

    // ---- the conservation ledger at h=50 (seal-less: all income escrowed) ----
    let sum_reward: u64 = (1..=CHECKPOINT_H).map(reward_at).sum();
    let sum_miner: u64 = (1..=CHECKPOINT_H).map(|h| coinbase_for(h).0).sum();
    let sum_stake: u64 = (1..=CHECKPOINT_H).map(|h| coinbase_for(h).1).sum();
    // 70/30/0: minted == miner share + stake share, NO third sink (red-line 1)
    assert_eq!(
        sum_miner + sum_stake,
        sum_reward,
        "every minted atom is allocated 70/30 with no developer slice"
    );
    let acct_ord = acct_obj(&rpc_a, &miner_hex);
    let acct_fol = acct_obj(&rpc_f, &miner_hex);
    assert_eq!(
        u64_field(&acct_ord, "balance", "acct M (h=50)"),
        0,
        "no seal was mined: the miner share is entirely escrowed, balance 0"
    );
    assert_eq!(
        u64_field(&acct_ord, "escrow", "acct M (h=50)"),
        sum_miner,
        "the escrow must hold exactly the 50 outstanding miner shares"
    );
    assert_eq!(
        u64_field(&acct_ord, "escrow_entries", "acct M (h=50)"),
        CHECKPOINT_H,
        "one escrow entry per mined height, none released or burned yet"
    );
    assert_eq!(u64_field(&acct_ord, "locked", "acct M (h=50)"), 0,
        "no stake deposit: the 30% side never entered a balance");
    assert_eq!(
        acct_ord, acct_fol,
        "the miner account must be byte-identical across both processes"
    );
    // fleet-observable conservation: balances + escrow + burned == the 70% side
    let burned_expected = 0u64; // age > 64 sweep never fires by h=50
    let balances_total = u64_field(&acct_ord, "balance", "x");
    assert_eq!(
        balances_total + u64_field(&acct_ord, "escrow", "x") + burned_expected,
        sum_miner,
        "every minted miner-share atom is accounted: balances + escrow + burned"
    );
    assert_alive(&mut ord, &rpc_a, "ordering at the checkpoint");
    assert_alive(&mut fol, &rpc_f, "restarted follower at the checkpoint");

    println!(
        "chaos-restart: PASS — kill@8, gap to 12, replay pinned 8/8, catch-up exact, \
         cross-process roots equal at h={CHECKPOINT_H} (minted {sum_reward} = miner {sum_miner} + stake {sum_stake})"
    );
    ord.kill();
    fol.kill();
    let _ = std::fs::remove_dir_all(&dir_ord);
    let _ = std::fs::remove_dir_all(&dir_fol);
}

// ===========================================================================
// Drill 3: clock boundaries — the injectable half (block ts), with the
// non-injectable node-side offset documented honestly (see module header)
// ===========================================================================

#[test]
fn chaos_block_ts_boundaries_fail_closed() {
    let _lock = common::FleetLock::acquire("chaos_block_ts_boundaries_fail_closed");
    let miner_hex = drill_miner_hex();
    let dir = fresh_dir("clock");

    // this drill exercises only the rpc face — rpc rides
    // `:0` and the address is learned; gossip has no consumer and rides
    // `:0` via None.
    let mut kid = Kid::new();
    let stdout3 = kid.spawn("ordering", &dir, "127.0.0.1:0", None, None, None, "ord");
    let rpc = common::wait_listening_port(&stdout3, "node rpc listening on ", &dir.join("ord-stderr.log"));
    common::node_tls::register(&dir, &[&rpc]);

    let anchor = genesis_anchor().expect("genesis anchor");
    let mut prev = anchor;
    let mut prev_ts = 0u64;
    let h1 = mine_one(&rpc, &miner_hex, 1, &mut prev, &mut prev_ts).0;

    // the h=2 template is honest in every field except the ts we override
    let tpl = template_call(&rpc, &miner_hex);
    assert_eq!(tpl.get("height").and_then(Value::as_u64), Some(2));

    // --- boundary 1: far-future stamp (beyond TS_FUTURE_SKEW_S = 600s) ---
    let future_ts = now_unix() + 10_000;
    let face_future = assemble_from_template(&tpl, future_ts);
    let hit = rpc_raw(&rpc, &format!(r#"{{"hit":{{"face":"{face_future}"}}}}"#));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(false),
        "a block stamped ~3h into the future must be rejected: {hit}"
    );
    let err = hit
        .pointer("/hitr/err")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("far-future rejection must be typed: {hit}"));
    assert!(
        err.contains("ts too far in the future"),
        "the rejection must name the future-skew wall: {err:?}"
    );

    // --- boundary 2: ts regression (stamp at/below prev_ts) ---
    let face_regress = assemble_from_template(&tpl, prev_ts); // ts == prev_ts
    let hit = rpc_raw(&rpc, &format!(r#"{{"hit":{{"face":"{face_regress}"}}}}"#));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(false),
        "a block stamped at prev_ts must be rejected: {hit}"
    );
    let err = hit
        .pointer("/hitr/err")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("regression rejection must be typed: {hit}"));
    assert!(
        err.contains("ts regression"),
        "the rejection must name the monotonicity rule: {err:?}"
    );

    // both rejections must have left the chain untouched, and the node alive
    assert_eq!(
        tip_of(&rpc),
        (1, to_hex(&h1)),
        "rejected-ts blocks must not advance the tip"
    );
    assert_alive(&mut kid, &rpc, "after both bad-ts rejections");

    // --- control: the honest ts (prev_ts + 1) lands cleanly afterwards ---
    let (h2, _) = mine_one(&rpc, &miner_hex, 2, &mut prev, &mut prev_ts);
    assert_eq!(
        tip_of(&rpc),
        (2, to_hex(&h2)),
        "the honest-ts block must be accepted right after the rejections"
    );
    assert_alive(&mut kid, &rpc, "after the honest control block");

    kid.kill();
    let _ = std::fs::remove_dir_all(&dir);
}

// ===========================================================================
// Drill 4: bad-frame session recovery — one gossip session takes damage and
// must keep serving on the SAME socket (the stateful fuzz complement)
// ===========================================================================

#[test]
fn chaos_bad_frame_session_recovery_on_one_socket() {
    let _lock = common::FleetLock::acquire("chaos_bad_frame_session_recovery_on_one_socket");
    let miner_hex = drill_miner_hex();
    let dir = fresh_dir("badframe");

    // both ports ride `:0` and BOTH addresses are learned
    // off the node's own listening lines — dial_ordering punches raw frames
    // at the learned gossip below.
    let mut kid = Kid::new();
    let stdout4 = kid.spawn("ordering", &dir, "127.0.0.1:0", Some("127.0.0.1:0"), None, None, "ord");
    let rpc = common::wait_listening_port(&stdout4, "node rpc listening on ", &dir.join("ord-stderr.log"));
    let gossip = common::wait_listening_port(&stdout4, "gossip listening on ", &dir.join("ord-stderr.log"));
    // TLS-only faces: pin the ordering's data dir under both learned ports
    // (rpc is dialed throughout; dial_ordering punches frames at the TLS gossip)
    common::node_tls::register(&dir, &[&rpc, &gossip]);

    let anchor = genesis_anchor().expect("genesis anchor");
    let mut prev = anchor;
    let mut prev_ts = 0u64;
    let chain2 = mine_to(&rpc, &miner_hex, 1, 2, &mut prev, &mut prev_ts);

    // ONE session for the whole drill
    let mut sock = dial_ordering(&gossip);

    // ---- act 1: the half-frame. The GET frame is dribbled across three
    // writes with pauses; the node's reader must reassemble it and serve the
    // answer on the same socket (GOSSIP_IDLE_TIMEOUT=60s dwarfs the pauses).
    {
        let f = frame(MSG_GET, &varint(1));
        assert!(f.len() >= 5, "GET frame big enough to split: {}", f.len());
        sock.write_all(&f[..3]).expect("dribble part 1");
        sock.flush().ok();
        std::thread::sleep(Duration::from_millis(400));
        sock.write_all(&f[3..5]).expect("dribble part 2");
        sock.flush().ok();
        std::thread::sleep(Duration::from_millis(400));
        sock.write_all(&f[5..]).expect("dribble part 3");
        sock.flush().expect("dribble flush");
        let (mtype, payload) = read_frame_expect(&mut sock, 10, "half-frame GET answer");
        assert_eq!(mtype, MSG_BLKS, "the reassembled GET must be answered");
        let blocks = parse_blks(&payload, "half-frame GET answer");
        assert_eq!(blocks.len(), 2, "GET(1) at tip 2 answers blocks 1..=2");
        assert_eq!(
            block_hash_v03(&blocks[0]).expect("half-frame batch h1"),
            chain2[0],
            "the reassembled answer must be byte-honest (h=1)"
        );
        assert_eq!(
            block_hash_v03(&blocks[1]).expect("half-frame batch h2"),
            chain2[1],
            "the reassembled answer must be byte-honest (h=2)"
        );
    }

    // ---- act 2: garbage payloads in well-formed frames — typed NAKs, the
    // session lives. A garbage GET varints to 0 -> NAK "height beyond tip"
    // (unscored); a garbage HIT fails decode -> NAK "decode failed"
    // (one decode_failed metric, -30, still inside the Accept band).
    write_frame(&mut sock, MSG_GET, &[0xff, 0xff, 0xff]);
    let (mtype, payload) = read_frame_expect(&mut sock, 10, "garbage GET NAK");
    assert_eq!(mtype, MSG_NAK, "a garbage GET payload must be NAKed");
    assert!(
        String::from_utf8_lossy(&payload).contains("height beyond tip"),
        "the garbage-GET NAK must name the boundary: {payload:?}"
    );
    write_frame(&mut sock, MSG_HIT, &[0xde, 0xad, 0xbe, 0xef]);
    let (mtype, payload) = read_frame_expect(&mut sock, 10, "garbage HIT NAK");
    assert_eq!(mtype, MSG_NAK, "a garbage HIT payload must be NAKed");
    assert!(
        String::from_utf8_lossy(&payload).contains("decode failed"),
        "the garbage-HIT NAK must name the decode failure: {payload:?}"
    );
    let metrics = rpc_raw(&rpc, r#"{"status":null}"#)
        .pointer("/status/metrics")
        .cloned()
        .expect("status metrics object");
    assert_eq!(
        metrics
            .pointer("/blocks/reject_by_reason/decode_failed")
            .and_then(Value::as_u64),
        Some(1),
        "exactly one decode_failed observation: {metrics}"
    );

    // ---- act 3: honest traffic on the SAME socket right after the damage —
    // the session is not implicated by what it survived.
    write_frame(&mut sock, MSG_GET, &varint(1));
    let (mtype, payload) = read_frame_expect(&mut sock, 10, "post-damage GET answer");
    assert_eq!(mtype, MSG_BLKS, "the same session must still serve");
    let blocks = parse_blks(&payload, "post-damage GET answer");
    assert_eq!(blocks.len(), 2);
    assert_eq!(
        block_hash_v03(&blocks[1]).expect("post-damage h2"),
        chain2[1],
        "the post-damage answer must be byte-honest"
    );
    assert_alive(&mut kid, &rpc, "after the garbage payloads");

    // ---- act 4: the frame-boundary poison. A length prefix beyond MAX_FRAME
    // is unparseable framing: the node must fail closed — drop EXACTLY this
    // connection (EOF at the peer) — and stay fully alive.
    sock.write_all(&0xFFFF_FFF0u32.to_le_bytes())
        .expect("send poison length prefix");
    sock.flush().ok();
    wait_eof(sock, "poisoned frame must kill the connection", 5);

    // the blast radius is one socket: the node answers RPC and serves a
    // FRESH dial (the listener was never welded, no state was poisoned)
    assert_alive(&mut kid, &rpc, "after the frame-boundary poison");
    let mut fresh = dial_ordering(&gossip);
    write_frame(&mut fresh, MSG_GET, &varint(1));
    let (mtype, payload) = read_frame_expect(&mut fresh, 10, "fresh-dial GET answer");
    assert_eq!(mtype, MSG_BLKS, "a fresh session must be served after the poison");
    let blocks = parse_blks(&payload, "fresh-dial GET answer");
    assert_eq!(blocks.len(), 2);
    assert_eq!(
        block_hash_v03(&blocks[1]).expect("fresh dial h2"),
        chain2[1],
        "the fresh session's answer must be byte-honest"
    );

    kid.kill();
    let _ = std::fs::remove_dir_all(&dir);
}
