// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Wiring drills (real processes, real wire): the peer-score
//! verdicts and the metrics surface as the node actually behaves on the
//! wire, not as the modules promise in isolation.
//!
//! Drill 1 — handshake pipelining regression: a peer that sends Hello AND
//! its next frame in ONE TCP segment loses nothing. This is the exact shape
//! the pre-fix handshake dropped (its BufReader died at function end with
//! the pipelined frame still in the buffer), so the drill reds on the old
//! binary and greens on the new one.
//!
//! Drill 2 — the ban door: four undecodable HITs from one IP (-30 each,
//! cheapest scored class) cross the -100 ban threshold; a fresh connection
//! from the SAME IP at a NEW source port is refused at accept (no Hello
//! reply, straight to EOF) while the rpc face — which is not scored — keeps
//! serving, and {"status"} shows the four decode rejects.
//!
//! Drill 3 — throttle = pull open, push withheld: two undecodable HITs
//! (-60) drop the peer into the throttle band; a freshly mined block is NOT
//! pushed to it, its GET still answers with the real block, and {"status"}
//! carries the metrics (decode_failed = 2, accept_total = 1, one verify
//! observation, gauges live).
//!
//! Drill 4 — follower-side ban enforcement: an ordering uplink whose batch
//! breaks header-parent binding twice (LinkageBreak, -50 each) gets banned;
//! the follower's connector then refuses to dial the banned endpoint at all
//! (zero inbound accepts observed on the fake ordering within the reconnect
//! window) — enforcement before the dial, not after.

mod common;

use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    assemble_block, block_hash_v03, decode_block_v03, encode_block_v03, genesis_header,
    pow_seed_v03, AssembleParams, BodyV03, BlockV03, CHAIN_ID_TESTNET,
};
use tnet_core::wire_bin::{
    frame, hello_decode, hello_encode, unframe, MSG_BLKS, MSG_BLOCK, MSG_GET, MSG_HELLO, MSG_HIT,
    MSG_NAK, MSG_TIP, PROTOCOL_VERSION, ROLE_FOLLOWER, ROLE_ORDERING,
};
use tnet_core::START_BITS;

/// Window granted to a probe that must produce NO wire reaction.
const SILENT_WINDOW: Duration = Duration::from_millis(1500);
/// Reconnect-attempt observation window (backoff is 2s: two ungated attempts
/// would land inside it).
const RECONNECT_WINDOW: Duration = Duration::from_secs(6);

// ---------------- TLS session plumbing (the planes are TLS-only now) ----------------

/// One live gossip session on the test side: the node-dial face is
/// `common::node_tls::Link` (StreamOwned<ClientConnection, TcpStream>), the
/// fake-ordering accept face is StreamOwned<ServerConnection, TcpStream>, and
/// refusal probes still ride a raw TcpStream. All are full-duplex Read+Write
/// with the read timeout on the underlying socket.
trait GossipSession: Read + Write {
    fn set_read_timeout_opt(&self, d: Option<Duration>);
}

impl GossipSession for common::node_tls::Link {
    fn set_read_timeout_opt(&self, d: Option<Duration>) {
        let _ = self.sock.set_read_timeout(d);
    }
}

impl GossipSession for rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream> {
    fn set_read_timeout_opt(&self, d: Option<Duration>) {
        let _ = self.sock.set_read_timeout(d);
    }
}

impl GossipSession for std::net::TcpStream {
    fn set_read_timeout_opt(&self, d: Option<Duration>) {
        let _ = self.set_read_timeout(d);
    }
}

/// A self-signed test certificate + TLS 1.3 server config for the fake
/// ordering listener. The pin model never consults names or time, so a fresh
/// rcgen pair (the node's own cert recipe) is the honest server-side face;
/// the follower dials it with `--pin peer=<fp>`.
struct FakeTlsOrdering {
    listener: TcpListener,
    addr: String,
    config: Arc<rustls::ServerConfig>,
    pin: String,
}

fn bind_fake_tls_ordering() -> FakeTlsOrdering {
    let key_pair = rcgen::KeyPair::generate().expect("fake tls keygen");
    let mut params = rcgen::CertificateParams::new(vec!["vidi-peer".to_string()])
        .expect("fake tls cert params");
    params.not_before = rcgen::date_time_ymd(2026, 1, 1);
    params.not_after = rcgen::date_time_ymd(2036, 1, 1);
    let cert = params.self_signed(&key_pair).expect("fake tls self-sign");
    let cert_der = cert.der().as_ref().to_vec();
    let key_der = key_pair.serialize_der();
    let fp = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(&cert_der))[..16].to_string()
    };
    #[allow(deprecated)] // ring provider: the node's own server face choice
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("fake tls protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert_der)],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                key_der,
            )),
        )
        .expect("fake tls cert/key accepted");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake ordering");
    let addr = listener.local_addr().expect("fake ordering addr").to_string();
    FakeTlsOrdering {
        listener,
        addr,
        config: Arc::new(config),
        pin: format!("peer={fp}"),
    }
}

// ---------------- node process handling (kill on every exit path) ----------------

struct NodeProc {
    child: Child,
}

/// Owns the spawned node; Drop kills and reaps it, so a panic mid-test
/// cannot leak a vidid-genesis exe (which would lock the target binary on
/// Windows).
struct Kid {
    node: Option<NodeProc>,
}

impl Kid {
    fn spawn(
        &mut self,
        mode: &str,
        data_dir: &Path,
        gossip: Option<&str>,
        peer: Option<&str>,
        pin: Option<&str>,
    ) -> PathBuf {
        let stdout_path = data_dir.join("node.out.log");
        let stderr_path = data_dir.join("node.err.log");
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
            // TLS-only network: a dial without a pin is refused fail-closed,
            // so every dialing follower carries its peer pin
            cmd.arg("--pin").arg(pin);
        }
        // the rpc side always rides `:0` — the caller learns
        // the real address off the node's own listening line (bind precedes
        // the print; the reserve->drop->spawn window is gone by construction)
        cmd.arg("--rpc").arg("127.0.0.1:0");
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn vidid-genesis ({mode}): {e}"));
        self.node = Some(NodeProc { child });
        stdout_path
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

// ---------------- rpc helpers ----------------

/// One JSON-line rpc call: connect, write one line, read one line back.
/// The RPC face is TLS-only under the mainnet identity, so the dial rides
/// the shared pinned TLS helper (no half-close, no plaintext drain).
fn rpc_raw(addr: &str, request: &str) -> Value {
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc: {e}"));
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(30)))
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

// ---------------- small utilities ----------------

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_secs()
}

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, AtomicOrdering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "gossipwire-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create temp dir: {e}"));
    dir
}

/// Poll a node log file until a line containing `needle` shows up (eprintln
/// is unbuffered, so the line is on disk as soon as the node processed the
/// probe). Pins WHICH mechanism handled an input, not just that something
/// happened.
fn wait_log_line(data_dir: &Path, file: &str, needle: &str, what: &str) {
    let path = data_dir.join(file);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last = String::new();
    while Instant::now() < deadline {
        if let Ok(raw) = std::fs::read(&path) {
            let s = String::from_utf8_lossy(&raw).to_string();
            if s.contains(needle) {
                return;
            }
            last = s;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("{what}: {file} line containing {needle:?} never appeared within 10s; log tail: {last:?}");
}

// ---------------- varint + frame helpers ----------------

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
            .unwrap_or_else(|| panic!("varint overruns answer payload {buf:?}"));
        *pos += 1;
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return v;
        }
        shift += 7;
    }
}

fn write_frame<S: Write>(sock: &mut S, mtype: u8, payload: &[u8]) {
    sock.write_all(&frame(mtype, payload))
        .unwrap_or_else(|e| panic!("write frame mtype={mtype}: {e}"));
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

fn read_frame_expect<S: GossipSession>(stream: &mut S, secs: u64, what: &str) -> (u8, Vec<u8>) {
    stream.set_read_timeout_opt(Some(Duration::from_secs(secs)));
    match read_frame(stream) {
        Ok(f) => f,
        Err(e) => panic!("{what}: expected a frame within {secs}s, got io error: {e}"),
    }
}

/// Collect every frame arriving within the window. A quiet timeout ends the
/// window (that is the "no reaction" outcome); a real socket failure other
/// than a quiet timeout is a test failure.
fn collect_frames<S: GossipSession>(stream: &mut S, window: Duration) -> Vec<(u8, Vec<u8>)> {
    let deadline = Instant::now() + window;
    let mut got = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return got;
        }
        stream.set_read_timeout_opt(Some(left));
        match read_frame(stream) {
            Ok(f) => got.push(f),
            Err(e) => match e.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => return got,
                other => panic!("gossip socket failed while collecting frames: {other}"),
            },
        }
    }
}

/// Read the socket until EOF; panic if the peer is STILL open after cap_secs
/// (used where the node must have dropped a connection). Under TLS a server
/// drop surfaces as Ok(0) (close_notify) or the abrupt-EOF error family —
/// both are the EOF face.
fn wait_eof<S: GossipSession>(mut stream: S, what: &str, cap_secs: u64) {
    stream.set_read_timeout_opt(Some(Duration::from_millis(300)));
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    let mut sink = [0u8; 4096];
    loop {
        match stream.read(&mut sink) {
            Ok(0) => return, // EOF: the node dropped the connection
            Ok(_) => {}
            Err(e) => match e.kind() {
                std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe => return,
                _ => {}
            },
        }
        if Instant::now() >= deadline {
            panic!("{what}: connection was NOT dropped within {cap_secs}s");
        }
    }
}

// ---------------- block building (honest faces from real chain artifacts) ----------------

fn empty_body() -> BodyV03 {
    BodyV03 { service_vouches: vec![],
        txs: vec![],
        seals: vec![],
        vouches: vec![],
        seal_votes: vec![],
    }
}

/// The genesis anchor every fresh chain's tip hash equals at height 0.
fn genesis_anchor() -> ([u8; 32], String) {
    let block = BlockV03 {
        header: genesis_header(),
        body: empty_body(),
    };
    let hash = block_hash_v03(&block).expect("genesis anchor hash");
    (hash, to_hex(&hash))
}

/// Assemble one empty-body block the way a miner would (honest envelope
/// binding, accepted under TN_TEST_SKIP_GPU=1) and return (face bytes, hash).
fn build_face(height: u64, prev_hex: &str, ts: u64) -> (Vec<u8>, [u8; 32]) {
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&hex_to_bytes(prev_hex).expect("prev hex"));
    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    let params = AssembleParams {
        height,
        prev,
        ts,
        bits: START_BITS as u8,
        miner,
        state_root: None,
        // the header's fee face follows the same schedule the
        // node's accept path demands (0 in the legacy era); an empty body
        // burns nothing
        base_fee: common::drill_block_base_fee(height),
        fee_burned: 0,
    };
    let mut block = assemble_block(&params, &empty_body())
        .unwrap_or_else(|e| panic!("assemble h={height}: {e}"));
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("pow seed");
    let face = encode_block_v03(&block).unwrap_or_else(|e| panic!("encode h={height}: {e}"));
    let hash = block_hash_v03(&block).unwrap_or_else(|e| panic!("hash h={height}: {e}"));
    (face, hash)
}

/// A 32-byte placeholder hash for hostile announcements (never a real tip).
fn fake_hash32() -> [u8; 32] {
    [0xe4; 32]
}

/// Mine one block by submitting an honestly assembled face through the rpc
/// hit verb; returns the new tip hash hex.
fn rpc_mine_one(addr: &str, height: u64, prev_hex: &str) -> String {
    let (face, hash) = build_face(height, prev_hex, now_unix() + height);
    let hit = rpc_raw(addr, &format!(r#"{{"hit":{{"face":"{}"}}}}"#, to_hex(&face)));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(Value::as_bool),
        Some(true),
        "h={height}: honest face must be accepted by the rpc hit verb: {hit}"
    );
    to_hex(&hash)
}

// ---------------- gossip session helpers ----------------

/// Connect to the ordering gossip port (pinned TLS 1.3 — the gossip plane is
/// TLS-only under the mainnet identity) and complete the handshake (the node
/// speaks first on inbound connections). Returns the live session socket.
fn dial_ordering(gossip_addr: &str) -> common::node_tls::Link {
    let mut sock = common::node_tls::dial(gossip_addr)
        .unwrap_or_else(|e| panic!("dial gossip: {e}"));
    sock.set_read_timeout_opt(Some(Duration::from_secs(10)));
    let (mtype, payload) = read_frame_expect(&mut sock, 10, "node Hello");
    assert_eq!(mtype, MSG_HELLO, "first gossip frame from the node must be Hello");
    let (cid, ver, role) =
        hello_decode(&payload).unwrap_or_else(|e| panic!("node hello payload: {e}"));
    assert_eq!(cid, CHAIN_ID_TESTNET, "node hello chain_id");
    assert_eq!(ver, PROTOCOL_VERSION, "node hello wire version");
    assert_eq!(role, ROLE_ORDERING, "ordering hello role");
    write_frame(&mut sock, MSG_HELLO, &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER));
    sock
}

/// BLKS answer parser: exactly one decodable block whose hash equals
/// `want_hash`.
fn expect_blks_one(mtype: u8, payload: &[u8], want_hash: [u8; 32], what: &str) {
    assert_eq!(mtype, MSG_BLKS, "{what}: expected a BLKS answer, got mtype {mtype}");
    let mut pos = 0usize;
    let count = take_varint_at(payload, &mut pos);
    assert_eq!(count, 1, "{what}: expected exactly one block, got {count}");
    let len = take_varint_at(payload, &mut pos);
    let face = &payload[pos..];
    assert_eq!(
        face.len() as u64, len,
        "{what}: BLKS length prefix must match the remaining bytes"
    );
    let block = decode_block_v03(face).unwrap_or_else(|e| panic!("{what}: answer face decode: {e}"));
    assert_eq!(
        block_hash_v03(&block).expect("answer block hash"),
        want_hash,
        "{what}: the answered block must be the one we mined"
    );
}

/// The metrics object of a {"status"} answer.
fn status_metrics(addr: &str) -> Value {
    let v = rpc_raw(addr, r#"{"status":null}"#);
    v.pointer("/status/metrics")
        .cloned()
        .unwrap_or_else(|| panic!("status response carries no metrics object: {v}"))
}

// ---------------- drills ----------------

/// Drill 1: hello + GET pipelined in ONE TCP segment must BOTH be served.
/// The pre-fix handshake buffered the segment and dropped the buffer at
/// function end, so the pipelined GET vanished silently (the connection
/// stayed open with no answer); the post-fix handshake hands its reader to
/// the connection loop and the GET is answered with the real block.
#[test]
fn pipelined_handshake_hello_and_get_both_get_served() {
    let _lock = common::FleetLock::acquire("pipelined_handshake_hello_and_get_both_get_served");
    let dir = unique_temp_dir("pipeline");
    let mut kid = Kid { node: None };
    // both ports ride `:0`; BOTH addresses are learned off
    // the node's own listening lines (bind precedes the print — the learn IS
    // the readiness). the gossip address has a real consumer below (the raw
    // pipelined dial), so it must be learned, not guessed.
    let stdout = kid.spawn("ordering", &dir, Some("127.0.0.1:0"), None, None);
    let rpc = common::wait_listening_port(
        &stdout,
        "node rpc listening on ",
        &dir.join("node.err.log"),
    );
    let gossip = common::wait_listening_port(
        &stdout,
        "gossip listening on ",
        &dir.join("node.err.log"),
    );
    // both dialled faces are TLS-only (mainnet identity): pin the cert
    common::node_tls::register(&dir, &[&rpc, &gossip]);

    // a real block so the pipelined GET has something true to answer with
    let anchor = genesis_anchor();
    let tip1 = rpc_mine_one(&rpc, 1, &anchor.1);

    // ONE write: our hello frame followed immediately by GET from=1
    let mut sock = common::node_tls::dial(&gossip)
        .unwrap_or_else(|e| panic!("dial gossip: {e}"));
    sock.set_read_timeout_opt(Some(Duration::from_secs(10)));
    let (mtype, _payload) = read_frame_expect(&mut sock, 10, "node Hello");
    assert_eq!(mtype, MSG_HELLO, "first gossip frame from the node must be Hello");
    let hello = frame(MSG_HELLO, &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER));
    let get = frame(MSG_GET, &varint(1));
    sock.write_all(&hello)
        .and_then(|_| sock.write_all(&get))
        .unwrap_or_else(|e| panic!("pipeline write: {e}"));
    sock.flush().expect("flush pipelined frames");

    // BOTH frames must be processed: the hello above (no mismatch
    // disconnect) and the GET (answered with the mined block)
    let (mtype, payload) = read_frame_expect(&mut sock, 10, "pipelined GET answer");
    let want: [u8; 32] = hex_to_bytes(&tip1)
        .expect("tip1 hex")
        .try_into()
        .expect("tip hash is 32B");
    expect_blks_one(mtype, &payload, want, "pipelined GET must answer the real block");

    // the session is healthy afterwards: a second GET still answers
    write_frame(&mut sock, MSG_GET, &varint(1));
    let (mtype, payload) = read_frame_expect(&mut sock, 10, "post-pipeline GET answer");
    expect_blks_one(mtype, &payload, want, "the session must keep serving after the pipeline");

    kid.kill();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Drill 2: four undecodable HITs (-30 each) cross the -100 ban threshold;
/// a fresh connection from the same IP at a new port is refused at accept
/// (EOF before any Hello), the rpc face stays open (it is not scored), and
/// {"status"} shows exactly four decode rejects.
#[test]
fn four_bad_hits_ban_the_peer_at_the_gossip_door() {
    let _lock = common::FleetLock::acquire("four_bad_hits_ban_the_peer_at_the_gossip_door");
    let dir = unique_temp_dir("ban");
    let mut kid = Kid { node: None };
    // both ports ride `:0`; both addresses are learned off
    // the node's own listening lines (the gossip address is dialed below)
    let stdout = kid.spawn("ordering", &dir, Some("127.0.0.1:0"), None, None);
    let rpc = common::wait_listening_port(
        &stdout,
        "node rpc listening on ",
        &dir.join("node.err.log"),
    );
    let gossip = common::wait_listening_port(
        &stdout,
        "gossip listening on ",
        &dir.join("node.err.log"),
    );
    common::node_tls::register(&dir, &[&rpc, &gossip]);

    // pre-ban: the gossip door answers a fresh peer with a real handshake
    let mut sock = dial_ordering(&gossip);

    // four undecodable HITs: garbage payloads, well-formed frames; each is
    // NAKed and scored -30 (cheapest scored class); the 4th crosses -100
    for i in 0..4u8 {
        write_frame(&mut sock, MSG_HIT, &[0xde, 0xad, 0xbe, 0xef]);
        let (mtype, payload) = read_frame_expect(&mut sock, 10, "NAK for a bad hit");
        assert_eq!(mtype, MSG_NAK, "bad hit must be NAKed");
        assert!(
            String::from_utf8_lossy(&payload).contains("decode failed"),
            "bad hit #{i}: NAK must name the decode failure, got {payload:?}"
        );
    }
    let metrics = status_metrics(&rpc);
    assert_eq!(
        metrics.pointer("/blocks/reject_by_reason/decode_failed").and_then(Value::as_u64),
        Some(4),
        "each undecodable hit lands in decode_failed: {metrics}"
    );

    // the ban: a NEW connection from the same IP is refused at accept —
    // the node never sends its Hello and closes the socket (the refusal
    // precedes the TLS wrap, so this probe stays a raw connect)
    let fresh =
        std::net::TcpStream::connect(&gossip).unwrap_or_else(|e| panic!("dial gossip (banned): {e}"));
    wait_eof(fresh, "banned peer must be dropped at accept", 5);

    // the refusal is at the gossip door only: the rpc face still answers
    let metrics = status_metrics(&rpc);
    assert_eq!(
        metrics.pointer("/blocks/reject_by_reason/decode_failed").and_then(Value::as_u64),
        Some(4),
        "the rpc face keeps serving while the gossip face bans"
    );
    wait_log_line(&dir, "node.err.log", "refusing connection from banned peer", "ban enforcement must be loud");

    kid.kill();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Drill 3: throttle = pull open, push withheld. Two undecodable HITs (-60)
/// drop the peer into the throttle band; a freshly mined block is NOT pushed
/// to it, its GET still answers with the real block, and {"status"} carries
/// the counters and gauges.
#[test]
fn throttled_peer_keeps_pull_but_loses_push_and_status_shows_metrics() {
    let _lock =
        common::FleetLock::acquire("throttled_peer_keeps_pull_but_loses_push_and_status_shows_metrics");
    let dir = unique_temp_dir("throttle");
    let mut kid = Kid { node: None };
    // both ports ride `:0`; both addresses are learned off
    // the node's own listening lines (the gossip address is dialed below)
    let stdout = kid.spawn("ordering", &dir, Some("127.0.0.1:0"), None, None);
    let rpc = common::wait_listening_port(
        &stdout,
        "node rpc listening on ",
        &dir.join("node.err.log"),
    );
    let gossip = common::wait_listening_port(
        &stdout,
        "gossip listening on ",
        &dir.join("node.err.log"),
    );
    common::node_tls::register(&dir, &[&rpc, &gossip]);

    let mut sock = dial_ordering(&gossip);

    // two undecodable HITs -> score -60 -> throttle band (<= -50)
    for _ in 0..2 {
        write_frame(&mut sock, MSG_HIT, &[0xde, 0xad, 0xbe, 0xef]);
        let (mtype, _) = read_frame_expect(&mut sock, 10, "NAK for a bad hit");
        assert_eq!(mtype, MSG_NAK, "bad hit must be NAKed");
    }
    wait_log_line(&dir, "node.err.log", "throttled", "the throttle transition must be loud");

    // mine through the rpc face (not scored): the acceptance broadcasts, but
    // the throttled fan is skipped — nothing arrives on the gossip socket
    let anchor = genesis_anchor();
    let tip1 = rpc_mine_one(&rpc, 1, &anchor.1);
    let got = collect_frames(&mut sock, SILENT_WINDOW);
    assert!(
        !got.iter().any(|(m, _)| *m == MSG_BLOCK),
        "a throttled peer must receive no broadcast push, got {got:?}"
    );

    // the pull path stays open: GET(1) answers with the real block
    write_frame(&mut sock, MSG_GET, &varint(1));
    let (mtype, payload) = read_frame_expect(&mut sock, 10, "throttled GET answer");
    let want: [u8; 32] = hex_to_bytes(&tip1)
        .expect("tip1 hex")
        .try_into()
        .expect("tip hash is 32B");
    expect_blks_one(mtype, &payload, want, "a throttled peer must still be able to pull");

    // metrics surface: counters, histogram and gauges in {"status"}
    let metrics = status_metrics(&rpc);
    assert_eq!(
        metrics.pointer("/blocks/accept_total").and_then(Value::as_u64),
        Some(1),
        "exactly the rpc-mined block was accepted: {metrics}"
    );
    assert_eq!(
        metrics.pointer("/blocks/reject_by_reason/decode_failed").and_then(Value::as_u64),
        Some(2),
        "the two undecodable hits land in decode_failed: {metrics}"
    );
    assert_eq!(
        metrics.pointer("/verify_latency_ms/total").and_then(Value::as_u64),
        Some(1),
        "exactly one acceptance attempt was timed: {metrics}"
    );
    assert_eq!(
        metrics.pointer("/gauges/peer_count").and_then(Value::as_u64),
        Some(1),
        "the throttled peer stays registered (pull path): {metrics}"
    );
    assert_eq!(
        metrics.pointer("/gauges/mempool_watermark").and_then(Value::as_u64),
        Some(0),
        "no tx ever entered the pool: {metrics}"
    );

    kid.kill();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Drill 4: a follower bans a hostile uplink (two LinkageBreak batches,
/// -50 each) and the connector then refuses to dial it — the fake ordering
/// observes ZERO new inbound connections within the reconnect window.
#[test]
fn banned_uplink_is_not_reconnected_follower_side() {
    let _lock = common::FleetLock::acquire("banned_uplink_is_not_reconnected_follower_side");
    let dir = unique_temp_dir("uplinkban");

    // the fake ordering the follower will dial: a held TLS listener with a
    // fresh self-signed certificate (the listener is never dropped before the
    // address is consumed, so there is no reserve->drop->spawn window). The
    // follower dials TLS with `--pin peer=<fp>` — a pinless dial is refused
    // fail-closed on the TLS-only network.
    let fake = bind_fake_tls_ordering();
    let peer_addr = fake.addr.clone();

    let mut kid = Kid { node: None };
    // the follower's rpc rides `:0` and the address is
    // learned off its own listening line; its own gossip listener has no
    // consumer, so it rides `:0` via the None branch; the learned
    // peer_addr above is the real dial target.
    let stdout = kid.spawn("follower", &dir, None, Some(&peer_addr), Some(&fake.pin));
    // the learn IS the readiness gate; the follower's rpc address has no
    // consumer (the drill drives it through the fake ordering socket), so
    // it is intentionally discarded
    let _rpc = common::wait_listening_port(
        &stdout,
        "node rpc listening on ",
        &dir.join("node.err.log"),
    );

    let anchor = genesis_anchor();

    // session 1: the follower dials us (TLS 1.3 first), handshake, announces
    // the anchor tip
    fake.listener.set_nonblocking(true).expect("nonblocking accept");
    let deadline = Instant::now() + Duration::from_secs(30);
    let accepted = loop {
        match fake.listener.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    panic!("follower never connected to the fake ordering within 30s");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => panic!("fake ordering accept: {e}"),
        }
    };
    fake.listener.set_nonblocking(false).ok();
    // WinSock accepted sockets inherit the listener's non-blocking mode; the
    // scripted TLS handshake below must be plain blocking
    accepted
        .set_nonblocking(false)
        .expect("accepted socket back to blocking");
    let conn = rustls::ServerConnection::new(Arc::clone(&fake.config))
        .expect("fake tls server conn");
    let mut sock = rustls::StreamOwned::new(conn, accepted);
    sock.sock
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("session read timeout");
    {
        let started = Instant::now();
        while sock.conn.is_handshaking() {
            if started.elapsed() > Duration::from_secs(30) {
                panic!("fake tls handshake exceeded 30s");
            }
            let (rd, wr) = sock
                .conn
                .complete_io(&mut sock.sock)
                .expect("fake tls handshake");
            if rd == 0 && wr == 0 {
                panic!("fake tls handshake stalled");
            }
        }
    }
    let (mtype, _payload) = read_frame_expect(&mut sock, 10, "follower Hello");
    assert_eq!(mtype, MSG_HELLO, "first frame from the follower must be Hello");
    write_frame(&mut sock, MSG_HELLO, &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_ORDERING));
    let (mtype, tip_payload) = read_frame_expect(&mut sock, 10, "initial follower tip announce");
    assert_eq!(mtype, MSG_TIP, "post-handshake announce must be TIP");
    let mut want = varint(0);
    want.extend_from_slice(&anchor.0);
    assert_eq!(tip_payload, want, "fresh follower must announce exactly varint(0) || genesis anchor");

    // one honest block, served as a BLKS batch: the follower accepts it
    // (tip moves to 1, ungated genesis-anchored branch)
    let (face1, _h1) = build_face(1, &anchor.1, now_unix() + 1);
    let mut blks = varint(1);
    blks.extend_from_slice(&varint(face1.len() as u64));
    blks.extend_from_slice(&face1);
    write_frame(&mut sock, MSG_BLKS, &blks);
    wait_log_line(&dir, "node.out.log", "ACCEPT h=1", "the honest batch must be accepted");

    // now the hostile shape: batch = [h2 honest binding, h3 wrong parent].
    // The follower's tip is 1 (> 0), so the header gate binds at the tip
    // header; the first header binds clean, the second breaks parent hash
    // -> ParentMismatch -> LinkageBreak (-50) -> refuse + TIP resend.
    let tip1_hex = {
        // the follower's tip hash is h1's hash (it accepted our block)
        to_hex(&_h1)
    };
    let (face2, _h2) = build_face(2, &tip1_hex, now_unix() + 2);
    let bad_prev = to_hex(&fake_hash32());
    let (face3, _h3) = build_face(3, &bad_prev, now_unix() + 3);
    let hostile = |faces: &[Vec<u8>]| -> Vec<u8> {
        let mut b = varint(faces.len() as u64);
        for f in faces {
            b.extend_from_slice(&varint(f.len() as u64));
            b.extend_from_slice(f);
        }
        b
    };
    let batch = hostile(&[face2.clone(), face3.clone()]);

    // three hostile batches -> ban. The arithmetic is deliberate: the honest
    // batch above banked +5 (one GoodBlock), so the LinkageBreak events run
    // 5 - 50 = -45 (Accept), -95 (Throttle), -145 -> crosses -100 on the
    // third (a single honest block must not buy immunity, only one fault of
    // slack). Each refusal re-announces the tip.
    for i in 0..3 {
        write_frame(&mut sock, MSG_BLKS, &batch);
        let (mtype, _) = read_frame_expect(&mut sock, 10, "refusal TIP after a hostile batch");
        assert_eq!(mtype, MSG_TIP, "hostile batch #{i}: the gate refusal must re-announce the tip");
    }
    wait_log_line(
        &dir,
        "node.err.log",
        "peer-score: uplink BANNED",
        "the uplink ban must be loud",
    );

    // drop the session; the connector must NOT dial the banned endpoint
    // again: zero inbound accepts within the reconnect window (the ban gate
    // sits BEFORE TcpStream::connect)
    drop(sock);
    fake.listener.set_nonblocking(true).expect("nonblocking accept");
    let deadline = Instant::now() + RECONNECT_WINDOW;
    let mut attempts = 0usize;
    while Instant::now() < deadline {
        match fake.listener.accept() {
            Ok((_, _)) => attempts += 1,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => panic!("fake ordering accept: {e}"),
        }
    }
    assert_eq!(
        attempts, 0,
        "the connector must refuse to dial a banned uplink (observed {attempts} attempts)"
    );

    kid.kill();
    let _ = std::fs::remove_dir_all(&dir);
}


/// Drill 5: the gossip listener admits per ADDRESS as well as
/// per total — and it counts ACCEPTED sockets, not registered fans, so
/// handshake-window connections can no longer hide from the cap. The fifth
/// concurrent loopback connection is refused at accept (EOF, no Hello),
/// the four live sessions keep being served, and closing one frees its
/// slot for a fresh dial (the per-IP accounting returns).
#[test]
fn gossip_listener_caps_concurrent_connections_per_address() {
    let _lock = common::FleetLock::acquire("gossip_listener_caps_concurrent_connections_per_address");
    let dir = unique_temp_dir("peraddr");
    let mut kid = Kid { node: None };
    // both ports ride `:0`; both addresses are learned off
    // the node's own listening lines (the gossip address is dialed below)
    let stdout = kid.spawn("ordering", &dir, Some("127.0.0.1:0"), None, None);
    // the learn IS the readiness gate; this drill exercises only the gossip
    // face, so the rpc address is intentionally discarded
    let _rpc = common::wait_listening_port(
        &stdout,
        "node rpc listening on ",
        &dir.join("node.err.log"),
    );
    let gossip = common::wait_listening_port(
        &stdout,
        "gossip listening on ",
        &dir.join("node.err.log"),
    );
    common::node_tls::register(&dir, &[&gossip]);

    // four concurrent loopback sessions: complete handshakes, all served
    let mut socks = Vec::new();
    for _ in 0..4u8 {
        socks.push(dial_ordering(&gossip));
    }
    // the fifth concurrent connection from the same address: refused at
    // accept — the node never sends its Hello and closes the socket (no TLS
    // handshake is started either; the refusal precedes the transport wrap,
    // so this probe stays a raw connect)
    let fifth = std::net::TcpStream::connect(&gossip).expect("dial (expected to be refused)");
    wait_eof(fifth, "the 5th per-address connection must be refused at accept", 5);

    // the four live sessions are untouched: each still answers a GET
    for (i, s) in socks.iter_mut().enumerate() {
        write_frame(s, MSG_GET, &varint(1)); // tip 0 -> honest NAK
        let (mtype, _) = read_frame_expect(s, 10, "live session check");
        assert_eq!(mtype, MSG_NAK, "session {i} must still be served at the per-addr cap");
    }

    // close one session -> its slot is returned -> a fresh dial completes
    drop(socks.pop());
    std::thread::sleep(Duration::from_millis(800)); // EOF reaches the node loop
    let mut again = dial_ordering(&gossip);
    write_frame(&mut again, MSG_GET, &varint(1));
    let (mtype, _) = read_frame_expect(&mut again, 10, "fresh session after slot release");
    assert_eq!(mtype, MSG_NAK, "the admitted replacement session must be served");

    kid.kill();
    let _ = std::fs::remove_dir_all(&dir);
}
