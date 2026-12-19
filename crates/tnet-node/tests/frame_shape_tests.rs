// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Frame/shape corpus drills (deterministic, real processes, real wire).
//!
//! Where f4_malicious_peer throws a hostile smorgasbord at a node and asserts
//! only "survives", this file feeds a STRUCTURED corpus of crafted frames and
//! pins a classified outcome for every single input: (a) the connection
//! survives and the node answers honestly afterwards, (b) a NAK / typed error
//! is observed, (c) the tip / state is unchanged — plus, wherever the node
//! logs the drop mechanism on stderr, the exact log line is pinned so the
//! corpus records WHICH mechanism rejected the input, not just that
//! something did.
//!
//! Determinism: no randomness anywhere. Every corpus input is built from
//! literals and from real chain artifacts (genesis anchor, honestly assembled
//! blocks, node answers read off the wire). One spawned node per test.
//!
//! Drill 1 — ordering node: the GET height corpus (from=0, from=1 on a fresh
//! node, from=u64::MAX, overlong varint, empty payload, non-canonical from),
//! the transport-frame garbage corpus (junk length, bad version byte,
//! out-of-range declared length, declared body that never arrives), the
//! recovery sequence (garbage kills the handshake, a fresh honest handshake +
//! TIP exchange works), mid-session hostility that must NOT kill the session
//! (unknown mtype, duplicate Hello), and GET at the tip answered with a
//! decodable BLKS carrying the real tip block.
//!
//! Drill 2 — follower node (fed by an in-test fake ordering listener): the
//! BLKS shape corpus on the follower parser (count=0, count=u64::MAX, len=0,
//! the u64::MAX length wrap probe, exact/+1/-1 lengths, two partial
//! blocks, duplicate lengths, a non-canonical varint inside a face vs a
//! non-canonical count varint at the gossip layer), fork-style batches with
//! non-monotonic heights ([1,1], [2], [1,3], [0], [1, 999999] — the
//! precondition inputs), and the honest anchors (sequential blocks accepted,
//! duplicate batch = identical-chain no-op, trailing bytes after a well-formed
//! batch ignored, state advances).
//!
//! Drill 3 — follower node: the TIP payload corpus (truncated, short hash,
//! non-canonical height varint, zero height + zero hash, trailing bytes after
//! the hash, honest announcements before and after the tip grows), each pinned
//! as silent-ignore vs a GET pull from my_h+1.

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
    frame, hello_decode, hello_encode, unframe, MSG_BLKS, MSG_BLOCK, MSG_GET, MSG_HELLO, MSG_NAK,
    MSG_TIP, PROTOCOL_VERSION, ROLE_FOLLOWER, ROLE_ORDERING,
};
use tnet_core::START_BITS;

/// Window granted to a probe that must produce NO wire reaction. Any GET the
/// node would send arrives within milliseconds of the probe (the reaction is
/// synchronous in the connection loop), so 1.5s is a wide margin on loopback.
const SILENT_WINDOW: Duration = Duration::from_millis(1500);
/// Window granted to a probe that must produce a specific frame (GET / TIP /
/// BLKS / NAK answers).
const ANSWER_WINDOW: Duration = Duration::from_secs(5);
/// The exact NAK reason the ordering GET handler answers out-of-range heights with.
const NAK_BEYOND_TIP: &[u8] = b"height beyond tip";

// ---------------- TLS session plumbing (the planes are TLS-only now) ----------------

/// One live gossip session on the test side: the node-dial face is
/// `common::node_tls::Link` (StreamOwned<ClientConnection, TcpStream>) and
/// the fake-ordering accept face is StreamOwned<ServerConnection, TcpStream>.
/// Both are full-duplex Read+Write with the read timeout riding the
/// underlying socket, which is everything the framed-IO helpers need.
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
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake ordering listener");
    let addr = listener
        .local_addr()
        .expect("fake ordering local_addr")
        .to_string();
    FakeTlsOrdering {
        listener,
        addr,
        config: Arc::new(config),
        pin: format!("peer={fp}"),
    }
}

/// Accept the follower's outbound dial and complete the TLS 1.3 server
/// handshake (the node wraps its dial BEFORE any frame flows).
fn accept_tls(
    listener: &TcpListener,
    config: &Arc<rustls::ServerConfig>,
    what: &str,
) -> rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream> {
    let (sock, _) = listener
        .accept()
        .unwrap_or_else(|e| panic!("{what}: accept follower: {e}"));
    let conn = rustls::ServerConnection::new(Arc::clone(config))
        .expect("fake tls server conn");
    let mut stream = rustls::StreamOwned::new(conn, sock);
    let _ = stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(10)));
    let started = Instant::now();
    while stream.conn.is_handshaking() {
        if started.elapsed() > Duration::from_secs(30) {
            panic!("{what}: fake tls handshake exceeded 30s");
        }
        let (rd, wr) = stream
            .conn
            .complete_io(&mut stream.sock)
            .unwrap_or_else(|e| panic!("{what}: fake tls handshake: {e}"));
        if rd == 0 && wr == 0 {
            panic!("{what}: fake tls handshake stalled");
        }
    }
    stream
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
            // the no-consumer gossip case rides `:0` directly
            // (an explicit address is only passed when the drill dials it)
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
    rpc_raw_within(addr, request, Duration::from_secs(30))
}

/// The same call with an explicit read budget. The hit verb needs the long
/// form: it broadcasts the accepted block to every registered fan BEFORE it
/// writes the hitr line, and that broadcast ride on the fan session's TLS
/// mutex — a purely scripted (silent) fan leaves the node's reader parked
/// for the full 60s gossip idle timeout, so the response waits out that
/// stall. A real follower wakes its reader every 10s with its TIP cadence;
/// this corpus's scripted session pins protocol outcomes, not keepalive
/// liveness, so the budget simply outlasts the stall.
fn rpc_raw_within(addr: &str, request: &str, read_timeout: Duration) -> Value {
    let mut stream = common::node_tls::dial(addr)
        .unwrap_or_else(|e| panic!("connect node rpc: {e}"));
    stream
        .sock
        .set_read_timeout(Some(read_timeout))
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

/// The node's tip as (height, hash hex) via the {"tip"} verb (answered at
/// every height including the genesis height 0).
fn tip_of(addr: &str) -> (u64, String) {
    let v = rpc_raw(addr, r#"{"tip":null}"#);
    let tip = v
        .get("tip")
        .cloned()
        .unwrap_or_else(|| panic!("tip response missing tip object: {v}"));
    (
        tip.get("height")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("tip missing height: {tip}")),
        tip.get("hash")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("tip missing hash: {tip}"))
            .to_string(),
    )
}

fn assert_tip(addr: &str, want_h: u64, want_hash_hex: &str, what: &str) {
    let (h, hash) = tip_of(addr);
    assert_eq!(h, want_h, "{what}: tip height moved against the corpus expectation");
    assert_eq!(hash, want_hash_hex, "{what}: tip hash moved against the corpus expectation");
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
        "frameshape-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create temp dir: {e}"));
    dir
}

/// Poll the node's stderr log until a line containing `needle` shows up
/// (eprintln is unbuffered, so the line is on disk as soon as the node
/// processed the probe). This pins WHICH mechanism handled a corpus input,
/// not just that something happened.
fn wait_stderr_line(data_dir: &Path, needle: &str, what: &str) {
    let path = data_dir.join("node.err.log");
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
    panic!("{what}: stderr line containing {needle:?} never appeared within 10s; log tail: {last:?}");
}

// ---------------- varint helpers (wire shapes, all literal-driven) ----------------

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

/// Parse the varint at *pos (advanced past it). Panics on overrun: answers
/// are asserted on, so a short payload is a test failure, not a soft miss.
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

/// Parse the single leading varint of a node answer (GET's `from`, BLKS count).
fn take_varint(buf: &[u8]) -> u64 {
    take_varint_at(buf, &mut 0)
}

// ---------------- frame helpers ----------------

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

/// Read exactly one frame; a timeout is a test failure (an answer was
/// required by the corpus expectation).
fn read_frame_expect<S: GossipSession>(stream: &mut S, secs: u64, what: &str) -> (u8, Vec<u8>) {
    stream
        .set_read_timeout_opt(Some(Duration::from_secs(secs)));
    match read_frame(stream) {
        Ok(f) => f,
        Err(e) => panic!("{what}: expected a frame within {secs}s, got io error: {e}"),
    }
}

/// Collect every frame arriving within the window. A quiet timeout ends the
/// window (that is the "no reaction" outcome for silent probes); a real
/// socket failure is a test failure.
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

/// Corpus expectation: this probe produced no wire reaction at all (the node
/// may still emit its cadence TIP on the follower, which is ignored here).
fn assert_no_get<S: GossipSession>(sock: &mut S, what: &str) {
    let got = collect_frames(sock, SILENT_WINDOW);
    assert!(
        !got.iter().any(|(m, _)| *m == MSG_GET),
        "{what}: expected a silent drop but the node pulled a branch: {:?}",
        got
    );
}

/// Corpus expectation: the node answered with a GET pull for `want_from`.
fn assert_get_from<S: GossipSession>(sock: &mut S, want_from: u64, what: &str) {
    let got = collect_frames(sock, ANSWER_WINDOW);
    let pulls: Vec<u64> = got
        .iter()
        .filter(|(m, _)| *m == MSG_GET)
        .map(|(_, p)| take_varint(p))
        .collect();
    assert!(
        pulls.contains(&want_from),
        "{what}: expected GET from={want_from}, observed frames: {:?}",
        got
    );
}

/// Read the socket until EOF; panic if the peer is STILL open after cap_secs
/// (used where the node must have dropped a hostile connection). Under TLS a
/// server drop surfaces as Ok(0) (close_notify) or the abrupt-EOF error
/// family — both are the EOF face.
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

/// A 32-byte placeholder hash for hostile announcements (never the real tip).
fn fake_hash32() -> [u8; 32] {
    [0xe2; 32]
}

/// Mine one block by submitting an honestly assembled face through the rpc
/// hit verb; returns (hash hex, tip hash hex after acceptance).
fn rpc_mine_one(addr: &str, height: u64, prev_hex: &str) -> String {
    let (face, hash) = build_face(height, prev_hex, now_unix() + height);
    let hit = rpc_raw_within(addr, &format!(r#"{{"hit":{{"face":"{}"}}}}"#, to_hex(&face)), Duration::from_secs(90));
    assert_eq!(
        hit.get("hitr")
            .and_then(|x| x.get("ok"))
            .and_then(Value::as_bool),
        Some(true),
        "h={height}: honest face must be accepted by the rpc hit verb: {hit}"
    );
    assert_eq!(
        hit.pointer("/hitr/hash").and_then(Value::as_str),
        Some(to_hex(&hash).as_str()),
        "h={height}: hitr hash must echo the hash we computed"
    );
    to_hex(&hash)
}

// ---------------- fake ordering listener (for follower drills) ----------------

/// Bind the TLS fake-ordering face the follower will connect out to; the
/// bound socket IS the port reservation (held for the whole drill), and the
/// follower dials it with the returned pin.
fn bind_fake_ordering() -> FakeTlsOrdering {
    bind_fake_tls_ordering()
}

/// Accept the follower's outbound connection (TLS 1.3 handshake first) and
/// run the greeting half of the handshake: the follower sends its Hello
/// first, we answer with ours, then the follower announces its tip. Returns
/// the live session.
fn accept_follower_session(
    listener: &TcpListener,
    config: &Arc<rustls::ServerConfig>,
    anchor: [u8; 32],
) -> rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream> {
    let mut sock = accept_tls(listener, config, "follower accept");
    let (mtype, payload) = read_frame_expect(&mut sock, 10, "follower Hello");
    assert_eq!(mtype, MSG_HELLO, "first frame from the follower must be Hello");
    let (cid, ver, role) =
        hello_decode(&payload).unwrap_or_else(|e| panic!("follower hello payload: {e}"));
    assert_eq!(cid, CHAIN_ID_TESTNET, "follower hello chain_id");
    assert_eq!(ver, PROTOCOL_VERSION, "follower hello wire version");
    assert_eq!(role, ROLE_FOLLOWER, "follower hello role");
    write_frame(&mut sock, MSG_HELLO, &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_ORDERING));
    // the follower announces its tip immediately after the handshake completes
    let (mtype, tip_payload) = read_frame_expect(&mut sock, 10, "initial follower tip announce");
    assert_eq!(mtype, MSG_TIP, "post-handshake announce must be TIP");
    let mut want = varint(0);
    want.extend_from_slice(&anchor);
    assert_eq!(
        tip_payload, want,
        "fresh follower must announce exactly varint(0) || genesis anchor"
    );
    sock
}

// ---------------- client-side handshake against a real ordering node ----------------

/// A live ordering gossip session shared with its keepalive thread. TLS
/// sessions cannot be split, so reader (the corpus probes) and writer (the
/// keepalive) share the session through Arc<Mutex>.
type OrderingSession = Arc<std::sync::Mutex<common::node_tls::Link>>;

/// Connect to the ordering gossip port (pinned TLS 1.3 — the gossip plane is
/// TLS-only under the mainnet identity) and complete the handshake (the node
/// speaks first on inbound connections). Returns the live session.
///
/// The session carries the real-fan keepalive: a follower announces its TIP
/// every 10s of idle (TIP_CADENCE_S, the follower conn loop's own face), and
/// the ordering's conn loop + fan broadcast are written around that cadence
/// — the node-side fan write rides the same TLS session mutex the conn loop
/// parks on, so a scripted fan that never speaks leaves every broadcast
/// waiting behind a fully-idle reader. The keepalive thread announces an
/// empty TIP on the real cadence (the ordering answers with its own tip and
/// ignores the payload), exactly the wire a genuine follower puts up.
fn dial_ordering(gossip_addr: &str) -> OrderingSession {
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
    let sess: OrderingSession = Arc::new(std::sync::Mutex::new(sock));
    let weak = Arc::downgrade(&sess);
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(5));
        let Some(sess) = weak.upgrade() else { break };
        let mut g = sess.lock().unwrap_or_else(|p| p.into_inner());
        let _ = g.write_all(&frame(MSG_TIP, &[]));
        let _ = g.flush();
        drop(g);
    });
    sess
}

/// Lock the session for one framed I/O step (the keepalive thread shares it).
fn lock_sess(sess: &OrderingSession) -> std::sync::MutexGuard<'_, common::node_tls::Link> {
    sess.lock().unwrap_or_else(|p| p.into_inner())
}

/// One GET probe on a live ordering session plus its single answer; returns
/// (mtype, payload). Cadence TIP echoes (the keepalive's own announcements
/// answered by the node) are not the answer and are skipped.
fn get_probe(sess: &OrderingSession, from_payload: &[u8], what: &str) -> (u8, Vec<u8>) {
    let mut sock = lock_sess(sess);
    write_frame(&mut *sock, MSG_GET, from_payload);
    loop {
        let (mtype, payload) = read_frame_expect(&mut *sock, 10, what);
        if mtype == MSG_TIP {
            continue;
        }
        return (mtype, payload);
    }
}

fn expect_nak(payload: &[u8], what: &str) {
    assert_eq!(
        payload, NAK_BEYOND_TIP,
        "{what}: expected the exact NAK reason {NAK_BEYOND_TIP:?}, got {payload:?}"
    );
}

/// Verify a BLKS answer carries exactly one decodable block whose hash equals
/// `want_hash`; returns the raw answer payload (for byte-equality pins).
fn expect_blks_one(mtype: u8, payload: &[u8], want_hash: [u8; 32], what: &str) -> Vec<u8> {
    assert_eq!(mtype, MSG_BLKS, "{what}: expected a BLKS answer, got mtype {mtype}");
    let mut pos = 0usize;
    let count = take_varint_at(payload, &mut pos);
    assert_eq!(count, 1, "{what}: GET at the tip must answer exactly one block, got {count}");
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
        "{what}: the answered block must be exactly the tip block"
    );
    payload.to_vec()
}

// ================= drill 1: ordering node — GET heights, frame garbage, session =================

#[test]
fn frame_shape_ordering_get_and_session_corpus() {
    let _lock = common::FleetLock::acquire("frame_shape_ordering_get_and_session_corpus");
    let dir = unique_temp_dir("ordering");
    let (anchor, anchor_hex) = genesis_anchor();

    let mut node = Kid { node: None };
    // both ports ride `:0`, and BOTH addresses are learned
    // off the node's own listening lines (bind precedes the print — the
    // learn IS the readiness; the old rpc + gossip connect-probe polls are
    // gone). the gossip address is dialed all over this corpus, so it must
    // be learned, not guessed.
    let stdout = node.spawn("ordering", &dir, Some("127.0.0.1:0"), None, None);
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
    assert_tip(&rpc, 0, &anchor_hex, "fresh ordering");

    // ---------- GET height corpus on a FRESH node (tip 0): every entry NAKs ----------
    let sess = dial_ordering(&gossip);
    // G1: from=0 — explicitly outside the servable range
    let (m, p) = get_probe(&sess, &[0x00], "G1 GET from=0");
    assert_eq!(m, MSG_NAK, "G1: from=0 must NAK");
    expect_nak(&p, "G1");
    // G2: from=1 on a fresh node — beyond tip (nothing is servable yet)
    let (m, p) = get_probe(&sess, &[0x01], "G2 GET from=1 fresh");
    assert_eq!(m, MSG_NAK, "G2: from=1 beyond tip must NAK");
    expect_nak(&p, "G2");
    // G3: from=u64::MAX (canonical 10-byte varint) — far beyond tip
    let (m, p) = get_probe(&sess, &varint(u64::MAX), "G3 GET from=u64::MAX");
    assert_eq!(m, MSG_NAK, "G3: from=u64::MAX must NAK");
    expect_nak(&p, "G3");
    // G4: empty payload — the height varint is truncated; the handler's
    // unwrap_or(0) fallback lands on from=0, which NAKs
    let (m, p) = get_probe(&sess, &[], "G4 GET empty payload");
    assert_eq!(m, MSG_NAK, "G4: empty GET payload must NAK (fallback from=0)");
    expect_nak(&p, "G4");
    // G5: an 11-byte varint (overlong, exceeds u64) — same fallback path as G4
    let (m, p) = get_probe(&sess, &[0xff; 11], "G5 GET overlong varint");
    assert_eq!(m, MSG_NAK, "G5: overlong varint must NAK (fallback from=0)");
    expect_nak(&p, "G5");
    // G6: non-canonical encoding of from=1 (0x81 0x00) — the gossip-layer
    // varint reader accepts non-shortest forms, so this parses as from=1 and
    // still NAKs on a fresh node (contrast with the SPEC-14 canonicality
    // enforced INSIDE block faces, pinned as A9 in drill 2)
    let (m, p) = get_probe(&sess, &[0x81, 0x00], "G6 GET non-canonical from=1");
    assert_eq!(m, MSG_NAK, "G6: non-canonical from=1 parses (gossip layer is lenient) and must NAK on a fresh node");
    expect_nak(&p, "G6");
    println!("frame-shape: GET corpus on a fresh node: 6/6 NAKed with the exact reason");

    // ---------- transport-frame garbage: each input kills only ITS connection ----------
    // The gossip plane is TLS-only now, so the garbage rides INSIDE a
    // completed pinned TLS session (the transport gate wraps first, the
    // protocol layer beneath is unchanged — same pinned mechanisms, same
    // stderr lines). F1: raw ASCII junk as the first frame — the first 4
    // bytes are read as a declared length ("junk" = 0x6b6e756b LE, far out
    // of range) and the handshake drops.
    {
        let mut s = common::node_tls::dial(&gossip).expect("dial gossip");
        s.write_all(b"junkjunkjunk").expect("send junk");
        wait_eof(s, "F1 junk first frame", 10);
        wait_stderr_line(&dir, "frame length 1802401130 out of range", "F1");
    }
    assert_tip(&rpc, 0, &anchor_hex, "after F1");
    // F2: a well-formed hello frame whose version byte is 99 — unframe
    // rejects, the handshake drops.
    {
        let mut s = common::node_tls::dial(&gossip).expect("dial gossip");
        let mut hello = frame(MSG_HELLO, &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER));
        hello[4] = 99;
        s.write_all(&hello).expect("send bad version frame");
        wait_eof(s, "F2 bad version byte", 10);
        wait_stderr_line(&dir, "frame decode", "F2");
    }
    assert_tip(&rpc, 0, &anchor_hex, "after F2");
    // F3: a frame declaring length 1 (below the minimum of 2) — out of range.
    {
        let mut s = common::node_tls::dial(&gossip).expect("dial gossip");
        s.write_all(&[0x01, 0x00, 0x00, 0x00]).expect("send tiny length");
        wait_eof(s, "F3 declared length 1", 10);
        wait_stderr_line(&dir, "frame length 1 out of range", "F3");
    }
    assert_tip(&rpc, 0, &anchor_hex, "after F3");
    // F4: a frame declaring a 10-byte body that never arrives, then FIN — the
    // body read fails fast and the connection drops. TLS has no shutdown
    // half-write: close_notify IS the FIN face.
    {
        let mut s = common::node_tls::dial(&gossip).expect("dial gossip");
        s.write_all(&[0x0a, 0x00, 0x00, 0x00]).expect("send declared length");
        s.flush().expect("flush declared length");
        s.conn.send_close_notify();
        s.flush().expect("flush close_notify");
        wait_eof(s, "F4 declared body never sent", 10);
        wait_stderr_line(&dir, "frame body recv", "F4");
    }
    assert_tip(&rpc, 0, &anchor_hex, "after F4");
    println!("frame-shape: transport garbage corpus: 4/4 dropped with pinned mechanisms, tip unmoved");

    // ---------- recovery: a fresh honest handshake + TIP exchange works ----------
    let sess = dial_ordering(&gossip);
    write_frame(&mut *lock_sess(&sess), MSG_TIP, &[]);
    let (m, p) = read_frame_expect(&mut *lock_sess(&sess), 10, "R1 honest TIP exchange");
    let mut want_tip0 = varint(0);
    want_tip0.extend_from_slice(&anchor);
    assert_eq!(m, MSG_TIP, "R1: expected a TIP answer");
    assert_eq!(p, want_tip0, "R1: the tip answer must be exactly varint(0) || genesis anchor");
    println!("frame-shape: R1 session recovered after transport garbage (honest tip exchange)");

    // ---------- mid-session hostility that must NOT kill the session ----------
    // R2: an unknown mtype with valid framing is ignored loudly; the SAME
    // session still answers the next honest request.
    write_frame(&mut *lock_sess(&sess), 0x7f, b"junk payload");
    write_frame(&mut *lock_sess(&sess), MSG_TIP, &[]);
    let (m, p) = read_frame_expect(&mut *lock_sess(&sess), 10, "R2 tip after unknown mtype");
    assert_eq!(m, MSG_TIP, "R2: unknown mtype must not be answered and must not kill the session");
    assert_eq!(p, want_tip0, "R2: the tip answer after the unknown frame must be byte-identical");
    wait_stderr_line(&dir, "unexpected mtype 127 from", "R2");
    // R3: a duplicate Hello mid-session lands in the same ignore arm (the
    // handshake is never re-run) and the session keeps serving.
    write_frame(&mut *lock_sess(&sess), MSG_HELLO, &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER));
    write_frame(&mut *lock_sess(&sess), MSG_TIP, &[]);
    let (m, p) = read_frame_expect(&mut *lock_sess(&sess), 10, "R3 tip after duplicate hello");
    assert_eq!(m, MSG_TIP, "R3: duplicate Hello must not kill the session");
    assert_eq!(p, want_tip0, "R3: tip answer unchanged after the duplicate Hello");
    wait_stderr_line(&dir, "unexpected mtype 1 from", "R3");
    println!("frame-shape: R2/R3 mid-session hostility ignored, session kept serving");

    // ---------- honest anchor: mine h=1, then GET at the tip ----------
    let h1_hex = rpc_mine_one(&rpc, 1, &anchor_hex);
    let mut h1 = [0u8; 32];
    h1.copy_from_slice(&hex_to_bytes(&h1_hex).expect("h1 hex"));
    // M1: the accepted block is broadcast to registered fans — our honest
    // session IS one, so exactly one MSG_BLOCK must arrive.
    let bc = collect_frames(&mut *lock_sess(&sess), ANSWER_WINDOW);
    assert_eq!(
        bc.iter().filter(|(m, _)| *m == MSG_BLOCK).count(),
        1,
        "M1: exactly one MSG_BLOCK broadcast must reach the fan, got {bc:?}"
    );
    let tip1 = (1u64, h1_hex.clone());
    assert_eq!(tip_of(&rpc), tip1, "M1: tip must sit at h=1 after the honest hit");

    // G7: from=1 == tip — answered with a BLKS carrying exactly the tip block
    let g7 = get_probe(&sess, &[0x01], "G7 GET from=tip");
    let g7_payload = expect_blks_one(g7.0, &g7.1, h1, "G7");
    // G8: from=2 == tip+1 — NAK
    let (m, p) = get_probe(&sess, &[0x02], "G8 GET from=tip+1");
    assert_eq!(m, MSG_NAK, "G8: from=tip+1 must NAK");
    expect_nak(&p, "G8");
    // G9: non-canonical from=1 — the lenient gossip-layer parse yields the
    // byte-identical BLKS answer
    let g9 = get_probe(&sess, &[0x81, 0x00], "G9 GET non-canonical from=1");
    let g9_payload = expect_blks_one(g9.0, &g9.1, h1, "G9");
    assert_eq!(
        g7_payload, g9_payload,
        "G9: canonical and non-canonical encodings of from=1 must answer byte-identical BLKS"
    );
    println!("frame-shape: GET at tip answered honestly (7/6/9 pinned), tip+1 NAKed");

    // ---------- final honesty anchor ----------
    assert_tip(&rpc, 1, &h1_hex, "final");
    let status = rpc_raw(&rpc, r#"{"status":{}}"#);
    assert!(
        status.get("status").is_some(),
        "final: the status snapshot must still answer after the whole corpus: {status}"
    );
    println!("frame-shape: ordering corpus complete — node alive, tip 1, all outcomes pinned");
}

// ================= drill 2: follower node — BLKS shape + fork-height corpus =================

#[test]
fn frame_shape_follower_blks_corpus() {
    let _lock = common::FleetLock::acquire("frame_shape_follower_blks_corpus");
    let dir = unique_temp_dir("follower_blks");
    // bind_fake_ordering HOLDS its listener (never dropped
    // before the address is consumed), so there is no window — the
    // fake-endpoint direct-bind is the settled shape here.
    let fake = bind_fake_ordering();
    let (anchor, anchor_hex) = genesis_anchor();

    let mut fol = Kid { node: None };
    // the follower's rpc rides `:0` and is learned off its
    // own listening line (the learn IS the readiness); its own gossip
    // listener has no consumer, so it rides `:0` via the None branch; the
    // held fake-ordering address is the real `--peer` target, pinned to the
    // fake's certificate (a dial without a pin is refused on the TLS-only
    // network).
    let stdout = fol.spawn("follower", &dir, None, Some(&fake.addr), Some(&fake.pin));
    let rpc = common::wait_listening_port(
        &stdout,
        "node rpc listening on ",
        &dir.join("node.err.log"),
    );
    common::node_tls::register(&dir, &[&rpc]);
    let mut sess = accept_follower_session(&fake.listener, &fake.config, anchor);
    assert_tip(&rpc, 0, &anchor_hex, "fresh follower");

    // the honest h=1 face the corpus probes slice against (only ever APPLIED
    // in phase D, where the tip is expected to move)
    let (h1_face, h1_hash) = build_face(1, &anchor_hex, now_unix() + 1);

    // ---------- phase A: parse-layer drops (batch never reaches fork logic) ----------
    // Every case writes one BLKS frame whose SHAPE is hostile; the pinned
    // outcome is: the parser drops the whole batch ("malformed BLKS ignored"
    // on stderr — or the empty-batch line for A1), NO branch pull happens,
    // and the tip stays at 0.
    let mut a = |payload: Vec<u8>, pin: &str, what: &str| {
        write_frame(&mut sess, MSG_BLKS, &payload);
        wait_stderr_line(&dir, pin, what);
        assert_no_get(&mut sess, what);
    };
    // A1: count=0 — an empty batch is a valid parse and explicitly ignored
    a(varint(0), "empty BLKS ignored", "A1 count=0");
    // A2: count=1 with len=0 — a zero-length face cannot decode
    a({
        let mut p = varint(1);
        p.push(0x00);
        p
    }, "malformed BLKS ignored", "A2 count=1 len=0");
    // A3: count=u64::MAX with no body — the first per-block len read runs off
    // the payload; the loop is bounded by the payload, so this terminates
    a(varint(u64::MAX), "malformed BLKS ignored", "A3 count=u64::MAX empty body");
    // A3b: count=u64::MAX RIDING ONE VALID FACE — the batch still drops at the
    // next len read (a huge count cannot smuggle a valid prefix through)
    a({
        let mut p = varint(u64::MAX);
        put_varint(&mut p, h1_face.len() as u64);
        p.extend_from_slice(&h1_face);
        p
    }, "malformed BLKS ignored", "A3b count=u64::MAX + valid face");
    // A4: len=u64::MAX (canonical 10-byte varint) — the u64::MAX wrap probe: the
    // parser's pos.checked_add(len) must overflow to None, not wrap
    a({
        let mut p = varint(1);
        p.extend_from_slice(&varint(u64::MAX));
        p
    }, "malformed BLKS ignored", "A4 len=u64::MAX wrap probe");
    // A5: len = face.len()+1 — bounds check (end > payload.len()) rejects
    a({
        let mut p = varint(1);
        put_varint(&mut p, h1_face.len() as u64 + 1);
        p.extend_from_slice(&h1_face);
        p
    }, "malformed BLKS ignored", "A5 len=face+1");
    // A6: len = face.len()-1 — a strict prefix of the face fails face decode
    a({
        let mut p = varint(1);
        put_varint(&mut p, h1_face.len() as u64 - 1);
        p.extend_from_slice(&h1_face[..h1_face.len() - 1]);
        p
    }, "malformed BLKS ignored", "A6 len=face-1");
    // A7: two PARTIAL blocks — the first slice (a 10-byte face prefix) fails
    // decode, and one bad member drops the whole batch
    a({
        let mut p = varint(2);
        put_varint(&mut p, 10);
        put_varint(&mut p, h1_face.len() as u64 - 10);
        p.extend_from_slice(&h1_face);
        p
    }, "malformed BLKS ignored", "A7 two partial blocks");
    // A8: duplicate lengths — the first entry decodes the honest face, the
    // second (0xFF filler) cannot even start a varint; all-or-nothing parsing
    a({
        let mut p = varint(2);
        put_varint(&mut p, h1_face.len() as u64);
        p.extend_from_slice(&h1_face);
        put_varint(&mut p, h1_face.len() as u64);
        p.extend_from_slice(&vec![0xff; h1_face.len()]);
        p
    }, "malformed BLKS ignored", "A8 duplicate lengths, second face poison");
    // A9: a NON-CANONICAL varint INSIDE a face (height 1 spelled 0x81 0x00) —
    // the wire codec enforces shortest-form (SPEC-14) and the whole batch drops
    a({
        let mut spliced = vec![0x81, 0x00];
        spliced.extend_from_slice(&h1_face[1..]);
        let mut p = varint(1);
        put_varint(&mut p, spliced.len() as u64);
        p.extend_from_slice(&spliced);
        p
    }, "malformed BLKS ignored", "A9 non-canonical varint inside face");
    // A10: a NON-CANONICAL count varint (1 spelled 0x81 0x00) — the
    // gossip-layer count parse accepts it (contrast with A9), then the
    // zero-length face drops the batch
    a({
        let mut p = vec![0x81, 0x00];
        p.push(0x00);
        p
    }, "malformed BLKS ignored", "A10 non-canonical count varint");
    assert_tip(&rpc, 0, &anchor_hex, "after phase A");
    println!("frame-shape: BLKS parse corpus: 11 drops pinned, no branch pull, tip 0");

    // ---------- phase B: non-fork-shaped batches trigger a branch pull ----------
    // B1: a single block at height 2 (neither sequential nor fork-shaped) —
    // the follower asks for the whole branch from height 1
    {
        let (face, _) = build_face(2, &to_hex(&[0xab; 32]), now_unix() + 2);
        let mut p = varint(1);
        put_varint(&mut p, face.len() as u64);
        p.extend_from_slice(&face);
        write_frame(&mut sess, MSG_BLKS, &p);
        assert_get_from(&mut sess, 1, "B1 single block at height 2");
    }
    // B2: a single block at height 0 — same whole-branch precondition
    {
        let (face, _) = build_face(0, &to_hex(&[0xab; 32]), now_unix() + 3);
        let mut p = varint(1);
        put_varint(&mut p, face.len() as u64);
        p.extend_from_slice(&face);
        write_frame(&mut sess, MSG_BLKS, &p);
        assert_get_from(&mut sess, 1, "B2 single block at height 0");
    }
    assert_tip(&rpc, 0, &anchor_hex, "after phase B");
    println!("frame-shape: non-fork-shaped batches ([2], [0]) pulled the branch from h=1, tip 0");

    // ---------- phase C: fork-shaped batches violating heights 1..=n ----------
    // These claim to be the branch from height 1 but carry non-monotonic
    // heights; the height-monotonicity precondition drops each one BEFORE any
    // hash-vec indexing (the exact inputs that panicked the naive scan).
    let mut fork_batch = |heights: &[u64], what: &str, pin: String| {
        let mut p = varint(heights.len() as u64);
        for (i, h) in heights.iter().enumerate() {
            let (face, _) = build_face(*h, &to_hex(&[0xab; 32]), now_unix() + 10 + i as u64);
            put_varint(&mut p, face.len() as u64);
            p.extend_from_slice(&face);
        }
        write_frame(&mut sess, MSG_BLKS, &p);
        wait_stderr_line(&dir, &pin, what);
        assert_no_get(&mut sess, what);
    };
    fork_batch(&[1, 1], "heights [1,1]", "fork batch height 1 at position 2 (want 2)".to_string());
    fork_batch(&[1, 3], "heights [1,3]", "fork batch height 3 at position 2 (want 2)".to_string());
    fork_batch(&[1, 999999], "heights [1,999999]", "fork batch height 999999 at position 2 (want 2)".to_string());
    assert_tip(&rpc, 0, &anchor_hex, "after phase C");
    println!("frame-shape: fork-shaped corpus ([1,1], [1,3], [1,999999]) dropped by the height precondition, tip 0");

    // ---------- phase D: honest anchors (the tip moves only here) ----------
    // D1: count=1 with the EXACT face length — honest h=1 on the genesis
    // anchor applies and the tip advances to 1
    {
        let mut p = varint(1);
        put_varint(&mut p, h1_face.len() as u64);
        p.extend_from_slice(&h1_face);
        write_frame(&mut sess, MSG_BLKS, &p);
        assert_no_get(&mut sess, "D1 honest h=1 batch");
        assert_tip(&rpc, 1, &to_hex(&h1_hash), "D1");
    }
    println!("frame-shape: D1 honest h=1 applied, tip 1");
    // D2: the SAME batch again — height 1 is no longer my_h+1, so this lands
    // in fork resolution, finds the chains identical, and no-ops silently
    {
        let mut p = varint(1);
        put_varint(&mut p, h1_face.len() as u64);
        p.extend_from_slice(&h1_face);
        write_frame(&mut sess, MSG_BLKS, &p);
        assert_no_get(&mut sess, "D2 duplicate of the held block");
        wait_stderr_line(&dir, "no rollback needed (chains identical)", "D2");
        assert_tip(&rpc, 1, &to_hex(&h1_hash), "D2");
    }
    println!("frame-shape: D2 duplicate batch = identical-chain no-op, tip stays 1");
    // D3: a NON-CANONICAL count varint (1 spelled 0x81 0x00) riding an honest
    // h=2 face — the gossip-layer parse accepts the count end-to-end and the
    // sequential batch applies (the positive counterpart of A10)
    let (h2_face, h2_hash) = build_face(2, &to_hex(&h1_hash), now_unix() + 2);
    {
        let mut p = vec![0x81, 0x00];
        put_varint(&mut p, h2_face.len() as u64);
        p.extend_from_slice(&h2_face);
        write_frame(&mut sess, MSG_BLKS, &p);
        assert_no_get(&mut sess, "D3 non-canonical count + honest h=2");
        assert_tip(&rpc, 2, &to_hex(&h2_hash), "D3");
    }
    println!("frame-shape: D3 non-canonical count accepted end-to-end, tip 2");
    // D4: an honest h=3 batch followed by 16 junk bytes — the length-driven
    // parser consumes exactly the declared face and ignores the tail; the
    // batch applies
    let (h3_face, h3_hash) = build_face(3, &to_hex(&h2_hash), now_unix() + 3);
    {
        let mut p = varint(1);
        put_varint(&mut p, h3_face.len() as u64);
        p.extend_from_slice(&h3_face);
        p.extend_from_slice(&[0xa5; 16]);
        write_frame(&mut sess, MSG_BLKS, &p);
        assert_no_get(&mut sess, "D4 honest h=3 + trailing junk");
        assert_tip(&rpc, 3, &to_hex(&h3_hash), "D4");
    }
    println!("frame-shape: D4 trailing bytes after a well-formed batch ignored, tip 3");

    // ---------- final honesty anchor ----------
    assert_tip(&rpc, 3, &to_hex(&h3_hash), "final");
    let status = rpc_raw(&rpc, r#"{"status":{}}"#);
    assert!(
        status.get("status").is_some(),
        "final: the follower status snapshot must still answer: {status}"
    );
    println!("frame-shape: follower BLKS corpus complete — node alive, tip 3, all outcomes pinned");
}

// ================= drill 3: follower node — TIP payload corpus =================

#[test]
fn frame_shape_follower_tip_corpus() {
    let _lock = common::FleetLock::acquire("frame_shape_follower_tip_corpus");
    let dir = unique_temp_dir("follower_tip");
    // bind_fake_ordering HOLDS its listener (never dropped
    // before the address is consumed), so there is no window — the
    // fake-endpoint direct-bind is the settled shape here.
    let fake = bind_fake_ordering();
    let (anchor, anchor_hex) = genesis_anchor();

    let mut fol = Kid { node: None };
    // the follower's rpc rides `:0` and is learned off its
    // own listening line (the learn IS the readiness); its own gossip
    // listener has no consumer, so it rides `:0` via the None branch; the
    // held fake-ordering address is the real `--peer` target, pinned to the
    // fake's certificate (a dial without a pin is refused on the TLS-only
    // network).
    let stdout = fol.spawn("follower", &dir, None, Some(&fake.addr), Some(&fake.pin));
    let rpc = common::wait_listening_port(
        &stdout,
        "node rpc listening on ",
        &dir.join("node.err.log"),
    );
    common::node_tls::register(&dir, &[&rpc]);
    let mut sess = accept_follower_session(&fake.listener, &fake.config, anchor);
    assert_tip(&rpc, 0, &anchor_hex, "fresh follower");

    let tip_frame = |height: u64, hash: &[u8; 32]| {
        let mut p = varint(height);
        p.extend_from_slice(hash);
        p
    };

    // ---------- malformed TIP payloads: silent ignore ----------
    // T1: height varint with NO hash bytes at all
    write_frame(&mut sess, MSG_TIP, &varint(5));
    wait_stderr_line(&dir, "malformed TIP ignored", "T1");
    assert_no_get(&mut sess, "T1 tip without hash");
    // T2: a hash truncated to 31 of the required 32 bytes
    write_frame(&mut sess, MSG_TIP, &{
        let mut p = varint(3);
        p.extend_from_slice(&fake_hash32()[..31]);
        p
    });
    wait_stderr_line(&dir, "malformed TIP ignored", "T2");
    assert_no_get(&mut sess, "T2 tip with 31-byte hash");
    assert_tip(&rpc, 0, &anchor_hex, "after T1/T2");
    println!("frame-shape: truncated TIP payloads silently ignored, tip 0");

    // ---------- non-canonical + zero-height announcements ----------
    // T3: height 0 spelled non-canonically (0x80 0x00) with a WRONG hash —
    // the gossip-layer varint accepts non-shortest forms, so this parses as a
    // legitimate equal-height announcement whose hash disagrees: the follower
    // pulls the whole branch (the decisive contrast with a canonicality gate,
    // which would have made this a silent malformed-drop instead)
    write_frame(&mut sess, MSG_TIP, &{
        let mut p = vec![0x80, 0x00];
        p.extend_from_slice(&[0u8; 32]);
        p
    });
    assert_get_from(&mut sess, 1, "T3 non-canonical height 0 + zero hash");
    // T4: the canonical control — height 0, zero hash — must behave identically
    write_frame(&mut sess, MSG_TIP, &tip_frame(0, &[0u8; 32]));
    assert_get_from(&mut sess, 1, "T4 canonical height 0 + zero hash");
    // T5: an honest-shaped announcement of a far tip (999) — the follower
    // pulls from ITS OWN tip+1, not from the announced height
    write_frame(&mut sess, MSG_TIP, &tip_frame(999, &fake_hash32()));
    assert_get_from(&mut sess, 1, "T5 far-tip announcement");
    assert_tip(&rpc, 0, &anchor_hex, "after T3-T5");
    println!("frame-shape: disagreeing TIP announcements (non-canonical 0, zero hash, far tip) each pulled from h=1, tip 0");

    // ---------- trailing bytes after the 32-byte hash ----------
    // T6: a well-formed announcement followed by 8 junk bytes — the parser
    // consumes varint+32B and ignores the tail (decisive wrong-hash variant:
    // a tail-rejecting parser would have silently dropped this instead of
    // pulling the branch)
    write_frame(&mut sess, MSG_TIP, &{
        let mut p = varint(0);
        p.extend_from_slice(&[0u8; 32]);
        p.extend_from_slice(&[0xa5; 8]);
        p
    });
    assert_get_from(&mut sess, 1, "T6 tail bytes after the hash");
    assert_tip(&rpc, 0, &anchor_hex, "after T6");
    println!("frame-shape: TIP tail bytes ignored (lenient tail, pull observed), tip 0");

    // ---------- grow the tip honestly, then re-probe the announcement logic ----------
    // T7: an honest h=1 batch applies and the tip moves to 1
    let (h1_face, h1_hash) = build_face(1, &anchor_hex, now_unix() + 1);
    {
        let mut p = varint(1);
        put_varint(&mut p, h1_face.len() as u64);
        p.extend_from_slice(&h1_face);
        write_frame(&mut sess, MSG_BLKS, &p);
        assert_no_get(&mut sess, "T7 honest h=1 batch");
        assert_tip(&rpc, 1, &to_hex(&h1_hash), "T7");
    }
    // T8: an announcement AGREEING with the new tip — equal height, equal
    // hash — is a full no-op: no pull, no reaction
    write_frame(&mut sess, MSG_TIP, &tip_frame(1, &h1_hash));
    assert_no_get(&mut sess, "T8 agreeing announcement");
    assert_tip(&rpc, 1, &to_hex(&h1_hash), "T8");
    // T9: an announcement one ahead of the (grown) tip pulls from my_h+1 = 2
    write_frame(&mut sess, MSG_TIP, &tip_frame(2, &fake_hash32()));
    assert_get_from(&mut sess, 2, "T9 one-ahead announcement on a grown tip");
    println!("frame-shape: announcement logic re-pinned on a grown tip (agree=no-op, ahead=pull from my_h+1)");

    // ---------- final honesty anchor ----------
    assert_tip(&rpc, 1, &to_hex(&h1_hash), "final");
    let status = rpc_raw(&rpc, r#"{"status":{}}"#);
    assert!(
        status.get("status").is_some(),
        "final: the follower status snapshot must still answer: {status}"
    );
    println!("frame-shape: follower TIP corpus complete — node alive, tip 1, all outcomes pinned");
}
