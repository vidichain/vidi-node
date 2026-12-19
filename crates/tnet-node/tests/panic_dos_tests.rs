// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Black-box regression pins for the panic-DoS audit findings, as
//! fixed fail-closed in the node.
//!
//! Every drill runs real node processes over the real wire and asserts the
//! same contract: hostile or out-of-range input must cost the attacker one
//! ignored frame or one typed error — never a panic, never a dead thread,
//! never a welded listener. Process liveness is checked with a follow-up
//! {"status"} RPC; thread liveness (the actual thing the fixes protect) is
//! checked with honest follow-up traffic that must still land.
//!
//! Scenarios:
//! 1. malformed BLKS to a follower uplink: a varint length near
//!    u64::MAX (the wrap case), a length far beyond the payload, and a huge
//!    count with a truncated body — the connector thread must ignore each
//!    one and then still apply an honest batch (tip moves, hash matches).
//! 2. fork-shaped BLKS: a batch claiming heights [1, 999999] must be
//!    dropped by the height-monotonicity precondition instead of indexing
//!    the hash vec past its end; the follower keeps its tip and keeps
//!    accepting honest blocks afterwards.
//! 3. fast-sync replica OOB probes: a replica installed from a
//!    snapshot at h=50 and caught up to the tail answers {"block"} probes at
//!    unheld heights with typed errors, refuses the mining template loudly,
//!    and stays alive — never an absolute row index into a tail-relative
//!    vec.
//! 4. fan-slot release: sixteen gossip peers that complete the
//!    handshake and then drop abruptly must free their slots — the cap is
//!    observable while they are open, and a real follower syncs afterwards.
//! 5. FINDING pin: the {"mine"} verb on a fast-sync replica still slices
//!    rows[(from-1)..to] with absolute indices — the one rows site the
//!    height-checked-lookup fix did not convert. The contract says it must
//!    answer typed; at the time this pin was written it kills the rpc
//!    handler thread instead (connection closes with no answer), so this
//!    test is expected RED until the verb is height-checked. The node
//!    itself must survive (per-connection thread, poisoned-lock recovery).

mod common;

use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, genesis_header, pow_seed_v03,
    AssembleParams, BodyV03, CHAIN_ID_TESTNET,
};
use tnet_core::wire_bin::{
    frame, hello_decode, hello_encode, unframe, MSG_BLKS, MSG_GET, MSG_HELLO, MSG_NAK, MSG_TIP,
    PROTOCOL_VERSION, ROLE_FOLLOWER, ROLE_ORDERING,
};
use tnet_core::START_BITS;

// ---------------- TLS session plumbing (the planes are TLS-only now) ----------------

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
        .expect("fake ordering addr")
        .to_string();
    FakeTlsOrdering {
        listener,
        addr,
        config: Arc::new(config),
        pin: format!("peer={fp}"),
    }
}

/// The sha256[:16] fingerprint of a node's data-dir TLS certificate — the
/// value a follower's `--pin peer=<fp>` must carry to dial it on the
/// TLS-only network.
fn cert_fp(data_dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    let der = std::fs::read(data_dir.join("tls-cert.der")).expect("read tls-cert.der");
    format!("{:x}", Sha256::digest(&der))[..16].to_string()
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
    /// rpc always rides `:0` and the caller learns the real
    /// address off the returned stdout path (bind precedes the print — the
    /// learn IS the readiness); gossip None rides `:0` directly, Some passes
    /// an explicit address through.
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
        cmd.arg("--rpc").arg("127.0.0.1:0");
        cmd.env("TN_TEST_SKIP_GPU", "1");
        cmd.stdout(Stdio::from(out_file));
        cmd.stderr(Stdio::from(err_file));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawn vidid-genesis: {e}"));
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

/// Two-layer liveness: the process must still be running (Some status from
/// try_wait means it died) AND the rpc loop must still answer a read-only
/// {"status"} probe.
fn assert_alive(kid: &mut Kid, addr: &str, phase: &str) {
    let still_running = match kid.node.as_mut().map(|n| n.child.try_wait()) {
        Some(Ok(status)) => status.is_none(),
        Some(Err(e)) => panic!("assert_alive: try_wait: {e}"),
        None => panic!("assert_alive: node not spawned"),
    };
    assert!(
        still_running,
        "the node process DIED during [{phase}]"
    );
    let v = rpc_raw(addr, r#"{"status":null}"#);
    assert!(
        v.get("status").is_some(),
        "the node rpc stopped answering status during [{phase}]: {v}"
    );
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

fn tip_of(addr: &str) -> (u64, String) {
    let v = rpc_raw(addr, r#"{"tip":null}"#);
    let tip = v
        .get("tip")
        .cloned()
        .unwrap_or_else(|| panic!("tip response missing tip object: {v}"));
    (
        tip.get("height")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| panic!("tip missing height: {v}")),
        tip.get("hash")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("tip missing hash: {v}"))
            .to_string(),
    )
}

/// Poll until the node's tip reaches `want_h`; returns the tip hash.
fn wait_tip(addr: &str, want_h: u64, label: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let (h, hash) = tip_of(addr);
        if h >= want_h {
            return hash;
        }
        if Instant::now() >= deadline {
            panic!("{label}: tip stuck at {h}, wanted {want_h} within 90s");
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

// ---------------- dirs / clock / hex ----------------

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_secs()
}

fn fresh_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let d = std::env::temp_dir().join(format!("dos5_{}_{}", label, nanos));
    std::fs::create_dir_all(&d).expect("temp data dir");
    d
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex32(s: &str) -> [u8; 32] {
    let b = hex_to_bytes(s).unwrap_or_else(|e| panic!("bad hex32 {s}: {e}"));
    <[u8; 32]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("hex32 not 32B: {s}"))
}

fn hex32_miner(s: &str) -> [u8; 33] {
    let b = hex_to_bytes(s).unwrap_or_else(|e| panic!("bad miner hex: {e}"));
    <[u8; 33]>::try_from(b.as_slice()).unwrap_or_else(|_| panic!("miner not 33B"))
}

fn genesis_anchor_hex() -> String {
    let block = tnet_core::v03::BlockV03 {
        header: genesis_header(),
        body: BodyV03 { service_vouches: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
            seal_votes: vec![],
        },
    };
    to_hex(&block_hash_v03(&block).expect("genesis anchor"))
}

/// Hand-assemble one empty-body block with a valid pow seed binding (the
/// same shape the live template/hit path accepts under TN_TEST_SKIP_GPU=1).
/// ts comes from the caller so honest chains stay monotonic and fork
/// garbage stays bounded.
fn build_block(height: u64, prev: [u8; 32], ts: u64) -> ([u8; 32], Vec<u8>) {
    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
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
    let mut block = assemble_block(&params, &BodyV03 { service_vouches: vec![],
        txs: vec![],
        seals: vec![],
        vouches: vec![],
        seal_votes: vec![],
    })
    .unwrap_or_else(|e| panic!("assemble h{height}: {e}"));
    block.header.unit.seed =
        pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let hash = block_hash_v03(&block).unwrap_or_else(|e| panic!("hash h{height}: {e}"));
    let face = encode_block_v03(&block).unwrap_or_else(|e| panic!("encode h{height}: {e}"));
    (hash, face)
}

// ---------------- wire helpers ----------------

/// LEB128 varint, same shape the node's own encoder emits.
fn push_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

fn read_exact_n<S: Read>(stream: &mut S, n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

/// Read one full frame ([u32 LE len][ver][mtype][payload]).
fn read_frame<S: Read>(stream: &mut S) -> io::Result<(u8, Vec<u8>)> {
    let hdr = read_exact_n(stream, 4)?;
    let len = u32::from_le_bytes(hdr.as_slice().try_into().expect("4-byte length")) as usize;
    let rest = read_exact_n(stream, len)?;
    let mut buf = hdr;
    buf.extend_from_slice(&rest);
    let (_ver, mtype, payload) = unframe(&buf).expect("unframe a frame we just framed");
    Ok((mtype, payload.to_vec()))
}

fn write_frame<S: Write>(stream: &mut S, mtype: u8, payload: &[u8]) -> io::Result<()> {
    stream.write_all(&frame(mtype, payload))
}

/// A BLKS payload body: varint(count) then varint(len) || face per block.
fn blks_payload(faces: &[&[u8]]) -> Vec<u8> {
    let mut p = Vec::new();
    push_varint(&mut p, faces.len() as u64);
    for f in faces {
        push_varint(&mut p, f.len() as u64);
        p.extend_from_slice(f);
    }
    p
}

// ---------------- fake ordering (the test IS the malicious peer) ----------------

/// Accept the follower's outbound connection (TLS 1.3 handshake first — the
/// node wraps its dial before any frame flows) and play the ordering side of
/// the gossip handshake: read its Hello (chain binding asserted), answer
/// with an ordering-role Hello, then consume its immediate TIP announcement
/// (a fresh follower must announce height 0). The returned stream is the
/// uplink every later frame rides on.
fn fake_ordering_accept(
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
    let (mtype, payload) =
        read_frame(&mut stream).unwrap_or_else(|e| panic!("{what}: read follower hello: {e}"));
    assert_eq!(mtype, MSG_HELLO, "{what}: first frame must be Hello");
    let (cid, ver, _role) = hello_decode(&payload)
        .unwrap_or_else(|e| panic!("{what}: follower hello payload: {e}"));
    assert_eq!(cid, CHAIN_ID_TESTNET, "{what}: follower hello chain_id");
    assert_eq!(ver, PROTOCOL_VERSION, "{what}: follower hello wire version");
    write_frame(
        &mut stream,
        MSG_HELLO,
        &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_ORDERING),
    )
    .unwrap_or_else(|e| panic!("{what}: send ordering hello: {e}"));
    let (mtype, payload) =
        read_frame(&mut stream).unwrap_or_else(|e| panic!("{what}: read initial tip: {e}"));
    assert_eq!(mtype, MSG_TIP, "{what}: expected the follower's TIP announcement");
    assert!(
        payload.len() >= 33 && payload[0] == 0,
        "{what}: a fresh follower must announce height 0, got {payload:?}"
    );
    stream
}

// ---------------- honest mining helpers (template -> assemble -> hit) ----------------

fn template_call(addr: &str, miner_hex: &str) -> Value {
    rpc_raw(addr, &format!(r#"{{"template":{{"miner":"{miner_hex}"}}}}"#))
        .get("template")
        .cloned()
        .unwrap_or_else(|| panic!("template response missing template object"))
}

/// Assemble one empty-body block the way a miner would from the template
/// face (honest envelope binding, accepted under TN_TEST_SKIP_GPU=1).
fn assemble_from_template(tpl: &Value, ts: u64) -> String {
    let height = tpl.get("height").and_then(Value::as_u64).expect("template height");
    let prev = hex32(tpl.get("prev").and_then(Value::as_str).expect("template prev"));
    let bits = tpl.get("bits").and_then(Value::as_u64).expect("template bits") as u8;
    let state_root = tpl.get("state_root").and_then(Value::as_str).map(hex32);
    let base_fee = tpl.get("base_fee").and_then(Value::as_u64).unwrap_or(0);
    let fee_burned = tpl.get("fee_burned").and_then(Value::as_u64).unwrap_or(0);
    let miner = hex32_miner(tpl.get("miner").and_then(Value::as_str).expect("template miner echo"));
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

fn submit_hit_ok(addr: &str, face: &str, height: u64) -> [u8; 32] {
    let hit = rpc_raw(addr, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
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

/// Mine one block from the live template; returns the accepted hash.
fn mine_one(addr: &str, miner_hex: &str, prev_hex: &str, prev_ts: &mut u64) -> [u8; 32] {
    let tpl = template_call(addr, miner_hex);
    let ts = tpl
        .get("prev_ts")
        .and_then(Value::as_u64)
        .map(|p| p + 1)
        .unwrap_or_else(|| *prev_ts + 1);
    let height = tpl.get("height").and_then(Value::as_u64).expect("tpl height");
    assert_eq!(
        tpl.get("prev").and_then(Value::as_str),
        Some(prev_hex),
        "h={height}: template prev must be the tip hash"
    );
    let face = assemble_from_template(&tpl, ts);
    let hash = submit_hit_ok(addr, &face, height);
    *prev_ts = ts;
    hash
}

/// Mine heights from..=to on the live tip chain; returns every accepted
/// hash in order.
fn mine_to(
    addr: &str,
    miner_hex: &str,
    from: u64,
    to: u64,
    prev_hex: &mut String,
    prev_ts: &mut u64,
) -> Vec<[u8; 32]> {
    let mut hashes = Vec::new();
    for _ in from..=to {
        let hash = mine_one(addr, miner_hex, prev_hex, prev_ts);
        hashes.push(hash);
        *prev_hex = to_hex(&hash);
    }
    hashes
}

/// Fetch a snapshot envelope + pinned checkpoint anchor off a live ordering.
fn fetch_snapshot(addr: &str, height: u64) -> (String, String, Value) {
    let snap = rpc_raw(addr, &format!(r#"{{"snapshot":{{"height":{height}}}}}"#));
    let s = snap
        .get("snapshot")
        .cloned()
        .unwrap_or_else(|| panic!("snapshot response missing: {snap}"));
    assert_eq!(
        s.get("ok").and_then(Value::as_bool),
        Some(true),
        "snapshot serve ok: {s}"
    );
    let envelope = s
        .get("envelope")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("snapshot missing envelope"))
        .to_string();
    let root = s
        .get("state_root")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("snapshot missing state_root"))
        .to_string();
    let anchor = s
        .get("anchor")
        .cloned()
        .unwrap_or_else(|| panic!("snapshot missing anchor object"));
    assert_eq!(anchor.get("height").and_then(Value::as_u64), Some(height));
    (envelope, root, anchor)
}

// ---------------- scenario 1: malformed BLKS at a follower uplink ----------------

#[test]
fn malformed_blks_frames_cannot_kill_the_follower_uplink() {
    let _lock = common::FleetLock::acquire("malformed_blks_frames_cannot_kill_the_follower_uplink");
    let dir_f = fresh_dir("dos_blks_fol");

    // the fake ordering is this test's OWN in-process endpoint — a held TLS
    // listener direct-bound on `:0` (no reserve->drop window at all); the
    // follower dials it with the fake's certificate pin (a pinless dial is
    // refused on the TLS-only network).
    let fake = bind_fake_tls_ordering();
    let gaddr = fake.addr.clone();

    // the follower dials OUR listener, so this test is the peer on its uplink.
    // rpc rides `:0`; the learn IS the readiness gate.
    let mut fol = Kid { node: None };
    let stdout_f = fol.spawn("follower", &dir_f, None, Some(&gaddr), Some(&fake.pin));
    let addr_f = common::wait_listening_port(
        &stdout_f,
        "node rpc listening on ",
        &dir_f.join("node.err.log"),
    );
    common::node_tls::register(&dir_f, &[&addr_f]);
    let mut up = fake_ordering_accept(&fake.listener, &fake.config, "malformed-blks");

    let anchor = hex32(&genesis_anchor_hex());
    let (_b1_hash, b1_face) = build_block(1, anchor, now_unix() + 2);

    // hostile frame A (the wrap case): one block entry
    // whose length varint is u64::MAX — a naive `pos + len` wraps past usize
    // and the bounds check defeats itself; checked_add must read this as
    // malformed and move on.
    let mut wrap = Vec::new();
    push_varint(&mut wrap, 1);
    push_varint(&mut wrap, u64::MAX);
    wrap.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    write_frame(&mut up, MSG_BLKS, &wrap).expect("send wrap frame");
    std::thread::sleep(Duration::from_millis(500));
    assert_alive(&mut fol, &addr_f, "BLKS length near u64::MAX (wrap)");

    // hostile frame B: a declared block length far beyond the payload
    let mut beyond = Vec::new();
    push_varint(&mut beyond, 1);
    push_varint(&mut beyond, 1_000_000);
    beyond.extend_from_slice(b"truncated");
    write_frame(&mut up, MSG_BLKS, &beyond).expect("send beyond frame");
    std::thread::sleep(Duration::from_millis(500));
    assert_alive(&mut fol, &addr_f, "BLKS length beyond payload");

    // hostile frame C: a huge count with a truncated body — nothing may be
    // applied from a batch that fails to parse (no partial application)
    let mut huge_count = Vec::new();
    push_varint(&mut huge_count, 1_000_000);
    push_varint(&mut huge_count, b1_face.len() as u64);
    huge_count.extend_from_slice(&b1_face);
    write_frame(&mut up, MSG_BLKS, &huge_count).expect("send huge-count frame");
    std::thread::sleep(Duration::from_millis(500));
    assert_alive(&mut fol, &addr_f, "BLKS huge count with truncated body");

    // every hostile frame must have been ignored: tip exactly where it was
    let (h, hash) = tip_of(&addr_f);
    assert_eq!(h, 0, "malformed BLKS must not move the tip");
    assert_eq!(hash, genesis_anchor_hex(), "tip hash must still be the genesis anchor");

    // the pin that separates "process alive" from "connector thread alive":
    // an honest batch through the SAME uplink must still land — pre-fix, the
    // wrap frame killed the connector thread and nothing ever applied again.
    write_frame(&mut up, MSG_BLKS, &blks_payload(&[&b1_face])).expect("send honest batch");
    let f_hash = wait_tip(&addr_f, 1, "honest batch after malformed BLKS");
    assert_eq!(
        f_hash,
        to_hex(&_b1_hash),
        "the follower must land on the honest batch's own block"
    );
    assert_alive(&mut fol, &addr_f, "after the honest batch landed");
}

// ---------------- scenario 2: fork-shaped batch refused, not fatal ----------------

#[test]
fn fork_shaped_blks_batch_is_dropped_without_panicking_the_follower() {
    let _lock =
        common::FleetLock::acquire("fork_shaped_blks_batch_is_dropped_without_panicking_the_follower");
    let dir_f = fresh_dir("dos_fork_fol");

    // the fake ordering is this test's OWN in-process endpoint — a held TLS
    // listener direct-bound on `:0` (no reserve->drop window at all); the
    // follower dials it with the fake's certificate pin.
    let fake = bind_fake_tls_ordering();
    let gaddr = fake.addr.clone();

    let mut fol = Kid { node: None };
    let stdout_f = fol.spawn("follower", &dir_f, None, Some(&gaddr), Some(&fake.pin));
    let addr_f = common::wait_listening_port(
        &stdout_f,
        "node rpc listening on ",
        &dir_f.join("node.err.log"),
    );
    common::node_tls::register(&dir_f, &[&addr_f]);
    let mut up = fake_ordering_accept(&fake.listener, &fake.config, "fork-shape");

    // build a small honest chain h=1..=3 through the uplink, one block per
    // batch, each asserted to land before the next is sent
    let anchor = hex32(&genesis_anchor_hex());
    let base_ts = now_unix();
    let (h1, b1) = build_block(1, anchor, base_ts + 2);
    let (h2, b2) = build_block(2, h1, base_ts + 3);
    let (h3, b3) = build_block(3, h2, base_ts + 4);
    for (hash, face, hgt) in [(&h1, &b1, 1u64), (&h2, &b2, 2u64), (&h3, &b3, 3u64)] {
        write_frame(&mut up, MSG_BLKS, &blks_payload(&[face]))
            .unwrap_or_else(|e| panic!("send honest h{hgt}: {e}"));
        let got = wait_tip(&addr_f, hgt, &format!("honest chain h={hgt}"));
        assert_eq!(got, to_hex(hash), "h={hgt}: tip hash must be the block we sent");
    }

    // the fork-shaped garbage: a batch claiming to be
    // the whole branch from height 1 but carrying heights [1, 999999]. The
    // fork scan compares against the local hash vec — a batch whose claimed
    // heights are not exactly 1..=n must be dropped BEFORE any indexing.
    let (f1_hash, f1_face) = build_block(1, anchor, base_ts + 7);
    let (_f2_hash, f2_face) = build_block(999_999, [0xa8; 32], base_ts + 8);
    let _ = f1_hash; // content is irrelevant: the batch must die at the precondition
    write_frame(&mut up, MSG_BLKS, &blks_payload(&[&f1_face, &f2_face]))
        .expect("send fork-shaped batch");
    std::thread::sleep(Duration::from_millis(800));
    assert_alive(&mut fol, &addr_f, "fork-shaped BLKS [1, 999999]");

    // tip exactly where it was: the batch was dropped whole
    let (h, hash) = tip_of(&addr_f);
    assert_eq!(h, 3, "a malformed fork batch must not move the tip");
    assert_eq!(hash, to_hex(&h3), "tip hash must still be the honest h=3 block");

    // thread-liveness pin: honest traffic through the same uplink still lands
    let (h4, b4) = build_block(4, h3, base_ts + 5);
    write_frame(&mut up, MSG_BLKS, &blks_payload(&[&b4])).expect("send honest h4");
    let got = wait_tip(&addr_f, 4, "honest block after the fork garbage");
    assert_eq!(got, to_hex(&h4), "h=4 must land after the hostile batch");
    assert_alive(&mut fol, &addr_f, "after the honest h=4 landed");
}

// ---------------- scenario 3: fast-sync replica OOB probes ----------------

#[test]
fn fast_sync_replica_answers_out_of_range_probes_typed() {
    let _lock = common::FleetLock::acquire("fast_sync_replica_answers_out_of_range_probes_typed");
    let dir_a = fresh_dir("dos_rep_ord");
    let dir_r = fresh_dir("dos_rep_rep");

    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
    let miner_hex = to_hex(&miner);

    // ordering mines to the h=50 checkpoint.
    // the ordering rides `:0` on both ports and BOTH
    // addresses are learned off its own listening lines — the replica
    // follower's --peer points at the learned gossip below.
    let mut src = Kid { node: None };
    let stdout_a = src.spawn("ordering", &dir_a, Some("127.0.0.1:0"), None, None);
    let addr_a = common::wait_listening_port(
        &stdout_a,
        "node rpc listening on ",
        &dir_a.join("node.err.log"),
    );
    common::node_tls::register(&dir_a, &[&addr_a]);
    let gossip_a = common::wait_listening_port(
        &stdout_a,
        "gossip listening on ",
        &dir_a.join("node.err.log"),
    );
    let mut prev_hex = genesis_anchor_hex();
    let mut prev_ts = 0u64;
    let h50 = mine_to(&addr_a, &miner_hex, 1, 50, &mut prev_hex, &mut prev_ts);
    assert_eq!(tip_of(&addr_a).0, 50, "ordering at the checkpoint");

    // replica installs the snapshot (empty chain only)
    let (envelope, root, anchor) = fetch_snapshot(&addr_a, 50);
    assert_eq!(
        anchor.get("hash").and_then(Value::as_str),
        Some(to_hex(&h50[49]).as_str()),
        "served anchor must be the real checkpoint header hash"
    );
    let apply_req = format!(
        r#"{{"snapshot_apply":{{"envelope":"{envelope}","root":"{root}","anchor":{anchor}}}}}"#
    );
    let mut rep = Kid { node: None };
    // the replica install phase is rpc-only — rpc rides
    // `:0` and is learned; gossip None rides `:0` (the re-role spawn below
    // rebinds fresh and its gossip is relearned where it is dialed)
    let stdout_r = rep.spawn("ordering", &dir_r, None, None, None);
    let addr_r = common::wait_listening_port(
        &stdout_r,
        "node rpc listening on ",
        &dir_r.join("node.err.log"),
    );
    common::node_tls::register(&dir_r, &[&addr_r]);
    let applied = rpc_raw(&addr_r, &apply_req);
    assert_eq!(
        applied
            .pointer("/snapshot_apply/ok")
            .and_then(Value::as_bool),
        Some(true),
        "snapshot_apply must succeed on an empty chain: {applied}"
    );

    // catch the tail up: the replica's rows become the held tail 51..=55
    // while its tip reads 55 — exactly the geometry the naive absolute row
    // indexing cannot survive.
    rep.kill();
    // the follower re-role is the PLAIN class — no external
    // peer points at the replica's rpc, so it takes a fresh `:0` and
    // relearns (shadow, no pin); --peer is the ordering's LEARNED gossip,
    // pinned to the ordering's certificate (a pinless dial is refused on
    // the TLS-only network).
    let stdout_r2 = rep.spawn(
        "follower",
        &dir_r,
        None,
        Some(&gossip_a),
        Some(&format!("peer={}", cert_fp(&dir_a))),
    );
    let addr_r = common::wait_listening_port(
        &stdout_r2,
        "node rpc listening on ",
        &dir_r.join("node.err.log"),
    );
    common::node_tls::register(&dir_r, &[&addr_r]);
    for _ in 51..=55u64 {
        let hash = mine_one(&addr_a, &miner_hex, &prev_hex, &mut prev_ts);
        prev_hex = to_hex(&hash);
    }
    let r_hash = wait_tip(&addr_r, 55, "replica tail catch-up to 55");
    assert_eq!(r_hash, tip_of(&addr_a).1, "replica must sit on the ordering tip");

    // -- {"block"} probes at heights the replica does not hold: every answer
    //    must be a typed err naming the held-tail boundary. Pre-fix these
    //    were absolute indexes into the tail-relative rows vec (panic at
    //    h=10/h=50, silent mis-answer for any in-vec collision).
    for probe_h in [10u64, 50u64] {
        let v = rpc_raw(&addr_r, &format!(r#"{{"block":{{"h":{probe_h}}}}}"#));
        let err = v
            .get("err")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("h={probe_h}: expected a typed err, got {v}"));
        assert!(
            err.contains("not held by this node"),
            "h={probe_h}: the err must name the not-held boundary: {v}"
        );
        assert_alive(&mut rep, &addr_r, &format!("block probe h={probe_h}"));
    }

    // the tip height itself: a typed answer, never a panic and never a
    // mis-answered face. (row_at serves the tip via rows.last() on any chain
    // shape — the contract pinned here is "typed, honest, alive", which
    // holds whether the answer is the face or a typed refusal.)
    let v = rpc_raw(&addr_r, r#"{"block":{"h":55}}"#);
    assert!(
        v.get("err").and_then(Value::as_str).is_some()
            || v.get("block").is_some(),
        "h=55 (the tip): must be a typed answer, got {v}"
    );
    assert_alive(&mut rep, &addr_r, "block probe at the tip");

    // -- the mining template must refuse loudly on a replica (build_template's
    //    retarget closure would read pre-checkpoint timestamps it does not hold)
    let v = rpc_raw(&addr_r, &format!(r#"{{"template":{{"miner":"{miner_hex}"}}}}"#));
    let err = v
        .get("err")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("template on a fast-sync replica: expected a typed refusal, got {v}"));
    assert!(
        err.contains("fast-sync replica"),
        "template refusal must name the replica boundary: {v}"
    );
    assert_alive(&mut rep, &addr_r, "template probe");

    // -- gossip GET probes against the replica's own listener. Ordering
    //    family binds gossip, but a follower connector is what pulls the
    //    tail, so restart the replica as a bare ordering (marker reinstall,
    //    tail not yet re-caught): every GET must still come back a typed NAK.
    rep.kill();
    // the re-role back to a bare ordering binds fresh `:0`
    // ports and BOTH addresses are relearned — its gossip IS dialed below
    // (the raw GET probes), so it must be learned, not guessed.
    let stdout_r3 = rep.spawn("ordering", &dir_r, None, None, None);
    let addr_r = common::wait_listening_port(
        &stdout_r3,
        "node rpc listening on ",
        &dir_r.join("node.err.log"),
    );
    let gossip_r = common::wait_listening_port(
        &stdout_r3,
        "gossip listening on ",
        &dir_r.join("node.err.log"),
    );
    common::node_tls::register(&dir_r, &[&addr_r, &gossip_r]);
    {
        let mut s = common::node_tls::dial(&gossip_r).expect("connect replica gossip");
        s.sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let (mtype, payload) = read_frame(&mut s).expect("read replica hello");
        assert_eq!(mtype, MSG_HELLO, "first gossip frame must be Hello");
        let (cid, _ver, _role) = hello_decode(&payload).expect("replica hello payload");
        assert_eq!(cid, CHAIN_ID_TESTNET, "replica hello chain_id");
        write_frame(
            &mut s,
            MSG_HELLO,
            &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER),
        )
        .expect("send follower hello");
        // Do NOT pipeline the GETs with the Hello: the node's handshake read
        // runs through its own BufReader, so a frame that lands in the same
        // TCP segment as the Hello is consumed into that (discarded) buffer
        // and silently never dispatched. A pause here is the wire-honest
        // shape (a real follower waits for the handshake to complete too).
        std::thread::sleep(Duration::from_millis(300));
        for from in [1u64, 60u64] {
            let mut p = Vec::new();
            push_varint(&mut p, from);
            write_frame(&mut s, MSG_GET, &p).expect("send GET");
            let (mtype, payload) = read_frame(&mut s)
                .unwrap_or_else(|e| panic!("GET from={from}: expected a typed NAK, got {e}"));
            assert_eq!(mtype, MSG_NAK, "GET from={from} must be NAKed, got mtype {mtype}");
            let reason = String::from_utf8_lossy(&payload).to_string();
            assert!(
                reason.contains("height beyond tip"),
                "GET from={from}: NAK must name the boundary: {reason:?}"
            );
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    assert_alive(&mut rep, &addr_r, "gossip GET probes");
    let v = rpc_raw(&addr_r, r#"{"block":{"h":1}}"#);
    assert!(
        v.get("err").and_then(Value::as_str).is_some(),
        "block probe on the reinstalled replica must be typed: {v}"
    );
}

// ---------------- scenario 4 (finding pin): {"mine"} on a fast-sync replica ----------------

#[test]
fn mine_verb_on_fast_sync_replica_answers_typed_not_panic() {
    let _lock = common::FleetLock::acquire("mine_verb_on_fast_sync_replica_answers_typed_not_panic");
    let dir_a = fresh_dir("dos_mine_ord");
    let dir_r = fresh_dir("dos_mine_rep");

    // the ordering rides `:0` on both ports and BOTH
    // addresses are learned off its own listening lines — the replica
    // follower's --peer points at the learned gossip below.
    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
    let miner_hex = to_hex(&miner);

    let mut src = Kid { node: None };
    let stdout_a = src.spawn("ordering", &dir_a, Some("127.0.0.1:0"), None, None);
    let addr_a = common::wait_listening_port(
        &stdout_a,
        "node rpc listening on ",
        &dir_a.join("node.err.log"),
    );
    common::node_tls::register(&dir_a, &[&addr_a]);
    let gossip_a = common::wait_listening_port(
        &stdout_a,
        "gossip listening on ",
        &dir_a.join("node.err.log"),
    );
    let mut prev_hex = genesis_anchor_hex();
    let mut prev_ts = 0u64;
    mine_to(&addr_a, &miner_hex, 1, 50, &mut prev_hex, &mut prev_ts);

    let (envelope, root, anchor) = fetch_snapshot(&addr_a, 50);
    let apply_req = format!(
        r#"{{"snapshot_apply":{{"envelope":"{envelope}","root":"{root}","anchor":{anchor}}}}}"#
    );
    let mut rep = Kid { node: None };
    // src is LIVE and holds gossip_a — a second
    // simultaneous ordering node cannot share that bind (fail-fast would
    // exit 2; the old shape silently went deaf).
    // the install phase is rpc-only — rpc rides `:0` and
    // is learned; gossip None rides `:0`.
    let stdout_r = rep.spawn("ordering", &dir_r, None, None, None);
    let addr_r = common::wait_listening_port(
        &stdout_r,
        "node rpc listening on ",
        &dir_r.join("node.err.log"),
    );
    common::node_tls::register(&dir_r, &[&addr_r]);
    let applied = rpc_raw(&addr_r, &apply_req);
    assert_eq!(
        applied.pointer("/snapshot_apply/ok").and_then(Value::as_bool),
        Some(true),
        "snapshot_apply must succeed: {applied}"
    );
    rep.kill();
    // the follower re-role is the PLAIN class — fresh `:0`
    // rpc, relearned (shadow, no pin); --peer is the learned gossip_a,
    // pinned to the ordering's certificate.
    let stdout_r2 = rep.spawn(
        "follower",
        &dir_r,
        None,
        Some(&gossip_a),
        Some(&format!("peer={}", cert_fp(&dir_a))),
    );
    let addr_r = common::wait_listening_port(
        &stdout_r2,
        "node rpc listening on ",
        &dir_r.join("node.err.log"),
    );
    common::node_tls::register(&dir_r, &[&addr_r]);
    for _ in 51..=55u64 {
        let hash = mine_one(&addr_a, &miner_hex, &prev_hex, &mut prev_ts);
        prev_hex = to_hex(&hash);
    }
    wait_tip(&addr_r, 55, "replica tail catch-up for the mine probe");

    // THE CONTRACT: {"mine"} asks which heights a miner authored — on a
    // fast-sync replica the answer for pre-checkpoint heights is "none held",
    // typed. THE OBSERVED BEHAVIOR at the time this pin was written: the
    // verb slices rows[(from-1)..to] with absolute indices, so
    // rows[0..55] on a 5-row tail kills the rpc handler thread and the
    // connection closes with no answer at all. Expected RED until the verb
    // is height-checked.
    let mut stream = common::node_tls::dial(&addr_r)
        .expect("connect replica rpc for the mine probe");
    stream.sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
    stream
        .write_all(format!(r#"{{"mine":{{"miner":"{miner_hex}"}}}}"#).as_bytes())
        .expect("send mine probe");
    stream.write_all(b"\n").expect("send mine probe newline");
    stream.flush().expect("flush mine probe");
    // TLS has no half-close; a handler-thread death surfaces as an abrupt
    // server drop (EOF face) on the read below
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let probed = reader.read_line(&mut line);
    match probed {
        Ok(0) | Err(_) => {
            // FINDING: no typed answer — the handler thread died. Pull the
            // node's own stderr tail so the report carries the panic
            // verbatim.
            let err_log = std::fs::read_to_string(dir_r.join("node.err.log")).unwrap_or_default();
            let mut tail: Vec<&str> = err_log.lines().rev().take(10).collect();
            tail.reverse();
            panic!(
                "FINDING (still-panicking probe): {{\"mine\"}} on a fast-sync \
                 replica killed the rpc handler thread — the connection closed \
                 with no typed answer. The verb slices rows absolutely \
                 (rows[(from-1)..to]) and was not converted to the \
                 height-checked lookup. Node stderr tail:\n{}",
                tail.join("\n")
            );
        }
        Ok(_) => {
            let v: Value = serde_json::from_str(line.trim())
                .unwrap_or_else(|e| panic!("mine probe: answer must be valid json: {e} ({line})"));
            assert!(
                v.get("err").and_then(Value::as_str).is_some()
                    || v.get("mine").is_some(),
                "mine probe: must be a typed answer, got {v}"
            );
        }
    }
    // the blast radius must stay one connection: the node survives the
    // handler panic and the poisoned-lock recovery keeps serving
    assert_alive(&mut rep, &addr_r, "after the mine probe");
}

// ---------------- scenario 5: fan slots survive mass abrupt drops ----------------

#[test]
fn fan_slots_survive_mass_abrupt_disconnects() {
    let _lock = common::FleetLock::acquire("fan_slots_survive_mass_abrupt_disconnects");
    let dir_a = fresh_dir("dos_fan_ord");
    let dir_f = fresh_dir("dos_fan_fol");

    // the ordering rides `:0` on both ports and BOTH
    // addresses are learned off its own listening lines — the fan-in waves
    // below dial the learned gossip.
    let mut miner = [0u8; 33];
    miner[0] = 0x01;
    miner[1] = 0x5a;
    let miner_hex = to_hex(&miner);

    let mut src = Kid { node: None };
    let stdout_a = src.spawn("ordering", &dir_a, Some("127.0.0.1:0"), None, None);
    let addr_a = common::wait_listening_port(
        &stdout_a,
        "node rpc listening on ",
        &dir_a.join("node.err.log"),
    );
    common::node_tls::register(&dir_a, &[&addr_a]);
    let gossip_a = common::wait_listening_port(
        &stdout_a,
        "gossip listening on ",
        &dir_a.join("node.err.log"),
    );
    common::node_tls::register(&dir_a, &[&gossip_a]);
    let mut prev_hex = genesis_anchor_hex();
    let mut prev_ts = 0u64;
    let chain3 = mine_to(&addr_a, &miner_hex, 1, 3, &mut prev_hex, &mut prev_ts);
    let tip3 = to_hex(&chain3[2]);

    // gossip admission counts ACCEPTED sockets per address
    // (cap 4 per IP), so the old sixteen-concurrent-peers shape can no
    // longer exist on loopback — and the per-address refusal probe now
    // lives in gossip_wiring_tests (drill 5). The fan-slot intent of THIS test
    // is unchanged and stays here: abrupt mass disconnects must never weld
    // the listener shut. The mass is expressed as WAVES of four: complete
    // the handshake, then vanish abruptly, wave after wave. Each dial rides
    // the pinned TLS face (the gossip plane is TLS-only).
    for wave in 0..4usize {
        let mut slots: Vec<common::node_tls::Link> = Vec::new();
        for i in 0..4usize {
            let mut s = common::node_tls::dial(&gossip_a)
                .unwrap_or_else(|e| panic!("wave {wave} slot peer {i}: connect: {e}"));
            s.sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let (mtype, _payload) =
                read_frame(&mut s).unwrap_or_else(|e| panic!("wave {wave} slot peer {i}: read hello: {e}"));
            assert_eq!(mtype, MSG_HELLO, "wave {wave} slot peer {i}: first frame must be Hello");
            write_frame(
                &mut s,
                MSG_HELLO,
                &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER),
            )
            .unwrap_or_else(|e| panic!("wave {wave} slot peer {i}: send hello: {e}"));
            slots.push(s);
        }
        // abrupt drop of the whole wave: the slots must be released
        drop(slots);
        std::thread::sleep(Duration::from_millis(400));
    }
    std::thread::sleep(Duration::from_secs(1));

    // a fresh raw handshake must be served again (the cap freed)
    {
        let mut s = common::node_tls::dial(&gossip_a).expect("release probe: connect");
        s.sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let (mtype, _) = read_frame(&mut s)
            .unwrap_or_else(|e| panic!("release probe: the gossip listener stayed shut after mass drops: {e}"));
        assert_eq!(mtype, MSG_HELLO, "release probe: expected the node's Hello");
        write_frame(
            &mut s,
            MSG_HELLO,
            &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER),
        )
        .expect("release probe: send hello");
    }

    // the real proof: a genuine follower must connect, sync the chain, and
    // keep following live blocks through a freshly registered slot.
    // the follower's rpc rides `:0` and is learned; gossip
    // None rides `:0`; --peer is the ordering's LEARNED gossip, pinned to
    // the ordering's certificate.
    let mut fol = Kid { node: None };
    let stdout_f2 = fol.spawn(
        "follower",
        &dir_f,
        None,
        Some(&gossip_a),
        Some(&format!("peer={}", cert_fp(&dir_a))),
    );
    let addr_f = common::wait_listening_port(
        &stdout_f2,
        "node rpc listening on ",
        &dir_f.join("node.err.log"),
    );
    common::node_tls::register(&dir_f, &[&addr_f]);
    let f_hash = wait_tip(&addr_f, 3, "follower initial sync after mass drops");
    assert_eq!(f_hash, tip3, "follower must land on the ordering tip");
    let h4 = mine_one(&addr_a, &miner_hex, &prev_hex, &mut prev_ts);
    let f_hash4 = wait_tip(&addr_f, 4, "follower live follow after mass drops");
    assert_eq!(f_hash4, to_hex(&h4), "follower must follow the live block");
    assert_alive(&mut fol, &addr_f, "after the follower sync");
    assert_alive(&mut src, &addr_a, "ordering after mass drops");
}
