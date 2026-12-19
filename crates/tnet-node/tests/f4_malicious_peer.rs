//! F4 chaos drill: hostile peers on the wire — the node must survive them all.
//!
//! Coverage map (F4 chaos matrix, quadrant "malicious peer"):
//!   - rpc port (line-JSON): binary garbage with invalid UTF-8 (MEASURED:
//!     read_line is UTF-8 checked, so those bytes drop the session — the
//!     connection dies, the process lives), valid-UTF-8 garbage lines
//!     (session survives, next valid request answered), oversized (>1 MiB)
//!     line, bad face hex, undecodable face bytes, unknown verb, empty
//!     object, plus a semantically-decodable face that fails acceptance.
//!   - gossip port (length-framed): a zero-length frame (handshake poison),
//!     a Hello with a wrong chain_id, a Hello with a wrong wire_version
//!     (chain_id correct — the other half of the hello gate), and — after
//!     a LEGITIMATE handshake — a
//!     malformed varint GET (must NAK, not die) and an out-of-range frame
//!     length (must drop the connection, not the process).
//!     Contract under test: no byte sequence on either port may panic or wedge
//!     the process; `{"tip":null}` keeps answering; the chain height is
//!     unchanged by all hostile traffic; honest probes (rpc tip, a fresh gossip
//!     handshake + TIP round-trip) still work afterwards; and a legitimate
//!     block still commits through the same rpc that just absorbed the abuse.
//!
//! The other F4 faces: ledger write refusal in f4_chaos, kill-mid-append /
//! offline bad rows in e1, disconnect+degraded+override in fc8, follower
//! restart in fc6, late-join backfill in late_join, partition-with-tx-in-flight
//! in f4_partition, mempool-WAL write refusal in f4_wal_refusal, and
//! live-external ledger tampering in f4_ledger_live_tamper.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate.
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tnet_core::tx::hex_to_bytes;
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, pow_seed_v03, AssembleParams, BodyV03,
    CHAIN_ID_TESTNET,
};
use tnet_core::wire_bin::{
    frame, hello_decode, hello_encode, unframe, MSG_GET, MSG_HELLO, MSG_NAK,
    MSG_TIP, PROTOCOL_VERSION, ROLE_FOLLOWER,
};
use tnet_core::START_BITS;

mod common;

// ---------------- small utilities ----------------

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after the unix epoch")
        .as_secs()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = DIR_SEQ.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "f4mp-{}-{}-{}-{}",
        std::process::id(),
        nanos,
        n,
        label
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("f4mp: create temp dir: {e}"));
    dir
}

// ---------------- node process handling ----------------

fn spawn_node(args: &[String], data: &Path, tag: &str) -> ChildGuard {
    let stdout_log = data.join(format!("{tag}-stdout.log"));
    let stderr_log = data.join(format!("{tag}-stderr.log"));
    let out_f =
        File::create(&stdout_log).unwrap_or_else(|e| panic!("f4mp: create {tag} stdout: {e}"));
    let err_f =
        File::create(&stderr_log).unwrap_or_else(|e| panic!("f4mp: create {tag} stderr: {e}"));
    let child = Command::new(env!("CARGO_BIN_EXE_vidid-genesis"))
        .args(args)
        .env("TN_TEST_SKIP_GPU", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .unwrap_or_else(|e| panic!("f4mp: spawn {tag}: {e}"));
    ChildGuard { child }
}

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    /// The node must still be running: Some(status) here means the process
    /// died under the hostile traffic — the one outcome this drill exists
    /// to rule out.
    fn assert_alive(&mut self, phase: &str) {
        assert!(
            self.child.try_wait().expect("f4mp: try_wait").is_none(),
            "f4mp: the node process DIED during phase [{phase}]"
        );
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---------------- rpc helpers ----------------

fn rpc_call(addr: &str, body: &str) -> serde_json::Value {
    // TLS-only rpc face (mainnet identity): pinned TLS 1.3 dial via the
    // registered data dir; TLS has no half-close, so no shutdown/drain —
    // the node closes when the stream drops.
    let mut stream = common::node_tls::dial(addr).expect("f4mp: rpc connect");
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(body.as_bytes()).expect("f4mp: rpc send");
    stream.write_all(b"\n").expect("f4mp: rpc send newline");
    stream.flush().unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("f4mp: rpc read");
    serde_json::from_str(line.trim()).expect("f4mp: rpc decode")
}

fn tip_height(addr: &str) -> u64 {
    rpc_call(addr, "{\"tip\":null}")["tip"]["height"]
        .as_u64()
        .expect("f4mp: tip height")
}

/// Send one raw line (no JSON guarantees) and read the socket to EOF or a
/// response line. Returns what came back: Some(line) = the node answered,
/// None = the node closed the connection (EOF) without answering.
fn raw_line_then_read(addr: &str, line: &str, cap_secs: u64) -> Option<String> {
    // TLS-only rpc face (mainnet identity): pinned dial via the registered
    // data dir; TLS has no half-close, so no shutdown/drain.
    let mut stream = common::node_tls::dial(addr).expect("f4mp: rpc connect");
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(cap_secs)))
        .unwrap();
    // a hostile send may hit the node's mid-line drop (connection reset) —
    // the contract under test IS the drop, so send errors are not failures
    // here; the answer face below decides
    let _ = stream.write_all(line.as_bytes());
    let _ = stream.write_all(b"\n");
    let _ = stream.flush();
    let mut reader = BufReader::new(stream);
    let mut buf = String::new();
    let n = reader.read_line(&mut buf);
    match n {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(buf.trim().to_string()),
    }
}

// ---------------- gossip frame helpers ----------------

/// Read exactly n bytes; used to assemble one framed message. Generic over
/// the link type: the TLS-only gossip face (mainnet identity) hands us a
/// pinned rustls StreamOwned, which is Read+Write like the old TcpStream.
fn read_exact_n<S: Read>(stream: &mut S, n: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

/// Read one full frame ([u32 LE len][ver][mtype][payload]) from the link.
fn read_frame<S: Read>(stream: &mut S) -> std::io::Result<(u8, Vec<u8>)> {
    let hdr = read_exact_n(stream, 4)?;
    let len =
        u32::from_le_bytes(hdr.as_slice().try_into().expect("f4mp: 4-byte length")) as usize;
    let rest = read_exact_n(stream, len)?;
    let mut buf = hdr;
    buf.extend_from_slice(&rest);
    let (_ver, mtype, payload) = unframe(&buf).expect("f4mp: unframe own read");
    Ok((mtype, payload.to_vec()))
}

/// Read the TLS link until the node's connection end arrives; panic if the
/// peer is STILL open after cap_secs (used where the node must have dropped
/// a hostile connection). Over TLS the end arrives either as a clean
/// close_notify EOF (Ok(0)) or as an abrupt transport error (the node closed
/// the TCP socket without a TLS close_notify) — both mean "dropped"; only a
/// read timeout means "still open" and keeps waiting.
fn wait_eof(mut stream: common::node_tls::Link, what: &str, cap_secs: u64) {
    let _ = stream.sock.set_read_timeout(Some(Duration::from_millis(300)));
    let deadline = Instant::now() + Duration::from_secs(cap_secs);
    let mut sink = [0u8; 4096];
    loop {
        match stream.read(&mut sink) {
            Ok(0) => return, // close_notify EOF: the node dropped the connection
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => return, // abrupt TCP close without close_notify: dropped
        }
        if Instant::now() >= deadline {
            panic!("f4mp: gossip connection was NOT dropped after {what} within {cap_secs}s");
        }
    }
}

// ---------------- block construction (same shape as f4_chaos) ----------------

fn build_block(height: u64, tip_hash: &str) -> (String, String) {
    let prev_bytes = hex_to_bytes(tip_hash).expect("f4mp: tip hex");
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&prev_bytes);
    let params = AssembleParams {
        height,
        prev,
        ts: now_unix() + height,
        bits: START_BITS as u8,
        miner: {
            let mut a = [0u8; 33];
            a[0] = 0x01;
            a
        },
        state_root: None,
        // the header's fee face follows the same schedule the
        // node's accept path demands (0 in the legacy era); an empty body
        // burns nothing
        base_fee: common::drill_block_base_fee(height),
        fee_burned: 0,
    };
    let body = BodyV03 { service_vouches: vec![],
        txs: Vec::new(),
        seals: Vec::new(),
        vouches: Vec::new(),
        seal_votes: Vec::new(),
    };
    let mut block = assemble_block(&params, &body).unwrap_or_else(|e| panic!("f4mp: assemble: {e}"));
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce)
        .unwrap_or_else(|e| panic!("f4mp: seed: {e}"));
    let face = encode_block_v03(&block).unwrap_or_else(|e| panic!("f4mp: encode: {e}"));
    let hash = block_hash_v03(&block).unwrap_or_else(|e| panic!("f4mp: hash: {e}"));
    (to_hex(&face), to_hex(&hash))
}

// ---------------- the drill ----------------

#[test]
fn f4_malicious_peers_cannot_disrupt_a_live_node() {
    let _fleet = common::FleetLock::acquire("f4_malicious_peer");
    let dir = unique_temp_dir("ordering");
    let args = vec![
        "--mode".into(),
        "ordering".into(),
        "--data".into(),
        dir.to_string_lossy().into_owned(),
        // rpc and gossip both ride `:0` — the old
        // reserve->drop->spawn handoff windows are gone by construction
        "--rpc".into(),
        "127.0.0.1:0".into(),
        "--gossip".into(),
        "127.0.0.1:0".into(),
    ];
    let stdout_log = dir.join("ordering-stdout.log");
    let mut node = spawn_node(&args, &dir, "ordering");
    // `:0` + learn BOTH real addresses off the node's own listening lines
    // (bind precedes the print — the learn IS the readiness gate). the
    // gossip address has a real consumer below: faces 5-8 punch raw frames
    // at the gossip port, so it must be learned, not guessed.
    let rpc = common::wait_listening_port(
        &stdout_log,
        "node rpc listening on ",
        &dir.join("ordering-stderr.log"),
    );
    let gossip = common::wait_listening_port(
        &stdout_log,
        "gossip listening on ",
        &dir.join("ordering-stderr.log"),
    );
    // both faces are TLS-only under the mainnet identity: pin the data
    // dir's cert under every address this drill dials (rpc AND gossip)
    common::node_tls::register(&dir, &[&rpc, &gossip]);

    // ================= rpc-port hostility =================

    // -- face 1a: binary garbage with INVALID UTF-8 bytes. MEASURED: the
    //    line reader fails (read_line is UTF-8 checked) and the node drops
    //    THAT session — bounded: the connection dies, the process lives.
    {
        let mut s = common::node_tls::dial(&rpc).expect("f4mp: rpc connect");
        s.sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        s.write_all(b"\x00\xffbinary garbage\n")
            .expect("f4mp: send binary garbage");
        let mut sink = [0u8; 512];
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut saw_eof = false;
        while Instant::now() < deadline {
            match s.read(&mut sink) {
                Ok(0) => {
                    saw_eof = true;
                    break;
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                // an abrupt TCP close (no TLS close_notify) is also the
                // session being dropped
                Err(_) => {
                    saw_eof = true;
                    break;
                }
            }
        }
        assert!(
            saw_eof,
            "f4mp: MEASURED: invalid-UTF-8 rpc bytes must drop the session (EOF within 5s)"
        );
    }
    node.assert_alive("rpc binary garbage");
    assert_eq!(tip_height(&rpc), 0, "f4mp: node must answer tip after binary garbage");
    println!("f4mp: rpc face 1a ok (invalid UTF-8 -> session dropped, node alive)");

    // -- face 1b: a valid-UTF-8 line that is not JSON. The node must not
    //    answer it, must not close the session, and a VALID request on the
    //    SAME connection must still be answered right after.
    {
        let stream = common::node_tls::dial(&rpc).expect("f4mp: rpc connect");
        stream
            .sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut w = stream;
        w.write_all(b"total garbage not json {\n")
            .expect("f4mp: send garbage");
        w.write_all(b"{\"tip\":null}\n").expect("f4mp: send tip");
        w.flush().unwrap();
        let mut r = BufReader::new(w);
        let mut line = String::new();
        // typed-refusal contract: a bad-JSON line gets ONE
        // written reply on the SAME connection — {"err":"bad json"} — instead
        // of the old silence this test pinned before. Line 1 is that typed
        // refusal; line 2 is the tip answer; the session must survive both.
        r.read_line(&mut line)
            .expect("f4mp: read the bad-json refusal");
        let refusal: serde_json::Value = serde_json::from_str(line.trim())
            .expect("f4mp: the bad-json refusal must be valid JSON");
        assert_eq!(
            refusal["err"].as_str(),
            Some("bad json"),
            "f4mp: the garbage line must come back as the typed bad-json refusal: {refusal}"
        );
        let mut line2 = String::new();
        r.read_line(&mut line2)
            .expect("f4mp: read the tip answer after the refusal");
        let resp: serde_json::Value = serde_json::from_str(line2.trim())
            .expect("f4mp: the tip answer after a garbage line must be valid JSON");
        assert_eq!(
            resp["tip"]["height"].as_u64(),
            Some(0),
            "f4mp: a garbage rpc line must not poison the session or the tip: {resp}"
        );
        // bounded session done — the TLS stream has no half-close, so the
        // reader is simply dropped (no shutdown, no drain dance).
    }
    node.assert_alive("rpc garbage line");
    println!("f4mp: rpc face 1b ok (UTF-8 garbage line, session survives)");

    // -- face 2: oversized line (>1 MiB). The node drops THAT connection
    //    loudly ("rpc: oversized request line dropped") and stays healthy.
    {
        let mut line = String::with_capacity(1_100_001);
        line.push('{');
        line.push_str(&"a".repeat(1_100_000));
        match raw_line_then_read(&rpc, &line, 5) {
            // EOF is the contract (connection dropped, no answer)
            None => {}
            Some(other) => panic!(
                "f4mp: an oversized rpc line must be dropped, not answered: {other:?}"
            ),
        }
        assert_eq!(tip_height(&rpc), 0, "f4mp: node must answer tip after an oversized line");
    }
    node.assert_alive("rpc oversized line");
    println!("f4mp: rpc face 2 ok (oversized line dropped, node alive)");

    // -- face 3: structured hostility that must each come back as a
    //    STRUCTURED json answer (never a hang, never a close, never a panic):
    //    bad face hex / undecodable face bytes / unknown verb / empty object.
    {
        let bad_hex = rpc_call(&rpc, r#"{"hit":{"face":"zz-not-hex"}}"#);
        assert_eq!(bad_hex["hitr"]["ok"].as_bool(), Some(false), "f4mp: {bad_hex}");
        assert!(
            bad_hex["hitr"]["err"].as_str().unwrap_or("").contains("bad face hex"),
            "f4mp: bad hex must be named as such: {bad_hex}"
        );

        let garbage_face = to_hex(b"this is not a v0.3 block at all");
        let bad_face = rpc_call(&rpc, &format!(r#"{{"hit":{{"face":"{garbage_face}"}}}}"#));
        assert_eq!(bad_face["hitr"]["ok"].as_bool(), Some(false), "f4mp: {bad_face}");
        assert!(
            bad_face["hitr"]["err"].as_str().unwrap_or("").contains("decode"),
            "f4mp: undecodable face bytes must be named as a decode failure: {bad_face}"
        );

        let unknown = rpc_call(&rpc, r#"{"no_such_verb":1}"#);
        assert!(
            unknown["err"].as_str().unwrap_or("").contains("unknown rpc"),
            "f4mp: an unknown verb must answer unknown rpc: {unknown}"
        );
        let empty = rpc_call(&rpc, "{}");
        assert!(
            empty["err"].as_str().unwrap_or("").contains("unknown rpc"),
            "f4mp: an empty object must answer unknown rpc: {empty}"
        );
    }
    node.assert_alive("rpc structured hostility");
    println!("f4mp: rpc face 3 ok (structured answers for bad hex / bad face / unknown verb)");

    // -- face 4: a face that DECODES but fails acceptance (prev hash does not
    //    match the tip — the "semantically valid, wrong content" class).
    {
        // a well-formed face assembled on top of a FAKE prev hash: the wire
        // parses cleanly, the acceptance chain must reject the prev mismatch
        let fake_tip = "ab".repeat(32);
        let (face, _hash) = build_block(1, &fake_tip);
        let hitr = rpc_call(&rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
        assert_eq!(
            hitr["hitr"]["ok"].as_bool(),
            Some(false),
            "f4mp: a decodable face that fails acceptance must be rejected: {hitr}"
        );
        assert_eq!(tip_height(&rpc), 0, "f4mp: chain must not advance on a rejected hit");
    }
    node.assert_alive("rpc decodable-but-invalid face");
    println!("f4mp: rpc face 4 ok (decodable face rejected, tip unmoved)");

    // ================= gossip-port hostility =================

    // -- face 5: raw zero-length frame as the FIRST frame (handshake poison).
    //    frame length 0 is out of range -> the node drops the connection.
    {
        let mut s = common::node_tls::dial(&gossip).expect("f4mp: gossip connect");
        s.sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        s.write_all(&[0u8, 0, 0, 0, 0xde, 0xad])
            .expect("f4mp: send zero-len frame");
        wait_eof(s, "a zero-length handshake frame", 10);
    }
    node.assert_alive("gossip zero-length frame");
    println!("f4mp: gossip face 5 ok (zero-length frame dropped)");

    // -- face 6: Hello with a WRONG chain_id. Handshake fails closed and the
    //    connection is dropped (never a silent downgrade, never a crash).
    {
        let mut s = common::node_tls::dial(&gossip).expect("f4mp: gossip connect");
        s.sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        // the node speaks first: its Hello must arrive as a well-formed frame
        let (mtype, payload) = read_frame(&mut s).expect("f4mp: read node hello");
        assert_eq!(mtype, MSG_HELLO, "f4mp: first gossip frame must be Hello");
        let (cid, ver, _role) = hello_decode(&payload).expect("f4mp: node hello payload");
        assert_eq!(cid, CHAIN_ID_TESTNET, "f4mp: node hello chain_id");
        assert_eq!(ver, PROTOCOL_VERSION, "f4mp: node hello wire version");
        // respond claiming a different chain: the node must drop us
        let evil_hello = frame(MSG_HELLO, &hello_encode(CHAIN_ID_TESTNET + 7, PROTOCOL_VERSION, ROLE_FOLLOWER));
        s.write_all(&evil_hello).expect("f4mp: send evil hello");
        wait_eof(s, "a wrong-chain_id Hello", 10);
    }
    node.assert_alive("gossip wrong chain_id hello");
    println!("f4mp: gossip face 6 ok (wrong chain_id dropped)");

    // -- face 6b: Hello with a wrong WIRE VERSION, chain_id CORRECT. Face 6
    //    pins the chain half of the hello gate; this pins the version half
    //    (genesis.rs: hello mismatch "their chain_id=.. wire_version=.."):
    //    a peer speaking stale wire must be dropped identically — never a
    //    silent downgrade, never a crash.
    {
        let mut s = common::node_tls::dial(&gossip).expect("f4mp: gossip connect");
        s.sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (mtype, payload) = read_frame(&mut s).expect("f4mp: read node hello");
        assert_eq!(mtype, MSG_HELLO, "f4mp: first gossip frame must be Hello");
        let (cid, ver, _role) = hello_decode(&payload).expect("f4mp: node hello payload");
        assert_eq!(cid, CHAIN_ID_TESTNET, "f4mp: node hello chain_id");
        assert_eq!(ver, PROTOCOL_VERSION, "f4mp: node hello wire version");
        // right chain, stale wire version: the version half of the gate fires
        let evil_hello = frame(MSG_HELLO, &hello_encode(CHAIN_ID_TESTNET, 99, ROLE_FOLLOWER));
        s.write_all(&evil_hello).expect("f4mp: send stale wire-version hello");
        wait_eof(s, "a wrong wire_version Hello", 10);
    }
    node.assert_alive("gossip wrong wire_version hello");
    println!("f4mp: gossip face 6b ok (wrong wire_version dropped)");

    // -- face 7 + 8: an HONEST handshake, then hostility INSIDE the session:
    //    a GET whose varint is garbage (must answer NAK, keep the session)
    //    and a frame length far out of range (must drop that connection).
    {
        let mut s = common::node_tls::dial(&gossip).expect("f4mp: gossip connect");
        s.sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _node_hello = read_frame(&mut s).expect("f4mp: read node hello");
        s.write_all(&frame(MSG_HELLO, &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER)))
            .expect("f4mp: send honest hello");

        // face 7: malformed varint inside a GET -> structured NAK
        let evil_get = frame(MSG_GET, &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]);
        s.write_all(&evil_get).expect("f4mp: send evil GET");
        let (mtype, payload) = read_frame(&mut s).expect("f4mp: read NAK after evil GET");
        assert_eq!(mtype, MSG_NAK, "f4mp: a malformed-varint GET must be NAKed, got mtype {mtype}");
        let nak = String::from_utf8_lossy(&payload).to_string();
        assert!(
            nak.contains("height beyond tip"),
            "f4mp: the GET fallback (garbage varint -> 0) must NAK as beyond-tip: {nak:?}"
        );
        node.assert_alive("gossip malformed-varint GET");
        println!("f4mp: gossip face 7 ok (malformed varint NAKed, session alive)");

        // face 8: a frame whose declared length is far out of range ->
        // the node drops THIS connection but keeps serving
        s.write_all(&[0xffu8, 0xff, 0xff, 0xff, 0x01, 0x02])
            .expect("f4mp: send oversized frame len");
        wait_eof(s, "an out-of-range frame length", 10);
    }
    node.assert_alive("gossip out-of-range frame");
    println!("f4mp: gossip face 8 ok (out-of-range frame dropped, process alive)");

    // ================= honest traffic still works after all hostility ========

    // -- honest gossip probe: full handshake + TIP round-trip on a fresh socket
    {
        let mut s = common::node_tls::dial(&gossip).expect("f4mp: gossip connect");
        s.sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _node_hello = read_frame(&mut s).expect("f4mp: read node hello");
        s.write_all(&frame(MSG_HELLO, &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, ROLE_FOLLOWER)))
            .expect("f4mp: send honest hello");
        s.write_all(&frame(MSG_TIP, &[])).expect("f4mp: send TIP");
        let (mtype, payload) = read_frame(&mut s).expect("f4mp: read TIP answer");
        assert_eq!(mtype, MSG_TIP, "f4mp: expected a TIP answer, got mtype {mtype}");
        // tip payload = varint(height) || 32-byte hash
        assert!(
            payload.len() >= 33 && payload[0] == 0,
            "f4mp: honest gossip TIP must carry height 0: {payload:?}"
        );
    }
    node.assert_alive("honest gossip probe");
    println!("f4mp: honest gossip probe ok (handshake + TIP round-trip)");

    // -- honest rpc probe: the chain is UNCHANGED by every hostile byte
    assert_eq!(tip_height(&rpc), 0, "f4mp: hostile traffic must never advance the chain");

    // -- honest work probe: a legitimate block still commits through the
    //    same rpc that just absorbed the abuse
    let (_h, tip_hash) = {
        let t = &rpc_call(&rpc, "{\"tip\":null}")["tip"];
        (t["height"].as_u64().unwrap(), t["hash"].as_str().unwrap().to_string())
    };
    let (face, _hash) = build_block(1, &tip_hash);
    let hitr = rpc_call(&rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(
        hitr["hitr"]["ok"].as_bool(),
        Some(true),
        "f4mp: a legitimate block must still commit after the abuse: {hitr}"
    );
    assert_eq!(tip_height(&rpc), 1, "f4mp: tip must advance on the honest block");
    node.assert_alive("honest rpc probe");
    println!("f4mp: honest rpc probe ok (legitimate block committed, tip=1)");

    drop(node);
    fs::remove_dir_all(&dir).ok();
}
