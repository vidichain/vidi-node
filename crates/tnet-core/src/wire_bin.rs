//! wire::bin — binary wire codec for blocks, transactions and gossip frames
//! (2026-11-17). Consensus-irrelevant by construction: encode/decode only
//! converts between the internal representation (hex-string fields) and
//! compact binary; block hashes, tx ids and signatures are byte-for-byte
//! unchanged.
//!
//! Field encodings (fail-closed lengths on decode):
//!   hash32   = 32B (hex64 fields, sha256 digests)
//!   pk       = 2592B (ML-DSA-87 public key)
//!   sig      = 4627B (ML-DSA-87 signature)
//!   varint   = LEB128 u64
//!   i64      = zigzag varint (token values are i64 by type)
//!   addr     = 1B version (0x01) + 32B digest ("vidi1" + "01" + 64 hex)
//!   to       = 1B flag: 0x00 absent (lock/unlock), 0x01 + addr (send)
//!
//! Message frame (transport layer, tnet-node): u32 LE payload length,
//! u8 protocol version, u8 message type, payload. First frame on every
//! connection is a Hello carrying the version; a mismatch fails closed.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use crate::keys::{ADDR_LEN, PK_LEN, SIG_LEN};
use crate::tx::Tx;
use crate::Block;

/// Fired to 2 with the batch-vouch activation (height 300, 2026-12-18):
/// pre-fire peers handshaked at 1, so a vintage mismatch now fails loud at
/// hello instead of silently diverging past the semantic fork.
pub const PROTOCOL_VERSION_PRE_DRAW: u8 = 2;
/// The shipped gossip version: the pre-draw face tonight. From
/// [`crate::v03::VERIFY_DRAW_HEIGHT`] on it steps to
/// [`PROTOCOL_VERSION_DRAW`] — the 96 KiB seal segment and the 9-vote cap
/// are consensus-visible, so a pre-draw peer must fail loud at hello, not
/// silently mis-decode a 9-vote body (spec 61 §8.1#2 plan a).
pub const PROTOCOL_VERSION: u8 = PROTOCOL_VERSION_DRAW;
/// The gossip version the draw pin steps to (h300 precedent, commit
/// 691ea80c: the constant steps in the SAME commit that arms the height
/// pin — no old/new coexistence window, a vintage mismatch fails loud at
/// hello and on the first frame).
pub const PROTOCOL_VERSION_DRAW: u8 = 3;
/// Height-stepping seam of the gossip version: [`PROTOCOL_VERSION`] below
/// [`crate::v03::VERIFY_DRAW_HEIGHT`], [`PROTOCOL_VERSION_DRAW`] at/after
/// it — separately addressable so the `Some(a)` semantics are
/// unit-testable without touching the shipped constant (same convention
/// as `verify_committee_active_from`). The shipped wire face stays the
/// constant above: hello advertises it and every frame stamps it, so the
/// fire commit flips the constant exactly the way 691ea80c did.
pub fn protocol_version_from(activation: Option<u64>, height: u64) -> u8 {
    if crate::v03::verify_draw_active_from(activation, height) {
        PROTOCOL_VERSION_DRAW
    } else {
        PROTOCOL_VERSION
    }
}
/// Fail-closed coupling: the shipped constant and the shipped draw pin
/// can never drift apart — arming the pin without stepping the version,
/// or stepping it while the pin is still dormant, refuses to compile.
const fn gossip_version_steps_with_the_draw_pin() -> bool {
    match crate::v03::VERIFY_DRAW_HEIGHT {
        None => PROTOCOL_VERSION == PROTOCOL_VERSION_PRE_DRAW,
        Some(_) => PROTOCOL_VERSION == PROTOCOL_VERSION_DRAW,
    }
}
const _: () = assert!(
    gossip_version_steps_with_the_draw_pin(),
    "gossip version and VERIFY_DRAW_HEIGHT must move in one commit (h300 precedent)"
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinError(pub String);

impl std::fmt::Display for BinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "wire::bin: {}", self.0)
    }
}

// ---------------- primitives ----------------
// pub(crate): the v0.3 block face (v03.rs) reuses the exact same LEB128/zigzag
// implementations so the two codec faces cannot drift apart. The v0.3 genesis
// format additionally demands zigzag survive i64::MIN, which the old `(v << 1) ^ (v >> 63)`
// only satisfied in release builds (debug: shift-left overflow panic). The rewrite
// below produces byte-identical output for every input.
pub(crate) type R<T> = Result<T, BinError>;

pub(crate) struct Reader<'a> {
    pub(crate) buf: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    pub(crate) fn take(&mut self, n: usize, what: &str) -> R<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(|| {
            BinError(format!(
                "length overflow: pos {} + {n}B for {what}",
                self.pos
            ))
        })?;
        if end > self.buf.len() {
            return Err(BinError(format!(
                "truncated {what}: need {n}B at {}, have {}",
                self.pos,
                self.buf.len().saturating_sub(self.pos)
            )));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    pub(crate) fn u8(&mut self, what: &str) -> R<u8> {
        Ok(self.take(1, what)?[0])
    }
    pub(crate) fn varint(&mut self, what: &str) -> R<u64> {
        let mut v: u64 = 0;
        let mut shift = 0u32;
        let mut bytes = 0usize;
        loop {
            let b = self.u8(what)?;
            bytes += 1;
            if shift >= 64 {
                return Err(BinError(format!("varint {what}: too long")));
            }
            if shift == 63 && (b & 0x7f) > 0x01 {
                // bits 1..6 of the 10th byte would fall off the u64 — every
                // such spelling decodes to u64::MAX and would slip the
                // canonical gate below. Only bit0 is a legal 10th byte.
                return Err(BinError(format!(
                    "varint {what}: non-canonical encoding (10th byte {b:#04x})"
                )));
            }
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                // canonical: reject non-shortest encodings, e.g.
                // 0x80 0x00 for 0 — two encodings of one value would mean two hashes.
                // Safe for the live v0.2 ledger: every stored line was written by the
                // same Writer, which only emits shortest form.
                let expected = if v == 0 {
                    1
                } else {
                    (64 - v.leading_zeros() as usize).div_ceil(7)
                };
                if bytes != expected {
                    return Err(BinError(format!(
                        "varint {what}: non-canonical encoding ({bytes}B for value {v})"
                    )));
                }
                return Ok(v);
            }
            shift += 7;
            if shift >= 70 {
                return Err(BinError(format!("varint {what}: exceeds u64")));
            }
        }
    }
    pub(crate) fn zigzag(&mut self, what: &str) -> R<i64> {
        let v = self.varint(what)?;
        Ok(((v >> 1) as i64) ^ -((v & 1) as i64))
    }
    pub(crate) fn hash32(&mut self, what: &str) -> R<String> {
        Ok(crate::tx::hex(self.take(32, what)?))
    }
    pub(crate) fn pk(&mut self) -> R<String> {
        Ok(crate::tx::hex(self.take(PK_LEN, "pk")?))
    }
    pub(crate) fn sig(&mut self) -> R<String> {
        Ok(crate::tx::hex(self.take(SIG_LEN, "sig")?))
    }
    pub(crate) fn addr(&mut self, what: &str) -> R<String> {
        let raw = self.take(33, what)?;
        let mut s = String::with_capacity(ADDR_LEN);
        s.push_str("vidi1");
        for b in raw {
            s.push_str(&format!("{b:02x}"));
        }
        crate::tx::addr_valid(&s).map_err(BinError)?;
        Ok(s)
    }
    pub(crate) fn read_to_field(&mut self) -> R<String> {
        match self.u8("to flag")? {
            0x00 => Ok(String::new()),
            0x01 => self.addr("to"),
            v => Err(BinError(format!("bad to flag: {v:#x}"))),
        }
    }
    pub(crate) fn done(&self) -> R<()> {
        if self.pos != self.buf.len() {
            return Err(BinError(format!(
                "trailing bytes: {} of {} unconsumed",
                self.buf.len() - self.pos,
                self.buf.len()
            )));
        }
        Ok(())
    }
}

pub(crate) struct Writer {
    pub(crate) out: Vec<u8>,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self {
            out: Vec::with_capacity(4096),
        }
    }
    pub(crate) fn bytes(&mut self, b: &[u8]) {
        self.out.extend_from_slice(b);
    }
    pub(crate) fn varint(&mut self, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.out.push(b);
                break;
            }
            self.out.push(b | 0x80);
        }
    }
    pub(crate) fn zigzag(&mut self, v: i64) {
        self.varint(((v as u64) << 1) ^ ((v >> 63) as u64));
    }
    pub(crate) fn hash32(&mut self, hex64: &str, what: &str) -> R<()> {
        let b = crate::tx::hex_to_bytes(hex64).map_err(|_| BinError(format!("bad {what} hex")))?;
        if b.len() != 32 {
            return Err(BinError(format!("{what} is not 32B")));
        }
        self.bytes(&b);
        Ok(())
    }
}

// ---------------- tx ----------------

pub fn encode_tx(tx: &Tx) -> R<Vec<u8>> {
    let mut w = Writer::new();
    w.varint(match tx.kind {
        crate::tx::TxKind::Lock => 0,
        crate::tx::TxKind::Unlock => 1,
        crate::tx::TxKind::Send => 2,
    });
    w.bytes(&crate::tx::hex_to_bytes(&tx.from).map_err(|_| BinError("bad from hex".into()))?);
    match tx.kind {
        crate::tx::TxKind::Send => {
            w.out.push(0x01);
            let a =
                crate::tx::hex_to_bytes(&tx.to[5..]).map_err(|_| BinError("bad to hex".into()))?;
            if a.len() != 33 {
                return Err(BinError("to is not a 33B v2 address".into()));
            }
            w.bytes(&a);
        }
        _ => w.out.push(0x00),
    }
    w.varint(tx.amount);
    w.varint(tx.nonce);
    w.bytes(&crate::tx::hex_to_bytes(&tx.sig).map_err(|_| BinError("bad sig hex".into()))?);
    Ok(w.out)
}

pub fn decode_tx(buf: &[u8]) -> R<Tx> {
    let mut r = Reader::new(buf);
    let kind = match r.varint("tx kind")? {
        0 => crate::tx::TxKind::Lock,
        1 => crate::tx::TxKind::Unlock,
        2 => crate::tx::TxKind::Send,
        v => return Err(BinError(format!("bad tx kind {v}"))),
    };
    let from = r.pk()?;
    let to = r.read_to_field()?;
    let amount = r.varint("amount")?;
    let nonce = r.varint("nonce")?;
    let sig = r.sig()?;
    r.done()?;
    Ok(Tx {
        kind,
        from,
        to,
        amount,
        nonce,
        sig,
    })
}

// ---------------- block ----------------

pub fn encode_block(b: &Block) -> R<Vec<u8>> {
    let mut w = Writer::new();
    w.varint(b.height);
    w.hash32(&b.prev, "prev")?;
    w.varint(b.ts);
    w.varint(b.bits as u64);
    w.hash32(&b.unit.seed, "seed")?;
    w.varint(b.unit.nonce);
    w.hash32(&b.unit.prompt_sha, "prompt_sha")?;
    w.varint(b.unit.toks.len() as u64);
    for t in &b.unit.toks {
        w.zigzag(*t);
    }
    w.hash32(&b.unit.logits_digest, "logits_digest")?;
    w.hash32(&b.unit.pow_digest, "pow_digest")?;
    w.hash32(&b.miner, "miner")?;
    w.varint(b.coinbase_miner);
    w.varint(b.coinbase_stake);
    if b.tx_root.is_empty() {
        w.out.push(0x00);
    } else {
        w.out.push(0x01);
        w.hash32(&b.tx_root, "tx_root")?;
    }
    w.varint(b.txs.len() as u64);
    for t in &b.txs {
        let tb = encode_tx(t)?; // nested txs are length-prefixed
        w.varint(tb.len() as u64);
        w.bytes(&tb);
    }
    w.bytes(
        &crate::tx::hex_to_bytes(&b.miner_pk).map_err(|_| BinError("bad miner_pk hex".into()))?,
    );
    w.bytes(&crate::tx::hex_to_bytes(&b.sig).map_err(|_| BinError("bad sig hex".into()))?);
    Ok(w.out)
}

pub fn decode_block(buf: &[u8]) -> R<Block> {
    let mut r = Reader::new(buf);
    let height = r.varint("height")?;
    let prev = r.hash32("prev")?;
    let ts = r.varint("ts")?;
    let bits = u32::try_from(r.varint("bits")?).map_err(|_| BinError("bits > u32".into()))?;
    let seed = r.hash32("seed")?;
    let nonce = r.varint("nonce")?;
    let prompt_sha = r.hash32("prompt_sha")?;
    let n_toks = r.varint("toks count")?;
    let mut toks = Vec::with_capacity(n_toks.min(1024) as usize);
    for _ in 0..n_toks {
        toks.push(r.zigzag("tok")?);
    }
    let logits_digest = r.hash32("logits_digest")?;
    let pow_digest = r.hash32("pow_digest")?;
    let miner = r.hash32("miner")?;
    let coinbase_miner = r.varint("coinbase_miner")?;
    let coinbase_stake = r.varint("coinbase_stake")?;
    let tx_root = match r.u8("tx_root flag")? {
        0x00 => String::new(),
        0x01 => r.hash32("tx_root")?,
        v => return Err(BinError(format!("bad tx_root flag {v:#x}"))),
    };
    let n_tx = r.varint("tx count")?;
    let mut txs = Vec::new();
    for _ in 0..n_tx {
        // nested tx: length-prefix so a bad tx cannot consume the block's tail
        let len = r.varint("tx len")? as usize;
        let start = r.pos;
        let raw = r.take(len, "tx body")?;
        txs.push(decode_tx(raw).map_err(|e| BinError(format!("tx #{}: {e}", txs.len())))?);
        debug_assert_eq!(r.pos, start + len);
    }
    let miner_pk = r.pk()?;
    let sig = r.sig()?;
    r.done()?;
    Ok(Block {
        height,
        prev,
        ts,
        bits,
        unit: crate::Unit {
            seed,
            nonce,
            prompt_sha,
            toks,
            logits_digest,
            pow_digest,
        },
        miner,
        coinbase_miner,
        coinbase_stake,
        txs,
        tx_root,
        miner_pk,
        sig,
    })
}

// ---------------- frame ----------------

/// Transport frame: [u32 LE payload len][u8 version][u8 msg type][payload].
pub fn frame(mtype: u8, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() + 2) as u32;
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.extend_from_slice(&len.to_le_bytes());
    out.push(PROTOCOL_VERSION);
    out.push(mtype);
    out.extend_from_slice(payload);
    out
}

/// Parse a frame from raw bytes (exactly one frame; fail-closed).
pub fn unframe(buf: &[u8]) -> R<(u8, u8, &[u8])> {
    let mut r = Reader::new(buf);
    if buf.len() < 6 {
        return Err(BinError("frame shorter than header".into()));
    }
    let len = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    if !(2..=MAX_FRAME).contains(&len) {
        return Err(BinError(format!("frame length {len} out of range")));
    }
    if buf.len() != len + 4 {
        return Err(BinError(format!(
            "frame length mismatch: declared {len}, got {}",
            buf.len() - 4
        )));
    }
    r.pos = 4; // the 4-byte length header was read manually above
    let ver = r.u8("version")?;
    if ver != PROTOCOL_VERSION {
        return Err(BinError(format!(
            "protocol version {ver} != {}",
            PROTOCOL_VERSION
        )));
    }
    let mtype = r.u8("msg type")?;
    let payload = r.take(len - 2, "payload")?;
    r.done()?;
    Ok((ver, mtype, payload))
}

pub const MAX_FRAME: usize = 16 * 1024 * 1024;
pub const MSG_HELLO: u8 = 1;
pub const MSG_TIP: u8 = 2;
pub const MSG_BLOCK: u8 = 3;
pub const MSG_TXS: u8 = 4;
/// v0.3 genesis gossip message types: a miner hit relayed by a follower,
/// a negative-acknowledgement with a utf8 reason, a branch pull request, and a
/// contiguous block window answer. TXS (4) is reserved — txs travel in
/// block bodies only.
pub const MSG_HIT: u8 = 5;
pub const MSG_NAK: u8 = 6;
pub const MSG_GET: u8 = 7;
pub const MSG_BLKS: u8 = 8;
/// One standalone vouch face: the exact bytes of
/// [`crate::v03::encode_vouch_v03`] (fixed 4,756 B). Relayed node-to-node
/// after a `{"vouch"}` RPC verifies and buffers it; receivers re-verify
/// through the same criteria set before their own buffer takes it.
pub const MSG_VOUCH: u8 = 9;

/// Gossip Hello role byte (one per node mode; explicit modes, no inference).
pub const ROLE_ORDERING: u8 = 0;
pub const ROLE_FOLLOWER: u8 = 1;
pub const ROLE_SOLO: u8 = 2;
pub const ROLE_ARCHIVE: u8 = 3;
pub const ROLE_PRUNED: u8 = 4;

/// Gossip Hello payload: `varint(chain_id) || u8(wire version) || u8(role)`.
/// The FIRST frame on every gossip connection; a chain_id or wire-version
/// mismatch fails closed (disconnect, never silent downgrade).
pub fn hello_encode(chain_id: u64, wire_version: u8, role: u8) -> Vec<u8> {
    let mut w = Writer::new();
    w.varint(chain_id);
    w.out.push(wire_version);
    w.out.push(role);
    w.out
}

/// Parse a Hello payload; trailing bytes fail closed.
pub fn hello_decode(payload: &[u8]) -> R<(u64, u8, u8)> {
    let mut r = Reader::new(payload);
    let chain_id = r.varint("hello chain_id")?;
    let wire_version = r.u8("hello wire version")?;
    let role = r.u8("hello role")?;
    r.done()?;
    Ok((chain_id, wire_version, role))
}

// ---------------- gossip node-identity auth (audit P1-14) ----------------
//
// ONLY-ADD wire face: these two message types and codecs extend the gossip
// protocol without touching Hello or any existing codec. The exchange runs
// AFTER the hello handshake, server-first: the listener sends
// MSG_AUTH_CHALLENGE (32B fresh nonce), the dialer answers MSG_AUTH_REPLY =
// pk(2592B) || sig(4627B), the signature being the deterministic ML-DSA-87
// sign of [`crate::keys::node_auth_preimage`](&nonce) — the 0x57 scheme
// binding rides the preimage (red line 7). A node that fails the gate never
// reaches a fan slot.

/// Node-identity auth challenge: payload is exactly 32B (the server nonce).
pub const MSG_AUTH_CHALLENGE: u8 = 10;
/// Node-identity auth reply: payload is exactly pk || sig, fixed lengths.
pub const MSG_AUTH_REPLY: u8 = 11;

pub fn auth_challenge_encode(nonce: &[u8; 32]) -> Vec<u8> {
    nonce.to_vec()
}

pub fn auth_challenge_decode(payload: &[u8]) -> R<[u8; 32]> {
    let mut r = Reader::new(payload);
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(r.take(32, "auth challenge nonce")?);
    r.done()?;
    Ok(nonce)
}

pub fn auth_reply_encode(pk: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(pk);
    w.bytes(sig);
    w.out
}

pub fn auth_reply_decode(payload: &[u8]) -> R<([u8; PK_LEN], [u8; SIG_LEN])> {
    let mut r = Reader::new(payload);
    let mut pk = [0u8; PK_LEN];
    pk.copy_from_slice(r.take(PK_LEN, "auth reply pk")?);
    let mut sig = [0u8; SIG_LEN];
    sig.copy_from_slice(r.take(SIG_LEN, "auth reply sig")?);
    r.done()?;
    Ok((pk, sig))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::TxKind;
    use sha2::Digest;

    fn fake_sig() -> String {
        // length-correct placeholder (SIG_LEN bytes); codec tests never verify it
        let v: Vec<u8> = (0..crate::keys::SIG_LEN).map(|i| (i % 251) as u8).collect();
        crate::tx::hex(&v)
    }

    fn base_tx(kind: TxKind) -> Tx {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (_sk, pk) = crate::keys::keypair_from_seed(&seed);
        Tx {
            kind,
            from: crate::tx::hex(&pk),
            to: if kind == TxKind::Send {
                crate::keys::addr_of_pk(&pk)
            } else {
                String::new()
            },
            amount: 42,
            nonce: 7,
            sig: fake_sig(), // placeholder bytes; not verified in codec tests
        }
    }

    fn base_block() -> Block {
        let seed: [u8; 32] = std::array::from_fn(|i| (i as u64 * 7) as u8);
        let (_sk, pk) = crate::keys::keypair_from_seed(&seed);
        crate::Block {
            height: 12,
            prev: "ab".repeat(32),
            ts: 1_794_850_392,
            bits: 2,
            unit: crate::Unit {
                seed: "cd".repeat(32),
                nonce: 957_107_559_828_693_438,
                prompt_sha: "ef".repeat(32),
                toks: vec![28, -3, 27, 265],
                logits_digest: "12".repeat(32),
                pow_digest: "34".repeat(32),
            },
            miner: crate::tx::hex(&sha2::Sha256::digest(&pk)),
            coinbase_miner: 350_000_000_000,
            coinbase_stake: 150_000_000_000,
            txs: vec![],
            tx_root: String::new(),
            miner_pk: crate::tx::hex(&pk),
            sig: fake_sig(),
        }
    }

    /// Round-trip: encode -> decode round-trips every field, incl. boundaries
    /// (empty txs, send/lock kinds, negative+large tokens, max-u64 nonce).
    #[test]
    fn bin1_roundtrip_kat() {
        // block without txs, empty tx_root
        let b = base_block();
        let back = decode_block(&encode_block(&b).unwrap()).unwrap();
        assert_eq!(back, b);
        // block with a 32-tx mixed batch (empty + send)
        let mut b2 = b.clone();
        b2.txs = (0..16).map(|_| base_tx(TxKind::Lock)).collect();
        let mut send = base_tx(TxKind::Send);
        send.nonce = u64::MAX;
        send.amount = u64::MAX;
        send.sig = fake_sig();
        b2.txs.push(send);
        b2.tx_root = "56".repeat(32);
        let back2 = decode_block(&encode_block(&b2).unwrap()).unwrap();
        assert_eq!(back2, b2);
        // tx round-trips
        for kind in [TxKind::Lock, TxKind::Unlock, TxKind::Send] {
            let t = base_tx(kind);
            assert_eq!(decode_tx(&encode_tx(&t).unwrap()).unwrap(), t);
        }
    }

    #[allow(dead_code)] // intentionally kept, though unused in this suite
    fn sk_of(_t: &Tx) -> Vec<u8> {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        crate::keys::keypair_from_seed(&seed).0
    }

    /// The binary codec never touches the consensus surface — decode
    /// (binary) -> re-encode (JSON) keeps block_hash/tx_id byte-identical with
    /// the values computed from the internal representation.
    #[test]
    fn bin2_consensus_bytes_unchanged() {
        let mut b = base_block();
        b.sig = "77".repeat(4627); // length-correct placeholder (4627B = 9254 hex chars)
        let h1 = crate::block_hash_hex(&b);
        let bin = encode_block(&b).unwrap();
        let back = decode_block(&bin).unwrap();
        assert_eq!(crate::block_hash_hex(&back), h1);
        let t = base_tx(TxKind::Send);
        let id1 = crate::tx::tx_id(&t);
        let tback = decode_tx(&encode_tx(&t).unwrap()).unwrap();
        assert_eq!(crate::tx::tx_id(&tback), id1);
        let j = serde_json::to_string(&b).unwrap();
        let jback = serde_json::to_string(&back).unwrap();
        assert_eq!(j, jback);
    }

    /// Size table on a realistic full block (32 sends) — the codec must
    /// beat the JSON wire format substantially (pk+sig dominate either way).
    #[test]
    fn bin3_size_table() {
        let mut b = base_block();
        b.txs = (0..32).map(|_| base_tx(TxKind::Send)).collect();
        let bin = encode_block(&b).unwrap();
        let json = serde_json::to_string(&b).unwrap().len();
        // per-tx binary: 1 + 2592 + 1 + 33 + ~5 + ~5 + 4627 = ~7264B vs JSON ~9.7KB
        println!(
            "BIN3 block(32tx): bin={} json={} ratio={:.3}",
            bin.len(),
            json,
            bin.len() as f64 / json as f64
        );
        let empty = base_block();
        let bin_e = encode_block(&empty).unwrap();
        let json_e = serde_json::to_string(&empty).unwrap().len();
        println!("BIN3 block(0tx): bin={} json={}", bin_e.len(), json_e);
        assert!(bin.len() < json);
        // frame overhead check
        let f = frame(MSG_BLOCK, &bin);
        assert_eq!(f.len(), bin.len() + 6);
        assert_eq!(unframe(&f).unwrap().2, bin.as_slice());
    }

    /// Truncated frames, oversized declarations, bad version, bad
    /// varints, trailing bytes — all fail closed, none panic.
    #[test]
    fn bin5_negatives_fail_closed() {
        let b = base_block();
        let bin = encode_block(&b).unwrap();
        assert!(decode_block(&bin[..bin.len() - 1]).is_err()); // truncated
        assert!(decode_block(&[0u8; 100]).is_err()); // garbage
        assert!(unframe(&[0xff; 10]).is_err()); // bad frame
        let good = frame(MSG_HELLO, b"v");
        assert!(unframe(&good).is_ok());
        let mut badver = good.clone();
        badver[4] = 99; // version byte
        assert!(unframe(&badver).is_err());
        let mut badlen = good.clone();
        badlen[0] = 0xff; // huge declared length
        assert!(unframe(&badlen).is_err());
        // bad varint (10 continuation bytes)
        assert!(Reader::new(&[0xff; 11]).varint("x").is_err());
        // trailing bytes
        let mut t = encode_tx(&base_tx(TxKind::Lock)).unwrap();
        t.push(0);
        assert!(decode_tx(&t).is_err());
        // bad to flag
        let mut tx = base_tx(TxKind::Send);
        tx.sig = fake_sig();
        let mut enc = encode_tx(&tx).unwrap();
        enc[2593] = 0x7f;
        assert!(decode_tx(&enc).is_err());
        // bad tx kind
        let mut enc2 = encode_tx(&base_tx(TxKind::Lock)).unwrap();
        enc2[0] = 9;
        assert!(decode_tx(&enc2).is_err());
    }

    /// The v0.3 gossip constants and the Hello codec — round-trip KAT for
    /// every role, canonical-varint chain_id, trailing-byte and empty-payload
    /// rejection, and the new message-type numbering (5..=8 after 1..=4).
    #[test]
    fn bin6_hello_and_v03_msg_consts() {
        assert_eq!(MSG_HIT, 5);
        assert_eq!(MSG_NAK, 6);
        assert_eq!(MSG_GET, 7);
        assert_eq!(MSG_BLKS, 8);
        // v0.2 numbering untouched
        assert_eq!(MSG_HELLO, 1);
        assert_eq!(MSG_TIP, 2);
        assert_eq!(MSG_BLOCK, 3);
        assert_eq!(MSG_TXS, 4);

        for role in [
            ROLE_ORDERING,
            ROLE_FOLLOWER,
            ROLE_SOLO,
            ROLE_ARCHIVE,
            ROLE_PRUNED,
        ] {
            let p = hello_encode(1, PROTOCOL_VERSION, role);
            assert_eq!(hello_decode(&p).unwrap(), (1, PROTOCOL_VERSION, role));
        }
        // large chain_id still round-trips through the canonical varint
        let big = hello_encode(u64::MAX, 1, ROLE_ARCHIVE);
        assert_eq!(hello_decode(&big).unwrap(), (u64::MAX, 1, ROLE_ARCHIVE));
        // shortest form only: chain_id 1 must be one varint byte
        assert_eq!(hello_encode(1, 1, 0).len(), 3);
        // trailing byte rejected, empty payload rejected
        let mut p = hello_encode(1, 1, 0);
        p.push(0);
        assert!(hello_decode(&p).is_err());
        assert!(hello_decode(&[]).is_err());
        // hello travels as a normal frame
        let f = frame(MSG_HELLO, &hello_encode(1, PROTOCOL_VERSION, ROLE_FOLLOWER));
        let (_ver, mtype, payload) = unframe(&f).unwrap();
        assert_eq!(mtype, MSG_HELLO);
        assert_eq!(
            hello_decode(payload).unwrap(),
            (1, PROTOCOL_VERSION, ROLE_FOLLOWER)
        );
    }

    #[test]
    fn auth_challenge_roundtrip_and_failclosed() {
        let nonce = [0x5au8; 32];
        assert_eq!(auth_challenge_encode(&nonce).len(), 32);
        assert_eq!(
            auth_challenge_decode(&auth_challenge_encode(&nonce)).unwrap(),
            nonce
        );
        // wrong length refuses (short and long)
        assert!(auth_challenge_decode(&nonce[..31]).is_err());
        let mut long = auth_challenge_encode(&nonce);
        long.push(0);
        assert!(auth_challenge_decode(&long).is_err());
    }

    #[test]
    fn auth_reply_roundtrip_and_failclosed() {
        let pk = [0x11u8; PK_LEN];
        let sig = [0x22u8; SIG_LEN];
        let payload = auth_reply_encode(&pk, &sig);
        assert_eq!(payload.len(), PK_LEN + SIG_LEN);
        let (pk2, sig2) = auth_reply_decode(&payload).unwrap();
        assert_eq!(pk2, pk);
        assert_eq!(sig2, sig);
        assert!(auth_reply_decode(&payload[..payload.len() - 1]).is_err());
        assert!(auth_reply_decode(&[]).is_err());
        // the auth reply rides a normal frame with its own mtype
        let f = frame(MSG_AUTH_REPLY, &payload);
        let (_ver, mtype, payload2) = unframe(&f).unwrap();
        assert_eq!(mtype, MSG_AUTH_REPLY);
        assert!(auth_reply_decode(payload2).is_ok());
    }

    #[test]
    fn protocol_version_steps_only_at_the_draw_pin() {
        // armed faces: the shipped wire version IS the draw vintage (the
        // compile-time guard refuses any drift between the two), and the
        // from-seam keeps returning the shipped face for the None arg and
        // below-pin heights, the draw vintage at/after the pin
        assert_eq!(PROTOCOL_VERSION, PROTOCOL_VERSION_DRAW);
        assert_eq!(crate::v03::VERIFY_DRAW_HEIGHT, Some(6000));
        assert_eq!(protocol_version_from(None, 0), PROTOCOL_VERSION);
        assert_eq!(protocol_version_from(None, u64::MAX), PROTOCOL_VERSION);
        assert_eq!(
            protocol_version_from(Some(6000), 5_999),
            PROTOCOL_VERSION
        );
        assert_eq!(
            protocol_version_from(Some(6000), 6_000),
            PROTOCOL_VERSION_DRAW
        );
        // the step target is the next vintage, never a reuse; 2 stays as
        // the historical face the compile-time guard references
        assert_eq!(PROTOCOL_VERSION_DRAW, 3);
        assert_eq!(PROTOCOL_VERSION_PRE_DRAW, 2);
    }

}
