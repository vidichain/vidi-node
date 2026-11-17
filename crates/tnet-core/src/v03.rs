//! Block v0.3 — header/body binary face (genesis Step 1, FINAL spec 2026-11-17).
//!
//! Spec: `.local/运营/主网创世规格-v0.3-2026-11-17.md` (v0.3 FINAL). Wire top level:
//!
//! ```text
//! block_wire = header_len varint || header || body_id(32B) || body_len varint || body
//! block_hash = sha256(header)            // the ONLY block-hash notion
//! body_id    = sha256(body)              // body segment addressing, not in header
//! ```
//!
//! INTERNAL REPRESENTATION (P-1, spec §9.5): all hashes are `[u8;32]`, addresses
//! `[u8;33]` (ver byte + identity), pk/sig `Vec<u8>` — hex exists only at display
//! and ledger-dump boundaries. Zero hex round-trips on the codec path.
//!
//! Binding rules (two, both mandatory):
//! 1. Changing ANY header field outside the unit-derived set (seed/nonce/prompt_sha/
//!    toks/logits_digest/pow_digest) changes the envelope → changes the seed → the
//!    unit fails (prompt_sha mismatch).
//! 2. The unit-derived set is protected by full recomputation
//!    seed→prompt_sha→toks→pow_digest + `check_target_v2`.
//!
//! Coinbase is NOT carried (derived from height); seals aggregate a miner's whole
//! activity in a window (non-contiguous); fee/vouch fields exist but are fail-closed
//! to zero until the Forks table activates them; canonical varint decoding is
//! enforced by the shared Reader (non-shortest form rejected).
//!
//! Frozen pieces untouched: `pow_seed_with_domain` (6th param carries the envelope
//! hash), `check_target_v2` from genesis, seed domain `DOM_SEED_TEST`, v0.2 types
//! and `MAGIC`.

use crate::keys;
use crate::stake::StakeState;
use crate::wire_bin::{BinError, Reader, Writer};
use sha2::{Digest, Sha256};

// ---------------- constants (spec §7.1; testnet values) ----------------

pub const BLOCK_VERSION_V03: u8 = 3;
pub const MAX_TXS: usize = 32;
pub const MAX_BATCH_OPS: usize = 256;
pub const MAX_SEALS: usize = 4;
pub const MAX_VOUCHES: usize = 64;
/// B: per-seal covered-block cap, testnet (mainnet value lives in the params file).
pub const SEAL_RUN_MAX: u64 = 32;
/// W = 2B: escrow burn window in blocks.
pub const ESCROW_WINDOW: u64 = 64;
/// N: state_root interval in blocks.
pub const STATE_ROOT_EVERY: u64 = 50;
/// body cap (header has its own, smaller cap).
pub const MAX_BLOCK_BYTES: usize = 320 * 1024;
pub const HEADER_MAX_BYTES: usize = 4 * 1024;
/// ts may not be more than this far in the future (spec §2.1 #5, KAT).
pub const TS_FUTURE_SKEW_S: u64 = 600;
/// fee weight per op (spec §6.2: weight = body_len + 64 * op_count).
pub const FEE_WEIGHT_PER_OP: u64 = 64;
/// fee adjustment target = MAX_BLOCK_BYTES / 2 (spec §6.2).
pub const FEE_TARGET_WEIGHT: u64 = (MAX_BLOCK_BYTES as u64) / 2;
/// base_fee clamp ceiling (spec §6.2).
pub const FEE_BASE_CAP: u64 = 1_000_000_000;
/// chain_id, testnet (params-file value once the file exists).
pub const CHAIN_ID_TESTNET: u64 = 1;
/// Forks-table placeholders (spec §6.2/§6.4/§7.2): until the genesis params file
/// activates them, fee and vouch surfaces are fail-closed to zero.
pub const FEES_ACTIVE: bool = false;
pub const VOUCHES_ACTIVE: bool = false;

pub const DOMAIN_ENV: &str = "vidi/test/v0.3/env/v2";
pub const DOMAIN_SEAL: &str = "vidi/test/v0.3/seal/v1";
pub const DOMAIN_SEAL_LEAF: &str = "vidi/test/v0.3/seal/leaf/v1";
pub const DOMAIN_TX: &str = "vidi/test/v0.3/tx/v1";
pub const DOMAIN_VOUCH: &str = "vidi/test/v0.3/vouch/v1";
pub const DOMAIN_STATE_LEAF: &str = "vidi/test/v0.3/state/leaf/v1";
pub const DOMAIN_STATE_ROOT: &str = "vidi/test/v0.3/state/root/v1";
/// Shared Merkle leaf/node domains for the four header roots (DECISION, spec §11.10:
/// tree identity comes from the header slot; leaf bytes are already per-tree
/// domain-separated, so one leaf/node pair suffices and keeps the domain table
/// small).
pub const DOMAIN_MERKLE_LEAF: &str = "vidi/test/v0.3/merkle/leaf/v1";
pub const DOMAIN_MERKLE_NODE: &str = "vidi/test/v0.3/merkle/node/v1";

pub const TX_KIND_LOCK: u8 = 0;
pub const TX_KIND_UNLOCK: u8 = 1;
pub const TX_KIND_SEND: u8 = 2;
pub const TX_KIND_BATCH: u8 = 3;

pub const ADDR_LEN: usize = 33;

fn b2s(e: BinError) -> String {
    e.0
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn varint_bytes(v: u64) -> Vec<u8> {
    let mut w = Writer::new();
    w.varint(v);
    w.out
}

/// Address display form ("vidi1" + hex) — the ONLY place hex is minted for
/// addresses; internal type is `[u8;33]`.
pub fn addr_str(a: &[u8; 33]) -> String {
    format!("vidi1{}", hexs(a))
}

/// Display form of a 32B hash (dump/logging boundary).
pub fn hash_str(h: &[u8; 32]) -> String {
    hexs(h)
}

// ---------------- data types (bytes-native, P-1) ----------------

/// Unit of verifiable work (the unit-derived set, protected by recomputation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitV03 {
    pub seed: [u8; 32],      // pow_seed_v03 output
    pub nonce: u64,
    pub prompt_sha: [u8; 32],
    pub toks: Vec<i64>,        // exactly 4, zigzag varints on the wire
    pub logits_digest: [u8; 32],
    pub pow_digest: [u8; 32],  // check_target_v2 input
}

/// One op inside a general batch tx. Op kind codes reuse the tx kind codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchOp {
    Send { to: [u8; 33], amount: u64 },
    Lock { amount: u64 },
    Unlock { amount: u64 },
}

/// v0.3 transaction. `first_pk`/`sig` are WITNESS fields: tx_id = sha256(body) and
/// the signature covers chain_id||DOMAIN_TX||body only. `fee` is fail-closed to 0
/// until the Forks table activates fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxV03 {
    pub kind: u8,                  // TX_KIND_*
    pub from: [u8; 33],            // address v2 binary
    pub nonce: u64,                // single nonce (batch included)
    pub fee: u64,                  // genesis: 0 (fail-closed)
    pub to: [u8; 33],              // send only; zeroed otherwise
    pub amount: u64,               // lock/unlock/send
    pub ops: Vec<BatchOp>,         // batch only (1..=256)
    pub first_pk: Option<Vec<u8>>, // witness: first-spend pk for the Step 2 registry
    pub sig: Vec<u8>,              // witness: ML-DSA-87 over chain_id||DOMAIN_TX||body
}

/// Aggregation seal (§4). Covers ALL canonical blocks mined by `miner` within
/// [first_height, last_height] (non-contiguous), `count` of them, ≤ B.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealV03 {
    pub carries_pk: bool,     // flags bit0
    pub miner: [u8; 33],
    pub first_height: u64,
    pub last_height: u64,
    pub count: u32,           // covered block count
    pub block_root: [u8; 32], // domain-separated leaf root
    pub pk: Option<Vec<u8>>,  // 2592B; present iff carries_pk
    pub sig: Vec<u8>,         // 4627B
}

/// Vouch (§6.4, reserved; fail-closed to 0 vouches until activated).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VouchV03 {
    pub signer: [u8; 33],
    pub block_hash: [u8; 32], // header hash of the vouched block
    pub sig: Vec<u8>,         // 4627B
}

/// Header (§2.1) — the ONLY hash preimage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderV03 {
    pub height: u64,
    pub prev: [u8; 32], // parent header hash
    pub ts: u64,
    pub bits: u8,
    pub unit: UnitV03,
    pub miner: [u8; 33],
    pub tx_count: u32,
    pub tx_root: [u8; 32],
    pub state_root: Option<[u8; 32]>, // Some iff height % N == 0
    pub seals_count: u32,
    pub seals_root: [u8; 32],
    pub vouches_count: u32,
    pub vouches_root: [u8; 32],
    pub base_fee: u64,   // genesis: 0
    pub fee_burned: u64, // genesis: 0
}

/// Body (§2.2) — authenticated by the three roots in the header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyV03 {
    pub txs: Vec<TxV03>,
    pub seals: Vec<SealV03>,
    pub vouches: Vec<VouchV03>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockV03 {
    pub header: HeaderV03,
    pub body: BodyV03,
}

// ---------------- identity helpers ----------------

/// pk -> address v2 bytes: [0x01] ++ sha256(pk)[..32].
pub fn addr_bytes_of_pk(pk: &[u8]) -> [u8; 33] {
    let h = Sha256::digest(pk);
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1..].copy_from_slice(&h[..32]);
    a
}

// ---------------- unified Merkle (spec §2.4) ----------------

/// Domain-separated binary Merkle; duplicate-last on odd levels (Bitcoin-style,
/// pinned); empty tree = 32 zero bytes (pinned). The four header roots share this
/// one implementation; `merkle_proof`/`merkle_verify` give inclusion proofs and the
/// tests cross-check against an independent naive fold.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = leaves
        .iter()
        .map(|l| {
            let mut h = Sha256::new();
            h.update(DOMAIN_MERKLE_LEAF.as_bytes());
            h.update(l);
            sha(&h.finalize())
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let l = level[i];
            let r = if i + 1 < level.len() { level[i + 1] } else { level[i] }; // duplicate-last
            let mut h = Sha256::new();
            h.update(DOMAIN_MERKLE_NODE.as_bytes());
            h.update(l);
            h.update(r);
            next.push(sha(&h.finalize()));
            i += 2;
        }
        level = next;
    }
    level[0]
}

/// Sibling hashes bottom-up for leaf `idx` (already-hashed leaves in).
pub fn merkle_proof(leaves: &[[u8; 32]], idx: usize) -> Option<Vec<[u8; 32]>> {
    if leaves.is_empty() || idx >= leaves.len() {
        return None;
    }
    let hash_leaf = |l: &[u8; 32]| {
        let mut h = Sha256::new();
        h.update(DOMAIN_MERKLE_LEAF.as_bytes());
        h.update(l);
        sha(&h.finalize())
    };
    let mut level: Vec<[u8; 32]> = leaves.iter().map(|l| hash_leaf(l)).collect();
    let mut i = idx;
    let mut proof = Vec::new();
    while level.len() > 1 {
        // sibling: left partner when we are the right child, right partner when we
        // are the left child, ourselves on the duplicated odd-last leaf
        let sib = if i & 1 == 1 {
            level[i - 1]
        } else if i + 1 < level.len() {
            level[i + 1]
        } else {
            level[i]
        };
        proof.push(sib);
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut j = 0;
        while j < level.len() {
            let l = level[j];
            let r = if j + 1 < level.len() { level[j + 1] } else { level[j] };
            let mut h = Sha256::new();
            h.update(DOMAIN_MERKLE_NODE.as_bytes());
            h.update(l);
            h.update(r);
            next.push(sha(&h.finalize()));
            j += 2;
        }
        level = next;
        i >>= 1;
    }
    Some(proof)
}

/// Verify an inclusion proof for raw leaf bytes at `idx`.
pub fn merkle_verify(
    root: &[u8; 32],
    leaf_raw: &[u8; 32],
    mut idx: usize,
    proof: &[[u8; 32]],
) -> bool {
    let mut h = Sha256::new();
    h.update(DOMAIN_MERKLE_LEAF.as_bytes());
    h.update(leaf_raw);
    let mut cur = sha(&h.finalize());
    for sib in proof {
        let mut h = Sha256::new();
        h.update(DOMAIN_MERKLE_NODE.as_bytes());
        if idx & 1 == 1 {
            h.update(sib);
            h.update(&cur);
        } else {
            h.update(&cur);
            h.update(sib);
        }
        cur = sha(&h.finalize());
        idx >>= 1;
    }
    &cur == root
}

// ---------------- codec: tx ----------------

/// Canonical tx BODY: kind varint + from 33B + nonce varint + fee varint + payload.
pub fn tx_body_bytes(t: &TxV03) -> Result<Vec<u8>, String> {
    let mut w = Writer::new();
    w.varint(t.kind as u64);
    w.bytes(&t.from);
    w.varint(t.nonce);
    w.varint(t.fee);
    match t.kind {
        TX_KIND_LOCK | TX_KIND_UNLOCK => {
            if t.to != [0u8; 33] || !t.ops.is_empty() {
                return Err(format!("tx kind {} must not carry recipient/ops", t.kind));
            }
            w.varint(t.amount);
        }
        TX_KIND_SEND => {
            if !t.ops.is_empty() {
                return Err("single send must not carry ops".into());
            }
            if t.to == [0u8; 33] {
                return Err("send missing recipient".into());
            }
            w.varint(1); // out_count
            w.bytes(&t.to);
            w.varint(t.amount);
        }
        TX_KIND_BATCH => {
            if t.ops.is_empty() || t.ops.len() > MAX_BATCH_OPS {
                return Err(format!(
                    "batch ops must number 1..={MAX_BATCH_OPS}, got {}",
                    t.ops.len()
                ));
            }
            if t.to != [0u8; 33] {
                return Err("batch must not carry a top-level recipient".into());
            }
            w.varint(t.ops.len() as u64);
            for op in &t.ops {
                match op {
                    BatchOp::Send { to, amount } => {
                        w.varint(TX_KIND_SEND as u64);
                        w.bytes(to);
                        w.varint(*amount);
                    }
                    BatchOp::Lock { amount } => {
                        w.varint(TX_KIND_LOCK as u64);
                        w.varint(*amount);
                    }
                    BatchOp::Unlock { amount } => {
                        w.varint(TX_KIND_UNLOCK as u64);
                        w.varint(*amount);
                    }
                }
            }
        }
        k => return Err(format!("tx kind {k} is not defined on the v0.3 face (fail-closed)")),
    }
    Ok(w.out)
}

/// Signature message: chain_id varint || DOMAIN_TX || body (spec §2.3).
pub fn tx_sign_msg(t: &TxV03) -> Result<Vec<u8>, String> {
    let mut m = varint_bytes(CHAIN_ID_TESTNET);
    m.extend_from_slice(DOMAIN_TX.as_bytes());
    m.extend_from_slice(&tx_body_bytes(t)?);
    Ok(m)
}

/// tx_id = sha256(body).
pub fn tx_id_v03(t: &TxV03) -> Result<[u8; 32], String> {
    Ok(sha(&tx_body_bytes(t)?))
}

/// fee weight (§6.2): body_len + 64 * op_count; op_count: send=1, lock/unlock=1,
/// batch = ops count.
pub fn tx_weight(t: &TxV03) -> Result<u64, String> {
    let op_count = match t.kind {
        TX_KIND_LOCK | TX_KIND_UNLOCK | TX_KIND_SEND => 1,
        TX_KIND_BATCH => t.ops.len() as u64,
        k => return Err(format!("tx kind {k} undefined")),
    };
    Ok(tx_body_bytes(t)?.len() as u64 + FEE_WEIGHT_PER_OP * op_count)
}

fn encode_tx_witness(w: &mut Writer, t: &TxV03) -> Result<(), String> {
    match &t.first_pk {
        Some(p) => {
            if p.len() != keys::PK_LEN {
                return Err(format!("first_pk length {} != PK_LEN {}", p.len(), keys::PK_LEN));
            }
            w.bytes(&[0x01]);
            w.bytes(p);
        }
        None => w.bytes(&[0x00]),
    }
    if t.sig.len() != keys::SIG_LEN {
        return Err(format!("sig length {} != SIG_LEN {}", t.sig.len(), keys::SIG_LEN));
    }
    w.bytes(&t.sig);
    Ok(())
}

fn encode_tx(w: &mut Writer, t: &TxV03) -> Result<(), String> {
    let body = tx_body_bytes(t)?;
    w.varint(body.len() as u64);
    w.bytes(&body);
    let mut ww = Writer::new();
    encode_tx_witness(&mut ww, t)?;
    w.varint(ww.out.len() as u64);
    w.bytes(&ww.out);
    Ok(())
}

fn decode_tx(r: &mut Reader) -> Result<TxV03, String> {
    let blen = r.varint("tx body_len").map_err(b2s)? as usize;
    let raw = r.take(blen, "tx body").map_err(b2s)?;
    let mut br = Reader::new(raw);
    let kind = br.varint("tx kind").map_err(b2s)? as u8;
    let from: [u8; 33] = br.take(33, "tx from").map_err(b2s)?.try_into().map_err(|_| "tx from not 33B".to_string())?;
    if from[0] != 0x01 {
        return Err("tx from address ver byte != 0x01 (fail-closed)".into());
    }
    let nonce = br.varint("tx nonce").map_err(b2s)?;
    let fee = br.varint("tx fee").map_err(b2s)?;
    let mut t = TxV03 {
        kind,
        from,
        nonce,
        fee,
        to: [0u8; 33],
        amount: 0,
        ops: vec![],
        first_pk: None,
        sig: Vec::new(),
    };
    match kind {
        TX_KIND_LOCK | TX_KIND_UNLOCK => {
            t.amount = br.varint("tx amount").map_err(b2s)?;
        }
        TX_KIND_SEND => {
            let out_count = br.varint("tx out_count").map_err(b2s)?;
            if out_count != 1 {
                return Err(format!("send out_count must be 1, got {out_count}"));
            }
            t.to = br.take(33, "tx to").map_err(b2s)?.try_into().map_err(|_| "tx to not 33B".to_string())?;
            if t.to[0] != 0x01 {
                return Err("tx to address ver byte != 0x01 (fail-closed)".into());
            }
            t.amount = br.varint("tx amount").map_err(b2s)?;
        }
        TX_KIND_BATCH => {
            let op_count = br.varint("tx op_count").map_err(b2s)? as usize;
            if op_count == 0 || op_count > MAX_BATCH_OPS {
                return Err(format!("batch op_count {op_count} outside 1..={MAX_BATCH_OPS}"));
            }
            for _ in 0..op_count {
                let ok = br.varint("op kind").map_err(b2s)? as u8;
                match ok {
                    TX_KIND_SEND => {
                        let to: [u8; 33] = br
                            .take(33, "op to")
                            .map_err(b2s)?
                            .try_into()
                            .map_err(|_| "op to not 33B".to_string())?;
                        if to[0] != 0x01 {
                            return Err("op to address ver byte != 0x01 (fail-closed)".into());
                        }
                        let amount = br.varint("op amount").map_err(b2s)?;
                        t.ops.push(BatchOp::Send { to, amount });
                    }
                    TX_KIND_LOCK => {
                        t.ops.push(BatchOp::Lock { amount: br.varint("op amount").map_err(b2s)? });
                    }
                    TX_KIND_UNLOCK => {
                        t.ops.push(BatchOp::Unlock { amount: br.varint("op amount").map_err(b2s)? });
                    }
                    k => return Err(format!("batch op kind {k} undefined (fail-closed)")),
                }
            }
        }
        k => return Err(format!("tx kind {k} is not defined on the v0.3 face (fail-closed)")),
    }
    br.done().map_err(b2s)?;
    // witness segment: witness_len varint + witness (pk_flag + [pk] + sig)
    let wlen = r.varint("tx witness_len").map_err(b2s)? as usize;
    let wraw = r.take(wlen, "tx witness").map_err(b2s)?;
    let mut wr = Reader::new(wraw);
    let flag = wr.u8("tx pk_flag").map_err(b2s)?;
    t.first_pk = match flag {
        0x00 => None,
        0x01 => Some(wr.take(keys::PK_LEN, "tx first_pk").map_err(b2s)?.to_vec()),
        v => return Err(format!("bad tx pk_flag: {v:#x}")),
    };
    t.sig = wr.take(keys::SIG_LEN, "tx sig").map_err(b2s)?.to_vec();
    wr.done().map_err(b2s)?;
    Ok(t)
}

// ---------------- codec: seal / vouch ----------------

/// Canonical seal face bytes (also the seal_id preimage).
pub fn seal_face_bytes(s: &SealV03) -> Result<Vec<u8>, String> {
    let mut w = Writer::new();
    let flags: u8 = if s.carries_pk { 0x01 } else { 0x00 };
    w.bytes(&[flags]);
    w.bytes(&s.miner);
    w.varint(s.first_height);
    w.varint(s.last_height);
    w.varint(s.count as u64);
    w.bytes(&s.block_root);
    if s.carries_pk {
        let pk = s.pk.as_ref().ok_or("carries_pk set but pk missing")?;
        if pk.len() != keys::PK_LEN {
            return Err(format!("seal pk length {} != PK_LEN {}", pk.len(), keys::PK_LEN));
        }
        w.bytes(pk);
    } else if s.pk.is_some() {
        return Err("pk present but carries_pk unset (encode fail-closed)".to_string());
    }
    if s.sig.len() != keys::SIG_LEN {
        return Err(format!("seal sig length {} != SIG_LEN {}", s.sig.len(), keys::SIG_LEN));
    }
    w.bytes(&s.sig);
    Ok(w.out)
}

fn decode_seal(r: &mut Reader) -> Result<SealV03, String> {
    let flags = r.u8("seal flags").map_err(b2s)?;
    if flags & !0x01 != 0 {
        return Err(format!("unknown seal flag bits: {flags:#x}"));
    }
    let carries_pk = flags & 0x01 != 0;
    let miner: [u8; 33] = r
        .take(33, "seal miner")
        .map_err(b2s)?
        .try_into()
        .map_err(|_| "seal miner not 33B".to_string())?;
    if miner[0] != 0x01 {
        return Err("seal miner address ver byte != 0x01 (fail-closed)".into());
    }
    let first_height = r.varint("seal first").map_err(b2s)?;
    let last_height = r.varint("seal last").map_err(b2s)?;
    let count = r.varint("seal count").map_err(b2s)? as u32;
    let block_root: [u8; 32] = r
        .take(32, "seal block_root")
        .map_err(b2s)?
        .try_into()
        .map_err(|_| "seal block_root not 32B".to_string())?;
    let pk = if carries_pk {
        Some(r.take(keys::PK_LEN, "seal pk").map_err(b2s)?.to_vec())
    } else {
        None
    };
    let sig = r.take(keys::SIG_LEN, "seal sig").map_err(b2s)?.to_vec();
    Ok(SealV03 { carries_pk, miner, first_height, last_height, count, block_root, pk, sig })
}

/// seal_id = sha256(canonical seal face).
pub fn seal_id_v03(s: &SealV03) -> Result<[u8; 32], String> {
    Ok(sha(&seal_face_bytes(s)?))
}

/// Canonical vouch face bytes (vouch_id preimage).
pub fn vouch_face_bytes(v: &VouchV03) -> Result<Vec<u8>, String> {
    let mut w = Writer::new();
    w.bytes(&v.signer);
    w.bytes(&v.block_hash);
    if v.sig.len() != keys::SIG_LEN {
        return Err(format!("vouch sig length {} != SIG_LEN {}", v.sig.len(), keys::SIG_LEN));
    }
    w.bytes(&v.sig);
    Ok(w.out)
}

/// vouch_id = sha256(canonical vouch face).
pub fn vouch_id_v03(v: &VouchV03) -> Result<[u8; 32], String> {
    Ok(sha(&vouch_face_bytes(v)?))
}

/// Vouch signature message: DOMAIN_VOUCH || signer(33B) || block_hash(32B).
pub fn vouch_msg_bytes(v: &VouchV03) -> Result<Vec<u8>, String> {
    let mut m = DOMAIN_VOUCH.as_bytes().to_vec();
    m.extend_from_slice(&v.signer);
    m.extend_from_slice(&v.block_hash);
    Ok(m)
}

pub fn sign_vouch(sk: &[u8], pk: &[u8], v: &mut VouchV03) -> Result<(), String> {
    let sig = keys::sign_checked(sk, pk, &vouch_msg_bytes(v)?)
        .map_err(|e| format!("vouch sign: {e:?}"))?;
    v.sig = sig;
    Ok(())
}

pub fn verify_vouch(v: &VouchV03, pk: &[u8]) -> Result<bool, String> {
    Ok(keys::verify(pk, &vouch_msg_bytes(v)?, &v.sig))
}

// ---------------- codec: header / body / block ----------------

fn encode_header(h: &HeaderV03) -> Result<Vec<u8>, String> {
    let mut w = Writer::new();
    w.bytes(&[BLOCK_VERSION_V03]);
    w.bytes(&varint_bytes(CHAIN_ID_TESTNET));
    w.varint(h.height);
    w.bytes(&h.prev);
    w.varint(h.ts);
    w.bytes(&[h.bits]);
    w.bytes(&h.unit.seed);
    w.varint(h.unit.nonce);
    w.bytes(&h.unit.prompt_sha);
    if h.unit.toks.len() != 4 {
        return Err(format!("unit.toks must hold exactly 4 entries, got {}", h.unit.toks.len()));
    }
    for t in &h.unit.toks {
        w.zigzag(*t);
    }
    w.bytes(&h.unit.logits_digest);
    w.bytes(&h.unit.pow_digest);
    w.bytes(&h.miner);
    w.varint(h.tx_count as u64);
    w.bytes(&h.tx_root);
    match &h.state_root {
        Some(sr) => {
            w.bytes(&[0x01]);
            w.bytes(sr);
        }
        None => w.bytes(&[0x00]),
    }
    if h.seals_count > MAX_SEALS as u32 {
        return Err(format!("seals_count {} exceeds MAX_SEALS={}", h.seals_count, MAX_SEALS));
    }
    w.bytes(&[h.seals_count as u8]);
    w.bytes(&h.seals_root);
    if h.vouches_count > MAX_VOUCHES as u32 {
        return Err(format!(
            "vouches_count {} exceeds MAX_VOUCHES={}",
            h.vouches_count, MAX_VOUCHES
        ));
    }
    w.bytes(&[h.vouches_count as u8]);
    w.bytes(&h.vouches_root);
    w.varint(h.base_fee);
    w.varint(h.fee_burned);
    Ok(w.out)
}

fn take32(r: &mut Reader, what: &'static str) -> Result<[u8; 32], String> {
    r.take(32, what).map_err(b2s)?.try_into().map_err(|_| format!("{what} not 32B"))
}

fn take33(r: &mut Reader, what: &'static str) -> Result<[u8; 33], String> {
    r.take(33, what).map_err(b2s)?.try_into().map_err(|_| format!("{what} not 33B"))
}

fn decode_header(r: &mut Reader) -> Result<HeaderV03, String> {
    let version = r.u8("version").map_err(b2s)?;
    if version != BLOCK_VERSION_V03 {
        return Err(format!("block version {version} != {BLOCK_VERSION_V03} (fail-closed)"));
    }
    let chain_id = r.varint("chain_id").map_err(b2s)?;
    if chain_id != CHAIN_ID_TESTNET {
        return Err(format!("chain_id {chain_id} != {CHAIN_ID_TESTNET} (fail-closed)"));
    }
    let height = r.varint("height").map_err(b2s)?;
    let prev = take32(r, "prev")?;
    let ts = r.varint("ts").map_err(b2s)?;
    let bits = r.u8("bits").map_err(b2s)?;
    let seed = take32(r, "unit.seed")?;
    let nonce = r.varint("unit.nonce").map_err(b2s)?;
    let prompt_sha = take32(r, "unit.prompt_sha")?;
    let mut toks = Vec::with_capacity(4);
    for _ in 0..4 {
        toks.push(r.zigzag("unit.toks").map_err(b2s)?);
    }
    let logits_digest = take32(r, "unit.logits_digest")?;
    let pow_digest = take32(r, "unit.pow_digest")?;
    let miner = take33(r, "miner")?;
    if miner[0] != 0x01 {
        return Err("miner address ver byte != 0x01 (fail-closed)".into());
    }
    let tx_count = r.varint("tx_count").map_err(b2s)? as u32;
    if tx_count as usize > MAX_TXS {
        return Err(format!("tx_count {tx_count} exceeds MAX_TXS={MAX_TXS}"));
    }
    let tx_root = take32(r, "tx_root")?;
    let sflag = r.u8("state_root flag").map_err(b2s)?;
    let state_root = match sflag {
        0x00 => None,
        0x01 => Some(take32(r, "state_root")?),
        v => return Err(format!("bad state_root flag: {v:#x}")),
    };
    let seals_count = r.u8("seals_count").map_err(b2s)? as u32;
    if seals_count as usize > MAX_SEALS {
        return Err(format!("seals_count {seals_count} exceeds MAX_SEALS={MAX_SEALS}"));
    }
    let seals_root = take32(r, "seals_root")?;
    let vouches_count = r.u8("vouches_count").map_err(b2s)? as u32;
    if vouches_count as usize > MAX_VOUCHES {
        return Err(format!(
            "vouches_count {vouches_count} exceeds MAX_VOUCHES={MAX_VOUCHES}"
        ));
    }
    let vouches_root = take32(r, "vouches_root")?;
    let base_fee = r.varint("base_fee").map_err(b2s)?;
    let fee_burned = r.varint("fee_burned").map_err(b2s)?;
    Ok(HeaderV03 {
        height,
        prev,
        ts,
        bits,
        unit: UnitV03 { seed, nonce, prompt_sha, toks, logits_digest, pow_digest },
        miner,
        tx_count,
        tx_root,
        state_root,
        seals_count,
        seals_root,
        vouches_count,
        vouches_root,
        base_fee,
        fee_burned,
    })
}

fn encode_body(w: &mut Writer, b: &BodyV03) -> Result<(), String> {
    if b.txs.len() > MAX_TXS {
        return Err(format!("tx_count {} exceeds MAX_TXS={}", b.txs.len(), MAX_TXS));
    }
    w.varint(b.txs.len() as u64);
    for t in &b.txs {
        encode_tx(w, t)?;
    }
    if b.seals.len() > MAX_SEALS {
        return Err(format!("seals count {} exceeds MAX_SEALS={}", b.seals.len(), MAX_SEALS));
    }
    w.bytes(&[b.seals.len() as u8]);
    for s in &b.seals {
        w.bytes(&seal_face_bytes(s)?);
    }
    if b.vouches.len() > MAX_VOUCHES {
        return Err(format!(
            "vouches count {} exceeds MAX_VOUCHES={}",
            b.vouches.len(),
            MAX_VOUCHES
        ));
    }
    w.bytes(&[b.vouches.len() as u8]);
    for v in &b.vouches {
        w.bytes(&vouch_face_bytes(v)?);
    }
    Ok(())
}

fn decode_body(r: &mut Reader, hdr_counts: (u32, u32, u32)) -> Result<BodyV03, String> {
    let (tx_count, seals_count, vouches_count) = hdr_counts;
    // the body segment carries its own count; it must match the header's
    let body_tx_count = r.varint("body tx_count").map_err(b2s)? as u32;
    if body_tx_count != tx_count {
        return Err(format!("tx count mismatch header={tx_count} body={body_tx_count}"));
    }
    let mut txs = Vec::with_capacity(tx_count as usize);
    for _ in 0..tx_count {
        txs.push(decode_tx(r)?);
    }
    let sc = r.u8("body seals_count").map_err(b2s)? as u32;
    if sc != seals_count {
        return Err(format!("seals count mismatch header={seals_count} body={sc}"));
    }
    let mut seals = Vec::with_capacity(sc as usize);
    for _ in 0..sc {
        seals.push(decode_seal(r)?);
    }
    let vc = r.u8("body vouches_count").map_err(b2s)? as u32;
    if vc != vouches_count {
        return Err(format!("vouches count mismatch header={vouches_count} body={vc}"));
    }
    let mut vouches = Vec::with_capacity(vc as usize);
    for _ in 0..vc {
        let signer = take33(r, "vouch signer")?;
        if signer[0] != 0x01 {
            return Err("vouch signer ver byte != 0x01 (fail-closed)".into());
        }
        let block_hash = take32(r, "vouch block_hash")?;
        let sig = r.take(keys::SIG_LEN, "vouch sig").map_err(b2s)?.to_vec();
        vouches.push(VouchV03 { signer, block_hash, sig });
    }
    Ok(BodyV03 { txs, seals, vouches })
}

/// Top-level wire form (§2.0): header_len + header + body_id + body_len + body.
pub fn encode_block_v03(b: &BlockV03) -> Result<Vec<u8>, String> {
    let header = encode_header(&b.header)?;
    if header.len() > HEADER_MAX_BYTES {
        return Err(format!(
            "header {}B exceeds HEADER_MAX_BYTES={}",
            header.len(),
            HEADER_MAX_BYTES
        ));
    }
    let mut bw = Writer::new();
    encode_body(&mut bw, &b.body)?;
    if bw.out.len() > MAX_BLOCK_BYTES {
        return Err(format!("body {}B exceeds MAX_BLOCK_BYTES={}", bw.out.len(), MAX_BLOCK_BYTES));
    }
    let mut w = Writer::new();
    w.varint(header.len() as u64);
    w.bytes(&header);
    w.bytes(&sha(&bw.out)); // body_id
    w.varint(bw.out.len() as u64);
    w.bytes(&bw.out);
    Ok(w.out)
}

pub fn decode_block_v03(buf: &[u8]) -> Result<BlockV03, String> {
    if buf.len() > MAX_BLOCK_BYTES + HEADER_MAX_BYTES + 32 {
        return Err("block wire form exceeds size caps (fail-closed)".to_string());
    }
    let mut r = Reader::new(buf);
    let hlen = r.varint("header_len").map_err(b2s)? as usize;
    if hlen > HEADER_MAX_BYTES {
        return Err(format!("header_len {hlen} exceeds HEADER_MAX_BYTES={HEADER_MAX_BYTES}"));
    }
    let hraw = r.take(hlen, "header").map_err(b2s)?;
    let mut hr = Reader::new(hraw);
    let header = decode_header(&mut hr)?;
    hr.done().map_err(b2s)?;
    let body_id = take32(&mut r, "body_id")?;
    let blen = r.varint("body_len").map_err(b2s)? as usize;
    if blen > MAX_BLOCK_BYTES {
        return Err(format!("body_len {blen} exceeds MAX_BLOCK_BYTES={MAX_BLOCK_BYTES}"));
    }
    let body_raw = r.take(blen, "body").map_err(b2s)?;
    r.done().map_err(b2s)?;
    if &sha(body_raw)[..] != &body_id[..] {
        return Err("body_id mismatch (body does not match its digest)".into());
    }
    let mut br = Reader::new(body_raw);
    let body = decode_body(&mut br, (header.tx_count, header.seals_count, header.vouches_count))?;
    br.done().map_err(b2s)?;
    Ok(BlockV03 { header, body })
}

/// §2.0: block hash = sha256(header) — the ONLY block-hash notion (charter
/// tie-break, seal leaves, watchdog, fork evidence all use this).
pub fn block_hash_v03(b: &BlockV03) -> Result<[u8; 32], String> {
    Ok(sha(&encode_header(&b.header)?))
}

pub fn body_id_v03(b: &BlockV03) -> Result<[u8; 32], String> {
    let mut bw = Writer::new();
    encode_body(&mut bw, &b.body)?;
    Ok(sha(&bw.out))
}

// ---------------- envelope v2 + PoW (spec §3) ----------------

/// `envelope_hash = sha256(ENV_DOMAIN || varint(chain_id) || u8(version) || u8(bits)
/// || ts_le || miner(33B) || tx_root || state_root(flag0->zeros) || seals_root
/// || vouches_root || base_fee_le || fee_burned_le)`.
pub fn envelope_hash_v03(h: &HeaderV03) -> Result<[u8; 32], String> {
    let mut out = Sha256::new();
    out.update(DOMAIN_ENV.as_bytes());
    out.update(&varint_bytes(CHAIN_ID_TESTNET));
    out.update(&[BLOCK_VERSION_V03]);
    out.update(&[h.bits]);
    out.update(&h.ts.to_le_bytes());
    out.update(&h.miner);
    out.update(&h.tx_root);
    out.update(&h.state_root.unwrap_or([0u8; 32]));
    out.update(&h.seals_root);
    out.update(&h.vouches_root);
    out.update(&h.base_fee.to_le_bytes());
    out.update(&h.fee_burned.to_le_bytes());
    Ok(sha(&out.finalize()))
}

/// Seed at `nonce`: frozen `pow_seed_with_domain`, 6th param = envelope hash,
/// miner arg = the 32B identity (face miner minus ver byte).
pub fn pow_seed_v03(h: &HeaderV03, nonce: u64) -> Result<[u8; 32], String> {
    let env = envelope_hash_v03(h)?;
    Ok(pow2_pcg64::prims::pow_seed_with_domain(
        pow2_pcg64::prims::DOM_SEED_TEST,
        &h.prev,
        &h.miner[1..33],
        nonce,
        h.height,
        &env,
    ))
}

// ---------------- assembly (miner pre-mining template) ----------------

pub struct AssembleParams {
    pub height: u64,
    pub prev: [u8; 32],
    pub ts: u64,
    pub bits: u8,
    pub miner: [u8; 33],
    /// post-application state root; None when height % N != 0
    pub state_root: Option<[u8; 32]>,
    pub base_fee: u64,
    pub fee_burned: u64,
}

/// Assemble a block from fixed fields + body: computes counts and the three roots
/// from the body (txs in block order; seals sorted by (miner bytes, first_height);
/// vouches sorted by signer bytes), enforces the caps, duplicate-tx-id rejection and
/// the genesis fail-closed rules (fee/vouch zero until activated). The unit stays
/// zeroed — the miner fills it from pow_seed_v03 on hit.
pub fn assemble_block(p: &AssembleParams, body: &BodyV03) -> Result<BlockV03, String> {
    if body.txs.len() > MAX_TXS {
        return Err(format!("tx_count {} exceeds MAX_TXS={}", body.txs.len(), MAX_TXS));
    }
    if body.seals.len() > MAX_SEALS {
        return Err(format!("seals {} exceed MAX_SEALS={}", body.seals.len(), MAX_SEALS));
    }
    if body.vouches.len() > MAX_VOUCHES {
        return Err(format!("vouches {} exceed MAX_VOUCHES={}", body.vouches.len(), MAX_VOUCHES));
    }
    // duplicate tx_id rejection (debt ⑩, SPEC-14)
    let mut seen_ids = std::collections::HashSet::new();
    for t in &body.txs {
        if !seen_ids.insert(tx_id_v03(t)?) {
            return Err("duplicate tx_id in block (fail-closed)".into());
        }
    }
    // genesis fail-closed surfaces (Forks table will relax these)
    if !FEES_ACTIVE && (p.base_fee != 0 || p.fee_burned != 0 || body.txs.iter().any(|t| t.fee != 0))
    {
        return Err(
            "fee surfaces are fail-closed to zero until the Forks table activates fees".into()
        );
    }
    if !VOUCHES_ACTIVE && !body.vouches.is_empty() {
        return Err("vouches are fail-closed to zero until the Forks table activates them".into());
    }
    let tx_ids: Vec<[u8; 32]> =
        body.txs.iter().map(|t| tx_id_v03(t)).collect::<Result<_, String>>()?;
    let tx_root = merkle_root(&tx_ids);
    // seals sorted by (miner 33B byte order, first_height); byte order, never string order
    let mut seal_entries: Vec<(Vec<u8>, u64, [u8; 32])> = body
        .seals
        .iter()
        .map(|s| Ok((s.miner.to_vec(), s.first_height, seal_id_v03(s)?)))
        .collect::<Result<_, String>>()?;
    seal_entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let seals_root = merkle_root(&seal_entries.iter().map(|e| e.2).collect::<Vec<_>>());
    let mut vouch_entries: Vec<(Vec<u8>, [u8; 32])> = body
        .vouches
        .iter()
        .map(|v| Ok((v.signer.to_vec(), vouch_id_v03(v)?)))
        .collect::<Result<_, String>>()?;
    vouch_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let vouches_root = merkle_root(&vouch_entries.iter().map(|e| e.1).collect::<Vec<_>>());
    let header = HeaderV03 {
        height: p.height,
        prev: p.prev,
        ts: p.ts,
        bits: p.bits,
        unit: UnitV03 {
            seed: [0u8; 32],
            nonce: 0,
            prompt_sha: [0u8; 32],
            toks: vec![0, 0, 0, 0],
            logits_digest: [0u8; 32],
            pow_digest: [0u8; 32],
        },
        miner: p.miner,
        tx_count: body.txs.len() as u32,
        tx_root,
        state_root: p.state_root,
        seals_count: body.seals.len() as u32,
        seals_root,
        vouches_count: body.vouches.len() as u32,
        vouches_root,
        base_fee: p.base_fee,
        fee_burned: p.fee_burned,
    };
    Ok(BlockV03 { header, body: body.clone() })
}

// ---------------- ts rule + state-root flag rule (KAT-backed) ----------------

/// ts > prev_ts and ts <= now + skew (spec §2.1 #5).
pub fn validate_ts_v03(h: &HeaderV03, prev_ts: u64, now_s: u64) -> Result<(), String> {
    if h.ts <= prev_ts {
        return Err(format!("ts regression: {} <= {prev_ts}", h.ts));
    }
    if h.ts > now_s.saturating_add(TS_FUTURE_SKEW_S) {
        return Err(format!("ts too far in the future: {} > {}+{}", h.ts, now_s, TS_FUTURE_SKEW_S));
    }
    Ok(())
}

/// state_root flag rule: required exactly when height % N == 0; the genesis header
/// (height 0) carries the empty-state root by definition (spec §7.3) and is exempt
/// from the "only when required" half.
pub fn validate_state_root_rule(h: &HeaderV03) -> Result<(), String> {
    let required = h.height > 0 && h.height % STATE_ROOT_EVERY == 0;
    match (required, &h.state_root) {
        (true, None) => Err(format!(
            "height {} requires state_root (every {STATE_ROOT_EVERY} blocks)",
            h.height
        )),
        (false, Some(_)) if h.height == 0 => Ok(()),
        (false, Some(_)) => Err(format!("height {} must not carry state_root", h.height)),
        _ => Ok(()),
    }
}

// ---------------- roots over bodies ----------------

pub fn tx_root_of_body(txs: &[TxV03]) -> Result<[u8; 32], String> {
    let ids: Vec<[u8; 32]> =
        txs.iter().map(|t| tx_id_v03(t)).collect::<Result<_, String>>()?;
    Ok(merkle_root(&ids))
}

/// Ledger-dump tooling parity with stake::tx_root (empty = 32 zero bytes pinned).
pub fn tx_root_v03(ids: &[String]) -> String {
    if ids.is_empty() {
        hexs(&[0u8; 32])
    } else {
        crate::stake::tx_root(ids)
    }
}

// ---------------- state root (SPEC-12, §2.5) ----------------

const STATE_COMP_BALANCES: u8 = 1;
const STATE_COMP_LOCKED: u8 = 2;
const STATE_COMP_NONCES: u8 = 3;
const STATE_COMP_UNLOCKING: u8 = 4;
const STATE_COMP_POOL: u8 = 5;
const STATE_COMP_BURNED: u8 = 6;
const STATE_COMP_ESCROW: u8 = 7;
const STATE_COMP_PUBKEYS: u8 = 8;
const STATE_COMP_SEALED: u8 = 9;
const STATE_COMP_SLASHED: u8 = 10;
const STATE_COMP_FEE_POOL: u8 = 11;

fn state_leaf(comp: u8, key: &[u8], value: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_STATE_LEAF.as_bytes());
    h.update(&[comp]);
    h.update(key);
    h.update(&[0x00]);
    h.update(value.to_le_bytes());
    sha(&h.finalize())
}

/// State root over the FULL consensus state (spec §2.5). Deterministic ordering:
/// components in tag order; BTreeMap key order (byte order); unlocking sorted by
/// (addr, mature, amount); escrow entries by (addr, credited height); slashing
/// evidence covers slashed + slashed_double_seal under one tag with distinct keys.
/// The v0.2 StakeState (String keys) is converted at this boundary — every 50
/// blocks, cost negligible; the Step 2 v0.3-native state type will be bytes-native
/// (spec §11.9). Scale assumption: <= 10^6 accounts (<2s per checkpoint), spec §10.
pub fn state_root_v03(st: &StakeState) -> [u8; 32] {
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    for (addr, bal) in &st.balances {
        leaves.push(state_leaf(STATE_COMP_BALANCES, addr.as_bytes(), *bal));
    }
    for (addr, amt) in &st.locked {
        leaves.push(state_leaf(STATE_COMP_LOCKED, addr.as_bytes(), *amt));
    }
    for (addr, n) in &st.nonces {
        leaves.push(state_leaf(STATE_COMP_NONCES, addr.as_bytes(), *n));
    }
    let mut unlocking = st.unlocking.clone();
    unlocking.sort();
    for (addr, amt, mature) in &unlocking {
        let mut key = addr.as_bytes().to_vec();
        key.extend_from_slice(&mature.to_le_bytes());
        leaves.push(state_leaf(STATE_COMP_UNLOCKING, &key, *amt));
    }
    leaves.push(state_leaf(STATE_COMP_POOL, b"pool", st.pool));
    leaves.push(state_leaf(STATE_COMP_BURNED, b"burned", st.burned));
    for (addr, entries) in &st.escrow {
        for (eh, amt) in entries {
            let mut key = addr.as_bytes().to_vec();
            key.extend_from_slice(&eh.to_le_bytes());
            leaves.push(state_leaf(STATE_COMP_ESCROW, &key, *amt));
        }
    }
    for (addr, pk) in &st.pubkeys {
        // witness value = first 8 bytes of sha256(pk); the registry holds the full pk
        let h = sha(pk);
        let mut v = [0u8; 8];
        v.copy_from_slice(&h[..8]);
        leaves.push(state_leaf(STATE_COMP_PUBKEYS, addr.as_bytes(), u64::from_le_bytes(v)));
    }
    for (addr, ranges) in &st.sealed_ranges {
        for (first, last, root_hex) in ranges {
            let mut key = addr.as_bytes().to_vec();
            key.extend_from_slice(&first.to_le_bytes());
            key.extend_from_slice(&last.to_le_bytes());
            let r = sha(root_hex.as_bytes());
            let mut v = [0u8; 8];
            v.copy_from_slice(&r[..8]);
            leaves.push(state_leaf(STATE_COMP_SEALED, &key, u64::from_le_bytes(v)));
        }
    }
    for (addr, (total, height)) in &st.slashed {
        let mut key = addr.as_bytes().to_vec();
        key.push(0x01);
        key.extend_from_slice(&height.to_le_bytes());
        leaves.push(state_leaf(STATE_COMP_SLASHED, &key, *total));
    }
    for (addr, (total, height)) in &st.slashed_double_seal {
        let mut key = addr.as_bytes().to_vec();
        key.push(0x02);
        key.extend_from_slice(&height.to_le_bytes());
        leaves.push(state_leaf(STATE_COMP_SLASHED, &key, *total));
    }
    leaves.push(state_leaf(STATE_COMP_FEE_POOL, b"fee_pool", st.fee_pool));
    merkle_root(&leaves)
}

// ---------------- seals (§4: aggregation) ----------------

/// leaf = sha256(DOMAIN_SEAL_LEAF || height_u64LE || header_hash(32B))
pub fn seal_leaf(height: u64, header_hash: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_SEAL_LEAF.as_bytes());
    h.update(height.to_le_bytes());
    h.update(header_hash);
    sha(&h.finalize())
}

/// Seal signature preimage: DOMAIN_SEAL || flags || miner(33B) || first(varint) ||
/// last(varint) || count(varint) || block_root(32B). pk is not in the message —
/// bound to the miner identity by sha256(pk)[..32]+ver == miner.
pub fn seal_msg_bytes(s: &SealV03) -> Result<Vec<u8>, String> {
    let mut m = DOMAIN_SEAL.as_bytes().to_vec();
    let flags: u8 = if s.carries_pk { 0x01 } else { 0x00 };
    m.extend_from_slice(&[flags]);
    m.extend_from_slice(&s.miner);
    let mut w = Writer::new();
    w.varint(s.first_height);
    w.varint(s.last_height);
    w.varint(s.count as u64);
    m.extend_from_slice(&w.out);
    m.extend_from_slice(&s.block_root);
    Ok(m)
}

/// Deterministic (rnd=0) self-verified seal signature via `sign_checked` (A+).
pub fn sign_seal(sk: &[u8], pk: &[u8], s: &mut SealV03) -> Result<(), String> {
    let sig = keys::sign_checked(sk, pk, &seal_msg_bytes(s)?)
        .map_err(|e| format!("seal sign failed: {e:?}"))?;
    s.sig = sig;
    Ok(())
}

/// Canonical-chain + registry context (fork-choice boundary, charter §4.4).
pub struct SealCtx<'a> {
    pub current_height: u64,
    /// header hash of the canonical block at height h, None = not on chain
    pub hash_of: &'a dyn Fn(u64) -> Option<[u8; 32]>,
    /// Some(header_hash) iff the canonical block at height h was mined by `miner`
    pub mined_by: &'a dyn Fn(u64, &[u8; 33]) -> Option<[u8; 32]>,
    /// registry: currently registered pk for an address (None = unregistered)
    pub pk_of: &'a dyn Fn(&[u8; 33]) -> Option<Vec<u8>>,
    /// existing sealed ranges for an address — duplicate/double-seal detection
    pub sealed_of: &'a dyn Fn(&[u8; 33]) -> Vec<(u64, u64, [u8; 32])>,
}

/// Validated seal verdict for the state layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealRelease {
    pub miner_addr: [u8; 33],
    pub first: u64,
    pub last: u64,
    pub registered_pk: Option<Vec<u8>>,
}

/// Full aggregation-seal validation (§4.2 acceptance table). Any failure rejects
/// the seal SINGLY except the double-seal case, which returns the evidence for
/// slashing AND rejects the seal.
pub enum SealVerdict {
    Valid(SealRelease),
    Reject(String),
    /// overlapping ranges with a DIFFERENT root — slash evidence + reject
    DoubleSeal { evidence: (SealV03, SealV03), against: (u64, u64, [u8; 32]), reason: String },
}

impl std::fmt::Debug for SealVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealVerdict::Valid(r) => write!(f, "Valid({r:?})"),
            SealVerdict::Reject(m) => write!(f, "Reject({m})"),
            SealVerdict::DoubleSeal { against, reason, .. } => {
                write!(f, "DoubleSeal(against={against:?}, {reason})")
            }
        }
    }
}

pub fn validate_seal(s: &SealV03, ctx: &SealCtx) -> SealVerdict {
    let rej = |m: String| SealVerdict::Reject(m);
    if s.first_height == 0 || s.first_height > s.last_height {
        return rej("seal range invalid (need 1 <= first <= last)".into());
    }
    if s.count == 0 || s.count as u64 > SEAL_RUN_MAX {
        return rej(format!("seal count {} outside 1..=B={SEAL_RUN_MAX}", s.count));
    }
    if s.last_height >= ctx.current_height {
        return rej("seal covers a block not strictly in the past (circularity guard)".into());
    }
    let pk: Vec<u8> = match (&s.pk, s.carries_pk) {
        (Some(p), true) => match pk_checked(p) {
            Ok(v) => v,
            Err(e) => return rej(e),
        },
        (Some(_), false) => return rej("pk present but carries_pk unset".into()),
        (None, true) => return rej("carries_pk set but pk missing".into()),
        (None, false) => match (ctx.pk_of)(&s.miner) {
            Some(pk) => pk,
            None => return rej("seal from unregistered miner without inline pk".into()),
        },
    };
    if addr_bytes_of_pk(&pk) != s.miner {
        return rej("seal pk does not match the miner identity".into());
    }
    // duplicate vs double-seal against existing sealed ranges (acceptance table)
    for (first, last, root) in (ctx.sealed_of)(&s.miner) {
        if s.first_height <= last && first <= s.last_height {
            if root == s.block_root {
                return rej("duplicate seal (same root overlaps an existing sealed range)".into());
            }
            let prior = SealV03 {
                carries_pk: false,
                miner: s.miner,
                first_height: first,
                last_height: last,
                count: 0,
                block_root: root,
                pk: None,
                sig: Vec::new(),
            };
            return SealVerdict::DoubleSeal {
                evidence: (s.clone(), prior),
                against: (first, last, root),
                reason: "overlapping ranges with different roots".into(),
            };
        }
    }
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    for hh in s.first_height..=s.last_height {
        if let Some(bh) = (ctx.mined_by)(hh, &s.miner) {
            leaves.push(seal_leaf(hh, &bh));
        }
    }
    if leaves.len() as u32 != s.count {
        return rej(format!(
            "seal count mismatch: claimed {} but chain shows {} blocks by this miner in range",
            s.count,
            leaves.len()
        ));
    }
    if merkle_root(&leaves) != s.block_root {
        return rej("seal block_root mismatch".into());
    }
    let msg = match seal_msg_bytes(s) {
        Ok(m) => m,
        Err(e) => return rej(e),
    };
    if s.sig.len() != keys::SIG_LEN || !keys::verify(&pk, &msg, &s.sig) {
        return rej("seal signature invalid".into());
    }
    SealVerdict::Valid(SealRelease {
        miner_addr: s.miner,
        first: s.first_height,
        last: s.last_height,
        registered_pk: if s.carries_pk { Some(pk) } else { None },
    })
}

fn pk_checked(p: &[u8]) -> Result<Vec<u8>, String> {
    if p.len() != keys::PK_LEN {
        return Err(format!("pk length {} != PK_LEN {}", p.len(), keys::PK_LEN));
    }
    Ok(p.to_vec())
}

/// §4.3 punishable evidence predicate: SAME miner, overlapping height ranges, two
/// DIFFERENT block_roots (byte facts; reorgs do not erase them).
pub fn double_seal_conflict(a: &SealV03, b: &SealV03) -> bool {
    a.miner == b.miner
        && a.block_root != b.block_root
        && a.first_height <= b.last_height
        && b.first_height <= a.last_height
}

// ---------------- coinbase derivation ----------------

// ---------------- emission (user option D, 2026-11-17; spec §6.1) ----------------

pub const REWARD_R0: u64 = 500_000_000_000;
pub const REWARD_TAIL: u64 = 50_000_000_000;
pub const REWARD_RAMP: u64 = 43_200; // 30 days @ 60s nominal (schedule, not a clock)
pub const REWARD_DECAY: u64 = 6_832_800; // 13 years @ 60s nominal

/// Emission option D: linear ramp 0->R0 over RAMP blocks, linear decay
/// R0->R_TAIL over (DECAY-RAMP), R_TAIL forever. Pure integers, floor direction
/// pinned. Height 0 (genesis) has no coinbase; reward_at is consulted for h >= 1.
/// Milestones are BLOCK HEIGHTS, never dates (red line 6; 60s is a nominal
/// retarget assumption only).
pub fn reward_at(h: u64) -> u64 {
    if h < REWARD_RAMP {
        REWARD_R0 * h / REWARD_RAMP // floor; < 2^64 (5e11 * 4.32e4)
    } else if h < REWARD_DECAY {
        let drop = (REWARD_R0 - REWARD_TAIL) * (h - REWARD_RAMP) / (REWARD_DECAY - REWARD_RAMP);
        if REWARD_R0 - drop > REWARD_TAIL {
            REWARD_R0 - drop
        } else {
            REWARD_TAIL
        }
    } else {
        REWARD_TAIL
    }
}

/// (miner_share, stake_share) — the single authority for emission + 70/30 + D3
/// remainder (even-height remainder to the miner).
pub fn coinbase_for(height: u64) -> (u64, u64) {
    crate::coinbase_split(reward_at(height), height)
}

// ---------------- genesis anchor (§7.3) ----------------

/// Genesis header: height 0, prev zeros, bits = START_BITS, zeroed unit, zero miner
/// identity, three empty roots, empty-state root, zero fees/vouches.
pub fn genesis_header() -> HeaderV03 {
    let mut zero_miner = [0u8; 33];
    zero_miner[0] = 0x01;
    HeaderV03 {
        height: 0,
        prev: [0u8; 32],
        ts: 0,
        bits: crate::START_BITS as u8,
        unit: UnitV03 {
            seed: [0u8; 32],
            nonce: 0,
            prompt_sha: [0u8; 32],
            toks: vec![0, 0, 0, 0],
            logits_digest: [0u8; 32],
            pow_digest: [0u8; 32],
        },
        miner: zero_miner,
        tx_count: 0,
        tx_root: [0u8; 32],
        state_root: Some(state_root_v03(&StakeState::default())),
        seals_count: 0,
        seals_root: [0u8; 32],
        vouches_count: 0,
        vouches_root: [0u8; 32],
        base_fee: 0,
        fee_burned: 0,
    }
}

/// anchor = sha256(canonical(genesis header)); block 1.prev = anchor;
/// hash_of(0) = anchor (seal/validation layers unify here).
pub fn genesis_anchor() -> Result<[u8; 32], String> {
    Ok(sha(&encode_header(&genesis_header())?))
}

// ---------------- tests (SPEC-1 / SPEC-2 / SPEC-12 / SPEC-13 / SPEC-14) ----------------

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_hash(i: u64) -> [u8; 32] {
        sha(&i.to_le_bytes())
    }
    /// valid address v2 bytes (ver 0x01 + 32 identity bytes), no keygen needed
    fn fixed_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = tag;
        }
        a
    }

    fn sample_body() -> BodyV03 {
        BodyV03 { txs: vec![], seals: vec![], vouches: vec![] }
    }

    fn sample_block() -> BlockV03 {
        assemble_block(
            &AssembleParams {
                height: 77,
                prev: fake_hash(76),
                ts: 1_794_000_000,
                bits: 6,
                miner: fixed_addr(0x10),
                state_root: None,
                base_fee: 0,
                fee_burned: 0,
            },
            &sample_body(),
        )
        .unwrap()
    }

    /// SPEC-1 + SPEC-14: codec roundtrip is bit-exact; empty and full faces measured.
    #[test]
    fn spec1_roundtrip_empty_and_full() {
        let b = sample_block();
        let enc1 = encode_block_v03(&b).unwrap();
        let dec = decode_block_v03(&enc1).unwrap();
        let enc2 = encode_block_v03(&dec).unwrap();
        assert_eq!(enc1, enc2, "roundtrip must be bit-exact");
        assert_eq!(dec, b);
        assert_eq!(block_hash_v03(&b).unwrap(), block_hash_v03(&dec).unwrap());

        // full block: 8 singles + 8 batches + 4 aggregation seals (first carries pk)
        let mut full = sample_block();
        let mut txs = Vec::new();
        for i in 0..8u64 {
            txs.push(TxV03 {
                kind: TX_KIND_SEND,
                from: full.header.miner,
                nonce: 100 + i,
                fee: 0,
                to: fixed_addr(0x20 + i as u8),
                amount: 1_000 + i,
                ops: vec![],
                first_pk: if i == 0 { Some(vec![7u8; keys::PK_LEN]) } else { None },
                sig: vec![0xaau8; keys::SIG_LEN],
            });
        }
        for i in 0..8u64 {
            txs.push(TxV03 {
                kind: TX_KIND_BATCH,
                from: full.header.miner,
                nonce: 200 + i,
                fee: 0,
                to: [0u8; 33],
                amount: 0,
                ops: (0..MAX_BATCH_OPS)
                    .map(|j| BatchOp::Send {
                        to: fixed_addr(0x30 + (j % 32) as u8),
                        amount: 5 + j as u64,
                    })
                    .collect(),
                first_pk: None,
                sig: vec![0xacu8; keys::SIG_LEN],
            });
        }
        full.body.txs = txs;
        full.body.seals = (0..MAX_SEALS)
            .map(|i| SealV03 {
                carries_pk: i == 0,
                miner: fixed_addr(0x40 + i as u8),
                first_height: 1 + i as u64 * 8,
                last_height: 8 + i as u64 * 8,
                count: 8,
                block_root: fake_hash(1000 + i as u64),
                pk: if i == 0 { Some(vec![7u8; keys::PK_LEN]) } else { None },
                sig: vec![0xbbu8; keys::SIG_LEN],
            })
            .collect();
        let re = assemble_block(
            &AssembleParams {
                height: 77,
                prev: fake_hash(76),
                ts: 1_794_000_000,
                bits: 6,
                miner: fixed_addr(0x10),
                state_root: None,
                base_fee: 0,
                fee_burned: 0,
            },
            &full.body,
        )
        .unwrap();
        let enc = encode_block_v03(&re).unwrap();
        let dec = decode_block_v03(&enc).unwrap();
        assert_eq!(dec, re);
        assert_eq!(encode_block_v03(&dec).unwrap(), enc);
        let empty_len = encode_block_v03(&sample_block()).unwrap().len();
        let hdr_len = encode_header(&sample_block().header).unwrap().len();
        let seal_only = seal_face_bytes(&re.body.seals[0]).unwrap().len();
        let batch_len = {
            let mut w = Writer::new();
            encode_tx(&mut w, &re.body.txs[8]).unwrap();
            w.out.len()
        };
        println!(
            "v0.3 FINAL measured: header {hdr_len}B, empty block (wire) {empty_len}B, full (8 singles + 8x256-op batches + 4 seals) {}B, seal(no-pk) {seal_only}B, batch tx (256 ops) {batch_len}B",
            enc.len()
        );
    }

    /// SPEC-1/SPEC-14: edges, truncation, trailing, version/chain_id, body_id
    /// binding, duplicate tx_id, count caps.
    #[test]
    fn spec1_edges_and_fail_closed() {
        let mut b = sample_block();
        b.header.height = u64::MAX;
        b.header.unit.nonce = u64::MAX;
        b.header.ts = u64::MAX;
        b.header.unit.toks = vec![i64::MIN, i64::MAX, -1, 1];
        let enc = encode_block_v03(&b).unwrap();
        let dec = decode_block_v03(&enc).unwrap();
        assert_eq!(dec, b, "u64::MAX / i64::MIN edges must roundtrip");

        assert!(decode_block_v03(&enc[..enc.len() - 1]).is_err(), "truncation rejected");
        let mut t = enc.clone();
        t.push(0x00);
        assert!(decode_block_v03(&t).is_err(), "trailing bytes rejected");
        // header boundary derived from the (mutated) block itself, not the sample
        let hlen = encode_header(&b.header).unwrap().len();
        let hlvar = varint_bytes(hlen as u64);
        assert_eq!(&enc[..hlvar.len()], &hlvar[..], "first varint = header_len");
        let hstart = hlvar.len();
        assert_eq!(enc[hstart], BLOCK_VERSION_V03);
        let mut v = enc.clone();
        v[hstart] = 2;
        assert!(decode_block_v03(&v).is_err(), "wrong version rejected");
        // tampered body_id (first byte after the header segment) -> rejected
        let mut t2 = enc.clone();
        t2[hstart + hlen] ^= 0xff;
        assert!(decode_block_v03(&t2).is_err(), "body_id mismatch rejected");

        // wrong chain_id (the byte right after the version byte in the header)
        let mut c = enc.clone();
        c[hstart + 1] = 0x09;
        assert!(decode_block_v03(&c).is_err(), "wrong chain_id rejected");

        // duplicate tx_id rejected at assembly
        let mut dup = sample_block();
        let t0 = TxV03 {
            kind: TX_KIND_LOCK,
            from: dup.header.miner,
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 1,
            ops: vec![],
            first_pk: None,
            sig: vec![1u8; keys::SIG_LEN],
        };
        dup.body.txs = vec![t0.clone(), t0];
        assert!(
            assemble_block(
                &AssembleParams {
                    height: 77,
                    prev: fake_hash(76),
                    ts: 1,
                    bits: 2,
                    miner: fixed_addr(0x10),
                    state_root: None,
                    base_fee: 0,
                    fee_burned: 0
                },
                &dup.body
            )
            .is_err(),
            "duplicate tx_id rejected at assembly"
        );

        // forged seals_count at encode
        let mut forged_header = sample_block();
        forged_header.header.seals_count = MAX_SEALS as u32 + 1;
        assert!(encode_block_v03(&forged_header).is_err(), "seals_count cap enforced");
        // header/body count mismatch at decode: valid encoding with seals edited out
        let mut bm = sample_block();
        bm.body.seals = vec![SealV03 {
            carries_pk: false,
            miner: fixed_addr(0x77),
            first_height: 1,
            last_height: 2,
            count: 1,
            block_root: fake_hash(3),
            pk: None,
            sig: vec![4u8; keys::SIG_LEN],
        }];
        // assemble with the seal so roots match, then corrupt the body's seal_count
        let assembled = assemble_block(
            &AssembleParams {
                height: 77,
                prev: fake_hash(76),
                ts: 1_794_000_000,
                bits: 6,
                miner: fixed_addr(0x10),
                state_root: None,
                base_fee: 0,
                fee_burned: 0,
            },
            &bm.body,
        )
        .unwrap();
        let mut e2 = encode_block_v03(&assembled).unwrap();
        let n = e2.len();
        *e2.last_mut().unwrap() ^= 0x01; // corrupt the trailing seal bytes
        assert!(decode_block_v03(&e2).is_err() || n == 0, "corrupted seal bytes rejected");
    }

    /// SPEC-14: canonical varints — shortest form only, both at the Writer and the
    /// shared Reader (KAT).
    #[test]
    fn spec14_canonical_varint() {
        let mut w = Writer::new();
        w.varint(0);
        w.varint(127);
        w.varint(128);
        assert_eq!(w.out, vec![0x00, 0x7f, 0x80, 0x01], "LEB128 shortest form only");
        let mut z = Writer::new();
        z.zigzag(0);
        z.zigzag(-1);
        z.zigzag(1);
        z.zigzag(i64::MIN);
        assert_eq!(
            z.out,
            vec![0x00, 0x01, 0x02, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]
        );
        let mut r = Reader::new(&[0x80, 0x00]);
        assert!(r.varint("x").is_err(), "0x80 0x00 (=0 padded) rejected");
        let mut r = Reader::new(&[0xff, 0x00]);
        assert!(r.varint("x").is_err(), "0xff 0x00 (=127 padded) rejected");
        let mut r = Reader::new(&[0x00]);
        assert_eq!(r.varint("x").unwrap(), 0);
        // canonical 2-byte form for 16383 decodes fine
        let mut r = Reader::new(&[0xff, 0x7f]);
        assert_eq!(r.varint("x").unwrap(), 16383);
    }

    /// SPEC-1: golden KAT — exact header/wire length and hash for a fixed block.
    #[test]
    fn spec1_golden_kat() {
        let b = sample_block();
        let enc = encode_block_v03(&b).unwrap();
        let hdr = encode_header(&b.header).unwrap();
        // first varint = header_len (309B header → 2-byte LEB128 [0xB5, 0x02])
        assert_eq!(&enc[..2], &[0xB5, 0x02], "header_len varint");
        assert_eq!(hdr[0], BLOCK_VERSION_V03);
        assert_eq!(hdr.len(), 309, "header length changed — regenerate the KAT");
        assert_eq!(
            block_hash_v03(&b).unwrap(),
            [
                119, 89, 143, 112, 132, 186, 227, 79, 188, 88, 117, 39, 160, 88, 160, 227, 47,
                201, 203, 113, 217, 52, 166, 238, 176, 64, 88, 131, 25, 233, 117, 167
            ],
            "header hash KAT changed — byte face is consensus"
        );
    }

    /// Envelope binding: every non-unit header field moves the seed; unit products
    /// do NOT (they are recomputation-protected, rule ②).
    #[test]
    fn envelope_binding_seed_changes() {
        let b = sample_block();
        let s0 = pow_seed_v03(&b.header, 42).unwrap();
        let probe = |f: &dyn Fn(&mut HeaderV03)| {
            let mut m = b.header.clone();
            f(&mut m);
            pow_seed_v03(&m, 42).unwrap()
        };
        assert_ne!(probe(&|h| h.ts += 1), s0, "ts binds");
        assert_ne!(probe(&|h| h.bits += 1), s0, "bits binds");
        assert_ne!(probe(&|h| h.height += 1), s0, "height binds (formula param)");
        assert_ne!(probe(&|h| h.prev = fake_hash(999)), s0, "prev binds (formula param)");
        assert_ne!(probe(&|h| h.miner = fixed_addr(0x99)), s0, "miner binds");
        assert_ne!(probe(&|h| h.tx_root = fake_hash(1)), s0, "tx_root binds");
        assert_ne!(probe(&|h| h.state_root = Some(fake_hash(2))), s0, "state_root binds");
        assert_ne!(probe(&|h| h.seals_root = fake_hash(3)), s0, "seals_root binds");
        assert_ne!(probe(&|h| h.vouches_root = fake_hash(4)), s0, "vouches_root binds");
        assert_ne!(probe(&|h| h.base_fee = 1), s0, "base_fee binds");
        assert_ne!(probe(&|h| h.fee_burned = 1), s0, "fee_burned binds");
        // unit-derived set does NOT move the seed (rule ② territory)
        let mut m = b.header.clone();
        m.unit.toks = vec![1, 2, 3, 4];
        assert_eq!(
            pow_seed_v03(&m, 42).unwrap(),
            s0,
            "toks are recomputation-protected, not envelope-bound"
        );
        let mut m = b.header.clone();
        m.unit.seed = fake_hash(5);
        assert_eq!(
            pow_seed_v03(&m, 42).unwrap(),
            s0,
            "seed is the envelope output, not an input"
        );
        assert_ne!(pow_seed_v03(&b.header, 43).unwrap(), s0, "nonce varies the seed");
    }

    /// SPEC-14: Merkle — duplicate-last odd rule (hand-checked), empty root zeros,
    /// naive-fold cross-validation, proof/verify roundtrips incl. odd-last index.
    #[test]
    fn spec14_merkle_unified() {
        assert_eq!(merkle_root(&[]), [0u8; 32], "empty tree = 32 zero bytes");
        let hl = |l: &[u8; 32]| {
            let mut h = Sha256::new();
            h.update(DOMAIN_MERKLE_LEAF.as_bytes());
            h.update(l);
            sha(&h.finalize())
        };
        let hn = |l: &[u8; 32], r: &[u8; 32]| {
            let mut h = Sha256::new();
            h.update(DOMAIN_MERKLE_NODE.as_bytes());
            h.update(l);
            h.update(r);
            sha(&h.finalize())
        };
        let three: Vec<[u8; 32]> = (0..3u64).map(|i| sha(&i.to_le_bytes())).collect();
        let h0 = hl(&three[0]);
        let h1 = hl(&three[1]);
        let h2 = hl(&three[2]);
        let expect = hn(&hn(&h0, &h1), &hn(&h2, &h2));
        assert_eq!(merkle_root(&three), expect, "duplicate-last odd rule");
        // naive fold (second implementation) cross-check over several sizes
        let naive = |ls: &[[u8; 32]]| -> [u8; 32] {
            if ls.is_empty() {
                return [0u8; 32];
            }
            let mut level: Vec<[u8; 32]> = ls.iter().map(|l| hl(l)).collect();
            while level.len() > 1 {
                let mut next = vec![];
                for i in 0..level.len() / 2 + level.len() % 2 {
                    let j = i * 2;
                    let a = level[j];
                    let b = if j + 1 < level.len() { level[j + 1] } else { level[j] };
                    next.push(hn(&a, &b));
                }
                level = next;
            }
            level[0]
        };
        for n in 0..12u64 {
            let ls: Vec<[u8; 32]> = (0..n).map(|i| sha(&(i * 7 + 3).to_le_bytes())).collect();
            assert_eq!(merkle_root(&ls), naive(&ls), "naive fold agrees at n={n}");
        }
        // proof/verify roundtrips, including the duplicated odd-last leaf
        let ls: Vec<[u8; 32]> = (0..5u64).map(|i| sha(&(i * 11 + 1).to_le_bytes())).collect();
        let root = merkle_root(&ls);
        for idx in 0..5usize {
            let proof = merkle_proof(&ls, idx).unwrap();
            assert!(merkle_verify(&root, &ls[idx], idx, &proof), "proof verifies at idx={idx}");
            assert!(
                !merkle_verify(&root, &ls[(idx + 1) % 5], idx, &proof),
                "wrong leaf rejected"
            );
        }
        assert!(merkle_proof(&ls, 5).is_none());
    }

    /// tx_id = sha256(body); signature message = chain_id||DOMAIN_TX||body; weight.
    #[test]
    fn tx_id_preimage_and_weight() {
        let t = TxV03 {
            kind: TX_KIND_BATCH,
            from: fixed_addr(0x10),
            nonce: 7,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![
                BatchOp::Send { to: fixed_addr(0x21), amount: 500 },
                BatchOp::Lock { amount: 1_000 },
                BatchOp::Unlock { amount: 250 },
            ],
            first_pk: None,
            sig: Vec::new(),
        };
        let body = tx_body_bytes(&t).unwrap();
        assert_eq!(tx_id_v03(&t).unwrap(), sha(&body));
        let msg = tx_sign_msg(&t).unwrap();
        let prefix = varint_bytes(CHAIN_ID_TESTNET);
        assert!(msg.starts_with(&prefix));
        assert!(msg[prefix.len()..].starts_with(DOMAIN_TX.as_bytes()));
        assert_eq!(&msg[prefix.len() + DOMAIN_TX.len()..], &body[..]);
        assert_eq!(tx_weight(&t).unwrap(), body.len() as u64 + FEE_WEIGHT_PER_OP * 3);
        let s = TxV03 {
            kind: TX_KIND_SEND,
            from: fixed_addr(0x10),
            nonce: 8,
            fee: 0,
            to: fixed_addr(0x22),
            amount: 500,
            ops: vec![],
            first_pk: None,
            sig: Vec::new(),
        };
        assert_ne!(tx_id_v03(&s).unwrap(), tx_id_v03(&t).unwrap());
    }

    /// SPEC-12: state root determinism + full-bucket sensitivity + flag rule.
    #[test]
    fn spec12_state_root() {
        let mut st = StakeState::default();
        let r0 = state_root_v03(&st);
        assert_eq!(state_root_v03(&st), r0, "deterministic on empty state");

        st.balances.insert(addr_str(&fixed_addr(0x21)), 1_000);
        let r1 = state_root_v03(&st);
        assert_ne!(r1, r0, "balance change witnessed");
        st.locked.insert(addr_str(&fixed_addr(0x21)), 500);
        st.nonces.insert(addr_str(&fixed_addr(0x21)), 3);
        st.unlocking.push((addr_str(&fixed_addr(0x22)), 700, 15));
        st.pool = 42;
        st.burned = 7;
        st.escrow.insert(addr_str(&fixed_addr(0x23)), vec![(1, 350_000_000_000), (2, 350_000_000_000)]);
        st.pubkeys.insert(addr_str(&fixed_addr(0x24)), vec![9u8; keys::PK_LEN]);
        st.sealed_ranges
            .insert(addr_str(&fixed_addr(0x25)), vec![(1, 4, hexs(&fake_hash(9)))]);
        st.slashed.insert(addr_str(&fixed_addr(0x26)), (12_000, 70));
        st.slashed_double_seal.insert(addr_str(&fixed_addr(0x27)), (5_000, 71));
        let r2 = state_root_v03(&st);
        assert_ne!(r2, r1);
        assert_eq!(state_root_v03(&st), r2, "deterministic with populated state");

        let mut st2 = st.clone();
        st2.escrow.get_mut(&addr_str(&fixed_addr(0x23))).unwrap()[0].1 -= 1;
        assert_ne!(state_root_v03(&st2), r2, "escrow mutation witnessed");
        let mut st3 = st.clone();
        st3.sealed_ranges.get_mut(&addr_str(&fixed_addr(0x25))).unwrap()[0].2 =
            hexs(&fake_hash(10));
        assert_ne!(state_root_v03(&st3), r2, "sealed-range mutation witnessed");
        let mut st4 = st.clone();
        st4.fee_pool = 1;
        assert_ne!(state_root_v03(&st4), r2, "fee pool witnessed");
        let mut st5 = st.clone();
        st5.pubkeys.get_mut(&addr_str(&fixed_addr(0x24))).unwrap()[0] ^= 1;
        assert_ne!(state_root_v03(&st5), r2, "registry mutation witnessed");

        // unlocking ORDER does not matter (sorted before hashing)
        let mut s3 = st.clone();
        s3.unlocking.insert(0, (addr_str(&fixed_addr(0x30)), 1, 99));
        let mut s4 = st.clone();
        s4.unlocking.push((addr_str(&fixed_addr(0x30)), 1, 99));
        assert_eq!(state_root_v03(&s3), state_root_v03(&s4), "unlocking order-insensitive");

        // flag rule (genesis header exempt at height 0)
        let mut h = sample_block().header;
        assert!(validate_state_root_rule(&h).is_ok(), "h=77 needs no root");
        h.height = 50;
        h.state_root = None;
        assert!(validate_state_root_rule(&h).is_err(), "h=50 requires root");
        h.state_root = Some(r2);
        assert!(validate_state_root_rule(&h).is_ok());
        h.height = 51;
        assert!(validate_state_root_rule(&h).is_err(), "h=51 must not carry root");
        assert!(validate_state_root_rule(&genesis_header()).is_ok(), "genesis exempt");
    }

    fn signed_seal(
        sk: &[u8],
        pk: &[u8],
        first: u64,
        last: u64,
        count: u32,
        root: [u8; 32],
        carries_pk: bool,
    ) -> SealV03 {
        let mut s = SealV03 {
            carries_pk,
            miner: addr_bytes_of_pk(pk),
            first_height: first,
            last_height: last,
            count,
            block_root: root,
            pk: if carries_pk { Some(pk.to_vec()) } else { None },
            sig: Vec::new(),
        };
        sign_seal(sk, pk, &mut s).unwrap();
        s
    }

    /// SPEC-13: aggregation semantics, registry bootstrap, single rejects,
    /// duplicate-vs-double-seal acceptance table.
    #[test]
    fn spec13_aggregation_seals() {
        let (sk, pk) = keys::keypair_from_seed(&[0xa5u8; 32]);
        let miner = addr_bytes_of_pk(&pk);
        let mined: std::collections::HashMap<u64, [u8; 32]> = [(3u64, 1), (5, 1), (9, 1)]
            .into_iter()
            .map(|(h, _)| (h, fake_hash(h)))
            .collect();
        let hash_of = |hh: u64| if (1..=40).contains(&hh) { Some(fake_hash(hh)) } else { None };
        let mined_by = |hh: u64, m: &[u8; 33]| {
            if *m == miner && (1..=40).contains(&hh) {
                mined.get(&hh).copied()
            } else if (1..=40).contains(&hh) {
                Some(fake_hash(hh + 10_000))
            } else {
                None
            }
        };
        let registry: std::collections::HashMap<[u8; 33], Vec<u8>> = std::collections::HashMap::new();
        let pk_of = |a: &[u8; 33]| registry.get(a).cloned();
        let sealed_of = |_a: &[u8; 33]| Vec::new();
        let ctx = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
        };

        let leaves: Vec<[u8; 32]> =
            [3u64, 5, 9].iter().map(|&h| seal_leaf(h, &fake_hash(h))).collect();
        let root = merkle_root(&leaves);
        let s = signed_seal(&sk, &pk, 3, 10, 3, root, true);
        match validate_seal(&s, &ctx(11)) {
            SealVerdict::Valid(rel) => {
                assert_eq!(rel.miner_addr, miner);
                assert!(rel.registered_pk.is_some(), "first seal returns pk for registration");
            }
            other => panic!("first seal must validate, got {other:?}"),
        }

        // later seal resolves pk via the registry
        let reg: std::collections::HashMap<[u8; 33], Vec<u8>> =
            [(miner, pk.clone())].into_iter().collect();
        let pk_of_reg = |a: &[u8; 33]| reg.get(a).cloned();
        let ctx_reg = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of_reg,
            sealed_of: &sealed_of,
        };
        let s2 = signed_seal(&sk, &pk, 1, 40, 3, root, false);
        assert!(matches!(validate_seal(&s2, &ctx_reg(41)), SealVerdict::Valid(_)));
        let s3 = signed_seal(&sk, &pk, 1, 40, 3, root, false);
        assert!(matches!(validate_seal(&s3, &ctx(41)), SealVerdict::Reject(_)));

        // wrong count / wrong root / covering the carrying block / count 0 / count>B
        for bad in [
            signed_seal(&sk, &pk, 3, 10, 4, root, true),
            signed_seal(&sk, &pk, 3, 10, 3, fake_hash(777), true),
            signed_seal(&sk, &pk, 3, 11, 3, root, true),
            signed_seal(&sk, &pk, 3, 10, 0, root, true),
            signed_seal(&sk, &pk, 1, 40, 33, root, true),
        ] {
            assert!(matches!(validate_seal(&bad, &ctx(11)), SealVerdict::Reject(_)));
        }

        // acceptance table: duplicate (same root overlapping) -> reject;
        // double-seal (different root overlapping) -> DoubleSeal evidence
        let sealed_same = |_a: &[u8; 33]| vec![(3u64, 10u64, root)];
        let ctx_dup = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_same,
        };
        let sd = signed_seal(&sk, &pk, 4, 12, 3, root, true);
        assert!(matches!(validate_seal(&sd, &ctx_dup(13)), SealVerdict::Reject(_)));
        let other_root = merkle_root(&[seal_leaf(3, &fake_hash(3))]);
        let sx = signed_seal(&sk, &pk, 4, 12, 2, other_root, true);
        match validate_seal(&sx, &ctx_dup(13)) {
            SealVerdict::DoubleSeal { evidence, against, .. } => {
                assert_eq!(against, (3, 10, root));
                assert_eq!(evidence.0.block_root, other_root);
            }
            other => panic!("overlapping different-root must be DoubleSeal, got {other:?}"),
        }

        // disjoint different-root is NOT a conflict (predicate level)
        let a = signed_seal(&sk, &pk, 3, 10, 3, root, true);
        let b2 = SealV03 {
            carries_pk: true,
            miner,
            first_height: 20,
            last_height: 22,
            count: 1,
            block_root: other_root,
            pk: Some(pk.clone()),
            sig: vec![1u8; keys::SIG_LEN],
        };
        assert!(!double_seal_conflict(&a, &b2), "disjoint ranges never conflict");
    }

    /// SPEC-2: escrow -> release -> burn conservation (derived coinbase),
    /// DoubleSeal confiscation path.
    #[test]
    fn spec2_escrow_release_burn_conservation() {
        let (sk, pk) = keys::keypair_from_seed(&[0x11u8; 32]);
        let miner_str = keys::addr_of_pk(&pk);
        let miner = addr_bytes_of_pk(&pk);
        let (_sk2, pk2) = keys::keypair_from_seed(&[0x12u8; 32]);
        let miner_b_str = keys::addr_of_pk(&pk2);

        let hashes = |hh: u64| if (1..=80).contains(&hh) { Some(fake_hash(hh)) } else { None };
        let mined_by = |hh: u64, _m: &[u8; 33]| {
            if (1..=80).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let registry: std::collections::HashMap<[u8; 33], Vec<u8>> =
            [(miner, pk.clone())].into_iter().collect();
        let pk_of = |a: &[u8; 33]| registry.get(a).cloned();
        let sealed_of = |_a: &[u8; 33]| Vec::new();
        let ctx = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hashes,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
        };

        let mut st = StakeState::default();
        for h in 1..=4 {
            st.advance_v03(h, &miner_str, &[], &[]).unwrap();
            st.escrow_conservation_v03().unwrap();
        }
        // escrow entries hold the MINER SHARE of the emission (70% + D3 remainder)
        let r1 = coinbase_for(1).0;
        let r2 = coinbase_for(2).0;
        let r3 = coinbase_for(3).0;
        let r4 = coinbase_for(4).0;
        assert_eq!(st.escrow.get(&miner_str).unwrap().len(), 4);
        assert_eq!(st.balances.get(&miner_str).copied(), Some(0), "miner share is escrowed");
        let expect4: u64 = (1..=4u64).map(reward_at).sum();
        assert_eq!(st.coinbase_miner_total + st.coinbase_stake_total, expect4);

        let leaves: Vec<[u8; 32]> =
            [1u64, 2].iter().map(|&h| seal_leaf(h, &fake_hash(h))).collect();
        let root = merkle_root(&leaves);
        let seal = signed_seal(&sk, &pk, 1, 2, 2, root, false);
        let rel = match validate_seal(&seal, &ctx(5)) {
            SealVerdict::Valid(r) => r,
            other => panic!("seal must validate: {other:?}"),
        };
        st.advance_v03(5, &miner_b_str, &[], &[rel]).unwrap();
        st.escrow_conservation_v03().unwrap();
        assert_eq!(st.escrow_claimed, r1 + r2);
        assert_eq!(st.balances.get(&miner_str).copied(), Some(r1 + r2));
        assert_eq!(st.escrow.get(&miner_str).unwrap().len(), 2);

        // no-op re-release (height-scoped)
        let seal = signed_seal(&sk, &pk, 1, 2, 2, root, false);
        let rel = match validate_seal(&seal, &ctx(6)) {
            SealVerdict::Valid(r) => r,
            other => panic!("{other:?}"),
        };
        st.advance_v03(6, &miner_str, &[], &[rel]).unwrap();
        assert_eq!(st.escrow_claimed, r1 + r2);

        // burn at age > W; exact-boundary entries survive. Block 5 was mined by
        // miner_b, so miner's outstanding entries are heights 6..=69 (64 of them)
        for h in 7..=69 {
            st.advance_v03(h, &miner_str, &[], &[]).unwrap();
            st.escrow_conservation_v03().unwrap();
        }
        assert_eq!(st.escrow_burned, r3 + r4);
        assert_eq!(st.escrow_claimed, r1 + r2);
        assert_eq!(st.escrow.get(&miner_str).unwrap().len(), 64);
        let outstanding: u64 = st.escrow.values().flat_map(|v| v.iter()).map(|(_, a)| a).sum();
        assert_eq!(st.escrow_claimed + outstanding + st.escrow_burned, st.coinbase_miner_total);

        // DoubleSeal confiscation
        st.balances.insert(miner_b_str.clone(), 5_000);
        st.locked.insert(miner_b_str.clone(), 7_000);
        let total = st.slash_double_seal(&miner_b_str, 70);
        assert_eq!(total, 12_000);
        assert_eq!(st.slashed_double_seal.get(&miner_b_str).copied(), Some((12_000, 70)));
        assert_eq!(st.slash_double_seal(&miner_b_str, 70), 0, "idempotent at same height");
        st.escrow_conservation_v03().unwrap();
    }

    /// Genesis anchor: deterministic, equals the genesis header hash, exempt from
    /// the state-root rule.
    #[test]
    fn genesis_anchor_kat() {
        let a1 = genesis_anchor().unwrap();
        assert_eq!(genesis_anchor().unwrap(), a1, "anchor deterministic");
        let g = genesis_header();
        assert_eq!(g.height, 0);
        assert_eq!(g.base_fee, 0);
        assert!(validate_state_root_rule(&g).is_ok());
        let gh = BlockV03 { header: g, body: sample_body() };
        assert_eq!(block_hash_v03(&gh).unwrap(), a1);
        println!("v0.3 genesis anchor = {}", hash_str(&a1));
    }

    /// Genesis fail-closed surfaces (fees/vouches inactive) + ts rule KAT.
    #[test]
    fn genesis_fail_closed_and_ts_rule() {
        let mut body = sample_body();
        body.txs.push(TxV03 {
            kind: TX_KIND_SEND,
            from: fixed_addr(0x10),
            nonce: 1,
            fee: 1,
            to: fixed_addr(0x22),
            amount: 5,
            ops: vec![],
            first_pk: None,
            sig: vec![2u8; keys::SIG_LEN],
        });
        assert!(assemble_block(
            &AssembleParams {
                height: 1,
                prev: genesis_anchor().unwrap(),
                ts: 1_794_000_000,
                bits: 4,
                miner: fixed_addr(0x10),
                state_root: None,
                base_fee: 0,
                fee_burned: 0
            },
            &body
        )
        .is_err(), "nonzero fee rejected while fees inactive");
        let mut body2 = sample_body();
        body2.vouches.push(VouchV03 {
            signer: fixed_addr(0x10),
            block_hash: fake_hash(1),
            sig: vec![3u8; keys::SIG_LEN],
        });
        assert!(assemble_block(
            &AssembleParams {
                height: 1,
                prev: genesis_anchor().unwrap(),
                ts: 1_794_000_000,
                bits: 4,
                miner: fixed_addr(0x10),
                state_root: None,
                base_fee: 0,
                fee_burned: 0
            },
            &body2
        )
        .is_err(), "vouches rejected while inactive");

        let mut h = sample_block().header;
        h.ts = 1_000;
        assert!(validate_ts_v03(&h, 1_000, 9_999_999).is_err(), "ts must advance");
        h.ts = 1_001;
        assert!(validate_ts_v03(&h, 1_000, 1_001).is_ok());
        h.ts = 1_001 + TS_FUTURE_SKEW_S;
        assert!(validate_ts_v03(&h, 1_000, 1_001).is_ok(), "exactly at the skew bound passes");
        h.ts = 1_001 + TS_FUTURE_SKEW_S + 1;
        assert!(validate_ts_v03(&h, 1_000, 1_001).is_err(), "beyond skew rejected");
    }

    /// Address v2: bytes <-> display string <-> keys::addr_of_pk agree.
    #[test]
    fn addr_binary_string_consistency() {
        let (_sk, pk) = keys::keypair_from_seed(&[9u8; 32]);
        let s = keys::addr_of_pk(&pk);
        let a = addr_bytes_of_pk(&pk);
        assert_eq!(a[0], 0x01);
        assert_eq!(&a[1..], &Sha256::digest(&pk)[..32]);
        assert_eq!(addr_str(&a), s);
        assert_eq!(fixed_addr(0x10)[0], 0x01);
    }

    /// Coinbase derivation matches the frozen split over the emission schedule.
    #[test]
    fn coinbase_derivation_matches_frozen_split() {
        for h in [1u64, 2, 3, 4, 49, 50, 99, 100, REWARD_RAMP, REWARD_DECAY] {
            let (m, s) = coinbase_for(h);
            assert_eq!(m + s, reward_at(h));
            assert_eq!((m, s), crate::coinbase_split(reward_at(h), h));
        }
    }

    /// EM-1..EM-6: emission KATs (values precomputed by the dispatch, bit-exact).
    #[test]
    fn emission_kat() {
        // EM-1 point KATs
        assert_eq!(reward_at(1), 11_574_074);
        assert_eq!(reward_at(REWARD_RAMP), 500_000_000_000);
        assert_eq!(reward_at(REWARD_RAMP + 1), 499_999_933_723);
        assert_eq!(reward_at(REWARD_DECAY - 1), 50_000_066_278);
        assert_eq!(reward_at(REWARD_DECAY), 50_000_000_000);
        // EM-6: genesis h=0 has no coinbase
        assert_eq!(reward_at(0), 0);
        // EM-1 cumulative KATs (atoms). NOTE (flagged to the reviewer): the
        // dispatch table was computed with real-number accumulation and omits the
        // per-block floor dust; the consensus rule pays floor per block, so the
        // exact cumulative values are the floor sums below (30d delta = 20,800
        // atoms). Pending reviewer re-derivation of the table; point KATs are
        // unaffected.
        let cum = |to: u64| -> u64 { (1..=to).map(reward_at).sum() };
        assert_eq!(cum(43_200), 10_800_249_999_979_200);
        assert_eq!(cum(525_600), 244_288_484_279_117_281);
        assert_eq!(cum(5_256_000), 1_716_706_842_897_598_744);
        assert_eq!(cum(REWARD_DECAY), 1_877_940_025_003_370_400);
        assert_eq!(cum(52_560_000), 4_164_300_025_003_370_400);
        // EM-2 boundary monotonicity / continuity
        assert!(reward_at(REWARD_RAMP) >= reward_at(REWARD_RAMP + 1));
        assert!(reward_at(REWARD_DECAY - 1) >= reward_at(REWARD_DECAY));
        assert_eq!(reward_at(REWARD_DECAY + 1), REWARD_TAIL);
        // EM-3 split conserves R(h)
        for h in
            [1u64, 2, 3, REWARD_RAMP - 1, REWARD_RAMP, REWARD_RAMP + 1, REWARD_DECAY, REWARD_DECAY + 1]
        {
            let (m, s) = coinbase_for(h);
            assert_eq!(m + s, reward_at(h), "split conserves R(h) at {h}");
        }
        // EM-4 u64 headroom (100y total + single-block max)
        let total_100y: u64 = (1..=52_560_000).map(reward_at).sum();
        assert!(total_100y < u64::MAX);
        assert!(reward_at(REWARD_RAMP) < u64::MAX);
        // EM-5: pure-integer floor is structural (no floats in reward_at) and
        // pinned by the point KATs above.
    }

    /// tx_root_v03 tooling parity: empty = zeros; non-empty = frozen stake::tx_root.
    #[test]
    fn tx_root_v03_tooling_parity() {
        assert_eq!(tx_root_v03(&[]), hexs(&[0u8; 32]));
        let ids = vec![hexs(&fake_hash(1)), hexs(&fake_hash(2))];
        assert_eq!(tx_root_v03(&ids), crate::stake::tx_root(&ids));
    }

    /// Vouch face + signature roundtrip + tamper rejection.
    #[test]
    fn vouch_face_and_signature() {
        let (sk, pk) = keys::keypair_from_seed(&[0x33u8; 32]);
        let mut v =
            VouchV03 { signer: addr_bytes_of_pk(&pk), block_hash: fake_hash(1), sig: Vec::new() };
        sign_vouch(&sk, &pk, &mut v).unwrap();
        assert!(verify_vouch(&v, &pk).unwrap());
        let face = vouch_face_bytes(&v).unwrap();
        assert_eq!(vouch_id_v03(&v).unwrap(), sha(&face));
        let mut bad = v.clone();
        bad.block_hash = fake_hash(2);
        assert!(!verify_vouch(&bad, &pk).unwrap());
    }
}
