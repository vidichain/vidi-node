// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! D1 state snapshot sync (module-first, 2026-11-18).
//!
//! A snapshot is the full v0.3 consensus state at a CHECKPOINT height
//! (height > 0, height % [`STATE_ROOT_EVERY`] == 0), wrapped in a
//! self-describing envelope whose integrity checksum and canonical encoding
//! are verified fail-closed on load. The anchor that makes a snapshot usable
//! is the checkpoint header's `state_root`: a replica that has accepted a
//! header chain can load a snapshot at the latest checkpoint and replay only
//! the block tail from there, instead of replaying the whole ledger.
//!
//! Trust boundary (honest, echoes D2): the envelope is anchored ONLY by the
//! checkpoint header's state_root. Whoever controls the headers a replica
//! accepts can present a false root, and the snapshot then faithfully
//! reproduces that false state. Snapshots buy sync efficiency and DoS
//! resistance, not additional trust beyond the header chain — v0.3 has no
//! external checkpoint anchoring. Non-checkpoint heights carry no state_root
//! at all, so they are never snapshot points (fail-closed here); they are
//! reachable only by replaying the block tail onto the nearest earlier
//! checkpoint.
//!
//! Envelope layout (all integers little-endian):
//!
//! ```text
//! offset  0   magic   "VSNAP1"           6B
//! offset  6   height  u64                8B
//! offset 14   root    state_root         32B
//! offset 46   plen    payload length     8B
//! offset 54   payload canonical JSON      plen B
//! end-32      sha256(everything above)   32B
//! ```
//!
//! The payload is a canonical JSON rendering of every [`StateV03`] field.
//! Determinism: BTreeMap fields serialize in key order, Vec fields in stored
//! order, so two encodes of the same state are byte-identical. Decode
//! re-encodes what it parsed and requires byte equality with the payload —
//! non-canonical variants (extra keys, wrong key order) are rejected even
//! when their checksum was rebuilt. `state_root_v03` of the decoded state
//! must equal the envelope root; the caller pins the envelope root to the
//! header value via `expected_root`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tnet_core::hex_encode;
use tnet_core::state_v03::{state_root_v03_at, DutyBlock, StateV03, VerifyAttendance};
#[cfg(test)]
use tnet_core::state_v03::state_root_v03;
use tnet_core::v03::{
    SealedRange, VouchClaimRecordV03, STATE_ROOT_EVERY, VOUCH_BATCH_K,
    addr_bytes_of_pk, MAX_SEAL_VOTES_DRAW, MIN_LOCK_STEP_MAX,
    SEAL_VOTE_ALIVE_WINDOW, SERVICE_VOUCH_MAX_EXTRAS, VERIFIER_MIN_LOCK_BASE,
    VERIFY_COMMITTEE_N_MAX, VERIFY_DRAW_HEIGHT, min_lock_ladder_active_at,
    seal_vote_alive_window_lo, verify_dispute_active_at, verify_draw_active_at,
};

/// Envelope magic — domain tag + format version in one constant.
pub const SNAPSHOT_MAGIC: [u8; 6] = *b"VSNAP1";

// ---------------- canonical state wire format ----------------

fn hex_decode_fixed(s: &str, want: usize, what: &str) -> Result<Vec<u8>, String> {
    if s.len() != want * 2 {
        return Err(format!("{what}: hex length {} != {}", s.len(), want * 2));
    }
    // Fail-closed ASCII guard: the byte-indexed slicing below can split a
    // multi-byte UTF-8 char (panic on a non-char boundary) or mis-parse —
    // a non-ASCII hex field must be a decode error, never a panic.
    if !s.is_ascii() {
        return Err(format!("{what}: hex is not ASCII"));
    }
    let raw = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("{what}: {e}")))
        .collect::<Result<Vec<u8>, String>>()?;
    Ok(raw)
}

fn addr_of_hex(s: &str) -> Result<[u8; 33], String> {
    let b = hex_decode_fixed(s, 33, "address")?;
    let mut a = [0u8; 33];
    a.copy_from_slice(&b);
    Ok(a)
}

fn root_of_hex(s: &str) -> Result<[u8; 32], String> {
    let b = hex_decode_fixed(s, 32, "root")?;
    let mut r = [0u8; 32];
    r.copy_from_slice(&b);
    Ok(r)
}

/// Every [`StateV03`] field, byte slices as strict-length hex. Field order
/// and shape are part of the format: `deny_unknown_fields` plus the
/// canonical re-encode check pin the payload to exactly this rendering.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateWire {
    balances: Vec<(String, u64)>,
    locked: Vec<(String, u64)>,
    /// stored order preserved (state_root sorts a copy internally)
    unlocking: Vec<(String, u64, u64)>,
    pool: u64,
    burned: u64,
    nonces: Vec<(String, u64)>,
    /// entries keep their (credited_height, amount) order per address
    escrow: Vec<(String, Vec<(u64, u64)>)>,
    escrow_claimed: u64,
    escrow_burned: u64,
    coinbase_miner_total: u64,
    coinbase_stake_total: u64,
    pubkeys: Vec<(String, String)>,
    sealed_ranges: Vec<(String, Vec<SealedRangeWire>)>,
    slashed: Vec<(String, (u64, u64))>,
    slashed_double_seal: Vec<(String, (u64, u64))>,
    fee_pool: u64,
    fee_burned_total: u64,
    /// Governance state. Field order is format: appended after the
    /// pre-gov fields so the old payload is a prefix of the new one, but an
    /// OLD envelope still fails decode (missing fields → parse error, and
    /// its root can never re-verify under the extended leaf set) — the
    /// pre-launch format break, accepted and documented.
    /// vouch_slash_bps / challenger_share_bps / missed_vouch_penalty_bps
    gov_params: [u64; 3],
    proposals: Vec<(String, ProposalWire)>,
    locked_since: Vec<(String, u64)>,
    /// passed proposals awaiting timelock: (effective_height, param_id,
    /// new_value). Appended after the gov-params/proposal fields (format order is
    /// declaration order); an envelope without them fails at its now-unknown
    /// `yes_stake`/`no_stake` proposal fields.
    scheduled: Vec<(u64, u8, u16)>,
    /// vouch-equivocation confiscations: (signer, target_height, amount)
    /// — appended after the scheduled fields; an envelope without them fails at its
    /// missing `slashed_vouch` field.
    slashed_vouch: Vec<(String, u64, u64)>,
    /// Per-block duty rosters for the stake gate: (height, drawn addresses,
    /// vouched addresses), ascending height, each set in address byte order
    /// — exactly the BTree iteration order the state root's duty leaves
    /// commit to. Presence-gated append: the key is SKIPPED while the log
    /// is empty, so a pre-gate payload stays byte-identical to the pre-duty
    /// format, and a payload carrying the key empty is non-canonical
    /// (rejected by the re-encode equality check). A non-empty `duty_log`
    /// key is an unknown field to every pre-duty reader — the old binary
    /// fails loudly instead of mis-decoding. On decode a missing key means
    /// the empty (pre-gate) face; the envelope's state_root re-verify keeps
    /// a stripped gated payload from ever passing, since its duty leaves
    /// cannot be reproduced from an empty log.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    duty_log: Vec<(u64, Vec<String>, Vec<String>)>,
    /// The per-height SERVED rosters the duty_log tuples above do not
    /// carry (doc 39 §6.3 service evidence — the attendance faces read
    /// it): `(height, served addresses)` ascending, each set in address
    /// byte order. PRESENCE-GATED side map, the same convention: skipped
    /// while every entry's served set is empty (byte-identical to the
    /// pre-extension format), an unknown field to every pre-extension
    /// reader otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    duty_log_served: Vec<(u64, Vec<String>)>,
    /// The per-height RELIEF rosters (G3-B) the duty_log tuples above do
    /// not carry: `(height, relief addresses)` ascending, each set in
    /// address byte order. PRESENCE-GATED side map, the same convention:
    /// skipped while every entry's relief set is empty (byte-identical to
    /// the pre-G3-B format), an unknown field to every pre-extension
    /// reader otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    duty_log_relief: Vec<(u64, Vec<String>)>,
    /// The per-height verify-committee attendance pairs the duty_log
    /// tuples above do not carry (ATTENDANCE-SIGNAL-DESIGN v3.1 — the
    /// gate-1 owe/earn faces): `(height, called addresses, voted
    /// addresses)` ascending, each set in address byte order.
    /// PRESENCE-GATED side map, the same convention: skipped while every
    /// entry's verify face is None (byte-identical to the pre-extension
    /// format), an unknown field to every pre-extension reader otherwise.
    /// Subset rule: voted ⊆ called ALWAYS holds (admission is a
    /// draw-filtered face), but called ⊄ duty.drawn (the 9-seat committee
    /// and the 17-seat duty roster are two independent draws) — the
    /// `vouched ⊆ drawn` check on the tuples above must NOT be copied
    /// here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    duty_log_verify: Vec<(u64, Vec<String>, Vec<String>)>,
    /// The node-local verified-claim records still carriable at this
    /// checkpoint — `(claim_digest, signer, anchor_hash, anchor_height,
    /// first_seen_height)`, ascending digest byte order. PRESENCE-GATED
    /// append, the same convention as `duty_log`: the key is SKIPPED while
    /// the records are empty (the shipped batch gate keeps them empty at
    /// every height, so every payload is byte-identical to the pre-claim
    /// format), and a payload carrying the key empty is non-canonical
    /// (rejected by the re-encode equality check).
    ///
    /// WHY this rides the snapshot at all (the activation-blocking seam):
    /// the verified-claim table is a node-local DERIVED CACHE, never
    /// consensus state — it does not enter state_root or StateV03 — but a
    /// node booting from a checkpoint holds no pre-boot blocks, so a REF
    /// entry naming a claim whose first sighting committed before the
    /// checkpoint could not resolve for the first K post-boot blocks: the
    /// walk horizon has no held row there and no body the node holds can
    /// rebuild the record, so every such block would be typed-rejected and
    /// the boot node would stall behind block C+1 forever. The envelope
    /// already carries the checkpoint's authoritative state; carrying the
    /// ≤ K·MAX_VOUCHES still-carriable records is the SAME trust anchor
    /// (checksum + canonical re-encode + root re-verify bind the payload),
    /// and it keeps the boot node's acceptance judgment identical to every
    /// full node's. Records die with their window: a claim whose
    /// `anchor_height + VOUCH_BATCH_K <= checkpoint` can never be carried
    /// again, so it is not written. Fail-closed decode: strict hex faces,
    /// signer ver byte, and the anchor arithmetic re-checked against the
    /// envelope height.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    claim_table: Vec<(String, String, String, u64, u64)>,
    /// The checkpoint's PRE-CHECKPOINT spine anchors — the chain hashes at
    /// heights C−1, C−2, … C−(K−1) in DESCENDING height order (index i is
    /// height C−1−i), strict 32B hex. PRESENCE-GATED append, the same
    /// convention as `claim_table`: the key is SKIPPED while the list is
    /// empty (the shipped batch gate keeps it empty at every height, so
    /// every payload is byte-identical to the pre-pin format), and a
    /// payload carrying the key empty is non-canonical (rejected by the
    /// re-encode equality check).
    ///
    /// WHY this rides the snapshot (the activation-blocking walk horizon):
    /// the batch checker's K-step prev-link walk asks `hash_at(carrying − d)`
    /// for d = 1..K, and a marker-joined boot holds no rows for
    /// C−1..C−(K−1) — yet blocks C+1..C+K−1 legally carry claims anchored
    /// there (a block at C+1 can anchor as deep as C+1−K = C−(K−1)). The
    /// envelope already pins the ONE checkpoint height (the anchor facts);
    /// these K−1 hashes extend the same trust anchor (checksum + canonical
    /// re-encode + root re-verify bind the payload) over the rest of the
    /// walk horizon, so a snapshot-booted node's acceptance judgment is
    /// identical to every full-history node's for the first K blocks after
    /// every checkpoint. Fail-closed decode: strict 32B hex faces, at most
    /// K−1 entries (never deeper than the walk asks), and never more
    /// entries than the chain has heights below the checkpoint (the implied
    /// heights stay ≥ 1). A SHORTER list is honest (a writer that holds
    /// fewer rows pins fewer facts — the missing heights fail the walk
    /// typed, exactly like today) and never a guess.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pre_anchor_hashes: Vec<String>,
    // --- the arming-batch extension (the draw-era committed families and
    // the fold-excluded carries): every key below is PRESENCE-GATED
    // (skipped while empty/zero/none, defaulted on decode), so a payload
    // whose state carries none of them is byte-identical to the
    // pre-extension format, and a payload carrying any of them is an
    // unknown field to every pre-extension reader — the old binary fails
    // loudly instead of mis-decoding. The decode-side root re-verify and
    // the encode-side round-trip belt keep any strip from passing.
    /// Live HTLCs: `(h, entry)`, ascending key byte order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    htlc: Vec<(String, HtlcWire)>,
    /// HTLC conservation counters (htlc_conservation_v03).
    #[serde(default, skip_serializing_if = "is_zero")]
    htlc_created: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    htlc_claimed: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    htlc_refunded: u64,
    /// Applied seal-vote challenges: `(signer, pow digest, amount)`,
    /// ascending key order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    slashed_vote: Vec<(String, String, u64)>,
    /// Miss-ladder suspensions: `(addr, suspension end height)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    suspended_until: Vec<(String, u64)>,
    /// Adjudication strikes: `(addr, strike count)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    strikes: Vec<(String, u8)>,
    /// Adjudicated-off addresses (verifier-registry removal, not a funds
    /// freeze), ascending byte order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    blacklist: Vec<String>,
    /// Missed-duty heights: `(addr, [heights])`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    miss_log: Vec<(String, Vec<u64>)>,
    /// The LIFETIME suspension-trigger count (the A-case fifth committed
    /// leaf): `(addr, count)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    trigger_count: Vec<(String, u64)>,
    /// The replay-ratcheted admission floor MIN_LOCK(h), decimal u128;
    /// the default (static-floor) face is skipped.
    #[serde(default, skip_serializing_if = "is_default_carry_str")]
    min_lock_carry: String,
    /// Pending verifier-pay weights (settle-at-h+1): `(addr, weight)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_verifier_pay: Vec<(String, u64)>,
    /// The previous block's drawn verifier roster, ascending byte order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    drawn_carry: Vec<String>,
    /// The previous block's admitted sealing votes (the settle-at-h+1
    /// vote carry), canonical face-for-face.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    seal_carry: Vec<SealVoteWire>,
    /// The deferred expanded-adjudication round inputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dispute_carry: Option<DisputeCarryWire>,
    /// The snapshot's self-contained tail-window evidence for the post-pin
    /// cold-start alive filter: `(height, ok-voter addresses)` ascending,
    /// the last `SEAL_VOTE_ALIVE_WINDOW` heights ending at the envelope
    /// height, each address set in address byte order (the exact predicate
    /// `seal_vote_alive_set` reads: `ok = true`, signer = `addr_bytes_of_pk`).
    /// PRESENCE-GATED append, the same convention as `duty_log_served`:
    /// skipped while empty (byte-identical to the pre-extension payload),
    /// and an unknown field to every pre-extension reader otherwise. A
    /// snapshot inside the alive window's pre-pin horizon (height > pin - K)
    /// MUST carry the full contiguous window — decode refuses a partial or
    /// absent carrier typed (an older/pre-extension snapshot cannot boot
    /// past the draw pin); below the horizon the key is absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tail_votes: Vec<(u64, Vec<String>)>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposalWire {
    param_id: u8,
    new_value: u16,
    proposed_at: u64,
    deposit_from: String,
    voters: Vec<(String, bool)>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedRangeWire {
    first: u64,
    last: u64,
    root: String,
    count: u32,
    sig: String,
    /// inline pk iff the original seal carried one (carries_pk)
    pk: Option<String>,
}

/// One live HTLC (the [`tnet_core::state_v03::HtlcEntry`] wire face).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HtlcWire {
    from: String,
    to: String,
    amount: u64,
    timeout: u64,
    created_h: u64,
}

/// One carried seal vote (the [`tnet_core::v03::SealVoteV03`] wire face,
/// byte slices strict-length hex — the same binding fields the seal
/// segment commits, rendered canonical so the decode re-encode equality
/// check pins it).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealVoteWire {
    pk: String,
    seed: String,
    nonce: u64,
    height: u64,
    miner: String,
    ok: bool,
    toks: [i64; 4],
    logits_digest: String,
    pow_digest: String,
    prompt_sha: String,
    extras: Vec<(String, String)>,
    duration_ms: u64,
    sig: String,
}

/// The deferred expanded-adjudication round inputs (the
/// [`tnet_core::state_v03::DisputeCarry`] wire face).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DisputeCarryWire {
    prev_hash: String,
    disputed_height: u64,
    standing_drawn: Vec<String>,
    votes: Vec<SealVoteWire>,
    /// the ride floor at capture, decimal u128
    min_lock: String,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// The carry's DEFAULT face (the static floor — see
/// `MinLockCarry::default`): skipping it keeps every pre-ratchet payload
/// byte-identical to the pre-extension format, and the decode side
/// reconstructs the same default from `StateV03::default()`.
fn is_default_carry_str(s: &str) -> bool {
    s.is_empty()
        || s == "0"
        || s == tnet_core::v03::VERIFIER_MIN_LOCK.to_string()
}

fn seal_vote_wire(v: &tnet_core::v03::SealVoteV03) -> SealVoteWire {
    SealVoteWire {
        pk: hex_encode(&v.pk),
        seed: hex_encode(&v.seed),
        nonce: v.nonce,
        height: v.height,
        miner: hex_encode(&v.miner),
        ok: v.ok,
        toks: v.toks,
        logits_digest: hex_encode(&v.logits_digest),
        pow_digest: hex_encode(&v.pow_digest),
        prompt_sha: hex_encode(&v.prompt_sha),
        extras: v
            .extras
            .iter()
            .map(|(s, l)| (hex_encode(s), hex_encode(l)))
            .collect(),
        duration_ms: v.duration_ms,
        sig: hex_encode(&v.sig),
    }
}

fn seal_vote_of_wire(v: SealVoteWire) -> Result<tnet_core::v03::SealVoteV03, String> {
    Ok(tnet_core::v03::SealVoteV03 {
        pk: hex_decode_fixed(&v.pk, 2592, "seal vote pk (ML-DSA-87)")?,
        seed: root_of_hex(&v.seed)?,
        nonce: v.nonce,
        height: v.height,
        miner: addr_of_hex(&v.miner)?,
        ok: v.ok,
        toks: v.toks,
        logits_digest: root_of_hex(&v.logits_digest)?,
        pow_digest: root_of_hex(&v.pow_digest)?,
        prompt_sha: root_of_hex(&v.prompt_sha)?,
        extras: v
            .extras
            .into_iter()
            .map(|(s, l)| Ok((root_of_hex(&s)?, root_of_hex(&l)?)))
            .collect::<Result<Vec<_>, String>>()?,
        duration_ms: v.duration_ms,
        sig: hex_decode_fixed(&v.sig, 4627, "seal vote signature (ML-DSA-87)")?,
    })
}

fn state_to_wire(
    st: &StateV03,
    height: u64,
    claim_table: &tnet_core::v03::VouchClaimTableV03,
    pre_anchor_hashes: &[[u8; 32]],
    tail_votes: &[(u64, Vec<[u8; 33]>)],
) -> StateWire {
    StateWire {
        balances: st.balances.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        locked: st.locked.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        unlocking: st
            .unlocking
            .iter()
            .map(|(a, v, m)| (hex_encode(a), *v, *m))
            .collect(),
        pool: st.pool,
        burned: st.burned,
        nonces: st.nonces.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        escrow: st
            .escrow
            .iter()
            .map(|(a, es)| (hex_encode(a), es.clone()))
            .collect(),
        escrow_claimed: st.escrow_claimed,
        escrow_burned: st.escrow_burned,
        coinbase_miner_total: st.coinbase_miner_total,
        coinbase_stake_total: st.coinbase_stake_total,
        pubkeys: st
            .pubkeys
            .iter()
            .map(|(a, pk)| (hex_encode(a), hex_encode(pk)))
            .collect(),
        sealed_ranges: st
            .sealed_ranges
            .iter()
            .map(|(a, rs)| {
                (
                    hex_encode(a),
                    rs.iter()
                        .map(|r| SealedRangeWire {
                            first: r.first,
                            last: r.last,
                            root: hex_encode(&r.block_root),
                            count: r.count,
                            sig: hex_encode(&r.sig),
                            pk: r.pk.as_deref().map(hex_encode),
                        })
                        .collect(),
                )
            })
            .collect(),
        slashed: st.slashed.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        slashed_double_seal: st
            .slashed_double_seal
            .iter()
            .map(|(a, v)| (hex_encode(a), *v))
            .collect(),
        fee_pool: st.fee_pool,
        fee_burned_total: st.fee_burned_total,
        gov_params: [
            st.gov_params.vouch_slash_bps as u64,
            st.gov_params.challenger_share_bps as u64,
            st.gov_params.missed_vouch_penalty_bps as u64,
        ],
        proposals: st
            .proposals
            .iter()
            .map(|(id, p)| {
                (
                    hex_encode(id),
                    ProposalWire {
                        param_id: p.param_id,
                        new_value: p.new_value,
                        proposed_at: p.proposed_at,
                        deposit_from: hex_encode(&p.deposit_from),
                        voters: p
                            .voters
                            .iter()
                            .map(|(a, d)| (hex_encode(a), *d))
                            .collect(),
                    },
                )
            })
            .collect(),
        locked_since: st
            .locked_since
            .iter()
            .map(|(a, s)| (hex_encode(a), *s))
            .collect(),
        scheduled: st
            .scheduled
            .iter()
            .map(|((eff, pid), v)| (*eff, *pid, *v))
            .collect(),
        slashed_vouch: st
            .slashed_vouch
            .iter()
            .map(|((a, h), v)| (hex_encode(a), *h, *v))
            .collect(),
        duty_log: st
            .duty_log
            .iter()
            .map(|(h, d)| {
                (
                    *h,
                    d.drawn.iter().map(|a| hex_encode(a)).collect::<Vec<_>>(),
                    d.vouched.iter().map(|a| hex_encode(a)).collect::<Vec<_>>(),
                )
            })
            .collect(),
        // the served rosters the duty tuples above do not carry (doc 39
        // §6.3 — the attendance faces read them); only heights with a
        // non-empty served set are written
        duty_log_served: st
            .duty_log
            .iter()
            .filter(|(_, d)| !d.served.is_empty())
            .map(|(h, d)| (*h, d.served.iter().map(|a| hex_encode(a)).collect::<Vec<_>>()))
            .collect(),
        // the relief rosters the duty tuples above do not carry (G3-B,
        // gate-1-only claim relief); only heights with a non-empty relief
        // set are written
        duty_log_relief: st
            .duty_log
            .iter()
            .filter(|(_, d)| !d.relief.is_empty())
            .map(|(h, d)| (*h, d.relief.iter().map(|a| hex_encode(a)).collect::<Vec<_>>()))
            .collect(),
        // the verify-committee attendance pairs the duty tuples above do
        // not carry (ATTENDANCE-SIGNAL-DESIGN v3.1 — the gate-1 faces);
        // only heights with a Some verify face are written (empty-
        // omission: a None row is byte-absent, the pre-extension format)
        duty_log_verify: st
            .duty_log
            .iter()
            .filter(|(_, d)| d.verify.is_some())
            .map(|(h, d)| {
                let vf = d.verify.as_ref().expect("filtered to Some above");
                (
                    *h,
                    vf.called.iter().map(|a| hex_encode(a)).collect::<Vec<_>>(),
                    vf.voted.iter().map(|a| hex_encode(a)).collect::<Vec<_>>(),
                )
            })
            .collect(),
        // Still-carriable verified claims, digest-ascending (canonical:
        // independent of the table's internal map order). The filter is the
        // same window predicate the table's own trim uses — a claim whose
        // anchor can no longer be carried is dead weight no post-checkpoint
        // ref can name, so it is not written.
        claim_table: claim_table_wire(claim_table, height),
        // The checkpoint's pre-checkpoint spine anchors, DESCENDING height
        // (C−1 first — the caller passes them in that order; the implied
        // heights are the format). Empty below the batch gate's pin
        // horizon — the presence-gate keeps every shipped payload
        // byte-identical to the pre-pin format.
        pre_anchor_hashes: pre_anchor_hashes
            .iter()
            .map(|h| hex_encode(h))
            .collect(),
        htlc: st
            .htlc
            .iter()
            .map(|(h, e)| {
                (
                    hex_encode(h),
                    HtlcWire {
                        from: hex_encode(&e.from),
                        to: hex_encode(&e.to),
                        amount: e.amount,
                        timeout: e.timeout,
                        created_h: e.created_h,
                    },
                )
            })
            .collect(),
        htlc_created: st.htlc_created,
        htlc_claimed: st.htlc_claimed,
        htlc_refunded: st.htlc_refunded,
        slashed_vote: st
            .slashed_vote
            .iter()
            .map(|((a, d), v)| (hex_encode(a), hex_encode(d), *v))
            .collect(),
        suspended_until: st
            .suspended_until
            .iter()
            .map(|(a, v)| (hex_encode(a), *v))
            .collect(),
        strikes: st.strikes.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        blacklist: st.blacklist.iter().map(|a| hex_encode(a)).collect(),
        miss_log: st
            .miss_log
            .iter()
            .map(|(a, v)| (hex_encode(a), v.clone()))
            .collect(),
        trigger_count: st
            .trigger_count
            .iter()
            .map(|(a, v)| (hex_encode(a), *v))
            .collect(),
        min_lock_carry: st.min_lock_carry.value.to_string(),
        pending_verifier_pay: st
            .pending_verifier_pay
            .iter()
            .map(|(a, v)| (hex_encode(a), *v))
            .collect(),
        drawn_carry: st.drawn_carry.iter().map(|a| hex_encode(a)).collect(),
        seal_carry: st.seal_carry.iter().map(seal_vote_wire).collect(),
        dispute_carry: st.dispute_carry.as_ref().map(|d| DisputeCarryWire {
            prev_hash: hex_encode(&d.prev_hash),
            disputed_height: d.disputed_height,
            standing_drawn: d.standing_drawn.iter().map(|a| hex_encode(a)).collect(),
            votes: d.votes.iter().map(seal_vote_wire).collect(),
            min_lock: d.min_lock.to_string(),
        }),
        tail_votes: tail_votes
            .iter()
            .map(|(h, addrs)| {
                (
                    *h,
                    addrs.iter().map(|a| hex_encode(a)).collect::<Vec<_>>(),
                )
            })
            .collect(),
    }
}

#[allow(clippy::field_reassign_with_default)] // keep: the lint fires on the per-field assignment line, so a statement-level allow cannot reach it; field-by-field reconstruction keeps every map33 call a fail-closed face
fn wire_to_state(w: StateWire) -> Result<StateV03, String> {
    fn map33(
        pairs: Vec<(String, u64)>,
        what: &str,
    ) -> Result<std::collections::BTreeMap<[u8; 33], u64>, String> {
        pairs
            .into_iter()
            .map(|(a, v)| Ok((addr_of_hex(&a)?, v)))
            .collect::<Result<std::collections::BTreeMap<[u8; 33], u64>, String>>()
            .map_err(|e: String| format!("{what}: {e}"))
    }
    // field-by-field reconstruction: each map33 is its own fail-closed face
    let mut st = StateV03::default();
    st.balances = map33(w.balances, "balances")?;
    st.locked = map33(w.locked, "locked")?;
    st.nonces = map33(w.nonces, "nonces")?;
    for (a, v, m) in w.unlocking {
        st.unlocking.push((addr_of_hex(&a)?, v, m));
    }
    st.pool = w.pool;
    st.burned = w.burned;
    for (a, entries) in w.escrow {
        st.escrow.insert(addr_of_hex(&a)?, entries);
    }
    st.escrow_claimed = w.escrow_claimed;
    st.escrow_burned = w.escrow_burned;
    st.coinbase_miner_total = w.coinbase_miner_total;
    st.coinbase_stake_total = w.coinbase_stake_total;
    for (a, pk_hex) in w.pubkeys {
        let pk = hex_decode_fixed(&pk_hex, 2592, "pubkey (ML-DSA-87)")?;
        st.pubkeys.insert(addr_of_hex(&a)?, pk);
    }
    for (a, ranges) in w.sealed_ranges {
        let a = addr_of_hex(&a)?;
        let mut out = Vec::with_capacity(ranges.len());
        for r in ranges {
            out.push(SealedRange {
                first: r.first,
                last: r.last,
                block_root: root_of_hex(&r.root)?,
                count: r.count,
                sig: hex_decode_fixed(&r.sig, 4627, "seal signature (ML-DSA-87)")?,
                pk: match r.pk {
                    Some(p) => Some(hex_decode_fixed(&p, 2592, "sealed-range inline pk")?),
                    None => None,
                },
            });
        }
        st.sealed_ranges.insert(a, out);
    }
    for (a, v) in w.slashed {
        st.slashed.insert(addr_of_hex(&a)?, v);
    }
    for (a, v) in w.slashed_double_seal {
        st.slashed_double_seal.insert(addr_of_hex(&a)?, v);
    }
    st.fee_pool = w.fee_pool;
    st.fee_burned_total = w.fee_burned_total;
    // governance state. Fail-closed on the way in — the parameter
    // triple must be a valid GovParams (real validation, not a cast), the
    // deposit owner is a 33B address, every voter is a 33B address, and the
    // decoded proposals must re-commit to the ids they are stored under
    // (the state-root check over the GovProposals leaves enforces the same
    // thing independently — this is the human-readable half of the pair).
    let [vs, cs, mv] = w.gov_params;
    let to_u16 = |v: u64, what: &str| -> Result<u16, String> {
        u16::try_from(v).map_err(|_| format!("gov_params.{what}: {v} exceeds u16"))
    };
    let gp = tnet_core::gov::GovParams {
        vouch_slash_bps: to_u16(vs, "vouch_slash_bps")?,
        challenger_share_bps: to_u16(cs, "challenger_share_bps")?,
        missed_vouch_penalty_bps: to_u16(mv, "missed_vouch_penalty_bps")?,
    };
    tnet_core::gov::validate_gov_params(&gp)?;
    st.gov_params = gp;
    for (id_hex, p) in w.proposals {
        let id = root_of_hex(&id_hex)?;
        let mut voters = std::collections::BTreeMap::new();
        for (a, d) in p.voters {
            voters.insert(addr_of_hex(&a)?, d);
        }
        let prop = tnet_core::gov::GovProposal {
            param_id: p.param_id,
            new_value: p.new_value,
            proposed_at: p.proposed_at,
            deposit_from: addr_of_hex(&p.deposit_from)?,
            voters,
        };
        st.proposals.insert(id, prop);
    }
    for (a, s) in w.locked_since {
        st.locked_since.insert(addr_of_hex(&a)?, s);
    }
    // scheduled timelock entries — the param must be a REAL id
    // (fail-closed), the value's range re-checks at effectuation anyway.
    for (eff, pid, v) in w.scheduled {
        if tnet_core::gov::gov_param_range(pid).is_none() {
            return Err(format!("scheduled entry names unknown gov param id {pid}"));
        }
        st.scheduled.insert((eff, pid), v);
    }
    for (a, h, v) in w.slashed_vouch {
        st.slashed_vouch.insert((addr_of_hex(&a)?, h), v);
    }
    // duty rosters — fail-closed on the way in: heights are nonzero and
    // unique (a duplicate would silently overwrite a block's duty face),
    // every address is a strict 33B face, and vouched is always a subset
    // of drawn (the write face filters carried signers to the drawn
    // roster; a vouched-only address names a duty face consensus can
    // never produce).
    for (h, drawn_hex, vouched_hex) in w.duty_log {
        if h == 0 {
            return Err("duty_log entry at height 0".into());
        }
        if st.duty_log.contains_key(&h) {
            return Err(format!("duty_log duplicate height {h}"));
        }
        let mut drawn = std::collections::BTreeSet::new();
        for a in &drawn_hex {
            drawn.insert(addr_of_hex(a)?);
        }
        let mut vouched = std::collections::BTreeSet::new();
        for a in &vouched_hex {
            let a = addr_of_hex(a)?;
            if !drawn.contains(&a) {
                return Err(format!("duty_log height {h}: vouched address not drawn"));
            }
            vouched.insert(a);
        }
        st.duty_log.insert(
            h,
            DutyBlock {
                served: Default::default(),
                drawn,
                vouched,
                relief: Default::default(),
                verify: None,
            },
        );
    }
    // the served side map merges into the duty entries decoded above
    // (fail-closed: a served height with no duty entry names a face the
    // write path can never produce)
    for (h, served_hex) in w.duty_log_served {
        let entry = st.duty_log.get_mut(&h).ok_or_else(|| {
            format!("duty_log_served height {h}: no duty entry to merge into")
        })?;
        for a in &served_hex {
            entry.served.insert(addr_of_hex(a)?);
        }
    }
    // the relief side map merges into the duty entries decoded above the
    // same way (fail-closed: a relief height with no duty entry names a
    // face the write path can never produce)
    for (h, relief_hex) in w.duty_log_relief {
        let entry = st.duty_log.get_mut(&h).ok_or_else(|| {
            format!("duty_log_relief height {h}: no duty entry to merge into")
        })?;
        for a in &relief_hex {
            entry.relief.insert(addr_of_hex(a)?);
        }
    }
    // the verify side map merges into the duty entries decoded above
    // (fail-closed: a verify height with no duty entry names a face the
    // write path can never produce). voted ⊆ called always (admission is
    // a draw-filtered face); called ⊄ duty.drawn by design (two
    // independent draws) — deliberately NO vouched⊆drawn-style cross
    // check here (ATTENDANCE-SIGNAL-DESIGN v3.1 §7#9).
    for (h, called_hex, voted_hex) in w.duty_log_verify {
        let entry = st.duty_log.get_mut(&h).ok_or_else(|| {
            format!("duty_log_verify height {h}: no duty entry to merge into")
        })?;
        if entry.verify.is_some() {
            return Err(format!("duty_log_verify duplicate height {h}"));
        }
        let mut called = std::collections::BTreeSet::new();
        for a in &called_hex {
            called.insert(addr_of_hex(a)?);
        }
        let mut voted = std::collections::BTreeSet::new();
        for a in &voted_hex {
            let a = addr_of_hex(a)?;
            if !called.contains(&a) {
                return Err(format!(
                    "duty_log_verify height {h}: voted address not called"
                ));
            }
            voted.insert(a);
        }
        entry.verify = Some(VerifyAttendance { called, voted });
    }
    // --- the arming-batch families: strict hex faces on the way in, the
    // BTree rebuild sorts itself (the canonical re-encode check pins the
    // payload order)
    for (h_hex, e) in w.htlc {
        let entry = tnet_core::state_v03::HtlcEntry {
            from: addr_of_hex(&e.from)?,
            to: addr_of_hex(&e.to)?,
            amount: e.amount,
            timeout: e.timeout,
            created_h: e.created_h,
        };
        st.htlc.insert(root_of_hex(&h_hex)?, entry);
    }
    st.htlc_created = w.htlc_created;
    st.htlc_claimed = w.htlc_claimed;
    st.htlc_refunded = w.htlc_refunded;
    for (a, d, v) in w.slashed_vote {
        st.slashed_vote.insert((addr_of_hex(&a)?, root_of_hex(&d)?), v);
    }
    for (a, v) in w.suspended_until {
        st.suspended_until.insert(addr_of_hex(&a)?, v);
    }
    for (a, v) in w.strikes {
        st.strikes.insert(addr_of_hex(&a)?, v);
    }
    for a in w.blacklist {
        st.blacklist.insert(addr_of_hex(&a)?);
    }
    for (a, v) in w.miss_log {
        st.miss_log.insert(addr_of_hex(&a)?, v);
    }
    for (a, v) in w.trigger_count {
        st.trigger_count.insert(addr_of_hex(&a)?, v);
    }
    if !w.min_lock_carry.is_empty() {
        st.min_lock_carry = tnet_core::v03::MinLockCarry {
            value: w.min_lock_carry.parse::<u128>().map_err(|_| {
                format!(
                    "min_lock_carry: {} is not a decimal u128",
                    w.min_lock_carry
                )
            })?,
        };
    }
    for (a, v) in w.pending_verifier_pay {
        st.pending_verifier_pay.insert(addr_of_hex(&a)?, v);
    }
    for a in w.drawn_carry {
        st.drawn_carry.insert(addr_of_hex(&a)?);
    }
    for v in w.seal_carry {
        st.seal_carry.push(seal_vote_of_wire(v)?);
    }
    if let Some(d) = w.dispute_carry {
        let mut standing_drawn = std::collections::BTreeSet::new();
        for a in d.standing_drawn {
            standing_drawn.insert(addr_of_hex(&a)?);
        }
        let mut votes = Vec::with_capacity(d.votes.len());
        for v in d.votes {
            votes.push(seal_vote_of_wire(v)?);
        }
        let min_lock = d.min_lock.parse::<u128>().map_err(|_| {
            format!("dispute_carry.min_lock: {} is not a decimal u128", d.min_lock)
        })?;
        st.dispute_carry = Some(tnet_core::state_v03::DisputeCarry {
            prev_hash: root_of_hex(&d.prev_hash)?,
            disputed_height: d.disputed_height,
            standing_drawn,
            votes,
            min_lock,
        });
    }
    Ok(st)
}

/// The still-carriable verified-claim records — NOT consensus state
/// (nothing here touches StateV03/state_root); this is the wire rendering
/// the envelope carries so a checkpoint-booted node can resolve REF entries
/// naming pre-boot first sightings. The caller passes the node-local table;
/// digest-ascending order ([`tnet_core::v03::VouchClaimTableV03::records_sorted`])
/// keeps the payload canonical regardless of the map layout. Only records
/// whose claim can still be carried after the checkpoint are written — the
/// same window predicate the table's own trim uses.
fn claim_table_wire(
    claim_table: &tnet_core::v03::VouchClaimTableV03,
    height: u64,
) -> Vec<(String, String, String, u64, u64)> {
    claim_table
        .records_sorted()
        .into_iter()
        .filter(|(_, rec)| {
            rec.anchor_height <= height
                && rec.anchor_height.saturating_add(VOUCH_BATCH_K) > height
        })
        .map(|(digest, rec)| {
            (
                hex_encode(&digest),
                hex_encode(&rec.signer),
                hex_encode(&rec.anchor_hash),
                rec.anchor_height,
                rec.first_seen_height,
            )
        })
        .collect()
}

/// Decode-face counterpart of [`claim_table_wire`]: strict hex faces,
/// signer ver byte, and the anchor arithmetic re-checked against the
/// envelope height — a record whose claim can no longer be carried (or
/// whose anchor lies after the checkpoint) is a non-canonical impossibility
/// the writer never produces, so decode refuses it.
fn claim_records_of_wire(
    rows: Vec<(String, String, String, u64, u64)>,
    height: u64,
) -> Result<Vec<([u8; 32], VouchClaimRecordV03)>, String> {
    let mut out = Vec::with_capacity(rows.len());
    let mut prev_digest: Option<[u8; 32]> = None;
    for (i, (digest_hex, signer_hex, anchor_hex, anchor_height, first_seen)) in
        rows.into_iter().enumerate()
    {
        let what = format!("claim_table[{i}]");
        let digest_raw = hex_decode_fixed(&digest_hex, 32, &format!("{what} digest"))?;
        let digest: [u8; 32] = digest_raw
            .try_into()
            .map_err(|_| format!("{what}: digest not 32B"))?;
        // digest-ascending is the canonical order; a violation means the
        // payload was not produced by the writer (re-encode equality would
        // also catch it; the explicit check keeps the failure typed)
        if let Some(prev) = prev_digest {
            if digest <= prev {
                return Err(format!("{what}: digest order not ascending"));
            }
        }
        prev_digest = Some(digest);
        let signer_raw = hex_decode_fixed(&signer_hex, 33, &format!("{what} signer"))?;
        let signer: [u8; 33] = signer_raw
            .try_into()
            .map_err(|_| format!("{what}: signer not 33B"))?;
        if signer[0] != 0x01 {
            return Err(format!("{what}: signer ver byte != 0x01 (fail-closed)"));
        }
        let anchor_raw = hex_decode_fixed(&anchor_hex, 32, &format!("{what} anchor_hash"))?;
        let anchor_hash: [u8; 32] = anchor_raw
            .try_into()
            .map_err(|_| format!("{what}: anchor_hash not 32B"))?;
        // the anchor is a PAST block at the checkpoint, and the record only
        // rides while its claim can still be carried by a post-checkpoint
        // template (anchor + K > height) — the same predicate that gated the
        // write face
        if anchor_height > height {
            return Err(format!(
                "{what}: anchor height {anchor_height} is after the checkpoint {height}"
            ));
        }
        if anchor_height.saturating_add(VOUCH_BATCH_K) <= height {
            return Err(format!(
                "{what}: claim expired at the checkpoint (anchor {anchor_height} + {VOUCH_BATCH_K} <= {height})"
            ));
        }
        // a first sighting rides a block AFTER its anchor (d >= 1) and at or
        // before the checkpoint
        if first_seen <= anchor_height || first_seen > height {
            return Err(format!(
                "{what}: first_seen {first_seen} not in ({anchor_height}, {height}]"
            ));
        }
        out.push((
            digest,
            VouchClaimRecordV03 {
                signer,
                anchor_hash,
                anchor_height,
                first_seen_height: first_seen,
            },
        ));
    }
    Ok(out)
}

/// Decode-face counterpart of the `pre_anchor_hashes` write face: strict
/// 32B hex, at most K−1 entries (the walk never asks deeper), and never
/// more entries than the chain has heights below the checkpoint (the
/// implied height C−1−i must stay ≥ 1). DESCENDING height order is the
/// format (index i is height C−1−i); the canonical re-encode equality
/// check pins whatever order the writer produced.
fn pre_anchor_hashes_of_wire(
    rows: Vec<String>,
    height: u64,
) -> Result<Vec<[u8; 32]>, String> {
    if rows.len() as u64 > VOUCH_BATCH_K.saturating_sub(1) {
        return Err(format!(
            "pre_anchor_hashes: {} entries exceed the K−1 walk horizon ({}−1)",
            rows.len(),
            VOUCH_BATCH_K
        ));
    }
    if rows.len() as u64 >= height {
        return Err(format!(
            "pre_anchor_hashes: {} entries descend past height 1 at checkpoint {height}",
            rows.len()
        ));
    }
    rows.into_iter()
        .enumerate()
        .map(|(i, hex)| {
            let raw = hex_decode_fixed(&hex, 32, &format!("pre_anchor_hashes[{i}]"))?;
            let mut h = [0u8; 32];
            h.copy_from_slice(&raw);
            Ok(h)
        })
        .collect()
}

// ---------------- envelope ----------------

fn assemble_envelope(height: u64, root: [u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(54 + payload.len() + 32);
    out.extend_from_slice(&SNAPSHOT_MAGIC);
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&root);
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(payload);
    let mut h = Sha256::new();
    h.update(&out);
    out.extend_from_slice(&h.finalize());
    out
}

fn canonical_payload(
    st: &StateV03,
    height: u64,
    claim_table: &tnet_core::v03::VouchClaimTableV03,
    pre_anchor_hashes: &[[u8; 32]],
    tail_votes: &[(u64, Vec<[u8; 33]>)],
) -> Result<Vec<u8>, String> {
    let wire = state_to_wire(st, height, claim_table, pre_anchor_hashes, tail_votes);
    // the ENCODE belt (the arming hard gate): the wire must reconstruct
    // the state it is about to ship. A committed family missing from the
    // wire face used to surface only as an implicit root mismatch at
    // decode; this refuses at the door and names the family.
    if let Some(e) = belt_round_trip_error(st, &wire) {
        return Err(e);
    }
    serde_json::to_vec(&wire).map_err(|e| format!("payload serialize: {e}"))
}

/// The encode-side belt: rebuild the state FROM the wire about to ship
/// and diff it against the source, naming the first family that does not
/// survive the round trip (decode-side, the root re-verify keeps the
/// same strip from ever passing). The fast path is the wholesale
/// PartialEq; the named diff runs only on a mismatch.
fn belt_round_trip_error(st: &StateV03, w: &StateWire) -> Option<String> {
    let r = match wire_to_state(w.clone()) {
        Ok(r) => r,
        Err(e) => return Some(format!("encode belt: the wire face cannot decode back: {e}")),
    };
    if st == &r {
        return None;
    }
    let families: [(&str, bool); 34] = [
        ("balances", st.balances != r.balances),
        ("locked", st.locked != r.locked),
        ("unlocking", st.unlocking != r.unlocking),
        ("pool", st.pool != r.pool),
        ("burned", st.burned != r.burned),
        ("nonces", st.nonces != r.nonces),
        ("escrow", st.escrow != r.escrow),
        ("escrow_claimed", st.escrow_claimed != r.escrow_claimed),
        ("escrow_burned", st.escrow_burned != r.escrow_burned),
        ("htlc", st.htlc != r.htlc),
        ("htlc_created", st.htlc_created != r.htlc_created),
        ("htlc_claimed", st.htlc_claimed != r.htlc_claimed),
        ("htlc_refunded", st.htlc_refunded != r.htlc_refunded),
        (
            "coinbase_miner_total",
            st.coinbase_miner_total != r.coinbase_miner_total,
        ),
        (
            "coinbase_stake_total",
            st.coinbase_stake_total != r.coinbase_stake_total,
        ),
        ("pubkeys", st.pubkeys != r.pubkeys),
        ("sealed_ranges", st.sealed_ranges != r.sealed_ranges),
        ("slashed", st.slashed != r.slashed),
        (
            "slashed_double_seal",
            st.slashed_double_seal != r.slashed_double_seal,
        ),
        ("fee_pool", st.fee_pool != r.fee_pool),
        ("fee_burned_total", st.fee_burned_total != r.fee_burned_total),
        ("gov_params", st.gov_params != r.gov_params),
        ("proposals", st.proposals != r.proposals),
        ("locked_since", st.locked_since != r.locked_since),
        ("scheduled", st.scheduled != r.scheduled),
        ("slashed_vouch", st.slashed_vouch != r.slashed_vouch),
        ("duty_log", st.duty_log != r.duty_log),
        ("slashed_vote", st.slashed_vote != r.slashed_vote),
        (
            "pending_verifier_pay",
            st.pending_verifier_pay != r.pending_verifier_pay,
        ),
        ("suspended_until", st.suspended_until != r.suspended_until),
        ("strikes", st.strikes != r.strikes),
        ("blacklist", st.blacklist != r.blacklist),
        ("miss_log", st.miss_log != r.miss_log),
        ("trigger_count", st.trigger_count != r.trigger_count),
    ];
    for (name, differs) in families {
        if differs {
            return Some(format!(
                "encode belt: the {name} family does not survive the wire round trip — refusing to emit a lying envelope"
            ));
        }
    }
    // the fold-excluded carry faces (not committed by the root, but a
    // boot that loses them mis-settles the next boundary)
    let carries: [(&str, bool); 4] = [
        ("min_lock_carry", st.min_lock_carry != r.min_lock_carry),
        ("drawn_carry", st.drawn_carry != r.drawn_carry),
        ("seal_carry", st.seal_carry != r.seal_carry),
        ("dispute_carry", st.dispute_carry != r.dispute_carry),
    ];
    for (name, differs) in carries {
        if differs {
            return Some(format!(
                "encode belt: the {name} carry does not survive the wire round trip — refusing to emit a lying envelope"
            ));
        }
    }
    Some(
        "encode belt: the wire round trip differs from the source state in an unnamed family — refusing to emit a lying envelope".into(),
    )
}

/// A decoded, fully verified snapshot: height, the root it is anchored by,
/// the reconstructed state, the still-carriable verified-claim records the
/// envelope carried for the boot face (empty at every pre-claim height; NOT
/// consensus state — the caller seeds its node-local table), digest-keyed
/// (the digest IS the table key a REF entry names), the checkpoint's
/// pre-checkpoint spine anchors (empty below the batch pin horizon; the
/// caller pins them into its snapshot anchor so the K-walk answers below
/// the checkpoint like a full-history node's), and the tail-votes window
/// carrier (empty below the pin horizon; the post-pin boot's self-contained
/// alive-window evidence, NOT consensus state).
#[derive(Debug)]
pub struct DecodedSnapshot {
    pub height: u64,
    pub state_root: [u8; 32],
    pub state: StateV03,
    pub claim_table: Vec<([u8; 32], VouchClaimRecordV03)>,
    /// Heights are IMPLIED by position: index i is height C−1−i (descending,
    /// fail-closed decoded). The installer maps them onto its pinned anchor
    /// facts.
    pub pre_anchor_hashes: Vec<[u8; 32]>,
    /// `(height, ok-voter addresses)` ascending — the tail-window evidence
    /// `seal_vote_alive_window` reads for the pre-checkpoint heights its
    /// body cache does not hold. Empty below the pin horizon.
    pub tail_votes: Vec<(u64, Vec<[u8; 33]>)>,
}

/// Encode the state at a checkpoint height into an envelope. Fails closed
/// for non-checkpoint heights (no header root could anchor them). The
/// node-local claim table rides the payload (presence-gated: empty at every
/// height while the records are empty, byte-identical to the pre-claim
/// format) so a checkpoint-booted node can resolve REF entries naming
/// pre-boot first sightings, and `pre_anchor_hashes` rides the same way
/// (DESCENDING height, C−1 first — the caller derives them from its held
/// rows; empty below the batch pin horizon) so the K-step walk answers
/// below the checkpoint. `tail_votes` rides the same presence-gated way:
/// the boot face's self-contained alive-window evidence, required once the
/// envelope height enters the pre-pin horizon (`height > pin - K`).
pub fn encode_snapshot(
    height: u64,
    st: &StateV03,
    claim_table: &tnet_core::v03::VouchClaimTableV03,
    pre_anchor_hashes: &[[u8; 32]],
) -> Result<Vec<u8>, String> {
    encode_snapshot_ext(height, st, claim_table, pre_anchor_hashes, &[])
}

/// [`encode_snapshot`] with the explicit tail-votes window carrier. Fails
/// closed on a malformed carrier or a missing/partial window in the hazard
/// band (`height > pin - K`), so a writer can never emit a post-pin
/// envelope a boot decoder would refuse (or a boot node could not use).
pub fn encode_snapshot_ext(
    height: u64,
    st: &StateV03,
    claim_table: &tnet_core::v03::VouchClaimTableV03,
    pre_anchor_hashes: &[[u8; 32]],
    tail_votes: &[(u64, Vec<[u8; 33]>)],
) -> Result<Vec<u8>, String> {
    if height == 0 || !height.is_multiple_of(STATE_ROOT_EVERY) {
        return Err(format!(
            "height {height} is not a checkpoint (want > 0, % {STATE_ROOT_EVERY} == 0)"
        ));
    }
    validate_tail_votes_decoded(tail_votes, height)?;
    tail_votes_pin_gate(tail_votes, height)?;
    // the HEIGHT-AWARE gate (observer ruling 2026-12-20): the envelope
    // commits the root the checkpoint header binds, so it derives through
    // the same face the acceptance/replay chain validates the header with
    let root = state_root_v03_at(st, height);
    let payload = canonical_payload(st, height, claim_table, pre_anchor_hashes, tail_votes)?;
    Ok(assemble_envelope(height, root, &payload))
}

/// Sanity cap for the presence-gated families whose size is bounded by
/// chain activity rather than by a consensus constant. The content of
/// these families is bound by the state root; the cap only stops
/// transport-scale junk from burning boot time and memory — two orders of
/// magnitude above any plausible honest face.
const COMMITTED_FAMILY_MAX_ENTRIES: usize = 1_000_000;

/// The pending-pay map is replaced every block with one block's distinct
/// vote signers (bounded by the seal-vote cap); the cap keeps several
/// times that headroom while still refusing map-sized junk.
const PENDING_PAY_MAX_ENTRIES: usize = 32;

/// Shape + cap validation of a decoded tail-votes carrier: at most K
/// entries (`SEAL_VOTE_ALIVE_WINDOW`), heights nonzero, strictly ascending
/// and never above the envelope height, each address set in strict address
/// byte order (the writer's BTree order — the canonical face) with at most
/// one block's vote cap. Every refused face is one the writer cannot
/// produce.
fn validate_tail_votes_decoded(
    tail: &[(u64, Vec<[u8; 33]>)],
    height: u64,
) -> Result<(), String> {
    if tail.len() > SEAL_VOTE_ALIVE_WINDOW as usize {
        return Err(format!(
            "tail_votes: {} entries exceed the alive-window cap {SEAL_VOTE_ALIVE_WINDOW}",
            tail.len()
        ));
    }
    let mut prev_h: Option<u64> = None;
    for (h, addrs) in tail {
        if *h == 0 {
            return Err("tail_votes entry at height 0".into());
        }
        if *h > height {
            return Err(format!(
                "tail_votes height {h} is above the envelope height {height}"
            ));
        }
        if let Some(p) = prev_h {
            if *h <= p {
                return Err(format!(
                    "tail_votes heights not strictly ascending: {p} then {h}"
                ));
            }
        }
        prev_h = Some(*h);
        if addrs.len() > MAX_SEAL_VOTES_DRAW {
            return Err(format!(
                "tail_votes height {h}: {} addresses exceed the per-block vote cap {MAX_SEAL_VOTES_DRAW}",
                addrs.len()
            ));
        }
        for i in 1..addrs.len() {
            if addrs[i] <= addrs[i - 1] {
                return Err(format!(
                    "tail_votes height {h}: addresses must be strictly ascending (duplicate or out of order at index {i})"
                ));
            }
        }
    }
    Ok(())
}

/// The tail-votes regime/coverage gate (the fail-closed pin face, shared by
/// the encoder and the decoder):
/// - below or at the pin horizon (`height <= pin - K`: the boot replay from
///   this checkpoint never needs pre-checkpoint faces before the draw pin)
///   the carrier MUST be absent — presence-gated byte identity;
/// - inside the hazard band (`height > pin - K`, i.e. 6900+ for pin 7000)
///   the carrier MUST hold the full contiguous window
///   `[height - (K - 1) ..= height]` — an old/pre-extension snapshot (no
///   or short carrier) is refused typed, never silently booted into a
///   missing-face honest halt.
fn tail_votes_pin_gate(
    tail: &[(u64, Vec<[u8; 33]>)],
    height: u64,
) -> Result<(), String> {
    let Some(pin) = VERIFY_DRAW_HEIGHT else {
        if !tail.is_empty() {
            return Err(format!(
                "tail_votes present while the draw pin is unarmed ({} entries)",
                tail.len()
            ));
        }
        return Ok(());
    };
    let horizon_lo = seal_vote_alive_window_lo(pin);
    if height <= horizon_lo {
        if !tail.is_empty() {
            return Err(format!(
                "tail_votes below the alive-window pin horizon (height {height} <= {horizon_lo}): {} entries at a checkpoint whose boot replay never scans pre-checkpoint faces",
                tail.len()
            ));
        }
        return Ok(());
    }
    let want_lo = height
        .saturating_sub(SEAL_VOTE_ALIVE_WINDOW.saturating_sub(1))
        .max(1);
    let want_len = (height - want_lo + 1) as usize;
    let complete = tail.len() == want_len
        && tail.first().map(|e| e.0) == Some(want_lo)
        && tail.last().map(|e| e.0) == Some(height)
        && tail.windows(2).all(|w| w[1].0 == w[0].0 + 1);
    if !complete {
        return Err(format!(
            "tail_votes missing or partial at height {height}: the post-pin boot requires the contiguous alive window [{want_lo}..={height}] ({want_len} entries, got {}) — an older/pre-extension snapshot cannot boot past the draw pin; upgrade the serving node or re-sync",
            tail.len()
        ));
    }
    Ok(())
}

/// Parse the wire tail-votes carrier (strict 33B hex faces) into decoded
/// heights/addresses and run the shape/cap validation. The pin/coverage
/// gate runs separately (decode applies it after the root check so every
/// pre-existing error precedence is preserved).
fn tail_votes_of_wire(
    raw: Vec<(u64, Vec<String>)>,
    height: u64,
) -> Result<Vec<(u64, Vec<[u8; 33]>)>, String> {
    if raw.len() > SEAL_VOTE_ALIVE_WINDOW as usize {
        return Err(format!(
            "tail_votes: {} entries exceed the alive-window cap {SEAL_VOTE_ALIVE_WINDOW}",
            raw.len()
        ));
    }
    let mut out: Vec<(u64, Vec<[u8; 33]>)> = Vec::with_capacity(raw.len());
    for (h, addrs) in raw {
        let mut decoded: Vec<[u8; 33]> = Vec::with_capacity(addrs.len());
        for a in addrs {
            decoded.push(addr_of_hex(&a).map_err(|e| format!("tail_votes height {h}: {e}"))?);
        }
        out.push((h, decoded));
    }
    validate_tail_votes_decoded(&out, height)?;
    Ok(out)
}

/// Decode-side validation of the presence-gated families: length caps,
/// regime pins and cross-face consistency, run after the canonical
/// re-encode check and before any map is built. Well-formed payloads —
/// anything the write face can produce — pass unchanged; every refused
/// face is one the writer cannot produce.
///
/// The COMMITTED families (htlc, slashed_vote, suspended_until, strikes,
/// blacklist, miss_log, trigger_count) are bound by the state root, so
/// here they only get the length cap.
///
/// The FOLD-EXCLUDED carries (min_lock_carry, pending_verifier_pay,
/// drawn_carry, seal_carry, dispute_carry) sit outside the state root by
/// design (the root must stay template-predictable), so the root check
/// cannot bind them. Decode enforces instead every invariant the write
/// face provably holds: the pins (a carry is empty below the regime that
/// writes it), the writer bounds (committee cap, post-draw vote cap, one
/// block's distinct signers, ladder rungs only), and the cross-face
/// bindings (the admitted slice is the checkpoint block's own and signed
/// by the carried roster; the dispute round names the checkpoint's
/// parent).
///
/// RESIDUAL BOUNDARY, accepted and documented: a fully self-consistent
/// forgery — pins respected, bounds respected, roster/vote bindings
/// coherent — still passes, because the fold-excluded family is anchored
/// by the envelope's transport trust (the same honest-peer boundary the
/// module doc states for the whole envelope), not by the state root. A
/// stripped or forged carry surfaces downstream as a settlement
/// divergence the replay refuses at the next block boundary, never as a
/// silently miscounted boot state.
fn validate_carry_shapes(w: &StateWire, height: u64) -> Result<(), String> {
    let cap = |name: &str, n: usize, max: usize| -> Result<(), String> {
        if n > max {
            return Err(format!("{name}: {n} entries exceed the sanity cap {max}"));
        }
        Ok(())
    };
    cap("htlc", w.htlc.len(), COMMITTED_FAMILY_MAX_ENTRIES)?;
    cap(
        "slashed_vote",
        w.slashed_vote.len(),
        COMMITTED_FAMILY_MAX_ENTRIES,
    )?;
    cap(
        "suspended_until",
        w.suspended_until.len(),
        COMMITTED_FAMILY_MAX_ENTRIES,
    )?;
    cap("strikes", w.strikes.len(), COMMITTED_FAMILY_MAX_ENTRIES)?;
    cap("blacklist", w.blacklist.len(), COMMITTED_FAMILY_MAX_ENTRIES)?;
    cap("miss_log", w.miss_log.len(), COMMITTED_FAMILY_MAX_ENTRIES)?;
    cap(
        "trigger_count",
        w.trigger_count.len(),
        COMMITTED_FAMILY_MAX_ENTRIES,
    )?;
    cap(
        "pending_verifier_pay",
        w.pending_verifier_pay.len(),
        PENDING_PAY_MAX_ENTRIES,
    )?;
    cap("drawn_carry", w.drawn_carry.len(), VERIFY_COMMITTEE_N_MAX)?;
    cap("seal_carry", w.seal_carry.len(), MAX_SEAL_VOTES_DRAW)?;
    // regime pins: a carry is empty below the regime that writes it (the
    // write face clears them wholesale there)
    if !verify_draw_active_at(height) {
        if !w.drawn_carry.is_empty() {
            return Err(format!(
                "drawn_carry below the draw pin: {} roster entries at a height the draw regime never governed",
                w.drawn_carry.len()
            ));
        }
        if !w.seal_carry.is_empty() {
            return Err(format!(
                "seal_carry below the draw pin: {} carried votes at a height the draw regime never governed",
                w.seal_carry.len()
            ));
        }
    }
    if !min_lock_ladder_active_at(height) && !is_default_carry_str(&w.min_lock_carry) {
        return Err(format!(
            "min_lock_carry below the ladder pin: {} at a height the ladder never governed",
            w.min_lock_carry
        ));
    }
    if !verify_dispute_active_at(height) && w.dispute_carry.is_some() {
        return Err(
            "dispute_carry below the dispute pin: a round at a height the dispute regime never governed"
                .into(),
        );
    }
    // admitted votes without a roster are unwritable (the transition
    // writes and clears the carry pair together)
    if !w.seal_carry.is_empty() && w.drawn_carry.is_empty() {
        return Err(
            "seal_carry with an empty drawn_carry: the admitted slice is the roster's own, a face the transition cannot write"
                .into(),
        );
    }
    // the vote carry binds to THIS envelope: the checkpoint block's own
    // slice, signed by the carried roster
    let mut roster = std::collections::HashSet::new();
    for a in &w.drawn_carry {
        roster.insert(addr_of_hex(a)?);
    }
    for (i, v) in w.seal_carry.iter().enumerate() {
        if v.height != height {
            return Err(format!(
                "seal_carry[{i}]: vote height {} != envelope height {height} (the carry is the checkpoint block's admitted slice)",
                v.height
            ));
        }
        if v.extras.len() > SERVICE_VOUCH_MAX_EXTRAS {
            return Err(format!(
                "seal_carry[{i}]: {} extras exceed the shipped forward cap {SERVICE_VOUCH_MAX_EXTRAS}",
                v.extras.len()
            ));
        }
        let signer =
            addr_bytes_of_pk(&hex_decode_fixed(&v.pk, 2592, "seal vote pk (ML-DSA-87)")?);
        if !roster.contains(&signer) {
            return Err(format!(
                "seal_carry[{i}]: signer {} is not in the carried drawn_carry roster",
                hex_encode(&signer)
            ));
        }
    }
    if let Some(d) = &w.dispute_carry {
        if d.standing_drawn.len() > VERIFY_COMMITTEE_N_MAX {
            return Err(format!(
                "dispute_carry.standing_drawn: {} entries exceed the committee cap {VERIFY_COMMITTEE_N_MAX}",
                d.standing_drawn.len()
            ));
        }
        if d.votes.len() > MAX_SEAL_VOTES_DRAW {
            return Err(format!(
                "dispute_carry.votes: {} entries exceed the post-draw vote cap {MAX_SEAL_VOTES_DRAW}",
                d.votes.len()
            ));
        }
        if d.disputed_height != height.saturating_sub(1) {
            return Err(format!(
                "dispute_carry.disputed_height {} != the checkpoint's parent height {}",
                d.disputed_height,
                height.saturating_sub(1)
            ));
        }
        // the round's votes are the RAW body slice (invalid votes may ride a
        // body uncounted), so no per-vote face is asserted here — only the
        // slice cap above
    }
    // the ladder carry: only rungs the step face can write (the static
    // floor is the skipped default face, so a wire-present value is a rung)
    if !w.min_lock_carry.is_empty() {
        let value: u128 = w.min_lock_carry.parse().map_err(|_| {
            format!(
                "min_lock_carry: {} is not a decimal u128",
                w.min_lock_carry
            )
        })?;
        let is_rung = (0u32..=MIN_LOCK_STEP_MAX).any(|s| VERIFIER_MIN_LOCK_BASE << s == value);
        if !is_rung {
            return Err(format!(
                "min_lock_carry: {value} is not a ladder rung (BASE << 0..={MIN_LOCK_STEP_MAX})"
            ));
        }
    }
    // the tail-votes carrier last: strict hex faces + shape/caps + the
    // regime/coverage pin gate (keeps every pre-existing carry error
    // precedence intact; decode re-applies the coverage gate after the root
    // re-verify so a root-mismatched envelope still reports the root first)
    let tail = tail_votes_of_wire(w.tail_votes.clone(), height)?;
    tail_votes_pin_gate(&tail, height)?;
    Ok(())
}

/// Decode + verify an envelope. Checks, in order: shape, magic, checksum,
/// height rule, strict payload parse, canonical re-encode equality,
/// carry shape/pin/consistency validation, `state_root_v03_at(state,
/// height) == root`, and — when supplied — `root == expected_root` (the
/// replica pins this to the checkpoint header value).
pub fn decode_snapshot(
    bytes: &[u8],
    expected_root: Option<&[u8; 32]>,
) -> Result<DecodedSnapshot, String> {
    if bytes.len() < 54 + 32 {
        return Err(format!("envelope too short: {} bytes", bytes.len()));
    }
    if bytes[..6] != SNAPSHOT_MAGIC {
        return Err("bad magic (not a v1 snapshot envelope)".into());
    }
    let body = &bytes[..bytes.len() - 32];
    let mut h = Sha256::new();
    h.update(body);
    let got = h.finalize();
    if got.as_slice() != &bytes[bytes.len() - 32..] {
        return Err("checksum mismatch (envelope corrupted or truncated)".into());
    }
    let height = u64::from_le_bytes(bytes[6..14].try_into().expect("height 8B"));
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[14..46]);
    let plen_u64 = u64::from_le_bytes(bytes[46..54].try_into().expect("plen 8B"));
    // the declared length is attacker-controlled wire: every arithmetic
    // step is checked and every failure is a typed error, so no build
    // profile can overflow-panic or slice out of bounds here
    let plen = usize::try_from(plen_u64).map_err(|_| {
        format!("payload length {plen_u64} does not fit this platform's address space")
    })?;
    let envelope_len = 54usize
        .checked_add(plen)
        .and_then(|body| body.checked_add(32))
        .ok_or_else(|| format!("payload length overflow: declared {plen}"))?;
    if bytes.len() != envelope_len {
        return Err(format!(
            "payload length mismatch: declared {plen}, envelope holds {}",
            bytes.len() - 54 - 32
        ));
    }
    if height == 0 || height % STATE_ROOT_EVERY != 0 {
        return Err(format!(
            "envelope height {height} is not a checkpoint (want > 0, % {STATE_ROOT_EVERY} == 0)"
        ));
    }
    let payload = &bytes[54..54 + plen];
    let wire: StateWire =
        serde_json::from_slice(payload).map_err(|e| format!("payload parse: {e}"))?;
    let re = serde_json::to_vec(&wire).map_err(|e| format!("re-encode: {e}"))?;
    if re.as_slice() != payload {
        return Err("payload is not canonical (re-encode differs)".into());
    }
    // the presence-gated families get their shape/cap/consistency
    // validation before anything is built (see validate_carry_shapes)
    validate_carry_shapes(&wire, height)?;
    // the node-local claim records and the pre-checkpoint spine anchors
    // come off the wire BEFORE it moves into the state reconstruction
    // (they are NOT consensus state — see the fields' contracts); the
    // fail-closed faces re-check every record's arithmetic against THIS
    // envelope's height
    let claim_table = claim_records_of_wire(wire.claim_table.clone(), height)?;
    let pre_anchor_hashes =
        pre_anchor_hashes_of_wire(wire.pre_anchor_hashes.clone(), height)?;
    // the tail-votes carrier comes off the wire before the state
    // reconstruction (NOT consensus state — the boot node's self-contained
    // alive-window evidence); shape/caps were already checked above
    let tail_votes = tail_votes_of_wire(wire.tail_votes.clone(), height)?;
    let state = wire_to_state(wire)?;
    // the HEIGHT-AWARE gate (observer ruling 2026-12-20): verify against
    // the envelope's OWN height — the same face encode_snapshot committed
    let actual = state_root_v03_at(&state, height);
    if actual != root {
        return Err(format!(
            "state root mismatch: envelope says {}, state hashes to {}",
            hex_encode(&root),
            hex_encode(&actual)
        ));
    }
    if let Some(want) = expected_root {
        if *want != root {
            return Err(format!(
                "root is not the pinned header root: want {}, got {}",
                hex_encode(want),
                hex_encode(&root)
            ));
        }
    }
    // the fail-closed coverage gate (post-pin snapshots must carry the full
    // alive window; old/pre-extension snapshots are refused typed here)
    tail_votes_pin_gate(&tail_votes, height)?;
    Ok(DecodedSnapshot {
        height,
        state_root: root,
        state,
        claim_table,
        pre_anchor_hashes,
        tail_votes,
    })
}

// ---------------- transport chunking ----------------
//
// The envelope FORMAT is untouched: chunking slices the encoded envelope
// bytes for transport only. A reassembled transfer is byte-identical to the
// single-shot envelope (pinned below), and the install path is the existing
// VSNAP1 decode + install with every check unchanged. No caps live here —
// this module stays pure; the caller passes the user-approved chunk size
// (limits::SNAPSHOT_CHUNK_MAX_BYTES) and the RPC verbs enforce the size /
// count / quota caps.

/// Slice an encoded envelope into consecutive `chunk_size`-byte pieces
/// (last piece short) plus the per-chunk sha256 manifest in index order.
/// Pure: no cap checks (count/size are the verbs' job); degenerate inputs
/// are typed errors.
///
/// The split face: (chunks, per-chunk sha256 ids).
pub type ChunkedEnvelope = (Vec<Vec<u8>>, Vec<[u8; 32]>);

pub fn chunk_envelope(
    env: &[u8],
    chunk_size: usize,
) -> Result<ChunkedEnvelope, String> {
    if chunk_size == 0 {
        return Err("chunk size 0".into());
    }
    if env.is_empty() {
        return Err("empty envelope".into());
    }
    let mut chunks = Vec::new();
    let mut manifest = Vec::new();
    for piece in env.chunks(chunk_size) {
        manifest.push(Sha256::digest(piece).into());
        chunks.push(piece.to_vec());
    }
    Ok((chunks, manifest))
}

/// The transfer anchor: `sha256(manifest ‖ root ‖ height)` — manifest is the
/// concatenation of the per-chunk 32B digests in index order, root the raw
/// 32B state root the envelope is pinned to, height little-endian u64 (the
/// envelope's own integer convention). The layout is wire: pinned by a
/// hand-built-preimage test below; moving it is a format change.
pub fn chunk_root(manifest: &[[u8; 32]], root: &[u8; 32], height: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    for m in manifest {
        h.update(m);
    }
    h.update(root);
    h.update(height.to_le_bytes());
    h.finalize().into()
}

// ---------------- tests ----------------

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = tag;
        a
    }

    fn pk(tag: u8) -> Vec<u8> {
        vec![tag; 2592]
    }

    /// True iff a checkpoint at `height` sits inside the alive-window
    /// hazard band and therefore MUST carry the full tail-votes window.
    fn tail_required(height: u64) -> bool {
        VERIFY_DRAW_HEIGHT
            .is_some_and(|pin| height > seal_vote_alive_window_lo(pin))
    }

    /// Full contiguous tail-window fixture for a checkpoint height in the
    /// hazard band: empty address sets are honest (a height whose block
    /// carried no ok vote contributes nobody); the coverage gate requires
    /// the contiguous heights to be present.
    fn tail_fixture(height: u64) -> Vec<(u64, Vec<[u8; 33]>)> {
        let lo = height
            .saturating_sub(tnet_core::v03::SEAL_VOTE_ALIVE_WINDOW - 1)
            .max(1);
        (lo..=height).map(|h| (h, Vec::new())).collect()
    }

    fn tail_wire_fixture(height: u64) -> Vec<(u64, Vec<String>)> {
        tail_fixture(height)
            .into_iter()
            .map(|(h, a)| (h, a.iter().map(|x| hex_encode(x)).collect()))
            .collect()
    }

    /// A state touching every component, stored order deliberately not the
    /// sorted order (state_root sorts a copy; the wire preserves storage).
    fn rich_state() -> StateV03 {
        let mut st = StateV03::default();
        st.balances.insert(addr(1), 111);
        st.balances.insert(addr(2), 222);
        st.locked.insert(addr(1), 33);
        st.unlocking.push((addr(2), 44, 900));
        st.unlocking.push((addr(1), 10, 800));
        st.pool = 55;
        st.burned = 6;
        st.nonces.insert(addr(1), 3);
        st.escrow.insert(addr(1), vec![(100, 700), (101, 800)]);
        st.escrow.insert(addr(2), vec![(102, 900)]);
        st.escrow_claimed = 7;
        st.escrow_burned = 8;
        st.coinbase_miner_total = 9;
        st.coinbase_stake_total = 10;
        st.pubkeys.insert(addr(1), pk(0xaa));
        st.sealed_ranges.insert(
            addr(1),
            vec![SealedRange {
                first: 1,
                last: 4,
                block_root: [9u8; 32],
                count: 4,
                sig: vec![7u8; 4627],
                pk: Some(pk(0xbb)),
            }],
        );
        st.sealed_ranges.insert(
            addr(2),
            vec![SealedRange {
                first: 5,
                last: 9,
                block_root: [8u8; 32],
                count: 5,
                sig: vec![6u8; 4627],
                pk: None,
            }],
        );
        st.slashed.insert(addr(2), (12, 100));
        st.slashed_double_seal.insert(addr(3), (50, 12345));
        // governance components: flipped params (NOT the genesis
        // values, so a default-shaped payload cannot pass for this state),
        // one open proposal with two voters, one locked_since entry.
        st.gov_params.vouch_slash_bps = 2500;
        st.gov_params.challenger_share_bps = 4999;
        let mut voters = std::collections::BTreeMap::new();
        voters.insert(addr(4), true);
        voters.insert(addr(5), false);
        st.proposals.insert(
            [0xABu8; 32],
            tnet_core::gov::GovProposal {
                param_id: 1,
                new_value: 5000,
                proposed_at: 4_000,
                deposit_from: addr(6),
                voters,
            },
        );
        st.locked_since.insert(addr(1), 3_950);
        // one scheduled timelock entry
        st.scheduled.insert((4_030, 1), 5000);
        // one vouch-equivocation confiscation
        st.slashed_vouch.insert((addr(3), 300), 777);
        st
    }

    #[test]
    fn roundtrip_preserves_every_field() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        let dec = decode_snapshot(&enc, None).expect("decode");
        assert_eq!(dec.height, 50);
        assert_eq!(dec.state_root, state_root_v03_at(&st, 50));
        assert_eq!(dec.state, st, "all 22 fields must survive the roundtrip");
        // deterministic: a second encode is byte-identical
        assert_eq!(encode_snapshot(50, &st, &Default::default(), &[]).expect("encode 2"), enc);
    }

    /// The presence-gate byte guard: a state carrying NONE of the
    /// extension families encodes to the LEGACY payload — none of the new
    /// keys appears in the canonical bytes, so a pre-extension reader
    /// accepts the envelope unchanged (and an old payload decodes here
    /// with every new family defaulted).
    #[test]
    fn extension_families_absent_keep_the_legacy_bytes() {
        let st = rich_state();
        let payload = canonical_payload(&st, 50, &Default::default(), &[], &[]).expect("payload");
        let text = String::from_utf8(payload).expect("json");
        for key in [
            "\"htlc\"",
            "\"htlc_created\"",
            "\"htlc_claimed\"",
            "\"htlc_refunded\"",
            "\"slashed_vote\"",
            "\"suspended_until\"",
            "\"strikes\"",
            "\"blacklist\"",
            "\"miss_log\"",
            "\"trigger_count\"",
            "\"min_lock_carry\"",
            "\"pending_verifier_pay\"",
            "\"drawn_carry\"",
            "\"seal_carry\"",
            "\"dispute_carry\"",
            "\"duty_log_served\"",
            "\"tail_votes\"",
            "\"duty_log_relief\"",
        ] {
            assert!(
                !text.contains(key),
                "presence gate leaked {key} into a legacy-shaped payload"
            );
        }
        // and the envelope still decodes on the extension reader
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        decode_snapshot(&enc, None).expect("decode");
    }

    /// D (the arming-batch hard gate): a checkpoint whose state carries
    /// NON-EMPTY committed root-leaf maps beyond the wire's families —
    /// the HTLC map with its conservation counter, slashed_vote, the four
    /// status maps and the fifth leaf — encodes and decodes back to the
    /// SAME state, so the root re-verify passes on reproduced leaves.
    /// RED today: the wire silently drops every one of these maps, the
    /// decoded state hashes elsewhere, and the envelope dies at its own
    /// root check.
    #[test]
    fn non_empty_root_leaf_maps_round_trip_through_the_snapshot() {
        let mut st = rich_state();
        st.htlc.insert(
            [0xC7u8; 32],
            tnet_core::state_v03::HtlcEntry {
                from: addr(1),
                to: addr(2),
                amount: 500,
                timeout: 900,
                created_h: 40,
            },
        );
        st.htlc_created = 500;
        st.slashed_vote.insert((addr(4), [0xD1u8; 32]), 250);
        st.suspended_until.insert(addr(2), 1_000);
        st.strikes.insert(addr(2), 1);
        st.blacklist.insert(addr(5));
        st.miss_log.insert(addr(1), vec![990, 992]);
        st.trigger_count.insert(addr(1), 3);
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        let dec = decode_snapshot(&enc, None)
            .expect("the envelope decodes: the wire carries every committed leaf");
        assert_eq!(dec.state, st, "leaf-for-leaf equality after the round trip");
    }

    /// D (the carry half): the fold-EXCLUDED carry faces — the min-lock
    /// floor, the drawn roster, the admitted vote slice, the pending
    /// verifier-pay weights and the deferred dispute round — are NOT
    /// committed by the root but MUST survive a checkpoint boot verbatim
    /// (a boot node that loses them mis-settles the next boundary: the
    /// reboot-continuity face). RED today: the wire drops every carry,
    /// the root still re-verifies (they fold nowhere), and the decoded
    /// state quietly differs from the encoded one.
    #[test]
    fn non_empty_carries_round_trip_through_the_snapshot() {
        // draw-era face: the fold-excluded carries are written only at or
        // above their pins, and decode enforces the writer invariants
        // (roster-bound vote at the envelope height, parent-named dispute
        // round, ladder rungs), so the fixture encodes at a draw-era
        // checkpoint with the carried vote bound to its roster
        let mut st = rich_state();
        st.min_lock_carry = tnet_core::v03::MinLockCarry {
            value: 512_000_000_000,
        };
        st.drawn_carry.insert(addr(1));
        st.drawn_carry.insert(addr(2));
        st.drawn_carry
            .insert(tnet_core::v03::addr_bytes_of_pk(&pk(7)));
        st.seal_carry = vec![tnet_core::v03::SealVoteV03 {
            pk: vec![7u8; 2592],
            seed: [0x11u8; 32],
            nonce: 4242,
            height: 7000,
            miner: addr(1),
            ok: true,
            toks: [7, 100, 200, 151_935],
            logits_digest: [0x22u8; 32],
            pow_digest: [0x33u8; 32],
            prompt_sha: [0x44u8; 32],
            extras: vec![],
            duration_ms: 61_000,
            sig: vec![9u8; 4627],
        }];
        st.pending_verifier_pay.insert(addr(3), 4);
        st.dispute_carry = Some(tnet_core::state_v03::DisputeCarry {
            prev_hash: [0x55u8; 32],
            disputed_height: 6999,
            standing_drawn: {
                let mut s = std::collections::BTreeSet::new();
                s.insert(addr(1));
                s
            },
            votes: vec![],
            min_lock: 16_000_000_000,
        });
        let fixture = tail_fixture(7000);
        let enc = encode_snapshot_ext(7000, &st, &Default::default(), &[], &fixture)
            .expect("encode");
        let dec = decode_snapshot(&enc, None).expect("decode (the carries fold nowhere)");
        assert_eq!(dec.state, st, "the carries survive the boot verbatim");
        assert_eq!(dec.tail_votes, fixture, "the tail window rides the boot face");
    }

    /// The governance state rides the envelope and the decoded
    /// proposals re-commit under the ids they were stored with.
    /// S-RT (ATTENDANCE-SIGNAL-DESIGN v3.1 §6): the verify-committee
    /// attendance face round-trips through the envelope — called/voted
    /// sets survive encode→decode bit-identically (the presence-gated
    /// duty_log_verify side map), and the re-encode equality check holds
    /// with the verify rows present. None and Some(empty) fold to the
    /// same bytes — the non-folding consumers (snapshot encode/decode,
    /// rider, auditor) name the distinction explicitly.
    #[test]
    fn verify_attendance_round_trip_through_the_snapshot() {
        let mut st = rich_state();
        let vf = VerifyAttendance {
            called: {
                let mut s = std::collections::BTreeSet::new();
                s.insert(addr(1));
                s.insert(addr(7));
                s
            },
            voted: {
                let mut s = std::collections::BTreeSet::new();
                s.insert(addr(1));
                s
            },
        };
        st.duty_log.insert(
            7000,
            DutyBlock {
                drawn: Default::default(),
                vouched: Default::default(),
                served: Default::default(),
                relief: Default::default(),
                verify: Some(vf.clone()),
            },
        );
        // Post-pin checkpoints sit in the alive-window hazard band and must
        // carry the full contiguous tail-votes window: ride the same
        // fixture face the carrier tests use (empty address sets are
        // honest — no ok votes). Heights rebased 6000→7000/6050→7050 with
        // the shipped draw pin (the tail-vote horizon checks the window
        // against the pin, so a pre-pin checkpoint carrying tail votes
        // refuses fail-closed).
        let enc = encode_snapshot_ext(7050, &st, &Default::default(), &[], &tail_fixture(7050))
            .expect("encode");
        let dec = decode_snapshot(&enc, None)
            .expect("the envelope decodes with the verify side map");
        assert_eq!(
            dec.state.duty_log[&7000], st.duty_log[&7000],
            "the verify face survives the envelope bit-identically"
        );
        assert_eq!(dec.state, st, "leaf-for-leaf equality with the verify face");
        // the subset rule: voted ⊆ called always (admission is a
        // draw-filtered face); called ⊄ duty.drawn by design — no
        // vouched⊆drawn-style cross check is applied to the verify map.
        for (h, d) in &st.duty_log {
            if let Some(vf) = &d.verify {
                assert!(
                    vf.voted.is_subset(&vf.called),
                    "height {h}: voted subset of called"
                );
            }
        }
    }

    #[test]
    fn gov_state_roundtrips_exactly() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        let dec = decode_snapshot(&enc, None).expect("decode");
        let prop = dec.state.proposals.get(&[0xABu8; 32]).expect("proposal id");
        assert_eq!(prop.param_id, 1);
        assert_eq!(prop.new_value, 5000);
        assert_eq!(prop.deposit_from, addr(6));
        assert_eq!(prop.voters.len(), 2);
        assert_eq!(prop.voters.get(&addr(4)), Some(&true));
        assert_eq!(dec.state.locked_since.get(&addr(1)), Some(&3_950));
        assert_eq!(dec.state.gov_params.vouch_slash_bps, 2500);
        assert_eq!(dec.state.scheduled.get(&(4_030, 1)), Some(&5000));
        assert_eq!(dec.state.slashed_vouch.get(&(addr(3), 300)), Some(&777));
        // and the commitment recomputed from the DECODED proposal equals the
        // one computed pre-encode (the wire preserves the commitment input)
        let orig = st.proposals.get(&[0xABu8; 32]).unwrap();
        assert_eq!(
            tnet_core::gov::gov_proposal_commitment(prop),
            tnet_core::gov::gov_proposal_commitment(orig)
        );
    }

    /// The stake gate's duty faces ride the envelope: entries inserted out
    /// of key order still encode deterministically (BTree iteration order
    /// is the encode order), the decoded duty_log equals the original, and
    /// the state root re-verifies against the pinned checkpoint root
    /// (height 250 — the first gated checkpoint face).
    #[test]
    fn duty_log_roundtrips_exactly() {
        let mut st = rich_state();
        // two gated blocks, inserted out of key order on purpose; drawn
        // without vouched is a signer who missed duty; vouched ⊆ drawn is
        // the write-face invariant (settle_stake_share filters carried
        // signers to the drawn roster).
        let mut missed = DutyBlock::default();
        missed.drawn.insert(addr(1));
        missed.drawn.insert(addr(3));
        st.duty_log.insert(251, missed);
        let mut hit = DutyBlock::default();
        hit.drawn.insert(addr(1));
        hit.drawn.insert(addr(2));
        hit.vouched.insert(addr(2));
        // G3-B: relief is not roster-bound (a culled leg may sit outside
        // the drawn set) and rides its own presence-gated side map.
        hit.relief.insert(addr(7));
        st.duty_log.insert(250, hit);
        let enc = encode_snapshot(250, &st, &Default::default(), &[]).expect("encode");
        let dec = decode_snapshot(&enc, Some(&state_root_v03_at(&st, 250))).expect("decode");
        assert_eq!(dec.height, 250);
        assert_eq!(dec.state_root, state_root_v03_at(&st, 250), "root re-verifies");
        assert_eq!(dec.state.duty_log, st.duty_log, "duty_log equality");
        assert_eq!(dec.state, st, "full state equality incl. duty_log");
        // deterministic: a second encode is byte-identical
        assert_eq!(encode_snapshot(250, &st, &Default::default(), &[]).expect("encode 2"), enc);
    }

    /// Byte-identity pin against the pre-duty format: a state with an empty
    /// duty_log encodes the EXACT pre-duty payload (golden literal, the
    /// field set ends at `slashed_vouch`), an envelope with the empty
    /// `duty_log` key sneaked in is non-canonical (the re-encode skips the
    /// empty key), and the pre-duty payload still decodes under the
    /// extended wire — a missing key is the empty face, anchored by the
    /// state-root re-verify.
    #[test]
    fn empty_duty_log_keeps_the_pre_duty_bytes() {
        // minimal state; the default gov_params are the genesis pack
        // (1000, 1000, 0)
        let mut st = StateV03::default();
        st.balances.insert(addr(1), 1);
        let pre_duty_payload = format!(
            r#"{{"balances":[["{a1}",1]],"locked":[],"unlocking":[],"pool":0,"burned":0,"nonces":[],"escrow":[],"escrow_claimed":0,"escrow_burned":0,"coinbase_miner_total":0,"coinbase_stake_total":0,"pubkeys":[],"sealed_ranges":[],"slashed":[],"slashed_double_seal":[],"fee_pool":0,"fee_burned_total":0,"gov_params":[1000,1000,0],"proposals":[],"locked_since":[],"scheduled":[],"slashed_vouch":[]}}"#,
            a1 = hex_encode(&addr(1))
        );
        let payload = canonical_payload(&st, 50, &Default::default(), &[], &[]).expect("payload");
        assert_eq!(
            std::str::from_utf8(&payload).expect("utf8"),
            pre_duty_payload,
            "empty duty_log encodes byte-identical to the pre-duty format"
        );
        // the full envelope round-trips with the pinned root
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        let dec = decode_snapshot(&enc, Some(&state_root_v03_at(&st, 50))).expect("decode");
        assert_eq!(
            dec.state, st,
            "pre-duty payload decodes under the extended wire"
        );
        // the empty key itself is non-canonical: the re-encode skips it and
        // the byte-equality check refuses the payload
        let patched = format!(
            "{},\"duty_log\":[]}}",
            &pre_duty_payload[..pre_duty_payload.len() - 1]
        );
        let raw = assemble_envelope(50, state_root_v03_at(&st, 50), patched.as_bytes());
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(
            err.contains("canonical"),
            "empty duty_log key must be non-canonical: {err}"
        );
    }

    /// The duty_log decode face is fail-closed: a duplicate height would
    /// silently overwrite a block's duty face, a height-0 entry names a
    /// block that cannot exist, and a vouched-only address names a duty
    /// face consensus can never produce.
    #[test]
    fn duty_log_decode_fails_closed_on_impossible_faces() {
        let mut st = rich_state();
        let mut duty = DutyBlock::default();
        duty.drawn.insert(addr(1));
        st.duty_log.insert(250, duty);
        let root = state_root_v03(&st);
        // duplicate height
        let mut wire = state_to_wire(&st, 50, &Default::default(), &[], &[]);
        let dup = wire.duty_log[0].clone();
        wire.duty_log.push(dup);
        let raw = assemble_envelope(250, root, &serde_json::to_vec(&wire).expect("wire"));
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("duplicate height"), "got: {err}");
        // height 0
        let mut wire = state_to_wire(&st, 50, &Default::default(), &[], &[]);
        wire.duty_log.push((0, vec![hex_encode(&addr(4))], vec![]));
        let raw = assemble_envelope(250, root, &serde_json::to_vec(&wire).expect("wire"));
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("height 0"), "got: {err}");
        // vouched but never drawn
        let mut wire = state_to_wire(&st, 50, &Default::default(), &[], &[]);
        wire.duty_log[0].2.push(hex_encode(&addr(9)));
        let raw = assemble_envelope(250, root, &serde_json::to_vec(&wire).expect("wire"));
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("vouched"), "got: {err}");
    }

    /// G3-B presence gate + fail-closed relief side map: a state whose duty
    /// entries carry no relief encodes without the `duty_log_relief` key
    /// (byte-identical to the pre-G3-B format); a non-empty relief set rides
    /// the key and round-trips exactly (root re-verified); and a relief
    /// height with no duty entry is refused at decode.
    #[test]
    fn duty_log_relief_is_presence_gated_and_fail_closed() {
        let mut st = rich_state();
        let mut blk = DutyBlock::default();
        blk.drawn.insert(addr(1));
        blk.vouched.insert(addr(1));
        blk.served.insert(addr(2));
        st.duty_log.insert(250, blk);
        // Empty relief -> the side-map key is skipped entirely.
        let payload = canonical_payload(&st, 250, &Default::default(), &[], &[]).expect("payload");
        let text = String::from_utf8(payload).expect("utf8");
        assert!(text.contains("\"duty_log\""), "duty entries are written");
        assert!(
            !text.contains("duty_log_relief"),
            "empty relief must skip the presence-gated key: {text}"
        );
        let enc = encode_snapshot(250, &st, &Default::default(), &[]).expect("encode");
        let dec = decode_snapshot(&enc, Some(&state_root_v03_at(&st, 250))).expect("decode");
        assert_eq!(dec.state, st);
        // Non-empty relief -> the key rides, the decoded state is equal
        // (including the relief-only member) and the root re-verifies.
        let mut with = st.clone();
        with.duty_log.get_mut(&250).unwrap().relief.insert(addr(7));
        let payload2 = canonical_payload(&with, 250, &Default::default(), &[], &[]).expect("payload2");
        let text2 = String::from_utf8(payload2).expect("utf8");
        assert!(text2.contains("duty_log_relief"), "non-empty relief rides the key");
        let enc2 = encode_snapshot(250, &with, &Default::default(), &[]).expect("encode2");
        let dec2 = decode_snapshot(&enc2, Some(&state_root_v03_at(&with, 250))).expect("decode2");
        assert_eq!(dec2.state.duty_log[&250].relief.len(), 1);
        assert!(dec2.state.duty_log[&250].relief.contains(&addr(7)));
        assert_eq!(dec2.state, with);
        assert_eq!(encode_snapshot(250, &with, &Default::default(), &[]).expect("encode2b"), enc2);
        // Fail-closed: a relief height with no duty entry is refused.
        let root = state_root_v03_at(&st, 250);
        let mut wire = state_to_wire(&with, 250, &Default::default(), &[], &[]);
        wire.duty_log_relief.push((999, vec![hex_encode(&addr(4))]));
        let raw = assemble_envelope(250, root, &serde_json::to_vec(&wire).expect("wire"));
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("duty_log_relief"), "got: {err}");
        // Fail-closed: a malformed strict-33B address is refused.
        let mut wire = state_to_wire(&with, 250, &Default::default(), &[], &[]);
        wire.duty_log_relief[0].1.push("zz".to_string());
        let raw = assemble_envelope(250, root, &serde_json::to_vec(&wire).expect("wire"));
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("address") || err.contains("hex"), "got: {err}");
    }

    /// A PRE-GOVERNANCE payload (no governance fields) is refused: the wire is
    /// the frozen snapshot format, and an old envelope can never re-verify
    /// under the extended leaf set anyway. Hand-built old-shape JSON, real
    /// envelope wrapper.
    #[test]
    fn pre_gov_payload_is_refused() {
        let old_payload = format!(
            r#"{{"balances":[["{a}",1]],"locked":[],"unlocking":[],"pool":0,"burned":0,"nonces":[],"escrow":[],"escrow_claimed":0,"escrow_burned":0,"coinbase_miner_total":0,"coinbase_stake_total":0,"pubkeys":[],"sealed_ranges":[],"slashed":[],"slashed_double_seal":[],"fee_pool":0,"fee_burned_total":0}}"#,
            a = hex_encode(&addr(1))
        );
        // pre-gov root over the equivalent state (the gov leaves absent)
        let mut old_state = StateV03::default();
        old_state.balances.insert(addr(1), 1);
        let root = state_root_v03(&old_state);
        let mut env = Vec::new();
        env.extend_from_slice(&SNAPSHOT_MAGIC);
        env.extend_from_slice(&50u64.to_le_bytes());
        env.extend_from_slice(&root);
        env.extend_from_slice(&(old_payload.len() as u64).to_le_bytes());
        env.extend_from_slice(old_payload.as_bytes());
        let mut h = Sha256::new();
        h.update(&env);
        env.extend_from_slice(&h.finalize());
        let err = decode_snapshot(&env, Some(&root)).unwrap_err();
        assert!(
            err.contains("gov_params") || err.contains("payload parse"),
            "old payload refused at the wire: {err}"
        );
        // an OLDER-SHAPE payload (proposal carries yes_stake/no_stake) is ALSO
        // refused: ProposalWire drops those fields in the current format and
        // deny_unknown_fields makes any surplus fatal.
        let older_payload = format!(
            r#"{{"balances":[],"locked":[],"unlocking":[],"pool":0,"burned":0,"nonces":[],"escrow":[],"escrow_claimed":0,"escrow_burned":0,"coinbase_miner_total":0,"coinbase_stake_total":0,"pubkeys":[],"sealed_ranges":[],"slashed":[],"slashed_double_seal":[],"fee_pool":0,"fee_burned_total":0,"gov_params":[1000,1000,0],"proposals":[["{}",{{"param_id":0,"new_value":1500,"proposed_at":10,"deposit_from":"{}","yes_stake":1,"no_stake":0,"voters":[]}}]],"locked_since":[],"root_unused":0}}"#,
            "11".repeat(32),
            hex_encode(&addr(2))
        )
        .replace(",\"root_unused\":0", "");
        let mut older_root = [0u8; 32];
        older_root[..8].copy_from_slice(&[1u8; 8]);
        let mut env2 = Vec::new();
        env2.extend_from_slice(&SNAPSHOT_MAGIC);
        env2.extend_from_slice(&50u64.to_le_bytes());
        env2.extend_from_slice(&older_root);
        env2.extend_from_slice(&(older_payload.len() as u64).to_le_bytes());
        env2.extend_from_slice(older_payload.as_bytes());
        let mut h2 = Sha256::new();
        h2.update(&env2);
        env2.extend_from_slice(&h2.finalize());
        let err2 = decode_snapshot(&env2, None).unwrap_err();
        assert!(
            err2.contains("yes_stake") || err2.contains("unknown field") || err2.contains("payload"),
            "older-shape payload refused at the wire: {err2}"
        );
    }

    #[test]
    fn expected_root_pin_is_enforced() {
        let st = rich_state();
        let enc = encode_snapshot(100, &st, &Default::default(), &[]).expect("encode");
        decode_snapshot(&enc, Some(&state_root_v03_at(&st, 100))).expect("pinned ok");
        let mut wrong = state_root_v03_at(&st, 100);
        wrong[0] ^= 0xff;
        let err = decode_snapshot(&enc, Some(&wrong)).unwrap_err();
        assert!(err.contains("pinned header root"), "got: {err}");
    }

    /// The batch claim-table increment: still-carriable records ride the
    /// envelope digest-ascending, dead records (window expired at the
    /// checkpoint) do NOT ride, and the decode hands back exactly the
    /// seeded pairs (digest keyed) for the boot face. The state face is
    /// untouched — the table is node-local, never consensus state.
    #[test]
    fn claim_table_roundtrips_carriable_records_only() {
        let st = rich_state();
        let mut table = tnet_core::v03::VouchClaimTableV03::new();
        // alive at the checkpoint (anchor 249 + K > 250, sighting rode the
        // checkpoint block itself): rides
        let live_digest: [u8; 32] = sha2::Sha256::digest([0xA1u8; 4]).into();
        table.insert(
            live_digest,
            tnet_core::v03::VouchClaimRecordV03 {
                signer: addr(1),
                anchor_hash: [0x11u8; 32],
                anchor_height: 249,
                first_seen_height: 250,
            },
        );
        // dead at the checkpoint (anchor 10 + K <= 250): NOT written
        let dead_digest: [u8; 32] = sha2::Sha256::digest([0xB2u8; 4]).into();
        table.insert(
            dead_digest,
            tnet_core::v03::VouchClaimRecordV03 {
                signer: addr(2),
                anchor_hash: [0x22u8; 32],
                anchor_height: 10,
                first_seen_height: 11,
            },
        );
        let height = 250;
        let enc = encode_snapshot(height, &st, &table, &[]).expect("encode");
        let dec = decode_snapshot(&enc, Some(&state_root_v03_at(&st, height))).expect("decode");
        assert_eq!(dec.claim_table.len(), 1, "only the carriable record rides");
        let (digest, rec) = &dec.claim_table[0];
        assert_eq!(*digest, live_digest);
        assert_eq!(rec.signer, addr(1));
        assert_eq!(rec.anchor_height, 249);
        assert_eq!(rec.first_seen_height, 250);
        // root face untouched by the increment
        assert_eq!(dec.state_root, state_root_v03_at(&st, height));
        // the payload names the key exactly once (canonical JSON, presence-gated)
        let payload = String::from_utf8(enc[54..enc.len() - 32].to_vec()).expect("utf8");
        assert_eq!(payload.matches("claim_table").count(), 1);
        // determinism: the same table encodes byte-identically twice
        let enc2 = encode_snapshot(height, &st, &table, &[]).expect("encode 2");
        assert_eq!(enc, enc2, "canonical claim_table render");
    }

    /// The shipped pre-pin payload is byte-identical to the
    /// pre-pin format: an empty pin list skips the key entirely (the
    /// presence-gate), so every height under the shipped batch gate encodes
    /// the exact historical bytes.
    #[test]
    fn empty_claim_table_keeps_the_pre_claim_bytes() {
        let st = rich_state();
        let with_empty =
            encode_snapshot(50, &st, &Default::default(), &[]).expect("encode with empty table");
        let payload = String::from_utf8(with_empty[54..with_empty.len() - 32].to_vec())
            .expect("utf8");
        assert!(
            !payload.contains("claim_table"),
            "presence gate: an empty table must not name the key"
        );
        assert!(
            !payload.contains("pre_anchor_hashes"),
            "presence gate: an empty pin list must not name the key"
        );
    }

    /// The pre-checkpoint spine anchors ride the envelope DESCENDING
    /// (C−1 first), round-trip exactly, and their decode face is
    /// fail-closed: more than K−1 entries, a list descending past height 1,
    /// and a non-32B hex face are each a typed refusal — none of them can
    /// ever be produced by the write face.
    #[test]
    fn pre_anchor_pins_roundtrip_and_fail_closed() {
        let st = rich_state();
        let height = 250u64;
        // the writer's shape: heights 249..243 (K−1 entries), descending
        let pins: Vec<[u8; 32]> = (1..VOUCH_BATCH_K)
            .map(|i| {
                let mut h = [0u8; 32];
                h[0] = i as u8;
                h
            })
            .collect();
        let enc = encode_snapshot(height, &st, &Default::default(), &pins).expect("encode");
        let payload = String::from_utf8(enc[54..enc.len() - 32].to_vec()).expect("utf8");
        assert_eq!(payload.matches("pre_anchor_hashes").count(), 1);
        let dec = decode_snapshot(&enc, Some(&state_root_v03_at(&st, height))).expect("decode");
        assert_eq!(dec.pre_anchor_hashes, pins, "descending order preserved");
        // determinism
        let enc2 = encode_snapshot(height, &st, &Default::default(), &pins).expect("encode 2");
        assert_eq!(enc, enc2, "canonical pin render");
        // a SHORT list is honest (a writer that holds fewer rows pins fewer
        // facts) and round-trips the same way
        let short = decode_snapshot(
            &encode_snapshot(height, &st, &Default::default(), &pins[..2])
                .expect("short encode"),
            None,
        )
        .expect("short decode");
        assert_eq!(short.pre_anchor_hashes, &pins[..2]);

        let mk = |rows: Vec<String>| {
            let mut wire = state_to_wire(&st, height, &Default::default(), &[], &[]);
            wire.pre_anchor_hashes = rows;
            serde_json::to_vec(&wire).expect("payload")
        };
        // more than K−1 entries: beyond the walk horizon
        let too_many: Vec<String> = (0..VOUCH_BATCH_K)
            .map(|i| hex_encode(&[i as u8; 32]))
            .collect();
        let err = decode_snapshot(
            &assemble_envelope(height, state_root_v03_at(&st, height), &mk(too_many)),
            None,
        )
        .unwrap_err();
        assert!(err.contains("walk horizon"), "got: {err}");
        // descending past height 1: unreachable through decode at a real
        // checkpoint (the horizon cap of K−1 is always smaller than the
        // checkpoint spacing) — the face is pinned directly for the
        // defense-in-depth case (a hypothetical tiny checkpoint)
        let past_one: Vec<String> = (0..7u64).map(|_| hex_encode(&[7u8; 32])).collect();
        let err = pre_anchor_hashes_of_wire(past_one, 4).unwrap_err();
        assert!(err.contains("past height 1"), "got: {err}");
        // malformed hex face
        let err = decode_snapshot(
            &assemble_envelope(
                height,
                state_root_v03_at(&st, height),
                &mk(vec!["zz".repeat(32)]),
            ),
            None,
        )
        .unwrap_err();
        assert!(err.contains("pre_anchor_hashes[0]"), "got: {err}");
        // and the shipped world never writes any of it: the gate-None
        // helper answers false at every height
        for h in [0u64, 1, 49, 50, 2500, u64::MAX] {
            assert!(!tnet_core::v03::vouch_batch_snapshot_pins_needed_from(None, h));
        }
        // the injected seam: pins needed when a batch-active height sits
        // within K−1 blocks after the checkpoint
        assert!(!tnet_core::v03::vouch_batch_snapshot_pins_needed_from(
            Some(300), 250
        ));
        assert!(tnet_core::v03::vouch_batch_snapshot_pins_needed_from(
            Some(257), 250
        ));
        assert!(tnet_core::v03::vouch_batch_snapshot_pins_needed_from(
            Some(250), 250
        ));
    }

    /// The claim-table decode face is fail-closed: a record whose window
    /// already expired at the checkpoint, an anchor after the checkpoint, a
    /// first sighting at or before its anchor, a bad signer ver byte, and a
    /// non-ascending digest order are each a typed refusal — none of them
    /// can ever be produced by the write face.
    #[test]
    fn claim_table_decode_fails_closed_on_impossible_faces() {
        let st = rich_state();
        let height = 250u64;
        let mk = |rows: Vec<(String, String, String, u64, u64)>| {
            let mut wire = state_to_wire(&st, height, &Default::default(), &[], &[]);
            wire.claim_table = rows;
            serde_json::to_vec(&wire).expect("payload")
        };
        let rec_row = |anchor: u64, first_seen: u64, signer: [u8; 33]| {
            (
                hex_encode(&sha2::Sha256::digest([anchor as u8; 4])),
                hex_encode(&signer),
                hex_encode(&[0x33u8; 32]),
                anchor,
                first_seen,
            )
        };
        // expired at the checkpoint
        let err = decode_snapshot(
            &assemble_envelope(height, state_root_v03_at(&st, height), &mk(vec![rec_row(10, 11, addr(1))])),
            Some(&state_root_v03(&st)),
        )
        .unwrap_err();
        assert!(err.contains("expired at the checkpoint"), "got: {err}");
        // anchor after the checkpoint
        let err = decode_snapshot(
            &assemble_envelope(height, state_root_v03_at(&st, height), &mk(vec![rec_row(251, 251, addr(1))])),
            Some(&state_root_v03(&st)),
        )
        .unwrap_err();
        assert!(err.contains("after the checkpoint"), "got: {err}");
        // first sighting at or before the anchor
        let err = decode_snapshot(
            &assemble_envelope(height, state_root_v03_at(&st, height), &mk(vec![rec_row(249, 249, addr(1))])),
            Some(&state_root_v03(&st)),
        )
        .unwrap_err();
        assert!(err.contains("not in (249, 250]"), "got: {err}");
        // bad signer ver byte
        let mut bad_signer = addr(1);
        bad_signer[0] = 0x02;
        let err = decode_snapshot(
            &assemble_envelope(
                height,
                state_root_v03_at(&st, height),
                &mk(vec![rec_row(249, 250, bad_signer)]),
            ),
            Some(&state_root_v03_at(&st, height)),
        )
        .unwrap_err();
        assert!(err.contains("signer ver byte"), "got: {err}");
        // digest order not ascending (two rows, second sorts before first)
        let r1 = rec_row(249, 250, addr(1));
        let mut r2 = rec_row(249, 250, addr(2));
        r2.0 = r1.0.clone(); // equal digest: not strictly ascending
        let err = decode_snapshot(
            &assemble_envelope(height, state_root_v03_at(&st, height), &mk(vec![r1, r2])),
            Some(&state_root_v03_at(&st, height)),
        )
        .unwrap_err();
        assert!(err.contains("digest order"), "got: {err}");
    }

    #[test]
    fn tampered_payload_fails_checksum() {
        let st = rich_state();
        let mut enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        let last = enc.len() - 1;
        enc[last - 32] ^= 0x01; // flip one payload byte, keep the checksum
        let err = decode_snapshot(&enc, None).unwrap_err();
        assert!(err.contains("checksum"), "got: {err}");
    }

    #[test]
    fn shape_fails_closed() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        assert!(decode_snapshot(&enc[..enc.len() - 1], None).is_err(), "truncated");
        assert!(decode_snapshot(&[], None).is_err(), "empty");
        let mut magic = enc.clone();
        magic[0] = b'X';
        assert!(decode_snapshot(&magic, None).is_err(), "bad magic");
        // non-checkpoint height: encode refuses outright
        assert!(encode_snapshot(47, &st, &Default::default(), &[]).is_err());
        assert!(encode_snapshot(0, &st, &Default::default(), &[]).is_err());
        // hand-built envelope with a VALID checksum but height 47: decode refuses
        let payload = canonical_payload(&st, 50, &Default::default(), &[], &[]).expect("payload");
        let raw = assemble_envelope(47, state_root_v03(&st), &payload);
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("not a checkpoint"), "got: {err}");
    }

    #[test]
    fn non_canonical_payload_is_rejected_even_with_valid_checksum() {
        let st = rich_state();
        let payload = canonical_payload(&st, 50, &Default::default(), &[], &[]).expect("payload");
        // inject an extra key: canonical re-encode equality must reject it
        let tampered = payload.clone();
        let cut = tampered.len() - 1; // before the final '}'
        let extra = br#","zzz_extra":1}"#;
        let mut patched = tampered[..cut].to_vec();
        patched.extend_from_slice(extra);
        let raw = assemble_envelope(50, state_root_v03(&st), &patched);
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(
            err.contains("canonical") || err.contains("parse"),
            "got: {err}"
        );
    }

    // ---- snapshot hardening faces (red-green) ----
    //
    // These tests pin the decode-side hardening of the attacker-controlled
    // faces: the envelope's declared payload length (wire arithmetic must
    // stay checked and answer typed errors, never overflow-panic) and the
    // presence-gated carry families (shape, writer bounds, pin and height
    // consistency). On the pre-hardening decode the carry faces decode
    // clean (the fold-excluded family is invisible to the state root), so
    // this block runs red until the hardening lands.

    /// Hand-built envelope for the hardening faces: a rich state at the
    /// given checkpoint height, the wire mutated by the test, the envelope
    /// root taken height-aware (the same face decode re-verifies). Carry
    /// mutations never move the fold-excluded family out of root
    /// agreement, so decode reaches the carry checks these tests pin.
    fn envelope_with_wire(height: u64, mutate: impl FnOnce(&mut StateWire)) -> Vec<u8> {
        let st = rich_state();
        let root = state_root_v03_at(&st, height);
        let tail = if tail_required(height) {
            tail_fixture(height)
        } else {
            Vec::new()
        };
        let mut wire = state_to_wire(&st, height, &Default::default(), &[], &tail);
        mutate(&mut wire);
        let payload = serde_json::to_vec(&wire).expect("wire json");
        assemble_envelope(height, root, &payload)
    }

    /// A minimal well-formed carried vote whose signer derives from the
    /// given pk tag.
    fn carried_vote(tag: u8, height: u64) -> tnet_core::v03::SealVoteV03 {
        tnet_core::v03::SealVoteV03 {
            pk: pk(tag),
            seed: [0u8; 32],
            nonce: 0,
            height,
            miner: addr(tag + 1),
            ok: true,
            toks: [1, 2, 3, 4],
            logits_digest: [0u8; 32],
            pow_digest: [0u8; 32],
            prompt_sha: [0u8; 32],
            extras: vec![],
            duration_ms: 0,
            sig: vec![0u8; 4627],
        }
    }

    /// The declared payload length is attacker-controlled wire: every
    /// arithmetic step on it must be checked and every failure must be a
    /// typed error — never an overflow panic on checked builds, never a
    /// wrapped out-of-bounds slice on release builds.
    #[test]
    fn snapshot_hardening_length_overflow_is_a_typed_error() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        let rebuild = |plen: u64| -> Vec<u8> {
            let mut env = enc[..46].to_vec();
            env.extend_from_slice(&plen.to_le_bytes());
            let mut h = Sha256::new();
            h.update(&env);
            env.extend_from_slice(&h.finalize());
            env
        };
        // u64::MAX overflows the header arithmetic; decode owes a typed error
        let err = decode_snapshot(&rebuild(u64::MAX), None).unwrap_err();
        assert!(err.contains("payload length"), "got: {err}");
        // a huge but representable declared length misses the envelope
        // bounds and lands the same typed face
        let err = decode_snapshot(&rebuild(1u64 << 40), None).unwrap_err();
        assert!(err.contains("payload length"), "got: {err}");
    }

    /// The writer clears every fold-excluded carry below the regime that
    /// writes it (draw, ladder, dispute — wholesale, every pre-pin root
    /// stays bit-identical), so a pre-pin payload carrying any of them is
    /// a face consensus can never produce: decode refuses it instead of
    /// booting the forged state.
    #[test]
    fn snapshot_hardening_carries_below_their_pins_are_refused() {
        let signer = tnet_core::v03::addr_bytes_of_pk(&pk(7));
        // vote and roster below the draw pin
        let raw = envelope_with_wire(50, |w| {
            w.drawn_carry = vec![hex_encode(&signer)];
            w.seal_carry = vec![seal_vote_wire(&carried_vote(7, 50))];
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("draw pin"), "got: {err}");
        // the ladder carry rides only at or above its pin
        let raw = envelope_with_wire(50, |w| {
            w.min_lock_carry = "512000000000".to_string();
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("ladder pin"), "got: {err}");
        // the dispute round rides only at or above its pin
        let raw = envelope_with_wire(50, |w| {
            w.dispute_carry = Some(DisputeCarryWire {
                prev_hash: hex_encode(&[0x55u8; 32]),
                disputed_height: 49,
                standing_drawn: vec![hex_encode(&signer)],
                votes: vec![],
                min_lock: "16000000000".to_string(),
            });
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("dispute pin"), "got: {err}");
    }

    /// Fold-excluded carry sizes sit inside the writer's own bounds: the
    /// committee cap for the roster, the post-draw vote cap for the
    /// admitted slice and the dispute round, one block's distinct signers
    /// for the pending pay. A larger slice is transport junk decode
    /// refuses before it builds any map.
    #[test]
    fn snapshot_hardening_carry_rosters_and_slices_are_capped() {
        let signer = tnet_core::v03::addr_bytes_of_pk(&pk(7));
        let signer_hex = hex_encode(&signer);
        // roster over the committee cap
        let raw = envelope_with_wire(7000, |w| {
            w.drawn_carry = (0..tnet_core::v03::VERIFY_COMMITTEE_N_MAX + 1)
                .map(|i| {
                    let mut a = [0u8; 33];
                    a[0] = 0x01;
                    a[1] = i as u8;
                    hex_encode(&a)
                })
                .collect();
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("drawn_carry"), "got: {err}");
        // admitted slice over the post-draw vote cap
        let raw = envelope_with_wire(7000, |w| {
            w.drawn_carry = vec![signer_hex.clone()];
            w.seal_carry = (0..tnet_core::v03::MAX_SEAL_VOTES_DRAW + 1)
                .map(|_| seal_vote_wire(&carried_vote(7, 7000)))
                .collect();
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("seal_carry"), "got: {err}");
        // dispute round over the same vote cap
        let raw = envelope_with_wire(7000, |w| {
            w.drawn_carry = vec![signer_hex.clone()];
            w.dispute_carry = Some(DisputeCarryWire {
                prev_hash: hex_encode(&[0x55u8; 32]),
                disputed_height: 6999,
                standing_drawn: vec![signer_hex.clone()],
                votes: (0..tnet_core::v03::MAX_SEAL_VOTES_DRAW + 1)
                    .map(|_| seal_vote_wire(&carried_vote(7, 7000)))
                    .collect(),
                min_lock: "16000000000".to_string(),
            });
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("dispute_carry"), "got: {err}");
        // pending pay: one block's distinct signers at most
        let raw = envelope_with_wire(50, |w| {
            w.pending_verifier_pay = (0..33)
                .map(|i| {
                    let mut a = [0u8; 33];
                    a[0] = 0x01;
                    a[1] = i as u8;
                    (hex_encode(&a), 1u64)
                })
                .collect();
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("pending_verifier_pay"), "got: {err}");
    }

    /// The vote carry binds to THIS envelope: the admitted slice is the
    /// checkpoint block's own (vote height == envelope height) and every
    /// signer sits in the carried roster; the dispute round names the
    /// checkpoint's parent and rides the checkpoint height.
    #[test]
    fn snapshot_hardening_carried_votes_bind_to_height_and_roster() {
        let signer = tnet_core::v03::addr_bytes_of_pk(&pk(7));
        let other = tnet_core::v03::addr_bytes_of_pk(&pk(8));
        // a vote at a foreign height inside the carry
        let raw = envelope_with_wire(7000, |w| {
            w.drawn_carry = vec![hex_encode(&signer)];
            w.seal_carry = vec![seal_vote_wire(&carried_vote(7, 6999))];
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("height"), "got: {err}");
        // a signer the carried roster never drew
        let raw = envelope_with_wire(7000, |w| {
            w.drawn_carry = vec![hex_encode(&other)];
            w.seal_carry = vec![seal_vote_wire(&carried_vote(7, 7000))];
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("drawn_carry"), "got: {err}");
        // admitted votes without any roster: unwritable at any height
        let raw = envelope_with_wire(7000, |w| {
            w.seal_carry = vec![seal_vote_wire(&carried_vote(7, 7000))];
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("drawn_carry"), "got: {err}");
        // the round's disputed height is the checkpoint's parent
        let raw = envelope_with_wire(7000, |w| {
            w.drawn_carry = vec![hex_encode(&signer)];
            w.dispute_carry = Some(DisputeCarryWire {
                prev_hash: hex_encode(&[0x55u8; 32]),
                disputed_height: 4000,
                standing_drawn: vec![hex_encode(&signer)],
                votes: vec![seal_vote_wire(&carried_vote(7, 7000))],
                min_lock: "16000000000".to_string(),
            });
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("disputed_height"), "got: {err}");
    }

    /// The ladder carry only ever holds what the step face can write: the
    /// static floor is the skipped default face, so a wire-present value
    /// must be a ladder rung — an off-rung decimal names a floor no
    /// transition stepped to.
    #[test]
    fn snapshot_hardening_min_lock_carry_only_rides_ladder_rungs() {
        let raw = envelope_with_wire(7000, |w| {
            w.min_lock_carry = "999000000000".to_string();
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("min_lock_carry"), "got: {err}");
        // the top rung (BASE << MIN_LOCK_STEP_MAX) rides clean
        let raw = envelope_with_wire(7000, |w| {
            w.min_lock_carry = "512000000000".to_string();
        });
        assert!(decode_snapshot(&raw, None).is_ok());
    }

    /// A carried vote's extras section stays inside the shipped forward
    /// cap — the body segment can only carry capped entries, so a longer
    /// extras list is transport junk.
    #[test]
    fn snapshot_hardening_carried_vote_extras_are_capped() {
        let signer = tnet_core::v03::addr_bytes_of_pk(&pk(7));
        let mut vote = carried_vote(7, 7000);
        vote.extras = (0..=tnet_core::v03::SERVICE_VOUCH_MAX_EXTRAS)
            .map(|i| ([i as u8; 32], [i as u8; 32]))
            .collect();
        let raw = envelope_with_wire(7000, |w| {
            w.drawn_carry = vec![hex_encode(&signer)];
            w.seal_carry = vec![seal_vote_wire(&vote)];
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("extras"), "got: {err}");
    }

    // ---- tail_votes carrier (post-pin boot's self-contained alive window) ----

    /// The tail-votes window rides the envelope presence-gated: a pre-pin
    /// checkpoint stays byte-identical without the key, a checkpoint inside
    /// the hazard band (`height > pin - K`) carries the full contiguous
    /// window and round-trips exactly.
    #[test]
    fn tail_votes_roundtrip_and_presence_gate() {
        // pre-pin: absent key, exact legacy bytes, decodes unchanged
        let st = rich_state();
        let enc = encode_snapshot(5850, &st, &Default::default(), &[]).expect("encode pre-pin");
        let text = String::from_utf8(enc[54..enc.len() - 32].to_vec()).expect("payload utf8");
        assert!(!text.contains("\"tail_votes\""), "pre-pin payload must omit the key");
        let dec = decode_snapshot(&enc, None).expect("decode pre-pin");
        assert!(dec.tail_votes.is_empty());

        // hazard band: full contiguous window required and round-tripped
        let a1 = addr(1);
        let a2 = addr(2);
        let lo = 7000 - (tnet_core::v03::SEAL_VOTE_ALIVE_WINDOW - 1);
        let mut tail: Vec<(u64, Vec<[u8; 33]>)> = (lo..=7000)
            .map(|h| (h, Vec::new()))
            .collect();
        tail[0].1.push(a1);
        tail[10].1.push(a1);
        tail[10].1.push(a2);
        tail[127].1.push(a2);
        let enc = encode_snapshot_ext(7000, &st, &Default::default(), &[], &tail)
            .expect("encode hazard band");
        let text = String::from_utf8(enc[54..enc.len() - 32].to_vec()).expect("payload utf8");
        assert!(text.contains("\"tail_votes\""), "hazard band carries the key");
        let dec = decode_snapshot(&enc, None).expect("decode hazard band");
        assert_eq!(dec.tail_votes, tail, "tail window round-trips verbatim");
        // deterministic: a second encode is byte-identical
        let enc2 = encode_snapshot_ext(7000, &st, &Default::default(), &[], &tail)
            .expect("encode 2");
        assert_eq!(enc, enc2);
        // the first hazard-band checkpoint (6900) is required too
        let t6900 = tail_fixture(6900);
        assert!(encode_snapshot_ext(6900, &st, &Default::default(), &[], &t6900).is_ok());
        assert!(decode_snapshot(
            &encode_snapshot_ext(6900, &st, &Default::default(), &[], &t6900).unwrap(),
            None
        )
        .is_ok());
    }

    /// An old / pre-extension snapshot inside the hazard band (no or partial
    /// tail-votes carrier) is refused typed at encode and decode; the
    /// pre-pin side (5850 and below) is untouched.
    #[test]
    fn post_pin_snapshot_without_tail_votes_is_refused() {
        let st = rich_state();
        // writer face refuses to emit a hazard-band envelope without the carrier
        let err = encode_snapshot(7000, &st, &Default::default(), &[]).unwrap_err();
        assert!(err.contains("tail_votes"), "encode refusal: {err}");
        // reader face: a hand-built old-shape envelope (valid root, no key)
        let mut wire = state_to_wire(&st, 7000, &Default::default(), &[], &[]);
        wire.tail_votes.clear();
        let raw = assemble_envelope(
            7000,
            state_root_v03_at(&st, 7000),
            &serde_json::to_vec(&wire).expect("wire"),
        );
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("tail_votes"), "old post-pin snapshot refused: {err}");
        // the boundary below the hazard band stays readable without the key
        let enc5850 = encode_snapshot(5850, &st, &Default::default(), &[]).unwrap();
        assert!(decode_snapshot(&enc5850, None).is_ok());
    }

    /// The tail-votes decode face is fail-closed: shape, caps, ordering,
    /// height binding, regime pin and coverage are all checked, and a
    /// valid-root payload with a bad carrier never passes.
    #[test]
    fn tail_votes_decode_fails_closed_on_impossible_faces() {
        // missing carrier at a hazard-band height
        let raw = envelope_with_wire(7000, |w| w.tail_votes.clear());
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("tail_votes"), "missing: {err}");
        // dropped last entry (short window)
        let raw = envelope_with_wire(7000, |w| {
            w.tail_votes.pop();
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("tail_votes"), "short window: {err}");
        // shifted start (wrong lower bound)
        let raw = envelope_with_wire(7000, |w| {
            w.tail_votes[0].0 += 1;
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("tail_votes"), "wrong start: {err}");
        // gap in the heap
        let raw = envelope_with_wire(7000, |w| {
            w.tail_votes.remove(50);
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("tail_votes"), "gap: {err}");
        // unsorted heights
        let raw = envelope_with_wire(7000, |w| {
            w.tail_votes.swap(0, 1);
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("strictly ascending"), "unsorted heights: {err}");
        // height above the envelope (same arity: relabel the last entry)
        let raw = envelope_with_wire(7000, |w| {
            let last = w.tail_votes.len() - 1;
            w.tail_votes[last].0 = 7001;
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("above the envelope"), "future height: {err}");
        // malformed hex address
        let raw = envelope_with_wire(7000, |w| {
            w.tail_votes[0].1 = vec!["00".to_string()];
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("hex length"), "short hex: {err}");
        // addresses not strictly ascending (duplicate / out of order)
        let raw = envelope_with_wire(7000, |w| {
            w.tail_votes[0].1 = vec![hex_encode(&addr(2)), hex_encode(&addr(1))];
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("strictly ascending"), "addr order: {err}");
        let raw = envelope_with_wire(7000, |w| {
            w.tail_votes[0].1 = vec![hex_encode(&addr(1)), hex_encode(&addr(1))];
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("strictly ascending"), "addr duplicate: {err}");
        // more addresses than one block's vote cap
        let many: Vec<String> = (0..=tnet_core::v03::MAX_SEAL_VOTES_DRAW as u8)
            .map(|i| {
                let mut a = [0u8; 33];
                a[0] = 0x02;
                a[1] = i;
                hex_encode(&a)
            })
            .collect();
        let raw = envelope_with_wire(7000, |w| {
            w.tail_votes[0].1 = many;
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("vote cap"), "address cap: {err}");
        // carrier present below the pin horizon
        let raw = envelope_with_wire(50, |w| {
            w.tail_votes = vec![(1, vec![])];
        });
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("pin horizon"), "below-horizon carrier: {err}");
        // writer face refuses a malformed carrier too
        let bad = vec![(5873, vec![addr(1), addr(1)])];
        let err = encode_snapshot_ext(7000, &rich_state(), &Default::default(), &[], &bad)
            .unwrap_err();
        assert!(err.contains("strictly ascending"), "encode shape: {err}");
    }

    // ------------ transport chunking ------------

    #[test]
    fn chunker_slices_exactly_and_roundtrips_byte_identical() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        // every size: exact total, tail-short, manifest pins each piece,
        // reassembly byte-identical
        for size in [1usize, 7, 64, 1000, enc.len(), enc.len() + 123] {
            let (chunks, manifest) = chunk_envelope(&enc, size).expect("chunk");
            assert_eq!(chunks.len(), manifest.len(), "manifest parallel");
            assert_eq!(
                chunks.len(),
                enc.len().div_ceil(size),
                "total for chunk size {size}"
            );
            for (i, c) in chunks.iter().enumerate() {
                assert!(c.len() <= size, "piece {i} over size for {size}");
                if i + 1 < chunks.len() {
                    assert_eq!(c.len(), size, "only the tail piece is short");
                }
                assert_eq!(
                    Sha256::digest(c).as_slice(),
                    &manifest[i][..],
                    "manifest[{i}] for size {size}"
                );
            }
            let mut re = Vec::with_capacity(enc.len());
            for c in &chunks {
                re.extend_from_slice(c);
            }
            assert_eq!(re, enc, "reassembly must be byte-identical (size {size})");
        }
        // single-chunk face: the whole envelope in one piece
        let (chunks, manifest) = chunk_envelope(&enc, 256 * 1024).expect("chunk");
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0], enc);
        assert_eq!(manifest.len(), 1);
    }

    #[test]
    fn chunk_root_layout_is_pinned() {
        // the preimage is built BY HAND here: manifest concat ‖ 32B root ‖
        // 8B LE height — if the layout ever moves, this red test forces a
        // wire-format admission, not a silent change.
        let manifest = [[1u8; 32], [2u8; 32]];
        let root = [7u8; 32];
        let height = 50u64;
        let mut pre = Vec::new();
        pre.extend_from_slice(&[1u8; 32]);
        pre.extend_from_slice(&[2u8; 32]);
        pre.extend_from_slice(&root);
        pre.extend_from_slice(&height.to_le_bytes());
        let want: [u8; 32] = Sha256::digest(&pre).into();
        assert_eq!(
            chunk_root(&manifest, &root, height),
            want,
            "layout: manifest ‖ root ‖ height(u64 LE)"
        );
        // a different concat order must not produce the same root
        let mut shuffled = Vec::new();
        shuffled.extend_from_slice(&root);
        shuffled.extend_from_slice(&[1u8; 32]);
        shuffled.extend_from_slice(&[2u8; 32]);
        shuffled.extend_from_slice(&height.to_le_bytes());
        let croot = chunk_root(&manifest, &root, height);
        assert_ne!(<Sha256 as Digest>::digest(&shuffled).as_slice(), &croot[..]);
        // total formula: any chunk mutation moves the transfer root
        let mut other = manifest;
        other[1][0] ^= 0xff;
        assert_ne!(chunk_root(&other, &root, height), croot);
        assert_ne!(chunk_root(&manifest, &root, height + 1), croot);
    }

    #[test]
    fn chunker_refuses_degenerate_inputs() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        assert!(chunk_envelope(&enc, 0).is_err(), "chunk size 0 refuses");
        assert!(chunk_envelope(&[], 64).is_err(), "empty envelope refuses");
    }
}
