// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Block v0.3 — header/body binary face (genesis Step 1, FINAL spec 2026-11-17).
//!
//! Spec: mainnet genesis spec v0.3, 2026-11-17 (internal doc, not published;
//! v0.3 FINAL — semantics pinned in-repo by tests and anchors). Wire top level:
//!
//! ```text
//! block_wire = header_len varint || header || body_id(32B) || body_len varint || body
//! block_hash = sha256(header)            // the ONLY block-hash notion
//! body_id    = sha256(body)              // body segment addressing, not in header
//! ```
//!
//! INTERNAL REPRESENTATION: all hashes are `[u8;32]`, addresses
//! `[u8;33]` (ver byte + identity), pk/sig `Vec<u8>` — hex exists only at display
//! and ledger-dump boundaries. Zero hex round-trips on the codec path.
//!
//! Binding rules (two, both mandatory):
//! 1. Changing ANY header field outside the unit-derived set (seed/nonce/prompt_sha/
//!    toks/logits_digest/pow_digest) changes the envelope → changes the seed → the
//!    unit fails (prompt_sha mismatch).
//! 2. The unit-derived set is bound by the cheap layer's local checks (wired into
//!    node acceptance): `prompt_sha` recomputes deterministically from
//!    the seed (`prompt_from_seed`, VOCAB×SEQ), `pow_digest` matches the fx face
//!    over (toks, logits_digest) — both byte-aligned with the miner's construction
//!    face (pinned test) — and toks are four vocabulary-range token ids. These
//!    make a unit SELF-CONSISTENT and envelope-bound; proving a real forward pass
//!    remains the GPU recompute layer's job (the derivation chain here documents
//!    the construction, not a node-side model run).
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
use crate::wire_bin::{BinError, Reader, Writer};
use sha2::{Digest, Sha256};

// ---------------- constants (spec §7.1; testnet values) ----------------

pub const BLOCK_VERSION_V03: u8 = 3;
/// Per-block transaction count cap — 44 is the byte-fill number of the
/// first-spend send class (measured wire 7,295 B in a drill):
/// 44 × 7,295 = 320,980 ≤ [`MAX_BLOCK_BYTES`] while 45 × 7,295 = 328,275
/// overflows it, so a first-spend-heavy block can actually fill a body.
/// The count cap never fights the byte cap in practice: the template
/// builder truncates its pinned prefix BY BYTES (acceptance-transition
/// binary search) and seals take priority — a block that cannot carry
/// another tx simply carries fewer. A recorded decision (2026-11-22;
/// PRE-launch: the chain is stopped, no historical block exists under the
/// old cap; frozen at launch).
pub const MAX_TXS: usize = 44;
pub const MAX_BATCH_OPS: usize = 256;
pub const MAX_SEALS: usize = 4;
/// Per-vouch body bytes: signer 33 + block_hash 32 + work claim (nonce 32 +
/// logits digest 32) + ML-DSA-87 signature 4627. The work claim is a
/// PRE-ACTIVATION face extension (`VOUCH_ACTIVATION_HEIGHT=None`: every
/// on-chain block so far carries zero vouches, so replay is unaffected — the
/// precedent is the 64→17 MAX_VOUCHES retune); once vouches activate the
/// face is frozen.
pub const VOUCH_WIRE_BYTES: usize = 33 + 32 + 32 + 32 + keys::SIG_LEN;
/// Per-REF body bytes (window-batched face, [`VouchEntryV03::Ref`]):
/// signer 33 + anchor_hash 32 + claim_digest 32 = 97. The ref carries NO
/// signature — it is not a new attestation, it re-counts an already
/// committee-verified claim inside its validity window (the authority is the
/// claim table hit, not a re-verified signature).
pub const VOUCH_REF_WIRE_BYTES: usize = 33 + 32 + 32;
/// Standalone vouch face cap (RPC `{"vouch"}` transport boundary) — the face is FIXED-SIZE, so the cap is the exact length; a face
/// over it is refused before any parsing, and `r.done()` closes the
/// under-length/trailing side at decode.
pub const VOUCH_MAX_BYTES: usize = VOUCH_WIRE_BYTES;
/// The vouch face's byte budget inside a block body: 1/4 of [`MAX_BLOCK_BYTES`]
/// (80 KiB). The remaining 3/4 stays with txs and seals — vouches may not eat
/// the car; frozen once vouches activate).
pub const VOUCH_BUDGET_BYTES: usize = MAX_BLOCK_BYTES / 4;
/// Per-block vouch count cap — DERIVED from the byte budget, not hand-picked.
/// The u8 field's 255 is only the encoding ceiling; the real constraint is
/// body bytes. 64→17 is a PRE-ACTIVATION change (`VOUCH_ACTIVATION_HEIGHT=None`:
/// every on-chain block so far carries zero vouches, so replay is unaffected);
/// once vouches activate this constant is frozen.
///
/// Batch-face budget math (window-batched entries count FULL and REF forms
/// together against this one cap): the worst-case body is all-Full with a
/// 2-byte varint length prefix per entry — 17 × (2 + 4756) = 80,886 ≤
/// [`VOUCH_BUDGET_BYTES`] 81,920 — so 17 stays the cap after the batch face
/// activates. The steady-state body is all-Ref: 17 × (1 + 97) = 1,666 B, a
/// ~48x shrink of the vouch segment. (Verifier-corrected numbers: 80,886, not
/// the spec draft's 80,892.)
pub const MAX_VOUCHES: usize = {
    let n = VOUCH_BUDGET_BYTES / VOUCH_WIRE_BYTES;
    if n > 255 {
        255
    } else {
        n
    }
};
/// Legacy (pre-batch) worst case: 17 fixed 4756 B faces, no per-entry prefix.
const _: () = assert!(MAX_VOUCHES * VOUCH_WIRE_BYTES <= VOUCH_BUDGET_BYTES);
/// Batch worst case: the varint length prefix of 4756 is exactly 2 bytes, so
/// the largest possible entry costs VOUCH_WIRE_BYTES + 2. This implies the
/// legacy bound above (strictly larger entry cost).
const _: () = assert!(MAX_VOUCHES * (VOUCH_WIRE_BYTES + 2) <= VOUCH_BUDGET_BYTES);
/// Batch steady state: all-Ref body, 1-byte varint prefix of 97.
const _: () = assert!(MAX_VOUCHES * (VOUCH_REF_WIRE_BYTES + 1) <= VOUCH_BUDGET_BYTES);
const _: () = assert!(VOUCH_BUDGET_BYTES <= MAX_BLOCK_BYTES / 2);
/// Per-SERVICE-vouch base body bytes (stake-gate credit face, doc 39 §6.2):
/// pk 2592 + answer_digest 32 + ML-DSA-87 signature 4627, plus a 1-byte
/// extras count and 64 B per carried extra pair (the verdict's additive
/// vouch-work section, AS SIGNED).
pub const SERVICE_VOUCH_WIRE_BYTES: usize = keys::PK_LEN + 32 + keys::SIG_LEN;
/// Max extra (seed, logits) pairs a service entry may carry — the verdict
/// signature covers its additive section, so the entry must reproduce it
/// byte-exactly to verify; the section itself is capped by the shipped
/// forward cap.
pub const SERVICE_VOUCH_MAX_EXTRAS: usize = VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST;
/// Worst-case on-wire entry payload: base face + 1 count + max extras.
pub const SERVICE_VOUCH_MAX_ENTRY_BYTES: usize =
    SERVICE_VOUCH_WIRE_BYTES + 1 + SERVICE_VOUCH_MAX_EXTRAS * 64;
/// The service face's byte budget inside a block body: 1/5 of
/// [`MAX_BLOCK_BYTES`] (64 KiB) — the same fractional-budget style as
/// [`VOUCH_BUDGET_BYTES`] (1/4). The two vouch faces together can never eat
/// more than half the body, so txs and seals always keep the rest. Frozen
/// with the credit gate.
pub const SERVICE_VOUCH_BUDGET_BYTES: usize = MAX_BLOCK_BYTES / 5;
/// Per-block SERVICE-vouch count cap — DERIVED, not hand-picked: the ruled
/// cap is the signed batch committee size ([`VOUCH_BATCH_K`]), clamped by
/// the byte budget (worst entry costs the max payload + 2-byte varint
/// prefix). Today min(8, 65536/7510) = 8 — the ruled cap fits, nothing cut
/// (doc 39 §6.2 wire-budget ruling condition, re-proved with extras).
pub const MAX_SERVICE_VOUCHES: usize = {
    let by_budget = SERVICE_VOUCH_BUDGET_BYTES / (SERVICE_VOUCH_MAX_ENTRY_BYTES + 2);
    let k = VOUCH_BATCH_K as usize;
    if k < by_budget {
        k
    } else {
        by_budget
    }
};
/// Single-face worst case: 8 × (7,508 + 2) = 60,080 ≤ 65,536.
const _: () = assert!(
    MAX_SERVICE_VOUCHES * (SERVICE_VOUCH_MAX_ENTRY_BYTES + 2) <= SERVICE_VOUCH_BUDGET_BYTES
);
/// Joint worst case: both vouch faces together stay inside half the body
/// (81,920 + 65,536 = 147,456 ≤ 163,840) — the txs/seals envelope holds.
const _: () = assert!(VOUCH_BUDGET_BYTES + SERVICE_VOUCH_BUDGET_BYTES <= MAX_BLOCK_BYTES / 2);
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
/// h=1 base fee (spec §6.2): the genesis HEADER carries base_fee 0, but the
/// first MINED block's adjustment base is this constant (user-approved
/// 2026-11-20). The auditor declares a chain's fee ruleset
/// from its h=1 header base_fee: 0 = pre-activation chain, this value =
/// activated chain.
pub const FEE_BASE_INITIAL: u64 = 1000;

/// Fee-base adjustment (spec §6.2): integer-only, ±max(1,
/// prev>>3) around the target weight, clamped to [0, FEE_BASE_CAP]. `prev`
/// is the previous block's header base_fee; `w_prev` its body weight (Σ
/// tx_weight of the block's txs). No floats anywhere (red line).
pub fn next_base_fee(prev: u64, w_prev: u64) -> u64 {
    let delta = 1.max(prev >> 3);
    let next = if w_prev > FEE_TARGET_WEIGHT {
        prev.checked_add(delta).unwrap_or(FEE_BASE_CAP)
    } else if w_prev < FEE_TARGET_WEIGHT {
        prev.saturating_sub(delta)
    } else {
        prev
    };
    next.min(FEE_BASE_CAP)
}

/// The base fee block `height` must carry: h=1 is the special case (the
/// genesis header's base_fee is 0 and there is no previous block to adjust
/// from — the first mined block starts at [`FEE_BASE_INITIAL`]); h>=2
/// adjusts from the previous header's base_fee and the previous body weight.
pub fn expected_base_fee(height: u64, prev_base_fee: u64, prev_weight: u64) -> u64 {
    if height == 1 {
        FEE_BASE_INITIAL
    } else {
        next_base_fee(prev_base_fee, prev_weight)
    }
}

/// The header's `fee_burned` claim must equal the block's
/// actual base charges — Σ base_fee × tx_weight(t) in checked arithmetic.
/// A lying header fails closed here, identically in live acceptance, boot
/// replay, and the auditor. Scaffold while FEES_ACTIVE is false (base fee 0
/// ⇒ sum 0 ⇒ trivially satisfied); it bites the moment fees activate.
pub fn check_header_fee_burned(header: &HeaderV03, txs: &[TxV03]) -> Result<(), String> {
    let mut total: u64 = 0;
    for t in txs {
        let w = tx_weight(t)?;
        let charge = header
            .base_fee
            .checked_mul(w)
            .ok_or_else(|| "base charge overflow (base_fee × weight)".to_string())?;
        total = total
            .checked_add(charge)
            .ok_or_else(|| "fee_burned sum overflow".to_string())?;
    }
    if header.fee_burned != total {
        return Err(format!(
            "header fee_burned {} != applied base charges {} (fail-closed)",
            header.fee_burned, total
        ));
    }
    Ok(())
}
/// chain id — DERIVED SOURCE: the single network constant lives
/// in `keys::CHAIN_ID` (adjacent to `keys::NETWORK`, one flip site per
/// network migration); this alias keeps the historical name compiling.
pub const CHAIN_ID_TESTNET: u64 = keys::CHAIN_ID;
/// Forks-table placeholders (spec §6.2/§6.4/§7.2): until the genesis params file
/// activates them, fee and vouch surfaces are fail-closed to zero.
/// Fees are ACTIVE (coordinated flip, 2026-11-21): the header
/// base_fee follows the §6.2 schedule (h=1 carries FEE_BASE_INITIAL, h>=2
/// the adjusted value), apply_tx charges base_fee × weight, and the base
/// walks with block weight. FEES_ACTIVE=false before this commit kept every
/// fee surface at 0.
pub const FEES_ACTIVE: bool = true;
/// Vouch activation height (spec §6.4) — the boolean
/// `VOUCHES_ACTIVE` became a height gate so activation is a PLANNED EVENT:
/// setting a genesis parameter, not flipping code). `None` = never active
/// (the default; every vouch surface stays fail-closed to zero at every
/// height); `Some(a)` = blocks at height >= a may carry vouches, and the
/// node acceptance layer verifies them through [`check_vouch_set`].
/// Pre-launch this is a genesis parameter; after launch, changing it is a
/// hard fork. Shipped `Some(250)` on 2dfb3fd4, pulled back to `None` on
/// 2026-12-18 before first fire (owner ruling: per-block producer economics
/// are infeasible, so firing at 250 would burn the 30% share block by
/// block; activation moves to the window-batched redesign and is re-pinned
/// there). No vouch ever existed on chain while the gate shipped, so the
/// pullback cannot split replay. Fired at `Some(300)` on 2026-12-18 with
/// the batch gate (owner sign-off: K=8, target bits 4, all three gates one
/// height) — from 300 on the batch face owns the vouch semantics and the
/// legacy per-block checker is unreachable at every live height.
pub const VOUCH_ACTIVATION_HEIGHT: Option<u64> = Some(300);
/// Height-gated vouch activation: `false` at every height while
/// [`VOUCH_ACTIVATION_HEIGHT`] is `None`; from `Some(a)` on, `height >= a`.
pub fn vouches_active_at(height: u64) -> bool {
    vouches_active_from(VOUCH_ACTIVATION_HEIGHT, height)
}
/// The two-branch core of [`vouches_active_at`], separately addressable so
/// the `Some(a)` semantics are unit-testable without touching the shipped
/// (None) constant.
pub fn vouches_active_from(activation: Option<u64>, height: u64) -> bool {
    match activation {
        Some(a) => height >= a,
        None => false,
    }
}
/// How many blocks back a carried vouch may target (spec §6.4):
/// a vouch inside block h signs the header hash of block h-d for some
/// d in 1..=VOUCH_WINDOW — a block's proof set has landed by h+2
/// (trustless-verification design, mode A §3: "block h's proof set is
/// complete by h+2"). Pre-activation
/// parameter; frozen once vouches activate.
pub const VOUCH_WINDOW: u64 = 2;

/// Window-batched vouch claim activation height (the B5 redesign). From
/// `Some(a)` on, a block body may carry the dual-form vouch face
/// ([`VouchEntryV03`]): a FULL claim (grind + ML-DSA-87 signature, committee
/// forward-verified ONCE at first sighting) and/or a 97-byte REF to an
/// already-verified claim whose validity window
/// `1 <= carrying_height - anchor_height <= [`VOUCH_BATCH_K`]` is still open.
/// Shipped `None` through 2026-12-18 (while dormant, every
/// encode/decode/accept path stayed byte-identical to the pre-batch bytes
/// and the varint dispatch in the body codec was unreachable code); fired
/// at `Some(300)` the same day (owner sign-off: K=8, target bits 4, all
/// three gates one height). After launch, changing it is a hard fork.
pub const VOUCH_BATCH_ACTIVATION_HEIGHT: Option<u64> = Some(300);
/// Height-gated batch activation: `false` at every height while
/// [`VOUCH_BATCH_ACTIVATION_HEIGHT`] is `None`; from `Some(a)` on,
/// `height >= a`.
pub fn vouch_batch_active_at(height: u64) -> bool {
    vouch_batch_active_from(VOUCH_BATCH_ACTIVATION_HEIGHT, height)
}
/// The two-branch core of [`vouch_batch_active_at`], separately addressable
/// so the `Some(a)` semantics are unit-testable without touching the shipped
/// (None) constant — same convention as [`vouches_active_from`].
pub fn vouch_batch_active_from(activation: Option<u64>, height: u64) -> bool {
    match activation {
        Some(a) => height >= a,
        None => false,
    }
}
/// Window-batched claim validity window: one grind + one committee forward
/// covers K consecutive carrying blocks (`d = h - anchor in 1..=K`). A SINGLE
/// CANONICAL constant — the buffer TTL, the template carrying window and the
/// replay claim-table trim all derive from it. PROPOSED value 8,
/// SIGNED at 8 by the 2026-12-18 owner sign-off that fired the batch gate;
/// dormant before the gate, live from [`VOUCH_BATCH_ACTIVATION_HEIGHT`] on.
pub const VOUCH_BATCH_K: u64 = 8;
/// Committee-budget forward cap (ruled option (b) of the B5 activation
/// preconditions): at most this many first-sighting forwards ride ONE
/// verdict request. The cap lives HERE, inside the shared batch checker, so
/// the live acceptance face and EVERY replay rebuild derive the identical
/// capped outcome from the same code — a body carrying more fresh claims
/// than the cap stays acceptable: the overflow DEFERS (zero seed, zero duty
/// credit, the digest stays out of the claim table) and its sighting lands
/// at a later body of its window, once it falls within the cap. Duty is
/// committee-backed or nothing: a deferral is a budget fact, never a
/// verdict. Deterministic on every node — the subset is the FIRST entries
/// in body order, pure consensus data.
pub const VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST: usize = 4;
/// The carrying window at `height`: [`VOUCH_BATCH_K`] from the batch
/// activation height on, legacy [`VOUCH_WINDOW`] below it. Shipped gate
/// `None` ⇒ 2 at every height — the legacy per-block semantics, byte for
/// byte. The `*_from` variant is the injectable test seam.
pub fn vouch_window_at(height: u64) -> u64 {
    vouch_window_from(VOUCH_BATCH_ACTIVATION_HEIGHT, height)
}
/// Two-branch core of [`vouch_window_at`].
pub fn vouch_window_from(activation: Option<u64>, height: u64) -> u64 {
    if vouch_batch_active_from(activation, height) {
        VOUCH_BATCH_K
    } else {
        VOUCH_WINDOW
    }
}

/// Whether a checkpoint envelope at `checkpoint_height` must carry the
/// K−1 pre-checkpoint spine anchors (the snapshot-boot walk horizon: a
/// marker-joined node holds no rows for C−1..C−(K−1), yet post-boot blocks
/// legally carry claims anchored there). The pins are needed exactly when a
/// batch-active carrying height exists within K−1 blocks after the
/// checkpoint — `activation <= checkpoint + K − 1` — because a block at the
/// first batch-active height can anchor as deep as `activation − K`, and
/// that reaches below the checkpoint iff `activation − K < checkpoint`.
/// With the shipped `None` activation this is `false` at every height: the
/// pin list is empty and every snapshot payload stays byte-identical to the
/// pre-pin format.
pub fn vouch_batch_snapshot_pins_needed_from(
    activation: Option<u64>,
    checkpoint_height: u64,
) -> bool {
    match activation {
        Some(a) => a <= checkpoint_height.saturating_add(VOUCH_BATCH_K.saturating_sub(1)),
        None => false,
    }
}

/// Stake-gate activation height (2026-12-17 owner ruling: staking work
/// requirement, committee and stakers merged). From `Some(a)` on, the 30%
/// stake share pays ONLY duty-eligible stakers: an address is eligible when
/// `locked >= STAKE_GATE_MIN_STAKE`, the per-block duty roster is drawn by
/// [`crate::committee::select_committee`] (deterministic, stake-weighted,
/// integer — the same pure function the client confidence face already
/// used), and compliance is counted over the trailing window: at least
/// 3 vouches for every 4 drawn duties. Ineligible and non-compliant shares
/// are BURNED, never carried into the pool accumulator. `None` (the shipped
/// default) = pre-activation: every height pays the unconditional pro-rata
/// split and replay stays bit-identical to the pre-gate chain. Pre-launch
/// parameter; after launch, changing it is a hard fork. Shipped `Some(250)`
/// on 2dfb3fd4, pulled back to `None` alongside the vouch gate on
/// 2026-12-18 before first fire (with no possible vouch producer the gate
/// would burn the whole 30% share every block from 250 on, and 250 is a
/// `state_root` checkpoint height, so a mixed-vintage fleet there would
/// hard-fork); fired at `Some(300)` the same day with the batch gate
/// (owner sign-off: all three gates one height). No gated block ever
/// existed before the fire, replay is unaffected.
pub const STAKE_GATE_ACTIVATION_HEIGHT: Option<u64> = Some(300);
/// Height-gated stake-gate activation: `false` at every height while
/// [`STAKE_GATE_ACTIVATION_HEIGHT`] is `None`; from `Some(a)` on,
/// `height >= a`.
pub fn stake_gate_active_at(height: u64) -> bool {
    stake_gate_active_from(STAKE_GATE_ACTIVATION_HEIGHT, height)
}
/// The two-branch core of [`stake_gate_active_at`], separately addressable
/// so the `Some(a)` semantics are unit-testable without touching the
/// shipped (None) constant — same convention as [`vouches_active_from`].
pub fn stake_gate_active_from(activation: Option<u64>, height: u64) -> bool {
    match activation {
        Some(a) => height >= a,
        None => false,
    }
}
/// Stake-gate CREDIT gate (doc 39 §6.5): below the pinned height every
/// credit-face path (the service segment in the body codec, the served duty
/// set, the served bit in the duty leaves, the folded vouches root) is dead
/// code and every encoding stays byte-identical. The pin lands only after
/// the fleet fully rolls the release that carries it, with the owner
/// sign-off and a sha256 fingerprint of the constants section recorded in
/// the pin commit. Pinned at `Some(501)` on 2026-12-19 alongside
/// [`STAKE_GATE_PARTICIPANT_ONLY_HEIGHT`] (owner sign-off; fingerprint in
/// the pin commit).
pub const STAKE_GATE_CREDIT_ACTIVATION_HEIGHT: Option<u64> = Some(501);
/// Height-gated credit activation (mirror of [`stake_gate_active_at`]).
pub fn stake_gate_credit_active_at(height: u64) -> bool {
    stake_gate_credit_active_from(STAKE_GATE_CREDIT_ACTIVATION_HEIGHT, height)
}
/// The two-branch core of [`stake_gate_credit_active_at`], separately
/// addressable so the `Some(a)` semantics are unit-testable without
/// touching the shipped (None) constant.
pub fn stake_gate_credit_active_from(activation: Option<u64>, height: u64) -> bool {
    match activation {
        Some(a) => height >= a,
        None => false,
    }
}
/// Stake-gate PARTICIPANT-ONLY gate (doc 34z): below the pinned height the
/// compliance face keeps its exact pre-gate bytes and the `d == 0` grace
/// branch keeps earning at every height. At/after the pinned height the
/// compliant set holds REAL ATTENDEES ONLY: a member must have been drawn
/// in the trailing window (`d > 0`) AND pass the same quality formula
/// (`(v+s)*NUM >= d*DEN`) — the grace branch retires. The share arithmetic
/// itself is untouched (base = sum of compliant locked, share floor-divided
/// per member, burn = budget - paid), so a removed grace slice REDISTRIBUTES
/// to the attendees; `burned` grows only from floor dust or an empty
/// compliant set. Window-crossing semantics (Variant A, adjudicated): the
/// predicate variant is chosen by the rule effective AT the settled height
/// and applied to the whole trailing window of duty facts — below the
/// height every window reads the grace-inclusive rule, from the height
/// every window reads attendee-only — so replay stays deterministic with
/// `duty_log` remaining pure facts. The pin lands only after the fleet
/// fully rolls the release that carries it, with the owner sign-off and a
/// sha256 fingerprint of the constants section recorded in the pin commit
/// (same convention as [`STAKE_GATE_CREDIT_ACTIVATION_HEIGHT`]). Pinned at
/// `Some(501)` on 2026-12-19 alongside the credit gate — one block past the
/// 500 `state_root` checkpoint (`STATE_ROOT_EVERY` = 50) so checkpoint 500
/// completes byte-identical under mixed vintage and the first checkpoint
/// that binds the new rule is 550.
pub const STAKE_GATE_PARTICIPANT_ONLY_HEIGHT: Option<u64> = Some(501);
/// Height-gated participant-only activation (mirror of
/// [`stake_gate_credit_active_at`]).
pub fn stake_gate_participant_only_active_at(height: u64) -> bool {
    stake_gate_participant_only_active_from(STAKE_GATE_PARTICIPANT_ONLY_HEIGHT, height)
}
/// The two-branch core of [`stake_gate_participant_only_active_at`],
/// separately addressable so the `Some(a)` semantics are unit-testable
/// without touching the shipped (None) constant.
pub fn stake_gate_participant_only_active_from(activation: Option<u64>, height: u64) -> bool {
    match activation {
        Some(a) => height >= a,
        None => false,
    }
}
/// Minimum locked amount that makes an address duty-eligible
/// (1 tVIDI = 1e9 atoms). A POLICY dial alongside the gate: below it an
/// address is never drawn, earns nothing, and its pro-rata slice burns.
pub const STAKE_GATE_MIN_STAKE: u64 = 1_000_000_000;
/// Trailing-window length (in blocks) for the compliance count at a
/// block's settlement. Window counting is chain-data-deterministic
/// (rosters live in [`crate::state_v03::StateV03::duty_log`]).
pub const STAKE_GATE_WINDOW_W: u64 = 20;
/// Compliance numerator/denominator: vouched * 4 >= drawn * 3 — "at least
/// 3 of every 4 drawn duties met", evaluated in pure integer arithmetic
/// (consensus-path discipline: no division-only-of-rounding faces).
pub const STAKE_GATE_NUM: u64 = 4;
pub const STAKE_GATE_DEN_QUAL: u64 = 3;
/// Per-block duty roster size: min(MAX_VOUCHES, eligible count) — derived,
/// never hand-picked; the header's vouch face is the physical ceiling.
pub fn stake_gate_roster_size(eligible: usize) -> usize {
    usize::min(MAX_VOUCHES, eligible)
}

/// Draw-pool weight floor for the attendance roster, two-regime behind the
/// phase-1 pin (doc 61 §5 face 1 wiring). Below
/// [`VERIFIER_MIN_LOCK_HEIGHT`] (or while it is `None`) the floor is the
/// legacy [`STAKE_GATE_MIN_STAKE`] — byte-for-byte the predicate the
/// settlement has always drawn with. At/above the pin the floor is
/// the dynamic admission floor and the draw pool
/// ([`stake_gate_roster_pool_at`]) is the gated eligible table — pool
/// and eligible COUNT behind [`stake_gate_roster_eligible_at`] are the
/// same set, walked from one predicate: a block never mixes a dynamic
/// size with a legacy pool (wholesale regime). A fallback-governed
/// block (doc 61 §8.2#1, [`verifier_fallback_governs`]) reverts the
/// floor to the legacy 1G face together with the count — the WHOLE
/// admission face steps aside for the block, never one face alone.
/// `st` is the caller's read point (the
/// settlement passes its own post-tx locked table — the same table the
/// legacy face always read). The floor VALUE is the state-carried
/// [`MinLockCarry`] (the G1 ruling, discharged: the apply loop hands this
/// read the carry it stepped — same arithmetic, one block at a time,
/// never the reference walk).
pub fn stake_gate_roster_floor_at(
    st: &crate::state_v03::StateV03,
    h: u64,
) -> Result<u64, String> {
    stake_gate_roster_floor_at_floor(
        VERIFIER_MIN_LOCK_HEIGHT,
        VERIFY_DISPUTE_HEIGHT,
        VERIFY_DRAW_HEIGHT,
        st,
        h,
        st.min_lock_carry.value,
    )
}
/// The carry-floor core of the draw-pool weight floor (doc 61 §5 face 1
/// wiring, the G1 ruling): the floor VALUE is caller-supplied — the
/// state-carried [`MinLockCarry`] the transition stepped — while the
/// dormant/fallback gate and the u64 conversion keep this face's own
/// regime logic. The walk-derived test form is
/// [`stake_gate_roster_floor_from`].
pub fn stake_gate_roster_floor_at_floor(
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    draw_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    h: u64,
    min_lock: u128,
) -> Result<u64, String> {
    // Dormant OR fallback-governed — both faces are the legacy 1G floor,
    // wholesale (doc 61 §8.2#1): a fallback block reverts the ENTIRE
    // admission face, so the draw pool returns to the legacy predicate
    // together with the roster count, never one alone.
    if !min_lock_ladder_active_from(ladder_activation, h)
        || verifier_fallback_governs_at_floor(
            ladder_activation,
            dispute_activation,
            draw_activation,
            st,
            min_lock,
            h,
        )
    {
        return Ok(STAKE_GATE_MIN_STAKE);
    }
    // The ladder is capped at MIN_LOCK_STEP_MAX, so the carry is at most
    // 512G atoms — far inside u64. The conversion is still checked:
    // consensus arithmetic fails closed instead of truncating.
    u64::try_from(min_lock).map_err(|_| "roster floor exceeds the u64 atom range".to_string())
}
/// The walk-derived form of [`stake_gate_roster_floor_at_floor`] —
/// TEST-ONLY (the G1 ruling: production consumers take the state-carried
/// [`MinLockCarry`]; the floor here is the [`min_lock_at_from`] reference
/// walk over `st`).
#[cfg(test)]
pub fn stake_gate_roster_floor_from(
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    draw_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    h: u64,
) -> Result<u64, String> {
    let floor = min_lock_at_from(ladder_activation, st, h);
    stake_gate_roster_floor_at_floor(
        ladder_activation,
        dispute_activation,
        draw_activation,
        st,
        h,
        floor,
    )
}

/// The attendance-roster eligible COUNT that feeds [`stake_gate_roster_size`],
/// two-regime behind the phase-1 pin (doc 61 §5 face 1 wiring). Below
/// [`VERIFIER_MIN_LOCK_HEIGHT`] (or while it is `None`) the count is the
/// legacy attendance face — addresses locked at least
/// [`STAKE_GATE_MIN_STAKE`] — byte-for-byte the predicate the settlement
/// has always fed the draw. At/above the pin the count is the dynamic
/// floor count with the suspension/blacklist
/// exclusions keyed on [`VERIFY_DISPUTE_HEIGHT`] (doc 61 §8.2#3). A
/// fallback-governed block (doc 61 §8.2#1,
/// [`verifier_fallback_governs`]) reverts the count to the legacy 1G face
/// — the legacy predicate carries no status exclusions, so a fallback
/// block counts exactly what the pre-pin chain counted (wholesale: the
/// draw pool that pairs with it reverts through
/// [`stake_gate_roster_pool_at`] on the same gate). The two regimes
/// never mix inside one block. The floor VALUE is the state-carried
/// [`MinLockCarry`] (the G1 ruling) — never a walk re-derivation.
pub fn stake_gate_roster_eligible_at(st: &crate::state_v03::StateV03, h: u64) -> usize {
    stake_gate_roster_eligible_at_floor(
        VERIFIER_MIN_LOCK_HEIGHT,
        VERIFY_DISPUTE_HEIGHT,
        VERIFY_DRAW_HEIGHT,
        st,
        h,
        st.min_lock_carry.value,
    )
}
/// The carry-floor core of the attendance-roster eligible count (the G1
/// ruling): the floor VALUE is caller-supplied — the state-carried
/// [`MinLockCarry`] the transition stepped. The walk-derived test form is
/// [`stake_gate_roster_eligible_from`].
pub fn stake_gate_roster_eligible_at_floor(
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    draw_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    h: u64,
    min_lock: u128,
) -> usize {
    // Dormant OR fallback-governed — both faces are the legacy attendance
    // face: the pure 1G locked count, exactly what the settlement always
    // fed the roster draw (fallback: wholesale reversion, doc 61 §8.2#1 —
    // no status exclusions inside a fallback block). The status leaves are
    // empty below the dispute pin anyway, and the regime is wholesale: no
    // status residue ever joins this count.
    if !min_lock_ladder_active_from(ladder_activation, h)
        || verifier_fallback_governs_at_floor(
            ladder_activation,
            dispute_activation,
            draw_activation,
            st,
            min_lock,
            h,
        )
    {
        return st
            .locked
            .values()
            .filter(|&&amt| amt >= STAKE_GATE_MIN_STAKE)
            .count();
    }
    // One eligible definition (doc 94 §1): the age arm arms with the
    // draw regime here exactly as it arms the draw plan's own count.
    // R1 (doc 137 §3.2, design v3 §5#0): the duty-sampling faces NEVER
    // run the fourth arm — `duty_face = None` before and after the arm.
    // A leg the gate-1 duty arm culls from the verifier draw stays in
    // the attendance-roster pool, keeps being sampled, and its `d`
    // evidence keeps accumulating (no cull → unsampled → window slides
    // → readmit → recull oscillation).
    let age_gate = verify_draw_active_from(draw_activation, h);
    eligible_count_at_lock_from(dispute_activation, st, min_lock, h, age_gate, None)
}
/// The walk-derived form of [`stake_gate_roster_eligible_at_floor`] —
/// TEST-ONLY (the G1 ruling: production consumers take the state-carried
/// [`MinLockCarry`]; the floor here is the [`min_lock_at_from`] reference
/// walk over `st`).
#[cfg(test)]
pub fn stake_gate_roster_eligible_from(
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    draw_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    h: u64,
) -> usize {
    let floor = min_lock_at_from(ladder_activation, st, h);
    stake_gate_roster_eligible_at_floor(
        ladder_activation,
        dispute_activation,
        draw_activation,
        st,
        h,
        floor,
    )
}

/// The attendance-roster DRAW POOL — the table twin of
/// [`stake_gate_roster_eligible_at`]: the map
/// [`crate::committee::select_committee`] draws the duty roster from,
/// selected by the SAME regime gate the count runs and, in the armed
/// arm, MATERIALIZED through the same one predicate the count walks
/// (doc 94 §1, the same-set discipline). Below
/// [`VERIFIER_MIN_LOCK_HEIGHT`] (or while it is `None`) it is the
/// legacy 1G locked table — byte-for-byte the pool the settlement has
/// always drawn with, no status/age exclusions. At/above the pin it is
/// the gated eligible table
/// ([`crate::state_v03::eligible_table_at_lock_maps`]) walked with the
/// same floor VALUE, the same height, the same age-gate signal and the
/// same suspended/blacklist/locked_since leaves as the count — so a
/// lock-age-young, suspended or blacklisted address the size excluded
/// cannot be sampled either (a floor filter over the raw table cannot
/// see those arms). A fallback-governed block (doc 61 §8.2#1,
/// [`verifier_fallback_governs`]) reverts the pool to the legacy 1G
/// face on the same wholesale gate, pairing the reverted count. `st`
/// is the caller's read point — the settlement passes its own post-tx
/// locked table, the same table the legacy face always read.
pub fn stake_gate_roster_pool_at(
    st: &crate::state_v03::StateV03,
    h: u64,
) -> std::collections::BTreeMap<[u8; 33], u64> {
    stake_gate_roster_pool_at_floor(
        VERIFIER_MIN_LOCK_HEIGHT,
        VERIFY_DISPUTE_HEIGHT,
        VERIFY_DRAW_HEIGHT,
        st,
        h,
        st.min_lock_carry.value,
    )
}
/// The carry-floor core of the attendance-roster draw pool (the G1
/// ruling shape, the twin of [`stake_gate_roster_eligible_at_floor`]):
/// the floor VALUE is caller-supplied — the state-carried
/// [`MinLockCarry`] the transition stepped — and the regime gate is
/// byte-for-byte the count's: dormant or fallback-governed reverts the
/// pool to the legacy 1G table wholesale, the armed arm walks the one
/// predicate closure.
pub fn stake_gate_roster_pool_at_floor(
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    draw_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    h: u64,
    min_lock: u128,
) -> std::collections::BTreeMap<[u8; 33], u64> {
    // Dormant OR fallback-governed — the legacy 1G attendance table,
    // exactly the set the legacy arm of the count counts (wholesale
    // reversion, doc 61 §8.2#1 — no status exclusions inside a
    // fallback block).
    if !min_lock_ladder_active_from(ladder_activation, h)
        || verifier_fallback_governs_at_floor(
            ladder_activation,
            dispute_activation,
            draw_activation,
            st,
            min_lock,
            h,
        )
    {
        return st
            .locked
            .iter()
            .filter(|&(_, &amt)| amt >= STAKE_GATE_MIN_STAKE)
            .map(|(a, &amt)| (*a, amt))
            .collect();
    }
    // One eligible definition (doc 94 §1): the pool is the count's set
    // through the ONE predicate closure — same floor value, same age
    // gate, same status leaves; the count and the table cannot drift.
    // R1 (doc 137 §3.2, design v3 §5#0): the duty-sampling pool NEVER
    // runs the fourth arm — `duty_face = None` before and after the
    // arm; a gate-1-culled leg stays sampleable (its `d` evidence keeps
    // accumulating through the roster draw).
    let age_gate = verify_draw_active_from(draw_activation, h);
    let mut pool = crate::state_v03::eligible_table_at_lock_maps(
        &st.locked,
        min_lock,
        h,
        dispute_activation,
        age_gate,
        &st.suspended_until,
        &st.blacklist,
        &st.locked_since,
        None,
    );
    // Obligation-bundle gate (owner 2026-12-31): the LIVE duty draw joins
    // only seat-holding legs plus the bootstrap-exempt set — fail-closed
    // behind the rotation activation pin, inert (byte-identical) below it.
    if crate::rotation::rotation_face_armed_at(h, crate::rotation::ROTATION_ACTIVATION_HEIGHT) {
        crate::rotation::referee_bundle_filter(
            &mut pool,
            &st.rotation_seats,
            &st.rotation_bootstrap,
        );
    }
    pool
}

/// VERIFY COMMITTEE activation (owner parameter-locked ruling; GOV/HTLC
/// activation-constant doctrine). ONE pin gates the whole verifier
/// settlement face: the carried seal-vote body segment (encode + decode +
/// the folded vouches-root leaves), the sealing-quorum block validity rule,
/// the by-work payment split in the stake settlement, and the
/// seal-vote challenge tx (admission AND apply both check it). Below the
/// pin every new face is unreachable and every encoding stays
/// byte-identical: the body segment writes zero bytes, the folded root
/// adds zero leaves, and the challenge dispatch arm is dead code (vouch
/// batch face doctrine). `None` would keep every height fail-closed.
/// Changing the constant after launch is a hard fork. The pin lands only
/// after the fleet fully rolls the release that carries it, with the owner
/// sign-off and a sha256 fingerprint of the constants section recorded in
/// the pin commit (same convention as
/// [`STAKE_GATE_CREDIT_ACTIVATION_HEIGHT`]); the exact height may still
/// move before rollout — a constant-value change only.
pub const VERIFY_COMMITTEE_ACTIVATION_HEIGHT: Option<u64> = Some(750);
/// Height-gated verify-committee activation: `false` at every height while
/// [`VERIFY_COMMITTEE_ACTIVATION_HEIGHT`] is `None`; from `Some(a)` on,
/// `height >= a`.
pub fn verify_committee_active_at(height: u64) -> bool {
    verify_committee_active_from(VERIFY_COMMITTEE_ACTIVATION_HEIGHT, height)
}
/// The two-branch core of [`verify_committee_active_at`], separately
/// addressable so the `Some(a)` semantics are unit-testable without
/// touching the shipped constant — same convention as
/// [`stake_gate_credit_active_from`].
pub fn verify_committee_active_from(activation: Option<u64>, height: u64) -> bool {
    match activation {
        Some(a) => height >= a,
        None => false,
    }
}

/// VERIFY DRAW activation (phase 2 of the verifier redesign, spec 61 §5,
/// doc 61 §5: draw + N(h) + Q(h) + weighted payment + miss ladder + the
/// seal-vote lock-age gate): the drawn-committee world — N(h) with
/// N_MAX = 9 and the wire envelope it demands (seal segment budget
/// 64 KiB -> 96 KiB, per-block seal-vote cap 8 -> 9, see
/// [`max_seal_votes_at`]). While it is `None`, or the height is below it,
/// every gated face runs the exact pre-pin arithmetic and keeps the
/// shipped byte face: the cap stays 8, the segment envelope stays
/// 64 KiB, and every encoding is byte-identical (fail-closed dormant,
/// vouch-batch-face doctrine); from `Some(a)` on, every height >= a runs
/// the post-draw face. The regime switches WHOLESALE per block — a block
/// never mixes the pre-pin and post-draw semantics. Arming it is a hard
/// fork and must land in the SAME commit that steps the gossip protocol
/// version 2 -> 3 — the h300 one-commit convention (commit 691ea80c
/// stepped PROTOCOL_VERSION 1 -> 2 together with the batch gates);
/// wire_bin carries a const assertion that refuses to compile if the two
/// ever drift apart. Armed at h6000 by owner ruling (2026-12-21), moved
/// forward to h7000 by the 2026-12-23 owner ruling (forward activation),
/// and re-unified to h6000 by the owner "follow the actual" ruling
/// (2027-01-01 19:48): the fleet's certified lineage carries 6000 and is
/// the only constant the live mainnet ledger was ever replayed against
/// bit-exactly — the 7000 copy was audit-archive residue. It
/// ships in the SAME commit that steps the gossip protocol version, after
/// the fleet fully rolls the release that carries it, with the owner
/// sign-off and a sha256 fingerprint of the constants section recorded in
/// the pin commit (same convention as
/// [`VERIFY_COMMITTEE_ACTIVATION_HEIGHT`]). The exact height is now
/// fixed — changing the constant after launch is a hard fork.
pub const VERIFY_DRAW_HEIGHT: Option<u64> = Some(6000);
/// DRAW-REGIME VINTAGE gate (the replay-compatibility door, owner ruling
/// 2026-12-25 09:29: the vintage activation height is pinned at 10000). WHY it exists: between the draw
/// pin and the fleet's CURRENT production generation the verifier-draw
/// faces evolved WITHOUT a height gate (the B-prune alive-window valve and
/// its seat-math descendants landed straight on the armed segment), so a
/// build carrying them re-derives a DIFFERENT drawn roster and quorum
/// floor over the on-chain history and fails closed on blocks the
/// producing fleet accepted (three shapes, one gate: the 5000 window
/// re-derived 9/6, the 6000 window 4/3, the 7056 window 3/2 — every one
/// harder than the two-vote shape the chain actually carries). The canon
/// for the pre-vintage window is the CHAIN'S OWN RECORDS, not the git
/// tree: every produced block in the armed window carries exactly
/// VERIFY_SEAL_QUORUM valid votes, so the production-generation semantics
/// IS the shipped constant-2 face.
///
/// Semantics (the STAKE_GATE_PARTICIPANT_ONLY Variant A doctrine, applied
/// verbatim): the branch is chosen by the rule effective AT the settled
/// height. Below [`VERIFY_DRAW_VINTAGE_HEIGHT`] the drawn-regime block
/// validity keeps the production-generation face — the draw plan answers
/// the legacy shape (`drawn: None`, quorum floor
/// [`VERIFY_SEAL_QUORUM`], the unfiltered carried-votes admission slice —
/// the exact faces the fleet's live binaries run) and replay stays
/// deterministic against the whole armed history. From the vintage height
/// on the post-hotfix semantics take over (alive-window seat math,
/// `quorum_for(N)` floors, the drawn-roster admission slice).
///
/// DEPLOYMENT COVENANT (owner ruling, fail-closed at the switch): the
/// vintage height is the moment the NEW semantics bind — a pre-hotfix
/// binary still validating at h >= 10000 diverges from a vintage-fixed
/// one (the old binary keeps the production-generation face forever). The
/// ENTIRE fleet must roll the vintage-fixed release BEFORE h=10000 (~38 h
/// from the 2026-12-25 ruling at ~70 s/block); a mixed fleet at the
/// switch height is a hard stop exactly like every activation window
/// before it (h2150/2400/6000/7000 lineage).
pub const VERIFY_DRAW_VINTAGE_HEIGHT: Option<u64> = Some(10000);
/// Height-gated vintage-gate read: `true` while the settled height still
/// runs the production-generation face (strictly below the vintage
/// height; `None` never runs the new semantics at all).
pub fn draw_vintage_active_from(activation: Option<u64>, height: u64) -> bool {
    match activation {
        Some(a) => height < a,
        None => false,
    }
}
/// The shipped-constant wrapper of [`draw_vintage_active_from`].
pub fn draw_vintage_active_at(height: u64) -> bool {
    draw_vintage_active_from(VERIFY_DRAW_VINTAGE_HEIGHT, height)
}
/// Height-gated draw activation: `false` at every height while
/// [`VERIFY_DRAW_HEIGHT`] is `None`; from `Some(a)` on, `height >= a`.
pub fn verify_draw_active_at(height: u64) -> bool {
    verify_draw_active_from(VERIFY_DRAW_HEIGHT, height)
}
/// The two-branch core of [`verify_draw_active_at`], separately
/// addressable so the `Some(a)` semantics are unit-testable without
/// touching the shipped constant — same convention as
/// [`verify_committee_active_from`].
pub fn verify_draw_active_from(activation: Option<u64>, height: u64) -> bool {
    match activation {
        Some(a) => height >= a,
        None => false,
    }
}
/// Verifier admission floor: a seal-vote signer must hold at least this
/// much locked stake at the settled height to be paid (10 tVIDI). A POLICY
/// dial alongside the pin; below it a valid vote earns nothing and its
/// work slice burns with the rest of the floor dust.
pub const VERIFIER_MIN_LOCK: u64 = 10_000_000_000;
/// Sealing quorum: the minimum number of DISTINCT signing keys carrying a
/// valid ok=true seal vote for this height that a body must present at or
/// after the pin (owner 2-of-3 ruling's acceptance face). The drawn
/// committee size itself is producer-side and stays OUT of consensus —
/// only this acceptance floor is a rule.
pub const VERIFY_SEAL_QUORUM: usize = 2;
/// Per-block seal-vote segment cap BELOW the draw pin — the shipped cap.
/// The quorum is 2 and the producer-side committee is 3, so 8 leaves
/// slack for repeat votes while bounding the body share: the worst entry
/// costs [`SEAL_VOTE_MAX_ENTRY_BYTES`] + a 2-byte varint prefix, so
/// 8 x 7,696 = 61,568 <= 64 KiB — the same envelope as the service
/// segment. The cap is a wire face, not a consensus ruling on committee
/// size. From [`VERIFY_DRAW_HEIGHT`] on the cap steps to
/// [`MAX_SEAL_VOTES_DRAW`] — [`max_seal_votes_at`] picks by height.
pub const MAX_SEAL_VOTES: usize = 8;
/// Post-draw per-block seal-vote cap (N_MAX = 9, spec 61 §8.1#1): DERIVED
/// from the widened budget, not hand-picked — the ruled cap against the
/// 96 KiB envelope (worst entry + 2-byte varint prefix). Today
/// min(9, 98304/7696) = 9 — the ruled cap fits, nothing cut, and the
/// envelope keeps margin for the phase-3 adjudication face (9 x 8 KiB =
/// 72 KiB <= 96 KiB, spec 61 §8.1#2 plan a).
pub const MAX_SEAL_VOTES_DRAW: usize = {
    let by_budget = SEAL_SEGMENT_BUDGET_BYTES_DRAW / (SEAL_VOTE_MAX_ENTRY_BYTES + 2);
    let n_max = 9usize;
    if n_max < by_budget {
        n_max
    } else {
        by_budget
    }
};
/// Seal-segment byte envelope BELOW the draw pin (the shipped 64 KiB).
pub const SEAL_SEGMENT_BUDGET_BYTES: usize = 64 * 1024;
/// Seal-segment byte envelope from [`VERIFY_DRAW_HEIGHT`] on (96 KiB —
/// spec 61 §8.1#2 plan a: budget widening over face compression; the
/// ML-DSA-87 signature cannot compress and a face change would be the
/// larger consensus-visible surface).
pub const SEAL_SEGMENT_BUDGET_BYTES_DRAW: usize = 96 * 1024;
/// Height-stepped seal-segment envelope: [`SEAL_SEGMENT_BUDGET_BYTES`]
/// below [`VERIFY_DRAW_HEIGHT`], [`SEAL_SEGMENT_BUDGET_BYTES_DRAW`]
/// at/after it.
pub fn seal_segment_budget_from(activation: Option<u64>, height: u64) -> usize {
    if verify_draw_active_from(activation, height) {
        SEAL_SEGMENT_BUDGET_BYTES_DRAW
    } else {
        SEAL_SEGMENT_BUDGET_BYTES
    }
}
/// Shipped-pin form of [`seal_segment_budget_from`].
pub fn seal_segment_budget_at(height: u64) -> usize {
    seal_segment_budget_from(VERIFY_DRAW_HEIGHT, height)
}
/// Height-stepped per-block seal-vote cap: [`MAX_SEAL_VOTES`] below
/// [`VERIFY_DRAW_HEIGHT`] (byte-identical pre-pin), [`MAX_SEAL_VOTES_DRAW`]
/// at/after it. Both branches carry the derived-cap shape (ruled cap
/// against the budget, worst entry + 2-byte varint prefix), so the
/// envelope assertions below pin the wire arithmetic on both sides of
/// the fork.
pub fn max_seal_votes_from(activation: Option<u64>, height: u64) -> usize {
    if verify_draw_active_from(activation, height) {
        MAX_SEAL_VOTES_DRAW
    } else {
        MAX_SEAL_VOTES
    }
}
/// Shipped-pin form of [`max_seal_votes_from`].
pub fn max_seal_votes_at(height: u64) -> usize {
    max_seal_votes_from(VERIFY_DRAW_HEIGHT, height)
}
/// Envelope pins, both sides of the fork: the shipped cap fits the
/// shipped 64 KiB and the post-pin cap fits 96 KiB, fail-closed at
/// compile time — a future constants edit that bursts either envelope
/// refuses to build instead of silently overflowing the segment.
const _: () = assert!(
    MAX_SEAL_VOTES * (SEAL_VOTE_MAX_ENTRY_BYTES + 2) <= SEAL_SEGMENT_BUDGET_BYTES,
    "pre-draw seal segment must stay inside the shipped 64 KiB envelope"
);
const _: () = assert!(
    MAX_SEAL_VOTES_DRAW * (SEAL_VOTE_MAX_ENTRY_BYTES + 2) <= SEAL_SEGMENT_BUDGET_BYTES_DRAW,
    "post-draw seal segment must stay inside the 96 KiB envelope"
);
/// Joint worst case across the three vouch/seal faces stays inside the
/// body after the draw widening: 163,840 + 98,304 = 262,144 <= 320 KiB —
/// the txs envelope keeps its remainder.
const _: () = assert!(
    SEAL_SEGMENT_BUDGET_BYTES_DRAW
        <= MAX_BLOCK_BYTES - VOUCH_BUDGET_BYTES - SERVICE_VOUCH_BUDGET_BYTES
);
/// Fixed part of the seal-vote face: pk 2592 + seed 32 + nonce LE8 +
/// height LE8 + miner 33 + ok 1 + toks 4xi64 LE 32 + logits 32 + pow 32 +
/// prompt 32 + extras count 1 + duration LE8 + sig 4627.
pub const SEAL_VOTE_WIRE_BYTES: usize =
    keys::PK_LEN + 32 + 8 + 8 + 33 + 1 + 32 + 96 + 1 + 8 + keys::SIG_LEN;
/// Worst-case seal-vote entry: the fixed face + the extras count byte is
/// already inside it, plus the capped extra (seed, logits) pairs — the
/// same additive vouch-work section the verdict signature binds, capped by
/// the shipped forward cap.
pub const SEAL_VOTE_MAX_ENTRY_BYTES: usize = SEAL_VOTE_WIRE_BYTES + SERVICE_VOUCH_MAX_EXTRAS * 64;
/// Per-challenge witness cap (DoS bound): the rule needs >= 2 distinct-key
/// witness votes; 8 bounds the tx payload the same way
/// [`MAX_SERVICE_VOUCHES`] bounds the service face.
pub const MAX_SEAL_CHALLENGE_WITNESSES: usize = 8;

// ———————————————————————————————————————————————————————————————————————————
// Verifier redesign face 1 (doc 61 §3 face 1 + §8.2#2): dynamic MIN_LOCK
// ladder with an only-up ratchet. Pure admission arithmetic — every value
// derives from the locked table and the height alone; consensus-path
// integer discipline throughout (u128 intermediates, floor division, no
// floats, no failure paths: the shift is capped before it is applied).
// ———————————————————————————————————————————————————————————————————————————

/// Dynamic-ladder activation pin (doc 61 §5 phase 1). While it is `None`,
/// or the height is below it, the admission floor is the static
/// [`VERIFIER_MIN_LOCK`]; from `Some(a)` on, every height >= a derives its
/// floor from [`min_lock_at`]'s stepped ladder. The regime switches
/// WHOLESALE per block — a block never mixes the static and the dynamic
/// face. Armed at h7000 in the same commit as the sibling pins (the
/// one-window discipline), re-unified to h6000 by the owner "follow the
/// actual" ruling (2027-01-01 19:48) — the fleet's certified lineage
/// carries 6000 (mainnet ledger replays bit-exactly against it); the
/// 7000 copy was audit-archive residue. Changing the constant after
/// launch is a hard fork.
pub const VERIFIER_MIN_LOCK_HEIGHT: Option<u64> = Some(6000);
/// Height-gated dynamic-ladder activation: `false` at every height while
/// [`VERIFIER_MIN_LOCK_HEIGHT`] is `None`; from `Some(a)` on, `height >= a`.
pub fn min_lock_ladder_active_at(height: u64) -> bool {
    min_lock_ladder_active_from(VERIFIER_MIN_LOCK_HEIGHT, height)
}
/// The two-branch core of [`min_lock_ladder_active_at`], separately
/// addressable so the `Some(a)` semantics are unit-testable without
/// touching the shipped constant — same convention as
/// [`verify_committee_active_from`].
pub fn min_lock_ladder_active_from(activation: Option<u64>, height: u64) -> bool {
    match activation {
        Some(a) => height >= a,
        None => false,
    }
}
/// Dispute/adjudication activation pin (doc 61 §5 phase 3). Gates the
/// strike/blacklist/suspension status face. Below the pin the eligible
/// set is the pure locked-threshold count and every dispute consumer
/// answers its wholesale zero-op (the seal-vote dispute detector, the
/// expanded-adjudication draw and verdicts, the graded penalties); from
/// `Some(a)` on the status leaves join the eligible predicate (the leaves
/// exist structurally from tonight, empty) and the machinery arms.
/// Armed at h7000 in the same commit as the sibling pins, re-unified to
/// h6000 by the owner "follow the actual" ruling (2027-01-01 19:48) —
/// the fleet's certified lineage carries 6000. Changing the constant
/// after launch is a hard fork.
pub const VERIFY_DISPUTE_HEIGHT: Option<u64> = Some(6000);
/// Height-gated dispute-face activation: `false` at every height while
/// [`VERIFY_DISPUTE_HEIGHT`] is `None`; from `Some(a)` on, `height >= a`.
pub fn verify_dispute_active_at(height: u64) -> bool {
    verify_dispute_active_from(VERIFY_DISPUTE_HEIGHT, height)
}
/// The two-branch core of [`verify_dispute_active_at`], separately
/// addressable so the `Some(a)` semantics are unit-testable without
/// touching the shipped constant — same convention as
/// [`verify_committee_active_from`].
pub fn verify_dispute_active_from(activation: Option<u64>, height: u64) -> bool {
    match activation {
        Some(a) => height >= a,
        None => false,
    }
}

/// Three-pin same-window rule (owner A-case ruling, 2026-12-20): the
/// three verifier schedule pins — [`VERIFIER_MIN_LOCK_HEIGHT`],
/// [`VERIFY_DRAW_HEIGHT`] and [`VERIFY_DISPUTE_HEIGHT`] — must ship as
/// ONE window: all three `None` (the valid pre-pin face) or all three
/// `Some` at the SAME height. Any partial arming (one pin set, another
/// `None`) or height mismatch would hand the regimes off mid-flight (a
/// draw without the admission floor it assumes, a dispute face without
/// its roster), so it fails closed: the const guard below refuses the
/// BUILD on a mismatched shipped constant, and
/// [`verify_schedule_pins_consistent`] is the fail-closed startup face
/// both binaries call (the node's genesis main and the auditor's main).
const _: () = assert!(
    verifier_pins_same_window_const(),
    "the three verifier schedule pins must be None together or armed together at the same height (three-pin same-window rule)"
);

/// The compile-time three-pin predicate over the shipped constants (the
/// const guard's probe).
const fn verifier_pins_same_window_const() -> bool {
    match (
        VERIFIER_MIN_LOCK_HEIGHT,
        VERIFY_DRAW_HEIGHT,
        VERIFY_DISPUTE_HEIGHT,
    ) {
        (None, None, None) => true,
        (Some(a), Some(b), Some(c)) => a == b && b == c,
        _ => false,
    }
}

/// The three-pin same-window core over an EXPLICIT pin triple — the
/// separately addressable face so the armed and mismatch arms are
/// unit-testable without touching the shipped constants (the
/// [`verify_committee_active_from`] convention). `Ok(())` on the
/// all-`None` pre-pin face and on a fully armed equal triple; a distinct
/// error string naming the offending pins on ANY partial arming or
/// height mismatch — callers refuse the boot (fail-closed).
pub fn verify_schedule_pins_consistent_from(
    min_lock: Option<u64>,
    draw: Option<u64>,
    dispute: Option<u64>,
) -> Result<(), String> {
    match (min_lock, draw, dispute) {
        (None, None, None) => Ok(()),
        (Some(a), Some(b), Some(c)) if a == b && b == c => Ok(()),
        (min_lock, draw, dispute) => Err(format!(
            "verifier schedule pins are not in the same window (fail-closed): VERIFIER_MIN_LOCK_HEIGHT={min_lock:?}, VERIFY_DRAW_HEIGHT={draw:?}, VERIFY_DISPUTE_HEIGHT={dispute:?} — all three must be None (pre-pin) or Some at the same height"
        )),
    }
}

/// Shipped-pin form of [`verify_schedule_pins_consistent_from`]: the
/// startup face both binaries call at init.
pub fn verify_schedule_pins_consistent() -> Result<(), String> {
    verify_schedule_pins_consistent_from(
        VERIFIER_MIN_LOCK_HEIGHT,
        VERIFY_DRAW_HEIGHT,
        VERIFY_DISPUTE_HEIGHT,
    )
}

#[cfg(test)]
mod schedule_pin_tests {
    use super::*;

    /// The three-pin same-window face over an explicit triple: all-None
    /// is the valid pre-pin face, a fully armed equal triple is valid,
    /// and ANY partial arming or height mismatch fails closed with the
    /// distinct error string. The shipped constants compile through the
    /// const guard (all-None) and [`verify_schedule_pins_consistent`]
    /// answers Ok on them.
    #[test]
    fn three_pin_same_window_faces() {
        assert!(
            verify_schedule_pins_consistent_from(None, None, None).is_ok(),
            "all-None is the valid pre-pin face"
        );
        assert!(
            verify_schedule_pins_consistent_from(Some(750), Some(750), Some(750)).is_ok(),
            "an armed equal triple is valid"
        );
        // partial arming: every one-set and two-set shape refuses
        for (a, b, c) in [
            (Some(750), None, None),
            (None, Some(750), None),
            (None, None, Some(750)),
            (Some(750), Some(750), None),
            (Some(750), None, Some(750)),
            (None, Some(750), Some(750)),
        ] {
            let e = verify_schedule_pins_consistent_from(a, b, c)
                .expect_err("partial arming must fail closed");
            assert!(e.contains("same window"), "{e}");
        }
        // armed but mismatched heights refuse on both mismatch shapes
        let e = verify_schedule_pins_consistent_from(Some(750), Some(751), Some(750))
            .expect_err("a height mismatch must fail closed");
        assert!(e.contains("same window"), "{e}");
        let e = verify_schedule_pins_consistent_from(Some(750), Some(750), Some(999))
            .expect_err("a height mismatch must fail closed");
        assert!(e.contains("same window"), "{e}");
        // the shipped constants sit on the all-None pre-pin face
        assert!(verify_schedule_pins_consistent().is_ok());
    }
}
/// Dynamic admission floor BASE (16 tVIDI): the ladder's shift-0 face. The
/// static [`VERIFIER_MIN_LOCK`] (10 tVIDI) stays the pre-pin floor and is
/// the ratchet floor AT the pin height; the dynamic face never undercuts a
/// floor the chain has already run.
pub const VERIFIER_MIN_LOCK_BASE: u128 = 16_000_000_000;
/// Ladder step: every [`MIN_LOCK_STEP`] members of the eligible set double
/// the floor (the shift is `floor(eligible / MIN_LOCK_STEP)`). Doc 61 face
/// 1 ruling: STEP = 50.
pub const MIN_LOCK_STEP: usize = 50;
/// Ladder shift cap: the floor at most `2^5 x` [`VERIFIER_MIN_LOCK_BASE`]
/// = 512 tVIDI, so the ladder can never price ordinary stakers out of
/// admission entirely.
pub const MIN_LOCK_STEP_MAX: u32 = 5;
/// Lock-age admission floor (doc 61 face 1 lock-age clause): from the draw
/// pin on, a seal-vote signer must have held its CURRENT lock for at least
/// this many blocks before the vote's height — `h - locked_since[signer]
/// >= LOCK_AGE_MIN`. The value deliberately mirrors [`ESCROW_WINDOW`] (64)
/// but is its own constant and its own consumption point: aliasing the two
/// would couple a settlement span bound to a membership-seniority floor.
/// `locked_since` is read as-is (any locked increase resets it — the
/// anti-flash-stake rule — so a top-up restarts the age); no new state.
pub const LOCK_AGE_MIN: u64 = 64;

/// Reference derivation of the admission floor at height `h` (doc 61 face
/// 1 formula + §8.2#2 only-up ratchet). `st` is the PARENT state — the
/// snapshot as it stands at the END of block `h-1` — so the eligible read
/// never self-references block `h`: eligibility at `h` counts the locked
/// table as block `h-1` left it, judged at the floor the PREVIOUS block
/// ran. An address that locks during block `h` becomes eligible at `h+1`.
///
/// Regimes are wholesale per block: below the [`VERIFIER_MIN_LOCK_HEIGHT`]
/// pin (or while it is `None`) the floor is the static
/// [`VERIFIER_MIN_LOCK`]; at/above the pin
/// `MIN_LOCK(h) = max(BASE << min(floor(eligible(h-1)/STEP), STEP_MAX),
/// MIN_LOCK(h-1))`, where `eligible(h-1)` counts addresses locked at least
/// `MIN_LOCK(h-1)` under the eligibility regime of height `h-1` itself.
/// At the pin height the previous floor is the pre-pin static value, so
/// the ladder inherits the legacy 10 tVIDI as its ratchet floor.
///
/// This is the TEST-ONLY REFERENCE face (the G1 ruling, 2026-12-20: the
/// sequential apply loop consumes [`MinLockCarry`] — the same arithmetic,
/// advanced incrementally, state-carried on
/// [`crate::state_v03::StateV03::min_lock_carry`] — never this O(h) walk).
/// The walk re-reads this one snapshot at every step (the historical
/// tables each earlier block ran are not available from a single
/// snapshot), which is exact only while the eligible series has not
/// declined since the pin; the unit suite pins walk == carry stepped from
/// genesis so the two faces stay one arithmetic.
#[cfg(test)]
pub fn min_lock_at(st: &crate::state_v03::StateV03, h: u64) -> u128 {
    min_lock_at_from(VERIFIER_MIN_LOCK_HEIGHT, st, h)
}
/// The two-branch core of [`min_lock_at`], separately addressable so the
/// `Some(a)` semantics are unit-testable without touching the shipped
/// constant — same convention as [`verify_committee_active_from`].
/// TEST-ONLY: production consumers take the [`MinLockCarry`] floor
/// (the G1 ruling) — no walk face may stay reachable outside the test
/// build.
#[cfg(test)]
pub fn min_lock_at_from(
    activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    h: u64,
) -> u128 {
    let Some(pin) = activation else {
        return VERIFIER_MIN_LOCK as u128;
    };
    if h < pin {
        return VERIFIER_MIN_LOCK as u128;
    }
    // Walk the ladder from the pin up. The floor starts at the pre-pin
    // static value: at the pin height the previous floor IS the legacy
    // face, and the ratchet can never undercut what the chain already ran.
    let mut floor = VERIFIER_MIN_LOCK as u128;
    let mut hh = pin;
    while hh <= h {
        // Eligibility read point: the parent table (end of hh-1) judged at
        // the PREVIOUS floor, under the regime of hh-1 itself. At
        // hh == pin this reads the pre-pin block: static threshold,
        // pre-pin regime. The age arm tracks the shipped draw pin — the
        // same signal the production carry steps with (doc 94 §1: one
        // eligible definition; shipped-None keeps the walk legacy).
        let age = verify_draw_active_at(hh.saturating_sub(1));
        // The duty face rides the same arming the production carry steps
        // with (design v3 §5#4, doc 137 §4-②: the ladder reference walk
        // reads the parent window) — the walk and the carry cannot drift.
        let duty_face = gate1_duty_face_at(
            VERIFY_DISPUTE_HEIGHT,
            st,
            floor,
            hh.saturating_sub(1),
            age,
            hh.saturating_sub(1),
        );
        let eligible = eligible_count_at_lock(
            st,
            floor,
            hh.saturating_sub(1),
            age,
            duty_face.as_ref(),
        );
        // `eligible / MIN_LOCK_STEP` is floor division; the shift is
        // capped at MIN_LOCK_STEP_MAX (5) BEFORE the cast, so the shift is
        // always < 128 and `16e9 << 5 = 512e9` cannot overflow u128 — no
        // failure path exists by construction.
        let shift = (eligible / MIN_LOCK_STEP).min(MIN_LOCK_STEP_MAX as usize) as u32;
        let ladder = VERIFIER_MIN_LOCK_BASE << shift;
        floor = ladder.max(floor); // only-up ratchet (doc 61 §8.2#2)
        hh += 1;
    }
    floor
}
/// Eligible-set size for admission/committee arithmetic (doc 61 §8.2#3 +
/// doc 94 §1): addresses whose locked amount is at least `min_lock` on
/// the snapshot `st`, counted under the eligibility regime of height `h`.
/// `h` decides ONLY the regime and the suspension-expiry comparison — the
/// locked table is whatever the snapshot holds (the caller owns the read
/// point: the parent state at the end of the previous block).
///
/// Regimes, wholesale per block: `age_gate` arms the doc 94 §1 lock-age
/// admission (the draw regime's signal — derived from the draw pin at
/// the caller's read height; below it the gate is absent and every
/// establishment passes, byte-identical pre-pin); below the
/// [`VERIFY_DISPUTE_HEIGHT`] pin the set is the pure locked-threshold
/// count; at/above it an address additionally counts only while it is
/// neither blacklisted nor serving a suspension (`suspended_until[addr]
/// > h` — an entry at or below `h` has already served out and the
/// address is eligible again).
pub fn eligible_count_at_lock(
    st: &crate::state_v03::StateV03,
    min_lock: u128,
    h: u64,
    age_gate: bool,
    duty_face: Option<&crate::state_v03::DutyFace<'_>>,
) -> usize {
    eligible_count_at_lock_from(VERIFY_DISPUTE_HEIGHT, st, min_lock, h, age_gate, duty_face)
}
/// The two-branch core of [`eligible_count_at_lock`], separately
/// addressable so the `Some(a)` semantics are unit-testable without
/// touching the shipped constant — same convention as
/// [`verify_committee_active_from`].
pub fn eligible_count_at_lock_from(
    dispute_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    min_lock: u128,
    h: u64,
    age_gate: bool,
    duty_face: Option<&crate::state_v03::DutyFace<'_>>,
) -> usize {
    // THE one eligible-set filter closure: the count, the draw-weight
    // table, the fallback verdict and the ladder carry all walk this
    // single predicate — no count/set drift anywhere, and NO second
    // eligible definition in the draw regime (doc 94 §1: the age arm
    // arms and de-arms with the draw pin everywhere) (the map-taking
    // core lives in [`crate::state_v03::eligible_count_at_lock_maps`;
    // the auditor's replay books consume the same closure over its own
    // leaf maps]). The fourth arm rides `duty_face` (design v3 §2.1):
    // the verifier draw surfaces arm it through [`gate1_duty_face_at`],
    // the duty-sampling faces pass `None` (R1, doc 137 §3.2).
    crate::state_v03::eligible_count_at_lock_maps(
        &st.locked,
        min_lock,
        h,
        dispute_activation,
        age_gate,
        &st.suspended_until,
        &st.blacklist,
        &st.locked_since,
        duty_face,
    ) as usize
}
/// Eligible-set size for the floor block `h` itself runs: addresses locked
/// at least the admission floor on the parent snapshot `st` (end of block
/// `h-1`), under the regime of `h`. TEST-ONLY composite of the reference
/// walk and the count (the G1 ruling: production consumers take the
/// [`MinLockCarry`] floor and call [`eligible_count_at_lock_from`]
/// directly).
#[cfg(test)]
pub fn eligible_count(st: &crate::state_v03::StateV03, h: u64) -> usize {
    eligible_count_from(VERIFIER_MIN_LOCK_HEIGHT, VERIFY_DISPUTE_HEIGHT, VERIFY_DRAW_HEIGHT, st, h)
}
/// The two-branch core of [`eligible_count`], separately addressable so
/// the `Some(a)` semantics are unit-testable without touching the shipped
/// constants — same convention as [`verify_committee_active_from`].
/// TEST-ONLY: the floor comes from the [`min_lock_at_from`] reference
/// walk; production consumers take the [`MinLockCarry`] floor.
#[cfg(test)]
pub fn eligible_count_from(
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    draw_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    h: u64,
) -> usize {
    let min_lock = min_lock_at_from(ladder_activation, st, h);
    let age_gate = verify_draw_active_from(draw_activation, h);
    // TEST-ONLY composite: the duty face arms with the same regime (the
    // valve verdict shared, doc 137 §4-③); the reference composite judges
    // at `h` itself, so the duty window reads `h` (§4-②).
    let duty_face = gate1_duty_face_at(dispute_activation, st, min_lock, h, age_gate, h);
    eligible_count_at_lock_from(dispute_activation, st, min_lock, h, age_gate, duty_face.as_ref())
}
/// Incremental carry of the admission floor for the sequential apply loop
/// (doc 61 face 1 + §8.2#2, the G1 ruling). A block-by-block apply loop
/// cannot afford an O(h) [`min_lock_at`] walk per block; the carry holds
/// the floor the chain is running and [`MinLockCarry::step`] advances it
/// one block at a time against each block's own parent state — the
/// arithmetic the replay actually runs, and when stepped from genesis it
/// reproduces the exact historical floor. The carry lives on
/// [`crate::state_v03::StateV03::min_lock_carry`] as consensus wiring
/// state: it starts at the static [`VERIFIER_MIN_LOCK`] (the pre-pin
/// face) and is stepped as the transition's first statement. It is
/// deliberately fold-EXCLUDED from the state root (§8.2#2: the genesis
/// recursion re-derives the carry on every replay, the same
/// root-exclusion discipline as the pending-verifier-pay bootstrap
/// face; the two carry faces remain fold-excluded — the trigger_count
/// leaf beside them IS committed, the A-case fifth leaf by owner
/// decision 2026-12-20), so roots bind only the spec'd
/// leaves at every height. While the
/// ladder is dormant `step` keeps the carry pinned to that static value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinLockCarry {
    pub value: u128,
}

impl Default for MinLockCarry {
    /// The pre-pin face: the static legacy floor. Every fresh state
    /// (genesis, tests, reset) starts here — the ladder can only ratchet
    /// up from it.
    fn default() -> Self {
        MinLockCarry {
            value: VERIFIER_MIN_LOCK as u128,
        }
    }
}

impl MinLockCarry {
    /// Advance the carry for block `h`. `st` is block `h`'s PARENT state
    /// (end of block `h-1`). While the [`VERIFIER_MIN_LOCK_HEIGHT`] ladder
    /// is dormant the carry stays at the static [`VERIFIER_MIN_LOCK`];
    /// at/above the pin the same stepped arithmetic as [`min_lock_at`]
    /// runs: the eligible read counts the parent table at the floor
    /// currently in force (the carry's own value — the new floor never
    /// self-references), and the result is the only-up ratchet
    /// `max(ladder, carry)`. The count is the SHARED age-gated eligible
    /// count (doc 94 §1: the ladder bands step on the qualified set —
    /// `draw_activation` arms the age face exactly as it arms the draw
    /// plan's own count; below the draw pin the gate is absent and the
    /// count keeps the phase-1 face, byte-identical pre-pin).
    pub fn step(&mut self, st: &crate::state_v03::StateV03, h: u64) {
        self.step_from(VERIFIER_MIN_LOCK_HEIGHT, VERIFY_DRAW_HEIGHT, st, h);
    }
    /// The two-branch core of [`MinLockCarry::step`], separately
    /// addressable so the `Some(a)` semantics are unit-testable without
    /// touching the shipped constant — same convention as
    /// [`verify_committee_active_from`].
    pub fn step_from(
        &mut self,
        activation: Option<u64>,
        draw_activation: Option<u64>,
        st: &crate::state_v03::StateV03,
        h: u64,
    ) {
        if !min_lock_ladder_active_from(activation, h) {
            // Dormant: the floor is the static legacy face regardless of
            // what the carry held (wholesale regime — no dynamic residue).
            self.value = VERIFIER_MIN_LOCK as u128;
            return;
        }
        // Eligibility read point: the parent table (end of h-1) judged at
        // the floor in force (the carry) — the same read [`min_lock_at`]
        // performs at hh == h; the carry just never re-derives the earlier
        // heights. `h.saturating_sub(1)` covers a pin at height 0 (the
        // parent of the genesis block is genesis itself). The age gate
        // arms with the draw regime (doc 94 §1: ONE eligible definition —
        // the ladder, the fallback verdict and the draw plan share it).
        let age_gate = verify_draw_active_from(draw_activation, h);
        // The duty face arms with the same draw regime (design v3 §5#4):
        // the ladder bands step on the qualified set the draw plan sees,
        // the valve verdict shared (doc 137 §4-③); the duty window reads
        // the parent (doc 137 §4-② — ladder step: read h-1).
        let duty_face = gate1_duty_face_at(
            VERIFY_DISPUTE_HEIGHT,
            st,
            self.value,
            h.saturating_sub(1),
            age_gate,
            h.saturating_sub(1),
        );
        let eligible = eligible_count_at_lock(
            st,
            self.value,
            h.saturating_sub(1),
            age_gate,
            duty_face.as_ref(),
        );
        let shift = (eligible / MIN_LOCK_STEP).min(MIN_LOCK_STEP_MAX as usize) as u32;
        let ladder = VERIFIER_MIN_LOCK_BASE << shift;
        self.value = ladder.max(self.value); // only-up ratchet (doc 61 §8.2#2)
    }
}

// ———————————————————————————————————————————————————————————————————————————
// Verifier redesign §8.2#1: the small-eligible-set WHOLESALE fallback. When
// the eligible set of a block — judged at the block's own admission floor —
// holds fewer than VERIFIER_FALLBACK_MIN_ELIGIBLE addresses, the ENTIRE
// admission face of that block reverts to the pre-pin semantics: the legacy
// 10G threshold, no lock-age gate, the legacy 1G roster predicate, quorum 2
// and the 8-cap (all already the shipped statics). The reversion is
// wholesale per block — a fallback block never mixes one reverted face with
// one dynamic face. The predicate is the shared face every admission
// consumer consults (and the face later lines reuse via this contract); the
// alert line gives the operator a greppable trace of each governed block.
// ———————————————————————————————————————————————————————————————————————————

/// Wholesale fallback trigger floor (doc 61 §8.2#1): a block whose eligible
/// set — the addresses locked at least [`min_lock_at`]`(h)` on the parent
/// state — counts fewer than this many members reverts its whole admission
/// face to the pre-pin path. Micro-scale self-appointment is then
/// equivalent to the pre-pin world, accepted as residual risk (owner
/// ruling: the standing legs keep the eligible set above the trigger; the
/// branch is deterministic, replay-unambiguous either way).
pub const VERIFIER_FALLBACK_MIN_ELIGIBLE: usize = 3;

/// Cold-start seal-vote alive window (B-prune hotfix, owner-approved
/// option C, 2026-12-23): a verifier leg is ALIVE for the draw iff some
/// committed block with height in `[h - K, h)` carries one of its valid
/// seal votes (`ok = true`, signer = `addr_bytes_of_pk(pk)`). Pinned to
/// the node tail-body window exactly (`K == TAIL_WINDOW == 128`,
/// asserted at the node side): the ledger compaction invariant keeps
/// records above `tip - TAIL_WINDOW` full on EVERY node (pruned and
/// archive alike), so the window scan and the boot replay's re-derivation
/// of historical plans are both deterministic everywhere — a larger K
/// would cross head-only records and split nodes by local retention.
/// NO env knob: the rollback semantics is a binary rollback, per the
/// hotfix dispatch (owner ruling 2026-12-23).
///
/// NEW-LEG / REVIVAL PATH (the G1 challenger seat, owner-approved option
/// C — this note supersedes the earlier "PERMANENT NEW-LEG LOCKOUT"
/// wording, which described the pre-G1 emergency face and contradicted
/// the shipped challenger seat): an address with no ok vote inside the
/// window never takes an alive seat, but it is NOT locked out — every
/// draw-regime height draws exactly ONE challenger seat from the
/// complement (candidates minus the alive set), so a brand-new validator
/// and a leg offline longer than K blocks both hold a deterministic,
/// lock-weighted path back into the roster. The stale-alive stall
/// (h=7015, 2026-12-24) is closed on the SEAT side: seats draw only
/// from the DELIVERABLE face below — an address whose LATEST ok vote
/// sits inside [`SEAL_VOTE_DELIVERABLE_WINDOW`] — never from a leg gone
/// silent mid-window; a deliverable pool below the floor takes the
/// wholesale fallback (honest degradation), never a draw the seats
/// cannot deliver.
pub const SEAL_VOTE_ALIVE_WINDOW: u64 = 128;

/// The `[h - K, h)` window lower bound of the cold-start seal-vote alive
/// scan (ONE predicate: the node's tail-body scan, its snapshot-tail-votes
/// reader/writer and the auditor mirror all read the same bounds).
pub fn seal_vote_alive_window_lo(h: u64) -> u64 {
    h.saturating_sub(SEAL_VOTE_ALIVE_WINDOW)
}

/// The cold-start alive window membership predicate (the ONE face of the
/// `[h - K, h)` rule: a height contributes to the alive set of `h` iff it
/// sits inside the window).
pub fn in_seal_vote_alive_window(h: u64, bh: u64) -> bool {
    bh < h && bh >= seal_vote_alive_window_lo(h)
}

// --- the DELIVERABLE seat face (hotfix 2026-12-24, the h=7015 stall) ---
//
// The 128-block alive window above answers "voted recently enough to
// stay warm"; drawing SEATS from it still seats legs whose last ok vote
// is up to 127 blocks old — at h=7015 the committee drew its seats onto
// legs that had gone silent mid-window and required=2 drawn votes
// delivered zero answering keys. The seat face therefore consumes the
// DELIVERABLE set: addresses whose LATEST ok vote sits inside the near
// window W = 20. One layer tighter, nothing else moves: the wire face
// (the snapshot tail window stays K = 128 and its bytes are unchanged),
// the quorum arithmetic (quorum_for(n_alive), the quota-neutral
// challenger) and the pool-floor fallback (deliverable < 2 -> the
// wholesale legacy arm) are all untouched — the presence gate only
// decides WHO may occupy a seat. Fail-safe both sides of the draw-pin
// boundary: below the pin no caller wires the set (byte-identical
// pre-pin face); above the pin a deliverable pool under the floor takes
// the existing wholesale fallback — honest degradation, no new dead
// face. The composite edge the adversarial read flagged (presence gate
// x all-pool UNRESOLVED x n_total/required arithmetic) stays closed
// because the quota face never reads the gate: required is
// quorum_for(n_alive) regardless of how the gate split the tables.
pub const SEAL_VOTE_DELIVERABLE_WINDOW: u64 = 20;

/// The `[h - W, h)` near-window lower bound of the deliverable seat scan
/// (ONE predicate: the node's tail-cache scan and the auditor's replay
/// mirror both read the same bounds).
pub fn seal_vote_deliverable_window_lo(h: u64) -> u64 {
    h.saturating_sub(SEAL_VOTE_DELIVERABLE_WINDOW)
}

/// The deliverable seat-window membership predicate (the ONE face of the
/// `[h - W, h)` rule: a block height contributes an address's LATEST ok
/// vote to the deliverable set of `h` iff it sits inside the near
/// window; the address is deliverable iff its latest ok vote is).
pub fn in_seal_vote_deliverable_window(h: u64, bh: u64) -> bool {
    bh < h && bh >= seal_vote_deliverable_window_lo(h)
}

/// One block's contribution to the latest-ok-vote-height map (the
/// deliverable scan's per-address face): the LATEST window height each
/// signer cast an ok vote at, kept as a running max (a rejection
/// verdict contributes nothing, the signer identity is the pure
/// [`addr_bytes_of_pk`] rule). The ONE writer shared by
/// [`seal_vote_deliverable_set`] and the node's tail-cache scan.
pub fn seal_vote_latest_ok_heights_of_block(
    b: &BlockV03,
    out: &mut std::collections::BTreeMap<[u8; 33], u64>,
) {
    let bh = b.header.height;
    for v in &b.body.seal_votes {
        if v.ok {
            let e = out.entry(addr_bytes_of_pk(&v.pk)).or_insert(bh);
            if bh > *e {
                *e = bh;
            }
        }
    }
}

/// The deliverable filter over a latest-height map (the ONE split the
/// node's incremental scan applies): keep the addresses whose latest ok
/// vote sits inside the near window [`in_seal_vote_deliverable_window`].
pub fn seal_vote_deliverable_from_latest(
    latest: &std::collections::BTreeMap<[u8; 33], u64>,
    h: u64,
) -> std::collections::BTreeSet<[u8; 33]> {
    latest
        .iter()
        .filter(|(_, &bh)| in_seal_vote_deliverable_window(h, bh))
        .map(|(&a, _)| a)
        .collect()
}

/// The cold-start DELIVERABLE seat set over the raw block window (ONE
/// implementation, consumed by the auditor's replay mirror; the node's
/// tail-cache scan walks the same predicate incrementally through
/// [`seal_vote_latest_ok_heights_of_block`] +
/// [`seal_vote_deliverable_from_latest`]). `blocks` are the candidate
/// window faces; the function re-checks each block's height against the
/// K-window `[h - K, h)` (the data-source bound, exactly
/// [`seal_vote_alive_set`]'s) so a mis-sliced caller cannot silently
/// widen the source, and membership is the near-window
/// [`in_seal_vote_deliverable_window`] rule. Integer-only, height-pure,
/// deterministic.
pub fn seal_vote_deliverable_set<'a>(
    blocks: impl IntoIterator<Item = &'a BlockV03>,
    h: u64,
) -> std::collections::BTreeSet<[u8; 33]> {
    let mut latest = std::collections::BTreeMap::new();
    for b in blocks {
        if !in_seal_vote_alive_window(h, b.header.height) {
            continue;
        }
        seal_vote_latest_ok_heights_of_block(b, &mut latest);
    }
    seal_vote_deliverable_from_latest(&latest, h)
}

/// One block's contribution to the cold-start alive set: every carried
/// vote with `ok = true` contributes its signer address under the pure
/// [`addr_bytes_of_pk`] rule (a carried rejection verdict contributes
/// nothing). The ONE predicate shared by [`seal_vote_alive_set`] and the
/// snapshot tail-votes writer.
pub fn seal_vote_alive_addrs_of_block(
    b: &BlockV03,
    out: &mut std::collections::BTreeSet<[u8; 33]>,
) {
    for v in &b.body.seal_votes {
        if v.ok {
            out.insert(addr_bytes_of_pk(&v.pk));
        }
    }
}

/// The cold-start alive predicate over the raw block window (ONE
/// implementation, consumed by the node's tail-cache scan and the
/// auditor's replay mirror alike). `blocks` are the candidate window
/// faces; the function itself re-checks each block's height against
/// `[h - K, h)` so a mis-sliced caller cannot silently widen the window.
/// A vote counts only when `ok` (a carried rejection verdict is not
/// service evidence); the signer identity is the pure
/// [`addr_bytes_of_pk`] rule. Integer-only, height-pure, deterministic.
pub fn seal_vote_alive_set<'a>(
    blocks: impl IntoIterator<Item = &'a BlockV03>,
    h: u64,
) -> std::collections::BTreeSet<[u8; 33]> {
    let mut alive = std::collections::BTreeSet::new();
    for b in blocks {
        if !in_seal_vote_alive_window(h, b.header.height) {
            continue;
        }
        seal_vote_alive_addrs_of_block(b, &mut alive);
    }
    alive
}

/// The gate-1 anti-collapse floor (design v3 §5#8, AMENDED by the
/// B-prune hotfix, owner ruling 2026-12-23): the smallest pool the armed
/// filters may leave behind. Lowered 3 -> 2 with the hotfix: a two-leg
/// pool now DRAWS (n = min(committee_size_for(eligible), pool) = 2,
/// q = quorum_for(2) = 2) instead of standing the arm down to the full
/// pool — the prune valve may only ever TIGHTEN the candidate table,
/// never widen it back. Below the floor the height takes the wholesale
/// fallback exit (the same legacy arm the eligible<3 trigger shares) —
/// never a full-pool draw.
pub const GATE1_POOL_FLOOR_MIN: usize = 2;
pub fn gate1_pool_floor_ok(filtered_count: usize) -> bool {
    filtered_count >= GATE1_POOL_FLOOR_MIN
}

/// The gate-1 duty-face decision (design v3 §5#8, doc 137 §4-③): the ONE
/// arming+valve verdict every verifier draw surface consults. `Some`
/// when the draw regime arms the duty arm (caller-supplied `age_gate`,
/// the same `verify_draw_active_from(draw_pin, h)` line every consumer
/// already runs) AND the armed count clears [`gate1_pool_floor_ok`];
/// `None` otherwise — the pre-pin world, or the anti-collapse valve
/// standing the arm down for this height (one greppable alert, the
/// three-arm closure answers). The fallback verdict consumes the SAME
/// decision through the same count (§4-③: the valve and the fallback
/// share one counting face — no second eligible definition anywhere).
/// The `regime_h` / `read_h` split is doc 137 §4-②: the count judges at
/// its own regime height while the duty window reads the consumer's
/// read point (draw plan and ladder step: parent `h-1`; roster and
/// fallback verdict: `h`; adjudication draw: the ride height `h+1`).
pub fn gate1_duty_face_at(
    dispute_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    min_lock: u128,
    regime_h: u64,
    age_gate: bool,
    read_h: u64,
) -> Option<crate::state_v03::DutyFace<'_>> {
    // TEST-ONLY serialization: every consumer of the valve dedup
    // statics (any test driving this face) holds the test lock for the
    // call, so the parallel test threads cannot race the edge/heartbeat
    // asserts. cfg(test) only — production builds take no lock.
    #[cfg(test)]
    gate1_test_lock_acquire();
    #[cfg(test)]
    let _test_lock_guard = Gate1TestLockGuard;
    if !age_gate {
        return None;
    }
    let face =
        crate::state_v03::DutyFace::new(&st.duty_log, read_h, STAKE_GATE_WINDOW_W);
    let armed = eligible_count_at_lock_from(
        dispute_activation,
        st,
        min_lock,
        regime_h,
        true,
        Some(&face),
    );
    if gate1_pool_floor_ok(armed) {
        // UP edge (doc 137 §4-③'s rate discipline): an armed height
        // clears the valve's DOWN latch so a fresh stand-down re-alerts
        // on its DOWN edge instead of waiting out the 100-height
        // heartbeat.
        gate1_valve_recovered();
        return Some(face);
    }
    gate1_valve_alert(regime_h, armed);
    None
}

/// The valve's alert, in the in-tree consensus-warning face (the
/// [`verifier_fallback_alert_at_floor`] family shape: stderr `WARN: `
/// prefix, greppable). Emitted only when the valve actually stands the
/// duty arm down. The cfg(test) counter lets the unit suite pin the
/// fire discipline without touching production builds.
/// TEST-ONLY: serializes the tests that consume the valve dedup
/// statics (they are process-global; the parallel test threads would
/// race the edge/heartbeat asserts). Never taken in production code.
#[cfg(test)]
pub(crate) static GATE1_TEST_LOCK_FREE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);
#[cfg(test)]
thread_local! {
    static GATE1_TEST_LOCK_HELD: std::cell::Cell<u32> = const { std::cell::Cell::new(0u32) };
}
/// TEST-ONLY reentrant spin lock: the same thread reenters freely (a
/// depth counter — nested drive/face calls and an outer test-body guard
/// coexist; the lock frees only when the OUTERMOST holder releases),
/// different threads serialize (the parallel test threads cannot race
/// the valve dedup statics). Never taken in production code.
#[cfg(test)]
pub(crate) fn gate1_test_lock_acquire() {
    GATE1_TEST_LOCK_HELD.with(|held| {
        if held.get() > 0 {
            held.set(held.get() + 1);
            return;
        }
        let mut spins = 0u32;
        while GATE1_TEST_LOCK_FREE
            .compare_exchange(
                true,
                false,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_err()
        {
            spins += 1;
            if spins >= 100_000 {
                std::thread::yield_now();
                spins = 0;
            }
        }
        held.set(1);
    });
}
#[cfg(test)]
pub(crate) fn gate1_test_lock_release() {
    GATE1_TEST_LOCK_HELD.with(|held| {
        let depth = held.get();
        if depth > 0 {
            if depth == 1 {
                GATE1_TEST_LOCK_FREE.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            held.set(depth - 1);
        }
    });
}
#[cfg(test)]
pub(crate) struct Gate1TestLockGuard;
#[cfg(test)]
impl Drop for Gate1TestLockGuard {
    fn drop(&mut self) {
        gate1_test_lock_release();
    }
}

fn gate1_valve_alert(h: u64, armed: usize) {
    // Hotfix 2026-12-24 (WARN flood 11,959 lines / 14 min): every
    // draw-surface re-derivation re-ran the valve at the same height, so
    // the "one greppable alert" intent was punched through by the
    // consumer count. Rate discipline: emit on the DOWN edge (first
    // standing-down height), then at most once per 100-height heartbeat
    // while the valve stays down; the UP edge (an armed height) resets
    // the state so a fresh incident re-alerts immediately. Per-height
    // re-derivations below the last emitted height are silent.
    let was_down = GATE1_VALVE_DOWN.load(std::sync::atomic::Ordering::Relaxed);
    let last_h = GATE1_VALVE_LAST_EMIT_H.load(std::sync::atomic::Ordering::Relaxed);
    if was_down && h <= last_h {
        return; // same-height re-derivation (or a stale read point)
    }
    let heartbeat_due = h.saturating_sub(last_h) >= 100;
    if was_down && !heartbeat_due {
        return;
    }
    GATE1_VALVE_LAST_EMIT_H.store(h, std::sync::atomic::Ordering::Relaxed);
    GATE1_VALVE_DOWN.store(true, std::sync::atomic::Ordering::Relaxed);
    // The cfg(test) counter counts EMITTED lines (the dedup gate above
    // runs first), so the suite's edge/heartbeat asserts read "+1 per
    // emitted line" — the one contract both the S6/S7 and the UP-edge
    // pins state.
    #[cfg(test)]
    GATE1_VALVE_ALERTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    eprintln!(
        "WARN: gate1 duty arm stands down - armed eligible below the committee floor (h={h}, armed={armed})"
    );
}

/// The valve rate-limit state, module-level shared so the DOWN edge
/// ([`gate1_valve_alert`]) and the UP edge ([`gate1_valve_recovered`])
/// touch the SAME statics. The pre-fix form kept a function-local
/// `VALVE_DOWN` inside each — two unrelated statics — so the recovery
/// could never reach the alert's latch (dead code with a dead effect).
static GATE1_VALVE_DOWN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static GATE1_VALVE_LAST_EMIT_H: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The valve's UP edge: an armed height clears the rate-limit state so the
/// next incident re-alerts on its DOWN edge instead of waiting out a
/// heartbeat. Called by [`gate1_duty_face_at`] when the floor clears.
fn gate1_valve_recovered() {
    GATE1_VALVE_DOWN.store(false, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(test)]
static GATE1_VALVE_ALERTS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The shared fallback predicate (doc 61 §8.2#1) at an EXPLICIT floor —
/// the production form (the G1 ruling): TRUE iff the eligible set of
/// snapshot `st`, judged at the SUPPLIED admission floor, counts fewer
/// than [`VERIFIER_FALLBACK_MIN_ELIGIBLE`] addresses under the eligibility
/// regime of `h`. The predicate itself is NOT pin-gated: it is the raw
/// geometric fact about `st` at `h`, and every consumer decides for itself
/// whether a firing predicate changes its face
/// ([`verifier_fallback_governs_at_floor`] is the pin-gated form). The
/// floor is the CALLER-SUPPLIED [`MinLockCarry`] value the block's
/// transition stepped — the state-carried replay face — never a
/// fixed-BASE constant and never a walk re-derivation. The reference/test
/// form that derives the floor from the O(h) walk is
/// [`verifier_fallback_active_from`] (cfg(test)); the predicate logic
/// (floor -> count -> compare) lives ONCE, here.
/// Hotfix metric (2026-12-24): heights whose verdict took the wholesale
/// legacy arm through the valve-down branch (the honest fallback — never
/// the misjudged empty-pool stall). Monotonic per process; a status/log
/// face can read it to distinguish the honest arm from a halt.
pub fn verifier_fallback_activations() -> u64 {
    VERIFIER_FALLBACK_ACTIVATIONS.load(std::sync::atomic::Ordering::Relaxed)
}

static VERIFIER_FALLBACK_ACTIVATIONS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub fn verifier_fallback_active_at_floor(
    dispute_activation: Option<u64>,
    draw_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    min_lock: u128,
    h: u64,
) -> bool {
    // The verdict consumes the SAME eligible definition as the draw plan
    // (doc 94 §1, observer ruling: no second eligible definition exists
    // in the draw regime) — the age gate arms with the draw pin here
    // exactly as it arms the plan's count, so the verdict and the sizing
    // face can never disagree on what "eligible" means. The gate-1 duty
    // face rides the same arming with the anti-collapse valve verdict
    // shared (design v3 §5#8, doc 137 §4-③: the fallback verdict and the
    // valve read ONE counting face); the duty window reads `h` (doc 137
    // §4-② — fallback verdict read point).
    let age_gate = verify_draw_active_from(draw_activation, h);
    let duty_face = gate1_duty_face_at(dispute_activation, st, min_lock, h, age_gate, h);
    // Hotfix 2026-12-24 (6000 stand-down incident): the valve standing the
    // arm down IS the fallback trigger. Before this fix the empty armed
    // set only erased the duty FILTER (face None) and the unfiltered count
    // re-entered here — a pool of >= MIN_ELIGIBLE unfiltered addresses
    // judged the fallback FALSE and the block slid into the draw path with
    // an unreachable quorum (challenger seat + dead legs: the honest stall
    // that halted h=6000). Valve-down now means the height takes the
    // wholesale legacy arm outright — the chain always makes progress,
    // never a draw the resolved seats cannot seat.
    if age_gate && duty_face.is_none() {
        // Hotfix metric (2026-12-24): the honest wholesale-arm fallback is
        // a countable chain event — one increment per valve-down height
        // verdict (the branch is rare by construction, so the counter
        // needs no rate discipline; the loud log is the valve alert's
        // rate-limited DOWN-edge/heartbeat line above).
        VERIFIER_FALLBACK_ACTIVATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return true;
    }
    eligible_count_at_lock_from(
        dispute_activation,
        st,
        min_lock,
        h,
        age_gate,
        duty_face.as_ref(),
    ) < VERIFIER_FALLBACK_MIN_ELIGIBLE
}

/// The walk-derived form of [`verifier_fallback_active_at_floor`] —
/// TEST-ONLY (the G1 ruling: production consumers take the
/// [`MinLockCarry`] floor). The floor is the [`min_lock_at_from`]
/// reference walk over `st` at height `h`'s own admission floor.
#[cfg(test)]
pub fn verifier_fallback_active(st: &crate::state_v03::StateV03, h: u64) -> bool {
    verifier_fallback_active_from(VERIFIER_MIN_LOCK_HEIGHT, VERIFY_DISPUTE_HEIGHT, VERIFY_DRAW_HEIGHT, st, h)
}
/// The two-branch core of [`verifier_fallback_active`], separately
/// addressable so the `Some(a)` semantics are unit-testable without
/// touching the shipped constants — same convention as
/// [`verify_committee_active_from`]. TEST-ONLY.
#[cfg(test)]
pub fn verifier_fallback_active_from(
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    draw_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    h: u64,
) -> bool {
    let floor = min_lock_at_from(ladder_activation, st, h);
    verifier_fallback_active_at_floor(dispute_activation, draw_activation, st, floor, h)
}

/// Whether the wholesale fallback GOVERNS block `h`'s admission face, at
/// an EXPLICIT floor — the production form (the G1 ruling): the phase-1
/// ladder pin is active at `h` AND
/// [`verifier_fallback_active_at_floor`] fires on the SUPPLIED
/// [`MinLockCarry`] floor. Only a governing block reverts a face — below
/// the pin (or while it is `None`) the admission face IS the pre-pin face
/// already, so the fallback is vacuous there and every consumer keeps its
/// exact pre-pin behavior (pre-pin unaffected, wholesale dormancy).
pub fn verifier_fallback_governs_at_floor(
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    draw_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    min_lock: u128,
    h: u64,
) -> bool {
    min_lock_ladder_active_from(ladder_activation, h)
        && verifier_fallback_active_at_floor(
            dispute_activation,
            draw_activation,
            st,
            min_lock,
            h,
        )
}

/// The walk-derived form of [`verifier_fallback_governs_at_floor`] —
/// TEST-ONLY (the G1 ruling: production consumers take the
/// [`MinLockCarry`] floor).
#[cfg(test)]
pub fn verifier_fallback_governs(st: &crate::state_v03::StateV03, h: u64) -> bool {
    verifier_fallback_governs_from(VERIFIER_MIN_LOCK_HEIGHT, VERIFY_DISPUTE_HEIGHT, VERIFY_DRAW_HEIGHT, st, h)
}
/// The two-branch core of [`verifier_fallback_governs`], separately
/// addressable so the `Some(a)` semantics are unit-testable without
/// touching the shipped constants — same convention as
/// [`verify_committee_active_from`]. TEST-ONLY.
#[cfg(test)]
pub fn verifier_fallback_governs_from(
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    draw_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    h: u64,
) -> bool {
    let floor = min_lock_at_from(ladder_activation, st, h);
    verifier_fallback_governs_at_floor(
        ladder_activation,
        dispute_activation,
        draw_activation,
        st,
        floor,
        h,
    )
}

/// The transition's per-block fallback consult (doc 61 §8.2#1), at an
/// EXPLICIT floor — the production form (the G1 ruling): called exactly
/// ONCE per [`crate::state_v03::StateV03::advance_block_v03_duty`]
/// — the single evaluation of the affected block — on the settlement
/// snapshot, the same read the quorum counter, the roster draw and the
/// vote work filter consume for the block. The floor is the
/// state-carried [`MinLockCarry`] value the transition stepped, never a
/// walk re-derivation. Emits the alert-grade warning exactly when the
/// fallback governs the block, in the in-tree consensus-warning face
/// (stderr, `WARN: ` prefix, greppable): `WARN: verifier eligible set
/// below 3 - wholesale fallback to pre-pin admission (h=..., eligible=...)`.
/// Silent below the phase-1 pin — a block there is not affected (its
/// admission face is already the pre-pin face), so the shipped-`None`
/// build stays byte-silent at every height.
pub fn verifier_fallback_alert_at_floor(
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    draw_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    min_lock: u128,
    h: u64,
) {
    // Consult counting first (test seam): the "exactly once per affected
    // block evaluation" discipline is observable in the unit suite even
    // while the shipped pin is `None` and the emission branch is
    // unreachable. The statics exist only under cfg(test) — zero cost and
    // zero state in production builds.
    #[cfg(test)]
    FALLBACK_ALERT_CONSULTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    if !verifier_fallback_governs_at_floor(
        ladder_activation,
        dispute_activation,
        draw_activation,
        st,
        min_lock,
        h,
    ) {
        // UP edge (hotfix 2026-12-24): a governed-again height clears the
        // rate-gate state so a fresh incident re-alerts on its DOWN edge
        // immediately instead of waiting out a heartbeat — the same
        // discipline gate1_valve_alert runs on its valve face.
        FALLBACK_ALERT_DOWN.store(false, std::sync::atomic::Ordering::Relaxed);
        return;
    }
    // The reported eligible is the SAME aged count the verdict judged
    // (doc 94 §1: one eligible definition in the draw regime) — the
    // valve-decided face, one counting face with the verdict (doc 137
    // §4-③); the duty window reads `h` (§4-②).
    let age_gate = verify_draw_active_from(draw_activation, h);
    let duty_face = gate1_duty_face_at(dispute_activation, st, min_lock, h, age_gate, h);
    let eligible = eligible_count_at_lock_from(
        dispute_activation,
        st,
        min_lock,
        h,
        age_gate,
        duty_face.as_ref(),
    );
    // Hotfix 2026-12-24 (WARN flood: 446 lines / 452 blocks tonight —
    // every fallback block re-emitted the identical warning): rate
    // discipline identical to gate1_valve_alert — emit on the DOWN edge
    // (first governed height), then at most once per 100-height
    // heartbeat while the fallback stays governed; the UP edge above
    // resets the state so a fresh incident re-alerts immediately.
    // Same-height re-derivations and sub-heartbeat governed heights are
    // silent; the consult counter above still counts EVERY call (the
    // once-per-block discipline is unchanged — only the eprintln is
    // rate-limited).
    let was_down = FALLBACK_ALERT_DOWN.load(std::sync::atomic::Ordering::Relaxed);
    let last_h = FALLBACK_ALERT_LAST_EMIT_H.load(std::sync::atomic::Ordering::Relaxed);
    if was_down && h <= last_h {
        return; // same-height re-derivation (or a stale read point)
    }
    if was_down && h.saturating_sub(last_h) < 100 {
        return; // inside the heartbeat window
    }
    FALLBACK_ALERT_LAST_EMIT_H.store(h, std::sync::atomic::Ordering::Relaxed);
    FALLBACK_ALERT_DOWN.store(true, std::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    FALLBACK_ALERT_EMISSIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    eprintln!(
        "WARN: verifier eligible set below 3 - wholesale fallback to pre-pin admission (h={h}, eligible={eligible})"
    );
}

/// The fallback alert's rate-gate state (hotfix 2026-12-24, the WARN
/// flood): DOWN while the fallback stays governed, with the height of
/// the last emitted line for the 100-block heartbeat. Process-global,
/// Relaxed-ordered — the gate only shapes the log stream, never
/// consensus.
static FALLBACK_ALERT_DOWN: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static FALLBACK_ALERT_LAST_EMIT_H: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The walk-derived form of [`verifier_fallback_alert_at_floor`] —
/// TEST-ONLY (the G1 ruling: production consumers take the
/// [`MinLockCarry`] floor; the floor is the [`min_lock_at_from`]
/// reference walk over `st`).
#[cfg(test)]
pub fn verifier_fallback_alert_at(st: &crate::state_v03::StateV03, h: u64) {
    verifier_fallback_alert_from(VERIFIER_MIN_LOCK_HEIGHT, VERIFY_DISPUTE_HEIGHT, VERIFY_DRAW_HEIGHT, st, h)
}
/// The two-branch core of [`verifier_fallback_alert_at`], separately
/// addressable so the `Some(a)` semantics are unit-testable without
/// touching the shipped constants — same convention as
/// [`verify_committee_active_from`]. TEST-ONLY.
#[cfg(test)]
pub fn verifier_fallback_alert_from(
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    draw_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    h: u64,
) {
    let floor = min_lock_at_from(ladder_activation, st, h);
    verifier_fallback_alert_at_floor(
        ladder_activation,
        dispute_activation,
        draw_activation,
        st,
        floor,
        h,
    )
}

/// Test-only counter of the transition's fallback consults (cfg(test):
/// process-global, zero presence in production builds). One advance_block
/// call consults exactly once — the single-call-site discipline in
/// [`crate::state_v03::StateV03::advance_block_v03_duty`] is pinned by
/// asserting this counter's per-block delta.
#[cfg(test)]
pub(crate) static FALLBACK_ALERT_CONSULTS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
/// Test-only counter of emitted fallback alerts (cfg(test)). The unit
/// suite cannot capture its own stderr, so the emission branch is observed
/// through this counter; the greppable text itself is pinned by the
/// `eprintln!` format string above.
#[cfg(test)]
pub(crate) static FALLBACK_ALERT_EMISSIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
/// Serializes the tests that observe the alert counters (cargo runs the
/// suite on parallel threads; the counters are process-global).
#[cfg(test)]
pub(crate) static FALLBACK_ALERT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Standalone tx wire cap (RPC submit / gossip MSG_TXS transport boundary) —
/// computed from the worst-case canonical encoding, not guessed. Two worst
/// candidates:
///
/// ```text
/// batch:  kind(1) + from(33) + nonce(<=10) + fee(<=10) + op_count(2)
///         + 256 * (op kind(1) + to(33) + amount(<=10))             = 11,320B
///         + witness 7,220B + len varints(4)                        = 18,544B
/// challenge (kind 10, verify-committee pin): 2 verdict faces
///         + MAX_SEAL_CHALLENGE_WITNESSES witness faces, each at the
///         arithmetic worst SEAL_VOTE_MAX_ENTRY_BYTES (7,694B) + 2B
///         varint prefix                                            = 76,960B
///         + witness 7,220B + counts/varints                        ≈ 84,230B
/// ```
///
/// 96 KiB leaves ~1.16x headroom over the challenge ceiling. The cap is an
/// ADMISSION-FLOOR dial only: the in-block decoder never checks it (per-tx
/// `body_len` + [`MAX_BLOCK_BYTES`] bound there), no kind 0-9 tx exceeds
/// the old 18,544B ceiling, and kind 10 is unreachable below the verify
/// pin — so this pre-pin retune changes no on-chain byte. Anything larger
/// is rejected before any parsing (no allocation driven by attacker-
/// declared lengths).
pub const TX_MAX_BYTES: usize = 96 * 1024;

pub const DOMAIN_ENV: &str = "vidi/mainnet/v0.3/env/v2";
pub const DOMAIN_SEAL: &str = "vidi/mainnet/v0.3/seal/v1";
pub const DOMAIN_SEAL_LEAF: &str = "vidi/mainnet/v0.3/seal/leaf/v1";
pub const DOMAIN_TX: &str = "vidi/mainnet/v0.3/tx/v1";
pub const DOMAIN_VOUCH: &str = "vidi/mainnet/v0.3/vouch/v1";
/// Work-bound vouch domain: the vouch proof-of-work prompt seed is derived
/// as sha256(DOMAIN_VOUCH_WORK || block_hash || signer || work_nonce), so a
/// vouch's forward cannot be precomputed before its target block exists and
/// cannot be reused across signers or heights. Distinct from DOMAIN_VOUCH so
/// a mining unit seed can never stand in for a vouch seed (and vice versa).
pub const DOMAIN_VOUCH_WORK: &str = "vidi/mainnet/v0.3/vouchwork/v1";
/// Claim-digest domain (window-batched face): a REF entry's
/// `claim_digest = sha256(DOMAIN_VOUCH_CLAIM || signer || anchor_hash ||
/// work_nonce || work_logits)` — exactly the signature-covered field set of
/// the FULL face, WITHOUT the signature, so the digest can be rendered for
/// audit independent of any key material. Distinct from every other domain:
/// the digest is the claim table key, the ref hit key and the poisoned-claim
/// key, and it must never collide with a full-face `vouch_id` (which hashes
/// the whole face including the sig) or a mining/vouch seed. Dormant while
/// the batch gate ships `None`.
pub const DOMAIN_VOUCH_CLAIM: &str = "vidi/mainnet/v0.3/vouchclaim/v1";
/// Work-bound vouch target: the claimed unit must clear this many leading
/// zero BITS on its pow digest (same bit-granularity v2 rule as the mining
/// target). 8 bits = ~256 forwards expected per vouch — seconds on a GPU,
/// hours on CPU, so a stake-only address with no compute cannot keep the
/// per-block cadence. PRE-ACTIVATION dial (`VOUCH_ACTIVATION_HEIGHT=None`);
/// frozen once vouches activate.
pub const VOUCH_TARGET_BITS: usize = 8;
/// Post-batch grind target (PROPOSED 4, OWNER-PENDING — a pure economic
/// knob: one grind is 2^bits expected forwards, so 4 bits = 16 expected
/// forwards makes a window-batched producer viable; security stays with the
/// real-work claim + seed-block binding + committee recompute triad).
/// Dormant while the batch gate ships `None`. From the batch activation
/// height on the target is DERIVED per height — never a second shipped
/// spelling of [`VOUCH_TARGET_BITS`]. A 4-bit target honestly accepts an
/// 8-bit claim (`check_target_v2` is a leading-zeros-at-least rule, so the
/// direction is fail-safe).
pub const VOUCH_BATCH_TARGET_BITS: usize = 4;
/// The SINGLE SOURCE of the grind target: the height-derived bits every
/// enforcement point reads (miner grind, verify answer leg, core
/// [`vouch_work_check_at_height`], and the node's answer re-check when it is
/// rewired). Pre-batch heights return the shipped [`VOUCH_TARGET_BITS`]
/// (8); from the batch activation height on, [`VOUCH_BATCH_TARGET_BITS`]
/// (PROPOSED 4). Shipped gate `None` ⇒ 8 at every height — today's constant,
/// byte for byte. The `*_from` variant is the injectable test seam.
pub fn vouch_target_bits_at(height: u64) -> usize {
    vouch_target_bits_from(VOUCH_BATCH_ACTIVATION_HEIGHT, height)
}
/// Two-branch core of [`vouch_target_bits_at`].
pub fn vouch_target_bits_from(activation: Option<u64>, height: u64) -> usize {
    if vouch_batch_active_from(activation, height) {
        VOUCH_BATCH_TARGET_BITS
    } else {
        VOUCH_TARGET_BITS
    }
}
/// The vouch work unit shares the mining unit's frozen shape: a 384-token
/// prompt over the 151936 vocabulary (the same constants as the block unit).
pub const VOUCH_WORK_VOCAB: u64 = 151_936;
pub const VOUCH_WORK_SEQ: usize = 384;
pub const DOMAIN_STATE_LEAF: &str = "vidi/mainnet/v0.3/state/leaf/v1";
pub const DOMAIN_STATE_ROOT: &str = "vidi/mainnet/v0.3/state/root/v1";
/// Shared Merkle leaf/node domains for the four header roots (DECISION, spec §11.10:
/// tree identity comes from the header slot; leaf bytes are already per-tree
/// domain-separated, so one leaf/node pair suffices and keeps the domain table
/// small).
pub const DOMAIN_MERKLE_LEAF: &str = "vidi/mainnet/v0.3/merkle/leaf/v1";
pub const DOMAIN_MERKLE_NODE: &str = "vidi/mainnet/v0.3/merkle/node/v1";

pub const TX_KIND_LOCK: u8 = 0;
pub const TX_KIND_UNLOCK: u8 = 1;
pub const TX_KIND_SEND: u8 = 2;
pub const TX_KIND_BATCH: u8 = 3;
/// Governance tx kinds. Kind-selective payloads with no presence
/// byte — the same wire precedent as BATCH's ops: the payload follows the
/// common fields only when the kind names it.
pub const TX_KIND_GOV_PROPOSE: u8 = 4;
pub const TX_KIND_GOV_VOTE: u8 = 5;
/// Vouch-equivocation challenge: the payload is TWO
/// (header, vouch) pairs proving one signer vouched for two different
/// blocks at the same target height. Evidence is SELF-CONTAINED (the
/// headers bind the heights and recompute both block hashes), so the
/// challenge carries no expiry.
pub const TX_KIND_GOV_CHALLENGE: u8 = 6;

/// HTLC primitives. Absolute-height timeouts: our
/// height math IS the clock, no new time base. Activation is gated by
/// the compile-time [`HTLC_ACTIVATION_HEIGHT`]; admission and apply
/// both check it.
pub const TX_KIND_HTLC_CREATE: u8 = 7;
/// Claim arm: reveals `secret` with sha256(secret) == hash.
pub const TX_KIND_HTLC_CLAIM: u8 = 8;
/// Refund arm: valid at/after the timeout height (exclusive with claim).
pub const TX_KIND_HTLC_REFUND: u8 = 9;

/// Seal-vote challenge (vouch-equivocation template, verify-committee
/// pin-gated): the payload is TWO raw signed verdict faces from ONE signer
/// over the SAME work identity (same height + same request) that conflict —
/// differing ok, or differing result digests — plus >= 2 distinct-key
/// witness verdicts agreeing on the same work identity. The side
/// contradicting the witness majority is falsified and the equivocating
/// signer is slashed. Activation is gated by the compile-time
/// [`VERIFY_COMMITTEE_ACTIVATION_HEIGHT`]; admission and apply both check
/// it (HTLC template).
pub const TX_KIND_CHALLENGE: u8 = 10;

/// HTLC activation (GOV/VOUCH activation-constant doctrine): the
/// activation height is a COMPILE-TIME CONSTANT burned into the release
/// binary — it is NOT a genesis parameter, NOT governable (the GOV
/// doctrine: the activation heights stay outside the governable set) and
/// NOT set by a Forks table. `None` would keep every height fail-closed;
/// `Some(a)` activates from `a` on. Admission AND apply both check.
/// Changing the constant after launch is a hard fork.
///
/// Owner ruling 2026-12-15 (day-one escrow): `Some(1)` — HTLC is live
/// from mainnet block 1.
pub const HTLC_ACTIVATION_HEIGHT: Option<u64> = Some(1);

/// [`HTLC_ACTIVATION_HEIGHT`] verdict for a height: `true` from the
/// activation height on (`Some(1)` — every height >= 1 is live, so HTLC
/// escrows work from mainnet block 1); `None` would keep every height
/// fail-closed.
pub fn htlc_active_at(height: u64) -> bool {
    match HTLC_ACTIVATION_HEIGHT {
        None => false,
        Some(a) => height >= a,
    }
}

/// HTLC DOS caps (rulings 1-3, 2026-11-29).
/// Timeout floor margin: a create's timeout must exceed h + MARGIN
/// (= 10 minutes at the 60 s block target).
pub const HTLC_MIN_TIMEOUT_MARGIN: u64 = 10;
/// Timeout ceiling: 43,200 heights = 30 days at the 60 s block target
/// (TARGET_BLOCK_S). The first draft's "≈10 days @20 s" was a 3x arithmetic
/// error, retired — 30 days is the only public figure.
pub const HTLC_MAX_TIMEOUT: u64 = 43_200;
/// Live-table capacity cap (escrow-face precedent): creates past the cap are
/// loudly refused; the ~100KB state-ceiling note stands.
pub const MAX_HTLC_ACTIVE: usize = 1_024;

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

// ---------------- data types (bytes-native) ----------------

/// Unit of verifiable work (the unit-derived set, protected by recomputation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitV03 {
    pub seed: [u8; 32], // pow_seed_v03 output
    pub nonce: u64,
    pub prompt_sha: [u8; 32],
    pub toks: Vec<i64>, // exactly 4, zigzag varints on the wire
    pub logits_digest: [u8; 32],
    pub pow_digest: [u8; 32], // check_target_v2 input
}

/// One op inside a general batch tx. Op kind codes reuse the tx kind codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchOp {
    Send { to: [u8; 33], amount: u64 },
    Lock { amount: u64 },
    Unlock { amount: u64 },
}

/// The governance payload carried by the GOV tx kinds (WIRE FACE
/// only — the state fields and the proposal/vote lifecycle live in the
/// state module).
/// PROPOSE names the target parameter (a [`crate::gov`] id) and its new
/// value; VOTE names the proposal (= the PROPOSE tx_id) and the direction.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // the wire/audit face is a fixed layout; boxing the evidence variant would move bytes
pub enum GovOp {
    Propose {
        param_id: u8,
        new_value: u16,
    },
    Vote {
        proposal_id: [u8; 32],
        yes: bool,
    },
    /// Equivocation evidence: two (header, vouch) pairs, same
    /// signer, same target height, different block hashes. Pure evidence —
    /// the slash/reward application lives in the state module.
    Challenge {
        header_a: HeaderV03,
        vouch_a: VouchV03,
        header_b: HeaderV03,
        vouch_b: VouchV03,
    },
}

/// HTLC wire fields (reconciled form: one optional struct field on
/// [`TxV03`]; kinds 0-6 always carry `htlc: None` and their byte faces stay
/// unchanged). Naming rule: the reveal is `secret`, never `preimage` — the
/// tx signature's canonical preimage is an unrelated tx_id concept.
/// Only the arm-relevant fields are encoded per kind (wire §2); the rest ride
/// as zero in memory:
/// - CREATE(7): `hash` + `timeout` on the wire (to/amount reuse the send
///   segment; refund goes to `from`, never written).
/// - CLAIM(8): `hash` + `secret`.
/// - REFUND(9): `hash` only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtlcFields {
    pub hash: [u8; 32],   // H = SHA256(secret); carried by all three kinds
    pub secret: [u8; 32], // meaningful on CLAIM only (sha256(secret)==H at apply)
    pub timeout: u64,     // absolute timeout height (CREATE only)
}

/// v0.3 transaction. `first_pk`/`sig` are WITNESS fields: tx_id = sha256(body) and
/// the signature covers chain_id||DOMAIN_TX||body only. `fee` is fail-closed to 0
/// until the Forks table activates fees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxV03 {
    pub kind: u8,                           // TX_KIND_*
    pub from: [u8; 33],                     // address v2 binary
    pub nonce: u64,                         // single nonce (batch included)
    pub fee: u64,                           // genesis: 0 (fail-closed)
    pub to: [u8; 33],                       // send only; zeroed otherwise
    pub amount: u64,                        // lock/unlock/send
    pub ops: Vec<BatchOp>,                  // batch only (1..=256)
    pub gov: Option<GovOp>,                 // gov kinds only; None elsewhere
    pub htlc: Option<HtlcFields>,           // htlc kinds only (7/8/9); None elsewhere
    pub challenge: Option<ChallengeFields>, // challenge kind (10) only; None elsewhere
    pub first_pk: Option<Vec<u8>>,          // witness: first-spend pk for the Step 2 registry
    pub sig: Vec<u8>,                       // witness: ML-DSA-87 over chain_id||DOMAIN_TX||body
}

/// Aggregation seal (§4). Covers ALL canonical blocks mined by `miner` within
/// [first_height, last_height] (non-contiguous), `count` of them, ≤ B.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealV03 {
    pub carries_pk: bool, // flags bit0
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
    /// Work-claim grind input: the vouch unit's prompt seed derives as
    /// sha256(DOMAIN_VOUCH_WORK || block_hash || signer || work_nonce).
    pub work_nonce: [u8; 32],
    /// Work claim: the sha256 digest of the unit's logits rows — forward-
    /// bound, because the only way to produce it is to run the int8 forward
    /// over the derived prompt. The verifier re-runs the forward and refuses
    /// any mismatch; the pow digest is recomputed from the verifier's own
    /// tokens and must clear VOUCH_TARGET_BITS.
    pub work_logits: [u8; 32],
    pub sig: Vec<u8>, // 4627B
}

/// A window-batched REF entry (97 B, [`VOUCH_REF_WIRE_BYTES`]): a pointer to
/// an ALREADY committee-verified claim, carried so the claim keeps counting
/// toward duty inside its validity window without a second forward. The
/// authority is the claim-table hit (the table only ever gains entries a
/// committed first sighting installed), never a re-verified signature — the
/// entry carries no signature at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VouchRefV03 {
    pub signer: [u8; 33],
    /// The claim's anchor block hash (what the FULL face's `block_hash`
    /// names); MUST equal the table record's anchor — the bound-signer /
    /// bound-anchor check refuses a mutated copy with the same digest but a
    /// different signer or anchor (typed reject, not a silent re-credit).
    pub anchor_hash: [u8; 32],
    /// `claim_digest_v03` over the referenced FULL claim — the table key.
    pub claim_digest: [u8; 32],
}

/// Service vouch (stake-gate credit face, doc 39 §6; fail-closed to 0
/// entries until the credit gate): the assembler-witnessed attendance
/// evidence riding the SERVED block's own body — the assembling node of
/// block S records the committee members whose SIGNED verdicts it actually
/// consumed while accepting the hit that became S. The signature is THE
/// CONSUMED VERDICT'S OWN (the frozen `DOM_VR_SIG_V1` preimage over the
/// block's own unit fields — see [`check_service_vouches`]), so the entry
/// is fully self-verifying at replay from chain data alone; attribution is
/// the pure [`addr_bytes_of_pk`] rule. The signature proves KEY KNOWLEDGE,
/// not real-time service — honesty rests on assembler accountability (doc
/// 39 §6.1, ruled 2026-12-18).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceVouchV03 {
    /// ML-DSA-87 verify key of the serving committee member (2592 B).
    pub pk: Vec<u8>,
    /// Must equal the block's own unit logits digest (sig-covered too —
    /// a wrong value is a loud reject, never a trust point).
    pub answer_digest: [u8; 32],
    /// The verdict's additive vouch-work section, AS SIGNED: (seed,
    /// logits_digest) pairs in preimage order; an empty section appends
    /// nothing. Capped at [`SERVICE_VOUCH_MAX_EXTRAS`].
    pub extras: Vec<([u8; 32], [u8; 32])>,
    /// The consumed verdict's own ML-DSA-87 signature (4627 B, ok=true —
    /// a carried rejection signature fails verification by construction).
    pub sig: Vec<u8>,
}

/// One raw signed sealing verdict (verify-committee face). The face is the
/// FULL self-contained verdict: every field the frozen
/// [`keys::DOM_VR_SIG_V1`]-shaped preimage binds rides on the wire, so a
/// carried vote verifies from chain data alone with no block-header
/// context, and the challenge tx can carry two conflicting faces for an
/// ARBITRARY height. The signature is the v2 preimage
/// ([`keys::vr_sig_preimage_v2`]: lead byte 0x02 || the v1 field sequence
/// || duration_ms u64 LE) under the riding pk. `duration_ms` is
/// wall-clock telemetry INSIDE the signature payload only — consensus
/// arithmetic never reads it (owner ruling).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealVoteV03 {
    /// ML-DSA-87 verify key of the voting leg (2592 B). The signer
    /// identity is `addr_bytes_of_pk(pk)` — the same pure rule the
    /// service face uses; the `miner` field names the REQUESTING node,
    /// never the signer.
    pub pk: Vec<u8>,
    pub seed: [u8; 32],
    pub nonce: u64,
    /// The height the verdict was cast for — a carried vote must bind the
    /// settled block's own height.
    pub height: u64,
    pub miner: [u8; 33],
    pub ok: bool,
    /// ok=true: exactly 4 token ids (the preimage builder pins the count).
    /// ok=false: zeroed on both sides through the same builder.
    pub toks: [i64; 4],
    pub logits_digest: [u8; 32],
    pub pow_digest: [u8; 32],
    pub prompt_sha: [u8; 32],
    /// Additive vouch-work section, AS SIGNED (same discipline as the
    /// service face). Capped at [`SERVICE_VOUCH_MAX_EXTRAS`].
    pub extras: Vec<([u8; 32], [u8; 32])>,
    /// Wall-clock verify duration in ms — signature payload only, NEVER
    /// consensus arithmetic.
    pub duration_ms: u64,
    /// ML-DSA-87 over the v2 preimage (4627 B).
    pub sig: Vec<u8>,
}

/// Seal-vote challenge payload (kind 10, verify-committee pin-gated): the
/// equivocation pair plus the witness majority, all raw signed faces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeFields {
    /// The two conflicting verdicts: ONE signer, SAME work identity
    /// (height + seed + nonce + miner + prompt), differing ok or differing
    /// result digests.
    pub verdict_a: SealVoteV03,
    pub verdict_b: SealVoteV03,
    /// Independent-key witness verdicts on the same work identity; the
    /// side contradicting the >= 2 distinct-key majority is falsified.
    /// Capped at [`MAX_SEAL_CHALLENGE_WITNESSES`].
    pub witnesses: Vec<SealVoteV03>,
}

/// One vouch entry in a window-batched body: the FULL claim (first sighting,
/// 4756 B, byte-identical to the pre-batch face) or the 97-byte REF to an
/// already-verified claim. Batch-active heights dispatch per entry on a
/// varint length prefix in the body; pre-batch heights only ever see the
/// legacy fixed-4756 [`VouchV03`] layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VouchEntryV03 {
    /// First sighting: the full grind + signature face, bytes unchanged.
    Full(VouchV03),
    /// Window reference: 97 B, no signature, claim-table-verified.
    Ref(VouchRefV03),
}

impl VouchEntryV03 {
    /// The credited signer — identical accessor across both forms (every
    /// duty face walks this, one shape, no per-form drift).
    pub fn signer(&self) -> &[u8; 33] {
        match self {
            VouchEntryV03::Full(v) => &v.signer,
            VouchEntryV03::Ref(r) => &r.signer,
        }
    }

    /// The claim's anchor block hash (the FULL face's `block_hash` field).
    pub fn anchor_hash(&self) -> &[u8; 32] {
        match self {
            VouchEntryV03::Full(v) => &v.block_hash,
            VouchEntryV03::Ref(r) => &r.anchor_hash,
        }
    }

    /// Wire length of the entry's face: 4756 (Full) or 97 (Ref). The body
    /// varint prefix adds 2 or 1 byte respectively on the wire.
    pub fn wire_len(&self) -> usize {
        match self {
            VouchEntryV03::Full(_) => VOUCH_WIRE_BYTES,
            VouchEntryV03::Ref(_) => VOUCH_REF_WIRE_BYTES,
        }
    }

    /// Total on-wire cost of the entry at a batch-active height: the face
    /// plus its varint length prefix (varint(4756) = 2 B, varint(97) = 1 B).
    pub fn wire_cost(&self) -> usize {
        let face = self.wire_len();
        let prefix = if face < 128 { 1 } else { 2 };
        face + prefix
    }
}

impl From<VouchV03> for VouchEntryV03 {
    fn from(v: VouchV03) -> Self {
        VouchEntryV03::Full(v)
    }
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

/// Body (§2.2) — authenticated by the three roots in the header. The vouch
/// segment holds the DUAL-FORM entries ([`VouchEntryV03`]): at every height
/// under the shipped batch gate the codec only ever produces [`VouchEntryV03::Full`]
/// faces (the legacy fixed-4756 layout, byte-identical); the 97-byte
/// [`VouchEntryV03::Ref`] form exists only at batch-active heights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyV03 {
    pub txs: Vec<TxV03>,
    pub seals: Vec<SealV03>,
    pub vouches: Vec<VouchEntryV03>,
    /// Stake-gate credit face (doc 39 §6): assembler-witnessed service
    /// vouches riding the served block. Empty at every height below the
    /// credit gate — the segment is absent on the wire there.
    pub service_vouches: Vec<ServiceVouchV03>,
    /// Verify-committee face: the sealing verdicts the legs cast on this
    /// block. Absent on the wire at every height below the verify pin —
    /// zero segment bytes, byte-identical encoding. The votes are body
    /// payload committed to NO header root (they exist after the header is
    /// fixed in the single-phase design); their integrity is the per-vote
    /// ML-DSA-87 signature + height binding + the transition-side quorum,
    /// never a header root.
    pub seal_votes: Vec<SealVoteV03>,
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
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let l = level[i];
            let r = if i + 1 < level.len() {
                level[i + 1]
            } else {
                level[i]
            }; // duplicate-last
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
    let mut level: Vec<[u8; 32]> = leaves.iter().map(hash_leaf).collect();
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
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut j = 0;
        while j < level.len() {
            let l = level[j];
            let r = if j + 1 < level.len() {
                level[j + 1]
            } else {
                level[j]
            };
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
            h.update(cur);
        } else {
            h.update(cur);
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
    // kind/payload coherence, fail-closed BOTH directions:
    // only the three GOV kinds may carry a gov payload at all. (The GOV arms
    // below check the matching VARIANT; this guard refuses a payload on
    // every other kind, so pre-governance faces stay byte-identical for
    // gov: None.)
    if t.gov.is_some()
        && !matches!(
            t.kind,
            TX_KIND_GOV_PROPOSE | TX_KIND_GOV_VOTE | TX_KIND_GOV_CHALLENGE
        )
    {
        return Err("gov payload mismatch".into());
    }
    // HTLC mirror of the same rule (wire §4 / HTLC §2), fail-closed both
    // directions: only kinds 7/8/9 may carry htlc fields, and kinds 7/8/9
    // must carry them.
    if t.htlc.is_some()
        && !matches!(
            t.kind,
            TX_KIND_HTLC_CREATE | TX_KIND_HTLC_CLAIM | TX_KIND_HTLC_REFUND
        )
    {
        return Err("htlc payload mismatch".into());
    }
    // Challenge mirror of the same rule, fail-closed both directions: only
    // kind 10 may carry a challenge payload at all (the arm below checks the
    // matching VARIANT).
    if t.challenge.is_some() && t.kind != TX_KIND_CHALLENGE {
        return Err("challenge payload mismatch".into());
    }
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
        TX_KIND_GOV_PROPOSE => {
            if t.to != [0u8; 33] || !t.ops.is_empty() || t.amount != 0 {
                return Err(format!(
                    "tx kind {} must not carry recipient/ops/amount",
                    t.kind
                ));
            }
            match &t.gov {
                Some(GovOp::Propose {
                    param_id,
                    new_value,
                }) => {
                    // payload = param_id(1) + new_value LE(2) = 3B exactly
                    w.bytes(&[*param_id]);
                    w.bytes(&new_value.to_le_bytes());
                }
                _ => return Err("gov payload mismatch".into()),
            }
        }
        TX_KIND_GOV_VOTE => {
            if t.to != [0u8; 33] || !t.ops.is_empty() || t.amount != 0 {
                return Err(format!(
                    "tx kind {} must not carry recipient/ops/amount",
                    t.kind
                ));
            }
            match &t.gov {
                Some(GovOp::Vote { proposal_id, yes }) => {
                    // payload = proposal_id(32) + yes(1) = 33B exactly
                    w.bytes(proposal_id);
                    w.bytes(&[u8::from(*yes)]);
                }
                _ => return Err("gov payload mismatch".into()),
            }
        }
        TX_KIND_GOV_CHALLENGE => {
            if t.to != [0u8; 33] || !t.ops.is_empty() || t.amount != 0 {
                return Err(format!(
                    "tx kind {} must not carry recipient/ops/amount",
                    t.kind
                ));
            }
            match &t.gov {
                Some(GovOp::Challenge {
                    header_a,
                    vouch_a,
                    header_b,
                    vouch_b,
                }) => {
                    // payload = four length-prefixed segments, in order:
                    // header_a, vouch_a, header_b, vouch_b — reusing the
                    // standalone faces verbatim
                    for seg in [
                        encode_header_v03(header_a)?,
                        encode_vouch_v03(vouch_a)?,
                        encode_header_v03(header_b)?,
                        encode_vouch_v03(vouch_b)?,
                    ] {
                        w.varint(seg.len() as u64);
                        w.bytes(&seg);
                    }
                }
                _ => return Err("gov payload mismatch".into()),
            }
        }
        TX_KIND_HTLC_CREATE => {
            // payload = send segment (out_count=1 + to 33B + amount varint,
            // reused verbatim) + hash(32) + timeout varint. The claim
            // recipient lives in `to`, the locked amount in `amount`; refund
            // goes to `from` and is never written. amount >= 1 and the
            // timeout window are apply-face checks (state-dependent).
            if !t.ops.is_empty() {
                return Err("htlc create must not carry ops".into());
            }
            if t.to == [0u8; 33] {
                return Err("htlc create missing recipient".into());
            }
            let f = match t.htlc.as_ref() {
                Some(f) => f,
                None => return Err("htlc payload mismatch".into()),
            };
            w.varint(1); // out_count
            w.bytes(&t.to);
            w.varint(t.amount);
            w.bytes(&f.hash);
            w.varint(f.timeout);
        }
        TX_KIND_HTLC_CLAIM => {
            // payload = hash(32) + secret(32). The payout comes from the
            // state entry, NOT the tx common fields — lazy to/amount on a
            // claim is an ambiguity face and is refused (ruling 6).
            if t.to != [0u8; 33] || t.amount != 0 || !t.ops.is_empty() {
                return Err(format!(
                    "tx kind {} must not carry recipient/ops/amount",
                    t.kind
                ));
            }
            let f = match t.htlc.as_ref() {
                Some(f) => f,
                None => return Err("htlc payload mismatch".into()),
            };
            w.bytes(&f.hash);
            w.bytes(&f.secret);
        }
        TX_KIND_HTLC_REFUND => {
            // payload = hash(32) only; same lazy-field ruling as CLAIM.
            if t.to != [0u8; 33] || t.amount != 0 || !t.ops.is_empty() {
                return Err(format!(
                    "tx kind {} must not carry recipient/ops/amount",
                    t.kind
                ));
            }
            let f = match t.htlc.as_ref() {
                Some(f) => f,
                None => return Err("htlc payload mismatch".into()),
            };
            w.bytes(&f.hash);
        }
        TX_KIND_CHALLENGE => {
            // payload = two varint-prefixed verdict faces (a, b) + a 1-byte
            // witness count + the witness faces. Lazy common fields are an
            // ambiguity face and are refused here (the challenge names no
            // recipient, moves no amount, carries no ops).
            if t.to != [0u8; 33] || t.amount != 0 || !t.ops.is_empty() {
                return Err(format!(
                    "tx kind {} must not carry recipient/ops/amount",
                    t.kind
                ));
            }
            let c = match t.challenge.as_ref() {
                Some(c) => c,
                None => return Err("challenge payload mismatch".into()),
            };
            if c.witnesses.is_empty() || c.witnesses.len() > MAX_SEAL_CHALLENGE_WITNESSES {
                return Err(format!(
                    "challenge witnesses must number 1..={MAX_SEAL_CHALLENGE_WITNESSES}"
                ));
            }
            for v in [&c.verdict_a, &c.verdict_b] {
                let face = seal_vote_face_bytes(v)?;
                w.varint(face.len() as u64);
                w.bytes(&face);
            }
            w.bytes(&[c.witnesses.len() as u8]);
            for v in &c.witnesses {
                let face = seal_vote_face_bytes(v)?;
                w.varint(face.len() as u64);
                w.bytes(&face);
            }
        }
        k => {
            return Err(format!(
                "tx kind {k} is not defined on the v0.3 face (fail-closed)"
            ))
        }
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
/// gov propose/vote/challenge=1, batch = ops count. The gov payload bytes sit
/// inside tx_body_bytes, so the weight already prices them — no second formula.
pub fn tx_weight(t: &TxV03) -> Result<u64, String> {
    let op_count = match t.kind {
        TX_KIND_LOCK
        | TX_KIND_UNLOCK
        | TX_KIND_SEND
        | TX_KIND_GOV_PROPOSE
        | TX_KIND_GOV_VOTE
        | TX_KIND_GOV_CHALLENGE => 1,
        // HTLC carries no ops: weight = body_len (HTLC §2) — the hash/
        // secret/timeout payload bytes are already priced inside body_len.
        // The challenge face is the same shape: verdict payload bytes are
        // priced inside body_len, no ops.
        TX_KIND_HTLC_CREATE | TX_KIND_HTLC_CLAIM | TX_KIND_HTLC_REFUND | TX_KIND_CHALLENGE => 0,
        TX_KIND_BATCH => t.ops.len() as u64,
        k => return Err(format!("tx kind {k} undefined")),
    };
    Ok(tx_body_bytes(t)?.len() as u64 + FEE_WEIGHT_PER_OP * op_count)
}

/// The minimum fee satisfying `fee >= base * tx_weight(tx carrying that fee)`
/// for this tx shape. The fee's own varint length feeds the weight, so a
/// single pass at `base * weight(fee=0)` underpays by base * the varint
/// growth — the value is iterated from 0 to the fixed point instead
/// (converges in <= 3 steps for any realistic base; 8 rounds is a generous
/// cap, and the last iterate is returned if it were somehow reached). ONE
/// implementation for both sides of the wire: the node's admission-floor
/// error face (the client fills `minimum`, re-signs, admits) and
/// the SDK's `fee_from_status` pricing — no client/server drift.
pub fn min_fee_at(base: u64, t: &TxV03) -> Result<u64, String> {
    let mut fee = 0u64;
    for _ in 0..8 {
        let mut probe = t.clone();
        probe.fee = fee;
        let w = tx_weight(&probe)?;
        // overflow is an ERR, never a saturation — a hostile
        // status face (base_fee near u64::MAX) must not silently price a
        // u64::MAX fee; the caller reports the overflow instead of paying it
        let charge = base
            .checked_mul(w)
            .ok_or_else(|| format!("min fee overflow: base {base} x weight {w}"))?;
        if charge == fee {
            return Ok(fee);
        }
        fee = charge;
    }
    Ok(fee)
}

fn encode_tx_witness(w: &mut Writer, t: &TxV03) -> Result<(), String> {
    match &t.first_pk {
        Some(p) => {
            if p.len() != keys::PK_LEN {
                return Err(format!(
                    "first_pk length {} != PK_LEN {}",
                    p.len(),
                    keys::PK_LEN
                ));
            }
            w.bytes(&[0x01]);
            w.bytes(p);
        }
        None => w.bytes(&[0x00]),
    }
    if t.sig.len() != keys::SIG_LEN {
        return Err(format!(
            "sig length {} != SIG_LEN {}",
            t.sig.len(),
            keys::SIG_LEN
        ));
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
    let from: [u8; 33] = br
        .take(33, "tx from")
        .map_err(b2s)?
        .try_into()
        .map_err(|_| "tx from not 33B".to_string())?;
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
        gov: None,
        htlc: None,
        challenge: None,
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
            t.to = br
                .take(33, "tx to")
                .map_err(b2s)?
                .try_into()
                .map_err(|_| "tx to not 33B".to_string())?;
            if t.to[0] != 0x01 {
                return Err("tx to address ver byte != 0x01 (fail-closed)".into());
            }
            t.amount = br.varint("tx amount").map_err(b2s)?;
        }
        TX_KIND_BATCH => {
            let op_count = br.varint("tx op_count").map_err(b2s)? as usize;
            if op_count == 0 || op_count > MAX_BATCH_OPS {
                return Err(format!(
                    "batch op_count {op_count} outside 1..={MAX_BATCH_OPS}"
                ));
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
                        t.ops.push(BatchOp::Lock {
                            amount: br.varint("op amount").map_err(b2s)?,
                        });
                    }
                    TX_KIND_UNLOCK => {
                        t.ops.push(BatchOp::Unlock {
                            amount: br.varint("op amount").map_err(b2s)?,
                        });
                    }
                    k => return Err(format!("batch op kind {k} undefined (fail-closed)")),
                }
            }
        }
        TX_KIND_GOV_PROPOSE => {
            // payload = param_id(1) + new_value LE(2); short read and
            // trailing bytes fail closed in the Reader below.
            let param_id = br.u8("gov param_id").map_err(b2s)?;
            let new_value = u16::from_le_bytes(
                br.take(2, "gov new_value")
                    .map_err(b2s)?
                    .try_into()
                    .map_err(|_| "gov new_value not 2B".to_string())?,
            );
            t.gov = Some(GovOp::Propose {
                param_id,
                new_value,
            });
        }
        TX_KIND_GOV_VOTE => {
            // payload = proposal_id(32) + yes(1); the yes byte is 0x00/0x01
            // only — every other value is a face that was never written by
            // the encoder, so it is refused, not coerced to a bool.
            let proposal_id: [u8; 32] = br
                .take(32, "gov proposal_id")
                .map_err(b2s)?
                .try_into()
                .map_err(|_| "gov proposal_id not 32B".to_string())?;
            let yes = br.u8("gov yes").map_err(b2s)?;
            if yes > 1 {
                return Err(format!(
                    "gov vote yes byte must be 0x00 or 0x01, got {yes:#x}"
                ));
            }
            t.gov = Some(GovOp::Vote {
                proposal_id,
                yes: yes == 1,
            });
        }
        TX_KIND_GOV_CHALLENGE => {
            // payload = four length-prefixed standalone faces, in order:
            // header_a, vouch_a, header_b, vouch_b. Every short
            // read and trailing byte fails closed in the Reader below.
            let read_pair =
                |br: &mut Reader, what: &'static str| -> Result<(HeaderV03, VouchV03), String> {
                    let hlen = br.varint(what).map_err(b2s)? as usize;
                    let hraw = br.take(hlen, what).map_err(b2s)?;
                    let header = decode_header_v03(hraw)?;
                    let vlen = br.varint(what).map_err(b2s)? as usize;
                    let vraw = br.take(vlen, what).map_err(b2s)?;
                    let vouch = decode_vouch_v03(vraw)?;
                    Ok((header, vouch))
                };
            let (header_a, vouch_a) = read_pair(&mut br, "gov challenge A")?;
            let (header_b, vouch_b) = read_pair(&mut br, "gov challenge B")?;
            t.gov = Some(GovOp::Challenge {
                header_a,
                vouch_a,
                header_b,
                vouch_b,
            });
        }
        TX_KIND_HTLC_CREATE => {
            // wire = send segment (out_count=1, to, amount) + hash + timeout;
            // mirrors the encoder arm byte for byte. Static shape checks live
            // on the encode face; amount >= 1 / recipient nonzero / timeout
            // window are apply-face checks (state- and height-dependent).
            let out_count = br.varint("tx out_count").map_err(b2s)?;
            if out_count != 1 {
                return Err(format!("htlc create out_count must be 1, got {out_count}"));
            }
            t.to = br
                .take(33, "tx to")
                .map_err(b2s)?
                .try_into()
                .map_err(|_| "tx to not 33B".to_string())?;
            if t.to[0] != 0x01 {
                return Err("tx to address ver byte != 0x01 (fail-closed)".into());
            }
            t.amount = br.varint("tx amount").map_err(b2s)?;
            let hash: [u8; 32] = br
                .take(32, "htlc hash")
                .map_err(b2s)?
                .try_into()
                .map_err(|_| "htlc hash not 32B".to_string())?;
            let timeout = br.varint("htlc timeout").map_err(b2s)?;
            t.htlc = Some(HtlcFields {
                hash,
                secret: [0u8; 32],
                timeout,
            });
        }
        TX_KIND_HTLC_CLAIM => {
            // wire = hash(32) + secret(32); short reads and trailing bytes
            // fail closed below. to/amount are structurally zero on this arm
            // (no wire bytes express them) — the lazy-field ruling (6) is
            // enforced on the encode face and re-checked at apply.
            let hash: [u8; 32] = br
                .take(32, "htlc hash")
                .map_err(b2s)?
                .try_into()
                .map_err(|_| "htlc hash not 32B".to_string())?;
            let secret: [u8; 32] = br
                .take(32, "htlc secret")
                .map_err(b2s)?
                .try_into()
                .map_err(|_| "htlc secret not 32B".to_string())?;
            t.htlc = Some(HtlcFields {
                hash,
                secret,
                timeout: 0,
            });
        }
        TX_KIND_HTLC_REFUND => {
            // wire = hash(32) only.
            let hash: [u8; 32] = br
                .take(32, "htlc hash")
                .map_err(b2s)?
                .try_into()
                .map_err(|_| "htlc hash not 32B".to_string())?;
            t.htlc = Some(HtlcFields {
                hash,
                secret: [0u8; 32],
                timeout: 0,
            });
        }
        TX_KIND_CHALLENGE => {
            // wire = two varint-prefixed verdict faces + 1-byte witness
            // count + the witness faces; mirrors the encoder arm. Short
            // reads and trailing bytes fail closed in the Reader below.
            let read_face = |br: &mut Reader| -> Result<SealVoteV03, String> {
                let face_len = br.varint("challenge face_len").map_err(b2s)? as usize;
                if !(SEAL_VOTE_WIRE_BYTES..=SEAL_VOTE_MAX_ENTRY_BYTES).contains(&face_len) {
                    return Err(format!(
                        "challenge verdict face {face_len} bytes outside the legal arithmetic range (fail-closed)"
                    ));
                }
                decode_seal_vote_face(br, face_len)
            };
            let verdict_a = read_face(&mut br)?;
            let verdict_b = read_face(&mut br)?;
            let wn = br.u8("challenge witnesses_count").map_err(b2s)? as usize;
            if wn == 0 || wn > MAX_SEAL_CHALLENGE_WITNESSES {
                return Err(format!(
                    "challenge witnesses_count {wn} outside 1..={MAX_SEAL_CHALLENGE_WITNESSES}"
                ));
            }
            let mut witnesses = Vec::with_capacity(wn);
            for _ in 0..wn {
                witnesses.push(read_face(&mut br)?);
            }
            t.challenge = Some(ChallengeFields {
                verdict_a,
                verdict_b,
                witnesses,
            });
        }
        k => {
            return Err(format!(
                "tx kind {k} is not defined on the v0.3 face (fail-closed)"
            ))
        }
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

/// Standalone tx wire face (RPC submit / gossip MSG_TXS): exactly the in-block
/// encoding, re-exposed without the block wrapper. Consensus bytes are identical
/// to the block-body form, so a tx_id computed here equals the tx_id once the tx
/// is mined into a block.
pub fn encode_tx_v03(t: &TxV03) -> Result<Vec<u8>, String> {
    let mut w = Writer::new();
    encode_tx(&mut w, t)?;
    if w.out.len() > TX_MAX_BYTES {
        return Err(format!(
            "tx wire {}B exceeds TX_MAX_BYTES={TX_MAX_BYTES}",
            w.out.len()
        ));
    }
    Ok(w.out)
}

/// Standalone tx decode. Length-capped at TX_MAX_BYTES before any parsing,
/// truncation fails closed inside the shared Reader, trailing bytes after the
/// witness segment are rejected (`r.done()`).
pub fn decode_tx_v03(buf: &[u8]) -> Result<TxV03, String> {
    if buf.len() > TX_MAX_BYTES {
        return Err(format!(
            "tx wire {}B exceeds TX_MAX_BYTES={TX_MAX_BYTES}",
            buf.len()
        ));
    }
    let mut r = Reader::new(buf);
    let t = decode_tx(&mut r)?;
    r.done().map_err(b2s)?;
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
            return Err(format!(
                "seal pk length {} != PK_LEN {}",
                pk.len(),
                keys::PK_LEN
            ));
        }
        w.bytes(pk);
    } else if s.pk.is_some() {
        return Err("pk present but carries_pk unset (encode fail-closed)".to_string());
    }
    if s.sig.len() != keys::SIG_LEN {
        return Err(format!(
            "seal sig length {} != SIG_LEN {}",
            s.sig.len(),
            keys::SIG_LEN
        ));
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
    let count = u32::try_from(r.varint("seal count").map_err(b2s)?)
        .map_err(|_| "seal count exceeds u32".to_string())?;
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
    Ok(SealV03 {
        carries_pk,
        miner,
        first_height,
        last_height,
        count,
        block_root,
        pk,
        sig,
    })
}

/// Standalone seal wire cap (miner RPC seal submission transport boundary) —
/// computed from the worst-case canonical encoding, not guessed. Worst seal is
/// `carries_pk` set with u64::MAX-height varints, ML-DSA-87 witness
/// (PK_LEN = 2592, SIG_LEN = 4627):
///
/// ```text
/// flags(1) + miner(33) + first varint(<=10) + last varint(<=10) + count varint(<=10)
///           + block_root(32) + pk(2592) + sig(4627)                    = 7,315B
/// ```
///
/// That ceiling cross-validates against the spec's "Seal ≈ 7.3KB" line item.
/// 8 KiB is the next power-of-two boundary above it (~12% headroom); the wire
/// face is fully frozen (every field fixed-size except the three varints, all
/// counted at max width), so no growth vector exists. Anything larger is
/// rejected before any parsing.
pub const SEAL_MAX_BYTES: usize = 8 * 1024;

/// Standalone seal wire face (miner RPC submission): exactly the in-body
/// encoding, re-exposed without the block wrapper — the body encoder writes
/// `seal_face_bytes` verbatim, so bytes accepted here are byte-identical to
/// the seal once it is mined into a block body.
pub fn encode_seal_v03(s: &SealV03) -> Result<Vec<u8>, String> {
    let out = seal_face_bytes(s)?;
    if out.len() > SEAL_MAX_BYTES {
        return Err(format!(
            "seal wire {}B exceeds SEAL_MAX_BYTES={SEAL_MAX_BYTES}",
            out.len()
        ));
    }
    Ok(out)
}

/// Standalone seal decode. Length-capped at SEAL_MAX_BYTES before any parsing,
/// truncation fails closed inside the shared Reader, trailing bytes after the
/// seal are rejected (`r.done()`).
pub fn decode_seal_v03(buf: &[u8]) -> Result<SealV03, String> {
    if buf.len() > SEAL_MAX_BYTES {
        return Err(format!(
            "seal wire {}B exceeds SEAL_MAX_BYTES={SEAL_MAX_BYTES}",
            buf.len()
        ));
    }
    let mut r = Reader::new(buf);
    let s = decode_seal(&mut r)?;
    r.done().map_err(b2s)?;
    Ok(s)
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
    w.bytes(&v.work_nonce);
    w.bytes(&v.work_logits);
    if v.sig.len() != keys::SIG_LEN {
        return Err(format!(
            "vouch sig length {} != SIG_LEN {}",
            v.sig.len(),
            keys::SIG_LEN
        ));
    }
    w.bytes(&v.sig);
    Ok(w.out)
}

/// vouch_id = sha256(canonical vouch face).
pub fn vouch_id_v03(v: &VouchV03) -> Result<[u8; 32], String> {
    Ok(sha(&vouch_face_bytes(v)?))
}

/// Standalone vouch wire (the `{"vouch"}` RPC transport):
/// exactly [`vouch_face_bytes`], length-pinned to [`VOUCH_MAX_BYTES`].
pub fn encode_vouch_v03(v: &VouchV03) -> Result<Vec<u8>, String> {
    let face = vouch_face_bytes(v)?;
    if face.len() != VOUCH_MAX_BYTES {
        return Err(format!(
            "vouch face is {} bytes, != VOUCH_MAX_BYTES={VOUCH_MAX_BYTES} (fail-closed)",
            face.len()
        ));
    }
    Ok(face)
}

/// Standalone vouch face decode: over-`VOUCH_MAX_BYTES`
/// buffers are refused before any parsing (no allocation driven by
/// attacker-declared lengths); the fixed-size parse plus `r.done()` close
/// the truncated and trailing-byte sides.
pub fn decode_vouch_v03(buf: &[u8]) -> Result<VouchV03, String> {
    if buf.len() > VOUCH_MAX_BYTES {
        return Err(format!(
            "vouch face {} bytes exceeds VOUCH_MAX_BYTES={VOUCH_MAX_BYTES}",
            buf.len()
        ));
    }
    let mut r = Reader::new(buf);
    let signer = take33(&mut r, "vouch signer")?;
    if signer[0] != 0x01 {
        return Err("vouch signer ver byte != 0x01 (fail-closed)".into());
    }
    let block_hash = take32(&mut r, "vouch block_hash")?;
    let work_nonce = take32(&mut r, "vouch work_nonce")?;
    let work_logits = take32(&mut r, "vouch work_logits")?;
    let sig = r.take(keys::SIG_LEN, "vouch sig").map_err(b2s)?.to_vec();
    r.done().map_err(b2s)?;
    Ok(VouchV03 {
        signer,
        block_hash,
        work_nonce,
        work_logits,
        sig,
    })
}

/// The claim digest a REF entry carries: sha256(DOMAIN_VOUCH_CLAIM || signer
/// || anchor_hash || work_nonce || work_logits) — the FULL face's
/// signature-covered field set, without the sig. The ref's authority is the
/// claim-table hit; omitting the sig keeps the digest renderable for audit
/// without key material, and binding the signer makes a copied digest
/// useless for cross-signer duty forgery (the digest IS a function of the
/// signer).
pub fn claim_digest_v03(
    signer: &[u8; 33],
    anchor_hash: &[u8; 32],
    work_nonce: &[u8; 32],
    work_logits: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_VOUCH_CLAIM.as_bytes());
    h.update(signer);
    h.update(anchor_hash);
    h.update(work_nonce);
    h.update(work_logits);
    h.finalize().into()
}

/// [`claim_digest_v03`] over a FULL claim's fields — the claim-table key a
/// committed first sighting installs.
pub fn claim_digest_of_full(v: &VouchV03) -> [u8; 32] {
    claim_digest_v03(&v.signer, &v.block_hash, &v.work_nonce, &v.work_logits)
}

/// Canonical REF face bytes: signer(33) || anchor_hash(32) ||
/// claim_digest(32) — exactly 97 B, infallible (fixed-size fields only).
pub fn vouch_ref_face_bytes(r: &VouchRefV03) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(&r.signer);
    w.bytes(&r.anchor_hash);
    w.bytes(&r.claim_digest);
    debug_assert_eq!(w.out.len(), VOUCH_REF_WIRE_BYTES);
    w.out
}

/// REF leaf id in the vouches root: sha256(0x02 || ref_face). The 0x02 form
/// byte domain-separates the ref leaf from a FULL face's `vouch_id`
/// (sha256(face), whose first face byte is the signer ver byte 0x01): no
/// REF leaf can ever equal a full claim's `vouch_id`, and the root commits
/// the ref's ENTIRE face — signer bytes included — so a mutated ref signer
/// changes the root and cannot ride a header unchanged.
pub fn vouch_ref_id(r: &VouchRefV03) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x02]);
    h.update(vouch_ref_face_bytes(r));
    h.finalize().into()
}

/// Canonical face bytes of a service vouch: pk || answer_digest ||
/// extras_count || extras pairs || sig. Variable length (the extras
/// section rides AS SIGNED), pinned by arithmetic at encode and decode.
pub fn service_vouch_face_bytes(e: &ServiceVouchV03) -> Result<Vec<u8>, String> {
    if e.pk.len() != keys::PK_LEN {
        return Err(format!(
            "service vouch pk {} bytes, != {}",
            e.pk.len(),
            keys::PK_LEN
        ));
    }
    if e.sig.len() != keys::SIG_LEN {
        return Err(format!(
            "service vouch sig {} bytes, != {}",
            e.sig.len(),
            keys::SIG_LEN
        ));
    }
    if e.extras.len() > SERVICE_VOUCH_MAX_EXTRAS {
        return Err(format!(
            "service vouch carries {} extra answers, cap {SERVICE_VOUCH_MAX_EXTRAS}",
            e.extras.len()
        ));
    }
    let mut f = Vec::with_capacity(SERVICE_VOUCH_WIRE_BYTES + 1 + e.extras.len() * 64);
    f.extend_from_slice(&e.pk);
    f.extend_from_slice(&e.answer_digest);
    f.push(e.extras.len() as u8);
    for (seed, logits) in &e.extras {
        f.extend_from_slice(seed);
        f.extend_from_slice(logits);
    }
    f.extend_from_slice(&e.sig);
    Ok(f)
}

/// Leaf id of a service entry in the folded vouches root: the 0x03-domain
/// hash of the face (FULL vouch faces hash the plain face, REF entries the
/// 0x02-domain leaf — 0x03 is the next sibling, no collision).
pub fn service_vouch_leaf_id(e: &ServiceVouchV03) -> Result<[u8; 32], String> {
    let mut h = Sha256::new();
    h.update([0x03]);
    h.update(service_vouch_face_bytes(e)?);
    Ok(h.finalize().into())
}

/// Canonical face bytes of either entry form (FULL = [`vouch_face_bytes`],
/// REF = [`vouch_ref_face_bytes`]).
pub fn vouch_entry_face_bytes(e: &VouchEntryV03) -> Result<Vec<u8>, String> {
    match e {
        VouchEntryV03::Full(v) => vouch_face_bytes(v),
        VouchEntryV03::Ref(r) => Ok(vouch_ref_face_bytes(r)),
    }
}

/// Decode ONE bare entry face — no count byte, no varint prefix (the
/// per-entry form a template's `vouches_echo` carries): length dispatch
/// 97 → REF, 4756 → FULL, any other length is a typed error. The decode
/// counterpart of [`vouch_entry_face_bytes`], with the SAME per-entry
/// dispatch [`decode_vouch_segment_on`] performs inside a batch-active
/// body (same field order, same error texts) — kept adjacent so the two
/// cannot drift; the miner's template-echo parser consumes this to read
/// the dual-form echo without re-implementing the dispatch. Height
/// gating lives with the CALLER: a bare face carries no height, and the
/// miner refuses a REF echo before the batch activation height the same
/// way [`encode_vouch_segment_on`] refuses to write one.
pub fn decode_vouch_entry_face(buf: &[u8]) -> Result<VouchEntryV03, String> {
    match buf.len() {
        VOUCH_REF_WIRE_BYTES => {
            let mut r = Reader::new(buf);
            let signer = take33(&mut r, "vouch signer")?;
            if signer[0] != 0x01 {
                return Err("vouch signer ver byte != 0x01 (fail-closed)".into());
            }
            let anchor_hash = take32(&mut r, "ref anchor_hash")?;
            let claim_digest = take32(&mut r, "ref claim_digest")?;
            r.done().map_err(b2s)?;
            Ok(VouchEntryV03::Ref(VouchRefV03 {
                signer,
                anchor_hash,
                claim_digest,
            }))
        }
        VOUCH_WIRE_BYTES => Ok(VouchEntryV03::Full(decode_vouch_v03(buf)?)),
        other => Err(format!(
            "vouch entry length {other} not in {{{VOUCH_REF_WIRE_BYTES},{VOUCH_WIRE_BYTES}}}"
        )),
    }
}

/// The vouches-root leaf id of either entry form: FULL keeps the existing
/// `vouch_id = sha256(face)` (byte-identical to every pre-batch root), REF
/// uses the 0x02-domain `sha256(0x02 || ref_face)`. ONE helper — assemble
/// and acceptance hash the same leaves, no drift.
pub fn vouch_entry_leaf_id(e: &VouchEntryV03) -> Result<[u8; 32], String> {
    match e {
        VouchEntryV03::Full(v) => vouch_id_v03(v),
        VouchEntryV03::Ref(r) => Ok(vouch_ref_id(r)),
    }
}

/// varint length of a face length as the batch body prefix writes it (u64
/// LEB128, same Writer varint as every other field): <128 → 1 byte, <16384 →
/// 2 bytes. Both legal entry lengths (97, 4756) are fixed under this rule.
fn vouch_entry_prefix_len(face_len: usize) -> usize {
    if face_len < 128 {
        1
    } else {
        2
    }
}

/// Total on-wire cost of one entry at a batch-active height (prefix + face).
pub fn vouch_entry_wire_cost(e: &VouchEntryV03) -> usize {
    vouch_entry_prefix_len(e.wire_len()) + e.wire_len()
}

/// The vouch segment of a body, height-gated. `batch_active == false`
/// (every height under the shipped gate): count byte + fixed-4756 faces —
/// BYTE-IDENTICAL to the pre-batch layout; a REF entry is refused here
/// (fail-closed: a 97 B face inside a fixed-4756 segment would be silent
/// corruption, never written). `batch_active == true`: count byte + per
/// entry a varint face length prefix, decoded by length dispatch.
pub(crate) fn encode_vouch_segment_on(
    w: &mut Writer,
    entries: &[VouchEntryV03],
    batch_active: bool,
) -> Result<(), String> {
    if entries.len() > MAX_VOUCHES {
        return Err(format!(
            "vouches count {} exceeds MAX_VOUCHES={}",
            entries.len(),
            MAX_VOUCHES
        ));
    }
    if !batch_active {
        for e in entries {
            if let VouchEntryV03::Ref(_) = e {
                return Err(
                    "ref-form vouch entry is fail-closed before the batch activation height".into(),
                );
            }
        }
    }
    w.bytes(&[entries.len() as u8]);
    for e in entries {
        let face = vouch_entry_face_bytes(e)?;
        if batch_active {
            w.varint(face.len() as u64);
        }
        w.bytes(&face);
    }
    Ok(())
}

/// Decode counterpart of [`encode_vouch_segment_on`]. `batch_active == false`:
/// the legacy fixed-4756 per-entry read — byte path identical to the
/// pre-batch inline loop (same field order, same error texts). `batch_active
/// == true`: per entry a varint length prefix dispatching 97 → REF, 4756 →
/// FULL; any other length is a typed error.
pub(crate) fn decode_vouch_segment_on(
    r: &mut Reader,
    vouches_count: u32,
    batch_active: bool,
) -> Result<Vec<VouchEntryV03>, String> {
    let vc = r.u8("body vouches_count").map_err(b2s)? as u32;
    if vc != vouches_count {
        return Err(format!(
            "vouches count mismatch header={vouches_count} body={vc}"
        ));
    }
    let mut entries = Vec::with_capacity(vc as usize);
    for _ in 0..vc {
        if batch_active {
            let face_len = r.varint("vouch entry length").map_err(b2s)? as usize;
            match face_len {
                VOUCH_REF_WIRE_BYTES => {
                    let signer = take33(r, "vouch signer")?;
                    if signer[0] != 0x01 {
                        return Err("vouch signer ver byte != 0x01 (fail-closed)".into());
                    }
                    let anchor_hash = take32(r, "ref anchor_hash")?;
                    let claim_digest = take32(r, "ref claim_digest")?;
                    entries.push(VouchEntryV03::Ref(VouchRefV03 {
                        signer,
                        anchor_hash,
                        claim_digest,
                    }));
                }
                VOUCH_WIRE_BYTES => {
                    entries.push(VouchEntryV03::Full(decode_vouch_body_entry(r)?));
                }
                other => {
                    return Err(format!(
                        "vouch entry length {other} not in {{{VOUCH_REF_WIRE_BYTES},{VOUCH_WIRE_BYTES}}}"
                    ));
                }
            }
        } else {
            entries.push(VouchEntryV03::Full(decode_vouch_body_entry(r)?));
        }
    }
    Ok(entries)
}

/// One legacy-shaped FULL entry read (signer ver-gate + 3 x 32 B + sig) —
/// the exact field order and error texts of the pre-batch inline loop, so
/// the legacy decode path stays byte-identical.
fn decode_vouch_body_entry(r: &mut Reader) -> Result<VouchV03, String> {
    let signer = take33(r, "vouch signer")?;
    if signer[0] != 0x01 {
        return Err("vouch signer ver byte != 0x01 (fail-closed)".into());
    }
    let block_hash = take32(r, "vouch block_hash")?;
    let work_nonce = take32(r, "vouch work_nonce")?;
    let work_logits = take32(r, "vouch work_logits")?;
    let sig = r.take(keys::SIG_LEN, "vouch sig").map_err(b2s)?.to_vec();
    Ok(VouchV03 {
        signer,
        block_hash,
        work_nonce,
        work_logits,
        sig,
    })
}

/// Byte-slice form of the segment encoder (public: integration tests and the
/// node's template face build segments without owning the crate-internal
/// Writer).
/// Height-gated SERVICE segment encoder (mirror of the vouch segment, doc
/// 39 §6.2): below the credit gate the segment is ABSENT — zero bytes,
/// every encoding byte-identical — and a caller handing entries there is a
/// loud bug; at-gate it is a 1-byte count + varint-prefixed faces. No
/// header count: the segment owns its count byte, the header layout is
/// untouched.
pub(crate) fn encode_service_segment_on(
    w: &mut Writer,
    entries: &[ServiceVouchV03],
    credit_active: bool,
) -> Result<(), String> {
    if entries.len() > MAX_SERVICE_VOUCHES {
        return Err(format!(
            "service vouches count {} exceeds MAX_SERVICE_VOUCHES={}",
            entries.len(),
            MAX_SERVICE_VOUCHES
        ));
    }
    if !credit_active {
        if !entries.is_empty() {
            return Err("service vouches are fail-closed until the credit gate activates".into());
        }
        return Ok(());
    }
    w.bytes(&[entries.len() as u8]);
    for e in entries {
        let face = service_vouch_face_bytes(e)?;
        w.varint(face.len() as u64);
        w.bytes(&face);
    }
    Ok(())
}

/// Segment decoder (mirror): below-gate reads NOTHING (an at-gate block's
/// trailing segment then fails the block-level `done()` — the semantic
/// fork is fail-closed); at-gate reads count + entries. The face length is
/// arithmetic-pinned from the decoded extras count before anything is
/// accepted.
pub(crate) fn decode_service_segment_on(
    r: &mut Reader,
    credit_active: bool,
) -> Result<Vec<ServiceVouchV03>, String> {
    if !credit_active {
        return Ok(Vec::new());
    }
    let n = r.u8("body service_vouches_count").map_err(b2s)? as usize;
    if n > MAX_SERVICE_VOUCHES {
        return Err(format!(
            "service vouches count {n} exceeds MAX_SERVICE_VOUCHES={MAX_SERVICE_VOUCHES}"
        ));
    }
    let mut entries = Vec::with_capacity(n);
    for _ in 0..n {
        let face_len = r.varint("service vouch length").map_err(b2s)? as usize;
        if !(SERVICE_VOUCH_WIRE_BYTES + 1..=SERVICE_VOUCH_MAX_ENTRY_BYTES).contains(&face_len) {
            return Err(format!(
                "service vouch face {face_len} bytes outside the legal arithmetic range (fail-closed)"
            ));
        }
        let pk = r
            .take(keys::PK_LEN, "service vouch pk")
            .map_err(b2s)?
            .to_vec();
        let answer_digest = take32(r, "service vouch answer_digest")?;
        let extras_n = r.u8("service vouch extras count").map_err(b2s)? as usize;
        if extras_n > SERVICE_VOUCH_MAX_EXTRAS {
            return Err(format!(
                "service vouch carries {extras_n} extra answers, cap {SERVICE_VOUCH_MAX_EXTRAS}"
            ));
        }
        let expected = SERVICE_VOUCH_WIRE_BYTES + 1 + extras_n * 64;
        if face_len != expected {
            return Err(format!(
                "service vouch face {face_len} bytes != arithmetic expectation {expected} (fail-closed)"
            ));
        }
        let mut extras = Vec::with_capacity(extras_n);
        for _ in 0..extras_n {
            let seed = take32(r, "service extra seed")?;
            let logits = take32(r, "service extra logits")?;
            extras.push((seed, logits));
        }
        let sig = r
            .take(keys::SIG_LEN, "service vouch sig")
            .map_err(b2s)?
            .to_vec();
        entries.push(ServiceVouchV03 {
            pk,
            answer_digest,
            extras,
            sig,
        });
    }
    Ok(entries)
}

// ---------------- seal votes (verify-committee face) ----------------

/// Canonical face bytes of one raw sealing verdict (see [`SealVoteV03`]):
/// pk(2592) || seed(32) || nonce LE(8) || height LE(8) || miner(33) ||
/// ok(1) || toks 4xi64 LE(32) || logits(32) || pow(32) || prompt(32) ||
/// extras count(1) + 64 B per pair || duration LE(8) || sig(4627). The
/// fixed LE8 layout mirrors the signed preimage byte for byte, which makes
/// the face length arithmetic-pinned from the extras count alone.
pub fn seal_vote_face_bytes(e: &SealVoteV03) -> Result<Vec<u8>, String> {
    if e.pk.len() != keys::PK_LEN {
        return Err(format!(
            "seal vote pk {} bytes, != {}",
            e.pk.len(),
            keys::PK_LEN
        ));
    }
    if e.sig.len() != keys::SIG_LEN {
        return Err(format!(
            "seal vote sig {} bytes, != {}",
            e.sig.len(),
            keys::SIG_LEN
        ));
    }
    if e.extras.len() > SERVICE_VOUCH_MAX_EXTRAS {
        return Err(format!(
            "seal vote carries {} extra answers, cap {SERVICE_VOUCH_MAX_EXTRAS}",
            e.extras.len()
        ));
    }
    let mut f = Vec::with_capacity(SEAL_VOTE_WIRE_BYTES + e.extras.len() * 64);
    f.extend_from_slice(&e.pk);
    f.extend_from_slice(&e.seed);
    f.extend_from_slice(&e.nonce.to_le_bytes());
    f.extend_from_slice(&e.height.to_le_bytes());
    f.extend_from_slice(&e.miner);
    f.push(u8::from(e.ok));
    for t in &e.toks {
        f.extend_from_slice(&t.to_le_bytes());
    }
    f.extend_from_slice(&e.logits_digest);
    f.extend_from_slice(&e.pow_digest);
    f.extend_from_slice(&e.prompt_sha);
    f.push(e.extras.len() as u8);
    for (seed, logits) in &e.extras {
        f.extend_from_slice(seed);
        f.extend_from_slice(logits);
    }
    f.extend_from_slice(&e.duration_ms.to_le_bytes());
    f.extend_from_slice(&e.sig);
    Ok(f)
}

/// Leaf id of a sealing verdict: the 0x04-domain hash of the face (FULL
/// vouch faces hash the plain face, REF entries the 0x02-domain leaf,
/// service entries the 0x03 leaf — 0x04 is the next sibling, no
/// collision). RESERVED: the seal votes fold into NO header root (they are
/// body payload in the single-phase design — see the no-fold note on
/// [`vouches_root_of_body`]); the helper stays one implementation for any
/// future commitment or audit face that names a verdict.
pub fn seal_vote_leaf_id(e: &SealVoteV03) -> Result<[u8; 32], String> {
    let mut h = Sha256::new();
    h.update([0x04]);
    h.update(seal_vote_face_bytes(e)?);
    Ok(h.finalize().into())
}

/// The v2 preimage a seal vote's signature must verify against, rebuilt
/// from the face's own fields through the ONE shared builder
/// ([`keys::VrSignFields`]) — never a second preimage implementation.
fn seal_vote_v2_preimage(e: &SealVoteV03) -> Result<Vec<u8>, String> {
    let logits_hex = hexs(&e.logits_digest);
    let pow_hex = hexs(&e.pow_digest);
    let prompt_hex = hexs(&e.prompt_sha);
    let f = keys::VrSignFields {
        seed: &e.seed,
        nonce: e.nonce,
        height: e.height,
        miner: &e.miner,
        ok: e.ok,
        toks: &e.toks[..],
        logits_digest_hex: &logits_hex,
        pow_digest_hex: &pow_hex,
        prompt_sha_hex: &prompt_hex,
        extra: &e.extras,
    };
    keys::vr_sig_preimage_v2(&f, e.duration_ms)
}

/// Structural + cryptographic well-formedness of one raw verdict face
/// (ONE implementation for body carriage, quorum, settlement and
/// challenge). The ok=true shape rule is fail-closed: the shared builder
/// zeroes the result-digest slots on the rejection path ONLY, so an
/// ok=true face carrying zeroed digests is a face no real leg could ever
/// have signed. `duration_ms` is verified as signature payload and never
/// read again.
pub fn seal_vote_well_formed(e: &SealVoteV03) -> Result<(), String> {
    if e.pk.len() != keys::PK_LEN {
        return Err(format!(
            "seal vote pk {} bytes, != {}",
            e.pk.len(),
            keys::PK_LEN
        ));
    }
    if e.sig.len() != keys::SIG_LEN {
        return Err(format!(
            "seal vote sig {} bytes, != {}",
            e.sig.len(),
            keys::SIG_LEN
        ));
    }
    if e.extras.len() > SERVICE_VOUCH_MAX_EXTRAS {
        return Err(format!(
            "seal vote carries {} extra answers, cap {SERVICE_VOUCH_MAX_EXTRAS}",
            e.extras.len()
        ));
    }
    if e.ok
        && (e.logits_digest == [0u8; 32] || e.pow_digest == [0u8; 32] || e.prompt_sha == [0u8; 32])
    {
        return Err(
            "ok=true seal vote carries zeroed result digests (never signable, fail-closed)".into(),
        );
    }
    let preimage = seal_vote_v2_preimage(e)?;
    if !keys::verify(&e.pk, &preimage, &e.sig) {
        return Err("seal vote signature does not verify under the riding pk (v2 preimage)".into());
    }
    Ok(())
}

/// A vote counts for height `h` only when it affirms the work (`ok ==
/// true`), binds exactly this height, and is well-formed (structure +
/// v2 signature). This is the single validity definition shared by the
/// quorum rule and the settlement payment filter.
pub fn seal_vote_valid_at(e: &SealVoteV03, h: u64) -> bool {
    e.ok && e.height == h && seal_vote_well_formed(e).is_ok()
}

/// Distinct signing keys carrying a valid ok=true vote for height `h` —
/// the quorum counter behind the block validity rule. Keys are the raw pk
/// bytes; two entries from one key count once here (the settlement's
/// work counting is the separate, per-vote face).
pub fn distinct_valid_seal_vote_keys(votes: &[SealVoteV03], h: u64) -> usize {
    let mut keys = std::collections::HashSet::new();
    for v in votes {
        if seal_vote_valid_at(v, h) {
            keys.insert(v.pk.clone());
        }
    }
    keys.len()
}

/// Lock-age admission for a seal-vote signer at height `h` (doc 61 face 1
/// lock-age clause). Two regimes, wholesale per block: below the
/// [`VERIFY_DRAW_HEIGHT`] pin (or while it is `None`) the gate is absent
/// and EVERY signer passes — byte-identical pre-pin behavior; at/above it
/// the signer's address must carry a `locked_since` entry with
/// `h - since >= LOCK_AGE_MIN`. A missing entry fails CLOSED (the vote is
/// rejected, never guessed admissible) and a `since` above `h` (a snapshot
/// that cannot occur from the apply machine) rejects through the checked
/// subtraction the same way. The entry is consumed as-is: the locked
/// machine resets it on ANY locked increase and removes it when the stake
/// empties or is seized, so no new state and no new maintenance path. A
/// fallback-governed block (doc 61 §8.2#1,
/// [`verifier_fallback_governs`]) reverts the ENTIRE admission face to
/// pre-pin semantics — the gate is part of that face, so every signer
/// passes exactly as below the draw pin: a phase-1 face overrides a
/// phase-2 gate, no mixing inside the block.
pub fn seal_vote_lock_age_ok(st: &crate::state_v03::StateV03, pk: &[u8], h: u64) -> bool {
    seal_vote_lock_age_ok_at_floor(
        VERIFY_DRAW_HEIGHT,
        VERIFIER_MIN_LOCK_HEIGHT,
        VERIFY_DISPUTE_HEIGHT,
        st,
        pk,
        h,
        st.min_lock_carry.value,
    )
}
/// The carry-floor core of the lock-age gate (the G1 ruling): the floor
/// VALUE is caller-supplied — the state-carried [`MinLockCarry`] the
/// transition stepped — while the draw-pin gate, the wholesale-fallback
/// reversion and the raw age arithmetic keep this face's own logic. The
/// walk-derived test form is [`seal_vote_lock_age_ok_from`].
pub fn seal_vote_lock_age_ok_at_floor(
    draw_activation: Option<u64>,
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    pk: &[u8],
    h: u64,
    min_lock: u128,
) -> bool {
    if !verify_draw_active_from(draw_activation, h) {
        return true;
    }
    // Wholesale fallback (doc 61 §8.2#1): no lock-age gate inside a
    // fallback-governed block, regardless of the draw pin. The floor is
    // the supplied carry; the eligible count reads the caller's own
    // snapshot (the applied block-h state at the admission pass — the
    // read point this face has always used).
    if verifier_fallback_governs_at_floor(
        ladder_activation,
        dispute_activation,
        draw_activation,
        st,
        min_lock,
        h,
    ) {
        return true;
    }
    lock_age_floor_ok(st, &addr_bytes_of_pk(pk), h)
}
/// The walk-derived form of [`seal_vote_lock_age_ok_at_floor`] — TEST-ONLY
/// (the G1 ruling: production consumers take the state-carried
/// [`MinLockCarry`]; the floor here is the [`min_lock_at_from`] reference
/// walk over `st`).
#[cfg(test)]
pub fn seal_vote_lock_age_ok_from(
    draw_activation: Option<u64>,
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    pk: &[u8],
    h: u64,
) -> bool {
    let floor = min_lock_at_from(ladder_activation, st, h);
    seal_vote_lock_age_ok_at_floor(
        draw_activation,
        ladder_activation,
        dispute_activation,
        st,
        pk,
        h,
        floor,
    )
}

/// The RAW lock-age arithmetic at the MAP level — the gate's final arm,
/// pin-free: `h - since >= LOCK_AGE_MIN` for an established address; a
/// missing establishment row fails CLOSED (a locked address without an
/// establishment row is corrupt state) and a `since` above `h` (a
/// snapshot the apply machine cannot produce) fails through the checked
/// subtraction the same way. THE one age implementation: the state-level
/// vote-admission face ([`lock_age_floor_ok`]) and the draw regime's
/// shared eligible predicate (doc 94 §1 — the admission predicate's age
/// arm) both consume it, so the age boundary has one implementation.
pub fn lock_age_ok_at(h: u64, since: Option<u64>) -> bool {
    match since {
        Some(since) => match h.checked_sub(since) {
            Some(age) => age >= LOCK_AGE_MIN,
            None => false,
        },
        None => false,
    }
}

/// The state-aware lock-age face: the raw arithmetic of
/// [`lock_age_ok_at`] over the state's establishment book. The pin and
/// fallback GATING lives in [`seal_vote_lock_age_ok_from`]; this face is
/// what both it and the auditor's replay mirror consume.
pub fn lock_age_floor_ok(
    st: &crate::state_v03::StateV03,
    addr: &[u8; 33],
    h: u64,
) -> bool {
    lock_age_ok_at(h, st.locked_since.get(addr).copied())
}

/// The state-aware vote admission face: the structural validity of
/// [`seal_vote_valid_at`] plus, from the [`VERIFY_DRAW_HEIGHT`] pin on, the
/// lock-age gate of [`seal_vote_lock_age_ok`]. This is the post-pin
/// extension of "the single validity definition" — the quorum rule and the
/// settlement payment filter must both consume it so a lock-age-ineligible
/// vote neither seals a block nor earns work. A fallback-governed block
/// (doc 61 §8.2#1, [`verifier_fallback_governs`]) reverts the whole face
/// to the structural-only pre-pin admission.
pub fn seal_vote_admissible_at(
    st: &crate::state_v03::StateV03,
    e: &SealVoteV03,
    h: u64,
) -> bool {
    seal_vote_admissible_at_floor(
        VERIFY_DRAW_HEIGHT,
        VERIFIER_MIN_LOCK_HEIGHT,
        VERIFY_DISPUTE_HEIGHT,
        st,
        e,
        h,
        st.min_lock_carry.value,
    )
}
/// The carry-floor core of the admission face (the G1 ruling): ONE
/// definition, floor VALUE caller-supplied — the state-carried
/// [`MinLockCarry`] the transition stepped — consumed by the quorum count
/// AND the payment filter alike. The walk-derived test form is
/// [`seal_vote_admissible_at_from`].
pub fn seal_vote_admissible_at_floor(
    draw_activation: Option<u64>,
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    e: &SealVoteV03,
    h: u64,
    min_lock: u128,
) -> bool {
    seal_vote_valid_at(e, h)
        && seal_vote_lock_age_ok_at_floor(
            draw_activation,
            ladder_activation,
            dispute_activation,
            st,
            &e.pk,
            h,
            min_lock,
        )
}
/// The walk-derived form of [`seal_vote_admissible_at_floor`] — TEST-ONLY
/// (the G1 ruling: production consumers take the state-carried
/// [`MinLockCarry`]; the floor here is the [`min_lock_at_from`] reference
/// walk over `st`).
#[cfg(test)]
pub fn seal_vote_admissible_at_from(
    draw_activation: Option<u64>,
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    e: &SealVoteV03,
    h: u64,
) -> bool {
    let floor = min_lock_at_from(ladder_activation, st, h);
    seal_vote_admissible_at_floor(
        draw_activation,
        ladder_activation,
        dispute_activation,
        st,
        e,
        h,
        floor,
    )
}

/// The quorum counter, admission-aware: distinct signing keys carrying a
/// vote that is admissible at `h` under the draw regime of
/// [`seal_vote_admissible_at`]. Below the pin this returns exactly
/// [`distinct_valid_seal_vote_keys`] (the gate passes everyone), so the
/// block-validity rule is byte-identical until the owner pins the draw
/// height; from the pin on, lock-age-ineligible keys stop counting toward
/// [`VERIFY_SEAL_QUORUM`] — that vote is dropped, not the block (the block
/// fails only if the surviving keys no longer meet the quorum). A
/// fallback-governed block (doc 61 §8.2#1, [`verifier_fallback_governs`])
/// reverts to the structural count: the gate passes everyone, exactly as
/// below the draw pin.
pub fn distinct_admissible_seal_vote_keys(
    st: &crate::state_v03::StateV03,
    votes: &[SealVoteV03],
    h: u64,
) -> usize {
    distinct_admissible_seal_vote_keys_at_floor(
        VERIFY_DRAW_HEIGHT,
        VERIFIER_MIN_LOCK_HEIGHT,
        VERIFY_DISPUTE_HEIGHT,
        st,
        votes,
        h,
        st.min_lock_carry.value,
    )
}
/// The carry-floor core of the admission-aware quorum counter (the G1
/// ruling): the floor VALUE is caller-supplied — the state-carried
/// [`MinLockCarry`] the transition stepped. The walk-derived test form is
/// [`distinct_admissible_seal_vote_keys_from`].
pub fn distinct_admissible_seal_vote_keys_at_floor(
    draw_activation: Option<u64>,
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    votes: &[SealVoteV03],
    h: u64,
    min_lock: u128,
) -> usize {
    let mut keys = std::collections::HashSet::new();
    for v in votes {
        if seal_vote_admissible_at_floor(
            draw_activation,
            ladder_activation,
            dispute_activation,
            st,
            v,
            h,
            min_lock,
        ) {
            keys.insert(v.pk.clone());
        }
    }
    keys.len()
}
/// The walk-derived form of [`distinct_admissible_seal_vote_keys_at_floor`]
/// — TEST-ONLY (the G1 ruling: production consumers take the state-carried
/// [`MinLockCarry`]; the floor here is the [`min_lock_at_from`] reference
/// walk over `st`).
#[cfg(test)]
pub fn distinct_admissible_seal_vote_keys_from(
    draw_activation: Option<u64>,
    ladder_activation: Option<u64>,
    dispute_activation: Option<u64>,
    st: &crate::state_v03::StateV03,
    votes: &[SealVoteV03],
    h: u64,
) -> usize {
    let floor = min_lock_at_from(ladder_activation, st, h);
    distinct_admissible_seal_vote_keys_at_floor(
        draw_activation,
        ladder_activation,
        dispute_activation,
        st,
        votes,
        h,
        floor,
    )
}

/// Face-level checks of the carried seal-vote segment (ONE implementation
/// for assemble and acceptance): the pin gate, the height-stepped cap
/// ([`max_seal_votes_at`] — the caller passes the height's cap so the
/// shipped pin stays unit-testable), and per-vote well-formedness. The
/// quorum rule itself lives in the block transition (it must bind replay
/// too).
pub fn check_seal_votes(
    votes: &[SealVoteV03],
    verify_active: bool,
    max_votes: usize,
) -> Result<(), String> {
    if !verify_active && !votes.is_empty() {
        return Err("seal votes are fail-closed until the verify pin activates".into());
    }
    if votes.len() > max_votes {
        return Err(format!(
            "seal votes {} exceed MAX_SEAL_VOTES={}",
            votes.len(),
            max_votes
        ));
    }
    for v in votes {
        seal_vote_well_formed(v)?;
    }
    Ok(())
}

/// The challenge ruling (pure, fail-closed): verify BOTH pair faces and
/// every witness, demand one signer + one work identity + a real conflict,
/// then count the witness majority. Returns the falsified signer's
/// address and the agreed side's pow digest (the idempotency key). A
/// witness that agrees with neither side exactly — or with both — is a
/// malformed challenge and refuses the whole tx, never a guess.
pub fn seal_challenge_falsified(
    a: &SealVoteV03,
    b: &SealVoteV03,
    witnesses: &[SealVoteV03],
) -> Result<([u8; 33], [u8; 32]), String> {
    seal_vote_well_formed(a)?;
    seal_vote_well_formed(b)?;
    if a.pk != b.pk {
        return Err("challenge pair is not one signer's equivocation (pk mismatch)".into());
    }
    let signer_addr = addr_bytes_of_pk(&a.pk);
    if signer_addr[0] != 0x01 {
        return Err("challenge signer address ver byte != 0x01 (fail-closed)".into());
    }
    // Same work identity — the DELEGATED REQUEST: height + seed + nonce +
    // miner. The result slots (logits/pow/prompt) are structurally zeroed
    // on a rejection vote by the shared builder, so they cannot be part of
    // the identity; the faces must additionally CONFLICT on ok or on the
    // result digests (two identical faces are not a crime).
    if a.height != b.height || a.seed != b.seed || a.nonce != b.nonce || a.miner != b.miner {
        return Err("challenge pair does not bind one work identity".into());
    }
    if a.ok == b.ok && a.logits_digest == b.logits_digest && a.pow_digest == b.pow_digest {
        return Err("challenge pair does not conflict".into());
    }
    if witnesses.len() < VERIFY_SEAL_QUORUM {
        return Err(format!(
            "challenge carries {} witnesses, {} distinct agreeing keys required",
            witnesses.len(),
            VERIFY_SEAL_QUORUM
        ));
    }
    if witnesses.len() > MAX_SEAL_CHALLENGE_WITNESSES {
        return Err(format!(
            "challenge witnesses {} exceed MAX_SEAL_CHALLENGE_WITNESSES={}",
            witnesses.len(),
            MAX_SEAL_CHALLENGE_WITNESSES
        ));
    }
    let agrees = |w: &SealVoteV03, v: &SealVoteV03| -> bool {
        w.ok == v.ok
            && (!w.ok || (w.logits_digest == v.logits_digest && w.pow_digest == v.pow_digest))
    };
    let mut agree_a = 0usize;
    let mut agree_b = 0usize;
    let mut seen = std::collections::HashSet::new();
    for w in witnesses {
        seal_vote_well_formed(w)?;
        if w.pk == a.pk {
            return Err("challenge witness key equals the challenged signer (fail-closed)".into());
        }
        if !seen.insert(w.pk.clone()) {
            return Err("duplicate challenge witness key (fail-closed)".into());
        }
        if w.height != a.height || w.seed != a.seed || w.nonce != a.nonce || w.miner != a.miner {
            return Err("challenge witness does not bind the pair's work identity".into());
        }
        let with_a = agrees(w, a);
        let with_b = agrees(w, b);
        if with_a == with_b {
            // agrees with both (impossible on a well-formed pair) or with
            // neither: the testimony is malformed — refuse, never guess
            return Err("challenge witness agrees with neither side exactly (fail-closed)".into());
        }
        if with_a {
            agree_a += 1;
        } else {
            agree_b += 1;
        }
    }
    let (agreed, other, agreed_count, other_count) = if agree_a > agree_b {
        (a, b, agree_a, agree_b)
    } else {
        (b, a, agree_b, agree_a)
    };
    if agreed_count < VERIFY_SEAL_QUORUM || agreed_count <= other_count {
        return Err(format!(
            "challenge witness majority not met: {agree_a} vs {agree_b}, {} distinct agreeing keys required",
            VERIFY_SEAL_QUORUM
        ));
    }
    // The idempotency key names the unit by the AGREED side's pow digest;
    // when the majority affirms a rejection that slot is zeroed, so the
    // claimed (ok=true) face's pow digest names the unit instead (both
    // faces share the work identity by the check above).
    let pow = if agreed.ok {
        agreed.pow_digest
    } else {
        other.pow_digest
    };
    Ok((signer_addr, pow))
}

/// The work identity a seal vote binds (doc 61 face 6 step 1): seed + nonce +
/// miner + prompt_sha — the same four fields the settlement's work-identity
/// dedup already keys on (the `SeenWork` tuple in the stake settlement),
/// and the same delegated request the challenge face names. The height is
/// NOT part of the struct: detection runs inside ONE block, where every
/// carried face is height-bound by the caller's filter, so the identity is
/// the (constant-height) unit the committee recompute answers. Field order
/// is the sort order — the dispute list is emitted in this byte order,
/// deterministic on every machine.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SealWorkIdentity {
    pub seed: [u8; 32],
    pub nonce: u64,
    pub miner: [u8; 33],
    pub prompt_sha: [u8; 32],
}

/// The identity of one carried vote (the pure projection every consumer
/// shares — no field is read from the raw vote outside this builder).
pub fn seal_work_identity(v: &SealVoteV03) -> SealWorkIdentity {
    SealWorkIdentity {
        seed: v.seed,
        nonce: v.nonce,
        miner: v.miner,
        prompt_sha: v.prompt_sha,
    }
}

/// The seal-vote grouping ALL phase-3 consumers share (the detector and
/// the adjudication verdict walk ONE implementation — no grouping drift):
/// among the drawn committee at `height`, group the carried seal votes by
/// work identity into (ok signers, not-ok signers) sets of DISTINCT
/// addresses. A vote joins only when it binds exactly `height`, verifies
/// under its riding pk (the shared [`seal_vote_well_formed`] face), and
/// its signer is on the drawn roster — the same fail-closed input side as
/// the detector doc comment below. Dead pre-pin (`pin` of `None`, or a
/// height below the pin): an empty map, wholesale.
pub fn group_seal_vote_faces_from(
    pin: Option<u64>,
    drawn: &std::collections::BTreeSet<[u8; 33]>,
    votes: &[SealVoteV03],
    height: u64,
) -> std::collections::BTreeMap<
    SealWorkIdentity,
    (
        std::collections::BTreeSet<[u8; 33]>,
        std::collections::BTreeSet<[u8; 33]>,
    ),
> {
    if !verify_dispute_active_from(pin, height) {
        return std::collections::BTreeMap::new();
    }
    // identity -> (ok signers, not-ok signers), distinct addresses per face
    let mut groups: std::collections::BTreeMap<
        SealWorkIdentity,
        (std::collections::BTreeSet<[u8; 33]>, std::collections::BTreeSet<[u8; 33]>),
    > = std::collections::BTreeMap::new();
    for v in votes {
        if v.height != height {
            continue;
        }
        if seal_vote_well_formed(v).is_err() {
            continue;
        }
        let signer = addr_bytes_of_pk(&v.pk);
        if !drawn.contains(&signer) {
            continue;
        }
        let entry = groups.entry(seal_work_identity(v)).or_default();
        if v.ok {
            entry.0.insert(signer);
        } else {
            entry.1.insert(signer);
        }
    }
    groups
}

/// Seal-vote DISPUTE DETECTION (doc 61 face 6 step 1, phase-3 prelude — PURE
/// and READ-ONLY): among the block's drawn committee, group the carried
/// seal votes by work identity; a dispute exists for an identity iff
/// drawn signers split BOTH faces on it — at least one signature-valid
/// ok=true vote and at least one signature-valid ok=false vote land on
/// the identity (signers tracked per face; one signer posting both faces
/// still answers a dispute — the equivocation face below). The output is
/// the deterministic dispute list (sorted by identity) the
/// expanded-adjudication unit consumes.
///
/// Never blocks or invalidates the block: the function returns data and
/// nothing else — the block itself stays valid under the Q majority no
/// matter what the list contains (face 6: adjudication does not gate
/// liveness, the split is punished AFTER the fact).
///
/// Face discipline (fail-closed on the input side): a vote joins the
/// grouping only when it binds exactly `height`, verifies under its riding
/// pk (the shared [`seal_vote_well_formed`] face), and its signer is on
/// the drawn roster — a malformed, mistargeted, or non-drawn face can
/// never fabricate a dispute and misdirect adjudication. A single signer
/// posting both faces on one identity (equivocation) still answers as a
/// dispute here (both faces carry drawn signatures); the challenge tx
/// channel prosecutes that signer independently — the two channels do not
/// gate each other.
///
/// Pre-pin the detector is dead: `pin` of `None` (or a height below the
/// pin) answers an empty list, wholesale — zero behavior change, the
/// caller cannot be handed a dispute the regime never declared.
pub fn detect_seal_vote_disputes_from(
    pin: Option<u64>,
    drawn: &std::collections::BTreeSet<[u8; 33]>,
    votes: &[SealVoteV03],
    height: u64,
) -> Vec<SealWorkIdentity> {
    group_seal_vote_faces_from(pin, drawn, votes, height)
        .into_iter()
        .filter(|(_, (ok, not_ok))| !ok.is_empty() && !not_ok.is_empty())
        .map(|(id, _)| id)
        .collect()
}

/// The shipped-constant face of [`detect_seal_vote_disputes_from`] — reads
/// [`VERIFY_DISPUTE_HEIGHT`] (None tonight: always empty, wholesale).
pub fn detect_seal_vote_disputes(
    drawn: &std::collections::BTreeSet<[u8; 33]>,
    votes: &[SealVoteV03],
    height: u64,
) -> Vec<SealWorkIdentity> {
    detect_seal_vote_disputes_from(VERIFY_DISPUTE_HEIGHT, drawn, votes, height)
}

/// The adjudication verdict for one disputed identity (doc 61 face 6 step 3
/// / §8.2#5). The majority side at the Q' gate IS the final face; the
/// minority side is wrong; no second round exists (face 6 step 2: a
/// deterministic recount cannot produce a second different answer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdjudicationVerdict {
    /// The identity's work verifies: the ok majority is the final face and
    /// every not-ok voter on the identity is condemned.
    WorkValid,
    /// The identity's work fails: the not-ok majority is the final face and
    /// every ok voter on the identity is condemned.
    WorkInvalid,
    /// Q' unmet (or no adjudicator ballot at all): the identity resolves to
    /// NO penalty for anyone — fail-open §8.2#4. This is final: the round
    /// cap means an unresolved identity is never re-adjudicated.
    Unresolved,
}

/// The expanded-adjudication verdict for one disputed identity (doc 61
/// face 6 steps 2-3, §8.2#5 — PURE): count the adjudicator re-votes carried
/// on the ride height's seal segment and resolve the identity by the Q'
/// gate over the expanded size.
///
/// Vote discipline (fail-closed on the input side, the detector's own
/// convention): a vote counts only when it binds exactly `ride_height`
/// (the adjudicator votes ride h+1's seal segment, §8.1#6), names exactly
/// the disputed identity (seed + nonce + miner + prompt_sha), verifies
/// under its riding pk ([`seal_vote_well_formed`]), and its signer sits in
/// the adjudicator set. One signer one ballot: a signer posting BOTH faces
/// on the identity is an equivocator — its ballot is discarded on both
/// sides (counted nowhere, ambiguity can never fabricate a verdict) and
/// the challenge channel prosecutes it independently.
///
/// Verdict discipline: `Q' = quorum_for(n_prime)` with `n_prime` the
/// EXPANDED size ([`expanded_adjudication_size`], the drawn set's nominal
/// size — not the ballots cast). WorkValid/WorkInvalid need the winning
/// side at Q' AND strictly ahead; anything else answers
/// [`AdjudicationVerdict::Unresolved`] — fail-open §8.2#4, zero penalty.
///
/// Pre-pin (or below-pin ride height): [`AdjudicationVerdict::Unresolved`]
/// wholesale — no adjudication regime, no verdict, no penalty.
pub fn adjudication_verdict_from(
    pin: Option<u64>,
    adjudicators: &std::collections::BTreeSet<[u8; 33]>,
    n_prime: usize,
    votes: &[SealVoteV03],
    identity: &SealWorkIdentity,
    ride_height: u64,
) -> AdjudicationVerdict {
    if !verify_dispute_active_from(pin, ride_height) {
        return AdjudicationVerdict::Unresolved;
    }
    let mut ok: std::collections::BTreeSet<[u8; 33]> = std::collections::BTreeSet::new();
    let mut bad: std::collections::BTreeSet<[u8; 33]> = std::collections::BTreeSet::new();
    for v in votes {
        if v.height != ride_height {
            continue;
        }
        if &seal_work_identity(v) != identity {
            continue;
        }
        if seal_vote_well_formed(v).is_err() {
            continue;
        }
        let signer = addr_bytes_of_pk(&v.pk);
        if !adjudicators.contains(&signer) {
            continue;
        }
        if v.ok {
            ok.insert(signer);
        } else {
            bad.insert(signer);
        }
    }
    // the equivocator's ballot counts on NEITHER side (see doc comment)
    for s in ok.intersection(&bad).copied().collect::<Vec<_>>() {
        ok.remove(&s);
        bad.remove(&s);
    }
    let q = quorum_for(n_prime);
    let (ok_n, bad_n) = (ok.len(), bad.len());
    if ok_n >= q && ok_n > bad_n {
        AdjudicationVerdict::WorkValid
    } else if bad_n >= q && bad_n > ok_n {
        AdjudicationVerdict::WorkInvalid
    } else {
        AdjudicationVerdict::Unresolved
    }
}

/// The shipped-constant face of [`adjudication_verdict_from`] — reads
/// [`VERIFY_DISPUTE_HEIGHT`] (None tonight: always
/// [`AdjudicationVerdict::Unresolved`], wholesale).
pub fn adjudication_verdict(
    adjudicators: &std::collections::BTreeSet<[u8; 33]>,
    n_prime: usize,
    votes: &[SealVoteV03],
    identity: &SealWorkIdentity,
    ride_height: u64,
) -> AdjudicationVerdict {
    adjudication_verdict_from(
        VERIFY_DISPUTE_HEIGHT,
        adjudicators,
        n_prime,
        votes,
        identity,
        ride_height,
    )
}

/// The WRONG side of a disputed identity (doc 61 face 6 step 3 / §8.2#5) —
/// the signers the majority verdict condemns: the not-ok voters under
/// [`AdjudicationVerdict::WorkValid`], the ok voters under
/// [`AdjudicationVerdict::WorkInvalid`], and NOBODY under
/// [`AdjudicationVerdict::Unresolved`] (fail-open §8.2#4). The sets come
/// from [`group_seal_vote_faces_from`] on the disputed block; the output
/// inherits the BTreeSet byte order (sorted addresses, deterministic).
pub fn adjudication_minority(
    verdict: AdjudicationVerdict,
    ok_signers: &std::collections::BTreeSet<[u8; 33]>,
    not_ok_signers: &std::collections::BTreeSet<[u8; 33]>,
) -> Vec<[u8; 33]> {
    match verdict {
        AdjudicationVerdict::WorkValid => not_ok_signers.iter().copied().collect(),
        AdjudicationVerdict::WorkInvalid => ok_signers.iter().copied().collect(),
        AdjudicationVerdict::Unresolved => Vec::new(),
    }
}

/// Segment encoder (mirror of the service segment): below the verify pin
/// the segment is ABSENT — zero bytes, every encoding byte-identical — and
/// a caller handing votes there is a loud bug; at-pin it is a 1-byte count
/// with varint-prefixed faces. No header count: the segment owns its count
/// byte, the header layout is untouched.
pub(crate) fn encode_seal_votes_segment_on(
    w: &mut Writer,
    votes: &[SealVoteV03],
    verify_active: bool,
    max_votes: usize,
) -> Result<(), String> {
    if votes.len() > max_votes {
        return Err(format!(
            "seal votes count {} exceeds MAX_SEAL_VOTES={}",
            votes.len(),
            max_votes
        ));
    }
    if !verify_active {
        if !votes.is_empty() {
            return Err("seal votes are fail-closed until the verify pin activates".into());
        }
        return Ok(());
    }
    w.bytes(&[votes.len() as u8]);
    for v in votes {
        let face = seal_vote_face_bytes(v)?;
        w.varint(face.len() as u64);
        w.bytes(&face);
    }
    Ok(())
}

/// Segment decoder (mirror): below-pin reads NOTHING (an at-pin block's
/// trailing segment then fails the block-level `done()` — the semantic
/// fork is fail-closed); at-pin reads count + entries. The face length is
/// arithmetic-pinned from the decoded extras count before anything is
/// accepted.
pub(crate) fn decode_seal_votes_segment_on(
    r: &mut Reader,
    verify_active: bool,
    max_votes: usize,
) -> Result<Vec<SealVoteV03>, String> {
    if !verify_active {
        return Ok(Vec::new());
    }
    let n = r.u8("body seal_votes_count").map_err(b2s)? as usize;
    if n > max_votes {
        return Err(format!(
            "seal votes count {n} exceeds MAX_SEAL_VOTES={max_votes}"
        ));
    }
    let mut votes = Vec::with_capacity(n);
    for _ in 0..n {
        let face_len = r.varint("seal vote length").map_err(b2s)? as usize;
        if !(SEAL_VOTE_WIRE_BYTES..=SEAL_VOTE_MAX_ENTRY_BYTES).contains(&face_len) {
            return Err(format!(
                "seal vote face {face_len} bytes outside the legal arithmetic range (fail-closed)"
            ));
        }
        votes.push(decode_seal_vote_face(r, face_len)?);
    }
    Ok(votes)
}

/// Fixed-shape face reader: exactly [`SEAL_VOTE_WIRE_BYTES`] + 64 B per
/// extra pair, caller has already range-checked `face_len` (challenge and
/// segment decode share it). Non-zero trailing bytes cannot exist — the
/// arithmetic expectation pins every byte.
fn decode_seal_vote_face(r: &mut Reader, face_len: usize) -> Result<SealVoteV03, String> {
    let pk = r.take(keys::PK_LEN, "seal vote pk").map_err(b2s)?.to_vec();
    let seed = take32(r, "seal vote seed")?;
    let nonce = u64::from_le_bytes(
        r.take(8, "seal vote nonce")
            .map_err(b2s)?
            .try_into()
            .map_err(|_| "seal vote nonce not 8B".to_string())?,
    );
    let height = u64::from_le_bytes(
        r.take(8, "seal vote height")
            .map_err(b2s)?
            .try_into()
            .map_err(|_| "seal vote height not 8B".to_string())?,
    );
    let miner: [u8; 33] = r
        .take(33, "seal vote miner")
        .map_err(b2s)?
        .try_into()
        .map_err(|_| "seal vote miner not 33B".to_string())?;
    let ok_byte = r.u8("seal vote ok").map_err(b2s)?;
    if ok_byte > 1 {
        return Err(format!(
            "seal vote ok byte must be 0x00 or 0x01, got {ok_byte:#x}"
        ));
    }
    let mut toks = [0i64; 4];
    for t in &mut toks {
        *t = i64::from_le_bytes(
            r.take(8, "seal vote tok")
                .map_err(b2s)?
                .try_into()
                .map_err(|_| "seal vote tok not 8B".to_string())?,
        );
    }
    let logits_digest = take32(r, "seal vote logits")?;
    let pow_digest = take32(r, "seal vote pow")?;
    let prompt_sha = take32(r, "seal vote prompt")?;
    let extras_n = r.u8("seal vote extras count").map_err(b2s)? as usize;
    if extras_n > SERVICE_VOUCH_MAX_EXTRAS {
        return Err(format!(
            "seal vote carries {extras_n} extra answers, cap {SERVICE_VOUCH_MAX_EXTRAS}"
        ));
    }
    let expected = SEAL_VOTE_WIRE_BYTES + extras_n * 64;
    if face_len != expected {
        return Err(format!(
            "seal vote face {face_len} bytes != arithmetic expectation {expected} (fail-closed)"
        ));
    }
    let mut extras = Vec::with_capacity(extras_n);
    for _ in 0..extras_n {
        let seed = take32(r, "seal extra seed")?;
        let logits = take32(r, "seal extra logits")?;
        extras.push((seed, logits));
    }
    let duration_ms = u64::from_le_bytes(
        r.take(8, "seal vote duration")
            .map_err(b2s)?
            .try_into()
            .map_err(|_| "seal vote duration not 8B".to_string())?,
    );
    let sig = r
        .take(keys::SIG_LEN, "seal vote sig")
        .map_err(b2s)?
        .to_vec();
    Ok(SealVoteV03 {
        pk,
        seed,
        nonce,
        height,
        miner,
        ok: ok_byte == 1,
        toks,
        logits_digest,
        pow_digest,
        prompt_sha,
        extras,
        duration_ms,
        sig,
    })
}

/// Mint a signed seal vote — the producer-side ONE implementation for
/// assemble and every test face: fills [`SealVoteV03`] from the verdict
/// fields and signs the v2 preimage under `sk` (the pk must be `sk`'s
/// verify key; [`keys::vr_sig_sign_v2`] does not cross-check, the riding
/// pk is what acceptance holds accountable).
#[allow(clippy::too_many_arguments)]
pub fn seal_vote_sign(
    sk: &[u8],
    pk: &[u8],
    seed: [u8; 32],
    nonce: u64,
    height: u64,
    miner: [u8; 33],
    ok: bool,
    toks: [i64; 4],
    logits_digest: [u8; 32],
    pow_digest: [u8; 32],
    prompt_sha: [u8; 32],
    extras: Vec<([u8; 32], [u8; 32])>,
    duration_ms: u64,
) -> Result<SealVoteV03, String> {
    let logits_hex = hexs(&logits_digest);
    let pow_hex = hexs(&pow_digest);
    let prompt_hex = hexs(&prompt_sha);
    let f = keys::VrSignFields {
        seed: &seed,
        nonce,
        height,
        miner: &miner,
        ok,
        toks: &toks[..],
        logits_digest_hex: &logits_hex,
        pow_digest_hex: &pow_hex,
        prompt_sha_hex: &prompt_hex,
        extra: &extras,
    };
    let sig = keys::vr_sig_sign_v2(sk, &f, duration_ms)?;
    Ok(SealVoteV03 {
        pk: pk.to_vec(),
        seed,
        nonce,
        height,
        miner,
        ok,
        toks,
        logits_digest,
        pow_digest,
        prompt_sha,
        extras,
        duration_ms,
        sig,
    })
}

pub fn encode_vouch_segment_bytes(
    entries: &[VouchEntryV03],
    batch_active: bool,
) -> Result<Vec<u8>, String> {
    let mut w = Writer::new();
    encode_vouch_segment_on(&mut w, entries, batch_active)?;
    Ok(w.out)
}

/// Byte-slice form of the segment decoder; `done()` closes the
/// truncated/trailing-byte sides.
pub fn decode_vouch_segment_bytes(
    buf: &[u8],
    vouches_count: u32,
    batch_active: bool,
) -> Result<Vec<VouchEntryV03>, String> {
    let mut r = Reader::new(buf);
    let entries = decode_vouch_segment_on(&mut r, vouches_count, batch_active)?;
    r.done().map_err(b2s)?;
    Ok(entries)
}

/// The vouches root over mixed-form entries: sorted by signer 33-byte order
/// (stable — the order assemble has always used), leaf ids from
/// [`vouch_entry_leaf_id`] (FULL = `vouch_id`, REF = the 0x02-domain leaf).
/// ONE implementation for assemble and acceptance.
pub fn vouches_root_of_entries(entries: &[VouchEntryV03]) -> Result<[u8; 32], String> {
    let mut leaves: Vec<(Vec<u8>, [u8; 32])> = entries
        .iter()
        .map(|e| Ok((e.signer().to_vec(), vouch_entry_leaf_id(e)?)))
        .collect::<Result<_, String>>()?;
    leaves.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(merkle_root(&leaves.iter().map(|e| e.1).collect::<Vec<_>>()))
}

/// The vouches root over the whole body: the mixed-form vouch entries PLUS,
/// at a credit-active height, the service entries (0x03-domain leaf ids,
/// keys in the SAME 33-byte sort space — signer for vouches,
/// `addr_bytes_of_pk(pk)` for service). Below the credit gate an empty
/// service list folds zero extra leaves, so the root is bit-identical to
/// [`vouches_root_of_entries`]. ONE implementation for assemble and
/// acceptance.
pub fn vouches_root_of_body(b: &BodyV03, height: u64) -> Result<[u8; 32], String> {
    let mut leaves: Vec<(Vec<u8>, [u8; 32])> = b
        .vouches
        .iter()
        .map(|e| Ok((e.signer().to_vec(), vouch_entry_leaf_id(e)?)))
        .collect::<Result<_, String>>()?;
    if stake_gate_credit_active_at(height) {
        for e in &b.service_vouches {
            leaves.push((addr_bytes_of_pk(&e.pk).to_vec(), service_vouch_leaf_id(e)?));
        }
    }
    // Deliberately NO seal-vote fold (joint-gate ruling): the sealing
    // verdicts are BODY payload, not a header-committed root — in the
    // single-phase design a block's votes exist only AFTER the header (and
    // its PoW) are fixed, so a producer-side fold is unreachable and an
    // acceptance-side fold would refuse every post-pin block
    // ("vouches_root mismatch"). Their integrity stands on per-vote
    // ML-DSA-87 signatures + the height/work-identity binding + the
    // sealing quorum, all enforced in the block transition: stripping the
    // segment fails the quorum rule, adding or swapping faces fails the
    // signature/binding checks. [`seal_vote_leaf_id`] keeps the 0x04
    // domain reserved.
    leaves.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(merkle_root(&leaves.iter().map(|e| e.1).collect::<Vec<_>>()))
}

/// Structural + cryptographic checks of the credit face (doc 39 §6.2, ONE
/// implementation for assemble and acceptance; cheap — signature work only,
/// no forwards). The sig is the CONSUMED VERDICT'S OWN: verified under the
/// riding pk over the FROZEN `DOM_VR_SIG_V1` preimage rebuilt from THIS
/// block's own header (endpoint_addr = `addr_bytes_of_pk(pk)`,
/// height/seed/nonce/miner/toks/logits/pow/prompt_sha from the unit,
/// ok=true, extras as carried) — fully self-contained chain data, zero
/// node-local state; a verdict cannot be transplanted onto another block.
pub fn check_service_vouches(
    header: &HeaderV03,
    service: &[ServiceVouchV03],
    credit_active: bool,
) -> Result<(), String> {
    if !credit_active && !service.is_empty() {
        return Err("service vouches are fail-closed until the credit gate activates".into());
    }
    if service.len() > MAX_SERVICE_VOUCHES {
        return Err(format!(
            "service vouches {} exceed MAX_SERVICE_VOUCHES={}",
            service.len(),
            MAX_SERVICE_VOUCHES
        ));
    }
    if header.unit.toks.len() != 4 {
        return Err(format!(
            "block unit carries {} toks; the verdict preimage binds exactly 4",
            header.unit.toks.len()
        ));
    }
    let logits_hex = hexs(&header.unit.logits_digest);
    let pow_hex = hexs(&header.unit.pow_digest);
    let prompt_hex = hexs(&header.unit.prompt_sha);
    let mut seen_keys = std::collections::HashSet::new();
    let mut seen_addrs = std::collections::HashSet::new();
    for e in service {
        if e.pk.len() != keys::PK_LEN {
            return Err(format!(
                "service vouch pk {} bytes, != {}",
                e.pk.len(),
                keys::PK_LEN
            ));
        }
        if e.sig.len() != keys::SIG_LEN {
            return Err(format!(
                "service vouch sig {} bytes, != {}",
                e.sig.len(),
                keys::SIG_LEN
            ));
        }
        if e.extras.len() > SERVICE_VOUCH_MAX_EXTRAS {
            return Err(format!(
                "service vouch carries {} extra answers, cap {SERVICE_VOUCH_MAX_EXTRAS}",
                e.extras.len()
            ));
        }
        if !seen_keys.insert(e.pk.clone()) {
            return Err("duplicate service vouch key (fail-closed)".into());
        }
        let addr = addr_bytes_of_pk(&e.pk);
        if addr[0] != 0x01 {
            return Err("service vouch address ver byte != 0x01 (fail-closed)".into());
        }
        if !seen_addrs.insert(addr) {
            return Err("duplicate service vouch address (dedup by address)".into());
        }
        if e.answer_digest != header.unit.logits_digest {
            return Err("service vouch answer_digest != the block's own unit logits digest".into());
        }
        let f = keys::VrSignFields {
            seed: &header.unit.seed,
            nonce: header.unit.nonce,
            height: header.height,
            miner: &header.miner,
            ok: true,
            toks: &header.unit.toks,
            logits_digest_hex: &logits_hex,
            pow_digest_hex: &pow_hex,
            prompt_sha_hex: &prompt_hex,
            extra: &e.extras,
        };
        if !keys::vr_sig_verify(&e.pk, &f, &e.sig) {
            return Err(
                "service vouch signature does not verify under the riding pk against this block's own unit (ok=true)"
                    .into(),
            );
        }
    }
    Ok(())
}

/// Vouch signature message: varint(chain_id) || DOMAIN_VOUCH || signer(33B) ||
/// block_hash(32B) — structurally IDENTICAL to the tx face
/// (`tx_sign_msg`: varint(chain_id) || DOMAIN_TX || body). Two layers bind a
/// vouch to its network: the ML-DSA signing CONTEXT (keys::CTX_V03, derived
/// from keys::NETWORK, carried inside every signature — a signature made
/// under one network's context never verifies under another's) and the
/// explicit chain_id prefix in the preimage itself, which closes the
/// same-NETWORK-different-chain-id cross-replay face (two networks sharing a
/// NETWORK string but not a chain id can no longer exchange vouch
/// signatures). The wire face is untouched: the sig is still SIG_LEN bytes,
/// so VOUCH_WIRE_BYTES / vouches_root / MAX_VOUCHES all hold.
pub fn vouch_msg_bytes(v: &VouchV03) -> Result<Vec<u8>, String> {
    let mut m = varint_bytes(CHAIN_ID_TESTNET);
    m.extend_from_slice(DOMAIN_VOUCH.as_bytes());
    m.extend_from_slice(&v.signer);
    m.extend_from_slice(&v.block_hash);
    // the work claim rides inside the signature: a signer cannot sign a
    // face and later swap its work_nonce or claimed logits digest without
    // invalidating the signature (the work is attested, not asserted)
    m.extend_from_slice(&v.work_nonce);
    m.extend_from_slice(&v.work_logits);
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

/// The vouch work unit's prompt seed — deterministic over (target block,
/// signer, grind nonce), so the work cannot be precomputed before its target
/// block exists and cannot be shared across signers or heights. Callers run
/// the mining-shape unit from this seed (prompt_from_seed with
/// [`VOUCH_WORK_VOCAB`]/[`VOUCH_WORK_SEQ`], draws derived the same way the
/// block unit derives them), grind [`work_nonce`] until the forward's
/// logits digest clears [`VOUCH_TARGET_BITS`] on its pow digest, and sign
/// the claim into the face.
pub fn vouch_work_prompt_seed(
    block_hash: &[u8; 32],
    signer: &[u8; 33],
    nonce: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_VOUCH_WORK.as_bytes());
    h.update(block_hash);
    h.update(signer);
    h.update(nonce);
    h.finalize().into()
}

/// Pure check of one vouch's work claim against a forward output the
/// verifier itself produced. `toks`/`logits_digest_hex` are the verifier's
/// OWN forward results over the unit derived from (block_hash, signer,
/// work_nonce) — the face's digests are never trusted beyond this
/// comparison, and the pow digest is recomputed from the verifier's own
/// tokens, so a claim that was never backed by a real forward fails here
/// unless the claimed logits digest collides with sha256 (not feasible).
///
/// This is the exact rule the verify legs run per body vouch at acceptance
/// time (one forward per vouch) — the node's `check_vouch_set` stays at the
/// signature/registry/window layer because a CPU node cannot afford the
/// forward, and enforcement delegates to the same legs that recompute the
/// block unit.
pub fn vouch_work_check(v: &VouchV03, toks: &[i64], logits_digest_hex: &str) -> Result<(), String> {
    // legacy wrapper: the shipped constant, exactly the pre-batch target —
    // every existing caller stays byte-identical until rewired to the
    // height-derived path.
    vouch_work_check_with_target(v, toks, logits_digest_hex, VOUCH_TARGET_BITS)
}

/// Height-derived entry point of the work check: the target comes from
/// [`vouch_target_bits_at`] — the SINGLE derivation path all four
/// enforcement points (miner grind, verify answer leg, this core check, the
/// node's answer re-check) share, so the grind difficulty can only ever be
/// the height's ruling.
pub fn vouch_work_check_at_height(
    v: &VouchV03,
    toks: &[i64],
    logits_digest_hex: &str,
    height: u64,
) -> Result<(), String> {
    vouch_work_check_with_target(v, toks, logits_digest_hex, vouch_target_bits_at(height))
}

/// The work check with the target EXPLICIT — the pure core the two wrappers
/// above delegate to. The error text interpolates the actual target, so at
/// the shipped 8 bits it is byte-identical to the pre-batch text.
pub fn vouch_work_check_with_target(
    v: &VouchV03,
    toks: &[i64],
    logits_digest_hex: &str,
    target_bits: usize,
) -> Result<(), String> {
    let claimed_hex = hexs(&v.work_logits);
    if claimed_hex != logits_digest_hex {
        return Err(format!(
            "vouch work claim mismatch: face claims {claimed_hex}, forward produced {logits_digest_hex}"
        ));
    }
    let pow_hex = crate::validate::pow_digest_of(toks, logits_digest_hex);
    if !crate::validate::check_target_v2(&pow_hex, target_bits) {
        return Err(format!(
            "vouch work below target: pow {pow_hex} clears fewer than {target_bits} leading zero bits"
        ));
    }
    Ok(())
}

/// Production vouch verification: the fail-closed checks the
/// node acceptance layer runs on a NON-EMPTY vouch face at an ACTIVATED
/// height. Pure function — no node types — so it unit-tests without a
/// chain. `pk_of` resolves a signer address to its registered public key
/// (the node passes the state registry); `hash_at` resolves a height to
/// that height's header hash on THIS chain (the node passes a two-step
/// prev-walk; `None` = not resolvable here). Rules, each fail-closed:
/// 1. at most [`MAX_VOUCHES`] vouches;
/// 2. every signer is a registered address (`unregistered vouch signer`);
/// 3. every signature verifies against the registered key
///    (`vouch signature invalid`);
/// 4. every target hash equals the chain's hash at carrying_height - d for
///    some d in 1..=[`VOUCH_WINDOW`] (`vouch target not within the window`);
/// 5. no signer vouches twice (`duplicate vouch signer`).
///
/// [`assemble_block`] does NOT run this — it has no registry and no chain;
/// it only gates on the activation height.
pub fn check_vouch_set(
    carrying_height: u64,
    vouches: &[VouchV03],
    pk_of: impl Fn(&[u8; 33]) -> Option<Vec<u8>>,
    hash_at: impl Fn(u64) -> Option<[u8; 32]>,
) -> Result<(), String> {
    if vouches.len() > MAX_VOUCHES {
        return Err(format!(
            "vouches {} exceed MAX_VOUCHES={}",
            vouches.len(),
            MAX_VOUCHES
        ));
    }
    let mut seen: std::collections::HashSet<[u8; 33]> = std::collections::HashSet::new();
    for v in vouches {
        if !seen.insert(v.signer) {
            return Err("duplicate vouch signer".into());
        }
        check_vouch_one(carrying_height, v, &pk_of, &hash_at)?;
    }
    Ok(())
}

/// Single-vouch core of the production verify path: the
/// registered-signer, signature and window rules of [`check_vouch_set`]
/// applied to ONE vouch — one implementation, so the block-set path and the
/// node's vouch buffer cannot drift. The set-level concerns (face cap,
/// duplicate signers) stay in [`check_vouch_set`]; the buffer-level dedup
/// is the buffer's own key.
pub fn check_vouch_one(
    carrying_height: u64,
    v: &VouchV03,
    pk_of: impl Fn(&[u8; 33]) -> Option<Vec<u8>>,
    hash_at: impl Fn(u64) -> Option<[u8; 32]>,
) -> Result<(), String> {
    // legacy wrapper: the shipped per-block window, byte-identical semantics
    // for every existing caller until rewired.
    check_vouch_one_in_window(carrying_height, v, pk_of, hash_at, VOUCH_WINDOW)
}

/// Window-explicit core of [`check_vouch_one`]: the anchor-walk depth is a
/// parameter (the caller reads [`vouch_window_at`] at batch-active heights,
/// tests inject any window — the two-branch convention). Same rules, same
/// refusal texts at either window.
pub fn check_vouch_one_in_window(
    carrying_height: u64,
    v: &VouchV03,
    pk_of: impl Fn(&[u8; 33]) -> Option<Vec<u8>>,
    hash_at: impl Fn(u64) -> Option<[u8; 32]>,
    window: u64,
) -> Result<(), String> {
    let pk = match pk_of(&v.signer) {
        Some(pk) => pk,
        None => return Err("unregistered vouch signer".into()),
    };
    match verify_vouch(v, &pk) {
        Ok(true) => {}
        Ok(false) => return Err("vouch signature invalid".into()),
        Err(e) => return Err(format!("vouch signature invalid: {e}")),
    }
    for d in 1..=window {
        if carrying_height < d {
            break; // height - d underflows: that ancestor does not exist
        }
        if hash_at(carrying_height - d) == Some(v.block_hash) {
            return Ok(());
        }
    }
    Err("vouch target not within the window".into())
}

// ---------------- window-batched claim table + batch acceptance ----------------

/// One committed first sighting in the claim table. The table is a
/// DERIVED CACHE of the committed block stream — a pure, deterministic
/// function of the bodies — never consensus state: it does not enter
/// state_root or any snapshot wire, and every replay consumer (node live
/// path, node boot replay, index, verify, scan) rebuilds it identically by
/// walking the same blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VouchClaimRecordV03 {
    pub signer: [u8; 33],
    /// The claim's anchor block hash — the bound-anchor check compares every
    /// REF against it, so a ref cannot re-point a verified claim at a
    /// different anchor.
    pub anchor_hash: [u8; 32],
    pub anchor_height: u64,
    /// Height of the block whose commit installed the claim (first sighting).
    pub first_seen_height: u64,
}

/// The verified-claim table: claim_digest → record. Key = [`claim_digest_v03`]
/// — the same digest a REF entry carries, so a ref hit is one lookup and the
/// poison set (node-local, a later face) keys identically. Insertion happens
/// ONLY at commit of a first-sighting block (single write point on the live
/// path, block-order replay on boot/reorg paths); eviction trims claims whose
/// anchor has fallen out of the window.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VouchClaimTableV03 {
    table: std::collections::HashMap<[u8; 32], VouchClaimRecordV03>,
}

impl VouchClaimTableV03 {
    pub fn new() -> Self {
        Self::default()
    }

    /// Table lookup by claim digest (the REF hit key).
    pub fn get(&self, claim_digest: &[u8; 32]) -> Option<&VouchClaimRecordV03> {
        self.table.get(claim_digest)
    }

    /// Is this claim verified (first sighting committed)?
    pub fn contains(&self, claim_digest: &[u8; 32]) -> bool {
        self.table.contains_key(claim_digest)
    }

    /// Install a first sighting. The caller commits AFTER the block is
    /// accepted; a claim already present is a duplicate sighting and must
    /// NOT be re-inserted (first-seen record wins, insertion is idempotent
    /// on the same digest).
    pub fn insert(&mut self, claim_digest: [u8; 32], record: VouchClaimRecordV03) {
        self.table.entry(claim_digest).or_insert(record);
    }

    /// Bounded memory: drop records whose anchor can no longer be carried —
    /// an anchor survives only while some future template could still name
    /// it: `anchor > tip - K` (template h = tip + 1 carries anchors
    /// h-K..h-1). Same derivation as the buffer TTL, from [`VOUCH_BATCH_K`].
    /// Saturating add: a preposterous anchor height must prune, not panic —
    /// the arithmetic never traps on attacker-shaped chain data.
    pub fn retain_in_window(&mut self, tip: u64) {
        self.table
            .retain(|_, rec| rec.anchor_height.saturating_add(VOUCH_BATCH_K) > tip);
    }

    pub fn len(&self) -> usize {
        self.table.len()
    }

    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// Digest-keyed records in ascending digest byte order — the canonical
    /// rendering the snapshot wire and the boot seed consume (the internal
    /// map order never leaks into any output).
    pub fn records_sorted(&self) -> Vec<([u8; 32], &VouchClaimRecordV03)> {
        let mut v: Vec<([u8; 32], &VouchClaimRecordV03)> =
            self.table.iter().map(|(k, r)| (*k, r)).collect();
        v.sort_by_key(|(k, _)| *k);
        v
    }
}

/// One committee-forward obligation the batch checker found: a FULL claim
/// whose digest was NOT in the claim table (body order preserved — the
/// verify request's extra_seeds/extra_indexes ride this exact order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VouchFirstSightingV03 {
    pub claim_digest: [u8; 32],
    pub signer: [u8; 33],
    pub anchor_hash: [u8; 32],
    pub anchor_height: u64,
    /// The entry's index in the body's vouch segment.
    pub body_index: usize,
    /// The prompt seed the verify legs must forward over — derived here so
    /// every consumer derives it once, identically.
    pub seed: [u8; 32],
}

/// What the batch checker hands back per body: the duty face pairs, the
/// first-sighting list, and the deferred tail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VouchBatchOutcomeV03 {
    /// `(signer, anchor_height)` per FORWARDED carried entry, body order —
    /// the duty interface the state core consumes (the resolver output
    /// shape). Committee-backed or nothing: a deferred sighting earns NO
    /// pair, so every consumer of this field shares the identical capped
    /// duty face.
    pub duty_pairs: Vec<([u8; 33], u64)>,
    /// FULL claims needing ONE committee forward each (digest not in the
    /// table, within the forward cap), body order — the ONLY entries that
    /// get seeds and duty.
    pub first_sightings: Vec<VouchFirstSightingV03>,
    /// The deterministic overflow tail: fresh sightings beyond the forward
    /// cap, same body order. They ride the body unjudged (zero seed, zero
    /// duty, NOT installed into the claim table) and re-present as fresh
    /// sightings in later bodies of their window. A live face commits only
    /// committee-PASSed forwards; the replay faces install exactly
    /// [`VouchBatchOutcomeV03::first_sightings`] and carry nothing for the
    /// tail — identical semantics on every face, by construction.
    pub deferred: Vec<VouchFirstSightingV03>,
}

/// Window-batched acceptance for one body's vouch segment. Rules, each
/// fail-closed, in check order:
/// 1. the face is dead before the batch activation height (injected
///    `batch_active` — the shipped gate keeps this whole path closed);
/// 2. at most [`MAX_VOUCHES`] entries, no signer twice;
/// 3. per entry the anchor resolves by walking prev-hash links up to
///    `window_k` deep through `hash_at` — `1 <= carrying_height -
///    anchor_height <= window_k` is enforced by the walk itself; no hit is
///    the typed `claim anchor not within the K window` (BEFORE any table
///    access — an expired or orphaned claim never touches the index);
/// 4. FULL: registered signer + ML-DSA-87 signature (the exact
///    [`check_vouch_one`] legs); digest in the table → tolerated duplicate
///    sighting (Ref semantics: zero seeds, zero forwards — template races
///    may re-carry a full face once); digest absent → first sighting.
/// 5. REF: digest must be in the table (`claim reference unknown`), and the
///    entry's signer AND anchor must equal the record's (bound-signer
///    enforcement — a copied digest under a different signer is a typed
///    reject, never a re-credit).
///
/// Pure: no state mutation — the table is READ here; the caller installs
/// `first_sightings` into it at commit (and replay consumers at their
/// commit-equivalent), so check and commit stay separated exactly like the
/// block acceptance path.
pub fn check_vouch_entry_batch(
    carrying_height: u64,
    entries: &[VouchEntryV03],
    pk_of: impl Fn(&[u8; 33]) -> Option<Vec<u8>>,
    hash_at: impl Fn(u64) -> Option<[u8; 32]>,
    table: &VouchClaimTableV03,
    window_k: u64,
) -> Result<VouchBatchOutcomeV03, String> {
    check_vouch_entry_batch_gated(
        carrying_height,
        entries,
        pk_of,
        hash_at,
        table,
        window_k,
        VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
        vouch_batch_active_at(carrying_height),
    )
}

/// Gated seam of [`check_vouch_entry_batch`] (the
/// `assemble_block_with_vouch_verdict` convention): `batch_active` is
/// injected so the batch-active rules are testable while the shipped gate is
/// `None`. `batch_active == false` refuses every entry with the typed
/// fail-closed text — the batch face does not exist at those heights.
///
/// `forward_cap` is the ruled committee-budget seam
/// ([`VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST`]) made explicit so tests
/// can drive the split with a tiny cap. The split it produces is the
/// checker's OWN semantics, not a caller-side filter: `duty_pairs` cover
/// ONLY the forwarded subset, `first_sightings` holds the capped
/// committee-bound entries, and `deferred` holds the overflow tail — so the
/// live acceptance face AND every replay rebuild inherit the identical
/// capped duty/claim-table semantics from this one function.
#[allow(clippy::too_many_arguments)] // the duty/claims/deferred triple split is the ruled shape
pub fn check_vouch_entry_batch_gated(
    carrying_height: u64,
    entries: &[VouchEntryV03],
    pk_of: impl Fn(&[u8; 33]) -> Option<Vec<u8>>,
    hash_at: impl Fn(u64) -> Option<[u8; 32]>,
    table: &VouchClaimTableV03,
    window_k: u64,
    forward_cap: usize,
    batch_active: bool,
) -> Result<VouchBatchOutcomeV03, String> {
    if !batch_active {
        return Err("batch vouch face is fail-closed before the batch activation height".into());
    }
    if entries.len() > MAX_VOUCHES {
        return Err(format!(
            "vouches {} exceed MAX_VOUCHES={}",
            entries.len(),
            MAX_VOUCHES
        ));
    }
    let mut seen: std::collections::HashSet<[u8; 33]> = std::collections::HashSet::new();
    // one pair per body entry, body order — filtered to the forwarded
    // subset after the loop (the deferred entries' pairs drop)
    let mut all_pairs: Vec<([u8; 33], u64)> = Vec::with_capacity(entries.len());
    let mut fresh: Vec<VouchFirstSightingV03> = Vec::new();
    for (body_index, e) in entries.iter().enumerate() {
        if !seen.insert(*e.signer()) {
            return Err("duplicate vouch signer".into());
        }
        // window FIRST, index NEVER before it: the anchor must resolve
        // within window_k steps of prev-hash links, else typed reject
        let mut anchor_height: Option<u64> = None;
        for d in 1..=window_k {
            if carrying_height < d {
                break; // height - d underflows: that ancestor does not exist
            }
            if hash_at(carrying_height - d) == Some(*e.anchor_hash()) {
                anchor_height = Some(carrying_height - d);
                break;
            }
        }
        let anchor_height =
            anchor_height.ok_or_else(|| "claim anchor not within the K window".to_string())?;
        match e {
            VouchEntryV03::Full(v) => {
                let pk = match pk_of(&v.signer) {
                    Some(pk) => pk,
                    None => return Err("unregistered vouch signer".into()),
                };
                match verify_vouch(v, &pk) {
                    Ok(true) => {}
                    Ok(false) => return Err("vouch signature invalid".into()),
                    Err(err) => return Err(format!("vouch signature invalid: {err}")),
                }
                let digest = claim_digest_of_full(v);
                if table.contains(&digest) {
                    // tolerated duplicate full sighting: Ref semantics, zero
                    // seeds, zero forwards (template-race tolerance)
                } else {
                    fresh.push(VouchFirstSightingV03 {
                        claim_digest: digest,
                        signer: v.signer,
                        anchor_hash: v.block_hash,
                        anchor_height,
                        body_index,
                        seed: vouch_work_prompt_seed(&v.block_hash, &v.signer, &v.work_nonce),
                    });
                }
                all_pairs.push((v.signer, anchor_height));
            }
            VouchEntryV03::Ref(r) => {
                let record = table.get(&r.claim_digest).ok_or_else(|| {
                    "claim reference unknown (no verified first sighting)".to_string()
                })?;
                if record.signer != r.signer {
                    return Err("claim reference signer mismatch (bound-signer violation)".into());
                }
                if record.anchor_hash != r.anchor_hash || record.anchor_height != anchor_height {
                    return Err("claim reference anchor mismatch (bound-anchor violation)".into());
                }
                all_pairs.push((r.signer, anchor_height));
            }
        }
    }
    // The forward cap split — the first `forward_cap` fresh sightings in
    // body order are the committee-bound subset; the rest defer. Pure
    // consensus data, so every honest node (and every replay face) derives
    // the identical split.
    let mut first_sightings = fresh;
    let deferred = first_sightings.split_off(forward_cap.min(first_sightings.len()));
    let deferred_indexes: std::collections::HashSet<usize> =
        deferred.iter().map(|f| f.body_index).collect();
    let duty_pairs: Vec<([u8; 33], u64)> = all_pairs
        .into_iter()
        .enumerate()
        .filter_map(|(i, pair)| {
            if deferred_indexes.contains(&i) {
                None // committee-backed or nothing: the deferral earns no pair
            } else {
                Some(pair)
            }
        })
        .collect();
    Ok(VouchBatchOutcomeV03 {
        duty_pairs,
        first_sightings,
        deferred,
    })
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
        return Err(format!(
            "unit.toks must hold exactly 4 entries, got {}",
            h.unit.toks.len()
        ));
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
        return Err(format!(
            "seals_count {} exceeds MAX_SEALS={}",
            h.seals_count, MAX_SEALS
        ));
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
    r.take(32, what)
        .map_err(b2s)?
        .try_into()
        .map_err(|_| format!("{what} not 32B"))
}

fn take33(r: &mut Reader, what: &'static str) -> Result<[u8; 33], String> {
    r.take(33, what)
        .map_err(b2s)?
        .try_into()
        .map_err(|_| format!("{what} not 33B"))
}

fn decode_header(r: &mut Reader) -> Result<HeaderV03, String> {
    let version = r.u8("version").map_err(b2s)?;
    if version != BLOCK_VERSION_V03 {
        return Err(format!(
            "block version {version} != {BLOCK_VERSION_V03} (fail-closed)"
        ));
    }
    let chain_id = r.varint("chain_id").map_err(b2s)?;
    if chain_id != keys::CHAIN_ID {
        // single source: the rendered text is identical to the
        // historical form — the scripted pin depends on it verbatim
        return Err(format!(
            "chain_id {chain_id} != {} (fail-closed)",
            keys::CHAIN_ID
        ));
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
    let tx_count = u32::try_from(r.varint("tx_count").map_err(b2s)?)
        .map_err(|_| "tx_count exceeds u32".to_string())?;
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
        return Err(format!(
            "seals_count {seals_count} exceeds MAX_SEALS={MAX_SEALS}"
        ));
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
        unit: UnitV03 {
            seed,
            nonce,
            prompt_sha,
            toks,
            logits_digest,
            pow_digest,
        },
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

fn encode_body(w: &mut Writer, b: &BodyV03, height: u64) -> Result<(), String> {
    if b.txs.len() > MAX_TXS {
        return Err(format!(
            "tx_count {} exceeds MAX_TXS={}",
            b.txs.len(),
            MAX_TXS
        ));
    }
    w.varint(b.txs.len() as u64);
    for t in &b.txs {
        encode_tx(w, t)?;
    }
    if b.seals.len() > MAX_SEALS {
        return Err(format!(
            "seals count {} exceeds MAX_SEALS={}",
            b.seals.len(),
            MAX_SEALS
        ));
    }
    w.bytes(&[b.seals.len() as u8]);
    for s in &b.seals {
        w.bytes(&seal_face_bytes(s)?);
    }
    // Height-gated vouch segment: at every height under the shipped batch
    // gate this is the legacy count byte + fixed-4756 faces (byte-identical);
    // the varint-per-entry dispatch only exists at batch-active heights.
    // The body carries the dual-form entries directly — the segment encoder
    // refuses a REF face at a non-batch height (fail-closed), so a
    // pre-batch encode is judgment-for-judgment the legacy path.
    let batch_active = vouch_batch_active_at(height);
    encode_vouch_segment_on(w, &b.vouches, batch_active)?;
    // Height-gated SERVICE segment (doc 39 §6): absent below the credit
    // gate (zero bytes — byte-identical), count + entries at-gate. No
    // header count — the segment owns its 1-byte count; the header layout
    // is untouched.
    let credit_active = stake_gate_credit_active_at(height);
    encode_service_segment_on(w, &b.service_vouches, credit_active)?;
    // Height-gated SEAL-VOTE segment (verify-committee pin): appended LAST
    // so every pre-pin body prefix stays byte-identical — absent below the
    // pin (zero bytes), count + entries at/after it. No header count — the
    // segment owns its 1-byte count; the header layout is untouched. The
    // votes commit to NO header root: they exist after the header is fixed
    // (single-phase splice), and their integrity is the per-vote signature
    // + height binding + the transition-side quorum (see
    // vouches_root_of_body's no-fold note).
    let verify_active = verify_committee_active_at(height);
    encode_seal_votes_segment_on(
        w,
        &b.seal_votes,
        verify_active,
        max_seal_votes_at(height),
    )
}

fn decode_body(
    r: &mut Reader,
    hdr_counts: (u32, u32, u32),
    height: u64,
) -> Result<BodyV03, String> {
    let (tx_count, seals_count, vouches_count) = hdr_counts;
    // the body segment carries its own count; it must match the header's
    let body_tx_count = u32::try_from(r.varint("body tx_count").map_err(b2s)?)
        .map_err(|_| "body tx_count exceeds u32".to_string())?;
    if body_tx_count != tx_count {
        return Err(format!(
            "tx count mismatch header={tx_count} body={body_tx_count}"
        ));
    }
    let mut txs = Vec::with_capacity(tx_count as usize);
    for _ in 0..tx_count {
        txs.push(decode_tx(r)?);
    }
    let sc = r.u8("body seals_count").map_err(b2s)? as u32;
    if sc != seals_count {
        return Err(format!(
            "seals count mismatch header={seals_count} body={sc}"
        ));
    }
    let mut seals = Vec::with_capacity(sc as usize);
    for _ in 0..sc {
        seals.push(decode_seal(r)?);
    }
    // Height-gated vouch segment decode (mirror of encode_body): the
    // segment decoder owns the count byte (header-vs-body mismatch check,
    // same text) and the per-entry reads. At every shipped height the
    // decoder only produces FULL faces (the legacy fixed-4756 read); at a
    // batch-active height the varint dispatch yields the dual-form entries
    // into the body directly — a REF entry is a first-class body member
    // there, and its acceptance is the claim-table hit (never re-decoded
    // into a signature face).
    let batch_active = vouch_batch_active_at(height);
    let vouches = decode_vouch_segment_on(r, vouches_count, batch_active)?;
    let credit_active = stake_gate_credit_active_at(height);
    let service_vouches = decode_service_segment_on(r, credit_active)?;
    let verify_active = verify_committee_active_at(height);
    let seal_votes =
        decode_seal_votes_segment_on(r, verify_active, max_seal_votes_at(height))?;
    Ok(BodyV03 {
        txs,
        seals,
        vouches,
        service_vouches,
        seal_votes,
    })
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
    encode_body(&mut bw, &b.body, b.header.height)?;
    if bw.out.len() > MAX_BLOCK_BYTES {
        return Err(format!(
            "body {}B exceeds MAX_BLOCK_BYTES={}",
            bw.out.len(),
            MAX_BLOCK_BYTES
        ));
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
        return Err(format!(
            "header_len {hlen} exceeds HEADER_MAX_BYTES={HEADER_MAX_BYTES}"
        ));
    }
    let hraw = r.take(hlen, "header").map_err(b2s)?;
    let mut hr = Reader::new(hraw);
    let header = decode_header(&mut hr)?;
    hr.done().map_err(b2s)?;
    let body_id = take32(&mut r, "body_id")?;
    let blen = r.varint("body_len").map_err(b2s)? as usize;
    if blen > MAX_BLOCK_BYTES {
        return Err(format!(
            "body_len {blen} exceeds MAX_BLOCK_BYTES={MAX_BLOCK_BYTES}"
        ));
    }
    let body_raw = r.take(blen, "body").map_err(b2s)?;
    r.done().map_err(b2s)?;
    if sha(body_raw)[..] != body_id[..] {
        return Err("body_id mismatch (body does not match its digest)".into());
    }
    let mut br = Reader::new(body_raw);
    let body = decode_body(
        &mut br,
        (header.tx_count, header.seals_count, header.vouches_count),
        header.height,
    )?;
    br.done().map_err(b2s)?;
    Ok(BlockV03 { header, body })
}

/// §2.0: block hash = sha256(header) — the ONLY block-hash notion (charter
/// tie-break, seal leaves, watchdog, fork evidence all use this).
pub fn block_hash_v03(b: &BlockV03) -> Result<[u8; 32], String> {
    Ok(sha(&encode_header(&b.header)?))
}

/// The standalone header face: byte-for-byte the in-block header
/// encoding, re-exposed without the block wrapper so a challenge tx can
/// carry raw headers and everyone recomputes the same bytes.
pub fn encode_header_v03(h: &HeaderV03) -> Result<Vec<u8>, String> {
    encode_header(h)
}

/// Standalone header decode. Over-`HEADER_MAX_BYTES` buffers are
/// refused before any parsing (mirror of [`decode_vouch_v03`]); truncation
/// and trailing bytes fail closed inside the Reader.
pub fn decode_header_v03(buf: &[u8]) -> Result<HeaderV03, String> {
    if buf.len() > HEADER_MAX_BYTES {
        return Err(format!(
            "header face {} bytes exceeds HEADER_MAX_BYTES={HEADER_MAX_BYTES}",
            buf.len()
        ));
    }
    let mut r = Reader::new(buf);
    let header = decode_header(&mut r)?;
    r.done().map_err(b2s)?;
    Ok(header)
}

/// §2.0 for a bare header: the hash a vouch commits to, computed
/// from the header alone — exactly [`block_hash_v03`] restricted to the
/// header, which is why a challenge's (header, vouch) pairs are
/// self-contained evidence.
pub fn header_hash_v03(h: &HeaderV03) -> Result<[u8; 32], String> {
    Ok(sha(&encode_header_v03(h)?))
}

pub fn body_id_v03(b: &BlockV03) -> Result<[u8; 32], String> {
    let mut bw = Writer::new();
    encode_body(&mut bw, &b.body, b.header.height)?;
    Ok(sha(&bw.out))
}

// ---------------- envelope v2 + PoW (spec §3) ----------------

/// `envelope_hash = sha256(ENV_DOMAIN || varint(chain_id) || u8(version) || u8(bits)
/// || ts_le || miner(33B) || tx_root || state_root(flag0->zeros) || seals_root
/// || vouches_root || base_fee_le || fee_burned_le)`.
pub fn envelope_hash_v03(h: &HeaderV03) -> Result<[u8; 32], String> {
    let mut out = Sha256::new();
    out.update(DOMAIN_ENV.as_bytes());
    out.update(varint_bytes(CHAIN_ID_TESTNET));
    out.update([BLOCK_VERSION_V03]);
    out.update([h.bits]);
    out.update(h.ts.to_le_bytes());
    out.update(h.miner);
    out.update(h.tx_root);
    out.update(h.state_root.unwrap_or([0u8; 32]));
    out.update(h.seals_root);
    out.update(h.vouches_root);
    out.update(h.base_fee.to_le_bytes());
    out.update(h.fee_burned.to_le_bytes());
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
/// zeroed — the miner fills it from pow_seed_v03 on hit. The vouch gate reads the
/// shipped activation height; see [`assemble_block_with_vouch_verdict`] for the
/// verdict-injected seam.
pub fn assemble_block(p: &AssembleParams, body: &BodyV03) -> Result<BlockV03, String> {
    assemble_block_with_vouch_verdict(p, body, vouches_active_at(p.height))
}

/// TEST SEAM: the same assembly with the vouch fail-closed gate
/// taking an INJECTED verdict instead of reading `VOUCH_ACTIVATION_HEIGHT`.
/// The shipped constant is None, so the positive path — a block that really
/// carries vouches and is accepted — has never executed; launch day must not
/// be its first run. [`assemble_block`] delegates here with
/// `vouches_active_at(p.height)`, so while the constant is None the two
/// entries are judgment-for-judgment identical and `encode_block_v03`'s
/// byte output is unchanged. Not a relaxation: verdict=false refuses with
/// the exact production text.
pub fn assemble_block_with_vouch_verdict(
    p: &AssembleParams,
    body: &BodyV03,
    vouch_active: bool,
) -> Result<BlockV03, String> {
    if body.txs.len() > MAX_TXS {
        return Err(format!(
            "tx_count {} exceeds MAX_TXS={}",
            body.txs.len(),
            MAX_TXS
        ));
    }
    if body.seals.len() > MAX_SEALS {
        return Err(format!(
            "seals {} exceed MAX_SEALS={}",
            body.seals.len(),
            MAX_SEALS
        ));
    }
    if body.vouches.len() > MAX_VOUCHES {
        return Err(format!(
            "vouches {} exceed MAX_VOUCHES={}",
            body.vouches.len(),
            MAX_VOUCHES
        ));
    }
    if body.service_vouches.len() > MAX_SERVICE_VOUCHES {
        return Err(format!(
            "service vouches {} exceed MAX_SERVICE_VOUCHES={}",
            body.service_vouches.len(),
            MAX_SERVICE_VOUCHES
        ));
    }
    let max_seal_votes = max_seal_votes_at(p.height);
    if body.seal_votes.len() > max_seal_votes {
        return Err(format!(
            "seal votes {} exceed MAX_SEAL_VOTES={}",
            body.seal_votes.len(),
            max_seal_votes
        ));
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
            "fee surfaces are fail-closed to zero until the Forks table activates fees".into(),
        );
    }
    if !vouch_active && !body.vouches.is_empty() {
        return Err("vouches are fail-closed to zero until the Forks table activates them".into());
    }
    if !stake_gate_credit_active_at(p.height) && !body.service_vouches.is_empty() {
        return Err("service vouches are fail-closed until the credit gate activates".into());
    }
    if !verify_committee_active_at(p.height) && !body.seal_votes.is_empty() {
        return Err("seal votes are fail-closed until the verify pin activates".into());
    }
    let tx_ids: Vec<[u8; 32]> = body
        .txs
        .iter()
        .map(tx_id_v03)
        .collect::<Result<_, String>>()?;
    let tx_root = merkle_root(&tx_ids);
    // seals sorted by (miner 33B byte order, first_height); byte order, never string order
    let mut seal_entries: Vec<(Vec<u8>, u64, [u8; 32])> = body
        .seals
        .iter()
        .map(|s| Ok((s.miner.to_vec(), s.first_height, seal_id_v03(s)?)))
        .collect::<Result<_, String>>()?;
    seal_entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let seals_root = merkle_root(&seal_entries.iter().map(|e| e.2).collect::<Vec<_>>());
    // ONE leaf-id helper for assemble and acceptance: FULL faces keep
    // vouch_id = sha256(face) (the pre-batch root, byte-identical), REF
    // faces hash the 0x02-domain leaf — the body carries the dual-form
    // entries directly, so the root math is the same one call everywhere.
    let vouches_root = vouches_root_of_body(body, p.height)?;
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
    let block = BlockV03 {
        header,
        body: body.clone(),
    };
    // The credit face is checked HERE, on the assembled block: the verdict
    // preimage rebuilds from the header's own unit fields, so the check is
    // meaningful only once the header exists (ONE implementation with
    // acceptance — see check_service_vouches).
    check_service_vouches(
        &block.header,
        &block.body.service_vouches,
        stake_gate_credit_active_at(p.height),
    )?;
    // The seal-vote face is checked HERE, on the assembled block (ONE
    // implementation with acceptance): pin gate, cap, per-vote structure +
    // v2 signature. The quorum itself is enforced in the block transition
    // so replay binds it too.
    check_seal_votes(
        &body.seal_votes,
        verify_committee_active_at(p.height),
        max_seal_votes_at(p.height),
    )?;
    Ok(block)
}

// ---------------- ts rule + state-root flag rule (KAT-backed) ----------------

/// ts > prev_ts and ts <= now + skew (spec §2.1 #5).
pub fn validate_ts_v03(h: &HeaderV03, prev_ts: u64, now_s: u64) -> Result<(), String> {
    if h.ts <= prev_ts {
        return Err(format!("ts regression: {} <= {prev_ts}", h.ts));
    }
    if h.ts > now_s.saturating_add(TS_FUTURE_SKEW_S) {
        return Err(format!(
            "ts too far in the future: {} > {}+{}",
            h.ts, now_s, TS_FUTURE_SKEW_S
        ));
    }
    Ok(())
}

/// state_root flag rule: required exactly when height % N == 0; the genesis header
/// (height 0) carries the empty-state root by definition (spec §7.3) and is exempt
/// from the "only when required" half.
pub fn validate_state_root_rule(h: &HeaderV03) -> Result<(), String> {
    let required = h.height > 0 && h.height.is_multiple_of(STATE_ROOT_EVERY);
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
    let ids: Vec<[u8; 32]> = txs.iter().map(tx_id_v03).collect::<Result<_, String>>()?;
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

/// v0.3 difficulty schedule: the v2 rule from GENESIS — 30-block epochs, ±1 bit,
/// clamp [1, BITS_MAX], START_BITS initial. The v1 10-block epoch segment is
/// retired (spec §7: v0.3 uses the v2 rule at all heights; 60s is a nominal retarget assumption).
pub fn bits_for_height_v03<F: Fn(u64) -> u64>(h: u64, ts_of: F) -> u32 {
    let mut bits = crate::START_BITS as i32;
    let mut e = crate::EPOCH2_BLOCKS;
    while h > e {
        let el = ts_of(e).saturating_sub(ts_of(e - crate::EPOCH2_BLOCKS));
        let adj: i32 = if el < crate::EPOCH2_IDEAL_S * 3 / 4 {
            1
        } else if el > crate::EPOCH2_IDEAL_S * 3 / 2 {
            -1
        } else {
            0
        };
        bits = (bits + adj).clamp(1, crate::BITS_MAX as i32);
        e += crate::EPOCH2_BLOCKS;
    }
    bits as u32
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

/// Canonical-chain + registry context (fork-choice boundary).
#[allow(clippy::type_complexity)] // the dyn-Fn fields ARE the fork-choice boundary API; aliases would hide the shapes
pub struct SealCtx<'a> {
    pub current_height: u64,
    /// header hash of the canonical block at height h, None = not on chain
    pub hash_of: &'a dyn Fn(u64) -> Option<[u8; 32]>,
    /// Some(header_hash) iff the canonical block at height h was mined by `miner`
    pub mined_by: &'a dyn Fn(u64, &[u8; 33]) -> Option<[u8; 32]>,
    /// registry: currently registered pk for an address (None = unregistered)
    pub pk_of: &'a dyn Fn(&[u8; 33]) -> Option<Vec<u8>>,
    /// existing sealed ranges for an address — duplicate/double-seal detection;
    /// each entry carries the FULL prior seal face for §4.3 evidence (slice b)
    pub sealed_of: &'a dyn Fn(&[u8; 33]) -> Vec<SealedRange>,
    /// D1 fast-sync row horizon: heights <= horizon are NOT held as rows by
    /// this validator (snapshot fast-sync — the anchor that covers them is the
    /// checkpoint state_root inside the installed envelope). 0 = full chain:
    /// every height is row-verifiable and the checks below are bit-identical
    /// to the pre-horizon semantics. A full node NEVER sets this above 0.
    pub horizon: u64,
    /// outstanding escrow entry heights for an address — per-height facts the
    /// STATE anchors (one entry per accepted block of that miner, removed only
    /// by a seal release — which records the range in `sealed_of` — or by the
    /// burn sweep). Both the entries and the ranges live in the snapshot
    /// envelope, so on a fast-sync replica this is the below-horizon recount
    /// basis that the checkpoint state_root covers.
    pub escrow_heights_of: &'a dyn Fn(&[u8; 33]) -> Vec<u64>,
}

/// A sealed range as recorded in consensus state (§4.2): the range + root that
/// the state tree witnesses, PLUS the full prior seal face (count/sig/pk) so a
/// later DoubleSeal can present both complete faces as §4.3 evidence
/// (2026-11-18 incident, hot-fix slice b). The extra fields never enter the
/// state tree — the leaf stays (addr, first, last, sha(root)[..8]), so
/// `state_root` is bit-identical to the pre-slice-b layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRange {
    pub first: u64,
    pub last: u64,
    pub block_root: [u8; 32],
    /// covered block count of the original seal
    pub count: u32,
    /// original seal signature (opaque ML-DSA-87 bytes)
    pub sig: Vec<u8>,
    /// inline pk iff the original seal carried one (carries_pk)
    pub pk: Option<Vec<u8>>,
}

/// Validated seal verdict for the state layer. `count`/`sig` ride along so the
/// state can record the complete face in `sealed_ranges` (see `SealedRange`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealRelease {
    pub miner_addr: [u8; 33],
    pub first: u64,
    pub last: u64,
    pub block_root: [u8; 32],
    pub registered_pk: Option<Vec<u8>>,
    pub count: u32,
    pub sig: Vec<u8>,
}

/// Full aggregation-seal validation (§4.2 acceptance table). Any failure rejects
/// the seal SINGLY except the double-seal case, which returns the evidence for
/// slashing AND rejects the seal.
#[allow(clippy::large_enum_variant)] // acceptance-table verdict layout is fixed; boxing would move the evidence bytes
pub enum SealVerdict {
    Valid(SealRelease),
    Reject(String),
    /// overlapping ranges with a DIFFERENT root — slash evidence + reject
    DoubleSeal {
        evidence: (SealV03, SealV03),
        against: (u64, u64, [u8; 32]),
        reason: String,
    },
}

impl std::fmt::Debug for SealVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealVerdict::Valid(r) => write!(f, "Valid({r:?})"),
            SealVerdict::Reject(m) => write!(f, "Reject({m})"),
            SealVerdict::DoubleSeal {
                against, reason, ..
            } => {
                write!(f, "DoubleSeal(against={against:?}, {reason})")
            }
        }
    }
}

/// Seal validation under the build's NETWORK-derived v0.3 context — the
/// consensus face (unchanged signature; every consensus caller lands here).
pub fn validate_seal(s: &SealV03, ctx: &SealCtx) -> SealVerdict {
    validate_seal_in(s, ctx, &keys::CTX_V03)
}

/// Network-parameterized form for the AUDITOR: `vidi-verify
/// --network <name>` derives `name || "/v0.1/sig/v1"` and audits chains from
/// any network with a single binary. Consensus NEVER calls this directly.
pub fn validate_seal_in(s: &SealV03, ctx: &SealCtx, sig_ctx: &[u8]) -> SealVerdict {
    let rej = |m: String| SealVerdict::Reject(m);
    if s.first_height == 0 || s.first_height > s.last_height {
        return rej("seal range invalid (need 1 <= first <= last)".into());
    }
    if s.count == 0 || s.count as u64 > SEAL_RUN_MAX {
        return rej(format!(
            "seal count {} outside 1..=B={SEAL_RUN_MAX}",
            s.count
        ));
    }
    // Batch 13 M3: bound the recount SPAN. `count <= SEAL_RUN_MAX` bounds the
    // claimed leaves but not the scanned width — first..=last could stretch
    // the whole chain height before the first reject (a cheap remote DoS on
    // every validator, run before the signature check). No honest seal needs
    // a span wider than the escrow window family: entries older than
    // ESCROW_WINDOW burn, so a wider claim is economically meaningless, and
    // an honest miner seals runs (at the cap: span == count == SEAL_RUN_MAX).
    // Placed before every expensive step; typed, fail-closed.
    if s.last_height - s.first_height + 1 > ESCROW_WINDOW {
        return rej(format!(
            "seal span {} blocks exceeds the escrow window {ESCROW_WINDOW} (bounded recount)",
            s.last_height - s.first_height + 1
        ));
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
    // HOT FIX (2026-11-18 DoubleSeal incident): the pk/root/count/signature
    // checks below MUST all pass before the overlap judgment — otherwise a
    // FORGED seal (bad signature, junk count) overlapping a real range is
    // judged DoubleSeal on unverified evidence and slashes the honest miner
    // (framing). Only a FULLY VALID overlapping seal with a DIFFERENT root
    // is a double-seal. Slice b: the stored SealedRange keeps the full prior
    // face (count/sig/pk), so the evidence below presents two COMPLETE seal
    // faces (§4.3) instead of the old count=0/no-sig placeholder.
    // Count + root reconciliation. On a full chain (horizon == 0) this is the
    // exact held-row recount plus the merkle rebuild, bit-identical to the
    // pre-horizon semantics (a full node never takes the branch below).
    // Below a fast-sync replica's snapshot horizon the rows are NOT held, so
    // the recount runs on the ANCHORED state records: held tail rows above the
    // horizon count exactly, escrow entry heights below it are exact per-block
    // facts the checkpoint state_root covers, and the residual (heights whose
    // escrow already burned, or was never mined — the state cannot tell these
    // apart) stays unverifiable: the claim is BOUNDED by it, not proven. The
    // merkle leaves below the horizon cannot be rebuilt without the block
    // hashes; the face still has to carry a valid signature over its whole
    // content (checked below), and the residual trust is the same one the
    // snapshot itself already rides — the accepted header chain / snapshot
    // source honesty (PROTOCOL.md, "Fast-sync seal reconciliation").
    if s.first_height > ctx.horizon {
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
    } else {
        let below_last = s.last_height.min(ctx.horizon);
        // above the horizon: exact held-row recount
        let mut verifiable: u32 = 0;
        for hh in (below_last + 1)..=s.last_height {
            if (ctx.mined_by)(hh, &s.miner).is_some() {
                verifiable += 1;
            }
        }
        // below the horizon: anchored escrow heights are exact facts (one
        // entry per accepted block; a released height is absent here but then
        // the range shows up in sealed_of and the overlap judgment below
        // decides duplicate vs double-seal exactly as a full node would)
        let esc_cnt = (ctx.escrow_heights_of)(&s.miner)
            .into_iter()
            .filter(|&eh| eh >= s.first_height && eh <= below_last)
            .count() as u32;
        let below_span = below_last - s.first_height + 1;
        // one escrow entry per height by construction; saturate rather than
        // underflow if a corrupt state ever breaks that invariant (only ever
        // loosens the upper bound — the safe direction)
        let unverifiable = below_span.saturating_sub(esc_cnt as u64);
        let verifiable = verifiable as u64 + esc_cnt as u64;
        let claimed = s.count as u64;
        if claimed < verifiable || claimed > verifiable + unverifiable {
            return rej(format!(
                "seal count mismatch below the snapshot horizon: claimed {} but the \
                 anchored state reconciles {} verifiable and {} unverifiable heights in range",
                s.count, verifiable, unverifiable
            ));
        }
        // the merkle root is not rebuildable without the below-horizon block
        // hashes — deliberately unchecked here, documented as residual trust.
    }
    let msg = match seal_msg_bytes(s) {
        Ok(m) => m,
        Err(e) => return rej(e),
    };
    if s.sig.len() != keys::SIG_LEN || !keys::verify_with_ctx(&pk, &msg, &s.sig, sig_ctx) {
        return rej("seal signature invalid".into());
    }
    // duplicate vs double-seal against existing sealed ranges (acceptance table)
    for r in (ctx.sealed_of)(&s.miner) {
        if s.first_height <= r.last && r.first <= s.last_height {
            if r.block_root == s.block_root {
                return rej("duplicate seal (same root overlaps an existing sealed range)".into());
            }
            // Slice b: the prior face is the seal AS IT WAS ORIGINALLY SEALED —
            // real count/sig/pk recorded in state, no placeholders.
            let prior = SealV03 {
                carries_pk: r.pk.is_some(),
                miner: s.miner,
                first_height: r.first,
                last_height: r.last,
                count: r.count,
                block_root: r.block_root,
                pk: r.pk.clone(),
                sig: r.sig.clone(),
            };
            return SealVerdict::DoubleSeal {
                evidence: (s.clone(), prior),
                against: (r.first, r.last, r.block_root),
                reason: "overlapping ranges with different roots".into(),
            };
        }
    }
    SealVerdict::Valid(SealRelease {
        miner_addr: s.miner,
        first: s.first_height,
        last: s.last_height,
        block_root: s.block_root,
        registered_pk: if s.carries_pk { Some(pk) } else { None },
        count: s.count,
        sig: s.sig.clone(),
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

// ---------------- emission (user option E, 2026-12-09; the spec revision defers to whitepaper v1.1) ----------------

pub const REWARD_R0: u64 = 50_000_000_000;
pub const REWARD_TAIL: u64 = 5_000_000_000;
pub const REWARD_HOLD: u64 = 129_600; // 90 days @ 60s nominal (schedule, not a clock)
pub const REWARD_DECAY: u64 = 6_962_400; // HOLD + 13 years @ 60s nominal

/// Emission option E: flat R0 hold over HOLD blocks (90 days nominal), linear
/// decay R0 -> R_TAIL over (DECAY-HOLD) (13 years nominal), R_TAIL forever.
/// Pure integers, floor direction pinned. Height 0 (genesis) has no coinbase;
/// reward_at is consulted for h >= 1. Milestones are BLOCK HEIGHTS, never
/// dates (red line 6; 60s is a nominal retarget assumption only).
pub fn reward_at(h: u64) -> u64 {
    if h == 0 {
        0 // genesis: no coinbase
    } else if h < REWARD_HOLD {
        REWARD_R0
    } else if h < REWARD_DECAY {
        let drop = (REWARD_R0 - REWARD_TAIL) * (h - REWARD_HOLD) / (REWARD_DECAY - REWARD_HOLD);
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
        // the genesis root is pin-invariant by the migration-gate ruling:
        // height 0 precedes any pin, so the height-aware face must see 0
        // (the heightless tip-posture face would move the anchor once the
        // draw pin arms — replay would break at record 1)
        state_root: Some(crate::state_v03::state_root_v03_at(
            &crate::state_v03::StateV03::default(),
            0,
        )),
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
    /// S6/S7 (doc 145 §4 P0③): the WARN dedup — the down-edge emits
    /// exactly one line (GATE1_VALVE_ALERTS +1 per edge), the same-height
    /// re-derivation does not re-emit, and the UP transition resets the
    /// down-state so the NEXT stand-down is a fresh edge. The per-boot
    /// statics restart means at most one re-emit after a restart
    /// (declared, log-only).
    #[test]
    fn s6_s7_valve_alert_edge_and_heartbeat_dedup() {
        // Outer test lock: this test reads and resets the dedup statics
        // directly around its face calls — hold the lock across the whole
        // body so parallel statics consumers (e.g. the UP-edge pin) cannot
        // interleave. The face's internal acquisitions reenter freely
        // (depth counter).
        gate1_test_lock_acquire();
        let _test_lock_guard = Gate1TestLockGuard;
        use super::{GATE1_VALVE_ALERTS, GATE1_VALVE_DOWN, GATE1_VALVE_LAST_EMIT_H};
        use crate::state_v03::{DutyBlock, DutyFace, VerifyAttendance, StateV03};
        // the clean-room face: the dedup statics persist across tests in
        // this binary — reset them so the edge/heartbeat asserts are
        // order-independent
        GATE1_VALVE_DOWN.store(false, std::sync::atomic::Ordering::SeqCst);
        GATE1_VALVE_LAST_EMIT_H.store(0, std::sync::atomic::Ordering::SeqCst);
        let mut st = StateV03::default();
        let mut legs: Vec<[u8; 33]> = Vec::new();
        for tag in 1..=36u8 {
            let mut a = [0u8; 33];
            a[0] = 0x01;
            a[1] = tag;
            legs.push(a);
            st.locked.insert(a, crate::v03::VERIFIER_MIN_LOCK_BASE as u64);
            st.locked_since.insert(a, 0);
        }
        let mut dead: std::collections::BTreeSet<[u8; 33]> = std::collections::BTreeSet::new();
        for a in legs.iter().take(35) {
            dead.insert(*a);
        }
        // the down-state rows: all 36 legs called 3x; 35 never vote
        for hh in 6000..=6002 {
            let mut vf = VerifyAttendance::default();
            for a in &legs {
                vf.called.insert(*a);
                if !dead.contains(a) {
                    vf.voted.insert(*a);
                }
            }
            st.duty_log.insert(
                hh,
                DutyBlock {
                    drawn: Default::default(),
                    vouched: Default::default(),
                    served: Default::default(),
                    relief: Default::default(),
                    verify: Some(vf),
                },
            );
        }
        let floor = crate::v03::VERIFIER_MIN_LOCK_BASE;
        let before = GATE1_VALVE_ALERTS.load(std::sync::atomic::Ordering::SeqCst);
        // the read point: the one live leg stays, the 35 dead legs (d=3,
        // w=0) are culled -> the armed count = 1 < 2 (the shipped
        // GATE1_POOL_FLOOR_MIN) -> the valve stands
        // down (the edge). The read rides the SAME window the rows sit in
        // (6000..=6002 inside (read_h-19, read_h]).
        let face = gate1_duty_face_at(None, &st, floor, 6003, true, 6002);
        assert!(
            face.is_none(),
            "the armed count is below the floor: the valve stands down"
        );
        let after_edge = GATE1_VALVE_ALERTS.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            after_edge >= before + 1,
            "the down-edge emits one alert line"
        );
        // the same read again: dedup — no second emission
        let face_again = gate1_duty_face_at(None, &st, floor, 6003, true, 6002);
        assert!(face_again.is_none());
        assert_eq!(
            GATE1_VALVE_ALERTS.load(std::sync::atomic::Ordering::SeqCst),
            after_edge,
            "the same-height re-derivation does not re-emit"
        );
        // the UP transition: the dead rows leave the state entirely (the
        // compaction/prune face) -> the armed count recovers -> the valve
        // stands up (the edge reset); the read rides a fresh window
        for hh in 6000..=6002 {
            st.duty_log.remove(&hh);
        }
        let face_up = gate1_duty_face_at(None, &st, floor, 6129, true, 6128);
        assert!(face_up.is_some(), "the window slid: the valve stands up");
        assert!(
            !GATE1_VALVE_DOWN.load(std::sync::atomic::Ordering::SeqCst),
            "the UP transition reset the down-state"
        );
        let _ = GATE1_VALVE_LAST_EMIT_H.load(std::sync::atomic::Ordering::SeqCst);
    }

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
        BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
        }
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

    /// Valve UP-edge reachability (hotfix 2026-12-24 rate discipline): the
    /// DOWN edge latches the shared rate-limit state and alerts once; the
    /// UP edge (`gate1_valve_recovered`, wired by [`gate1_duty_face_at`]
    /// when the floor clears) must reach THE SAME latch, so a fresh
    /// stand-down inside the 100-height heartbeat window re-alerts
    /// immediately. Pre-fix red: the recovery owned a private function-
    /// local `VALVE_DOWN` — two unrelated statics — so the latch stayed
    /// DOWN and the heartbeat suppressed the second alert.
    #[test]
    fn gate1_valve_up_edge_re_arms_the_alert() {
        // Outer test lock: this pin drives gate1_valve_alert directly (no
        // face call holds the lock for it) and asserts exact counter
        // arithmetic — hold the lock across the body so parallel
        // statics consumers cannot interleave emissions into the window.
        gate1_test_lock_acquire();
        let _test_lock_guard = Gate1TestLockGuard;
        // the clean-room face: the dedup statics persist across tests in
        // this binary — reset them so the exact counter arithmetic is
        // order-independent (the UP edge the pin exercises must run from
        // the idle arm, not from a latch a parallel pin left behind)
        GATE1_VALVE_DOWN.store(false, std::sync::atomic::Ordering::SeqCst);
        GATE1_VALVE_LAST_EMIT_H.store(0, std::sync::atomic::Ordering::SeqCst);
        const DOWN_EDGE_H: u64 = 8000;
        const FRESH_H: u64 = 8050; // inside the 100-height heartbeat
        let before =
            GATE1_VALVE_ALERTS.load(std::sync::atomic::Ordering::SeqCst) as u64;
        // DOWN edge: first stand-down alerts and latches the valve DOWN.
        gate1_valve_alert(DOWN_EDGE_H, 1);
        assert_eq!(
            GATE1_VALVE_ALERTS.load(std::sync::atomic::Ordering::SeqCst) as u64,
            before + 1,
            "DOWN edge fires the one greppable alert"
        );
        // UP edge: the duty face's armed arm runs the recovery — the SAME
        // shared latch must clear.
        gate1_valve_recovered();
        // A fresh stand-down inside the heartbeat window re-alerts on its
        // DOWN edge (no 100-height wait-out).
        gate1_valve_alert(FRESH_H, 1);
        assert_eq!(
            GATE1_VALVE_ALERTS.load(std::sync::atomic::Ordering::SeqCst) as u64,
            before + 2,
            "UP edge reached: fresh DOWN edge re-alerts inside the heartbeat"
        );
        // leave the shared state UP so other faces start from the idle arm
        gate1_valve_recovered();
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
                htlc: None,
                challenge: None,
                kind: TX_KIND_SEND,
                from: full.header.miner,
                nonce: 100 + i,
                fee: 0,
                to: fixed_addr(0x20 + i as u8),
                amount: 1_000 + i,
                ops: vec![],
                gov: None,
                first_pk: if i == 0 {
                    Some(vec![7u8; keys::PK_LEN])
                } else {
                    None
                },
                sig: vec![0xaau8; keys::SIG_LEN],
            });
        }
        for i in 0..8u64 {
            txs.push(TxV03 {
                htlc: None,
                challenge: None,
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
                gov: None,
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
                pk: if i == 0 {
                    Some(vec![7u8; keys::PK_LEN])
                } else {
                    None
                },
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

        assert!(
            decode_block_v03(&enc[..enc.len() - 1]).is_err(),
            "truncation rejected"
        );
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
            htlc: None,
            challenge: None,
            kind: TX_KIND_LOCK,
            from: dup.header.miner,
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 1,
            ops: vec![],
            gov: None,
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
        assert!(
            encode_block_v03(&forged_header).is_err(),
            "seals_count cap enforced"
        );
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
        assert!(
            decode_block_v03(&e2).is_err() || n == 0,
            "corrupted seal bytes rejected"
        );
    }

    /// SPEC-14: canonical varints — shortest form only, both at the Writer and the
    /// shared Reader (KAT).
    #[test]
    fn spec14_canonical_varint() {
        let mut w = Writer::new();
        w.varint(0);
        w.varint(127);
        w.varint(128);
        assert_eq!(
            w.out,
            vec![0x00, 0x7f, 0x80, 0x01],
            "LEB128 shortest form only"
        );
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
                7, 216, 12, 25, 13, 226, 15, 123, 255, 29, 119, 111, 148, 84, 185, 250, 108, 52,
                155, 235, 183, 164, 14, 254, 52, 103, 3, 144, 182, 98, 227, 84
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
        assert_ne!(
            probe(&|h| h.height += 1),
            s0,
            "height binds (formula param)"
        );
        assert_ne!(
            probe(&|h| h.prev = fake_hash(999)),
            s0,
            "prev binds (formula param)"
        );
        assert_ne!(probe(&|h| h.miner = fixed_addr(0x99)), s0, "miner binds");
        assert_ne!(probe(&|h| h.tx_root = fake_hash(1)), s0, "tx_root binds");
        assert_ne!(
            probe(&|h| h.state_root = Some(fake_hash(2))),
            s0,
            "state_root binds"
        );
        assert_ne!(
            probe(&|h| h.seals_root = fake_hash(3)),
            s0,
            "seals_root binds"
        );
        assert_ne!(
            probe(&|h| h.vouches_root = fake_hash(4)),
            s0,
            "vouches_root binds"
        );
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
        assert_ne!(
            pow_seed_v03(&b.header, 43).unwrap(),
            s0,
            "nonce varies the seed"
        );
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
            let mut level: Vec<[u8; 32]> = ls.iter().map(&hl).collect();
            while level.len() > 1 {
                let mut next = vec![];
                for i in 0..level.len() / 2 + level.len() % 2 {
                    let j = i * 2;
                    let a = level[j];
                    let b = if j + 1 < level.len() {
                        level[j + 1]
                    } else {
                        level[j]
                    };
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
        let ls: Vec<[u8; 32]> = (0..5u64)
            .map(|i| sha(&(i * 11 + 1).to_le_bytes()))
            .collect();
        let root = merkle_root(&ls);
        for idx in 0..5usize {
            let proof = merkle_proof(&ls, idx).unwrap();
            assert!(
                merkle_verify(&root, &ls[idx], idx, &proof),
                "proof verifies at idx={idx}"
            );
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
            htlc: None,
            challenge: None,
            kind: TX_KIND_BATCH,
            from: fixed_addr(0x10),
            nonce: 7,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![
                BatchOp::Send {
                    to: fixed_addr(0x21),
                    amount: 500,
                },
                BatchOp::Lock { amount: 1_000 },
                BatchOp::Unlock { amount: 250 },
            ],
            gov: None,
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
        assert_eq!(
            tx_weight(&t).unwrap(),
            body.len() as u64 + FEE_WEIGHT_PER_OP * 3
        );
        let s = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from: fixed_addr(0x10),
            nonce: 8,
            fee: 0,
            to: fixed_addr(0x22),
            amount: 500,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: Vec::new(),
        };
        assert_ne!(tx_id_v03(&s).unwrap(), tx_id_v03(&t).unwrap());
    }

    /// Standalone tx wire face (T1-node): round-trip is bit-exact and tx_id-stable
    /// for all payload shapes (lock, send, full 256-op batch, witness-carrying).
    #[test]
    fn tx_standalone_roundtrip() {
        let batch = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_BATCH,
            from: fixed_addr(0x10),
            nonce: 7,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: (0..MAX_BATCH_OPS)
                .map(|j| BatchOp::Send {
                    to: fixed_addr(0x30 + (j % 32) as u8),
                    amount: j as u64,
                })
                .collect(),
            gov: None,
            first_pk: Some(vec![7u8; keys::PK_LEN]),
            sig: vec![0xaau8; keys::SIG_LEN],
        };
        let lock = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_LOCK,
            from: fixed_addr(0x11),
            nonce: u64::MAX,
            fee: 0,
            to: [0u8; 33],
            amount: u64::MAX,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: vec![0xbbu8; keys::SIG_LEN],
        };
        let send = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from: fixed_addr(0x12),
            nonce: 1,
            fee: 0,
            to: fixed_addr(0x22),
            amount: 500,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: vec![0xccu8; keys::SIG_LEN],
        };
        for t in [batch, lock, send] {
            let enc = encode_tx_v03(&t).unwrap();
            assert!(
                enc.len() <= TX_MAX_BYTES,
                "encoded tx must sit under the cap"
            );
            let dec = decode_tx_v03(&enc).unwrap();
            assert_eq!(dec, t, "standalone roundtrip must be bit-exact");
            assert_eq!(
                encode_tx_v03(&dec).unwrap(),
                enc,
                "re-encode must be canonical"
            );
            assert_eq!(
                tx_id_v03(&dec).unwrap(),
                tx_id_v03(&t).unwrap(),
                "tx_id must be identical in and out of the wire face"
            );
        }
    }

    /// Standalone tx decode rejects trailing bytes after the witness segment.
    #[test]
    fn tx_standalone_rejects_trailing() {
        let t = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_LOCK,
            from: fixed_addr(0x10),
            nonce: 3,
            fee: 0,
            to: [0u8; 33],
            amount: 9,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: vec![1u8; keys::SIG_LEN],
        };
        let mut enc = encode_tx_v03(&t).unwrap();
        enc.push(0x00);
        assert!(
            decode_tx_v03(&enc).is_err(),
            "trailing byte must be rejected"
        );
        let mut enc2 = encode_tx_v03(&t).unwrap();
        enc2.extend_from_slice(&encode_tx_v03(&t).unwrap()); // a whole second tx
        assert!(
            decode_tx_v03(&enc2).is_err(),
            "concatenated txs must be rejected"
        );
    }

    /// Standalone tx decode fails closed on truncation at every cut point.
    #[test]
    fn tx_standalone_rejects_truncation() {
        let t = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_BATCH,
            from: fixed_addr(0x10),
            nonce: 5,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![
                BatchOp::Send {
                    to: fixed_addr(0x21),
                    amount: 1,
                },
                BatchOp::Lock { amount: 2 },
            ],
            gov: None,
            first_pk: Some(vec![9u8; keys::PK_LEN]),
            sig: vec![2u8; keys::SIG_LEN],
        };
        let enc = encode_tx_v03(&t).unwrap();
        for cut in [0, 1, enc.len() / 2, enc.len() - 2, enc.len() - 1] {
            assert!(
                decode_tx_v03(&enc[..cut]).is_err(),
                "truncation at {cut} must be rejected"
            );
        }
        assert!(decode_tx_v03(&[]).is_err(), "empty buffer rejected");
    }

    /// Standalone tx decode enforces TX_MAX_BYTES before parsing (fail-closed,
    /// no allocation driven by attacker-declared lengths).
    #[test]
    fn tx_standalone_rejects_oversized() {
        let big = vec![0u8; TX_MAX_BYTES + 1];
        assert!(
            decode_tx_v03(&big).is_err(),
            "over-cap buffer rejected outright"
        );
        let at_cap = vec![0u8; TX_MAX_BYTES];
        // exactly at the cap parses (and fails as garbage — but must not trip the cap)
        let err = decode_tx_v03(&at_cap).unwrap_err();
        assert!(
            !err.contains("TX_MAX_BYTES"),
            "at-cap buffer must not be rejected by the cap itself: {err}"
        );
    }

    /// Standalone seal wire face roundtrip: bit-exact, canonical re-encode,
    /// seal_id identical in and out of the wire face, and the wire bytes equal
    /// the in-body form (body encoder writes seal_face_bytes verbatim).
    #[test]
    fn seal_standalone_roundtrip() {
        let full = SealV03 {
            carries_pk: true,
            miner: fixed_addr(0x51),
            first_height: 300,    // 2-byte varint
            last_height: 100_000, // 3-byte varint
            count: 17,
            block_root: fake_hash(9),
            pk: Some(vec![7u8; keys::PK_LEN]),
            sig: vec![0xcdu8; keys::SIG_LEN],
        };
        let slim = SealV03 {
            carries_pk: false,
            miner: fixed_addr(0x52),
            first_height: 1,
            last_height: 8,
            count: 8,
            block_root: fake_hash(10),
            pk: None,
            sig: vec![0xceu8; keys::SIG_LEN],
        };
        for s in [full, slim] {
            let enc = encode_seal_v03(&s).unwrap();
            assert!(
                enc.len() <= SEAL_MAX_BYTES,
                "encoded seal must sit under the cap"
            );
            assert_eq!(
                enc,
                seal_face_bytes(&s).unwrap(),
                "wire face must equal the in-body form"
            );
            let dec = decode_seal_v03(&enc).unwrap();
            assert_eq!(dec, s, "standalone roundtrip must be bit-exact");
            assert_eq!(
                encode_seal_v03(&dec).unwrap(),
                enc,
                "re-encode must be canonical"
            );
            assert_eq!(
                seal_id_v03(&dec).unwrap(),
                seal_id_v03(&s).unwrap(),
                "seal_id must be identical in and out of the wire face"
            );
        }
    }

    /// Standalone seal decode rejects trailing bytes after the seal.
    #[test]
    fn seal_standalone_rejects_trailing() {
        let s = SealV03 {
            carries_pk: false,
            miner: fixed_addr(0x53),
            first_height: 3,
            last_height: 10,
            count: 3,
            block_root: fake_hash(11),
            pk: None,
            sig: vec![1u8; keys::SIG_LEN],
        };
        let mut enc = encode_seal_v03(&s).unwrap();
        enc.push(0x00);
        assert!(
            decode_seal_v03(&enc).is_err(),
            "trailing byte must be rejected"
        );
        let mut enc2 = encode_seal_v03(&s).unwrap();
        enc2.extend_from_slice(&encode_seal_v03(&s).unwrap()); // a whole second seal
        assert!(
            decode_seal_v03(&enc2).is_err(),
            "concatenated seals must be rejected"
        );
    }

    /// Standalone seal decode fails closed on truncation at every cut point
    /// (long form with the pk segment, so cuts land inside every field class).
    #[test]
    fn seal_standalone_rejects_truncation() {
        let s = SealV03 {
            carries_pk: true,
            miner: fixed_addr(0x54),
            first_height: 300,
            last_height: 100_000,
            count: 17,
            block_root: fake_hash(12),
            pk: Some(vec![9u8; keys::PK_LEN]),
            sig: vec![2u8; keys::SIG_LEN],
        };
        let enc = encode_seal_v03(&s).unwrap();
        for cut in [0, 1, enc.len() / 2, enc.len() - 2, enc.len() - 1] {
            assert!(
                decode_seal_v03(&enc[..cut]).is_err(),
                "truncation at {cut} must be rejected"
            );
        }
        assert!(decode_seal_v03(&[]).is_err(), "empty buffer rejected");
    }

    /// Standalone seal decode enforces SEAL_MAX_BYTES before parsing (fail-closed).
    #[test]
    fn seal_standalone_rejects_oversized() {
        let big = vec![0u8; SEAL_MAX_BYTES + 1];
        assert!(
            decode_seal_v03(&big).is_err(),
            "over-cap buffer rejected outright"
        );
        let at_cap = vec![0u8; SEAL_MAX_BYTES];
        // exactly at the cap parses (and fails as garbage — but must not trip the cap)
        let err = decode_seal_v03(&at_cap).unwrap_err();
        assert!(
            !err.contains("SEAL_MAX_BYTES"),
            "at-cap buffer must not be rejected by the cap itself: {err}"
        );
    }

    /// state_root flag rule (header-level; genesis exempt at height 0).
    #[test]
    fn state_root_flag_rule() {
        let mut h = sample_block().header;
        assert!(validate_state_root_rule(&h).is_ok(), "h=77 needs no root");
        h.height = 50;
        h.state_root = None;
        assert!(validate_state_root_rule(&h).is_err(), "h=50 requires root");
        h.state_root = Some(fake_hash(1));
        assert!(validate_state_root_rule(&h).is_ok());
        h.height = 51;
        assert!(
            validate_state_root_rule(&h).is_err(),
            "h=51 must not carry root"
        );
        assert!(
            validate_state_root_rule(&genesis_header()).is_ok(),
            "genesis exempt"
        );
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
        let hash_of = |hh: u64| {
            if (1..=40).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let mined_by = |hh: u64, m: &[u8; 33]| {
            if *m == miner && (1..=40).contains(&hh) {
                mined.get(&hh).copied()
            } else if (1..=40).contains(&hh) {
                Some(fake_hash(hh + 10_000))
            } else {
                None
            }
        };
        let registry: std::collections::HashMap<[u8; 33], Vec<u8>> =
            std::collections::HashMap::new();
        let pk_of = |a: &[u8; 33]| registry.get(a).cloned();
        let sealed_of = |_a: &[u8; 33]| Vec::new();
        let ctx = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
            horizon: 0,
            escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
        };

        let leaves: Vec<[u8; 32]> = [3u64, 5, 9]
            .iter()
            .map(|&h| seal_leaf(h, &fake_hash(h)))
            .collect();
        let root = merkle_root(&leaves);
        let s = signed_seal(&sk, &pk, 3, 10, 3, root, true);
        match validate_seal(&s, &ctx(11)) {
            SealVerdict::Valid(rel) => {
                assert_eq!(rel.miner_addr, miner);
                assert!(
                    rel.registered_pk.is_some(),
                    "first seal returns pk for registration"
                );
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
            horizon: 0,
            escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
        };
        let s2 = signed_seal(&sk, &pk, 1, 40, 3, root, false);
        assert!(matches!(
            validate_seal(&s2, &ctx_reg(41)),
            SealVerdict::Valid(_)
        ));
        let s3 = signed_seal(&sk, &pk, 1, 40, 3, root, false);
        assert!(matches!(
            validate_seal(&s3, &ctx(41)),
            SealVerdict::Reject(_)
        ));

        // wrong count / wrong root / covering the carrying block / count 0 / count>B
        for bad in [
            signed_seal(&sk, &pk, 3, 10, 4, root, true),
            signed_seal(&sk, &pk, 3, 10, 3, fake_hash(777), true),
            signed_seal(&sk, &pk, 3, 11, 3, root, true),
            signed_seal(&sk, &pk, 3, 10, 0, root, true),
            signed_seal(&sk, &pk, 1, 40, 33, root, true),
        ] {
            assert!(matches!(
                validate_seal(&bad, &ctx(11)),
                SealVerdict::Reject(_)
            ));
        }

        // acceptance table: duplicate (same root overlapping) -> reject;
        // double-seal (different root overlapping, FULLY VALID seal) ->
        // DoubleSeal evidence. HOT FIX (2026-11-18): full validation runs
        // BEFORE the overlap judgment — a forged overlapping seal (bad
        // root/count/sig) rejects and can never slash an honest miner.
        // Slice b: the prior entry carries the full original face.
        let sealed_same = |_a: &[u8; 33]| {
            vec![SealedRange {
                first: 3,
                last: 10,
                block_root: root,
                count: 3,
                sig: vec![0x5Au8; keys::SIG_LEN],
                pk: None,
            }]
        };
        let ctx_dup = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_same,
            horizon: 0,
            escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
        };
        let sd = signed_seal(&sk, &pk, 4, 12, 3, root, true);
        assert!(matches!(
            validate_seal(&sd, &ctx_dup(13)),
            SealVerdict::Reject(_)
        ));
        // forged overlapping seal: root/count do not verify -> Reject (never
        // DoubleSeal — the pre-hot-fix order slashed on unverified evidence)
        let sx_bad = signed_seal(&sk, &pk, 4, 12, 2, fake_hash(777), true);
        assert!(
            matches!(validate_seal(&sx_bad, &ctx_dup(13)), SealVerdict::Reject(_)),
            "forged overlapping seal must reject, never DoubleSeal"
        );
        // fully VALID overlapping seal with a different root -> DoubleSeal
        // (the fixture's mined heights inside [4..=12] are {5, 9})
        let chain_leaves: Vec<[u8; 32]> = [5u64, 9]
            .iter()
            .map(|&h| seal_leaf(h, &fake_hash(h)))
            .collect();
        let valid_other = merkle_root(&chain_leaves);
        let sx = signed_seal(&sk, &pk, 4, 12, 2, valid_other, true);
        match validate_seal(&sx, &ctx_dup(13)) {
            SealVerdict::DoubleSeal {
                evidence, against, ..
            } => {
                assert_eq!(against, (3, 10, root));
                assert_eq!(evidence.0.block_root, valid_other);
                // slice b: the prior face is COMPLETE — the real count/sig as
                // originally sealed, not count=0/no-sig placeholders
                assert_eq!(evidence.1.first_height, 3);
                assert_eq!(evidence.1.last_height, 10);
                assert_eq!(evidence.1.block_root, root);
                assert_eq!(evidence.1.count, 3, "prior face carries the real count");
                assert_eq!(
                    evidence.1.sig,
                    vec![0x5Au8; keys::SIG_LEN],
                    "prior face carries the real signature"
                );
                assert!(
                    !evidence.1.carries_pk && evidence.1.pk.is_none(),
                    "prior face stays faithful: the original did not carry a pk"
                );
            }
            other => panic!("overlapping different-root must be DoubleSeal, got {other:?}"),
        }

        // disjoint different-root is NOT a conflict (predicate level)
        let a = signed_seal(&sk, &pk, 3, 10, 3, root, true);
        let other_root = merkle_root(&[seal_leaf(3, &fake_hash(3))]);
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
        assert!(
            !double_seal_conflict(&a, &b2),
            "disjoint ranges never conflict"
        );
    }

    /// Batch 9 M1: below-the-horizon seal reconciliation. A fast-sync replica
    /// holds no rows at or under its snapshot checkpoint, so the recount of a
    /// seal dipping below the horizon runs on the ANCHORED state records:
    /// escrow entry heights are exact facts (checkpoint state_root covers
    /// them), heights whose escrow already burned are bounded-but-unproven
    /// (documented residual trust), and duplicate/double-seal routing stays
    /// exactly on the hot-fix order (full pk/addr/signature validation before
    /// any overlap judgment).
    #[test]
    fn seal_below_the_snapshot_horizon_reconciles_from_anchored_state() {
        let (sk, pk) = keys::keypair_from_seed(&[0x5eu8; 32]);
        let miner = addr_bytes_of_pk(&pk);

        // Drill shape: every height 1..=60 mined by the miner, rows held ONLY
        // above 50 (the replica starts at h=51), escrow holds heights 1..=52
        // outstanding (nothing released yet).
        let mined_by = |hh: u64, m: &[u8; 33]| -> Option<[u8; 32]> {
            if *m == miner && hh > 50 && (1..=60).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let hash_of = |hh: u64| -> Option<[u8; 32]> {
            if hh > 50 && (1..=60).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let pk_of = |_: &[u8; 33]| -> Option<Vec<u8>> { None };
        let sealed_of = |_: &[u8; 33]| -> Vec<SealedRange> { Vec::new() };
        let escrow: Vec<u64> = (1..=52).collect();
        let escrow_heights_of = move |_: &[u8; 33]| -> Vec<u64> { escrow.clone() };
        let ctx = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
            horizon: 50,
            escrow_heights_of: &escrow_heights_of,
        };

        // the crossing drill seal [1..=32] riding h=53: all 32 heights are
        // escrow-anchored, so the reconciliation is EXACT — count 32 passes,
        // 31 and 33 refuse. (The root is not rebuildable below the horizon;
        // the face is signature-bound instead.)
        let leaves: Vec<[u8; 32]> = (1..=32).map(|h| seal_leaf(h, &fake_hash(h))).collect();
        let root = merkle_root(&leaves);
        let s = signed_seal(&sk, &pk, 1, 32, 32, root, true);
        assert!(
            matches!(validate_seal(&s, &ctx(53)), SealVerdict::Valid(_)),
            "the crossing drill seal must validate on the anchored escrow basis"
        );
        for bad_count in [31u32, 33] {
            let bad = signed_seal(&sk, &pk, 1, 32, bad_count, root, true);
            assert!(
                matches!(validate_seal(&bad, &ctx(53)), SealVerdict::Reject(_)),
                "crossing claim of {bad_count} must refuse (anchored records say 32)"
            );
        }

        // burned residual: nothing anchored below the horizon any more — the
        // claim is bounded by the span, not proven. Honest framing: this is
        // the documented delegation to snapshot-source / accepted-chain
        // honesty; the signature still binds the miner to its claim.
        let no_escrow = |_: &[u8; 33]| -> Vec<u64> { Vec::new() };
        let ctx_burn = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
            horizon: 50,
            escrow_heights_of: &no_escrow,
        };
        let burned = signed_seal(&sk, &pk, 1, 32, 32, root, true);
        assert!(
            matches!(validate_seal(&burned, &ctx_burn(53)), SealVerdict::Valid(_)),
            "escrow-burned below-horizon claim is delegated (bounded by the span)"
        );
        let burned_small = signed_seal(&sk, &pk, 1, 32, 7, root, true);
        assert!(
            matches!(
                validate_seal(&burned_small, &ctx_burn(53)),
                SealVerdict::Valid(_)
            ),
            "any in-span claim passes when nothing below is anchored (delegation)"
        );

        // straddling seal [40..=60] riding h=61: heights 51..=60 recount from
        // held rows (10) and 40..=50 from escrow (11 — the horizon height
        // itself is below-boundary, its row is not held but its escrow entry
        // is anchored) — exact again (0 unverifiable), so 21 passes and 20/22
        // refuse.
        let str_leaves: Vec<[u8; 32]> = (40..=60).map(|h| seal_leaf(h, &fake_hash(h))).collect();
        let str_root = merkle_root(&str_leaves);
        let straddle = signed_seal(&sk, &pk, 40, 60, 21, str_root, true);
        assert!(
            matches!(validate_seal(&straddle, &ctx(61)), SealVerdict::Valid(_)),
            "straddling seal reconciles rows above + escrow below, exactly"
        );
        for bad_count in [20u32, 22] {
            let bad = signed_seal(&sk, &pk, 40, 60, bad_count, str_root, true);
            assert!(
                matches!(validate_seal(&bad, &ctx(61)), SealVerdict::Reject(_)),
                "straddling claim of {bad_count} must refuse (exact reconciliation says 21)"
            );
        }

        // duplicate/double-seal routing survives the horizon: a released
        // range [1..=32] is recorded in state (escrow consumed), the same
        // re-seal is a DUPLICATE, and a fully-valid different-root overlap is
        // a DoubleSeal — never a count mismatch, never a forged-slash.
        let prior = |_: &[u8; 33]| -> Vec<SealedRange> {
            vec![SealedRange {
                first: 1,
                last: 32,
                block_root: root,
                count: 32,
                sig: vec![0x5Au8; keys::SIG_LEN],
                pk: None,
            }]
        };
        let no_escrow2 = |_: &[u8; 33]| -> Vec<u64> { Vec::new() };
        let ctx_dup = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &prior,
            horizon: 50,
            escrow_heights_of: &no_escrow2,
        };
        let same = signed_seal(&sk, &pk, 1, 32, 32, root, true);
        assert!(
            matches!(validate_seal(&same, &ctx_dup(53)), SealVerdict::Reject(_)),
            "re-sealing a below-horizon released range stays a duplicate"
        );
        let other_root = merkle_root(&[seal_leaf(777, &fake_hash(777))]);
        let forged_fresh = signed_seal(&sk, &pk, 1, 32, 32, other_root, true);
        match validate_seal(&forged_fresh, &ctx_dup(53)) {
            SealVerdict::DoubleSeal { against, .. } => {
                assert_eq!(against, (1, 32, root));
            }
            other => panic!("valid-face overlap must be DoubleSeal, got {other:?}"),
        }
    }

    /// Batch 9 M1: the exact paths the horizon machinery must never loosen —
    /// held-tail seals verify exactly on a replica, and a full node (horizon
    /// 0) never enters the anchored shortcut at all.
    #[test]
    fn seal_above_the_horizon_and_full_nodes_stay_exact() {
        let (sk, pk) = keys::keypair_from_seed(&[0x6fu8; 32]);
        let miner = addr_bytes_of_pk(&pk);

        let mined_by = |hh: u64, m: &[u8; 33]| -> Option<[u8; 32]> {
            if *m == miner && hh > 50 && (1..=60).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let hash_of = |hh: u64| -> Option<[u8; 32]> {
            if hh > 50 && (1..=60).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let pk_of = |_: &[u8; 33]| -> Option<Vec<u8>> { None };
        let sealed_of = |_: &[u8; 33]| -> Vec<SealedRange> { Vec::new() };
        let escrow_heights_of = |_: &[u8; 33]| -> Vec<u64> { Vec::new() };
        let ctx = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
            horizon: 50,
            escrow_heights_of: &escrow_heights_of,
        };

        // a tail seal fully above the horizon verifies the EXACT way on the
        // replica: right count+root passes, wrong count or wrong root refuse
        // (original recount semantics, now actually reachable on a replica).
        let tail_leaves: Vec<[u8; 32]> = (51..=52).map(|h| seal_leaf(h, &fake_hash(h))).collect();
        let tail_root = merkle_root(&tail_leaves);
        let good = signed_seal(&sk, &pk, 51, 52, 2, tail_root, true);
        assert!(matches!(
            validate_seal(&good, &ctx(53)),
            SealVerdict::Valid(_)
        ));
        let bad_count = signed_seal(&sk, &pk, 51, 52, 1, tail_root, true);
        assert!(
            matches!(validate_seal(&bad_count, &ctx(53)), SealVerdict::Reject(_)),
            "held-tail recount stays exact: claimed 1, chain shows 2"
        );
        let bad_root = signed_seal(&sk, &pk, 51, 52, 2, fake_hash(999), true);
        assert!(
            matches!(validate_seal(&bad_root, &ctx(53)), SealVerdict::Reject(_)),
            "held-tail merkle rebuild stays exact"
        );

        // a full node (horizon 0) NEVER takes the anchored shortcut: with no
        // rows below 50 the very same crossing seal recounts to zero and
        // rejects — the escrow records are irrelevant at horizon 0.
        let escrow: Vec<u64> = (1..=52).collect();
        let escrow_heights_of_full = move |_: &[u8; 33]| -> Vec<u64> { escrow.clone() };
        let ctx_full = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
            horizon: 0,
            escrow_heights_of: &escrow_heights_of_full,
        };
        let leaves: Vec<[u8; 32]> = (1..=32).map(|h| seal_leaf(h, &fake_hash(h))).collect();
        let crossing = signed_seal(&sk, &pk, 1, 32, 32, merkle_root(&leaves), true);
        assert!(
            matches!(
                validate_seal(&crossing, &ctx_full(53)),
                SealVerdict::Reject(_)
            ),
            "full nodes keep recounting from rows only — no horizon shortcut"
        );
    }

    /// Batch 13 M3: the recount span is bounded by the escrow window BEFORE
    /// any row scanning — a 65-wide seal (count within bounds, so the old
    /// checks passed it into an O(chain-height) loop before the signature
    /// check) is typed-rejected with ZERO mined_by traffic, while an honest
    /// full-window 64-wide shape (32 mined heights spread across [1..=64])
    /// still validates, scanning at most the window itself.
    #[test]
    fn seal_span_is_bounded_by_the_escrow_window_before_any_scan() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (sk, pk) = keys::keypair_from_seed(&[0x77u8; 32]);
        let miner = addr_bytes_of_pk(&pk);
        let scans = AtomicUsize::new(0);
        let mined: Vec<u64> = (1..=64).step_by(2).collect(); // 32 heights in [1..=64]
        let mined_by = |hh: u64, m: &[u8; 33]| -> Option<[u8; 32]> {
            scans.fetch_add(1, Ordering::SeqCst);
            if *m == miner && mined.contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let hash_of = |hh: u64| -> Option<[u8; 32]> {
            if (1..=64).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let pk_of = |_: &[u8; 33]| -> Option<Vec<u8>> { None };
        let sealed_of = |_: &[u8; 33]| -> Vec<SealedRange> { Vec::new() };
        let escrow_heights_of = |_: &[u8; 33]| -> Vec<u64> { Vec::new() };
        let ctx = SealCtx {
            current_height: 65,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
            horizon: 0,
            escrow_heights_of: &escrow_heights_of,
        };

        // honest 64-wide shape: span exactly at the window, count at the cap
        let leaves: Vec<[u8; 32]> = mined.iter().map(|&h| seal_leaf(h, &fake_hash(h))).collect();
        let honest = signed_seal(&sk, &pk, 1, 64, 32, merkle_root(&leaves), true);
        assert!(
            matches!(validate_seal(&honest, &ctx), SealVerdict::Valid(_)),
            "a full-window honest seal must validate"
        );
        let scans_after_honest = scans.load(Ordering::SeqCst);
        assert!(
            scans_after_honest <= 64,
            "the honest recount scanned {scans_after_honest} heights (window is 64)"
        );

        // forged 65-wide seal: typed reject with ZERO additional scan traffic
        let wide = signed_seal(&sk, &pk, 1, 65, 1, fake_hash(424242), true);
        scans.store(0, Ordering::SeqCst);
        match validate_seal(&wide, &ctx) {
            SealVerdict::Reject(e) => {
                assert!(
                    e.contains("escrow window"),
                    "the typed error must name the window bound: {e}"
                );
            }
            other => panic!("a 65-wide seal must be rejected, got {other:?}"),
        }
        assert_eq!(
            scans.load(Ordering::SeqCst),
            0,
            "the width gate must fire before any row scan"
        );
    }

    /// Batch 10 F-2: the KNOWN, one-directional divergence between a full
    /// node and a fast-sync replica, pinned as a reproducible fact instead of
    /// folklore. A FORGED-root crossing seal (valid face, honest count, wrong
    /// merkle root over the below-horizon leaves) is REJECTED by a full node
    /// (horizon 0 rebuilds every leaf and compares the root) and ACCEPTED by
    /// a fast-sync replica (horizon 50 cannot rebuild below-horizon leaves;
    /// the face is still signature-checked and the count bounded by the
    /// anchored escrow records). The divergence is strictly one-directional:
    /// a replica only ever OVER-accepts, never rejects an honest chain, so it
    /// cannot wedge on honest traffic — but its seal verdict does NOT
    /// constitute consensus. Only a full node's acceptance is final, and a
    /// fast-sync replica must not present itself as a verification witness
    /// for seal claims (PROTOCOL §3.2, SECURITY §3.2).
    #[test]
    fn forged_root_crossing_seal_diverges_replica_accepts_full_node_rejects() {
        let (sk, pk) = keys::keypair_from_seed(&[0x71u8; 32]);
        let miner = addr_bytes_of_pk(&pk);
        // full-node view: every height 1..=60 held as rows
        let mined_by_full = |hh: u64, m: &[u8; 33]| -> Option<[u8; 32]> {
            if *m == miner && (1..=60).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        // replica view: rows start at 51 — nothing at or below the horizon
        let mined_by_replica = |hh: u64, m: &[u8; 33]| -> Option<[u8; 32]> {
            if *m == miner && hh > 50 && (1..=60).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let hash_of_full = |hh: u64| -> Option<[u8; 32]> {
            if (1..=60).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let hash_of_replica = |hh: u64| -> Option<[u8; 32]> {
            if hh > 50 && (1..=60).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let pk_of = |_: &[u8; 33]| -> Option<Vec<u8>> { None };
        let sealed_of = |_: &[u8; 33]| -> Vec<SealedRange> { Vec::new() };
        let escrow: Vec<u64> = (1..=52).collect();
        let escrow_heights_of = move |_: &[u8; 33]| -> Vec<u64> { escrow.clone() };
        let ctx_full = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hash_of_full,
            mined_by: &mined_by_full,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
            horizon: 0,
            escrow_heights_of: &escrow_heights_of,
        };
        let ctx_replica = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hash_of_replica,
            mined_by: &mined_by_replica,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
            horizon: 50,
            escrow_heights_of: &escrow_heights_of,
        };

        // the forged crossing seal: honest face, honest count, WRONG root —
        // the below-horizon leaves hash to something else entirely
        let forged = signed_seal(&sk, &pk, 1, 32, 32, fake_hash(424242), true);

        // full node: recounts all 32 leaves from rows, root mismatch -> typed
        // rejection
        match validate_seal(&forged, &ctx_full(53)) {
            SealVerdict::Reject(e) => {
                assert!(
                    e.contains("block_root mismatch"),
                    "the full node must name the root mismatch: {e}"
                );
            }
            other => panic!("a full node must reject a forged root, got {other:?}"),
        }
        // replica: cannot rebuild below-horizon leaves -> the known
        // over-acceptance, now a pinned reproducible fact
        assert!(
            matches!(
                validate_seal(&forged, &ctx_replica(53)),
                SealVerdict::Valid(_)
            ),
            "the replica's one-directional over-acceptance of a forged-root \
             crossing seal is the documented divergence"
        );
    }

    /// Batch 10: deterministic fuzz over the horizon-reconciliation edges —
    /// horizon=0 (full node), horizon=tip-1 (rows held only at the carrying
    /// height), horizons inside/before/past the seal range, and
    /// escrow↔row inconsistencies (records missing heights, phantom heights
    /// the rows contradict). Pinned invariants, every iteration:
    /// ① a full node (horizon 0) reaches the SAME verdict regardless of what
    ///   the escrow records claim — escrow is irrelevant at horizon 0;
    /// ② an honest seal backed by the anchored records is NEVER rejected on
    ///   a replica at any horizon (the one-way property: honest chains never
    ///   wedge a fast-sync node);
    /// ③ every hostile shape returns a typed verdict, never a panic.
    #[test]
    fn c10_seal_horizon_edge_fuzz() {
        let mut rng: u64 = 0x00c1_0000_0001;
        let lcg = |rng: &mut u64| {
            *rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *rng >> 33
        };
        let mut honest_replica_ok = 0u64;
        let mut full_node_escrow_independent = 0u64;
        for iter in 0..400u64 {
            let seed: [u8; 32] =
                std::array::from_fn(|i| (i as u8).wrapping_add(iter as u8).wrapping_mul(7));
            let (sk, pk) = keys::keypair_from_seed(&seed);
            let miner = addr_bytes_of_pk(&pk);
            // deterministic topology per iteration
            let anchor_h = lcg(&mut rng) % 40;
            let first = anchor_h + 1 + (lcg(&mut rng) % 8);
            let span = 1 + (lcg(&mut rng) % 12);
            let last = first + span - 1;
            let cur = last + 2 + (lcg(&mut rng) % 5);
            let horizon = match iter % 6 {
                // explicit edge coverage, plus random interior shapes
                0 => 0,
                1 => cur - 1, // rows held only at the carrying height - 1
                2 => first,   // horizon exactly at the range start
                3 => last,    // horizon exactly at the range end
                _ => anchor_h + 1 + (lcg(&mut rng) % cur.saturating_sub(anchor_h + 1)),
            }
            .min(cur - 1);
            // which range heights the miner actually mined (per-height mask;
            // `first` is always mined so every iteration exercises the
            // invariants)
            let mask = lcg(&mut rng);
            let mut mined: Vec<u64> = (first..=last)
                .filter(|hh| (mask >> (hh % 64)) & 1 == 1)
                .collect();
            if !mined.contains(&first) {
                mined.push(first);
                mined.sort_unstable();
            }
            let count = mined.len() as u32;
            let leaves: Vec<[u8; 32]> = mined
                .iter()
                .map(|&hh| seal_leaf(hh, &fake_hash(hh)))
                .collect();
            let honest_root = merkle_root(&leaves);
            let honest_seal = signed_seal(&sk, &pk, first, last, count, honest_root, true);

            // the honest escrow basis: below-horizon mined heights, exactly
            let escrow_honest: Vec<u64> =
                mined.iter().copied().filter(|&hh| hh <= horizon).collect();

            // hostile variants: drop records / add phantoms
            let mut escrow_dropped = escrow_honest.clone();
            if !escrow_dropped.is_empty() {
                escrow_dropped.remove((lcg(&mut rng) as usize) % escrow_dropped.len());
            }
            let mut escrow_phantom = escrow_honest.clone();
            if first > 1 {
                escrow_phantom.push(first - 1); // a height the rows contradict
            }

            let hash_of = |hh: u64| -> Option<[u8; 32]> {
                if (1..=cur).contains(&hh) {
                    Some(fake_hash(hh))
                } else {
                    None
                }
            };
            let mined_by = |hh: u64, m: &[u8; 33]| -> Option<[u8; 32]> {
                if *m == miner && (1..=cur).contains(&hh) && mined.contains(&hh) {
                    Some(fake_hash(hh))
                } else {
                    None
                }
            };
            let pk_of = |_: &[u8; 33]| -> Option<Vec<u8>> { None };
            let sealed_of = |_: &[u8; 33]| -> Vec<SealedRange> { Vec::new() };

            // ① full node: same verdict whatever the escrow records claim
            let esc_honest = |_: &[u8; 33]| -> Vec<u64> { escrow_honest.clone() };
            let ctx_a = SealCtx {
                current_height: cur,
                hash_of: &hash_of,
                mined_by: &mined_by,
                pk_of: &pk_of,
                sealed_of: &sealed_of,
                horizon: 0,
                escrow_heights_of: &esc_honest,
            };
            let wild = vec![first + 999, last + 1_000];
            let esc_wild = |_: &[u8; 33]| -> Vec<u64> { wild.clone() };
            let ctx_b = SealCtx {
                current_height: cur,
                hash_of: &hash_of,
                mined_by: &mined_by,
                pk_of: &pk_of,
                sealed_of: &sealed_of,
                horizon: 0,
                escrow_heights_of: &esc_wild,
            };
            let v_honest_esc = validate_seal(&honest_seal, &ctx_a);
            let v_wild_esc = validate_seal(&honest_seal, &ctx_b);
            assert!(
                matches!(v_honest_esc, SealVerdict::Valid(_))
                    && matches!(v_wild_esc, SealVerdict::Valid(_)),
                "iter {iter}: horizon-0 verdicts must be escrow-independent and the \
                 honest seal must validate (got {v_honest_esc:?} vs {v_wild_esc:?})"
            );
            full_node_escrow_independent += 1;

            // ② replica at this horizon with the HONEST anchored records:
            //    never a rejection (one-way property)
            let esc_rep = |_: &[u8; 33]| -> Vec<u64> { escrow_honest.clone() };
            let ctx_c = SealCtx {
                current_height: cur,
                hash_of: &hash_of,
                mined_by: &mined_by,
                pk_of: &pk_of,
                sealed_of: &sealed_of,
                horizon,
                escrow_heights_of: &esc_rep,
            };
            let v_replica = validate_seal(&honest_seal, &ctx_c);
            assert!(
                matches!(v_replica, SealVerdict::Valid(_)),
                "iter {iter}: honest seal must validate at horizon {horizon} \
                 (range {first}..={last}, cur {cur}), got {v_replica:?}"
            );
            honest_replica_ok += 1;

            // ③ hostile record shapes: typed verdicts, never a panic —
            //    dropped records may pass (delegation) or refuse; phantom
            //    records are refuted only when they push the claim past the
            //    refutable bound. The pinned hard fact is "returns a typed
            //    verdict", which the two calls below prove by matching.
            let esc_drop = |_: &[u8; 33]| -> Vec<u64> { escrow_dropped.clone() };
            let ctx_d = SealCtx {
                current_height: cur,
                hash_of: &hash_of,
                mined_by: &mined_by,
                pk_of: &pk_of,
                sealed_of: &sealed_of,
                horizon,
                escrow_heights_of: &esc_drop,
            };
            let esc_ph = |_: &[u8; 33]| -> Vec<u64> { escrow_phantom.clone() };
            let ctx_e = SealCtx {
                current_height: cur,
                hash_of: &hash_of,
                mined_by: &mined_by,
                pk_of: &pk_of,
                sealed_of: &sealed_of,
                horizon,
                escrow_heights_of: &esc_ph,
            };
            let v_dropped = validate_seal(&honest_seal, &ctx_d);
            let v_phantom = validate_seal(&honest_seal, &ctx_e);
            let _ = matches!(v_dropped, SealVerdict::Valid(_));
            let _ = matches!(v_phantom, SealVerdict::Valid(_));
        }
        assert!(
            full_node_escrow_independent >= 390 && honest_replica_ok >= 390,
            "the fuzz must actually exercise its invariants (full={full_node_escrow_independent}, \
             replica={honest_replica_ok})",
        );
        println!(
            "==== C10 SEAL HORIZON FUZZ REPORT iters=400 full_node_escrow_independent={} \
             honest_replica_ok={} panics=0 ====",
            full_node_escrow_independent, honest_replica_ok
        );
    }

    /// Genesis anchor: deterministic, equals the genesis header hash, exempt from
    /// the state-root rule.
    #[test]
    fn genesis_anchor_kat() {
        let a1 = genesis_anchor().unwrap();
        assert_eq!(genesis_anchor().unwrap(), a1, "anchor deterministic");
        // genesis-day freeze: the anchor literal the boot banner announces
        // must never drift — a changed anchor means the genesis state moved.
        // The migration gate (observer ruling 2026-12-20) keeps the
        // pre-A-case anchor: genesis is h=0, always below the draw pin, so
        // the fifth-leaf fold never touches the anchor's feed (the A-case
        // re-pin to 7afa6140 was withdrawn — an anchor move would break the
        // replay of the existing ledger at record 1).
        assert!(
            hash_str(&a1).starts_with("6eb7f8a6602e234e"),
            "genesis anchor literal drifted: {}",
            hash_str(&a1)
        );
        let g = genesis_header();
        assert_eq!(g.height, 0);
        assert_eq!(g.base_fee, 0);
        assert!(validate_state_root_rule(&g).is_ok());
        let gh = BlockV03 {
            header: g,
            body: sample_body(),
        };
        assert_eq!(block_hash_v03(&gh).unwrap(), a1);
        println!("v0.3 genesis anchor = {}", hash_str(&a1));
    }

    /// Genesis fail-closed surfaces + ts rule KAT. FEES_ACTIVE
    /// is now true — the assemble fee gate is OPEN (nonzero fees assemble;
    /// the schedule check and apply_tx charge do the gating). The vouches
    /// surface is HEIGHT-gated — `VOUCH_ACTIVATION_HEIGHT=None`
    /// keeps every height shut, so a vouch face is refused at an UNACTIVATED
    /// height (the assemble gate takes params.height).
    #[test]
    fn genesis_fail_closed_and_ts_rule() {
        let mut body = sample_body();
        body.txs.push(TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from: fixed_addr(0x10),
            nonce: 1,
            fee: 1,
            to: fixed_addr(0x22),
            amount: 5,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: vec![2u8; keys::SIG_LEN],
        });
        assert!(
            assemble_block(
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
            .is_ok(),
            "fees active: nonzero-fee txs assemble (charge gating lives in apply_tx)"
        );
        let mut body2 = sample_body();
        body2.vouches.push(VouchEntryV03::Full(VouchV03 {
            signer: fixed_addr(0x10),
            block_hash: fake_hash(1),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: vec![3u8; keys::SIG_LEN],
        }));
        assert!(
            assemble_block(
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
            .is_err(),
            "vouches rejected at an unactivated height"
        );

        let mut h = sample_block().header;
        h.ts = 1_000;
        assert!(
            validate_ts_v03(&h, 1_000, 9_999_999).is_err(),
            "ts must advance"
        );
        h.ts = 1_001;
        assert!(validate_ts_v03(&h, 1_000, 1_001).is_ok());
        h.ts = 1_001 + TS_FUTURE_SKEW_S;
        assert!(
            validate_ts_v03(&h, 1_000, 1_001).is_ok(),
            "exactly at the skew bound passes"
        );
        h.ts = 1_001 + TS_FUTURE_SKEW_S + 1;
        assert!(
            validate_ts_v03(&h, 1_000, 1_001).is_err(),
            "beyond skew rejected"
        );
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
        for h in [1u64, 2, 3, 4, 49, 50, 99, 100, REWARD_HOLD, REWARD_DECAY] {
            let (m, s) = coinbase_for(h);
            assert_eq!(m + s, reward_at(h));
            assert_eq!((m, s), crate::coinbase_split(reward_at(h), h));
        }
    }

    /// Reverse-verification (option E update, 2026-12-09): the
    /// emission constants must keep expressing the documented calendar — a
    /// 90-day flat hold and a 13-year decay at a 365-day year, both in blocks
    /// of TARGET_BLOCK_S. If any schedule constant, the block-time target, or
    /// the calendar reading drifts, this trips before the code and the
    /// spec/public pages diverge again (the 2026-11-20 site incident was
    /// exactly this divergence class).
    #[test]
    fn emission_constants_express_the_documented_calendar() {
        assert_eq!(REWARD_HOLD, 90 * 86400 / crate::TARGET_BLOCK_S);
        assert_eq!(
            REWARD_DECAY,
            (90 + 13 * 365) * 86400 / crate::TARGET_BLOCK_S
        );
        assert_eq!(
            REWARD_DECAY - REWARD_HOLD,
            13 * 365 * 86400 / crate::TARGET_BLOCK_S
        );
        // the tail's annual issuance quoted by the public pages: 50 * 1440 * 365
        assert_eq!(
            REWARD_TAIL * (86400 / crate::TARGET_BLOCK_S) * 365,
            2_628_000_000_000_000
        );
        // the hold ends flat at R0 and the decay line starts exactly there
        assert_eq!(reward_at(REWARD_HOLD - 1), REWARD_R0);
        assert_eq!(reward_at(REWARD_HOLD), REWARD_R0);
    }

    /// The escrow burn window is DEFINED as W = 2B (SEAL_RUN_MAX's
    /// doc comment, spec §7.1). Pin the definitional relation so a one-sided
    /// retune of either constant trips here.
    #[test]
    fn escrow_window_is_twice_the_seal_run_cap() {
        assert_eq!(ESCROW_WINDOW, 2 * SEAL_RUN_MAX);
    }

    /// Fee adjustment target = MAX_BLOCK_BYTES / 2 (spec §6.2). The
    /// constant is derived in code; this pins the derivation so a hand retune
    /// of either side cannot pass silently.
    #[test]
    fn fee_target_weight_is_half_the_block_body_cap() {
        assert_eq!(FEE_TARGET_WEIGHT, MAX_BLOCK_BYTES as u64 / 2);
    }

    /// The payer-neutrality pin: the payer COUNT/IDENTITY never feeds the fee
    /// schedule or the caps (census finding; two-wall doctrine).
    /// The ratchet eats the block-level Σ weight only; `tx_weight` is a pure
    /// function of the body bytes + op count (the from address is a free
    /// variable); FEE_BASE_CAP — the second wall of the shared-fee long run —
    /// is a bare
    /// constant with no payer dimension. If anyone ever couples the schedule
    /// to payer identity/count, this trips.
    #[test]
    fn payer_identity_never_feeds_the_fee_schedule() {
        let mk = |from: [u8; 33]| TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from,
            nonce: 4,
            fee: 123_456,
            to: [0x77u8; 33],
            amount: 89,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: vec![1u8; keys::SIG_LEN],
        };
        // (a) from is free: identical shape, different payers -> identical weight
        let w_single = tx_weight(&mk([0xA0u8; 33])).unwrap();
        for b in 1..4u8 {
            assert_eq!(
                tx_weight(&mk([0xA0 + b; 33])).unwrap(),
                w_single,
                "payer identity must not move the weight"
            );
        }
        // (b) the schedule input is the block-level SUM, payer-splittable in
        // any shape: 3 payers x 2 txs each sum to exactly the same Σ as one
        // payer holding all 6 (same shapes) — the ratchet cannot see who
        // paid what.
        let txs_three_payers: Vec<TxV03> = (0..6)
            .map(|i| {
                let payer = match i / 2 {
                    0 => [0xB0u8; 33],
                    1 => [0xB1u8; 33],
                    _ => [0xB2u8; 33],
                };
                mk(payer)
            })
            .collect();
        let txs_one_payer: Vec<TxV03> = (0..6).map(|_| mk([0xC0u8; 33])).collect();
        let sum = |txs: &[TxV03]| -> u64 { txs.iter().map(|t| tx_weight(t).unwrap()).sum() };
        assert_eq!(
            sum(&txs_three_payers),
            sum(&txs_one_payer),
            "Σ weight is payer-count independent (same shapes)"
        );
        // and the next base fee from that Σ is one deterministic value —
        // recompute it through the public face both ways, they must agree
        let w_sum = sum(&txs_three_payers);
        let expected_via_payers = expected_base_fee(9, 1_000, w_sum);
        let expected_via_single = expected_base_fee(9, 1_000, sum(&txs_one_payer));
        assert_eq!(expected_via_payers, expected_via_single);
        // (c) FEE_BASE_CAP: the second wall is a bare constant (no payer dim)
        assert_eq!(
            FEE_BASE_CAP, 1_000_000_000,
            "the CAP wall, pinned for the long run"
        );
        // (d) the count cap is a bare count (MAX_TXS=44 pinned elsewhere): a
        // full 44-tx block MAY carry 44 DISTINCT payers — nothing in the
        // cap face is per-payer (behavioral half of the payer-neutrality
        // pin; the constant half lives in max_txs_is_first_spend_fill).
        assert_eq!(MAX_TXS, 44);
    }

    /// Re-checked at the MAX_TXS 32→44 raise: binding hierarchy — a
    /// full batch of max-wire txs (44 × 32 KiB = 1,375 KiB ≈ 1.4 MiB)
    /// exceeds the body cap (320 KiB), so
    /// MAX_BLOCK_BYTES, not the count cap times the tx cap, is the operative
    /// byte bound on a block body. If either cap moves, this forces a fresh
    /// look at which bound actually bites.
    #[test]
    #[allow(clippy::assertions_on_constants)] // keep: documented constant pin; shape-preserving allow (the lint fires at function level inside macro expansion)
    fn block_body_cap_binds_before_count_times_tx_cap() {
        // keep: documented constant pin, shape-preserving allow
        assert!(MAX_TXS * TX_MAX_BYTES > MAX_BLOCK_BYTES);
    }

    /// The header has its own, smaller cap (MAX_BLOCK_BYTES doc
    /// comment). Trivial today; it pins the cap ordering the framing relies on.
    #[test]
    #[allow(clippy::assertions_on_constants)] // keep: documented constant pin; shape-preserving allow (the lint fires at function level inside macro expansion)
    fn header_cap_is_smaller_than_the_body_cap() {
        // keep: documented constant pin, shape-preserving allow
        assert!(HEADER_MAX_BYTES < MAX_BLOCK_BYTES);
    }

    /// TX_MAX_BYTES' doc block derives the worst-case batch wire encoding
    /// at 18,544 B (256-op batch, u64::MAX fields, full ML-DSA-87 witness =
    /// PK 2592 + SIG 4627). Recompute the actual encoding here so the
    /// derivation cannot rot: any wire-format or signature-parameter change
    /// trips this before the cap stops covering the true worst case. (The
    /// challenge face's own worst case is pinned in
    /// seal_vote_wire_tests::challenge_tx_roundtrips_and_refuses_garbage.)
    #[test]
    fn tx_wire_cap_covers_the_recomputed_worst_case_batch() {
        let worst = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_BATCH,
            from: [0x11u8; 33],
            nonce: u64::MAX,
            fee: u64::MAX,
            // a batch must not carry a top-level recipient (enforced by the
            // encoder), so the worst case is the empty recipient + max ops
            to: [0u8; 33],
            amount: 0,
            ops: (0..MAX_BATCH_OPS)
                .map(|_| BatchOp::Send {
                    to: [0x33u8; 33],
                    amount: u64::MAX,
                })
                .collect(),
            gov: None,
            first_pk: Some(vec![0x44u8; keys::PK_LEN]),
            sig: vec![0x55u8; keys::SIG_LEN],
        };
        let mut w = Writer::new();
        encode_tx(&mut w, &worst).unwrap();
        assert_eq!(w.out.len(), 18_544);
        // >= 1.7x headroom, integer form
        assert!(TX_MAX_BYTES * 10 >= w.out.len() * 17);
    }

    /// EM-1..EM-6: emission KATs (option E, 2026-12-09; values exact integers,
    /// cross-checked against the dispatch replica table). Supply sums run
    /// h >= 1 — the h=0 slot pays nothing (EM-6), so every schedule-slot
    /// total that counts h=0 at R0 sits exactly R0 above the supply sums
    /// pinned here.
    #[test]
    fn emission_kat() {
        // EM-1 point KATs
        assert_eq!(reward_at(1), 50_000_000_000);
        assert_eq!(reward_at(REWARD_HOLD), 50_000_000_000);
        assert_eq!(reward_at(REWARD_HOLD + 1), 49_999_993_415);
        assert_eq!(reward_at(REWARD_DECAY - 1), 5_000_006_586);
        assert_eq!(reward_at(REWARD_DECAY), 5_000_000_000);
        // EM-6: genesis h=0 has no coinbase
        assert_eq!(reward_at(0), 0);
        // EM-1 cumulative KATs (atoms; supply sums h>=1, exact — display in
        // tVIDI rounded figures is what caused the earlier delta scare)
        let cum = |to: u64| -> u64 { (1..=to).map(reward_at).sum() };
        assert_eq!(cum(REWARD_HOLD - 1), 6_479_950_000_000_000);
        assert_eq!(cum(43_200), 2_160_000_000_000_000);
        assert_eq!(cum(525_600), 25_763_613_027_068_182);
        assert_eq!(cum(5_256_000), 176_261_597_452_507_814);
        assert_eq!(cum(REWARD_DECAY - 1), 194_381_972_503_412_800);
        assert_eq!(cum(REWARD_DECAY), 194_381_977_503_412_800);
        assert_eq!(cum(52_560_000), 422_369_977_503_412_800);
        // EM-2 boundary monotonicity / continuity
        assert!(reward_at(REWARD_HOLD) >= reward_at(REWARD_HOLD + 1));
        assert!(reward_at(REWARD_DECAY - 1) >= reward_at(REWARD_DECAY));
        assert_eq!(reward_at(REWARD_DECAY + 1), REWARD_TAIL);
        // EM-3 split conserves R(h)
        for h in [
            1u64,
            2,
            3,
            REWARD_HOLD - 1,
            REWARD_HOLD,
            REWARD_HOLD + 1,
            REWARD_DECAY,
            REWARD_DECAY + 1,
        ] {
            let (m, s) = coinbase_for(h);
            assert_eq!(m + s, reward_at(h), "split conserves R(h) at {h}");
        }
        // EM-4 u64 headroom (100y total + single-block max)
        let total_100y: u64 = (1..=52_560_000).map(reward_at).sum();
        assert!(total_100y < u64::MAX);
        assert!(reward_at(REWARD_HOLD) < u64::MAX);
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

    /// v0.3 difficulty schedule: v2 epochs from genesis, +/-1, clamp [1, BITS_MAX].
    #[test]
    fn bits_v03_schedule() {
        let ideal = |h: u64| h * 60; // exactly the ideal epoch length: no adjustment
        assert_eq!(bits_for_height_v03(1, ideal), crate::START_BITS);
        assert_eq!(bits_for_height_v03(30, ideal), crate::START_BITS);
        assert_eq!(bits_for_height_v03(31, ideal), crate::START_BITS);
        let fast = |h: u64| h * 30; // epoch el=900 < ideal*3/4 -> +1
        assert_eq!(bits_for_height_v03(31, fast), crate::START_BITS + 1);
        let slow = |h: u64| h * 200; // epoch el=6000 > ideal*3/2 -> -1
        assert_eq!(bits_for_height_v03(31, slow), crate::START_BITS - 1);
        assert_eq!(bits_for_height_v03(121, slow), 1, "clamps at BITS_MIN");
    }

    /// Vouch face + signature roundtrip + tamper rejection.
    #[test]
    fn vouch_face_and_signature() {
        let (sk, pk) = keys::keypair_from_seed(&[0x33u8; 32]);
        let mut v = VouchV03 {
            signer: addr_bytes_of_pk(&pk),
            block_hash: fake_hash(1),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: Vec::new(),
        };
        sign_vouch(&sk, &pk, &mut v).unwrap();
        assert!(verify_vouch(&v, &pk).unwrap());
        let face = vouch_face_bytes(&v).unwrap();
        assert_eq!(vouch_id_v03(&v).unwrap(), sha(&face));
        let mut bad = v.clone();
        bad.block_hash = fake_hash(2);
        assert!(!verify_vouch(&bad, &pk).unwrap());
    }

    /// The vouch preimage binds the chain id — the cross-replay proof.
    /// A signature made over the preimage of a DIFFERENT chain id (same
    /// NETWORK string, the exact gap this closes) must fail verification under
    /// this chain's face, through BOTH the pure face (`verify_vouch`) and the
    /// acceptance rule (`check_vouch_one`, the node's verbatim text); the
    /// same-chain roundtrip still passes; the preimage is byte-pinned as
    /// varint(chain_id) || DOMAIN_VOUCH || signer || block_hash || work_nonce
    /// || work_logits — structurally identical to the tx face.
    #[test]
    fn vouch_preimage_binds_chain_id_cross_replay_proof() {
        let (sk, pk) = keys::keypair_from_seed(&[0x34u8; 32]);
        let signer = addr_bytes_of_pk(&pk);
        let target = fake_hash(1);

        // byte pin: the preimage leads with varint(chain_id), then the domain
        let mut v = VouchV03 {
            signer,
            block_hash: target,
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: Vec::new(),
        };
        let msg = vouch_msg_bytes(&v).unwrap();
        let prefix = varint_bytes(CHAIN_ID_TESTNET);
        assert!(
            msg.starts_with(&prefix),
            "preimage must lead with varint(chain_id)"
        );
        assert_eq!(
            &msg[prefix.len()..prefix.len() + DOMAIN_VOUCH.len()],
            DOMAIN_VOUCH.as_bytes()
        );
        assert_eq!(
            &msg[prefix.len() + DOMAIN_VOUCH.len()..],
            &[&signer[..], &target[..], &[0u8; 32][..], &[0u8; 32][..]].concat()[..],
            "preimage tail = signer(33B) || block_hash(32B) || work_nonce(32B) || work_logits(32B)"
        );

        // same-chain roundtrip under the new preimage
        sign_vouch(&sk, &pk, &mut v).unwrap();
        assert!(verify_vouch(&v, &pk).unwrap());

        // cross-replay: sign the preimage of a DIFFERENT chain id (2, this
        // chain is 1), hand the signature to THIS chain's faces
        let alt_chain_id: u64 = CHAIN_ID_TESTNET + 1;
        assert_ne!(alt_chain_id, CHAIN_ID_TESTNET);
        let mut alt = varint_bytes(alt_chain_id);
        alt.extend_from_slice(DOMAIN_VOUCH.as_bytes());
        alt.extend_from_slice(&signer);
        alt.extend_from_slice(&target);
        alt.extend_from_slice(&[0u8; 32]); // work_nonce
        alt.extend_from_slice(&[0u8; 32]); // work_logits
        let foreign_sig = keys::sign_checked(&sk, &pk, &alt).expect("sign under foreign preimage");
        let foreign = VouchV03 {
            signer,
            block_hash: target,
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: foreign_sig,
        };
        // pure face: the signature does not match THIS chain's preimage
        assert!(
            !verify_vouch(&foreign, &pk).unwrap(),
            "a foreign-chain-id vouch signature must not verify here"
        );
        // acceptance rule: the node's verbatim rule-3 text
        let err = check_vouch_one(
            10,
            &foreign,
            |a| {
                if a == &signer {
                    Some(pk.clone())
                } else {
                    None
                }
            },
            |h| (h == 9).then_some(target),
        )
        .unwrap_err();
        assert_eq!(err, "vouch signature invalid");
        // and the SAME foreign sig verifies fine on its OWN chain face —
        // the signature itself is valid, only the chain binding rejects it
        assert!(
            keys::verify(&pk, &alt, &foreign.sig),
            "the foreign signature is a valid signature of the foreign preimage"
        );
    }

    /// The vouch cap is derived from the in-block byte budget,
    /// not hand-picked — pinned here so a budget change cannot silently
    /// walk the cap.
    #[test]
    #[allow(clippy::assertions_on_constants)] // keep: documented constant pin; shape-preserving allow (the lint fires at function level inside macro expansion)
    fn max_vouches_is_budget_derived() {
        assert_eq!(
            VOUCH_WIRE_BYTES, 4_756,
            "signer 33 + block_hash 32 + work_nonce 32 + work_logits 32 + ML-DSA-87 sig 4627"
        );
        assert_eq!(VOUCH_BUDGET_BYTES, 81_920, "1/4 of the 320 KiB body");
        assert_eq!(
            MAX_VOUCHES, 17,
            "81,920 / 4,756 = 17; 18 vouches would burst the budget"
        );
        // keep: documented constant pin, shape-preserving allow
        assert!(
            MAX_VOUCHES * VOUCH_WIRE_BYTES <= VOUCH_BUDGET_BYTES,
            "a full vouch face fits the budget (compile-time asserted too)"
        );
        // keep: documented constant pin, shape-preserving allow
        assert!(
            (MAX_VOUCHES + 1) * VOUCH_WIRE_BYTES > VOUCH_BUDGET_BYTES,
            "one more vouch would burst the budget: the cap is tight"
        );
        // keep: documented constant pin, shape-preserving allow
        assert!(
            MAX_VOUCHES <= 255,
            "the u8 count field is the encoding ceiling"
        );
    }

    /// One vouch over the derived cap is refused on every path —
    /// header encode, header decode (patched wire), body encode, assemble —
    /// each error naming the cap.
    #[test]
    fn vouch_count_cap_rejects_one_over() {
        let one_over = MAX_VOUCHES + 1;
        // header encode path
        let mut h = sample_block().header;
        h.vouches_count = one_over as u32;
        let err = encode_header(&h).unwrap_err();
        assert!(
            err.contains(&format!("exceeds MAX_VOUCHES={MAX_VOUCHES}")),
            "encode_header cap refusal: {err}"
        );
        // header decode path: the vouches_count byte is the only byte that
        // differs between otherwise-identical headers with count 0 and 1 —
        // patch it to one-over and the decoder must refuse
        let mut h1 = sample_block().header;
        h1.vouches_count = 1;
        let b0 = encode_header(&sample_block().header).unwrap();
        let b1 = encode_header(&h1).unwrap();
        assert_eq!(b0.len(), b1.len());
        let diffs: Vec<usize> = b0
            .iter()
            .zip(b1.iter())
            .enumerate()
            .filter_map(|(i, (a, b))| (a != b).then_some(i))
            .collect();
        assert_eq!(diffs.len(), 1, "exactly the vouches_count byte differs");
        let mut patched = b0.clone();
        patched[diffs[0]] = one_over as u8;
        let err = decode_header(&mut Reader::new(&patched)).unwrap_err();
        assert!(
            err.contains(&format!("exceeds MAX_VOUCHES={MAX_VOUCHES}")),
            "decode_header cap refusal: {err}"
        );
        // body encode path
        let mut body = sample_body();
        for i in 0..one_over {
            body.vouches.push(VouchEntryV03::Full(VouchV03 {
                signer: fixed_addr(0x33),
                block_hash: fake_hash(i as u64),
                work_nonce: [0u8; 32],
                work_logits: [0u8; 32],
                sig: vec![7u8; keys::SIG_LEN],
            }));
        }
        let err = encode_body(&mut Writer::new(), &body, 77).unwrap_err();
        assert!(
            err.contains(&format!("MAX_VOUCHES={MAX_VOUCHES}")),
            "encode_body cap refusal: {err}"
        );
        // assemble path (checked before the inactive gate, so the error is
        // the cap, not the fail-closed one)
        let err = assemble_block(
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
            &body,
        )
        .unwrap_err();
        assert!(
            err.contains(&format!("exceed MAX_VOUCHES={MAX_VOUCHES}")),
            "assemble cap refusal: {err}"
        );
    }

    /// Activation is a HEIGHT GATE, not a boolean. The shipped constant is
    /// `Some(300)` (fired 2026-12-18 with the batch gate): heights below 300
    /// are shut, 300 and above open, and the pure two-branch helper stays
    /// independently assertable for any future re-pinning.
    #[test]
    fn vouch_activation_is_height_gated() {
        assert_eq!(VOUCH_ACTIVATION_HEIGHT, Some(300));
        assert!(!vouches_active_at(0));
        assert!(!vouches_active_at(299));
        assert!(vouches_active_at(300));
        assert!(vouches_active_at(u64::MAX));
        assert!(!vouches_active_from(None, 0));
        assert!(!vouches_active_from(None, u64::MAX));
        assert!(!vouches_active_from(Some(100), 99));
        assert!(vouches_active_from(Some(100), 100));
        assert!(vouches_active_from(Some(100), 101));
        assert!(vouches_active_from(Some(100), u64::MAX));
    }

    /// The production verify path, rule by rule, each refusal
    /// text asserted exactly. Real ML-DSA-87 keypairs sign real vouch faces;
    /// the "chain" is three fake ancestor hashes behind the same closure
    /// shapes the node wires (registry lookup + prev-walk).
    #[test]
    fn check_vouch_set_accepts_and_rejects() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xA1u8; 32]);
        let (sk2, pk2) = keys::keypair_from_seed(&[0xA2u8; 32]);
        let (sk3, pk3) = keys::keypair_from_seed(&[0xA3u8; 32]); // never registered
        let (a1, a2) = (addr_bytes_of_pk(&pk1), addr_bytes_of_pk(&pk2));
        // registry: a1 -> pk1, a2 -> pk2; the third keypair is absent
        // (the closure holds its own clones; the originals keep signing)
        let pk_of = {
            let (pk1r, pk2r) = (pk1.clone(), pk2.clone());
            move |a: &[u8; 33]| -> Option<Vec<u8>> {
                match a {
                    x if x == &a1 => Some(pk1r.clone()),
                    x if x == &a2 => Some(pk2r.clone()),
                    _ => None,
                }
            }
        };
        // chain: hashes[i] is height i's header hash; the block under check
        // carries at height 3, so d=1 sees [3;32] and d=2 sees [2;32]
        let hashes: [[u8; 32]; 3] = [[1; 32], [2; 32], [3; 32]];
        let hash_at = move |h: u64| -> Option<[u8; 32]> {
            if h < 3 {
                Some(hashes[h as usize])
            } else {
                None
            }
        };
        let mk_vouch = |sk: &[u8], pk: &[u8], target: [u8; 32]| -> VouchV03 {
            let mut v = VouchV03 {
                signer: addr_bytes_of_pk(pk),
                block_hash: target,
                work_nonce: [0u8; 32],
                work_logits: [0u8; 32],
                sig: vec![],
            };
            sign_vouch(sk, pk, &mut v).expect("vouch sign");
            v
        };

        // accept: d=1 and d=2 targets, both registered, both verifying
        let ok1 = mk_vouch(&sk1, &pk1, [3; 32]);
        let ok2 = mk_vouch(&sk2, &pk2, [2; 32]);
        assert_eq!(
            check_vouch_set(3, &[ok1.clone(), ok2.clone()], &pk_of, hash_at),
            Ok(())
        );

        // rule 3: tampered signature
        let mut bad_sig = mk_vouch(&sk1, &pk1, [3; 32]);
        bad_sig.sig[0] ^= 0x01;
        assert_eq!(
            check_vouch_set(3, &[bad_sig], &pk_of, hash_at).unwrap_err(),
            "vouch signature invalid"
        );

        // rule 2: unregistered signer
        let stranger = mk_vouch(&sk3, &pk3, [3; 32]);
        assert_eq!(
            check_vouch_set(3, &[stranger], &pk_of, hash_at).unwrap_err(),
            "unregistered vouch signer"
        );

        // rule 5: the same signer twice
        assert_eq!(
            check_vouch_set(3, &[ok1.clone(), ok1.clone()], &pk_of, hash_at).unwrap_err(),
            "duplicate vouch signer"
        );

        // rule 4: target outside the window (neither h-1 nor h-2)
        let stray = mk_vouch(&sk1, &pk1, [9; 32]);
        assert_eq!(
            check_vouch_set(3, &[stray], &pk_of, hash_at).unwrap_err(),
            "vouch target not within the window"
        );

        // rule 1: over cap (fires before any per-vouch work)
        let flooded = vec![ok1.clone(); MAX_VOUCHES + 1];
        let err = check_vouch_set(3, &flooded, &pk_of, hash_at).unwrap_err();
        assert!(
            err.contains(&format!("exceed MAX_VOUCHES={MAX_VOUCHES}")),
            "cap refusal: {err}"
        );

        // genesis-adjacent: carrying 1 has exactly ONE ancestor — a d=1
        // target (the genesis hash) still verifies; no underflow slips by
        let gen_target = mk_vouch(&sk1, &pk1, [1; 32]);
        assert_eq!(check_vouch_set(1, &[gen_target], &pk_of, hash_at), Ok(()));
    }

    /// The standalone `{"vouch"}` transport codec — the face
    /// is FIXED-SIZE (VOUCH_MAX_BYTES == the exact length), round-trips
    /// byte-identically, and every hostile shape is a typed refusal:
    /// over-long, truncated, trailing bytes (a short sig inside the cap
    /// leaves unparsed bytes for `done()`), wrong sig length at encode, and
    /// a wrong signer ver byte.
    #[test]
    fn vouch_codec_roundtrip_and_hostile_faces() {
        let (sk, pk) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let mut v = VouchV03 {
            signer: addr_bytes_of_pk(&pk),
            block_hash: fake_hash(7),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: vec![],
        };
        sign_vouch(&sk, &pk, &mut v).expect("vouch sign");
        let face = encode_vouch_v03(&v).expect("encode vouch");
        assert_eq!(face.len(), VOUCH_MAX_BYTES);
        assert_eq!(face, vouch_face_bytes(&v).expect("face bytes"));
        assert_eq!(decode_vouch_v03(&face).expect("decode vouch"), v);

        // over the cap: the exact face plus one trailing byte
        let mut long = face.clone();
        long.push(0x00);
        assert!(decode_vouch_v03(&long).is_err(), "over-cap must refuse");

        // truncated: one byte short dies on the sig take
        assert!(
            decode_vouch_v03(&face[..face.len() - 1]).is_err(),
            "truncated face must refuse"
        );

        // wrong sig length at ENCODE (face bytes != the pinned cap)
        let mut short_sig = v.clone();
        short_sig.sig = vec![0u8; keys::SIG_LEN - 1];
        assert!(
            encode_vouch_v03(&short_sig).is_err(),
            "short sig must refuse"
        );

        // trailing bytes INSIDE the cap: a hand-built face with a short sig
        // parses 33+32+32+32+(SIG_LEN-1), then done() sees the buffer ended mid-sig
        let mut hand = Vec::new();
        hand.extend_from_slice(&v.signer);
        hand.extend_from_slice(&v.block_hash);
        hand.extend_from_slice(&v.work_nonce);
        hand.extend_from_slice(&v.work_logits);
        hand.extend_from_slice(&vec![0u8; keys::SIG_LEN - 1]);
        assert!(
            decode_vouch_v03(&hand).is_err(),
            "under-length face must refuse"
        );

        // wrong signer ver byte: typed refusal, never a parse accident
        let mut bad_ver = face.clone();
        bad_ver[0] = 0x02;
        let err = decode_vouch_v03(&bad_ver).unwrap_err();
        assert!(err.contains("ver byte"), "ver refusal: {err}");
    }

    /// MAX_TXS=44 is the first-spend byte-fill number (the class
    /// measured at 7,295 B wire). 44 fill a body, 45 overflow it —
    /// the count cap sits exactly where the byte cap binds, so the count
    /// never promises a block the bytes cannot carry.
    #[test]
    #[allow(clippy::assertions_on_constants)] // keep: documented constant pin; shape-preserving allow (the lint fires at function level inside macro expansion)
    fn max_txs_is_first_spend_fill() {
        assert_eq!(MAX_TXS, 44);
        // keep: documented constant pin, shape-preserving allow
        assert!(
            MAX_TXS * 7_295 <= MAX_BLOCK_BYTES,
            "44 × 7,295 = 320,980 ≤ 327,680"
        );
        // keep: documented constant pin, shape-preserving allow
        assert!(
            (MAX_TXS + 1) * 7_295 > MAX_BLOCK_BYTES,
            "45 × 7,295 = 328,275 > 327,680: the byte cap binds one tx earlier"
        );
    }

    /// Byte truth re-pinned at the MAX_TXS 32→44 raise: the full
    /// vouch face (17 × 4,756 = 80,852 B, the whole 1/4 budget) leaves room
    /// for 33 first-spend txs at the typical size (~7.3 KB: 33B addr +
    /// 2,592B pk + 4,627B sig + fields); the 34th overflows the body. With
    /// MAX_TXS=44 a full vouch face therefore CANNOT coexist with a full tx
    /// block: the byte cap is the hard constraint (the template builder
    /// shrinks the tx prefix to whatever fits beside the seals and the
    /// vouch face), while MAX_VOUCHES stays a loading cap and the vouch
    /// threshold k a soft, client-side setting — never two hard caps
    /// fighting over the same bytes.
    #[test]
    #[allow(clippy::assertions_on_constants)] // keep: documented constant pin; shape-preserving allow (the lint fires at function level inside macro expansion)
    fn full_vouch_face_bounds_first_spend_txs_to_33() {
        // first-spend send tx wire, typical (the real face is measured; this
        // test only needs the arithmetic to hold at the typical size)
        const FIRST_SPEND_TX_BYTES: usize = 7_300;
        assert_eq!(MAX_VOUCHES * VOUCH_WIRE_BYTES, 80_852);
        // keep: documented constant pin, shape-preserving allow
        assert!(
            MAX_VOUCHES * VOUCH_WIRE_BYTES + 33 * FIRST_SPEND_TX_BYTES
                <= MAX_BLOCK_BYTES,
            "80,852 + 33×7,300 = 321,752 ≤ 327,680: a full vouch face still fits 33 first-spend txs"
        );
        // keep: documented constant pin, shape-preserving allow
        assert!(
            MAX_VOUCHES * VOUCH_WIRE_BYTES + 34 * FIRST_SPEND_TX_BYTES > MAX_BLOCK_BYTES,
            "80,852 + 34×7,300 = 329,052 > 327,680: the 34th first-spend tx overflows the body"
        );
    }

    /// The verdict-injected assembly seam is behavior-neutral
    /// while the shipped activation height is None — an empty-body block is
    /// BYTE-identical through both entries, a vouch-carrying body is refused
    /// by production and by seam(false) with the SAME text, and seam(true)
    /// assembles what production refuses (the positive path's first
    /// execution; no constant flipped anywhere).
    #[test]
    fn vouch_verdict_seam_is_behavior_neutral_while_inactive() {
        let params = AssembleParams {
            height: 2,
            prev: [0x55u8; 32],
            ts: 1_700_000_002,
            bits: crate::START_BITS as u8,
            miner: [1u8; 33],
            state_root: None,
            base_fee: 0,
            fee_burned: 0,
        };
        let empty = BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
        };
        let prod = assemble_block(&params, &empty).expect("prod assemble");
        let seam_off =
            assemble_block_with_vouch_verdict(&params, &empty, false).expect("seam, verdict off");
        let seam_on =
            assemble_block_with_vouch_verdict(&params, &empty, true).expect("seam, verdict on");
        let bytes = encode_block_v03(&prod).expect("prod bytes");
        assert_eq!(bytes, encode_block_v03(&seam_off).expect("seam-off bytes"));
        assert_eq!(
            bytes,
            encode_block_v03(&seam_on).expect("seam-on bytes"),
            "an empty vouch face encodes identically under every verdict"
        );
        // a vouch-carrying body (the root computation hashes the face, so
        // the sig must be a WELL-FORMED length — signed for realism):
        // production == seam(false) text
        let (sk, pk) = keys::keypair_from_seed(&[0xF1u8; 32]);
        let mut vv = VouchV03 {
            signer: addr_bytes_of_pk(&pk),
            block_hash: [2u8; 32],
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: vec![],
        };
        sign_vouch(&sk, &pk, &mut vv).expect("vouch sign");
        let carrying = BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![VouchEntryV03::Full(vv)],
        };
        let prod_err = assemble_block(&params, &carrying).unwrap_err();
        assert_eq!(
            prod_err,
            "vouches are fail-closed to zero until the Forks table activates them"
        );
        assert_eq!(
            assemble_block_with_vouch_verdict(&params, &carrying, false).unwrap_err(),
            prod_err,
            "verdict=false is the production judgment, verbatim"
        );
        // seam(true): the same face assembles — vouches counted and rooted
        let opened = assemble_block_with_vouch_verdict(&params, &carrying, true)
            .expect("verdict=true carries the vouch face");
        assert_eq!(opened.header.vouches_count, 1);
        assert_ne!(
            opened.header.vouches_root, [0u8; 32],
            "the vouch face is rooted, not silently dropped"
        );
    }

    /// The vouch work seed is a pure function of (target block, signer,
    /// nonce): every input change moves the seed, so a unit ground for one
    /// block cannot be replayed onto another, and two signers cannot share
    /// grind work.
    #[test]
    fn vouch_work_seed_binds_block_signer_and_nonce() {
        let bh = fake_hash(7);
        let signer = addr_bytes_of_pk(&keys::keypair_from_seed(&[0x11; 32]).1);
        let a = vouch_work_prompt_seed(&bh, &signer, &[0u8; 32]);
        let b = vouch_work_prompt_seed(&bh, &signer, &[1u8; 32]);
        let c = vouch_work_prompt_seed(&fake_hash(8), &signer, &[0u8; 32]);
        let d = vouch_work_prompt_seed(
            &bh,
            &addr_bytes_of_pk(&keys::keypair_from_seed(&[0x22; 32]).1),
            &[0u8; 32],
        );
        assert_ne!(a, b, "nonce must move the seed");
        assert_ne!(a, c, "block hash must move the seed");
        assert_ne!(a, d, "signer must move the seed");
        assert_eq!(
            a,
            vouch_work_prompt_seed(&bh, &signer, &[0u8; 32]),
            "deterministic"
        );
    }

    /// The pure claim check: an honest claim (face digests equal the
    /// verifier's own forward output, pow digest at target) passes; a
    /// swapped claim or a below-target pow fails. The grind here is plain
    /// sha over the frozen fx face — the check owns no forward, so a CPU
    /// test can walk onto a valid target quickly.
    #[test]
    fn vouch_work_check_accepts_honest_and_refuses_swap_or_lazy() {
        let ld = format!("{:064x}", 0xAB_u128);
        // grind 4 token ids until the pow digest clears 8 leading zero bits
        let mut honest = None;
        for a in 0..4000i64 {
            let toks = vec![a, 1, 2, 3];
            let pow = crate::validate::pow_digest_of(&toks, &ld);
            if crate::validate::check_target_v2(&pow, VOUCH_TARGET_BITS) {
                honest = Some((toks, pow));
                break;
            }
        }
        let (toks, _pow) = honest.expect("8-bit target reachable within 4000 sha evaluations");
        let ld_bytes: [u8; 32] = {
            let raw = crate::tx::hex_to_bytes(&ld).unwrap();
            let mut a = [0u8; 32];
            a.copy_from_slice(&raw);
            a
        };
        let v = VouchV03 {
            signer: [1; 33],
            block_hash: fake_hash(9),
            work_nonce: [5; 32],
            work_logits: ld_bytes,
            sig: Vec::new(),
        };
        assert!(
            vouch_work_check(&v, &toks, &ld).is_ok(),
            "an honest at-target claim passes"
        );
        // swapped claim: face names a different logits digest than the
        // verifier's own forward produced
        assert!(vouch_work_check(&v, &toks, &format!("{:064x}", 0xCD_u128)).is_err());
        // lazy claim: honest face digests but a pow below the target
        let mut below = None;
        for a in 0..4000i64 {
            let toks2 = vec![a, 9, 9, 9];
            let pow2 = crate::validate::pow_digest_of(&toks2, &ld);
            if !crate::validate::check_target_v2(&pow2, VOUCH_TARGET_BITS) {
                below = Some(toks2);
                break;
            }
        }
        let below_toks = below.expect("a below-target pair exists within a few tries");
        assert!(vouch_work_check(&v, &below_toks, &ld).is_err());
    }

    /// The signature covers the work claim: flipping one work_nonce or
    /// work_logits byte invalidates the signature, so a face cannot be
    /// re-targeted after signing.
    #[test]
    fn vouch_signature_covers_the_work_claim() {
        let (sk, pk) = keys::keypair_from_seed(&[0x3Bu8; 32]);
        let signer = addr_bytes_of_pk(&pk);
        let mut v = VouchV03 {
            signer,
            block_hash: fake_hash(11),
            work_nonce: [7; 32],
            work_logits: [9; 32],
            sig: Vec::new(),
        };
        sign_vouch(&sk, &pk, &mut v).unwrap();
        assert!(verify_vouch(&v, &pk).unwrap());
        let before = v.work_nonce;
        v.work_nonce[0] ^= 1;
        assert!(!verify_vouch(&v, &pk).unwrap(), "nonce flip breaks the sig");
        v.work_nonce = before;
        v.work_logits[31] ^= 1;
        assert!(
            !verify_vouch(&v, &pk).unwrap(),
            "logits flip breaks the sig"
        );
    }
}

/// Window-batched vouch face (B5): gate/bits height derivations, the dual
/// entry codec, and the batch acceptance rules — all against injected
/// batch-active seams, because the shipped gate is `None` and every shipped
/// path must stay byte-identical to the pre-batch bytes.
#[cfg(test)]
mod vouch_batch_tests {
    use super::*;

    fn batch_hash(h: u64) -> [u8; 32] {
        sha(&[0xB5, 0, 0, 0, 0, 0, 0, 0]
            .iter()
            .copied()
            .chain(h.to_le_bytes())
            .collect::<Vec<u8>>())
    }

    /// A fake spine tall enough for the K=8 window: height h's hash is
    /// [`batch_hash`]`(h)` for h <= 20, unresolvable above (tail edge).
    /// A fn pointer: Copy, so tests can pass it by value repeatedly.
    fn spine() -> fn(u64) -> Option<[u8; 32]> {
        |h: u64| if h <= 20 { Some(batch_hash(h)) } else { None }
    }

    fn batch_vouch(sk: &[u8], pk: &[u8], anchor: [u8; 32]) -> VouchV03 {
        let mut v = VouchV03 {
            signer: addr_bytes_of_pk(pk),
            block_hash: anchor,
            work_nonce: [1u8; 32],
            work_logits: [2u8; 32],
            sig: vec![],
        };
        sign_vouch(sk, pk, &mut v).expect("vouch sign");
        v
    }

    /// one-signer registry closure (the check_vouch_set test's shape)
    fn pk_of_one(pk: &[u8]) -> impl Fn(&[u8; 33]) -> Option<Vec<u8>> {
        let pk = pk.to_vec();
        move |a: &[u8; 33]| -> Option<Vec<u8>> {
            if a == &addr_bytes_of_pk(&pk) {
                Some(pk.clone())
            } else {
                None
            }
        }
    }

    /// The batch gate is a HEIGHT GATE with the same two-branch convention
    /// as the vouch gate; the shipped constants pin the fired state.
    #[test]
    fn batch_activation_is_height_gated() {
        assert_eq!(VOUCH_BATCH_ACTIVATION_HEIGHT, Some(300));
        assert_eq!(VOUCH_BATCH_K, 8);
        assert_eq!(VOUCH_BATCH_TARGET_BITS, 4);
        // fired at 300: dead below, live from 300 on
        assert!(!vouch_batch_active_at(0));
        assert!(!vouch_batch_active_at(299));
        assert!(vouch_batch_active_at(300));
        assert!(vouch_batch_active_at(u64::MAX));
        // injectable core
        assert!(!vouch_batch_active_from(None, u64::MAX));
        assert!(!vouch_batch_active_from(Some(2500), 2499));
        assert!(vouch_batch_active_from(Some(2500), 2500));
        assert!(vouch_batch_active_from(Some(2500), 2501));
        assert!(vouch_batch_active_from(Some(2500), u64::MAX));
    }

    /// The carrying window and the grind target are HEIGHT DERIVATIONS off
    /// the batch gate — shipped `Some(300)` keeps window=2 and bits=8 below
    /// the gate and flips to window=K and bits=4 exactly at 300; the
    /// injected Some(2500) seam proves the same derivation at its own gate.
    #[test]
    fn vouch_window_and_bits_derive_from_the_batch_gate() {
        for h in [0u64, 1, 249, 250, 299] {
            assert_eq!(vouch_window_at(h), VOUCH_WINDOW, "below-gate window at {h}");
            assert_eq!(
                vouch_target_bits_at(h),
                VOUCH_TARGET_BITS,
                "below-gate bits at {h}"
            );
        }
        for h in [300u64, 2500, u64::MAX] {
            assert_eq!(vouch_window_at(h), VOUCH_BATCH_K, "fired window at {h}");
            assert_eq!(
                vouch_target_bits_at(h),
                VOUCH_BATCH_TARGET_BITS,
                "fired bits at {h}"
            );
        }
        for h in [0u64, 1, 2499] {
            assert_eq!(
                vouch_window_from(Some(2500), h),
                VOUCH_WINDOW,
                "window at {h}"
            );
            assert_eq!(
                vouch_target_bits_from(Some(2500), h),
                VOUCH_TARGET_BITS,
                "bits at {h}"
            );
        }
        for h in [2500u64, 2501, u64::MAX] {
            assert_eq!(
                vouch_window_from(Some(2500), h),
                VOUCH_BATCH_K,
                "window at {h}"
            );
            assert_eq!(
                vouch_target_bits_from(Some(2500), h),
                VOUCH_BATCH_TARGET_BITS,
                "bits at {h}"
            );
        }
    }

    /// The batch-face budget math, verifier-corrected numbers: the
    /// worst-case body is all-Full with a 2-byte varint prefix per entry —
    /// 17 × 4758 = 80,886 ≤ 81,920, so MAX_VOUCHES stays 17 — and the
    /// steady-state body is all-Ref at 17 × 98 = 1,666 B. (Not the spec
    /// draft's 80,892.)
    #[test]
    #[allow(clippy::assertions_on_constants)] // documented constant pin, same posture as max_txs_is_first_spend_fill
    fn batch_face_budget_math() {
        assert_eq!(VOUCH_WIRE_BYTES, 4756);
        assert_eq!(VOUCH_REF_WIRE_BYTES, 97);
        assert_eq!(17 * (VOUCH_WIRE_BYTES + 2), 80_886);
        assert_eq!(MAX_VOUCHES, 17);
        assert!(MAX_VOUCHES * (VOUCH_WIRE_BYTES + 2) <= VOUCH_BUDGET_BYTES);
        assert_eq!(MAX_VOUCHES * (VOUCH_REF_WIRE_BYTES + 1), 1_666);
        assert_eq!(varint_bytes(VOUCH_WIRE_BYTES as u64), vec![0x94, 0x25]);
        assert_eq!(varint_bytes(VOUCH_REF_WIRE_BYTES as u64), vec![97]);
    }

    /// The claim digest binds the signature-covered field set (no sig) and
    /// the REF leaf is domain-separated from the FULL leaf: a ref leaf can
    /// never equal a full claim's vouch_id, so the two forms cannot trade
    /// identities inside the root.
    #[test]
    fn claim_digest_and_ref_leaf_domain_split() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let v = batch_vouch(&sk1, &pk1, batch_hash(10));
        let digest = claim_digest_of_full(&v);
        assert_eq!(
            digest,
            claim_digest_v03(&v.signer, &v.block_hash, &v.work_nonce, &v.work_logits)
        );
        assert_ne!(
            digest,
            vouch_id_v03(&v).unwrap(),
            "digest (no sig) must differ from the full-face id"
        );
        // every bound field moves the digest
        assert_ne!(
            digest,
            claim_digest_v03(&[0x99u8; 33], &v.block_hash, &v.work_nonce, &v.work_logits)
        );
        assert_ne!(
            digest,
            claim_digest_v03(&v.signer, &batch_hash(11), &v.work_nonce, &v.work_logits)
        );
        assert_ne!(
            digest,
            claim_digest_v03(&v.signer, &v.block_hash, &[9u8; 32], &v.work_logits)
        );
        assert_ne!(
            digest,
            claim_digest_v03(&v.signer, &v.block_hash, &v.work_nonce, &[9u8; 32])
        );
        // the ref face is exactly 97 B and its leaf carries the 0x02 domain
        let r = VouchRefV03 {
            signer: v.signer,
            anchor_hash: v.block_hash,
            claim_digest: digest,
        };
        assert_eq!(vouch_ref_face_bytes(&r).len(), VOUCH_REF_WIRE_BYTES);
        let mut ref_preimage = vec![0x02u8];
        ref_preimage.extend_from_slice(&vouch_ref_face_bytes(&r));
        assert_eq!(vouch_ref_id(&r), sha(&ref_preimage));
        assert_ne!(vouch_ref_id(&r), vouch_id_v03(&v).unwrap());
        // entry accessors agree across forms
        let e = VouchEntryV03::Full(v.clone());
        let er = VouchEntryV03::Ref(r);
        assert_eq!(e.signer(), er.signer());
        assert_eq!(e.anchor_hash(), er.anchor_hash());
        assert_eq!(e.wire_len(), VOUCH_WIRE_BYTES);
        assert_eq!(er.wire_len(), VOUCH_REF_WIRE_BYTES);
        assert_eq!(e.wire_cost(), VOUCH_WIRE_BYTES + 2);
        assert_eq!(er.wire_cost(), VOUCH_REF_WIRE_BYTES + 1);
    }

    /// The mixed segment codec: per-entry varint prefix dispatch, exact byte
    /// layout (count byte ‖ varint(4756) ‖ face ‖ 97 ‖ ref face), body-order
    /// roundtrip, typed refusal for a length outside {97, 4756}, and the
    /// done() tail closure. The legacy seam writes count + fixed faces with
    /// NO prefix — byte-identical to the pre-batch layout — and refuses a
    /// REF there fail-closed.
    #[test]
    fn batch_segment_codec_roundtrip_and_dispatch() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let v = batch_vouch(&sk1, &pk1, batch_hash(10));
        let r = VouchRefV03 {
            signer: v.signer,
            anchor_hash: v.block_hash,
            claim_digest: claim_digest_of_full(&v),
        };
        let full = VouchEntryV03::Full(v.clone());
        let ref_entry = VouchEntryV03::Ref(r.clone());

        // batch-active seam: mixed forms interleave in body order
        let seg = encode_vouch_segment_bytes(&[full.clone(), ref_entry.clone()], true).unwrap();
        assert_eq!(seg[0], 2, "count byte counts BOTH forms");
        assert_eq!(&seg[1..3], &varint_bytes(VOUCH_WIRE_BYTES as u64)[..]);
        assert_eq!(
            &seg[3..3 + VOUCH_WIRE_BYTES],
            &vouch_face_bytes(&v).unwrap()[..]
        );
        let roff = 3 + VOUCH_WIRE_BYTES;
        assert_eq!(seg[roff], VOUCH_REF_WIRE_BYTES as u8);
        assert_eq!(
            &seg[roff + 1..roff + 1 + VOUCH_REF_WIRE_BYTES],
            &vouch_ref_face_bytes(&r)[..]
        );
        assert_eq!(
            seg.len(),
            1 + 2 + VOUCH_WIRE_BYTES + 1 + VOUCH_REF_WIRE_BYTES
        );
        let back = decode_vouch_segment_bytes(&seg, 2, true).unwrap();
        assert_eq!(back, vec![full.clone(), ref_entry.clone()]);

        // trailing byte: the tail closure refuses
        let mut tail = seg.clone();
        tail.push(0x00);
        assert!(decode_vouch_segment_bytes(&tail, 2, true)
            .unwrap_err()
            .contains("trailing bytes"));

        // length dispatch: a prefix naming 96 is a typed error, not a guess
        let mut bad = seg.clone();
        bad[1] = 96; // 96 < 128: single-byte canonical varint for 96
        let err = decode_vouch_segment_bytes(&bad, 2, true).unwrap_err();
        assert!(
            err.contains("vouch entry length 96 not in {97,4756}"),
            "typed dispatch refusal: {err}"
        );

        // truncated ref: the reader fails closed
        assert!(decode_vouch_segment_bytes(&seg[..seg.len() - 1], 2, true).is_err());

        // legacy seam: NO varint, count byte + fixed faces, byte-identical
        let legacy = encode_vouch_segment_bytes(std::slice::from_ref(&full), false).unwrap();
        let mut want = Vec::new();
        want.push(1u8);
        want.extend_from_slice(&vouch_face_bytes(&v).unwrap());
        assert_eq!(legacy, want);
        assert_eq!(
            decode_vouch_segment_bytes(&legacy, 1, false).unwrap(),
            vec![VouchEntryV03::Full(v.clone())]
        );
        // a REF at the legacy seam is fail-closed, never written
        let err = encode_vouch_segment_bytes(&[ref_entry], false).unwrap_err();
        assert!(
            err.contains("ref-form vouch entry is fail-closed"),
            "legacy-seam ref refusal: {err}"
        );
    }

    /// The bare-face entry decoder (the template-echo form): length dispatch
    /// 97 → REF / 4756 → FULL with exact field equality on both forms,
    /// roundtrip agreement with [`vouch_entry_face_bytes`], the typed
    /// wrong-length refusal (segment walker's text), and the fail-closed
    /// ver-byte / trailing-byte sides.
    #[test]
    fn decode_vouch_entry_face_dispatches_by_length() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xB2u8; 32]);
        let v = batch_vouch(&sk1, &pk1, batch_hash(3));
        let r = VouchRefV03 {
            signer: v.signer,
            anchor_hash: v.block_hash,
            claim_digest: claim_digest_of_full(&v),
        };

        // both forms roundtrip face-for-face
        for e in [
            VouchEntryV03::Full(v.clone()),
            VouchEntryV03::Ref(r.clone()),
        ] {
            let face = vouch_entry_face_bytes(&e).unwrap();
            let back = decode_vouch_entry_face(&face).unwrap();
            assert_eq!(back, e, "face roundtrip must be exact for both forms");
        }

        // wrong length: the typed dispatch refusal, same text as the walker
        let err = decode_vouch_entry_face(&[0xAAu8; 96]).unwrap_err();
        assert!(
            err.contains("vouch entry length 96 not in {97,4756}"),
            "typed dispatch refusal: {err}"
        );
        let err = decode_vouch_entry_face(&[0xAAu8; 4757]).unwrap_err();
        assert!(
            err.contains("vouch entry length 4757 not in {97,4756}"),
            "typed dispatch refusal above the full face: {err}"
        );

        // ref face with a bad signer ver byte: fail-closed
        let mut bad_ref = vouch_ref_face_bytes(&r);
        bad_ref[0] = 0x02;
        let err = decode_vouch_entry_face(&bad_ref).unwrap_err();
        assert!(
            err.contains("vouch signer ver byte != 0x01"),
            "ref ver-byte gate: {err}"
        );

        // full face with a bad signer ver byte: fail-closed (the fixed-size
        // dispatch means truncation/trailing sides are unreachable here —
        // any length off {97, 4756} is the typed refusal above — so the
        // reachable fail-closed sides are the ver gates and the length)
        let mut bad_full = vouch_face_bytes(&v).unwrap();
        bad_full[0] = 0x02;
        let err = decode_vouch_entry_face(&bad_full).unwrap_err();
        assert!(
            err.contains("vouch signer ver byte != 0x01"),
            "full ver-byte gate: {err}"
        );
    }

    /// The anchor-walk depth is a parameter on check_vouch_one: window 8
    /// admits d=1..=8, refuses d=9 with the legacy text; window 2 is
    /// judgment-for-judgment identical to today (the shipped path).
    #[test]
    fn check_vouch_one_window_is_parameterized() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let pk_of = pk_of_one(&pk1);
        let hash_at = spine();
        let carry = 12u64;
        for d in 1..=8u64 {
            let v = batch_vouch(&sk1, &pk1, batch_hash(carry - d));
            assert!(
                check_vouch_one_in_window(carry, &v, &pk_of, hash_at, 8).is_ok(),
                "d={d} must carry inside the K window"
            );
        }
        let v9 = batch_vouch(&sk1, &pk1, batch_hash(carry - 9));
        assert_eq!(
            check_vouch_one_in_window(carry, &v9, &pk_of, hash_at, 8).unwrap_err(),
            "vouch target not within the window"
        );
        // window=2: d=1,2 pass, d=3 refuses — exactly today's semantics
        let v1 = batch_vouch(&sk1, &pk1, batch_hash(carry - 1));
        let v3 = batch_vouch(&sk1, &pk1, batch_hash(carry - 3));
        assert!(check_vouch_one_in_window(carry, &v1, &pk_of, hash_at, 2).is_ok());
        assert_eq!(
            check_vouch_one_in_window(carry, &v3, &pk_of, hash_at, 2).unwrap_err(),
            "vouch target not within the window"
        );
    }

    /// The grind target is a parameter on the work check: a 4-bit target
    /// honestly admits an 8-bit claim (leading-zeros-at-least), a 4..7-bit
    /// pow passes 4 and fails 8 with the target named in the text, and the
    /// height entry point reads the shipped derivation (the legacy 8 below
    /// the fired gate, the signed 4 from 300 on).
    #[test]
    fn vouch_work_check_target_parameterized() {
        let ld = format!("{:064x}", 0xAB_u128);
        let bits_of = |toks: &[i64]| -> u32 {
            let pow = crate::validate::pow_digest_of(toks, &ld);
            let mut n = 0u32;
            for c in pow.chars() {
                let v = u32::from_str_radix(&c.to_string(), 16).unwrap();
                if v == 0 {
                    n += 4;
                } else {
                    n += v.leading_zeros() - 28;
                    break;
                }
            }
            n
        };
        let mut at8 = None;
        let mut mid = None;
        for a in 0..8000i64 {
            let toks = vec![a, 1, 2, 3];
            let b = bits_of(&toks);
            if b >= 8 && at8.is_none() {
                at8 = Some(toks);
            } else if (4..8).contains(&b) && mid.is_none() {
                mid = Some(toks);
            }
            if at8.is_some() && mid.is_some() {
                break;
            }
        }
        let toks8 = at8.expect("8-bit pow reachable");
        let toks_mid = mid.expect("a 4..7-bit pow reachable");
        let ld_bytes: [u8; 32] = {
            let raw = crate::tx::hex_to_bytes(&ld).unwrap();
            let mut a = [0u8; 32];
            a.copy_from_slice(&raw);
            a
        };
        let v = VouchV03 {
            signer: [1; 33],
            block_hash: batch_hash(9),
            work_nonce: [5; 32],
            work_logits: ld_bytes,
            sig: Vec::new(),
        };
        // the 8-bit claim passes 8, 4, and the shipped height derivation
        assert!(vouch_work_check_with_target(&v, &toks8, &ld, 8).is_ok());
        assert!(
            vouch_work_check_with_target(&v, &toks8, &ld, 4).is_ok(),
            "a 4-bit target admits stronger work (fail-safe direction)"
        );
        assert!(vouch_work_check_at_height(&v, &toks8, &ld, u64::MAX).is_ok());
        // the mid claim: 4 passes, 8 refuses and NAMES the target
        assert!(vouch_work_check_with_target(&v, &toks_mid, &ld, 4).is_ok());
        let err = vouch_work_check_with_target(&v, &toks_mid, &ld, 8).unwrap_err();
        assert!(
            err.contains("clears fewer than 8 leading zero bits"),
            "target named in the text: {err}"
        );
        // the shipped derivation: the legacy 8 below the fired gate refuses
        // the mid claim; from 300 on the signed 4 admits it (fail-safe)
        assert!(vouch_work_check_at_height(&v, &toks_mid, &ld, 299).is_err());
        assert!(vouch_work_check_at_height(&v, &toks_mid, &ld, 300).is_ok());
        assert!(vouch_work_check_at_height(&v, &toks_mid, &ld, 2500).is_ok());
    }

    /// The whole batch face is dead while the gate is closed: any entry (or
    /// none) refused with the typed fail-closed text — the acceptance layer
    /// can never see batch rules before the gate flips.
    #[test]
    fn batch_face_refused_while_gate_closed() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let pk_of = pk_of_one(&pk1);
        let hash_at = spine();
        let table = VouchClaimTableV03::new();
        let v = batch_vouch(&sk1, &pk1, batch_hash(10));
        let err = check_vouch_entry_batch(
            12,
            &[VouchEntryV03::Full(v)],
            pk_of,
            hash_at,
            &table,
            VOUCH_BATCH_K,
        )
        .unwrap_err();
        assert_eq!(
            err,
            "batch vouch face is fail-closed before the batch activation height"
        );
        // the gated seam agrees at batch_active=false
        let (sk2, pk2) = keys::keypair_from_seed(&[0xB2u8; 32]);
        let v2 = batch_vouch(&sk2, &pk2, batch_hash(10));
        let err = check_vouch_entry_batch_gated(
            12,
            &[VouchEntryV03::Full(v2)],
            pk_of_one(&pk2),
            hash_at,
            &table,
            VOUCH_BATCH_K,
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            false,
        )
        .unwrap_err();
        assert_eq!(
            err,
            "batch vouch face is fail-closed before the batch activation height"
        );
    }

    /// The acceptance spine, rule by rule: first sighting (one seed, body
    /// order), commit, ref hit, tolerated duplicate full (zero seeds), ref
    /// miss, and the window arithmetic anchored on the CARRIED anchor hash.
    #[test]
    fn batch_first_sighting_ref_and_duplicate_full_semantics() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let a1 = addr_bytes_of_pk(&pk1);
        let pk_of = pk_of_one(&pk1);
        let hash_at = spine();
        let empty = VouchClaimTableV03::new();
        let v = batch_vouch(&sk1, &pk1, batch_hash(10));
        let digest = claim_digest_of_full(&v);
        let full = VouchEntryV03::Full(v.clone());

        // FIRST SIGHTING at carrying 12 (anchor 10, d=2): one seed, one pair
        let out = check_vouch_entry_batch_gated(
            12,
            std::slice::from_ref(&full),
            &pk_of,
            hash_at,
            &empty,
            VOUCH_BATCH_K,
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            true,
        )
        .unwrap();
        assert_eq!(out.duty_pairs, vec![(a1, 10)]);
        assert_eq!(out.first_sightings.len(), 1);
        let fs = &out.first_sightings[0];
        assert_eq!(fs.claim_digest, digest);
        assert_eq!(fs.signer, a1);
        assert_eq!(fs.anchor_hash, batch_hash(10));
        assert_eq!(fs.anchor_height, 10);
        assert_eq!(fs.body_index, 0);
        assert_eq!(
            fs.seed,
            vouch_work_prompt_seed(&batch_hash(10), &a1, &[1u8; 32])
        );

        // COMMIT (the caller's job): the table gains the record
        let mut committed = VouchClaimTableV03::new();
        committed.insert(
            digest,
            VouchClaimRecordV03 {
                signer: a1,
                anchor_hash: batch_hash(10),
                anchor_height: 10,
                first_seen_height: 12,
            },
        );

        // TOLERATED DUPLICATE FULL at 13: Ref semantics — zero seeds, duty kept
        let out = check_vouch_entry_batch_gated(
            13,
            &[full],
            &pk_of,
            hash_at,
            &committed,
            VOUCH_BATCH_K,
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            true,
        )
        .unwrap();
        assert!(out.first_sightings.is_empty(), "no second forward");
        assert_eq!(out.duty_pairs, vec![(a1, 10)]);

        // REF HIT at 13: zero seeds, the pair rides
        let ref_hit = VouchEntryV03::Ref(VouchRefV03 {
            signer: a1,
            anchor_hash: batch_hash(10),
            claim_digest: digest,
        });
        let out = check_vouch_entry_batch_gated(
            13,
            &[ref_hit],
            &pk_of,
            hash_at,
            &committed,
            VOUCH_BATCH_K,
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            true,
        )
        .unwrap();
        assert!(out.first_sightings.is_empty());
        assert_eq!(out.duty_pairs, vec![(a1, 10)]);

        // REF MISS (nothing committed): typed reject
        let ghost = VouchEntryV03::Ref(VouchRefV03 {
            signer: a1,
            anchor_hash: batch_hash(10),
            claim_digest: claim_digest_v03(&a1, &batch_hash(10), &[3u8; 32], &[2u8; 32]),
        });
        assert_eq!(
            check_vouch_entry_batch_gated(
                13,
                &[ghost],
                &pk_of,
                hash_at,
                &committed,
                VOUCH_BATCH_K,
                VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
                true,
            )
            .unwrap_err(),
            "claim reference unknown (no verified first sighting)"
        );
    }

    /// The window arithmetic is anchor-relative and walk-derived: d=1 and
    /// d=K carry, d=K+1 refuses BEFORE any table access (expired claims
    /// never touch the index), and an anchor outside the spine's ancestry
    /// (orphan) refuses with the same typed error.
    #[test]
    fn batch_window_edges_are_anchor_relative() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let a1 = addr_bytes_of_pk(&pk1);
        let pk_of = pk_of_one(&pk1);
        let hash_at = spine();
        let empty = VouchClaimTableV03::new();
        let v = batch_vouch(&sk1, &pk1, batch_hash(10));
        let full = VouchEntryV03::Full(v);

        // d=1 (carrying 11) and d=8 (carrying 18) carry
        for carry in [11u64, 18u64] {
            let out = check_vouch_entry_batch_gated(
                carry,
                std::slice::from_ref(&full),
                &pk_of,
                hash_at,
                &empty,
                VOUCH_BATCH_K,
                VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
                true,
            )
            .unwrap();
            assert_eq!(out.duty_pairs, vec![(a1, 10)], "d={} pair", carry - 10);
            assert_eq!(out.first_sightings.len(), 1);
        }
        // d=9 (carrying 19): walk misses, typed reject, empty table read
        assert_eq!(
            check_vouch_entry_batch_gated(
                19,
                std::slice::from_ref(&full),
                &pk_of,
                hash_at,
                &empty,
                VOUCH_BATCH_K,
                VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
                true,
            )
            .unwrap_err(),
            "claim anchor not within the K window"
        );
        // orphan anchor (never on the spine): same typed error
        let orphan = VouchEntryV03::Full(batch_vouch(&sk1, &pk1, batch_hash(99)));
        assert_eq!(
            check_vouch_entry_batch_gated(
                12,
                &[orphan],
                &pk_of,
                hash_at,
                &empty,
                VOUCH_BATCH_K,
                VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
                true,
            )
            .unwrap_err(),
            "claim anchor not within the K window"
        );
    }

    /// Bound-signer enforcement (ruled seam): a REF must resolve against a
    /// record whose signer AND anchor equal the entry's — a copied digest
    /// under another signer, or a re-pointed anchor, is a typed reject,
    /// never a re-credit.
    #[test]
    fn batch_ref_bound_signer_and_anchor_enforced() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let (_sk2, pk2) = keys::keypair_from_seed(&[0xB2u8; 32]);
        let a1 = addr_bytes_of_pk(&pk1);
        let a2 = addr_bytes_of_pk(&pk2);
        let pk_of = {
            let (p1, p2) = (pk1.clone(), pk2.clone());
            move |a: &[u8; 33]| -> Option<Vec<u8>> {
                if a == &a1 {
                    Some(p1.clone())
                } else if a == &a2 {
                    Some(p2.clone())
                } else {
                    None
                }
            }
        };
        let hash_at = spine();
        let mut committed = VouchClaimTableV03::new();
        let v = batch_vouch(&sk1, &pk1, batch_hash(10));
        let digest = claim_digest_of_full(&v);
        committed.insert(
            digest,
            VouchClaimRecordV03 {
                signer: a1,
                anchor_hash: batch_hash(10),
                anchor_height: 10,
                first_seen_height: 12,
            },
        );

        // copied digest under sk2's signer: bound-signer violation
        let stolen = VouchEntryV03::Ref(VouchRefV03 {
            signer: a2,
            anchor_hash: batch_hash(10),
            claim_digest: digest,
        });
        assert_eq!(
            check_vouch_entry_batch_gated(
                12,
                &[stolen],
                &pk_of,
                hash_at,
                &committed,
                VOUCH_BATCH_K,
                VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
                true,
            )
            .unwrap_err(),
            "claim reference signer mismatch (bound-signer violation)"
        );

        // right signer, re-pointed anchor (one that still WALKS at d=1):
        // bound-anchor violation — the walk resolves 11, the record says 10
        let repointed = VouchEntryV03::Ref(VouchRefV03 {
            signer: a1,
            anchor_hash: batch_hash(11),
            claim_digest: digest,
        });
        assert_eq!(
            check_vouch_entry_batch_gated(
                12,
                &[repointed],
                &pk_of,
                hash_at,
                &committed,
                VOUCH_BATCH_K,
                VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
                true,
            )
            .unwrap_err(),
            "claim reference anchor mismatch (bound-anchor violation)"
        );
    }

    /// The set-level rules survive the batch face unchanged: duplicate
    /// signer, unregistered signer, tampered signature, the MAX_VOUCHES cap
    /// (both forms count against ONE cap).
    #[test]
    fn batch_set_level_rules_preserved() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let (sk2, pk2) = keys::keypair_from_seed(&[0xB2u8; 32]);
        let (sk3, pk3) = keys::keypair_from_seed(&[0xB3u8; 32]); // never registered
        let a1 = addr_bytes_of_pk(&pk1);
        let a2 = addr_bytes_of_pk(&pk2);
        let pk_of = {
            let (p1, p2) = (pk1.clone(), pk2.clone());
            move |a: &[u8; 33]| -> Option<Vec<u8>> {
                if a == &a1 {
                    Some(p1.clone())
                } else if a == &a2 {
                    Some(p2.clone())
                } else {
                    None
                }
            }
        };
        let hash_at = spine();
        let table = VouchClaimTableV03::new();

        // duplicate signer across FORMS (full + its own ref)
        let v = batch_vouch(&sk1, &pk1, batch_hash(10));
        let both = vec![
            VouchEntryV03::Full(v.clone()),
            VouchEntryV03::Ref(VouchRefV03 {
                signer: v.signer,
                anchor_hash: v.block_hash,
                claim_digest: claim_digest_of_full(&v),
            }),
        ];
        assert_eq!(
            check_vouch_entry_batch_gated(
                12,
                &both,
                &pk_of,
                hash_at,
                &table,
                VOUCH_BATCH_K,
                VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
                true,
            )
            .unwrap_err(),
            "duplicate vouch signer"
        );

        // unregistered signer
        let stranger = VouchEntryV03::Full(batch_vouch(&sk3, &pk3, batch_hash(10)));
        assert_eq!(
            check_vouch_entry_batch_gated(
                12,
                &[stranger],
                &pk_of,
                hash_at,
                &table,
                VOUCH_BATCH_K,
                VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
                true,
            )
            .unwrap_err(),
            "unregistered vouch signer"
        );

        // tampered signature
        let mut bad = batch_vouch(&sk2, &pk2, batch_hash(10));
        bad.sig[0] ^= 0x01;
        assert_eq!(
            check_vouch_entry_batch_gated(
                12,
                &[VouchEntryV03::Full(bad)],
                &pk_of,
                hash_at,
                &table,
                VOUCH_BATCH_K,
                VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
                true,
            )
            .unwrap_err(),
            "vouch signature invalid"
        );

        // the cap: MAX_VOUCHES + 1 entries refuse (all-Full worst case)
        let mut flooded = Vec::new();
        let mut pks = Vec::new();
        for i in 0..=MAX_VOUCHES {
            let (sk, pk) = keys::keypair_from_seed(&[i as u8; 32]);
            flooded.push(VouchEntryV03::Full(batch_vouch(&sk, &pk, batch_hash(10))));
            pks.push(pk);
        }
        let pk_of_all = move |a: &[u8; 33]| -> Option<Vec<u8>> {
            pks.iter().find(|p| addr_bytes_of_pk(p) == *a).cloned()
        };
        let err = check_vouch_entry_batch_gated(
            12,
            &flooded,
            pk_of_all,
            hash_at,
            &table,
            VOUCH_BATCH_K,
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            true,
        )
        .unwrap_err();
        assert!(
            err.contains(&format!("exceed MAX_VOUCHES={MAX_VOUCHES}")),
            "cap refusal: {err}"
        );
    }

    /// The duty face preserves BODY order (not signer order) with each
    /// entry's own resolved anchor — the resolver output shape downstream
    /// duty consumes.
    #[test]
    fn batch_duty_pairs_body_order() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let (sk2, pk2) = keys::keypair_from_seed(&[0xB2u8; 32]);
        let a1 = addr_bytes_of_pk(&pk1);
        let a2 = addr_bytes_of_pk(&pk2);
        let pk_of = {
            let (p1, p2) = (pk1.clone(), pk2.clone());
            move |a: &[u8; 33]| -> Option<Vec<u8>> {
                if a == &a1 {
                    Some(p1.clone())
                } else if a == &a2 {
                    Some(p2.clone())
                } else {
                    None
                }
            }
        };
        let hash_at = spine();
        let mut committed = VouchClaimTableV03::new();
        let v1 = batch_vouch(&sk1, &pk1, batch_hash(10));
        let d1 = claim_digest_of_full(&v1);
        committed.insert(
            d1,
            VouchClaimRecordV03 {
                signer: a1,
                anchor_hash: batch_hash(10),
                anchor_height: 10,
                first_seen_height: 12,
            },
        );
        let v2 = batch_vouch(&sk2, &pk2, batch_hash(9)); // d=3 from carrying 12
                                                         // body order: [Ref(a1), Full(a2)] — a2's signer sorts LATER, the
                                                         // body order must win over any sorting
        let entries = vec![
            VouchEntryV03::Ref(VouchRefV03 {
                signer: a1,
                anchor_hash: batch_hash(10),
                claim_digest: d1,
            }),
            VouchEntryV03::Full(v2),
        ];
        let out = check_vouch_entry_batch_gated(
            12,
            &entries,
            &pk_of,
            hash_at,
            &committed,
            VOUCH_BATCH_K,
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            true,
        )
        .unwrap();
        assert_eq!(out.duty_pairs, vec![(a1, 10), (a2, 9)]);
        assert_eq!(out.first_sightings.len(), 1);
        assert_eq!(out.first_sightings[0].body_index, 1);
        assert_eq!(out.first_sightings[0].anchor_height, 9);
    }

    /// The forward-cap split at activation-fill size: a body of
    /// MAX_VOUCHES (17) fresh first sightings forwards exactly the FIRST
    /// [`VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST`] (4) in body order, and
    /// the remaining 13 ride the DEFERRED tail — same body order, zero
    /// seeds, zero duty pairs, NOT in the committee-bound subset. The
    /// deferred entries keep their body indexes, so every consumer can
    /// verify the split is the prefix property (first_sightings ∪ deferred
    /// == all fresh sightings, disjoint, body order preserved on both
    /// sides). This is the outcome every replay face must reproduce — the
    /// cross-face parity tests pin scan/index/verify/boot against exactly
    /// this shape.
    #[test]
    fn batch_forward_cap_splits_the_first_sightings_prefix() {
        let mut entries = Vec::new();
        let mut pks = Vec::new();
        for i in 0..MAX_VOUCHES {
            let (sk, pk) = keys::keypair_from_seed(&[0x30u8 + i as u8; 32]);
            entries.push(VouchEntryV03::Full(batch_vouch(&sk, &pk, batch_hash(10))));
            pks.push(pk);
        }
        assert_eq!(entries.len(), 17, "the activation-fill body size");
        let pk_of_all = move |a: &[u8; 33]| -> Option<Vec<u8>> {
            pks.iter().find(|p| addr_bytes_of_pk(p) == *a).cloned()
        };
        let out = check_vouch_entry_batch_gated(
            12,
            &entries,
            &pk_of_all,
            spine(),
            &VouchClaimTableV03::new(),
            VOUCH_BATCH_K,
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            true,
        )
        .expect("activation-fill body accepted");
        // the split sizes
        assert_eq!(
            out.first_sightings.len(),
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST
        );
        assert_eq!(
            out.deferred.len(),
            17 - VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST
        );
        // duty covers ONLY the forwarded subset — committee-backed or nothing
        assert_eq!(
            out.duty_pairs.len(),
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST
        );
        // body order preserved on BOTH sides, prefix + tail, indexes disjoint
        for (i, fs) in out.first_sightings.iter().enumerate() {
            assert_eq!(fs.body_index, i, "the forwarded prefix is body order");
            assert_eq!(fs.anchor_height, 10);
        }
        for (j, fs) in out.deferred.iter().enumerate() {
            assert_eq!(
                fs.body_index,
                VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST + j,
                "the deferred tail keeps its body order"
            );
            assert_eq!(fs.anchor_height, 10);
        }
        for (fs, pair) in out.first_sightings.iter().zip(&out.duty_pairs) {
            assert_eq!(&fs.signer, &pair.0, "pairs follow the forwarded subset");
        }
        // an injected cap of 0 defers everything (the seam is real)
        let out0 = check_vouch_entry_batch_gated(
            12,
            &entries,
            &pk_of_all,
            spine(),
            &VouchClaimTableV03::new(),
            VOUCH_BATCH_K,
            0,
            true,
        )
        .expect("zero-cap body still accepted");
        assert!(out0.first_sightings.is_empty());
        assert_eq!(out0.deferred.len(), 17);
        assert!(out0.duty_pairs.is_empty(), "no committee backing, no duty");
    }

    /// The table trim keeps memory bounded by the window: an anchor
    /// survives while `anchor + K > tip` — at tip 12, anchor 4 dies (its
    /// last carriable template was tip 11's), anchor 5 survives.
    #[test]
    fn claim_table_trim_is_window_bounded() {
        let mut t = VouchClaimTableV03::new();
        for a in 3u64..=12 {
            t.insert(
                claim_digest_v03(&[a as u8; 33], &batch_hash(a), &[0u8; 32], &[0u8; 32]),
                VouchClaimRecordV03 {
                    signer: [a as u8; 33],
                    anchor_hash: batch_hash(a),
                    anchor_height: a,
                    first_seen_height: a + 1,
                },
            );
        }
        assert_eq!(t.len(), 10);
        t.retain_in_window(12);
        assert!(!t.contains(&claim_digest_v03(
            &[4u8; 33],
            &batch_hash(4),
            &[0u8; 32],
            &[0u8; 32]
        )));
        assert!(!t.contains(&claim_digest_v03(
            &[3u8; 33],
            &batch_hash(3),
            &[0u8; 32],
            &[0u8; 32]
        )));
        assert!(t.contains(&claim_digest_v03(
            &[5u8; 33],
            &batch_hash(5),
            &[0u8; 32],
            &[0u8; 32]
        )));
        assert!(t.contains(&claim_digest_v03(
            &[12u8; 33],
            &batch_hash(12),
            &[0u8; 32],
            &[0u8; 32]
        )));
        assert_eq!(t.len(), 8);
        // idempotent first-seen insert: re-installing a digest keeps the record
        t.insert(
            claim_digest_v03(&[5u8; 33], &batch_hash(5), &[0u8; 32], &[0u8; 32]),
            VouchClaimRecordV03 {
                signer: [0xEE; 33],
                anchor_hash: batch_hash(5),
                anchor_height: 5,
                first_seen_height: 99,
            },
        );
        assert_eq!(
            t.get(&claim_digest_v03(
                &[5u8; 33],
                &batch_hash(5),
                &[0u8; 32],
                &[0u8; 32]
            ))
            .unwrap()
            .first_seen_height,
            6
        );
    }

    /// Assemble's vouches root and the entries helper are ONE implementation:
    /// the root over a FULL body is the pre-batch leaf math
    /// (merkle_root([vouch_id])) byte-identically.
    #[test]
    fn assemble_root_and_entries_helper_agree() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let (sk2, pk2) = keys::keypair_from_seed(&[0xB2u8; 32]);
        let v1 = batch_vouch(&sk1, &pk1, batch_hash(10));
        let v2 = batch_vouch(&sk2, &pk2, batch_hash(10));
        let params = AssembleParams {
            height: 12,
            prev: batch_hash(11),
            ts: 1_794_000_012,
            bits: 6,
            miner: [1u8; 33],
            state_root: None,
            base_fee: 0,
            fee_burned: 0,
        };
        let body = BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![
                VouchEntryV03::Full(v1.clone()),
                VouchEntryV03::Full(v2.clone()),
            ],
        };
        let blk = assemble_block_with_vouch_verdict(&params, &body, true).unwrap();
        assert_eq!(
            blk.header.vouches_root,
            vouches_root_of_entries(&body.vouches).unwrap()
        );
        // and the leaves are still the pre-batch vouch_ids (order-free at
        // two leaves: root over the pair equals the root over either order)
        let a = vouch_id_v03(&v1).unwrap();
        let b = vouch_id_v03(&v2).unwrap();
        assert_eq!(
            blk.header.vouches_root,
            merkle_root(&[a, b]),
            "FULL leaves stay sha256(face), byte-identical to the pre-batch root"
        );
        assert_ne!(merkle_root(&[a]), merkle_root(&[b]));
    }

    /// The shipped-gate byte identity, end to end: a block body carrying a
    /// FULL vouch encodes, decodes and re-encodes BYTE-IDENTICALLY at any
    /// height — the varint dispatch is dead code while the batch gate ships
    /// `None`.
    #[test]
    fn body_vouch_codec_is_byte_identical_while_gate_none() {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let v = batch_vouch(&sk1, &pk1, batch_hash(10));
        let params = AssembleParams {
            height: 9000, // a height the PROPOSED gate would have lit
            prev: batch_hash(8999),
            ts: 1_794_009_000,
            bits: 6,
            miner: [1u8; 33],
            state_root: None,
            base_fee: 0,
            fee_burned: 0,
        };
        let body = BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![VouchEntryV03::Full(v)],
        };
        let blk = assemble_block_with_vouch_verdict(&params, &body, true).unwrap();
        let face = encode_block_v03(&blk).unwrap();
        let back = decode_block_v03(&face).unwrap();
        assert_eq!(back.header.vouches_count, 1);
        assert_eq!(back.body.vouches.len(), 1);
        assert_eq!(encode_block_v03(&back).unwrap(), face, "roundtrip");
        // the vouch segment is the legacy layout: count byte + fixed face
        let seg = encode_vouch_segment_bytes(&[back.body.vouches[0].clone()], false).unwrap();
        assert_eq!(seg.len(), 1 + VOUCH_WIRE_BYTES, "no varint prefix");
    }
}

/// The fee-base adjustment schedule — the KAT table from the
/// construction order (every value integer-derived, no floats), the h=1
/// special case, and the fee_burned claim check.
#[cfg(test)]
mod fee_adjustment_tests {
    use super::*;

    #[test]
    fn next_base_fee_kat_table() {
        // prev=0 & empty block: decrease floors at 0 (0 - max(1,0) saturates)
        assert_eq!(next_base_fee(0, 0), 0);
        // prev=0 & over-target block: increase from zero starts at exactly 1
        assert_eq!(next_base_fee(0, MAX_BLOCK_BYTES as u64), 1);
        // prev=1000 & empty: 1000 - max(1,125) = 875
        assert_eq!(next_base_fee(1000, 0), 875);
        // prev=1000 & full: 1000 + 125 = 1125
        assert_eq!(next_base_fee(1000, MAX_BLOCK_BYTES as u64), 1125);
        // prev=1e9 & over-target: the cap clamps 1e9 + 125e6 back to 1e9
        assert_eq!(
            next_base_fee(FEE_BASE_CAP, MAX_BLOCK_BYTES as u64),
            FEE_BASE_CAP
        );
        // prev=1 & empty: the floor eats the whole step (1 - 1 = 0)
        assert_eq!(next_base_fee(1, 0), 0);
        // exactly at target: unchanged
        assert_eq!(next_base_fee(1000, FEE_TARGET_WEIGHT), 1000);
        assert_eq!(next_base_fee(0, FEE_TARGET_WEIGHT), 0);
    }

    #[test]
    fn expected_base_fee_h1_is_the_initial_constant() {
        // h=1 ignores the genesis header's base fee (0) entirely
        assert_eq!(expected_base_fee(1, 0, 0), FEE_BASE_INITIAL);
        assert_eq!(
            expected_base_fee(1, FEE_BASE_CAP, MAX_BLOCK_BYTES as u64),
            FEE_BASE_INITIAL
        );
        assert_eq!(FEE_BASE_INITIAL, 1000, "user-approved initial (h=1)");
        // h>=2 follows the schedule from the previous header's base fee
        assert_eq!(expected_base_fee(2, FEE_BASE_INITIAL, 0), 875);
        assert_eq!(
            expected_base_fee(2, FEE_BASE_INITIAL, MAX_BLOCK_BYTES as u64),
            1125
        );
    }

    fn assembled_header(base_fee: u64, fee_burned: u64, tx: Option<TxV03>) -> HeaderV03 {
        // FEES_ACTIVE=false fail-closes assemble against ANY fee (header AND
        // tx fee fields), so the unit builds the header DIRECTLY — plain
        // data; this fn checks the claim against the txs, not the hash.
        HeaderV03 {
            height: 50,
            prev: [0u8; 32],
            ts: 1,
            bits: 4,
            unit: UnitV03 {
                seed: [0u8; 32],
                nonce: 0,
                prompt_sha: [0u8; 32],
                toks: vec![],
                logits_digest: [0u8; 32],
                pow_digest: [0u8; 32],
            },
            miner: [1u8; 33],
            tx_count: tx.as_ref().map_or(0, |_| 1),
            tx_root: [0u8; 32],
            state_root: None,
            seals_count: 0,
            seals_root: [0u8; 32],
            vouches_count: 0,
            vouches_root: [0u8; 32],
            base_fee,
            fee_burned,
        }
    }

    #[test]
    fn fee_burned_claim_check_accepts_honest_and_refuses_liars() {
        let (_sk, pk) = keys::keypair_from_seed(&[0x41u8; 32]);
        let tx = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from: addr_bytes_of_pk(&pk),
            nonce: 0,
            fee: 60_000,
            to: [7u8; 33],
            amount: 1_000,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        let base_fee = 1_000u64;
        let charge = base_fee.checked_mul(tx_weight(&tx).unwrap()).unwrap();
        // honest header: fee_burned == the applied base charge
        let honest = assembled_header(base_fee, charge, Some(tx.clone()));
        check_header_fee_burned(&honest, std::slice::from_ref(&tx)).expect("honest claim");
        // liar (under-claims): typed refusal naming both sides
        let liar = assembled_header(base_fee, charge - 1, Some(tx.clone()));
        let err = check_header_fee_burned(&liar, std::slice::from_ref(&tx))
            .expect_err("an under-claiming header must refuse");
        assert!(
            err.contains("header fee_burned") && err.contains("fail-closed"),
            "typed lie refusal: {err}"
        );
        // liar (over-claims)
        let liar2 = assembled_header(base_fee, charge + 1, Some(tx.clone()));
        assert!(check_header_fee_burned(&liar2, std::slice::from_ref(&tx)).is_err());
        // zero-fee scaffold: empty txs with a zero claim pass trivially
        let zero = assembled_header(0, 0, None);
        check_header_fee_burned(&zero, &[]).expect("the FEES_ACTIVE=false scaffold");
    }

    // the minimum-fee fixed point — self-consistent, and
    // its growth over the naive single-pass is the VARINT STEP (fee 0 is a
    // 1-byte varint; any payable fee for a real shape is multi-byte), NOT an
    // identity: at base 0 the minimum is 0 and nothing grows.
    #[test]
    fn min_fee_at_fixed_point_and_varint_step() {
        let (_sk, pk) = keys::keypair_from_seed(&[0x42u8; 32]);
        let tx = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from: addr_bytes_of_pk(&pk),
            nonce: 0,
            fee: 0,
            to: [7u8; 33],
            amount: 1_000,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        // self-consistency: the quoted minimum pays its own weight exactly
        let min = min_fee_at(1_000, &tx).unwrap();
        let w_min = tx_weight(&TxV03 {
            htlc: None,
            challenge: None,
            fee: min,
            ..tx.clone()
        })
        .unwrap();
        assert_eq!(
            min,
            1_000u64.checked_mul(w_min).unwrap(),
            "the fixed point pays its own weight"
        );
        // the step, not an identity: fee 0 is a 1-byte varint, the minimum is
        // multi-byte, so its weight is heavier — and at base 0 nothing grows
        let w0 = tx_weight(&tx).unwrap();
        assert!(
            min > 1_000u64.checked_mul(w0).unwrap(),
            "the fixed point crosses the varint step ({min} vs base x w0)"
        );
        assert_eq!(
            min_fee_at(0, &tx).unwrap(),
            0,
            "at base 0 there is no floor and no growth"
        );
        // the step is real: crossing 127 grows the fee varint by one byte,
        // and the fixed point sits INSIDE its own varint class (for this
        // shape) — one atom less does not change the weight
        let mut lo = tx.clone();
        lo.fee = 127;
        let mut hi = tx.clone();
        hi.fee = 128;
        assert_eq!(
            tx_weight(&hi).unwrap(),
            tx_weight(&lo).unwrap() + 1,
            "127/128 flips the fee varint length"
        );
        let mut just_below = tx.clone();
        just_below.fee = min - 1;
        assert_eq!(
            tx_weight(&just_below).unwrap(),
            w_min,
            "the fixed point sits inside its varint class"
        );
        // L1: overflow is an Err, never a saturation — a hostile status face
        // (base near u64::MAX) must not silently price u64::MAX
        let err = min_fee_at(u64::MAX, &tx).unwrap_err();
        assert!(
            err.contains("min fee overflow"),
            "typed overflow refusal: {err}"
        );
    }
}

/// The two governance tx kinds — codec face, golden-byte pin for the
/// pre-existing kinds, fail-closed coherence, and proof the gov payload is
/// inside the signed preimage.
#[cfg(test)]
mod gov_tx_codec_tests {
    use super::*;

    /// valid address v2 bytes (ver 0x01 + 32 identity bytes) — local copy of
    /// the shared tests-module helper (module-private there).
    fn fixed_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = tag;
        }
        a
    }

    /// The EXACT sample shape the golden bytes were captured with on the
    /// pre-change tree (commit 6169a0f): any deviation here would pin
    /// different bytes and defeat the comparison.
    fn golden_sample(kind: u8) -> TxV03 {
        let mut from = [0xAAu8; 33];
        from[0] = 0x01;
        let mut to = [0xBBu8; 33];
        to[0] = 0x01;
        let mut t = TxV03 {
            htlc: None,
            challenge: None,
            kind,
            from,
            nonce: 7,
            fee: 1234,
            to: [0u8; 33],
            amount: 555,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: vec![0x5Au8; keys::SIG_LEN],
        };
        if kind == TX_KIND_SEND {
            t.to = to;
        }
        if kind == TX_KIND_BATCH {
            t.amount = 0;
            t.ops = vec![
                BatchOp::Send { to, amount: 11 },
                BatchOp::Lock { amount: 22 },
                BatchOp::Unlock { amount: 33 },
            ];
        }
        t
    }

    fn gov_propose_tx(param_id: u8, new_value: u16) -> TxV03 {
        TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_GOV_PROPOSE,
            from: fixed_addr(0x60),
            nonce: 7,
            fee: 1234,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: Some(GovOp::Propose {
                param_id,
                new_value,
            }),
            first_pk: None,
            sig: vec![0x5Au8; keys::SIG_LEN],
        }
    }

    fn gov_vote_tx(proposal_id: [u8; 32], yes: bool) -> TxV03 {
        TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_GOV_VOTE,
            from: fixed_addr(0x61),
            nonce: 7,
            fee: 1234,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: Some(GovOp::Vote { proposal_id, yes }),
            first_pk: None,
            sig: vec![0x5Bu8; keys::SIG_LEN],
        }
    }

    /// Both GOV kinds: encode -> decode -> struct equality, exact payload
    /// sizes (PROPOSE appends 3B, VOTE appends 33B to the common fields:
    /// kind(1) + from(33) + nonce(1) + fee(2) = 37B base), and both vote
    /// directions survive the roundtrip.
    #[test]
    fn gov_op_codec_roundtrip() {
        for (tx, body_len) in [
            (gov_propose_tx(0, 1500), 40usize),
            (gov_propose_tx(2, 5000), 40usize),
            (gov_vote_tx([0xABu8; 32], true), 70usize),
            (gov_vote_tx([0xCDu8; 32], false), 70usize),
        ] {
            let face = encode_tx_v03(&tx).expect("encode gov tx");
            let dec = decode_tx_v03(&face).expect("decode gov tx");
            assert_eq!(dec, tx, "roundtrip must be exact for kind {}", tx.kind);
            assert_eq!(
                tx_body_bytes(&tx).expect("body").len(),
                body_len,
                "kind {} body length",
                tx.kind
            );
        }
    }

    /// GOLDEN BYTES: the four pre-existing kinds' tx_body_bytes captured on
    /// the PRE-CHANGE tree (commit 6169a0f). Adding the gov kinds and the
    /// `gov` field must not move a single existing byte — body hex and the
    /// full standalone wire face length are pinned verbatim.
    #[test]
    fn existing_tx_kinds_are_byte_identical() {
        let cases: [(&str, u8, &str, usize); 4] = [
            (
                "LOCK",
                TX_KIND_LOCK,
                "0001aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa07d209ab04",
                4670,
            ),
            (
                "UNLOCK",
                TX_KIND_UNLOCK,
                "0101aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa07d209ab04",
                4670,
            ),
            (
                "SEND",
                TX_KIND_SEND,
                "0201aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa07d2090101bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbab04",
                4704,
            ),
            (
                "BATCH",
                TX_KIND_BATCH,
                "0301aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa07d209030201bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb0b00160121",
                4708,
            ),
        ];
        for (name, kind, want_hex, want_face_len) in cases {
            let t = golden_sample(kind);
            let body = tx_body_bytes(&t).unwrap_or_else(|e| panic!("{name}: {e}"));
            let hex = hexs(&body);
            assert_eq!(hex, want_hex, "{name} body bytes moved");
            let face = encode_tx_v03(&t).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                face.len(),
                want_face_len,
                "{name} full wire face length moved"
            );
        }
    }

    /// Raw wire wrapper for decode-side fail-closed cases: body_len varint +
    /// body + witness_len varint + witness(pk_flag 0x00 + sig).
    fn wire_face(body: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.varint(body.len() as u64);
        w.bytes(body);
        w.varint((1 + keys::SIG_LEN) as u64);
        w.bytes(&[0x00]);
        w.bytes(&vec![0x11u8; keys::SIG_LEN]);
        w.out
    }

    /// A raw gov body: kind + from + nonce(7) + fee(1234) + payload.
    fn raw_gov_body(kind: u8, from_tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.push(kind);
        b.extend_from_slice(&fixed_addr(from_tag));
        b.push(7);
        b.extend_from_slice(&[0xD2, 0x09]);
        b.extend_from_slice(payload);
        b
    }

    /// Coherence, both directions, every refusal verbatim: missing variant /
    /// mismatched variant / payload on a non-GOV kind / stray recipient,
    /// ops, or amount on a GOV kind / truncated gov payload / trailing body
    /// bytes / a yes byte that was never written by the encoder.
    #[test]
    fn gov_payload_fail_closed() {
        // (a) PROPOSE kind, payload missing
        let mut t = gov_propose_tx(0, 1500);
        t.gov = None;
        assert_eq!(tx_body_bytes(&t).unwrap_err(), "gov payload mismatch");
        // (b) PROPOSE kind carrying the WRONG variant
        let mut t = gov_propose_tx(0, 1500);
        t.gov = Some(GovOp::Vote {
            proposal_id: [7u8; 32],
            yes: true,
        });
        assert_eq!(tx_body_bytes(&t).unwrap_err(), "gov payload mismatch");
        // (c) VOTE kind, payload missing
        let mut t = gov_vote_tx([7u8; 32], true);
        t.gov = None;
        assert_eq!(tx_body_bytes(&t).unwrap_err(), "gov payload mismatch");
        // (d) a payload on a non-GOV kind
        let mut t = golden_sample(TX_KIND_SEND);
        t.gov = Some(GovOp::Propose {
            param_id: 0,
            new_value: 1,
        });
        assert_eq!(tx_body_bytes(&t).unwrap_err(), "gov payload mismatch");
        // (e) GOV kind with stray recipient / ops / amount
        let mut t = gov_propose_tx(0, 1500);
        t.amount = 1;
        assert_eq!(
            tx_body_bytes(&t).unwrap_err(),
            "tx kind 4 must not carry recipient/ops/amount"
        );
        let mut t = gov_vote_tx([7u8; 32], true);
        t.to = fixed_addr(0x62);
        assert_eq!(
            tx_body_bytes(&t).unwrap_err(),
            "tx kind 5 must not carry recipient/ops/amount"
        );
        // (f) truncated gov payload: param_id present, new_value cut off
        let body = raw_gov_body(TX_KIND_GOV_PROPOSE, 0x60, &[0x00]);
        let err = decode_tx_v03(&wire_face(&body)).unwrap_err();
        assert!(
            err.contains("truncated gov new_value"),
            "typed truncation refusal: {err}"
        );
        // (g) trailing bytes inside the body after the gov payload
        let mut body = raw_gov_body(
            TX_KIND_GOV_PROPOSE,
            0x60,
            &[0x00, 0xDC, 0x05], // param_id 0, new_value 1500 LE
        );
        body.push(0x00);
        let err = decode_tx_v03(&wire_face(&body)).unwrap_err();
        assert!(
            err.contains("trailing bytes"),
            "typed trailing refusal: {err}"
        );
        // (h) yes byte 0x02 — never written by the encoder, refused not coerced
        let mut payload = vec![0xABu8; 32];
        payload.push(0x02);
        let body = raw_gov_body(TX_KIND_GOV_VOTE, 0x61, &payload);
        let err = decode_tx_v03(&wire_face(&body)).unwrap_err();
        assert_eq!(err, "gov vote yes byte must be 0x00 or 0x01, got 0x2");
    }

    /// The gov payload sits INSIDE the signed preimage (tx_sign_msg covers
    /// tx_body_bytes), so flipping one payload bit breaks the signature —
    /// proven with real ML-DSA-87 sign/verify, plus tx_id movement.
    #[test]
    fn gov_payload_is_signed() {
        let (sk, pk) = keys::keypair_from_seed(&[0x71u8; 32]);
        let mut t = gov_propose_tx(0, 2500);
        t.from = addr_bytes_of_pk(&pk);
        t.sig = Vec::new();
        let msg = tx_sign_msg(&t).expect("sign msg");
        t.sig = keys::sign(&sk, &msg).expect("sign");
        assert!(
            keys::verify(&pk, &msg, &t.sig),
            "payload signs and verifies"
        );
        // one unit of payload difference => different preimage, dead signature
        let mut t2 = t.clone();
        if let Some(GovOp::Propose { new_value, .. }) = &mut t2.gov {
            *new_value += 1;
        }
        let msg2 = tx_sign_msg(&t2).expect("sign msg 2");
        assert_ne!(msg, msg2, "payload bytes are inside the preimage");
        assert!(
            !keys::verify(&pk, &msg2, &t.sig),
            "the original signature must NOT verify over the mutated payload"
        );
        // tx_id is the body hash, so the id moves with the payload too
        assert_ne!(
            tx_id_v03(&t).expect("id"),
            tx_id_v03(&t2).expect("id 2"),
            "tx_id covers the gov payload"
        );
    }

    /// Fixture: two same-height headers with different prevs (so
    /// their §2.0 hashes differ) and one signer's vouches over each.
    fn challenge_header(height: u64, prev_byte: u8) -> HeaderV03 {
        HeaderV03 {
            height,
            prev: sha(&prev_byte.to_le_bytes()),
            ts: 1_700_000_000 + height,
            bits: 4,
            unit: UnitV03 {
                seed: [prev_byte; 32],
                nonce: 0,
                prompt_sha: [0u8; 32],
                toks: vec![0, 0, 0, 0],
                logits_digest: [0u8; 32],
                pow_digest: [0u8; 32],
            },
            miner: fixed_addr(0x71),
            tx_count: 0,
            tx_root: [0u8; 32],
            state_root: None,
            seals_count: 0,
            seals_root: [0u8; 32],
            vouches_count: 0,
            vouches_root: [0u8; 32],
            base_fee: 0,
            fee_burned: 0,
        }
    }

    fn signed_challenge_pair() -> (HeaderV03, VouchV03, HeaderV03, VouchV03) {
        let (sk, pk) = keys::keypair_from_seed(&[0xC1u8; 32]);
        let signer = addr_bytes_of_pk(&pk);
        let ha = challenge_header(77, 1);
        let hb = challenge_header(77, 2);
        let mut va = VouchV03 {
            signer,
            block_hash: header_hash_v03(&ha).expect("hash a"),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: Vec::new(),
        };
        sign_vouch(&sk, &pk, &mut va).expect("sign a");
        let mut vb = VouchV03 {
            signer,
            block_hash: header_hash_v03(&hb).expect("hash b"),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: Vec::new(),
        };
        sign_vouch(&sk, &pk, &mut vb).expect("sign b");
        (ha, va, hb, vb)
    }

    fn gov_challenge_tx() -> TxV03 {
        let (ha, va, hb, vb) = signed_challenge_pair();
        TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_GOV_CHALLENGE,
            from: fixed_addr(0x60),
            nonce: 7,
            fee: 1234,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: Some(GovOp::Challenge {
                header_a: ha,
                vouch_a: va,
                header_b: hb,
                vouch_b: vb,
            }),
            first_pk: None,
            sig: vec![0x5Cu8; keys::SIG_LEN],
        }
    }

    /// The challenge payload survives the wire exactly: four length-
    /// prefixed standalone faces (header_a, vouch_a, header_b, vouch_b),
    /// decoded back into an equal struct. Payload structure is pinned:
    /// base(37) + per segment (face + its length varint), vouch faces at
    /// the full VOUCH_MAX_BYTES.
    #[test]
    fn gov_challenge_codec_roundtrip() {
        let tx = gov_challenge_tx();
        let face = encode_tx_v03(&tx).expect("encode challenge");
        let dec = decode_tx_v03(&face).expect("decode challenge");
        assert_eq!(dec, tx, "challenge roundtrip must be exact");
        let (ha, va, hb, vb) = signed_challenge_pair();
        let hface_a = encode_header_v03(&ha).expect("header face a");
        let hface_b = encode_header_v03(&hb).expect("header face b");
        let vface_a = encode_vouch_v03(&va).expect("vouch face a");
        let vface_b = encode_vouch_v03(&vb).expect("vouch face b");
        assert_eq!(hface_a.len(), hface_b.len(), "same-shape headers");
        assert_eq!(vface_a.len(), 4756, "vouch faces at VOUCH_MAX_BYTES");
        let varint = |n: usize| -> usize {
            let mut n = n;
            let mut k = 1;
            while n >= 0x80 {
                n >>= 7;
                k += 1;
            }
            k
        };
        let expect = 37
            + (hface_a.len() + varint(hface_a.len()))
            + (vface_a.len() + varint(vface_a.len()))
            + (hface_b.len() + varint(hface_b.len()))
            + (vface_b.len() + varint(vface_b.len()));
        assert_eq!(
            tx_body_bytes(&tx).expect("body").len(),
            expect,
            "challenge payload structure pinned"
        );
    }

    /// Challenge-side coherence and truncation faces, all verbatim: missing
    /// / mismatched variant, payload on a non-GOV kind, stray recipient /
    /// ops / amount, a truncated last segment, and trailing body bytes.
    #[test]
    fn challenge_payload_fail_closed() {
        // (a) CHALLENGE kind, payload missing
        let mut t = gov_challenge_tx();
        t.gov = None;
        assert_eq!(tx_body_bytes(&t).unwrap_err(), "gov payload mismatch");
        // (b) CHALLENGE kind carrying the WRONG variant
        let mut t = gov_challenge_tx();
        t.gov = Some(GovOp::Propose {
            param_id: 0,
            new_value: 1,
        });
        assert_eq!(tx_body_bytes(&t).unwrap_err(), "gov payload mismatch");
        // (c) a Challenge payload on a non-GOV kind
        let mut t = golden_sample(TX_KIND_SEND);
        let (ha, va, hb, vb) = signed_challenge_pair();
        t.gov = Some(GovOp::Challenge {
            header_a: ha,
            vouch_a: va,
            header_b: hb,
            vouch_b: vb,
        });
        assert_eq!(tx_body_bytes(&t).unwrap_err(), "gov payload mismatch");
        // (d) CHALLENGE kind with a stray amount
        let mut t = gov_challenge_tx();
        t.amount = 1;
        assert_eq!(
            tx_body_bytes(&t).unwrap_err(),
            "tx kind 6 must not carry recipient/ops/amount"
        );
        // (e) truncated final segment: drop the last byte of vouch_b's face
        let (ha, va, hb, vb) = signed_challenge_pair();
        let mut body = Vec::new();
        body.push(TX_KIND_GOV_CHALLENGE);
        body.extend_from_slice(&fixed_addr(0x60));
        body.push(7); // nonce
        body.extend_from_slice(&[0xD2, 0x09]); // fee 1234
        for seg in [
            encode_header_v03(&ha).expect("h a"),
            encode_vouch_v03(&va).expect("v a"),
            encode_header_v03(&hb).expect("h b"),
        ] {
            body.extend_from_slice(&varint_bytes(seg.len() as u64));
            body.extend_from_slice(&seg);
        }
        let vface = encode_vouch_v03(&vb).expect("v b");
        body.extend_from_slice(&varint_bytes(vface.len() as u64));
        body.extend_from_slice(&vface[..vface.len() - 1]);
        let err = decode_tx_v03(&wire_face(&body)).unwrap_err();
        assert!(
            err.contains("gov challenge B"),
            "typed truncation refusal: {err}"
        );
        // (f) trailing bytes after the complete payload
        let mut body = tx_body_bytes(&gov_challenge_tx()).expect("body");
        body.push(0x00);
        let err = decode_tx_v03(&wire_face(&body)).unwrap_err();
        assert!(
            err.contains("trailing bytes"),
            "typed trailing refusal: {err}"
        );
    }
}

/// HTLC: the wire face of kinds 7/8/9 — exact-byte KATs (hand-
/// assembled expectations: body = kind varint + from 33B + nonce varint +
/// fee varint + payload per §2), round-trips, both-direction payload guards,
/// the lazy-field ruling-6 refusals, truncation/trailing fail-closed, and
/// the weight = body_len rule.
#[cfg(test)]
mod htlc_wire_tests {
    use super::*;

    fn addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = tag;
        a
    }

    fn h32(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    /// CREATE: from=addr(1), to=addr(2), nonce 1, fee 5, amount 1000,
    /// hash=h32(0xA1), timeout=1000.
    fn create_tx() -> TxV03 {
        TxV03 {
            kind: TX_KIND_HTLC_CREATE,
            from: addr(1),
            nonce: 1,
            fee: 5,
            to: addr(2),
            amount: 1000,
            ops: vec![],
            gov: None,
            htlc: Some(HtlcFields {
                hash: h32(0xA1),
                secret: [0; 32],
                timeout: 1000,
            }),
            challenge: None,
            first_pk: None,
            sig: vec![0u8; keys::SIG_LEN],
        }
    }

    /// CLAIM: from=addr(2) (the entry recipient), hash=h32(0xA1),
    /// secret=h32(0x53), zero lazy fields.
    fn claim_tx() -> TxV03 {
        TxV03 {
            kind: TX_KIND_HTLC_CLAIM,
            from: addr(2),
            nonce: 1,
            fee: 5,
            to: [0; 33],
            amount: 0,
            ops: vec![],
            gov: None,
            htlc: Some(HtlcFields {
                hash: h32(0xA1),
                secret: h32(0x53),
                timeout: 0,
            }),
            challenge: None,
            first_pk: None,
            sig: vec![0u8; keys::SIG_LEN],
        }
    }

    /// REFUND: from=addr(1) (the creator), hash only.
    fn refund_tx() -> TxV03 {
        TxV03 {
            kind: TX_KIND_HTLC_REFUND,
            from: addr(1),
            nonce: 1,
            fee: 5,
            to: [0; 33],
            amount: 0,
            ops: vec![],
            gov: None,
            htlc: Some(HtlcFields {
                hash: h32(0xA1),
                secret: [0; 32],
                timeout: 0,
            }),
            challenge: None,
            first_pk: None,
            sig: vec![0u8; keys::SIG_LEN],
        }
    }

    /// Hand-assembled body prefix shared by every kind: kind varint + from
    /// 33B + nonce varint + fee varint (values kept small enough for the
    /// assertion to document the shape, with varints via the shared helper).
    fn body_prefix(kind: u8, from: &[u8; 33], nonce: u64, fee: u64) -> Vec<u8> {
        let mut b = vec![kind];
        b.extend_from_slice(from);
        b.extend_from_slice(&varint_bytes(nonce));
        b.extend_from_slice(&varint_bytes(fee));
        b
    }

    /// Wrap canonical body bytes into the standalone wire face (body_len +
    /// body + witness: pk_flag 0x00 + SIG_LEN zero sig), the same assembly
    /// encode_tx_v03 produces for these builders.
    fn wire_of(body: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.varint(body.len() as u64);
        w.bytes(body);
        let mut ww = vec![0x00u8];
        ww.extend_from_slice(&vec![0u8; keys::SIG_LEN]);
        w.varint(ww.len() as u64);
        w.bytes(&ww);
        w.out
    }

    #[test]
    fn htlc_create_wire_is_send_segment_plus_hash_and_timeout() {
        let t = create_tx();
        let mut want = body_prefix(7, &t.from, 1, 5);
        want.extend_from_slice(&varint_bytes(1)); // out_count — send segment reused verbatim
        want.extend_from_slice(&t.to);
        want.extend_from_slice(&varint_bytes(t.amount));
        want.extend_from_slice(&h32(0xA1)); // hash
        want.extend_from_slice(&varint_bytes(1000)); // timeout
        assert_eq!(tx_body_bytes(&t).unwrap(), want);
    }

    #[test]
    fn htlc_claim_and_refund_wire_exact_payloads() {
        let c = claim_tx();
        let mut want = body_prefix(8, &c.from, 1, 5);
        want.extend_from_slice(&h32(0xA1));
        want.extend_from_slice(&h32(0x53)); // secret
        assert_eq!(tx_body_bytes(&c).unwrap(), want);

        let r = refund_tx();
        let mut want = body_prefix(9, &r.from, 1, 5);
        want.extend_from_slice(&h32(0xA1)); // hash only
        assert_eq!(tx_body_bytes(&r).unwrap(), want);
    }

    #[test]
    fn htlc_three_kinds_roundtrip_and_tx_id_is_body_hash() {
        for t in [create_tx(), claim_tx(), refund_tx()] {
            let wire = encode_tx_v03(&t).unwrap();
            let back = decode_tx_v03(&wire).unwrap();
            assert_eq!(back, t);
            assert_eq!(tx_id_v03(&t).unwrap(), tx_id_v03(&back).unwrap());
        }
    }

    #[test]
    fn htlc_truncated_payloads_fail_closed() {
        let bodies = [
            tx_body_bytes(&create_tx()).unwrap(),
            tx_body_bytes(&claim_tx()).unwrap(),
            tx_body_bytes(&refund_tx()).unwrap(),
        ];
        for b in bodies {
            for cut in 1..=8usize {
                let truncated = &b[..b.len() - cut];
                assert!(
                    decode_tx_v03(&wire_of(truncated)).is_err(),
                    "truncated by {cut} bytes must refuse"
                );
            }
        }
    }

    #[test]
    fn htlc_trailing_byte_after_payload_fails_closed() {
        let mut b = tx_body_bytes(&refund_tx()).unwrap();
        b.push(0xFF);
        assert!(decode_tx_v03(&wire_of(&b)).is_err());
    }

    #[test]
    fn htlc_create_encode_refuses_ops_and_missing_recipient() {
        let mut t = create_tx();
        t.ops = vec![BatchOp::Lock { amount: 1 }];
        assert!(tx_body_bytes(&t).is_err());
        let mut t = create_tx();
        t.to = [0; 33];
        assert!(tx_body_bytes(&t).is_err());
    }

    #[test]
    fn htlc_claim_refund_encode_refuse_lazy_common_fields() {
        // ruling 6: to/amount/ops are dead faces on CLAIM/REFUND
        for kind in [TX_KIND_HTLC_CLAIM, TX_KIND_HTLC_REFUND] {
            let fresh = || {
                if kind == TX_KIND_HTLC_CLAIM {
                    claim_tx()
                } else {
                    refund_tx()
                }
            };
            let mut t = fresh();
            t.to = addr(9);
            assert!(
                tx_body_bytes(&t).is_err(),
                "kind {kind}: nonzero to must refuse"
            );
            let mut t = fresh();
            t.amount = 7;
            assert!(
                tx_body_bytes(&t).is_err(),
                "kind {kind}: nonzero amount must refuse"
            );
            let mut t = fresh();
            t.ops = vec![BatchOp::Lock { amount: 1 }];
            assert!(tx_body_bytes(&t).is_err(), "kind {kind}: ops must refuse");
        }
    }

    #[test]
    fn htlc_payload_coherence_is_fail_closed_both_directions() {
        // 7/8/9 must carry htlc fields
        for kind in [TX_KIND_HTLC_CREATE, TX_KIND_HTLC_CLAIM, TX_KIND_HTLC_REFUND] {
            let mut t = create_tx();
            t.kind = kind;
            if kind != TX_KIND_HTLC_CREATE {
                t.to = [0; 33];
                t.amount = 0;
            }
            t.htlc = None;
            assert!(
                tx_body_bytes(&t).is_err(),
                "kind {kind} without payload must refuse"
            );
        }
        // 0-6 must NOT carry htlc fields (mirror guard)
        let mut t = create_tx();
        t.kind = TX_KIND_SEND;
        assert!(tx_body_bytes(&t).is_err());
        let mut t = create_tx();
        t.kind = TX_KIND_LOCK;
        t.to = [0; 33];
        assert!(tx_body_bytes(&t).is_err());
    }

    #[test]
    fn htlc_weight_is_body_len_no_op_surcharge() {
        for t in [create_tx(), claim_tx(), refund_tx()] {
            let body_len = tx_body_bytes(&t).unwrap().len() as u64;
            assert_eq!(tx_weight(&t).unwrap(), body_len);
        }
    }

    #[test]
    fn htlc_decode_refuses_kind_10_fail_closed() {
        // 10+ stays on the pre-existing unknown-kind fail-closed path
        let mut b = tx_body_bytes(&refund_tx()).unwrap();
        b[0] = 10;
        assert!(decode_tx_v03(&wire_of(&b)).is_err());
    }
}

#[cfg(test)]
mod service_vouch_wire_tests {
    //! Fired-world wire pins for the credit face (doc 39 §6): the segment
    //! codec takes the gate as a parameter (the shipped `None` keeps the
    //! at-gate dispatch unreachable until the pin — same seam the batch
    //! face shipped), so these run the at-gate path today.
    use super::*;
    use crate::keys;

    fn h32(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    /// A length-legal entry with a real signature (verification is the
    /// external suite's job; the codec only pins arithmetic).
    fn entry_with(extras: Vec<([u8; 32], [u8; 32])>) -> ServiceVouchV03 {
        let (_sk, pk) = keys::keypair_from_seed(&h32(11));
        let miner = [9u8; 33];
        let seed = h32(2);
        let toks = [0i64; 4];
        // the frozen preimage decodes these as 64-hex — real digests, not
        // placeholders
        let ld = hexs(&h32(2));
        let pd = hexs(&h32(3));
        let ps = hexs(&h32(4));
        let f = keys::VrSignFields {
            seed: &seed,
            nonce: 0,
            height: 1,
            miner: &miner,
            ok: true,
            toks: &toks,
            logits_digest_hex: &ld,
            pow_digest_hex: &pd,
            prompt_sha_hex: &ps,
            extra: &extras,
        };
        let sig = keys::vr_sig_sign(&_sk, &f).expect("signs");
        ServiceVouchV03 {
            pk,
            answer_digest: h32(4),
            extras,
            sig,
        }
    }

    #[test]
    fn service_segment_round_trips_and_fail_closes_below_gate() {
        let e = entry_with(vec![(h32(1), h32(2))]);
        let mut w = Writer::new();
        encode_service_segment_on(&mut w, std::slice::from_ref(&e), true).expect("at-gate encode");
        let mut r = Reader::new(&w.out);
        let out = decode_service_segment_on(&mut r, true).expect("at-gate decode");
        r.done().expect("no trailing bytes");
        assert_eq!(out, vec![e.clone()]);
        // below-gate: empty encodes to ZERO bytes; entries are a loud bug
        let mut w2 = Writer::new();
        encode_service_segment_on(&mut w2, &[], false).expect("empty below-gate");
        assert!(w2.out.is_empty());
        let mut w3 = Writer::new();
        assert!(encode_service_segment_on(&mut w3, &[e], false).is_err());
    }

    #[test]
    fn service_segment_refuses_over_cap_and_arithmetic_drift() {
        // count cap at encode: MAX+1 entries refuse
        let entries: Vec<ServiceVouchV03> = (0..=MAX_SERVICE_VOUCHES)
            .map(|_| entry_with(vec![]))
            .collect();
        let mut w = Writer::new();
        assert!(encode_service_segment_on(&mut w, &entries, true).is_err());
        // count cap at decode: a count byte over the cap refuses upfront
        let mut r = Reader::new(&[MAX_SERVICE_VOUCHES as u8 + 1]);
        assert!(decode_service_segment_on(&mut r, true).is_err());
        // arithmetic drift: a one-bit face-length flip inside the legal
        // range breaks the exact face arithmetic and refuses
        let e = entry_with(vec![(h32(1), h32(2))]);
        let mut w2 = Writer::new();
        encode_service_segment_on(&mut w2, &[e], true).expect("encode");
        w2.out[2] ^= 0x01; // [0]=count, [1..3]=varint face length (7316)
        let mut r2 = Reader::new(&w2.out);
        assert!(decode_service_segment_on(&mut r2, true).is_err());
    }

    #[test]
    fn vouches_root_below_gate_is_entries_only_and_the_leaf_composes() {
        let e = entry_with(vec![]);
        let body = BodyV03 {
            txs: vec![],
            seals: vec![],
            vouches: vec![],
            service_vouches: vec![e.clone()],
            seal_votes: vec![],
        };
        // below-gate (the shipped gate): the fold is entries-only, so a
        // service-bearing body roots exactly like an empty one
        assert_eq!(
            vouches_root_of_body(&body, 100).expect("root"),
            vouches_root_of_entries(&[]).expect("entries root")
        );
        // at-gate composition: the 0x03 leaf is a plain merkle member —
        // the branch itself runs at the pin (the shipped gate is None)
        let leaf = service_vouch_leaf_id(&e).expect("leaf");
        assert_ne!(merkle_root(&[leaf]), leaf, "leaf ids are pre-domain");
        assert_eq!(service_vouch_leaf_id(&e).expect("deterministic"), leaf);
    }
}

/// The seal-vote wire face: segment gating (byte-identity below the pin),
/// face arithmetic, challenge codec.
#[cfg(test)]
mod seal_vote_wire_tests {
    use super::*;

    fn signed_vote(tag: u8, height: u64) -> SealVoteV03 {
        let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
        seal_vote_sign(
            &sk,
            &pk,
            [tag; 32],
            tag as u64,
            height,
            [
                0x01u8, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40,
                0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40,
                0x40, 0x40, 0x40, 0x40, 0x40, 0x40,
            ],
            true,
            [1, 2, 3, 4],
            [tag; 32],
            [tag; 32],
            [tag; 32],
            vec![],
            1_000,
        )
        .unwrap()
    }

    #[test]
    fn seal_vote_face_length_is_arithmetic_pinned() {
        let v = signed_vote(1, 700);
        let face = seal_vote_face_bytes(&v).unwrap();
        assert_eq!(face.len(), SEAL_VOTE_WIRE_BYTES, "zero extras pin");
        let mut with_extra = v.clone();
        with_extra.extras.push(([0x11; 32], [0x22; 32]));
        let face2 = seal_vote_face_bytes(&with_extra).unwrap();
        assert_eq!(face2.len(), SEAL_VOTE_WIRE_BYTES + 64);
        // roundtrip through the fixed-shape reader
        let mut r = Reader::new(&face2);
        let back = decode_seal_vote_face(&mut r, face2.len()).unwrap();
        r.done().map_err(b2s).unwrap();
        assert_eq!(back, with_extra);
    }

    #[test]
    fn seal_votes_segment_is_byte_absent_below_the_pin() {
        let body_empty = BodyV03 {
            txs: vec![],
            seals: vec![],
            vouches: vec![],
            service_vouches: vec![],
            seal_votes: vec![],
        };
        // below the pin: the segment writes NOTHING — the same body bytes
        // an encode produced before the face existed
        let mut w = Writer::new();
        encode_service_segment_on(&mut w, &[], false).unwrap();
        let before = w.out.clone();
        let mut w2 = Writer::new();
        encode_service_segment_on(&mut w2, &[], false).unwrap();
        encode_seal_votes_segment_on(&mut w2, &body_empty.seal_votes, false, MAX_SEAL_VOTES)
            .unwrap();
        assert_eq!(before, w2.out, "below-pin encode is byte-identical");
        // a caller handing votes below the pin is a loud bug
        let mut w3 = Writer::new();
        let e = encode_seal_votes_segment_on(&mut w3, &[signed_vote(1, 700)], false, MAX_SEAL_VOTES)
            .unwrap_err();
        assert!(e.contains("fail-closed"));
        // decode below the pin reads nothing
        let mut r = Reader::new(&before);
        let votes = decode_seal_votes_segment_on(&mut r, false, MAX_SEAL_VOTES).unwrap();
        r.done().map_err(b2s).unwrap();
        assert!(votes.is_empty());
    }

    #[test]
    fn seal_votes_segment_roundtrips_at_the_pin_and_fails_closed_cross_era() {
        let votes = vec![signed_vote(1, 700), signed_vote(2, 700)];
        let mut w = Writer::new();
        encode_seal_votes_segment_on(&mut w, &votes, true, MAX_SEAL_VOTES).unwrap();
        let seg = w.out.clone();
        let mut r = Reader::new(&seg);
        let back = decode_seal_votes_segment_on(&mut r, true, MAX_SEAL_VOTES).unwrap();
        r.done().map_err(b2s).unwrap();
        assert_eq!(back, votes);
        // cross-era decode: an at-pin body handed to a below-pin decoder is
        // a trailing-bytes refusal (the fail-closed fork)
        let mut r2 = Reader::new(&seg);
        let empty = decode_seal_votes_segment_on(&mut r2, false, MAX_SEAL_VOTES).unwrap();
        assert!(empty.is_empty());
        assert!(
            r2.done().map_err(b2s).is_err(),
            "the at-pin bytes refuse below-pin decode"
        );
        // count over the cap refuses
        let many: Vec<SealVoteV03> = (0..=MAX_SEAL_VOTES)
            .map(|i| signed_vote(1 + (i as u8), 700))
            .collect();
        let mut w3 = Writer::new();
        assert!(encode_seal_votes_segment_on(&mut w3, &many, true, MAX_SEAL_VOTES).is_err());
    }

    #[test]
    fn seal_segment_cap_and_budget_step_with_the_draw_pin() {
        // shipped faces: the draw pin is armed at h6000 — cap 8 inside the
        // shipped 64 KiB strictly below it, cap 9 and the 96 KiB draw
        // budget at/after it
        assert_eq!(VERIFY_DRAW_HEIGHT, Some(6000));
        assert_eq!(max_seal_votes_from(None, 0), MAX_SEAL_VOTES);
        assert_eq!(max_seal_votes_from(None, u64::MAX), MAX_SEAL_VOTES);
        assert_eq!(
            seal_segment_budget_from(None, u64::MAX),
            SEAL_SEGMENT_BUDGET_BYTES
        );
        assert_eq!(max_seal_votes_at(5_999), MAX_SEAL_VOTES);
        assert_eq!(max_seal_votes_at(6_000), MAX_SEAL_VOTES_DRAW);
        assert_eq!(seal_segment_budget_at(5_999), SEAL_SEGMENT_BUDGET_BYTES);
        assert_eq!(
            seal_segment_budget_at(6_000),
            SEAL_SEGMENT_BUDGET_BYTES_DRAW
        );
        // Some(a) semantics mirror verify_committee_active_from: inclusive
        // boundary, the old face strictly below
        assert_eq!(max_seal_votes_from(Some(800), 799), MAX_SEAL_VOTES);
        assert_eq!(max_seal_votes_from(Some(800), 800), MAX_SEAL_VOTES_DRAW);
        assert_eq!(
            seal_segment_budget_from(Some(800), 799),
            SEAL_SEGMENT_BUDGET_BYTES
        );
        assert_eq!(
            seal_segment_budget_from(Some(800), 800),
            SEAL_SEGMENT_BUDGET_BYTES_DRAW
        );
        // the stepping face agrees with the draw gate for every input
        for h in [0u64, 799, 800, u64::MAX] {
            assert_eq!(
                max_seal_votes_from(Some(800), h) == MAX_SEAL_VOTES_DRAW,
                verify_draw_active_from(Some(800), h)
            );
            assert_eq!(
                seal_segment_budget_from(Some(800), h) == SEAL_SEGMENT_BUDGET_BYTES_DRAW,
                verify_draw_active_from(Some(800), h)
            );
        }
        // the derived arithmetic is pinned with literals: 8 x 7,696 = 61,568
        // <= 65,536 below the pin; min(9, 98304/7696) = 9 with 9 x 7,696 =
        // 69,264 <= 98,304 at/after it
        assert_eq!(SEAL_SEGMENT_BUDGET_BYTES, 65_536);
        assert_eq!(SEAL_SEGMENT_BUDGET_BYTES_DRAW, 98_304);
        assert_eq!(SEAL_VOTE_MAX_ENTRY_BYTES + 2, 7_696);
        assert_eq!(MAX_SEAL_VOTES * (SEAL_VOTE_MAX_ENTRY_BYTES + 2), 61_568);
        assert_eq!(MAX_SEAL_VOTES_DRAW, 9);
        assert_eq!(
            MAX_SEAL_VOTES_DRAW * (SEAL_VOTE_MAX_ENTRY_BYTES + 2),
            69_264
        );
    }

    #[test]
    fn seal_votes_nine_fit_the_draw_budget_and_the_tenth_refuses() {
        // post-pin cap semantics exercised through the seams WITHOUT
        // touching the shipped pin: 9 votes encode, stay inside 96 KiB,
        // and decode back byte-judgment-for-byte-judgment
        let votes: Vec<SealVoteV03> = (0..MAX_SEAL_VOTES_DRAW)
            .map(|i| signed_vote(1 + (i as u8), 700))
            .collect();
        assert_eq!(votes.len(), 9);
        let mut w = Writer::new();
        encode_seal_votes_segment_on(&mut w, &votes, true, MAX_SEAL_VOTES_DRAW).unwrap();
        let seg = w.out.clone();
        assert!(
            seg.len() <= SEAL_SEGMENT_BUDGET_BYTES_DRAW,
            "the stepped segment must fit the 96 KiB envelope"
        );
        let mut r = Reader::new(&seg);
        let back = decode_seal_votes_segment_on(&mut r, true, MAX_SEAL_VOTES_DRAW).unwrap();
        r.done().map_err(b2s).unwrap();
        assert_eq!(back, votes, "deterministic round-trip at the stepped cap");
        // the 10th entry refuses at the stepped cap, on both faces
        let mut ten = votes.clone();
        ten.push(signed_vote(99, 700));
        let mut w2 = Writer::new();
        let e = encode_seal_votes_segment_on(&mut w2, &ten, true, MAX_SEAL_VOTES_DRAW)
            .unwrap_err();
        assert!(e.contains("MAX_SEAL_VOTES"), "encode face: {e}");
        // the same 9-vote segment refuses under the pre-draw cap on both
        // faces: the cap raise is invisible until the pin arms (no
        // silent cross-era gap)
        let mut w3 = Writer::new();
        assert!(encode_seal_votes_segment_on(&mut w3, &votes, true, MAX_SEAL_VOTES).is_err());
        let mut r3 = Reader::new(&seg);
        assert!(decode_seal_votes_segment_on(&mut r3, true, MAX_SEAL_VOTES).is_err());
    }

    #[test]
    fn seal_vote_leaf_id_is_0x04_domain_split() {
        let v = signed_vote(3, 700);
        let face = seal_vote_face_bytes(&v).unwrap();
        let leaf = seal_vote_leaf_id(&v).unwrap();
        let mut h = Sha256::new();
        h.update([0x04]);
        h.update(&face);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(leaf, expected);
        // and it differs from every sibling domain over the same face
        let mut s = Sha256::new();
        s.update([0x03]);
        s.update(&face);
        let sibling: [u8; 32] = s.finalize().into();
        assert_ne!(leaf, sibling);
    }

    #[test]
    fn challenge_tx_roundtrips_and_refuses_garbage() {
        let a = signed_vote(1, 690);
        // the conflicting face: a REAL rejection by the same key over the
        // same request (ok flips; the rejection slots zero through the
        // shared builder)
        let (sk, pk) = keys::keypair_from_seed(&[1; 32]);
        let b = seal_vote_sign(
            &sk,
            &pk,
            a.seed,
            a.nonce,
            a.height,
            a.miner,
            false,
            [0, 0, 0, 0],
            [0; 32],
            [0; 32],
            [0; 32],
            vec![],
            2_000,
        )
        .unwrap();
        let tx = TxV03 {
            htlc: None,
            challenge: Some(ChallengeFields {
                verdict_a: a.clone(),
                verdict_b: b.clone(),
                witnesses: vec![signed_vote(2, 690), signed_vote(3, 690)],
            }),
            kind: TX_KIND_CHALLENGE,
            from: [
                0x01, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A,
                0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A, 0x2A,
                0x2A, 0x2A, 0x2A, 0x2A, 0x2A,
            ],
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: vec![0xAA; keys::SIG_LEN],
        };
        let body = tx_body_bytes(&tx).unwrap();
        let back = decode_tx_v03(&encode_tx_v03(&tx).unwrap()).unwrap();
        assert_eq!(back.challenge.as_ref().unwrap().witnesses.len(), 2);
        assert_eq!(back.challenge.as_ref().unwrap().verdict_a, a);
        assert_eq!(back.challenge.as_ref().unwrap().verdict_b, b);
        assert_eq!(back.challenge.as_ref().unwrap().witnesses.len(), 2);
        // the wire golden discipline: the tx_id is the body hash either way
        assert_eq!(tx_id_v03(&tx).unwrap(), sha(&body));
        // the cap derivation's live half: the WORST challenge shape (8
        // witnesses at max extras) still fits the standalone wire cap
        let worst_witnesses: Vec<SealVoteV03> = (0..MAX_SEAL_CHALLENGE_WITNESSES)
            .map(|i| {
                let mut v = signed_vote(2 + (i as u8), 690);
                v.extras = vec![([0x11; 32], [0x22; 32]); SERVICE_VOUCH_MAX_EXTRAS];
                v
            })
            .collect();
        let mut worst_a = signed_vote(1, 690);
        worst_a.extras = vec![([0x11; 32], [0x22; 32]); SERVICE_VOUCH_MAX_EXTRAS];
        let mut worst_b = worst_a.clone();
        worst_b.ok = false;
        let (sk, pk) = keys::keypair_from_seed(&[1; 32]);
        let worst_b = seal_vote_sign(
            &sk,
            &pk,
            worst_a.seed,
            worst_a.nonce,
            worst_a.height,
            worst_a.miner,
            false,
            [0, 0, 0, 0],
            [0; 32],
            [0; 32],
            [0; 32],
            vec![([0x11; 32], [0x22; 32]); SERVICE_VOUCH_MAX_EXTRAS],
            2_000,
        )
        .unwrap();
        let worst = TxV03 {
            htlc: None,
            challenge: Some(ChallengeFields {
                verdict_a: worst_a,
                verdict_b: worst_b,
                witnesses: worst_witnesses,
            }),
            kind: TX_KIND_CHALLENGE,
            from: [0x01u8; 33],
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: vec![0xAA; keys::SIG_LEN],
        };
        let wire = encode_tx_v03(&worst).unwrap();
        assert!(
            wire.len() <= TX_MAX_BYTES,
            "the worst canonical challenge {}B must fit TX_MAX_BYTES={}",
            wire.len(),
            TX_MAX_BYTES
        );
    }

    #[test]
    fn challenge_body_refuses_lazy_common_fields_and_count_violations() {
        let v = signed_vote(1, 690);
        let base = ChallengeFields {
            verdict_a: v.clone(),
            verdict_b: v.clone(),
            witnesses: vec![signed_vote(2, 690), signed_vote(3, 690)],
        };
        let zero33 = [
            0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0,
        ];
        let with_to = TxV03 {
            htlc: None,
            challenge: Some(base.clone()),
            kind: TX_KIND_CHALLENGE,
            from: zero33,
            nonce: 0,
            fee: 0,
            to: [0x01; 33],
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: Vec::new(),
        };
        assert!(tx_body_bytes(&with_to)
            .unwrap_err()
            .contains("must not carry recipient/ops/amount"));
        let with_amount = TxV03 {
            amount: 1,
            ..with_to.clone()
        };
        assert!(tx_body_bytes(&with_amount).is_err());
        let with_ops = TxV03 {
            ops: vec![BatchOp::Lock { amount: 1 }],
            ..with_to.clone()
        };
        assert!(tx_body_bytes(&with_ops).is_err());
        // no payload at all
        let bare = TxV03 {
            challenge: None,
            to: [0u8; 33],
            ..with_to.clone()
        };
        assert!(tx_body_bytes(&bare)
            .unwrap_err()
            .contains("challenge payload mismatch"));
        // a challenge payload on another kind
        let misplaced = TxV03 {
            kind: TX_KIND_SEND,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            ..with_to
        };
        assert!(tx_body_bytes(&misplaced)
            .unwrap_err()
            .contains("challenge payload mismatch"));
        // witness count violations on the encode face
        let zero_witnesses = ChallengeFields {
            witnesses: vec![],
            ..base.clone()
        };
        let z = TxV03 {
            htlc: None,
            challenge: Some(zero_witnesses),
            kind: TX_KIND_CHALLENGE,
            from: zero33,
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: Vec::new(),
        };
        assert!(tx_body_bytes(&z).unwrap_err().contains("witnesses"));
        let many: Vec<SealVoteV03> = (0..=MAX_SEAL_CHALLENGE_WITNESSES)
            .map(|i| signed_vote(2 + (i as u8), 690))
            .collect();
        let over = ChallengeFields {
            witnesses: many,
            ..base
        };
        let o = TxV03 {
            challenge: Some(over),
            ..z
        };
        assert!(tx_body_bytes(&o).unwrap_err().contains("witnesses"));
    }
}

/// The expanded-adjudication seat ceiling (doc 61 §8.1#1 N_MAX) — the same
/// 9-seat cap the standing draw formula pins; the expansion formula
/// ([`expanded_adjudication_size`]) can never exceed it (9 adjudicator
/// votes ride the 96KiB seal segment — the wire budget itself is the
/// phase-2 line's face, not this unit's).
pub const VERIFY_COMMITTEE_N_MAX: usize = 9;

/// DISPUTE-MINORITY penalty ladder (doc 61 face 6 step 4 / §8.1#4): the
/// first conviction seizes HALF the total-holdings face value and records
/// one strike; reaching the SECOND conviction (a prior strike on the
/// books) seizes the FULL holdings and inserts the blacklist leaf. The
/// equivocation challenge channel escalates straight to the FULL face
/// (ironclad evidence — two signed contradictory faces).
pub const DISPUTE_MINORITY_FIRST_BPS: u16 = 5_000;
/// The terminal bps face shared by the two channels (graded repeat
/// offender / equivocation): 100% of the total-holdings base.
pub const DISPUTE_MINORITY_FULL_BPS: u16 = 10_000;

/// The expanded-adjudication committee size (doc 61 face 6 step 2):
/// `min(N_MAX, 2 x N(h) + 2 x disputes)` — integer-only (saturating
/// intermediate, deterministic; the min caps any saturation at the seat
/// ceiling). Consumed ONLY when the dispute detector answers a non-empty
/// list: a dispute-free block never expands (the standing draw formula
/// [`committee_size_for`] owns such a block wholesale).
pub fn expanded_adjudication_size(n_h: usize, dispute_count: usize) -> usize {
    n_h.saturating_mul(2)
        .saturating_add(dispute_count.saturating_mul(2))
        .min(VERIFY_COMMITTEE_N_MAX)
}

/// The carry-free ladder component (doc 61 face 1):
/// `BASE x 2^min(floor(eligible_prev / STEP), STEP_MAX)` — pure u128
/// integer arithmetic (shift by a hard-capped step count, floor division
/// for the band index; no floats anywhere). This is the per-height formula
/// component ONLY: the effective floor is its running maximum, composed by
/// [`MinLockCarry::step`] during replay (the only-up ratchet).
pub fn min_lock_ladder_from_eligible(eligible_prev: usize) -> u128 {
    let steps_u128 =
        (eligible_prev as u128) / (MIN_LOCK_STEP as u128); // floor band index
    let steps = steps_u128.min(MIN_LOCK_STEP_MAX as u128); // hard cap 5
    let mut v = VERIFIER_MIN_LOCK_BASE;
    for _ in 0..steps {
        // unreachable in practice: 16e9 << 5 = 512e9 sits far below u128;
        // a None here would mean the cap above was bypassed — fail loudly
        // rather than silently saturate (deterministic: same input, same
        // face on every machine)
        v = v
            .checked_mul(2)
            .expect("ladder cap MIN_LOCK_STEP_MAX keeps the doubling inside u128");
    }
    v
}

/// Committee size for the drawn verifier slate (doc 61 face 2 / §8.1#1):
/// `min(N_MAX=9, max(3, ceil_div(eligible, 4)))` — integer-only ceiling
/// (saturating add keeps the `+3` overflow-safe on absurd counts), floor 3
/// (a 3-seat committee pairs with quorum 2: one dropped leg no longer
/// stalls the chain), ceiling 9 (quorum 6 tolerates three dead legs).
pub fn committee_size_for(eligible: usize) -> usize {
    let quarter_ceil = eligible.saturating_add(3) / 4;
    quarter_ceil.max(3).min(9)
}

/// Quorum floor for an n-seat committee (doc 61 face 3):
/// `max(2, ceil_div(2n, 3))` — integer-only ceiling (saturating ops), the
/// same `ceil_div(2N, 3)` shape the doc's formula pins (2 seats need 2,
/// 5 need 4, 9 need 6). The block-validity gate keeps its exact
/// transition semantics; only the threshold becomes this function of n.
pub fn quorum_for(n: usize) -> usize {
    let two_thirds_ceil = n.saturating_mul(2).saturating_add(2) / 3;
    two_thirds_ceil.max(2)
}

// ---------------------------------------------------------------------------
// Phase-2 payout, miss-ladder and graded-penalty pure faces (doc 61 faces
// 4/5/6) — the ONE implementations the settlement/transition consumes and
// the auditor mirrors (one formula per face, never a second copy). All
// integer-only, height-free, dormant until their phase pins arm.
// ---------------------------------------------------------------------------

/// Phase-2 payout weight unit (doc 61 face 4): one weight unit per
/// [`VERIFIER_MIN_LOCK_BASE`] locked (16 tVIDI — the ladder baseline, the
/// same entry ticket the admission floor starts from).
pub const VERIFY_PAYOUT_UNIT: u128 = VERIFIER_MIN_LOCK_BASE;
/// Phase-2 weight cap W_CAP (doc 61 face 4): a farm of unit addresses
/// weighs 1 each; a whale caps here — farm dilution and whale capture both
/// priced out.
pub const VERIFY_PAYOUT_WEIGHT_CAP: u64 = 16;
/// One payout weight (doc 61 face 4): `min(locked_i / UNIT, W_CAP)`. The
/// division runs in u128 (any u64 input fits: `u64::MAX / 16e9` is far
/// under the cap); the quotient is exact as u64 by that bound.
pub fn verify_payout_weight(locked_i: u64) -> u64 {
    let units = (locked_i as u128) / VERIFY_PAYOUT_UNIT;
    u64::min(units as u64, VERIFY_PAYOUT_WEIGHT_CAP)
}

/// Phase-2 weighted settle (doc 61 face 4 + §8.2#6): `weights` maps each
/// PAID signer to `w_i` (the caller omits non-signers — a present row IS a
/// signed vote). share_i = budget x w_i / total_w, floor per entry, summed
/// in u128; the remainder BURNS and `paid + burned == budget` exactly (the
/// caller books both sides). Deterministic in the BTreeMap's address order.
/// A zero total weight (every settled signer's locked row emptied between
/// compose and settle) pays nothing and burns the whole budget — fail-closed
/// conservation, no division by zero.
pub fn verify_weighted_payout(
    budget: u64,
    weights: &std::collections::BTreeMap<[u8; 33], u64>,
) -> (std::collections::BTreeMap<[u8; 33], u64>, u64) {
    let total: u128 = weights.values().map(|&w| w as u128).sum();
    let mut paid: std::collections::BTreeMap<[u8; 33], u64> = std::collections::BTreeMap::new();
    if total == 0 {
        return (paid, budget);
    }
    let mut paid_sum: u128 = 0;
    for (addr, &w) in weights {
        let share = ((budget as u128) * (w as u128) / total) as u64;
        if share > 0 {
            paid.insert(*addr, share);
            paid_sum += share as u128;
        }
    }
    (paid, budget - paid_sum as u64)
}

/// Phase-2 miss trigger count (doc 61 face 5, §8.1#3): three windowed
/// misses arm the suspension.
pub const MISS_TRIGGER_COUNT: usize = 3;
/// Phase-2 first-suspension length (doc 61 §8.1#3: suspend 64 blocks to
/// start).
pub const MISS_SUSPEND_BASE: u64 = 64;
/// Phase-2 suspension cap (doc 61 §8.1#3: capped at 4096 blocks).
pub const MISS_SUSPEND_CAP: u64 = 4096;
/// Phase-2 flat miss fine (doc 61 §8.1#3: fixed 1-tVIDI burn, never
/// escalates).
pub const MISS_FINE_ATOMS: u64 = 1_000_000_000;
/// Maps the lifetime suspension-trigger count to the suspension duration,
/// doubling per lifetime trigger, capped at 4096 blocks. `c` is the
/// POST-increment value of the committed `trigger_count` state leaf (the
/// A-case fifth leaf, owner decision 2026-12-20) at the trigger's single
/// write point, so the table is D(1)=64, D(2)=128, D(3)=256, D(4)=512,
/// D(5)=1024, D(6)=2048 and D(c)=4096 (the [`MISS_SUSPEND_CAP`]) from the
/// seventh trigger on. ONE implementation: the node's miss writer and the
/// auditor's replay mirror both call this face. Integer-only (u64 shift
/// with a bounded shift), no floats.
pub fn suspension_duration_for_triggers(c: u64) -> u64 {
    debug_assert!(c >= 1, "lifetime trigger count is post-increment and >= 1");
    64u64 << u64::min(c.saturating_sub(1), 6)
}
/// The miss fine actually collectable from the offender's BALANCE
/// (balance-only base — the B4-17 ruling, 2026-12-20: the flat fine
/// debits the BALANCE ONLY; locked stake and unlocking entries are
/// untouched, because an absence is the mildest tier of doc 61 face 5 —
/// lose income, then time, then this fixed fine — and the destructive
/// tiers live on face 6). The value is the flat [`MISS_FINE_ATOMS`] when
/// the balance covers it, the whole balance when it does not, zero on an
/// empty balance — the suspension applies regardless either way. ONE
/// implementation: the node's miss writer and the auditor's replay
/// mirror both debit through this face.
pub fn verify_miss_fine_atoms(balance: u64) -> u64 {
    u64::min(MISS_FINE_ATOMS, balance)
}

/// The graded bps pick (doc 61 face 6 step 4, §8.1#4): the PRIOR strike
/// count decides — a first offense pays [`DISPUTE_MINORITY_FIRST_BPS`]
/// (half, the tuition face); a signer already struck pays
/// [`DISPUTE_MINORITY_FULL_BPS`]. The same pick
/// [`crate::state_v03::apply_dispute_minority_penalty`] executes and the
/// auditor mirrors — one ladder, one implementation.
pub fn dispute_penalty_bps(prior_strikes: u8) -> u16 {
    if prior_strikes >= 1 {
        DISPUTE_MINORITY_FULL_BPS
    } else {
        DISPUTE_MINORITY_FIRST_BPS
    }
}
/// Whether THIS conviction (minority verdict or equivocation) blacklists
/// the signer: a repeat offense (prior strikes >= 1, so this one makes >= 2)
/// is the §8.1#4 "strike >= 2 -> full + blacklist" face. First offenses
/// keep the tuition path open (half the stake survives).
pub fn dispute_repeats_offense(prior_strikes: u8) -> bool {
    prior_strikes >= 1
}

#[cfg(test)]
mod min_lock_ladder_tests {
    use super::*;
    use crate::state_v03::StateV03;

    /// A valid address face (ver 0x01 + a distinct 32B identity per index),
    /// no keygen needed. `flavor` keeps address families disjoint so a
    /// fixture can hold several groups side by side.
    fn addr(idx: usize, flavor: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = flavor;
        let le = (idx as u32).to_le_bytes();
        a[2] = le[0];
        a[3] = le[1];
        a[4] = le[2];
        a
    }

    /// A parent state with `at_floor` addresses locked exactly at `floor`
    /// (eligible under that threshold) and `dust` addresses locked at 1G
    /// (never eligible at a 10G+ threshold).
    fn parent(floor: u64, at_floor: usize, dust: usize) -> StateV03 {
        let mut st = StateV03::default();
        for i in 0..at_floor {
            st.locked.insert(addr(i, 1), floor);
        }
        for i in 0..dust {
            st.locked.insert(addr(i, 2), 1_000_000_000);
        }
        st
    }

    /// The ladder faces at the step boundaries, all judged at the pin
    /// height itself (parent table at the pre-pin static floor): 49
    /// eligible stays at BASE (shift 0), 50 doubles (shift 1), 250 hits
    /// STEP_MAX exactly (shift 5 = 512G), 500 clamps at the same cap
    /// (floor(500/50)=10 clamps to 5), and 1G dust never counts anywhere.
    #[test]
    fn ladder_faces_base_at_49_double_at_50_cap_at_step_max() {
        const PIN: u64 = 1_000;
        let st49 = parent(VERIFIER_MIN_LOCK, 49, 5);
        assert_eq!(
            min_lock_at_from(Some(PIN), &st49, PIN),
            16_000_000_000,
            "49 eligible = shift 0 = BASE"
        );
        let st50 = parent(VERIFIER_MIN_LOCK, 50, 5);
        assert_eq!(
            min_lock_at_from(Some(PIN), &st50, PIN),
            32_000_000_000,
            "50 eligible = shift 1 = 2x BASE"
        );
        let st250 = parent(VERIFIER_MIN_LOCK, 250, 0);
        assert_eq!(
            min_lock_at_from(Some(PIN), &st250, PIN),
            512_000_000_000,
            "250 eligible = shift 5 = STEP_MAX = 32x BASE"
        );
        let st500 = parent(VERIFIER_MIN_LOCK, 500, 0);
        assert_eq!(
            min_lock_at_from(Some(PIN), &st500, PIN),
            512_000_000_000,
            "500 eligible clamps: floor(500/50)=10 > STEP_MAX"
        );
    }

    /// The only-up ratchet in the reference face: at the pin 60 eligible at
    /// the legacy floor double it to 32G; one block later NOTHING is locked
    /// at the new 32G threshold (the eligible set at the previous floor is
    /// empty), the ladder alone would say 16G — the ratchet holds 32G.
    #[test]
    fn reference_ratchet_never_decreases_when_eligibility_drops() {
        const PIN: u64 = 1_000;
        let st = parent(VERIFIER_MIN_LOCK, 60, 0);
        assert_eq!(min_lock_at_from(Some(PIN), &st, PIN), 32_000_000_000);
        assert_eq!(
            min_lock_at_from(Some(PIN), &st, PIN + 1),
            32_000_000_000,
            "shift-0 ladder (16G) loses to the ratchet floor (32G)"
        );
        assert_eq!(
            min_lock_at_from(Some(PIN), &st, PIN + 2),
            32_000_000_000,
            "the hold persists at every later height"
        );
    }

    /// The same ratchet in the sequential carry face, stepped against
    /// ACTUALLY shrinking parent states (the history the reference walk
    /// cannot see from one snapshot): 60 eligible at the pin double to
    /// 32G, the table then collapses to 10 and the carry refuses to fall.
    #[test]
    fn carry_ratchet_never_decreases_when_eligible_set_shrinks() {
        const PIN: u64 = 100;
        let mut carry = MinLockCarry {
            value: VERIFIER_MIN_LOCK as u128,
        };
        let rich = parent(VERIFIER_MIN_LOCK, 60, 0);
        // Pre-pin steps keep the static face untouched (the pin is set
        // but the height is below it: dormant-equivalent).
        carry.step_from(Some(PIN), None, &rich, PIN - 1);
        assert_eq!(carry.value, VERIFIER_MIN_LOCK as u128);
        // Pin block: 60 eligible at the static floor -> shift 1 -> 32G.
        carry.step_from(Some(PIN), None, &rich, PIN);
        assert_eq!(carry.value, 32_000_000_000);
        // Eligible set collapses to 10: ladder says 16G, ratchet holds 32G.
        let thin = parent(VERIFIER_MIN_LOCK, 10, 0);
        carry.step_from(Some(PIN), None, &thin, PIN + 1);
        assert_eq!(carry.value, 32_000_000_000);
        carry.step_from(Some(PIN), None, &thin, PIN + 2);
        assert_eq!(carry.value, 32_000_000_000);
    }

    /// The shipped carry face: below the ladder pin every step resets the
    /// carry to the static floor — no ratchet below the pin (wholesale
    /// per block) — and the pin block itself starts the ratchet over the
    /// AGE-GATED eligible set (doc-94: one eligible definition
    /// everywhere): rows whose establishment is on file count, rows
    /// without one fail closed to the floor.
    #[test]
    fn carry_below_the_ladder_pin_holds_the_static_floor() {
        let mut st = parent(VERIFIER_MIN_LOCK, 60, 0);
        // the armed step counts the AGE-GATED set: the rows establish at
        // h0, so the pin block's read point (h-1) sees senior locks
        for i in 0..60 {
            st.locked_since.insert(addr(i, 1), 0);
        }
        let mut carry = MinLockCarry { value: 123 };
        carry.step(&st, 0);
        assert_eq!(carry.value, VERIFIER_MIN_LOCK as u128);
        carry.step(&st, 5_999);
        assert_eq!(carry.value, VERIFIER_MIN_LOCK as u128);
        // the shipped pin block starts the ratchet: 60 aged eligible at
        // the previous floor -> shift 1 -> 32G
        carry.step(&st, 6_000);
        assert_eq!(carry.value, 32_000_000_000);
        // fail-closed contrast: the same table WITHOUT establishment rows
        // counts nobody under the armed age gate — the shift-0 walked
        // floor is the ladder BASE, not the static reset floor
        let bare = parent(VERIFIER_MIN_LOCK, 60, 0);
        let mut c2 = MinLockCarry { value: 123 };
        c2.step(&bare, 6_000);
        assert_eq!(c2.value, VERIFIER_MIN_LOCK_BASE);
        // the injected seam keeps its own straddle rows (draw None: the
        // pure threshold face, the gate is off on that seam)
        carry.step_from(Some(1_000), None, &st, 1_000);
        assert_eq!(carry.value, 32_000_000_000);
    }

    /// Below the shipped ladder pin the static 10G face holds no matter
    /// how fat the parent table is; from the pin on the shipped walk
    /// rides the ladder (500 eligible at the floor -> shift 5 -> 512G,
    /// ratchet-held to the tip); the injected seam straddles the same
    /// way around its own pin.
    #[test]
    fn min_lock_at_straddles_the_ladder_pin() {
        let st = parent(VERIFIER_MIN_LOCK, 500, 0);
        assert_eq!(min_lock_at(&st, 0), VERIFIER_MIN_LOCK as u128);
        assert_eq!(
            min_lock_at(&st, 5_999),
            VERIFIER_MIN_LOCK as u128,
            "one below the shipped pin is still pre-pin"
        );
        assert_eq!(
            min_lock_at_from(Some(1_000), &st, 999),
            VERIFIER_MIN_LOCK as u128,
            "one below the injected pin is still pre-pin"
        );
        assert_eq!(
            min_lock_at_from(Some(1_000), &st, 0),
            VERIFIER_MIN_LOCK as u128
        );
        // at/after the shipped pin: the first pin block reads the parent
        // table at the previous floor (500 eligible -> shift 5, capped)
        // and the only-up ratchet holds 512G against the emptied set
        assert_eq!(min_lock_at(&st, 6_000), 512_000_000_000);
        assert_eq!(min_lock_at(&st, 999_999), 512_000_000_000);
        assert_eq!(min_lock_at_from(Some(1_000), &st, 1_000), 512_000_000_000);
        assert_eq!(
            min_lock_at_from(Some(1_000), &st, 999_999),
            512_000_000_000
        );
    }

    /// The pin-boundary block judges the PARENT table at the PREVIOUS
    /// (pre-pin) threshold — never at BASE, never at its own result: 100
    /// addresses at the legacy 10G shift twice, while the 40 addresses at
    /// 16G must NOT be double-counted nor shift on their own (judging at
    /// BASE would count only 40 = shift 0 = 16G).
    #[test]
    fn pin_boundary_reads_the_parent_table_at_the_previous_threshold() {
        const PIN: u64 = 1_000;
        let mut st = StateV03::default();
        for i in 0..100 {
            st.locked.insert(addr(i, 1), VERIFIER_MIN_LOCK);
        }
        for i in 0..40 {
            st.locked.insert(addr(i, 2), 16_000_000_000);
        }
        assert_eq!(
            min_lock_at_from(Some(PIN), &st, PIN),
            64_000_000_000,
            "140 eligible at the pre-pin floor 10G (both groups clear it) = shift 2 = 4x BASE"
        );
    }

    /// Below the dispute pin (the explicit `None` face) the eligible set
    /// is the pure locked-threshold count: status leaves filled with
    /// suspensions/blacklist entries do not exist semantically yet and
    /// exclude nobody; the shipped dispute pin is ARMED, so its wrapper at
    /// the tip posture applies them wholesale.
    #[test]
    fn eligible_set_pure_threshold_below_the_pin_status_leaves_at_it() {
        let mut st = StateV03::default();
        st.locked.insert(addr(0, 1), 20_000_000_000);
        st.locked.insert(addr(1, 1), 10_000_000_000);
        st.locked.insert(addr(2, 1), 9_999_999_999);
        st.suspended_until.insert(addr(0, 1), u64::MAX);
        st.blacklist.insert(addr(1, 1));
        assert_eq!(
            eligible_count_at_lock_from(None, &st, 10_000_000_000, 5_000, false, None),
            2,
            "the two 10G+ addresses count; the 9999999999-atom address does not"
        );
        // the shipped dispute pin is armed: at the tip posture the
        // populated status leaves apply — the u64::MAX suspension lifts
        // exactly at h (value > h is the window) and the blacklist
        // excludes, so only the 20G address counts
        assert_eq!(
            eligible_count_at_lock(&st, 10_000_000_000, u64::MAX, false, None),
            1,
            "the armed dispute wrapper applies the status leaves at the tip"
        );
        // Threshold faces: >= is inclusive at the boundary, and a u128
        // threshold above the u64 value range excludes everyone.
        assert_eq!(eligible_count_at_lock(&st, 9_999_999_999, 0, false, None), 3);
        assert_eq!(
            eligible_count_at_lock(&st, u64::MAX as u128 + 1, 0, false, None),
            0,
            "no u64 locked amount can pass a u64::MAX+1 threshold"
        );
    }

    /// At/after the dispute pin the status leaves join the predicate: a
    /// suspension whose `until` is strictly above `h` excludes (an entry
    /// at or below `h` has served out), a blacklist entry excludes, a
    /// clean address counts.
    #[test]
    fn eligible_set_after_the_dispute_pin_excludes_suspended_and_blacklisted() {
        const PIN: u64 = 1_000;
        let mut st = StateV03::default();
        st.locked.insert(addr(0, 1), 20_000_000_000);
        st.locked.insert(addr(1, 1), 20_000_000_000);
        st.locked.insert(addr(2, 1), 20_000_000_000);
        st.locked.insert(addr(3, 1), 20_000_000_000);
        st.suspended_until.insert(addr(0, 1), 5_000);
        st.suspended_until.insert(addr(1, 1), 4_999);
        st.blacklist.insert(addr(2, 1));
        assert_eq!(
            eligible_count_at_lock_from(Some(PIN), &st, 10_000_000_000, 5_000, false, None),
            3,
            "addr0 served out exactly at h (5000 > 5000 is false); addr2 stays out"
        );
        assert_eq!(
            eligible_count_at_lock_from(Some(PIN), &st, 10_000_000_000, 4_999, false, None),
            2,
            "one block earlier addr0 is still suspended (5000 > 4999)"
        );
    }

    /// The composition face: eligible_count folds the floor of `h` and the
    /// threshold count into one call. With the shipped `None` pins the
    /// floor is the static 10G; with the ladder pinned the boundary block
    /// floors at BASE and the same table counts against that.
    #[test]
    fn eligible_count_composes_floor_and_threshold_count() {
        let st = parent(VERIFIER_MIN_LOCK, 17, 4);
        assert_eq!(eligible_count(&st, 42), 17, "shipped pins: 10G floor");
        assert_eq!(
            eligible_count_from(Some(1_000), None, None, &st, 1_000),
            0,
            "at the pinned boundary the floor is BASE 16G; the 10G table passes nobody"
        );
    }

    /// The attendance-roster count switches WHOLESALE at the phase-1 pin
    /// (doc 61 §5 face 1 wiring): below the pin (or while `None`) it is
    /// the legacy 1G locked count — every funded address counts; at/above
    /// it the count is eligible_count at the dynamic floor — the dust and
    /// the sub-BASE band drop out, and with the dispute pin on the status
    /// leaves join (suspension above h and blacklist exclude; the same
    /// filled leaves change nothing below the dispute pin — no regime
    /// mixing inside one block).
    #[test]
    fn roster_eligible_count_switches_wholesale_at_the_ladder_pin() {
        const PIN: u64 = 1_000;
        let mut st = StateV03::default();
        for i in 0..3 {
            st.locked.insert(addr(i, 1), 20_000_000_000);
        }
        for i in 0..2 {
            st.locked.insert(addr(i, 2), 16_000_000_000);
        }
        for i in 0..2 {
            st.locked.insert(addr(i, 3), 10_000_000_000);
        }
        for i in 0..2 {
            st.locked.insert(addr(i, 4), 1_000_000_000);
        }
        // Legacy face: the pure 1G attendance count — all nine funded rows.
        assert_eq!(stake_gate_roster_eligible_from(None, None, None, &st, 5_000), 9);
        assert_eq!(
            stake_gate_roster_eligible_at(&st, 5_000),
            9,
            "shipped pins None: the wrapper IS the legacy 1G count — all nine \
             funded rows (the same face the explicit-None row pins)"
        );
        assert_eq!(
            stake_gate_roster_eligible_from(Some(PIN), None, None, &st, PIN - 1),
            9,
            "one below the pin is still the legacy face"
        );
        // At the pin the floor is BASE 16G (7 rows clear the pre-pin 10G =
        // shift 0): only the 20G + 16G bands count.
        assert_eq!(stake_gate_roster_eligible_from(Some(PIN), None, None, &st, PIN), 5);
        // Status joins only with the dispute pin on, and wholesale: the
        // same filled leaves are invisible to the pre-dispute regime.
        st.suspended_until.insert(addr(0, 1), PIN + 1);
        st.blacklist.insert(addr(0, 2));
        assert_eq!(
            stake_gate_roster_eligible_from(Some(PIN), None, None, &st, PIN),
            5,
            "below the dispute pin the filled leaves exclude nobody"
        );
        assert_eq!(
            stake_gate_roster_eligible_from(Some(PIN), Some(PIN), None, &st, PIN),
            3,
            "the serving suspension (until PIN+1 > PIN) and the blacklist entry drop out"
        );
        assert_eq!(
            stake_gate_roster_eligible_from(Some(PIN), Some(PIN), None, &st, PIN + 1),
            4,
            "one block later the suspension has served out (until PIN+1 > PIN+1 is false)"
        );
    }

    /// The draw-pool floor pairs with the roster count (wholesale — no
    /// dynamic size over a legacy pool): below the phase-1 pin it is the
    /// legacy 1G face, at/above it the dynamic admission floor the count
    /// itself was judged at — UNLESS the §8.2#1 fallback governs (fewer
    /// than 3 eligible at that floor), which reverts the pool to the
    /// legacy 1G face together with the count.
    #[test]
    fn roster_draw_pool_floor_switches_wholesale_at_the_ladder_pin() {
        const PIN: u64 = 1_000;
        // 10 rows at the legacy 10G + 6 rows of 1G dust.
        let st = parent(VERIFIER_MIN_LOCK, 10, 6);
        assert_eq!(
            stake_gate_roster_floor_from(None, None, None, &st, 5_000).unwrap(),
            STAKE_GATE_MIN_STAKE,
            "explicit None ladder: the legacy 1G floor"
        );
        assert_eq!(
            stake_gate_roster_floor_at(&st, 5_000).unwrap(),
            STAKE_GATE_MIN_STAKE,
            "shipped pins None: the wrapper IS the legacy 1G floor (the same \
             face the explicit-None row pins)"
        );
        assert_eq!(
            stake_gate_roster_floor_from(Some(PIN), None, None, &st, PIN - 1).unwrap(),
            STAKE_GATE_MIN_STAKE,
            "one below the pin is still the legacy floor"
        );
        // At the pin the ladder floor would be BASE 16G, but ZERO rows
        // clear it (eligible at the block's own floor = 0 < 3): the
        // §8.2#1 fallback governs and the pool reverts to the legacy 1G
        // floor wholesale — the un-wired face would have drawn from an
        // empty pool.
        assert!(verifier_fallback_governs_from(Some(PIN), None, None, &st, PIN));
        assert_eq!(
            stake_gate_roster_floor_from(Some(PIN), None, None, &st, PIN).unwrap(),
            STAKE_GATE_MIN_STAKE,
            "eligible-at-floor 0 < 3: the fallback reverts the pool"
        );
        // A fat eligible set clears the trigger and takes the dynamic
        // floor: the fallback stays out of a healthy block.
        let fat = parent(40_000_000_000, 10, 6);
        assert!(!verifier_fallback_governs_from(Some(PIN), None, None, &fat, PIN));
        assert_eq!(
            stake_gate_roster_floor_from(Some(PIN), None, None, &fat, PIN).unwrap(),
            16_000_000_000,
            "10 eligible at 16G >= 3: the dynamic floor stands"
        );
    }

    /// End-to-end composition through the settlement's own arithmetic: the
    /// roster size is the capped eligible count and the draw pool is the
    /// matching floor, so at the pin the drawn roster can never contain an
    /// address the count did not count.
    #[test]
    fn roster_size_and_pool_compose_to_one_set_at_the_pin() {
        const PIN: u64 = 1_000;
        // 60 rows at 40G (clears even the doubled floor) + 6 rows of 1G dust.
        let st = parent(40_000_000_000, 60, 6);
        let eligible = stake_gate_roster_eligible_from(Some(PIN), None, None, &st, PIN);
        let floor = stake_gate_roster_floor_from(Some(PIN), None, None, &st, PIN).unwrap();
        assert_eq!(eligible, 60, "60 legacy rows clear the pre-pin 10G: shift 1");
        assert_eq!(floor, 32_000_000_000, "shift 1 doubles BASE to 32G");
        let size = stake_gate_roster_size(eligible);
        let drawn = crate::committee::select_committee(
            &st.locked, &[7u8; 32], PIN, size, floor,
        )
        .expect("draw");
        assert_eq!(drawn.len(), size.min(60));
        for a in &drawn {
            let locked = st.locked.get(a).copied().unwrap_or(0);
            assert!(
                locked >= floor,
                "every drawn address clears the dynamic floor"
            );
        }
        // the 1G dust is neither counted nor drawable at the pin
        let dust = {
            let mut a = [0u8; 33];
            a[0] = 0x01;
            a[1] = 2;
            a[2] = 5;
            a
        };
        assert_eq!(st.locked.get(&dust), Some(&1_000_000_000));
        assert!(!drawn.contains(&dust));
    }
}

#[cfg(test)]
mod lock_age_gate_tests {
    use super::*;
    use crate::state_v03::StateV03;

    const PIN: u64 = 10_000;

    struct Actor {
        sk: Vec<u8>,
        pk: Vec<u8>,
        addr: [u8; 33],
    }

    fn actor(tag: u8) -> Actor {
        let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
        let addr = addr_bytes_of_pk(&pk);
        Actor { sk, pk, addr }
    }

    fn miner(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = 0x40;
        a[2] = tag;
        a
    }

    /// One honest ok=true verdict cast by `a` for height `h` over a fixed
    /// per-actor unit identity.
    fn vote(a: &Actor, h: u64) -> SealVoteV03 {
        seal_vote_sign(
            &a.sk,
            &a.pk,
            [a.addr[1]; 32],
            a.addr[1] as u64,
            h,
            miner(a.addr[1]),
            true,
            [1, 2, 3, 4],
            [a.addr[1]; 32],
            [a.addr[1]; 32],
            [a.addr[1]; 32],
            vec![],
            3_000,
        )
        .expect("vote signs")
    }

    /// A parent state where `a` holds a live locked stake with its
    /// establishment at `since` (the caller owns the age arithmetic). The
    /// locked entry is deliberately >= VERIFIER_MIN_LOCK so a failure here
    /// can only be the lock-age face, never the lock floor.
    fn state_since(a: &Actor, since: u64) -> StateV03 {
        let mut st = StateV03::default();
        st.locked.insert(a.addr, VERIFIER_MIN_LOCK);
        st.locked_since.insert(a.addr, since);
        st
    }

    /// The admission boundary is the closed interval `age >= 64`: age 63
    /// rejects (both the elemental gate and the counting face), age 64
    /// accepts. A vote from an age-eligible signer counts; the same vote
    /// one block earlier does not.
    #[test]
    fn age_63_rejected_64_accepted() {
        let a = actor(1);
        let h = PIN;
        // age 63: locked the block before the boundary -> rejected
        let st_young = state_since(&a, h - 63);
        assert!(!seal_vote_lock_age_ok_from(Some(PIN), None, None,&st_young, &a.pk, h));
        let v = vote(&a, h);
        assert!(!seal_vote_admissible_at_from(Some(PIN), None, None,&st_young, &v, h));
        assert_eq!(
            distinct_admissible_seal_vote_keys_from(Some(PIN), None, None,&st_young, &[v.clone()], h),
            0,
            "the young vote does not count toward the quorum"
        );
        // age 64: at the boundary itself -> accepted (>= is the rule)
        let st_ripe = state_since(&a, h - 64);
        assert!(seal_vote_lock_age_ok_from(Some(PIN), None, None,&st_ripe, &a.pk, h));
        assert!(seal_vote_admissible_at_from(Some(PIN), None, None,&st_ripe, &v, h));
        assert_eq!(
            distinct_admissible_seal_vote_keys_from(Some(PIN), None, None,&st_ripe, &[v], h),
            1,
            "the ripe vote counts once"
        );
    }

    /// A signer with a live locked stake but NO locked_since entry fails
    /// CLOSED: the vote is rejected (that vote, not the block — the block
    /// only fails if the surviving keys miss the quorum). The locked floor
    /// is satisfied, so only the missing establishment can reject.
    #[test]
    fn missing_entry_fails_closed() {
        let a = actor(2);
        let h = PIN;
        let mut st = StateV03::default();
        st.locked.insert(a.addr, VERIFIER_MIN_LOCK);
        assert!(!st.locked_since.contains_key(&a.addr));
        let v = vote(&a, h);
        assert!(seal_vote_valid_at(&v, h), "structural face alone passes");
        assert!(!seal_vote_admissible_at_from(Some(PIN), None, None,&st, &v, h));
        assert_eq!(
            distinct_admissible_seal_vote_keys_from(Some(PIN), None, None,&st, &[v], h),
            0
        );
    }

    /// A since above the judged height (a snapshot the apply machine
    /// cannot produce) must not panic or wrap: the checked subtraction
    /// fails the vote closed.
    #[test]
    fn future_since_fails_closed_without_underflow() {
        let a = actor(3);
        let h = PIN;
        let st = state_since(&a, h + 10);
        let v = vote(&a, h);
        assert!(!seal_vote_lock_age_ok_from(Some(PIN), None, None,&st, &a.pk, h));
        assert!(!seal_vote_admissible_at_from(Some(PIN), None, None,&st, &v, h));
    }

    /// Pre-pin the gate is invisible: the accept/reject sets are EXACTLY
    /// the structural face's — missing entries, age 0 and age 63 all stay
    /// admissible, and the admission-aware counter returns the structural
    /// counter's number over a deliberately mixed segment (also when the
    /// pin is SET but the height is below it: wholesale per block).
    #[test]
    fn pre_pin_regime_matches_the_structural_face_exactly() {
        let young = actor(4); // no locked_since at all
        let fresh = actor(5); // locked this same block (age 0)
        let ripe = actor(6); // age 63 (post-pin would reject)
        let h = PIN;
        let mut st = StateV03::default();
        for a in [&young, &fresh, &ripe] {
            st.locked.insert(a.addr, VERIFIER_MIN_LOCK);
        }
        st.locked_since.insert(fresh.addr, h);
        st.locked_since.insert(ripe.addr, h - 63);
        let votes = vec![vote(&young, h), vote(&fresh, h), vote(&ripe, h)];
        // structural control: all three are valid votes for h
        for v in &votes {
            assert!(seal_vote_valid_at(v, h));
        }
        // dormant constant
        assert_eq!(
            distinct_admissible_seal_vote_keys_from(None, None, None,&st, &votes, h),
            distinct_valid_seal_vote_keys(&votes, h)
        );
        assert_eq!(distinct_admissible_seal_vote_keys_from(None, None, None,&st, &votes, h), 3);
        // pin set, height below it: the same wholesale dormancy
        assert_eq!(
            distinct_admissible_seal_vote_keys_from(Some(PIN + 1), None, None,&st, &votes, h),
            3
        );
        for v in &votes {
            assert!(seal_vote_admissible_at_from(None, None, None,&st, v, h));
            assert!(seal_vote_admissible_at_from(Some(PIN + 1), None, None,&st, v, h));
        }
        // the shipped draw pin is None: the shipped wrapper IS the dormant
        // face — the gate is invisible at every height, wholesale
        assert_eq!(distinct_admissible_seal_vote_keys(&st, &votes, h), 3);
    }

    /// The gate extends — never replaces — the structural face: a vote
    /// that fails structure (wrong height binding) stays rejected from an
    /// age-eligible signer, and a distinct-key count never inflates on
    /// repeat votes from one eligible key.
    #[test]
    fn age_gate_extends_never_replaces_the_structural_face() {
        let a = actor(7);
        let b = actor(8);
        let h = PIN;
        let mut st = StateV03::default();
        for x in [&a, &b] {
            st.locked.insert(x.addr, VERIFIER_MIN_LOCK);
            st.locked_since.insert(x.addr, h - LOCK_AGE_MIN);
        }
        let good_a = vote(&a, h);
        let wrong_height_a = vote(&a, h + 1);
        let good_b = vote(&b, h);
        // age-eligible but structurally invalid: still rejected
        assert!(!seal_vote_admissible_at_from(Some(PIN), None, None,&st, &wrong_height_a, h));
        // one eligible key voting twice counts once
        let segment = vec![good_a.clone(), wrong_height_a, good_b.clone(), good_a];
        assert_eq!(
            distinct_admissible_seal_vote_keys_from(Some(PIN), None, None, &st, &segment, h),
            2
        );
    }
}

/// The §8.2#1 small-eligible-set wholesale fallback: the predicate's
/// geometric faces, the pin-gated governing form, the wholesale roster and
/// vote-admission reversion (parity against the legacy path), the
/// eligible=3 boundary where the new regime applies, and the transition's
/// exactly-once alert consult.
#[cfg(test)]
mod verifier_fallback_tests {
    use super::*;
    use crate::state_v03::{BlockDuty, StateV03};
    use std::sync::atomic::Ordering::SeqCst;

    const PIN: u64 = 1_000;

    /// A valid address face (ver 0x01 + a distinct 32B identity per index),
    /// no keygen needed. `flavor` keeps address families disjoint.
    fn addr(idx: usize, flavor: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = flavor;
        let le = (idx as u32).to_le_bytes();
        a[2] = le[0];
        a[3] = le[1];
        a[4] = le[2];
        a
    }

    /// A parent state with `at_floor` addresses locked exactly at `floor`
    /// and `dust` addresses locked at 1G.
    fn parent(floor: u64, at_floor: usize, dust: usize) -> StateV03 {
        let mut st = StateV03::default();
        for i in 0..at_floor {
            st.locked.insert(addr(i, 1), floor);
        }
        for i in 0..dust {
            st.locked.insert(addr(i, 2), 1_000_000_000);
        }
        st
    }

    struct Actor {
        sk: Vec<u8>,
        pk: Vec<u8>,
        addr: [u8; 33],
    }

    fn actor(tag: u8) -> Actor {
        let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
        let addr = addr_bytes_of_pk(&pk);
        Actor { sk, pk, addr }
    }

    fn miner(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = 0x40;
        a[2] = tag;
        a
    }

    /// One honest ok=true verdict cast by `a` for height `h` over a fixed
    /// per-actor unit identity.
    fn vote(a: &Actor, h: u64) -> SealVoteV03 {
        seal_vote_sign(
            &a.sk,
            &a.pk,
            [a.addr[1]; 32],
            a.addr[1] as u64,
            h,
            miner(a.addr[1]),
            true,
            [1, 2, 3, 4],
            [a.addr[1]; 32],
            [a.addr[1]; 32],
            [a.addr[1]; 32],
            vec![],
            3_000,
        )
        .expect("vote signs")
    }

    /// The predicate is judged at the block's OWN admission floor, not at
    /// the previous floor the ladder's recursion uses: 2 addresses at 40G
    /// plus 48 at 16G walk the ladder to a 32G floor (50 eligible at the
    /// pre-pin 10G = shift 1), and exactly TWO rows clear 32G — the
    /// fallback fires even though the previous-floor eligible count was
    /// 50. Exactly three clears the trigger (strict <): the new regime
    /// applies.
    #[test]
    fn fallback_predicate_judges_the_blocks_own_floor_below_three() {
        let mut st = StateV03::default();
        for i in 0..2 {
            st.locked.insert(addr(i, 1), 40_000_000_000);
        }
        for i in 0..48 {
            st.locked.insert(addr(i, 2), 16_000_000_000);
        }
        assert_eq!(
            min_lock_at_from(Some(PIN), &st, PIN),
            32_000_000_000,
            "50 eligible at the pre-pin 10G = shift 1 = 32G"
        );
        assert_eq!(
            eligible_count_from(Some(PIN), None, None, &st, PIN),
            2,
            "the eligible set is judged at the block's own 32G floor"
        );
        assert!(
            verifier_fallback_active_from(Some(PIN), None, None, &st, PIN),
            "2 < 3: the predicate fires"
        );
        // The shipped-None pins judge the same snapshot at the static 10G
        // floor: 50 eligible, no fallback — the raw predicate is the raw
        // geometry of `st` at `h`, pin-independent by contract.
        assert_eq!(min_lock_at(&st, PIN), VERIFIER_MIN_LOCK as u128);
        assert!(!verifier_fallback_active(&st, PIN));
        // Exactly three clears the trigger: 51 eligible at 10G is still
        // shift 1 (32G), and three rows clear it.
        let mut st3 = st.clone();
        st3.locked.insert(addr(9, 4), 40_000_000_000);
        assert_eq!(min_lock_at_from(Some(PIN), &st3, PIN), 32_000_000_000);
        assert_eq!(eligible_count_from(Some(PIN), None, None, &st3, PIN), 3);
        assert!(
            !verifier_fallback_active_from(Some(PIN), None, None, &st3, PIN),
            "3 is not below 3 - the new regime applies"
        );
    }

    /// Only a block the phase-1 pin governs can be governed by the
    /// fallback: the raw predicate may fire at any geometry, but the
    /// governing form needs the ladder active at `h` — dormant pins and
    /// below-pin heights are wholesale dormant, and the dispute pin alone
    /// never governs anything.
    #[test]
    fn fallback_governs_only_behind_an_active_phase1_pin() {
        // 2 x 10G + 5 x 1G: the raw predicate fires at the shipped static
        // floor (2 < 3).
        let st = parent(VERIFIER_MIN_LOCK, 2, 5);
        assert!(verifier_fallback_active(&st, PIN));
        assert!(
            !verifier_fallback_governs(&st, PIN),
            "shipped None pins never govern: pre-pin unaffected"
        );
        assert!(!verifier_fallback_governs_from(None, None, None, &st, PIN));
        assert!(
            !verifier_fallback_governs_from(Some(PIN), None, None, &st, PIN - 1),
            "one below the pin is wholesale dormant"
        );
        assert!(
            verifier_fallback_governs_from(Some(PIN), None, None, &st, PIN),
            "at the pin the ladder walks to 16G and 0 rows clear it: governed"
        );
        assert!(
            !verifier_fallback_governs_from(None, Some(PIN), None, &st, PIN),
            "the dispute pin alone never governs: the fallback is a phase-1 face"
        );
    }

    /// PARITY: a fallback-governed block's roster faces are byte-equal to
    /// the legacy path — same floor, same count, same draw from the same
    /// seed — while the un-wired dynamic faces would have mixed a dynamic
    /// size over a dynamic pool and drawn a DIFFERENT roster. With three
    /// eligible rows the fallback stays out and the new regime applies.
    #[test]
    fn fallback_block_roster_faces_are_byte_equal_to_the_legacy_path() {
        // 2 x 20G + 2 x 10G + 2 x 1G: the dynamic floor at the pin is 16G
        // and exactly two rows clear it - the fallback governs.
        let mut st = StateV03::default();
        for i in 0..2 {
            st.locked.insert(addr(i, 1), 20_000_000_000);
        }
        for i in 0..2 {
            st.locked.insert(addr(i, 2), VERIFIER_MIN_LOCK);
        }
        for i in 0..2 {
            st.locked.insert(addr(i, 3), STAKE_GATE_MIN_STAKE);
        }
        assert!(verifier_fallback_governs_from(Some(PIN), None, None, &st, PIN));
        // Legacy faces (pins None) vs fallback-governed faces (ladder
        // pinned): both are the pure 1G attendance arithmetic.
        let legacy_floor = stake_gate_roster_floor_from(None, None, None, &st, PIN).unwrap();
        let legacy_count = stake_gate_roster_eligible_from(None, None, None, &st, PIN);
        let fb_floor = stake_gate_roster_floor_from(Some(PIN), None, None, &st, PIN).unwrap();
        let fb_count = stake_gate_roster_eligible_from(Some(PIN), None, None, &st, PIN);
        assert_eq!(legacy_floor, STAKE_GATE_MIN_STAKE);
        assert_eq!(legacy_count, 6, "all six funded rows clear the 1G floor");
        assert_eq!(
            fb_floor, legacy_floor,
            "the fallback reverts the pool floor wholesale"
        );
        assert_eq!(
            fb_count, legacy_count,
            "the fallback reverts the counted set wholesale"
        );
        // The whole draw lands byte-equal: same size, same pool floor,
        // same seed, same table.
        let size = stake_gate_roster_size(fb_count);
        let drawn_fb = crate::committee::select_committee(
            &st.locked, &[7u8; 32], PIN, size, fb_floor,
        )
        .expect("draw");
        let drawn_legacy = crate::committee::select_committee(
            &st.locked, &[7u8; 32], PIN, size, legacy_floor,
        )
        .expect("draw");
        assert_eq!(drawn_fb, drawn_legacy, "the drawn roster is byte-equal");
        // The counterfactual the fallback forbids: the un-wired faces
        // would have run a dynamic size over a dynamic pool - a DIFFERENT
        // roster (mixing inside one block, exactly what §8.2#1 refuses).
        let unwired_floor = min_lock_at_from(Some(PIN), &st, PIN);
        let unwired_count =
            eligible_count_at_lock_from(None, &st, unwired_floor, PIN, false, None);
        assert_eq!(unwired_floor, 16_000_000_000);
        assert_eq!(unwired_count, 2);
        assert_ne!(
            stake_gate_roster_size(unwired_count),
            size,
            "un-wired: size 2 over a 16G pool vs the legacy size 6"
        );
        // eligible=3 -> the new regime applies: the floor stays dynamic
        // (16G) and the count is the dynamic eligible count, not the 1G
        // attendance face.
        let mut st3 = st;
        st3.locked.insert(addr(9, 4), 20_000_000_000);
        assert!(
            !verifier_fallback_governs_from(Some(PIN), None, None, &st3, PIN),
            "3 eligible at the 16G floor: no fallback"
        );
        assert_eq!(
            stake_gate_roster_floor_from(Some(PIN), None, None, &st3, PIN).unwrap(),
            16_000_000_000,
            "the dynamic floor stands"
        );
        assert_eq!(
            stake_gate_roster_eligible_from(Some(PIN), None, None, &st3, PIN),
            3,
            "the dynamic count stands (the 1G face would have said 7)"
        );
    }

    /// PARITY: a fallback-governed block's vote admission is byte-equal to
    /// the legacy path — young (age 0) and not-yet-ripe (age 63) signers
    /// pass exactly as below the draw pin, so the accept/reject set and
    /// the quorum count are the structural face's. With three eligible
    /// rows the fallback stays out and the gate rejects the same two votes
    /// the post-pin regime rejects.
    #[test]
    fn fallback_block_vote_admission_is_byte_equal_to_the_legacy_path() {
        // a: locked THIS block (age 0), b: age 63 (the gate would reject
        // both), c: age 64 at only 10G - below the 16G dynamic floor, so
        // the eligible set is exactly {a, b} = 2 and the fallback governs.
        let a = actor(11);
        let b = actor(12);
        let c = actor(13);
        let mut st = StateV03::default();
        st.locked.insert(a.addr, 20_000_000_000);
        st.locked.insert(b.addr, 20_000_000_000);
        st.locked.insert(c.addr, VERIFIER_MIN_LOCK);
        st.locked_since.insert(a.addr, PIN);
        st.locked_since.insert(b.addr, PIN - 63);
        st.locked_since.insert(c.addr, PIN - LOCK_AGE_MIN);
        assert_eq!(
            eligible_count_from(Some(PIN), None, None, &st, PIN),
            2,
            "c's 10G is below the 16G floor: exactly two eligible"
        );
        assert!(verifier_fallback_governs_from(Some(PIN), None, None, &st, PIN));
        let votes = vec![vote(&a, PIN), vote(&b, PIN), vote(&c, PIN)];
        // Legacy path (draw pin None): everyone passes.
        let legacy: Vec<bool> = votes
            .iter()
            .map(|v| seal_vote_admissible_at_from(None, None, None, &st, v, PIN))
            .collect();
        assert_eq!(legacy, [true, true, true]);
        // Fallback-governed (draw + ladder pinned): byte-equal accept set.
        let fb: Vec<bool> = votes
            .iter()
            .map(|v| {
                seal_vote_admissible_at_from(Some(PIN), Some(PIN), None, &st, v, PIN)
            })
            .collect();
        assert_eq!(fb, legacy, "the accept/reject set is byte-equal");
        assert_eq!(
            distinct_admissible_seal_vote_keys_from(
                Some(PIN), Some(PIN), None, &st, &votes, PIN
            ),
            distinct_valid_seal_vote_keys(&votes, PIN),
            "the quorum count is byte-equal to the structural count"
        );
        assert_eq!(
            distinct_admissible_seal_vote_keys_from(
                Some(PIN), Some(PIN), None, &st, &votes, PIN
            ),
            3
        );
        // eligible=3 -> the new regime applies: c locks 20G instead AND
        // a/b age past the gate (doc 94: a fresh address would drop out
        // of the POOL before the roster ever forms, so the gate-vs-
        // fallback standoff above is unreachable in the draw regime —
        // the roster face IS the admission face). With {a, b, c} aged
        // and locked at 20G the fallback stands down and every drawn
        // member is gate-clean: the vote face adds nothing on top of
        // the roster face (defense in depth, byte-equal).
        st.locked.insert(c.addr, 20_000_000_000);
        st.locked_since.insert(a.addr, PIN - LOCK_AGE_MIN);
        st.locked_since.insert(b.addr, PIN - LOCK_AGE_MIN);
        assert!(!verifier_fallback_governs_from(Some(PIN), None, None, &st, PIN));
        assert_eq!(
            eligible_count_from(Some(PIN), None, Some(PIN), &st, PIN),
            3,
            "the aged view the draw plan sizes with: exactly the three aged rows"
        );
        let adm: Vec<bool> = votes
            .iter()
            .map(|v| {
                seal_vote_admissible_at_from(Some(PIN), Some(PIN), None, &st, v, PIN)
            })
            .collect();
        assert_eq!(adm, legacy, "aged members are gate-clean: byte-equal");
        assert_eq!(
            distinct_admissible_seal_vote_keys_from(
                Some(PIN), Some(PIN), None, &st, &votes, PIN
            ),
            3,
            "all aged drawn members count: the quorum face is byte-equal too"
        );
        // The shipped wrappers stay byte-dormant tonight (production
        // regression): draw pin None passes everyone at every height.
        assert!(seal_vote_lock_age_ok(&st, &a.pk, PIN));
        for v in &votes {
            assert!(seal_vote_admissible_at(&st, v, PIN));
        }
    }

    /// The alert's emission discipline (hotfix 2026-12-24 rate gate):
    /// DOWN edge emits once, same-height re-derivations and sub-heartbeat
    /// governed heights stay silent, a governed height 100+ past the last
    /// emission emits the heartbeat line, and the UP edge (a non-governed
    /// height) resets the gate so the next incident re-alerts immediately.
    /// Consults are counted on EVERY call regardless — the once-per-block
    /// consult discipline is unchanged, only the eprintln is rate-limited.
    /// The counters and the gate are process-global, so the observing
    /// tests serialize on the module lock.
    #[test]
    fn fallback_alert_rate_limited_down_edge_heartbeat_up_reset() {
        let _guard = FALLBACK_ALERT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // The counters are process-global and OTHER tests advance blocks
        // without this lock, so every assertion reads DELTAS around the
        // call it pins — the per-call discipline stays exact (one consult
        // per call; emission only on the faces named below).
        let mut consults = FALLBACK_ALERT_CONSULTS.load(SeqCst);
        let mut emissions = FALLBACK_ALERT_EMISSIONS.load(SeqCst);
        // 2 x 10G + 5 x 1G: governs at the pin (floor 16G, eligible 0).
        let st = parent(VERIFIER_MIN_LOCK, 2, 5);
        verifier_fallback_alert_from(Some(PIN), None, None, &st, PIN);
        consults += 1;
        emissions += 1;
        assert_eq!(FALLBACK_ALERT_CONSULTS.load(SeqCst), consults);
        assert_eq!(
            FALLBACK_ALERT_EMISSIONS.load(SeqCst), emissions,
            "DOWN edge: the first governed height emits"
        );
        // Same-height re-derivation: consulted, silent (the flood fix).
        verifier_fallback_alert_from(Some(PIN), None, None, &st, PIN);
        consults += 1;
        assert_eq!(FALLBACK_ALERT_CONSULTS.load(SeqCst), consults);
        assert_eq!(
            FALLBACK_ALERT_EMISSIONS.load(SeqCst), emissions,
            "same-height re-derivation must not re-emit"
        );
        // Sub-heartbeat governed height: still silent.
        verifier_fallback_alert_from(Some(PIN), None, None, &st, PIN + 1);
        consults += 1;
        assert_eq!(FALLBACK_ALERT_CONSULTS.load(SeqCst), consults);
        assert_eq!(
            FALLBACK_ALERT_EMISSIONS.load(SeqCst), emissions,
            "inside the 100-height heartbeat window: silent"
        );
        // Heartbeat: a governed height 100 past the last emission emits.
        verifier_fallback_alert_from(Some(PIN), None, None, &st, PIN + 100);
        consults += 1;
        emissions += 1;
        assert_eq!(FALLBACK_ALERT_CONSULTS.load(SeqCst), consults);
        assert_eq!(
            FALLBACK_ALERT_EMISSIONS.load(SeqCst), emissions,
            "heartbeat due: exactly one emission per 100 governed heights"
        );
        // UP edge: a non-governed height (3 x 20G clears the dynamic 16G
        // floor three times) is consulted, silent, and RESETS the gate.
        let st3 = parent(20_000_000_000, 3, 5);
        assert!(!verifier_fallback_governs_from(Some(PIN), None, None, &st3, PIN + 101));
        verifier_fallback_alert_from(Some(PIN), None, None, &st3, PIN + 101);
        consults += 1;
        assert_eq!(FALLBACK_ALERT_CONSULTS.load(SeqCst), consults);
        assert_eq!(
            FALLBACK_ALERT_EMISSIONS.load(SeqCst), emissions,
            "no emission without the trigger"
        );
        // Fresh incident after recovery: the DOWN edge re-alerts
        // immediately (no wait-out on the old heartbeat).
        verifier_fallback_alert_from(Some(PIN), None, None, &st, PIN + 102);
        consults += 1;
        emissions += 1;
        assert_eq!(FALLBACK_ALERT_CONSULTS.load(SeqCst), consults);
        assert_eq!(
            FALLBACK_ALERT_EMISSIONS.load(SeqCst), emissions,
            "UP reset: a fresh incident re-alerts on its DOWN edge"
        );
        // Dormant pins: consulted, silent (pre-pin unaffected).
        verifier_fallback_alert_from(None, None, None, &st3, PIN + 103);
        consults += 1;
        assert_eq!(FALLBACK_ALERT_CONSULTS.load(SeqCst), consults);
        assert_eq!(FALLBACK_ALERT_EMISSIONS.load(SeqCst), emissions);
        FALLBACK_ALERT_CONSULTS.store(0, SeqCst);
        FALLBACK_ALERT_EMISSIONS.store(0, SeqCst);
    }

    /// The production transition consults the fallback exactly ONCE per
    /// block and stays silent while the shipped pin is None (the admission
    /// face is already the pre-pin face below the phase-1 pin). Once the
    /// owner pins VERIFIER_MIN_LOCK_HEIGHT this test red-lines to exactly
    /// one emission per governed block - the same activation-marker
    /// convention as the draw-gate dormancy test above.
    #[test]
    fn transition_consults_once_per_block_and_stays_silent_until_pinned() {
        let _guard = FALLBACK_ALERT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let a = actor(21);
        let b = actor(22);
        let mut st = StateV03::default();
        // Exactly the fallback-trigger geometry: two locked addresses,
        // nothing else.
        st.locked.insert(a.addr, VERIFIER_MIN_LOCK);
        st.locked.insert(b.addr, VERIFIER_MIN_LOCK);
        FALLBACK_ALERT_CONSULTS.store(0, SeqCst);
        FALLBACK_ALERT_EMISSIONS.store(0, SeqCst);
        st.advance_block_v03_duty(600, miner(1), &[], 0, &[], &BlockDuty::none(), None)
            .expect("the block advances");
        assert_eq!(
            FALLBACK_ALERT_CONSULTS.load(SeqCst), 1,
            "exactly one consult per block evaluation"
        );
        assert_eq!(
            FALLBACK_ALERT_EMISSIONS.load(SeqCst), 0,
            "shipped None pin: the transition is byte-silent"
        );
        st.advance_block_v03_duty(601, miner(1), &[], 0, &[], &BlockDuty::none(), None)
            .expect("the next block advances");
        assert_eq!(FALLBACK_ALERT_CONSULTS.load(SeqCst), 2);
        assert_eq!(FALLBACK_ALERT_EMISSIONS.load(SeqCst), 0);
        FALLBACK_ALERT_CONSULTS.store(0, SeqCst);
        FALLBACK_ALERT_EMISSIONS.store(0, SeqCst);
    }
}

/// Seal-vote dispute detection faces (doc 61 face 6 step 1; unit C1a) —
/// grouping, the both-faces split predicate, the fail-closed input side,
/// and the pre-pin zero-op, every face measured against real signed votes.
#[cfg(test)]
mod seal_dispute_prelude {
    use super::*;
    use crate::keys;
    use std::collections::BTreeSet;

    struct Actor {
        sk: Vec<u8>,
        pk: Vec<u8>,
        addr: [u8; 33],
    }

    fn actor(tag: u8) -> Actor {
        let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
        let addr = addr_bytes_of_pk(&pk);
        Actor { sk, pk, addr }
    }

    fn drawn(set: &[&Actor]) -> BTreeSet<[u8; 33]> {
        set.iter().map(|a| a.addr).collect::<BTreeSet<_>>()
    }

    /// One signed verdict over an identity built from the tags: seed/nonce/
    /// prompt carry the identity tag, miner is the shared requester face.
    fn vote(a: &Actor, h: u64, id_tag: u8, ok: bool) -> SealVoteV03 {
        seal_vote_sign(
            &a.sk,
            &a.pk,
            [id_tag; 32],
            id_tag as u64,
            h,
            fixed_miner(),
            ok,
            if ok { [1, 2, 3, 4] } else { [0, 0, 0, 0] },
            if ok { [id_tag; 32] } else { [0u8; 32] },
            if ok { [id_tag; 32] } else { [0u8; 32] },
            [id_tag; 32], // the prompt IS the request — non-zero either way
            vec![],
            3_000,
        )
        .expect("vote signs")
    }

    fn fixed_miner() -> [u8; 33] {
        let mut m = [0u8; 33];
        m[0] = 0x01;
        m[1] = 0x40;
        m
    }

    const PIN: u64 = 1_000;
    const H: u64 = 1_000;

    /// 2 ok + 1 not-ok on ONE identity from three drawn signers = exactly
    /// one dispute, and it is that identity (the split the detector exists
    /// to name).
    #[test]
    fn two_ok_one_not_ok_on_one_identity_is_one_dispute() {
        let a = actor(0x51);
        let b = actor(0x52);
        let c = actor(0x53);
        let committee = drawn(&[&a, &b, &c]);
        let votes = vec![
            vote(&a, H, 0x61, true),
            vote(&b, H, 0x61, true),
            vote(&c, H, 0x61, false),
        ];
        let disputes = detect_seal_vote_disputes_from(Some(PIN), &committee, &votes, H);
        assert_eq!(disputes.len(), 1, "2v1 on one identity: one dispute");
        assert_eq!(
            disputes[0],
            SealWorkIdentity {
                seed: [0x61; 32],
                nonce: 0x61,
                miner: fixed_miner(),
                prompt_sha: [0x61; 32],
            }
        );
    }

    /// Disjoint identities never dispute: a not-ok vote on identity X and
    /// ok votes on identity Y are two singly-faced identities — no split
    /// anywhere (the all-clear face).
    #[test]
    fn disjoint_identities_split_nothing() {
        let a = actor(0x51);
        let b = actor(0x52);
        let committee = drawn(&[&a, &b]);
        let votes = vec![
            vote(&a, H, 0x71, true),
            vote(&b, H, 0x72, false), // different identity: singly-faced
        ];
        let disputes = detect_seal_vote_disputes_from(Some(PIN), &committee, &votes, H);
        assert!(disputes.is_empty(), "no identity carries both faces");
    }

    /// The all-ok fast path: unanimous affirmation (and, symmetrically,
    /// unanimous rejection) disputes nothing — the honest-committee face.
    #[test]
    fn unanimous_faces_fast_path_to_zero_disputes() {
        let a = actor(0x51);
        let b = actor(0x52);
        let c = actor(0x53);
        let committee = drawn(&[&a, &b, &c]);
        let all_ok = vec![
            vote(&a, H, 0x73, true),
            vote(&b, H, 0x73, true),
            vote(&c, H, 0x73, true),
        ];
        assert!(
            detect_seal_vote_disputes_from(Some(PIN), &committee, &all_ok, H).is_empty(),
            "unanimous ok: zero disputes"
        );
        let all_no = vec![
            vote(&a, H, 0x74, false),
            vote(&b, H, 0x74, false),
            vote(&c, H, 0x74, false),
        ];
        assert!(
            detect_seal_vote_disputes_from(Some(PIN), &committee, &all_no, H).is_empty(),
            "unanimous not-ok: zero disputes (the block fails its own quorum, but detection still splits nothing)"
        );
    }

    /// Pre-pin zero-op: the shipped None constant answers empty at every
    /// height, and an injected pin never fires below its height — the
    /// detector is dead code until the phase-3 pin arms it (wholesale).
    #[test]
    fn pre_pin_detection_is_a_wholesale_zero_op() {
        let a = actor(0x51);
        let b = actor(0x52);
        let c = actor(0x53);
        let committee = drawn(&[&a, &b, &c]);
        let votes = vec![
            vote(&a, H, 0x61, true),
            vote(&b, H, 0x61, true),
            vote(&c, H, 0x61, false),
        ];
        assert!(
            detect_seal_vote_disputes(&committee, &votes, H).is_empty(),
            "shipped None: always empty"
        );
        assert!(
            detect_seal_vote_disputes_from(Some(PIN), &committee, &votes, H - 1).is_empty(),
            "below the injected pin: empty"
        );
        // and the same faces at the pin height DO answer (the branch is
        // alive, the gate is the only thing that was closed)
        assert_eq!(
            detect_seal_vote_disputes_from(Some(PIN), &committee, &votes, H).len(),
            1
        );
    }

    /// Fail-closed input side: a malformed (signature-broken) face, a
    /// wrong-height face, or a non-drawn signer can never fabricate a
    /// dispute — only drawn, well-formed, height-bound faces group.
    #[test]
    fn undrawn_malformed_and_mistargeted_faces_cannot_fabricate_disputes() {
        let a = actor(0x51);
        let b = actor(0x52);
        let outsider = actor(0x59);
        let committee = drawn(&[&a, &b]);

        // non-drawn ok face + drawn not-ok face on one identity: no split
        let votes = vec![vote(&outsider, H, 0x81, true), vote(&b, H, 0x81, false)];
        assert!(
            detect_seal_vote_disputes_from(Some(PIN), &committee, &votes, H).is_empty(),
            "an undrawn signer cannot split an identity"
        );

        // a TAMPERED ok face (its ok bit flipped post-signing) fails the
        // signature check and cannot fabricate the ok half of a split
        let mut forged = vote(&a, H, 0x82, false);
        forged.ok = true;
        forged.logits_digest = [0x82; 32];
        forged.pow_digest = [0x82; 32];
        let votes = vec![forged, vote(&b, H, 0x82, false)];
        assert!(
            detect_seal_vote_disputes_from(Some(PIN), &committee, &votes, H).is_empty(),
            "a signature-broken face is dropped before grouping"
        );
        // the honest face the forgery mimics WOULD have split with b —
        // proving the empty answer above came from the validity gate
        let votes = vec![vote(&a, H, 0x82, true), vote(&b, H, 0x82, false)];
        assert_eq!(
            detect_seal_vote_disputes_from(Some(PIN), &committee, &votes, H).len(),
            1,
            "the signed counterpart of the forgery does split"
        );

        // a height-mistargeted face binds another block and cannot group
        let votes = vec![vote(&a, H - 1, 0x83, true), vote(&b, H, 0x83, false)];
        assert!(
            detect_seal_vote_disputes_from(Some(PIN), &committee, &votes, H).is_empty(),
            "a face for another height never groups into this block"
        );
    }

    /// One drawn signer posting BOTH faces on one identity (equivocation)
    /// still answers as a dispute here — both faces carry drawn
    /// signatures; the challenge-tx channel prosecutes that signer
    /// independently (the two channels do not gate each other).
    #[test]
    fn one_signer_posting_both_faces_still_answers_a_dispute() {
        let a = actor(0x51);
        let committee = drawn(&[&a]);
        let votes = vec![vote(&a, H, 0x84, true), vote(&a, H, 0x84, false)];
        assert_eq!(
            detect_seal_vote_disputes_from(Some(PIN), &committee, &votes, H).len(),
            1,
            "both faces drawn-signed: the identity lands on the dispute list"
        );
    }

    /// Determinism: the dispute list is emitted in identity byte order
    /// (seed, then nonce, then miner, then prompt) regardless of the
    /// carried vote order.
    #[test]
    fn the_dispute_list_is_sorted_by_identity() {
        let a = actor(0x51);
        let b = actor(0x52);
        let c = actor(0x53);
        let d = actor(0x54);
        let committee = drawn(&[&a, &b, &c, &d]);
        // two disputed identities, carried in REVERSE order
        let votes = vec![
            vote(&a, H, 0x90, false),
            vote(&b, H, 0x90, true), // identity 0x90 disputes
            vote(&c, H, 0x60, false),
            vote(&d, H, 0x60, true), // identity 0x60 disputes
        ];
        let disputes = detect_seal_vote_disputes_from(Some(PIN), &committee, &votes, H);
        assert_eq!(disputes.len(), 2);
        assert_eq!(disputes[0].seed, [0x60; 32], "0x60 sorts before 0x90");
        assert_eq!(disputes[1].seed, [0x90; 32]);
        // the sorted-by-identity face equals a manual sort of any order
        let mut sorted = disputes.clone();
        sorted.sort();
        assert_eq!(disputes, sorted);
    }
}

/// Expanded-adjudication verdict faces (doc 61 face 6 steps 2-3, §8.2#5;
/// unit C1b) — the expansion formula, the Q' gate, the ballot discipline
/// and the wrong-side extraction, every face measured against real signed
/// votes.
#[cfg(test)]
mod seal_adjudication {
    use super::*;
    use crate::keys;
    use std::collections::BTreeSet;

    struct Actor {
        sk: Vec<u8>,
        pk: Vec<u8>,
        addr: [u8; 33],
    }

    fn actor(tag: u8) -> Actor {
        let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
        let addr = addr_bytes_of_pk(&pk);
        Actor { sk, pk, addr }
    }

    fn drawn(set: &[&Actor]) -> BTreeSet<[u8; 33]> {
        set.iter().map(|a| a.addr).collect::<BTreeSet<_>>()
    }

    fn fixed_miner() -> [u8; 33] {
        let mut m = [0u8; 33];
        m[0] = 0x01;
        m[1] = 0x40;
        m
    }

    /// One signed verdict over an identity built from the tag: seed/nonce/
    /// prompt carry the identity tag, miner is the shared requester face.
    fn vote(a: &Actor, h: u64, id_tag: u8, ok: bool) -> SealVoteV03 {
        seal_vote_sign(
            &a.sk,
            &a.pk,
            [id_tag; 32],
            id_tag as u64,
            h,
            fixed_miner(),
            ok,
            if ok { [1, 2, 3, 4] } else { [0, 0, 0, 0] },
            if ok { [id_tag; 32] } else { [0u8; 32] },
            if ok { [id_tag; 32] } else { [0u8; 32] },
            [id_tag; 32], // the prompt IS the request — non-zero either way
            vec![],
            3_000,
        )
        .expect("vote signs")
    }

    fn identity(id_tag: u8) -> SealWorkIdentity {
        SealWorkIdentity {
            seed: [id_tag; 32],
            nonce: id_tag as u64,
            miner: fixed_miner(),
            prompt_sha: [id_tag; 32],
        }
    }

    const PIN: u64 = 1_000;
    const H: u64 = 1_000; // the disputed block
    const RIDE: u64 = 1_001; // h+1: the adjudicator votes ride this block

    /// The expansion formula (face 6 step 2): min(9, 2N + 2D) — the doc's
    /// 3->8 doubling face, the 9-seat cap binding, the zero-dispute
    /// consumer guard, and the saturating tail.
    #[test]
    fn expansion_size_caps_at_nine_and_doubles_with_disputes() {
        assert_eq!(expanded_adjudication_size(3, 1), 8, "2*3+2*1");
        assert_eq!(expanded_adjudication_size(3, 0), 6, "formula face (never consumed at D=0)");
        assert_eq!(expanded_adjudication_size(4, 1), 9, "2*4+2 = 10 -> the cap");
        assert_eq!(expanded_adjudication_size(9, 5), 9, "already at the cap");
        assert_eq!(expanded_adjudication_size(0, 1), 2, "2*0+2*1");
        assert_eq!(
            expanded_adjudication_size(usize::MAX, 1),
            9,
            "saturating intermediate, capped output — no overflow panic"
        );
        assert_eq!(
            expanded_adjudication_size(usize::MAX, usize::MAX),
            9,
            "both terms saturate, the min still binds"
        );
    }

    /// The Q' gate resolves a clean split: the ok majority over 6 seats
    /// (Q' = 4) is the final face and the wrong side is exactly the not-ok
    /// set.
    #[test]
    fn ok_majority_resolves_work_valid_and_names_the_wrong_side() {
        let adj: Vec<Actor> = (0x51..=0x56).map(actor).collect();
        let refs: Vec<&Actor> = adj.iter().collect();
        let set = drawn(&refs);
        let n_prime = 6;
        assert_eq!(quorum_for(n_prime), 4, "Q' = ceil(12/3) = 4");
        let mut votes: Vec<SealVoteV03> = adj[..5].iter().map(|a| vote(a, RIDE, 0x61, true)).collect();
        votes.push(vote(&adj[5], RIDE, 0x61, false));
        let v = adjudication_verdict_from(Some(PIN), &set, n_prime, &votes, &identity(0x61), RIDE);
        assert_eq!(v, AdjudicationVerdict::WorkValid, "5 ok >= Q' 4 and ahead");
        let not_ok: BTreeSet<[u8; 33]> = [adj[5].addr].into_iter().collect();
        assert_eq!(
            adjudication_minority(v, &drawn(&refs), &not_ok),
            vec![adj[5].addr],
            "the wrong side is the not-ok signer, exactly"
        );
    }

    /// The mirrored face: the not-ok majority condemns the ok voters —
    /// a "the work fails" verdict is as reachable as its twin.
    #[test]
    fn not_ok_majority_resolves_work_invalid() {
        let adj: Vec<Actor> = (0x51..=0x56).map(actor).collect();
        let refs: Vec<&Actor> = adj.iter().collect();
        let set = drawn(&refs);
        let mut votes: Vec<SealVoteV03> =
            adj[..4].iter().map(|a| vote(a, RIDE, 0x62, false)).collect();
        votes.push(vote(&adj[4], RIDE, 0x62, true));
        votes.push(vote(&adj[5], RIDE, 0x62, true));
        let v = adjudication_verdict_from(Some(PIN), &set, 6, &votes, &identity(0x62), RIDE);
        assert_eq!(v, AdjudicationVerdict::WorkInvalid, "4 not-ok >= Q' 4 and ahead");
        let ok_side: BTreeSet<[u8; 33]> = [adj[4].addr, adj[5].addr].into_iter().collect();
        let no_ok: BTreeSet<[u8; 33]> = BTreeSet::new();
        assert_eq!(
            adjudication_minority(v, &ok_side, &no_ok),
            vec![adj[4].addr, adj[5].addr],
            "the wrong side is the ok minority, sorted"
        );
    }

    /// Q' unmet answers Unresolved and condemns NOBODY (fail-open
    /// §8.2#4): a 3-3 split, a bare 3-of-6 turnout, and an empty ballot
    /// face all resolve to zero penalty.
    #[test]
    fn q_unmet_is_unresolved_and_condemns_nobody() {
        let adj: Vec<Actor> = (0x51..=0x56).map(actor).collect();
        let refs: Vec<&Actor> = adj.iter().collect();
        let set = drawn(&refs);
        // exact tie 3-3
        let tie: Vec<SealVoteV03> = adj[..3]
            .iter()
            .map(|a| vote(a, RIDE, 0x61, true))
            .chain(adj[3..].iter().map(|a| vote(a, RIDE, 0x61, false)))
            .collect();
        assert_eq!(
            adjudication_verdict_from(Some(PIN), &set, 6, &tie, &identity(0x61), RIDE),
            AdjudicationVerdict::Unresolved,
            "tie: neither side at Q'"
        );
        // 3 ok only: short of the 4-vote Q'
        let thin: Vec<SealVoteV03> = adj[..3].iter().map(|a| vote(a, RIDE, 0x61, true)).collect();
        assert_eq!(
            adjudication_verdict_from(Some(PIN), &set, 6, &thin, &identity(0x61), RIDE),
            AdjudicationVerdict::Unresolved,
            "3 valid ballots < Q' 4: fail-open"
        );
        // nobody votes
        assert_eq!(
            adjudication_verdict_from(Some(PIN), &set, 6, &[], &identity(0x61), RIDE),
            AdjudicationVerdict::Unresolved,
            "empty ballot face: fail-open"
        );
        for votes in [&tie, &thin] {
            let v = adjudication_verdict_from(Some(PIN), &set, 6, votes, &identity(0x61), RIDE);
            assert!(
                adjudication_minority(v, &drawn(&refs), &drawn(&refs)).is_empty(),
                "Unresolved condemns nobody (ok == not-ok set is the empty probe)"
            );
        }
    }

    /// Ballot discipline: a vote outside the adjudicator set, on the wrong
    /// height, on the wrong identity, or failing its signature counts on
    /// NEITHER side — none of them can manufacture a verdict.
    #[test]
    fn ballots_outside_the_verdict_discipline_do_not_count() {
        let adj: Vec<Actor> = (0x51..=0x56).map(actor).collect();
        let refs: Vec<&Actor> = adj.iter().collect();
        let set = drawn(&refs);
        // an outsider's ok vote alone would sit at 1 < Q' anyway — the
        // discipline face is that even Q' + 1 outsider ballots change
        // nothing
        let outsiders: Vec<SealVoteV03> = (0..5u8)
            .map(|i| {
                let o = actor(0xA0 + i);
                vote(&o, RIDE, 0x61, true)
            })
            .collect();
        assert_eq!(
            adjudication_verdict_from(Some(PIN), &set, 3, &outsiders, &identity(0x61), RIDE),
            AdjudicationVerdict::Unresolved,
            "five non-adjudicator ok ballots: none counts (Q' 2 unreachable)"
        );
        // wrong ride height: the votes bind H, not h+1
        let wrong_h: Vec<SealVoteV03> = adj[..5].iter().map(|a| vote(a, H, 0x61, true)).collect();
        assert_eq!(
            adjudication_verdict_from(Some(PIN), &set, 3, &wrong_h, &identity(0x61), RIDE),
            AdjudicationVerdict::Unresolved,
            "votes bound to the disputed height do not ride the h+1 face"
        );
        // wrong identity: the votes bind 0x62, the dispute is 0x61
        let wrong_id: Vec<SealVoteV03> = adj[..5].iter().map(|a| vote(a, RIDE, 0x62, true)).collect();
        assert_eq!(
            adjudication_verdict_from(Some(PIN), &set, 3, &wrong_id, &identity(0x61), RIDE),
            AdjudicationVerdict::Unresolved,
            "votes on another identity never land on this dispute"
        );
        // 4 valid + 1 broken over Q' 4: the broken face MUST not be the
        // fifth vote — with one of the four valid faces replaced by the
        // broken one only 3 valid remain and the verdict falls back to
        // Unresolved (the broken face counts nowhere)
        let mut broken = vote(&adj[0], RIDE, 0x61, true);
        broken.sig = Vec::new();
        let three_valid_plus_broken: Vec<SealVoteV03> = adj[1..4]
            .iter()
            .map(|a| vote(a, RIDE, 0x61, true))
            .chain(std::iter::once(broken.clone()))
            .collect();
        let four_valid_plus_broken: Vec<SealVoteV03> = adj[1..5]
            .iter()
            .map(|a| vote(a, RIDE, 0x61, true))
            .chain(std::iter::once(broken))
            .collect();
        assert_eq!(
            adjudication_verdict_from(
                Some(PIN),
                &set,
                6,
                &three_valid_plus_broken,
                &identity(0x61),
                RIDE
            ),
            AdjudicationVerdict::Unresolved,
            "3 valid + 1 unsigned face: the broken face counts nowhere (Q' 4 unmet)"
        );
        assert_eq!(
            adjudication_verdict_from(
                Some(PIN),
                &set,
                6,
                &four_valid_plus_broken,
                &identity(0x61),
                RIDE
            ),
            AdjudicationVerdict::WorkValid,
            "4 valid faces reach Q' 4 — the unsigned face was dead weight, not a ballot"
        );
    }

    /// The equivocating adjudicator: posting BOTH faces on the disputed
    /// identity discards its ballot on BOTH sides — ambiguity can never
    /// fabricate or inflate a verdict (the challenge channel prosecutes
    /// the signer independently).
    #[test]
    fn double_face_adjudicator_counts_nowhere() {
        let adj: Vec<Actor> = (0x51..=0x53).map(actor).collect();
        let refs: Vec<&Actor> = adj.iter().collect();
        let set = drawn(&refs);
        let mut votes = vec![
            vote(&adj[0], RIDE, 0x61, true),
            vote(&adj[0], RIDE, 0x61, false), // the same key's second face
            vote(&adj[1], RIDE, 0x61, true),
        ];
        // n' = 3 -> Q' = 2: ok counts 1 (adj0 discarded, adj1 only),
        // bad counts 0 -> Unresolved (the double face bought nothing)
        assert_eq!(
            adjudication_verdict_from(Some(PIN), &set, 3, &votes, &identity(0x61), RIDE),
            AdjudicationVerdict::Unresolved
        );
        // with a third clean ok vote the ok side reaches Q' 2 — the
        // equivocator's false face did not hold the verdict hostage
        votes.push(vote(&adj[2], RIDE, 0x61, true));
        assert_eq!(
            adjudication_verdict_from(Some(PIN), &set, 3, &votes, &identity(0x61), RIDE),
            AdjudicationVerdict::WorkValid,
            "2 clean ok ballots >= Q' 2; the discarded ballot inflated nothing"
        );
    }

    /// Pre-pin (or a ride height below the pin) the verdict is
    /// Unresolved wholesale — no adjudication regime, no verdict, no
    /// penalty, no matter what the votes say.
    #[test]
    fn pre_pin_verdict_is_unresolved_wholesale() {
        let adj: Vec<Actor> = (0x51..=0x53).map(actor).collect();
        let refs: Vec<&Actor> = adj.iter().collect();
        let set = drawn(&refs);
        let unanimous: Vec<SealVoteV03> = adj.iter().map(|a| vote(a, RIDE, 0x61, true)).collect();
        assert_eq!(
            adjudication_verdict_from(None, &set, 3, &unanimous, &identity(0x61), RIDE),
            AdjudicationVerdict::Unresolved,
            "shipped None pin: unresolved wholesale"
        );
        assert_eq!(
            adjudication_verdict_from(Some(PIN), &set, 3, &unanimous, &identity(0x61), H),
            AdjudicationVerdict::Unresolved,
            "ride height below the pin: unresolved wholesale"
        );
        assert!(adjudication_minority(
            adjudication_verdict_from(None, &set, 3, &unanimous, &identity(0x61), RIDE),
            &drawn(&refs),
            &BTreeSet::new()
        )
        .is_empty());
    }

    /// The verdict is a pure function of its inputs (round cap at the
    /// verdict face): the same votes resolve identically on every
    /// evaluation — there is no state a second evaluation could consult
    /// and no second-round answer to produce.
    #[test]
    fn the_verdict_is_pure_and_repeatable() {
        let adj: Vec<Actor> = (0x51..=0x56).map(actor).collect();
        let refs: Vec<&Actor> = adj.iter().collect();
        let set = drawn(&refs);
        let votes: Vec<SealVoteV03> = adj[..5]
            .iter()
            .map(|a| vote(a, RIDE, 0x63, true))
            .chain(std::iter::once(vote(&adj[5], RIDE, 0x63, false)))
            .collect();
        let first = adjudication_verdict_from(Some(PIN), &set, 6, &votes, &identity(0x63), RIDE);
        for _ in 0..10 {
            assert_eq!(
                adjudication_verdict_from(Some(PIN), &set, 6, &votes, &identity(0x63), RIDE),
                first,
                "ten re-evaluations, one answer — the round cap has no second face to reach"
            );
        }
        assert_eq!(first, AdjudicationVerdict::WorkValid);
    }

    /// The minority extraction inherits the set byte order (sorted
    /// addresses) and the Unresolved face condemns nobody.
    #[test]
    fn minority_extraction_is_sorted_and_fail_open() {
        let a = actor(0x51);
        let b = actor(0x52);
        let c = actor(0x53);
        let ok_side: BTreeSet<[u8; 33]> = [c.addr, a.addr].into_iter().collect();
        let not_ok_side: BTreeSet<[u8; 33]> = [b.addr].into_iter().collect();
        let wrong = adjudication_minority(AdjudicationVerdict::WorkValid, &ok_side, &not_ok_side);
        assert_eq!(wrong, vec![b.addr]);
        let wrong = adjudication_minority(AdjudicationVerdict::WorkInvalid, &ok_side, &not_ok_side);
        let mut want = vec![a.addr, c.addr];
        want.sort();
        assert_eq!(wrong, want, "sorted byte order, not insertion order");
        assert!(adjudication_minority(AdjudicationVerdict::Unresolved, &ok_side, &not_ok_side)
            .is_empty());
    }
}

/// The phase-2/3 pure faces the auditor's replay mirrors (the mirror line's
/// unit suite, ported onto the canonical contract names): the committee
/// size, the quorum, the weighted settle, the miss ladder, the graded
/// dispute penalties, the map-taking eligible count/table pair and the
/// status point check. The shipped pins are `None`, so every call site
/// takes the legacy branch — these tests drive the height-free formulas
/// directly and the `Some(a)` semantics through the `_from`/pin-taking
/// cores without touching the shipped constants (the established
/// convention).
#[cfg(test)]
mod verifier_mirror_capability_tests {
    use super::*;
    use crate::gov::apply_bps;
    use crate::state_v03::{
        eligible_count_at_lock_maps, eligible_status_ok_at, eligible_table_at_lock_maps,
    };
    use std::collections::{BTreeMap, BTreeSet};

    /// valid address bytes (ver 0x01 + 32 identity bytes) — the shared
    /// tests-module helper shape, module-private there.
    fn fixed_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = tag;
        }
        a
    }

    /// The shipped dials (doc 61 + the owner-ruled height): the three
    /// pins armed at h6000 (owner "follow the actual" ruling 2027-01-01
    /// 19:48: the fleet certified lineage carries 6000), the ladder
    /// constants, the seat ceiling, the
    /// graded bps faces and the lock-age floor pinned at their exact
    /// values.
    #[test]
    fn armed_pins_match_doc61() {
        assert_eq!(VERIFIER_MIN_LOCK_HEIGHT, Some(6000));
        assert_eq!(VERIFY_DRAW_HEIGHT, Some(6000));
        assert_eq!(VERIFY_DISPUTE_HEIGHT, Some(6000));
        assert_eq!(VERIFIER_MIN_LOCK_BASE, 16_000_000_000u128);
        assert_eq!(MIN_LOCK_STEP, 50);
        assert_eq!(MIN_LOCK_STEP_MAX, 5);
        assert_eq!(VERIFY_COMMITTEE_N_MAX, 9);
        assert_eq!(DISPUTE_MINORITY_FIRST_BPS, 5_000);
        assert_eq!(DISPUTE_MINORITY_FULL_BPS, 10_000);
        assert_eq!(LOCK_AGE_MIN, 64);
    }

    /// The two-branch activation cores: `None` never activates, the pin
    /// boundary is inclusive at `Some(a)`.
    #[test]
    fn activation_pairs_are_two_branch() {
        for (from, at, shipped) in [
            (
                min_lock_ladder_active_from as fn(Option<u64>, u64) -> bool,
                min_lock_ladder_active_at as fn(u64) -> bool,
                VERIFIER_MIN_LOCK_HEIGHT,
            ),
            (
                verify_draw_active_from as fn(Option<u64>, u64) -> bool,
                verify_draw_active_at as fn(u64) -> bool,
                VERIFY_DRAW_HEIGHT,
            ),
            (
                verify_dispute_active_from as fn(Option<u64>, u64) -> bool,
                verify_dispute_active_at as fn(u64) -> bool,
                VERIFY_DISPUTE_HEIGHT,
            ),
        ] {
            assert!(!from(None, 0));
            assert!(!from(None, u64::MAX));
            assert!(!from(Some(750), 749));
            assert!(from(Some(750), 750));
            assert!(!from(Some(751), 750));
            // the shipped face agrees with the shipped constant
            assert_eq!(at(0), from(shipped, 0));
            assert_eq!(at(u64::MAX), from(shipped, u64::MAX));
        }
    }

    /// The single-step ladder component the carry and the replay mirror
    /// share: one baseline at 0..=49 eligible, a doubling per full step,
    /// the hard cap at [`MIN_LOCK_STEP_MAX`] no matter how large the count.
    #[test]
    fn ladder_component_doubles_every_step_and_caps() {
        assert_eq!(min_lock_ladder_from_eligible(0), VERIFIER_MIN_LOCK_BASE);
        assert_eq!(min_lock_ladder_from_eligible(49), VERIFIER_MIN_LOCK_BASE);
        assert_eq!(min_lock_ladder_from_eligible(50), VERIFIER_MIN_LOCK_BASE << 1);
        assert_eq!(min_lock_ladder_from_eligible(99), VERIFIER_MIN_LOCK_BASE << 1);
        assert_eq!(
            min_lock_ladder_from_eligible(250),
            VERIFIER_MIN_LOCK_BASE << 5
        );
        assert_eq!(
            min_lock_ladder_from_eligible(10_000),
            VERIFIER_MIN_LOCK_BASE << 5
        );
        assert_eq!(
            min_lock_ladder_from_eligible(usize::MAX),
            VERIFIER_MIN_LOCK_BASE << 5,
            "the step cap holds no matter how large the eligible count grows"
        );
    }

    /// The §8.2#2 only-up ratchet lives in the CARRY composition: a
    /// collapsed eligible set cannot pull the floor below the carried
    /// value, and a larger ladder value wins over a smaller carry.
    #[test]
    fn carry_ratchet_never_walks_down() {
        // a valid address face (ver 0x01 + a distinct 32B identity), the
        // shared tests-module helper shape
        let addr = |i: usize| {
            let mut a = [0u8; 33];
            a[0] = 0x01;
            a[1] = 0x07; // flavor: disjoint from the other fixtures
            let le = (i as u32).to_le_bytes();
            a[2..6].copy_from_slice(&le);
            a
        };
        let mut carry = MinLockCarry {
            value: 512_000_000_000,
        };
        let st = crate::state_v03::StateV03::default();
        carry.step_from(Some(0), None, &st, 1);
        assert_eq!(
            carry.value, 512_000_000_000,
            "empty table: shift 0 (16G) loses to the carried 512G"
        );
        let mut rich = crate::state_v03::StateV03::default();
        for i in 0..600 {
            rich.locked.insert(addr(i), VERIFIER_MIN_LOCK);
        }
        let mut low = MinLockCarry {
            value: VERIFIER_MIN_LOCK as u128,
        };
        low.step_from(Some(0), None, &rich, 1);
        assert_eq!(
            low.value,
            VERIFIER_MIN_LOCK_BASE << 5,
            "600 eligible: the capped ladder face wins over the legacy seed"
        );
    }

    /// N(h) face: the floor 3, the /4 growth, the cap 9 — doc 61 §8.1#1's
    /// own examples (12 -> 3, 20 -> 5, 36+ -> 9) pinned verbatim.
    #[test]
    fn draw_size_floor_growth_and_cap() {
        assert_eq!(committee_size_for(0), 3);
        assert_eq!(committee_size_for(3), 3);
        assert_eq!(committee_size_for(8), 3);
        assert_eq!(committee_size_for(12), 3);
        assert_eq!(committee_size_for(13), 4);
        assert_eq!(committee_size_for(16), 4);
        assert_eq!(committee_size_for(20), 5);
        assert_eq!(committee_size_for(32), 8);
        assert_eq!(committee_size_for(33), 9);
        assert_eq!(committee_size_for(36), 9);
        assert_eq!(committee_size_for(10_000), 9);
        // the u64 edge: the saturating ceil keeps the growth overflow-safe
        assert_eq!(committee_size_for(usize::MAX), 9);
    }

    /// Q(h) face: max(2, ceil(2N/3)) — 3 -> 2, 4 -> 3, 5 -> 4, 9 -> 6;
    /// degenerate sizes keep the shipped legacy floor of 2.
    #[test]
    fn quorum_scales_with_the_committee() {
        assert_eq!(quorum_for(3), 2);
        assert_eq!(quorum_for(4), 3);
        assert_eq!(quorum_for(5), 4);
        assert_eq!(quorum_for(6), 4);
        assert_eq!(quorum_for(8), 6);
        assert_eq!(quorum_for(9), 6);
        assert_eq!(quorum_for(0), 2);
        assert_eq!(quorum_for(1), 2);
        assert_eq!(quorum_for(usize::MAX), 6_148_914_691_236_517_205);
    }

    /// w_i face: 16 VIDI per unit, cap 16 (= 256 VIDI of power).
    #[test]
    fn payout_weight_unit_and_cap() {
        assert_eq!(verify_payout_weight(0), 0);
        assert_eq!(verify_payout_weight((VERIFY_PAYOUT_UNIT - 1) as u64), 0);
        assert_eq!(verify_payout_weight(VERIFY_PAYOUT_UNIT as u64), 1);
        assert_eq!(verify_payout_weight(48 * 1_000_000_000), 3);
        assert_eq!(verify_payout_weight(256 * 1_000_000_000), 16);
        assert_eq!(verify_payout_weight(u64::MAX), 16);
        assert_eq!(VERIFY_PAYOUT_UNIT, 16_000_000_000u128);
        assert_eq!(VERIFY_PAYOUT_WEIGHT_CAP, 16);
    }

    /// The weighted settle: floor shares, remainder burns, exact
    /// conservation; equal weights reduce to the legacy work-proportional
    /// split bit for bit; zero/empty weights burn the whole budget.
    #[test]
    fn weighted_payout_conserves_exactly() {
        let mut w = BTreeMap::new();
        let a = fixed_addr(0x0A);
        let b = fixed_addr(0x0B);
        let c = fixed_addr(0x0C);
        // 1:3:5 over a budget that divides evenly: 9 * 1G shares = 1G each unit
        w.insert(a, 1u64);
        w.insert(b, 3u64);
        w.insert(c, 5u64);
        let (paid, burned) = verify_weighted_payout(9_000_000_000, &w);
        assert_eq!(paid[&a], 1_000_000_000);
        assert_eq!(paid[&b], 3_000_000_000);
        assert_eq!(paid[&c], 5_000_000_000);
        assert_eq!(burned, 0);
        // floor dust burns: budget 10 over 1:3:5 -> 1, 3, 5 paid, 1 burns
        let (paid, burned) = verify_weighted_payout(10, &w);
        assert_eq!(paid[&a], 1);
        assert_eq!(paid[&b], 3);
        assert_eq!(paid[&c], 5);
        assert_eq!(burned, 1);
        // paid + burned == budget, exactly, on a dust-heavy split
        let sum: u64 = paid.values().sum();
        assert_eq!(sum + burned, 10);
        // equal weights = the legacy work-proportional face bit for bit:
        // three signers of work 1 over the same budget
        let mut equal = BTreeMap::new();
        equal.insert(a, 1u64);
        equal.insert(b, 1u64);
        equal.insert(c, 1u64);
        let budget = coinbase_for(800).1;
        let (paid, burned) = verify_weighted_payout(budget, &equal);
        let mut legacy = BTreeMap::new();
        for addr in [&a, &b, &c] {
            let share = (budget as u128) * 1 / 3;
            if share > 0 {
                legacy.insert(*addr, share as u64);
            }
        }
        assert_eq!(paid, legacy);
        assert_eq!(
            burned as u128 + paid.values().map(|&v| v as u128).sum::<u128>(),
            budget as u128
        );
        // zero total weight and an empty table both burn everything
        let mut zero = BTreeMap::new();
        zero.insert(a, 0u64);
        let (paid, burned) = verify_weighted_payout(5_000_000_000, &zero);
        assert!(paid.is_empty());
        assert_eq!(burned, 5_000_000_000);
        let (paid, burned) = verify_weighted_payout(5_000_000_000, &BTreeMap::new());
        assert!(paid.is_empty());
        assert_eq!(burned, 5_000_000_000);
    }

    /// The graded penalty faces: first offense half + strike, repeat full
    /// + blacklist (§8.1#4), atoms = basis x bps / 10000 floor through the
    /// shared [`apply_bps`] arithmetic.
    #[test]
    fn dispute_penalty_grading_and_atoms() {
        assert_eq!(dispute_penalty_bps(0), 5000);
        assert_eq!(dispute_penalty_bps(1), 10_000);
        assert_eq!(dispute_penalty_bps(255), 10_000);
        assert!(!dispute_repeats_offense(0));
        assert!(dispute_repeats_offense(1));
        assert!(dispute_repeats_offense(255));
        // half of 40G holdings = 20G; full = 40G
        let balance = 10_000_000_000u64;
        let locked = 20_000_000_000u64;
        let unlocking = 10_000_000_000u64;
        let base = balance + locked + unlocking;
        assert_eq!(apply_bps(base, dispute_penalty_bps(0)), 20_000_000_000);
        assert_eq!(apply_bps(base, dispute_penalty_bps(1)), 40_000_000_000);
        // dust floor: 1-atom basis at 5000 -> 0 (floor), at full -> the atom
        assert_eq!(apply_bps(1, 5000), 0);
        assert_eq!(apply_bps(1, 10_000), 1);
    }

    /// The D(c) escalation table (the A-case face): the shared
    /// [`suspension_duration_for_triggers`] maps the POST-increment
    /// LIFETIME trigger count to the duration — base 64 at the first
    /// trigger, doubling per lifetime trigger, cap 4096 from the seventh
    /// on, u64::MAX included. The window constants keep their ruled
    /// values (the trigger determination still walks three in-window
    /// misses over the stake-gate window), and the flat 1-VIDI fine
    /// never escalates with the duration — it debits from the BALANCE
    /// ONLY (B4-17 ruling).
    #[test]
    fn suspension_duration_doubles_per_lifetime_trigger_and_caps() {
        assert_eq!(STAKE_GATE_WINDOW_W, 20);
        assert_eq!(MISS_TRIGGER_COUNT, 3);
        assert_eq!(MISS_SUSPEND_BASE, 64);
        assert_eq!(MISS_SUSPEND_CAP, 4096);
        assert_eq!(MISS_FINE_ATOMS, 1_000_000_000);
        assert_eq!(64u64 << 6, MISS_SUSPEND_CAP, "the shift cap is exact");
        let expect = [64u64, 128, 256, 512, 1024, 2048, 4096, 4096];
        for (i, d) in expect.iter().enumerate() {
            let c = i as u64 + 1;
            assert_eq!(
                suspension_duration_for_triggers(c),
                *d,
                "D(c={c}) doubles per lifetime trigger"
            );
        }
        assert_eq!(
            suspension_duration_for_triggers(u64::MAX),
            4096,
            "the cap holds"
        );
        // the fine reads the BALANCE ONLY (B4-17 ruling): a rich balance
        // pays flat 1 VIDI, a dust balance pays what it holds, and locked
        // stake is NEVER a fine source — the signature takes the balance
        // alone
        assert_eq!(verify_miss_fine_atoms(50_000_000_000), 1_000_000_000);
        assert_eq!(verify_miss_fine_atoms(7), 7);
        assert_eq!(verify_miss_fine_atoms(0), 0);
    }

    /// The map-taking eligible pair: the count and the table walk ONE
    /// closure, so threshold, suspension lapse and blacklist faces all
    /// hold identically on both forms, and the leaves arm only behind the
    /// dispute pin (two-regime reduction: a dormant pin ignores even
    /// non-empty maps).
    #[test]
    fn eligible_table_matches_count_and_excludes_leaves() {
        let mut locked = BTreeMap::new();
        let a = fixed_addr(0x0A);
        let b = fixed_addr(0x0B);
        let c = fixed_addr(0x0C);
        let d = fixed_addr(0x0D);
        locked.insert(a, 16_000_000_000);
        locked.insert(b, 15_999_999_999); // one atom below the floor
        locked.insert(c, 32_000_000_000);
        locked.insert(d, 1_000_000_000);
        let mut suspended = BTreeMap::new();
        suspended.insert(a, 110u64);
        let mut blacklist = BTreeSet::new();
        blacklist.insert(c);
        let locked_since = BTreeMap::new();
        let pin = Some(100u64);
        for at in [100u64, 109, 110, 500] {
            let table =
                eligible_table_at_lock_maps(
                &locked,
                16_000_000_000,
                at,
                pin,
                false,
                &suspended,
                &blacklist,
                &locked_since,
                None,
            );
            assert_eq!(
                table.len() as u64,
                eligible_count_at_lock_maps(
                &locked,
                16_000_000_000,
                at,
                pin,
                false,
                &suspended,
                &blacklist,
                &locked_since,
                None,
            ),
                "count must be the table's length at height {at}"
            );
            assert!(!table.contains_key(&b));
            assert!(!table.contains_key(&d));
            assert!(!table.contains_key(&c), "blacklisted never in the table");
            if at < 110 {
                assert!(!table.contains_key(&a), "suspended active at {at}");
            } else {
                assert!(table.contains_key(&a), "suspension lapsed at {at}");
            }
        }
        // the two-regime reduction at the caller's pin: a dormant dispute
        // pin reads NO leaf — the pure threshold count despite non-empty maps
        assert_eq!(
            eligible_count_at_lock_maps(
                &locked,
                16_000_000_000,
                500,
                None,
                false,
                &suspended,
                &blacklist,
                &locked_since,
                None,
            ),
            2
        );
    }

    /// The status arm of the one eligible predicate: suspended until the
    /// lapse height (inclusive), blacklisted forever, everyone else passes;
    /// empty leaves pass everything (two-regime reduction).
    #[test]
    fn draw_admission_rejects_suspended_and_blacklisted() {
        let mut suspended = BTreeMap::new();
        let a = fixed_addr(0x1A);
        let x = fixed_addr(0x1B);
        suspended.insert(a, 110u64);
        let mut blacklist = BTreeSet::new();
        blacklist.insert(x);
        assert!(!eligible_status_ok_at(&a, 109, &suspended, &blacklist));
        assert!(eligible_status_ok_at(&a, 110, &suspended, &blacklist));
        assert!(!eligible_status_ok_at(&x, 1_000, &suspended, &blacklist));
        let ghost = fixed_addr(0x1C);
        assert!(eligible_status_ok_at(&ghost, 0, &suspended, &blacklist));
        assert!(eligible_status_ok_at(
            &a,
            0,
            &BTreeMap::new(),
            &BTreeSet::new()
        ));
    }

    /// The raw lock-age arm (the gate's final arithmetic): exactly
    /// LOCK_AGE_MIN blocks of age passes, one block short fails, a missing
    /// establishment row is corrupt state — fail-closed, and a
    /// future-dated row cannot pass (checked subtraction).
    #[test]
    fn lock_age_floor_is_fail_closed_at_the_boundary() {
        let mut st = crate::state_v03::StateV03::default();
        let x = fixed_addr(0x1E);
        let y = fixed_addr(0x1F);
        st.locked_since.insert(x, 36u64);
        st.locked_since.insert(y, 37u64);
        assert!(lock_age_floor_ok(&st, &x, 100));
        assert!(!lock_age_floor_ok(&st, &y, 100));
        let ghost = fixed_addr(0x20);
        assert!(!lock_age_floor_ok(&st, &ghost, 100));
        st.locked_since.insert(ghost, 200u64);
        assert!(!lock_age_floor_ok(&st, &ghost, 100));
    }
}
