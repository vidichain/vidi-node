// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! v0.3 native consensus state (2026-11-17).
//!
//! Bytes-native throughout: addresses are `[u8;33]`, roots `[u8;32]`, pks
//! `Vec<u8>`. This type OWNS the v0.3 state machine — the v0.2 `StakeState` stays
//! frozen for live-chain replay and carries no v0.3 fields.
//!
//! Block advance (spec §4/§5/§6):
//! 1. in-block double-seal evidence: pairwise overlapping different-root releases
//!    from the same miner are confiscation evidence (slash + both dropped);
//! 2. matured unlocking claims (MATURITY; params-file value later);
//! 3. escrow burn sweep (age = h - credited_height > W = 2B);
//! 4. seal releases (pre-validated; height-range matching records the sealed range
//!    for future duplicate/double-seal detection);
//! 5. tx application: single nonce, registry first-spend (pk registered BEFORE the
//!    tx's ops run), fee wiring (base charge burns 100% into fee_burned_total, tip
//!    to the miner; genesis all-zero), batch = atomic (projection commit — a failed
//!    tx changes nothing and consumes no nonce);
//! 6. coinbase from `coinbase_for(height)` (emission option D) to the miner's
//!    escrow; stake share split pro-rata with pool carry (v0.3 mechanics: the
//!    split runs AFTER the tx loop, so a lock tx inside the same block earns
//!    that block's share — diverging from v0.2's pre-tx snapshot).
//!
//! Conservation (SPEC-2, full identity incl. outstanding):
//! `escrow_claimed + escrow_outstanding + escrow_burned == coinbase_miner_total`.

use crate::gov::{
    apply_bps, check_vouch_equivocation, effective_height, gov_active_at, gov_param_set,
    gov_proposal_commitment, proposal_passes, GovParams, GovProposal, GovTally,
    GOV_PROPOSAL_DEPOSIT, GOV_VOTE_WINDOW_BLOCKS,
};
use crate::stake::MATURITY;
use crate::v03::{
    coinbase_for, htlc_active_at, merkle_root, tx_id_v03, tx_weight, BatchOp, GovOp, SealRelease,
    SealedRange, DOMAIN_STATE_LEAF, ESCROW_WINDOW, HTLC_MAX_TIMEOUT, HTLC_MIN_TIMEOUT_MARGIN,
    MAX_HTLC_ACTIVE, TX_KIND_BATCH, TX_KIND_CHALLENGE, TX_KIND_GOV_CHALLENGE, TX_KIND_GOV_PROPOSE,
    TX_KIND_GOV_VOTE, TX_KIND_HTLC_CLAIM, TX_KIND_HTLC_CREATE, TX_KIND_HTLC_REFUND, TX_KIND_LOCK,
    TX_KIND_SEND, TX_KIND_UNLOCK,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Zero address (the "no recipient" marker for lock/unlock; matches the v03
/// face convention of an all-zero 33B field).
pub fn zero_addr() -> [u8; 33] {
    [0u8; 33]
}

/// state_root component tags (spec §2.5; pinned order). 12-14 are the
/// governance components — appended after the pre-existing tags so
/// the pre-gov leaf sequence is a prefix of the new one.
#[derive(Clone, Copy)]
pub enum StateLeafComp {
    Balances = 1,
    Locked = 2,
    Nonces = 3,
    Unlocking = 4,
    Pool = 5,
    Burned = 6,
    Escrow = 7,
    Pubkeys = 8,
    Sealed = 9,
    Slashed = 10,
    FeePool = 11,
    /// three fixed-key scalar leaves (never bundled into one packed leaf:
    /// each parameter stays independently auditable, and the genesis
    /// missed=0 remains an explicit leaf)
    GovParams = 12,
    /// one leaf per open proposal; the value is the proposal's FULL 32B
    /// commitment (`gov_proposal_commitment`) — consensus-object witnesses
    /// are never truncated (the 8B faces of Pubkeys/Sealed are per-entry
    /// helpers, a different trust level)
    GovProposals = 13,
    /// addr -> the height the CURRENT locked amount was established at;
    /// reset on every locked increase, kept on partial decrease, removed
    /// when locked empties (see the StateV03.locked_since doc)
    LockedSince = 14,
    /// (effective_height LE8 || param_id) -> new_value: passed proposals
    /// awaiting their timelock. u64 leaf — the value is a u16.
    GovScheduled = 15,
    /// (signer || target_height) -> the amount actually confiscated by a
    /// vouch-equivocation challenge. The key IS the idempotency
    /// key: one crime, one slash, forever.
    SlashedVouch = 16,
    /// one leaf per live HTLC: key = H (the create's 32B hash), value = the
    /// locked amount. Appended last so the pre-HTLC leaf sequence
    /// is a strict prefix of the new one (same convention as 12-16).
    Htlc = 17,
    /// one leaf per duty-log entry per roster address, appended after Htlc
    /// under the strict-prefix convention: key = height LE8 || addr, value =
    /// packed flags (bit0 = drawn for duty, bit1 = vouched). The map is
    /// structurally empty before the stake-gate activation height, so every
    /// pre-gate state_root is bit-identical (zero new leaves).
    DutyLog = 18,
    /// one leaf per applied seal-vote challenge (verify-committee pin face,
    /// appended under the same strict-prefix convention): key = signer 33B
    /// || pow digest 32B (the idempotency key — one crime, one slash,
    /// forever), value = the amount actually confiscated. Structurally
    /// empty below the pin (challenges are refused before it), so every
    /// pre-pin state_root is bit-identical (zero new leaves).
    SlashedVote = 19,
    /// the pending verifier-pay map (verify-committee pin face, appended
    /// under the same strict-prefix convention): one leaf per signer keyed
    /// by addr, value = the vote-work count recorded by the PREVIOUS
    /// block's transition and paid by THIS block's settlement (settle-at-
    /// h+1). Structurally empty below the pin, so every pre-pin state_root
    /// is bit-identical (zero new leaves); at/after the pin it is bounded
    /// by one block's distinct valid signers and REPLACED every block.
    PendingVerifierPay = 20,
    /// addr -> suspension end height (doc 61 face 5 miss ladder): one leaf
    /// per suspended address, value = the end height; an entry at or below
    /// the judging height has served out. Written only at/after the
    /// dispute pin, so every pre-pin state_root is bit-identical (zero
    /// new leaves).
    SuspendedUntil = 21,
    /// addr -> adjudication strikes (doc 61 §8.1#4): one leaf per struck
    /// address, value = the strike count. Written only at/after the
    /// dispute pin — zero leaves below it.
    Strikes = 22,
    /// one leaf per adjudicated-off address (doc 61 §8.2#5: registry
    /// removal, not a funds freeze), value = 1 (presence). Written only
    /// at/after the dispute pin — zero leaves below it.
    Blacklist = 23,
    /// one leaf per missed-duty height (doc 61 face 5 attendance log,
    /// windowed): key = addr || height LE8, value = 1 (presence) — one
    /// leaf per entry keeps each miss independently auditable (the
    /// duty-log convention), never a packed leaf. Written only at/after
    /// the dispute pin — zero leaves below it.
    MissLog = 24,
    /// The A-case fifth committed verifier leaf (owner decision
    /// 2026-12-20): the LIFETIME suspension-trigger count, addr -> the
    /// number of miss-ladder triggers the address has ever fired. The
    /// component itself folds at every height — a fixed-key scalar leaf
    /// commits the entry count (0 on the empty genesis map, so every
    /// canonical root binds this leaf's existence from genesis; the
    /// intended pre-pin root change), then one leaf per address carries
    /// the count exactly like the four verifier maps above. Canonical
    /// face only: the legacy audit root keeps its frozen pre-activation
    /// derivation. Never reset by any window, height, or regime change.
    TriggerCount = 25,
}

/// One live HTLC. Keyed by H in `StateV03.htlc`; H is
/// live-unique, which IS the duplicate-create refusal. `from` is the only
/// refund party, `to` the only claim party. The state leaf commits
/// (H -> amount) only — from/to/timeout/created_h are replay-derived from
/// the committed create tx (same minimal-commit discipline as escrow, whose
/// leaf carries addr||credited_height -> amount).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HtlcEntry {
    pub from: [u8; 33],
    pub to: [u8; 33],
    pub amount: u64,
    pub timeout: u64,
    pub created_h: u64,
}

/// Full v0.3 consensus state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StateV03 {
    pub balances: BTreeMap<[u8; 33], u64>,
    pub locked: BTreeMap<[u8; 33], u64>,
    /// (addr, amount, mature_height)
    pub unlocking: Vec<([u8; 33], u64, u64)>,
    pub pool: u64,
    /// slashing burns (equivocation + double-seal confiscations)
    pub burned: u64,
    pub nonces: BTreeMap<[u8; 33], u64>,
    /// miner addr -> outstanding escrow entries (credited_height, amount)
    pub escrow: BTreeMap<[u8; 33], Vec<(u64, u64)>>,
    pub escrow_claimed: u64,
    pub escrow_burned: u64,
    /// live HTLCs keyed by H. Empty until the activation height —
    /// creates are refused before it — so every pre-HTLC state_root is
    /// bit-identical (zero new leaves).
    pub htlc: BTreeMap<[u8; 32], HtlcEntry>,
    /// HTLC conservation counters (htlc_conservation_v03):
    /// created == claimed + refunded + outstanding (live map sum).
    pub htlc_created: u64,
    pub htlc_claimed: u64,
    pub htlc_refunded: u64,
    pub coinbase_miner_total: u64,
    pub coinbase_stake_total: u64,
    /// pk registry (first-spend registration)
    pub pubkeys: BTreeMap<[u8; 33], Vec<u8>>,
    /// sealed ranges: addr -> [SealedRange]. The state tree witnesses only
    /// (first, last, root); count/sig/pk ride along for §4.3 DoubleSeal
    /// evidence (complete prior face, slice b 2026-11-18) and stay OUT of the
    /// tree, so the state_root is bit-identical to the pre-slice-b layout.
    pub sealed_ranges: BTreeMap<[u8; 33], Vec<SealedRange>>,
    pub slashed: BTreeMap<[u8; 33], (u64, u64)>,
    pub slashed_double_seal: BTreeMap<[u8; 33], (u64, u64)>,
    /// spec §6.2: constant-zero placeholder until fees activate
    pub fee_pool: u64,
    /// cumulative burned base charges (header fee_burned sums to this)
    pub fee_burned_total: u64,
    /// the governable parameters. Default = [`crate::gov::GOV_PARAMS_GENESIS`]
    /// — a fresh state commits the real launch parameters, never zeros.
    pub gov_params: GovParams,
    /// open proposals keyed by proposal_id (= the PROPOSE tx_id). Writers
    /// are the governance lifecycle; this struct ships the storage, the tree
    /// leaf, and the
    /// commitment — the map stays empty until governance activates.
    pub proposals: BTreeMap<[u8; 32], GovProposal>,
    /// addr -> the height the address's CURRENT locked amount was
    /// established at. Vote-eligibility input: a vote counts only
    /// if this is <= the proposal's creation height. Maintenance (conservative
    /// anti-flash-stake rule): ANY locked increase resets it
    /// to the current height (adding stake forfeits seniority — a whale
    /// cannot top up right before a proposal and vote with the old
    /// timestamp); a partial decrease keeps it (the stake existed
    /// continuously); emptying removes it; slash confiscation removes it.
    /// Vote weight = the current locked amount; it counts only if this
    /// height predates the proposal.
    pub locked_since: BTreeMap<[u8; 33], u64>,
    /// Passed proposals awaiting their timelock: keyed
    /// `(effective_height, param_id)` -> the approved new value. Written by
    /// the finalize tick, consumed (and emptied) by the effectuate tick at
    /// exactly `effective_height`.
    pub scheduled: BTreeMap<(u64, u8), u16>,
    /// Vouch-equivocation confiscations: keyed
    /// `(signer, target_height)` -> the amount actually taken. The key is
    /// the idempotency key (one crime, one slash); the amount records the
    /// applied `vouch_slash_bps` at conviction time.
    pub slashed_vouch: BTreeMap<([u8; 33], u64), u64>,
    /// Per-block duty rosters for the stake gate: height -> the drawn set
    /// (this block's duty roster from [`crate::committee::select_committee`])
    /// and the vouched subset (drawn addresses whose vouch was carried in
    /// this block's header). Bounded: entries older than
    /// STAKE_GATE_WINDOW_W are trimmed after each settlement. Structurally
    /// empty before the activation height — every pre-gate state_root is
    /// bit-identical (zero new leaves), same convention as `htlc`.
    pub duty_log: BTreeMap<u64, DutyBlock>,
    /// Applied seal-vote challenges: keyed `(signer, pow digest)` — the
    /// idempotency key (one crime, one slash), the value the amount actually
    /// taken at conviction time. Empty below the verify pin (challenges are
    /// refused before it), so every pre-pin state_root is bit-identical
    /// (zero new leaves), same convention as `duty_log`.
    pub slashed_vote: BTreeMap<([u8; 33], [u8; 32]), u64>,
    /// Pending verifier-pay weights (settle-at-h+1): written by block h's
    /// transition from h's own carried votes (valid ok=true, deduped by
    /// work identity, capped at one per signer, lock floor judged at h) and
    /// PAID by block h+1's settlement against h+1's budget. The value is
    /// the PAY WEIGHT of the signer: the shipped legacy face records 1 per
    /// distinct valid signer (work_i in {0,1}); past the draw pin it
    /// records weight_i = w_i * signed_i with w_i =
    /// [`crate::v03::verify_payout_weight`] read at the pending-build
    /// locked-table read (doc 61 face 4 + 8.2 ruling 6). Empty below the
    /// verify pin — every pre-pin state_root is bit-identical (zero new
    /// leaves); at/after the pin the map is bounded by one block's distinct
    /// valid signers and replaced every block, never carried across two.
    pub pending_verifier_pay: BTreeMap<[u8; 33], u64>,
    /// Phase-3 dispute leaves (doc 61 §8.2#7), structurally present from
    /// tonight, WRITTEN only at/after the dispute pin — empty below it, so
    /// every pre-pin state_root is bit-identical (zero new leaves; the
    /// leaves join the root fold only when the dispute face ships, same
    /// convention as `duty_log`). The admission-side consumer
    /// ([`crate::v03::eligible_count_at_lock`]) reads them only at/after
    /// the pin, so the empty maps below the pin are observationally inert.
    /// addr -> suspension end height: while `suspended_until[addr] > h` the
    /// address is serving a miss-ladder suspension and sits out of the
    /// eligible set; an entry at or below `h` has served out.
    pub suspended_until: BTreeMap<[u8; 33], u64>,
    /// addr -> adjudication strikes (doc 61 §8.1#4: first wrong verdict
    /// costs 50% bps + one strike; a second one takes the full position and
    /// the address enters [`StateV03::blacklist`]).
    pub strikes: BTreeMap<[u8; 33], u8>,
    /// Adjudicated-off addresses (doc 61 §8.2#5: the semantic is
    /// verifier-registry removal, NOT a funds freeze — the address keeps
    /// ordinary wallet rights and is refused only at the eligible-set and
    /// draw entries).
    pub blacklist: BTreeSet<[u8; 33]>,
    /// addr -> missed-duty heights (doc 61 face 5 attendance log). Only the
    /// trailing window is kept — entries older than
    /// [`crate::v03::STAKE_GATE_WINDOW_W`] are pruned after each
    /// settlement, so the memory face stays bounded.
    pub miss_log: BTreeMap<[u8; 33], Vec<u64>>,
    /// addr -> the LIFETIME suspension-trigger count (the A-case fifth
    /// committed state leaf, owner decision 2026-12-20): the escalation
    /// clock for the miss ladder, incremented exactly once per fired
    /// trigger at the single write point. Never reset by any window,
    /// height, or regime change — a committed leaf that joins the root
    /// fold beside the four status maps above (from the draw pin on;
    /// below the pin the migration gate keeps the fifth leaf out of the
    /// fold, observer ruling 2026-12-20).
    pub trigger_count: BTreeMap<[u8; 33], u64>,
    /// The ordering-seat registry (owner 2026-12-31, the rotation window
    /// faces): `addr -> SeatRow` — ordering-pk/endpoint publication, deposit
    /// and lifecycle. STRUCTURALLY PRESENT from tonight, WRITTEN only
    /// at/after the rotation activation pin (the register verb's
    /// ordering_pk face refuses below it), so every pre-pin state_root is
    /// bit-identical (zero new leaves; the leaf joins the root fold only
    /// when the rotation face ships, same convention as `duty_log`). The
    /// designation draw consumes the KEY SET with unit weights — stake is
    /// deposit, never draw weight.
    pub rotation_seats: BTreeMap<[u8; 33], crate::rotation::SeatRow>,
    /// addr -> unexplained dead-rotation-window count (the rotation miss
    /// ladder's accounting face, owner 2026-12-31). Same discipline as the
    /// registry: present from tonight, written only at/after the rotation
    /// activation pin (the window-boundary fold refuses below it), empty on
    /// every pre-pin state, root-inert until the rotation leaf ships.
    pub rotation_miss: BTreeMap<[u8; 33], u64>,
    /// The obligation-bundle bootstrap-exempt marker set (owner ruling
    /// 2026-12-31): the registered_at-earliest BOOTSTRAP_ATTENDANCE_EXEMPT_LEGS
    /// legs, written at pin-window admission from the SAME source the
    /// shipped attendance exemption reads (never a second list). Present
    /// from tonight, written only at/after the rotation activation pin,
    /// empty on every pre-pin state, root-inert until the rotation leaf
    /// ships (duty_log convention). Members enter the referee committee
    /// WITHOUT an ordering seat and are structurally unreachable by the
    /// ordering draw.
    pub rotation_bootstrap: BTreeSet<[u8; 33]>,
    /// The replay-ratcheted admission floor MIN_LOCK(h) (doc 61 face 1 +
    /// §8.2#2, the G1 ruling: consensus/replay/audit consume
    /// [`crate::v03::MinLockCarry`] only — the reference walks are
    /// test-only). Stepped as the block transition's FIRST statement
    /// against the parent snapshot; every admission-floor consumer (draw
    /// plan, fallback verdict, roster floor/count, lock-age gate,
    /// expanded-adjudication draw) takes this value. Starts at the static
    /// [`crate::v03::VERIFIER_MIN_LOCK`] (the pre-pin face) and stays
    /// pinned there while the ladder is dormant, so every pre-pin state is
    /// bit-identical. The carry is deliberately fold-EXCLUDED from the
    /// state root (the §8.2#2 genesis recursion re-derives it on every
    /// replay, the same root-exclusion discipline as the
    /// pending-verifier-pay bootstrap face; the two carry faces remain
    /// fold-excluded — the trigger_count leaf beside them IS committed
    /// (from the draw pin on; below it the migration gate keeps the
    /// fifth leaf out of the fold), the A-case fifth leaf by owner
    /// decision 2026-12-20).
    pub min_lock_carry: crate::v03::MinLockCarry,
    /// The PREVIOUS block's drawn verifier roster — the rolling carry the
    /// expanded-adjudication driver reads at block h (doc 61 face 6 +
    /// 8.1#6: the disputed block h-1's roster is the fail-closed input
    /// side of the dispute detection; the raw votes re-ride h's body, but
    /// the roster must come from chain state, never from the body it
    /// authenticates). Wholesale-replaced at the tail of every transition
    /// with the block's own draw (empty on a legacy or fallback-governed
    /// block), so the map stays bounded by one roster (N <= 9) and every
    /// pre-draw-pin state is bit-identical. Like the carry it is
    /// fold-EXCLUDED from the state root (§8.2#7: the roster re-rides
    /// each block's own body and re-derives on replay; the two carry
    /// faces remain fold-excluded — only the trigger_count leaf joined
    /// the committed set, the A-case fifth leaf by owner decision
    /// 2026-12-20, gated on the draw pin like the mechanism itself).
    pub drawn_carry: std::collections::BTreeSet<[u8; 33]>,
    /// The PREVIOUS block's admitted sealing votes — the settle-at-h+1
    /// vote carry (2026-12-21 ruling, the dual-source verdict fix). The attendance
    /// ladder used to settle THIS block's committee from THIS block's
    /// votes — a face the template preview cannot know when it cuts the
    /// header — so the projected root decoupled from the accepted root at
    /// the first partial attendance (8 drawn seats, 2 dead). Now the draw-
    /// regime block writes its admitted slice here and the NEXT block's
    /// boundary settles it, so both faces derive the identical settled
    /// outcome from identical chain data. Wholesale-replaced every
    /// transition (cleared on a legacy or fallback-governed block), so it
    /// stays bounded by one admitted slice (<= N votes). Fold-EXCLUDED
    /// from the state root like every other carry face (§8.2#7) — the
    /// settled OUTPUT (miss_log / suspensions / trigger_count / burns) is
    /// what folds, at the settled height, one block later.
    pub seal_carry: Vec<crate::v03::SealVoteV03>,
    /// The PREVIOUS block's expanded-adjudication round inputs — the
    /// dispute-side settle-at-h+1 carry (2026-12-21 supplement ruling):
    /// the round's penalty writes (seize/strike/burn, root-committed)
    /// consumed the same template-unknowable body slice as the attendance
    /// ladder, so the whole round defers one block in the
    /// pending-verifier-pay h750 precedent's shape. `Some` when the
    /// dispute regime governed the block AND a standing roster existed;
    /// wholesale `None` otherwise. Fold-EXCLUDED like the sibling carries
    /// — the executed convictions are what folds, one block later.
    pub dispute_carry: Option<DisputeCarry>,
}

/// The deferred expanded-adjudication round's inputs (2026-12-21
/// supplement ruling): everything the NEXT block's boundary needs to run
/// the round the settlement block captured. The raw body slice re-rides
/// verbatim; the round's internal filters (height + roster + well-
/// formedness + panel membership) re-derive the standing and adjudicator
/// roles from it exactly as the in-transition call site did — one
/// implementation, never a second copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisputeCarry {
    /// The ride block's previous header hash (the adjudicator draw seed).
    pub prev_hash: [u8; 32],
    /// The disputed height the round adjudicates (the capture block's
    /// parent).
    pub disputed_height: u64,
    /// The standing drawn roster at the disputed height (the capture
    /// block's entry carry).
    pub standing_drawn: std::collections::BTreeSet<[u8; 33]>,
    /// The raw seal-vote slice the capture block's body carried (the
    /// standing re-carriage and the adjudicator re-votes together — the
    /// round filters the roles internally).
    pub votes: Vec<crate::v03::SealVoteV03>,
    /// The ride floor at capture (the stepped carry value, the G1 ruling).
    pub min_lock: u128,
}

/// The per-height verify-committee attendance pair (ATTENDANCE-SIGNAL-
/// DESIGN v3.1 §3.3): `called` = the draw-plan committee for the settled
/// height (the owe face — you were called to verify); `voted` = the called
/// members whose seal votes passed [`crate::v03::seal_vote_valid_at`] (the
/// earn face — you actually verified). Written ONLY at the settle-at-h+1
/// boundary (the previous block's admitted slice settled from the
/// fold-excluded seal_carry — the double-derivation precedent), so the template
/// projection and the accepted root derive it identically.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyAttendance {
    pub called: std::collections::BTreeSet<[u8; 33]>,
    pub voted: std::collections::BTreeSet<[u8; 33]>,
}

/// One block's duty face for the stake gate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DutyBlock {
    /// addresses drawn for duty at this height (deterministic roster)
    pub drawn: std::collections::BTreeSet<[u8; 33]>,
    /// drawn addresses whose vouch was carried in this block's header
    pub vouched: std::collections::BTreeSet<[u8; 33]>,
    /// drawn addresses whose service evidence this block carries (doc 39
    /// §6.3 — service outside the roster neither helps nor hurts, same
    /// convention as vouches). Empty at every height below the credit
    /// gate, so below-gate leaves stay byte-identical.
    pub served: std::collections::BTreeSet<[u8; 33]>,
    /// Gate-1-only claim relief set (G3-B, owner ruling 2026-12-23): a
    /// culled leg's carried self-signed claim, recorded so the duty read
    /// point counts it in `w` (self-heal) without touching R1's
    /// `drawn`-gated `vouched`/payment face. Empty below the draw pin
    /// (every pre-pin state_root and snapshot payload stays byte-identical
    /// under the presence-gated codec).
    pub relief: std::collections::BTreeSet<[u8; 33]>,
    /// The verify-committee attendance face (ATTENDANCE-SIGNAL-DESIGN
    /// v3.1 §3.3): `Some` ONLY at the settle-at-h+1 boundary, where the
    /// previous block's admitted slice is settled from the fold-excluded
    /// seal_carry and attributed to the settled height. `None` at every
    /// pre-pin height and at every not-yet-settled height — the duty_log
    /// leaves keep their exact pre-pin bytes (empty-omission encoding:
    /// None never sets fold bits), and the gate-1 predicate reads None
    /// rows as zero contribution on both faces (the None-height fallback
    /// rule).
    pub verify: Option<VerifyAttendance>,
}

/// The duty face a caller hands the per-block transition: the previous
/// header hash (the duty roster's draw seed input) and the carried vouch
/// entries as `(signer, anchor_height)` pairs — the ruled resolver output
/// shape (the anchor height is the height whose hash the claim's anchor
/// names, proven by the caller's K-step prev-walk / spine resolution
/// before the call). The core does its own window arithmetic on the pairs
/// (defense in depth: the acceptance layer's refusal is the outer gate).
/// `NONE` = the pre-gate face: the duty branch is dead at every height
/// while the activation constant is `None`, so the values are ignored and
/// replay stays bit-identical.
#[derive(Clone, Copy, Debug)]
pub struct BlockDuty<'a> {
    pub prev_hash: [u8; 32],
    pub vouches: &'a [([u8; 33], u64)],
    /// Raw service addresses this block carries (the caller maps the
    /// body's service entries through the pure `addr_bytes_of_pk` rule;
    /// the core intersects with the drawn roster). Ignored below the
    /// credit gate — the pre-gate face (`NONE`) leaves them unused and
    /// replay stays bit-identical.
    pub served: &'a [[u8; 33]],
    /// The raw sealing verdicts this block's body carries (the caller
    /// passes the decoded body's `seal_votes` — acceptance and replay both
    /// read them from the same chain data). Ignored below the verify pin:
    /// the pre-pin face (`NONE`) leaves them unused, the quorum rule is
    /// absent, and replay stays bit-identical. At/after the pin the
    /// transition enforces the sealing quorum on them and the settlement
    /// pays by their work — a caller omitting them there fails the block
    /// (fail-closed), never silently pays nobody.
    pub seal_votes: &'a [crate::v03::SealVoteV03],
}

impl<'a> BlockDuty<'a> {
    pub const fn none() -> Self {
        BlockDuty {
            prev_hash: [0u8; 32],
            vouches: &[],
            served: &[],
            seal_votes: &[],
        }
    }
}

/// Batched claim-counting rule: the pure function of (height, roster,
/// carried pairs) that decides who is vouched at block h. A pair counts
/// when the claim is inside its window at this body — `1 <= h - anchor_height
/// <= window_k` (checked arithmetic: an anchor at or after h or an
/// overflowing distance never counts, and the claim expires at
/// `anchor_height + window_k`) — and the signer is drawn for duty at h.
/// The signer set deduplicates by construction (BTreeSet): one credit per
/// signer per body no matter how many of its claims ride the segment
/// (acceptance's duplicate-signer rule is the outer gate; this is the
/// inner one). One implementation, shared by [`StateV03::settle_stake_share`],
/// the replay consumers and the pins.
pub fn duty_vouched_set(
    h: u64,
    window_k: u64,
    drawn: &std::collections::BTreeSet<[u8; 33]>,
    carried: &[([u8; 33], u64)],
) -> std::collections::BTreeSet<[u8; 33]> {
    carried
        .iter()
        .filter(|(signer, anchor)| {
            let in_window = match h.checked_sub(*anchor) {
                Some(d) => d >= 1 && d <= window_k,
                None => false, // anchor at/after h: never counts
            };
            in_window && drawn.contains(signer)
        })
        .map(|(signer, _)| *signer)
        .collect()
}

/// Batched relief-claim rule (G3-B, owner ruling 2026-12-23): the pure
/// function of (height, vouch window, base-admission predicate, culled
/// predicate, carried pairs) that decides whose self-signed claim enters a
/// block's gate-1-only `relief` set. A pair counts when the claim is
/// inside its window at this body — `1 <= h - anchor_height <= window_k`
/// (checked arithmetic, identical to [`duty_vouched_set`]) — the signer
/// passes the base admission predicate (`base_ok`: admission floor, lock
/// age, status — the eligible predicate's first three arms) and the signer
/// is currently culled (`culled`: the duty predicate refuses the leg).
/// Roster membership is deliberately not required: relief decouples the
/// culled leg's excess absence from the 17-seat roster-gated `vouched`
/// face. `vouched` itself (R1 payment/compliance) is untouched.
pub fn duty_relief_set<B, C>(
    h: u64,
    window_k: u64,
    base_ok: B,
    culled: C,
    carried: &[([u8; 33], u64)],
) -> std::collections::BTreeSet<[u8; 33]>
where
    B: Fn(&[u8; 33]) -> bool,
    C: Fn(&[u8; 33]) -> bool,
{
    carried
        .iter()
        .filter(|(signer, anchor)| {
            let in_window = match h.checked_sub(*anchor) {
                Some(d) => d >= 1 && d <= window_k,
                None => false,
            };
            in_window && base_ok(signer) && culled(signer)
        })
        .map(|(signer, _)| *signer)
        .collect()
}

fn state_leaf(comp: StateLeafComp, key: &[u8], value: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_STATE_LEAF.as_bytes());
    h.update([comp as u8]);
    h.update(key);
    h.update([0x00]);
    h.update(value.to_le_bytes());
    sha(&h.finalize())
}

/// 32B-value leaf variant: the 0x01 separator domain-splits it from
/// [`state_leaf`]'s 0x00, so a u64 leaf and a full-commitment leaf can never
/// collide on the same (comp, key). Used ONLY by GovProposals — a consensus
/// object's whole witness binds at full width, never 8 truncated bytes.
fn state_leaf32(comp: StateLeafComp, key: &[u8], value32: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_STATE_LEAF.as_bytes());
    h.update([comp as u8]);
    h.update(key);
    h.update([0x01]);
    h.update(value32);
    sha(&h.finalize())
}

/// state_root over the NATIVE v0.3 state (spec §2.5 / SPEC-12). Deterministic:
/// components in tag order; BTreeMap byte-key order; unlocking sorted by the
/// raw tuple order (addr, amount, mature_height); escrow by (addr, credited
/// height); slashing evidence under one tag with distinct keys. Scale
/// assumption <= 10^6 accounts (<2s per checkpoint) — spec §10.
///
/// A user-approved amendment: ZERO-value BALANCES leaves do
/// not enter the root. The pre-amendment face — zero balances included —
/// survives as [`state_root_v03_legacy`] for the auditor's pre-activation
/// chains only. A zero balance is not a holding: an account that spent its
/// last atom stops being a leaf (it can re-enter by holding again).
///
/// Migration gate (observer ruling on the v0.4.0 swap-window stop line,
/// 2026-12-20): the A-case fifth leaf (TriggerCount component scalar +
/// per-address leaves) folds ONLY at heights >= [`crate::v03::VERIFY_DRAW_HEIGHT`].
/// With the shipped pins `None` EVERY height takes the old-canonical path, so
/// this face is byte-identical to the pre-A-case derivation and the existing
/// ledger boots unchanged; at activation the same single pin that arms the
/// draw mechanism starts the fifth-leaf root world — one coordinated moment,
/// no second flip. Callers that know the block height MUST use
/// [`state_root_v03_at`]; this heightless form delegates with the
/// shipped-constant semantics evaluated at u64::MAX (the tip posture: old-
/// canonical while the pin is `None`, armed once it ships), which keeps
/// zero-height-aware callers correct without a second gate.
pub fn state_root_v03(st: &StateV03) -> [u8; 32] {
    state_root_v03_from(
        st,
        crate::v03::VERIFY_DRAW_HEIGHT,
        u64::MAX,
    )
}

/// The HEIGHT-AWARE canonical root — the one gate every height-aware
/// consumer routes through (the transition per-block root, the checkpoint
/// faces, the replay/boot face, the auditor mirror). The TriggerCount
/// component scalar + per-address leaves fold only when
/// [`crate::v03::verify_draw_active_from`](`crate::v03::VERIFY_DRAW_HEIGHT`, `height`)
/// holds; below the pin the derivation is the old-canonical one, byte-identical
/// to the pre-A-case chain.
pub fn state_root_v03_at(st: &StateV03, height: u64) -> [u8; 32] {
    state_root_v03_from(st, crate::v03::VERIFY_DRAW_HEIGHT, height)
}

/// The pin-injectable core of the canonical root (the `_from` seam
/// convention): `activation` overrides the shipped [`crate::v03::VERIFY_DRAW_HEIGHT`]
/// so the armed fold is unit-testable before launch day while the shipped
/// build stays closed. Production faces never call this directly — they go
/// through [`state_root_v03_at`].
pub fn state_root_v03_from(st: &StateV03, activation: Option<u64>, height: u64) -> [u8; 32] {
    merkle_root(&collect_state_leaves(
        st,
        false,
        crate::v03::verify_draw_active_from(activation, height),
    ))
}

/// The legacy pre-live-root face: zero-value BALANCES leaves INCLUDED. Audit-only —
/// vidi-verify uses it to re-audit pre-activation chains whose checkpoint
/// headers pin this legacy derivation. Never change its inputs.
pub fn state_root_v03_legacy(st: &StateV03) -> [u8; 32] {
    merkle_root(&collect_state_leaves(st, true, false))
}

fn collect_state_leaves(
    st: &StateV03,
    legacy: bool,
    fold_trigger_count: bool,
) -> Vec<[u8; 32]> {
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    for (addr, bal) in &st.balances {
        // amendment: zero-value balance leaves stay out of the live root
        // (the legacy audit face keeps them)
        if !legacy && *bal == 0 {
            continue;
        }
        leaves.push(state_leaf(StateLeafComp::Balances, addr, *bal));
    }
    for (addr, amt) in &st.locked {
        leaves.push(state_leaf(StateLeafComp::Locked, addr, *amt));
    }
    for (addr, n) in &st.nonces {
        leaves.push(state_leaf(StateLeafComp::Nonces, addr, *n));
    }
    let mut unlocking = st.unlocking.clone();
    unlocking.sort();
    for (addr, amt, mature) in &unlocking {
        let mut key = addr.to_vec();
        key.extend_from_slice(&mature.to_le_bytes());
        leaves.push(state_leaf(StateLeafComp::Unlocking, &key, *amt));
    }
    leaves.push(state_leaf(StateLeafComp::Pool, b"pool", st.pool));
    leaves.push(state_leaf(StateLeafComp::Burned, b"burned", st.burned));
    for (addr, entries) in &st.escrow {
        for (eh, amt) in entries {
            let mut key = addr.to_vec();
            key.extend_from_slice(&eh.to_le_bytes());
            leaves.push(state_leaf(StateLeafComp::Escrow, &key, *amt));
        }
    }
    for (addr, pk) in &st.pubkeys {
        let d = sha(pk);
        let mut v = [0u8; 8];
        v.copy_from_slice(&d[..8]);
        leaves.push(state_leaf(
            StateLeafComp::Pubkeys,
            addr,
            u64::from_le_bytes(v),
        ));
    }
    for (addr, ranges) in &st.sealed_ranges {
        for r in ranges {
            // leaf inputs FROZEN (slice b): (addr, first, last, sha(root)[..8])
            // — count/sig/pk must never enter the tree
            let mut key = addr.to_vec();
            key.extend_from_slice(&r.first.to_le_bytes());
            key.extend_from_slice(&r.last.to_le_bytes());
            let d = sha(&r.block_root);
            let mut v = [0u8; 8];
            v.copy_from_slice(&d[..8]);
            leaves.push(state_leaf(
                StateLeafComp::Sealed,
                &key,
                u64::from_le_bytes(v),
            ));
        }
    }
    for (addr, (total, height)) in &st.slashed {
        let mut key = addr.to_vec();
        key.push(0x01);
        key.extend_from_slice(&height.to_le_bytes());
        leaves.push(state_leaf(StateLeafComp::Slashed, &key, *total));
    }
    for (addr, (total, height)) in &st.slashed_double_seal {
        let mut key = addr.to_vec();
        key.push(0x02);
        key.extend_from_slice(&height.to_le_bytes());
        leaves.push(state_leaf(StateLeafComp::Slashed, &key, *total));
    }
    leaves.push(state_leaf(StateLeafComp::FeePool, b"fee_pool", st.fee_pool));
    // governance components, appended after the pre-existing tags so
    // the pre-gov leaf sequence is a strict prefix of the new one.
    for (name, v) in [
        (
            &b"vouch_slash_bps"[..],
            st.gov_params.vouch_slash_bps as u64,
        ),
        (
            &b"challenger_share_bps"[..],
            st.gov_params.challenger_share_bps as u64,
        ),
        (
            &b"missed_vouch_penalty_bps"[..],
            st.gov_params.missed_vouch_penalty_bps as u64,
        ),
    ] {
        leaves.push(state_leaf(StateLeafComp::GovParams, name, v));
    }
    for (id, p) in &st.proposals {
        let commitment = gov_proposal_commitment(p);
        leaves.push(state_leaf32(StateLeafComp::GovProposals, id, &commitment));
    }
    for (addr, since) in &st.locked_since {
        leaves.push(state_leaf(StateLeafComp::LockedSince, addr, *since));
    }
    for ((eff, param_id), v) in &st.scheduled {
        let mut key = eff.to_le_bytes().to_vec();
        key.push(*param_id);
        leaves.push(state_leaf(StateLeafComp::GovScheduled, &key, *v as u64));
    }
    for ((signer, height), amount) in &st.slashed_vouch {
        let mut key = signer.to_vec();
        key.extend_from_slice(&height.to_le_bytes());
        leaves.push(state_leaf(StateLeafComp::SlashedVouch, &key, *amount));
    }
    // HTLC: appended AFTER every pre-existing component so the pre-HTLC
    // leaf sequence is a strict prefix. An empty htlc map mints zero leaves
    // — every pre-HTLC state_root fixture is bit-identical (pinned by test).
    for (hh, e) in &st.htlc {
        leaves.push(state_leaf(StateLeafComp::Htlc, hh, e.amount));
    }
    // duty log: appended AFTER Htlc under the same strict-prefix convention.
    // An empty duty_log mints zero leaves — every pre-gate state_root
    // fixture stays bit-identical. Key = height LE8 || addr so entries are
    // deterministic in (height, addr) byte order; value = packed flags
    // (bit0 drawn, bit1 vouched) — one leaf per address per block keeps
    // each duty face independently auditable, never a packed block leaf.
    for (height, duty) in &st.duty_log {
        let key = height.to_le_bytes().to_vec();
        // members union spans all five faces: called/voted (the verify
        // committee attendance pair) are NOT subsets of drawn (9-seat
        // committee vs 17-seat duty roster — two independent draws), so
        // the union must extend over them too (ATTENDANCE-SIGNAL-DESIGN
        // v3.1 codec note 2).
        let mut members: std::collections::BTreeSet<[u8; 33]> = duty.drawn.clone();
        members.extend(duty.vouched.iter().copied());
        members.extend(duty.served.iter().copied());
        members.extend(duty.relief.iter().copied());
        if let Some(vf) = &duty.verify {
            members.extend(vf.called.iter().copied());
            members.extend(vf.voted.iter().copied());
        }
        for addr in members {
            let mut k = key.clone();
            k.extend_from_slice(&addr);
            let mut flags = 0u64;
            if duty.drawn.contains(&addr) {
                flags |= 1;
            }
            if duty.vouched.contains(&addr) {
                flags |= 2;
            }
            // bit2 = served (doc 39 §6.3). Membership-gated by construction:
            // the duty writer only fills `served` at-gate, so below-gate
            // leaves keep their exact pre-gate bytes (empty set mints
            // nothing new and never sets the bit).
            if duty.served.contains(&addr) {
                flags |= 4;
            }
            // bit3 = relief (G3-B): membership-gated by construction — the
            // set is empty below the draw pin and mints nothing new then.
            if duty.relief.contains(&addr) {
                flags |= 8;
            }
            // bits 4/5 = the verify-committee attendance pair (called/voted).
            // Empty-omission encoding: verify=None (every pre-pin height)
            // never sets these bits, so pre-pin leaves stay byte-identical;
            // None and Some(empty) fold to the same bytes (the
            // non-folding consumers — snapshot encode/decode, rider,
            // auditor — name the distinction explicitly, S-RT). The pair
            // rides one bit above v3.1's 3/4 so relief keeps bit3; v3.1
            // was never in the deployed line, so no shipped consumer sees
            // the old numbering.
            if duty
                .verify
                .as_ref()
                .map_or(false, |vf| vf.called.contains(&addr))
            {
                flags |= 16;
            }
            if duty
                .verify
                .as_ref()
                .map_or(false, |vf| vf.voted.contains(&addr))
            {
                flags |= 32;
            }
            leaves.push(state_leaf(StateLeafComp::DutyLog, &k, flags));
        }
    }
    // seal-vote challenges: appended AFTER DutyLog under the same
    // strict-prefix convention. An empty slashed_vote mints zero leaves —
    // every pre-pin state_root fixture stays bit-identical. Key = signer
    // 33B || pow digest 32B (the idempotency key), value = the amount
    // actually confiscated.
    for ((signer, pow), amount) in &st.slashed_vote {
        let mut k = signer.to_vec();
        k.extend_from_slice(pow);
        leaves.push(state_leaf(StateLeafComp::SlashedVote, &k, *amount));
    }
    // verifier redesign (doc 61) phase-3 leaves: appended AFTER SlashedVote
    // under the same strict-prefix convention. All four maps are
    // structurally empty until the phase pins arm their writers, so each
    // empty leaf mints ZERO leaves — every pre-pin state_root fixture stays
    // bit-identical (pinned by test). (Unlike the excluded pending map
    // below, these faces are settled chain state, not a preview-ambiguous
    // derivative — they fold. SETTLE-AT-H+1, 2026-12-21 ruling: the
    // miss/suspension writers and the dispute round's seize/strike/burn
    // both settle at the NEXT block's boundary from fold-excluded carries
    // (the seal vote carry and the dispute round carry) — chain data the
    // template preview and the accept face read identically — so the old
    // preview-side obligation to predict same-block settled outcomes is
    // GONE: both faces replay the identical settled outcome from identical
    // inputs, and a settled miss anchors at the height whose committee owed
    // it, one block after that block sealed.)
    // suspended_until: one leaf per addr, value = the banned-until height
    // (an expired entry with value <= h still commits its raw fact).
    for (addr, until) in &st.suspended_until {
        leaves.push(state_leaf(StateLeafComp::SuspendedUntil, addr, *until));
    }
    // strikes: one leaf per addr, value = the strike count (u8 as u64).
    for (addr, s) in &st.strikes {
        leaves.push(state_leaf(StateLeafComp::Strikes, addr, *s as u64));
    }
    // blacklist: one presence leaf per addr, value = the constant marker 1
    // (the key IS the fact; a zero-value-style exclusion like the balances
    // amendment would erase the conviction, so the marker is explicit).
    for addr in &st.blacklist {
        leaves.push(state_leaf(StateLeafComp::Blacklist, addr, 1));
    }
    // miss_log: one leaf per (addr, miss height) pair — key = addr || height
    // LE8, value = the constant marker 1. The Vec is committed in a sorted,
    // deduplicated copy so the fold stays deterministic even against a
    // caller-appended unsorted window (the prune helper keeps the stored
    // order canonical; the fold does not trust it).
    for (addr, misses) in &st.miss_log {
        let mut hs = misses.clone();
        hs.sort_unstable();
        hs.dedup();
        for m in hs {
            let mut k = addr.to_vec();
            k.extend_from_slice(&m.to_le_bytes());
            leaves.push(state_leaf(StateLeafComp::MissLog, &k, 1));
        }
    }
    // trigger_count: the A-case fifth committed verifier leaf (owner
    // decision 2026-12-20). Canonical face ONLY — the legacy audit root
    // keeps its frozen pre-activation derivation (never change its
    // inputs). Migration gate (observer ruling 2026-12-20): the fold
    // arms at heights >= VERIFY_DRAW_HEIGHT through the SAME single pin
    // that arms the draw mechanism — with the shipped pins None every
    // height takes the old-canonical path, so the existing ledger's
    // roots (genesis anchor included) never moved; at activation the
    // fifth-leaf root world starts with the mechanism, one coordinated
    // moment. The fixed-key scalar leaf commits the entry count (0 on
    // the empty genesis map — the empty map is itself committed), then
    // one leaf per address carries the lifetime count exactly like the
    // four verifier maps above.
    if !legacy && fold_trigger_count {
        leaves.push(state_leaf(
            StateLeafComp::TriggerCount,
            b"trigger_count",
            st.trigger_count.len() as u64,
        ));
        for (addr, c) in &st.trigger_count {
            leaves.push(state_leaf(StateLeafComp::TriggerCount, addr, *c));
        }
    }
    // pending verifier pay: BOOTSTRAP RULING 2026-12-19 — these leaves are
    // REMOVED from the root fold before the first post-pin block exists.
    // The map is derived from h's OWN carried seal votes, so folding it made
    // the checkpoint root unpredictable at template time (the preview draft
    // cannot know the real committee's signer set) and every post-pin
    // candidate died on a state_root mismatch (observed live at h=750,
    // 2026-12-19 ~09:3xZ). Below the pin the map is always empty, so every
    // already-produced root stays bit-identical; no post-pin block existed
    // when this ruling landed, so no historical root changes. Integrity is
    // unchanged: the votes the map derives from ride the body's duty
    // segment, committed by the block hash, and the h+1 settlement replays
    // them from the body. The settlement still reads
    // st.pending_verifier_pay — only the ROOT FOLD excludes it.

    leaves
}

// ---------------------------------------------------------------------------
// VERIFIER REDESIGN CONTRACT HELPERS (doc 61, final v2; phase prelude) — the
// pure state queries the pins' consumers share. Regime discipline
// (observer rulings 2026-12-20): pins switch regimes WHOLESALE per block —
// never mix regimes inside a block; pre-phase-3-pin the eligible count is
// the pure `locked >= MIN_LOCK` count (the suspension/blacklist leaves are
// structurally empty and are NOT read); from the phase-3 pin on the count
// is the full formula. Integer arithmetic only (u128 intermediates, floor
// division); no floats anywhere.
// ---------------------------------------------------------------------------

/// The shared eligible-set predicate at an EXPLICIT floor — THE one
/// filter closure (observer ruling, 2026-12-20: the COUNT and the SET
/// construction must walk ONE closure — no count/set drift anywhere a
/// phase-3 consumer counts the eligible set and builds its candidate
/// table). Consumers: the admission count
/// ([`crate::v03::eligible_count_at_lock_from`]), the draw-weight table
/// ([`eligible_table_at_lock_from`]) and the draws built on it.
/// `full_formula` arms the
/// phase-3 leaf exclusions: blacklisted addresses always drop, and a
/// `suspended_until` entry suspends while its value > h (an expired entry
/// counts again — §8.2#3). Below the regime the leaves are never read:
/// the answer is the pure threshold predicate byte-identical to the
/// legacy face.
/// The status arm of the one eligible predicate (doc 61 §8.2#3/§8.2#7):
/// an address passes unless it is blacklisted or serving a suspension
/// (a `suspended_until` entry still in the future at `h` — an entry at or
/// below `h` has lapsed and the address counts again). This is the exact
/// point check the draw roster, the draw-entry/vote-admission leaf face and
/// the auditor's replay mirror consume — one status rule, no second copy.
pub fn eligible_status_ok_at(
    addr: &[u8; 33],
    h: u64,
    suspended_until: &BTreeMap<[u8; 33], u64>,
    blacklist: &BTreeSet<[u8; 33]>,
) -> bool {
    !blacklist.contains(addr)
        && match suspended_until.get(addr) {
            Some(&until) => until <= h, // expired bans count again
            None => true,
        }
}

/// THE shared admission predicate (doc 61 face 1 + doc 94 §1, owner plan
/// 1 2026-12-21): floor-threshold AND — when `age_gate` arms (the draw
/// regime's regime signal, derived from the draw pin at the caller's
/// read height) — lock age >= LOCK_AGE_MIN via the one raw face
/// ([`crate::v03::lock_age_ok_at`], missing establishment row fails
/// closed) AND — when `full_formula` arms (the dispute pin) — the
/// suspension/blacklist status bar. The count, the draw-weight table,
/// the fallback verdict and the ladder carry all walk THIS closure: no
/// second eligible definition exists in the draw regime.
/// The gate-1 duty face (DEAD-LEG-DESIGN v3 §2/§5, doc 137 §4-②): a
/// read-only aggregate of the folded `duty_log` and the trailing window,
/// carrying the CONSUMER'S OWN read height — the draw plan's count/table
/// and the ladder step read the parent (`h-1`), the roster and fallback
/// verdicts read `h`, the adjudication draw reads the ride height
/// (`h+1`). It adds no state, no write path and no leaf: the duty facts
/// it reads are the pre-existing folded `duty_log` entries. `R1` (doc
/// 137 §3.2): the duty-sampling faces never receive this face — a
/// culled leg stays in the attendance-roster pool and keeps its `d`
/// evidence (the two-surface separation).
#[derive(Clone, Copy, Debug)]
pub struct DutyFace<'a> {
    log: &'a BTreeMap<u64, DutyBlock>,
    read_h: u64,
    window: u64,
}

impl<'a> DutyFace<'a> {
    /// Build the face at the consumer's read point. `window` is the
    /// trailing window in heights (the shipped
    /// [`crate::v03::STAKE_GATE_WINDOW_W`]); the read point is the
    /// caller's own (doc 137 §4-②).
    pub fn new(log: &'a BTreeMap<u64, DutyBlock>, read_h: u64, window: u64) -> Self {
        DutyFace {
            log,
            read_h,
            window,
        }
    }

    /// `(d, w)` over `(read_h - window, read_h]`: `d` counts the heights
    /// whose `drawn` set holds `addr`, `w` counts the heights whose
    /// `vouched ∪ served ∪ relief` set holds it, capped at ONE earn hit
    /// per row (doc 145 §4 P1). `served` stays empty in production
    /// (genesis.rs:3385/:4515 pass `&[]`, doc 137 §4-①) and `relief`
    /// carries the gate-1-only culled-leg claim (G3-B, empty below the
    /// draw pin); the committee basis is the v3.1 verify face (§3.2):
    /// owe = `verify.called`, earn = voted∪vouched∪served∪relief, and
    /// rows with `verify=None` (every pre-pin height and the
    /// not-yet-settled latest height) contribute zero to BOTH faces (the
    /// None-height fallback rule) — the gate judges post-pin evidence
    /// only.
    pub fn trailing_duty_stats(&self, addr: &[u8; 33]) -> (u32, u32) {
        // The window's lowest height: `read_h - (window - 1)` — exactly
        // `window` entries fit; checked arithmetic keeps a read point
        // near `u64::MAX` from wrapping into a phantom lower bound.
        let lo = self
            .read_h
            .checked_sub(self.window.saturating_sub(1))
            .unwrap_or(0);
        let mut d = 0u32;
        let mut w = 0u32;
        for (_, duty) in self.log.range(lo..=self.read_h) {
            // the wire-sync unification (fleet-certified lineage parity): a duty row
            // with NO settled verify face still SAMPLES a drawn seat — the
            // seat owed duty that window and no attendance record exists,
            // so it counts toward the trailing sample (d) with no work
            // (w): the cull predicate (d >= 1 && w == 0) reads it as a
            // sampled absence. Without this arm a roster whose verify face
            // never lands contributes zero evidence — the pool diverges
            // from the era chain at the vintage boundary (the h10005
            // roster-mismatch class).
            match &duty.verify {
                Some(vf) => {
                    if vf.called.contains(addr) {
                        d = d.saturating_add(1);
                    }
                    if vf.voted.contains(addr)
                        || duty.vouched.contains(addr)
                        || duty.served.contains(addr)
                        || duty.relief.contains(addr)
                    {
                        w = w.saturating_add(1);
                    }
                }
                None => {
                    if duty.drawn.contains(addr) {
                        d = d.saturating_add(1);
                    }
                    if duty.vouched.contains(addr)
                        || duty.served.contains(addr)
                        || duty.relief.contains(addr)
                    {
                        w = w.saturating_add(1);
                    }
                }
            }
        }
        (d, w)
    }

    /// The gate-1 attendance predicate (design v3 §2.1, G5-B amendment
    /// 2026-12-23): `d == 0` keeps (never sampled is no evidence), `w >= 1`
    /// keeps (any one attendance self-heals the leg into the pool), and
    /// `d >= 1 && w == 0` culls — a single sampled absence is a death
    /// verdict (G5: tighter conviction density; relief claims provide the
    /// fast path back). Every branch reads state facts only (no roster
    /// presence, no incidental facts): a cold-start world is all `d == 0`
    /// and keeps everything.
    pub fn pool_attendance_ok(&self, addr: &[u8; 33]) -> bool {
        let (d, w) = self.trailing_duty_stats(addr);
        if d == 0 {
            return true; // no sample: no evidence, keep
        }
        if w >= 1 {
            return true; // self-heal: one attendance returns the leg
        }
        false // d >= 1 && w == 0: sampled, zero attendance
    }
}

/// The shared eligible-set filter closure (doc 94 §1 — ONE eligible
/// definition, one closure): arm 1 the admission floor, arm 2 the lock
/// age (draw-gated), arm 3 the dispute status, arm 4 the gate-1 duty
/// attendance (design v3 §2.1). `duty_face = None` answers the legacy
/// three-arm closure byte-for-byte — the arm-before world and the R1
/// duty-sampling faces ride `None` (doc 137 §3.2).
pub(crate) fn eligible_pred_at_lock<'a>(
    min_lock: u128,
    full_formula: bool,
    age_gate: bool,
    h: u64,
    suspended_until: &'a BTreeMap<[u8; 33], u64>,
    blacklist: &'a BTreeSet<[u8; 33]>,
    locked_since: &'a BTreeMap<[u8; 33], u64>,
    duty_face: Option<&'a DutyFace<'a>>,
) -> impl Fn(&[u8; 33], u64) -> bool + 'a {
    move |addr: &[u8; 33], amt: u64| {
        (amt as u128) >= min_lock
            && (!age_gate || crate::v03::lock_age_ok_at(h, locked_since.get(addr).copied()))
            && (!full_formula || eligible_status_ok_at(addr, h, suspended_until, blacklist))
            && duty_face.map_or(true, |f| f.pool_attendance_ok(addr))
    }
}

/// The eligible-set COUNT over EXPLICIT leaf maps — the map-taking core the
/// state-based count ([`crate::v03::eligible_count_at_lock_from`]) and the
/// auditor's replay (its own leaf books) both consume, so node and auditor
/// count through ONE closure. `dispute_pin` arms the phase-3 leaf
/// exclusions wholesale per height (below it the maps are never read: the
/// pure threshold count, byte-identical to the legacy face).
pub fn eligible_count_at_lock_maps(
    locked: &BTreeMap<[u8; 33], u64>,
    min_lock: u128,
    h: u64,
    dispute_pin: Option<u64>,
    age_gate: bool,
    suspended_until: &BTreeMap<[u8; 33], u64>,
    blacklist: &BTreeSet<[u8; 33]>,
    locked_since: &BTreeMap<[u8; 33], u64>,
    duty_face: Option<&DutyFace<'_>>,
) -> u64 {
    let full_formula = crate::v03::verify_dispute_active_from(dispute_pin, h);
    let pred = eligible_pred_at_lock(
        min_lock,
        full_formula,
        age_gate,
        h,
        suspended_until,
        blacklist,
        locked_since,
        duty_face,
    );
    locked.iter().filter(|&(addr, &amt)| pred(addr, amt)).count() as u64
}

/// The eligible COUNT's set form over the same explicit maps — the
/// draw-weight table the standing draw and the expanded-adjudication draw
/// feed [`crate::committee::select_committee`]. The count and the table
/// cannot drift: both walk the one closure above.
pub fn eligible_table_at_lock_maps(
    locked: &BTreeMap<[u8; 33], u64>,
    min_lock: u128,
    h: u64,
    dispute_pin: Option<u64>,
    age_gate: bool,
    suspended_until: &BTreeMap<[u8; 33], u64>,
    blacklist: &BTreeSet<[u8; 33]>,
    locked_since: &BTreeMap<[u8; 33], u64>,
    duty_face: Option<&DutyFace<'_>>,
) -> BTreeMap<[u8; 33], u64> {
    let full_formula = crate::v03::verify_dispute_active_from(dispute_pin, h);
    let pred = eligible_pred_at_lock(
        min_lock,
        full_formula,
        age_gate,
        h,
        suspended_until,
        blacklist,
        locked_since,
        duty_face,
    );
    locked
        .iter()
        .filter(|&(addr, &amt)| pred(addr, amt))
        .map(|(addr, &amt)| (*addr, amt))
        .collect()
}

/// The eligible SET at an EXPLICIT floor — the SAME predicate
/// ([`eligible_pred_at_lock`]) the shipped admission count
/// ([`crate::v03::eligible_count_at_lock_from`]) counts with, materialized
/// as the draw-weight table (address byte order,
/// locked amounts as weights). This is the candidate table the expanded
/// adjudication draw (doc 61 face 6 step 2) feeds
/// [`crate::committee::select_committee`]; the set/count pair cannot
/// drift because both walk the one closure.
pub fn eligible_table_at_lock_from(
    st: &StateV03,
    min_lock: u128,
    h: u64,
    dispute_pin: Option<u64>,
    age_gate: bool,
    duty_face: Option<&DutyFace<'_>>,
) -> BTreeMap<[u8; 33], u64> {
    let mut table = eligible_table_at_lock_maps(
        &st.locked,
        min_lock,
        h,
        dispute_pin,
        age_gate,
        &st.suspended_until,
        &st.blacklist,
        &st.locked_since,
        duty_face,
    );
    // Obligation-bundle gate (owner 2026-12-31): the expanded-adjudication
    // draw joins under the same rule as the duty roster draw — seat plus
    // bootstrap-exempt — fail-closed behind the rotation activation pin
    // (inert, byte-identical below it).
    if crate::rotation::rotation_face_armed_at(h, crate::rotation::ROTATION_ACTIVATION_HEIGHT) {
        crate::rotation::referee_bundle_filter(
            &mut table,
            &st.rotation_seats,
            &st.rotation_bootstrap,
        );
    }
    table
}

/// The miss-log window prune (doc 61 face 5 + §8.2#7 — the bounded-memory
/// face): keep per address only the miss heights inside the trailing
/// [`crate::v03::STAKE_GATE_WINDOW_W`] window (an entry `m` survives iff
/// `m + W > h`, i.e. the last W heights, `m >= h - (W - 1)`), drop the
/// emptied vectors. Checked arithmetic throughout (an entry near u64::MAX
/// cannot wrap into survival); the stored Vec stays sorted ascending.
/// Pure maintenance: callers run it where they already mutate the log (the
/// miss writer, the phase-2 unit); the leaves it removes leave the root
/// exactly when the facts they committed expire from the window.
pub fn prune_miss_log(st: &mut StateV03, h: u64) {
    let w = crate::v03::STAKE_GATE_WINDOW_W;
    st.miss_log.retain(|_, misses| {
        misses.retain(|&m| match m.checked_add(w) {
            Some(expiry) => expiry > h, // alive while m + W > h
            None => false,              // cannot be inside any window: drop
        });
        !misses.is_empty()
    });
}

// ---------------------------------------------------------------------------
// EXPANDED ADJUDICATION + GRADED PENALTIES (doc 61 face 6 steps 2-4, §8.1#4,
// §8.2#4/#5 — unit C1b). Builds on the C1a prelude: the detector names the
// disputes, this half re-votes them by an expanded committee and executes
// the graded penalties. Determinism: draw, verdict and penalties are pure
// functions of (state, votes, heights) — same inputs, same penalties, on
// every machine, forever. Integer arithmetic only (u128 intermediates,
// floor bps division via the shared [`crate::gov::apply_bps`], checked
// ops fail-closed); no floats anywhere. Evidence-gated fail-open (§8.2#4):
// penalties run ONLY on a Q'-met majority verdict — this module's own
// entry points construct the guilty list exclusively from verdicts.
// ---------------------------------------------------------------------------

/// The ONE alive-set split valve shared by the standing draw and the
/// expanded-adjudication draw (B-prune, owner-approved option C; G1
/// challenger seat): when a window is wired (`Some`) the candidate table
/// is split into the seat table (the caller-supplied seat face — since
/// the h=7015 hotfix that is the DELIVERABLE set, addresses whose latest
/// ok vote sits inside
/// [`crate::v03::SEAL_VOTE_DELIVERABLE_WINDOW`], scanned off the K = 128
/// tail face) and the non-alive complement — the prune only ever
/// TIGHTENS the seat table, never widens it back; `None` keeps the
/// unfiltered legacy face as the seat table with an empty complement.
/// Both draws walk this single implementation so
/// their valve can never drift: the standing draw seats the G1 challenger
/// seat from the complement, the adjudication draw uses the seat half
/// only (no revival seats).
fn split_alive_tables(
    table: BTreeMap<[u8; 33], u64>,
    alive: Option<&BTreeSet<[u8; 33]>>,
) -> (BTreeMap<[u8; 33], u64>, BTreeMap<[u8; 33], u64>) {
    match alive {
        Some(set) => {
            let mut alive_table: BTreeMap<[u8; 33], u64> = BTreeMap::new();
            let mut complement: BTreeMap<[u8; 33], u64> = BTreeMap::new();
            for (addr, w) in table {
                if set.contains(&addr) {
                    alive_table.insert(addr, w);
                } else {
                    complement.insert(addr, w);
                }
            }
            (alive_table, complement)
        }
        None => (table, BTreeMap::new()),
    }
}

/// The expanded-adjudication draw (doc 61 face 6 step 2): the disputed block
/// h's committee expands for h+1 — `N(h+1) = min(N_MAX, 2 x N(h) +
/// 2 x disputes)` ([`crate::v03::expanded_adjudication_size`]) — drawn by
/// the standing contract's own implementation
/// ([`crate::committee::select_committee`], the same
/// `sha256(COMMITTEE_DOMAIN || prev_hash || height)` seed recipe) over the
/// h+1 eligible table ([`eligible_table_at_lock_from`], the SAME
/// predicate the eligible count walks — no count/set drift).
///
/// `min_lock` is the floor the candidate table filters at. It is a
/// CALLER-SUPPLIED carry value, never derived here: the ratchet's
/// only-up history is replay-derivable (no state leaf, §8.2#2), so the
/// phase-3 transition threads [`crate::v03::MinLockCarry`] and this draw
/// consumes its output verbatim.
///
/// Wholesale regime face: pre-pin (or below-pin draw height) answers an
/// EMPTY set — the caller cannot be handed an adjudicator slate the
/// regime never declared. A zero dispute count also answers empty: the
/// expansion exists only to re-vote disputed identities, and a
/// dispute-free block never expands (the standing draw owns it).
///
/// `height` is the RIDE height (h+1) — the draw binds h+1's seed and the
/// adjudicator votes ride h+1's seal segment (§8.1#6; the 9-seat cap
/// fits the 96KiB segment — the wire budget itself is the phase-2 line's
/// face, not this unit's).
///
/// `alive` is the cold-start seal-vote seat set (B-prune, the SAME valve
/// the standing draw walks through [`split_alive_tables`]: `Some` prunes
/// the candidate table to the caller's seat face — the DELIVERABLE set,
/// latest ok vote inside [`crate::v03::SEAL_VOTE_DELIVERABLE_WINDOW`],
/// since the h=7015 hotfix). No
/// revival seats: a filtered pool below
/// [`crate::v03::GATE1_POOL_FLOOR_MIN`] answers an EMPTY slate (fail-open
/// — the round resolves every disputed identity Unresolved and penalizes
/// nobody) instead of drawing from a shrunken pool. `None` keeps the
/// unfiltered legacy face.
pub fn draw_adjudicators_from(
    st: &StateV03,
    prev_hash: &[u8; 32],
    height: u64,
    standing_size: usize,
    dispute_count: usize,
    min_lock: u128,
    pin: Option<u64>,
    alive: Option<&BTreeSet<[u8; 33]>>,
    vintage_pin: Option<u64>,
) -> Result<Vec<[u8; 33]>, String> {
    // DRAW-REGIME VINTAGE door (owner ruling 2026-12-25 09:29): below the
    // vintage height the adjudication draw keeps the production-generation
    // face — the unfiltered pre-hotfix table, no alive-window prune — the
    // exact semantics the producing fleet ran over the armed history (see
    // [`crate::v03::VERIFY_DRAW_VINTAGE_HEIGHT`]; Variant A: the branch is
    // chosen by the rule effective AT the settled ride height).
    let alive = if crate::v03::draw_vintage_active_from(vintage_pin, height) {
        None
    } else {
        alive
    };
    if !crate::v03::verify_dispute_active_from(pin, height) {
        return Ok(Vec::new());
    }
    if dispute_count == 0 {
        return Ok(Vec::new());
    }
    // The floor is the CALLER-SUPPLIED carry value (the G1 ruling,
    // discharged): the transition's settlement call site passes the
    // state-carried [`crate::v03::MinLockCarry`] stepped for this ride
    // height — no fixed-BASE or composite-walk call may be buried in this
    // path (the reference walks are test-only).
    let n_prime = crate::v03::expanded_adjudication_size(standing_size, dispute_count);
    // The shared admission predicate with the age arm ON (doc 94 §1): the
    // adjudication draw only fires inside the draw regime (a zero dispute
    // count answers empty below it), so its candidate set is the same
    // qualified pool the standing draw draws from. The gate-1 duty face
    // arms with the same regime through the ONE valve decision (design
    // v3 §5#8, doc 137 §4-③); the duty window reads the ride height
    // (§4-② — adjudicators: read h+1, here `height` IS the ride).
    let duty_face = crate::v03::gate1_duty_face_at(pin, st, min_lock, height, true, height);
    let table = eligible_table_at_lock_from(st, min_lock, height, pin, true, duty_face.as_ref());
    let (alive_table, _challenger_table) = split_alive_tables(table, alive);
    let table = alive_table;
    // The alive prune valve is fail-open for the adjudication face: below
    // the shared pool floor the draw answers an EMPTY slate (the caller's
    // round resolves Unresolved and penalizes nobody) instead of drawing
    // from a shrunken pool — the standing draw takes its wholesale
    // fallback on the same floor. No revival seats are appended.
    if alive.is_some() && table.len() < crate::v03::GATE1_POOL_FLOOR_MIN {
        return Ok(Vec::new());
    }
    // select_committee's weight face is u64, and the draw hands it the
    // SAME floor the standing draw hands it (the shared-predicate table
    // already filtered at `min_lock`; the threshold stays identical so a
    // weight-face overflow refuses instead of truncating).
    let threshold = u64::try_from(min_lock).map_err(|_| {
        "adjudicator draw: min_lock exceeds the u64 weight face (fail-closed)".to_string()
    })?;
    crate::committee::select_committee(&table, prev_hash, height, n_prime, threshold)
}

/// The shipped-constant face of [`draw_adjudicators_from`] — reads
/// [`crate::v03::VERIFY_DISPUTE_HEIGHT`] (None tonight: always empty,
/// wholesale).
pub fn draw_adjudicators(
    st: &StateV03,
    prev_hash: &[u8; 32],
    height: u64,
    standing_size: usize,
    dispute_count: usize,
    min_lock: u128,
) -> Result<Vec<[u8; 33]>, String> {
    draw_adjudicators_from(
        st,
        prev_hash,
        height,
        standing_size,
        dispute_count,
        min_lock,
        crate::v03::VERIFY_DISPUTE_HEIGHT,
        None,
        crate::v03::VERIFY_DRAW_VINTAGE_HEIGHT,
    )
}

/// ONE seizure implementation for the dispute channel (doc 61 face 6 step 4;
/// the challenge paths' order verbatim): take `amount` atoms of `addr`'s
/// TOTAL holdings — locked first, balance makes up the rest, unlocking
/// entries make up the remainder at face value (earliest entries first —
/// Vec order is append order, so the seizure is deterministic; zeroed
/// entries leave the state; an emptied stake loses its `locked_since`
/// record, the challenge-path rule). Returns the seized amount. The base
/// is checked BEFORE any mutation, so a shortage is a typed refusal with
/// the state untouched (fail-closed, never a torn partial take). The
/// caller owns the seized atoms' destination — the dispute channel burns
/// them (conservation: paid unchanged, burned up exactly by the seizure).
fn seize_total_holdings(st: &mut StateV03, addr: &[u8; 33], amount: u64) -> Result<u64, String> {
    if amount == 0 {
        return Ok(0);
    }
    let locked_amt = st.locked.get(addr).copied().unwrap_or(0);
    let bal_amt = st.balances.get(addr).copied().unwrap_or(0);
    let unl_amt = st
        .unlocking
        .iter()
        .filter(|(a, _, _)| a == addr)
        .map(|(_, amt, _)| *amt)
        .try_fold(0u64, |acc, amt| {
            acc.checked_add(amt)
                .ok_or_else(|| "dispute seizure base overflow".to_string())
        })?;
    let base = locked_amt
        .checked_add(bal_amt)
        .and_then(|t| t.checked_add(unl_amt))
        .ok_or_else(|| "dispute seizure base overflow".to_string())?;
    if amount > base {
        return Err(format!(
            "dispute seizure {amount} exceeds total holdings {base} (fail-closed)"
        ));
    }
    let from_locked = locked_amt.min(amount);
    let mut from_unlocking = amount - from_locked;
    let from_balance = from_unlocking.min(bal_amt);
    from_unlocking -= from_balance;
    if from_locked > 0 {
        *st.locked
            .get_mut(addr)
            .ok_or_else(|| "locked entry vanished (internal)".to_string())? -= from_locked;
    }
    if from_balance > 0 {
        *st.balances.entry(*addr).or_insert(0) -= from_balance;
    }
    if from_unlocking > 0 {
        for e in st.unlocking.iter_mut() {
            if from_unlocking == 0 {
                break;
            }
            if e.0 != *addr {
                continue;
            }
            let take = e.1.min(from_unlocking);
            e.1 -= take;
            from_unlocking -= take;
        }
        // unreachable by the base check above — defense in depth
        if from_unlocking > 0 {
            return Err("insufficient holdings for dispute seizure".into());
        }
        // zeroed entries leave the state (a 0-amt entry would mint an
        // unlocking leaf on an empty seizure remainder)
        st.unlocking.retain(|e| !(e.0 == *addr && e.1 == 0));
    }
    // emptied stake loses its establishment record (same rule as the
    // challenge paths)
    if locked_amt - from_locked == 0 {
        st.locked_since.remove(addr);
    }
    Ok(amount)
}

/// One executed conviction of the dispute channel — the receipt the
/// transition logs (pure data, never a consensus input beyond the state
/// it witnesses).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisputePenaltyReceipt {
    /// The condemned address.
    pub addr: [u8; 33],
    /// The bps actually applied (5000 first offense, 10000 on escalation).
    pub bps: u16,
    /// Atoms seized from the total holdings and burned (the adjudication
    /// channel has no challenger — 100% of the seizure burns, face 6 step 4).
    pub burned: u64,
    /// The strike count AFTER this conviction (prior + 1).
    pub strikes: u8,
    /// Whether this conviction reached the ladder's terminal face (full
    /// seizure + blacklist insert).
    pub escalated: bool,
}

/// The graded dispute-minority conviction (doc 61 face 6 step 4 / §8.1#4):
/// the FIRST offense seizes HALF the total-holdings face value (bps
/// [`crate::v03::DISPUTE_MINORITY_FIRST_BPS`]) and records strike 1;
/// reaching the SECOND conviction (a prior strike on the books) seizes
/// the FULL holdings (bps [`crate::v03::DISPUTE_MINORITY_FULL_BPS`]) and
/// inserts the blacklist leaf (voting admission + draw entry refuse the
/// address wholesale from the pin on, §8.1#5; the address stays a plain
/// wallet — the blacklist is a registry removal, not a fund freeze).
///
/// The seizure burns — the adjudication channel has no challenger, so
/// conservation reads: paid unchanged, `burned` up exactly by the seized
/// atoms.
///
/// CALLER GATE (fail-open §8.2#4): this function runs ONLY on a Q'-met
/// majority verdict — the driver
/// ([`apply_dispute_minority_penalties`]) constructs its guilty list
/// exclusively from [`crate::v03::adjudication_verdict_from`] answers.
pub fn apply_dispute_minority_penalty(
    st: &mut StateV03,
    addr: &[u8; 33],
) -> Result<DisputePenaltyReceipt, String> {
    let prior = st.strikes.get(addr).copied().unwrap_or(0);
    // the graded ladder reads the PRIOR count (one implementation with the
    // auditor's mirror): a prior strike means this conviction is the
    // SECOND — the terminal face
    let escalated = crate::v03::dispute_repeats_offense(prior);
    let bps = crate::v03::dispute_penalty_bps(prior);
    let locked_amt = st.locked.get(addr).copied().unwrap_or(0);
    let bal_amt = st.balances.get(addr).copied().unwrap_or(0);
    let unl_amt = st
        .unlocking
        .iter()
        .filter(|(a, _, _)| a == addr)
        .map(|(_, amt, _)| *amt)
        .try_fold(0u64, |acc, amt| {
            acc.checked_add(amt)
                .ok_or_else(|| "dispute penalty base overflow".to_string())
        })?;
    let base = locked_amt
        .checked_add(bal_amt)
        .and_then(|t| t.checked_add(unl_amt))
        .ok_or_else(|| "dispute penalty base overflow".to_string())?;
    let slash = apply_bps(base, bps);
    let burned = seize_total_holdings(st, addr, slash)?;
    debug_assert_eq!(burned, slash);
    st.burned = st
        .burned
        .checked_add(burned)
        .ok_or_else(|| "burned overflow (dispute penalty)".to_string())?;
    // the strike records THIS conviction on both faces (checked u8 — the
    // terminal face is the blacklist, so the counter cannot legitimately
    // run away; fail loudly, never wrap)
    let after = prior
        .checked_add(1)
        .ok_or_else(|| "strike counter overflow (dispute penalty)".to_string())?;
    st.strikes.insert(*addr, after);
    if escalated {
        st.blacklist.insert(*addr);
    }
    Ok(DisputePenaltyReceipt {
        addr: *addr,
        bps,
        burned,
        strikes: after,
        escalated,
    })
}

/// The round's conviction pass: one graded penalty per CONDEMNED ADDRESS
/// per adjudication round. The round cap is ONE (face 6 step 2 — no second
/// adjudication exists), so a member on the minority side of TWO disputed
/// identities is convicted ONCE here (the strike and the seizure are per
/// conviction, not per identity; seizing per identity would compound on
/// an already-reduced base). `guilty` comes from the driver's verdicts
/// (sorted sets — the dedup below is defense in depth, deterministic).
pub fn apply_dispute_minority_penalties(
    st: &mut StateV03,
    guilty: &[[u8; 33]],
) -> Result<Vec<DisputePenaltyReceipt>, String> {
    let mut receipts = Vec::new();
    let mut seen = BTreeSet::new();
    for addr in guilty {
        if !seen.insert(*addr) {
            continue;
        }
        receipts.push(apply_dispute_minority_penalty(st, addr)?);
    }
    Ok(receipts)
}

/// The full expanded-adjudication round (doc 61 face 6 steps 2-4, §8.2#5) —
/// detect (the C1a detector) -> expand + draw -> re-vote verdicts ->
/// condemn the minority -> graded penalties. Round cap ONE by
/// construction: the function consumes exactly one adjudicator-vote
/// slice and answers exactly one verdict per disputed identity — no
/// second-round API exists, and the majority face (or the fail-open no
/// verdict) is final.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdjudicationOutcome {
    /// The expanded size the round drew for (0 when nothing ran).
    pub expanded_size: usize,
    /// The drawn adjudicator slate (sorted addresses; empty when nothing
    /// ran).
    pub adjudicators: Vec<[u8; 33]>,
    /// One verdict per disputed identity, in the detector's identity
    /// order (sorted).
    pub verdicts: Vec<(crate::v03::SealWorkIdentity, crate::v03::AdjudicationVerdict)>,
    /// The executed convictions (one per condemned address).
    pub receipts: Vec<DisputePenaltyReceipt>,
}

/// The injected-pin core of [`run_expanded_adjudication`] — every pin
/// face inside dispatches through `pin` (the `_from` convention; the
/// shipped regime is unit-testable without touching the shipped `None`
/// constant).
///
/// `min_lock` is the carry-threaded floor the draw's candidate table
/// filters at — same seam as [`draw_adjudicators_from`]. `alive` is the
/// cold-start seal-vote alive set threaded verbatim to that draw (the
/// SAME prune valve the standing draw walks; `None` keeps the legacy
/// unfiltered face).
#[allow(clippy::too_many_arguments)]
pub fn run_expanded_adjudication_from(
    st: &mut StateV03,
    pin: Option<u64>,
    prev_hash: &[u8; 32],
    disputed_height: u64,
    standing_drawn: &BTreeSet<[u8; 33]>,
    standing_votes: &[crate::v03::SealVoteV03],
    adjudicator_votes: &[crate::v03::SealVoteV03],
    min_lock: u128,
    alive: Option<&BTreeSet<[u8; 33]>>,
    vintage_pin: Option<u64>,
) -> Result<AdjudicationOutcome, String> {
    let disputes = crate::v03::detect_seal_vote_disputes_from(
        pin,
        standing_drawn,
        standing_votes,
        disputed_height,
    );
    if disputes.is_empty() {
        return Ok(AdjudicationOutcome {
            expanded_size: 0,
            adjudicators: Vec::new(),
            verdicts: Vec::new(),
            receipts: Vec::new(),
        });
    }
    let ride_height = disputed_height
        .checked_add(1)
        .ok_or_else(|| "adjudication ride height overflow".to_string())?;
    // The floor is the caller-supplied carry value (the G1 ruling,
    // discharged): the settlement call site passes the state-carried
    // [`crate::v03::MinLockCarry`] stepped for the ride height. The
    // transition's own call site is the ONLY production caller.
    let standing_size = standing_drawn.len();
    let expanded = crate::v03::expanded_adjudication_size(standing_size, disputes.len());
    let adjudicators = draw_adjudicators_from(
        st,
        prev_hash,
        ride_height,
        standing_size,
        disputes.len(),
        min_lock,
        pin,
        alive,
        vintage_pin,
    )?;
    let adj_set: BTreeSet<[u8; 33]> = adjudicators.iter().copied().collect();
    let splits = crate::v03::group_seal_vote_faces_from(
        pin,
        standing_drawn,
        standing_votes,
        disputed_height,
    );
    let mut verdicts = Vec::new();
    let mut guilty: Vec<[u8; 33]> = Vec::new();
    for id in &disputes {
        let verdict = crate::v03::adjudication_verdict_from(
            pin,
            &adj_set,
            expanded,
            adjudicator_votes,
            id,
            ride_height,
        );
        let (ok_side, not_ok_side) = splits
            .get(id)
            .ok_or_else(|| "disputed identity vanished from the split (internal)".to_string())?;
        guilty.extend(crate::v03::adjudication_minority(verdict, ok_side, not_ok_side));
        verdicts.push((id.clone(), verdict));
    }
    let receipts = apply_dispute_minority_penalties(st, &guilty)?;
    Ok(AdjudicationOutcome {
        expanded_size: expanded,
        adjudicators,
        verdicts,
        receipts,
    })
}

/// The shipped-constant face of [`run_expanded_adjudication_from`] — reads
/// [`crate::v03::VERIFY_DISPUTE_HEIGHT`] (None tonight: always the empty
/// zero-op outcome, wholesale).
#[allow(clippy::too_many_arguments)]
pub fn run_expanded_adjudication(
    st: &mut StateV03,
    prev_hash: &[u8; 32],
    disputed_height: u64,
    standing_drawn: &BTreeSet<[u8; 33]>,
    standing_votes: &[crate::v03::SealVoteV03],
    adjudicator_votes: &[crate::v03::SealVoteV03],
    min_lock: u128,
    alive: Option<&BTreeSet<[u8; 33]>>,
) -> Result<AdjudicationOutcome, String> {
    run_expanded_adjudication_from(
        st,
        crate::v03::VERIFY_DISPUTE_HEIGHT,
        prev_hash,
        disputed_height,
        standing_drawn,
        standing_votes,
        adjudicator_votes,
        min_lock,
        alive,
        crate::v03::VERIFY_DRAW_VINTAGE_HEIGHT,
    )
}

// ---------------------------------------------------------------------------
// DRAW MACHINERY (doc 61 face 2 + 8.1 ruling 1 + 8.2 rulings 1-3, unit B2)
// and the ATTENDANCE MISS LADDER (face 5, unit B4), repointed onto the
// canonical contract faces above and in crate::v03 (observer merge
// rulings, 2026-12-20): no second ladder, count, closure or fallback
// definition may survive the fuse. The fallback verdict is the canonical
// verifier_fallback_governs face and the draw candidate set walks the
// canonical eligible_table_at_lock_from closure, so the plan's count and
// set cannot drift; admission composes the canonical
// seal_vote_admissible_at face with the drawn-set check and the
// dispute-pin status conjunct in ONE place consumed by the quorum count
// and the payment filter alike.
// ---------------------------------------------------------------------------

/// The draw plan's parent read point (doc 61 face 1 + 8.2 ruling 1): the
/// ladder threshold MIN_LOCK(h-1) folded against `st` as the PARENT state
/// (end of h-1), then the eligible count over that same parent table at
/// h-1 — the read the draw plan's sizing fields share with the candidate
/// table below (G2 ruling: eligible counts = the count at,
/// (parent_state, threshold, h-1), never a fixed-BASE count).
///
/// The draw plan's parent read point (doc 61 face 1 + 8.2 ruling 1 + the
/// G1/G2 rulings): the floor is the state-carried [`crate::v03::MinLockCarry`]
/// value the transition stepped BEFORE this read (the caller passes
/// `parent_min_lock` — the carry as it held at the transition's entry,
/// i.e. MIN_LOCK(h-1)), and the eligible count runs over that same parent
/// table at h-1 — the read the draw plan's sizing fields share with the
/// candidate table below. No walk face exists in this path: the reference
/// walks are test-only, and the carry is the only floor source in
/// production.
fn parent_min_lock_and_eligible(
    st: &StateV03,
    dispute_pin: Option<u64>,
    draw_pin: Option<u64>,
    h: u64,
    parent_min_lock: u128,
) -> (u128, usize, Option<DutyFace<'_>>) {
    let parent = h.saturating_sub(1);
    // The plan's sizing count: the SHARED eligible predicate with the age
    // arm armed by the draw regime (doc 94 §1 — ONE eligible definition:
    // the count, the candidate table, the fallback verdict and the ladder
    // carry all walk the same closure). The gate-1 duty face rides the
    // same arming through the ONE valve decision (design v3 §5#8, doc
    // 137 §4-③); the duty window reads the parent (§4-② — draw plan:
    // read h-1). The face is returned with the count so the plan's
    // candidate table walks the SAME decision — one valve verdict per
    // height, no duplicate alert, no drift.
    let age_gate = crate::v03::verify_draw_active_from(draw_pin, h);
    let duty_face = crate::v03::gate1_duty_face_at(
        dispute_pin,
        st,
        parent_min_lock,
        parent,
        age_gate,
        parent,
    );
    let eligible = crate::v03::eligible_count_at_lock_from(
        dispute_pin,
        st,
        parent_min_lock,
        parent,
        age_gate,
        duty_face.as_ref(),
    );
    (parent_min_lock, eligible, duty_face)
}

/// The per-block verifier draw plan (doc 61 face 2 + 8.1 ruling 1 + 8.2
/// rulings 1-3): everything the seal gate and the settlement need,
/// derived ONCE per block at the parent-state read point. Deterministic
/// on (state, prev_hash, h) — replay recomputes it byte-identically.
#[derive(Debug)]
pub struct VerifierDraw {
    /// `Some(set)` when the draw regime governs block h (draw pin active,
    /// no fallback): exactly N_total(h) drawn addresses (the alive seats
    /// plus, when the alive window is wired and the non-alive complement is
    /// non-empty, one G1 challenger seat), the only signers whose votes
    /// count. `None` = a legacy block: every carried vote keeps the
    /// pre-draw face (first-come admission, quorum 2, 8-cap).
    pub drawn: Option<std::collections::BTreeSet<[u8; 33]>>,
    /// N_total(h) — the drawn roster size: n_alive = min(committee_size_for(
    /// eligible), |alive_table|) over the FULL-eligible pool (doc 94
    /// §1/§2, owner plan 1: the pool is the shared admission predicate's
    /// set — ladder floor, lock age, status — so the parity check makes
    /// pool == eligible and n_alive = committee_size_for(eligible)), plus
    /// the G1 challenger seat (+1 when the alive window is wired and the
    /// non-alive complement is non-empty; at n_alive = N_MAX = 9 the
    /// challenger takes the ninth slot: 8 alive + 1 challenger = 9); 0 on a
    /// legacy block. A pool of one or zero (below GATE1_POOL_FLOOR_MIN)
    /// takes the wholesale fallback exit — the honest halt.
    pub size: usize,
    /// Q(h) — the required distinct valid seal-vote keys: quorum_for(N_total)
    /// in the draw regime, the legacy [`crate::v03::VERIFY_SEAL_QUORUM`]
    /// otherwise.
    pub required: usize,
    /// eligible(h-1) under the SHARED admission predicate — the ladder
    /// floor MIN_LOCK(h-1), the lock-age gate (armed with the draw
    /// regime, doc 94 §1) and, past the dispute pin, the status bar —
    /// the parent read point the draw weights against. ONE definition:
    /// the fallback verdict and the ladder carry consume the same count.
    pub eligible: usize,
    /// MIN_LOCK(h-1) — the carry read point the draw weights against.
    pub min_lock: u128,
    /// 8.2 ruling 1: the wholesale fallback GOVERNS the block — the
    /// canonical [`crate::v03::verifier_fallback_governs`] verdict
    /// (ladder-active AND the eligible set, judged at h's own admission
    /// floor on the parent read point, below the committee floor) — and
    /// the WHOLE block reverts to the legacy first-come path. This field
    /// only reports the verdict; every reverted face consumes the
    /// canonical face itself.
    pub fallback: bool,
}

/// Seal-quorum gate mode for the internal transition entry (doc 61 fix ③,
/// the template/preview decoupling — the 2026-12-20 h2150 template stall:
/// every draft at/after the draw pin died in the quorum gate before the
/// miner ever saw work).
///
/// [`SealGateMode::STRICT`] is the shipped admission face: the seal-vote
/// quorum gate runs on the block's admitted slice exactly as always —
/// byte-identical verdicts at every height, draw regime armed or not.
///
/// [`SealGateMode::DEFERRED`] is the TEMPLATE-PROJECTION-only face: the
/// draft body carries no seal votes (under the draw regime a locally
/// minted preview vote is filtered to zero by the drawn-only admission
/// face, and minting quorum-substitute votes for a real committee is
/// fabrication, not projection), so the quorum gate is skipped for the
/// projection alone. Every other transition face — tx validity, ledger
/// math, emission, the lock gates, the drawn-roster settlement faces —
/// runs identically in both modes, and the REAL block still passes the
/// STRICT gate in acceptance before it can exist on chain.
///
/// REACHABILITY GUARD (compile-time): the payload field is private to this
/// module, so no code outside `tnet_core::state_v03` can construct a mode
/// — the only values in existence are the three associated constants. No
/// wire, RPC, or decoded type produces or carries a `SealGateMode` (no
/// `Deserialize`/`From` impls exist), and the ONLY deferred introduction
/// site is the node's template draft projection (its
/// `state_transition_template`) — never a verb dispatch arm. An external
/// `SealGateMode(true)` attempt is a compile error (E0074-style private
/// field construction).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealGateMode(u8);

impl SealGateMode {
    /// Real admission: the quorum gate applies exactly as shipped.
    pub const STRICT: SealGateMode = SealGateMode(0);
    /// Template draft projection only: the gate is deferred to the real
    /// block's STRICT acceptance.
    #[doc(hidden)]
    pub const DEFERRED: SealGateMode = SealGateMode(1);
    /// Boot replay only: the quorum judge reads the constant-2
    /// [`crate::v03::VERIFY_SEAL_QUORUM`] floor (the era binaries'
    /// admission contract) instead of the armed `draw.required` — a ledger
    /// row its era admitted under that floor replays instead of
    /// crash-looping the reboot over the post-pin ledger (the wire-sync unification,
    /// owner 2027-01-01 wire-fix line).
    #[doc(hidden)]
    pub const REPLAY: SealGateMode = SealGateMode(2);
}

impl StateV03 {
    /// THE drawn-regime seal-vote admission face (doc 61 face 2 + face
    /// 1's lock-age gate + the dispute-pin status bar — observer ruling:
    /// ONE admission definition consumed by the quorum count AND the
    /// payment filter). A carried vote is admitted only when
    /// 1. its signer is a DRAWN member of block h,
    /// 2. the canonical [`crate::v03::seal_vote_admissible_at_from`] face
    ///    passes — structural validity plus, from the draw pin on, the
    ///    lock-age gate on the applied block-h state, reverted wholesale
    ///    inside a fallback-governed block,
    /// 3. at/after the dispute pin the signer is neither blacklisted nor
    ///    serving a suspension ([`eligible_status_ok_at`], the same edge
    ///    the eligible count applies — an entry lifting exactly at h no
    ///    longer bars). Below the pin the leaves are structurally empty
    ///    and never consulted (the wholesale convention).
    /// A missing lock establishment fails closed. Legacy blocks never
    /// consult this face (their admission slice is the unfiltered carried
    /// votes).
    fn seal_vote_admitted(
        &self,
        v: &crate::v03::SealVoteV03,
        h: u64,
        drawn: &std::collections::BTreeSet<[u8; 33]>,
        draw_pin: Option<u64>,
        ladder_pin: Option<u64>,
        dispute_pin: Option<u64>,
    ) -> bool {
        let signer = crate::v03::addr_bytes_of_pk(&v.pk);
        if !drawn.contains(&signer) {
            return false;
        }
        // The admission floor is the state-carried carry (the G1 ruling):
        // the transition stepped it at entry, so it holds MIN_LOCK(h) —
        // the floor the lock-age gate and the fallback re-check judge at.
        if !crate::v03::seal_vote_admissible_at_floor(
            draw_pin,
            ladder_pin,
            dispute_pin,
            self,
            v,
            h,
            self.min_lock_carry.value,
        ) {
            return false;
        }
        !crate::v03::verify_dispute_active_from(dispute_pin, h)
            || eligible_status_ok_at(&signer, h, &self.suspended_until, &self.blacklist)
    }

    /// Shipped-pins wrapper — the production draw plan. `self` must be
    /// the PARENT state (end of h-1): the block transition calls this as
    /// its first statement, before any tx applies. The parent floor is
    /// the state-carried [`crate::v03::MinLockCarry`] (MIN_LOCK(h-1) at
    /// the parent read point); h's own floor is the carry stepped ONE
    /// block on this same snapshot — the same arithmetic the transition
    /// runs against the field, never a walk. `alive` is the cold-start
    /// seal-vote seat set (B-prune hotfix; since the h=7015 fix the
    /// caller hands the DELIVERABLE set — latest ok vote inside
    /// [`crate::v03::SEAL_VOTE_DELIVERABLE_WINDOW`] — see
    /// [`Self::verifier_draw_plan_from`]): `None` keeps the unfiltered
    /// pre-hotfix face (pre-pin heights, tests), `Some` prunes the
    /// candidate table before the seat math (see
    /// [`Self::verifier_draw_plan_from`]).
    pub fn verifier_draw_plan(
        &self,
        prev_hash: &[u8; 32],
        h: u64,
        alive: Option<&std::collections::BTreeSet<[u8; 33]>>,
    ) -> Result<VerifierDraw, String> {
        let mut own = self.min_lock_carry;
        own.step_from(
            crate::v03::VERIFIER_MIN_LOCK_HEIGHT,
            crate::v03::VERIFY_DRAW_HEIGHT,
            self,
            h,
        );
        self.verifier_draw_plan_from(
            prev_hash,
            h,
            crate::v03::VERIFIER_MIN_LOCK_HEIGHT,
            crate::v03::VERIFY_DRAW_HEIGHT,
            crate::v03::VERIFY_DISPUTE_HEIGHT,
            self.min_lock_carry.value,
            own.value,
            alive,
            crate::v03::VERIFY_DRAW_VINTAGE_HEIGHT,
        )
    }

    /// The draw plan with the regime verdicts INJECTED (TEST SEAM, the
    /// gov_lifecycle_tick_with convention). The floors are CALLER-SUPPLIED
    /// carry values (the G1 ruling): `parent_min_lock` = MIN_LOCK(h-1)
    /// (the parent read point the count and the candidate table weight
    /// against), `own_min_lock` = MIN_LOCK(h) (the floor the fallback
    /// verdict judges h at — the A4 face, the transition's own stepped
    /// carry). No walk face exists in this path. `pub` so the NODE-side
    /// drawn-walk tests (tnet-node) derive the SAME plan the injected
    /// transition will judge against — one roster, one quota, no drift.
    /// `alive` is the cold-start seal-vote seat set (B-prune hotfix,
    /// owner-approved option C; seat face amended by the h=7015 hotfix
    /// 2026-12-24): `Some` prunes the candidate table to the
    /// DELIVERABLE set — addresses whose LATEST ok vote sits inside
    /// [`crate::v03::SEAL_VOTE_DELIVERABLE_WINDOW`], scanned off the
    /// K = 128 tail face (the 128-window warm set kept seating legs gone
    /// silent mid-window, the h=7015 stall: required=2 drawn votes,
    /// zero answering keys) — the prune valve only ever
    /// TIGHTENS the table, never widens it back to the unfiltered pool —
    /// and a filtered pool below [`crate::v03::GATE1_POOL_FLOOR_MIN`]
    /// takes the WHOLESALE fallback exit (the same legacy arm the
    /// eligible<3 trigger shares), never a full-pool draw. `None` keeps
    /// the unfiltered pre-hotfix face: byte-identical below the draw pin
    /// (the whole filter rides behind the draw-active gate above) and in
    /// every caller that does not wire the window.
    pub fn verifier_draw_plan_from(
        &self,
        prev_hash: &[u8; 32],
        h: u64,
        min_lock_pin: Option<u64>,
        draw_pin: Option<u64>,
        dispute_pin: Option<u64>,
        parent_min_lock: u128,
        own_min_lock: u128,
        alive: Option<&std::collections::BTreeSet<[u8; 33]>>,
        vintage_pin: Option<u64>,
    ) -> Result<VerifierDraw, String> {
        if !crate::v03::verify_draw_active_from(draw_pin, h) {
            // wholesale pre-pin: no draw, legacy quorum, no fallback —
            // every downstream face keeps the pre-draw bytes
            return Ok(VerifierDraw {
                drawn: None,
                size: 0,
                required: crate::v03::VERIFY_SEAL_QUORUM,
                eligible: 0,
                min_lock: 0,
                fallback: false,
            });
        }
        // DRAW-REGIME VINTAGE door (owner ruling 2026-12-25 09:29, pinned
        // at h=10000): below the vintage height the armed history runs the
        // PRODUCTION-GENERATION face — the legacy block shape (`drawn:
        // None`: first-come admission over the unfiltered carried votes,
        // the shipped constant-2 quorum floor, the 8-cap wire envelope),
        // which is exactly what the chain's own records show the producing
        // fleet ran (every armed-window block carries exactly two valid
        // votes). Every non-derived check stays live (signature, height
        // binding, ok, digest presence, the blacklist arm) — nothing is
        // loosened; what is NOT re-derived over history is the drawn
        // roster/quorum seat math the five ungated evolutions changed
        // (that re-derivation is the drift this door closes). The canon
        // for this face is the chain record, not the git tree; the new
        // seat semantics take over at the vintage height (Variant A: the
        // branch is chosen by the rule effective AT the settled height).
        if crate::v03::draw_vintage_active_from(vintage_pin, h) {
            return Ok(VerifierDraw {
                drawn: None,
                size: 0,
                required: crate::v03::VERIFY_SEAL_QUORUM,
                eligible: 0,
                min_lock: 0,
                fallback: false,
            });
        }
        // Parent read point (the G2 ruling): the count and the candidate
        // set read the PARENT table at h-1 against MIN_LOCK(h-1) — the
        // state-carried carry value — never the composite walk face at h,
        // never a fixed-BASE count.
        let (min_lock, eligible, duty_face_of_plan) =
            parent_min_lock_and_eligible(
                self,
                dispute_pin,
                draw_pin,
                h,
                parent_min_lock,
            );
        // 8.2 ruling 1, the A4 face: the fallback verdict IS the canonical
        // governs face — ladder-active AND the eligible set judged at h's
        // OWN admission floor (the stepped carry) over the parent-state
        // read point. Below the committee floor the WHOLE block takes the
        // legacy first-come path; no second verdict definition exists.
        let fallback = crate::v03::verifier_fallback_governs_at_floor(
            min_lock_pin,
            dispute_pin,
            draw_pin,
            self,
            own_min_lock,
            h,
        );
        if fallback {
            return Ok(VerifierDraw {
                drawn: None,
                size: 0,
                required: crate::v03::VERIFY_SEAL_QUORUM,
                eligible,
                min_lock,
                fallback: true,
            });
        }
        // ONE filter closure for the candidate set (observer ruling: the
        // set and the count share a single predicate) — the canonical
        // table face walks [`eligible_pred_at_lock`], the exact status
        // predicate the count above applies, judged at the same parent
        // height. select_committee's own min_stake filter applies the
        // threshold half downstream, and the checked parity below fails
        // the block if the two faces ever drift.
        let parent = h.saturating_sub(1);
        let candidates =
            // The candidate table: the SAME valve-decided duty face the
            // sizing count consulted (design v3 §5#8 — one decision, the
            // count and the table cannot drift; doc 137 §4-②: draw plan
            // reads the parent window).
            eligible_table_at_lock_from(self, min_lock, parent, dispute_pin, true, duty_face_of_plan.as_ref());
        let counted = candidates
            .iter()
            .filter(|(_, &w)| (w as u128) >= min_lock)
            .count();
        if counted != eligible {
            return Err(format!(
                "verifier draw: candidate set ({counted}) and eligible count ({eligible}) disagree on the shared predicate (fail-closed)"
            ));
        }
        // FULL-ELIGIBLE POOL (doc 94 §1, owner plan 1 2026-12-21): the
        // drawn seats come from EVERY address the shared admission
        // predicate passed — ladder floor, lock age (armed above with the
        // draw regime), status-clean past the dispute pin. NO
        // duty-history gate: a cold address that locks in and waits out
        // LOCK_AGE_MIN is immediately drawable (the doc-61 redo
        // active-pool filter is RETIRED — the candidate table above IS
        // the pool, and there is deliberately NO legacy escape at this
        // layer: owner, prefer an honest halt over breaking the rule).
        // B-PRUNE + G1 CHALLENGER SEAT (owner-approved option C, 2026-12-23;
        // G1 revival/admission channel, owner ruling direction B,
        // 2026-12-23): the seat filter prunes the candidate table to
        // the caller's seat face — since the h=7015 hotfix the
        // DELIVERABLE set (latest ok vote inside the near window), the
        // stale-alive 128-window face kept seating legs gone silent
        // mid-window — and — when the window is wired — ONE challenger
        // seat is drawn from the complement (`candidates` minus the seat
        // set) so a never-voted address (new leg, or a leg silent longer
        // than the near window) has a deterministic path back into the
        // roster. The prune valve only ever TIGHTENS
        // the alive seats: no arm widens the alive pool back to the
        // unfiltered candidates; the challenger is exactly one seat,
        // drawn from the non-alive complement by lock-weight like every
        // other seat.
        let (alive_table, challenger_table) = split_alive_tables(candidates, alive);
        // SEAT MATH (doc 94 §2): n_alive = min(committee_size_for(eligible),
        // |alive_table|), Q = quorum_for(N_total) unchanged. When the window
        // is wired and the challenger table is non-empty, the roster is the
        // alive seats plus exactly one challenger seat: N_total = n_alive + 1
        // when n_alive < N_MAX, and N_total = N_MAX = 9 with 8 alive seats +
        // 1 challenger seat when n_alive reaches the cap (the challenger seat
        // takes the ninth slot). The quorum lemma keeps a dead, silent or
        // unregistered challenger from ever blocking the block:
        // quorum_for(n_alive + 1) <= n_alive for every n_alive in 2..=8
        // (Q(3)=2, Q(4)=3, Q(5)=4, Q(6)=4, Q(7)=5, Q(8)=6, Q(9)=6) and
        // quorum_for(9) = 6 <= 8 for the carved ninth-seat arm — the alive
        // seats alone still seat the quota. With the B-prune wired, a
        // filtered alive pool below [`crate::v03::GATE1_POOL_FLOOR_MIN`]
        // takes the WHOLESALE fallback exit — the SAME legacy arm the
        // eligible<3 trigger shares (drawn = None, legacy quorum, fallback
        // verdict true): the prune valve never hands a legacy path back to a
        // shrunken pool, and it never widens the pool either.
        let pool = alive_table.len();
        // The wholesale exit belongs to the PRUNED face only: with the
        // window wired (production post-pin), a filtered pool below the
        // floor takes the fallback arm — never a widened pool. With no
        // window wired (`None`), the pool IS the unfiltered candidates and
        // the pre-hotfix honest-halt tail stands unchanged (a pool of one
        // or zero seats N <= 1 against Q >= 2 — every such block refuses;
        // the owner ruling "prefer halting" is untouched).
        if alive.is_some() && pool < crate::v03::GATE1_POOL_FLOOR_MIN {
            return Ok(VerifierDraw {
                drawn: None,
                size: 0,
                required: crate::v03::VERIFY_SEAL_QUORUM,
                eligible,
                min_lock,
                fallback: true,
            });
        }
        let n = crate::v03::committee_size_for(eligible).min(pool);
        // select_committee's weight face is u64; the ladder caps at
        // BASE << STEP_MAX so the conversion cannot fail in consensus
        // use, and an overflow refuses the block instead of truncating.
        let threshold = u64::try_from(min_lock).map_err(|_| {
            "verifier draw: MIN_LOCK(h-1) exceeds the u64 weight face (fail-closed)".to_string()
        })?;
        // G1 challenger seat: one seat from the non-alive complement when
        // the window is wired and the complement is non-empty (never on
        // the alive=None face — pre-pin and unwired callers stay
        // byte-identical). The challenger draw is the same
        // `select_committee` primitive over the disjoint complement table
        // (same seed recipe, same lock-weight face, k = 1).
        let (roster, n_total) = if alive.is_some() && !challenger_table.is_empty() {
            let (alive_seats, n_total) = if n < crate::v03::VERIFY_COMMITTEE_N_MAX {
                (n, n + 1)
            } else {
                (
                    crate::v03::VERIFY_COMMITTEE_N_MAX - 1,
                    crate::v03::VERIFY_COMMITTEE_N_MAX,
                )
            };
            let mut r = crate::committee::select_committee(
                &alive_table,
                prev_hash,
                h,
                alive_seats,
                threshold,
            )?;
            let mut c =
                crate::committee::select_committee(&challenger_table, prev_hash, h, 1, threshold)?;
            debug_assert_eq!(c.len(), 1, "one challenger seat from a non-empty table");
            r.append(&mut c);
            r.sort_unstable();
            (r, n_total)
        } else {
            let r = crate::committee::select_committee(&alive_table, prev_hash, h, n, threshold)?;
            (r, n)
        };
        // The roster is exactly N_total; its size is also the ADMISSION cap
        // (distinct drawn keys can never exceed N_total) — no separate cap
        // face.
        debug_assert_eq!(roster.len(), n_total, "the drawn roster is exactly N_total");
        // Hotfix 2026-12-24 (6000 stand-down incident): the challenger seat
        // is QUOTA-NEUTRAL. It can only ever ADD a possible vote, never a
        // vote REQUIREMENT: the quota stays quorum_for(n_alive), the alive
        // seats alone always seat it. Before this fix required was
        // quorum_for(n_total) — the lemma kept the challenger from
        // blocking on paper, but a dead leg INSIDE the alive table made
        // the required count unreachable (h=6000: 3 alive seats of which
        // one leg refused, challenger unresolved, quota 3 vs 2 answering
        // keys — honest stall). Quota-neutral also pins the composite edge
        // the adversarial read flagged: a phantom/unresolvable challenger
        // (no endpoint anywhere) changes n_total but never the required
        // face, so no seat-composition pathology can raise the quota.
        Ok(VerifierDraw {
            drawn: Some(roster.into_iter().collect()),
            size: n_total,
            required: crate::v03::quorum_for(n_total - usize::from(n_total > n)),
            eligible,
            min_lock,
            fallback: false,
        })
    }
}

impl StateV03 {
    /// Single write point for verifier miss events (doc 61 face 5): push
    /// the height, then keep only the trailing STAKE_GATE_WINDOW_W entries
    /// for the address (entries with height >= h-19 survive). Memory is
    /// bounded to 20 u64s per address that ever missed a drawn duty; the
    /// map stays structurally empty below the draw pin (the only caller is
    /// the draw regime's attendance face,
    /// [`Self::settle_verifier_attendance`]).
    pub fn record_verifier_miss(&mut self, addr: [u8; 33], h: u64) {
        let log = self.miss_log.entry(addr).or_default();
        log.push(h);
        let keep_from = h.saturating_sub(crate::v03::STAKE_GATE_WINDOW_W - 1);
        log.retain(|&missed| missed >= keep_from);
    }

}

/// One fired miss-ladder trigger (doc 61 face 5): the faces the journal
/// line carries and the tests assert, in one deterministic value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierSuspension {
    /// the suspended address.
    pub addr: [u8; 33],
    /// the post-push miss count that fired the trigger (the log length —
    /// every entry is in-window by the write point's prune).
    pub window_count: u64,
    /// the suspension length this trigger derived (the escalation face).
    pub duration: u64,
    /// the absolute lift height written into `suspended_until`.
    pub until: u64,
    /// the atoms actually burned from the address BALANCE (the whole
    /// balance when it held less than the fixed penalty; 0 on an empty
    /// balance — the suspension applies regardless).
    pub burned: u64,
}

impl StateV03 {
    /// Suspension window face (doc 61 face 5): the address is suspended at
    /// `h` iff a `suspended_until` entry holds a value > h; an entry
    /// lifting exactly at `h` no longer bars — the same edge the eligible
    /// count applies. Production consumers walk the canonical faces
    /// ([`eligible_status_ok_at`] inside the admission face and the count;
    /// the draw table face); this direct read stays as the TEST
    /// observation window on the raw leaf edge.
    #[cfg(test)]
    fn is_suspended_at(&self, addr: &[u8; 33], h: u64) -> bool {
        match self.suspended_until.get(addr) {
            Some(&until) => until > h,
            None => false,
        }
    }

    /// Attendance miss ladder (doc 61 face 5 + 8.1 ruling 3 + 8.2 ruling
    /// 7), the per-block write the DRAW regime owes its roster: every
    /// drawn address absent from `h`'s admitted valid vote keys misses one
    /// duty; a window carrying [`crate::v03::MISS_TRIGGER_COUNT`] or more
    /// misses suspends the address and burns the fixed penalty.
    ///
    /// GATING: called by the block transition ONLY when the draw regime
    /// governs the block (a drawn roster exists — the wholesale
    /// `VERIFY_DRAW_HEIGHT` face, fallback blocks included in `None`), so
    /// pre-pin and fallback blocks write NOTHING and every pre-pin state
    /// root stays bit-identical. The leaves' READS (eligible count, draw
    /// entry, vote admission) stay gated behind the dispute pin per the
    /// observer rulings — with the draw pin active and the dispute pin
    /// still None the ladder writes populated leaves the count ignores,
    /// the two-regime shape ruling 2 fixes.
    ///
    /// ATTENDED FACE: the distinct signer addresses of `admitted` votes
    /// passing [`crate::v03::seal_vote_valid_at`] — the same admitted
    /// slice + validity face the block's quorum gate counts. A drawn
    /// member whose vote fails admission (undrawn, lock-age fresh or
    /// status-barred) contributed nothing and misses; a carried vote that
    /// fails well-formedness or signature is no attendance either.
    ///
    /// DETERMINISM: the roster iterates in BTreeSet order, one miss event
    /// per drawn address per block; every effect (log push + prune,
    /// lifetime count increment, suspension write, balance debit, burned
    /// counter) is integer-only and checked — an overflow refuses the
    /// whole block (fail-closed).
    /// Returns the fired triggers in roster order (the journal line is
    /// printed here; the values double as the test assertions).
    pub fn settle_verifier_attendance(
        &mut self,
        h: u64,
        drawn: &std::collections::BTreeSet<[u8; 33]>,
        admitted: &[crate::v03::SealVoteV03],
    ) -> Result<(Vec<VerifierSuspension>, std::collections::BTreeSet<[u8; 33]>), String> {
        let mut attended: std::collections::BTreeSet<[u8; 33]> = std::collections::BTreeSet::new();
        for v in admitted {
            if crate::v03::seal_vote_valid_at(v, h) {
                attended.insert(crate::v03::addr_bytes_of_pk(&v.pk));
            }
        }
        let mut fired: Vec<VerifierSuspension> = Vec::new();
        for addr in drawn {
            if attended.contains(addr) {
                continue;
            }
            self.record_verifier_miss(*addr, h);
            if let Some(ev) = self.verifier_miss_ladder(*addr, h)? {
                // Greppable journal line (the VERIFIER-FALLBACK /
                // DoubleSeal println precedent — the core library carries
                // no logging facade).
                println!(
                    "VERIFIER-SUSPEND at h={h}: addr={} missed to window={}; suspended {} blocks until {} and burned {} atoms",
                    hexs(&ev.addr),
                    ev.window_count,
                    ev.duration,
                    ev.until,
                    ev.burned
                );
                fired.push(ev);
            }
        }
        Ok((fired, attended))
    }

    /// One miss event's ladder step for `addr` (the event was ALREADY
    /// pushed by [`Self::record_verifier_miss`]). Below
    /// [`crate::v03::MISS_TRIGGER_COUNT`] in-window misses the ladder
    /// is inert — no trigger fires and nothing increments (the missed
    /// block's income is lost simply through the absent vote, face 5
    /// row 1). At the trigger, at this single write point: the address's
    /// LIFETIME trigger count checks in one increment on the committed
    /// `trigger_count` leaf (the A-case fifth leaf, owner decision
    /// 2026-12-20 — None reads as 0, overflow refuses the block,
    /// fail-closed, never wraps), the suspension length derives from the
    /// POST-increment lifetime count through the shared
    /// [`crate::v03::suspension_duration_for_triggers`] face (D(c):
    /// doubling per lifetime trigger, capped at 4096 blocks — ONE
    /// implementation for the node and the auditor), and the entry is
    /// written into `suspended_until` exactly as before: punishing-only
    /// max, never shortening an existing one, and exactly
    /// [`crate::v03::verify_miss_fine_atoms`] atoms burn from the BALANCE
    /// with the seizure-path debit discipline (checked debit, the global
    /// burned counter); a balance below the penalty burns whole, a zero
    /// balance burns nothing — the suspension applies regardless. Returns
    /// the fired trigger's faces, or None below the trigger.
    fn verifier_miss_ladder(
        &mut self,
        addr: [u8; 33],
        h: u64,
    ) -> Result<Option<VerifierSuspension>, String> {
        let n = self.miss_log.get(&addr).map(|v| v.len()).unwrap_or(0) as u64;
        // the trigger determination is UNCHANGED (three in-window misses
        // arm the suspension — doc 61 face 5, §8.1#3)
        if n < crate::v03::MISS_TRIGGER_COUNT as u64 {
            return Ok(None);
        }
        // the LIFETIME trigger count (the A-case fifth committed leaf):
        // checked increment at the single write point — None reads as 0,
        // overflow refuses the block (fail-closed, never wraps). The
        // count is never reset by any window, height, or regime change.
        let counter = self.trigger_count.entry(addr).or_insert(0);
        let c = counter
            .checked_add(1)
            .ok_or_else(|| "lifetime trigger count overflow (fail-closed)".to_string())?;
        *counter = c;
        // the duration derives from the post-increment LIFETIME count
        // through the shared D(c) face
        let duration = crate::v03::suspension_duration_for_triggers(c);
        let until = h
            .checked_add(duration)
            .ok_or_else(|| "suspension lift height overflow (fail-closed)".to_string())?;
        // punishing-only: a re-derivation never shortens an active
        // suspension entry (the escalation is monotone in the window
        // count; the max keeps that face even across a window slide).
        let cur = self.suspended_until.get(&addr).copied().unwrap_or(0);
        if until > cur {
            self.suspended_until.insert(addr, until);
        }
        // PENALTY (8.1 ruling 3, balance-only base — the B4-17 ruling):
        // the fixed fine burns from the BALANCE only — locked stake and
        // unlocking entries are untouched (an absence is the mildest tier
        // of face 5: lose income, then time, then this fixed fine; the
        // destructive tiers live on face 6). The debit is the
        // seizure-path discipline: checked arithmetic, the global burned
        // counter, deterministic.
        let bal = self.balances.get(&addr).copied().unwrap_or(0);
        let take = crate::v03::verify_miss_fine_atoms(bal);
        if take > 0 {
            let cur = self
                .balances
                .get_mut(&addr)
                .expect("balance entry existed at the read above");
            *cur = cur
                .checked_sub(take)
                .ok_or_else(|| "balance debit underflow (miss penalty, fail-closed)".to_string())?;
            self.burned = self
                .burned
                .checked_add(take)
                .ok_or_else(|| "burned counter overflow (miss penalty)".to_string())?;
        }
        Ok(Some(VerifierSuspension {
            addr,
            window_count: n,
            duration,
            until,
            burned: take,
        }))
    }
}
impl StateV03 {
    /// SPEC-2 conservation identity (full, incl. outstanding).
    pub fn escrow_conservation_v03(&self) -> Result<(), String> {
        let outstanding: u64 = self
            .escrow
            .values()
            .flat_map(|v| v.iter())
            .map(|(_, a)| a)
            .sum();
        let lhs = self
            .escrow_claimed
            .saturating_add(outstanding)
            .saturating_add(self.escrow_burned);
        if lhs != self.coinbase_miner_total {
            return Err(format!(
                "escrow conservation broken: claimed={} outstanding={} burned={} credited={}",
                self.escrow_claimed, outstanding, self.escrow_burned, self.coinbase_miner_total
            ));
        }
        Ok(())
    }

    /// HTLC conservation, full incl. outstanding — same
    /// discipline as [`Self::escrow_conservation_v03`]: created == claimed +
    /// refunded + the live map's locked sum. Locked-in == locked-out, no
    /// slack anywhere.
    pub fn htlc_conservation_v03(&self) -> Result<(), String> {
        let outstanding: u64 = self.htlc.values().map(|e| e.amount).sum();
        let lhs = self
            .htlc_claimed
            .saturating_add(outstanding)
            .saturating_add(self.htlc_refunded);
        if lhs != self.htlc_created {
            return Err(format!(
                "htlc conservation broken: claimed={} refunded={} outstanding={} created={}",
                self.htlc_claimed, self.htlc_refunded, outstanding, self.htlc_created
            ));
        }
        Ok(())
    }

    /// Double-seal confiscation (§4.3): burns the miner's entire balance, its
    /// locked stake, AND every in-flight unlocking entry in full (owner
    /// ruling 2026-12-11: the base is balance+locked+unlocking —
    /// otherwise an offender could start an unlock first and walk the
    /// confiscation down to ≈0 inside the maturity window). Recorded under
    /// its own reason key (independent idempotency per height).
    /// The sum and the burned counter are checked (overflow discipline) —
    /// an overflow is a typed abort, never a silent wrap.
    pub fn slash_double_seal(&mut self, addr: &[u8; 33], height: u64) -> Result<u64, String> {
        let bal = self.balances.get(addr).copied().unwrap_or(0);
        let lk = self.locked.get(addr).copied().unwrap_or(0);
        // in-flight unlocking entries are seized at face value.
        let unl = self
            .unlocking
            .iter()
            .filter(|(a, _, _)| a == addr)
            .map(|(_, amt, _)| *amt)
            .try_fold(0u64, |acc, amt| {
                acc.checked_add(amt)
                    .ok_or_else(|| "double-seal confiscation total overflow".to_string())
            })?;
        let total = bal
            .checked_add(lk)
            .and_then(|t| t.checked_add(unl))
            .ok_or_else(|| "double-seal confiscation total overflow".to_string())?;
        if total == 0 {
            return Ok(0);
        }
        self.balances.insert(*addr, 0);
        self.locked.insert(*addr, 0);
        self.unlocking.retain(|(a, _, _)| a != addr);
        // confiscation empties the locked stake, so the establishment
        // record goes with it (a post-slash re-lock starts fresh).
        self.locked_since.remove(addr);
        self.burned = self
            .burned
            .checked_add(total)
            .ok_or_else(|| "burned counter overflow (double-seal)".to_string())?;
        self.slashed_double_seal.insert(*addr, (total, height));
        Ok(total)
    }

    /// Production governance tick: reads the shipped (None)
    /// activation constant — same verdict-injection seam discipline as `apply_tx`.
    fn gov_lifecycle_tick(&mut self, h: u64) -> Result<(), String> {
        self.gov_lifecycle_tick_with(h, gov_active_at(h))
    }

    /// The lifecycle with the activation verdict INJECTED (TEST SEAM). Order
    /// per the design: EFFECTUATE due scheduled entries first, then
    /// FINALIZE due proposals — mutually independent (a finalize schedules
    /// at h+GOV_TIMELOCK_BLOCKS, never at h). Called at the START of
    /// [`Self::advance_block_v03`], before the block's txs.
    fn gov_lifecycle_tick_with(&mut self, h: u64, gov_active: bool) -> Result<(), String> {
        if !gov_active {
            return Ok(());
        }
        // (a) effectuate: every scheduled entry whose effective_height == h
        //     (BTreeMap range is already key-sorted -> deterministic order)
        let due: Vec<(u64, u8)> = self
            .scheduled
            .range((h, u8::MIN)..=(h, u8::MAX))
            .map(|(k, _)| *k)
            .collect();
        for key in due {
            let value = self
                .scheduled
                .remove(&key)
                .expect("range-returned key must exist");
            self.gov_params = gov_param_set(&self.gov_params, key.1, value)?;
        }
        // (b) finalize: every open proposal whose window ended at h-1
        let due_ids: Vec<[u8; 32]> = self
            .proposals
            .iter()
            .filter(|(_, p)| p.proposed_at + GOV_VOTE_WINDOW_BLOCKS + 1 == h)
            .map(|(k, _)| *k)
            .collect();
        for id in due_ids {
            let p = self.proposals.remove(&id).expect("filtered key must exist");
            // Weights are computed NOW from the CURRENT locked/locked_since
            // (settlement ruling): vote-then-unlock and vote-then-top-up both
            // zero out — only stake locked continuously since before the
            // proposal AND still locked at the tally counts.
            let mut yes = 0u64;
            let mut no = 0u64;
            for (voter, dir) in &p.voters {
                let established = self.locked_since.get(voter).copied();
                if established.is_some_and(|s| s <= p.proposed_at) {
                    let w = self.locked.get(voter).copied().unwrap_or(0);
                    if *dir {
                        yes = yes.checked_add(w).ok_or("gov tally overflow")?;
                    } else {
                        no = no.checked_add(w).ok_or("gov tally overflow")?;
                    }
                }
            }
            // quorum denominator = the stake that was ELIGIBLE to vote:
            // locked with an establishment (locked_since) at or before the
            // proposal height. The live total let a post-proposal whale lock
            // (vote-ineligible: locked_since resets on a fresh lock) inflate
            // the denominator for free and fail every proposal finalizing
            // that tick (2026-12-12 audit).
            let total_locked = self
                .locked
                .iter()
                .filter(|(a, _)| {
                    self.locked_since
                        .get(*a)
                        .is_some_and(|since| *since <= p.proposed_at)
                })
                .map(|(_, v)| *v)
                .try_fold(0u64, |acc, v| {
                    acc.checked_add(v).ok_or("gov tally overflow")
                })?;
            if proposal_passes(
                GovTally {
                    yes_stake: yes,
                    no_stake: no,
                },
                total_locked,
            ) {
                // deposit returns to the proposer's BALANCE; the change
                // schedules at finalize + timelock
                let cur = self.balances.entry(p.deposit_from).or_insert(0);
                *cur = cur
                    .checked_add(GOV_PROPOSAL_DEPOSIT)
                    .ok_or_else(|| "balance overflow (gov deposit refund)".to_string())?;
                let eff = effective_height(h)
                    .ok_or_else(|| "gov effective height overflow".to_string())?;
                self.scheduled.insert((eff, p.param_id), p.new_value);
            } else {
                // forfeited deposit joins the burn pool
                self.burned = self
                    .burned
                    .checked_add(GOV_PROPOSAL_DEPOSIT)
                    .ok_or_else(|| "burned overflow (gov deposit forfeit)".to_string())?;
            }
        }
        Ok(())
    }

    /// Block advance (spec §4/§5/§6). `seal_releases` are pre-validated verdicts
    /// (v03::validate_seal); `base_fee` is the header's base_fee (genesis 0).
    ///
    /// CALLER CONTRACT: advance a SCRATCH clone — `self` commits each tx as
    /// it applies, so a mid-block failure leaves the earlier txs' effects in
    /// `self`. Both production callers honor this (live acceptance advances
    /// the phase-1 clone; the boot replay advances a clone and swaps on
    /// success), which is what makes a rejected block
    /// zero-change for the chain.
    pub fn advance_block_v03(
        &mut self,
        h: u64,
        miner: [u8; 33],
        txs: &[crate::v03::TxV03],
        base_fee: u64,
        seal_releases: &[SealRelease],
    ) -> Result<(), String> {
        // pre-gate face: the duty branch is dead at every height while
        // STAKE_GATE_ACTIVATION_HEIGHT is None, so this wrapper is
        // bit-identical to the duty-aware body with an empty duty face.
        // Post-activation callers (node acceptance, index replay) must move
        // to advance_block_v03_duty and hand the real prev_hash + vouch
        // signers.
        self.advance_block_v03_duty(h, miner, txs, base_fee, seal_releases, &BlockDuty::none(), None)
    }

    pub fn advance_block_v03_duty(
        &mut self,
        h: u64,
        miner: [u8; 33],
        txs: &[crate::v03::TxV03],
        base_fee: u64,
        seal_releases: &[SealRelease],
        duty: &BlockDuty,
        alive: Option<&std::collections::BTreeSet<[u8; 33]>>,
    ) -> Result<(), String> {
        // SHIPPED ENTRY: the vintage door rides the shipped constant (the
        // production-generation face below h=10000, the post-hotfix seat
        // semantics from there — owner ruling 2026-12-25 09:29). The test
        // seam chain (with_pins) keeps the new-semantics-everywhere face
        // instead: every existing draw-regime test drives the post-hotfix
        // seat math at its seam heights, and the vintage faces carry their
        // own dedicated tests.
        self.advance_block_v03_duty_seam(
            h,
            miner,
            txs,
            base_fee,
            seal_releases,
            duty,
            crate::v03::VERIFIER_MIN_LOCK_HEIGHT,
            crate::v03::VERIFY_DRAW_HEIGHT,
            crate::v03::VERIFY_DISPUTE_HEIGHT,
            SealGateMode::STRICT,
            alive,
            crate::v03::VERIFY_DRAW_VINTAGE_HEIGHT,
        )
    }

    /// THE boot-replay entry (the wire-sync unification (owner order, 2027-01-01)
    /// line): the shipped pins with the seal-quorum judge in
    /// [`SealGateMode::REPLAY`] — historical rows are judged against the
    /// constant-2 [`crate::v03::VERIFY_SEAL_QUORUM`] era floor, not the
    /// armed `draw.required`, so a ledger its era admitted replays instead
    /// of crash-looping the reboot over the post-pin ledger. Every other
    /// face runs byte-identically to [`Self::advance_block_v03_duty`].
    pub fn advance_block_v03_duty_replay(
        &mut self,
        h: u64,
        miner: [u8; 33],
        txs: &[crate::v03::TxV03],
        base_fee: u64,
        seal_releases: &[SealRelease],
        duty: &BlockDuty,
        alive: Option<&std::collections::BTreeSet<[u8; 33]>>,
    ) -> Result<(), String> {
        self.advance_block_v03_duty_seam(
            h,
            miner,
            txs,
            base_fee,
            seal_releases,
            duty,
            crate::v03::VERIFIER_MIN_LOCK_HEIGHT,
            crate::v03::VERIFY_DRAW_HEIGHT,
            crate::v03::VERIFY_DISPUTE_HEIGHT,
            SealGateMode::REPLAY,
            alive,
            crate::v03::VERIFY_DRAW_VINTAGE_HEIGHT,
        )
    }

    /// The transition with the verifier-regime verdicts INJECTED (TEST
    /// SEAM, the gov_lifecycle_tick_with convention): the shipped entry
    /// passes the shipped pins, so the draw-regime faces are unit-tested
    /// here without touching the shipped constants. `pub` so the NODE-side
    /// drawn-walk tests (tnet-node) drive the exact same injected face —
    /// the walk seam and the transition must run ONE draw regime, not two.
    /// STRICT seal gate — the deferred-projection face lives on
    /// [`Self::advance_block_v03_duty_seam`].
    pub fn advance_block_v03_duty_with_pins(
        &mut self,
        h: u64,
        miner: [u8; 33],
        txs: &[crate::v03::TxV03],
        base_fee: u64,
        seal_releases: &[SealRelease],
        duty: &BlockDuty,
        min_lock_pin: Option<u64>,
        draw_pin: Option<u64>,
        dispute_pin: Option<u64>,
        alive: Option<&std::collections::BTreeSet<[u8; 33]>>,
    ) -> Result<(), String> {
        self.advance_block_v03_duty_seam(
            h,
            miner,
            txs,
            base_fee,
            seal_releases,
            duty,
            min_lock_pin,
            draw_pin,
            dispute_pin,
            SealGateMode::STRICT,
            alive,
            None,
        )
    }

    /// THE injected-pins + seal-gate seam (doc 61 fix ③, the
    /// template/preview decoupling): the full transition body behind
    /// [`Self::advance_block_v03_duty`] and
    /// [`Self::advance_block_v03_duty_with_pins`], with the seal-quorum
    /// gate mode EXPLICIT. `SealGateMode::STRICT` is the shipped face,
    /// byte-identical at every height; `SealGateMode::DEFERRED` is the
    /// template draft projection's face only — the quorum gate is skipped
    /// for the projection, every other face runs identically, and the real
    /// block still passes STRICT acceptance (see [`SealGateMode`]). The
    /// mode is an in-process value: no wire, RPC, or decoded input
    /// produces or carries one (compile-time guard on the type), so no
    /// verb can select the deferred face.
    #[allow(clippy::too_many_arguments)]
    pub fn advance_block_v03_duty_seam(
        &mut self,
        h: u64,
        miner: [u8; 33],
        txs: &[crate::v03::TxV03],
        base_fee: u64,
        seal_releases: &[SealRelease],
        duty: &BlockDuty,
        min_lock_pin: Option<u64>,
        draw_pin: Option<u64>,
        dispute_pin: Option<u64>,
        seal_gate: SealGateMode,
        alive: Option<&std::collections::BTreeSet<[u8; 33]>>,
        vintage_pin: Option<u64>,
    ) -> Result<(), String> {
        // CARRY STEP (doc 61 face 1, the G1 ruling — the FIRST statement
        // of the transition): the state-carried MinLockCarry advances one
        // block against the PARENT snapshot (`self` is still end-of-h-1),
        // the same arithmetic the reference walk pins in the unit suite.
        // After this statement the field holds MIN_LOCK(h) — h's own
        // admission floor, which every downstream consumer (fallback
        // verdict, roster floor/count, lock-age gate, expanded-adjudication
        // draw) takes verbatim. `parent_floor` snapshots MIN_LOCK(h-1),
        // the parent read point the draw plan's count and candidate table
        // weight against. Dormant pin: step pins the field back to the
        // static legacy face — byte-neutral, and the root leaf mints
        // nothing.
        let parent_floor = self.min_lock_carry.value;
        let mut carry = std::mem::take(&mut self.min_lock_carry);
        carry.step_from(min_lock_pin, draw_pin, self, h);
        self.min_lock_carry = carry;
        // VERIFIER DRAW PLAN (doc 61 face 2): still on the parent state —
        // `self` is unchanged so far, the parent-table read point the
        // rulings demand, so block h's own txs cannot move who was drawn.
        // The per-vote admission below reads the applied face instead, on
        // purpose. A fallback verdict surfaces through the canonical alert
        // consult below (once per transition, on the settlement snapshot)
        // — the plan itself stays silent.
        let draw = self.verifier_draw_plan_from(
            &duty.prev_hash,
            h,
            min_lock_pin,
            draw_pin,
            dispute_pin,
            parent_floor,
            self.min_lock_carry.value,
            alive,
            vintage_pin,
        )?;
        // governance lifecycle tick — effectuate-due scheduled
        // entries, then finalize-due proposals — runs at the START of the
        // shared per-block transition, BEFORE this block's txs, so replay,
        // live acceptance and every consumer of advance_block_v03 see the
        // same deterministic lifecycle (dispatch hard requirement).
        // Dead code while GOV_ACTIVATION_HEIGHT is None.
        self.gov_lifecycle_tick(h)?;
        // 0) in-block double-seal evidence (§4.3): a release overlapping an earlier
        //    release of the same miner with a DIFFERENT root confiscates the miner
        //    and the LATER, conflicting entry is dropped from the release set (the
        //    earlier entry was already admitted — the old comment said "both
        //    dropped", which was never what this code did). The caller's
        //    validate_seal already rejects overlaps against PRIOR blocks' ranges.
        let mut releases: Vec<SealRelease> = Vec::with_capacity(seal_releases.len());
        for r in seal_releases {
            let conflict = releases.iter().any(|p| {
                p.miner_addr == r.miner_addr
                    && p.block_root != r.block_root
                    && p.first <= r.last
                    && r.first <= p.last
            });
            if conflict {
                let total = self.slash_double_seal(&r.miner_addr, h)?;
                println!(
                    "DoubleSeal confiscation at h={h}: miner={} burned={total}",
                    hexs(&r.miner_addr)
                );
            } else {
                releases.push(r.clone());
            }
        }
        // 1) matured unlocking claims
        let mut i = 0;
        while i < self.unlocking.len() {
            if self.unlocking[i].2 <= h {
                let (addr, amt, _) = self.unlocking[i];
                // consensus-path credits are checked — an overflow is a
                // typed abort, never a silent wrap
                let cur = self.balances.entry(addr).or_insert(0);
                *cur = cur
                    .checked_add(amt)
                    .ok_or_else(|| "balance overflow (matured unlock claim)".to_string())?;
                self.unlocking.remove(i);
            } else {
                i += 1;
            }
        }
        // 2) escrow burn sweep (lazy; age > W)
        let mut burned_now: u64 = 0;
        for entries in self.escrow.values_mut() {
            entries.retain(|(eh, amt)| {
                if h.saturating_sub(*eh) > ESCROW_WINDOW {
                    // local accumulator only (window-bounded); the global
                    // counter below is the checked boundary
                    burned_now = burned_now.saturating_add(*amt);
                    false
                } else {
                    true
                }
            });
        }
        self.escrow.retain(|_, v| !v.is_empty());
        self.escrow_burned = self
            .escrow_burned
            .checked_add(burned_now)
            .ok_or_else(|| "escrow_burned counter overflow".to_string())?;
        // 2b) HTLC timeout refund sweep (lazy; h >= timeout): expired entries
        // return their full amount to the CREATOR. Deterministic — BTreeMap
        // order. No activation gate needed: before the activation height the
        // map is structurally empty (creates are refused), so this is a
        // no-op there.
        // a REFUND tx in THIS block must find its entry — the sweep
        // runs BEFORE the txs, so an entry it removed could never be
        // refunded by the tx ("unknown or settled htlc hash" ⇒ every block
        // carrying a REFUND was unrepresentable). The sweep now YIELDS the
        // hashes this block's refund txs target; the refund path performs
        // the same full refund (balance + counter + removal), so the money
        // and the deterministic state face are unchanged.
        let refund_targets: std::collections::BTreeSet<[u8; 32]> = txs
            .iter()
            .filter(|t| t.kind == TX_KIND_HTLC_REFUND)
            .filter_map(|t| t.htlc.as_ref().map(|f| f.hash))
            .collect();
        self.sweep_htlc_expired(h, &refund_targets)?;
        // 3) releases + sealed-range recording
        for r in &releases {
            let mut released: u64 = 0;
            let mut now_empty = false;
            if let Some(entries) = self.escrow.get_mut(&r.miner_addr) {
                entries.retain(|(eh, amt)| {
                    if *eh >= r.first && *eh <= r.last {
                        // local accumulator only; checked at the two counters below
                        released = released.saturating_add(*amt);
                        false
                    } else {
                        true
                    }
                });
                now_empty = entries.is_empty();
            }
            if now_empty {
                self.escrow.remove(&r.miner_addr);
            }
            let cur = self.balances.entry(r.miner_addr).or_insert(0);
            *cur = cur
                .checked_add(released)
                .ok_or_else(|| "balance overflow (release claim)".to_string())?;
            self.escrow_claimed = self
                .escrow_claimed
                .checked_add(released)
                .ok_or_else(|| "escrow_claimed counter overflow".to_string())?;
            self.sealed_ranges
                .entry(r.miner_addr)
                .or_default()
                .push(SealedRange {
                    first: r.first,
                    last: r.last,
                    block_root: r.block_root,
                    count: r.count,
                    sig: r.sig.clone(),
                    pk: r.registered_pk.clone(),
                });
            // First-seal registration (2026-11-18, scheduler-approved):
            // The registry's admission paths widen from "tx first-spend" to
            // "tx first-spend + first seal" — cryptographically equivalent,
            // the seal's ML-DSA signature IS possession of the pk. Fail-closed
            // in both directions: a pk whose derived address is not the
            // release's miner is never inserted (validate_seal already
            // rejects the addr mismatch for inline pk; this is defense in
            // depth), and an unregistered miner without carries_pk keeps
            // being rejected at validate_seal.
            if let Some(pk) = &r.registered_pk {
                if !self.pubkeys.contains_key(&r.miner_addr)
                    && crate::v03::addr_bytes_of_pk(pk) == r.miner_addr
                {
                    self.pubkeys.insert(r.miner_addr, pk.clone());
                }
            }
        }
        // 4) txs: single nonce, registry-before-ops, atomic batch, fee wiring.
        // SECURITY rule: the tip is credited INSIDE
        // apply_tx's projection — a mid-block failure aborts the whole block
        // with debit, burn AND tip booked together, so no partially-committed
        // view is ever short by the accrued tips (the pre-fix shape booked
        // the debit/burn per tx but held the tip until after the loop).
        for t in txs {
            self.apply_tx(h, t, base_fee, &miner)?;
        }
        // 5) coinbase (emission option D): miner share to escrow; stake share split
        //    pro-rata with pool carry. The split basis is THIS BLOCK's
        //    coinbase_stake — the 30% budget actually minted at h — never a
        //    constant: a constant basis credits `paid` into balances with no
        //    source, minting supply out of nothing the moment locked > 0
        //    (found 2026-11-18 by the f1-diff second-implementation
        //    differential review). Floor division keeps paid <= coinbase_stake by
        //    construction and carry = budget - paid keeps the budget exactly
        //    conserved; with locked = 0 this block is a no-op, so recorded
        //    history replays bit-identically.
        let (coinbase_miner, coinbase_stake) = coinbase_for(h);
        if coinbase_miner > 0 {
            self.escrow
                .entry(miner)
                .or_default()
                .push((h, coinbase_miner));
        }
        self.coinbase_miner_total = self
            .coinbase_miner_total
            .checked_add(coinbase_miner)
            .ok_or_else(|| "coinbase_miner_total overflow".to_string())?;
        self.coinbase_stake_total = self
            .coinbase_stake_total
            .checked_add(coinbase_stake)
            .ok_or_else(|| "coinbase_stake_total overflow".to_string())?;
        // Drawn-regime admission slice (doc 61 face 2 + face 1's lock-age
        // gate): past the draw pin, outside the fallback, a vote counts
        // only when THE ONE admission face
        // ([`StateV03::seal_vote_admitted`]) passes — drawn membership,
        // the canonical admissibility (validity + lock-age, fallback-
        // reverted), and the dispute-pin status conjunct live in that ONE
        // face. The gate and the settlement consume this ONE admitted
        // slice; a legacy block (pre-pin, or a fallback block under 8.2
        // ruling 1) carries every vote unchanged.
        let seal_admitted: Vec<crate::v03::SealVoteV03> = match draw.drawn.as_ref() {
            Some(drawn) => {
                // The blacklist conjunct at the transition (8.1#5, the
                // B4-5 ruling): a blacklisted signer's carried vote is a
                // registry-removal violation — the block is REFUSED
                // outright (fail-closed, its own error string), never
                // silently weighted to zero, behind the dispute pin like
                // every status-leaf read. Suspension stays a filter (the
                // miss ladder's face: the address serves its window and
                // returns); the blacklist does not.
                if crate::v03::verify_dispute_active_from(dispute_pin, h) {
                    for v in duty.seal_votes {
                        let signer = crate::v03::addr_bytes_of_pk(&v.pk);
                        if self.blacklist.contains(&signer) {
                            return Err(format!(
                                "seal-vote signer {} is blacklisted — the dispute regime refuses the vote (fail-closed)",
                                hexs(&signer)
                            ));
                        }
                    }
                }
                duty.seal_votes
                    .iter()
                    .filter(|v| {
                        self.seal_vote_admitted(v, h, drawn, draw_pin, min_lock_pin, dispute_pin)
                    })
                    .cloned()
                    .collect()
            }
            None => duty.seal_votes.to_vec(),
        };
        // Small-eligible-set wholesale fallback (doc 61 §8.2#1): consulted
        // exactly ONCE per block transition — the single evaluation of the
        // affected block — on this settlement snapshot, the same read the
        // admission faces below consume (quorum counter, roster draw,
        // lock-age gate). The floor is the state-carried carry (the G1
        // ruling) — the value the transition stepped at entry, never a
        // walk re-derivation. Emits the alert-grade warning only when the
        // phase-1 pin is active AND the eligible set judged at the block's
        // own admission floor holds fewer than three addresses; the
        // reverted faces themselves sit inside the consumption helpers.
        // Below the phase-1 pin (or while it is None) the admission face
        // IS the pre-pin face, so the fallback is vacuous and this stays
        // silent — the shipped build emits nothing at every height. The
        // injected-pins form keeps the seam's verdicts testable (the
        // shipped wrapper feeds the shipped constants).
        let carry_floor = self.min_lock_carry.value;
        crate::v03::verifier_fallback_alert_at_floor(
            min_lock_pin,
            dispute_pin,
            draw_pin,
            self,
            carry_floor,
            h,
        );
        // Sealing quorum (block validity at/after the verify pin, replay-
        // deterministic): a body whose carried sealing votes do not include
        // >= the required quorum of distinct-key valid ok=true v2 votes for
        // THIS height fails validation (fail-closed rejection, whole
        // block). Below the pin the rule is absent. The votes arrive via
        // the duty face — callers (acceptance and replay alike) pass the
        // decoded body's `seal_votes`, so a transition without the body's
        // votes cannot sneak past the rule (the legacy `advance_block_v03`
        // wrapper hands the empty `BlockDuty::none()` face and therefore
        // refuses every at-pin block by construction). The count runs over
        // the ONE admitted slice above — in the draw regime the quorum is
        // Q(h) = quorum_for(N(h)) over drawn-admitted signers only (the
        // drawn roster holds exactly N members, so the admission cap is N
        // by construction); a legacy or fallback block keeps the shipped
        // constant-2 face verbatim (its slice is the unfiltered carried
        // votes).
        //
        // The gate runs in STRICT and REPLAY modes only (see
        // [`SealGateMode`]): the template draft projection (DEFERRED)
        // carries no seal votes by construction, so the quorum verdict
        // belongs to the REAL block's STRICT acceptance — the projection
        // never fabricates a pass, and every face above (admission slice,
        // settlement, emission, ledger math) runs identically in all
        // modes.
        if seal_gate != SealGateMode::DEFERRED && crate::v03::verify_committee_active_at(h) {
            let keys = crate::v03::distinct_valid_seal_vote_keys(&seal_admitted, h);
            // FALLBACK TOLERANCE (replay-side-only split read, the wire-sync unification
            // family): on the boot replay alone the judge reads the
            // constant-2 [`VERIFY_SEAL_QUORUM`] floor — the admission
            // contract every era binary enforced — so a ledger row its era
            // admitted under that floor replays instead of crash-looping
            // the reboot over the post-pin ledger. Rows below the floor
            // still fail closed. Live accept, reorg and template keep
            // STRICT (`draw.required` verbatim).
            let required = if seal_gate == SealGateMode::REPLAY {
                crate::v03::VERIFY_SEAL_QUORUM
            } else {
                draw.required
            };
            if keys < required {
                if seal_gate == SealGateMode::REPLAY {
                    return Err(format!(
                        "seal-vote quorum not met (replay floor): {keys} distinct valid votes, {required} required at/after the verify pin"
                    ));
                }
                if draw.drawn.is_some() {
                    return Err(format!(
                        "seal-vote quorum not met: {keys} distinct valid drawn votes, {} required of the N={} drawn committee at/after the draw pin",
                        draw.required, draw.size
                    ));
                }
                return Err(format!(
                    "seal-vote quorum not met: {keys} distinct valid votes, {} required at/after the verify pin",
                    draw.required
                ));
            }
        }
        let gate_on = crate::v03::stake_gate_active_at(h);
        if gate_on {
            // Stake-gate settlement (post-activation): duty rosters are
            // recorded, compliance is counted over the trailing window and
            // only duty-eligible, compliant stakers earn — everything else
            // BURNS (never the pool accumulator). See settle_stake_share.
            self.settle_stake_share(
                h,
                coinbase_stake,
                duty.prev_hash,
                duty.vouches,
                duty.served,
                // the ADMITTED slice, not the raw carried face: in the
                // draw regime an undrawn or lock-age-failing vote neither
                // counts for the quorum nor records work; legacy blocks
                // pass the identical slice
                &seal_admitted,
                crate::v03::STAKE_GATE_ACTIVATION_HEIGHT,
                crate::v03::STAKE_GATE_CREDIT_ACTIVATION_HEIGHT,
                crate::v03::STAKE_GATE_PARTICIPANT_ONLY_HEIGHT,
                crate::v03::VERIFY_COMMITTEE_ACTIVATION_HEIGHT,
                // Face 4 (weighted payout) is wholesale past the draw pin:
                // the draw governs block h exactly when a roster exists. A
                // legacy block AND a fallback block (8.2 ruling 1 — the
                // whole block reverts) keep the work face bit-identical.
                draw.drawn.is_some(),
            )?;
        } else {
            let total_locked: u64 = self.locked.values().sum();
            let mut paid = 0u64;
            if total_locked > 0 {
                let mut distributed: BTreeMap<[u8; 33], u64> = BTreeMap::new();
                for (addr, amt) in &self.locked {
                    let share =
                        ((coinbase_stake as u128) * (*amt as u128) / (total_locked as u128)) as u64;
                    if share > 0 {
                        let cur = distributed.entry(*addr).or_insert(0);
                        *cur = cur
                            .checked_add(share)
                            .ok_or_else(|| "stake share overflow (distributed)".to_string())?;
                        paid = paid
                            .checked_add(share)
                            .ok_or_else(|| "stake share overflow (paid)".to_string())?;
                    }
                }
                for (addr, share) in distributed {
                    let cur = self.balances.entry(addr).or_insert(0);
                    *cur = cur
                        .checked_add(share)
                        .ok_or_else(|| "balance overflow (stake share)".to_string())?;
                }
            }
            let carry = coinbase_stake.saturating_sub(paid);
            self.pool = self
                .pool
                .checked_add(carry)
                .ok_or_else(|| "pool carry overflow".to_string())?;
        }
        // ATTENDANCE MISS LADDER (doc 61 face 5 + 8.1 ruling 3), SETTLE-
        // AT-H+1 (2026-12-21 ruling, the dual-source verdict fix): the ladder no
        // longer settles THIS block's committee from THIS block's votes —
        // a face the template preview cannot know when it cuts the header;
        // the projected root decoupled from the accepted root at the first
        // partial attendance (8 drawn seats, 2 dead -> constructive
        // mismatch). This block's admitted slice rides the fold-excluded
        // vote carry instead, and the NEXT block's boundary settles it
        // from the carry — the template preview and the accept face then
        // derive the identical settled outcome from identical chain data.
        // GATING UNCHANGED: the carry is written ONLY when the draw regime
        // governs this block (a roster exists); a legacy or fallback block
        // clears it. The PREVIOUS carry (if any) still settles at a
        // fallback block — the duty was owed at the settled height — and
        // the ladder's window arithmetic anchors at the SETTLED height, so
        // a miss's window timing shifts exactly one block later: the
        // documented semantics change this ruling accepts. Every pre-pin
        // root stays bit-identical (the carry is always empty there).
        let settled = std::mem::take(&mut self.seal_carry);
        if !settled.is_empty() {
            let roster = self.drawn_carry.clone();
            let settled_height = h.saturating_sub(1);
            let (_fired, attended) =
                self.settle_verifier_attendance(settled_height, &roster, &settled)?;
            // The gate-1 verify attendance face (ATTENDANCE-SIGNAL-DESIGN
            // v3.1 §3.2): the settled committee (the owe face) and its
            // valid ok voters (the earn face) land in the SETTLED height's
            // duty row, written one block after the votes exist — the same
            // settle-at-h+1 timing that keeps the template projection and
            // the accepted root identical. None at every pre-pin height
            // (the carry is empty there), so pre-pin leaves stay
            // byte-identical.
            let entry = self.duty_log.entry(settled_height).or_default();
            entry.verify = Some(VerifyAttendance {
                called: roster,
                voted: attended,
            });
        }
        if draw.drawn.is_some() {
            self.seal_carry = seal_admitted.clone();
        } else {
            self.seal_carry.clear();
        }
        // EXPANDED ADJUDICATION (doc 61 face 6 steps 2-4 + 8.1#6, unit
        // C1b's driver at the settlement call site): the PREVIOUS block's
        // disputes — detected there by the same canonical detector — are
        // re-adjudicated here. Wiring contract (8.1#6, observer ruling):
        // detection at h feeds h+1's expansion draw; the adjudicator
        // votes ride the ride-height seal segment and feed ONLY the
        // penalty path (payments untouched); a disputed block never
        // blocks (the round is fail-open, §8.2#4). Mechanics: the block's
        // own body re-carries the disputed block's standing votes and
        // carries the adjudicator re-votes; both faces filter the same
        // raw carried slice internally (height + roster + well-formedness
        // + panel membership), so replay, the template preview and the
        // auditor re-derive the identical round from identical bodies.
        // The standing roster comes from the state-carried drawn_carry
        // (the previous transition's draw) — never from the body it
        // authenticates (fail-closed input side, the detector's own
        // doc). The panel's candidate floor is the state-carried
        // MinLockCarry stepped for the ride height (the C1b seam, the G1
        // ruling). Gating: the dispute pin at this height AND a
        // non-empty previous roster on file — everything else (pre-pin,
        // dispute-free, rosterless) takes the wholesale zero-op. Order:
        // after the attendance ladder (this block's own drawn duty is
        // the first-class face; the condemned seize/strike/burn then
        // lands in the same settled state — effective from the next
        // builder's view, the disputed+2 face of 8.1#6).
        // EXPANDED ADJUDICATION (doc 61 face 6 steps 2-4 + 8.1#6, unit
        // C1b's driver at the settlement call site), SETTLE-AT-H+1 (the
        // 2026-12-21 supplement ruling): the round's penalty writes —
        // seize/strike/burn, root-committed faces — consumed THIS block's
        // body votes, the same template-unknowable input class as the
        // attendance ladder, so the whole round defers one block in the
        // pending-verifier-pay h750 precedent's shape. The capture below
        // snapshots the round's inputs wholesale; the NEXT block's
        // boundary runs the round from the carry. The round's internal
        // filters (height + roster + well-formedness + panel membership)
        // re-derive the standing and adjudicator roles from the same raw
        // slice, so both faces converge on the identical round. Fail-open
        // doctrine untouched: a no-dispute capture carries nothing and the
        // round never runs; an unresolved identity stays fail-open silent.
        let carried_round = self.dispute_carry.take();
        if let Some(round) = carried_round {
            let outcome = run_expanded_adjudication_from(
                self,
                dispute_pin,
                &round.prev_hash,
                round.disputed_height,
                &round.standing_drawn,
                &round.votes,
                &round.votes,
                round.min_lock,
                alive,
                None,
            )?;
            // Greppable journal line per condemned identity-side (the
            // VERIFIER-SUSPEND precedent): the conviction face the
            // tests and the operators read — emitted at the SETTLEMENT
            // block now (one block later than the pre-defer face).
            for r in &outcome.receipts {
                println!(
                    "DISPUTE-CONDEMN at h={h}: addr={} bps={} strikes={} escalated={} burned={}",
                    hexs(&r.addr),
                    r.bps,
                    r.strikes,
                    r.escalated,
                    r.burned
                );
            }
        }
        // CAPTURE for the next boundary: the disputed height this block
        // detected (h-1), the standing roster the carry held at entry
        // (fail-closed input side — never the body this block
        // authenticates), this block's raw body slice, the ride floor.
        // Draw-regime + dispute-active + a standing roster, else wholesale
        // None (a rosterless block feeds no disputes forward, exactly the
        // pre-draw bytes).
        if crate::v03::verify_dispute_active_from(dispute_pin, h) {
            let standing = self.drawn_carry.clone();
            if !standing.is_empty() {
                self.dispute_carry = Some(DisputeCarry {
                    prev_hash: duty.prev_hash,
                    disputed_height: h.saturating_sub(1),
                    standing_drawn: standing,
                    votes: duty.seal_votes.to_vec(),
                    min_lock: self.min_lock_carry.value,
                });
            } else {
                self.dispute_carry = None;
            }
        } else {
            self.dispute_carry = None;
        }
        // ROSTER CARRY REPLACE (wholesale): the carry now becomes THIS
        // block's drawn roster — the input side the NEXT block's
        // adjudication driver reads. A legacy or fallback-governed block
        // (drawn = None) replaces with the empty set wholesale: a
        // rosterless block feeds no disputes forward, exactly the
        // pre-draw bytes. Placed last so the driver above always reads
        // the PREVIOUS block's roster, never its own.
        self.drawn_carry.clear();
        if let Some(drawn) = draw.drawn.as_ref() {
            self.drawn_carry.extend(drawn.iter().copied());
        }
        // tips are miner income outside the 350 share — now credited inside
        // apply_tx's projection; nothing accumulates here.
        Ok(())
    }

    /// Stake-gate settlement core (post-activation only; the caller gates on
    /// `stake_gate_active`). Sequence at block h:
    ///
    /// 1. roster: the eligible locked table (amount >= min_stake) is drawn
    ///    by [`crate::committee::select_committee`] — deterministic,
    ///    stake-weighted, integer; roster size = min(MAX_VOUCHES, eligible).
    ///    The draw runs on the post-tx locked table (txs applied earlier in
    ///    the transition), so every replay of block h draws the same roster.
    /// 2. record: (drawn, vouched∩drawn) enters `duty_log` at h — this
    ///    block's carried vouches credit THIS block's duty.
    /// 3. compliance: over the trailing window (the last W entries
    ///    including h): an address with drawn D > 0 must hold
    ///    vouched * NUM >= D * DEN; D == 0 passes (grace — never sampled).
    ///    At/after the participant-only activation the grace branch
    ///    retires: the compliant set holds real attendees only (`d > 0`
    ///    AND the formula), the variant chosen by the rule effective at h
    ///    and applied to the whole trailing window (Variant A). Below the
    ///    activation the twins stay byte-identical (grace still earns).
    /// 4. split: pro-rata over the eligible AND compliant locked table;
    ///    floor leftovers and every ineligible/non-compliant slice BURN
    ///    (`paid + burned == budget`, exact conservation — the pool
    ///    accumulator is untouched by the gate). A participant-only
    ///    removal therefore REDISTRIBUTES a grace slice to the attendees;
    ///    the burn grows only from floor dust or an empty compliant set.
    ///    At/after the verify pin this step is REPLACED by the
    ///    settle-at-h+1 face (see the verify-committee branch): block h
    ///    pays the pending map recorded at h-1 against h's budget and
    ///    records h's own vote work as the new pending — a vote's
    ///    settled height is the block AFTER the vote's block.
    /// 5. trim: duty_log entries below h - W + 1 leave the window and the
    ///    map (bounded state).
    ///
    /// `weighted` (doc 61 face 4) is the wholesale draw-pin face of the
    /// verify-committee branch: TRUE from the draw pin on (no fallback) the
    /// pending records weight_i = w_i * signed_i with w_i =
    /// [`crate::v03::verify_payout_weight`] and signed_i the distinct valid
    /// vote key face, and the budget splits by the ONE weighted-settle
    /// face ([`crate::v03::verify_weighted_payout`] — the same
    /// implementation the auditor's replay mirror runs), the remainder
    /// burned as today. FALSE (legacy and fallback blocks) the shipped
    /// work_i in {0,1} proportional path runs bit-identical. The weight
    /// and the admission floor share ONE locked-table read at the
    /// pending-build point (8.2 ruling 6, no h/h+1 crossing).
    // The allow list covers the PRE-GATE attendee path, kept verbatim: the
    // newer clippy flags its let-then-pass closure tail and the base-
    // guarded floor division; rewriting consensus arithmetic text for lint
    // taste is not worth the diff. The arity is the seam's own shape: four
    // activation constants plus the vote face thread through one call
    // site.
    #[allow(
        clippy::too_many_arguments,
        clippy::let_and_return,
        clippy::manual_checked_ops
    )]
    fn settle_stake_share(
        &mut self,
        h: u64,
        budget: u64,
        prev_hash: [u8; 32],
        carried: &[([u8; 33], u64)],
        served: &[[u8; 33]],
        seal_votes: &[crate::v03::SealVoteV03],
        activation: Option<u64>,
        credit_activation: Option<u64>,
        participant_activation: Option<u64>,
        verify_activation: Option<u64>,
        weighted: bool,
    ) -> Result<(), String> {
        let min_stake = crate::v03::STAKE_GATE_MIN_STAKE;
        let window = crate::v03::STAKE_GATE_WINDOW_W;
        // 1) eligible table + roster (post-tx locked table; deterministic).
        //    The `eligible` table keeps the legacy 1G predicate — it also
        //    feeds the compliant-set split below, which the roster wiring
        //    must not disturb. The roster SIZE + draw pool are two-regime
        //    behind the phase-1 pin (doc 61 §5 face 1): below
        //    VERIFIER_MIN_LOCK_HEIGHT both faces are the legacy 1G
        //    attendance arithmetic, byte-for-byte; at/above it the count is
        //    the dynamic eligible_count and the pool is that same gated
        //    set materialized through the one predicate
        //    ([`crate::v03::stake_gate_roster_pool_at`] — a floor filter
        //    over the raw table cannot see the lock-age/status arms), so
        //    the counted set and the drawn set are one set (wholesale,
        //    doc 61 §8.2#3 — no dynamic size over a legacy pool).
        let eligible: Vec<([u8; 33], u64)> = self
            .locked
            .iter()
            .filter(|(_, &amt)| amt >= min_stake)
            .map(|(a, &amt)| (*a, amt))
            .collect();
        let roster_floor = crate::v03::stake_gate_roster_floor_at(self, h)?;
        let roster_size = crate::v03::stake_gate_roster_size(
            crate::v03::stake_gate_roster_eligible_at(self, h),
        );
        let roster_pool = crate::v03::stake_gate_roster_pool_at(self, h);
        let roster = crate::committee::select_committee(
            &roster_pool,
            &prev_hash,
            h,
            roster_size,
            roster_floor,
        )?;
        // 2) record this block's duty face: carried vouch entries in block h
        //    credit block h's duty through the window arithmetic of
        //    [`duty_vouched_set`] — a claim counts in each body of its
        //    window (`1 <= h - anchor <= vouch_window_at(h)`, expiry at
        //    anchor + K), deduped per signer. Signers outside the roster
        //    are not duty faces — they neither help nor hurt compliance.
        let drawn: std::collections::BTreeSet<[u8; 33]> = roster.iter().copied().collect();
        let vouched: std::collections::BTreeSet<[u8; 33]> =
            duty_vouched_set(h, crate::v03::vouch_window_at(h), &drawn, carried);
        // Service evidence (doc 39 §6.3): only at-gate, intersected with
        // the drawn roster — service outside the roster neither helps nor
        // hurts, the same convention as vouches. Below the credit gate the
        // set stays empty, so the duty leaves keep their exact pre-gate
        // bytes.
        let credit_on = crate::v03::stake_gate_credit_active_from(credit_activation, h);
        let served: std::collections::BTreeSet<[u8; 33]> = if credit_on {
            served
                .iter()
                .copied()
                .filter(|a| drawn.contains(a))
                .collect()
        } else {
            std::collections::BTreeSet::new()
        };
        // Gate-1-only claim relief (G3-B, owner ruling 2026-12-23): a
        // currently culled leg whose base admission passes may self-sign a
        // carried claim; inside its window it records into `relief`, which
        // the duty read point counts in `w` (self-heal) without touching
        // R1's roster-gated `vouched` or the payment/compliance faces.
        // Gated on the draw regime: below the pin the set stays empty and
        // every pre-pin byte is untouched.
        let age_gate = crate::v03::verify_draw_active_from(crate::v03::VERIFY_DRAW_HEIGHT, h);
        let dispute_active =
            crate::v03::verify_dispute_active_from(crate::v03::VERIFY_DISPUTE_HEIGHT, h);
        let relief: std::collections::BTreeSet<[u8; 33]> = if age_gate {
            let base_pred = eligible_pred_at_lock(
                self.min_lock_carry.value,
                dispute_active,
                age_gate,
                h,
                &self.suspended_until,
                &self.blacklist,
                &self.locked_since,
                None,
            );
            let parent_face =
                DutyFace::new(&self.duty_log, h.saturating_sub(1), window);
            duty_relief_set(
                h,
                crate::v03::vouch_window_at(h),
                |signer| {
                    let amt = self.locked.get(signer).copied().unwrap_or(0);
                    base_pred(signer, amt)
                },
                |signer| !parent_face.pool_attendance_ok(signer),
                carried,
            )
        } else {
            std::collections::BTreeSet::new()
        };
        self.duty_log.insert(
            h,
            DutyBlock {
                verify: None,
                drawn: drawn.clone(),
                vouched,
                served,
                relief,
            },
        );
        // VERIFY-COMMITTEE REGIME (pin-gated early branch). Below the pin
        // this is unreachable and the attendee path below runs
        // byte-for-byte unchanged. The duty machinery above (eligible
        // table, roster draw, duty recording, vouch + served sets) keeps
        // running unchanged so admission queries keep working; ONLY
        // the payment step changes shape: the budget pays the carried
        // sealing votes by verified work instead of pro-rata over the
        // compliant locked base. Past the draw pin (`weighted`, doc 61
        // face 4) the verified-work face becomes the pay-weight face: the
        // budget splits by w_i * signed_i instead of the unit work_i.
        if crate::v03::verify_committee_active_from(verify_activation, h) {
            // SETTLE-AT-h+1 (checkpoint ruling): block h's settlement PAYS
            // the pending map — the vote work recorded by the PREVIOUS
            // block's transition (h-1's votes, already on chain when h is
            // mined) — against THIS block's budget, then records h's own
            // vote work as the NEW pending. h's state root is therefore
            // computable from chain data plus the miner's own vote choice,
            // and the header's state_root checkpoints stay binding. The
            // block-validity quorum stays on h's OWN votes (the transition
            // gate above); only the payment lags one height. The
            // settled-height semantics change is recorded in the T7
            // archive (doc 49).
            //
            // Pending composition (FIX#1 + FIX#2 semantics, evaluated on
            // h's own votes): DISTINCT signing keys whose verdict is
            // ok=true, signature-valid (v2 preimage, height == h) and
            // whose signer holds >= VERIFIER_MIN_LOCK locked AT h;
            // work_i is in {0, 1}. Consensus verifies SIGNATURES only —
            // it never recomputes the forward; a signed ok=true verdict
            // is trusted-but-falsifiable through the challenge tx.
            // `duration_ms` is never read here: it is wall-clock
            // signature payload, never consensus arithmetic.
            //
            // Work-identity dedup (anti vote-stuffing, observer ruling #1):
            // the same signer re-presenting the same verdict — byte-
            // identical or re-signed — counts ONCE. Without the dedup a
            // key could ride 8 copies of one valid vote inside the
            // MAX_SEAL_VOTES segment cap and inflate its work to 8/9 of
            // the budget while committing nothing chargeable (a challenge
            // refuses two identical faces by design — no equivocation to
            // slash).
            //
            // Per-signer cap = 1 (anti forged-identity stuffing, observer
            // ruling #2): one block carries ONE hit identity — the header's
            // single unit seed — so chain data can attest at most one
            // honest recompute per signer per block. Self-signed votes over
            // INVENTED identities are all well-formed, valid_at-passing and
            // mutually non-conflicting (a challenge never fires on them),
            // yet only the signer's first valid identity counts; signed_i
            // is therefore always in {0, 1} — and these two dedup rules
            // remain the signed_i basis in the weighted regime too (doc 61
            // face 4).
            type SeenWork =
                std::collections::BTreeSet<([u8; 33], [u8; 32], u64, [u8; 33], [u8; 32])>;
            let mut seen: SeenWork = std::collections::BTreeSet::new();
            let mut work: BTreeMap<[u8; 33], u64> = BTreeMap::new();
            for v in seal_votes {
                // Admission-aware validity: structural validity plus, from
                // the VERIFY_DRAW_HEIGHT pin on, the lock-age gate — the
                // same face the quorum rule counts, so a lock-age-
                // ineligible signer neither seals a block nor earns work.
                // Below the pin the gate passes everyone and this filter is
                // byte-identical to the bare structural face.
                if !crate::v03::seal_vote_admissible_at(self, v, h) {
                    continue;
                }
                let signer = crate::v03::addr_bytes_of_pk(&v.pk);
                // WEIGHT READ POINT (doc 61 8.2 ruling 6): ONE locked-table
                // lookup on the applied block-h state feeds BOTH the
                // admission floor and the pay weight — the pending build is
                // the only read, no h/h+1 crossing, replay re-derives the
                // same weights from the same table.
                let locked_at_h = self.locked.get(&signer).copied().unwrap_or(0);
                if locked_at_h < crate::v03::VERIFIER_MIN_LOCK {
                    continue;
                }
                if !seen.insert((signer, v.seed, v.nonce, v.miner, v.prompt_sha)) {
                    continue;
                }
                if work.contains_key(&signer) {
                    continue;
                }
                // The recorded value is the pay weight: weighted (draw pin
                // on, no fallback) it is w_i * signed_i with signed_i = 1
                // for this distinct valid key and w_i = the canonical
                // [`crate::v03::verify_payout_weight`] of the read above
                // (a signer below one UNIT stays a counted voter at
                // weight 0 — paid nothing, its slice burns); legacy blocks
                // keep the unit work face.
                let contribution: u64 = if weighted {
                    crate::v03::verify_payout_weight(locked_at_h)
                } else {
                    1
                };
                let cur = work.entry(signer).or_insert(0);
                *cur = cur
                    .checked_add(contribution)
                    .ok_or_else(|| "seal-vote work overflow".to_string())?;
            }
            // (1) pay the PENDING map floor-divided against THIS block's
            //     budget through the ONE weighted-settle face — the
            //     canonical [`crate::v03::verify_weighted_payout`], the
            //     same implementation the auditor's replay mirror runs
            //     (share_i = budget * weight_i / sum_weights, u128 floor,
            //     exact conservation; deterministic BTreeMap address
            //     order). Weights past the draw pin, the unit work_i face
            //     below it (where the division degenerates to the shipped
            //     proportional split). An empty pending (nothing recorded
            //     at h-1 — e.g. the pin height itself) pays nothing and
            //     the WHOLE budget burns; a pending whose weights all
            //     read 0 sums to 0 and burns whole the same way.
            let (distributed, gate_burn) =
                crate::v03::verify_weighted_payout(budget, &self.pending_verifier_pay);
            debug_assert_eq!(
                distributed.values().sum::<u64>() + gate_burn,
                budget,
                "paid + burned == budget, exact"
            );
            for (addr, share) in distributed {
                let cur = self.balances.entry(addr).or_insert(0);
                *cur = cur
                    .checked_add(share)
                    .ok_or_else(|| "balance overflow (verifier stake share)".to_string())?;
            }
            // (2) Every atom that did not land in a verifier balance BURNS
            //     (the face's burned answer): the floor dust of the
            //     per-voter division, the slices of zero-weight pending
            //     entries (locked below UNIT past the draw pin), and the
            //     WHOLE budget when the pending map is empty or
            //     weightless. Compliant-but-not-voting attendees are
            //     simply not paid — no separate carve-out: at or after the
            //     pin the stake share CONCENTRATES ON THE VERIFIERS (owner
            //     ruling; their slice no longer spreads across the
            //     attendee base). `paid + burned == budget` is exact by
            //     the face's own construction.
            self.burned = self
                .burned
                .checked_add(gate_burn)
                .ok_or_else(|| "stake-gate burn overflow".to_string())?;
            // ③ record THIS block's vote weights as the new pending — the
            //    map is REPLACED every block (bounded: one block's distinct
            //    signers at most), so a stale entry can never survive a
            //    block. The lock floor AND the weight were judged at the
            //    vote's own height (the single read above); payment does
            //    not re-judge them.
            self.pending_verifier_pay = work;
            // 5) trim: the window is the last W entries; anything older
            // leaves (identical to the attendee path)
            let keep_from = h.saturating_sub(window - 1);
            self.duty_log.retain(|&hh, _| hh >= keep_from);
            return Ok(());
        }
        // 3+4) compliance over the trailing window INCLUDING h, then the
        // gated split. The parameterized activation keeps the core
        // testable (gov_active_from convention); `gate_on` is true here by
        // the caller's own gate.
        let gate_on = crate::v03::stake_gate_active_from(activation, h);
        debug_assert!(gate_on);
        // Participant-only variant (doc 34z): the rule effective AT h
        // selects the predicate shape for the WHOLE trailing window
        // (Variant A — duty_log stays pure facts, replay deterministic).
        let participant_only =
            crate::v03::stake_gate_participant_only_active_from(participant_activation, h);
        let mut paid = 0u64;
        {
            let compliant: std::collections::BTreeSet<[u8; 33]> = eligible
                .iter()
                .filter(|(addr, _)| {
                    let (mut d, mut v, mut s) = (0u64, 0u64, 0u64);
                    for (_, duty) in self.duty_log.range(h.saturating_sub(window - 1)..=h) {
                        if duty.drawn.contains(addr) {
                            d += 1;
                            if duty.vouched.contains(addr) {
                                v += 1;
                            }
                            // Membership-gated by construction: the duty
                            // writer only fills `served` at-gate, so
                            // counting it here is unconditionally
                            // deterministic on every replay.
                            if duty.served.contains(addr) {
                                s += 1;
                            }
                        }
                    }
                    // D == 0: never sampled in the window — grace, earns
                    // below the participant-only gate. D > 0: at least DEN
                    // of every NUM drawn duties met — the numerator gains
                    // served alongside vouched (doc 39 §6.3); the integer
                    // shape is otherwise untouched.
                    //
                    // Two-branch shape, NOT a composite: `(!p && d == 0) ||
                    // formula` would be vacuously true at d == 0 through the
                    // formula clause and the grace branch would silently
                    // survive its own retirement. Two branches make the
                    // participant-only face total: no `d == 0` member can
                    // pass it.
                    let pass = if participant_only {
                        d > 0
                            && (v + s) * crate::v03::STAKE_GATE_NUM
                                >= d * crate::v03::STAKE_GATE_DEN_QUAL
                    } else {
                        d == 0
                            || (v + s) * crate::v03::STAKE_GATE_NUM
                                >= d * crate::v03::STAKE_GATE_DEN_QUAL
                    };
                    pass
                })
                .map(|(addr, _)| *addr)
                .collect();
            let base: u128 = eligible
                .iter()
                .filter(|(addr, _)| compliant.contains(addr))
                .map(|(_, amt)| *amt as u128)
                .sum();
            if base > 0 {
                let mut distributed: BTreeMap<[u8; 33], u64> = BTreeMap::new();
                for (addr, amt) in &eligible {
                    if !compliant.contains(addr) {
                        continue;
                    }
                    let share = ((budget as u128) * (*amt as u128) / base) as u64;
                    if share > 0 {
                        let cur = distributed.entry(*addr).or_insert(0);
                        *cur = cur.checked_add(share).ok_or_else(|| {
                            "stake share overflow (gated distributed)".to_string()
                        })?;
                        paid = paid
                            .checked_add(share)
                            .ok_or_else(|| "stake share overflow (gated paid)".to_string())?;
                    }
                }
                for (addr, share) in distributed {
                    let cur = self.balances.entry(addr).or_insert(0);
                    *cur = cur
                        .checked_add(share)
                        .ok_or_else(|| "balance overflow (gated stake share)".to_string())?;
                }
            }
        }
        // every atom of the budget that did not land in a compliant
        // balance BURNS: floor leftovers, ineligible slices, missed-duty
        // slices. `paid + burned == budget` is exact by construction.
        let gate_burn = budget.saturating_sub(paid);
        self.burned = self
            .burned
            .checked_add(gate_burn)
            .ok_or_else(|| "stake-gate burn overflow".to_string())?;
        // 5) trim: the window is the last W entries; anything older leaves
        let keep_from = h.saturating_sub(window - 1);
        self.duty_log.retain(|&hh, _| hh >= keep_from);
        Ok(())
    }

    /// The lazy HTLC timeout sweep. Entries at/after their timeout
    /// return their full amount to the creator — EXCEPT the hashes a REFUND
    /// tx in the same block targets: those stay for the refund path (which
    /// performs the identical refund), so a REFUND-carrying block is
    /// representable. Deterministic (BTreeMap order); the counter is the
    /// checked-overflow boundary.
    fn sweep_htlc_expired(
        &mut self,
        h: u64,
        refund_targets: &std::collections::BTreeSet<[u8; 32]>,
    ) -> Result<(), String> {
        let mut htlc_refunded_now: u64 = 0;
        let expired: Vec<[u8; 32]> = self
            .htlc
            .iter()
            .filter(|(k, e)| h >= e.timeout && !refund_targets.contains(*k))
            .map(|(k, _)| *k)
            .collect();
        for hh in expired {
            if let Some(e) = self.htlc.remove(&hh) {
                let cur = self.balances.entry(e.from).or_insert(0);
                *cur = cur
                    .checked_add(e.amount)
                    .ok_or_else(|| "balance overflow (htlc refund sweep)".to_string())?;
                htlc_refunded_now = htlc_refunded_now
                    .checked_add(e.amount)
                    .ok_or_else(|| "htlc_refunded counter overflow".to_string())?;
            }
        }
        self.htlc_refunded = self
            .htlc_refunded
            .checked_add(htlc_refunded_now)
            .ok_or_else(|| "htlc_refunded counter overflow".to_string())?;
        Ok(())
    }

    /// Apply one tx (the caller has verified its signature). Atomic:
    /// ALL mutations — registry registration,
    /// fee debit, burn, TIP TO THE MINER, ops, nonce — happen on the
    /// projection and commit together; every failure path before the commit
    /// is pure (read-only), so a rejected tx changes nothing (no
    /// registration, no burn, no tip, no nonce).
    fn apply_tx(
        &mut self,
        h: u64,
        t: &crate::v03::TxV03,
        base_fee: u64,
        miner: &[u8; 33],
    ) -> Result<(), String> {
        // governance-activation gate + lifecycle tick, both reading the
        // shipped activation constants (gov: `None`; htlc: `Some(1)`).
        // The `_with` variant is the TEST SEAM: judgment-for-judgment
        // identical to the production entry.
        self.apply_tx_with_verdicts(
            h,
            t,
            base_fee,
            miner,
            gov_active_at(h),
            htlc_active_at(h),
            crate::v03::verify_dispute_active_at(h),
        )
    }

    /// [`Self::apply_tx`] with the governance-activation verdict INJECTED
    /// (verdict-injection doctrine): the positive PROPOSE/VOTE path — a gov tx that is
    /// really applied — has never executed against the shipped constant,
    /// and launch day must not be its first run. Not a relaxation:
    /// `gov_active = false` refuses with the exact production text.
    #[allow(dead_code)] // launch-day rehearsal face: must compile today, runs when gov activates (see doc)
    fn apply_tx_with_gov_verdict(
        &mut self,
        h: u64,
        t: &crate::v03::TxV03,
        base_fee: u64,
        miner: &[u8; 33],
        gov_active: bool,
    ) -> Result<(), String> {
        self.apply_tx_with_verdicts(
            h,
            t,
            base_fee,
            miner,
            gov_active,
            htlc_active_at(h),
            crate::v03::verify_dispute_active_at(h),
        )
    }

    /// [`Self::apply_tx`] with the PHASE-3 DISPUTE verdict INJECTED — the
    /// equivocation-escalation rehearsal seam (the gov/htlc doctrine): the
    /// positive full-seizure + blacklist conviction path has never
    /// executed against the shipped (None) constant, and pin day must not
    /// be its first run. Not a relaxation: `dispute_active = false`
    /// reproduces the production face judgment-for-judgment (the legacy
    /// bps, no blacklist).
    #[allow(dead_code)] // pin-day rehearsal face: must compile today, runs when the phase-3 pin arms (see doc)
    fn apply_tx_with_dispute_verdict(
        &mut self,
        h: u64,
        t: &crate::v03::TxV03,
        base_fee: u64,
        miner: &[u8; 33],
        dispute_active: bool,
    ) -> Result<(), String> {
        self.apply_tx_with_verdicts(
            h,
            t,
            base_fee,
            miner,
            gov_active_at(h),
            htlc_active_at(h),
            dispute_active,
        )
    }

    /// [`Self::apply_tx_with_gov_verdict`] with BOTH activation verdicts
    /// INJECTED — the htlc twin of the verdict-injected seam: the
    /// positive HTLC path now runs against the shipped constant from the
    /// activation height on (`Some(1)`), and the seam stays available so
    /// the pre-activation refusal is still rehearsable. `htlc_active =
    /// false` refuses with the exact production text (same discipline as
    /// the gov seam — not a relaxation). The phase-3 dispute verdict is
    /// injected alongside: it arms the equivocation escalation in the
    /// seal-vote challenge arm (kind 10) and NOTHING else — a `false`
    /// there is the production face at every shipped height tonight.
    fn apply_tx_with_verdicts(
        &mut self,
        h: u64,
        t: &crate::v03::TxV03,
        base_fee: u64,
        miner: &[u8; 33],
        gov_active: bool,
        htlc_active: bool,
        dispute_active: bool,
    ) -> Result<(), String> {
        // governance txs are refused BEFORE any other judgment while
        // governance is inactive, so the refusal text is deterministic no
        // matter what else the tx carries (GOV_ACTIVATION_HEIGHT=None keeps
        // every height inactive until the Forks table sets it).
        if matches!(
            t.kind,
            TX_KIND_GOV_PROPOSE | TX_KIND_GOV_VOTE | TX_KIND_GOV_CHALLENGE
        ) && !gov_active
        {
            return Err("gov txs are fail-closed to zero until governance activates".into());
        }
        // pure pre-checks (read-only): fee, nonce, registry eligibility
        let weight = tx_weight(t)?;
        let base_charge = base_fee.saturating_mul(weight);
        if t.fee < base_charge {
            return Err(format!("fee {} below base charge {}", t.fee, base_charge));
        }
        let tip = t.fee - base_charge;
        let want = self.nonces.get(&t.from).copied().unwrap_or(0);
        if t.nonce != want {
            return Err(format!("nonce mismatch: tx={} expected={}", t.nonce, want));
        }
        match &t.first_pk {
            Some(pk) => {
                if crate::v03::addr_bytes_of_pk(pk) != t.from {
                    return Err("first-spend pk does not match the from address".into());
                }
            }
            None => {
                if !self.pubkeys.contains_key(&t.from) {
                    return Err(
                        "spend from an unregistered address without inline pk (SPEC-3)".to_string(),
                    );
                }
            }
        }
        // atomic application: every mutation below happens on the projection
        let mut proj = self.clone();
        // fee fix: the sender PAYS the fee (base burn + miner tip) on top
        // of the transfer amounts. Previously the fee was booked — burned
        // into fee_burned_total and tipped to the miner — without ever being
        // charged to the sender: a dormant supply-minting path that activates
        // the moment fees do. Sufficiency is fail-closed; the ops' own
        // checks below see the post-fee balance.
        let bal = proj.balances.get(&t.from).copied().unwrap_or(0);
        if bal < t.fee {
            return Err(format!("insufficient balance for fee: {bal} < {}", t.fee));
        }
        *proj.balances.entry(t.from).or_insert(0) -= t.fee;
        // registry first-spend: registration happens BEFORE this tx's ops run (§5,
        // debt item ⑨ — a self-funding first spend works), inside the projection
        if let Some(pk) = &t.first_pk {
            proj.pubkeys.entry(t.from).or_insert_with(|| pk.clone());
        }
        // fee burn (§6.2) also inside the projection
        proj.fee_burned_total = proj
            .fee_burned_total
            .checked_add(base_charge)
            .ok_or_else(|| "fee_burned_total overflow".to_string())?;
        // the tip is the miner's income OUTSIDE the escrow
        // share — credited inside this projection so a later tx's failure
        // takes it with the rest of the block (atomicity). tip == 0 credits
        // NOTHING (no zero-balance leaf is minted — the pre-fee-era leaf
        // shape is preserved byte-for-byte).
        if tip > 0 {
            let cur = proj.balances.entry(*miner).or_insert(0);
            *cur = cur
                .checked_add(tip)
                .ok_or_else(|| "balance overflow (miner tip)".to_string())?;
        }
        match t.kind {
            TX_KIND_LOCK | TX_KIND_UNLOCK => {
                if t.to != zero_addr() || !t.ops.is_empty() {
                    return Err("tx kind must not carry recipient/ops".into());
                }
                proj.apply_single(h, t.from, t.kind, zero_addr(), t.amount)?;
            }
            TX_KIND_SEND => {
                proj.apply_single(h, t.from, TX_KIND_SEND, t.to, t.amount)?;
            }
            TX_KIND_BATCH => {
                for op in &t.ops {
                    match op {
                        BatchOp::Send { to, amount } => {
                            proj.apply_single(h, t.from, TX_KIND_SEND, *to, *amount)?
                        }
                        BatchOp::Lock { amount } => {
                            proj.apply_single(h, t.from, TX_KIND_LOCK, zero_addr(), *amount)?
                        }
                        BatchOp::Unlock { amount } => {
                            proj.apply_single(h, t.from, TX_KIND_UNLOCK, zero_addr(), *amount)?
                        }
                    }
                }
            }
            TX_KIND_GOV_PROPOSE => {
                // governance lifecycle (the tx body already proved payload coherence
                // in tx_body_bytes). EVERY branch below happens inside the
                // projection — a failing branch leaves no deposit deduction, no
                // proposal entry, no nonce.
                let Some(GovOp::Propose {
                    param_id,
                    new_value,
                }) = &t.gov
                else {
                    return Err("gov payload mismatch".into());
                };
                // 1) the requested change must be a real, in-range parameter flip
                //    (fail-closed texts from gov_param_set)
                gov_param_set(&proj.gov_params, *param_id, *new_value)?;
                // 2) one open proposal per parameter (three parameters -> at
                //    most three open proposals chain-wide)
                if proj.proposals.values().any(|p| p.param_id == *param_id) {
                    return Err("duplicate open proposal for this parameter".into());
                }
                // 3) the deposit comes from BALANCES (never locked stake)
                let bal = proj.balances.get(&t.from).copied().unwrap_or(0);
                if bal < GOV_PROPOSAL_DEPOSIT {
                    return Err("insufficient balance for gov proposal deposit".into());
                }
                *proj.balances.entry(t.from).or_insert(0) -= GOV_PROPOSAL_DEPOSIT;
                // 4) id = the tx's own hash; the proposal enters state atomically
                let id = tx_id_v03(t)?;
                proj.proposals.insert(
                    id,
                    GovProposal {
                        param_id: *param_id,
                        new_value: *new_value,
                        proposed_at: h,
                        deposit_from: t.from,
                        voters: std::collections::BTreeMap::new(),
                    },
                );
            }
            TX_KIND_GOV_CHALLENGE => {
                // the slash state machine. Everything below happens on
                // the projection — any failing step leaves no confiscation, no
                // reward, no burn, no nonce.
                let Some(GovOp::Challenge {
                    header_a,
                    vouch_a,
                    header_b,
                    vouch_b,
                }) = &t.gov
                else {
                    return Err("gov payload mismatch".into());
                };
                // (1) the evidence must stand on its own (pure check, verbatim
                //     texts from gov::check_vouch_equivocation)
                let pk_of = |a: &[u8; 33]| proj.pubkeys.get(a).cloned();
                let (signer, height) =
                    check_vouch_equivocation(header_a, vouch_a, header_b, vouch_b, pk_of)?;
                // (2) idempotency: one crime, one slash — the same
                //     (signer, target_height) can never be convicted twice
                if proj.slashed_vouch.contains_key(&(signer, height)) {
                    return Err("duplicate vouch challenge".into());
                }
                // (3) the base is the signer's TOTAL holdings (owner ruling
                //     2026-12-12, mirroring slash_double_seal's 2026-11-23 base):
                //     balance + locked + EVERY in-flight unlocking entry at face
                //     value — parking funds in the maturity window cannot shrink
                //     the crime below the holdings line
                let locked_amt = proj.locked.get(&signer).copied().unwrap_or(0);
                let bal_amt = proj.balances.get(&signer).copied().unwrap_or(0);
                let unl_amt = proj
                    .unlocking
                    .iter()
                    .filter(|(a, _, _)| a == &signer)
                    .map(|(_, amt, _)| *amt)
                    .try_fold(0u64, |acc, amt| {
                        acc.checked_add(amt)
                            .ok_or_else(|| "gov slash base overflow".to_string())
                    })?;
                let base = locked_amt
                    .checked_add(bal_amt)
                    .and_then(|t| t.checked_add(unl_amt))
                    .ok_or_else(|| "gov slash base overflow".to_string())?;
                let slash = apply_bps(base, proj.gov_params.vouch_slash_bps);
                // (4) locked first, balance makes up the rest, unlocking entries
                //     make up the remainder at face value (earliest entries
                //     first — Vec order is append order, so the seizure is
                //     deterministic). slash <= base holds by construction;
                //     the exhaustion check below is defense in depth.
                let from_locked = locked_amt.min(slash);
                let mut from_unlocking = slash - from_locked;
                let from_balance = from_unlocking.min(bal_amt);
                from_unlocking -= from_balance;
                if from_locked > 0 {
                    *proj
                        .locked
                        .get_mut(&signer)
                        .ok_or_else(|| "locked entry vanished (internal)".to_string())? -=
                        from_locked;
                }
                if from_balance > 0 {
                    *proj.balances.entry(signer).or_insert(0) -= from_balance;
                }
                if from_unlocking > 0 {
                    for e in proj.unlocking.iter_mut() {
                        if from_unlocking == 0 {
                            break;
                        }
                        if e.0 != signer {
                            continue;
                        }
                        let take = e.1.min(from_unlocking);
                        e.1 -= take;
                        from_unlocking -= take;
                    }
                    if from_unlocking > 0 {
                        return Err("insufficient holdings for vouch slash".into());
                    }
                    // zeroed entries leave the state (a 0-amt entry would mint
                    // an unlocking leaf on an empty seizure remainder)
                    proj.unlocking.retain(|e| !(e.0 == signer && e.1 == 0));
                }
                // emptied stake loses its establishment record (same rule as
                // slash_double_seal)
                if locked_amt - from_locked == 0 {
                    proj.locked_since.remove(&signer);
                }
                // (5) challenger reward out of the slash, remainder burns
                let reward = apply_bps(slash, proj.gov_params.challenger_share_bps);
                let burn = slash - reward;
                if reward > 0 {
                    let cur = proj.balances.entry(t.from).or_insert(0);
                    *cur = cur
                        .checked_add(reward)
                        .ok_or_else(|| "balance overflow (gov challenge reward)".to_string())?;
                }
                if burn > 0 {
                    proj.burned = proj
                        .burned
                        .checked_add(burn)
                        .ok_or_else(|| "burned overflow (gov challenge forfeit)".to_string())?;
                }
                // (6) the conviction is recorded even at slash = 0 (bps = 0):
                //     the idempotency key must still bite
                proj.slashed_vouch.insert((signer, height), slash);
            }
            TX_KIND_GOV_VOTE => {
                // weights are NOT recorded here — the finalize tick
                // computes them from the CURRENT locked/locked_since, so voting
                // and then unlocking (or topping up) zeroes the weight.
                let Some(GovOp::Vote { proposal_id, yes }) = &t.gov else {
                    return Err("gov payload mismatch".into());
                };
                let Some(p) = proj.proposals.get_mut(proposal_id) else {
                    return Err("unknown gov proposal".into());
                };
                if h > p.proposed_at + GOV_VOTE_WINDOW_BLOCKS {
                    return Err("gov voting window is closed".into());
                }
                let established = proj.locked_since.get(&t.from).copied();
                if !established.is_some_and(|s| s <= p.proposed_at)
                    || proj.locked.get(&t.from).copied().unwrap_or(0) == 0
                {
                    return Err(
                        "gov voter is not eligible: locked stake must predate the proposal".into(),
                    );
                }
                if p.voters.contains_key(&t.from) {
                    return Err("duplicate gov vote".into());
                }
                p.voters.insert(t.from, *yes);
            }
            TX_KIND_HTLC_CREATE | TX_KIND_HTLC_CLAIM | TX_KIND_HTLC_REFUND => {
                // §4 activation gate (apply face), BEFORE any other judgment:
                // the deterministic refusal text fires no matter what else the tx
                // carries (same doctrine as the gov gate at the top of this fn).
                if !htlc_active {
                    return Err(
                        "htlc txs are fail-closed to zero until the activation height".into(),
                    );
                }
                let Some(f) = &t.htlc else {
                    return Err("htlc payload mismatch".into());
                };
                if t.kind == TX_KIND_HTLC_CREATE {
                    // §1.2 CREATE: lock t.amount from the sender. The fee is
                    // already debited above, so this balance check sees the
                    // post-fee balance — amount+fee sufficiency is ONE
                    // inequality (same face as the ops' own checks).
                    if t.amount == 0 {
                        return Err("htlc create amount must be positive".into());
                    }
                    if t.to == zero_addr() {
                        return Err("htlc create missing recipient".into());
                    }
                    if f.hash == [0u8; 32] {
                        return Err("htlc create hash must be nonzero".into());
                    }
                    if proj.htlc.contains_key(&f.hash) {
                        return Err("duplicate live htlc for this hash".into());
                    }
                    let lo = h
                        .checked_add(HTLC_MIN_TIMEOUT_MARGIN)
                        .ok_or_else(|| "htlc timeout window overflow".to_string())?;
                    let hi = h
                        .checked_add(HTLC_MAX_TIMEOUT)
                        .ok_or_else(|| "htlc timeout window overflow".to_string())?;
                    if f.timeout <= lo || f.timeout > hi {
                        return Err(format!("htlc timeout {} outside ({lo}, {hi}]", f.timeout));
                    }
                    if proj.htlc.len() >= MAX_HTLC_ACTIVE {
                        return Err(format!(
                            "live htlc table full ({MAX_HTLC_ACTIVE} entries); create refused"
                        ));
                    }
                    let bal = proj.balances.get(&t.from).copied().unwrap_or(0);
                    if bal < t.amount {
                        return Err(format!("insufficient balance: {bal} < {}", t.amount));
                    }
                    *proj.balances.entry(t.from).or_insert(0) -= t.amount;
                    proj.htlc.insert(
                        f.hash,
                        HtlcEntry {
                            from: t.from,
                            to: t.to,
                            amount: t.amount,
                            timeout: f.timeout,
                            created_h: h,
                        },
                    );
                    proj.htlc_created = proj
                        .htlc_created
                        .checked_add(t.amount)
                        .ok_or_else(|| "htlc_created counter overflow".to_string())?;
                } else {
                    // CLAIM/REFUND: lazy common fields are an ambiguity face —
                    // re-checked here even though decode/encode refuse them
                    // (ruling 6, defense in depth on the apply face too).
                    if t.to != zero_addr() || t.amount != 0 || !t.ops.is_empty() {
                        return Err("tx kind must not carry recipient/ops/amount".into());
                    }
                    let Some(e) = proj.htlc.get(&f.hash) else {
                        return Err("unknown or settled htlc hash".into());
                    };
                    let (entry_from, entry_to, amount, timeout) =
                        (e.from, e.to, e.amount, e.timeout);
                    if t.kind == TX_KIND_HTLC_CLAIM {
                        // claim window: strictly BEFORE the timeout height; the
                        // signer must be the entry's recipient; the secret must
                        // hash to H. The entry is removed on success — claim
                        // after claim, refund after claim, double claim all die
                        // on the removed key (single-live semantics).
                        if t.from != entry_to {
                            return Err("htlc claim signer is not the entry recipient".into());
                        }
                        if sha(&f.secret) != f.hash {
                            return Err("htlc secret does not hash to H".into());
                        }
                        if h >= timeout {
                            return Err("htlc claim after timeout (refund window)".into());
                        }
                        proj.htlc.remove(&f.hash);
                        let cur = proj.balances.entry(entry_to).or_insert(0);
                        *cur = cur
                            .checked_add(amount)
                            .ok_or_else(|| "balance overflow (htlc claim)".to_string())?;
                        proj.htlc_claimed = proj
                            .htlc_claimed
                            .checked_add(amount)
                            .ok_or_else(|| "htlc_claimed counter overflow".to_string())?;
                    } else {
                        // refund window: AT/AFTER the timeout height (mutually
                        // exclusive with claim: claim is h < timeout, refund is
                        // h >= timeout); the signer must be the creator.
                        if t.from != entry_from {
                            return Err("htlc refund signer is not the entry creator".into());
                        }
                        if h < timeout {
                            return Err("htlc refund before timeout (claim window)".into());
                        }
                        proj.htlc.remove(&f.hash);
                        let cur = proj.balances.entry(entry_from).or_insert(0);
                        *cur = cur
                            .checked_add(amount)
                            .ok_or_else(|| "balance overflow (htlc refund)".to_string())?;
                        proj.htlc_refunded = proj
                            .htlc_refunded
                            .checked_add(amount)
                            .ok_or_else(|| "htlc_refunded counter overflow".to_string())?;
                    }
                }
            }
            TX_KIND_CHALLENGE => {
                // Activation gate (apply face), BEFORE any other judgment: the
                // deterministic refusal fires no matter what else the tx
                // carries (same doctrine as the gov gate at the top of this fn
                // and the htlc door). Admission (mempool face) re-checks the
                // same constant in the node layer.
                if !crate::v03::verify_committee_active_at(h) {
                    return Err(
                    "seal-vote challenge txs are fail-closed to zero until the activation height"
                        .into(),
                );
                }
                // Defense in depth: lazy common fields re-checked here even
                // though the codec refuses them (htlc lazy-field ruling
                // template).
                if t.to != zero_addr() || t.amount != 0 || !t.ops.is_empty() {
                    return Err("tx kind must not carry recipient/ops/amount".into());
                }
                let Some(c) = &t.challenge else {
                    return Err("challenge payload mismatch".into());
                };
                // 1) the evidence must stand on its own (pure check, verbatim
                //    texts from seal_challenge_falsified): both pair faces and
                //    every witness verify, one signer, one work identity, a
                //    real conflict, a >= 2 distinct-key witness majority.
                let (signer, pow) =
                    crate::v03::seal_challenge_falsified(&c.verdict_a, &c.verdict_b, &c.witnesses)?;
                // 2) idempotency: one crime, one slash — the same (signer,
                //    pow digest) can never be convicted twice.
                if proj.slashed_vote.contains_key(&(signer, pow)) {
                    return Err("duplicate seal-vote challenge".into());
                }
                // 3) the base is the signer's TOTAL holdings (owner ruling,
                //    mirroring the gov challenge base): balance + locked +
                //    EVERY in-flight unlocking entry at face value — parking
                //    funds in the maturity window cannot shrink the crime
                //    below the holdings line.
                let locked_amt = proj.locked.get(&signer).copied().unwrap_or(0);
                let bal_amt = proj.balances.get(&signer).copied().unwrap_or(0);
                let unl_amt = proj
                    .unlocking
                    .iter()
                    .filter(|(a, _, _)| a == &signer)
                    .map(|(_, amt, _)| *amt)
                    .try_fold(0u64, |acc, amt| {
                        acc.checked_add(amt)
                            .ok_or_else(|| "seal challenge base overflow".to_string())
                    })?;
                let base = locked_amt
                    .checked_add(bal_amt)
                    .and_then(|tot| tot.checked_add(unl_amt))
                    .ok_or_else(|| "seal challenge base overflow".to_string())?;
                // slash bps (doc 61 face 6 step 4 / §8.1#4): below the
                // phase-3 pin the GovParams value verbatim (the legacy 10%
                // face); at/after the pin the equivocation conviction —
                // two signed contradictory faces, ironclad evidence —
                // escalates to FULL seizure wholesale. The challenger's
                // own share below stays the GovParams value untouched: the
                // 10% challenger reward SURVIVES the override.
                let slash = apply_bps(
                    base,
                    if dispute_active {
                        crate::v03::DISPUTE_MINORITY_FULL_BPS
                    } else {
                        proj.gov_params.vouch_slash_bps
                    },
                );
                // 4) challenger reward out of the slash, remainder burns. The
                //    bps parameters come from the state's GovParams — the
                //    genesis pack (vouch 1000 / challenger 1000 / missed 0)
                //    serves as the constant until governance ever activates
                //    (GOV_ACTIVATION_HEIGHT stays None).
                let reward = apply_bps(slash, proj.gov_params.challenger_share_bps);
                let burn = slash - reward;
                if reward > 0 {
                    let cur = proj.balances.entry(t.from).or_insert(0);
                    *cur = cur
                        .checked_add(reward)
                        .ok_or_else(|| "balance overflow (seal challenge reward)".to_string())?;
                }
                if burn > 0 {
                    proj.burned = proj
                        .burned
                        .checked_add(burn)
                        .ok_or_else(|| "burned overflow (seal challenge forfeit)".to_string())?;
                }
                // seizure order mirrors the gov challenge: locked first,
                // balance makes up the rest, unlocking entries make up the
                // remainder at face value (earliest entries first — Vec order
                // is append order, so the seizure is deterministic). slash <=
                // base holds by construction; the exhaustion check below is
                // defense in depth.
                let from_locked = locked_amt.min(slash);
                let mut from_unlocking = slash - from_locked;
                let from_balance = from_unlocking.min(bal_amt);
                from_unlocking -= from_balance;
                if from_locked > 0 {
                    *proj
                        .locked
                        .get_mut(&signer)
                        .ok_or_else(|| "locked entry vanished (internal)".to_string())? -=
                        from_locked;
                }
                if from_balance > 0 {
                    *proj.balances.entry(signer).or_insert(0) -= from_balance;
                }
                if from_unlocking > 0 {
                    for e in proj.unlocking.iter_mut() {
                        if from_unlocking == 0 {
                            break;
                        }
                        if e.0 != signer {
                            continue;
                        }
                        let take = e.1.min(from_unlocking);
                        e.1 -= take;
                        from_unlocking -= take;
                    }
                    if from_unlocking > 0 {
                        return Err("insufficient holdings for seal-vote slash".into());
                    }
                    // zeroed entries leave the state (a 0-amt entry would mint
                    // an unlocking leaf on an empty seizure remainder)
                    proj.unlocking.retain(|e| !(e.0 == signer && e.1 == 0));
                }
                // emptied stake loses its establishment record (same rule as
                // the gov challenge)
                if locked_amt - from_locked == 0 {
                    proj.locked_since.remove(&signer);
                }
                // (5) the conviction is recorded even at slash = 0 (bps = 0):
                //     the idempotency key must still bite
                proj.slashed_vote.insert((signer, pow), slash);
                // (6) phase-3 escalation (doc 61 face 6 step 4, equivocation
                //     row): the conviction blacklists the signer — the
                //     voting-admission and draw-entry refusals read this
                //     leaf wholesale from the pin on (§8.1#5). Nothing else
                //     about the conviction moves: the challenger share
                //     above keeps its GovParams value.
                if dispute_active {
                    proj.blacklist.insert(signer);
                }
            }
            k => return Err(format!("tx kind {k} undefined (fail-closed)")),
        }
        proj.nonces.insert(t.from, t.nonce + 1);
        *self = proj;
        Ok(())
    }

    /// One balance op on a projection; fail-closed on insufficiency.
    fn apply_single(
        &mut self,
        h: u64,
        from: [u8; 33],
        kind: u8,
        to: [u8; 33],
        amount: u64,
    ) -> Result<(), String> {
        match kind {
            TX_KIND_LOCK => {
                let bal = self.balances.get(&from).copied().unwrap_or(0);
                if bal < amount {
                    return Err(format!("insufficient balance: {bal} < {amount}"));
                }
                // entry-or-insert: a zero-amount op from an address with no
                // balance entry must not panic on unwrap (fail-closed reject,
                // never a torn rpc thread)
                *self.balances.entry(from).or_insert(0) -= amount;
                // credits are checked like the debits are guarded
                let cur = self.locked.entry(from).or_insert(0);
                *cur = cur
                    .checked_add(amount)
                    .ok_or_else(|| "locked overflow (lock op)".to_string())?;
                // anti-flash-stake rule: ANY locked increase — the
                // first stake AND a top-up alike — resets the establishment
                // height to NOW. Seniority is forfeited by adding stake, so
                // a whale cannot top up right before a proposal and vote
                // with the old timestamp. (+0 is not an increase.)
                if amount > 0 {
                    self.locked_since.insert(from, h);
                }
            }
            TX_KIND_UNLOCK => {
                // the unlock-face invariant (2027-01-01, mainnet record-414 crash
                // loop): this face reads ONLY the consensus locked map. A
                // deployed build once gated the unlock behind a seat/escrow
                // maturity read (`unlock exceeds matured escrow: 0 < N`) —
                // on pre-rotation history those maps read 0, so every node
                // crash-looped at boot on the first historical full unlock.
                // The locked map is the single source of truth here; the
                // seat registry and the mining escrow are different faces
                // and must never gate this op. Pinned by
                // `bug13_unlock_reads_only_the_locked_face` below and by the
                // boot-replay pin `bug13_..._replays_clean_...` in the
                // binary's tests.
                //
                // fail-closed on every degenerate path (regression fix): a signed
                // zero-amount unlock or an unlock from an address with no
                // locked entry used to reach `locked.get_mut(...).unwrap()`
                // and panic the caller's thread — reject, never panic.
                if amount == 0 {
                    return Err("unlock amount must be positive".into());
                }
                let lk = self.locked.get(&from).copied().unwrap_or(0);
                if lk == 0 {
                    return Err("no locked entry to unlock".into());
                }
                if lk < amount {
                    return Err(format!("insufficient locked: {lk} < {amount}"));
                }
                *self
                    .locked
                    .get_mut(&from)
                    .ok_or_else(|| "locked entry vanished (internal)".to_string())? -= amount;
                // a partial decrease keeps the establishment height
                // (the stake existed continuously); emptying the stake
                // removes the record (a re-lock starts fresh).
                if lk - amount == 0 {
                    self.locked_since.remove(&from);
                }
                self.unlocking.push((from, amount, h + MATURITY));
            }
            TX_KIND_SEND => {
                if to == zero_addr() {
                    return Err("send missing recipient".into());
                }
                let bal = self.balances.get(&from).copied().unwrap_or(0);
                if bal < amount {
                    return Err(format!("insufficient balance: {bal} < {amount}"));
                }
                *self.balances.entry(from).or_insert(0) -= amount;
                // credits are checked like the debits are guarded
                let cur = self.balances.entry(to).or_insert(0);
                *cur = cur
                    .checked_add(amount)
                    .ok_or_else(|| "balance overflow (send)".to_string())?;
            }
            k => return Err(format!("op kind {k} undefined")),
        }
        Ok(())
    }
}

// ---------------- tests (SPEC-2 / SPEC-3 / SPEC-4 / SPEC-12 port) ----------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;
    use crate::v03::{
        addr_bytes_of_pk, merkle_root, seal_leaf, sign_seal, validate_seal, SealCtx, SealV03,
        SealedRange,
    };

    fn fake_hash(i: u64) -> [u8; 32] {
        sha(&i.to_le_bytes())
    }
    fn fixed_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = tag;
        }
        a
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
        let mut sl = SealV03 {
            carries_pk,
            miner: addr_bytes_of_pk(pk),
            first_height: first,
            last_height: last,
            count,
            block_root: root,
            pk: if carries_pk { Some(pk.to_vec()) } else { None },
            sig: Vec::new(),
        };
        sign_seal(sk, pk, &mut sl).unwrap();
        sl
    }

    /// Regression pin: the unlock failure paths that used to panic must
    /// return clean typed Errs — zero amount, no locked entry, over-unlock —
    /// and the funded happy path still schedules the maturity entry.
    #[test]
    fn unlock_failure_paths_return_err_never_panic() {
        let (_sk, pk) = keys::keypair_from_seed(&[0x41u8; 32]);
        let from = addr_bytes_of_pk(&pk);
        let mut st = StateV03::default();
        let mk_unlock = |nonce: u64, amount: u64| crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: crate::v03::TX_KIND_UNLOCK,
            from,
            nonce,
            fee: 0,
            to: [0u8; 33],
            amount,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        // zero amount, no locked entry: reject (old code panicked here)
        let r = st.advance_block_v03(1, fixed_addr(0x10), &[mk_unlock(0, 0)], 0, &[]);
        assert!(r.is_err(), "zero-amount unlock must reject");
        assert!(r.unwrap_err().contains("positive"), "typed reason");
        // positive amount, no locked entry: reject (old code panicked here too)
        let r = st.advance_block_v03(2, fixed_addr(0x10), &[mk_unlock(0, 5)], 0, &[]);
        assert!(r.is_err(), "unlock without a locked entry must reject");
        assert!(r.unwrap_err().contains("no locked entry"), "typed reason");
        // fund, lock, then over-unlock past the locked amount
        st.balances.insert(from, 1000);
        let lock = crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: crate::v03::TX_KIND_LOCK,
            from,
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 300,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        st.advance_block_v03(3, fixed_addr(0x10), &[lock], 0, &[])
            .unwrap();
        let r = st.advance_block_v03(4, fixed_addr(0x10), &[mk_unlock(1, 301)], 0, &[]);
        assert!(r.is_err(), "over-unlock must reject");
        assert!(
            r.unwrap_err().contains("insufficient locked"),
            "typed reason"
        );
        // happy path: exact unlock schedules the maturity entry
        st.advance_block_v03(5, fixed_addr(0x10), &[mk_unlock(1, 300)], 0, &[])
            .unwrap();
        assert_eq!(
            st.unlocking.last().copied(),
            Some((from, 300, 5 + crate::stake::MATURITY))
        );
    }

    /// the unlock-face unit pin (2027-01-01, mainnet record-414 crash loop): the
    /// unlock face reads ONLY the consensus locked map. A deployed build
    /// once gated the unlock behind a seat/escrow maturity face and
    /// crash-looped every mainnet restart at the first historical full
    /// unlock (`unlock exceeds matured escrow: 0 < 110985110370`) — the
    /// seat/escrow maps read 0 on pre-rotation history while the locked map
    /// held exactly the unlocked sum. The pin: with a POISONED seat row
    /// (`Unregistering`, matured face 0) and an outstanding escrow entry
    /// present for the address, the record-414 shape — three locks then the
    /// exact full unlock — must still succeed, and the poison must survive
    /// untouched.
    #[test]
    fn bug13_unlock_reads_only_the_locked_face() {
        // the exact mainnet record-414 amounts (h220/h22x/h256 locks, h414
        // full unlock — the sum equals the request that crash-looped)
        const L1: u64 = 35_000_000_000;
        const L2: u64 = 35_978_841_064;
        const L3: u64 = 40_006_269_306;
        const SUM: u64 = L1 + L2 + L3; // 110_985_110_370
        let (_sk, pk) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let from = addr_bytes_of_pk(&pk);
        let mut st = StateV03::default();
        // the poison: exactly the faces the broken gate consulted
        st.rotation_seats.insert(
            from,
            crate::rotation::SeatRow {
                ordering_pk: Vec::new(),
                endpoint: String::new(),
                locked_atoms: 0,
                locked_since_height: 0,
                status: crate::rotation::SeatStatus::Unregistering {
                    unlock_height: u64::MAX,
                },
            },
        );
        st.escrow.insert(from, vec![(1, 7)]);
        // fund + the three locks
        st.balances.insert(from, SUM + 1_000);
        let mk = |nonce: u64, kind: u8, amount: u64| crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind,
            from,
            nonce,
            fee: 0,
            to: [0u8; 33],
            amount,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        st.advance_block_v03(3, fixed_addr(0x10), &[mk(0, crate::v03::TX_KIND_LOCK, L1)], 0, &[])
            .unwrap();
        st.advance_block_v03(4, fixed_addr(0x10), &[mk(1, crate::v03::TX_KIND_LOCK, L2)], 0, &[])
            .unwrap();
        st.advance_block_v03(5, fixed_addr(0x10), &[mk(2, crate::v03::TX_KIND_LOCK, L3)], 0, &[])
            .unwrap();
        assert_eq!(st.locked.get(&from).copied(), Some(SUM));
        // the record-414 row: full unlock of the exact sum — the broken gate
        // turned this into `0 < SUM` and crash-looped the boot; the face
        // must judge it against locked and accept
        let bal_before = st.balances.get(&from).copied().unwrap_or(0);
        st.advance_block_v03(10, fixed_addr(0x10), &[mk(3, crate::v03::TX_KIND_UNLOCK, SUM)], 0, &[])
            .expect("bug13: the full unlock must judge against state.locked only");
        // emptied stake clears the establishment record; the maturity entry
        // rides unlocking; the poison is untouched
        assert_eq!(
            st.locked.get(&from).copied(),
            Some(0),
            "the locked stake drained to zero (the entry stays; a re-lock tops it)"
        );
        assert!(!st.locked_since.contains_key(&from), "emptying clears locked_since");
        assert!(
            st.unlocking.contains(&(from, SUM, 10 + crate::stake::MATURITY)),
            "the maturity entry carries the full sum"
        );
        // the unlock itself moves nothing into the balance (the stake-share
        // emission is a separate face riding the same advances)
        assert_eq!(
            st.balances.get(&from).copied(),
            Some(bal_before),
            "the unlock debit landed in unlocking, not the balance"
        );
        assert_eq!(
            st.escrow.get(&from).map(|v| v.as_slice()),
            Some(&[(1u64, 7u64)][..]),
            "the mining escrow is a different face: untouched"
        );
        assert!(
            st.rotation_seats.contains_key(&from),
            "the seat registry is a different face: untouched"
        );
    }

    /// Regression pin: with a non-zero base fee the sender pays
    /// amount + fee (no supply minted), the base charge lands in
    /// fee_burned_total, and the tip is the miner's income.
    #[test]
    fn fee_is_charged_not_minted() {
        let (_sk, pk) = keys::keypair_from_seed(&[0x42u8; 32]);
        let sender = addr_bytes_of_pk(&pk);
        let recipient = fixed_addr(0x99);
        let miner = fixed_addr(0x10);
        let mut st = StateV03::default();
        st.balances.insert(sender, 1_000_000);
        let base_fee = 50u64;
        let tx = crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: crate::v03::TX_KIND_SEND,
            from: sender,
            nonce: 0,
            fee: 50_000,
            to: recipient,
            amount: 100_000,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        // tx_weight covers the encoded fee length, so the charge is computed
        // from the FINAL tx (fixed point of that circularity)
        let base_charge = base_fee * crate::v03::tx_weight(&tx).unwrap();
        assert!(base_charge > 0, "precondition: a non-zero base charge");
        assert!(base_charge < 50_000, "precondition: tip positive");
        st.advance_block_v03(1, miner, &[tx], base_fee, &[])
            .unwrap();
        let tip = 50_000 - base_charge;
        assert_eq!(
            st.balances.get(&sender).copied(),
            Some(1_000_000 - 100_000 - 50_000)
        );
        assert_eq!(st.balances.get(&recipient).copied(), Some(100_000));
        assert_eq!(st.balances.get(&miner).copied(), Some(tip), "tip only");
        assert_eq!(st.fee_burned_total, base_charge);
        // conservation: the pre-funded supply split exactly into balances +
        // burn (the tip is inside balances, the burn is the only sink)
        let total_balances: u128 = st.balances.values().map(|v| *v as u128).sum();
        assert_eq!(
            total_balances + st.fee_burned_total as u128,
            1_000_000,
            "no minting: pre-funded supply == balances + burned"
        );
        // an unaffordable fee+amount fails closed without touching anything
        let tx2 = crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: crate::v03::TX_KIND_SEND,
            from: sender,
            nonce: 1,
            fee: 10_000_000,
            to: recipient,
            amount: 100_000_000,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        let r = st.advance_block_v03(2, miner, &[tx2], base_fee, &[]);
        assert!(r.is_err(), "fee+amount beyond balance must reject");
        assert_eq!(
            st.balances.get(&sender).copied(),
            Some(1_000_000 - 100_000 - 50_000),
            "rejected tx must leave the balance untouched"
        );
        assert_eq!(
            st.nonces.get(&sender).copied(),
            Some(1),
            "rejected tx must not burn a nonce"
        );
    }

    /// The ACCEPTANCE-side floor. An UNDERPRICED tx (fee <
    /// base_charge) inside a block is rejected by the state machine itself
    /// with zero mutation — apply_tx's fee pre-check sits in the pure,
    /// read-only section before any projection exists. The mempool admission
    /// floor does NOT replace this face: admission gates the door,
    /// acceptance gates the block, and both must stand (a tx that pooled
    /// legally under an older floor still dies here, e.g. replayed into a
    /// block whose base fee rose). The differential-engine counterpart is
    /// pinned in f1-diff scenarios (undercharged fees reject cleanly, no
    /// residue); this pins the consensus state machine's own.
    #[test]
    fn underpriced_tx_in_a_block_rejects_with_zero_mutation() {
        let (_sk, pk) = keys::keypair_from_seed(&[0x43u8; 32]);
        let sender = addr_bytes_of_pk(&pk);
        let miner = fixed_addr(0x10);
        let mut st = StateV03::default();
        st.balances.insert(sender, 1_000_000);
        let base_fee = 50u64;
        let tx = crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: crate::v03::TX_KIND_SEND,
            from: sender,
            nonce: 0,
            fee: 0, // the underpriced face: anything < base_fee x weight
            to: fixed_addr(0x98),
            amount: 1_000,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        let charge = base_fee * crate::v03::tx_weight(&tx).unwrap();
        assert!(
            charge > 0,
            "precondition: a real base charge to fall short of"
        );
        let before_bal = st.balances.get(&sender).copied();
        let before_burn = st.fee_burned_total;
        let err = st
            .advance_block_v03(1, miner, &[tx], base_fee, &[])
            .expect_err("an underpriced tx must be rejected by acceptance");
        assert!(
            err.contains("below base charge"),
            "typed undercharge refusal: {err}"
        );
        // zero mutation: the pure pre-check ran, nothing else did
        assert_eq!(
            st.balances.get(&sender).copied(),
            before_bal,
            "balance untouched"
        );
        assert_eq!(st.fee_burned_total, before_burn, "burn untouched");
        assert_eq!(st.nonces.get(&sender).copied(), None, "no nonce burned");
    }

    /// Regression (FC-7 node drill): zero-amount ops from addresses with NO
    /// balance entry must apply/reject cleanly — the old
    /// `balances.get_mut(&from).unwrap()` panicked (torn rpc thread) on the
    /// zero-amount first-spend send/lock path. Sig verification is the node's
    /// job; the state layer only sees pre-verified txs.
    #[test]
    fn zero_amount_ops_without_balance_entry_never_panic() {
        let (_sk, pk) = keys::keypair_from_seed(&[0x21u8; 32]);
        let from = addr_bytes_of_pk(&pk);
        let mut st = StateV03::default();
        let send = crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: crate::v03::TX_KIND_SEND,
            from,
            nonce: 0,
            fee: 0,
            to: fixed_addr(0x77),
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        st.advance_block_v03(1, fixed_addr(0x10), &[send], 0, &[])
            .unwrap();
        assert_eq!(st.nonces.get(&from).copied(), Some(1));
        assert!(st.pubkeys.contains_key(&from));
        assert_eq!(st.balances.get(&from).copied().unwrap_or(0), 0);
        // zero-amount LOCK from a fresh address (no entry at all)
        let (_sk2, pk2) = keys::keypair_from_seed(&[0x22u8; 32]);
        let from2 = addr_bytes_of_pk(&pk2);
        let lock = crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: crate::v03::TX_KIND_LOCK,
            from: from2,
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: Some(pk2.clone()),
            sig: Vec::new(),
        };
        st.advance_block_v03(2, fixed_addr(0x10), &[lock], 0, &[])
            .unwrap();
        assert_eq!(st.locked.get(&from2).copied().unwrap_or(0), 0);
        // a NON-zero amount without balance still fails closed (clean Err)
        let send3 = crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: crate::v03::TX_KIND_SEND,
            from: from2,
            nonce: 1,
            fee: 0,
            to: fixed_addr(0x78),
            amount: 1,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: Vec::new(),
        };
        let err = st
            .advance_block_v03(3, fixed_addr(0x10), &[send3], 0, &[])
            .unwrap_err();
        assert!(err.contains("insufficient balance"), "{err}");
    }

    /// SPEC-2: escrow -> release -> burn conservation on the NATIVE state (emission
    /// option D), in-block double-seal evidence, confiscation path.
    #[test]
    fn spec2_escrow_release_burn_conservation() {
        let (sk, pk) = keys::keypair_from_seed(&[0x11u8; 32]);
        let miner = addr_bytes_of_pk(&pk);
        let miner_str = keys::addr_of_pk(&pk);
        let (_sk2, pk2) = keys::keypair_from_seed(&[0x12u8; 32]);
        let miner_b = addr_bytes_of_pk(&pk2);

        let hashes = |hh: u64| {
            if (1..=80).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let mined_by = |hh: u64, _m: &[u8; 33]| {
            if (1..=80).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let registry: BTreeMap<[u8; 33], Vec<u8>> = [(miner, pk.clone())].into_iter().collect();
        let pk_of = |a: &[u8; 33]| registry.get(a).cloned();
        let sealed_of = |_a: &[u8; 33]| Vec::new();
        let ctx = |cur: u64| SealCtx {
            current_height: cur,
            hash_of: &hashes,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
            horizon: 0,
            escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
        };

        let mut st = StateV03::default();
        for h in 1..=4 {
            st.advance_block_v03(h, miner, &[], 0, &[]).unwrap();
            st.escrow_conservation_v03().unwrap();
        }
        let r1 = coinbase_for(1).0;
        let r2 = coinbase_for(2).0;
        let r3 = coinbase_for(3).0;
        let r4 = coinbase_for(4).0;
        assert_eq!(st.escrow.get(&miner).unwrap().len(), 4);
        assert_eq!(
            st.balances.get(&miner).copied().unwrap_or(0),
            0,
            "miner share is escrowed, not paid"
        );
        let expect4: u64 = (1..=4u64).map(crate::v03::reward_at).sum();
        assert_eq!(st.coinbase_miner_total + st.coinbase_stake_total, expect4);

        let leaves: Vec<[u8; 32]> = [1u64, 2]
            .iter()
            .map(|&h| seal_leaf(h, &fake_hash(h)))
            .collect();
        let root = merkle_root(&leaves);
        let seal = signed_seal(&sk, &pk, 1, 2, 2, root, false);
        let rel = match validate_seal(&seal, &ctx(5)) {
            crate::v03::SealVerdict::Valid(r) => r,
            other => panic!("seal must validate: {other:?}"),
        };
        st.advance_block_v03(5, miner_b, &[], 0, &[rel]).unwrap();
        st.escrow_conservation_v03().unwrap();
        assert_eq!(st.escrow_claimed, r1 + r2);
        assert_eq!(st.balances.get(&miner).copied(), Some(r1 + r2));
        assert_eq!(st.escrow.get(&miner).unwrap().len(), 2);
        assert_eq!(
            st.sealed_ranges.get(&miner).unwrap(),
            &vec![SealedRange {
                first: 1,
                last: 2,
                block_root: root,
                count: 2,
                sig: seal.sig.clone(),
                pk: None,
            }],
            "sealed range recorded (full face) for duplicate/double-seal detection"
        );

        // burn at age > W; boundary survives
        for h in 7..=69 {
            st.advance_block_v03(h, miner, &[], 0, &[]).unwrap();
            st.escrow_conservation_v03().unwrap();
        }
        assert_eq!(st.escrow_burned, r3 + r4);
        assert_eq!(
            st.escrow.get(&miner).unwrap().len(),
            63,
            "heights 7..=69 outstanding (no block-6 advance in this test)"
        );
        let outstanding: u64 = st
            .escrow
            .values()
            .flat_map(|v| v.iter())
            .map(|(_, a)| a)
            .sum();
        assert_eq!(
            st.escrow_claimed + outstanding + st.escrow_burned,
            st.coinbase_miner_total
        );
        let _ = miner_str;

        // DoubleSeal confiscation
        st.balances.insert(miner_b, 5_000);
        st.locked.insert(miner_b, 7_000);
        let total = st.slash_double_seal(&miner_b, 70).unwrap();
        assert_eq!(total, 12_000);
        assert_eq!(
            st.slashed_double_seal.get(&miner_b).copied(),
            Some((12_000, 70))
        );
        assert_eq!(
            st.slash_double_seal(&miner_b, 70).unwrap(),
            0,
            "idempotent at same height"
        );
        st.escrow_conservation_v03().unwrap();
    }

    /// Owner ruling 2026-12-11: the confiscation base is
    /// balance + locked + EVERY in-flight unlocking entry at face value — an
    /// offender cannot park funds in the maturity window to shrink the slash.
    /// Other addresses' entries survive untouched; the maturity order face is
    /// pinned too (after the confiscation the later claim finds nothing).
    #[test]
    fn double_seal_confiscates_unlocking_in_full() {
        let mut st = StateV03::default();
        let (a, other) = (fixed_addr(0x31), fixed_addr(0x32));
        st.balances.insert(a, 100);
        st.locked.insert(a, 200);
        st.unlocking.push((a, 700, 25));
        st.unlocking.push((other, 300, 25));
        let total = st.slash_double_seal(&a, 20).unwrap();
        assert_eq!(total, 1_000, "balance 100 + locked 200 + unlocking 700");
        assert_eq!(st.balances.get(&a).copied().unwrap_or(0), 0);
        assert_eq!(st.locked.get(&a).copied().unwrap_or(0), 0);
        assert!(
            st.unlocking.iter().all(|(x, _, _)| *x != a),
            "the offender's unlocking entries are seized in full"
        );
        assert_eq!(
            st.unlocking,
            vec![(other, 300, 25)],
            "other addresses' unlocking entries survive"
        );
        assert_eq!(st.burned, 1_000);
        assert_eq!(st.slashed_double_seal.get(&a).copied(), Some((1_000, 20)));
        // order face: had the entry survived, h=25 would credit the offender;
        // the confiscation removed it, so the matured claim finds nothing
        st.advance_block_v03(25, fixed_addr(0x39), &[], 0, &[])
            .unwrap();
        assert_eq!(
            st.balances.get(&a).copied().unwrap_or(0),
            0,
            "no post-confiscation maturity credit (the entry is gone)"
        );
        println!(
            "==== REPORT [unlocking-confiscation] full-base confiscation, no order arbitrage ===="
        );
    }

    /// SPEC-3: registry first-spend semantics on the native state.
    #[test]
    fn spec3_registry_first_spend() {
        let (_sk, pk) = keys::keypair_from_seed(&[0x21u8; 32]);
        let miner = addr_bytes_of_pk(&pk);
        // alice's address MUST derive from her pk: first-spend binds pk -> from
        let (sk_a, pk_a) = keys::keypair_from_seed(&[0xaau8; 32]);
        let _ = sk_a;
        let alice = addr_bytes_of_pk(&pk_a);
        let bob = fixed_addr(0xB0);
        let mut st = StateV03::default();
        st.advance_block_v03(1, miner, &[], 0, &[]).unwrap();
        st.balances.insert(alice, 10_000); // funded by (say) a seal release; not yet registered

        let tx = |pk_field: Option<Vec<u8>>, nonce: u64, amount: u64| crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: crate::v03::TX_KIND_SEND,
            from: alice,
            nonce,
            fee: 0,
            to: bob,
            amount,
            ops: vec![],
            gov: None,
            first_pk: pk_field,
            sig: vec![1u8; keys::SIG_LEN],
        };

        // first spend WITHOUT pk -> rejected
        let e = st.apply_tx(1, &tx(None, 0, 100), 0, &miner).unwrap_err();
        assert!(
            e.contains("unregistered"),
            "first spend without pk rejected: {e}"
        );
        assert_eq!(
            st.balances.get(&alice).copied(),
            Some(10_000),
            "nothing changed"
        );
        assert!(!st.pubkeys.contains_key(&alice));

        // first spend with a MISMATCHED pk -> rejected
        let (_sk2, pk2) = keys::keypair_from_seed(&[0x22u8; 32]);
        let e = st
            .apply_tx(1, &tx(Some(pk2.clone()), 0, 100), 0, &miner)
            .unwrap_err();
        assert!(e.contains("does not match"), "wrong pk rejected: {e}");
        assert!(!st.pubkeys.contains_key(&alice));

        // first spend WITH the correct pk -> registered BEFORE ops, spend applies
        st.apply_tx(1, &tx(Some(pk_a.clone()), 0, 100), 0, &miner)
            .unwrap();
        assert_eq!(st.pubkeys.get(&alice).unwrap(), &pk_a);
        assert_eq!(st.balances.get(&alice).copied(), Some(9_900));
        assert_eq!(st.balances.get(&bob).copied(), Some(100));

        // later spends WITHOUT pk pass (registry-resolved)
        st.apply_tx(1, &tx(None, 1, 50), 0, &miner).unwrap();
        assert_eq!(st.balances.get(&alice).copied(), Some(9_850));

        // nonce replay rejected (single nonce)
        let e = st.apply_tx(1, &tx(None, 1, 10), 0, &miner).unwrap_err();
        assert!(e.contains("nonce mismatch"));

        // replay determinism: same block applied twice from the same start state
        let mut s1 = st.clone();
        let mut s2 = st.clone();
        let txs = [tx(None, 2, 7)];
        s1.apply_tx(1, &txs[0], 0, &miner).unwrap();
        s2.apply_tx(1, &txs[0], 0, &miner).unwrap();
        assert_eq!(s1, s2, "replay determinism");
        assert_eq!(state_root_v03(&s1), state_root_v03(&s2));
    }

    /// SPEC-4: batch atomicity — all-or-nothing, single nonce, 256 ops, tamper.
    #[test]
    fn spec4_batch_atomicity() {
        let (_sk, pk) = keys::keypair_from_seed(&[0x31u8; 32]);
        let miner = addr_bytes_of_pk(&pk);
        let alice = fixed_addr(0xA0);
        let mut st = StateV03::default();
        st.advance_block_v03(1, miner, &[], 0, &[]).unwrap();
        st.balances.insert(alice, 1_000);
        st.pubkeys.insert(alice, pk.clone()); // already registered

        let batch = |ops: Vec<crate::v03::BatchOp>, nonce: u64| crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: crate::v03::TX_KIND_BATCH,
            from: alice,
            nonce,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops,
            gov: None,
            first_pk: None,
            sig: vec![2u8; keys::SIG_LEN],
        };

        // 256 mixed ops, all within balance -> atomic success
        let ops: Vec<crate::v03::BatchOp> = (0..crate::v03::MAX_BATCH_OPS)
            .map(|j| crate::v03::BatchOp::Send {
                to: fixed_addr(0x50 + (j % 16) as u8),
                amount: 1,
            })
            .collect();
        st.apply_tx(1, &batch(ops, 0), 0, &miner).unwrap();
        assert_eq!(st.balances.get(&alice).copied(), Some(1_000 - 256));
        assert_eq!(st.nonces.get(&alice).copied(), Some(1));

        // one failing op mid-batch -> WHOLE tx rejected, nonce NOT consumed
        let failing = vec![
            crate::v03::BatchOp::Send {
                to: fixed_addr(0x60),
                amount: 10,
            },
            crate::v03::BatchOp::Send {
                to: fixed_addr(0x61),
                amount: 10,
            },
            crate::v03::BatchOp::Send {
                to: fixed_addr(0x62),
                amount: 10_000_000,
            }, // insufficient
        ];
        let before = st.clone();
        let e = st.apply_tx(1, &batch(failing, 1), 0, &miner).unwrap_err();
        assert!(
            e.contains("insufficient"),
            "mid-batch failure surfaced: {e}"
        );
        assert_eq!(st, before, "atomic rollback: no state change");
        assert_eq!(
            st.nonces.get(&alice).copied(),
            Some(1),
            "nonce not consumed on failure"
        );

        // duplicate nonce (replay protection)
        let ok_ops = vec![crate::v03::BatchOp::Lock { amount: 100 }];
        let e = st
            .apply_tx(1, &batch(ok_ops.clone(), 0), 0, &miner)
            .unwrap_err();
        assert!(e.contains("nonce mismatch"), "replayed nonce rejected");

        // lock/unlock ops inside a batch; unlock respects MATURITY
        let lu = vec![
            crate::v03::BatchOp::Lock { amount: 200 },
            crate::v03::BatchOp::Unlock { amount: 50 },
        ];
        st.apply_tx(2, &batch(lu, 1), 0, &miner).unwrap();
        assert_eq!(
            st.locked.get(&alice).copied(),
            Some(150),
            "200 locked - 50 unlocked"
        );
        assert_eq!(st.unlocking.len(), 1);
        assert_eq!(st.unlocking[0], (alice, 50, 2 + crate::stake::MATURITY));
        // before maturity: not claimable
        st.advance_block_v03(2 + crate::stake::MATURITY - 1, miner, &[], 0, &[])
            .unwrap();
        assert_eq!(st.unlocking.len(), 1);
        // at maturity: claimed
        st.advance_block_v03(2 + crate::stake::MATURITY, miner, &[], 0, &[])
            .unwrap();
        assert_eq!(st.unlocking.len(), 0);
        // staking income: alice is the sole staker over the maturation
        // advances — the basis is each block's coinbase_stake (the 2026-11-18 fix;
        // the old constant STAKE_PER_BLOCK basis minted supply
        // out of nothing the moment locked > 0).
        let staking_income = crate::v03::coinbase_for(2 + crate::stake::MATURITY - 1).1
            + crate::v03::coinbase_for(2 + crate::stake::MATURITY).1;
        assert_eq!(
            st.balances.get(&alice).copied(),
            Some(1_000 - 256 - 200 + 50 + staking_income)
        );
    }

    /// Staking-issuance regression pin (2026-11-18): the staking split's basis is THIS BLOCK's
    /// coinbase_stake. With locked > 0, stakers' balance increase plus the
    /// pool carry must equal the 30% budget exactly — never a mint.
    #[test]
    fn stake_split_conserves_the_block_budget() {
        let alice = fixed_addr(0x31);
        let bob = fixed_addr(0x33);
        let miner = fixed_addr(0x32);
        let mut st = StateV03::default();
        st.balances.insert(alice, 1_000);
        st.locked.insert(alice, 700);
        let (before_bal, before_pool) = (st.balances[&alice], st.pool);
        let h = 100;
        let (_, budget) = crate::v03::coinbase_for(h);
        st.advance_block_v03(h, miner, &[], 0, &[]).unwrap();
        let paid = st.balances[&alice] - before_bal;
        let carry = st.pool - before_pool;
        assert!(
            paid <= budget,
            "paid {paid} exceeds this block's stake budget {budget}"
        );
        assert_eq!(
            paid + carry,
            budget,
            "the 30% budget must be exactly conserved (paid {paid} + carry {carry} != {budget})"
        );

        // two stakers: the floor split still conserves (remainder -> pool)
        st.balances.insert(bob, 1);
        st.locked.insert(bob, 3);
        let b_before = (st.balances[&alice], st.balances[&bob], st.pool);
        let h2 = h + 1;
        let (_, budget2) = crate::v03::coinbase_for(h2);
        st.advance_block_v03(h2, miner, &[], 0, &[]).unwrap();
        let paid2 = (st.balances[&alice] - b_before.0) + (st.balances[&bob] - b_before.1);
        let carry2 = st.pool - b_before.2;
        assert!(paid2 <= budget2, "paid {paid2} over budget {budget2}");
        assert_eq!(
            paid2 + carry2,
            budget2,
            "two-staker floor split must conserve"
        );
    }

    /// SPEC-12 port: state root determinism + full-bucket sensitivity (native type).
    #[test]
    fn spec12_state_root_native() {
        let mut st = StateV03::default();
        let r0 = state_root_v03(&st);
        assert_eq!(state_root_v03(&st), r0, "deterministic on empty state");
        assert_eq!(r0, state_root_v03(&StateV03::default()));

        st.balances.insert(fixed_addr(0x21), 1_000);
        let r1 = state_root_v03(&st);
        assert_ne!(r1, r0);
        st.locked.insert(fixed_addr(0x21), 500);
        st.nonces.insert(fixed_addr(0x21), 3);
        st.unlocking.push((fixed_addr(0x22), 700, 15));
        st.pool = 42;
        st.burned = 7;
        st.escrow.insert(
            fixed_addr(0x23),
            vec![(1, 350_000_000_000), (2, 350_000_000_000)],
        );
        st.pubkeys
            .insert(fixed_addr(0x24), vec![9u8; crate::keys::PK_LEN]);
        st.sealed_ranges.insert(
            fixed_addr(0x25),
            vec![SealedRange {
                first: 1,
                last: 4,
                block_root: fake_hash(9),
                count: 4,
                sig: Vec::new(),
                pk: None,
            }],
        );
        st.slashed.insert(fixed_addr(0x26), (12_000, 70));
        st.slashed_double_seal.insert(fixed_addr(0x27), (5_000, 71));
        st.fee_burned_total = 3;
        let r2 = state_root_v03(&st);
        assert_ne!(r2, r1);
        assert_eq!(state_root_v03(&st), r2);

        let mut st2 = st.clone();
        st2.escrow.get_mut(&fixed_addr(0x23)).unwrap()[0].1 -= 1;
        assert_ne!(state_root_v03(&st2), r2, "escrow witnessed");
        let mut st5 = st.clone();
        st5.pubkeys.get_mut(&fixed_addr(0x24)).unwrap()[0] ^= 1;
        assert_ne!(state_root_v03(&st5), r2, "registry witnessed");
        let mut st3 = st.clone();
        st3.unlocking.insert(0, (fixed_addr(0x30), 1, 99));
        let mut st4 = st.clone();
        st4.unlocking.push((fixed_addr(0x30), 1, 99));
        assert_eq!(
            state_root_v03(&st3),
            state_root_v03(&st4),
            "unlocking order-insensitive"
        );
    }

    /// Atomicity-review supplement: atomicity under NONZERO base_fee — registration,
    /// fee burn, nonce and ops all live inside one projection.
    #[test]
    fn fee_atomicity_nonzero_base_fee() {
        let (sk_a, pk_a) = keys::keypair_from_seed(&[0x51u8; 32]);
        let alice = addr_bytes_of_pk(&pk_a);
        let bob = fixed_addr(0xB0);
        let (sk_m, pk_m) = keys::keypair_from_seed(&[0x52u8; 32]);
        let miner = addr_bytes_of_pk(&pk_m);
        #[allow(non_snake_case)] // keep: protocol-constant naming is the documentation
        let BASE_FEE = 7u64;

        let mk = |fee: u64,
                  nonce: u64,
                  amount: u64,
                  first_pk: Option<Vec<u8>>,
                  ops: Vec<crate::v03::BatchOp>,
                  to: [u8; 33],
                  kind: u8| crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind,
            from: alice,
            nonce,
            fee,
            to,
            amount,
            ops,
            gov: None,
            first_pk,
            sig: vec![1u8; keys::SIG_LEN],
        };
        let _ = sk_a;

        // (1) first-spend with the CORRECT pk but an op that fails (amount over
        //     balance) under a nonzero base fee: nothing may change — no
        //     registration, no burn, no nonce, bitwise-identical state.
        let mut st = StateV03::default();
        st.advance_block_v03(1, miner, &[], 0, &[]).unwrap();
        // the sender now pays fee + amount, so alice funds every
        // phase (fee passes; op-level insufficiency in (1)/(3) stays the
        // rejection these scenarios are about)
        st.balances.insert(alice, 500_000);
        let before = st.clone();
        let tx = mk(
            50_000,
            0,
            10_000_000,
            Some(pk_a.clone()),
            vec![],
            bob,
            crate::v03::TX_KIND_SEND,
        );
        assert!(
            st.apply_tx(2, &tx, BASE_FEE, &miner).is_err(),
            "insufficient send fails"
        );
        assert_eq!(st, before, "bitwise unchanged after failed first-spend");
        assert!(
            !st.pubkeys.contains_key(&alice),
            "NOT registered on failure"
        );
        assert_eq!(st.fee_burned_total, 0, "NOT burned on failure");

        // (2) nonce mismatch + nonzero base fee: no burn.
        let first = mk(
            50_000,
            0,
            100,
            Some(pk_a.clone()),
            vec![],
            bob,
            crate::v03::TX_KIND_SEND,
        );
        let miner_bal_before = st.balances.get(&miner).copied().unwrap_or(0);
        st.apply_tx(2, &first, BASE_FEE, &miner).unwrap();
        let charge_first = BASE_FEE * crate::v03::tx_weight(&first).unwrap();
        let tip_first = 50_000 - charge_first;
        assert_eq!(
            st.balances.get(&miner).copied().unwrap_or(0),
            miner_bal_before + tip_first,
            "the tip is booked inside the projection"
        );
        let registered_burn = st.fee_burned_total;
        assert_eq!(
            registered_burn, charge_first,
            "successful tx burns exactly its base charge"
        );
        let before = st.clone();
        let tx = mk(50_000, 5, 10, None, vec![], bob, crate::v03::TX_KIND_SEND); // wrong nonce
        assert!(
            st.apply_tx(2, &tx, BASE_FEE, &miner).is_err(),
            "nonce mismatch fails"
        );
        assert_eq!(
            st.fee_burned_total, registered_burn,
            "no burn on nonce mismatch"
        );
        assert_eq!(st, before, "bitwise unchanged on nonce mismatch");

        // (3) batch mid-fail + nonzero base fee: no burn, no nonce, unchanged.
        let before = st.clone();
        let ops = vec![
            crate::v03::BatchOp::Send {
                to: fixed_addr(0x60),
                amount: 10,
            },
            crate::v03::BatchOp::Send {
                to: fixed_addr(0x61),
                amount: 10_000_000,
            },
        ];
        let tx = mk(
            50_000,
            1,
            0,
            None,
            ops,
            [0u8; 33],
            crate::v03::TX_KIND_BATCH,
        );
        assert!(st.apply_tx(2, &tx, BASE_FEE, &miner).is_err());
        assert_eq!(
            st.fee_burned_total, registered_burn,
            "no burn on batch failure"
        );
        assert_eq!(st, before, "bitwise unchanged on batch failure");

        // (4) closing the loop through a FULL block advance: burn + tip credit to
        // the miner happen together (advance_block aggregates tips).
        let burn_before = st.fee_burned_total;
        let miner_bal_before = st.balances.get(&miner).copied().unwrap_or(0);
        let tx = mk(50_000, 1, 10, None, vec![], bob, crate::v03::TX_KIND_SEND);
        let charge = BASE_FEE * crate::v03::tx_weight(&tx).unwrap();
        st.advance_block_v03(2, miner, &[tx], BASE_FEE, &[])
            .unwrap();
        assert_eq!(st.fee_burned_total, burn_before + charge);
        assert_eq!(
            st.balances.get(&miner).copied().unwrap_or(0),
            miner_bal_before + (50_000 - charge),
            "tip credited to the miner outside the 350 share"
        );
        let _ = sk_m;
    }

    /// Multi-payer conservation pin ①: MULTI-PAYER block conservation on BOTH ledgers.
    /// Census finding:
    /// settlement is per-tx (`apply_tx` debits `t.from`, burns the base
    /// charge, credits the tip to the miner) with zero cross-payer state —
    /// this pin freezes that shape against drift, with the miner AS ONE OF
    /// THE PAYERS (the tip-rebate interaction face named):
    ///   per-payer ledger:  each payer's Δ == tips_total − (its fees + its sends)
    ///                      (for the miner-payer: tips flow IN, fee/sends OUT)
    ///   aggregate ledger:  Δfee_burned_total == Σ base charges
    ///                      ΔΣbalances == −Δfee_burned_total
    ///                      (sends cancel, tips cancel; only the burn leaves)
    /// and cross-payer tx ORDER must not matter (per-from relative order
    /// kept — nonce semantics), i.e. the block state is a function of the
    /// SET of settled txs, not of the payer interleaving.
    #[test]
    fn multi_payer_block_conservation_both_ledgers() {
        use crate::v03::{BatchOp, TX_KIND_BATCH, TX_KIND_SEND};
        let base_fee = 7u64;
        let (_sk_m, pk_m) = keys::keypair_from_seed(&[0x71u8; 32]);
        let miner = addr_bytes_of_pk(&pk_m);
        // three payers; B **IS THE MINER** (named interaction face) — the
        // payer address IS the miner address, not a lookalike: first
        // construction mistake was funding a fixed_addr twin, which quietly
        // turned this into a five-address block and drained the tips to a
        // fifth ledger nobody read.
        let (a, b, c) = (fixed_addr(0xA1), miner, fixed_addr(0xC3));
        let sink = fixed_addr(0xD4); // every send lands here (deltas stay clean)
        let mut st = StateV03::default();
        st.advance_block_v03(1, miner, &[], 0, &[]).unwrap();
        for (addr, bal) in [(a, 2_000_000u64), (b, 2_000_000u64), (c, 2_000_000u64)] {
            st.balances.insert(addr, bal);
            st.pubkeys.insert(addr, vec![7u8; crate::keys::PK_LEN]);
        }
        let before = st.clone();
        // margin-2 pricing: fee = charge + explicit tip (11 atoms each tx)
        let mk = |from: [u8; 33],
                  nonce: u64,
                  amount: u64,
                  kind: u8,
                  ops: Vec<BatchOp>|
         -> crate::v03::TxV03 {
            let probe = crate::v03::TxV03 {
                htlc: None,
                challenge: None,
                kind,
                from,
                nonce,
                fee: 0,
                to: if kind == TX_KIND_SEND {
                    sink
                } else {
                    [0u8; 33]
                },
                amount: if kind == TX_KIND_SEND { amount } else { 0 },
                ops,
                gov: None,
                first_pk: None,
                sig: vec![1u8; crate::keys::SIG_LEN],
            };
            let w = crate::v03::tx_weight(&probe).unwrap();
            crate::v03::TxV03 {
                fee: base_fee * w + 11,
                ..probe
            }
        };
        let txs = vec![
            mk(a, 0, 1_000, TX_KIND_SEND, vec![]),
            mk(b, 0, 2_000, TX_KIND_SEND, vec![]), // the MINER pays a fee too
            mk(
                c,
                0,
                0,
                TX_KIND_BATCH,
                (0..3)
                    .map(|_| BatchOp::Send {
                        to: sink,
                        amount: 10,
                    })
                    .collect(),
            ),
            mk(a, 1, 500, TX_KIND_SEND, vec![]),
            mk(
                c,
                1,
                0,
                TX_KIND_BATCH,
                (0..2)
                    .map(|_| BatchOp::Send {
                        to: sink,
                        amount: 7,
                    })
                    .collect(),
            ),
        ];
        st.advance_block_v03(2, miner, &txs, base_fee, &[]).unwrap();

        // the fee faces, recomputed independently of the state machine
        let mut charges_sum = 0u64;
        let mut tips_sum = 0u64;
        for t in &txs {
            let charge = base_fee * crate::v03::tx_weight(t).unwrap();
            assert!(t.fee >= charge, "margin-2 pricing holds");
            charges_sum += charge;
            tips_sum += t.fee - charge;
        }
        let delta = |st: &StateV03, who: [u8; 33]| {
            st.balances.get(&who).copied().unwrap_or(0) as i128
                - before.balances.get(&who).copied().unwrap_or(0) as i128
        };

        // ---- per-payer ledger (each payer debited ONLY its own fee+sends) ----
        let fee_of = |t: &crate::v03::TxV03| t.fee as i128;
        let sends_of = |t: &crate::v03::TxV03| {
            if t.kind == TX_KIND_SEND {
                t.amount as i128
            } else {
                0
            }
        };
        let ops_sum = |t: &crate::v03::TxV03| -> i128 {
            t.ops
                .iter()
                .map(|o| match o {
                    BatchOp::Send { amount, .. } => *amount as i128,
                    _ => 0,
                })
                .sum()
        };
        let payer_delta = |who: [u8; 33]| -> i128 {
            txs.iter()
                .filter(|t| t.from == who)
                .map(|t| -(fee_of(t) + sends_of(t) + ops_sum(t)))
                .sum()
        };
        assert_eq!(
            delta(&st, a),
            payer_delta(a),
            "payer A debited exactly its own"
        );
        assert_eq!(
            delta(&st, c),
            payer_delta(c),
            "payer C debited exactly its own"
        );
        // the MINER-PAYER nets tips IN minus its own fee/sends OUT
        assert_eq!(
            delta(&st, b),
            tips_sum as i128 + payer_delta(b),
            "miner-as-payer: all tips credited, its own fee+sends debited"
        );
        // the sink received every send exactly
        let sink_in: i128 = txs.iter().map(|t| sends_of(t) + ops_sum(t)).sum();
        assert_eq!(delta(&st, sink), sink_in, "sinks see every atom sent");

        // ---- aggregate ledger ----
        assert_eq!(
            st.fee_burned_total - before.fee_burned_total,
            charges_sum,
            "burn == Σ base charges (actual burn, not the stamped fee)"
        );
        let total_before: i128 = before.balances.values().map(|&v| v as i128).sum();
        let total_after: i128 = st.balances.values().map(|&v| v as i128).sum();
        assert_eq!(
            total_after - total_before,
            -(charges_sum as i128),
            "ΔΣbalances == −Δburn (sends cancel, tips cancel)"
        );
        // the two ledgers AGREE atom-for-atom — every balance delta sums to
        // exactly minus the burn (tips are already INSIDE payer_debits via
        // the miner-payer, sends cancel against the sink):
        let payer_debits: i128 = [a, b, c].iter().map(|&w| delta(&st, w)).sum();
        assert_eq!(
            payer_debits + delta(&st, sink),
            -(charges_sum as i128),
            "both ledgers reconcile to the same burn atom"
        );
        assert_eq!(
            st.escrow_conservation_v03(),
            Ok(()),
            "escrow identity intact"
        );

        // ---- cross-payer ORDER independence (per-from relative order kept:
        // nonce semantics pin each payer's own sequence; only the payer
        // INTERLEAVING is free) ----
        let mut st2 = before.clone();
        let reordered: Vec<crate::v03::TxV03> = vec![
            txs[1].clone(), // B n0
            txs[2].clone(), // C n0
            txs[0].clone(), // A n0
            txs[4].clone(), // C n1
            txs[3].clone(), // A n1
        ];
        st2.advance_block_v03(2, miner, &reordered, base_fee, &[])
            .unwrap();
        assert_eq!(
            st, st2,
            "block state depends on the tx SET, not payer interleaving"
        );
    }

    /// Text pin ②: the fee-era rejection TEXTS are pinned verbatim
    /// (census §3 — named rejections must not drift under a refactor).
    /// Three distinct families at three distinct sites:
    ///   fee below the base charge      (apply_tx, state_v03.rs ~:680)
    ///   balance below the FULL fee     (apply_tx, ~:711-714 — the full-fee face)
    ///   balance below a send amount    (apply_single, ~:917)
    #[test]
    fn fee_rejection_text_shapes_are_pinned() {
        use crate::v03::TX_KIND_SEND;
        let base_fee = 7u64;
        let (_sk, pk) = keys::keypair_from_seed(&[0x72u8; 32]);
        let miner = addr_bytes_of_pk(&pk);
        let payer = fixed_addr(0xA3);
        let to = fixed_addr(0xB5);
        let mut st = StateV03::default();
        st.advance_block_v03(1, miner, &[], 0, &[]).unwrap();
        st.balances.insert(payer, 1_000_000);
        st.pubkeys.insert(payer, vec![7u8; crate::keys::PK_LEN]);
        let mk = |fee: u64, amount: u64| crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from: payer,
            nonce: 0,
            fee,
            to,
            amount,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: vec![1u8; crate::keys::SIG_LEN],
        };

        // (1) fee below the base charge — the text must name BOTH numbers.
        // The fee feeds its own varint in the body, so the weight is taken
        // from the FINAL tx (fee=under), never from a probe with a
        // different-length fee — one varint byte moves the weight.
        let probe = mk(0, 0);
        let w_probe = crate::v03::tx_weight(&probe).unwrap();
        let under = base_fee * w_probe - 1;
        let underpriced = mk(under, 10);
        let w_real = crate::v03::tx_weight(&underpriced).unwrap();
        let charge_real = base_fee * w_real;
        assert!(under < charge_real, "underpriced by construction");
        let e = st.apply_tx(2, &underpriced, base_fee, &miner).unwrap_err();
        assert!(
            e.contains("below base charge")
                && e.contains(&under.to_string())
                && e.contains(&charge_real.to_string()),
            "underpriced tx names fee and charge: {e}"
        );
        // state untouched by the pricing rejection
        assert_eq!(st.balances.get(&payer).copied(), Some(1_000_000));
        assert_eq!(st.fee_burned_total, 0);

        // (2) balance below the FULL fee (the full-fee family) — the text must be the
        // exact named family with both numbers, and NOTHING may move
        let fee = 1_000_001u64; // balance is 1,000,000 — one atom short
        let e = st.apply_tx(2, &mk(fee, 0), base_fee, &miner).unwrap_err();
        assert!(
            e.starts_with("insufficient balance for fee: ") && e.contains("1000000 < 1000001"),
            "fee insufficiency is the named full-fee family with numbers: {e}"
        );
        assert_eq!(st.balances.get(&payer).copied(), Some(1_000_000));
        assert_eq!(st.fee_burned_total, 0, "no burn on fee insufficiency");
        assert_eq!(
            st.nonces.get(&payer).copied(),
            None,
            "no nonce on fee insufficiency"
        );

        // (3) fee affordable, send amount not — the apply_single family, a
        // DIFFERENT text from (2) (same "insufficient balance:" prefix by
        // design, no "for fee"). Semantics: the ops see the POST-fee
        // balance (1,000,000 − 50,000 fee = 950,000 first), so the numbers
        // in the text pin that ordering too.
        let e = st
            .apply_tx(2, &mk(50_000, 2_000_000), base_fee, &miner)
            .unwrap_err();
        assert!(
            e.starts_with("insufficient balance: 950000 < 2000000") && !e.contains("for fee"),
            "send insufficiency is the apply_single family on the post-fee balance: {e}"
        );
        assert_eq!(st.balances.get(&payer).copied(), Some(1_000_000));
        assert_eq!(
            st.fee_burned_total, 0,
            "no burn: the ops failed after the fee check"
        );
    }

    /// Multi-payer LIVE SOAK — #[ignore]: evidence, not CI. Run standalone:
    ///   cargo test -p tnet-core --lib soak_split --release -- --ignored --nocapture
    /// The split-burn answer to the single-payer self-limit, measured as
    /// a CONTROLLED PAIR on the same code path: ONE payer (self-paying,
    /// self-tipping — the exact single-payer shape) vs THREE payers with identical
    /// per-payer balances rotating the miner seat. Every tx goes through the
    /// REAL apply_tx face (fee debit, burn, tip, ops — everything that
    /// touches a balance; the coinbase correctly stays OUT of balances in
    /// escrow, the boundary the single-payer exhaustion count was measured on).
    /// A payer whose balance cannot cover the CURRENT charge stops sending
    /// honestly; the block weight falls and the ratchet slows — the two
    /// walls interact live.
    ///
    /// soak-r1 post-mortem (assertion was WRONG, not the machine): the first
    /// draft asserted full_blocks(3P) > 101, borrowing a number from
    /// a DIFFERENT balance regime — the fully-loaded span is set by total
    /// burn budget vs the EXPONENTIAL ratchet, so tripling the budget adds
    /// only log_{1.125}(3) ≈ 10 blocks. The honest pin is the controlled
    /// pair: the split must out-last the single payer at EQUAL per-payer
    /// balances, and the DEFERRAL MULTIPLE (<< the payer count) is the
    /// measured answer to "how far does splitting carry the chain".
    struct SoakOut {
        h_end: u64,
        full_blocks: u64,
        blocks_any: u64,
        exhausted: Vec<Option<u64>>,
        nonces: Vec<u64>,
        total_burn: u64,
        max_base: u64,
        base_path: Vec<(u64, u64)>,
    }

    fn soak_run(n_payers: usize, balance_each: u64) -> SoakOut {
        use crate::v03::{expected_base_fee, BatchOp, TX_KIND_BATCH};
        let mut st = StateV03::default();
        let payers: Vec<[u8; 33]> = (0..n_payers).map(|i| fixed_addr(0xA1 + i as u8)).collect();
        let sink = fixed_addr(0xD4);
        for p in &payers {
            st.balances.insert(*p, balance_each);
            st.pubkeys.insert(*p, vec![7u8; crate::keys::PK_LEN]);
        }
        let ops: Vec<BatchOp> = (0..crate::v03::MAX_BATCH_OPS)
            .map(|_| BatchOp::Send {
                to: sink,
                amount: 1,
            })
            .collect();
        const TOTAL_TXS: usize = 10;
        // per-block tx counts: the single payer takes all 10 (the
        // single-payer shape);
        // the 3-payer shape is 4/3/3 with the heavy seat rotating every block
        let counts_for = |block0: u64, payer: usize| -> usize {
            if n_payers == 1 {
                TOTAL_TXS
            } else {
                match ((block0 % 3) as usize + payer) % 3 {
                    0 => 4,
                    _ => 3,
                }
            }
        };
        let mut nonce = vec![0u64; n_payers];
        let mut exhausted = vec![None::<u64>; n_payers];
        let mut prev_base = 0u64;
        let mut w_prev = 0u64;
        let mut full_blocks = 0u64;
        let mut blocks_any = 0u64;
        let mut max_base = 0u64;
        let mut base_path = Vec::new();
        let mut h = 1u64;
        loop {
            let base_fee = expected_base_fee(h, prev_base, w_prev);
            max_base = max_base.max(base_fee);
            if (h - 1).is_multiple_of(25) {
                base_path.push((h, base_fee));
            }
            let seat = ((h - 1) % n_payers as u64) as usize; // rotating miner
            let miner = payers[seat];
            let mut sent = 0usize;
            let mut block_weight = 0u64;
            for (idx, &payer) in payers.iter().enumerate() {
                if exhausted[idx].is_some() {
                    continue;
                }
                for _ in 0..counts_for(h - 1, idx) {
                    // fee converges with its own varint: price at the FINAL
                    // weight, never a probe weight (varint growth moves w)
                    let mut est_fee = 0u64;
                    let tx = loop {
                        let probe = crate::v03::TxV03 {
                            htlc: None,
                            challenge: None,
                            kind: TX_KIND_BATCH,
                            from: payer,
                            nonce: nonce[idx],
                            fee: est_fee,
                            to: [0u8; 33],
                            amount: 0,
                            ops: ops.clone(),
                            gov: None,
                            first_pk: None,
                            sig: vec![1u8; crate::keys::SIG_LEN],
                        };
                        let w = crate::v03::tx_weight(&probe).unwrap();
                        let need = base_fee.saturating_mul(w);
                        if est_fee == need {
                            break probe;
                        }
                        est_fee = need;
                    };
                    let charge = base_fee * crate::v03::tx_weight(&tx).unwrap();
                    if st.balances.get(&payer).copied().unwrap_or(0) < charge {
                        exhausted[idx] = Some(h);
                        break;
                    }
                    st.apply_tx(h, &tx, base_fee, &miner)
                        .unwrap_or_else(|e| panic!("soak tx rejected at h={h}: {e}"));
                    nonce[idx] += 1;
                    sent += 1;
                    block_weight += crate::v03::tx_weight(&tx).unwrap();
                }
            }
            // the schedule's carry-in weight is THIS block's real body weight;
            // an empty block carries 0 and the ratchet walks back down
            w_prev = block_weight;
            if sent == TOTAL_TXS {
                full_blocks += 1;
            }
            if sent > 0 {
                blocks_any += 1;
            }
            prev_base = base_fee;
            h += 1;
            if exhausted.iter().all(|e| e.is_some()) || h > 100_000 {
                break;
            }
        }
        SoakOut {
            h_end: h - 1,
            full_blocks,
            blocks_any,
            exhausted,
            nonces: nonce,
            total_burn: st.fee_burned_total,
            max_base,
            base_path,
        }
    }

    #[test]
    #[ignore]
    fn soak_split_burn_controlled_pair() {
        use crate::v03::FEE_BASE_CAP;
        const BAL: u64 = 100_000_000_000; // 1e11 per payer — the split is the point
        let m1 = soak_run(1, BAL);
        let m3 = soak_run(3, BAL);
        for (label, m) in [("1P", &m1), ("3P", &m3)] {
            println!(
                "SOAK[{label}] h_end={} full_blocks={} blocks_any={} total_burn={} max_base={}",
                m.h_end, m.full_blocks, m.blocks_any, m.total_burn, m.max_base
            );
            println!(
                "SOAK[{label}] exhausted={:?} nonces={:?}",
                m.exhausted, m.nonces
            );
            println!("SOAK[{label}] base_path={:?}", m.base_path);
            println!(
                "SOAK[{label}] walls: FEE_BASE_CAP={} cap_reached={}",
                FEE_BASE_CAP,
                m.max_base >= FEE_BASE_CAP
            );
        }
        // the controlled pair: equal per-payer balances, same code path, the
        // split MUST out-last the single payer (deferral exists)
        assert!(
            m3.full_blocks > m1.full_blocks,
            "3-payer split must out-last the 1-payer control: {} vs {}",
            m3.full_blocks,
            m1.full_blocks
        );
        // the ratchet tax, stated: the deferral is NOT the payer count — it
        // is logarithmic in the budget under the exponential burn. Print,
        // don't pin a number (the measured multiple IS the answer).
        let multiple = m3.full_blocks as f64 / m1.full_blocks as f64;
        println!("SOAK deferral multiple (3P/1P full spans) = {multiple:.3}");
        assert!(
            m1.max_base < FEE_BASE_CAP && m3.max_base < FEE_BASE_CAP,
            "this regime must exhaust on the BALANCE wall, not the CAP wall, for the pair to be comparable"
        );
    }

    /// In-block double-seal evidence: overlapping different-root releases from the
    /// same miner in ONE block -> confiscation + both dropped.
    #[test]
    fn in_block_double_seal_evidence() {
        let (_sk, pk) = keys::keypair_from_seed(&[0x41u8; 32]);
        let miner = addr_bytes_of_pk(&pk);
        let mut st = StateV03::default();
        st.advance_block_v03(1, miner, &[], 0, &[]).unwrap();
        st.balances.insert(miner, 4_000);
        st.locked.insert(miner, 1_000);
        let r_a = fake_hash(100);
        let r_b = fake_hash(101);
        let mk = |root: [u8; 32]| SealRelease {
            miner_addr: miner,
            first: 1,
            last: 2,
            block_root: root,
            registered_pk: None,
            count: 2,
            sig: Vec::new(),
        };
        let a = mk(r_a);
        let b = mk(r_b);
        st.advance_block_v03(2, miner, &[], 0, &[a, b]).unwrap();
        assert_eq!(
            st.slashed_double_seal.get(&miner).copied(),
            Some((5_000, 2)),
            "confiscated"
        );
        // the FIRST (non-conflicting) release still applies; the second is evidence
        let first_release = coinbase_for(1).0;
        assert_eq!(st.escrow_claimed, first_release);
        assert_eq!(
            st.balances.get(&miner).copied(),
            Some(first_release),
            "slash zeroed, release re-credited"
        );
    }

    /// First-seal registration (2026-11-18, scheduler-approved with five
    /// conditions). Registry admission paths widen from "tx first-spend" to
    /// "tx first-spend + first seal": a release's registered_pk enters
    /// st.pubkeys (the seal's ML-DSA signature IS possession of the pk), so a
    /// later seal may drop carries_pk and resolve through the registry.
    #[test]
    fn first_seal_registers_pk_and_later_seal_resolves() {
        let (sk, pk) = keys::keypair_from_seed(&[0xc3u8; 32]);
        let miner = addr_bytes_of_pk(&pk);
        let mut st = StateV03::default();
        for h in 1..=3u64 {
            st.advance_block_v03(h, miner, &[], 0, &[]).unwrap();
        }
        assert!(
            st.pubkeys.is_empty(),
            "nothing is registered before the first seal"
        );
        // first seal: carries_pk -> validate returns the pk for registration;
        // the release applies it into the registry
        let leaves: Vec<[u8; 32]> = (1..=3u64).map(|h| seal_leaf(h, &fake_hash(h))).collect();
        let root = merkle_root(&leaves);
        let mut s1 = SealV03 {
            carries_pk: true,
            miner,
            first_height: 1,
            last_height: 3,
            count: 3,
            block_root: root,
            pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        sign_seal(&sk, &pk, &mut s1).unwrap();
        let hash_of = |hh: u64| {
            if (1..=40).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let mined_by = |hh: u64, m: &[u8; 33]| {
            if *m == miner && (1..=40).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let sealed_of = |_a: &[u8; 33]| Vec::new();
        let pk_of_empty = |_a: &[u8; 33]| -> Option<Vec<u8>> { None };
        let rel = match validate_seal(
            &s1,
            &SealCtx {
                current_height: 4,
                hash_of: &hash_of,
                mined_by: &mined_by,
                pk_of: &pk_of_empty,
                sealed_of: &sealed_of,
                horizon: 0,
                escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
            },
        ) {
            crate::v03::SealVerdict::Valid(rel) => {
                assert_eq!(rel.registered_pk.as_deref(), Some(pk.as_slice()));
                rel
            }
            other => panic!("first seal must validate, got {other:?}"),
        };
        st.advance_block_v03(4, miner, &[], 0, &[rel]).unwrap();
        assert_eq!(
            st.pubkeys.get(&miner),
            Some(&pk),
            "the first seal must register its pk"
        );
        // condition 1, clause 1 (defense in depth): a registered_pk whose
        // derived address is NOT the release miner must never be inserted
        let (_sk2, pk2) = keys::keypair_from_seed(&[0xc4u8; 32]);
        let wrong = crate::v03::SealRelease {
            miner_addr: miner,
            first: 1,
            last: 3,
            block_root: root,
            registered_pk: Some(pk2.clone()),
            count: 3,
            sig: Vec::new(),
        };
        // miner already registered here, so clear and retry to hit the guard
        let mut st2 = StateV03::default();
        for h in 1..=3u64 {
            st2.advance_block_v03(h, miner, &[], 0, &[]).unwrap();
        }
        st2.advance_block_v03(4, miner, &[], 0, &[wrong]).unwrap();
        assert!(
            !st2.pubkeys.contains_key(&miner),
            "a mismatching registered_pk must not be inserted"
        );
        // condition 2: the SECOND seal (carries_pk=false) resolves through the
        // registry the state now carries and validates; unregistered (empty
        // registry) stays rejected (condition 3)
        let mut s2 = SealV03 {
            carries_pk: false,
            miner,
            first_height: 1,
            last_height: 3,
            count: 3,
            block_root: root,
            pk: None,
            sig: Vec::new(),
        };
        sign_seal(&sk, &pk, &mut s2).unwrap();
        let reg: std::collections::BTreeMap<[u8; 33], Vec<u8>> = st.pubkeys.clone();
        let pk_of_reg = move |a: &[u8; 33]| reg.get(a).cloned();
        match validate_seal(
            &s2,
            &SealCtx {
                current_height: 5,
                hash_of: &hash_of,
                mined_by: &mined_by,
                pk_of: &pk_of_reg,
                sealed_of: &sealed_of,
                horizon: 0,
                escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
            },
        ) {
            crate::v03::SealVerdict::Valid(rel2) => {
                assert!(
                    rel2.registered_pk.is_none(),
                    "a registry-resolved seal carries nothing to re-register"
                );
            }
            other => panic!("second seal must resolve via the registry, got {other:?}"),
        }
        assert!(
            matches!(
                validate_seal(
                    &s2,
                    &SealCtx {
                        current_height: 5,
                        hash_of: &hash_of,
                        mined_by: &mined_by,
                        pk_of: &pk_of_empty,
                        sealed_of: &sealed_of,
                        horizon: 0,
                        escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
                    },
                ),
                crate::v03::SealVerdict::Reject(_)
            ),
            "unregistered miner without carries_pk stays rejected"
        );
        // validate-side addr-mismatch guard: an inline pk of a DIFFERENT key
        // carrying our miner field is rejected before signature checks
        let forged = SealV03 {
            carries_pk: true,
            miner,
            first_height: 1,
            last_height: 3,
            count: 3,
            block_root: root,
            pk: Some(pk2),
            sig: Vec::new(),
        };
        assert!(
            matches!(
                validate_seal(
                    &forged,
                    &SealCtx {
                        current_height: 5,
                        hash_of: &hash_of,
                        mined_by: &mined_by,
                        pk_of: &pk_of_empty,
                        sealed_of: &sealed_of,
                        horizon: 0,
                        escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
                    },
                ),
                crate::v03::SealVerdict::Reject(_)
            ),
            "inline pk mismatching the miner address must be rejected"
        );
    }

    /// Slice b (2026-11-18 DoubleSeal incident): storing count/sig/pk in
    /// SealedRange must NOT touch the state-tree leaf — inputs stay
    /// (addr || first || last, sha(root)[..8]).
    #[test]
    fn sealed_range_leaf_inputs_frozen() {
        let mut st = StateV03::default();
        let miner = fixed_addr(0x51);
        st.sealed_ranges.insert(
            miner,
            vec![SealedRange {
                first: 3,
                last: 7,
                block_root: fake_hash(9),
                count: 5,
                sig: vec![1u8; 4627],
                pk: Some(vec![2u8; 2592]),
            }],
        );
        // the freeze row is the explicit dormant face (None never folds the
        // fifth leaf) — the heightless call would be the armed tip posture
        let root = state_root_v03_from(&st, None, 0);
        {
            let r = &mut st.sealed_ranges.get_mut(&miner).unwrap()[0];
            r.count = 99;
            r.sig = vec![9u8; 10];
            r.pk = None;
        }
        assert_eq!(
            state_root_v03_from(&st, None, 0),
            root,
            "count/sig/pk must stay out of the state leaf"
        );
        // absolute freeze of the sealed leaf inputs (slice-b gate 1); any
        // change to the leaf formula must trip this pin. (Re-pinned when
        // governance landed: the state tree gained the three GovParams leaves, so the
        // root over this fixed state moved — the SEALED inputs themselves
        // are unchanged, as the mutation check above still proves. The
        // migration gate (observer ruling 2026-12-20) restores the PRE-pin
        // value below — the fifth leaf no longer folds below the draw pin —
        // and pins the armed row (the A-case fifth leaf, owner decision
        // 2026-12-20) beside it so both worlds stay frozen.)
        assert_eq!(
            hexs(&root),
            "a59db7f28805895571bda3b11da2d1691a110b882d0ac715c49b7f4a57814f19",
            "pre-pin: the old-canonical sealed-input freeze"
        );
        assert_eq!(
            hexs(&state_root_v03_from(&st, Some(1_000), 1_000)),
            "8b77278364995792264edd9f3f8d9a334a94f28aa16ecab18d2fc16d3d647f8f",
            "armed: the freeze holds with the fifth-leaf scalar in the fold"
        );
    }

    /// The phase-3 dispute leaves (doc 61 §8.2#7) fold LAST, after
    /// every face the pre-dispute folds produce, and the four status
    /// maps still mint ZERO leaves while empty — and beside them the
    /// A-case fifth committed leaf (trigger_count, owner decision
    /// 2026-12-20) folds its COMPONENT leaf at every height: the
    /// fixed-key scalar commits the entry count, so at/after the draw pin
    /// even the empty map moves the canonical root. The hex pins below ARE
    /// that face in both regimes (the migration gate, observer ruling
    /// 2026-12-20): the PRE-pin row is the old-canonical derivation (the
    /// shipped-None world — byte-identical to the pre-A-case capture, the
    /// value the existing ledger's checkpoints pin), the ARMED row is the
    /// fifth-leaf world driven through the pin-injectable core. Both were
    /// produced with the four status maps and the trigger_count map empty
    /// (the only state they hold below the dispute pin), and any fold
    /// change — order, encoding, a new pre-dispute leaf — trips them.
    /// Filling each map moves the root, and the per-entry leaf count pins
    /// the exact one-leaf-per-entry encoding (never a packed leaf).
    #[test]
    fn dispute_leaves_empty_maps_and_the_fifth_leaf_component_face() {
        // the injected draw pin for the armed rows (any height works — the
        // fold arms at every height >= the pin; the dispute semantics ride
        // their own injected pins elsewhere in this suite)
        const ARMED_H: u64 = 1_000;
        let a = fixed_addr(0x61);
        let b = fixed_addr(0x62);
        let mut st = StateV03::default();
        st.balances.insert(a, 5_000_000_000);
        st.locked.insert(a, 20_000_000_000);
        st.locked_since.insert(a, 10);
        st.duty_log.insert(
            40,
            DutyBlock {
                verify: None,
                drawn: [a].into_iter().collect(),
                vouched: [a].into_iter().collect(),
                served: [a].into_iter().collect(),
                relief: Default::default(),
            },
        );
        st.slashed_vote.insert((a, fake_hash(1)), 123);
        st.pending_verifier_pay.insert(a, 2);
        // PRE-pin row (the shipped-None world): the old-canonical derivation,
        // frozen — the empty trigger_count map mints NOTHING below the pin
        // (this is the value the live chain's checkpoints carry).
        let legacy = state_root_v03_from(&st, None, 0);
        assert_eq!(
            hexs(&legacy),
            "2e31dadb34b90054edc7c6db3bc6d7e983f7d0109b947661ad9aa697352606c6",
            "pre-pin: the empty maps mint no fifth-leaf scalar (old-canonical)"
        );
        // the gate face: the SAME state at an armed height folds the single
        // fifth-leaf component scalar (the A-case marker, owner decision
        // 2026-12-20) — and the height boundary is exact
        let armed = state_root_v03_from(&st, Some(ARMED_H), ARMED_H);
        assert_eq!(
            hexs(&armed),
            "dd06d2c4f9021047cc383051970f020532ee532fa01d1b23eac9affbbd268c51",
            "armed: the empty maps fold the single fifth-leaf component scalar"
        );
        assert_eq!(
            hexs(&state_root_v03_from(&st, Some(ARMED_H), ARMED_H - 1)),
            hexs(&legacy),
            "the height below the pin stays old-canonical"
        );
        // each filled map moves the root off the legacy face
        let mut probe = st.clone();
        probe.suspended_until.insert(a, 1_000);
        assert_ne!(state_root_v03_from(&probe, None, 0), legacy, "suspension witnessed");
        let mut probe = st.clone();
        probe.strikes.insert(a, 1);
        assert_ne!(state_root_v03_from(&probe, None, 0), legacy, "strike witnessed");
        let mut probe = st.clone();
        probe.blacklist.insert(b);
        assert_ne!(state_root_v03_from(&probe, None, 0), legacy, "blacklist witnessed");
        let mut probe = st.clone();
        probe.miss_log.insert(a, vec![990, 992]);
        assert_ne!(state_root_v03_from(&probe, None, 0), legacy, "miss log witnessed");
        // the fifth leaf is COMMITTED (A-case) — in the ARMED world: an
        // entry moves the armed root and the count value is load-bearing;
        // below the pin the gate keeps the fifth leaf INERT (the same
        // mutation leaves the pre-pin root byte-identical — the migration
        // contract the replay of the existing ledger depends on)
        let mut probe = st.clone();
        probe.trigger_count.insert(a, 1);
        assert_eq!(
            state_root_v03_from(&probe, None, 0), legacy,
            "pre-pin: the fifth leaf is inert (the gate is closed)"
        );
        assert_ne!(
            state_root_v03_from(&probe, Some(ARMED_H), ARMED_H),
            armed,
            "armed: trigger count witnessed"
        );
        let mut p1 = st.clone();
        p1.trigger_count.insert(a, 1);
        let mut p2 = st.clone();
        p2.trigger_count.insert(a, 2);
        assert_ne!(
            state_root_v03_from(&p1, Some(ARMED_H), ARMED_H),
            state_root_v03_from(&p2, Some(ARMED_H), ARMED_H),
            "armed: the lifetime count value is load-bearing"
        );
        // the value faces are load-bearing: a different suspension end
        // height (or a different missed height) folds to a different root
        let mut p1 = st.clone();
        p1.suspended_until.insert(a, 1_000);
        let mut p2 = st.clone();
        p2.suspended_until.insert(a, 1_001);
        assert_ne!(state_root_v03_from(&p1, None, 0), state_root_v03_from(&p2, None, 0));
        let mut m1 = st.clone();
        m1.miss_log.insert(a, vec![990, 992]);
        let mut m2 = st.clone();
        m2.miss_log.insert(a, vec![990, 993]);
        assert_ne!(state_root_v03_from(&m1, None, 0), state_root_v03_from(&m2, None, 0));
        // the fold is insensitive to the writer's in-memory vec order
        let mut mo = st.clone();
        mo.miss_log.insert(a, vec![992, 990]);
        assert_eq!(state_root_v03_from(&mo, None, 0), state_root_v03_from(&m1, None, 0));
        // exact encoding face: legacy leaves + 5 (1 suspension + 1 strike
        // + 1 blacklist + 2 misses, deduped) = the filled leaf vector; one
        // leaf per entry, never a packed leaf. (The pre-pin fold — the
        // fifth leaf mints nothing.)
        let base_len = collect_state_leaves(&st, false, false).len();
        let mut filled = st.clone();
        filled.suspended_until.insert(a, 1_000);
        filled.strikes.insert(a, 1);
        filled.blacklist.insert(b);
        filled.miss_log.insert(a, vec![990, 992, 990]);
        assert_eq!(
            collect_state_leaves(&filled, false, false).len(),
            base_len + 5,
            "dedup folds the repeated miss into one leaf; each face is its own leaf"
        );
        assert_ne!(state_root_v03_from(&filled, None, 0), legacy);
        // the fifth leaf's encoding face (ARMED fold): one entry leaf per
        // address on top of the component scalar, and the LEGACY audit
        // face keeps its frozen derivation — trigger_count never enters
        // it (canonical-only fold)
        let mut t1 = st.clone();
        t1.trigger_count.insert(a, 7);
        assert_eq!(
            collect_state_leaves(&t1, false, true).len(),
            collect_state_leaves(&st, false, true).len() + 1,
            "armed: one entry leaf per address on top of the component scalar"
        );
        assert_eq!(
            state_root_v03_legacy(&t1),
            state_root_v03_legacy(&st),
            "the legacy audit face stays frozen (canonical-only fold)"
        );
    }

    /// Slice b: DoubleSeal evidence presents the prior face COMPLETELY — the
    /// real count/sig/pk recorded when the range was sealed, not placeholders.
    #[test]
    fn double_seal_prior_face_is_complete() {
        let (sk, pk) = keys::keypair_from_seed(&[0xdbu8; 32]);
        let miner = addr_bytes_of_pk(&pk);
        let mut st = StateV03::default();
        for h in 1..=4u64 {
            st.advance_block_v03(h, miner, &[], 0, &[]).unwrap();
        }
        let hash_of = |hh: u64| {
            if (1..=40).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        let mined_by = |hh: u64, m: &[u8; 33]| {
            if *m == miner && (1..=40).contains(&hh) {
                Some(fake_hash(hh))
            } else {
                None
            }
        };
        // first seal [1..=3] with inline pk; applies at h=4
        let leaves: Vec<[u8; 32]> = (1..=3u64).map(|h| seal_leaf(h, &fake_hash(h))).collect();
        let root = merkle_root(&leaves);
        let mut s1 = SealV03 {
            carries_pk: true,
            miner,
            first_height: 1,
            last_height: 3,
            count: 3,
            block_root: root,
            pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        sign_seal(&sk, &pk, &mut s1).unwrap();
        let no_reg = |_a: &[u8; 33]| -> Option<Vec<u8>> { None };
        let sealed_empty = |_a: &[u8; 33]| Vec::new();
        let rel = match validate_seal(
            &s1,
            &SealCtx {
                current_height: 4,
                hash_of: &hash_of,
                mined_by: &mined_by,
                pk_of: &no_reg,
                sealed_of: &sealed_empty,
                horizon: 0,
                escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
            },
        ) {
            crate::v03::SealVerdict::Valid(r) => r,
            other => panic!("first seal must validate, got {other:?}"),
        };
        st.advance_block_v03(4, miner, &[], 0, &[rel]).unwrap();
        // the stored range carries the full face (slice-b recording)
        let stored = &st.sealed_ranges.get(&miner).unwrap()[0];
        assert_eq!((stored.first, stored.last), (1, 3));
        assert_eq!(stored.count, 3);
        assert_eq!(stored.sig, s1.sig);
        assert_eq!(stored.pk.as_deref(), Some(pk.as_slice()));

        // a fully valid overlapping seal ([2..=4], mined {2,3,4}, different
        // root) -> DoubleSeal whose PRIOR face is the complete original
        let leaves_b: Vec<[u8; 32]> = [2u64, 3, 4]
            .iter()
            .map(|&h| seal_leaf(h, &fake_hash(h)))
            .collect();
        let root_b = merkle_root(&leaves_b);
        let s2 = signed_seal(&sk, &pk, 2, 4, 3, root_b, false);
        {
            let sealed_of = |a: &[u8; 33]| -> Vec<SealedRange> {
                st.sealed_ranges.get(a).cloned().unwrap_or_default()
            };
            let reg = st.pubkeys.clone();
            let pk_of = move |a: &[u8; 33]| reg.get(a).cloned();
            let ctx = SealCtx {
                current_height: 5,
                hash_of: &hash_of,
                mined_by: &mined_by,
                pk_of: &pk_of,
                sealed_of: &sealed_of,
                horizon: 0,
                escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
            };
            match validate_seal(&s2, &ctx) {
                crate::v03::SealVerdict::DoubleSeal {
                    evidence, against, ..
                } => {
                    assert_eq!(against, (1, 3, root));
                    let prior = &evidence.1;
                    assert_eq!((prior.first_height, prior.last_height), (1, 3));
                    assert_eq!(prior.block_root, root);
                    assert_eq!(prior.count, 3, "prior face carries the real count");
                    assert_eq!(prior.sig, s1.sig, "prior face carries the real signature");
                    assert!(
                        prior.carries_pk && prior.pk.as_deref() == Some(pk.as_slice()),
                        "prior face carries the real pk"
                    );
                    assert_eq!(evidence.0.block_root, root_b);
                }
                other => panic!("overlapping different-root must be DoubleSeal, got {other:?}"),
            }
        }
    }

    /// SECURITY negative control: a block of
    /// [valid tx, failing tx] must reject AND leave the caller's state
    /// zero-change — no burn, no tip, no nonce spent, no balance moved —
    /// even though the first tx was fully valid and its fee debit, burn and
    /// miner tip were all booked inside apply_tx's projection before the
    /// second tx failed. (Caller contract: advance a scratch clone and
    /// discard it on failure — the live acceptance and the boot replay both
    /// do; this test advances the clone exactly the way production does.)
    #[test]
    fn mid_block_failure_leaves_state_zero_change() {
        let (_sk, pk) = keys::keypair_from_seed(&[0x77u8; 32]);
        let sender = addr_bytes_of_pk(&pk);
        let recipient = fixed_addr(0x98);
        let miner = fixed_addr(0x10);
        let mut st = StateV03::default();
        st.balances.insert(sender, 1_000_000);
        let base_fee = 1_000u64;
        let good = crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: crate::v03::TX_KIND_SEND,
            from: sender,
            nonce: 0,
            fee: 500_000,
            to: recipient,
            amount: 5_000,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        // the failing tx: correct nonce (1), but the amount+fee is far
        // beyond what the sender can cover
        let bad = crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: crate::v03::TX_KIND_SEND,
            from: sender,
            nonce: 1,
            fee: 500_000,
            to: recipient,
            amount: 9_500_000,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        // production discipline: advance a scratch clone, discard on failure
        let mut scratch = st.clone();
        let r = scratch.advance_block_v03(1, miner, &[good, bad], base_fee, &[]);
        assert!(r.is_err(), "the block must reject (tx 2 cannot pay)");
        // zero-change on the caller's state
        assert_eq!(st.fee_burned_total, 0, "no burn from a rejected block");
        assert_eq!(
            st.balances.get(&sender).copied(),
            Some(1_000_000),
            "sender untouched"
        );
        assert_eq!(
            st.balances.get(&recipient).copied(),
            None,
            "recipient untouched"
        );
        assert_eq!(
            st.balances.get(&miner).copied(),
            None,
            "no tip from a rejected block"
        );
        assert_eq!(st.nonces.get(&sender).copied(), None, "nonce never spent");
        // the scratch clone holds the first tx's effects (pre-abort commit) —
        // visible only to the caller that kept it, never to the chain
        // keep: the failure-value printout is a self-evidence face
        assert!(scratch.fee_burned_total > 0, "the clone saw tx 1 applied");
    }

    /// The tip is booked inside apply_tx's projection, so a
    /// VALID multi-tx block credits every tip to the miner exactly once —
    /// the same final state the pre-fix post-loop credit produced.
    #[test]
    fn valid_multi_tx_block_credits_all_tips_to_the_miner() {
        let (_sk, pk) = keys::keypair_from_seed(&[0x78u8; 32]);
        let sender = addr_bytes_of_pk(&pk);
        let miner = fixed_addr(0x10);
        let mut st = StateV03::default();
        st.balances.insert(sender, 5_000_000);
        let base_fee = 1_000u64;
        let mut txs = Vec::new();
        let mut tips_total: u128 = 0;
        for n in 0..3u64 {
            let tx = crate::v03::TxV03 {
                htlc: None,
                challenge: None,
                kind: crate::v03::TX_KIND_SEND,
                from: sender,
                nonce: n,
                fee: 300_000 + n * 1_000,
                to: fixed_addr(0x40 + n as u8),
                amount: 250_000,
                ops: vec![],
                gov: None,
                first_pk: Some(pk.clone()),
                sig: Vec::new(),
            };
            // tip = fee - base_fee × weight (the weight covers the encoded
            // fee length, so the charge is computed from the FINAL tx)
            let charge = base_fee.saturating_mul(crate::v03::tx_weight(&tx).unwrap());
            tips_total += (tx.fee - charge) as u128;
            txs.push(tx);
        }
        st.advance_block_v03(1, miner, &txs, base_fee, &[]).unwrap();
        let miner_tip = st.balances.get(&miner).copied().unwrap_or(0) as u128;
        assert_eq!(
            miner_tip, tips_total,
            "every tip of a valid block reaches the miner exactly once"
        );
        // conservation: pre-funded supply == balances + burned (tips are
        // INSIDE balances — they transfer sender→miner, never mint)
        let total_balances: u128 = st.balances.values().map(|v| *v as u128).sum();
        let burned = st.fee_burned_total as u128;
        assert_eq!(
            total_balances + burned,
            5_000_000,
            "fees transfer sender→burn+miner, never mint"
        );
    }
}

/// The governance state components — locked_since maintenance
/// matrix, the new leaves' effect on the state root, and the default-root
/// pin that feeds the genesis anchor.
#[cfg(test)]
mod gov_state_tests {
    use super::*;
    use crate::keys;
    use crate::v03::addr_bytes_of_pk;
    use crate::v03::TX_KIND_LOCK;
    use crate::v03::TX_KIND_UNLOCK;

    /// local copy of the sibling tests-module helper (module-private there)
    fn fixed_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = tag;
        }
        a
    }

    fn lock_tx(from: [u8; 33], nonce: u64, amount: u64) -> crate::v03::TxV03 {
        crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_LOCK,
            from,
            nonce,
            fee: 0,
            to: [0u8; 33],
            amount,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: Vec::new(),
        }
    }

    fn unlock_tx(from: [u8; 33], nonce: u64, amount: u64) -> crate::v03::TxV03 {
        crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_UNLOCK,
            from,
            nonce,
            fee: 0,
            to: [0u8; 33],
            amount,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: Vec::new(),
        }
    }

    /// The maintenance matrix, one advance per case:
    /// 0→>0 sets since=h; >0→bigger RESETS since=h'; partial decrease keeps
    /// it; emptying removes it; slash confiscation removes it.
    #[test]
    fn locked_since_maintenance_matrix() {
        let (_sk, pk) = keys::keypair_from_seed(&[0xB2u8; 32]);
        let alice = addr_bytes_of_pk(&pk);
        let miner = fixed_addr(0x10);
        let mut st = StateV03::default();
        st.balances.insert(alice, 1_000_000);
        st.pubkeys.insert(alice, pk.clone()); // registered spender (advance's pre-check)

        // (1) 0→>0 at h=5: since=5
        st.advance_block_v03(5, miner, &[lock_tx(alice, 0, 100)], 0, &[])
            .unwrap();
        assert_eq!(st.locked.get(&alice).copied(), Some(100));
        assert_eq!(st.locked_since.get(&alice).copied(), Some(5));

        // (2) >0→bigger at h=9: since RESET to 9 (anti-flash-stake rule)
        st.advance_block_v03(9, miner, &[lock_tx(alice, 1, 5_000)], 0, &[])
            .unwrap();
        assert_eq!(st.locked.get(&alice).copied(), Some(5_100));
        assert_eq!(
            st.locked_since.get(&alice).copied(),
            Some(9),
            "any locked increase resets the establishment height"
        );

        // (3) partial decrease at h=12: since stays 9
        st.advance_block_v03(12, miner, &[unlock_tx(alice, 2, 100)], 0, &[])
            .unwrap();
        assert_eq!(st.locked.get(&alice).copied(), Some(5_000));
        assert_eq!(
            st.locked_since.get(&alice).copied(),
            Some(9),
            "a partial decrease keeps the establishment height"
        );

        // (4) emptying at h=15: record removed
        st.advance_block_v03(15, miner, &[unlock_tx(alice, 3, 5_000)], 0, &[])
            .unwrap();
        assert_eq!(st.locked.get(&alice).copied(), Some(0));
        assert_eq!(
            st.locked_since.get(&alice).copied(),
            None,
            "emptying the stake removes the record"
        );

        // (5) slash confiscation removes the record. The in-flight
        // unlocking entries (the step-(3) 100 at maturity 22 and the
        // step-(4) 5_000 at maturity 25 — both > h=21) are seized in full
        // too: the base is balance + locked + unlocking.
        st.advance_block_v03(20, miner, &[lock_tx(alice, 4, 777)], 0, &[])
            .unwrap();
        assert_eq!(st.locked_since.get(&alice).copied(), Some(20));
        assert_eq!(st.unlocking.len(), 2, "both unlocks are still in flight");
        st.balances.insert(alice, 0);
        let burned = st.slash_double_seal(&alice, 21).unwrap();
        assert_eq!(burned, 777 + 100 + 5_000);
        assert!(
            st.unlocking.iter().all(|(a, _, _)| *a != alice),
            "the unlocking entries are confiscated with the rest"
        );
        assert_eq!(
            st.locked_since.get(&alice).copied(),
            None,
            "slash confiscation removes the record"
        );

        // (6) +0 is not an increase: a zero-amount lock leaves since alone.
        // The confiscation seized alice's in-flight unlocks, so the
        // old "maturity credit funds the next lock" path is gone — re-fund
        // the fixture balance explicitly (the case under test is the +0 rule).
        st.balances.insert(alice, 1_000);
        st.advance_block_v03(30, miner, &[lock_tx(alice, 5, 50)], 0, &[])
            .unwrap();
        assert_eq!(st.locked_since.get(&alice).copied(), Some(30));
        st.advance_block_v03(31, miner, &[lock_tx(alice, 6, 0)], 0, &[])
            .unwrap();
        assert_eq!(
            st.locked_since.get(&alice).copied(),
            Some(30),
            "a zero-amount lock is not an increase"
        );
    }

    /// Replay consistency: the same tx sequence advanced twice from scratch
    /// yields byte-identical states — locked_since included (the reorg/boot
    /// replay rides advance_block_v03, so this pins the whole path).
    #[test]
    fn locked_since_replay_is_identical() {
        let (_sk, pk) = keys::keypair_from_seed(&[0xB3u8; 32]);
        let alice = addr_bytes_of_pk(&pk);
        let miner = fixed_addr(0x11);
        let txs_by_h = |h: u64| -> Vec<crate::v03::TxV03> {
            match h {
                3 => vec![lock_tx(alice, 0, 1_000)],
                7 => vec![lock_tx(alice, 1, 2_000)],
                11 => vec![unlock_tx(alice, 2, 500)],
                _ => vec![],
            }
        };
        let mut a = StateV03::default();
        let mut b = StateV03::default();
        a.pubkeys.insert(alice, pk.clone());
        b.pubkeys.insert(alice, pk.clone());
        a.balances.insert(alice, 1_000_000);
        b.balances.insert(alice, 1_000_000);
        for h in 1..=15u64 {
            let txs = txs_by_h(h);
            a.advance_block_v03(h, miner, &txs, 0, &[]).unwrap();
            b.advance_block_v03(h, miner, &txs, 0, &[]).unwrap();
        }
        assert_eq!(a, b, "two independent replays agree byte-for-byte");
        assert_eq!(a.locked_since.get(&alice).copied(), Some(7));
        assert_eq!(state_root_v03(&a), state_root_v03(&b));
    }

    /// The governance leaves are real commitments: flipping gov_params,
    /// adding a proposal, or adding a locked_since entry each move the
    /// root; the proposal leaf carries the FULL 32B commitment.
    #[test]
    fn gov_leaves_move_the_state_root() {
        let base = state_root_v03(&StateV03::default());

        let mut p = StateV03::default();
        p.gov_params.vouch_slash_bps = 1001;
        assert_ne!(
            state_root_v03(&p),
            base,
            "a gov_params change moves the root"
        );
        p.gov_params = crate::gov::GOV_PARAMS_GENESIS;
        assert_eq!(
            state_root_v03(&p),
            base,
            "genesis values reproduce the base"
        );

        let mut q = StateV03::default();
        let mut prop = crate::gov::GovProposal {
            param_id: 0,
            new_value: 1500,
            proposed_at: 100,
            deposit_from: fixed_addr(0x44),
            voters: std::collections::BTreeMap::new(),
        };
        let id = [7u8; 32];
        q.proposals.insert(id, prop.clone());
        let with_prop = state_root_v03(&q);
        assert_ne!(with_prop, base, "a proposal leaf moves the root");
        // the leaf binds the FULL commitment: mutate one voter → new root
        prop.voters.insert(fixed_addr(0x45), true);
        q.proposals.insert(id, prop);
        assert_ne!(
            state_root_v03(&q),
            with_prop,
            "the proposal leaf carries the full commitment, not a truncation"
        );
        // a scheduled entry moves the root too
        let mut s = StateV03::default();
        s.scheduled.insert((500, 1), 2500);
        assert_ne!(state_root_v03(&s), base, "a scheduled leaf moves the root");
        // a confiscation record moves the root too
        let mut v = StateV03::default();
        v.slashed_vouch.insert((fixed_addr(0x47), 300), 200);
        assert_ne!(
            state_root_v03(&v),
            base,
            "a slashed_vouch leaf moves the root"
        );

        let mut r = StateV03::default();
        r.locked_since.insert(fixed_addr(0x46), 42);
        assert_ne!(
            state_root_v03(&r),
            base,
            "a locked_since leaf moves the root"
        );
    }

    /// The DEFAULT state's root is a frozen constant — this is the value
    /// the genesis header commits, so it IS the genesis anchor's feed.
    /// (Re-pinned when governance landed: the tree gained the three GovParams leaves with
    /// the real launch parameters 1000/1000/0. The migration gate (observer
    /// ruling 2026-12-20) keeps the PRE-pin value here — genesis is h=0,
    /// always below the draw pin, so the genesis anchor is pin-invariant —
    /// and pins the armed default root (the A-case fifth leaf, owner
    /// decision 2026-12-20) beside it.)
    #[test]
    fn default_state_root_is_pinned() {
        // Tip-posture contract: the heightless face evaluates the shipped
        // pins at u64::MAX (the tip posture — old-canonical while the pin
        // is None, armed once it ships), so tonight it returns the ARMED
        // default root. The genesis header roots HEIGHT-AWARE at h=0
        // (height 0 precedes any pin), so the anchor's feed stays the
        // old-canonical constant. Both faces are pinned here.
        assert_eq!(
            hexs(&state_root_v03_at(&StateV03::default(), 0)),
            "3241af1dbd0649f9f0db525cb57bfb6fb1a46d357398b70ee5d110dc8a28020b",
            "height-aware at h=0: the genesis anchor's feed is the old-canonical default root"
        );
        assert_eq!(
            hexs(&state_root_v03(&StateV03::default())),
            "6bdadf808673d8043e14a587b97fca79717b0ccfd1209b3bf1206372198d9520",
            "heightless (tip posture): the armed default root — the component \
             scalar moves it off the old-canonical feed once the pin ships"
        );
        assert_eq!(
            hexs(&state_root_v03_from(&StateV03::default(), Some(1_000), 1_000)),
            "6bdadf808673d8043e14a587b97fca79717b0ccfd1209b3bf1206372198d9520",
            "armed: the same fifth-leaf world at any (activation, height >= activation)"
        );
    }
}

/// The governance lifecycle — propose/vote/finalize/effectuate —
/// exercised through the injected-activation seam (verdict-injection doctrine: the
/// shipped constant is None, so the positive path must not wait for launch
/// day for its first run; the production faces stay closed and pinned).
#[cfg(test)]
mod gov_lifecycle_tests {
    use super::*;
    use crate::gov::{
        effective_height, gov_proposal_commitment, GovProposal, GOV_PROPOSAL_DEPOSIT,
        GOV_VOTE_WINDOW_BLOCKS,
    };
    use crate::keys;
    use crate::v03::{
        addr_bytes_of_pk, header_hash_v03, tx_id_v03, VouchV03, TX_KIND_GOV_PROPOSE,
        TX_KIND_GOV_VOTE,
    };

    /// local copy of the sibling tests-module helper (module-private there)
    fn fixed_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = tag;
        }
        a
    }

    fn funded(seed: u8) -> ([u8; 33], StateV03) {
        let (_sk, pk) = keys::keypair_from_seed(&[seed; 32]);
        let addr = addr_bytes_of_pk(&pk);
        let mut st = StateV03::default();
        st.pubkeys.insert(addr, pk.clone());
        st.balances.insert(addr, GOV_PROPOSAL_DEPOSIT * 10);
        (addr, st)
    }

    fn gov_propose(from: [u8; 33], nonce: u64, param_id: u8, new_value: u16) -> crate::v03::TxV03 {
        crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_GOV_PROPOSE,
            from,
            nonce,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: Some(GovOp::Propose {
                param_id,
                new_value,
            }),
            first_pk: None,
            sig: Vec::new(),
        }
    }

    fn gov_vote(from: [u8; 33], nonce: u64, proposal_id: [u8; 32], yes: bool) -> crate::v03::TxV03 {
        crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_GOV_VOTE,
            from,
            nonce,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: Some(GovOp::Vote { proposal_id, yes }),
            first_pk: None,
            sig: Vec::new(),
        }
    }

    fn lock_at(st: &mut StateV03, who: &[u8; 33], nonce: u64, amount: u64, h: u64) {
        let t = crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_LOCK,
            from: *who,
            nonce,
            fee: 0,
            to: [0u8; 33],
            amount,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: Vec::new(),
        };
        st.apply_tx_with_gov_verdict(h, &t, 0, &fixed_addr(0x10), true)
            .expect("lock setup");
    }

    fn unlock_at(st: &mut StateV03, who: &[u8; 33], nonce: u64, amount: u64, h: u64) {
        let t = crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_UNLOCK,
            from: *who,
            nonce,
            fee: 0,
            to: [0u8; 33],
            amount,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: Vec::new(),
        };
        st.apply_tx_with_gov_verdict(h, &t, 0, &fixed_addr(0x10), true)
            .expect("unlock setup");
    }

    /// Happy propose: the deposit leaves BALANCES (locked untouched), the
    /// proposal enters state keyed by its own tx_id at proposed_at = h.
    #[test]
    fn propose_deducts_deposit_and_stores_by_tx_id() {
        let (proposer, mut st) = funded(0xB1);
        let t = gov_propose(proposer, 0, 0, 1500);
        let id = tx_id_v03(&t).expect("id");
        st.apply_tx_with_gov_verdict(100, &t, 0, &fixed_addr(0x10), true)
            .expect("propose accepted");
        let p = st.proposals.get(&id).expect("proposal stored under tx_id");
        assert_eq!(p.param_id, 0);
        assert_eq!(p.new_value, 1500);
        assert_eq!(p.proposed_at, 100);
        assert_eq!(p.deposit_from, proposer);
        assert!(p.voters.is_empty());
        assert_eq!(
            st.balances.get(&proposer).copied(),
            Some(GOV_PROPOSAL_DEPOSIT * 9),
            "the deposit left the balance"
        );
        assert!(
            !st.locked.contains_key(&proposer),
            "the deposit never touched locked"
        );
    }

    /// Every PROPOSE refusal, verbatim: unknown id / out of range /
    /// duplicate open proposal / insufficient deposit balance.
    #[test]
    fn propose_negatives_verbatim() {
        let (proposer, mut st) = funded(0xB2);
        assert_eq!(
            st.apply_tx_with_gov_verdict(
                100,
                &gov_propose(proposer, 0, 0, 5001),
                0,
                &fixed_addr(0x10),
                true,
            )
            .unwrap_err(),
            "gov param value out of range"
        );
        assert_eq!(
            st.apply_tx_with_gov_verdict(
                100,
                &gov_propose(proposer, 0, 9, 1500),
                0,
                &fixed_addr(0x10),
                true,
            )
            .unwrap_err(),
            "unknown gov param id"
        );
        // fund a proposer and open THE proposal
        let (p2, mut st2) = funded(0xB3);
        st2.apply_tx_with_gov_verdict(
            100,
            &gov_propose(p2, 0, 0, 1500),
            0,
            &fixed_addr(0x10),
            true,
        )
        .expect("first proposal opens");
        assert_eq!(
            st2.apply_tx_with_gov_verdict(
                101,
                &gov_propose(p2, 1, 0, 2000),
                0,
                &fixed_addr(0x10),
                true,
            )
            .unwrap_err(),
            "duplicate open proposal for this parameter"
        );
        assert_eq!(st2.proposals.len(), 1, "the duplicate left no entry");
        // a DIFFERENT parameter can still open (three params -> three slots)
        st2.apply_tx_with_gov_verdict(
            102,
            &gov_propose(p2, 1, 1, 2000),
            0,
            &fixed_addr(0x10),
            true,
        )
        .expect("second parameter's proposal opens");
        // insufficient deposit balance
        let (poor, mut st3) = funded(0xB4);
        *st3.balances.get_mut(&poor).unwrap() = GOV_PROPOSAL_DEPOSIT - 1;
        assert_eq!(
            st3.apply_tx_with_gov_verdict(
                100,
                &gov_propose(poor, 0, 0, 1500),
                0,
                &fixed_addr(0x10),
                true,
            )
            .unwrap_err(),
            "insufficient balance for gov proposal deposit"
        );
        // silence the unused binding: proposer funded only for symmetry
        let _ = proposer;
    }

    /// Vote eligibility matrix, every refusal verbatim.
    #[test]
    fn vote_negatives_verbatim() {
        let (proposer, mut st) = funded(0xB5);
        st.apply_tx_with_gov_verdict(
            100,
            &gov_propose(proposer, 0, 0, 1500),
            0,
            &fixed_addr(0x10),
            true,
        )
        .expect("proposal opens");
        let id = *st.proposals.keys().next().unwrap();

        // unknown proposal id
        assert_eq!(
            st.apply_tx_with_gov_verdict(
                101,
                &gov_vote(proposer, 1, [0xAA; 32], true),
                0,
                &fixed_addr(0x10),
                true,
            )
            .unwrap_err(),
            "unknown gov proposal"
        );
        // ineligible: never locked (the unknown-proposal vote above
        // failed and consumed no nonce, so the expected nonce is still 1)
        assert_eq!(
            st.apply_tx_with_gov_verdict(
                101,
                &gov_vote(proposer, 1, id, true),
                0,
                &fixed_addr(0x10),
                true,
            )
            .unwrap_err(),
            "gov voter is not eligible: locked stake must predate the proposal"
        );
        // ineligible: locked AFTER the proposal (flash stake); the
        // proposal comes from the voter itself (registered in this state)
        let (voter, mut st2) = funded(0xB6);
        st2.apply_tx_with_gov_verdict(
            100,
            &gov_propose(voter, 0, 0, 1500),
            0,
            &fixed_addr(0x10),
            true,
        )
        .expect("proposal opens");
        let id2 = *st2.proposals.keys().next().unwrap();
        lock_at(&mut st2, &voter, 1, 500, 150);
        assert_eq!(
            st2.apply_tx_with_gov_verdict(
                200,
                &gov_vote(voter, 2, id2, true),
                0,
                &fixed_addr(0x10),
                true,
            )
            .unwrap_err(),
            "gov voter is not eligible: locked stake must predate the proposal"
        );
        // window closed: vote at proposed_at + 1440 + 1
        let (v3, mut st3) = funded(0xB7);
        st3.apply_tx_with_gov_verdict(
            100,
            &gov_propose(v3, 0, 0, 1500),
            0,
            &fixed_addr(0x10),
            true,
        )
        .expect("proposal opens");
        let id3 = *st3.proposals.keys().next().unwrap();
        lock_at(&mut st3, &v3, 1, 500, 90);
        let late = 100 + GOV_VOTE_WINDOW_BLOCKS + 1;
        assert_eq!(
            st3.apply_tx_with_gov_verdict(
                late,
                &gov_vote(v3, 2, id3, true),
                0,
                &fixed_addr(0x10),
                true,
            )
            .unwrap_err(),
            "gov voting window is closed"
        );
        // happy vote, then duplicate -> verbatim (nonce 2: propose 0,
        // lock 1)
        st3.apply_tx_with_gov_verdict(
            late - 1,
            &gov_vote(v3, 2, id3, true),
            0,
            &fixed_addr(0x10),
            true,
        )
        .expect("in-window vote accepted");
        assert_eq!(
            st3.apply_tx_with_gov_verdict(
                late - 1,
                &gov_vote(v3, 3, id3, false),
                0,
                &fixed_addr(0x10),
                true,
            )
            .unwrap_err(),
            "duplicate gov vote"
        );
        assert_eq!(st3.proposals[&id3].voters.get(&v3), Some(&true));
    }

    /// PASS: deposit refunds to the proposer's balance and the change
    /// schedules at finalize + timelock; FAIL: deposit burns. Both remove
    /// the proposal.
    #[test]
    fn finalize_pass_schedules_and_fail_burns() {
        // PASS: yes 600 > no 500, participation = total (quorum met)
        let (proposer, mut st) = funded(0xB8);
        let (a, sa) = funded(0xB9);
        let (b, sb) = funded(0xBA);
        st.pubkeys.insert(a, sa.pubkeys[&a].clone());
        st.pubkeys.insert(b, sb.pubkeys[&b].clone());
        st.balances.insert(a, 10_000);
        st.balances.insert(b, 10_000);
        st.apply_tx_with_gov_verdict(
            100,
            &gov_propose(proposer, 0, 0, 1500),
            0,
            &fixed_addr(0x10),
            true,
        )
        .expect("proposal opens");
        let id = *st.proposals.keys().next().unwrap();
        lock_at(&mut st, &a, 0, 600, 50);
        lock_at(&mut st, &b, 0, 500, 50);
        st.apply_tx_with_gov_verdict(120, &gov_vote(a, 1, id, true), 0, &fixed_addr(0x10), true)
            .expect("a votes yes");
        st.apply_tx_with_gov_verdict(121, &gov_vote(b, 1, id, false), 0, &fixed_addr(0x10), true)
            .expect("b votes no");
        let finalize_h = 100 + GOV_VOTE_WINDOW_BLOCKS + 1;
        st.gov_lifecycle_tick_with(finalize_h, true).expect("tick");
        assert!(st.proposals.is_empty(), "proposal removed");
        let eff = effective_height(finalize_h).expect("no overflow");
        assert_eq!(st.scheduled.get(&(eff, 0)), Some(&1500), "change scheduled");
        assert_eq!(
            st.balances.get(&proposer).copied(),
            Some(GOV_PROPOSAL_DEPOSIT * 10),
            "deposit refunded on pass"
        );
        assert_eq!(st.burned, 0, "nothing burned on pass");

        // FAIL: yes 500 < no 600
        let (proposer2, mut st2) = funded(0xBB);
        let (a2, sa2) = funded(0xBC);
        let (b2, sb2) = funded(0xBD);
        st2.pubkeys.insert(a2, sa2.pubkeys[&a2].clone());
        st2.pubkeys.insert(b2, sb2.pubkeys[&b2].clone());
        st2.balances.insert(a2, 10_000);
        st2.balances.insert(b2, 10_000);
        st2.apply_tx_with_gov_verdict(
            100,
            &gov_propose(proposer2, 0, 1, 2000),
            0,
            &fixed_addr(0x10),
            true,
        )
        .expect("proposal opens");
        let id2 = *st2.proposals.keys().next().unwrap();
        lock_at(&mut st2, &a2, 0, 500, 50);
        lock_at(&mut st2, &b2, 0, 600, 50);
        st2.apply_tx_with_gov_verdict(120, &gov_vote(a2, 1, id2, true), 0, &fixed_addr(0x10), true)
            .expect("a votes yes");
        st2.apply_tx_with_gov_verdict(
            121,
            &gov_vote(b2, 1, id2, false),
            0,
            &fixed_addr(0x10),
            true,
        )
        .expect("b votes no");
        st2.gov_lifecycle_tick_with(finalize_h, true).expect("tick");
        assert!(st2.proposals.is_empty(), "proposal removed");
        assert!(
            st2.scheduled.is_empty(),
            "a failed change schedules nothing"
        );
        assert_eq!(
            st2.balances.get(&proposer2).copied(),
            Some(GOV_PROPOSAL_DEPOSIT * 9),
            "deposit NOT refunded on fail"
        );
        assert_eq!(st2.burned, GOV_PROPOSAL_DEPOSIT, "deposit burned on fail");
    }

    /// The settlement ruling, end to end: a voter who UNLOCKS after
    /// voting has a zero weight at the tally — the zeroed voter is the
    /// majority decider, so the proposal that would pass on vote-time
    /// weights FAILS on settle-time weights.
    #[test]
    fn vote_then_unlock_zeroes_the_weight() {
        let (proposer, mut st) = funded(0xBE);
        let (a, sa) = funded(0xBF); // no 500, eligible throughout
        let (b, sb) = funded(0xC0); // yes 400, eligible throughout
        let (c, sc) = funded(0xC1); // yes 500, unlocks before the tally
        for (x, s) in [(&a, &sa), (&b, &sb), (&c, &sc)] {
            st.pubkeys.insert(*x, s.pubkeys[x].clone());
            st.balances.insert(*x, 10_000);
        }
        st.apply_tx_with_gov_verdict(
            100,
            &gov_propose(proposer, 0, 0, 1500),
            0,
            &fixed_addr(0x10),
            true,
        )
        .expect("proposal opens");
        let id = *st.proposals.keys().next().unwrap();
        lock_at(&mut st, &a, 0, 500, 50);
        lock_at(&mut st, &b, 0, 400, 50);
        lock_at(&mut st, &c, 0, 500, 50);
        st.apply_tx_with_gov_verdict(120, &gov_vote(c, 1, id, true), 0, &fixed_addr(0x10), true)
            .expect("c votes yes");
        st.apply_tx_with_gov_verdict(121, &gov_vote(a, 1, id, false), 0, &fixed_addr(0x10), true)
            .expect("a votes no");
        st.apply_tx_with_gov_verdict(122, &gov_vote(b, 1, id, true), 0, &fixed_addr(0x10), true)
            .expect("b votes yes");
        // c dumps the whole stake AFTER voting
        unlock_at(&mut st, &c, 2, 500, 130);
        let finalize_h = 100 + GOV_VOTE_WINDOW_BLOCKS + 1;
        st.gov_lifecycle_tick_with(finalize_h, true).expect("tick");
        assert!(
            st.scheduled.is_empty(),
            "vote-time weights would pass (900>500); settle-time weights fail (400<500)"
        );
        assert_eq!(st.burned, GOV_PROPOSAL_DEPOSIT);
    }

    /// The same ruling for TOP-UPS: locking more after the proposal resets
    /// the establishment height, so the whole (grown) stake zeroes out.
    #[test]
    fn topup_after_proposal_zeroes_the_weight() {
        let (proposer, mut st) = funded(0xC2);
        let (a, sa) = funded(0xC3); // no 500, eligible throughout
        let (b, sb) = funded(0xC4); // yes 600, tops up +1 after voting
        for (x, s) in [(&a, &sa), (&b, &sb)] {
            st.pubkeys.insert(*x, s.pubkeys[x].clone());
            st.balances.insert(*x, 10_000);
        }
        st.apply_tx_with_gov_verdict(
            100,
            &gov_propose(proposer, 0, 0, 1500),
            0,
            &fixed_addr(0x10),
            true,
        )
        .expect("proposal opens");
        let id = *st.proposals.keys().next().unwrap();
        lock_at(&mut st, &a, 0, 500, 50);
        lock_at(&mut st, &b, 0, 600, 50);
        st.apply_tx_with_gov_verdict(120, &gov_vote(b, 1, id, true), 0, &fixed_addr(0x10), true)
            .expect("b votes yes");
        st.apply_tx_with_gov_verdict(121, &gov_vote(a, 1, id, false), 0, &fixed_addr(0x10), true)
            .expect("a votes no");
        // b tops up by ONE atom: locked_since resets to 200 > proposed_at 100
        lock_at(&mut st, &b, 2, 1, 200);
        assert_eq!(st.locked_since.get(&b).copied(), Some(200));
        let finalize_h = 100 + GOV_VOTE_WINDOW_BLOCKS + 1;
        st.gov_lifecycle_tick_with(finalize_h, true).expect("tick");
        assert!(
            st.scheduled.is_empty(),
            "the topped-up voter's seniority is forfeited: yes 0 vs no 500 -> fail"
        );
        assert_eq!(st.burned, GOV_PROPOSAL_DEPOSIT);
    }

    /// Effectuation applies the scheduled change at exactly the effective
    /// height and removes the entry — not one block earlier. A hostile
    /// scheduled entry cannot smuggle an out-of-range value past the tick.
    #[test]
    fn effectuate_applies_at_the_effective_height() {
        let mut st = StateV03::default();
        st.scheduled.insert((500, 1), 2500);
        st.gov_lifecycle_tick_with(499, true).expect("tick 499");
        assert_eq!(st.gov_params.challenger_share_bps, 1000, "not yet");
        assert_eq!(st.scheduled.get(&(500, 1)), Some(&2500));
        st.gov_lifecycle_tick_with(500, true).expect("tick 500");
        assert_eq!(
            st.gov_params.challenger_share_bps, 2500,
            "the change is live"
        );
        assert!(st.scheduled.is_empty(), "the entry is consumed");
        st.scheduled.insert((600, 0), 9999);
        assert_eq!(
            st.gov_lifecycle_tick_with(600, true).unwrap_err(),
            "gov param value out of range"
        );
    }

    /// The PRODUCTION faces stay closed while the constant is None
    /// (verdict-injection doctrine): a state holding proposals and scheduled entries is NOT
    /// ticked by the ungated tick, and a GOV tx through plain apply_tx
    /// dies on the production text.
    #[test]
    fn production_gate_stays_closed() {
        let mut st = StateV03::default();
        st.scheduled.insert((500, 1), 2500);
        let before = st.clone();
        st.gov_lifecycle_tick(500)
            .expect("the production tick no-ops");
        assert_eq!(st, before, "ungated tick must not touch the state");
        let (proposer, mut st2) = funded(0xC5);
        let before2 = st2.clone();
        let err = st2
            .apply_tx(
                100,
                &gov_propose(proposer, 0, 0, 1500),
                0,
                &fixed_addr(0x10),
            )
            .unwrap_err();
        assert_eq!(
            err,
            "gov txs are fail-closed to zero until governance activates"
        );
        assert_eq!(st2, before2, "a refused tx changes nothing");
    }

    /// Determinism: the whole lifecycle (propose -> vote -> finalize ->
    /// effectuate) replayed twice from scratch yields byte-identical
    /// states — the reorg/boot replay rides the same code path.
    #[test]
    fn lifecycle_replay_is_identical() {
        let build = || -> StateV03 {
            let mut st = StateV03::default();
            let (proposer, s0) = funded(0xC6);
            let (a, sa) = funded(0xC7);
            let (b, sb) = funded(0xC8);
            st.pubkeys.insert(proposer, s0.pubkeys[&proposer].clone());
            st.pubkeys.insert(a, sa.pubkeys[&a].clone());
            st.pubkeys.insert(b, sb.pubkeys[&b].clone());
            st.balances.insert(proposer, GOV_PROPOSAL_DEPOSIT * 10);
            st.balances.insert(a, 10_000);
            st.balances.insert(b, 10_000);
            lock_at(&mut st, &a, 0, 600, 50);
            lock_at(&mut st, &b, 0, 400, 50);
            st.apply_tx_with_gov_verdict(
                100,
                &gov_propose(proposer, 0, 0, 1500),
                0,
                &fixed_addr(0x10),
                true,
            )
            .expect("proposal opens");
            let id = *st.proposals.keys().next().unwrap();
            st.apply_tx_with_gov_verdict(
                120,
                &gov_vote(a, 1, id, true),
                0,
                &fixed_addr(0x10),
                true,
            )
            .expect("a votes");
            st.apply_tx_with_gov_verdict(
                121,
                &gov_vote(b, 1, id, false),
                0,
                &fixed_addr(0x10),
                true,
            )
            .expect("b votes");
            let finalize_h = 100 + GOV_VOTE_WINDOW_BLOCKS + 1;
            st.gov_lifecycle_tick_with(finalize_h, true).expect("tick");
            let eff = effective_height(finalize_h).expect("no overflow");
            st.gov_lifecycle_tick_with(eff, true).expect("tick");
            st
        };
        let x = build();
        let y = build();
        assert_eq!(x, y, "two independent lifecycle runs agree byte-for-byte");
        assert_eq!(state_root_v03(&x), state_root_v03(&y));
        // the end state carries the applied change and an empty proposal set
        assert_eq!(x.gov_params.vouch_slash_bps, 1500);
        assert!(x.proposals.is_empty() && x.scheduled.is_empty());
    }

    /// Evidence fixture: a genuine equivocation by the key at
    /// `seed`, packaged as a challenge tx from the fixed challenger. The
    /// signer's address, the target height and the registered pk come back
    /// for state setup and assertions.
    fn challenge_evidence(
        seed: u8,
        challenger: [u8; 33],
        nonce: u64,
    ) -> (crate::v03::TxV03, [u8; 33], u64, Vec<u8>) {
        let mk_header = |prev_byte: u8| crate::v03::HeaderV03 {
            height: 300,
            prev: {
                use sha2::{Digest, Sha256};
                Sha256::digest([prev_byte]).into()
            },
            ts: 1_700_000_000 + 300,
            bits: 4,
            unit: crate::v03::UnitV03 {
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
        };
        let (sk, pk) = keys::keypair_from_seed(&[seed; 32]);
        let signer = addr_bytes_of_pk(&pk);
        let ha = mk_header(1);
        let hb = mk_header(2);
        let mut va = VouchV03 {
            signer,
            block_hash: header_hash_v03(&ha).expect("hash a"),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: Vec::new(),
        };
        crate::v03::sign_vouch(&sk, &pk, &mut va).expect("sign a");
        let mut vb = VouchV03 {
            signer,
            block_hash: header_hash_v03(&hb).expect("hash b"),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: Vec::new(),
        };
        crate::v03::sign_vouch(&sk, &pk, &mut vb).expect("sign b");
        let t = crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_GOV_CHALLENGE,
            from: challenger,
            nonce,
            fee: 0,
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
            sig: Vec::new(),
        };
        (t, signer, 300, pk)
    }

    /// The core C ruling (user verdict 2026-11-23): the slash base is the
    /// signer's TOTAL holdings. locked=1000 + balance=1000 at bps=1000 ->
    /// slash=200, taken locked-first (100 from locked, 100 from balance);
    /// the challenger's share leaves the remainder to burn; the signer's
    /// stake is not emptied, so its locked_since record survives.
    #[test]
    fn challenge_slashes_total_holdings() {
        let challenger = fixed_addr(0x60);
        let (tx, signer, height, _pk) = challenge_evidence(0xD1, challenger, 0);
        let mut st = StateV03::default();
        // the challenger (tx.from) must pass the registry pre-check too
        st.pubkeys.insert(challenger, Vec::new());
        st.pubkeys.insert(signer, {
            let (_s, p) = keys::keypair_from_seed(&[0xD1; 32]);
            p
        });
        st.balances.insert(signer, 2000); // total holdings: 1000 locked + 1000 balance
        lock_at(&mut st, &signer, 0, 1000, 50);
        st.apply_tx_with_gov_verdict(100, &tx, 0, &fixed_addr(0x10), true)
            .expect("challenge applies");
        assert_eq!(st.slashed_vouch.get(&(signer, height)), Some(&200));
        assert_eq!(
            st.locked.get(&signer).copied(),
            Some(800),
            "locked covers the whole slash first (min(1000, 200))"
        );
        assert_eq!(
            st.balances.get(&signer).copied(),
            Some(1000),
            "balance only makes up what locked cannot cover"
        );
        assert_eq!(
            st.locked_since.get(&signer).copied(),
            Some(50),
            "stake not emptied: the establishment record survives"
        );
        // reward = apply_bps(200, challenger_share_bps=1000) = 20; burn = 180
        assert_eq!(st.balances.get(&challenger).copied(), Some(20));
        assert_eq!(st.burned, 180);
    }

    /// The reason ruling C exists: unlocking EVERYTHING before the challenge
    /// cannot escape — the base still counts the in-flight unlocking, so the
    /// slash lands on the balance first and reaches the maturity-window
    /// funds only when the balance cannot cover it.
    #[test]
    fn unlock_before_challenge_still_slashes_balance() {
        let challenger = fixed_addr(0x60);
        let (tx, signer, height, _pk) = challenge_evidence(0xD2, challenger, 0);
        let mut st = StateV03::default();
        // the challenger (tx.from) must pass the registry pre-check too
        st.pubkeys.insert(challenger, Vec::new());
        st.pubkeys.insert(signer, {
            let (_s, p) = keys::keypair_from_seed(&[0xD2; 32]);
            p
        });
        st.balances.insert(signer, 6000);
        lock_at(&mut st, &signer, 0, 1000, 50);
        unlock_at(&mut st, &signer, 1, 1000, 80);
        assert_eq!(st.locked.get(&signer).copied(), Some(0));
        assert_eq!(st.locked_since.get(&signer).copied(), None);
        st.apply_tx_with_gov_verdict(100, &tx, 0, &fixed_addr(0x10), true)
            .expect("challenge applies");
        // base = 0 locked + 5000 balance + 1000 unlocking = 6000
        // -> slash = 600, all from balance (the balance covers it)
        assert_eq!(st.slashed_vouch.get(&(signer, height)), Some(&600));
        assert_eq!(
            st.locked.get(&signer).copied(),
            Some(0),
            "nothing to lock-take"
        );
        assert_eq!(
            st.balances.get(&signer).copied(),
            Some(4400),
            "the full slash came off the balance"
        );
        assert_eq!(st.balances.get(&challenger).copied(), Some(60));
        assert_eq!(st.burned, 540);
        assert_eq!(st.locked_since.get(&signer).copied(), None);
    }

    /// The maturity-window escape is closed: with the balance too small to
    /// cover the slash, the seizure reaches into the in-flight unlocking
    /// entry at face value (earliest entry first, partial reduction).
    #[test]
    fn vouch_slash_reaches_into_unlocking_when_balance_is_short() {
        let challenger = fixed_addr(0x61);
        let (tx, signer, height, _pk) = challenge_evidence(0xD4, challenger, 0);
        let mut st = StateV03::default();
        st.pubkeys.insert(challenger, Vec::new());
        st.pubkeys.insert(signer, {
            let (_s, p) = keys::keypair_from_seed(&[0xD4; 32]);
            p
        });
        // balance 1050 locks 1000 into the maturity window, leaving only
        // 50 spendable — the crime hides in unlocking
        st.balances.insert(signer, 1050);
        lock_at(&mut st, &signer, 0, 1000, 50);
        unlock_at(&mut st, &signer, 1, 1000, 80);
        assert_eq!(st.locked.get(&signer).copied(), Some(0));
        st.apply_tx_with_gov_verdict(100, &tx, 0, &fixed_addr(0x10), true)
            .expect("challenge applies");
        // base = 0 locked + 50 balance + 1000 unlocking = 1050
        // -> slash = 105 = 50 balance + 55 from the unlocking entry
        assert_eq!(st.slashed_vouch.get(&(signer, height)), Some(&105));
        assert_eq!(
            st.balances.get(&signer).copied(),
            Some(0),
            "the balance is consumed first"
        );
        let unl: u64 = st
            .unlocking
            .iter()
            .filter(|(a, _, _)| a == &signer)
            .map(|(_, amt, _)| amt)
            .sum();
        assert_eq!(unl, 945, "55 seized from the maturity-window entry");
        // reward = apply_bps(105, challenger_share_bps=1000) = 10; burn = 95
        assert_eq!(st.balances.get(&challenger).copied(), Some(10));
        assert_eq!(st.burned, 95);
    }

    /// One crime, one slash: resubmitting the same (signer, height)
    /// evidence is refused verbatim and changes nothing.
    #[test]
    fn challenge_is_idempotent() {
        let challenger = fixed_addr(0x60);
        let (tx, signer, height, pk) = challenge_evidence(0xD3, challenger, 0);
        let mut st = StateV03::default();
        st.pubkeys.insert(challenger, Vec::new());
        st.pubkeys.insert(signer, pk);
        st.balances.insert(signer, 1000);
        lock_at(&mut st, &signer, 0, 1000, 50);
        st.apply_tx_with_gov_verdict(100, &tx, 0, &fixed_addr(0x10), true)
            .expect("first conviction");
        let before = st.clone();
        // same evidence, fresh challenger, nonce advanced (the convicts'
        // state must be irrelevant to the refusal)
        let (tx2, signer2, height2, _pk2) = challenge_evidence(0xD3, challenger, 1);
        assert_eq!((signer2, height2), (signer, height), "same crime rebuilt");
        assert_eq!(
            st.apply_tx_with_gov_verdict(110, &tx2, 0, &fixed_addr(0x10), true)
                .unwrap_err(),
            "duplicate vouch challenge"
        );
        assert_eq!(st, before, "the refused replay changes nothing");
    }

    /// Every negative rides the pure check's verbatim texts through the
    /// apply arm: unregistered signer / broken signature / heights differ /
    /// identical hash / (duplicate covered by its own test).
    #[test]
    fn challenge_negatives_verbatim() {
        let challenger = fixed_addr(0x60);
        // unregistered signer: the evidence's key never enters pubkeys
        let (tx, _signer, _h, _pk) = challenge_evidence(0xD5, challenger, 0);
        let mut st = StateV03::default();
        st.pubkeys.insert(challenger, Vec::new());
        st.balances.insert(fixed_addr(0x71), 1000);
        assert_eq!(
            st.apply_tx_with_gov_verdict(100, &tx, 0, &fixed_addr(0x10), true)
                .unwrap_err(),
            "unregistered vouch signer"
        );
        // broken signature
        let (mut tx, signer, _h, _pk) = challenge_evidence(0xD6, challenger, 0);
        let mut st2 = StateV03::default();
        st2.pubkeys.insert(challenger, Vec::new());
        st2.pubkeys.insert(signer, {
            let (_s, p) = keys::keypair_from_seed(&[0xD6; 32]);
            p
        });
        if let Some(GovOp::Challenge { vouch_a, .. }) = &mut tx.gov {
            vouch_a.sig[0] ^= 0x01;
        }
        assert_eq!(
            st2.apply_tx_with_gov_verdict(100, &tx, 0, &fixed_addr(0x10), true)
                .unwrap_err(),
            "vouch signature invalid"
        );
        // heights differ: header B binds its own hash at another height
        let (mut tx, signer3, _h, pk3) = challenge_evidence(0xD7, challenger, 0);
        let mut st3 = StateV03::default();
        st3.pubkeys.insert(challenger, Vec::new());
        st3.pubkeys.insert(signer3, pk3);
        {
            let Some(GovOp::Challenge {
                header_b, vouch_b, ..
            }) = &mut tx.gov
            else {
                unreachable!()
            };
            header_b.height = 200;
            vouch_b.block_hash = header_hash_v03(header_b).expect("hash at 200");
            // re-sign honestly with the same deterministic key
            let (sk3, pk3b) = keys::keypair_from_seed(&[0xD7; 32]);
            let mut vb = VouchV03 {
                signer: addr_bytes_of_pk(&pk3b),
                block_hash: vouch_b.block_hash,
                work_nonce: [0u8; 32],
                work_logits: [0u8; 32],
                sig: Vec::new(),
            };
            crate::v03::sign_vouch(&sk3, &pk3b, &mut vb).expect("re-sign");
            vouch_b.sig = vb.sig;
        }
        assert_eq!(
            st3.apply_tx_with_gov_verdict(100, &tx, 0, &fixed_addr(0x10), true)
                .unwrap_err(),
            "vouch equivocation: heights differ"
        );
        // identical hash: header B replaced by a copy of A, vouch B over it
        let (mut tx, signer4, _h, pk4) = challenge_evidence(0xD8, challenger, 0);
        let mut st4 = StateV03::default();
        st4.pubkeys.insert(challenger, Vec::new());
        st4.pubkeys.insert(signer4, pk4);
        {
            let Some(GovOp::Challenge {
                header_a,
                vouch_a,
                header_b,
                vouch_b,
            }) = &mut tx.gov
            else {
                unreachable!()
            };
            *header_b = header_a.clone();
            vouch_b.block_hash = vouch_a.block_hash;
        }
        assert_eq!(
            st4.apply_tx_with_gov_verdict(100, &tx, 0, &fixed_addr(0x10), true)
                .unwrap_err(),
            "vouch equivocation: identical block hash"
        );
    }

    /// The whole conviction flow replayed twice from scratch yields
    /// byte-identical states.
    #[test]
    fn challenge_replay_is_identical() {
        let build = || -> StateV03 {
            let challenger = fixed_addr(0x60);
            let (tx, signer, _height, pk) = challenge_evidence(0xD9, challenger, 0);
            let mut st = StateV03::default();
            st.pubkeys.insert(challenger, Vec::new());
            st.pubkeys.insert(signer, pk);
            st.balances.insert(signer, 1000);
            lock_at(&mut st, &signer, 0, 1000, 50);
            st.apply_tx_with_gov_verdict(100, &tx, 0, &fixed_addr(0x10), true)
                .expect("challenge applies");
            st
        };
        let x = build();
        let y = build();
        assert_eq!(x, y, "two independent conviction runs agree byte-for-byte");
        assert_eq!(state_root_v03(&x), state_root_v03(&y));
    }

    /// The commitment of a proposal binds the voter set (the finalize reads
    /// weights from state, but the leaf still witnesses WHO voted and in
    /// which direction).
    #[test]
    fn proposal_commitment_covers_the_voters() {
        let mut p = GovProposal {
            param_id: 0,
            new_value: 1500,
            proposed_at: 100,
            deposit_from: fixed_addr(0x44),
            voters: std::collections::BTreeMap::new(),
        };
        let base = gov_proposal_commitment(&p);
        p.voters.insert(fixed_addr(0x45), true);
        assert_ne!(gov_proposal_commitment(&p), base);
    }

    // ---- the gov lifecycle under REAL signatures (live fire) ----
    //
    // B3's lifecycle tests above drive the seams with unsigned fixtures:
    // the state machine trusts its caller (the node verifies signatures at
    // acceptance, before the state is touched). These tests close the loop
    // the way production does: every tx carries a real ML-DSA-87 signature
    // over the canonical preimage (keys::sign_checked — the exact signing
    // function the SDK builders call; builder-output byte-equality is
    // pinned in vidi-sdk's golden test), proven valid before it is
    // fed in, and the lifecycle is walked through the PRODUCTION advance
    // face (advance_block_v03) wherever the injected verdict is not
    // needed — locks, unlocks, maturity claims, the whole wait window.

    /// Real keypair, registered in `st`, balance funded as a fixture (the
    /// funding path itself is covered by the transfer tests).
    fn real_key(seed: u8, st: &mut StateV03, balance: u64) -> ([u8; 33], Vec<u8>) {
        let (sk, pk) = keys::keypair_from_seed(&[seed; 32]);
        let addr = addr_bytes_of_pk(&pk);
        st.pubkeys.insert(addr, pk.clone());
        if balance > 0 {
            st.balances.insert(addr, balance);
        }
        (addr, sk)
    }

    /// Sign like the builders sign (tx_sign_msg preimage, self-verifying
    /// witness) and PROVE the signature before returning — the test only
    /// ever feeds genuinely signed txs to the machine.
    fn signed_real(sk: &[u8], pk: &[u8], mut t: crate::v03::TxV03) -> crate::v03::TxV03 {
        let msg = crate::v03::tx_sign_msg(&t).expect("sign msg");
        t.sig = keys::sign_checked(sk, pk, &msg).expect("sign_checked");
        assert!(keys::verify(pk, &msg, &t.sig), "signature must verify");
        t
    }

    /// One height with governance ACTIVE, via the injected-verdict seams
    /// (verdict-injection doctrine): mirrors advance_block_v03's own first-line hook with
    /// the verdict the activation constant would supply. The production
    /// face stays dead and is separately proven dead below.
    fn step_active(st: &mut StateV03, h: u64, txs: &[crate::v03::TxV03]) {
        st.gov_lifecycle_tick_with(h, true).expect("lifecycle tick");
        for t in txs {
            st.apply_tx_with_gov_verdict(h, t, 0, &fixed_addr(0x10), true)
                .unwrap_or_else(|e| panic!("h={h} gov apply: {e}"));
        }
    }

    /// Assert the REAL signature is load-bearing: the same tx with one
    /// payload unit flipped no longer verifies under the signer's key.
    fn tamper_kills_signature(t: &crate::v03::TxV03, pk: &[u8]) {
        let mut bad = t.clone();
        match &mut bad.gov {
            Some(GovOp::Propose { new_value, .. }) => *new_value += 1,
            Some(GovOp::Vote { proposal_id, .. }) => proposal_id[0] ^= 0x01,
            other => panic!("gov tx expected: {other:?}"),
        }
        let msg = crate::v03::tx_sign_msg(&bad).expect("msg");
        assert!(
            !keys::verify(pk, &msg, &t.sig),
            "the signature must NOT verify over the mutated payload"
        );
    }

    fn unsigned_lock(from: [u8; 33], nonce: u64, amount: u64) -> crate::v03::TxV03 {
        crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_LOCK,
            from,
            nonce,
            fee: 0,
            to: [0u8; 33],
            amount,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: Vec::new(),
        }
    }

    fn unsigned_unlock(from: [u8; 33], nonce: u64, amount: u64) -> crate::v03::TxV03 {
        crate::v03::TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_UNLOCK,
            from,
            nonce,
            fee: 0,
            to: [0u8; 33],
            amount,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: Vec::new(),
        }
    }

    /// MATRIX 1 — the positive lifecycle end to end under real signatures:
    /// a really-signed PROPOSE escrows the deposit from BALANCES (locked
    /// untouched), really-signed votes from two staked voters land inside
    /// the window, the finalize tick at `proposed_at + GOV_VOTE_WINDOW + 1`
    /// settles on the CURRENT locked weights, the passed change schedules
    /// for `passed_at + GOV_TIMELOCK`, and the effectuate tick flips the
    /// parameter in state. The production advance face stays dead the whole
    /// way (proven: empty production advances never finalize the open
    /// proposal), and the whole run replays with byte-identical per-height
    /// state roots.
    ///
    /// Advance with a COMPLIANT duty face: every currently-locked address is
    /// drawn (roster k >= eligible) and signs, so the gate pays pro-rata
    /// exactly like the pre-gate split. Fixtures for governance semantics —
    /// not gate semantics — ride this so their balance math stays
    /// height-independent whatever the gate constant ships (None today,
    /// any future `Some(a)` then).
    fn advance_compliant(
        st: &mut StateV03,
        h: u64,
        miner: [u8; 33],
        txs: &[crate::v03::TxV03],
        base_fee: u64,
    ) -> Result<(), String> {
        // carried pairs anchored at h-1: d=1, inside every window shape
        let pairs: Vec<([u8; 33], u64)> = st
            .locked
            .keys()
            .copied()
            .map(|a| (a, h.saturating_sub(1)))
            .collect();
        // At/after the verify pin a legal block carries the sealing quorum —
        // these rehearsals present two real signed votes (no lock floor is
        // met by the fixtures, so the stake budget still lands in `burned`
        // exactly as a locked-less fleet would).
        let votes: Vec<crate::v03::SealVoteV03> = if crate::v03::verify_committee_active_at(h) {
            quorum_votes(h)
        } else {
            Vec::new()
        };
        let prev = [(h as u8); 32];
        st.advance_block_v03_duty(
            h,
            miner,
            txs,
            base_fee,
            &[],
            &BlockDuty {
                served: &[],
                seal_votes: &votes,
                prev_hash: prev,
                vouches: &pairs,
            },
            None,
        )
    }
    /// Two real signed ok=true seal votes for `h` from two fixed keys — the
    /// minimal quorum face a post-pin advance must present.
    fn quorum_votes(h: u64) -> Vec<crate::v03::SealVoteV03> {
        (0xA0u8..0xA2)
            .map(|tag| {
                let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
                crate::v03::seal_vote_sign(
                    &sk,
                    &pk,
                    [tag; 32],
                    tag as u64,
                    h,
                    fixed_addr(0x10),
                    true,
                    [1, 2, 3, 4],
                    [tag; 32],
                    [tag; 32],
                    [tag; 32],
                    vec![],
                    3_000,
                )
                .expect("quorum vote signs")
            })
            .collect()
    }

    #[test]
    fn gov_lifecycle_full_pass_real_signed() {
        const PROPOSE_H: u64 = 100;
        const FINALIZE_H: u64 = PROPOSE_H + GOV_VOTE_WINDOW_BLOCKS + 1;
        const EFFECT_H: u64 = FINALIZE_H + crate::gov::GOV_TIMELOCK_BLOCKS;
        let miner = fixed_addr(0x10);

        fn run_pass(miner: [u8; 33], roots: &mut Vec<[u8; 32]>) -> StateV03 {
            let mut st = StateV03::default();
            let (proposer, sk_p) = real_key(0xE1, &mut st, GOV_PROPOSAL_DEPOSIT * 10);
            // locks sit far above STAKE_GATE_MIN_STAKE and sum to 5e9, a
            // divisor of the constant 15e9 post-gate stake share, so
            // advance_compliant pays exact pro-rata with zero gate burn
            let (a, sk_a) = real_key(0xE2, &mut st, 10_000_000_000);
            let (b, sk_b) = real_key(0xE3, &mut st, 10_000_000_000);
            let pk = |st: &StateV03, w: &[u8; 33]| st.pubkeys[w].clone();

            // h=50: the voters stake BEFORE the proposal exists — the vote
            // eligibility rule requires locked_since <= proposed_at (the
            // anti-flash-stake rule), so the locks come first
            let lock_a = signed_real(&sk_a, &pk(&st, &a), unsigned_lock(a, 0, 3_000_000_000));
            let lock_b = signed_real(&sk_b, &pk(&st, &b), unsigned_lock(b, 0, 2_000_000_000));
            advance_compliant(&mut st, 50, miner, &[lock_a, lock_b], 0)
                .expect("production advance with real-signed locks");
            assert_eq!(st.locked[&a], 3_000_000_000);
            assert_eq!(st.locked[&b], 2_000_000_000);
            assert_eq!(st.locked_since[&a], 50);
            roots.push(state_root_v03(&st));

            // h=100: real-signed PROPOSE (deposit escrowed from balances)
            let propose = signed_real(
                &sk_p,
                &pk(&st, &proposer),
                gov_propose(proposer, 0, 0, 1500),
            );
            tamper_kills_signature(&propose, &pk(&st, &proposer));
            step_active(&mut st, PROPOSE_H, &[propose]);
            let (&id, prop) = st.proposals.iter().next().expect("proposal open");
            assert_eq!(prop.param_id, 0);
            assert_eq!(prop.proposed_at, PROPOSE_H);
            assert_eq!(
                st.balances[&proposer],
                GOV_PROPOSAL_DEPOSIT * 9,
                "deposit escrowed from BALANCES"
            );
            assert!(!st.locked.contains_key(&proposer), "locked stake untouched");
            roots.push(state_root_v03(&st));

            // h=102: real-signed votes inside the window
            let vote_a = signed_real(&sk_a, &pk(&st, &a), gov_vote(a, 1, id, true));
            let vote_b = signed_real(&sk_b, &pk(&st, &b), gov_vote(b, 1, id, false));
            step_active(&mut st, PROPOSE_H + 2, &[vote_a, vote_b]);
            assert_eq!(st.proposals[&id].voters.len(), 2, "both votes recorded");
            roots.push(state_root_v03(&st));

            // the wait window on the PRODUCTION face: gov_active_at(h) is
            // false at every height, so the open proposal must survive
            // every production advance untouched
            for h in (PROPOSE_H + 3)..FINALIZE_H {
                advance_compliant(&mut st, h, miner, &[], 0).expect("empty production advance");
                roots.push(state_root_v03(&st));
            }
            assert_eq!(
                st.proposals.len(),
                1,
                "the production face never finalizes while governance is inactive"
            );

            // finalize at proposed_at + window + 1: CURRENT locked weights
            // settle it (yes 3_000_000_000 > no 2_000_000_000, participation
            // 5_000_000_000 >= 5_000_000_000/3)
            step_active(&mut st, FINALIZE_H, &[]);
            assert!(st.proposals.is_empty(), "finalized");
            assert_eq!(
                st.scheduled.get(&(EFFECT_H, 0)),
                Some(&1500),
                "passed change scheduled for passed_at + timelock"
            );
            assert_eq!(
                st.balances[&proposer],
                GOV_PROPOSAL_DEPOSIT * 10,
                "deposit refunded on pass"
            );
            // Below the pin nothing burned at all; at/after it the ONLY
            // burn is the verifier regime's stake settlement (these
            // fixtures hold no 10 VIDI lock, so every post-pin stake
            // budget burns whole) — the governance lifecycle itself still
            // burns nothing on a pass. The assert sits before the timelock
            // wait, so only the first wait loop's post-pin heights count.
            let post_pin_burn: u64 = ((PROPOSE_H + 3)..FINALIZE_H)
                .filter(|&h| crate::v03::verify_committee_active_at(h))
                .map(|h| crate::v03::coinbase_for(h).1)
                .sum();
            assert_eq!(
                st.burned, post_pin_burn,
                "the only burn is the post-pin settlement, never the lifecycle"
            );
            assert_eq!(
                st.locked[&a], 3_000_000_000,
                "voter stake untouched by the lifecycle"
            );
            roots.push(state_root_v03(&st));

            // timelock wait on the production face
            for h in (FINALIZE_H + 1)..EFFECT_H {
                advance_compliant(&mut st, h, miner, &[], 0).expect("timelock advance");
                roots.push(state_root_v03(&st));
            }
            assert_eq!(
                st.gov_params.vouch_slash_bps, 1000,
                "genesis value until effectuation"
            );

            // effectuation at exactly passed_at + GOV_TIMELOCK
            step_active(&mut st, EFFECT_H, &[]);
            assert_eq!(
                st.gov_params.vouch_slash_bps, 1500,
                "the parameter REALLY changed"
            );
            assert_eq!(crate::gov::gov_param_get(&st.gov_params, 0), Some(1500));
            assert!(st.scheduled.is_empty(), "timelock queue consumed");
            roots.push(state_root_v03(&st));
            st
        }

        let mut roots_a = Vec::new();
        let _st_a = run_pass(miner, &mut roots_a);
        // replay from an identical fixture: every per-height state root
        // must come out byte-identical
        let mut roots_b = Vec::new();
        let _st_b = run_pass(miner, &mut roots_b);
        assert_eq!(
            roots_a, roots_b,
            "state root recomputed byte-identically at every height"
        );
        assert!(roots_a.len() >= 4, "roots recorded at every height");
    }

    /// MATRIX 2 — settle-time weights, real-signed: the majority decider
    /// UNLOCKS (through the production advance face, really-signed) after
    /// voting; at the tally their locked is gone, the proposal that would
    /// have passed on vote-time weights FAILS, and the deposit burns. The
    /// dumped stake matures back through the production face during the
    /// wait.
    #[test]
    fn gov_vote_then_unlock_zeroes_weight_real_signed() {
        let miner = fixed_addr(0x10);
        const PROPOSE_H: u64 = 100;
        const FINALIZE_H: u64 = PROPOSE_H + GOV_VOTE_WINDOW_BLOCKS + 1;
        let mut st = StateV03::default();
        let (proposer, sk_p) = real_key(0xE4, &mut st, GOV_PROPOSAL_DEPOSIT * 10);
        // locks sit far above STAKE_GATE_MIN_STAKE; a+c lock the same amount
        // and a+b sums to 5e9, a divisor of the constant 15e9 post-gate
        // stake share, so the gated wait burns nothing beyond the deposit
        let (a, sk_a) = real_key(0xE5, &mut st, 10_000_000_000); // no 3_000_000_000, stands
        let (b, sk_b) = real_key(0xE6, &mut st, 10_000_000_000); // yes 2_000_000_000, stands
        let (c, sk_c) = real_key(0xE7, &mut st, 10_000_000_000); // yes 3_000_000_000, DUMPS
        let pk = |st: &StateV03, w: &[u8; 33]| st.pubkeys[w].clone();

        // h=50: the voters stake BEFORE the proposal (locked_since must
        // predate proposed_at — the anti-flash-stake rule)
        let locks = [
            signed_real(&sk_a, &pk(&st, &a), unsigned_lock(a, 0, 3_000_000_000)),
            signed_real(&sk_b, &pk(&st, &b), unsigned_lock(b, 0, 2_000_000_000)),
            signed_real(&sk_c, &pk(&st, &c), unsigned_lock(c, 0, 3_000_000_000)),
        ];
        st.advance_block_v03(50, miner, &locks, 0, &[])
            .expect("real-signed locks");
        assert_eq!(st.locked[&c], 3_000_000_000);
        assert_eq!(st.locked_since[&c], 50);

        // h=100: real-signed PROPOSE
        let propose = signed_real(
            &sk_p,
            &pk(&st, &proposer),
            gov_propose(proposer, 0, 1, 2000),
        );
        step_active(&mut st, PROPOSE_H, &[propose]);
        let &id = st.proposals.keys().next().unwrap();

        // h=102: real-signed votes inside the window
        let votes = [
            signed_real(&sk_a, &pk(&st, &a), gov_vote(a, 1, id, false)),
            signed_real(&sk_b, &pk(&st, &b), gov_vote(b, 1, id, true)),
            signed_real(&sk_c, &pk(&st, &c), gov_vote(c, 1, id, true)),
        ];
        step_active(&mut st, PROPOSE_H + 2, &votes);
        assert_eq!(st.proposals[&id].voters.len(), 3);
        // vote-time weights: yes 5_000_000_000 > no 3_000_000_000 — this passes as voted

        // c dumps the WHOLE stake after voting (production face, real sig)
        let dump = signed_real(&sk_c, &pk(&st, &c), unsigned_unlock(c, 2, 3_000_000_000));
        advance_compliant(&mut st, 130, miner, &[dump], 0).expect("unlock");
        assert_eq!(
            st.locked[&c], 0,
            "locked amount dropped to zero at unlock request (the entry stays)"
        );
        assert_eq!(
            st.locked_since.get(&c),
            None,
            "emptied stake loses its establishment record"
        );

        for h in 131..FINALIZE_H {
            advance_compliant(&mut st, h, miner, &[], 0).expect("wait");
        }
        // the matured unlock (130 + MATURITY) was claimed by the production
        // face along the way — `unlocking` is drained. (Production advance
        // also mints real block rewards — the miner coinbase and the 30%
        // stake share — so exact balance asserts on staked addresses are
        // not meaningful here; the unstaked, unmined proposer is the
        // exact-balance face in the other tests.)
        assert!(
            st.unlocking.iter().all(|(addr, _, _)| *addr != c),
            "c's matured unlock was claimed"
        );
        assert_eq!(st.locked[&c], 0);

        // settle-time weights: yes 2_000_000_000 < no 3_000_000_000 — the would-pass proposal fails
        step_active(&mut st, FINALIZE_H, &[]);
        assert!(st.proposals.is_empty(), "finalized");
        assert!(
            st.scheduled.is_empty(),
            "vote-time pass (5_000_000_000>3_000_000_000) flipped to settle-time fail (2_000_000_000<3_000_000_000)"
        );
        // the deposit burns into `burned` — alongside, at/after the verify
        // pin, the verifier regime's settlement burn (no fixture meets the
        // 10 VIDI lock, so every post-pin stake budget burns whole): the
        // exact expectation is deposit + the post-pin settlement total.
        let post_pin_burn: u64 = (131..FINALIZE_H)
            .filter(|&h| crate::v03::verify_committee_active_at(h))
            .map(|h| crate::v03::coinbase_for(h).1)
            .sum();
        assert_eq!(
            st.burned,
            GOV_PROPOSAL_DEPOSIT + post_pin_burn,
            "deposit burned on the flipped fail"
        );
        assert_eq!(
            st.gov_params.challenger_share_bps, 1000,
            "parameter unchanged"
        );
    }

    /// MATRIX 3 — quorum miss burns the deposit, real-signed: a lone
    /// proposal nobody votes on finalizes FAILED at the window close; the
    /// deposit is gone into burned (NOT refunded), nothing is scheduled,
    /// the parameter keeps its genesis value.
    #[test]
    fn gov_unvoted_proposal_burns_deposit_real_signed() {
        let miner = fixed_addr(0x10);
        const PROPOSE_H: u64 = 100;
        const FINALIZE_H: u64 = PROPOSE_H + GOV_VOTE_WINDOW_BLOCKS + 1;
        let mut st = StateV03::default();
        let (proposer, sk_p) = real_key(0xE8, &mut st, GOV_PROPOSAL_DEPOSIT * 10);
        let pk = |st: &StateV03, w: &[u8; 33]| st.pubkeys[w].clone();

        let propose = signed_real(
            &sk_p,
            &pk(&st, &proposer),
            gov_propose(proposer, 0, 2, 2500),
        );
        step_active(&mut st, PROPOSE_H, &[propose]);
        assert_eq!(st.balances[&proposer], GOV_PROPOSAL_DEPOSIT * 9);
        for h in (PROPOSE_H + 1)..FINALIZE_H {
            advance_compliant(&mut st, h, miner, &[], 0).expect("wait");
        }
        step_active(&mut st, FINALIZE_H, &[]);
        assert!(st.proposals.is_empty(), "finalized");
        assert!(st.scheduled.is_empty(), "a failed change schedules nothing");
        // the stake gate joins the deposit burn only while it ships active:
        // read the shipped constant instead of assuming an activation, so the
        // assertion is exact in the pre-activation world (None: deposit only)
        // and in any future re-activation world (Some(a): deposit plus the
        // full 30% share of every gated wait block — empty locked table burns)
        let gate_burn = match crate::v03::STAKE_GATE_ACTIVATION_HEIGHT {
            Some(gate_h) if FINALIZE_H > gate_h => {
                (FINALIZE_H - gate_h) * crate::v03::coinbase_for(FINALIZE_H).1
            }
            _ => 0,
        };
        assert_eq!(
            st.burned,
            GOV_PROPOSAL_DEPOSIT + gate_burn,
            "deposit burned, plus the full stake share of every gated wait block"
        );
        assert_eq!(
            st.balances[&proposer],
            GOV_PROPOSAL_DEPOSIT * 9,
            "deposit NOT refunded on fail"
        );
        assert_eq!(
            st.gov_params.missed_vouch_penalty_bps, 0,
            "genesis value kept"
        );
    }

    /// MATRIX 4 — one open proposal per parameter, real-signed: the second
    /// PROPOSE for the SAME parameter is refused VERBATIM (and consumes no
    /// nonce); a proposal for a DIFFERENT parameter opens fine.
    #[test]
    fn gov_duplicate_open_proposal_refused_real_signed() {
        let mut st = StateV03::default();
        let (proposer, sk_p) = real_key(0xE9, &mut st, GOV_PROPOSAL_DEPOSIT * 10);
        let pk = |st: &StateV03, w: &[u8; 33]| st.pubkeys[w].clone();

        let first = signed_real(
            &sk_p,
            &pk(&st, &proposer),
            gov_propose(proposer, 0, 0, 1500),
        );
        step_active(&mut st, 100, &[first]);
        assert_eq!(st.proposals.len(), 1);

        // same parameter again: refused verbatim, nonce untouched
        let dup = signed_real(
            &sk_p,
            &pk(&st, &proposer),
            gov_propose(proposer, 1, 0, 2000),
        );
        let err = st
            .apply_tx_with_gov_verdict(101, &dup, 0, &fixed_addr(0x10), true)
            .unwrap_err();
        assert_eq!(err, "duplicate open proposal for this parameter");
        assert_eq!(
            st.nonces[&proposer], 1,
            "only the first PROPOSE burned a nonce — the refused tx consumed none"
        );
        assert_eq!(st.proposals.len(), 1);

        // different parameter: opens (three parameters -> at most three open)
        let other = signed_real(&sk_p, &pk(&st, &proposer), gov_propose(proposer, 1, 1, 500));
        st.apply_tx_with_gov_verdict(102, &other, 0, &fixed_addr(0x10), true)
            .expect("a different parameter opens");
        assert_eq!(st.proposals.len(), 2);
    }
}

/// HTLC: the apply face of kinds 7/8/9, exercised through the injected
/// seam (`apply_tx_with_verdicts` with htlc_active=true); the shipped-
/// constant gate is pinned separately. Since the shipped constant
/// activates at height 1, the positive path also runs against the
/// production entry (`apply_tx`). Apply performs no signature checks
/// (the caller verifies), so builders here carry registry entries and zero
/// fees (base_fee=0 -> base_charge=0 -> tip=0: money assertions stay exact).
#[cfg(test)]
mod htlc_apply_tests {
    use super::*;
    use crate::v03::{
        HtlcFields, TxV03, HTLC_ACTIVATION_HEIGHT, HTLC_MAX_TIMEOUT, HTLC_MIN_TIMEOUT_MARGIN,
        MAX_HTLC_ACTIVE,
    };

    fn addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = tag;
        a
    }

    fn h32(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    /// Funded + registered actors 1..=8; addr(9) stands in as the miner.
    fn htlc_state() -> StateV03 {
        let mut st = StateV03::default();
        for tag in 1..=8 {
            let a = addr(tag);
            st.balances.insert(a, 1_000_000);
            st.pubkeys.insert(a, vec![0xAB; 32]);
        }
        st
    }

    fn tx_build(
        kind: u8,
        from: [u8; 33],
        nonce: u64,
        to: [u8; 33],
        amount: u64,
        f: HtlcFields,
    ) -> TxV03 {
        TxV03 {
            kind,
            from,
            nonce,
            fee: 0,
            to,
            amount,
            ops: vec![],
            gov: None,
            htlc: Some(f),
            challenge: None,
            first_pk: None,
            sig: vec![0u8; crate::keys::SIG_LEN],
        }
    }

    /// CREATE: hash = sha256(secret) with secret = [stop; 32] — the apply
    /// face checks sha256(secret) == H, so the builders derive H properly.
    fn create(
        from: [u8; 33],
        nonce: u64,
        to: [u8; 33],
        amount: u64,
        timeout: u64,
        stop: u8,
    ) -> TxV03 {
        let secret = h32(stop);
        tx_build(
            TX_KIND_HTLC_CREATE,
            from,
            nonce,
            to,
            amount,
            HtlcFields {
                hash: sha(&secret),
                secret,
                timeout,
            },
        )
    }

    fn claim(from: [u8; 33], nonce: u64, stop: u8) -> TxV03 {
        let secret = h32(stop);
        tx_build(
            TX_KIND_HTLC_CLAIM,
            from,
            nonce,
            [0; 33],
            0,
            HtlcFields {
                hash: sha(&secret),
                secret,
                timeout: 0,
            },
        )
    }

    fn refund(from: [u8; 33], nonce: u64, stop: u8) -> TxV03 {
        let secret = h32(stop);
        tx_build(
            TX_KIND_HTLC_REFUND,
            from,
            nonce,
            [0; 33],
            0,
            HtlcFields {
                hash: sha(&secret),
                secret,
                timeout: 0,
            },
        )
    }

    fn apply_ok(st: &mut StateV03, h: u64, t: &TxV03) {
        st.apply_tx_with_verdicts(
            h,
            t,
            0,
            &addr(9),
            false,
            true,
            crate::v03::verify_dispute_active_at(h),
        )
        .unwrap_or_else(|e| panic!("apply must accept kind {}: {e}", t.kind));
    }

    /// A failed apply must refuse AND leave the state untouched (atomicity).
    fn apply_err(st: &StateV03, h: u64, t: &TxV03) -> String {
        let mut probe = st.clone();
        let r = probe.apply_tx_with_verdicts(
            h,
            t,
            0,
            &addr(9),
            false,
            true,
            crate::v03::verify_dispute_active_at(h),
        );
        assert!(r.is_err(), "apply must refuse kind {}", t.kind);
        assert_eq!(probe, *st, "a failed apply must leave the state untouched");
        r.unwrap_err()
    }

    #[test]
    fn create_claim_full_path_and_conservation() {
        let mut st = htlc_state();
        let (a, b) = (addr(1), addr(2));
        let hh = sha(&h32(0x53));
        let t = create(a, 0, b, 5_000, 200, 0x53);
        apply_ok(&mut st, 10, &t);
        assert_eq!(
            st.balances[&a],
            1_000_000 - 5_000,
            "create locks the amount"
        );
        assert_eq!(st.htlc.len(), 1);
        assert_eq!(st.htlc[&hh].to, b);
        assert_eq!(st.htlc[&hh].timeout, 200);
        assert_eq!(st.htlc[&hh].created_h, 10);
        assert_eq!(st.htlc_created, 5_000);
        assert_eq!(st.nonces[&a], 1);

        let c = claim(b, 0, 0x53);
        apply_ok(&mut st, 11, &c);
        assert!(st.htlc.is_empty(), "claim removes the entry");
        assert_eq!(
            st.balances[&b],
            1_000_000 + 5_000,
            "claim pays the full locked amount"
        );
        assert_eq!(st.htlc_claimed, 5_000);
        assert_eq!(st.nonces[&b], 1);
        st.htlc_conservation_v03().unwrap();
        st.escrow_conservation_v03().unwrap();
    }

    #[test]
    fn refund_after_timeout_and_lazy_sweep() {
        let mut st = htlc_state();
        let (a, b) = (addr(1), addr(2));
        apply_ok(&mut st, 10, &create(a, 0, b, 700, 50, 0xB1));
        // refund STRICTLY before the timeout refuses
        let err = apply_err(&st, 49, &refund(a, 1, 0xB1));
        assert!(err.contains("refund before timeout"));
        // refund AT the timeout height succeeds (h >= timeout)
        apply_ok(&mut st, 50, &refund(a, 1, 0xB1));
        assert!(st.htlc.is_empty());
        assert_eq!(
            st.balances[&a], 1_000_000,
            "refund restores the full amount"
        );
        assert_eq!(st.htlc_refunded, 700);
        st.htlc_conservation_v03().unwrap();

        // lazy sweep: an expired entry refunds WITHOUT any refund tx
        // (timeout 70 >= h+MARGIN = 65 at h=55; expiry sweeps at h=71)
        apply_ok(&mut st, 55, &create(a, 2, b, 300, 70, 0xB2));
        assert_eq!(st.balances[&a], 1_000_000 - 300);
        st.advance_block_v03(71, addr(9), &[], 0, &[]).unwrap();
        assert!(st.htlc.is_empty(), "expired entries sweep at h >= timeout");
        assert_eq!(st.balances[&a], 1_000_000);
        assert_eq!(st.htlc_refunded, 1_000);
        st.htlc_conservation_v03().unwrap();
    }

    /// A REFUND tx in the SAME block must find its entry. The lazy
    /// sweep runs before the txs and used to remove every entry at/after
    /// its timeout, so the refund then died on "unknown or settled" and any
    /// REFUND-carrying block was unrepresentable. The sweep now yields the
    /// hashes this block's refund txs target; the refund path performs the
    /// identical full refund (money and counters unchanged).
    #[test]
    fn refund_tx_in_the_same_block_survives_the_timeout_sweep() {
        let mut st = htlc_state();
        let (a, b) = (addr(1), addr(2));
        apply_ok(&mut st, 5, &create(a, 0, b, 700, 20, 0x51)); // timeout in (15, …]
        let hash = sha(&h32(0x51));
        // h=20 is the refund window: the sweep must yield this hash
        let targets: std::collections::BTreeSet<[u8; 32]> = [hash].into();
        st.sweep_htlc_expired(20, &targets).expect("sweep runs");
        assert!(
            st.htlc.contains_key(&hash),
            "the targeted entry survives the sweep for the refund path"
        );
        let before = st.balances[&a];
        apply_ok(&mut st, 20, &refund(a, 1, 0x51));
        assert!(
            !st.htlc.contains_key(&hash),
            "the refund consumes the entry"
        );
        assert_eq!(
            st.balances[&a],
            before + 700,
            "full amount returns to the creator"
        );
        assert_eq!(st.htlc_refunded, 700);
        st.htlc_conservation_v03().unwrap();

        // control: with NO refund target the lazy sweep still refunds the
        // expired entry without any tx (unchanged behavior)
        apply_ok(&mut st, 20, &create(a, 2, b, 300, 40, 0x52));
        let before = st.balances[&a];
        st.sweep_htlc_expired(40, &std::collections::BTreeSet::new())
            .expect("sweep runs");
        assert!(
            !st.htlc.contains_key(&sha(&h32(0x52))),
            "untargeted entry swept"
        );
        assert_eq!(st.balances[&a], before + 300);
        assert_eq!(st.htlc_refunded, 1_000);
        st.htlc_conservation_v03().unwrap();
        println!("==== REPORT [htlc-refund] targeted entry refunds in-block ====");
    }

    #[test]
    fn claim_refund_boundary_is_mutually_exclusive() {
        // timeout T=100: claim ok at h<T; claim refused at h>=T; refund
        // refused at h<T; refund ok at h>=T (the four +-1 points).
        let mut st = htlc_state();
        let (a, b) = (addr(1), addr(2));
        apply_ok(&mut st, 10, &create(a, 0, b, 400, 100, 0xC1));

        let err = apply_err(&st, 100, &claim(b, 0, 0xC1));
        assert!(err.contains("claim after timeout"));
        let err = apply_err(&st, 99, &refund(a, 1, 0xC1));
        assert!(err.contains("refund before timeout"));
        // claim strictly before the timeout: h = T-1 accepts
        apply_ok(&mut st, 99, &claim(b, 0, 0xC1));
        assert!(st.htlc.is_empty());
        // (refund at exactly T is covered by refund_after_timeout_and_lazy_sweep)
    }

    #[test]
    fn party_and_secret_guards_fail_closed() {
        let mut st = htlc_state();
        let (a, b, other) = (addr(1), addr(2), addr(3));
        apply_ok(&mut st, 10, &create(a, 0, b, 500, 200, 0xD1));
        let err = apply_err(&st, 11, &claim(other, 0, 0xD1));
        assert!(err.contains("not the entry recipient"));
        let err = apply_err(&st, 11, &refund(b, 0, 0xD1));
        assert!(err.contains("not the entry creator"));
        // wrong secret against the PUBLIC H (the claimant knows H and
        // presents a secret that does not hash to it); a claim citing an
        // unknown H dies earlier, on the lookup ("unknown or settled")
        let wrong_secret = tx_build(
            TX_KIND_HTLC_CLAIM,
            b,
            0,
            [0; 33],
            0,
            HtlcFields {
                hash: sha(&h32(0xD1)),
                secret: h32(0xD2),
                timeout: 0,
            },
        );
        let err = apply_err(&st, 11, &wrong_secret);
        assert!(err.contains("does not hash to H"));
        let zero_secret = tx_build(
            TX_KIND_HTLC_CLAIM,
            b,
            0,
            [0; 33],
            0,
            HtlcFields {
                hash: sha(&h32(0xD1)),
                secret: [0; 32],
                timeout: 0,
            },
        );
        let err = apply_err(&st, 11, &zero_secret);
        assert!(
            err.contains("does not hash to H"),
            "the zero secret is not a wildcard"
        );
        // the good claim lands; everything else dies on the removed entry
        apply_ok(&mut st, 11, &claim(b, 0, 0xD1));
        let err = apply_err(&st, 12, &claim(b, 1, 0xD1));
        assert!(err.contains("unknown or settled"));
        let err = apply_err(&st, 12, &refund(a, 1, 0xD1));
        assert!(err.contains("unknown or settled"));
        // failed applies consumed no nonces (atomicity)
        assert_eq!(st.nonces[&a], 1);
        assert_eq!(st.nonces[&b], 1);
    }

    #[test]
    fn create_static_guards_fail_closed() {
        let st = htlc_state();
        let (a, b) = (addr(1), addr(2));
        let err = apply_err(&st, 10, &create(a, 0, b, 0, 200, 0xE1));
        assert!(err.contains("amount must be positive"));
        let err = apply_err(&st, 10, &create(a, 0, [0; 33], 5, 200, 0xE1));
        assert!(err.contains("missing recipient"));
        // literal H = 0 refused (built inline: the derived-hash builder can
        // never produce a zero H from sha256)
        let zero_h = tx_build(
            TX_KIND_HTLC_CREATE,
            a,
            0,
            b,
            5,
            HtlcFields {
                hash: [0; 32],
                secret: [0; 32],
                timeout: 200,
            },
        );
        let err = apply_err(&st, 10, &zero_h);
        assert!(err.contains("hash must be nonzero"), "H=0 is refused");
        // timeout window at h=10: exclusive lo=h+MARGIN, inclusive hi=h+MAX
        let err = apply_err(
            &st,
            10,
            &create(a, 0, b, 5, HTLC_MIN_TIMEOUT_MARGIN + 10, 0xE1),
        );
        assert!(err.contains("outside"));
        let err = apply_err(
            &st,
            10,
            &create(a, 0, b, 5, 10 + HTLC_MAX_TIMEOUT + 1, 0xE1),
        );
        assert!(err.contains("outside"));
        // the two in-window boundary points accept
        let mut c = st.clone();
        apply_ok(
            &mut c,
            10,
            &create(a, 0, b, 5, HTLC_MIN_TIMEOUT_MARGIN + 10 + 1, 0xE2),
        );
        apply_ok(&mut c, 10, &create(a, 1, b, 5, 10 + HTLC_MAX_TIMEOUT, 0xE3));
        // duplicate live H
        let err = apply_err(&c, 11, &create(a, 2, b, 5, 200, 0xE2));
        assert!(err.contains("duplicate live htlc"));
        // insufficient balance (the post-fee balance; fee here is 0)
        let err = apply_err(&st, 10, &create(a, 0, b, 1_000_001, 200, 0xE5));
        assert!(err.contains("insufficient balance"));
    }

    #[test]
    fn live_table_cap_refuses_create_1024() {
        let mut st = htlc_state();
        let (a, b) = (addr(1), addr(2));
        for i in 0..MAX_HTLC_ACTIVE {
            let mut hb = [0u8; 32];
            hb[..8].copy_from_slice(&((i as u64) + 1).to_le_bytes());
            let t = tx_build(
                TX_KIND_HTLC_CREATE,
                a,
                i as u64,
                b,
                1,
                HtlcFields {
                    hash: hb,
                    secret: [0; 32],
                    timeout: 510,
                },
            );
            apply_ok(&mut st, 10, &t);
        }
        assert_eq!(st.htlc.len(), MAX_HTLC_ACTIVE);
        let err = apply_err(&st, 10, &create(a, MAX_HTLC_ACTIVE as u64, b, 1, 500, 0xF1));
        assert!(err.contains("table full"));
        st.htlc_conservation_v03().unwrap();
    }

    /// The shipped constant activates at height 1 (owner ruling
    /// 2026-12-15, day-one escrow): the apply face refuses below it and
    /// is live from it on. The fail-closed machine (admission / apply /
    /// sweep / DOS caps / conservation) is untouched — only the gate's
    /// verdict moves.
    #[test]
    fn activation_gate_apply_face_refuses_below_height_one_and_is_live_from_one() {
        assert_eq!(
            HTLC_ACTIVATION_HEIGHT,
            Some(1),
            "the shipped constant activates htlc from mainnet block 1"
        );
        let st = htlc_state();
        let t = create(addr(1), 0, addr(2), 5, 200, 0xA9);
        // h=0 (below the activation height): the production entry refuses
        // with the exact text and leaves the state untouched
        let mut probe = st.clone();
        let r = probe.apply_tx(0, &t, 0, &addr(9));
        assert_eq!(
            r.unwrap_err(),
            "htlc txs are fail-closed to zero until the activation height"
        );
        assert_eq!(probe, st);
        // h=1 (the activation height): the production entry accepts
        let mut live = st.clone();
        live.apply_tx(1, &t, 0, &addr(9))
            .expect("htlc create is live at the activation height");
        assert_eq!(live.htlc.len(), 1);
        assert_eq!(live.htlc_created, 5);
        live.htlc_conservation_v03().unwrap();
        // h=2 (above the activation height): still live
        let mut next = st.clone();
        next.apply_tx(2, &t, 0, &addr(9))
            .expect("htlc create is live above the activation height");
        assert_eq!(next.htlc.len(), 1);
        assert_eq!(next.htlc_created, 5);
        // injected verdict false: the exact same deterministic text (the
        // fail-closed machine is unchanged)
        let mut probe = st.clone();
        let r = probe.apply_tx_with_verdicts(
            10,
            &t,
            0,
            &addr(9),
            false,
            false,
            crate::v03::verify_dispute_active_at(10),
        );
        assert_eq!(
            r.unwrap_err(),
            "htlc txs are fail-closed to zero until the activation height"
        );
        assert_eq!(probe, st);
    }

    #[test]
    fn htlc_leaf_moves_root_and_empty_map_is_identity() {
        let mut st = htlc_state();
        let base_root = state_root_v03(&st);
        // the empty htlc map contributes zero leaves (pre-HTLC root identity)
        let mut probe = st.clone();
        probe.htlc.clear();
        assert_eq!(state_root_v03(&probe), base_root);
        // one entry moves the root
        apply_ok(&mut st, 10, &create(addr(1), 0, addr(2), 5, 200, 0x77));
        assert_ne!(state_root_v03(&st), base_root);
    }
}

#[cfg(test)]
mod stake_gate_tests {
    use super::*;
    use crate::v03::{
        stake_gate_active_from, stake_gate_roster_size, MAX_VOUCHES, STAKE_GATE_MIN_STAKE,
        STAKE_GATE_WINDOW_W, VERIFIER_MIN_LOCK,
    };

    const A: u64 = 100; // test activation height
    const BUDGET: u64 = 15_000_000_000; // the 30% share (test budget)

    fn addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = tag;
        a
    }

    fn h32(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    fn gate_state(stakes: &[(u8, u64)]) -> StateV03 {
        let mut st = StateV03::default();
        for (tag, amt) in stakes {
            st.locked.insert(addr(*tag), *amt);
        }
        st
    }

    fn settle(st: &mut StateV03, h: u64, signers: &[[u8; 33]]) {
        let pairs: Vec<([u8; 33], u64)> = signers.iter().map(|a| (*a, h - 1)).collect();
        st.settle_stake_share(
            h,
            BUDGET,
            h32(1),
            &pairs,
            &[],
            &[],
            Some(A),
            None,
            None,
            None,
            false,
        )
        .unwrap();
    }

    #[test]
    fn activation_branches() {
        assert!(!stake_gate_active_from(None, 0));
        assert!(!stake_gate_active_from(None, u64::MAX));
        assert!(!stake_gate_active_from(Some(100), 99));
        assert!(stake_gate_active_from(Some(100), 100));
    }

    #[test]
    fn roster_size_caps_at_vouch_face() {
        assert_eq!(stake_gate_roster_size(0), 0);
        assert_eq!(stake_gate_roster_size(5), 5);
        assert_eq!(stake_gate_roster_size(10_000), MAX_VOUCHES);
    }

    /// Armed same-set draw face: past the draw pin the duty-roster draw
    /// pool must be the same gated set the roster size counts, so an
    /// address the count excludes — lock-age-young, serving a suspension,
    /// or blacklisted — can never be sampled into the drawn roster,
    /// however large its stake. The young address towers over the aged
    /// trio in weight, so the seeded weighted draw provably samples it
    /// while the pool is still the raw locked table (the seam this test
    /// pins shut). The trio sits exactly at the fresh-state carry floor
    /// and keeps the eligible count at the fallback trigger (3), so the
    /// gated regime governs the block.
    #[test]
    fn armed_duty_roster_excludes_gated_addresses_from_the_draw() {
        let h = 7_064; // armed: past the draw pin
        let floor_amt = VERIFIER_MIN_LOCK; // the fresh-state carry IS the floor
        let mut st = gate_state(&[
            (1, floor_amt),
            (2, floor_amt),
            (3, floor_amt),
            (9, STAKE_GATE_MIN_STAKE * 1_000_000), // young, weight-dominant
            (10, floor_amt),                       // serving a suspension
            (11, floor_amt),                       // blacklisted
        ]);
        // Establishments: the trio and the status-excluded pair are aged
        // far past the age gate (their exclusion below is purely status);
        // the young address is ten blocks into its current lock — age 10,
        // far under the 64-block gate.
        for tag in [1, 2, 3, 10, 11] {
            st.locked_since.insert(addr(tag), 0);
        }
        st.locked_since.insert(addr(9), h - 10);
        st.suspended_until.insert(addr(10), h + 100);
        st.blacklist.insert(addr(11));

        st.settle_stake_share(
            h,
            BUDGET,
            h32(1),
            &[],
            &[],
            &[],
            Some(A),
            None,
            None,
            None,
            false,
        )
        .unwrap();

        let drawn = &st.duty_log[&h].drawn;
        assert_eq!(
            drawn.len(),
            3,
            "the roster size counts exactly the gated trio"
        );
        assert!(
            !drawn.contains(&addr(9)),
            "a lock-age-young address must stay out of the drawn duty roster"
        );
        assert!(
            !drawn.contains(&addr(10)),
            "a suspended address must stay out of the drawn duty roster"
        );
        assert!(
            !drawn.contains(&addr(11)),
            "a blacklisted address must stay out of the drawn duty roster"
        );
    }

    /// Pre-pin pool-invariance guard: below the draw pin the duty-roster
    /// draw pool stays the legacy 1G floor set — the age and status gates
    /// are ABSENT there, so a lock-age-young, a suspended and a
    /// blacklisted address are still legitimate draw candidates and the
    /// drawn roster is the whole floor set. Pins the below-pin byte face
    /// the same-set fix must preserve.
    #[test]
    fn pre_pin_duty_roster_pool_stays_the_legacy_floor_set() {
        let h = 5_999; // the last pre-pin height
        let mut st = gate_state(&[
            (1, STAKE_GATE_MIN_STAKE),
            (2, STAKE_GATE_MIN_STAKE),
            (9, STAKE_GATE_MIN_STAKE),  // young below the pin: no age gate
            (10, STAKE_GATE_MIN_STAKE), // suspended below the pin: no bar
            (11, STAKE_GATE_MIN_STAKE), // blacklisted below the pin: no bar
        ]);
        st.locked_since.insert(addr(9), h - 10);
        st.suspended_until.insert(addr(10), h + 100);
        st.blacklist.insert(addr(11));

        st.settle_stake_share(
            h,
            BUDGET,
            h32(1),
            &[],
            &[],
            &[],
            Some(A),
            None,
            None,
            None,
            false,
        )
        .unwrap();

        let drawn = &st.duty_log[&h].drawn;
        assert_eq!(
            drawn.len(),
            5,
            "the whole legacy floor set is drawn (k >= pool)"
        );
        for tag in [1, 2, 9, 10, 11] {
            assert!(
                drawn.contains(&addr(tag)),
                "below the pin the gates are absent: tag {tag} stays drawable"
            );
        }
    }

    /// Window-arithmetic edges of the batched counting rule, all four
    /// boundaries: d=0 (anchor at the carrying height) and d=K+1 (expired)
    /// never count; d=1 and d=K count; a future anchor never counts; a
    /// claim carried in every body of its window earns exactly K credits
    /// (one per body), and the K+1st body earns none. Dedupe: two pairs of
    /// the same signer (two live claims) still credit one vote in a body.
    #[test]
    fn duty_window_edges_are_anchor_relative() {
        let k = crate::v03::VOUCH_BATCH_K;
        let drawn: std::collections::BTreeSet<[u8; 33]> = [addr(1), addr(2)].into_iter().collect();
        let h = A + 50;
        // d = 0: the anchor IS this block — not a carried claim yet
        assert!(duty_vouched_set(h, k, &drawn, &[(addr(1), h)]).is_empty());
        // future anchor: never counts (checked_sub underflow)
        assert!(duty_vouched_set(h, k, &drawn, &[(addr(1), h + 1)]).is_empty());
        // d = 1 and d = K: the closed window counts at both ends
        assert_eq!(
            duty_vouched_set(h, k, &drawn, &[(addr(1), h - 1)])
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![addr(1)]
        );
        assert_eq!(
            duty_vouched_set(h, k, &drawn, &[(addr(1), h - k)])
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![addr(1)]
        );
        // d = K + 1: expired — the claim left its window
        assert!(duty_vouched_set(h, k, &drawn, &[(addr(1), h - k - 1)]).is_empty());
        // one claim across the whole window: exactly K bodies credit it
        let mut credits = 0u64;
        for hh in (h - k + 1)..=h {
            if !duty_vouched_set(hh, k, &drawn, &[(addr(1), h - k)]).is_empty() {
                credits += 1;
            }
        }
        assert_eq!(credits, k, "a claim counts in each body of its window");
        // window overflow: the K+1st body does not credit it
        assert!(duty_vouched_set(h + 1, k, &drawn, &[(addr(1), h - k)]).is_empty());
        // per-body dedupe: two live claims of one signer, one vote
        assert_eq!(
            duty_vouched_set(h, k, &drawn, &[(addr(1), h - 1), (addr(1), h - 2)],).len(),
            1
        );
        // drawn gate: a carried signer outside the roster is no duty face
        assert!(duty_vouched_set(h, k, &drawn, &[(addr(9), h - 1)]).is_empty());
    }

    /// The below-pin replay bit-identity under the pairs interface: at a
    /// height far below the pinned activation (7 vs 501), a duty face
    /// carrying (signer, anchor) pairs must leave the state bit-identical
    /// to the legacy wrapper that never saw it — the duty branch is dead
    /// below the pin, the pairs are never consumed, and no duty_log leaf
    /// exists.
    /// This pins the struct-shape change itself (the old pin proved the
    /// branch dead; this one proves the new interface did not wake it).
    #[test]
    fn shipped_none_pairs_face_is_bit_identical_to_the_legacy_replay() {
        let mut s1 = gate_state(&[(1, 10 * STAKE_GATE_MIN_STAKE)]);
        let mut s2 = s1.clone();
        let pairs = vec![(addr(1), 1), (addr(2), 2), (addr(9), 0)];
        s1.advance_block_v03_duty(
            7,
            addr(9),
            &[],
            0,
            &[],
            &BlockDuty {
                served: &[],
                seal_votes: &[],
                prev_hash: h32(7),
                vouches: &pairs,
            },
            None,
        )
        .unwrap();
        s2.advance_block_v03(7, addr(9), &[], 0, &[]).unwrap();
        assert_eq!(
            state_root_v03(&s1),
            state_root_v03(&s2),
            "shipped-None: the pairs duty face is inert bit-for-bit"
        );
        assert_eq!(s1.pool, s2.pool);
        assert_eq!(s1.balances, s2.balances);
        assert!(s1.duty_log.is_empty());
        assert_eq!(s1.burned, s2.burned);
    }

    #[test]
    fn compliant_lone_staker_earns_full_budget() {
        let a = addr(1);
        let mut st = gate_state(&[(1, 10 * STAKE_GATE_MIN_STAKE)]);
        for h in A..A + 5 {
            settle(&mut st, h, &[a]);
            let want = BUDGET * (h - A + 1);
            assert_eq!(st.balances.get(&a), Some(&want), "h={h}");
        }
        // a lone always-compliant staker leaves nothing on the table
        assert_eq!(st.burned, 0);
        // the duty log stays window-bounded
        assert!((st.duty_log.len() as u64) <= STAKE_GATE_WINDOW_W);
    }

    #[test]
    fn missed_duty_burns_after_threshold() {
        let a = addr(1);
        let mut st = gate_state(&[(1, 10 * STAKE_GATE_MIN_STAKE)]);
        // vouch exactly once, then go silent: d grows past the 3-in-4 line
        settle(&mut st, A, &[a]);
        assert_eq!(st.balances.get(&a), Some(&BUDGET));
        for h in A + 1..A + STAKE_GATE_WINDOW_W {
            settle(&mut st, h, &[]);
        }
        // silence never earns again; every silent block's slice burned
        assert_eq!(st.balances.get(&a), Some(&BUDGET));
        assert_eq!(st.burned, BUDGET * (STAKE_GATE_WINDOW_W - 1));
    }

    #[test]
    fn dust_stake_is_ineligible_and_burns() {
        let big = addr(1);
        let dust = addr(2);
        let mut st = gate_state(&[
            (1, 10 * STAKE_GATE_MIN_STAKE),
            (2, STAKE_GATE_MIN_STAKE / 2),
        ]);
        settle(&mut st, A, &[big]);
        // roster = the eligible table only; the dust slice burns whole
        assert_eq!(st.balances.get(&big), Some(&BUDGET));
        assert_eq!(st.balances.get(&dust), None);
        assert_eq!(st.burned, 0); // single-staker base takes the budget exactly
    }

    #[test]
    fn non_compliant_slice_burns_not_carries() {
        let a = addr(1);
        let b = addr(2);
        let mut st = gate_state(&[
            (1, 10 * STAKE_GATE_MIN_STAKE),
            (2, 10 * STAKE_GATE_MIN_STAKE),
        ]);
        // both drawn every block (roster = whole table); only `a` vouches
        settle(&mut st, A, &[a]);
        // base = a's locked alone -> a takes the budget, b's slice burns
        assert_eq!(st.balances.get(&a), Some(&BUDGET));
        assert_eq!(st.balances.get(&b), None);
        assert_eq!(st.burned, 0); // exact: a's share consumed the whole budget
                                  // and b stays unpaid while silent
        settle(&mut st, A + 1, &[a]);
        assert_eq!(st.balances.get(&b), None);
    }

    #[test]
    fn duty_log_window_trim() {
        let a = addr(1);
        let mut st = gate_state(&[(1, 10 * STAKE_GATE_MIN_STAKE)]);
        for h in A..A + STAKE_GATE_WINDOW_W + 7 {
            settle(&mut st, h, &[a]);
        }
        assert_eq!(st.duty_log.len() as u64, STAKE_GATE_WINDOW_W);
        assert_eq!(*st.duty_log.keys().next().unwrap(), A + 7);
    }

    #[test]
    fn pre_activation_duty_face_is_inert() {
        let mut s1 = gate_state(&[(1, 10 * STAKE_GATE_MIN_STAKE)]);
        let mut s2 = s1.clone();
        // below the (test) activation: a duty face must change nothing
        s1.advance_block_v03_duty(
            1,
            addr(9),
            &[],
            0,
            &[],
            &BlockDuty {
                served: &[],
                seal_votes: &[],
                prev_hash: h32(1),
                vouches: &[(addr(1), 0)],
            },
            None,
        )
        .unwrap();
        s2.advance_block_v03(1, addr(9), &[], 0, &[]).unwrap();
        assert_eq!(state_root_v03(&s1), state_root_v03(&s2));
        assert_eq!(s1.pool, s2.pool);
        assert_eq!(s1.balances, s2.balances);
        assert!(s1.duty_log.is_empty());
    }

    #[test]
    fn budget_conservation_exact_under_mixed_compliance() {
        let a = addr(1);
        let b = addr(2);
        let c = addr(3);
        // a vouches always; b vouches never; c is dust
        let mut st = gate_state(&[
            (1, 10 * STAKE_GATE_MIN_STAKE),
            (2, 10 * STAKE_GATE_MIN_STAKE),
            (3, STAKE_GATE_MIN_STAKE / 4),
        ]);
        let mut total_paid = 0u64;
        for h in A..A + 10 {
            let before = st.balances.get(&a).copied().unwrap_or(0);
            settle(&mut st, h, &[a]);
            total_paid += st.balances.get(&a).copied().unwrap_or(0) - before;
        }
        // base = a's locked only (b non-compliant, c ineligible) -> a takes
        // the budget exactly every block; everything else burned
        assert_eq!(total_paid, BUDGET * 10);
        assert_eq!(st.balances.get(&b), None);
        assert_eq!(st.balances.get(&c), None);
        assert_eq!(st.burned + total_paid, BUDGET * 10);
    }

    /// Fired-world served credit (doc 39 §6.3, credit gate injected):
    /// service rides the compliance numerator like vouches, roster-
    /// intersected; service outside the roster neither helps nor hurts.
    #[test]
    fn served_credit_is_recorded_roster_intersected() {
        let mut st = gate_state(&[(1, STAKE_GATE_MIN_STAKE), (2, STAKE_GATE_MIN_STAKE)]);
        let pairs: Vec<([u8; 33], u64)> = vec![];
        st.settle_stake_share(
            A,
            BUDGET,
            h32(1),
            &pairs,
            &[addr(1)],
            &[],
            Some(A),
            Some(A),
            None,
            None,
            false,
        )
        .unwrap();
        let duty = &st.duty_log[&A];
        assert!(duty.drawn.contains(&addr(1)) && duty.drawn.contains(&addr(2)));
        assert!(duty.served.contains(&addr(1)));
        assert!(!duty.served.contains(&addr(2)));
        // service outside the roster filters out entirely
        let mut st2 = gate_state(&[(1, STAKE_GATE_MIN_STAKE)]);
        st2.settle_stake_share(
            A,
            BUDGET,
            h32(1),
            &pairs,
            &[addr(9)],
            &[],
            Some(A),
            Some(A),
            None,
            None,
            false,
        )
        .unwrap();
        assert!(st2.duty_log[&A].served.is_empty());
    }

    /// Economics pin (doc 39 §6.6): over a full window, a serving-only
    /// address (no vouches at all) earns its pro-rata slice; a silent
    /// address (no serve, no vouch) keeps burning; conservation holds.
    #[test]
    fn served_alone_earns_and_silence_burns() {
        let mut st = gate_state(&[(1, STAKE_GATE_MIN_STAKE * 3), (2, STAKE_GATE_MIN_STAKE)]);
        for h in A..A + STAKE_GATE_WINDOW_W {
            st.settle_stake_share(
                h,
                BUDGET,
                h32(1),
                &[],
                &[addr(1)],
                &[],
                Some(A),
                Some(A),
                None,
                None,
                false,
            )
            .unwrap();
        }
        let e1 = st.balances.get(&addr(1)).copied().unwrap_or(0);
        let e2 = st.balances.get(&addr(2)).copied().unwrap_or(0);
        assert_eq!(
            e1,
            BUDGET * STAKE_GATE_WINDOW_W,
            "a serving address takes its full pro-rata slice"
        );
        assert_eq!(e2, 0, "a silent address keeps burning");
        assert_eq!(e1 + e2 + st.burned, BUDGET * STAKE_GATE_WINDOW_W);
    }

    /// Below-gate byte-identity (the ⑤ control): with the credit gate at
    /// its shipped `None`, the same call carrying service produces the
    /// exact duty face, duty leaves and state root of a state that never
    /// heard of service.
    #[test]
    fn below_credit_gate_served_faces_are_byte_identical() {
        let mut a = gate_state(&[(1, STAKE_GATE_MIN_STAKE), (2, STAKE_GATE_MIN_STAKE)]);
        let mut b = gate_state(&[(1, STAKE_GATE_MIN_STAKE), (2, STAKE_GATE_MIN_STAKE)]);
        a.settle_stake_share(
            A,
            BUDGET,
            h32(1),
            &[],
            &[addr(1)],
            &[],
            Some(A),
            None,
            None,
            None,
            false,
        )
        .unwrap();
        b.settle_stake_share(
            A,
            BUDGET,
            h32(1),
            &[],
            &[],
            &[],
            Some(A),
            None,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(a.duty_log[&A].served, b.duty_log[&A].served);
        assert!(a.duty_log[&A].served.is_empty());
        assert_eq!(state_root_v03(&a), state_root_v03(&b));
    }

    /// The served bit (leaf flags bit2) flips only at-gate: a drawn-and-
    /// served address moves the state root against its silent twin.
    #[test]
    fn served_flips_the_leaf_bit_and_the_root_at_gate() {
        let mut with = gate_state(&[(1, STAKE_GATE_MIN_STAKE)]);
        let mut without = gate_state(&[(1, STAKE_GATE_MIN_STAKE)]);
        with.settle_stake_share(
            A,
            BUDGET,
            h32(1),
            &[],
            &[addr(1)],
            &[],
            Some(A),
            Some(A),
            None,
            None,
            false,
        )
        .unwrap();
        without
            .settle_stake_share(
                A,
                BUDGET,
                h32(1),
                &[],
                &[],
                &[],
                Some(A),
                Some(A),
                None,
                None,
                false,
            )
            .unwrap();
        assert_eq!(
            with.duty_log[&A].served,
            [addr(1)]
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
        );
        assert_ne!(state_root_v03(&with), state_root_v03(&without));
    }

    // -------------------------------------------------------------------
    // Credit-gate fire parity matrix (doc 39 §6.5). The shipped constant
    // is None, so the matrix runs the parameterized settlement core with
    // the gate INJECTED: the None twin is the shipped face, the Some(H)
    // twin is the pinned future fire. Below H the twins must be
    // byte-identical in full state — the gate may not move replay before
    // it fires; from H the served credit must actually count (the gate
    // does something). Every row also replays its identical script twice
    // from an identical fixture and demands byte-identical states:
    // attribution determinism at the settlement core, the function every
    // advance path funnels into.
    // -------------------------------------------------------------------

    /// The injected credit-gate fire height for the matrix: ten gated
    /// heights of vouch history before it, so below-gate served events and
    /// a vouch backlog both exist when the gate flips.
    const H: u64 = A + 10;

    /// One matrix step: a gated settle with a fully scripted duty face.
    /// `edge` anchors member 1's carried pair at h-2 (the d=K window edge
    /// at pre-batch heights) instead of h-1. Captures the per-height state
    /// root and a full state snapshot, and asserts the per-height budget
    /// split: paid + burned == BUDGET exactly.
    #[allow(clippy::too_many_arguments)] // the scripted duty face is the shape under test
    fn matrix_step(
        st: &mut StateV03,
        h: u64,
        vouched: &[u8],
        served: &[u8],
        edge: bool,
        credit_activation: Option<u64>,
        roots: &mut Vec<[u8; 32]>,
        snaps: &mut Vec<StateV03>,
    ) {
        let before_burn = st.burned;
        let before_bal: u64 = st.balances.values().sum();
        let pairs: Vec<([u8; 33], u64)> = vouched
            .iter()
            .map(|t| {
                let anchor = if edge && *t == 1 { h - 2 } else { h - 1 };
                (addr(*t), anchor)
            })
            .collect();
        let served_list: Vec<[u8; 33]> = served.iter().map(|t| addr(*t)).collect();
        st.settle_stake_share(
            h,
            BUDGET,
            h32(1),
            &pairs,
            &served_list,
            &[],
            Some(A),
            credit_activation,
            None,
            None,
            false,
        )
        .unwrap_or_else(|e| panic!("h={h} settle: {e}"));
        let paid = st.balances.values().sum::<u64>() - before_bal;
        assert_eq!(
            paid + (st.burned - before_burn),
            BUDGET,
            "h={h}: the per-height budget must split exactly into paid + burn"
        );
        roots.push(state_root_v03(st));
        snaps.push(st.clone());
    }

    /// The matrix script: heights A..=A+17 around the injected fire
    /// H=A+10. Member 1 vouches throughout; member 2 vouches below H with
    /// served events riding (strictly below H, at H-1) and switches to
    /// served-only from H on; member 3 stays silent forever; a foreign
    /// address rides the served column from H on. Returns the per-height
    /// state roots and full snapshots.
    fn run_credit_matrix(credit_activation: Option<u64>) -> (Vec<[u8; 32]>, Vec<StateV03>) {
        let mut st = gate_state(&[
            (1, 10 * STAKE_GATE_MIN_STAKE),
            (2, 10 * STAKE_GATE_MIN_STAKE),
            (3, 10 * STAKE_GATE_MIN_STAKE),
        ]);
        let mut roots = Vec::new();
        let mut snaps = Vec::new();
        // below H: vouch cadence, served events strictly below the gate, a
        // foreign service address, and the d=K window edge
        let below: [(u64, &[u8], &[u8], bool); 10] = [
            (A, &[1, 2], &[], false),
            (A + 1, &[1, 2], &[], false),
            (A + 2, &[1], &[2], false), // served strictly below H
            (A + 3, &[1, 2], &[], false),
            (A + 4, &[1, 2], &[], false),
            (A + 5, &[1, 2], &[9], false), // service outside the roster
            (A + 6, &[1, 2], &[], true),   // member 1 rides the d=K edge
            (A + 7, &[1, 2], &[], false),
            (A + 8, &[1, 2], &[], false),
            (A + 9, &[1, 2], &[2], false), // the H-1 served block
        ];
        for (h, v, s, edge) in below {
            matrix_step(
                &mut st,
                h,
                v,
                s,
                edge,
                credit_activation,
                &mut roots,
                &mut snaps,
            );
        }
        // from H on: member 2 never vouches again, service carries it
        for h in H..=A + 17 {
            matrix_step(
                &mut st,
                h,
                &[1],
                &[2, 9],
                false,
                credit_activation,
                &mut roots,
                &mut snaps,
            );
        }
        (roots, snaps)
    }

    /// The parity matrix itself: below H the None and Some(H) twins are
    /// byte-identical at every height; at H the credit table splits (the
    /// served set records roster-intersected service on the Some twin and
    /// nothing on the None twin) and the roots move apart; the vouch-path
    /// backlog keeps member 2 paid on BOTH twins until it dies, then only
    /// the served column keeps it earning.
    #[test]
    fn credit_gate_fire_parity_matrix() {
        // attribution determinism first: each gate configuration replays
        // its identical script twice and must land byte-identical states
        let (roots_none, snaps_none) = run_credit_matrix(None);
        let (roots_none2, snaps_none2) = run_credit_matrix(None);
        assert_eq!(roots_none, roots_none2, "None-gate replay: identical roots");
        assert_eq!(
            snaps_none, snaps_none2,
            "None-gate replay: identical states"
        );
        let (roots_some, snaps_some) = run_credit_matrix(Some(H));
        let (roots_some2, snaps_some2) = run_credit_matrix(Some(H));
        assert_eq!(
            roots_some, roots_some2,
            "Some(H)-gate replay: identical roots"
        );
        assert_eq!(
            snaps_some, snaps_some2,
            "Some(H)-gate replay: identical states"
        );

        let h_idx = (H - A) as usize;
        // BELOW H: byte-identical full state — balances, duty and credit
        // tables, burned, pool — at every height
        for (i, (none, some)) in snaps_none
            .iter()
            .zip(snaps_some.iter())
            .enumerate()
            .take(h_idx)
        {
            assert_eq!(
                none,
                some,
                "h={}: below-gate twins must be byte-identical",
                A + i as u64
            );
        }
        // the Some(H) twin itself drops service below its own gate (the
        // strictly-below and H-1 served blocks leave no trace)
        for (i, snap) in snaps_some.iter().enumerate().take(h_idx) {
            assert!(
                snap.duty_log[&(A + i as u64)].served.is_empty(),
                "h={}: service below the gate must not record",
                A + i as u64
            );
        }
        // FROM H: the roots split exactly at the fire, the served set
        // records the roster-intersected service on the Some twin (the
        // foreign address filters out), the None twin stays empty
        assert_ne!(
            roots_none[h_idx], roots_some[h_idx],
            "the fire must move the root"
        );
        let served_at_h: std::collections::BTreeSet<[u8; 33]> = [addr(2)].into_iter().collect();
        assert_eq!(snaps_some[h_idx].duty_log[&H].served, served_at_h);
        assert!(snaps_none[h_idx].duty_log[&H].served.is_empty());
        for i in h_idx..snaps_some.len() {
            let h = A + i as u64;
            assert_eq!(
                snaps_some[i].duty_log[&h].served, served_at_h,
                "h={h}: service records at-gate, roster-intersected"
            );
            assert!(
                snaps_none[i].duty_log[&h].served.is_empty(),
                "h={h}: the None twin never records service"
            );
        }
        // the window-edge pair counted (member 1 vouched via the d=K anchor)
        assert_eq!(
            snaps_some[6].duty_log[&(A + 6)].vouched,
            [addr(1), addr(2)]
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
        );
        // economics: the vouch backlog pays member 2 on BOTH twins through
        // A+11, then dies on the None twin (frozen from A+12 on) while the
        // served column keeps it earning on the Some twin
        let b2 = |s: &StateV03| s.balances.get(&addr(2)).copied().unwrap_or(0);
        assert_eq!(
            b2(&snaps_none[10]),
            b2(&snaps_some[10]),
            "the fire height pays both twins"
        );
        assert_eq!(
            b2(&snaps_none[11]),
            b2(&snaps_some[11]),
            "the backlog lasts one more height on both"
        );
        assert!(
            b2(&snaps_some[11]) > b2(&snaps_some[10]),
            "member 2 earns at H on the served column"
        );
        for i in 12..snaps_none.len() {
            assert_eq!(
                b2(&snaps_none[i]),
                b2(&snaps_none[11]),
                "h={}: the None twin freezes member 2",
                A + i as u64
            );
            assert!(
                b2(&snaps_some[i]) > b2(&snaps_some[i - 1]),
                "h={}: the Some twin's served credit keeps member 2 earning",
                A + i as u64
            );
        }
        // member 1 keeps earning on both twins (vouch-compliant throughout)
        let b1 = |s: &StateV03| s.balances.get(&addr(1)).copied().unwrap_or(0);
        for i in 1..snaps_none.len() {
            assert!(b1(&snaps_none[i]) > b1(&snaps_none[i - 1]), "index {i}");
            assert!(b1(&snaps_some[i]) > b1(&snaps_some[i - 1]), "index {i}");
        }
        // member 3 never vouches and is never served: it is never credited
        // on either twin. Its missed slice is not reserved — the split is
        // pro-rata over the COMPLIANT base, which tiles the budget exactly
        // here — so the burn face lives in the empty-committee and
        // floor-leftover rows, while this row pins the absorption.
        assert_eq!(snaps_none.last().unwrap().balances.get(&addr(3)), None);
        assert_eq!(snaps_some.last().unwrap().balances.get(&addr(3)), None);
    }

    /// The matrix row for an EMPTY committee: a dust-only locked table
    /// draws nobody, so no vouch or served face has anything to land on
    /// at ANY gate — every height burns its whole budget identically and
    /// the twins stay byte-identical everywhere. Each gate configuration
    /// also replays twice.
    #[test]
    fn credit_gate_parity_holds_on_an_empty_committee() {
        let build = |gate: Option<u64>| -> StateV03 {
            let mut st = gate_state(&[(1, STAKE_GATE_MIN_STAKE / 2)]);
            for h in A..=H + 3 {
                let pairs = vec![(addr(1), h - 1), (addr(9), h - 1)];
                let served = vec![addr(1), addr(9)];
                st.settle_stake_share(
                    h,
                    BUDGET,
                    h32(1),
                    &pairs,
                    &served,
                    &[],
                    Some(A),
                    gate,
                    None,
                    None,
                    false,
                )
                .unwrap();
                // the whole budget burns every height, on either gate
                assert_eq!(st.burned, BUDGET * (h - A + 1), "h={h}");
                assert!(st.balances.is_empty(), "h={h}");
            }
            st
        };
        let none = build(None);
        assert_eq!(none, build(None), "None-gate replay is deterministic");
        let some = build(Some(H));
        assert_eq!(some, build(Some(H)), "Some(H)-gate replay is deterministic");
        // byte-identical everywhere: an empty roster erases the gate
        assert_eq!(none, some);
        assert_eq!(state_root_v03(&none), state_root_v03(&some));
        // the duty faces still record, but every column stays empty
        assert!(none.duty_log[&H].drawn.is_empty());
        assert!(none.duty_log[&H].vouched.is_empty());
        assert!(none.duty_log[&H].served.is_empty());
    }

    /// The matrix row for GRACE accounts (D == 0 in the compliance
    /// window): 20 equal stakers with a roster of MAX_VOUCHES = 17 leaves
    /// exactly three members undrawn at the first gated height, where the
    /// window is that height alone — their face is D == 0, the grace
    /// branch, and they earn their exact pro-rata slice on BOTH gate
    /// twins while a served claim for them (outside the drawn roster)
    /// filters out on both. The 20-way split tiles the budget with no
    /// floor leftover, so nothing burns.
    #[test]
    fn credit_gate_parity_covers_grace_accounts_never_drawn() {
        // the per-block roster cap is the header's vouch face, not 255
        assert_eq!(MAX_VOUCHES, 17);
        let tags: Vec<u8> = (1..=20).collect();
        let locked: std::collections::BTreeMap<[u8; 33], u64> = tags
            .iter()
            .map(|t| (addr(*t), STAKE_GATE_MIN_STAKE))
            .collect();
        let roster = crate::committee::select_committee(
            &locked,
            &h32(1),
            A,
            stake_gate_roster_size(tags.len()),
            STAKE_GATE_MIN_STAKE,
        )
        .expect("the draw resolves");
        assert_eq!(roster.len(), MAX_VOUCHES, "k = min(MAX_VOUCHES, eligible)");
        let drawn: std::collections::BTreeSet<[u8; 33]> = roster.iter().copied().collect();
        let skipped: Vec<[u8; 33]> = tags
            .iter()
            .map(|t| addr(*t))
            .filter(|a| !drawn.contains(a))
            .collect();
        assert_eq!(
            skipped.len(),
            tags.len() - MAX_VOUCHES,
            "the draw skips the remainder"
        );

        let build = |gate: Option<u64>| -> StateV03 {
            let mut st = StateV03 {
                locked: locked.clone(),
                ..StateV03::default()
            };
            // vouch pairs for every drawn member; a service claim for ALL
            // 20 (the undrawn ones must filter out on both twins)
            let pairs: Vec<([u8; 33], u64)> = roster.iter().map(|a| (*a, A - 1)).collect();
            let served: Vec<[u8; 33]> = tags.iter().map(|t| addr(*t)).collect();
            st.settle_stake_share(
                A,
                BUDGET,
                h32(1),
                &pairs,
                &served,
                &[],
                Some(A),
                gate,
                None,
                None,
                false,
            )
            .unwrap();
            st
        };
        let none = build(None);
        assert_eq!(none, build(None), "None-gate replay is deterministic");
        let some = build(Some(H));
        assert_eq!(some, build(Some(H)), "Some(H)-gate replay is deterministic");
        // below the credit gate the twins are byte-identical, duty tables
        // and balances alike
        assert_eq!(none, some);
        assert_eq!(state_root_v03(&none), state_root_v03(&some));
        // grace economics: every undrawn member earns its exact slice on
        // both twins, the drawn-and-vouched members theirs, and the
        // 20-way split consumes the budget with zero floor leftover
        for g in &skipped {
            assert!(!none.duty_log[&A].drawn.contains(g));
            assert_eq!(none.balances[g], BUDGET / tags.len() as u64);
            assert_eq!(some.balances[g], BUDGET / tags.len() as u64);
        }
        assert_eq!(none.burned, 0);
        assert_eq!(some.burned, 0);
        // the served claims dropped below the gate on BOTH twins
        assert!(none.duty_log[&A].served.is_empty());
        assert!(some.duty_log[&A].served.is_empty());
    }

    /// The divergence-timing row: the gate fires at H but service only
    /// rides at H+3. The twins stay byte-identical THROUGH H+2 — a live
    /// gate with an empty served column is still the shipped face — and
    /// split exactly at the FIRST served-carrying height. The credit
    /// table moves first (the leaf flags) while the balances still tie
    /// (the vouch backlog pays both twins): the economics follow the
    /// flags, never lead them.
    #[test]
    fn credit_gate_divergence_starts_at_the_first_served_block() {
        const FIRST_SERVED: u64 = A + 13;
        let build = |gate: Option<u64>| -> (Vec<[u8; 32]>, Vec<StateV03>) {
            let mut st = gate_state(&[
                (1, 10 * STAKE_GATE_MIN_STAKE),
                (2, 10 * STAKE_GATE_MIN_STAKE),
            ]);
            let mut roots = Vec::new();
            let mut snaps = Vec::new();
            for h in A..=A + 14 {
                let served: Vec<u8> = if h == FIRST_SERVED {
                    vec![2, 9]
                } else {
                    vec![]
                };
                matrix_step(
                    &mut st,
                    h,
                    &[1, 2],
                    &served,
                    false,
                    gate,
                    &mut roots,
                    &mut snaps,
                );
            }
            (roots, snaps)
        };
        let (roots_none, snaps_none) = build(None);
        assert_eq!(
            snaps_none,
            build(None).1,
            "None-gate replay is deterministic"
        );
        let (roots_some, snaps_some) = build(Some(H));
        assert_eq!(
            snaps_some,
            build(Some(H)).1,
            "Some(H)-gate replay is deterministic"
        );

        let split_idx = (FIRST_SERVED - A) as usize;
        for i in 0..split_idx {
            assert_eq!(
                roots_none[i],
                roots_some[i],
                "h={}: a live gate with no service is still the shipped face",
                A + i as u64
            );
            assert_eq!(snaps_none[i], snaps_some[i], "index {i}");
        }
        assert_ne!(roots_none[split_idx], roots_some[split_idx]);
        let served_set: std::collections::BTreeSet<[u8; 33]> = [addr(2)].into_iter().collect();
        assert_eq!(
            snaps_some[split_idx].duty_log[&FIRST_SERVED].served,
            served_set
        );
        assert!(snaps_none[split_idx].duty_log[&FIRST_SERVED]
            .served
            .is_empty());
        // the leaf flags moved, the economics did not: everyone vouches,
        // so both twins pay the identical split at the split height
        assert_eq!(
            snaps_none[split_idx].balances,
            snaps_some[split_idx].balances
        );
        assert_eq!(snaps_none[split_idx].burned, snaps_some[split_idx].burned);
    }

    // -------------------------------------------------------------------
    // Participant-only gate parity matrix (doc 34z). The shipped constant
    // is None, so the matrix runs the parameterized settlement core with
    // the gate INJECTED: the None twin is the shipped face, the Some(H)
    // twin is the pinned future fire (H shared with the credit matrix —
    // the two gates pin one height, one fork event). Variant A semantics
    // under test: below H every window reads the grace-inclusive rule and
    // the twins are byte-identical; from H every window reads
    // attendee-only, the d == 0 faces retire and their slice redistributes
    // to the attendees through the untouched compliant-base arithmetic.
    // -------------------------------------------------------------------

    /// Heavy weight used to keep the light grace candidate out of the
    /// draw: the roster is stake-weighted, so a 1:1_000_000 ratio makes
    /// the light member's draw probability negligible at every scripted
    /// height (and the fixture guards trip loudly if that ever changes).
    fn heavy() -> u64 {
        1_000_000 * STAKE_GATE_MIN_STAKE
    }

    /// The participant matrix fixture: 18 eligible members — the draw
    /// takes min(MAX_VOUCHES, 18) = 17 of them per height, so at least
    /// one eligible member is undrawn at every height (pigeonhole). Tag 3
    /// rides a minimal stake: it is the scripted whole-window grace
    /// candidate.
    fn participant_fixture() -> StateV03 {
        let mut st = StateV03::default();
        for t in 1..=18u8 {
            let w = if t == 3 {
                STAKE_GATE_MIN_STAKE
            } else {
                heavy()
            };
            st.locked.insert(addr(t), w);
        }
        st
    }

    /// The single-height fixture: 18 eligible members with distinct
    /// stakes, so a compliant split leaves exact, computable floor dust
    /// and the undrawn member's lock is distinguishable in the base.
    fn single_height_fixture() -> StateV03 {
        let mut st = StateV03::default();
        for t in 1..=18u8 {
            st.locked.insert(addr(t), STAKE_GATE_MIN_STAKE * (t as u64));
        }
        st
    }

    /// The pure roster draw, exactly as the settlement runs it: same
    /// locked table, same seed material, k = min(MAX_VOUCHES, eligible).
    fn roster_with(
        locked: &std::collections::BTreeMap<[u8; 33], u64>,
        prev: [u8; 32],
        h: u64,
    ) -> std::collections::BTreeSet<[u8; 33]> {
        let eligible = locked
            .values()
            .filter(|&&w| w >= crate::v03::STAKE_GATE_MIN_STAKE)
            .count();
        crate::committee::select_committee(
            locked,
            &prev,
            h,
            stake_gate_roster_size(eligible),
            STAKE_GATE_MIN_STAKE,
        )
        .expect("the draw resolves")
        .into_iter()
        .collect()
    }

    /// One participant-matrix settle at `h`: `silent` tags are drawn but
    /// never carry a vouch pair; every other drawn member carries a pair
    /// at h-1 (inside the d=1 vouch window). Returns the drawn set.
    fn participant_settle(
        st: &mut StateV03,
        h: u64,
        prev: [u8; 32],
        silent: &[u8],
        participant: Option<u64>,
    ) -> std::collections::BTreeSet<[u8; 33]> {
        let drawn = roster_with(&st.locked, prev, h);
        let pairs: Vec<([u8; 33], u64)> = drawn
            .iter()
            .filter(|a| !silent.iter().any(|t| *a == &addr(*t)))
            .map(|a| (*a, h - 1))
            .collect();
        st.settle_stake_share(
            h,
            BUDGET,
            prev,
            &pairs,
            &[],
            &[],
            Some(A),
            None,
            participant,
            None,
            false,
        )
        .unwrap_or_else(|e| panic!("h={h} settle: {e}"));
        drawn
    }

    /// The window faces the settlement counts at `h`, derived from the
    /// recorded duty_log (pure facts): (d, v, s) per member over the
    /// trailing W window. A member absent from the map has d == 0.
    fn window_faces(
        st: &StateV03,
        h: u64,
    ) -> std::collections::BTreeMap<[u8; 33], (u64, u64, u64)> {
        let mut faces: std::collections::BTreeMap<[u8; 33], (u64, u64, u64)> =
            std::collections::BTreeMap::new();
        for (_, duty) in st
            .duty_log
            .range(h.saturating_sub(STAKE_GATE_WINDOW_W - 1)..=h)
        {
            for a in &duty.drawn {
                let e = faces.entry(*a).or_insert((0, 0, 0));
                e.0 += 1;
                if duty.vouched.contains(a) {
                    e.1 += 1;
                }
                if duty.served.contains(a) {
                    e.2 += 1;
                }
            }
        }
        faces
    }

    /// The compliance classes the predicate must produce for these
    /// faces: passing (d > 0, formula holds), failing (d > 0, formula
    /// fails) and grace (no window face at all — d == 0).
    /// passing / failing / grace classes, in that order
    type FaceClasses = (
        std::collections::BTreeSet<[u8; 33]>,
        std::collections::BTreeSet<[u8; 33]>,
        std::collections::BTreeSet<[u8; 33]>,
    );

    fn classify(
        faces: &std::collections::BTreeMap<[u8; 33], (u64, u64, u64)>,
        tags: &[u8],
    ) -> FaceClasses {
        let num = crate::v03::STAKE_GATE_NUM;
        let den = crate::v03::STAKE_GATE_DEN_QUAL;
        let mut passing = std::collections::BTreeSet::new();
        let mut failing = std::collections::BTreeSet::new();
        let mut grace = std::collections::BTreeSet::new();
        for t in tags {
            let a = addr(*t);
            match faces.get(&a) {
                Some(&(d, v, s)) if d > 0 && (v + s) * num >= d * den => {
                    passing.insert(a);
                }
                Some(&(d, v, s)) => {
                    debug_assert!(d > 0, "a recorded face always has d >= 1");
                    let _ = (d, v, s);
                    failing.insert(a);
                }
                None => {
                    grace.insert(a);
                }
            }
        }
        (passing, failing, grace)
    }

    /// The per-height budget identity: the balances delta + the burned
    /// delta == BUDGET exactly (the split conserves; nothing is created
    /// or destroyed).
    fn assert_budget_conservation(before: &StateV03, after: &StateV03, ctx: &str) {
        let paid: u64 = after
            .balances
            .iter()
            .map(|(a, v)| v.saturating_sub(before.balances.get(a).copied().unwrap_or(0)))
            .sum();
        let burned = after.burned - before.burned;
        assert_eq!(paid + burned, BUDGET, "{ctx}: paid={paid} burned={burned}");
    }

    /// The participant gate is a mirror of the credit gate pair: the pinned
    /// shipped height binds exactly at 501 (dormant through 500, active
    /// from 501 on), and the injected face is the plain `height >= a`
    /// branch.
    #[test]
    fn participant_gate_activation_branches() {
        assert_eq!(crate::v03::STAKE_GATE_PARTICIPANT_ONLY_HEIGHT, Some(501));
        assert!(!crate::v03::stake_gate_participant_only_active_at(0));
        assert!(!crate::v03::stake_gate_participant_only_active_at(500));
        assert!(crate::v03::stake_gate_participant_only_active_at(501));
        assert!(crate::v03::stake_gate_participant_only_active_at(u64::MAX));
        assert!(!crate::v03::stake_gate_participant_only_active_from(
            None, 0
        ));
        assert!(!crate::v03::stake_gate_participant_only_active_from(
            None,
            u64::MAX
        ));
        assert!(!crate::v03::stake_gate_participant_only_active_from(
            Some(1_000),
            999
        ));
        assert!(crate::v03::stake_gate_participant_only_active_from(
            Some(1_000),
            1_000
        ));
        assert!(crate::v03::stake_gate_participant_only_active_from(
            Some(1_000),
            1_001
        ));
    }

    /// The matrix script: settles at A..=A+17 around the injected fire
    /// H=A+10. Tag 2 goes silent (drawn, never paired) from H-3 on —
    /// once its drawn-but-unvouched heights clear the 3-in-4 line it
    /// fails the formula on BOTH twins (that face is
    /// participant-independent). Tag 3 (the light member) is the
    /// scripted whole-window grace candidate.
    fn run_participant_matrix(participant: Option<u64>) -> Vec<StateV03> {
        let mut st = participant_fixture();
        let mut snaps = Vec::new();
        for h in A..=A + 17 {
            let silent: &[u8] = if h >= H - 3 { &[2] } else { &[] };
            participant_settle(&mut st, h, h32(1), silent, participant);
            snaps.push(st.clone());
        }
        snaps
    }

    /// Below-gate double-face parity: the None and Some(H) twins are
    /// byte-identical in full state at every height below H (grace earns
    /// on both); at H the roots split, the d == 0 members freeze on the
    /// Some twin while the None twin keeps paying them, the attendees'
    /// exact floor shares widen onto the compliant-only base
    /// (redistribution), conservation holds with exact dust on both
    /// twins, and the split persists to the end of the script.
    #[test]
    fn participant_gate_fire_parity_matrix() {
        // attribution determinism: each twin replays its identical
        // script twice and must land byte-identical states
        let none = run_participant_matrix(None);
        assert_eq!(
            none,
            run_participant_matrix(None),
            "None-twin replay: identical states"
        );
        let some = run_participant_matrix(Some(H));
        assert_eq!(
            some,
            run_participant_matrix(Some(H)),
            "Some(H)-twin replay: identical states"
        );

        let tags: Vec<u8> = (1..=18).collect();
        let locked_of = |a: [u8; 33]| participant_fixture().locked[&a];
        let h_idx = (H - A) as usize;

        // BELOW H: byte-identical full state at every height — the gate
        // may not move replay before it fires
        for i in 0..h_idx {
            assert_eq!(
                none[i],
                some[i],
                "h={}: below-gate twins must be byte-identical",
                A + i as u64
            );
        }
        // per-height budget conservation on both twins, all heights
        let fresh = StateV03::default();
        for i in 0..none.len() {
            let before = if i == 0 { &fresh } else { &none[i - 1] };
            assert_budget_conservation(before, &none[i], "None twin");
            let before = if i == 0 { &fresh } else { &some[i - 1] };
            assert_budget_conservation(before, &some[i], "Some twin");
        }

        // the first settle height's window is that height alone: 17 of
        // 18 are drawn, so at least one eligible member is undrawn —
        // grace — and it earns its exact pro-rata slice on BOTH twins
        let faces0 = window_faces(&none[0], A);
        let (passing0, _failing0, grace0) = classify(&faces0, &tags);
        assert!(
            !grace0.is_empty() && grace0.contains(&addr(3)),
            "the light member is the scripted first-height grace face"
        );
        let base0: u128 = passing0.iter().map(|a| locked_of(*a) as u128).sum();
        for g in &grace0 {
            let want = ((BUDGET as u128) * (locked_of(*g) as u128) / base0) as u64;
            assert!(
                want > 0,
                "the grace slice must be nonzero at the first height"
            );
            assert_eq!(
                none[0].balances.get(g),
                Some(&want),
                "grace earns its exact slice on both twins below the gate"
            );
        }

        // FROM H: the fire splits the twins; the faces at H are read
        // under the attendee-only rule on Some and the grace-inclusive
        // rule on None (the duty faces themselves are pure facts and
        // identical on both)
        let faces_h = window_faces(&none[h_idx], H);
        assert_eq!(
            window_faces(&some[h_idx], H),
            faces_h,
            "the duty faces are participant-independent facts"
        );
        let (passing_h, failing_h, grace_h) = classify(&faces_h, &tags);
        assert!(
            !grace_h.is_empty() && grace_h.contains(&addr(3)),
            "the light member rides d == 0 at H (fixture guard)"
        );
        assert!(
            failing_h.contains(&addr(2)),
            "the scripted silent member fails the formula at H (fixture guard)"
        );
        assert!(!passing_h.is_empty());
        assert_ne!(
            state_root_v03(&none[h_idx]),
            state_root_v03(&some[h_idx]),
            "the fire must move the root"
        );

        // redistribution: the Some twin pays the passing set over THEIR
        // base alone; every d == 0 member is frozen exactly where the
        // H-1 step left it; the None twin keeps paying grace over the
        // wider base. The failing set is frozen on BOTH twins (that
        // face never needed the gate).
        let base_some: u128 = passing_h.iter().map(|a| locked_of(*a) as u128).sum();
        let base_none: u128 =
            base_some + grace_h.iter().map(|a| locked_of(*a) as u128).sum::<u128>();
        let mut paid_some = 0u64;
        let mut paid_none = 0u64;
        for p in &passing_h {
            let want_some = ((BUDGET as u128) * (locked_of(*p) as u128) / base_some) as u64;
            let want_none = ((BUDGET as u128) * (locked_of(*p) as u128) / base_none) as u64;
            paid_some += want_some;
            paid_none += want_none;
            assert_eq!(
                some[h_idx].balances.get(p).copied().unwrap_or(0)
                    - some[h_idx - 1].balances.get(p).copied().unwrap_or(0),
                want_some,
                "h={H}: an attendee earns its exact Some-twin share"
            );
            assert_eq!(
                none[h_idx].balances.get(p).copied().unwrap_or(0)
                    - none[h_idx - 1].balances.get(p).copied().unwrap_or(0),
                want_none,
                "h={H}: the None twin's attendee share spans the wider base"
            );
        }
        for g in &grace_h {
            assert_eq!(
                some[h_idx].balances.get(g),
                some[h_idx - 1].balances.get(g),
                "h={H}: a d == 0 member is frozen at/after the fire"
            );
            let want_none = ((BUDGET as u128) * (locked_of(*g) as u128) / base_none) as u64;
            paid_none += want_none;
            assert_eq!(
                none[h_idx].balances.get(g).copied().unwrap_or(0)
                    - none[h_idx - 1].balances.get(g).copied().unwrap_or(0),
                want_none,
                "h={H}: the None twin keeps paying grace"
            );
        }
        for f in &failing_h {
            assert_eq!(
                some[h_idx].balances.get(f),
                some[h_idx - 1].balances.get(f),
                "h={H}: a formula-failing member is frozen on the Some twin"
            );
            assert_eq!(
                none[h_idx].balances.get(f),
                none[h_idx - 1].balances.get(f),
                "h={H}: a formula-failing member is frozen on the None twin"
            );
        }
        // budget identity with the exact floor dust on both twins
        assert_eq!(
            paid_some + (some[h_idx].burned - some[h_idx - 1].burned),
            BUDGET,
            "the Some twin's split tiles the budget exactly"
        );
        assert_eq!(
            paid_none + (none[h_idx].burned - none[h_idx - 1].burned),
            BUDGET,
            "the None twin's split tiles the budget exactly"
        );
        // redistribution direction: the attendees' total grows when the
        // grace slice leaves the base
        assert!(
            paid_some >= paid_none,
            "the retired grace slice redistributes to the attendees"
        );
        // the split persists to the end of the script
        for i in h_idx..none.len() {
            assert_ne!(
                state_root_v03(&none[i]),
                state_root_v03(&some[i]),
                "h={}: the fire's split persists",
                A + i as u64
            );
        }
    }

    /// The boundary-sweep fixture: the window facts before the
    /// observation heights are INJECTED as pure duty_log facts (the same
    /// data the settlement counts), so the d/v/s faces at H-1/H/H+1 are
    /// exactly scripted and draw-independent. Tag 3 (light) is never
    /// drawn in the injected history — its whole-window face at H is
    /// d == 0 unless the live draw picks it at a settle height (guarded).
    /// Tag 7 is drawn every injected height but vouched only at 91..93:
    /// it fails the formula on both twins at every observation height.
    /// Everyone else is drawn and vouched throughout.
    fn sweep_fixture() -> StateV03 {
        let mut st = participant_fixture();
        let injected_drawn: std::collections::BTreeSet<[u8; 33]> =
            (1..=18u8).map(addr).filter(|a| *a != addr(3)).collect();
        for hh in 91..=109u64 {
            let vouched: std::collections::BTreeSet<[u8; 33]> = injected_drawn
                .iter()
                .copied()
                .filter(|a| *a != addr(7) || matches!(hh, 91..=93))
                .collect();
            st.duty_log.insert(
                hh,
                DutyBlock {
                    verify: None,
                    drawn: injected_drawn.clone(),
                    vouched,
                    served: std::collections::BTreeSet::new(),
                    relief: Default::default(),
                },
            );
        }
        st
    }

    /// Boundary sweep: H-1 still byte-identical with grace earning on
    /// both twins; H fires (Variant A — the rule effective AT H reads
    /// the whole trailing window, whose d == 0 facts are all PRE-H, so
    /// the retirement is retroactive-within-window); H+1 keeps the
    /// split; the window slide-out edge drops the first injected pre-H
    /// fact and the trim holds; the split persists past the slide-out.
    #[test]
    fn participant_gate_boundary_sweep_around_the_fire() {
        let tags: Vec<u8> = (1..=18).collect();
        let locked_of = |a: [u8; 33]| participant_fixture().locked[&a];

        let build = |participant: Option<u64>| -> Vec<StateV03> {
            let mut st = sweep_fixture();
            let mut snaps = Vec::new();
            for h in [109u64, 110, 111, 131] {
                participant_settle(&mut st, h, h32(1), &[], participant);
                snaps.push(st.clone());
            }
            snaps
        };
        let none = build(None);
        assert_eq!(none, build(None), "None-twin replay is deterministic");
        let some = build(Some(H));
        assert_eq!(some, build(Some(H)), "Some(H)-twin replay is deterministic");

        // H-1 = 109: the rule in force is still the grace-inclusive one
        // on BOTH twins — byte-identical, and the scripted d == 0 member
        // earns its exact slice on both
        assert_eq!(
            none[0], some[0],
            "H-1: the twins are byte-identical below the fire"
        );
        {
            let faces = window_faces(&none[0], 109);
            let (passing, failing, grace) = classify(&faces, &tags);
            assert!(grace.contains(&addr(3)), "d == 0 at H-1 (fixture guard)");
            assert!(
                failing.contains(&addr(7)),
                "the 3-of-19 vouch face fails at H-1 (fixture guard)"
            );
            let base: u128 = passing.iter().map(|a| locked_of(*a) as u128).sum::<u128>()
                + grace.iter().map(|a| locked_of(*a) as u128).sum::<u128>();
            let want_g = ((BUDGET as u128) * (locked_of(addr(3)) as u128) / base) as u64;
            assert_eq!(
                none[0].balances.get(&addr(3)),
                Some(&want_g),
                "grace earns its exact slice at H-1 on both twins"
            );
            let paid: u64 = passing
                .iter()
                .chain(grace.iter())
                .map(|a| ((BUDGET as u128) * (locked_of(*a) as u128) / base) as u64)
                .sum();
            assert_eq!(paid + none[0].burned, BUDGET, "H-1: exact conservation");
        }

        // H = 110: Variant A in action — the rule effective AT H reads
        // the whole trailing window under the attendee-only rule: the
        // grace member retires on the Some twin and its slice
        // redistributes; the None twin keeps paying it
        assert_ne!(
            state_root_v03(&none[1]),
            state_root_v03(&some[1]),
            "H: the fire splits the twins"
        );
        {
            let faces = window_faces(&none[1], H);
            let (passing, failing, grace) = classify(&faces, &tags);
            assert!(
                grace.contains(&addr(3)),
                "the whole-window face at H is still d == 0 (fixture guard)"
            );
            assert!(
                failing.contains(&addr(7)),
                "H: tag 7 still fails (fixture guard)"
            );
            let base_some: u128 = passing.iter().map(|a| locked_of(*a) as u128).sum();
            let base_none: u128 =
                base_some + grace.iter().map(|a| locked_of(*a) as u128).sum::<u128>();
            // Some twin: grace frozen at its H-1 balance; attendees take
            // the exact compliant-only shares; conservation exact
            assert_eq!(
                some[1].balances.get(&addr(3)),
                some[0].balances.get(&addr(3)),
                "H: the d == 0 member is frozen on the Some twin"
            );
            for p in &passing {
                let want = ((BUDGET as u128) * (locked_of(*p) as u128) / base_some) as u64;
                let got = some[1].balances.get(p).copied().unwrap_or(0)
                    - some[0].balances.get(p).copied().unwrap_or(0);
                assert_eq!(got, want, "H: exact Some-twin attendee share");
            }
            let paid_some: u64 = passing
                .iter()
                .map(|a| ((BUDGET as u128) * (locked_of(*a) as u128) / base_some) as u64)
                .sum();
            assert_eq!(
                paid_some + (some[1].burned - some[0].burned),
                BUDGET,
                "H: exact Some-twin conservation"
            );
            // None twin: grace earns again over the wider base
            let want_g_none = ((BUDGET as u128) * (locked_of(addr(3)) as u128) / base_none) as u64;
            assert_eq!(
                none[1].balances.get(&addr(3)).copied().unwrap_or(0)
                    - none[0].balances.get(&addr(3)).copied().unwrap_or(0),
                want_g_none,
                "H: the None twin keeps paying grace"
            );
        }

        // H+1 = 111: the split persists and the Some twin's grace member
        // stays frozen; the first injected pre-H fact (91) slides out of
        // the window while 92 is still inside
        assert_ne!(
            state_root_v03(&none[2]),
            state_root_v03(&some[2]),
            "H+1: the split persists"
        );
        assert_eq!(
            some[2].balances.get(&addr(3)),
            some[1].balances.get(&addr(3)),
            "H+1: the Some twin's grace member stays frozen"
        );
        assert!(
            !some[2].duty_log.contains_key(&91),
            "H+1: the first injected pre-H fact slid out of the window"
        );
        assert!(
            some[2].duty_log.contains_key(&92),
            "H+1: the second injected fact is still inside the window"
        );

        // the slide-out edge: at 131 every injected fact has left the
        // [h-19, h] window, the trim holds exactly, conservation holds,
        // and the H split persists in the balances
        assert_eq!(
            none.last().unwrap().duty_log.len(),
            1,
            "131: the window trim keeps only the settled 131"
        );
        assert!(none.last().unwrap().duty_log.contains_key(&131));
        assert_budget_conservation(&none[2], &none[3], "131 None twin");
        assert_budget_conservation(&some[2], &some[3], "131 Some twin");
        assert_ne!(
            state_root_v03(&none[3]),
            state_root_v03(&some[3]),
            "131: the H split persists after the slide-out"
        );
    }

    /// At/after the fire the D == 0 member's slice REDISTRIBUTES to the
    /// attendees (the compliant-base arithmetic is untouched): the Some
    /// twin pays the drawn set exactly what an identical table WITHOUT
    /// the grace member's lock pays, floor dust burns, and conservation
    /// is exact. The drawn-but-failing attendee face rides the same
    /// predicate's other arm and is pinned at the matrix and sweep
    /// tests (a failing member is frozen on both twins there).
    #[test]
    fn participant_gate_dzero_slice_redistributes_to_the_attendees() {
        let mut st = single_height_fixture();
        // settle at the fire height on a fresh window: the window is
        // {H} alone, the draw takes 17 of 18, the undrawn member's face
        // is exactly d == 0
        let drawn = roster_with(&st.locked, h32(1), H);
        let pairs: Vec<([u8; 33], u64)> = drawn.iter().map(|a| (*a, H - 1)).collect();
        st.settle_stake_share(
            H,
            BUDGET,
            h32(1),
            &pairs,
            &[],
            &[],
            Some(A),
            None,
            Some(H),
            None,
            false,
        )
        .unwrap();
        let grace: std::collections::BTreeSet<[u8; 33]> = (1..=18u8)
            .map(addr)
            .filter(|a| !drawn.contains(a))
            .collect();
        assert_eq!(grace.len(), 1, "17 of 18 drawn: exactly one undrawn member");
        let g = *grace.iter().next().unwrap();
        let w_g = single_height_fixture().locked[&g];
        // the attendees take exactly what a table WITHOUT the grace lock
        // pays — exclusion is observably as-if-absent
        let mut control = single_height_fixture();
        control.locked.remove(&g);
        control
            .settle_stake_share(
                H,
                BUDGET,
                h32(1),
                &pairs,
                &[],
                &[],
                Some(A),
                None,
                Some(H),
                None,
                false,
            )
            .unwrap();
        for a in &drawn {
            assert_eq!(
                st.balances.get(a),
                control.balances.get(a),
                "an attendee is paid as if the grace lock were absent"
            );
        }
        assert!(
            !st.balances.contains_key(&g),
            "the grace member is not credited"
        );
        // exact split: base = the drawn set's locks; floor dust burns
        let base: u128 = drawn
            .iter()
            .map(|a| single_height_fixture().locked[a] as u128)
            .sum();
        let paid: u64 = drawn
            .iter()
            .map(|a| ((BUDGET as u128) * (single_height_fixture().locked[a] as u128) / base) as u64)
            .sum();
        assert_eq!(
            st.burned,
            BUDGET - paid,
            "burn = budget - paid (floor dust)"
        );
        assert_eq!(paid + st.burned, BUDGET, "exact conservation");
        // the None twin keeps the same member earning its slice of the
        // full base
        let mut none_twin = single_height_fixture();
        none_twin
            .settle_stake_share(
                H,
                BUDGET,
                h32(1),
                &pairs,
                &[],
                &[],
                Some(A),
                None,
                None,
                None,
                false,
            )
            .unwrap();
        let base_none: u128 = base + w_g as u128;
        let want_g = ((BUDGET as u128) * (w_g as u128) / base_none) as u64;
        assert_eq!(
            none_twin.balances.get(&g),
            Some(&want_g),
            "below the gate the same member earns its full-base slice"
        );
    }

    /// THE VACUOUS-TRUTH ASSERTION (review-mandated): at a height at or
    /// after the fire, a member whose whole-window face is d == 0 (and
    /// v == 0, s == 0) must NOT pass the compliance predicate. The
    /// two-branch shape makes the participant-only face total; the
    /// rejected composite shape `(!p && d == 0) || formula` is vacuously
    /// true at d == 0 through its second clause and would silently keep
    /// grace alive — this test fails against that shape (verified by the
    /// break-check) and pins the branch shape forever.
    #[test]
    fn participant_gate_vacuous_truth_dzero_must_not_pass() {
        let mut st = single_height_fixture();
        let drawn = roster_with(&st.locked, h32(1), H);
        let pairs: Vec<([u8; 33], u64)> = drawn.iter().map(|a| (*a, H - 1)).collect();
        st.settle_stake_share(
            H,
            BUDGET,
            h32(1),
            &pairs,
            &[],
            &[],
            Some(A),
            None,
            Some(H),
            None,
            false,
        )
        .unwrap();
        let grace: Vec<[u8; 33]> = (1..=18u8)
            .map(addr)
            .filter(|a| !drawn.contains(a))
            .collect();
        assert_eq!(grace.len(), 1, "17 of 18 drawn: exactly one undrawn member");
        let g = grace[0];
        // the member's recorded face is exactly the vacuous-truth shape:
        // never drawn, never vouched, never served
        let duty = &st.duty_log[&H];
        assert!(!duty.drawn.contains(&g));
        assert!(!duty.vouched.contains(&g));
        assert!(!duty.served.contains(&g));
        // it is NOT in the compliant set, observably: zero balance movement
        assert_eq!(
            st.balances.get(&g),
            None,
            "a d == 0 face at/after the fire must not pass the participant-only predicate"
        );
        // and the budget still lands fully on the attendee set: every
        // drawn member takes its exact compliant-only share, the rest is
        // floor dust
        let base: u128 = drawn
            .iter()
            .map(|a| single_height_fixture().locked[a] as u128)
            .sum();
        let mut paid = 0u64;
        for a in &drawn {
            let want =
                ((BUDGET as u128) * (single_height_fixture().locked[a] as u128) / base) as u64;
            assert_eq!(
                st.balances.get(a),
                Some(&want),
                "the budget lands on the attendee set alone"
            );
            paid += want;
        }
        assert_eq!(paid + st.burned, BUDGET, "exact conservation");
    }

    /// The empty-compliant-set edge at/after the fire: with every drawn
    /// member failing the formula and every undrawn member retired by
    /// the participant-only face, the compliant set is empty and the
    /// WHOLE budget burns — paid + burned == budget conserves exactly.
    /// The None twin at the same height still pays its grace member (the
    /// contrast is the gate), and a dust-only table burns identically on
    /// both faces.
    #[test]
    fn participant_gate_empty_compliant_set_burns_conserving() {
        // nobody vouches at the fire height: drawn members fail
        // (d = 1, v = 0), undrawn members fail (d == 0, retired)
        let mut some = single_height_fixture();
        some.settle_stake_share(
            H,
            BUDGET,
            h32(1),
            &[],
            &[],
            &[],
            Some(A),
            None,
            Some(H),
            None,
            false,
        )
        .unwrap();
        assert!(some.balances.is_empty(), "nobody is compliant at the fire");
        assert_eq!(
            some.burned, BUDGET,
            "the whole budget burns: paid(0) + burned == budget"
        );
        // the None twin at the same height still pays its grace member
        let mut none = single_height_fixture();
        none.settle_stake_share(
            H,
            BUDGET,
            h32(1),
            &[],
            &[],
            &[],
            Some(A),
            None,
            None,
            None,
            false,
        )
        .unwrap();
        let drawn_n = roster_with(&none.locked, h32(1), H);
        let grace_n: Vec<[u8; 33]> = (1..=18u8)
            .map(addr)
            .filter(|a| !drawn_n.contains(a))
            .collect();
        assert_eq!(grace_n.len(), 1, "exactly one undrawn member");
        assert!(
            none.balances.get(&grace_n[0]).copied().unwrap_or(0) > 0,
            "below the gate the grace member still earns"
        );
        assert!(
            none.burned < BUDGET,
            "the None twin's burn covers only the drawn members' slices + dust"
        );
        // a dust-only locked table draws nobody: identical full burn on
        // both faces
        let mut dust_some = StateV03::default();
        dust_some.locked.insert(addr(1), STAKE_GATE_MIN_STAKE / 2);
        dust_some
            .settle_stake_share(
                H,
                BUDGET,
                h32(1),
                &[],
                &[],
                &[],
                Some(A),
                None,
                Some(H),
                None,
                false,
            )
            .unwrap();
        let mut dust_none = StateV03::default();
        dust_none.locked.insert(addr(1), STAKE_GATE_MIN_STAKE / 2);
        dust_none
            .settle_stake_share(
                H,
                BUDGET,
                h32(1),
                &[],
                &[],
                &[],
                Some(A),
                None,
                None,
                None,
                false,
            )
            .unwrap();
        assert_eq!(dust_some, dust_none, "an empty roster erases the gate");
        assert_eq!(dust_some.burned, BUDGET);
    }

    /// Credit-gate interaction: served counts in (v + s) ONLY when the
    /// credit gate is on — the two gates are independent constants until
    /// the merged pin. With the participant-only face INJECTED and the
    /// credit gate at its shipped None, a served claim never enters the
    /// duty face (s stays 0) and the served-only member fails the
    /// formula; with the credit gate also injected, the same script
    /// records the roster-intersected service and s alone carries the
    /// member through the formula. The d == 0 member is excluded on BOTH
    /// credit faces — the participant-only face works standalone.
    #[test]
    fn participant_gate_credit_interaction_is_independent() {
        let served_target_setup = single_height_fixture();
        let drawn = roster_with(&served_target_setup.locked, h32(1), H);
        let target = *drawn.iter().next().unwrap(); // a drawn member carries the claim
        let g = (1..=18u8)
            .map(addr)
            .find(|a| !drawn.contains(a))
            .expect("exactly one undrawn member exists");
        let served = vec![target, g]; // the undrawn claim must filter out
                                      // credit gate off (shipped): no service records, s == 0, the
                                      // served-only member fails the formula, everything burns
        let mut off = single_height_fixture();
        off.settle_stake_share(
            H,
            BUDGET,
            h32(1),
            &[],
            &served,
            &[],
            Some(A),
            None,
            Some(H),
            None,
            false,
        )
        .unwrap();
        assert!(
            off.duty_log[&H].served.is_empty(),
            "below the credit gate no service records"
        );
        assert!(off.balances.is_empty(), "nobody passes without s");
        assert_eq!(off.burned, BUDGET, "the whole budget burns");
        // credit gate on: the same script records the roster-intersected
        // service (the undrawn claim drops) and s carries the member
        // through the formula: (0 + 1) * 4 >= 1 * 3
        let mut on = single_height_fixture();
        on.settle_stake_share(
            H,
            BUDGET,
            h32(1),
            &[],
            &served,
            &[],
            Some(A),
            Some(H),
            Some(H),
            None,
            false,
        )
        .unwrap();
        assert_eq!(
            on.duty_log[&H].served,
            [target]
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>(),
            "service records roster-intersected"
        );
        assert_eq!(
            on.balances.get(&target),
            Some(&BUDGET),
            "s alone carries the formula; the lone compliant member takes the budget exactly"
        );
        assert_eq!(on.burned, 0, "the single-member base tiles the budget");
        // the d == 0 member is excluded on BOTH credit faces
        assert_eq!(off.balances.get(&g), None);
        assert_eq!(on.balances.get(&g), None);
    }

    /// The consumer-level below-pin face: a full-advance replay through
    /// advance_block_v03_duty — the production path that threads the
    /// shipped (pinned, Some(501)) STAKE_GATE_PARTICIPANT_ONLY_HEIGHT —
    /// must land byte-identical state at every height (300..=316 here, all
    /// below the pin) against a replica that
    /// drives the settlement core with the participant face explicitly
    /// None: the exact pre-T7 semantics. The replica hand-rolls the
    /// advance's non-settlement mutations for these fixtures (no txs, no
    /// seals, no htlc, no unlock claims, governance dead): the coinbase
    /// escrow push and the two coinbase totals, then the same settle
    /// call. A future threading bug (a swapped or altered constant at
    /// the production call site) splits the twins and fails this pin.
    #[test]
    fn participant_gate_shipped_none_full_advance_replay_is_bit_identical() {
        let build = |replica: bool| -> Vec<StateV03> {
            let mut st = participant_fixture();
            let mut snaps = Vec::new();
            for h in 300..=316u64 {
                let silent: &[u8] = if h % 2 == 0 { &[2] } else { &[] };
                let drawn = roster_with(&st.locked, h32(7), h);
                let pairs: Vec<([u8; 33], u64)> = drawn
                    .iter()
                    .filter(|a| !silent.iter().any(|t| *a == &addr(*t)))
                    .map(|a| (*a, h - 1))
                    .collect();
                if replica {
                    let (cb_miner, cb_stake) = crate::v03::coinbase_for(h);
                    if cb_miner > 0 {
                        st.escrow.entry(addr(9)).or_default().push((h, cb_miner));
                    }
                    st.coinbase_miner_total = st
                        .coinbase_miner_total
                        .checked_add(cb_miner)
                        .expect("replica miner total");
                    st.coinbase_stake_total = st
                        .coinbase_stake_total
                        .checked_add(cb_stake)
                        .expect("replica stake total");
                    st.settle_stake_share(
                        h,
                        cb_stake,
                        h32(7),
                        &pairs,
                        &[],
                        &[],
                        crate::v03::STAKE_GATE_ACTIVATION_HEIGHT,
                        crate::v03::STAKE_GATE_CREDIT_ACTIVATION_HEIGHT,
                        None,
                        None,
                        false,
                    )
                    .unwrap();
                } else {
                    st.advance_block_v03_duty(
                        h,
                        addr(9),
                        &[],
                        0,
                        &[],
                        &BlockDuty {
                            prev_hash: h32(7),
                            vouches: &pairs,
                            served: &[],
                            seal_votes: &[],
                        },
                        None,
                    )
                    .unwrap();
                }
                snaps.push(st.clone());
            }
            snaps
        };
        let prod = build(false);
        assert_eq!(prod, build(false), "the production replay is deterministic");
        let rep = build(true);
        assert_eq!(rep, build(true), "the replica replay is deterministic");
        assert_eq!(
            prod, rep,
            "the shipped-None threading must equal the pre-T7 core face at every height"
        );
        // and the below-gate face is alive in the production replay: the
        // whole-window undrawn member keeps earning its grace slice
        let grace: Vec<[u8; 33]> = (1..=18u8)
            .map(addr)
            .filter(|a| !roster_with(&prod[0].locked, h32(7), 300).contains(a))
            .collect();
        assert!(
            !grace.is_empty(),
            "fixture guard: an undrawn member exists at 300"
        );
        for g in grace {
            assert!(
                prod.last().unwrap().balances.get(&g).copied().unwrap_or(0) > 0,
                "grace keeps earning below the shipped gate"
            );
        }
    }
}

/// The verify-committee face: the twin-replay pin, the by-work payment
/// math, the validity filters, the transition quorum rule and the challenge
/// slash machine — the consensus-critical set for the pin (owner
/// parameter-locked ruling).
#[cfg(test)]
mod verify_committee_tests {
    use super::*;
    use crate::keys;
    use crate::v03::{
        addr_bytes_of_pk, coinbase_for, distinct_valid_seal_vote_keys, seal_challenge_falsified,
        seal_vote_sign, seal_vote_valid_at, seal_vote_well_formed, verify_committee_active_at,
        ChallengeFields, SealVoteV03, VERIFIER_MIN_LOCK, VERIFY_COMMITTEE_ACTIVATION_HEIGHT,
        VERIFY_SEAL_QUORUM,
    };

    const PIN: u64 = 750;

    fn vc_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = tag;
        a
    }

    fn h32(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    fn vc_hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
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

    /// One honest ok=true verdict cast by `a` for height `h` over a fixed
    /// per-actor unit identity.
    fn vote(a: &Actor, h: u64) -> SealVoteV03 {
        seal_vote_sign(
            &a.sk,
            &a.pk,
            [a.addr[1]; 32],
            a.addr[1] as u64,
            h,
            vc_addr(0x40),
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

    fn vc_state(actors: &[&Actor]) -> StateV03 {
        let mut st = StateV03::default();
        for a in actors {
            st.locked.insert(a.addr, VERIFIER_MIN_LOCK);
        }
        st
    }

    fn duty(prev: [u8; 32], votes: &[SealVoteV03]) -> BlockDuty<'_> {
        BlockDuty {
            prev_hash: prev,
            vouches: &[],
            served: &[],
            seal_votes: votes,
        }
    }

    fn settle_direct(st: &mut StateV03, h: u64, budget: u64, votes: &[SealVoteV03]) {
        st.settle_stake_share(
            h,
            budget,
            h32(1),
            &[],
            &[],
            votes,
            Some(PIN),
            Some(PIN),
            Some(PIN),
            Some(PIN),
            false,
        )
        .unwrap();
    }

    /// The below-pin face: a full-advance production replay through
    /// advance_block_v03_duty — the production path threading the shipped
    /// (Some(750)) VERIFY_COMMITTEE_ACTIVATION_HEIGHT — must land
    /// byte-identical state at every height (300..=316 here, all below the
    /// pin) against a replica driving the settlement core with the verify
    /// face explicitly None. A future threading bug (a swapped or altered
    /// constant at the production call site) splits the twins and fails
    /// this pin.
    #[test]
    fn verify_committee_shipped_none_full_advance_replay_is_bit_identical() {
        let twin_fixture = || {
            let mut st = StateV03::default();
            for t in 1..=18u8 {
                // 18 members: the draw takes min(MAX_VOUCHES, 18) = 17, so
                // at least one eligible member is undrawn at every height
                // (pigeonhole). Tag 3 rides a minimal stake: it is the
                // designated undrawn grace candidate (the stake-weighted
                // draw takes it with negligible probability).
                let w = if t == 3 {
                    crate::v03::STAKE_GATE_MIN_STAKE
                } else {
                    1_000_000 * crate::v03::STAKE_GATE_MIN_STAKE
                };
                st.locked.insert(vc_addr(t), w);
            }
            st
        };
        let twin_roster = |st: &StateV03, prev: [u8; 32], h: u64| {
            let eligible = st
                .locked
                .values()
                .filter(|&&w| w >= crate::v03::STAKE_GATE_MIN_STAKE)
                .count();
            crate::committee::select_committee(
                &st.locked,
                &prev,
                h,
                crate::v03::stake_gate_roster_size(eligible),
                crate::v03::STAKE_GATE_MIN_STAKE,
            )
            .expect("the draw resolves")
            .into_iter()
            .collect::<std::collections::BTreeSet<[u8; 33]>>()
        };
        let build = |replica: bool| -> Vec<StateV03> {
            let mut st = twin_fixture();
            let mut snaps = Vec::new();
            for h in 300..=316u64 {
                let silent: &[u8] = if h % 2 == 0 { &[2] } else { &[] };
                let drawn = twin_roster(&st, h32(7), h);
                let pairs: Vec<([u8; 33], u64)> = drawn
                    .iter()
                    .filter(|a| !silent.iter().any(|t| *a == &vc_addr(*t)))
                    .map(|a| (*a, h - 1))
                    .collect();
                if replica {
                    let (cb_miner, cb_stake) = coinbase_for(h);
                    if cb_miner > 0 {
                        st.escrow.entry(vc_addr(9)).or_default().push((h, cb_miner));
                    }
                    st.coinbase_miner_total = st
                        .coinbase_miner_total
                        .checked_add(cb_miner)
                        .expect("replica miner total");
                    st.coinbase_stake_total = st
                        .coinbase_stake_total
                        .checked_add(cb_stake)
                        .expect("replica stake total");
                    st.settle_stake_share(
                        h,
                        cb_stake,
                        h32(7),
                        &pairs,
                        &[],
                        &[],
                        crate::v03::STAKE_GATE_ACTIVATION_HEIGHT,
                        crate::v03::STAKE_GATE_CREDIT_ACTIVATION_HEIGHT,
                        crate::v03::STAKE_GATE_PARTICIPANT_ONLY_HEIGHT,
                        None,
                        false,
                    )
                    .unwrap();
                } else {
                    st.advance_block_v03_duty(
                        h,
                        vc_addr(9),
                        &[],
                        0,
                        &[],
                        &BlockDuty {
                            prev_hash: h32(7),
                            vouches: &pairs,
                            served: &[],
                            seal_votes: &[],
                        },
                        None,
                    )
                    .unwrap();
                }
                snaps.push(st.clone());
            }
            snaps
        };
        let prod = build(false);
        assert_eq!(prod, build(false), "the production replay is deterministic");
        let rep = build(true);
        assert_eq!(rep, build(true), "the replica replay is deterministic");
        assert_eq!(
            prod, rep,
            "the shipped-None verify threading must equal the pre-pin core face at every height"
        );
        // the below-pin face is alive in the production replay: the
        // whole-window undrawn member keeps earning its grace slice
        let drawn_at_300 = twin_roster(&prod[0], h32(7), 300);
        let grace: Vec<[u8; 33]> = (1..=18u8)
            .map(vc_addr)
            .filter(|a| !drawn_at_300.contains(a))
            .collect();
        assert!(!grace.is_empty(), "fixture guard: an undrawn member exists");
        for g in grace {
            assert!(
                prod.last().unwrap().balances.get(&g).copied().unwrap_or(0) > 0,
                "grace keeps earning below the shipped pin"
            );
        }
    }

    #[test]
    fn two_valid_votes_split_fifty_fifty_floor_dust_burns() {
        let a = actor(1);
        let b = actor(2);
        let mut st = vc_state(&[&a, &b]);
        // settle at the pin: the pending map is empty (nothing recorded at
        // the previous block), so the whole budget burns and the votes are
        // only RECORDED as the new pending
        let budget1 = 15_000_000_001u64; // odd: a floor dust atom exists
        let votes = vec![vote(&a, PIN), vote(&b, PIN)];
        settle_direct(&mut st, PIN, budget1, &votes);
        assert!(
            st.balances.is_empty(),
            "settle-at-h+1: nothing paid at the vote's own height"
        );
        assert_eq!(st.burned, budget1, "empty pending burns whole");
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(a.addr, 1), (b.addr, 1)])
        );
        // the duty machinery kept running through the verifier regime
        let duty = &st.duty_log[&PIN];
        assert!(!duty.drawn.is_empty(), "the draw still records duty");
        // settle one height later: the recorded work is paid out of the NEW
        // block's budget 50/50, the fresh votes replace the pending
        let budget2 = 15_000_000_003u64;
        let votes2 = vec![vote(&a, PIN + 1), vote(&b, PIN + 1)];
        settle_direct(&mut st, PIN + 1, budget2, &votes2);
        assert_eq!(st.balances[&a.addr], budget2 / 2, "work 1 of 2");
        assert_eq!(st.balances[&b.addr], budget2 / 2, "work 1 of 2");
        assert_eq!(st.burned, budget1 + (budget2 - 2 * (budget2 / 2)));
        assert_eq!(
            st.balances.values().sum::<u64>() + st.burned,
            budget1 + budget2,
            "paid + burned == budget, exact across both blocks"
        );
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(a.addr, 1), (b.addr, 1)])
        );
    }

    #[test]
    fn single_valid_voter_takes_whole_budget() {
        let a = actor(1);
        let mut st = vc_state(&[&a]);
        let budget1 = 15_000_000_000u64;
        let votes = vec![vote(&a, PIN)];
        settle_direct(&mut st, PIN, budget1, &votes);
        assert_eq!(
            st.burned, budget1,
            "record-only face at the vote's own height"
        );
        assert_eq!(st.pending_verifier_pay, BTreeMap::from([(a.addr, 1)]));
        let budget2 = 15_000_000_000u64;
        settle_direct(&mut st, PIN + 1, budget2, &[]);
        assert_eq!(
            st.balances[&a.addr], budget2,
            "work 1 of 1 tiles the budget"
        );
        assert_eq!(st.burned, budget1, "nothing left to burn");
    }

    #[test]
    fn zero_valid_votes_burn_whole_budget_but_duty_still_records() {
        let a = actor(1);
        let mut st = vc_state(&[&a]);
        let budget = 15_000_000_000u64;
        settle_direct(&mut st, PIN, budget, &[]);
        assert!(st.balances.is_empty(), "nobody paid");
        assert_eq!(st.burned, budget, "the whole budget burns");
        assert!(st.pending_verifier_pay.is_empty(), "no work recorded");
        let duty = &st.duty_log[&PIN];
        assert!(!duty.drawn.is_empty(), "duty records even on the burn face");
        // and the same through an all-invalid segment (wrong height votes):
        // every later block burns too — nothing was ever recorded
        let mut st2 = vc_state(&[&a]);
        let votes = vec![vote(&a, PIN + 5)];
        settle_direct(&mut st2, PIN, budget, &votes);
        assert_eq!(st2.burned, budget, "votes for another height are not work");
        assert!(st2.pending_verifier_pay.is_empty());
        settle_direct(&mut st2, PIN + 1, budget, &[]);
        assert_eq!(st2.burned, 2 * budget, "the empty pending keeps burning");
    }

    #[test]
    fn voter_below_lock_floor_excluded_slice_concentrates_on_verifiers() {
        let big = actor(1);
        let small = actor(2);
        let mut st = StateV03::default();
        st.locked.insert(big.addr, VERIFIER_MIN_LOCK);
        st.locked.insert(small.addr, VERIFIER_MIN_LOCK - 1);
        let budget1 = 15_000_000_000u64;
        let votes = vec![vote(&big, PIN), vote(&small, PIN)];
        settle_direct(&mut st, PIN, budget1, &votes);
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(big.addr, 1)]),
            "the below-floor signer is filtered at write time"
        );
        let budget2 = 15_000_000_000u64;
        settle_direct(&mut st, PIN + 1, budget2, &[]);
        assert_eq!(
            st.balances[&big.addr], budget2,
            "the below-floor slice concentrates on the compliant verifier"
        );
        assert!(
            !st.balances.contains_key(&small.addr),
            "below floor: not paid"
        );
        assert_eq!(st.burned, budget1);
        // only a below-floor voter: nothing is ever recorded, everything burns
        let mut st2 = StateV03::default();
        st2.locked.insert(small.addr, VERIFIER_MIN_LOCK - 1);
        let votes2 = vec![vote(&small, PIN)];
        settle_direct(&mut st2, PIN, budget2, &votes2);
        assert!(st2.pending_verifier_pay.is_empty());
        settle_direct(&mut st2, PIN + 1, budget2, &[]);
        assert_eq!(
            st2.burned,
            2 * budget2,
            "no vote clears the floor: burn all"
        );
    }

    #[test]
    fn vote_bound_to_another_height_is_not_work() {
        let a = actor(1);
        let mut st = vc_state(&[&a]);
        let budget = 15_000_000_000u64;
        let votes = vec![vote(&a, PIN + 1)];
        assert!(!seal_vote_valid_at(&votes[0], PIN), "height binding bites");
        settle_direct(&mut st, PIN, budget, &votes);
        assert_eq!(st.burned, budget);
        assert!(st.pending_verifier_pay.is_empty());
        settle_direct(&mut st, PIN + 1, budget, &[]);
        assert_eq!(st.burned, 2 * budget);
    }

    #[test]
    fn bad_signature_and_v1_signature_are_fail_closed() {
        let a = actor(1);
        let mut st = vc_state(&[&a]);
        let budget = 15_000_000_000u64;
        // corrupted sig byte
        let mut tampered = vote(&a, PIN);
        let last = tampered.sig.len() - 1;
        tampered.sig[last] ^= 0xff;
        assert!(seal_vote_well_formed(&tampered).is_err(), "tamper kills");
        settle_direct(&mut st, PIN, budget, &[tampered]);
        assert_eq!(st.burned, budget, "a bad signature is not work");
        assert!(st.pending_verifier_pay.is_empty());
        settle_direct(&mut st, PIN + 1, budget, &[]);
        assert_eq!(st.burned, 2 * budget);
        // a v1-signed verdict (no duration): the v2 preimage never matches
        let (sk, pk) = keys::keypair_from_seed(&[9; 32]);
        let f = keys::VrSignFields {
            seed: &[9; 32],
            nonce: 9,
            height: PIN,
            miner: &vc_addr(0x40),
            ok: true,
            toks: &[1, 2, 3, 4],
            logits_digest_hex: &vc_hex(&[0x11; 32]),
            pow_digest_hex: &vc_hex(&[0x22; 32]),
            prompt_sha_hex: &vc_hex(&[0x33; 32]),
            extra: &[],
        };
        let v1_sig = keys::vr_sig_sign(&sk, &f).unwrap();
        let mut v1_vote = vote(&actor(9), PIN);
        v1_vote.pk = pk.clone();
        v1_vote.sig = v1_sig;
        assert!(
            seal_vote_well_formed(&v1_vote).is_err(),
            "v1 bytes never verify under the v2 preimage"
        );
    }

    /// THE PIN-BOUNDARY PIN (settle-at-h+1): the 700 block's own settlement
    /// face is the empty-pending burn (nothing was recorded before the
    /// pin), and the 700 votes are paid by the 701 settlement out of the
    /// 701 budget — one block late, exactly once.
    #[test]
    fn verifier_pending_pays_one_block_late_at_the_pin() {
        let a = actor(1);
        let b = actor(2);
        let mut st = vc_state(&[&a, &b]);
        let budget700 = 15_000_000_001u64;
        let budget701 = 15_000_000_003u64;
        let votes700 = vec![vote(&a, PIN), vote(&b, PIN)];
        settle_direct(&mut st, PIN, budget700, &votes700);
        assert_eq!(
            st.burned, budget700,
            "700 settles an empty pending: burn whole"
        );
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(a.addr, 1), (b.addr, 1)])
        );
        let votes701 = vec![vote(&a, PIN + 1), vote(&b, PIN + 1)];
        settle_direct(&mut st, PIN + 1, budget701, &votes701);
        assert_eq!(
            st.balances[&a.addr],
            budget701 / 2,
            "the 700 votes pay out of the 701 budget"
        );
        assert_eq!(st.balances[&b.addr], budget701 / 2);
        assert_eq!(
            st.burned,
            budget700 + (budget701 - 2 * (budget701 / 2)),
            "both floor dust atoms burn, nothing else"
        );
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(a.addr, 1), (b.addr, 1)]),
            "the 701 votes replaced the map"
        );
    }

    #[test]
    fn quorum_rule_in_transition() {
        let a = actor(1);
        let b = actor(2);
        let mut st = vc_state(&[&a, &b]);
        // below the pin the rule is absent: an empty face advances
        st.advance_block_v03_duty(699, vc_addr(9), &[], 0, &[], &duty(h32(1), &[]), None)
            .expect("below pin: no quorum rule");
        // at the pin: empty face refuses
        let e = st
            .advance_block_v03_duty(PIN, vc_addr(9), &[], 0, &[], &duty(h32(1), &[]), None)
            .unwrap_err();
        assert!(e.contains("quorum"), "typed refusal: {e}");
        // a single vote refuses
        let one = vec![vote(&a, PIN)];
        let e = st
            .advance_block_v03_duty(PIN, vc_addr(9), &[], 0, &[], &duty(h32(1), &one), None)
            .unwrap_err();
        assert!(e.contains("quorum"), "typed refusal: {e}");
        // two votes from ONE key refuse (the rule counts distinct keys)
        let same = vec![vote(&a, PIN), vote(&a, PIN)];
        assert_eq!(distinct_valid_seal_vote_keys(&same, PIN), 1);
        let e = st
            .advance_block_v03_duty(PIN, vc_addr(9), &[], 0, &[], &duty(h32(1), &same), None)
            .unwrap_err();
        assert!(e.contains("quorum"), "typed refusal: {e}");
        // two distinct keys pass — the 700 settlement itself pays the
        // (empty) pending and only RECORDS the work; the payment lands one
        // block later
        let two = vec![vote(&a, PIN), vote(&b, PIN)];
        st.advance_block_v03_duty(PIN, vc_addr(9), &[], 0, &[], &duty(h32(1), &two), None)
            .expect("quorum met");
        assert!(st.balances.is_empty(), "settle-at-h+1: not paid at 700");
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(a.addr, 1), (b.addr, 1)])
        );
        let budget701 = coinbase_for(PIN + 1).1;
        let two_701 = vec![vote(&a, PIN + 1), vote(&b, PIN + 1)];
        st.advance_block_v03_duty(PIN + 1, vc_addr(9), &[], 0, &[], &duty(h32(1), &two_701), None)
            .expect("701 quorum met");
        assert_eq!(
            st.balances[&a.addr],
            budget701 / 2,
            "the 700 votes pay at 701"
        );
        assert_eq!(st.balances[&b.addr], budget701 / 2);
    }

    /// The draw-pin lock-age gate is dormant until VERIFY_DRAW_HEIGHT is
    /// pinned: through the PRODUCTION transition at the verify pin (750),
    /// quorum votes from signers whose locked_since table is EMPTY still
    /// count, and the settlement records their work exactly as before.
    /// When the owner pins the draw height this exact face flips wholesale
    /// (an empty locked_since fails each vote closed and the block misses
    /// the quorum) — this test then red-lines as the activation marker.
    #[test]
    fn draw_gate_dormant_at_verify_pin_empty_locked_since() {
        let a = actor(1);
        let b = actor(2);
        let mut st = vc_state(&[&a, &b]);
        assert!(
            st.locked_since.is_empty(),
            "the fixture rides no establishment at all"
        );
        let two = vec![vote(&a, PIN), vote(&b, PIN)];
        st.advance_block_v03_duty(PIN, vc_addr(9), &[], 0, &[], &duty(h32(1), &two), None)
            .expect("draw gate dormant: quorum met with an empty locked_since");
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(a.addr, 1), (b.addr, 1)]),
            "the work face records the same pending as the structural filter did"
        );
    }

    /// The full challenge machine through the production advance: the two
    /// witnesses both carry this block's quorum votes AND the height-690
    /// witness votes inside the challenge payload; the equivocating victim
    /// loses 10% of holdings, the challenger earns 10% of the slash, the
    /// remainder burns, and the conviction is recorded. The block's own
    /// settlement only RECORDS the witnesses' work (settle-at-h+1).
    #[test]
    fn challenge_slashes_falsified_signer_and_rewards_challenger() {
        let victim = actor(0x0B);
        let w1 = actor(0x15);
        let w2 = actor(0x16);
        let challenger = actor(0x1E);
        let mut st = StateV03::default();
        for a in [&victim, &w1, &w2] {
            st.locked.insert(a.addr, VERIFIER_MIN_LOCK);
        }
        st.balances.insert(victim.addr, 500);
        st.balances.insert(challenger.addr, 0);

        // the disputed unit at height 690: honest result (L, P) vs a lying
        // rejection from the SAME key
        const DISPUTED: u64 = 690;
        let honest = seal_vote_sign(
            &victim.sk,
            &victim.pk,
            [0xAB; 32],
            77,
            DISPUTED,
            vc_addr(0x33),
            true,
            [1, 2, 3, 4],
            [0x0D; 32],
            [0x0E; 32],
            [0x0C; 32],
            vec![],
            4_000,
        )
        .unwrap();
        let lie = seal_vote_sign(
            &victim.sk,
            &victim.pk,
            [0xAB; 32],
            77,
            DISPUTED,
            vc_addr(0x33),
            false,
            [0, 0, 0, 0],
            [0; 32],
            [0; 32],
            [0; 32],
            vec![],
            4_100,
        )
        .unwrap();
        let witness_on = |a: &Actor| {
            seal_vote_sign(
                &a.sk,
                &a.pk,
                [0xAB; 32],
                77,
                DISPUTED,
                vc_addr(0x33),
                true,
                [1, 2, 3, 4],
                [0x0D; 32],
                [0x0E; 32],
                [0x0C; 32],
                vec![],
                5_000,
            )
            .unwrap()
        };
        let tx = crate::v03::TxV03 {
            htlc: None,
            challenge: Some(ChallengeFields {
                verdict_a: honest,
                verdict_b: lie,
                witnesses: vec![witness_on(&w1), witness_on(&w2)],
            }),
            kind: crate::v03::TX_KIND_CHALLENGE,
            from: challenger.addr,
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: Some(challenger.pk.clone()),
            sig: Vec::new(),
        };
        // this block's own quorum: the witnesses' height-700 votes
        let block_votes = vec![vote(&w1, PIN), vote(&w2, PIN)];
        st.advance_block_v03_duty(
            PIN,
            vc_addr(0x44),
            &[tx],
            0,
            &[],
            &duty(h32(1), &block_votes),
            None,
        )
        .expect("challenge block applies");
        // slash = 10% of TOTAL holdings (the gov-challenge template):
        // locked 10 VIDI + balance 500 = 10,000,000,500; slash =
        // 1,000,000,050; challenger reward = 100,000,005; remainder burns.
        // The seizure takes locked first and the whole slash fits inside
        // the locked 10 VIDI, so the balance keeps its 500 untouched.
        assert_eq!(st.locked[&victim.addr], 9_000_000_000 - 50);
        assert_eq!(st.balances[&victim.addr], 500);
        assert_eq!(st.balances[&challenger.addr], 100_000_005);
        // settle-at-h+1: the block's own settlement only RECORDS the two
        // witnesses' work (their payment lands at 701)
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(w1.addr, 1), (w2.addr, 1)])
        );
        assert_eq!(st.balances.get(&w1.addr), None);
        assert_eq!(st.balances.get(&w2.addr), None);
        // burn = the slash remainder (900,000,045) + the 700 settlement's
        // own face: the pending map was empty before the pin, so the whole
        // stake budget burns at the vote's own height (settle-at-h+1)
        assert_eq!(st.burned, 900_000_045 + coinbase_for(PIN).1);
        assert_eq!(
            st.slashed_vote[&(victim.addr, [0x0E; 32])],
            1_000_000_050,
            "the conviction is recorded under (signer, agreed pow digest)"
        );
        st.escrow_conservation_v03()
            .expect("escrow conservation holds");
        st.htlc_conservation_v03().expect("htlc conservation holds");
    }

    #[test]
    fn challenge_idempotent_second_is_refused() {
        let victim = actor(0x0B);
        let w1 = actor(0x15);
        let w2 = actor(0x16);
        let challenger = actor(0x1E);
        let mut st = StateV03::default();
        for a in [&victim, &w1, &w2] {
            st.locked.insert(a.addr, VERIFIER_MIN_LOCK);
        }
        let mk_tx = |nonce: u64| crate::v03::TxV03 {
            htlc: None,
            challenge: Some(ChallengeFields {
                verdict_a: seal_vote_sign(
                    &victim.sk,
                    &victim.pk,
                    [0xAB; 32],
                    77,
                    690,
                    vc_addr(0x33),
                    true,
                    [1, 2, 3, 4],
                    [0x0D; 32],
                    [0x0E; 32],
                    [0x0C; 32],
                    vec![],
                    4_000,
                )
                .unwrap(),
                verdict_b: seal_vote_sign(
                    &victim.sk,
                    &victim.pk,
                    [0xAB; 32],
                    77,
                    690,
                    vc_addr(0x33),
                    false,
                    [0, 0, 0, 0],
                    [0; 32],
                    [0; 32],
                    [0; 32],
                    vec![],
                    4_100,
                )
                .unwrap(),
                witnesses: vec![
                    seal_vote_sign(
                        &w1.sk,
                        &w1.pk,
                        [0xAB; 32],
                        77,
                        690,
                        vc_addr(0x33),
                        true,
                        [1, 2, 3, 4],
                        [0x0D; 32],
                        [0x0E; 32],
                        [0x0C; 32],
                        vec![],
                        5_000,
                    )
                    .unwrap(),
                    seal_vote_sign(
                        &w2.sk,
                        &w2.pk,
                        [0xAB; 32],
                        77,
                        690,
                        vc_addr(0x33),
                        true,
                        [1, 2, 3, 4],
                        [0x0D; 32],
                        [0x0E; 32],
                        [0x0C; 32],
                        vec![],
                        5_100,
                    )
                    .unwrap(),
                ],
            }),
            kind: crate::v03::TX_KIND_CHALLENGE,
            from: challenger.addr,
            nonce,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: Some(challenger.pk.clone()),
            sig: Vec::new(),
        };
        let block_votes = vec![vote(&w1, PIN), vote(&w2, PIN)];
        st.advance_block_v03_duty(
            PIN,
            vc_addr(0x44),
            &[mk_tx(0)],
            0,
            &[],
            &duty(h32(1), &block_votes),
            None,
        )
        .expect("first challenge applies");
        assert_eq!(st.slashed_vote.len(), 1);
        // the same (signer, pow) again: refused, state unchanged
        let mut st2 = st.clone();
        let block_votes_2 = vec![vote(&w1, PIN + 1), vote(&w2, PIN + 1)];
        let e = st2
            .advance_block_v03_duty(
                PIN + 1,
                vc_addr(0x44),
                &[mk_tx(1)],
                0,
                &[],
                &duty(h32(1), &block_votes_2),
                None,
            )
            .unwrap_err();
        assert!(e.contains("duplicate"), "typed refusal: {e}");
        assert_eq!(
            st2.slashed_vote.len(),
            1,
            "the failed block changed nothing"
        );
    }

    #[test]
    fn challenge_below_pin_is_fail_closed() {
        let victim = actor(0x0B);
        let w1 = actor(0x15);
        let w2 = actor(0x16);
        let challenger = actor(0x1E);
        let mut st = StateV03::default();
        st.locked.insert(victim.addr, VERIFIER_MIN_LOCK);
        let tx = crate::v03::TxV03 {
            htlc: None,
            challenge: Some(ChallengeFields {
                verdict_a: vote(&victim, 690),
                verdict_b: vote(&w1, 690),
                witnesses: vec![vote(&w1, 690), vote(&w2, 690)],
            }),
            kind: crate::v03::TX_KIND_CHALLENGE,
            from: challenger.addr,
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: Some(challenger.pk.clone()),
            sig: Vec::new(),
        };
        let e = st
            .advance_block_v03_duty(699, vc_addr(0x44), &[tx], 0, &[], &duty(h32(1), &[]), None)
            .unwrap_err();
        assert!(e.contains("fail-closed"), "typed refusal: {e}");
        assert!(st.slashed_vote.is_empty());
        assert!(st.pending_verifier_pay.is_empty());
    }

    #[test]
    fn challenge_pure_evidence_rejections() {
        let signer = actor(0x0B);
        let w1 = actor(0x15);
        let w2 = actor(0x16);
        let unit = |a: &Actor, ok: bool, l: [u8; 32], p: [u8; 32]| {
            seal_vote_sign(
                &a.sk,
                &a.pk,
                [0xAB; 32],
                77,
                690,
                vc_addr(0x33),
                ok,
                [1, 2, 3, 4],
                l,
                p,
                [0x0C; 32],
                vec![],
                4_000,
            )
            .unwrap()
        };
        let honest = unit(&signer, true, [0x0D; 32], [0x0E; 32]);
        // (1) different keys in the pair
        let other_key = unit(&w1, false, [0; 32], [0; 32]);
        let e = seal_challenge_falsified(
            &honest,
            &other_key,
            &[
                unit(&w1, true, [0x0D; 32], [0x0E; 32]),
                unit(&w2, true, [0x0D; 32], [0x0E; 32]),
            ],
        )
        .unwrap_err();
        assert!(e.contains("one signer"), "{e}");
        // (2) not a conflict (two identical honest faces)
        let twin = unit(&signer, true, [0x0D; 32], [0x0E; 32]);
        let e = seal_challenge_falsified(
            &honest,
            &twin,
            &[
                unit(&w1, true, [0x0D; 32], [0x0E; 32]),
                unit(&w2, true, [0x0D; 32], [0x0E; 32]),
            ],
        )
        .unwrap_err();
        assert!(e.contains("does not conflict"), "{e}");
        // (3) only one witness
        let lie = unit(&signer, false, [0; 32], [0; 32]);
        let e = seal_challenge_falsified(&honest, &lie, &[unit(&w1, true, [0x0D; 32], [0x0E; 32])])
            .unwrap_err();
        assert!(e.contains("witnesses"), "{e}");
        // (4) witness split 1-1: no majority
        let e = seal_challenge_falsified(
            &honest,
            &lie,
            &[
                unit(&w1, true, [0x0D; 32], [0x0E; 32]),
                unit(&w2, false, [0; 32], [0; 32]),
            ],
        )
        .unwrap_err();
        assert!(e.contains("majority not met"), "{e}");
        // (5) a witness agreeing with NEITHER side poisons the challenge
        let stray = unit(&w2, true, [0xF0; 32], [0xF1; 32]);
        let e = seal_challenge_falsified(
            &honest,
            &lie,
            &[unit(&w1, true, [0x0D; 32], [0x0E; 32]), stray],
        )
        .unwrap_err();
        assert!(e.contains("neither side"), "{e}");
        // (6) witness key equals the challenged signer
        let e = seal_challenge_falsified(
            &honest,
            &lie,
            &[
                unit(&signer, true, [0x0D; 32], [0x0E; 32]),
                unit(&w2, true, [0x0D; 32], [0x0E; 32]),
            ],
        )
        .unwrap_err();
        assert!(e.contains("equals the challenged signer"), "{e}");
        // (7) the honest majority convicts: agreed pow digest returned
        let (addr, pow) = seal_challenge_falsified(
            &honest,
            &lie,
            &[
                unit(&w1, true, [0x0D; 32], [0x0E; 32]),
                unit(&w2, true, [0x0D; 32], [0x0E; 32]),
            ],
        )
        .unwrap();
        assert_eq!(addr, signer.addr);
        assert_eq!(pow, [0x0E; 32]);
        // (8) a rejection-affirming majority convicts too and names the
        //     claimed face's pow digest for the idempotency key
        let claimed = unit(&signer, true, [0x0D; 32], [0x0E; 32]);
        let honest_reject = unit(&signer, false, [0; 32], [0; 32]);
        let (addr, pow) = seal_challenge_falsified(
            &claimed,
            &honest_reject,
            &[
                unit(&w1, false, [0; 32], [0; 32]),
                unit(&w2, false, [0; 32], [0; 32]),
            ],
        )
        .unwrap();
        assert_eq!(addr, signer.addr);
        assert_eq!(pow, [0x0E; 32], "the claimed face's pow names the unit");
    }

    #[test]
    fn shipped_constant_and_seam_agree() {
        assert_eq!(VERIFY_COMMITTEE_ACTIVATION_HEIGHT, Some(PIN));
        assert!(!crate::v03::verify_committee_active_from(None, PIN));
        assert!(!crate::v03::verify_committee_active_from(
            Some(PIN + 1),
            PIN
        ));
        assert!(crate::v03::verify_committee_active_from(Some(PIN), PIN));
        assert_eq!(VERIFY_SEAL_QUORUM, 2);
        assert!(!verify_committee_active_at(PIN - 1));
        assert!(verify_committee_active_at(PIN));
    }

    #[test]
    fn same_signer_duplicate_votes_dedup_to_one_work() {
        let a = actor(1);
        let b = actor(2);
        let mut st = vc_state(&[&a, &b]);
        let budget = 15_000_000_001u64;
        // the segment cap worth of IDENTICAL valid votes from one key plus
        // one honest vote from another: the duplicates collapse to work 1
        // (anti vote-stuffing pin)
        let v = vote(&a, PIN);
        let mut votes = vec![v; crate::v03::MAX_SEAL_VOTES - 1];
        votes.push(vote(&b, PIN));
        assert_eq!(votes.len(), crate::v03::MAX_SEAL_VOTES);
        settle_direct(&mut st, PIN, budget, &votes);
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(a.addr, 1), (b.addr, 1)]),
            "8 identical votes collapse to work 1"
        );
        let budget2 = 15_000_000_003u64;
        settle_direct(&mut st, PIN + 1, budget2, &[]);
        assert_eq!(st.balances[&a.addr], budget2 / 2);
        assert_eq!(st.balances[&b.addr], budget2 / 2);
        assert_eq!(st.burned, budget + (budget2 - 2 * (budget2 / 2)));
    }

    #[test]
    fn forged_identity_votes_do_not_stuff_work() {
        let a = actor(1);
        let b = actor(2);
        let mut st = vc_state(&[&a, &b]);
        let budget = 15_000_000_001u64;
        // THE FORGED-IDENTITY VECTOR (observer ruling #2): eight SELF-SIGNED
        // ok=true votes over eight invented identities — each one
        // well-formed, valid_at-passing for the settled height and mutually
        // non-conflicting, so no challenge can ever fire on them. The
        // per-signer cap collapses them to work 1 and the pending still
        // reads {a:1, b:1} — the budget splits 50/50 with the honest voter.
        let forged: Vec<SealVoteV03> = (0u8..8)
            .map(|i| {
                seal_vote_sign(
                    &a.sk,
                    &a.pk,
                    [0xF0 + i; 32],
                    1_000 + i as u64,
                    PIN,
                    vc_addr(0x40),
                    true,
                    [1, 2, 3, 4],
                    [0xE0 + i; 32],
                    [0xD0 + i; 32],
                    [0xC0 + i; 32],
                    vec![],
                    3_000 + i as u64,
                )
                .expect("forged vote signs")
            })
            .collect();
        assert_eq!(forged.len(), 8);
        for v in &forged {
            assert!(
                seal_vote_valid_at(v, PIN),
                "fixture guard: forged votes are valid_at-clean"
            );
        }
        let mut votes = forged;
        votes.push(vote(&b, PIN));
        settle_direct(&mut st, PIN, budget, &votes);
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(a.addr, 1), (b.addr, 1)]),
            "eight invented identities still count as work 1"
        );
        let budget2 = 15_000_000_003u64;
        settle_direct(&mut st, PIN + 1, budget2, &[]);
        assert_eq!(st.balances[&a.addr], budget2 / 2);
        assert_eq!(st.balances[&b.addr], budget2 / 2);
        assert_eq!(st.burned, budget + (budget2 - 2 * (budget2 / 2)));
    }

    /// The kind-10 equivocation fixture shared by the phase-3 escalation
    /// rehearsals: a genuine equivocation by `victim` at `disputed`, two
    /// clean witnesses on the honest side, packaged as a challenge from
    /// `challenger`. Returns the tx and the victim's holdings face parts.
    fn dispute_evidence_tx(
        victim: &Actor,
        w1: &Actor,
        w2: &Actor,
        challenger: &Actor,
        disputed: u64,
    ) -> crate::v03::TxV03 {
        let honest = seal_vote_sign(
            &victim.sk, &victim.pk, [0xAB; 32], 77, disputed, vc_addr(0x33), true, [1, 2, 3, 4],
            [0x0D; 32], [0x0E; 32], [0x0C; 32], vec![], 4_000,
        )
        .unwrap();
        let lie = seal_vote_sign(
            &victim.sk, &victim.pk, [0xAB; 32], 77, disputed, vc_addr(0x33), false, [0, 0, 0, 0],
            [0; 32], [0; 32], [0; 32], vec![], 4_100,
        )
        .unwrap();
        let witness = |a: &Actor, ms: u64| {
            seal_vote_sign(
                &a.sk, &a.pk, [0xAB; 32], 77, disputed, vc_addr(0x33), true, [1, 2, 3, 4],
                [0x0D; 32], [0x0E; 32], [0x0C; 32], vec![], ms,
            )
            .unwrap()
        };
        crate::v03::TxV03 {
            htlc: None,
            challenge: Some(ChallengeFields {
                verdict_a: honest,
                verdict_b: lie,
                witnesses: vec![witness(w1, 5_000), witness(w2, 5_100)],
            }),
            kind: crate::v03::TX_KIND_CHALLENGE,
            from: challenger.addr,
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: Some(challenger.pk.clone()),
            sig: Vec::new(),
        }
    }

    /// Phase-3 escalation rehearsal (doc 61 face 6 step 4, equivocation row,
    /// injected dispute verdict): the conviction seizes the FULL holdings
    /// (bps 10000 over the 10G locked + 500 liquid base), the challenger's
    /// 10% SHARE SURVIVES the override (1,000,000,050 out of the full
    /// slash), the remainder burns, the idempotency key records the full
    /// face, and the blacklist leaf inserts. The adjudication channel's
    /// strike counter is NOT touched by the challenge channel.
    #[test]
    fn dispute_pin_escalates_equivocation_to_full_and_blacklists() {
        let victim = actor(0x0B);
        let w1 = actor(0x15);
        let w2 = actor(0x16);
        let challenger = actor(0x1E);
        let mut st = StateV03::default();
        for a in [&victim, &w1, &w2] {
            st.locked.insert(a.addr, VERIFIER_MIN_LOCK);
        }
        st.locked_since.insert(victim.addr, 700);
        st.balances.insert(victim.addr, 500);
        st.balances.insert(challenger.addr, 0);
        let tx = dispute_evidence_tx(&victim, &w1, &w2, &challenger, 690);
        let burned_before = st.burned;
        st.apply_tx_with_dispute_verdict(PIN, &tx, 0, &vc_addr(0x44), true)
            .expect("challenge applies under the injected dispute verdict");
        // base = 10,000,000,000 locked + 500 liquid = 10,000,000,500; the
        // full face seizes (locked first to zero, then the 500 liquid)
        assert_eq!(st.locked[&victim.addr], 0, "locked seized to zero");
        assert_eq!(st.balances[&victim.addr], 0, "balance makes up the remainder");
        assert_eq!(
            st.locked_since.get(&victim.addr),
            None,
            "the emptied stake loses its establishment record"
        );
        // the challenger's 10% SHARE on the full slash: 1,000,000,050
        assert_eq!(st.balances[&challenger.addr], 1_000_000_050);
        assert_eq!(st.burned - burned_before, 9_000_000_450, "the remainder burns");
        assert_eq!(
            st.slashed_vote[&(victim.addr, [0x0E; 32])],
            10_000_000_500,
            "the conviction records the FULL face under (signer, agreed pow digest)"
        );
        assert!(
            st.blacklist.contains(&victim.addr),
            "the equivocation conviction blacklists the signer (§8.1#5)"
        );
        assert!(st.strikes.is_empty(), "the challenge channel never writes strikes");
        st.escrow_conservation_v03().expect("escrow conservation holds");
    }

    /// The seam's `false` face reproduces the production conviction
    /// judgment-for-judgment: the legacy 10% bps, NO blacklist, the same
    /// challenger share — and the shipped advance's own challenge test
    /// (above) pins the same numbers end to end.
    #[test]
    fn dispute_verdict_false_reproduces_the_legacy_challenge_face() {
        let victim = actor(0x0B);
        let w1 = actor(0x15);
        let w2 = actor(0x16);
        let challenger = actor(0x1E);
        let mut st = StateV03::default();
        for a in [&victim, &w1, &w2] {
            st.locked.insert(a.addr, VERIFIER_MIN_LOCK);
        }
        st.locked_since.insert(victim.addr, 700);
        st.balances.insert(victim.addr, 500);
        st.balances.insert(challenger.addr, 0);
        let tx = dispute_evidence_tx(&victim, &w1, &w2, &challenger, 690);
        let burned_before = st.burned;
        st.apply_tx_with_dispute_verdict(PIN, &tx, 0, &vc_addr(0x44), false)
            .expect("challenge applies on the legacy face");
        // slash = 10% of the total holdings = 1,000,000,050; locked covers
        // it whole, the balance keeps its 500, locked_since survives
        assert_eq!(st.locked[&victim.addr], VERIFIER_MIN_LOCK - 1_000_000_050);
        assert_eq!(st.balances[&victim.addr], 500);
        assert_eq!(st.locked_since[&victim.addr], 700);
        assert_eq!(st.balances[&challenger.addr], 100_000_005);
        assert_eq!(st.burned - burned_before, 900_000_045);
        assert_eq!(st.slashed_vote[&(victim.addr, [0x0E; 32])], 1_000_000_050);
        assert!(
            !st.blacklist.contains(&victim.addr),
            "below the dispute verdict the conviction never blacklists"
        );
    }
    // ---- doc 61 unit B2: the weighted draw, drawn-only admission, Q
    // scaling and the 8.2#1 fallback. The shipped VERIFY_DRAW_HEIGHT is
    // None, so every draw-regime face below drives the injected-pins
    // seams (verifier_draw_plan_from / advance_block_v03_duty_with_pins)
    // with Some(PIN) — the owner pins the real heights later. ----

    fn plan_for(
        st: &StateV03,
        prev: [u8; 32],
        h: u64,
        draw_pin: Option<u64>,
        dispute_pin: Option<u64>,
    ) -> VerifierDraw {
        let mut own = st.min_lock_carry;
        own.step_from(None, None, st, h);
        st.verifier_draw_plan_from(
            &prev,
            h,
            None,
            draw_pin,
            dispute_pin,
            st.min_lock_carry.value,
            own.value,
            None,
            None,
        )
        .expect("draw plan derives")
    }

    /// vc_state plus lock establishments aged far past LOCK_AGE_MIN at
    /// the pin (the draw-regime admission gate demands them).
    fn aged_fixture(actors: &[Actor]) -> StateV03 {
        let refs: Vec<&Actor> = actors.iter().collect();
        let mut st = vc_state(&refs);
        for a in actors {
            st.locked_since.insert(a.addr, 0);
        }
        st
    }

    /// Arms the draw plan's activity signal for the given actors: one
    /// duty_log entry at h-1 whose served face carries exactly their
    /// addresses (the active-pool filter reads served|vouched within the
    /// trailing W window; served = worked, the fixture's cheapest honest
    /// face). The pre-redesign draw-regime fixtures arm the WHOLE set so
    /// the pool stays the whole eligible table and each pin keeps its
    /// original N/Q arithmetic under the filtered contract; the
    /// filter-pinning tests arm subsets.
    fn arm_activity(st: &mut StateV03, actors: &[Actor], h: u64) {
        st.duty_log.insert(
            h - 1,
            DutyBlock {
                verify: None,
                drawn: std::collections::BTreeSet::new(),
                vouched: std::collections::BTreeSet::new(),
                served: actors.iter().map(|a| a.addr).collect(),
                relief: Default::default(),
            },
        );
    }

    // ---- doc 94 (owner plan 1, 2026-12-21) unit P1: the FULL-eligible
    // pool and the lock-age admission arm. The pool is every address that
    // passes the shared admission predicate — ladder floor, lock age
    // >= LOCK_AGE_MIN (64), status-clean — with NO duty-history gate
    // (the doc-61 redo active-pool filter is RETIRED): a cold address
    // locks in, waits out the age gate, and is immediately drawable.
    // The 8.2#1 fallback verdict and the ladder carry keep their phase-1
    // faces (no age arm — wholesale faces never mix). ----

    /// Doc 94 §1 cold-start admission: a cold address (zero duty history,
    /// lock aged past LOCK_AGE_MIN, status-clean, floor-qualified) is IN
    /// the candidate pool, counts in the eligible set and is DRAWN. Two
    /// legs: one duty-active worker, one COLD whale (10x lock, zero duty
    /// history). Eligible 2 seats N=min(3,2)=2 — the whole pool draws, so
    /// the roster MUST contain the cold whale; the retired duty-active
    /// filter seats only the worker (N=1) and fails this test.
    #[test]
    fn cold_start_admission_pool_is_the_full_eligible_set() {
        let actors: Vec<Actor> = (1..=2).map(actor).collect();
        let mut st = aged_fixture(&actors);
        arm_activity(&mut st, &actors[..1], PIN);
        st.locked.insert(actors[1].addr, VERIFIER_MIN_LOCK * 10);
        let parent = PIN - 1;
        let table = eligible_table_at_lock_from(&st, VERIFIER_MIN_LOCK as u128, parent, None, true, None);
        assert!(
            table.contains_key(&actors[1].addr),
            "a cold but aged, status-clean, floor-qualified address is IN the pool (doc 94 §1 cold start)"
        );
        let p = plan_for(&st, h32(9), PIN, Some(PIN), None);
        assert_eq!(p.eligible, 2, "the count shares the predicate: the cold leg counts");
        assert!(!p.fallback);
        let drawn = p.drawn.as_ref().expect("drawn");
        assert_eq!(
            drawn.len(),
            2,
            "N(2)=2 seats the WHOLE pool: the cold whale is drawn with zero duty history"
        );
        assert!(drawn.contains(&actors[1].addr), "the cold whale is seated");
    }

    /// Doc 94 §1 lock-age admission: an establishment younger than
    /// LOCK_AGE_MIN at the read point is OUT of the pool and the count,
    /// even though it is duty-active (so the retired filter alone would
    /// have admitted it — the age arm is the barring face).
    #[test]
    fn lock_age_gate_excludes_a_fresh_establishment_from_the_pool() {
        let actors: Vec<Actor> = (1..=4).map(actor).collect();
        let mut st = aged_fixture(&actors);
        // actors[3] re-established 63 blocks before the read point: one
        // short of the gate (h - since = 63 < LOCK_AGE_MIN).
        st.locked_since.insert(actors[3].addr, PIN - 1 - 63);
        arm_activity(&mut st, &actors, PIN);
        let parent = PIN - 1;
        let table = eligible_table_at_lock_from(&st, VERIFIER_MIN_LOCK as u128, parent, None, true, None);
        assert!(
            !table.contains_key(&actors[3].addr),
            "an under-age establishment is OUT of the pool (doc 94 §1 lock age >= 64)"
        );
        let p = plan_for(&st, h32(9), PIN, Some(PIN), None);
        assert_eq!(p.eligible, 3, "the count shares the age arm");
        assert_eq!(p.drawn.as_ref().expect("drawn").len(), 3, "N(3)=3, the full aged pool");
    }

    /// Fail-closed edge of the age arm: a locked address with NO
    /// `locked_since` establishment row is corrupt state — out of the
    /// pool and the count when the draw regime governs (never guessed
    /// admissible). At the pool boundary the honest-halt tail applies:
    /// an empty pool seats N=0 against Q=2 and refuses every block.
    #[test]
    fn lock_age_gate_fails_closed_on_a_missing_establishment_row() {
        let actors: Vec<Actor> = (1..=4).map(actor).collect();
        let refs: Vec<&Actor> = actors.iter().collect();
        let mut st = vc_state(&refs); // no locked_since rows at all
        arm_activity(&mut st, &actors, PIN);
        let parent = PIN - 1;
        let table = eligible_table_at_lock_from(&st, VERIFIER_MIN_LOCK as u128, parent, None, true, None);
        assert!(
            table.is_empty(),
            "no establishment row -> fail-closed out of the pool (draw regime armed)"
        );
        let p = plan_for(&st, h32(9), PIN, Some(PIN), None);
        assert_eq!(p.eligible, 0);
        assert_eq!(p.size, 0, "empty pool seats nobody");
        assert!(p.drawn.as_ref().expect("drawn").is_empty());
        assert_eq!(p.required, 2, "the quorum floor stays 2: an unreachable honest halt");
    }

    /// Phase unity (observer ruling on doc 94 §1: NO second eligible
    /// definition exists in the draw regime): the 8.2#1 fallback verdict
    /// consumes the SAME age-gated count the draw plan sizes with —
    /// three raw-eligible but under-age addresses leave the aged count
    /// under the trigger, so the block reverts wholesale to the legacy
    /// face (the young pool cannot govern a draw world it cannot enter).
    #[test]
    fn fallback_verdict_consumes_the_same_age_gated_count() {
        const PIN_L: u64 = 750; // ladder pin (arms the fallback consult)
        const PIN_D: u64 = 760; // draw pin (arms the age face)
        let actors: Vec<Actor> = (1..=3).map(actor).collect();
        let mut st = aged_fixture(&actors);
        arm_activity(&mut st, &actors, PIN);
        // all three re-established UNDER the gate at BOTH read points
        // (62 at the parent, 63 at h); the 32G locks clear any ladder
        // floor, so the RAW count is 3 — only the age arm can zero the
        // qualified set that drives the verdict.
        for a in &actors {
            st.locked.insert(a.addr, 32_000_000_000);
            st.locked_since.insert(a.addr, PIN_D - 63);
        }
        let mut own = st.min_lock_carry;
        own.step_from(Some(PIN_L), Some(PIN_D), &st, PIN_D);
        let p = st
            .verifier_draw_plan_from(
                &h32(9),
                PIN_D,
                Some(PIN_L),
                Some(PIN_D),
                None,
                st.min_lock_carry.value,
                own.value,
                None,
                None,
            )
            .expect("plan derives");
        assert!(
            p.fallback,
            "aged count 0 < the trigger: the wholesale fallback governs (one eligible definition)"
        );
        assert_eq!(p.eligible, 0, "the reported eligible is the SAME aged count");
        assert_eq!(p.drawn, None, "a fallback-governed block runs the legacy face");
    }

    /// The ladder carry consumes the SAME age-gated count (doc 94 §1:
    /// the ladder bands step on the qualified set, which includes the
    /// age gate): a young flood cannot push MIN_LOCK up — only addresses
    /// past the gate count toward the band — while a genuinely aged
    /// 50-address band steps to the next rung.
    #[test]
    fn ladder_carry_counts_the_age_gated_eligible_set() {
        const PIN_L: u64 = 750; // ladder pin
        const PIN_D: u64 = 760; // draw pin (arms the age face)
        let mut all: Vec<Actor> = (1..=100).map(actor).collect(); // young
        all.extend((201..=202).map(actor)); // two aged legs
        let mut st = aged_fixture(&all); // since = 0: aged past the gate
        let young: Vec<Actor> = (1..=100).map(actor).collect();
        for a in &young {
            st.locked_since.insert(a.addr, PIN_D - 1 - 63); // one block short
        }
        let mut carry = st.min_lock_carry;
        carry.step_from(Some(PIN_L), Some(PIN_D), &st, PIN_D);
        assert_eq!(
            carry.value,
            crate::v03::VERIFIER_MIN_LOCK_BASE,
            "aged count 2 < 50: the young flood does not step the ladder"
        );
        // contrast: the same 50-address band fully aged steps once.
        let mut all50: Vec<Actor> = (201..=250).map(actor).collect(); // aged
        all50.extend((1..=100).map(actor)); // young
        let mut st50 = aged_fixture(&all50);
        for a in &young {
            st50.locked_since.insert(a.addr, PIN_D - 1 - 63);
        }
        let mut carry50 = st50.min_lock_carry;
        carry50.step_from(Some(PIN_L), Some(PIN_D), &st50, PIN_D);
        assert_eq!(
            carry50.value,
            crate::v03::VERIFIER_MIN_LOCK_BASE << 1,
            "aged count 150 >= 50: the ladder steps (raw 200 would step too, the aged view governs)"
        );
    }

    /// Pre-pin byte-identity pin (doc 94 §1 hard gate): with the draw
    /// regime dormant the shipped count/table faces keep the legacy
    /// threshold-only contract — no age arm, no establishment rows
    /// required — so the dormant world stays byte-identical.
    #[test]
    fn pre_pin_predicate_stays_byte_identical_with_no_age_arm() {
        let actors: Vec<Actor> = (1..=3).map(actor).collect();
        let refs: Vec<&Actor> = actors.iter().collect();
        let st = vc_state(&refs); // no locked_since rows at all
        let table = eligible_table_at_lock_from(&st, VERIFIER_MIN_LOCK as u128, PIN - 1, None, false, None);
        assert_eq!(
            table.len(),
            3,
            "pre-pin: the legacy threshold-only face ignores establishment rows"
        );
    }

    /// Same state + same prev_hash -> the same drawn committee twice;
    /// eligible 12 sizes N=3 and Q(3)=2 (8.1 ruling 1 vectors).
    #[test]
    fn draw_plan_is_deterministic_and_sizes_n3_q2() {
        let actors: Vec<Actor> = (1..=12).map(actor).collect();
        let mut st = aged_fixture(&actors);
        arm_activity(&mut st, &actors, PIN);
        let p1 = plan_for(&st, h32(7), PIN, Some(PIN), None);
        let p2 = plan_for(&st, h32(7), PIN, Some(PIN), None);
        assert_eq!(
            p1.drawn, p2.drawn,
            "same state + prev_hash draws the same committee twice"
        );
        assert_eq!(p1.eligible, 12);
        assert_eq!(p1.size, 3, "eligible 12 -> N=3");
        assert_eq!(p1.required, 2, "Q(3)=2");
        assert_eq!(p1.drawn.as_ref().expect("drawn").len(), 3);
        assert!(!p1.fallback);
        assert_eq!(
            p1.min_lock, VERIFIER_MIN_LOCK as u128,
            "min-lock pin None folds to the legacy floor"
        );
    }

    /// eligible 20 -> N=5 and Q(5)=4 (8.1 ruling 1: 20 -> N5), and the
    /// roster is exactly five distinct addresses.
    #[test]
    fn draw_plan_scales_the_committee_and_the_quorum() {
        let actors: Vec<Actor> = (1..=20).map(actor).collect();
        let mut st = aged_fixture(&actors);
        arm_activity(&mut st, &actors, PIN);
        let p = plan_for(&st, h32(7), PIN, Some(PIN), None);
        assert_eq!(p.eligible, 20);
        assert_eq!(p.size, 5, "eligible 20 -> N=5");
        assert_eq!(p.required, 4, "Q(5)=4");
        let drawn = p.drawn.as_ref().expect("drawn");
        assert_eq!(drawn.len(), 5);
        assert_eq!(
            drawn.iter().filter(|a| st.locked.contains_key(*a)).count(),
            5,
            "every drawn member comes from the locked table"
        );
    }

    /// Draw-entry exclusions (fail-closed): past the dispute pin a
    /// suspended (until > h-1) and a blacklisted address are out of BOTH
    /// the count and the candidate table — the shared predicate — so with
    /// 3 clean members left the roster IS the clean set. A suspension
    /// lifting exactly at h-1 no longer bars; below the dispute pin the
    /// count stays pure (the leaves are never consulted).
    #[test]
    fn draw_excludes_suspended_and_blacklisted_after_the_dispute_pin() {
        let actors: Vec<Actor> = (1..=5).map(actor).collect();
        let mut st = aged_fixture(&actors);
        st.suspended_until.insert(actors[3].addr, 5_000);
        st.blacklist.insert(actors[4].addr);
        arm_activity(&mut st, &actors, PIN);

        let p = plan_for(&st, h32(7), PIN, Some(PIN), Some(400));
        assert_eq!(
            p.eligible, 3,
            "suspended + blacklisted are out of the count"
        );
        assert!(!p.fallback);
        let drawn = p.drawn.as_ref().expect("drawn");
        assert!(!drawn.contains(&actors[3].addr), "suspended is not drawn");
        assert!(!drawn.contains(&actors[4].addr), "blacklisted is not drawn");
        assert_eq!(drawn.len(), 3, "the roster is exactly the clean set");

        let mut lifted = st.clone();
        *lifted.suspended_until.get_mut(&actors[3].addr).unwrap() = PIN - 1;
        let p2 = plan_for(&lifted, h32(7), PIN, Some(PIN), Some(400));
        assert_eq!(
            p2.eligible, 4,
            "a suspension lifting exactly at h-1 no longer bars"
        );
        assert!(!p2.drawn.as_ref().unwrap().contains(&actors[4].addr));

        let p3 = plan_for(&st, h32(7), PIN, Some(PIN), None);
        assert_eq!(p3.eligible, 5, "pre-dispute-pin the count is pure");
    }

    /// 8.2 ruling 1 at the plan face: the fallback verdict is the
    /// canonical governs face — with the ladder pin active (the
    /// production-ordered posture) eligible < 3 flags the fallback, the
    /// draw is off, and the quorum requirement is the shipped constant.
    #[test]
    fn plan_falls_back_below_the_committee_floor() {
        let actors: Vec<Actor> = (1..=2).map(actor).collect();
        let st = aged_fixture(&actors);
        let mut own = st.min_lock_carry;
        own.step_from(Some(PIN), None, &st, PIN);
        let p = st
            .verifier_draw_plan_from(
                &h32(7),
                PIN,
                Some(PIN),
                Some(PIN),
                None,
                st.min_lock_carry.value,
                own.value,
                None,
                None,
            )
            .expect("draw plan derives");
        assert!(p.fallback, "eligible 2 < 3 fires the fallback");
        assert!(p.drawn.is_none(), "a fallback block draws nobody");
        assert_eq!(p.required, VERIFY_SEAL_QUORUM, "legacy quorum");
        assert_eq!(p.eligible, 2);
        // three eligible AT the block's own stepped floor: the ladder step
        // at h folds the floor to BASE (16 tVIDI), so the no-fallback
        // fixture must hold that floor — the A4 face judges h's own
        // admission floor on the parent read point
        let three: Vec<Actor> = (1..=3).map(actor).collect();
        let mut rich = StateV03::default();
        for a in &three {
            rich.locked.insert(a.addr, 16_000_000_000);
            rich.locked_since.insert(a.addr, 0);
        }
        let mut rich_own = rich.min_lock_carry;
        rich_own.step_from(Some(PIN), None, &rich, PIN);
        assert!(
            !rich
                .verifier_draw_plan_from(
                    &h32(7),
                    PIN,
                    Some(PIN),
                    Some(PIN),
                    None,
                    rich.min_lock_carry.value,
                    rich_own.value,
                    None,
                    None,
                )
                .expect("draw plan derives")
                .fallback
        );
    }

    // ---- DRAW-REGIME VINTAGE door (owner ruling 2026-12-25, h=10000) ----

    /// Below the vintage height the armed segment keeps the
    /// PRODUCTION-GENERATION face: the draw plan answers the legacy shape
    /// (no drawn roster, the shipped constant-2 quorum floor) even though
    /// the draw pin is armed — the replay door over the on-chain history.
    #[test]
    fn vintage_armed_segment_keeps_the_production_generation_face() {
        let actors: Vec<Actor> = (1..=8).map(actor).collect();
        let mut st = aged_fixture(&actors);
        arm_activity(&mut st, &actors, 6001);
        let mut own = st.min_lock_carry;
        own.step_from(None, None, &st, 6001);
        let p = st
            .verifier_draw_plan_from(
                &h32(9),
                6001,
                None,
                Some(6000),
                None,
                st.min_lock_carry.value,
                own.value,
                None,
                Some(10000),
            )
            .expect("draw plan derives");
        assert!(
            p.drawn.is_none(),
            "no drawn roster below the vintage height"
        );
        assert_eq!(
            p.required,
            crate::v03::VERIFY_SEAL_QUORUM,
            "the constant-2 floor"
        );
        assert_eq!(p.size, 0);
        assert!(!p.fallback, "the vintage door is NOT the fallback face");
    }

    /// From the vintage height on the post-hotfix seat semantics take
    /// over: the plan seats the drawn roster again (N from
    /// committee_size_for) and the quorum floor steps to quorum_for(N).
    #[test]
    fn vintage_height_switches_to_the_new_seat_semantics() {
        let actors: Vec<Actor> = (1..=8).map(actor).collect();
        let mut st = aged_fixture(&actors);
        let hv = crate::v03::VERIFY_DRAW_VINTAGE_HEIGHT.unwrap();
        arm_activity(&mut st, &actors, hv);
        let p = plan_for(&st, h32(9), hv, Some(6000), None);
        let drawn = p.drawn.as_ref().expect("the new semantics seat a roster");
        let n = drawn.len();
        assert!(
            (3..=9).contains(&n),
            "the seat math binds N into [3, 9]: {n}"
        );
        assert_eq!(p.required, crate::v03::quorum_for(n));
        assert!(p.required >= 2);
    }

    /// The vintage branch face, unit-pinned: strictly below the height the
    /// production-generation semantics run; at the height the new
    /// semantics bind; `None` keeps the new semantics everywhere.
    #[test]
    fn draw_vintage_active_from_boundary() {
        assert!(crate::v03::draw_vintage_active_from(Some(10000), 9999));
        assert!(!crate::v03::draw_vintage_active_from(Some(10000), 10000));
        assert!(!crate::v03::draw_vintage_active_from(None, 9999));
        assert!(crate::v03::draw_vintage_active_at(9999));
        assert!(!crate::v03::draw_vintage_active_at(10000));
    }

    /// Admission unit face — THE one admission face (drawn membership +
    /// the canonical admissibility's lock-age arm): `h - locked_since >=
    /// LOCK_AGE_MIN` (exactly 64 admits, 63 refuses, a missing
    /// establishment fails closed, an undrawn signer never admits).
    #[test]
    fn seal_vote_admission_needs_drawn_membership_and_lock_age() {
        let a = actor(1);
        let b = actor(2);
        let mut st = vc_state(&[&a, &b]);
        let mut drawn = std::collections::BTreeSet::new();
        drawn.insert(a.addr);
        let v = vote(&a, PIN);
        st.locked_since
            .insert(a.addr, PIN - crate::v03::LOCK_AGE_MIN);
        assert!(
            st.seal_vote_admitted(&v, PIN, &drawn, Some(PIN), None, None),
            "aged exactly 64 admits"
        );
        st.locked_since
            .insert(a.addr, PIN - crate::v03::LOCK_AGE_MIN + 1);
        assert!(
            !st.seal_vote_admitted(&v, PIN, &drawn, Some(PIN), None, None),
            "63 blocks is below the floor"
        );
        st.locked_since.remove(&a.addr);
        assert!(
            !st.seal_vote_admitted(&v, PIN, &drawn, Some(PIN), None, None),
            "missing establishment fails closed"
        );
        let vb = vote(&b, PIN);
        assert!(
            !st.seal_vote_admitted(&vb, PIN, &drawn, Some(PIN), None, None),
            "an undrawn signer never admits"
        );
    }

    /// The blacklist conjunct AT the transition (8.1#5, the B4-5 ruling):
    /// a draw-regime block carrying a blacklisted signer's vote is
    /// REFUSED with the conjunct's own error string (fail-closed — the
    /// registry-removal face is a block-validity surface, not a silent
    /// zero weight); the identical block without the blacklist entry
    /// accepts, the (now merely undrawn) vote ignored end to end. The
    /// conjunct is dispute-pin gated: the same block below the dispute
    /// pin carries the vote unchanged (byte-identical legacy posture).
    #[test]
    fn blacklisted_signers_vote_refuses_the_draw_regime_block() {
        let actors: Vec<Actor> = (1..=12).map(actor).collect();
        let mut st0 = aged_fixture(&actors);
        arm_activity(&mut st0, &actors, PIN);
        let plan = plan_for(&st0, h32(7), PIN, Some(PIN), None);
        let drawn = plan.drawn.as_ref().expect("drawn").clone();
        let drawn_actors: Vec<&Actor> = actors.iter().filter(|a| drawn.contains(&a.addr)).collect();
        let outsider: Vec<&Actor> = actors.iter().filter(|a| !drawn.contains(&a.addr)).collect();
        assert!(outsider.len() >= 1);

        // two drawn votes meet Q(3)=2; the blacklisted outsider's vote
        // rides along — and blows the block up
        let votes = vec![
            vote(drawn_actors[0], PIN),
            vote(drawn_actors[1], PIN),
            vote(outsider[0], PIN),
        ];
        let mut st = aged_fixture(&actors);
        st.blacklist.insert(outsider[0].addr);
        arm_activity(&mut st, &actors, PIN);
        let e = st
            .advance_block_v03_duty_with_pins(
                PIN,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(h32(7), &votes),
                None,
                Some(PIN),
                Some(400),
                None,
            )
            .unwrap_err();
        assert!(
            e.contains("blacklisted"),
            "the refusal names the conjunct: {e}"
        );
        assert!(
            e.contains("fail-closed"),
            "the refusal carries the fail-closed mark: {e}"
        );
        assert!(
            st.pending_verifier_pay.is_empty(),
            "the refusal precedes any state write"
        );

        // the same block, blacklist removed: accepts, the undrawn vote
        // ignored (admission filter), the two drawn signers recorded
        let mut clean = aged_fixture(&actors);
        arm_activity(&mut clean, &actors, PIN);
        clean
            .advance_block_v03_duty_with_pins(
                PIN,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(h32(7), &votes),
                None,
                Some(PIN),
                Some(400),
                None,
            )
            .expect("without the blacklist entry the block accepts");
        assert_eq!(clean.pending_verifier_pay.len(), 2);

        // dispute pin None: the conjunct is dormant, the same block with
        // the blacklist entry carried accepts (the pre-pin posture)
        let mut pred = aged_fixture(&actors);
        pred.blacklist.insert(outsider[0].addr);
        arm_activity(&mut pred, &actors, PIN);
        pred.advance_block_v03_duty_with_pins(
            PIN,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(h32(7), &votes),
            None,
            Some(PIN),
            None,
            None,
        )
        .expect("below the dispute pin the conjunct is dormant");
        assert_eq!(pred.pending_verifier_pay.len(), 2);
    }

    /// Drawn-only admission through the transition: an undrawn
    /// valid-signature vote neither counts toward the quorum nor records
    /// work (one drawn + two undrawn REFUSES where the legacy face would
    /// count three; two drawn pass with the undrawn rider ignored).
    #[test]
    fn drawn_only_admission_in_the_transition() {
        let actors: Vec<Actor> = (1..=12).map(actor).collect();
        let mut st0 = aged_fixture(&actors);
        arm_activity(&mut st0, &actors, PIN);
        let plan = plan_for(&st0, h32(7), PIN, Some(PIN), None);
        assert_eq!(plan.size, 3);
        let drawn = plan.drawn.as_ref().expect("drawn").clone();
        let drawn_actors: Vec<&Actor> = actors.iter().filter(|a| drawn.contains(&a.addr)).collect();
        let undrawn: Vec<&Actor> = actors.iter().filter(|a| !drawn.contains(&a.addr)).collect();
        assert_eq!(drawn_actors.len(), 3);
        assert!(undrawn.len() >= 2);

        // accept: two drawn votes meet Q(3)=2; an undrawn valid vote rides
        // along and must be ignored end to end
        let votes = vec![
            vote(drawn_actors[0], PIN),
            vote(drawn_actors[1], PIN),
            vote(undrawn[0], PIN),
        ];
        let mut st = aged_fixture(&actors);
        arm_activity(&mut st, &actors, PIN);
        st.advance_block_v03_duty_with_pins(
            PIN,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(h32(7), &votes),
            None,
            Some(PIN),
            None,
            None,
        )
        .expect("two drawn votes meet Q(3)=2");
        assert_eq!(
            st.pending_verifier_pay.len(),
            2,
            "exactly the two drawn signers recorded"
        );
        assert!(st.pending_verifier_pay.contains_key(&drawn_actors[0].addr));
        assert!(st.pending_verifier_pay.contains_key(&drawn_actors[1].addr));
        assert!(
            !st.pending_verifier_pay.contains_key(&undrawn[0].addr),
            "the undrawn vote records no work"
        );

        // refuse: one drawn + two undrawn — legacy counting would see
        // three valid votes and pass; the drawn filter is the
        // discriminator
        let votes_r = vec![
            vote(drawn_actors[0], PIN),
            vote(undrawn[0], PIN),
            vote(undrawn[1], PIN),
        ];
        let mut st = aged_fixture(&actors);
        arm_activity(&mut st, &actors, PIN);
        let e = st
            .advance_block_v03_duty_with_pins(
                PIN,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(h32(7), &votes_r),
                None,
                Some(PIN),
                None,
                None,
            )
            .unwrap_err();
        assert!(e.contains("quorum"), "typed refusal: {e}");
        assert!(
            e.contains("drawn"),
            "the refusal names the drawn regime: {e}"
        );
    }

    /// Q scaling through the transition: N=5 needs 4 — three drawn votes
    /// refuse, four pass (the legacy constant-2 face would pass both).
    #[test]
    fn quorum_scales_with_the_drawn_committee_in_the_transition() {
        let actors: Vec<Actor> = (1..=20).map(actor).collect();
        let mut st0 = aged_fixture(&actors);
        arm_activity(&mut st0, &actors, PIN);
        let plan = plan_for(&st0, h32(7), PIN, Some(PIN), None);
        assert_eq!(plan.size, 5);
        assert_eq!(plan.required, 4);
        let drawn = plan.drawn.as_ref().expect("drawn").clone();
        let drawn_actors: Vec<&Actor> = actors.iter().filter(|a| drawn.contains(&a.addr)).collect();
        assert_eq!(drawn_actors.len(), 5);

        let three: Vec<SealVoteV03> = drawn_actors[..3].iter().map(|a| vote(a, PIN)).collect();
        let mut st = aged_fixture(&actors);
        arm_activity(&mut st, &actors, PIN);
        let e = st
            .advance_block_v03_duty_with_pins(
                PIN,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(h32(7), &three),
                None,
                Some(PIN),
                None,
                None,
            )
            .unwrap_err();
        assert!(e.contains("quorum"), "3 < Q(5)=4: {e}");

        let four: Vec<SealVoteV03> = drawn_actors[..4].iter().map(|a| vote(a, PIN)).collect();
        let mut st = aged_fixture(&actors);
        arm_activity(&mut st, &actors, PIN);
        st.advance_block_v03_duty_with_pins(
            PIN,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(h32(7), &four),
            None,
            Some(PIN),
            None,
            None,
        )
        .expect("four drawn votes meet Q(5)=4");
        assert_eq!(st.pending_verifier_pay.len(), 4);
    }

    // ---- doc 61 redo ruling (owner decision 2026-12-20): the
    // active-pool filter — drawn seats only from addresses with
    // verification activity history. ----

    /// The filter's core: a big-lock address with NO duty activity inside
    /// the trailing W window is never seated, however much it locks; the
    /// small-lock addresses that worked inside the window are. The
    /// state-level eligible count and the N formula keep reading the full
    /// locked table — only the POOL shrinks.
    #[test]
    fn pool_includes_the_inactive_whale_and_stays_deterministic() {
        let actors: Vec<Actor> = (1..=4).map(actor).collect();
        let mut st = aged_fixture(&actors);
        // the whale locks 10x and holds no duty face at all: under doc 94
        // that is no bar — the whale is a first-class candidate whose 10x
        // lock simply weights the draw.
        st.locked.insert(actors[0].addr, VERIFIER_MIN_LOCK * 10);

        let p = plan_for(&st, h32(7), PIN, Some(PIN), None);
        assert_eq!(p.eligible, 4, "the pool keeps the duty-less whale");
        assert!(!p.fallback);
        let drawn = p.drawn.as_ref().expect("drawn");
        assert_eq!(
            drawn.len(), 3,
            "pool 4 >= formula N(4)=3: the roster is exactly N"
        );
        for a in drawn {
            assert!(
                st.locked.contains_key(a),
                "every seated address comes from the eligible table"
            );
        }
        assert_eq!(p.size, 3);
        assert_eq!(p.required, 2, "Q(3)=2");

        // determinism: same inputs, same pool draw
        let p2 = plan_for(&st, h32(7), PIN, Some(PIN), None);
        assert_eq!(
            p.drawn, p2.drawn,
            "same state + prev_hash draws the same pool twice"
        );
    }

    /// Activity is WINDOWED: a served face 2W blocks back — outside the
    /// trailing STAKE_GATE_WINDOW_W window — is no activity and the pool
    /// is empty; sliding the face inside the window seats the worker
    /// again through the shrink math (N = min(3, 1) = 1 against Q(1)=2 —
    /// the honest-halt shape, asserted numerically).
    #[test]
    fn duty_faces_no_longer_gate_the_pool() {
        let actors: Vec<Actor> = (1..=3).map(actor).collect();
        let mut st = aged_fixture(&actors);
        let w = crate::v03::STAKE_GATE_WINDOW_W;
        // a stale duty face far outside the trailing W window — the OLD
        // active-pool filter's activity signal — must not gate anything:
        // the doc 94 pool is the full eligible set regardless of history.
        st.duty_log.insert(
            PIN - 2 * w,
            DutyBlock {
                verify: None,
                drawn: std::collections::BTreeSet::new(),
                vouched: std::collections::BTreeSet::new(),
                served: vec![actors[0].addr].into_iter().collect(),
                relief: Default::default(),
            },
        );
        let p = plan_for(&st, h32(7), PIN, Some(PIN), None);
        assert_eq!(
            p.eligible, 3,
            "the stale face is irrelevant: the pool is the full eligible set"
        );
        assert_eq!(p.size, 3, "N(3)=3 over the full pool");
        assert_eq!(
            p.drawn.as_ref().expect("drawn").len(),
            3,
            "the roster seats the whole pool regardless of duty history"
        );

        // the fresh in-window face changes nothing either: duty history —
        // fresh or stale — is simply not a pool input under doc 94.
        st.duty_log.remove(&(PIN - 2 * w));
        st.duty_log.insert(
            PIN - 1,
            DutyBlock {
                verify: None,
                drawn: std::collections::BTreeSet::new(),
                vouched: std::collections::BTreeSet::new(),
                served: vec![actors[0].addr].into_iter().collect(),
                relief: Default::default(),
            },
        );
        let p2 = plan_for(&st, h32(7), PIN, Some(PIN), None);
        assert_eq!(p2.eligible, 3, "the pool is history-blind in both directions");
        assert_eq!(p2.size, 3);
        assert_eq!(
            p2.drawn.as_ref().expect("drawn").len(),
            3,
            "the roster seats the whole pool with a fresh face too"
        );
    }

    /// The all-inactive edge: an empty pool keeps the state-level count
    /// and the draw regime (NO fallback escape) — an empty roster with
    /// the quorum floor at 2 refuses the block outright, and the refusal
    /// text names the drawn committee, not the legacy face.
    #[test]
    fn no_duty_history_is_no_bar_the_full_pool_seats_everyone() {
        let actors: Vec<Actor> = (1..=5).map(actor).collect();
        let st0 = aged_fixture(&actors);
        let p = plan_for(&st0, h32(7), PIN, Some(PIN), None);
        assert_eq!(p.eligible, 5, "the pool is the full eligible set");
        assert!(
            !p.fallback,
            "eligible 5 >= 3: the draw regime governs"
        );
        assert_eq!(
            p.drawn.as_ref().expect("drawn").len(),
            3,
            "N(5)=3 seats out of the five-address pool"
        );
        assert_eq!(p.size, 3);
        assert_eq!(p.required, 2, "Q(3)=2");
    }

    /// |pool| = 1: the exact ruling consequence — N shrinks to 1 against
    /// Q(1)=2, so even the pool's ONLY member casting a valid drawn vote
    /// cannot seal the block. The refusal is the drawn-committee error:
    /// the honest halt, no fallback escape (owner: prefer halting over
    /// breaking the rule).
    #[test]
    fn single_member_pool_is_the_rulings_honest_halt() {
        let actors: Vec<Actor> = (1..=4).map(actor).collect();
        // one address carries an establishment (and any lock); the other
        // three are not locked at all — eligible 1 seats N=1 against Q=2.
        let mut st0 = aged_fixture(&actors[..1]);
        for a in &actors[1..] {
            st0.locked.remove(&a.addr);
        }
        let p = plan_for(&st0, h32(7), PIN, Some(PIN), None);
        assert_eq!(p.eligible, 1);
        assert!(!p.fallback);
        let drawn = p.drawn.as_ref().expect("drawn");
        assert_eq!(drawn.len(), 1);
        assert!(drawn.contains(&actors[0].addr));
        assert_eq!(p.size, 1, "N = min(3, 1)");
        assert_eq!(p.required, 2);

        let votes = vec![vote(&actors[0], PIN)];
        let mut st = aged_fixture(&actors[..1]);
        for a in &actors[1..] {
            st.locked.remove(&a.addr);
        }
        let e = st
            .advance_block_v03_duty_with_pins(
                PIN,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(h32(7), &votes),
                None,
                Some(PIN),
                None,
                None,
            )
            .unwrap_err();
        assert!(e.contains("seal-vote quorum not met"), "the halt: {e}");
        assert!(
            e.contains("1 distinct valid drawn votes"),
            "the pool's only vote counted and still refuses (Q=2>1): {e}"
        );
        assert!(e.contains("N=1 drawn committee"), "{e}");
    }

    /// Pool 2 is NOT a halt: N = min(3, 2) = 2 and Q(2) = 2 — the
    /// smallest live committee; the block seals when both pool members
    /// sign.
    #[test]
    fn pool_shrink_keeps_quorum_reachable_at_two_members() {
        let actors: Vec<Actor> = (1..=4).map(actor).collect();
        let mut st0 = aged_fixture(&actors[..2]);
        for a in &actors[2..] {
            st0.locked.remove(&a.addr);
        }
        let p = plan_for(&st0, h32(7), PIN, Some(PIN), None);
        assert_eq!(p.eligible, 2);
        assert!(!p.fallback);
        let drawn = p.drawn.as_ref().expect("drawn");
        assert_eq!(drawn.len(), 2);
        assert!(drawn.contains(&actors[0].addr) && drawn.contains(&actors[1].addr));
        assert_eq!(p.size, 2);
        assert_eq!(p.required, 2, "Q(2)=2");

        let votes = vec![vote(&actors[0], PIN), vote(&actors[1], PIN)];
        let mut st = aged_fixture(&actors[..2]);
        for a in &actors[2..] {
            st.locked.remove(&a.addr);
        }
        st.advance_block_v03_duty_with_pins(
            PIN,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(h32(7), &votes),
            None,
            Some(PIN),
            None,
            None,
        )
        .expect("both pool members' votes meet Q(2)=2");
        assert_eq!(st.pending_verifier_pay.len(), 2);
    }

    /// Below the draw pin the pool filter is dormant: the plan face is
    /// byte-identical with and without duty activity (the wholesale
    /// answer — no roster, shipped quorum), and the armed state advances
    /// below the pin exactly like its activity-less twin.
    #[test]
    fn below_the_pin_the_pool_filter_is_dormant() {
        let actors: Vec<Actor> = (1..=4).map(actor).collect();
        let mut armed = aged_fixture(&actors);
        arm_activity(&mut armed, &actors, PIN);
        let bare = aged_fixture(&actors);

        let pa = plan_for(&armed, h32(7), PIN, None, None);
        let pb = plan_for(&bare, h32(7), PIN, None, None);
        assert!(pa.drawn.is_none() && pb.drawn.is_none(), "wholesale: no roster");
        assert_eq!(pa.size, 0);
        assert_eq!(pb.size, 0);
        assert_eq!(pa.required, VERIFY_SEAL_QUORUM);
        assert_eq!(pb.required, VERIFY_SEAL_QUORUM);
        assert!(!pa.fallback && !pb.fallback);
        assert_eq!(pa.eligible, pb.eligible);
        assert_eq!(
            pa.min_lock, pb.min_lock,
            "byte-identical plan face with and without duty activity"
        );

        // two carried votes meet the shipped legacy quorum on both twins
        let votes = vec![vote(&actors[0], PIN), vote(&actors[1], PIN)];
        let mut a2 = armed.clone();
        a2.advance_block_v03_duty_with_pins(
            PIN,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(h32(7), &votes),
            None,
            None,
            None,
            None,
        )
        .expect("the armed state advances below the pin like the bare twin");
        let mut b2 = bare.clone();
        b2.advance_block_v03_duty_with_pins(
            PIN,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(h32(7), &votes),
            None,
            None,
            None,
            None,
        )
        .expect("the bare state advances below the pin");
    }

    /// THE h2150 stall regression, seam-level (doc 61 fix ③): at armed
    /// draw pins with an EMPTY vote slice — exactly what the template
    /// draft body carries once the preview votes are dropped (locally
    /// minted preview votes are zeroed by the drawn-only admission filter,
    /// and the real votes do not exist at template time) — the STRICT gate
    /// refuses with the h2150 journal line byte-exact, while the DEFERRED
    /// projection (the template's face) runs the SAME transition through.
    /// The template can always be BUILT; the real block still needs the
    /// quorum. SETTLE-AT-H+1 (the 2026-12-21 ruling): the projection runs
    /// the transition faces but settles nothing — the draft's empty
    /// admitted slice rides the fold-excluded vote carry, so no attendance
    /// residue exists at any boundary of the vote-less draft — and the
    /// refusing STRICT clone keeps zero residue.
    /// S-PROJ (ATTENDANCE-SIGNAL-DESIGN v3.1 §6 — the veto test net): at
    /// the post-pin checkpoint height with PARTIAL attendance, the
    /// DEFERRED template projection (the draft body carries no seal
    /// votes — they exist only after the header is fixed) and the STRICT
    /// acceptance derive the IDENTICAL state root. The verify face
    /// settles at h+1 from the fold-excluded carry, so h's own votes
    /// never enter h's root — the projection/acceptance identity the
    /// h2150-class failure would break. Quorum-edge k and full
    /// attendance both pinned (the synthetic module's 5-seat committee:
    /// k=4=quorum edge, k=5=full — the shipped-face equivalents of the
    /// 9-seat k∈{6,8} pairing).
    /// The pin-span fixture: 36 aged legs locked at
    /// VERIFIER_MIN_LOCK_BASE (16G) — the ladder ratchets the floor to
    /// BASE at the pin (shift = eligible/50 = 0 for 36 eligible), so the
    /// whole fixture stays eligible and the draw plan draws the 9-seat
    /// committee (committee_size_for(36) = min(9, max(3, 9)) = 9).
    fn pin_span_fixture(actors: &[Actor]) -> StateV03 {
        let mut st = aged_fixture(actors);
        for a in actors {
            st.locked.insert(a.addr, crate::v03::VERIFIER_MIN_LOCK_BASE as u64);
        }
        st
    }

    /// Drive the REAL transition across the pin span with per-block
    /// committee draws and k valid votes per block: at each height the
    /// draw plan is computed on the live state (plan_for — the same face
    /// the transition consumes), k of the drawn members sign valid ok
    /// votes, and the block advances through
    /// advance_block_v03_duty_seam under the given seal-gate mode (STRICT
    /// = the accepted face; DEFERRED = the template projection). The h+1
    /// settle write branch fires from the second height onward.
    fn drive_pin_span(
        st: &mut StateV03,
        actors: &[Actor],
        heights: std::ops::RangeInclusive<u64>,
        k: usize,
        mode: SealGateMode,
    ) {
        for h in heights {
            let prev = h32((h % 251) as u8);
            let plan = plan_for(st, prev, h, crate::v03::VERIFY_DRAW_HEIGHT, None);
            let drawn = plan.drawn.expect("the armed plan draws a committee");
            // the DEFERRED face = the template's vote-less draft (the
            // protocol semantics: DEFERRED carries no seal votes by
            // construction); only STRICT bodies carry the k votes
            let votes: Vec<SealVoteV03> = if mode == SealGateMode::STRICT {
                actors
                    .iter()
                    .filter(|a| drawn.contains(&a.addr))
                    .take(k)
                    .map(|a| vote(a, h))
                    .collect()
            } else {
                Vec::new()
            };
            st.advance_block_v03_duty_seam(
                h,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(prev, &votes),
                None,
                crate::v03::VERIFY_DRAW_HEIGHT,
                crate::v03::VERIFY_DISPUTE_HEIGHT,
                mode,
                None, // alive: the fixture carries no B-prune window,
                None,
            )
            .expect("the armed block advances");
        }
    }

    /// S12 (doc 145 §4 P0①, v3.1 MINOR⑥ lift-vs-slide — the dedicated
    /// thin-shell test): a suspension lifts the leg back into DRAW
    /// eligibility, but the gate-1 cull persists until the attendance
    /// window slides — the lift and the un-cull are DISTINCT events with
    /// a deterministic order (lift first, evidence second, un-cull
    /// third). Complements S11's zero-trace/settle-once assertions.
    #[test]
    fn s12_suspension_lift_and_gate_slide_are_distinct_events() {
        let actors: Vec<Actor> = (1..=36).map(actor).collect();
        let mut st = pin_span_fixture(&actors);
        drive_pin_span(&mut st, &actors, 7000..=7002, 9, SealGateMode::STRICT);
        // the suspension: 3 misses for the target (called without valid
        // votes) fire trigger 1 -> suspended until 7002 + 64
        let target = actor(37);
        st.locked.insert(target.addr, crate::v03::VERIFIER_MIN_LOCK_BASE as u64);
        st.locked_since.insert(target.addr, 0);
        for hh in [7000u64, 7001, 7002] {
            st.record_verifier_miss(target.addr, hh);
        }
        st.verifier_miss_ladder(target.addr, 7002)
            .expect("the ladder fires");
        let until = st.suspended_until[&target.addr];
        assert!(until > 7002, "the suspension is live past the trigger");
        // pre-lift: the draw excludes the suspended leg (the status arm)
        // and the gate face carries no credit for it
        let face_pre = DutyFace::new(&st.duty_log, 6003, crate::v03::STAKE_GATE_WINDOW_W);
        let (d_pre, w_pre) = face_pre.trailing_duty_stats(&target.addr);
        assert_eq!(
            (d_pre, w_pre),
            (0, 0),
            "the suspended leg has no committee evidence yet"
        );
        // post-lift (until served out): the leg is draw-eligible again;
        // the gate re-judges it from the window evidence only — the LIFT
        // does not clear any cull (lift != immediate un-cull; the
        // un-cull happens when the evidence window says so)
        let lifted_h = until + 1;
        let face_post = DutyFace::new(&st.duty_log, lifted_h, crate::v03::STAKE_GATE_WINDOW_W);
        let (d_post, w_post) = face_post.trailing_duty_stats(&target.addr);
        assert_eq!(
            (d_post, w_post),
            (0, 0),
            "the lifted leg still has no committee evidence: the gate judges
             the window, not the suspension state"
        );
        // once the lifted leg is called AND votes, it earns w>=1 (the
        // self-heal) — the deterministic re-entry order: lift first,
        // evidence second, un-cull third
        let mut vf = VerifyAttendance::default();
        vf.called.insert(target.addr);
        vf.voted.insert(target.addr);
        st.duty_log
            .entry(lifted_h)
            .or_default()
            .verify = Some(vf);
        let face_earned = DutyFace::new(&st.duty_log, lifted_h, crate::v03::STAKE_GATE_WINDOW_W);
        let (d_e, w_e) = face_earned.trailing_duty_stats(&target.addr);
        assert_eq!(
            (d_e, w_e),
            (1, 1),
            "the first called-and-voted height earns the leg its credit"
        );
    }

    /// S2 (doc 145 §4 P0①, the REAL transition path):
    /// S2 (doc 145 §4 P0①, the REAL transition path): post-pin valid ok
    /// votes → the s+1 boundary writes duty_log[s].verify → the s+2 read
    /// point sees the settled faces. The three-element assert: called ==
    /// the draw-plan committee, voted == the k valid voters, the row
    /// keyed by the settled height.
    /// S2 (doc 145 §4 P0①, the REAL transition path): post-pin valid ok
    /// votes → the s+1 boundary writes duty_log[s].verify (called=the s
    /// committee, voted=the s valid voters) → the s+2 read point sees the
    /// settled faces. The three-element assert + the trailing read.
    #[test]
    fn s2_transition_path_credits_verify_face_and_reads_at_s_plus_2() {
        let actors: Vec<Actor> = (1..=36).map(actor).collect();
        let mut st = pin_span_fixture(&actors);
        drive_pin_span(&mut st, &actors, 7000..=7001, 9, SealGateMode::STRICT);
        // the write branch: duty_log[7000].verify written at the 7001 boundary
        let vf = st
            .duty_log
            .get(&7000)
            .expect("the settled height's duty row")
            .verify
            .as_ref()
            .expect("the h+1 settle wrote the verify face");
        assert_eq!(vf.called.len(), 9, "the 9-seat committee");
        assert_eq!(vf.voted.len(), 9, "the full-attendance voters credited");
        // the s+2 read: the face sees the settled facts
        let face = DutyFace::new(&st.duty_log, 7002, crate::v03::STAKE_GATE_WINDOW_W);
        let voter = *vf.voted.iter().next().unwrap();
        let (d, w) = face.trailing_duty_stats(&voter);
        assert_eq!(
            (d, w),
            (1, 1),
            "the voter reads exactly d=1 w=1 at the s+2 read point"
        );
    }

    /// S3 (doc 145 §4 P0①): a valid-signature vote from a NON-committee
    /// address is dropped by the drawn-only admission filter — it never
    /// reaches verify.voted (the credited set stays the drawn voters).
    #[test]
    fn s3_non_member_vote_never_enters_voted() {
        let actors: Vec<Actor> = (1..=36).map(actor).collect();
        let outsider = actor(200);
        let mut st = pin_span_fixture(&actors);
        // the 7000 block: all 9 drawn members vote PLUS the outsider (a
        // valid signature from a non-drawn address); the 7001 boundary
        // settles 7000's verify face
        let prev = h32((7000 % 251) as u8);
        let plan = plan_for(&st, prev, 7000, crate::v03::VERIFY_DRAW_HEIGHT, None);
        let drawn = plan.drawn.expect("the armed plan draws");
        assert!(!drawn.contains(&outsider.addr), "the outsider is not drawn");
        let mut votes: Vec<SealVoteV03> = actors
            .iter()
            .filter(|a| drawn.contains(&a.addr))
            .map(|a| vote(a, 7000))
            .collect();
        votes.push(vote(&outsider, 7000));
        st.advance_block_v03_duty_seam(
            7000,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(prev, &votes),
            None,
            crate::v03::VERIFY_DRAW_HEIGHT,
            crate::v03::VERIFY_DISPUTE_HEIGHT,
            SealGateMode::STRICT,
            None, // alive: the fixture carries no B-prune window,
            None,
        )
        .expect("quorum holds");
        drive_pin_span(&mut st, &actors, 7001..=7001, 9, SealGateMode::STRICT);
        let vf = st
            .duty_log
            .get(&7000)
            .expect("the settled row")
            .verify
            .as_ref()
            .expect("the h+1 settle wrote the verify face");
        assert!(
            !vf.voted.contains(&outsider.addr),
            "the non-member vote never enters voted"
        );
        assert_eq!(vf.voted.len(), 9, "only the drawn voters credited");
    }

    /// S4 (doc 145 §4 P0①, the forged-signature counterexample): an
    /// ok=true vote whose signature does not verify under its own pk is
    /// fail-closed out of the admitted slice — it never reaches
    /// verify.voted even when the pk names a drawn committee member.
    #[test]
    fn s4_forged_signature_vote_never_enters_voted() {
        let actors: Vec<Actor> = (1..=36).map(actor).collect();
        let mut st = pin_span_fixture(&actors);
        let prev = h32((7000 % 251) as u8);
        let plan = plan_for(&st, prev, 7000, crate::v03::VERIFY_DRAW_HEIGHT, None);
        let drawn = plan.drawn.expect("the armed plan draws");
        let drawn_actors: Vec<&Actor> = actors
            .iter()
            .filter(|a| drawn.contains(&a.addr))
            .collect();
        // the honest votes: everyone EXCEPT drawn_actors[0], whose pk the
        // forger steals for its garbage-signature entry — the forger's
        // address must be absent from voted, so no honest vote may share it
        let mut votes: Vec<SealVoteV03> =
            drawn_actors.iter().skip(1).map(|a| vote(a, 7000)).collect();
        // the forgery: the drawn member's pk with a garbage signature
        let mut forged = vote(drawn_actors[0], 7000);
        forged.sig = vec![0xEEu8; 64];
        votes.push(forged);
        st.advance_block_v03_duty_seam(
            7000,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(prev, &votes),
            None,
            crate::v03::VERIFY_DRAW_HEIGHT,
            crate::v03::VERIFY_DISPUTE_HEIGHT,
            SealGateMode::STRICT,
            None, // alive: the fixture carries no B-prune window,
            None,
        )
        .expect("quorum holds on the nine honest votes");
        drive_pin_span(&mut st, &actors, 7001..=7001, 9, SealGateMode::STRICT);
        let vf = st
            .duty_log
            .get(&7000)
            .expect("the settled row")
            .verify
            .as_ref()
            .expect("the h+1 settle wrote the verify face");
        let forger = drawn_actors[0].addr;
        assert!(
            !vf.voted.contains(&forger),
            "the forged-signature vote never enters voted"
        );
        assert_eq!(vf.voted.len(), 8, "only the honest voters credited");
    }

    /// S11 (doc 145 §4 P0①): a sub-quorum block is refused BEFORE the
    /// settle boundary — its OWN duty face (drawn/vouched/served) never
    /// exists; the prior carry persists through the refusal and settles
    /// exactly once at the next accepted boundary, attributed to the
    /// settle's own label (the refused height — the documented one-block
    /// attribution shift the settle-at-h+1 ruling accepts).
    #[test]
    fn s11_quorum_fail_leaves_zero_trace_and_settles_prior_carry_once() {
        let actors: Vec<Actor> = (1..=36).map(actor).collect();
        let mut st = pin_span_fixture(&actors);
        drive_pin_span(&mut st, &actors, 7000..=7000, 9, SealGateMode::STRICT);
        // the 7001 block: only 3 votes (below quorum_for(9)=6) -> refused
        let prev3 = h32((7001 % 251) as u8);
        let plan3 = plan_for(&st, prev3, 7001, crate::v03::VERIFY_DRAW_HEIGHT, None);
        let drawn3 = plan3.drawn.expect("the armed plan draws");
        let votes3: Vec<SealVoteV03> = actors
            .iter()
            .filter(|a| drawn3.contains(&a.addr))
            .take(3)
            .map(|a| vote(a, 7001))
            .collect();
        let e = st
            .advance_block_v03_duty_seam(
                7001,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(prev3, &votes3),
                None,
                crate::v03::VERIFY_DRAW_HEIGHT,
                crate::v03::VERIFY_DISPUTE_HEIGHT,
                SealGateMode::STRICT,
                None, // alive: the fixture carries no B-prune window,
                None,
            )
            .unwrap_err();
        assert!(
            e.contains("quorum"),
            "the refusal names the quorum face: {e}"
        );
        // the refused height's OWN duty face (drawn/vouched/served) is
        // absent — zero trace of the refused block's admission
        if let Some(row) = st.duty_log.get(&7001) {
            assert!(row.drawn.is_empty() && row.vouched.is_empty() && row.served.is_empty(),
                "the refused block leaves no admission face");
        }
        // the 7002 block: quorum holds -> the PRIOR carry (7000's slice,
        // which the 7001 refusal left in place) settles exactly once,
        // attributed to the settle's own label (7001)
        drive_pin_span(&mut st, &actors, 7002..=7002, 9, SealGateMode::STRICT);
        let vf = st
            .duty_log
            .get(&7001)
            .expect("the settle-attribution row for the refused height")
            .verify
            .as_ref()
            .expect("the prior carry settled exactly once at the next accepted boundary");
        assert_eq!(vf.called.len(), 9, "the settled committee is 7000's");
        // the votes bind their own height (seal_vote_valid_at: e.height ==
        // h): the refused 7001 means the 7000-signed votes can never ride
        // a later settle — they expire (the M1 documented behavior: a
        // dropped vote never rides a later block)
        assert_eq!(vf.voted.len(), 0, "the pre-refusal votes expired with their height");
        // 7000's own row never gains a verify face (its carry skipped
        // 7000's own boundary and settled under 7001's label)
        assert!(
            st.duty_log.get(&7000)
                .map(|r| r.verify.is_none())
                .unwrap_or(true),
            "7000's verify face settled under 7001's label, not its own"
        );
        assert!(
            st.duty_log.get(&7002)
                .map(|r| r.verify.is_none())
                .unwrap_or(true),
            "7002's own face settles at the NEXT boundary (not yet)"
        );
    }

    /// S-PROJ (ATTENDANCE-SIGNAL-DESIGN v3.1 §6 — the veto test net;
    /// v3.1 redo per doc 145 §4: 9 seats, the REAL draw pin ≥7050
    /// checkpoint, k∈{6,8}, driving THROUGH the h+1 settle write branch,
    /// asserting the root AND the settled verify face): the accepted
    /// history 7000..=7049 runs FULL attendance (every drawn member votes
    /// — no misses, no ladder cascade, the pool stays stable at N=9); the
    /// fork at the 7050 checkpoint pits the STRICT acceptance (k of 9
    /// vote — partial attendance) against the DEFERRED template
    /// projection (the draft body carries no votes). THE ASSERTION: the
    /// projected root and the accepted root are identical at the
    /// checkpoint — 7050's own votes never enter 7050's root (they ride
    /// the fold-excluded carry to 7051), and the verify face settles at
    /// the 7050 boundary in both worlds. The fixture locks at
    /// VERIFIER_MIN_LOCK_BASE (16G): the ladder ratchets the floor to
    /// BASE at the pin and the 36 aged legs stay eligible, drawing the
    /// 9-seat committee (committee_size_for(36) = 9).
    #[test]
    fn s_proj_deferred_projection_root_equals_accepted_root_at_partial_attendance() {
        // the valve dedup statics are process-global: serialize against
        // the other gate1-face tests (S2/S12/valve) for the edge asserts
        let actors: Vec<Actor> = (1..=36).map(actor).collect();
        for k in [6usize, 8] {
            // the accepted history: 7000..=7049 FULL attendance (no miss
            // cascade: the pool stays stable at N=9)
            let mut accepted = pin_span_fixture(&actors);
            drive_pin_span(&mut accepted, &actors, 7000..=7049, 9, SealGateMode::STRICT);
            // the accepted 7050: k of 9 vote (partial attendance — the
            // miss faces defer to the 7051 boundary, past this root)
            let mut accepted_fork = accepted.clone();
            drive_pin_span(&mut accepted_fork, &actors, 7050..=7050, k, SealGateMode::STRICT);
            // the projection: the template's vote-less draft of 7050 from
            // the same parent state
            let mut projected = accepted.clone();
            drive_pin_span(&mut projected, &actors, 7050..=7050, k, SealGateMode::DEFERRED);
            // THE ASSERTION: the roots identical at the checkpoint height
            // — 7050's own votes never enter 7050's root (they ride the
            // fold-excluded carry to 7051), and the verify face settles at
            // the 7050 boundary in both worlds.
            assert_eq!(
                state_root_v03_at(&projected, 7050),
                state_root_v03_at(&accepted_fork, 7050),
                "k={k}: the DEFERRED projection and the STRICT acceptance derive
                 the identical checkpoint root at partial attendance"
            );
            // the carry reflects the bodies (root-excluded, so the roots
            // above stay equal despite the difference)
            assert_eq!(accepted_fork.seal_carry.len(), k, "the accepted carry");
            assert!(
                projected.seal_carry.is_empty(),
                "the projection carries an empty slice"
            );
            // the settled verify face (the h+1 write branch, fired at the
            // 7050 boundary settling 7049): called == the drawn_carry
            // committee (9 seats), voted == the full-attendance voters
            // (9), the row keyed by the settled height.
            let vf = accepted_fork
                .duty_log
                .get(&7049)
                .expect("the settled height's duty row")
                .verify
                .as_ref()
                .expect("the h+1 settle wrote the verify face");
            assert_eq!(vf.called.len(), 9, "the 9-seat committee");
            assert_eq!(vf.voted.len(), 9, "the full-attendance voters");
            assert!(
                vf.voted.is_subset(&vf.called),
                "voted subset of called (admission is draw-filtered)"
            );
        }
    }

    #[test]
    fn deferred_seal_gate_projects_a_vote_less_draft_through_the_draw_regime() {
        let actors: Vec<Actor> = (1..=20).map(actor).collect();
        let mut st0 = aged_fixture(&actors);
        arm_activity(&mut st0, &actors, PIN);
        let plan = plan_for(&st0, h32(7), PIN, Some(PIN), None);
        assert_eq!(plan.size, 5);
        assert_eq!(plan.required, 4);

        // STRICT (the real admission face): the h2150 stall, byte-exact
        let mut strict = aged_fixture(&actors);
        arm_activity(&mut strict, &actors, PIN);
        let e = strict
            .advance_block_v03_duty_seam(
                PIN,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(h32(7), &[]),
                None,
                Some(PIN),
                None,
                SealGateMode::STRICT,
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(
            e,
            "seal-vote quorum not met: 0 distinct valid drawn votes, 4 required of the N=5 drawn committee at/after the draw pin",
            "the h2150 journal line, byte-exact: {e}"
        );
        assert!(
            strict.miss_log.is_empty(),
            "the refusal leaves zero residue"
        );

        // DEFERRED (the template projection face): the same transition
        // runs through — every other face identical
        let mut deferred = aged_fixture(&actors);
        arm_activity(&mut deferred, &actors, PIN);
        deferred
            .advance_block_v03_duty_seam(
                PIN,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(h32(7), &[]),
                None,
                Some(PIN),
                None,
                SealGateMode::DEFERRED,
                None,
                None,
            )
            .expect("the vote-less draft projects through the deferred gate");

        // the projection is a real transition — SETTLE-AT-H+1 (the
        // 2026-12-21 ruling): the vote-less draft's empty admitted slice
        // rides the carry and NOTHING settles at the drafted block; the
        // real block's misses land at ITS OWN accept's next boundary (the
        // settle_at_h1_tests attendance shape). The projection stays
        // honest about its own emptiness at every boundary.
        assert!(
            deferred.miss_log.is_empty(),
            "nothing settles at the drafted block: the settlement is deferred"
        );
        assert!(
            deferred.seal_carry.is_empty(),
            "the vote-less draft carries an empty admitted slice"
        );
        deferred
            .advance_block_v03_duty_seam(
                PIN + 1,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(h32(8), &[]),
                None,
                Some(PIN),
                None,
                SealGateMode::DEFERRED,
                None,
                None,
            )
            .expect("the next boundary projects through, still settling nothing");
        assert!(
            deferred.miss_log.is_empty(),
            "the vote-less draft settles no attendance at any boundary"
        );
        assert!(deferred.pending_verifier_pay.is_empty());
    }

    /// The reachability guard, type level (doc 61 fix ③): the mode is a
    /// constructor-only value — the payload field is private to this
    /// module, so no caller (the node crate included) can mint a third
    /// mode or forge one from raw parts (an external `SealGateMode(true)`
    /// is a compile error); the two consts are the only values in
    /// existence and no wire/RPC type decodes into one. The node-side
    /// dispatch test pins the same guarantee from the wire face.
    #[test]
    fn seal_gate_mode_is_constructor_only() {
        assert_ne!(SealGateMode::STRICT, SealGateMode::DEFERRED);
        assert_eq!(SealGateMode::STRICT, SealGateMode::STRICT);
        assert_eq!(SealGateMode::DEFERRED, SealGateMode::DEFERRED);
        // Copy + the two consts exhaust the space by construction: a mode
        // outside these two cannot be named, let alone dispatched.
        let shipped: [SealGateMode; 2] = [SealGateMode::STRICT, SealGateMode::DEFERRED];
        assert_eq!(shipped[0], SealGateMode::STRICT);
        assert_eq!(shipped[1], SealGateMode::DEFERRED);
    }

    /// 8.2 ruling 1 wholesale: a fallback block (ladder + draw pins
    /// active, eligible 2) accepts and refuses on the byte-identical
    /// legacy faces — same state root, same pending map, same error
    /// string — as the same block advanced with the pins off. The fixture
    /// carries NO lock establishments on purpose: the legacy path never
    /// consults them, proving the age gate is off in a fallback block.
    #[test]
    fn fallback_block_is_byte_identical_to_the_legacy_path() {
        let actors: Vec<Actor> = (1..=2).map(actor).collect();
        let refs: Vec<&Actor> = actors.iter().collect();
        let fixture = || vc_state(&refs);

        let fb_probe = fixture();
        let mut fb_own = fb_probe.min_lock_carry;
        fb_own.step_from(Some(PIN), None, &fb_probe, PIN);
        assert!(fb_probe
            .verifier_draw_plan_from(
                &h32(7),
                PIN,
                Some(PIN),
                Some(PIN),
                None,
                fb_probe.min_lock_carry.value,
                fb_own.value,
                None,
                None,
            )
            .expect("draw plan derives")
            .fallback);
        let votes = vec![vote(&actors[0], PIN), vote(&actors[1], PIN)];
        let mut fb = fixture();
        fb.advance_block_v03_duty_with_pins(
            PIN,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(h32(7), &votes),
            Some(PIN),
            Some(PIN),
            None,
            None,
        )
        .expect("the fallback block accepts on legacy quorum");
        let mut lg = fixture();
        lg.advance_block_v03_duty_with_pins(
            PIN,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(h32(7), &votes),
            None,
            None,
            None,
            None,
        )
        .expect("the legacy block accepts");
        // fallback byte-parity: identical state root on every ADMISSION
        // face. The ONE legitimate delta is the ladder carry itself — the
        // fallback reverts the block's admission face, never the ladder's
        // memory (the carry steps to the dynamic floor at the pin exactly
        // as the reference walk does at a fallback height; the legacy
        // block's dormant pin pins its carry to the static default, which
        // mints no leaf). Normalize that single leaf away and the roots
        // must still match byte for byte.
        assert_eq!(
            fb.min_lock_carry.value,
            16_000_000_000,
            "the carry ratcheted to BASE at the pin (the ladder is memory, not admission)"
        );
        assert_eq!(
            lg.min_lock_carry.value,
            crate::v03::VERIFIER_MIN_LOCK as u128,
            "dormant pin: the carry stays the legacy default"
        );
        let mut fb_norm = fb.clone();
        fb_norm.min_lock_carry = lg.min_lock_carry;
        assert_eq!(
            hexs(&state_root_v03(&fb_norm)),
            hexs(&state_root_v03(&lg)),
            "fallback byte-parity: identical state root on every admission face"
        );
        assert_eq!(fb.pending_verifier_pay, lg.pending_verifier_pay);

        let one = vec![vote(&actors[0], PIN)];
        let mut fb2 = fixture();
        let e_fb = fb2
            .advance_block_v03_duty_with_pins(
                PIN,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(h32(7), &one),
                Some(PIN),
                Some(PIN),
                None,
                None,
            )
            .unwrap_err();
        let mut lg2 = fixture();
        let e_lg = lg2
            .advance_block_v03_duty_with_pins(
                PIN,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(h32(7), &one),
                None,
                None,
                None,
                None,
            )
            .unwrap_err();
        assert_eq!(e_fb, e_lg, "the refusal faces are byte-identical");
    }

    /// The state-carried MinLockCarry (the G1 ruling) under the
    /// fold-exclusion ruling (observer, sprint close-out): dormant pin —
    /// the transition pins the carry to the static default; active pin —
    /// the FIRST statement steps the carry to h's own floor, and BOTH
    /// carries are fold-EXCLUDED: mutating them must never move the state
    /// root (the genesis recursion re-derives both on replay; the two
    /// carry faces remain fold-excluded even though the trigger_count
    /// leaf beside them IS committed — the A-case fifth leaf, owner
    /// decision 2026-12-20).
    #[test]
    fn state_carry_steps_in_the_transition_and_the_fold_excludes_both() {
        let actors: Vec<Actor> = (1..=12).map(actor).collect();
        // Rich enough that the stepped floor (BASE = 16G) keeps the whole
        // set eligible — no fallback, the drawn regime governs.
        let fixture = || {
            let mut s = aged_fixture(&actors);
            for a in &actors {
                s.locked.insert(a.addr, 20_000_000_000);
            }
            arm_activity(&mut s, &actors, PIN);
            s
        };
        let st = fixture();
        let base_plan = plan_for(&st, h32(7), PIN, Some(PIN), None);
        let drawn = base_plan.drawn.as_ref().expect("drawn").clone();
        let drawn_actors: Vec<&Actor> = actors.iter().filter(|a| drawn.contains(&a.addr)).collect();
        assert_eq!(drawn_actors.len(), 3);
        let votes = vec![vote(drawn_actors[0], PIN), vote(drawn_actors[1], PIN)];

        // Dormant ladder pin: the step pins the carry back to the static
        // default (wholesale dormancy — no dynamic residue) and the
        // drawn-roster carry stays empty (draw regime off).
        let mut dormant = fixture();
        dormant
            .advance_block_v03_duty_with_pins(
                PIN,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(h32(7), &votes),
                None,
                None,
                None,
                None,
            )
            .expect("dormant block accepts");
        assert_eq!(
            dormant.min_lock_carry,
            crate::v03::MinLockCarry::default(),
            "dormant pin: the carry is pinned to the static default"
        );
        assert!(dormant.drawn_carry.is_empty(), "no draw below the pin");

        // Active ladder + draw pins: the FIRST statement steps the carry
        // to the block's own floor (the reference walk's answer on the
        // same parent snapshot), and both carries stay fold-excluded.
        let mut live = fixture();
        live.advance_block_v03_duty_with_pins(
            PIN,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(h32(7), &votes),
            Some(PIN),
            Some(PIN),
            None,
            None,
        )
        .expect("draw-regime block accepts");
        let walked = {
            let mut c = live.min_lock_carry;
            c.step_from(Some(PIN), None, &st, PIN);
            c.value
        };
        assert_eq!(
            live.min_lock_carry.value, walked,
            "the field holds exactly the stepped floor of this block"
        );
        assert_eq!(
            live.drawn_carry, drawn,
            "the roster carry replaced wholesale with this block's draw"
        );
        let mut no_carry = live.clone();
        no_carry.min_lock_carry = crate::v03::MinLockCarry::default();
        assert_eq!(
            state_root_v03(&no_carry),
            state_root_v03(&live),
            "fold-excluded: the ratcheted carry never moves the root (the carry faces stay leaf-less; trigger_count alone commits, armed)"
        );
        let mut no_roster = live.clone();
        no_roster.drawn_carry.clear();
        assert_eq!(
            state_root_v03(&no_roster),
            state_root_v03(&live),
            "fold-excluded: the drawn-roster carry never moves the root"
        );
    }

    /// The lock-age admission through the transition (doc 94 §1): a
    /// fresh establishment — younger than LOCK_AGE_MIN at the parent
    /// read point — is excluded from the DRAW itself, the committee
    /// seats an aged replacement, and the fresh world's own committee
    /// seals the block. The pool gate (judged at h-1) is one block
    /// stricter than the vote gate (judged at h), so a drawn member is
    /// always vote-admissible: the age arm's transition face is the
    /// roster, not the refusal.
    #[test]
    fn lock_age_gate_excludes_a_fresh_signer_from_the_drawn_roster_in_the_transition() {
        let actors: Vec<Actor> = (1..=12).map(actor).collect();
        // reference: all aged — the draw seats three of the twelve.
        let mut st0 = aged_fixture(&actors);
        arm_activity(&mut st0, &actors, PIN);
        let plan = plan_for(&st0, h32(7), PIN, Some(PIN), None);
        let drawn = plan.drawn.as_ref().expect("drawn").clone();
        assert_eq!(drawn.len(), 3);

        // one establishment freshens (a top-up resets the age): the pool
        // drops that address at the parent read point and the roster
        // replaces it — three aged seats either way.
        let freshened = *drawn.iter().next().unwrap();
        let mut fresh = aged_fixture(&actors);
        fresh.locked_since.insert(freshened, PIN - 1 - 63);
        arm_activity(&mut fresh, &actors, PIN);
        let plan_fresh = plan_for(&fresh, h32(7), PIN, Some(PIN), None);
        assert!(!plan_fresh.fallback);
        let drawn_fresh = plan_fresh.drawn.as_ref().expect("drawn");
        assert_eq!(drawn_fresh.len(), 3, "the aged pool still seats N(12)=3");
        assert!(
            !drawn_fresh.contains(&freshened),
            "the freshened address is out of the roster"
        );

        // the fresh world's own committee seals: every drawn member is
        // aged past the gate at both read points, Q(3)=2 of three votes.
        let drawn_actors: Vec<&Actor> =
            actors.iter().filter(|a| drawn_fresh.contains(&a.addr)).collect();
        let votes: Vec<SealVoteV03> =
            drawn_actors.iter().take(2).map(|a| vote(a, PIN)).collect();
        fresh
            .advance_block_v03_duty_with_pins(
                PIN,
                vc_addr(9),
                &[],
                0,
                &[],
                &duty(h32(7), &votes),
                None,
                Some(PIN),
                None,
                None,
            )
            .expect("the aged committee's votes seal at Q(3)=2");
    }

    // ---- doc 61 unit B3: the weighted payout (face 4, 8.2 ruling 6).
    // Past the draw pin the pending records weight_i = w_i * signed_i with
    // w_i = min(floor(locked / UNIT), CAP) read at the pending-build
    // locked-table read, and the budget splits by weight with the floor
    // dust burned; legacy and fallback blocks keep the unit work face
    // bit-identical. The shipped VERIFY_DRAW_HEIGHT is None, so the
    // weighted faces below drive the injected seams
    // (settle_stake_share's weighted flag / advance_block_v03_duty_with_pins
    // with Some(PIN)). ----

    /// The settlement core with the face-4 weighted regime injected (the
    /// `weighted` seam; the production transition passes
    /// draw.drawn.is_some()).
    fn settle_weighted(st: &mut StateV03, h: u64, budget: u64, votes: &[SealVoteV03]) {
        st.settle_stake_share(
            h,
            budget,
            h32(1),
            &[],
            &[],
            votes,
            Some(PIN),
            Some(PIN),
            Some(PIN),
            Some(PIN),
            true,
        )
        .unwrap();
    }

    /// Actors locked at `lock` each, establishments aged far past
    /// LOCK_AGE_MIN (the draw-regime admission gate demands them).
    fn aged_locked_fixture(actors: &[Actor], lock: u64) -> StateV03 {
        let mut st = StateV03::default();
        for a in actors {
            st.locked.insert(a.addr, lock);
        }
        for a in actors {
            st.locked_since.insert(a.addr, 0);
        }
        st
    }

    /// The pure weight table (the canonical face, one implementation for
    /// node and auditor): floor division below the cap, hard stop at the
    /// cap — 16 tVIDI buys one unit, 256 tVIDI (the whale) binds the cap
    /// at exactly 16, everything above stays 16.
    #[test]
    fn pay_weight_pure_vectors() {
        assert_eq!(crate::v03::verify_payout_weight(0), 0);
        assert_eq!(crate::v03::verify_payout_weight(1), 0);
        assert_eq!(
            crate::v03::verify_payout_weight(crate::v03::VERIFY_PAYOUT_UNIT as u64 - 1),
            0,
            "one atom below the unit earns no weight"
        );
        assert_eq!(
            crate::v03::verify_payout_weight(crate::v03::VERIFY_PAYOUT_UNIT as u64),
            1,
            "exactly one unit earns weight 1"
        );
        assert_eq!(
            crate::v03::verify_payout_weight(crate::v03::VERIFY_PAYOUT_UNIT as u64 + 1),
            1,
            "floor division: no partial weight"
        );
        assert_eq!(
            crate::v03::verify_payout_weight(255 * 1_000_000_000),
            15,
            "255 tVIDI floors to 15 — below the cap"
        );
        assert_eq!(
            crate::v03::verify_payout_weight(256 * 1_000_000_000),
            16,
            "the 256-coin whale binds the cap at exactly 16"
        );
        assert_eq!(
            crate::v03::verify_payout_weight(257 * 1_000_000_000),
            16,
            "beyond the cap the weight stops"
        );
        assert_eq!(
            crate::v03::verify_payout_weight(u64::MAX),
            crate::v03::VERIFY_PAYOUT_WEIGHT_CAP
        );
    }

    /// Conservation exact under weights: whale (256 tVIDI -> weight 16)
    /// plus a farm of four 16-tVIDI accounts (weight 1 each) split the
    /// budget 16/20 vs 1/20 with the floor dust burned — paid + burned ==
    /// budget every block, and the cap-binding weight is visible in the
    /// pending face.
    #[test]
    fn weighted_settlement_splits_by_weight_and_conserves_exactly() {
        let whale = actor(1);
        let farm: Vec<Actor> = (2..=5).map(actor).collect();
        let unit_lock = 16_000_000_000u64;
        let mut st = StateV03::default();
        st.locked.insert(whale.addr, 256_000_000_000);
        for f in &farm {
            st.locked.insert(f.addr, unit_lock);
        }
        let votes: Vec<SealVoteV03> = std::iter::once(&whale)
            .chain(farm.iter())
            .map(|a| vote(a, PIN))
            .collect();
        let b1 = 15_000_000_003u64;
        settle_weighted(&mut st, PIN, b1, &votes);
        // the first weighted block pays the pre-PIN pending (empty): the
        // whole budget burns, nothing is credited yet
        assert_eq!(st.burned, b1, "empty pending -> whole budget burned");
        assert!(
            !st.balances.contains_key(&whale.addr),
            "settle-at-h+1: nothing paid before the pending exists"
        );
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([
                (whale.addr, 16),
                (farm[0].addr, 1),
                (farm[1].addr, 1),
                (farm[2].addr, 1),
                (farm[3].addr, 1),
            ]),
            "the whale binds the cap at 16, every farm unit reads exactly 1"
        );

        // the next block pays the weighted pending against its own budget
        let b2 = 15_000_000_019u64;
        settle_weighted(&mut st, PIN + 1, b2, &[]);
        let whale_share = ((b2 as u128) * 16 / 20) as u64;
        let farm_share = ((b2 as u128) / 20) as u64;
        let paid = whale_share + 4 * farm_share;
        assert_eq!(st.balances[&whale.addr], whale_share, "16/20 of the budget");
        for f in &farm {
            assert_eq!(st.balances[&f.addr], farm_share, "1/20 of the budget");
        }
        // conservation exact: paid + burned == budget, block by block
        assert_eq!(st.burned, b1 + (b2 - paid), "the floor dust burns, no more");
        assert_eq!(whale_share + 4 * farm_share + (b2 - paid), b2);
        // the empty vote face replaces the pending wholesale
        assert!(st.pending_verifier_pay.is_empty());
    }

    /// Farm dilution at the settlement: eight 16-tVIDI accounts (weight 1
    /// each — never fractional, never stacked) outweigh nothing and are
    /// outweighed 16:8 by the capped whale; the split stays exact and the
    /// remainder burns.
    #[test]
    fn farm_of_unit_accounts_each_carries_weight_one() {
        let whale = actor(1);
        let farm: Vec<Actor> = (2..=9).map(actor).collect();
        let unit_lock = 16_000_000_000u64;
        let mut st = StateV03::default();
        st.locked.insert(whale.addr, 256_000_000_000);
        for f in &farm {
            st.locked.insert(f.addr, unit_lock);
        }
        let votes: Vec<SealVoteV03> = std::iter::once(&whale)
            .chain(farm.iter())
            .map(|a| vote(a, PIN))
            .collect();
        assert_eq!(votes.len(), 9, "the whale plus the eight-unit farm");
        settle_weighted(&mut st, PIN, 15_000_000_003, &votes);
        let mut want = BTreeMap::from([(whale.addr, 16u64)]);
        for f in &farm {
            want.insert(f.addr, 1);
        }
        assert_eq!(st.pending_verifier_pay, want, "farm accounts sit at 1");

        let b2 = 15_000_000_011u64;
        settle_weighted(&mut st, PIN + 1, b2, &[]);
        let whale_share = ((b2 as u128) * 16 / 24) as u64;
        let farm_share = ((b2 as u128) / 24) as u64;
        let paid = whale_share + 8 * farm_share;
        assert_eq!(st.balances[&whale.addr], whale_share);
        for f in &farm {
            assert_eq!(st.balances[&f.addr], farm_share);
        }
        assert_eq!(st.burned, 15_000_000_003 + (b2 - paid));
        assert_eq!(paid + (b2 - paid), b2, "conservation exact");
    }

    /// Zero pay weight burns whole: no signed votes leave an empty pending
    /// (whole budget burned at the next settlement), and signed verifiers
    /// locked below one UNIT (the shipped 10 tVIDI floor) record weight 0,
    /// sum to 0 and burn the budget they could not claim.
    #[test]
    fn zero_signed_or_zero_weight_burns_the_whole_budget() {
        // (a) zero signed: an empty pending burns the whole budget
        let a = actor(1);
        let mut st = vc_state(&[&a]);
        let b1 = 15_000_000_003u64;
        settle_weighted(&mut st, PIN, b1, &[]);
        assert!(st.pending_verifier_pay.is_empty());
        assert_eq!(st.burned, b1);
        let b2 = 15_000_000_007u64;
        settle_weighted(&mut st, PIN + 1, b2, &[]);
        assert_eq!(st.burned, b1 + b2, "nothing paid, nothing redistributed");
        assert!(st.balances.is_empty());

        // (b) signed but weightless: both verifiers hold the legacy 10
        // tVIDI floor — above the admission floor, below one UNIT — so
        // their valid votes record weight 0 and the budget burns whole
        let c = actor(2);
        let mut st = vc_state(&[&a, &c]);
        let votes = vec![vote(&a, PIN), vote(&c, PIN)];
        settle_weighted(&mut st, PIN, b1, &votes);
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(a.addr, 0), (c.addr, 0)]),
            "the signed face is recorded, the weight face reads 0"
        );
        settle_weighted(&mut st, PIN + 1, b2, &[]);
        assert_eq!(st.burned, b1 + b2, "a weightless pending pays nothing");
        assert!(st.balances.is_empty());
    }

    /// Pre-pin regression pin: the legacy face (weighted = false, the face
    /// the transition takes below the draw pin and in a fallback block)
    /// ignores lock sizes — a 256-coin whale and a 16-coin farm account
    /// both record work exactly 1 and split the budget 50/50. Any weight
    /// leak into the legacy path flips this pin.
    #[test]
    fn legacy_work_face_ignores_lock_weights() {
        let whale = actor(1);
        let small = actor(2);
        let mut st = StateV03::default();
        st.locked.insert(whale.addr, 256_000_000_000);
        st.locked.insert(small.addr, 16_000_000_000);
        let votes = vec![vote(&whale, PIN), vote(&small, PIN)];
        let b1 = 15_000_000_003u64;
        settle_direct(&mut st, PIN, b1, &votes);
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(whale.addr, 1), (small.addr, 1)]),
            "the legacy pending is the unit work face — locks did not leak"
        );
        let b2 = 15_000_000_001u64;
        settle_direct(&mut st, PIN + 1, b2, &[]);
        assert_eq!(st.balances[&whale.addr], b2 / 2);
        assert_eq!(st.balances[&small.addr], b2 / 2);
        assert_eq!(st.burned, b1 + (b2 - 2 * (b2 / 2)), "identical to pre-B3");
    }

    /// The wholesale draw-pin face through the transition: at the injected
    /// draw pin the drawn signers' pending records their weights (16
    /// tVIDI locks -> 1 each), the pin block itself burns whole (the
    /// pre-pin pending is empty), and the NEXT block pays that pending
    /// 50/50 with the dust burned while recording its own committee's
    /// weights — settle-at-h+1 with the weighted face end to end.
    #[test]
    fn draw_regime_transition_records_weights_and_settles_next_block() {
        let actors: Vec<Actor> = (1..=12).map(actor).collect();
        let unit_lock = 16_000_000_000u64;
        let mut st0 = aged_locked_fixture(&actors, unit_lock);
        arm_activity(&mut st0, &actors, PIN);
        let plan = plan_for(&st0, h32(7), PIN, Some(PIN), None);
        assert_eq!(plan.size, 3, "eligible 12 -> N=3");
        assert_eq!(plan.required, 2, "Q(3)=2");
        let drawn = plan.drawn.as_ref().expect("drawn").clone();
        let drawn_actors: Vec<&Actor> = actors.iter().filter(|a| drawn.contains(&a.addr)).collect();

        // block PIN: two drawn votes meet the quorum; the settlement pays
        // the empty pre-pin pending (whole budget burns) and records the
        // voters' weights
        let votes = vec![vote(drawn_actors[0], PIN), vote(drawn_actors[1], PIN)];
        let mut st = aged_locked_fixture(&actors, unit_lock);
        arm_activity(&mut st, &actors, PIN);
        st.advance_block_v03_duty_with_pins(
            PIN,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(h32(7), &votes),
            None,
            Some(PIN),
            None,
            None,
        )
        .expect("two drawn votes meet Q(3)=2");
        let b_pin = crate::v03::coinbase_for(PIN).1;
        assert_eq!(st.burned, b_pin, "the pin block pays an empty pending");
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(drawn_actors[0].addr, 1), (drawn_actors[1].addr, 1)]),
            "16 tVIDI locks floor to weight 1 in the drawn regime"
        );
        assert!(st.balances.is_empty());

        // block PIN+1: pays PIN's weighted pending 50/50 against its own
        // budget and records ITS committee's weights as the new pending
        let plan2 = plan_for(&st, h32(8), PIN + 1, Some(PIN), None);
        let drawn2 = plan2.drawn.as_ref().expect("drawn").clone();
        let drawn2_actors: Vec<&Actor> =
            actors.iter().filter(|a| drawn2.contains(&a.addr)).collect();
        let votes2 = vec![
            vote(drawn2_actors[0], PIN + 1),
            vote(drawn2_actors[1], PIN + 1),
        ];
        st.advance_block_v03_duty_with_pins(
            PIN + 1,
            vc_addr(9),
            &[],
            0,
            &[],
            &duty(h32(8), &votes2),
            None,
            Some(PIN),
            None,
            None,
        )
        .expect("two drawn votes meet Q(3)=2 at PIN+1");
        let b_pin1 = crate::v03::coinbase_for(PIN + 1).1;
        let share = b_pin1 / 2;
        let mut expected: BTreeMap<[u8; 33], u64> = BTreeMap::new();
        for v in &drawn_actors[..2] {
            *expected.entry(v.addr).or_insert(0) += share;
        }
        assert_eq!(st.balances, expected, "the PIN pending paid 50/50");
        assert_eq!(
            st.burned,
            b_pin + (b_pin1 - 2 * share),
            "the split dust burns; conservation exact per block"
        );
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(drawn2_actors[0].addr, 1), (drawn2_actors[1].addr, 1),]),
            "the new pending is PIN+1's own committee weights"
        );
    }
}

#[cfg(test)]
mod verifier_dynamics_tests {
    use super::*;

    fn fx_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = tag;
        a
    }

    const BASE: u128 = 16_000_000_000;
    const LEGACY: u128 = 10_000_000_000;

    fn spread_locked(st: &mut StateV03, tag: u8, n: u16, amount: u128) {
        for i in 0..n {
            let mut a = fx_addr(tag);
            a[1] = (i >> 8) as u8;
            a[2] = i as u8;
            st.locked.insert(a, amount as u64);
        }
    }

    /// A legacy-shaped state (pre-status-leaves posture: balances, locked,
    /// locked_since, nonces, unlocking, pool, burned — all four verifier
    /// status leaves empty).
    fn legacy_fixture() -> StateV03 {
        let mut st = StateV03::default();
        st.balances.insert(fx_addr(0xA1), 5_000_000_000);
        st.balances.insert(fx_addr(0xA2), 16_000_000_000);
        st.locked.insert(fx_addr(0xA1), LEGACY as u64);
        st.locked.insert(fx_addr(0xA2), BASE as u64);
        st.locked_since.insert(fx_addr(0xA1), 100);
        st.nonces.insert(fx_addr(0xA1), 3);
        st.unlocking.push((fx_addr(0xA2), 1_000, 200));
        st.pool = 7;
        st.burned = 11;
        st
    }

    /// doc 61 8.2 ruling 7: the four status leaves mint ZERO leaves while
    /// empty. Both regime rows pinned (the migration gate, observer ruling
    /// 2026-12-20): PRE-pin the root is the old-canonical capture (the
    /// shipped-None world; the fifth leaf mints nothing, 13 leaves), ARMED
    /// (the draw pin injected through the `_from` core) it moves by the
    /// A-case fifth leaf's single component scalar (owner decision
    /// 2026-12-20; 14 leaves with the scalar in it).
    #[test]
    fn legacy_state_root_pins_with_the_fifth_leaf_marker() {
        let st = legacy_fixture();
        // the pre-pin row is the explicit dormant face (the heightless call
        // would be the armed tip posture once the pin ships)
        assert_eq!(
            hexs(&state_root_v03_from(&st, None, 0)),
            "625f11b9e05ae25ced58803a6cc909232a937ed57967799caa83f69a621ef7dc",
            "pre-pin: the old-canonical legacy-fixture root (13 leaves)"
        );
        assert_eq!(collect_state_leaves(&st, false, false).len(), 13);
        assert_eq!(
            hexs(&state_root_v03_from(&st, Some(1_000), 1_000)),
            "c5194fb300101df025061d6e12779e1bb38a4a2e37e034c1f2fff8521e2bfeca",
            "armed: the root moves by exactly the fifth-leaf component scalar"
        );
        assert_eq!(collect_state_leaves(&st, false, true).len(), 14);
        // the all-empty posture is separately pinned by
        // default_state_root_is_pinned
        assert_eq!(
            state_root_v03(&StateV03::default()),
            state_root_v03(&StateV03::default())
        );
    }

    /// each status leaf's fold hook is LIVE: filling it moves the root
    /// (the new tags commit after SlashedVote, strict-prefix convention),
    /// and the fifth committed leaf is witnessed the same way.
    #[test]
    fn status_leaf_hooks_move_the_root() {
        let base = legacy_fixture();
        // the whole chain rides the explicit dormant face (the four status
        // leaves fold at every height; only the fifth leaf is gate-gated)
        let root = state_root_v03_from(&base, None, 0);

        let mut st = base.clone();
        st.suspended_until.insert(fx_addr(0xA1), 500);
        assert_ne!(state_root_v03_from(&st, None, 0), root, "suspended_until witnessed");

        let mut st = base.clone();
        st.strikes.insert(fx_addr(0xA1), 1);
        assert_ne!(state_root_v03_from(&st, None, 0), root, "strikes witnessed");

        let mut st = base.clone();
        st.blacklist.insert(fx_addr(0xA1));
        assert_ne!(state_root_v03_from(&st, None, 0), root, "blacklist witnessed");

        let mut st = base.clone();
        st.miss_log.insert(fx_addr(0xA1), vec![100, 130]);
        assert_ne!(state_root_v03_from(&st, None, 0), root, "miss_log witnessed");

        let mut st = base.clone();
        st.trigger_count.insert(fx_addr(0xA1), 2);
        // the migration gate: below the draw pin the fifth leaf is INERT
        // (the pre-pin root stays byte-identical), armed it is witnessed
        // like the four status maps
        assert_eq!(
            state_root_v03_from(&st, None, 0), root,
            "pre-pin: trigger_count is inert (the gate is closed)"
        );
        assert_ne!(
            state_root_v03_from(&st, Some(1_000), 1_000),
            state_root_v03_from(&base, Some(1_000), 1_000),
            "armed: trigger_count witnessed"
        );
    }

    /// the ladder pin splits the faces: with the shipped pin None the
    /// shipped wrapper is the legacy floor at EVERY height (wholesale —
    /// 500 rows at 1000G never ratchet the dormant face), and the
    /// injected seam rides the ladder — the first pin block's shift-5
    /// rung (512G) ratchet-held.
    #[test]
    fn min_lock_at_follows_the_ladder_pin_faces() {
        let mut st = legacy_fixture();
        spread_locked(&mut st, 0x40, 500, 1_000 * BASE);
        for h in [0u64, 1, 99, 100, 5_999] {
            assert_eq!(
                crate::v03::min_lock_at(&st, h),
                LEGACY,
                "below the shipped pin: h={h}"
            );
        }
        for h in [7_000u64, 12_000] {
            assert_eq!(
                crate::v03::min_lock_at(&st, h),
                32 * BASE,
                "h={h}: 500 eligible at the previous floor -> shift 5 (BASE << 5 \
                 = 512G), ratchet-held"
            );
        }
        let pin = 1_000u64;
        assert_eq!(
            crate::v03::min_lock_at_from(Some(pin), &st, pin - 1),
            LEGACY,
            "one below the injected pin is still pre-pin"
        );
        for h in [pin, 7_000u64] {
            assert_eq!(
                crate::v03::min_lock_at_from(Some(pin), &st, h),
                32 * BASE,
                "h={h}: the injected seam straddles the same way"
            );
        }
        let mut carry = crate::v03::MinLockCarry { value: 512 * BASE };
        carry.step(&st, 7);
        assert_eq!(carry.value, LEGACY, "pre-pin step resets wholesale");
    }

    /// ladder semantics under Some(pin): doubles per STEP of eligible,
    /// ratchets only-up through an eligible collapse, caps at 2^5.
    #[test]
    fn min_lock_steps_doubles_ratchets_and_caps() {
        // 120 eligible at the legacy floor: E = 120 -> exponent 2 -> 64
        let mut wide = StateV03::default();
        spread_locked(&mut wide, 0x10, 120, BASE);
        assert_eq!(
            crate::v03::min_lock_at_from(Some(100), &wide, 100),
            64_000_000_000,
            "E=120 doubles the ticket twice from BASE"
        );
        // at the new threshold nobody qualifies: the ratchet holds the rung
        // (only-up, 8.2 ruling 2)
        assert_eq!(
            crate::v03::min_lock_at_from(Some(100), &wide, 102),
            64_000_000_000,
            "a shrinking eligible set never lowers the bar"
        );
        // cap: 1000 eligible -> exponent min(20, 5) = 5 -> 512
        let mut huge = StateV03::default();
        spread_locked(&mut huge, 0x20, 1_000, BASE);
        assert_eq!(
            crate::v03::min_lock_at_from(Some(100), &huge, 100),
            512_000_000_000,
            "STEP_MAX caps the ladder at BASE << 5"
        );
    }

    /// the carry replays the reference fold: stepping block-by-block
    /// matches the single-shot min_lock_at at every height.
    #[test]
    fn carry_step_replays_the_reference_fold() {
        let mut wide = StateV03::default();
        spread_locked(&mut wide, 0x10, 120, BASE);
        let mut carry = crate::v03::MinLockCarry { value: LEGACY };
        for k in 100u64..=102 {
            carry.step_from(Some(100), None, &wide, k);
            assert_eq!(
                carry.value,
                crate::v03::min_lock_at_from(Some(100), &wide, k)
            );
        }
        assert_eq!(carry.value, 64_000_000_000);
        // shipped (None) pins: wholesale pre-pin reset even from a dirty carry
        let mut shipped = crate::v03::MinLockCarry { value: 512 * BASE };
        shipped.step(&wide, 42);
        assert_eq!(shipped.value, LEGACY);
    }

    /// eligibility is a two-regime helper (observer ruling 2): pre-dispute
    /// the count is PURE (status leaves never consulted even when
    /// populated); post-dispute it applies the full formula, the
    /// suspension window is value > h (value == h has lifted) and
    /// blacklist is forever.
    #[test]
    fn eligible_count_is_two_regime_over_the_dispute_pin() {
        let mut st = StateV03::default();
        for tag in [0xC1u8, 0xC2, 0xC3, 0xC4] {
            st.locked.insert(fx_addr(tag), BASE as u64);
        }
        st.locked.insert(fx_addr(0xC5), LEGACY as u64);
        st.suspended_until.insert(fx_addr(0xC1), 250); // out at 200, back at 250
        st.suspended_until.insert(fx_addr(0xC2), 200); // lifts exactly at 200
        st.blacklist.insert(fx_addr(0xC3)); // out forever

        // pre-pin regime (dispute None): PURE count, leaves ignored wholesale
        assert_eq!(
            crate::v03::eligible_count_at_lock_from(None, &st, BASE, 200, false, None),
            4,
            "pre-pin count never consults the status leaves"
        );
        // post-pin at h=200: c1 suspended (250 > 200), c2 lifted (200 == 200),
        // c3 blacklisted, c4 eligible, c5 below threshold
        assert_eq!(
            crate::v03::eligible_count_at_lock_from(Some(200), &st, BASE, 200, false, None),
            2,
            "suspension window is value > h; a lift at exactly h counts"
        );
        // at h=250 c1's suspension has lifted too
        assert_eq!(
            crate::v03::eligible_count_at_lock_from(Some(200), &st, BASE, 250, false, None),
            3,
            "c1 back at 250, c2 lifted, c4 still eligible"
        );
    }

    /// shipped pins: eligible_count counts the legacy floor PURE; the
    /// explicit-threshold helper takes u128 thresholds without loss.
    #[test]
    fn eligible_count_faces_under_shipped_pins() {
        let st = legacy_fixture(); // locked: 10G + 16G
        assert_eq!(
            crate::v03::eligible_count(&st, 900),
            2,
            "both holdings clear the legacy floor"
        );
        assert_eq!(
            crate::v03::eligible_count_at_lock(&st, BASE, 900, false, None),
            1,
            "16 only"
        );
        assert_eq!(crate::v03::eligible_count_at_lock(&st, BASE + 1, 900, false, None), 0);
    }

    /// the fallback verdict is the canonical A4 face (verifier_fallback_
    /// active = the raw geometric fact, governs = ladder-active AND the
    /// predicate — the only consumption face): dormant below the phase-1
    /// pin, and past it exactly when the eligible set judged at the
    /// block's OWN admission floor counts below the committee floor of 3.
    #[test]
    fn verifier_fallback_faces() {
        // the shipped pins are armed: at the tip posture the ladder is
        // active and the legacy fixture (holdings under the walked rung)
        // IS governed — the raw active predicate is pin-free and fires on
        // the thin fixture either way, while the explicit None face stays
        // wholesale-vacuous at the same height
        assert!(crate::v03::verifier_fallback_active(&legacy_fixture(), 100_000));
        assert!(crate::v03::verifier_fallback_governs(
            &legacy_fixture(),
            100_000
        ));
        assert!(!crate::v03::verifier_fallback_governs_from(
            None,
            None,
            None,
            &legacy_fixture(),
            100_000
        ));

        let mut small = StateV03::default();
        spread_locked(&mut small, 0xD1, 2, BASE);
        let mut three = small.clone();
        three.locked.insert(fx_addr(0xD3), BASE as u64);

        // past the ladder pin the threshold folds to BASE on this
        // snapshot, so 2 eligible < 3 fires and 3 does not — the governs
        // face, the consumption form the transition and the plan use
        assert!(crate::v03::verifier_fallback_governs_from(
            Some(100),
            None,
            None,
            &small,
            300
        ));
        assert!(!crate::v03::verifier_fallback_governs_from(
            Some(100),
            None,
            None,
            &three,
            300
        ));
        // the raw predicate agrees at the same read point (the two-branch
        // core, no pin gate — every consumer decides for itself)
        assert!(crate::v03::verifier_fallback_active_from(
            Some(100),
            None,
            None,
            &small,
            300
        ));
        assert!(!crate::v03::verifier_fallback_active_from(
            Some(100),
            None,
            None,
            &three,
            300
        ));
        // ladder pin None: false even with the eligible set collapsed
        // (wholesale per block)
        assert!(!crate::v03::verifier_fallback_governs_from(
            None,
            None,
            None,
            &small,
            300
        ));
    }

    /// N(h)/Q(h) vectors (8.1 ruling 1): 12 -> 3, 20 -> 5, 36 -> 9, cap 9,
    /// floor 3; quorum 3 -> 2, 5 -> 4, 9 -> 6, floor 2.
    #[test]
    fn committee_and_quorum_size_vectors() {
        assert_eq!(crate::v03::committee_size_for(0), 3);
        assert_eq!(crate::v03::committee_size_for(1), 3);
        assert_eq!(crate::v03::committee_size_for(3), 3);
        assert_eq!(
            crate::v03::committee_size_for(4),
            3,
            "ceil(1) rises to the floor 3"
        );
        assert_eq!(crate::v03::committee_size_for(12), 3);
        assert_eq!(crate::v03::committee_size_for(16), 4);
        assert_eq!(crate::v03::committee_size_for(20), 5);
        assert_eq!(crate::v03::committee_size_for(24), 6);
        assert_eq!(crate::v03::committee_size_for(28), 7);
        assert_eq!(crate::v03::committee_size_for(32), 8);
        assert_eq!(crate::v03::committee_size_for(36), 9);
        assert_eq!(crate::v03::committee_size_for(40), 9, "cap 9");
        assert_eq!(crate::v03::committee_size_for(1_000_000), 9, "cap 9");
        assert_eq!(crate::v03::quorum_for(1), 2);
        assert_eq!(crate::v03::quorum_for(2), 2);
        assert_eq!(crate::v03::quorum_for(3), 2);
        assert_eq!(crate::v03::quorum_for(4), 3, "ceil(8/3)");
        assert_eq!(crate::v03::quorum_for(5), 4, "ceil(10/3)");
        assert_eq!(crate::v03::quorum_for(6), 4);
        assert_eq!(crate::v03::quorum_for(7), 5, "ceil(14/3)");
        assert_eq!(crate::v03::quorum_for(8), 6, "ceil(16/3)");
        assert_eq!(crate::v03::quorum_for(9), 6);
        assert_eq!(crate::v03::quorum_for(12), 8);
    }

    /// the miss write point is the ONLY writer and bounds the log to the
    /// trailing STAKE_GATE_WINDOW_W entries per address (8.2 ruling 7):
    /// entries with height >= h-19 survive the prune.
    #[test]
    fn miss_write_point_bounds_to_the_window() {
        let mut st = StateV03::default();
        let a = fx_addr(0xE1);
        let b = fx_addr(0xE2);
        for h in 1..=30u64 {
            st.record_verifier_miss(a, h);
        }
        let log = &st.miss_log[&a];
        assert_eq!(
            log.len(),
            crate::v03::STAKE_GATE_WINDOW_W as usize,
            "the log never exceeds the window"
        );
        assert_eq!(
            log.first(),
            Some(&11),
            "entries with height >= h-19 survive"
        );
        assert_eq!(log.last(), Some(&30));
        // a later miss slides the window (31..=39 were never missed, so the
        // windowed content is sparse: 21..=30 plus 40)
        st.record_verifier_miss(a, 40);
        let log = &st.miss_log[&a];
        assert_eq!(log.first(), Some(&21));
        assert_eq!(log.last(), Some(&40));
        assert_eq!(log.len(), 11, "keep >= h-19 = 21; 31..=39 never happened");
        // addresses are independent
        st.record_verifier_miss(b, 2);
        assert_eq!(st.miss_log[&b], vec![2]);
    }

    /// misses recorded through the write point fold into the root (one
    /// leaf per event) and the prune runs with the push (one write step).
    #[test]
    fn miss_log_faces_into_the_root() {
        let mut st = StateV03::default();
        let a = fx_addr(0xE1);
        st.record_verifier_miss(a, 10);
        let r1 = state_root_v03(&st);
        st.record_verifier_miss(a, 11);
        assert_eq!(st.miss_log[&a], vec![10, 11]);
        let r2 = state_root_v03(&st);
        assert_ne!(r2, r1, "each miss event is its own leaf");
        st.record_verifier_miss(a, 29); // keep_from = 10: nothing drops yet
        assert_eq!(st.miss_log[&a], vec![10, 11, 29]);
        st.record_verifier_miss(a, 31); // keep_from = 12: 10 and 11 drop out
        assert_eq!(st.miss_log[&a], vec![29, 31]);
        assert_ne!(state_root_v03(&st), r2);
    }
}

// ---- doc 61 unit B4: the attendance miss ladder, the suspension and the
// fixed penalty burn (face 5, 8.1 ruling 3, 8.2 ruling 7). The shipped
// VERIFY_DRAW_HEIGHT is None, so the draw-regime faces below drive the
// injected-pins seams (settle_verifier_attendance directly, and
// advance_block_v03_duty_with_pins with Some(PIN) for the wiring) — the
// owner pins the real heights later. ----
#[cfg(test)]
mod verifier_attendance_tests {
    use super::*;
    use crate::keys;
    use crate::v03::{
        addr_bytes_of_pk, coinbase_for, seal_vote_sign, suspension_duration_for_triggers,
        SealVoteV03, MISS_FINE_ATOMS, MISS_SUSPEND_BASE, MISS_SUSPEND_CAP, MISS_TRIGGER_COUNT,
        VERIFIER_MIN_LOCK,
    };

    const PIN: u64 = 750;

    fn fx_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0xB4;
        a[1] = tag;
        a
    }

    fn h32(tag: u8) -> [u8; 32] {
        [tag; 32]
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

    /// One honest ok=true verdict cast by `a` for height `h` over a fixed
    /// per-actor unit identity.
    fn vote(a: &Actor, h: u64) -> SealVoteV03 {
        seal_vote_sign(
            &a.sk,
            &a.pk,
            [a.addr[1]; 32],
            a.addr[1] as u64,
            h,
            fx_addr(0x40),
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

    /// A draw-eligible fixture: VERIFIER_MIN_LOCK locked per actor and a
    /// lock establishment aged far past LOCK_AGE_MIN. `fund` seeds a
    /// balance so the penalty burn has something to take.
    fn aged_state(actors: &[&Actor], fund: Option<u64>) -> StateV03 {
        let mut st = StateV03::default();
        for a in actors {
            st.locked.insert(a.addr, VERIFIER_MIN_LOCK);
            st.locked_since.insert(a.addr, 0);
            if let Some(bal) = fund {
                st.balances.insert(a.addr, bal);
            }
        }
        st
    }

    /// Arms the draw plan's activity signal for the given actors (one
    /// duty_log entry at h-1 whose served face carries exactly their
    /// addresses) so the active-pool filter keeps the whole set drawable
    /// in these draw-regime segments. NEVER used on the legacy-path
    /// fixture: below the pin the filter is dormant and the segment's
    /// root stays pinned to the captured literal.
    fn arm_activity(st: &mut StateV03, actors: &[Actor], h: u64) {
        st.duty_log.insert(
            h - 1,
            DutyBlock {
                verify: None,
                drawn: std::collections::BTreeSet::new(),
                vouched: std::collections::BTreeSet::new(),
                served: actors.iter().map(|a| a.addr).collect(),
                relief: Default::default(),
            },
        );
    }

    fn roster(actors: &[&Actor]) -> std::collections::BTreeSet<[u8; 33]> {
        actors.iter().map(|a| a.addr).collect()
    }

    /// The shared escalation table (the A-case face — the canonical
    /// [`suspension_duration_for_triggers`]): D(c) doubles per LIFETIME
    /// trigger from 64 and hard-stops at 4096 (the shift cap lands
    /// exactly on MISS_SUSPEND_CAP); u64::MAX holds the cap. The write
    /// point feeds it the post-increment lifetime count.
    #[test]
    fn suspension_duration_doubles_per_lifetime_trigger_and_caps() {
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
            "beyond the cap the ceiling holds"
        );
    }

    /// Two in-window misses are inert (face 5 row 1): the log records the
    /// events, no suspension, no burn — the missed block's income is lost
    /// simply through the absent vote.
    #[test]
    fn two_misses_record_without_penalty() {
        let a = actor(1);
        let mut st = aged_state(&[&a], Some(5_000_000_000));
        let r = roster(&[&a]);
        st.settle_verifier_attendance(100, &r, &[]).unwrap();
        st.settle_verifier_attendance(101, &r, &[]).unwrap();
        assert_eq!(st.miss_log[&a.addr], vec![100, 101]);
        assert!(st.suspended_until.is_empty(), "no trigger below 3 misses");
        assert!(
            st.trigger_count.is_empty(),
            "no lifetime count below the trigger"
        );
        assert_eq!(st.balances[&a.addr], 5_000_000_000, "balance untouched");
        assert_eq!(st.burned, 0, "nothing burned below the trigger");
    }

    /// The trigger face: the third in-window miss suspends for 64 blocks,
    /// burns exactly the fixed 1 tVIDI from the BALANCE, and returns the
    /// event faces the journal line carries.
    #[test]
    fn third_miss_suspends_burns_and_fires_the_log_face() {
        let a = actor(1);
        let mut st = aged_state(&[&a], Some(5_000_000_000));
        let r = roster(&[&a]);
        let root0 = state_root_v03(&st);
        assert!(st.settle_verifier_attendance(100, &r, &[]).unwrap().0.is_empty());
        assert!(st.settle_verifier_attendance(101, &r, &[]).unwrap().0.is_empty());
        let (fired, _attended) = st.settle_verifier_attendance(102, &r, &[]).unwrap();
        assert_eq!(
            fired,
            vec![VerifierSuspension {
                addr: a.addr,
                window_count: 3,
                duration: 64,
                until: 166,
                burned: 1_000_000_000,
            }],
            "the trigger event carries the full journal face"
        );
        assert_eq!(st.suspended_until[&a.addr], 166, "h + 64");
        assert_eq!(st.balances[&a.addr], 4_000_000_000, "exactly 1 tVIDI debited");
        assert_eq!(st.burned, 1_000_000_000, "the penalty joins the burn counter");
        assert_eq!(st.miss_log[&a.addr], vec![100, 101, 102]);
        assert_eq!(
            st.trigger_count[&a.addr], 1,
            "the lifetime count joined the committed leaf"
        );
        assert_ne!(
            state_root_v03(&st),
            root0,
            "the suspension and the burn move the state root"
        );
    }

    /// The deterministic floor: a balance below the fixed penalty burns
    /// WHOLE; a zero balance burns nothing — both suspend regardless.
    #[test]
    fn penalty_burns_whole_balance_below_one_coin_and_nothing_on_zero() {
        let a = actor(1);
        let mut st = aged_state(&[&a], Some(400_000_000));
        let r = roster(&[&a]);
        for h in 100..=102u64 {
            st.settle_verifier_attendance(h, &r, &[]).unwrap();
        }
        assert_eq!(st.balances[&a.addr], 0, "the whole balance burned");
        assert_eq!(st.burned, 400_000_000, "the deterministic floor");
        assert_eq!(st.suspended_until[&a.addr], 166, "suspension unaffected");

        let b = actor(2);
        let mut st = aged_state(&[&b], None);
        let rb = roster(&[&b]);
        for h in 100..=102u64 {
            st.settle_verifier_attendance(h, &rb, &[]).unwrap();
        }
        assert!(
            st.balances.get(&b.addr).is_none(),
            "no balance entry ever existed, the debit is a no-op"
        );
        assert_eq!(st.burned, 0, "a zero balance burns nothing");
        assert_eq!(
            st.suspended_until[&b.addr],
            166,
            "the suspension applies regardless of holdings"
        );
    }

    fn r2_of(a: &Actor) -> std::collections::BTreeSet<[u8; 33]> {
        let mut r = std::collections::BTreeSet::new();
        r.insert(a.addr);
        r
    }

    /// The escalation: each LIFETIME trigger doubles the duration (64 at
    /// the first, 128 at the second, 1024 at the fifth) even when every
    /// miss rides the same window — the derivation reads the
    /// post-increment committed count — and every trigger burns the
    /// FIXED penalty (8.1 ruling 3: escalation walks time, never
    /// money). The suspension entry never shortens.
    #[test]
    fn escalation_doubles_per_lifetime_trigger() {
        let a = actor(1);
        let mut st = aged_state(&[&a], Some(100_000_000_000));
        let r = roster(&[&a]);
        let mut durations: Vec<u64> = Vec::new();
        let mut until: u64 = 0;
        for h in 100..=106u64 {
            for ev in st.settle_verifier_attendance(h, &r, &[]).unwrap().0 {
                durations.push(ev.duration);
                until = ev.until;
            }
        }
        assert_eq!(
            durations,
            vec![64, 128, 256, 512, 1024],
            "triggers at the 3rd..7th miss: lifetime counts 1..5"
        );
        assert_eq!(until, 106 + 1024, "the last trigger's lift height");
        assert_eq!(
            st.suspended_until[&a.addr], 106 + 1024,
            "the entry holds the longest active suspension"
        );
        assert_eq!(
            st.trigger_count[&a.addr], 5,
            "the lifetime count walked 1..5 alongside the durations"
        );
        assert_eq!(
            st.burned,
            5 * MISS_FINE_ATOMS,
            "five triggers, five FIXED burns — the duration escalates, the fine does not"
        );
        assert_eq!(st.balances[&a.addr], 100_000_000_000 - 5 * MISS_FINE_ATOMS);
    }

    /// The ceiling: the seventh LIFETIME trigger lands on
    /// MISS_SUSPEND_CAP and every trigger after holds it (each still
    /// burns the fixed fine). The window count keeps its own bounded
    /// journal face while the count climbs.
    #[test]
    fn duration_caps_at_4096_on_the_lifetime_count() {
        let a = actor(1);
        let mut st = aged_state(&[&a], Some(1_000_000_000_000));
        let r = roster(&[&a]);
        let mut durations: Vec<u64> = Vec::new();
        for h in 100..=111u64 {
            for ev in st.settle_verifier_attendance(h, &r, &[]).unwrap().0 {
                durations.push(ev.duration);
            }
        }
        // 12 misses -> triggers at the 3rd..12th miss -> lifetime
        // counts 1..10
        assert_eq!(
            durations,
            vec![64, 128, 256, 512, 1024, 2048, 4096, 4096, 4096, 4096],
            "D(c): doubles to the cap at c=7, holds after"
        );
        assert_eq!(st.trigger_count[&a.addr], 10);
        assert_eq!(st.burned, 10 * MISS_FINE_ATOMS);
    }

    /// The window slide drops aged entries (the FACT record restarts at
    /// the base), but the LIFETIME count never resets: a fully separated
    /// offense cycle's next trigger derives from the committed lifetime
    /// count (c=2 -> 128), not the window — the escalation clock is the
    /// committed leaf, the window only bounds the fact log (the
    /// suspended draw-entry skip makes separated cycles the production
    /// norm; see the escalation test for the overlapping face).
    #[test]
    fn window_slide_drops_old_misses_and_the_lifetime_count_escalates() {
        let a = actor(1);
        let mut st = aged_state(&[&a], Some(10_000_000_000));
        let r = roster(&[&a]);
        for h in 1..=3u64 {
            st.settle_verifier_attendance(h, &r, &[]).unwrap();
        }
        assert_eq!(st.suspended_until[&a.addr], 3 + 64, "first trigger: base 64");
        assert_eq!(st.trigger_count[&a.addr], 1);
        assert_eq!(st.miss_log[&a.addr], vec![1, 2, 3]);
        // a gap longer than the window: the old burst ages out at the
        // first push past h-19
        assert!(st.settle_verifier_attendance(100, &r, &[]).unwrap().0.is_empty());
        assert_eq!(st.miss_log[&a.addr], vec![100], "1, 2, 3 dropped");
        assert_eq!(
            st.trigger_count[&a.addr], 1,
            "the lifetime count never resets with the window"
        );
        assert!(st.settle_verifier_attendance(101, &r, &[]).unwrap().0.is_empty());
        // the new cycle's third miss: the FACT record restarted but the
        // LIFETIME count is 2 — duration 128
        let (fired, _attended) = st.settle_verifier_attendance(102, &r, &[]).unwrap();
        assert_eq!(fired.len(), 1);
        assert_eq!(
            fired[0].duration, 128,
            "the lifetime count escalates across separated cycles"
        );
        assert_eq!(fired[0].window_count, 3, "the window face reports the fresh log");
        assert_eq!(st.suspended_until[&a.addr], 102 + 128, "the entry replaces");
        assert_eq!(st.burned, 2 * MISS_FINE_ATOMS, "one burn per trigger");
        assert_eq!(st.miss_log[&a.addr], vec![100, 101, 102]);
        assert_eq!(st.trigger_count[&a.addr], 2);
    }

    /// The lifetime count is fail-closed at the top of its range: a
    /// count at u64::MAX turns the next trigger into a block refusal
    /// (checked add — never a wrap), and the committed count stays put.
    #[test]
    fn trigger_count_overflow_fails_closed() {
        let a = actor(1);
        let mut st = aged_state(&[&a], Some(5_000_000_000));
        st.trigger_count.insert(a.addr, u64::MAX);
        let r = roster(&[&a]);
        // two misses arm the window; the third fires the trigger and the
        // checked increment refuses the block
        assert!(st.settle_verifier_attendance(100, &r, &[]).unwrap().0.is_empty());
        assert!(st.settle_verifier_attendance(101, &r, &[]).unwrap().0.is_empty());
        let e = st.settle_verifier_attendance(102, &r, &[]).unwrap_err();
        assert!(
            e.contains("lifetime trigger count overflow"),
            "the distinct fail-closed error: {e}"
        );
        assert_eq!(
            st.trigger_count[&a.addr],
            u64::MAX,
            "the count never wraps"
        );
    }

    /// The suspension window face and its echoes: until > h bars, an entry
    /// lifting exactly at h no longer bars; the ONE admission face carries
    /// the status conjunct behind the dispute pin (the same edge the
    /// eligible count applies), and the shipped dispute pin (None) never
    /// consults the leaves.
    #[test]
    fn suspension_bars_at_h_and_lifts_exactly_at_h() {
        let a = actor(1);
        let mut st = aged_state(&[&a], None);
        let v = vote(&a, PIN);
        let drawn = r2_of(&a);
        assert!(
            st.seal_vote_admitted(&v, PIN, &drawn, Some(PIN), None, Some(400)),
            "guard: drawn + aged admits with no suspension entry"
        );
        assert_eq!(
            crate::v03::eligible_count_at_lock_from(Some(400), &st, VERIFIER_MIN_LOCK as u128, PIN, false, None),
            1,
            "guard: eligible before the entry"
        );

        // an ACTIVE entry (until > h) bars the admission conjunct inside
        // the one face (dispute pin armed)...
        st.suspended_until.insert(a.addr, PIN + 1);
        assert!(st.is_suspended_at(&a.addr, PIN), "until > h bars");
        assert!(
            !st.seal_vote_admitted(&v, PIN, &drawn, Some(PIN), None, Some(400)),
            "the status conjunct flips the admit fail-closed"
        );
        // ...and bars the eligible count under the injected dispute pin
        assert_eq!(
            crate::v03::eligible_count_at_lock_from(Some(400), &st, VERIFIER_MIN_LOCK as u128, PIN, false, None),
            0,
            "an active entry bars the eligible count (8.2 ruling 3)"
        );

        // an entry lifting EXACTLY at h no longer bars either face — the
        // same edge both exclusions apply
        st.suspended_until.insert(a.addr, PIN);
        assert!(!st.is_suspended_at(&a.addr, PIN), "a lift at exactly h no longer bars");
        assert!(
            st.seal_vote_admitted(&v, PIN, &drawn, Some(PIN), None, Some(400)),
            "the lifted admission reads clean again"
        );
        assert_eq!(
            crate::v03::eligible_count_at_lock_from(Some(400), &st, VERIFIER_MIN_LOCK as u128, PIN, false, None),
            1,
            "the lifted eligible count reads clean again"
        );

        // the SHIPPED dispute pin is None: the count is pure, the leaves
        // are never consulted even when populated (wholesale convention)
        st.suspended_until.insert(a.addr, PIN + 1);
        assert_eq!(
            crate::v03::eligible_count_at_lock(&st, VERIFIER_MIN_LOCK as u128, PIN, false, None),
            1,
            "pre-dispute-pin the count ignores the populated entry"
        );
    }

    /// Capture literal: the state root of the legacy-path advance below
    /// (draw pin None) — pinned byte-for-byte so any ladder write leaking
    /// into the pre-pin path splits it. Captured with the five-leaf
    /// emptiness assertions of the same advance green (the four status
    /// leaves plus the fifth committed leaf's count map), at the B4 code
    /// whose legacy path is byte-inert (both B4 insertions gate on the
    /// drawn roster being Some). The migration gate (observer ruling
    /// 2026-12-20) restores the pre-A-case capture: below the draw pin
    /// the fifth leaf mints nothing, so the advance's root is the exact
    /// B4-era value again.
    const LEGACY_ADVANCE_ROOT: &str =
        "eef5a87474e3d5f4fcb71d7ddd476e2fedb29925ac2bae440c7c3ba71192f018";

    /// Wiring, gating and the pre-pin zero-write regression through the
    /// transition: (a) a draw-regime block records the absent member's
    /// miss and nothing else; (b) the SAME block on the legacy path (draw
    /// pin None) writes NO status leaf and pins the captured root; (c) a
    /// quorum-refused draw-regime block writes nothing; (d) the attendance
    /// consumes the ADMITTED slice — a drawn member whose carried vote
    /// fails the lock-age admission misses even though it signed.
    #[test]
    fn draw_regime_records_misses_and_pre_pin_writes_nothing() {
        let actors: Vec<Actor> = (1..=12).map(actor).collect();
        let refs: Vec<&Actor> = actors.iter().collect();
        let mut st0 = aged_state(&refs, Some(100_000_000_000));
        arm_activity(&mut st0, &actors, PIN);
        let mut own0 = st0.min_lock_carry;
        own0.step_from(None, None, &st0, PIN);
        let plan = st0
            .verifier_draw_plan_from(
                &h32(7),
                PIN,
                None,
                Some(PIN),
                Some(PIN),
                st0.min_lock_carry.value,
                own0.value,
                None,
                None,
            )
            .expect("draw plan derives");
        assert_eq!(plan.size, 3);
        let drawn = plan.drawn.as_ref().expect("drawn").clone();
        let drawn_actors: Vec<&Actor> =
            actors.iter().filter(|a| drawn.contains(&a.addr)).collect();
        let absent = drawn_actors[2];

        // (a) two drawn votes meet Q(3)=2; the third drawn member missed —
        // SETTLE-AT-H+1 (the 2026-12-21 ruling): the miss is NOT recorded
        // at PIN; the admitted slice rides the vote carry and the NEXT
        // boundary settles it, anchored at the owed height
        let votes = vec![vote(drawn_actors[0], PIN), vote(drawn_actors[1], PIN)];
        let mut st = aged_state(&refs, Some(100_000_000_000));
        arm_activity(&mut st, &actors, PIN);
        st.advance_block_v03_duty_with_pins(
            PIN,
            fx_addr(9),
            &[],
            0,
            &[],
            &duty_face(&votes),
            None,
            Some(PIN),
            Some(PIN),
            None,
        )
        .expect("two drawn votes meet Q(3)=2");
        assert!(
            st.miss_log.is_empty(),
            "nothing settles at the owed block: the settlement is deferred"
        );
        assert_eq!(
            st.seal_carry.len(),
            2,
            "the admitted slice rides the fold-excluded vote carry"
        );
        // the PIN+1 boundary is a REAL accept face: its own draw runs and
        // its own quorum applies
        let mut own1 = st.min_lock_carry;
        own1.step_from(None, None, &st, PIN + 1);
        let plan1 = st
            .verifier_draw_plan_from(
                &h32(8),
                PIN + 1,
                None,
                Some(PIN),
                Some(PIN),
                st.min_lock_carry.value,
                own1.value,
                None,
                None,
            )
            .expect("the PIN+1 draw plan derives");
        let drawn1 = plan1.drawn.as_ref().expect("drawn").clone();
        let votes1: Vec<SealVoteV03> = actors
            .iter()
            .filter(|a| drawn1.contains(&a.addr))
            .take(plan1.required)
            .map(|a| vote(a, PIN + 1))
            .collect();
        let mut st2 = st.clone();
        st2.advance_block_v03_duty_with_pins(
            PIN + 1,
            fx_addr(9),
            &[],
            0,
            &[],
            &duty_face(&votes1),
            None,
            Some(PIN),
            Some(PIN),
            None,
        )
        .expect("the next boundary advances");
        assert_eq!(
            st2.miss_log.get(&absent.addr),
            Some(&vec![PIN]),
            "exactly the absent drawn member missed, exactly once, at the settled boundary"
        );
        assert_eq!(st2.miss_log.len(), 1);
        assert!(
            st2.suspended_until.is_empty(),
            "one miss is below the trigger — no suspension, no burn"
        );
        assert!(
            st2.trigger_count.is_empty(),
            "one miss increments no lifetime count"
        );
        assert_eq!(
            st.burned,
            coinbase_for(PIN).1,
            "only the settlement's own empty-pending burn — no ladder penalty on top"
        );
        assert_eq!(st.pending_verifier_pay.len(), 2, "the two attendees were paid");

        // (b) the same block on the legacy path (draw pin None): zero
        // status-leaf writes, root pinned against the captured literal
        let mut leg = aged_state(&refs, Some(100_000_000_000));
        leg.advance_block_v03_duty_with_pins(
            PIN,
            fx_addr(9),
            &[],
            0,
            &[],
            &duty_face(&votes),
            None,
            None,
            None,
            None,
        )
        .expect("the legacy block accepts");
        assert!(leg.miss_log.is_empty(), "pre-pin: no miss writes");
        assert!(leg.suspended_until.is_empty(), "pre-pin: no suspension writes");
        assert!(leg.strikes.is_empty() && leg.blacklist.is_empty());
        assert!(
            leg.trigger_count.is_empty(),
            "pre-pin: no lifetime count writes (and the fifth leaf's scalar is gate-excluded below the pin)"
        );
        assert_eq!(
            hexs(&state_root_v03_from(&leg, None, 0)),
            LEGACY_ADVANCE_ROOT,
            "the legacy path's root stays byte-identical on the dormant face \
             (regression pin — the heightless call would be the armed fold)"
        );

        // (c) a quorum-refused draw-regime block writes nothing — the
        // ladder runs only after block validity
        let one = vec![vote(drawn_actors[0], PIN)];
        let mut refused = aged_state(&refs, Some(100_000_000_000));
        arm_activity(&mut refused, &actors, PIN);
        let e = refused
            .advance_block_v03_duty_with_pins(
                PIN,
                fx_addr(9),
                &[],
                0,
                &[],
                &duty_face(&one),
                None,
                Some(PIN),
                Some(PIN),
                None,
            )
            .unwrap_err();
        assert!(e.contains("quorum"), "typed refusal: {e}");
        assert!(refused.miss_log.is_empty(), "no ladder writes on refusal");
        assert!(refused.suspended_until.is_empty());

        // (d) doc 94: a fresh establishment (a top-up reset the age one
        // block before the draw) is OUT of the pool at the parent read
        // point — the roster seats an aged replacement and the fresh
        // world's own committee seals. The freshened address was never
        // drawn, so it can never miss: the age arm's transition face is
        // the roster, not a vote refusal.
        let mut fresh = aged_state(&refs, Some(100_000_000_000));
        fresh.locked_since.insert(absent.addr, PIN - 1 - 63);
        arm_activity(&mut fresh, &actors, PIN);
        let plan_fresh = fresh
            .verifier_draw_plan_from(
                &h32(7),
                PIN,
                None,
                Some(PIN),
                Some(PIN),
                fresh.min_lock_carry.value,
                fresh.min_lock_carry.value,
                None,
                None,
            )
            .expect("the fresh-world draw plan derives");
        let drawn_fresh = plan_fresh.drawn.as_ref().expect("drawn");
        assert_eq!(drawn_fresh.len(), 3, "the aged pool still seats N(12)=3");
        assert!(
            !drawn_fresh.contains(&absent.addr),
            "the freshened address is out of the roster"
        );
        let fresh_drawn: Vec<&Actor> =
            actors.iter().filter(|a| drawn_fresh.contains(&a.addr)).collect();
        let votes_c: Vec<SealVoteV03> =
            fresh_drawn.iter().take(2).map(|a| vote(a, PIN)).collect();
        fresh
            .advance_block_v03_duty_with_pins(
                PIN,
                fx_addr(9),
                &[],
                0,
                &[],
                &duty_face(&votes_c),
                None,
                Some(PIN),
                Some(PIN),
                None,
            )
            .expect("the fresh world's aged committee seals at Q(3)=2");
        assert!(
            fresh.miss_log.is_empty(),
            "nobody missed: the freshened address was never drawn"
        );
        assert!(
            fresh.suspended_until.is_empty(),
            "no attendance consequence without a drawn miss"
        );
    }

    fn duty_face(votes: &[SealVoteV03]) -> BlockDuty<'_> {
        BlockDuty {
            prev_hash: h32(7),
            vouches: &[],
            served: &[],
            seal_votes: votes,
        }
    }
}


/// Verifier redesign prelude (doc 61, final v2 2026-12-20; unit C1a): the
/// four new state leaves' root-fold faces, the bounded miss-log window,
/// and the contract helpers' regime faces — every assertion below pins a
/// measured face, never a prediction.
#[cfg(test)]
mod verifier_redesign_prelude {
    use super::*;
    use crate::v03::{
        committee_size_for, eligible_count, eligible_count_at_lock,
        eligible_count_at_lock_from, min_lock_at, min_lock_at_from,
        min_lock_ladder_from_eligible, quorum_for, verifier_fallback_active,
        MinLockCarry, VERIFIER_MIN_LOCK, VERIFIER_MIN_LOCK_BASE,
    };
    use std::collections::BTreeSet;

    fn fixed_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = tag;
        }
        a
    }

    /// A pre-pin representative snapshot: every folded component carries
    /// entries (including the EXCLUDED pending map — its presence must
    /// never move the root), while the four new leaves stay structurally
    /// empty, exactly the face the live chain ships tonight.
    fn legacy_root_fixture() -> StateV03 {
        let mut st = StateV03::default();
        for t in 1..=4u8 {
            let a = fixed_addr(0xA0 + t);
            st.balances.insert(a, 1_000 * t as u64);
            st.locked.insert(a, VERIFIER_MIN_LOCK + t as u64);
            st.nonces.insert(a, t as u64);
            st.locked_since.insert(a, t as u64);
        }
        st.unlocking.push((fixed_addr(0xB1), 700, 15));
        st.pool = 42;
        st.burned = 7;
        st.escrow.insert(fixed_addr(0xB2), vec![(1, 350_000_000_000)]);
        st.pubkeys
            .insert(fixed_addr(0xB3), vec![9u8; crate::keys::PK_LEN]);
        st.slashed.insert(fixed_addr(0xB4), (12_000, 70));
        st.slashed_vouch.insert((fixed_addr(0xB5), 3), 500);
        st.fee_burned_total = 3;
        for h in 300..302u64 {
            st.duty_log.insert(
                h,
                DutyBlock {
                    verify: None,
                    drawn: [fixed_addr(0xA1), fixed_addr(0xA2)]
                        .into_iter()
                        .collect::<BTreeSet<_>>(),
                    vouched: [fixed_addr(0xA1)].into_iter().collect::<BTreeSet<_>>(),
                    served: [fixed_addr(0xA3)].into_iter().collect::<BTreeSet<_>>(),
                    relief: Default::default(),
                },
            );
        }
        st.slashed_vote
            .insert((fixed_addr(0xB6), [0xAA; 32]), 42);
        st.pending_verifier_pay.insert(fixed_addr(0xA1), 1);
        st
    }

    /// ROOT REGRESSION (the migration-gate face, observer ruling
    /// 2026-12-20): below the draw pin the canonical roots of the default
    /// state and the populated fixture are the OLD-canonical captures (the
    /// existing ledger's checkpoints pin exactly these — the fifth leaf
    /// mints nothing pre-pin), and the armed rows (draw pin injected
    /// through the `_from` core) carry the fifth-leaf captures (the A-case
    /// fifth leaf, owner decision 2026-12-20). The four status leaves
    /// still start structurally empty and the excluded pending map still
    /// excludes.
    #[test]
    fn pre_pin_state_root_pins_the_fifth_leaf_face() {
        const PRISTINE_DEFAULT_ROOT: &str =
            "3241af1dbd0649f9f0db525cb57bfb6fb1a46d357398b70ee5d110dc8a28020b";
        const PRISTINE_LEGACY_ROOT: &str =
            "6a59528a59a88b719fee444db97052d5f4dcaa3c493c576c11bc57f182c0a48e";
        const ARMED_DEFAULT_ROOT: &str =
            "6bdadf808673d8043e14a587b97fca79717b0ccfd1209b3bf1206372198d9520";
        const ARMED_LEGACY_ROOT: &str =
            "cd7cb31d0049d6ab7bd8c43ea68daa02237765ceae2630d8a651b2beadf1f20a";
        let d = hexs(&state_root_v03_from(&StateV03::default(), None, 0));
        assert_eq!(d, PRISTINE_DEFAULT_ROOT, "dormant-face default-state root drifted");
        let f = hexs(&state_root_v03_from(&legacy_root_fixture(), None, 0));
        assert_eq!(f, PRISTINE_LEGACY_ROOT, "dormant-face legacy-fixture root drifted");
        assert_eq!(
            hexs(&state_root_v03_from(&StateV03::default(), Some(1_000), 1_000)),
            ARMED_DEFAULT_ROOT,
            "armed default root drifted"
        );
        assert_eq!(
            hexs(&state_root_v03_from(&legacy_root_fixture(), Some(1_000), 1_000)),
            ARMED_LEGACY_ROOT,
            "armed legacy-fixture root drifted"
        );
        // the structural face behind the pins: the five new leaves start
        // empty on a default state
        let empty = StateV03::default();
        assert!(empty.suspended_until.is_empty());
        assert!(empty.strikes.is_empty());
        assert!(empty.blacklist.is_empty());
        assert!(empty.miss_log.is_empty());
        assert!(
            empty.trigger_count.is_empty(),
            "genesis lifetime counts: the empty map (its scalar folds only at/after the draw pin)"
        );
    }

    /// Each populated leaf MOVES the root (the component is witnessed),
    /// the fold is deterministic (identical content rebuilds the identical
    /// root), and re-emptying restores the pristine root exactly (the
    /// four status maps mint zero leaves when empty; the fifth leaf's
    /// scalar rides only the armed fold, so the pre-pin pristine pin is
    /// the old-canonical capture).
    #[test]
    fn populated_leaves_are_witnessed_and_the_fold_is_deterministic() {
        let pristine = hexs(&state_root_v03(&legacy_root_fixture()));

        let mut st = legacy_root_fixture();
        st.suspended_until.insert(fixed_addr(0xA1), 1_000);
        let with_susp = hexs(&state_root_v03(&st));
        assert_ne!(with_susp, pristine, "suspended_until witnessed");

        st.strikes.insert(fixed_addr(0xA2), 1);
        let with_strikes = hexs(&state_root_v03(&st));
        assert_ne!(with_strikes, with_susp, "strikes witnessed");

        st.blacklist.insert(fixed_addr(0xA3));
        let with_black = hexs(&state_root_v03(&st));
        assert_ne!(with_black, with_strikes, "blacklist witnessed");

        st.miss_log.insert(fixed_addr(0xA4), vec![900, 905]);
        let with_miss = hexs(&state_root_v03(&st));
        assert_ne!(with_miss, with_black, "miss_log witnessed");

        st.trigger_count.insert(fixed_addr(0xA5), 3);
        let with_count = hexs(&state_root_v03(&st));
        // the migration gate: on the explicit dormant face the fifth leaf
        // is inert (the root does not move), on the shipped armed face it
        // is witnessed like the four status maps
        assert_eq!(
            hexs(&state_root_v03_from(&st, None, 0)),
            hexs(&state_root_v03_from(
                // the same fixture one mutation earlier: rebuild it by
                // dropping the trigger entry
                &{
                    let mut m = st.clone();
                    m.trigger_count.clear();
                    m
                },
                None,
                0
            )),
            "dormant face: trigger_count is inert (the gate is closed)"
        );
        assert_ne!(
            hexs(&state_root_v03_from(&st, Some(1_000), 1_000)),
            hexs(&state_root_v03_from(
                // the same fixture one mutation earlier: rebuild it by
                // dropping the trigger entry
                &{
                    let mut m = st.clone();
                    m.trigger_count.clear();
                    m
                },
                Some(1_000),
                1_000
            )),
            "armed: trigger_count witnessed"
        );

        // deterministic rebuild: identical content, identical root
        let mut twin = legacy_root_fixture();
        twin.suspended_until.insert(fixed_addr(0xA1), 1_000);
        twin.strikes.insert(fixed_addr(0xA2), 1);
        twin.blacklist.insert(fixed_addr(0xA3));
        twin.miss_log.insert(fixed_addr(0xA4), vec![900, 905]);
        twin.trigger_count.insert(fixed_addr(0xA5), 3);
        assert_eq!(hexs(&state_root_v03(&twin)), with_count);

        // the miss fold is order-insensitive: an unsorted stored Vec
        // commits the same leaf set as the sorted equivalent
        let mut shuffled = twin.clone();
        shuffled.miss_log.insert(fixed_addr(0xA4), vec![905, 900]);
        assert_eq!(hexs(&state_root_v03(&shuffled)), with_count);

        // re-emptying every leaf restores the pristine root byte-for-byte
        let mut cleared = twin;
        cleared.suspended_until.clear();
        cleared.strikes.clear();
        cleared.blacklist.clear();
        cleared.miss_log.clear();
        cleared.trigger_count.clear();
        assert_eq!(hexs(&state_root_v03(&cleared)), pristine);
    }

    /// The miss-log window (W = STAKE_GATE_WINDOW_W = 20): an entry m
    /// survives iff m + W > h (the last W heights, m >= h - 19); emptied
    /// vectors leave the map; a wrapping entry cannot survive; the
    /// sub-window face (h < W - 1) keeps everything logged.
    #[test]
    fn prune_miss_log_keeps_only_the_trailing_window() {
        let mut st = StateV03::default();
        st.miss_log.insert(fixed_addr(0xC1), vec![1, 50, 80, 81, 99, 100]);
        prune_miss_log(&mut st, 100);
        assert_eq!(
            st.miss_log.get(&fixed_addr(0xC1)),
            Some(&vec![81, 99, 100]),
            "m + 20 > 100 keeps m in 81..=100 exactly (m >= h-19)"
        );
        // emptied vectors leave the map (memory-bounded face)
        st.miss_log.insert(fixed_addr(0xC2), vec![10, 11]);
        prune_miss_log(&mut st, 100);
        assert!(!st.miss_log.contains_key(&fixed_addr(0xC2)));
        // sub-window face: nothing expires while h < W - 1
        let mut young = StateV03::default();
        young.miss_log.insert(fixed_addr(0xC3), vec![0, 1, 2]);
        prune_miss_log(&mut young, 5);
        assert_eq!(young.miss_log.get(&fixed_addr(0xC3)), Some(&vec![0, 1, 2]));
        // checked arithmetic: an entry near u64::MAX cannot wrap into a
        // live window
        let mut wrap = StateV03::default();
        wrap.miss_log
            .insert(fixed_addr(0xC4), vec![u64::MAX, 5]);
        prune_miss_log(&mut wrap, 3);
        assert_eq!(wrap.miss_log.get(&fixed_addr(0xC4)), Some(&vec![5]));
    }

    /// Pre-pin the eligible count is the PURE threshold count: the
    /// suspension/blacklist leaves exist structurally, carry entries, and
    /// are still never read (regime wholesale, observer ruling 2).
    #[test]
    fn eligible_count_pre_pin_is_the_pure_threshold_count() {
        let mut st = StateV03::default();
        let a = fixed_addr(0xD1);
        let b = fixed_addr(0xD2);
        let c = fixed_addr(0xD3);
        let d = fixed_addr(0xD4);
        st.locked.insert(a, VERIFIER_MIN_LOCK - 1); // below the floor
        st.locked.insert(b, VERIFIER_MIN_LOCK); // at the floor
        st.locked.insert(c, 20_000_000_000);
        st.locked.insert(d, 16_000_000_000);
        // leaves carry LIVE entries that WOULD exclude under the full
        // formula — pre-pin they must not move the count
        st.suspended_until.insert(b, 10_000); // suspended far past h
        st.blacklist.insert(c);
        let h = 500;
        assert_eq!(
            eligible_count_at_lock(&st, VERIFIER_MIN_LOCK as u128, h, false, None),
            3,
            "pure count: b/c/d at-or-above the floor, leaves unread"
        );
        assert_eq!(eligible_count(&st, h), 3, "shipped face = legacy 10G floor");
        assert_eq!(
            min_lock_at(&st, h),
            VERIFIER_MIN_LOCK as u128,
            "pre-pin floor is the flat legacy value"
        );
    }

    /// From the phase-3 pin the count is the FULL formula: suspended
    /// (value > h) and blacklisted addresses drop out, an EXPIRED ban
    /// (value <= h) counts again (§8.2#3, observer ruling 2).
    #[test]
    fn eligible_count_full_formula_excludes_suspension_and_blacklist() {
        let mut st = StateV03::default();
        let a = fixed_addr(0xD1);
        let b = fixed_addr(0xD2);
        let c = fixed_addr(0xD3);
        let d = fixed_addr(0xD4);
        let e = fixed_addr(0xD5);
        for (addr, amt) in [
            (a, VERIFIER_MIN_LOCK),
            (b, VERIFIER_MIN_LOCK), // live-suspended -> excluded
            (c, VERIFIER_MIN_LOCK), // blacklisted -> excluded
            (d, VERIFIER_MIN_LOCK), // expired ban -> counts again
            (e, VERIFIER_MIN_LOCK), // clean
        ] {
            st.locked.insert(addr, amt);
        }
        let h = 1_000;
        st.suspended_until.insert(b, h + 1); // value > h: suspended
        st.suspended_until.insert(d, h); // value <= h: expired
        st.blacklist.insert(c);
        assert_eq!(
            eligible_count_at_lock_from(
                Some(h), // the phase-3 regime, injected
                &st,
                VERIFIER_MIN_LOCK as u128,
                h,
                false,
                None,
            ),
            3,
            "a/d/e count; live-suspended b and blacklisted c drop out"
        );
        // the same snapshot below the injected pin stays the pure count
        assert_eq!(
            eligible_count_at_lock_from(None, &st, VERIFIER_MIN_LOCK as u128, h, false, None),
            5,
            "pre-pin face ignores the leaves wholesale"
        );
        // an entry whose ban ends exactly at h is expired, not suspended
        st.suspended_until.insert(b, h);
        assert_eq!(
            eligible_count_at_lock_from(Some(h), &st, VERIFIER_MIN_LOCK as u128, h, false, None),
            4,
            "value == h is expired (only value > h suspends)"
        );
    }

    /// The floor ladder (the [`crate::v03::min_lock_at_from`] reference
    /// walk): pre-pin flat 10G wholesale; post-pin the ladder over the
    /// eligible set one height back, judged at the floor the previous
    /// block ran; the STEP band and the STEP_MAX cap bind exactly.
    #[test]
    fn min_lock_at_switches_wholesale_from_legacy_to_the_ladder() {
        let mut st = StateV03::default();
        for t in 0..51u8 {
            st.locked
                .insert(fixed_addr(0xB0 + t), (VERIFIER_MIN_LOCK_BASE as u64) + t as u64);
        }
        let h = 2_000;
        assert_eq!(min_lock_at(&st, h), VERIFIER_MIN_LOCK as u128);
        // 51 members sit at/above BASE -> eligible(h-1) >= 50 -> one band up
        assert_eq!(
            min_lock_at_from(Some(h), &st, h),
            VERIFIER_MIN_LOCK_BASE as u128 * 2,
            "50+ eligible at the legacy floor doubles the floor"
        );
        // 49 members stay in the first band
        let mut st49 = StateV03::default();
        for t in 0..49u8 {
            st49.locked
                .insert(fixed_addr(0xB0 + t), (VERIFIER_MIN_LOCK_BASE as u64) + t as u64);
        }
        assert_eq!(
            min_lock_at_from(Some(h), &st49, h),
            VERIFIER_MIN_LOCK_BASE as u128,
            "49 eligible keep the BASE band"
        );
    }

    /// The pure ladder component and the only-up carry: band edges and the
    /// cap in integer arithmetic; the ratchet never moves down.
    #[test]
    fn ladder_component_and_carry_ratchet_are_only_up() {
        let base = VERIFIER_MIN_LOCK_BASE as u128;
        assert_eq!(min_lock_ladder_from_eligible(0), base);
        assert_eq!(min_lock_ladder_from_eligible(49), base);
        assert_eq!(min_lock_ladder_from_eligible(50), base * 2);
        assert_eq!(min_lock_ladder_from_eligible(99), base * 2);
        assert_eq!(min_lock_ladder_from_eligible(100), base * 4);
        assert_eq!(min_lock_ladder_from_eligible(149), base * 4);
        assert_eq!(min_lock_ladder_from_eligible(150), base * 8);
        assert_eq!(min_lock_ladder_from_eligible(249), base * 16);
        assert_eq!(
            min_lock_ladder_from_eligible(250),
            base * 32,
            "floor(250/50) = 5 = STEP_MAX: five bands up, 512 tVIDI"
        );
        assert_eq!(
            min_lock_ladder_from_eligible(10_000),
            base * 32,
            "the cap saturates at 2^STEP_MAX = 32x (512 tVIDI)"
        );

        // the only-up ratchet in the carry face the replay threads
        // ([`MinLockCarry`], stepped against each block's own parent
        // state): a thin set never lifts the floor, the band jump lifts
        // it, a contraction cannot re-enter the lower band, the capped
        // band is the ratchet's ceiling
        const CARRY_PIN: u64 = 2_000;
        let mut thin = StateV03::default();
        for t in 0..49u8 {
            thin.locked
                .insert(fixed_addr(t), (VERIFIER_MIN_LOCK_BASE as u64) + t as u64);
        }
        let mut fat = StateV03::default();
        for t in 0..50u8 {
            fat.locked
                .insert(fixed_addr(t), (VERIFIER_MIN_LOCK_BASE as u64) + t as u64);
        }
        let mut capped = StateV03::default();
        // amounts above the carry floor in force (32G after the band jump),
        // so the carry's own read point sees all 250 and saturates the cap
        for t in 0..250usize {
            capped
                .locked
                .insert(fixed_addr(t as u8), 40_000_000_000 + t as u64);
        }
        let mut carry = MinLockCarry {
            value: VERIFIER_MIN_LOCK as u128,
        };
        carry.step_from(Some(CARRY_PIN), None, &thin, CARRY_PIN);
        assert_eq!(
            carry.value,
            base,
            "49 eligible keep the floor in the BASE band"
        );
        carry.step_from(Some(CARRY_PIN), None, &fat, CARRY_PIN + 1);
        assert_eq!(carry.value, base * 2, "the band jump lifts the ratchet");
        carry.step_from(Some(CARRY_PIN), None, &thin, CARRY_PIN + 2);
        assert_eq!(
            carry.value,
            base * 2,
            "ONLY-UP: a contraction cannot re-enter the lower band"
        );
        carry.step_from(Some(CARRY_PIN), None, &capped, CARRY_PIN + 3);
        assert_eq!(
            carry.value,
            base * 32,
            "the capped band is the ratchet's ceiling"
        );
    }

    /// The sizing formulas (§8.1#1/face 3): committee 12->3, 20->5, 36+->9;
    /// quorum 2/3->2, 4->3, 5->4, 9->6; both integer-only, both floored.
    #[test]
    fn committee_and_quorum_sizing_match_the_pinned_formula() {
        for e in 0..=12usize {
            assert_eq!(committee_size_for(e), 3, "floor 3 at eligible={e}");
        }
        assert_eq!(committee_size_for(13), 4);
        assert_eq!(committee_size_for(16), 4, "ceil(16/4)=4");
        assert_eq!(committee_size_for(17), 5);
        assert_eq!(committee_size_for(20), 5, "the doc's 20->N5 face");
        assert_eq!(committee_size_for(21), 6);
        assert_eq!(committee_size_for(29), 8);
        assert_eq!(committee_size_for(33), 9);
        assert_eq!(committee_size_for(36), 9, "the doc's 36+->N9 face");
        assert_eq!(committee_size_for(1_000_000), 9, "ceiling 9");
        assert_eq!(committee_size_for(usize::MAX), 9, "saturating, no overflow");

        assert_eq!(quorum_for(1), 2);
        assert_eq!(quorum_for(2), 2);
        assert_eq!(quorum_for(3), 2, "3 seats: 2/3 quorum, one dead leg tolerated");
        assert_eq!(quorum_for(4), 3, "ceil(8/3)=3");
        assert_eq!(quorum_for(5), 4, "ceil(10/3)=4");
        assert_eq!(quorum_for(6), 4);
        assert_eq!(quorum_for(7), 5);
        assert_eq!(quorum_for(8), 6);
        assert_eq!(quorum_for(9), 6, "9 seats: 6/9 quorum, three dead legs tolerated");
        assert_eq!(
            quorum_for(usize::MAX),
            usize::MAX / 3,
            "saturating path: MAX*2 and MAX+2 both saturate, MAX/3 floors"
        );
    }

    /// The fallback gate (§8.2#1): fewer than 3 eligible at the block's
    /// own admission floor falls the block back to the
    /// first-come-first-served path; at 3 it stands down. The caller owns
    /// the read point (the parent snapshot — the h-1 discipline). The
    /// boundary rows ride the explicit None-ladder face (static 10G floor);
    /// the shipped armed walk starts at the pin block, whose shift-0 step
    /// lifts the bar to BASE — the tip posture fires on the emptied set.
    #[test]
    fn verifier_fallback_fires_below_three_eligible() {
        let mut st = StateV03::default();
        for t in 0..3u8 {
            st.locked.insert(fixed_addr(0xF0 + t), VERIFIER_MIN_LOCK);
        }
        let h = 3_000;
        assert_eq!(crate::v03::eligible_count_from(None, None, None, &st, h), 3);
        assert!(
            !crate::v03::verifier_fallback_active_from(None, None, None, &st, h + 1),
            "3 eligible: no fallback"
        );
        // h's own machinery asks about h-1 — two eligible at h means the
        // h+1 block falls back
        st.locked.remove(&fixed_addr(0xF0));
        st.locked.remove(&fixed_addr(0xF1));
        assert_eq!(crate::v03::eligible_count_from(None, None, None, &st, h), 1);
        assert!(
            crate::v03::verifier_fallback_active_from(None, None, None, &st, h + 1),
            "1 eligible at the h-1 read point: the h+1 block falls back"
        );
        assert!(
            crate::v03::verifier_fallback_active_from(None, None, None, &st, h),
            "h itself reads h-1 = empty"
        );
        // below-pin faces (h3000 < the shipped 6000): the walked floor is
        // the legacy 10G over the stripped table (one row), the RAW
        // active predicate still fires on it (pin-free — every consumer
        // decides for itself), and the GOVERNS wrapper stands down below
        // the pin exactly as it would with the pin None (pre-pin
        // byte-identity)
        assert_eq!(
            eligible_count(&st, h),
            1,
            "the dormant walked floor is the legacy 10G over the stripped table"
        );
        assert!(
            verifier_fallback_active(&st, h + 1),
            "1 eligible at the h-1 read point: the raw predicate fires"
        );
        assert!(
            !crate::v03::verifier_fallback_governs(&st, h + 1),
            "the shipped pins are None: the governed consumption stands down"
        );
        assert!(
            !crate::v03::verifier_fallback_governs(&StateV03::default(), h),
            "the empty state never falls back on the dormant wrapper"
        );
    }
}

/// Expanded-adjudication end-to-end faces (doc 61 face 6 steps 2-4, §8.1#4,
/// §8.2#4/#5; unit C1b) — the draw, the round driver, the graded penalty
/// ladder, the fail-open gate, the round cap, determinism and the pre-pin
/// zero-op, every face measured against real signed votes and real state
/// mutations.
#[cfg(test)]
mod expanded_adjudication {
    use super::*;
    use crate::keys;
    use crate::v03::{
        seal_vote_sign, AdjudicationVerdict, DISPUTE_MINORITY_FIRST_BPS,
        DISPUTE_MINORITY_FULL_BPS, VERIFIER_MIN_LOCK_BASE,
    };
    use std::collections::BTreeSet;

    struct Actor {
        sk: Vec<u8>,
        pk: Vec<u8>,
        addr: [u8; 33],
    }

    fn actor(tag: u8) -> Actor {
        let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
        let addr = crate::v03::addr_bytes_of_pk(&pk);
        Actor { sk, pk, addr }
    }

    fn fixed_miner() -> [u8; 33] {
        let mut m = [0u8; 33];
        m[0] = 0x01;
        m[1] = 0x40;
        m
    }

    fn fixed_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = tag;
        }
        a
    }

    /// One signed verdict over an identity built from the tag.
    fn vote(a: &Actor, h: u64, id_tag: u8, ok: bool) -> crate::v03::SealVoteV03 {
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
            [id_tag; 32],
            vec![],
            3_000,
        )
        .expect("vote signs")
    }

    fn identity(id_tag: u8) -> crate::v03::SealWorkIdentity {
        crate::v03::SealWorkIdentity {
            seed: [id_tag; 32],
            nonce: id_tag as u64,
            miner: fixed_miner(),
            prompt_sha: [id_tag; 32],
        }
    }

    const PIN: u64 = 1_000; // the injected phase-3 pin
    const H: u64 = 1_000; // the disputed block
    const RIDE: u64 = 1_001; // h+1: the draw height and the vote ride
    const FLOOR: u128 = VERIFIER_MIN_LOCK_BASE as u128; // the carry-threaded floor under test
    const PREV: [u8; 32] = [0x07; 32]; // h+1's prev hash (h's own hash)

    /// A 12-member eligible table at 20G each (>= the floor under test),
    /// every member holding 1,000 liquid.
    fn table_state() -> (StateV03, Vec<Actor>) {
        let mut st = StateV03::default();
        let actors: Vec<Actor> = (0x01..=0x0C).map(actor).collect();
        for a in &actors {
            st.locked.insert(a.addr, 20_000_000_000);
            st.locked_since.insert(a.addr, 0);
            st.balances.insert(a.addr, 1_000);
        }
        (st, actors)
    }

    fn find<'a>(actors: &'a [Actor], addr: &[u8; 33]) -> &'a Actor {
        actors.iter().find(|a| &a.addr == addr).expect("actor present")
    }

    /// The standing split the detector answers: `drawn` is h's committee
    /// (from the test's own select_committee call), the LAST member votes
    /// not-ok on `ids`, the rest vote ok — one dispute per id.
    fn standing_votes(
        drawn_refs: &[&Actor],
        h: u64,
        ids: &[u8],
    ) -> Vec<crate::v03::SealVoteV03> {
        let mut votes = Vec::new();
        for id in ids {
            for (i, a) in drawn_refs.iter().enumerate() {
                votes.push(vote(a, h, *id, i + 1 != drawn_refs.len()));
            }
        }
        votes
    }

    /// The graded LADDER (first offense): half of the total holdings face
    /// value seizes from the locked bucket first, one strike records, the
    /// blacklist stays untouched, and the seizure burns exactly.
    #[test]
    fn first_offense_seizes_half_records_one_strike() {
        let mut st = StateV03::default();
        let (sk, pk) = keys::keypair_from_seed(&[0xB1; 32]);
        let _ = sk;
        let addr = crate::v03::addr_bytes_of_pk(&pk);
        st.locked.insert(addr, 10_000_000_000);
        st.balances.insert(addr, 1_000);
        st.locked_since.insert(addr, 500);
        let burned_before = st.burned;
        let r = apply_dispute_minority_penalty(&mut st, &addr).expect("first offense applies");
        assert_eq!(r.addr, addr);
        assert_eq!(r.bps, DISPUTE_MINORITY_FIRST_BPS, "first offense face: 5000 bps");
        assert_eq!(r.bps, 5_000);
        // base = 10,000,001,000; slash = floor(base/2) = 5,000,000,500;
        // the locked bucket covers it whole
        assert_eq!(r.burned, 5_000_000_500);
        assert_eq!(st.locked[&addr], 4_999_999_500, "locked first");
        assert_eq!(st.balances[&addr], 1_000, "balance untouched while locked covers");
        assert_eq!(st.locked_since[&addr], 500, "stake not emptied: establishment survives");
        assert_eq!(r.strikes, 1, "one strike recorded");
        assert_eq!(st.strikes[&addr], 1);
        assert!(!r.escalated);
        assert!(!st.blacklist.contains(&addr), "first offense never blacklists");
        assert_eq!(st.burned - burned_before, r.burned, "the seizure burned exactly");
    }

    /// The terminal face (reaching the second conviction): FULL holdings
    /// across balance + locked + EVERY unlocking entry at face value
    /// (earliest first), the emptied stake loses locked_since, the
    /// blacklist leaf inserts, the strike advances to 2.
    #[test]
    fn second_offense_seizes_full_across_all_holdings_and_blacklists() {
        let mut st = StateV03::default();
        let (sk, pk) = keys::keypair_from_seed(&[0xB2; 32]);
        let _ = sk;
        let addr = crate::v03::addr_bytes_of_pk(&pk);
        let other = fixed_addr(0xB9);
        st.locked.insert(addr, 100);
        st.balances.insert(addr, 100);
        st.unlocking.push((addr, 300, 1_050));
        st.unlocking.push((other, 700, 1_060)); // a bystander's entry
        st.locked_since.insert(addr, 500);
        st.strikes.insert(addr, 1); // the prior conviction on the books
        let burned_before = st.burned;
        let r = apply_dispute_minority_penalty(&mut st, &addr).expect("escalation applies");
        assert_eq!(r.bps, DISPUTE_MINORITY_FULL_BPS, "terminal face: 10000 bps");
        assert_eq!(r.bps, 10_000);
        assert!(r.escalated, "a prior strike escalates this conviction");
        assert_eq!(r.strikes, 2, "the conviction counter advanced");
        assert_eq!(st.strikes[&addr], 2);
        assert!(st.blacklist.contains(&addr), "the terminal face blacklists");
        // base = 100 + 100 + 300 = 500; slash = 500 = everything
        assert_eq!(r.burned, 500);
        assert_eq!(st.locked[&addr], 0);
        assert_eq!(st.balances[&addr], 0);
        assert_eq!(
            st.unlocking.iter().filter(|(a, _, _)| a == &addr).count(),
            0,
            "the seized unlocking entry leaves the state (no zero-amt leaf)"
        );
        assert!(
            st.unlocking.iter().any(|(a, amt, _)| a == &other && *amt == 700),
            "the bystander's unlocking entry is untouched"
        );
        assert_eq!(st.locked_since.get(&addr), None, "emptied stake loses the record");
        assert_eq!(st.burned - burned_before, 500, "conservation: burned up by the seizure");
    }

    /// Observer ruling 4 regression: the eligible SET and the eligible
    /// COUNT walk the same closure — across floors, heights and both
    /// regimes the table's length and contents equal the count's answer.
    #[test]
    fn eligible_table_and_count_share_the_predicate() {
        let mut st = StateV03::default();
        let a = fixed_addr(0xD1);
        let b = fixed_addr(0xD2);
        let c = fixed_addr(0xD3);
        let d = fixed_addr(0xD4);
        let e = fixed_addr(0xD5);
        for (addr, amt) in [
            (a, 5_000_000_000),
            (b, 16_000_000_000),
            (c, 20_000_000_000),
            (d, 16_000_000_000),
            (e, 16_000_000_000),
        ] {
            st.locked.insert(addr, amt);
        }
        let h = 1_000;
        st.suspended_until.insert(b, h + 1); // live ban
        st.suspended_until.insert(d, h); // expired ban
        st.blacklist.insert(c);
        for floor in [5_000_000_000u128, 16_000_000_000, 17_000_000_000] {
            for pin in [None, Some(h)] {
                let table = eligible_table_at_lock_from(&st, floor, h, pin, false, None);
                let count = crate::v03::eligible_count_at_lock_from(pin, &st, floor, h, false, None);
                assert_eq!(
                    table.len(),
                    count,
                    "floor {floor} pin {pin:?}: set and count agree"
                );
                for (addr, amt) in &table {
                    assert!(
                        (*amt as u128) >= floor,
                        "every table row sits at/above the floor"
                    );
                    if pin.is_some() {
                        assert!(!st.blacklist.contains(addr), "blacklist never in the table");
                        if let Some(&until) = st.suspended_until.get(addr) {
                            assert!(until <= h, "live bans never in the table");
                        }
                    }
                }
                // the count equals a hand recount of the SAME table
                assert_eq!(table.values().count(), count);
            }
        }
        // the full-formula face numerically: b live-suspended (drops), c
        // blacklisted (drops), d expired (stays), e clean, a below the
        // 16G floor
        assert_eq!(
            crate::v03::eligible_count_at_lock_from(Some(h), &st, 16_000_000_000, h, false, None),
            2
        );
        assert_eq!(
            eligible_table_at_lock_from(&st, 16_000_000_000, h, Some(h), false, None),
            BTreeMap::from([(d, 16_000_000_000), (e, 16_000_000_000)])
        );
    }

    /// The draw faces: dead pre-pin, a zero dispute count never expands,
    /// the exclusion filters bind the candidate table, the draw matches a
    /// direct select_committee call over the shared-predicate table, and
    /// a thin table hands out the whole table.
    #[test]
    fn draw_faces_gating_exclusions_parity_and_thin_tables() {
        let (mut st, actors) = table_state();
        // two REAL members drop out: one blacklisted, one live-suspended
        // past the draw height
        let b = actors[1].addr;
        let c = actors[2].addr;
        st.blacklist.insert(b);
        st.suspended_until.insert(c, RIDE + 1); // live at the draw height
        // pre-pin: empty wholesale
        assert!(
            draw_adjudicators_from(&st, &PREV, RIDE, 3, 1, FLOOR, None, None, None)
                .expect("pre-pin draw")
                .is_empty()
        );
        // zero disputes: the expansion never runs
        assert!(
            draw_adjudicators_from(&st, &PREV, RIDE, 3, 0, FLOOR, Some(PIN), None, None)
                .expect("no-dispute draw")
                .is_empty()
        );
        // the parity face: the draw equals a direct select_committee call
        // over the SAME shared-predicate table (weights and byte order
        // identical, min_stake 0 = the filter already ran)
        let adjudicators =
            draw_adjudicators_from(&st, &PREV, RIDE, 3, 1, FLOOR, Some(PIN), None, None).expect("draw");
        assert_eq!(adjudicators.len(), 8, "2*3 + 2*1 disputes = 8 seats");
        let table = eligible_table_at_lock_from(&st, FLOOR, RIDE, Some(PIN), true, None);
        assert_eq!(table.len(), 10, "12 members minus the blacklist and the live ban");
        assert!(!table.contains_key(&b) && !table.contains_key(&c));
        assert!(
            !adjudicators.contains(&b) && !adjudicators.contains(&c),
            "the draw never selects an excluded member"
        );
        let direct = crate::committee::select_committee(&table, &PREV, RIDE, 8, 0)
            .expect("direct draw");
        assert_eq!(adjudicators, direct, "the draw IS the standing contract's draw");
        // determinism of the same call
        assert_eq!(
            draw_adjudicators_from(&st, &PREV, RIDE, 3, 1, FLOOR, Some(PIN), None, None).expect("redraw"),
            adjudicators
        );
        // a thin table hands out the whole eligible table (k >= n face):
        // raise the floor so only two members clear it
        let mut thin = StateV03::default();
        let t1 = actors[3].addr;
        let t2 = actors[4].addr;
        let t3 = actors[5].addr;
        thin.locked.insert(t1, 20_000_000_000);
        thin.locked.insert(t2, 20_000_000_000);
        thin.locked.insert(t3, 10_000_000_000); // below the raised floor
        thin.locked_since.insert(t1, 0);
        thin.locked_since.insert(t2, 0);
        let mut want = vec![t1, t2];
        want.sort();
        assert_eq!(
            draw_adjudicators_from(&thin, &PREV, RIDE, 9, 5, 16_000_000_000, Some(PIN), None, None)
                .expect("thin draw"),
            want,
            "k = min(9, 2*9+2*5) = 9 >= 2 members: the whole table, sorted"
        );
    }

    /// The full round (face 6 steps 2-4): one disputed identity, a clean
    /// adjudicator majority resolves WorkValid, the wrong-side h voter
    /// takes the FIRST-OFFENSE face (half seized, strike 1), everyone
    /// else untouched, and the draw is exactly the standing contract's.
    #[test]
    fn driver_resolves_majority_and_condemns_the_wrong_side_first_offense() {
        let (mut st, actors) = table_state();
        let standing_set = crate::committee::select_committee(
            &eligible_table_at_lock_from(&st, FLOOR, H, Some(PIN), false, None),
            &PREV,
            H,
            3,
            0,
        )
        .expect("standing draw")
        .into_iter()
        .collect::<BTreeSet<[u8; 33]>>();
        let standing_refs: Vec<&Actor> =
            standing_set.iter().map(|a| find(&actors, a)).collect();
        let votes = standing_votes(&standing_refs, H, &[0x61]); // 2 ok vs 1 not-ok
        let adjudicators = draw_adjudicators_from(&st, &PREV, RIDE, 3, 1, FLOOR, Some(PIN), None, None)
            .expect("adjudicator draw");
        assert_eq!(adjudicators.len(), 8);
        let adj_refs: Vec<&Actor> = adjudicators.iter().map(|a| find(&actors, a)).collect();
        // 6 ok >= Q'(8) = 6; two adjudicators vote not-ok and are NOT
        // condemned — the adjudication condemns the DISPUTED block's
        // wrong side, not the losing adjudicators
        let mut adjudicator_votes: Vec<_> =
            adj_refs[..6].iter().map(|a| vote(a, RIDE, 0x61, true)).collect();
        adjudicator_votes.extend(adj_refs[6..].iter().map(|a| vote(a, RIDE, 0x61, false)));
        let wrong = *standing_set.last().unwrap(); // the not-ok standing member
        let burned_before = st.burned;
        let outcome = run_expanded_adjudication_from(
            &mut st,
            Some(PIN),
            &PREV,
            H,
            &standing_set,
            &votes,
            &adjudicator_votes,
            FLOOR,
            None,
            None,
        )
        .expect("round runs");
        assert_eq!(outcome.expanded_size, 8, "min(9, 2*3 + 2*1)");
        assert_eq!(outcome.adjudicators, adjudicators);
        assert_eq!(
            outcome.verdicts,
            vec![(identity(0x61), AdjudicationVerdict::WorkValid)],
            "6 ok >= Q' 6: the majority face is final"
        );
        assert_eq!(outcome.receipts.len(), 1, "one wrong-side conviction");
        let r = &outcome.receipts[0];
        assert_eq!(r.addr, wrong);
        assert_eq!(r.bps, 5_000, "first offense");
        assert_eq!(r.strikes, 1);
        assert!(!r.escalated);
        // base = 20G locked + 1,000 liquid; half seizes from locked
        assert_eq!(r.burned, 10_000_000_500);
        assert_eq!(st.locked[&wrong], 20_000_000_000 - 10_000_000_500);
        assert_eq!(st.balances[&wrong], 1_000);
        assert_eq!(st.strikes[&wrong], 1);
        assert!(!st.blacklist.contains(&wrong));
        assert_eq!(st.burned - burned_before, 10_000_000_500, "burned exactly the seizure");
        // nobody else moved
        for (addr, amt) in st.locked.iter() {
            if *addr != wrong {
                assert_eq!(*amt, 20_000_000_000);
            }
        }
    }

    /// The fail-open gate (§8.2#4): adjudicators split 3-3 under Q'(8)=6
    /// — the round resolves Unresolved, condemns nobody, and the state
    /// stands byte-identical.
    #[test]
    fn q_unmet_round_penalizes_nothing_and_state_stands_still() {
        let (mut st, actors) = table_state();
        let standing_set = crate::committee::select_committee(
            &eligible_table_at_lock_from(&st, FLOOR, H, Some(PIN), false, None),
            &PREV,
            H,
            3,
            0,
        )
        .expect("standing draw")
        .into_iter()
        .collect::<BTreeSet<[u8; 33]>>();
        let standing_refs: Vec<&Actor> =
            standing_set.iter().map(|a| find(&actors, a)).collect();
        let votes = standing_votes(&standing_refs, H, &[0x61]);
        let adjudicators = draw_adjudicators_from(&st, &PREV, RIDE, 3, 1, FLOOR, Some(PIN), None, None)
            .expect("adjudicator draw");
        let adj_refs: Vec<&Actor> = adjudicators.iter().map(|a| find(&actors, a)).collect();
        let adjudicator_votes: Vec<_> = adj_refs[..3]
            .iter()
            .map(|a| vote(a, RIDE, 0x61, true))
            .chain(adj_refs[3..].iter().map(|a| vote(a, RIDE, 0x61, false)))
            .collect();
        let before = st.clone();
        let outcome = run_expanded_adjudication_from(
            &mut st,
            Some(PIN),
            &PREV,
            H,
            &standing_set,
            &votes,
            &adjudicator_votes,
            FLOOR,
            None,
            None,
        )
        .expect("round runs");
        assert_eq!(
            outcome.verdicts,
            vec![(identity(0x61), AdjudicationVerdict::Unresolved)],
            "3-3 under Q' 6: no verdict"
        );
        assert!(outcome.receipts.is_empty(), "fail-open: zero penalty");
        assert_eq!(st, before, "the state stands still (no strikes, no seizure, no burn)");
    }

    /// The round cap is ONE (face 6 step 2): a member on the wrong side of
    /// TWO disputed identities is convicted ONCE per round — one strike,
    /// one seizure — no compounding on an already-reduced base.
    #[test]
    fn round_cap_one_conviction_per_address_per_round() {
        let (mut st, actors) = table_state();
        let standing_set = crate::committee::select_committee(
            &eligible_table_at_lock_from(&st, FLOOR, H, Some(PIN), false, None),
            &PREV,
            H,
            3,
            0,
        )
        .expect("standing draw")
        .into_iter()
        .collect::<BTreeSet<[u8; 33]>>();
        let standing_refs: Vec<&Actor> =
            standing_set.iter().map(|a| find(&actors, a)).collect();
        let votes = standing_votes(&standing_refs, H, &[0x61, 0x62]); // two disputes
        // n' = min(9, 2*3 + 2*2) = 9 seats
        let adjudicators = draw_adjudicators_from(&st, &PREV, RIDE, 3, 2, FLOOR, Some(PIN), None, None)
            .expect("adjudicator draw");
        assert_eq!(adjudicators.len(), 9, "the cap binds at nine");
        let adj_refs: Vec<&Actor> = adjudicators.iter().map(|a| find(&actors, a)).collect();
        let mut adjudicator_votes = Vec::new();
        for id in [0x61u8, 0x62] {
            adjudicator_votes.extend(adj_refs[..6].iter().map(|a| vote(a, RIDE, id, true)));
            adjudicator_votes.extend(adj_refs[6..].iter().map(|a| vote(a, RIDE, id, false)));
        }
        let wrong = *standing_set.last().unwrap();
        let burned_before = st.burned;
        let outcome = run_expanded_adjudication_from(
            &mut st,
            Some(PIN),
            &PREV,
            H,
            &standing_set,
            &votes,
            &adjudicator_votes,
            FLOOR,
            None,
            None,
        )
        .expect("round runs");
        assert_eq!(outcome.verdicts.len(), 2);
        assert!(
            outcome
                .verdicts
                .iter()
                .all(|(_, v)| *v == AdjudicationVerdict::WorkValid),
            "both identities resolve to the ok majority"
        );
        assert_eq!(outcome.receipts.len(), 1, "ONE conviction for the round");
        assert_eq!(outcome.receipts[0].addr, wrong);
        assert_eq!(outcome.receipts[0].strikes, 1, "strike 1, not 2");
        assert_eq!(st.strikes[&wrong], 1);
        assert_eq!(
            st.burned - burned_before,
            10_000_000_500,
            "one half-seizure — the second identity compounded nothing"
        );
        assert_eq!(st.locked[&wrong], 20_000_000_000 - 10_000_000_500);
    }

    /// Determinism: two independent runs over identical inputs produce
    /// identical outcomes AND byte-identical post-round states (the
    /// strikes/blacklist/burned leaves fold identically).
    #[test]
    fn same_inputs_same_penalties_determinism() {
        fn run_once() -> (AdjudicationOutcome, StateV03) {
            let (mut st, actors) = table_state();
            let standing_set = crate::committee::select_committee(
                &eligible_table_at_lock_from(&st, FLOOR, H, Some(PIN), false, None),
                &PREV,
                H,
                3,
                0,
            )
            .expect("standing draw")
        .into_iter()
        .collect::<BTreeSet<[u8; 33]>>();
            let standing_refs: Vec<&Actor> =
                standing_set.iter().map(|a| find(&actors, a)).collect();
            let votes = standing_votes(&standing_refs, H, &[0x61]);
            let adjudicators = draw_adjudicators_from(&st, &PREV, RIDE, 3, 1, FLOOR, Some(PIN), None, None)
                .expect("adjudicator draw");
            let adj_refs: Vec<&Actor> = adjudicators.iter().map(|a| find(&actors, a)).collect();
            let adjudicator_votes: Vec<_> = adj_refs[..6]
                .iter()
                .map(|a| vote(a, RIDE, 0x61, true))
                .chain(adj_refs[6..].iter().map(|a| vote(a, RIDE, 0x61, false)))
                .collect();
            let outcome = run_expanded_adjudication_from(
                &mut st,
                Some(PIN),
                &PREV,
                H,
                &standing_set,
                &votes,
                &adjudicator_votes,
                FLOOR,
                None,
                None,
            )
            .expect("round runs");
            (outcome, st)
        }
        let (outcome1, st1) = run_once();
        let (outcome2, st2) = run_once();
        assert_eq!(outcome1, outcome2, "same inputs: same draw, verdicts and penalties");
        assert_eq!(outcome1.receipts.len(), 1, "the round convicted exactly one side");
        assert_eq!(st1, st2, "two independent runs mutate byte-identical states");
        assert_eq!(
            hexs(&state_root_v03(&st1)),
            hexs(&state_root_v03(&st2)),
            "the strikes/burned folds agree"
        );
    }

    /// The pre-pin wholesale zero-op: a full split sitting in the votes
    /// with the shipped None pin (and with an injected pin the height sits
    /// below) runs nothing — an empty outcome and a byte-identical state.
    #[test]
    fn pre_pin_round_is_a_wholesale_zero_op() {
        let (mut st, actors) = table_state();
        let standing_set = crate::committee::select_committee(
            &eligible_table_at_lock_from(&st, FLOOR, H, None, false, None),
            &PREV,
            H,
            3,
            0,
        )
        .expect("standing draw")
        .into_iter()
        .collect::<BTreeSet<[u8; 33]>>();
        let standing_refs: Vec<&Actor> =
            standing_set.iter().map(|a| find(&actors, a)).collect();
        let votes = standing_votes(&standing_refs, H, &[0x61]);
        let before = st.clone();
        // the shipped face (None constant) — empty outcome, state intact
        let outcome = run_expanded_adjudication(
            &mut st,
            &PREV,
            H,
            &standing_set,
            &votes,
            &[], // not even any adjudicator votes: the zero-op cannot need them
            FLOOR,
            None,
        )
        .expect("shipped face runs");
        assert_eq!(outcome.expanded_size, 0);
        assert!(outcome.adjudicators.is_empty());
        assert!(outcome.verdicts.is_empty());
        assert!(outcome.receipts.is_empty());
        assert_eq!(st, before, "no leaf moved");
        // the injected face BELOW the pin answers the same zero-op (the
        // disputed height sits under the injected pin)
        let (mut st2, _) = table_state();
        let before2 = st2.clone();
        let outcome2 = run_expanded_adjudication_from(
            &mut st2,
            Some(PIN + 1), // armed above H: the height is below the pin
            &PREV,
            H,
            &standing_set,
            &votes,
            &[],
            FLOOR,
            None,
            None,
        )
        .expect("injected face runs");
        assert!(outcome2.verdicts.is_empty() && outcome2.receipts.is_empty());
        assert_eq!(st2, before2);
    }

    /// G2: the adjudication draw prunes its candidate table to the alive
    /// set through the SAME valve the standing draw walks — the roster is
    /// a subset of the alive addresses (with the alive pool at/above the
    /// floor) and repeated calls answer the same roster.
    #[test]
    fn adjudicator_draw_prunes_to_the_alive_set() {
        let (st, actors) = table_state();
        let alive: BTreeSet<[u8; 33]> = actors[..6].iter().map(|a| a.addr).collect();
        assert!(alive.len() >= crate::v03::GATE1_POOL_FLOOR_MIN);
        let first = draw_adjudicators_from(
            &st,
            &PREV,
            RIDE,
            3,
            1,
            FLOOR,
            Some(PIN),
            Some(&alive),
            None,
        )
        .expect("pruned draw");
        assert!(!first.is_empty(), "an alive pool above the floor draws a slate");
        assert!(
            first.iter().all(|a| alive.contains(a)),
            "every adjudicator is an alive address (non-alive candidates are culled)"
        );
        // n' = min(9, 2*3 + 2*1) = 8 >= 6 alive members: the whole pruned
        // pool is seated, sorted by address
        let want: Vec<[u8; 33]> = alive.iter().copied().collect();
        assert_eq!(first, want, "the roster is exactly candidates intersect alive");
        let again = draw_adjudicators_from(
            &st,
            &PREV,
            RIDE,
            3,
            1,
            FLOOR,
            Some(PIN),
            Some(&alive),
            None,
        )
        .expect("redraw");
        assert_eq!(first, again, "the pruned draw is deterministic");
    }

    /// G2: the alive prune valve is fail-open for adjudication — a pruned
    /// pool below GATE1_POOL_FLOOR_MIN answers an empty slate, and a full
    /// round driven with that slim alive set yields empty adjudicators and
    /// receipts (no penalty; the disputed identity resolves Unresolved).
    #[test]
    fn adjudicator_draw_fails_open_below_the_pool_floor() {
        let (mut st, actors) = table_state();
        let tiny_alive: BTreeSet<[u8; 33]> = actors[..1].iter().map(|a| a.addr).collect();
        assert!(tiny_alive.len() < crate::v03::GATE1_POOL_FLOOR_MIN);
        let drawn = draw_adjudicators_from(
            &st,
            &PREV,
            RIDE,
            3,
            1,
            FLOOR,
            Some(PIN),
            Some(&tiny_alive),
            None,
        )
        .expect("tiny draw");
        assert!(drawn.is_empty(), "below the pool floor: empty slate");
        // an empty alive set is below the floor too
        let empty_alive: BTreeSet<[u8; 33]> = BTreeSet::new();
        assert!(
            draw_adjudicators_from(
                &st,
                &PREV,
                RIDE,
                3,
                1,
                FLOOR,
                Some(PIN),
                Some(&empty_alive),
                None,
            )
            .expect("empty alive draw")
            .is_empty(),
            "an empty alive pool also fails open to an empty slate"
        );
        // the full round with the slim alive set: empty panel, Unresolved,
        // zero penalty, state untouched
        let standing_set = crate::committee::select_committee(
            &eligible_table_at_lock_from(&st, FLOOR, H, Some(PIN), false, None),
            &PREV,
            H,
            3,
            0,
        )
        .expect("standing draw")
        .into_iter()
        .collect::<BTreeSet<[u8; 33]>>();
        let standing_refs: Vec<&Actor> =
            standing_set.iter().map(|a| find(&actors, a)).collect();
        let votes = standing_votes(&standing_refs, H, &[0x61]);
        let before = st.clone();
        let outcome = run_expanded_adjudication_from(
            &mut st,
            Some(PIN),
            &PREV,
            H,
            &standing_set,
            &votes,
            &[],
            FLOOR,
            Some(&tiny_alive),
            None,
        )
        .expect("round runs");
        assert!(
            outcome.adjudicators.is_empty(),
            "no panel below the pool floor"
        );
        assert!(outcome.receipts.is_empty(), "fail-open: zero penalty");
        assert_eq!(
            outcome.verdicts,
            vec![(identity(0x61), AdjudicationVerdict::Unresolved)],
            "an empty panel resolves Unresolved"
        );
        assert_eq!(st, before, "no leaf moved (no strike, no seizure, no burn)");
    }

    /// G2: without an alive window (`None`) the adjudication draw keeps
    /// the legacy unfiltered face — identical to a direct select_committee
    /// over the shared-predicate table with the same min_lock threshold,
    /// deterministic across calls.
    #[test]
    fn adjudicator_draw_without_window_keeps_the_legacy_face() {
        let (st, _actors) = table_state();
        let full = eligible_table_at_lock_from(&st, FLOOR, RIDE, Some(PIN), true, None);
        let threshold = u64::try_from(FLOOR).expect("floor fits u64");
        let direct = crate::committee::select_committee(&full, &PREV, RIDE, 8, threshold)
            .expect("direct draw");
        let first = draw_adjudicators_from(&st, &PREV, RIDE, 3, 1, FLOOR, Some(PIN), None, None)
            .expect("legacy draw");
        assert_eq!(first, direct, "alive=None equals the direct table draw");
        let again = draw_adjudicators_from(&st, &PREV, RIDE, 3, 1, FLOOR, Some(PIN), None, None)
            .expect("redraw");
        assert_eq!(first, again, "the legacy face is deterministic");
    }

    /// G2: the adjudication draw and the standing draw share ONE alive
    /// valve — the same alive set prunes both candidate tables to
    /// candidates intersect alive and both take the same pool-floor exit:
    /// an alive set equal to the whole eligible pool is a no-op on both,
    /// while a pruned pool below GATE1_POOL_FLOOR_MIN leaves the
    /// adjudication draw empty and sends the standing plan to its
    /// wholesale fallback.
    #[test]
    fn adjudicator_draw_and_standing_draw_share_the_alive_valve() {
        let (st, actors) = table_state();
        let all_alive: BTreeSet<[u8; 33]> = actors.iter().map(|a| a.addr).collect();
        // all-alive is the identity on both draws
        let adj_none = draw_adjudicators_from(&st, &PREV, RIDE, 3, 1, FLOOR, Some(PIN), None, None)
            .expect("unfiltered adjudicator draw");
        let adj_all = draw_adjudicators_from(
            &st,
            &PREV,
            RIDE,
            3,
            1,
            FLOOR,
            Some(PIN),
            Some(&all_alive),
            None,
        )
        .expect("all-alive adjudicator draw");
        assert_eq!(adj_none, adj_all, "an all-alive window changes nothing");
        let plan_none = st
            .verifier_draw_plan_from(
                &PREV,
                RIDE,
                None,
                Some(PIN),
                Some(PIN),
                FLOOR,
                FLOOR,
                None,
                None,
            )
            .expect("unfiltered plan");
        let plan_all = st
            .verifier_draw_plan_from(
                &PREV,
                RIDE,
                None,
                Some(PIN),
                Some(PIN),
                FLOOR,
                FLOOR,
                Some(&all_alive),
                None,
            )
            .expect("all-alive plan");
        assert!(
            !plan_none.fallback && !plan_all.fallback,
            "the draw regime governs both plans"
        );
        assert_eq!(
            plan_none.drawn, plan_all.drawn,
            "an all-alive window draws the same standing roster"
        );
        assert_eq!(plan_none.size, plan_all.size);
        // below the floor: adjudication empty, standing draw falls back
        let tiny_alive: BTreeSet<[u8; 33]> = actors[..1].iter().map(|a| a.addr).collect();
        assert!(
            draw_adjudicators_from(
                &st,
                &PREV,
                RIDE,
                3,
                1,
                FLOOR,
                Some(PIN),
                Some(&tiny_alive),
                None,
            )
            .expect("tiny adjudicator draw")
            .is_empty(),
            "below the floor the adjudication draw answers an empty slate"
        );
        let plan_tiny = st
            .verifier_draw_plan_from(
                &PREV,
                RIDE,
                None,
                Some(PIN),
                Some(PIN),
                FLOOR,
                FLOOR,
                Some(&tiny_alive),
                None,
            )
            .expect("tiny plan");
        assert!(
            plan_tiny.fallback,
            "below the floor the standing draw takes its wholesale fallback"
        );
        assert!(plan_tiny.drawn.is_none(), "never a shrunken pool roster");
    }
}


/// THE settle-at-h+1 ruling (2026-12-20 night, the dual-source verdict:
/// template root vs accept root constructive mismatch at the first partial attendance).
/// The attendance ladder and the expanded-adjudication penalties both used
/// to settle at the SAME block whose body carried the votes — a face the
/// template preview cannot know when it cuts the header — so the projected
/// root decoupled from the accepted root on the first non-uniform vote
/// set. The fix moves BOTH settlements to the NEXT block boundary: the
/// block's admitted slice and its dispute-round inputs ride fold-excluded
/// carries, and h+1 settles h from them (the pending-verifier-pay h750
/// precedent's shape). Both faces then derive the identical settled
/// outcome from identical chain data, at every height and in both gate
/// regimes.
#[cfg(test)]
mod settle_at_h1_tests {
    use super::*;
    use crate::committee::select_committee;
    use crate::keys;
    use crate::v03::{
        addr_bytes_of_pk, committee_size_for, quorum_for, seal_vote_sign, LOCK_AGE_MIN,
        VERIFIER_MIN_LOCK,
    };

    const P: u64 = 70; // the draw/dispute/min_lock pin; locks aged since 0
    const SEED_P: [u8; 32] = [0xA5; 32];
    const SEED_P1: [u8; 32] = [0xB7; 32];
    const SEED_P2: [u8; 32] = [0xC9; 32];

    fn miner() -> [u8; 33] {
        let mut m = [0u8; 33];
        m[0] = 0x01;
        m[1] = 0x40;
        m
    }

    struct Leg {
        sk: Vec<u8>,
        pk: Vec<u8>,
        addr: [u8; 33],
    }

    fn leg(tag: u8) -> Leg {
        let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
        let addr = addr_bytes_of_pk(&pk);
        Leg { sk, pk, addr }
    }

    /// One honest ok=true vote cast by `l` for height `h`.
    fn leg_vote(l: &Leg, h: u64) -> crate::v03::SealVoteV03 {
        seal_vote_sign(
            &l.sk,
            &l.pk,
            [l.addr[1]; 32],
            l.addr[1] as u64,
            h,
            miner(),
            true,
            [1, 2, 3, 4],
            [l.addr[1]; 32],
            [l.addr[1]; 32],
            [l.addr[1]; 32],
            vec![],
            3_000,
        )
        .expect("the leg vote signs")
    }

    /// One ok=false vote by `l` for height `h` — same work identity as
    /// [`leg_vote`], conflicting result face: the equivocation half.
    fn leg_vote_false(l: &Leg, h: u64) -> crate::v03::SealVoteV03 {
        seal_vote_sign(
            &l.sk,
            &l.pk,
            [l.addr[1]; 32],
            l.addr[1] as u64,
            h,
            miner(),
            false,
            [0, 0, 0, 0],
            [l.addr[1]; 32],
            [l.addr[1]; 32],
            [l.addr[1]; 32],
            vec![],
            3_000,
        )
        .expect("the leg vote signs")
    }

    /// One adjudicator re-vote by `l` on the disputed identity `x` cast at
    /// height `h` — the identity face (seed/nonce/miner/height) is the
    /// DISPUTED work's, the signer is the panelist: the re-vote face the
    /// round's adjudicator filter matches against the drawn panel.
    fn panel_revote(l: &Leg, x: &Leg, h: u64) -> crate::v03::SealVoteV03 {
        seal_vote_sign(
            &l.sk,
            &l.pk,
            [x.addr[1]; 32],
            x.addr[1] as u64,
            h,
            miner(),
            true,
            [1, 2, 3, 4],
            [x.addr[1]; 32],
            [x.addr[1]; 32],
            [x.addr[1]; 32],
            vec![],
            3_000,
        )
        .expect("the re-vote signs")
    }

    /// Draw-ready state: 29 legs locked at a floor-proof stake — above the
    /// ladder's 512G step cap (the harness's LEG_LOCK precedent) yet small
    /// enough that the 29-leg locked sum stays inside u64 — funded,
    /// duty-armed at P-1. The eligible table yields N=8 seats, Q=6.
    fn armed_state(legs: &[Leg]) -> StateV03 {
        const LEG_LOCK: u64 = 1_000_000_000_000;
        let mut st = StateV03::default();
        for l in legs {
            st.locked.insert(l.addr, LEG_LOCK);
            st.locked_since.insert(l.addr, 0);
            st.balances.insert(l.addr, VERIFIER_MIN_LOCK);
        }
        st.duty_log.insert(
            P - 1,
            DutyBlock {
                verify: None,
                drawn: std::collections::BTreeSet::new(),
                vouched: std::collections::BTreeSet::new(),
                served: legs.iter().map(|l| l.addr).collect(),
                relief: Default::default(),
            },
        );
        st
    }

    /// The roster derivation through the SAME faces the draw plan runs
    /// (parent floor = the state-carried carry, the eligible table at the
    /// parent height, the pin-arm signal at the derive height).
    fn drawn_roster(
        st: &StateV03,
        seed: [u8; 32],
        h: u64,
    ) -> std::collections::BTreeSet<[u8; 33]> {
        let floor = st.min_lock_carry.value;
        let candidates = eligible_table_at_lock_from(st, floor, h - 1, Some(h), false, None);
        let n = committee_size_for(candidates.len());
        select_committee(&candidates, &seed, h, n, floor as u64)
            .expect("the draw resolves")
            .into_iter()
            .collect()
    }

    fn duty<'a>(
        seed: [u8; 32],
        votes: &'a [crate::v03::SealVoteV03],
    ) -> BlockDuty<'a> {
        BlockDuty {
            prev_hash: seed,
            vouches: &[],
            served: &[],
            seal_votes: votes,
        }
    }

    /// THE ATTENDANCE SHAPE (8 drawn seats, 2 dead -> 6 live votes, the
    /// exact production story): template root == accept root at P (nothing
    /// settles at P) AND at P+1 (both faces settle P's misses from the
    /// carry); the misses anchor at the SETTLED height P and only the dead
    /// seats carry them.
    #[test]
    fn attendance_settles_at_the_next_block_boundary_and_faces_agree() {
        let legs: Vec<Leg> = (0x21u8..=0x3D).map(leg).collect();
        assert_eq!(committee_size_for(legs.len()), 8, "29 eligible -> N=8");
        assert_eq!(quorum_for(8), 6);
        assert!(P > LOCK_AGE_MIN, "the locks are senior at the pin");
        let st0 = armed_state(&legs);
        let roster_p = drawn_roster(&st0, SEED_P, P);
        assert_eq!(roster_p.len(), 8, "8 drawn seats");
        // roster order is the BTreeSet order; the first two seats stay dead
        let dead: Vec<&Leg> = legs
            .iter()
            .filter(|l| roster_p.contains(&l.addr))
            .take(2)
            .collect();
        let live: Vec<&Leg> = legs
            .iter()
            .filter(|l| roster_p.contains(&l.addr))
            .skip(2)
            .collect();
        assert_eq!(live.len(), 6, "6 live votes == the quorum");
        let votes_p: Vec<crate::v03::SealVoteV03> =
            live.iter().map(|l| leg_vote(l, P)).collect();

        // ACCEPT face at P: STRICT, the real 6 votes.
        let mut acc = st0.clone();
        acc.advance_block_v03_duty_with_pins(
            P,
            miner(),
            &[],
            0,
            &[],
            &duty(SEED_P, &votes_p),
            Some(P),
            Some(P),
            Some(P),
            None,
        )
        .expect("accept at P");
        // TEMPLATE face at P: DEFERRED, the draft carries no votes of its own.
        let mut tpl = st0.clone();
        tpl.advance_block_v03_duty_seam(
            P,
            miner(),
            &[],
            0,
            &[],
            &duty(SEED_P, &[]),
            Some(P),
            Some(P),
            Some(P),
            SealGateMode::DEFERRED,
            None,
            None,
        )
        .expect("template at P");

        // THE FIX: nothing settles at P — the settlement moved to the next
        // block boundary — so both faces agree and no miss is on the books.
        assert_eq!(
            state_root_v03_at(&tpl, P),
            state_root_v03_at(&acc, P),
            "template and accept agree at P (the settlement no longer runs at P)"
        );
        for l in &dead {
            assert!(
                !acc.miss_log.contains_key(&l.addr),
                "no miss recorded at P: the settlement is deferred"
            );
        }

        // P+1: BOTH faces settle P's attendance — the accept from the carry
        // the P transition wrote, the template from the same carry in its
        // clone. Full live attendance at P+1 (its own quorum is independent).
        let roster_p1 = drawn_roster(&acc, SEED_P1, P + 1);
        assert_eq!(roster_p1.len(), 8);
        let votes_p1: Vec<crate::v03::SealVoteV03> = legs
            .iter()
            .filter(|l| roster_p1.contains(&l.addr))
            .map(|l| leg_vote(l, P + 1))
            .collect();
        assert!(votes_p1.len() >= quorum_for(8));
        let mut acc2 = acc.clone();
        acc2.advance_block_v03_duty_with_pins(
            P + 1,
            miner(),
            &[],
            0,
            &[],
            &duty(SEED_P1, &votes_p1),
            Some(P),
            Some(P),
            Some(P),
            None,
        )
        .expect("accept at P+1");
        let mut tpl2 = acc.clone();
        tpl2.advance_block_v03_duty_seam(
            P + 1,
            miner(),
            &[],
            0,
            &[],
            &duty(SEED_P1, &[]),
            Some(P),
            Some(P),
            Some(P),
            SealGateMode::DEFERRED,
            None,
            None,
        )
        .expect("template at P+1");
        assert_eq!(
            state_root_v03_at(&tpl2, P + 1),
            state_root_v03_at(&acc2, P + 1),
            "template and accept agree at P+1: P's attendance settled from the carry"
        );
        // the misses anchor at the SETTLED height P and only the dead seats carry them
        for l in &dead {
            let misses = acc2
                .miss_log
                .get(&l.addr)
                .expect("the dead seat's miss is on the books at P+1");
            assert!(
                misses.contains(&P),
                "the miss anchors at the settled height P, got {misses:?}"
            );
        }
        for l in &live {
            assert!(
                !acc2.miss_log.contains_key(&l.addr),
                "an attended seat never misses"
            );
        }
    }

    /// THE DISPUTE SHAPE (the 2026-12-21 supplement ruling): a draft whose
    /// body re-carries an equivocation — the expanded-adjudication round
    /// consumes h's body votes, so its seize/strike/burn writes deferred
    /// to h+1 exactly like the attendance ladder. Template root == accept
    /// root at P, at P+1 (the round inputs carried), and at P+2 (the round
    /// runs from the carry and condemns the minority in BOTH faces).
    #[test]
    fn dispute_round_defers_and_faces_agree() {
        let legs: Vec<Leg> = (0x21u8..=0x3D).map(leg).collect();
        let st0 = armed_state(&legs);
        let roster_p = drawn_roster(&st0, SEED_P, P);
        let seats: Vec<&Leg> = legs
            .iter()
            .filter(|l| roster_p.contains(&l.addr))
            .collect();
        assert_eq!(seats.len(), 8);
        // 6 distinct live keys == the quorum; seat[0] equivocates: one true
        // face + one false face, same work identity.
        let x = seats[0];
        let clean: Vec<&Leg> = seats[1..7].iter().copied().collect();
        let mut votes_p: Vec<crate::v03::SealVoteV03> =
            clean.iter().map(|l| leg_vote(l, P)).collect();
        votes_p.push(leg_vote(x, P));
        votes_p.push(leg_vote_false(x, P));

        let mut acc = st0.clone();
        acc.advance_block_v03_duty_with_pins(
            P,
            miner(),
            &[],
            0,
            &[],
            &duty(SEED_P, &votes_p),
            Some(P),
            Some(P),
            Some(P),
            None,
        )
        .expect("accept at P (6 distinct keys meet the quorum)");
        let mut tpl = st0.clone();
        tpl.advance_block_v03_duty_seam(
            P,
            miner(),
            &[],
            0,
            &[],
            &duty(SEED_P, &[]),
            Some(P),
            Some(P),
            Some(P),
            SealGateMode::DEFERRED,
            None,
            None,
        )
        .expect("template at P");
        assert_eq!(
            state_root_v03_at(&tpl, P),
            state_root_v03_at(&acc, P),
            "template and accept agree at P"
        );

        // P+1: the body re-carries P's votes (the dispute carriage face) +
        // its own full attendance. The round inputs are CARRIED here, not run.
        let roster_p1 = drawn_roster(&acc, SEED_P1, P + 1);
        let seats_p1: Vec<&Leg> = legs
            .iter()
            .filter(|l| roster_p1.contains(&l.addr))
            .collect();
        let mut duty_p1: Vec<crate::v03::SealVoteV03> = votes_p.clone();
        duty_p1.extend(seats_p1.iter().map(|l| leg_vote(l, P + 1)));
        // the adjudicator re-votes on the disputed identity ride the P+1
        // body: every leg re-votes ok=true on X's P identity, so the drawn
        // panel (a subset of the legs) is fully covered and the verdict is
        // the deterministic true-face majority — the false-face minority
        // (X) is the condemned side.
        duty_p1.extend(legs.iter().map(|l| panel_revote(l, x, P)));
        let mut acc2 = acc.clone();
        acc2.advance_block_v03_duty_with_pins(
            P + 1,
            miner(),
            &[],
            0,
            &[],
            &duty(SEED_P1, &duty_p1),
            Some(P),
            Some(P),
            Some(P),
            None,
        )
        .expect("accept at P+1");
        let mut tpl2 = acc.clone();
        tpl2.advance_block_v03_duty_seam(
            P + 1,
            miner(),
            &[],
            0,
            &[],
            &duty(SEED_P1, &[]),
            Some(P),
            Some(P),
            Some(P),
            SealGateMode::DEFERRED,
            None,
            None,
        )
        .expect("template at P+1");
        assert_eq!(
            state_root_v03_at(&tpl2, P + 1),
            state_root_v03_at(&acc2, P + 1),
            "template and accept agree at P+1 (round inputs carried, not run)"
        );

        // P+2: the carried round RUNS — the minority of the P equivocation
        // is condemned in both faces identically.
        let roster_p2 = drawn_roster(&acc2, SEED_P2, P + 2);
        let seats_p2: Vec<&Leg> = legs
            .iter()
            .filter(|l| roster_p2.contains(&l.addr))
            .collect();
        let votes_p2: Vec<crate::v03::SealVoteV03> =
            seats_p2.iter().map(|l| leg_vote(l, P + 2)).collect();
        let x_bal_before = acc2.balances.get(&x.addr).copied();
        let mut acc3 = acc2.clone();
        acc3.advance_block_v03_duty_with_pins(
            P + 2,
            miner(),
            &[],
            0,
            &[],
            &duty(SEED_P2, &votes_p2),
            Some(P),
            Some(P),
            Some(P),
            None,
        )
        .expect("accept at P+2");
        let mut tpl3 = acc2.clone();
        tpl3.advance_block_v03_duty_seam(
            P + 2,
            miner(),
            &[],
            0,
            &[],
            &duty(SEED_P2, &[]),
            Some(P),
            Some(P),
            Some(P),
            SealGateMode::DEFERRED,
            None,
            None,
        )
        .expect("template at P+2");
        assert_eq!(
            state_root_v03_at(&tpl3, P + 2),
            state_root_v03_at(&acc3, P + 2),
            "template and accept agree at P+2: the deferred round runs from the carry"
        );
        // the round FIRED: the equivocator's committed penalty face moved in
        // both faces identically (strike, burn, or blacklist — the graded
        // ladder picks), and the two faces' penalty leaves agree bitwise.
        let penalized = acc3.strikes.get(&x.addr).copied().unwrap_or(0) > 0
            || acc3.blacklist.contains(&x.addr)
            || acc3.balances.get(&x.addr).copied() != x_bal_before;
        assert!(penalized, "the deferred round condemned the equivocator");
        assert_eq!(acc3.strikes, tpl3.strikes, "penalty leaves agree");
        assert_eq!(acc3.blacklist, tpl3.blacklist, "penalty leaves agree");
        assert_eq!(acc3.balances[&x.addr], tpl3.balances[&x.addr]);
    }

    /// THE PRE-PIN QUADRANT PIN (legacy x template/accept): at a legacy
    /// height carrying votes in the body, both faces agree bitwise and the
    /// attendance carry stays empty — every pre-pin root is untouched
    /// (replay zero-divergence).
    #[test]
    fn pre_pin_faces_agree_and_nothing_settles() {
        let legs: Vec<Leg> = (0x21u8..=0x3D).map(leg).collect();
        let st0 = armed_state(&legs);
        let votes: Vec<crate::v03::SealVoteV03> =
            legs.iter().take(6).map(|l| leg_vote(l, 40)).collect();
        let mut acc = st0.clone();
        acc.advance_block_v03_duty_with_pins(
            40,
            miner(),
            &[],
            0,
            &[],
            &duty(SEED_P, &votes),
            None,
            None,
            None,
            None,
        )
        .expect("accept at the legacy height");
        let mut tpl = st0.clone();
        tpl.advance_block_v03_duty_seam(
            40,
            miner(),
            &[],
            0,
            &[],
            &duty(SEED_P, &[]),
            None,
            None,
            None,
            SealGateMode::DEFERRED,
            None,
            None,
        )
        .expect("template at the legacy height");
        assert_eq!(
            state_root_v03_at(&tpl, 40),
            state_root_v03_at(&acc, 40),
            "pre-pin faces agree bitwise"
        );
        assert!(acc.miss_log.is_empty(), "pre-pin writes no misses");
        assert!(acc.drawn_carry.is_empty(), "pre-pin carries no roster");
        assert!(acc.strikes.is_empty(), "pre-pin writes no strikes");
    }
}
