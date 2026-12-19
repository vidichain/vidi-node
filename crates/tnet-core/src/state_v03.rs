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
use std::collections::BTreeMap;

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
    /// Pending verifier-pay work (settle-at-h+1): written by block h's
    /// transition from h's own carried votes (valid ok=true, deduped by
    /// work identity, capped at one per signer, lock floor judged at h) and
    /// PAID by block h+1's settlement against h+1's budget. Empty below the
    /// verify pin — every pre-pin state_root is bit-identical (zero new
    /// leaves); at/after the pin the map is bounded by one block's distinct
    /// valid signers and replaced every block, never carried across two.
    pub pending_verifier_pay: BTreeMap<[u8; 33], u64>,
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
pub fn state_root_v03(st: &StateV03) -> [u8; 32] {
    merkle_root(&collect_state_leaves(st, false))
}

/// The legacy pre-live-root face: zero-value BALANCES leaves INCLUDED. Audit-only —
/// vidi-verify uses it to re-audit pre-activation chains whose checkpoint
/// headers pin this legacy derivation. Never change its inputs.
pub fn state_root_v03_legacy(st: &StateV03) -> [u8; 32] {
    merkle_root(&collect_state_leaves(st, true))
}

fn collect_state_leaves(st: &StateV03, legacy: bool) -> Vec<[u8; 32]> {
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
        let mut members: std::collections::BTreeSet<[u8; 33]> = duty.drawn.clone();
        members.extend(duty.vouched.iter().copied());
        members.extend(duty.served.iter().copied());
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
        self.advance_block_v03_duty(h, miner, txs, base_fee, seal_releases, &BlockDuty::none())
    }

    pub fn advance_block_v03_duty(
        &mut self,
        h: u64,
        miner: [u8; 33],
        txs: &[crate::v03::TxV03],
        base_fee: u64,
        seal_releases: &[SealRelease],
        duty: &BlockDuty,
    ) -> Result<(), String> {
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
        // Sealing quorum (block validity at/after the verify pin, replay-
        // deterministic): a body whose carried sealing votes do not include
        // >= VERIFY_SEAL_QUORUM distinct-key valid ok=true v2 votes for
        // THIS height fails validation (fail-closed rejection, whole
        // block). Below the pin the rule is absent. The votes arrive via
        // the duty face — callers (acceptance and replay alike) pass the
        // decoded body's `seal_votes`, so a transition without the body's
        // votes cannot sneak past the rule (the legacy `advance_block_v03`
        // wrapper hands the empty `BlockDuty::none()` face and therefore
        // refuses every at-pin block by construction).
        if crate::v03::verify_committee_active_at(h) {
            let keys = crate::v03::distinct_valid_seal_vote_keys(duty.seal_votes, h);
            if keys < crate::v03::VERIFY_SEAL_QUORUM {
                return Err(format!(
                    "seal-vote quorum not met: {keys} distinct valid votes, {} required at/after the verify pin",
                    crate::v03::VERIFY_SEAL_QUORUM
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
                duty.seal_votes,
                crate::v03::STAKE_GATE_ACTIVATION_HEIGHT,
                crate::v03::STAKE_GATE_CREDIT_ACTIVATION_HEIGHT,
                crate::v03::STAKE_GATE_PARTICIPANT_ONLY_HEIGHT,
                crate::v03::VERIFY_COMMITTEE_ACTIVATION_HEIGHT,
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
    ) -> Result<(), String> {
        let min_stake = crate::v03::STAKE_GATE_MIN_STAKE;
        let window = crate::v03::STAKE_GATE_WINDOW_W;
        // 1) eligible table + roster (post-tx locked table; deterministic)
        let eligible: Vec<([u8; 33], u64)> = self
            .locked
            .iter()
            .filter(|(_, &amt)| amt >= min_stake)
            .map(|(a, &amt)| (*a, amt))
            .collect();
        let roster = crate::committee::select_committee(
            &self.locked,
            &prev_hash,
            h,
            crate::v03::stake_gate_roster_size(eligible.len()),
            min_stake,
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
        self.duty_log.insert(
            h,
            DutyBlock {
                drawn: drawn.clone(),
                vouched,
                served,
            },
        );
        // VERIFY-COMMITTEE REGIME (pin-gated early branch). Below the pin
        // this is unreachable and the attendee path below runs
        // byte-for-byte unchanged. The duty machinery above (eligible
        // table, roster draw, duty recording, vouch + served sets) keeps
        // running unchanged so admission queries keep working; ONLY
        // the payment step changes shape: the budget pays the carried
        // sealing votes by verified work instead of pro-rata over the
        // compliant locked base.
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
            // yet only the signer's first valid identity counts; work_i is
            // therefore always in {0, 1}.
            type SeenWork =
                std::collections::BTreeSet<([u8; 33], [u8; 32], u64, [u8; 33], [u8; 32])>;
            let mut seen: SeenWork = std::collections::BTreeSet::new();
            let mut work: BTreeMap<[u8; 33], u64> = BTreeMap::new();
            for v in seal_votes {
                if !crate::v03::seal_vote_valid_at(v, h) {
                    continue;
                }
                let signer = crate::v03::addr_bytes_of_pk(&v.pk);
                if self.locked.get(&signer).copied().unwrap_or(0) < crate::v03::VERIFIER_MIN_LOCK {
                    continue;
                }
                if !seen.insert((signer, v.seed, v.nonce, v.miner, v.prompt_sha)) {
                    continue;
                }
                if work.contains_key(&signer) {
                    continue;
                }
                let cur = work.entry(signer).or_insert(0);
                *cur = cur
                    .checked_add(1)
                    .ok_or_else(|| "seal-vote work overflow".to_string())?;
            }
            // ① pay the PENDING map floor-divided against THIS block's
            //    budget (deterministic BTreeMap order). An empty pending
            //    (nothing recorded at h-1 — e.g. the pin height itself)
            //    pays nothing and the WHOLE budget burns.
            let total_work: u64 = self.pending_verifier_pay.values().sum();
            let mut paid = 0u64;
            if total_work > 0 {
                let mut distributed: BTreeMap<[u8; 33], u64> = BTreeMap::new();
                for (addr, w) in &self.pending_verifier_pay {
                    let share = ((budget as u128) * (*w as u128) / (total_work as u128)) as u64;
                    if share > 0 {
                        let cur = distributed.entry(*addr).or_insert(0);
                        *cur = cur.checked_add(share).ok_or_else(|| {
                            "stake share overflow (verifier distributed)".to_string()
                        })?;
                        paid = paid
                            .checked_add(share)
                            .ok_or_else(|| "stake share overflow (verifier paid)".to_string())?;
                    }
                }
                for (addr, share) in distributed {
                    let cur = self.balances.entry(addr).or_insert(0);
                    *cur = cur
                        .checked_add(share)
                        .ok_or_else(|| "balance overflow (verifier stake share)".to_string())?;
                }
            }
            // ② Every atom that did not land in a verifier balance BURNS:
            //    the floor dust of the per-voter division, the slices of
            //    pending entries below the lock floor (filtered at write
            //    time), and the WHOLE budget when the pending map is empty.
            //    Compliant-but-not-voting attendees are simply not paid —
            //    no separate carve-out: at or after the pin the stake
            //    share CONCENTRATES ON THE VERIFIERS (owner ruling; their
            //    slice no longer spreads across the attendee base).
            //    `paid + burned == budget` is exact by construction.
            let gate_burn = budget.saturating_sub(paid);
            debug_assert_eq!(paid + gate_burn, budget);
            self.burned = self
                .burned
                .checked_add(gate_burn)
                .ok_or_else(|| "stake-gate burn overflow".to_string())?;
            // ③ record THIS block's vote work as the new pending — the map
            //    is REPLACED every block (bounded: one block's distinct
            //    signers at most), so a stale entry can never survive a
            //    block. The lock floor was judged at the vote's own height
            //    (the write above); payment does not re-judge it.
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
        self.apply_tx_with_verdicts(h, t, base_fee, miner, gov_active_at(h), htlc_active_at(h))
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
        self.apply_tx_with_verdicts(h, t, base_fee, miner, gov_active, htlc_active_at(h))
    }

    /// [`Self::apply_tx_with_gov_verdict`] with BOTH activation verdicts
    /// INJECTED — the htlc twin of the verdict-injected seam: the
    /// positive HTLC path now runs against the shipped constant from the
    /// activation height on (`Some(1)`), and the seam stays available so
    /// the pre-activation refusal is still rehearsable. `htlc_active =
    /// false` refuses with the exact production text (same discipline as
    /// the gov seam — not a relaxation).
    fn apply_tx_with_verdicts(
        &mut self,
        h: u64,
        t: &crate::v03::TxV03,
        base_fee: u64,
        miner: &[u8; 33],
        gov_active: bool,
        htlc_active: bool,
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
                let slash = apply_bps(base, proj.gov_params.vouch_slash_bps);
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
        let root = state_root_v03(&st);
        {
            let r = &mut st.sealed_ranges.get_mut(&miner).unwrap()[0];
            r.count = 99;
            r.sig = vec![9u8; 10];
            r.pk = None;
        }
        assert_eq!(
            state_root_v03(&st),
            root,
            "count/sig/pk must stay out of the state leaf"
        );
        // absolute freeze of the sealed leaf inputs (slice-b gate 1); any
        // change to the leaf formula must trip this pin. (Re-pinned when
        // governance landed: the state tree gained the three GovParams leaves, so the
        // root over this fixed state moved — the SEALED inputs themselves
        // are unchanged, as the mutation check above still proves.)
        assert_eq!(
            hexs(&root),
            "a59db7f28805895571bda3b11da2d1691a110b882d0ac715c49b7f4a57814f19"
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
    /// the real launch parameters 1000/1000/0.)
    #[test]
    fn default_state_root_is_pinned() {
        let root = state_root_v03(&StateV03::default());
        assert_eq!(
            hexs(&root),
            "3241af1dbd0649f9f0db525cb57bfb6fb1a46d357398b70ee5d110dc8a28020b"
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
        st.apply_tx_with_verdicts(h, t, 0, &addr(9), false, true)
            .unwrap_or_else(|e| panic!("apply must accept kind {}: {e}", t.kind));
    }

    /// A failed apply must refuse AND leave the state untouched (atomicity).
    fn apply_err(st: &StateV03, h: u64, t: &TxV03) -> String {
        let mut probe = st.clone();
        let r = probe.apply_tx_with_verdicts(h, t, 0, &addr(9), false, true);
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
        let r = probe.apply_tx_with_verdicts(10, &t, 0, &addr(9), false, false);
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
        STAKE_GATE_WINDOW_W,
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
        )
        .unwrap();
        b.settle_stake_share(A, BUDGET, h32(1), &[], &[], &[], Some(A), None, None, None)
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
                    drawn: injected_drawn.clone(),
                    vouched,
                    served: std::collections::BTreeSet::new(),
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
        )
        .unwrap();
        assert!(some.balances.is_empty(), "nobody is compliant at the fire");
        assert_eq!(
            some.burned, BUDGET,
            "the whole budget burns: paid(0) + burned == budget"
        );
        // the None twin at the same height still pays its grace member
        let mut none = single_height_fixture();
        none.settle_stake_share(H, BUDGET, h32(1), &[], &[], &[], Some(A), None, None, None)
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
            )
            .unwrap();
        let mut dust_none = StateV03::default();
        dust_none.locked.insert(addr(1), STAKE_GATE_MIN_STAKE / 2);
        dust_none
            .settle_stake_share(H, BUDGET, h32(1), &[], &[], &[], Some(A), None, None, None)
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
        st.advance_block_v03_duty(699, vc_addr(9), &[], 0, &[], &duty(h32(1), &[]))
            .expect("below pin: no quorum rule");
        // at the pin: empty face refuses
        let e = st
            .advance_block_v03_duty(PIN, vc_addr(9), &[], 0, &[], &duty(h32(1), &[]))
            .unwrap_err();
        assert!(e.contains("quorum"), "typed refusal: {e}");
        // a single vote refuses
        let one = vec![vote(&a, PIN)];
        let e = st
            .advance_block_v03_duty(PIN, vc_addr(9), &[], 0, &[], &duty(h32(1), &one))
            .unwrap_err();
        assert!(e.contains("quorum"), "typed refusal: {e}");
        // two votes from ONE key refuse (the rule counts distinct keys)
        let same = vec![vote(&a, PIN), vote(&a, PIN)];
        assert_eq!(distinct_valid_seal_vote_keys(&same, PIN), 1);
        let e = st
            .advance_block_v03_duty(PIN, vc_addr(9), &[], 0, &[], &duty(h32(1), &same))
            .unwrap_err();
        assert!(e.contains("quorum"), "typed refusal: {e}");
        // two distinct keys pass — the 700 settlement itself pays the
        // (empty) pending and only RECORDS the work; the payment lands one
        // block later
        let two = vec![vote(&a, PIN), vote(&b, PIN)];
        st.advance_block_v03_duty(PIN, vc_addr(9), &[], 0, &[], &duty(h32(1), &two))
            .expect("quorum met");
        assert!(st.balances.is_empty(), "settle-at-h+1: not paid at 700");
        assert_eq!(
            st.pending_verifier_pay,
            BTreeMap::from([(a.addr, 1), (b.addr, 1)])
        );
        let budget701 = coinbase_for(PIN + 1).1;
        let two_701 = vec![vote(&a, PIN + 1), vote(&b, PIN + 1)];
        st.advance_block_v03_duty(PIN + 1, vc_addr(9), &[], 0, &[], &duty(h32(1), &two_701))
            .expect("701 quorum met");
        assert_eq!(
            st.balances[&a.addr],
            budget701 / 2,
            "the 700 votes pay at 701"
        );
        assert_eq!(st.balances[&b.addr], budget701 / 2);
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
            .advance_block_v03_duty(699, vc_addr(0x44), &[tx], 0, &[], &duty(h32(1), &[]))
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
}
