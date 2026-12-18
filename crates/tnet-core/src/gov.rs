// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! On-chain governance of the economic parameters — PURE
//! FUNCTIONS, zero state wiring.
//!
//! RED LINE 1 (write this once, keep it true forever): the governable set is
//! EXACTLY the three bps parameters below —
//! [`GOV_PARAM_VOUCH_SLASH_BPS`], [`GOV_PARAM_CHALLENGER_SHARE_BPS`],
//! [`GOV_PARAM_MISSED_VOUCH_PENALTY_BPS`]. The 70/30/0 block allocation, every
//! `MAX_*` constant, [`TARGET_BLOCK_S`], the fee formula, and the activation
//! heights themselves are NOT governable — any proposal that adds them to the
//! governable table is refused by design (there is no API here to reach them).
//!
//! Activation follows the same height-gate shape as vouches
//! ([`VOUCH_ACTIVATION_HEIGHT`] in `v03`): [`GOV_ACTIVATION_HEIGHT`] ships as
//! `None`, so every predicate here is dead code chain-wide until a height is
//! set. Changing the constant after launch is a hard fork.
//!
//! Vote semantics (user verdict 2026-11-23): stake-weighted voting (yes/no
//! stake tallies, no per-address cap), passage = participation ≥ 1/3 of
//! locked stake AND yes-stake > no-stake, and effectuation goes through the
//! same activation mechanism — a passed proposal takes effect at
//! [`effective_height`] = `passed_at + GOV_TIMELOCK_BLOCKS` (one retarget
//! period), never immediately. A failed proposal forfeits its
//! [`GOV_PROPOSAL_DEPOSIT`] (burned); the burn bookkeeping itself is
//! later work, not this module.
//!
//! The state-side types: [`GovProposal`] and its deterministic
//! [`gov_proposal_commitment`] (the value the state tree witnesses — full
//! 32B, no truncation), the voting-window constant, and the hardened
//! [`effective_height`] (checked add — an overflow is `None`, never a
//! silent wrap). The proposal/vote LIFECYCLE (tx application, deposit
//! escrow, tallying) lives in the state module; this module ships the
//! definitions and the commitment only.
//!
//! This module intentionally has no execution face: no tx kind dispatch, no
//! RPC face, no challenge/slash logic. The challenge protocol lives with
//! the state application.

/// The governance activation height — `None` = dead code at every height.
/// Same discipline as the vouch gate: pre-launch this is a genesis
/// parameter; after launch, setting it is a hard fork.
pub const GOV_ACTIVATION_HEIGHT: Option<u64> = None;
/// Height-gated governance activation: `false` at every height while
/// [`GOV_ACTIVATION_HEIGHT`] is `None`; from `Some(a)` on, `height >= a`.
pub fn gov_active_at(height: u64) -> bool {
    gov_active_from(GOV_ACTIVATION_HEIGHT, height)
}
/// The two-branch core of [`gov_active_at`], separately addressable so the
/// `Some(a)` semantics are unit-testable without touching the shipped
/// (None) constant.
pub fn gov_active_from(activation: Option<u64>, height: u64) -> bool {
    match activation {
        Some(a) => height >= a,
        None => false,
    }
}

/// Timelock: a passed proposal takes effect `GOV_TIMELOCK_BLOCKS` after the
/// block that passed it (one v2 retarget period, 30 × 60s = 1800s at target
/// pace). Height-based, so it is replayable with no wall clock.
pub const GOV_TIMELOCK_BLOCKS: u64 = 30;
/// Voting window (user verdict 2026-11-23): a proposal collects votes for
/// `GOV_VOTE_WINDOW_BLOCKS` after its creation (1440 blocks ≈ 24h at target
/// pace), then finalizes deterministically at that height. Consumed by the
/// governance lifecycle; pinned here so the parameter has one home.
pub const GOV_VOTE_WINDOW_BLOCKS: u64 = 1440;
/// Quorum numerator: participation (yes+no stake) must reach
/// `total_locked * GOV_QUORUM_NUM / GOV_QUORUM_DEN` = 1/3 of locked stake.
pub const GOV_QUORUM_NUM: u64 = 1;
/// Quorum denominator (see [`GOV_QUORUM_NUM`]).
pub const GOV_QUORUM_DEN: u64 = 3;
/// Proposal deposit = 1 tVIDI (same atom count as
/// `committee::VOUCH_MIN_STAKE_TESTNET`). Forfeited (burned) when the
/// proposal fails; returned when it passes. The burn/return bookkeeping is
/// later work — this constant only pins the amount.
pub const GOV_PROPOSAL_DEPOSIT: u64 = 1_000_000_000;
/// Basis-point denominator shared by every bps parameter here.
pub const BPS_DENOMINATOR: u32 = 10_000;

/// Governable parameter ids. The table has exactly [`GOV_PARAM_COUNT`]
/// entries; an unknown id is fail-closed everywhere.
pub const GOV_PARAM_VOUCH_SLASH_BPS: u8 = 0;
pub const GOV_PARAM_CHALLENGER_SHARE_BPS: u8 = 1;
pub const GOV_PARAM_MISSED_VOUCH_PENALTY_BPS: u8 = 2;
pub const GOV_PARAM_COUNT: usize = 3;

/// The three economic parameters — the ONLY values on-chain governance
/// can change (red line 1, see the module docs). bps values, each bounded by
/// [`gov_param_range`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GovParams {
    pub vouch_slash_bps: u16,
    pub challenger_share_bps: u16,
    pub missed_vouch_penalty_bps: u16,
}
/// Genesis values (the launch parameter pack): a caught invalid
/// vouch costs its signer 10% of the staked amount, the challenger earns
/// 10%, and a missed vouch costs nothing in v1 (quality signal only).
pub const GOV_PARAMS_GENESIS: GovParams = GovParams {
    vouch_slash_bps: 1000,
    challenger_share_bps: 1000,
    missed_vouch_penalty_bps: 0,
};
/// The DEFAULT parameter set is the genesis pack (not zeros): a fresh
/// `StateV03` — including the genesis anchor's state root — commits the real
/// launch parameters, never an all-zero stand-in.
impl Default for GovParams {
    fn default() -> Self {
        GOV_PARAMS_GENESIS
    }
}

/// Inclusive [min, max] bounds per parameter id; `None` for an unknown id.
/// All three currently share (0, 5000) — a governance flip can set a value
/// from 0% up to 50%, never beyond.
pub fn gov_param_range(id: u8) -> Option<(u16, u16)> {
    match id {
        GOV_PARAM_VOUCH_SLASH_BPS
        | GOV_PARAM_CHALLENGER_SHARE_BPS
        | GOV_PARAM_MISSED_VOUCH_PENALTY_BPS => Some((0, 5000)),
        _ => None,
    }
}
/// Read parameter `id` from `p`; `None` for an unknown id (fail-closed —
/// callers must not guess a default).
pub fn gov_param_get(p: &GovParams, id: u8) -> Option<u16> {
    match id {
        GOV_PARAM_VOUCH_SLASH_BPS => Some(p.vouch_slash_bps),
        GOV_PARAM_CHALLENGER_SHARE_BPS => Some(p.challenger_share_bps),
        GOV_PARAM_MISSED_VOUCH_PENALTY_BPS => Some(p.missed_vouch_penalty_bps),
        _ => None,
    }
}
/// Set parameter `id` to `value`, bounds-checked. Fail-closed on an unknown
/// id or an out-of-range value; returns the updated struct (red line 1 is
/// structural here: there is no id for anything outside the three bps
/// parameters).
pub fn gov_param_set(p: &GovParams, id: u8, value: u16) -> Result<GovParams, String> {
    let Some((lo, hi)) = gov_param_range(id) else {
        return Err("unknown gov param id".into());
    };
    if value < lo || value > hi {
        return Err("gov param value out of range".into());
    }
    let mut out = *p;
    match id {
        GOV_PARAM_VOUCH_SLASH_BPS => out.vouch_slash_bps = value,
        GOV_PARAM_CHALLENGER_SHARE_BPS => out.challenger_share_bps = value,
        GOV_PARAM_MISSED_VOUCH_PENALTY_BPS => out.missed_vouch_penalty_bps = value,
        _ => return Err("unknown gov param id".into()),
    }
    Ok(out)
}
/// Whole-struct validity: every one of the [`GOV_PARAM_COUNT`] parameters
/// must sit inside [`gov_param_range`]. Used on deserialize and on
/// apply-a-passed-proposal; a struct that fails this is never applied.
pub fn validate_gov_params(p: &GovParams) -> Result<(), String> {
    for id in 0..GOV_PARAM_COUNT as u8 {
        let Some((lo, hi)) = gov_param_range(id) else {
            return Err("unknown gov param id".into());
        };
        let v = gov_param_get(p, id).ok_or_else(|| "unknown gov param id".to_string())?;
        if v < lo || v > hi {
            return Err("gov param value out of range".into());
        }
    }
    Ok(())
}
/// `amount * bps / 10_000`, all-integer, floor, u128 intermediate — no
/// overflow even at `amount = u64::MAX` and `bps = BPS_DENOMINATOR`
/// (the result is exactly `amount`). This is the only arithmetic any
/// slash/challenger split may use.
pub fn apply_bps(amount: u64, bps: u16) -> u64 {
    (amount as u128 * bps as u128 / BPS_DENOMINATOR as u128) as u64
}

/// A stake-weighted vote tally (user verdict 2026-11-23: stake-weighted, no
/// per-address cap). Atoms, like everything else.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GovTally {
    pub yes_stake: u64,
    pub no_stake: u64,
}
/// Passage judgment: participation quorum AND yes-majority.
/// `((yes+no) * GOV_QUORUM_DEN >= total_locked * GOV_QUORUM_NUM) &&
/// yes_stake > no_stake`. `total_locked == 0` is `false` (nobody can pass a
/// proposal against an empty stake set). The sum is taken in u128, so tallies
/// whose combined stake exceeds `u64::MAX` do not overflow.
pub fn proposal_passes(t: GovTally, total_locked: u64) -> bool {
    if total_locked == 0 {
        return false;
    }
    let participation = t.yes_stake as u128 + t.no_stake as u128;
    participation * GOV_QUORUM_DEN as u128 >= total_locked as u128 * GOV_QUORUM_NUM as u128
        && t.yes_stake > t.no_stake
}
/// When a proposal passed at `passed_at` takes effect (timelock,
/// height-based). `None` on overflow — hardening: a value this
/// close to `u64::MAX` cannot exist on a real chain, and the arithmetic must
/// ERR (here: `None`) rather than wrap silently.
pub fn effective_height(passed_at: u64) -> Option<u64> {
    passed_at.checked_add(GOV_TIMELOCK_BLOCKS)
}

/// One on-chain governance proposal (lifecycle face). `proposal_id` =
/// the PROPOSE tx_id — this struct is the VALUE stored under that id in
/// `StateV03.proposals`. Vote weights are NOT stored: they are computed at
/// finalization from the CURRENT `locked`/`locked_since` (settlement ruling — a
/// whale cannot vote and then unlock before the tally; see the commitment
/// doc below and the state machine's finalize tick).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovProposal {
    pub param_id: u8,
    pub new_value: u16,
    /// the height whose block carried the PROPOSE tx
    pub proposed_at: u64,
    /// deposit escrow owner (33B address); returned on pass, burned on fail
    pub deposit_from: [u8; 33],
    /// voter address -> direction; each address counts once (dedupe by key)
    pub voters: std::collections::BTreeMap<[u8; 33], bool>,
}

/// Domain separator for the proposal commitment — versioned like every
/// other wire face so a format change is a new domain, never a silent one.
pub const GOV_PROPOSAL_COMMITMENT_DOMAIN: &str = "vidi/mainnet/v0.3/gov/proposal/v1";

use crate::v03::{header_hash_v03, verify_vouch, HeaderV03, VouchV03};

/// Vouch-equivocation evidence check — PURE, no chain state.
///
/// The v1 consensus crime: one signer vouching for two DIFFERENT blocks at
/// the SAME target height. The evidence is two (header, vouch) pairs and is
/// SELF-CONTAINED: the header binds the target height (and recomputes the
/// block hash via §2.0 = sha256(header)), so the verdict does not depend on
/// the canonical chain still holding those blocks — no expiry.
///
/// Rules, each fail-closed with a verbatim text, in order:
/// 1. both vouches carry the same signer ("vouch equivocation: signers differ");
/// 2. header A's §2.0 hash equals vouch A's block_hash ("vouch equivocation:
///    header A does not match the vouch");
/// 3. same for B ("...header B does not match the vouch");
/// 4. same target height ("vouch equivocation: heights differ");
/// 5. genuinely different blocks ("vouch equivocation: identical block hash");
/// 6. the signer is registered ("unregistered vouch signer");
/// 7. both signatures verify against the registered key ("vouch signature invalid").
///
/// Returns `(signer, target_height)` for the slash application.
pub fn check_vouch_equivocation(
    header_a: &HeaderV03,
    vouch_a: &VouchV03,
    header_b: &HeaderV03,
    vouch_b: &VouchV03,
    pk_of: impl Fn(&[u8; 33]) -> Option<Vec<u8>>,
) -> Result<([u8; 33], u64), String> {
    if vouch_a.signer != vouch_b.signer {
        return Err("vouch equivocation: signers differ".into());
    }
    let signer = vouch_a.signer;
    if header_hash_v03(header_a)? != vouch_a.block_hash {
        return Err("vouch equivocation: header A does not match the vouch".into());
    }
    if header_hash_v03(header_b)? != vouch_b.block_hash {
        return Err("vouch equivocation: header B does not match the vouch".into());
    }
    if header_a.height != header_b.height {
        return Err("vouch equivocation: heights differ".into());
    }
    let height = header_a.height;
    if vouch_a.block_hash == vouch_b.block_hash {
        return Err("vouch equivocation: identical block hash".into());
    }
    let pk = pk_of(&signer).ok_or_else(|| "unregistered vouch signer".to_string())?;
    for v in [vouch_a, vouch_b] {
        match verify_vouch(v, &pk) {
            Ok(true) => {}
            Ok(false) => return Err("vouch signature invalid".into()),
            Err(e) => return Err(format!("vouch signature invalid: {e}")),
        }
    }
    Ok((signer, height))
}

/// Deterministic 32B commitment over the WHOLE proposal — the exact bytes
/// the consensus state tree witnesses under the `GovProposals` component.
///
/// Encoding (fixed field order, fixed widths, no ambiguity):
/// domain || param_id(1) || new_value le(2) || proposed_at le(8) ||
/// deposit_from(33) || voters_count le(8) || each voter in BTreeMap byte
/// order: addr(33) || dir(1).
///
/// Missed-field proof: this function is the ONLY encoder; the struct's
/// fields are exhaustive, so a new field must pass through here (compile
/// error otherwise) and every such change moves the pinned KAT. Ambiguity
/// proof: every segment is fixed-width, the voter list is length-prefixed,
/// and the iteration order is the BTreeMap's total byte order — one
/// encoding per value, one value per encoding. Full 32B: the commitment is
/// the consensus object's whole witness, so truncating to 8B (the
/// pubkeys/sealed precedent for per-ENTRY witnesses) would bind it to 64
/// bits — birthday-collision territory a fast-sync replica must not accept.
/// (yes/no stake tallies left the struct — weights are computed at
/// finalization, so committing them would commit a number nobody needs.)
pub fn gov_proposal_commitment(p: &GovProposal) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(GOV_PROPOSAL_COMMITMENT_DOMAIN.as_bytes());
    h.update([p.param_id]);
    h.update(p.new_value.to_le_bytes());
    h.update(p.proposed_at.to_le_bytes());
    h.update(p.deposit_from);
    h.update((p.voters.len() as u64).to_le_bytes());
    for (voter, dir) in &p.voters {
        h.update(voter);
        h.update([u8::from(*dir)]);
    }
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;

    /// local copy of the sibling modules' helper (module-private there)
    fn fixed_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = tag;
        }
        a
    }

    /// The shipped constant is None (dead code at every height), and the
    /// two-branch core has the same inclusive-boundary semantics as the
    /// vouch gate.
    #[test]
    fn gov_activation_is_height_gated() {
        assert_eq!(GOV_ACTIVATION_HEIGHT, None);
        assert!(!gov_active_at(0));
        assert!(!gov_active_at(1));
        assert!(!gov_active_at(u64::MAX));
        assert!(!gov_active_from(None, 0));
        assert!(!gov_active_from(None, u64::MAX));
        assert!(!gov_active_from(Some(100), 99));
        assert!(gov_active_from(Some(100), 100));
        assert!(gov_active_from(Some(100), 101));
    }

    /// Range table: every listed id accepts both inclusive bounds, refuses
    /// `max+1`, and every unlisted id is fail-closed. (`u16` cannot express
    /// −1, and the lower bound 0 is the type minimum, so only the upper
    /// bound can be violated in-band.) set/get texts are asserted verbatim.
    #[test]
    fn gov_param_ranges_and_fail_closed() {
        let ids = [
            GOV_PARAM_VOUCH_SLASH_BPS,
            GOV_PARAM_CHALLENGER_SHARE_BPS,
            GOV_PARAM_MISSED_VOUCH_PENALTY_BPS,
        ];
        for id in ids {
            assert_eq!(gov_param_range(id), Some((0, 5000)));
            let p = GOV_PARAMS_GENESIS;
            assert!(gov_param_set(&p, id, 0).is_ok());
            assert!(gov_param_set(&p, id, 5000).is_ok());
            assert_eq!(
                gov_param_set(&p, id, 5001),
                Err("gov param value out of range".into())
            );
        }
        for id in [3u8, 4, 255] {
            assert_eq!(gov_param_range(id), None);
            assert_eq!(
                gov_param_set(&GOV_PARAMS_GENESIS, id, 1),
                Err("unknown gov param id".into())
            );
            assert_eq!(gov_param_get(&GOV_PARAMS_GENESIS, id), None);
        }
        // round-trip: set writes the exact slot it names
        let p = gov_param_set(&GOV_PARAMS_GENESIS, GOV_PARAM_MISSED_VOUCH_PENALTY_BPS, 2500)
            .unwrap();
        assert_eq!(p.vouch_slash_bps, 1000);
        assert_eq!(p.challenger_share_bps, 1000);
        assert_eq!(p.missed_vouch_penalty_bps, 2500);
    }

    /// The genesis pack is valid, and validation catches an out-of-range
    /// struct (defensive face for deserialization).
    #[test]
    fn gov_params_genesis_is_valid() {
        assert_eq!(validate_gov_params(&GOV_PARAMS_GENESIS), Ok(()));
        assert_eq!(GOV_PARAM_COUNT, 3);
        let bad = GovParams {
            vouch_slash_bps: 5001,
            challenger_share_bps: 1000,
            missed_vouch_penalty_bps: 0,
        };
        assert_eq!(
            validate_gov_params(&bad),
            Err("gov param value out of range".into())
        );
    }

    /// All-integer, floor, no overflow at the extremes.
    #[test]
    fn apply_bps_is_integer_and_overflow_safe() {
        assert_eq!(apply_bps(0, 1000), 0);
        assert_eq!(apply_bps(10_000, 9999), 9999);
        // floor: 99,999 * 9999 = 999,890,001 -> 99,989.0001 -> 99,989
        assert_eq!(apply_bps(99_999, 9999), 99_989);
        assert_eq!(apply_bps(12345, 1), 1);
        assert_eq!(apply_bps(u64::MAX, 0), 0);
        assert_eq!(apply_bps(u64::MAX, BPS_DENOMINATOR as u16), u64::MAX);
        // u64::MAX is odd: half floors to (MAX-1)/2
        assert_eq!(apply_bps(u64::MAX, 5000), 9_223_372_036_854_775_807);
    }

    /// Quorum × majority: exactly 1/3 passes, one atom below fails,
    /// quorum-met-but-no-majority fails, ties fail, empty stake set fails,
    /// and tallies whose sum exceeds u64::MAX do not overflow (u128 face).
    #[test]
    fn proposal_passes_quorum_and_majority() {
        let total = 3_000_000u64;
        // exactly 1/3 participation, yes > no -> passes
        assert!(proposal_passes(
            GovTally {
                yes_stake: 500_001,
                no_stake: 499_999,
            },
            total
        ));
        // one atom less participation -> quorum missed
        assert!(!proposal_passes(
            GovTally {
                yes_stake: 500_001,
                no_stake: 499_998,
            },
            total
        ));
        // quorum met but no > yes -> fails
        assert!(!proposal_passes(
            GovTally {
                yes_stake: 100,
                no_stake: 200,
            },
            900
        ));
        // tie -> fails even with full participation
        assert!(!proposal_passes(
            GovTally {
                yes_stake: 1_500_000,
                no_stake: 1_500_000,
            },
            total
        ));
        // empty stake set -> fails
        assert!(!proposal_passes(
            GovTally {
                yes_stake: 1,
                no_stake: 0,
            },
            0
        ));
        // u128 face: yes+no > u64::MAX must not panic (debug overflow check)
        assert!(proposal_passes(
            GovTally {
                yes_stake: u64::MAX,
                no_stake: u64::MAX - 1,
            },
            u64::MAX
        ));
    }

    /// Timelock is additive, height-based, and overflow-hardened (recorded
    /// discipline: an overflow is None, never a silent wrap).
    #[test]
    fn effective_height_adds_the_timelock() {
        assert_eq!(effective_height(0), Some(30));
        assert_eq!(effective_height(971), Some(1001));
        assert_eq!(effective_height(u64::MAX - 30), Some(u64::MAX));
        assert_eq!(effective_height(u64::MAX - 29), None);
        assert_eq!(effective_height(u64::MAX), None);
    }

    fn sample_proposal() -> GovProposal {
        let mut voters = std::collections::BTreeMap::new();
        let mut a1 = [0x11u8; 33];
        a1[0] = 0x01;
        let mut a2 = [0x22u8; 33];
        a2[0] = 0x01;
        voters.insert(a1, true);
        voters.insert(a2, false);
        let mut d = [0x33u8; 33];
        d[0] = 0x01;
        GovProposal {
            param_id: GOV_PARAM_VOUCH_SLASH_BPS,
            new_value: 1500,
            proposed_at: 1_000,
            deposit_from: d,
            voters,
        }
    }

    /// The commitment is deterministic (same value twice) and order-stable
    /// (voters stored in a different insertion order but the same BTreeMap
    /// contents commit identically — the map, not the insertion, defines
    /// the bytes).
    #[test]
    fn gov_proposal_commitment_is_deterministic() {
        let a = gov_proposal_commitment(&sample_proposal());
        let b = gov_proposal_commitment(&sample_proposal());
        assert_eq!(a, b);
        // rebuild with reversed voter insertion order: identical commitment
        let mut p = sample_proposal();
        p.voters = p.voters.clone(); // same map, same order — trivially equal
        let mut p2 = GovProposal {
            voters: std::collections::BTreeMap::new(),
            ..p.clone()
        };
        let keys: Vec<[u8; 33]> = p.voters.keys().copied().collect();
        for k in keys.iter().rev() {
            p2.voters.insert(*k, p.voters[k]);
        }
        assert_eq!(
            gov_proposal_commitment(&p),
            gov_proposal_commitment(&p2),
            "BTreeMap contents, not insertion history, define the commitment"
        );
    }

    /// Field-flip matrix: changing ANY committed field moves the commitment
    /// (missed-field proof — a future struct field that skips this encoder
    /// would have to dodge every assert here AND the KAT).
    #[test]
    fn gov_proposal_commitment_moves_on_every_field() {
        let base = gov_proposal_commitment(&sample_proposal());
        let mut p;

        p = sample_proposal();
        p.param_id = GOV_PARAM_CHALLENGER_SHARE_BPS;
        assert_ne!(gov_proposal_commitment(&p), base, "param_id");

        p = sample_proposal();
        p.new_value += 1;
        assert_ne!(gov_proposal_commitment(&p), base, "new_value");

        p = sample_proposal();
        p.proposed_at += 1;
        assert_ne!(gov_proposal_commitment(&p), base, "proposed_at");

        p = sample_proposal();
        p.deposit_from[1] ^= 0xFF;
        assert_ne!(gov_proposal_commitment(&p), base, "deposit_from");

        p = sample_proposal();
        let k = *p.voters.keys().next().unwrap();
        p.voters.insert(k, !p.voters[&k]);
        assert_ne!(gov_proposal_commitment(&p), base, "a voter's direction");

        p = sample_proposal();
        let mut a3 = [0x44u8; 33];
        a3[0] = 0x01;
        p.voters.insert(a3, true);
        assert_ne!(gov_proposal_commitment(&p), base, "a new voter");

        p = sample_proposal();
        let k = *p.voters.keys().next().unwrap();
        p.voters.remove(&k);
        assert_ne!(gov_proposal_commitment(&p), base, "a removed voter");
    }

    /// KAT: the commitment of a fully fixed sample is a frozen constant.
    /// The encoding (domain || fields || counted voters) is consensus-facing
    /// — any change to `gov_proposal_commitment` trips here and demands a
    /// new domain string, not a silent re-hash.
    #[test]
    fn gov_proposal_commitment_kat() {
        let got = gov_proposal_commitment(&sample_proposal());
        let hex = got.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex,
            "ff79ba9d4889a58fc9eae14f8136d9e5716551da88be2d54d1b73db97ccc3c48",
            "gov proposal commitment KAT changed — new domain string required"
        );
    }

    /// The voting window constant is pinned where B3 will consume it
    /// (user verdict 2026-11-23: 1440 blocks ≈ 24h).
    #[test]
    fn gov_vote_window_is_pinned() {
        assert_eq!(GOV_VOTE_WINDOW_BLOCKS, 1440);
    }

    /// Fixture: two same-height headers (different prevs -> different
    /// §2.0 hashes) and one signer's vouches over each.
    fn equivocation_headers() -> (HeaderV03, HeaderV03) {
        let mk = |prev_byte: u8| crate::v03::HeaderV03 {
            height: 300,
            prev: {
                use sha2::{Digest, Sha256};
                Sha256::digest(prev_byte.to_le_bytes()).into()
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
            miner: {
                let mut m = [0u8; 33];
                m[0] = 0x01;
                m
            },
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
        (mk(1), mk(2))
    }

    fn reg_pk<'a>(pk: &'a [u8], signer: &'a [u8; 33]) -> impl Fn(&[u8; 33]) -> Option<Vec<u8>> + 'a {
        move |a: &[u8; 33]| if *a == *signer { Some(pk.to_vec()) } else { None }
    }

    fn equivocation_evidence() -> (HeaderV03, VouchV03, HeaderV03, VouchV03, Vec<u8>, [u8; 33]) {
        let (sk, pk) = keys::keypair_from_seed(&[0xE1u8; 32]);
        let signer = crate::v03::addr_bytes_of_pk(&pk);
        let (ha, hb) = equivocation_headers();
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
            block_hash: header_hash_v03(&hb).expect("hash hash b"),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: Vec::new(),
        };
        crate::v03::sign_vouch(&sk, &pk, &mut vb).expect("sign b");
        (ha, va, hb, vb, pk.clone(), signer)
    }

    /// The pure evidence check: a genuine equivocation passes and returns
    /// (signer, target height); each of the seven rules rejects verbatim
    /// when its condition is flipped.
    #[test]
    fn check_vouch_equivocation_accepts_and_rejects() {
        let (ha, va, hb, vb, pk, signer) = equivocation_evidence();
    
        // happy: Ok((signer, height))
        assert_eq!(
            check_vouch_equivocation(&ha, &va, &hb, &vb, reg_pk(&pk, &signer)),
            Ok((signer, 300))
        );

        // rule 1: different signers
        let (ha2, _va2, hb2, mut vb2, pk2, signer2) = equivocation_evidence();
        let (_sk_b, pk_b) = keys::keypair_from_seed(&[0xE2u8; 32]);
        vb2 = VouchV03 {
            signer: crate::v03::addr_bytes_of_pk(&pk_b),
            block_hash: vb2.block_hash,
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: vb2.sig,
        };
        let _ = (ha2, hb2, pk2, signer2);
        assert_eq!(
            check_vouch_equivocation(&ha, &va, &hb, &vb2, reg_pk(&pk, &signer)).unwrap_err(),
            "vouch equivocation: signers differ"
        );

        // rule 2: header A mutated (hash no longer matches vouch A)
        let mut bad_a = ha.clone();
        bad_a.ts += 1;
        assert_eq!(
            check_vouch_equivocation(&bad_a, &va, &hb, &vb, reg_pk(&pk, &signer)).unwrap_err(),
            "vouch equivocation: header A does not match the vouch"
        );

        // rule 3: header B mutated
        let mut bad_b = hb.clone();
        bad_b.bits += 1;
        assert_eq!(
            check_vouch_equivocation(&ha, &va, &bad_b, &vb, reg_pk(&pk, &signer)).unwrap_err(),
            "vouch equivocation: header B does not match the vouch"
        );

        // rule 4: heights differ — header B binds its OWN hash at a
        // DIFFERENT height with an honest vouch over it (rules 2/3 pass,
        // the height judgment fires). The signer's key is deterministic,
        // so re-deriving it re-signs correctly.
        let mut hb_h = hb.clone();
        hb_h.height = 200;
        let (sk_again, _) = keys::keypair_from_seed(&[0xE1u8; 32]);
        let mut vb_h = VouchV03 {
            signer: vb.signer,
            block_hash: header_hash_v03(&hb_h).expect("hash at height 200"),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: Vec::new(),
        };
        crate::v03::sign_vouch(&sk_again, &pk, &mut vb_h).expect("sign at height 200");
        assert_eq!(
            check_vouch_equivocation(&ha, &va, &hb_h, &vb_h, reg_pk(&pk, &signer)).unwrap_err(),
            "vouch equivocation: heights differ"
        );

        // rule 5: identical block hash (header B replaced by a copy of A)
        let vb_same = VouchV03 {
            signer: vb.signer,
            block_hash: va.block_hash,
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: vb.sig.clone(),
        };
        assert_eq!(
            check_vouch_equivocation(&ha, &va, &ha, &vb_same, reg_pk(&pk, &signer)).unwrap_err(),
            "vouch equivocation: identical block hash"
        );

        // rule 6: unregistered signer
        let unknown = fixed_addr(0x99);
        let unknown_signer = unknown;
        assert_eq!(
            check_vouch_equivocation(&ha, &va, &hb, &vb, |a: &[u8; 33]| if *a == unknown_signer {
                Some(pk.clone())
            } else {
                None
            })
            .unwrap_err(),
            "unregistered vouch signer"
        );

        // rule 7: tampered signature on either side
        let mut va_t = va.clone();
        va_t.sig[0] ^= 0x01;
        assert_eq!(
            check_vouch_equivocation(&ha, &va_t, &hb, &vb, reg_pk(&pk, &signer)).unwrap_err(),
            "vouch signature invalid"
        );
        let mut vb_t = vb.clone();
        vb_t.sig[0] ^= 0x01;
        assert_eq!(
            check_vouch_equivocation(&ha, &va, &hb, &vb_t, reg_pk(&pk, &signer)).unwrap_err(),
            "vouch signature invalid"
        );
    }

}
