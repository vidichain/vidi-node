// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! D2: account-level state proofs over the v0.3 native state root (module-first).
//!
//! WIRING STATUS (2026-11-18, second batch): `prove_account` /
//! `prove_unlocking_entry` / `prove_escrow_entry` are wired into genesis.rs's
//! read-only `{"stateproof"}` verb. `verify_account_proof` / `verify_proof`
//! are the EXTERNAL verifier's face (offline root+path check by a third
//! party) — intentionally unreferenced by the node, hence dead_code-allowed.

#![allow(dead_code)]
//!
//! The v0.3 state root (`tnet_core::state_v03::state_root_v03`) flattens eleven
//! components, in pinned tag order, into one leaf sequence folded by the shared
//! domain-separated Merkle (`tnet_core::v03::merkle_root`). This module exposes
//! the proof surface WITHOUT inventing a second tree:
//!
//! - `account_leaf` reproduces the canonical leaf hash byte-for-byte
//!   (domain string taken from `v03::DOMAIN_STATE_LEAF`, never hardcoded);
//! - `state_leaves` reproduces the canonical PRE-pin leaf sequence of a
//!   state, and `state_leaves_at` the height-aware one (the A-case fifth
//!   leaf folds from the draw pin on), so
//!   `merkle_root(&state_leaves_at(st, h)) == state_root_v03_at(st, h)`
//!   holds bitwise at every height — this equality is the total
//!   bit-consistency gate and is pinned by tests;
//! - `account_proof` / `verify_account_proof` are thin fail-closed wrappers over
//!   `v03::merkle_proof` / `v03::merkle_verify` (no second Merkle implementation);
//! - `prove_account` / `prove_unlocking_entry` / `prove_escrow_entry` map an
//!   account key (address + optional entry qualifier) to its canonical leaf
//!   index and emit a proof; a missing account is a hard `Err`, never silence.
//!
//! Structural caveats (mirrored from `state_root_v03` as shipped):
//! - the root covers the account-facing state only; conservation counters
//!   (`fee_burned_total`, `escrow_claimed`, `escrow_burned`,
//!   `coinbase_miner_total`, `coinbase_stake_total`) are NOT leaves — they are
//!   audited via the SPEC-2 identity, not via this proof surface;
//! - one account spans several leaves (balance / locked / nonce / pubkey, plus
//!   escrow / unlocking / sealed / slashed entries); a full account statement is
//!   a set of per-component inclusion proofs against the ONE root;
//! - pubkey and sealed-range leaves commit to `sha256(x)[..8]` (u64 LE): the
//!   verifier recomputes the leaf from the FULL pk / block_root it was handed;
//! - escrow and sealed-range entries are walked in stored `Vec` order (live
//!   chain pushes in increasing height, but the structure is stored-order);
//! - unlocking entries are walked in `(addr, amount, mature)` sort order (the
//!   code's tuple `sort()`; note the function doc comment says
//!   `(addr, mature, amount)` — the CODE is what hashes).
//!
//! Compile surface note: tnet-node has no lib target (`autobins = false`), so
//! this module is exercised via
//! `#[path = "../src/stateproof.rs"] mod stateproof;` in
//! `tests/stateproof_tests.rs` and compiles identically under a future
//! `mod stateproof;` in the genesis bin (only `tnet_core::` / `sha2` absolute
//! paths are used — no `crate::` paths).

use sha2::{Digest, Sha256};
use tnet_core::state_v03::{StateLeafComp, StateV03};
use tnet_core::v03::{merkle_proof, merkle_verify, DOMAIN_STATE_LEAF};

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------- canonical leaves ----------------

/// Canonical state-tree leaf hash. Byte-for-byte the private
/// `state_v03::state_leaf`: `sha256(DOMAIN_STATE_LEAF || tag || key || 0x00 ||
/// value_u64_le)`. The single-0x00 separator and LE integer encoding are part
/// of the pinned preimage; equivalence with the consensus implementation is
/// enforced end-to-end by the `merkle_root(state_leaves(st)) ==
/// state_root_v03(st)` tests.
pub fn account_leaf(comp: StateLeafComp, key: &[u8], value: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_STATE_LEAF.as_bytes());
    h.update([comp as u8]);
    h.update(key);
    h.update([0x00]);
    h.update(value.to_le_bytes());
    sha(&h.finalize())
}

/// Balance leaf (tag 1): key = 33B address.
pub fn balance_leaf(addr: &[u8; 33], amount: u64) -> [u8; 32] {
    account_leaf(StateLeafComp::Balances, addr, amount)
}

/// Locked leaf (tag 2): key = 33B address.
pub fn locked_leaf(addr: &[u8; 33], amount: u64) -> [u8; 32] {
    account_leaf(StateLeafComp::Locked, addr, amount)
}

/// Nonce leaf (tag 3): key = 33B address.
pub fn nonce_leaf(addr: &[u8; 33], nonce: u64) -> [u8; 32] {
    account_leaf(StateLeafComp::Nonces, addr, nonce)
}

/// Unlocking entry leaf (tag 4): key = addr || mature_le8, value = amount.
pub fn unlocking_leaf(addr: &[u8; 33], amount: u64, mature: u64) -> [u8; 32] {
    let mut key = addr.to_vec();
    key.extend_from_slice(&mature.to_le_bytes());
    account_leaf(StateLeafComp::Unlocking, &key, amount)
}

/// Pool scalar leaf (tag 5): key = b"pool" (always present, even at 0).
pub fn pool_leaf(pool: u64) -> [u8; 32] {
    account_leaf(StateLeafComp::Pool, b"pool", pool)
}

/// Burned scalar leaf (tag 6): key = b"burned" (always present, even at 0).
pub fn burned_leaf(burned: u64) -> [u8; 32] {
    account_leaf(StateLeafComp::Burned, b"burned", burned)
}

/// Escrow entry leaf (tag 7): key = addr || credited_height_le8.
pub fn escrow_leaf(addr: &[u8; 33], credited_height: u64, amount: u64) -> [u8; 32] {
    let mut key = addr.to_vec();
    key.extend_from_slice(&credited_height.to_le_bytes());
    account_leaf(StateLeafComp::Escrow, &key, amount)
}

/// Pubkey registry leaf (tag 8): value = u64::from_le(sha256(pk)[..8]); the
/// verifier must hold the full pk to recompute the leaf.
pub fn pubkey_leaf(addr: &[u8; 33], pk: &[u8]) -> [u8; 32] {
    let d = sha(pk);
    let mut v = [0u8; 8];
    v.copy_from_slice(&d[..8]);
    account_leaf(StateLeafComp::Pubkeys, addr, u64::from_le_bytes(v))
}

/// Sealed-range leaf (tag 9): key = addr || first_le8 || last_le8, value =
/// u64::from_le(sha256(block_root)[..8]); the verifier must hold the full
/// block_root.
pub fn sealed_leaf(addr: &[u8; 33], first: u64, last: u64, block_root: &[u8; 32]) -> [u8; 32] {
    let mut key = addr.to_vec();
    key.extend_from_slice(&first.to_le_bytes());
    key.extend_from_slice(&last.to_le_bytes());
    let d = sha(block_root);
    let mut v = [0u8; 8];
    v.copy_from_slice(&d[..8]);
    account_leaf(StateLeafComp::Sealed, &key, u64::from_le_bytes(v))
}

/// Slashing leaf (tag 10): reason 0x01 = equivocation (`slashed`), 0x02 =
/// double-seal confiscation (`slashed_double_seal`); key = addr || reason ||
/// height_le8.
pub fn slashed_leaf(reason_evidence: u8, addr: &[u8; 33], total: u64, height: u64) -> [u8; 32] {
    let mut key = addr.to_vec();
    key.push(reason_evidence);
    key.extend_from_slice(&height.to_le_bytes());
    account_leaf(StateLeafComp::Slashed, &key, total)
}

/// FeePool scalar leaf (tag 11): key = b"fee_pool" (always present).
pub fn fee_pool_leaf(fee_pool: u64) -> [u8; 32] {
    account_leaf(StateLeafComp::FeePool, b"fee_pool", fee_pool)
}

/// 32B-value leaf variant, byte-for-byte the private
/// `state_v03::state_leaf32`: `sha256(DOMAIN || tag || key || 0x01 || value32)`.
/// The 0x01 separator domain-splits it from [`account_leaf`]'s 0x00 — a u64
/// leaf and a full-commitment leaf can never collide on the same (tag, key).
pub fn account_leaf32(comp: StateLeafComp, key: &[u8], value32: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_STATE_LEAF.as_bytes());
    h.update([comp as u8]);
    h.update(key);
    h.update([0x01]);
    h.update(value32);
    sha(&h.finalize())
}

/// GovParam scalar leaf (tag 12): one of three fixed ASCII keys,
/// value = the u16 parameter as u64 LE. Always present (genesis 1000/1000/0).
pub fn gov_param_leaf(key: &[u8], value: u64) -> [u8; 32] {
    account_leaf(StateLeafComp::GovParams, key, value)
}

/// Open-proposal leaf (tag 13): key = proposal_id (32B), value = the
/// proposal's FULL 32B commitment — a consensus object's whole witness is
/// never truncated.
pub fn gov_proposal_leaf(proposal_id: &[u8; 32], commitment: &[u8; 32]) -> [u8; 32] {
    account_leaf32(StateLeafComp::GovProposals, proposal_id, commitment)
}

/// Locked-since leaf (tag 14): key = 33B address, value = the
/// establishment height u64 LE.
pub fn locked_since_leaf(addr: &[u8; 33], since: u64) -> [u8; 32] {
    account_leaf(StateLeafComp::LockedSince, addr, since)
}

/// Scheduled-change leaf (tag 15): key = effective_height LE8 ||
/// param_id, value = the approved new value (u16 as u64 LE). u64 leaf —
/// the value is a small integer, no commitment needed.
pub fn gov_scheduled_leaf(effective_height: u64, param_id: u8, new_value: u64) -> [u8; 32] {
    let mut key = Vec::with_capacity(9);
    key.extend_from_slice(&effective_height.to_le_bytes());
    key.push(param_id);
    account_leaf(StateLeafComp::GovScheduled, &key, new_value)
}

/// Vouch-equivocation confiscation leaf (tag 16): key = signer(33)
/// || target_height LE8, value = the amount actually taken (u64 LE).
pub fn slashed_vouch_leaf(signer: &[u8; 33], target_height: u64, amount: u64) -> [u8; 32] {
    let mut key = Vec::with_capacity(41);
    key.extend_from_slice(signer);
    key.extend_from_slice(&target_height.to_le_bytes());
    account_leaf(StateLeafComp::SlashedVouch, &key, amount)
}

/// The three fixed GovParams keys in canonical leaf order.
pub const GOV_PARAM_KEYS: [&[u8]; 3] = [
    b"vouch_slash_bps",
    b"challenger_share_bps",
    b"missed_vouch_penalty_bps",
];

// ---------------- canonical leaf sequence ----------------

/// The canonical leaf sequence whose Merkle root IS `state_root_v03(st)`:
/// components in tag order (spec §2.5), BTreeMap byte order within maps,
/// unlocking sorted by the full tuple `(addr, amount, mature)`, escrow and
/// sealed ranges in stored `Vec` order. This is a line-for-line mirror of the
/// traversal in `state_root_v03`; the root-equality tests are the guard that
/// the mirror never drifts.
///
/// A user-approved amendment: ZERO-value BALANCES leaves do not enter the
/// sequence — matching the live root. The pre-amendment sequence (zero
/// balances included) is [`state_leaves_legacy`], the auditor's face for
/// pre-activation chains.
///
/// Migration gate (observer ruling 2026-12-20): with the draw pin armed
/// this is the PRE-pin face — the fifth committed verifier leaf is absent
/// below the pin, so the bitwise equality reads
/// `merkle_root(&state_leaves(st)) == state_root_v03_at(st, h)` at every
/// pre-pin height. At/after the pin the armed fold rides
/// [`state_leaves_at`].
pub fn state_leaves(st: &StateV03) -> Vec<[u8; 32]> {
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    for (addr, bal) in &st.balances {
        // amendment: zero-value balance leaves stay out (live root face)
        if *bal == 0 {
            continue;
        }
        leaves.push(balance_leaf(addr, *bal));
    }
    for (addr, amt) in &st.locked {
        leaves.push(locked_leaf(addr, *amt));
    }
    for (addr, n) in &st.nonces {
        leaves.push(nonce_leaf(addr, *n));
    }
    let mut unlocking = st.unlocking.clone();
    unlocking.sort();
    for (addr, amt, mature) in &unlocking {
        leaves.push(unlocking_leaf(addr, *amt, *mature));
    }
    leaves.push(pool_leaf(st.pool));
    leaves.push(burned_leaf(st.burned));
    for (addr, entries) in &st.escrow {
        for (eh, amt) in entries {
            leaves.push(escrow_leaf(addr, *eh, *amt));
        }
    }
    for (addr, pk) in &st.pubkeys {
        leaves.push(pubkey_leaf(addr, pk));
    }
    for (addr, ranges) in &st.sealed_ranges {
        for r in ranges {
            // leaf inputs FROZEN (slice b): count/sig/pk stay out of the tree
            leaves.push(sealed_leaf(addr, r.first, r.last, &r.block_root));
        }
    }
    for (addr, (total, height)) in &st.slashed {
        leaves.push(slashed_leaf(0x01, addr, *total, *height));
    }
    for (addr, (total, height)) in &st.slashed_double_seal {
        leaves.push(slashed_leaf(0x02, addr, *total, *height));
    }
    leaves.push(fee_pool_leaf(st.fee_pool));
    // governance components (tag order 12/13/14), mirroring
    // state_v03::collect_state_leaves line for line.
    let gp = st.gov_params;
    for (key, v) in [
        (GOV_PARAM_KEYS[0], gp.vouch_slash_bps as u64),
        (GOV_PARAM_KEYS[1], gp.challenger_share_bps as u64),
        (GOV_PARAM_KEYS[2], gp.missed_vouch_penalty_bps as u64),
    ] {
        leaves.push(gov_param_leaf(key, v));
    }
    for (id, p) in &st.proposals {
        leaves.push(gov_proposal_leaf(id, &tnet_core::gov::gov_proposal_commitment(p)));
    }
    for (addr, since) in &st.locked_since {
        leaves.push(locked_since_leaf(addr, *since));
    }
    // tag 15: passed proposals awaiting their timelock
    for ((eff, param_id), v) in &st.scheduled {
        leaves.push(gov_scheduled_leaf(*eff, *param_id, *v as u64));
    }
    // tag 16: vouch-equivocation confiscations
    for ((signer, height), amount) in &st.slashed_vouch {
        leaves.push(slashed_vouch_leaf(signer, *height, *amount));
    }
    leaves
}

/// The legacy pre-live-root leaf sequence: zero-value BALANCES leaves INCLUDED. Audit-only
/// mirror of [`tnet_core::state_v03::state_root_v03_legacy`] — the
/// root-equality test pins the mirror against it. Never change its inputs.
pub fn state_leaves_legacy(st: &StateV03) -> Vec<[u8; 32]> {
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    for (addr, bal) in &st.balances {
        leaves.push(balance_leaf(addr, *bal));
    }
    for (addr, amt) in &st.locked {
        leaves.push(locked_leaf(addr, *amt));
    }
    for (addr, n) in &st.nonces {
        leaves.push(nonce_leaf(addr, *n));
    }
    let mut unlocking = st.unlocking.clone();
    unlocking.sort();
    for (addr, amt, mature) in &unlocking {
        leaves.push(unlocking_leaf(addr, *amt, *mature));
    }
    leaves.push(pool_leaf(st.pool));
    leaves.push(burned_leaf(st.burned));
    for (addr, entries) in &st.escrow {
        for (eh, amt) in entries {
            leaves.push(escrow_leaf(addr, *eh, *amt));
        }
    }
    for (addr, pk) in &st.pubkeys {
        leaves.push(pubkey_leaf(addr, pk));
    }
    for (addr, ranges) in &st.sealed_ranges {
        for r in ranges {
            leaves.push(sealed_leaf(addr, r.first, r.last, &r.block_root));
        }
    }
    for (addr, (total, height)) in &st.slashed {
        leaves.push(slashed_leaf(0x01, addr, *total, *height));
    }
    for (addr, (total, height)) in &st.slashed_double_seal {
        leaves.push(slashed_leaf(0x02, addr, *total, *height));
    }
    leaves.push(fee_pool_leaf(st.fee_pool));
    // governance components: the LEGACY face is "pre-P2 zero-balance
    // inclusion", not "pre-governance" — the gov leaves belong to both faces.
    let gp = st.gov_params;
    for (key, v) in [
        (GOV_PARAM_KEYS[0], gp.vouch_slash_bps as u64),
        (GOV_PARAM_KEYS[1], gp.challenger_share_bps as u64),
        (GOV_PARAM_KEYS[2], gp.missed_vouch_penalty_bps as u64),
    ] {
        leaves.push(gov_param_leaf(key, v));
    }
    for (id, p) in &st.proposals {
        leaves.push(gov_proposal_leaf(id, &tnet_core::gov::gov_proposal_commitment(p)));
    }
    for (addr, since) in &st.locked_since {
        leaves.push(locked_since_leaf(addr, *since));
    }
    // tag 15: passed proposals awaiting their timelock
    for ((eff, param_id), v) in &st.scheduled {
        leaves.push(gov_scheduled_leaf(*eff, *param_id, *v as u64));
    }
    // tag 16: vouch-equivocation confiscations
    for ((signer, height), amount) in &st.slashed_vouch {
        leaves.push(slashed_vouch_leaf(signer, *height, *amount));
    }
    leaves
}

/// The HEIGHT-AWARE leaf sequence: [`state_leaves`] plus the A-case fifth
/// committed verifier leaf (the TriggerCount component scalar + one leaf per
/// address) whenever the draw pin is active at `height` — the byte-exact
/// mirror of `state_v03::collect_state_leaves`' migration-gated tail, so
/// `merkle_root(&state_leaves_at(st, h)) == state_root_v03_at(st, h)` holds
/// bitwise at every height. The pin-window rebuild obligation (the migration
/// gate, observer ruling 2026-12-20): the proof surface and the canonical
/// root upgrade at the SAME single pin, never one side alone.
pub fn state_leaves_at(st: &StateV03, height: u64) -> Vec<[u8; 32]> {
    let mut leaves = state_leaves(st);
    if tnet_core::v03::verify_draw_active_at(height) {
        // the fixed-key scalar commits the entry count, then one leaf per
        // address — identical preimage shape to the consensus fold
        leaves.push(account_leaf(
            StateLeafComp::TriggerCount,
            b"trigger_count",
            st.trigger_count.len() as u64,
        ));
        for (addr, c) in &st.trigger_count {
            leaves.push(account_leaf(StateLeafComp::TriggerCount, addr, *c));
        }
    }
    leaves
}

// ---------------- proofs ----------------

/// Inclusion proof for one canonical leaf: the leaf itself, its index in the
/// canonical sequence, and the bottom-up sibling path (`v03::merkle_proof`
/// output order).
///
/// The proof also carries the leaf's PREIMAGE inputs — the
/// component tag, the exact leaf KEY bytes (33B address, or the composite
/// addr‖mature / addr‖credited key for entry leaves) and the u64 value — so a
/// consumer can recompute `account_leaf(comp, key, value)` and refuse a
/// genuine leaf of a DIFFERENT account (a peer used to be able to serve any
/// account's true leaf + true path; the Merkle check alone cannot tell).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountProof {
    pub leaf: [u8; 32],
    pub index: usize,
    pub path: Vec<[u8; 32]>,
    /// `StateLeafComp` tag of the proven leaf
    pub comp: u8,
    /// exact canonical leaf key bytes
    pub key: Vec<u8>,
    /// u64 leaf value
    pub value: u64,
}

/// Build an inclusion proof for leaf `idx` of the canonical sequence.
/// Fail-closed: an empty sequence or an out-of-range index is a hard error.
pub fn account_proof(leaves: &[[u8; 32]], idx: usize) -> Result<AccountProof, String> {
    if leaves.is_empty() {
        return Err("stateproof: empty leaf sequence — nothing to prove".into());
    }
    if idx >= leaves.len() {
        return Err(format!(
            "stateproof: leaf index {idx} out of range (len={})",
            leaves.len()
        ));
    }
    let path = merkle_proof(leaves, idx).ok_or_else(|| {
        format!(
            "stateproof: merkle_proof returned None for idx={idx} len={}",
            leaves.len()
        )
    })?;
    Ok(AccountProof {
        leaf: leaves[idx],
        index: idx,
        path,
        // filled by the field/entry provers that know the preimage inputs
        comp: 0,
        key: Vec::new(),
        value: 0,
    })
}

/// Verify an inclusion proof against a state root (raw form; thin wrapper over
/// `v03::merkle_verify`, which folds `idx` parity bottom-up). Any tampering
/// with the leaf, the path, the index parity or the root yields `false` —
/// never a panic.
pub fn verify_account_proof(
    root: &[u8; 32],
    leaf: &[u8; 32],
    idx: usize,
    path: &[[u8; 32]],
) -> bool {
    merkle_verify(root, leaf, idx, path)
}

/// Verify a structured [`AccountProof`] against a state root.
pub fn verify_proof(root: &[u8; 32], proof: &AccountProof) -> bool {
    merkle_verify(root, &proof.leaf, proof.index, &proof.path)
}

// ---------------- key -> canonical index ----------------

/// The per-address, single-entry-per-address components (the "account fields").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountField {
    Balance,
    Locked,
    Nonce,
    Pubkey,
}

/// Leaves preceding the Escrow component in tag order: balances + locked +
/// nonces + unlocking + the pool/burned scalar pair.
// Amendment: zero-value BALANCE entries hold no leaf. Every
// index below counts balances through these two helpers so the indexes and
// the leaf sequence can never disagree about which balances are leaves.
fn nonzero_balances_before(st: &StateV03, addr: &[u8; 33]) -> usize {
    st.balances
        .range(..*addr)
        .filter(|(_, v)| **v != 0)
        .count()
}

fn nonzero_balance_count(st: &StateV03) -> usize {
    st.balances.values().filter(|v| **v != 0).count()
}

fn escrow_base(st: &StateV03) -> usize {
    nonzero_balance_count(st) + st.locked.len() + st.nonces.len() + st.unlocking.len() + 2
}

/// Total number of leaves preceding the Pubkeys component in tag order:
/// escrow base + all escrow entries.
fn pubkey_base(st: &StateV03) -> usize {
    let escrow_total: usize = st.escrow.values().map(std::vec::Vec::len).sum();
    escrow_base(st) + escrow_total
}

/// Canonical leaf index of `addr`'s entry in the given account field.
/// `None` = the address has no entry there (missing account — callers must
/// surface this as a hard error, not silence). The index is exact: the leaf at
/// that position of `state_leaves(st)` is the component's canonical leaf for
/// this address.
pub fn account_leaf_index(st: &StateV03, field: AccountField, addr: &[u8; 33]) -> Option<usize> {
    match field {
        AccountField::Balance => {
            // amendment: a ZERO balance holds no leaf — there is nothing to
            // prove about a holding that does not exist
            match st.balances.get(addr) {
                Some(v) if *v != 0 => Some(nonzero_balances_before(st, addr)),
                _ => None,
            }
        }
        AccountField::Locked => {
            let base = nonzero_balance_count(st);
            if !st.locked.contains_key(addr) {
                return None;
            }
            Some(base + st.locked.range(..*addr).count())
        }
        AccountField::Nonce => {
            let base = nonzero_balance_count(st) + st.locked.len();
            if !st.nonces.contains_key(addr) {
                return None;
            }
            Some(base + st.nonces.range(..*addr).count())
        }
        AccountField::Pubkey => {
            let base = pubkey_base(st);
            if !st.pubkeys.contains_key(addr) {
                return None;
            }
            Some(base + st.pubkeys.range(..*addr).count())
        }
    }
}

/// Canonical leaf index of the first unlocking entry of `addr` with the given
/// `mature` height (entries sort by `(addr, amount, mature)`; two entries
/// sharing `(addr, mature)` are resolved to the first in that order — the
/// ambiguity is inherent to the structure and deterministic given the state).
pub fn unlocking_leaf_index(st: &StateV03, addr: &[u8; 33], mature: u64) -> Option<usize> {
    let mut unlocking = st.unlocking.clone();
    unlocking.sort();
    let pos = unlocking
        .iter()
        .position(|(a, _, m)| a == addr && *m == mature)?;
    Some(nonzero_balance_count(st) + st.locked.len() + st.nonces.len() + pos)
}

/// Canonical leaf index of `addr`'s escrow entry credited at `credited_h`
/// (entries are walked in stored `Vec` order; the first entry matching the
/// credited height wins).
pub fn escrow_leaf_index(st: &StateV03, addr: &[u8; 33], credited_h: u64) -> Option<usize> {
    let base = escrow_base(st);
    let before: usize = st.escrow.range(..*addr).map(|(_, v)| v.len()).sum();
    let entries = st.escrow.get(addr)?;
    let pos = entries.iter().position(|(e, _)| *e == credited_h)?;
    Some(base + before + pos)
}

// ---------------- key -> proof ----------------

/// Prove one account field (balance / locked / nonce / pubkey) against the
/// canonical leaf sequence of `st`. Missing account -> hard `Err`.
pub fn prove_account(st: &StateV03, field: AccountField, addr: &[u8; 33]) -> Result<AccountProof, String> {
    let leaves = state_leaves(st);
    let idx = account_leaf_index(st, field, addr).ok_or_else(|| {
        format!(
            "stateproof: missing account — no {:?} entry for {}",
            field,
            hexs(addr)
        )
    })?;
    let mut p = account_proof(&leaves, idx)?;
    // Expose the leaf preimage inputs with the proof.
    let (comp, value) = match field {
        AccountField::Balance => (
            StateLeafComp::Balances,
            *st.balances.get(addr).ok_or_else(|| {
                format!("stateproof: missing balance entry for {}", hexs(addr))
            })?,
        ),
        AccountField::Locked => (
            StateLeafComp::Locked,
            *st.locked.get(addr).ok_or_else(|| {
                format!("stateproof: missing locked entry for {}", hexs(addr))
            })?,
        ),
        AccountField::Nonce => (
            StateLeafComp::Nonces,
            *st.nonces.get(addr).ok_or_else(|| {
                format!("stateproof: missing nonce entry for {}", hexs(addr))
            })?,
        ),
        AccountField::Pubkey => {
            let pk = st.pubkeys.get(addr).ok_or_else(|| {
                format!("stateproof: missing pubkey entry for {}", hexs(addr))
            })?;
            let d = sha(pk);
            let mut v = [0u8; 8];
            v.copy_from_slice(&d[..8]);
            (StateLeafComp::Pubkeys, u64::from_le_bytes(v))
        }
    };
    p.comp = comp as u8;
    p.key = addr.to_vec();
    p.value = value;
    Ok(p)
}

/// Prove an unlocking entry identified by `(addr, mature)`. Missing -> `Err`.
pub fn prove_unlocking_entry(st: &StateV03, addr: &[u8; 33], mature: u64) -> Result<AccountProof, String> {
    let leaves = state_leaves(st);
    let idx = unlocking_leaf_index(st, addr, mature).ok_or_else(|| {
        format!(
            "stateproof: missing entry — no unlocking entry for {} at mature={mature}",
            hexs(addr)
        )
    })?;
    let amount = st
        .unlocking
        .iter()
        .find(|(a, _, m)| a == addr && *m == mature)
        .map(|(_, amt, _)| *amt)
        .ok_or_else(|| {
            format!(
                "stateproof: missing unlocking amount for {} at mature={mature}",
                hexs(addr)
            )
        })?;
    let mut p = account_proof(&leaves, idx)?;
    p.comp = StateLeafComp::Unlocking as u8;
    p.key = addr.iter().copied().chain(mature.to_le_bytes()).collect();
    p.value = amount;
    Ok(p)
}

/// Prove an escrow entry identified by `(addr, credited_height)`. Missing -> `Err`.
pub fn prove_escrow_entry(st: &StateV03, addr: &[u8; 33], credited_h: u64) -> Result<AccountProof, String> {
    let leaves = state_leaves(st);
    let idx = escrow_leaf_index(st, addr, credited_h).ok_or_else(|| {
        format!(
            "stateproof: missing entry — no escrow entry for {} at credited_height={credited_h}",
            hexs(addr)
        )
    })?;
    let amount = st
        .escrow
        .get(addr)
        .and_then(|v| v.iter().find(|(eh, _)| *eh == credited_h).map(|(_, amt)| *amt))
        .ok_or_else(|| {
            format!(
                "stateproof: missing escrow amount for {} at credited_height={credited_h}",
                hexs(addr)
            )
        })?;
    let mut p = account_proof(&leaves, idx)?;
    p.comp = StateLeafComp::Escrow as u8;
    p.key = addr.iter().copied().chain(credited_h.to_le_bytes()).collect();
    p.value = amount;
    Ok(p)
}

// ---------------- height-aware proofs (the armed faces) ----------------
//
// The account-field leaf INDICES all sit inside the prefix the trigger tail
// appends to, so the height-aware provers below re-emit the SAME proof over
// the leaf sequence the height-aware root derives from — the proof verifies
// against the served root at every height (the pin-window rebuild
// obligation: the pairs upgrade at the same single pin, observer ruling
// 2026-12-20). The no-height faces above keep the pre-pin sequence.

/// Height-aware [`prove_account`]: the proof rides the leaf sequence
/// `state_root_v03_at(st, height)` derives from.
pub fn prove_account_at(
    st: &StateV03,
    field: AccountField,
    addr: &[u8; 33],
    height: u64,
) -> Result<AccountProof, String> {
    let leaves = state_leaves_at(st, height);
    let idx = account_leaf_index(st, field, addr).ok_or_else(|| {
        format!(
            "stateproof: missing account — no {:?} entry for {}",
            field,
            hexs(addr)
        )
    })?;
    let mut p = account_proof(&leaves, idx)?;
    p.comp = match field {
        AccountField::Balance => StateLeafComp::Balances,
        AccountField::Locked => StateLeafComp::Locked,
        AccountField::Nonce => StateLeafComp::Nonces,
        AccountField::Pubkey => StateLeafComp::Pubkeys,
    } as u8;
    p.key = addr.to_vec();
    p.value = match field {
        AccountField::Balance => *st.balances.get(addr).ok_or_else(|| {
            format!("stateproof: missing balance entry for {}", hexs(addr))
        })?,
        AccountField::Locked => *st.locked.get(addr).ok_or_else(|| {
            format!("stateproof: missing locked entry for {}", hexs(addr))
        })?,
        AccountField::Nonce => *st.nonces.get(addr).ok_or_else(|| {
            format!("stateproof: missing nonce entry for {}", hexs(addr))
        })?,
        AccountField::Pubkey => {
            let pk = st.pubkeys.get(addr).ok_or_else(|| {
                format!("stateproof: missing pubkey entry for {}", hexs(addr))
            })?;
            let d = sha(pk);
            let mut v = [0u8; 8];
            v.copy_from_slice(&d[..8]);
            u64::from_le_bytes(v)
        }
    };
    Ok(p)
}

/// Height-aware [`prove_unlocking_entry`].
pub fn prove_unlocking_entry_at(
    st: &StateV03,
    addr: &[u8; 33],
    mature: u64,
    height: u64,
) -> Result<AccountProof, String> {
    let leaves = state_leaves_at(st, height);
    let idx = unlocking_leaf_index(st, addr, mature).ok_or_else(|| {
        format!(
            "stateproof: missing entry — no unlocking entry for {} at mature={mature}",
            hexs(addr)
        )
    })?;
    let amount = st
        .unlocking
        .iter()
        .find(|(a, _, m)| a == addr && *m == mature)
        .map(|(_, amt, _)| *amt)
        .ok_or_else(|| {
            format!(
                "stateproof: missing unlocking amount for {} at mature={mature}",
                hexs(addr)
            )
        })?;
    let mut p = account_proof(&leaves, idx)?;
    p.comp = StateLeafComp::Unlocking as u8;
    p.key = addr.iter().copied().chain(mature.to_le_bytes()).collect();
    p.value = amount;
    Ok(p)
}

/// Height-aware [`prove_escrow_entry`].
pub fn prove_escrow_entry_at(
    st: &StateV03,
    addr: &[u8; 33],
    credited_h: u64,
    height: u64,
) -> Result<AccountProof, String> {
    let leaves = state_leaves_at(st, height);
    let idx = escrow_leaf_index(st, addr, credited_h).ok_or_else(|| {
        format!(
            "stateproof: missing entry — no escrow entry for {} at credited_height={credited_h}",
            hexs(addr)
        )
    })?;
    let amount = st
        .escrow
        .get(addr)
        .and_then(|v| v.iter().find(|(eh, _)| *eh == credited_h).map(|(_, amt)| *amt))
        .ok_or_else(|| {
            format!(
                "stateproof: missing escrow amount for {} at credited_height={credited_h}",
                hexs(addr)
            )
        })?;
    let mut p = account_proof(&leaves, idx)?;
    p.comp = StateLeafComp::Escrow as u8;
    p.key = addr.iter().copied().chain(credited_h.to_le_bytes()).collect();
    p.value = amount;
    Ok(p)
}

// ---------------- wiring notes (BY THE MAIN SESSION — not wired here) ----------------
//
// genesis.rs (vidid-genesis) is the natural host: this module is pure
// read-side (state -> leaves -> proofs) and needs the replayed v0.3 state at a
// height, which the genesis bin already owns.
//
// 1. Verb surface: add a read-only `stateproof` verb to the genesis bin's face
//    (alongside the existing read-only status verb):
//      `stateproof --height H --addr vidi1... --field balance|locked|nonce|pubkey`
//      (optionally `--entry mature=H` / `--entry credited=H`)
//    -> node replays to H with tnet-core same-source logic, then emits JSON:
//      { height, state_root (hex64), leaf (hex64), index, path: [hex64...] }
//    A third party recomputes the leaf from its claimed account data via the
//    `*_leaf` constructors and checks `verify_account_proof` against the
//    state_root — no node trust required beyond the root itself.
// 2. Escrow/unlocking variants: `--field escrow --entry credited=H` and
//    `--field unlocking --entry mature=H` map to `prove_escrow_entry` /
//    `prove_unlocking_entry`.
// 3. If a full account statement is wanted: emit one proof per present
//    component for the address (balance/locked/nonce/pubkey plus each escrow /
//    unlocking entry), all against the same root.
// 4. tnet-node/src/bin/genesis.rs is INTENTIONALLY untouched in this lane
//    (D2 module-first); wiring the `mod stateproof;` declaration and the verb
//    is the main session's call, together with any wire-format (base64 vs hex)
//    decision.
//
// ---------------- end wiring notes ----------------
