// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! D3: the light-client verification cone over the D2 state-proof surface
//! (module-first).
//!
//! A cone verifier holds only headers/checkpoints — never full state — and
//! checks individual state entries along the spine
//! `leaf -> merkle path -> state_root -> checkpoint header`:
//!
//! - [`ConeCheckpoint`] is the minimal trusted anchor: `(height, state_root)`.
//! - [`ConeQuery`] names one entry of one account (balance / locked / nonce /
//!   pubkey, or an unlocking / escrow entry by its qualifier).
//! - [`prove_cone`] resolves the canonical leaf index through the D2 index
//!   lookups and emits a [`ConeProof`] carrying the REVEALED claim (the
//!   account data itself) plus leaf/index/path; a missing account or entry is
//!   a typed hard error, never silence.
//! - [`verify_cone`] recomputes the canonical leaf from the revealed claim
//!   (the pubkey claim must carry the FULL key — D2 rule), pins it to the
//!   proof's leaf, and folds the merkle path against the checkpoint root
//!   through D2's `verify_proof`. The verify side needs NOTHING else: no
//!   `StateV03`, no leaf sequence.
//!
//! TRUST BOUNDARY (honest model, echoing the D2 note): a light client trusts
//! a checkpoint root exactly the way it trusts a header. The `state_root`
//! carried in a v0.3 header is anchored ONLY by the header chain itself — no
//! external checkpoint anchoring (committee signatures, cross-chain
//! notarization, published roots) exists in v0.3. The cone therefore buys
//! efficiency and scoping — a verifier without full state can check ONE
//! entry — not a new trust root; every `true` it returns is conditional on
//! trusting the `(height, state_root)` pair.
//!
//! Structural caveats inherited from D2 (still true here): the root covers
//! the account-facing state only — conservation counters are NOT leaves; one
//! account spans several leaves, and a full account statement is a batch of
//! per-entry proofs against the ONE root (see [`prove_cone_batch`] /
//! [`verify_cone_batch`]); the pubkey leaf commits only to
//! `u64::from_le(sha256(pk)[..8])`, so the 64-bit truncation caveat carries
//! over; unlocking entries are walked in `(addr, amount, mature)` sort order
//! and escrow entries in stored `Vec` order — the same order the D2 index
//! lookups use.
//!
//! Compile surface note: tnet-node has no lib target (`autobins = false`);
//! this module refers to its sibling stateproof module via
//! `crate::stateproof::` paths, so it compiles only alongside a `stateproof`
//! module at the crate root (`tests/cone_tests.rs` provides it with
//! `#[path = "../src/stateproof.rs"] mod stateproof;`; a future bin wiring
//! declares both modules the same way).

#![allow(dead_code)]
// (dead_code: the cone face is intentionally wider than its current callers —
// the same posture as the stateproof module — and the defensive error
// variants are not all reachable from tests.)

use crate::stateproof::{
    account_leaf_index, account_proof, escrow_leaf_index, state_leaves, state_leaves_at,
    unlocking_leaf_index, verify_account_proof, AccountField,
};
use crate::stateproof::{
    balance_leaf, escrow_leaf, locked_leaf, nonce_leaf, pubkey_leaf, unlocking_leaf,
};
use tnet_core::state_v03::StateV03;

// ---------------- trusted anchor ----------------

/// Minimal checkpoint anchor of the cone: block height plus the state root
/// pinned by the header chain at that height. Trust model: identical to the
/// header itself (see the module trust-boundary note — the root is anchored
/// ONLY by the header chain; no external anchoring exists in v0.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConeCheckpoint {
    pub height: u64,
    pub state_root: [u8; 32],
}

// ---------------- queries ----------------

/// One entry of one account: the account key plus an optional entry qualifier
/// (unlocking mature height / escrow credited height).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConeQuery {
    pub addr: [u8; 33],
    pub field: ConeField,
}

impl ConeQuery {
    /// Query the spendable balance entry.
    pub fn balance(addr: [u8; 33]) -> Self {
        Self { addr, field: ConeField::Balance }
    }
    /// Query the locked (staked) amount entry.
    pub fn locked(addr: [u8; 33]) -> Self {
        Self { addr, field: ConeField::Locked }
    }
    /// Query the transaction nonce entry.
    pub fn nonce(addr: [u8; 33]) -> Self {
        Self { addr, field: ConeField::Nonce }
    }
    /// Query the pubkey-registry entry.
    pub fn pubkey(addr: [u8; 33]) -> Self {
        Self { addr, field: ConeField::Pubkey }
    }
    /// Query the unlocking entry maturing at `mature`.
    pub fn unlocking(addr: [u8; 33], mature: u64) -> Self {
        Self { addr, field: ConeField::Unlocking { mature } }
    }
    /// Query the escrow entry credited at `credited_height`.
    pub fn escrow(addr: [u8; 33], credited_height: u64) -> Self {
        Self { addr, field: ConeField::Escrow { credited_height } }
    }
}

/// The field selector of a [`ConeQuery`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConeField {
    Balance,
    Locked,
    Nonce,
    Pubkey,
    /// Unlocking entry selected by its mature height.
    Unlocking { mature: u64 },
    /// Escrow entry selected by its credited height.
    Escrow { credited_height: u64 },
}

// ---------------- proofs ----------------

/// The revealed account data a [`ConeProof`] commits: everything a verifier
/// without state needs to recompute the canonical leaf byte-for-byte via the
/// matching D2 leaf constructor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConeClaim {
    /// The u64 value of a balance / locked / nonce leaf.
    Scalar(u64),
    /// The FULL public key of a pubkey-registry entry (the leaf commits only
    /// to `u64::from_le(sha256(pk)[..8])`; the verifier recomputes from the
    /// full key — the D2 rule).
    Pubkey(Vec<u8>),
    /// Unlocking entry: amount and mature height.
    Unlocking { amount: u64, mature: u64 },
    /// Escrow entry: credited height and amount.
    Escrow { credited_height: u64, amount: u64 },
}

/// A cone proof: revealed claim + canonical leaf + canonical index +
/// bottom-up sibling path (the D2 `AccountProof` payload plus the claim).
/// The `(checkpoint, query, proof)` triple is the whole verify surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConeProof {
    pub claim: ConeClaim,
    pub leaf: [u8; 32],
    pub index: usize,
    pub path: Vec<[u8; 32]>,
}

/// Typed, fail-closed cone errors. A missing account/entry is a hard error on
/// the prove side; every verify-side mismatch collapses to `false`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConeError {
    /// The address has no entry in the queried single-entry-per-address field.
    MissingAccount { addr: [u8; 33], field: ConeField },
    /// The address has no entry with the queried qualifier (unlocking mature
    /// height / escrow credited height).
    MissingEntry { addr: [u8; 33], field: ConeField },
    /// Internal consistency gate: the leaf recomputed from the revealed claim
    /// does not match the canonical leaf at the resolved index (defensive;
    /// unreachable unless the mirror drifts — fail closed, never emit a
    /// lying proof).
    LeafMismatch { index: usize },
    /// The underlying D2 proof construction refused (empty tree / out of
    /// range); the string is the D2 error, kept for the audit trail.
    ProofBuild(String),
}

/// Recompute the canonical leaf from `claim` as `field` of `addr`. `None` =
/// the claim's shape or qualifier does not match the field (the verify side
/// collapses this to `false`).
fn claim_leaf(addr: &[u8; 33], field: &ConeField, claim: &ConeClaim) -> Option<[u8; 32]> {
    match (field, claim) {
        (ConeField::Balance, ConeClaim::Scalar(v)) => Some(balance_leaf(addr, *v)),
        (ConeField::Locked, ConeClaim::Scalar(v)) => Some(locked_leaf(addr, *v)),
        (ConeField::Nonce, ConeClaim::Scalar(v)) => Some(nonce_leaf(addr, *v)),
        (ConeField::Pubkey, ConeClaim::Pubkey(pk)) => Some(pubkey_leaf(addr, pk)),
        (ConeField::Unlocking { mature }, ConeClaim::Unlocking { amount, mature: m })
            if mature == m =>
        {
            Some(unlocking_leaf(addr, *amount, *m))
        }
        (
            ConeField::Escrow { credited_height },
            ConeClaim::Escrow { credited_height: c, amount },
        ) if credited_height == c => Some(escrow_leaf(addr, *c, *amount)),
        _ => None,
    }
}

/// Resolve the canonical leaf index AND the revealed claim of `query` from
/// the state, mirroring the D2 index-lookup traversals (missing account or
/// entry -> typed hard error; the claim is read from the same traversal the
/// index comes from, so the two cannot disagree).
fn resolve_entry(st: &StateV03, query: &ConeQuery) -> Result<(usize, ConeClaim), ConeError> {
    let addr = &query.addr;
    match query.field {
        ConeField::Balance => {
            let idx = account_leaf_index(st, AccountField::Balance, addr).ok_or({
                ConeError::MissingAccount { addr: *addr, field: ConeField::Balance }
            })?;
            let v = *st.balances.get(addr).ok_or({
                ConeError::MissingAccount { addr: *addr, field: ConeField::Balance }
            })?;
            Ok((idx, ConeClaim::Scalar(v)))
        }
        ConeField::Locked => {
            let idx = account_leaf_index(st, AccountField::Locked, addr).ok_or({
                ConeError::MissingAccount { addr: *addr, field: ConeField::Locked }
            })?;
            let v = *st.locked.get(addr).ok_or({
                ConeError::MissingAccount { addr: *addr, field: ConeField::Locked }
            })?;
            Ok((idx, ConeClaim::Scalar(v)))
        }
        ConeField::Nonce => {
            let idx = account_leaf_index(st, AccountField::Nonce, addr).ok_or({
                ConeError::MissingAccount { addr: *addr, field: ConeField::Nonce }
            })?;
            let v = *st.nonces.get(addr).ok_or({
                ConeError::MissingAccount { addr: *addr, field: ConeField::Nonce }
            })?;
            Ok((idx, ConeClaim::Scalar(v)))
        }
        ConeField::Pubkey => {
            let idx = account_leaf_index(st, AccountField::Pubkey, addr).ok_or({
                ConeError::MissingAccount { addr: *addr, field: ConeField::Pubkey }
            })?;
            let pk = st.pubkeys.get(addr).ok_or({
                ConeError::MissingAccount { addr: *addr, field: ConeField::Pubkey }
            })?;
            Ok((idx, ConeClaim::Pubkey(pk.clone())))
        }
        ConeField::Unlocking { mature } => {
            let idx = unlocking_leaf_index(st, addr, mature).ok_or({
                ConeError::MissingEntry { addr: *addr, field: ConeField::Unlocking { mature } }
            })?;
            // same sorted traversal as `unlocking_leaf_index`: entries sort by
            // the full tuple (addr, amount, mature); the first (addr, mature)
            // match in that order is the entry whose index was resolved above
            let mut sorted = st.unlocking.clone();
            sorted.sort();
            let amount = sorted
                .iter()
                .find(|(a, _, m)| a == addr && *m == mature)
                .map(|(_, amt, _)| *amt)
                .ok_or({
                    ConeError::MissingEntry { addr: *addr, field: ConeField::Unlocking { mature } }
                })?;
            Ok((idx, ConeClaim::Unlocking { amount, mature }))
        }
        ConeField::Escrow { credited_height } => {
            let idx = escrow_leaf_index(st, addr, credited_height).ok_or({
                ConeError::MissingEntry {
                    addr: *addr,
                    field: ConeField::Escrow { credited_height },
                }
            })?;
            // same stored-order traversal as `escrow_leaf_index`: the first
            // entry matching the credited height wins
            let entries = st.escrow.get(addr).ok_or({
                ConeError::MissingEntry {
                    addr: *addr,
                    field: ConeField::Escrow { credited_height },
                }
            })?;
            let amount = entries
                .iter()
                .find(|(h, _)| *h == credited_height)
                .map(|(_, a)| *a)
                .ok_or({
                    ConeError::MissingEntry {
                        addr: *addr,
                        field: ConeField::Escrow { credited_height },
                    }
                })?;
            Ok((idx, ConeClaim::Escrow { credited_height, amount }))
        }
    }
}

/// Prove one cone entry of `st`. Missing account/entry -> typed hard error.
/// The revealed claim is read from the state and cross-pinned against the
/// canonical leaf at the resolved index before emission (a mirror drift is a
/// [`ConeError::LeafMismatch`], never a lying proof).
pub fn prove_cone(st: &StateV03, query: &ConeQuery) -> Result<ConeProof, ConeError> {
    let (idx, claim) = resolve_entry(st, query)?;
    let leaf = claim_leaf(&query.addr, &query.field, &claim)
        .ok_or(ConeError::LeafMismatch { index: idx })?;
    let leaves = state_leaves(st);
    if leaves[idx] != leaf {
        return Err(ConeError::LeafMismatch { index: idx });
    }
    let ap = account_proof(&leaves, idx).map_err(ConeError::ProofBuild)?;
    Ok(ConeProof { claim, leaf, index: ap.index, path: ap.path })
}

/// Verify one cone entry against the checkpoint: the revealed claim must be
/// shaped and qualified for the query, the leaf recomputed from it must equal
/// the proof's leaf, and the merkle path must fold to the checkpoint root
/// (D2 `verify_proof`). Any mismatch is `false` — never a panic.
pub fn verify_cone(cp: &ConeCheckpoint, query: &ConeQuery, proof: &ConeProof) -> bool {
    let leaf = match claim_leaf(&query.addr, &query.field, &proof.claim) {
        Some(l) => l,
        None => return false, // claim/field shape or qualifier mismatch
    };
    if leaf != proof.leaf {
        return false; // revealed data does not match the committed leaf
    }
    // the cone recomputes the leaf from the CLAIM, so the raw Merkle form is
    // the right check here (no preimage inputs needed)
    verify_account_proof(&cp.state_root, &proof.leaf, proof.index, &proof.path)
}

// ---------------- multi-field cone (batch) ----------------

/// Prove a batch of cone entries — e.g. one account's balance + nonce + pubkey
/// statement as three independent proofs sharing the ONE state root.
/// All-or-nothing: the first missing account/entry fails the whole batch with
/// its typed error.
pub fn prove_cone_batch(
    st: &StateV03,
    queries: &[ConeQuery],
) -> Result<Vec<ConeProof>, ConeError> {
    queries.iter().map(|q| prove_cone(st, q)).collect()
}

/// Height-aware [`prove_cone`]: the proof rides the leaf sequence
/// `state_root_v03_at(st, height)` derives from, so it verifies against the
/// checkpoint root the header committed at that height — below the draw pin
/// the A-case fifth leaf stays out, from the pin on it folds (the
/// pin-window rebuild obligation, the migration gate observer ruling
/// 2026-12-20: the pair upgrades at the SAME single pin, never one side
/// alone). The account indices are prefix-stable, so the resolved index is
/// identical in both worlds.
pub fn prove_cone_at(
    st: &StateV03,
    query: &ConeQuery,
    height: u64,
) -> Result<ConeProof, ConeError> {
    let (idx, claim) = resolve_entry(st, query)?;
    let leaf = claim_leaf(&query.addr, &query.field, &claim)
        .ok_or(ConeError::LeafMismatch { index: idx })?;
    let leaves = state_leaves_at(st, height);
    if leaves[idx] != leaf {
        return Err(ConeError::LeafMismatch { index: idx });
    }
    let ap = account_proof(&leaves, idx).map_err(ConeError::ProofBuild)?;
    Ok(ConeProof { claim, leaf, index: ap.index, path: ap.path })
}

/// Height-aware [`prove_cone_batch`].
pub fn prove_cone_batch_at(
    st: &StateV03,
    queries: &[ConeQuery],
    height: u64,
) -> Result<Vec<ConeProof>, ConeError> {
    queries.iter().map(|q| prove_cone_at(st, q, height)).collect()
}

/// Verify a batch against the checkpoint. Every member must verify against
/// its own query at the same position; a length mismatch or any bad member
/// collapses the batch to `false` — no panic.
pub fn verify_cone_batch(
    cp: &ConeCheckpoint,
    queries: &[ConeQuery],
    proofs: &[ConeProof],
) -> bool {
    queries.len() == proofs.len()
        && queries
            .iter()
            .zip(proofs.iter())
            .all(|(q, p)| verify_cone(cp, q, p))
}
