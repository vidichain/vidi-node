//! naive fold — an independently derived, deliberately naive per-account state
//! machine for the v0.3 tx semantics, cross-checked against
//! `tnet_core::state_v03::StateV03` by differential testing (see the crate docs
//! and `tests/differential.rs`).
//!
//! # State shape (deliberately different from the reference)
//!
//! One `AccountState` per address in a flat `HashMap`, holding everything the
//! projection needs for that account. The reference keeps global `BTreeMap`s
//! (balances / locked / nonces / pubkeys / unlocking). Same rules, different
//! data shape — that separation is what makes a projection-level mismatch
//! meaningful.
//!
//! # Rules and their public derivation basis
//!
//! Every rule below was derived from PUBLIC material only (doc comments and the
//! reference crate's own public unit tests); no internal function body was
//! copied.
//!
//! 1. **Single nonce, sequential per tx** — tx.nonce must equal the account's
//!    current nonce; on success it becomes tx.nonce + 1. Basis: tx.rs module
//!    header ("Nonce-based replay protection"), state_v03 module header ("tx
//!    application: single nonce"), public tests `spec3_registry_first_spend`
//!    (replay rejected) and `spec4_batch_atomicity` (a failed tx consumes no
//!    nonce).
//! 2. **Registry first-spend** — a spend from an address with no registered pk
//!    must carry `first_pk` deriving to `from`, or it is rejected; registration
//!    happens BEFORE the tx's own ops run (a self-funding first spend works);
//!    an existing registration is never overwritten. Basis: state_v03 module
//!    header ("registry first-spend (pk registered BEFORE the tx's ops run)"),
//!    public test `spec3_registry_first_spend` (no-pk rejected / mismatched pk
//!    rejected / correct pk registers and spends / later spends without pk pass).
//! 3. **send** — recipient must not be the zero address; sender's liquid balance
//!    must cover `amount`; balance moves from -> to. Basis: tx.rs `TxKind::Send`
//!    doc ("from's liquid balance -> the to address"), `tx_body_bytes`
//!    ("send missing recipient"), `spec3` (9_900 / 100 assertions).
//! 4. **lock** — balance covers `amount`; moves balance -> locked (same
//!    address). Basis: the RPC `AcctR` balance/locked split (lib.rs), `spec4`
//!    (locked 150 = 200 - 50).
//! 5. **unlock** — locked covers `amount`; locked decreases and an entry
//!    (amount, mature = h + MATURITY) is queued; a later block at height
//!    mature_h <= h credits the amount back to balance. Basis: state_v03 module
//!    header step 2 ("matured unlocking claims (MATURITY)"), the public const
//!    `stake::MATURITY` (= 10), `spec4` (mature-1 not claimable, mature
//!    claimable in-block).
//! 6. **batch** — ops run in order under ONE atomic tx: any failing op rejects
//!    the whole tx with no state change and no nonce consumption; ops reuse the
//!    tx kind codes. Basis: state_v03 module header ("batch = atomic
//!    (projection commit — a failed tx changes nothing and consumes no nonce)"),
//!    `spec4` (mid-batch failure leaves `st == before`).
//! 7. **fee wiring** — tx.fee below base_charge (= base_fee * tx_weight) is
//!    rejected; the base charge burns 100% into fee_burned_total; the tip
//!    (= fee - base_charge) is credited to the block miner's balance at the
//!    coinbase step. Basis: state_v03 module header ("fee wiring (base charge
//!    burns 100% into fee_burned_total, tip to the miner; genesis all-zero)"),
//!    public test `fee_atomicity_nonzero_base_fee` (tip = fee - charge, no burn
//!    on failure).
//! 8. **Per-tx atomicity, block-level sequencing** — all mutations of one tx
//!    commit together or not at all; txs apply in block order; the first
//!    failing tx aborts the block BEFORE the coinbase step (txs before it stay
//!    applied, the aborted tx changes nothing, tips are not paid). Basis:
//!    `Block.txs` doc ("in-block transactions (applied in order)") + rule 6's
//!    per-tx atomicity + the module header step ordering. NOTE: "abort without
//!    rollback of earlier txs" is THIS fold's naive reading of those public
//!    docs — the differential tests deliberately include failing-tx blocks to
//!    adjudicate it against the reference.
//! 9. **Coinbase & staking income** — the miner share is escrowed, NOT paid to
//!    the balance (escrow face is out of scope below); the stake share funds a
//!    pro-rata distribution over locked balances on the basis of THIS BLOCK's
//!    `coinbase_stake` (the 30% budget actually minted at h) with integer
//!    floor division; the unpaid remainder (budget − paid) carries into the
//!    pool. Basis: state_v03 module header step 6, as corrected by the staking fix
//!    (2026-11-18): the old `stake::STAKE_PER_BLOCK` constant basis credited
//!    `paid` with no source and minted supply out of nothing the moment
//!    locked > 0; the differential review surfaced it and the reference was
//!    fixed to the per-block budget (floor division keeps paid ≤ budget by
//!    construction, `spec4` now pins the per-block values).
//! 10. **Zero-amount ops never panic** — a 0-amount send/lock from an address
//!     with no balance entry succeeds (and registers on first spend); a
//!     nonzero amount without funds still fails closed. Basis: public test
//!     `zero_amount_ops_without_balance_entry_never_panic` (FC-7 regression).
//!
//! # Scope (this round)
//!
//! IN: the per-account projection — balance, locked, nonce, registered pk,
//! outstanding unlocking — driven by send / lock / unlock / batch txs through
//! `fold_block`, plus the two global faces pool and fee_burned_total.
//!
//! OUT (tracked): escrow entries + burn sweep + SPEC-2 conservation identity (the
//! miner coinbase share never touches balances, so the account projection is
//! unaffected); seal releases / sealed ranges / C3 first-seal registration;
//! double-seal confiscation and slashing; vouches; dynamic fees
//! (`FEES_ACTIVE = false`); signature verification (both sides treat txs as
//! pre-verified — that is the node layer's job); HTLC faces (kinds 7/8/9) —
//! the shipped `HTLC_ACTIVATION_HEIGHT = None` keeps every
//! htlc tx refused at the reference's apply AND admission faces, so no
//! scenario can legally carry one and the fallthrough refusal here matches
//! the inactive reference; the activation commit (Forks table) must extend
//! this fold in the SAME batch before any activated scenario exists (same
//! lifecycle as the gov kinds, also refused here by the fallthrough).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

use std::collections::{BTreeMap, HashMap};

// Independence note (design, by construction): the numeric substrate —
// `tx_weight`, `coinbase_for`, `stake::MATURITY`, `addr_bytes_of_pk` — is
// IMPORTED from the reference, not re-derived. This fold's independence is
// data-shape and rules-shape only; a weight-arithmetic, emission-schedule or
// maturity bug moves both machines together and is invisible to the
// differential. The fully independent numeric substrate lives in f1-diff,
// which re-derives and lockstep-pins these copies.
use tnet_core::state_v03::StateV03;
use tnet_core::stake::MATURITY;
use tnet_core::v03::{
    addr_bytes_of_pk, addr_str, coinbase_for, tx_weight, BatchOp, TxV03, TX_KIND_BATCH,
    TX_KIND_LOCK, TX_KIND_SEND, TX_KIND_UNLOCK,
};

/// Zero address ("no recipient" marker for lock/unlock; send must never carry it).
pub const ZERO_ADDR: [u8; 33] = [0u8; 33];

/// Everything the fold knows about one address (rule 10: absent entry == all-zero).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountState {
    /// liquid balance (atoms)
    pub balance: u64,
    /// staked (locked) balance
    pub locked: u64,
    /// on-chain nonce (next expected tx nonce)
    pub nonce: u64,
    /// queued unlock claims: (amount, mature_height) — rule 5
    pub unlocking: Vec<(u64, u64)>,
    /// registered pk (first-spend registry, rule 2); None = unregistered
    pub pubkey: Option<Vec<u8>>,
}

/// The naive fold state: per-account map + the two global faces the projection
/// can observe without modeling escrow/seals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FoldState {
    pub accounts: HashMap<[u8; 33], AccountState>,
    /// pool carry from the staking split (rule 9)
    pub pool: u64,
    /// cumulative burned base charges (rule 7)
    pub fee_burned_total: u64,
}

impl FoldState {
    /// Direct funding helper (mirror of the reference's public `balances` field
    /// seeding used by its own public tests — there is no public "fund" API).
    pub fn fund(&mut self, addr: [u8; 33], amount: u64) {
        self.accounts.entry(addr).or_default().balance = amount;
    }
}

/// One advance of the fold: height `h` mined by `miner` carrying `txs`
/// (pre-verified signatures, as `advance_block_v03` also assumes), under the
/// header's `base_fee`. Steps follow rule 8's ordering; a failing tx aborts
/// before the coinbase step with earlier txs left applied.
pub fn fold_block(
    st: &mut FoldState,
    h: u64,
    miner: [u8; 33],
    txs: &[TxV03],
    base_fee: u64,
) -> Result<(), String> {
    // step 1: matured unlocking claims (rule 5)
    claim_matured(st, h);
    // steps 2/3 of the reference (escrow burn sweep, seal releases): OUT OF SCOPE —
    // see the module scope section; with no seals in the input they touch no face
    // this fold projects.
    // step 4: txs in order, per-tx atomic (rules 6/7/8); first failure aborts.
    // The tip credits inside each tx's commit (mirrors the reference's
    // per-tx projection: a later tx's failure does not claw back tips the
    // earlier txs already committed).
    for t in txs {
        let tip = apply_tx(st, h, t, base_fee)?;
        if tip > 0 {
            st.accounts.entry(miner).or_default().balance += tip;
        }
    }
    // step 5: coinbase + staking income + tips (rule 9) — the split basis is
    // THIS BLOCK's coinbase_stake (mirror of the staking fix, 2026-11-18), not a constant.
    let (_coinbase_miner, coinbase_stake) = coinbase_for(h);
    let total_locked: u64 = st.accounts.values().map(|a| a.locked).sum();
    let mut paid: u64 = 0;
    if total_locked > 0 {
        // per-account share depends only on (locked, total_locked); collect first,
        // then apply (no borrow gymnastics, order-independent)
        let shares: Vec<([u8; 33], u64)> = st
            .accounts
            .iter()
            .map(|(addr, a)| {
                (
                    *addr,
                    ((coinbase_stake as u128) * (a.locked as u128) / (total_locked as u128))
                        as u64,
                )
            })
            .filter(|(_, share)| *share > 0)
            .collect();
        for (addr, share) in shares {
            st.accounts.entry(addr).or_default().balance += share;
            paid += share;
        }
    }
    st.pool += coinbase_stake.saturating_sub(paid);
    Ok(())
}

/// Matured unlock claims: mature_height <= h credits back to balance (rule 5).
fn claim_matured(st: &mut FoldState, h: u64) {
    for acct in st.accounts.values_mut() {
        let mut i = 0;
        while i < acct.unlocking.len() {
            if acct.unlocking[i].1 <= h {
                let (amount, _) = acct.unlocking.remove(i);
                acct.balance += amount;
            } else {
                i += 1;
            }
        }
    }
}

/// Apply one tx atomically (rules 1/2/6/7). Pure pre-checks first (read-only),
/// then all mutations on a cloned projection committed together — a failure
/// anywhere leaves `st` untouched for THIS tx. Returns the miner tip.
fn apply_tx(st: &mut FoldState, h: u64, t: &TxV03, base_fee: u64) -> Result<u64, String> {
    // pre-check: weight (also fail-closes undefined kinds and malformed bodies)
    let weight = tx_weight(t)?;
    let base_charge = base_fee.saturating_mul(weight);
    if t.fee < base_charge {
        return Err(format!("fee {} below base charge {}", t.fee, base_charge));
    }
    let tip = t.fee - base_charge;
    // pre-check: single nonce (rule 1)
    let want = st.accounts.get(&t.from).map(|a| a.nonce).unwrap_or(0);
    if t.nonce != want {
        return Err(format!("nonce mismatch: tx={} expected={}", t.nonce, want));
    }
    // pre-check: registry eligibility (rule 2)
    match &t.first_pk {
        Some(pk) => {
            if addr_bytes_of_pk(pk) != t.from {
                return Err("first-spend pk does not match the from address".into());
            }
        }
        None => {
            let registered = st
                .accounts
                .get(&t.from)
                .and_then(|a| a.pubkey.as_ref())
                .is_some();
            if !registered {
                return Err(
                    "spend from an unregistered address without inline pk (SPEC-3)".to_string(),
                );
            }
        }
    }
    // atomic application on the projection
    let mut proj = st.clone();
    // fee payable + debit (mirror of the tnet-core fee fix, 2026-12-10): the sender PAYS the
    // fee (base burn + miner tip) on top of the transfer amounts. Sufficiency
    // is fail-closed; the ops' own checks below see the post-fee balance.
    // Basis: tnet-core state_v03 apply_tx (the fee-charged-not-minted checks).
    let bal = proj.accounts.get(&t.from).map(|a| a.balance).unwrap_or(0);
    if bal < t.fee {
        return Err(format!("insufficient balance for fee: {bal} < {}", t.fee));
    }
    proj.accounts.entry(t.from).or_default().balance -= t.fee;
    // registry first-spend: BEFORE the ops (rule 2; self-funding first spend works)
    if let Some(pk) = &t.first_pk {
        let acct = proj.accounts.entry(t.from).or_default();
        if acct.pubkey.is_none() {
            acct.pubkey = Some(pk.clone());
        }
    }
    // fee burn (rule 7)
    proj.fee_burned_total += base_charge;
    match t.kind {
        TX_KIND_LOCK | TX_KIND_UNLOCK => {
            if t.to != ZERO_ADDR || !t.ops.is_empty() {
                return Err("tx kind must not carry recipient/ops".into());
            }
            apply_single(&mut proj, h, t.from, t.kind, ZERO_ADDR, t.amount)?;
        }
        TX_KIND_SEND => {
            apply_single(&mut proj, h, t.from, TX_KIND_SEND, t.to, t.amount)?;
        }
        TX_KIND_BATCH => {
            for op in &t.ops {
                match op {
                    BatchOp::Send { to, amount } => {
                        apply_single(&mut proj, h, t.from, TX_KIND_SEND, *to, *amount)?
                    }
                    BatchOp::Lock { amount } => {
                        apply_single(&mut proj, h, t.from, TX_KIND_LOCK, ZERO_ADDR, *amount)?
                    }
                    BatchOp::Unlock { amount } => {
                        apply_single(&mut proj, h, t.from, TX_KIND_UNLOCK, ZERO_ADDR, *amount)?
                    }
                }
            }
        }
        k => return Err(format!("tx kind {k} undefined (fail-closed)")),
    }
    proj.accounts.entry(t.from).or_default().nonce = t.nonce + 1;
    *st = proj;
    Ok(tip)
}

/// One balance op (rules 3/4/5/10); fail-closed on any insufficiency.
fn apply_single(
    st: &mut FoldState,
    h: u64,
    from: [u8; 33],
    kind: u8,
    to: [u8; 33],
    amount: u64,
) -> Result<(), String> {
    match kind {
        TX_KIND_LOCK => {
            let bal = st.accounts.get(&from).map(|a| a.balance).unwrap_or(0);
            if bal < amount {
                return Err(format!("insufficient balance: {bal} < {amount}"));
            }
            let acct = st.accounts.entry(from).or_default();
            acct.balance -= amount;
            acct.locked += amount;
        }
        TX_KIND_UNLOCK => {
            // mirror the reference's guard order: zero-amount dies first, so
            // a degenerate unlock can never consume a nonce nor mint a
            // phantom (0, maturity) unlocking entry
            if amount == 0 {
                return Err("unlock amount is zero".into());
            }
            let locked = st.accounts.get(&from).map(|a| a.locked).unwrap_or(0);
            if locked < amount {
                return Err(format!("insufficient locked: {locked} < {amount}"));
            }
            let acct = st.accounts.entry(from).or_default();
            acct.locked -= amount;
            acct.unlocking.push((amount, h + MATURITY));
        }
        TX_KIND_SEND => {
            if to == ZERO_ADDR {
                return Err("send missing recipient".into());
            }
            let bal = st.accounts.get(&from).map(|a| a.balance).unwrap_or(0);
            if bal < amount {
                return Err(format!("insufficient balance: {bal} < {amount}"));
            }
            st.accounts.entry(from).or_default().balance -= amount;
            st.accounts.entry(to).or_default().balance += amount;
        }
        k => return Err(format!("op kind {k} undefined")),
    }
    Ok(())
}

// ---------------- observable projection (differential face) ----------------

/// The observable per-account face compared between the two implementations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcctProj {
    pub balance: u64,
    pub locked: u64,
    pub nonce: u64,
    pub registered: bool,
    /// sum of queued unlocking amounts (catches unlock divergence before maturity)
    pub unlocking_outstanding: u64,
}

/// Full comparable projection: per-account face + the two global faces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FullProj {
    pub accounts: BTreeMap<[u8; 33], AcctProj>,
    pub pool: u64,
    pub fee_burned_total: u64,
}

/// Projection of the fold state.
pub fn full_proj_fold(st: &FoldState) -> FullProj {
    let mut accounts = BTreeMap::new();
    for (addr, a) in &st.accounts {
        accounts.insert(
            *addr,
            AcctProj {
                balance: a.balance,
                locked: a.locked,
                nonce: a.nonce,
                registered: a.pubkey.is_some(),
                unlocking_outstanding: a.unlocking.iter().map(|(amt, _)| amt).sum(),
            },
        );
    }
    FullProj {
        accounts,
        pool: st.pool,
        fee_burned_total: st.fee_burned_total,
    }
}

/// Projection of the reference `StateV03` (public fields only; addresses are the
/// union of every map key plus unlocking entry owners).
pub fn full_proj_ref(st: &StateV03) -> FullProj {
    let mut accounts: BTreeMap<[u8; 33], AcctProj> = BTreeMap::new();
    for (addr, bal) in &st.balances {
        accounts.entry(*addr).or_default().balance = *bal;
    }
    for (addr, locked) in &st.locked {
        accounts.entry(*addr).or_default().locked = *locked;
    }
    for (addr, n) in &st.nonces {
        accounts.entry(*addr).or_default().nonce = *n;
    }
    for (addr, _) in &st.pubkeys {
        accounts.entry(*addr).or_default().registered = true;
    }
    for (addr, amount, _) in &st.unlocking {
        accounts.entry(*addr).or_default().unlocking_outstanding += amount;
    }
    FullProj {
        accounts,
        pool: st.pool,
        fee_burned_total: st.fee_burned_total,
    }
}

/// Human-readable per-address diff (empty string when equal); on mismatch the
/// caller prints BOTH sides' values — that output is the F1 finding.
pub fn proj_diff(want: &FullProj, got: &FullProj) -> String {
    let mut out = String::new();
    let addrs: std::collections::BTreeSet<_> =
        want.accounts.keys().chain(got.accounts.keys()).collect();
    for addr in addrs {
        let w = want.accounts.get(addr).cloned().unwrap_or_default();
        let g = got.accounts.get(addr).cloned().unwrap_or_default();
        if w != g {
            out += &format!(
                "  {} ref=(bal={} locked={} nonce={} registered={} unlocking_out={})\n       fold=(bal={} locked={} nonce={} registered={} unlocking_out={})\n",
                addr_str(addr),
                w.balance,
                w.locked,
                w.nonce,
                w.registered,
                w.unlocking_outstanding,
                g.balance,
                g.locked,
                g.nonce,
                g.registered,
                g.unlocking_outstanding,
            );
        }
    }
    if want.pool != got.pool {
        out += &format!("  pool: ref={} fold={}\n", want.pool, got.pool);
    }
    if want.fee_burned_total != got.fee_burned_total {
        out += &format!(
            "  fee_burned_total: ref={} fold={}\n",
            want.fee_burned_total, got.fee_burned_total
        );
    }
    out
}

// ---------------- unit tests (fold-local; differential parity lives in tests/) ----------------

#[cfg(test)]
mod tests {
    use super::*;
    use tnet_core::keys;
    use tnet_core::v03::TX_KIND_SEND;

    fn kp(tag: u8) -> (Vec<u8>, Vec<u8>, [u8; 33]) {
        let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
        let addr = addr_bytes_of_pk(&pk);
        (sk, pk, addr)
    }

    /// Rule 5 boundary: unlock queued at h=2 matures at 12; claimable at h=12,
    /// not at h=11; locked stays until claim, then unlocking empties.
    #[test]
    fn unlock_maturity_boundary() {
        let (_sk, pk, alice) = kp(0xa1);
        let miner = kp(0xb1).2;
        let mut st = FoldState::default();
        st.fund(alice, 1_000);
        // first spend (lock) with inline pk at h=2; alice becomes the sole staker
        let lock_tx = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_LOCK,
            from: alice,
            nonce: 0,
            fee: 0,
            to: ZERO_ADDR,
            amount: 400,
            ops: vec![],
            gov: None,
            first_pk: Some(pk),
            sig: vec![1u8; keys::SIG_LEN],
        };
        fold_block(&mut st, 2, miner, &[lock_tx], 0).unwrap();
        assert_eq!(st.accounts.get(&alice).unwrap().locked, 400);
        let unlock_tx = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_UNLOCK,
            from: alice,
            nonce: 1,
            fee: 0,
            to: ZERO_ADDR,
            amount: 150,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: vec![1u8; keys::SIG_LEN],
        };
        fold_block(&mut st, 2, miner, &[unlock_tx], 0).unwrap();
        assert_eq!(st.accounts.get(&alice).unwrap().locked, 250);
        assert_eq!(
            st.accounts.get(&alice).unwrap().unlocking,
            vec![(150, 2 + MATURITY)]
        );
        // h = mature - 1: nothing claims
        fold_block(&mut st, 2 + MATURITY - 1, miner, &[], 0).unwrap();
        assert_eq!(st.accounts.get(&alice).unwrap().unlocking.len(), 1);
        let bal_before_claim = st.accounts.get(&alice).unwrap().balance;
        // h = mature: claim (+150 back to balance) AND staking income for this
        // block (alice is still the sole staker over locked 250 -> this
        // block's whole stake budget)
        fold_block(&mut st, 2 + MATURITY, miner, &[], 0).unwrap();
        assert!(st.accounts.get(&alice).unwrap().unlocking.is_empty());
        assert_eq!(
            st.accounts.get(&alice).unwrap().balance,
            bal_before_claim + 150 + coinbase_for(2 + MATURITY).1
        );
    }

    /// Rule 10 (FC-7): zero-amount ops from an address with NO entry succeed;
    /// registration happens; nonzero without funds still rejects.
    #[test]
    fn zero_amount_ops_no_entry() {
        let (_sk, pk, dave) = kp(0xd1);
        let miner = kp(0xd2).2;
        let mut st = FoldState::default();
        let tx = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from: dave,
            nonce: 0,
            fee: 0,
            to: miner,
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: vec![1u8; keys::SIG_LEN],
        };
        fold_block(&mut st, 1, miner, &[tx], 0).unwrap();
        let a = st.accounts.get(&dave).unwrap();
        assert_eq!(a.balance, 0);
        assert_eq!(a.nonce, 1);
        assert_eq!(a.pubkey, Some(pk));
        // nonzero from a no-balance address fails closed
        let (_sk2, pk2, eve) = kp(0xd3);
        let tx = TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from: eve,
            nonce: 0,
            fee: 0,
            to: miner,
            amount: 1,
            ops: vec![],
            gov: None,
            first_pk: Some(pk2),
            sig: vec![1u8; keys::SIG_LEN],
        };
        assert!(fold_block(&mut st, 2, miner, &[tx], 0)
            .unwrap_err()
            .contains("insufficient balance"));
    }

    /// Rule 9 floor arithmetic (mirror of the staking fix, 2026-11-18): stakers 150 and 33
    /// split THIS block's coinbase_stake pro-rata with floor division; paid +
    /// pool carry must conserve the block's 30% budget exactly.
    #[test]
    fn staking_pro_rata_floor() {
        let mut st = FoldState::default();
        let (_, _, alice) = kp(0xe1);
        let (_, _, bob) = kp(0xe2);
        let miner = kp(0xe3).2;
        st.fund(alice, 1_000);
        st.fund(bob, 1_000);
        let a0 = st.accounts.get(&alice).unwrap().balance;
        let b0 = st.accounts.get(&bob).unwrap().balance;
        // fund both, then register via first-spend inline-pk locks in one block;
        // the block-tail staking step already pays shares for this lock set
        let mk_lock = |who: [u8; 33], tag: u8, amount: u64, nonce: u64| TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_LOCK,
            from: who,
            nonce,
            fee: 0,
            to: ZERO_ADDR,
            amount,
            ops: vec![],
            gov: None,
            first_pk: {
                let (_, pk, _) = kp(tag);
                Some(pk)
            },
            sig: vec![1u8; keys::SIG_LEN],
        };
        fold_block(
            &mut st,
            1,
            miner,
            &[mk_lock(alice, 0xe1, 150, 0), mk_lock(bob, 0xe2, 33, 0)],
            0,
        )
        .unwrap();
        assert_eq!(st.accounts.get(&alice).unwrap().locked, 150);
        assert_eq!(st.accounts.get(&bob).unwrap().locked, 33);
        // h=1 block-tail paid floor shares over THIS block's budget (mirror of the staking fix);
        // the lock ops themselves debited balance->locked, so add those back to
        // isolate the staking income.
        let base1 = coinbase_for(1).1;
        let a_paid1 = st.accounts.get(&alice).unwrap().balance - (a0 - 150);
        let b_paid1 = st.accounts.get(&bob).unwrap().balance - (b0 - 33);
        assert_eq!(a_paid1, ((base1 as u128) * 150 / 183) as u64);
        assert_eq!(b_paid1, ((base1 as u128) * 33 / 183) as u64);
        assert!(
            a_paid1 + b_paid1 <= base1,
            "paid {} over budget {}",
            a_paid1 + b_paid1,
            base1
        );
        assert_eq!(
            a_paid1 + b_paid1 + st.pool,
            base1,
            "h=1 stake budget must be exactly conserved"
        );
        let a_before = st.accounts.get(&alice).unwrap().balance;
        let b_before = st.accounts.get(&bob).unwrap().balance;
        let pool_before = st.pool;
        // advance an empty block: floor shares over h=2's own budget
        fold_block(&mut st, 2, miner, &[], 0).unwrap();
        let base2 = coinbase_for(2).1;
        let a_paid2 = st.accounts.get(&alice).unwrap().balance - a_before;
        let b_paid2 = st.accounts.get(&bob).unwrap().balance - b_before;
        assert_eq!(a_paid2, ((base2 as u128) * 150 / 183) as u64);
        assert_eq!(b_paid2, ((base2 as u128) * 33 / 183) as u64);
        assert_eq!(
            a_paid2 + b_paid2 + (st.pool - pool_before),
            base2,
            "h=2 stake budget must be exactly conserved"
        );
    }

    /// Rule 7 fee wiring: fee below base charge rejects with no burn; fee ==
    /// charge passes with tip 0 and full burn.
    #[test]
    fn fee_below_charge_rejects() {
        let (_sk, pk, alice) = kp(0xf1);
        let miner = kp(0xf2).2;
        let mk = |fee: u64, nonce: u64| TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from: alice,
            nonce,
            fee,
            to: miner,
            amount: 1,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: vec![1u8; keys::SIG_LEN],
        };
        // fee payable (mirror of the tnet-core fee fix, 2026-12-10): a fee the balance cannot
        // cover rejects and leaves the state untouched — the sender pays the
        // fee on top of the transfer, the ops see the post-fee balance
        let mut poor = FoldState::default();
        poor.fund(alice, 1_000);
        let before_poor = poor.clone();
        assert!(fold_block(&mut poor, 1, miner, &[mk(50_000, 0)], 7).is_err());
        assert_eq!(poor, before_poor);
        let mut st = FoldState::default();
        st.fund(alice, 1_000_000);
        let probe = mk(0, 0);
        // weight is body-length derived: a bigger fee widens the fee varint, so
        // expected charges are computed on the FINAL tx, never on a probe
        assert!(tx_weight(&probe).unwrap() < tx_weight(&mk(50_000, 0)).unwrap());
        // fee far below any plausible charge -> whole block aborts, nothing changes
        let before = st.clone();
        assert!(fold_block(&mut st, 1, miner, &[mk(10, 0)], 7).is_err());
        assert_eq!(st, before);
        // fee far above the charge -> passes; burn and tip computed on the actual tx
        let tx = mk(50_000, 0);
        let charge = 7 * tx_weight(&tx).unwrap();
        fold_block(&mut st, 1, miner, &[tx], 7).unwrap();
        assert_eq!(st.fee_burned_total, charge);
        // the recipient IS the miner here: balance = transferred amount + tip
        assert_eq!(
            st.accounts.get(&miner).unwrap().balance,
            1 + (50_000 - charge)
        );
        // the sender paid fee + amount on top of each other (the tnet-core fee fix face)
        assert_eq!(st.accounts.get(&alice).unwrap().balance, 1_000_000 - 50_000 - 1);
    }
}
