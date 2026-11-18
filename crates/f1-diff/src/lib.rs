// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! F1 differential harness: scenario-level ledger semantics reconciled
//! account-by-account against tnet-core.
//!
//! The crate carries an INDEPENDENT second implementation of the v0.3 ledger
//! semantics ([`ShadowLedger`]) plus an independent re-derivation of the
//! emission schedule ([`reward_at`], [`coinbase_split`]). Scenarios drive real
//! `StateV03::advance_block_v03` transitions and then reconcile every
//! balance-bearing field, counter and record against the shadow model with
//! exact integer equality (no tolerances) and fail-loud per-account
//! divergence reports. [`DiffHarness`] additionally checks the global supply
//! conservation identity before and after every transition.
//!
//! Emission / split constants below are independent copies: if tnet-core's
//! schedule ever changes, reconciliation fails loudly instead of silently
//! agreeing with a moved baseline.
//!
//! Fee surface: every scenario runs on the genesis fee surface
//! (`base_fee == 0`, `tx.fee == 0`). The harness refuses anything else. Two
//! state-layer behaviors exist outside that surface and are deliberately NOT
//! modeled or driven here (documented findings, unreachable while fees are
//! fail-closed to zero at the block level):
//!
//! 1. `apply_tx` burns the base charge and credits the tip without debiting
//!    the sender's balance — a nonzero fee would mint supply at the state
//!    layer. Unreachable while `FEES_ACTIVE == false` (assemble_block and the
//!    node acceptance path both reject nonzero fees).
//! 2. `apply_single`'s UNLOCK arm panics on `amount == 0` from an address with
//!    no `locked` entry: the sufficiency guard reads `unwrap_or(0)` so
//!    `0 < 0` is false, then `locked.get_mut(..).unwrap()` is None. The wire
//!    codec accepts `amount = 0` and signatures cover it, so a signed
//!    zero-amount unlock reaches this path. Scenarios never trigger it; the
//!    shadow model uses entry-arithmetic that cannot panic.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use tnet_core::state_v03::{zero_addr, StateV03};
use tnet_core::v03::{
    addr_bytes_of_pk, addr_str, BatchOp, SealRelease, SealedRange, TxV03, TX_KIND_BATCH,
    TX_KIND_LOCK, TX_KIND_SEND, TX_KIND_UNLOCK,
};

// ---------------- model-side schedule (independent copies) ----------------

/// Unlock maturity (independent copy of the stake parameter).
pub const MATURITY: u64 = 10;
/// Escrow burn window W (independent copy; burn when age > W).
pub const ESCROW_WINDOW: u64 = 64;

const REWARD_R0: u64 = 500_000_000_000;
const REWARD_TAIL: u64 = 50_000_000_000;
const REWARD_RAMP: u64 = 43_200;
const REWARD_DECAY: u64 = 6_832_800;

/// Independent re-derivation of the emission schedule (option D): linear ramp
/// 0 -> R0 over RAMP, linear decay R0 -> R_TAIL over DECAY-RAMP, R_TAIL after.
/// Floor direction everywhere, integers only.
pub fn reward_at(h: u64) -> u64 {
    if h < REWARD_RAMP {
        REWARD_R0 * h / REWARD_RAMP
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

/// Independent re-derivation of the 70/30 split with the D3 remainder clause:
/// leftover r goes to the miner on even heights, to staking on odd heights.
pub fn coinbase_split(total: u64, height: u64) -> (u64, u64) {
    let miner = total * 7 / 10;
    let stake = total * 3 / 10;
    let r = total - miner - stake;
    if r == 0 {
        (miner, stake)
    } else if height % 2 == 0 {
        (miner + r, stake)
    } else {
        (miner, stake + r)
    }
}

/// (miner_share, stake_share) at a height, model side.
pub fn coinbase_for(height: u64) -> (u64, u64) {
    coinbase_split(reward_at(height), height)
}

// ---------------- shadow ledger (independent expectation model) ----------------

/// Error from a shadow advance. `tx_index` is set when a block's tx batch
/// aborted at that tx (0-based), mirroring the real per-tx commit + abort
/// semantics.
#[derive(Debug)]
pub struct ShadowError {
    pub tx_index: Option<usize>,
    pub reason: String,
}

/// The independent expectation model. Field shapes mirror the real state
/// (escrow keyed by credited height instead of a Vec — same content, since the
/// real code pushes one entry per (miner, height) exactly once).
#[derive(Clone, Debug, Default)]
pub struct ShadowLedger {
    pub balances: BTreeMap<[u8; 33], u64>,
    pub locked: BTreeMap<[u8; 33], u64>,
    /// (addr, amount, mature_height) in insertion (push) order
    pub unlocking: Vec<([u8; 33], u64, u64)>,
    pub pool: u64,
    pub burned: u64,
    pub nonces: BTreeMap<[u8; 33], u64>,
    /// miner addr -> credited_height -> amount
    pub escrow: BTreeMap<[u8; 33], BTreeMap<u64, u64>>,
    pub escrow_claimed: u64,
    pub escrow_burned: u64,
    pub coinbase_miner_total: u64,
    pub coinbase_stake_total: u64,
    pub pubkeys: BTreeMap<[u8; 33], Vec<u8>>,
    pub sealed_ranges: BTreeMap<[u8; 33], Vec<SealedRange>>,
    pub slashed: BTreeMap<[u8; 33], (u64, u64)>,
    pub slashed_double_seal: BTreeMap<[u8; 33], (u64, u64)>,
    pub fee_pool: u64,
    pub fee_burned_total: u64,
}

impl ShadowLedger {
    /// Sum of all balance-bearing buckets (atoms that still exist somewhere).
    pub fn supply_total(&self) -> u128 {
        let outstanding: u128 = self
            .escrow
            .values()
            .flat_map(|v| v.values())
            .map(|&a| a as u128)
            .sum();
        let unlocking: u128 = self.unlocking.iter().map(|(_, a, _)| *a as u128).sum();
        let balances: u128 = self.balances.values().map(|&v| v as u128).sum();
        let locked: u128 = self.locked.values().map(|&v| v as u128).sum();
        balances + locked + unlocking + self.pool as u128 + outstanding
    }

    /// Double-seal confiscation: burns balances + locked, records (total,
    /// height) under its own reason key. Nothing confiscated -> no record and
    /// no burn (early return), which is what makes same-height re-calls no-ops
    /// until new value arrives.
    pub fn slash_double_seal(&mut self, addr: &[u8; 33], height: u64) -> u64 {
        let bal = self.balances.get(addr).copied().unwrap_or(0);
        let lk = self.locked.get(addr).copied().unwrap_or(0);
        let total = bal + lk;
        if total == 0 {
            return 0;
        }
        self.balances.insert(*addr, 0);
        self.locked.insert(*addr, 0);
        self.burned += total;
        self.slashed_double_seal.insert(*addr, (total, height));
        total
    }

    /// One block advance, shadow side. Order (discovered from the real state
    /// machine, each step pinned by scenarios):
    /// 0. in-block double-seal evidence (pairwise vs already-accepted
    ///    releases; conflicting release dropped, slash fires, survivor stays);
    /// 1. matured unlocking claims (mature_height <= h, insertion order);
    /// 2. escrow burn sweep (age strictly greater than the window);
    /// 3. seal releases (escrow entries inside [first, last] -> balance;
    ///    sealed range recorded; first-seal pk registration with derivation
    ///    guard);
    /// 4. txs in body order, each atomic; the first failing tx aborts the
    ///    whole advance with every earlier tx already committed;
    /// 5. coinbase: miner share -> escrow entry (h, share); stake share split
    ///    pro-rata by floor over the POST-TX locked map (a lock in this block
    ///    earns this block's income), remainder -> pool; tips (zero on the
    ///    genesis fee surface) would be credited directly to the miner.
    pub fn advance_block(
        &mut self,
        h: u64,
        miner: [u8; 33],
        txs: &[TxV03],
        releases: &[SealRelease],
    ) -> Result<(), ShadowError> {
        // 0) in-block double-seal evidence
        let mut accepted: Vec<SealRelease> = Vec::with_capacity(releases.len());
        for r in releases {
            let conflict = accepted.iter().any(|p| {
                p.miner_addr == r.miner_addr
                    && p.block_root != r.block_root
                    && p.first <= r.last
                    && r.first <= p.last
            });
            if conflict {
                self.slash_double_seal(&r.miner_addr, h);
            } else {
                accepted.push(r.clone());
            }
        }
        // 1) matured unlocking claims
        let mut i = 0;
        while i < self.unlocking.len() {
            if self.unlocking[i].2 <= h {
                let (addr, amt, _) = self.unlocking[i];
                *self.balances.entry(addr).or_insert(0) += amt;
                self.unlocking.remove(i);
            } else {
                i += 1;
            }
        }
        // 2) escrow burn sweep (lazy; age strictly > W)
        let mut burned_now: u64 = 0;
        for entries in self.escrow.values_mut() {
            let mut kept = BTreeMap::new();
            for (eh, amt) in entries.iter() {
                if h.saturating_sub(*eh) > ESCROW_WINDOW {
                    burned_now += *amt;
                } else {
                    kept.insert(*eh, *amt);
                }
            }
            *entries = kept;
        }
        self.escrow.retain(|_, v| !v.is_empty());
        self.escrow_burned += burned_now;
        // 3) releases + sealed-range recording + first-seal registration
        for r in &accepted {
            let mut released: u64 = 0;
            if let Some(entries) = self.escrow.get_mut(&r.miner_addr) {
                let mut kept = BTreeMap::new();
                for (eh, amt) in entries.iter() {
                    if *eh >= r.first && *eh <= r.last {
                        released += *amt;
                    } else {
                        kept.insert(*eh, *amt);
                    }
                }
                *entries = kept;
                if entries.is_empty() {
                    self.escrow.remove(&r.miner_addr);
                }
            }
            *self.balances.entry(r.miner_addr).or_insert(0) += released;
            self.escrow_claimed += released;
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
            if let Some(pk) = &r.registered_pk {
                if !self.pubkeys.contains_key(&r.miner_addr)
                    && addr_bytes_of_pk(pk) == r.miner_addr
                {
                    self.pubkeys.insert(r.miner_addr, pk.clone());
                }
            }
        }
        // 4) txs: sequential, each atomic, first failure aborts the advance
        for (idx, t) in txs.iter().enumerate() {
            if let Err(reason) = self.apply_tx(h, t) {
                return Err(ShadowError {
                    tx_index: Some(idx),
                    reason,
                });
            }
        }
        // 5) coinbase + P0 stake split (basis = post-tx locked) + tips
        let (m, s) = coinbase_for(h);
        if m > 0 {
            self.escrow.entry(miner).or_default().insert(h, m);
        }
        self.coinbase_miner_total += m;
        self.coinbase_stake_total += s;
        let total_locked: u64 = self.locked.values().sum();
        let mut paid: u64 = 0;
        if total_locked > 0 {
            let mut distributed: BTreeMap<[u8; 33], u64> = BTreeMap::new();
            for (addr, amt) in &self.locked {
                let share = ((s as u128) * (*amt as u128) / (total_locked as u128)) as u64;
                if share > 0 {
                    *distributed.entry(*addr).or_insert(0) += share;
                    paid += share;
                }
            }
            for (addr, share) in distributed {
                *self.balances.entry(addr).or_insert(0) += share;
            }
        }
        let carry = s.saturating_sub(paid);
        self.pool += carry;
        Ok(())
    }

    /// One tx, shadow side. Atomic: pre-checks are read-only, then everything
    /// (registration, ops, nonce) happens on a projection committed as a
    /// whole; a rejected tx changes nothing and consumes no nonce.
    fn apply_tx(&mut self, h: u64, t: &TxV03) -> Result<(), String> {
        if t.fee != 0 {
            return Err("nonzero fee is outside the genesis fee surface".into());
        }
        // pre-check order mirrors the real machine: fee, nonce, registry
        let want = self.nonces.get(&t.from).copied().unwrap_or(0);
        if t.nonce != want {
            return Err(format!("nonce mismatch: tx={} expected={}", t.nonce, want));
        }
        match &t.first_pk {
            Some(pk) => {
                if addr_bytes_of_pk(pk) != t.from {
                    return Err("first-spend pk does not match the from address".into());
                }
            }
            None => {
                if !self.pubkeys.contains_key(&t.from) {
                    return Err(
                        "spend from an unregistered address without inline pk".into()
                    );
                }
            }
        }
        let mut proj = self.clone();
        if let Some(pk) = &t.first_pk {
            proj.pubkeys.entry(t.from).or_insert_with(|| pk.clone());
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
            k => return Err(format!("tx kind {k} undefined (fail-closed)")),
        }
        proj.nonces.insert(t.from, t.nonce + 1);
        *self = proj;
        Ok(())
    }

    /// One balance op, shadow side. The UNLOCK arm uses entry arithmetic so
    /// the model can never panic; the real machine's zero-amount/no-entry
    /// panic path is excluded from scenario scope (crate docs).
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
                *self.balances.entry(from).or_insert(0) -= amount;
                *self.locked.entry(from).or_insert(0) += amount;
            }
            TX_KIND_UNLOCK => {
                let lk = self.locked.get(&from).copied().unwrap_or(0);
                if lk < amount {
                    return Err(format!("insufficient locked: {lk} < {amount}"));
                }
                *self.locked.entry(from).or_insert(0) -= amount;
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
                *self.balances.entry(to).or_insert(0) += amount;
            }
            k => return Err(format!("op kind {k} undefined")),
        }
        Ok(())
    }
}

// ---------------- reconciliation ----------------

fn diff_map_u64(
    out: &mut Vec<String>,
    name: &str,
    actual: &BTreeMap<[u8; 33], u64>,
    shadow: &BTreeMap<[u8; 33], u64>,
) {
    let mut keys: std::collections::BTreeSet<[u8; 33]> = actual.keys().copied().collect();
    keys.extend(shadow.keys().copied());
    for k in keys {
        let a = actual.get(&k).copied().unwrap_or(0);
        let s = shadow.get(&k).copied().unwrap_or(0);
        if a != s {
            out.push(format!(
                "{name}[{}]: actual={a} shadow={s}",
                addr_str(&k)
            ));
        }
    }
}

fn diff_map_pk(
    out: &mut Vec<String>,
    name: &str,
    actual: &BTreeMap<[u8; 33], Vec<u8>>,
    shadow: &BTreeMap<[u8; 33], Vec<u8>>,
) {
    let mut keys: std::collections::BTreeSet<[u8; 33]> = actual.keys().copied().collect();
    keys.extend(shadow.keys().copied());
    for k in keys {
        let a = actual.get(&k);
        let s = shadow.get(&k);
        if a != s {
            out.push(format!(
                "{name}[{}]: actual={} shadow={}",
                addr_str(&k),
                a.map(|v| v.len().to_string()).unwrap_or_else(|| "absent".into()),
                s.map(|v| v.len().to_string()).unwrap_or_else(|| "absent".into()),
            ));
        }
    }
}

fn diff_map_pair(
    out: &mut Vec<String>,
    name: &str,
    actual: &BTreeMap<[u8; 33], (u64, u64)>,
    shadow: &BTreeMap<[u8; 33], (u64, u64)>,
) {
    let mut keys: std::collections::BTreeSet<[u8; 33]> = actual.keys().copied().collect();
    keys.extend(shadow.keys().copied());
    for k in keys {
        let a = actual.get(&k).copied();
        let s = shadow.get(&k).copied();
        if a != s {
            out.push(format!(
                "{name}[{}]: actual={a:?} shadow={s:?}",
                addr_str(&k)
            ));
        }
    }
}

fn diff_scalar(out: &mut Vec<String>, name: &str, actual: u64, shadow: u64) {
    if actual != shadow {
        out.push(format!("{name}: actual={actual} shadow={shadow}"));
    }
}

/// Reconcile every balance-bearing field, counter and record, account by
/// account. Panics with the full divergence list (fail loud, complete
/// picture) — never on agreement.
pub fn reconcile(actual: &StateV03, shadow: &ShadowLedger, label: &str) {
    let mut d: Vec<String> = Vec::new();
    diff_map_u64(&mut d, "balances", &actual.balances, &shadow.balances);
    diff_map_u64(&mut d, "locked", &actual.locked, &shadow.locked);
    diff_map_u64(&mut d, "nonces", &actual.nonces, &shadow.nonces);
    diff_map_pk(&mut d, "pubkeys", &actual.pubkeys, &shadow.pubkeys);
    // unlocking compared as sorted multisets (the tree sorts by the raw tuple)
    let mut a_unl = actual.unlocking.clone();
    let mut s_unl = shadow.unlocking.clone();
    a_unl.sort();
    s_unl.sort();
    if a_unl != s_unl {
        d.push(format!("unlocking: actual={a_unl:?} shadow={s_unl:?}"));
    }
    // escrow: real state holds Vec<(height, amount)> per addr; compare as maps
    let mut a_esc: BTreeMap<[u8; 33], BTreeMap<u64, u64>> = BTreeMap::new();
    for (addr, entries) in &actual.escrow {
        let m = a_esc.entry(*addr).or_default();
        for (eh, amt) in entries {
            m.insert(*eh, *amt);
        }
    }
    let mut esc_keys: std::collections::BTreeSet<[u8; 33]> = a_esc.keys().copied().collect();
    esc_keys.extend(shadow.escrow.keys().copied());
    for addr in esc_keys {
        let a = a_esc.get(&addr);
        let s = shadow.escrow.get(&addr);
        if a != s {
            d.push(format!(
                "escrow[{}]: actual={:?} shadow={:?}",
                addr_str(&addr), a, s
            ));
        }
    }
    for (addr, ranges) in &actual.sealed_ranges {
        let s = shadow.sealed_ranges.get(addr);
        if s != Some(ranges) {
            d.push(format!(
                "sealed_ranges[{}]: actual={:?} shadow={:?}",
                addr_str(addr), ranges, s
            ));
        }
    }
    for addr in shadow.sealed_ranges.keys() {
        if !actual.sealed_ranges.contains_key(addr) {
            d.push(format!(
                "sealed_ranges[{}]: actual=absent shadow=present",
                addr_str(addr)
            ));
        }
    }
    diff_map_pair(&mut d, "slashed", &actual.slashed, &shadow.slashed);
    diff_map_pair(
        &mut d,
        "slashed_double_seal",
        &actual.slashed_double_seal,
        &shadow.slashed_double_seal,
    );
    diff_scalar(&mut d, "pool", actual.pool, shadow.pool);
    diff_scalar(&mut d, "burned", actual.burned, shadow.burned);
    diff_scalar(
        &mut d,
        "escrow_claimed",
        actual.escrow_claimed,
        shadow.escrow_claimed,
    );
    diff_scalar(
        &mut d,
        "escrow_burned",
        actual.escrow_burned,
        shadow.escrow_burned,
    );
    diff_scalar(
        &mut d,
        "coinbase_miner_total",
        actual.coinbase_miner_total,
        shadow.coinbase_miner_total,
    );
    diff_scalar(
        &mut d,
        "coinbase_stake_total",
        actual.coinbase_stake_total,
        shadow.coinbase_stake_total,
    );
    diff_scalar(
        &mut d,
        "fee_burned_total",
        actual.fee_burned_total,
        shadow.fee_burned_total,
    );
    diff_scalar(&mut d, "fee_pool", actual.fee_pool, shadow.fee_pool);
    if !d.is_empty() {
        panic!(
            "F1 DIFF [{label}] — {} divergence(s):\n  {}",
            d.len(),
            d.join("\n  ")
        );
    }
}

/// Global conservation, independent arithmetic (i128 so any minting bug goes
/// negative loudly instead of wrapping):
///   sum(all balance-bearing buckets) == coinbase minted + scenario-injected
///   atoms − slash burns − escrow burns − fee burns;
///   escrow subsystem: claimed + outstanding + burned == miner total;
///   fee_pool stays the constant-zero placeholder.
/// Also cross-checks the shadow model's own supply total against the real
/// state's.
pub fn check_conservation(actual: &StateV03, shadow: &ShadowLedger, injected: u128, label: &str) {
    let outstanding: i128 = actual
        .escrow
        .values()
        .flat_map(|v| v.iter())
        .map(|(_, a)| *a as i128)
        .sum();
    let balances: i128 = actual.balances.values().map(|&v| v as i128).sum();
    let locked: i128 = actual.locked.values().map(|&v| v as i128).sum();
    let unlocking: i128 = actual.unlocking.iter().map(|(_, a, _)| *a as i128).sum();
    let lhs = balances + locked + unlocking + actual.pool as i128 + outstanding;
    let sinks = actual.burned as i128
        + actual.escrow_burned as i128
        + actual.fee_burned_total as i128;
    let rhs = actual.coinbase_miner_total as i128
        + actual.coinbase_stake_total as i128
        + injected as i128
        - sinks;
    assert_eq!(
        lhs, rhs,
        "F1 CONSERVATION [{label}]: holdings {lhs} != minted+injected-sinks {rhs} \
         (balances {balances} locked {locked} unlocking {unlocking} pool {} \
         outstanding {outstanding} | miner_total {} stake_total {} injected {injected} \
         burned {} escrow_burned {} fee_burned {})",
        actual.pool,
        actual.coinbase_miner_total,
        actual.coinbase_stake_total,
        actual.burned,
        actual.escrow_burned,
        actual.fee_burned_total,
    );
    assert_eq!(
        actual.escrow_claimed as i128 + outstanding + actual.escrow_burned as i128,
        actual.coinbase_miner_total as i128,
        "F1 ESCROW IDENTITY [{label}]: claimed {} + outstanding {outstanding} + burned {} \
         != miner total {}",
        actual.escrow_claimed,
        actual.escrow_burned,
        actual.coinbase_miner_total,
    );
    assert_eq!(
        actual.fee_pool, 0,
        "F1 FEE POOL [{label}]: fee_pool must stay the constant-zero placeholder"
    );
    let shadow_total = shadow.supply_total();
    assert_eq!(
        lhs as u128, shadow_total,
        "F1 CROSS-IMPL SUPPLY [{label}]: actual {lhs} != shadow {shadow_total}"
    );
}

// ---------------- scenario harness ----------------

/// Drives the real state machine and the shadow model through the same
/// transitions, reconciling and conservation-checking around every step.
pub struct DiffHarness {
    pub actual: StateV03,
    pub shadow: ShadowLedger,
    /// atoms seeded directly into state by the scenario (they exist outside
    /// the coinbase mint and must enter the conservation identity)
    pub injected: u128,
}

impl DiffHarness {
    pub fn new() -> Self {
        Self {
            actual: StateV03::default(),
            shadow: ShadowLedger::default(),
            injected: 0,
        }
    }

    pub fn inject_balance(&mut self, addr: [u8; 33], amt: u64) {
        self.actual.balances.insert(addr, amt);
        self.shadow.balances.insert(addr, amt);
        self.injected += amt as u128;
    }

    pub fn inject_locked(&mut self, addr: [u8; 33], amt: u64) {
        self.actual.locked.insert(addr, amt);
        self.shadow.locked.insert(addr, amt);
        self.injected += amt as u128;
    }

    /// Seed the registry directly (pre-registered address).
    pub fn register_pk(&mut self, addr: [u8; 33], pk: &[u8]) {
        self.actual.pubkeys.insert(addr, pk.to_vec());
        self.shadow.pubkeys.insert(addr, pk.to_vec());
    }

    pub fn reconcile(&self, label: &str) {
        reconcile(&self.actual, &self.shadow, label);
    }

    pub fn check_conservation(&self, label: &str) {
        check_conservation(&self.actual, &self.shadow, self.injected, label);
    }

    /// One block advance on both implementations with the full gate around
    /// it: reconcile + conservation BEFORE (agreed baseline), verdict match,
    /// reconcile + conservation AFTER. Returns the real machine's verdict so
    /// scenarios can assert abort behavior; the post-gates pin whatever the
    /// real semantics committed.
    pub fn advance(
        &mut self,
        h: u64,
        miner: [u8; 33],
        txs: &[TxV03],
        releases: &[SealRelease],
        label: &str,
    ) -> Result<(), String> {
        for t in txs {
            assert_eq!(
                t.fee, 0,
                "[{label}] h={h}: scenarios run on the genesis fee surface (tx fee must be 0)"
            );
        }
        self.reconcile(&format!("{label} h={h} pre"));
        self.check_conservation(&format!("{label} h={h} pre"));
        let a = self.actual.advance_block_v03(h, miner, txs, 0, releases);
        let s = self.shadow.advance_block(h, miner, txs, releases);
        match (&a, &s) {
            (Ok(()), Ok(())) => {}
            (Err(_), Err(_)) => {
                // same verdict class; where exactly each implementation
                // stopped is pinned by the post reconcile (committed prefixes
                // must agree atom-by-atom)
            }
            _ => panic!(
                "[{label}] h={h}: verdict mismatch actual={a:?} shadow={s:?}"
            ),
        }
        self.reconcile(&format!("{label} h={h} post"));
        self.check_conservation(&format!("{label} h={h} post"));
        a
    }

    /// Caller-level double-seal offender path (the replay/acceptance
    /// ordering: verdict first, offender slashed BEFORE the advance, the
    /// evidence seal rejected singly, the block itself survives).
    pub fn slash_offender(&mut self, addr: &[u8; 33], h: u64, label: &str) -> u64 {
        self.reconcile(&format!("{label} h={h} pre"));
        self.check_conservation(&format!("{label} h={h} pre"));
        let a = self.actual.slash_double_seal(addr, h);
        let s = self.shadow.slash_double_seal(addr, h);
        assert_eq!(
            a, s,
            "[{label}] h={h}: offender slash totals diverge actual={a} shadow={s}"
        );
        self.reconcile(&format!("{label} h={h} post"));
        self.check_conservation(&format!("{label} h={h} post"));
        a
    }
}

impl Default for DiffHarness {
    fn default() -> Self {
        Self::new()
    }
}
