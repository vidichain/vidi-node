//! stake — staking state machine (v0.1). Replayed block by block from genesis; deterministic.
//!
//! Per-block processing order (fixed):
//!   1. matured claims (expired unlocks move to balance automatically)
//!   2. coinbase_miner credited to balance
//!   3. staking split: 150e9 distributed pro rata to stakers over the end-of-previous-block
//!      locked snapshot (a lock in the same block earns nothing that block;
//!      the remainder goes to the pool; with no stakers the whole amount carries over
//!      in the pool — red line 1: never to developers)
//!   4. txs applied in order (lock: balance -> locked; unlock: locked -> unlocking,
//!      mature = height + 10; nonce must equal the address's used nonce)
//!
//! burned = equivocation confiscation (slashing), a separate conservation column.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const MATURITY: u64 = 10;
pub const STAKE_PER_BLOCK: u64 = 150_000_000_000;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct StakeState {
    pub balances: BTreeMap<String, u64>,
    pub locked: BTreeMap<String, u64>,
    /// addr -> (amount, mature_height)
    pub unlocking: Vec<(String, u64, u64)>,
    pub pool: u64,
    pub burned: u64,
    pub nonces: BTreeMap<String, u64>,
    /// equivocation slash records (miner_addr, height) -> total burned (idempotency key)
    pub slashed: BTreeMap<String, (u64, u64)>,
    // ---- v0.3 genesis (Step 1): miner coinbase escrow. All fields are
    // #[serde(default)] so the live v0.2 ledger replays unchanged. ----
    /// miner addr -> outstanding escrow entries (credited_height, amount)
    #[serde(default)]
    pub escrow: BTreeMap<String, Vec<(u64, u64)>>,
    /// cumulative escrow released to balances ("claimed")
    #[serde(default)]
    pub escrow_claimed: u64,
    /// cumulative escrow expired unclaimed and burned (distinct from slashing `burned`)
    #[serde(default)]
    pub escrow_burned: u64,
    /// cumulative coinbase_miner credited (conservation anchor)
    #[serde(default)]
    pub coinbase_miner_total: u64,
    /// cumulative coinbase_stake credited
    #[serde(default)]
    pub coinbase_stake_total: u64,
    /// double-seal confiscation records (slash_double_seal; own idempotency key)
    #[serde(default)]
    pub slashed_double_seal: BTreeMap<String, (u64, u64)>,
    // ---- v0.3 genesis (spec §2.5 state_root coverage; Step 2 consumes) ----
    /// pk registry: addr -> pk bytes (first-spend registration)
    #[serde(default)]
    pub pubkeys: BTreeMap<String, Vec<u8>>,
    /// sealed ranges: addr -> [(first_height, last_height, block_root hex)]
    #[serde(default)]
    pub sealed_ranges: BTreeMap<String, Vec<(u64, u64, String)>>,
    /// fee pool (spec §6.2: constant-zero placeholder until fees activate)
    #[serde(default)]
    pub fee_pool: u64,
}

impl StakeState {
    /// State advance for block h. The caller must verify tx signatures/nonces first
    /// (only state transitions happen here).
    pub fn advance(
        &mut self,
        h: u64,
        miner_addr: &str,
        coinbase_miner: u64,
        coinbase_stake: u64,
        txs: &[crate::tx::Tx],
    ) -> Result<(), String> {
        // 1. matured claims
        let mut i = 0;
        while i < self.unlocking.len() {
            if self.unlocking[i].2 <= h {
                let (addr, amt, _) = self.unlocking[i].clone();
                *self.balances.entry(addr.clone()).or_insert(0) += amt;
                self.unlocking.remove(i);
            } else {
                i += 1;
            }
        }
        // 2. coinbase
        *self.balances.entry(miner_addr.to_string()).or_insert(0) += coinbase_miner;
        // 3. split (end-of-previous-block locked snapshot = current self.locked, because txs are not applied yet)
        let total_locked: u64 = self.locked.values().sum();
        let mut paid = 0u64;
        if total_locked > 0 {
            let mut distributed: BTreeMap<String, u64> = BTreeMap::new();
            for (addr, amt) in &self.locked {
                let share =
                    ((STAKE_PER_BLOCK as u128) * (*amt as u128) / (total_locked as u128)) as u64;
                if share > 0 {
                    *distributed.entry(addr.clone()).or_insert(0) += share;
                    paid += share;
                }
            }
            for (addr, share) in distributed {
                *self.balances.entry(addr).or_insert(0) += share;
            }
        }
        // defensive: in theory sum(paid) <= STAKE_PER_BLOCK; on anomalous input (e.g. a
        // projection with coinbase_stake=0), saturate and keep a shortfall diagnostic
        // instead of panicking and poisoning the thread holding the MutexGuard
        let carry = coinbase_stake.saturating_sub(paid);
        if paid > coinbase_stake {
            eprintln!("stake split overpaid (saturated): paid={} > stake={}", paid, coinbase_stake);
        }
        self.pool += carry;
        // 4. txs
        for tx in txs {
            let addr = crate::tx::addr_of_tx(&tx.from)?;
            let want = self.nonces.get(&addr).copied().unwrap_or(0);
            if tx.nonce != want {
                return Err(format!("nonce mismatch: tx={} expected={}", tx.nonce, want));
            }
            match tx.kind {
                crate::tx::TxKind::Lock => {
                    let bal = self.balances.get(&addr).copied().unwrap_or(0);
                    if bal < tx.amount {
                        return Err(format!("insufficient balance: {} < {}", bal, tx.amount));
                    }
                    *self.balances.get_mut(&addr).unwrap() -= tx.amount;
                    *self.locked.entry(addr.clone()).or_insert(0) += tx.amount;
                }
                crate::tx::TxKind::Unlock => {
                    let lk = self.locked.get(&addr).copied().unwrap_or(0);
                    if lk < tx.amount {
                        return Err(format!("insufficient locked: {} < {}", lk, tx.amount));
                    }
                    *self.locked.get_mut(&addr).unwrap() -= tx.amount;
                    self.unlocking.push((addr.clone(), tx.amount, h + MATURITY));
                }
                crate::tx::TxKind::Send => {
                    // v0.2: liquid balance transfer. Fail-closed: reject missing to /
                    // bad format / insufficient balance.
                    // Accounting runs unconditionally (to==addr nets -X+X = 0) — conservation has no self-transfer exception.
                    if tx.to.is_empty() {
                        return Err("send missing recipient address".into());
                    }
                    crate::tx::addr_valid(&tx.to)?;
                    let bal = self.balances.get(&addr).copied().unwrap_or(0);
                    if bal < tx.amount {
                        return Err(format!("insufficient balance: {} < {}", bal, tx.amount));
                    }
                    *self.balances.get_mut(&addr).unwrap() -= tx.amount;
                    *self.balances.entry(tx.to.clone()).or_insert(0) += tx.amount;
                }
            }
            self.nonces.insert(addr, tx.nonce + 1);
        }
        Ok(())
    }

    /// equivocation slash: burn the miner's entire balance + locked amount (idempotent:
    /// executed only once per (addr, height)).
    pub fn slash_equivocation(&mut self, addr: &str, height: u64) -> u64 {
        if let Some((_, prev_h)) = self.slashed.get(addr) {
            if *prev_h >= height {
                return 0;
            }
        }
        let bal = self.balances.get(addr).copied().unwrap_or(0);
        let lk = self.locked.get(addr).copied().unwrap_or(0);
        let total = bal + lk;
        if total == 0 {
            return 0;
        }
        self.balances.insert(addr.to_string(), 0);
        self.locked.insert(addr.to_string(), 0);
        self.burned += total;
        self.slashed.insert(addr.to_string(), (total, height));
        total
    }

    /// v0.3 block advance (genesis Step 1, revised face): the block carries NO
    /// coinbase fields — the 70/30 split + D3 remainder are derived from the height
    /// here (single derivation authority). The miner share goes to escrow; seals
    /// release covered entries; entries older than the burn window burn.
    /// `seal_releases` are PRE-VALIDATED verdicts (v03::validate_seal) — this state
    /// layer trusts the caller's canonical-chain, pk-identity and signature checks.
    ///
    /// Release matching is height-RANGE based (every entry of that miner credited in
    /// `[first, last]`), so it already handles non-contiguous miner activity if the
    /// seal semantics move from strict runs to window aggregation.
    pub fn advance_v03(
        &mut self,
        h: u64,
        miner_addr: &str,
        txs: &[crate::tx::Tx],
        seal_releases: &[crate::v03::SealRelease],
    ) -> Result<(), String> {
        let (coinbase_miner, coinbase_stake) = crate::coinbase_split(crate::REWARD_ATOMS, h);
        // 1) expire escrow older than the burn window (lazy sweep: only live entries
        //    sit in the map; age = h - credited_height, burn when age > W)
        let mut burned_now: u64 = 0;
        for entries in self.escrow.values_mut() {
            entries.retain(|(eh, amt)| {
                if h.saturating_sub(*eh) > crate::v03::ESCROW_WINDOW {
                    burned_now += *amt;
                    false
                } else {
                    true
                }
            });
        }
        self.escrow.retain(|_, v| !v.is_empty());
        self.escrow_burned += burned_now;
        // 2) releases carried by this block's seals (state keys are the v0.2 addr
        //    strings; the verdict carries 33B binary — one conversion point)
        for r in seal_releases {
            let key = crate::v03::addr_str(&r.miner_addr);
            let mut released: u64 = 0;
            let mut now_empty = false;
            if let Some(entries) = self.escrow.get_mut(&key) {
                entries.retain(|(eh, amt)| {
                    if *eh >= r.first && *eh <= r.last {
                        released += *amt;
                        false
                    } else {
                        true
                    }
                });
                now_empty = entries.is_empty();
            }
            if now_empty {
                self.escrow.remove(&key);
            }
            *self.balances.entry(key).or_insert(0) += released;
            self.escrow_claimed += released;
        }
        // 3) base advance with miner share = 0 (credited to escrow below; note this
        //    leaves a zero-balance entry for the block miner — cosmetic, no consensus
        //    effect)
        self.advance(h, miner_addr, 0, coinbase_stake, txs)?;
        // 4) escrow credit + credited counters (conservation anchor)
        if coinbase_miner > 0 {
            self.escrow.entry(miner_addr.to_string()).or_default().push((h, coinbase_miner));
        }
        self.coinbase_miner_total += coinbase_miner;
        self.coinbase_stake_total += coinbase_stake;
        Ok(())
    }

    /// SPEC-2 conservation identity: every credited miner atom is claimed, still
    /// outstanding, or burned. The spec formula Σ(claimed+stake+burned)=500e9×h
    /// implicitly assumes no outstanding escrow; the implemented identity includes
    /// the outstanding term so it holds at EVERY height (deviation noted in the
    /// Step 1 report).
    pub fn escrow_conservation_v03(&self) -> Result<(), String> {
        let outstanding: u64 =
            self.escrow.values().flat_map(|v| v.iter()).map(|(_, a)| a).sum();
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

    /// double-seal confiscation (§4.3): burns the miner's entire balance + locked
    /// amount via the equivocation path and records it under its own reason key.
    pub fn slash_double_seal(&mut self, addr: &str, height: u64) -> u64 {
        let total = self.slash_equivocation(addr, height);
        if total > 0 {
            self.slashed_double_seal.insert(addr.to_string(), (total, height));
        }
        total
    }
}

/// tx_root = sha256 of all tx_ids concatenated in order. Empty tx list -> sha256(b"").
pub fn tx_root(ids: &[String]) -> String {
    let mut h = Sha256::new();
    for id in ids {
        h.update(hex_to_bytes(id).unwrap());
    }
    hex(&h.finalize())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;
    use crate::tx::{canonical_preimage, Tx, TxKind};

    const E9: u64 = 1_000_000_000;

    fn mk(
        kind: TxKind,
        seed: &[u8; 32],
        pk: &[u8],
        sk: &[u8],
        amount: u64,
        nonce: u64,
    ) -> Tx {
        let mut tx = Tx {
            kind,
            from: crate::tx::hex(pk),
            to: String::new(),
            amount,
            nonce,
            sig: String::new(),
        };
        let sig = keys::sign(sk, canonical_preimage(&tx).as_bytes()).unwrap();
        tx.sig = crate::tx::hex(&sig);
        tx
    }

    fn mk_send(
        seed: &[u8; 32],
        pk: &[u8],
        sk: &[u8],
        to: &str,
        amount: u64,
        nonce: u64,
    ) -> Tx {
        let mut tx = Tx {
            kind: TxKind::Send,
            from: crate::tx::hex(pk),
            to: to.to_string(),
            amount,
            nonce,
            sig: String::new(),
        };
        let sig = keys::sign(sk, canonical_preimage(&tx).as_bytes()).unwrap();
        tx.sig = crate::tx::hex(&sig);
        tx
    }

    #[test]
    fn send_transfers_and_conserves() {
        let s1: [u8; 32] = [6u8; 32];
        let s2: [u8; 32] = [7u8; 32];
        let (sk_a, pk_a) = keys::keypair_from_seed(&s1);
        let (sk_b, pk_b) = keys::keypair_from_seed(&s2);
        let a = keys::addr_of_pk(&pk_a);
        let b = keys::addr_of_pk(&pk_b);
        let mut st = StakeState::default();
        st.advance(1, &a, 350 * E9, 150 * E9, &[]).unwrap();
        // a -> b transfer of 100 (nonce 0); h2's own coinbase 350 also goes to a (no stakers -> split goes to the pool)
        let t = mk_send(&s1, &pk_a, &sk_a, &b, 100 * E9, 0);
        st.advance(2, &a, 350 * E9, 150 * E9, &[t]).unwrap();
        assert_eq!(st.balances[&a], (350 + 350 - 100) * E9);
        assert_eq!(st.balances[&b], 100 * E9);
        // self-transfer: net unchanged
        let t = mk_send(&s1, &pk_a, &sk_a, &a, 50 * E9, 1);
        st.advance(3, &a, 350 * E9, 150 * E9, &[t]).unwrap();
        assert_eq!(st.balances[&a], (350 + 350 - 100 + 350) * E9);
        // conservation
        let total = st.balances.values().sum::<u64>()
            + st.locked.values().sum::<u64>()
            + st.pool
            + st.burned;
        assert_eq!(total, 3 * 500 * E9);
        // rejections: missing to / bad address / insufficient balance
        let mut t = mk_send(&s1, &pk_a, &sk_a, &b, 1, 2);
        t.to = String::new();
        let sig = keys::sign(&sk_a, canonical_preimage(&t).as_bytes()).unwrap();
        t.sig = crate::tx::hex(&sig);
        assert!(st.advance(4, &a, 350 * E9, 150 * E9, &[t]).is_err());
        let t = mk_send(&s1, &pk_a, &sk_a, "vidi1short", 1, 2);
        assert!(st.advance(4, &a, 350 * E9, 150 * E9, &[t]).is_err());
        let t = mk_send(&s2, &pk_b, &sk_b, &a, 9999 * E9, 0);
        assert!(st.advance(4, &a, 350 * E9, 150 * E9, &[t]).is_err());
    }

    #[test]
    fn stake_lifecycle() {
        let seed: [u8; 32] = [1u8; 32];
        let (_sk, pk) = keys::keypair_from_seed(&seed);
        let a = keys::addr_of_pk(&pk);
        let mut st = StakeState::default();
        // block 1: coinbase 350 goes to a (no stakers -> 150 goes to the pool)
        st.advance(1, &a, 350 * E9, 150 * E9, &[]).unwrap();
        assert_eq!(st.balances[&a], 350 * E9);
        assert_eq!(st.pool, 150 * E9);
        // block 2: a locks 200 (nonce 0); the block-2 split snapshot has no stakes -> 150 goes to the pool
        let sk = sk_keys(&seed);
        let t = mk(TxKind::Lock, &seed, &pk, &sk, 200 * E9, 0);
        st.advance(2, &a, 350 * E9, 150 * E9, &[t]).unwrap();
        assert_eq!(st.balances[&a], 700 * E9 - 200 * E9);
        assert_eq!(st.locked[&a], 200 * E9);
        assert_eq!(st.pool, 300 * E9);
        // block 3: split takes effect (locked snapshot 200 -> the full 150 goes to a)
        st.advance(3, &a, 350 * E9, 150 * E9, &[]).unwrap();
        assert_eq!(st.balances[&a], (500 + 350 + 150) * E9);
        // block 4: unlock 200 -> matures at h=14
        let sk = sk_keys(&seed);
        let t = mk(TxKind::Unlock, &seed, &pk, &sk, 200 * E9, 1);
        st.advance(4, &a, 350 * E9, 150 * E9, &[t]).unwrap();
        assert_eq!(st.locked[&a], 0);
        assert_eq!(st.unlocking[0].2, 14);
        for h in 5..14 {
            st.advance(h, &a, 350 * E9, 150 * E9, &[]).unwrap();
        }
        st.advance(14, &a, 350 * E9, 150 * E9, &[]).unwrap();
        assert_eq!(st.unlocking.len(), 0);
        assert!(st.balances[&a] >= 200 * E9);
        let total = st.balances.values().sum::<u64>()
            + st.locked.values().sum::<u64>()
            + st.pool
            + st.burned;
        assert_eq!(total, 14 * 500 * E9);
    }

    fn sk_keys(seed: &[u8; 32]) -> Vec<u8> {
        keys::keypair_from_seed(seed).0
    }

    #[test]
    fn nonce_and_double_lock_rejected() {
        let seed: [u8; 32] = [2u8; 32];
        let (sk, pk) = keys::keypair_from_seed(&seed);
        let a = keys::addr_of_pk(&pk);
        let mut st = StakeState::default();
        st.advance(1, &a, 350 * E9, 150 * E9, &[]).unwrap();
        let t = mk(TxKind::Lock, &seed, &pk, &sk, 100 * E9, 5);
        assert!(st.advance(2, &a, 350, 150, &[t]).is_err());
        let t = mk(TxKind::Lock, &seed, &pk, &sk, 9999 * E9, 0);
        assert!(st.advance(2, &a, 350, 150, &[t]).is_err());
        let t = mk(TxKind::Lock, &seed, &pk, &sk, 300 * E9, 0);
        st.advance(2, &a, 350 * E9, 150 * E9, &[t]).unwrap();
        assert_eq!(st.locked[&a], 300 * E9);
    }

    #[test]
    fn two_stakers_pro_rata() {
        let s1: [u8; 32] = [3u8; 32];
        let s2: [u8; 32] = [4u8; 32];
        let (sk_a, pk_a) = keys::keypair_from_seed(&s1);
        let (sk_b, pk_b) = keys::keypair_from_seed(&s2);
        let a = keys::addr_of_pk(&pk_a);
        let b = keys::addr_of_pk(&pk_b);
        let mut st = StakeState::default();
        st.advance(1, &a, 350 * E9, 150 * E9, &[]).unwrap();
        st.advance(2, &b, 350 * E9, 150 * E9, &[]).unwrap();
        let ta = mk(TxKind::Lock, &s1, &pk_a, &sk_a, 300 * E9, 0);
        st.advance(3, &a, 350 * E9, 150 * E9, &[ta]).unwrap();
        assert_eq!(st.pool, 450 * E9);
        assert_eq!(st.balances[&a], 400 * E9);
        assert_eq!(st.locked[&a], 300 * E9);
        let tb = mk(TxKind::Lock, &s2, &pk_b, &sk_b, 100 * E9, 0);
        st.advance(4, &b, 350 * E9, 150 * E9, &[tb]).unwrap();
        assert_eq!(st.balances[&a], 550 * E9);
        assert_eq!(st.balances[&b], 600 * E9);
        assert_eq!(st.pool, 450 * E9);
        let pa = st.balances[&a];
        let pb = st.balances[&b];
        st.advance(5, &b, 350 * E9, 150 * E9, &[]).unwrap();
        assert_eq!(st.balances[&a], pa + 112_500_000_000);
        assert_eq!(st.balances[&b], pb + 37_500_000_000 + 350 * E9);
        assert_eq!(st.pool, 450 * E9);
        let total = st.balances.values().sum::<u64>()
            + st.locked.values().sum::<u64>()
            + st.pool
            + st.burned;
        assert_eq!(total, 5 * 500 * E9);
    }

    #[test]
    fn slash_burns_and_idempotent() {
        let seed: [u8; 32] = [5u8; 32];
        let (sk, pk) = keys::keypair_from_seed(&seed);
        let a = keys::addr_of_pk(&pk);
        let mut st = StakeState::default();
        st.advance(1, &a, 350 * E9, 150 * E9, &[]).unwrap();
        let burned = st.slash_equivocation(&a, 2);
        assert_eq!(burned, 350 * E9);
        assert_eq!(st.burned, 350 * E9);
        assert_eq!(st.balances[&a], 0);
        assert_eq!(st.slash_equivocation(&a, 3), 0);
        let total = st.balances.values().sum::<u64>()
            + st.locked.values().sum::<u64>()
            + st.pool
            + st.burned;
        assert_eq!(total, 500 * E9);
    }

    #[test]
    fn tx_root_empty_and_filled() {
        let e = tx_root(&[]);
        assert_eq!(e, hex(&Sha256::digest([])));
        let seed: [u8; 32] = [9u8; 32];
        let (sk, pk) = keys::keypair_from_seed(&seed);
        let t = mk(TxKind::Lock, &seed, &pk, &sk, 1, 0);
        let id = crate::tx::tx_id(&t);
        let left = tx_root(&[id.clone(), id.clone()]);
        let right = tx_root(&[id.clone(), id.clone()]);
        let _ = id;
        assert_eq!(left, right);
        assert_ne!(left, tx_root(&[]));
    }
}
