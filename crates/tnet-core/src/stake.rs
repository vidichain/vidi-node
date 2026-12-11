//! stake — staking state machine (v0.1). Replayed block by block from genesis; deterministic.
//!
//! FROZEN AUDIT SURFACE: the v0.2 dev node was retired (2026-11-20); this
//! module stays for frozen-chain tooling (vidi-verify replays it) — values
//! never change (bit-exact replay).
//!
//! Per-block processing order (fixed):
//!   1. matured claims (expired unlocks move to balance automatically)
//!   2. coinbase_miner credited to balance
//!   3. staking split: 150e9 distributed pro rata to stakers over the end-of-previous-block
//!      locked snapshot (a lock in the same block earns nothing that block;
//!      the remainder goes to the pool; with no stakers the whole amount carries over
//!      in the pool — never to developers, a protocol invariant)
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
            eprintln!(
                "stake split overpaid (saturated): paid={} > stake={}",
                paid, coinbase_stake
            );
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
                    // freeze-exception: failure-mode fix (2026-11-29). A
                    // zero-amount tx from an address with no balance entry
                    // used to panic here; it can never be in an accepted
                    // history (the process died), so Err keeps the
                    // acceptance set unchanged.
                    let bal = self
                        .balances
                        .get_mut(&addr)
                        .ok_or_else(|| format!("balance entry missing for {addr}"))?;
                    *bal -= tx.amount;
                    *self.locked.entry(addr.clone()).or_insert(0) += tx.amount;
                }
                crate::tx::TxKind::Unlock => {
                    let lk = self.locked.get(&addr).copied().unwrap_or(0);
                    if lk < tx.amount {
                        return Err(format!("insufficient locked: {} < {}", lk, tx.amount));
                    }
                    let lk = self
                        .locked
                        .get_mut(&addr)
                        .ok_or_else(|| format!("locked entry missing for {addr}"))?;
                    *lk -= tx.amount;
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
                    let bal = self
                        .balances
                        .get_mut(&addr)
                        .ok_or_else(|| format!("balance entry missing for {addr}"))?;
                    *bal -= tx.amount;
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
}

/// tx_root = sha256 of all tx_ids concatenated in order. Empty tx list -> sha256(b"").
pub fn tx_root(ids: &[String]) -> String {
    let mut h = Sha256::new();
    for id in ids {
        // freeze-exception: failure-mode fix (2026-11-29). A malformed tx id
        // used to panic the replayer here; it can never match a committed
        // tx_root, so a deterministic marker keeps the rejection path an
        // ordinary comparison instead of a crash. Acceptance set unchanged.
        match hex_to_bytes(id) {
            Ok(b) => h.update(b),
            Err(_) => {
                h.update(b"vidi/v0.2/tx_root/invalid-id");
                h.update(id.as_bytes());
            }
        }
    }
    hex(&h.finalize())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    // Same hardening as tx::hex_to_bytes: even-BYTE multibyte input
    // panicked at the byte slice below. ASCII precheck, then per-digit
    // validation over raw bytes; acceptance of valid hex is unchanged.
    if !s.is_ascii() {
        return Err("hex must be ASCII".into());
    }
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    fn half(b: u8) -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("invalid hex digit {:?}", b as char)),
        }
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        out.push(half(pair[0])? << 4 | half(pair[1])?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;
    use crate::tx::{canonical_preimage, Tx, TxKind};

    const E9: u64 = 1_000_000_000;

    /// The stake decoder must share the multibyte hardening — even-BYTE
    /// multibyte input panicked at the byte slice before the fix.
    #[test]
    fn stake_hex_to_bytes_never_panics_on_multibyte() {
        assert!(hex_to_bytes("中中").is_err());
        assert!(hex_to_bytes("中").is_err());
        assert!(hex_to_bytes("abc").is_err());
        assert_eq!(hex_to_bytes("deADbeef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
    }

    fn mk(kind: TxKind, _seed: &[u8; 32], pk: &[u8], sk: &[u8], amount: u64, nonce: u64) -> Tx {
        let mut tx = Tx {
            kind,
            from: crate::tx::hex(pk),
            to: String::new(),
            amount,
            nonce,
            sig: String::new(),
        };
        let sig = keys::sign_v02(sk, canonical_preimage(&tx).as_bytes()).unwrap();
        tx.sig = crate::tx::hex(&sig);
        tx
    }

    fn mk_send(_seed: &[u8; 32], pk: &[u8], sk: &[u8], to: &str, amount: u64, nonce: u64) -> Tx {
        let mut tx = Tx {
            kind: TxKind::Send,
            from: crate::tx::hex(pk),
            to: to.to_string(),
            amount,
            nonce,
            sig: String::new(),
        };
        let sig = keys::sign_v02(sk, canonical_preimage(&tx).as_bytes()).unwrap();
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
        let sig = keys::sign_v02(&sk_a, canonical_preimage(&t).as_bytes()).unwrap();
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
        let (_sk, pk) = keys::keypair_from_seed(&seed);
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

    /// freeze-exception regression (2026-11-29): a zero-amount lock/unlock/
    /// send from an address with no balance entry used to panic; it must now
    /// be a clean Err (acceptance set unchanged — the panic path never
    /// accepted anything).
    #[test]
    fn zero_amount_missing_entry_is_err_not_panic() {
        let seed: [u8; 32] = [21u8; 32];
        let (sk, pk) = keys::keypair_from_seed(&seed);
        let a = keys::addr_of_pk(&pk);
        // the block's miner is a DIFFERENT address, so `a` keeps no balance
        // entry at all (the coinbase credit creates the miner's entry, not a's)
        let seed_b: [u8; 32] = [22u8; 32];
        let (_sk_b, pk_b) = keys::keypair_from_seed(&seed_b);
        let b = keys::addr_of_pk(&pk_b);
        let mut st = StakeState::default();
        for kind in [TxKind::Lock, TxKind::Unlock, TxKind::Send] {
            let t = if kind == TxKind::Send {
                mk_send(&seed, &pk, &sk, &a, 0, 0)
            } else {
                mk(kind, &seed, &pk, &sk, 0, 0)
            };
            let e = st.advance(1, &b, 0, 0, &[t]).err();
            assert!(e.is_some(), "zero-amount {kind:?} on a missing entry must Err");
        }
    }

    /// freeze-exception regression: a malformed tx id must not panic the
    /// replayer, and the result is deterministic (it can never match a
    /// committed tx_root, so the block is rejected by comparison).
    #[test]
    fn malformed_tx_id_does_not_panic() {
        let a = tx_root(&["not-hex".to_string()]);
        let b = tx_root(&["not-hex".to_string()]);
        assert_eq!(a, b);
        assert_ne!(a, tx_root(&[]));
    }
}
