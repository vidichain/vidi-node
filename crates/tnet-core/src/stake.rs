//! stake — 质押状态机（v0.1）。从 genesis 逐块重放，确定性。
//!
//! 每块处理顺序（定死）：
//!   1. matured claims（unlock 到期自动入余额）
//!   2. coinbase_miner 入余额
//!   3. 质押分成：150e9 按上一块末锁定快照比例分给在押者（同块 lock 不吃当日收益；
//!      余数入 pool；无人质押整笔入 pool 结转——红线 1：永不给开发方）
//!   4. 依序应用 txs（lock: 余额→锁定；unlock: 锁定→unlocking，mature = 高度+10；
//!      nonce 必须等于该地址已用 nonce）
//!
//! burned = equivocation 没收（slashing），独立守恒列。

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
    /// addr → (amount, mature_height)
    pub unlocking: Vec<(String, u64, u64)>,
    pub pool: u64,
    pub burned: u64,
    pub nonces: BTreeMap<String, u64>,
    /// equivocation 没收记录（miner_addr, height）→ burned 总额（幂等键）
    pub slashed: BTreeMap<String, (u64, u64)>,
}

impl StakeState {
    /// 块 h 的状态推进。txs 由调用方先过签名/nonce 校验（此处只做状态转移）。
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
        // 3. 分成（上一块末锁定快照 = 当前 self.locked，因为 txs 还没应用）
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
        // 防御：理论 Σpaid ≤ STAKE_PER_BLOCK，异常输入（如投影 coinbase_stake=0）时
        // 饱和处理并保留差额诊断，避免 panic 毒化 MutexGuard 持有线程
        let carry = coinbase_stake.saturating_sub(paid);
        if paid > coinbase_stake {
            eprintln!("分成超额(饱和处理): paid={} > stake={}", paid, coinbase_stake);
        }
        self.pool += carry;
        // 4. txs
        for tx in txs {
            let addr = crate::tx::addr_of_tx(&tx.from)?;
            let want = self.nonces.get(&addr).copied().unwrap_or(0);
            if tx.nonce != want {
                return Err(format!("nonce 不符: tx={} 期望={}", tx.nonce, want));
            }
            match tx.kind {
                crate::tx::TxKind::Lock => {
                    let bal = self.balances.get(&addr).copied().unwrap_or(0);
                    if bal < tx.amount {
                        return Err(format!("余额不足: {} < {}", bal, tx.amount));
                    }
                    *self.balances.get_mut(&addr).unwrap() -= tx.amount;
                    *self.locked.entry(addr.clone()).or_insert(0) += tx.amount;
                }
                crate::tx::TxKind::Unlock => {
                    let lk = self.locked.get(&addr).copied().unwrap_or(0);
                    if lk < tx.amount {
                        return Err(format!("锁定不足: {} < {}", lk, tx.amount));
                    }
                    *self.locked.get_mut(&addr).unwrap() -= tx.amount;
                    self.unlocking.push((addr.clone(), tx.amount, h + MATURITY));
                }
                crate::tx::TxKind::Send => {
                    // v0.2：liquid 余额转账。fail-closed：缺 to / 格式不符 / 余额不足均拒。
                    // 记账无条件执行（to==addr 时 −X+X 净零）——守恒不因自转破例。
                    if tx.to.is_empty() {
                        return Err("send 缺收款地址".into());
                    }
                    crate::tx::addr_valid(&tx.to)?;
                    let bal = self.balances.get(&addr).copied().unwrap_or(0);
                    if bal < tx.amount {
                        return Err(format!("余额不足: {} < {}", bal, tx.amount));
                    }
                    *self.balances.get_mut(&addr).unwrap() -= tx.amount;
                    *self.balances.entry(tx.to.clone()).or_insert(0) += tx.amount;
                }
            }
            self.nonces.insert(addr, tx.nonce + 1);
        }
        Ok(())
    }

    /// equivocation 没收：烧掉矿工全部余额+锁定（幂等：同一 (addr,height) 只执行一次）。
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

/// tx_root = sha256(依序拼接全部 tx_id)。空 tx 列表 → sha256(b"")。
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
        return Err("hex 长度为奇数".into());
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
        // a → b 转 100（nonce 0）；h2 自身 coinbase 350 也归 a（无质押 → 分成入 pool）
        let t = mk_send(&s1, &pk_a, &sk_a, &b, 100 * E9, 0);
        st.advance(2, &a, 350 * E9, 150 * E9, &[t]).unwrap();
        assert_eq!(st.balances[&a], (350 + 350 - 100) * E9);
        assert_eq!(st.balances[&b], 100 * E9);
        // 自转：净额不变
        let t = mk_send(&s1, &pk_a, &sk_a, &a, 50 * E9, 1);
        st.advance(3, &a, 350 * E9, 150 * E9, &[t]).unwrap();
        assert_eq!(st.balances[&a], (350 + 350 - 100 + 350) * E9);
        // 守恒
        let total = st.balances.values().sum::<u64>()
            + st.locked.values().sum::<u64>()
            + st.pool
            + st.burned;
        assert_eq!(total, 3 * 500 * E9);
        // 拒绝：缺 to / 坏地址 / 余额不足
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
        // 块 1: coinbase 350 归 a（无质押 → 150 入 pool）
        st.advance(1, &a, 350 * E9, 150 * E9, &[]).unwrap();
        assert_eq!(st.balances[&a], 350 * E9);
        assert_eq!(st.pool, 150 * E9);
        // 块 2: a lock 200（nonce 0）；b2 分成快照无押 → 150 入 pool
        let sk = sk_keys(&seed);
        let t = mk(TxKind::Lock, &seed, &pk, &sk, 200 * E9, 0);
        st.advance(2, &a, 350 * E9, 150 * E9, &[t]).unwrap();
        assert_eq!(st.balances[&a], 700 * E9 - 200 * E9);
        assert_eq!(st.locked[&a], 200 * E9);
        assert_eq!(st.pool, 300 * E9);
        // 块 3: 分成生效（lock 快照 200 → 150 全给 a）
        st.advance(3, &a, 350 * E9, 150 * E9, &[]).unwrap();
        assert_eq!(st.balances[&a], (500 + 350 + 150) * E9);
        // 块 4: unlock 200 → mature h=14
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
