// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Fork choice (charter "fork-choice-reorg-charter-2026-11-17", internal doc,
//! A3 stage-2 implementation on the v0.3 face).
//!
//! Sum-of-work chain selection with deterministic tie-breaks, reorg planning
//! bounded by depth D, and tx requeue for orphaned blocks. Pure integers; work
//! semantics share the v0.3 target definition so "harder to hit" is exactly
//! "more work".
//!
//! v0.3 uses the bit-granular target (check_target_v2) from genesis, so
//! `work = 1 << bits` for EVERY height — the charter's v1 formula
//! `1 << (4 * (bits / 4))` survives only in old-chain replay tooling (charter §1
//! correction record; spec §11.7).
//!
//! Selection (charter §1/§2): candidate wins iff strictly more accumulated work;
//! equal work -> higher tip; same height -> lexicographically smaller tip hash
//! (byte order, never string order). Reorgs deeper than D are refused fail-closed.
//!
//! Ordering-point note (charter §4, ruling A): on the testnet the relay/ordering
//! point is the acceptance authority; this module adjudicates between chains a
//! node actually holds. A follower converging back to the ordering point after a
//! degraded split always takes the ordering branch (authority override, logged
//! next to the pure Σwork comparison) — the tnet-node wiring owns that policy.

use crate::v03::BlockV03;

/// Maximum reorg depth D (charter §3, testnet initial value; params-file later).
pub const MAX_REORG_DEPTH: u64 = 20;

/// Per-block work (spec §11.7): v0.3 network-wide `1 << bits`; bits > 62 is rejected
/// fail-closed (unreachable at planned difficulty; guards future parameter drift).
pub fn block_work(bits: u8) -> Option<u64> {
    if bits > 62 {
        return None;
    }
    1u64.checked_shl(bits as u32)
}

/// Sum of work over a block slice; overflow is fail-closed (charter §1).
pub fn chain_work(blocks: &[BlockV03]) -> Option<u64> {
    let mut acc: u64 = 0;
    for b in blocks {
        acc = acc.checked_add(block_work(b.header.bits)?)?;
    }
    Some(acc)
}

/// Chain identity for selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainMeta {
    pub tip_height: u64,
    pub tip_hash: [u8; 32],
    pub total_work: u64,
}

impl ChainMeta {
    pub fn from_parts(tip_height: u64, tip_hash: [u8; 32], total_work: u64) -> Self {
        Self {
            tip_height,
            tip_hash,
            total_work,
        }
    }
}

/// Selection outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    Keep,
    Switch,
}

/// Deterministic chain selection (charter §1/§2). The candidate replaces the
/// current chain iff strictly more work; equal work -> higher tip height; same
/// height -> lexicographically smaller tip hash. Equal on all three keeps the
/// incumbent (no oscillation).
pub fn select(current: &ChainMeta, candidate: &ChainMeta) -> Selection {
    if candidate.total_work != current.total_work {
        return if candidate.total_work > current.total_work {
            Selection::Switch
        } else {
            Selection::Keep
        };
    }
    if candidate.tip_height != current.tip_height {
        return if candidate.tip_height > current.tip_height {
            Selection::Switch
        } else {
            Selection::Keep
        };
    }
    if candidate.tip_hash < current.tip_hash {
        Selection::Switch
    } else {
        Selection::Keep
    }
}

/// Reorg plan: after `fork_height`, `rollback` local rows are removed (their txs
/// go back to the mempool in block order) and the candidate branch is applied on
/// top of the retained prefix.
#[derive(Clone, Debug)]
pub struct ReorgPlan {
    pub fork_height: u64,
    /// number of local blocks removed above the fork point (<= D)
    pub rollback_count: u64,
    pub apply: Vec<BlockV03>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// The candidate branch does not connect to the local chain at any height.
    NoForkPoint,
    /// Deeper than D — refused fail-closed (charter §3).
    TooDeep { depth: u64 },
    /// Candidate window is empty or internally inconsistent.
    BadBranch(&'static str),
}

/// Build a reorg plan from the local chain and a contiguous candidate branch.
/// `local` = full local chain (header hashes ascending by height, index 0 =
/// height 1); `branch` = candidate blocks starting at height `branch[0].height`,
/// each block's prev chaining into either the local chain (at/below the fork
/// height) or the previous branch block.
///
/// The fork point is `branch[0].height - 1`; everything local above it rolls
/// back. Assertions: the branch's first block builds on the local block at the
/// fork height (or the genesis anchor at height 0); rollback depth <= D;
/// the branch is internally contiguous.
pub fn plan_reorg(
    local_hashes: &[[u8; 32]],
    genesis_anchor: [u8; 32],
    branch: &[BlockV03],
    branch_hashes: &[[u8; 32]],
) -> Result<ReorgPlan, PlanError> {
    let first = branch.first().ok_or(PlanError::BadBranch("empty branch"))?;
    if first.header.height == 0 || first.header.height as usize > local_hashes.len() + 1 {
        return Err(PlanError::BadBranch("branch start out of range"));
    }
    if branch.len() != branch_hashes.len() {
        return Err(PlanError::BadBranch("branch hash list mismatched"));
    }
    let fork_height = first.header.height - 1;
    let expect_prev = if fork_height == 0 {
        genesis_anchor
    } else {
        local_hashes[(fork_height - 1) as usize]
    };
    if first.header.prev != expect_prev {
        return Err(PlanError::NoForkPoint);
    }
    for i in 1..branch.len() {
        if branch[i].header.height != branch[i - 1].header.height + 1
            || branch[i].header.prev != branch_hashes[i - 1]
        {
            return Err(PlanError::BadBranch("branch not contiguous"));
        }
    }
    let depth = local_hashes.len() as u64 - fork_height;
    if depth > MAX_REORG_DEPTH {
        return Err(PlanError::TooDeep { depth });
    }
    Ok(ReorgPlan {
        fork_height,
        rollback_count: depth,
        apply: branch.to_vec(),
    })
}

/// Rollback-only plan for the authority-shorter (degraded) case (charter §4
/// ruling A): the ordering point adds nothing above the fork point, so the
/// authority override is a pure truncation back to its tip — `apply` stays
/// empty and every rolled-back block's txs return to the mempool through the
/// caller's backlog (which must come from the LOCAL rows, never from
/// `apply`). `plan_reorg` cannot express this case (an empty branch has no
/// first block to derive the fork from), which is exactly why this sibling
/// exists.
pub fn plan_rollback(local_hashes: &[[u8; 32]], fork_height: u64) -> Result<ReorgPlan, PlanError> {
    if fork_height as usize > local_hashes.len() {
        return Err(PlanError::BadBranch("rollback fork beyond local chain"));
    }
    let depth = local_hashes.len() as u64 - fork_height;
    if depth == 0 {
        // identical chains: a no-op, never an empty reorg (the caller should
        // have kept the local chain without touching the ledger)
        return Err(PlanError::BadBranch("no rollback needed"));
    }
    if depth > MAX_REORG_DEPTH {
        return Err(PlanError::TooDeep { depth });
    }
    Ok(ReorgPlan {
        fork_height,
        rollback_count: depth,
        apply: Vec::new(),
    })
}

/// Charter §5: orphaned-block txs go back to the mempool in block order; a tx
/// whose (from, nonce) already sits in the mempool or whose nonce was already
/// applied on the surviving chain is dropped; capacity capped, overflow dropped
/// (the caller logs). Returns (queued, dropped).
pub fn requeue_txs(
    backlog: &[crate::v03::TxV03],
    mempool: &mut Vec<crate::v03::TxV03>,
    applied_nonces: &std::collections::BTreeMap<[u8; 33], u64>,
    cap: usize,
) -> (usize, usize) {
    let mut queued = 0;
    let mut dropped = 0;
    for t in backlog {
        if mempool.len() >= cap {
            dropped += 1;
            continue;
        }
        if mempool
            .iter()
            .any(|x| x.from == t.from && x.nonce == t.nonce)
        {
            dropped += 1;
            continue;
        }
        // strictly-greater: the nonces map holds the NEXT expected nonce; a tx at
        // or above it is still queueable (a fresh address's nonce-0 first tx must
        // queue — the old >= form killed every genesis first-spend)
        if applied_nonces.get(&t.from).copied().unwrap_or(0) > t.nonce {
            dropped += 1;
            continue;
        }
        mempool.push(t.clone());
        queued += 1;
    }
    (queued, dropped)
}

// ---------------- tests (FC-1 / FC-2 / FC-4 / FC-5 scaffolds) ----------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v03::{assemble_block, AssembleParams, BodyV03};

    fn fake_hash(i: u64) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(i.to_le_bytes()).into()
    }
    fn fixed_addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = tag;
        }
        a
    }
    /// Deterministic fake chain block (structure only; no PoW/seal validation here
    /// — fork_choice reasons on header hashes and bits alone).
    fn chain_block(height: u64, prev: [u8; 32], bits: u8) -> (BlockV03, [u8; 32]) {
        let b = assemble_block(
            &AssembleParams {
                height,
                prev,
                ts: 1_700_000_000 + height * 60,
                bits,
                miner: fixed_addr(0x10),
                state_root: None,
                base_fee: 0,
                fee_burned: 0,
            },
            &BodyV03 {
                txs: vec![],
                seals: vec![],
                vouches: vec![],
            },
        )
        .unwrap();
        let mut h = crate::v03::block_hash_v03(&b).unwrap();
        // differentiate same-shape blocks by height in the hash for realism
        h[0] ^= height as u8;
        (b, h)
    }

    /// FC-2: work definition — v0.3 network-wide 1<<bits, fail-closed above 62.
    #[test]
    fn fc2_work_definition() {
        assert_eq!(block_work(2), Some(4));
        assert_eq!(block_work(4), Some(16));
        assert_eq!(block_work(6), Some(64));
        assert_eq!(block_work(8), Some(256));
        assert_eq!(block_work(62), Some(1u64 << 62));
        assert_eq!(block_work(63), None, "bits > 62 fail-closed");
        assert_eq!(block_work(255), None);
    }

    /// FC-1: selection rule table — more work wins; equal work -> higher tip;
    /// same height -> lexicographically smaller tip hash; identical keeps.
    #[test]
    fn fc1_selection_table() {
        let meta = |w: u64, t: u64, hb: u8| ChainMeta::from_parts(t, [hb; 32], w);
        assert_eq!(select(&meta(10, 5, 1), &meta(11, 5, 1)), Selection::Switch);
        assert_eq!(select(&meta(11, 5, 1), &meta(10, 5, 1)), Selection::Keep);
        assert_eq!(select(&meta(10, 5, 1), &meta(10, 6, 1)), Selection::Switch);
        // FC-4 negative: higher height but LESS work must be rejected
        assert_eq!(select(&meta(10, 5, 1), &meta(9, 6, 1)), Selection::Keep);
        // tie-break: lexicographically smaller tip hash wins at equal work+height
        assert_eq!(select(&meta(10, 5, 2), &meta(10, 5, 1)), Selection::Switch);
        assert_eq!(select(&meta(10, 5, 1), &meta(10, 5, 1)), Selection::Keep);
    }

    /// FC-3 scaffold: two divergent chains of different work converge on the same
    /// winner; equal-work forks converge on the tie-break winner.
    #[test]
    fn fc3_convergence() {
        let anchor = [0u8; 32];
        // main branch: 3 blocks at bits=4 (work 16 each)
        let mut main = Vec::new();
        let mut main_hashes = Vec::new();
        let mut prev = anchor;
        for h in 1..=3u64 {
            let (b, hsh) = chain_block(h, prev, 4);
            main.push(b);
            main_hashes.push(hsh);
            prev = hsh;
        }
        // side branch: 2 blocks at bits=4 (work 32 total) from the same fork point
        let mut side = Vec::new();
        let mut side_hashes = Vec::new();
        let mut prev = anchor;
        for h in 1..=2u64 {
            let (b, _hsh) = chain_block(h, prev, 4);
            // same height as main's first two but different ts -> different hash
            let mut b2 = b;
            b2.header.ts += 1;
            let hsh = crate::v03::block_hash_v03(&b2).unwrap();
            side.push(b2);
            side_hashes.push(hsh);
            prev = hsh;
        }
        let main_meta = ChainMeta::from_parts(3, main_hashes[2], chain_work(&main).unwrap());
        let side_meta = ChainMeta::from_parts(2, side_hashes[1], chain_work(&side).unwrap());
        // every node starting from either side selects main (strictly more work)
        assert_eq!(select(&side_meta, &main_meta), Selection::Switch);
        assert_eq!(select(&main_meta, &side_meta), Selection::Keep);
    }

    /// FC-4: reorg deeper than D is refused; a branch that does not connect is
    /// rejected; a non-contiguous branch is rejected.
    #[test]
    fn fc4_reorg_guards() {
        let anchor = [7u8; 32];
        let mut local_hashes = Vec::new();
        let mut prev = anchor;
        let mut blocks = Vec::new();
        for h in 1..=25u64 {
            let (b, hsh) = chain_block(h, prev, 4);
            blocks.push((b.clone(), hsh));
            local_hashes.push(hsh);
            prev = hsh;
        }
        // branch building on local height 4 (fork 4): rollback depth = 25 - 4 = 21 > D
        let (deep_first, _) = chain_block(5, local_hashes[3], 4);
        let deep = vec![deep_first];
        match plan_reorg(&local_hashes, anchor, &deep, &[fake_hash(900)]) {
            Err(PlanError::TooDeep { depth }) => assert_eq!(depth, 21),
            other => panic!("expected TooDeep, got {other:?}"),
        }
        // shallow branch from height 24 (fork 23): depth 2 <= D -> ok
        let (shallow_first, sh) = chain_block(24, local_hashes[22], 4);
        let shallow = vec![shallow_first];
        match plan_reorg(&local_hashes, anchor, &shallow, &[sh]) {
            Ok(plan) => {
                assert_eq!(plan.fork_height, 23);
                assert_eq!(plan.rollback_count, 2);
                assert_eq!(plan.apply.len(), 1);
            }
            other => panic!("expected Ok plan, got {other:?}"),
        }
        // wrong prev at the fork point -> NoForkPoint
        let (bad, bh) = chain_block(24, fake_hash(1), 4);
        match plan_reorg(&local_hashes, anchor, &[bad], &[bh]) {
            Err(PlanError::NoForkPoint) => {}
            other => panic!("expected NoForkPoint, got {other:?}"),
        }
        // non-contiguous branch -> BadBranch
        let (b1, h1) = chain_block(24, local_hashes[22], 4);
        let (b2, _h2) = chain_block(26, fake_hash(5), 4);
        match plan_reorg(&local_hashes, anchor, &[b1, b2], &[h1, fake_hash(6)]) {
            Err(PlanError::BadBranch(_)) => {}
            other => panic!("expected BadBranch, got {other:?}"),
        }
        let _ = blocks;
    }

    /// FC-5: requeue — order preserved, (from,nonce) dedup, applied-nonce drop,
    /// capacity cap.
    #[test]
    fn fc5_requeue_txs() {
        let a = fixed_addr(0x0A);
        let b = fixed_addr(0x0B);
        let tx = |from: [u8; 33], nonce: u64| crate::v03::TxV03 {
            htlc: None,
            kind: crate::v03::TX_KIND_SEND,
            from,
            nonce,
            fee: 0,
            to: fixed_addr(0xC0),
            amount: 1,
            ops: vec![],
            gov: None,
            first_pk: None,
            sig: Vec::new(),
        };
        let mut mempool = vec![tx(a, 5)];
        let mut applied = std::collections::BTreeMap::new();
        applied.insert(a, 6); // a's nonce 5 already applied on the surviving chain
        let backlog = vec![tx(a, 5), tx(a, 6), tx(b, 0), tx(b, 1)];
        let (queued, dropped) = requeue_txs(&backlog, &mut mempool, &applied, 10);
        // tx(a,5) drops (mempool dup); tx(a,6) queues (applied[a]=6 = next expected);
        // b's two txs queue
        assert_eq!((queued, dropped), (3, 1));
        assert_eq!(mempool.len(), 4);
        assert_eq!(mempool[1].from, a, "order preserved");
        assert_eq!(mempool[1].nonce, 6);
        assert_eq!(mempool[3].nonce, 1);
        // capacity cap
        let mut tiny = Vec::new();
        let applied0 = std::collections::BTreeMap::new();
        let backlog2: Vec<_> = (0..5).map(|i| tx(b, i)).collect();
        let (q, d) = requeue_txs(&backlog2, &mut tiny, &applied0, 3);
        assert_eq!((q, d), (3, 2));
    }

    /// fc8 (authority-shorter): plan_rollback is a pure truncation — empty
    /// apply, depth gate intact, and the identical-chain no-op is refused
    /// rather than dressed up as an empty reorg.
    #[test]
    fn plan_rollback_pure_truncation() {
        let local: Vec<[u8; 32]> = (0u8..5).map(|i| [i; 32]).collect();
        let plan = plan_rollback(&local, 2).expect("rollback plans");
        assert_eq!(plan.fork_height, 2);
        assert_eq!(plan.rollback_count, 3);
        assert!(plan.apply.is_empty(), "rollback-only plan applies nothing");
        // identical chains (fork == tip) is a no-op
        match plan_rollback(&local, 5) {
            Err(PlanError::BadBranch(m)) => assert!(m.contains("no rollback")),
            other => panic!("expected no-op rejection, got {other:?}"),
        }
        // fork beyond the local chain is refused
        match plan_rollback(&local, 6) {
            Err(PlanError::BadBranch(_)) => {}
            other => panic!("expected BadBranch, got {other:?}"),
        }
        // the depth gate still applies to rollbacks
        let deep: Vec<[u8; 32]> = (0..MAX_REORG_DEPTH + 3)
            .map(|i| [(i % 256) as u8; 32])
            .collect();
        match plan_rollback(&deep, 0) {
            Err(PlanError::TooDeep { depth }) => assert_eq!(depth, MAX_REORG_DEPTH + 3),
            other => panic!("expected TooDeep, got {other:?}"),
        }
    }
}
