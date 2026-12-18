// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Committee SELECTION for the vouch confidence policy — a PURE function with no node types.
//!
//! **Two consumers, one implementation.** (1) The CLIENT/RELAY confidence
//! strategy: a wallet or relay uses `select_committee` to decide WHICH
//! staked addresses' vouches it counts toward its own k-of-confidence view;
//! the parameters (k, min_stake) are policy dials, never consensus
//! rejection rules. (2) From the stake-gate activation height
//! (2026-12-17 ruling: staking work requirement) the SAME draw is the
//! consensus duty scheduler — the per-block duty roster the 30% stake
//! share's compliance gate counts against (state_v03::settle_stake_share).
//! Determinism is what makes both faces safe: same inputs, same committee,
//! on every machine, forever.
//!
//! Determinism contract: same `(locked, prev_hash, height, k, min_stake)` →
//! the same committee, on every machine, forever. All arithmetic is integer
//! (u128 accumulation for the total weight — stake sums can exceed u64::MAX
//! long before a committee is interesting); NO floating point anywhere
//! (consensus-adjacent integer discipline).
//!
//! Algorithm (weight-proportional sampling WITHOUT replacement):
//! 1. filter `locked >= min_stake`; the BTreeMap already gives address
//!    33B byte order — the deterministic input order;
//! 2. total weight = Σ locked (u128);
//! 3. `seed = sha256(COMMITTEE_DOMAIN || prev_hash || height_le)` → four
//!    u64 LE words → `pow2_pcg64::Pcg64::from_seedseq_words`;
//! 4. k times: draw `r` as a full-width u128 (two `next_u64` words, high
//!    then low) reduced `% total` — a uniform draw over [0, total); walk
//!    the cumulative buckets; the hit member is removed and `total`
//!    recomputed. (The project's `next_bounded` is u64-bounded and would
//!    clip once the total exceeds u64::MAX, so the raw-word pair + `%` is
//!    the chosen face; modulo bias is ≤ total/2^128 ≈ 2^-64 for any
//!    realistic stake table.)
//! 5. `k >= n` → the whole (sorted) table;
//! 6. output sorted by address — the committee is a SET; order carries no
//!    semantics.

/// Per-block draw domain: seed = sha256(domain || prev_hash || h).
pub const COMMITTEE_DOMAIN: &str = "vidi/mainnet/v0.3/committee/v1";
/// Confidence threshold k: how many committee vouches a wallet/relay counts
/// as "backed" (testnet 2 / mainnet early 3). A POLICY
/// dial — never a consensus rejection rule.
pub const VOUCH_K_TESTNET: usize = 2;
/// Mainnet-early k (see [`VOUCH_K_TESTNET`]).
pub const VOUCH_K_MAINNET: usize = 3;
/// Minimum stake for committee eligibility (testnet suggestion: 1 tVIDI in
/// atoms; 1 tVIDI = 1e9 atoms). A POLICY dial alongside k.
pub const VOUCH_MIN_STAKE_TESTNET: u64 = 1_000_000_000;

/// The per-block draw seed: sha256(COMMITTEE_DOMAIN || prev_hash || height_le).
/// Derived from the previous header hash — on-chain data, no extra randomness
/// facility; recomputed identically by anyone holding the chain.
pub fn committee_seed(prev_hash: &[u8; 32], height: u64) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(COMMITTEE_DOMAIN.as_bytes());
    h.update(prev_hash);
    h.update(height.to_le_bytes());
    h.finalize().into()
}

/// Weight-proportional committee selection without replacement (module docs
/// for the exact contract). `locked` maps address → staked atoms; the
/// BTreeMap's byte order IS the deterministic input order.
pub fn select_committee(
    locked: &std::collections::BTreeMap<[u8; 33], u64>,
    prev_hash: &[u8; 32],
    height: u64,
    k: usize,
    min_stake: u64,
) -> Result<Vec<[u8; 33]>, String> {
    // (1) eligibility filter; BTreeMap iteration = address byte order
    let members: Vec<([u8; 33], u128)> = locked
        .iter()
        .filter(|(_, &w)| w >= min_stake)
        .map(|(a, &w)| (*a, w as u128))
        .collect();
    if members.is_empty() {
        return Ok(Vec::new());
    }
    // (5) k >= n → the whole table (still sorted by address)
    if k >= members.len() {
        return Ok(members.into_iter().map(|(a, _)| a).collect());
    }
    // (3) the per-block draw
    let seed = committee_seed(prev_hash, height);
    let mut words = [0u64; 4];
    for (i, w) in words.iter_mut().enumerate() {
        let mut lane = [0u8; 8];
        lane.copy_from_slice(&seed[i * 8..(i + 1) * 8]);
        *w = u64::from_le_bytes(lane);
    }
    let mut rng = pow2_pcg64::Pcg64::from_seedseq_words(words);
    // (4)/(6) weighted draw without replacement over removable members
    let mut alive: Vec<([u8; 33], u128)> = members;
    let mut out: Vec<[u8; 33]> = Vec::with_capacity(k);
    for _ in 0..k {
        let total: u128 = alive.iter().map(|(_, w)| w).sum();
        // A zero-weight edge: min_stake = 0 with an all-zero weight table makes `total`
        // zero — the old `r % total` panicked. A zero-modulus draw is a
        // typed refusal, never a panic.
        if total == 0 {
            return Err(
                "committee draw: total eligible weight is zero (every eligible stake is \
                 zero) — refusing a zero-modulus draw"
                    .into(),
            );
        }
        let lo = rng.next_u64() as u128;
        let hi = rng.next_u64() as u128;
        let r = (hi << 64) | lo; // full-width draw, then the reduction
        let mut r = r % total;
        let mut hit = 0usize;
        for (i, (_, w)) in alive.iter().enumerate() {
            if r < *w {
                hit = i;
                break;
            }
            r -= *w;
        }
        out.push(alive.remove(hit).0);
    }
    // (6) the committee is a set — output order is the address order
    out.sort_unstable();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = tag;
        a
    }

    fn table(rows: &[(u8, u64)]) -> BTreeMap<[u8; 33], u64> {
        rows.iter().map(|(t, w)| (addr(*t), *w)).collect()
    }

    /// Determinism: the same inputs select the same committee — 10 runs, one
    /// answer.
    #[test]
    fn committee_selection_is_deterministic() {
        let t = table(&[(1, 100), (2, 200), (3, 300), (4, 400)]);
        let prev = [7u8; 32];
        let first = select_committee(&t, &prev, 42, 2, 0).expect("draw");
        assert_eq!(first.len(), 2);
        for _ in 0..10 {
            assert_eq!(
                select_committee(&t, &prev, 42, 2, 0).expect("draw"),
                first
            );
        }
        // a different height draws differently (the seed moves); if it ever
        // equals the h=42 draw that is coincidence, not drift — the test
        // pins reproducibility, not novelty
        let other = select_committee(&t, &prev, 43, 2, 0).expect("draw");
        let _ = other;
    }

    /// The draw reaches every member across heights (no permanently dead
    /// bucket): over 512 heights with k=1, each of two members is picked.
    #[test]
    fn committee_draw_reaches_every_member() {
        let t = table(&[(1, 1), (2, 1)]);
        let prev = [9u8; 32];
        let mut seen = std::collections::HashSet::new();
        for h in 0..512u64 {
            for a in select_committee(&t, &prev, h, 1, 0).expect("draw") {
                seen.insert(a);
            }
        }
        assert_eq!(seen.len(), 2, "both members drawn across 512 heights");
    }

    /// No duplicates: k members, k distinct addresses.
    #[test]
    fn committee_members_are_distinct() {
        let t = table(&[(1, 100), (2, 200), (3, 300), (4, 400), (5, 500)]);
        let prev = [3u8; 32];
        for h in 0..64u64 {
            let c = select_committee(&t, &prev, h, 4, 0).expect("draw");
            assert_eq!(c.len(), 4);
            let set: std::collections::HashSet<_> = c.iter().collect();
            assert_eq!(set.len(), 4, "h={h}: committee members must be distinct");
        }
    }

    /// min_stake filters: below-threshold stakes are never eligible.
    #[test]
    fn committee_min_stake_filters() {
        let t = table(&[(1, 1_000_000_000), (2, 999_999_999)]);
        let prev = [5u8; 32];
        for h in 0..64u64 {
            let c = select_committee(&t, &prev, h, 2, VOUCH_MIN_STAKE_TESTNET).expect("draw");
            assert_eq!(c.len(), 1, "only the 1-tVIDI member is eligible");
            assert_eq!(c[0], addr(1));
        }
    }

    /// k >= n → the whole (sorted) table.
    #[test]
    fn committee_k_at_least_n_takes_everyone() {
        let t = table(&[(3, 10), (1, 20), (2, 30)]);
        let prev = [1u8; 32];
        let c = select_committee(&t, &prev, 7, 5, 0).expect("draw");
        assert_eq!(c, vec![addr(1), addr(2), addr(3)], "sorted, everyone");
        // k == n as well
        assert_eq!(
            select_committee(&t, &prev, 7, 3, 0).expect("draw"),
            vec![addr(1), addr(2), addr(3)]
        );
    }

    /// Empty registry → empty committee (no panic).
    #[test]
    fn committee_empty_registry_is_empty() {
        let t = table(&[]);
        assert!(select_committee(&t, &[0u8; 32], 1, 2, 0)
            .expect("empty registry draws empty")
            .is_empty());
        // everyone filtered out by min_stake: same shape
        let t2 = table(&[(1, 5)]);
        assert!(select_committee(&t2, &[0u8; 32], 1, 2, 1_000_000_000)
            .expect("filtered-out members draw empty")
            .is_empty());
    }

    /// Weight proportion: a fixed 3:1 table over 4096 deterministic heights
    /// must land within 3:1 ±10% — the weighted bucket walk really weights.
    /// No random source anywhere: the seeds derive from the heights.
    #[test]
    fn committee_weights_drive_the_draw_3_to_1() {
        let t = table(&[(1, 300), (2, 100)]);
        let prev = [0x0Au8; 32];
        let n = 4096u64;
        let mut a = 0usize;
        for h in 0..n {
            let c = select_committee(&t, &prev, h, 1, 0).expect("draw");
            assert_eq!(c.len(), 1);
            if c[0] == addr(1) {
                a += 1;
            }
        }
        let frac = a as f64 / n as f64; // test-side ratio arithmetic only
        // expected 0.75; ±10% band of the RATIO → [0.675, 0.825]
        assert!(
            (0.675..=0.825).contains(&frac),
            "a {a}/{n} draws (ratio {frac:.4}) — outside the 3:1 ±10% band"
        );
    }

    /// The accumulation face: totals beyond u64::MAX must survive EXACTLY —
    /// this is the runtime assertion that the weights sum in u128 (a u64
    /// accumulator would overflow/panic on this table). Three members at
    /// u64::MAX each: total ≈ 5.5e19 > u64::MAX ≈ 1.8e19; k=1 draws must
    /// still terminate and return a member.
    #[test]
    fn committee_accumulation_is_u128_wide() {
        let t = table(&[(1, u64::MAX), (2, u64::MAX), (3, u64::MAX)]);
        let total: u128 = t.values().map(|&w| w as u128).sum();
        assert!(
            total > u64::MAX as u128,
            "the test table must exceed the u64 face ({total})"
        );
        let prev = [0x0Bu8; 32];
        for h in 0..16u64 {
            let c = select_committee(&t, &prev, h, 2, 0).expect("draw");
            assert_eq!(c.len(), 2, "h={h}: draw survives a >u64::MAX total");
            let set: std::collections::HashSet<_> = c.iter().collect();
            assert_eq!(set.len(), 2);
        }
    }

    /// Zero-weight regression: min_stake = 0 with an ALL-ZERO weight table made the draw's
    /// `r % total` a division by zero (panic). It is now a typed refusal;
    /// the k>=n whole-table face still answers (no draw), and a mixed table
    /// still draws (zero-weight members are simply unreachable).
    #[test]
    fn committee_zero_weight_table_is_a_typed_refusal() {
        let t = table(&[(1, 0), (2, 0), (3, 0)]);
        let err = select_committee(&t, &[0x0Cu8; 32], 5, 2, 0)
            .expect_err("a zero-modulus draw must refuse typed");
        assert!(
            err.contains("total eligible weight is zero"),
            "the refusal names the zero total: {err}"
        );
        // k >= n short-circuits to the whole table before any draw
        let all = select_committee(&t, &[0x0Cu8; 32], 5, 3, 0).expect("whole table");
        assert_eq!(all, vec![addr(1), addr(2), addr(3)]);
        // a mixed table still draws; the zero-weight member is unreachable
        let mixed = table(&[(1, 0), (2, 10)]);
        for h in 0..16u64 {
            let c = select_committee(&mixed, &[0x0Cu8; 32], h, 1, 0).expect("draw");
            assert_eq!(c, vec![addr(2)], "only the weighted member is drawable");
        }
        println!("==== REPORT [zero-weights] typed refusal, no panic ====");
    }
}
