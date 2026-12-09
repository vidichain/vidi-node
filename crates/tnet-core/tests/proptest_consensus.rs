// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! G10: property tests over the consensus pure functions.
//!
//! Each property is a mathematical identity or bound, not a sampled golden
//! value: the emission schedule's shape, the 70/30/0 split's conservation,
//! the difficulty clamp, and Merkle inclusion. Seeds are pinned through
//! PROPTEST_SEED / the default deterministic runner where the harness
//! supports it; a failing case reproduces by its printed seed.

use proptest::prelude::*;
use tnet_core::v03::{
    bits_for_height_v03, coinbase_for, merkle_proof, merkle_root, merkle_verify, reward_at,
    REWARD_DECAY, REWARD_HOLD, REWARD_R0, REWARD_TAIL,
};
use tnet_core::{BITS_MAX, EPOCH2_BLOCKS, START_BITS};

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// Emission: the hold pays exactly R0; the decay rides its exact design
    /// line (linear R0 -> RT over DECAY-HOLD) monotone non-increasing with
    /// the tail as its floor and R0 as its ceiling. Height 0 is the designed
    /// zero (genesis has no coinbase); the domain starts at 1, reward_at's
    /// own contract (v03.rs). h = 0 would also underflow the h - 1 in the
    /// monotone branch below.
    #[test]
    fn emission_shape(h in 1u64..(REWARD_DECAY * 2)) {
        let r = reward_at(h);
        if h < REWARD_HOLD {
            prop_assert_eq!(r, REWARD_R0, "hold off the flat line at {}", h);
        } else if h < REWARD_DECAY {
            prop_assert!(r >= REWARD_TAIL, "reward below tail at {}: {}", h, r);
            prop_assert!(r <= REWARD_R0);
            prop_assert_eq!(
                r,
                REWARD_R0 - (REWARD_R0 - REWARD_TAIL) * (h - REWARD_HOLD)
                    / (REWARD_DECAY - REWARD_HOLD),
                "decay off the design line at {}",
                h
            );
            if h > REWARD_HOLD {
                prop_assert!(reward_at(h) <= reward_at(h - 1), "decay not monotone at {}", h);
            }
        } else {
            prop_assert_eq!(r, REWARD_TAIL, "tail era off the tail at {}", h);
        }
    }

    /// 70/30/0 split conserves exactly, floors 70/30, and pushes the odd
    /// remainder to the even-height side (D3).
    #[test]
    fn split_conserves(total in 0u64..1_000_000_000_000, height in 0u64..1_000_000) {
        let (m, s) = tnet_core::coinbase_split(total, height);
        prop_assert_eq!(m + s, total);
        prop_assert!(m >= total * 7 / 10);
        prop_assert!(s >= total * 3 / 10);
        prop_assert!(m <= total * 7 / 10 + 1);
        prop_assert!(s <= total * 3 / 10 + 1);
        let extra = total - total * 7 / 10 - total * 3 / 10;
        if height % 2 == 0 { prop_assert_eq!(m, total * 7 / 10 + extra); }
        else { prop_assert_eq!(s, total * 3 / 10 + extra); }
        let (cm, _cs) = coinbase_for(height);
        prop_assert_eq!(cm + _cs, reward_at(height));
    }

    /// Difficulty: the result is always inside the integer ladder bounds.
    /// With an exactly-ideal epoch schedule every epoch adjusts by zero, so
    /// the ladder stays at START_BITS for any height.
    #[test]
    fn difficulty_bounds_and_ideal_hold(h in 0u64..10_000_000) {
        let b = bits_for_height_v03(h, |x| x.saturating_mul(60));
        prop_assert!((1..=BITS_MAX).contains(&b), "bits {} out of [1,{}] at {}", b, BITS_MAX, h);
        prop_assert_eq!(b, START_BITS, "ideal schedule must not move the ladder at {}", h);
        let t = bits_for_height_v03(h, |x| x.saturating_mul(60));
        prop_assert_eq!(b, t, "determinism");
    }

    /// Merkle inclusion: every leaf index of any tree size verifies, and a
    /// single flipped bit in any leaf breaks verification.
    #[test]
    fn merkle_inclusion_and_tamper(
        n in 1usize..=64,
        idx_seed in 0usize..64,
        leaf_byte in any::<u8>(),
    ) {
        let leaves: Vec<[u8; 32]> = (0..n).map(|i| [i as u8; 32]).collect();
        let idx = idx_seed % n;
        let root = merkle_root(&leaves);
        let proof = merkle_proof(&leaves, idx).expect("path");
        prop_assert!(merkle_verify(&root, &leaves[idx], idx, &proof));
        let mut bad = leaves.clone();
        bad[idx][0] ^= 0x01;
        bad[idx][1] ^= leaf_byte;
        if bad[idx] != leaves[idx] {
            prop_assert!(!merkle_verify(&root, &bad[idx], idx, &proof), "tampered leaf verified");
        }
    }

    /// 34zP8b-D (ruling 2026-12-02): difficulty ladder transition
    /// continuity. Exactly ONE disturbed epoch timestamp moves the ladder
    /// by exactly one bit at that boundary, holds it through the disturbed
    /// epoch window, and steps it back at the next boundary (a fast window
    /// is followed by the mirror-slow one — one bit up, one bit down, no
    /// runaway). And whatever the schedule does — every epoch fast, every
    /// epoch slow — the clamp keeps the ladder inside [1, BITS_MAX].
    #[test]
    fn epoch_boundary_one_bit_then_back_and_clamped(
        m in 1u64..8u64,
        fast in prop::bool::ANY,
    ) {
        let e = EPOCH2_BLOCKS;
        let p = m * e; // the single disturbed timestamp point
        let ts = move |x: u64| {
            if x == p {
                if fast {
                    x * 60 / 4 // window ending at p runs 4x fast
                } else {
                    x * 60 * 4 // window ending at p runs 4x slow
                }
            } else {
                x * 60 // every other window is exactly ideal
            }
        };
        let bits = |h: u64| bits_for_height_v03(h, ts);
        let base = bits(p);
        prop_assert_eq!(base, START_BITS, "everything before the disturbed boundary is ideal at h={}", p);
        let bumped = bits(p + 1);
        let want = if fast { START_BITS + 1 } else { START_BITS - 1 };
        prop_assert_eq!(
            bumped,
            want.clamp(1, BITS_MAX),
            "one disturbed epoch = one bit step at h={}",
            p + 1
        );
        prop_assert_eq!(
            bits(p + e),
            want.clamp(1, BITS_MAX),
            "the step holds through the disturbed epoch window"
        );
        prop_assert_eq!(
            bits(p + e + 1),
            base,
            "the ladder steps back at the next epoch boundary"
        );
        // extremes: the clamp is the floor and the ceiling, whatever the
        // schedule does — all-fast climbs to BITS_MAX and stops, all-slow
        // descends to 1 and stops.
        let all_fast = |x: u64| if x == 0 { 0 } else { x / 4 };
        let all_slow = |x: u64| x.saturating_mul(240);
        for h in [1u64, 8 * e, 16 * e, 40 * e + 7] {
            let f = bits_for_height_v03(h, all_fast);
            let s = bits_for_height_v03(h, all_slow);
            prop_assert!(
                (1..=BITS_MAX).contains(&f) && (1..=BITS_MAX).contains(&s),
                "clamp broken at h={h}: fast {f} slow {s}"
            );
        }
    }
}
