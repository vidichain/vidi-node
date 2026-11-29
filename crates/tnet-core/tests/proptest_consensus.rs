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
    REWARD_DECAY, REWARD_R0, REWARD_RAMP, REWARD_TAIL,
};
use tnet_core::{BITS_MAX, START_BITS};

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// Emission: the ramp rides its exact design line (linear 0->R0) and
    /// never exceeds R0; the decay is monotone non-increasing with the tail
    /// as its floor. The tail is the decay-era floor, not a ramp bound: the
    /// ramp legitimately starts below it and crosses the tail level at
    /// h = 4,320 (the EM-1 KAT pins reward_at(1) = 11_574_074 < REWARD_TAIL).
    /// The domain starts at 1, reward_at's own contract: height 0 (genesis)
    /// has no coinbase and reward_at is "consulted for h >= 1" (v03.rs) —
    /// reward_at(0) is the designed zero, not a tail violation. h = 0 would
    /// also underflow the h - 1 in the monotone branch below.
    #[test]
    fn emission_shape(h in 1u64..(REWARD_DECAY * 2)) {
        let r = reward_at(h);
        let r0 = reward_at(REWARD_RAMP - 1);
        if h < REWARD_RAMP {
            prop_assert_eq!(r, REWARD_R0 * h / REWARD_RAMP, "ramp off the design line at {}", h);
            prop_assert!(r <= r0);
        } else {
            prop_assert!(r >= REWARD_TAIL, "reward below tail at {}: {}", h, r);
            prop_assert!(r <= reward_at(REWARD_RAMP));
            if h > REWARD_RAMP {
                prop_assert!(reward_at(h) <= reward_at(h - 1), "decay not monotone at {}", h);
            }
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
        prop_assert!(b >= 1 && b <= BITS_MAX, "bits {} out of [1,{}] at {}", b, BITS_MAX, h);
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
}
