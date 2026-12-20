// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! P1c pin for the owner-pinned lifetime escalation table (doc 61 face 5,
//! phase-2 verifier redesign): the suspension length is a pure function of
//! the POST-INCREMENT lifetime trigger count, doubling per prior trigger
//! from 64 and stopping hard at the 4096 cap.
//!
//! This file compiles and runs against the sanctioned
//! [`tnet_core::v03::suspension_duration_for_triggers`] addition alone —
//! no fifth-leaf dependency — so it is green on the P1c tree before the
//! P1a/P1b fusion. The blind integration pins live in `p1c_ladder_pins.rs`
//! and the cross-tool lifetime drill in vidi-verify.

use tnet_core::v03::suspension_duration_for_triggers;

/// The pinned D(c) table: c=1..=8 -> 64, 128, 256, 512, 1024, 2048,
/// 4096, 4096 (the cap from the 7th trigger on), and the cap holds at
/// u64::MAX — no reachable lifetime count escapes it. Integer-only
/// derivation: `64 << min(c-1, 6)`, a bounded shift, no failure paths.
#[test]
fn suspension_duration_table_doubles_and_caps() {
    let want: [(u64, u64); 8] = [
        (1, 64),
        (2, 128),
        (3, 256),
        (4, 512),
        (5, 1024),
        (6, 2048),
        (7, 4096),
        (8, 4096),
    ];
    for (c, d) in want {
        assert_eq!(
            suspension_duration_for_triggers(c),
            d,
            "D({c}) must be {d}"
        );
    }
    assert_eq!(
        suspension_duration_for_triggers(u64::MAX),
        4096,
        "the cap holds at the lifetime count's own ceiling"
    );
}
