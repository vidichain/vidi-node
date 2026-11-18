// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
//! Tx-signature precheck with same-block first-spend registration (Lane B,
//! 2026-11-18).
//!
//! The state machine's registry semantics (`tnet-core::state_v03::apply_tx`)
//! are PER-TX SEQUENTIAL within a block: each `apply_tx` registers its tx's
//! `first_pk` inside its own projection (registry-before-ops, §5 debt item ⑨
//! — registration happens before THIS tx's ops, so a self-funding first spend
//! works) and commits with `*self = proj` when the tx succeeds. A LATER tx in
//! the same block therefore spends, without an inline pk, from an address an
//! EARLIER tx of the same block just registered. The precheck used to resolve
//! pks against the pre-block snapshot only and rejected such blocks the state
//! machine accepts — a liveness bug.
//!
//! This module owns the precheck so the bin (`state_transition`) and the
//! integration tests compile the very same surface (the D2/E7 module-first
//! pattern). The registry view grows tx by tx, mirroring `apply_tx`:
//! - `first_pk` present: it verifies THIS tx's signature, and it registers
//!   `from` for the txs AFTER it — but only when the derived address matches
//!   `from`, the same guard `apply_tx` applies before registering (a
//!   mismatching first_pk registers nothing and dies in `advance_block_v03`).
//! - `first_pk` absent: resolve via the in-block overlay first, then the
//!   caller's pre-block registry; neither hit fails closed (SPEC-3), the same
//!   verdict `apply_tx` reaches for the same block shape.
//! Reverse order (the no-pk spend BEFORE the registering tx) is rejected here
//! exactly like `advance_block_v03` rejects it — order fidelity is the fix.

use std::collections::BTreeMap;
use tnet_core::keys;
use tnet_core::v03::{addr_bytes_of_pk, tx_sign_msg, TxV03};

/// Verify every tx signature of a block against `registered` (the pre-block
/// registry snapshot, `state.pubkeys` at the tip), with in-block first-spend
/// registrations applied in tx order. Pure: no state mutation, every failure
/// path returns Err.
pub fn verify_block_tx_signatures(
    registered: &BTreeMap<[u8; 33], Vec<u8>>,
    txs: &[TxV03],
) -> Result<(), String> {
    // In-block overlay: the registrations earlier txs of THIS block committed
    // (first pk wins per address, like `apply_tx`'s entry().or_insert_with()).
    let mut in_block: BTreeMap<[u8; 33], Vec<u8>> = BTreeMap::new();
    for t in txs {
        let pk = t
            .first_pk
            .clone()
            .or_else(|| in_block.get(&t.from).cloned())
            .or_else(|| registered.get(&t.from).cloned())
            .ok_or("tx spend from an unregistered address (no pk)")?;
        let msg = tx_sign_msg(t)?;
        if !keys::verify(&pk, &msg, &t.sig) {
            return Err("tx signature invalid".into());
        }
        // This tx's registration becomes visible to the txs AFTER it — and
        // only when the pk actually belongs to `from` (apply_tx's guard;
        // the mismatching case is rejected later by advance_block_v03, but
        // it must never feed the overlay).
        if let Some(pk) = &t.first_pk {
            if addr_bytes_of_pk(pk) == t.from {
                in_block.entry(t.from).or_insert_with(|| pk.clone());
            }
        }
    }
    Ok(())
}
