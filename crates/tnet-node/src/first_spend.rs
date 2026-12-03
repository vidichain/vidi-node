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
///
/// P-4 (batch 7, user ruling): the work splits into two phases so the
/// expensive part parallelizes without touching semantics.
///
/// - **Phase 1 — pk resolution, sequential.** The in-block overlay is
///   order-DEPENDENT by design (a later tx may spend from an address an
///   earlier tx of this block just registered), so resolution keeps tx
///   order. It is pure bookkeeping — BTreeMap lookups, microseconds at the
///   32-tx cap — never the bottleneck.
/// - **Phase 2 — signature checks, parallel.** Each check is a pure per-tx
///   predicate over the RESOLVED pk: order-independent, and the verdict is
///   fail-closed in any discovery order (any invalid signature rejects the
///   whole block with the same typed reason). `std::thread::scope` chunks
///   them across `min(available_parallelism, 8)` worker threads — NO new
///   dependency (zero-dep discipline; rayon/threadpool rejected), and a
///   single-parallelism machine gets one chunk = the old serial behavior,
///   no error, no special case.
pub fn verify_block_tx_signatures(
    registered: &BTreeMap<[u8; 33], Vec<u8>>,
    txs: &[TxV03],
) -> Result<(), String> {
    // Phase 1: resolve pks in tx order (the overlay grows exactly like the
    // state machine's per-tx registry; first pk wins per address).
    let mut resolved: Vec<(&TxV03, Vec<u8>)> = Vec::with_capacity(txs.len());
    let mut in_block: BTreeMap<[u8; 33], Vec<u8>> = BTreeMap::new();
    for t in txs {
        let pk = t
            .first_pk
            .clone()
            .or_else(|| in_block.get(&t.from).cloned())
            .or_else(|| registered.get(&t.from).cloned())
            .ok_or("tx spend from an unregistered address (no pk)")?;
        resolved.push((t, pk));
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
    // Phase 2: parallel signature verification over the resolved pks.
    let threads = std::thread::available_parallelism()
        .map(std::num::NonZero::get)
        .unwrap_or(1)
        .min(8)
        .max(1)
        .min(resolved.len().max(1));
    // div_ceil with a floor of 1: an empty block yields one empty chunk and
    // an Ok verdict without ever calling chunks() with zero.
    let chunk_size = resolved.len().div_ceil(threads).max(1);
    std::thread::scope(|s| -> Result<(), String> {
        let mut handles = Vec::with_capacity(threads);
        for chunk in resolved.chunks(chunk_size) {
            handles.push(s.spawn(move || -> Result<(), String> {
                for (t, pk) in chunk {
                    let msg = tx_sign_msg(t)?;
                    if !keys::verify(pk, &msg, &t.sig) {
                        return Err("tx signature invalid".into());
                    }
                }
                Ok(())
            }));
        }
        for h in handles {
            h.join().map_err(|_| "signature verify worker panicked")??;
        }
        Ok(())
    })
}
