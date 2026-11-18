//! tnet-second-impl — F1 "second implementation" of the v0.3 state machine.
//!
//! An independently derived, deliberately naive per-account state machine (naive
//! fold) for the v0.3 tx semantics, plus differential tests that feed the SAME tx
//! sequence through both this fold and `tnet_core::state_v03::StateV03`'s public
//! `advance_block_v03` path, then compare the observable per-account projection
//! (balance / locked / nonce / registered / outstanding unlocking). A mismatch is
//! a finding: it localizes an implementation defect or an underspecified semantic
//! in the reference. Finding nothing is also a result — it pins the derived rules
//! to the reference's observable behavior.
//!
//! # Independence (what "second implementation" means here)
//!
//! The RULES were re-derived from public material only: module-level doc comments
//! (tx.rs, state_v03.rs), public API docs (`TxV03`, `BatchOp`, `coinbase_for`,
//! `reward_at`, `stake::MATURITY`, `stake::STAKE_PER_BLOCK`), and the crate's own
//! public unit tests (SPEC-3 registry first-spend, SPEC-4 batch atomicity, fee
//! atomicity, the FC-7 zero-amount regression). The internal function bodies of
//! `state_v03.rs` were not copied; the data shape is deliberately different
//! (`HashMap<[u8;33], AccountState>` with per-account fields vs. the reference's
//! global `BTreeMap`s). The tx INPUT language is necessarily shared (`TxV03`,
//! `BatchOp`) — differential testing requires that both implementations accept the
//! same tx sequence.
//!
//! # Rule → derivation source (each fold rule cites its public basis)
//!
//! See `fold` module docs for the per-rule table.
//!
//! # Scope (this round)
//!
//! IN: send / lock / unlock / batch balance+nonce transfers, registry first-spend,
//! fee wiring (base burn + tip), unlock maturity claims, coinbase staking income
//! (pro-rata over `STAKE_PER_BLOCK`) — everything observable in the per-account
//! balance/nonce/registered projection.
//!
//! OUT (TODO, tracked in the repo's F1 progress doc): escrow face (miner coinbase
//! share, burn sweep, SPEC-2 conservation), seal releases / sealed ranges / C3
//! first-seal registration, double-seal confiscation and slashing, vouches,
//! signature verification (both sides treat txs as pre-verified — that is the
//! node layer's job; `advance_block_v03` assumes it too).
//!
//! # Crate layout
//!
//! Standalone on purpose: NOT a member of the vidi-node workspace, own empty
//! `[workspace]` table, builds from its own directory with its own `target/`.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

pub mod fold;
