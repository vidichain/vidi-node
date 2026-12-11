// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Zero-amount-send policy matrix: zero-amount sends from addresses with no balance
//! entry (audit finding).
//!
//! DECIDED (2026-11-19): **zero-amount sends stay accepted with today's
//! tx-level effects; the reject-at-admission option was rejected.** There is
//! no state change this round; the live-root semantics change activates together with
//! the fees/Forks table — once a registration fee prices every tx, zero
//! entries stop being free and the root formula stops witnessing them (a
//! coordinated-release change, see its contract below). The rejected option
//! stays in this file as the decision record.
//!
//! FLIPPED (2026-11-21): the live-root semantics landed in
//! `state_root_v03` and `FEES_ACTIVE` is now true — the
//! live-root test below is ACTIVE, and the former ACTIVE pin was flipped
//! to `pin_zero_sends_commit_tx_effects_but_the_live_root_stops_witnessing_them`
//! per the flip protocol.
//!
//! THE FINDING (behavior as it stands today, pinned ACTIVE below):
//! `StateV03::apply_single`'s SEND arm reads the sender balance with
//! `.unwrap_or(0)` and gates on `bal < amount`; for `amount == 0` that gate
//! is `0 < 0 == false`, so the tx proceeds into the entry-or-insert debit and
//! credit. A zero-amount SEND from an address with NO balance entry is
//! therefore ACCEPTED: a zero-valued Balances entry is minted for the sender
//! AND the recipient (plus a nonce and a first-spend registry entry), and
//! every zero-valued Balances entry contributes a permanent leaf to
//! `state_root_v03`. At observed free-signed-tx volumes this is a slow
//! consensus-state bloat channel (on the order of 90k zero leaves/day) that
//! anyone can drive for free.
//!
//! THE MATRIX — one ACTIVE pin + two candidate policies, both written as
//! fully-specified `#[ignore]`d tests. Choosing between them is a protocol
//! ruling; this file only makes the decision cheap:
//!
//! 1. `pin_current_zero_amount_send_mints_zero_balance_leaves` (ACTIVE) —
//!    pins today's behavior exactly (accepted, zero entries minted, root
//!    moved by the zero entries' own leaves). The day a policy lands, this
//!    test reds and is flipped DELIBERATELY in the same change.
//! 2. `policy_reject_zero_amount_sends` (#[ignore]) — the rejected
//!    candidate: reject zero-amount sends at the entry point. Full
//!    expected-behavior spec in its doc comment. The body builds the
//!    scenario, asserts only TODAY's preconditions, then returns before the
//!    policy assertions, which are written out and commented for activation.
//! 3. `policy_zero_entries_out_of_the_root_leaf_set` (#[ignore]) —
//!    the chosen policy: accept zero-amount sends but keep zero-valued
//!    entries out of the state-root leaf set. A ROOT-SEMANTICS change (see
//!    its doc comment for the coordinated-release obligations that implies).
//!    Same ignored shape as the rejected candidate.
//!
//! FLIP PROTOCOL when a ruling lands: activate the chosen candidate
//! (drop the `#[ignore]`, delete the early return, uncomment its asserted
//! block), flip the ACTIVE pin to the new behavior, and re-doc or remove the
//! rejected candidate (keep it as the decision record if cheap). The pin is
//! the contract; the candidates are the decision record.
//!
//! Everything here drives the real `StateV03::advance_block_v03` on the
//! genesis fee surface (base_fee 0, tx fee 0). Signatures are the node's
//! job; the state layer sees pre-verified txs, so dummy sigs are fine.

use tnet_core::keys;
use tnet_core::state_v03::{state_root_v03, state_root_v03_legacy, zero_addr, StateV03};
use tnet_core::v03::{addr_bytes_of_pk, BatchOp, TxV03, TX_KIND_BATCH, TX_KIND_SEND};

/// Synthetic address (ver byte + a repeated tag); the state layer never
/// inspects signatures or address provenance.
fn plain_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = tag;
    }
    a
}

/// The zero-amount tx shape: a zero-amount send, exactly what a free signed tx
/// carries (first spend with inline pk from a fresh address).
fn zero_send(from: [u8; 33], nonce: u64, to: [u8; 33], first_pk: Option<Vec<u8>>) -> TxV03 {
    TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from,
        nonce,
        fee: 0,
        to,
        amount: 0,
        ops: vec![],
        gov: None,
        first_pk,
        sig: vec![0u8; keys::SIG_LEN],
    }
}

fn keypair(seed: u8) -> Vec<u8> {
    let mut s = [0u8; 32];
    s[0] = seed;
    let (_sk, pk) = keys::keypair_from_seed(&s);
    pk
}

// ---------------- the ACTIVE pin (today's behavior) ----------------

/// ACTIVE PIN of the zero-value finding, so the behavior cannot drift silently:
/// a zero-amount send from an address with no balance entry is ACCEPTED,
/// mints zero-valued Balances entries for both sides, consumes a nonce,
/// registers the first-spend pk, and moves the state root BY THE ZERO
/// ENTRIES' OWN LEAVES (proved by pruning them: the root follows). It is
/// repeatable at will from the resulting zero entries — the volume behind
/// the daily bloat estimate. When either policy lands, this test is flipped
/// in the same change (see the FLIP PROTOCOL in the module docs).
#[test]
fn pin_zero_sends_commit_tx_effects_but_the_live_root_stops_witnessing_them() {
    let pk = keypair(0xA7);
    let from = addr_bytes_of_pk(&pk);
    let rcpt = plain_addr(0x71);
    let miner = plain_addr(0x72);
    let mut st = StateV03::default();
    let root_before = state_root_v03(&st);

    // (1) UNCHANGED tx-level effects: accepted from an unfunded address,
    // zero entries minted, nonce consumed, pk registered
    let tx = zero_send(from, 0, rcpt, Some(pk.clone()));
    st.advance_block_v03(1, miner, &[tx], 0, &[])
        .expect("the zero-amount send stays accepted (tx-level face untouched by the policy)");
    assert_eq!(
        st.balances.get(&from),
        Some(&0),
        "a zero-valued Balances entry is minted for the sender"
    );
    assert_eq!(
        st.balances.get(&rcpt),
        Some(&0),
        "a zero-valued Balances entry is minted for the recipient"
    );
    assert_eq!(st.nonces.get(&from), Some(&1), "the nonce is consumed");
    assert!(
        st.pubkeys.contains_key(&from),
        "the first-spend pk is registered (tx-level effects all commit)"
    );

    // (2) FLIPPED: the LIVE root no longer witnesses the
    // zero entries — pruning them returns the root to the pre-send value
    // (the root moved only by the nonce leaf). The LEGACY face still
    // witnesses them: that is exactly what the auditor's pre-activation
    // replay pins.
    let root_after = state_root_v03(&st);
    assert_ne!(root_after, root_before, "the nonce leaf moved the live root");
    let mut pruned = st.clone();
    pruned.balances.remove(&from);
    pruned.balances.remove(&rcpt);
    assert_eq!(
        state_root_v03(&pruned),
        root_after,
        "the live root holds no leaves for the zero-valued entries (it still holds the nonce leaf)"
    );
    assert_ne!(
        state_root_v03_legacy(&st),
        state_root_v03_legacy(&pruned),
        "the LEGACY face still witnesses the zero entries (frozen audit surface)"
    );

    // (3) repeatable at will — even from the zero entry just minted (the
    // same gate is `0 < 0 == false` against a zero-valued entry)
    let again = zero_send(from, 1, rcpt, None);
    st.advance_block_v03(2, miner, &[again], 0, &[])
        .expect("a repeat zero send from the zero-valued entry is accepted today too");
    assert_eq!(
        st.balances.len(),
        2,
        "no value ever moves: zero entries for two addresses is all the consensus state gains"
    );
}

// ---------------- the rejected candidate (ignored, decision record) ----------------

/// REJECTED CANDIDATE: reject zero-amount sends. (**REJECTED by the user
/// ruling of 2026-11-19** — kept verbatim as the decision record; the chosen
/// policy is below. Do not activate without a new ruling.)
///
/// Expected behavior once it is adopted:
/// 1. Any SEND with `amount == 0` — from a funded address, a zero-valued
///    entry, or an address with no entry at all — must reject with a typed
///    reason naming the zero-amount rule, leaving the state bitwise
///    unchanged: no balance entry minted or touched, NO nonce consumed, the
///    first-spend pk NOT registered, no burn booked. The check joins the
///    op-level checks (after weight/fee-floor/nonce/registry/fee-charge,
///    inside the same all-or-nothing projection).
/// 2. A batch carrying a zero-amount Send op must reject ATOMICALLY (one
///    bad op kills the whole batch, per the existing projection semantics),
///    so the sibling nonzero ops of that batch apply nothing either —
///    otherwise the bloat channel just moves into batches.
/// 3. Nonzero sends are untouched: every existing scenario and pin stays
///    green, and nothing about the root formula changes.
/// 4. Effect on the finding: the entry point closes — no new zero-valued
///    entries can be minted by txs, so the root stops accumulating the
///    ~90k-leaves/day surface. The ACTIVE pin
///    (`pin_current_zero_amount_send_mints_zero_balance_leaves`) must be
///    flipped in the same change; its first and third assertions will red.
#[test]
#[ignore = "policy candidate (reject zero-amount sends) - REJECTED by user ruling 2026-11-19; kept as the decision record"]
fn policy_reject_zero_amount_sends() {
    let pk = keypair(0xB7);
    let from = addr_bytes_of_pk(&pk);
    let rcpt = plain_addr(0x73);
    let miner = plain_addr(0x74);
    let mut st = StateV03::default();
    let root_before = state_root_v03(&st);

    // facet 1: the single zero-amount send from an unfunded address
    let tx = zero_send(from, 0, rcpt, Some(pk.clone()));
    let outcome = st.advance_block_v03(1, miner, &[tx], 0, &[]);
    assert!(
        outcome.is_ok(),
        "precondition under CURRENT rules: the facet-1 zero send is accepted (this flips to Err when the reject-at-admission policy lands)"
    );
    assert_eq!(
        st.balances.get(&from),
        Some(&0),
        "precondition: the sender zero entry is minted today"
    );
    assert_eq!(
        st.balances.get(&rcpt),
        Some(&0),
        "precondition: the recipient zero entry is minted today"
    );
    assert_ne!(
        state_root_v03(&st),
        root_before,
        "precondition: the root moved today"
    );

    // facet 2: a zero-amount Send op inside an otherwise-valid batch from a
    // FUNDED address (closing the "fund it and batch it" bypass)
    let pk_p = keypair(0xB8);
    let payer = addr_bytes_of_pk(&pk_p);
    st.balances.insert(payer, 100);
    let dry = plain_addr(0x76);
    let btx = TxV03 {
        htlc: None,
        kind: TX_KIND_BATCH,
        from: payer,
        nonce: 0,
        fee: 0,
        to: zero_addr(),
        amount: 0,
        ops: vec![
            BatchOp::Send { to: rcpt, amount: 10 },
            BatchOp::Send { to: dry, amount: 0 },
        ],
        gov: None,
        first_pk: Some(pk_p.clone()),
        sig: vec![0u8; keys::SIG_LEN],
    };
    let boutcome = st.advance_block_v03(2, miner, &[btx], 0, &[]);
    assert!(
        boutcome.is_ok(),
        "precondition under CURRENT rules: the batch with its zero-amount op is accepted"
    );
    assert_eq!(
        st.balances.get(&dry),
        Some(&0),
        "precondition: the batch minted the zero entry too"
    );

    // The policy assertions live below the return. Activate them if the
    // reject-at-admission policy is ever chosen (see the flip protocol in
    // the module docs).
    #[allow(clippy::needless_return)] // keep: the explicit return is the activation gate of the flip protocol
    return;

    // ---- ACTIVE IF THE REJECT-AT-ADMISSION POLICY IS CHOSEN (delete the `return;` above) ----
    // let err = outcome.expect_err("the zero-amount send must reject");
    // assert!(err.contains("zero"), "typed zero-amount rejection: {err}");
    // facet 1 leaves NOTHING behind:
    // assert_eq!(st.balances.get(&from), None, "no sender entry minted");
    // assert_eq!(st.balances.get(&rcpt), None, "no recipient entry minted");
    // assert_eq!(st.nonces.get(&from).copied().unwrap_or(0), 0, "no nonce burn");
    // assert!(!st.pubkeys.contains_key(&from), "the failed first spend registers nothing");
    // assert_eq!(state_root_v03(&st), root_before, "rejected txs leave the root untouched");
    // facet 2 rejects ATOMICALLY — the sibling 10-atom op applies nothing:
    // let berr = boutcome.expect_err("a batch carrying a zero-amount op must reject");
    // assert!(berr.contains("zero"), "typed zero-amount rejection: {berr}");
    // assert_eq!(st.balances.get(&payer), Some(&100), "no partial batch application");
    // assert_eq!(st.balances.get(&rcpt).copied().unwrap_or(0), 0, "the sibling op never applied");
    // assert_eq!(st.nonces.get(&payer).copied().unwrap_or(0), 0, "no nonce burn for the rejected batch");
}

// ---------------- the chosen policy (ignored: landed, kept for the record) ----------------

/// THE CHOSEN POLICY: accept zero-amount sends but keep zero-valued
/// entries OUT of the state-root leaf set. (**SELECTED by the user ruling of
/// 2026-11-19** — activation is DEFERRED until the fees/Forks table activates:
/// the registration fee prices every tx, and this root-semantics change then
/// stops the root from witnessing free zero entries. The test stays
/// `#[ignore]`d until that activation lands; the ACTIVE pin carries today's
/// behavior until then.)
///
/// Expected behavior once it is adopted:
/// 1. The zero-amount send itself stays ACCEPTED with today's tx-level
///    effects: nonce consumed, first-spend pk registered, the zero entries
///    written into the balance map (so repeat sends keep working).
/// 2. `state_root_v03` skips every zero-valued Balances entry: the root of
///    a state carrying zero entries equals the root of the same state with
///    those entries REMOVED, all other components equal. As scoped here the
///    change touches the Balances component only — Locked/Nonce/Escrow/etc.
///    leaves are untouched.
/// 3. THIS IS A ROOT-SEMANTICS CHANGE, not a tx-rule change: the state root
///    formula is consensus-visible and frozen for replay. Adopting it
///    carries the full coordinated-release obligations of any root-formula
///    change (spec table update, cross-implementation reconciliation, KAT /
///    root-pin refresh, and an explicit answer for HISTORICAL roots — roots
///    computed before the change witnessed zero entries that the new
///    formula would not).
/// 4. Consequence to accept explicitly: a later NONZERO credit to an
///    address holding a zero entry re-enters the leaf set (the root flips
///    back) — that is the intended semantics, and it is asserted below.
/// 5. The ACTIVE pin must be flipped in the same change: its prune
///    sensitivity assert (2) inverts — removing zero entries would no
///    longer move the root.
#[test]
fn policy_zero_entries_out_of_the_root_leaf_set() {
    let pk = keypair(0xC7);
    let from = addr_bytes_of_pk(&pk);
    let rcpt = plain_addr(0x77);
    let miner = plain_addr(0x78);
    let mut st = StateV03::default();

    // the tx-level behavior the policy keeps: accepted, effects committed
    let tx = zero_send(from, 0, rcpt, Some(pk.clone()));
    let outcome = st.advance_block_v03(1, miner, &[tx], 0, &[]);
    assert!(
        outcome.is_ok(),
        "precondition: the zero-amount send is accepted today AND stays accepted under the policy"
    );
    assert_eq!(
        st.nonces.get(&from),
        Some(&1),
        "precondition: tx-level effects commit today"
    );
    assert!(
        st.pubkeys.contains_key(&from),
        "precondition: registration commits today"
    );
    assert_eq!(
        st.balances.get(&from),
        Some(&0),
        "precondition: the zero entries exist in the map today"
    );

    // LANDED: the zero entries hold NO leaf — pruning
    // them leaves the root unchanged
    let root_with = state_root_v03(&st);
    let mut pruned = st.clone();
    pruned.balances.remove(&from);
    pruned.balances.remove(&rcpt);
    let root_pruned = state_root_v03(&pruned);
    assert_eq!(
        root_with, root_pruned,
        "zero-valued Balances entries contribute NO leaf to the state root"
    );
    // the pre-policy face still witnesses them (the auditor's frozen surface)
    assert_ne!(
        state_root_v03_legacy(&st),
        state_root_v03_legacy(&pruned),
        "the LEGACY face still witnesses the zero entries (frozen audit surface)"
    );

    // the explicit consequence: a nonzero credit re-enters the leaf set
    st.balances.insert(from, 1);
    assert_ne!(
        state_root_v03(&st),
        root_with,
        "a nonzero balance re-enters the leaf set (the root flips back)"
    );
}
