// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
//! Lane B: same-block first-spend registration — the tx-signature precheck
//! must match the state machine's registry semantics.
//!
//! Two surfaces are asserted against the SAME block shapes:
//! - the precheck `first_spend::verify_block_tx_signatures` (the module the
//!   bin's `state_transition` calls; included here by path because tnet-node
//!   has no lib target — the module-first pattern);
//! - the state machine `tnet_core::state_v03::StateV03::advance_block_v03`,
//!   the semantic authority. `apply_tx` there is PER-TX SEQUENTIAL: each tx
//!   registers its `first_pk` inside its own projection (registry-before-ops
//!   = before THIS tx's ops, §5 debt item ⑨) and commits with
//!   `*self = proj`, so a later tx of the same block sees the registration.
//!
//! Charter cases (dispatch 2026-11-18, "the state machine code is the
//! authority"):
//! 1. [first-spend with pk, same-address spend without pk] in one block —
//!    BOTH sides accept. This exact shape was rejected by the old
//!    snapshot-only precheck (liveness bug).
//! 2. Reverse order [no-pk spend, then the registering tx] — BOTH sides
//!    reject: per-tx order fidelity, not two-phase block-wide registration.
//!    Plus the guard rails: prior-block registrations still resolve, unknown
//!    no-pk spends still fail closed, tampered signatures still reject, and a
//!    mismatched first_pk registers nothing.

#[path = "../src/first_spend.rs"]
mod first_spend;

use first_spend::verify_block_tx_signatures;
use std::collections::BTreeMap;
use tnet_core::keys;
use tnet_core::state_v03::StateV03;
use tnet_core::v03::{addr_bytes_of_pk, tx_sign_msg, TxV03, TX_KIND_SEND};

/// Deterministic ML-DSA-87 key: seed byte -> (sk, pk) + the derived address.
struct TestKey {
    pk: Vec<u8>,
    sk: Vec<u8>,
    addr: [u8; 33],
}

fn key_from_seed(seed: u8) -> TestKey {
    let mut s = [0u8; 32];
    s[0] = seed;
    let (sk, pk) = keys::keypair_from_seed(&s);
    let addr = addr_bytes_of_pk(&pk);
    TestKey { pk, sk, addr }
}

/// Fixed-style address for recipients (they never need keys).
fn plain_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = tag;
    }
    a
}

/// A real ML-DSA-87-signed SEND tx from `k`. fee is 0 (fail-closed until
/// fees activate). The placeholder sig stays empty for signing —
/// tx_sign_msg's body encoding does not length-check the sig (the
/// encode-side witness writer does, and it is not in this path).
fn signed_send(k: &TestKey, nonce: u64, to: [u8; 33], amount: u64, first_pk: Option<Vec<u8>>) -> TxV03 {
    let mut t = TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from: k.addr,
        nonce,
        fee: 0,
        to,
        amount,
        ops: Vec::new(),
        gov: None,
        first_pk,
        sig: Vec::new(),
        challenge: None,
    };
    let msg = tx_sign_msg(&t).expect("tx sign msg");
    t.sig = keys::sign(&k.sk, &msg).expect("sign");
    t
}

/// Charter case 1: fund a fresh address, then in the SAME block it spends
/// with its first_pk (registering) and again WITHOUT a pk. The state machine
/// accepts (apply_tx commits each tx), so the precheck must accept too.
#[test]
fn same_block_register_then_spend_accepted_by_both_sides() {
    let funder = key_from_seed(0xF0);
    let spender = key_from_seed(0x5E);
    let recipient = plain_addr(0xC1);
    let other = plain_addr(0xC2);

    let txs = vec![
        // funder's own first spend registers the funder
        signed_send(&funder, 0, spender.addr, 500, Some(funder.pk.clone())),
        // the fresh address's first spend carries and registers its pk
        signed_send(&spender, 0, recipient, 300, Some(spender.pk.clone())),
        // same address, same block, nonce 1, NO pk: the case under test
        signed_send(&spender, 1, other, 100, None),
    ];

    // Precheck against the EMPTY pre-block registry: must accept.
    verify_block_tx_signatures(&BTreeMap::new(), &txs)
        .unwrap_or_else(|e| panic!("precheck must accept register-then-spend in one block: {e}"));

    // State machine (the semantic authority): must accept too.
    let mut st = StateV03::default();
    st.balances.insert(funder.addr, 1_000);
    st.advance_block_v03(1, plain_addr(0xEE), &txs, 0, &[])
        .unwrap_or_else(|e| panic!("state machine must accept register-then-spend: {e}"));
    assert!(st.pubkeys.contains_key(&spender.addr), "spender registered");
    assert_eq!(st.balances[&funder.addr], 500);
    assert_eq!(st.balances[&spender.addr], 100);
    assert_eq!(st.balances[&recipient], 300);
    assert_eq!(st.balances[&other], 100);
}

/// Charter case 2: reverse order — the no-pk spend comes FIRST, the
/// registering tx SECOND. apply_tx's per-tx registry rejects the first tx
/// (SPEC-3), and the precheck must say the same thing (order fidelity).
#[test]
fn reverse_order_spend_before_register_rejected_by_both_sides() {
    let spender = key_from_seed(0x5E);
    let recipient = plain_addr(0xC1);

    let txs = vec![
        signed_send(&spender, 0, recipient, 100, None),
        signed_send(&spender, 1, recipient, 50, Some(spender.pk.clone())),
    ];

    let pre = verify_block_tx_signatures(&BTreeMap::new(), &txs)
        .expect_err("precheck must reject a spend that precedes its registration");
    assert!(pre.contains("unregistered"), "precheck error: {pre}");

    let mut st = StateV03::default();
    st.balances.insert(spender.addr, 1_000);
    let err = st
        .advance_block_v03(1, plain_addr(0xEE), &txs, 0, &[])
        .expect_err("state machine must reject spend-before-register (SPEC-3)");
    assert!(err.contains("unregistered"), "state machine error: {err}");
}

/// A registration from a PRIOR block (present in the snapshot) still
/// resolves for no-pk spends, and a nobody-registered no-pk spend still
/// fails closed — the overlay must not replace the registry.
#[test]
fn pre_block_registry_resolves_and_unknown_fails_closed() {
    let spender = key_from_seed(0x5E);
    let stranger = key_from_seed(0x5A);
    let recipient = plain_addr(0xC1);

    let mut registered = BTreeMap::new();
    registered.insert(spender.addr, spender.pk.clone());

    let txs = vec![signed_send(&spender, 0, recipient, 100, None)];
    verify_block_tx_signatures(&registered, &txs)
        .unwrap_or_else(|e| panic!("precheck must resolve a prior-block registration: {e}"));

    let bad = vec![signed_send(&stranger, 0, recipient, 1, None)];
    let err = verify_block_tx_signatures(&registered, &bad)
        .expect_err("unregistered spend without pk must fail closed");
    assert!(err.contains("unregistered"), "{err}");
}

/// The fix must not loosen verification: a tampered signature rejects even
/// when the address was registered earlier in the same block.
#[test]
fn tampered_signature_still_rejected_behind_a_registration() {
    let spender = key_from_seed(0x5E);
    let recipient = plain_addr(0xC1);

    let mut txs = vec![
        signed_send(&spender, 0, recipient, 300, Some(spender.pk.clone())),
        signed_send(&spender, 1, recipient, 100, None),
    ];
    txs[1].sig[0] ^= 0x01;
    let err = verify_block_tx_signatures(&BTreeMap::new(), &txs)
        .expect_err("a tampered signature must reject");
    assert!(err.contains("signature invalid"), "{err}");
}

/// Defense in depth: a tx carrying ANOTHER key's pk (signed by that key's
/// owner, so the signature verifies) must not pollute the overlay — the
/// pk's true owner gets no free registration out of it. The state machine
/// rejects the impostor tx outright ("first-spend pk does not match the
/// from address"); the precheck's later rejection of the owner's no-pk
/// spend is the same block verdict.
#[test]
fn mismatched_first_pk_registers_nothing() {
    let owner = key_from_seed(0xA1);
    let impostor = key_from_seed(0xB2);

    let mut t = TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from: impostor.addr,
        nonce: 0,
        fee: 0,
        to: plain_addr(0xC1),
        amount: 1,
        ops: Vec::new(),
        gov: None,
        first_pk: Some(owner.pk.clone()),
        sig: Vec::new(),
        challenge: None,
    };
    let msg = tx_sign_msg(&t).expect("tx sign msg");
    t.sig = keys::sign(&owner.sk, &msg).expect("sign by the pk owner");

    let spend = signed_send(&owner, 0, plain_addr(0xC3), 7, None);
    let txs = vec![t, spend];

    let pre = verify_block_tx_signatures(&BTreeMap::new(), &txs)
        .expect_err("a mismatched first_pk must not validate the owner's own spend");
    assert!(pre.contains("unregistered"), "{pre}");

    let mut st = StateV03::default();
    st.balances.insert(impostor.addr, 100);
    st.balances.insert(owner.addr, 100);
    let err = st
        .advance_block_v03(1, plain_addr(0xEE), &txs, 0, &[])
        .expect_err("state machine must reject the mismatched first_pk");
    assert!(
        err.contains("does not match the from address"),
        "state machine error: {err}"
    );
}


/// DECIDED: the parallel precheck keeps both fail-closed
/// semantics — one bad signature anywhere in a full block still rejects the
/// whole block, and the discovery order (parallel chunks) never turns a
/// bad block good.
#[test]
fn parallel_path_rejects_one_bad_signature_in_a_full_block() {
    let mut txs = Vec::new();
    for i in 0..32u8 {
        let k = key_from_seed(0xB0u8.wrapping_add(i));
        txs.push(signed_send(&k, 0, plain_addr(i), 1, Some(k.pk.clone())));
    }
    // tamper exactly one signature among 32 good ones
    let victim = 17;
    assert!(!txs[victim].sig.is_empty());
    txs[victim].sig[0] ^= 0x01;
    let err = verify_block_tx_signatures(&BTreeMap::new(), &txs)
        .expect_err("one invalid signature must reject the whole block under parallelism");
    assert!(err.contains("signature invalid"), "typed reason: {err}");
    // the all-good twin block accepts through the same parallel path
    let mut good = Vec::new();
    for i in 0..32u8 {
        let k = key_from_seed(0xB0u8.wrapping_add(i));
        good.push(signed_send(&k, 0, plain_addr(i), 1, Some(k.pk.clone())));
    }
    verify_block_tx_signatures(&BTreeMap::new(), &good)
        .unwrap_or_else(|e| panic!("the all-good 32-tx block must accept under parallelism: {e}"));
}

/// Parallel-path edge shapes: the empty block (zero chunks) and the single-tx block
/// must stay trivially correct on the parallel path.
#[test]
fn parallel_path_handles_the_empty_and_single_tx_blocks() {
    assert!(
        verify_block_tx_signatures(&BTreeMap::new(), &[]).is_ok(),
        "empty block: trivial Ok, no chunk-size panic"
    );
    let k = key_from_seed(0xB1);
    let txs = vec![signed_send(&k, 0, plain_addr(0xD1), 1, Some(k.pk.clone()))];
    assert!(verify_block_tx_signatures(&BTreeMap::new(), &txs).is_ok());
}
