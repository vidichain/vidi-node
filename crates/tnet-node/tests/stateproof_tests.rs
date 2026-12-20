// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! D2 state-proof tests (module-first).
//!
//! tnet-node has no lib target (`autobins = false`), so the module under test
//! is included by path — the standard module-first compile surface. The total
//! bit-consistency gate is `merkle_root(&state_leaves_at(st, h)) ==
//! state_root_v03_at(st, h)` at the boundary heights (below the shipped draw
//! pin the plain mirror is the whole face; at/after it the A-case fifth leaf
//! folds in) on the empty state and on a synthetic state touching all
//! fifteen components; proof/verify exercise ONLY the tnet-core merkle
//! (`merkle_proof`/`merkle_verify`) through the stateproof wrappers.

#[path = "../src/stateproof.rs"]
mod stateproof;

use sha2::{Digest, Sha256};
use stateproof::{
    account_leaf, account_leaf_index, account_proof, balance_leaf, burned_leaf, escrow_leaf,
    escrow_leaf_index, fee_pool_leaf, gov_param_leaf, gov_proposal_leaf, gov_scheduled_leaf,
    locked_leaf, locked_since_leaf, nonce_leaf, pool_leaf, prove_account, prove_account_at,
    prove_escrow_entry, prove_escrow_entry_at, prove_unlocking_entry, prove_unlocking_entry_at,
    pubkey_leaf, sealed_leaf, slashed_leaf, slashed_vouch_leaf, state_leaves, state_leaves_at,
    state_leaves_legacy, unlocking_leaf, unlocking_leaf_index, verify_account_proof,
    verify_proof, AccountField, GOV_PARAM_KEYS,
};
use tnet_core::keys;
use tnet_core::state_v03::{state_root_v03_at, state_root_v03_legacy, StateLeafComp, StateV03};
use tnet_core::v03::{merkle_root, SealedRange, VERIFY_DRAW_HEIGHT};

/// The shipped draw pin, unwrapped once: the armed rows drive the boundary
/// at/after it (a retarget is a value edit on the same Some — the rows
/// re-derive from the constant).
fn armed_pin() -> u64 {
    VERIFY_DRAW_HEIGHT.expect("the draw pin ships armed")
}

fn fixed_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = tag;
    }
    a
}

fn fake_root(i: u64) -> [u8; 32] {
    Sha256::digest(i.to_le_bytes()).into()
}

/// Synthetic state touching ALL eleven components (tnet-core test style:
/// pub-field construction + fixed-style addresses). Traversal-position notes
/// inline are the canonical tag order (spec §2.5).
fn synthetic_state() -> StateV03 {
    let a1 = fixed_addr(0xA1);
    let a2 = fixed_addr(0xB2);
    let a3 = fixed_addr(0xC3);
    let a4 = fixed_addr(0xD4);
    let mut st = StateV03::default();
    // tag 1: balances (a1 < a2 < a3 in byte order); a3 is a zero-value leaf
    st.balances.insert(a1, 1_000);
    st.balances.insert(a2, 2_000);
    st.balances.insert(a3, 0);
    // tag 2: locked
    st.locked.insert(a1, 500);
    st.locked.insert(a3, 700);
    // tag 3: nonces
    st.nonces.insert(a1, 3);
    st.nonces.insert(a2, 9);
    // tag 4: unlocking, deliberately unsorted; two entries share addr a1 and
    // sort by amount (50 < 200) per the code's tuple sort
    st.unlocking.push((a3, 100, 50));
    st.unlocking.push((a1, 200, 30));
    st.unlocking.push((a1, 50, 99));
    // tags 5/6: scalars
    st.pool = 42;
    st.burned = 7;
    // tag 7: escrow — a1's entries are in stored order NOT sorted by credited
    // height (the structure walks stored Vec order)
    st.escrow.insert(a1, vec![(5, 111), (2, 222)]);
    st.escrow.insert(a4, vec![(3, 333)]);
    // tag 8: pubkeys
    st.pubkeys.insert(a1, vec![9u8; keys::PK_LEN]);
    st.pubkeys.insert(a2, vec![7u8; keys::PK_LEN]);
    // tag 9: sealed ranges (slice b: full prior face rides along, tree inputs
    // stay first/last/root)
    st.sealed_ranges.insert(
        a1,
        vec![
            SealedRange {
                first: 1,
                last: 2,
                block_root: fake_root(11),
                count: 2,
                sig: Vec::new(),
                pk: None,
            },
            SealedRange {
                first: 3,
                last: 4,
                block_root: fake_root(12),
                count: 2,
                sig: Vec::new(),
                pk: None,
            },
        ],
    );
    st.sealed_ranges.insert(
        a4,
        vec![SealedRange {
            first: 2,
            last: 3,
            block_root: fake_root(13),
            count: 2,
            sig: Vec::new(),
            pk: None,
        }],
    );
    // tag 10: slashing (0x01) + double-seal confiscation (0x02)
    st.slashed.insert(a2, (12_000, 70));
    st.slashed_double_seal.insert(a3, (5_000, 71));
    // counters are NOT in the root (see the fee_burned_total pin below)
    st.fee_burned_total = 3;
    // tags 13/14: one open proposal + one locked-since record
    let mut voters = std::collections::BTreeMap::new();
    voters.insert(a2, true);
    st.proposals.insert(
        [0x5Du8; 32],
        tnet_core::gov::GovProposal {
            param_id: 0,
            new_value: 2500,
            proposed_at: 500,
            deposit_from: a4,
            voters,
        },
    );
    st.locked_since.insert(a1, 400);
    // tag 15: one scheduled timelock entry
    st.scheduled.insert((900, 2), 4999);
    // tag 16: one vouch-equivocation confiscation
    st.slashed_vouch.insert((a3, 300), 777);
    st
}

/// Empty state: exactly six leaves (pool/burned/fee_pool at 0 + the three
/// GovParams leaves at the genesis values), root equals
/// `state_root_v03_at(default, 0)`, and the scalar leaves are individually pinned.
#[test]
fn empty_state_minimal_tree_and_root_bit_identical() {
    let st = StateV03::default();
    let leaves = state_leaves(&st);
    assert_eq!(
        leaves.len(),
        6,
        "empty state = pool + burned + fee_pool + the three GovParams leaves"
    );
    assert_eq!(leaves[0], pool_leaf(0));
    assert_eq!(leaves[1], burned_leaf(0));
    assert_eq!(leaves[2], fee_pool_leaf(0));
    // the genesis parameters are explicit leaves, in fixed-key order
    assert_eq!(leaves[3], gov_param_leaf(GOV_PARAM_KEYS[0], 1000));
    assert_eq!(leaves[4], gov_param_leaf(GOV_PARAM_KEYS[1], 1000));
    assert_eq!(leaves[5], gov_param_leaf(GOV_PARAM_KEYS[2], 0));
    assert_eq!(
        merkle_root(&leaves),
        state_root_v03_at(&st, 0),
        "bit-consistency on the empty state (the pre-pin face — the plain mirror is the whole tree below the pin)"
    );
    // the armed face: the fifth committed leaf folds its component scalar
    // even on the empty map (the empty map is itself committed) — the
    // mirror and the canonical root upgrade at the same single pin
    let pin = armed_pin();
    let armed = state_leaves_at(&st, pin);
    assert_eq!(armed.len(), 7, "the armed fold adds exactly the scalar leaf");
    assert_eq!(
        merkle_root(&armed),
        state_root_v03_at(&st, pin),
        "armed bit-consistency on the empty state"
    );
    // the scalars are provable too (idx 0..=5); beyond that fails closed
    let proof = prove_account(&st, AccountField::Balance, &fixed_addr(0xEE));
    assert!(proof.is_err(), "no accounts in the empty state");
    assert!(verify_proof(
        &state_root_v03_at(&st, 0),
        &account_proof(&leaves, 0).unwrap()
    ));
    let err = account_proof(&leaves, 6).unwrap_err();
    assert!(err.contains("out of range"), "{err}");
}

/// Full-component synthetic state: root equality is the bit-consistency gate;
/// per-component leaf spot checks pin every tag's key/value encoding.
/// a3's balance is ZERO — its leaf is EXCLUDED
/// (the live root has 22 leaves, not the legacy 23).
#[test]
fn synthetic_state_root_bit_identical_and_leaves_match_encodings() {
    let st = synthetic_state();
    let leaves = state_leaves(&st);
    // 2 balances (a3's zero balance holds no leaf under P2) + 2 locked
    // + 2 nonces + 3 unlocking + pool + burned + 3 escrow + 2 pubkeys
    // + 3 sealed + 1 slashed + 1 double-seal + fee_pool + 3 GovParams
    // + 1 proposal + 1 locked_since + 1 scheduled + 1 confiscation
    assert_eq!(leaves.len(), 29);
    assert_eq!(
        merkle_root(&leaves),
        state_root_v03_at(&st, 0),
        "TOTAL GATE: state_leaves folds to the pre-pin canonical root bitwise"
    );
    // the armed face: the fifth committed leaf folds its component scalar
    // (the synthetic state carries no trigger entries, so exactly one leaf
    // joins) — mirror and root agree at the pin too
    let pin = armed_pin();
    let armed = state_leaves_at(&st, pin);
    assert_eq!(armed.len(), 30, "the armed fold adds exactly the scalar leaf");
    assert_eq!(
        merkle_root(&armed),
        state_root_v03_at(&st, pin),
        "armed TOTAL GATE at the shipped pin"
    );
    // determinism of the mirror
    assert_eq!(leaves, state_leaves(&st));

    let a1 = fixed_addr(0xA1);
    let a2 = fixed_addr(0xB2);
    let a3 = fixed_addr(0xC3);
    let a4 = fixed_addr(0xD4);

    // generic leaf constructor == typed constructor (same canonical bytes)
    assert_eq!(
        account_leaf(StateLeafComp::Balances, &a1, 1_000),
        balance_leaf(&a1, 1_000)
    );

    // the zero balance is UNPROVABLE — no leaf, no index
    assert_eq!(
        account_leaf_index(&st, AccountField::Balance, &a3),
        None,
        "a zero balance is not a holding"
    );
    // and the two faces genuinely differ on this state (explicit P2 pin —
    // the pre-pin live face vs the legacy face)
    assert_ne!(state_root_v03_at(&st, 0), state_root_v03_legacy(&st));
    assert_eq!(
        merkle_root(&state_leaves_legacy(&st)),
        state_root_v03_legacy(&st),
        "the legacy mirror folds to the legacy root bitwise"
    );

    // tag 1 balances: a1/a2 only (byte order); a3's zero leaf is gone
    assert_eq!(account_leaf_index(&st, AccountField::Balance, &a1), Some(0));
    assert_eq!(account_leaf_index(&st, AccountField::Balance, &a2), Some(1));
    assert_eq!(leaves[0], balance_leaf(&a1, 1_000));
    assert_eq!(leaves[1], balance_leaf(&a2, 2_000));
    // tag 2 locked: base 2
    assert_eq!(account_leaf_index(&st, AccountField::Locked, &a1), Some(2));
    assert_eq!(account_leaf_index(&st, AccountField::Locked, &a3), Some(3));
    assert_eq!(leaves[2], locked_leaf(&a1, 500));
    assert_eq!(leaves[3], locked_leaf(&a3, 700));
    // tag 3 nonces: base 4
    assert_eq!(account_leaf_index(&st, AccountField::Nonce, &a1), Some(4));
    assert_eq!(account_leaf_index(&st, AccountField::Nonce, &a2), Some(5));
    assert_eq!(leaves[4], nonce_leaf(&a1, 3));
    assert_eq!(leaves[5], nonce_leaf(&a2, 9));
    // tag 4 unlocking: sorted (addr, amount, mature) -> (a1,50,99) (a1,200,30) (a3,100,50)
    assert_eq!(unlocking_leaf_index(&st, &a1, 99), Some(6));
    assert_eq!(unlocking_leaf_index(&st, &a1, 30), Some(7));
    assert_eq!(unlocking_leaf_index(&st, &a3, 50), Some(8));
    assert_eq!(leaves[6], unlocking_leaf(&a1, 50, 99));
    assert_eq!(leaves[7], unlocking_leaf(&a1, 200, 30));
    assert_eq!(leaves[8], unlocking_leaf(&a3, 100, 50));
    // tags 5/6 scalars at 9/10
    assert_eq!(leaves[9], pool_leaf(42));
    assert_eq!(leaves[10], burned_leaf(7));
    // tag 7 escrow: base 11, stored order within a1's Vec (h=5 before h=2)
    assert_eq!(escrow_leaf_index(&st, &a1, 5), Some(11));
    assert_eq!(escrow_leaf_index(&st, &a1, 2), Some(12));
    assert_eq!(escrow_leaf_index(&st, &a4, 3), Some(13));
    assert_eq!(leaves[11], escrow_leaf(&a1, 5, 111));
    assert_eq!(leaves[12], escrow_leaf(&a1, 2, 222));
    assert_eq!(leaves[13], escrow_leaf(&a4, 3, 333));
    // tag 8 pubkeys: base 14; value = sha256(pk)[..8] as u64 LE
    assert_eq!(account_leaf_index(&st, AccountField::Pubkey, &a1), Some(14));
    assert_eq!(account_leaf_index(&st, AccountField::Pubkey, &a2), Some(15));
    assert_eq!(leaves[14], pubkey_leaf(&a1, &[9u8; keys::PK_LEN]));
    assert_eq!(leaves[15], pubkey_leaf(&a2, &[7u8; keys::PK_LEN]));
    // tag 9 sealed: base 16, stored order
    assert_eq!(leaves[16], sealed_leaf(&a1, 1, 2, &fake_root(11)));
    assert_eq!(leaves[17], sealed_leaf(&a1, 3, 4, &fake_root(12)));
    assert_eq!(leaves[18], sealed_leaf(&a4, 2, 3, &fake_root(13)));
    // tag 10 slashed: 0x01 then 0x02 evidence at 19/20
    assert_eq!(leaves[19], slashed_leaf(0x01, &a2, 12_000, 70));
    assert_eq!(leaves[20], slashed_leaf(0x02, &a3, 5_000, 71));
    // tag 11 fee_pool at 21
    assert_eq!(leaves[21], fee_pool_leaf(0));
    // tag 12 GovParams at 22/23/24: the synthetic state keeps the
    // genesis parameter values — explicit leaves even at genesis
    assert_eq!(leaves[22], gov_param_leaf(GOV_PARAM_KEYS[0], 1000));
    assert_eq!(leaves[23], gov_param_leaf(GOV_PARAM_KEYS[1], 1000));
    assert_eq!(leaves[24], gov_param_leaf(GOV_PARAM_KEYS[2], 0));
    // tags 13/14 at 25/26: the proposal leaf carries the FULL 32B
    // commitment recomputed from the stored proposal
    let prop = st.proposals.get(&[0x5Du8; 32]).unwrap();
    assert_eq!(
        leaves[25],
        gov_proposal_leaf(
            &[0x5Du8; 32],
            &tnet_core::gov::gov_proposal_commitment(prop)
        )
    );
    assert_eq!(leaves[26], locked_since_leaf(&fixed_addr(0xA1), 400));
    // tag 15 at 27: the scheduled timelock entry
    assert_eq!(leaves[27], gov_scheduled_leaf(900, 2, 4999));
    // tag 16 at 28: the confiscation leaf
    assert_eq!(leaves[28], slashed_vouch_leaf(&fixed_addr(0xC3), 300, 777));
}

/// Structural finding pin: conservation counters (fee_burned_total here) are
/// NOT part of the state root — the proof surface covers account state only.
#[test]
fn counters_are_not_in_the_root() {
    let mut st = synthetic_state();
    let r = state_root_v03_at(&st, 0);
    st.fee_burned_total += 999;
    assert_eq!(
        state_root_v03_at(&st, 0),
        r,
        "fee_burned_total is a counter, not a leaf"
    );
}

/// Escrow walks stored Vec order (order-sensitive root), and the mirror stays
/// bit-consistent under BOTH stored orders.
#[test]
fn escrow_stored_order_is_canonical() {
    let st = synthetic_state();
    let a1 = fixed_addr(0xA1);
    let mut st2 = st.clone();
    let entries = st2.escrow.get_mut(&a1).unwrap();
    entries.reverse(); // [(2,222), (5,111)]
    assert_ne!(
        state_root_v03_at(&st2, 0),
        state_root_v03_at(&st, 0),
        "stored order participates in the root"
    );
    assert_eq!(
        merkle_root(&state_leaves(&st2)),
        state_root_v03_at(&st2, 0),
        "bit-consistency holds under the other stored order too"
    );
    assert_eq!(escrow_leaf_index(&st2, &a1, 2), Some(11), "h=2 now first");
}

/// Unlocking order-insensitivity: any insertion order of the same entries
/// yields the same root (the tuple sort is part of the canonical traversal).
#[test]
fn unlocking_insertion_order_irrelevant() {
    let a1 = fixed_addr(0xA1);
    let a3 = fixed_addr(0xC3);
    let mut s1 = StateV03::default();
    let mut s2 = StateV03::default();
    s1.unlocking.push((a1, 50, 99));
    s1.unlocking.push((a1, 200, 30));
    s1.unlocking.push((a3, 100, 50));
    s2.unlocking.push((a3, 100, 50));
    s2.unlocking.push((a1, 200, 30));
    s2.unlocking.push((a1, 50, 99));
    assert_eq!(state_root_v03_at(&s1, 0), state_root_v03_at(&s2, 0));
    assert_eq!(merkle_root(&state_leaves(&s1)), state_root_v03_at(&s1, 0));
}

/// Every account field and entry of the synthetic state: index -> leaf ==
/// typed encoding -> proof -> verify true (structured AND raw forms).
#[test]
fn every_account_proof_roundtrips() {
    let st = synthetic_state();
    // the proofs below ride the plain mirror — the pre-pin face
    let root = state_root_v03_at(&st, 0);
    let a1 = fixed_addr(0xA1);
    let a2 = fixed_addr(0xB2);
    let a3 = fixed_addr(0xC3);
    let a4 = fixed_addr(0xD4);

    let cases = [
        (AccountField::Balance, a1),
        (AccountField::Balance, a2),
        // a3's ZERO balance is deliberately absent from the list —
        // pinned separately below (no leaf, no index, no proof)
        (AccountField::Locked, a1),
        (AccountField::Locked, a3),
        (AccountField::Nonce, a1),
        (AccountField::Nonce, a2),
        (AccountField::Pubkey, a1),
        (AccountField::Pubkey, a2),
    ];
    // P2 pin: the zero balance is unprovable on the live face...
    assert_eq!(account_leaf_index(&st, AccountField::Balance, &a3), None);
    assert!(prove_account(&st, AccountField::Balance, &a3).is_err());
    // ...but the LEGACY face still proves it (the auditor's pre-activation
    // replay needs exactly this) — a3's zero leaf sits at legacy index 2
    let legacy_root = state_root_v03_legacy(&st);
    let legacy_leaves = state_leaves_legacy(&st);
    assert_eq!(
        legacy_leaves.len(),
        30,
        "the legacy face keeps the zero leaf (+ the gov leaves): live 29 + the zero balance"
    );
    assert_eq!(legacy_leaves[2], balance_leaf(&a3, 0));
    let legacy_proof = account_proof(&legacy_leaves, 2).unwrap();
    assert!(verify_proof(&legacy_root, &legacy_proof));
    for (field, addr) in cases {
        let idx = account_leaf_index(&st, field, &addr)
            .unwrap_or_else(|| panic!("index must resolve for {field:?}"));
        let proof = prove_account(&st, field, &addr)
            .unwrap_or_else(|e| panic!("prove must succeed for {field:?}: {e}"));
        assert_eq!(proof.index, idx);
        assert!(verify_proof(&root, &proof), "verify true for {field:?}");
        assert!(
            verify_account_proof(&root, &proof.leaf, proof.index, &proof.path),
            "raw-form verify true for {field:?}"
        );
    }
    // escrow entries and unlocking entries
    for (addr, ch) in [(a1, 5u64), (a1, 2u64), (a4, 3u64)] {
        let proof = prove_escrow_entry(&st, &addr, ch).unwrap();
        assert!(verify_proof(&root, &proof), "escrow ({addr:?}, {ch})");
        assert_eq!(proof.leaf, escrow_leaf(&addr, ch, if ch == 5 { 111 } else if ch == 2 { 222 } else { 333 }));
    }
    for (addr, mature, amount) in [(a1, 99u64, 50u64), (a1, 30u64, 200u64), (a3, 50u64, 100u64)] {
        let proof = prove_unlocking_entry(&st, &addr, mature).unwrap();
        assert!(verify_proof(&root, &proof), "unlocking ({addr:?}, {mature})");
        assert_eq!(proof.leaf, unlocking_leaf(&addr, amount, mature));
    }
    // proofs are deterministic
    let p = prove_account(&st, AccountField::Balance, &a1).unwrap();
    assert_eq!(p, prove_account(&st, AccountField::Balance, &a1).unwrap());

    // the armed world: the height-aware prover emits the SAME index (the
    // account fields are prefix-stable) and verifies against the armed
    // root — the pair upgrades at the same single pin
    let pin = armed_pin();
    let armed_root = state_root_v03_at(&st, pin);
    let armed_proof =
        prove_account_at(&st, AccountField::Balance, &a1, pin).unwrap();
    assert_eq!(armed_proof.index, p.index, "prefix-stable index");
    assert!(verify_proof(&armed_root, &armed_proof), "armed verify true");
    let armed_escrow = prove_escrow_entry_at(&st, &a1, 5, pin).unwrap();
    assert!(verify_proof(&armed_root, &armed_escrow), "armed escrow");
    let armed_unlock = prove_unlocking_entry_at(&st, &a1, 99, pin).unwrap();
    assert!(verify_proof(&armed_root, &armed_unlock), "armed unlocking");
}

/// Any single-byte tamper of leaf / path / root, and any index perturbation,
/// must fail verification — never silently pass.
#[test]
fn tampering_leaf_path_index_or_root_is_rejected() {
    let st = synthetic_state();
    let root = state_root_v03_at(&st, 0);
    let a2 = fixed_addr(0xB2);
    let proof = prove_account(&st, AccountField::Balance, &a2).unwrap();
    assert_eq!(proof.path.len(), 5, "28 leaves -> 5 sibling levels (padded to 32)");
    assert!(verify_proof(&root, &proof));

    // leaf: flip one bit
    let mut bad = proof.clone();
    bad.leaf[0] ^= 0x01;
    assert!(!verify_proof(&root, &bad));
    // leaf: flip one byte wholesale
    let mut bad = proof.clone();
    bad.leaf[17] = bad.leaf[17].wrapping_add(1);
    assert!(!verify_proof(&root, &bad));
    // path: flip one byte in the deepest sibling
    let mut bad = proof.clone();
    let last = bad.path.len() - 1;
    bad.path[last][5] ^= 0x80;
    assert!(!verify_proof(&root, &bad));
    // path: flip one byte in the shallowest sibling
    let mut bad = proof.clone();
    bad.path[0][0] ^= 0x01;
    assert!(!verify_proof(&root, &bad));
    // index: parity flip (wrong sibling side at the bottom level)
    let mut bad = proof.clone();
    bad.index ^= 1;
    assert!(!verify_proof(&root, &bad));
    // index: shift to a different leaf's position
    let mut bad = proof.clone();
    bad.index = (bad.index + 7) % 23;
    assert!(!verify_proof(&root, &bad));
    // root: flip one byte
    let mut bad_root = root;
    bad_root[31] ^= 0x01;
    assert!(!verify_proof(&bad_root, &proof));
    // a leaf of another state (empty) against this root
    let empty_proof = account_proof(&state_leaves(&StateV03::default()), 0).unwrap();
    assert!(!verify_proof(&root, &empty_proof));
    // raw form: same rejections
    assert!(!verify_account_proof(
        &root,
        &{
            let mut l = proof.leaf;
            l[9] ^= 0x10;
            l
        },
        proof.index,
        &proof.path,
    ));
}

/// Missing accounts / entries and out-of-range indexes are hard, explicit
/// errors — never silence, never a guessed proof.
#[test]
fn missing_accounts_fail_closed() {
    let st = synthetic_state();
    let unknown = fixed_addr(0xFF);
    let a3 = fixed_addr(0xC3);

    let err = prove_account(&st, AccountField::Balance, &unknown).unwrap_err();
    assert!(err.contains("missing account"), "{err}");
    assert_eq!(account_leaf_index(&st, AccountField::Balance, &unknown), None);
    // present elsewhere but absent in THIS field: a3 has balance/locked, no nonce
    let err = prove_account(&st, AccountField::Nonce, &a3).unwrap_err();
    assert!(err.contains("missing account"), "{err}");
    assert_eq!(account_leaf_index(&st, AccountField::Nonce, &a3), None);
    // entry-qualified lookups
    let a4 = fixed_addr(0xD4);
    let err = prove_escrow_entry(&st, &a4, 9).unwrap_err();
    assert!(err.contains("missing entry"), "{err}");
    let a2 = fixed_addr(0xB2);
    assert_eq!(unlocking_leaf_index(&st, &a2, 50), None);
    let err = prove_unlocking_entry(&st, &a2, 50).unwrap_err();
    assert!(err.contains("missing entry"), "{err}");
    // out-of-range / empty sequences
    let err = account_proof(&state_leaves(&st), 29).unwrap_err();
    assert!(err.contains("out of range"), "{err}");
    let err = account_proof(&[], 0).unwrap_err();
    assert!(err.contains("empty"), "{err}");
}

/// Minimal one-account state: seven leaves (balance + the four pre-gov
/// scalars + the three GovParams leaves), balance at index 0, path length 3.
#[test]
fn minimal_state_shape_and_path_length() {
    let a1 = fixed_addr(0xA1);
    let mut st = StateV03::default();
    st.balances.insert(a1, 777);
    let leaves = state_leaves(&st);
    assert_eq!(leaves.len(), 7);
    assert_eq!(account_leaf_index(&st, AccountField::Balance, &a1), Some(0));
    assert_eq!(leaves[0], balance_leaf(&a1, 777));
    let root = state_root_v03_at(&st, 0);
    assert_eq!(merkle_root(&leaves), root);
    let proof = prove_account(&st, AccountField::Balance, &a1).unwrap();
    assert_eq!(proof.path.len(), 3, "7 leaves -> three sibling levels (padded to 8)");
    assert!(verify_proof(&root, &proof));
    // the scalar leaves still prove; the address has no locked entry
    assert!(verify_proof(&root, &account_proof(&leaves, 1).unwrap()));
    assert!(prove_account(&st, AccountField::Locked, &a1).is_err());
}
