// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! D3 verification-cone tests (module-first).
//!
//! tnet-node has no lib target (`autobins = false`), so both modules under
//! test are included by path. The mandatory spine test walks the full cone —
//! synthetic state -> `state_root_v03_at` -> checkpoint -> per-entry proofs
//! -> verify — and the rest pin the fail-closed surface: the tamper matrix,
//! typed absent-account errors, and the multi-field batch with one bad
//! member. Fixtures follow the `stateproof_tests.rs` style (tnet-core
//! test-state construction, fixed-style addresses, no keys).

#[path = "../src/stateproof.rs"]
mod stateproof;
#[path = "../src/cone.rs"]
mod cone;

use cone::{
    prove_cone, prove_cone_at, prove_cone_batch, prove_cone_batch_at, verify_cone,
    verify_cone_batch, ConeCheckpoint, ConeClaim, ConeError, ConeField, ConeProof, ConeQuery,
};
use sha2::{Digest, Sha256};
use stateproof::state_leaves_at;
use tnet_core::keys;
use tnet_core::state_v03::{state_root_v03_at, StateV03};
use tnet_core::v03::{merkle_root, SealedRange};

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

/// Synthetic state touching ALL eleven components (same shape as the
/// `stateproof_tests.rs` fixture: pub-field construction, fixed-style
/// addresses, deliberately unsorted unlocking and stored-order escrow).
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
    // tag 9: sealed ranges (tree inputs stay first/last/root)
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
    // counters are NOT in the root
    st.fee_burned_total = 3;
    st
}

/// The checkpoint anchor of a state at a given height: the HEIGHT-AWARE
/// root (the face the header at that height commits — the pin-window
/// rebuild obligation rides the same single pin as the proofs, observer
/// ruling 2026-12-20).
fn checkpoint(st: &StateV03, height: u64) -> ConeCheckpoint {
    ConeCheckpoint { height, state_root: state_root_v03_at(st, height) }
}

/// THE spine: synthetic state -> state_root_v03 -> ConeCheckpoint -> prove
/// balance / nonce / pubkey / unlocking (plus escrow) for one address ->
/// verify each against the checkpoint -> all true. The verify side takes
/// ONLY (checkpoint, query, proof) — no state, no leaf sequence.
#[test]
fn end_to_end_leaf_proof_root_checkpoint_spine() {
    let st = synthetic_state();
    let cp = checkpoint(&st, 100);
    // bit-consistency: the checkpoint root is the canonical fold of the
    // height-aware leaf sequence (the proofs ride the same height)
    assert_eq!(cp.state_root, merkle_root(&state_leaves_at(&st, 100)));

    let a1 = fixed_addr(0xA1);

    // balance
    let q_bal = ConeQuery::balance(a1);
    let p_bal = prove_cone_at(&st, &q_bal, 100).expect("balance proof must build");
    assert_eq!(p_bal.claim, ConeClaim::Scalar(1_000));
    assert!(verify_cone(&cp, &q_bal, &p_bal), "balance entry verifies");

    // nonce
    let q_non = ConeQuery::nonce(a1);
    let p_non = prove_cone_at(&st, &q_non, 100).expect("nonce proof must build");
    assert_eq!(p_non.claim, ConeClaim::Scalar(3));
    assert!(verify_cone(&cp, &q_non, &p_non), "nonce entry verifies");

    // pubkey: the FULL key rides in the claim; the verifier recomputes the
    // leaf from it (D2 rule) without any state
    let q_pk = ConeQuery::pubkey(a1);
    let p_pk = prove_cone_at(&st, &q_pk, 100).expect("pubkey proof must build");
    assert_eq!(p_pk.claim, ConeClaim::Pubkey(vec![9u8; keys::PK_LEN]));
    assert!(verify_cone(&cp, &q_pk, &p_pk), "pubkey entry verifies");

    // unlocking entry (a1 sorts before a3; mature=30 -> amount 200)
    let q_unl = ConeQuery::unlocking(a1, 30);
    let p_unl = prove_cone_at(&st, &q_unl, 100).expect("unlocking proof must build");
    assert_eq!(p_unl.claim, ConeClaim::Unlocking { amount: 200, mature: 30 });
    assert!(verify_cone(&cp, &q_unl, &p_unl), "unlocking entry verifies");

    // escrow entry (stored order: credited=5 carries amount 111)
    let q_esc = ConeQuery::escrow(a1, 5);
    let p_esc = prove_cone_at(&st, &q_esc, 100).expect("escrow proof must build");
    assert_eq!(p_esc.claim, ConeClaim::Escrow { credited_height: 5, amount: 111 });
    assert!(verify_cone(&cp, &q_esc, &p_esc), "escrow entry verifies");

    // control: the same proofs against a DIFFERENT state's checkpoint all fail
    let other = ConeCheckpoint {
        height: cp.height,
        state_root: state_root_v03_at(&StateV03::default(), 100),
    };
    assert!(!verify_cone(&other, &q_bal, &p_bal), "foreign checkpoint -> false");
    assert!(!verify_cone(&other, &q_unl, &p_unl), "foreign checkpoint -> false");
}

/// Tamper matrix: every mutation must collapse to `false` — path node flip
/// (shallow and deep), leaf flip, claim inflation, index shift, a different
/// address's proof, cross-field reuse, qualifier mismatch, foreign checkpoint
/// root, tampered pubkey claim, and a degenerate empty-path proof (no panic).
#[test]
fn tamper_matrix_all_mutations_fail_closed() {
    let st = synthetic_state();
    let cp = checkpoint(&st, 7);
    let a1 = fixed_addr(0xA1);
    let a2 = fixed_addr(0xB2);

    let q = ConeQuery::balance(a1);
    let p = prove_cone_at(&st, &q, 7).unwrap();
    assert!(verify_cone(&cp, &q, &p));
    assert_eq!(p.path.len(), 5, "27 leaves -> 5 sibling levels (padded to 32)");

    // flip one byte in a shallow path node
    let mut bad = p.clone();
    bad.path[0][0] ^= 0x01;
    assert!(!verify_cone(&cp, &q, &bad), "shallow node flip");
    // flip one byte in the deepest path node
    let mut bad = p.clone();
    let last = bad.path.len() - 1;
    bad.path[last][7] ^= 0x80;
    assert!(!verify_cone(&cp, &q, &bad), "deep node flip");
    // flip one leaf byte
    let mut bad = p.clone();
    bad.leaf[3] ^= 0x40;
    assert!(!verify_cone(&cp, &q, &bad), "leaf flip");
    // inflate the claimed balance: recomputed leaf no longer matches
    let mut bad = p.clone();
    bad.claim = ConeClaim::Scalar(999_999);
    assert!(!verify_cone(&cp, &q, &bad), "claim inflation");
    // shift the index to another leaf's position
    let mut bad = p.clone();
    bad.index = (bad.index + 1) % 23;
    assert!(!verify_cone(&cp, &q, &bad), "index shift");
    // swap in ANOTHER address's proof for this query
    let other_proof = prove_cone_at(&st, &ConeQuery::balance(a2), 7).unwrap();
    assert!(!verify_cone(&cp, &q, &other_proof), "a2's proof is not a1's proof");
    // cross-field reuse: a balance proof checked as a nonce query
    assert!(!verify_cone(&cp, &ConeQuery::nonce(a1), &p), "wrong field");
    // qualifier mismatch: unlocking proof against a different mature height
    let p30 = prove_cone_at(&st, &ConeQuery::unlocking(a1, 30), 7).unwrap();
    assert!(!verify_cone(&cp, &ConeQuery::unlocking(a1, 99), &p30), "mature mismatch");
    // checkpoint root from a different state at the same height
    let mut stranger = StateV03::default();
    stranger.balances.insert(a2, 5);
    let foreign =
        ConeCheckpoint { height: cp.height, state_root: state_root_v03_at(&stranger, 7) };
    assert!(!verify_cone(&foreign, &q, &p), "foreign checkpoint");
    // tampered pubkey claim: any pk byte change recomputes a different leaf
    let ppk = prove_cone_at(&st, &ConeQuery::pubkey(a1), 7).unwrap();
    let mut bad = ppk.clone();
    match &mut bad.claim {
        ConeClaim::Pubkey(pk) => pk[0] ^= 0xff,
        _ => unreachable!("pubkey proof carries a pubkey claim"),
    }
    assert!(!verify_cone(&cp, &ConeQuery::pubkey(a1), &bad), "pk tamper");
    // degenerate proof (empty path): false, no panic
    let empty =
        ConeProof { claim: ConeClaim::Scalar(1_000), leaf: p.leaf, index: p.index, path: Vec::new() };
    assert!(!verify_cone(&cp, &q, &empty), "empty path -> false");
}

/// Absent accounts/entries are typed hard errors on the prove side — never a
/// panic, never a guessed proof.
#[test]
fn absent_accounts_fail_closed_typed() {
    let st = synthetic_state();
    let unknown = fixed_addr(0xFF);
    let a2 = fixed_addr(0xB2);
    let a3 = fixed_addr(0xC3);
    let a4 = fixed_addr(0xD4);

    // fully unknown address
    assert_eq!(
        prove_cone(&st, &ConeQuery::balance(unknown)),
        Err(ConeError::MissingAccount { addr: unknown, field: ConeField::Balance })
    );
    // present address but absent field: a3 has balance/locked, no nonce
    assert_eq!(
        prove_cone(&st, &ConeQuery::nonce(a3)),
        Err(ConeError::MissingAccount { addr: a3, field: ConeField::Nonce })
    );
    // entry-qualified misses keep the qualifier in the error
    assert_eq!(
        prove_cone(&st, &ConeQuery::unlocking(a2, 50)),
        Err(ConeError::MissingEntry { addr: a2, field: ConeField::Unlocking { mature: 50 } })
    );
    assert_eq!(
        prove_cone(&st, &ConeQuery::escrow(a4, 9)),
        Err(ConeError::MissingEntry {
            addr: a4,
            field: ConeField::Escrow { credited_height: 9 }
        })
    );
    // empty state: only the three scalar leaves exist; any account query errs
    let empty = StateV03::default();
    assert_eq!(
        prove_cone(&empty, &ConeQuery::pubkey(unknown)),
        Err(ConeError::MissingAccount { addr: unknown, field: ConeField::Pubkey })
    );
}

/// Multi-field cone: one account's balance + nonce + pubkey = three
/// independent proofs sharing the ONE checkpoint root. The batch round-trip
/// verifies; one tampered member fails the batch without panicking; a length
/// mismatch and a swapped order fail; the prove batch is all-or-nothing on a
/// missing member.
#[test]
fn multi_field_batch_roundtrip_and_isolation() {
    let st = synthetic_state();
    let cp = checkpoint(&st, 11);
    let a1 = fixed_addr(0xA1);
    let queries = vec![
        ConeQuery::balance(a1),
        ConeQuery::nonce(a1),
        ConeQuery::pubkey(a1),
    ];
    let proofs = prove_cone_batch_at(&st, &queries, 11).expect("batch prove must build");
    assert_eq!(proofs.len(), queries.len());
    // independent proofs: distinct canonical indexes against the shared root
    assert_ne!(proofs[0].index, proofs[1].index);
    assert_ne!(proofs[1].index, proofs[2].index);
    assert!(verify_cone_batch(&cp, &queries, &proofs), "batch round-trip");

    // one tampered member fails the whole batch, no panic
    let mut bad = proofs.clone();
    bad[1].path[0][0] ^= 0x01;
    assert!(!verify_cone_batch(&cp, &queries, &bad), "one bad member");
    // length mismatch
    assert!(!verify_cone_batch(&cp, &queries[..1], &proofs), "length mismatch");
    // proofs checked against the wrong queries (swapped order)
    let mut swapped = proofs.clone();
    swapped.swap(0, 1);
    assert!(!verify_cone_batch(&cp, &queries, &swapped), "swapped order");
    // all-or-nothing prove: one absent member -> the typed error for the batch
    let mut with_absent = queries.clone();
    with_absent.push(ConeQuery::locked(fixed_addr(0xFF)));
    assert_eq!(
        prove_cone_batch_at(&st, &with_absent, 11),
        Err(ConeError::MissingAccount {
            addr: fixed_addr(0xFF),
            field: ConeField::Locked
        })
    );
}
