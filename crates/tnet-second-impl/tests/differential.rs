//! Differential tests (F1): the SAME tx sequence goes through
//! `tnet_core::state_v03::StateV03::advance_block_v03` (the reference) and the
//! naive fold (`tnet_second_impl::fold::fold_block`), block by block, and the
//! observable per-account projection (balance / locked / nonce / registered /
//! outstanding unlocking) plus the pool and fee_burned_total faces must match
//! after EVERY block — including blocks that are expected to FAIL.
//!
//! A mismatch aborts the test with both sides' values printed — that output is
//! the F1 finding. Parity across the whole sequence pins the fold's derived
//! rules to the reference's observable behavior.
//!
//! Funding note: there is no public "fund" API on either side, so initial
//! balances are seeded through the public state fields (exactly what the
//! reference crate's own public tests do, e.g. `spec3_registry_first_spend`).
//! Signatures are real ML-DSA-87 signatures over `v03::tx_sign_msg`, although
//! neither state-machine path verifies them (that is the node layer's job, as
//! the reference's own tests document). The two body-invalid txs in scenario A
//! cannot be signed (their bodies are rejected before a signature exists), so
//! they carry a dummy-length sig like the reference's own tests do.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

use tnet_core::keys;
use tnet_core::state_v03::StateV03;
use tnet_core::v03::{
    addr_bytes_of_pk, tx_sign_msg, BatchOp, TxV03, TX_KIND_BATCH, TX_KIND_LOCK, TX_KIND_SEND,
    TX_KIND_UNLOCK,
};
use tnet_second_impl::fold::{
    fold_block, full_proj_fold, full_proj_ref, proj_diff, FoldState, ZERO_ADDR,
};

struct Kp {
    sk: Vec<u8>,
    pk: Vec<u8>,
    addr: [u8; 33],
}

fn kp(tag: u8) -> Kp {
    let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
    let addr = addr_bytes_of_pk(&pk);
    Kp { sk, pk, addr }
}

fn signed(mut t: TxV03, signer: &Kp) -> TxV03 {
    t.sig = keys::sign(&signer.sk, &tx_sign_msg(&t).unwrap()).unwrap();
    t
}

fn dummy_sig(mut t: TxV03) -> TxV03 {
    t.sig = vec![1u8; keys::SIG_LEN];
    t
}

fn send(from: &Kp, to: [u8; 33], amount: u64, nonce: u64, first: bool) -> TxV03 {
    signed(
        TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from: from.addr,
            nonce,
            fee: 0,
            to,
            amount,
            ops: vec![],
            gov: None,
            first_pk: if first { Some(from.pk.clone()) } else { None },
            sig: vec![],
        },
        from,
    )
}

fn send_fee(from: &Kp, to: [u8; 33], amount: u64, nonce: u64, first: bool, fee: u64) -> TxV03 {
    let mut t = send(from, to, amount, nonce, first);
    t.fee = fee;
    // re-sign: fee is signed material
    signed(t, from)
}

fn lock(acct: &Kp, amount: u64, nonce: u64, first: bool) -> TxV03 {
    signed(
        TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_LOCK,
            from: acct.addr,
            nonce,
            fee: 0,
            to: ZERO_ADDR,
            amount,
            ops: vec![],
            gov: None,
            first_pk: if first { Some(acct.pk.clone()) } else { None },
            sig: vec![],
        },
        acct,
    )
}

fn unlock(acct: &Kp, amount: u64, nonce: u64, first: bool) -> TxV03 {
    signed(
        TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_UNLOCK,
            from: acct.addr,
            nonce,
            fee: 0,
            to: ZERO_ADDR,
            amount,
            ops: vec![],
            gov: None,
            first_pk: if first { Some(acct.pk.clone()) } else { None },
            sig: vec![],
        },
        acct,
    )
}

fn batch(from: &Kp, ops: Vec<BatchOp>, nonce: u64) -> TxV03 {
    signed(
        TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_BATCH,
            from: from.addr,
            nonce,
            fee: 0,
            to: ZERO_ADDR,
            amount: 0,
            ops,
            gov: None,
            first_pk: None,
            sig: vec![],
        },
        from,
    )
}

struct BlockSpec {
    label: &'static str,
    txs: Vec<TxV03>,
    expect_ok: bool,
}

/// Drive one block through BOTH implementations, compare outcome + projection.
/// `base_fee` is the header fee for every block of the scenario.
fn drive(
    rf: &mut StateV03,
    fd: &mut FoldState,
    h: u64,
    miner: [u8; 33],
    spec: &BlockSpec,
    base_fee: u64,
) {
    let r = rf.advance_block_v03(h, miner, &spec.txs, base_fee, &[]);
    let f = fold_block(fd, h, miner, &spec.txs, base_fee);
    match (&r, &f) {
        (Ok(()), Ok(())) | (Err(_), Err(_)) => {}
        (Ok(()), Err(fe)) => panic!(
            "F1 DIVERGENCE at block '{}' (h={h}): reference OK, fold rejected: {fe}",
            spec.label
        ),
        (Err(re), Ok(())) => panic!(
            "F1 DIVERGENCE at block '{}' (h={h}): reference rejected ({re}), fold OK",
            spec.label
        ),
    }
    let both_ok = r.is_ok();
    if both_ok != spec.expect_ok {
        let side = if both_ok { "both OK" } else { "both rejected" };
        let ref_err = match &r {
            Err(e) => e.as_str(),
            Ok(()) => "",
        };
        panic!(
            "test plan broken at block '{}' (h={h}): expected {}, got {side} (ref err: {ref_err})",
            spec.label, if spec.expect_ok { "ok" } else { "rejection" }
        );
    }
    let pr = full_proj_ref(rf);
    let pf = full_proj_fold(fd);
    if pr != pf {
        let shown_ref_err = match &r {
            Err(e) => format!(" (ref err: {e})"),
            Ok(()) => String::new(),
        };
        panic!(
            "F1 PROJECTION MISMATCH after block '{}' (h={h}){shown_ref_err}\n{}",
            spec.label,
            proj_diff(&pr, &pf)
        );
    }
}

/// Scenario A: 29-block mixed send/lock/unlock/batch sequence with first-spend
/// with/without pk, insufficient balance, nonce mismatch, maturity claims,
/// batch atomicity, zero-amount ops, and body-invalid txs.
#[test]
fn mixed_sequence_projection_parity() {
    let alice = kp(0xaa);
    let bob = kp(0xbb);
    let carol = kp(0xcc);
    let dave = kp(0xdd);
    let miner_kp = kp(0x11);
    let miner = miner_kp.addr;

    let mut rf = StateV03::default();
    let mut fd = FoldState::default();
    rf.balances.insert(alice.addr, 10_000);
    fd.fund(alice.addr, 10_000);

    let blocks: Vec<BlockSpec> = vec![
        // B1: first spend WITH pk (registered before ops), plain transfer
        BlockSpec {
            label: "B1 first-spend send with pk",
            txs: vec![send(&alice, bob.addr, 100, 0, true)],
            expect_ok: true,
        },
        // B2: later spend WITHOUT pk + lock + unlock (matures at h=12)
        BlockSpec {
            label: "B2 send no-pk, lock, unlock",
            txs: vec![
                send(&alice, bob.addr, 50, 1, false),
                lock(&alice, 200, 2, false),
                unlock(&alice, 50, 3, false),
            ],
            expect_ok: true,
        },
        // B3: ok send then INSUFFICIENT send -> block aborts after the first tx
        // (the failing amount must exceed alice's liquid balance comfortably —
        // staking income is per-block-budget scale after the 2026-11-18 staking fix, tiny at
        // these heights, so 200e12 still clears)
        BlockSpec {
            label: "B3 insufficient balance mid-block",
            txs: vec![
                send(&alice, bob.addr, 25, 4, false),
                send(&alice, bob.addr, 200_000_000_000_000, 5, false),
            ],
            expect_ok: false,
        },
        // B4: resend at the right nonce, fee-only tip wiring
        BlockSpec {
            label: "B4 resend with tip fee",
            txs: vec![send_fee(&alice, bob.addr, 25, 5, false, 777)],
            expect_ok: true,
        },
        // B5: ok send then NONCE MISMATCH (skip) -> abort after the first tx
        BlockSpec {
            label: "B5 nonce mismatch mid-block",
            txs: vec![
                send(&alice, bob.addr, 1, 6, false),
                send(&alice, bob.addr, 2, 8, false),
            ],
            expect_ok: false,
        },
        // B6: correct continuation
        BlockSpec {
            label: "B6 continuation send",
            txs: vec![send(&alice, bob.addr, 2, 7, false)],
            expect_ok: true,
        },
        // B7: bob's first spend WITH pk, then without, then a lock (bob joins
        // the staker set; floor rounding enters the pro-rata split)
        BlockSpec {
            label: "B7 bob first-spend, send, lock",
            txs: vec![
                send(&bob, carol.addr, 30, 0, true),
                send(&bob, carol.addr, 20, 1, false),
                lock(&bob, 33, 2, false),
            ],
            expect_ok: true,
        },
        // B8: carol's first spend WITHOUT pk -> unregistered, rejected
        BlockSpec {
            label: "B8 first spend without pk",
            txs: vec![send(&carol, alice.addr, 10, 0, false)],
            expect_ok: false,
        },
        // B9: carol's first spend WITH pk + a zero-amount lock in the SAME block
        // (registration from tx 1 must be visible to tx 2)
        BlockSpec {
            label: "B9 carol first-spend + zero lock",
            txs: vec![send(&carol, alice.addr, 10, 0, true), lock(&carol, 0, 1, false)],
            expect_ok: true,
        },
        // B10: dave zero-amount first-spend send (FC-7 regression face)
        BlockSpec {
            label: "B10 zero-amount first-spend send",
            txs: vec![send(&dave, alice.addr, 0, 0, true)],
            expect_ok: true,
        },
        // B11: empty block; alice's unlock (mature 12) not yet claimable
        BlockSpec {
            label: "B11 empty block pre-maturity",
            txs: vec![],
            expect_ok: true,
        },
        // B12: maturity claim (alice +50 back to balance)
        BlockSpec {
            label: "B12 maturity claim block",
            txs: vec![],
            expect_ok: true,
        },
        // B13: batch (send + lock under one atomic tx, fee tip)
        BlockSpec {
            label: "B13 batch send+lock",
            txs: vec![batch(
                &alice,
                vec![
                    BatchOp::Send {
                        to: bob.addr,
                        amount: 2,
                    },
                    BatchOp::Lock { amount: 10 },
                ],
                8,
            )],
            expect_ok: true,
        },
        // B14: first_pk of a DIFFERENT key -> mismatch, rejected
        BlockSpec {
            label: "B14 mismatched inline pk",
            txs: vec![send_first_pk_of(
                &carol,
                alice.addr,
                2,
                2,
                &dave,
            )],
            expect_ok: false,
        },
        // B15: unlock with a REDUNDANT inline pk on an already-registered address
        BlockSpec {
            label: "B15 unlock with redundant pk",
            txs: vec![unlock(&alice, 150, 9, true)],
            expect_ok: true,
        },
        // B16..B24: empty advances toward the second maturity (h=25)
        BlockSpec {
            label: "B16 empty",
            txs: vec![],
            expect_ok: true,
        },
        BlockSpec {
            label: "B17 empty",
            txs: vec![],
            expect_ok: true,
        },
        BlockSpec {
            label: "B18 empty",
            txs: vec![],
            expect_ok: true,
        },
        BlockSpec {
            label: "B19 empty",
            txs: vec![],
            expect_ok: true,
        },
        BlockSpec {
            label: "B20 empty",
            txs: vec![],
            expect_ok: true,
        },
        BlockSpec {
            label: "B21 empty",
            txs: vec![],
            expect_ok: true,
        },
        BlockSpec {
            label: "B22 empty",
            txs: vec![],
            expect_ok: true,
        },
        BlockSpec {
            label: "B23 empty",
            txs: vec![],
            expect_ok: true,
        },
        BlockSpec {
            label: "B24 empty",
            txs: vec![],
            expect_ok: true,
        },
        // B25: second maturity claim (alice +150)
        BlockSpec {
            label: "B25 second maturity claim",
            txs: vec![],
            expect_ok: true,
        },
        // B26: unlock beyond locked -> rejected
        BlockSpec {
            label: "B26 insufficient locked",
            txs: vec![unlock(&alice, 20, 10, false)],
            expect_ok: false,
        },
        // B27: send with a ZERO recipient -> body invalid, weight check fails
        // (cannot be signed; dummy sig like the reference's own tests use)
        BlockSpec {
            label: "B27 zero-recipient send (bad body)",
            txs: vec![dummy_sig(TxV03 {
                htlc: None,
                challenge: None,
                kind: TX_KIND_SEND,
                from: alice.addr,
                nonce: 10,
                fee: 0,
                to: ZERO_ADDR,
                amount: 5,
                ops: vec![],
                gov: None,
                first_pk: None,
                sig: vec![],
            })],
            expect_ok: false,
        },
        // B28: alice's nonce was NOT consumed by B26/B27 -> this passes
        BlockSpec {
            label: "B28 nonce survives failed txs",
            txs: vec![send(&alice, bob.addr, 7, 10, false)],
            expect_ok: true,
        },
        // B29: unlock carrying a recipient -> body invalid (dummy sig)
        BlockSpec {
            label: "B29 unlock with recipient (bad body)",
            txs: vec![dummy_sig(TxV03 {
                htlc: None,
                challenge: None,
                kind: TX_KIND_UNLOCK,
                from: alice.addr,
                nonce: 11,
                fee: 0,
                to: carol.addr,
                amount: 1,
                ops: vec![],
                gov: None,
                first_pk: None,
                sig: vec![],
            })],
            expect_ok: false,
        },
    ];

    for (i, spec) in blocks.iter().enumerate() {
        let h = (i + 1) as u64;
        drive(&mut rf, &mut fd, h, miner, spec, 0);
    }

    let pr = full_proj_ref(&rf);
    let pf = full_proj_fold(&fd);
    assert_eq!(pr, pf, "final projection parity, scenario A");
    println!(
        "scenario A: 29 blocks (7 expected-reject), {} projected accounts, projection parity",
        pr.accounts.len()
    );
}

/// send() variant whose inline pk belongs to a DIFFERENT key (first-spend
/// mismatch face, rule 2).
fn send_first_pk_of(from: &Kp, to: [u8; 33], amount: u64, nonce: u64, pk_owner: &Kp) -> TxV03 {
    signed(
        TxV03 {
            htlc: None,
            challenge: None,
            kind: TX_KIND_SEND,
            from: from.addr,
            nonce,
            fee: 0,
            to,
            amount,
            ops: vec![],
            gov: None,
            first_pk: Some(pk_owner.pk.clone()),
            sig: vec![],
        },
        from,
    )
}

/// Scenario B: nonzero base_fee — base charge burns, tip goes to the miner at
/// the coinbase step, and a fee below the charge rejects atomically.
#[test]
fn fee_wiring_base_fee_projection_parity() {
    let alice = kp(0x1a);
    let bob = kp(0x1b);
    let miner_kp = kp(0x1c);
    let miner = miner_kp.addr;

    let mut rf = StateV03::default();
    let mut fd = FoldState::default();
    // Mirror of the tnet-core fee fix (2026-12-10): the sender pays the fee, so the fund must
    // cover both 50,000 fees plus the transfer amounts comfortably
    rf.balances.insert(alice.addr, 1_000_000);
    fd.fund(alice.addr, 1_000_000);

    let blocks: Vec<BlockSpec> = vec![
        // S1: first spend with a generous fee -> base charge burns, tip lands
        BlockSpec {
            label: "S1 first spend with fee (tip wiring)",
            txs: vec![send_fee(&alice, bob.addr, 3, 0, true, 50_000)],
            expect_ok: true,
        },
        // S2: fee below the base charge -> rejected, nothing changes
        BlockSpec {
            label: "S2 fee below base charge",
            txs: vec![send_fee(&alice, bob.addr, 1, 1, false, 10)],
            expect_ok: false,
        },
        // S3: well-funded fee -> passes; the nonce was NOT consumed by S2
        BlockSpec {
            label: "S3 fee passes, nonce survives",
            txs: vec![send_fee(&alice, bob.addr, 1, 1, false, 50_000)],
            expect_ok: true,
        },
    ];
    for (i, spec) in blocks.iter().enumerate() {
        let h = (i + 1) as u64;
        drive(&mut rf, &mut fd, h, miner, spec, 7);
    }
    let pr = full_proj_ref(&rf);
    let pf = full_proj_fold(&fd);
    assert_eq!(pr, pf, "final projection parity, scenario B");
    // independent sanity on the fold side (rule 7): the miner's balance is the
    // two tips exactly, and both burns landed in fee_burned_total
    let tip_s1 = 50_000 - 7 * t_weight(&blocks[0].txs[0]);
    let tip_s3 = 50_000 - 7 * t_weight(&blocks[2].txs[0]);
    assert_eq!(pf.accounts.get(&miner).unwrap().balance, tip_s1 + tip_s3);
    let burn_s1 = 7 * t_weight(&blocks[0].txs[0]);
    let burn_s3 = 7 * t_weight(&blocks[2].txs[0]);
    assert_eq!(pf.fee_burned_total, burn_s1 + burn_s3);
    println!(
        "scenario B: 3 blocks (1 expected-reject), tips {} + {} = {}, burned {}, parity",
        tip_s1,
        tip_s3,
        tip_s1 + tip_s3,
        burn_s1 + burn_s3
    );
}

/// tx weight via the reference's own public fn (expected-value derivation in
/// the sanity asserts above).
fn t_weight(t: &TxV03) -> u64 {
    tnet_core::v03::tx_weight(t).unwrap()
}
