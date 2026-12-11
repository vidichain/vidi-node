// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! F1 differential scenarios. Every test drives real tnet-core
//! `StateV03::advance_block_v03` transitions through the [`DiffHarness`],
//! which reconciles account-by-account against the independent shadow model
//! and checks the global supply conservation identity before and after every
//! transition. Expectations are integer-exact; any divergence panics with a
//! per-account report.
//!
//! Scenario map:
//! - `s0_model_kat` — the shadow schedule reproduces the published emission KATs
//! - `s1_escrow_release_and_burn` — escrow claimed/burned counters, window boundary
//! - `s2_in_block_double_seal_slash` — in-block evidence, confiscation, unlocking survives
//! - `s2b_cross_block_double_seal_offender_slash` — validate_seal verdict path, offender
//!   slash before the advance, record overwrite + burn accumulation on re-slash
//! - `s3_stake_maturity_schedule` — unlocking schedule; nothing early; same-block spend
//! - `s4_batch_failure_atomicity` — per-tx commit, first-failure abort, projection discard
//! - `s5_first_spend_same_block` — body-order execution, same-block first spends,
//!   release-before-txs, coinbase-after-txs
//! - `s6_per_block_coinbase_stake_budget` — the P0 semantics with exact per-block numbers
//! - `s7_conservation_long_mixed_run` — every-height mixed run, all counters exact
//! - `s8_unlock_failure_paths_fail_closed` — BUG-1 fix coverage: zero-amount /
//!   no-locked-entry / over-unlock all typed-Err on BOTH sides, state bitwise
//!   unchanged, no nonce burn; the corrected unlock then goes through
//! - `s9_fee_charged_not_minted` — BUG-2 fix coverage: the fee-active round
//!   (sender pays amount+fee, base charge burns, tip is miner income, global
//!   conservation; undercharged and unaffordable fees reject cleanly)
//! - `s10_fee_makes_valid_send_fail` — fee+amount past the balance rejects,
//!   state unchanged, nonce not burned; fee == base charge (tip 0) suffices
//! - `s11_unlock_happy_schedule_after_fix` — the fixed unlock happy path:
//!   lock h2, unlock h3, maturity h3+MATURITY, claim lands exactly there and
//!   is spendable the same block
//! - `s12_tip_destroyed_when_a_later_tx_aborts_the_block` — #[ignore]d
//!   EMPIRICAL reproduction of the dormant tip-destruction defect (Finding
//!   C, see the crate docs): a fee-carrying tx commits, a later tx aborts
//!   the block, the committed tip is destroyed, and global conservation is
//!   off by EXACTLY the tip; real and shadow agree on the defect

use f1_diff::{coinbase_for, shadow_tx_weight, DiffHarness, MATURITY};
use tnet_core::keys;
use tnet_core::state_v03::zero_addr;
use tnet_core::v03::{
    addr_bytes_of_pk, merkle_root, seal_leaf, sign_seal, tx_weight, validate_seal, BatchOp,
    SealCtx, SealRelease, SealV03, SealVerdict, SealedRange, TxV03, TX_KIND_BATCH,
    TX_KIND_LOCK, TX_KIND_SEND, TX_KIND_UNLOCK,
};

// ---------------- helpers ----------------

fn fake_hash(i: u64) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(&i.to_le_bytes());
    h
}

/// Synthetic address (ver byte + a repeated tag); fine for the state layer,
/// which never inspects signatures.
fn fixed_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = tag;
    }
    a
}

fn send_tx(
    from: [u8; 33],
    nonce: u64,
    to: [u8; 33],
    amount: u64,
    first_pk: Option<Vec<u8>>,
) -> TxV03 {
    send_tx_fee(from, nonce, to, amount, 0, first_pk)
}

/// Fee-carrying send (for the fee-active scenarios).
fn send_tx_fee(
    from: [u8; 33],
    nonce: u64,
    to: [u8; 33],
    amount: u64,
    fee: u64,
    first_pk: Option<Vec<u8>>,
) -> TxV03 {
    TxV03 {
        htlc: None,
        kind: TX_KIND_SEND,
        from,
        nonce,
        fee,
        to,
        amount,
        ops: vec![],
        gov: None,
        first_pk,
        sig: vec![0u8; keys::SIG_LEN],
    }
}

fn lock_tx(from: [u8; 33], nonce: u64, amount: u64, first_pk: Option<Vec<u8>>) -> TxV03 {
    TxV03 {
        htlc: None,
        kind: TX_KIND_LOCK,
        from,
        nonce,
        fee: 0,
        to: zero_addr(),
        amount,
        ops: vec![],
        gov: None,
        first_pk,
        sig: vec![0u8; keys::SIG_LEN],
    }
}

fn unlock_tx(from: [u8; 33], nonce: u64, amount: u64, first_pk: Option<Vec<u8>>) -> TxV03 {
    TxV03 {
        htlc: None,
        kind: TX_KIND_UNLOCK,
        from,
        nonce,
        fee: 0,
        to: zero_addr(),
        amount,
        ops: vec![],
        gov: None,
        first_pk,
        sig: vec![0u8; keys::SIG_LEN],
    }
}

fn batch_tx(from: [u8; 33], nonce: u64, first_pk: Option<Vec<u8>>, ops: Vec<BatchOp>) -> TxV03 {
    TxV03 {
        htlc: None,
        kind: TX_KIND_BATCH,
        from,
        nonce,
        fee: 0,
        to: zero_addr(),
        amount: 0,
        ops,
        gov: None,
        first_pk,
        sig: vec![0u8; keys::SIG_LEN],
    }
}

fn op_send(to: [u8; 33], amount: u64) -> BatchOp {
    BatchOp::Send { to, amount }
}

/// A pre-validated release verdict, built directly (the state layer consumes
/// verdicts; seal validation itself is covered by s2b through the real
/// `validate_seal` path).
fn rel(miner: [u8; 33], first: u64, last: u64, root: u64, pk: Option<Vec<u8>>) -> SealRelease {
    SealRelease {
        miner_addr: miner,
        first,
        last,
        block_root: fake_hash(root),
        registered_pk: pk,
        count: (last - first + 1) as u32,
        sig: vec![],
    }
}

// ---------------- s0: the model's own schedule ----------------

/// The shadow model's emission/split re-derivation must reproduce the
/// published point KATs before any differential runs against it.
#[test]
fn s0_model_kat() {
    assert_eq!(f1_diff::reward_at(0), 0);
    assert_eq!(f1_diff::reward_at(1), 50_000_000_000);
    assert_eq!(f1_diff::reward_at(43_200), 50_000_000_000);
    assert_eq!(f1_diff::reward_at(129_600), 50_000_000_000);
    assert_eq!(f1_diff::reward_at(129_601), 49_999_993_415);
    assert_eq!(f1_diff::reward_at(6_832_800), 5_853_530_032);
    assert_eq!(f1_diff::reward_at(6_962_399), 5_000_006_586);
    assert_eq!(f1_diff::reward_at(6_962_400), 5_000_000_000);
    // split at the flat R0: 70/30 lands exact, so the parity remainder is idle
    assert_eq!(coinbase_for(1), (35_000_000_000, 15_000_000_000), "70/30 exact at R0");
    assert_eq!(coinbase_for(2), (35_000_000_000, 15_000_000_000), "70/30 exact at R0");
    assert_eq!(
        coinbase_for(1).0 + coinbase_for(1).1,
        f1_diff::reward_at(1),
        "split conserves the reward"
    );
}

// ---------------- s1: escrow release and burn ----------------

#[test]
fn s1_escrow_release_and_burn() {
    let (_sk, pk_m) = keys::keypair_from_seed(&[0xa1; 32]);
    let m = addr_bytes_of_pk(&pk_m);
    let rcpt = fixed_addr(0x0b);
    let mut hz = DiffHarness::new();

    // heights 1..=4 mined by m: four escrow entries, zero spendable balance
    for h in 1..=4 {
        hz.advance(h, m, &[], &[], "s1").unwrap();
    }
    let (m1, _) = coinbase_for(1);
    let (m2, _) = coinbase_for(2);
    let (m3, _) = coinbase_for(3);
    let (m4, _) = coinbase_for(4);
    assert_eq!(hz.actual.escrow.get(&m).unwrap().len(), 4);
    assert_eq!(hz.actual.balances.get(&m).copied().unwrap_or(0), 0);
    assert_eq!(hz.actual.escrow_claimed, 0);
    assert_eq!(hz.actual.escrow_burned, 0);

    // the first seal carries the pk: the release registers the miner and pays
    // out exactly the entries inside [1, 2]
    hz.advance(5, m, &[], &[rel(m, 1, 2, 11, Some(pk_m.clone()))], "s1").unwrap();
    assert_eq!(hz.actual.escrow_claimed, m1 + m2);
    assert_eq!(hz.actual.balances.get(&m), Some(&(m1 + m2)));
    assert_eq!(
        hz.actual.pubkeys.get(&m).map(|v| v.as_slice()),
        Some(pk_m.as_slice()),
        "first seal registers the pk"
    );
    let stored = &hz.actual.sealed_ranges.get(&m).unwrap()[0];
    assert_eq!((stored.first, stored.last), (1, 2));
    assert_eq!(stored.block_root, fake_hash(11));
    // unreleased entries remain: heights 3, 4 plus today's fresh entry 5
    let entries = hz.actual.escrow.get(&m).unwrap();
    assert_eq!(
        entries,
        &vec![(3, m3), (4, m4), (5, coinbase_for(5).0)],
        "escrow keeps unclaimed entries and today's coinbase"
    );

    // burn boundary: an entry burns when age strictly exceeds W=64.
    // eh=3 survives h=67 (age 64) and burns at h=68 (age 65).
    for h in 6..=67 {
        hz.advance(h, m, &[], &[], "s1").unwrap();
    }
    assert_eq!(hz.actual.escrow_burned, 0, "boundary: age == W still outstanding");
    hz.advance(68, m, &[], &[], "s1").unwrap();
    assert_eq!(hz.actual.escrow_burned, m3);
    hz.advance(69, m, &[], &[], "s1").unwrap();
    assert_eq!(hz.actual.escrow_burned, m3 + m4);

    // released funds are plain spendable balance
    let send = send_tx(m, 0, rcpt, 1_000_000, None);
    hz.advance(70, m, &[send], &[], "s1").unwrap();
    assert_eq!(hz.actual.balances.get(&rcpt), Some(&1_000_000));
    assert_eq!(hz.actual.balances.get(&m), Some(&(m1 + m2 - 1_000_000)));
    assert_eq!(
        hz.actual.nonces.get(&m),
        Some(&1),
        "registry-resolved miner spends without a pk"
    );
}

// ---------------- s2: in-block double-seal slash ----------------

#[test]
fn s2_in_block_double_seal_slash() {
    let (_sk, pk_m) = keys::keypair_from_seed(&[0xb2; 32]);
    let m = addr_bytes_of_pk(&pk_m);
    let mut hz = DiffHarness::new();
    hz.inject_balance(m, 4_000);
    hz.inject_locked(m, 1_000);

    for h in 1..=2 {
        hz.advance(h, m, &[], &[], "s2").unwrap();
    }
    // h=3: first-spend unlock of 300 -> locked 700, unlocking (300, 13);
    // the post-tx locked map is the split basis; the injected locked makes m
    // the sole staker at EVERY advanced height, including h=1 and h=2
    let unl = unlock_tx(m, 0, 300, Some(pk_m.clone()));
    hz.advance(3, m, &[unl], &[], "s2").unwrap();
    let (_, s1) = coinbase_for(1);
    let (_, s2) = coinbase_for(2);
    let (_, s3) = coinbase_for(3);
    assert_eq!(
        hz.actual.balances.get(&m),
        Some(&(4_000 + s1 + s2 + s3)),
        "sole staker over h=1..=3 at 1000, then 700 locked"
    );
    assert_eq!(hz.actual.locked.get(&m), Some(&700));
    assert_eq!(hz.actual.unlocking, vec![(m, 300, 13)]);

    // in-block evidence at h=4: two same-miner overlapping releases with
    // different roots -> the second is confiscation evidence and is dropped;
    // the first survives and re-credits AFTER the slash zeroed the accounts
    let rels = vec![rel(m, 1, 2, 21, None), rel(m, 1, 2, 22, None)];
    hz.advance(4, m, &[], &rels, "s2").unwrap();
    let (m1, _) = coinbase_for(1);
    let (m2, _) = coinbase_for(2);
    // NC-4 (owner 2026-12-11): the confiscation base includes the in-flight
    // unlocking entry (300) — the maturity window is not a safe harbor.
    let confiscated = 4_000 + s1 + s2 + s3 + 700 + 300;
    assert_eq!(
        hz.actual.burned, confiscated,
        "slash burns balances + locked + in-flight unlocking"
    );
    assert_eq!(
        hz.actual.slashed_double_seal.get(&m),
        Some(&(confiscated, 4)),
        "confiscation recorded under the double-seal reason key"
    );
    assert_eq!(hz.actual.slashed, std::collections::BTreeMap::new(), "the equivocation map is never written by v0.3 transitions");
    assert_eq!(
        hz.actual.balances.get(&m),
        Some(&(m1 + m2)),
        "slash zeroed, surviving release re-credited exactly"
    );
    assert_eq!(hz.actual.escrow_claimed, m1 + m2);
    assert!(
        hz.actual.unlocking.is_empty(),
        "NC-4: the in-flight unlocking entry is confiscated with the rest"
    );

    // the scheduled claim is gone: maturity credits nothing
    hz.advance(5, m, &[], &[], "s2").unwrap();
    hz.advance(12, m, &[], &[], "s2").unwrap();
    assert!(hz.actual.unlocking.is_empty(), "nothing left to claim");
    hz.advance(13, m, &[], &[], "s2").unwrap();
    assert!(hz.actual.unlocking.is_empty());
    assert_eq!(
        hz.actual.balances.get(&m),
        Some(&(m1 + m2)),
        "no post-confiscation maturity credit"
    );
}

// ---------------- s2b: cross-block double seal (offender path) ----------------

#[test]
fn s2b_cross_block_double_seal_offender_slash() {
    let (sk, pk_m) = keys::keypair_from_seed(&[0xc3; 32]);
    let m = addr_bytes_of_pk(&pk_m);
    let mut hz = DiffHarness::new();

    // a five-block canonical prefix, all mined by m
    let hashes: Vec<[u8; 32]> = (1..=5u64).map(fake_hash).collect();
    for h in 1..=3 {
        hz.advance(h, m, &[], &[], "s2b").unwrap();
    }

    // first seal [1..=3] with inline pk validates and applies at h=4
    let leaves: Vec<[u8; 32]> = (1..=3u64)
        .map(|h| seal_leaf(h, &hashes[(h - 1) as usize]))
        .collect();
    let r1 = merkle_root(&leaves);
    let mut s1 = SealV03 {
        carries_pk: true,
        miner: m,
        first_height: 1,
        last_height: 3,
        count: 3,
        block_root: r1,
        pk: Some(pk_m.clone()),
        sig: vec![],
    };
    sign_seal(&sk, &pk_m, &mut s1).unwrap();
    let rel1 = {
        let hash_of = |hh: u64| -> Option<[u8; 32]> {
            if (1..=5).contains(&hh) {
                Some(hashes[(hh - 1) as usize])
            } else {
                None
            }
        };
        let mined_by = |hh: u64, mm: &[u8; 33]| -> Option<[u8; 32]> {
            if (1..=5).contains(&hh) && mm == &m {
                hash_of(hh)
            } else {
                None
            }
        };
        let pk_of = |a: &[u8; 33]| -> Option<Vec<u8>> { hz.actual.pubkeys.get(a).cloned() };
        let sealed_of = |a: &[u8; 33]| -> Vec<SealedRange> {
            hz.actual.sealed_ranges.get(a).cloned().unwrap_or_default()
        };
        match validate_seal(
            &s1,
            &SealCtx {
                current_height: 4,
                hash_of: &hash_of,
                mined_by: &mined_by,
                pk_of: &pk_of,
                sealed_of: &sealed_of,
                horizon: 0,
                escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
            },
        ) {
            SealVerdict::Valid(r) => r,
            other => panic!("first seal must validate, got {other:?}"),
        }
    };
    hz.advance(4, m, &[], &[rel1], "s2b").unwrap();
    let (m1, _) = coinbase_for(1);
    let (m2, _) = coinbase_for(2);
    let (m3, _) = coinbase_for(3);
    assert_eq!(hz.actual.escrow_claimed, m1 + m2 + m3);
    assert_eq!(hz.actual.balances.get(&m), Some(&(m1 + m2 + m3)));

    // a fully valid overlapping seal with a DIFFERENT root is a DoubleSeal,
    // judged against the sealed range recorded at h=4
    hz.advance(5, m, &[], &[], "s2b").unwrap();
    let leaves_b: Vec<[u8; 32]> = (2..=4u64)
        .map(|h| seal_leaf(h, &hashes[(h - 1) as usize]))
        .collect();
    let r2 = merkle_root(&leaves_b);
    let mut s2 = SealV03 {
        carries_pk: false,
        miner: m,
        first_height: 2,
        last_height: 4,
        count: 3,
        block_root: r2,
        pk: None,
        sig: vec![],
    };
    sign_seal(&sk, &pk_m, &mut s2).unwrap();
    {
        let hash_of = |hh: u64| -> Option<[u8; 32]> {
            if (1..=5).contains(&hh) {
                Some(hashes[(hh - 1) as usize])
            } else {
                None
            }
        };
        let mined_by = |hh: u64, mm: &[u8; 33]| -> Option<[u8; 32]> {
            if (1..=5).contains(&hh) && mm == &m {
                hash_of(hh)
            } else {
                None
            }
        };
        let pk_of = |a: &[u8; 33]| -> Option<Vec<u8>> { hz.actual.pubkeys.get(a).cloned() };
        let sealed_of = |a: &[u8; 33]| -> Vec<SealedRange> {
            hz.actual.sealed_ranges.get(a).cloned().unwrap_or_default()
        };
        match validate_seal(
            &s2,
            &SealCtx {
                current_height: 6,
                hash_of: &hash_of,
                mined_by: &mined_by,
                pk_of: &pk_of,
                sealed_of: &sealed_of,
                horizon: 0,
                escrow_heights_of: &|_: &[u8; 33]| Vec::new(),
            },
        ) {
            SealVerdict::DoubleSeal { evidence, against, .. } => {
                assert_eq!(against, (1, 3, r1), "judged against the recorded range");
                assert_eq!(evidence.0.block_root, r2, "the evidence seal");
                assert_eq!(evidence.1.block_root, r1, "the prior face");
                assert_eq!(evidence.1.count, 3, "prior face carries the real count");
            }
            other => panic!("overlapping different-root must be DoubleSeal, got {other:?}"),
        }
    }

    // offender path (acceptance/replay ordering): the evidence seal is
    // rejected singly, the offender is slashed BEFORE the advance, and the
    // block itself survives
    let first_take = hz.slash_offender(&m, 6, "s2b");
    assert_eq!(first_take, m1 + m2 + m3, "confiscates exactly the claimed balance");
    assert_eq!(
        hz.actual.slashed_double_seal.get(&m),
        Some(&(m1 + m2 + m3, 6))
    );
    assert_eq!(hz.actual.escrow_claimed, m1 + m2 + m3, "no release for the evidence seal");
    hz.advance(6, m, &[], &[], "s2b").unwrap();
    assert_eq!(hz.actual.balances.get(&m).copied().unwrap_or(0), 0);

    // re-earn and re-slash at a later height: the record OVERWRITES with the
    // latest confiscation, while the burn counter accumulates both
    hz.advance(7, m, &[], &[], "s2b").unwrap();
    hz.advance(8, m, &[], &[rel(m, 6, 7, 31, None)], "s2b").unwrap();
    let (m6, _) = coinbase_for(6);
    let (m7, _) = coinbase_for(7);
    assert_eq!(hz.actual.balances.get(&m), Some(&(m6 + m7)));
    let second_take = hz.slash_offender(&m, 9, "s2b");
    assert_eq!(second_take, m6 + m7);
    assert_eq!(
        hz.actual.slashed_double_seal.get(&m),
        Some(&(m6 + m7, 9)),
        "record overwrites with the latest confiscation"
    );
    assert_eq!(
        hz.actual.burned,
        (m1 + m2 + m3) + (m6 + m7),
        "burn counter accumulates across slashes"
    );
    hz.advance(9, m, &[], &[], "s2b").unwrap();
}

// ---------------- s3: stake maturity schedule ----------------

#[test]
fn s3_stake_maturity_schedule() {
    let (_sk, pk_a) = keys::keypair_from_seed(&[0xd4; 32]);
    let alice = addr_bytes_of_pk(&pk_a);
    let m = fixed_addr(0x4a);
    let mut hz = DiffHarness::new();
    hz.inject_balance(alice, 10_000);

    hz.advance(1, m, &[], &[], "s3").unwrap();
    let (_, s1) = coinbase_for(1);
    assert_eq!(hz.actual.pool, s1, "no stakers: the whole budget carries");

    // h=2: first-spend lock; the lock is in the split basis THIS block
    let lock = lock_tx(alice, 0, 6_000, Some(pk_a.clone()));
    hz.advance(2, m, &[lock], &[], "s3").unwrap();
    let (_, s2) = coinbase_for(2);
    assert_eq!(hz.actual.locked.get(&alice), Some(&6_000));
    assert_eq!(hz.actual.balances.get(&alice), Some(&(4_000 + s2)));

    // h=3: unlock 2_500 -> it leaves locked immediately, matures at 13
    let unl = unlock_tx(alice, 1, 2_500, None);
    hz.advance(3, m, &[unl], &[], "s3").unwrap();
    let (_, s3) = coinbase_for(3);
    assert_eq!(hz.actual.locked.get(&alice), Some(&3_500));
    assert_eq!(hz.actual.balances.get(&alice), Some(&(4_000 + s2 + s3)));
    assert_eq!(hz.actual.unlocking, vec![(alice, 2_500, 13)]);

    // h=4 and h=12: still locked away; income accrues only at advanced heights
    hz.advance(4, m, &[], &[], "s3").unwrap();
    let (_, s4) = coinbase_for(4);
    hz.advance(12, m, &[], &[], "s3").unwrap();
    let (_, s12) = coinbase_for(12);
    assert_eq!(
        hz.actual.balances.get(&alice),
        Some(&(4_000 + s2 + s3 + s4 + s12))
    );
    assert_eq!(hz.actual.unlocking, vec![(alice, 2_500, 13)], "nothing before maturity");

    // h=13: the claim lands exactly at its scheduled height and is spendable
    // in the same block (claims run before txs)
    let spend = send_tx(alice, 2, fixed_addr(0x4c), 100, None);
    hz.advance(13, m, &[spend], &[], "s3").unwrap();
    let (_, s13) = coinbase_for(13);
    assert!(hz.actual.unlocking.is_empty());
    assert_eq!(
        hz.actual.balances.get(&alice),
        Some(&(4_000 + s2 + s3 + s4 + s12 + s13 + 2_500 - 100))
    );
    assert_eq!(hz.actual.balances.get(&fixed_addr(0x4c)), Some(&100));
}

// ---------------- s4: batch failure atomicity ----------------

#[test]
fn s4_batch_failure_atomicity() {
    let (_sk, pk_a) = keys::keypair_from_seed(&[0xe5; 32]);
    let alice = addr_bytes_of_pk(&pk_a);
    let bob = fixed_addr(0x51);
    let carol = fixed_addr(0x52);
    let dave = fixed_addr(0x53);
    let eve = fixed_addr(0x54);
    let miner = fixed_addr(0x5a);
    let mut hz = DiffHarness::new();
    hz.inject_balance(alice, 1_000);

    hz.advance(1, miner, &[], &[], "s4").unwrap();

    // successful mixed batch with an inline first-spend pk
    let good = batch_tx(
        alice,
        0,
        Some(pk_a.clone()),
        vec![op_send(bob, 100), BatchOp::Lock { amount: 200 }, op_send(carol, 50)],
    );
    hz.advance(2, miner, &[good], &[], "s4").unwrap();
    let (_, s2) = coinbase_for(2);
    assert_eq!(
        hz.actual.balances.get(&alice),
        Some(&(650 + s2)),
        "850 after the sends, 200 of them moved into locked"
    );
    assert_eq!(hz.actual.locked.get(&alice), Some(&200));
    assert_eq!(hz.actual.balances.get(&bob), Some(&100));
    assert_eq!(hz.actual.balances.get(&carol), Some(&50));

    // a block whose tx batch fails mid-ops, after a good tx earlier in the
    // SAME block: the good tx stays committed, the failing tx leaves nothing
    // (no registration, no burn, no nonce, no partial ops), and the whole
    // advance aborts with an error to the caller
    let ok_send = send_tx(alice, 1, bob, 10, None);
    let bad_batch = batch_tx(
        alice,
        2,
        None,
        vec![op_send(dave, 10), op_send(eve, u64::MAX)],
    );
    let err = hz
        .advance(3, miner, &[ok_send, bad_batch], &[], "s4")
        .unwrap_err();
    assert!(err.contains("insufficient balance"), "{err}");
    assert_eq!(hz.actual.balances.get(&bob), Some(&110), "the committed prefix survives");
    assert_eq!(hz.actual.balances.get(&alice), Some(&(640 + s2)));
    assert_eq!(hz.actual.balances.get(&dave).copied().unwrap_or(0), 0);
    assert_eq!(hz.actual.balances.get(&eve).copied().unwrap_or(0), 0);
    assert_eq!(hz.actual.nonces.get(&alice), Some(&2), "the failing tx consumed no nonce");

    // a first-spend batch failing mid-ops: registration is discarded with the
    // projection — the address stays unregistered with no nonce consumed
    let (_skf, pk_f) = keys::keypair_from_seed(&[0xe6; 32]);
    let fred = addr_bytes_of_pk(&pk_f);
    let fbatch = batch_tx(
        fred,
        0,
        Some(pk_f.clone()),
        vec![op_send(bob, 5), op_send(bob, 5), op_send(eve, u64::MAX)],
    );
    let err = hz.advance(4, miner, &[fbatch], &[], "s4").unwrap_err();
    assert!(err.contains("insufficient balance"), "{err}");
    assert!(
        !hz.actual.pubkeys.contains_key(&fred),
        "a failed first spend must not register"
    );
    assert_eq!(hz.actual.nonces.get(&fred).copied().unwrap_or(0), 0);
    assert_eq!(hz.actual.balances.get(&bob), Some(&110), "no partial batch effects");

    // a successful 256-op batch at the cap; lock/unlock ops run sequentially
    // and the post-tx locked map is this block's split basis
    let mut ops = Vec::new();
    for j in 0..128u64 {
        ops.push(op_send(fixed_addr(0x60 + (j % 8) as u8), 1));
    }
    for _ in 0..64 {
        ops.push(BatchOp::Lock { amount: 1 });
    }
    for _ in 0..64 {
        ops.push(BatchOp::Unlock { amount: 1 });
    }
    let big = batch_tx(alice, 2, None, ops);
    hz.advance(5, miner, &[big], &[], "s4").unwrap();
    let (_, s5) = coinbase_for(5);
    assert_eq!(
        hz.actual.balances.get(&alice),
        Some(&(448 + s2 + s5)),
        "640 - 128 sends - 64 locked; the 64 unlock ops only mature at h=15"
    );
    assert_eq!(hz.actual.locked.get(&alice), Some(&200), "+64 locked, -64 unlocked");
    assert_eq!(hz.actual.unlocking.len(), 64);
    assert_eq!(hz.actual.unlocking[0], (alice, 1, 15));
}

// ---------------- s5: first spend in the same block ----------------

#[test]
fn s5_first_spend_same_block() {
    let (_sk, pk_a) = keys::keypair_from_seed(&[0xf6; 32]);
    let alice = addr_bytes_of_pk(&pk_a);
    let (_skb, pk_b) = keys::keypair_from_seed(&[0xf7; 32]);
    let bob = addr_bytes_of_pk(&pk_b);
    let (_skc, pk_c) = keys::keypair_from_seed(&[0xf8; 32]);
    let carol = addr_bytes_of_pk(&pk_c);
    let (_skx, pk_x) = keys::keypair_from_seed(&[0xf9; 32]);
    let x = addr_bytes_of_pk(&pk_x);
    let (_skm, pk_m) = keys::keypair_from_seed(&[0xfa; 32]);
    let m = addr_bytes_of_pk(&pk_m);
    let mut hz = DiffHarness::new();
    hz.inject_balance(alice, 500);

    hz.advance(1, m, &[], &[], "s5").unwrap();

    // (a) body order is execution order, and registration is per-tx
    // sequential: alice funds bob, bob (funded THIS block, first spend with
    // inline pk) pays carol, carol forwards back to alice — three first
    // registrations, one block, exact atom accounting
    let t1 = send_tx(alice, 0, bob, 200, Some(pk_a.clone()));
    let t2 = send_tx(bob, 0, carol, 150, Some(pk_b.clone()));
    let t3 = send_tx(carol, 0, alice, 30, Some(pk_c.clone()));
    hz.advance(2, m, &[t1, t2, t3], &[], "s5").unwrap();
    assert_eq!(hz.actual.balances.get(&alice), Some(&330));
    assert_eq!(hz.actual.balances.get(&bob), Some(&50));
    assert_eq!(hz.actual.balances.get(&carol), Some(&120));
    for (addr, pk) in [(alice, &pk_a), (bob, &pk_b), (carol, &pk_c)] {
        assert_eq!(
            hz.actual.pubkeys.get(&addr).map(|v| v.as_slice()),
            Some(pk.as_slice()),
            "each first spend registered its pk"
        );
    }

    // (b) spending funds that arrive LATER in the same body fails: the first
    // tx has no funds yet, the advance aborts, NOTHING commits (the funding
    // tx listed after it is never reached)
    let wrong = send_tx(x, 0, alice, 10, Some(pk_x.clone()));
    let fund = send_tx(alice, 1, x, 10, None);
    let err = hz.advance(3, m, &[wrong, fund], &[], "s5").unwrap_err();
    assert!(err.contains("insufficient balance"), "{err}");
    assert_eq!(hz.actual.balances.get(&alice), Some(&330), "nothing committed");
    assert_eq!(hz.actual.balances.get(&x).copied().unwrap_or(0), 0);
    assert_eq!(hz.actual.nonces.get(&alice).copied().unwrap_or(0), 1);
    assert!(!hz.actual.pubkeys.contains_key(&x), "no registration on the aborted block");

    // (c) escrow releases land BEFORE the txs run: the miner spends released
    // funds in the same block; the release's inline pk registers him first
    let spend = send_tx(m, 0, fixed_addr(0x6b), 1_000, None);
    hz.advance(4, m, &[spend], &[rel(m, 1, 1, 41, Some(pk_m.clone()))], "s5").unwrap();
    let (m1, _) = coinbase_for(1);
    assert_eq!(
        hz.actual.pubkeys.get(&m).map(|v| v.as_slice()),
        Some(pk_m.as_slice()),
        "registered by the seal, usable by the tx in the same block"
    );
    assert_eq!(hz.actual.balances.get(&fixed_addr(0x6b)), Some(&1_000));
    assert_eq!(hz.actual.balances.get(&m), Some(&(m1 - 1_000)));

    // (d) today's coinbase is escrowed AFTER the txs ran: the miner cannot
    // spend it in the block it mines
    let bal = m1 - 1_000;
    let (m5, _) = coinbase_for(5);
    let overspend = send_tx(m, 1, fixed_addr(0x6b), bal + m5, None);
    let err = hz.advance(5, m, &[overspend], &[], "s5").unwrap_err();
    assert!(err.contains("insufficient balance"), "{err}");
    assert_eq!(
        hz.actual.balances.get(&m),
        Some(&bal),
        "the aborted block left no residue"
    );
    // the next block's coinbase sits in escrow too, still not in the balance
    hz.advance(6, m, &[], &[], "s5").unwrap();
    assert_eq!(hz.actual.balances.get(&m), Some(&bal));
    let (m6, _) = coinbase_for(6);
    let (m2v, _) = coinbase_for(2);
    let (m4v, _) = coinbase_for(4);
    assert_eq!(
        hz.actual.escrow.get(&m).unwrap(),
        &vec![(2, m2v), (4, m4v), (6, m6)],
        "coinbase lives in escrow, spendable only after a release"
    );
}

// ---------------- s6: per-block coinbase / staking budget (P0) ----------------

#[test]
fn s6_per_block_coinbase_stake_budget() {
    let (_sk, pk_al) = keys::keypair_from_seed(&[0x11; 32]);
    let alice = addr_bytes_of_pk(&pk_al);
    let (_sk2, pk_bo) = keys::keypair_from_seed(&[0x12; 32]);
    let bob = addr_bytes_of_pk(&pk_bo);
    let miner = fixed_addr(0x7a);
    let mut hz = DiffHarness::new();
    hz.inject_balance(alice, 5_000);
    hz.inject_balance(bob, 2_000);

    hz.advance(1, miner, &[], &[], "s6").unwrap();
    let (m1, s1) = coinbase_for(1);
    assert_eq!(hz.actual.pool, s1, "locked == 0: the whole 30% budget carries");
    assert_eq!(hz.actual.escrow.get(&miner).unwrap(), &vec![(1, m1)]);

    // h=2: alice first-spend lock 700 -> sole staker, full budget this block
    let lock_a = lock_tx(alice, 0, 700, Some(pk_al.clone()));
    hz.advance(2, miner, &[lock_a], &[], "s6").unwrap();
    let (m2, s2) = coinbase_for(2);
    assert_eq!(hz.actual.balances.get(&alice), Some(&(4_300 + s2)));
    assert_eq!(hz.actual.pool, s1, "carry 0: paid == budget");

    // h=3: bob locks 300; the post-tx basis is 1000, both earn THIS block.
    // 70/30 lands exact at the flat R0: alice 105e9, bob 45e9, carry 0.
    let lock_b = lock_tx(bob, 0, 300, Some(pk_bo.clone()));
    hz.advance(3, miner, &[lock_b], &[], "s6").unwrap();
    let (m3, s3) = coinbase_for(3);
    assert_eq!(s3, 15_000_000_000, "the pinned h=3 stake budget");
    assert_eq!(10_500_000_000 + 4_500_000_000 + 0, s3, "paid + carry == budget, atom-exact");
    assert_eq!(hz.actual.balances.get(&alice), Some(&(4_300 + s2 + 10_500_000_000)));
    assert_eq!(hz.actual.balances.get(&bob), Some(&(1_700 + 4_500_000_000)));
    assert_eq!(hz.actual.pool, s1);
    assert_eq!(hz.actual.escrow.get(&miner).unwrap(), &vec![(1, m1), (2, m2), (3, m3)]);
    assert_eq!(hz.actual.coinbase_miner_total, m1 + m2 + m3);
    assert_eq!(hz.actual.coinbase_stake_total, s1 + s2 + s3);

    // h=4..=10: no txs; per-block budget identity block by block, exact
    let mut exp_alice = 4_300 + s2 + 10_500_000_000;
    let mut exp_bob = 1_700 + 4_500_000_000;
    let mut exp_pool = s1;
    for h in 4..=10 {
        let (_, sh) = coinbase_for(h);
        let a_share = ((sh as u128) * 700 / 1_000) as u64;
        let b_share = ((sh as u128) * 300 / 1_000) as u64;
        exp_alice += a_share;
        exp_bob += b_share;
        exp_pool += sh - a_share - b_share;
        hz.advance(h, miner, &[], &[], "s6").unwrap();
    }
    assert_eq!(hz.actual.balances.get(&alice), Some(&exp_alice));
    assert_eq!(hz.actual.balances.get(&bob), Some(&exp_bob));
    assert_eq!(hz.actual.pool, exp_pool);

    // h=11: bob unlocks 300 BEFORE the split -> it earns nothing from now on
    let unl_b = unlock_tx(bob, 1, 300, None);
    hz.advance(11, miner, &[unl_b], &[], "s6").unwrap();
    let (_, s11) = coinbase_for(11);
    assert_eq!(
        hz.actual.balances.get(&bob),
        Some(&exp_bob),
        "unlocked funds earn nothing the block they leave locked"
    );
    assert_eq!(hz.actual.balances.get(&alice), Some(&(exp_alice + s11)));
    exp_alice += s11;
    assert_eq!(hz.actual.unlocking, vec![(bob, 300, 21)]);

    // h=12..=20: alice sole staker; h=21: bob's claim lands exactly
    for h in 12..=20 {
        hz.advance(h, miner, &[], &[], "s6").unwrap();
        exp_alice += coinbase_for(h).1;
    }
    hz.advance(21, miner, &[], &[], "s6").unwrap();
    exp_alice += coinbase_for(21).1;
    exp_bob += 300;
    assert!(hz.actual.unlocking.is_empty());
    assert_eq!(hz.actual.balances.get(&alice), Some(&exp_alice));
    assert_eq!(hz.actual.balances.get(&bob), Some(&exp_bob));

    // red line: no third destination — fee pool stays the zero placeholder and
    // the split never leaked atoms anywhere but stakers and the pool
    assert_eq!(hz.actual.fee_pool, 0);
}

// ---------------- s7: conservation over a long mixed run ----------------

#[test]
fn s7_conservation_long_mixed_run() {
    let (_sk, pk_m) = keys::keypair_from_seed(&[0x27; 32]);
    let m = addr_bytes_of_pk(&pk_m);
    let (_sk2, pk_al) = keys::keypair_from_seed(&[0x28; 32]);
    let alice = addr_bytes_of_pk(&pk_al);
    let (_sk3, pk_c) = keys::keypair_from_seed(&[0x29; 32]);
    let carol = addr_bytes_of_pk(&pk_c);
    let mut hz = DiffHarness::new();
    hz.inject_balance(alice, 20_000);

    // every height 1..=80, with a mixed script on top of plain mining
    for h in 1..=80u64 {
        let mut txs: Vec<TxV03> = vec![];
        let mut rels: Vec<SealRelease> = vec![];
        match h {
            2 => txs.push(lock_tx(alice, 0, 6_000, Some(pk_al.clone()))),
            3 => txs.push(unlock_tx(alice, 1, 2_500, None)),
            6 => rels.push(rel(m, 1, 3, 51, Some(pk_m.clone()))),
            20 => txs.push(send_tx(alice, 2, carol, 500, None)),
            21 => txs.push(send_tx(carol, 0, alice, 120, Some(pk_c.clone()))),
            40 => txs.push(lock_tx(alice, 3, 1_000, None)),
            61 => txs.push(batch_tx(
                alice,
                4,
                None,
                vec![op_send(carol, 7), BatchOp::Lock { amount: 9 }, BatchOp::Unlock { amount: 9 }],
            )),
            _ => {}
        }
        hz.advance(h, m, &txs, &rels, "s7").unwrap();
    }

    // exact end-state counters, re-derived from the model schedule
    let minted_m: u64 = (1..=80).map(|h| coinbase_for(h).0).sum();
    let minted_s: u64 = (1..=80).map(|h| coinbase_for(h).1).sum();
    assert_eq!(hz.actual.coinbase_miner_total, minted_m);
    assert_eq!(hz.actual.coinbase_stake_total, minted_s);
    let claimed: u64 = (1..=3u64).map(|h| coinbase_for(h).0).sum();
    assert_eq!(hz.actual.escrow_claimed, claimed, "release [1..=3] at h=6");
    let swept: u64 = (4..=15u64).map(|h| coinbase_for(h).0).sum();
    assert_eq!(
        hz.actual.escrow_burned, swept,
        "entries with age > 64 by h=80 are exactly heights 4..=15"
    );
    let outstanding: u64 = (16..=80u64).map(|h| coinbase_for(h).0).sum();
    assert_eq!(
        hz.actual.escrow_claimed + hz.actual.escrow_burned + outstanding,
        hz.actual.coinbase_miner_total,
        "escrow conservation over the whole run"
    );

    // alice is the sole staker from h=2 on (locked 3500, then 4500), so she
    // earns the full stake budget at every advanced height; the pool carries
    // nothing; carol's atoms move only by the sends
    let income: u64 = (2..=80u64).map(|h| coinbase_for(h).1).sum();
    let exp_alice = 20_000 - 6_000 + 2_500 - 500 + 120 - 1_000 - 7 + income;
    let exp_carol = 500 - 120 + 7;
    assert_eq!(hz.actual.balances.get(&alice), Some(&exp_alice));
    assert_eq!(hz.actual.balances.get(&carol), Some(&exp_carol));
    assert_eq!(hz.actual.locked.get(&alice), Some(&4_500));
    assert!(
        hz.actual.unlocking.is_empty(),
        "the h=61 unlock matured at h=71 and was claimed within the run"
    );
    assert_eq!(
        hz.actual.pool,
        coinbase_for(1).1,
        "only h=1 (pre-lock) carried to the pool; from h=2 the sole staker absorbed the full budget"
    );
    assert_eq!(hz.actual.burned, 0);
    assert_eq!(hz.actual.fee_burned_total, 0, "genesis fee surface burned nothing");
}

// ---------------- s8: unlock degenerate paths (BUG-1 fix coverage) ----------------

/// The three unlock failure paths the batch-3 review flagged (zero amount,
/// no locked entry, over-unlock — two of them used to PANIC, one silently
/// created a zero entry) must now reject with typed errors on the real
/// machine, agree verdict-class with the shadow, leave the state bitwise
/// unchanged on BOTH implementations, and burn no nonce. The corrected exact
/// unlock then goes through on the same nonce the failures failed to burn.
#[test]
fn s8_unlock_failure_paths_fail_closed() {
    let (_sk, pk_a) = keys::keypair_from_seed(&[0x61; 32]);
    let alice = addr_bytes_of_pk(&pk_a);
    let bob = fixed_addr(0x81); // funded + registered, but NO locked entry
    let miner = fixed_addr(0x80);
    let mut hz = DiffHarness::new();
    hz.inject_balance(alice, 1_000);
    hz.inject_locked(alice, 300);
    hz.inject_balance(bob, 50);
    hz.register_pk(bob, &[0x77u8; keys::PK_LEN]);

    hz.advance(1, miner, &[], &[], "s8").unwrap();

    // (1) zero-amount unlock: typed Err ("positive") — with a locked entry
    // PRESENT, pinning that amount==0 is checked before any entry lookup
    // (the old silent path would have created a zero unlocking entry here).
    let before = (hz.actual.clone(), hz.shadow.clone());
    let zero = unlock_tx(alice, 0, 0, Some(pk_a.clone()));
    let err = hz.advance(2, miner, &[zero], &[], "s8").unwrap_err();
    assert!(err.contains("positive"), "{err}");
    assert_eq!(
        hz.actual, before.0,
        "zero-amount unlock leaves the state bitwise unchanged"
    );
    assert_eq!(hz.shadow, before.1);
    assert_eq!(hz.actual.nonces.get(&alice).copied().unwrap_or(0), 0, "no nonce burn");
    assert!(hz.actual.unlocking.is_empty(), "no unlocking entry created");
    assert_eq!(hz.actual.locked.get(&alice), Some(&300), "locked untouched");
    assert!(
        !hz.actual.pubkeys.contains_key(&alice),
        "the failed first-spend registered nothing"
    );

    // (2) unlock from an address with NO locked entry: registered + funded so
    // the nonce/registry/fee pre-checks pass and the unlock arm itself
    // rejects with "no locked entry" (the old get_mut().unwrap() panic path).
    let before = (hz.actual.clone(), hz.shadow.clone());
    let no_entry = unlock_tx(bob, 0, 5, None);
    let err = hz.advance(3, miner, &[no_entry], &[], "s8").unwrap_err();
    assert!(err.contains("no locked entry"), "{err}");
    assert_eq!(hz.actual, before.0, "state bitwise unchanged");
    assert_eq!(hz.shadow, before.1);
    assert_eq!(hz.actual.nonces.get(&bob).copied().unwrap_or(0), 0, "no nonce burn");

    // (3) over-unlock: 301 > locked 300 -> "insufficient locked", unchanged.
    let before = (hz.actual.clone(), hz.shadow.clone());
    let over = unlock_tx(alice, 0, 301, Some(pk_a.clone()));
    let err = hz.advance(4, miner, &[over], &[], "s8").unwrap_err();
    assert!(err.contains("insufficient locked"), "{err}");
    assert!(err.contains("300 < 301"), "{err}");
    assert_eq!(hz.actual, before.0, "state bitwise unchanged");
    assert_eq!(hz.shadow, before.1);

    // closer: the corrected exact unlock goes through on the SAME nonce 0
    // the three failures failed to burn, scheduling maturity h=5+MATURITY.
    let unl = unlock_tx(alice, 0, 300, Some(pk_a.clone()));
    hz.advance(5, miner, &[unl], &[], "s8").unwrap();
    assert_eq!(
        hz.actual.unlocking,
        vec![(alice, 300, 5 + MATURITY)],
        "the happy path still schedules maturity after the fixes"
    );
    assert_eq!(hz.shadow.unlocking, hz.actual.unlocking);
    assert_eq!(hz.actual.nonces.get(&alice), Some(&1));
    assert_eq!(hz.actual.locked.get(&alice), Some(&0), "fully unlocked");
}

// ---------------- s9: fee-active accounting round (BUG-2 fix coverage) ----------------

/// With a non-zero base fee the sender PAYS amount + fee: the base charge
/// burns into fee_burned_total, the tip is the miner's balance income, and
/// the pre-funded supply splits exactly into balances + burn (no minting).
/// The charge is computed from the FINAL tx (the weight covers the encoded
/// fee's own varint width — the fixed point), and the shadow's arithmetic
/// weight re-derivation must equal the real tx_weight on the exact txs.
/// Undercharged and unaffordable fees reject cleanly, leaving no residue.
#[test]
fn s9_fee_charged_not_minted() {
    let (_sk, pk_s) = keys::keypair_from_seed(&[0x62; 32]);
    let sender = addr_bytes_of_pk(&pk_s);
    let (_skm, pk_m) = keys::keypair_from_seed(&[0x63; 32]);
    let miner = addr_bytes_of_pk(&pk_m);
    let rcpt = fixed_addr(0x90);
    let mut hz = DiffHarness::new();
    let funded: u64 = 2_000_000;
    hz.inject_balance(sender, funded);

    hz.advance(1, miner, &[], &[], "s9").unwrap();

    let base_fee: u64 = 50;
    let fee: u64 = 50_000;
    let amount: u64 = 100_000;
    let tx = send_tx_fee(sender, 0, rcpt, amount, fee, Some(pk_s.clone()));
    let weight = shadow_tx_weight(&tx).unwrap();
    assert_eq!(
        weight,
        tx_weight(&tx).unwrap(),
        "model weight (arithmetic) == real weight (byte buffer)"
    );
    let base_charge = base_fee * weight;
    assert!(base_charge > 0, "precondition: a non-zero base charge");
    assert!(base_charge < fee, "precondition: a positive tip");
    let tip = fee - base_charge;

    hz.advance_fee(2, miner, &[tx], base_fee, &[], "s9").unwrap();
    assert_eq!(
        hz.actual.balances.get(&sender),
        Some(&(funded - amount - fee)),
        "sender pays amount + fee"
    );
    assert_eq!(hz.actual.balances.get(&rcpt), Some(&amount));
    assert_eq!(
        hz.actual.balances.get(&miner).copied().unwrap_or(0),
        tip,
        "miner balance is the tip only (coinbase sits in escrow)"
    );
    assert_eq!(hz.actual.fee_burned_total, base_charge, "burn = the base charge");
    assert_eq!(hz.actual.nonces.get(&sender), Some(&1));
    assert_eq!(hz.actual.fee_pool, 0);
    // global conservation on the pre-funded supply (both coinbase shares sit
    // outside balances: escrow + pool carry): balances + burned == funded
    let sum_balances: u128 = hz.actual.balances.values().map(|v| *v as u128).sum();
    assert_eq!(
        sum_balances + hz.actual.fee_burned_total as u128,
        funded as u128,
        "pre-funded supply == balances + burned (no minting)"
    );

    // (a) a fee below the base charge rejects at the fee floor, before the
    // nonce/registry/balance checks — nothing changes.
    let under = send_tx_fee(sender, 1, rcpt, 1, 1, None);
    let before = (hz.actual.clone(), hz.shadow.clone());
    let err = hz
        .advance_fee(3, miner, &[under], base_fee, &[], "s9")
        .unwrap_err();
    assert!(err.contains("below base charge"), "{err}");
    assert_eq!(hz.actual, before.0, "undercharged tx leaves no residue");
    assert_eq!(hz.shadow, before.1);

    // (b) a fee the balance cannot cover rejects at the fee CHARGE (weight,
    // floor, nonce and registry pre-checks all pass first) — balance, nonce
    // and burn all untouched.
    let bal = hz.actual.balances.get(&sender).copied().unwrap();
    let broke = send_tx_fee(sender, 1, rcpt, 0, bal + 1, None);
    let err = hz
        .advance_fee(3, miner, &[broke], base_fee, &[], "s9")
        .unwrap_err();
    assert!(err.contains("insufficient balance for fee"), "{err}");
    assert_eq!(hz.actual.balances.get(&sender), Some(&bal), "balance untouched");
    assert_eq!(hz.actual.nonces.get(&sender), Some(&1), "no nonce burn");
    assert_eq!(hz.actual.fee_burned_total, base_charge, "no burn on the failed tx");

    // the tip is spendable miner income: with base_fee still 50 the miner's
    // own tx must clear the fee floor too — a fee of exactly the base charge
    // (tip 0, the floor's lower boundary) suffices. The weight is iterated
    // to its fixed point: the fee's own varint width feeds back into it.
    let mut mcharge = shadow_tx_weight(&send_tx_fee(miner, 0, fixed_addr(0x92), 30_000, 0, Some(pk_m.clone()))).unwrap() * base_fee;
    loop {
        let w = shadow_tx_weight(&send_tx_fee(miner, 0, fixed_addr(0x92), 30_000, mcharge, Some(pk_m.clone()))).unwrap();
        let next = base_fee * w;
        if next == mcharge {
            break;
        }
        mcharge = next;
    }
    let spend = send_tx_fee(miner, 0, fixed_addr(0x92), 30_000, mcharge, Some(pk_m.clone()));
    assert_eq!(
        shadow_tx_weight(&spend).unwrap(),
        tx_weight(&spend).unwrap(),
        "model weights agree on the miner tx"
    );
    hz.advance_fee(4, miner, &[spend], base_fee, &[], "s9").unwrap();
    assert_eq!(hz.actual.balances.get(&fixed_addr(0x92)), Some(&30_000));
    assert_eq!(
        hz.actual.balances.get(&miner),
        Some(&(tip - mcharge - 30_000)),
        "tip spent minus its own exact-floor fee"
    );
    assert_eq!(hz.actual.fee_burned_total, base_charge + mcharge);
}

// ---------------- s10: the fee itself fails an otherwise-valid send ----------------

/// amount 9_001 fits the 10_000 balance, but the required fee pushes
/// fee+amount past it: the fee charge passes on the projection, the send op
/// sees the POST-FEE balance and rejects, the whole tx aborts — state
/// bitwise unchanged, no nonce burn, no burn booked, no registration. The
/// same send at the exact fee floor (tip 0) then succeeds, isolating the
/// fee as the cause.
#[test]
fn s10_fee_makes_valid_send_fail() {
    let (_sk, pk_s) = keys::keypair_from_seed(&[0x64; 32]);
    let sender = addr_bytes_of_pk(&pk_s);
    let rcpt = fixed_addr(0x93);
    let miner = fixed_addr(0x94);
    let mut hz = DiffHarness::new();
    let funded: u64 = 10_000;
    hz.inject_balance(sender, funded);

    hz.advance(1, miner, &[], &[], "s10").unwrap();

    let base_fee: u64 = 1;
    let fee: u64 = 1_000;
    let amount: u64 = 9_001;
    let tx = send_tx_fee(sender, 0, rcpt, amount, fee, Some(pk_s.clone()));
    let weight = shadow_tx_weight(&tx).unwrap();
    assert_eq!(weight, tx_weight(&tx).unwrap(), "model weights agree");
    let charge = base_fee * weight;
    assert!(fee >= charge, "precondition: the fee clears the base charge");
    assert!(fee <= funded, "precondition: the fee alone is affordable");
    assert!(fee + amount > funded, "precondition: the fee tips it over");

    let before = (hz.actual.clone(), hz.shadow.clone());
    let err = hz
        .advance_fee(2, miner, &[tx], base_fee, &[], "s10")
        .unwrap_err();
    assert!(err.contains("insufficient balance"), "{err}");
    assert_eq!(hz.actual, before.0, "state bitwise unchanged");
    assert_eq!(hz.shadow, before.1);
    assert_eq!(hz.actual.nonces.get(&sender).copied().unwrap_or(0), 0, "nonce not burned");
    assert_eq!(hz.actual.fee_burned_total, 0, "no burn from the failed tx");
    assert_eq!(hz.actual.balances.get(&rcpt).copied().unwrap_or(0), 0);
    assert!(
        !hz.actual.pubkeys.contains_key(&sender),
        "the failed first spend registered nothing"
    );

    // the same send at the exact fee floor succeeds: fee == base charge
    // (tip 0), weight iterated to its fixed point as in s9.
    let mut floor = shadow_tx_weight(&send_tx_fee(sender, 0, rcpt, amount, 0, Some(pk_s.clone()))).unwrap() * base_fee;
    loop {
        let w = shadow_tx_weight(&send_tx_fee(sender, 0, rcpt, amount, floor, Some(pk_s.clone()))).unwrap();
        let next = base_fee * w;
        if next == floor {
            break;
        }
        floor = next;
    }
    let ok = send_tx_fee(sender, 0, rcpt, amount, floor, Some(pk_s.clone()));
    assert_eq!(shadow_tx_weight(&ok).unwrap(), tx_weight(&ok).unwrap());
    hz.advance_fee(2, miner, &[ok], base_fee, &[], "s10").unwrap();
    assert_eq!(hz.actual.balances.get(&rcpt), Some(&amount));
    assert_eq!(
        hz.actual.balances.get(&sender),
        Some(&(funded - amount - floor)),
        "sender pays amount + the exact-floor fee"
    );
    assert_eq!(hz.actual.nonces.get(&sender), Some(&1));
    assert_eq!(
        hz.actual.fee_burned_total, floor,
        "tip 0: the burn is exactly the fee"
    );
}

// ---------------- s11: unlock happy path schedule (post-fix regression) ----------------

/// The fixed unlock happy path end to end: lock at h=2, unlock at h=3, the
/// entry matures at h=3+MATURITY, nothing claims early, the balance moves
/// exactly at the matured claim step (h=13) and the claimed atoms are
/// spendable in that same block (claims run before txs). Exact integer
/// arithmetic with the sole-staker income alongside.
#[test]
fn s11_unlock_happy_schedule_after_fix() {
    let (_sk, pk_a) = keys::keypair_from_seed(&[0x65; 32]);
    let alice = addr_bytes_of_pk(&pk_a);
    let rcpt = fixed_addr(0x95);
    let miner = fixed_addr(0x96);
    let mut hz = DiffHarness::new();
    hz.inject_balance(alice, 10_000);

    hz.advance(1, miner, &[], &[], "s11").unwrap();

    // h=2: first-spend lock 600
    let lock = lock_tx(alice, 0, 600, Some(pk_a.clone()));
    hz.advance(2, miner, &[lock], &[], "s11").unwrap();
    let (_, s2) = coinbase_for(2);
    assert_eq!(hz.actual.locked.get(&alice), Some(&600));
    assert_eq!(hz.actual.balances.get(&alice), Some(&(10_000 - 600 + s2)));

    // h=3: unlock 250 -> leaves locked immediately, schedules (alice, 250, 13)
    let unl = unlock_tx(alice, 1, 250, None);
    hz.advance(3, miner, &[unl], &[], "s11").unwrap();
    let (_, s3) = coinbase_for(3);
    assert_eq!(hz.actual.locked.get(&alice), Some(&350));
    assert_eq!(hz.actual.unlocking, vec![(alice, 250, 3 + MATURITY)]);
    assert_eq!(hz.shadow.unlocking, hz.actual.unlocking);
    assert_eq!(
        hz.actual.balances.get(&alice),
        Some(&(10_000 - 600 + s2 + s3)),
        "the unlock itself moves nothing; the 250 stays locked away"
    );

    // h=4..=12: nothing claims early; alice is the sole staker (locked 350)
    // and accrues the full stake budget per advanced height
    let mut exp_alice = 10_000 - 600 + s2 + s3;
    for h in 4..=12u64 {
        let (_, sh) = coinbase_for(h);
        exp_alice += sh;
        hz.advance(h, miner, &[], &[], "s11").unwrap();
        assert_eq!(
            hz.actual.unlocking,
            vec![(alice, 250, 13)],
            "nothing before maturity at h={h}"
        );
    }
    assert_eq!(hz.actual.balances.get(&alice), Some(&exp_alice));

    // h=13 = 3 + MATURITY: the claim lands exactly here and is spendable in
    // the SAME block (claims run before txs)
    let spend = send_tx(alice, 2, rcpt, 100, None);
    hz.advance(13, miner, &[spend], &[], "s11").unwrap();
    let (_, s13) = coinbase_for(13);
    exp_alice += s13 + 250 - 100;
    assert!(hz.actual.unlocking.is_empty(), "claimed exactly at maturity");
    assert_eq!(hz.shadow.unlocking, hz.actual.unlocking);
    assert_eq!(hz.actual.balances.get(&alice), Some(&exp_alice));
    assert_eq!(hz.actual.balances.get(&rcpt), Some(&100));
    assert_eq!(hz.actual.locked.get(&alice), Some(&350), "the rest stays locked");
}

// ---------------- s12: dormant Finding C reproduction (ignored) ----------------

/// EMPIRICAL REPRODUCTION (ignored, MEASURING) of the dormant
/// tip-destruction defect — Finding C of the batch differential review,
/// documented in this crate's docs: tips aggregate block-wide and credit
/// only AFTER the whole tx loop succeeds, while every tx's fee debit + base
/// burn commit PER-TX. A fee-carrying tx followed by any later failing tx
/// therefore destroys the committed tip: the sender paid it, nobody
/// receives it, and the global conservation identity lands off by EXACTLY
/// the tip. (The abort happens before the coinbase step, so the height
/// mints nothing either.)
///
/// Measured on this exact scenario, integer-exact (asserted below):
///   base charge = 50 x 139 = 6_950, fee 50_000 -> destroyed tip 43_050;
///   holdings 1_950_000 vs minted+injected-sinks 1_993_050 -> gap -43_050;
///   the miner's balance stays 0; real-vs-shadow reconcile stays GREEN —
///   the shadow mirrors the defect faithfully, so both implementations lose
///   the same atoms and only the conservation gate reds. That gate is the
///   fail-loud witness for whoever moves the tip credit.
///
/// WHEN FIXED (the tip credit moves into the per-tx projection, so tx1's
/// tip lands in the miner's balance inside tx1's own commit): the miner's
/// balance becomes the tip and the gap closes to 0. Flip EVERY site marked
/// "WHEN FIXED" below in the same change and drop this #[ignore].
#[test]
#[ignore = "reproduces the dormant tip-destruction defect (Finding C); unignore and flip the assertion when the tip credit moves into the per-tx projection"]
fn s12_tip_destroyed_when_a_later_tx_aborts_the_block() {
    let (_sk, pk_s) = keys::keypair_from_seed(&[0x66; 32]);
    let sender = addr_bytes_of_pk(&pk_s);
    let rcpt = fixed_addr(0x97);
    let miner = fixed_addr(0x98);
    let mut hz = DiffHarness::new();
    let funded: u64 = 2_000_000;
    hz.inject_balance(sender, funded);
    hz.reconcile("s12 fresh");
    hz.check_conservation("s12 fresh");

    // tx1: the fee-carrying payer (first spend with inline pk). Its weight
    // is the documented Finding C shape: body 75 + 64 = 139.
    let base_fee: u64 = 50;
    let fee: u64 = 50_000;
    let amount: u64 = 100_000;
    let payer = send_tx_fee(sender, 0, rcpt, amount, fee, Some(pk_s.clone()));
    let weight = shadow_tx_weight(&payer).unwrap();
    assert_eq!(weight, tx_weight(&payer).unwrap(), "model weights agree on the payer");
    let base_charge = base_fee * weight;
    let tip = fee - base_charge;
    assert_eq!(weight, 139, "the documented Finding C weight for this tx shape");
    assert_eq!(base_charge, 6_950, "the documented base charge (50 x 139)");
    assert_eq!(tip, 43_050, "the documented destroyed tip (fee - base charge)");

    // tx2: clears every pre-check (weight, fee floor, nonce, registry, and
    // the fee charge on the projection) and dies at its own send op —
    // aborting the whole advance with tx1 already committed
    let drain = send_tx_fee(sender, 1, rcpt, 9_999_999_999, 50_000, None);

    // drive BOTH implementations directly — deliberately NOT
    // DiffHarness::advance_fee, whose post-advance conservation gate would
    // panic on this state; this repro MEASURES the gap instead of tripping
    // the gate (the gate itself is named below as the future fix's witness)
    let real = hz.actual.advance_block_v03(1, miner, &[payer.clone(), drain.clone()], base_fee, &[]);
    let shadow = hz.shadow.advance_block(1, miner, &[payer, drain], base_fee, &[]);
    assert!(real.is_err(), "the failing tx2 aborts the advance");
    assert!(
        real.as_ref().unwrap_err().contains("insufficient balance"),
        "tx2 dies at its own send op, not at a pre-check: {:?}",
        real
    );
    let sh_err = shadow.as_ref().unwrap_err();
    assert_eq!(sh_err.tx_index, Some(1), "the shadow aborts at the same tx");
    assert!(
        sh_err.reason.contains("insufficient balance"),
        "shadow reason: {}",
        sh_err.reason
    );

    // the committed prefix: tx1's per-tx commit is all in — the sender paid
    // amount + fee in full and the base charge is booked burned
    assert_eq!(
        hz.actual.balances.get(&sender),
        Some(&(funded - amount - fee)),
        "tx1's fee debit committed per-tx (the sender paid base + tip in full)"
    );
    assert_eq!(hz.actual.balances.get(&rcpt), Some(&amount));
    assert_eq!(
        hz.actual.fee_burned_total, base_charge,
        "only tx1's base charge is booked as burned"
    );
    assert_eq!(hz.actual.nonces.get(&sender), Some(&1), "tx1 consumed its nonce");
    // THE DEFECT:
    assert_eq!(
        hz.actual.balances.get(&miner).copied().unwrap_or(0),
        // WHEN FIXED: flip to `tip` — the tip lands in the miner's balance
        // inside tx1's own projection commit.
        0,
        "Finding C: the miner never received tx1's committed tip"
    );

    // real vs shadow still agree atom-for-atom on the defective state (this
    // gate staying GREEN is the proof that the fix moves an ordering, not
    // any balance the two models disagree about)
    hz.reconcile("s12 post");

    // the conservation identity, measured — the same arithmetic
    // check_conservation asserts, kept manual here so this test reports the
    // gap instead of panicking on it. (hz.check_conservation("s12 post") is
    // the gate that REDS on this exact state today; when the fix lands it
    // goes green again — the pre/post gates around the advance are already
    // wired for whoever makes that change.)
    let holdings: i128 = hz.actual.balances.values().map(|&v| v as i128).sum::<i128>()
        + hz.actual.locked.values().map(|&v| v as i128).sum::<i128>()
        + hz.actual.unlocking.iter().map(|(_, a, _)| *a as i128).sum::<i128>()
        + hz.actual.pool as i128
        + hz.actual
            .escrow
            .values()
            .flat_map(|v| v.iter())
            .map(|(_, a)| *a as i128)
            .sum::<i128>();
    let sinks: i128 =
        (hz.actual.burned + hz.actual.escrow_burned + hz.actual.fee_burned_total) as i128;
    let minted: i128 = (hz.actual.coinbase_miner_total + hz.actual.coinbase_stake_total) as i128;
    let rhs: i128 = minted + hz.injected as i128 - sinks;
    let gap = holdings - rhs;
    println!(
        "Finding C measured: holdings {holdings} vs minted+injected-sinks {rhs} -> gap {gap} (destroyed tip {tip})"
    );
    assert_eq!(
        holdings, 1_950_000,
        "exact committed holdings (funded - amount - fee + amount)"
    );
    assert_eq!(rhs, 1_993_050, "exact right-hand side (injected - base charge)");
    // THE DEFECT, measured:
    assert_eq!(
        gap,
        // WHEN FIXED: flip to `0` — conservation closes once the tip credit
        // commits per-tx alongside the fee debit.
        -(tip as i128),
        "global conservation is off by EXACTLY the destroyed tip"
    );

    // the shadow loses exactly the same atoms (independent arithmetic, same
    // identity): agreement on the defect itself, not just on the balances
    let shadow_holdings = hz.shadow.supply_total() as i128;
    let shadow_rhs = (hz.shadow.coinbase_miner_total + hz.shadow.coinbase_stake_total) as i128
        + funded as i128
        - (hz.shadow.burned + hz.shadow.escrow_burned + hz.shadow.fee_burned_total) as i128;
    assert_eq!(
        shadow_holdings - shadow_rhs,
        gap,
        "both implementations are short by exactly the same tip"
    );
}
