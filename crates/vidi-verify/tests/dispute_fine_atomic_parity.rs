// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.

//! M-line dispute-fine ATOMIC parity: the node transition's fine/penalty
//! writers against the auditor's mirror arithmetic, per-atom equality.
//!
//! Three faces, one claim: every fine/penalty atom the node transition
//! writes is exactly the atom the auditor's mirror derives, and the two
//! tools' end-of-ledger books never drift.
//!
//! 1. [`miss_fine_ladder_node_writer_matches_auditor_mirror_per_atom`] —
//!    the miss ladder's own write point
//!    (`StateV03::settle_verifier_attendance`, the same face the block
//!    transition calls at its draw-roster step) against the auditor's
//!    miss-ladder mirror (vidi-verify src/main.rs, the face-5 replay
//!    region): per-event fine atoms, window counts, durations,
//!    punishing-only suspension writes, balance deltas, burned-counter
//!    deltas, the whole-balance floor, the zero-balance no-op, the
//!    64->128->256 escalation burst, the window prune, inert misses.
//! 2. [`dispute_penalty_conviction_node_writer_matches_auditor_mirror_per_atom`]
//!    — the graded conviction writer
//!    (`state_v03::apply_dispute_minority_penalty`, the core's
//!    dispute-apply writer the expanded adjudication round ends in) plus
//!    the full round (`run_expanded_adjudication_from`) against the
//!    auditor's dispute walk (main.rs, the strikes region):
//!    per-conviction bps, burned atoms, strike and blacklist books,
//!    holding deltas across locked/balance/unlocking, the fail-closed
//!    base-overflow refusal, the zero-holdings conviction, the
//!    first/second offense ladder, the fail-open round.
//! 3. [`cross_tool_dispute_shape_ledger_audits_with_equal_m_line_faces`]
//!    — the exe-seam drill: a hermetic vidid-genesis node builds an
//!    M-line-shaped ledger over RPC (funding seal, SEND/LOCK funding of
//!    nine stake legs, carried seal votes including a scripted
//!    attendance gap, a split identity and its adjudication ride
//!    ballots), vidi-verify audits the produced ledger `--json`, and an
//!    in-process replay of the same ledger through
//!    `advance_block_v03_duty` (ONE implementation with the node binary)
//!    must equal the report on every M-line face and every conservation
//!    face. Under the shipped pins (all three `None` at this base) both
//!    sides zero-op the regime faces — the equality still binds every
//!    book and counter bit-exactly, and the same choreography arms live
//!    once the fleet ships the pins `Some`: nothing in this test
//!    reads the pins, both tools re-derive the regime from their own
//!    constants.
//!
//! Mirror transcripts: the auditor's per-event arithmetic consumes the
//! shared tnet-core faces (the ONE implementation); the transcripts below
//! re-state the mirror's wiring (which fields compose the base, which
//! books move) with parity comments naming the auditor region each line
//! mirrors. The auditor's walk itself is exercised end-to-end through
//! the exe in face 3.
//!
//! Standing convention note: the core's verdict face
//! binds the adjudicator ride ballots to the RIDE height
//! (v03::adjudication_verdict_from filters `v.height == ride_height`),
//! while the auditor's panel walk collects its ballots bound to the
//! DISPUTED height (main.rs, the carry.faces panel loop). Face 2 drives
//! the core convention; the ledger of face 3 carries both shapes
//! inertly, so the divergence stays observable, never load-bearing here.
//!
//! Needs the node binary at `VIDID_GENESIS_EXE` for face 3 (loud error,
//! never a skip); this crate's own binary rides
//! `CARGO_BIN_EXE_vidi-verify`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use tnet_core::gov::apply_bps;
use tnet_core::keys;
use tnet_core::ledger_vldg;
use tnet_core::state_v03::{
    apply_dispute_minority_penalty, run_expanded_adjudication_from, BlockDuty, StateV03,
};
use tnet_core::v03::{
    addr_bytes_of_pk, assemble_block, block_hash_v03, coinbase_for, dispute_penalty_bps,
    dispute_repeats_offense, encode_block_v03, encode_seal_v03, expanded_adjudication_size,
    genesis_anchor, merkle_root, pow_seed_v03, quorum_for, seal_leaf, seal_vote_well_formed,
    sign_seal, suspension_duration_for_triggers, tx_sign_msg, verify_miss_fine_atoms,
    AdjudicationVerdict, AssembleParams, BodyV03, SealRelease, SealV03, SealVoteV03,
    SealWorkIdentity, TxV03, DISPUTE_MINORITY_FIRST_BPS, DISPUTE_MINORITY_FULL_BPS,
    MISS_TRIGGER_COUNT, STAKE_GATE_WINDOW_W, TX_KIND_LOCK, TX_KIND_SEND,
};

mod common;

use common::{rpc_raw, wait_rpc_ready};

// ————————————————————————————————————————————————————————————————————————————
// shared helpers
// ————————————————————————————————————————————————————————————————————————————

/// One honest seal vote signed through the ONE shared builder
/// (keys::vr_sig_sign_v2, the v2 preimage) — the same face the wire
/// carries. `height` is the height the vote binds; `nonce`, `seed` and
/// `prompt_sha` name the work identity (the ride ballots of the
/// adjudication round bind the ride height but keep the disputed
/// identity's nonce/seed/prompt).
fn signed_vote(
    sk: &[u8],
    pk: &[u8],
    miner: &[u8; 33],
    height: u64,
    nonce: u64,
    ok: bool,
    tag: u8,
) -> SealVoteV03 {
    let mut v = SealVoteV03 {
        pk: pk.to_vec(),
        seed: [tag; 32],
        nonce,
        height,
        miner: *miner,
        ok,
        toks: if ok { [1, 2, 3, 4] } else { [0i64; 4] },
        logits_digest: if ok { [0xAAu8; 32] } else { [0u8; 32] },
        pow_digest: if ok { [0xBBu8; 32] } else { [0u8; 32] },
        prompt_sha: [tag; 32],
        extras: Vec::new(),
        duration_ms: 0,
        sig: Vec::new(),
    };
    let logits_hex = tnet_core::tx::hex(&v.logits_digest);
    let pow_hex = tnet_core::tx::hex(&v.pow_digest);
    let prompt_hex = tnet_core::tx::hex(&v.prompt_sha);
    let f = keys::VrSignFields {
        seed: &v.seed,
        nonce: v.nonce,
        height: v.height,
        miner: &v.miner,
        ok: v.ok,
        toks: &v.toks[..],
        logits_digest_hex: &logits_hex,
        pow_digest_hex: &pow_hex,
        prompt_sha_hex: &prompt_hex,
        extra: &v.extras,
    };
    v.sig = keys::vr_sig_sign_v2(sk, &f, v.duration_ms).expect("vote signs");
    v
}

fn fixed_miner() -> [u8; 33] {
    let mut m = [0u8; 33];
    m[0] = 0x01;
    m
}

/// (sk, pk, addr) triple from a one-byte seed tag — the fixture legs.
fn leg_key(tag: u8) -> (Vec<u8>, Vec<u8>, [u8; 33]) {
    let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
    let addr = addr_bytes_of_pk(&pk);
    (sk, pk, addr)
}

// ————————————————————————————————————————————————————————————————————————————
// face 1: the miss ladder — node writer vs auditor mirror, per atom
// ————————————————————————————————————————————————————————————————————————————

/// The auditor mirror's miss-ladder books (the replay-side leaves the
/// walk owns beside the carry: main.rs seeds `miss_log` /
/// `suspended_until` / `trigger_count` empty and fills them at the
/// face-5 region).
#[derive(Default)]
struct MirrorBooks {
    miss_log: BTreeMap<[u8; 33], Vec<u64>>,
    suspended_until: BTreeMap<[u8; 33], u64>,
    trigger_count: BTreeMap<[u8; 33], u64>,
    events: u64,
    suspensions: u64,
    fines_total: u128,
}

/// One mirrored ladder step's prediction (the faces
/// `VerifierSuspension` carries, plus the fine the mirror reads).
struct MirrorStep {
    addr: [u8; 33],
    window_count: u64,
    duration: u64,
    until: u64,
    fine: u64,
}

impl MirrorBooks {
    /// The auditor's per-missing-member step, transcribed line-for-line
    /// from the face-5 mirror region of vidi-verify src/main.rs (the
    /// `committee_regime` attendance block):
    /// - `miss_events_replayed += 1`;
    /// - `log.push(h)` then `retain(h - mh < STAKE_GATE_WINDOW_W)`;
    /// - `log.len() >= MISS_TRIGGER_COUNT`: one CHECKED increment on the
    ///   LIFETIME `trigger_count` book (never reset by any window or
    ///   regime change, overflow fails closed) and
    ///   `dur = suspension_duration_for_triggers(c)` over the
    ///   POST-increment count;
    /// - `dur > 0`: `until = h + dur`, punishing-only max into
    ///   `suspended_until`, `suspensions_replayed += 1`, and the fine
    ///   `verify_miss_fine_atoms(balance)` off the BALANCE ONLY added to
    ///   `miss_fine_replayed`.
    /// `balances` is the state the walk reads at this point (the
    /// replay's carried table — here the test hands the node state's own
    /// table before the writer runs, the same read point).
    fn step(&mut self, balances: &BTreeMap<[u8; 33], u64>, addr: &[u8; 33], h: u64) -> MirrorStep {
        self.events += 1;
        let log = self.miss_log.entry(*addr).or_default();
        log.push(h);
        log.retain(|&mh| h.saturating_sub(mh) < STAKE_GATE_WINDOW_W);
        let window_count = log.len() as u64;
        let mut duration = 0u64;
        let mut fine = 0u64;
        let mut until = 0u64;
        if window_count >= MISS_TRIGGER_COUNT as u64 {
            let c = self.trigger_count.entry(*addr).or_insert(0);
            *c = c
                .checked_add(1)
                .expect("lifetime trigger count overflow (fail-closed)");
            duration = suspension_duration_for_triggers(*c);
        }
        if duration > 0 {
            until = h.saturating_add(duration);
            let cur = self.suspended_until.get(addr).copied().unwrap_or(0);
            if until > cur {
                self.suspended_until.insert(*addr, until);
            }
            self.suspensions += 1;
            // the fine reads the BALANCE ONLY (the balance-only fine face the
            // mirror names at its call site)
            let bal = balances.get(addr).copied().unwrap_or(0);
            fine = verify_miss_fine_atoms(bal);
            self.fines_total += u128::from(fine);
        }
        MirrorStep {
            addr: *addr,
            window_count,
            duration,
            until,
            fine,
        }
    }
}

/// The whole ladder, atom for atom: full fine, whole-balance floor,
/// zero-balance no-op, inert misses below the trigger, the escalation
/// burst, the punishing-only max, the window prune, and every book.
#[test]
fn miss_fine_ladder_node_writer_matches_auditor_mirror_per_atom() {
    // five drawn members with distinct balance faces: never absent,
    // above the fine, below it, no entry at all, and a deep pocket for
    // the escalation burst
    let keys5 = [leg_key(0x51), leg_key(0x52), leg_key(0x53), leg_key(0x54), leg_key(0x55)];
    let (att, rich, poor, empty, esc) =
        (keys5[0].2, keys5[1].2, keys5[2].2, keys5[3].2, keys5[4].2);
    let key_of = |addr: &[u8; 33]| -> (Vec<u8>, Vec<u8>) {
        let k = keys5.iter().find(|(_, _, a)| a == addr).expect("roster member");
        (k.0.clone(), k.1.clone())
    };
    let miner = fixed_miner();
    let roster_vec = [att, rich, poor, empty, esc];
    let roster: BTreeSet<[u8; 33]> = roster_vec.iter().copied().collect();

    let mut st = StateV03::default();
    st.balances.insert(rich, 5_000_000_000);
    st.balances.insert(poor, 700_000_000);
    st.balances.insert(esc, 50_000_000_000);

    let mut books = MirrorBooks::default();
    // the absence schedule: three consecutive misses arm the trigger for
    // four members at once (distinct fine faces side by side), the deep
    // pocket then escalates alone, and one late miss exercises the
    // window prune against the aged entries
    let mut schedule: BTreeMap<u64, Vec<[u8; 33]>> = BTreeMap::new();
    for h in [1000u64, 1001, 1002] {
        schedule.insert(h, vec![rich, poor, empty, esc]);
    }
    for h in [1003u64, 1004, 1005, 1006, 1020] {
        schedule.insert(h, vec![esc]);
    }

    for h in 1000u64..=1020 {
        let absent = schedule.remove(&h).unwrap_or_default();
        let absent_set: BTreeSet<[u8; 33]> = absent.iter().copied().collect();
        let attending: Vec<[u8; 33]> = roster_vec
            .iter()
            .filter(|a| !absent_set.contains(*a))
            .copied()
            .collect();
        let admitted: Vec<SealVoteV03> = attending
            .iter()
            .map(|a| {
                let (sk, pk) = key_of(a);
                signed_vote(&sk, &pk, &miner, h, h, true, h as u8)
            })
            .collect();
        // every admitted vote must be valid at h (the writer's
        // attendance face reads exactly this validity definition)
        for v in &admitted {
            assert!(
                tnet_core::v03::seal_vote_valid_at(v, h),
                "fixture vote must be valid at its own height"
            );
        }

        // the mirror transcript runs FIRST, over the same pre-event
        // state the auditor walk would read (no other writer moves
        // balances between the read and the settle here)
        let mut predicted: BTreeMap<[u8; 33], MirrorStep> = BTreeMap::new();
        for a in &absent {
            let s = books.step(&st.balances, a, h);
            predicted.insert(s.addr, s);
        }

        // balance and burned snapshots around the write point
        let pre_bal: BTreeMap<[u8; 33], u64> = absent
            .iter()
            .map(|a| (*a, st.balances.get(a).copied().unwrap_or(0)))
            .collect();
        let pre_burned = st.burned;

        // THE NODE TRANSITION'S OWN WRITER (the face advance_block_v03
        // calls at its draw-roster step)
        let (fired, _attended) = st
            .settle_verifier_attendance(h, &roster, &admitted)
            .expect("settle succeeds");

        // per-atom equality: fired triggers vs the mirrored predictions,
        // matched by address (the writer iterates the roster set, the
        // transcript the schedule order)
        let predicted_fired: u64 = predicted.values().filter(|e| e.duration > 0).count() as u64;
        assert_eq!(
            fired.len() as u64,
            predicted_fired,
            "h={h}: the writer must fire exactly the mirrored triggers"
        );
        let mut burned_delta = st.burned - pre_burned;
        for f in &fired {
            let e = predicted.get(&f.addr).expect("fired member was scheduled absent");
            assert_eq!(f.window_count, e.window_count, "h={h}: the post-push window count");
            assert_eq!(f.duration, e.duration, "h={h}: the derived duration");
            assert_eq!(f.until, e.until, "h={h}: the absolute lift height");
            assert_eq!(f.burned, e.fine, "h={h}: THE FINE ATOM");
            // the balance moved down by exactly the fine, atom for atom
            let post = st.balances.get(&f.addr).copied().unwrap_or(0);
            let pre = pre_bal.get(&f.addr).copied().unwrap_or(0);
            assert_eq!(
                pre - post,
                f.burned,
                "h={h}: balance delta must equal the fine"
            );
            burned_delta -= f.burned;
        }
        assert_eq!(
            burned_delta, 0,
            "h={h}: the burned counter moved by exactly the fired fines"
        );

        // the books line up after every height
        assert_eq!(st.miss_log, books.miss_log, "h={h}: miss_log book parity");
        assert_eq!(
            st.suspended_until, books.suspended_until,
            "h={h}: suspended_until book parity"
        );
        assert_eq!(
            st.trigger_count, books.trigger_count,
            "h={h}: trigger_count book parity"
        );
    }

    // total atom parity: the burned counter holds exactly the mirrored
    // fine sum (no other writer exists in this scenario)
    assert_eq!(u128::from(st.burned), books.fines_total, "total fine atoms");
    // 17 miss events: 4 members x 3 heights + the esc burst (4) + the
    // pruned-window late miss; 9 triggers: the 4 at h=1002 and the 5
    // esc triggers at 1003..1006 and 1020
    assert_eq!(books.events, 17, "every absence is one event");
    assert_eq!(books.suspensions, 9, "every in-window trigger count >= 3 fires");
    assert_eq!(books.fines_total, 7_700_000_000, "1G + 0.7G + 0 + 6 x 1G");

    // the individual faces at the end of the ladder:
    // - RICH paid the flat fine once (5G -> 4G)
    assert_eq!(st.balances.get(&rich), Some(&4_000_000_000));
    // - POOR paid the WHOLE balance (the below-fine floor, 0.7G -> 0)
    assert_eq!(st.balances.get(&poor), Some(&0));
    // - EMPTY burned nothing and still owns no balance entry
    assert_eq!(st.balances.get(&empty), None);
    // - ESC paid six flat fines (50G -> 44G)
    assert_eq!(st.balances.get(&esc), Some(&44_000_000_000));
    // - the never-absent member never entered the log
    assert!(!st.miss_log.contains_key(&att));
    // - the escalation + prune: ESC's log holds 1001..1006 and the late
    //   miss at 1020 (the 1000 entry aged out: 1020 - 1000 = 20 is not
    //   < STAKE_GATE_WINDOW_W)
    assert_eq!(
        st.miss_log.get(&esc).expect("esc log"),
        &[1001u64, 1002, 1003, 1004, 1005, 1006, 1020]
    );
    // - the punishing-only max: ESC's last trigger (the sixth LIFETIME
    //   trigger c=6 -> D(6) = 2048 blocks at h=1020) lifted the entry to
    //   3068; the escalation walk c=1..6 derived 64/128/256/512/1024/2048
    //   (the A-case lifetime doubling — the retired window-count ladder
    //   would have re-derived 128s off the sliding log instead)
    assert_eq!(st.suspended_until.get(&esc), Some(&3068));
    // - the lifetime counts: ESC walked six triggers, the one-shot
    //   members hold one each
    assert_eq!(st.trigger_count.get(&esc), Some(&6));
    assert_eq!(st.trigger_count.get(&rich), Some(&1));
    assert_eq!(st.trigger_count.get(&poor), Some(&1));
    assert_eq!(st.trigger_count.get(&empty), Some(&1));
    // - the one-trigger faces: RICH/POOR/EMPTY lifted to 1066 at h=1002
    assert_eq!(st.suspended_until.get(&rich), Some(&1066));
    assert_eq!(st.suspended_until.get(&poor), Some(&1066));
    assert_eq!(st.suspended_until.get(&empty), Some(&1066));
}

// ————————————————————————————————————————————————————————————————————————————
// face 2: the graded dispute conviction — node writer vs auditor mirror
// ————————————————————————————————————————————————————————————————————————————

/// The auditor mirror's per-loser conviction face, transcribed from the
/// dispute walk of vidi-verify src/main.rs (the strikes region):
/// - `prior = strikes.get(loser)` (0 default);
/// - `bps = dispute_penalty_bps(prior)` (the graded pick);
/// - `repeat = dispute_repeats_offense(prior)`;
/// - base = balance + locked + the address's unlocking entries;
/// - `atoms = u128::from(apply_bps(base, bps))` (the only split
///   arithmetic);
/// - a base over u64 = the overflow face (the mirror pushes the
///   overflow finding and books 0 — the transition must have refused it
///   fail-closed).
struct MirrorDispute {
    prior: u8,
    bps: u16,
    repeat: bool,
    base: Option<u64>,
    atoms: Option<u128>,
}

fn mirror_dispute_atoms(st: &StateV03, addr: &[u8; 33]) -> MirrorDispute {
    let prior = st.strikes.get(addr).copied().unwrap_or(0);
    let bps = dispute_penalty_bps(prior);
    let repeat = dispute_repeats_offense(prior);
    let bal = st.balances.get(addr).copied().unwrap_or(0);
    let lkd = st.locked.get(addr).copied().unwrap_or(0);
    let unl: u64 = st
        .unlocking
        .iter()
        .filter(|(a, _, _)| a == addr)
        .map(|(_, amt, _)| *amt)
        .sum();
    let base = bal.checked_add(lkd).and_then(|t| t.checked_add(unl));
    let atoms = base.map(|b| u128::from(apply_bps(b, bps)));
    MirrorDispute {
        prior,
        bps,
        repeat,
        base,
        atoms,
    }
}

/// Snapshot one address's holdings (locked, balance, unlocking) — the
/// faces the seizure deltas are asserted against.
fn holdings(st: &StateV03, addr: &[u8; 33]) -> (u64, u64, u64) {
    (
        st.locked.get(addr).copied().unwrap_or(0),
        st.balances.get(addr).copied().unwrap_or(0),
        st.unlocking
            .iter()
            .filter(|(a, _, _)| a == addr)
            .map(|(_, amt, _)| *amt)
            .sum(),
    )
}

#[test]
fn dispute_penalty_conviction_node_writer_matches_auditor_mirror_per_atom() {
    let (_x_sk, _x_pk, x) = leg_key(0x61);
    let (_y_sk, _y_pk, y) = leg_key(0x62);
    let (_z_sk, _z_pk, z) = leg_key(0x63);
    let (_w_sk, _w_pk, w) = leg_key(0x64);

    let mut st = StateV03::default();
    // X: the first-offense face across all three holding kinds
    // (locked 16G + balance 3G + unlocking 1G = 20G)
    st.locked.insert(x, 16_000_000_000);
    st.balances.insert(x, 3_000_000_000);
    st.unlocking.push((x, 1_000_000_000, 99_999));
    st.locked_since.insert(x, 100);
    // Y: the second-offense face (a prior strike on the books;
    // locked 8G + balance 0.5G = 8.5G)
    st.locked.insert(y, 8_000_000_000);
    st.balances.insert(y, 500_000_000);
    st.locked_since.insert(y, 100);
    st.strikes.insert(y, 1);
    // Z: the zero-holdings face (convicted while holding nothing)
    // W: the overflow face (holdings that sum past u64)
    st.locked.insert(w, u64::MAX);
    st.balances.insert(w, 1);

    // — first offense (X): mirror first, writer second, atoms equal —
    let m = mirror_dispute_atoms(&st, &x);
    assert_eq!(m.prior, 0);
    assert_eq!(m.bps, DISPUTE_MINORITY_FIRST_BPS);
    assert_eq!(m.bps, 5_000);
    assert!(!m.repeat);
    assert_eq!(m.base, Some(20_000_000_000));
    assert_eq!(m.atoms, Some(10_000_000_000));
    let (lk0, bal0, un0) = holdings(&st, &x);
    let burned0 = st.burned;
    let r = apply_dispute_minority_penalty(&mut st, &x).expect("first conviction applies");
    assert_eq!(r.addr, x);
    assert_eq!(r.bps, m.bps, "the graded bps pick");
    assert_eq!(
        u128::from(r.burned),
        m.atoms.expect("no overflow here"),
        "THE PENALTY ATOMS"
    );
    assert_eq!(r.strikes, m.prior + 1, "the strike book");
    assert_eq!(r.escalated, m.repeat, "the repeat face");
    assert!(!r.escalated);
    // holding deltas: locked first (the seizure order), balance and
    // unlocking untouched while locked covers the take
    assert_eq!(st.locked.get(&x), Some(&(lk0 - 10_000_000_000)));
    assert_eq!(st.locked.get(&x), Some(&6_000_000_000));
    assert_eq!(st.balances.get(&x), Some(&bal0));
    assert_eq!(
        st.unlocking
            .iter()
            .filter(|(a, _, _)| *a == x)
            .map(|(_, amt, _)| *amt)
            .sum::<u64>(),
        un0
    );
    assert_eq!(
        st.burned,
        burned0 + 10_000_000_000,
        "the burned counter moved by the seizure"
    );
    assert_eq!(st.strikes.get(&x), Some(&1));
    assert!(!st.blacklist.contains(&x), "first offense never blacklists");
    assert_eq!(
        st.locked_since.get(&x),
        Some(&100),
        "a partial seizure keeps the stake record"
    );

    // — second offense (Y): the full seizure + the blacklist leaf —
    let m = mirror_dispute_atoms(&st, &y);
    assert_eq!(m.prior, 1);
    assert_eq!(m.bps, DISPUTE_MINORITY_FULL_BPS);
    assert_eq!(m.bps, 10_000);
    assert!(m.repeat);
    assert_eq!(m.base, Some(8_500_000_000));
    assert_eq!(m.atoms, Some(8_500_000_000));
    let burned_y = st.burned;
    let r = apply_dispute_minority_penalty(&mut st, &y).expect("second conviction applies");
    assert_eq!(r.addr, y);
    assert_eq!(r.bps, m.bps);
    assert_eq!(
        u128::from(r.burned),
        m.atoms.expect("no overflow here"),
        "THE PENALTY ATOMS"
    );
    assert_eq!(r.strikes, 2);
    assert!(r.escalated);
    assert_eq!(st.locked.get(&y), Some(&0), "locked emptied first");
    assert_eq!(st.balances.get(&y), Some(&0), "balance made up the remainder");
    assert_eq!(st.burned, burned_y + 8_500_000_000);
    assert_eq!(st.strikes.get(&y), Some(&2));
    assert!(
        st.blacklist.contains(&y),
        "the terminal face inserts the blacklist leaf"
    );
    assert_eq!(
        st.locked_since.get(&y),
        None,
        "an emptied stake loses its establishment record"
    );

    // — zero holdings (Z): the conviction still strikes, burns nothing —
    let m = mirror_dispute_atoms(&st, &z);
    assert_eq!(m.prior, 0);
    assert_eq!(m.base, Some(0));
    assert_eq!(m.atoms, Some(0));
    let burned_z = st.burned;
    let r = apply_dispute_minority_penalty(&mut st, &z).expect("zero-holdings conviction applies");
    assert_eq!(r.burned, 0, "THE PENALTY ATOMS: zero");
    assert_eq!(r.strikes, 1);
    assert!(!r.escalated);
    assert_eq!(st.burned, burned_z, "nothing burned");
    assert_eq!(st.strikes.get(&z), Some(&1));

    // — overflow (W): the writer refuses fail-closed, state untouched —
    let m = mirror_dispute_atoms(&st, &w);
    assert_eq!(m.base, None, "u64::MAX + 1 overflows the mirror's base too");
    assert_eq!(m.atoms, None, "the mirror books 0 and flags the finding");
    let (wl, wb, _wu) = holdings(&st, &w);
    let burned_w = st.burned;
    assert!(
        apply_dispute_minority_penalty(&mut st, &w).is_err(),
        "the transition must refuse the conviction fail-closed"
    );
    assert_eq!(
        holdings(&st, &w),
        (wl, wb, 0),
        "the refusal leaves the holdings untouched"
    );
    assert_eq!(st.burned, burned_w);
    assert_eq!(st.strikes.get(&w), None, "no strike on a refused conviction");

    // — the full expanded round: detect -> draw -> verdict -> conviction —
    full_round_and_fail_open_faces();
}

/// The expanded-adjudication round driven end-to-end through the core's
/// own driver (state_v03::run_expanded_adjudication_from — the exact
/// face the block transition calls at its dispute step): one split
/// identity, eight ride ballots, one conviction matching the mirror's
/// atoms; then the same round with no ballots failing open.
fn full_round_and_fail_open_faces() {
    // nine eligible members: the expanded panel draws
    // expanded_adjudication_size(3, 1) = 8 seats whose Q' is
    // quorum_for(8) = 6, so eight ok ballots clear the gate
    assert_eq!(expanded_adjudication_size(3, 1), 8);
    assert_eq!(quorum_for(8), 6);
    let tags: [u8; 9] = [0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79];
    let legs: Vec<(Vec<u8>, Vec<u8>, [u8; 33])> = tags.iter().map(|t| leg_key(*t)).collect();
    let miner = fixed_miner();
    let disputed: u64 = 5000;
    let ride: u64 = 5001;
    let pin = Some(disputed); // detection at the disputed height, verdict at the ride

    let mut st = StateV03::default();
    // the accused holds a distinct face (locked 16G + balance 0.1G);
    // every member carries a real locked stake for the draw table
    for (i, (_, _, addr)) in legs.iter().enumerate() {
        st.locked.insert(*addr, 16_000_000_000);
        st.balances.insert(*addr, 100_000_000 + i as u64 * 400_000_000);
        st.locked_since.insert(*addr, 4000);
    }
    let accused = legs[0].2;
    let accused_holdings = holdings(&st, &accused);

    let standing: BTreeSet<[u8; 33]> = [legs[0].2, legs[1].2, legs[2].2].into_iter().collect();
    // the disputed height's faces: legs 1-2 affirm the identity, the
    // accused signs the not-ok face — one split identity
    let standing_votes: Vec<SealVoteV03> = vec![
        signed_vote(&legs[1].0, &legs[1].1, &miner, disputed, disputed, true, 7),
        signed_vote(&legs[2].0, &legs[2].1, &miner, disputed, disputed, true, 7),
        signed_vote(&legs[0].0, &legs[0].1, &miner, disputed, disputed, false, 7),
    ];
    // the ride ballots: members 1..=8 affirm the DISPUTED identity while
    // binding the RIDE height (the core's verdict face filters
    // v.height == ride_height and groups by seed/nonce/miner/prompt)
    let adj_votes: Vec<SealVoteV03> = legs[1..]
        .iter()
        .map(|(sk, pk, _)| signed_vote(sk, pk, &miner, ride, disputed, true, 7))
        .collect();
    for v in &adj_votes {
        assert!(seal_vote_well_formed(v).is_ok(), "ride ballots are well formed");
    }

    let prev_hash = [0xA5u8; 32];
    let min_lock: u128 = 10_000_000_000;

    // the mirror transcript for the accused, over the PRE-round state
    let m = mirror_dispute_atoms(&st, &accused);
    assert_eq!(m.prior, 0);
    assert_eq!(m.bps, DISPUTE_MINORITY_FIRST_BPS);
    let expected_atoms = m.atoms.expect("holdings fit u64");
    assert!(expected_atoms > 0);

    let burned_pre = st.burned;
    let outcome = run_expanded_adjudication_from(
        &mut st,
        pin,
        &prev_hash,
        disputed,
        &standing,
        &standing_votes,
        &adj_votes,
        min_lock,
        None,
        None,
    )
    .expect("the round applies");
    // the round detected exactly the one split and judged it valid
    assert_eq!(outcome.receipts.len(), 1, "one conviction");
    assert_eq!(outcome.verdicts.len(), 1);
    assert_eq!(outcome.verdicts[0].1, AdjudicationVerdict::WorkValid);
    let id = SealWorkIdentity {
        seed: [7u8; 32],
        nonce: disputed,
        miner,
        prompt_sha: [7u8; 32],
    };
    assert_eq!(outcome.verdicts[0].0, id, "the disputed identity");
    assert_eq!(
        outcome.adjudicators.len(),
        8,
        "the expanded panel drew its full seat count"
    );
    // THE CONVICTION ATOMS equal the mirror's arithmetic exactly
    let r = &outcome.receipts[0];
    assert_eq!(r.addr, accused);
    assert_eq!(r.bps, DISPUTE_MINORITY_FIRST_BPS);
    assert_eq!(u128::from(r.burned), expected_atoms, "THE PENALTY ATOMS");
    assert_eq!(r.strikes, 1);
    assert!(!r.escalated);
    assert_eq!(st.strikes.get(&accused), Some(&1));
    assert!(!st.blacklist.contains(&accused));
    assert_eq!(st.burned, burned_pre + r.burned, "the burned counter holds the seizure");
    let (lk, bal, un) = holdings(&st, &accused);
    assert_eq!(
        lk + bal + un,
        accused_holdings.0 + accused_holdings.1 + accused_holdings.2 - r.burned,
        "holdings shrank by exactly the seized atoms"
    );

    // — the fail-open face: the same round with NO ballots resolves to
    // no penalty for anyone (the fail-open face the mirror counts as its
    // adjudication_failopen_replayed) —
    let mut st2 = StateV03::default();
    for (_, _, addr) in legs.iter() {
        st2.locked.insert(*addr, 16_000_000_000);
        st2.locked_since.insert(*addr, 4000);
    }
    let burned2 = st2.burned;
    let outcome = run_expanded_adjudication_from(
        &mut st2,
        pin,
        &prev_hash,
        disputed,
        &standing,
        &standing_votes,
        &[],
        min_lock,
        None,
        None,
    )
    .expect("the fail-open round applies");
    assert_eq!(outcome.receipts.len(), 0, "nobody is penalized");
    assert_eq!(outcome.verdicts.len(), 1);
    assert_eq!(outcome.verdicts[0].1, AdjudicationVerdict::Unresolved);
    assert!(st2.strikes.is_empty(), "no strike on a failed-open round");
    assert!(st2.blacklist.is_empty());
    assert_eq!(st2.burned, burned2, "nothing burned");
}

// ————————————————————————————————————————————————————————————————————————————
// face 3: the exe-seam drill — hermetic node ledger vs the auditor report
// ————————————————————————————————————————————————————————————————————————————

fn node_exe() -> PathBuf {
    match std::env::var("VIDID_GENESIS_EXE") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => panic!(
            "VIDID_GENESIS_EXE is not set - build the node \
             (vidi-node: cargo build -p tnet-node --bin vidid-genesis) and point \
             the variable at vidid-genesis.exe"
        ),
    }
}

/// Owns the spawned node; kill+reap on EVERY exit path (a panic
/// mid-drill must not leak a node holding its port).
struct NodeGuard(Option<std::process::Child>);

impl NodeGuard {
    fn stop_now(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for NodeGuard {
    fn drop(&mut self) {
        self.stop_now();
    }
}

fn reserve_port() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind :0");
    let port = l.local_addr().expect("addr").port();
    drop(l);
    format!("127.0.0.1:{port}")
}

use tnet_core::hex_encode as to_hex;

fn hex32(s: &str) -> [u8; 32] {
    let b = tnet_core::tx::hex_to_bytes(s).expect("hex");
    <[u8; 32]>::try_from(b.as_slice()).expect("32B")
}

/// Assemble a block from a template's header facts with the CALLER's
/// body (txs, seal votes, seals) and submit it through hit — the drill's
/// direct-assembly pattern generalized to the full body face.
fn hit_with_body(
    rpc: &str,
    tpl: &serde_json::Value,
    body: &BodyV03,
    prev: &mut [u8; 32],
    prev_ts: &mut u64,
    h: u64,
) -> [u8; 32] {
    let params = AssembleParams {
        height: h,
        prev: hex32(tpl.get("prev").and_then(serde_json::Value::as_str).expect("prev")),
        ts: *prev_ts + 1,
        bits: tpl
            .get("bits")
            .and_then(serde_json::Value::as_u64)
            .expect("bits") as u8,
        miner: tnet_core::tx::hex_to_bytes(
            tpl.get("miner")
                .and_then(serde_json::Value::as_str)
                .expect("miner"),
        )
        .expect("hex")
        .try_into()
        .expect("33B"),
        state_root: tpl
            .get("state_root")
            .and_then(serde_json::Value::as_str)
            .map(hex32),
        // the template carries the schedule's demand; the header's
        // fee_burned claim must equal the Σ base charges of the txs
        // riding THIS body (check_header_fee_burned's exact face, the
        // shared tx_weight arithmetic), not the empty draft's echo
        base_fee: tpl
            .get("base_fee")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0),
        fee_burned: {
            let base = tpl
                .get("base_fee")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let mut total: u64 = 0;
            for t in &body.txs {
                let w = tnet_core::v03::tx_weight(t).expect("tx weight");
                total = total
                    .checked_add(base.checked_mul(w).expect("base charge"))
                    .expect("fee_burned sum");
            }
            total
        },
    };
    let mut block = assemble_block(&params, body).expect("assemble");
    block.header.unit.seed = pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
    let hash = block_hash_v03(&block).expect("hash");
    let face = to_hex(&encode_block_v03(&block).expect("face"));
    let hit = rpc_raw(rpc, &format!(r#"{{"hit":{{"face":"{face}"}}}}"#));
    assert_eq!(
        hit.pointer("/hitr/ok").and_then(serde_json::Value::as_bool),
        Some(true),
        "h={h} accepted: {hit}"
    );
    *prev = hash;
    *prev_ts = params.ts;
    hash
}

fn plain_template(rpc: &str, miner_hex: &str) -> serde_json::Value {
    rpc_raw(rpc, &format!(r#"{{"template":{{"miner":"{miner_hex}"}}}}"#))
        .get("template")
        .cloned()
        .unwrap_or_else(|| panic!("template refused"))
}

fn make_seal(
    sk: &[u8],
    pk: &[u8],
    miner: &[u8; 33],
    leaves_of: &BTreeMap<u64, [u8; 32]>,
    carries_pk: bool,
) -> SealV03 {
    let first = *leaves_of.keys().next().expect("range");
    let last = *leaves_of.keys().next_back().expect("range");
    let ordered: Vec<[u8; 32]> = leaves_of.iter().map(|(h, bh)| seal_leaf(*h, bh)).collect();
    let mut seal = SealV03 {
        carries_pk,
        miner: *miner,
        first_height: first,
        last_height: last,
        count: ordered.len() as u32,
        block_root: merkle_root(&ordered),
        pk: if carries_pk { Some(pk.to_vec()) } else { None },
        sig: Vec::new(),
    };
    sign_seal(sk, pk, &mut seal).expect("sign");
    seal
}

/// One SEND tx from the miner to a leg (funding). The fee prices through
/// the ONE shared face (min_fee_at) against the height's base_fee — the
/// same pricing the node's admission floor names — and the signature is
/// taken AFTER the fee is set (the fee rides the signed message).
fn send_tx(
    miner: &[u8; 33],
    miner_pk: &[u8],
    sk: &[u8],
    to: &[u8; 33],
    amount: u64,
    nonce: u64,
    base_fee: u64,
) -> TxV03 {
    let mut t = TxV03 {
        challenge: None,
        htlc: None,
        kind: TX_KIND_SEND,
        from: *miner,
        nonce,
        fee: 0,
        to: *to,
        amount,
        ops: vec![],
        gov: None,
        first_pk: Some(miner_pk.to_vec()),
        sig: Vec::new(),
    };
    t.fee = tnet_core::v03::min_fee_at(base_fee, &t).expect("fee prices");
    let msg = tx_sign_msg(&t).expect("sign msg");
    t.sig = keys::sign_checked(sk, miner_pk, &msg).expect("sign");
    t
}

/// One LOCK tx from a leg (stake establishment); fee priced as in
/// send_tx.
fn lock_tx(sk: &[u8], pk: &[u8], from: &[u8; 33], amount: u64, base_fee: u64) -> TxV03 {
    let mut t = TxV03 {
        challenge: None,
        htlc: None,
        kind: TX_KIND_LOCK,
        from: *from,
        nonce: 0,
        fee: 0,
        to: [0u8; 33],
        amount,
        ops: vec![],
        gov: None,
        first_pk: Some(pk.to_vec()),
        sig: Vec::new(),
    };
    t.fee = tnet_core::v03::min_fee_at(base_fee, &t).expect("fee prices");
    let msg = tx_sign_msg(&t).expect("sign msg");
    t.sig = keys::sign_checked(sk, pk, &msg).expect("sign");
    t
}

fn empty_body() -> BodyV03 {
    BodyV03 {
        seal_votes: vec![],
        txs: vec![],
        seals: vec![],
        vouches: vec![],
        service_vouches: vec![],
    }
}

/// The replay-side M-line observation: the raw state the shipped
/// transition ended with, plus the per-height event counts the report's
/// faces must mirror.
#[derive(Default)]
struct ReplayTally {
    miss_events: u64,
    suspensions: u64,
    strike_sum: u64,
    blacklist_len: u64,
    suspended_len: u64,
    final_burned: u64,
    balances_sum: u64,
    locked_sum: u64,
}

/// The exe-seam drill: hermetic node builds the M-line-shaped ledger,
/// the auditor reports on it, an in-process replay of the same ledger
/// through the shipped transition must equal the report on every
/// M-line face and every conservation face.
#[test]
fn cross_tool_dispute_shape_ledger_audits_with_equal_m_line_faces() {
    // — keys: the miner funds nine stake legs with distinct balance
    // faces (the dispute/miss faces differ per leg once the regime
    // arms) —
    let (m_sk, m_pk) = keys::keypair_from_seed(&[0x4Du8; 32]);
    let m_addr = addr_bytes_of_pk(&m_pk);
    let miner_hex = to_hex(&m_addr);
    let leg_tags: [u8; 9] = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39];
    let legs: Vec<(Vec<u8>, Vec<u8>, [u8; 33])> =
        leg_tags.iter().map(|t| leg_key(*t)).collect();

    let lock_amount: u64 = 16_000_000_000;
    let extra = |i: usize| 100_000_000 + i as u64 * 400_000_000;
    let t_fund: u64 = (0..9).map(|i| lock_amount + extra(i)).sum();
    let t_release: u64 = (1..=8u64).map(|h| coinbase_for(h).0).sum();
    assert!(t_release > t_fund, "eight plain blocks must fund the nine legs");

    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("dispfine_{}_{}", std::process::id(), uniq));
    std::fs::create_dir_all(&dir).expect("tmp dir");

    let rpc = reserve_port();
    let mut cmd = Command::new(node_exe());
    cmd.arg("--mode")
        .arg("ordering")
        .arg("--data")
        .arg(&dir)
        .arg("--rpc")
        .arg(&rpc);
    cmd.env("TN_TEST_SKIP_GPU", "1");
    let out = std::fs::File::create(dir.join("ord-stdout.log")).expect("log");
    let err = std::fs::File::create(dir.join("ord-stderr.log")).expect("log");
    cmd.stdout(Stdio::from(out));
    cmd.stderr(Stdio::from(err));
    let mut node = NodeGuard(Some(cmd.spawn().expect("spawn node")));
    common::register(&dir, &[&rpc]);

    wait_rpc_ready(&rpc, &dir.join("ord-stderr.log"));
    let anchor = genesis_anchor().expect("anchor");
    let mut prev: [u8; 32] = anchor;
    let mut prev_ts: u64 = 0;
    let mut hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();

    // h=1..8 plain blocks (escrow accrues for the miner)
    for h in 1..=8u64 {
        let tpl = plain_template(&rpc, &miner_hex);
        hit_with_body(&rpc, &tpl, &empty_body(), &mut prev, &mut prev_ts, h);
        hashes.insert(h, prev);
    }

    // h=9: the funding seal [1..=8] releases the escrow into the
    // balance and registers the miner's pk (the drill's choreography)
    let real: BTreeMap<u64, [u8; 32]> =
        hashes.range(1..=8).map(|(h, hash)| (*h, *hash)).collect();
    let funding = make_seal(&m_sk, &m_pk, &m_addr, &real, true);
    let tpl = rpc_raw(
        &rpc,
        &format!(
            r#"{{"template":{{"miner":"{miner_hex}","seals":["{}"]}}}}"#,
            to_hex(&encode_seal_v03(&funding).expect("enc"))
        ),
    )
    .get("template")
    .cloned()
    .expect("seal template");
    let seal_body = BodyV03 {
        seals: vec![funding],
        ..empty_body()
    };
    hit_with_body(&rpc, &tpl, &seal_body, &mut prev, &mut prev_ts, 9);
    hashes.insert(9, prev);

    // h=10: nine SEND txs fund the legs (lock face + balance extra);
    // the fees price against THIS height's base_fee (the template's
    // schedule demand)
    let tpl = plain_template(&rpc, &miner_hex);
    let base10 = tpl
        .get("base_fee")
        .and_then(serde_json::Value::as_u64)
        .expect("base_fee");
    let sends: Vec<TxV03> = legs
        .iter()
        .enumerate()
        .map(|(i, (_, _pk, addr))| {
            send_tx(&m_addr, &m_pk, &m_sk, addr, lock_amount + extra(i), i as u64, base10)
        })
        .collect();
    let send_body = BodyV03 {
        txs: sends,
        ..empty_body()
    };
    hit_with_body(&rpc, &tpl, &send_body, &mut prev, &mut prev_ts, 10);
    hashes.insert(10, prev);

    // h=11: nine LOCK txs establish the stake
    let tpl = plain_template(&rpc, &miner_hex);
    let base11 = tpl
        .get("base_fee")
        .and_then(serde_json::Value::as_u64)
        .expect("base_fee");
    let locks: Vec<TxV03> = legs
        .iter()
        .map(|(sk, pk, addr)| lock_tx(sk, pk, addr, lock_amount, base11))
        .collect();
    let lock_body = BodyV03 {
        txs: locks,
        ..empty_body()
    };
    hit_with_body(&rpc, &tpl, &lock_body, &mut prev, &mut prev_ts, 11);
    hashes.insert(11, prev);

    // — plain filler up to the vote-segment activation: the encoder
    // fail-closes carried seal votes below the committee pin, so the
    // choreography's vote faces ride only from there (the pin is read
    // from the shared constant — never hardcoded — so the armed
    // post-activation world needs no edit here) —
    let votes_from = tnet_core::v03::VERIFY_COMMITTEE_ACTIVATION_HEIGHT
        .expect("the committee pin arms the seal-vote segment");
    for h in 12..votes_from {
        let tpl = plain_template(&rpc, &miner_hex);
        hit_with_body(&rpc, &tpl, &empty_body(), &mut prev, &mut prev_ts, h);
        hashes.insert(h, prev);
    }

    // the vote bodies (the pre-draw segment cap is 8, so the
    // choreography never rides more than eight faces per block; and
    // from the committee pin on every block needs the Q distinct valid
    // ok votes — eight faces clear it). Under the shipped pins these
    // are carried faces paying real vote work from the pin on; once the
    // draw pin arms, the SAME bodies feed the attendance,
    // dispute and ride faces, whatever rosters the draws seat:
    //   +0, +1: legs 0..7 attend
    //   +2..+4: leg 1 absent (a scripted miss-burst shape)
    //   +5: the split shape — legs 0 and 3 sign ok, leg 2 signs
    //       not-ok on the SAME identity (seed/nonce/miner/prompt of
    //       this height)
    //   +6: the ride shape — seven ok ballots binding the DISPUTED
    //       identity while carrying the ride height (nonce/seed/prompt
    //       stay the disputed identity's, the core verdict convention)
    //   +7..+9: the rotation continues (one leg rests per block)
    let attend_body = |attend: &[usize], h: u64| -> BodyV03 {
        let mut votes: Vec<SealVoteV03> = attend
            .iter()
            .map(|&i| signed_vote(&legs[i].0, &legs[i].1, &m_addr, h, h, true, h as u8))
            .collect();
        votes.sort_by_key(|v| v.pk.clone());
        BodyV03 {
            seal_votes: votes,
            ..empty_body()
        }
    };
    let mut h = votes_from;
    {
        for off in [0usize, 1] {
            let tpl = plain_template(&rpc, &miner_hex);
            let body = attend_body(&[0, 1, 2, 3, 4, 5, 6, 7], h + off as u64);
            hit_with_body(&rpc, &tpl, &body, &mut prev, &mut prev_ts, h + off as u64);
            hashes.insert(h + off as u64, prev);
        }
        h += 2;
    }
    {
        for off in [0usize, 1, 2] {
            let tpl = plain_template(&rpc, &miner_hex);
            let body = attend_body(&[0, 2, 3, 4, 5, 6, 7, 8], h + off as u64);
            hit_with_body(&rpc, &tpl, &body, &mut prev, &mut prev_ts, h + off as u64);
            hashes.insert(h + off as u64, prev);
        }
        h += 3;
    }
    {
        // the split face: two ok + one not-ok on one identity
        let tpl = plain_template(&rpc, &miner_hex);
        let mut votes: Vec<SealVoteV03> = vec![
            signed_vote(&legs[0].0, &legs[0].1, &m_addr, h, h, true, h as u8),
            signed_vote(&legs[3].0, &legs[3].1, &m_addr, h, h, true, h as u8),
            signed_vote(&legs[2].0, &legs[2].1, &m_addr, h, h, false, h as u8),
        ];
        votes.sort_by_key(|v| v.pk.clone());
        let body = BodyV03 {
            seal_votes: votes,
            ..empty_body()
        };
        let disputed_identity_height = h;
        hit_with_body(&rpc, &tpl, &body, &mut prev, &mut prev_ts, h);
        hashes.insert(h, prev);
        h += 1;
        // the ride face: ok ballots binding the DISPUTED identity while
        // carrying the ride height
        let tpl = plain_template(&rpc, &miner_hex);
        let mut votes: Vec<SealVoteV03> = [0usize, 3, 4, 5, 6, 7, 8]
            .iter()
            .map(|&i| {
                signed_vote(
                    &legs[i].0,
                    &legs[i].1,
                    &m_addr,
                    h,
                    disputed_identity_height,
                    true,
                    disputed_identity_height as u8,
                )
            })
            .collect();
        votes.sort_by_key(|v| v.pk.clone());
        let body = BodyV03 {
            seal_votes: votes,
            ..empty_body()
        };
        hit_with_body(&rpc, &tpl, &body, &mut prev, &mut prev_ts, h);
        hashes.insert(h, prev);
        h += 1;
    }
    {
        for (off, attend) in [
            (0usize, &[0usize, 2, 3, 4, 5, 6, 7, 8][..]),
            (1usize, &[1usize, 2, 3, 4, 5, 6, 7, 8][..]),
            (2usize, &[0usize, 1, 3, 4, 5, 6, 7, 8][..]),
        ] {
            let tpl = plain_template(&rpc, &miner_hex);
            let body = attend_body(attend, h + off as u64);
            hit_with_body(&rpc, &tpl, &body, &mut prev, &mut prev_ts, h + off as u64);
            hashes.insert(h + off as u64, prev);
        }
        h += 3;
    }
    let height_max = h - 1;

    // stop the node, then audit the very same ledger with THIS tool
    node.stop_now();
    let ledger = dir.join("genesis_ledger.vldg");
    assert!(ledger.exists(), "the ledger must exist: {dir:?}");

    let out = Command::new(env!("CARGO_BIN_EXE_vidi-verify"))
        .arg(&ledger)
        .arg("--json")
        .output()
        .expect("run vidi-verify");
    assert!(
        out.status.success(),
        "the audit must be CLEAN on this M-line-shaped ledger: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("audit json");
    assert!(
        report
            .get("findings")
            .and_then(serde_json::Value::as_array)
            .expect("findings")
            .is_empty(),
        "an honest M-line-shaped chain must audit clean: {:?}",
        report.get("findings")
    );

    // — the node-transition replay leg: the same ledger through the
    // shipped advance (ONE implementation with the node binary), with
    // the per-height M-line deltas observed —
    // (the node writes the binary vldg format — magic-prefixed records;
    // the JSONL archive face is the historical fallback the auditor
    // keeps, never what this drill produces)
    let raw = std::fs::read(&ledger).expect("ledger bytes");
    assert!(
        raw.starts_with(&ledger_vldg::LEDGER_MAGIC),
        "the hermetic node writes the binary vldg ledger"
    );
    let mut st = StateV03::default();
    let mut tally = ReplayTally::default();
    let mut off = 0usize;
    let mut line_no = 0usize;
    // the rolling seal-vote window the B-prune alive set reads (the same
    // predicate the node's tail cache serves; heights re-checked inside
    // seal_vote_alive_set)
    let mut recent_blocks: Vec<tnet_core::v03::BlockV03> = Vec::new();
    while off < raw.len() {
        line_no += 1;
        let (rec, used) = ledger_vldg::decode_record(&raw[off..])
            .unwrap_or_else(|e| panic!("record {line_no}: ledger row: {e}"));
        off += used;
        let b = ledger_vldg::decode_record_block(&rec)
            .unwrap_or_else(|e| panic!("record {line_no}: record block: {e}"));
        let h = b.header.height;
        // the M-line leaf deltas around this height's write point
        let pre_miss: u64 = st.miss_log.values().map(|v| v.len() as u64).sum();
        let pre_susp = st.suspended_until.len() as u64;
        // the duty face the node's own replay passes: the decoded
        // body's votes over the header's prev link
        let duty_pairs: Vec<([u8; 33], u64)> = b
            .body
            .vouches
            .iter()
            .map(|e| (*e.signer(), h.saturating_sub(1)))
            .collect();
        // the funding seal's validated release (the only seal this
        // chain carries; the drill's h=9 shape)
        let rels: Vec<SealRelease> = b
            .body
            .seals
            .iter()
            .map(|s| SealRelease {
                miner_addr: s.miner,
                first: s.first_height,
                last: s.last_height,
                block_root: s.block_root,
                registered_pk: s.pk.clone(),
                count: s.count,
                sig: s.sig.clone(),
            })
            .collect();
        let alive = tnet_core::v03::seal_vote_alive_set(recent_blocks.iter(), h);
        st.advance_block_v03_duty(
            h,
            b.header.miner,
            &b.body.txs,
            b.header.base_fee,
            &rels,
            &BlockDuty {
                prev_hash: b.header.prev,
                vouches: &duty_pairs,
                served: &[],
                seal_votes: &b.body.seal_votes,
            },
            Some(&alive),
        )
        .unwrap_or_else(|e| {
            panic!(
                "h={h}: the shipped transition must replay the accepted block: {e}"
            )
        });
        // the window rolls AFTER the advance (the plan for h reads
        // heights [h-K, h) only)
        recent_blocks.push(b.clone());
        let keep_from = h.saturating_sub(tnet_core::v03::SEAL_VOTE_ALIVE_WINDOW);
        recent_blocks.retain(|blk| blk.header.height >= keep_from);
        // post-height observation: one new log entry per absent drawn
        // member; a member whose post-push window reaches the trigger
        // count is one suspension (the shared duration face answers
        // nonzero exactly there)
        let post_miss: u64 = st.miss_log.values().map(|v| v.len() as u64).sum();
        tally.miss_events += post_miss - pre_miss;
        let grew = st.suspended_until.len() as u64 > pre_susp;
        if grew {
            tally.suspensions += st.suspended_until.len() as u64 - pre_susp;
        }
        tally.suspended_len = st.suspended_until.len() as u64;
        tally.strike_sum = st.strikes.values().map(|&s| u64::from(s)).sum();
        tally.blacklist_len = st.blacklist.len() as u64;
    }
    tally.final_burned = st.burned;
    tally.balances_sum = st.balances.values().sum();
    tally.locked_sum = st.locked.values().sum();

    // — per-face equality: the report's M-line faces vs the replay —
    let face = |name: &str| -> u64 {
        report
            .get(name)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_else(|| panic!("{name} face missing"))
    };
    assert_eq!(face("blocks"), height_max as u64, "the whole choreography is on the ledger");
    assert_eq!(face("height_max"), height_max as u64);
    // the M-line faces: replay-collected events == report faces, event
    // for event (both sides zero under the shipped pins; the same
    // assertion binds the live atoms once the pins arm the regime —
    // the replay observes whatever the transition writes, the auditor
    // counts whatever its mirror derives, and the books must agree)
    assert_eq!(
        face("miss_events_replayed"),
        tally.miss_events,
        "miss events: auditor vs node transition"
    );
    assert_eq!(
        face("suspensions_replayed"),
        tally.suspensions,
        "ladder triggers: auditor vs node transition"
    );
    assert_eq!(
        face("strikes_replayed"),
        tally.strike_sum,
        "strike book: auditor vs node transition"
    );
    assert_eq!(
        face("blacklist_final"),
        tally.blacklist_len,
        "blacklist book: auditor vs node transition"
    );
    // the atom totals through the burned counter: the report's burned
    // holds EVERY burn source (slashes, gate dust, miss fines, dispute
    // seizures); the replay's counter must equal it atom for atom
    assert_eq!(
        face("slashing_burned"),
        tally.final_burned,
        "the burned counter: auditor vs node transition"
    );
    // holding-face equality
    assert_eq!(
        face("balances_total"),
        tally.balances_sum,
        "balance totals: auditor vs node transition"
    );
    assert_eq!(
        face("locked_total"),
        tally.locked_sum,
        "locked totals: auditor vs node transition"
    );
    // supply conservation closes
    assert_eq!(face("state_total"), face("minted_total"), "supply identity");
    // the shipped regime's zero-op face: the draw/dispute regime is
    // dormant at this base, so the draw and dispute faces replay empty
    // on BOTH tools (the wholesale two-branch convention) — pinned here
    // so a dormant-regime leak (either side firing without its pin)
    // fails loudly
    assert_eq!(face("draw_blocks_replayed"), 0, "no draw face under the shipped pins");
    assert_eq!(
        face("dispute_identities_replayed"),
        0,
        "no dispute face under the shipped pins"
    );
    assert_eq!(
        face("dispute_penalty_atoms_replayed"),
        0,
        "no dispute atoms under the shipped pins"
    );
    assert_eq!(face("adjudication_failopen_replayed"), 0);
    // the legs actually locked (the funding face landed)
    assert_eq!(tally.locked_sum, lock_amount * 9, "nine 16-VIDI stakes");

    println!(
        "dispfine: M-line exe-seam parity - {height_max}-block hermetic ledger (funding seal, 9 \
         funded stakes, vote faces from the committee pin incl. split + ride shapes) audits \
         CLEAN and every M-line face (misses {}, suspensions {}, strikes {}, blacklist {}, \
         suspended {}, burned {}) equals the in-process replay of the same ledger through the \
         shipped transition",
        tally.miss_events,
        tally.suspensions,
        tally.strike_sum,
        tally.blacklist_len,
        tally.suspended_len,
        tally.final_burned
    );
}
