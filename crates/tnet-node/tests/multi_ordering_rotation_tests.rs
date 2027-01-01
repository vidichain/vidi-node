// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! RED TEST FAMILY — multi-ordering rotation, Phase 1 (TDD red state).
//!
//! This file is the executable CONTRACT for the rotation faces. It was
//! authored RED — referencing `tnet_core::rotation` before the module
//! existed, so the crate did not compile while the family was red: the
//! tests defined the API shapes, and the implementation window landed the
//! pure module behind these assertions. Assertion values are untouched by
//! the implementation; the one contract alignment the window made is the
//! mempool-dump merge face gaining an explicit local-ids parameter
//! (idempotency is unobservable to a pure function without it).
//!
//! Authority: the multi-ordering rotation design document (v0.1,
//! 2026-12-31, internal archive). Section anchors below cite it as §N; code
//! anchors cite shipped items by function/type name so they survive tree
//! drift. Decision points ride
//! the document's recommended defaults (§6):
//!   D1  (owner pool-shape ruling, 2026-12-31) designation = an EQUAL-WEIGHT
//!       uniform draw of ONE seat per window over the qualified pool —
//!       stake is deposit, never draw weight; the draw rides the
//!       `committee::select_committee` machine over unit weights (one
//!       proven integer implementation, zero new crypto);
//!   D2  producer rule: non-designated blocks are refused AT THE DOOR with
//!       a typed refusal — never admitted for later adjudication;
//!   D3  seat admission = pure lockup threshold (+ ordering-pk publication,
//!       + lock age, per §2.1); no duty-capability screen in Phase 1.
//!   Constants (proposals carried unchanged into literal asserts so any
//!   drift is loud): ROTATION_EPOCH_BLOCKS = 5 (owner window-length ruling,
//!   2026-12-31, DECOUPLED from v03::STATE_ROOT_EVERY = 50),
//!   ROTATION_MISS_SKIP_EPOCHS = 1,
//!   ROTATION_MISS_SLASH_EPOCHS = 3.
//!
//! Harness style follows the sibling pure-state integration tests
//! (tests/first_spend_tests.rs): deterministic ML-DSA-87 fixtures from
//! `keys::keypair_from_seed`, `StateV03` as the semantic authority,
//! tnet-core referenced as the extern crate. No live node, no network, no
//! GPU: zero mainnet touch by construction (Phase 1 discipline).
//!
//! Why the designation math lives in tnet-core and not a tnet-node src
//! module: it is a PURE consensus function with no node types — the same
//! placement rationale as committee.rs ("two consumers, one
//! implementation" module note). The acceptance-door wiring and the
//! transport faces (mempool-dump verb, dial-orientation boot check) stay
//! bin-side and call these pure faces.
//!
//! Family map (this file's numbering; the design doc's §3 rows in
//! brackets):
//!   R1  designation is a single network-wide value of height and binds to
//!       the epoch-base checkpoint header [doc R2 + §2.1 draw + §2.2 role
//!       discovery]; plus the activation-pin sweep [doc R1 + K8].
//!   R2  the door refuses non-designated blocks per the D5 producer face:
//!       the assembly credential's attested delegate must name the
//!       designated seat; `sig_w` verified when present, accepted when
//!       absent [doc R3 + §2.2 producer rule + D5].
//!   R3  window-boundary handover continuity [doc R7 + §2.1 handover].
//!   R4  empty-registry fallback to the shipped single-ordering posture
//!       [doc R4 + §2.3 fallback 1].
//!   R5  the eligibility gate keeps unqualified seats out of the draw
//!       [§2.1 eligibility gate + D3 + §2.3 exit].
//!   R6  the penalty ladder: skip, then slash, then removal; honest
//!       duty-refusal credit [doc R5 + §2.3].
//!   R7  double-claim resolves to exactly one chain; the tip0 shape is
//!       structurally unreachable [doc R6 + §2.2].
//!   R8  the successor rebuilds from the chain and produces the expected
//!       block — zero handoff artifacts [§2.2 tip-state handover].
//!   R9  timeout takeover: the on-chain-timestamp silence judgment
//!       transfers duty mid-window to the next draw-order seat; the door
//!       syncs (late blocks refused); cascade ends at seed0; penalty
//!       accounting stays with the silent seat [owner ruling 2026-12-31].
//!   The doc's R8 (boundary audit, the h6000-family 83-item checklist) is
//!   an audit artifact, not a unit; its zero-value faces (empty registry,
//!   empty dump, single-seat view, zero admitted txs) are asserted inline
//!   where each shape occurs in R3/R4/R5/R6.
//!
//! Contract conventions: contract types derive Debug + Clone (+ PartialEq/Eq
//! where a test compares them); every pure face is deterministic,
//! integer-only, no floats / clocks / network — replay-identical on every
//! machine (consensus integer discipline).

use std::collections::{BTreeMap, BTreeSet};

use tnet_core::committee::{select_committee, COMMITTEE_DOMAIN};
use tnet_core::fork_choice::{select, ChainMeta, Selection, MAX_REORG_DEPTH};
use tnet_core::hex_encode as to_hex;
use tnet_core::keys;
use tnet_core::rotation::{
    designated_orderer, effective_designation, epoch_base_of, epoch_index_of, epoch_is_dead,
    merge_mempool_dump, miss_ladder, producer_rule_admits, referee_bundle_filter,
    referee_seat_gate, rotation_face_armed_at, seat_admissible, seat_locked_view, seat_seed,
    seat_silent, slash_settle, takeover_designation, validate_dial_orientation, AdmissionReject,
    Designation, DesignationSource, DialRole, DumpMergeOutcome, MempoolDump, MissLadder,
    RotationReject, SeatRow, SeatStatus, WinnerSig, ROTATION_ACTIVATION_HEIGHT, ROTATION_DOMAIN,
    ROTATION_EPOCH_BLOCKS, ROTATION_FALLBACK_SEAT, ROTATION_MISS_SKIP_EPOCHS,
    ROTATION_MISS_SLASH_EPOCHS, ROTATION_TAKEOVER_SECS, SEAT_MIN_LOCK_AGE, SEAT_MIN_STAKE,
};
use tnet_core::state_v03::StateV03;
use tnet_core::v03::{
    addr_bytes_of_pk, tx_id_v03, tx_sign_msg, TxV03, STATE_ROOT_EVERY, TX_KIND_SEND,
};

// ---------------------------------------------------------------------------
// Fixtures (deterministic; mirrors tests/first_spend_tests.rs)
// ---------------------------------------------------------------------------

/// Deterministic ML-DSA-87 identity: seed byte -> (sk, pk) + derived address.
struct SeatKey {
    sk: Vec<u8>,
    pk: Vec<u8>,
    addr: [u8; 33],
}

fn seat_key(seed: u8) -> SeatKey {
    let mut s = [0u8; 32];
    s[0] = seed;
    let (sk, pk) = keys::keypair_from_seed(&s);
    let addr = addr_bytes_of_pk(&pk);
    SeatKey { sk, pk, addr }
}

/// A non-seat address (recipients, hit winners — the PoW producer face).
fn plain_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    for b in a.iter_mut().skip(1) {
        *b = tag;
    }
    a
}

/// Deterministic stand-in for an epoch-base checkpoint header hash. The
/// rotation API takes this hash as an OPAQUE input; its binding to the real
/// retained header is the `nearest_checkpoint_root` face (genesis.rs) and
/// is asserted at the bin wiring face, not here. First byte = tag so the
/// fixtures can pin a lexicographic order where a test needs one.
fn hdr(tag: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = tag;
    let mut x = (tag as u32) << 24 | 0x9E3779B9;
    for b in out.iter_mut().skip(1) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = (x >> 24) as u8;
    }
    out
}

/// An Active seat row: published ordering pk, endpoint binding, lock.
/// (§2.1 seat row shape: `addr -> (ordering_pk/endpoint, locked,
/// locked_since, status)`; admission face = the genesis.rs register-verb
/// admission shape.)
fn active_row(k: &SeatKey, locked: u64, locked_since: u64) -> SeatRow {
    SeatRow {
        ordering_pk: k.pk.clone(),
        endpoint: format!("orderer-{:02x}.seat.example.invalid:9211", k.addr[1]),
        locked_atoms: locked,
        locked_since_height: locked_since,
        status: SeatStatus::Active,
    }
}

fn rows_of(entries: &[(&SeatKey, u64)]) -> BTreeMap<[u8; 33], SeatRow> {
    entries
        .iter()
        .map(|(k, locked)| (k.addr, active_row(k, *locked, 0)))
        .collect()
}

/// A real ML-DSA-87-signed SEND tx (harness helper mirrors
/// tests/first_spend_tests.rs; fee 0 fail-closed until fees activate).
fn signed_send(k: &SeatKey, nonce: u64, to: [u8; 33], amount: u64) -> TxV03 {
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
        first_pk: Some(k.pk.clone()),
        sig: Vec::new(),
        challenge: None,
    };
    let msg = tx_sign_msg(&t).expect("tx sign msg");
    t.sig = keys::sign(&k.sk, &msg).expect("sign");
    t
}

// ---------------------------------------------------------------------------
// R1 — designation is a single network-wide value of height (§2.1 draw,
// §2.2 role discovery; doc §3 row R2), plus the activation-pin sweep
// (doc §3 row R1; risk K8).
// ---------------------------------------------------------------------------

/// Precondition: a funded 3-seat registry; two divergent fork branches at
/// the epoch base (different checkpoint header hashes).
/// Action: compute `designated_orderer` for 10,000 sampled heights on three
/// independent computation paths — (a) the rotation face itself, (b) the
/// committee machine at k=1 over UNIT weights (the owner-ruled equal-weight
/// shape: one proven implementation, zero new crypto), (c) the replay path
/// `effective_designation` with an empty dead set. Then the nail: a 10x
/// stake and a 1x stake share one pool and are sampled over 2,000 epochs.
/// The 3-independent-machine e2e sweep rides Phase 2; in-tree, machine
/// independence is represented by independent derivation paths over
/// freshly rebuilt inputs.
/// Assert: all three paths agree at EVERY sampled height; the answer is a
/// drawn seat (source == Seat); the draw input is exactly
/// `seat_seed(epoch_base_header_hash, epoch)`; the 10x and 1x seats win at
/// statistically equal rates — stake is deposit, never weight (an
/// owner-ruled nail that stays nailed).
/// Anchor: design §2.1 draw block (seat_seed formula), §3 R2, §6 D1 as
/// overridden by the owner pool-shape ruling (2026-12-31, equal weight);
/// committee.rs `committee_seed` + `select_committee` over unit weights.
#[test]
fn r1_designation_is_a_single_networkwide_value_of_height() {
    let a = seat_key(0xA1);
    let b = seat_key(0xB2);
    let c = seat_key(0xC3);
    let view = rows_of(&[(&a, 9_000), (&b, 5_000), (&c, 1_000)]);
    // The qualified-pool face (gates applied); the draw consumes its KEY
    // SET only — the locked amounts are deposit state, never draw weight.
    let pool = seat_locked_view(&view);
    let unit: BTreeMap<[u8; 33], u64> = pool.keys().map(|k| (*k, 1)).collect();

    for h in 0u64..10_000 {
        let e = epoch_index_of(h);
        let base = hdr(((e as u8) & 0x7F) | 1);
        let got = designated_orderer(&view, &base, e).expect("designation must not error");
        let addr = got.identity();
        // (b) the owner-ruled draw shape: EQUAL WEIGHT per seat. The draw
        // rides the committee machine over unit weights — if weighting
        // ever creeps back in, this cross-check diverges.
        let raw = select_committee(&unit, &seat_seed(&base, e), e, 1, 1).expect("uniform draw");
        assert_eq!(raw.len(), 1, "k=1 draw returns exactly one seat");
        assert_eq!(
            addr, raw[0],
            "h={h}: draw diverged from the unit-weight machine"
        );
        // (c) replay path with no dead seats is the same single value.
        let replay =
            effective_designation(&view, &base, e, &BTreeSet::new()).expect("replay designation");
        assert_eq!(replay.identity(), addr, "h={h}: replay path diverged");
        // The status face always carries the designation source (§2.3
        // fallback 1: "additive, always present in status").
        assert!(matches!(got.source(), DesignationSource::Seat));
    }

    // THE NAIL (owner pool-shape ruling, 2026-12-31): draw probability is
    // INDEPENDENT of stake. A 10x-staked seat and a minimum-staked seat in
    // one pool must win at equal rates — stake is deposit, not weight.
    // Sample size 2,000: under uniform each seat wins 50% +- 22 (binomial
    // sigma), so the +-240 band is ~10.7 sigma (fail probability ~1e-26);
    // a 10:1 WEIGHTED draw would hand the big seat ~1,818 wins, far
    // outside the band — re-weighting cannot pass this test.
    let big = seat_key(0xB1);
    let small = seat_key(0x51);
    let two = rows_of(&[(&big, SEAT_MIN_STAKE * 10), (&small, SEAT_MIN_STAKE)]);
    let mut big_wins = 0u64;
    let mut small_wins = 0u64;
    for e in 0u64..2_000 {
        let base = hdr(((e as u8) & 0x7F) | 1);
        let d = designated_orderer(&two, &base, e).expect("designation");
        if d.identity() == big.addr {
            big_wins += 1;
        } else if d.identity() == small.addr {
            small_wins += 1;
        }
    }
    assert_eq!(big_wins + small_wins, 2_000, "every draw lands in the pool");
    assert!(
        big_wins < 1_240,
        "stake must not weight the draw: the 10x seat won {big_wins}/2000 \
         (a 10:1 weighted draw would give ~1818)"
    );
    assert!(
        big_wins.abs_diff(small_wins) <= 240,
        "win rates must be statistically equal: big={big_wins} small={small_wins}"
    );
}

/// Precondition: same registry, same epoch, two fork branches with different
/// epoch-base checkpoint header hashes Ha != Hb (the doc's only source of a
/// genuine double-claim: "two orderings both on duty can only mean one of
/// them computes against a divergent registry view or a divergent tip").
/// Action: designate under each branch; recompute each branch three times;
/// derive both draw seeds.
/// Assert: per-branch determinism (3/3 identical per branch); the draw seeds
/// differ exactly (sha256 over distinct inputs); on the canonical fixture
/// the two branch designations differ — a pinned-fixture property (collision
/// odds are 1/n_registry; if this assert ever fires after a constants drift,
/// re-derive the fixture hashes, never loosen the assert).
/// Anchor: design §2.2 double-claim face, §3 R2; committee.rs `committee_seed`.
#[test]
fn r1_fork_branches_bind_designation_to_their_epoch_base_header() {
    let a = seat_key(0xA1);
    let b = seat_key(0xB2);
    let c = seat_key(0xC3);
    let view = rows_of(&[(&a, 9_000), (&b, 5_000), (&c, 1_000)]);
    let e = 7u64;
    let branch_x = hdr(0x01);
    let branch_y = hdr(0x03);

    let dx = designated_orderer(&view, &branch_x, e).expect("designation x");
    let dy = designated_orderer(&view, &branch_y, e).expect("designation y");

    // Per-branch determinism: every honest node recomputing from the same
    // branch lands on the same single answer — role discovery needs no
    // gossip at all (§2.2 role discovery).
    for _ in 0..3 {
        assert_eq!(
            designated_orderer(&view, &branch_x, e)
                .expect("re-x")
                .identity(),
            dx.identity()
        );
        assert_eq!(
            designated_orderer(&view, &branch_y, e)
                .expect("re-y")
                .identity(),
            dy.identity()
        );
    }

    // The draw inputs differ exactly — designation binds to the epoch-base
    // checkpoint header, never to node-local RAM.
    assert_ne!(
        seat_seed(&branch_x, e),
        seat_seed(&branch_y, e),
        "distinct epoch-base headers must derive distinct draw seeds"
    );

    // Pinned-fixture spot check: on this fixture the two uniform draws
    // separate (see doc comment).
    assert_ne!(
        dx.identity(),
        dy.identity(),
        "fixture drift: the canonical branch pair no longer separates the draw — \
         re-derive hdr(0x01)/hdr(0x03) or the stake table; do not loosen this assert"
    );
}

/// Precondition: the activation constant is carried `Option<u64>` (the
/// v03.rs assembly-pin doctrine; rehearsal cfg precedent
/// `rehearsal-drill-pin` at h=40).
/// Action: sweep arming semantics around a pin; check the literal constants.
/// Assert: `None` = fail-closed (the face is inert at EVERY height — a
/// below-pin binary never activates rotation, the Phase 3 rollback story);
/// `Some(p)` arms exactly at p (pin-1 inert / pin armed / pin+1 steady —
/// doc §3 row R1's three-pin sweep); ROTATION_EPOCH_BLOCKS == 5 with the
/// checkpoint cadence DECOUPLED (STATE_ROOT_EVERY stays 50 — owner ruling);
/// skip == 1,
/// slash == 3 (the carried proposals).
/// Anchor: design §3 R1 row, §3 Phase 3 rollback, K8; v03::STATE_ROOT_EVERY;
/// the v03.rs assembly-pin doctrine and same-window const-assert family.
#[test]
fn r1_activation_pin_sweep_and_literal_constants() {
    // Literal constants: the proposals ride the tests so drift is loud.
    assert_eq!(ROTATION_EPOCH_BLOCKS, 5, "epoch = 5 heights (owner ruling)");
    assert_eq!(
        STATE_ROOT_EVERY, 50,
        "the checkpoint cadence itself stays at 50"
    );
    assert_ne!(
        ROTATION_EPOCH_BLOCKS, STATE_ROOT_EVERY,
        "DECOUPLED: the window grid no longer rides the checkpoint grid"
    );
    assert_eq!(ROTATION_MISS_SKIP_EPOCHS, 1);
    assert_eq!(ROTATION_MISS_SLASH_EPOCHS, 3);
    assert_eq!(
        ROTATION_TAKEOVER_SECS, 150,
        "the silence window rides on-chain timestamps (owner proposal 150)"
    );
    // The rotation draw must use its OWN domain — sharing the per-block
    // committee domain would correlate the two draws on the same inputs.
    assert!(ROTATION_DOMAIN.starts_with("vidi/"));
    assert_ne!(
        ROTATION_DOMAIN, COMMITTEE_DOMAIN,
        "a dedicated draw domain is required"
    );

    // Decoupling functional face (owner ruling): the window grid no longer
    // rides the checkpoint cadence — a window base that is NOT a checkpoint
    // height draws single-valued like any other (the seed binds to the
    // window-base BLOCK header, never to a checkpoint header).
    assert_eq!(
        epoch_base_of(7),
        5,
        "height 7 sits in the window based at 5"
    );
    assert_ne!(
        5 % STATE_ROOT_EVERY,
        0,
        "window base 5 is not a checkpoint height under the decoupled grid"
    );
    let a = seat_key(0xA1);
    let b = seat_key(0xB2);
    let view = rows_of(&[(&a, 9_000), (&b, 5_000)]);
    let h7 = hdr(0x0E);
    let d_wb = designated_orderer(&view, &h7, 1).expect("window-base draw");
    for _ in 0..3 {
        assert_eq!(
            designated_orderer(&view, &h7, 1)
                .expect("replay")
                .identity(),
            d_wb.identity(),
            "a non-checkpoint window base draws single-valued"
        );
    }
    assert!(matches!(d_wb.source(), DesignationSource::Seat));

    // None = fail-closed: inert at every height, incl. very large ones.
    for h in [0u64, 1, 49, 50, 15_099, 15_100, u64::MAX] {
        assert!(
            !rotation_face_armed_at(h, None),
            "None pin must never arm (h={h})"
        );
    }
    // Some(p): pin-1 inert, pin armed, pin+1 steady.
    let pin = 12_000u64;
    assert!(
        !rotation_face_armed_at(pin - 1, Some(pin)),
        "pin-1 must be inert"
    );
    assert!(rotation_face_armed_at(pin, Some(pin)), "pin arms the face");
    assert!(rotation_face_armed_at(pin + 1, Some(pin)), "pin+1 steady");
    // The shipped constant is an Option; the face consults it, never a
    // bare u64 (K8: accidental early arming is structurally impossible).
    let _carried: Option<u64> = ROTATION_ACTIVATION_HEIGHT;
}

// ---------------------------------------------------------------------------
// R2 — the door refuses non-designated blocks (§2.2 producer rule, D2;
// doc §3 row R3).
// ---------------------------------------------------------------------------

/// Precondition: a 3-seat registry; the epoch designation d (whoever the
/// draw picks); a block whose assembler credential names a seat u != d
/// (a usurper).
/// Action: present the (epoch, designation, assembler=u, seal-splicer=u)
/// tuple to the door predicate.
/// Assert: typed refusal `RotationReject::NotDesignated { epoch, expected,
/// got }` with the exact epoch and both identities (typed error-text face: the
/// rendered error names what was expected, what arrived, and the epoch);
/// refusal happens at the door BEFORE any state transition — a usurper's
/// chain is invalid, not merely competing (§2.2 producer rule).
/// Anchor: design §2.2 cure 1, §3 R3, §6 D2; genesis.rs
/// `is_ordering_family` (the acceptance authority the drawn seat is
/// granted for one window).
#[test]
fn r2_usurper_block_refused_at_the_door_with_a_typed_error() {
    let a = seat_key(0xA1);
    let b = seat_key(0xB2);
    let c = seat_key(0xC3);
    let view = rows_of(&[(&a, 9_000), (&b, 5_000), (&c, 1_000)]);
    let e = 3u64;
    let base = hdr(0x05);
    let d = designated_orderer(&view, &base, e).expect("designation");
    let usurper = c.addr; // a seat holder, but not the draw's pick this epoch

    let err = producer_rule_admits(&d, Some(&usurper), WinnerSig::Absent)
        .expect_err("a non-designated assembler/seal-splicer must be refused at the door");
    match &err {
        RotationReject::NotDesignated {
            epoch,
            expected,
            got,
        } => {
            assert_eq!(*epoch, e, "the refusal names the epoch");
            assert_eq!(
                *expected,
                d.identity(),
                "the refusal names the expected seat"
            );
            assert_eq!(*got, usurper, "the refusal names the arriving identity");
        }
        other => panic!("expected NotDesignated, got {other:?}"),
    }
    // The typed face renders enough to audit (the error-text requirement):
    // the epoch number AND both identities (hex) appear in the message.
    let text = err.to_string();
    assert!(
        text.contains(&e.to_string()),
        "rendered refusal must carry the epoch: {text}"
    );
    assert!(
        text.contains(&to_hex(&d.identity())),
        "rendered refusal must carry the expected identity: {text}"
    );
    assert!(
        text.contains(&to_hex(&usurper)),
        "rendered refusal must carry the arriving identity: {text}"
    );
}

/// Precondition: as above, plus the D5 signature faces on the assembly
/// credential: an INVALID winner co-sign, an ABSENT one (accepted per D5),
/// a VALID one, and a delegate-less credential (no attest segment).
/// Action: door checks per face; then the designated control tuple and a
/// real state advance.
/// Assert: an invalid winner signature is refused with its own typed
/// variant (`WinnerSignatureInvalid`); an absent/empty `sig_w` is ACCEPTED
/// (the miner co-sign is future hardening, never a rotation gate — D5); a
/// valid one accepts; a delegate-less credential is refused
/// `NoAttestedDelegate` (fail-closed — the credential is what proves who
/// assembled); the designated control passes the door AND the state
/// machine accepts the equivalent block shape on a funded state
/// (e2e-accepted control — the miner/coinbase face stays the PoW hit
/// winner, ordering is only the service, §1 role table).
/// Anchor: owner D5 single-signature ruling (2026-12-31); design §3 R3;
/// `StateV03::advance_block_v03` (state_v03.rs).
#[test]
fn r2_sig_w_and_delegate_faces_checked() {
    let a = seat_key(0xA1);
    let b = seat_key(0xB2);
    let c = seat_key(0xC3);
    let view = rows_of(&[(&a, 9_000), (&b, 5_000), (&c, 1_000)]);
    let e = 4u64;
    let base = hdr(0x0C);
    let d = designated_orderer(&view, &base, e).expect("designation");
    let rogue = c.addr;

    let err = producer_rule_admits(&d, Some(&d.identity()), WinnerSig::Invalid)
        .expect_err("a non-designated seal splice must be refused");
    assert!(
        matches!(err, RotationReject::WinnerSignatureInvalid { .. }),
        "an invalid winner signature must be its own typed variant, got {err:?}"
    );

    // D5 sig_w faces: absent/empty ACCEPTS (the miner co-sign is future
    // hardening); a valid winner signature accepts. A delegate-less
    // credential is fail-closed (the assembler identity is unproven).
    producer_rule_admits(&d, Some(&d.identity()), WinnerSig::Absent)
        .expect("an absent sig_w is accepted per D5");
    producer_rule_admits(&d, Some(&d.identity()), WinnerSig::Valid)
        .expect("a valid winner signature is accepted");
    let no_face = producer_rule_admits(&d, None, WinnerSig::Valid)
        .expect_err("a delegate-less credential must be refused");
    assert!(
        matches!(no_face, RotationReject::NoAttestedDelegate { .. }),
        "the absent-delegate face must be its own typed variant, got {no_face:?}"
    );

    // Designated e2e control: door accepts (d, d); the block shape advances
    // the funded state with the hit winner as miner — acceptance, not just
    // door tolerance.
    producer_rule_admits(&d, Some(&d.identity()), WinnerSig::Absent)
        .expect("the designated tuple must pass both door faces");
    let payer = seat_key(0xE1);
    let hit_winner = plain_addr(0xE9); // the PoW hit winner mines the block
    let mut st = StateV03::default();
    st.balances.insert(payer.addr, 1_000);
    let pay = signed_send(&payer, 0, plain_addr(0xE2), 400);
    st.advance_block_v03(1, hit_winner, &[pay], 0, &[])
        .expect("state machine accepts the designated-epoch block shape");
}

// ---------------------------------------------------------------------------
// R3 — window-boundary handover continuity (§2.1 handover protocol; doc §3
// row R7).
// ---------------------------------------------------------------------------

/// Precondition: a 2-seat registry whose draw gives DIFFERENT designations
/// for epoch 0 (base header H0) and epoch 1 (base header H1) — the handover
/// pair. Window alignment: epoch k spans [5k, 5k+5); first boundary at
/// h=5.
/// Action: present boundary-adjacent producer tuples to the door: (h=4 by
/// d0), (h=5 by d1), and the two overlap faces (h=5 by d0, h=4 by d1).
/// Assert: pre-boundary and post-boundary blocks BOTH pass the door (the
/// handover is seamless); the outgoing orderer's tuple at h=5 is refused
/// (its window ended — no overlap); the incoming orderer's tuple at h=4 is
/// refused (its window had not started); the window grid rides
/// ROTATION_EPOCH_BLOCKS, decoupled from the checkpoint cadence.
/// Anchor: design §2.1 rotation window + handover steps 1-2, §3 R7;
/// ROTATION_EPOCH_BLOCKS (owner window-length ruling).
#[test]
fn r3_window_boundary_handover_is_seamless_and_non_overlapping() {
    let a = seat_key(0xA1);
    let b = seat_key(0xB2);
    let view = rows_of(&[(&a, 9_000), (&b, 5_000)]);
    let h0 = hdr(0x01);
    let h1 = hdr(0x02);
    let d0 = designated_orderer(&view, &h0, 0).expect("epoch-0 designation");
    let d1 = designated_orderer(&view, &h1, 1).expect("epoch-1 designation");
    assert_ne!(
        d0.identity(),
        d1.identity(),
        "fixture drift: the handover fixture no longer separates the draw — \
         re-derive hdr(0x01)/hdr(0x02) or the stake table; do not loosen this assert"
    );

    // The window grid rides ROTATION_EPOCH_BLOCKS — decoupled from the
    // checkpoint cadence (STATE_ROOT_EVERY stays 50).
    assert_eq!(epoch_index_of(4), 0);
    assert_eq!(epoch_base_of(4), 0);
    assert_eq!(epoch_index_of(5), 1);
    assert_eq!(epoch_base_of(5), 5);

    // Handover continuity: one block before and one after the boundary,
    // each under its own epoch's designation — both accepted.
    producer_rule_admits(&d0, Some(&d0.identity()), WinnerSig::Absent)
        .expect("last pre-boundary block (h=4, epoch 0) must be accepted");
    producer_rule_admits(&d1, Some(&d1.identity()), WinnerSig::Absent)
        .expect("first post-boundary block (h=5, epoch 1) must be accepted");

    // No overlap: the outgoing orderer has no authority at h=5; the
    // incoming orderer had none at h=4.
    let late = producer_rule_admits(&d1, Some(&d0.identity()), WinnerSig::Absent)
        .expect_err("the outgoing orderer must be refused at h=5 (window ended)");
    assert!(matches!(late, RotationReject::NotDesignated { .. }));
    let early = producer_rule_admits(&d0, Some(&d1.identity()), WinnerSig::Absent)
        .expect_err("the incoming orderer must be refused at h=4 (window not started)");
    assert!(matches!(early, RotationReject::NotDesignated { .. }));
}

/// Precondition: outgoing orderer local pool [t1, t2, t3]; successor at tip
/// (h, H) with an EMPTY local pool; dump cap = 2 txs.
/// Action: merge the 2-tx dump, re-merge it, merge a wrong-tip dump and an
/// over-cap dump; then run the full refusal path (no dump ever arrives).
/// Assert: first merge admits both txs; the re-merge admits zero
/// (idempotent); wrong-tip and over-cap dumps are Refused whole; on refusal
/// duty opens with an empty pool and the boundary block still lands — the
/// dump is a liveness optimization, never a correctness requirement (the
/// h6000 empty-set discipline).
/// Anchor: design §2.1 handover step 3, §3 R7, K2; §3 R8 zero-value faces.
#[test]
fn r3_mempool_dump_merge_is_tip_anchored_capped_idempotent_and_refusal_safe() {
    let payer = seat_key(0xD1);
    let mk_txs = || {
        vec![
            signed_send(&payer, 0, plain_addr(0xD2), 100),
            signed_send(&payer, 1, plain_addr(0xD3), 200),
            signed_send(&payer, 2, plain_addr(0xD4), 300),
        ]
    };
    let tip = (49u64, hdr(0x07));
    let cap = 2usize;

    // Tip-anchored + capped: a 2-tx dump at the right tip merges fully.
    let good = MempoolDump {
        tip_height: tip.0,
        tip_hash: tip.1,
        txs: mk_txs()[..2].to_vec(),
    };
    assert_eq!(
        merge_mempool_dump(tip, &good, cap, &BTreeSet::new()),
        DumpMergeOutcome::Merged {
            admitted: 2,
            duplicates: 0
        }
    );
    // Idempotent: replaying the same dump against the pool that already
    // absorbed it is a no-op (the local ids the first merge produced).
    let good_again = MempoolDump {
        tip_height: tip.0,
        tip_hash: tip.1,
        txs: mk_txs()[..2].to_vec(),
    };
    let merged_ids: BTreeSet<[u8; 32]> = good
        .txs
        .iter()
        .map(|t| tx_id_v03(t).expect("tx id"))
        .collect();
    assert_eq!(
        merge_mempool_dump(tip, &good_again, cap, &merged_ids),
        DumpMergeOutcome::Merged {
            admitted: 0,
            duplicates: 2
        }
    );
    // Tip-anchored: a dump anchored to another tip is refused, never merged.
    let stale = MempoolDump {
        tip_height: 48,
        tip_hash: hdr(0x08),
        txs: mk_txs()[..1].to_vec(),
    };
    assert_eq!(
        merge_mempool_dump(tip, &stale, cap, &BTreeSet::new()),
        DumpMergeOutcome::Refused
    );
    // Size-capped: a dump beyond the cap is refused whole (no partial merge).
    let big = MempoolDump {
        tip_height: tip.0,
        tip_hash: tip.1,
        txs: mk_txs(),
    };
    assert_eq!(
        merge_mempool_dump(tip, &big, cap, &BTreeSet::new()),
        DumpMergeOutcome::Refused
    );

    // Refusal safety: with NO dump at all, duty still opens and the
    // boundary block still lands.
    let a = seat_key(0xA1);
    let b = seat_key(0xB2);
    let view = rows_of(&[(&a, 9_000), (&b, 5_000)]);
    let d1 = designated_orderer(&view, &hdr(0x04), 1).expect("epoch-1 designation");
    producer_rule_admits(&d1, Some(&d1.identity()), WinnerSig::Absent)
        .expect("duty opens with an empty pool; the boundary block is still produced");
}

// ---------------------------------------------------------------------------
// R4 — empty-registry fallback to the shipped single-ordering posture
// (§2.3 fallback 1; doc §3 row R4).
// ---------------------------------------------------------------------------

/// Precondition: an EMPTY seat registry; arbitrary epochs and base hashes.
/// Action: designate over 100 sampled (header, epoch) pairs; probe the door
/// under the fallback designation.
/// Assert: every answer is Ok(FallbackSeed0) — degrade, never stall, never
/// Err (the h6000 empty-set discipline); the identity is the shipped
/// fallback seat constant; the status source is Fallback (the WARN-limited
/// status face); shipped behavior is invariant: under the fallback the door
/// admits exactly the fallback identity and refuses every registry seat —
/// identical to today's single-ordering posture.
/// Anchor: design §2.3 fallback 1, §3 R4, §1 role degradation ("seed0
/// remains the default whenever the registry is empty"); §3 R8 zero-value
/// face.
#[test]
fn r4_empty_registry_falls_back_to_seed0_without_stall() {
    let empty: BTreeMap<[u8; 33], SeatRow> = BTreeMap::new();

    for i in 0u64..100 {
        let base = hdr((i as u8).wrapping_add(1));
        let e = epoch_index_of(i * 7);
        let got = designated_orderer(&empty, &base, e).unwrap_or_else(|err| {
            panic!("empty registry must degrade, never stall (epoch {e}): {err}")
        });
        assert!(
            matches!(got, Designation::FallbackSeed0),
            "epoch {e}: expected the fallback"
        );
        assert_eq!(got.identity(), ROTATION_FALLBACK_SEAT);
        assert!(matches!(got.source(), DesignationSource::Fallback));
    }

    // Shipped-behavior invariance: the fallback keeps exactly today's
    // authority shape at the door.
    let fb = designated_orderer(&empty, &hdr(0x09), 9).expect("fallback designation");
    producer_rule_admits(&fb, Some(&fb.identity()), WinnerSig::Absent)
        .expect("the shipped posture keeps its authority under the fallback");
    let outsider = seat_key(0xA1);
    let err = producer_rule_admits(&fb, Some(&outsider.addr), WinnerSig::Absent)
        .expect_err("a registry seat has no authority while the fallback is in force");
    assert!(matches!(err, RotationReject::NotDesignated { .. }));
}

// ---------------------------------------------------------------------------
// R5 — the eligibility gate keeps unqualified seats out of the draw
// (§2.1 eligibility gate, D3, §2.3 exit).
// ---------------------------------------------------------------------------

/// Precondition: candidate rows below each gate rung — unregistered (no
/// row), lock below the minimum, missing ordering pk, too-young lock —
/// plus Slashed and Suspended rows, a seed-box identity with NO leg
/// registration, and qualifying seats.
/// Action: probe `seat_admissible` per row; derive the pool view; sample
/// the draw over 1,000 epochs.
/// Assert: every below-gate row is refused with its typed reason
/// (fail-closed); the deposit gate faces stay exactly four
/// (BelowMinStake = the deposit entry gate, LockAgeTooYoung = the deposit
/// maturation window); Slashed/Suspended seats never enter the pool and
/// are never drawn; the seed box — a pure node identity with no leg
/// registration — is structurally outside the pool and never drawn.
/// MECHANISM DIVISION (owner pool-shape ruling, 2026-12-31): the gate does
/// NO liveness pre-filtering — attendance cannot be known in advance, so
/// the gate admits on the registration/deposit faces alone (a seat with
/// zero duty history is admitted and drawable); the pool converges onto
/// attendees EMERGENTLY through the R6 penalty ladder (dead-window skip ->
/// three-strike removal). Admission is static; liveness is punitive.
/// Anchor: design §2.1 eligibility gate, §2.3 exit; the min-stake filter in
/// `select_committee`; §6 D3 as overridden by the owner ruling (pure
/// deposit threshold, no capability screen, equal-weight pool).
#[test]
fn r5_below_gate_seats_never_enter_the_draw() {
    let z = seat_key(0x5A);
    let poor = seat_key(0x50);
    let nopk = seat_key(0x4E);

    // NO liveness pre-filter (owner ruling): `seat_admissible` consumes
    // only (row, at_height) — no duty_log or attendance input exists on
    // this face, so a zero-duty-history seat is admitted and drawable. The
    // pool converges onto attendees emergently via the R6 ladder (dead
    // window skip -> three-strike removal), never via admission.
    seat_admissible(Some(&active_row(&z, SEAT_MIN_STAKE + 5_000, 0)), 100)
        .expect("a pure-deposit gate admits a funded seat with no duty history");

    // Typed refusals per rung (exactly four; the deposit entry gate and
    // the maturation window among them).
    assert_eq!(
        seat_admissible(None, 100),
        Err(AdmissionReject::NotRegistered)
    );
    assert_eq!(
        seat_admissible(Some(&active_row(&poor, SEAT_MIN_STAKE - 1, 0)), 100),
        Err(AdmissionReject::BelowMinStake)
    );
    let mut pkless = active_row(&nopk, SEAT_MIN_STAKE + 5_000, 0);
    pkless.ordering_pk.clear();
    assert_eq!(
        seat_admissible(Some(&pkless), 100),
        Err(AdmissionReject::OrderingPkMissing)
    );
    // Lock age: age = at_height - locked_since_height; exactly the minimum
    // passes; anything younger is refused. A zero ruling makes the
    // young-lock face vacuous — then this branch documents that instead.
    if SEAT_MIN_LOCK_AGE > 0 {
        let young = active_row(
            &seat_key(0x46),
            SEAT_MIN_STAKE + 5_000,
            102 - SEAT_MIN_LOCK_AGE,
        );
        assert_eq!(
            seat_admissible(Some(&young), 101),
            Err(AdmissionReject::LockAgeTooYoung)
        );
    } else {
        let young = active_row(&seat_key(0x46), SEAT_MIN_STAKE + 5_000, 102);
        seat_admissible(Some(&young), 101).expect("zero lock-age ruling: no young face");
    }
    seat_admissible(
        Some(&active_row(&z, SEAT_MIN_STAKE + 5_000, 0)),
        SEAT_MIN_LOCK_AGE,
    )
    .expect("a lock aged exactly the minimum passes");

    // THE EXCLUSION FACE: Slashed / Suspended rows never enter the pool,
    // whatever their deposit. No fifth refusal variant — the four typed
    // faces are the registration faces; a banished seat is voided at the
    // pool view and thereby unreachable by the draw.
    let good = seat_key(0x5B);
    let banished = seat_key(0x47);
    let paused = seat_key(0x48);
    let mut slashed_row = active_row(&banished, SEAT_MIN_STAKE + 5_000, 0);
    slashed_row.status = SeatStatus::Slashed;
    let mut suspended_row = active_row(&paused, SEAT_MIN_STAKE + 5_000, 0);
    suspended_row.status = SeatStatus::Suspended;
    let mut mixed = rows_of(&[(&z, SEAT_MIN_STAKE + 5_000), (&good, SEAT_MIN_STAKE)]);
    mixed.insert(banished.addr, slashed_row);
    mixed.insert(paused.addr, suspended_row);
    let pool = seat_locked_view(&mixed);
    assert!(
        !pool.contains_key(&banished.addr),
        "a slashed seat never enters the pool"
    );
    assert!(
        !pool.contains_key(&paused.addr),
        "a suspended seat never enters the pool"
    );
    assert_eq!(pool.len(), 2, "only the Active qualifying seats remain");
    for e in 0u64..200 {
        let base = hdr(((e as u8) & 0x7F) | 1);
        let d = designated_orderer(&mixed, &base, e).expect("designation");
        assert_ne!(d.identity(), banished.addr, "a slashed seat is never drawn");
        assert_ne!(d.identity(), paused.addr, "a suspended seat is never drawn");
    }

    // THE SEED BOX (structural exclusion): a pure node identity with NO leg
    // registration is outside the pool by construction — no row, no seat,
    // never drawn. Seeds degenerate to phonebook/relay nodes; they hold no
    // ordering seat unless they register a staked verify leg like anyone
    // else.
    let seed_box = seat_key(0x90);
    assert_eq!(
        seat_admissible(None, 100),
        Err(AdmissionReject::NotRegistered),
        "the seed box holds no leg registration"
    );
    for e in 0u64..200 {
        let base = hdr(((e as u8) & 0x7F) | 1);
        let d = designated_orderer(&mixed, &base, e).expect("designation");
        assert_ne!(
            d.identity(),
            seed_box.addr,
            "an unregistered seed box is never drawn (epoch {e})"
        );
    }

    // Below-gate rows never reach the draw: the pool view drops them and
    // the draw never returns them across 1,000 sampled epochs. With the
    // below-gate seat dropped, the qualifying seat is the sole pool member
    // and carries every window (equal weight: one of one).
    let registry = rows_of(&[(&z, SEAT_MIN_STAKE + 5_000), (&poor, SEAT_MIN_STAKE - 1)]);
    let pool = seat_locked_view(&registry);
    assert!(
        !pool.contains_key(&poor.addr),
        "the pool view drops below-gate rows"
    );
    assert!(pool.contains_key(&z.addr));
    let mut z_wins = false;
    for e in 0u64..1_000 {
        let base = hdr(((e as u8) & 0x7F) | 1);
        let d = designated_orderer(&registry, &base, e).expect("designation");
        assert_ne!(
            d.identity(),
            poor.addr,
            "a below-min-stake seat must never be drawn (epoch {e})"
        );
        if d.identity() == z.addr {
            z_wins = true;
        }
    }
    assert!(
        z_wins,
        "the qualifying seat must carry windows once the below-gate seat \
         is dropped — do not loosen this assert"
    );
}

/// Precondition: a 2-seat registry {P, Q}; P unregisters mid-window (h=2
/// is inside epoch 0 under the 5-height window); the epoch-1 snapshot of
/// settled state therefore has P in `Unregistering { unlock_height }`.
/// Action: re-run the epoch-0 authority check at h=2; derive the epoch-1
/// designation from the post-unregister snapshot.
/// Assert: the epoch-0 draw keeps authority to the boundary (the registry
/// is read at each epoch base from settled state — no mid-epoch re-draw,
/// ever; no seat gains mid-window authority); epoch 1 excludes P (absent
/// from the locked view, never drawn); the exit rides the unlock-cooldown
/// face.
/// Anchor: design §2.3 exit, §2.1 "the registry is read at each epoch base
/// from settled state"; the v03.rs same-window unlock discipline shape.
#[test]
fn r5_unregister_leaves_the_current_window_alone_and_applies_next_epoch() {
    let p = seat_key(0x71);
    let q = seat_key(0x72);
    let base_snapshot = rows_of(&[(&p, 9_000), (&q, 5_000)]);
    let h0 = hdr(0x06);
    let h1 = hdr(0x04);
    let d0 = designated_orderer(&base_snapshot, &h0, 0).expect("epoch-0 designation");

    // Mid-window (h=2), the authority is still the epoch-0 base snapshot's
    // draw: the current window runs to its boundary.
    assert_eq!(epoch_index_of(2), 0, "h=2 sits inside epoch 0");
    producer_rule_admits(&d0, Some(&d0.identity()), WinnerSig::Absent)
        .expect("the epoch-0 draw keeps authority to the boundary");
    let intruder = producer_rule_admits(&d0, Some(&q.addr), WinnerSig::Absent)
        .expect_err("no seat gains mid-window authority from a mid-window unregister");
    assert!(matches!(intruder, RotationReject::NotDesignated { .. }));

    // The next epoch's snapshot (settled state at the epoch-1 base) no
    // longer carries P as drawable: the unregister applies at window
    // granularity behind the unlock-cooldown face.
    let mut next_snapshot = base_snapshot.clone();
    next_snapshot.get_mut(&p.addr).expect("row").status =
        SeatStatus::Unregistering { unlock_height: 60 };
    let locked_next = seat_locked_view(&next_snapshot);
    assert!(
        !locked_next.contains_key(&p.addr),
        "an unregistering seat leaves the next view"
    );
    assert!(locked_next.contains_key(&q.addr));
    let d1 = designated_orderer(&next_snapshot, &h1, 1).expect("epoch-1 designation");
    assert_ne!(
        d1.identity(),
        p.addr,
        "the unregistering seat is never drawn next epoch"
    );
}

// ---------------------------------------------------------------------------
// R6 — the penalty ladder: skip, then slash, then removal; honest
// duty-refusal credit (§2.3; doc §3 row R5).
// ---------------------------------------------------------------------------

/// Precondition: a 3-seat registry {S, T, U}; the draw picks S for the
/// watched epoch (S is the pinned_seat — a pure fixture property; the pool
/// is equal-weight, so this pins nothing about stake); constants skip = 1,
/// slash = 3.
/// Action + assert, rung by rung:
///   rung 1 — one dead epoch (zero blocks in the window while the next
///     epoch demonstrably advanced): the header-only predicate fires; the
///     ladder yields a skip, NOT a slash; the skip draw advances past S
///     deterministically (two independent recomputations agree — zero
///     messages, pure function of height and headers).
///   rung 2 — a second consecutive dead epoch: deeper skip, still no slash
///     (3 not reached).
///   rung 3 — the third dead epoch: the slash fires; the confiscation
///     lands in the EXISTING `slashed` map and the seat leaves every later
///     view (never drawn again).
///   credit — the same deadness fully explained by honest duty refusals
///     (typed staleness-gate refusals) accrues skips but never reaches the
///     slash; a cumulative count inside the rolling window slashes even
///     when the epochs are not consecutive.
/// Anchor: design §2.3, §3 R5; ROTATION_EPOCH_BLOCKS (window grid); the
/// `StateV03::slashed` confiscation maps and duty_log machinery
/// (state_v03.rs, reused); the genesis.rs template staleness gates
/// (`TN_TEMPLATE_MAX_TIP_LAG` / `TN_TEMPLATE_TIP_STATIC_SECS`, the refusal
/// face).
#[test]
fn r6_penalty_ladder_skip_then_slash_then_removal() {
    let s = seat_key(0x53);
    let t = seat_key(0x54);
    let u = seat_key(0x55);
    let view = rows_of(&[(&s, 9_000), (&t, 5_000), (&u, 1_000)]);
    let base = hdr(0x0A);
    let e = 5u64;
    let d = designated_orderer(&view, &base, e).expect("designation");
    assert_eq!(
        d.identity(),
        s.addr,
        "fixture drift: the draw no longer picks the pinned seat — \
         re-derive hdr(0x0A) or the fixture; do not loosen this assert"
    );

    // The header-only predicate (§2.3: no witness, no vote): fewer than the
    // window's blocks while the chain demonstrably advanced past the epoch.
    assert!(
        !epoch_is_dead(ROTATION_EPOCH_BLOCKS, true),
        "a full window is alive"
    );
    assert!(
        epoch_is_dead(0, true),
        "zero blocks while the chain advanced is a dead epoch"
    );
    assert!(
        !epoch_is_dead(0, false),
        "no advance yet: nothing is decidable (no clock face)"
    );

    // Rung 1: first dead epoch — skip to the next draw, no slash.
    let l1: MissLadder = miss_ladder(1, 1, 0);
    assert_eq!(l1.skip_count, ROTATION_MISS_SKIP_EPOCHS, "skip rung = 1");
    assert!(!l1.slash_due, "one dead epoch never slashes");
    let dead1: BTreeSet<[u8; 33]> = BTreeSet::from([d.identity()]);
    let next1 = effective_designation(&view, &base, e, &dead1).expect("skip draw 1");
    assert_ne!(
        next1.identity(),
        s.addr,
        "the designation skips the dead seat"
    );
    let again = effective_designation(&view, &base, e, &dead1).expect("skip draw 1 replay");
    assert_eq!(
        next1.identity(),
        again.identity(),
        "the skip is a pure replay, zero messages"
    );

    // Rung 2: second consecutive dead epoch — deeper skip, still no slash.
    let dead2: BTreeSet<[u8; 33]> = dead1
        .union(&BTreeSet::from([next1.identity()]))
        .copied()
        .collect();
    let next2 = effective_designation(&view, &base, e, &dead2).expect("skip draw 2");
    assert_ne!(next2.identity(), s.addr);
    assert_ne!(
        next2.identity(),
        next1.identity(),
        "the skip advances past both dead picks"
    );
    let l2 = miss_ladder(2, 2, 0);
    assert!(!l2.slash_due, "two dead epochs do not reach the slash rung");

    // Rung 3: third dead epoch — confiscation into the existing maps.
    let l3 = miss_ladder(3, 3, 0);
    assert!(l3.slash_due, "the third dead epoch reaches the slash rung");
    let settle_height = epoch_base_of(ROTATION_EPOCH_BLOCKS * (e + 3));
    let mut st = StateV03::default();
    st.balances.insert(s.addr, 777);
    slash_settle(&mut st, &s.addr, 777, settle_height);
    assert_eq!(
        st.slashed.get(&s.addr),
        Some(&(777, settle_height)),
        "the confiscation rides the existing slashed map"
    );
    // Removal: a slashed seat leaves every later view and is never drawn.
    let mut after_slash = view.clone();
    after_slash.get_mut(&s.addr).expect("row").status = SeatStatus::Slashed;
    assert!(!seat_locked_view(&after_slash).contains_key(&s.addr));
    let later = designated_orderer(&after_slash, &base, e + 4).expect("post-slash draw");
    assert_ne!(
        later.identity(),
        s.addr,
        "a slashed seat is never drawn again"
    );

    // Credit: the SAME deadness explained by honest duty refusals never
    // reaches the slash — refusals accrue skips, never confiscation.
    let credited = miss_ladder(3, 3, 3);
    assert_eq!(
        credited.skip_count, ROTATION_MISS_SKIP_EPOCHS,
        "a refusal still costs exactly the skip rung"
    );
    assert!(
        !credited.slash_due,
        "honest refusals are exempt from the slash rung"
    );
    assert!(
        !miss_ladder(3, 3, 1).slash_due,
        "three dead epochs with one honest refusal count two — below the rung"
    );
    // And the cumulative arm: three unexplained misses inside the rolling
    // window slash even when they are not consecutive.
    assert!(
        miss_ladder(1, 3, 0).slash_due,
        "cumulative 3 slashes even when not consecutive"
    );
}

// ---------------------------------------------------------------------------
// R7 — double-claim resolves to exactly one chain; the tip0 shape is
// structurally unreachable (§2.2; doc §3 row R6).
// ---------------------------------------------------------------------------

/// Precondition: an epoch-base registry-view race (the doc's residual K1
/// face): node 1's settled view V1 = {A, B}; node 2's settled view V2 =
/// {A, B, C} — a reorg near the base gave node 2 one extra settled seat,
/// and the two honest designations differ on this fixture. Partition: each
/// node extends its own branch under its own designation — both blocks pass
/// their own view's door (both are honest; this is NOT a usurper case).
/// Action (heal): both nodes exchange ChainMeta and run the pure `select`
/// comparison; a third producer — neither view's pick — is presented to
/// both doors.
/// Assert: `select` is a deterministic total order with no oscillation
/// (equal work -> higher tip, same height -> lexicographically smaller tip
/// hash); both healed nodes converge to the SAME ChainMeta (exactly one
/// chain); the usurper is refused at the door by BOTH views and therefore
/// never enters fork choice at all — its chain is invalid, not competing,
/// so it forks only itself; MAX_REORG_DEPTH stays 20 (deeper divergence
/// remains the fail-closed manual-recovery posture — §2.2 residual).
/// Anchor: design §2.2 cures + residual, §3 R6; fork_choice.rs
/// `MAX_REORG_DEPTH`, `block_work`, `select`, `ReorgPlan`; §6 D2 interplay.
#[test]
fn r7_double_claim_across_a_partition_heal_leaves_exactly_one_chain() {
    let a = seat_key(0xA1);
    let b = seat_key(0xB2);
    let c = seat_key(0xC3);
    let v1 = rows_of(&[(&a, 9_000), (&b, 5_000)]);
    let v2 = rows_of(&[(&a, 9_000), (&b, 5_000), (&c, 1_000)]);
    let base = hdr(0x0D);
    let e = 9u64;
    let d1 = designated_orderer(&v1, &base, e).expect("v1 designation");
    let d2 = designated_orderer(&v2, &base, e).expect("v2 designation");
    assert_ne!(
        d1.identity(),
        d2.identity(),
        "fixture drift: the view race must separate the draw — re-derive the stake table"
    );

    // Partition: each honest view admits its own designation at the door.
    producer_rule_admits(&d1, Some(&d1.identity()), WinnerSig::Absent).expect("v1 honest block");
    producer_rule_admits(&d2, Some(&d2.identity()), WinnerSig::Absent).expect("v2 honest block");

    // The usurper is neither view's pick: refused by BOTH doors, so its
    // chain dies locally and never loads fork choice.
    let usurper = plain_addr(0x0F);
    let refused_v1 = producer_rule_admits(&d1, Some(&usurper), WinnerSig::Absent)
        .expect_err("the usurper must be refused under v1");
    let refused_v2 = producer_rule_admits(&d2, Some(&usurper), WinnerSig::Absent)
        .expect_err("the usurper must be refused under v2");
    assert!(matches!(refused_v1, RotationReject::NotDesignated { .. }));
    assert!(matches!(refused_v2, RotationReject::NotDesignated { .. }));

    // Heal: same bits => same per-block work (`block_work`), so the
    // two honest branches carry EQUAL work — the exact tie `select` exists
    // for. tip_x is the lexicographically smaller hash (hdr pins byte 0).
    let tip_x = hdr(0x01);
    let tip_y = hdr(0x02);
    let tip_h = e * ROTATION_EPOCH_BLOCKS + 1;
    let m_x = ChainMeta::from_parts(tip_h, tip_x, 1_000);
    let m_y = ChainMeta::from_parts(tip_h, tip_y, 1_000);
    // Shipped tie semantics (fork_choice.rs `select`, fn at :81, the hash
    // compare at :96 — worktree tree): equal work + equal height -> the
    // candidate wins IFF `candidate.tip_hash < current.tip_hash`. m_x
    // carries the lexicographically smaller hash, so as incumbent it is
    // KEPT and as candidate it is SWITCHED TO: the smaller hash wins from
    // either seat of the comparison.
    assert_eq!(
        select(&m_x, &m_y),
        Selection::Keep,
        "candidate y is not < incumbent x: the smaller-hash incumbent stays"
    );
    assert_eq!(
        select(&m_y, &m_x),
        Selection::Switch,
        "candidate x < incumbent y: switch to the smaller hash — no oscillation"
    );
    let healed_x = if select(&m_x, &m_y) == Selection::Switch {
        m_y.clone()
    } else {
        m_x.clone()
    };
    let healed_y = if select(&m_y, &m_x) == Selection::Switch {
        m_x.clone()
    } else {
        m_y.clone()
    };
    assert_eq!(
        healed_x, healed_y,
        "the partition heal leaves exactly one chain"
    );

    // The adjudication bound: divergence within D auto-heals with a reorg
    // plan; beyond D it is refused fail-closed (manual recovery posture).
    assert_eq!(MAX_REORG_DEPTH, 20, "the reorg bound the heal relies on");
}

/// Precondition: the designation partitions every ordering-capable node
/// into exactly one sink (the draw) and everyone else (§2.2 role
/// discovery).
/// Action: validate the dial-edge sets of five cluster shapes.
/// Assert: the rotated cluster (all edges orienting at the designated sink
/// or a phonebook node) passes; the old death shape — two non-designated
/// ordering nodes with mutual dial edges, the 2026-12-28 tip0 e2e — is
/// REFUSED; any ordering-capable -> ordering-capable edge is refused even
/// without a full cycle; any outbound edge from the on-duty sink is
/// refused (the on-duty orderer never dials out — the narrowed iron law);
/// an indirect cycle through a phonebook node is caught. With validation
/// active a listener cycle cannot form: the tip0 freeze is structurally
/// unreachable.
/// Anchor: design §2.2 role discovery, §4 iron-law rewrites 1-2; memory
/// note `cluster-topology-ordering-no-dialout` (the empirical death).
#[test]
fn r7_dial_orientation_makes_the_tip0_cycle_structurally_unreachable() {
    let cluster =
        |roles: &[(u8, DialRole)], edges: &[(u8, u8)]| validate_dial_orientation(roles, edges);

    let sink = 0u8;
    // The rotated cluster: everything orients at the single sink (directly
    // or through a phonebook relay).
    cluster(
        &[
            (sink, DialRole::DesignatedSink),
            (1, DialRole::OrderingCapable),
            (2, DialRole::Follower),
            (3, DialRole::Phonebook),
        ],
        &[(1, sink), (2, sink), (3, sink), (1, 3)],
    )
    .expect("all edges orient toward the designated sink");

    // The old death: two ordering-capable nodes, mutual dial, neither
    // designated — the empirical tip0 shape.
    let old_death = cluster(
        &[
            (1, DialRole::OrderingCapable),
            (2, DialRole::OrderingCapable),
        ],
        &[(1, 2), (2, 1)],
    );
    assert!(
        old_death.is_err(),
        "the O+O mutual-dial boot form must be refused"
    );

    // Any ordering-to-ordering dial edge is refused even without a cycle.
    let o2o = cluster(
        &[
            (sink, DialRole::DesignatedSink),
            (1, DialRole::OrderingCapable),
            (2, DialRole::OrderingCapable),
        ],
        &[(1, 2)],
    );
    assert!(
        o2o.is_err(),
        "ordering-to-ordering dial edges are forbidden"
    );

    // The on-duty sink never dials out (inbound is always fine).
    let sink_out = cluster(
        &[(sink, DialRole::DesignatedSink), (1, DialRole::Follower)],
        &[(sink, 1)],
    );
    assert!(sink_out.is_err(), "the on-duty orderer must not dial out");

    // An indirect cycle among non-designated listeners is caught: this is
    // the tip0 shape wearing a phonebook costume.
    let cycle = cluster(
        &[
            (1, DialRole::OrderingCapable),
            (2, DialRole::OrderingCapable),
            (3, DialRole::Phonebook),
        ],
        &[(1, 3), (3, 2), (2, 1)],
    );
    assert!(
        cycle.is_err(),
        "the cycle detector must catch the indirect tip0 shape"
    );
}

// ---------------------------------------------------------------------------
// R8 — the successor rebuilds from the chain and produces the expected
// block, zero handoff artifacts (§2.2 tip-state handover).
// ---------------------------------------------------------------------------

/// Precondition: a funded state; 49 pre-boundary blocks replayed TWICE
/// independently (incumbent and successor) through the public advance face
/// — the successor's ONLY inputs are chain blocks + the settled registry +
/// the retained epoch-base checkpoint header hash (full-node ingest: TIP
/// cadence + the genesis.rs catch-up promotion machine).
/// Action: the successor computes the epoch-1 designation LOCALLY from the
/// checkpoint spine (zero protocol messages, zero handoff artifacts) and
/// assembles the h=50 block (miner = hit winner; assembler/seal = the
/// designation); the incumbent derives the same designation from its own
/// rebuild and admits the block through the door + state machine.
/// Assert: both independent rebuilds derive the SAME designation from chain
/// data alone, via two DIFFERENT derivation faces (role discovery needs no
/// gossip); the successor's tuple
/// passes the incumbent's door; the incumbent's state machine accepts the
/// handover block (acceptance-equivalence of independently rebuilt states);
/// the successor opened duty with an EMPTY mempool — the dump never
/// arrived — and the block still landed: zero handoff artifacts by
/// construction.
/// Anchor: design §2.2 tip-state handover, §2.1 handover step 2, §5
/// checkpoint-spine row; v03::STATE_ROOT_EVERY; the genesis.rs catch-up
/// promotion and `nearest_checkpoint_root` faces.
#[test]
fn r8_successor_rebuilds_from_the_chain_and_produces_the_expected_block() {
    let a = seat_key(0xA1);
    let b = seat_key(0xB2);
    let view = rows_of(&[(&a, 9_000), (&b, 5_000)]);

    // Two independent full-node rebuilds of the pre-boundary chain: the
    // incumbent (lived through the window) and the successor (ingested the
    // same blocks as a follower). Same public replay face, zero transfers.
    let replay = || -> StateV03 {
        let mut st = StateV03::default();
        st.balances.insert(plain_addr(0xE1), 10_000);
        for h in 1u64..=49 {
            st.advance_block_v03(h, plain_addr(0xE1), &[], 0, &[])
                .expect("replay block");
        }
        st
    };
    let mut incumbent = replay();
    let successor_state = replay();

    // Role discovery from the checkpoint spine alone: both nodes derive the
    // epoch-1 designation from the retained epoch-base header — no gossip,
    // no dump, no state transfer.
    let base1 = hdr(0x04);
    // Two genuinely different derivation faces: the incumbent consults the
    // designated_orderer face; the successor (a fresh follower rebuild)
    // replays through the effective_designation face over its own snapshot
    // instance. Machine-independence at e2e is carried by R1's three-path
    // check and the Phase 2 drill.
    let successor_view = view.clone();
    let d_incumbent = designated_orderer(&view, &base1, 1).expect("incumbent designation");
    let d_successor = effective_designation(&successor_view, &base1, 1, &BTreeSet::new())
        .expect("successor designation via the replay face");
    assert_eq!(
        d_incumbent.identity(),
        d_successor.identity(),
        "designation must be computable from chain data alone"
    );
    // The successor's rebuild is a real independent state: it holds the
    // replayed funds (and stands at the pre-boundary height by construction
    // of the replay above).
    assert_eq!(
        successor_state.balances.get(&plain_addr(0xE1)),
        Some(&10_000),
        "the successor rebuild independently holds the replayed state"
    );

    // The successor opens duty with an empty pool (the dump never arrived)
    // and assembles h=50; the incumbent's door and state machine both
    // accept it.
    producer_rule_admits(
        &d_incumbent,
        Some(&d_successor.identity()),
        WinnerSig::Absent,
    )
    .expect("the successor's assembled block passes the incumbent's door");
    let hit_winner = plain_addr(0xE2);
    incumbent
        .advance_block_v03(50, hit_winner, &[], 0, &[])
        .expect("the incumbent's state machine accepts the handover block");
}

// ---------------------------------------------------------------------------
// R9 — timeout takeover: when the on-duty seat goes silent mid-window, duty
// transfers on on-chain timestamps without waiting for a height boundary
// (a stuck height can never arrive) [owner ruling 2026-12-31].
// ---------------------------------------------------------------------------

/// Precondition: a 3-seat registry; the epoch designation d (the on-duty
/// seat); T = ROTATION_TAKEOVER_SECS on-chain seconds.
/// Action + assert:
///   trigger — `seat_silent(last, candidate)` judges strictly past last+T;
///     pure timestamps, identical on every recomputation (single
///     network-wide value; the local clock is never an input).
///   takeover — the takeover designation leaves the silent seat, is a pure
///     replay, and the door syncs: the takeover seat's block passes while
///     the silent seat's late block is refused (NotDesignated); within T
///     the original designation stands untouched.
///   cascade — a takeover seat that dies too cascades to the next
///     draw-order seat; an exhausted pool degenerates to FallbackSeed0
///     (the R4 shape).
///   race — the late-original branch vs the takeover branch at the same
///     height carry equal work; shipped fork choice converges both nodes to
///     EXACTLY one chain.
///   accounting — a takeover is not a voluntary yield: the silent seat's
///     misses stay unexplained (three silent windows reach the slash rung);
///     staleness-gate refusals remain the only credit path.
/// Anchor: owner timeout-takeover ruling (2026-12-31, 13:10); design §2.3
/// ladder + §2.3 fallback 1; fork_choice `select`.
#[test]
fn r9_timeout_takeover_transfers_duty_and_converges_one_chain() {
    let a = seat_key(0xA1);
    let b = seat_key(0xB2);
    let c = seat_key(0xC3);
    let view = rows_of(&[(&a, 9_000), (&b, 5_000), (&c, 1_000)]);
    let base = hdr(0x0C);
    let e = 11u64;
    let on_duty = designated_orderer(&view, &base, e)
        .expect("designation")
        .identity();

    // (1) The trigger is a single network-wide judgment over on-chain
    // timestamps (strictly past last+T; a candidate at exactly last+T is
    // still in time).
    assert!(
        !seat_silent(1_000, 1_150),
        "candidate at last+T: the seat is NOT silent (strictly-past rule)"
    );
    assert!(
        seat_silent(1_000, 1_151),
        "candidate at last+T+1: the seat is silent"
    );
    for _ in 0..3 {
        assert!(
            seat_silent(1_000, 1_151),
            "the judgment is a pure timestamp replay — identical everywhere"
        );
    }

    // (2) The takeover face: duty leaves the silent seat for the next
    // draw-order seat, deterministically, zero messages.
    let dead: BTreeSet<[u8; 33]> = BTreeSet::new();
    let silent: BTreeSet<[u8; 33]> = BTreeSet::from([on_duty]);
    let takeover =
        takeover_designation(&view, &base, e, &dead, &silent).expect("takeover designation");
    assert_ne!(
        takeover.identity(),
        on_duty,
        "block authority leaves the silent seat"
    );
    let again = takeover_designation(&view, &base, e, &dead, &silent).expect("takeover replay");
    assert_eq!(
        takeover.identity(),
        again.identity(),
        "the takeover is a pure replay, zero messages"
    );

    // Door sync: the takeover block passes; the silent seat's late block is
    // refused at the door. Within T the original designation stands (the
    // strict trigger above is the only thing that opens the takeover face).
    producer_rule_admits(&takeover, Some(&takeover.identity()), WinnerSig::Absent)
        .expect("the takeover seat's block passes the door");
    let late = producer_rule_admits(&takeover, Some(&on_duty), WinnerSig::Absent)
        .expect_err("the silent seat's late block must be refused once silence is judged");
    assert!(matches!(late, RotationReject::NotDesignated { .. }));

    // (3) Cascade: the takeover seat dies too -> the next draw-order seat;
    // pool exhausted -> the seed0 fallback (the R4 shape).
    let first_takeover = takeover.identity();
    let silent2: BTreeSet<[u8; 33]> = silent
        .union(&BTreeSet::from([first_takeover]))
        .copied()
        .collect();
    let takeover2 =
        takeover_designation(&view, &base, e, &dead, &silent2).expect("second takeover");
    assert_ne!(takeover2.identity(), on_duty);
    assert_ne!(takeover2.identity(), first_takeover);
    let silent3: BTreeSet<[u8; 33]> = silent2
        .union(&BTreeSet::from([takeover2.identity()]))
        .copied()
        .collect();
    let exhausted = takeover_designation(&view, &base, e, &dead, &silent3).expect("pool exhausted");
    assert!(
        matches!(exhausted, Designation::FallbackSeed0),
        "an exhausted pool degenerates to the shipped seed0 posture"
    );

    // (4) Same-height race: the late-original branch vs the takeover branch
    // carry equal work (same bits, fork_choice `block_work`), so the
    // shipped `select` tie-break adjudicates — both healed nodes converge
    // to EXACTLY one chain (candidate wins iff candidate.tip_hash <
    // current.tip_hash; m_late carries the smaller hash).
    let tip_late = hdr(0x01);
    let tip_take = hdr(0x02);
    let race_h = e * ROTATION_EPOCH_BLOCKS + 1;
    let m_late = ChainMeta::from_parts(race_h, tip_late, 1_000);
    let m_take = ChainMeta::from_parts(race_h, tip_take, 1_000);
    let healed_late = if select(&m_late, &m_take) == Selection::Switch {
        m_take.clone()
    } else {
        m_late.clone()
    };
    let healed_take = if select(&m_take, &m_late) == Selection::Switch {
        m_late.clone()
    } else {
        m_take.clone()
    };
    assert_eq!(
        healed_late, healed_take,
        "the takeover race leaves exactly one chain"
    );

    // (5) Accounting: a takeover is NOT a voluntary yield — the silent
    // seat's misses are unexplained, so three silent windows reach the
    // slash rung; refusals through the staleness gate remain the only
    // credit path, and a single takeover window costs the skip without
    // touching the slash.
    let one_window = miss_ladder(1, 1, 0);
    assert_eq!(
        one_window.skip_count, ROTATION_MISS_SKIP_EPOCHS,
        "a takeover window costs the original seat the skip"
    );
    assert!(!one_window.slash_due, "one silent window never slashes");
    assert!(
        miss_ladder(3, 3, 0).slash_due,
        "silence is not a refusal: the original seat reaches the slash rung"
    );
    assert!(
        !miss_ladder(3, 3, 3).slash_due,
        "the staleness-gate refusal stays the only credit path"
    );
}

// ---------------------------------------------------------------------------
// R5 (obligation-bundle gate, owner ruling 2026-12-31) — a referee leg
// enters the committee draw only with a REGISTERED ordering seat; the
// bootstrap-3 set (registered_at-earliest BOOTSTRAP_ATTENDANCE_EXEMPT_LEGS,
// the SAME source the shipped attendance exemption reads) is exempt: no
// B-votes required, committee entry preserved, and — holding no seat —
// structurally unreachable by the ordering draw.
// ---------------------------------------------------------------------------

/// Precondition: one seat-holding leg (registered ordering_pk); three
/// bootstrap-exempt legs (the registered_at-earliest three, no seat); one
/// external newly-registered leg (no seat, not exempt).
/// Action: probe `referee_seat_gate` per leg; run `referee_bundle_filter`
/// over a draw-weight table containing all five; designate from the seat
/// registry.
/// Assert: the seat-holding leg passes; every bootstrap-exempt leg passes
/// WITHOUT a seat (no B-votes required — the exemption is the shipped
/// attendance exemption's own semantics); the external leg is refused with
/// the typed `MissingOrderingSeat`; the filtered table retains exactly the
/// bound leg + the bootstrap three; the bootstrap legs hold no
/// `rotation_seats` row and are never drawn (the draw pool is SeatRow-keyed).
/// The whole gate rides the activation pin at the wiring face — inert
/// (byte-identical) with the None pin.
/// Anchor: owner obligation-bundle ruling (2026-12-31, 13:46);
/// verify_registry `BOOTSTRAP_ATTENDANCE_EXEMPT_LEGS` (the bootstrap-3
/// same-source rule).
#[test]
fn r5_bundle_gate_requires_ordering_seat_with_bootstrap_three_exempt() {
    let bound = seat_key(0xB0);
    let boot1 = seat_key(0x91);
    let boot2 = seat_key(0x92);
    let boot3 = seat_key(0x93);
    let external = seat_key(0x94);

    let seats = rows_of(&[(&bound, SEAT_MIN_STAKE + 5_000)]);
    let bootstrap_exempt: BTreeSet<[u8; 33]> = BTreeSet::from([boot1.addr, boot2.addr, boot3.addr]);

    // The bound leg passes; every bootstrap-exempt leg passes WITHOUT a
    // seat; the external leg is typed-refused.
    referee_seat_gate(&bound.addr, &seats, false).expect("a seat-holding leg enters the draw");
    for (name, addr) in [
        ("boot1", boot1.addr),
        ("boot2", boot2.addr),
        ("boot3", boot3.addr),
    ] {
        referee_seat_gate(&addr, &seats, true)
            .unwrap_or_else(|e| panic!("{name} is bootstrap-exempt: no seat required: {e}"));
    }
    let refused = referee_seat_gate(&external.addr, &seats, false)
        .expect_err("an external leg without an ordering seat must be refused");
    assert!(
        matches!(refused, AdmissionReject::MissingOrderingSeat),
        "the bundle gate refuses with its own typed variant, got {refused:?}"
    );

    // The draw-table form: exactly the bound leg + the bootstrap three
    // survive; the external leg drops.
    let mut table: BTreeMap<[u8; 33], u64> = BTreeMap::new();
    for (addr, w) in [
        (bound.addr, 7u64),
        (boot1.addr, 9),
        (boot2.addr, 9),
        (boot3.addr, 9),
        (external.addr, 9),
    ] {
        table.insert(addr, w);
    }
    referee_bundle_filter(&mut table, &seats, &bootstrap_exempt);
    assert_eq!(table.len(), 4, "bound + bootstrap three survive the gate");
    assert!(table.contains_key(&bound.addr));
    for addr in [boot1.addr, boot2.addr, boot3.addr] {
        assert!(
            table.contains_key(&addr),
            "a bootstrap-exempt leg keeps committee entry"
        );
    }
    assert!(
        !table.contains_key(&external.addr),
        "an external seatless leg never enters the referee draw"
    );

    // The bootstrap legs hold no ordering seat and are therefore never
    // drawn: the pool is SeatRow-keyed.
    assert!(!seats.contains_key(&boot1.addr));
    assert!(!seats.contains_key(&boot2.addr));
    assert!(!seats.contains_key(&boot3.addr));
    for e in 0u64..200 {
        let base = hdr(((e as u8) & 0x7F) | 1);
        let d = designated_orderer(&seats, &base, e).expect("designation");
        for (name, addr) in [
            ("boot1", boot1.addr),
            ("boot2", boot2.addr),
            ("boot3", boot3.addr),
        ] {
            assert_ne!(
                d.identity(),
                addr,
                "{name} is bootstrap-exempt and holds no seat — never drawn (epoch {e})"
            );
        }
    }

    // The bootstrap marker face (chain-data form): a Bootstrap-status row
    // IS the exemption — the gate passes it, the filter keeps it, and the
    // ordering draw never touches it (the pool is Active-only).
    let mut marker_seats = seats.clone();
    for addr in [boot1.addr, boot2.addr, boot3.addr] {
        marker_seats.insert(
            addr,
            SeatRow {
                ordering_pk: Vec::new(),
                endpoint: String::new(),
                locked_atoms: 0,
                locked_since_height: 0,
                status: SeatStatus::Bootstrap,
            },
        );
    }
    for (name, addr) in [
        ("boot1", boot1.addr),
        ("boot2", boot2.addr),
        ("boot3", boot3.addr),
    ] {
        referee_seat_gate(&addr, &marker_seats, false)
            .unwrap_or_else(|e| panic!("{name} marker row passes the bundle gate: {e}"));
    }
    let mut marker_table: BTreeMap<[u8; 33], u64> = BTreeMap::new();
    for (addr, w) in [
        (bound.addr, 7u64),
        (boot1.addr, 9),
        (boot2.addr, 9),
        (boot3.addr, 9),
    ] {
        marker_table.insert(addr, w);
    }
    referee_bundle_filter(&mut marker_table, &marker_seats, &BTreeSet::new());
    assert_eq!(
        marker_table.len(),
        4,
        "bootstrap markers keep committee entry in chain-data form"
    );
    for e in 0u64..200 {
        let base = hdr(((e as u8) & 0x7F) | 1);
        let d = designated_orderer(&marker_seats, &base, e).expect("designation");
        for (name, addr) in [
            ("boot1", boot1.addr),
            ("boot2", boot2.addr),
            ("boot3", boot3.addr),
        ] {
            assert_ne!(
                d.identity(),
                addr,
                "{name} holds a Bootstrap marker — never drawn (epoch {e})"
            );
        }
    }
}
