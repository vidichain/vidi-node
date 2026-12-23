//! Stake-gate credit face tests (doc 39 §6) — external pins over the pub
//! API: the shipped-None gate, the budget derivation (the ruled cap fits
//! the ruled budget), the verdict-signature check matrix (a minted verdict
//! passes; every tamper refuses), the frozen preimage golden pin, the
//! pk→addr purity rule, and the below-gate vouches-root identity. The
//! fired-world wire/duty paths take their gate as a parameter inside the
//! crate and are pinned in the internal suites; the shipped-gate
//! end-to-end runs at the pin, per condition ①.

use sha2::{Digest, Sha256};
use tnet_core::keys;
use tnet_core::v03::*;

fn h32(tag: u8) -> [u8; 32] {
    [tag; 32]
}

fn addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x01;
    a[1] = tag;
    a
}

/// A minimal header carrying a REAL unit — the verdict preimage rebuilds
/// from exactly these fields, so the check's verification is meaningful.
fn unit_header(height: u64) -> HeaderV03 {
    HeaderV03 {
        height,
        prev: h32(1),
        ts: 1_800_000_000,
        bits: 0,
        unit: UnitV03 {
            seed: h32(2),
            nonce: 7,
            prompt_sha: h32(3),
            toks: vec![1, 2, 3, 4],
            logits_digest: h32(4),
            pow_digest: h32(5),
        },
        miner: addr(9),
        tx_count: 0,
        tx_root: [0; 32],
        state_root: Some([0; 32]),
        seals_count: 0,
        seals_root: [0; 32],
        vouches_count: 0,
        vouches_root: [0; 32],
        base_fee: 0,
        fee_burned: 0,
    }
}

/// Mint a service entry the way the assembler does: sign the frozen
/// DOM_VR_SIG_V1 verdict preimage over the header's own unit (ok=true,
/// extras as carried) and wrap pk + sig + the fast-check fields.
fn minted_entry(
    sk: &[u8],
    pk: &[u8],
    header: &HeaderV03,
    extras: &[(Vec<u8>, Vec<u8>)],
) -> ServiceVouchV03 {
    let logits_hex = tnet_core::tx::hex(&header.unit.logits_digest);
    let pow_hex = tnet_core::tx::hex(&header.unit.pow_digest);
    let prompt_hex = tnet_core::tx::hex(&header.unit.prompt_sha);
    let extras32: Vec<([u8; 32], [u8; 32])> = extras
        .iter()
        .map(|(a, b)| {
            let mut sa = [0u8; 32];
            sa.copy_from_slice(a);
            let mut lb = [0u8; 32];
            lb.copy_from_slice(b);
            (sa, lb)
        })
        .collect();
    let f = keys::VrSignFields {
        seed: &header.unit.seed,
        nonce: header.unit.nonce,
        height: header.height,
        miner: &header.miner,
        ok: true,
        toks: &header.unit.toks,
        logits_digest_hex: &logits_hex,
        pow_digest_hex: &pow_hex,
        prompt_sha_hex: &prompt_hex,
        extra: &extras32,
    };
    let sig = keys::vr_sig_sign(sk, &f).expect("the verdict signs");
    ServiceVouchV03 {
        pk: pk.to_vec(),
        answer_digest: header.unit.logits_digest,
        extras: extras32,
        sig,
    }
}

#[test]
fn pinned_credit_gate_binds_at_501_and_helpers_track_it() {
    assert_eq!(STAKE_GATE_CREDIT_ACTIVATION_HEIGHT, Some(501));
    for h in [0u64, 1, 299, 300, 500] {
        assert!(!stake_gate_credit_active_at(h));
    }
    for h in [501u64, 502, 1000, u64::MAX] {
        assert!(stake_gate_credit_active_at(h));
    }
    assert!(!stake_gate_credit_active_from(None, 0));
    assert!(!stake_gate_credit_active_from(None, u64::MAX));
    assert!(!stake_gate_credit_active_from(Some(1_000), 999));
    assert!(stake_gate_credit_active_from(Some(1_000), 1_000));
    assert!(stake_gate_credit_active_from(Some(1_000), 1_001));
}

#[test]
fn pinned_participant_gate_binds_at_501_and_helpers_track_it() {
    assert_eq!(STAKE_GATE_PARTICIPANT_ONLY_HEIGHT, Some(501));
    for h in [0u64, 1, 299, 300, 500] {
        assert!(!stake_gate_participant_only_active_at(h));
    }
    for h in [501u64, 502, 1000, u64::MAX] {
        assert!(stake_gate_participant_only_active_at(h));
    }
    assert!(!stake_gate_participant_only_active_from(None, 0));
    assert!(!stake_gate_participant_only_active_from(None, u64::MAX));
    assert!(!stake_gate_participant_only_active_from(Some(1_000), 999));
    assert!(stake_gate_participant_only_active_from(Some(1_000), 1_000));
    assert!(stake_gate_participant_only_active_from(Some(1_000), 1_001));
}

#[test]
#[allow(clippy::assertions_on_constants)] // keep: documented constant pins
fn budget_derivation_pins_the_ruled_cap_inside_the_ruled_budget() {
    assert_eq!(keys::PK_LEN, 2592);
    assert_eq!(keys::SIG_LEN, 4627);
    assert_eq!(SERVICE_VOUCH_WIRE_BYTES, 2592 + 32 + 4627);
    assert_eq!(
        SERVICE_VOUCH_MAX_EXTRAS,
        VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST
    );
    assert_eq!(SERVICE_VOUCH_MAX_EXTRAS, 4);
    assert_eq!(
        SERVICE_VOUCH_MAX_ENTRY_BYTES,
        SERVICE_VOUCH_WIRE_BYTES + 1 + 4 * 64
    );
    assert_eq!(SERVICE_VOUCH_BUDGET_BYTES, MAX_BLOCK_BYTES / 5);
    assert_eq!(SERVICE_VOUCH_BUDGET_BYTES, 65_536);
    // the ruled cap: the signed batch committee size, provably inside the
    // 1/5 budget at the worst-case entry (doc 39 §6.2 re-proof with extras)
    assert_eq!(MAX_SERVICE_VOUCHES, VOUCH_BATCH_K as usize);
    assert_eq!(MAX_SERVICE_VOUCHES, 8);
    assert!(
        MAX_SERVICE_VOUCHES * (SERVICE_VOUCH_MAX_ENTRY_BYTES + 2) <= SERVICE_VOUCH_BUDGET_BYTES
    );
    // joint envelope: both vouch faces together stay inside half the body
    assert_eq!(VOUCH_BUDGET_BYTES + SERVICE_VOUCH_BUDGET_BYTES, 147_456);
    assert!(VOUCH_BUDGET_BYTES + SERVICE_VOUCH_BUDGET_BYTES <= MAX_BLOCK_BYTES / 2);
}

#[test]
fn service_check_accepts_the_minted_verdict_and_refuses_every_tamper() {
    let header = unit_header(4_000);
    let (sk, pk) = keys::keypair_from_seed(&h32(11));
    let good = minted_entry(&sk, &pk, &header, &[]);
    // the minted verdict passes (the credit gate rides the parameter seam)
    check_service_vouches(&header, std::slice::from_ref(&good), true)
        .expect("the minted verdict verifies");
    // below the gate the same face is a loud refuse; empty is fine both worlds
    assert!(check_service_vouches(&header, std::slice::from_ref(&good), false).is_err());
    check_service_vouches(&header, &[], true).unwrap();
    check_service_vouches(&header, &[], false).unwrap();

    // a flipped signature byte refuses
    let mut bad_sig = good.clone();
    bad_sig.sig[0] ^= 0x01;
    assert!(check_service_vouches(&header, &[bad_sig], true).is_err());

    // a foreign pk refuses (the sig was made by a different key)
    let (sk2, pk2) = keys::keypair_from_seed(&h32(12));
    let foreign = ServiceVouchV03 {
        pk: pk2.clone(),
        ..good.clone()
    };
    assert!(check_service_vouches(&header, &[foreign], true).is_err());

    // a wrong answer digest refuses (the header commits h32(4), so anything else)
    let mut bad_digest = good.clone();
    bad_digest.answer_digest = h32(24);
    assert!(check_service_vouches(&header, &[bad_digest], true).is_err());

    // a REJECTION verdict (ok=false) refuses by construction: the check
    // rebuilds the preimage with ok=true and the ok byte differs
    let rej_sig = {
        let f = keys::VrSignFields {
            seed: &header.unit.seed,
            nonce: header.unit.nonce,
            height: header.height,
            miner: &header.miner,
            ok: false,
            toks: &[],
            logits_digest_hex: "",
            pow_digest_hex: "",
            prompt_sha_hex: "",
            extra: &[],
        };
        keys::vr_sig_sign(&sk, &f).expect("the rejection signs")
    };
    let rejection = ServiceVouchV03 {
        sig: rej_sig,
        ..good.clone()
    };
    assert!(check_service_vouches(&header, &[rejection], true).is_err());

    // extras AS SIGNED verify; drifted or emptied sections refuse
    let extras = vec![(h32(21).to_vec(), h32(22).to_vec())];
    let with_extra = minted_entry(&sk, &pk, &header, &extras);
    check_service_vouches(&header, std::slice::from_ref(&with_extra), true)
        .expect("a verdict's carried section verifies byte-exactly");
    let mut drifted = with_extra.clone();
    drifted.extras[0].1 = h32(23);
    assert!(check_service_vouches(&header, &[drifted], true).is_err());
    let mut emptied = with_extra;
    emptied.extras.clear();
    assert!(check_service_vouches(&header, &[emptied], true).is_err());

    // over-cap extras refuse structurally, before any signature work
    let over: Vec<([u8; 32], [u8; 32])> = (0..5u8)
        .map(|i| {
            let mut s = [0u8; 32];
            s[0] = i;
            (s, s)
        })
        .collect();
    let over_entry = ServiceVouchV03 {
        pk: pk.clone(),
        answer_digest: header.unit.logits_digest,
        extras: over,
        sig: vec![0u8; keys::SIG_LEN],
    };
    assert!(check_service_vouches(&header, &[over_entry], true).is_err());

    // duplicate keys refuse; two distinct members both pass
    let dup: Vec<ServiceVouchV03> = vec![good.clone(), good.clone()];
    assert!(check_service_vouches(&header, &dup, true).is_err());
    let two_keys: Vec<ServiceVouchV03> = vec![good, minted_entry(&sk2, &pk2, &header, &[])];
    check_service_vouches(&header, &two_keys, true).expect("two distinct members both pass");
}

#[test]
fn service_face_wire_arithmetic_is_exact() {
    let header = unit_header(4_000);
    let (sk, pk) = keys::keypair_from_seed(&h32(11));
    let e = minted_entry(&sk, &pk, &header, &[]);
    let f = service_vouch_face_bytes(&e).expect("the face encodes");
    assert_eq!(f.len(), SERVICE_VOUCH_WIRE_BYTES + 1);
    // face layout: pk || answer_digest || extras count (0) || sig
    assert_eq!(&f[..keys::PK_LEN], &e.pk[..]);
    assert_eq!(&f[keys::PK_LEN..keys::PK_LEN + 32], &e.answer_digest[..]);
    assert_eq!(f[keys::PK_LEN + 32], 0);
    assert_eq!(&f[keys::PK_LEN + 33..], &e.sig[..]);
}

/// The service face inherits the FROZEN verdict preimage (DOM_VR_SIG_V1).
/// This golden freezes the field order: any reordering, field addition or
/// domain change breaks this hash loudly instead of silently re-binding
/// every service entry ever minted. First run prints the digest; the pin
/// below is that digest.
const PREIMAGE_GOLDEN: &str = "912634c358bd8120de024e7b71514875a4194407564e644b9bf6457b3f35ab59";

#[test]
fn verdict_preimage_is_a_pinned_byte_string() {
    let seed = h32(2);
    let toks = [1i64, 2, 3, 4];
    let miner = addr(9);
    let extra_pair = (h32(21), h32(22));
    let f = keys::VrSignFields {
        seed: &seed,
        nonce: 7,
        height: 4_000,
        miner: &miner,
        ok: true,
        toks: &toks,
        logits_digest_hex: &tnet_core::tx::hex(&h32(4)),
        pow_digest_hex: &tnet_core::tx::hex(&h32(5)),
        prompt_sha_hex: &tnet_core::tx::hex(&h32(3)),
        extra: &[extra_pair],
    };
    let pre = keys::vr_sig_preimage(&f).expect("the preimage builds");
    assert!(pre.starts_with(keys::DOM_VR_SIG_V1));
    // fixed-slot layout: DOM || seed(32) || nonce(8) || height(8) ||
    // miner(33) || ok(1) || toks(32) || logits(32) || pow(32) ||
    // prompt(32) || count(8) || pair(64)
    assert_eq!(
        pre.len(),
        keys::DOM_VR_SIG_V1.len() + 32 + 8 + 8 + 33 + 1 + 32 + 96 + 8 + 64
    );
    assert_eq!(
        pre[keys::DOM_VR_SIG_V1.len() + 32 + 8 + 8 + 33],
        1,
        "ok byte"
    );
    let digest = Sha256::digest(&pre);
    if PREIMAGE_GOLDEN.is_empty() {
        panic!("pin the preimage golden: {}", tnet_core::tx::hex(&digest));
    }
    assert_eq!(
        tnet_core::tx::hex_to_bytes(PREIMAGE_GOLDEN).expect("golden is hex"),
        digest.to_vec(),
        "the frozen verdict preimage moved — every service entry ever minted re-binds"
    );
}

#[test]
fn pk_addr_mapping_is_the_pure_sha_rule() {
    let (_sk, pk) = keys::keypair_from_seed(&h32(13));
    let a = addr_bytes_of_pk(&pk);
    assert_eq!(a[0], 0x01);
    assert_eq!(addr_bytes_of_pk(&pk), a);
    let (_sk2, pk2) = keys::keypair_from_seed(&h32(14));
    assert_ne!(addr_bytes_of_pk(&pk2), a);
}

/// The transplant pin (§6.2.1 ruling): an entry minted for one block
/// refuses against another block — every verdict-bound field (height,
/// seed, nonce, miner, digests) rebuilds from the RIDING block's own
/// header, so the same signature cannot ride two blocks.
#[test]
fn a_minted_entry_is_untransplantable_across_blocks() {
    let header_a = unit_header(4_000);
    let (sk, pk) = keys::keypair_from_seed(&h32(11));
    let entry = minted_entry(&sk, &pk, &header_a, &[]);
    // the entry verifies against its own block
    check_service_vouches(&header_a, std::slice::from_ref(&entry), true)
        .expect("own block verifies");
    // a different height AND seed/nonce: the fast answer_digest check is
    // kept passing on purpose — ONLY the verdict binding must fail
    let mut header_b = unit_header(4_001);
    header_b.unit.seed = h32(6);
    header_b.unit.nonce = 8;
    assert!(check_service_vouches(&header_b, std::slice::from_ref(&entry), true).is_err());
    // same height, different seed only
    let mut header_c = unit_header(4_000);
    header_c.unit.seed = h32(6);
    assert!(check_service_vouches(&header_c, &[entry], true).is_err());
}

#[test]
fn vouches_root_identity_below_gate_and_empty_tree_pin() {
    let empty_body = BodyV03 {
        txs: vec![],
        seals: vec![],
        vouches: vec![],
        service_vouches: vec![],
        seal_votes: vec![],
    };
    // below-gate: the body-level root is bit-identical to the entries-level
    // root (an empty service list folds zero extra leaves)
    for h in [0u64, 299, 4_000] {
        assert_eq!(
            vouches_root_of_body(&empty_body, h).expect("body root builds"),
            vouches_root_of_entries(&[]).expect("entries root builds")
        );
    }
    // the pinned empty-tree root (32 zero bytes)
    assert_eq!(
        merkle_root(&[]),
        [0u8; 32],
        "empty vouches/service root is the pinned zero root"
    );
}

// ---------------------------------------------------------------------------
// Attribution-determinism replay parity (the stake-share credit work,
// owner conditions 2 and 5).
//
// The four production consumers of the tnet-core advance surface funnel
// into exactly the entry points this pin drives:
//   * node live acceptance  — tnet-node `state_transition`: §4.3 offender
//     slashes (`slash_double_seal`), then `advance_block_v03_duty` with
//     the caller-resolved duty face, then the claimed `state_root` check;
//   * node boot replay      — tnet-node replay_row: the same advance over
//     the committed ledger rows;
//   * vidi-index            — `advance_block_v03_duty` per replayed block,
//     then `escrow_conservation_v03` + the state_root check;
//   * vidi-verify           — the audit replay through the same advance,
//     with the same offender slash and duty face.
// The shared core underneath is `settle_stake_share` (pinned with the gate
// injected in the internal suites); `duty_vouched_set` is the shared
// vouch-attribution rule. The sequence below spans the fired 300 stake
// gate: pre-gate heights, the fire itself, post-gate heights with a
// growing roster, a §4.3 offender, a mid-sequence lock that re-bases the
// draw, a window-edge vouch anchor, and service claims riding the (still
// dead, shipped-None) served column.
// ---------------------------------------------------------------------------

use tnet_core::state_v03::{duty_vouched_set, state_root_v03, zero_addr, BlockDuty, StateV03};

fn lock_tx(from: [u8; 33], nonce: u64, amount: u64) -> TxV03 {
    TxV03 {
        htlc: None,
        challenge: None,
        kind: TX_KIND_LOCK,
        from,
        nonce,
        fee: 0,
        to: zero_addr(),
        amount,
        ops: vec![],
        gov: None,
        first_pk: None,
        sig: Vec::new(),
    }
}

fn send_tx(from: [u8; 33], to: [u8; 33], nonce: u64, amount: u64) -> TxV03 {
    TxV03 {
        htlc: None,
        challenge: None,
        kind: TX_KIND_SEND,
        from,
        nonce,
        fee: 0,
        to,
        amount,
        ops: vec![],
        gov: None,
        first_pk: None,
        sig: Vec::new(),
    }
}

/// One scripted block of the synthetic sequence.
struct ReplayStep {
    height: u64,
    txs: Vec<TxV03>,
    /// carried vouch (signer, anchor_height) pairs — the caller-resolved
    /// duty face every consumer builds before the advance
    vouches: Vec<([u8; 33], u64)>,
    /// flat service addresses — the caller-mapped credit face (inert at
    /// the shipped-None credit gate, carried here to prove it)
    served: Vec<[u8; 33]>,
    /// §4.3 offenders slashed before the advance (the consumer shape)
    offenders: Vec<[u8; 33]>,
}

fn replay_script() -> Vec<ReplayStep> {
    let (a1, a2, cc, oo, stranger) = (addr(1), addr(2), addr(3), addr(8), addr(9));
    vec![
        // pre-gate: the duty face is carried but inert, duty_log stays empty
        ReplayStep {
            height: 297,
            txs: vec![],
            vouches: vec![(a1, 296)],
            served: vec![a1, stranger],
            offenders: vec![],
        },
        // the lock that grows the draw basis mid-sequence
        ReplayStep {
            height: 298,
            txs: vec![lock_tx(cc, 0, 5 * STAKE_GATE_MIN_STAKE)],
            vouches: vec![],
            served: vec![],
            offenders: vec![],
        },
        ReplayStep {
            height: 299,
            txs: vec![],
            vouches: vec![(a1, 298), (a2, 298)],
            served: vec![],
            offenders: vec![],
        },
        // the fire: duty recorded, compliance counted, vouches credited
        ReplayStep {
            height: 300,
            txs: vec![],
            vouches: vec![(a1, 299), (a2, 298)],
            served: vec![a1, stranger],
            offenders: vec![],
        },
        // the §4.3 offender confiscated before the advance
        ReplayStep {
            height: 301,
            txs: vec![],
            vouches: vec![(a1, 300), (a2, 300), (cc, 300)],
            served: vec![],
            offenders: vec![oo],
        },
        // a drawn member misses its vouch: it stops earning
        ReplayStep {
            height: 302,
            txs: vec![],
            vouches: vec![(a1, 301), (cc, 301)],
            served: vec![],
            offenders: vec![],
        },
        // a window-edge rescue: a2's pair anchors d=3 back inside the
        // batch window, and a send moves balances under the same gate
        ReplayStep {
            height: 303,
            txs: vec![send_tx(cc, a1, 1, STAKE_GATE_MIN_STAKE)],
            vouches: vec![(a1, 302), (a2, 300)],
            served: vec![a2],
            offenders: vec![],
        },
        ReplayStep {
            height: 304,
            txs: vec![],
            vouches: vec![(a1, 303), (a2, 303), (cc, 303)],
            served: vec![a1, a2, cc, stranger],
            offenders: vec![],
        },
        // the silent block: only the deepest vouch backlog stays compliant
        ReplayStep {
            height: 305,
            txs: vec![],
            vouches: vec![],
            served: vec![],
            offenders: vec![],
        },
        ReplayStep {
            height: 306,
            txs: vec![],
            vouches: vec![(a1, 305), (a2, 304), (cc, 305)],
            served: vec![],
            offenders: vec![],
        },
    ]
}

/// The fixture both replays start from: two full stakers, one mid-size
/// staker holding the balance the scripted txs spend, one offender with
/// slashable stake. Direct fixture injection, the same convention the
/// internal suites use — the advance trusts its caller for signatures.
fn replay_fixture() -> StateV03 {
    let mut st = StateV03::default();
    st.locked.insert(addr(1), 10 * STAKE_GATE_MIN_STAKE);
    st.locked.insert(addr(2), 10 * STAKE_GATE_MIN_STAKE);
    st.locked.insert(addr(8), 2 * STAKE_GATE_MIN_STAKE);
    st.balances.insert(addr(3), 100 * STAKE_GATE_MIN_STAKE);
    st.pubkeys.insert(addr(3), Vec::new());
    st
}

/// (final state, per-height roots, per-height full snapshots)
type ReplayRun = (StateV03, Vec<[u8; 32]>, Vec<StateV03>);

/// The consumer-shape advance: slash offenders, then
/// `advance_block_v03_duty` with the scripted duty face (node acceptance,
/// boot replay, vidi-index, vidi-verify all drive this shape). At the
/// gated heights the per-height budget conservation is asserted in-run:
/// the balance movement plus the gate burn must reassemble the block's
/// stake share exactly.
fn run_duty_replay() -> ReplayRun {
    let mut st = replay_fixture();
    let mut roots = Vec::new();
    let mut snaps = Vec::new();
    let miner = addr(0x10);
    for step in replay_script() {
        for off in &step.offenders {
            st.slash_double_seal(off, step.height)
                .expect("the offender confiscates");
        }
        let burned_after_slash = st.burned;
        let balances_after_slash: u64 = st.balances.values().sum();
        let duty = BlockDuty {
            prev_hash: [step.height as u8; 32],
            vouches: &step.vouches,
            served: &step.served,
            seal_votes: &[],
        };
        st.advance_block_v03_duty(step.height, miner, &step.txs, 0, &[], &duty, None)
            .unwrap_or_else(|e| panic!("h={} duty advance: {e}", step.height));
        if step.height >= 300 {
            // in-block balance moves (the send) net to zero; fees are 0.
            // The share is the chain's own 30% mint at this height, not a
            // hand-picked constant.
            let share = coinbase_for(step.height).1;
            let paid = st.balances.values().sum::<u64>() - balances_after_slash;
            assert_eq!(
                paid + (st.burned - burned_after_slash),
                share,
                "h={}: paid + gate burn must reassemble the stake share",
                step.height
            );
            assert_eq!(
                share, 15_000_000_000,
                "the fired heights mint 15 VIDI of stake share"
            );
        }
        roots.push(state_root_v03(&st));
        snaps.push(st.clone());
    }
    (st, roots, snaps)
}

fn run_legacy_replay() -> ReplayRun {
    let mut st = replay_fixture();
    let mut roots = Vec::new();
    let mut snaps = Vec::new();
    let miner = addr(0x10);
    for step in replay_script() {
        for off in &step.offenders {
            st.slash_double_seal(off, step.height)
                .expect("the offender confiscates");
        }
        st.advance_block_v03(step.height, miner, &step.txs, 0, &[])
            .unwrap_or_else(|e| panic!("h={} legacy advance: {e}", step.height));
        roots.push(state_root_v03(&st));
        snaps.push(st.clone());
    }
    (st, roots, snaps)
}

fn run_empty_duty_replay() -> ReplayRun {
    let mut st = replay_fixture();
    let mut roots = Vec::new();
    let mut snaps = Vec::new();
    let miner = addr(0x10);
    for step in replay_script() {
        for off in &step.offenders {
            st.slash_double_seal(off, step.height)
                .expect("the offender confiscates");
        }
        let duty = BlockDuty {
            prev_hash: [step.height as u8; 32],
            vouches: &[],
            served: &[],
            seal_votes: &[],
        };
        st.advance_block_v03_duty(step.height, miner, &step.txs, 0, &[], &duty, None)
            .unwrap_or_else(|e| panic!("h={} empty-duty advance: {e}", step.height));
        roots.push(state_root_v03(&st));
        snaps.push(st.clone());
    }
    (st, roots, snaps)
}

/// The exact per-height balance ledger of the duty replay, worked through
/// the settlement rule by hand. Pre-gate (297-299) every locked address
/// earns the unconditional pro-rata split (floor carries to the pool);
/// from 300 only the compliant set earns, and its locked sum is the split
/// base. Compliance = vouched*4 >= drawn*3 over the recorded window:
///   300: a1,a2 comply (1/1) — cc (0/1) and oo (0/1) do not;
///   301: a1,a2 (2/2) — cc (1/2) does not; oo is confiscated pre-advance;
///   302: only a1 (3/3) — a2 and cc sit at (2/3), 8 < 9;
///   303: a1 (4/4) and a2 rescued via the d=3 anchor (3/4) — cc (2/4);
///   304: a1,a2 (5/5, 4/5) — cc (3/5);
///   305: only a1 (5/6) — a2 (4/6) and cc (3/6) fall under 3-of-4;
///   306: only a1 (6/7) — a2 (5/7) and cc (4/7) stay under.
/// Amounts in atoms. The offender's pre-gate balance joins its locked
/// stake in the §4.3 confiscation.
fn expected_duty_balances(h: u64) -> Vec<([u8; 33], u64)> {
    // pre-gate pro-rata, exact floors: 15e9 * 10/22 and 15e9 * 10/27
    let pre_each: u64 = 6_818_181_818 + 5_555_555_555 + 5_555_555_555; // a1 == a2
    let pre_cc: u64 = 100_000_000_000 - 5_000_000_000 + 2 * 2_777_777_777;
    let pre_oo: u64 = 1_363_636_363 + 2 * 1_111_111_111;
    let (a1, a2, cc, oo) = (addr(1), addr(2), addr(3), addr(8));
    let (e1, e2, c, o): (u64, u64, u64, u64) = match h {
        300 => (
            pre_each + 7_500_000_000,
            pre_each + 7_500_000_000,
            pre_cc,
            pre_oo,
        ),
        301 => (
            pre_each + 15_000_000_000,
            pre_each + 15_000_000_000,
            pre_cc,
            0,
        ),
        302 => (
            pre_each + 30_000_000_000,
            pre_each + 15_000_000_000,
            pre_cc,
            0,
        ),
        303 => (
            pre_each + 37_500_000_000 + 1_000_000_000,
            pre_each + 22_500_000_000,
            pre_cc - 1_000_000_000,
            0,
        ),
        304 => (
            pre_each + 45_000_000_000 + 1_000_000_000,
            pre_each + 30_000_000_000,
            pre_cc - 1_000_000_000,
            0,
        ),
        305 => (
            pre_each + 60_000_000_000 + 1_000_000_000,
            pre_each + 30_000_000_000,
            pre_cc - 1_000_000_000,
            0,
        ),
        306 => (
            pre_each + 75_000_000_000 + 1_000_000_000,
            pre_each + 30_000_000_000,
            pre_cc - 1_000_000_000,
            0,
        ),
        other => panic!("no scripted ledger for h={other}"),
    };
    vec![(a1, e1), (a2, e2), (cc, c), (oo, o)]
}

/// THE pin: the identical block sequence replayed twice from identical
/// fixtures through the consumer advance surface must yield byte-identical
/// per-height states; the pre-gate duty face must be inert; the
/// shipped-None credit gate must keep the served column empty at every
/// height; and the legacy wrapper must stay byte-identical to its
/// duty-face expansion wherever the roster shape leaves them equivalent.
#[test]
fn advance_duty_replay_is_byte_identical_across_the_consumer_entry_points() {
    // -- attribution determinism: each runner twice, byte-identical --
    let (final_a, roots_a, snaps_a) = run_duty_replay();
    let (final_b, roots_b, snaps_b) = run_duty_replay();
    assert_eq!(
        roots_a, roots_b,
        "duty-face replay: identical per-height roots"
    );
    assert_eq!(final_a, final_b, "duty-face replay: identical final state");
    assert_eq!(
        snaps_a, snaps_b,
        "duty-face replay: identical per-height states"
    );
    let (lfinal_a, lroots_a, lsnaps_a) = run_legacy_replay();
    let (lfinal_b, lroots_b, lsnaps_b) = run_legacy_replay();
    assert_eq!(
        lroots_a, lroots_b,
        "legacy replay: identical per-height roots"
    );
    assert_eq!(lfinal_a, lfinal_b, "legacy replay: identical final state");
    assert_eq!(lsnaps_a, lsnaps_b);
    let (efinal, _, esnaps) = run_empty_duty_replay();
    let (efinal2, _, esnaps2) = run_empty_duty_replay();
    assert_eq!(
        esnaps, esnaps2,
        "empty-duty replay: identical per-height states"
    );
    assert_eq!(efinal, efinal2);

    let h_of = |i: usize| 297 + i as u64;

    // -- the pre-gate duty face is inert: three heights of carried
    //    vouches and service leave no duty_log and match the wrapper --
    for i in 0..3 {
        assert_eq!(
            roots_a[i],
            lroots_a[i],
            "h={}: the pre-gate duty face must be inert",
            h_of(i)
        );
        assert_eq!(snaps_a[i], lsnaps_a[i], "h={h_of}", h_of = h_of(i));
        assert!(
            snaps_a[i].duty_log.is_empty(),
            "pre-gate duty_log must stay empty"
        );
    }

    // -- while the roster is the whole table (k >= n at every height of
    //    this sequence), the legacy wrapper and the empty duty face agree
    //    byte-for-byte at EVERY height, gated or not: an empty face and no
    //    face are the same face --
    for i in 0..snaps_a.len() {
        assert_eq!(
            lsnaps_a[i],
            esnaps[i],
            "h={}: wrapper == empty duty face",
            h_of(i)
        );
    }
    assert_eq!(lfinal_a, efinal);

    // -- the served column stays empty at every gated height: the
    //    shipped-None credit gate keeps the face dead even in the fired
    //    stake-gate world, service claims and all --
    for (i, snap) in snaps_a.iter().enumerate() {
        let h = h_of(i);
        if h >= 300 {
            assert!(
                snap.duty_log[&h].served.is_empty(),
                "h={h}: served must be empty below the shipped credit gate"
            );
        }
    }

    // -- the fire records the exact duty face: the roster is the whole
    //    eligible table, the vouched column is the shared window rule's
    //    output, and it matches the internal suites' settlement core --
    let drawn_300: std::collections::BTreeSet<[u8; 33]> =
        [addr(1), addr(2), addr(3), addr(8)].into_iter().collect();
    let duty_300 = &snaps_a[3].duty_log[&300];
    assert_eq!(
        duty_300.drawn, drawn_300,
        "the roster is the whole eligible table"
    );
    let carried: Vec<([u8; 33], u64)> = vec![(addr(1), 299), (addr(2), 298)];
    assert_eq!(
        duty_300.vouched,
        duty_vouched_set(300, vouch_window_at(300), &drawn_300, &carried),
        "the vouched column is duty_vouched_set's own verdict"
    );
    assert_eq!(
        duty_300.vouched,
        [addr(1), addr(2)]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
    );
    // every gated height: drawn == the post-tx eligible table (k >= n)
    for (i, snap) in snaps_a.iter().enumerate() {
        let h = h_of(i);
        if h < 300 {
            continue;
        }
        let eligible: std::collections::BTreeSet<[u8; 33]> = snap
            .locked
            .iter()
            .filter(|(_, &amt)| amt >= STAKE_GATE_MIN_STAKE)
            .map(|(a, _)| *a)
            .collect();
        assert_eq!(
            snap.duty_log[&h].drawn, eligible,
            "h={h}: the draw takes the whole eligible table"
        );
    }

    // -- the exact economics ledger (compliance arithmetic, worked
    //    height by height in expected_duty_balances) --
    for (i, snap) in snaps_a.iter().enumerate() {
        let h = h_of(i);
        if h < 300 {
            continue;
        }
        for (who, want) in expected_duty_balances(h) {
            assert_eq!(
                snap.balances.get(&who),
                Some(&want),
                "h={h}: address {} diverges from the hand-worked ledger",
                tnet_core::tx::hex(&who)
            );
        }
    }
    // the offender's confiscation: its pre-gate earnings balance joins
    // the locked stake — burned 3,585,858,585 + 2,000,000,000 exactly,
    // balance zeroed
    assert_eq!(
        snaps_a[4].burned,
        3_585_858_585 + 2_000_000_000,
        "h=301: the §4.3 confiscation takes balance + locked"
    );
    assert_eq!(snaps_a[4].balances.get(&addr(8)), Some(&0));
    // the fire height pays the compliant pair 7.5 tVIDI each (on top of
    // their pre-gate pro-rata) and burns nothing (their slices tile the
    // budget exactly)
    assert_eq!(snaps_a[3].burned, 0);
    assert_eq!(snaps_a[3].balances.get(&addr(1)), Some(&25_429_292_928));
    // the missing-vouch height drops member 2 from the compliant base:
    // it stops earning while member 1 takes the whole share
    assert_eq!(snaps_a[5].balances.get(&addr(2)), Some(&32_929_292_928));
    assert_eq!(
        snaps_a[6].balances.get(&addr(2)),
        Some(&40_429_292_928),
        "h=303: the d=3 window-edge anchor rescues the compliance count"
    );
    // -- final totals: pre-gate floor carries pool exactly 5 atoms, the
    //    escrow conservation identity holds (the index's post-advance
    //    check), and the counters match ten minted blocks --
    assert_eq!(
        final_a.pool, 5,
        "the three pre-gate splits carry 5 floor atoms"
    );
    assert_eq!(final_a.burned, 3_585_858_585 + 2_000_000_000);
    assert_eq!(final_a.coinbase_miner_total, 10 * 35_000_000_000);
    assert_eq!(final_a.coinbase_stake_total, 10 * 15_000_000_000);
    final_a
        .escrow_conservation_v03()
        .expect("escrow conservation holds after the replay");
    assert_eq!(final_a.duty_log.len(), 7, "duty rows for 300..=306");
}
