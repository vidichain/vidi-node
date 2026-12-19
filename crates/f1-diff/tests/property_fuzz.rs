// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Randomized legal-sequence property fuzz on the F1
//! differential base (real `StateV03::advance_block_v03` vs the independent
//! [`f1_diff::ShadowLedger`]).
//!
//! Determinism: one file-level seed (`FUZZ_SEED`) + sequence count
//! (`SEQUENCES = 1_000`, the default; measured wall time printed at the end —
//! the full default run is kept iff it fits the 128 s budget; calibrated
//! 2026-12-08 as 2.0× the worst wall time of three same-HEAD full-gate-load
//! runs measured 64.0/45.65/45.19 s — the old 60 s budget flapped under
//! gate load while solo runs sat far below it; if a future default run
//! exceeds the budget, the
//! const is lowered and the measured duration is written back here). Each sequence draws an independent LCG stream
//! `FUZZ_SEED ^ seq * GOLDEN`; the generator interleaves planning with
//! execution and steers legality by OBSERVABLE state (balances / locked /
//! nonces / pubkeys / escrow / sealed ranges), so a violation's printed op
//! prefix is exactly replayable through `DiffHarness` without re-deriving
//! anything.
//!
//! Identity cost: a fixed small set — 6 real ML-DSA-87 keypairs
//! (`keypair_from_seed([0xC1,0x11,i,0...;32])`, i in 0..6) rotating as
//! miners/spenders, plus 2 synthetic receive-mostly addresses (registered via
//! `register_pk`, spendable only registry-resolved). Tx signatures are fixture
//! bytes (the state layer never verifies them — same convention as
//! scenarios.rs); txs are NOT signed, so there is no per-tx ML-DSA cost.
//! Verdict-path seals ARE really signed through `sign_seal`, memoized by seal
//! face (same face -> same signature), so signing cost is bounded by the
//! number of distinct faces, and every attempt pays one real `verify`.
//!
//! The four invariants, asserted after EVERY sequence step (Ok or Err
//! advance), each wrapped so a violation prints the repro prefix first:
//! - IV1 (70/30 conservation, atom-exact): the running 70%/30% counters equal
//!   the sum of `coinbase_for(h)` over Ok-advanced heights only; on every Ok
//!   block the escrow map gains exactly today's (h, miner_share) entry; and
//!   the 30%-side split is exactly conserved block-by-block — the POST-advance
//!   locked map IS the split basis (nothing after the tx loop touches locked),
//!   so sum(floor(budget*amt/total)) + pool_delta == budget with the pool as
//!   the only non-staker destination (no third destination: fee_pool stays 0,
//!   the 70% side is pinned by the escrow identity IV2).
//! - IV2 (escrow release+burn <= credit): claimed + outstanding + burned ==
//!   coinbase_miner_total every step (typed check + explicit <= bounds).
//! - IV3 (state_root == full from-zero recompute): a second bare `StateV03`
//!   replays every mutation (injections, registrations, offender slashes,
//!   advances) from zero; whole-struct equality + root equality are asserted
//!   every step, alongside main-vs-replay verdict parity (Ok/Err AND abort
//!   reason strings). ShadowLedger carries no state-root implementation — its
//!   verification analog is the per-field reconcile (IV4) plus the cross-impl
//!   supply total inside the conservation gate, so IV3 is implemented as
//!   main == from-zero-replay.
//! - IV4 (ShadowLedger == main, field by field): `DiffHarness` reconcile
//!   every step (balances/locked/nonces/pubkeys/unlocking/escrow/sealed
//!   ranges/slashed maps/pool/burned/claimed/burned/coinbase totals/fee
//!   counters), plus the global conservation identity and the shadow-side
//!   supply cross-check every step, and verdict-class agreement real vs
//!   shadow (panics inside `advance_fee` on mismatch, caught and prefixed).
//!
//! Surface: the genesis fee surface (base_fee == 0, every tx fee == 0). The
//! fee-active surface remains excluded as a COVERAGE GAP, not a defect: the
//! tip-credit premise that used to justify this exclusion was fixed in the
//! reference on 2026-11-21 (per-tx projection commit) and the shadow mirrors
//! it since 2026-12-13 — lifting the exclusion means teaching the generator
//! to drive nonzero base_fee/fee scenarios, which is tracked as follow-up
//! coverage work.
//!
//! Attack shapes covered by the generator:
//! - in-block double-seal evidence (two overlapping different-root releases
//!   from one miner in one block -> confiscation at step 0);
//! - cross-block double-seal through the REAL acceptance path: a fully valid
//!   overlapping seal with a different merkle root -> DoubleSeal verdict ->
//!   offender slashed BEFORE the advance, evidence seal dropped;
//! - duplicate seal resubmission (stored face replayed -> Reject);
//! - first-seal pk registration (carries_pk on an unregistered miner);
//! - first-spend registration semantics (inline pk on first spend, including
//!   same-block funding chains and deliberate over-spend aborts with
//!   committed prefixes reconciled);
//! - batch ops (send/lock/unlock mixed, mid-batch failure atomicity);
//! - unlock degenerate paths (zero-amount / no-locked-entry / over-unlock);
//! - randomized multi-staker locked sets so the 30% pro-rata floor split and
//!   the pool carry run for real every block.
//!
//! Mirror gaps / documented non-mirrors:
//! - Gap 1: shadow escrow is a BTreeMap keyed by credited height; the real state
//!   is a Vec that could hold duplicate (miner, height) entries. The machine
//!   pushes one entry per (miner, height) and this fuzz never re-advances a
//!   height, so no observable difference; a future duplicate push would be
//!   invisible to the shadow (insert dedups). Latent, not exercised.
//! - Gap 2: checked-add overflow paths return typed Errs on the real
//!   machine; the shadow adds plainly. All generated scales stay <= ~1e15
//!   (HUGE attack amounts) so u64 overflow is unreachable here; not exercised.
//! - Gap 3: `slashed` (equivocation) map is never written by v0.3 transitions on
//!   either side; asserted empty at every sequence end.
//! - Gap 4: seal validation + ML-DSA signing live OUTSIDE both ledger
//!   implementations by design (the shadow consumes the same verdicts); the
//!   real crypto path is exercised via the verdict-path seals.
//!
//! Violation protocol: any assertion failure or gate panic is caught, the
//! full deterministic op prefix (seed + sequence + step + every op line) is
//! printed, then the original panic resumes — never swallowed, and no
//! #[should_panic] anywhere (a violation is an assertion failure with a
//! reproducible case, not an expected one).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::time::Instant;

use f1_diff::{coinbase_for as f1_coinbase_for, DiffHarness};
use tnet_core::keys;
use tnet_core::state_v03::{state_root_v03, StateV03};
use tnet_core::stake::MATURITY as TNET_MATURITY;
use tnet_core::v03::{
    addr_bytes_of_pk, coinbase_for as tnet_coinbase_for, merkle_root, seal_leaf, sign_seal,
    validate_seal, BatchOp, SealCtx, SealRelease, SealV03, SealVerdict, SealedRange, TxV03,
    ESCROW_WINDOW as TNET_ESCROW_WINDOW, TX_KIND_BATCH, TX_KIND_LOCK, TX_KIND_SEND,
    TX_KIND_UNLOCK,
};

// ---------------- fuzz constants (determinism contract) ----------------

/// Master seed. The per-sequence stream is `FUZZ_SEED ^ seq * GOLDEN`.
const FUZZ_SEED: u64 = 0xC11C_1119_2026_0001;
/// Default sequence count (1e3; kept iff wall time <= the 128 s budget
/// enforced at the end of the run).
const SEQUENCES: u64 = 1_000;
const MIN_STEPS: u64 = 6;
const MAX_STEPS: u64 = 24;
/// Identities: 6 real keypairs + 2 synthetic registered addresses.
const NIDENTS: usize = 8;
/// Amounts are bounded away from u64 overflow on purpose: the
/// checked-add typed-Err paths stay out of scope (see header, gap 2).
const AMOUNT_CEIL: u64 = 1_000_000_000;
/// A "huge" amount reliably exceeds any reachable balance in this fuzz
/// (injections <= ~6e9; released escrow <= ~24 blocks * 3.6e11 per sequence).
const HUGE: u64 = 1_000_000_000_000_000;
/// State-layer release roots are fake_hash(ROOT_BASE + id), disjoint from the
/// height-hash range so an in-block pair can never collide with a real face.
const ROOT_BASE: u64 = 1u64 << 40;
const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

// ---------------- deterministic RNG (LCG, printed on violation) ----------------

struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        Lcg(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }
    /// n must be >= 1 (every call site guards this).
    fn below(&mut self, n: u64) -> u64 {
        (self.next_u64() >> 11) % n
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

fn fake_hash(i: u64) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(&i.to_le_bytes());
    h
}

/// Receive-only address (never registered, never sends; pure balance sink).
fn sink_addr(tag: u8) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[0] = 0x02;
    for b in a.iter_mut().skip(1) {
        *b = 0x50 + tag;
    }
    a
}

fn cut(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let t: String = s.chars().take(n).collect();
        format!("{t}...")
    }
}

// ---------------- identity table (fixed small set) ----------------

#[derive(Clone)]
struct Ident {
    sk: Vec<u8>,
    pk: Vec<u8>,
    addr: [u8; 33],
    synthetic: bool,
}

fn identity_table() -> Vec<Ident> {
    let mut v = Vec::with_capacity(NIDENTS);
    for i in 0u8..6 {
        let mut seed = [0u8; 32];
        seed[0] = 0xC1;
        seed[1] = 0x11;
        seed[2] = i;
        let (sk, pk) = keys::keypair_from_seed(&seed);
        let addr = addr_bytes_of_pk(&pk);
        v.push(Ident {
            sk,
            pk,
            addr,
            synthetic: false,
        });
    }
    for tag in 0u8..2 {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = 0xB0 + tag;
        }
        v.push(Ident {
            sk: Vec::new(),
            pk: vec![0x77u8; keys::PK_LEN],
            addr: a,
            synthetic: true,
        });
    }
    v
}

// ---------------- violation protocol ----------------

struct Repro {
    seq_seed: u64,
    seq: u64,
    ops: Vec<String>,
}

impl Repro {
    fn log(&mut self, line: String) {
        self.ops.push(line);
    }

    fn dump(&self, what: &str, step: u64) {
        println!("==================== FUZZ VIOLATION: {what} ====================");
        println!(
            "seq_seed = {:#x}  (Lcg::new(seq_seed); seq_seed = FUZZ_SEED ^ seq * {:#x})  sequence = {}  failing step = {}",
            self.seq_seed, GOLDEN, self.seq, step
        );
        println!("replay: fresh DiffHarness + bare StateV03, then apply the op prefix below verbatim.");
        println!("identities: i in 0..6 = keypair_from_seed([0xC1,0x11,i,0,...;32]) (sk,pk,addr=addr_bytes_of_pk);");
        println!("            i in 6..8 = synthetic [0x01,0xB0+(i-6) repeated 32x], register_pk(vec![0x77; PK_LEN]).");
        println!("            state-layer rel roots = fake_hash({:#x} + id); verdict-path roots = merkle over mined set.", ROOT_BASE);
        println!("--- op prefix ({} lines) ---", self.ops.len());
        for l in &self.ops {
            println!("{l}");
        }
        println!("==================== end repro ====================");
    }
}

/// Runs one gate; on panic prints the repro prefix, then resumes the original
/// panic (fail loud with a replayable case — never swallowed).
fn gate<T>(repro: &Repro, what: &str, step: u64, f: impl FnOnce() -> T) -> T {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(e) => {
            repro.dump(what, step);
            resume_unwind(e);
        }
    }
}

// ---------------- per-sequence run state ----------------

struct Run {
    hz: DiffHarness,
    replay: StateV03,
    tab: Vec<Ident>,
    /// canonical mined heights: height -> miner idx, ONLY for Ok advances
    /// (the aborted block never became canonical)
    mined_ok: BTreeMap<u64, usize>,
    root_ctr: u64,
    sum_miner: u128,
    sum_stake: u128,
}

impl Run {
    fn new(tab: &[Ident]) -> Self {
        Run {
            hz: DiffHarness::new(),
            replay: StateV03::default(),
            tab: tab.to_vec(),
            mined_ok: BTreeMap::new(),
            root_ctr: 0,
            sum_miner: 0,
            sum_stake: 0,
        }
    }

    fn registered(&self, i: usize) -> bool {
        self.hz.actual.pubkeys.contains_key(&self.tab[i].addr)
    }

    fn bal(&self, i: usize) -> u64 {
        self.hz
            .actual
            .balances
            .get(&self.tab[i].addr)
            .copied()
            .unwrap_or(0)
    }

    fn locked(&self, i: usize) -> u64 {
        self.hz
            .actual
            .locked
            .get(&self.tab[i].addr)
            .copied()
            .unwrap_or(0)
    }

    fn nonce_of(&self, i: usize) -> u64 {
        self.hz
            .actual
            .nonces
            .get(&self.tab[i].addr)
            .copied()
            .unwrap_or(0)
    }

    fn escrow_heights(&self, i: usize) -> Vec<u64> {
        self.hz
            .actual
            .escrow
            .get(&self.tab[i].addr)
            .map(|v| v.iter().map(|e| e.0).collect())
            .unwrap_or_default()
    }
}

// ---------------- tx generation (legal-biased, verdicts open) ----------------

/// Builds one tx from an identity, biased to succeed (~85%): nonce reads the
/// machine's observable expectation, amounts stay under the observable
/// balance/locked except a deliberate failing share (~15%) that exercises the
/// typed abort paths + committed-prefix reconciliation. Verdicts are never
/// assumed — whatever the machine decides, both implementations must agree.
fn gen_tx(rng: &mut Lcg, run: &Run) -> (TxV03, String) {
    let from = rng.below(NIDENTS as u64) as usize;
    let id = &run.tab[from];
    let nonce = run.nonce_of(from);
    let reg = run.registered(from);
    // first-spend registration semantics: real ids carry their pk on the
    // first spend; synthetic ids are pre-registered (their fixture pk does
    // NOT derive their address, so inline would be an addr mismatch).
    let first_pk: Option<Vec<u8>> = if id.synthetic {
        None
    } else if (!reg && rng.chance(85)) || (reg && rng.chance(10)) {
        Some(id.pk.clone())
    } else {
        None
    };
    let fp = if first_pk.is_some() {
        format!("pk{from}")
    } else {
        "none".to_string()
    };

    let roll = rng.below(100);
    if roll < 34 {
        // single send (includes first-spend registration chains)
        let to_sel = rng.below((NIDENTS + 2) as u64) as usize;
        let to = if to_sel < NIDENTS {
            run.tab[to_sel].addr
        } else {
            sink_addr((to_sel - NIDENTS) as u8)
        };
        let to_desc = if to_sel < NIDENTS {
            format!("id{to_sel}")
        } else {
            format!("sink{}", to_sel - NIDENTS)
        };
        let zero_to = rng.chance(2);
        let bal = run.bal(from);
        let amount = if rng.chance(15) {
            HUGE + rng.below(HUGE)
        } else if bal == 0 {
            rng.below(2)
        } else {
            1 + rng.below(bal.min(AMOUNT_CEIL))
        };
        let (to_f, td) = if zero_to {
            ([0u8; 33], "zero".to_string())
        } else {
            (to, to_desc)
        };
        (
            TxV03 {
                htlc: None,
                challenge: None,
                kind: TX_KIND_SEND,
                from: id.addr,
                nonce,
                fee: 0,
                to: to_f,
                amount,
                ops: vec![],
                gov: None,
                first_pk,
                sig: vec![0u8; keys::SIG_LEN],
            },
            format!("send from={from} to={td} amt={amount} first_pk={fp}"),
        )
    } else if roll < 54 {
        // lock
        let bal = run.bal(from);
        let amount = if rng.chance(5) {
            0
        } else if rng.chance(15) {
            HUGE + rng.below(HUGE)
        } else if bal == 0 {
            0
        } else {
            1 + rng.below(bal.min(AMOUNT_CEIL))
        };
        (
            TxV03 {
                htlc: None,
                challenge: None,
                kind: TX_KIND_LOCK,
                from: id.addr,
                nonce,
                fee: 0,
                to: [0u8; 33],
                amount,
                ops: vec![],
                gov: None,
                first_pk,
                sig: vec![0u8; keys::SIG_LEN],
            },
            format!("lock from={from} amt={amount} first_pk={fp}"),
        )
    } else if roll < 74 {
        // unlock (incl. the three typed degenerate paths)
        let lk = run.locked(from);
        let amount = if rng.chance(5) {
            0
        } else if lk == 0 {
            1 + rng.below(1_000)
        } else if rng.chance(15) {
            lk + 1 + rng.below(1_000)
        } else {
            1 + rng.below(lk)
        };
        (
            TxV03 {
                htlc: None,
                challenge: None,
                kind: TX_KIND_UNLOCK,
                from: id.addr,
                nonce,
                fee: 0,
                to: [0u8; 33],
                amount,
                ops: vec![],
                gov: None,
                first_pk,
                sig: vec![0u8; keys::SIG_LEN],
            },
            format!("unlock from={from} amt={amount} first_pk={fp}"),
        )
    } else {
        // mixed batch
        let n_ops = 1 + rng.below(6);
        let mut ops: Vec<BatchOp> = Vec::new();
        let mut desc: Vec<String> = Vec::new();
        let mut budget = run.bal(from);
        for _ in 0..n_ops {
            let r = rng.below(100);
            if r < 50 {
                let to_sel = rng.below((NIDENTS + 2) as u64) as usize;
                let to = if to_sel < NIDENTS {
                    run.tab[to_sel].addr
                } else {
                    sink_addr((to_sel - NIDENTS) as u8)
                };
                let td = if to_sel < NIDENTS {
                    format!("id{to_sel}")
                } else {
                    format!("sink{}", to_sel - NIDENTS)
                };
                let amount = if rng.chance(12) {
                    HUGE + rng.below(HUGE)
                } else if budget == 0 {
                    rng.below(2)
                } else {
                    1 + rng.below(budget.min(AMOUNT_CEIL))
                };
                budget = budget.saturating_sub(amount);
                ops.push(BatchOp::Send { to, amount });
                desc.push(format!("send->{td}:{amount}"));
            } else if r < 75 {
                let amount = if rng.chance(8) || budget == 0 {
                    0
                } else {
                    1 + rng.below(budget.min(AMOUNT_CEIL))
                };
                budget = budget.saturating_sub(amount);
                ops.push(BatchOp::Lock { amount });
                desc.push(format!("lock:{amount}"));
            } else {
                let lk = run.locked(from);
                let amount = if rng.chance(10) {
                    0
                } else if lk == 0 {
                    1 + rng.below(500)
                } else {
                    1 + rng.below(lk)
                };
                ops.push(BatchOp::Unlock { amount });
                desc.push(format!("unlock:{amount}"));
            }
        }
        (
            TxV03 {
                htlc: None,
                challenge: None,
                kind: TX_KIND_BATCH,
                from: id.addr,
                nonce,
                fee: 0,
                to: [0u8; 33],
                amount: 0,
                ops,
                gov: None,
                first_pk,
                sig: vec![0u8; keys::SIG_LEN],
            },
            format!("batch from={from} ops=[{}] first_pk={fp}", desc.join(", ")),
        )
    }
}

// ---------------- verdict-path seals (real ML-DSA, memoized) ----------------

/// Memoization key: one seal face's identity (miner index, range, count,
/// block root, carries-pk). The memo value is the real ML-DSA signature.
type FaceKey = (usize, u64, u64, u32, [u8; 32], bool);
/// face-hash -> signature cache shared across the whole fuzz run.
type SealMemo = HashMap<FaceKey, Vec<u8>>;

/// Builds the seal face for (miner, range, count, root, carries_pk) and
/// returns it with a REAL ML-DSA-87 signature. `memo` dedupes identical
/// faces (same face -> same signature), bounding signing cost by the number
/// of distinct faces; `memo.len()` at the end = total real signatures made.
fn signed_face(memo: &mut SealMemo, tab: &[Ident], key: FaceKey) -> SealV03 {
    let (mi, first, last, count, root, carries_pk) = key;
    let sig = match memo.get(&key) {
        Some(s) => s.clone(),
        None => {
            let mut s = SealV03 {
                carries_pk,
                miner: tab[mi].addr,
                first_height: first,
                last_height: last,
                count,
                block_root: root,
                pk: if carries_pk {
                    Some(tab[mi].pk.clone())
                } else {
                    None
                },
                sig: Vec::new(),
            };
            sign_seal(&tab[mi].sk, &tab[mi].pk, &mut s).expect("seal sign must succeed");
            memo.insert(key, s.sig.clone());
            s.sig.clone()
        }
    };
    SealV03 {
        carries_pk,
        miner: tab[mi].addr,
        first_height: first,
        last_height: last,
        count,
        block_root: root,
        pk: if carries_pk {
            Some(tab[mi].pk.clone())
        } else {
            None
        },
        sig,
    }
}

enum SealForm {
    Honest,
    Dup,
    Attack,
}

// ---------------- the property fuzz ----------------

/// The gate: `cargo test -p f1-diff --test property_fuzz -- --nocapture`.
#[test]
fn state_machine_property_fuzz() {
    // the two model-side constant copies must stay in lockstep with tnet-core
    // before any differential run means anything
    assert_eq!(
        f1_diff::MATURITY,
        TNET_MATURITY,
        "MATURITY copies diverged (f1-diff vs tnet-core)"
    );
    assert_eq!(
        f1_diff::ESCROW_WINDOW,
        TNET_ESCROW_WINDOW,
        "ESCROW_WINDOW copies diverged (f1-diff vs tnet-core)"
    );

    let tab = identity_table();
    let mut memo: SealMemo = HashMap::new();
    let mut stats = Stats::default();
    let start = Instant::now();

    for seq in 0..SEQUENCES {
        let seq_seed = FUZZ_SEED ^ seq.wrapping_mul(GOLDEN);
        let mut rng = Lcg::new(seq_seed);
        let mut run = Run::new(&tab);
        let mut repro = Repro {
            seq_seed,
            seq,
            ops: Vec::new(),
        };
        // releases fed by verdict-path Valid seals this sequence (consumed by
        // the next advance via std::mem::take; a Valid seal late in a step
        // feeds the block being built in that same step)
        let mut seal_rels: Vec<SealRelease> = Vec::new();

        // ---- sequence opening: randomized funding + staking distribution ----
        // balance injections (no address twice: the harness accumulates
        // `injected` per call, an overwrite would fake a conservation break)
        let n_funded = 1 + rng.below(3);
        let mut used_bal: BTreeSet<usize> = BTreeSet::new();
        for _ in 0..n_funded {
            let mut i = rng.below(NIDENTS as u64) as usize;
            let mut guard = 0;
            while used_bal.contains(&i) && guard < 8 {
                i = rng.below(NIDENTS as u64) as usize;
                guard += 1;
            }
            if used_bal.contains(&i) {
                continue;
            }
            used_bal.insert(i);
            let amt = 1_000 + rng.below(2_000_000_000);
            gate(&repro, "inject", 0, || {
                run.hz.inject_balance(run.tab[i].addr, amt);
                run.replay.balances.insert(run.tab[i].addr, amt);
            });
            repro.log(format!("inject bal[{i}]={amt}"));
        }
        // locked injections: 1..=3 stakers, varied sizes, so the 30% pro-rata
        // floor split + pool carry run for real from the first block
        let n_locked = 1 + rng.below(3);
        let mut used_lk: BTreeSet<usize> = BTreeSet::new();
        for _ in 0..n_locked {
            let mut i = rng.below(NIDENTS as u64) as usize;
            let mut guard = 0;
            while used_lk.contains(&i) && guard < 8 {
                i = rng.below(NIDENTS as u64) as usize;
                guard += 1;
            }
            if used_lk.contains(&i) {
                continue;
            }
            used_lk.insert(i);
            let amt = 1 + rng.below(500_000);
            gate(&repro, "inject", 0, || {
                run.hz.inject_locked(run.tab[i].addr, amt);
                run.replay.locked.insert(run.tab[i].addr, amt);
            });
            repro.log(format!("inject locked[{i}]={amt}"));
        }
        // synthetic identities: pre-registered (spendable registry-resolved)
        for i in 6..NIDENTS {
            let addr = run.tab[i].addr;
            let pk = run.tab[i].pk.clone();
            gate(&repro, "register", 0, || {
                run.hz.register_pk(addr, &pk);
                run.replay.pubkeys.insert(addr, pk.clone());
            });
            repro.log(format!("register synthetic id{i}"));
        }

        // ---- steps: one block attempt per step, heights strictly increase ----
        let steps = MIN_STEPS + rng.below(MAX_STEPS - MIN_STEPS + 1);
        for step in 0..steps {
            let h = step + 1;

            // (a) optional cross-block offender slash (acceptance ordering: verdict
            // first, offender slashed BEFORE the advance)
            if rng.chance(4) {
                let cand: Vec<usize> = (0..NIDENTS)
                    .filter(|&i| run.bal(i) + run.locked(i) > 0)
                    .collect();
                if !cand.is_empty() {
                    let who = cand[rng.below(cand.len() as u64) as usize];
                    let addr = run.tab[who].addr;
                    let take = gate(&repro, "offender-slash", step, || {
                        let t1 = run.hz.slash_offender(&addr, h, "fuzz");
                        let t2 = run
                            .replay
                            .slash_double_seal(&addr, h)
                            .expect("replay slash overflow");
                        assert_eq!(
                            t1, t2,
                            "offender slash totals diverge main vs replay"
                        );
                        t1
                    });
                    stats.offender_slashes += 1;
                    repro.log(format!("h={h} slash_offender who={who} take={take}"));
                }
            }

            // (b) optional verdict-path seal attempt through the REAL
            // validate_seal (ML-DSA signed, memoized)
            if rng.chance(30) && h >= 2 {
                let mi = rng.below(6) as usize;
                let addr = run.tab[mi].addr;
                let reg = run.registered(mi);
                let esc = run.escrow_heights(mi);
                let ranges: Vec<SealedRange> = run
                    .hz
                    .actual
                    .sealed_ranges
                    .get(&addr)
                    .cloned()
                    .unwrap_or_default();
                let mined: Vec<u64> = run
                    .mined_ok
                    .iter()
                    .filter(|(_, &v)| v == mi)
                    .map(|(&k, _)| k)
                    .collect();
                let mut forms: Vec<SealForm> = Vec::new();
                if !esc.is_empty() {
                    forms.push(SealForm::Honest);
                }
                if !ranges.is_empty() {
                    forms.push(SealForm::Dup);
                }
                if !ranges.is_empty() && mined.len() >= 2 {
                    forms.push(SealForm::Attack);
                }
                if !forms.is_empty() {
                    let pick = rng.below(forms.len() as u64) as usize;
                    let form = forms.remove(pick);
                    let mut face: Option<SealV03> = None;
                    let mut form_desc = String::new();
                    match form {
                        SealForm::Honest => {
                            // range anchored on an outstanding escrow height,
                            // root recounted over the canonical mined set
                            let start = esc[rng.below(esc.len() as u64) as usize];
                            let span = 1 + rng.below(8);
                            let a = start.saturating_sub(rng.below(3)).max(1);
                            let b = (a + span - 1).min(h - 1);
                            let leaves: Vec<[u8; 32]> = (a..=b)
                                .filter(|&hh| run.mined_ok.get(&hh) == Some(&mi))
                                .map(|hh| seal_leaf(hh, &fake_hash(hh)))
                                .collect();
                            if !leaves.is_empty() {
                                let root = merkle_root(&leaves);
                                let count = leaves.len() as u32;
                                let cp = !reg;
                                face = Some(signed_face(
                                    &mut memo, &tab, (mi, a, b, count, root, cp),
                                ));
                                form_desc =
                                    format!("honest [{a}..={b}] count={count} root=merkle cp={cp}");
                            }
                        }
                        SealForm::Dup => {
                            // resubmit a stored face verbatim
                            let r = &ranges[rng.below(ranges.len() as u64) as usize];
                            face = Some(SealV03 {
                                carries_pk: r.pk.is_some(),
                                miner: addr,
                                first_height: r.first,
                                last_height: r.last,
                                count: r.count,
                                block_root: r.block_root,
                                pk: r.pk.clone(),
                                sig: r.sig.clone(),
                            });
                            form_desc = format!(
                                "dup [{}..={}] count={} root=replayed",
                                r.first, r.last, r.count
                            );
                        }
                        SealForm::Attack => {
                            // fully valid seal over a shifted range: extends a
                            // stored range by one adjacent mined height, so
                            // the recount passes, the root legitimately
                            // differs, and the overlap judgment fires
                            let r = &ranges[rng.below(ranges.len() as u64) as usize];
                            let mut na = r.first;
                            let mut nb = r.last;
                            if r.count < 32 && mined.contains(&(r.last + 1)) {
                                nb = r.last + 1;
                            } else if r.count < 32
                                && r.first >= 2
                                && mined.contains(&(r.first - 1))
                            {
                                na = r.first - 1;
                            }
                            if (na, nb) != (r.first, r.last) {
                                let leaves: Vec<[u8; 32]> = (na..=nb)
                                    .filter(|&hh| run.mined_ok.get(&hh) == Some(&mi))
                                    .map(|hh| seal_leaf(hh, &fake_hash(hh)))
                                    .collect();
                                let root = merkle_root(&leaves);
                                let count = leaves.len() as u32;
                                if (1..=32).contains(&count) && root != r.block_root {
                                    let cp = !reg;
                                    face = Some(signed_face(
                                        &mut memo, &tab, (mi, na, nb, count, root, cp),
                                    ));
                                    form_desc = format!(
                                        "attack [{na}..={nb}] count={count} root=merkle cp={cp} vs stored [{}/{}..={}]",
                                        r.count, r.first, r.last
                                    );
                                }
                            }
                        }
                    }
                    if let Some(face) = face {
                        let verdict = gate(&repro, "seal-validate", step, || {
                            let hash_of = |hh: u64| -> Option<[u8; 32]> {
                                if run.mined_ok.contains_key(&hh) {
                                    Some(fake_hash(hh))
                                } else {
                                    None
                                }
                            };
                            let mined_by = |hh: u64, m: &[u8; 33]| -> Option<[u8; 32]> {
                                if run.mined_ok.get(&hh) == Some(&mi) && m == &addr {
                                    Some(fake_hash(hh))
                                } else {
                                    None
                                }
                            };
                            let pk_of = |a: &[u8; 33]| -> Option<Vec<u8>> {
                                run.hz.actual.pubkeys.get(a).cloned()
                            };
                            let sealed_of =
                                |a: &[u8; 33]| -> Vec<SealedRange> {
                                    run.hz.actual.sealed_ranges.get(a).cloned().unwrap_or_default()
                                };
                            let esc_of = |a: &[u8; 33]| -> Vec<u64> {
                                run.hz
                                    .actual
                                    .escrow
                                    .get(a)
                                    .map(|v| v.iter().map(|e| e.0).collect())
                                    .unwrap_or_default()
                            };
                            let ctx = SealCtx {
                                current_height: h,
                                hash_of: &hash_of,
                                mined_by: &mined_by,
                                pk_of: &pk_of,
                                sealed_of: &sealed_of,
                                horizon: 0,
                                escrow_heights_of: &esc_of,
                            };
                            validate_seal(&face, &ctx)
                        });
                        match verdict {
                            SealVerdict::Valid(rel) => {
                                stats.seal_valid += 1;
                                repro
                                    .log(format!("h={h} seal {form_desc} -> Valid(rel fed)"));
                                seal_rels.push(rel);
                            }                            SealVerdict::Reject(m) => {
                                stats.seal_reject += 1;
                                repro.log(format!(
                                    "h={h} seal {form_desc} -> Reject({}) [dropped]",
                                    cut(&m, 80)
                                ));
                            }
                            SealVerdict::DoubleSeal { against, .. } => {
                                stats.seal_double_seal += 1;
                                let offender = addr;
                                gate(&repro, "doubleseal-offender-slash", step, || {
                                    let t1 = run.hz.slash_offender(&offender, h, "fuzz");
                                    let t2 = run
                                        .replay
                                        .slash_double_seal(&offender, h)
                                        .expect("replay slash overflow");
                                    assert_eq!(
                                        t1, t2,
                                        "offender slash totals diverge main vs replay"
                                    );
                                });
                                repro.log(format!(
                                    "h={h} seal {form_desc} -> DoubleSeal against=[{}/{}/root] offender slashed pre-advance, evidence dropped",
                                    against.0, against.1
                                ));
                            }
                        }
                    }
                }
            }

            // (c) txs
            let n_tx = rng.below(4) as usize;
            let mut txs: Vec<TxV03> = Vec::new();
            for _ in 0..n_tx {
                let (t, line) = gen_tx(&mut rng, &run);
                txs.push(t);
                repro.log(format!("h={h} tx {line}"));
            }
            stats.txs += txs.len() as u64;

            // (d) state-layer releases (the machine consumes verdicts; the
            // state layer never re-validates, same as scenarios' rel())
            let mut rels: Vec<SealRelease> = std::mem::take(&mut seal_rels);
            let mut added_rels: u64 = 0;
            if rng.chance(45) {
                for _ in 0..4 {
                    let mi = rng.below(6) as usize;
                    let esc = run.escrow_heights(mi);
                    if esc.is_empty() {
                        continue;
                    }
                    let reg = run.registered(mi);
                    let start = esc[rng.below(esc.len() as u64) as usize];
                    let span = 1 + rng.below(6);
                    let a = start.saturating_sub(rng.below(3)).max(1);
                    let b = (a + span - 1).min(h - 1);
                    let rid = run.root_ctr;
                    run.root_ctr += 1;
                    rels.push(SealRelease {
                        miner_addr: run.tab[mi].addr,
                        first: a,
                        last: b,
                        block_root: fake_hash(ROOT_BASE + rid),
                        registered_pk: if reg { None } else { Some(run.tab[mi].pk.clone()) },
                        count: (b - a + 1) as u32,
                        sig: vec![],
                    });
                    added_rels += 1;
                    let mut line =
                        format!("h={h} rel who={mi} [{a}..={b}] root=#{rid} pk={}", if reg { "none" } else { "inline" });
                    // in-block double-seal evidence pair: same
                    // miner, overlapping range, different root
                    if rng.chance(30) {
                        let rid2 = run.root_ctr;
                        run.root_ctr += 1;
                        rels.push(SealRelease {
                            miner_addr: run.tab[mi].addr,
                            first: a,
                            last: b,
                            block_root: fake_hash(ROOT_BASE + rid2),
                            registered_pk: None,
                            count: (b - a + 1) as u32,
                            sig: vec![],
                        });
                        line.push_str(&format!(
                            " +rel who={mi} [{a}..={b}] root=#{rid2}  <-- in-block DoubleSeal evidence pair"
                        ));
                        added_rels += 1;
                        stats.inblock_pairs += 1;
                    }
                    stats.rels += added_rels;
                    repro.log(line);
                    break;
                }
            }

            // (e) advance BOTH implementations (harness drives main + shadow;
            // replay drives the from-zero copy)
            let miner_i = rng.below(6) as usize;
            let miner_addr = run.tab[miner_i].addr;
            let pool_before = run.hz.actual.pool;
            let mt_before = run.hz.actual.coinbase_miner_total;
            let st_before = run.hz.actual.coinbase_stake_total;
            let label = format!("fuzz seq={seq} step={step} h={h}");
            let vr = gate(&repro, "advance-main+shadow", step, || {
                run.hz.advance(h, miner_addr, &txs, &rels, &label)
            });
            let rr = gate(&repro, "advance-replay", step, || {
                run.replay
                    .advance_block_v03(h, miner_addr, &txs, 0, &rels)
            });
            gate(&repro, "verdict-parity", step, || {
                match (&vr, &rr) {
                    (Ok(()), Ok(())) => {}
                    (Err(e1), Err(e2)) => assert_eq!(
                        e1, e2,
                        "abort reasons diverge main vs replay at h={h}"
                    ),
                    _ => panic!("verdict mismatch main={vr:?} replay={rr:?} at h={h}"),
                }
            });
            repro.log(format!(
                "h={h} advance miner={miner_i} txs={} rels={} -> {}",
                txs.len(),
                rels.len(),
                match &vr {
                    Ok(()) => "Ok".to_string(),
                    Err(e) => format!("Err({})", cut(e, 120)),
                }
            ));
            stats.steps += 1;

            // (f) the four invariants, every step, Ok or Err
            gate(&repro, "IV4-reconcile", step, || {
                run.hz.reconcile(&label);
            });
            gate(&repro, "conservation-global", step, || {
                run.hz.check_conservation(&label);
            });
            gate(&repro, "IV2-escrow-identity", step, || {
                let st = &run.hz.actual;
                let outstanding: u128 = st
                    .escrow
                    .values()
                    .flat_map(|v| v.iter())
                    .map(|(_, a)| *a as u128)
                    .sum();
                assert!(
                    st.escrow_claimed as u128 <= st.coinbase_miner_total as u128,
                    "escrow_claimed {} exceeds miner total {}",
                    st.escrow_claimed,
                    st.coinbase_miner_total
                );
                assert!(
                    st.escrow_burned as u128 <= st.coinbase_miner_total as u128,
                    "escrow_burned {} exceeds miner total {}",
                    st.escrow_burned,
                    st.coinbase_miner_total
                );
                assert!(
                    outstanding <= st.coinbase_miner_total as u128,
                    "escrow outstanding {outstanding} exceeds miner total {}",
                    st.coinbase_miner_total
                );
                st.escrow_conservation_v03()
                    .unwrap_or_else(|e| panic!("escrow identity broken: {e}"));
            });
            if vr.is_ok() {
                gate(&repro, "IV1-coinbase-lockstep", step, || {
                    let t = tnet_coinbase_for(h);
                    let f = f1_coinbase_for(h);
                    assert_eq!(
                        t, f,
                        "tnet-core vs f1-diff emission copies diverged at h={h}"
                    );
                });
                let (m, s) = tnet_coinbase_for(h);
                run.sum_miner += m as u128;
                run.sum_stake += s as u128;
                gate(&repro, "IV1-counters", step, || {
                    let st = &run.hz.actual;
                    assert_eq!(
                        st.coinbase_miner_total as u128,
                        run.sum_miner,
                        "70% counter != running sum of coinbase_for(h).0"
                    );
                    assert_eq!(
                        st.coinbase_stake_total as u128,
                        run.sum_stake,
                        "30% counter != running sum of coinbase_for(h).1"
                    );
                    let today = st
                        .escrow
                        .get(&miner_addr)
                        .map(|v| v.iter().any(|&(eh, amt)| eh == h && amt == m))
                        .unwrap_or(false);
                    assert!(
                        today,
                        "today's coinbase escrow entry (h={h}, m={m}) missing for the miner"
                    );
                });
                // the POST-advance locked map IS this block's split basis
                // (nothing after the tx loop touches locked), so the 30%
                // budget must decompose EXACTLY into floor shares + pool carry
                gate(&repro, "IV1-split-budget", step, || {
                    let st = &run.hz.actual;
                    let budget = s as u128;
                    let total_locked: u128 =
                        st.locked.values().map(|&v| v as u128).sum();
                    let mut paid: u128 = 0;
                    #[allow(clippy::manual_checked_ops)] // keep: precondition guard for the distribution loop, not a bare divide-by-zero rail
                    if total_locked > 0 {
                        for &amt in st.locked.values() {
                            paid += budget * amt as u128 / total_locked;
                        }
                    }
                    let carry = budget - paid;
                    assert!(
                        paid <= budget,
                        "paid {paid} exceeds the 30% budget {budget}"
                    );
                    assert_eq!(
                        paid + carry,
                        budget,
                        "floor split does not conserve the 30% budget"
                    );
                    let pool_delta = st.pool as u128 - pool_before as u128;
                    assert_eq!(
                        pool_delta, carry,
                        "pool delta {pool_delta} != carry {carry} (a third destination or a split leak)"
                    );
                });
            } else {
                gate(&repro, "IV1-abort-no-coinbase", step, || {
                    let st = &run.hz.actual;
                    assert_eq!(
                        st.coinbase_miner_total, mt_before,
                        "an aborted advance minted the miner share at h={h}"
                    );
                    assert_eq!(
                        st.coinbase_stake_total, st_before,
                        "an aborted advance minted the stake share at h={h}"
                    );
                    assert!(
                        !st
                            .escrow
                            .values()
                            .flat_map(|v| v.iter())
                            .any(|&(eh, _)| eh == h),
                        "an aborted advance left an escrow entry at h={h}"
                    );
                    assert_eq!(
                        st.pool, pool_before,
                        "an aborted advance moved the pool at h={h}"
                    );
                });
            }
            gate(&repro, "IV3-replay", step, || {
                assert_eq!(
                    run.hz.actual, run.replay,
                    "main state != from-zero replay (hidden state or nondeterminism)"
                );
                assert_eq!(
                    state_root_v03(&run.hz.actual),
                    state_root_v03(&run.replay),
                    "state_root != from-zero replay root at h={h}"
                );
            });

            if vr.is_ok() {
                run.mined_ok.insert(h, miner_i);
                stats.ok_blocks += 1;
            } else {
                stats.err_blocks += 1;
            }
        }

        // ---- sequence closing ----
        gate(&repro, "final", steps, || {
            let st = &run.hz.actual;
            assert_eq!(st.fee_pool, 0, "fee_pool left the zero placeholder");
            assert_eq!(
                st.fee_burned_total, 0,
                "genesis fee surface burned nothing"
            );
            assert!(
                st.slashed.is_empty(),
                "v0.3 transitions never write the equivocation map"
            );
            run.hz.reconcile("fuzz final");
            run.hz.check_conservation("fuzz final");
        });
        stats.seqs += 1;

        if (seq + 1) % 100 == 0 {
            println!(
                "[fuzz] seq {}/{} elapsed {:.1}s (steps {} ok {} err {})",
                seq + 1,
                SEQUENCES,
                start.elapsed().as_secs_f32(),
                stats.steps,
                stats.ok_blocks,
                stats.err_blocks
            );
        }
    }

    // ---- run summary ----
    let elapsed = start.elapsed();
    println!(
        "[fuzz] DONE: sequences={} steps={} ok_blocks={} err_blocks={} txs={} rels_fed={} offender_slashes={} inblock_pairs={}",
        stats.seqs, stats.steps, stats.ok_blocks, stats.err_blocks, stats.txs, stats.rels, stats.offender_slashes, stats.inblock_pairs
    );
    println!(
        "[fuzz] verdict-path seals: Valid(fed)={} Reject(dropped)={} DoubleSeal(offender slashed)={} ; real ML-DSA signatures made (memo)={}",
        stats.seal_valid, stats.seal_reject, stats.seal_double_seal, memo.len()
    );
    println!(
        "[fuzz] wall time {:.1?} for {SEQUENCES} sequences ({} steps) — invariants asserted every step: \
         IV1 70/30 atom conservation (running counters + per-block split budget + escrow entry pin), \
         IV2 escrow identity, IV3 root == from-zero replay, IV4 shadow reconcile; \
         global conservation every step",
        elapsed, stats.steps
    );
    if elapsed.as_secs() > 128 {
        panic!(
            "the default {SEQUENCES}-sequence run took {:.1}s > 128s — lower SEQUENCES \
             and record the measured duration in the file header",
            elapsed.as_secs_f32()
        );
    }
}

#[derive(Default)]
struct Stats {
    seqs: u64,
    steps: u64,
    ok_blocks: u64,
    err_blocks: u64,
    txs: u64,
    rels: u64,
    offender_slashes: u64,
    inblock_pairs: u64,
    seal_valid: u64,
    seal_reject: u64,
    seal_double_seal: u64,
}

