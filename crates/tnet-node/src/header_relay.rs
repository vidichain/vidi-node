// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! D4: header-first relay (module-first).
//!
//! Peers announce and serve HEADERS first, so a syncing node can validate the
//! cheapest chain (hash linkage + schedule + cheap PoW) before spending
//! bandwidth on bodies. This module holds the pure decision core of that flow;
//! network wiring into `main.rs` is a later step and deliberately NOT here.
//!
//! Checks performed per header, in order (all header-only, no body needed):
//! 1. well-formedness: count fields within tnet-core caps, `unit.toks` length 4;
//! 2. anchor binding (first header only): height = anchor.height + 1 and
//!    parent hash = anchor hash;
//! 3. linkage: `prev` equals the recomputed hash of the previous header;
//! 4. height monotonicity: +1 per header;
//! 5. bits schedule: the v0.3 v2 retarget rule (30-block epochs, +/-1 bit,
//!    clamp [1, BITS_MAX]), carried incrementally from the trusted anchor's
//!    bits — see `scheduled_bits` for the observability rule;
//! 6. timestamp rule: mirrors `v03::validate_ts_v03` (strictly increasing,
//!    bounded future skew), re-classified into typed errors;
//! 7. state-root flag rule: `v03::validate_state_root_rule` (Some iff
//!    height % STATE_ROOT_EVERY == 0, genesis exempt);
//! 8. genesis fail-closed surfaces: zero fees and zero vouches while the
//!    tnet-core fork constants say inactive (auto-relaxes with the consts);
//! 9. unit seed binding: `unit.seed` recomputes via `v03::pow_seed_v03` from
//!    the header's own fields (a GPU proof cannot be transplanted onto a
//!    different prev/ts/miner — same cheap-layer check the node performs);
//! 10. PoW surface (toggleable via `Checks::target_check`, mirroring the
//!     node's skip switch for synthetic test traffic): a zero-scan cheap gate
//!     rejecting the degenerate all-zero `unit.pow_digest`, then the target
//!     check `validate::check_target_v2` over `unit.pow_digest` at the
//!     header's bits.
//!
//! What is deliberately NOT here: body-root verification (tx/seals/vouches
//! Merkle roots against bodies), signature verification, GPU recomputation and
//! the full prompt recompute (`unit.prompt_sha`) — those need bodies or the
//! mining kernel and belong to the block-by-block path this module feeds.
//!
//! Retarget observability rule: the schedule carry needs the timestamps of an
//! entire epoch span [e - EPOCH2_BLOCKS, e]. When that span starts below the
//! trusted anchor, the timestamps are unknown and the adjustment is SKIPPED
//! (the anchor's bits are carried verbatim). This is a bounded blind spot of
//! at most one epoch right after an anchor; the cross-check against
//! `v03::bits_for_height_v03` (the tnet-core oracle over full history) is
//! pinned by tests for genesis-anchored windows where nothing is skipped.
//!
//! Compile surface note: tnet-node has no lib target (`autobins = false`), so
//! this module is exercised via
//! `#[path = "../src/header_relay.rs"] mod header_relay;` in
//! `tests/header_relay_tests.rs` and compiles identically under a future
//! `mod header_relay;` in the node binary (only `tnet_core::` absolute paths
//! are used — no `crate::` paths).

#![allow(dead_code)]
//!
//! tnet-core is READ-ONLY here: every cryptographic primitive is the real pub
//! API (`block_hash_v03`, `pow_seed_v03`, `check_target_v2`,
//! `bits_for_height_v03`, `validate_ts_v03`, `validate_state_root_rule`).
//! The one local shim is `header_hash`: tnet-core exposes the header hash only
//! as `block_hash_v03(&BlockV03)` (the preimage is the encoded header alone —
//! the body is not hashed), so an empty body is carried purely to satisfy that
//! signature. `encode_header` itself is private in tnet-core; no parallel
//! header type or hash is invented anywhere in this module.

use std::collections::VecDeque;

use tnet_core::v03::{
    block_hash_v03, bits_for_height_v03, hash_str, pow_seed_v03, validate_state_root_rule,
    validate_ts_v03, BodyV03, HeaderV03, BlockV03, FEE_BASE_CAP, FEE_BASE_INITIAL, MAX_SEALS,
    MAX_TXS,
    MAX_VOUCHES,
    TS_FUTURE_SKEW_S, vouches_active_at,
};
use tnet_core::validate::{check_target_v2, pow_digest_of, prompt_sha_of};
use tnet_core::{BITS_MAX, EPOCH2_BLOCKS, EPOCH2_IDEAL_S};
#[cfg(test)]
use tnet_core::START_BITS;

/// Default per-window header cap: one fetch, at most this many headers.
pub const DEFAULT_MAX_WINDOW_HEADERS: u64 = 512;

/// Default tip-claim sanity cap: a peer advertising a tip further than this
/// many headers above the anchor is refused before any fetch happens.
pub const DEFAULT_MAX_TIP_GAP: u64 = 100_000;

// ---------------- types ----------------

/// Trusted anchor the header window must bind to (typically the local tip or
/// the genesis header). `bits` is the schedule carry-in; `ts` seeds the
/// timestamp rule and the first observable retarget epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorV03 {
    pub height: u64,
    pub hash: [u8; 32],
    pub ts: u64,
    pub bits: u8,
}

/// Bounded-window policy. `max_headers` caps one fetch; `max_tip_gap` refuses
/// absurd tip claims before any network round trip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowPolicy {
    pub max_headers: u64,
    pub max_tip_gap: u64,
}

impl Default for WindowPolicy {
    fn default() -> Self {
        WindowPolicy {
            max_headers: DEFAULT_MAX_WINDOW_HEADERS,
            max_tip_gap: DEFAULT_MAX_TIP_GAP,
        }
    }
}

/// A planned header window `[start_height, end_height]` (inclusive heights).
/// `reaches_tip` is false when the tip is further than one window away and the
/// caller must re-plan from the validated tip afterwards (pagination).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowPlan {
    pub start_height: u64,
    pub end_height: u64,
    pub tip_height: u64,
    pub reaches_tip: bool,
}

impl WindowPlan {
    pub fn len(&self) -> u64 {
        self.end_height - self.start_height + 1
    }

    pub fn is_empty(&self) -> bool {
        self.start_height > self.end_height
    }
}

/// Per-window check switches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checks {
    /// Cheap PoW surface check: the zero-digest gate plus `check_target_v2`.
    /// On for real peers; the node may switch it off for synthetic test
    /// traffic (same semantics as the node's skip-GPU test switch).
    pub target_check: bool,
}

impl Default for Checks {
    fn default() -> Self {
        Checks {
            target_check: true,
        }
    }
}

/// Typed failure reasons. Every variant is a hard Reject of the advertised
/// header window; `fallback_required` decides whether the caller must abandon
/// header-first mode for this peer/claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayError {
    /// Peer fetch transport failed before any chain evidence was produced.
    FetchFailed(String),
    /// Peer returned more headers than the planned window asked for.
    OversizeResponse { requested: u64, got: u64 },
    /// Peer returned fewer headers than the planned window asked for.
    ShortResponse { requested: u64, got: u64 },
    /// Claimed tip is not above the anchor (nothing to sync).
    TipBehindAnchor { anchor_height: u64, tip_height: u64 },
    /// Claimed tip exceeds the sanity gap cap; refused before fetching.
    AbsurdGap {
        anchor_height: u64,
        tip_height: u64,
        max_gap: u64,
    },
    /// First header does not bind to the trusted anchor.
    BadAnchorBinding {
        got_height: u64,
        expected_height: u64,
        prev_hash_matches: bool,
    },
    /// Non-first header breaks height monotonicity (gap or regression).
    HeightDiscontinuity { expected: u64, got: u64 },
    /// Parent hash does not match the recomputed hash of the previous header.
    ParentMismatch {
        at_height: u64,
        expected_prev: [u8; 32],
        got_prev: [u8; 32],
    },
    /// Header bits deviate from the carried v2 retarget schedule.
    BitsMismatch {
        at_height: u64,
        expected: u32,
        got: u32,
    },
    /// Timestamp regression (non-increasing ts).
    TsRegression {
        at_height: u64,
        got_ts: u64,
        prev_ts: u64,
    },
    /// Timestamp too far in the future relative to the supplied now.
    FutureTs { at_height: u64, got_ts: u64, now_s: u64 },
    /// state_root flag rule violation (Some/None vs height % STATE_ROOT_EVERY).
    StateRootRule {
        at_height: u64,
        reason: String,
    },
    /// Malformed header (count overflow, wrong unit shape, fail-closed fee or
    /// vouch surface, hash failure, oracle disagreement).
    Malformed {
        at_height: u64,
        reason: String,
    },
    /// `unit.seed` does not recompute from the header's own fields.
    SeedBinding { at_height: u64 },
    /// `unit.pow_digest` is the degenerate all-zero digest (cheap gate; the
    /// security anchor remains the target check at the same layer).
    ZeroPowDigest { at_height: u64 },
    /// `unit.pow_digest` does not meet the header's bits target.
    TargetMiss { at_height: u64, bits: u32 },
}

/// Outcome of header-window validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayVerdict {
    /// The window validated; the chain may be followed to this tip.
    Valid {
        tip_hash: [u8; 32],
        tip_height: u64,
    },
    /// The window failed; `fallback_required` says whether header-first mode
    /// must be abandoned (the prescribed fallback is full block-by-block sync).
    Reject { error: RelayError },
}

// ---------------- fallback decision table ----------------

/// The caller's prescribed fallback policy.
///
/// TRUE  — the advertised chain itself failed cheap validation (binding,
///         linkage, height, bits, ts, state-root rule, fail-closed surfaces,
///         seed binding, target) OR the peer's response shape cannot be
///         trusted to carry the claimed window (empty-ish short response,
///         oversize response, absurd tip claim). In all these cases the
///         header-first shortcut produced no trustworthy tip, so the caller
///         falls back to full block-by-block sync (per-block acceptance,
///         which re-validates everything against bodies and state).
/// FALSE — `FetchFailed` only: the transport died before any header was seen,
///         so there is no chain evidence at all; the correct reaction is to
///         retry the header phase (same peer later, or another peer), not to
///         abandon header-first mode.
pub fn fallback_required(err: &RelayError) -> bool {
    !matches!(err, RelayError::FetchFailed(_))
}

// ---------------- hash shim ----------------

/// Header hash = `block_hash_v03` over a carrier block with an empty body.
/// The hash preimage is the encoded header alone (tnet-core keeps
/// `encode_header` private and only exposes the block-level wrapper), so the
/// empty body is never hashed and cannot influence the result. No parallel
/// hash implementation lives here.
pub fn header_hash(h: &HeaderV03) -> Result<[u8; 32], String> {
    block_hash_v03(&BlockV03 {
        header: h.clone(),
        body: BodyV03 { service_vouches: vec![],
            txs: Vec::new(),
            seals: Vec::new(),
            vouches: Vec::new(),
            seal_votes: Vec::new(),
        },
    })
}

// ---------------- schedule carry ----------------

/// One v2 retarget adjustment step, identical to the fold inside
/// `v03::bits_for_height_v03`: fast epoch (< 3/4 ideal) = +1 bit, slow epoch
/// (> 3/2 ideal) = -1 bit, else hold; clamped to [1, BITS_MAX].
fn advance_bits(cur: i32, epoch_elapsed_s: u64) -> i32 {
    let adj: i32 = if epoch_elapsed_s < EPOCH2_IDEAL_S * 3 / 4 {
        1
    } else if epoch_elapsed_s > EPOCH2_IDEAL_S * 3 / 2 {
        -1
    } else {
        0
    };
    (cur + adj).clamp(1, BITS_MAX as i32)
}

/// Expected bits per header under the v2 schedule, carried incrementally from
/// the trusted anchor. `headers` must be the contiguous window starting at
/// anchor.height + 1 (validate_window enforces contiguity before consulting
/// this). Epoch adjustments are applied only when the full epoch span is
/// observable at or above the anchor (see the module-level observability
/// rule); unobservable adjustments are skipped and the anchor bits carried.
pub fn scheduled_bits(anchor: &AnchorV03, headers: &[HeaderV03]) -> Vec<u32> {
    let mut out = Vec::with_capacity(headers.len());
    let mut cur = anchor.bits as i32;
    // (height, ts) of the anchor plus every header seen so far; pruned to the
    // last EPOCH2_BLOCKS + 1 entries, which is exactly what one boundary
    // lookup needs (ts at e and ts at e - EPOCH2_BLOCKS for e = next height - 1).
    let mut stamps: VecDeque<(u64, u64)> = VecDeque::new();
    stamps.push_back((anchor.height, anchor.ts));
    for h in headers {
        if h.height > 1 {
            let e = h.height - 1;
            if e >= EPOCH2_BLOCKS && e % EPOCH2_BLOCKS == 0 {
                let span_start = e - EPOCH2_BLOCKS;
                if span_start >= anchor.height {
                    let ts_at = |want: u64| -> Option<u64> {
                        stamps
                            .iter()
                            .find(|(ht, _)| *ht == want)
                            .map(|(_, ts)| *ts)
                    };
                    if let (Some(t0), Some(t1)) = (ts_at(span_start), ts_at(e)) {
                        cur = advance_bits(cur, t1.saturating_sub(t0));
                    }
                }
            }
        }
        out.push(cur as u32);
        let keep_from = h.height.saturating_sub(EPOCH2_BLOCKS + 1);
        while stamps.front().is_some_and(|(ht, _)| *ht < keep_from) {
            stamps.pop_front();
        }
        stamps.push_back((h.height, h.ts));
    }
    out
}

// ---------------- window planning ----------------

/// Plan the first bounded header window toward `tip_height`. Pure: no fetch
/// happens here, so absurd claims cost zero round trips. A tip at or below the
/// anchor is refused; a tip within one window is planned whole
/// (`reaches_tip = true`); anything further is paginated from the anchor.
pub fn plan_window(
    anchor: &AnchorV03,
    tip_height: u64,
    policy: &WindowPolicy,
) -> Result<WindowPlan, RelayError> {
    if tip_height <= anchor.height {
        return Err(RelayError::TipBehindAnchor {
            anchor_height: anchor.height,
            tip_height,
        });
    }
    let gap = tip_height - anchor.height;
    if gap > policy.max_tip_gap {
        return Err(RelayError::AbsurdGap {
            anchor_height: anchor.height,
            tip_height,
            max_gap: policy.max_tip_gap,
        });
    }
    let start = anchor.height + 1;
    let end = anchor.height + gap.min(policy.max_headers);
    Ok(WindowPlan {
        start_height: start,
        end_height: end,
        tip_height,
        reaches_tip: end == tip_height,
    })
}

/// Fetch the planned window through the peer closure and enforce the response
/// shape: exactly the planned count. The closure takes (start_height,
/// end_height) inclusive and returns the headers in height order.
pub fn fetch_window<F>(plan: WindowPlan, fetch: F) -> Result<Vec<HeaderV03>, RelayError>
where
    F: FnOnce(u64, u64) -> Result<Vec<HeaderV03>, String>,
{
    if plan.is_empty() {
        return Ok(Vec::new());
    }
    let requested = plan.len();
    let got = fetch(plan.start_height, plan.end_height).map_err(RelayError::FetchFailed)?;
    let got_len = got.len() as u64;
    if got_len > requested {
        return Err(RelayError::OversizeResponse { requested, got: got_len });
    }
    if got_len < requested {
        return Err(RelayError::ShortResponse { requested, got: got_len });
    }
    Ok(got)
}

/// One header-first sync round: plan -> fetch -> validate. Convenience
/// composition of the three pure steps; a fetch transport error becomes
/// `Reject { FetchFailed }` (retryable, no fallback).
#[allow(clippy::too_many_arguments)]
pub fn sync_window<F>(
    anchor: &AnchorV03,
    tip_height: u64,
    policy: &WindowPolicy,
    fetch: F,
    now_s: u64,
    checks: &Checks,
) -> RelayVerdict
where
    F: FnOnce(u64, u64) -> Result<Vec<HeaderV03>, String>,
{
    let plan = match plan_window(anchor, tip_height, policy) {
        Ok(p) => p,
        Err(e) => return RelayVerdict::Reject { error: e },
    };
    let headers = match fetch_window(plan, fetch) {
        Ok(h) => h,
        Err(e) => return RelayVerdict::Reject { error: e },
    };
    validate_window(anchor, &headers, now_s, checks)
}

// ---------------- validation ----------------

/// Validate a header window against the trusted anchor. Empty input means the
/// claim was already satisfied: the verdict is `Valid` at the anchor itself.
/// All failures are typed Rejects; see `fallback_required` for the policy.
pub fn validate_window(
    anchor: &AnchorV03,
    headers: &[HeaderV03],
    now_s: u64,
    checks: &Checks,
) -> RelayVerdict {
    if headers.is_empty() {
        return RelayVerdict::Valid {
            tip_hash: anchor.hash,
            tip_height: anchor.height,
        };
    }
    let bits_schedule = scheduled_bits(anchor, headers);
    let mut prev_hash = anchor.hash;
    let mut prev_height = anchor.height;
    let mut prev_ts = anchor.ts;
    // a window that reaches h=1 learns the chain's fee
    // ruleset from its own declaration (0 = pre-activation: the legacy zero
    // fee face is enforced window-wide; FEE_BASE_INITIAL = activated).
    // Deeper backfill windows cannot see h=1, so they get only the cheap
    // bound — the full schedule and claim checks live at accept and in the
    // auditor. Never a compile-time constant.
    let mut h1_base_fee: Option<u64> = None;
    for (idx, h) in headers.iter().enumerate() {
        let at = h.height;
        // 1. well-formedness (header-level caps and unit shape)
        if h.tx_count as usize > MAX_TXS {
            return reject(RelayError::Malformed {
                at_height: at,
                reason: format!("tx_count {} exceeds MAX_TXS={}", h.tx_count, MAX_TXS),
            });
        }
        if h.seals_count as usize > MAX_SEALS {
            return reject(RelayError::Malformed {
                at_height: at,
                reason: format!("seals_count {} exceeds MAX_SEALS={}", h.seals_count, MAX_SEALS),
            });
        }
        if h.vouches_count as usize > MAX_VOUCHES {
            return reject(RelayError::Malformed {
                at_height: at,
                reason: format!(
                    "vouches_count {} exceeds MAX_VOUCHES={}",
                    h.vouches_count, MAX_VOUCHES
                ),
            });
        }
        if h.unit.toks.len() != 4 {
            return reject(RelayError::Malformed {
                at_height: at,
                reason: format!("unit.toks holds {} entries, exactly 4 required", h.unit.toks.len()),
            });
        }
        // 2. anchor binding (first header) / height monotonicity (rest)
        if idx == 0 {
            let expected_height = anchor.height + 1;
            let prev_ok = h.prev == anchor.hash;
            if h.height != expected_height || !prev_ok {
                return reject(RelayError::BadAnchorBinding {
                    got_height: h.height,
                    expected_height,
                    prev_hash_matches: prev_ok,
                });
            }
        } else {
            // a u64::MAX predecessor has NO valid successor —
            // prev_height + 1 overflowed in debug builds (release wrapped).
            // checked_add answers None there and the typed discontinuity
            // fires; arithmetic hygiene, the shape stays unreachable on a
            // real chain.
            let expected = prev_height.checked_add(1);
            if !matches!(expected, Some(e) if h.height == e) {
                return reject(RelayError::HeightDiscontinuity {
                    expected: expected.unwrap_or(u64::MAX),
                    got: h.height,
                });
            }
        }
        // 3. linkage against the recomputed parent hash
        if idx > 0 && h.prev != prev_hash {
            return reject(RelayError::ParentMismatch {
                at_height: at,
                expected_prev: prev_hash,
                got_prev: h.prev,
            });
        }
        // 4. bits schedule
        let expected_bits = bits_schedule[idx];
        if h.bits as u32 != expected_bits {
            return reject(RelayError::BitsMismatch {
                at_height: at,
                expected: expected_bits,
                got: h.bits as u32,
            });
        }
        // 5. timestamp rule — oracle first, typed classification from the same
        // conditions the oracle checks (never string-matched)
        if let Err(reason) = validate_ts_v03(h, prev_ts, now_s) {
            if h.ts <= prev_ts {
                return reject(RelayError::TsRegression {
                    at_height: at,
                    got_ts: h.ts,
                    prev_ts,
                });
            }
            if h.ts > now_s.saturating_add(TS_FUTURE_SKEW_S) {
                return reject(RelayError::FutureTs {
                    at_height: at,
                    got_ts: h.ts,
                    now_s,
                });
            }
            return reject(RelayError::Malformed {
                at_height: at,
                reason,
            });
        }
        // 6. state-root flag rule
        if let Err(reason) = validate_state_root_rule(h) {
            return reject(RelayError::StateRootRule {
                at_height: at,
                reason,
            });
        }
        // 7. genesis fee-face rule (ruleset-driven, never a compile-time
        // constant — review finding)
        if at == 1 {
            match h.base_fee {
                0 | FEE_BASE_INITIAL => h1_base_fee = Some(h.base_fee),
                other => {
                    return reject(RelayError::Malformed {
                        at_height: at,
                        reason: format!(
                            "fee surfaces are fail-closed to the declared ruleset: h=1 base_fee {other} declares no known ruleset (want 0 or {FEE_BASE_INITIAL})"
                        ),
                    });
                }
            }
        }
        // cheap fee-face bound for EVERY window (deep backfill included,
        // per review): no header may claim a base fee above the
        // schedule cap; the schedule's own clamp, checked without any chain
        // context
        if h.base_fee > FEE_BASE_CAP {
            return reject(RelayError::Malformed {
                at_height: at,
                reason: format!("base_fee {} above the schedule cap {FEE_BASE_CAP}", h.base_fee),
            });
        }
        if h1_base_fee == Some(0) && (h.base_fee != 0 || h.fee_burned != 0) {
            return reject(RelayError::Malformed {
                at_height: at,
                reason: "fee surfaces are fail-closed to zero on a pre-activation window (h=1 declared the legacy ruleset)".into(),
            });
        }
        if !vouches_active_at(h.height) && h.vouches_count != 0 {
            return reject(RelayError::Malformed {
                at_height: at,
                reason: "vouches are fail-closed to zero until vouches activate".into(),
            });
        }
        // 8. unit seed binding (cheap-layer envelope binding, same as the node)
        let recomputed = match pow_seed_v03(h, h.unit.nonce) {
            Ok(s) => s,
            Err(reason) => {
                return reject(RelayError::Malformed {
                    at_height: at,
                    reason,
                })
            }
        };
        if h.unit.seed != recomputed {
            return reject(RelayError::SeedBinding { at_height: at });
        }
        // 9. cheap PoW surface, under the same `Checks::target_check` switch
        // as the target math (the node's synthetic-traffic skip covers the
        // whole PoW surface). First a CHEAP GATE: one zero-scan, no crypto,
        // catching the degenerate all-zero digest early; NOT the security
        // boundary — the trust anchor remains the full PoW target check
        // (mode-A pattern verification) right below.
        if checks.target_check && h.unit.pow_digest == [0; 32] {
            return reject(RelayError::ZeroPowDigest { at_height: at });
        }
        if checks.target_check
            && !check_target_v2(&hash_str(&h.unit.pow_digest), h.bits as usize)
        {
            return reject(RelayError::TargetMiss {
                at_height: at,
                bits: h.bits as u32,
            });
        }
        // 9b. V2 formula bindings for catch-up windows — prompt_sha recomputes
        // from the seed and pow_digest matches the (toks, logits_digest)
        // formula, the same two faces live acceptance enforces (the N-1
        // bindings). A catch-up window can no longer carry units that fail
        // them. Under the same `Checks::target_check` switch as the rest of
        // the PoW surface (production enforces, the synthetic-traffic skip
        // skips, uniformly), and AFTER the cheap zero/target gates so the
        // degenerate faces keep their own verdicts.
        if checks.target_check {
            let want_psha = match prompt_sha_of(&hash_str(&h.unit.seed)) {
                Ok(v) => v,
                Err(reason) => {
                    return reject(RelayError::Malformed {
                        at_height: at,
                        reason,
                    })
                }
            };
            if want_psha != hash_str(&h.unit.prompt_sha) {
                return reject(RelayError::Malformed {
                    at_height: at,
                    reason: "unit.prompt_sha does not recompute from the seed".into(),
                });
            }
            if pow_digest_of(&h.unit.toks, &hash_str(&h.unit.logits_digest))
                != hash_str(&h.unit.pow_digest)
            {
                return reject(RelayError::Malformed {
                    at_height: at,
                    reason: "unit.pow_digest does not match the (toks, logits_digest) formula"
                        .into(),
                });
            }
        }
        // advance
        prev_hash = match header_hash(h) {
            Ok(x) => x,
            Err(reason) => {
                return reject(RelayError::Malformed {
                    at_height: at,
                    reason,
                })
            }
        };
        prev_height = h.height;
        prev_ts = h.ts;
    }
    RelayVerdict::Valid {
        tip_hash: prev_hash,
        tip_height: prev_height,
    }
}

fn reject(error: RelayError) -> RelayVerdict {
    RelayVerdict::Reject { error }
}

// ---------------- oracle cross-check ----------------

/// Cross-check helper: the carried schedule for a genesis-anchored window must
/// equal `v03::bits_for_height_v03` (the tnet-core oracle walking full
/// history) at every height, whenever no epoch span was skipped. Pinned by
/// tests; exposed for wiring-side audits.
pub fn schedule_matches_oracle(
    anchor: &AnchorV03,
    headers: &[HeaderV03],
    ts_of: impl Fn(u64) -> u64,
) -> bool {
    let carried = scheduled_bits(anchor, headers);
    carried
        .iter()
        .zip(headers.iter())
        .all(|(bits, h)| *bits == bits_for_height_v03(h.height, &ts_of))
}

// ---------------- tests: pure decision tables ----------------

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor(height: u64, bits: u8) -> AnchorV03 {
        AnchorV03 {
            height,
            hash: [0x55; 32],
            ts: 1_000_000,
            bits,
        }
    }

    #[test]
    fn fallback_decision_table() {
        // Transport-level: retry the header phase, no fallback.
        assert!(!fallback_required(&RelayError::FetchFailed("conn reset".into())));
        // Everything chain-affecting or response-shape-affecting: fallback.
        let table = vec![
            RelayError::OversizeResponse { requested: 8, got: 9 },
            RelayError::ShortResponse { requested: 8, got: 5 },
            RelayError::TipBehindAnchor {
                anchor_height: 10,
                tip_height: 9,
            },
            RelayError::AbsurdGap {
                anchor_height: 0,
                tip_height: 200_000,
                max_gap: 100_000,
            },
            RelayError::BadAnchorBinding {
                got_height: 2,
                expected_height: 1,
                prev_hash_matches: false,
            },
            RelayError::HeightDiscontinuity {
                expected: 6,
                got: 7,
            },
            RelayError::ParentMismatch {
                at_height: 6,
                expected_prev: [0; 32],
                got_prev: [1; 32],
            },
            RelayError::BitsMismatch {
                at_height: 31,
                expected: 4,
                got: 5,
            },
            RelayError::TsRegression {
                at_height: 6,
                got_ts: 5,
                prev_ts: 5,
            },
            RelayError::FutureTs {
                at_height: 6,
                got_ts: 9_999_999,
                now_s: 1_000,
            },
            RelayError::StateRootRule {
                at_height: 50,
                reason: "requires state_root".into(),
            },
            RelayError::Malformed {
                at_height: 6,
                reason: "unit.toks holds 3 entries".into(),
            },
            RelayError::SeedBinding { at_height: 6 },
            RelayError::ZeroPowDigest { at_height: 6 },
            RelayError::TargetMiss { at_height: 6, bits: 4 },
        ];
        for err in table {
            assert!(
                fallback_required(&err),
                "expected fallback for {err:?}"
            );
        }
    }

    #[test]
    fn plan_window_decision_table() {
        let policy = WindowPolicy {
            max_headers: 8,
            max_tip_gap: 100,
        };
        // tip behind or at anchor: refused
        assert_eq!(
            plan_window(&anchor(10, 4), 10, &policy),
            Err(RelayError::TipBehindAnchor {
                anchor_height: 10,
                tip_height: 10
            })
        );
        assert_eq!(
            plan_window(&anchor(10, 4), 3, &policy),
            Err(RelayError::TipBehindAnchor {
                anchor_height: 10,
                tip_height: 3
            })
        );
        // absurd gap: refused before any fetch
        assert_eq!(
            plan_window(&anchor(0, 4), 101, &policy),
            Err(RelayError::AbsurdGap {
                anchor_height: 0,
                tip_height: 101,
                max_gap: 100
            })
        );
        // within one window: whole range, reaches_tip
        let p = plan_window(&anchor(10, 4), 16, &policy).unwrap();
        assert_eq!(
            p,
            WindowPlan {
                start_height: 11,
                end_height: 16,
                tip_height: 16,
                reaches_tip: true
            }
        );
        // beyond one window: paginated, does not reach tip
        let p = plan_window(&anchor(10, 4), 40, &policy).unwrap();
        assert_eq!(
            p,
            WindowPlan {
                start_height: 11,
                end_height: 18,
                tip_height: 40,
                reaches_tip: false
            }
        );
        assert_eq!(p.len(), 8);
    }

    #[test]
    fn advance_bits_matches_oracle_clamps() {
        // Clamp floor at 1: repeated slow epochs walk 4 -> 3 -> 2 -> 1 -> 1.
        let mut cur = 4i32;
        for _ in 0..4 {
            cur = advance_bits(cur, EPOCH2_IDEAL_S * 2);
        }
        assert_eq!(cur, 1);
        // Clamp ceiling at BITS_MAX: repeated fast epochs saturate.
        let mut cur = BITS_MAX as i32 - 1;
        cur = advance_bits(cur, 0);
        assert_eq!(cur, BITS_MAX as i32);
        cur = advance_bits(cur, 0);
        assert_eq!(cur, BITS_MAX as i32);
        // Ideal-band epoch holds.
        assert_eq!(advance_bits(4, EPOCH2_IDEAL_S), 4);
    }

    #[test]
    fn schedule_carry_equals_tnet_core_oracle() {
        // Genesis-anchored carry must equal the tnet-core oracle at every
        // height, for fast, slow and ideal epochs alike. Synthetic ts list:
        // index = height.
        let genesis_ts = 1_000_000u64;
        for step in [10u64, 60, 300] {
            let mut ts: Vec<u64> = vec![genesis_ts];
            for h in 1..=90u64 {
                ts.push(ts[(h - 1) as usize] + step);
            }
            let ts_of = |h: u64| ts[h as usize];
            let anchor = AnchorV03 {
                height: 0,
                hash: [0x11; 32],
                ts: genesis_ts,
                bits: START_BITS as u8,
            };
            // Synthetic headers carry only the fields the carry needs.
            let headers: Vec<HeaderV03> = (1..=90u64)
                .map(|h| HeaderV03 {
                    height: h,
                    prev: [0; 32],
                    ts: ts_of(h),
                    bits: 0,
                    unit: crate_units_placeholder(),
                    miner: [0; 33],
                    tx_count: 0,
                    tx_root: [0; 32],
                    state_root: None,
                    seals_count: 0,
                    seals_root: [0; 32],
                    vouches_count: 0,
                    vouches_root: [0; 32],
                    base_fee: 0,
                    fee_burned: 0,
                })
                .collect();
            let carried = scheduled_bits(&anchor, &headers);
            for (i, h) in headers.iter().enumerate() {
                assert_eq!(
                    carried[i],
                    bits_for_height_v03(h.height, ts_of),
                    "carry vs oracle diverged at height {} step {}",
                    h.height,
                    step
                );
            }
        }
    }

    /// One-header window anchored at the `anchor(0, START_BITS)` helper that
    /// clears every layer ahead of the PoW surface (well-formedness, anchor
    /// binding, carried schedule, ts rule, state-root rule, fee surface, seed
    /// binding, and the catch-up formula faces). The unit is FORMULA-CONSISTENT
    /// (prompt_sha recomputes, pow_digest = the (toks, logits) formula mined
    /// to START_BITS) so the only knob left under test is the pow surface
    /// itself.
    fn pow_layer_header() -> HeaderV03 {
        let mut h = HeaderV03 {
            height: 1,
            prev: [0x55; 32],
            ts: 1_000_001,
            bits: START_BITS as u8,
            unit: crate_units_placeholder(),
            miner: [0; 33],
            tx_count: 0,
            tx_root: [0; 32],
            state_root: None,
            seals_count: 0,
            seals_root: [0; 32],
            vouches_count: 0,
            vouches_root: [0; 32],
            base_fee: 0,
            fee_burned: 0,
        };
        h.unit.seed = pow_seed_v03(&h, h.unit.nonce).expect("seed recomputes");
        h.unit.prompt_sha = unhex32(
            &prompt_sha_of(&hash_str(&h.unit.seed)).expect("prompt recompute"),
        );
        let logits_hex = hash_str(&h.unit.logits_digest);
        let mut mined = None;
        for n in 0..100_000i64 {
            let toks = vec![n, 0, 0, 0];
            let digest_hex = pow_digest_of(&toks, &logits_hex);
            if check_target_v2(&digest_hex, START_BITS as usize) {
                mined = Some((toks, digest_hex));
                break;
            }
        }
        let (toks, digest_hex) = mined.expect("target reachable within the mining cap");
        h.unit.toks = toks;
        h.unit.pow_digest = unhex32(&digest_hex);
        h
    }

    fn unhex32(s: &str) -> [u8; 32] {
        tnet_core::tx::hex_to_bytes(s)
            .expect("32B hex")
            .try_into()
            .expect("32 bytes")
    }

    #[test]
    fn all_zero_pow_digest_fails_cheap_gate() {
        // A formula-consistent unit whose digest is then overwritten with the
        // all-zero face: the envelope never covers the unit, and the zero
        // digest would meet ANY target — so only the cheap gate stops it at
        // this layer (it fires BEFORE the catch-up formula faces).
        let anchor = anchor(0, START_BITS as u8);
        let mut headers = vec![pow_layer_header()];
        headers[0].unit.pow_digest = [0; 32];
        let verdict = validate_window(&anchor, &headers, 1_001_000, &Checks::default());
        match verdict {
            RelayVerdict::Reject {
                error: RelayError::ZeroPowDigest { at_height },
            } => assert_eq!(at_height, 1),
            other => panic!("expected ZeroPowDigest, got {other:?}"),
        }
    }

    #[test]
    fn non_zero_pow_digest_meeting_target_still_validates() {
        // The formula-consistent fixture itself: the mined digest passes the
        // cheap gate and the target math, and the catch-up formula faces hold,
        // validating to the header's own hash.
        let anchor = anchor(0, START_BITS as u8);
        let headers = vec![pow_layer_header()];
        let verdict = validate_window(&anchor, &headers, 1_001_000, &Checks::default());
        match verdict {
            RelayVerdict::Valid {
                tip_hash,
                tip_height,
            } => {
                assert_eq!(tip_height, 1);
                assert_eq!(tip_hash, header_hash(&headers[0]).expect("header hash"));
            }
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    fn crate_units_placeholder() -> tnet_core::v03::UnitV03 {
        tnet_core::v03::UnitV03 {
            seed: [0; 32],
            nonce: 0,
            prompt_sha: [0; 32],
            toks: vec![0, 0, 0, 0],
            logits_digest: [0; 32],
            pow_digest: [0; 32],
        }
    }
}
