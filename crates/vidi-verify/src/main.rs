//! vidi-verify — independent chain auditor (triple-format: VLDG binary + v0.3
//! legacy archive rows + frozen v0.2 legacy).
#![recursion_limit = "512"]
//!
//!   vidi-verify \<ledger\> [--json]
//!
//! The ledger format is detected fail-closed — a file starting with the VLDG
//! magic is the node's binary ledger (decoded through tnet-core's
//! shared codec); otherwise line-JSON is auto-detected from the first row
//! and the file must be homogeneous (mixed input dies; unknown input dies
//! naming the reason — the auditor never guesses):
//!
//!   v0.3 binary (the node's ledger now): VLDG records — 32B hash,
//!     honest gpu flag and the canonical block face, checksummed.
//!   v0.3 legacy archive (the interim face, forever auditable): the JSONL face
//!     `{"hash":"<hex64>","face":"<hex of block_wire>"}`; an optional "gpu"
//!     flag is accepted and ignored.
//!   v0.2 (frozen legacy): `{"block":{…},"hash"}` (node ledger wrapper) or the
//!     flat public export `{"height",…,"hash"}`.
//!
//! The v0.3 replay runs the node's own acceptance chain — same source, same
//! order as vidid-genesis `accept_phase1` + `state_transition` (genesis.rs):
//! continuity → prev == genesis anchor → ts → bits schedule → state-root flag
//! → three body roots → caps → PoW target (v2) → envelope seed binding →
//! fail-closed fee/vouch surfaces → duplicate tx_id → aggregation-seal verdicts
//! → tx signatures → double-seal slashes → `StateV03::advance_block_v03_duty`
//! (duty face: prev hash + the block's credited vouch signers — the flat
//! carried set below the window-batch gate, the batch outcome's
//! (signer, anchor_height) duty_pairs at batch-active heights; from the
//! stake-gate activation height this settles the gated share — duty rosters
//! record into `duty_log`, unbudgeted slices burn) →
//! state_root checkpoints (every 50 blocks). At a window-batched height the
//! duty face resolves through a replay-local claim table rebuilt from the
//! stream (full-form first sighting, zero-seed duplicate-Full tolerance,
//! table-resolved references) exactly as the node commits it. The GPU
//! full-recompute layer stays the node's job; this tool is pure CPU by
//! design.
//!
//! Fair-launch red lines audited on top:
//!   1. 70% miners / 30% stake / 0% developers — per block, independent integer
//!      arithmetic over `reward_at(h)` — the emission schedule — with the
//!      height-alternating remainder clause; no `REWARD_ATOMS*7/10` hardcode
//!      anywhere.
//!   2. zero premine — block 1.prev == `genesis_anchor()`, no height-0 row, and
//!      the replay starts from an empty `StateV03` (no genesis balances).
//!   3. escrow conservation — Σclaimed + outstanding + burned == Σcoinbase_miner,
//!      asserted per block via `escrow_conservation_v03()`.
//!   4. supply conservation — final state (balances + locked + unlocking + pool
//!      plus escrow outstanding, escrow burned, slashing burned, fee pool and
//!      fee burned) == Σcoinbase — tips are payer-funded transfers, NOT supply
//!      (the full fee is debited from the payer and the tip re-enters the
//!      miner out of that same debit); the burned counter must be exactly
//!      explained by BOTH replayed sources — the slash events (per-event
//!      accumulator — the per-address reason maps are replace-semantics, one
//!      row per address, and undercount re-offenses) plus the independently
//!      recomputed stake-gate burn (the counter's second writer from the
//!      gate activation height) — and every recorded row is surfaced in
//!      the report. Window batching does not change the burn-source set —
//!      only the duty set's derivation (full-form first sighting +
//!      in-window tabled references instead of the flat carried list).
//!   5. genesis anchor — `genesis_anchor()` pinned to the audited constant.
//!   6. verifier redesign threshold face — the phase-1
//!      MIN_LOCK ladder over the per-height eligible count, the
//!      wholesale-legacy fallback count and the phase-2 lock-age gate,
//!      replayed from tnet-core's own formulas (ONE implementation with
//!      the node) and reported as measured faces.
//!   7. verifier redesign draw regime (committee draw, quorum, weighted
//!      settle, miss ladder) and dispute regime — the committee draw
//!      recomputed through
//!      select_committee over the parent-state eligible table, drawn-only
//!      admission with the Q(h) quorum gate, the weighted settle (w_i cap
//!      16, floor shares, remainder burned), the miss ladder's
//!      suspension/burn books, dispute detection by work identity with
//!      the one-round expanded adjudication, graded penalties and the
//!      fail-open rule — all behind their own height pins, all measured
//!      faces (PROTOCOL §6.4 carries the shipped constants and the
//!      parity anchors).
//!
//! v0.2 ledgers replay the frozen legacy path unchanged (`validate::cheap` +
//! `StakeState`) so already-audited archive chains stay re-auditable forever.
//!
//! A failed block stops the v0.3 replay at that height (everything after it is
//! unverifiable against the honest chain; cascading findings would be noise).
//! Exit 0 = clean; exit 1 = findings; exit 2 = unusable input. Don't trust — recompute.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;

use tnet_core::keys;
use tnet_core::state_v03::{state_root_v03_at, state_root_v03_legacy, StateV03};
use tnet_core::v03::{
    bits_for_height_v03, block_hash_v03, check_header_fee_burned, coinbase_for,
    decode_block_v03, expected_base_fee, genesis_anchor, hash_str, merkle_root, pow_seed_v03,
    reward_at, seal_id_v03, tx_id_v03, tx_root_of_body, tx_sign_msg, tx_weight,
    validate_seal_in, validate_state_root_rule, validate_ts_v03, vouch_batch_active_from,
    vouch_entry_leaf_id, vouch_window_from, vouches_active_at,
    BlockV03, VouchBatchOutcomeV03, VouchClaimRecordV03, VouchClaimTableV03, VouchEntryV03,
    VouchV03, VOUCH_BATCH_ACTIVATION_HEIGHT, VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
    SealCtx, SealRelease, SealedRange, SealVerdict, FEE_BASE_INITIAL, MAX_TXS, check_vouch_entry_batch_gated,
    check_vouch_set,
};
use tnet_core::{validate, RETARGET2_HEIGHT, REWARD_ATOMS};

fn main() {
    // Three-pin same-window init check (per the go-live thresholds
    // ruling): the verifier height pins are ONE regime switch — all None
    // (pre-pin) or
    // all Some with the SAME height. Fail closed before any other work;
    // the compile-time const guard in tnet-core already refuses a bad
    // SHIPPED set at build time, this startup face keeps the binary
    // honest against any future dynamic pin source.
    if let Err(e) = tnet_core::v03::verify_schedule_pins_consistent() {
        die(&e);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut json_out = false;
    // The `--network` flag audits a chain from ANY network with one
    // binary — the v0.3 signature context derives from the name exactly the
    // way the build derives its own (name || "/v0.1/sig/v1", audit_sig_ctx).
    // Default = the build's NETWORK. The v0.2 path is unchanged: always the
    // FROZEN CTX_V02, independent of any network.
    let mut network = tnet_core::keys::NETWORK.to_string();
    let mut path: Option<String> = None;
    let mut skip_next = false;
    for (i, a) in args.iter().enumerate() {
        if skip_next {
            skip_next = false;
            continue;
        }
        match a.as_str() {
            "--json" => json_out = true,
            "--network" => {
                network = args
                    .get(i + 1)
                    .cloned()
                    .unwrap_or_else(|| die("--network requires a value"));
                skip_next = true;
            }
            _ if a.starts_with("--") => die(&format!("unknown flag {a}")),
            _ => {
                if path.is_some() {
                    die("multiple ledger paths given");
                }
                path = Some(a.clone());
            }
        }
    }
    let path = path.unwrap_or_else(|| die("usage: vidi-verify <ledger> [--network <name>] [--json]"));

    // Format dispatch, fail-closed on every edge: a file starting with
    // the VLDG magic is the node's binary ledger (decoded through
    // tnet-core's shared codec — one implementation with the node);
    // otherwise it must be line-JSON (the v0.3 legacy archive face or a
    // v0.2 frozen ledger — auto-detected on the first row exactly as
    // before). Anything else refuses with the reason; the auditor never
    // guesses.
    let raw = fs::read(&path).unwrap_or_else(|e| die(&format!("read: {e}")));
    if raw.starts_with(&tnet_core::ledger_vldg::LEDGER_MAGIC) {
        let rows = rows_from_vldg(&raw);
        run_v03(rows, json_out, &network);
    } else {
        let text = String::from_utf8(raw).unwrap_or_else(|_| {
            die("not a VLDG binary ledger and not UTF-8 text — unknown ledger format")
        });
        let first = text
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or_else(|| die("no blocks found"));
        let is_v03 = match serde_json::from_str::<serde_json::Value>(first.trim()) {
            Ok(v) if v.get("face").is_some() => true,
            Ok(v) if v.get("hash").is_some() => false, // the v0.2 wrapper/export rows
            Ok(_) => die("line 1: JSON row is neither a v0.3 face row nor a v0.2 hash row"),
            Err(e) => die(&format!("line 1: unparseable ledger row ({e}) — not a VLDG binary ledger, refusing to guess")),
        };
        if is_v03 {
            let rows = parse_rows_v03(&text);
            run_v03(rows, json_out, &network);
        } else {
            run_v02(&text, json_out);
        }
    }
}

/// Decode a whole VLDG binary ledger into audit rows through the shared
/// tnet-core codec (ONE implementation with the node — the auditor
/// keeps zero format knowledge of its own). Every record is verified
/// twice here: the record checksum (inside `decode_record`) and the
/// record hash against the block's own hash (`decode_record_block`).
fn rows_from_vldg(bytes: &[u8]) -> Vec<(BlockV03, [u8; 32])> {
    let mut rows = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let (rec, used) = match tnet_core::ledger_vldg::decode_record(&bytes[off..]) {
            Ok(x) => x,
            Err(e) => die(&format!("record at byte {off}: {e}")),
        };
        // format-level integrity is strict here (the record checksum already
        // passed); a stored hash that disagrees with the recomputed one is
        // NOT a parse failure — it flows into the audit below as a finding,
        // exactly like the legacy rows
        let block = match decode_block_v03(&rec.face) {
            Ok(b) => b,
            Err(e) => die(&format!("record {} (byte {off}): face does not decode ({e})", rows.len() + 1)),
        };
        rows.push((block, rec.hash));
        off += used;
    }
    rows
}

/// The audit-side signature-context derivation — EXACTLY the
/// build-side formula (keys::make_ctx_v03): `network || "/v0.1/sig/v1"`.
/// Kept as a named fn so the tests can pin the flag's semantics against it.
fn audit_sig_ctx(network: &str) -> String {
    format!("{network}/v0.1/sig/v1")
}

/// The fee-ruleset label for the output:
/// determinate ONLY from a ledger that starts at h=1; anything else (a
/// post-snapshot tail, a mid-chain export) is "undetermined" — guessing
/// from rows.first() printed lies for partial ledgers.
fn fee_ruleset_label(rows: &[(BlockV03, [u8; 32])]) -> &'static str {
    match rows.first() {
        Some((b, _)) if b.header.height == 1 => match b.header.base_fee {
            0 => "pre-activation",
            x if x == FEE_BASE_INITIAL => "activated",
            _ => "undetermined",
        },
        _ => "undetermined",
    }
}

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2);
}

// ======================================================================
// v0.2 legacy path — FROZEN. Archived chains must stay re-auditable; the
// only edits allowed here are renames (audit -> audit_v02) and the parse
// extraction. Semantics byte-identical with the pre-v0.3 auditor.
// ======================================================================

fn run_v02(text: &str, json_out: bool) {
    let rows: Vec<(tnet_core::Block, String)> = parse_rows_v02(text);
    if rows.is_empty() {
        die("no blocks found");
    }
    let report = audit_v02(&rows);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": report.findings.is_empty(),
                "mode": "v0.2",
                "blocks": rows.len(),
                "height_max": report.height_max,
                "supply_miner": report.supply_miner,
                "supply_stake": report.supply_stake,
                "findings": report.findings,
            }))
            .unwrap()
        );
    } else {
        println!(
            "audited {} blocks (height {}), supply {} + {} atoms (v0.2 legacy)",
            rows.len(),
            report.height_max,
            report.supply_miner,
            report.supply_stake
        );
        if report.findings.is_empty() {
            println!(
                "AUDIT CLEAN: rule replay passed; 70/30/0 held; premine zero; supply conserved"
            );
        } else {
            for f in &report.findings {
                eprintln!("FINDING: {f}");
            }
            eprintln!("AUDIT FAILED: {} finding(s)", report.findings.len());
        }
    }
    if !report.findings.is_empty() {
        std::process::exit(1);
    }
}

/// Accepts both row formats: the node ledger wrapper `{block, hash}` and the
/// flat export `{height, …, hash}` (the public chain export). Errors carry
/// the serde reason so the die line names WHY the row is unusable (the
/// v0.2 path matches the v0.3 path's error attribution).
fn parse_line_v02(line: &str) -> Result<(tnet_core::Block, String), String> {
    let v: serde_json::Value =
        serde_json::from_str(line.trim()).map_err(|e| format!("bad json: {e}"))?;
    let hash = v["hash"]
        .as_str()
        .ok_or("missing hash field")?
        .to_string();
    let block: tnet_core::Block = if v.get("block").is_some() {
        serde_json::from_value(v["block"].clone()).map_err(|e| format!("bad block: {e}"))?
    } else {
        serde_json::from_value(v).map_err(|e| format!("bad block row: {e}"))?
    };
    Ok((block, hash))
}

fn parse_rows_v02(text: &str) -> Vec<(tnet_core::Block, String)> {
    let mut rows = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match parse_line_v02(line) {
            Ok(r) => rows.push(r),
            Err(why) => die(&format!("line {}: unparseable block row ({why})", i + 1)),
        }
    }
    rows
}

struct Report {
    findings: Vec<String>,
    height_max: u64,
    supply_miner: u64,
    supply_stake: u64,
}

fn audit_v02(rows: &[(tnet_core::Block, String)]) -> Report {
    let mut findings = Vec::new();
    let mut supply_miner = 0u128;
    let mut supply_stake = 0u128;
    let mut state = tnet_core::stake::StakeState::default();
    let mut prev = tnet_core::GENESIS_PREV;
    let mut tip_ts = 0u64;

    for (i, (b, hash)) in rows.iter().enumerate() {
        let expect_h = i as u64 + 1;
        // 1. continuity + stored hash integrity
        if b.height != expect_h {
            findings.push(format!(
                "block {} height {} != expected {expect_h}",
                b.height, expect_h
            ));
        }
        if tnet_core::tx::hex(&prev) != b.prev {
            findings.push(format!("block {} prev-link broken", b.height));
        }
        let bh = tnet_core::block_hash_hex(b);
        if bh != *hash {
            findings.push(format!("block {} stored hash != recomputed", b.height));
        }
        // 2. full rule replay (the node's own validator)
        let exp_bits = tnet_core::bits_for_height(b.height, |h| {
            if h <= 1 {
                0
            } else {
                rows.get(h as usize - 2).map(|r| r.0.ts).unwrap_or(0)
            }
        });
        match validate::cheap(
            b,
            i as u64,
            &tnet_core::tx::hex(&prev),
            tip_ts,
            exp_bits,
            b.ts,
            &state,
        ) {
            Ok(new_state) => state = new_state,
            Err(e) => findings.push(format!("block {} rule replay failed: {e}", b.height)),
        }
        // 3. split red line
        if b.coinbase_miner as u128 * 10 != REWARD_ATOMS as u128 * 7
            || b.coinbase_stake as u128 * 10 != REWARD_ATOMS as u128 * 3
        {
            findings.push(format!("block {} violates 70/30 split", b.height));
        }
        // 6. retarget boundary sanity
        if b.height >= RETARGET2_HEIGHT && b.bits < tnet_core::BITS_MIN {
            findings.push(format!("block {} below BITS_MIN after v2", b.height));
        }
        supply_miner += b.coinbase_miner as u128;
        supply_stake += b.coinbase_stake as u128;
        prev = match tnet_core::tx::hex_to_bytes(hash) {
            Ok(v) if v.len() == 32 => {
                let mut a = [0u8; 32];
                a.copy_from_slice(&v);
                a
            }
            _ => {
                findings.push(format!("block {} hash not 32B hex", b.height));
                [0u8; 32]
            }
        };
        tip_ts = b.ts;
    }
    // 5. conservation against state
    let state_total: u128 = state.balances.values().map(|v| *v as u128).sum::<u128>()
        + state.locked.values().map(|v| *v as u128).sum::<u128>()
        + state.pool as u128
        + state.burned as u128;
    let minted = supply_miner + supply_stake;
    if state_total != minted {
        findings.push(format!(
            "supply conservation broken: state {state_total} != minted {minted}"
        ));
    }
    // 4. premine: height 1 pays the standard reward (audited by check 3 on the
    // genesis row — nothing extra to mint at height 0)
    if let Some((first, _)) = rows.first() {
        if first.coinbase_miner + first.coinbase_stake != REWARD_ATOMS {
            findings.push("premine detected: height 1 != standard reward".into());
        }
    }
    Report {
        findings,
        height_max: rows.last().map(|r| r.0.height).unwrap_or(0),
        supply_miner: supply_miner as u64,
        supply_stake: supply_stake as u64,
    }
}

// ======================================================================
// v0.3 path — the node's acceptance chain, replayed (genesis.rs mirror).
// ======================================================================

/// One block's vouch-face verdict: the legacy flat face (the carried
/// signers ride as-is, byte-identical) or the window-batched outcome (the
/// duty_pairs feed the state advance, the first_sightings install at the
/// caller's commit point).
#[derive(Debug)]
enum VouchFaceVerdict {
    Legacy(Vec<[u8; 33]>),
    Batch(VouchBatchOutcomeV03),
}

/// The auditor's vouch-face verification — the SAME criteria set as
/// the node's acceptance, wired to the replay's own registry
/// (`state.pubkeys`) and accepted-hash list (`accepted_hashes`,
/// absolute-indexed: accepted_hashes[n-1] is height n's hash; height 0 is
/// the genesis anchor). Two faces by height:
///
/// - legacy (every shipped height): `check_vouch_set`, byte-identical. A
///   REF entry here is the typed INV-V1 refusal ("reference entry before
///   batch activation") — decode refuses one too; this is the belt under
///   the decode.
/// - window-batched (`batch_activation` injected — the `*_from` two-branch
///   convention): `check_vouch_entry_batch_gated` over the replay-local
///   claim `table`. Full first sighting (signature verified, installed by
///   the CALLER at its commit point); a duplicate full-form re-carry of a
///   TABLED claim is TOLERATED with zero seeds (the ruled seam #5 —
///   template-race tolerance); a reference resolves against the table with
///   bound signer AND anchor; the K prev-link walk refuses out-of-window
///   anchors before any table access.
///
/// The auditor keeps `sighted` — the digest history of committed first
/// sightings — and `deferred_seen` — the digests the checker's forward cap
/// DEFERRED earlier in this audit — and enforces INV-V4 narrowed, the
/// deferral-aware form (Phase 4): a full-form re-carry whose digest is NOT
/// tabled is a finding ONLY when it was neither forwarded-and-committed
/// earlier NOR currently riding a deferral. A deferred claim
/// re-presenting as a fresh sighting IS the ruled legal behavior (the
/// digest stays out of the table until it falls within the cap and its
/// committee PASS commits it) — exempting it is what keeps the cap's
/// replay semantics from contradicting the deferral contract. The finding
/// survives for the genuinely untabled: a digest that was committed (so
/// its window row existed and vanished while the walk still resolves — a
/// forged history) or a foreign digest... the foreign case cannot reach
/// this loop (an untabled, never-seen digest is just a first sighting);
/// the loop's domain is exactly "carried earlier, untabled now", and the
/// deferral set is the legal member of that domain.
///
/// HONEST BOUNDARY (INV-V6, stated here on purpose): the CPU replay can
/// NEVER re-verify the grind bit target — a claim carries only
/// `work_logits`, and the pow digest needs the forward tokens
/// (`vouch_work_check` runs on the committee verify leg only). This layer
/// audits registration / signature / anchor window / table resolution /
/// commitment; bit discipline rides the acceptance chain and the
/// state_root chain indirectly.
#[allow(clippy::too_many_arguments)] // the audit's full input set: state, face, spine, both gates, table, digest histories
fn verify_vouch_face(
    state: &StateV03,
    carrying: u64,
    entries: &[VouchEntryV03],
    anchor: [u8; 32],
    accepted_hashes: &[[u8; 32]],
    active: bool,
    batch_activation: Option<u64>,
    table: &VouchClaimTableV03,
    sighted: &HashSet<[u8; 32]>,
    deferred_seen: &HashSet<[u8; 32]>,
) -> Result<VouchFaceVerdict, String> {
    if !active {
        // the caller's height gate refuses nonempty faces at inactive
        // heights before this runs; an empty face is a no-op
        return Ok(VouchFaceVerdict::Legacy(Vec::new()));
    }
    let batch_active = vouch_batch_active_from(batch_activation, carrying);
    if batch_active {
        let outcome = check_vouch_entry_batch_gated(
            carrying,
            entries,
            |a| state.pubkeys.get(a).cloned(),
            |hh| match hh {
                0 => Some(anchor),
                n if (n as usize) <= accepted_hashes.len() => Some(accepted_hashes[n as usize - 1]),
                _ => None,
            },
            table,
            vouch_window_from(batch_activation, carrying),
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            batch_active,
        )?;
        for fs in &outcome.first_sightings {
            if deferred_seen.contains(&fs.claim_digest) {
                // a deferred claim re-presenting as a fresh sighting: the
                // ruled legal behavior — never a finding (once it falls
                // within the cap it commits here; commit_block clears its
                // deferral entry)
                continue;
            }
            if sighted.contains(&fs.claim_digest) {
                return Err(
                    "claim digest re-carried in full form without a verified first sighting \
                     (untabled re-carry)"
                        .into(),
                );
            }
        }
        Ok(VouchFaceVerdict::Batch(outcome))
    } else {
        for e in entries {
            if let VouchEntryV03::Ref(_) = e {
                return Err("reference entry before batch activation (fail-closed)".into());
            }
        }
        let fulls: Vec<VouchV03> = entries
            .iter()
            .filter_map(|e| match e {
                VouchEntryV03::Full(v) => Some(v.clone()),
                VouchEntryV03::Ref(_) => None,
            })
            .collect();
        check_vouch_set(
            carrying,
            &fulls,
            |a| state.pubkeys.get(a).cloned(),
            |hh| match hh {
                0 => Some(anchor),
                n if (n as usize) <= accepted_hashes.len() => Some(accepted_hashes[n as usize - 1]),
                _ => None,
            },
        )?;
        Ok(VouchFaceVerdict::Legacy(
            entries.iter().map(|e| *e.signer()).collect(),
        ))
    }
}

fn run_v03(rows: Vec<(BlockV03, [u8; 32])>, json_out: bool, network: &str) {
    if rows.is_empty() {
        die("no blocks found");
    }
    let report = audit_v03(&rows, network);
    // The fee ruleset is the CHAIN's own
    // declaration through its h=1 header base_fee — the label is only
    // determinate when the ledger ACTUALLY starts at h=1. A partial ledger
    // (e.g. a post-snapshot tail) reports "undetermined" rather than guessing.
    let fee_ruleset = fee_ruleset_label(&rows);
    // The node's {"status"}.slashing aggregates over the same
    // two maps — emit the identical aggregates so the two tools' numbers can
    // be pinned equal by a test instead of by definition.
    let slashed_events = report.slashed.len() + report.slashed_double_seal.len();
    let slashed_atoms: u64 = report
        .slashed
        .iter()
        .map(|e| e.total)
        .chain(report.slashed_double_seal.iter().map(|e| e.total))
        .sum();
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": report.findings.is_empty(),
                "mode": "v0.3",
                "network": network,
                "fee_ruleset": fee_ruleset,
                "blocks": rows.len(),
                "height_max": report.height_max,
                "supply_miner": report.supply_miner,
                "supply_stake": report.supply_stake,
                "tips": report.tips,
                "escrow_claimed": report.escrow_claimed,
                "escrow_outstanding": report.escrow_outstanding,
                "escrow_burned": report.escrow_burned,
                "coinbase_miner_total": report.coinbase_miner_total,
                "coinbase_stake_total": report.coinbase_stake_total,
                "balances_total": report.balances_total,
                "locked_total": report.locked_total,
                "unlocking_total": report.unlocking_total,
                "pool": report.pool,
                "slashing_burned": report.slashing_burned,
                "slashed_events": slashed_events,
                "slashed_atoms": slashed_atoms,
                // Three calibers, one ledger (2026-11-19): slashed_events /
                // slashed_atoms above = recorded-state map aggregation (one
                // row per address — the LATEST event; node {"status"}.
                // slashing parity, unchanged semantics); slashing_*_replayed
                // = per-event replay cumulative (counts re-offenses whose
                // map row was replaced); slashing_burned = the state
                // counter. Sound invariant: slashing_atoms_replayed + the
                // independently recomputed stake-gate burn ==
                // slashing_burned (the counter holds BOTH burn sources from
                // the gate activation height on). The map sums equal the
                // replayed totals exactly while no address re-offends.
                "slashing_events_replayed": report.slashing_events_replayed,
                "slashing_atoms_replayed": report.slashing_atoms_replayed,
                "gate_burn_replayed": report.gate_burn_replayed,
                "min_lock_final": report.min_lock_final,
                "eligible_min_observed": report.eligible_min_observed,
                "fallback_blocks_replayed": report.fallback_blocks_replayed,
                "draw_blocks_replayed": report.draw_blocks_replayed,
                "miss_events_replayed": report.miss_events_replayed,
                "suspensions_replayed": report.suspensions_replayed,
                "miss_fine_replayed": report.miss_fine_replayed,
                "dispute_identities_replayed": report.dispute_identities_replayed,
                "adjudication_failopen_replayed": report.adjudication_failopen_replayed,
                "dispute_penalty_atoms_replayed": report.dispute_penalty_atoms_replayed,
                "strikes_replayed": report.strikes_replayed,
                "blacklist_final": report.blacklist_final,
                "fee_pool": report.fee_pool,
                "fee_burned_total": report.fee_burned_total,
                "state_total": report.state_total,
                "minted_total": report.minted_total,
                "slashed": slash_events_json(&report.slashed),
                "slashed_double_seal": slash_events_json(&report.slashed_double_seal),
                "findings": report.findings,
            }))
            .unwrap()
        );
    } else {
        println!(
            "audited {} blocks (height {}), supply {} + {} atoms (v0.3)",
            rows.len(),
            report.height_max,
            report.supply_miner,
            report.supply_stake
        );
        println!(
            "escrow: claimed {} + outstanding {} + burned {} = miner-total {}",
            report.escrow_claimed,
            report.escrow_outstanding,
            report.escrow_burned,
            report.coinbase_miner_total
        );
        println!(
            "supply: balances {} + locked {} + unlocking {} + pool {} + escrow-outstanding {} + escrow-burned {} + slashing-burned {} + fee-pool {} + fee-burned {} = {} (minted/coinbase {} tips-transfer {})",
            report.balances_total,
            report.locked_total,
            report.unlocking_total,
            report.pool,
            report.escrow_outstanding,
            report.escrow_burned,
            report.slashing_burned,
            report.fee_pool,
            report.fee_burned_total,
            report.state_total,
            report.minted_total,
            report.tips
        );
        println!(
            "slashing events: {} slashed / {} double-seal (recorded state: {} events {} atoms; replayed: {} events {} atoms; burned {})",
            report.slashed.len(),
            report.slashed_double_seal.len(),
            slashed_events,
            slashed_atoms,
            report.slashing_events_replayed,
            report.slashing_atoms_replayed,
            report.slashing_burned
        );
        println!(
            "verifier thresholds: min_lock_final {} / eligible_min_observed {} / fallback_blocks_replayed {}",
            report.min_lock_final,
            report.eligible_min_observed,
            report.fallback_blocks_replayed
        );
        println!(
            "verifier draw regime: committee blocks {} / misses {} / suspensions {} / miss fines {} / disputes {} / fail-open adjudications {} / dispute penalty atoms {} / strikes {} / blacklist {}",
            report.draw_blocks_replayed,
            report.miss_events_replayed,
            report.suspensions_replayed,
            report.miss_fine_replayed,
            report.dispute_identities_replayed,
            report.adjudication_failopen_replayed,
            report.dispute_penalty_atoms_replayed,
            report.strikes_replayed,
            report.blacklist_final
        );
        for e in &report.slashed {
            println!(
                "  slashed addr={} total={} height={}",
                e.addr, e.total, e.height
            );
        }
        for e in &report.slashed_double_seal {
            println!(
                "  double-seal addr={} total={} height={}",
                e.addr, e.total, e.height
            );
        }
        if report.findings.is_empty() {
            println!(
                "AUDIT CLEAN: accept-chain replay passed; 70/30/0 held; zero premine (genesis anchor); escrow conserved; supply conserved"
            );
        } else {
            for f in &report.findings {
                eprintln!("FINDING: {f}");
            }
            eprintln!("AUDIT FAILED: {} finding(s)", report.findings.len());
        }
    }
    if !report.findings.is_empty() {
        std::process::exit(1);
    }
}

// (The v0.3 row parse lives in tnet-core's `ledger_vldg` — ONE
// implementation with the node. `parse_rows_v03` below consumes it; the
// optional "gpu" flag stays accepted-and-ignored here: the GPU flag is the
// node's honest self-report, not evidence; this auditor recomputes what CPU
// can, and a stored hash that disagrees with the recomputed one remains an
// audit finding.)

fn parse_rows_v03(text: &str) -> Vec<(BlockV03, [u8; 32])> {
    let mut rows = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        // The legacy archive row judgment is tnet-core's (ONE
        // implementation — the auditor owns no format parsing of its own);
        // this path exists so historical pre-binary JSONL archives stay
        // auditable forever (the archive evidence face, never deleted).
        // Format-level failures die; a stored hash that disagrees with the
        // recomputed one flows into the audit as a finding (unchanged).
        match tnet_core::ledger_vldg::decode_v03_jsonl_row(line) {
            Ok(rec) => match decode_block_v03(&rec.face) {
                Ok(b) => rows.push((b, rec.hash)),
                Err(e) => die(&format!("line {}: face does not decode ({e})", i + 1)),
            },
            Err(e) => die(&format!("line {}: unparseable v0.3 ledger row ({e})", i + 1)),
        }
    }
    rows
}

/// One slashing event as recorded in consensus state: the reason map holds
/// addr -> (total confiscated, height of the effective slash).
struct SlashEvent {
    /// hex of the 33-byte address
    addr: String,
    total: u64,
    height: u64,
}

struct ReportV03 {
    findings: Vec<String>,
    height_max: u64,
    supply_miner: u64,
    supply_stake: u64,
    tips: u64,
    escrow_claimed: u64,
    escrow_outstanding: u64,
    escrow_burned: u64,
    coinbase_miner_total: u64,
    coinbase_stake_total: u64,
    // explicit supply-identity terms (2026-11-18 audit-surface extension:
    // slashing used to be buried in the aggregate sum and never reported)
    balances_total: u64,
    locked_total: u64,
    unlocking_total: u64,
    pool: u64,
    slashing_burned: u64,
    fee_pool: u64,
    fee_burned_total: u64,
    state_total: u64,
    minted_total: u64,
    slashed: Vec<SlashEvent>,
    slashed_double_seal: Vec<SlashEvent>,
    // 2026-11-19 caliber fix — replay-side per-event cumulative counters:
    // slashing_events_replayed counts EVERY effective confiscation and
    // slashing_atoms_replayed its atoms, including re-offenses whose map row
    // was replaced. Sound invariant (2026-12-18 gate-face fix): the state
    // counter equals the replayed slashing atoms PLUS the independently
    // recomputed stake-gate burn — `burned` holds both sources from the
    // gate activation height on (reported as gate_burn_replayed; the
    // equality is checked inside audit_v03).
    // slashed/slashed_double_seal above stay the recorded state (one row
    // per address — the LATEST event); their sums equal the replayed
    // slashing totals exactly while no address re-offends.
    slashing_events_replayed: u64,
    slashing_atoms_replayed: u64,
    gate_burn_replayed: u64,
    // verifier redesign threshold faces: the final carried
    // MIN_LOCK (the legacy dial while the phase-1 pin ships None, the
    // ladder value from the pin on), the smallest eligible(h-1) observed
    // across the walked heights (threshold = each height's carried
    // MIN_LOCK), and the count of draw-active heights replayed under the
    // wholesale-legacy fallback.
    min_lock_final: u64,
    eligible_min_observed: u64,
    fallback_blocks_replayed: u64,
    // draw/miss/dispute measured faces (committee draw / miss ladder /
    // dispute replay):
    // zero at every shipped height (the pins ride None), exact once a
    // pin lands — the audit face of the draw regime's books
    draw_blocks_replayed: u64,
    miss_events_replayed: u64,
    suspensions_replayed: u64,
    miss_fine_replayed: u64,
    dispute_identities_replayed: u64,
    adjudication_failopen_replayed: u64,
    dispute_penalty_atoms_replayed: u64,
    strikes_replayed: u64,
    blacklist_final: u64,
    // Escalation mirror (per the go-live thresholds ruling, the lifetime
    // trigger-count arm): the end-of-walk
    // lifetime suspension book (address -> punishing-only lift height).
    // Consumed by the replay-side parity tests; deliberately NOT printed
    // in the JSON/text faces so the drill output surfaces stay stable.
    #[allow(dead_code)]
    suspended_until_final: BTreeMap<[u8; 33], u64>,
}

/// Independent 70/30/0 red-line arithmetic — NOT a call to `coinbase_split`:
/// the stake share is the 30% floor, the miner share takes the (≤1 atom)
/// remainder on even heights (red line 1), the developer share is
/// always zero (m + s == total).
fn split_is_7030(total: u64, split: (u64, u64), height: u64) -> bool {
    let (m, s) = split;
    let m_floor = total * 7 / 10;
    let s_floor = total * 3 / 10;
    let rem = total - m_floor - s_floor;
    let (m_exp, s_exp) = if rem == 0 {
        (m_floor, s_floor)
    } else if height.is_multiple_of(2) {
        (m_floor + rem, s_floor)
    } else {
        (m_floor, s_floor + rem)
    };
    m == m_exp && s == s_exp && m + s == total
}

fn as_u64_or_flag(v: u128, findings: &mut Vec<String>, what: &str) -> u64 {
    if v > u64::MAX as u128 {
        findings.push(format!("{what} overflows u64"));
        u64::MAX
    } else {
        v as u64
    }
}

fn slash_events_json(events: &[SlashEvent]) -> serde_json::Value {
    serde_json::Value::Array(
        events
            .iter()
            .map(|e| {
                serde_json::json!({
                    "addr": e.addr,
                    "total": e.total,
                    "height": e.height,
                })
            })
            .collect(),
    )
}

/// Reason-map diff for the replay-side slashing accumulator (2026-11-19
/// caliber fix): rows inserted or replaced since `before`, counted with their
/// new totals. An effective slash (total > 0) always writes its row with the
/// CURRENT height under exactly one reason key, so one changed row is exactly
/// one effective confiscation; replace semantics make the FINAL map
/// undercount re-offenses — the per-block diff does not.
fn slash_row_diff(
    before: &BTreeMap<[u8; 33], (u64, u64)>,
    after: &BTreeMap<[u8; 33], (u64, u64)>,
) -> (u64, u128) {
    let mut events = 0u64;
    let mut atoms = 0u128;
    for (addr, row) in after {
        if before.get(addr) != Some(row) {
            events += 1;
            atoms += row.0 as u128;
        }
    }
    (events, atoms)
}

/// Seal validation over the replayed prefix — mirrors genesis.rs
/// `validate_body_seals` (same ChainView inputs, same verdict handling):
/// Reject fails the block; DoubleSeal returns the offender for the double-seal slash.
/// (Eight replay-context accessors is the auditor's shape — same precedent as
/// the fleet's mining-harness helpers.)
#[allow(clippy::too_many_arguments)]
fn seals_of_block(
    b: &BlockV03,
    anchor: [u8; 32],
    hashes: &[[u8; 32]],
    miners: &[[u8; 33]],
    pubkeys: &BTreeMap<[u8; 33], Vec<u8>>,
    sealed_ranges: &BTreeMap<[u8; 33], Vec<SealedRange>>,
    escrow: &BTreeMap<[u8; 33], Vec<(u64, u64)>>,
    sig_ctx: &str,
) -> Result<(Vec<SealRelease>, Vec<[u8; 33]>), String> {
    // sig_ctx is the ALREADY-DERIVED audit context (audit_sig_ctx(network))
    let mut releases = Vec::new();
    let mut offenders = Vec::new();
    for sl in &b.body.seals {
        let hash_of = |hh: u64| -> Option<[u8; 32]> {
            if hh == 0 {
                Some(anchor)
            } else if hh >= 1 && hh <= hashes.len() as u64 {
                Some(hashes[(hh - 1) as usize])
            } else {
                None
            }
        };
        let mined_by = |hh: u64, m: &[u8; 33]| -> Option<[u8; 32]> {
            if hh >= 1 && hh <= miners.len() as u64 && miners[(hh - 1) as usize] == *m {
                hash_of(hh)
            } else {
                None
            }
        };
        let pk_of = |a: &[u8; 33]| -> Option<Vec<u8>> { pubkeys.get(a).cloned() };
        let sealed_of = |a: &[u8; 33]| -> Vec<SealedRange> {
            sealed_ranges.get(a).cloned().unwrap_or_default()
        };
        // Horizon fields (an early revision missed this construction
        // and briefly broke the auditor's build): the
        // auditor replays a FULL ledger, so the horizon is 0 (every height is
        // row-verifiable) and the escrow accessor is never consulted at
        // horizon 0; it answers the replayed state's real escrow heights so
        // the accessor stays faithful rather than silently empty.
        let escrow_heights_of = |a: &[u8; 33]| -> Vec<u64> {
            escrow
                .get(a)
                .map(|v| v.iter().map(|(eh, _)| *eh).collect())
                .unwrap_or_default()
        };
        let ctx = SealCtx {
            current_height: b.header.height,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
            horizon: 0,
            escrow_heights_of: &escrow_heights_of,
        };
        // The seal signature verifies under the AUDIT network's
        // derived context (validate_seal_in), not the build's
        match validate_seal_in(sl, &ctx, sig_ctx.as_bytes()) {
            SealVerdict::Valid(r) => releases.push(r),
            SealVerdict::DoubleSeal { .. } => offenders.push(sl.miner),
            SealVerdict::Reject(e) => return Err(format!("seal rejected: {e}")),
        }
    }
    Ok((releases, offenders))
}

/// The seal-vote work identity (the dispute face; the same four-field
/// identity the seen-set dedup keys on): the replay's dispute detection,
/// adjudication verdicts and equivocation scan all key on it.
type WorkIdentity = ([u8; 32], u64, [u8; 33], [u8; 32]);

/// Phase-3 dispute carry: what one committee
/// height found split, handed to the NEXT height's expanded adjudication.
/// Consumed exactly once (the round cap: one round, no chain) — the carry
/// is taken at the top of the following height and replaced wholesale by
/// any new carry that height forms.
struct DisputeCarry {
    /// The height whose work the panel re-adjudicates (its votes bind this
    /// height, not the adjudicating block's own).
    disputed_height: u64,
    /// N(h) of the height that found the split (the 2N+2d base).
    base_n: usize,
    /// Disputed identities found at that height (each adds two seats).
    disputes: u64,
    /// Per disputed identity: the drawn signers whose face was ok, and the
    /// drawn signers whose face was not-ok — the verdict's minority pool.
    faces: Vec<(WorkIdentity, BTreeSet<[u8; 33]>, BTreeSet<[u8; 33]>)>,
}

fn audit_v03(rows: &[(BlockV03, [u8; 32])], network: &str) -> ReportV03 {
    // the shipped pin world (same convention as tnet-core's *_at faces:
    // the *_with_pins core below is the separately-addressable form the
    // tests drive the Some(a) semantics through without touching a
    // shipped constant)
    audit_v03_with_pins(
        rows,
        network,
        tnet_core::v03::VERIFIER_MIN_LOCK_HEIGHT,
        tnet_core::v03::VERIFY_DRAW_HEIGHT,
        tnet_core::v03::VERIFY_DISPUTE_HEIGHT,
    )
}

/// The audit core over EXPLICIT redesign pins: each phase
/// gate rides its own height exactly as the shipped audit does, with the
/// pin supplied by the caller so the draw/dispute regimes are testable
/// while every shipped constant stays None. Behavior is bit-identical to
/// [`audit_v03`] under the shipped pins.
fn audit_v03_with_pins(
    rows: &[(BlockV03, [u8; 32])],
    network: &str,
    min_lock_pin: Option<u64>,
    draw_pin: Option<u64>,
    dispute_pin: Option<u64>,
) -> ReportV03 {
    // Every signature check in this replay verifies under the
    // AUDIT network's derived context (main: --network), not the build's.
    let sig_ctx = audit_sig_ctx(network);
    let mut findings: Vec<String> = Vec::new();
    // The fee ruleset is the CHAIN's own declaration — its h=1
    // header base_fee (0 = the chain ran pre-activation: fee_burned totals
    // are still audited, the adjustment schedule is not; FEE_BASE_INITIAL =
    // activated chain: totals AND schedule). The node never discriminates —
    // this is the auditor's job only.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FeeRuleset {
        PreActivation,
        Activated,
    }
    let mut fee_ruleset: Option<FeeRuleset> = None;
    let anchor = match genesis_anchor() {
        Ok(a) => a,
        Err(e) => die(&format!("genesis anchor: {e}")),
    };
    let mut state = StateV03::default(); // zero premine: no genesis balances exist
    let mut prev = anchor;
    let mut hashes: Vec<[u8; 32]> = Vec::new(); // recomputed hashes of accepted prefix
    let mut miners: Vec<[u8; 33]> = Vec::new();
    let mut supply_miner = 0u128;
    let mut supply_stake = 0u128;
    let mut tips = 0u128;
    let mut height_max = 0u64;
    // Double-seal slash-replay accounting (2026-11-19 caliber fix): per-EVENT
    // accumulators, independent of the replace-semantics reason maps — every
    // effective confiscation counts, including re-offenses whose map row gets
    // overwritten (a Σ over the final map cannot see those; that check was
    // unsound and flagged honest chains).
    let mut slashing_events_replayed = 0u64;
    let mut slashing_atoms_replayed = 0u128;
    // stake-gate burn replay (2026-12-18 gate-face fix): the independently
    // recomputed `budget - paid` sum over gated heights — the second
    // writer of `burned` beside the slashing accumulator above
    let mut gate_burn_replayed = 0u128;
    // the carried verifier pending (settle-at-h+1, the verify-committee
    // pin's own shape): the vote work the PREVIOUS gated block recorded,
    // paid by THIS block's budget at or after the pin. The pin height
    // starts from the empty map — nothing was recorded below it — and
    // burns the whole budget, exactly the core transition's shape.
    let mut pending_verifier_pay: BTreeMap<[u8; 33], u64> = BTreeMap::new();
    // verifier redesign threshold face: the status
    // leaves as REPLAY-SIDE maps. The replay's locked/locked_since tables
    // ARE the carried StateV03's own (read directly below — no separate
    // materialization); the leaves the auditor must OWN sit beside the
    // carry: `suspended_until` fills from the miss ladder at the draw pin,
    // `blacklist` from the dispute pin's repeat/equivocation faces, plus
    // the ladder's own books (`miss_log` window-20 histories AND
    // `trigger_count` — the LIFETIME suspension-trigger count the
    // transition commits as a state leaf in consensus, mirrored replay-side
    // as a plain book so the replay owns the same memory; the
    // duration reads the lifetime count, so the escalation memory
    // survives every window slide). They stay EMPTY until
    // their pins activate, so the eligible count reduces to the pure
    // threshold count at every shipped height (two-regime by construction,
    // tnet-core state_v03::eligible_count_at_lock_maps). The carried floor
    // seeds at
    // the legacy dial and steps only behind the phase-1 pin — the replay
    // stays bit-identical with the shipped regime tonight.
    let mut suspended_until: BTreeMap<[u8; 33], u64> = BTreeMap::new();
    let mut blacklist: BTreeSet<[u8; 33]> = BTreeSet::new();
    let mut miss_log: BTreeMap<[u8; 33], Vec<u64>> = BTreeMap::new();
    let mut trigger_count: BTreeMap<[u8; 33], u64> = BTreeMap::new();
    let mut strikes: BTreeMap<[u8; 33], u8> = BTreeMap::new();
    let mut min_lock = tnet_core::v03::VERIFIER_MIN_LOCK;
    // measured threshold faces: the smallest eligible(h-1) seen across the
    // walked heights (u64::MAX = nothing walked yet; an empty ledger dies
    // before the report) and the wholesale-legacy fallback heights
    let mut eligible_min_observed = u64::MAX;
    let mut fallback_blocks_replayed = 0u64;
    // draw/miss/dispute measured faces (committee draw / miss ladder /
    // dispute replay):
    // committee heights replayed through the draw, drawn-but-not-signed
    // observations, ladder triggers and their fines, disputed identities,
    // adjudications that failed open, expected dispute-penalty atoms, and
    // the strikes/blacklist books at the end of the walk
    let mut draw_blocks_replayed = 0u64;
    let mut miss_events_replayed = 0u64;
    let mut suspensions_replayed = 0u64;
    let mut miss_fine_replayed = 0u128;
    let mut dispute_identities_replayed = 0u64;
    let mut adjudication_failopen_replayed = 0u64;
    let mut dispute_penalty_atoms_replayed = 0u128;
    // the carried verifier pending's REGIME (weighted-settle
    // branching, the per-height wholesale doctrine): true once the pending
    // was composed at a committee height, so the NEXT height settles it
    // under the weighted face; a legacy-composed pending settles legacy
    // even at draw-active heights (the h501-style two-branch rule).
    let mut pending_draw_regime = false;
    // phase-3 dispute carry (see DisputeCarry): what the previous
    // committee height found split, adjudicated at exactly one following
    // height's expanded draw
    let mut dispute_carry: Option<DisputeCarry> = None;
    // window-batched replay state: the verified-claim table is a
    // DERIVED CACHE of the walked block stream — never consensus state —
    // rebuilt in lock step exactly as the node commits (first sightings
    // install at the commit point, `retain_in_window` trims expired
    // anchors); `sighted` is the digest history of committed first
    // sightings the untabled-re-carry INV reads. Both stay empty at every
    // height while the batch gate ships None.
    let mut claim_table = VouchClaimTableV03::new();
    let mut sighted_digests: HashSet<[u8; 32]> = HashSet::new();
    // digests the checker's forward cap DEFERRED earlier in this audit —
    // the INV-V4 exemption set (a deferred claim re-presenting as a fresh
    // sighting is the ruled legal behavior, never a finding)
    let mut deferred_digests: HashSet<[u8; 32]> = HashSet::new();

    'replay: for (i, (b, stored)) in rows.iter().enumerate() {
        let expect_h = i as u64 + 1;
        let h = &b.header;
        // continuity — a height-0 "genesis row" fails here too (h=0 has no coinbase
        // and never appears in a ledger)
        if h.height != expect_h {
            // Both slots carry the ACTUAL height (the previous
            // format passed expect_h into the "height" slot, printing
            // "block 3 height 2 != expected 2" for a gap at height 2 —
            // the actual height surfaced only as "block 3"). Judgment and
            // exit code unchanged; text only.
            findings.push(format!(
                "block {} height {} != expected {expect_h} — replay stopped",
                h.height, h.height
            ));
            break 'replay;
        }
        // prev link — block 1 must build on the genesis anchor (zero-premine basis)
        if h.prev != prev {
            findings.push(format!(
                "block {} prev-link broken (want genesis anchor / tip hash) — replay stopped",
                h.height
            ));
            break 'replay;
        }
        // ---- verifier threshold face (ladder/fallback mirror) ----
        // At the top of height h the carried state IS the settled h-1
        // view, so eligible(h-1) reads off it against the carried
        // MIN_LOCK(h-1) and the phase-1 ladder steps into MIN_LOCK(h) —
        // the only-up ladder recursion unrolled as a replay-carry (the
        // auditor walks heights once, forward). Status exclusions read the
        // replay-side leaves above; below the phase-1 pin the carry stays
        // the legacy dial and the face is measured but inert. Parity: the
        // formulas are tnet-core's own
        // (state_v03::eligible_count_at_lock_maps /
        // v03::min_lock_ladder_from_eligible) — ONE implementation with the
        // node; the leaf exclusions arm at the dispute pin exactly as the
        // node-side count's two-regime does.
        // the age arm tracks the draw regime at the block height (the same
        // signal the node-side carry step and draw-plan count arm with);
        // locked_since is the carried state's own establishment leaf
        let eligible_prev = tnet_core::state_v03::eligible_count_at_lock_maps(
            &state.locked,
            u128::from(min_lock),
            h.height.saturating_sub(1),
            dispute_pin,
            tnet_core::v03::verify_draw_active_from(draw_pin, h.height),
            &suspended_until,
            &blacklist,
            &state.locked_since,
            None,
        );
        if eligible_prev < eligible_min_observed {
            eligible_min_observed = eligible_prev;
        }
        // the parent carry (MIN_LOCK(h-1)): the eligible face above and the
        // committee draw below both consume it — MIN_LOCK(h) only exists
        // from this height's own admission onward
        let min_lock_parent = min_lock;
        if tnet_core::v03::min_lock_ladder_active_from(min_lock_pin, h.height) {
            // the single-step ladder component (one implementation with the
            // node's carry): the capped doubling face under the
            // only-up ratchet. The ladder face is hard-capped at
            // BASE << STEP_MAX = 512G, so the u128 -> u64 narrowing is
            // exact by construction; the clamp arm is dead-code defense.
            let ladder = tnet_core::v03::min_lock_ladder_from_eligible(
                usize::try_from(eligible_prev).unwrap_or(usize::MAX),
            );
            min_lock = u128::from(min_lock).max(ladder).min(u64::MAX as u128) as u64;
        }
        // small-eligible wholesale fallback (the go-live thresholds
        // ruling: the fallback verdict IS the canonical governs face):
        // the trigger is LADDER-active AND the eligible
        // count judged at THIS height's own stepped floor over the parent
        // read point — not the draw pin, not the parent floor. A governed
        // height replays WHOLESALE LEGACY — the pre-pin verifier path
        // exactly (the fixed 10-VIDI floor, no age gate, the first-come
        // composition). Counted as a measured face; a draw face riding
        // such a height is regime mixing and surfaces through the
        // admission checks below.
        let draw_regime = tnet_core::v03::verify_draw_active_from(draw_pin, h.height);
        let dispute_regime = tnet_core::v03::verify_dispute_active_from(dispute_pin, h.height);
        let eligible_at_own_floor = tnet_core::state_v03::eligible_count_at_lock_maps(
            &state.locked,
            u128::from(min_lock),
            h.height.saturating_sub(1),
            dispute_pin,
            tnet_core::v03::verify_draw_active_from(draw_pin, h.height),
            &suspended_until,
            &blacklist,
            &state.locked_since,
            None,
        );
        let fallback_height = tnet_core::v03::min_lock_ladder_active_from(min_lock_pin, h.height)
            && eligible_at_own_floor < tnet_core::v03::VERIFIER_FALLBACK_MIN_ELIGIBLE as u64;
        // DRAW-REGIME VINTAGE door (owner ruling 2026-12-25 09:29, pinned
        // at h=10000 — the same door the node's draw plan rides): below
        // the vintage height the armed history runs the
        // PRODUCTION-GENERATION face — first-come admission over the
        // unfiltered carried votes, the constant-2 quorum floor, the 8-cap
        // wire envelope — so the audit must NOT impose the drawn-roster
        // re-derivation on the pre-vintage segment (the seat math the era
        // binaries never ran; re-deriving it over armed history is the
        // drift this door closes, the h6000 false-failure class). The
        // non-derived checks (signature/validity, dedupe) stay live; the
        // vintage constant is a shipped-only face (no seam parameter —
        // parity with the node's shipped draw-plan wrapper).
        let vintage_active =
            tnet_core::v03::draw_vintage_active_from(tnet_core::v03::VERIFY_DRAW_VINTAGE_HEIGHT, h.height);
        if fallback_height {
            fallback_blocks_replayed += 1;
        }
        // ---- committee draw face ----
        // The draw consumes the CARRY faces only: the eligible member
        // table over the PARENT state (settled h-1) against the parent
        // carry MIN_LOCK(h-1) — the exact eligible_count_at_lock(parent,
        // carry, h-1) read — and N(h) from that same count. No
        // snapshot-walk face is ever consumed by this wiring. Parity: the
        // table is tnet-core state_v03::eligible_table_at_lock_maps (the
        // ONE filter eligible_count_at_lock_maps counts through), N(h) is
        // v03::committee_size_for, and the draw itself is the node's own
        // v03::committee::select_committee — seed
        // sha256(COMMITTEE_DOMAIN || prev_hash || h), locked-weighted, no
        // replacement, output in address order — ONE implementation with
        // the node.
        let committee_regime = draw_regime && !fallback_height && !vintage_active;
        // the empty initializers below are the definite-init face for the
        // non-committee heights (every consumer sits behind the
        // committee_regime gate where the draw fills them)
        #[allow(unused_assignments)]
        let mut committee_drawn: std::collections::BTreeSet<[u8; 33]> =
            std::collections::BTreeSet::new();
        let mut committee_n = 0usize;
        let mut committee_q = 0usize;
        if committee_regime {
            let table = tnet_core::state_v03::eligible_table_at_lock_maps(
                &state.locked,
                u128::from(min_lock_parent),
                h.height.saturating_sub(1),
                dispute_pin,
                // the age arm is unconditionally ON inside the draw
                // regime, exactly as the node-side candidate table arms it
                true,
                &suspended_until,
                &blacklist,
                &state.locked_since,
                None,
            );
            // the previous height's dispute carry expands this draw
            // (expanded adjudication): N(h+1) = min(N_MAX, 2N + 2d).
            committee_n = match &dispute_carry {
                Some(c) => tnet_core::v03::expanded_adjudication_size(
                    c.base_n,
                    c.disputes.min(usize::MAX as u64) as usize,
                ),
                None => tnet_core::v03::committee_size_for(eligible_prev as usize),
            };
            match tnet_core::committee::select_committee(
                &table,
                &h.prev,
                h.height,
                committee_n,
                min_lock_parent,
            ) {
                Ok(r) => {
                    committee_drawn = r.into_iter().collect();
                    draw_blocks_replayed += 1;
                    // Q gates on the SEATS ACTUALLY DRAWN (a table smaller
                    // than the nominal N fills whole — the draw's k>=n arm),
                    // so a shrunken eligible set never demands votes it
                    // cannot have.
                    committee_q = tnet_core::v03::quorum_for(committee_drawn.len());
                }
                Err(e) => {
                    findings.push(format!(
                        "block {}: verifier committee draw failed: {e} — replay stopped",
                        h.height
                    ));
                    break 'replay;
                }
            }
        }
        // the carry lives exactly one height: consumed by this height's
        // draw above (when committee regime), expired otherwise — the
        // one-round cap (no chained adjudication), fail-open on a gap.
        let adjudicating = dispute_carry.take();
        // stored hash integrity (ledger-export face); the replay continues on the
        // recomputed hash — the chain itself is what the next rows link to
        let bh = match block_hash_v03(b) {
            Ok(v) => v,
            Err(e) => {
                findings.push(format!("block {}: header re-encode failed: {e}", h.height));
                break 'replay;
            }
        };
        if *stored != bh {
            findings.push(format!(
                "block {}: stored hash != recomputed {} (ledger export corrupted; replaying on the recomputed hash)",
                h.height,
                hash_str(&bh)
            ));
        }

        // ---- the node's acceptance chain (genesis.rs accept_phase1, same order) ----
        let prev_ts = if i == 0 { 0 } else { rows[i - 1].0.header.ts };
        // Replay passes the block's own ts as "now": acceptance-time wall clock is
        // unrecoverable from a ledger, so the future-skew half is vacuous by
        // construction (the v0.2 legacy path makes the same choice); strict ts
        // monotonicity is the replay-checkable half and is enforced below.
        if let Err(e) = validate_ts_v03(h, prev_ts, h.ts) {
            findings.push(format!("block {}: {e} — replay stopped", h.height));
            break 'replay;
        }
        let exp_bits = bits_for_height_v03(h.height, |hh| {
            if hh == 0 || hh > i as u64 {
                0
            } else {
                rows[(hh - 1) as usize].0.header.ts
            }
        });
        if h.bits as u32 != exp_bits {
            findings.push(format!(
                "block {} bits mismatch: got {} want {exp_bits} — replay stopped",
                h.height, h.bits
            ));
            break 'replay;
        }
        if let Err(e) = validate_state_root_rule(h) {
            findings.push(format!("block {}: {e} — replay stopped", h.height));
            break 'replay;
        }
        // The fee ruleset declares itself at h=1
        if h.height == 1 {
            fee_ruleset = match h.base_fee {
                0 => Some(FeeRuleset::PreActivation),
                x if x == FEE_BASE_INITIAL => Some(FeeRuleset::Activated),
                other => {
                    findings.push(format!(
                        "block 1: base_fee {other} declares no known fee ruleset \
                         (want 0 or {FEE_BASE_INITIAL}) — replay stopped"
                    ));
                    break 'replay;
                }
            };
        }
        // fee_burned totals: EVERY ruleset audits the claim against the body
        if let Err(e) = check_header_fee_burned(h, &b.body.txs) {
            findings.push(format!("block {}: {e} — replay stopped", h.height));
            break 'replay;
        }
        // the adjustment schedule: audited only on an activated chain
        if fee_ruleset == Some(FeeRuleset::Activated) && h.height >= 2 {
            let prev_w: u64 = rows[i - 1]
                .0
                .body
                .txs
                .iter()
                .map(|t| tx_weight(t).unwrap_or(0))
                .sum();
            let want = expected_base_fee(h.height, rows[i - 1].0.header.base_fee, prev_w);
            if h.base_fee != want {
                findings.push(format!(
                    "block {} base_fee {} != schedule {want} — replay stopped",
                    h.height, h.base_fee
                ));
                break 'replay;
            }
        }
        // three roots recomputed against the header (byte-ordered seal/vouch ids,
        // same sort keys as assemble_block)
        let tx_root = match tx_root_of_body(&b.body.txs) {
            Ok(v) => v,
            Err(e) => {
                findings.push(format!("block {}: tx_root failed: {e}", h.height));
                break 'replay;
            }
        };
        if tx_root != h.tx_root {
            findings.push(format!(
                "block {} tx_root mismatch (body vs header)",
                h.height
            ));
            break 'replay;
        }
        if b.body.txs.is_empty() && h.tx_root != [0u8; 32] {
            findings.push(format!(
                "block {}: empty body must carry the zero tx_root",
                h.height
            ));
            break 'replay;
        }
        let mut seal_ids: Vec<(Vec<u8>, u64, [u8; 32])> = match b
            .body
            .seals
            .iter()
            .map(|s| Ok((s.miner.to_vec(), s.first_height, seal_id_v03(s)?)))
            .collect::<Result<_, String>>()
        {
            Ok(v) => v,
            Err(e) => {
                findings.push(format!("block {}: seal_id failed: {e}", h.height));
                break 'replay;
            }
        };
        seal_ids.sort_by(|a, z| a.0.cmp(&z.0).then(a.1.cmp(&z.1)));
        if merkle_root(&seal_ids.iter().map(|e| e.2).collect::<Vec<_>>()) != h.seals_root {
            findings.push(format!(
                "block {} seals_root mismatch (body vs header)",
                h.height
            ));
            break 'replay;
        }
        let mut vouch_ids: Vec<(Vec<u8>, [u8; 32])> = match b
            .body
            .vouches
            .iter()
            .map(|e| Ok((e.signer().to_vec(), vouch_entry_leaf_id(e)?)))
            .collect::<Result<_, String>>()
        {
            Ok(v) => v,
            Err(e) => {
                findings.push(format!("block {}: vouch_id failed: {e}", h.height));
                break 'replay;
            }
        };
        vouch_ids.sort_by(|a, z| a.0.cmp(&z.0));
        if merkle_root(&vouch_ids.iter().map(|e| e.1).collect::<Vec<_>>()) != h.vouches_root {
            findings.push(format!(
                "block {} vouches_root mismatch (body vs header)",
                h.height
            ));
            break 'replay;
        }
        if b.body.seals.len() as u32 != h.seals_count
            || b.body.vouches.len() as u32 != h.vouches_count
        {
            findings.push(format!("block {}: body/header count mismatch", h.height));
            break 'replay;
        }
        if b.body.txs.len() > MAX_TXS {
            findings.push(format!(
                "block {}: tx_count {} exceeds MAX_TXS",
                h.height,
                b.body.txs.len()
            ));
            break 'replay;
        }
        // PoW target (bit-granular v2 from genesis) — the CPU cheap layer's full check
        if !validate::check_target_v2(&tnet_core::tx::hex(&h.unit.pow_digest), h.bits as usize) {
            findings.push(format!(
                "block {}: pow_digest below target — replay stopped",
                h.height
            ));
            break 'replay;
        }
        // envelope binding: the seed must recompute from the header's own fields
        let seed = match pow_seed_v03(h, h.unit.nonce) {
            Ok(s) => s,
            Err(e) => {
                findings.push(format!("block {}: pow_seed failed: {e}", h.height));
                break 'replay;
            }
        };
        if h.unit.seed != seed {
            findings.push(format!(
                "block {}: unit.seed does not recompute from the envelope (binding failure)",
                h.height
            ));
            break 'replay;
        }
        // genesis fail-closed surfaces (mirror assemble_block; acceptance must not
        // be laxer than construction). Ruleset-driven: the
        // chain's own h=1 declaration decides, never a compile-time constant —
        // a pre-activation chain must carry the legacy all-zero fee face, an
        // activated chain prices fees for real. The ruleset is already fixed
        // by the h=1 pass above when this line runs, for every height.
        if fee_ruleset == Some(FeeRuleset::PreActivation)
            && (h.base_fee != 0 || h.fee_burned != 0 || b.body.txs.iter().any(|t| t.fee != 0))
        {
            findings.push(format!(
                "block {}: nonzero fee surface on a pre-activation chain (h=1 base_fee 0 declares the legacy ruleset) — replay stopped",
                h.height
            ));
            break 'replay;
        }
        if !vouches_active_at(h.height) && !b.body.vouches.is_empty() {
            findings.push(format!(
                "block {}: vouches are fail-closed to zero at an unactivated height \
                 (VOUCH_ACTIVATION_HEIGHT={:?}, v0.3 genesis) — replay stopped",
                h.height, tnet_core::v03::VOUCH_ACTIVATION_HEIGHT
            ));
            break 'replay;
        }
        // At ACTIVATED heights the auditor verifies the face through
        // the SAME criteria set as the node's acceptance — legacy
        // `check_vouch_set` below the window-batch gate, the dual-form
        // `check_vouch_entry_batch_gated` at batch-active heights. The
        // replay holds the registry and every accepted hash, so the auditor
        // is never laxer than the node. A failure is a finding with the
        // node's own typed text, and the replay stops (a block the node
        // would reject cannot be audited into a clean chain).
        // INTEGRATOR SWAP SITE resolved: `body.vouches` IS `Vec<VouchEntryV03>`
        let vouch_entries: &[VouchEntryV03] = &b.body.vouches;
        let verdict = match verify_vouch_face(
            &state,
            h.height,
            &vouch_entries,
            anchor,
            &hashes,
            vouches_active_at(h.height),
            VOUCH_BATCH_ACTIVATION_HEIGHT,
            &claim_table,
            &sighted_digests,
            &deferred_digests,
        ) {
            Ok(v) => v,
            Err(e) => {
                findings.push(format!(
                    "block {}: vouch face rejected: {e} — replay stopped",
                    h.height
                ));
                break 'replay;
            }
        };
        // duplicate tx_id (defense in depth)
        {
            let mut seen: HashSet<[u8; 32]> = HashSet::new();
            for t in &b.body.txs {
                match tx_id_v03(t) {
                    Ok(id) => {
                        if !seen.insert(id) {
                            findings.push(format!(
                                "block {}: duplicate tx_id in block (fail-closed)",
                                h.height
                            ));
                            break 'replay;
                        }
                    }
                    Err(e) => {
                        findings.push(format!("block {}: tx_id failed: {e}", h.height));
                        break 'replay;
                    }
                }
            }
        }
        // seal verdicts over the replayed prefix
        let (releases, offenders) = match seals_of_block(
            b,
            anchor,
            &hashes,
            &miners,
            &state.pubkeys,
            &state.sealed_ranges,
            &state.escrow,
            &sig_ctx,
        ) {
            Ok(v) => v,
            Err(e) => {
                findings.push(format!("block {}: {e} — replay stopped", h.height));
                break 'replay;
            }
        };
        // tx signatures (registry-resolved pk, same as state_transition)
        for t in &b.body.txs {
            let pk = match t
                .first_pk
                .clone()
                .or_else(|| state.pubkeys.get(&t.from).cloned())
            {
                Some(p) => p,
                None => {
                    findings.push(format!(
                        "block {}: tx spend from an unregistered address (no pk) — replay stopped",
                        h.height
                    ));
                    break 'replay;
                }
            };
            let msg = match tx_sign_msg(t) {
                Ok(m) => m,
                Err(e) => {
                    findings.push(format!("block {}: tx sign message failed: {e}", h.height));
                    break 'replay;
                }
            };
            if !keys::verify_with_ctx(&pk, &msg, &t.sig, sig_ctx.as_bytes()) {
                findings.push(format!(
                    "block {}: tx signature invalid — replay stopped",
                    h.height
                ));
                break 'replay;
            }
        }
        // Double-seal rule: slash offenders BEFORE advancing, then the advance
        // (snapshot the reason maps first: the per-block row diff below
        // counts each effective confiscation of this block exactly once)
        let slashed_before = state.slashed.clone();
        let ds_before = state.slashed_double_seal.clone();
        let mut proj = state.clone();
        for off in &offenders {
            proj.slash_double_seal(off, h.height)
                .expect("double-seal slash overflow (inconsistent state)");
        }
        // duty face: same rationale as the index replay — ignored while the
        // gate constant is None, settles the gate from the activation height.
        // At a batch-active height the credited signers come from the batch
        // outcome's duty_pairs (the Phase 1 duty interface — (signer,
        // anchor_height); when the core learns the pairs directly, this
        // projection is the swap point); the flat carried signers ride
        // everywhere else (byte-identical legacy face).
        let duty_pairs: Vec<([u8; 33], u64)> = match &verdict {
            VouchFaceVerdict::Legacy(signers) => signers
                .iter()
                .map(|s| (*s, h.height.saturating_sub(1)))
                .collect(),
            VouchFaceVerdict::Batch(o) => o.duty_pairs.clone(),
        };
        if let Err(e) = proj.advance_block_v03_duty(
            h.height,
            h.miner,
            &b.body.txs,
            h.base_fee,
            &releases,
            &tnet_core::state_v03::BlockDuty {
                prev_hash: b.header.prev,
                vouches: &duty_pairs,
                served: &[],
                seal_votes: &b.body.seal_votes,
            },
            None,
        ) {
            findings.push(format!(
                "block {}: state advance failed: {e} — replay stopped",
                h.height
            ));
            break 'replay;
        }
        // state_root checkpoint (header carries it iff height % 50 == 0).
        // The root FACE follows the chain's own
        // ruleset — a pre-activation chain pins the LEGACY derivation (its
        // checkpoint headers were built with zero-balance leaves included),
        // an activated chain the current face at THIS block's height (the
        // migration gate: the fifth leaf folds
        // only at/after the draw pin, so the mirror replays pre-pin
        // checkpoints on the old-canonical derivation byte-identically).
        // An undetermined ruleset (tail ledger) audits conservatively under
        // the legacy face.
        if let Some(claimed) = h.state_root {
            let actual = match fee_ruleset {
                Some(FeeRuleset::Activated) => state_root_v03_at(&proj, h.height),
                _ => state_root_v03_legacy(&proj),
            };
            if actual != claimed {
                findings.push(format!(
                    "block {} state_root mismatch: claimed {} actual {} — replay stopped",
                    h.height,
                    hash_str(&claimed),
                    hash_str(&actual)
                ));
                break 'replay;
            }
        }
        state = proj;

        // the commit point: the block is accepted — first sightings install
        // exactly as the node commits them, the digest history records the
        // sighting (the untabled-re-carry INV reads it), and the
        // expired-anchor trim runs at EVERY batch-active commit (a
        // duplicate-Full-only or ref-only body commits nothing but still
        // retires what fell out of the window — table parity with the node
        // is verdict-critical). Dormant at every shipped height.
        if let VouchFaceVerdict::Batch(o) = verdict {
            for fs in &o.first_sightings {
                claim_table.insert(
                    fs.claim_digest,
                    VouchClaimRecordV03 {
                        signer: fs.signer,
                        anchor_hash: fs.anchor_hash,
                        anchor_height: fs.anchor_height,
                        first_seen_height: h.height,
                    },
                );
                sighted_digests.insert(fs.claim_digest);
                // a committed digest leaves the deferral set — the INV-V4
                // exemption must not outlive the deferral it covered
                deferred_digests.remove(&fs.claim_digest);
            }
            // the deferred tail rides the exemption set; the digest stays
            // OUT of the table (the node keeps it out, so later bodies
            // re-present it as a fresh sighting — the ruled legal behavior)
            for fs in &o.deferred {
                deferred_digests.insert(fs.claim_digest);
            }
            claim_table.retain_in_window(h.height);
        }

        // Double-seal slash-replay accounting (2026-11-19 caliber fix): an effective
        // slash (total > 0) inserts (total, height) under the CURRENT height
        // under exactly one reason key, and `slash_double_seal` is the only
        // writer of both the maps — so one changed row here is exactly one
        // effective confiscation, and its new total is that event's atoms.
        // Both slash paths (validate_seal offenders above and the in-block
        // double-seal evidence inside advance_block_v03_duty) land here. Accumulated
        // over the replay this meets the SLASHING share of `burned` exactly
        // regardless of re-offenses (the maps themselves don't: a re-offense
        // replaces its row); the gate settlement below accounts for the rest.
        let (ev, atoms) = slash_row_diff(&slashed_before, &state.slashed);
        slashing_events_replayed += ev;
        slashing_atoms_replayed += atoms;
        let (ev, atoms) = slash_row_diff(&ds_before, &state.slashed_double_seal);
        slashing_events_replayed += ev;
        slashing_atoms_replayed += atoms;

        // stake-gate burn replay (2026-12-18 gate-face fix; activation-gated
        // — the duty-aware advance already applied it): at a gated height the
        // stake share pays only eligible, duty-compliant slices of the
        // budget and `budget - paid` BURNS into the same `burned` counter
        // the slashing invariant reads. The auditor recomputes that split
        // INDEPENDENTLY — the same public pieces the core composes (duty
        // roster draw, trailing-window compliance, floor pro-rata) over the
        // post-advance state, whose locked table and duty_log are exactly
        // the settlement inputs (settlement is the transition's last step:
        // nothing writes locked after it, and the settled duty_log holds
        // precisely the trailing window). A double-counted slash or an
        // inflated gate burn breaks the final two-component equality, and so
        // does any burned atom outside the two sources (a phantom burn
        // writer, or the dormant gov forfeit paths firing without their
        // activation). INV-V5 under window batching: the duty face the
        // advance scored is the batch outcome's duty_pairs (full-form first
        // sightings + in-window tabled references) — the burn-source SET is
        // unchanged, only its derivation.
        if tnet_core::v03::stake_gate_active_at(h.height) {
            let min_stake = tnet_core::v03::STAKE_GATE_MIN_STAKE;
            let window = tnet_core::v03::STAKE_GATE_WINDOW_W;
            let budget = coinbase_for(h.height).1;
            let eligible: Vec<([u8; 33], u64)> = state
                .locked
                .iter()
                .filter(|(_, &amt)| amt >= min_stake)
                .map(|(a, &amt)| (*a, amt))
                .collect();
            let drawn: std::collections::BTreeSet<[u8; 33]> =
                match tnet_core::committee::select_committee(
                    &state.locked,
                    &b.header.prev,
                    h.height,
                    tnet_core::v03::stake_gate_roster_size(eligible.len()),
                    min_stake,
                ) {
                    Ok(r) => r.into_iter().collect(),
                    Err(e) => {
                        findings.push(format!(
                            "block {}: stake-gate roster replay failed: {e} — replay stopped",
                            h.height
                        ));
                        break 'replay;
                    }
                };
            // (the settled duty_log already carries this block's entry —
            // drawn roster plus the vouched subset — so the compliance scan
            // below reads the same face the settlement scored; the entry's
            // drawn set must equal the independently drawn roster — a
            // tampered or misplaced roster corrupts exactly this component)
            match state.duty_log.get(&h.height) {
                Some(d) if d.drawn == drawn => {}
                _ => {
                    findings.push(format!(
                        "block {}: duty_log roster does not match the independently \
                         drawn committee — replay stopped",
                        h.height
                    ));
                    break 'replay;
                }
            }
            // VERIFIER REGIME (at/after the verify-committee pin): the
            // budget pays the vote work the PREVIOUS block recorded
            // (settle-at-h+1 — the pin height's own pending is empty, so it
            // burns the whole budget), then THIS block's votes compose the
            // next settle's pending, judged exactly as the core composes it:
            // valid-at-h votes (ok flag + height binding + v2 signature,
            // the shared seal_vote_valid_at), the VERIFIER_MIN_LOCK floor
            // over the post-advance locked table (the settle-time view),
            // the work-identity seen-set dedup, and the per-signer cap of 1.
            if tnet_core::v03::verify_committee_active_from(
                tnet_core::v03::VERIFY_COMMITTEE_ACTIVATION_HEIGHT,
                h.height,
            ) {
                if pending_draw_regime {
                    // Phase-2 weighted settle:
                    // the pending was composed at a committee height, so the
                    // budget splits by w_i × signed_i over the SETTLE-time
                    // locked table — this post-advance state, the same read
                    // that composes the next pending (one read point, no
                    // h/h+1 crossing). signed_i ∈ {0,1}: a row in the
                    // carried pending IS a signed=1 vote; the weight reads
                    // the signer's current locked face (a signer that
                    // unlocked between compose and settle simply weighs
                    // less/zero — the dust burns with the remainder).
                    // Parity: v03::verify_payout_weight /
                    // v03::verify_weighted_payout — ONE implementation with
                    // the node; paid + burned == budget holds inside it.
                    let mut weights: BTreeMap<[u8; 33], u64> = BTreeMap::new();
                    for addr in pending_verifier_pay.keys() {
                        let w = tnet_core::v03::verify_payout_weight(
                            state.locked.get(addr).copied().unwrap_or(0),
                        );
                        weights.insert(*addr, w);
                    }
                    let (_paid, burned) = tnet_core::v03::verify_weighted_payout(budget, &weights);
                    gate_burn_replayed += burned as u128;
                } else {
                let total_work: u64 = pending_verifier_pay.values().sum();
                let mut paid = 0u128;
                if total_work > 0 {
                    for w in pending_verifier_pay.values() {
                        paid += (budget as u128) * (*w as u128) / (total_work as u128);
                    }
                }
                gate_burn_replayed += budget as u128 - paid;
                }
                let mut seen: std::collections::BTreeSet<(
                    [u8; 33],
                    [u8; 32],
                    u64,
                    [u8; 33],
                    [u8; 32],
                )> = std::collections::BTreeSet::new();
                let mut work: BTreeMap<[u8; 33], u64> = BTreeMap::new();
                for v in &b.body.seal_votes {
                    if !tnet_core::v03::seal_vote_valid_at(v, h.height) {
                        continue;
                    }
                    let signer = tnet_core::v03::addr_bytes_of_pk(&v.pk);
                    // Admission floor: the fixed dial below
                    // the phase-1 pin AND at wholesale-legacy fallback heights
                    // (wholesale legacy), the carried ladder MIN_LOCK(h)
                    // elsewhere — parity: v03::min_lock_ladder_from_eligible
                    // above. The floor skip stays silent exactly like the
                    // shipped regime's (an inadmissible vote earns nothing
                    // and its slice burns with the floor dust).
                    // (pre-vintage armed heights ride the unfiltered
                    // era admission — no seat-math floor: the vintage
                    // door's unfiltered segment, parity with the node's
                    // legacy-face replay admission)
                    let floor = if fallback_height {
                        tnet_core::v03::VERIFIER_MIN_LOCK
                    } else {
                        min_lock
                    };
                    if !vintage_active && state.locked.get(&signer).copied().unwrap_or(0) < floor {
                        continue;
                    }
                    // Lock-age gate (phase-2 activation): a
                    // valid vote whose signer's stake has not aged
                    // LOCK_AGE_MIN blocks is inadmissible in the draw
                    // regime — the work set never sees it AND its presence
                    // in a draw-regime body surfaces as a finding (a
                    // signer that passes only while the gate is off must
                    // not ride an active-gate ledger). Fallback heights
                    // keep the wholesale-legacy face: no age gate there.
                    // Parity: tnet-core v03::lock_age_floor_ok — the gate's
                    // raw final arm (the pin/fallback gating is the replay's
                    // own regime flags, the same wholesale two-branch the
                    // gate's `_from` core encodes).
                    if draw_regime
                        && !fallback_height
                        && !vintage_active
                        && !tnet_core::v03::lock_age_floor_ok(&state, &signer, h.height)
                    {
                        findings.push(format!(
                            "block {}: seal-vote signer {} below the lock-age floor \
                             (LOCK_AGE_MIN = {}, the vote is inadmissible in the draw \
                             regime and earns nothing)",
                            h.height,
                            tnet_core::tx::hex(&signer),
                            tnet_core::v03::LOCK_AGE_MIN
                        ));
                        continue;
                    }
                    // Draw-regime admission faces (committee heights only —
                    // the wholesale-legacy fallback keeps
                    // the wholesale-legacy face with no age gate, no
                    // roster). Parity: the leaf face is tnet-core
                    // state_v03::eligible_status_ok_at (the status arm of
                    // the one eligible predicate — the draw-entry /
                    // vote-admission double reject), the roster is the
                    // replay's own select_committee face drawn above. The
                    // STATUS leaf arms WHOLESALE at the dispute pin exactly
                    // as the canonical eligible predicate arms it: below it
                    // a suspended signer's vote stays admissible (the pure
                    // threshold regime), never a false finding. The
                    // not-drawn face is draw-regime law, not a leaf — it
                    // stays armed at every committee height.
                    if committee_regime {
                        if dispute_regime
                            && !tnet_core::state_v03::eligible_status_ok_at(
                                &signer,
                                h.height,
                                &suspended_until,
                                &blacklist,
                            )
                        {
                            findings.push(format!(
                                "block {}: seal-vote signer {} is suspended or blacklisted — \
                                 the dispute regime rejects the vote at admission",
                                h.height,
                                tnet_core::tx::hex(&signer)
                            ));
                            continue;
                        }
                        if !committee_drawn.contains(&signer) {
                            findings.push(format!(
                                "block {}: seal-vote signer {} was not drawn by the committee \
                                 (N = {}) — a draw-regime body may only carry drawn votes, the \
                                 vote earns nothing",
                                h.height,
                                tnet_core::tx::hex(&signer),
                                committee_n
                            ));
                            continue;
                        }
                    }
                    if !seen.insert((signer, v.seed, v.nonce, v.miner, v.prompt_sha)) {
                        continue;
                    }
                    if work.contains_key(&signer) {
                        continue;
                    }
                    work.insert(signer, 1);
                }
                // ---- Q(h) quorum face ----
                // The block-validity gate scales with the DRAWN seats: the
                // drawn-admitted work set must reach Q(h). A shortfall is a
                // block the draw-regime transition would reject — the
                // replay stops there (the same posture as the core's own
                // quorum failure, which the advance above already enforces
                // at the shipped legacy floor). Fallback heights keep the
                // wholesale-legacy face (the core gate alone).
                if committee_regime && work.len() < committee_q {
                    findings.push(format!(
                        "block {}: verifier committee quorum not met: {} drawn-admitted votes, \
                         Q(h) = {} required for the N = {} committee — replay stopped",
                        h.height,
                        work.len(),
                        committee_q,
                        committee_n
                    ));
                    break 'replay;
                }
                // vintage-era block-validity gate: the era binaries'
                // admission contract — the constant-2 floor over the
                // unfiltered first-come set (the same floor the node's
                // replay judge reads under the vintage door)
                if vintage_active && work.len() < tnet_core::v03::VERIFY_SEAL_QUORUM {
                    findings.push(format!(
                        "block {}: verifier quorum not met (era floor): {} valid votes, \
                         {} required — replay stopped",
                        h.height,
                        work.len(),
                        tnet_core::v03::VERIFY_SEAL_QUORUM
                    ));
                    break 'replay;
                }
                // ---- miss ladder face ----
                // drawn-but-not-signed is the attendance miss; the window-20
                // history (STAKE_GATE_WINDOW_W — the same window the core's
                // miss-log prune walks) keeps the trigger determination:
                // three windowed misses trigger the suspension from the draw
                // AND the vote admission (the leaf maps the eligible table
                // filters through), plus the flat 1-VIDI burn. Parity: the
                // duration derivation (the lifetime trigger-count doubling,
                // per the go-live thresholds ruling) and the fine are the
                // shared pure faces
                // v03::suspension_duration_for_triggers /
                // v03::verify_miss_fine_atoms — the same faces the core's
                // own miss writer consumes, so node and auditor run ONE
                // derivation. The fine is
                // BALANCE-ONLY (the balance-only fine ruling: locked stake and
                // unlocking entries are never a fine source), and the
                // suspension write is punishing-only (never shortens an
                // active entry — the core write's max face).
                if committee_regime {
                    let missing: Vec<[u8; 33]> = committee_drawn
                        .iter()
                        .filter(|a| !work.contains_key(*a))
                        .copied()
                        .collect();
                    for addr in missing {
                        miss_events_replayed += 1;
                        let log = miss_log.entry(addr).or_default();
                        log.push(h.height);
                        log.retain(|&mh| {
                            h.height.saturating_sub(mh) < tnet_core::v03::STAKE_GATE_WINDOW_W
                        });
                        // the trigger determination is UNCHANGED (three
                        // misses within the 20-block window); the duration
                        // maps the LIFETIME trigger count (per the go-live
                        // thresholds ruling): one checked increment at this
                        // single write point, never reset by any window or
                        // regime change, so the re-arm doubles per lifetime
                        // trigger — overflow fails closed, never wraps.
                        if log.len() >= tnet_core::v03::MISS_TRIGGER_COUNT {
                            let c = trigger_count.entry(addr).or_insert(0);
                            *c = (*c)
                                .checked_add(1)
                                .expect("lifetime trigger count overflow (fail-closed)");
                            let dur =
                                tnet_core::v03::suspension_duration_for_triggers(*c);
                            let until = h.height.saturating_add(dur);
                            let cur = suspended_until.get(&addr).copied().unwrap_or(0);
                            if until > cur {
                                suspended_until.insert(addr, until);
                            }
                            suspensions_replayed += 1;
                            // the fine reads the BALANCE ONLY (the
                            // balance-only fine ruling) —
                            // locked stake and unlocking entries are
                            // untouched by the ladder
                            let bal = state.balances.get(&addr).copied().unwrap_or(0);
                            miss_fine_replayed +=
                                tnet_core::v03::verify_miss_fine_atoms(bal) as u128;
                        }
                    }
                }
                // ---- dispute detection face ----
                // Drawn signers splitting ok/not-ok on one work identity is
                // the auto-detected dispute (zero new tx, bit-exact
                // recomputation means honest legs never split). The block
                // itself stands (the Q majority already judged it — the
                // dispute never blocks a block); the split rides the carry
                // into the next height's expanded adjudication. Both faces
                // of the scan require the same admission the vote loop
                // enforces (valid well-formed face bound to this height,
                // drawn, admitted, floor, age) so an inadmissible vote
                // cannot conjure a dispute.
                if committee_regime && dispute_regime {
                    let mut split: BTreeMap<WorkIdentity, (BTreeSet<[u8; 33]>, BTreeSet<[u8; 33]>)> =
                        BTreeMap::new();
                    for v in &b.body.seal_votes {
                        if v.height != h.height {
                            continue;
                        }
                        if tnet_core::v03::seal_vote_well_formed(v).is_err() {
                            continue;
                        }
                        let signer = tnet_core::v03::addr_bytes_of_pk(&v.pk);
                        if !committee_drawn.contains(&signer)
                            || !tnet_core::state_v03::eligible_status_ok_at(
                                &signer,
                                h.height,
                                &suspended_until,
                                &blacklist,
                            )
                            || state.locked.get(&signer).copied().unwrap_or(0) < min_lock
                            || !tnet_core::v03::lock_age_floor_ok(&state, &signer, h.height)
                        {
                            continue;
                        }
                        let (ref mut ok_side, ref mut nok_side) =
                            split.entry((v.seed, v.nonce, v.miner, v.prompt_sha)).or_default();
                        if v.ok {
                            ok_side.insert(signer);
                        } else {
                            nok_side.insert(signer);
                        }
                    }
                    let disputed: Vec<(WorkIdentity, BTreeSet<[u8; 33]>, BTreeSet<[u8; 33]>)> =
                        split
                            .into_iter()
                            .filter(|(_, (o, n))| !o.is_empty() && !n.is_empty())
                            .map(|(identity, (o, n))| (identity, o, n))
                            .collect();
                    if !disputed.is_empty() {
                        dispute_identities_replayed += disputed.len() as u64;
                        dispute_carry = Some(DisputeCarry {
                            disputed_height: h.height,
                            base_n: committee_n,
                            disputes: disputed.len() as u64,
                            faces: disputed,
                        });
                    }
                    // ---- equivocation evidence face ----
                    // ONE key signing TWO conflicting faces for one work
                    // identity is the equivocation evidence the challenge
                    // channel convicts on (full + blacklist at the dispute
                    // pin, bps 10000 replacing the 10% face). The auditor
                    // reports the evidence; it never invents a conviction —
                    // the challenge tx and its witness majority stay the
                    // penalty's owners.
                    let mut eq_seen: BTreeMap<([u8; 33], WorkIdentity), (bool, [u8; 32], [u8; 32])> =
                        BTreeMap::new();
                    for v in &b.body.seal_votes {
                        let key = (
                            tnet_core::v03::addr_bytes_of_pk(&v.pk),
                            (v.seed, v.nonce, v.miner, v.prompt_sha),
                        );
                        let face = (v.ok, v.logits_digest, v.pow_digest);
                        match eq_seen.get(&key) {
                            Some(prev) if *prev != face => {
                                findings.push(format!(
                                    "block {}: seal-vote equivocation evidence: signer {} signed \
                                     conflicting faces for one work identity — the challenge \
                                     channel owns the penalty (full + blacklist at the dispute pin)",
                                    h.height,
                                    tnet_core::tx::hex(&key.0)
                                ));
                            }
                            _ => {
                                eq_seen.insert(key, face);
                            }
                        }
                    }
                }
                // ---- adjudication face ----
                // The carry from the previous height adjudicates at THIS
                // height's expanded panel: the panel's valid RIDE ballots
                // give the verdict — the core binds the adjudicator
                // ballots to the RIDE height, the disputed height plus one
                // (the votes ride h+1's seal segment;
                // state_v03::run_expanded_adjudication_from derives
                // ride_height = disputed_height.checked_add(1) and
                // v03::adjudication_verdict_from counts only ballots with
                // v.height == ride_height), so the mirror counts a ballot
                // under the same rule and the ballots bound to the
                // disputed height itself (the standing faces) never ride
                // the panel. Q' = quorum_for(n_prime) gates on the EXPANDED
                // nominal size (v03::expanded_adjudication_size, capped 9) —
                // the same committee_n the draw expanded with — never on the
                // seats actually drawn: a shrunken eligible table leaves the
                // panel below Q' and the round FAILS OPEN (Unresolved, no
                // penalty, better to let a wrongdoer pass than
                // punish without full evidence), exactly as the core round
                // does. A reached verdict judges
                // the previous height's losing side: first offense pays
                // bps 5000 + one strike, a struck signer pays the full face
                // and enters the blacklist. The expected confiscations are
                // checked against the transition's own slash rows — a
                // verdict the transition did not execute is a finding (the
                // same-window discipline, made audible).
                if committee_regime {
                    if let Some(carry) = adjudicating {
                        // the core's own ride derivation; the checked add
                        // cannot fail over a realized ledger (this walk
                        // itself stands at the ride height) — fail closed
                        // if the invariant ever breaks
                        let ride_height = carry
                            .disputed_height
                            .checked_add(1)
                            .expect("adjudication ride height overflow (fail-closed)");
                        for (identity, ok_set, nok_set) in &carry.faces {
                            let mut panel_ok: BTreeSet<[u8; 33]> = BTreeSet::new();
                            let mut panel_nok: BTreeSet<[u8; 33]> = BTreeSet::new();
                            for v in &b.body.seal_votes {
                                if v.height != ride_height
                                    || (v.seed, v.nonce, v.miner, v.prompt_sha) != *identity
                                    || tnet_core::v03::seal_vote_well_formed(v).is_err()
                                {
                                    continue;
                                }
                                let signer = tnet_core::v03::addr_bytes_of_pk(&v.pk);
                                if !committee_drawn.contains(&signer) {
                                    continue;
                                }
                                if v.ok {
                                    panel_ok.insert(signer);
                                } else {
                                    panel_nok.insert(signer);
                                }
                            }
                            // a panel signer on both sides is its own
                            // equivocation — the vote counts on neither side
                            for double in panel_ok.intersection(&panel_nok).copied().collect::<Vec<_>>() {
                                panel_ok.remove(&double);
                                panel_nok.remove(&double);
                            }
                            // the fail-open gate, the core's exact
                            // verdict condition
                            // (v03::adjudication_verdict_from): Q' =
                            // quorum_for(n_prime) over the EXPANDED nominal
                            // size — the very committee_n this draw expanded
                            // to through v03::expanded_adjudication_size
                            // (single-sourced at the draw above) — never the
                            // seats actually drawn. A shrunken eligible table
                            // caps the panel below Q' (3 eligible legs: N' =
                            // 8, Q' = 6 > any drawable panel), so the round
                            // answers Unresolved exactly as the core round
                            // does — fail-open, zero penalty. A
                            // winning side needs Q' AND the strict lead; a
                            // side at or above the panel total but below Q'
                            // (e.g. 3 vs 4 of a 7-ballot panel) is still
                            // Unresolved.
                            let q_prime = tnet_core::v03::quorum_for(committee_n);
                            let (ok_n, nok_n) = (panel_ok.len(), panel_nok.len());
                            if !(ok_n >= q_prime && ok_n > nok_n)
                                && !(nok_n >= q_prime && nok_n > ok_n)
                            {
                                adjudication_failopen_replayed += 1;
                                continue;
                            }
                            let ok_won = ok_n > nok_n;
                            // the judged minority: the disputed height's
                            // signers whose face lost the verdict
                            let losers = if ok_won { nok_set } else { ok_set };
                            for loser in losers {
                                let prior = strikes.get(loser).copied().unwrap_or(0);
                                let bps = tnet_core::v03::dispute_penalty_bps(prior);
                                let repeat = tnet_core::v03::dispute_repeats_offense(prior);
                                let bal = state.balances.get(loser).copied().unwrap_or(0);
                                let lkd = state.locked.get(loser).copied().unwrap_or(0);
                                let unl: u64 = state
                                    .unlocking
                                    .iter()
                                    .filter(|(a, _, _)| a == loser)
                                    .map(|(_, amt, _)| *amt)
                                    .sum();
                                // the confiscation basis x bps through the
                                // shared bps arithmetic (the only split
                                // arithmetic slash paths may use); a basis
                                // over u64 is corrupt state the transition
                                // refuses fail-closed — surfaced, never a
                                // guessed conviction
                                let atoms = match bal.checked_add(lkd).and_then(|t| t.checked_add(unl))
                                {
                                    Some(base) => u128::from(tnet_core::gov::apply_bps(base, bps)),
                                    None => {
                                        findings.push(format!(
                                            "block {}: dispute penalty base overflow for {} — \
                                             the transition must have refused this conviction",
                                            h.height,
                                            tnet_core::tx::hex(loser)
                                        ));
                                        0
                                    }
                                };
                                dispute_penalty_atoms_replayed += atoms;
                                strikes.insert(*loser, prior.saturating_add(1));
                                if repeat {
                                    blacklist.insert(*loser);
                                }
                                // the observed face: the transition must
                                // have confiscated from the loser at this
                                // height (either slashed map moved). TODO
                                // (parity pin): tighten to the exact atoms
                                // once the core's dispute-apply writer lands
                                // and the row shape is pinned.
                                let row_moved = |m: &BTreeMap<[u8; 33], (u64, u64)>,
                                                 before: &BTreeMap<[u8; 33], (u64, u64)>| {
                                    match (m.get(loser), before.get(loser)) {
                                        (Some((t, hh)), Some((t0, _))) => {
                                            *t != *t0 || *hh != h.height
                                        }
                                        (Some(_), None) => true,
                                        _ => false,
                                    }
                                };
                                if !row_moved(&state.slashed, &slashed_before)
                                    && !row_moved(&state.slashed_double_seal, &ds_before)
                                {
                                    findings.push(format!(
                                        "block {}: dispute verdict against {} ({} atoms at \
                                         bps {}, strike {}) not applied by the transition — \
                                         the draw regime requires the same-window executor",
                                        h.height,
                                        tnet_core::tx::hex(loser),
                                        atoms,
                                        bps,
                                        prior.saturating_add(1)
                                    ));
                                }
                            }
                        }
                    }
                }
                pending_verifier_pay = work;
                pending_draw_regime = committee_regime;
            } else {
            // compliance over the trailing window INCLUDING this block —
            // the same range the settlement scanned, under the rule
            // effective at THIS height (the participant-only pin retires
            // the never-sampled grace)
            let participant_only = tnet_core::v03::stake_gate_participant_only_active_from(
                tnet_core::v03::STAKE_GATE_PARTICIPANT_ONLY_HEIGHT,
                h.height,
            );
            let compliant: std::collections::BTreeSet<[u8; 33]> = eligible
                .iter()
                .filter(|(addr, _)| {
                    let (mut d, mut v, mut s) = (0u64, 0u64, 0u64);
                    for (_, duty) in state
                        .duty_log
                        .range(h.height.saturating_sub(window - 1)..=h.height)
                    {
                        if duty.drawn.contains(addr) {
                            d += 1;
                            if duty.vouched.contains(addr) {
                                v += 1;
                            }
                            // the duty writer fills `served` only at the
                            // credit gate, so the count stays deterministic
                            // at every replayed height (empty below 501)
                            if duty.served.contains(addr) {
                                s += 1;
                            }
                        }
                    }
                    // Two-branch shape, NOT a composite — identical
                    // rationale to the core settle: `d == 0 || formula`
                    // would vacuously pass a never-drawn member through the
                    // formula clause and the grace branch would silently
                    // survive its own retirement at the pin.
                    if participant_only {
                        d > 0
                            && (v + s) * tnet_core::v03::STAKE_GATE_NUM
                                >= d * tnet_core::v03::STAKE_GATE_DEN_QUAL
                    } else {
                        d == 0
                            || (v + s) * tnet_core::v03::STAKE_GATE_NUM
                                >= d * tnet_core::v03::STAKE_GATE_DEN_QUAL
                    }
                })
                .map(|(addr, _)| *addr)
                .collect();
            // floor pro-rata over the eligible AND compliant locked table —
            // the same integer expression the settlement pays, summed in
            // u128 (the core's checked u64 accumulation cannot exceed the
            // budget, so the two are bit-identical). The division is only
            // reached with a non-empty compliant set, and base sums its
            // eligible (>= min_stake) amounts, so base > 0 there.
            let base: u128 = eligible
                .iter()
                .filter(|(addr, _)| compliant.contains(addr))
                .map(|(_, amt)| *amt as u128)
                .sum();
            let mut paid = 0u128;
            for (addr, amt) in &eligible {
                if !compliant.contains(addr) {
                    continue;
                }
                paid += (budget as u128) * (*amt as u128) / base;
            }
            gate_burn_replayed += budget as u128 - paid;
            }
        }

        // ---- red lines ----
        // 70/30/0 per block: independent integer arithmetic over the emission
        // schedule — never a fixed-reward hardcode)
        let total = reward_at(h.height);
        let split = coinbase_for(h.height);
        if !split_is_7030(total, split, h.height) {
            // tripwire only: the v0.3 coinbase is height-derived, so a split
            // violation cannot desynchronize the replay — it would mean the
            // split authority itself broke the red line
            findings.push(format!(
                "block {} violates the 70/30/0 split (total {total}, got {:?})",
                h.height, split
            ));
        }
        supply_miner += split.0 as u128;
        supply_stake += split.1 as u128;
        // tips are miner fee income outside the coinbase (zero while fees are
        // fail-closed; tracked as a REPORTED field only — conservation-neutral
        // by the fee wiring: the payer debits the full fee, the tip re-enters
        // the miner from that same debit)
        for t in &b.body.txs {
            let w = tx_weight(t).unwrap_or(0);
            tips += t.fee.saturating_sub(h.base_fee.saturating_mul(w)) as u128;
        }
        // escrow identity per block: Σclaimed + outstanding + burned == Σcoinbase_miner
        if let Err(e) = state.escrow_conservation_v03() {
            findings.push(format!("block {}: {e} — replay stopped", h.height));
            break 'replay;
        }

        // advance cursors
        hashes.push(bh);
        miners.push(h.miner);
        prev = bh;
        height_max = h.height;
    }

    // ---- global supply conservation (every term explicit) ----
    // state must hold exactly what was minted. Per-term sources:
    //   balances/locked/unlocking/pool — escrow claims, the stake share and
    //     tips land here (tips cancel: full fee debited from the payer, tip
    //     re-credited from it); unlock maturity and slashes are
    //     zero-sum moves
    //   escrow outstanding / escrow_burned — still-attributed miner share
    //     (the per-block escrow identity above)
    //   burned — slashing confiscations (double-seal + equivocation)
    //     and, from the stake-gate activation height, the unbudgeted stake
    //     share: money destroyed OUT of balances/locked, kept on the
    //     identity as its own term (2026-11-18 audit-surface extension —
    //     previously buried in the aggregate sum and never reported)
    //   fee_pool / fee_burned_total — fee wiring (constant zero on a
    //     pre-activation chain; the h=1 header declares the ruleset)
    let outstanding: u128 = state
        .escrow
        .values()
        .flat_map(|v| v.iter())
        .map(|(_, a)| *a as u128)
        .sum();
    let unlocking: u128 = state.unlocking.iter().map(|(_, a, _)| *a as u128).sum();
    let balances_total: u128 = state.balances.values().map(|v| *v as u128).sum();
    let locked_total: u128 = state.locked.values().map(|v| *v as u128).sum();
    let burned_total: u128 = state.burned as u128;
    let state_total: u128 = balances_total
        + locked_total
        + unlocking
        + state.pool as u128
        + outstanding
        + state.escrow_burned as u128
        + burned_total
        + state.fee_pool as u128
        + state.fee_burned_total as u128;
    // tips are NOT supply: the fee wiring debits the
    // FULL fee from the payer, burns the base charge into fee_burned_total,
    // and re-credits the tip to the miner OUT OF that same debit (tnet-core
    // apply_tx) — a transfer that cancels inside state_total. With
    // fee_burned_total counted as its own state term above, the conserved
    // quantity is exactly Σcoinbase: state_total = (Σcoinbase − burn) + burn,
    // invariant under fees. The previous `+ tips` here reported a false
    // "supply conservation broken" of exactly Σtips on the first-ever ledger
    // carrying a paying tx (the 29-block drip ledger: gap 6,627 atoms, fee 21,573
    // = burn 14,946 + tip 6,627), while every tips=0 chain stayed green —
    // structurally invisible until fees activated inside a replayed ledger.
    let minted = supply_miner + supply_stake;
    if state_total != minted {
        findings.push(format!(
            "supply conservation broken: state {state_total} != minted {minted}"
        ));
    }
    // the burned counter must be exactly explained by its replayed
    // sources (2026-12-18 gate-face fix; slashing half: 2026-11-19 caliber
    // fix): (1) slashing — every effective slash (total > 0) inserts
    // (total, height) under its reason key, but the maps are INSERT/REPLACE
    // (one row per address): a re-offense overwrites its row, so the old
    // Σ-over-final-map check undercounted and flagged honest chains
    // (Σmap < burned) — the per-event accumulator is the sound pairing;
    // (2) the stake-gate settlement — from the gate activation height the
    // stake share pays only eligible, compliant slices and `budget - paid`
    // burns, recomputed independently per gated block in the loop above;
    // (3) the draw regime's miss fines — zero until a
    // draw-active height triggers the ladder, so the shipped two-term
    // identity is untouched.
    // The equality is exact in BOTH directions: a double-counted slash or
    // an inflated gate burn breaks it, and so does any burned atom outside
    // the sources (a phantom burn writer, or the dormant gov forfeit
    // paths firing without their activation). The final map sums stay in
    // the report as the recorded-state caliber (equal to the replayed
    // slashing totals exactly while no address re-offends).
    let recorded_rows_sum: u128 = state.slashed.values().map(|(t, _)| *t as u128).sum::<u128>()
        + state
            .slashed_double_seal
            .values()
            .map(|(t, _)| *t as u128)
            .sum::<u128>();
    if slashing_atoms_replayed + gate_burn_replayed + miss_fine_replayed != burned_total {
        findings.push(format!(
            "burned {burned_total} not explained by replayed events: \
             slashing {slashing_events_replayed} events / {slashing_atoms_replayed} atoms \
             + stake-gate {gate_burn_replayed} atoms \
             + miss fines {miss_fine_replayed} atoms \
             (recorded-state rows hold {recorded_rows_sum})"
        ));
    }
    let events_of =
        |m: &BTreeMap<[u8; 33], (u64, u64)>| -> Vec<SlashEvent> {
            m.iter()
                .map(|(a, (t, h))| SlashEvent {
                    addr: tnet_core::tx::hex(a),
                    total: *t,
                    height: *h,
                })
                .collect()
        };
    let slashed_events = events_of(&state.slashed);
    let slashed_ds_events = events_of(&state.slashed_double_seal);
    if supply_miner != state.coinbase_miner_total as u128 {
        findings.push(format!(
            "coinbase miner total drift: audit {supply_miner} != state {}",
            state.coinbase_miner_total
        ));
    }
    if supply_stake != state.coinbase_stake_total as u128 {
        findings.push(format!(
            "coinbase stake total drift: audit {supply_stake} != state {}",
            state.coinbase_stake_total
        ));
    }
    // escrow identity on the final state (also asserted per block above)
    if let Err(e) = state.escrow_conservation_v03() {
        findings.push(e);
    }
    let supply_miner_u = as_u64_or_flag(supply_miner, &mut findings, "supply_miner");
    let supply_stake_u = as_u64_or_flag(supply_stake, &mut findings, "supply_stake");
    let tips_u = as_u64_or_flag(tips, &mut findings, "tips");
    let escrow_outstanding: u64 = as_u64_or_flag(outstanding, &mut findings, "escrow_outstanding");
    let balances_u = as_u64_or_flag(balances_total, &mut findings, "balances_total");
    let locked_u = as_u64_or_flag(locked_total, &mut findings, "locked_total");
    let unlocking_u = as_u64_or_flag(unlocking, &mut findings, "unlocking_total");
    let pool_u = as_u64_or_flag(state.pool as u128, &mut findings, "pool");
    let slashing_u = as_u64_or_flag(burned_total, &mut findings, "slashing_burned");
    let fee_pool_u = as_u64_or_flag(state.fee_pool as u128, &mut findings, "fee_pool");
    let fee_burned_u = as_u64_or_flag(
        state.fee_burned_total as u128,
        &mut findings,
        "fee_burned_total",
    );
    let state_total_u = as_u64_or_flag(state_total, &mut findings, "state_total");
    let minted_u = as_u64_or_flag(minted, &mut findings, "minted_total");
    let slashing_atoms_replayed_u =
        as_u64_or_flag(slashing_atoms_replayed, &mut findings, "slashing_atoms_replayed");
    let gate_burn_replayed_u =
        as_u64_or_flag(gate_burn_replayed, &mut findings, "gate_burn_replayed");
    // the sentinel is unreachable through run_v03 (an empty ledger dies
    // before any report); 0 keeps the face total if that ever changes
    let eligible_min_observed_u = if eligible_min_observed == u64::MAX {
        0
    } else {
        eligible_min_observed
    };
    let miss_fine_replayed_u =
        as_u64_or_flag(miss_fine_replayed, &mut findings, "miss_fine_replayed");
    let dispute_penalty_atoms_u = as_u64_or_flag(
        dispute_penalty_atoms_replayed,
        &mut findings,
        "dispute_penalty_atoms_replayed",
    );

    ReportV03 {
        findings,
        height_max,
        supply_miner: supply_miner_u,
        supply_stake: supply_stake_u,
        tips: tips_u,
        escrow_claimed: state.escrow_claimed,
        escrow_outstanding,
        escrow_burned: state.escrow_burned,
        coinbase_miner_total: state.coinbase_miner_total,
        coinbase_stake_total: state.coinbase_stake_total,
        balances_total: balances_u,
        locked_total: locked_u,
        unlocking_total: unlocking_u,
        pool: pool_u,
        slashing_burned: slashing_u,
        fee_pool: fee_pool_u,
        fee_burned_total: fee_burned_u,
        state_total: state_total_u,
        minted_total: minted_u,
        slashed: slashed_events,
        slashed_double_seal: slashed_ds_events,
        slashing_events_replayed,
        slashing_atoms_replayed: slashing_atoms_replayed_u,
        gate_burn_replayed: gate_burn_replayed_u,
        min_lock_final: min_lock,
        eligible_min_observed: eligible_min_observed_u,
        fallback_blocks_replayed,
        draw_blocks_replayed,
        miss_events_replayed,
        suspensions_replayed,
        miss_fine_replayed: miss_fine_replayed_u,
        dispute_identities_replayed,
        adjudication_failopen_replayed,
        dispute_penalty_atoms_replayed: dispute_penalty_atoms_u,
        strikes_replayed: strikes.values().map(|&s| s as u64).sum(),
        blacklist_final: blacklist.len() as u64,
        suspended_until_final: suspended_until,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_arithmetic_is_exact() {
        // the audit's split check against the protocol constant
        assert_eq!(REWARD_ATOMS / 10 * 7, 350_000_000_000);
        assert_eq!(REWARD_ATOMS / 10 * 3, 150_000_000_000);
        assert_eq!(REWARD_ATOMS / 10 * 7 + REWARD_ATOMS / 10 * 3, REWARD_ATOMS);
    }

    #[test]
    fn retarget2_height_is_chain_constant() {
        assert_eq!(RETARGET2_HEIGHT, 1000);
    }

    /// The `--network` flag's audit-side semantics, pinned. The
    /// derivation is byte-exact the build formula, the build network accepts
    /// its own signatures, and ANY other network's derived context rejects
    /// them — the cross-network rejection, on the audit side.
    #[test]
    fn network_flag_derives_and_rejects_cross_network() {
        // the derivation is the build formula, byte-exact, evaluated on the
        // build's own network — derived rather than spelled so this drill
        // survives the next identity flip
        assert_eq!(
            audit_sig_ctx(tnet_core::keys::NETWORK).as_bytes(),
            &tnet_core::keys::CTX_V03,
            "--network <build network> must equal the build's own context"
        );
        // a build-network signature verifies under the matching audit network...
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, pk) = keys::keypair_from_seed(&seed);
        let msg = b"vidi/verify/network-flag probe";
        let sig = keys::sign(&sk, msg).unwrap();
        assert!(keys::verify_with_ctx(
            &pk,
            msg,
            &sig,
            audit_sig_ctx(tnet_core::keys::NETWORK).as_bytes()
        ));
        // ...and rejects under any OTHER network's derived context — the
        // paused testnet's among them
        assert!(!keys::verify_with_ctx(&pk, msg, &sig, audit_sig_ctx("vidi/demo").as_bytes()));
        assert!(!keys::verify_with_ctx(&pk, msg, &sig, audit_sig_ctx("vidi/test").as_bytes()));
        // the v0.2 face is network-independent (frozen, never derived)
        assert_eq!(keys::CTX_V02, b"vidi/test/v0.1/sig/v1");
    }
}

#[cfg(test)]
mod v03_audit_tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use tnet_core::keys;
    use tnet_core::v03::{
        addr_bytes_of_pk, assemble_block, encode_block_v03, seal_leaf, sign_seal, AssembleParams,
        BodyV03, SealV03, TxV03,
    };

    fn now_s() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    struct Fix {
        rows: Vec<(BlockV03, [u8; 32])>,
        jsonl: String,
    }

    /// Hand-built honest chain (no bundled fixtures): empty bodies except optional
    /// seals (same range 1..2, same root — duplicate-seal tests rely on that) and
    /// one send tx. 60s spacing keeps the v0.3 bits schedule at START_BITS; the
    /// all-zero pow_digest passes any v2 target; seeds are honestly recomputed
    /// from the envelope.
    fn build_chain(n: u64, seal_at: &[u64], tx_at: Option<(u64, u64)>) -> Fix {
        let seals: Vec<(u64, u64, u64)> = seal_at.iter().map(|h| (*h, 1, 2)).collect();
        build_chain_seals(n, &seals, tx_at)
    }

    /// Generalized fixture: each spec is (block height carrying the seal,
    /// first, last covered height). Every covered height is mined by `miner`
    /// in this fixture, so a seal's count is last-first+1. Several specs may
    /// share a block height (in-block multi-seal, e.g. double-seal evidence).
    fn build_chain_seals(n: u64, seals: &[(u64, u64, u64)], tx_at: Option<(u64, u64)>) -> Fix {
        let (sk_m, pk_m) = keys::keypair_from_seed(&[0x11u8; 32]);
        let miner = addr_bytes_of_pk(&pk_m);
        let (_sk_b, pk_b) = keys::keypair_from_seed(&[0x12u8; 32]);
        let miner_b = addr_bytes_of_pk(&pk_b);
        let base = now_s();
        let anchor = genesis_anchor().unwrap();
        let mut st = StateV03::default();
        let mut prev = anchor;
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        let mut rows: Vec<(BlockV03, [u8; 32])> = Vec::new();

        for h in 1..=n {
            let mut txs: Vec<TxV03> = Vec::new();
            if let Some((th, amt)) = tx_at {
                if th == h {
                    let mut t = TxV03 {
                        challenge: None,
                        htlc: None,
                        kind: tnet_core::v03::TX_KIND_SEND,
                        from: miner,
                        nonce: 0,
                        fee: 0,
                        to: miner_b,
                        amount: amt,
                        ops: vec![],
                        gov: None,
                        first_pk: Some(pk_m.clone()),
                        sig: Vec::new(),
                    };
                    let msg = tx_sign_msg(&t).unwrap();
                    t.sig = keys::sign_checked(&sk_m, &pk_m, &msg).unwrap();
                    txs.push(t);
                }
            }
            let mut body = BodyV03 {
                txs: txs.clone(),
                seals: vec![],
                vouches: vec![],
                service_vouches: vec![],
                seal_votes: Vec::new(),
            };
            let mut rels: Vec<SealRelease> = Vec::new();
            for &(_sh, sf, sl) in seals.iter().filter(|(sh, _, _)| *sh == h) {
                let (first, last) = (sf, sl);
                // covers heights first..=last (all mined by `miner` in this fixture)
                let leaves: Vec<[u8; 32]> = (first..=last)
                    .map(|hh| seal_leaf(hh, &hashes[hh as usize - 1]))
                    .collect();
                let root = merkle_root(&leaves);
                let mut s = SealV03 {
                    carries_pk: true,
                    miner,
                    first_height: first,
                    last_height: last,
                    count: (last - first + 1) as u32,
                    block_root: root,
                    pk: Some(pk_m.clone()),
                    sig: Vec::new(),
                };
                sign_seal(&sk_m, &pk_m, &mut s).unwrap();
                let (scount, ssig) = (s.count, s.sig.clone());
                body.seals.push(s);
                rels.push(SealRelease {
                    miner_addr: miner,
                    first,
                    last,
                    block_root: root,
                    registered_pk: Some(pk_m.clone()),
                    count: scount,
                    sig: ssig,
                });
            }
            // duty face for the harness advance: the same prev hash and
            // vouch signers the replay hands the transition (fixtures carry
            // no vouches — the face is fail-closed off — but the advance
            // must be the duty-aware one so gated heights settle honestly;
            // at pre-gate heights the values are ignored, byte-identical)
            let duty_pairs: Vec<([u8; 33], u64)> = body
                .vouches
                .iter()
                .map(|e| (*e.signer(), h.saturating_sub(1)))
                .collect();
            let state_root = if h % 50 == 0 {
                let mut scratch = st.clone();
                scratch
                    .advance_block_v03_duty(
                        h,
                        miner,
                        &txs,
                        0,
                        &rels,
                        &tnet_core::state_v03::BlockDuty {
                            prev_hash: prev,
                            vouches: &duty_pairs,
                            served: &[],
                            seal_votes: &body.seal_votes,
                        },
                    )
                    .unwrap();
                // the harness chain is PRE-ACTIVATION (base_fee 0 at h=1): its
                // checkpoint roots are the LEGACY derivation — exactly what a
                // pre-activation chain's headers pinned
                Some(state_root_v03_legacy(&scratch))
            } else {
                None
            };
            let ts = base + h * 60;
            // the bits schedule with real wall-clock ts: epoch 1 measures el =
            // ts(30) - ts_of(0)=0, which overshoots the ideal band -> -1 at h=31,
            // in-band afterwards. Follow the schedule exactly like an honest miner.
            let exp_bits = bits_for_height_v03(h, |hh| {
                if hh == 0 || hh > rows.len() as u64 {
                    0
                } else {
                    rows[(hh - 1) as usize].0.header.ts
                }
            });
            let params = AssembleParams {
                height: h,
                prev,
                ts,
                bits: exp_bits as u8,
                miner,
                state_root,
                base_fee: 0,
                fee_burned: 0,
            };
            let mut blk = assemble_block(&params, &body).unwrap();
            blk.header.unit.seed = pow_seed_v03(&blk.header, blk.header.unit.nonce).unwrap();
            let hash = block_hash_v03(&blk).unwrap();
            // harness lockstep advance (what an honest node's state would be)
            st.advance_block_v03_duty(
                h,
                miner,
                &txs,
                0,
                &rels,
                &tnet_core::state_v03::BlockDuty {
                    prev_hash: prev,
                    vouches: &duty_pairs,
                    served: &[],
                    seal_votes: &body.seal_votes,
                },
            )
            .unwrap();
            hashes.push(hash);
            rows.push((blk, hash));
            prev = hash;
        }

        let jsonl = rows
            .iter()
            .map(|(b, hash)| {
                let face = encode_block_v03(b).unwrap();
                serde_json::json!({
                    "hash": tnet_core::tx::hex(hash),
                    "face": tnet_core::tx::hex(&face),
                })
                .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n");

        Fix { rows, jsonl }
    }

    #[test]
    fn genesis_anchor_is_pinned() {
        // The state tree gained the GovParams leaves, so the genesis
        // header's state_root (the default-state root) moved the anchor.
        // The migration gate keeps THIS value:
        // genesis is h=0, always below the draw pin, so the TriggerCount
        // fifth leaf never folds into the anchor's feed — the pin is
        // draw-pin-invariant (the anchor the existing ledger's block 1
        // prev names is 6eb7f8a6).
        let want = "6eb7f8a6602e234e8c6d2ac5aa9d3aea2501dd8014fd9fcd9f1371d28d91ec36";
        assert_eq!(tnet_core::tx::hex(&genesis_anchor().unwrap()), want);
    }

    #[test]
    fn v03_clean_chain_with_seal_and_tx_audits_clean() {
        let fix = build_chain(8, &[5], Some((6, 100)));
        let rep = audit_v03(&fix.rows, tnet_core::keys::NETWORK);
        assert!(rep.findings.is_empty(), "findings: {:?}", rep.findings);
        assert_eq!(rep.height_max, 8);
        let sum_m: u64 = (1..=8u64).map(|h| coinbase_for(h).0).sum();
        let sum_s: u64 = (1..=8u64).map(|h| coinbase_for(h).1).sum();
        assert_eq!(rep.supply_miner, sum_m);
        assert_eq!(rep.supply_stake, sum_s);
        assert_eq!(rep.escrow_claimed, coinbase_for(1).0 + coinbase_for(2).0);
        assert_eq!(rep.escrow_burned, 0);
        assert_eq!(rep.coinbase_miner_total, sum_m);
        assert_eq!(rep.coinbase_stake_total, sum_s);
        // and the same chain through the ledger-row parse path
        let rows2 = parse_rows_v03(&fix.jsonl);
        assert_eq!(rows2.len(), 8);
        let rep2 = audit_v03(&rows2, tnet_core::keys::NETWORK);
        assert!(rep2.findings.is_empty(), "findings: {:?}", rep2.findings);
    }

    /// An h=1 base_fee that declares NO known ruleset is a
    /// typed finding, and the output label for such a chain (and for any
    /// ledger not starting at h=1) is "undetermined" — never a guess.
    #[test]
    fn unknown_h1_base_fee_is_a_typed_finding_and_label_is_undetermined() {
        let fix = build_chain(3, &[], None);
        // the h=1 base fee declares neither pre-activation (0) nor activated
        // (FEE_BASE_INITIAL) — the chain asserted a ruleset that does not exist
        let mut rows = fix.rows.clone();
        rows[0].0.header.base_fee = 50;
        let rep = audit_v03(&rows, tnet_core::keys::NETWORK);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.contains("declares no known fee ruleset")),
            "typed ruleset finding required: {:?}",
            rep.findings
        );
        // the label is honest: undetermined
        assert_eq!(fee_ruleset_label(&rows), "undetermined");
        // a ledger that does not start at h=1 is undetermined too (a
        // post-snapshot tail carries no h=1 declaration)
        let tail: Vec<(BlockV03, [u8; 32])> = fix.rows[2..].to_vec();
        assert_eq!(fee_ruleset_label(&tail), "undetermined");
        // determinate labels: an honest h=1=0 chain is pre-activation
        assert_eq!(fee_ruleset_label(&fix.rows), "pre-activation");
    }

    #[test]
    fn v03_escrow_burn_window_replays() {
        // seal releases 1..2 at h=5; heights 3..5 burn once age > W=64 (h=68..70);
        // heights 6..70 stay outstanding
        let fix = build_chain(70, &[5], None);
        let rep = audit_v03(&fix.rows, tnet_core::keys::NETWORK);
        assert!(rep.findings.is_empty(), "findings: {:?}", rep.findings);
        let burned: u64 = (3..=5u64).map(|h| coinbase_for(h).0).sum();
        assert_eq!(rep.escrow_burned, burned);
        assert_eq!(rep.escrow_claimed, coinbase_for(1).0 + coinbase_for(2).0);
        let outstanding: u64 = (6..=70u64).map(|h| coinbase_for(h).0).sum();
        assert_eq!(rep.escrow_outstanding, outstanding);
        assert_eq!(
            rep.escrow_claimed + rep.escrow_outstanding + rep.escrow_burned,
            rep.coinbase_miner_total
        );
        // height-50 state_root checkpoint was exercised and held (no findings)
        assert_eq!(rep.height_max, 70);
    }

    #[test]
    fn v03_split7030_red_line_arithmetic() {
        for h in [1u64, 2, 3, 49, 50, 129_599, 129_600, 129_601, 6_832_800, 6_962_399, 6_962_400, 6_962_401] {
            let total = reward_at(h);
            let (m, s) = coinbase_for(h);
            assert!(
                split_is_7030(total, (m, s), h),
                "h={h} split ({m},{s}) of {total}"
            );
            assert_eq!(m + s, total, "developer share must stay zero at h={h}");
        }
        assert!(
            !split_is_7030(100, (70, 29), 1),
            "a missing atom is a developer cut"
        );
        assert!(!split_is_7030(100, (71, 30), 1), "over-mint rejected");
        assert!(
            !split_is_7030(101, (71, 30), 1),
            "remainder clause: odd height pays stake"
        );
        assert!(
            split_is_7030(101, (70, 31), 1),
            "odd height: remainder to stake"
        );
        assert!(
            split_is_7030(101, (71, 30), 2),
            "even height: remainder to miner"
        );
    }

    /// A block carrying a GOV tx on an INACTIVE chain (the shipped
    /// GOV_ACTIVATION_HEIGHT=None) is rejected by the replay through the SAME
    /// tnet-core state gate the node runs — the finding carries the node's
    /// verbatim text, surfaced under this tool's `state advance failed`
    /// wrapper. The GOV tx is honestly formed (decode-valid, signed under the
    /// audit context, first_pk registration) so it REACHES the gate.
    #[test]
    fn v03_gov_tx_on_inactive_chain_is_rejected_with_the_node_verbatim() {
        let fix = build_chain(3, &[], None);
        let (sk_m, pk_m) = keys::keypair_from_seed(&[0x11u8; 32]);
        let miner = addr_bytes_of_pk(&pk_m);
        let mut gov = TxV03 {
            challenge: None,
            htlc: None,
            kind: tnet_core::v03::TX_KIND_GOV_PROPOSE,
            from: miner,
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: Some(tnet_core::v03::GovOp::Propose {
                param_id: 0,
                new_value: 1234,
            }),
            first_pk: Some(pk_m.clone()),
            sig: Vec::new(),
        };
        let msg = tx_sign_msg(&gov).unwrap();
        gov.sig = keys::sign_checked(&sk_m, &pk_m, &msg).unwrap();
        let (_, prev_hash) = fix.rows.last().unwrap();
        let base = now_s();
        let exp_bits = tnet_core::v03::bits_for_height_v03(4, |hh| {
            if hh == 0 || hh > fix.rows.len() as u64 {
                0
            } else {
                fix.rows[(hh - 1) as usize].0.header.ts
            }
        });
        let mut blk = assemble_block(
            &AssembleParams {
                height: 4,
                prev: *prev_hash,
                ts: base + 4 * 60,
                bits: exp_bits as u8,
                miner,
                state_root: None,
                base_fee: 0,
                fee_burned: 0,
            },
            &BodyV03 {
                seal_votes: Vec::new(),
                txs: vec![gov],
                seals: vec![],
                vouches: vec![],
                service_vouches: vec![],
            },
        )
        .unwrap();
        blk.header.unit.seed = pow_seed_v03(&blk.header, blk.header.unit.nonce).unwrap();
        let hash4 = block_hash_v03(&blk).unwrap();
        let mut rows = fix.rows.clone();
        rows.push((blk, hash4));
        let rep = audit_v03(&rows, tnet_core::keys::NETWORK);
        assert_eq!(rep.findings.len(), 1, "{:?}", rep.findings);
        // the node's own production text, verbatim, under this tool's wrapper
        assert_eq!(
            rep.findings[0],
            "block 4: state advance failed: gov txs are fail-closed to zero until \
             governance activates — replay stopped"
        );
        // the replay stopped AT the offending block
        assert_eq!(rep.height_max, 3);
    }

    #[test]
    fn v03_stored_hash_tamper_is_a_finding() {
        let fix = build_chain(3, &[], None);
        let mut lines: Vec<String> = fix.jsonl.lines().map(String::from).collect();
        let mut v: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
        let mut flipped = v["hash"].as_str().unwrap().to_string();
        let first = flipped.remove(0);
        flipped.insert(0, if first == '0' { '1' } else { '0' });
        v["hash"] = serde_json::Value::String(flipped);
        lines[1] = v.to_string();
        let rows = parse_rows_v03(&lines.join("\n"));
        let rep = audit_v03(&rows, tnet_core::keys::NETWORK);
        assert_eq!(rep.findings.len(), 1, "{:?}", rep.findings);
        assert!(
            rep.findings[0].contains("stored hash"),
            "{:?}",
            rep.findings
        );
        // the chain itself is fine — replay continued to the end
        assert_eq!(rep.height_max, 3);
    }

    #[test]
    fn v03_broken_genesis_anchor_is_a_finding() {
        let fix = build_chain(2, &[], None);
        let mut b1 = fix.rows[0].0.clone();
        b1.header.prev = [9u8; 32]; // not the genesis anchor
        b1.header.unit.seed = pow_seed_v03(&b1.header, b1.header.unit.nonce).unwrap();
        let hash1 = block_hash_v03(&b1).unwrap();
        let rows = vec![(b1, hash1), fix.rows[1].clone()];
        let rep = audit_v03(&rows, tnet_core::keys::NETWORK);
        assert_eq!(rep.findings.len(), 1, "{:?}", rep.findings);
        assert!(
            rep.findings[0].contains("prev-link broken"),
            "{:?}",
            rep.findings
        );
        assert_eq!(rep.height_max, 0, "replay stopped at block 1");
    }

    #[test]
    fn v03_bits_tamper_is_a_finding() {
        let fix = build_chain(3, &[], None);
        let mut b2 = fix.rows[1].0.clone();
        b2.header.bits = 5; // schedule says 4
        b2.header.unit.seed = pow_seed_v03(&b2.header, b2.header.unit.nonce).unwrap();
        let hash2 = block_hash_v03(&b2).unwrap();
        let rows = vec![fix.rows[0].clone(), (b2, hash2)];
        let rep = audit_v03(&rows, tnet_core::keys::NETWORK);
        assert_eq!(rep.findings.len(), 1, "{:?}", rep.findings);
        assert!(
            rep.findings[0].contains("bits mismatch"),
            "{:?}",
            rep.findings
        );
    }

    #[test]
    fn v03_duplicate_seal_is_rejected() {
        // the same seal (range 1..2, same root) appears again at h=7
        let fix = build_chain(7, &[5, 7], None);
        let rep = audit_v03(&fix.rows, tnet_core::keys::NETWORK);
        assert_eq!(rep.findings.len(), 1, "{:?}", rep.findings);
        assert!(
            rep.findings[0].contains("seal rejected") && rep.findings[0].contains("duplicate"),
            "{:?}",
            rep.findings
        );
        assert_eq!(rep.height_max, 6, "replay stopped at the offending block");
    }

    #[test]
    fn v03_double_seal_confiscation_is_surfaced() {
        // h=3: an honest seal releases the 1..2 miner share into the balance;
        // h=6: two in-block seals overlap at height 4 with DIFFERENT roots
        // (double-seal evidence) — the confiscation is a valid protocol move, so the
        // audit stays CLEAN while the burned side of the supply identity and
        // the event ledger must surface it exactly (2026-11-18 audit-surface
        // extension).
        let c = |h: u64| coinbase_for(h).0;
        let fund = c(1) + c(2); // balance at h=6 step 0 (locked = 0)
        let later = c(3) + c(4); // the block's own surviving release income
        let fix = build_chain_seals(8, &[(3, 1, 2), (6, 3, 4), (6, 4, 4)], None);
        let rep = audit_v03(&fix.rows, tnet_core::keys::NETWORK);
        assert!(rep.findings.is_empty(), "findings: {:?}", rep.findings);
        assert_eq!(rep.height_max, 8, "confiscation must not stop the replay");
        // burned side: exactly the balance as of the slash, one event, right
        // reason key, right height, right address
        assert_eq!(rep.slashing_burned, fund);
        assert!(rep.slashed.is_empty());
        assert_eq!(rep.slashed_double_seal.len(), 1);
        let ev = &rep.slashed_double_seal[0];
        assert_eq!(ev.total, fund);
        assert_eq!(ev.height, 6);
        let (_sk, pk_m) = keys::keypair_from_seed(&[0x11u8; 32]);
        assert_eq!(ev.addr, tnet_core::tx::hex(&addr_bytes_of_pk(&pk_m)));
        // the balance after h=6 is the block's own release income only
        assert_eq!(rep.balances_total, later);
        assert_eq!(rep.locked_total, 0);
        assert_eq!(rep.unlocking_total, 0);
        // the identity closes with the burn on it (fees are inactive here)
        assert_eq!(rep.state_total, rep.minted_total);
        assert_eq!(
            rep.state_total as u128,
            rep.balances_total as u128
                + rep.pool as u128
                + rep.escrow_outstanding as u128
                + rep.slashing_burned as u128,
            "zero locked/unlocking/fee terms on this fixture"
        );
        // the escrow identity is untouched by the confiscation
        assert_eq!(
            rep.escrow_claimed + rep.escrow_outstanding + rep.escrow_burned,
            rep.coinbase_miner_total
        );
    }

    #[test]
    fn v03_double_offense_replayed_caliber_counts_both_events() {
        // Same-address re-offense, in-block double-seal shape: h=6 confiscates the
        // 1..2 release income; the surviving 3..4 release re-funds the
        // balance; h=8 confiscates AGAIN. The reason map holds ONE row (the
        // replaced latest event) — the old Σ-map == burned self-check read
        // that as unexplained burn and flagged the honest chain; the replay
        // accumulator counts both events and meets burned exactly
        // (2026-11-19 caliber fix).
        let c = |h: u64| coinbase_for(h).0;
        let t1 = c(1) + c(2); // balance at the h=6 confiscation
        let t2 = c(3) + c(4); // h=6's surviving release re-funds; balance at h=8
        let fix = build_chain_seals(
            9,
            &[(3, 1, 2), (6, 3, 4), (6, 4, 4), (8, 5, 6), (8, 6, 6)],
            None,
        );
        let rep = audit_v03(&fix.rows, tnet_core::keys::NETWORK);
        assert!(
            rep.findings.is_empty(),
            "a re-offense must not be a finding: {:?}",
            rep.findings
        );
        assert_eq!(rep.height_max, 9, "confiscations must not stop the replay");
        // recorded-state caliber: one replaced row — the LATEST event only
        assert!(rep.slashed.is_empty());
        assert_eq!(rep.slashed_double_seal.len(), 1, "replace semantics: one row");
        assert_eq!(rep.slashed_double_seal[0].total, t2);
        assert_eq!(rep.slashed_double_seal[0].height, 8);
        // replayed caliber: BOTH events, and the sound invariant holds
        assert_eq!(rep.slashing_events_replayed, 2);
        assert_eq!(rep.slashing_atoms_replayed, t1 + t2);
        assert_eq!(rep.slashing_burned, t1 + t2);
        assert!(
            t2 < t1 + t2,
            "the map sum provably undercounts on this ledger (the old check's blind spot)"
        );
        // the supply identity closes with the burn on it
        assert_eq!(rep.state_total, rep.minted_total);
    }

    #[test]
    fn v03_cross_block_double_offense_replays_two_events() {
        // Cross-block double-seal shape (the 2026-11-18 incident), twice, same
        // address: a fully valid overlapping seal with a DIFFERENT root is
        // judged DoubleSeal against the recorded range (validate_seal
        // offenders slashed before the advance). h=5 confiscates the 1..2
        // release; the honest h=7 seal 4..6 re-funds; h=9 confiscates again.
        let c = |h: u64| coinbase_for(h).0;
        let t1 = c(1) + c(2); // balance at the h=5 confiscation
        let t2 = c(4) + c(5) + c(6); // h=7's honest release re-funds; balance at h=9
        let fix = build_chain_seals(
            10,
            &[(3, 1, 2), (5, 1, 3), (7, 4, 6), (9, 5, 7)],
            None,
        );
        let rep = audit_v03(&fix.rows, tnet_core::keys::NETWORK);
        assert!(
            rep.findings.is_empty(),
            "a re-offense must not be a finding: {:?}",
            rep.findings
        );
        assert_eq!(rep.height_max, 10, "confiscations must not stop the replay");
        // recorded-state caliber: one replaced row — the LATEST event only
        assert!(rep.slashed.is_empty());
        assert_eq!(rep.slashed_double_seal.len(), 1, "replace semantics: one row");
        assert_eq!(rep.slashed_double_seal[0].total, t2);
        assert_eq!(rep.slashed_double_seal[0].height, 9);
        // replayed caliber: BOTH events, and the sound invariant holds
        assert_eq!(rep.slashing_events_replayed, 2);
        assert_eq!(rep.slashing_atoms_replayed, t1 + t2);
        assert_eq!(rep.slashing_burned, t1 + t2);
        assert!(t2 < t1 + t2);
        assert_eq!(rep.state_total, rep.minted_total);
    }

    /// The stake gate (activation 250) pays only eligible, compliant slices
    /// and burns `budget - paid` into the same counter slashing writes. On
    /// this ledger nobody has locked stake, so every gated block burns its
    /// WHOLE 30% budget — the second `burned` writer — and no slashing
    /// happens anywhere: the two-component equality (slashing 0 + gate
    /// Σbudget == state.burned) must hold with the audit CLEAN end to end.
    /// The pre-gate invariant `slashing_atoms_replayed == burned` would
    /// false-flag exactly this honest ledger.
    #[test]
    fn v03_stake_gate_burn_audits_clean_without_slashing() {
        let fix = build_chain(252, &[], None);
        let rep = audit_v03(&fix.rows, tnet_core::keys::NETWORK);
        assert!(
            rep.findings.is_empty(),
            "a gated honest chain must audit clean: {:?}",
            rep.findings
        );
        assert_eq!(rep.height_max, 252);
        // no slashing anywhere; the state burned counter is pure gate burn
        assert!(rep.slashed.is_empty());
        assert!(rep.slashed_double_seal.is_empty());
        assert_eq!(rep.slashing_events_replayed, 0);
        assert_eq!(rep.slashing_atoms_replayed, 0);
        if tnet_core::v03::stake_gate_active_at(252) {
            let gate_budgets: u64 = (250..=252).map(|h| coinbase_for(h).1).sum();
            assert!(gate_budgets > 0, "the gate component must be present");
            assert_eq!(rep.slashing_burned, gate_budgets);
            // pre-gate heights carry the whole stake share into the pool instead
            let pre_gate_carry: u64 = (1..250).map(|h| coinbase_for(h).1).sum();
            assert_eq!(rep.pool, pre_gate_carry);
        } else {
            // shipped pre-activation world: no gate component anywhere — the
            // whole stake share of every height carries to the pool, nothing
            // burns, the honest chain still audits clean
            assert_eq!(rep.slashing_burned, 0);
            assert_eq!(rep.pool, (1..=252).map(|h| coinbase_for(h).1).sum::<u64>());
        }
        // the supply identity closes with the gate burn on it
        assert_eq!(rep.state_total, rep.minted_total);
    }

    /// The verifier threshold face on the SHIPPED pin
    /// world: all three redesign pins are None, so the carried floor stays
    /// the legacy dial at every height, the eligible count measures the
    /// pure threshold face of an empty-stake chain (zero at every height —
    /// nothing holds the 10-VIDI floor), and no height can fall back
    /// (the draw never activates). The faces must report exactly that
    /// legacy world and the audit must stay clean.
    #[test]
    fn v03_verifier_threshold_faces_stay_legacy_while_pins_ship_none() {
        let fix = build_chain(252, &[], None);
        let rep = audit_v03(&fix.rows, tnet_core::keys::NETWORK);
        assert!(
            rep.findings.is_empty(),
            "the threshold face must not disturb an honest chain: {:?}",
            rep.findings
        );
        assert_eq!(rep.height_max, 252);
        // the carried floor is the legacy dial end to end — the ladder is
        // pin-gated and never steps while VERIFIER_MIN_LOCK_HEIGHT ships None
        assert_eq!(rep.min_lock_final, tnet_core::v03::VERIFIER_MIN_LOCK);
        // the count ran from height 1 (eligible(h-1) of an empty locked
        // table is 0) and the minimum face records exactly that
        assert_eq!(rep.eligible_min_observed, 0);
        // no draw-active height ever walked, so no fallback was counted
        assert_eq!(rep.fallback_blocks_replayed, 0);
    }

    /// The same face over a chain that DOES hold stake above the legacy
    /// floor: 16 VIDI locked at h=249 (released by the h=248 seal, the
    /// staker-fixture shape at the phase-1 ladder's baseline amount). The
    /// eligible count sees the stake from h=251 on, yet the minimum face
    /// still reads 0 (the pre-lock heights dominate) and the carried floor
    /// still never leaves the legacy dial — the ladder is pin-gated even
    /// when the eligible set it would feed is non-empty. Clean audit,
    /// conservation intact.
    #[test]
    fn v03_verifier_threshold_counts_real_stake_without_stepping_the_ladder() {
        const LOCK: u64 = tnet_core::v03::VERIFIER_MIN_LOCK_BASE as u64;
        let (sk_m, pk_m) = keys::keypair_from_seed(&[0x11u8; 32]);
        let miner = addr_bytes_of_pk(&pk_m);
        let base = now_s();
        let anchor = genesis_anchor().unwrap();
        let mut st = StateV03::default();
        let mut prev = anchor;
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        let mut rows: Vec<(BlockV03, [u8; 32])> = Vec::new();
        for h in 1u64..=252 {
            let mut txs: Vec<TxV03> = Vec::new();
            if h == 249 {
                let mut t = TxV03 {
                    challenge: None,
                    htlc: None,
                    kind: tnet_core::v03::TX_KIND_LOCK,
                    from: miner,
                    nonce: 0,
                    fee: 0,
                    to: [0u8; 33],
                    amount: LOCK,
                    ops: vec![],
                    gov: None,
                    first_pk: Some(pk_m.clone()),
                    sig: Vec::new(),
                };
                let msg = tx_sign_msg(&t).unwrap();
                t.sig = keys::sign_checked(&sk_m, &pk_m, &msg).unwrap();
                txs.push(t);
            }
            let mut body = BodyV03 {
                txs: txs.clone(),
                seals: vec![],
                vouches: vec![],
                service_vouches: vec![],
                seal_votes: Vec::new(),
            };
            let mut rels: Vec<SealRelease> = Vec::new();
            if h == 248 {
                let first = 240u64;
                let last = 247u64;
                let leaves: Vec<[u8; 32]> = (first..=last)
                    .map(|hh| seal_leaf(hh, &hashes[hh as usize - 1]))
                    .collect();
                let root = merkle_root(&leaves);
                let mut s = SealV03 {
                    carries_pk: true,
                    miner,
                    first_height: first,
                    last_height: last,
                    count: (last - first + 1) as u32,
                    block_root: root,
                    pk: Some(pk_m.clone()),
                    sig: Vec::new(),
                };
                sign_seal(&sk_m, &pk_m, &mut s).unwrap();
                let (scount, ssig) = (s.count, s.sig.clone());
                body.seals.push(s);
                rels.push(SealRelease {
                    miner_addr: miner,
                    first,
                    last,
                    block_root: root,
                    registered_pk: Some(pk_m.clone()),
                    count: scount,
                    sig: ssig,
                });
            }
            let duty_pairs: Vec<([u8; 33], u64)> = body
                .vouches
                .iter()
                .map(|e| (*e.signer(), h.saturating_sub(1)))
                .collect();
            let state_root = if h % 50 == 0 {
                let mut scratch = st.clone();
                scratch
                    .advance_block_v03_duty(
                        h,
                        miner,
                        &txs,
                        0,
                        &rels,
                        &tnet_core::state_v03::BlockDuty {
                            prev_hash: prev,
                            vouches: &duty_pairs,
                            served: &[],
                            seal_votes: &body.seal_votes,
                        },
                    )
                    .unwrap();
                Some(state_root_v03_legacy(&scratch))
            } else {
                None
            };
            let ts = base + h * 60;
            let exp_bits = bits_for_height_v03(h, |hh| {
                if hh == 0 || hh > rows.len() as u64 {
                    0
                } else {
                    rows[(hh - 1) as usize].0.header.ts
                }
            });
            let params = AssembleParams {
                height: h,
                prev,
                ts,
                bits: exp_bits as u8,
                miner,
                state_root,
                base_fee: 0,
                fee_burned: 0,
            };
            let mut blk = assemble_block(&params, &body).unwrap();
            blk.header.unit.seed = pow_seed_v03(&blk.header, blk.header.unit.nonce).unwrap();
            let hash = block_hash_v03(&blk).unwrap();
            st.advance_block_v03_duty(
                h,
                miner,
                &txs,
                0,
                &rels,
                &tnet_core::state_v03::BlockDuty {
                    prev_hash: prev,
                    vouches: &duty_pairs,
                    served: &[],
                    seal_votes: &body.seal_votes,
                },
            )
            .unwrap();
            hashes.push(hash);
            rows.push((blk, hash));
            prev = hash;
        }
        let rep = audit_v03(&rows, tnet_core::keys::NETWORK);
        assert!(
            rep.findings.is_empty(),
            "a locked stake above the legacy floor must audit clean: {:?}",
            rep.findings
        );
        // the locked stake is really there (the state carries it)
        assert_eq!(rep.locked_total, LOCK);
        // eligible(h-1) is 1 from h=251 on, but the minimum face still
        // reads the pre-lock zero — and the ladder NEVER steps without its
        // phase-1 pin even though a non-empty eligible set exists to feed it
        assert_eq!(rep.min_lock_final, tnet_core::v03::VERIFIER_MIN_LOCK);
        assert_eq!(rep.eligible_min_observed, 0);
        assert_eq!(rep.fallback_blocks_replayed, 0);
    }

    /// Both `burned` writers on one ledger: the gate burns the whole budget
    /// at every gated height (no locked stake) AND a cross-block double-seal
    /// double-seal confiscation at h=251 slashes the miner's balance. The
    /// replayed components must sum EXACTLY to the state counter — the
    /// slashing atoms (one event: the 240..241 release income confiscated)
    /// plus the independently recomputed gate burn — with the audit clean.
    #[test]
    fn v03_gate_burn_and_slashing_sum_exactly() {
        let c = |h: u64| coinbase_for(h).0;
        // h=249 honestly releases the 240..241 income into the balance;
        // h=251 carries an overlapping seal with a DIFFERENT root
        // (cross-block evidence) — the confiscation takes exactly that
        // balance (locked stays zero on this fixture)
        let fund = c(240) + c(241);
        let fix = build_chain_seals(252, &[(249, 240, 241), (251, 240, 242)], None);
        let rep = audit_v03(&fix.rows, tnet_core::keys::NETWORK);
        assert!(
            rep.findings.is_empty(),
            "gate burn + one confiscation must audit clean: {:?}",
            rep.findings
        );
        assert_eq!(rep.height_max, 252, "confiscation must not stop the replay");
        // the slash: one event, exactly the confiscated balance
        assert!(rep.slashed.is_empty());
        assert_eq!(rep.slashed_double_seal.len(), 1);
        assert_eq!(rep.slashed_double_seal[0].total, fund);
        assert_eq!(rep.slashed_double_seal[0].height, 251);
        assert_eq!(rep.slashing_events_replayed, 1);
        assert_eq!(rep.slashing_atoms_replayed, fund);
        // the gate: the whole budget burns at every gated height (a gated
        // world); the shipped pre-activation world has no gate component and
        // the confiscation is the only burn writer
        let gate_burn: u64 = if tnet_core::v03::stake_gate_active_at(252) {
            (250..=252).map(|h| coinbase_for(h).1).sum()
        } else {
            0
        };
        // the sound invariant: BOTH components sum exactly to the counter
        assert_eq!(rep.slashing_atoms_replayed + gate_burn, rep.slashing_burned);
        if tnet_core::v03::stake_gate_active_at(252) {
            assert!(rep.slashing_burned > fund, "the gate component must be present");
        }
        // the supply identity closes with both burn sources on it
        assert_eq!(rep.state_total, rep.minted_total);
    }

    /// The gate components the empty-roster fixtures cannot exercise: ONE
    /// staker locks 2e9 before the activation, so every gated height draws a
    /// NON-EMPTY duty roster (the auditor pins the settled duty_log roster
    /// against its independent draw) and scores compliance over the trailing
    /// window. With vouches fail-closed off, the drawn staker is
    /// non-compliant (v=0 < drawn*3/4), so the WHOLE budget burns every
    /// gated height and the h=249 lock earns exactly one pre-gate share.
    #[test]
    fn v03_stake_gate_with_locked_staker_draws_and_pins_the_roster() {
        const LOCK: u64 = 2 * tnet_core::v03::STAKE_GATE_MIN_STAKE;
        let (sk_m, pk_m) = keys::keypair_from_seed(&[0x11u8; 32]);
        let miner = addr_bytes_of_pk(&pk_m);
        let base = now_s();
        let anchor = genesis_anchor().unwrap();
        let mut st = StateV03::default();
        let mut prev = anchor;
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        let mut rows: Vec<(BlockV03, [u8; 32])> = Vec::new();
        for h in 1u64..=252 {
            let mut txs: Vec<TxV03> = Vec::new();
            if h == 249 {
                // lock 2e9 INSIDE h=249 (txs apply before settlement, so the
                // pre-gate h=249 share pays pro-rata over the new stake)
                let mut t = TxV03 {
                    challenge: None,
                    htlc: None,
                    kind: tnet_core::v03::TX_KIND_LOCK,
                    from: miner,
                    nonce: 0,
                    fee: 0,
                    to: [0u8; 33],
                    amount: LOCK,
                    ops: vec![],
                    gov: None,
                    first_pk: Some(pk_m.clone()),
                    sig: Vec::new(),
                };
                let msg = tx_sign_msg(&t).unwrap();
                t.sig = keys::sign_checked(&sk_m, &pk_m, &msg).unwrap();
                txs.push(t);
            }
            let mut body = BodyV03 {
                txs: txs.clone(),
                seals: vec![],
                vouches: vec![],
                service_vouches: vec![],
                seal_votes: Vec::new(),
            };
            let mut rels: Vec<SealRelease> = Vec::new();
            if h == 248 {
                // one honest seal releases the 240..247 income into the
                // balance — the fund the h=249 lock draws from
                let first = 240u64;
                let last = 247u64;
                let leaves: Vec<[u8; 32]> = (first..=last)
                    .map(|hh| seal_leaf(hh, &hashes[hh as usize - 1]))
                    .collect();
                let root = merkle_root(&leaves);
                let mut s = SealV03 {
                    carries_pk: true,
                    miner,
                    first_height: first,
                    last_height: last,
                    count: (last - first + 1) as u32,
                    block_root: root,
                    pk: Some(pk_m.clone()),
                    sig: Vec::new(),
                };
                sign_seal(&sk_m, &pk_m, &mut s).unwrap();
                let (scount, ssig) = (s.count, s.sig.clone());
                body.seals.push(s);
                rels.push(SealRelease {
                    miner_addr: miner,
                    first,
                    last,
                    block_root: root,
                    registered_pk: Some(pk_m.clone()),
                    count: scount,
                    sig: ssig,
                });
            }
            let duty_pairs: Vec<([u8; 33], u64)> = body
                .vouches
                .iter()
                .map(|e| (*e.signer(), h.saturating_sub(1)))
                .collect();
            let state_root = if h % 50 == 0 {
                let mut scratch = st.clone();
                scratch
                    .advance_block_v03_duty(
                        h,
                        miner,
                        &txs,
                        0,
                        &rels,
                        &tnet_core::state_v03::BlockDuty {
                            prev_hash: prev,
                            vouches: &duty_pairs,
                            served: &[],
                            seal_votes: &body.seal_votes,
                        },
                    )
                    .unwrap();
                Some(state_root_v03_legacy(&scratch))
            } else {
                None
            };
            let ts = base + h * 60;
            let exp_bits = bits_for_height_v03(h, |hh| {
                if hh == 0 || hh > rows.len() as u64 {
                    0
                } else {
                    rows[(hh - 1) as usize].0.header.ts
                }
            });
            let params = AssembleParams {
                height: h,
                prev,
                ts,
                bits: exp_bits as u8,
                miner,
                state_root,
                base_fee: 0,
                fee_burned: 0,
            };
            let mut blk = assemble_block(&params, &body).unwrap();
            blk.header.unit.seed = pow_seed_v03(&blk.header, blk.header.unit.nonce).unwrap();
            let hash = block_hash_v03(&blk).unwrap();
            st.advance_block_v03_duty(
                h,
                miner,
                &txs,
                0,
                &rels,
                &tnet_core::state_v03::BlockDuty {
                    prev_hash: prev,
                    vouches: &duty_pairs,
                    served: &[],
                    seal_votes: &body.seal_votes,
                },
            )
            .unwrap();
            hashes.push(hash);
            rows.push((blk, hash));
            prev = hash;
        }
        let rep = audit_v03(&rows, tnet_core::keys::NETWORK);
        assert!(
            rep.findings.is_empty(),
            "a gated chain with a drawn (non-compliant) staker must audit clean: {:?}",
            rep.findings
        );
        assert_eq!(rep.height_max, 252);
        // the stake stays locked; the replayed slashing accumulator is zero
        assert_eq!(rep.locked_total, LOCK);
        assert_eq!(rep.slashing_events_replayed, 0);
        assert_eq!(rep.slashing_atoms_replayed, 0);
        // drawn (d>=1) with no vouches (v=0) is non-compliant: the whole
        // budget burns at every gated height — paid == 0. The shipped
        // pre-activation world has no duty face: every height pays the
        // sole-staker pro-rata share instead (the h=249 lock earns it from
        // 249 through 252)
        if tnet_core::v03::stake_gate_active_at(252) {
            let gate_budgets: u64 = (250..=252).map(|h| coinbase_for(h).1).sum();
            assert_eq!(rep.slashing_burned, gate_budgets);
            // the h=249 lock earned exactly one pre-gate pro-rata share (the
            // whole budget: sole staker); 1..=248 carried everything to the pool
            assert_eq!(rep.pool, (1..249).map(|h| coinbase_for(h).1).sum::<u64>());
            let released: u64 = (240..=247).map(|h| coinbase_for(h).0).sum();
            assert_eq!(rep.balances_total, released + coinbase_for(249).1 - LOCK);
        } else {
            assert_eq!(rep.slashing_burned, 0);
            assert_eq!(rep.pool, (1..249).map(|h| coinbase_for(h).1).sum::<u64>());
            let released: u64 = (240..=247).map(|h| coinbase_for(h).0).sum();
            let shares: u64 = (249..=252).map(|h| coinbase_for(h).1).sum();
            assert_eq!(rep.balances_total, released + shares - LOCK);
        }
        assert_eq!(rep.state_total, rep.minted_total);
    }

    /// The frozen legacy path keeps auditing real v0.2 blocks end-to-end: two
    /// hand-mined blocks (honest seed/prompt_sha/pow_digest formulas, a real
    /// target hit, a real ML-DSA-87 miner signature) replay clean.
    #[test]
    fn v02_legacy_ledger_still_audits_clean() {
        let (sk, pk) = keys::keypair_from_seed(&[0x5eu8; 32]);
        let miner_hex: String = {
            let d = Sha256::digest(&pk);
            d.iter().take(32).map(|x| format!("{x:02x}")).collect()
        };
        let tx_root_empty = tnet_core::stake::tx_root(&[]); // v0.2: sha256(b"") for empty txs
        let logits = "0".repeat(64);
        let base_ts = now_s() + 5;
        let mut state = tnet_core::stake::StakeState::default();
        let mut prev_hex = tnet_core::tx::hex(&tnet_core::GENESIS_PREV);
        let mut tip_h = 0u64;
        let mut tip_ts = 0u64;
        let mut lines: Vec<String> = Vec::new();

        for h in 1..=2u64 {
            let (cm, cs) = tnet_core::coinbase_split(tnet_core::REWARD_ATOMS, h);
            let ts = base_ts + h * 60;
            let seed = tnet_core::validate::pow_seed_test(&prev_hex, &miner_hex, 0, h).unwrap();
            let psha = tnet_core::validate::prompt_sha_of(&seed).unwrap();
            // hunt a target hit over toks (the cheap layer's only free variable:
            // it checks pow_digest formula consistency, not inference truth —
            // the GPU layer's job). check_target is not re-exported, so the
            // legacy validator itself is the oracle; a signature-length error
            // means the target check already passed.
            let mut found_pd: Option<String> = None;
            let mut toks = vec![0i64, 1, 2, 3];
            for t0 in 0..100_000i64 {
                toks[0] = t0;
                let pd = tnet_core::validate::pow_digest_of(&toks, &logits);
                let probe = tnet_core::Block {
                    height: h,
                    prev: prev_hex.clone(),
                    ts,
                    bits: 4,
                    unit: tnet_core::Unit {
                        seed: seed.clone(),
                        nonce: 0,
                        prompt_sha: psha.clone(),
                        toks: toks.clone(),
                        logits_digest: logits.clone(),
                        pow_digest: pd.clone(),
                    },
                    miner: miner_hex.clone(),
                    coinbase_miner: cm,
                    coinbase_stake: cs,
                    txs: vec![],
                    tx_root: tx_root_empty.clone(),
                    miner_pk: tnet_core::tx::hex(&pk),
                    sig: String::new(),
                };
                match tnet_core::validate::cheap(&probe, tip_h, &prev_hex, tip_ts, 4, ts, &state) {
                    Ok(_) => panic!("unsigned probe accepted"),
                    Err(e) if e.contains("sig length") => {
                        found_pd = Some(pd);
                        break;
                    }
                    Err(_) => continue,
                }
            }
            let pd = found_pd.unwrap_or_else(|| panic!("no v1 target hit found"));
            let mut b = tnet_core::Block {
                height: h,
                prev: prev_hex.clone(),
                ts,
                bits: 4,
                unit: tnet_core::Unit {
                    seed,
                    nonce: 0,
                    prompt_sha: psha,
                    toks,
                    logits_digest: logits.clone(),
                    pow_digest: pd,
                },
                miner: miner_hex.clone(),
                coinbase_miner: cm,
                coinbase_stake: cs,
                txs: vec![],
                tx_root: tx_root_empty.clone(),
                miner_pk: tnet_core::tx::hex(&pk),
                sig: String::new(),
            };
            // the paused v0.2 chain's signatures live under the FROZEN
            // context (validate::cheap verifies with verify_v02); the
            // pre-flip fixture only passed because CTX_V03 == CTX_V02 bytes
            // on the testnet build
            b.sig = tnet_core::tx::hex(
                &keys::sign_v02(
                    &sk,
                    tnet_core::canonical_block_without_sig(&b).as_bytes(),
                )
                .unwrap(),
            );
            state = tnet_core::validate::cheap(&b, tip_h, &prev_hex, tip_ts, 4, ts, &state)
                .unwrap_or_else(|e| panic!("v0.2 block {h} failed cheap: {e}"));
            let hash_hex = tnet_core::block_hash_hex(&b);
            let mut v = serde_json::to_value(&b).unwrap();
            v["hash"] = serde_json::Value::String(hash_hex.clone());
            lines.push(v.to_string());
            prev_hex = hash_hex;
            tip_h = h;
            tip_ts = ts;
        }

        let rows = parse_rows_v02(&lines.join("\n"));
        let rep = audit_v02(&rows);
        assert!(
            rep.findings.is_empty(),
            "legacy findings: {:?}",
            rep.findings
        );
        assert_eq!(rep.height_max, 2);
        assert_eq!(
            rep.supply_miner + rep.supply_stake,
            tnet_core::REWARD_ATOMS * 2
        );
    }

    // ---- draw/miss/dispute regime fixtures ----
    //
    // The seal-vote legs run the same shape as the shipped regime: a
    // funding seal releases the miner's income at h=100 (92..99 covered,
    // 280 VIDI), sends land the legs' stake at h=101, each leg locks at
    // its spec height, and from the verify pin (750) every voting leg
    // carries one honest ok face per height on the height's standard
    // identity (seed/prompt = the height byte, nonce = the height, miner =
    // the requesting miner). `extra_votes` appends additional faces
    // ((height, leg index, bound height, ok, identity height)) for the
    // dispute and equivocation fixtures — the bound height is the vote's
    // `height` field (what the counters read), the identity height names
    // the disputed work (nonce + seed/prompt tag); a ride ballot binds the
    // RIDE height (disputed + 1) while keeping the disputed
    // identity, exactly the core's adjudication-ballot convention.

    struct DrawLegSpec {
        key_tag: u8,
        lock_at: u64,
        amount: u64,
        vote_from: u64,
        vote_until: u64,
    }

    /// One honest seal vote signed through the ONE shared builder
    /// (keys::vr_sig_sign_v2, the v2 preimage) — the same face the legs
    /// produce on the wire. `bind_height` fills the vote's `height` field
    /// (what every counter reads); `identity_height` names the work the
    /// vote speaks about (nonce + seed/prompt tag) — equal values give the
    /// standing face, a bind one past the identity gives the core's
    /// ride-ballot convention. ok=false zeroes the result digests and toks
    /// exactly like the shared builder's rejection path.
    fn make_vote(
        sk: &[u8],
        pk: &[u8],
        miner: &[u8; 33],
        bind_height: u64,
        ok: bool,
        identity_height: u64,
    ) -> tnet_core::v03::SealVoteV03 {
        let identity_tag = (identity_height % 255 + 1) as u8;
        let mut v = tnet_core::v03::SealVoteV03 {
            pk: pk.to_vec(),
            seed: [identity_tag; 32],
            nonce: identity_height,
            height: bind_height,
            miner: *miner,
            ok,
            toks: if ok { [1, 2, 3, 4] } else { [0i64; 4] },
            logits_digest: if ok { [0xAAu8; 32] } else { [0u8; 32] },
            pow_digest: if ok { [0xBBu8; 32] } else { [0u8; 32] },
            prompt_sha: [identity_tag; 32],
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
        v.sig = keys::vr_sig_sign_v2(sk, &f, v.duration_ms).unwrap();
        v
    }

    #[allow(clippy::too_many_arguments)]
    fn build_draw_chain(
        n: u64,
        legs: &[DrawLegSpec],
        extra_votes: &[(u64, usize, u64, bool, u64)],
        suppress: &[(u64, usize)],
    ) -> Vec<(BlockV03, [u8; 32])> {
        let (sk_m, pk_m) = keys::keypair_from_seed(&[0x11u8; 32]);
        let miner = addr_bytes_of_pk(&pk_m);
        let leg_keys: Vec<(Vec<u8>, Vec<u8>)> = legs
            .iter()
            .map(|l| keys::keypair_from_seed(&[l.key_tag; 32]))
            .collect();
        let leg_addrs: Vec<[u8; 33]> = leg_keys
            .iter()
            .map(|(_, pk)| addr_bytes_of_pk(pk))
            .collect();
        let base = now_s();
        let anchor = genesis_anchor().unwrap();
        let mut st = StateV03::default();
        let mut prev = anchor;
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        let mut rows: Vec<(BlockV03, [u8; 32])> = Vec::new();
        for h in 1..=n {
            let mut txs: Vec<TxV03> = Vec::new();
            if h == 101 {
                for (i, leg) in legs.iter().enumerate() {
                    let mut t = TxV03 {
                        challenge: None,
                        htlc: None,
                        kind: tnet_core::v03::TX_KIND_SEND,
                        from: miner,
                        nonce: i as u64,
                        fee: 0,
                        to: leg_addrs[i],
                        amount: leg.amount,
                        ops: vec![],
                        gov: None,
                        first_pk: Some(pk_m.clone()),
                        sig: Vec::new(),
                    };
                    let msg = tx_sign_msg(&t).unwrap();
                    t.sig = keys::sign_checked(&sk_m, &pk_m, &msg).unwrap();
                    txs.push(t);
                }
            }
            for (i, leg) in legs.iter().enumerate() {
                if leg.lock_at == h {
                    let mut t = TxV03 {
                        challenge: None,
                        htlc: None,
                        kind: tnet_core::v03::TX_KIND_LOCK,
                        from: leg_addrs[i],
                        nonce: 0,
                        fee: 0,
                        to: [0u8; 33],
                        amount: leg.amount,
                        ops: vec![],
                        gov: None,
                        first_pk: Some(leg_keys[i].1.clone()),
                        sig: Vec::new(),
                    };
                    let msg = tx_sign_msg(&t).unwrap();
                    t.sig = keys::sign_checked(&leg_keys[i].0, &leg_keys[i].1, &msg).unwrap();
                    txs.push(t);
                }
            }
            let mut body = BodyV03 {
                txs: txs.clone(),
                seals: vec![],
                vouches: vec![],
                service_vouches: vec![],
                seal_votes: Vec::new(),
            };
            let mut rels: Vec<SealRelease> = Vec::new();
            if h == 100 {
                let (first, last) = (92u64, 99u64);
                let leaves: Vec<[u8; 32]> = (first..=last)
                    .map(|hh| seal_leaf(hh, &hashes[hh as usize - 1]))
                    .collect();
                let root = merkle_root(&leaves);
                let mut s = SealV03 {
                    carries_pk: true,
                    miner,
                    first_height: first,
                    last_height: last,
                    count: (last - first + 1) as u32,
                    block_root: root,
                    pk: Some(pk_m.clone()),
                    sig: Vec::new(),
                };
                sign_seal(&sk_m, &pk_m, &mut s).unwrap();
                let (scount, ssig) = (s.count, s.sig.clone());
                body.seals.push(s);
                rels.push(SealRelease {
                    miner_addr: miner,
                    first,
                    last,
                    block_root: root,
                    registered_pk: Some(pk_m.clone()),
                    count: scount,
                    sig: ssig,
                });
            }
            // standard votes: one honest ok face per voting leg from the
            // verify pin (votes fail closed below it)
            if h >= 750 {
                for (i, leg) in legs.iter().enumerate() {
                    if h >= leg.vote_from
                        && h <= leg.vote_until
                        && !suppress.iter().any(|(sh, si)| *sh == h && *si == i)
                    {
                        body.seal_votes.push(make_vote(
                            &leg_keys[i].0,
                            &leg_keys[i].1,
                            &miner,
                            h,
                            true,
                            h,
                        ));
                    }
                }
                for (_eh, leg_i, bind_h, ok, id_h) in
                    extra_votes.iter().filter(|(eh, ..)| *eh == h)
                {
                    body.seal_votes.push(make_vote(
                        &leg_keys[*leg_i].0,
                        &leg_keys[*leg_i].1,
                        &miner,
                        *bind_h,
                        *ok,
                        *id_h,
                    ));
                }
            }
            let duty_pairs: Vec<([u8; 33], u64)> = body
                .vouches
                .iter()
                .map(|e| (*e.signer(), h.saturating_sub(1)))
                .collect();
            let state_root = if h % 50 == 0 {
                let mut scratch = st.clone();
                scratch
                    .advance_block_v03_duty(
                        h,
                        miner,
                        &txs,
                        0,
                        &rels,
                        &tnet_core::state_v03::BlockDuty {
                            prev_hash: prev,
                            vouches: &duty_pairs,
                            served: &[],
                            seal_votes: &body.seal_votes,
                        },
                    )
                    .unwrap();
                Some(state_root_v03_legacy(&scratch))
            } else {
                None
            };
            let ts = base + h * 60;
            let exp_bits = bits_for_height_v03(h, |hh| {
                if hh == 0 || hh > rows.len() as u64 {
                    0
                } else {
                    rows[(hh - 1) as usize].0.header.ts
                }
            });
            let params = AssembleParams {
                height: h,
                prev,
                ts,
                bits: exp_bits as u8,
                miner,
                state_root,
                base_fee: 0,
                fee_burned: 0,
            };
            let mut blk = assemble_block(&params, &body).unwrap();
            blk.header.unit.seed = pow_seed_v03(&blk.header, blk.header.unit.nonce).unwrap();
            let hash = block_hash_v03(&blk).unwrap();
            st.advance_block_v03_duty(
                h,
                miner,
                &txs,
                0,
                &rels,
                &tnet_core::state_v03::BlockDuty {
                    prev_hash: prev,
                    vouches: &duty_pairs,
                    served: &[],
                    seal_votes: &body.seal_votes,
                },
            )
            .unwrap();
            hashes.push(hash);
            rows.push((blk, hash));
            prev = hash;
        }
        rows
    }

    /// The full draw regime on an honest three-leg chain: every committee
    /// height draws all three legs (the whole eligible table at N=3),
    /// every drawn leg votes, the Q gate passes, no misses, no disputes —
    /// the audit must be CLEAN with the draw face reporting exactly the
    /// committee heights, and conservation must close bit-identically with
    /// the legacy settle (equal weights 1:1:1 reduce to the work face).
    #[test]
    fn v03_draw_regime_clean_chain_audits_clean_with_committee_faces() {
        let leg = |tag: u8| DrawLegSpec {
            key_tag: tag,
            lock_at: 105,
            amount: 16_000_000_000,
            vote_from: 750,
            vote_until: 800,
        };
        let rows = build_draw_chain(800, &[leg(0x21), leg(0x22), leg(0x23)], &[], &[]);
        let rep = audit_v03_with_pins(
            &rows,
            tnet_core::keys::NETWORK,
            Some(760),
            Some(760),
            Some(780),
        );
        assert!(
            rep.findings.is_empty(),
            "a clean draw-regime chain must audit clean: {:?}",
            rep.findings
        );
        assert_eq!(rep.height_max, 800);
        // heights 760..=800 are committee heights: eligible = 3 (>= the
        // floor), no fallback, every height drawn and admitted
        assert_eq!(rep.draw_blocks_replayed, 41);
        assert_eq!(rep.fallback_blocks_replayed, 0);
        assert_eq!(rep.miss_events_replayed, 0);
        assert_eq!(rep.suspensions_replayed, 0);
        assert_eq!(rep.miss_fine_replayed, 0);
        assert_eq!(rep.dispute_identities_replayed, 0);
        assert_eq!(rep.adjudication_failopen_replayed, 0);
        assert_eq!(rep.dispute_penalty_atoms_replayed, 0);
        assert_eq!(rep.strikes_replayed, 0);
        assert_eq!(rep.blacklist_final, 0);
        // the ladder stepped once at 760 onto the 16-VIDI baseline and
        // never again (3 eligible << 50)
        assert_eq!(rep.min_lock_final, tnet_core::v03::VERIFIER_MIN_LOCK_BASE as u64);
        assert_eq!(rep.state_total, rep.minted_total);
    }

    /// Wholesale-legacy fallback: two eligible legs cannot fill the
    /// committee floor, so every draw-active height replays the pre-pin
    /// path — no draw face, no age gate (the legs locked at 740 are 20
    /// blocks short of LOCK_AGE_MIN at 760 and must be admitted anyway),
    /// no roster, audit clean.
    #[test]
    fn v03_draw_fallback_eligible_below_floor_replays_wholesale_legacy() {
        let leg = |tag: u8| DrawLegSpec {
            key_tag: tag,
            lock_at: 740,
            amount: 16_000_000_000,
            vote_from: 750,
            vote_until: 800,
        };
        let rows = build_draw_chain(800, &[leg(0x21), leg(0x22)], &[], &[]);
        let rep = audit_v03_with_pins(
            &rows,
            tnet_core::keys::NETWORK,
            Some(760),
            Some(760),
            Some(780),
        );
        assert!(
            rep.findings.is_empty(),
            "a fallback chain must audit clean: {:?}",
            rep.findings
        );
        assert_eq!(rep.height_max, 800);
        assert_eq!(rep.draw_blocks_replayed, 0);
        assert_eq!(rep.fallback_blocks_replayed, 41);
        assert_eq!(rep.miss_events_replayed, 0);
        // the ladder stepped onto the baseline at 760 even on fallback
        // heights (the phase-1 pin gates the ladder, not the draw pin)
        assert_eq!(rep.min_lock_final, tnet_core::v03::VERIFIER_MIN_LOCK_BASE as u64);
        assert_eq!(rep.state_total, rep.minted_total);
    }

    /// Drawn-only admission: with four eligible legs the committee is
    /// three, so the one undrawn leg's vote per committee height is a
    /// regime violation the auditor surfaces (and pays nothing). The three
    /// drawn legs satisfy Q, nobody misses, and the budget split closes
    /// bit-identically with the core (15 VIDI divides exactly by both 3
    /// and 4, so the work faces' paid sums agree).
    #[test]
    fn v03_draw_undrawn_vote_surfaces_as_a_finding_and_earns_nothing() {
        let leg = |tag: u8| DrawLegSpec {
            key_tag: tag,
            lock_at: 105,
            amount: 16_000_000_000,
            vote_from: 750,
            vote_until: 800,
        };
        let rows = build_draw_chain(800, &[leg(0x21), leg(0x22), leg(0x23), leg(0x24)], &[], &[]);
        let rep = audit_v03_with_pins(
            &rows,
            tnet_core::keys::NETWORK,
            Some(760),
            Some(760),
            Some(780),
        );
        // exactly one not-drawn finding per committee height (N=3 of 4
        // eligible: precisely one leg misses the draw each height)
        assert_eq!(
            rep.findings.len(),
            41,
            "draw_blocks {} fallback {} misses {} locked {} findings: {:?}",
            rep.draw_blocks_replayed,
            rep.fallback_blocks_replayed,
            rep.miss_events_replayed,
            rep.locked_total,
            rep.findings
        );
        assert!(
            rep.findings.iter().all(|f| f.contains("was not drawn")),
            "every finding must be the not-drawn face: {:?}",
            rep.findings
        );
        assert_eq!(rep.draw_blocks_replayed, 41);
        // the drawn legs all voted: no misses anywhere
        assert_eq!(rep.miss_events_replayed, 0);
        assert_eq!(rep.suspensions_replayed, 0);
        assert_eq!(rep.dispute_identities_replayed, 0);
    }

    /// The lifetime re-arm (the go-live thresholds ruling): leg 0x21 is
    /// drawn at every committee height 760..=770 and misses each. The
    /// ladder triggers at 762 (third windowed miss) and again at EVERY
    /// later committee height — below the dispute pin (780 here, past the
    /// chain end) the status leaves join neither the eligible count nor
    /// the draw table, so the suspension never removes the leg from the
    /// draw and the windowed streak keeps re-triggering the ladder: 9
    /// triggers, the duration doubling per LIFETIME trigger
    /// (D(1)..D(9) = 64, 128, 256, 512, 1024, 2048, 4096, 4096, 4096 —
    /// the cap from the seventh), the flat 1-VIDI fine each time. No
    /// fallback ever fires (eligible stays 3 below the dispute pin — the
    /// wholesale phase gates mean the miss ladder's suspension only gains
    /// count/draw consumers at the dispute pin). The fines are burns the
    /// shipped transition does not execute — the burned-identity finding
    /// names them (the same-window discipline, made audible).
    #[test]
    fn v03_miss_ladder_rearms_below_the_sleeping_dispute_pin() {
        let legs = vec![
            DrawLegSpec {
                key_tag: 0x21,
                lock_at: 105,
                amount: 16_000_000_000,
                vote_from: 750,
                vote_until: 759,
            },
            DrawLegSpec {
                key_tag: 0x22,
                lock_at: 105,
                amount: 16_000_000_000,
                vote_from: 750,
                vote_until: 770,
            },
            DrawLegSpec {
                key_tag: 0x23,
                lock_at: 105,
                amount: 16_000_000_000,
                vote_from: 750,
                vote_until: 770,
            },
        ];
        let rows = build_draw_chain(770, &legs, &[], &[]);
        let rep = audit_v03_with_pins(
            &rows,
            tnet_core::keys::NETWORK,
            Some(760),
            Some(760),
            Some(780),
        );
        assert_eq!(
            rep.draw_blocks_replayed, 11,
            "760..=770: the suspension joins neither count nor table below the dispute pin"
        );
        assert_eq!(
            rep.fallback_blocks_replayed, 0,
            "eligible stays 3 below the dispute pin - no wholesale reversion"
        );
        assert_eq!(rep.miss_events_replayed, 11, "the drawn leg misses every height");
        assert_eq!(
            rep.suspensions_replayed, 9,
            "first trigger at 762, then one re-arm per later committee height"
        );
        assert_eq!(rep.miss_fine_replayed, 9_000_000_000);
        assert_eq!(rep.dispute_identities_replayed, 0);
        // the lifetime book: each trigger's until is h + D(c) with c the
        // post-increment lifetime count, and every write exceeds the
        // previous one, so the punishing-only end-of-walk entry is the
        // LAST trigger's 770 + D(9) = 770 + 4096 = 4866
        let (_, pk) = tnet_core::keys::keypair_from_seed(&[0x21u8; 32]);
        let offender = addr_bytes_of_pk(&pk);
        assert_eq!(
            rep.suspended_until_final.get(&offender).copied(),
            Some(4_866),
            "770 + D(9): the last trigger's punishing-only lift height"
        );
        // the one finding is the unexplained fine burn (the transition
        // lacks the miss-fine writer — the auditor names it)
        assert_eq!(rep.findings.len(), 1, "{:?}", rep.findings);
        assert!(rep.findings[0].contains("not explained by replayed events"));
        assert!(rep.findings[0].contains("miss fines 9000000000 atoms"));
    }

    /// The lifetime-doubling parity face (per the go-live thresholds
    /// ruling): the same offender triggers suspension in TWO
    /// SEPARATE windows and the auditor's lift heights track the
    /// LIFETIME count — the first gap is D(1) = 64 blocks, the second
    /// (the first burst long aged out of the window, a fresh cycle that
    /// the old window-count ladder would have re-armed at the base 64)
    /// is D(2) = 128 blocks. Exactly the doubling the shared
    /// suspension_duration_for_triggers face gives the node's miss
    /// writer.
    #[test]
    fn v03_miss_ladder_second_lifetime_trigger_doubles() {
        let legs = vec![
            DrawLegSpec {
                key_tag: 0x21,
                lock_at: 105,
                amount: 16_000_000_000,
                vote_from: 750,
                vote_until: 800,
            },
            DrawLegSpec {
                key_tag: 0x22,
                lock_at: 105,
                amount: 16_000_000_000,
                vote_from: 750,
                vote_until: 800,
            },
            DrawLegSpec {
                key_tag: 0x23,
                lock_at: 105,
                amount: 16_000_000_000,
                vote_from: 750,
                vote_until: 800,
            },
        ];
        // the offender's votes are suppressed in two separated bursts:
        // 760..=762 (the first lifetime trigger lands at 762) and
        // 791..=793 (the second at 793 — the first burst aged out of the
        // window at 780..=782, so the WINDOW restarts at count 1 while
        // the LIFETIME count carries at 2)
        let suppress = vec![
            (760u64, 0usize),
            (761, 0),
            (762, 0),
            (791, 0),
            (792, 0),
            (793, 0),
        ];
        let (_, pk) = tnet_core::keys::keypair_from_seed(&[0x21u8; 32]);
        let offender = addr_bytes_of_pk(&pk);
        // walk 1 ends the chain right after the first trigger: the book
        // holds 762 + D(1) = 826 — the gap is exactly 64
        let rows1 = build_draw_chain(763, &legs, &[], &suppress);
        let rep1 = audit_v03_with_pins(
            &rows1,
            tnet_core::keys::NETWORK,
            Some(760),
            Some(760),
            None,
        );
        assert_eq!(
            rep1.suspensions_replayed, 1,
            "the first window's single trigger"
        );
        assert_eq!(
            rep1.suspended_until_final.get(&offender).copied(),
            Some(762 + 64),
            "gap 1 = D(1) = 64 blocks"
        );
        // walk 2 runs through the second burst: the punishing-only entry
        // moves to 793 + D(2) = 921 — the gap is exactly 128
        let rows2 = build_draw_chain(794, &legs, &[], &suppress);
        let rep2 = audit_v03_with_pins(
            &rows2,
            tnet_core::keys::NETWORK,
            Some(760),
            Some(760),
            None,
        );
        assert_eq!(
            rep2.suspensions_replayed, 2,
            "one trigger per separated window"
        );
        assert_eq!(rep2.miss_events_replayed, 6, "3 misses per burst");
        assert_eq!(rep2.miss_fine_replayed, 2_000_000_000);
        assert_eq!(
            rep2.suspended_until_final.get(&offender).copied(),
            Some(793 + 128),
            "gap 2 = D(2) = 128 blocks (the lifetime count carried across the window slide)"
        );
    }

    /// The weighted settle face: a 16/48/80-VIDI eligible
    /// set weighs 1:3:5, so each committee settle burns the floor dust the
    /// legacy work face pays out — the auditor's independent burn is 1
    /// atom per settle and the burned identity names exactly the 20-atom
    /// divergence against the shipped transition (the draw-settle writer
    /// rides the same window as the pin).
    #[test]
    fn v03_weighted_payout_diverges_from_the_legacy_settle_exactly() {
        let mk = |tag: u8, amount: u64| DrawLegSpec {
            key_tag: tag,
            lock_at: 105,
            amount,
            vote_from: 750,
            vote_until: 780,
        };
        let rows = build_draw_chain(
            780,
            &[
                mk(0x21, 16_000_000_000),
                mk(0x22, 48_000_000_000),
                mk(0x23, 80_000_000_000),
            ],
            &[],
            &[],
        );
        let rep = audit_v03_with_pins(
            &rows,
            tnet_core::keys::NETWORK,
            Some(760),
            Some(760),
            Some(780),
        );
        // committee heights 760..=780: pending composes draw-regime from
        // 760 on, settles 761..=780 weighted (20 settles)
        assert_eq!(rep.draw_blocks_replayed, 21);
        // the auditor's own burn face: the gate segment's all-burn (the
        // legs never vouch, so every gated height burns whole), the pin
        // height's empty-pending whole burn, and the weighted dust —
        // 1 atom per settle (weights 1:3:5 over the 15-VIDI budget)
        let gate_start = tnet_core::v03::STAKE_GATE_ACTIVATION_HEIGHT.unwrap();
        let gate_burn_expected: u64 = (gate_start..=749)
            .map(|h| coinbase_for(h).1)
            .sum::<u64>()
            + coinbase_for(750).1
            + 20;
        assert_eq!(rep.gate_burn_replayed, gate_burn_expected);
        assert_eq!(rep.findings.len(), 1, "{:?}", rep.findings);
        assert!(rep.findings[0].contains("not explained by replayed events"));
        // no misses, no disputes on this chain
        assert_eq!(rep.miss_events_replayed, 0);
        assert_eq!(rep.dispute_identities_replayed, 0);
    }

    /// Dispute face: at 782 leg 3 signs not-ok on the identity legs 1-2
    /// affirm — the split is detected (one disputed identity) and the carry
    /// expands 783's draw, but under the core's adjudication semantics the
    /// round cannot reach a verdict in this 3-leg world: N' =
    /// expanded_adjudication_size(3, 1) = 8 and Q' = quorum_for(8) = 6,
    /// while the shrunken eligible table draws at most the 3 legs — the
    /// panel rides 783 with 2 ok ballots, 2 < 6, and the round FAILS OPEN
    /// (Unresolved, nobody penalized, nothing struck, the audit
    /// stays clean). The condemn-at-quorum shape itself is pinned by the
    /// core's own verdict unit tests (adjudication_verdict_from at Q' = 6);
    /// the mirror's 3-leg world can never reach Q', so its faces here prove
    /// the fail-open parity, not the conviction path.
    #[test]
    fn v03_dispute_split_fails_open_below_the_expanded_quorum() {
        let leg = |tag: u8| DrawLegSpec {
            key_tag: tag,
            lock_at: 105,
            amount: 16_000_000_000,
            vote_from: 750,
            vote_until: 790,
        };
        let rows = build_draw_chain(
            790,
            &[leg(0x21), leg(0x22), leg(0x23)],
            // leg 3's nok face stands on the disputed identity at 782; the
            // panel's ok re-votes ride 783's segment bound to the RIDE
            // height while naming the disputed identity (the core's
            // adjudication-ballot convention)
            &[
                (782, 2, 782, false, 782),
                (783, 0, 783, true, 782),
                (783, 1, 783, true, 782),
            ],
            &[(782, 2)],
        );
        let rep = audit_v03_with_pins(
            &rows,
            tnet_core::keys::NETWORK,
            Some(760),
            Some(760),
            Some(780),
        );
        assert_eq!(rep.dispute_identities_replayed, 1);
        assert_eq!(rep.adjudication_failopen_replayed, 1);
        assert_eq!(rep.strikes_replayed, 0);
        assert_eq!(rep.blacklist_final, 0);
        assert_eq!(rep.dispute_penalty_atoms_replayed, 0);
        assert!(
            rep.findings.is_empty(),
            "fail-open must leave the audit clean: {:?}",
            rep.findings
        );
        // the split block itself stands (disputes never stop a block)
        assert_eq!(rep.height_max, 790);
        // leg 3 was drawn at 782 but its only face there is the nok vote,
        // which the distinct-valid-ok-key set correctly ignores — the
        // miss face's definition counts exactly that one attendance miss (window
        // count 1 < 3: no suspension rides on it)
        assert_eq!(rep.miss_events_replayed, 1);
        assert_eq!(rep.suspensions_replayed, 0);
    }

    /// Fail-open: the same split at 782, but the panel never
    /// re-votes at the disputed height — the adjudication round fails
    /// open (nobody is penalized, nothing is struck), and the audit stays
    /// clean.
    #[test]
    fn v03_dispute_adjudication_fails_open_when_the_quorum_is_unmet() {
        let leg = |tag: u8| DrawLegSpec {
            key_tag: tag,
            lock_at: 105,
            amount: 16_000_000_000,
            vote_from: 750,
            vote_until: 790,
        };
        let rows = build_draw_chain(
            790,
            &[leg(0x21), leg(0x22), leg(0x23)],
            // the nok face only — no ride ballots, the adjudication round
            // fails open
            &[(782, 2, 782, false, 782)],
            &[(782, 2)],
        );
        let rep = audit_v03_with_pins(
            &rows,
            tnet_core::keys::NETWORK,
            Some(760),
            Some(760),
            Some(780),
        );
        assert_eq!(rep.dispute_identities_replayed, 1);
        assert_eq!(rep.adjudication_failopen_replayed, 1);
        assert_eq!(rep.strikes_replayed, 0);
        assert_eq!(rep.dispute_penalty_atoms_replayed, 0);
        assert_eq!(rep.blacklist_final, 0);
        assert!(
            rep.findings.is_empty(),
            "fail-open must leave the audit clean: {:?}",
            rep.findings
        );
    }

    /// Degenerate-domain parity: the same 3-leg
    /// world with a UNANIMOUS panel — every drawn leg rides 783 with an ok
    /// ballot on the disputed identity — still fails open, because the
    /// drawn panel (3) can never reach the expanded nominal world's Q' =
    /// quorum_for(expanded_adjudication_size(3, 1)) = quorum_for(8) = 6.
    /// The mirror half asserts the replay answers Unresolved with zero
    /// penalties; the core half calls v03::adjudication_verdict_from on the
    /// very same ballot world (same three well-formed ride ballots, same
    /// panel set, same n_prime) and asserts the identical Unresolved face.
    /// Under the retired drawn-base rule (Q = quorum_for(3) = 2) this exact
    /// chain reached a verdict and condemned — the fixture pins that
    /// divergence shut on both sides of the seam.
    #[test]
    fn v03_degenerate_domain_mirror_and_core_fail_open_together() {
        let leg = |tag: u8| DrawLegSpec {
            key_tag: tag,
            lock_at: 105,
            amount: 16_000_000_000,
            vote_from: 750,
            vote_until: 790,
        };
        let rows = build_draw_chain(
            790,
            &[leg(0x21), leg(0x22), leg(0x23)],
            &[
                (782, 2, 782, false, 782),
                // the unanimous ride: all three legs bind 783 to the
                // disputed identity (the standard ok faces at 783 are
                // standing faces on 783's own identity and never ride)
                (783, 0, 783, true, 782),
                (783, 1, 783, true, 782),
                (783, 2, 783, true, 782),
            ],
            &[(782, 2)],
        );
        let rep = audit_v03_with_pins(
            &rows,
            tnet_core::keys::NETWORK,
            Some(760),
            Some(760),
            Some(780),
        );
        // the mirror half: unanimous 3-leg panel, still Unresolved
        assert_eq!(rep.dispute_identities_replayed, 1);
        assert_eq!(rep.adjudication_failopen_replayed, 1);
        assert_eq!(rep.strikes_replayed, 0);
        assert_eq!(rep.dispute_penalty_atoms_replayed, 0);
        assert_eq!(rep.blacklist_final, 0);
        assert!(
            rep.findings.is_empty(),
            "unanimous panel below Q' must still fail open: {:?}",
            rep.findings
        );

        // the core half: the same ballot world through the core's own
        // verdict face — 3-leg panel set, expanded nominal size 8, the
        // unanimous 3 ride ballots sit below Q' = 6 → Unresolved
        let disputed: u64 = 782;
        let ride = disputed + 1;
        let (sk_m, pk_m) = keys::keypair_from_seed(&[0x11u8; 32]);
        let miner = addr_bytes_of_pk(&pk_m);
        let mut panel = std::collections::BTreeSet::new();
        let mut ride_ballots = Vec::new();
        for tag in [0x21u8, 0x22, 0x23] {
            let (sk, pk) = keys::keypair_from_seed(&[tag; 32]);
            panel.insert(addr_bytes_of_pk(&pk));
            ride_ballots.push(make_vote(&sk, &pk, &miner, ride, true, disputed));
        }
        let n_prime = tnet_core::v03::expanded_adjudication_size(3, 1);
        assert_eq!(n_prime, 8, "2*3 + 2*1, the expansion the draw used");
        assert_eq!(
            tnet_core::v03::quorum_for(n_prime),
            6,
            "the expanded quorum a 3-leg drawable panel cannot reach"
        );
        // the retired drawn-base gate for contrast: quorum_for(3) = 2 would
        // have let this unanimous panel convict
        assert_eq!(tnet_core::v03::quorum_for(3), 2);
        let identity_tag = (disputed % 255 + 1) as u8;
        let identity = tnet_core::v03::SealWorkIdentity {
            seed: [identity_tag; 32],
            nonce: disputed,
            miner,
            prompt_sha: [identity_tag; 32],
        };
        assert_eq!(
            tnet_core::v03::adjudication_verdict_from(
                Some(780),
                &panel,
                n_prime,
                &ride_ballots,
                &identity,
                ride
            ),
            tnet_core::v03::AdjudicationVerdict::Unresolved,
            "the core round must fail open on the same ballots the mirror does"
        );
    }

    /// Equivocation evidence: leg 1 signs BOTH faces of one identity at
    /// 782. The auditor surfaces the evidence (the challenge channel owns
    /// the conviction) and the same split feeds the dispute carry — that
    /// part does not change. What changes under the core's adjudication
    /// semantics is the verdict: the panel's 2 ok ride ballots sit below
    /// Q' = quorum_for(expanded_adjudication_size(3, 1)) = 6, so the round
    /// FAILS OPEN — nobody is judged, nothing is struck, and the
    /// unapplied-penalty finding never exists.
    #[test]
    fn v03_equivocation_evidence_surfaces_and_feeds_the_dispute_carry() {
        let leg = |tag: u8| DrawLegSpec {
            key_tag: tag,
            lock_at: 105,
            amount: 16_000_000_000,
            vote_from: 750,
            vote_until: 790,
        };
        let rows = build_draw_chain(
            790,
            &[leg(0x21), leg(0x22), leg(0x23)],
            // leg 1's second face stands on the disputed identity at 782
            // (the equivocation evidence); the panel's ok re-votes ride 783
            // bound to the RIDE height, identity unchanged
            &[
                (782, 0, 782, false, 782),
                (783, 0, 783, true, 782),
                (783, 1, 783, true, 782),
            ],
            &[],
        );
        let rep = audit_v03_with_pins(
            &rows,
            tnet_core::keys::NETWORK,
            Some(760),
            Some(760),
            Some(780),
        );
        // the evidence face: the equivocation surfaces and the split feeds
        // the carry (the challenge channel owns the conviction)
        assert_eq!(rep.findings.len(), 1, "{:?}", rep.findings);
        assert!(
            rep.findings[0].contains("equivocation"),
            "{:?}",
            rep.findings
        );
        assert_eq!(rep.dispute_identities_replayed, 1);
        // the verdict face: 2 ok ballots < Q' = 6 — the round fails open,
        // zero penalties, no unapplied-penalty finding
        assert_eq!(rep.strikes_replayed, 0);
        assert_eq!(rep.adjudication_failopen_replayed, 1);
        assert_eq!(rep.dispute_penalty_atoms_replayed, 0);
    }
}

#[cfg(test)]
mod vouch_face_tests {
    use super::*;

    fn signed_vouch(sk: &[u8], pk: &[u8], target: [u8; 32]) -> VouchV03 {
        let mut v = VouchV03 {
            signer: tnet_core::v03::addr_bytes_of_pk(pk),
            block_hash: target,
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: vec![],
        };
        tnet_core::v03::sign_vouch(sk, pk, &mut v).expect("vouch sign");
        v
    }

    /// Deterministic fake spine tall enough for the K=8 window (the core
    /// `vouch_batch_tests` fixture shape): height h's hash is `bhash(h)`.
    fn bhash(h: u64) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0] = 0xB5;
        b[8..16].copy_from_slice(&h.to_le_bytes());
        b
    }

    fn spine_hashes(n: u64) -> Vec<[u8; 32]> {
        (1..=n).map(bhash).collect()
    }

    /// The audit commit discipline for one accepted batch-active block
    /// (mirror of audit_v03): the FORWARDED sightings install into the
    /// table + history (a committed digest leaves the deferral set — the
    /// exemption must not outlive the deferral), the DEFERRED tail rides
    /// the deferral set (the digest stays OUT of the table — legal
    /// re-presentation, the checker's own split), then the expired-anchor
    /// trim runs at EVERY batch-active commit.
    fn commit_block(
        table: &mut VouchClaimTableV03,
        sighted: &mut HashSet<[u8; 32]>,
        deferred_seen: &mut HashSet<[u8; 32]>,
        height: u64,
        verdict: &VouchFaceVerdict,
    ) {
        if let VouchFaceVerdict::Batch(o) = verdict {
            for fs in &o.first_sightings {
                table.insert(
                    fs.claim_digest,
                    VouchClaimRecordV03 {
                        signer: fs.signer,
                        anchor_hash: fs.anchor_hash,
                        anchor_height: fs.anchor_height,
                        first_seen_height: height,
                    },
                );
                sighted.insert(fs.claim_digest);
                deferred_seen.remove(&fs.claim_digest);
            }
            for fs in &o.deferred {
                deferred_seen.insert(fs.claim_digest);
            }
            table.retain_in_window(height);
        }
    }

    /// The auditor's vouch step — the node's OWN criteria set over
    /// the replay's registry and accepted-hash list, with the activation
    /// verdict injected (tests never lean on the shipped constant, which
    /// fired at Some(300) on 2026-12-18). Same refusals as the node, same
    /// texts; an inactive call is a no-op. Legacy face: the carried signers
    /// ride through the verdict unchanged.
    #[test]
    fn verify_vouch_face_matches_the_node_judgements() {
        let anchor = tnet_core::v03::genesis_anchor().expect("anchor");
        // two accepted blocks (h=1, h=2); the carrying height is 3
        let hashes: Vec<[u8; 32]> = vec![[1; 32], [2; 32]];
        let mut state = StateV03::default();
        let (sk, pk) = tnet_core::keys::keypair_from_seed(&[0x71u8; 32]);
        let (sk2, pk2) = tnet_core::keys::keypair_from_seed(&[0x72u8; 32]);
        // registry: signer 1 registered
        state
            .pubkeys
            .insert(tnet_core::v03::addr_bytes_of_pk(&pk), pk.clone());

        let table = VouchClaimTableV03::new();
        let sighted: HashSet<[u8; 32]> = HashSet::new();

        // legal: two signers over h-1 and h-2 (signer 2 registered too)
        state
            .pubkeys
            .insert(tnet_core::v03::addr_bytes_of_pk(&pk2), pk2.clone());
        let v1 = signed_vouch(&sk, &pk, [2; 32]); // h-1
        let v2 = signed_vouch(&sk2, &pk2, hashes[0]); // h-2 = block 1's hash
        match verify_vouch_face(
            &state,
            3,
            &[VouchEntryV03::Full(v1.clone()), VouchEntryV03::Full(v2.clone())],
            anchor,
            &hashes,
            true,
            None,
            &table,
            &sighted,
            &HashSet::new(),
        )
        .expect("legal face")
        {
            VouchFaceVerdict::Legacy(signers) => {
                assert_eq!(
                    signers,
                    vec![
                        tnet_core::v03::addr_bytes_of_pk(&pk),
                        tnet_core::v03::addr_bytes_of_pk(&pk2)
                    ]
                );
            }
            VouchFaceVerdict::Batch(_) => panic!("shipped gate: the legacy face must ride"),
        }
        // inactive: a no-op even for garbage faces (the caller's height gate
        // owns the refusal; this fn never sees those faces in the replay)
        let garbage = vec![VouchEntryV03::Full(signed_vouch(&sk, &pk, [9; 32]))];
        match verify_vouch_face(
            &state, 3, &garbage, anchor, &hashes, false, None, &table, &sighted, &HashSet::new(),
        )
        .expect("inactive is a no-op")
        {
            VouchFaceVerdict::Legacy(signers) => assert!(signers.is_empty()),
            VouchFaceVerdict::Batch(_) => panic!("inactive: no batch face"),
        }
        // tampered signature: the node's text, verbatim
        let mut bad = v1.clone();
        bad.sig[0] ^= 0x01;
        assert_eq!(
            verify_vouch_face(
                &state,
                3,
                &[VouchEntryV03::Full(bad)],
                anchor,
                &hashes,
                true,
                None,
                &table,
                &sighted,
                &HashSet::new()
            )
            .unwrap_err(),
            "vouch signature invalid"
        );
        // unregistered signer (fresh keypair, never registered)
        let (sk3, pk3) = tnet_core::keys::keypair_from_seed(&[0x73u8; 32]);
        let stranger = signed_vouch(&sk3, &pk3, [2; 32]);
        assert_eq!(
            verify_vouch_face(
                &state,
                3,
                &[VouchEntryV03::Full(stranger)],
                anchor,
                &hashes,
                true,
                None,
                &table,
                &sighted,
                &HashSet::new()
            )
            .unwrap_err(),
            "unregistered vouch signer"
        );
        // duplicate signer
        assert_eq!(
            verify_vouch_face(
                &state,
                3,
                &[VouchEntryV03::Full(v1.clone()), VouchEntryV03::Full(v1.clone())],
                anchor,
                &hashes,
                true,
                None,
                &table,
                &sighted,
                &HashSet::new()
            )
            .unwrap_err(),
            "duplicate vouch signer"
        );
        // outside the window (h-3 target: not anchor, not in the accepted list
        // at h-1/h-2)
        let stray = signed_vouch(&sk, &pk, [9; 32]);
        assert_eq!(
            verify_vouch_face(
                &state,
                3,
                &[VouchEntryV03::Full(stray)],
                anchor,
                &hashes,
                true,
                None,
                &table,
                &sighted,
                &HashSet::new()
            )
            .unwrap_err(),
            "vouch target not within the window"
        );
        // INV-V1 belt: a REF entry below the batch gate is the typed refusal
        // (decode refuses one there too — this is the belt under the decode)
        let ghost_ref = VouchEntryV03::Ref(tnet_core::v03::VouchRefV03 {
            signer: tnet_core::v03::addr_bytes_of_pk(&pk),
            anchor_hash: [2; 32],
            claim_digest: [0xEE; 32],
        });
        assert_eq!(
            verify_vouch_face(
                &state, 3, &[ghost_ref], anchor, &hashes, true, None, &table, &sighted, &HashSet::new()
            )
            .unwrap_err(),
            "reference entry before batch activation (fail-closed)"
        );
    }

    /// INV-V2 + seam #5 at an INJECTED batch activation: the full claim's
    /// credit never leaves (a, a+K] — the K-window walk refuses a ref at
    /// d=K+1 with the typed text — while every window body credits the
    /// signer (K credits total) and the duplicate full-form re-carry of the
    /// TABLED claim passes with ZERO new sightings (template-race
    /// tolerance).
    #[test]
    fn batch_window_credits_never_leave_the_window() {
        let anchor = tnet_core::v03::genesis_anchor().expect("anchor");
        let spine = spine_hashes(40);
        let mut state = StateV03::default();
        let (sk, pk) = tnet_core::keys::keypair_from_seed(&[0x74u8; 32]);
        let signer = tnet_core::v03::addr_bytes_of_pk(&pk);
        state.pubkeys.insert(signer, pk.clone());
        let mut table = VouchClaimTableV03::new();
        let mut sighted: HashSet<[u8; 32]> = HashSet::new();
        let mut deferred: HashSet<[u8; 32]> = HashSet::new();
        // the claim: anchored at h=10, first-sighted at h=11 (activation 11)
        let claim = signed_vouch(&sk, &pk, bhash(10));
        let digest = tnet_core::v03::claim_digest_of_full(&claim);
        let k = tnet_core::v03::VOUCH_BATCH_K;
        // first sighting: Ok, one duty pair (signer, anchor_height 10), one
        // sighting to commit
        let v = verify_vouch_face(
            &state,
            11,
            &[VouchEntryV03::Full(claim.clone())],
            anchor,
            &spine,
            true,
            Some(11),
            &table,
            &sighted,
            &HashSet::new(),
        )
        .expect("first sighting");
        match &v {
            VouchFaceVerdict::Batch(o) => {
                assert_eq!(o.duty_pairs, vec![(signer, 10)]);
                assert_eq!(o.first_sightings.len(), 1);
                assert_eq!(o.first_sightings[0].claim_digest, digest);
            }
            VouchFaceVerdict::Legacy(_) => panic!("batch face at an injected activation"),
        }
        commit_block(&mut table, &mut sighted, &mut deferred, 11, &v);
        // window bodies a+1..=a+K: the first sighting credits d=1, refs
        // credit d=2..=K-1, and the duplicate-Full re-carry takes the last
        // window slot — exactly K credits over K bodies, zero new sightings
        for h in 12..10 + k {
            let r = VouchEntryV03::Ref(tnet_core::v03::VouchRefV03 {
                signer,
                anchor_hash: bhash(10),
                claim_digest: digest,
            });
            let v = verify_vouch_face(
                &state, h, &[r], anchor, &spine, true, Some(11), &table, &sighted, &HashSet::new(),
            )
            .unwrap_or_else(|e| panic!("h={h}: in-window ref must pass: {e}"));
            match &v {
                VouchFaceVerdict::Batch(o) => {
                    assert_eq!(o.duty_pairs, vec![(signer, 10)], "h={h}: the credit");
                    assert!(
                        o.first_sightings.is_empty(),
                        "h={h}: refs never produce sightings"
                    );
                }
                VouchFaceVerdict::Legacy(_) => panic!("batch face at an injected activation"),
            }
            commit_block(&mut table, &mut sighted, &mut deferred, h, &v);
        }
        // the rebuilt table holds EXACTLY the node's first-sighting record
        // (same digest key, same signer/anchor/heights) — the replay and the
        // node commit identically
        let rec = table.get(&digest).expect("the record survives through d=K-1");
        assert_eq!(rec.signer, signer);
        assert_eq!(rec.anchor_hash, bhash(10));
        assert_eq!(rec.anchor_height, 10);
        assert_eq!(rec.first_seen_height, 11);
        assert!(sighted.contains(&digest));
        // the duplicate FULL re-carry at the last window block: tolerated,
        // zero seeds
        let v = verify_vouch_face(
            &state,
            10 + k,
            &[VouchEntryV03::Full(claim.clone())],
            anchor,
            &spine,
            true,
            Some(11),
            &table,
            &sighted,
            &HashSet::new(),
        )
        .expect("duplicate full of a TABLED claim is tolerated");
        match &v {
            VouchFaceVerdict::Batch(o) => {
                assert_eq!(o.duty_pairs, vec![(signer, 10)]);
                assert!(o.first_sightings.is_empty(), "zero seeds on the re-carry");
            }
            VouchFaceVerdict::Legacy(_) => panic!("batch face at an injected activation"),
        }
        // d = K+1: the window walk refuses BEFORE any table access — the
        // credit can never leave (a, a+K]
        let late_ref = VouchEntryV03::Ref(tnet_core::v03::VouchRefV03 {
            signer,
            anchor_hash: bhash(10),
            claim_digest: digest,
        });
        assert_eq!(
            verify_vouch_face(
                &state,
                11 + k,
                &[late_ref],
                anchor,
                &spine,
                true,
                Some(11),
                &table,
                &sighted,
                &HashSet::new()
            )
            .unwrap_err(),
            "claim anchor not within the K window"
        );
    }

    /// INV-V3 typed failures and the narrowed INV-V4: an unknown reference,
    /// a bound-signer violation and a bound-anchor violation are each the
    /// checker's typed text; an untabled full-form re-carry (digest carried
    /// earlier in the audit but never committed into the table) is the
    /// auditor's own finding.
    #[test]
    fn ref_resolution_failures_are_typed_findings() {
        let anchor = tnet_core::v03::genesis_anchor().expect("anchor");
        let spine = spine_hashes(40);
        let mut state = StateV03::default();
        let (sk, pk) = tnet_core::keys::keypair_from_seed(&[0x75u8; 32]);
        let signer = tnet_core::v03::addr_bytes_of_pk(&pk);
        state.pubkeys.insert(signer, pk.clone());
        let mut table = VouchClaimTableV03::new();
        let mut sighted: HashSet<[u8; 32]> = HashSet::new();
        let mut deferred: HashSet<[u8; 32]> = HashSet::new();
        // unknown reference: no first sighting ever committed
        let ghost = VouchEntryV03::Ref(tnet_core::v03::VouchRefV03 {
            signer,
            anchor_hash: bhash(10),
            claim_digest: [0xEE; 32],
        });
        assert_eq!(
            verify_vouch_face(
                &state, 12, &[ghost], anchor, &spine, true, Some(11), &table, &sighted, &HashSet::new()
            )
            .unwrap_err(),
            "claim reference unknown (no verified first sighting)"
        );
        // table the honest claim (first sighting at 11, commit)
        let claim = signed_vouch(&sk, &pk, bhash(10));
        let digest = tnet_core::v03::claim_digest_of_full(&claim);
        let v = verify_vouch_face(
            &state,
            11,
            &[VouchEntryV03::Full(claim)],
            anchor,
            &spine,
            true,
            Some(11),
            &table,
            &sighted,
            &HashSet::new(),
        )
        .expect("first sighting");
        commit_block(&mut table, &mut sighted, &mut deferred, 11, &v);
        // bound-signer violation: the honest digest under a DIFFERENT signer
        let (_sk2, pk2) = tnet_core::keys::keypair_from_seed(&[0x76u8; 32]);
        let stranger = tnet_core::v03::addr_bytes_of_pk(&pk2);
        let stolen = VouchEntryV03::Ref(tnet_core::v03::VouchRefV03 {
            signer: stranger,
            anchor_hash: bhash(10),
            claim_digest: digest,
        });
        assert_eq!(
            verify_vouch_face(
                &state, 12, &[stolen], anchor, &spine, true, Some(11), &table, &sighted, &HashSet::new()
            )
            .unwrap_err(),
            "claim reference signer mismatch (bound-signer violation)"
        );
        // bound-anchor violation: honest signer + digest, WRONG anchor
        let repointed = VouchEntryV03::Ref(tnet_core::v03::VouchRefV03 {
            signer,
            anchor_hash: bhash(9),
            claim_digest: digest,
        });
        assert_eq!(
            verify_vouch_face(
                &state, 12, &[repointed], anchor, &spine, true, Some(11), &table, &sighted, &HashSet::new()
            )
            .unwrap_err(),
            "claim reference anchor mismatch (bound-anchor violation)"
        );
        // narrowed INV-V4: the digest WAS carried earlier in this audit
        // (sighted) but is NOT in the table — the earlier carrier never
        // committed. The full-form re-carry rides on nothing: finding.
        let bare_table = VouchClaimTableV03::new();
        let mut sighted_only: HashSet<[u8; 32]> = HashSet::new();
        sighted_only.insert(digest);
        let claim2 = signed_vouch(&sk, &pk, bhash(10));
        assert_eq!(
            verify_vouch_face(
                &state,
                12,
                &[VouchEntryV03::Full(claim2)],
                anchor,
                &spine,
                true,
                Some(11),
                &bare_table,
                &sighted_only,
                &HashSet::new()
            )
            .unwrap_err(),
            "claim digest re-carried in full form without a verified first sighting \
             (untabled re-carry)"
        );
        // the deferral exemption (Phase 4): the SAME untabled re-carry is
        // LEGAL while the digest rides a deferral — the checker deferred it
        // earlier (zero seed, zero duty, out of the table) and every later
        // body re-presents it as a fresh sighting until it falls within the
        // cap. Exempted: no finding; the outcome is a normal first sighting.
        let mut deferred_only: HashSet<[u8; 32]> = HashSet::new();
        deferred_only.insert(digest);
        let claim3 = signed_vouch(&sk, &pk, bhash(10));
        let v = verify_vouch_face(
            &state,
            12,
            &[VouchEntryV03::Full(claim3)],
            anchor,
            &spine,
            true,
            Some(11),
            &bare_table,
            &HashSet::new(),
            &deferred_only,
        )
        .expect("a deferred re-presentation is legal, never a finding");
        match &v {
            VouchFaceVerdict::Batch(o) => {
                assert_eq!(o.duty_pairs, vec![(signer, 10)]);
                assert_eq!(o.first_sightings.len(), 1);
                assert_eq!(o.first_sightings[0].claim_digest, digest);
                // the split is live here: a 1-of-1 body defers nothing
                assert!(o.deferred.is_empty());
            }
            VouchFaceVerdict::Legacy(_) => panic!("batch face at an injected activation"),
        }
        // and the exemption dies with the deferral: committing the
        // re-presentation (it fell within the cap, the committee PASSed it)
        // moves the digest table+sighted and CLEARS it from the deferral
        // set — a later untabled re-carry of that digest finds again
        let mut bare_table2 = VouchClaimTableV03::new();
        let mut sighted2: HashSet<[u8; 32]> = HashSet::new();
        let claim5 = signed_vouch(&sk, &pk, bhash(10));
        let v2 = verify_vouch_face(
            &state,
            12,
            &[VouchEntryV03::Full(claim5)],
            anchor,
            &spine,
            true,
            Some(11),
            &bare_table2,
            &HashSet::new(),
            &deferred_only,
        )
        .expect("still exempt pre-commit");
        commit_block(&mut bare_table2, &mut sighted2, &mut deferred_only, 12, &v2);
        assert!(
            sighted2.contains(&digest),
            "the re-presented deferred claim committed"
        );
        assert!(
            !deferred_only.contains(&digest),
            "the exemption cleared at the commit point"
        );
        // the shipped gate fires at 300: sub-gate heights take the legacy
        // face and window, fired heights go batch-active with the K window
        assert_eq!(VOUCH_BATCH_ACTIVATION_HEIGHT, Some(300));
        for h in [0u64, 1, 299] {
            assert!(
                !tnet_core::v03::vouch_batch_active_at(h),
                "below-gate at h={h}"
            );
            assert_eq!(
                tnet_core::v03::vouch_window_at(h),
                tnet_core::v03::VOUCH_WINDOW
            );
        }
        for h in [300u64, 2500, u64::MAX] {
            assert!(
                tnet_core::v03::vouch_batch_active_at(h),
                "fired batch gate at h={h}"
            );
            assert_eq!(
                tnet_core::v03::vouch_window_at(h),
                tnet_core::v03::VOUCH_BATCH_K
            );
        }
    }

    /// CROSS-FACE PARITY at activation-fill size + the deferral replay
    /// lifecycle (the Phase 4 pin): a body of MAX_VOUCHES (17) fresh first
    /// sightings — the guaranteed >4-sighting case — splits EXACTLY like
    /// the checker's canonical statement (4 forwarded + 13 deferred), the
    /// duty pairs cover ONLY the forwarded subset, and the replay of the
    /// FOLLOWING body carrying the tail's first digest as a fresh sighting
    /// is legal (the INV-V4 exemption) with the digest committing at its
    /// forwarded sighting. The commit face mirrors audit_v03 exactly
    /// (commit_block).
    #[test]
    fn activation_fill_body_splits_and_deferred_re_presentation_commits() {
        let anchor = tnet_core::v03::genesis_anchor().expect("anchor");
        let spine = spine_hashes(40);
        let mut state = StateV03::default();
        let mut entries = Vec::new();
        let mut addrs = Vec::new();
        let mut digests = Vec::new();
        for i in 0..tnet_core::v03::MAX_VOUCHES {
            let (sk, pk) = tnet_core::keys::keypair_from_seed(&[0x90u8 + i as u8; 32]);
            let signer = tnet_core::v03::addr_bytes_of_pk(&pk);
            addrs.push(signer);
            state.pubkeys.insert(signer, pk.clone());
            let v = signed_vouch(&sk, &pk, bhash(10));
            digests.push(tnet_core::v03::claim_digest_of_full(&v));
            entries.push(VouchEntryV03::Full(v));
        }
        assert_eq!(entries.len(), 17, "the activation-fill body size");
        let mut table = VouchClaimTableV03::new();
        let mut sighted: HashSet<[u8; 32]> = HashSet::new();
        let mut deferred_seen: HashSet<[u8; 32]> = HashSet::new();
        // the fill body at h=12 (anchor 10, d=2): 4 forwarded, 13 deferred
        let v = verify_vouch_face(
            &state,
            12,
            &entries,
            anchor,
            &spine,
            true,
            Some(11),
            &table,
            &sighted,
            &deferred_seen,
        )
        .expect("the fill body resolves");
        match &v {
            VouchFaceVerdict::Batch(o) => {
                assert_eq!(
                    o.first_sightings.len(),
                    tnet_core::v03::VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST
                );
                assert_eq!(
                    o.deferred.len(),
                    17 - tnet_core::v03::VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST
                );
                assert_eq!(
                    o.duty_pairs.len(),
                    tnet_core::v03::VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
                    "duty is committee-backed or nothing"
                );
                // body order on both sides of the split
                assert_eq!(o.first_sightings[0].signer, addrs[0]);
                assert_eq!(
                    o.first_sightings[3].signer,
                    addrs[3],
                    "the fourth entry is the last forwarded one"
                );
                assert_eq!(o.deferred[0].claim_digest, digests[4]);
                assert_eq!(o.deferred[12].claim_digest, digests[16]);
            }
            VouchFaceVerdict::Legacy(_) => panic!("batch face at an injected activation"),
        }
        commit_block(&mut table, &mut sighted, &mut deferred_seen, 12, &v);
        assert_eq!(table.len(), 4, "only the forwarded subset installed");
        assert_eq!(sighted.len(), 4);
        assert_eq!(
            deferred_seen.len(),
            13,
            "the tail rides the exemption set"
        );
        // the NEXT body re-presents the tail's FIRST digest (the ruled legal
        // re-presentation): exempted, and it is now the body's only fresh
        // sighting — inside the cap, so it commits (the deferral state dies)
        let v2 = verify_vouch_face(
            &state,
            13,
            &[entries[4].clone()],
            anchor,
            &spine,
            true,
            Some(11),
            &table,
            &sighted,
            &deferred_seen,
        )
        .expect("the deferred re-presentation is legal");
        match &v2 {
            VouchFaceVerdict::Batch(o) => {
                assert_eq!(o.first_sightings.len(), 1);
                assert_eq!(o.first_sightings[0].claim_digest, digests[4]);
                assert!(o.deferred.is_empty());
            }
            VouchFaceVerdict::Legacy(_) => panic!("batch face at an injected activation"),
        }
        commit_block(&mut table, &mut sighted, &mut deferred_seen, 13, &v2);
        assert_eq!(table.len(), 5, "the re-presented claim committed");
        assert!(!deferred_seen.contains(&digests[4]), "exemption cleared");
        assert!(sighted.contains(&digests[4]));
    }
}
