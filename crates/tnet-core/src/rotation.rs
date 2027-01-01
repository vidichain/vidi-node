// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Ordering-seat ROTATION — a PURE consensus module with no node types
//! (the same placement rationale as committee.rs: one implementation for
//! every consumer; the bin-side wiring calls these faces).
//!
//! Owner pool-shape ruling (2026-12-31): the designation is an EQUAL-WEIGHT
//! uniform draw of ONE seat per rotation window over the qualified pool —
//! stake is deposit, never draw weight. The draw rides the proven committee
//! machine over unit weights (`select_committee` with every weight = 1), so
//! there is exactly one lottery implementation and no new crypto; the
//! integer discipline holds end to end.
//!
//! Determinism contract: same `(pool view, epoch-base header hash, epoch)`
//! -> the same designation, on every machine, forever. The draw seed is
//! `sha256(ROTATION_DOMAIN || epoch_base_header_hash || epoch_le)` — on-chain
//! data only (the retained block header at the window base), never
//! node-local RAM.
//!
//! Faces:
//! - the draw: `seat_locked_view` (the qualified pool), `seat_seed`,
//!   `designated_orderer`, `effective_designation` (skip ladder applied)
//! - timeout takeover: `seat_silent` (on-chain-timestamp silence judgment),
//!   `takeover_designation` (duty transfers to the next draw-order seat;
//!   cascade ends at the seed0 fallback; penalty accounting stays with the
//!   silent seat — a takeover is not a voluntary yield)
//! - the door: `producer_rule_admits` (typed refusal; the bin acceptance
//!   walk calls this BEFORE any state transition — a usurper chain is
//!   invalid, not merely competing)
//! - the gate: `seat_admissible` (exactly four typed registration refusals;
//!   NO liveness pre-filter — attendance cannot be known in advance, so the
//!   pool converges onto attendees emergently via the penalty ladder:
//!   dead-window skip -> three-strike removal. Admission is static;
//!   liveness is punitive.)
//! - the ladder: `epoch_is_dead` (header-only), `miss_ladder`,
//!   `slash_settle` (rides the existing `StateV03::slashed` map)
//! - handover transport: `merge_mempool_dump` (tip-anchored, size-capped,
//!   idempotent against the local pool ids; refusal must never block the
//!   boundary — liveness over completeness)
//! - topology: `validate_dial_orientation` (every dial edge orients at the
//!   one designated sink or a phonebook relay; the tip0 listener cycle is
//!   structurally unreachable)
//! - arming: `rotation_face_armed_at` (`None` pin = fail-closed at every
//!   height — a below-pin binary never activates the face)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::committee::select_committee;
use crate::hex_encode;
use crate::state_v03::StateV03;
use crate::v03::{tx_id_v03, TxV03};

// ---------------------------------------------------------------------------
// Constants (Phase 1: only the cadence/ladder proposals are fixed; the
// activation pin stays `None` — fail-closed — until the owner pin commit)
// ---------------------------------------------------------------------------

/// The rotation draw domain, distinct from the per-block committee domain:
/// sharing a domain would correlate the two draws on the same inputs.
pub const ROTATION_DOMAIN: &str = "vidi/mainnet/v0.3/rotation-seat/v1";

/// One rotation window = 5 heights (owner window-length ruling,
/// 2026-12-31: DECOUPLED from the checkpoint cadence — `v03::STATE_ROOT_EVERY`
/// stays 50 and no longer bounds the window). The draw seed binds to the
/// retained BLOCK header at the window base, never to a checkpoint header.
pub const ROTATION_EPOCH_BLOCKS: u64 = 5;

/// After this many consecutive dead epochs the designation skips to the
/// next draw (pure replay, zero messages).
pub const ROTATION_MISS_SKIP_EPOCHS: u64 = 1;

/// Cumulative-or-consecutive dead epochs (unexplained by honest duty
/// refusals) inside the rolling window that reach the confiscation rung.
pub const ROTATION_MISS_SLASH_EPOCHS: u64 = 3;

/// The deposit entry gate: a seat must lock at least this many atoms.
/// Deposit, never draw weight (owner ruling). Placeholder scale until the
/// pin commit pins the owner ruling.
pub const SEAT_MIN_STAKE: u64 = 1_000;

/// The deposit maturation window: a lock must be older than this many
/// heights before the seat is admitted (owner ruling placeholder; the face
/// is vacuous when 0).
pub const SEAT_MIN_LOCK_AGE: u64 = 100;

/// The timeout-takeover silence window (owner ruling 2026-12-31, proposal
/// 150): when `last header timestamp + T < candidate block timestamp` the
/// window's on-duty seat is deemed SILENT — the judgment rides on-chain
/// timestamps, never the local clock, so a stuck height cannot wedge the
/// chain waiting for a boundary that never arrives.
pub const ROTATION_TAKEOVER_SECS: u64 = 150;

/// The activation pin. `None` = the face is inert at EVERY height
/// (fail-closed constant semantics: a below-pin binary never activates
/// rotation; rollback = fleet downgrade, no chain surgery).
pub const ROTATION_ACTIVATION_HEIGHT: Option<u64> = None;

/// The shipped seed0 ordering identity — the fallback designation whenever
/// the registry is empty. Placeholder until the pin commit pins the real
/// seed0 address (owner ruling); every assertion of the family is
/// self-consistent against this constant.
pub const ROTATION_FALLBACK_SEAT: [u8; 33] = [
    0x01, 0x53, 0x45, 0x45, 0x44, 0x30, 0x46, 0x41, 0x4C, 0x4C, 0x42, 0x41, 0x43, 0x4B, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,
];

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// One ordering seat: the on-chain registry row
/// `addr -> (ordering_pk/endpoint, locked, locked_since, status)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatRow {
    /// The ordering public key publication (ML-DSA-87); empty = fail-closed
    /// at the gate.
    pub ordering_pk: Vec<u8>,
    /// The gossip/RPC endpoint binding, length-capped UTF-8 at the tx door.
    pub endpoint: String,
    /// The locked deposit. Deposit, never draw weight (owner ruling).
    pub locked_atoms: u64,
    /// The height the deposit locked at (maturation window face).
    pub locked_since_height: u64,
    /// The seat lifecycle state.
    pub status: SeatStatus,
}

/// The seat lifecycle. `Active` seats are pool-eligible; every other state
/// is excluded from the pool view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeatStatus {
    /// Registered, deposit matured, in the pool.
    Active,
    /// Exit in progress; the seat leaves the NEXT epoch's view (the current
    /// window runs to its boundary — no mid-epoch re-draw, ever).
    Unregistering {
        /// The height the deposit unlocks after the cooldown.
        unlock_height: u64,
    },
    /// Confirmed-bootstrap marker (the obligation-bundle exemption, owner
    /// ruling 2026-12-31): the registered_at-earliest
    /// BOOTSTRAP_ATTENDANCE_EXEMPT_LEGS legs carry this status from
    /// pin-window admission — referee committee entry WITHOUT an ordering
    /// seat and WITHOUT B-votes, and structurally unreachable by the
    /// ordering draw (the draw pool is Active-only).
    Bootstrap,
    /// Confiscated (three-strike removal); never drawn again.
    Slashed,
    /// Paused by the admission authority; never drawn while paused.
    Suspended,
}

/// A designation outcome. `FallbackSeed0` is the shipped single-ordering
/// posture: it is returned whenever the pool is empty — degrade, never
/// stall (the empty-set discipline).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Designation {
    /// The drawn seat for one rotation window.
    Seat(DesignatedSeat),
    /// The empty-registry fallback (the shipped seed0 identity).
    FallbackSeed0,
}

/// The drawn seat, carrying the window it was drawn for (the typed door
/// refusal names it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesignatedSeat {
    /// The seat address (the ordering identity).
    pub addr: [u8; 33],
    /// The rotation window the seat was drawn for.
    pub epoch: u64,
}

impl Designation {
    /// The ordering identity this designation grants authority to.
    pub fn identity(&self) -> [u8; 33] {
        match self {
            Designation::Seat(seat) => seat.addr,
            Designation::FallbackSeed0 => ROTATION_FALLBACK_SEAT,
        }
    }

    /// The rotation window the designation was computed for (`None` for the
    /// epoch-agnostic fallback).
    pub fn epoch(&self) -> Option<u64> {
        match self {
            Designation::Seat(seat) => Some(seat.epoch),
            Designation::FallbackSeed0 => None,
        }
    }

    /// The designation source — always present in status (the WARN-limited
    /// fallback face).
    pub fn source(&self) -> DesignationSource {
        match self {
            Designation::Seat(_) => DesignationSource::Seat,
            Designation::FallbackSeed0 => DesignationSource::Fallback,
        }
    }
}

/// Where a designation came from (the status face).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesignationSource {
    /// Drawn from the seat registry.
    Seat,
    /// The empty-registry fallback (WARN-limited in status).
    Fallback,
}

/// The typed door refusal. The rendered text names the epoch and the
/// identities (hex) so a refusal is auditable from logs alone. D5
/// semantics (owner ruling): the producer face is the assembly
/// credential's ATTESTED DELEGATE; the winner co-sign is verified when
/// present and accepted when absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationReject {
    /// The assembly credential attests a delegate that is not the
    /// designated orderer for the window.
    NotDesignated {
        /// The rotation window the check ran against.
        epoch: u64,
        /// The identity the window designates.
        expected: [u8; 33],
        /// The identity the credential attests.
        got: [u8; 33],
    },
    /// The block carries NO attested delegate — the assembler identity is
    /// unproven (fail-closed: the assembly credential is what proves who
    /// assembled).
    NoAttestedDelegate {
        /// The rotation window the check ran against.
        epoch: u64,
        /// The identity the window designates.
        expected: [u8; 33],
    },
    /// The winner co-signature is present and INVALID (a forged winner
    /// claim — refused; an absent/empty `sig_w` is accepted per D5).
    WinnerSignatureInvalid {
        /// The rotation window the check ran against.
        epoch: u64,
    },
}

impl fmt::Display for RotationReject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RotationReject::NotDesignated {
                epoch,
                expected,
                got,
            } => write!(
                f,
                "rotation producer rule: attested delegate {} is not the designated \
                 orderer for epoch {} (expected {})",
                hex_encode(got),
                epoch,
                hex_encode(expected)
            ),
            RotationReject::NoAttestedDelegate { epoch, expected } => write!(
                f,
                "rotation producer rule: no attested delegate on the block for \
                 epoch {} (expected {})",
                epoch,
                hex_encode(expected)
            ),
            RotationReject::WinnerSignatureInvalid { epoch } => write!(
                f,
                "rotation producer rule: winner signature invalid for epoch {}",
                epoch
            ),
        }
    }
}

/// The typed registration-gate refusal. Exactly four faces; the pool-level
/// exclusion of Slashed/Suspended seats is a pool-view face, not a fifth
/// refusal variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionReject {
    /// No row (or a void row): the identity holds no leg registration.
    NotRegistered,
    /// The locked deposit is below the entry gate.
    BelowMinStake,
    /// The ordering public key publication is missing (fail-closed).
    OrderingPkMissing,
    /// The deposit has not matured past the lock-age window.
    LockAgeTooYoung,
    /// The obligation-bundle gate (owner ruling 2026-12-31): the leg holds
    /// no registered ordering seat — the 30% verify share rides ordering
    /// participation. Bootstrap-exempt legs (the earliest
    /// BOOTSTRAP_ATTENDANCE_EXEMPT_LEGS by registered_at) are exempt and
    /// pass without a seat.
    MissingOrderingSeat,
}

impl fmt::Display for AdmissionReject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdmissionReject::NotRegistered => {
                write!(
                    f,
                    "not registered: the identity holds no (live) seat registration"
                )
            }
            AdmissionReject::BelowMinStake => {
                write!(f, "locked deposit below the seat entry gate")
            }
            AdmissionReject::OrderingPkMissing => {
                write!(f, "ordering public key publication missing (fail-closed)")
            }
            AdmissionReject::LockAgeTooYoung => {
                write!(f, "deposit has not matured past the lock-age window")
            }
            AdmissionReject::MissingOrderingSeat => {
                write!(
                    f,
                    "obligation bundle unmet: no registered ordering seat (the \
                     30% verify share rides ordering participation; bootstrap-exempt \
                     legs are exempt)"
                )
            }
        }
    }
}

/// The penalty ladder verdict for a missed-duty record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissLadder {
    /// Draws to skip past the dead seat (0 = no skip rung reached).
    pub skip_count: u64,
    /// The confiscation rung is reached (settle via [`slash_settle`]).
    pub slash_due: bool,
}

/// The mempool-dump handover payload (tip-anchored, size-capped at the
/// serve face).
#[derive(Clone, Debug)]
pub struct MempoolDump {
    /// The tip height the dump was taken at.
    pub tip_height: u64,
    /// The tip hash the dump was taken at.
    pub tip_hash: [u8; 32],
    /// The pooled txs (admitted through the successor's existing tx door).
    pub txs: Vec<TxV03>,
}

/// The dump-merge outcome. `Refused` never blocks the boundary: the
/// successor opens duty with an empty pool (liveness over completeness).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DumpMergeOutcome {
    /// The dump merged; `duplicates` counts txs already present locally.
    Merged {
        /// Txs that entered the local pool.
        admitted: usize,
        /// Txs already present locally (idempotent replay).
        duplicates: usize,
    },
    /// The dump was refused whole (wrong tip, over cap, or malformed).
    Refused,
}

/// The dial-edge role of one cluster node (the rotation rewrite of the
/// cluster iron law: exactly one DESIGNATED ordering sink per epoch; all
/// dial edges orient toward it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialRole {
    /// The epoch's designated ordering sink: accepts dial-ins, NEVER dials
    /// out.
    DesignatedSink,
    /// An ordering-capable node that is not designated: runs the
    /// follower/relay posture toward the sink.
    OrderingCapable,
    /// A phonebook node: registry + endpoint directory + relay.
    Phonebook,
    /// A plain follower.
    Follower,
}

/// The typed dial-orientation refusal (the boot-time cluster validation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DialOrientationError {
    /// The cluster carries no designated sink.
    NoDesignatedSink,
    /// The cluster carries more than one designated sink.
    MultipleDesignatedSinks,
    /// A node id appears twice in the role table.
    DuplicateNode { node: u8 },
    /// An edge references a node with no role.
    UnknownNode { node: u8 },
    /// The on-duty sink dialed out (the on-duty orderer never dials out).
    OutboundFromOnDutySink,
    /// A dial edge targets a node that is not the sink or a phonebook
    /// relay (ordering-to-ordering edges included).
    UndialableTarget { node: u8 },
    /// The dial graph contains a cycle (the tip0 shape).
    DialCycle { at: u8 },
}

impl fmt::Display for DialOrientationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DialOrientationError::NoDesignatedSink => {
                write!(f, "cluster has no designated ordering sink")
            }
            DialOrientationError::MultipleDesignatedSinks => {
                write!(f, "cluster has more than one designated ordering sink")
            }
            DialOrientationError::DuplicateNode { node } => {
                write!(f, "node {node} appears twice in the role table")
            }
            DialOrientationError::UnknownNode { node } => {
                write!(f, "dial edge references unknown node {node}")
            }
            DialOrientationError::OutboundFromOnDutySink => {
                write!(f, "the on-duty ordering sink must never dial out")
            }
            DialOrientationError::UndialableTarget { node } => {
                write!(
                    f,
                    "dial edge targets node {node}, which is neither the \
                     designated sink nor a phonebook relay"
                )
            }
            DialOrientationError::DialCycle { at } => {
                write!(
                    f,
                    "dial graph contains a cycle at node {at} (the tip0 shape)"
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Window grid
// ---------------------------------------------------------------------------

/// The rotation window index of a height (the ROTATION_EPOCH_BLOCKS grid,
/// decoupled from the checkpoint cadence).
pub fn epoch_index_of(height: u64) -> u64 {
    height / ROTATION_EPOCH_BLOCKS
}

/// The base height of the rotation window a height belongs to.
pub fn epoch_base_of(height: u64) -> u64 {
    height - (height % ROTATION_EPOCH_BLOCKS)
}

/// The arming face: `None` = fail-closed (inert at EVERY height, including
/// the largest); `Some(pin)` arms exactly at the pin.
pub fn rotation_face_armed_at(height: u64, activation: Option<u64>) -> bool {
    match activation {
        None => false,
        Some(pin) => height >= pin,
    }
}

// ---------------------------------------------------------------------------
// The draw
// ---------------------------------------------------------------------------

/// The per-window draw seed: `sha256(ROTATION_DOMAIN || epoch_base_header_hash
/// || epoch_le)`. Derived from on-chain data only (the retained block
/// header at the window base — not a checkpoint header; the window grid is
/// decoupled from the checkpoint cadence); recomputed identically by anyone
/// holding the chain.
pub fn seat_seed(epoch_base_header_hash: &[u8; 32], epoch: u64) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(ROTATION_DOMAIN.as_bytes());
    h.update(epoch_base_header_hash);
    h.update(epoch.to_le_bytes());
    h.finalize().into()
}

/// The qualified pool view: Active seats whose deposit clears the entry
/// gate and whose ordering pk is published. The map VALUES are deposit
/// state (informational only) — the draw consumes the KEY SET with unit
/// weights: stake is deposit, never draw weight (owner ruling).
pub fn seat_locked_view(rows: &BTreeMap<[u8; 33], SeatRow>) -> BTreeMap<[u8; 33], u64> {
    rows.iter()
        .filter(|(_, row)| {
            row.status == SeatStatus::Active
                && row.locked_atoms >= SEAT_MIN_STAKE
                && !row.ordering_pk.is_empty()
        })
        .map(|(addr, row)| (*addr, row.locked_atoms))
        .collect()
}

/// One uniform seat pick from a pool: the committee machine over unit
/// weights (equal weight per seat, no replacement at k=1). Fail-closed: a
/// zero-weight draw is impossible over unit weights, and a machine error is
/// propagated, never swallowed.
fn draw_one(
    pool: &BTreeMap<[u8; 33], u64>,
    epoch_base_header_hash: &[u8; 32],
    epoch: u64,
) -> Result<[u8; 33], String> {
    let unit: BTreeMap<[u8; 33], u64> = pool.keys().map(|k| (*k, 1)).collect();
    let seed = seat_seed(epoch_base_header_hash, epoch);
    let picked = select_committee(&unit, &seed, epoch, 1, 1)?;
    picked
        .first()
        .copied()
        .ok_or_else(|| "rotation draw returned an empty committee".to_string())
}

/// The designation for one rotation window: a uniform draw over the
/// qualified pool. An empty pool degrades to the shipped seed0 posture —
/// never an error, never a stall (the empty-set discipline).
pub fn designated_orderer(
    rows: &BTreeMap<[u8; 33], SeatRow>,
    epoch_base_header_hash: &[u8; 32],
    epoch: u64,
) -> Result<Designation, String> {
    let pool = seat_locked_view(rows);
    if pool.is_empty() {
        return Ok(Designation::FallbackSeed0);
    }
    let addr = draw_one(&pool, epoch_base_header_hash, epoch)?;
    Ok(Designation::Seat(DesignatedSeat { addr, epoch }))
}

/// The designation with the skip ladder applied: seats in `dead_seats` are
/// removed from the pool before the same deterministic draw runs (the skip
/// is a pure function of height and headers — zero messages). An exhausted
/// pool degenerates to the seed0 fallback.
pub fn effective_designation(
    rows: &BTreeMap<[u8; 33], SeatRow>,
    epoch_base_header_hash: &[u8; 32],
    epoch: u64,
    dead_seats: &BTreeSet<[u8; 33]>,
) -> Result<Designation, String> {
    let mut pool = seat_locked_view(rows);
    for seat in dead_seats {
        pool.remove(seat);
    }
    if pool.is_empty() {
        return Ok(Designation::FallbackSeed0);
    }
    let addr = draw_one(&pool, epoch_base_header_hash, epoch)?;
    Ok(Designation::Seat(DesignatedSeat { addr, epoch }))
}

/// The in-force designation for a window, with the skip ladder and the
/// timeout-takeover silence applied in one call (the acceptance wiring's
/// single read face): `dead_seats` = the ladder's removal set,
/// `silent_seats` = seats the on-chain-timestamp trigger condemned this
/// window. Falls back to [`effective_designation`] when nothing is silent.
pub fn window_designation(
    rows: &BTreeMap<[u8; 33], SeatRow>,
    epoch_base_header_hash: &[u8; 32],
    epoch: u64,
    dead_seats: &BTreeSet<[u8; 33]>,
    silent_seats: &BTreeSet<[u8; 33]>,
) -> Result<Designation, String> {
    if silent_seats.is_empty() {
        effective_designation(rows, epoch_base_header_hash, epoch, dead_seats)
    } else {
        takeover_designation(
            rows,
            epoch_base_header_hash,
            epoch,
            dead_seats,
            silent_seats,
        )
    }
}

/// The obligation-bundle gate (owner ruling 2026-12-31): a referee
/// (verify-committee) leg enters the draw only with a REGISTERED ordering
/// seat — the 30% verify share rides ordering participation — EXCEPT the
/// bootstrap-3 set (the earliest BOOTSTRAP_ATTENDANCE_EXEMPT_LEGS legs by
/// registered_at, the SAME source the shipped attendance exemption reads;
/// never a second list). Bootstrap-exempt legs pass WITHOUT a seat and —
/// holding none — are structurally unreachable by the ordering draw, whose
/// pool is [`SeatRow`]-keyed. `is_bootstrap_exempt` must come from that
/// same registered_at-earliest computation.
pub fn referee_seat_gate(
    addr: &[u8; 33],
    seats: &BTreeMap<[u8; 33], SeatRow>,
    is_bootstrap_exempt: bool,
) -> Result<(), AdmissionReject> {
    if is_bootstrap_exempt {
        return Ok(());
    }
    match seats.get(addr) {
        // An Active ordering seat: the obligation is met.
        Some(row) if matches!(row.status, SeatStatus::Active | SeatStatus::Bootstrap) => Ok(()),
        // A Bootstrap marker row IS the exemption in chain data.
        Some(row) if row.status == SeatStatus::Bootstrap => Ok(()),
        _ => Err(AdmissionReject::MissingOrderingSeat),
    }
}

/// The draw-table form of [`referee_seat_gate`]: retain only the legs that
/// hold a registered ordering seat or are bootstrap-exempt. The armed
/// caller gates this behind [`rotation_face_armed_at`]; the LIVE
/// core-internal draw (inside the duty transition) joins this gate at the
/// rotation pin commit — structurally present, inert below it (the
/// trigger_count-leaf convention).
pub fn referee_bundle_filter(
    table: &mut BTreeMap<[u8; 33], u64>,
    seats: &BTreeMap<[u8; 33], SeatRow>,
    bootstrap_exempt: &BTreeSet<[u8; 33]>,
) {
    let before = table.len();
    table.retain(|addr, _| match seats.get(addr) {
        Some(row) => matches!(row.status, SeatStatus::Active | SeatStatus::Bootstrap),
        None => bootstrap_exempt.contains(addr),
    });
    let dropped = before - table.len();
    if dropped > 0 {
        eprintln!(
            "WARN: rotation bundle gate: {dropped} seatless leg(s) dropped from the \
             referee draw (MissingOrderingSeat)"
        );
    }
    let exempt_kept = table
        .keys()
        .filter(|a| bootstrap_exempt.contains(*a))
        .count();
    if exempt_kept > 0 {
        eprintln!(
            "rotation bundle gate: {exempt_kept} bootstrap-exempt leg(s) kept \
             (no seat, no B-votes)"
        );
    }
}

/// The timeout-takeover silence judgment (owner ruling 2026-12-31): the
/// on-duty seat is SILENT iff `last header timestamp + T < candidate block
/// timestamp` (strict `>`-side; a candidate arriving exactly at last+T is
/// still in time). On-chain timestamps only — the local clock is never an
/// input, so every node judges identically (single network-wide value).
pub fn seat_silent(last_header_timestamp: u64, candidate_timestamp: u64) -> bool {
    last_header_timestamp.saturating_add(ROTATION_TAKEOVER_SECS) < candidate_timestamp
}

/// The takeover designation: when the window's drawn seat is silent, block
/// authority transfers to the NEXT draw-order seat — the same deterministic
/// machine over the same seed, with the dead AND silent seats removed from
/// the pool before the draw. A takeover seat that dies too cascades to the
/// next seat; an exhausted pool degenerates to the seed0 fallback (the R4
/// shape). Door sync: the caller presents the takeover designation to
/// [`producer_rule_admits`], so a takeover block passes only with the
/// takeover seat's identity and the silent seat's late block is refused at
/// the door — while `seat_silent` is still false the original designation
/// stands untouched. Penalty accounting is unaffected: a takeover is not a
/// voluntary yield, so the silent seat's misses stay unexplained (they
/// reach the slash rung; refusals through the staleness gate are the only
/// credit path).
pub fn takeover_designation(
    rows: &BTreeMap<[u8; 33], SeatRow>,
    epoch_base_header_hash: &[u8; 32],
    epoch: u64,
    dead_seats: &BTreeSet<[u8; 33]>,
    silent_seats: &BTreeSet<[u8; 33]>,
) -> Result<Designation, String> {
    let mut pool = seat_locked_view(rows);
    for seat in dead_seats {
        pool.remove(seat);
    }
    for seat in silent_seats {
        pool.remove(seat);
    }
    if pool.is_empty() {
        return Ok(Designation::FallbackSeed0);
    }
    let addr = draw_one(&pool, epoch_base_header_hash, epoch)?;
    Ok(Designation::Seat(DesignatedSeat { addr, epoch }))
}

// ---------------------------------------------------------------------------
// The door
// ---------------------------------------------------------------------------

/// The winner co-signature state on the assembly credential — D5
/// semantics (owner ruling): verified when present, ACCEPTED when absent
/// or empty (the miner co-sign is a future hardening face, never a
/// rotation gate).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WinnerSig {
    /// No `sig_w` on the credential (the accepted-by-default D5 face).
    Absent,
    /// `sig_w` present and verified against the winner pk.
    Valid,
    /// `sig_w` present and INVALID — a forged winner claim (refused).
    Invalid,
}

/// The producer rule (typed, door-level) — D5 semantics (owner ruling,
/// 2026-12-31): the block's producer face is the assembly credential's
/// ATTESTED DELEGATE (`attest.delegate_pk`), and it must name the window's
/// designated orderer. `sig_w` is VERIFIED when present and ACCEPTED when
/// absent/empty. The bin acceptance walk calls this BEFORE any state
/// transition: a usurper chain is invalid at the door, not merely
/// competing. Under the fallback the shipped posture keeps exactly its
/// shipped authority. NOTE: the assembly-credential wire segment lands
/// with the mirror D-case sync — until then every block reads as
/// delegate-less, and an ARMED door is fail-closed (inert below the pin).
pub fn producer_rule_admits(
    designation: &Designation,
    attested_delegate: Option<&[u8; 33]>,
    sig_w: WinnerSig,
) -> Result<(), RotationReject> {
    let (expected, epoch) = match designation {
        Designation::Seat(seat) => (seat.addr, seat.epoch),
        Designation::FallbackSeed0 => (ROTATION_FALLBACK_SEAT, 0),
    };
    if sig_w == WinnerSig::Invalid {
        return Err(RotationReject::WinnerSignatureInvalid { epoch });
    }
    match attested_delegate {
        Some(delegate) if *delegate == expected => Ok(()),
        Some(got) => Err(RotationReject::NotDesignated {
            epoch,
            expected,
            got: *got,
        }),
        None => Err(RotationReject::NoAttestedDelegate { epoch, expected }),
    }
}

// ---------------------------------------------------------------------------
// The gate
// ---------------------------------------------------------------------------

/// The registration gate — exactly four typed refusals, static faces only.
/// There is NO liveness pre-filter: attendance cannot be known in advance,
/// so `seat_admissible` consumes no duty input; the pool converges onto
/// attendees emergently via the penalty ladder. A void status (Slashed /
/// Suspended / Unregistering) is treated as no registration.
pub fn seat_admissible(row: Option<&SeatRow>, at_height: u64) -> Result<(), AdmissionReject> {
    let row = match row {
        Some(r) => r,
        None => return Err(AdmissionReject::NotRegistered),
    };
    if row.status != SeatStatus::Active {
        return Err(AdmissionReject::NotRegistered);
    }
    if row.locked_atoms < SEAT_MIN_STAKE {
        return Err(AdmissionReject::BelowMinStake);
    }
    if row.ordering_pk.is_empty() {
        return Err(AdmissionReject::OrderingPkMissing);
    }
    let age = at_height.saturating_sub(row.locked_since_height);
    if age < SEAT_MIN_LOCK_AGE {
        return Err(AdmissionReject::LockAgeTooYoung);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The penalty ladder
// ---------------------------------------------------------------------------

/// The header-only dead-epoch predicate: the window produced fewer than its
/// blocks WHILE the chain demonstrably advanced past it (continuity is
/// provable from headers alone — no witness, no vote, no clock).
pub fn epoch_is_dead(blocks_in_epoch: u64, next_epoch_advanced: bool) -> bool {
    next_epoch_advanced && blocks_in_epoch < ROTATION_EPOCH_BLOCKS
}

/// The ladder over a missed-duty record: the skip rung trips at
/// `ROTATION_MISS_SKIP_EPOCHS` consecutive dead epochs (designation skips
/// to the next draw); the confiscation rung trips at
/// `ROTATION_MISS_SLASH_EPOCHS` counted dead epochs — cumulative or
/// consecutive inside the rolling window — where honest duty refusals do
/// NOT count (a refusal is a local, logged, deterministic choice that
/// protects the stale-prev invariant; it costs the skip, never the stake).
pub fn miss_ladder(
    consecutive_dead: u64,
    cumulative_dead: u64,
    honest_refusals: u64,
) -> MissLadder {
    let counted = cumulative_dead.saturating_sub(honest_refusals);
    MissLadder {
        skip_count: if consecutive_dead >= ROTATION_MISS_SKIP_EPOCHS {
            ROTATION_MISS_SKIP_EPOCHS
        } else {
            0
        },
        slash_due: counted >= ROTATION_MISS_SLASH_EPOCHS,
    }
}

/// The confiscation settle: rides the EXISTING `StateV03::slashed` map
/// (same shape as the stake-share gate's confiscation: `(total, height)`).
pub fn slash_settle(state: &mut StateV03, seat: &[u8; 33], confiscated_atoms: u64, at_height: u64) {
    state.slashed.insert(*seat, (confiscated_atoms, at_height));
}

// ---------------------------------------------------------------------------
// Handover transport
// ---------------------------------------------------------------------------

/// The mempool-dump merge face: tip-anchored, size-capped, idempotent
/// against the caller's local tx ids. Refusal is whole-dump (no partial
/// merge); a refused or timed-out dump must never block the boundary — the
/// successor opens duty with an empty pool and the chain keeps moving
/// (liveness over completeness; wallet resubmission is the residual).
pub fn merge_mempool_dump(
    local_tip: (u64, [u8; 32]),
    dump: &MempoolDump,
    max_txs: usize,
    local_ids: &BTreeSet<[u8; 32]>,
) -> DumpMergeOutcome {
    if dump.tip_height != local_tip.0 || dump.tip_hash != local_tip.1 {
        return DumpMergeOutcome::Refused;
    }
    if dump.txs.len() > max_txs {
        return DumpMergeOutcome::Refused;
    }
    let mut admitted = 0usize;
    let mut duplicates = 0usize;
    for tx in &dump.txs {
        let id = match tx_id_v03(tx) {
            Ok(id) => id,
            // A malformed dump tx is a dump-quality fault: refuse whole
            // (fail-closed), never partially merge.
            Err(_) => return DumpMergeOutcome::Refused,
        };
        if local_ids.contains(&id) {
            duplicates += 1;
        } else {
            admitted += 1;
        }
    }
    DumpMergeOutcome::Merged {
        admitted,
        duplicates,
    }
}

// ---------------------------------------------------------------------------
// Topology (the dial-edge orientation rule)
// ---------------------------------------------------------------------------

/// The boot-time cluster validation: exactly ONE designated sink; every
/// dial edge orients at the sink or at a phonebook relay; the on-duty sink
/// never dials out; no dial cycle. With validation active a listener cycle
/// cannot form — the tip0 freeze is structurally unreachable.
pub fn validate_dial_orientation(
    roles: &[(u8, DialRole)],
    edges: &[(u8, u8)],
) -> Result<(), DialOrientationError> {
    let mut role: BTreeMap<u8, DialRole> = BTreeMap::new();
    for &(node, r) in roles {
        if role.insert(node, r).is_some() {
            return Err(DialOrientationError::DuplicateNode { node });
        }
    }
    let sinks = roles
        .iter()
        .filter(|(_, r)| *r == DialRole::DesignatedSink)
        .count();
    if sinks == 0 {
        return Err(DialOrientationError::NoDesignatedSink);
    }
    if sinks > 1 {
        return Err(DialOrientationError::MultipleDesignatedSinks);
    }
    let mut adjacency: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    for &(from, to) in edges {
        let from_role = role
            .get(&from)
            .ok_or(DialOrientationError::UnknownNode { node: from })?;
        role.get(&to)
            .ok_or(DialOrientationError::UnknownNode { node: to })?;
        // the on-duty sink never dials out (inbound is always fine)
        if *from_role == DialRole::DesignatedSink {
            return Err(DialOrientationError::OutboundFromOnDutySink);
        }
        // every dial edge terminates at the sink or a phonebook relay —
        // ordering-to-ordering edges are forbidden outright
        match role[&to] {
            DialRole::DesignatedSink | DialRole::Phonebook => {}
            _ => return Err(DialOrientationError::UndialableTarget { node: to }),
        }
        adjacency.entry(from).or_default().push(to);
    }
    // cycle detection (iterative DFS, white/gray/black): a listener cycle
    // among any roles is the tip0 shape wearing any costume
    const WHITE: u8 = 0;
    const GRAY: u8 = 1;
    const BLACK: u8 = 2;
    let mut color: BTreeMap<u8, u8> = role.keys().map(|&n| (n, WHITE)).collect();
    for &start in role.keys() {
        if color[&start] != WHITE {
            continue;
        }
        let mut stack: Vec<(u8, usize)> = vec![(start, 0)];
        color.insert(start, GRAY);
        while let Some(&(node, idx)) = stack.last() {
            let outs = adjacency.get(&node).cloned().unwrap_or_default();
            if idx >= outs.len() {
                color.insert(node, BLACK);
                stack.pop();
                continue;
            }
            let next = outs[idx];
            stack.last_mut().expect("stack nonempty").1 += 1;
            match color.get(&next).copied().unwrap_or(WHITE) {
                GRAY => return Err(DialOrientationError::DialCycle { at: next }),
                WHITE => {
                    color.insert(next, GRAY);
                    stack.push((next, 0));
                }
                _ => {}
            }
        }
    }
    Ok(())
}
