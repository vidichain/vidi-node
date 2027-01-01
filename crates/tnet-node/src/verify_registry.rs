//! Node-local verify-leg registry — the dynamic selection state behind the
//! height-pinned verify-committee draw (the 30% stake pool pays the
//! per-block verify committee at the pin height).
//!
//! Boundaries (the same discipline as the vouch buffer and the pack
//! reports): this registry is NODE-LOCAL RUNTIME STATE — it never enters
//! [`tnet_core::state_v03::StateV03`], never touches `state_root`, is not
//! rebuilt by ledger replay, and losing it only costs re-registrations
//! (the register face is always-on and idempotent). Consensus sees only
//! the signed verdicts the committee produced; selection is producer
//! policy.
//!
//! Admission is checked by THIS node against its OWN chain state at two
//! points: when a leg registers (the `{"register"}` RPC verb) and again at
//! every selection time (a lapsed leg is skipped at selection but stays in
//! the file — history is evidence, not membership).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use tnet_core::hex_encode;
use tnet_core::state_v03::{DutyBlock, StateV03};

/// Domain-separation string for the registration face. A registration
/// signature is ML-DSA-87 over exactly `DOM || pk || endpoint_utf8` — the
/// key binds its own endpoint, so a signed registration cannot be replayed
/// with a different endpoint and one key cannot register another key's
/// endpoint.
pub const DOM_REGISTER_V1: &[u8] = b"vidi/mainnet/v0.3/register/v1";

/// The active slate the dynamic draw seats per block. The remainder of the
/// admitted, latency-ordered candidate list is the promotion queue.
pub const VERIFY_SLATE_SIZE: usize = 3;

/// The EWMA a leg carries before its first observed round-trip. It starts
/// at the default promote window (the largest honest observation), so an
/// UNTRIED leg waits behind every proven-fast leg instead of jumping the
/// ordering on a zero — conservative until measured.
pub const FRESH_LEG_EWMA_MS: f64 = 20_000.0;

/// EWMA smoothing: `ema += (sample - ema) / 2^N` with N = 2 (the pool's
/// per-miner forward-EWMA halving shape). Node-local timing signal, never
/// consensus arithmetic — f64 here is deliberate and local.
const EWMA_SHIFT_N: f64 = 4.0; // 2^N

/// One registered verify leg. `addr` is DERIVED from `pk`
/// (`addr_bytes_of_pk`), never carried separately — the file face records
/// it for operator eyes only; the in-memory map keys on it.
#[derive(Clone, Debug)]
pub struct RegistryLeg {
    pub addr: [u8; 33],
    pub pk: Vec<u8>,
    pub endpoint: String,
    /// Unix seconds of the most recent (re-)registration.
    pub registered_at: u64,
    /// Per-leg EWMA of one verify round-trip in milliseconds (see
    /// [`VerifyRegistry::note_latency`]).
    pub ewma_ms: f64,
    /// Per-leg stats: round-trips observed, attributed votes delivered,
    /// failed/timed-out round-trips.
    pub rounds: u64,
    pub votes: u64,
    pub failures: u64,
    /// Unix seconds of the last observed outcome (round-trip or timeout).
    pub last_seen: u64,
}

/// The on-disk face of the registry (`data/verify_registry.json`). Every
/// schema change bumps `version` and keeps the loader fail-closed on a
/// foreign version (loud log, empty registry — legs re-register).
#[derive(serde::Serialize, serde::Deserialize)]
struct RegistryFile {
    version: u32,
    legs: Vec<RegistryFileLeg>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RegistryFileLeg {
    addr: String,
    pk: String,
    endpoint: String,
    registered_at: u64,
    ewma_ms: f64,
    rounds: u64,
    votes: u64,
    failures: u64,
    last_seen: u64,
}

pub struct VerifyRegistry {
    /// addr -> leg. BTreeMap so iteration (and therefore the latency
    /// sort's stable tie-break) is address-byte ascending by construction.
    legs: BTreeMap<[u8; 33], RegistryLeg>,
    path: Option<PathBuf>,
}

impl VerifyRegistry {
    /// Load `data/verify_registry.json`. A missing file is a fresh
    /// registry; a corrupt or foreign-version file is a LOUD empty one
    /// (legs re-register through the always-on face; selection with an
    /// empty registry fails the block honestly as a quorum stall, never a
    /// wrong accept).
    pub fn load(data_dir: &Path) -> Self {
        Self::load_file(&data_dir.join("verify_registry.json"))
    }

    /// Load a registry FILE at an explicit path (the read-only rider
    /// face): the same on-disk face [`load`] reads, at whatever path the
    /// caller holds. Same contract as [`load`]: a missing file is a fresh
    /// registry; a corrupt or foreign-version file is a LOUD empty one.
    pub fn load_file(path: &Path) -> Self {
        let mut legs = BTreeMap::new();
        match std::fs::read_to_string(path) {
            Err(_) => {
                println!(
                    "verify registry: no registry file at {} — starting empty",
                    path.display()
                );
            }
            Ok(raw) => match serde_json::from_str::<RegistryFile>(&raw) {
                Ok(f) if f.version == 1 => {
                    for l in f.legs {
                        let (Some(pk), Some(addr)) = (
                            tnet_core::tx::hex_to_bytes(&l.pk).ok(),
                            tnet_core::tx::hex_to_bytes(&l.addr)
                                .ok()
                                .and_then(|b| <[u8; 33]>::try_from(b).ok()),
                        ) else {
                            println!("verify registry: skipping undecodable leg row");
                            continue;
                        };
                        legs.insert(
                            addr,
                            RegistryLeg {
                                addr,
                                pk,
                                endpoint: l.endpoint,
                                registered_at: l.registered_at,
                                ewma_ms: l.ewma_ms,
                                rounds: l.rounds,
                                votes: l.votes,
                                failures: l.failures,
                                last_seen: l.last_seen,
                            },
                        );
                    }
                    println!(
                        "verify registry: loaded {} leg(s) from {}",
                        legs.len(),
                        path.display()
                    );
                }
                Ok(_) => {
                    println!(
                        "verify registry: {} carries a foreign schema version — starting empty (fail-closed)",
                        path.display()
                    );
                }
                Err(e) => {
                    println!(
                        "verify registry: {} is corrupt ({e}) — starting empty (fail-closed)",
                        path.display()
                    );
                }
            },
        }
        Self {
            legs,
            path: Some(path.to_path_buf()),
        }
    }

    /// An in-memory registry for tests and callers without a data dir
    /// (test-face helper; the production boot always loads from disk).
    #[allow(dead_code)]
    pub fn in_memory() -> Self {
        Self {
            legs: BTreeMap::new(),
            path: None,
        }
    }

    pub fn size(&self) -> usize {
        self.legs.len()
    }

    /// A copy of the raw leg list (registration order-independent;
    /// address-byte order) for the observation faces and tests — admission
    /// filtering is deliberately NOT applied here (a lapsed leg stays
    /// visible; only [`VerifyRegistry::admitted_legs`] gates selection).
    #[allow(dead_code)]
    pub fn legs_snapshot(&self) -> Vec<RegistryLeg> {
        self.legs.values().cloned().collect()
    }

    /// Add or update a leg (idempotent re-register: the same addr updates
    /// its endpoint and refreshes the stamp, keeping its measured stats).
    /// Persists atomically when a path is wired.
    pub fn register(&mut self, addr: [u8; 33], pk: Vec<u8>, endpoint: String, now_unix: u64) {
        let entry = self.legs.entry(addr).or_insert_with(|| RegistryLeg {
            addr,
            pk: Vec::new(),
            endpoint: String::new(),
            registered_at: now_unix,
            ewma_ms: FRESH_LEG_EWMA_MS,
            rounds: 0,
            votes: 0,
            failures: 0,
            last_seen: now_unix,
        });
        entry.pk = pk;
        entry.endpoint = endpoint;
        entry.registered_at = now_unix;
        entry.last_seen = now_unix;
        self.persist();
    }

    /// One verify round-trip outcome for a leg (success OR failure — every
    /// observed wall-clock sharpens the ordering). First observation sets
    /// the estimate; later ones fold in at the 2^N halving weight.
    pub fn note_latency(&mut self, addr: &[u8; 33], sample_ms: f64, delivered: bool) {
        let Some(l) = self.legs.get_mut(addr) else {
            return;
        };
        let sample = if sample_ms.is_finite() && sample_ms > 0.0 {
            sample_ms
        } else {
            FRESH_LEG_EWMA_MS
        };
        if l.rounds == 0 || !(l.ewma_ms.is_finite()) || l.ewma_ms <= 0.0 {
            l.ewma_ms = sample;
        } else {
            l.ewma_ms += (sample - l.ewma_ms) / EWMA_SHIFT_N;
        }
        l.rounds += 1;
        if delivered {
            l.votes += 1;
        } else {
            l.failures += 1;
        }
        l.last_seen = unix_now();
        self.persist();
    }

    /// The obligation-bundle bootstrap-exempt set (owner 2026-12-31): the
    /// [`BOOTSTRAP_ATTENDANCE_EXEMPT_LEGS`] earliest-registered legs — the
    /// SAME rank-stable source [`Self::admitted_legs`] reads, exposed so
    /// the rotation seat-admission face marks the same three without a
    /// second list.
    pub fn bootstrap_exempt_set(&self) -> std::collections::HashSet<[u8; 33]> {
        let mut by_age: Vec<&RegistryLeg> = self.legs.values().collect();
        by_age.sort_by_key(|l| l.registered_at);
        by_age
            .iter()
            .take(BOOTSTRAP_ATTENDANCE_EXEMPT_LEGS)
            .map(|l| l.addr)
            .collect()
    }

    /// The admitted, latency-ordered candidate list at SELECTION time:
    /// every entry's live admission is re-checked against the state the
    /// block builds on (a lapsed entry stays in the file but is skipped
    /// here), then entries sort by EWMA latency ascending with the address
    /// bytes as the stable tie-break (BTreeMap iteration order).
    pub fn admitted_legs(&self, st: &StateV03) -> Vec<RegistryLeg> {
        // Bootstrap exemption is rank-stable: the N earliest registration
        // stamps carry it, so a selection-time recheck cannot lapse a leg
        // that entered under the policy.
        let mut by_age: Vec<&RegistryLeg> = self.legs.values().collect();
        by_age.sort_by_key(|l| l.registered_at);
        let bootstrap_exempt: std::collections::HashSet<[u8; 33]> = by_age
            .iter()
            .take(BOOTSTRAP_ATTENDANCE_EXEMPT_LEGS)
            .map(|l| l.addr)
            .collect();
        let mut out: Vec<RegistryLeg> = self
            .legs
            .values()
            .filter(|l| {
                registration_admission_entry(st, &l.addr, bootstrap_exempt.contains(&l.addr))
                    .is_ok()
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.ewma_ms
                .partial_cmp(&b.ewma_ms)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        out
    }

    /// Split an ordered candidate list into the active slate (first
    /// [`VERIFY_SLATE_SIZE`]) and the promotion queue (the ordered rest).
    pub fn split_slate(candidates: Vec<RegistryLeg>) -> (Vec<RegistryLeg>, Vec<RegistryLeg>) {
        if candidates.len() <= VERIFY_SLATE_SIZE {
            (candidates, Vec::new())
        } else {
            let mut queue = candidates;
            let slate = queue.drain(..VERIFY_SLATE_SIZE).collect();
            (slate, queue)
        }
    }

    /// Atomic persistence: write the temp file in full, fsync, rename over
    /// the live file. A registry without a path (tests) skips silently.
    fn persist(&self) {
        let Some(path) = &self.path else {
            return;
        };
        let face = RegistryFile {
            version: 1,
            legs: self
                .legs
                .values()
                .map(|l| RegistryFileLeg {
                    addr: hex_encode(&l.addr),
                    pk: hex_encode(&l.pk),
                    endpoint: l.endpoint.clone(),
                    registered_at: l.registered_at,
                    ewma_ms: l.ewma_ms,
                    rounds: l.rounds,
                    votes: l.votes,
                    failures: l.failures,
                    last_seen: l.last_seen,
                })
                .collect(),
        };
        let raw = match serde_json::to_string_pretty(&face) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("verify registry: serialize failed ({e}) — persistence skipped");
                return;
            }
        };
        let tmp = path.with_extension("json.tmp");
        if let Err(e) = (|| -> std::io::Result<()> {
            use std::io::Write;
            if tmp.exists() {
                std::fs::remove_file(&tmp)?;
            }
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            f.write_all(raw.as_bytes())?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, path)?;
            Ok(())
        })() {
            eprintln!(
                "verify registry: atomic persist to {} failed ({e}) — memory state unchanged",
                path.display()
            );
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The registration face's fail-closed checks over the DECODED wire
/// fields: pk length, endpoint shape, signature over
/// `DOM || pk || endpoint`, and the derived address. The address is never
/// carried on the wire — it is derived from the pk, so the returned addr
/// is by construction `addr_bytes_of_pk(pk)`.
pub fn validate_registration(pk: &[u8], endpoint: &str, sig: &[u8]) -> Result<[u8; 33], String> {
    if pk.len() != tnet_core::keys::PK_LEN {
        return Err(format!(
            "pk is {} bytes, want ML-DSA-87 {}",
            pk.len(),
            tnet_core::keys::PK_LEN
        ));
    }
    if endpoint.is_empty() {
        return Err("endpoint is empty".into());
    }
    if !endpoint.contains(':') {
        return Err("endpoint is not host:port".into());
    }
    let mut msg = Vec::with_capacity(DOM_REGISTER_V1.len() + pk.len() + endpoint.len());
    msg.extend_from_slice(DOM_REGISTER_V1);
    msg.extend_from_slice(pk);
    msg.extend_from_slice(endpoint.as_bytes());
    if !tnet_core::keys::verify(pk, &msg, sig) {
        return Err(
            "registration signature invalid: the key does not stand behind this endpoint".into(),
        );
    }
    Ok(tnet_core::v03::addr_bytes_of_pk(pk))
}

/// Bootstrap entry policy (node-local, ruling 2026-12-19): the first N
/// registered legs skip the attendance gate, because the committee must
/// be bootable before any duty history exists to pass the 3-in-4 bar.
/// Exemption rides REGISTRATION RANK (the N earliest registered_at
/// stamps), so it is stable across selection-time rechecks. The locked
/// gate stays strict for every leg. Set to 0 to restore the strict gate
/// everywhere (rollback = rebuild + redeploy, no state migration).
///
/// Raised 2 -> 3 (same ruling, observed live at h=763-773, 2026-12-19):
/// the duty_log `drawn` roster is the STAKE committee draw over the
/// locked table, not the verify slate — a verify leg that never vouches
/// (the vouch face is retired economics) is punished by every
/// stake-roster draw it cannot influence and can never earn `w`, so
/// attendance for legs beyond the exempt ranks is a lottery, not a
/// quality bar. Rank 3 (the third boot leg) must exempt until the
/// attendance face is rebuilt on verify duty rather than stake-roster
/// duty. Selection stays deterministic: the count is a compiled
/// constant on every node.
pub const BOOTSTRAP_ATTENDANCE_EXEMPT_LEGS: usize = 3;

/// The LEGACY admission face: lock seniority AND attendance quality,
/// re-checked at every legacy selection ([`admitted_legs`] is its
/// consumer). The two concerns SPLIT under doc-94 fix ③: registration
/// ([`registration_transport_admission`]) is the TRANSPORT gate — the
/// verifier-minimum lock only — while the trailing 3-in-4 duty bar stays
/// HERE, a SELECTION quality filter applied when the legacy slate picks
/// legs, never at the registration door. The attendance half:
/// `d` = times drawn, `w` = times (vouched or served);
/// pass = `d == 0 || w * STAKE_GATE_NUM >= d * STAKE_GATE_DEN_QUAL`
/// (the same integer 3-in-4 formula the stake gate settles with).
///
/// DERIVED DECISION (owner may tighten): `d == 0` admits a PROVISIONAL
/// ENTRANT — a fresh leg that has never been drawn cannot prove attendance
/// yet, and locking it out would make the committee unbootable. The floor
/// alternative is requiring `d > 0` with the same formula (the
/// attendee-only branch); flipping that is a one-line policy change here,
/// never a consensus change.
#[allow(dead_code)] // the documented single-call face; prod consumes it via admitted_legs -> registration_admission_entry, the direct callers are the dichotomy tests
pub fn registration_admission(st: &StateV03, addr: &[u8; 33]) -> Result<(), String> {
    registration_admission_entry(st, addr, false)
}

/// The admission face with the bootstrap exemption seam: the locked gate
/// is always strict; the attendance gate is skipped only for a leg that
/// carries the bootstrap exemption (see [`BOOTSTRAP_ATTENDANCE_EXEMPT_LEGS`]).
pub fn registration_admission_entry(
    st: &StateV03,
    addr: &[u8; 33],
    attendance_exempt: bool,
) -> Result<(), String> {
    let locked = st.locked.get(addr).copied().unwrap_or(0);
    if locked < tnet_core::v03::VERIFIER_MIN_LOCK {
        return Err(format!(
            "locked {} below the verifier minimum {}",
            locked,
            tnet_core::v03::VERIFIER_MIN_LOCK
        ));
    }
    if attendance_exempt {
        return Ok(());
    }
    if !attendance_ok(&st.duty_log, addr) {
        return Err(format!(
            "attendance over the {}-block window fails the 3-in-4 quality bar",
            tnet_core::v03::STAKE_GATE_WINDOW_W
        ));
    }
    Ok(())
}

/// The registration TRANSPORT gate (doc-94 mechanical fix ③): the
/// verifier-minimum lock ONLY. Registration is a transport fact — a leg
/// proving key ownership and lock seniority joins the node-local
/// registry; the trailing 3-in-4 duty bar is a SELECTION face
/// ([`admitted_legs`] / [`registration_admission_entry`]) applied when
/// the legacy slate picks legs, never at this door. The typed refusal
/// shape matches the legacy face's lock half verbatim.
pub fn registration_transport_admission(st: &StateV03, addr: &[u8; 33]) -> Result<(), String> {
    let locked = st.locked.get(addr).copied().unwrap_or(0);
    if locked < tnet_core::v03::VERIFIER_MIN_LOCK {
        return Err(format!(
            "locked {} below the verifier minimum {}",
            locked,
            tnet_core::v03::VERIFIER_MIN_LOCK
        ));
    }
    Ok(())
}

/// The attendance half of [`registration_admission`], separately
/// addressable so the d==0 provisional-entrant branch is unit-testable.
/// Pure integer arithmetic over the trailing duty window (`duty_log` holds
/// at most the last `STAKE_GATE_WINDOW_W` heights — the state layer
/// guarantees the bound).
pub fn attendance_ok(duty_log: &BTreeMap<u64, DutyBlock>, addr: &[u8; 33]) -> bool {
    let mut d: u64 = 0;
    let mut w: u64 = 0;
    for duty in duty_log.values() {
        if duty.drawn.contains(addr) {
            d += 1;
        }
        if duty.vouched.contains(addr) || duty.served.contains(addr) {
            w += 1;
        }
    }
    d == 0 || w * tnet_core::v03::STAKE_GATE_NUM >= d * tnet_core::v03::STAKE_GATE_DEN_QUAL
}

#[cfg(test)]
mod tests {
    use super::*;
    use tnet_core::keys;

    fn key(seed_byte: u8) -> (Vec<u8>, Vec<u8>, [u8; 33]) {
        let (sk, pk) = keys::keypair_from_seed(&[seed_byte; 32]);
        (sk, pk.clone(), tnet_core::v03::addr_bytes_of_pk(&pk))
    }

    fn signed_register(sk: &[u8], pk: &[u8], endpoint: &str) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(DOM_REGISTER_V1);
        msg.extend_from_slice(pk);
        msg.extend_from_slice(endpoint.as_bytes());
        keys::sign(sk, &msg).expect("sign")
    }

    /// State with `addr` locked at `amount` and a duty window where the
    /// leg was drawn `d` times and answered (vouched or served) `w` of
    /// them.
    fn state_with(addr: &[u8; 33], amount: u64, d: u64, w: u64) -> StateV03 {
        let mut st = StateV03::default();
        st.locked.insert(*addr, amount);
        for h in 0..d {
            let mut duty = DutyBlock::default();
            duty.drawn.insert(*addr);
            // the first `w` drawn duties are answered
            if h < w {
                duty.vouched.insert(*addr);
            }
            st.duty_log.insert(100 + h, duty);
        }
        st
    }

    #[test]
    fn good_signature_admits_and_registers() {
        let (_sk, pk, addr) = key(0xB1);
        let st = state_with(&addr, tnet_core::v03::VERIFIER_MIN_LOCK, 0, 0);
        let sig = signed_register(&_sk, &pk, "10.0.0.7:9221");
        let derived = validate_registration(&pk, "10.0.0.7:9221", &sig).expect("valid");
        assert_eq!(derived, addr, "addr is derived from the pk");
        registration_admission(&st, &derived).expect("d==0 provisional entrant admitted");
        let mut reg = VerifyRegistry::in_memory();
        reg.register(derived, pk, "10.0.0.7:9221".into(), 1);
        assert_eq!(reg.size(), 1);
    }

    #[test]
    fn bad_signature_fails_closed() {
        let (_sk, pk, _addr) = key(0xB2);
        let mut sig = signed_register(&_sk, &pk, "10.0.0.7:9221");
        sig[0] ^= 0x01;
        let err = validate_registration(&pk, "10.0.0.7:9221", &sig).expect_err("bad sig");
        assert!(err.contains("signature invalid"), "got: {err}");
    }

    #[test]
    fn short_pk_fails_closed() {
        let (_sk, pk, _addr) = key(0xB3);
        let short = &pk[..tnet_core::keys::PK_LEN - 1];
        let sig = signed_register(&_sk, short, "10.0.0.7:9221");
        let err = validate_registration(short, "10.0.0.7:9221", &sig).expect_err("short pk");
        assert!(err.contains("bytes, want"), "got: {err}");
    }

    /// The key sent does not bind the address the signature proves: the
    /// registration signs under a DIFFERENT key than the pk it claims —
    /// the derived addr would disagree with the signing identity.
    #[test]
    fn wrong_key_pair_fails_closed() {
        let (_sk1, pk1, _a1) = key(0xB4);
        let (sk2, _pk2, _a2) = key(0xB5);
        let sig = signed_register(&sk2, &pk1, "10.0.0.7:9221");
        let err = validate_registration(&pk1, "10.0.0.7:9221", &sig).expect_err("cross-key");
        assert!(err.contains("signature invalid"), "got: {err}");
    }

    #[test]
    fn endpoint_without_colon_fails_closed() {
        let (_sk, pk, _addr) = key(0xB6);
        let sig = signed_register(&_sk, &pk, "10.0.0.7");
        let err = validate_registration(&pk, "10.0.0.7", &sig).expect_err("no port");
        assert!(err.contains("host:port"), "got: {err}");
        let sig2 = signed_register(&_sk, &pk, "");
        let err2 = validate_registration(&pk, "", &sig2).expect_err("empty endpoint");
        assert!(err2.contains("endpoint is empty"), "got: {err2}");
    }

    #[test]
    fn locked_below_floor_rejected() {
        let (_sk, pk, addr) = key(0xB7);
        let st = state_with(&addr, tnet_core::v03::VERIFIER_MIN_LOCK - 1, 0, 0);
        let err = registration_admission(&st, &addr).expect_err("below floor");
        assert!(err.contains("below the verifier minimum"), "got: {err}");
        let _ = pk;
    }

    #[test]
    fn unlocked_address_rejected() {
        let (_sk, _pk, addr) = key(0xB8);
        let st = StateV03::default();
        let err = registration_admission(&st, &addr).expect_err("not locked at all");
        assert!(err.contains("below the verifier minimum"), "got: {err}");
    }

    #[test]
    fn fresh_entrant_with_no_draws_admitted() {
        let (_sk, _pk, addr) = key(0xB9);
        let st = state_with(&addr, tnet_core::v03::VERIFIER_MIN_LOCK, 0, 0);
        registration_admission(&st, &addr).expect("d==0 admits");
    }

    #[test]
    fn attendee_at_exactly_three_of_four_admitted() {
        let (_sk, _pk, addr) = key(0xBA);
        // d=4, w=3: 3*4 == 4*3 — the boundary holds (integer >=)
        let st = state_with(&addr, tnet_core::v03::VERIFIER_MIN_LOCK, 4, 3);
        registration_admission(&st, &addr).expect("3-in-4 boundary admits");
    }

    #[test]
    fn slacker_rejected() {
        let (_sk, _pk, addr) = key(0xBB);
        // d=4, w=2: 2*4=8 < 4*3=12 — below the bar
        let st = state_with(&addr, tnet_core::v03::VERIFIER_MIN_LOCK, 4, 2);
        let err = registration_admission(&st, &addr).expect_err("slacker");
        assert!(err.contains("3-in-4"), "got: {err}");
    }

    /// doc-94 fix ③: the TRANSPORT gate admits the mature-locked slacker
    /// (registration carries no quality bar) while the legacy face still
    /// refuses — the dichotomy in one frame. Below the floor the
    /// transport gate refuses with the same typed shape.
    #[test]
    fn transport_gate_admits_slacker_legacy_face_still_filters() {
        let (_sk, _pk, addr) = key(0xBE);
        let st = state_with(&addr, tnet_core::v03::VERIFIER_MIN_LOCK, 4, 2);
        registration_transport_admission(&st, &addr)
            .expect("the transport gate is the verifier-minimum lock only");
        let err = registration_admission(&st, &addr).expect_err("the legacy face still filters");
        assert!(err.contains("3-in-4"), "got: {err}");
        let thin = state_with(&addr, tnet_core::v03::VERIFIER_MIN_LOCK - 1, 0, 0);
        let err = registration_transport_admission(&thin, &addr).expect_err("below the floor");
        assert!(
            err.contains("below the verifier minimum"),
            "the typed lock refusal is verbatim: {err}"
        );
    }

    #[test]
    fn re_register_updates_endpoint_idempotently() {
        let (_sk, pk, addr) = key(0xBC);
        let mut reg = VerifyRegistry::in_memory();
        reg.register(addr, pk.clone(), "10.0.0.7:9221".into(), 1);
        reg.register(addr, pk.clone(), "10.0.0.8:9221".into(), 2);
        assert_eq!(reg.size(), 1, "re-register is an update, not a second leg");
        let legs = reg.legs_snapshot();
        assert_eq!(legs.len(), 1);
        assert_eq!(
            legs[0].endpoint, "10.0.0.8:9221",
            "the endpoint is updated in place"
        );
        assert_eq!(legs[0].registered_at, 2, "the stamp refreshes");
    }

    #[test]
    fn persistence_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "vreg_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let (_sk, pk, addr) = key(0xBD);
        let mut reg = VerifyRegistry::load(&dir);
        assert_eq!(reg.size(), 0, "fresh dir starts empty");
        reg.register(addr, pk.clone(), "10.0.0.9:9221".into(), 42);
        reg.note_latency(&addr, 250.0, true);
        // reload from disk: the leg and its measured stats survive
        let reg2 = VerifyRegistry::load(&dir);
        assert_eq!(reg2.size(), 1);
        let st = state_with(&addr, tnet_core::v03::VERIFIER_MIN_LOCK, 0, 0);
        let legs = reg2.admitted_legs(&st);
        assert_eq!(legs.len(), 1);
        assert_eq!(legs[0].endpoint, "10.0.0.9:9221");
        assert_eq!(legs[0].registered_at, 42);
        assert_eq!(legs[0].rounds, 1);
        assert_eq!(legs[0].votes, 1);
        assert!((legs[0].ewma_ms - 250.0).abs() < 1e-9);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_file_starts_loud_and_empty() {
        let dir = std::env::temp_dir().join(format!(
            "vregc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        std::fs::write(dir.join("verify_registry.json"), "{not json").expect("write");
        let reg = VerifyRegistry::load(&dir);
        assert_eq!(reg.size(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn selection_sorts_by_ewma_with_addr_tiebreak_and_splits_slate() {
        // three distinct keys; EWMA injected directly through
        // note_latency (real observations on a real registry)
        let mut reg = VerifyRegistry::in_memory();
        let mut addrs: Vec<[u8; 33]> = Vec::new();
        for (i, seed) in [0xC1u8, 0xC2, 0xC3, 0xC4, 0xC5].into_iter().enumerate() {
            let (_sk, pk, addr) = key(seed);
            addrs.push(addr);
            reg.register(addr, pk, format!("10.0.0.{i}:9221"), 1);
            // fresh legs start at the conservative default
            assert_eq!(
                reg.admitted_legs(&StateV03::default()).len(),
                0,
                "no state -> lapsed"
            );
        }
        // one shared admission state covering all five addrs
        let mut st = StateV03::default();
        for a in &addrs {
            st.locked.insert(*a, tnet_core::v03::VERIFIER_MIN_LOCK);
        }
        // latency order (ms): leg3=100 fastest, leg1=200, leg2=300,
        // leg4=400, leg0 untried (fresh default 20000 -> last)
        reg.note_latency(&addrs[3], 100.0, true);
        reg.note_latency(&addrs[1], 200.0, true);
        reg.note_latency(&addrs[2], 300.0, true);
        reg.note_latency(&addrs[4], 400.0, true);
        let ordered = reg.admitted_legs(&st);
        assert_eq!(ordered.len(), 5);
        assert_eq!(ordered[0].addr, addrs[3]);
        assert_eq!(ordered[1].addr, addrs[1]);
        assert_eq!(ordered[2].addr, addrs[2]);
        assert_eq!(ordered[3].addr, addrs[4]);
        assert_eq!(ordered[4].addr, addrs[0], "untried leg sorts last");
        // stable tie-break: equal EWMA keeps address-byte order (the two
        // 400 ms legs resolve by their address bytes, whichever way the
        // key derivation orders them)
        reg.note_latency(&addrs[0], 400.0, true);
        let ordered = reg.admitted_legs(&st);
        let (first, second) = if addrs[0] < addrs[4] {
            (addrs[0], addrs[4])
        } else {
            (addrs[4], addrs[0])
        };
        assert_eq!(ordered[3].addr, first, "tie (400) resolved by addr bytes");
        assert_eq!(ordered[4].addr, second);
        let (slate, queue) = VerifyRegistry::split_slate(ordered);
        assert_eq!(slate.len(), VERIFY_SLATE_SIZE, "active slate is exactly 3");
        assert_eq!(queue.len(), 2, "the rest is the ordered promotion queue");
        assert_eq!(slate[0].addr, addrs[3]);
        assert_eq!(queue[0].addr, first, "the queue keeps the tie-broken order");
        assert_eq!(queue[1].addr, second);
    }

    #[test]
    fn lapsed_leg_skipped_at_selection_but_kept_in_file() {
        let dir = std::env::temp_dir().join(format!(
            "vregl_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let (_sk, pk, addr) = key(0xC6);
        let mut reg = VerifyRegistry::load(&dir);
        reg.register(addr, pk, "10.0.0.9:9221".into(), 1);
        // the leg's stake lapses below the floor: selection skips it
        let st = state_with(&addr, tnet_core::v03::VERIFIER_MIN_LOCK - 1, 0, 0);
        assert_eq!(reg.admitted_legs(&st).len(), 0, "lapsed leg skipped");
        // ...but the file still carries the registration
        let reg2 = VerifyRegistry::load(&dir);
        assert_eq!(
            reg2.size(),
            1,
            "lapse is a selection-time skip, not a removal"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ewma_sharpens_toward_samples() {
        let (_sk, pk, addr) = key(0xC7);
        let mut reg = VerifyRegistry::in_memory();
        reg.register(addr, pk, "e:1".into(), 1);
        reg.note_latency(&addr, 1000.0, true);
        reg.note_latency(&addr, 2000.0, true);
        // 1000 + (2000-1000)/4 = 1250
        let st = state_with(&addr, tnet_core::v03::VERIFIER_MIN_LOCK, 0, 0);
        let legs = reg.admitted_legs(&st);
        assert!((legs[0].ewma_ms - 1250.0).abs() < 1e-9);
        assert_eq!(legs[0].votes, 2, "two delivered verdicts counted");
        assert_eq!(legs[0].rounds, 2);
        reg.note_latency(&addr, 0.0, false);
        let legs = reg.admitted_legs(&st);
        assert_eq!(
            legs[0].failures, 1,
            "a degenerate sample still counts as a failure"
        );
    }
}
