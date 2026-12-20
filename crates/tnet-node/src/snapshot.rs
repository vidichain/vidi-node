// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! D1 state snapshot sync (module-first, 2026-11-18).
//!
//! A snapshot is the full v0.3 consensus state at a CHECKPOINT height
//! (height > 0, height % [`STATE_ROOT_EVERY`] == 0), wrapped in a
//! self-describing envelope whose integrity checksum and canonical encoding
//! are verified fail-closed on load. The anchor that makes a snapshot usable
//! is the checkpoint header's `state_root`: a replica that has accepted a
//! header chain can load a snapshot at the latest checkpoint and replay only
//! the block tail from there, instead of replaying the whole ledger.
//!
//! Trust boundary (honest, echoes D2): the envelope is anchored ONLY by the
//! checkpoint header's state_root. Whoever controls the headers a replica
//! accepts can present a false root, and the snapshot then faithfully
//! reproduces that false state. Snapshots buy sync efficiency and DoS
//! resistance, not additional trust beyond the header chain — v0.3 has no
//! external checkpoint anchoring. Non-checkpoint heights carry no state_root
//! at all, so they are never snapshot points (fail-closed here); they are
//! reachable only by replaying the block tail onto the nearest earlier
//! checkpoint.
//!
//! Envelope layout (all integers little-endian):
//!
//! ```text
//! offset  0   magic   "VSNAP1"           6B
//! offset  6   height  u64                8B
//! offset 14   root    state_root         32B
//! offset 46   plen    payload length     8B
//! offset 54   payload canonical JSON      plen B
//! end-32      sha256(everything above)   32B
//! ```
//!
//! The payload is a canonical JSON rendering of every [`StateV03`] field.
//! Determinism: BTreeMap fields serialize in key order, Vec fields in stored
//! order, so two encodes of the same state are byte-identical. Decode
//! re-encodes what it parsed and requires byte equality with the payload —
//! non-canonical variants (extra keys, wrong key order) are rejected even
//! when their checksum was rebuilt. `state_root_v03` of the decoded state
//! must equal the envelope root; the caller pins the envelope root to the
//! header value via `expected_root`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tnet_core::state_v03::{state_root_v03_at, DutyBlock, StateV03};
#[cfg(test)]
use tnet_core::state_v03::state_root_v03;
use tnet_core::v03::{
    SealedRange, VouchClaimRecordV03, STATE_ROOT_EVERY, VOUCH_BATCH_K,
};

/// Envelope magic — domain tag + format version in one constant.
pub const SNAPSHOT_MAGIC: [u8; 6] = *b"VSNAP1";

// ---------------- canonical state wire format ----------------

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_fixed(s: &str, want: usize, what: &str) -> Result<Vec<u8>, String> {
    if s.len() != want * 2 {
        return Err(format!("{what}: hex length {} != {}", s.len(), want * 2));
    }
    let raw = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("{what}: {e}")))
        .collect::<Result<Vec<u8>, String>>()?;
    Ok(raw)
}

fn addr_of_hex(s: &str) -> Result<[u8; 33], String> {
    let b = hex_decode_fixed(s, 33, "address")?;
    let mut a = [0u8; 33];
    a.copy_from_slice(&b);
    Ok(a)
}

fn root_of_hex(s: &str) -> Result<[u8; 32], String> {
    let b = hex_decode_fixed(s, 32, "root")?;
    let mut r = [0u8; 32];
    r.copy_from_slice(&b);
    Ok(r)
}

/// Every [`StateV03`] field, byte slices as strict-length hex. Field order
/// and shape are part of the format: `deny_unknown_fields` plus the
/// canonical re-encode check pin the payload to exactly this rendering.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateWire {
    balances: Vec<(String, u64)>,
    locked: Vec<(String, u64)>,
    /// stored order preserved (state_root sorts a copy internally)
    unlocking: Vec<(String, u64, u64)>,
    pool: u64,
    burned: u64,
    nonces: Vec<(String, u64)>,
    /// entries keep their (credited_height, amount) order per address
    escrow: Vec<(String, Vec<(u64, u64)>)>,
    escrow_claimed: u64,
    escrow_burned: u64,
    coinbase_miner_total: u64,
    coinbase_stake_total: u64,
    pubkeys: Vec<(String, String)>,
    sealed_ranges: Vec<(String, Vec<SealedRangeWire>)>,
    slashed: Vec<(String, (u64, u64))>,
    slashed_double_seal: Vec<(String, (u64, u64))>,
    fee_pool: u64,
    fee_burned_total: u64,
    /// Governance state. Field order is format: appended after the
    /// pre-gov fields so the old payload is a prefix of the new one, but an
    /// OLD envelope still fails decode (missing fields → parse error, and
    /// its root can never re-verify under the extended leaf set) — the
    /// pre-launch format break, accepted and documented.
    /// vouch_slash_bps / challenger_share_bps / missed_vouch_penalty_bps
    gov_params: [u64; 3],
    proposals: Vec<(String, ProposalWire)>,
    locked_since: Vec<(String, u64)>,
    /// passed proposals awaiting timelock: (effective_height, param_id,
    /// new_value). Appended after the gov-params/proposal fields (format order is
    /// declaration order); an envelope without them fails at its now-unknown
    /// `yes_stake`/`no_stake` proposal fields.
    scheduled: Vec<(u64, u8, u16)>,
    /// vouch-equivocation confiscations: (signer, target_height, amount)
    /// — appended after the scheduled fields; an envelope without them fails at its
    /// missing `slashed_vouch` field.
    slashed_vouch: Vec<(String, u64, u64)>,
    /// Per-block duty rosters for the stake gate: (height, drawn addresses,
    /// vouched addresses), ascending height, each set in address byte order
    /// — exactly the BTree iteration order the state root's duty leaves
    /// commit to. Presence-gated append: the key is SKIPPED while the log
    /// is empty, so a pre-gate payload stays byte-identical to the pre-duty
    /// format, and a payload carrying the key empty is non-canonical
    /// (rejected by the re-encode equality check). A non-empty `duty_log`
    /// key is an unknown field to every pre-duty reader — the old binary
    /// fails loudly instead of mis-decoding. On decode a missing key means
    /// the empty (pre-gate) face; the envelope's state_root re-verify keeps
    /// a stripped gated payload from ever passing, since its duty leaves
    /// cannot be reproduced from an empty log.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    duty_log: Vec<(u64, Vec<String>, Vec<String>)>,
    /// The node-local verified-claim records still carriable at this
    /// checkpoint — `(claim_digest, signer, anchor_hash, anchor_height,
    /// first_seen_height)`, ascending digest byte order. PRESENCE-GATED
    /// append, the same convention as `duty_log`: the key is SKIPPED while
    /// the records are empty (the shipped batch gate keeps them empty at
    /// every height, so every payload is byte-identical to the pre-claim
    /// format), and a payload carrying the key empty is non-canonical
    /// (rejected by the re-encode equality check).
    ///
    /// WHY this rides the snapshot at all (the activation-blocking seam):
    /// the verified-claim table is a node-local DERIVED CACHE, never
    /// consensus state — it does not enter state_root or StateV03 — but a
    /// node booting from a checkpoint holds no pre-boot blocks, so a REF
    /// entry naming a claim whose first sighting committed before the
    /// checkpoint could not resolve for the first K post-boot blocks: the
    /// walk horizon has no held row there and no body the node holds can
    /// rebuild the record, so every such block would be typed-rejected and
    /// the boot node would stall behind block C+1 forever. The envelope
    /// already carries the checkpoint's authoritative state; carrying the
    /// ≤ K·MAX_VOUCHES still-carriable records is the SAME trust anchor
    /// (checksum + canonical re-encode + root re-verify bind the payload),
    /// and it keeps the boot node's acceptance judgment identical to every
    /// full node's. Records die with their window: a claim whose
    /// `anchor_height + VOUCH_BATCH_K <= checkpoint` can never be carried
    /// again, so it is not written. Fail-closed decode: strict hex faces,
    /// signer ver byte, and the anchor arithmetic re-checked against the
    /// envelope height.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    claim_table: Vec<(String, String, String, u64, u64)>,
    /// The checkpoint's PRE-CHECKPOINT spine anchors — the chain hashes at
    /// heights C−1, C−2, … C−(K−1) in DESCENDING height order (index i is
    /// height C−1−i), strict 32B hex. PRESENCE-GATED append, the same
    /// convention as `claim_table`: the key is SKIPPED while the list is
    /// empty (the shipped batch gate keeps it empty at every height, so
    /// every payload is byte-identical to the pre-pin format), and a
    /// payload carrying the key empty is non-canonical (rejected by the
    /// re-encode equality check).
    ///
    /// WHY this rides the snapshot (the activation-blocking walk horizon):
    /// the batch checker's K-step prev-link walk asks `hash_at(carrying − d)`
    /// for d = 1..K, and a marker-joined boot holds no rows for
    /// C−1..C−(K−1) — yet blocks C+1..C+K−1 legally carry claims anchored
    /// there (a block at C+1 can anchor as deep as C+1−K = C−(K−1)). The
    /// envelope already pins the ONE checkpoint height (the anchor facts);
    /// these K−1 hashes extend the same trust anchor (checksum + canonical
    /// re-encode + root re-verify bind the payload) over the rest of the
    /// walk horizon, so a snapshot-booted node's acceptance judgment is
    /// identical to every full-history node's for the first K blocks after
    /// every checkpoint. Fail-closed decode: strict 32B hex faces, at most
    /// K−1 entries (never deeper than the walk asks), and never more
    /// entries than the chain has heights below the checkpoint (the implied
    /// heights stay ≥ 1). A SHORTER list is honest (a writer that holds
    /// fewer rows pins fewer facts — the missing heights fail the walk
    /// typed, exactly like today) and never a guess.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pre_anchor_hashes: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposalWire {
    param_id: u8,
    new_value: u16,
    proposed_at: u64,
    deposit_from: String,
    voters: Vec<(String, bool)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedRangeWire {
    first: u64,
    last: u64,
    root: String,
    count: u32,
    sig: String,
    /// inline pk iff the original seal carried one (carries_pk)
    pk: Option<String>,
}

fn state_to_wire(
    st: &StateV03,
    height: u64,
    claim_table: &tnet_core::v03::VouchClaimTableV03,
    pre_anchor_hashes: &[[u8; 32]],
) -> StateWire {
    StateWire {
        balances: st.balances.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        locked: st.locked.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        unlocking: st
            .unlocking
            .iter()
            .map(|(a, v, m)| (hex_encode(a), *v, *m))
            .collect(),
        pool: st.pool,
        burned: st.burned,
        nonces: st.nonces.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        escrow: st
            .escrow
            .iter()
            .map(|(a, es)| (hex_encode(a), es.clone()))
            .collect(),
        escrow_claimed: st.escrow_claimed,
        escrow_burned: st.escrow_burned,
        coinbase_miner_total: st.coinbase_miner_total,
        coinbase_stake_total: st.coinbase_stake_total,
        pubkeys: st
            .pubkeys
            .iter()
            .map(|(a, pk)| (hex_encode(a), hex_encode(pk)))
            .collect(),
        sealed_ranges: st
            .sealed_ranges
            .iter()
            .map(|(a, rs)| {
                (
                    hex_encode(a),
                    rs.iter()
                        .map(|r| SealedRangeWire {
                            first: r.first,
                            last: r.last,
                            root: hex_encode(&r.block_root),
                            count: r.count,
                            sig: hex_encode(&r.sig),
                            pk: r.pk.as_deref().map(hex_encode),
                        })
                        .collect(),
                )
            })
            .collect(),
        slashed: st.slashed.iter().map(|(a, v)| (hex_encode(a), *v)).collect(),
        slashed_double_seal: st
            .slashed_double_seal
            .iter()
            .map(|(a, v)| (hex_encode(a), *v))
            .collect(),
        fee_pool: st.fee_pool,
        fee_burned_total: st.fee_burned_total,
        gov_params: [
            st.gov_params.vouch_slash_bps as u64,
            st.gov_params.challenger_share_bps as u64,
            st.gov_params.missed_vouch_penalty_bps as u64,
        ],
        proposals: st
            .proposals
            .iter()
            .map(|(id, p)| {
                (
                    hex_encode(id),
                    ProposalWire {
                        param_id: p.param_id,
                        new_value: p.new_value,
                        proposed_at: p.proposed_at,
                        deposit_from: hex_encode(&p.deposit_from),
                        voters: p
                            .voters
                            .iter()
                            .map(|(a, d)| (hex_encode(a), *d))
                            .collect(),
                    },
                )
            })
            .collect(),
        locked_since: st
            .locked_since
            .iter()
            .map(|(a, s)| (hex_encode(a), *s))
            .collect(),
        scheduled: st
            .scheduled
            .iter()
            .map(|((eff, pid), v)| (*eff, *pid, *v))
            .collect(),
        slashed_vouch: st
            .slashed_vouch
            .iter()
            .map(|((a, h), v)| (hex_encode(a), *h, *v))
            .collect(),
        duty_log: st
            .duty_log
            .iter()
            .map(|(h, d)| {
                (
                    *h,
                    d.drawn.iter().map(|a| hex_encode(a)).collect::<Vec<_>>(),
                    d.vouched.iter().map(|a| hex_encode(a)).collect::<Vec<_>>(),
                )
            })
            .collect(),
        // Still-carriable verified claims, digest-ascending (canonical:
        // independent of the table's internal map order). The filter is the
        // same window predicate the table's own trim uses — a claim whose
        // anchor can no longer be carried is dead weight no post-checkpoint
        // ref can name, so it is not written.
        claim_table: claim_table_wire(claim_table, height),
        // The checkpoint's pre-checkpoint spine anchors, DESCENDING height
        // (C−1 first — the caller passes them in that order; the implied
        // heights are the format). Empty below the batch gate's pin
        // horizon — the presence-gate keeps every shipped payload
        // byte-identical to the pre-pin format.
        pre_anchor_hashes: pre_anchor_hashes
            .iter()
            .map(|h| hex_encode(h))
            .collect(),
    }
}

#[allow(clippy::field_reassign_with_default)] // keep: the lint fires on the per-field assignment line, so a statement-level allow cannot reach it; field-by-field reconstruction keeps every map33 call a fail-closed face
fn wire_to_state(w: StateWire) -> Result<StateV03, String> {
    fn map33(
        pairs: Vec<(String, u64)>,
        what: &str,
    ) -> Result<std::collections::BTreeMap<[u8; 33], u64>, String> {
        pairs
            .into_iter()
            .map(|(a, v)| Ok((addr_of_hex(&a)?, v)))
            .collect::<Result<std::collections::BTreeMap<[u8; 33], u64>, String>>()
            .map_err(|e: String| format!("{what}: {e}"))
    }
    // field-by-field reconstruction: each map33 is its own fail-closed face
    let mut st = StateV03::default();
    st.balances = map33(w.balances, "balances")?;
    st.locked = map33(w.locked, "locked")?;
    st.nonces = map33(w.nonces, "nonces")?;
    for (a, v, m) in w.unlocking {
        st.unlocking.push((addr_of_hex(&a)?, v, m));
    }
    st.pool = w.pool;
    st.burned = w.burned;
    for (a, entries) in w.escrow {
        st.escrow.insert(addr_of_hex(&a)?, entries);
    }
    st.escrow_claimed = w.escrow_claimed;
    st.escrow_burned = w.escrow_burned;
    st.coinbase_miner_total = w.coinbase_miner_total;
    st.coinbase_stake_total = w.coinbase_stake_total;
    for (a, pk_hex) in w.pubkeys {
        let pk = hex_decode_fixed(&pk_hex, 2592, "pubkey (ML-DSA-87)")?;
        st.pubkeys.insert(addr_of_hex(&a)?, pk);
    }
    for (a, ranges) in w.sealed_ranges {
        let a = addr_of_hex(&a)?;
        let mut out = Vec::with_capacity(ranges.len());
        for r in ranges {
            out.push(SealedRange {
                first: r.first,
                last: r.last,
                block_root: root_of_hex(&r.root)?,
                count: r.count,
                sig: hex_decode_fixed(&r.sig, 4627, "seal signature (ML-DSA-87)")?,
                pk: match r.pk {
                    Some(p) => Some(hex_decode_fixed(&p, 2592, "sealed-range inline pk")?),
                    None => None,
                },
            });
        }
        st.sealed_ranges.insert(a, out);
    }
    for (a, v) in w.slashed {
        st.slashed.insert(addr_of_hex(&a)?, v);
    }
    for (a, v) in w.slashed_double_seal {
        st.slashed_double_seal.insert(addr_of_hex(&a)?, v);
    }
    st.fee_pool = w.fee_pool;
    st.fee_burned_total = w.fee_burned_total;
    // governance state. Fail-closed on the way in — the parameter
    // triple must be a valid GovParams (real validation, not a cast), the
    // deposit owner is a 33B address, every voter is a 33B address, and the
    // decoded proposals must re-commit to the ids they are stored under
    // (the state-root check over the GovProposals leaves enforces the same
    // thing independently — this is the human-readable half of the pair).
    let [vs, cs, mv] = w.gov_params;
    let to_u16 = |v: u64, what: &str| -> Result<u16, String> {
        u16::try_from(v).map_err(|_| format!("gov_params.{what}: {v} exceeds u16"))
    };
    let gp = tnet_core::gov::GovParams {
        vouch_slash_bps: to_u16(vs, "vouch_slash_bps")?,
        challenger_share_bps: to_u16(cs, "challenger_share_bps")?,
        missed_vouch_penalty_bps: to_u16(mv, "missed_vouch_penalty_bps")?,
    };
    tnet_core::gov::validate_gov_params(&gp)?;
    st.gov_params = gp;
    for (id_hex, p) in w.proposals {
        let id = root_of_hex(&id_hex)?;
        let mut voters = std::collections::BTreeMap::new();
        for (a, d) in p.voters {
            voters.insert(addr_of_hex(&a)?, d);
        }
        let prop = tnet_core::gov::GovProposal {
            param_id: p.param_id,
            new_value: p.new_value,
            proposed_at: p.proposed_at,
            deposit_from: addr_of_hex(&p.deposit_from)?,
            voters,
        };
        st.proposals.insert(id, prop);
    }
    for (a, s) in w.locked_since {
        st.locked_since.insert(addr_of_hex(&a)?, s);
    }
    // scheduled timelock entries — the param must be a REAL id
    // (fail-closed), the value's range re-checks at effectuation anyway.
    for (eff, pid, v) in w.scheduled {
        if tnet_core::gov::gov_param_range(pid).is_none() {
            return Err(format!("scheduled entry names unknown gov param id {pid}"));
        }
        st.scheduled.insert((eff, pid), v);
    }
    for (a, h, v) in w.slashed_vouch {
        st.slashed_vouch.insert((addr_of_hex(&a)?, h), v);
    }
    // duty rosters — fail-closed on the way in: heights are nonzero and
    // unique (a duplicate would silently overwrite a block's duty face),
    // every address is a strict 33B face, and vouched is always a subset
    // of drawn (the write face filters carried signers to the drawn
    // roster; a vouched-only address names a duty face consensus can
    // never produce).
    for (h, drawn_hex, vouched_hex) in w.duty_log {
        if h == 0 {
            return Err("duty_log entry at height 0".into());
        }
        if st.duty_log.contains_key(&h) {
            return Err(format!("duty_log duplicate height {h}"));
        }
        let mut drawn = std::collections::BTreeSet::new();
        for a in &drawn_hex {
            drawn.insert(addr_of_hex(a)?);
        }
        let mut vouched = std::collections::BTreeSet::new();
        for a in &vouched_hex {
            let a = addr_of_hex(a)?;
            if !drawn.contains(&a) {
                return Err(format!("duty_log height {h}: vouched address not drawn"));
            }
            vouched.insert(a);
        }
        st.duty_log.insert(h, DutyBlock { served: Default::default(), drawn, vouched });
    }
    Ok(st)
}

/// The still-carriable verified-claim records — NOT consensus state
/// (nothing here touches StateV03/state_root); this is the wire rendering
/// the envelope carries so a checkpoint-booted node can resolve REF entries
/// naming pre-boot first sightings. The caller passes the node-local table;
/// digest-ascending order ([`tnet_core::v03::VouchClaimTableV03::records_sorted`])
/// keeps the payload canonical regardless of the map layout. Only records
/// whose claim can still be carried after the checkpoint are written — the
/// same window predicate the table's own trim uses.
fn claim_table_wire(
    claim_table: &tnet_core::v03::VouchClaimTableV03,
    height: u64,
) -> Vec<(String, String, String, u64, u64)> {
    claim_table
        .records_sorted()
        .into_iter()
        .filter(|(_, rec)| {
            rec.anchor_height <= height
                && rec.anchor_height.saturating_add(VOUCH_BATCH_K) > height
        })
        .map(|(digest, rec)| {
            (
                hex_encode(&digest),
                hex_encode(&rec.signer),
                hex_encode(&rec.anchor_hash),
                rec.anchor_height,
                rec.first_seen_height,
            )
        })
        .collect()
}

/// Decode-face counterpart of [`claim_table_wire`]: strict hex faces,
/// signer ver byte, and the anchor arithmetic re-checked against the
/// envelope height — a record whose claim can no longer be carried (or
/// whose anchor lies after the checkpoint) is a non-canonical impossibility
/// the writer never produces, so decode refuses it.
fn claim_records_of_wire(
    rows: Vec<(String, String, String, u64, u64)>,
    height: u64,
) -> Result<Vec<([u8; 32], VouchClaimRecordV03)>, String> {
    let mut out = Vec::with_capacity(rows.len());
    let mut prev_digest: Option<[u8; 32]> = None;
    for (i, (digest_hex, signer_hex, anchor_hex, anchor_height, first_seen)) in
        rows.into_iter().enumerate()
    {
        let what = format!("claim_table[{i}]");
        let digest_raw = hex_decode_fixed(&digest_hex, 32, &format!("{what} digest"))?;
        let digest: [u8; 32] = digest_raw
            .try_into()
            .map_err(|_| format!("{what}: digest not 32B"))?;
        // digest-ascending is the canonical order; a violation means the
        // payload was not produced by the writer (re-encode equality would
        // also catch it; the explicit check keeps the failure typed)
        if let Some(prev) = prev_digest {
            if digest <= prev {
                return Err(format!("{what}: digest order not ascending"));
            }
        }
        prev_digest = Some(digest);
        let signer_raw = hex_decode_fixed(&signer_hex, 33, &format!("{what} signer"))?;
        let signer: [u8; 33] = signer_raw
            .try_into()
            .map_err(|_| format!("{what}: signer not 33B"))?;
        if signer[0] != 0x01 {
            return Err(format!("{what}: signer ver byte != 0x01 (fail-closed)"));
        }
        let anchor_raw = hex_decode_fixed(&anchor_hex, 32, &format!("{what} anchor_hash"))?;
        let anchor_hash: [u8; 32] = anchor_raw
            .try_into()
            .map_err(|_| format!("{what}: anchor_hash not 32B"))?;
        // the anchor is a PAST block at the checkpoint, and the record only
        // rides while its claim can still be carried by a post-checkpoint
        // template (anchor + K > height) — the same predicate that gated the
        // write face
        if anchor_height > height {
            return Err(format!(
                "{what}: anchor height {anchor_height} is after the checkpoint {height}"
            ));
        }
        if anchor_height.saturating_add(VOUCH_BATCH_K) <= height {
            return Err(format!(
                "{what}: claim expired at the checkpoint (anchor {anchor_height} + {VOUCH_BATCH_K} <= {height})"
            ));
        }
        // a first sighting rides a block AFTER its anchor (d >= 1) and at or
        // before the checkpoint
        if first_seen <= anchor_height || first_seen > height {
            return Err(format!(
                "{what}: first_seen {first_seen} not in ({anchor_height}, {height}]"
            ));
        }
        out.push((
            digest,
            VouchClaimRecordV03 {
                signer,
                anchor_hash,
                anchor_height,
                first_seen_height: first_seen,
            },
        ));
    }
    Ok(out)
}

/// Decode-face counterpart of the `pre_anchor_hashes` write face: strict
/// 32B hex, at most K−1 entries (the walk never asks deeper), and never
/// more entries than the chain has heights below the checkpoint (the
/// implied height C−1−i must stay ≥ 1). DESCENDING height order is the
/// format (index i is height C−1−i); the canonical re-encode equality
/// check pins whatever order the writer produced.
fn pre_anchor_hashes_of_wire(
    rows: Vec<String>,
    height: u64,
) -> Result<Vec<[u8; 32]>, String> {
    if rows.len() as u64 > VOUCH_BATCH_K.saturating_sub(1) {
        return Err(format!(
            "pre_anchor_hashes: {} entries exceed the K−1 walk horizon ({}−1)",
            rows.len(),
            VOUCH_BATCH_K
        ));
    }
    if rows.len() as u64 >= height {
        return Err(format!(
            "pre_anchor_hashes: {} entries descend past height 1 at checkpoint {height}",
            rows.len()
        ));
    }
    rows.into_iter()
        .enumerate()
        .map(|(i, hex)| {
            let raw = hex_decode_fixed(&hex, 32, &format!("pre_anchor_hashes[{i}]"))?;
            let mut h = [0u8; 32];
            h.copy_from_slice(&raw);
            Ok(h)
        })
        .collect()
}

// ---------------- envelope ----------------

fn assemble_envelope(height: u64, root: [u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(54 + payload.len() + 32);
    out.extend_from_slice(&SNAPSHOT_MAGIC);
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&root);
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(payload);
    let mut h = Sha256::new();
    h.update(&out);
    out.extend_from_slice(&h.finalize());
    out
}

fn canonical_payload(
    st: &StateV03,
    height: u64,
    claim_table: &tnet_core::v03::VouchClaimTableV03,
    pre_anchor_hashes: &[[u8; 32]],
) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&state_to_wire(st, height, claim_table, pre_anchor_hashes))
        .map_err(|e| format!("payload serialize: {e}"))
}

/// A decoded, fully verified snapshot: height, the root it is anchored by,
/// the reconstructed state, the still-carriable verified-claim records the
/// envelope carried for the boot face (empty at every pre-claim height; NOT
/// consensus state — the caller seeds its node-local table), digest-keyed
/// (the digest IS the table key a REF entry names), and the checkpoint's
/// pre-checkpoint spine anchors (empty below the batch pin horizon; the
/// caller pins them into its snapshot anchor so the K-walk answers below
/// the checkpoint like a full-history node's).
#[derive(Debug)]
pub struct DecodedSnapshot {
    pub height: u64,
    pub state_root: [u8; 32],
    pub state: StateV03,
    pub claim_table: Vec<([u8; 32], VouchClaimRecordV03)>,
    /// Heights are IMPLIED by position: index i is height C−1−i (descending,
    /// fail-closed decoded). The installer maps them onto its pinned anchor
    /// facts.
    pub pre_anchor_hashes: Vec<[u8; 32]>,
}

/// Encode the state at a checkpoint height into an envelope. Fails closed
/// for non-checkpoint heights (no header root could anchor them). The
/// node-local claim table rides the payload (presence-gated: empty at every
/// height while the records are empty, byte-identical to the pre-claim
/// format) so a checkpoint-booted node can resolve REF entries naming
/// pre-boot first sightings, and `pre_anchor_hashes` rides the same way
/// (DESCENDING height, C−1 first — the caller derives them from its held
/// rows; empty below the batch pin horizon) so the K-step walk answers
/// below the checkpoint.
pub fn encode_snapshot(
    height: u64,
    st: &StateV03,
    claim_table: &tnet_core::v03::VouchClaimTableV03,
    pre_anchor_hashes: &[[u8; 32]],
) -> Result<Vec<u8>, String> {
    if height == 0 || !height.is_multiple_of(STATE_ROOT_EVERY) {
        return Err(format!(
            "height {height} is not a checkpoint (want > 0, % {STATE_ROOT_EVERY} == 0)"
        ));
    }
    // the HEIGHT-AWARE gate (observer ruling 2026-12-20): the envelope
    // commits the root the checkpoint header binds, so it derives through
    // the same face the acceptance/replay chain validates the header with
    let root = state_root_v03_at(st, height);
    let payload = canonical_payload(st, height, claim_table, pre_anchor_hashes)?;
    Ok(assemble_envelope(height, root, &payload))
}

/// Decode + verify an envelope. Checks, in order: shape, magic, checksum,
/// height rule, strict payload parse, canonical re-encode equality,
/// `state_root_v03_at(state, height) == root`, and — when supplied — `root ==
/// expected_root` (the replica pins this to the checkpoint header value).
pub fn decode_snapshot(
    bytes: &[u8],
    expected_root: Option<&[u8; 32]>,
) -> Result<DecodedSnapshot, String> {
    if bytes.len() < 54 + 32 {
        return Err(format!("envelope too short: {} bytes", bytes.len()));
    }
    if bytes[..6] != SNAPSHOT_MAGIC {
        return Err("bad magic (not a v1 snapshot envelope)".into());
    }
    let body = &bytes[..bytes.len() - 32];
    let mut h = Sha256::new();
    h.update(body);
    let got = h.finalize();
    if got.as_slice() != &bytes[bytes.len() - 32..] {
        return Err("checksum mismatch (envelope corrupted or truncated)".into());
    }
    let height = u64::from_le_bytes(bytes[6..14].try_into().expect("height 8B"));
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[14..46]);
    let plen = u64::from_le_bytes(bytes[46..54].try_into().expect("plen 8B")) as usize;
    if bytes.len() != 54 + plen + 32 {
        return Err(format!(
            "payload length mismatch: declared {plen}, envelope holds {}",
            bytes.len() - 54 - 32
        ));
    }
    if height == 0 || height % STATE_ROOT_EVERY != 0 {
        return Err(format!(
            "envelope height {height} is not a checkpoint (want > 0, % {STATE_ROOT_EVERY} == 0)"
        ));
    }
    let payload = &bytes[54..54 + plen];
    let wire: StateWire =
        serde_json::from_slice(payload).map_err(|e| format!("payload parse: {e}"))?;
    let re = serde_json::to_vec(&wire).map_err(|e| format!("re-encode: {e}"))?;
    if re.as_slice() != payload {
        return Err("payload is not canonical (re-encode differs)".into());
    }
    // the node-local claim records and the pre-checkpoint spine anchors
    // come off the wire BEFORE it moves into the state reconstruction
    // (they are NOT consensus state — see the fields' contracts); the
    // fail-closed faces re-check every record's arithmetic against THIS
    // envelope's height
    let claim_table = claim_records_of_wire(wire.claim_table.clone(), height)?;
    let pre_anchor_hashes =
        pre_anchor_hashes_of_wire(wire.pre_anchor_hashes.clone(), height)?;
    let state = wire_to_state(wire)?;
    // the HEIGHT-AWARE gate (observer ruling 2026-12-20): verify against
    // the envelope's OWN height — the same face encode_snapshot committed
    let actual = state_root_v03_at(&state, height);
    if actual != root {
        return Err(format!(
            "state root mismatch: envelope says {}, state hashes to {}",
            hex_encode(&root),
            hex_encode(&actual)
        ));
    }
    if let Some(want) = expected_root {
        if *want != root {
            return Err(format!(
                "root is not the pinned header root: want {}, got {}",
                hex_encode(want),
                hex_encode(&root)
            ));
        }
    }
    Ok(DecodedSnapshot {
        height,
        state_root: root,
        state,
        claim_table,
        pre_anchor_hashes,
    })
}

// ---------------- transport chunking ----------------
//
// The envelope FORMAT is untouched: chunking slices the encoded envelope
// bytes for transport only. A reassembled transfer is byte-identical to the
// single-shot envelope (pinned below), and the install path is the existing
// VSNAP1 decode + install with every check unchanged. No caps live here —
// this module stays pure; the caller passes the user-approved chunk size
// (limits::SNAPSHOT_CHUNK_MAX_BYTES) and the RPC verbs enforce the size /
// count / quota caps.

/// Slice an encoded envelope into consecutive `chunk_size`-byte pieces
/// (last piece short) plus the per-chunk sha256 manifest in index order.
/// Pure: no cap checks (count/size are the verbs' job); degenerate inputs
/// are typed errors.
///
/// The split face: (chunks, per-chunk sha256 ids).
pub type ChunkedEnvelope = (Vec<Vec<u8>>, Vec<[u8; 32]>);

pub fn chunk_envelope(
    env: &[u8],
    chunk_size: usize,
) -> Result<ChunkedEnvelope, String> {
    if chunk_size == 0 {
        return Err("chunk size 0".into());
    }
    if env.is_empty() {
        return Err("empty envelope".into());
    }
    let mut chunks = Vec::new();
    let mut manifest = Vec::new();
    for piece in env.chunks(chunk_size) {
        manifest.push(Sha256::digest(piece).into());
        chunks.push(piece.to_vec());
    }
    Ok((chunks, manifest))
}

/// The transfer anchor: `sha256(manifest ‖ root ‖ height)` — manifest is the
/// concatenation of the per-chunk 32B digests in index order, root the raw
/// 32B state root the envelope is pinned to, height little-endian u64 (the
/// envelope's own integer convention). The layout is wire: pinned by a
/// hand-built-preimage test below; moving it is a format change.
pub fn chunk_root(manifest: &[[u8; 32]], root: &[u8; 32], height: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    for m in manifest {
        h.update(m);
    }
    h.update(root);
    h.update(height.to_le_bytes());
    h.finalize().into()
}

// ---------------- tests ----------------

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(tag: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = tag;
        a
    }

    fn pk(tag: u8) -> Vec<u8> {
        vec![tag; 2592]
    }

    /// A state touching every component, stored order deliberately not the
    /// sorted order (state_root sorts a copy; the wire preserves storage).
    fn rich_state() -> StateV03 {
        let mut st = StateV03::default();
        st.balances.insert(addr(1), 111);
        st.balances.insert(addr(2), 222);
        st.locked.insert(addr(1), 33);
        st.unlocking.push((addr(2), 44, 900));
        st.unlocking.push((addr(1), 10, 800));
        st.pool = 55;
        st.burned = 6;
        st.nonces.insert(addr(1), 3);
        st.escrow.insert(addr(1), vec![(100, 700), (101, 800)]);
        st.escrow.insert(addr(2), vec![(102, 900)]);
        st.escrow_claimed = 7;
        st.escrow_burned = 8;
        st.coinbase_miner_total = 9;
        st.coinbase_stake_total = 10;
        st.pubkeys.insert(addr(1), pk(0xaa));
        st.sealed_ranges.insert(
            addr(1),
            vec![SealedRange {
                first: 1,
                last: 4,
                block_root: [9u8; 32],
                count: 4,
                sig: vec![7u8; 4627],
                pk: Some(pk(0xbb)),
            }],
        );
        st.sealed_ranges.insert(
            addr(2),
            vec![SealedRange {
                first: 5,
                last: 9,
                block_root: [8u8; 32],
                count: 5,
                sig: vec![6u8; 4627],
                pk: None,
            }],
        );
        st.slashed.insert(addr(2), (12, 100));
        st.slashed_double_seal.insert(addr(3), (50, 12345));
        // governance components: flipped params (NOT the genesis
        // values, so a default-shaped payload cannot pass for this state),
        // one open proposal with two voters, one locked_since entry.
        st.gov_params.vouch_slash_bps = 2500;
        st.gov_params.challenger_share_bps = 4999;
        let mut voters = std::collections::BTreeMap::new();
        voters.insert(addr(4), true);
        voters.insert(addr(5), false);
        st.proposals.insert(
            [0xABu8; 32],
            tnet_core::gov::GovProposal {
                param_id: 1,
                new_value: 5000,
                proposed_at: 4_000,
                deposit_from: addr(6),
                voters,
            },
        );
        st.locked_since.insert(addr(1), 3_950);
        // one scheduled timelock entry
        st.scheduled.insert((4_030, 1), 5000);
        // one vouch-equivocation confiscation
        st.slashed_vouch.insert((addr(3), 300), 777);
        st
    }

    #[test]
    fn roundtrip_preserves_every_field() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        let dec = decode_snapshot(&enc, None).expect("decode");
        assert_eq!(dec.height, 50);
        // the envelope root rides the height-aware face at the envelope's
        // own height (the face encode_snapshot derives with — the
        // heightless tip posture turned with the draw pin)
        assert_eq!(dec.state_root, state_root_v03_at(&st, 50));
        assert_eq!(dec.state, st, "all 22 fields must survive the roundtrip");
        // deterministic: a second encode is byte-identical
        assert_eq!(encode_snapshot(50, &st, &Default::default(), &[]).expect("encode 2"), enc);
    }

    /// The governance state rides the envelope and the decoded
    /// proposals re-commit under the ids they were stored with.
    #[test]
    fn gov_state_roundtrips_exactly() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        let dec = decode_snapshot(&enc, None).expect("decode");
        let prop = dec.state.proposals.get(&[0xABu8; 32]).expect("proposal id");
        assert_eq!(prop.param_id, 1);
        assert_eq!(prop.new_value, 5000);
        assert_eq!(prop.deposit_from, addr(6));
        assert_eq!(prop.voters.len(), 2);
        assert_eq!(prop.voters.get(&addr(4)), Some(&true));
        assert_eq!(dec.state.locked_since.get(&addr(1)), Some(&3_950));
        assert_eq!(dec.state.gov_params.vouch_slash_bps, 2500);
        assert_eq!(dec.state.scheduled.get(&(4_030, 1)), Some(&5000));
        assert_eq!(dec.state.slashed_vouch.get(&(addr(3), 300)), Some(&777));
        // and the commitment recomputed from the DECODED proposal equals the
        // one computed pre-encode (the wire preserves the commitment input)
        let orig = st.proposals.get(&[0xABu8; 32]).unwrap();
        assert_eq!(
            tnet_core::gov::gov_proposal_commitment(prop),
            tnet_core::gov::gov_proposal_commitment(orig)
        );
    }

    /// The stake gate's duty faces ride the envelope: entries inserted out
    /// of key order still encode deterministically (BTree iteration order
    /// is the encode order), the decoded duty_log equals the original, and
    /// the state root re-verifies against the pinned checkpoint root
    /// (height 250 — the first gated checkpoint face).
    #[test]
    fn duty_log_roundtrips_exactly() {
        let mut st = rich_state();
        // two gated blocks, inserted out of key order on purpose; drawn
        // without vouched is a signer who missed duty; vouched ⊆ drawn is
        // the write-face invariant (settle_stake_share filters carried
        // signers to the drawn roster).
        let mut missed = DutyBlock::default();
        missed.drawn.insert(addr(1));
        missed.drawn.insert(addr(3));
        st.duty_log.insert(251, missed);
        let mut hit = DutyBlock::default();
        hit.drawn.insert(addr(1));
        hit.drawn.insert(addr(2));
        hit.vouched.insert(addr(2));
        st.duty_log.insert(250, hit);
        let enc = encode_snapshot(250, &st, &Default::default(), &[]).expect("encode");
        let dec = decode_snapshot(&enc, Some(&state_root_v03_at(&st, 250))).expect("decode");
        assert_eq!(dec.height, 250);
        assert_eq!(dec.state_root, state_root_v03_at(&st, 250), "root re-verifies");
        assert_eq!(dec.state.duty_log, st.duty_log, "duty_log equality");
        assert_eq!(dec.state, st, "full state equality incl. duty_log");
        // deterministic: a second encode is byte-identical
        assert_eq!(encode_snapshot(250, &st, &Default::default(), &[]).expect("encode 2"), enc);
    }

    /// Byte-identity pin against the pre-duty format: a state with an empty
    /// duty_log encodes the EXACT pre-duty payload (golden literal, the
    /// field set ends at `slashed_vouch`), an envelope with the empty
    /// `duty_log` key sneaked in is non-canonical (the re-encode skips the
    /// empty key), and the pre-duty payload still decodes under the
    /// extended wire — a missing key is the empty face, anchored by the
    /// state-root re-verify.
    #[test]
    fn empty_duty_log_keeps_the_pre_duty_bytes() {
        // minimal state; the default gov_params are the genesis pack
        // (1000, 1000, 0)
        let mut st = StateV03::default();
        st.balances.insert(addr(1), 1);
        let pre_duty_payload = format!(
            r#"{{"balances":[["{a1}",1]],"locked":[],"unlocking":[],"pool":0,"burned":0,"nonces":[],"escrow":[],"escrow_claimed":0,"escrow_burned":0,"coinbase_miner_total":0,"coinbase_stake_total":0,"pubkeys":[],"sealed_ranges":[],"slashed":[],"slashed_double_seal":[],"fee_pool":0,"fee_burned_total":0,"gov_params":[1000,1000,0],"proposals":[],"locked_since":[],"scheduled":[],"slashed_vouch":[]}}"#,
            a1 = hex_encode(&addr(1))
        );
        let payload = canonical_payload(&st, 50, &Default::default(), &[]).expect("payload");
        assert_eq!(
            std::str::from_utf8(&payload).expect("utf8"),
            pre_duty_payload,
            "empty duty_log encodes byte-identical to the pre-duty format"
        );
        // the full envelope round-trips with the pinned root
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        let dec = decode_snapshot(&enc, Some(&state_root_v03_at(&st, 50))).expect("decode");
        assert_eq!(
            dec.state, st,
            "pre-duty payload decodes under the extended wire"
        );
        // the empty key itself is non-canonical: the re-encode skips it and
        // the byte-equality check refuses the payload
        let patched = format!(
            "{},\"duty_log\":[]}}",
            &pre_duty_payload[..pre_duty_payload.len() - 1]
        );
        let raw = assemble_envelope(50, state_root_v03_at(&st, 50), patched.as_bytes());
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(
            err.contains("canonical"),
            "empty duty_log key must be non-canonical: {err}"
        );
    }

    /// The duty_log decode face is fail-closed: a duplicate height would
    /// silently overwrite a block's duty face, a height-0 entry names a
    /// block that cannot exist, and a vouched-only address names a duty
    /// face consensus can never produce.
    #[test]
    fn duty_log_decode_fails_closed_on_impossible_faces() {
        let mut st = rich_state();
        let mut duty = DutyBlock::default();
        duty.drawn.insert(addr(1));
        st.duty_log.insert(250, duty);
        let root = state_root_v03_at(&st, 250);
        // duplicate height
        let mut wire = state_to_wire(&st, 50, &Default::default(), &[]);
        let dup = wire.duty_log[0].clone();
        wire.duty_log.push(dup);
        let raw = assemble_envelope(250, root, &serde_json::to_vec(&wire).expect("wire"));
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("duplicate height"), "got: {err}");
        // height 0
        let mut wire = state_to_wire(&st, 50, &Default::default(), &[]);
        wire.duty_log.push((0, vec![hex_encode(&addr(4))], vec![]));
        let raw = assemble_envelope(250, root, &serde_json::to_vec(&wire).expect("wire"));
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("height 0"), "got: {err}");
        // vouched but never drawn
        let mut wire = state_to_wire(&st, 50, &Default::default(), &[]);
        wire.duty_log[0].2.push(hex_encode(&addr(9)));
        let raw = assemble_envelope(250, root, &serde_json::to_vec(&wire).expect("wire"));
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("vouched"), "got: {err}");
    }

    /// A PRE-GOVERNANCE payload (no governance fields) is refused: the wire is
    /// the frozen snapshot format, and an old envelope can never re-verify
    /// under the extended leaf set anyway. Hand-built old-shape JSON, real
    /// envelope wrapper.
    #[test]
    fn pre_gov_payload_is_refused() {
        let old_payload = format!(
            r#"{{"balances":[["{a}",1]],"locked":[],"unlocking":[],"pool":0,"burned":0,"nonces":[],"escrow":[],"escrow_claimed":0,"escrow_burned":0,"coinbase_miner_total":0,"coinbase_stake_total":0,"pubkeys":[],"sealed_ranges":[],"slashed":[],"slashed_double_seal":[],"fee_pool":0,"fee_burned_total":0}}"#,
            a = hex_encode(&addr(1))
        );
        // pre-gov root over the equivalent state (the gov leaves absent)
        let mut old_state = StateV03::default();
        old_state.balances.insert(addr(1), 1);
        let root = state_root_v03(&old_state);
        let mut env = Vec::new();
        env.extend_from_slice(&SNAPSHOT_MAGIC);
        env.extend_from_slice(&50u64.to_le_bytes());
        env.extend_from_slice(&root);
        env.extend_from_slice(&(old_payload.len() as u64).to_le_bytes());
        env.extend_from_slice(old_payload.as_bytes());
        let mut h = Sha256::new();
        h.update(&env);
        env.extend_from_slice(&h.finalize());
        let err = decode_snapshot(&env, Some(&root)).unwrap_err();
        assert!(
            err.contains("gov_params") || err.contains("payload parse"),
            "old payload refused at the wire: {err}"
        );
        // an OLDER-SHAPE payload (proposal carries yes_stake/no_stake) is ALSO
        // refused: ProposalWire drops those fields in the current format and
        // deny_unknown_fields makes any surplus fatal.
        let older_payload = format!(
            r#"{{"balances":[],"locked":[],"unlocking":[],"pool":0,"burned":0,"nonces":[],"escrow":[],"escrow_claimed":0,"escrow_burned":0,"coinbase_miner_total":0,"coinbase_stake_total":0,"pubkeys":[],"sealed_ranges":[],"slashed":[],"slashed_double_seal":[],"fee_pool":0,"fee_burned_total":0,"gov_params":[1000,1000,0],"proposals":[["{}",{{"param_id":0,"new_value":1500,"proposed_at":10,"deposit_from":"{}","yes_stake":1,"no_stake":0,"voters":[]}}]],"locked_since":[],"root_unused":0}}"#,
            "11".repeat(32),
            hex_encode(&addr(2))
        )
        .replace(",\"root_unused\":0", "");
        let mut older_root = [0u8; 32];
        older_root[..8].copy_from_slice(&[1u8; 8]);
        let mut env2 = Vec::new();
        env2.extend_from_slice(&SNAPSHOT_MAGIC);
        env2.extend_from_slice(&50u64.to_le_bytes());
        env2.extend_from_slice(&older_root);
        env2.extend_from_slice(&(older_payload.len() as u64).to_le_bytes());
        env2.extend_from_slice(older_payload.as_bytes());
        let mut h2 = Sha256::new();
        h2.update(&env2);
        env2.extend_from_slice(&h2.finalize());
        let err2 = decode_snapshot(&env2, None).unwrap_err();
        assert!(
            err2.contains("yes_stake") || err2.contains("unknown field") || err2.contains("payload"),
            "older-shape payload refused at the wire: {err2}"
        );
    }

    #[test]
    fn expected_root_pin_is_enforced() {
        let st = rich_state();
        let enc = encode_snapshot(100, &st, &Default::default(), &[]).expect("encode");
        decode_snapshot(&enc, Some(&state_root_v03_at(&st, 100))).expect("pinned ok");
        let mut wrong = state_root_v03_at(&st, 100);
        wrong[0] ^= 0xff;
        let err = decode_snapshot(&enc, Some(&wrong)).unwrap_err();
        assert!(err.contains("pinned header root"), "got: {err}");
    }

    /// The batch claim-table increment: still-carriable records ride the
    /// envelope digest-ascending, dead records (window expired at the
    /// checkpoint) do NOT ride, and the decode hands back exactly the
    /// seeded pairs (digest keyed) for the boot face. The state face is
    /// untouched — the table is node-local, never consensus state.
    #[test]
    fn claim_table_roundtrips_carriable_records_only() {
        let st = rich_state();
        let mut table = tnet_core::v03::VouchClaimTableV03::new();
        // alive at the checkpoint (anchor 249 + K > 250, sighting rode the
        // checkpoint block itself): rides
        let live_digest: [u8; 32] = sha2::Sha256::digest([0xA1u8; 4]).into();
        table.insert(
            live_digest,
            tnet_core::v03::VouchClaimRecordV03 {
                signer: addr(1),
                anchor_hash: [0x11u8; 32],
                anchor_height: 249,
                first_seen_height: 250,
            },
        );
        // dead at the checkpoint (anchor 10 + K <= 250): NOT written
        let dead_digest: [u8; 32] = sha2::Sha256::digest([0xB2u8; 4]).into();
        table.insert(
            dead_digest,
            tnet_core::v03::VouchClaimRecordV03 {
                signer: addr(2),
                anchor_hash: [0x22u8; 32],
                anchor_height: 10,
                first_seen_height: 11,
            },
        );
        let height = 250;
        let enc = encode_snapshot(height, &st, &table, &[]).expect("encode");
        let dec = decode_snapshot(&enc, Some(&state_root_v03_at(&st, height))).expect("decode");
        assert_eq!(dec.claim_table.len(), 1, "only the carriable record rides");
        let (digest, rec) = &dec.claim_table[0];
        assert_eq!(*digest, live_digest);
        assert_eq!(rec.signer, addr(1));
        assert_eq!(rec.anchor_height, 249);
        assert_eq!(rec.first_seen_height, 250);
        // root face untouched by the increment
        assert_eq!(dec.state_root, state_root_v03_at(&st, height));
        // the payload names the key exactly once (canonical JSON, presence-gated)
        let payload = String::from_utf8(enc[54..enc.len() - 32].to_vec()).expect("utf8");
        assert_eq!(payload.matches("claim_table").count(), 1);
        // determinism: the same table encodes byte-identically twice
        let enc2 = encode_snapshot(height, &st, &table, &[]).expect("encode 2");
        assert_eq!(enc, enc2, "canonical claim_table render");
    }

    /// The shipped pre-pin payload is byte-identical to the
    /// pre-pin format: an empty pin list skips the key entirely (the
    /// presence-gate), so every height under the shipped batch gate encodes
    /// the exact historical bytes.
    #[test]
    fn empty_claim_table_keeps_the_pre_claim_bytes() {
        let st = rich_state();
        let with_empty =
            encode_snapshot(50, &st, &Default::default(), &[]).expect("encode with empty table");
        let payload = String::from_utf8(with_empty[54..with_empty.len() - 32].to_vec())
            .expect("utf8");
        assert!(
            !payload.contains("claim_table"),
            "presence gate: an empty table must not name the key"
        );
        assert!(
            !payload.contains("pre_anchor_hashes"),
            "presence gate: an empty pin list must not name the key"
        );
    }

    /// The pre-checkpoint spine anchors ride the envelope DESCENDING
    /// (C−1 first), round-trip exactly, and their decode face is
    /// fail-closed: more than K−1 entries, a list descending past height 1,
    /// and a non-32B hex face are each a typed refusal — none of them can
    /// ever be produced by the write face.
    #[test]
    fn pre_anchor_pins_roundtrip_and_fail_closed() {
        let st = rich_state();
        let height = 250u64;
        // the writer's shape: heights 249..243 (K−1 entries), descending
        let pins: Vec<[u8; 32]> = (1..VOUCH_BATCH_K)
            .map(|i| {
                let mut h = [0u8; 32];
                h[0] = i as u8;
                h
            })
            .collect();
        let enc = encode_snapshot(height, &st, &Default::default(), &pins).expect("encode");
        let payload = String::from_utf8(enc[54..enc.len() - 32].to_vec()).expect("utf8");
        assert_eq!(payload.matches("pre_anchor_hashes").count(), 1);
        let dec = decode_snapshot(&enc, Some(&state_root_v03_at(&st, height))).expect("decode");
        assert_eq!(dec.pre_anchor_hashes, pins, "descending order preserved");
        // determinism
        let enc2 = encode_snapshot(height, &st, &Default::default(), &pins).expect("encode 2");
        assert_eq!(enc, enc2, "canonical pin render");
        // a SHORT list is honest (a writer that holds fewer rows pins fewer
        // facts) and round-trips the same way
        let short = decode_snapshot(
            &encode_snapshot(height, &st, &Default::default(), &pins[..2])
                .expect("short encode"),
            None,
        )
        .expect("short decode");
        assert_eq!(short.pre_anchor_hashes, &pins[..2]);

        let mk = |rows: Vec<String>| {
            let mut wire = state_to_wire(&st, height, &Default::default(), &[]);
            wire.pre_anchor_hashes = rows;
            serde_json::to_vec(&wire).expect("payload")
        };
        // more than K−1 entries: beyond the walk horizon
        let too_many: Vec<String> = (0..VOUCH_BATCH_K)
            .map(|i| hex_encode(&[i as u8; 32]))
            .collect();
        let err = decode_snapshot(
            &assemble_envelope(height, state_root_v03_at(&st, height), &mk(too_many)),
            None,
        )
        .unwrap_err();
        assert!(err.contains("walk horizon"), "got: {err}");
        // descending past height 1: unreachable through decode at a real
        // checkpoint (the horizon cap of K−1 is always smaller than the
        // checkpoint spacing) — the face is pinned directly for the
        // defense-in-depth case (a hypothetical tiny checkpoint)
        let past_one: Vec<String> = (0..7u64).map(|_| hex_encode(&[7u8; 32])).collect();
        let err = pre_anchor_hashes_of_wire(past_one, 4).unwrap_err();
        assert!(err.contains("past height 1"), "got: {err}");
        // malformed hex face
        let err = decode_snapshot(
            &assemble_envelope(
                height,
                state_root_v03(&st),
                &mk(vec!["zz".repeat(32)]),
            ),
            None,
        )
        .unwrap_err();
        assert!(err.contains("pre_anchor_hashes[0]"), "got: {err}");
        // and the shipped world never writes any of it: the gate-None
        // helper answers false at every height
        for h in [0u64, 1, 49, 50, 2500, u64::MAX] {
            assert!(!tnet_core::v03::vouch_batch_snapshot_pins_needed_from(None, h));
        }
        // the injected seam: pins needed when a batch-active height sits
        // within K−1 blocks after the checkpoint
        assert!(!tnet_core::v03::vouch_batch_snapshot_pins_needed_from(
            Some(300), 250
        ));
        assert!(tnet_core::v03::vouch_batch_snapshot_pins_needed_from(
            Some(257), 250
        ));
        assert!(tnet_core::v03::vouch_batch_snapshot_pins_needed_from(
            Some(250), 250
        ));
    }

    /// The claim-table decode face is fail-closed: a record whose window
    /// already expired at the checkpoint, an anchor after the checkpoint, a
    /// first sighting at or before its anchor, a bad signer ver byte, and a
    /// non-ascending digest order are each a typed refusal — none of them
    /// can ever be produced by the write face.
    #[test]
    fn claim_table_decode_fails_closed_on_impossible_faces() {
        let st = rich_state();
        let height = 250u64;
        let mk = |rows: Vec<(String, String, String, u64, u64)>| {
            let mut wire = state_to_wire(&st, height, &Default::default(), &[]);
            wire.claim_table = rows;
            serde_json::to_vec(&wire).expect("payload")
        };
        let rec_row = |anchor: u64, first_seen: u64, signer: [u8; 33]| {
            (
                hex_encode(&sha2::Sha256::digest([anchor as u8; 4])),
                hex_encode(&signer),
                hex_encode(&[0x33u8; 32]),
                anchor,
                first_seen,
            )
        };
        // expired at the checkpoint
        let err = decode_snapshot(
            &assemble_envelope(height, state_root_v03(&st), &mk(vec![rec_row(10, 11, addr(1))])),
            Some(&state_root_v03(&st)),
        )
        .unwrap_err();
        assert!(err.contains("expired at the checkpoint"), "got: {err}");
        // anchor after the checkpoint
        let err = decode_snapshot(
            &assemble_envelope(height, state_root_v03(&st), &mk(vec![rec_row(251, 251, addr(1))])),
            Some(&state_root_v03(&st)),
        )
        .unwrap_err();
        assert!(err.contains("after the checkpoint"), "got: {err}");
        // first sighting at or before the anchor
        let err = decode_snapshot(
            &assemble_envelope(height, state_root_v03(&st), &mk(vec![rec_row(249, 249, addr(1))])),
            Some(&state_root_v03(&st)),
        )
        .unwrap_err();
        assert!(err.contains("not in (249, 250]"), "got: {err}");
        // bad signer ver byte
        let mut bad_signer = addr(1);
        bad_signer[0] = 0x02;
        let err = decode_snapshot(
            &assemble_envelope(
                height,
                state_root_v03(&st),
                &mk(vec![rec_row(249, 250, bad_signer)]),
            ),
            Some(&state_root_v03(&st)),
        )
        .unwrap_err();
        assert!(err.contains("signer ver byte"), "got: {err}");
        // digest order not ascending (two rows, second sorts before first)
        let r1 = rec_row(249, 250, addr(1));
        let mut r2 = rec_row(249, 250, addr(2));
        r2.0 = r1.0.clone(); // equal digest: not strictly ascending
        let err = decode_snapshot(
            &assemble_envelope(height, state_root_v03(&st), &mk(vec![r1, r2])),
            Some(&state_root_v03(&st)),
        )
        .unwrap_err();
        assert!(err.contains("digest order"), "got: {err}");
    }

    #[test]
    fn tampered_payload_fails_checksum() {
        let st = rich_state();
        let mut enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        let last = enc.len() - 1;
        enc[last - 32] ^= 0x01; // flip one payload byte, keep the checksum
        let err = decode_snapshot(&enc, None).unwrap_err();
        assert!(err.contains("checksum"), "got: {err}");
    }

    #[test]
    fn shape_fails_closed() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        assert!(decode_snapshot(&enc[..enc.len() - 1], None).is_err(), "truncated");
        assert!(decode_snapshot(&[], None).is_err(), "empty");
        let mut magic = enc.clone();
        magic[0] = b'X';
        assert!(decode_snapshot(&magic, None).is_err(), "bad magic");
        // non-checkpoint height: encode refuses outright
        assert!(encode_snapshot(47, &st, &Default::default(), &[]).is_err());
        assert!(encode_snapshot(0, &st, &Default::default(), &[]).is_err());
        // hand-built envelope with a VALID checksum but height 47: decode refuses
        let payload = canonical_payload(&st, 50, &Default::default(), &[]).expect("payload");
        let raw = assemble_envelope(47, state_root_v03(&st), &payload);
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(err.contains("not a checkpoint"), "got: {err}");
    }

    #[test]
    fn non_canonical_payload_is_rejected_even_with_valid_checksum() {
        let st = rich_state();
        let payload = canonical_payload(&st, 50, &Default::default(), &[]).expect("payload");
        // inject an extra key: canonical re-encode equality must reject it
        let tampered = payload.clone();
        let cut = tampered.len() - 1; // before the final '}'
        let extra = br#","zzz_extra":1}"#;
        let mut patched = tampered[..cut].to_vec();
        patched.extend_from_slice(extra);
        let raw = assemble_envelope(50, state_root_v03(&st), &patched);
        let err = decode_snapshot(&raw, None).unwrap_err();
        assert!(
            err.contains("canonical") || err.contains("parse"),
            "got: {err}"
        );
    }

    // ------------ transport chunking ------------

    #[test]
    fn chunker_slices_exactly_and_roundtrips_byte_identical() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        // every size: exact total, tail-short, manifest pins each piece,
        // reassembly byte-identical
        for size in [1usize, 7, 64, 1000, enc.len(), enc.len() + 123] {
            let (chunks, manifest) = chunk_envelope(&enc, size).expect("chunk");
            assert_eq!(chunks.len(), manifest.len(), "manifest parallel");
            assert_eq!(
                chunks.len(),
                enc.len().div_ceil(size),
                "total for chunk size {size}"
            );
            for (i, c) in chunks.iter().enumerate() {
                assert!(c.len() <= size, "piece {i} over size for {size}");
                if i + 1 < chunks.len() {
                    assert_eq!(c.len(), size, "only the tail piece is short");
                }
                assert_eq!(
                    Sha256::digest(c).as_slice(),
                    &manifest[i][..],
                    "manifest[{i}] for size {size}"
                );
            }
            let mut re = Vec::with_capacity(enc.len());
            for c in &chunks {
                re.extend_from_slice(c);
            }
            assert_eq!(re, enc, "reassembly must be byte-identical (size {size})");
        }
        // single-chunk face: the whole envelope in one piece
        let (chunks, manifest) = chunk_envelope(&enc, 256 * 1024).expect("chunk");
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0], enc);
        assert_eq!(manifest.len(), 1);
    }

    #[test]
    fn chunk_root_layout_is_pinned() {
        // the preimage is built BY HAND here: manifest concat ‖ 32B root ‖
        // 8B LE height — if the layout ever moves, this red test forces a
        // wire-format admission, not a silent change.
        let manifest = [[1u8; 32], [2u8; 32]];
        let root = [7u8; 32];
        let height = 50u64;
        let mut pre = Vec::new();
        pre.extend_from_slice(&[1u8; 32]);
        pre.extend_from_slice(&[2u8; 32]);
        pre.extend_from_slice(&root);
        pre.extend_from_slice(&height.to_le_bytes());
        let want: [u8; 32] = Sha256::digest(&pre).into();
        assert_eq!(
            chunk_root(&manifest, &root, height),
            want,
            "layout: manifest ‖ root ‖ height(u64 LE)"
        );
        // a different concat order must not produce the same root
        let mut shuffled = Vec::new();
        shuffled.extend_from_slice(&root);
        shuffled.extend_from_slice(&[1u8; 32]);
        shuffled.extend_from_slice(&[2u8; 32]);
        shuffled.extend_from_slice(&height.to_le_bytes());
        let croot = chunk_root(&manifest, &root, height);
        assert_ne!(<Sha256 as Digest>::digest(&shuffled).as_slice(), &croot[..]);
        // total formula: any chunk mutation moves the transfer root
        let mut other = manifest;
        other[1][0] ^= 0xff;
        assert_ne!(chunk_root(&other, &root, height), croot);
        assert_ne!(chunk_root(&manifest, &root, height + 1), croot);
    }

    #[test]
    fn chunker_refuses_degenerate_inputs() {
        let st = rich_state();
        let enc = encode_snapshot(50, &st, &Default::default(), &[]).expect("encode");
        assert!(chunk_envelope(&enc, 0).is_err(), "chunk size 0 refuses");
        assert!(chunk_envelope(&[], 64).is_err(), "empty envelope refuses");
    }
}
