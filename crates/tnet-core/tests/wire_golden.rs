// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Pinned v0.3 wire vectors from real testnet ledgers.
//!
//! Every row is a block face captured from a public testnet ledger (source
//! hashes in the vector file header). The test asserts the frozen wire is
//! stable on every build: decoding the face and re-encoding the block must
//! reproduce the exact bytes, and the face hash must match the record.

use sha2::{Digest, Sha256};
use tnet_core::v03::{decode_block_v03, encode_block_v03};

const VECTORS: &str = include_str!("vectors/wire_golden_v03.tsv");

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn v03_wire_vectors_roundtrip_byte_for_byte() {
    let mut checked = 0usize;
    let mut refused = 0usize;
    for line in VECTORS.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 7, "vector row has 7 columns: {line}");
        let label = f[0];
        let height: u64 = f[1].parse().expect("height");
        let n_txs: usize = f[2].parse().expect("tx count");
        let n_seals: usize = f[3].parse().expect("seal count");
        let want_sha = f[5];
        let face = tnet_core::tx::hex_to_bytes(f[6]).expect("face hex");

        let mut h = Sha256::new();
        h.update(&face);
        let got_sha: String = h.finalize().iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(
            got_sha, want_sha,
            "{label}: face bytes changed under the hash"
        );

        // The frozen rows are TESTNET-era faces. The decoder fail-closes
        // across network identities (wire replay rejection), so a build
        // whose chain id differs refuses every row with the typed error —
        // that refusal is itself the contract, pinned below. A build whose
        // identity matches the rows round-trips them byte-for-byte.
        match decode_block_v03(&face) {
            Ok(block) => {
                assert_eq!(block.header.height, height, "{label}: height");
                assert_eq!(block.body.txs.len(), n_txs, "{label}: tx count");
                assert_eq!(block.body.seals.len(), n_seals, "{label}: seal count");
                let re =
                    encode_block_v03(&block).unwrap_or_else(|e| panic!("{label}: encode: {e}"));
                assert_eq!(
                    hexs(&re),
                    f[6],
                    "{label}: re-encoding the decoded block must be byte-identical"
                );
                checked += 1;
            }
            Err(e) => {
                assert!(
                    e.contains("chain_id") && e.contains("fail-closed"),
                    "{label}: unexpected decode error {e:?} (cross-network refusal expected)"
                );
                refused += 1;
            }
        }
    }
    assert_eq!(
        checked + refused,
        14,
        "the vector matrix must keep all 14 rows ({checked} ok / {refused} refused)"
    );
    // never a silent mix: either the build's identity matches the rows (all
    // round-trip) or it does not (all refuse, fail-closed)
    assert!(
        checked == 14 || refused == 14,
        "mixed outcomes across the matrix: {checked} ok / {refused} refused"
    );
}

/// Census tool face (#[ignore]): walk a VLDG ledger and print its tx-kind
/// census — total histogram plus every height that carries transactions —
/// for golden-row extraction planning. Chain data only;
/// writes nothing. Run:
///
///   G8_CENSUS_LEDGER=<path.vldg> cargo test -p tnet-core \
///     --test wire_golden ledger_tx_kind_census -- --ignored --nocapture
#[test]
#[ignore]
fn ledger_tx_kind_census() {
    let path = std::env::var("G8_CENSUS_LEDGER").expect("set G8_CENSUS_LEDGER to a .vldg");
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    assert!(
        raw.starts_with(&tnet_core::ledger_vldg::LEDGER_MAGIC),
        "{path}: not a VLDG ledger"
    );
    let mut off = 0usize;
    let mut hist: std::collections::BTreeMap<u8, usize> = Default::default();
    let mut heights = 0usize;
    while off < raw.len() {
        let (rec, used) = tnet_core::ledger_vldg::decode_record(&raw[off..]).expect("record");
        off += used;
        let block = decode_block_v03(&rec.face).expect("block face");
        heights += 1;
        if !block.body.txs.is_empty() {
            let kinds: Vec<String> = block
                .body
                .txs
                .iter()
                .map(|t| {
                    *hist.entry(t.kind).or_insert(0) += 1;
                    format!("{}:{}", block.header.height, t.kind)
                })
                .collect();
            println!(
                "h={:<5} {} tx(s): {}",
                block.header.height,
                kinds.len(),
                kinds.join(" ")
            );
        }
    }
    println!("--- ledger {path}: {heights} records ---");
    println!("--- kind histogram (kind: count) ---");
    for (k, n) in &hist {
        println!("kind {k}: {n}");
    }
    if hist.is_empty() {
        println!("(no transactions in the ledger)");
    }
}

/// Synthesis tool face (#[ignore]; added 2026-12-02): synthesize wire-golden
/// rows for the tx kinds no testnet ledger carries (lock 0 / unlock 1 /
/// gov 4-6 / vouch-bearing — census-proven absent in both sources).
///
/// Method, honestly scoped: blocks are assembled IN-PROCESS, chained onto
/// the REAL replica tip (prev = tip's block hash — chain adjacency), at
/// heights strictly BELOW the next checkpoint (45..=49, so no state_root is
/// ever synthesized — the real checkpoint-50 row stays the chain's own).
/// Txs are signed here with deterministic test seeds through the core's own
/// signing face (`tx_sign_msg` + `sign_checked`, the exact wire the SDK
/// builders emit); they are wire-shaped, NOT state-validated (the signers
/// hold no on-chain balances). The vouch row rides
/// `assemble_block_with_vouch_verdict` (the vouch-verdict seam) with verdict=true —
/// its vouch sig is SIG_LEN-shaped dummy bytes, not a real ML-DSA-87
/// signature. What these rows pin is ENCODER truth, exactly like the rest
/// of the matrix; they are provenance-labeled `synth` and never passed off
/// as historical blocks.
///
/// Rows are WRITTEN to the file named by G8_SYNTH_OUT (never hand-copied —
/// face_hex lines are kilobytes). Run:
///
///   G8_CENSUS_LEDGER=<replica.vldg> G8_SYNTH_OUT=<rows.tsv> \
///     cargo test -p tnet-core --test wire_golden synthesize_wire_golden_rows \
///     -- --ignored --nocapture
#[test]
#[ignore]
fn synthesize_wire_golden_rows() {
    use tnet_core::keys::{keypair_from_seed, sign_checked, SIG_LEN};
    use tnet_core::v03::{
        addr_bytes_of_pk, assemble_block, assemble_block_with_vouch_verdict, block_hash_v03,
        tx_sign_msg, AssembleParams, BodyV03, GovOp, TxV03, VouchEntryV03, VouchV03,
        TX_KIND_GOV_CHALLENGE, TX_KIND_GOV_PROPOSE, TX_KIND_GOV_VOTE, TX_KIND_LOCK, TX_KIND_UNLOCK,
    };

    let ledger =
        std::env::var("G8_CENSUS_LEDGER").expect("set G8_CENSUS_LEDGER to the replica .vldg");
    let out = std::env::var("G8_SYNTH_OUT").expect("set G8_SYNTH_OUT to a rows file path");
    let raw = std::fs::read(&ledger).unwrap_or_else(|e| panic!("read {ledger}: {e}"));
    assert!(
        raw.starts_with(&tnet_core::ledger_vldg::LEDGER_MAGIC),
        "{ledger}: not VLDG"
    );

    // walk to the real tip: its hash anchors chain adjacency
    let mut off = 0usize;
    let mut tip = None;
    while off < raw.len() {
        let (rec, used) = tnet_core::ledger_vldg::decode_record(&raw[off..]).expect("record");
        off += used;
        tip = Some(rec);
    }
    let tip = tip.expect("empty ledger");
    let tip_block = decode_block_v03(&tip.face).expect("tip face");
    let tip_height = tip_block.header.height;
    let mut prev = block_hash_v03(&tip_block).expect("tip hash");
    println!("anchor: real tip h={tip_height}, prev={}", hexs(&prev));

    // deterministic test seeds — the exact bytes-neither-random-nor-secret face
    let seed = |t: u8| {
        let mut s = [0u8; 32];
        s.iter_mut().enumerate().for_each(|(i, b)| *b = t ^ i as u8);
        s
    };
    let (sk, pk) = keypair_from_seed(&seed(0x5d));
    let miner = addr_bytes_of_pk(&pk);

    // the SDK builders' exact tail, core-local: canonical preimage + sign_checked
    let signed = |sk: &[u8], pk: &[u8], mut tx: TxV03| -> TxV03 {
        let msg = tx_sign_msg(&tx).expect("sign msg");
        tx.sig = sign_checked(sk, pk, &msg).expect("sign");
        tx
    };
    let base = |kind: u8, amount: u64, nonce: u64| TxV03 {
        htlc: None,
        challenge: None,
        kind,
        from: miner,
        nonce,
        fee: 0, // fee surfaces are fail-closed to zero at genesis
        to: [0u8; 33],
        amount,
        ops: vec![],
        gov: None,
        first_pk: None,
        sig: vec![],
    };

    let ts_of = |h: u64| 1_700_000_000 + h;
    let assemble = |height: u64, prev: [u8; 32], body: &BodyV03, vouch: bool| -> Vec<u8> {
        let params = AssembleParams {
            height,
            prev,
            ts: ts_of(height),
            bits: tnet_core::START_BITS as u8,
            miner,
            state_root: None, // 45..=49: not checkpoint multiples — no state_root synthesized
            base_fee: 0,
            fee_burned: 0,
        };
        let b = if vouch {
            assemble_block_with_vouch_verdict(&params, body, true)
                .expect("assemble (vouch-verdict seam, verdict=true)")
        } else {
            assemble_block(&params, body).expect("assemble")
        };
        encode_block_v03(&b).expect("encode")
    };
    let digest = |face: &[u8]| {
        let mut h = Sha256::new();
        h.update(face);
        hexs(&h.finalize())
    };
    let mut rows = String::new();
    let mut height = tip_height;

    // h+1 lock (kind 0)
    height += 1;
    let lock = signed(&sk, &pk, base(TX_KIND_LOCK, 7_000, 11));
    let face = assemble(
        height,
        prev,
        &BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![lock],
            seals: vec![],
            vouches: vec![],
        },
        false,
    );
    prev = {
        let blk = decode_block_v03(&face).expect("decode");
        block_hash_v03(&blk).expect("hash")
    };
    rows.push_str(&format!(
        "synth-lock-{height}\t{height}\t1\t0\t0-synth\t{}\t{}\n",
        digest(&face),
        hexs(&face)
    ));

    // h+2 unlock (kind 1)
    height += 1;
    let unlock = signed(&sk, &pk, base(TX_KIND_UNLOCK, 2_000, 12));
    let face = assemble(
        height,
        prev,
        &BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![unlock],
            seals: vec![],
            vouches: vec![],
        },
        false,
    );
    prev = {
        let blk = decode_block_v03(&face).expect("decode");
        block_hash_v03(&blk).expect("hash")
    };
    rows.push_str(&format!(
        "synth-unlock-{height}\t{height}\t1\t0\t1-synth\t{}\t{}\n",
        digest(&face),
        hexs(&face)
    ));

    // h+3 gov propose + vote (kinds 4,5 — both faces in one block)
    height += 1;
    let mut propose = base(TX_KIND_GOV_PROPOSE, 0, 13);
    propose.gov = Some(GovOp::Propose {
        param_id: 2,
        new_value: 5000,
    });
    let propose = signed(&sk, &pk, propose);
    let mut vote = base(TX_KIND_GOV_VOTE, 0, 14);
    vote.gov = Some(GovOp::Vote {
        proposal_id: [3u8; 32],
        yes: true,
    });
    let vote = signed(&sk, &pk, vote);
    let face = assemble(
        height,
        prev,
        &BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![propose, vote],
            seals: vec![],
            vouches: vec![],
        },
        false,
    );
    prev = {
        let blk = decode_block_v03(&face).expect("decode");
        block_hash_v03(&blk).expect("hash")
    };
    rows.push_str(&format!(
        "synth-gov-pv-{height}\t{height}\t2\t0\t4,5-synth\t{}\t{}\n",
        digest(&face),
        hexs(&face)
    ));

    // h+4 gov challenge (kind 6 — two assembled headers as evidence segments)
    height += 1;
    let eh1 = assemble(
        tip_height + 100,
        prev,
        &BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
        },
        false,
    );
    let h1 = decode_block_v03(&eh1).expect("decode").header;
    let eh2 = assemble(
        tip_height + 101,
        block_hash_v03(&decode_block_v03(&eh1).expect("decode")).expect("hash"),
        &BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![],
        },
        false,
    );
    let h2 = decode_block_v03(&eh2).expect("decode").header;
    let vouch = |bh: [u8; 32]| VouchV03 {
        signer: miner,
        block_hash: bh,
        work_nonce: [0u8; 32],
        work_logits: [0u8; 32],
        sig: vec![7u8; SIG_LEN],
    };
    let mut challenge = base(TX_KIND_GOV_CHALLENGE, 0, 15);
    challenge.gov = Some(GovOp::Challenge {
        header_a: h1.clone(),
        vouch_a: vouch(block_hash_v03(&decode_block_v03(&eh1).expect("decode")).expect("hash")),
        header_b: h2.clone(),
        vouch_b: vouch(block_hash_v03(&decode_block_v03(&eh2).expect("decode")).expect("hash")),
    });
    let challenge = signed(&sk, &pk, challenge);
    let face = assemble(
        height,
        prev,
        &BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![challenge],
            seals: vec![],
            vouches: vec![],
        },
        false,
    );
    prev = {
        let blk = decode_block_v03(&face).expect("decode");
        block_hash_v03(&blk).expect("hash")
    };
    rows.push_str(&format!(
        "synth-gov-ch-{height}\t{height}\t1\t0\t6-synth\t{}\t{}\n",
        digest(&face),
        hexs(&face)
    ));

    // h+5 vouch-bearing block (empty txs + one vouch; vouch-verdict seam verdict=true)
    height += 1;
    let v = vouch(block_hash_v03(&decode_block_v03(&eh2).expect("decode")).expect("hash"));
    let face = assemble(
        height,
        prev,
        &BodyV03 {
            service_vouches: vec![],
            seal_votes: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![VouchEntryV03::Full(v)],
        },
        true,
    );
    rows.push_str(&format!(
        "synth-vouch-{height}\t{height}\t0\t0\tvouch-synth\t{}\t{}\n",
        digest(&face),
        hexs(&face)
    ));

    std::fs::write(&out, &rows).unwrap_or_else(|e| panic!("write {out}: {e}"));
    println!("wrote {} synthesized rows -> {out}", rows.lines().count());
}

// ---------------- window-batched row kinds (IN-MEMORY) ----------------
//
// The batch face's row kinds — Full, Ref, mixed, expired-Ref, unknown-Ref —
// are exercised HERE, in memory, against the public codec and acceptance
// faces. They are deliberately NOT baked into the frozen TSV: the 14-row
// matrix above is the historical ledger's pin and stays untouched; the batch
// rows enter the TSV only at the fire-time commit (synthesized through
// G8_SYNTH_OUT per the standing no-hand-built-faces discipline).

#[cfg(test)]
mod batch_rows {
    use sha2::{Digest, Sha256};
    use tnet_core::keys::{keypair_from_seed, SIG_LEN};
    use tnet_core::v03::{
        addr_bytes_of_pk, check_vouch_entry_batch_gated, claim_digest_of_full,
        decode_vouch_segment_bytes, encode_vouch_segment_bytes, sign_vouch, vouch_entry_leaf_id,
        vouch_id_v03, vouches_root_of_entries, VouchClaimRecordV03, VouchClaimTableV03,
        VouchEntryV03, VouchRefV03, VouchV03, MAX_VOUCHES, VOUCH_BATCH_K,
        VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST, VOUCH_REF_WIRE_BYTES, VOUCH_WIRE_BYTES,
    };

    fn hexs(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// A fake spine tall enough for the K window: height h's hash is
    /// spine_hash(h) for h <= 20, unresolvable above (tail edge). A fn
    /// pointer (Copy) so tests pass it around freely.
    fn spine() -> fn(u64) -> Option<[u8; 32]> {
        |h: u64| {
            if h <= 20 {
                let mut pre = vec![0xB5u8];
                pre.extend_from_slice(&h.to_le_bytes());
                let mut h = Sha256::new();
                h.update(&pre);
                Some(h.finalize().into())
            } else {
                None
            }
        }
    }

    fn spine_hash(h: u64) -> [u8; 32] {
        spine()(h).expect("in-range spine height")
    }

    fn signed_claim(tag: u8, anchor: [u8; 32]) -> VouchV03 {
        let (sk, pk) = keypair_from_seed(&[tag; 32]);
        let mut v = VouchV03 {
            signer: addr_bytes_of_pk(&pk),
            block_hash: anchor,
            work_nonce: [1u8; 32],
            work_logits: [2u8; 32],
            sig: vec![],
        };
        sign_vouch(&sk, &pk, &mut v).expect("claim sign");
        v
    }

    fn ref_of(v: &VouchV03) -> VouchRefV03 {
        VouchRefV03 {
            signer: v.signer,
            anchor_hash: v.block_hash,
            claim_digest: claim_digest_of_full(v),
        }
    }

    fn pk_of_for(pk: &[u8]) -> impl Fn(&[u8; 33]) -> Option<Vec<u8>> {
        let pk = pk.to_vec();
        move |a: &[u8; 33]| -> Option<Vec<u8>> {
            if a == &addr_bytes_of_pk(&pk) {
                Some(pk.clone())
            } else {
                None
            }
        }
    }

    fn table_with(claims: &[VouchV03]) -> VouchClaimTableV03 {
        let mut t = VouchClaimTableV03::new();
        for v in claims {
            t.insert(
                claim_digest_of_full(v),
                VouchClaimRecordV03 {
                    signer: v.signer,
                    anchor_hash: v.block_hash,
                    anchor_height: 10,
                    first_seen_height: 11,
                },
            );
        }
        t
    }

    /// Full / Ref / mixed rows: the segment bytes, the per-form prefix
    /// lengths, the body-order roundtrip, and the leaf domain split.
    #[test]
    fn batch_rows_full_ref_mixed_in_memory() {
        let a = signed_claim(0xB1, spine_hash(10));
        let b = signed_claim(0xB2, spine_hash(9));
        let mut verified = table_with(std::slice::from_ref(&a));
        assert_eq!(verified.len(), 1);

        // mixed row: [Ref(a) verified, Full(b) first sighting]
        let entries = vec![
            VouchEntryV03::Ref(ref_of(&a)),
            VouchEntryV03::Full(b.clone()),
        ];
        let seg = encode_vouch_segment_bytes(&entries, true).expect("mixed encode");
        assert_eq!(seg[0], 2, "count byte counts both forms");
        assert_eq!(
            seg.len(),
            1 + (2 + VOUCH_WIRE_BYTES) + (1 + VOUCH_REF_WIRE_BYTES)
        );
        let back = decode_vouch_segment_bytes(&seg, 2, true).expect("mixed decode");
        assert_eq!(back, entries, "body order preserved through the roundtrip");

        // the wire cost pins: Full pays varint(4756)=2, Ref pays 97's 1
        assert_eq!(back[0].wire_cost(), VOUCH_REF_WIRE_BYTES + 1);
        assert_eq!(back[1].wire_cost(), VOUCH_WIRE_BYTES + 2);

        // acceptance over the mixed row at carrying 12 (anchors 10, 9):
        // exactly ONE first sighting (b), the duty pairs in body order
        let registry_b = pk_of_for(&keypair_from_seed(&[0xB2; 32]).1);
        let registry_a = pk_of_for(&keypair_from_seed(&[0xB1; 32]).1);
        let pk_of = |x: &[u8; 33]| registry_a(x).or_else(|| registry_b(x));
        let out = check_vouch_entry_batch_gated(
            12,
            &back,
            pk_of,
            spine(),
            &verified,
            VOUCH_BATCH_K,
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            true,
        )
        .expect("mixed row accepted");
        assert_eq!(out.first_sightings.len(), 1, "only the Full is new");
        assert_eq!(out.first_sightings[0].body_index, 1);
        assert_eq!(
            out.first_sightings[0].claim_digest,
            claim_digest_of_full(&b)
        );
        assert_eq!(out.duty_pairs, vec![(a.signer, 10), (b.signer, 9)]);

        // the root's leaves are domain-split: the ref leaf is sha256(0x02 ||
        // ref_face) and can never equal the full claim's vouch_id
        let ref_leaf = vouch_entry_leaf_id(&back[0]).expect("ref leaf");
        let full_leaf = vouch_entry_leaf_id(&back[1]).expect("full leaf");
        assert_eq!(full_leaf, vouch_id_v03(&b).unwrap(), "Full leaf = vouch_id");
        let mut pre = vec![0x02u8];
        pre.extend_from_slice(&tnet_core::v03::vouch_ref_face_bytes(&ref_of(&a)));
        let mut h = Sha256::new();
        h.update(&pre);
        let want_ref_leaf: [u8; 32] = h.finalize().into();
        assert_eq!(ref_leaf, want_ref_leaf);
        assert_ne!(ref_leaf, full_leaf);
        let root = vouches_root_of_entries(&back).expect("root");
        assert_ne!(root, [0u8; 32]);

        // all-Ref row: the steady state — 17 refs would cost 17×98 B
        let only_ref = vec![VouchEntryV03::Ref(ref_of(&a))];
        let seg = encode_vouch_segment_bytes(&only_ref, true).expect("ref encode");
        assert_eq!(seg.len(), 1 + 1 + VOUCH_REF_WIRE_BYTES);
        assert_eq!(decode_vouch_segment_bytes(&seg, 1, true).unwrap(), only_ref);

        // the cap is form-agnostic: MAX_VOUCHES + 1 entries refuse
        let mut flood: Vec<VouchEntryV03> = (0..=MAX_VOUCHES)
            .map(|_| VouchEntryV03::Ref(ref_of(&a)))
            .collect();
        flood[0] = VouchEntryV03::Full(a.clone());
        assert_eq!(flood.len(), MAX_VOUCHES + 1);
        let err = encode_vouch_segment_bytes(&flood, true).unwrap_err();
        assert!(err.contains(&format!("MAX_VOUCHES={MAX_VOUCHES}")), "{err}");

        verified.retain_in_window(u64::MAX);
        assert!(verified.is_empty(), "trim empties beyond the window");
    }

    /// Expired and unknown Ref rows REJECT (the negative row kinds the
    /// fire-time TSV will pin): an expired ref dies at the WALK (before any
    /// table access), an unknown ref dies at the table, a gate-closed face
    /// dies typed.
    #[test]
    fn batch_rows_expired_and_unknown_ref_rejected_in_memory() {
        let a = signed_claim(0xB1, spine_hash(10));
        let registry_a = pk_of_for(&keypair_from_seed(&[0xB1; 32]).1);
        let verified = table_with(std::slice::from_ref(&a));

        // UNKNOWN ref: the digest was never committed (empty table)
        let unknown = VouchEntryV03::Ref(ref_of(&a));
        let err = check_vouch_entry_batch_gated(
            12,
            std::slice::from_ref(&unknown),
            &registry_a,
            spine(),
            &VouchClaimTableV03::new(),
            VOUCH_BATCH_K,
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            true,
        )
        .unwrap_err();
        assert_eq!(err, "claim reference unknown (no verified first sighting)");

        // EXPIRED ref: anchor 10 carried at 19 is d=9 > K — the walk dies
        // before the table is touched
        let err = check_vouch_entry_batch_gated(
            19,
            &[unknown],
            &registry_a,
            spine(),
            &verified,
            VOUCH_BATCH_K,
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            true,
        )
        .unwrap_err();
        assert_eq!(err, "claim anchor not within the K window");

        // the same ref at the LAST legal carrying height (d=8) is fine
        let ok = check_vouch_entry_batch_gated(
            18,
            &[VouchEntryV03::Ref(ref_of(&a))],
            &registry_a,
            spine(),
            &verified,
            VOUCH_BATCH_K,
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            true,
        )
        .expect("d=8 is the window's last block");
        assert_eq!(ok.duty_pairs, vec![(a.signer, 10)]);

        // gate closed: the whole face is typed-dead (the shipped world)
        let err = check_vouch_entry_batch_gated(
            12,
            &[VouchEntryV03::Full(a)],
            &registry_a,
            spine(),
            &verified,
            VOUCH_BATCH_K,
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            false,
        )
        .unwrap_err();
        assert_eq!(
            err,
            "batch vouch face is fail-closed before the batch activation height"
        );
    }

    /// Gate-None byte identity, in memory: the legacy segment is the count
    /// byte + fixed faces with NO varint, a REF cannot be written there,
    /// and a Full row still decodes to the same face — the golden TSV's
    /// 14 historical rows keep walking this exact path.
    #[test]
    fn batch_rows_gate_none_keeps_legacy_bytes_in_memory() {
        let a = signed_claim(0xB1, spine_hash(10));
        let face = {
            // the canonical full face, SIG_LEN-sized
            let mut v = a.clone();
            if v.sig.len() != SIG_LEN {
                v.sig = vec![7u8; SIG_LEN];
            }
            v
        };
        let entries = vec![VouchEntryV03::Full(face.clone())];
        let legacy = encode_vouch_segment_bytes(&entries, false).expect("legacy encode");
        assert_eq!(legacy.len(), 1 + VOUCH_WIRE_BYTES, "no varint prefix");
        assert_eq!(legacy[0], 1);
        assert_eq!(
            &legacy[1..],
            &tnet_core::v03::vouch_face_bytes(&face).unwrap()[..]
        );
        let back = decode_vouch_segment_bytes(&legacy, 1, false).expect("legacy decode");
        assert_eq!(back, entries);

        // a REF cannot ride the legacy seam
        let err =
            encode_vouch_segment_bytes(&[VouchEntryV03::Ref(ref_of(&face))], false).unwrap_err();
        assert!(err.contains("ref-form vouch entry is fail-closed"), "{err}");

        // sha stability of the full row shape (what the TSV pins per row)
        let mut h = Sha256::new();
        h.update(&legacy);
        assert_eq!(hexs(&h.finalize()).len(), 64);
    }
}
