// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! G8: pinned v0.3 wire vectors from real testnet ledgers.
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
        assert_eq!(got_sha, want_sha, "{label}: face bytes changed under the hash");

        let block = decode_block_v03(&face).unwrap_or_else(|e| panic!("{label}: decode: {e}"));
        assert_eq!(block.header.height, height, "{label}: height");
        assert_eq!(block.body.txs.len(), n_txs, "{label}: tx count");
        assert_eq!(block.body.seals.len(), n_seals, "{label}: seal count");

        let re = encode_block_v03(&block).unwrap_or_else(|e| panic!("{label}: encode: {e}"));
        assert_eq!(
            hexs(&re),
            f[6],
            "{label}: re-encoding the decoded block must be byte-identical"
        );
        checked += 1;
    }
    assert!(checked >= 8, "the vector matrix must keep its coverage ({checked})");
}

/// G8-B tool face (#[ignore]): walk a VLDG ledger and print its tx-kind
/// census — total histogram plus every height that carries transactions —
/// for golden-row extraction planning (34zP8b ruling B). Chain data only;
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
            println!("h={:<5} {} tx(s): {}", block.header.height, kinds.len(), kinds.join(" "));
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
