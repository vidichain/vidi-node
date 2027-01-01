// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Ledger-format pins for the auditor: the VLDG binary ledger (the
//! node's face now) audits clean; the LEGACY pre-binary JSONL archive face
//! audits clean forever (the "historical archives are always verifiable"
//! pin — the archive is evidence and is never deleted); and unknown or
//! corrupted input refuses with the named reason (the auditor never
//! guesses). Fixtures are built offline with tnet-core's own faces — the
//! same wire bytes the node would write — so no node process is needed.

use std::process::Command;
use tnet_core::ledger_vldg;
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, expected_base_fee, genesis_anchor,
    pow_seed_v03, AssembleParams, BodyV03,
};
use tnet_core::START_BITS;

/// A deterministic honest near-empty chain of `n` blocks from the genesis
/// anchor: (faces, hashes) — the wire bytes a node would have written.
fn build_chain(n: u64) -> (Vec<Vec<u8>>, Vec<[u8; 32]>) {
    let mut prev = genesis_anchor().expect("anchor");
    let mut faces = Vec::new();
    let mut hashes = Vec::new();
    let miner = {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = 0xE1;
        }
        a
    };
    for h in 1..=n {
        let ts = 1_700_200_000u64 + h;
        // the drill schedule: walk from the genesis 0 with underweight bodies
        let mut base = 0u64;
        for k in 1..=h {
            base = expected_base_fee(k, base, 0);
        }
        let params = AssembleParams {
            height: h,
            prev,
            ts,
            bits: START_BITS as u8,
            miner,
            state_root: None,
            base_fee: base,
            fee_burned: 0,
        };
        let mut block = assemble_block(
            &params,
            &BodyV03 {
                seal_votes: Vec::new(),
                txs: vec![],
                seals: vec![],
                vouches: vec![],
                service_vouches: vec![],
            },
        )
        .expect("assemble");
        block.header.unit.seed =
            pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
        let hash = block_hash_v03(&block).expect("hash");
        let face = encode_block_v03(&block).expect("encode");
        faces.push(face);
        hashes.push(hash);
        prev = hash;
    }
    (faces, hashes)
}

fn run_auditor(path: &std::path::Path) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_vidi-verify"))
        .arg(path)
        .arg("--json")
        .output()
        .expect("spawn vidi-verify");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "verify-formats-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// THE archive pin: a legacy pre-binary JSONL ledger — exactly the face
/// the node wrote before the binary format — must audit clean forever. The format move
/// must never orphan historical evidence.
#[test]
fn legacy_jsonl_archive_stays_auditable() {
    let (faces, hashes) = build_chain(3);
    let dir = tmp_dir("legacy");
    let mut text = String::new();
    for (face, hash) in faces.iter().zip(hashes.iter()) {
        text.push_str(&format!(
            "{{\"hash\":\"{}\",\"face\":\"{}\",\"gpu\":true}}\n",
            hexs(hash),
            hexs(face)
        ));
    }
    let path = dir.join("genesis_ledger.jsonl");
    std::fs::write(&path, &text).unwrap();
    let (code, out, err) = run_auditor(&path);
    assert_eq!(code, 0, "the legacy archive must audit clean (stderr: {err})");
    assert!(
        out.contains("\"blocks\": 3") && out.contains("\"ok\": true"),
        "three blocks audited: {out}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The node's binary face audits clean through the same auditor.
#[test]
fn vldg_binary_ledger_audits_clean() {
    let (faces, hashes) = build_chain(3);
    let dir = tmp_dir("vldg");
    let mut bytes = Vec::new();
    for (face, hash) in faces.iter().zip(hashes.iter()) {
        bytes.extend_from_slice(&ledger_vldg::encode_record(hash, true, face));
    }
    let path = dir.join("genesis_ledger.vldg");
    std::fs::write(&path, &bytes).unwrap();
    let (code, out, err) = run_auditor(&path);
    assert_eq!(code, 0, "the VLDG ledger must audit clean (stderr: {err})");
    assert!(
        out.contains("\"blocks\": 3") && out.contains("\"ok\": true"),
        "three blocks audited: {out}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Unknown input refuses with the reason — no guessing, ever.
#[test]
fn unknown_format_refuses_named() {
    let dir = tmp_dir("unknown");
    let path = dir.join("mystery.bin");
    std::fs::write(&path, b"NOT A LEDGER AT ALL, JUST TEXT").unwrap();
    let (code, _out, err) = run_auditor(&path);
    assert_ne!(code, 0, "unknown input must refuse");
    assert!(
        err.contains("unparseable ledger row") && err.contains("not a VLDG binary ledger"),
        "the refusal must name both faces of the detection: {err}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A corrupted VLDG ledger refuses at the record level: a checksum flip is
/// tampering, and the auditor names the byte offset.
#[test]
fn corrupted_vldg_refuses_named() {
    let (faces, hashes) = build_chain(3);
    let dir = tmp_dir("corrupt");
    let mut bytes = Vec::new();
    for (face, hash) in faces.iter().zip(hashes.iter()) {
        bytes.extend_from_slice(&ledger_vldg::encode_record(hash, false, face));
    }
    let mid = bytes.len() / 3 + 20;
    bytes[mid] ^= 0x01;
    let path = dir.join("genesis_ledger.vldg");
    std::fs::write(&path, &bytes).unwrap();
    let (code, _out, err) = run_auditor(&path);
    assert_ne!(code, 0, "a checksum flip must refuse");
    assert!(
        err.contains("checksum mismatch") && err.contains("record at byte"),
        "the refusal must name the failure and the offset: {err}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

fn hexs(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
