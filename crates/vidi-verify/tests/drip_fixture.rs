// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use it except in
// compliance with the License.
//! The tips-face regression fixture. `tests/vectors/drip-ledger`
//! pins the only ledger in the audited universe that carries an included
//! fee-paying tx (tips > 0) — the input class that exposed the original
//! conservation defect, where the supply-conservation identity added tips to the minted
//! side and reported a false "supply conservation broken" of exactly the
//! tip sum on an otherwise-perfect chain. The fixture self-checks its
//! SHA256SUMS pin. The ledger was captured on the pre-launch test domain
//! (chain_id 1, 2026-12-03); once the launch window baked chain_id 2
//! (vidi/mainnet) into the signature face, the auditor must refuse the pin
//! fail-closed at face decode — the second test pins that rejection shape
//! (rc=2, no report emitted, one die line naming the domain mismatch).
//! The fee/tips/conservation faces this pin once guarded live on in
//! PROVENANCE.md and the auditor's conservation tests. See PROVENANCE.md.

use std::process::Command;

const VEC_DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/drip-ledger"
);

fn sha256_hex(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn pinned_ledger_matches_its_sha256sums() {
    let bytes = std::fs::read(format!("{VEC_DIR}/ledger.vldg")).expect("read pinned ledger");
    let got = sha256_hex(&bytes);
    let sums = std::fs::read_to_string(format!("{VEC_DIR}/SHA256SUMS")).expect("read sums");
    let expect = sums
        .split_whitespace()
        .next()
        .expect("sha256 column present");
    assert_eq!(
        got, expect,
        "the pinned fixture's bytes no longer match SHA256SUMS — the pin is evidence, fix the tree not the sum"
    );
    assert_eq!(bytes.len(), 26_816, "pinned ledger size drifted");
}

#[test]
fn drip_ledger_chain_id_mismatch_rejected_fail_closed() {
    // Captured on the pre-launch test domain (chain_id 1); the mainnet
    // build bakes chain_id 2 into the signature face, so the pinned ledger
    // must be refused fail-closed at face decode: rc=2 (unusable input),
    // no audit report emitted, one die line fired on the first record
    // naming the domain mismatch verbatim.
    let path = format!("{VEC_DIR}/ledger.vldg");
    let out = Command::new(env!("CARGO_BIN_EXE_vidi-verify"))
        .arg(&path)
        .arg("--json")
        .output()
        .expect("spawn vidi-verify");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert_eq!(
        code, 2,
        "the old-domain pin must be refused as unusable input, got rc={code}: {stdout}{stderr}"
    );
    // the rejection fires at record decode, before any report face exists
    assert!(
        stdout.trim().is_empty(),
        "no audit report may follow a domain rejection: {stdout}"
    );
    // fail-fast: exactly one die line, no cascade
    assert_eq!(
        stderr.lines().count(),
        1,
        "the domain rejection must be a single die line: {stderr}"
    );
    // the die line names the first record and the domain mismatch verbatim
    assert!(
        stderr.contains("record 1 (byte 0): face does not decode"),
        "rejection must fire on the first record's face decode: {stderr}"
    );
    assert!(
        stderr.contains("chain_id 1 != 2 (fail-closed)"),
        "domain-mismatch text missing: {stderr}"
    );
}
