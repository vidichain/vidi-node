// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Network-identity literal census (2026-12-08; re-pinned to the mainnet
//! identity at the flip, 2026-12-14).
//!
//! The mainnet flip rewrote the network identity in a canonical, enumerated
//! set of sites (the flip-site enumeration). This census is the tripwire
//! that keeps that enumeration exhaustive: it pins, per counting discipline,
//! how many tracked files and lines carry the CURRENT-network literal
//! `vidi/mainnet`, and pins the per-file line counts of every file in the
//! classified enumeration. Residual `vidi/test` literals left after the flip
//! are frozen specimens (CTX_V02, the legacy v0.1 tx preimage, the KAT
//! strings) and lenient-gate checks — deliberately outside this census.
//!
//! Counting disciplines (all three pinned — a census that does not define
//! its own counting rules becomes the next false-positive source):
//!   * line count      — lines containing at least one occurrence
//!   * occurrence count— total occurrences (a line can carry several)
//!   * file count      — files with at least one occurrence
//! Scope: `git ls-files` output only (tracked files; build dirs, local
//! dirs and ignored files are structurally excluded), split into the
//! `*.rs` face and the full tracked face.
//!
//! If this test goes red, a literal appeared, moved or disappeared outside
//! the classified enumeration — reclassify it first (flip-with-network /
//! generator-derived mirror / frozen specimen that must never flip /
//! sentinel re-pinned at the flip window), then update the pinned numbers in
//! the same commit that carries the classification decision.

use std::collections::BTreeMap;
use std::process::Command;

/// `vidi/mainnet` — the current network identity literal being censused
/// (re-pinned at the 2026-12-14 flip; the pre-flip pin was `vidi/test`).
const NEEDLE: &str = "vidi/mainnet";

/// This file's own repo-relative path: excluded from the totals (meta face,
/// not a flip site) but watched separately — see the self-face pin below.
const SELF_PATH: &str = "vidi-node/crates/tnet-node/tests/network_identity_census.rs";

/// Per-file line counts for every tracked `*.rs` file carrying the needle
/// (classification lives in the ops runbook's divergence inventory; this table is its face).
/// Re-pinned 2026-12-23 (I-38 actor rework): the previous table carried
/// counts measured on a different tree lineage (mine_8b_net.rs 15/digest.rs
/// 2, transport_tls.rs/verify_registry.rs/drip_fixture.rs rows absent) and
/// went red on every current checkout — all three refs (seg2 a86729fa,
/// parent 71a775e2, main 7f73bd17) carry the same needle face, recounted
/// here verbatim: mine_8b_net.rs 9, digest.rs 3, and the three classified
/// TLS/registry/drip faces present (transport_tls.rs 2, verify_registry.rs 1,
/// vidi-verify drip_fixture.rs 1). No literal was added or removed by this
/// batch; the pin now matches the tree it ships in.
const RS_EXPECTED: &[(&str, usize)] = &[
    ("vidi-index/crates/vidi-index/tests/common/mod.rs", 1),
    ("vidi-kernels/crates/pow2-pcg64/src/prims.rs", 3),
    ("vidi-kernels/crates/vidi-kernels-ref/src/digest.rs", 3),
    ("vidi-mine/crates/vidi-mine/src/bin/mine_8b_net.rs", 9),
    ("vidi-mine/crates/vidi-mine/src/bin/verify_envelope.rs", 1),
    ("vidi-mine/tools/mine_8b_net_tail.rs", 13),
    ("vidi-models/crates/vidi-models/src/main.rs", 1),
    ("vidi-node/crates/tnet-core/src/committee.rs", 1),
    ("vidi-node/crates/tnet-core/src/gov.rs", 1),
    ("vidi-node/crates/tnet-core/src/keys.rs", 6),
    ("vidi-node/crates/tnet-core/src/lib.rs", 5),
    ("vidi-node/crates/tnet-core/src/v03.rs", 11),
    ("vidi-node/crates/tnet-node/src/bin/genesis.rs", 1),
    ("vidi-node/crates/tnet-node/src/dns_seed.rs", 1),
    ("vidi-node/crates/tnet-node/src/transport_tls.rs", 2),
    ("vidi-node/crates/tnet-node/src/verify_registry.rs", 1),
    ("vidi-node/crates/tnet-node/tests/fuzz_live.rs", 1),
    ("vidi-node/crates/tnet-node/tests/gossip_tls_tests.rs", 1),
    ("vidi-pool/crates/vidi-pool/src/bin/vidi_pool.rs", 2),
    ("vidi-verify/crates/vidi-verify/tests/common/mod.rs", 1),
    ("vidi-verify/crates/vidi-verify/tests/drip_fixture.rs", 1),
];

/// Pinned totals: (rs line, rs occurrence, rs file, all-tracked line,
/// all-tracked occurrence, all-tracked file). Pinned 2026-12-08; the TLS
/// work admitted genesis.rs +1 and transport_tls.rs +7 (policy faces).
/// The RPC-TLS work admitted genesis.rs +2, faucet main.rs +1,
/// vidi-light lib.rs +1, rpc_tls_tests.rs +3 (client-face comparison sites).
/// The miner TLS dial admitted mine_8b_net.rs +1 and
/// mine_8b_net_tail.rs +1 (the tail's dial_node TLS face reuses the node's
/// own client_face with the testnet policy — the generated product inherits
/// the same line from the tail; both files are tracked .rs, so the rs face
/// gains 2 lines and 2 occurrences in total).
/// Reclassified 2026-12-11: the tnet-prims PROVENANCE domain-string record
/// (2 lines, 3 occurrences) is documentation of the frozen primitives'
/// domain semantics — admitted to the all-tracked face as a documentation
/// site; the full-tree totals moved (104,111,25) -> (106,114,26).
/// Re-pinned at the mainnet flip (2026-12-14): the needle is the mainnet
/// identity. (rs line, rs occurrence, rs file, all-tracked line, occurrence,
/// file) — the non-rs face is tools/gen_mine_8b_net.py (the generator probe).
/// Reclassified 2026-12-18 (the B5 batch-vouch era + fire commit): the
/// producer-lane and batch-face domain strings admitted mine_8b_net.rs +2
/// and v03.rs +2, and the e2e TLS helpers admitted index-common +1,
/// verify_envelope.rs +1 (draws domain) and vidi-verify common +1 (boot
/// doc line). Fired-world pins below.
/// Reclassified (the verify-committee registration face): the register
/// verb's doc line names its mainnet registration domain once — genesis.rs
/// +1 line/occurrence/file in the rs face (the domain constant itself is
/// table-driven in verify_registry.rs, included per file).
/// Re-pinned 2026-12-23 (I-38 actor rework, see the RS_EXPECTED note):
/// recounted on the shipped tree — (rs line, rs occurrence, rs file,
/// all-tracked line, occurrence, file).
const TOTALS_MONOREPO: (usize, usize, usize, usize, usize, usize) = (66, 67, 21, 88, 91, 43);

/// Standalone checkout (the published node repository): the sibling faces
/// are absent, paths are node-rooted. Measured 2026-12-13 on the export;
/// the 2026-12-18 reclassification adds v03.rs +2 (batch-face domains).
/// The verify-committee registration face adds genesis.rs +1 (rs face;
/// the standalone all-tracked face mirrors it).
const TOTALS_STANDALONE: (usize, usize, usize, usize, usize, usize) = (30, 31, 10, 30, 31, 10);

/// The census runs in two checkouts: the development monorepo (repo root
/// holds every sibling repo, tracked paths carry the `vidi-node/` prefix)
/// and the standalone node repository (paths are node-rooted, the sibling
/// faces are structurally absent). Context keys on the checkout shape; the
/// expected tables scope themselves through `scope_path`.
fn monorepo_checkout(root: &std::path::Path) -> bool {
    root.join("vidi-node").is_dir()
}

fn scope_path(path: &str, mono: bool) -> Option<String> {
    if mono {
        Some(path.to_string())
    } else {
        path.strip_prefix("vidi-node/").map(str::to_string)
    }
}

fn git(root: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .expect("git must be available to run this census");
    assert!(
        out.status.success(),
        "git {} failed — run this test inside a checkout",
        args.join(" ")
    );
    String::from_utf8(out.stdout)
        .expect("git output is utf-8")
        .trim_end()
        .to_string()
}

/// Tracked files as REPO-ROOT-RELATIVE paths (git ls-files without
/// `--full-name` prints paths relative to the current directory, which
/// silently shrinks the census to the test crate's subtree).
fn tracked_files() -> (std::path::PathBuf, Vec<String>) {
    let root = std::path::PathBuf::from(git(
        &std::path::Path::new("."),
        ["rev-parse", "--show-toplevel"].as_slice(),
    ));
    let files = git(&root, &["ls-files", "--full-name"])
        .lines()
        .map(str::to_string)
        .collect();
    (root, files)
}

#[test]
fn network_identity_literal_census() {
    let (root, files) = tracked_files();
    let mono = monorepo_checkout(&root);
    let self_key = scope_path(SELF_PATH, mono).expect("the census self path must exist in this checkout");

    let mut rs_lines: BTreeMap<String, usize> = BTreeMap::new();
    let mut all_lines = 0usize;
    let mut all_occ = 0usize;
    let mut all_files = 0usize;
    let mut rs_occ = 0usize;
    let mut self_lines = 0usize;
    let mut self_occ = 0usize;

    for f in &files {
        let path = root.join(&f);
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue; // binary artifacts are not census faces
        };
        if f == &self_key {
            // The census never counts itself into the totals (a meta face is
            // not a flip site), but its own literal face is still watched:
            self_lines = text.lines().filter(|l| l.contains(NEEDLE)).count();
            self_occ = text.matches(NEEDLE).count();
            continue;
        }
        let lines = text
            .lines()
            .filter(|l| l.contains(NEEDLE))
            .count();
        let occ = text.matches(NEEDLE).count();
        if lines > 0 {
            all_files += 1;
            all_lines += lines;
            all_occ += occ;
            if f.ends_with(".rs") {
                rs_occ += occ;
                rs_lines.insert(f.clone(), lines);
            }
        }
    }

    let mut expected: BTreeMap<String, usize> = BTreeMap::new();
    for (f, n) in RS_EXPECTED {
        if let Some(k) = scope_path(f, mono) {
            expected.insert(k, *n);
        }
    }
    let totals = if mono { TOTALS_MONOREPO } else { TOTALS_STANDALONE };
    assert_eq!(
        rs_lines, expected,
        "per-file census drifted — reclassify the changed literal(s) first, \
         then update this table in the same commit"
    );
    assert_eq!(
        (rs_lines.values().sum::<usize>(), rs_occ, rs_lines.len()),
        (totals.0, totals.1, totals.2),
        "rs-face totals drifted (line/occurrence/file) — reclassify, then pin"
    );
    assert_eq!(
        (all_lines, all_occ, all_files),
        (totals.3, totals.4, totals.5),
        "full-tree totals drifted (line/occurrence/file) — reclassify, then pin"
    );
    assert_eq!(
        (self_lines, self_occ),
        (3, 3),
        "the census file's own literal face drifted — change it only through \
         an explicit, reviewed edit, then update this pin in the same commit \
         (self-watch)"
    );
}

/// The chain-id the v0.3 preimage face carries is a DERIVED alias of the
/// single identity constant — the flip moves it without a second edit site.
/// This pin keeps the alias derivation visible to the census.
#[test]
fn chain_id_testnet_alias_is_derived() {
    assert_eq!(
        tnet_core::v03::CHAIN_ID_TESTNET,
        tnet_core::keys::CHAIN_ID,
        "CHAIN_ID_TESTNET must stay a derived alias of keys::CHAIN_ID — \
         a literal here would be an unregistered flip site"
    );
}
