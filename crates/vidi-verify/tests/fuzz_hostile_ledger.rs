// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Hostile-ledger corpus fuzz over the AUDITOR's inbound boundary
//! (tests-only; the auditor binary is spawned per input, so every pin is a
//! true end-to-end judgment of the dispatch + parse + replay orchestration).
//!
//! The decode AUTHORITY (record codec, checksums, JSONL row
//! judgment, block decode) lives in tnet-core and is pinned there — this
//! file never re-tests that. What it pins is the ORCHESTRATION layer:
//!
//! 1. the VLDG dispatch face: empty file (the named "no blocks found"
//!    face), magic-only file (dies at the FIRST record boundary — the fixed
//!    78 B record prefix never fits), a record truncated mid-body, garbage
//!    riding mid-stream after a good record, a head-only record (the verify
//!    path that bypasses decode_record_block), and a fixed-seed LCG
//!    byte-stream corpus — every input dies TYPED (exit 2, "record at byte"
//!    attribution or the named empty-face), never a panic, never a hang.
//! 2. the legacy JSONL dispatch face: empty/whitespace files, non-UTF-8
//!    bytes, an unparseable first row, a JSON row that is neither face nor
//!    hash, a bad row mid-file, a wrong-typed face field, a mixed-era file
//!    (a v0.2 hash row riding a v0.3 face ledger), and an LCG line corpus —
//!    every refusal TYPED with the 1-based line number.
//! 3. the continuity finding: a ledger with a GAP (rows 1 and 3, row 2
//!    removed) is a FINDING, not a parse death — exit 1, "height 3 !=
//!    expected 2 — replay stopped" verbatim.
//! 4. exit-code precision: parse refusals exit exactly 2 (not just
//!    non-zero), audit findings exit exactly 1, clean chains exit 0.
//! 5. determinism: the same input twice produces byte-identical
//!    stdout (clean audit) and byte-identical stderr (hostile refusal).
//!
//! Audit-only file: no src/ changes, no sockets, no wall-clock faces in
//! the fixtures; every LCG seed is fixed so the corpus is identical every
//! run (single run = representative — every corpus byte is fixed).

use std::process::{Command, Output};

use tnet_core::ledger_vldg;
use tnet_core::v03::{
    assemble_block, block_hash_v03, encode_block_v03, expected_base_fee, genesis_anchor,
    pow_seed_v03, AssembleParams, BodyV03,
};
use tnet_core::START_BITS;

// ---------------- deterministic LCG (fixed seed, no external deps) ----------------

struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Lcg {
        Lcg(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 33) as u8
    }
}

const SEED: u64 = 0x89_2026_1204;
const N_ITER: usize = 24;

// ---------------- fixtures (offline, tnet-core faces only) ----------------

/// A deterministic honest near-empty chain of `n` blocks from the genesis
/// anchor: (faces, hashes) — the same builder the format pins use.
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

fn honest_vldg(n: u64) -> Vec<u8> {
    let (faces, hashes) = build_chain(n);
    let mut bytes = Vec::new();
    for (face, hash) in faces.iter().zip(hashes.iter()) {
        bytes.extend_from_slice(&ledger_vldg::encode_record(hash, true, face));
    }
    bytes
}

fn honest_jsonl(n: u64) -> String {
    let (faces, hashes) = build_chain(n);
    let mut text = String::new();
    for (face, hash) in faces.iter().zip(hashes.iter()) {
        text.push_str(&format!(
            "{{\"hash\":\"{}\",\"face\":\"{}\",\"gpu\":true}}\n",
            hexs(hash),
            hexs(face)
        ));
    }
    text
}

fn hexs(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Spawn the auditor on a byte payload and return (exit code, stdout, stderr).
fn run_auditor_bytes(payload: &[u8], ext: &str) -> (i32, String, String) {
    let dir = std::env::temp_dir().join(format!(
        "verify-fuzz-{}-{}-{}",
        ext,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("ledger.{ext}"));
    std::fs::write(&path, payload).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vidi-verify"))
        .arg(&path)
        .arg("--json")
        .output()
        .expect("spawn vidi-verify");
    std::fs::remove_dir_all(&dir).ok();
    drain(out)
}

fn drain(out: Output) -> (i32, String, String) {
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

// ---------------- pin 1: the VLDG hostile corpus ----------------

/// Every hostile VLDG byte payload must die TYPED (exit exactly 2) with a
/// "record at byte" attribution or the named empty-face — never a panic,
/// never a hang, never a guessed audit.
#[test]
fn vldg_hostile_corpus_dies_typed_at_the_record_boundary() {
    // hand-crafted edges
    let (code, _out, err) = run_auditor_bytes(b"", "vldg");
    assert_eq!(code, 2, "empty file: exit 2 (stderr: {err})");
    assert!(err.contains("no blocks found"), "empty face named: {err}");

    let (code, _out, err) = run_auditor_bytes(&ledger_vldg::LEDGER_MAGIC, "vldg");
    assert_eq!(code, 2, "magic only: exit 2 (stderr: {err})");
    assert!(
        err.contains("record at byte"),
        "a magic-only file dies at the FIRST record boundary (4 B < fixed prefix): {err}"
    );

    // a record truncated mid-body (cut into the LAST record's tail)
    let full = honest_vldg(3);
    let cut = full.len() - 40;
    let (code, _out, err) = run_auditor_bytes(&full[..cut], "vldg");
    assert_eq!(code, 2, "truncated record: exit 2 (stderr: {err})");
    assert!(
        err.contains("record at byte"),
        "truncation is attributed to a byte offset: {err}"
    );

    // garbage riding mid-stream: good record 1, garbage, good record 2
    let (faces, hashes) = build_chain(2);
    let mut mid = Vec::new();
    mid.extend_from_slice(&ledger_vldg::encode_record(&hashes[0], true, &faces[0]));
    mid.extend_from_slice(b"XXXXgarbage-not-a-record");
    mid.extend_from_slice(&ledger_vldg::encode_record(&hashes[1], true, &faces[1]));
    let (code, _out, err) = run_auditor_bytes(&mid, "vldg");
    assert_eq!(code, 2, "mid-stream garbage: exit 2 (stderr: {err})");
    assert!(
        err.contains("record at byte"),
        "the garbage is attributed at ITS offset, not the good records': {err}"
    );
    assert!(
        !err.contains("record 2 (byte"),
        "attribution names the FAILING record index: {err}"
    );

    // a HEAD-ONLY record rides the verify path: the record self-verifies
    // (sha256(header face) == stored hash — block hash IS sha256(header)),
    // then the orchestrator's decode_block_v03 refuses the bare header —
    // the verify-side death no other pin covered
    let (faces, hashes) = build_chain(1);
    let block = tnet_core::v03::decode_block_v03(&faces[0]).expect("decode block 1");
    let header_face = tnet_core::v03::encode_header_v03(&block.header).expect("encode header");
    let head_only = ledger_vldg::encode_record_head_only(&hashes[0], true, &header_face);
    let (code, _out, err) = run_auditor_bytes(&head_only, "vldg");
    assert_eq!(code, 2, "head-only record: exit 2 (stderr: {err})");
    assert!(
        err.contains("face does not decode") && err.contains("record 1"),
        "the verify-side head-only death names record and cause: {err}"
    );

    // LCG byte-stream corpus behind the magic: typed exit 2, every round
    let mut lcg = Lcg::new(SEED);
    let mut typed = 0usize;
    for i in 0..N_ITER {
        let mut payload = Vec::new();
        payload.extend_from_slice(&ledger_vldg::LEDGER_MAGIC);
        let n = 8 + lcg.below(96);
        for _ in 0..n {
            payload.push(lcg.byte());
        }
        let (code, _out, err) = run_auditor_bytes(&payload, "vldg");
        assert_eq!(code, 2, "LCG VLDG round {i}: exit 2 (stderr: {err})");
        assert!(
            err.contains("record at byte") || err.contains("no blocks found"),
            "LCG VLDG round {i}: typed refusal (stderr: {err})"
        );
        typed += 1;
    }
    assert_eq!(typed, N_ITER, "every LCG round judged");
}

// ---------------- pin 2: the legacy JSONL hostile corpus ----------------

/// Every hostile JSONL payload must die TYPED (exit exactly 2) with the
/// 1-based line attribution (or the named dispatch face) — never a panic.
#[test]
fn jsonl_hostile_corpus_dies_typed_with_line_attribution() {
    // empty and whitespace-only
    let (code, _out, err) = run_auditor_bytes(b"", "jsonl");
    assert_eq!(code, 2, "empty jsonl: exit 2 (stderr: {err})");
    assert!(err.contains("no blocks found"), "empty face named: {err}");

    let (code, _out, err) = run_auditor_bytes(b"  \n \n\t\n", "jsonl");
    assert_eq!(code, 2, "whitespace-only: exit 2 (stderr: {err})");
    assert!(err.contains("no blocks found"), "whitespace face named: {err}");

    // non-UTF-8 bytes that do NOT start with the VLDG magic
    let (code, _out, err) = run_auditor_bytes(&[0xFF, 0xFE, 0x00, 0xC3, 0x28], "jsonl");
    assert_eq!(code, 2, "non-UTF-8: exit 2 (stderr: {err})");
    assert!(
        err.contains("not UTF-8") && err.contains("not a VLDG binary ledger"),
        "the dual-face detection is named: {err}"
    );

    // a first row that is not JSON at all
    let (code, _out, err) = run_auditor_bytes(b"hello world\n", "jsonl");
    assert_eq!(code, 2, "plain-text first row: exit 2 (stderr: {err})");
    assert!(
        err.contains("line 1") && err.contains("unparseable ledger row"),
        "line 1 attribution: {err}"
    );

    // a JSON row that is neither a face row nor a hash row
    let (code, _out, err) = run_auditor_bytes(b"{\"v\": 1}\n", "jsonl");
    assert_eq!(code, 2, "neither-face-nor-hash: exit 2 (stderr: {err})");
    assert!(
        err.contains("neither a v0.3 face row nor a v0.2 hash row"),
        "the neither/named face: {err}"
    );

    // a bad row MID-file (row 1 honest, row 2 garbage)
    let mut text = honest_jsonl(2);
    {
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        lines[1] = "{\"face\":\"not-json-at-all".into();
        text = lines.join("\n") + "\n";
    }
    let (code, _out, err) = run_auditor_bytes(text.as_bytes(), "jsonl");
    assert_eq!(code, 2, "mid-file bad row: exit 2 (stderr: {err})");
    assert!(
        err.contains("line 2"),
        "mid-file refusal carries the row number: {err}"
    );

    // a wrong-typed face field (a number where base64/hex bytes belong)
    let mut text = honest_jsonl(2);
    {
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        lines[1] = "{\"hash\":\"aa\",\"face\":123,\"gpu\":true}".into();
        text = lines.join("\n") + "\n";
    }
    let (code, _out, err) = run_auditor_bytes(text.as_bytes(), "jsonl");
    assert_eq!(code, 2, "wrong-typed face: exit 2 (stderr: {err})");
    assert!(
        err.contains("line 2"),
        "wrong-typed face carries the row number: {err}"
    );

    // MIXED ERAS: a v0.2 hash row riding after a v0.3 face row — the
    // ledger declared itself v0.3 on row 1, so the v0.2 row is a typed
    // row-2 refusal (never a silent era switch mid-file)
    let (faces, hashes) = build_chain(1);
    let mut mixed = honest_jsonl(1);
    mixed.push_str(&format!(
        "{{\"hash\":\"{}\"}}\n",
        hexs(&hashes[0])
    ));
    let _ = faces;
    let (code, _out, err) = run_auditor_bytes(mixed.as_bytes(), "jsonl");
    assert_eq!(code, 2, "mixed-era file: exit 2 (stderr: {err})");
    assert!(
        err.contains("line 2") && err.contains("unparseable v0.3 ledger row"),
        "the v0.2 row under a v0.3 ledger is typed at its line: {err}"
    );

    // LCG line corpus: honest row 1 pins the v0.3 dispatch, LCG rows after
    let mut lcg = Lcg::new(SEED ^ 0xA5A5);
    for i in 0..N_ITER {
        let mut text = honest_jsonl(1);
        let n = 1 + lcg.below(6);
        for _ in 0..n {
            let word: String = (0..(8 + lcg.below(40)))
                .map(|_| (0x21 + lcg.below(90)) as u8 as char)
                .collect();
            text.push_str(&word);
            text.push('\n');
        }
        let (code, _out, err) = run_auditor_bytes(text.as_bytes(), "jsonl");
        assert_eq!(code, 2, "LCG JSONL round {i}: exit 2 (stderr: {err})");
        assert!(
            err.contains("line ") || err.contains("no blocks found"),
            "LCG JSONL round {i}: typed line attribution (stderr: {err})"
        );
    }
}

// ---------------- the v0.2 row refusals carry the reason ----------------

/// parse_line_v02 is typed — `bad json:` / `bad block:` /
/// `bad block row:` — but the corpus above walks the v0.3 dispatch, so
/// the v0.2 reasons had no pin. All three die through parse_rows_v02's
/// `line N: unparseable block row (...)` wrapper, exit exactly 2.
#[test]
fn v02_row_refusals_carry_the_serde_reason() {
    fn h64(c: char) -> String {
        std::iter::repeat(c).take(64).collect()
    }

    // 1. `bad block:` — the wrapper's block field is present but holds an
    //    integer where the Block struct is expected
    let (code, _out, err) = run_auditor_bytes(br#"{"hash":"aa","block":123}"#, "jsonl");
    assert_eq!(code, 2, "a non-Block block field dies typed (stderr: {err})");
    assert!(
        err.contains("line 1: unparseable block row (bad block: "),
        "the refusal names the serde reason: {err}"
    );

    // 2. `bad block row:` — no block field: the flat row is parsed as a
    //    Block and the first missing field is named
    let (code, _out, err) = run_auditor_bytes(br#"{"hash":"aa","height":"x"}"#, "jsonl");
    assert_eq!(code, 2, "an unparseable flat row dies typed (stderr: {err})");
    assert!(
        err.contains("line 1: unparseable block row (bad block row: "),
        "the refusal names the serde reason: {err}"
    );

    // 3. `bad json:` — the reason needs a row the v0.2 parser ACCEPTS in
    //    front of it (dispatch reads row 1's keys: hash, no face, and
    //    hands the whole file to the v0.2 path). Row 1 is a serde-complete
    //    wrapper row; row 2 is truncated json, named with the serde reason
    //    at its own line.
    let block = format!(
        r#"{{"height":1,"prev":"{b}","ts":1765000000,"bits":1,"unit":{{"seed":"{c}","nonce":0,"prompt_sha":"{d}","toks":[1,2,3,4],"logits_digest":"{e}","pow_digest":"{f}"}},"miner":"{m}","coinbase_miner":0,"coinbase_stake":0}}"#,
        b = h64('b'),
        c = h64('c'),
        d = h64('d'),
        e = h64('e'),
        f = h64('f'),
        m = h64('1')
    );
    let mut text = format!(r#"{{"hash":"{}","block":{block}}}"#, h64('a'));
    text.push('\n');
    text.push_str("{\"hash\":\"bb\",\"block\":{");
    let (code, _out, err) = run_auditor_bytes(text.as_bytes(), "jsonl");
    assert_eq!(code, 2, "a truncated json row dies typed (stderr: {err})");
    assert!(
        err.contains("line 2: unparseable block row (bad json: "),
        "the refusal names the serde reason at the offending line: {err}"
    );

    println!("==== REPORT [v02-serde-reason] bad block / bad block row / bad json all typed ====");
}

// ---------------- pin 3: the continuity finding (gap in heights) ----------------

/// A ledger with a missing MIDDLE row is a FINDING, not a parse death:
/// the replay stops at the gap with the verbatim height mismatch, and the
/// process exits exactly 1 (audit findings), never 2.
#[test]
fn height_gap_is_a_typed_finding_with_exact_exit_one() {
    let mut text = honest_jsonl(3);
    {
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        lines.remove(1); // drop height 2: replay sees h3 where h2 belongs
        text = lines.join("\n") + "\n";
    }
    let (code, out, err) = run_auditor_bytes(text.as_bytes(), "jsonl");
    assert_eq!(code, 1, "findings exit exactly 1 (stderr: {err})");
    // verbatim pin of the auditor's gap finding — both value slots carry
    // the ACTUAL height since the wording fix ("block 3 height 3
    // != expected 2": the block is #3, its height is 3, position 2 wanted
    // 2). Judgment and exit code unchanged.
    assert!(
        out.contains("block 3 height 3 != expected 2 — replay stopped"),
        "the gap finding is verbatim: {out}"
    );
    assert!(
        out.contains("\"ok\": false"),
        "the JSON report marks the chain unsound: {out}"
    );
}

// ---------------- pin 4: exit-code precision on the happy faces ----------------

/// Clean chains exit exactly 0; parse refusals exit exactly 2; findings
/// exit exactly 1 — the three-way contract, pinned together.
#[test]
fn exit_code_contract_is_three_way_exact() {
    let (code, out, err) = run_auditor_bytes(&honest_vldg(3), "vldg");
    assert_eq!(code, 0, "clean chain exits 0 (stderr: {err})");
    assert!(out.contains("\"ok\": true") && out.contains("\"blocks\": 3"), "{out}");

    let bad = honest_vldg(2);
    let (code, _out, _err) = run_auditor_bytes(&bad[..bad.len() - 30], "vldg");
    assert_eq!(code, 2, "parse refusal exits exactly 2");

    let (code, _out, _err) = run_auditor_bytes(&[b'X'; 32], "vldg");
    assert_eq!(code, 2, "non-ledger garbage exits exactly 2");
}

// ---------------- pin 5: double-run determinism ----------------

/// The same input twice: byte-identical stdout on the clean face,
/// byte-identical stderr on the hostile face. No timestamps, no map-order
/// drift, no environment leakage in either channel.
#[test]
fn same_input_runs_are_bit_identical() {
    // clean audit face
    let payload = honest_vldg(4);
    let (c1, o1, e1) = run_auditor_bytes(&payload, "vldg");
    let (c2, o2, e2) = run_auditor_bytes(&payload, "vldg");
    assert_eq!((c1, c2), (0, 0), "both runs clean");
    assert_eq!(o1, o2, "stdout byte-identical across runs");
    assert_eq!(e1, e2, "stderr byte-identical across runs");

    // hostile refusal face
    let cut = &payload[..payload.len() - 40];
    let (c1, o1, e1) = run_auditor_bytes(cut, "vldg");
    let (c2, o2, e2) = run_auditor_bytes(cut, "vldg");
    assert_eq!((c1, c2), (2, 2), "both runs refuse");
    assert_eq!(e1, e2, "refusal stderr byte-identical across runs");
    assert_eq!(o1, o2, "refusal stdout byte-identical across runs");
}
