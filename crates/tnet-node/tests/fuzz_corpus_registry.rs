// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! The fuzz-corpus registry (batch 32d, 2026-11-20).
//!
//! The Orien lesson: random fuzzing finds crashes, scripted attacks find
//! MISSING RULES. This file is the machine-checked ledger that separates the
//! two corpus classes and binds every SCRIPTED case to the rule(s) it covers:
//!
//! * `RULES` — the registry of corpus-coverable rules. Each id is
//!   `R-<AREA>-<BEHAVIOR>`; the one-line description states what the attacker
//!   does and what must stop them (full attacker/stop/evidence table lives in
//!   `.local/运营/fuzz语料分栏-2026-11-20.md`).
//! * `SCRIPTED_TESTS` — every scripted corpus test (deterministic literal
//!   inputs, per-case pinned outcomes), each carrying ≥1 rule id.
//! * `SCRIPTED_LABELS` — the per-case labels exactly as they appear in the
//!   corpus sources (case granularity of the same ledger).
//! * `RANDOM_TESTS` — generator-driven sweeps (LCG/SplitMix64/xorshift) whose
//!   only assertion is a generic property (no panic / typed-or-reject /
//!   bounded time). They deliberately carry NO rule ids: a random sweep must
//!   never be booked as rule coverage.
//! * `GAP_RULES` — rules with NO scripted corpus coverage (random-only or
//!   unit-pinned elsewhere). Recorded as gaps, not silently dropped.
//!
//! The binding test compiles the corpus sources in via `include_str!` and
//! proves every registered label/fn name is a literal of its file, so the
//! registry cannot drift from the corpora it claims to describe.

// ----------------------------- the rule registry -----------------------------

/// (rule id, one-line attacker→stop summary). Sorted by id; unique.
const RULES: &[(&str, &str)] = &[
    ("R-BATCH-MONOTONIC", "a fork-shaped batch with non-monotonic heights is dropped by the height precondition before any hash-vec indexing"),
    ("R-BATCH-NOOP", "a duplicate of an already-held block resolves to an identical chain and no-ops silently"),
    ("R-BLKS-ALLORNOTHING", "any hostile BLKS batch shape (bad count/len, u64::MAX wrap, partial or poisoned member) drops the WHOLE batch, pulls nothing, moves no tip"),
    ("R-CATCHUP-REJOIN", "a rejoined replica replays its own ledger+WAL and backfills blocks from the live ordering"),
    ("R-CONE-SHAPE", "hostile cone op/query/claim/proof shapes each get exactly one typed error line"),
    ("R-DEC-NOPANIC", "every hostile tx/seal/block decoder shape (truncation, u64::MAX length prefixes, non-canonical varints, ver-byte lies, count lies, trailing bytes) returns its own pinned typed error string; generated sweeps stay as random depth"),
    ("R-DOS-LIVENESS", "after the full hostile corpus the process is alive, hostile traffic moved no tip, and honest work still commits"),
    ("R-DUP-SUBMIT", "re-submitting the same tx (rpc or gossip) is denied typed and the pool set never mutates"),
    ("R-FRAME-LEN", "a transport frame with a junk/out-of-range declared length or an undelivered body kills only its own connection, with the mechanism pinned on stderr"),
    ("R-FRAME-VER", "a frame whose version byte is not the protocol version is rejected at unframe and the handshake drops"),
    ("R-GET-BOUNDS", "a GET outside the servable range (from=0, beyond tip, empty/overlong varint) is NAKed with the exact reason"),
    ("R-GOSSIP-BROADCAST", "an accepted block is broadcast exactly once to each registered fan"),
    ("R-HEIGHT-GATE", "a block whose height is not tip+1 or whose prev is not the tip hash is rejected and the tip stays"),
    ("R-HELLO-BIND", "a Hello with the wrong chain_id/version/role fails the handshake closed and the connection drops"),
    ("R-LEDGER-ATOMIC", "a refused ledger append fails before any in-memory mutation: tip and ledger untouched, the error names the ledger"),
    ("R-LEDGER-QUARANTINE", "a foreign tail truncation quarantines the corrupt bytes (preserved in .corrupt), rewinds the tip honestly to the surviving prefix, and replays clean after"),
    ("R-LEDGER-RECOVERY", "once the write refusal clears, the SAME block commits cleanly and a restart replays the ledger with no quarantine"),
    ("R-LEDGER-TAMPER-MID", "foreign garbage appended behind a live node is ignored at runtime, then refuses start fail-closed as a mid-file replay failure"),
    ("R-NO-MEMPOOL-CATCHUP", "MEASURED LIMITATION: there is no mempool catch-up on reconnect, so txs pooled during a partition legitimately strand on the ordering"),
    ("R-PARTITION-SERVE", "while a follower is cut away the ordering keeps accepting txs and blocks"),
    ("R-PROOF-FOLD", "lying merkle proofs (usize::MAX index, duplicates, tampered claims, stripped/zero paths) fold to verified:false, never panic"),
    ("R-RELAY-BOUNDARY", "relay boundaries are typed: plan_window refuses tip-behind-anchor and absurd gaps; no valid height exists past u64::MAX"),
    ("R-RELAY-TYPED", "every hostile relay-window mutation yields exactly one typed RelayError variant with its key fields, obeying the fallback doctrine (fallback_required == !FetchFailed)"),
    ("R-RPC-LINE-CAP", "an rpc line past 1 MiB is dropped loudly on its own connection and the node stays healthy"),
    ("R-RPC-TYPED", "hostile rpc bytes (invalid UTF-8, non-JSON, bad face hex, undecodable face, unknown verb) get typed answers or a session-scoped drop, never a hang or panic"),
    ("R-SCHEDULE-ORACLE", "the carried difficulty schedule equals the tnet-core oracle at every height; blind-spot anchors carry their bits verbatim"),
    ("R-SCORE-TABLE", "an all-banned score table refuses a new peer typed, expiry re-opens LRU eviction with lowest-id tie-break, event memory is a bounded ring"),
    ("R-SCORE-TYPED", "score clamp/ban arithmetic is exact: verdicts agree with the band and the active ban, expiry is exclusive and monotone, saturation and clock regression are typed"),
    ("R-SEAL-HORIZON", "honest seals validate at every horizon (0, below-range, first, inside, last, cur-1) and horizon-0 verdicts are escrow-independent; below-horizon hostile escrow shapes (dropped/out-of-range records, duplicates, root lies) each get a pinned verdict including the documented root blind spot"),
    ("R-SESSION-IGNORE", "mid-session hostility (unknown mtype, duplicate Hello, malformed GET varint) is ignored or NAKed without killing the session"),
    ("R-SNAPSHOT-APPLY-REFUSE", "a hostile snapshot envelope/root/anchor is refused typed and NEVER installs a marker"),
    ("R-SNAPSHOT-SHAPE", "hostile snapshot heights each get one typed error line (missing height / not a checkpoint / not servable)"),
    ("R-SNAPSHOT-SINGLE", "a second snapshot_apply against an installed marker is typed-rejected and the marker stays byte-identical"),
    ("R-SYNC-APPLY", "a sequential honest batch applies and advances the tip; the length-driven parser consumes exactly the declared faces"),
    ("R-SYNC-PULL", "a disagreeing or ahead-of-tip announcement pulls the branch from my_h+1 (never from the announced height); an agreeing announcement is a no-op"),
    ("R-TIP-SHAPE", "a truncated TIP payload is silently ignored; tail bytes after the hash are lenient"),
    ("R-VAH-ALLOW", "a verify nominee from a foreign host (exact-string: case, padding, oversize) is dropped loudly with the drop counter bumped and the nominee echoed verbatim"),
    ("R-VAH-SHAPE", "a malformed nominee shape (second colon, missing port, empty host, port overflow, bracketed IPv6) takes the malformed path with its own counter, never the drop counter"),
    ("R-VAH-STATELESS", "hostile nominee variants never poison the gate: a later exact nominee is still accepted (stateless per hit)"),
    ("R-VARINT-CANON-FACE", "a non-shortest varint INSIDE a block face violates the wire codec canonicality and drops the whole batch"),
    ("R-VARINT-LENIENT-GOSSIP", "MEASURED BEHAVIOR: gossip-layer varints (GET from, BLKS count, TIP height) accept non-shortest forms and stay deterministic"),
    ("R-VERIFY-EXHAUST", "an all-hostile verify chain rejects the block with the typed delegation-failure error and names its exhaustion"),
    ("R-VERIFY-QUIET", "verify heartbeats genuinely re-arm the quiet deadline and post-flood silence is cut by it (two-sided wall-clock bound)"),
    ("R-VERIFY-TOLERANT", "garbage lines on an otherwise healthy verify primary do not kill it: the honest answer lands with NO fallback"),
    ("R-VERIFY-WALK", "every transport failure in a verify delegation chain falls back exactly once, walking to the honest tail"),
    ("R-WAL-REFUSAL", "a mempool WAL that cannot be opened rejects the tx loudly (fail-closed: never acknowledge a tx a restart would lose)"),
    ("R-WAL-REPLAY", "the mempool WAL replays the exact pool on restart (idempotent on both sides)"),
    ("R-WAL-TOLERANT", "a pre-existing read-only WAL is tolerated at boot: empty replay, compaction logged, node alive"),
    ("R-WIRE-NOPANIC", "every hostile unframe/hello_decode shape (short header, out-of-range or mismatched declared length, version bytes, truncated/non-canonical/overlong varints, trailing bytes) returns its pinned typed error; honest frames pin the exact accepted tuple"),
];

/// Rules with NO scripted corpus coverage. Registered as gaps: the honest
/// ledger records what is NOT pinned by a scripted case. R-DEC-NOPANIC /
/// R-WIRE-NOPANIC / R-SEAL-HORIZON were promoted to RULES in batch 33b
/// (hostile_scripted_shapes.rs) — the promotion check below would have
/// forced that move the moment they gained a scripted case.
const GAP_RULES: &[(&str, &str)] = &[
    (
        "R-DUP-TX-BLOCK",
        "duplicate tx_id inside one block rejects the whole block — pinned by tnet-core unit tests (spec1_edges_and_fail_closed); deliberately kept a gap in batch 33b: a black-box case needs a full mined-block harness while the unit pin already covers the rule, so the corpus case buys no new assurance",
    ),
];

// ------------------------- the scripted corpus ledger -------------------------

/// (corpus file, scripted test fn name, rule ids). The fn name must appear
/// as `fn <name>(` in the file.
const SCRIPTED_TESTS: &[(&str, &str, &[&str])] = &[
    // ---- frame_shape_tests.rs: deterministic frame/shape corpora ----
    (
        "frame_shape_tests.rs",
        "frame_shape_ordering_get_and_session_corpus",
        &["R-GET-BOUNDS", "R-FRAME-LEN", "R-FRAME-VER", "R-SESSION-IGNORE", "R-VARINT-LENIENT-GOSSIP", "R-GOSSIP-BROADCAST"],
    ),
    (
        "frame_shape_tests.rs",
        "frame_shape_follower_blks_corpus",
        &["R-BLKS-ALLORNOTHING", "R-BATCH-MONOTONIC", "R-BATCH-NOOP", "R-SYNC-APPLY", "R-SYNC-PULL", "R-VARINT-CANON-FACE", "R-VARINT-LENIENT-GOSSIP"],
    ),
    (
        "frame_shape_tests.rs",
        "frame_shape_follower_tip_corpus",
        &["R-TIP-SHAPE", "R-SYNC-PULL", "R-SYNC-APPLY", "R-VARINT-LENIENT-GOSSIP"],
    ),
    // ---- f4 chaos drills: scripted fault injection ----
    (
        "f4_chaos.rs",
        "f4_ledger_write_refusal_is_atomic_and_recoverable",
        &["R-LEDGER-ATOMIC", "R-LEDGER-RECOVERY"],
    ),
    (
        "f4_wal_refusal.rs",
        "f4_mempool_wal_write_refusal_is_loud_and_recoverable",
        &["R-WAL-REFUSAL", "R-WAL-TOLERANT", "R-WAL-REPLAY"],
    ),
    (
        "f4_ledger_live_tamper.rs",
        "f4_external_ledger_tampering_while_live_is_bounded",
        &["R-LEDGER-TAMPER-MID", "R-LEDGER-QUARANTINE"],
    ),
    (
        "f4_malicious_peer.rs",
        "f4_malicious_peers_cannot_disrupt_a_live_node",
        &["R-RPC-TYPED", "R-RPC-LINE-CAP", "R-HELLO-BIND", "R-FRAME-LEN", "R-GET-BOUNDS", "R-HEIGHT-GATE", "R-DOS-LIVENESS"],
    ),
    (
        "f4_partition.rs",
        "f4_partition_follower_cut_ordering_unaffected_rejoin_catches_up",
        &["R-PARTITION-SERVE", "R-CATCHUP-REJOIN", "R-NO-MEMPOOL-CATCHUP"],
    ),
    // ---- fuzz_c8_live.rs: black-box scripted corpora ----
    (
        "fuzz_c8_live.rs",
        "c8_verify_chain_walks_hostile_endpoints_to_honest_tail",
        &["R-VERIFY-WALK", "R-DOS-LIVENESS"],
    ),
    (
        "fuzz_c8_live.rs",
        "c8_verify_heartbeat_flood_rearms_then_quiet_cuts",
        &["R-VERIFY-QUIET"],
    ),
    (
        "fuzz_c8_live.rs",
        "c8_verify_all_hostile_chain_rejects_typed",
        &["R-VERIFY-EXHAUST"],
    ),
    (
        "fuzz_c8_live.rs",
        "c8_verify_garbage_lines_then_honest_answer_accepted",
        &["R-VERIFY-TOLERANT"],
    ),
    (
        "fuzz_c8_live.rs",
        "c8_snapshot_and_cone_verb_corpus",
        &["R-SNAPSHOT-SHAPE", "R-CONE-SHAPE", "R-PROOF-FOLD", "R-SNAPSHOT-APPLY-REFUSE", "R-SNAPSHOT-SINGLE"],
    ),
    (
        "fuzz_c8_live.rs",
        "c8_nominee_allowlist_gate_hostile_corpus_never_kills_the_hit",
        &["R-VAH-ALLOW", "R-VAH-SHAPE"],
    ),
    // ---- fuzz_c8_wire.rs: scripted decision-core corpora ----
    (
        "fuzz_c8_wire.rs",
        "c8_relay_honest_windows_and_blind_spot",
        &["R-SCHEDULE-ORACLE", "R-RELAY-BOUNDARY"],
    ),
    (
        "fuzz_c8_wire.rs",
        "c8_relay_error_families_exact",
        &["R-RELAY-TYPED", "R-RELAY-BOUNDARY"],
    ),
    (
        "fuzz_c8_wire.rs",
        "c8_score_u64_max_stamps_and_decay_extremes",
        &["R-SCORE-TYPED"],
    ),
    (
        "fuzz_c8_wire.rs",
        "c8_score_clamp_and_ban_bounds_exact",
        &["R-SCORE-TYPED"],
    ),
    (
        "fuzz_c8_wire.rs",
        "c8_score_saturation_eviction_and_ring",
        &["R-SCORE-TABLE"],
    ),
    (
        "fuzz_c8_wire.rs",
        "u64_max_height_predecessor_yields_typed_discontinuity_never_overflow",
        &["R-RELAY-BOUNDARY"],
    ),
    // ---- batch 25 pure-function corpus (genesis.rs cfg(test)) ----
    (
        "../src/bin/genesis.rs",
        "host_of_endpoint_strips_port_and_brackets",
        &["R-VAH-SHAPE"],
    ),
    (
        "../src/bin/genesis.rs",
        "allow_set_never_empty_and_seeds_from_config",
        &["R-VAH-ALLOW"],
    ),
    (
        "../src/bin/genesis.rs",
        "nominee_match_is_host_level_exact_string",
        &["R-VAH-ALLOW", "R-VAH-SHAPE"],
    ),
    (
        "../src/bin/genesis.rs",
        "host_of_endpoint_boundary_pins",
        &["R-VAH-SHAPE"],
    ),
    (
        "../src/bin/genesis.rs",
        "nominee_allowed_is_exact_case_sensitive_untrimmed",
        &["R-VAH-ALLOW", "R-VAH-SHAPE"],
    ),
    (
        "../src/bin/genesis.rs",
        "build_verify_allow_hosts_order_dedup_and_bracket_strip",
        &["R-VAH-ALLOW", "R-VAH-SHAPE"],
    ),
    // ---- batch 31a scripted sequences ----
    (
        "tx_pool.rs",
        "duplicate_submit_sequence_never_mutates_the_pool",
        &["R-DUP-SUBMIT"],
    ),
    (
        "verify_allow_host_tests.rs",
        "vah_row13_same_host_variant_sequence_never_poisons_the_gate",
        &["R-VAH-STATELESS"],
    ),
    (
        "snapshot_sync_tests.rs",
        "snapshot_sync_replica_drill",
        &["R-SNAPSHOT-SINGLE"],
    ),
    // ---- batch 33b: the three promoted gap rules, now scripted ----
    (
        "../../tnet-core/tests/hostile_scripted_shapes.rs",
        "decoder_hostile_shapes_are_typed",
        &["R-DEC-NOPANIC"],
    ),
    (
        "../../tnet-core/tests/hostile_scripted_shapes.rs",
        "wire_hostile_shapes_are_typed",
        &["R-WIRE-NOPANIC"],
    ),
    (
        "../../tnet-core/tests/hostile_scripted_shapes.rs",
        "seal_horizon_scripted_cases",
        &["R-SEAL-HORIZON"],
    ),
];

/// Per-case labels EXACTLY as they appear in the corpus sources (case
/// granularity of the ledger). Each must be a literal substring of its file.
const SCRIPTED_LABELS: &[(&str, &str, &[&str])] = &[
    // frame_shape drill 1: GET heights, transport garbage, session
    ("frame_shape_tests.rs", "G1 GET from=0", &["R-GET-BOUNDS"]),
    ("frame_shape_tests.rs", "G2 GET from=1 fresh", &["R-GET-BOUNDS"]),
    ("frame_shape_tests.rs", "G3 GET from=u64::MAX", &["R-GET-BOUNDS"]),
    ("frame_shape_tests.rs", "G4 GET empty payload", &["R-GET-BOUNDS"]),
    ("frame_shape_tests.rs", "G5 GET overlong varint", &["R-GET-BOUNDS"]),
    ("frame_shape_tests.rs", "G6 GET non-canonical from=1", &["R-VARINT-LENIENT-GOSSIP", "R-GET-BOUNDS"]),
    ("frame_shape_tests.rs", "G7 GET from=tip", &["R-GET-BOUNDS"]),
    ("frame_shape_tests.rs", "G8 GET from=tip+1", &["R-GET-BOUNDS"]),
    ("frame_shape_tests.rs", "G9 GET non-canonical from=1", &["R-VARINT-LENIENT-GOSSIP"]),
    ("frame_shape_tests.rs", "F1 junk first frame", &["R-FRAME-LEN"]),
    ("frame_shape_tests.rs", "F2 bad version byte", &["R-FRAME-VER"]),
    ("frame_shape_tests.rs", "F3 declared length 1", &["R-FRAME-LEN"]),
    ("frame_shape_tests.rs", "F4 declared body never sent", &["R-FRAME-LEN"]),
    ("frame_shape_tests.rs", "R1 honest TIP exchange", &["R-SESSION-IGNORE"]),
    ("frame_shape_tests.rs", "R2 tip after unknown mtype", &["R-SESSION-IGNORE"]),
    ("frame_shape_tests.rs", "R3 tip after duplicate hello", &["R-SESSION-IGNORE"]),
    ("frame_shape_tests.rs", "M1: exactly one MSG_BLOCK broadcast", &["R-GOSSIP-BROADCAST"]),
    // frame_shape drill 2: BLKS shape corpus
    ("frame_shape_tests.rs", "A1 count=0", &["R-BLKS-ALLORNOTHING"]),
    ("frame_shape_tests.rs", "A2 count=1 len=0", &["R-BLKS-ALLORNOTHING"]),
    ("frame_shape_tests.rs", "A3 count=u64::MAX empty body", &["R-BLKS-ALLORNOTHING"]),
    ("frame_shape_tests.rs", "A3b count=u64::MAX + valid face", &["R-BLKS-ALLORNOTHING"]),
    ("frame_shape_tests.rs", "A4 len=u64::MAX wrap probe", &["R-BLKS-ALLORNOTHING"]),
    ("frame_shape_tests.rs", "A5 len=face+1", &["R-BLKS-ALLORNOTHING"]),
    ("frame_shape_tests.rs", "A6 len=face-1", &["R-BLKS-ALLORNOTHING"]),
    ("frame_shape_tests.rs", "A7 two partial blocks", &["R-BLKS-ALLORNOTHING"]),
    ("frame_shape_tests.rs", "A8 duplicate lengths, second face poison", &["R-BLKS-ALLORNOTHING"]),
    ("frame_shape_tests.rs", "A9 non-canonical varint inside face", &["R-VARINT-CANON-FACE"]),
    ("frame_shape_tests.rs", "A10 non-canonical count varint", &["R-VARINT-LENIENT-GOSSIP"]),
    ("frame_shape_tests.rs", "B1 single block at height 2", &["R-BATCH-MONOTONIC", "R-SYNC-PULL"]),
    ("frame_shape_tests.rs", "B2 single block at height 0", &["R-BATCH-MONOTONIC", "R-SYNC-PULL"]),
    ("frame_shape_tests.rs", "C1 heights [1,1]", &["R-BATCH-MONOTONIC"]),
    ("frame_shape_tests.rs", "C2 heights [1,3]", &["R-BATCH-MONOTONIC"]),
    ("frame_shape_tests.rs", "C3 heights [1,999999]", &["R-BATCH-MONOTONIC"]),
    ("frame_shape_tests.rs", "D1 honest h=1 batch", &["R-SYNC-APPLY"]),
    ("frame_shape_tests.rs", "D2 duplicate of the held block", &["R-BATCH-NOOP"]),
    ("frame_shape_tests.rs", "D3 non-canonical count + honest h=2", &["R-VARINT-LENIENT-GOSSIP", "R-SYNC-APPLY"]),
    ("frame_shape_tests.rs", "D4 honest h=3 + trailing junk", &["R-SYNC-APPLY"]),
    // frame_shape drill 3: TIP payload corpus
    ("frame_shape_tests.rs", "T1 tip without hash", &["R-TIP-SHAPE"]),
    ("frame_shape_tests.rs", "T2 tip with 31-byte hash", &["R-TIP-SHAPE"]),
    ("frame_shape_tests.rs", "T3 non-canonical height 0 + zero hash", &["R-VARINT-LENIENT-GOSSIP", "R-SYNC-PULL"]),
    ("frame_shape_tests.rs", "T4 canonical height 0 + zero hash", &["R-SYNC-PULL"]),
    ("frame_shape_tests.rs", "T5 far-tip announcement", &["R-SYNC-PULL"]),
    ("frame_shape_tests.rs", "T6 tail bytes after the hash", &["R-TIP-SHAPE"]),
    ("frame_shape_tests.rs", "T7 honest h=1 batch", &["R-SYNC-APPLY"]),
    ("frame_shape_tests.rs", "T8 agreeing announcement", &["R-SYNC-PULL"]),
    ("frame_shape_tests.rs", "T9 one-ahead announcement on a grown tip", &["R-SYNC-PULL"]),
    // fuzz_c8_live: the named case lists (labels and typed-error needles)
    ("fuzz_c8_live.rs", "a foreign host", &["R-VAH-ALLOW"]),
    ("fuzz_c8_live.rs", "b uppercase host", &["R-VAH-ALLOW"]),
    ("fuzz_c8_live.rs", "c leading space", &["R-VAH-ALLOW"]),
    ("fuzz_c8_live.rs", "d second colon", &["R-VAH-SHAPE"]),
    ("fuzz_c8_live.rs", "e missing port", &["R-VAH-SHAPE"]),
    ("fuzz_c8_live.rs", "f empty host", &["R-VAH-SHAPE"]),
    ("fuzz_c8_live.rs", "g port overflow", &["R-VAH-SHAPE"]),
    ("fuzz_c8_live.rs", "h ipv6 bracket", &["R-VAH-SHAPE"]),
    ("fuzz_c8_live.rs", "i 4096-char host", &["R-VAH-ALLOW"]),
    ("fuzz_c8_live.rs", "missing height", &["R-SNAPSHOT-SHAPE"]),
    ("fuzz_c8_live.rs", "not a checkpoint", &["R-SNAPSHOT-SHAPE"]),
    ("fuzz_c8_live.rs", "not servable", &["R-SNAPSHOT-SHAPE"]),
    ("fuzz_c8_live.rs", "missing op", &["R-CONE-SHAPE"]),
    ("fuzz_c8_live.rs", "unknown cone op", &["R-CONE-SHAPE"]),
    ("fuzz_c8_live.rs", "missing queries array", &["R-CONE-SHAPE"]),
    ("fuzz_c8_live.rs", "unknown cone claim kind", &["R-CONE-SHAPE"]),
    ("fuzz_c8_live.rs", "missing proofs array", &["R-CONE-SHAPE"]),
    ("fuzz_c8_live.rs", "zero path", &["R-PROOF-FOLD"]),
    ("fuzz_c8_live.rs", "parity lie", &["R-PROOF-FOLD"]),
    ("fuzz_c8_live.rs", "missing envelope", &["R-SNAPSHOT-APPLY-REFUSE"]),
    ("fuzz_c8_live.rs", "anchor height lie", &["R-SNAPSHOT-APPLY-REFUSE"]),
    ("fuzz_c8_live.rs", "anchor bits lie", &["R-SNAPSHOT-APPLY-REFUSE"]),
    // f4 drills: phase/face markers
    ("f4_malicious_peer.rs", "face 1a", &["R-RPC-TYPED"]),
    ("f4_malicious_peer.rs", "face 1b", &["R-RPC-TYPED"]),
    ("f4_malicious_peer.rs", "face 2:", &["R-RPC-LINE-CAP"]),
    ("f4_malicious_peer.rs", "face 3", &["R-RPC-TYPED"]),
    ("f4_malicious_peer.rs", "face 4", &["R-HEIGHT-GATE"]),
    ("f4_malicious_peer.rs", "face 5", &["R-FRAME-LEN"]),
    ("f4_malicious_peer.rs", "face 6", &["R-HELLO-BIND"]),
    ("f4_malicious_peer.rs", "face 7", &["R-GET-BOUNDS"]),
    ("f4_malicious_peer.rs", "face 8", &["R-FRAME-LEN"]),
    ("f4_ledger_live_tamper.rs", "Phase A: tail garbage", &["R-LEDGER-TAMPER-MID"]),
    ("f4_ledger_live_tamper.rs", "GARBAGE NOT JSON", &["R-LEDGER-TAMPER-MID"]),
    ("f4_ledger_live_tamper.rs", "Phase B: ledger truncated", &["R-LEDGER-QUARANTINE"]),
    ("f4_chaos.rs", "the commit must fail loudly under write refusal", &["R-LEDGER-ATOMIC"]),
    ("f4_wal_refusal.rs", "phase 2 submit rejected loudly", &["R-WAL-REFUSAL"]),
    ("f4_partition.rs", "phase 4 ordering unaffected", &["R-PARTITION-SERVE"]),
    // ---- batch 33b: hostile_scripted_shapes.rs case names (81) ----
    // decode_tx_v03
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx empty buf", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx 1B body_len=0 truncated kind", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx body_len lie truncated body", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx body_len u64::MAX length overflow", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx body_len non-canonical varint", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx unknown kind fail-closed", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx from ver byte fail-closed", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx send out_count lie", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx send to ver byte fail-closed", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx batch op_count=0", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx batch op kind undefined", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx witness u64::MAX length overflow", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx sig truncation in witness", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx trailing bytes", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "tx TX_MAX_BYTES cap", &["R-DEC-NOPANIC"]),
    // decode_seal_v03
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal empty buf", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal unknown flag bits", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal miner truncation", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal miner ver byte fail-closed", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal first-height truncation", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal non-canonical height varint", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal count exceeds u32", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal block_root truncation", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal sig truncation (no pk)", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal pk truncation (carries_pk)", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal trailing bytes", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal SEAL_MAX_BYTES cap", &["R-DEC-NOPANIC"]),
    // decode_block_v03
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block oversize wire cap", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block header_len u64::MAX exceeds cap", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block header_len exceeds cap", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block header truncation", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block version byte fail-closed", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block chain_id lie fail-closed", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block chain_id non-canonical varint", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block body_id mismatch", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block body_len u64::MAX exceeds cap", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block body truncation", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block trailing bytes", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block tx count mismatch", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block seals count mismatch", &["R-DEC-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "block vouches count mismatch", &["R-DEC-NOPANIC"]),
    // unframe / hello_decode
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "unframe empty buf", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "unframe 5B shorter than header", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "unframe declared len 0 out of range", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "unframe declared len 1 out of range", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "unframe declared len u32::MAX out of range", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "unframe declared 2 actual 3 mismatch", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "unframe declared 100 actual 2 mismatch", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "unframe version byte 0 fail-closed", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "unframe version byte 0xFF fail-closed", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "unframe minimal valid frame empty payload", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "unframe unknown mtype passes wire layer", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "unframe honest BLKS frame", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "hello empty payload", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "hello chain_id truncated varint", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "hello chain_id non-canonical", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "hello chain_id too long", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "hello u64::MAX chain_id then missing wire version", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "hello wire version truncation", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "hello role truncation", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "hello trailing byte", &["R-WIRE-NOPANIC"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "hello valid payload", &["R-WIRE-NOPANIC"]),
    // seal horizon scripted topology (anchor 5, range 10..=13, cur 16)
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "h0 honest escrow valid", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "h0 wild escrow valid (escrow-independent)", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "horizon below range recount valid", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "horizon first-1 recount valid", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "horizon first escrow valid", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "horizon inside escrow valid", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "horizon last escrow valid", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "horizon cur-1 escrow valid", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "horizon below range count lie rejected", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "horizon below range root lie rejected", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "horizon last dropped escrow record valid (delegation)", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "horizon last duplicate escrow entry rejected", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "horizon last out-of-range escrow records filtered valid", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "horizon last root lie valid (documented below-horizon blind spot)", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal range invalid rejected", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal count zero rejected", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal span over escrow window rejected", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal circularity guard rejected", &["R-SEAL-HORIZON"]),
    ("../../tnet-core/tests/hostile_scripted_shapes.rs", "seal sig lie rejected", &["R-SEAL-HORIZON"]),
];

// -------------------------- the random-sweep ledger --------------------------

/// Generator-driven sweeps: NO rule ids, by design. Random mutation must
/// never be booked as rule coverage.
const RANDOM_TESTS: &[(&str, &str)] = &[
    ("s1_fuzz_v03_decoders.rs", "s1_fuzz_decode_tx_v03"),
    ("s1_fuzz_v03_decoders.rs", "s1_fuzz_decode_seal_v03"),
    ("s1_fuzz_v03_decoders.rs", "s1_fuzz_decode_block_v03"),
    ("s1_fuzz_wire.rs", "s1_fuzz_wire_frame"),
    ("s1_fuzz_wire.rs", "s1_fuzz_wire_hello"),
    ("fuzz_c8_wire.rs", "c8_relay_mutation_families_lcg"),
    ("fuzz_c8_wire.rs", "c8_relay_garbage_fields_lcg"),
    ("fuzz_c8_wire.rs", "c8_relay_schedule_oracle_differential"),
    ("fuzz_c8_wire.rs", "c8_score_peer_boundaries_flood"),
    ("../../tnet-core/src/v03.rs", "c10_seal_horizon_edge_fuzz"),
];

// -------------------------------- the tests --------------------------------

fn rule_ids() -> Vec<&'static str> {
    RULES.iter().map(|(id, _)| *id).collect()
}

fn file_source(name: &str) -> &'static str {
    match name {
        "frame_shape_tests.rs" => include_str!("frame_shape_tests.rs"),
        "fuzz_c8_live.rs" => include_str!("fuzz_c8_live.rs"),
        "fuzz_c8_wire.rs" => include_str!("fuzz_c8_wire.rs"),
        "s1_fuzz_v03_decoders.rs" => include_str!("s1_fuzz_v03_decoders.rs"),
        "s1_fuzz_wire.rs" => include_str!("s1_fuzz_wire.rs"),
        "f4_chaos.rs" => include_str!("f4_chaos.rs"),
        "f4_wal_refusal.rs" => include_str!("f4_wal_refusal.rs"),
        "f4_ledger_live_tamper.rs" => include_str!("f4_ledger_live_tamper.rs"),
        "f4_malicious_peer.rs" => include_str!("f4_malicious_peer.rs"),
        "f4_partition.rs" => include_str!("f4_partition.rs"),
        "tx_pool.rs" => include_str!("tx_pool.rs"),
        "verify_allow_host_tests.rs" => include_str!("verify_allow_host_tests.rs"),
        "snapshot_sync_tests.rs" => include_str!("snapshot_sync_tests.rs"),
        "../src/bin/genesis.rs" => include_str!("../src/bin/genesis.rs"),
        "../../tnet-core/src/v03.rs" => include_str!("../../tnet-core/src/v03.rs"),
        "../../tnet-core/tests/hostile_scripted_shapes.rs" => {
            include_str!("../../tnet-core/tests/hostile_scripted_shapes.rs")
        }
        other => panic!("registry file key not wired to include_str!: {other}"),
    }
}

/// The core invariant: every scripted corpus case (test fn or case label)
/// carries at least one rule id, every rule id exists in the registry, the
/// registry is well-formed, every registered rule is actually referenced,
/// and the gap ledger stays disjoint from the scripted coverage.
#[test]
fn scripted_corpus_registry_is_complete() {
    // registry hygiene: sorted, unique, prefixed, described
    for w in RULES.windows(2) {
        assert!(
            w[0].0 < w[1].0,
            "RULES must be sorted by id: {} >= {}",
            w[0].0,
            w[1].0
        );
    }
    for (id, desc) in RULES {
        assert!(id.starts_with("R-"), "rule id must be R-prefixed: {id}");
        assert!(desc.len() > 20, "rule {id} needs a real attacker→stop summary");
    }

    // every scripted row: non-empty, registered rules only
    for (file, fn_name, rules) in SCRIPTED_TESTS {
        assert!(
            !rules.is_empty(),
            "test {file}::{fn_name} is scripted but carries NO rule id"
        );
        for r in rules.iter() {
            assert!(
                rule_ids().binary_search(r).is_ok(),
                "test {file}::{fn_name} references unregistered rule {r}"
            );
        }
    }
    for (file, label, rules) in SCRIPTED_LABELS {
        assert!(
            !rules.is_empty(),
            "label {file}::{label} is scripted but carries NO rule id"
        );
        for r in rules.iter() {
            assert!(
                rule_ids().binary_search(r).is_ok(),
                "label {file}::{label} references unregistered rule {r}"
            );
        }
    }

    // no dead rules: every registered rule is referenced by a scripted row
    for (id, _) in RULES {
        let referenced = SCRIPTED_TESTS
            .iter()
            .chain(SCRIPTED_LABELS.iter())
            .any(|(_, _, rules)| rules.contains(id));
        assert!(referenced, "rule {id} is registered but no scripted case covers it");
    }

    // gap ledger: gap rules must NOT be in RULES and must NOT be referenced
    for (id, _) in GAP_RULES {
        assert!(
            rule_ids().binary_search(id).is_err(),
            "gap rule {id} must not also be a registered rule"
        );
        let referenced = SCRIPTED_TESTS
            .iter()
            .chain(SCRIPTED_LABELS.iter())
            .any(|(_, _, rules)| rules.contains(id));
        assert!(!referenced, "gap rule {id} gained a scripted case — promote it to RULES");
    }
}

/// The anti-drift binding: the registry describes REAL corpora. Every
/// scripted test fn and every random test fn must exist as `fn <name>(` in
/// its file (compiled in via include_str!), every case label must be a
/// literal substring of its file, and the two classes must stay disjoint.
#[test]
fn fuzz_corpus_registry_binds_to_corpus_code() {
    for (file, fn_name, _) in SCRIPTED_TESTS {
        let src = file_source(file);
        let needle = format!("fn {fn_name}(");
        assert!(
            src.contains(&needle),
            "scripted test {file}::{fn_name} no longer exists in the corpus source"
        );
    }
    for (file, label, _) in SCRIPTED_LABELS {
        assert!(
            file_source(file).contains(label),
            "scripted label {file}::{label:?} is not a literal of the corpus source"
        );
    }
    for (file, fn_name) in RANDOM_TESTS {
        let src = file_source(file);
        let needle = format!("fn {fn_name}(");
        assert!(
            src.contains(&needle),
            "random test {file}::{fn_name} no longer exists in the corpus source"
        );
    }
    // the classes are disjoint: no fn is booked both scripted and random
    for (s_file, s_fn, _) in SCRIPTED_TESTS {
        for (r_file, r_fn) in RANDOM_TESTS {
            assert!(
                !(s_file == r_file && s_fn == r_fn),
                "{}::{} is booked as BOTH scripted and random",
                s_file,
                s_fn
            );
        }
    }
}
