# PROVENANCE — wire golden vectors (`tests/vectors/wire_golden_v03.tsv`)

Every row of `wire_golden_v03.tsv` is a real block face captured from a
public testnet ledger. This file is the audit trail: where each source
ledger came from, its content hash, and how the rows were extracted.
Formalized 2026-12-02 — the hashes below were already
pinned as TSV header comments since the capture; the two faces must
always agree.

## Sources (captured 2026-11-29)

| # | ledger | sha256 |
|---|---|---|
| 1 | primary chain `genesis_ledger.vldg` (long-run capture) | `6c828d89b676ffc41638989f829e636aab4c0b98913a8e4e9534b17b8509e807` |
| 2 | replica node `genesis_ledger.vldg` (replica-node capture, 125,584B) | `64c9e70404a18d8845829ecf972c56b836d110d28a7479ab3415ad3c913f4889` |

Row→source mapping follows chain reach: heights above 44 (the replica
chain's tip) are primary-chain rows; the 6/25/27/44 rows match the replica chain;
the `replica-tip-44` row closes source 2. `empty-first` (h=1) is recorded
from the primary-chain side.

## Extraction

For each row the block face is decoded from the source ledger (VLDG
records through tnet-core's shared codec) and recorded as
`label, height, tx count, seal count, tx kinds, face_sha256, face_hex`.
The consumer test (`tests/wire_golden.rs`) asserts the sha and the
decode→encode byte identity on every build — the wire is frozen from
these faces onward. Further rows may be appended (tx kinds
lock/unlock/gov/vouch); locally synthesized rows would be labeled
`synthesized` in the kinds provenance column — synthetic rows pin the
ENCODER truth, never historical blocks, and this file gains a matching
section the day that happens.

## 2026-12-18: vouch wire grew the work claim (rows synth-gov-ch-48 / synth-vouch-49)

The vouch face gained `work_nonce`+`work_logits` (64 B; face 4692 → 4756 B) as a
pre-activation change, so the two rows embedding vouch faces now pin the OLD
layout. They were NOT re-synthesized the same day: a faithful rebake requires a
testnet-identity build (CHAIN_ID is compile-time; fresh synthesis under the
mainnet tree would trip the no-mix assert against the 9 real rows), and both
rows are inert under the current tree anyway — every row refuses at the chain-id
gate, matrix stays 0 checked / 14 refused. Re-synthesis is scheduled with the
conformance sweep before vouch activation; until then the stale rows pin the
historical encoder, clearly dated here and in the TSV header.

## Row inventory (14 rows as of 2026-12-02)

`empty-first`(h1), `checkpoint-50`(h50), `seal-bearing-80`(h80),
`single-send-6`(h6), `send-and-seal-25`(h25), `batch-27`(h27),
`ten-sends-301`(h301), `tip-312`(h312), `replica-tip-44`(h44) — the nine
chain rows; plus the five synthesized rows of the next section.

## Synthesized rows (2026-12-02)

The tx-kind census (a tool face in `tests/wire_golden.rs`,
`G8_CENSUS_LEDGER` env) proved **lock (0), unlock (1), gov propose/vote/
challenge (4/5/6) and vouch-bearing blocks exist in NEITHER source
ledger** (replica: send×5 + batch×1; primary chain: send×120) — so those rows are
synthesized in-process by the `synthesize_wire_golden_rows` tool face
(`G8_CENSUS_LEDGER` + `G8_SYNTH_OUT` env; rows are file-written, never
hand-copied). Honest deltas, all preimage-level:

- **Chain adjacency, not chain membership**: each synthesized block's
  `prev` chains from the REAL replica tip (h=44,
  `944dd58f82be4367742aabb353026c6f89e366a1014e1cc565bd3444e45a4f78`);
  the rows are descendants of a real chain, not records of one.
- **No state_root synthesized**: the five blocks sit strictly below the
  next checkpoint (h45..=49), so every `state_root` is the honest
  not-a-checkpoint `None`; the real `checkpoint-50` row remains the
  chain's own.
- **Signatures are wire-shaped**: txs are signed with deterministic test
  seeds through the core's own `tx_sign_msg` + `sign_checked` (the exact
  tail the SDK builders run), but the signers hold no on-chain balances —
  rows pin WIRE SHAPE, not state validity.
- **The vouch row** rides `assemble_block_with_vouch_verdict` (the
  vouch-verdict seam, verdict=true); its vouch sig is SIG_LEN-shaped (4627B) dummy
  bytes, **not** a real ML-DSA-87 signature — the segment-shape gate is
  what is exercised; preimage deltas are stated plainly.
- **PoW units are zeroed** (assemble = the pre-mining template face);
  the golden test does not consume PoW, and these rows are never passed
  off as mined blocks.

Rows: `synth-lock-45`, `synth-unlock-46`, `synth-gov-pv-47` (two txs),
`synth-gov-ch-48`, `synth-vouch-49` — kinds `0-synth`, `1-synth`,
`4,5-synth`, `6-synth`, `vouch-synth` respectively.
