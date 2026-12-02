# PROVENANCE — wire golden vectors (`tests/vectors/wire_golden_v03.tsv`)

Every row of `wire_golden_v03.tsv` is a real block face captured from a
public testnet ledger. This file is the audit trail: where each source
ledger came from, its content hash, and how the rows were extracted.
Formalized 2026-12-02 (34zP8b ruling C) — the hashes below were already
pinned as TSV header comments since the capture batch; the two faces must
always agree.

## Sources (captured 2026-11-29, batch G8 @ 41cce16)

| # | ledger | sha256 |
|---|---|---|
| 1 | run5 `genesis_ledger.vldg` | `6c828d89b676ffc41638989f829e636aab4c0b98913a8e4e9534b17b8509e807` |
| 2 | G4 replica `genesis_ledger.vldg` (`.local/技术验证/34z50-g4/replica-data/`, 125,584B) | `64c9e70404a18d8845829ecf972c56b836d110d28a7479ab3415ad3c913f4889` |

Row→source mapping follows chain reach: heights above 44 (the replica
chain's tip) are run5 rows; the 6/25/27/44 rows match the replica chain;
the `replica-tip-44` row closes source 2. `empty-first` (h=1) is recorded
from the run5 side per the extraction batch.

## Extraction

For each row the block face is decoded from the source ledger (VLDG
records through tnet-core's shared codec) and recorded as
`label, height, tx count, seal count, tx kinds, face_sha256, face_hex`.
The consumer test (`tests/wire_golden.rs`) asserts the sha and the
decode→encode byte identity on every build — the wire is frozen from
these faces onward. 34zP8b ruling B may append further rows (tx kinds
lock/unlock/gov/vouch); locally synthesized rows would be labeled
`synthesized` in the kinds provenance column — synthetic rows pin the
ENCODER truth, never historical blocks, and this file gains a matching
section the day that happens.

## Row inventory (9 rows as of this file)

`empty-first`(h1), `checkpoint-50`(h50), `seal-bearing-80`(h80),
`single-send-6`(h6), `send-and-seal-25`(h25), `batch-27`(h27),
`ten-sends-301`(h301), `tip-312`(h312), `replica-tip-44`(h44).
