# vidi-node — node and consensus

The node side of the VIDI fair-launch project: the `vidid-genesis`
v0.3 testnet node and the `tnet-core` consensus library. The retired v0.2
dev node (`vidid-test`) was removed on 2026-11-20; the paused
v0.2 chain keeps being audited by [`vidi-verify`](https://github.com/vidichain/vidi-verify) through
the frozen `tnet-core` library faces. The wallet CLI lives
in the sibling [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) repo; the kernel/GPU stack
lives in [`vidi-kernels`](https://github.com/vidichain/vidi-kernels).

Proven on the live public testnet (v0.3 is the current chain; the earlier
v0.2 chain is paused): multi-peer gossip relay, submit-confirm
block settlement (miners never commit locally; race losers are dropped
naturally), light client sync (v0.2 chain: cheap-layer batches anchored by
the block hash chain; v0.3 serves light clients through state proofs and the
verification cone), per-request panic isolation, poisoned-lock recovery,
binary build fingerprints, and a bit-granular difficulty retarget (v2,
height-gated).

## Verification trust model

A block's inference is re-computed by a GPU verifier endpoint; the accepting
node compares the endpoint's signed result against the block's committed tokens
and logits digest. The accepting node itself does not re-run the model. Safety
therefore rests on at least one queried endpoint honestly recomputing; with
`committee>=2`, an acceptance requires N distinct endpoints' signed PASS votes.
Endpoint signatures bind *who* answered, not that the answer was recomputed — a
malicious endpoint that echoes the block's committed values would pass a node
that trusts it. Operators who run their own verifier get self-verification; the
current deploy-time default is a single endpoint. This is the honest ceiling of
delegated verification: answers are attributable and the work is independently
re-runnable — it is not trustless.

Section references (spec §N) cite the internal mainnet genesis spec v0.3
(2026-11-17, not published); every referenced semantic is pinned in this
repository by tests, KATs and the census/fingerprint anchors.

## Layout

| path | contents |
|---|---|
| `crates/tnet-core/` | block format + canonical KV-LF serialization + cheap validation + coinbase (70/30 staking split) + staking state machine (lock/unlock/slashing) + difficulty retarget v1/v2 + text KATs (`vectors/tnet-core/`, compile-time `include_str!` dependencies) |
| `crates/tnet-node/` | `vidid-genesis` (the v0.3 testnet node: gossip / ledger / RPC / miner GPU-verify service / snapshot & state-proof serving). The retired v0.2 dev binary (`vidid-test`) was removed on 2026-11-20; the frozen v0.2 faces stay in `tnet-core` for chain-audit replay |
| `crates/tnet-second-impl/` | independent second implementation of the state folds — a published audit asset, differentially cross-checked against `tnet-core` |

## Operating the node (vidid-genesis)

### Quickstart: a scratch node in one minute

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

The banner announces the network identity, the genesis anchor
(`anchor=7b222f342bdc5cef`), and the RPC listen line — that last line is the
liveness check. `--selftest --mode solo` runs the boot-time self-test
(`anchor OK`) and exits. For a multi-node mesh, boot an ordering node and
join followers to it with `--peer` (see `--gossip` below) — the same boot
line the [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) and [`vidi-sdk`](https://github.com/vidichain/vidi-sdk)
quickstarts use. The flag and environment tables below are the full
operating surface.

Boot flags (each takes a value unless noted):

| flag | meaning |
|---|---|
| `--mode` | **mandatory** — `ordering` \| `follower` \| `solo` \| `archive` \| `pruned` (the pruned face; snapshot catch-up upgrades archive/pruned joins) |
| `--data` | datadir (created if missing; WAL + ledger live here) |
| `--rpc` | newline-JSON RPC listen address (default `127.0.0.1:9211`) |
| `--gossip` | gossip listen address; repeat `--peer <addr>` to join existing peers |
| `--miner-rpc` | GPU-verify service endpoint the node queries |
| `--verify-pool` / `--verify-allow-host` / `--verify-map` / `--verify-committee` | verifier-endpoint pool, allowed hosts, per-height map, and the committee size N (an acceptance requires N distinct endpoints' signed PASS votes; default 2 — `--verify-committee 1` explicitly keeps the legacy serial path, still requiring a signed verdict) |
| `--selftest` | boot-time self-test face |
| `--convert-ledger` | legacy ledger conversion face |
| `--version` / `-V` | print the build version line |

Environment doors (all optional; unset = defaults):

| variable | meaning |
|---|---|
| `TN_TEST_SKIP_GPU` | run the GPU-verify stack in its CPU-only test gate (replica drills and CI; production nodes never set this) |
| `TN_REPLAY_ENFORCE` | replay binding enforcement — `0` is a **report-only escape hatch** (violations are logged, not rejected; use it to re-open a test datadir on a restarted tree). Unset/other = enforced: a replayed row that violates its binding rejects the replay. The boot line announces the resolved face |
| `TN_EXPECT_NETWORK` | expected network id — refuse to start (fail-closed) if the chain answers with a different one |
| `TN_VERIFY_QUIET_SECS` | verifier-endpoint read timeout in seconds (the quiet window before an endpoint is judged dead) |
| `TN_HIT_HEARTBEAT` | presence enables the hit-heartbeat thread (verify-recompute liveness line) |
| `TN_REAL_LEDGER` | audit face: scan the live ledger for binding violations, report-only |

Datadir layout (relative to `--data`):

| file | contents |
|---|---|
| `genesis_ledger.vldg` | the binary ledger (VLDG record format, fsynced per block) |
| `genesis_ledger.jsonl` | legacy line-JSON ledger face (v0.2-era / audit tooling) |
| `wal.jsonl` | write-ahead log |
| `manifest.json` / `stamp.json` / `snapshot_state.json` | snapshot bookkeeping (chunked snapshot parts land in `snapshot_parts/`) |

The RPC is the same newline-JSON protocol the SDK speaks — `tip` / `acct`
/ `pool` / `submit` / `template` / `status` plus the miner-facing `hit`
accept verb; see [`vidi-sdk`](https://github.com/vidichain/vidi-sdk) for a client walkthrough.
There is no `--help` flag: an unknown argument is refused loudly by name
(`vidid-genesis: unknown arg …`, exit 2) — the flag table above is the
authoritative surface.

## Build and test

```sh
cargo test --release
```

The workspace builds from a fresh clone — the text KATs are committed and no
model weights or generated vectors are needed.

Cross-workspace note: `tnet-core` depends on `pow2-pcg64` from the sibling
`vidi-kernels` workspace — a relative path inside the development monorepo,
a git dependency pinned by tag in the published standalone repos.

Testnet tokens have no value.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).

**If you use this code**, Apache-2.0 lets you use, modify and redistribute it
— including in closed-source and commercial products — without publishing your
own changes. In return, keep the attribution visible: ship the
[`LICENSE`](LICENSE) alongside the code, keep the copyright/SPDX notices in the
source files, and mark files you changed. You do
not have to credit VIDI in your product UI or marketing; the obligation
attaches to the distributed code. You may not use the VIDI name or logo as if
your product were official.
