# vidi-node — the node and consensus library of the VIDI chain

This repository holds the two programs that make VIDI a chain: **`tnet-core`**,
the library that defines the rules (what a valid block is, how fees and
rewards are computed, how the state changes), and **`vidid-genesis`**, the node
binary that runs those rules — accepting blocks, serving clients, and
delegating the GPU work of verification. Read top to bottom, this file
covers what the chain is and how to run one.

## 1. Core concept

VIDI is a fair-launch coin whose proof-of-work is **real int8 language-model
inference** (the math lives in [`vidi-kernels`](https://github.com/vidichain/vidi-kernels);
the miner lives in [`vidi-mine`](https://github.com/vidichain/vidi-mine)). A
block claims "this GPU work was done and produced these exact outputs". The
node's job is to decide — for every claim — whether that is true, without
trusting the claimant:

1. **Cheap layers first.** Structure, heights, signatures, fee schedules,
   difficulty targets — everything checkable without a GPU is checked before
   anything expensive happens.
2. **The expensive layer is re-computed, not trusted.** The inference is
   re-run by independent GPU verifier endpoints (the verify committee); a
   block is accepted only when enough distinct, signature-attributed
   endpoints vote PASS on the same tokens and digests.
3. **Everything is fail-closed.** A parse failure, a timeout, a quorum miss,
   a torn ledger record — every anomaly refuses loudly rather than guessing.
   Verification quorum below the committee size means a block is *not*
   accepted, never "accepted anyway".

Rewards are fixed by the protocol, not by this code's opinion: 70% of every
block goes to the miner, 30% to stakers, 0% to developers — permanently. The
coinbase is *derived from the block height*, not carried in the block, so
there is nothing in a block a lying miner could inflate.

## 2. How a block is born

```
miner finds a hit ──► submits to a node (RPC "hit", or gossip MSG_HIT)
                          │
                          ▼
            cheap validation (phase 1): structure · heights ·
            signatures · fee schedule · difficulty target
                          │ pass
                          ▼
        GPU verify delegation: the node dials its configured
        verifier endpoints and re-runs the inference; each
        endpoint answers with a SIGNED verdict
                          │
                          ▼
        quorum: ≥ N distinct signer keys vote PASS on the
        same outputs (divergent votes = typed alarm, not silence)
                          │ pass
                          ▼
        commit: ledger append (fsync) BEFORE any memory swap,
        index double-fsync, mempool settlement, gossip relay
```

Every arrow that can fail, fails closed: a slow or dead endpoint walks the
endpoint chain; quorum that never completes leaves the block honestly
unjudged (the miner retries; nothing is struck in error).

## 3. The crates

| crate | one-line role |
|---|---|
| `crates/tnet-core/` | **The rules.** Block format, canonical serialization, coinbase split (70/30), staking state machine, difficulty retarget v1/v2, governance, wire codecs, text KATs (`vectors/tnet-core/`, compile-time `include_str!`) |
| `crates/tnet-node/` | **The machine.** The `vidid-genesis` binary: gossip, binary ledger (VLDG), RPC, the GPU-verify service, snapshots, state proofs |
| `crates/f1-diff/` | **The shadow.** An independent differential-test ledger (broader shadow of the state folds + a global conservation identity that goes negative loudly if value is ever minted); test-only, never linked into the node |
| `crates/tnet-second-impl/` | **The second implementation.** A deliberately naive per-account re-derivation of the state folds, built standalone (not a workspace member) and cross-checked against `tnet-core` by differential testing — the full-ledger shadow lives in `f1-diff` |
| `crates/bench-cpu/` | CPU measurement harness (synthetic data, no chain, no network) |
| `crates/vidi-verify/` | **The auditor.** Independent replay of a ledger export through the node's own validation code plus the fair-launch red-line audit (70/30/0, zero premine, supply conservation) — don't trust, recompute |

`tnet-core` depends on `pow2-pcg64` from the sibling
[`vidi-kernels`](https://github.com/vidichain/vidi-kernels) workspace — a
relative path inside the development monorepo, a git dependency pinned by tag
in the published standalone repos. Until the standalone export switches it over, a standalone clone resolves the path through a `vidi-kernels` checkout beside this repository (the CI does the same).

## 4. Verification trust model (the honest ceiling)

A block's inference is re-computed by GPU verifier endpoints; the accepting
node compares the endpoints' signed results against the block's committed
tokens and logits digest. The accepting node itself does not re-run the model.
Safety therefore rests on at least one queried endpoint honestly recomputing;
with `committee>=2`, acceptance requires N distinct endpoints' signed PASS
votes. Endpoint signatures bind *who* answered, not that the answer was
recomputed — a malicious endpoint that echoes the block's committed values
would pass a node that trusts it. Operators who run their own verifier get
self-verification; the deploy-time default is a single endpoint. This is the
honest ceiling of delegated verification: answers are attributable and the
work is independently re-runnable — it is not trustless.

Section references (spec §N) cite the internal mainnet genesis spec v0.3
(2026-11-17, not published); every referenced semantic is pinned in this
repository by tests, KATs and the census/fingerprint anchors.

## 5. Quick start: a scratch node in one minute

```sh
cargo build -p tnet-node --bin vidid-genesis
# CPU-only test gate — a solo chain with no GPU verifier attached:
TN_TEST_SKIP_GPU=1 vidid-genesis --mode solo --data <dir> --rpc 127.0.0.1:9211
```

The banner announces the network identity, the genesis anchor
(`anchor=6eb7f8a6602e234e`), and the RPC listen line — that last line is the
liveness check. `--selftest --mode solo` runs the boot-time self-test
(`anchor OK`) and exits. For a multi-node mesh, boot an ordering node and
join followers to it with `--peer` (see `--gossip` below) — the same boot
line the [`vidi-wallet`](https://github.com/vidichain/vidi-wallet) and [`vidi-sdk`](https://github.com/vidichain/vidi-sdk)
quickstarts use. The flag and environment tables below are the full
operating surface.

## 6. Operating the node (vidid-genesis)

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

Environment variables (all optional; unset = defaults):

| variable | meaning |
|---|---|
| `TN_TEST_SKIP_GPU` | run the GPU-verify stack in its CPU-only test gate (replica drills and CI; production nodes never set this) |
| `TN_REPLAY_ENFORCE` | replay binding enforcement — `0` is a **report-only escape hatch** (violations are logged, not rejected; use it to re-open a test datadir on a restarted tree). Unset/other = enforced: a replayed row that violates its binding rejects the replay. The boot line announces the resolved face |
| `TN_EXPECT_NETWORK` | expected network id — refuse to start (fail-closed) if the chain answers with a different one |
| `TN_VERIFY_QUIET_SECS` | verifier-endpoint read timeout in seconds (the quiet window before an endpoint is judged dead; a total per-call budget backs it up, so a slow-drip endpoint cannot hold acceptance forever) |
| `TN_VERIFY_TOTAL_SECS` | total wall-clock budget for one verifier-endpoint verify call (default `600`) — the quiet window is the per-read face inside it; a slow-drip endpoint cannot hold acceptance beyond the total. Literal `0` budgets every call out immediately (test face) |
| `TN_VERIFY_TOKEN` | shared verify-face token: every consult attaches it as the request's top-level `auth` field, and a face configured with the same token refuses anything else. At least 32 hex chars (16 bytes); an invalid or too-short value refuses to start. Unset = the open face, which only stays safe on loopback binds |
| `TN_RPC_MAX_CONNS` | node RPC concurrent connection cap (default 64; gossip has its own limits) |
| `TN_RPC_MAX_CONNS_PER_IP` | node RPC per-source-IP cap (default 16 — a NAT household with in-flight hit connections plus tip polls needs the headroom) |
| `TN_RPC_CHAIN_LOCK_WAIT_MS` | the single-writer chain actor's mutate/read queue deadline (default `1500`) — the B1 lock-wait budget inherited: a verb the actor cannot serve inside it answers `{"err":"deadline exceeded","retry_ms":250}` instead of queueing another thread |
| `TN_RPC_TEMPLATE_DEADLINE_MS` | template request deadline (queue wait + actor execution, default `2000`) — the 55ms-class holders sit ~30x under it, inside the miner's retry patience |
| `TN_RPC_HIT_DEADLINE_MS` | hit-path submission deadline, applied PER SUBMISSION (default `30000`) — phase1, the pre-verdict folds and the commit each get their own window measured from that submission; a VERIFIED commit is never dropped for time already spent verifying |
| `TN_RPC_HEAVY_DEADLINE_MS` | heavy internal chain-job deadline (default `30000`) — snapshot serve/apply, chunk commit, the catch-up window replay, the reorg plan/exec; the seconds-class holders, dialed independently of the hit path |
| `TN_RPC_ACTOR_QUEUE_DEPTH` | chain-actor in-flight request cap (queued + executing, default `128`) — a saturated gate fast-fails with the busy face, nothing queues on the gate |
| `TN_RPC_WRITE_TIMEOUT_MS` | how long one reply write may block before the connection is abandoned and closed (default `10000`) — a dead or zero-window client can no longer weld the connection thread |
| `TN_GOSSIP_VOUCH_RATE_PER_MIN` | gossip MSG_VOUCH wire cap per peer, per minute (default `1000`) — wire backpressure only; the excess is never scored against the follower's only ordering link |
| `TN_SEED_WHITELIST` | extra fleet seed whitelist entries, comma-separated cert pins (16 hex) or IPs — whitelisted peers are never peer-scored (events logged, verdicts never Ban/Throttle); the three built-in seed pins are always whitelisted |
| `TN_HIT_HEARTBEAT` | presence enables the hit-heartbeat thread (verify-recompute liveness line) |
| `TN_REAL_LEDGER` | audit face: scan the live ledger for binding violations, report-only |

Production deployment baseline (systemd hosts): raise the node service's
file-descriptor ceiling to `LimitNOFILE=524288` — e.g. a drop-in file in
the unit's systemd drop-in directory containing `[Service]` +
`LimitNOFILE=524288`, then `systemctl daemon-reload` (a
restart applies it). Under a poll storm the default 1024-class ceiling is
exhausted by connection fds long before the caps bite. Fleet inspection
check line: the service's live `LimitNOFILE` (read from
`/proc/<pid>/limits`) must equal the drop-in value — a live-vs-persisted
drift is a finding.

The RPC answers one line per request. The chain is owned by a single-writer
actor: a verb the actor cannot serve inside its deadline answers
`{"err":"deadline exceeded","retry_ms":250}`, and a verb refused by the
saturated in-flight gate answers `{"err":"busy","retry_ms":250}` — nothing
queues on the gate, clients poll again.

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

## 7. The fail-closed faces

1. **Durability order is enforced, not hoped for.** Ledger append fsyncs
   before any memory swap; the mempool WAL fsyncs before pool mutation; the
   per-block index write fsyncs after the ledger (data before index). A torn
   final ledger record is quarantined byte-exactly to `.vldg.corrupt` and the
   chain truncates to the verified prefix — mid-file corruption instead
   refuses the boot loudly.
2. **Peers cannot move state.** Relay gates run before any state change;
   every candidate block is applied to a cloned projection and committed only
   after every gate passes; fork batches must be contiguous before indexing;
   reorg depth is capped.
3. **Wire inputs are bounded before they are parsed.** Transport caps first
   (frame, line, chunk, block size), counts are checked against headers,
   unknown kinds/tags/flags fail closed with named errors — pinned
   exhaustively by hostile-input drills and fuzz corpora.
4. **Votes are counted by signer key, not endpoint.** Duplicate PASS from one
   key at two endpoints is observed but never counted; verdicts cannot replay
   across heights (the height is inside the signature preimage).
5. **Unbounded growth is prevented.** Mempool, peer tables,
   participation and pack tables, snapshot staging, caches — every
   accumulator is capped with deterministic eviction.

## 8. Build and test

```sh
cargo test --release
```

The workspace builds from a fresh clone — the text KATs are committed and no
model weights or generated vectors are needed. The differential crates run
standalone: `cargo test -p f1-diff` and, from its own directory,
`cargo test -p tnet-second-impl`.

Testnet tokens have no value.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).

**If you use this code**, Apache-2.0 lets you use, modify and redistribute it
— including in closed-source and commercial products — without publishing your
own changes. In return, keep the attribution visible: ship the
[`LICENSE`](LICENSE) alongside the code, keep the copyright/SPDX notices in the
source files, keep the `NOTICE` contents, and mark files you changed. You do
not have to credit VIDI in your product UI or marketing; the obligation
attaches to the distributed code. You may not use the VIDI name or logo as if
your product were official.

## Built in the open

Development of VIDI is heavily AI-assisted and human-directed. Every commit is
authored, reviewed and owned by the vidichain team; every design decision is
written down; and every block the chain produces can be replayed bit-exactly
by anyone, anywhere. We mine with AI, we build with AI — and a human signs
every release. Mine on the level.
