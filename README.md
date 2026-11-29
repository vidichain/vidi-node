# vidi-node — node and consensus

The node side of the VIDI fair-launch project: the `vidid-genesis`
v0.3 testnet node and the `tnet-core` consensus library. The retired v0.2
dev node (`vidid-test`) was removed in batch 34c (2026-11-20); the paused
v0.2 chain keeps being audited by [`vidi-verify/`](../vidi-verify/) through
the frozen `tnet-core` library faces. The wallet CLI lives
in the sibling [`vidi-wallet/`](../vidi-wallet/) repo; the kernel/GPU stack
lives in [`vidi-kernels/`](../vidi-kernels/).

Proven on the live public testnet (v0.3 is the current chain; the earlier
v0.2 fleet is paused): multi-peer gossip relay, submit-confirm
block settlement (miners never commit locally; race losers are dropped
naturally), light client sync (v0.2 fleet: cheap-layer batches anchored by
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

## Layout

| path | contents |
|---|---|
| `crates/tnet-core/` | block format + canonical KV-LF serialization + cheap validation + coinbase (70/30 staking split) + staking state machine (lock/unlock/slashing) + difficulty retarget v1/v2 + text KATs (`vectors/tnet-core/`, compile-time `include_str!` dependencies) |
| `crates/tnet-node/` | `vidid-genesis` (the v0.3 testnet node: gossip / ledger / RPC / miner GPU-verify service / snapshot & state-proof serving). The retired v0.2 dev binary (`vidid-test`) was removed in batch 34c; the frozen v0.2 faces stay in `tnet-core` for chain-audit replay |
| `crates/tnet-second-impl/` | independent second implementation of the state folds — a published audit asset, differentially cross-checked against `tnet-core` (it caught the constant-basis staking-split bug fixed in 2026-11-18) |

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
