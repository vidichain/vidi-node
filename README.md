# vidi-node — node, consensus, and wallet

The node side of the VIDI fair-launch project: the `vidid-test` testnet node,
the `tnet-core` consensus library, and the `vidi-wallet` CLI. The kernel/GPU
stack lives in the sibling [`vidi-kernels/`](../vidi-kernels/) workspace.

Proven on the live public testnet (v0.3 is the current chain; the earlier
v0.2 fleet is paused): multi-peer gossip relay, submit-confirm
block settlement (miners never commit locally; race losers are dropped
naturally), light client sync (cheap-layer batches anchored by the block
hash chain), per-request panic isolation, poisoned-lock recovery, binary
build fingerprints, and a bit-granular difficulty retarget (v2,
height-gated).

## Layout

| path | contents |
|---|---|
| `crates/tnet-core/` | block format + canonical KV-LF serialization + cheap validation + coinbase (70/30 staking split) + staking state machine (lock/unlock/slashing) + difficulty retarget v1/v2 + text KATs (`vectors/tnet-core/`, compile-time `include_str!` dependencies) |
| `crates/tnet-node/` | `vidid-test` node binary (gossip / ledger / RPC / miner GPU-verify service) + `vidi-wallet` CLI |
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
