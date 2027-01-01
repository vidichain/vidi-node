# vidi-verify — independent chain auditor

Recomputation replaces trust. `vidi-verify` audits a chain ledger through the
**node's own validation code** (`tnet-core validate::cheap` — the identical
replay a node runs when loading its ledger), then checks the protocol's
fair-launch red lines: the 70/30/0 split, zero premine, and supply
conservation. Don't trust — recompute.

It ships in this workspace: build it with `cargo build -p vidi-verify`.
