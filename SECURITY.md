# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities to **dev@vidichain.com** (or open a GitHub
security advisory on this repository). Include the affected crate, a
minimal reproduction, and the commit you tested against. Please do not
open a public issue for an unpatched vulnerability.

## Scope

- The consensus rules (`crates/tnet-core`): the canonical wire encoding and
  its dual-read face, the VLDG ledger format, the state machine (coinbase
  derivation, staking, governance, vouch, HTLC, fee schedule), difficulty
  retarget, replay binding, and the committee vote attribution. Anything
  that lets an invalid block be accepted, a valid one refused differently
  on different nodes, or value minted outside the height-derived coinbase
  is a consensus defect.
- The node machine (`crates/tnet-node`): the durability order (ledger fsync
  before index, WAL fsync before pool mutation), transport caps before
  parse, the fail-closed faces, and the snapshot/chunk integrity binding.
- Out of scope: the miner (`vidi-mine`), the wallet (`vidi-wallet`), the
  pool (`vidi-pool`), and denial-of-service of public endpoints.

## What this crate will never do

The node makes no outbound connections except the faces its operator
configures (gossip peers, the verify endpoint pool, DNS seeds). A build
that phones home is a vulnerability by definition.
