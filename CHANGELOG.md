# Changelog

Notable milestones of the vidi node lineage. Releases carry full
notes on the releases page; this file records the line's activation
history and durable behavior changes in one place.

## 2027-01-01 — v0.5.0: the ordering-seat rotation line lands

bbd33406 v0.5.0: ordering-seat rotation with duty bundling, the penalty ladder and the fleet-certified wire face

- Ordering-seat rotation lands on main: five-block epoch cadence,
  designated/effective designation with the skip ladder, takeover
  within 150 seconds, and the registration gate with exactly four
  typed refusals (static faces only). Certified on the fleet lineage:
  the A-track dual replay of the certified prefix ran bit-exact
  against the fleet ELF (stateproof root equality, 2026-12-31).
- The rotation door attests the delegate and the seat deposit gate is
  atomic; a seat holder carries ordering duty and referee eligibility
  as one bundle (the obligation-bundle gate, owner ruling 2026-12-31).
- Penalty ladder: a missed epoch skips the next epoch and a deeper
  miss settles into the existing slashed map; the referee pool
  converges onto attendees emergently.
- Wire-sync unification: the blind-replay and wire-apply paths ride
  the same replay mirror-face semantics, closing the draw-generation
  four-derivation exclusivity (bug#11).
- The draw-regime vintage door is wired into the audit lane: vidi-verify
  admits the pre-vintage armed history under the production-generation
  face (unfiltered carried votes, the shipped constant-2 quorum floor),
  byte-identical with the node's replay door — an armed-history audit no
  longer false-fails on blocks the producing fleet accepted (the h6000
  window). Rides the ONE reader v03::draw_vintage_active_from.
- Activation-boundary gate-face fix: the window-base header retention
  face at the activation boundary (the mainnet sticking point) is
  hardened, and replay past the vintage height follows the settled-face
  branch selection (both confirmed by the tree-batch receipt).
- Seat-boot fix (bug#12): a seat boots past the certified depth and
  blind-replays to the tip with zero crashes (live-verified on the
  fleet).
- Gate-link fix (bug#13): the unlock-gate face that crashed GPU boxes
  on one host line is fixed; both build host lines verify green.
- NAK backoff fix (bug#10): node GET retries back off instead of
  hammering. DoubleSeal and unlock-face hardening ride the same tree
  batch.
- Batch-v4 audit-lane hardening, the chain-faces actor-loop fold,
  signed gossip hellos, and vidi-verify joining the node workspace.
- Build-face pins this release carries: committee 750, draw 6000,
  vintage 10000, rotation none in the shipped tree (fail-closed; the
  fleet arms it at deploy time via the one-line pin variant — the
  process is documented in the release notes). Miner and node builds
  MUST carry the same pin schedule — the miner startup banner prints
  the face; a mismatch truncates hit wires at post-pin heights.

## 2026-12-23 — v0.4.7: verifier seat revival, relief claims and the snapshot tail window

fe91533 v0.4.7: revive verifier seats, relief claims and the snapshot tail window

- Draw one challenger seat per block from the eligible non-alive
  complement and prune the adjudicator draw to alive legs with a
  fail-open floor.
- Account late verify answers after the legacy quorum break into the
  registry without touching the sealed body.
- Gate-1-only relief claims for culled legs; cull a sampled absence
  with zero attendance in the same window.
- Carry the last 128 blocks' ok-vote tail in the snapshot (presence
  gated, refused post-pin when missing) and cache the alive-window
  decode on the parent anchor and tail carrier.
- Auditor: split standing/adjudicator rosters, aligned dispute capture
  height and the burned parity face.

## 2026-12-23 — v0.4.6: slow-peer stall fixes, rate gates and the verifier alive window

- Relayed-hit acceptance moves off the ordering read loop onto a bounded
  per-connection worker; follower forwarding decouples from the tip
  cadence and stays bounded in depth.
- Follower templates are gated on the ordering view: a lagging, static or
  hash-conflicting uplink tip refuses the draft fail-closed.
- RPC verbs bound chain-lock waits with a typed busy answer and retry
  hint, cache built templates keyed by tip, mempool epoch, miner and seal
  ids, and bound reply writes.
- Hit and verify rate gates key on miner identity with per-IP backstops;
  silent gossip connections are reaped and fleet seed pins are never
  peer-scored.
- Gossip frames fan out per peer outside the peer-table lock and skip
  wedged writers; chain-lock waits are bounded with a typed busy
  rejection and a request deadline for hit commit and template reads.
- Verifier seats are leased by generation with a watchdog force-release;
  a leg that stays unreachable across draws stops being drawn.
- The gate-1 pool draws only legs with an ok seal vote in the last 128
  blocks (floor of two); the auditor mirrors the same window with a
  duty-table dump, and the indexer and scanner replay the same alive
  window so their duty state matches the node past the draw pin.
- Crate manifests move to 0.4.6.

## 2026-12-22 — v0.4.5.1: gossip accept loop and verify walk hardening

- Gossip TLS handshakes move off the accept thread to per-connection
  threads; the handshake read timeout drops to 3 seconds.
- Verify delegate legs use a 12-second quiet budget with fresh-dial
  retries (36-second idle cap), early-exit on quorum when not packing
  all votes, and a 180-second zero-verdict watchdog that reopens the
  height.
- Duplicate-seal probe rejects are permanently evicted from the seal
  pool; stale seals are swept on tip advance; seal-pool log lines carry
  the submitting peer IP.
- Regression tests cover flapped legs, quorum early exit, the
  no-verdict watchdog, seal poison eviction, tip sweeps, and
  silent-probe storms.
- Crate manifests move to 0.4.5.1.

## 2026-12-22 — v0.4.5: armed draw at block 6000 on wire v3

- Arms the verifier draw at block height 6000. From that height, block
  validation and verifier seat selection follow the draw rules.
- Gossip wire protocol v3: every gossip frame carries the version byte
  and hello mismatches fail closed. A v0.4.5 node cannot join a wire-v2
  network and a wire-v2 node cannot join a wire-v3 network; the fleet
  upgrades in a single atomic window.
- Gossip connection caps are environment-tunable via
  TN_GOSSIP_MAX_CONNS (default 16) and TN_GOSSIP_MAX_CONNS_PER_ADDR
  (default 4); deny log lines carry the source IP.
- Hardened snapshot validation: snapshot length arithmetic and carry
  shapes are checked fail-closed.
- The verifier lock-map call sites are updated to the new signatures.
- Crate manifests move to 0.4.5.

## 2026-12-20 — v0.4.3: the verifier draw arm

- Ships the verifier-draw redesign armed at block 2400: the producer
  walk polls the full drawn roster
  seat-by-seat against registry endpoints at the drawn quota (walk
  stop condition and splice gate consume sealing_quota from the one
  canonical verifier_draw_plan face), the template draft projects
  through the deferred seal gate while the accept path stays strict
  byte-identical (zero valid drawn votes is the exact pre-arm
  refusal), and the committee draws only from duty-active locks.
- The genesis header state root is kept pin-invariant: the header
  roots through the height-aware face at height 0, so the genesis
  anchor and replay are unchanged by the arm.
- The stateproof and cone proof faces ride the same height-aware
  fold: pre-pin proofs and echoes stay byte-identical.
- The gossip protocol version steps to 3 with the draw pin (the wire
  guard requires the step). From v0.4.3 the gossip protocol steps to
  v3: v0.4.2 full nodes stop syncing once the official seeds swap
  (upgrade); miners and delegates are unaffected — they ride the RPC
  face, not gossip.
- Crate manifests move to 0.4.3 so the binary reports the release
  version at startup. The readiness gate passed on the live chain:
  50/50 sampled heights reachable, every drawn seat resolved.

## 2026-12-20 — v0.4.2: the activation pins revert

- Reverts the h2150 activation pin: the activation stalled the chain
  on 2026-12-20 (the committee draw seated addresses with no
  verification history and the block took 0/4 committee votes). The
  activation pins and the gossip version step are removed pending the
  verifier-draw redesign.
- Nodes that never crossed h2150 under v0.4.1 upgrade cleanly to
  v0.4.2: the gossip version returns to the pre-pin value. No wire or
  ledger format change versus the pre-pin line; fresh nodes may also
  run v0.3.1. Crate manifests move to 0.4.2 so the binary reports the
  release version at startup.

## 2026-12-20 — v0.4.1: activation pin for h2150

- Arms the verifier redesign (minimum-lock ladder, drawn committee,
  dispute machinery) at block 2150 and steps the gossip protocol
  version to 3 in the same commit (the h300 one-commit doctrine).
  Every node must run v0.4.1 before block 2150: an armed node speaks
  v3 on the wire at every height. Constants-section sha256 fingerprint
  recorded in the pin commit body for auditors.
- Deployment posture: the whole fleet ran the armed binaries before
  the height, coordinated in one swap window (the two-window
  discipline: dormant first, armed second).

## 2026-12-20 — v0.4.0: dormant verifier redesign + migration gate

- Ships the full verifier redesign dormant: drawn-committee world,
  weighted payment, miss ladder, lock-age gate, dynamic admission
  ladder, dispute faces. A fifth state leaf (trigger_count) joins the
  canonical state under a height-aware gate (state_root_v03_at):
  every pre-pin height keeps the old-canonical roots, so the existing
  ledger replays bit-identically (real-chain replay binding audit,
  0 violations). Do not pair this build or newer with a ledger last
  written by pre-v0.4.0 nodes without a resync.

## 2026-12-19 — verifier committee live at h750 (T8)

- The verifier share flow went live at block 750: the sealing quorum is
  required (signed ok verdicts from distinct verifier keys holding at
  least 10 VIDI locked; 2 distinct keys), with per-work verifier shares
  paid from the stake share. Admission is open — any qualifying locked
  key registers as a verify leg in the node-local registry and the
  producer pulls verdicts from its latency-ordered slate — not a fixed
  operator fleet. From h2150 (the v0.4.1 pin) the seats themselves are
  drawn per block from the eligible locked stake.
