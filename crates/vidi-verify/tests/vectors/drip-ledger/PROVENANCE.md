# PROVENANCE — drip-ledger (tips-face regression fixture)

## What

`ledger.vldg` — a 29-block v0.3 binary ledger (26,816 bytes) replayed by
the auditor, pinned as the permanent regression fixture for the
supply-conservation identity's **tips face**: this is the only ledger in
the audit corpus that carries an **included fee-paying transaction**
(one `send`, fee 21,573 = base charge 14,946 + tip 6,627), which is the
exact input class that exposed the original conservation defect (an earlier
identity added tips to the minted side and reported a false "supply
conservation broken" of exactly Σtips = 6,627 atoms).

## Origin

Captured 2026-12-03 (chain built 2026-12-02/03) from a faucet
drip drill: a local replica ordering node (`vidid-genesis` release build,
`TN_TEST_SKIP_GPU=1`, network `vidi/test`), funded by 17 blocks mined
with the drill's deterministic test seed keypair (coinbase → escrow →
seal release), then a real `vidi-faucet` drip of 1 tVIDI to a second
deterministic address, landed by the driver's background miner
(heights 18..29). Keypairs are disposable drill seeds; no live-chain
material is involved. Captured as a raw file copy, sha256 pinned in
`SHA256SUMS`.

The first-audit finding and the three-face dissection that corrected the
identity are pinned by the asserted faces below and by the conservation
tests in the auditor.

## Expected audit faces (asserted by `drip_fixture.rs`)

- `ok: true`, `findings: []`
- `minted_total == state_total == 14,500,000,000,000` (Σcoinbase — tips are
  payer-funded transfers and cancel inside the state sum)
- `tips: 6,627` (reported transfer field), `fee_burned_total: 14,946`
  (= base_fee 106 × tx weight 141, == the block's stamped claim)
- `height_max: 29`, `txs` counted 1

If any change moves these numbers, it has touched the fee or
conservation semantics — stop and reconcile against tnet-core's
`apply_tx` before touching the pin.

## 2026-12-09 emission-schedule note (bytes untouched)

The v0.3 auditor derives every coinbase face from the emission schedule
(`reward_at` — the single authority), not from the ledger's stored
fields, so the schedule change (2026-12-09: 30-day ramp →
90-day flat R0 hold, then the 13-year decay) moved the schedule-derived
faces of this old-ramp-era capture: minted/state totals 5,034,722,209 →
14,500,000,000,000 (= 29 × R0), miner/stake/escrow faces proportionally.
The fixture's bytes and `SHA256SUMS` pin are untouched, and the faces
this fixture exists to guard — `tips: 6,627`, `fee_burned_total: 14,946`
— are tx-level and moved not at all. The totals pin above is updated to
the current schedule's derivation; the conservation identity it guards
is unchanged.
