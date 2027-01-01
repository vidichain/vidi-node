# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities to **dev@vidichain.com** (or open a GitHub
security advisory on this repository). Include the affected crate, a
minimal reproduction, and the commit you tested against. Please do not
open a public issue for an unpatched vulnerability.

## Scope

- The single-currency red line: the official x402 face settles ONLY in
  the native VIDI asset - a code path that accepts any other settlement
  asset is a defect against the project's non-negotiable terms.
- Payment proofs: a signed send IS the payment; the verification face must
  reject replayed, mutated or forged proofs, and a proof that verifies
  without a real chain transfer is the worst defect this crate can have.
- Amount hygiene: price parsing and amount arithmetic refuse overflow,
  negatives and hostile decimal forms as typed errors, never a crash.
