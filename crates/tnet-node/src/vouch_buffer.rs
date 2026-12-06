// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! Batch 34u-2a: the bounded, VERIFIED vouch receive buffer behind the
//! `{"vouch"}` RPC (spec §6.4; the receiving half only — gossip, miner
//! template feeding and block carrying are later cuts of 34u).
//!
//! Rules (each fail-closed):
//! 1. verified BEFORE stored — `check_vouch_one` at carrying height
//!    `tip + 1`, the exact same criteria set as the block-level
//!    `check_vouch_set` (registered signer, verifying signature, target
//!    inside the window). One implementation, no drift.
//! 2. deduplicated on `(target_height, target_hash, signer)` — the same
//!    signer vouching for the same target keeps ONE entry.
//! 3. TTL: an entry dies once the tip moves past
//!    `target_height + ttl_blocks` (`prune`; called on every insert and at
//!    every row commit).
//! 4. capacity: never unbounded — when full, expired entries are purged
//!    first, then the LOWEST target height (closest to expiry) is evicted.
//! 5. equivocation (same signer, same target height, DIFFERENT block hash)
//!    keeps BOTH entries — the keys differ, nothing is silently dropped;
//!    double-sign adjudication is C1 territory, not the buffer's.

use tnet_core::v03::{
    check_vouch_one, VouchV03, MAX_VOUCHES, VOUCH_BUDGET_BYTES, VOUCH_WINDOW, VOUCH_WIRE_BYTES,
};

/// Buffer capacity (dispatch suggestion): far above the block could ever
/// carry (MAX_VOUCHES × (VOUCH_WINDOW+1)) — the bound exists to cap spam,
/// not to shape consensus.
pub const VOUCH_BUFFER_CAP: usize = 1024;
/// Entries live at most this many blocks past their target height
/// (2 × VOUCH_WINDOW: a vouch received at the last legal carrying moment
/// still has one full window of margin).
pub const VOUCH_BUFFER_TTL_BLOCKS: u64 = 2 * VOUCH_WINDOW;

pub struct VouchBuffer {
    entries: std::collections::HashMap<(u64, [u8; 32], [u8; 33]), VouchV03>,
    pub cap: usize,
    pub ttl_blocks: u64,
}

impl Default for VouchBuffer {
    fn default() -> Self {
        VouchBuffer {
            entries: std::collections::HashMap::new(),
            cap: VOUCH_BUFFER_CAP,
            ttl_blocks: VOUCH_BUFFER_TTL_BLOCKS,
        }
    }
}

impl VouchBuffer {
    /// Explicit limits (tests use small caps/TTLs; the node uses [`Default`]).
    // dead_code in the bin target only: the unit tests and the 34u-2b
    // template face consume these; nothing on the bin path reads them yet.
    #[allow(dead_code)]
    pub fn with_limits(cap: usize, ttl_blocks: u64) -> Self {
        VouchBuffer {
            entries: std::collections::HashMap::new(),
            cap,
            ttl_blocks,
        }
    }

    /// Buffered count (the `{"vouch"}` response's `buffered` field).
    // dead_code in the bin target only, same posture as `with_limits` above:
    // the unit tests consume it; nothing on the bin path reads it yet.
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    // dead_code in the bin target only, same posture as `with_limits` above.
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Drop entries whose target has fallen out of the TTL horizon: an
    /// entry survives while `tip <= target_height + ttl_blocks`.
    pub fn prune(&mut self, tip: u64) {
        self.entries
            .retain(|k, _| tip <= k.0.saturating_add(self.ttl_blocks));
    }

    /// The template's carrying set for block h (34u-2b-ii): buffered
    /// entries whose target height is h-1 or h-2, ONE per signer (a signer
    /// endorsing BOTH ancestors keeps the h-1 endorsement — carrying both
    /// would trip acceptance's duplicate-signer refusal against the node's
    /// OWN block), sorted by signer 33B byte order (the order assemble
    /// sorts vouches by, and the order vouches_root hashes), capped at
    /// [`MAX_VOUCHES`] and the vouch byte budget. The CALLER gates on the
    /// activation height — selection itself is height-arithmetic only.
    pub fn select_for_carrying(&self, h: u64) -> Vec<VouchV03> {
        let mut picks: Vec<(u64, &VouchV03)> = self
            .entries
            .iter()
            .filter(|(k, _)| k.0 + 1 == h || k.0 + 2 == h)
            .map(|(k, v)| (k.0, v))
            .collect();
        // signer byte order first (the output contract), target height
        // DESCENDING second (the h-1 endorsement outranks h-2 in the dedupe),
        // block_hash ASC last: an equivocating signer (same height, two
        // hashes) has two entries with equal (signer, height) keys — without
        // this tiebreaker the HashMap iteration order would pick the winner,
        // and the template must be REPRODUCIBLE. Not a consensus question
        // (acceptance only sees no-duplicate-signers); a determinism rule.
        picks.sort_by(|a, b| {
            a.1.signer
                .cmp(&b.1.signer)
                .then(b.0.cmp(&a.0))
                .then(a.1.block_hash.cmp(&b.1.block_hash))
        });
        let mut out: Vec<VouchV03> = Vec::new();
        let mut bytes = 0usize;
        let mut seen_signers: std::collections::HashSet<[u8; 33]> =
            std::collections::HashSet::new();
        for (_, v) in picks {
            if !seen_signers.insert(v.signer) {
                continue; // one endorsement per signer: h-1 already won
            }
            if out.len() >= MAX_VOUCHES {
                break;
            }
            if bytes + VOUCH_WIRE_BYTES > VOUCH_BUDGET_BYTES {
                break;
            }
            bytes += VOUCH_WIRE_BYTES;
            out.push(v.clone());
        }
        out
    }

    /// Verify-then-store one vouch. `tip` is the chain tip the vouch
    /// arrived at (the carrying height is `tip + 1`); `target_height` is
    /// the RPC-resolved height whose hash the vouch signs. Returns
    /// `(buffered_count, fresh)`: `fresh == false` marks an idempotent
    /// re-delivery (same key already buffered — count unchanged, stored
    /// entry untouched). The relay layer fans out ONLY fresh faces —
    /// re-relaying duplicates would ping-pong between mutually-fanned
    /// orderings forever.
    pub fn insert(
        &mut self,
        tip: u64,
        target_height: u64,
        v: &VouchV03,
        pk_of: impl Fn(&[u8; 33]) -> Option<Vec<u8>>,
        hash_at: impl Fn(u64) -> Option<[u8; 32]>,
    ) -> Result<(usize, bool), String> {
        check_vouch_one(tip + 1, v, pk_of, hash_at)?;
        let key = (target_height, v.block_hash, v.signer);
        if self.entries.contains_key(&key) {
            return Ok((self.entries.len(), false));
        }
        if self.entries.len() >= self.cap {
            self.prune(tip);
            if self.entries.len() >= self.cap {
                // evict the LOWEST target height — the entry closest to
                // its own TTL death anyway
                if let Some(oldest) = self.entries.keys().copied().min_by_key(|k| k.0) {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.entries.insert(key, v.clone());
        Ok((self.entries.len(), true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tnet_core::keys;
    use tnet_core::v03::{addr_bytes_of_pk, sign_vouch};

    /// A fake chain tall enough for every test: hashes[i] is height i's
    /// hash, all distinct; the height-10 slot sits in a RefCell so the
    /// equivocation test can re-point it (a reorg-shaped view change)
    /// without rebuilding the closures.
    struct FakeChain {
        height10: std::rc::Rc<std::cell::RefCell<[u8; 32]>>,
    }

    impl FakeChain {
        fn new() -> Self {
            FakeChain {
                height10: std::rc::Rc::new(std::cell::RefCell::new([10; 32])),
            }
        }
        fn hash_at(&self, h: u64) -> Option<[u8; 32]> {
            if h == 10 {
                Some(*self.height10.borrow())
            } else if h < 10 {
                Some([h as u8; 32])
            } else {
                None
            }
        }
    }

    type KeyTriple = (Vec<u8>, Vec<u8>, [u8; 33]);
    fn registry() -> (
        impl Fn(&[u8; 33]) -> Option<Vec<u8>>,
        KeyTriple,
        KeyTriple,
    ) {
        let (sk1, pk1) = keys::keypair_from_seed(&[0xC1u8; 32]);
        let (sk2, pk2) = keys::keypair_from_seed(&[0xC2u8; 32]);
        let (a1, a2) = (addr_bytes_of_pk(&pk1), addr_bytes_of_pk(&pk2));
        let pk_of = {
            let (pk1r, pk2r) = (pk1.clone(), pk2.clone());
            move |a: &[u8; 33]| -> Option<Vec<u8>> {
                match a {
                    x if x == &a1 => Some(pk1r.clone()),
                    x if x == &a2 => Some(pk2r.clone()),
                    _ => None,
                }
            }
        };
        (pk_of, (sk1, pk1, a1), (sk2, pk2, a2))
    }

    fn mk_vouch(sk: &[u8], pk: &[u8], target: [u8; 32]) -> VouchV03 {
        let mut v = VouchV03 {
            signer: addr_bytes_of_pk(pk),
            block_hash: target,
            sig: vec![],
        };
        sign_vouch(sk, pk, &mut v).expect("vouch sign");
        v
    }

    #[test]
    fn vouch_buffer_verified_insert_and_dedup() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), (sk2, pk2, _)) = registry();
        let hash_at = |h: u64| chain.hash_at(h);
        let mut buf = VouchBuffer::default();

        // verified insert: two signers vouch for the tip (h=10) at tip=10
        let v1 = mk_vouch(&sk1, &pk1, [10; 32]);
        let v2 = mk_vouch(&sk2, &pk2, [10; 32]);
        assert_eq!(
            buf.insert(10, 10, &v1, &pk_of, hash_at).expect("insert 1"),
            (1, true)
        );
        assert_eq!(
            buf.insert(10, 10, &v2, &pk_of, hash_at).expect("insert 2"),
            (2, true)
        );
        assert_eq!(buf.len(), 2);

        // dedup: the same signer vouching for the SAME target again is
        // idempotent — one entry, count unchanged, and NOT fresh (the
        // relay layer must not re-fan a duplicate)
        let v1_again = mk_vouch(&sk1, &pk1, [10; 32]);
        assert_eq!(
            buf.insert(10, 10, &v1_again, &pk_of, hash_at)
                .expect("dup insert"),
            (2, false)
        );
        assert_eq!(buf.len(), 2);
    }

    #[test]
    fn vouch_buffer_refuses_unverified() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), _) = registry();
        let (sk3, pk3) = keys::keypair_from_seed(&[0xC3u8; 32]); // never registered
        let hash_at = |h: u64| chain.hash_at(h);
        let mut buf = VouchBuffer::default();

        // unregistered signer
        let stranger = mk_vouch(&sk3, &pk3, [10; 32]);
        assert_eq!(
            buf.insert(10, 10, &stranger, &pk_of, hash_at)
                .unwrap_err(),
            "unregistered vouch signer"
        );
        // tampered signature
        let mut bad = mk_vouch(&sk1, &pk1, [10; 32]);
        bad.sig[0] ^= 0x01;
        assert_eq!(
            buf.insert(10, 10, &bad, &pk_of, hash_at).unwrap_err(),
            "vouch signature invalid"
        );
        // target outside the window (h=7 is not tip(10) nor tip-1(9))
        let stray = mk_vouch(&sk1, &pk1, [7; 32]);
        assert_eq!(
            buf.insert(10, 10, &stray, &pk_of, hash_at).unwrap_err(),
            "vouch target not within the window"
        );
        // pk2's key material never entered the buffer either
        assert!(buf.is_empty(), "refused vouches must not partially land");
    }

    #[test]
    fn vouch_buffer_ttl_prune() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), _) = registry();
        let hash_at = |h: u64| chain.hash_at(h);
        let mut buf = VouchBuffer::default();
        let v = mk_vouch(&sk1, &pk1, [10; 32]);
        buf.insert(10, 10, &v, &pk_of, hash_at).expect("insert");
        // at the horizon edge the entry lives (10 + 4 = 14)
        buf.prune(14);
        assert_eq!(buf.len(), 1);
        // one past the horizon it dies
        buf.prune(15);
        assert!(buf.is_empty());
    }

    #[test]
    fn vouch_buffer_capacity_evicts_lowest_target_first() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), (sk2, pk2, _)) = registry();
        let hash_at = |h: u64| chain.hash_at(h);
        // cap 2, long TTL: eviction, not expiry, must do the work
        let mut buf = VouchBuffer::with_limits(2, 1_000);
        // NB: check_vouch_one's window only sees h=10 and h=9 at tip=10, so
        // the "old" entry is inserted while the tip is still AT its target.
        let va = mk_vouch(&sk1, &pk1, [9; 32]);
        buf.insert(9, 9, &va, &pk_of, hash_at).expect("insert at 9");
        let vb = mk_vouch(&sk2, &pk2, [10; 32]);
        buf.insert(10, 10, &vb, &pk_of, hash_at).expect("insert at 10");
        assert_eq!(buf.len(), 2);
        // full: a third entry evicts the LOWEST target height (h=9)
        let vc = mk_vouch(&sk1, &pk1, [10; 32]);
        let (n, fresh) = buf
            .insert(10, 10, &vc, &pk_of, hash_at)
            .expect("evicting insert");
        assert_eq!((n, fresh), (2, true));
        assert_eq!(buf.len(), 2);
        // the survivor set is {h=10 entries}; the h=9 entry is gone.
        // (vc is a distinct signer target, so vb also survives.)
        let vd = mk_vouch(&sk2, &pk2, [9; 32]);
        assert!(buf.insert(10, 10, &vd, &pk_of, hash_at).is_ok());
        assert_eq!(buf.len(), 2, "cap stays the bound");
    }

    #[test]
    fn vouch_buffer_expires_before_evicting() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), (sk2, pk2, _)) = registry();
        let hash_at = |h: u64| chain.hash_at(h);
        let mut buf = VouchBuffer::with_limits(2, 2);
        // an entry whose horizon (target 7 + ttl 2 = 9) has already passed
        // when the third insert lands at tip=10
        let dead = mk_vouch(&sk1, &pk1, [7; 32]);
        buf.insert(8, 7, &dead, &pk_of, hash_at).expect("insert dead");
        let fresh = mk_vouch(&sk2, &pk2, [10; 32]);
        buf.insert(10, 10, &fresh, &pk_of, hash_at).expect("insert fresh");
        assert_eq!(buf.len(), 2);
        // a third insert at tip=10: the h=7 entry is past its horizon
        // (7+2=9 < 10), so the prune inside insert makes room — no live
        // entry is evicted
        let third = mk_vouch(&sk1, &pk1, [10; 32]);
        buf.insert(10, 10, &third, &pk_of, hash_at).expect("insert third");
        assert_eq!(buf.len(), 2, "the expired entry made room");
    }

    #[test]
    fn vouch_buffer_keeps_equivocal_pairs() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), _) = registry();
        let hash_at = |h: u64| chain.hash_at(h);
        let mut buf = VouchBuffer::default();

        // vouch A for the chain's h=10 block
        let a = mk_vouch(&sk1, &pk1, [10; 32]);
        buf.insert(10, 10, &a, &pk_of, hash_at).expect("insert A");
        // the view changes (reorg-shaped): h=10 now points elsewhere; vouch
        // B signs THAT block. Both were valid against a view this node held;
        // the buffer must keep both — no silent drop, adjudication is C1's.
        let fork_hash = [0xAB; 32];
        *chain.height10.borrow_mut() = fork_hash;
        let b = mk_vouch(&sk1, &pk1, fork_hash);
        buf.insert(10, 10, &b, &pk_of, hash_at).expect("insert B");
        assert_eq!(buf.len(), 2, "equivocal signatures: both entries stay");
    }

    /// 34u-2b-ii: the template selection contract — window membership,
    /// signer byte order, one endorsement per signer (h-1 wins), the
    /// MAX_VOUCHES cap and the byte budget.
    #[test]
    fn vouch_select_for_carrying_rules() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), (sk2, pk2, _)) = registry();
        let hash_at = |h: u64| chain.hash_at(h);
        // per-signer registry: verify needs the signer's real key, and the
        // selection arithmetic only needs DISTINCT registered signers
        fn pk_of_one(pk: &[u8]) -> impl Fn(&[u8; 33]) -> Option<Vec<u8>> {
            let pk = pk.to_vec();
            move |a: &[u8; 33]| -> Option<Vec<u8>> {
                if a == &addr_bytes_of_pk(&pk) {
                    Some(pk.clone())
                } else {
                    None
                }
            }
        }
        let mut buf = VouchBuffer::default();
        // carry target h=10 from three signers + target h=9 from signer 4
        let v1 = mk_vouch(&sk2, &pk2, [10; 32]); // inserted FIRST on purpose:
        buf.insert(10, 10, &v1, &pk_of, hash_at).expect("v1"); // byte order must outrank insertion order
        let v2 = mk_vouch(&sk1, &pk1, [10; 32]);
        buf.insert(10, 10, &v2, &pk_of, hash_at).expect("v2");
        let (sk3, pk3) = keys::keypair_from_seed(&[0xC3u8; 32]);
        let v3 = mk_vouch(&sk3, &pk3, [9; 32]); // h-2 target at carrying 11
        buf.insert(10, 9, &v3, pk_of_one(&pk3), hash_at).expect("v3");
        let (sk4, pk4) = keys::keypair_from_seed(&[0xC4u8; 32]);
        let v4 = mk_vouch(&sk4, &pk4, [7; 32]); // outside the window for h=11
        buf.insert(8, 7, &v4, pk_of_one(&pk4), hash_at).expect("v4"); // carriable only at carrying 9

        let sel = buf.select_for_carrying(11);
        assert_eq!(sel.len(), 3, "h-1 and h-2 targets carry; h-3 does not");
        // signer BYTE order (sk1's address < sk2's < sk3's — fixed seeds in
        // registry()/here make the order deterministic; assert sortedness
        // rather than re-deriving addresses)
        let mut sorted = true;
        for w in sel.windows(2) {
            if w[0].signer >= w[1].signer {
                sorted = false;
            }
        }
        assert!(sorted, "selection must be signer-byte-order sorted");
        // the h-2 endorsement (v3, signer3) is IN, the h-3 one (v4) is OUT
        assert!(sel.iter().any(|v| v.block_hash == [9; 32]), "h-2 target carries");
        assert!(!sel.iter().any(|v| v.block_hash == [7; 32]), "h-3 target stays out");

        // one endorsement per signer: signer1 endorsing BOTH h-10 and h-9
        // keeps only the h-1 (h=10) one
        let v5 = mk_vouch(&sk1, &pk1, [9; 32]);
        buf.insert(10, 9, &v5, &pk_of, hash_at).expect("v5");
        let sel = buf.select_for_carrying(11);
        let s1_picks: Vec<&VouchV03> =
            sel.iter().filter(|v| v.signer == v2.signer).collect();
        assert_eq!(s1_picks.len(), 1, "one endorsement per signer");
        assert_eq!(s1_picks[0].block_hash, [10; 32], "the h-1 endorsement wins");

        // the cap: MAX_VOUCHES + 2 distinct signers cannot all carry. Each
        // insert carries its own one-signer registry (verify needs the real
        // key); the arithmetic only needs DISTINCT signers.
        let mut buf2 = VouchBuffer::default();
        for i in 0..(MAX_VOUCHES + 2) {
            let seed = [(i as u8).wrapping_mul(17).wrapping_add(1); 32];
            let (sk, pk) = keys::keypair_from_seed(&seed);
            let v = mk_vouch(&sk, &pk, [10; 32]);
            let pk_this = pk.clone();
            let pk_of_this = move |a: &[u8; 33]| -> Option<Vec<u8>> {
                if a == &addr_bytes_of_pk(&pk_this) {
                    Some(pk_this.clone())
                } else {
                    None
                }
            };
            buf2.insert(10, 10, &v, pk_of_this, hash_at).expect("seeded");
        }
        let sel = buf2.select_for_carrying(11);
        assert_eq!(sel.len(), MAX_VOUCHES, "the count cap is the bound");
        assert!(sel.len() * VOUCH_WIRE_BYTES <= VOUCH_BUDGET_BYTES);
    }

    /// 34u-2c: selection is REPRODUCIBLE — an equivocating signer (same
    /// height, two hashes) has two entries whose (signer, height) sort keys
    /// are equal; the block_hash tiebreaker must make repeated calls pick
    /// the same face (HashMap iteration order must not decide).
    #[test]
    fn vouch_select_is_deterministic_under_equivocation() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), _) = registry();
        let hash_at = |h: u64| chain.hash_at(h);
        let mut buf = VouchBuffer::default();
        // both entries valid against the chain view: A signs the real h=10
        // block, B signs it AFTER the reorg-shaped view change (the
        // equivocation test's shape)
        let a = mk_vouch(&sk1, &pk1, [10; 32]);
        buf.insert(10, 10, &a, &pk_of, hash_at).expect("insert A");
        let fork_hash = [0x00; 32]; // lexicographically SMALLER than [10;32]
        *chain.height10.borrow_mut() = fork_hash;
        let b = mk_vouch(&sk1, &pk1, fork_hash);
        buf.insert(10, 10, &b, &pk_of, hash_at).expect("insert B");
        assert_eq!(buf.len(), 2, "equivocal pair stays (34u-2a)");

        // repeated selections: one face per signer, and the SAME face every
        // time — the tiebreaker (hash asc) picks the fork hash here
        let first = buf.select_for_carrying(11);
        assert_eq!(first.len(), 1, "one endorsement per signer");
        assert_eq!(first[0].block_hash, fork_hash, "hash-asc tiebreaker wins");
        for _ in 0..8 {
            let again = buf.select_for_carrying(11);
            assert_eq!(again, first, "selection must be reproducible");
        }
    }
}
