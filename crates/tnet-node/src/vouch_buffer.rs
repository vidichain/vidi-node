// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! The bounded, VERIFIED vouch receive buffer behind the
//! `{"vouch"}` RPC (spec §6.4; the receiving half only — gossip, miner
//! template feeding and block carrying are later cuts).
//!
//! Rules (each fail-closed):
//! 1. verified BEFORE stored — `check_vouch_one_in_window` at carrying
//!    height `tip + 1`, the exact same criteria set as the block-level
//!    checkers (registered signer, verifying signature, anchor inside the
//!    carrying window — the window is [`vouch_window_at`]-derived, so the
//!    pre-activation heights keep the legacy 2-deep walk and a batch-active
//!    height widens to [`VOUCH_BATCH_K`]). One implementation, no drift.
//! 2. deduplicated on `(anchor_height, anchor_hash, signer)` — the same
//!    signer claiming the same anchor keeps ONE entry (the key tuple keeps
//!    its shape; the semantics moved with the window-batched face from
//!    "vouch target" to "claim anchor").
//! 3. TTL: an entry dies once the tip reaches `anchor_height + ttl_blocks`
//!    (`prune`; called on every insert and at every row commit). The TTL is
//!    [`VOUCH_BATCH_K`] — the ruled seam: the buffer horizon and the carrying
//!    window are ONE constant, so an entry never outlives its last carriable
//!    template slot.
//! 4. capacity: never unbounded — when full, expired entries are purged
//!    first, then the LOWEST anchor height (closest to expiry) is evicted.
//! 5. equivocation (same signer, same anchor height, DIFFERENT anchor hash)
//!    keeps BOTH entries — the keys differ, nothing is silently dropped;
//!    double-sign adjudication is the challenge protocol's territory, not the buffer's.

use tnet_core::v03::{
    check_vouch_one_in_window, claim_digest_of_full, vouch_entry_wire_cost, vouch_window_at,
    VouchClaimTableV03, VouchEntryV03, VouchRefV03, VouchV03, MAX_VOUCHES, VOUCH_BATCH_K,
    VOUCH_BUDGET_BYTES, VOUCH_WIRE_BYTES,
};

/// Buffer capacity (dispatch suggestion): far above the block could ever
/// carry (MAX_VOUCHES × (K+1) at the batch window) — the bound exists to cap
/// spam, not to shape consensus.
pub const VOUCH_BUFFER_CAP: usize = 1024;
/// Entries live while `tip < anchor_height + VOUCH_BATCH_K` — the ruled
/// seam #7 value: ONE window constant shared with the template carrying
/// window and the claim-table trim (NOT the legacy 2 × VOUCH_WINDOW). A
/// claim's last carriable template is h = anchor + K, i.e. the tip is at
/// anchor + K - 1; the prune drops the entry exactly when the tip reaches
/// anchor + K. Node-local face: while the batch gate ships `None` the
/// receive path is fail-closed upstream (`vouch_rx_core` refuses every face
/// pre-activation), so this horizon change is inert at every shipped height.
pub const VOUCH_BUFFER_TTL_BLOCKS: u64 = VOUCH_BATCH_K;

pub struct VouchBuffer {
    /// (anchor_height, anchor_hash, signer) → the FULL claim face. The
    /// anchor_height is the resolved height of the claim's anchor block —
    /// the same height the acceptance walk proves.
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
    // dead_code in the bin target only: the unit tests and the template
    // face consume these; nothing on the bin path reads them yet.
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

    /// Drop entries whose anchor has fallen out of the TTL horizon: an
    /// entry survives while `tip < anchor_height + ttl_blocks` — it dies the
    /// moment the tip reaches the horizon (with the default TTL =
    /// [`VOUCH_BATCH_K`] that is exactly the last block that could still not
    /// carry it: template h = tip + 1 needs anchors >= h - K = tip + 1 - K).
    pub fn prune(&mut self, tip: u64) {
        self.entries
            .retain(|k, _| tip < k.0.saturating_add(self.ttl_blocks));
    }

    /// The template's carrying set for block h: buffered claims whose
    /// anchor is h-1 ..= h-window (window = [`vouch_window_at`]-derived:
    /// legacy 2 at every shipped height, [`VOUCH_BATCH_K`] at batch-active
    /// heights), ONE per signer (a signer with several in-window claims
    /// keeps the one anchored closest to h — carrying two of its claims
    /// would trip acceptance's duplicate-signer refusal against the node's
    /// OWN block), sorted by signer 33B byte order (the order assemble
    /// sorts vouches by, and the order vouches_root hashes), capped at
    /// [`MAX_VOUCHES`] and the vouch byte budget. The CALLER gates on the
    /// activation height — selection itself is height-arithmetic only.
    // dead_code in the bin target only (the template build moved to the
    // dual-form [`select_for_carrying_entries`]); the unit tests and the
    // legacy full-face seam still consume it.
    #[allow(dead_code)]
    pub fn select_for_carrying(&self, h: u64) -> Vec<VouchV03> {
        let window = vouch_window_at(h);
        let mut picks: Vec<(u64, &VouchV03)> = self
            .entries
            .iter()
            .filter(|(k, _)| h > k.0 && h - k.0 <= window)
            .map(|(k, v)| (k.0, v))
            .collect();
        // signer byte order first (the output contract), anchor height
        // DESCENDING second (the freshest claim wins the dedupe),
        // anchor_hash ASC last: an equivocating signer (same height, two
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
                continue; // one claim per signer: the freshest already won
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

    /// The window-batched carrying face for block h: the same pick, dedupe,
    /// sort and caps as [`select_for_carrying`], but the output is the
    /// dual-form entry list and the FORM is decided per claim by the
    /// verified-set view: a claim whose digest is in `verified` (the node's
    /// committed claim table) carries as a 97-byte [`VouchRefV03`]; anything
    /// else carries as the FULL face (first sighting). `verified == None`
    /// (the view not wired yet) keeps everything FULL — byte-conservative.
    /// Pricing is per-entry on the wire (`prefix + face`: 4758 full / 98
    /// ref). The window is [`vouch_window_at(h)`]-derived.
    // dead_code in the bin target only, same posture as `with_limits` above:
    // the batch-face template wiring is the next face's cut (Phase 2 swaps
    // the template build onto this); the unit tests consume it today.
    #[allow(dead_code)]
    pub fn select_for_carrying_entries(
        &self,
        h: u64,
        verified: Option<&VouchClaimTableV03>,
    ) -> Vec<VouchEntryV03> {
        self.select_for_carrying_entries_in_window(h, verified, vouch_window_at(h))
    }

    /// Window-explicit seam of [`select_for_carrying_entries`] (tests inject
    /// the batch window while the shipped gate is `None`).
    #[allow(dead_code)]
    pub fn select_for_carrying_entries_in_window(
        &self,
        h: u64,
        verified: Option<&VouchClaimTableV03>,
        window_k: u64,
    ) -> Vec<VouchEntryV03> {
        let mut picks: Vec<(u64, &VouchV03)> = self
            .entries
            .iter()
            .filter(|(k, _)| h > k.0 && h - k.0 <= window_k)
            .map(|(k, v)| (k.0, v))
            .collect();
        picks.sort_by(|a, b| {
            a.1.signer
                .cmp(&b.1.signer)
                .then(b.0.cmp(&a.0))
                .then(a.1.block_hash.cmp(&b.1.block_hash))
        });
        let mut out: Vec<VouchEntryV03> = Vec::new();
        let mut bytes = 0usize;
        let mut seen_signers: std::collections::HashSet<[u8; 33]> =
            std::collections::HashSet::new();
        for (_, v) in picks {
            if !seen_signers.insert(v.signer) {
                continue;
            }
            if out.len() >= MAX_VOUCHES {
                break;
            }
            let verified_claim = verified
                .map(|t| t.contains(&claim_digest_of_full(v)))
                .unwrap_or(false);
            let entry = if verified_claim {
                VouchEntryV03::Ref(VouchRefV03 {
                    signer: v.signer,
                    anchor_hash: v.block_hash,
                    claim_digest: claim_digest_of_full(v),
                })
            } else {
                VouchEntryV03::Full(v.clone())
            };
            let cost = vouch_entry_wire_cost(&entry);
            if bytes + cost > VOUCH_BUDGET_BYTES {
                break;
            }
            bytes += cost;
            out.push(entry);
        }
        out
    }

    /// Verify-then-store one claim. `tip` is the chain tip the claim
    /// arrived at (the carrying height is `tip + 1`); `anchor_height` is the
    /// RPC-resolved height whose hash the claim's anchor names. Returns
    /// `(buffered_count, fresh)`: `fresh == false` marks an idempotent
    /// re-delivery (same key already buffered — count unchanged, stored
    /// entry untouched). The relay layer fans out ONLY fresh faces —
    /// re-relaying duplicates would ping-pong between mutually-fanned
    /// orderings forever. The verification window is
    /// [`vouch_window_at(tip + 1)`]-derived: the legacy 2-deep walk at every
    /// shipped height, the K-deep walk at batch-active heights.
    ///
    /// `poisoned` is the node's live poison set (digest → rejecting height,
    /// window-relative expiry at the caller): a digest the committee
    /// already failed with a deterministic, attributable verdict is refused
    /// HERE, typed — a resubmitted poisoned claim must not re-enter the
    /// templates through the receive buffer, because the same
    /// (anchor, signer, nonce) recomputes to the same failure and would
    /// only burn another committee window at acceptance. The check reads
    /// the LIVE map, so expiry is inherently respected: once the window
    /// rolls past the reject the digest is no longer in the set and the
    /// claim buffers normally again.
    pub fn insert(
        &mut self,
        tip: u64,
        anchor_height: u64,
        v: &VouchV03,
        pk_of: impl Fn(&[u8; 33]) -> Option<Vec<u8>>,
        hash_at: impl Fn(u64) -> Option<[u8; 32]>,
        poisoned: &std::collections::HashMap<[u8; 32], u64>,
    ) -> Result<(usize, bool), String> {
        if let Some(rh) = poisoned.get(&claim_digest_of_full(v)) {
            return Err(format!(
                "claim digest previously rejected by the committee at h={rh} (poisoned for the rest of its window)"
            ));
        }
        check_vouch_one_in_window(
            tip + 1,
            v,
            pk_of,
            hash_at,
            vouch_window_at(tip + 1),
        )?;
        let key = (anchor_height, v.block_hash, v.signer);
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

    /// Evict every buffered claim anchored (`anchor_hash`, `signer`) — the
    /// eviction face used when a verify leg rejects that claim's work
    /// at acceptance time: the poisoned face must not ride later templates.
    /// The buffer keys entries on the `(anchor_height, anchor_hash, signer)`
    /// triple ([`insert`]); the removal matches the face-identifying
    /// `(anchor_hash, signer)` member pair and is height-agnostic on purpose —
    /// one block hash belongs to exactly one height (the hash IS the anchor
    /// block), so the pair maps to exactly one buffered key and the removal
    /// is exact, catching any equivocal re-keyed copy of the same face in one
    /// sweep. Returns the number of entries removed (0 = never buffered here;
    /// eviction is best-effort — a face that only ever arrived via a template
    /// has no buffer entry to remove, and acceptance rejects it at the same
    /// work check every time it is carried).
    pub fn evict_vouch(&mut self, anchor_hash: &[u8; 32], signer: &[u8; 33]) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|k, _| !(k.1 == *anchor_hash && k.2 == *signer));
        before - self.entries.len()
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
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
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
            buf.insert(10, 10, &v1, &pk_of, hash_at, &Default::default()).expect("insert 1"),
            (1, true)
        );
        assert_eq!(
            buf.insert(10, 10, &v2, &pk_of, hash_at, &Default::default()).expect("insert 2"),
            (2, true)
        );
        assert_eq!(buf.len(), 2);

        // dedup: the same signer vouching for the SAME target again is
        // idempotent — one entry, count unchanged, and NOT fresh (the
        // relay layer must not re-fan a duplicate)
        let v1_again = mk_vouch(&sk1, &pk1, [10; 32]);
        assert_eq!(
            buf.insert(10, 10, &v1_again, &pk_of, hash_at, &Default::default())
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
            buf.insert(10, 10, &stranger, &pk_of, hash_at, &Default::default())
                .unwrap_err(),
            "unregistered vouch signer"
        );
        // tampered signature
        let mut bad = mk_vouch(&sk1, &pk1, [10; 32]);
        bad.sig[0] ^= 0x01;
        assert_eq!(
            buf.insert(10, 10, &bad, &pk_of, hash_at, &Default::default()).unwrap_err(),
            "vouch signature invalid"
        );
        // target outside the window (h=7 is not tip(10) nor tip-1(9))
        let stray = mk_vouch(&sk1, &pk1, [7; 32]);
        assert_eq!(
            buf.insert(10, 10, &stray, &pk_of, hash_at, &Default::default()).unwrap_err(),
            "vouch target not within the window"
        );
        // pk2's key material never entered the buffer either
        assert!(buf.is_empty(), "refused vouches must not partially land");
    }

    /// The poison-aware face: a digest in the caller's live poison set is
    /// refused TYPED (naming the rejecting height) before any other leg —
    /// a resubmitted poisoned claim must not re-enter the templates through
    /// the receive buffer — and the refusal dies with the poison entry
    /// (an empty map buffers the identical claim normally: expiry is the
    /// caller's window-relative retain, the buffer only reads the live set).
    #[test]
    fn vouch_buffer_refuses_poisoned_digest_until_expiry() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), _) = registry();
        let hash_at = |h: u64| chain.hash_at(h);
        let mut buf = VouchBuffer::default();
        let v = mk_vouch(&sk1, &pk1, [10; 32]);
        let digest = claim_digest_of_full(&v);
        // poisoned: typed refusal naming the reject height
        let mut poison = std::collections::HashMap::new();
        poison.insert(digest, 9u64);
        let err = buf
            .insert(10, 10, &v, &pk_of, hash_at, &poison)
            .unwrap_err();
        assert!(err.contains("previously rejected by the committee at h=9"), "{err}");
        assert!(err.contains("poisoned"), "{err}");
        assert!(buf.is_empty(), "the poisoned face must not land");
        // expiry: the caller's retain drops the entry, the identical claim
        // buffers normally again
        poison.remove(&digest);
        let (count, fresh) = buf
            .insert(10, 10, &v, &pk_of, hash_at, &poison)
            .expect("unpoisoned re-entry buffers");
        assert_eq!((count, fresh), (1, true));
        // an UNRELATED poison entry never blocks a different digest
        let mut poison2 = std::collections::HashMap::new();
        poison2.insert([0xEE; 32], 9u64);
        let (sk2, pk2) = keys::keypair_from_seed(&[0xC2u8; 32]);
        let v2 = mk_vouch(&sk2, &pk2, [10; 32]);
        let (count, fresh) = buf
            .insert(10, 10, &v2, &pk_of, hash_at, &poison2)
            .expect("unpoisoned signer buffers");
        assert_eq!((count, fresh), (2, true));
    }

    /// `evict_vouch` removes exactly the buffered copies of the named
    /// (block_hash, signer) face — every other entry survives — and returns
    /// 0 for a face that was never buffered (best-effort eviction at the
    /// acceptance-time work-claim reject).
    #[test]
    fn vouch_buffer_evict_vouch_removes_only_the_named_face() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), (sk2, pk2, _)) = registry();
        let hash_at = |h: u64| chain.hash_at(h);
        let mut buf = VouchBuffer::default();

        let v1 = mk_vouch(&sk1, &pk1, [10; 32]);
        let v2 = mk_vouch(&sk2, &pk2, [10; 32]);
        buf.insert(10, 10, &v1, &pk_of, hash_at, &Default::default()).expect("insert 1");
        buf.insert(10, 10, &v2, &pk_of, hash_at, &Default::default()).expect("insert 2");
        assert_eq!(buf.len(), 2);

        // evict signer 2's face: signer 1's entry must survive untouched
        assert_eq!(buf.evict_vouch(&[10; 32], &v2.signer), 1);
        assert_eq!(buf.len(), 1);
        assert_eq!(
            buf.evict_vouch(&[10; 32], &v2.signer),
            0,
            "second eviction of the same face is a no-op"
        );
        // the survivor is v1 (select still yields signer 1's face)
        let picks = buf.select_for_carrying(11);
        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].signer, v1.signer);

        // a face never buffered here: 0 removed, buffer untouched
        assert_eq!(buf.evict_vouch(&[10; 32], &[0xE1; 33]), 0);
        assert_eq!(buf.len(), 1);
    }

    #[test]
    fn vouch_buffer_ttl_prune() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), _) = registry();
        let hash_at = |h: u64| chain.hash_at(h);
        let mut buf = VouchBuffer::default();
        assert_eq!(
            VOUCH_BUFFER_TTL_BLOCKS,
            VOUCH_BATCH_K,
            "the ruled seam: the buffer horizon is the batch window constant"
        );
        let v = mk_vouch(&sk1, &pk1, [10; 32]);
        buf.insert(10, 10, &v, &pk_of, hash_at, &Default::default()).expect("insert");
        // inside the horizon the entry lives (anchor 10 + K 8 -> dies at tip
        // 18; the tip itself never reaches 18 in this leg)
        buf.prune(17);
        assert_eq!(buf.len(), 1);
        // at the horizon the entry dies: tip >= anchor + K
        buf.prune(18);
        assert!(buf.is_empty());
    }

    /// The K-deep carrying window on the batch face seam: an entry anchored
    /// 8 blocks back still carries at the injected window, one past it does
    /// not — while the legacy 2-window (the shipped `vouch_window_at`)
    /// excludes the same entry, pinning that the shipped selection behavior
    /// is untouched.
    #[test]
    fn vouch_buffer_batch_window_selects_k_deep_on_the_seam() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), _) = registry();
        let hash_at = |h: u64| chain.hash_at(h);
        let mut buf = VouchBuffer::default();
        // an entry anchored at h=3 (d=8 from carrying 11): outside the
        // legacy window, inside the batch window
        let v = mk_vouch(&sk1, &pk1, [3; 32]);
        buf.insert(3, 3, &v, pk_of, hash_at, &Default::default()).expect("insert");
        assert!(
            buf.select_for_carrying(11).is_empty(),
            "the shipped 2-window excludes the d=8 anchor"
        );
        let entries = buf.select_for_carrying_entries_in_window(11, None, VOUCH_BATCH_K);
        assert_eq!(entries.len(), 1, "the K window carries the d=8 anchor");
        assert!(matches!(entries[0], VouchEntryV03::Full(_)));
        // one past the window: d=9 carries nowhere
        let entries = buf.select_for_carrying_entries_in_window(12, None, VOUCH_BATCH_K);
        assert!(entries.is_empty(), "d=9 is outside even the K window");
    }

    /// Form selection by index status: an UNVERIFIED claim carries as the
    /// FULL face, a VERIFIED claim (digest in the table view) carries as the
    /// 97-byte REF — and the ref's three fields are exactly (signer, anchor,
    /// digest) of the buffered full face.
    #[test]
    fn vouch_buffer_select_emits_ref_for_verified_claims() {
        let chain = FakeChain::new();
        let (pk_of, (sk1, pk1, _), (sk2, pk2, _)) = registry();
        let hash_at = |h: u64| chain.hash_at(h);
        let mut buf = VouchBuffer::default();
        let v1 = mk_vouch(&sk1, &pk1, [10; 32]);
        let v2 = mk_vouch(&sk2, &pk2, [10; 32]);
        buf.insert(10, 10, &v1, &pk_of, hash_at, &Default::default()).expect("v1");
        buf.insert(10, 10, &v2, &pk_of, hash_at, &Default::default()).expect("v2");

        // no view wired: everything stays FULL (byte-conservative)
        let entries = buf.select_for_carrying_entries(11, None);
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| matches!(e, VouchEntryV03::Full(_))));

        // v1's claim committed; v2's did not
        let mut table = VouchClaimTableV03::new();
        table.insert(
            claim_digest_of_full(&v1),
            tnet_core::v03::VouchClaimRecordV03 {
                signer: v1.signer,
                anchor_hash: [10; 32],
                anchor_height: 10,
                first_seen_height: 10,
            },
        );
        let entries = buf.select_for_carrying_entries(11, Some(&table));
        assert_eq!(entries.len(), 2);
        // sorted by signer byte order; exactly one REF, and it is v1's
        let refs: Vec<&VouchRefV03> = entries
            .iter()
            .filter_map(|e| match e {
                VouchEntryV03::Ref(r) => Some(r),
                _ => None,
            })
            .collect();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].signer, v1.signer);
        assert_eq!(refs[0].anchor_hash, [10; 32]);
        assert_eq!(refs[0].claim_digest, claim_digest_of_full(&v1));
        // byte order is preserved across the form split: entry order is
        // still signer-ascending
        let mut sorted = true;
        for w in entries.windows(2) {
            if w[0].signer() >= w[1].signer() {
                sorted = false;
            }
        }
        assert!(sorted, "form split must not disturb signer byte order");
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
        buf.insert(9, 9, &va, &pk_of, hash_at, &Default::default()).expect("insert at 9");
        let vb = mk_vouch(&sk2, &pk2, [10; 32]);
        buf.insert(10, 10, &vb, &pk_of, hash_at, &Default::default()).expect("insert at 10");
        assert_eq!(buf.len(), 2);
        // full: a third entry evicts the LOWEST target height (h=9)
        let vc = mk_vouch(&sk1, &pk1, [10; 32]);
        let (n, fresh) = buf
            .insert(10, 10, &vc, &pk_of, hash_at, &Default::default())
            .expect("evicting insert");
        assert_eq!((n, fresh), (2, true));
        assert_eq!(buf.len(), 2);
        // the survivor set is {h=10 entries}; the h=9 entry is gone.
        // (vc is a distinct signer target, so vb also survives.)
        let vd = mk_vouch(&sk2, &pk2, [9; 32]);
        assert!(buf.insert(10, 10, &vd, &pk_of, hash_at, &Default::default()).is_ok());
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
        buf.insert(8, 7, &dead, &pk_of, hash_at, &Default::default()).expect("insert dead");
        let fresh = mk_vouch(&sk2, &pk2, [10; 32]);
        buf.insert(10, 10, &fresh, &pk_of, hash_at, &Default::default()).expect("insert fresh");
        assert_eq!(buf.len(), 2);
        // a third insert at tip=10: the h=7 entry is past its horizon
        // (7+2=9 < 10), so the prune inside insert makes room — no live
        // entry is evicted
        let third = mk_vouch(&sk1, &pk1, [10; 32]);
        buf.insert(10, 10, &third, &pk_of, hash_at, &Default::default()).expect("insert third");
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
        buf.insert(10, 10, &a, &pk_of, hash_at, &Default::default()).expect("insert A");
        // the view changes (reorg-shaped): h=10 now points elsewhere; vouch
        // B signs THAT block. Both were valid against a view this node held;
        // the buffer must keep both — no silent drop, adjudication is the
        // challenge protocol's job.
        let fork_hash = [0xAB; 32];
        *chain.height10.borrow_mut() = fork_hash;
        let b = mk_vouch(&sk1, &pk1, fork_hash);
        buf.insert(10, 10, &b, &pk_of, hash_at, &Default::default()).expect("insert B");
        assert_eq!(buf.len(), 2, "equivocal signatures: both entries stay");
    }

    /// The template selection contract — window membership,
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
        buf.insert(10, 10, &v1, &pk_of, hash_at, &Default::default()).expect("v1"); // byte order must outrank insertion order
        let v2 = mk_vouch(&sk1, &pk1, [10; 32]);
        buf.insert(10, 10, &v2, &pk_of, hash_at, &Default::default()).expect("v2");
        let (sk3, pk3) = keys::keypair_from_seed(&[0xC3u8; 32]);
        let v3 = mk_vouch(&sk3, &pk3, [9; 32]); // h-2 target at carrying 11
        buf.insert(10, 9, &v3, pk_of_one(&pk3), hash_at, &Default::default()).expect("v3");
        let (sk4, pk4) = keys::keypair_from_seed(&[0xC4u8; 32]);
        let v4 = mk_vouch(&sk4, &pk4, [7; 32]); // outside the window for h=11
        buf.insert(8, 7, &v4, pk_of_one(&pk4), hash_at, &Default::default()).expect("v4"); // carriable only at carrying 9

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
        buf.insert(10, 9, &v5, &pk_of, hash_at, &Default::default()).expect("v5");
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
            buf2.insert(10, 10, &v, pk_of_this, hash_at, &Default::default()).expect("seeded");
        }
        let sel = buf2.select_for_carrying(11);
        assert_eq!(sel.len(), MAX_VOUCHES, "the count cap is the bound");
        assert!(sel.len() * VOUCH_WIRE_BYTES <= VOUCH_BUDGET_BYTES);
    }

    /// Selection is REPRODUCIBLE — an equivocating signer (same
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
        buf.insert(10, 10, &a, &pk_of, hash_at, &Default::default()).expect("insert A");
        let fork_hash = [0x00; 32]; // lexicographically SMALLER than [10;32]
        *chain.height10.borrow_mut() = fork_hash;
        let b = mk_vouch(&sk1, &pk1, fork_hash);
        buf.insert(10, 10, &b, &pk_of, hash_at, &Default::default()).expect("insert B");
        assert_eq!(buf.len(), 2, "equivocal pair stays");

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
