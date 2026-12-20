// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! The bounded, ADMISSION-CHECKED seal receive pool behind the `{"seal"}`
//! RPC (v0.4.0 escrow auto-claim, dormant composition: the transport face
//! only — the template merge consumes the pool, acceptance never does).
//!
//! Rules (each fail-closed):
//! 1. checked BEFORE stored — the admission gate in the node binary
//!    (`seal_admit_locked`: decode, range/count/span shapes, tip sanity,
//!    window producibility, ML-DSA-87 signature over the core face) runs
//!    before an entry exists; the pool itself is a dumb bounded container
//!    and its merge consumer STILL re-decodes and re-proves every face,
//!    trusting nothing about stored state.
//! 2. deduplicated on the core seal_id (sha256 over the canonical seal
//!    face) — a re-submitted face answers idempotent success, never a
//!    second entry.
//! 3. expiry: an escrow entry at height eh burns at block h when
//!    `h - eh > ESCROW_WINDOW` (the state_v03 burn sweep), so a seal whose
//!    covered range can no longer produce at the earliest height any
//!    future block could release it (`last_height + ESCROW_WINDOW < h`)
//!    is dead weight and is swept. Node-local hygiene only: acceptance
//!    never consults the pool, and a dropped seal is re-submittable.
//! 4. capacity: never unbounded — when full, the OLDEST entry (insertion
//!    order) is dropped. A memory-DoS guard, sized far above honest use:
//!    a block carries <= MAX_SEALS (4) seals and the escrow window is 64
//!    blocks, so honest live content is a handful of faces; 512 entries x
//!    ~7.3 KiB worst-case ML-DSA face is a ~3.7 MiB hard ceiling.
//! 5. TRANSPORT state only — never consensus state, never in the state
//!    root, never persisted: a restart (and a reorg rebuild) starts the
//!    pool empty; miners re-submit, the same discipline as the vouch
//!    receive buffer.

use std::collections::{HashSet, VecDeque};
use tnet_core::v03::ESCROW_WINDOW;

/// Hard pool cap (memory-DoS guard, rule 4): 512 entries — 128 blocks'
/// worth of a full MAX_SEALS seal set — against a window of 64 blocks of
/// honest live seals. Deliberately the same order of guard as the mempool
/// and vouch receive caps: cap the spam, never shape consensus.
pub const SEAL_POOL_CAP: usize = 512;

/// One pooled seal: the core seal_id (dedupe key), the exact wire face as
/// submitted (decode-on-demand — the merge consumer re-decodes
/// defensively rather than trusting stored state), and the seal's claimed
/// last covered height (the expiry key).
pub struct SealPoolEntry {
    pub id: [u8; 32],
    pub face: Vec<u8>,
    pub last_height: u64,
}

pub struct SealPool {
    entries: VecDeque<SealPoolEntry>,
    ids: HashSet<[u8; 32]>,
    pub cap: usize,
}

impl Default for SealPool {
    fn default() -> Self {
        SealPool {
            entries: VecDeque::new(),
            ids: HashSet::new(),
            cap: SEAL_POOL_CAP,
        }
    }
}

impl SealPool {
    /// Explicit limits (tests use small caps; the node uses [`Default`]).
    // dead_code in the bin target only: the unit tests consume it; nothing
    // on the bin path reads it yet (same posture as VouchBuffer::with_limits).
    #[allow(dead_code)]
    pub fn with_limits(cap: usize) -> Self {
        SealPool {
            entries: VecDeque::new(),
            ids: HashSet::new(),
            cap,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(&self, id: &[u8; 32]) -> bool {
        self.ids.contains(id)
    }

    /// The producibility face (rule 3): an escrow entry at height eh
    /// survives block h while `h - eh <= ESCROW_WINDOW`; a seal is
    /// producible at h iff its LAST covered entry survives, i.e. iff
    /// `last_height + ESCROW_WINDOW >= h`. Overflowing height arithmetic
    /// answers false (fail-closed — an overflowing claimed height is
    /// bogus, never admissible).
    pub fn producible(last_height: u64, h: u64) -> bool {
        last_height
            .checked_add(ESCROW_WINDOW)
            .map_or(false, |x| x >= h)
    }

    /// Sweep entries whose window can no longer produce at height `h`
    /// (rule 3). Returns the dropped count. Insertion order of the
    /// survivors is preserved.
    pub fn sweep(&mut self, h: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| Self::producible(e.last_height, h));
        let dropped = before - self.entries.len();
        if dropped > 0 {
            self.ids = self.entries.iter().map(|e| e.id).collect();
        }
        dropped
    }

    /// Insert a checked entry (rule 2 + 4): a duplicate id is a no-op
    /// (answers false — the caller acks idempotent success); at cap the
    /// OLDEST entry (front of the insertion order) is dropped first.
    /// Returns true when the entry is new.
    pub fn insert(&mut self, id: [u8; 32], face: Vec<u8>, last_height: u64) -> bool {
        if self.ids.contains(&id) {
            return false;
        }
        while self.entries.len() >= self.cap {
            if let Some(old) = self.entries.pop_front() {
                self.ids.remove(&old.id);
            }
        }
        self.ids.insert(id);
        self.entries.push_back(SealPoolEntry {
            id,
            face,
            last_height,
        });
        true
    }

    /// Remove one entry by id (merge-time defensive drops). True when it
    /// was present.
    pub fn remove(&mut self, id: &[u8; 32]) -> bool {
        if self.ids.remove(id) {
            self.entries.retain(|e| &e.id != id);
            true
        } else {
            false
        }
    }

    /// The candidate walk (insertion order — oldest first, the same order
    /// the cap evicts). The merge consumer decodes/proves each candidate
    /// itself; the pool never hands out mutable state.
    pub fn candidates(&self) -> impl Iterator<Item = &SealPoolEntry> {
        self.entries.iter()
    }
}
