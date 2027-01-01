//! tnet-core — shared skeleton of testnet v0 (block definitions / canonical KV-LF
//! serialization / cheap-layer validation / coinbase 70/30 D3 remainder clause /
//! D4-lite retarget / ledger rows).
//! Domain strings and decision semantics = pow2-pcg64::prims (ported from mine_8b.rs);
//! this crate only orchestrates the chain, with zero new cryptographic semantics.
//! The pre-registered design charter this crate was built against is not part of this repository.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
/// Fork choice: sum-of-work selection, reorg planning, tx requeue.
pub mod fork_choice;
pub mod keys;
pub mod ledger_vldg;
pub mod stake;
/// Committee SELECTION for the vouch confidence policy: a pure
/// client/relay strategy — never a consensus rule; see the module docs.
pub mod committee;
/// On-chain governance of the economic parameters: pure functions,
/// activation-gated dead code until a height is set; see the module docs for
/// the red-line-1 governable-set statement.
pub mod gov;
/// Ordering-seat rotation: the equal-weight designation draw, the typed
/// producer-rule door, the static eligibility gate, the penalty ladder, the
/// mempool-dump merge, and the dial-orientation validation — pure
/// consensus faces, no node types; see the module docs.
pub mod rotation;
/// v0.3 native consensus state: bytes-native state machine + native state root.
pub mod state_v03;
pub mod tx;
/// Block v0.3 genesis face (DRAFT — the byte face is NOT frozen; the
/// state machine (escrow/seal logic) is the durable part.)
pub mod v03;
pub mod wire;
pub mod wire_bin;

pub const GENESIS_PREV: [u8; 32] = [0u8; 32];
pub const MAGIC: &str = "VIDI-TESTNET-v0.1";
/// v0.3 chain MAGIC (protocol/tooling level; frozen v0.1 MAGIC above must stay for
/// live-chain replay).
pub const MAGIC_V03: &str = "VIDI-TESTNET-v0.3";
pub const VERSION: u64 = 2;
pub const START_BITS: u32 = 4;
pub const BITS_MIN: u32 = 2;
pub const BITS_MAX: u32 = 24;
pub const EPOCH_BLOCKS: u64 = 10;
pub const TARGET_BLOCK_S: u64 = 60;
pub const REWARD_ATOMS: u64 = 500_000_000_000; // 500 tVIDI (1 tVIDI = 10^9 atoms) — FROZEN v0.2 audit path
pub const VOCAB: u64 = 151936;
pub const SEQ: usize = 384;
pub const N_NEW: usize = 4;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Unit {
    pub seed: String, // hex64
    pub nonce: u64,
    pub prompt_sha: String,    // hex64 (sha256 of the prompt as 384 x i64 LE)
    pub toks: Vec<i64>,        // 4 tokens
    pub logits_digest: String, // hex64
    pub pow_digest: String,    // hex64
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Block {
    pub height: u64,  // >= 1; block 1's prev = GENESIS_PREV
    pub prev: String, // hex64
    pub ts: u64,      // unix seconds
    pub bits: u32,
    pub unit: Unit,
    pub miner: String, // hex64 = miner address (vidi1..., derived from miner_pk)
    pub coinbase_miner: u64, // atoms
    pub coinbase_stake: u64, // atoms
    // ---- v0.1 (signatures + staking tx layer) ----
    #[serde(default)]
    pub txs: Vec<crate::tx::Tx>, // in-block transactions (applied in order)
    #[serde(default)]
    pub tx_root: String, // hex64
    #[serde(default, with = "crate::wire::hex_or_b64")]
    pub miner_pk: String, // internal hex, 2592B miner public key (base64 on the wire, see wire)
    #[serde(default, with = "crate::wire::hex_or_b64")]
    pub sig: String, // internal hex, 4627B miner signature (base64 on the wire, see wire)
}

/// The single hex decoder for the whole fleet (unified 2026-12-24: the
/// former lib.rs/stake.rs/tx.rs triplet now delegates here; tx::hex_to_bytes
/// and stake::hex_to_bytes are pub-use aliases of this function).
///
/// Result-based hex decoding (hardened 2026-11-16: invalid hex on peer input is
/// always fail-closed, never a panic — in-block prev/miner/seed/pk/sig all go through
/// this path). Even-BYTE multibyte input once panicked at the byte slice
/// ("byte index 2 is not a char boundary"); the ASCII precheck and per-digit
/// validation over raw bytes (no str slicing at all) keep every invalid
/// shape a typed Err. Acceptance of valid hex — uppercase or lowercase,
/// exactly as `from_str_radix(_, 16)` behaved — is unchanged; "" still maps
/// to an empty vec.
///
/// Input ceiling: 1 MiB, matched to the node's RPC line cap — far above
/// every legitimate face (the largest known is an ML-DSA-87 signature at
/// ~9.3 KiB of hex), and it bounds the output allocation of a pathological
/// input instead of echoing the caller's carelessness. A caller needing
/// more must justify it against this bound.
pub const HEX_MAX_INPUT: usize = 1_048_576;

pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    if !s.is_ascii() {
        return Err("hex must be ASCII".into());
    }
    if s.len() > HEX_MAX_INPUT {
        return Err(format!(
            "hex input {}B exceeds the {HEX_MAX_INPUT}B cap",
            s.len()
        ));
    }
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    fn half(b: u8) -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("invalid hex digit {:?}", b as char)),
        }
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        out.push(half(pair[0])? << 4 | half(pair[1])?);
    }
    Ok(out)
}

/// The single hex encoder for the whole fleet (unified 2026-12-24: the
/// former tx::hex / stake::hex / bytes_hex / tnet-node snapshot.rs and
/// verify_registry.rs hex_encode / bench-cpu hex_encode copies now all
/// delegate here). Lowercase hex, byte-for-byte identical output across
/// every former copy.
pub fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Canonical KV-LF serialization (line-based semantics; block hash =
/// sha256 of this string's UTF-8 bytes).
/// Field order defines hash coverage — coinbase and unit contents are all included.
pub fn canonical_block_string_inner(b: &Block, include_sig: bool) -> String {
    let toks_s = b
        .unit
        .toks
        .iter()
        .map(std::string::ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut s = format!(
        "{MAGIC}
         version {VERSION}
         scheme {}
         height {}
         prev {}
         ts {}
         bits {}
         seed {}
         nonce {}
         prompt_sha {}
         toks {toks_s}
         logits_digest {}
         pow_digest {}
         miner {}
         miner_pk {}
         coinbase_miner {}
         coinbase_stake {}
         tx_root {}
         txs {}
",
        crate::keys::SCHEME_HEX,
        b.height,
        b.prev,
        b.ts,
        b.bits,
        b.unit.seed,
        b.unit.nonce,
        b.unit.prompt_sha,
        b.unit.logits_digest,
        b.unit.pow_digest,
        b.miner,
        b.miner_pk,
        b.coinbase_miner,
        b.coinbase_stake,
        b.tx_root,
        b.txs.len(),
    );
    for t in &b.txs {
        s += &crate::tx::tx_id(t);
        s += "
";
    }
    if include_sig {
        s += &format!(
            "sig {}
",
            b.sig
        );
    }
    s
}
pub fn canonical_block_string(b: &Block) -> String {
    canonical_block_string_inner(b, true)
}

pub fn canonical_block_without_sig(b: &Block) -> String {
    canonical_block_string_inner(b, false)
}

pub fn block_hash(b: &Block) -> [u8; 32] {
    Sha256::digest(canonical_block_string(b).as_bytes()).into()
}

pub fn block_hash_hex(b: &Block) -> String {
    hex_encode(&block_hash(b))
}

/// coinbase 70/30 (never to developers — protocol invariant; integer atoms). D3 remainder clause: if the 7/10 split
/// leaves a remainder r > 0, it is assigned alternately by block-height parity
/// (even height -> miner, odd height -> staking). With v0's fixed 500e9 reward r = 0,
/// so the clause stays dormant; it is implemented and publicly computable.
pub fn coinbase_split(total: u64, height: u64) -> (u64, u64) {
    let miner_share = total * 7 / 10;
    let stake_share = total * 3 / 10;
    let r = total - miner_share - stake_share;
    if r == 0 {
        (miner_share, stake_share)
    } else if height.is_multiple_of(2) {
        (miner_share + r, stake_share)
    } else {
        (miner_share, stake_share + r)
    }
}

/// D4-lite retarget: every 10 blocks, an all-integer three-way ±4-bit
/// adjustment against the measured block span versus 600s, clamped to [2, BITS_MAX].
/// `ts_of` = on-chain lookup of historical block timestamps (no block exists at
/// genesis; epoch 1 starts from 0). Returns **the bits to use at block height h**
/// (applied one by one at epoch completion boundaries e*10 < h).
///
/// v2 (2026-11-16, height-gated at h >= RETARGET2_HEIGHT):
/// measured pathologies = (1) a ±4-bit step spans a 16x hashrate equivalent -> sawtooth;
/// (2) the 10-block window is always in-band -> never adjusts;
/// (3) at hex granularity, bits < 4 has hit probability 1 -> floor attractor (block time
/// degenerates to a deterministic single-unit value; measured on reference hardware:
/// bits=2 pinned 20/20 blocks at 33.0-34.0s). A simulation of the rule
/// (sim_retarget_v2.py — the generator script is not part of this repository),
/// across three hardware scenarios (a 12 GB GPU solo, two 12 GB GPUs, a 24 GB GPU), settled on:
/// bit-granularity target + 30-block window + ±1 bit + thresholds [0.75, 1.5]x ideal
/// (1800s) + clamp [1, BITS_MAX] — all converge to a 40-66s median, no floor, no sawtooth;
/// the same simulation reproduces every measured v1 pathology (self-check).
/// Bit-granularity semantics: see [`validate::check_target_v2`]; prims::check_target is
/// frozen untouched (covered by its own KAT).
pub const RETARGET2_HEIGHT: u64 = 1000;
pub const EPOCH2_BLOCKS: u64 = 30;
pub const EPOCH2_IDEAL_S: u64 = EPOCH2_BLOCKS * TARGET_BLOCK_S; // 1800

pub fn bits_for_height<F: Fn(u64) -> u64>(h: u64, ts_of: F) -> u32 {
    let mut bits = START_BITS as i32;
    // v1 segment: 10-block epochs, up to RETARGET2_HEIGHT inclusive — bit-identical with historical replay
    let mut e = EPOCH_BLOCKS;
    while h > e && e <= RETARGET2_HEIGHT {
        let el = ts_of(e).saturating_sub(if e == EPOCH_BLOCKS {
            0
        } else {
            ts_of(e - EPOCH_BLOCKS)
        });
        let adj: i32 = if el < 300 {
            4
        } else if el > 1200 {
            -4
        } else {
            0
        };
        bits = (bits + adj).clamp(BITS_MIN as i32, BITS_MAX as i32);
        e += EPOCH_BLOCKS;
    }
    // v2 segment: 30-block epochs anchored at RETARGET2_HEIGHT, ±1 bit, clamp [1, BITS_MAX]
    if h > RETARGET2_HEIGHT {
        let mut e2 = RETARGET2_HEIGHT + EPOCH2_BLOCKS;
        while h > e2 {
            let el = ts_of(e2).saturating_sub(ts_of(e2 - EPOCH2_BLOCKS));
            let adj: i32 = if el < EPOCH2_IDEAL_S * 3 / 4 {
                1
            } else if el > EPOCH2_IDEAL_S * 3 / 2 {
                -1
            } else {
                0
            };
            bits = (bits + adj).clamp(1, BITS_MAX as i32);
            e2 += EPOCH2_BLOCKS;
        }
    }
    bits as u32
}

/// Cheap-layer validation (CPU, mandatory per block on the node; the GPU full-recompute
/// layer is orchestrated by the node and executed by the local miner).
/// Input expected_bits = bits_for_height(height, chain).
/// Depends on pow2 (PCG64 prompt recompute) and prims (pow_seed/fx_digest/check_target).
///
/// FROZEN AUDIT SURFACE (v0.2 dev-binary retirement, 2026-11-20): the
/// v0.2 dev node was retired; this
/// module (with `stake` and the flat v0.2 constants) stays for the frozen
/// v0.2 chain tooling — vidi-verify replays ledgers through `cheap`,
/// vidi-scan audits the 70/30 constants, and vidi-mine's decision ring uses
/// `check_target_v2`. Values never change (bit-exact replay).
pub mod validate {
    use super::*;
    use crate::keys;
    use crate::stake::StakeState;
    use pow2_pcg64::prims::{
        check_target, fx_digest, pow_seed_with_domain, DigestArray, DOM_FX_TEST, DOM_SEED_TEST,
    };
    use pow2_pcg64::prompt_from_seed;

    pub fn prompt_sha_of(seed_hex: &str) -> Result<String, String> {
        let sb = hex_to_bytes(seed_hex)?;
        if sb.len() != 32 {
            return Err("seed length is not 32B".into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&sb);
        let toks = prompt_from_seed(&arr, VOCAB, SEQ);
        let mut h = Sha256::new();
        for t in &toks {
            h.update(t.to_le_bytes());
        }
        Ok(hex_encode(&h.finalize()))
    }

    /// pow_digest formula consistency: fx.digest(toks, tag="vidi/mainnet/v0/pow/v1|"+logits_digest)
    pub fn pow_digest_of(toks: &[i64], logits_digest: &str) -> String {
        let le: Vec<u8> = toks.iter().flat_map(|t| t.to_le_bytes()).collect();
        let tag = format!("vidi/mainnet/v0/pow/v1|{logits_digest}");
        fx_digest(
            DOM_FX_TEST,
            tag.as_bytes(),
            &[DigestArray {
                dtype: "int64",
                shape: "(4,)",
                bytes: &le,
            }],
        )
    }

    /// Bit-granularity target (v2, h >= RETARGET2_HEIGHT): digest leading-zero **bit**
    /// count >= target_bits.
    /// Each bit = 2x difficulty (hex rule = x16 per 4 bits -> 16x jumps and a guaranteed
    /// floor at bits < 4, retro §1.1).
    /// KAT: vectors/tnet-core/check_target_v2_kat.txt (committed; the
    /// generator script is not part of this repository).
    pub fn check_target_v2(digest_hex: &str, target_bits: usize) -> bool {
        let mut remaining = target_bits as i32;
        for c in digest_hex.chars() {
            let Some(v) = c.to_digit(16) else {
                return false;
            };
            if v == 0 {
                remaining -= 4;
                if remaining <= 0 {
                    return true;
                }
            } else {
                // leading zeros within the nibble: v in 1..15 has u32 leading zeros 28..31 -> subtract 28 to get 0..3
                let nib = v.leading_zeros() as i32 - 28;
                return nib >= remaining;
            }
        }
        remaining <= 0
    }

    /// Hex decoding (peer input never panics — hardened 2026-11-16: everything goes
    /// through Result fail-closed).
    fn unhex_res(s: &str) -> Result<Vec<u8>, String> {
        hex_to_bytes(s)
    }

    pub fn pow_seed_test(
        prev: &str,
        miner: &str,
        nonce: u64,
        height: u64,
    ) -> Result<String, String> {
        let pb = hex_to_bytes(prev)?;
        let mb = hex_to_bytes(miner)?;
        if pb.len() != 32 || mb.len() != 32 {
            return Err("prev/miner length is not 32B".into());
        }
        let seed = pow_seed_with_domain(DOM_SEED_TEST, &pb, &mb, nonce, height, &[0u8; 32]);
        Ok(hex_encode(&seed))
    }

    /// Full cheap-layer check. `tip_prev`/`tip_height`/`tip_ts` = the current chain tip
    /// (genesis: h=0, prev=GENESIS_PREV, ts=0). `now_s` = unix seconds at validation time.
    pub fn cheap(
        b: &Block,
        tip_height: u64,
        tip_prev_hex: &str,
        tip_ts: u64,
        expected_bits: u32,
        now_s: u64,
        state: &StakeState,
    ) -> Result<StakeState, String> {
        if b.height != tip_height + 1 {
            return Err(format!(
                "height discontinuity: {} vs tip {}",
                b.height, tip_height
            ));
        }
        if b.height == 1 {
            if b.prev != hex_encode(&GENESIS_PREV) {
                return Err("block1 prev != genesis".into());
            }
        } else if b.prev != tip_prev_hex {
            return Err("prev != tip hash".into());
        }
        if b.bits != expected_bits {
            return Err(format!("bits {} != scheduled {}", b.bits, expected_bits));
        }
        if b.ts <= tip_ts {
            return Err(format!("ts {} <= tip ts {tip_ts}", b.ts));
        }
        if b.ts > now_s + 300 {
            return Err("ts in the future by >300s".into());
        }
        // structure
        if hex_to_bytes(&b.miner)
            .map_err(|e| format!("miner: {e}"))?
            .len()
            != 32
        {
            return Err("miner is not 32B".into());
        }
        if b.unit.toks.len() != N_NEW {
            return Err(format!("toks count {} != 4", b.unit.toks.len()));
        }
        if b.unit.toks.iter().any(|&t| t < 0 || (t as u64) >= VOCAB) {
            return Err("toks out of range".into());
        }
        if hex_to_bytes(&b.unit.seed)
            .map_err(|e| format!("seed: {e}"))?
            .len()
            != 32
        {
            return Err("seed is not 32B".into());
        }
        // 1. seed recompute
        let seed_calc = pow_seed_test(&b.prev, &b.miner, b.unit.nonce, b.height)?;
        if seed_calc != b.unit.seed {
            return Err("seed recompute mismatch".into());
        }
        // 2. prompt sha recompute (pow2 PCG64, core of the CPU cheap layer)
        let psha = prompt_sha_of(&b.unit.seed)?;
        if psha != b.unit.prompt_sha {
            return Err("prompt_sha recompute mismatch".into());
        }
        // 3. pow_digest formula consistency
        let pd = pow_digest_of(&b.unit.toks, &b.unit.logits_digest);
        if pd != b.unit.pow_digest {
            return Err("pow_digest formula mismatch".into());
        }
        // 4. target (height-gated: h >= RETARGET2_HEIGHT uses the bit-granularity v2 rule,
        //    otherwise the historical hex rule; both branches share origin and gate with the
        //    miner hit check)
        let hit = if b.height >= RETARGET2_HEIGHT {
            check_target_v2(&b.unit.pow_digest, b.bits as usize)
        } else {
            check_target(&b.unit.pow_digest, b.bits as usize)
        };
        if !hit {
            return Err("check_target miss".into());
        }
        // 5. coinbase
        let (cm, cs) = coinbase_split(REWARD_ATOMS, b.height);
        if b.coinbase_miner != cm || b.coinbase_stake != cs {
            return Err(format!(
                "coinbase mismatch: got {}/{} want {cm}/{cs}",
                b.coinbase_miner, b.coinbase_stake
            ));
        }
        // 6. miner signature (v0.2, ML-DSA-87): miner_pk -> identity binding + verify
        //    over the canonical no-sig string (which carries the `scheme` binding line);
        //    miner field = sha256(pk)[..32] hex (pow_seed identity),
        //    balance accounting uses addr(pk) (vidi1 address v2).
        //    Expected pk/sig lengths derive from the preimage's scheme line —
        //    fail-closed on unknown scheme before the crypto layer.
        let pk_bytes = unhex_res(&b.miner_pk)?;
        let scheme = crate::keys::scheme_of(&canonical_block_without_sig(b))?;
        let (want_pk, want_sig) = crate::keys::scheme_lens(&scheme)?;
        if pk_bytes.len() != want_pk {
            return Err(format!(
                "miner_pk length {} != scheme-derived {want_pk}B",
                pk_bytes.len()
            ));
        }
        let sig_bytes = unhex_res(&b.sig)?;
        if sig_bytes.len() != want_sig {
            return Err(format!(
                "miner sig length {} != scheme-derived {want_sig}B",
                sig_bytes.len()
            ));
        }
        let pk_sha32: String = {
            let h = Sha256::digest(&pk_bytes);
            h.iter().take(32).map(|x| format!("{x:02x}")).collect()
        };
        if pk_sha32 != b.miner {
            return Err("miner field != sha256(miner_pk)[..32] (identity binding mismatch)".into());
        }
        let miner_balance_addr = keys::addr_of_pk(&pk_bytes);
        // frozen v0.2 block signatures verify under the FROZEN context:
        // this whole cheap-layer path replays the paused chain.
        if !keys::verify_v02(
            &pk_bytes,
            canonical_block_without_sig(b).as_bytes(),
            &sig_bytes,
        ) {
            return Err("miner signature verification failed".into());
        }
        // 7. tx_root consistency. The acceptance path uses the CHECKED
        // tx id — a malformed sig hex is a typed refusal here, never a
        // silently empty-sig id feeding the root comparison.
        let ids: Vec<String> = b
            .txs
            .iter()
            .map(crate::tx::tx_id_checked)
            .collect::<Result<Vec<_>, String>>()?;
        if stake::tx_root(&ids) != b.tx_root {
            return Err("tx_root mismatch".into());
        }
        // 8. tx signatures + state transition (advance a clone; return the new state on success)
        let mut new_state = state.clone();
        for t in &b.txs {
            crate::tx::verify_tx_sig(t)?;
        }
        new_state
            .advance(
                b.height,
                &miner_balance_addr,
                b.coinbase_miner,
                b.coinbase_stake,
                &b.txs,
            )
            .map_err(|e| format!("tx state transition failed: {e}"))?;
        Ok(new_state)
    }
}

// v0.2 dev-node retirement (2026-11-20): `LedgerRow`, `GossipMsg`,
// `NodeRpcReq`, `NodeRpcResp`, `MinerVerifyReq` and `MinerVerifyResp` were
// removed — their only consumer in the whole tree was the retired
// `vidid-test` dev binary.
// The v0.2 faces that FROZEN-CHAIN tooling still replays stay untouched:
// `Block` (vidi-index, vidi-verify), `tx` (canonical_preimage — vidi-index,
// vidi-sdk, wire.rs; the `vidi/test/v0.1/tx/v1` domain string is a frozen
// audit specimen), `stake`/`validate` (vidi-verify, vidi-scan, vidi-mine),
// `wire` (v0.2 base64 frames), and the flat v0.2 constants (vidi-scan).

#[cfg(test)]
mod tests {
    use super::validate::{check_target_v2, pow_digest_of, prompt_sha_of};
    use super::{SEQ, VOCAB};
    use sha2::{Digest, Sha256};

    /// The v0.2 flat-reward constants must keep expressing the
    /// 70/30 split across their two files — lib.rs carries the flat reward,
    /// stake.rs carries the staker share, and the pair is only coherent as
    /// 70/30. A one-sided retune of either value trips here (these constants
    /// replay on the paused v0.2 chain).
    #[test]
    fn flat_v02_reward_constants_still_split_7030() {
        assert_eq!(crate::stake::STAKE_PER_BLOCK * 10, super::REWARD_ATOMS * 3);
    }

    /// Alignment pin: the NODE-side cheap-layer derivations
    /// (`prompt_sha_of`, `pow_digest_of`) must be BYTE-IDENTICAL to the
    /// MINER's v0.3 construction face (mine_8b_net.rs fills the unit with
    /// prompt_from_seed(seed, 151936, 384) -> sha256(toks LE) for
    /// prompt_sha, and the hand-rolled fx preimage
    /// "vidi/mainnet/v0/fx/v1|" || "vidi/mainnet/v0/pow/v1|{ld}" || "|int64|(4,)|"
    /// || toks_le || ";" for pow_digest). The acceptance-path bindings are
    /// only sound if these agree — this test is the alignment evidence.
    #[test]
    fn node_derivations_align_with_the_miner_construction_face() {
        let seed_hex = "11".repeat(32);
        // prompt_sha: both sides hash the SAME prompt tokens (prompt_from_seed
        // with the pinned VOCAB=151936 / SEQ=384) as little-endian i64s.
        let via_node = prompt_sha_of(&seed_hex).expect("prompt_sha_of");
        let seed: [u8; 32] = {
            let mut a = [0u8; 32];
            for i in 0..32 {
                a[i] = u8::from_str_radix(&seed_hex[i * 2..i * 2 + 2], 16).unwrap();
            }
            a
        };
        let prompt = pow2_pcg64::prompt_from_seed(&seed, VOCAB, SEQ);
        let mut hh = Sha256::new();
        for t in &prompt {
            hh.update(t.to_le_bytes());
        }
        let via_miner: String = hh.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(via_node, via_miner, "prompt_sha faces must be byte-identical");

        // pow_digest: the node-side fx_digest call vs the miner's hand-rolled
        // preimage over the same (toks, logits_digest).
        let toks = vec![7i64, 151_935, 42, 0];
        let ld = "ab".repeat(32);
        let via_node_pd = pow_digest_of(&toks, &ld);
        let mut hh = Sha256::new();
        hh.update(b"vidi/mainnet/v0/fx/v1|");
        hh.update(format!("vidi/mainnet/v0/pow/v1|{ld}").as_bytes());
        hh.update(b"|");
        hh.update(b"int64");
        hh.update(b"|");
        hh.update(b"(4,)");
        hh.update(b"|");
        for t in &toks {
            hh.update(t.to_le_bytes());
        }
        hh.update(b";");
        let via_miner_pd: String = hh.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            via_node_pd, via_miner_pd,
            "pow_digest faces must be byte-identical"
        );
    }

    /// Bit-granularity target KAT (990 lines; the generator script is not
    /// part of this repository; any change to the committed file fails this reconciliation).
    #[test]
    fn check_target_v2_kat() {
        let kat = include_str!("../../../vectors/tnet-core/check_target_v2_kat.txt");
        let mut n = 0usize;
        for line in kat.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let mut it = line.split('\t');
            let hexs = it.next().unwrap();
            let bits: usize = it.next().unwrap().parse().unwrap();
            let exp: u8 = it.next().unwrap().parse().unwrap();
            assert_eq!(
                check_target_v2(hexs, bits) as u8,
                exp,
                "KAT mismatch: {hexs} bits={bits}"
            );
            n += 1;
        }
        assert_eq!(n, 990, "unexpected KAT line count");
    }

    /// v1<->v2 height-gate regression: known measured v1 samples + an alternating-epoch
    /// constructed table (+4/-4 alternate and cancel -> bits=4 at h=1000) + three
    /// consecutive v2 epochs (+1/0/-1).
    #[test]
    fn bits_for_height_v1_v2_gate() {
        // v1 measured regression (h=11: fast -> +4; slow -> -4; in-band unchanged)
        let fast: Vec<u64> = (0..=12).map(|i| i * 20).collect();
        let slow: Vec<u64> = (0..=12).map(|i| i * 400).collect();
        let band: Vec<u64> = (0..=12).map(|i| i * 100).collect();
        let tf = |h: u64| fast[h as usize];
        let tslow = |h: u64| slow[h as usize];
        let tb = |h: u64| band[h as usize];
        assert_eq!(super::bits_for_height(10, tf), 4);
        assert_eq!(super::bits_for_height(11, tf), 8);
        assert_eq!(super::bits_for_height(11, tslow), 2);
        assert_eq!(super::bits_for_height(11, tb), 4);
        // constructed table: odd epochs el=100s (+4), even epochs el=1900s (-4) -> each pair cancels;
        // 100 epochs at h=1000 -> bits=4; the v2 range anchors at h=1000.
        let ts = |h: u64| -> u64 {
            if h == 0 {
                0
            } else if h == 1030 {
                101000 // epoch1: el = 101000-100000 = 1000s < 1350 -> +1
            } else if h == 1060 {
                103000 // epoch2: el = 2000s in [1350,2700] -> 0
            } else if h == 1090 {
                106000 // epoch3: el = 3000s > 2700 -> -1
            } else if h > 1000 && h < 1030 {
                100000
            } else if h.is_multiple_of(20) {
                (h / 20) * 2000
            } else {
                (h / 20) * 2000 + 100
            }
        };
        assert_eq!(
            super::bits_for_height(1000, ts),
            8,
            "h=1000 settles only the first 99 epochs (the last one +4)"
        );
        assert_eq!(
            super::bits_for_height(1030, ts),
            4,
            "h>1000 settles all 100 epochs first -> 4; epoch1 unsettled, no adjustment"
        );
        assert_eq!(super::bits_for_height(1031, ts), 5, "epoch1 el=1000 -> +1");
        assert_eq!(super::bits_for_height(1060, ts), 5);
        assert_eq!(
            super::bits_for_height(1061, ts),
            5,
            "epoch2 in-band -> unchanged"
        );
        assert_eq!(super::bits_for_height(1090, ts), 5);
        assert_eq!(super::bits_for_height(1091, ts), 4, "epoch3 el=3000 -> -1");
    }

    /// Difficulty bounds: the v1 segment clamps at BITS_MAX (user-authorized
    /// 16 -> 24, 2026-11-29); a fast epoch adds 4 bits, so six epochs from
    /// START_BITS=4 must land exactly on the ceiling.
    #[test]
    fn bits_clamp_upper_is_bits_max() {
        let fast = |h: u64| h; // every 10-block epoch spans 10s -> +4 bits
        assert_eq!(super::bits_for_height(60, fast), super::BITS_MAX);
        assert_eq!(super::bits_for_height(70, fast), super::BITS_MAX);
        // and the lower bound is unchanged
        let slow = |h: u64| h * 10_000;
        assert_eq!(super::bits_for_height(20, slow), super::BITS_MIN);
    }
}
