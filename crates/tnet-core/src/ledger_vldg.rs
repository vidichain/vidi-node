// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
//! The v0.3 binary ledger record codec (VLDG) — ONE
//! implementation shared by the node (write + boot replay + conversion),
//! the independent auditor (`vidi-verify`), and the tests. The ledger is
//! append-only audit evidence: every historical block must stay
//! byte-retrievable through this face.
//!
//! Record layout (little-endian where wider than a byte):
//!
//! ```text
//! magic "VLDG" (4) | version u8 (1) | flags u8 (1) | face_len u64 (8)
//! hash 32B         | face bytes (face_len) | sha256(everything above) 32B
//! ```
//!
//! `flags` bit 0 = the honest gpu flag; every other bit must be zero
//! (fail-closed against future silent semantics). The checksum covers the
//! whole record prefix — a flipped bit anywhere dies at decode. The
//! legacy pre-binary row face (`{"hash":"..","face":"..","gpu":..}`
//! JSONL) is ALSO decoded here ([`decode_v03_jsonl_row`]): historical
//! archives must stay verifiable forever, and one format must have one
//! parser (the node itself never reads JSONL — conversion is one-time).

use sha2::{Digest, Sha256};

/// The record magic — a ledger that does not start with it is not a VLDG
/// ledger (the auditor refuses rather than guessing).
pub const LEDGER_MAGIC: [u8; 4] = *b"VLDG";
/// The record format version. A higher version in the wild means the file
/// was written by a newer writer — refuse, never guess.
pub const LEDGER_VERSION: u8 = 1;
/// magic + version + flags + len + hash + checksum.
pub const RECORD_FIXED: usize = 4 + 1 + 1 + 8 + 32 + 32;

/// One decoded ledger record: the block hash, the honest gpu flag, and the
/// face bytes. Full records carry the canonical `encode_block_v03` face
/// (audit evidence, byte-retrievable); HEAD-ONLY records (flag
/// bit 1) carry the standalone `encode_header_v03` face instead — the body
/// bytes were pruned, and the header is the block's full commitment (block
/// hash = sha256(header)), which makes the record self-verifying:
/// sha256(face) == hash, checked on every read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerRecord {
    pub hash: [u8; 32],
    pub gpu: bool,
    pub face: Vec<u8>,
    /// HEAD-ONLY flag (bit 1): the face is a bare header (body pruned), not a
    /// block face. Old binaries refuse the bit outright (fail-closed).
    pub head_only: bool,
}

/// Encode one ledger record. The checksum is `sha256` over the entire
/// record prefix (magic through the last face byte).
pub fn encode_record(hash: &[u8; 32], gpu: bool, face: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(RECORD_FIXED + face.len());
    b.extend_from_slice(&LEDGER_MAGIC);
    b.push(LEDGER_VERSION);
    b.push(if gpu { 1 } else { 0 });
    b.extend_from_slice(&(face.len() as u64).to_le_bytes());
    b.extend_from_slice(hash);
    b.extend_from_slice(face);
    let sum = Sha256::digest(&b);
    b.extend_from_slice(&sum);
    b
}

/// Encode one HEAD-ONLY ledger record: flag bit 1 set, the face is
/// the standalone header face (`encode_header_v03` bytes — no varint
/// prefix, no body_id). The caller passes the block hash; the codec stores
/// it verbatim and `decode_record` re-verifies sha256(face) == hash on
/// every read (for a head-only record that identity holds by construction:
/// block hash = sha256(header) and the face IS the header). The
/// full-record writer [`encode_record`] is byte-for-byte unchanged.
pub fn encode_record_head_only(hash: &[u8; 32], gpu: bool, header_face: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(RECORD_FIXED + header_face.len());
    b.extend_from_slice(&LEDGER_MAGIC);
    b.push(LEDGER_VERSION);
    b.push(0b10 | if gpu { 1 } else { 0 });
    b.extend_from_slice(&(header_face.len() as u64).to_le_bytes());
    b.extend_from_slice(hash);
    b.extend_from_slice(header_face);
    let sum = Sha256::digest(&b);
    b.extend_from_slice(&sum);
    b
}

/// Decode one record from the front of `buf`. Returns the record and the
/// total bytes it occupies so callers can walk a file record by record.
/// Every failure is typed-by-text and fail-closed: short buffer, wrong
/// magic, unknown version, unknown flag bits, truncated face or checksum,
/// checksum mismatch.
pub fn decode_record(buf: &[u8]) -> Result<(LedgerRecord, usize), String> {
    if buf.len() < RECORD_FIXED {
        return Err(format!(
            "record truncated: {0} B on disk < fixed prefix {RECORD_FIXED} B",
            buf.len()
        ));
    }
    if buf[0..4] != LEDGER_MAGIC {
        return Err(format!(
            "bad ledger record magic {:02x?} (expected VLDG)",
            &buf[0..4]
        ));
    }
    if buf[4] != LEDGER_VERSION {
        return Err(format!(
            "unsupported ledger record version {} (this reader knows {LEDGER_VERSION})",
            buf[4]
        ));
    }
    if buf[5] & !3 != 0 {
        return Err(format!("unknown ledger record flag bits: {:#04x}", buf[5]));
    }
    let face_len_raw = u64::from_le_bytes(buf[6..14].try_into().expect("len is 8 bytes"));
    // Bound the face before ANY arithmetic. A record's face
    // cannot be larger than the buffer it arrived in. Without this single
    // gate a forged face_len wraps three ways — the `RECORD_FIXED + face_len`
    // total, the `total - 32` checksum subtraction, and the `46 + face_len`
    // slice — each a panic after the checksum gate had already passed.
    let avail = buf.len() - RECORD_FIXED; // buf.len() >= RECORD_FIXED, checked above
    let face_len = usize::try_from(face_len_raw)
        .ok()
        .filter(|&n| n <= avail)
        .ok_or_else(|| {
            format!(
                "record truncated: face_len {face_len_raw} B exceeds the {avail} B available \
                 after the fixed prefix"
            )
        })?;
    let total = RECORD_FIXED
        .checked_add(face_len)
        .ok_or_else(|| "record length overflow".to_string())?;
    let body_end = total
        .checked_sub(32)
        .ok_or_else(|| "record length underflow".to_string())?;
    let body = &buf[..body_end];
    let expect = &buf[body_end..total];
    let got = Sha256::digest(body);
    if got.as_slice() != expect {
        return Err("record checksum mismatch (sha256 over record prefix)".into());
    }
    let hash: [u8; 32] = buf[14..46].try_into().expect("hash is 32 bytes");
    let face = buf
        .get(46..body_end)
        .ok_or_else(|| "record face slice out of bounds".to_string())?
        .to_vec();
    let head_only = buf[5] & 2 == 2;
    if head_only {
        // Head-only self-verification: the face is the bare header and
        // the hash field IS sha256(face) (block hash = sha256(header)) — the
        // strongest integrity check the format offers, done on every read.
        let got = Sha256::digest(&face);
        if got.as_slice() != hash {
            return Err(
                "head-only face/hash mismatch (sha256(header face) != record hash)".into(),
            );
        }
    }
    Ok((
        LedgerRecord {
            hash,
            gpu: buf[5] & 1 == 1,
            face,
            head_only,
        },
        total,
    ))
}

/// Encode a record back into the node's native JSONL line — the exact
/// inverse of [`decode_v03_jsonl_row`]: `{"face","gpu","hash"}` (serde_json
/// sorts object keys, so the byte face is canonical and stable). NOTE: the
/// historical master-relay rows (height/ts/unit/coinbase/miner_pk/sig)
/// are a DIFFERENT archive schema that carried no `face`; they are
/// reconstructed from a decoded block, not inverted from this encoder.
pub fn encode_v03_jsonl_row(rec: &LedgerRecord) -> String {
    serde_json::to_string(&serde_json::json!({
        "hash": crate::tx::hex(&rec.hash),
        "face": crate::tx::hex(&rec.face),
        "gpu": rec.gpu,
    }))
    .expect("ledger row serializes")
}

/// Decode the legacy pre-binary JSONL row (`{"hash":"<hex64>","face":"<hex>",
/// "gpu":<bool-optional>}`) into the same record shape. The auditor reads
/// pre-binary historical archives through this face forever; the node's
/// boot path never calls it (conversion is one-time, dual-read stays off
/// the node).
pub fn decode_v03_jsonl_row(line: &str) -> Result<LedgerRecord, String> {
    let v: serde_json::Value =
        serde_json::from_str(line).map_err(|e| format!("parse: {e}"))?;
    let hash_hex = v["hash"].as_str().ok_or("missing hash")?;
    let face_hex = v["face"].as_str().ok_or("missing face")?;
    let gpu = v["gpu"].as_bool().unwrap_or(false);
    let hash_b = crate::tx::hex_to_bytes(hash_hex).map_err(|e| format!("bad hash hex: {e}"))?;
    let hash: [u8; 32] = hash_b
        .as_slice()
        .try_into()
        .map_err(|_| format!("hash must be 32 bytes (64 hex), got {}", hash_b.len()))?;
    let face = crate::tx::hex_to_bytes(face_hex).map_err(|e| format!("bad face hex: {e}"))?;
    Ok(LedgerRecord {
        hash,
        gpu,
        face,
        head_only: false,
    })
}

/// Decode a record's face into a block and verify the record hash is the
/// block's own hash — the integrity check every ledger reader owes every
/// record (the codec alone proves the record is intact; this proves the
/// record is what it claims to be). A HEAD-ONLY record has no body
/// to decode: typed refusal, never a confusing parse failure.
pub fn decode_record_block(
    rec: &LedgerRecord,
) -> Result<crate::v03::BlockV03, String> {
    if rec.head_only {
        return Err(
            "head-only record carries no body (the face is a bare header; body bytes are pruned)"
                .into(),
        );
    }
    let block =
        crate::v03::decode_block_v03(&rec.face).map_err(|e| format!("decode failed: {e}"))?;
    let hash = crate::v03::block_hash_v03(&block)?;
    if hash != rec.hash {
        return Err("hash mismatch".into());
    }
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (LedgerRecord, Vec<u8>) {
        let face = vec![7u8; 100];
        let rec = LedgerRecord {
            hash: [0xAB; 32],
            gpu: true,
            face: face.clone(),
            head_only: false,
        };
        let bytes = encode_record(&rec.hash, rec.gpu, &face);
        (rec, bytes)
    }

    #[test]
    fn record_roundtrip_and_fixed_size() {
        let (rec, bytes) = sample();
        assert_eq!(bytes.len(), RECORD_FIXED + 100);
        let (back, used) = decode_record(&bytes).unwrap();
        assert_eq!(back, rec);
        assert_eq!(used, bytes.len(), "one record consumes the whole buffer");
        // gpu=false rides as flag bit 0 clear
        let b2 = encode_record(&rec.hash, false, &rec.face);
        assert_eq!(b2[5], 0);
         
         // keep: on failure the assert prints the offending value — its own evidence
        assert!(!decode_record(&b2).unwrap().0.gpu);
    }

    #[test]
    fn record_rejections_are_typed_and_fail_closed() {
        let (_, bytes) = sample();
        // wrong magic
        let mut bad = bytes.clone();
        bad[0] = b'X';
        assert!(decode_record(&bad).unwrap_err().contains("magic"));
        // unknown version
        let mut bad = bytes.clone();
        bad[4] = 2;
        assert!(decode_record(&bad).unwrap_err().contains("version"));
        // unknown flag bits
        let mut bad = bytes.clone();
        bad[5] = 0xFE;
        assert!(decode_record(&bad).unwrap_err().contains("flag"));
        // checksum flip (last byte)
        let mut bad = bytes.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(decode_record(&bad).unwrap_err().contains("checksum"));
        // a flipped FACE bit must also die (checksum covers the face)
        let mut bad = bytes.clone();
        bad[RECORD_FIXED] ^= 1;
        assert!(decode_record(&bad).unwrap_err().contains("checksum"));
        // truncated face / truncated prefix
        let (rec, bytes) = sample();
        assert!(decode_record(&bytes[..bytes.len() - 1])
            .unwrap_err()
            .contains("truncated"));
        assert!(decode_record(&bytes[..10]).unwrap_err().contains("truncated"));
        let _ = rec;
    }

    #[test]
    fn forged_face_len_is_typed_not_a_panic() {
        // A checksum-valid record whose length field claims
        // more than the buffer holds. The old code wrapped the total
        // (RECORD_FIXED + face_len), the total-32 subtraction and the
        // 46+face_len slice — three panic paths after the checksum gate had
        // already passed. The single face_len bound must turn every one into
        // a typed refusal. u64::MAX-76 is the wrap case (total wraps to 1).
        for len in [
            u64::MAX,
            u64::MAX - 76,
            (RECORD_FIXED as u64) + 10,
            u64::MAX / 2,
        ] {
            let face = vec![3u8; 16];
            let mut bytes = encode_record(&[0xAA; 32], false, &face);
            bytes[6..14].copy_from_slice(&len.to_le_bytes());
            // re-seal the checksum so the refusal is the length gate, never
            // the checksum gate
            let n = bytes.len();
            let sum = Sha256::digest(&bytes[..n - 32]);
            bytes[n - 32..].copy_from_slice(&sum);
            let e = decode_record(&bytes).unwrap_err();
            assert!(e.contains("face_len"), "typed length refusal, got: {e}");
            assert!(
                e.contains("truncated"),
                "the refusal keeps the truncated wording: {e}"
            );
        }
    }

    #[test]
    fn records_walk_a_concatenated_file() {
        let mut file = Vec::new();
        let mut recs = Vec::new();
        for i in 0..3u8 {
            let r = LedgerRecord {
                hash: [i; 32],
                gpu: i % 2 == 0,
                face: vec![i; 10 * (i as usize + 1)],
                head_only: false,
            };
            file.extend_from_slice(&encode_record(&r.hash, r.gpu, &r.face));
            recs.push(r);
        }
        let mut off = 0usize;
        for want in &recs {
            let (got, used) = decode_record(&file[off..]).unwrap();
            assert_eq!(&got, want);
            off += used;
        }
        assert_eq!(off, file.len(), "records tile the file exactly");
    }

    // ---------------- head-only records ----------------

    /// Roundtrip: encode_record_head_only -> decode_record is byte-exact,
    /// head_only=true, the gpu bit rides bit 0 beside the head-only bit 1,
    /// and the codec-level self-verification (sha256(face) == hash) passes
    /// for a consistent (hash, face) pair.
    #[test]
    fn head_only_record_roundtrips_and_self_verifies() {
        let face = vec![9u8; 40];
        let hash: [u8; 32] = Sha256::digest(&face).into();
        let bytes = encode_record_head_only(&hash, true, &face);
        assert_eq!(bytes[5], 0b11, "head-only bit 1 + gpu bit 0");
        let (back, used) = decode_record(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert!(back.head_only);
        assert!(back.gpu);
        assert_eq!(back.hash, hash);
        assert_eq!(back.face, face);
        // gpu=false variant rides bit 0 clear beside the head-only bit
        let b2 = encode_record_head_only(&hash, false, &face);
        assert_eq!(b2[5], 0b10);
         
         // keep: on failure the assert prints the offending value — its own evidence
        assert!(!decode_record(&b2).unwrap().0.gpu);
    }

    /// Self-verification refuses a consistent-checksum record whose stored
    /// hash is NOT sha256(face) — a lying record, not a torn one (the
    /// checksum alone cannot catch this: it covers the bytes, not their
    /// meaning).
    #[test]
    fn head_only_hash_mismatch_is_refused_loudly() {
        let face = vec![9u8; 40];
        let bytes = encode_record_head_only(&[0xEE; 32], false, &face);
        let err = decode_record(&bytes).unwrap_err();
        assert!(
            err.contains("head-only face/hash mismatch"),
            "typed self-verification error, got: {err}"
        );
    }

    /// The unknown-bit refusal stays fail-closed under the widened mask: an
    /// unknown bit (0b100) still dies with the SAME error face as before
    /// (deployment note: old binaries' refusal text is unchanged), even with
    /// a freshly recomputed checksum that would otherwise let it through.
    #[test]
    fn unknown_flag_bit_still_refused_under_widened_mask() {
        let face = vec![7u8; 100];
        let bytes = encode_record(&[0xAB; 32], true, &face);
        let mut bad = bytes.clone();
        bad[5] = 0b100; // bit 2: unknown under the widened mask
        let n = bad.len();
        let sum = Sha256::digest(&bad[..n - 32]);
        bad[n - 32..].copy_from_slice(&sum);
        assert!(decode_record(&bad).unwrap_err().contains("flag"));
    }

    /// Zero-drift pin: the full-record writer's flag byte stays exactly
    /// 0b01/0b00 (gpu on/off) — the head-only twin is additive, the
    /// existing byte layout untouched.
    #[test]
    fn full_record_writer_is_byte_unchanged() {
        let face = vec![7u8; 100];
        let on = encode_record(&[0xAB; 32], true, &face);
        let off = encode_record(&[0xAB; 32], false, &face);
        assert_eq!(on[5], 0b01);
        assert_eq!(off[5], 0b00);
        let (back, _) = decode_record(&on).unwrap();
        assert!(!back.head_only, "full records never set the head-only bit");
    }

    #[test]
    fn encode_v03_jsonl_row_is_the_inverse_of_decode() {
        let mut hash = [0u8; 32];
        hash[0] = 0xAB;
        let rec = LedgerRecord {
            hash,
            gpu: true,
            face: vec![1u8, 2, 3],
            head_only: false,
        };
        let line = encode_v03_jsonl_row(&rec);
        // canonical layout: serde_json object keys are sorted
        let expected = format!(
            "{{\"face\":\"010203\",\"gpu\":true,\"hash\":\"{}\"}}",
            crate::tx::hex(&hash)
        );
        assert_eq!(line, expected);
        let back = decode_v03_jsonl_row(&line).unwrap();
        assert_eq!(back, rec, "decode restores the exact record");
        assert_eq!(
            encode_v03_jsonl_row(&back),
            line,
            "encode(decode(encode(rec))) is byte-stable"
        );
        // gpu=false rides as an explicit false, never omitted
        let rec2 = LedgerRecord {
            gpu: false,
            ..rec
        };
        assert!(encode_v03_jsonl_row(&rec2).contains("\"gpu\":false"));
        assert_eq!(decode_v03_jsonl_row(&encode_v03_jsonl_row(&rec2)).unwrap(), rec2);
    }

    #[test]
    fn legacy_jsonl_rows_parse_and_refuse_fail_closed() {
        let rec = decode_v03_jsonl_row(
            r#"{"hash":"abababababababababababababababababababababababababababababababab","face":"00010203","gpu":true}"#,
        )
        .unwrap();
        assert_eq!(rec.hash, [0xAB; 32]);
        assert_eq!(rec.face, vec![0, 1, 2, 3]);
        assert!(rec.gpu);
        // gpu optional (older faces)
        let r2 = decode_v03_jsonl_row(
            r#"{"hash":"abababababababababababababababababababababababababababababababab","face":""}"#,
        )
        .unwrap();
        assert!(!r2.gpu);
        assert_eq!(r2.face, Vec::<u8>::new());
        // fail-closed refusals
        assert!(decode_v03_jsonl_row("not json").unwrap_err().contains("parse"));
        assert!(decode_v03_jsonl_row(r#"{"face":"00"}"#)
            .unwrap_err()
            .contains("missing hash"));
        // short hash
        assert!(decode_v03_jsonl_row(r#"{"hash":"ab","face":"00"}"#).is_err());
    }
}
