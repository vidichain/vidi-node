//! wire — 传输编码层（v0.2.1）。内部表示恒为小写 hex；JSON 线格式上，
//! ML-DSA 尺寸字段（Tx.from/sig、Block.miner_pk/sig）以 base64 传输：
//! 3309B 签名 = 6618 hex 字符 → 4412 base64 字符（-33% 线宽）；
//! 1952B 公钥 = 3904 → 2604。64 字符哈希字段（seed/prev/tx_root/…）不上此层。
//!
//! 与共识字节面完全解耦——哈希与签名全部消费内部 hex 表示：
//! - 块哈希 = sha256(canonical KV-LF)（lib.rs）
//! - tx_id = sha256(canonical_with_sig)（tx.rs）
//! - 签名 = canonical_preimage 字节（tx.rs；lock/unlock 自 v0.1 冻结）
//! 因此改线编码不改任何哈希/签名/链连续性。
//!
//! 双读迁移：反序列化接受 hex（存量账本、旧节点）或 base64（新线格式），
//! 一律归一为 hex 存内部。判别：偶长且全 [0-9a-f] → hex，否则按 base64
//! （3309B 随机签名恰为纯 hex 的概率 ≈ (16/64)^4412，统计零）。
//! base64 = RFC 4648 标准字母表 + padding，本模块手搓零依赖。

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for chunk in b.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[(n >> 18 & 63) as usize] as char);
        out.push(TBL[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TBL[(n >> 6 & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TBL[(n & 63) as usize] as char } else { '=' });
    }
    out
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let (body, pad) = match s.find('=') {
        Some(i) => (&s[..i], &s[i..]),
        None => (s, ""),
    };
    if !pad.is_empty()
        && (pad.len() > 2 || !pad.chars().all(|c| c == '=') || (body.len() + pad.len()) % 4 != 0)
    {
        return Err("base64 padding 非法".into());
    }
    if body.len() % 4 == 1 {
        return Err("base64 长度非法（模 4 余 1）".into());
    }
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(body.len() / 4 * 3);
    for c in body.chars() {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            _ => return Err(format!("base64 非法字符: {c}")),
        };
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // fail-closed：规范编码的尾部残留位必须为 0
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return Err("base64 尾部残留位非零".into());
    }
    Ok(out)
}

fn is_lower_hex(s: &str) -> bool {
    s.len() % 2 == 0 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// 线上文本 → 内部 hex（双读迁移入口）。
pub fn wire_from_text(s: &str) -> Result<String, String> {
    if is_lower_hex(s) {
        return Ok(s.to_string());
    }
    Ok(crate::tx::hex(&b64_decode(s)?))
}

/// serde 字段属性：序列化 = base64；反序列化 = hex|base64 双读，归一 hex。
/// 内部值必须始终是合法 hex（不变量；违约即序列化期 fail-closed 报错）。
pub mod hex_or_b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &str, s: S) -> Result<S::Ok, S::Error> {
        let bytes = crate::tx::hex_to_bytes(v).map_err(serde::ser::Error::custom)?;
        s.serialize_str(&super::b64_encode(&bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        let s = String::deserialize(d)?;
        super::wire_from_text(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_rfc4648_vectors() {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (input, want) in cases {
            assert_eq!(&b64_encode(input), want);
            assert_eq!(b64_decode(want).unwrap(), *input);
        }
    }

    #[test]
    fn b64_roundtrip_ml_dsa_sizes() {
        for n in [1usize, 2, 3, 1952, 3309] {
            let v: Vec<u8> = (0..n).map(|i: usize| (i * 7 + 13) as u8).collect();
            let enc = b64_encode(&v);
            assert_eq!(enc.len(), n.div_ceil(3) * 4);
            assert_eq!(b64_decode(&enc).unwrap(), v);
        }
    }

    #[test]
    fn b64_fail_closed() {
        assert!(b64_decode("ab!c").is_err()); // 非法字符
        assert!(b64_decode("Z=Z=").is_err()); // padding 不在尾部
        assert!(b64_decode("Zm9vYg=").is_err()); // padding 长度非法
        assert!(b64_decode("Zg=b").is_err()); // padding 后仍有正文
        assert!(b64_decode("abcde").is_err()); // 模 4 余 1（长度非法）
        assert!(b64_decode("Zg9").is_err()); // 尾部残留位非零（g=32: 011001 已被吃，001 残留非零）
    }

    #[test]
    fn wire_from_text_dual_read() {
        // 存量 hex 原样通过
        assert_eq!(wire_from_text("aabb").unwrap(), "aabb");
        // base64 → hex
        assert_eq!(wire_from_text("q80=").unwrap(), crate::tx::hex(b"\xab\xcd"));
        // 空串（未签名字段）两路皆通
        assert_eq!(wire_from_text("").unwrap(), "");
        // 乱码 fail-closed
        assert!(wire_from_text("no!").is_err());
    }

    /// 新线格式（base64）与存量格式（hex）双向 KAT：serde 往返 + 哈希不变。
    #[test]
    fn tx_serde_b64_wire_and_legacy_hex() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, pk) = crate::keys::keypair_from_seed(&seed);
        let mut tx = crate::tx::Tx {
            kind: crate::tx::TxKind::Lock,
            from: crate::tx::hex(&pk),
            to: String::new(),
            amount: 5,
            nonce: 1,
            sig: String::new(),
        };
        tx.sig = crate::tx::hex(&crate::keys::sign(&sk, crate::tx::canonical_preimage(&tx).as_bytes()).unwrap());
        // 新线格式：pk hex 不上线，base64 上线；往返无损
        let j = serde_json::to_string(&tx).unwrap();
        assert!(!j.contains(&tx.from));
        assert!(j.contains(&b64_encode(&pk)));
        let back: crate::tx::Tx = serde_json::from_str(&j).unwrap();
        assert_eq!(back, tx);
        // 存量格式（旧节点/旧账本）：hex 照收，归一相等
        let j_hex = format!(
            r#"{{"type":"lock","from":"{}","amount":5,"nonce":1,"sig":"{}"}}"#,
            tx.from, tx.sig
        );
        let back2: crate::tx::Tx = serde_json::from_str(&j_hex).unwrap();
        assert_eq!(back2, tx);
        // preimage 不受线编码影响（签名可重放）
        assert_eq!(crate::tx::canonical_preimage(&back), crate::tx::canonical_preimage(&tx));
    }

    #[test]
    fn block_serde_preserves_hash_and_dual_read() {
        let blk = crate::Block {
            height: 3,
            prev: "11".repeat(32),
            ts: 1_700_000_000,
            bits: 4,
            unit: crate::Unit {
                seed: "22".repeat(32),
                nonce: 9,
                prompt_sha: "33".repeat(32),
                toks: vec![1, 2, 3, 4],
                logits_digest: "44".repeat(32),
                pow_digest: "55".repeat(32),
            },
            miner: "66".repeat(32),
            coinbase_miner: 350,
            coinbase_stake: 150,
            txs: vec![],
            tx_root: String::new(),
            miner_pk: "ab".repeat(976),
            sig: "cd".repeat(1654),
        };
        let h = crate::block_hash(&blk);
        // 新线格式：miner_pk/sig 以 base64 上线
        let j = serde_json::to_string(&blk).unwrap();
        assert!(!j.contains(&blk.miner_pk));
        assert!(j.contains(&b64_encode(&crate::tx::hex_to_bytes(&blk.miner_pk).unwrap())));
        let back: crate::Block = serde_json::from_str(&j).unwrap();
        assert_eq!(back, blk);
        assert_eq!(crate::block_hash(&back), h); // 编码不碰共识字节面
        // 存量格式（旧节点写出的 hex 账本行）照收；miner_pk/sig 缺省亦收
        let legacy = serde_json::json!({
            "height": blk.height, "prev": blk.prev, "ts": blk.ts, "bits": blk.bits,
            "unit": {"seed": blk.unit.seed, "nonce": blk.unit.nonce,
                     "prompt_sha": blk.unit.prompt_sha, "toks": blk.unit.toks,
                     "logits_digest": blk.unit.logits_digest, "pow_digest": blk.unit.pow_digest},
            "miner": blk.miner, "coinbase_miner": blk.coinbase_miner,
            "coinbase_stake": blk.coinbase_stake,
            "miner_pk": blk.miner_pk, "sig": blk.sig
        });
        let b2: crate::Block = serde_json::from_value(legacy).unwrap();
        assert_eq!(b2, blk);
        assert_eq!(crate::block_hash(&b2), h);
    }
}
