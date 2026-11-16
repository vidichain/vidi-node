//! tx — 链上交易。v0.1：质押（lock / unlock）。v0.2 追加：转账（send）。
//! nonce 防重放，ML-DSA-65 签名。
//! canonical 签名 preimage（KV-LF，行式）——lock/unlock 的字节序列自 v0.1 冻结不动：
//!   vidi/test/v0.1/tx/v1
//!   type lock|unlock
//!   from <pk_hex>
//!   amount <u64>
//!   nonce <u64>
//! send 在 from 后插入一行 to（仅 send）：
//!   vidi/test/v0.1/tx/v1
//!   type send
//!   from <pk_hex>
//!   to <vidi1 地址>
//!   amount <u64>
//!   nonce <u64>
//! tx_id = sha256(canonical_with_sig)。

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    #[serde(rename = "type")]
    pub kind: TxKind,
    #[serde(with = "crate::wire::hex_or_b64")]
    pub from: String, // 内部 hex 签名者公钥（1952B）；线上 base64（见 wire）
    /// Send：收款地址（vidi1…）。lock/unlock 恒为空；serde default 保证 v0.1
    /// 存量 JSON（无 to 字段）继续可解析——重放旧账本不受影响。
    #[serde(default)]
    pub to: String,
    pub amount: u64,
    pub nonce: u64,
    #[serde(with = "crate::wire::hex_or_b64")]
    pub sig: String, // 内部 hex 签名（3309B）；线上 base64（见 wire）
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TxKind {
    Lock,
    Unlock,
    /// v0.2：余额转账（from 的 liquid 余额 → to 地址）。
    Send,
}

/// vidi1 + 40 位小写 hex（sha256(pk) 截断 20B）。fail-closed：格式不符即拒绝。
pub fn addr_valid(a: &str) -> Result<(), String> {
    let head = a.chars().take(12).collect::<String>();
    if !(a.len() == 45 && a.starts_with("vidi1")) {
        return Err(format!("地址格式不符（vidi1+40hex，45 字符）: {head}…"));
    }
    if !a[5..].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
        return Err(format!("地址含非小写 hex 字符: {head}…"));
    }
    Ok(())
}

pub fn addr_of_tx(from_pk_hex: &str) -> Result<String, String> {
    let pk = hex_to_bytes(from_pk_hex)?;
    if pk.len() != 1952 {
        return Err("from 公钥长度非 1952B".into());
    }
    Ok(crate::keys::addr_of_pk(&pk))
}

pub fn canonical_preimage(tx: &Tx) -> String {
    // lock/unlock：v0.1 起字节冻结（老账本签名可重放）；send 独有 to 行。
    let to_line = match tx.kind {
        TxKind::Send => format!("to {}\n", tx.to),
        _ => String::new(),
    };
    format!(
        "vidi/test/v0.1/tx/v1\ntype {}\nfrom {}\n{}amount {}\nnonce {}\n",
        match tx.kind {
            TxKind::Lock => "lock",
            TxKind::Unlock => "unlock",
            TxKind::Send => "send",
        },
        tx.from,
        to_line,
        tx.amount,
        tx.nonce
    )
}

pub fn tx_id(tx: &Tx) -> String {
    let mut h = Sha256::new();
    h.update(canonical_preimage(tx).as_bytes());
    h.update(hex_to_bytes(&tx.sig).unwrap_or_default());
    hex(&h.finalize())
}

pub fn verify_tx_sig(tx: &Tx) -> Result<(), String> {
    let pk = hex_to_bytes(&tx.from)?;
    let sig = hex_to_bytes(&tx.sig)?;
    crate::keys::verify(&pk, canonical_preimage(tx).as_bytes(), &sig)
        .then_some(())
        .ok_or_else(|| "tx 签名验证失败".to_string())
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("hex 长度为奇数".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_sig_roundtrip() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, pk) = crate::keys::keypair_from_seed(&seed);
        let addr = crate::keys::addr_of_pk(&pk);
        assert!(addr.starts_with("vidi1") && addr.len() == 45);
        let mut tx = Tx {
            kind: TxKind::Lock,
            from: hex(&pk),
            to: String::new(),
            amount: 123,
            nonce: 0,
            sig: String::new(),
        };
        tx.sig = hex(&crate::keys::sign(&sk, canonical_preimage(&tx).as_bytes()).unwrap());
        assert_eq!(addr_of_tx(&tx.from).unwrap(), addr);
        assert!(verify_tx_sig(&tx).is_ok());
        tx.amount += 1;
        assert!(verify_tx_sig(&tx).is_err());
    }

    /// v0.1 兼容 KAT：lock/unlock preimage 字节序列冻结（老账本签名可重放）。
    #[test]
    fn lock_unlock_preimage_frozen() {
        let tx = Tx {
            kind: TxKind::Lock,
            from: "ab".repeat(976),
            to: String::new(),
            amount: 42,
            nonce: 7,
            sig: String::new(),
        };
        assert_eq!(
            canonical_preimage(&tx),
            "vidi/test/v0.1/tx/v1\ntype lock\nfrom ab…\namount 42\nnonce 7\n"
                .replace("ab…", &"ab".repeat(976))
        );
        let tx = Tx { kind: TxKind::Unlock, ..tx };
        assert!(canonical_preimage(&tx).starts_with("vidi/test/v0.1/tx/v1\ntype unlock\n"));
        assert!(!canonical_preimage(&tx).contains("to "));
    }

    #[test]
    fn send_roundtrip_and_to_line() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let (sk, pk) = crate::keys::keypair_from_seed(&seed);
        let to = crate::keys::addr_of_pk(&pk);
        let mut tx = Tx {
            kind: TxKind::Send,
            from: hex(&pk),
            to: to.clone(),
            amount: 1,
            nonce: 0,
            sig: String::new(),
        };
        tx.sig = hex(&crate::keys::sign(&sk, canonical_preimage(&tx).as_bytes()).unwrap());
        assert!(verify_tx_sig(&tx).is_ok());
        let pre = canonical_preimage(&tx);
        assert!(pre.contains(&format!("to {to}\n")));
        // 签名覆盖 to：改收款人 → 验签失败
        tx.to = "vidi1".to_string() + &"0".repeat(40);
        assert!(verify_tx_sig(&tx).is_err());
    }

    #[test]
    fn addr_validation() {
        assert!(addr_valid(&format!("vidi1{}", "ab".repeat(20))).is_ok());
        assert!(addr_valid(&format!("vidi1{}", "AB".repeat(20))).is_err()); // 大写拒
        assert!(addr_valid("vidi1short").is_err());
        assert!(addr_valid("").is_err());
    }
}
