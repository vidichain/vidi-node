//! tx — 质押交易（v0.1）：lock / unlock。nonce 防重放，ML-DSA-65 签名。
//! canonical 签名 preimage（KV-LF，行式）:
//!   vidi/test/v0.1/tx/v1
//!   type lock|unlock
//!   from <pk_hex>
//!   amount <u64>
//!   nonce <u64>
//! tx_id = sha256(canonical_with_sig)。

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    #[serde(rename = "type")]
    pub kind: TxKind,
    pub from: String,   // 签名者公钥 hex（1952B）
    pub amount: u64,
    pub nonce: u64,
    pub sig: String, // hex（3309B）
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TxKind {
    Lock,
    Unlock,
}

pub fn addr_of_tx(from_pk_hex: &str) -> Result<String, String> {
    let pk = hex_to_bytes(from_pk_hex)?;
    if pk.len() != 1952 {
        return Err("from 公钥长度非 1952B".into());
    }
    Ok(crate::keys::addr_of_pk(&pk))
}

pub fn canonical_preimage(tx: &Tx) -> String {
    format!(
        "vidi/test/v0.1/tx/v1\ntype {}\nfrom {}\namount {}\nnonce {}\n",
        match tx.kind {
            TxKind::Lock => "lock",
            TxKind::Unlock => "unlock",
        },
        tx.from,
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
}
