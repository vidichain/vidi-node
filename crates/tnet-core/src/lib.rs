//! tnet-core — 测试网 v0 共享骨架（块定义 / canonical KV-LF 序列化 / 便宜层校验 /
//! coinbase 70/30 D3 余数条款 / D4-lite retarget / 账本行）。
//! 域串与判定语义 = pow2-pcg64::prims（mine_8b.rs 移植段）；本 crate 只做链编排，
//! 零密码学新语义。预注册 charter §1（随内部运营档）。

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
pub mod keys;
pub mod tx;
pub mod stake;
pub mod wire;

pub const GENESIS_PREV: [u8; 32] = [0u8; 32];
pub const MAGIC: &str = "VIDI-TESTNET-v0.1";
pub const VERSION: u64 = 2;
pub const START_BITS: u32 = 4;
pub const BITS_MIN: u32 = 2;
pub const BITS_MAX: u32 = 16;
pub const EPOCH_BLOCKS: u64 = 10;
pub const TARGET_BLOCK_S: u64 = 60;
pub const REWARD_ATOMS: u64 = 500_000_000_000; // 500 tVIDI（1 tVIDI = 10^9 atoms）
pub const VOCAB: u64 = 151936;
pub const SEQ: usize = 384;
pub const N_NEW: usize = 4;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Unit {
    pub seed: String,          // hex64
    pub nonce: u64,
    pub prompt_sha: String,    // hex64（prompt 384×i64 LE 的 sha256）
    pub toks: Vec<i64>,        // 4 个
    pub logits_digest: String, // hex64
    pub pow_digest: String,    // hex64
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Block {
    pub height: u64, // ≥1；block 1 的 prev = GENESIS_PREV
    pub prev: String, // hex64
    pub ts: u64,     // unix 秒
    pub bits: u32,
    pub unit: Unit,
    pub miner: String,          // hex64 = 矿工地址（vidi1…，由 miner_pk 派生）
    pub coinbase_miner: u64,    // atoms
    pub coinbase_stake: u64,    // atoms
    // ---- v0.1（签名 + 质押 tx 层）----
    #[serde(default)]
    pub txs: Vec<crate::tx::Tx>, // 块内交易（依序应用）
    #[serde(default)]
    pub tx_root: String, // hex64
    #[serde(default, with = "crate::wire::hex_or_b64")]
    pub miner_pk: String, // 内部 hex 1952B 矿工公钥（线上 base64，见 wire）
    #[serde(default, with = "crate::wire::hex_or_b64")]
    pub sig: String, // 内部 hex 3309B 矿工签名（线上 base64，见 wire）
}

/// hex 解码 Result 版（2026-11-16 复盘 §2.2：对等输入非法 hex 一律 fail-closed，
/// 不 panic——块内 prev/miner/seed/pk/sig 全部经此路径）。
fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err(format!("hex 长度为奇数: len={}", s.len()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|e| format!("非法 hex 字符 @{}: {e}", i))
        })
        .collect()
}

fn bytes_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// canonical KV-LF 序列化（S-BC-2b 行式语义；块哈希 = sha256(此串 utf8)）。
/// 字段顺序即哈希覆盖面——coinbase/单元内容全部在内。
pub fn canonical_block_string_inner(b: &Block, include_sig: bool) -> String {
    let toks_s = b
        .unit
        .toks
        .iter()
        .map(|t| t.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let mut s = format!(
        "{MAGIC}
         version {VERSION}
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
        s += &format!("sig {}
", b.sig);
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
    bytes_hex(&block_hash(b))
}

/// coinbase 70/30（红线 1；atoms 整数）。D3 余数条款：若 7/10 分账有余数 r>0，
/// 按块高奇偶交替归属（偶高→矿工，奇高→质押）。v0 固定 500e9 时 r=0 不触发，
/// 条款为实现态（公开可算）。
pub fn coinbase_split(total: u64, height: u64) -> (u64, u64) {
    let miner_share = total * 7 / 10;
    let stake_share = total * 3 / 10;
    let r = total - miner_share - stake_share;
    if r == 0 {
        (miner_share, stake_share)
    } else if height % 2 == 0 {
        (miner_share + r, stake_share)
    } else {
        (miner_share, stake_share + r)
    }
}

/// D4-lite retarget（charter §1）：每 10 块按实测块距对 600s 全整数三档 ±4bit，
/// 夹在 [2,16]。`ts_of` = 链上历史块时间戳查询（genesis 无块，epoch 1 起点取 0）。
/// 返回**块高 h 应使用的 bits**（epoch 完成边界 e*10 < h 逐个施加）。
///
/// v2（2026-11-16 复盘 §1.1，高度门控 h ≥ RETARGET2_HEIGHT）：
/// 病灶实测 = ①±4bit 步长跨 16× 算力当量 → 锯齿；②10 块窗口带内恒真 → 永不调整；
/// ③hex 粒度下 bits<4 命中概率 = 1 → 地板吸引子（块时间退化为单单元确定值，
/// G4 实测 bits=2 钉死 20/20 块 33.0–34.0s）。仿真 sim_retarget_v2.py（内部工程档）
/// 三场景（221 独挖/221+5070/4090）定案：位粒度目标 + 30 块窗口 + ±1bit +
/// 阈值 [0.75, 1.5]×理想(1800s) + clamp [1,16] —— 全部收敛至 40–66s 中位、无地板、
/// 无锯齿；v1 同仿真复现全部实测病灶（自校验）。
/// 位粒度语义见 [`validate::check_target_v2`]；prims::check_target 冻结不动（G2 KAT）。
pub const RETARGET2_HEIGHT: u64 = 1000;
pub const EPOCH2_BLOCKS: u64 = 30;
pub const EPOCH2_IDEAL_S: u64 = EPOCH2_BLOCKS * TARGET_BLOCK_S; // 1800

pub fn bits_for_height<F: Fn(u64) -> u64>(h: u64, ts_of: F) -> u32 {
    let mut bits = START_BITS as i32;
    // v1 段：10 块 epoch，至 RETARGET2_HEIGHT（含）——与历史重放逐位一致
    let mut e = EPOCH_BLOCKS;
    while h > e && e <= RETARGET2_HEIGHT {
        let el = ts_of(e).saturating_sub(if e == EPOCH_BLOCKS { 0 } else { ts_of(e - EPOCH_BLOCKS) });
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
    // v2 段：30 块 epoch 锚 RETARGET2_HEIGHT，±1bit，clamp [1,16]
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

/// 便宜层校验（CPU，节点逐块必做；GPU 全重算层在节点编排、由本地矿工执行）。
/// 输入 expected_bits = bits_for_height(height, 链)。
/// 依赖 pow2（PCG64 prompt 重算）与 prims（pow_seed/fx_digest/check_target）。
pub mod validate {
    use super::*;
    use crate::stake::StakeState;
    use crate::keys;
    use pow2_pcg64::prims::{
        check_target, fx_digest, pow_seed_with_domain, DigestArray, DOM_FX_TEST,
        DOM_SEED_TEST,
    };
    use pow2_pcg64::prompt_from_seed;
    use sha2::Digest as _;

    pub fn prompt_sha_of(seed_hex: &str) -> Result<String, String> {
        let sb = hex_to_bytes(seed_hex)?;
        if sb.len() != 32 {
            return Err("seed 长度非 32B".into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&sb);
        let toks = prompt_from_seed(&arr, VOCAB, SEQ);
        let mut h = Sha256::new();
        for t in &toks {
            h.update(t.to_le_bytes());
        }
        Ok(bytes_hex(&h.finalize()))
    }

    /// pow_digest 公式一致性：fx.digest(toks, tag="vidi/test/v0/pow/v1|"+logits_digest)
    pub fn pow_digest_of(toks: &[i64], logits_digest: &str) -> String {
        let le: Vec<u8> = toks.iter().flat_map(|t| t.to_le_bytes()).collect();
        let tag = format!("vidi/test/v0/pow/v1|{logits_digest}");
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

    /// 位粒度目标（v2，h ≥ RETARGET2_HEIGHT）：digest 前导零**位**数 ≥ target_bits。
    /// 每位 = ×2 难度（hex 规则 = ×16/4bit → 16× 跳变与 bits<4 必中地板，复盘 §1.1）。
    /// KAT: vectors/tnet-core/check_target_v2_kat.txt（生成器 verify_check_target_v2_gen.py（随内部工程档））。
    pub fn check_target_v2(digest_hex: &str, target_bits: usize) -> bool {
        let mut remaining = target_bits as i32;
        for c in digest_hex.chars() {
            let Some(v) = c.to_digit(16) else { return false };
            if v == 0 {
                remaining -= 4;
                if remaining <= 0 {
                    return true;
                }
            } else {
                // nibble 内前导零数：v∈1..15，u32 前导零 28..31 → 减 28 得 0..3
                let nib = v.leading_zeros() as i32 - 28;
                return nib >= remaining;
            }
        }
        remaining <= 0
    }

    /// hex 解码（对等输入不 panic——2026-11-16 复盘 §2.2：全部走 Result fail-closed）。
    fn unhex_res(s: &str) -> Result<Vec<u8>, String> {
        hex_to_bytes(s)
    }

    pub fn pow_seed_test(prev: &str, miner: &str, nonce: u64, height: u64) -> Result<String, String> {
        let pb = hex_to_bytes(prev)?;
        let mb = hex_to_bytes(miner)?;
        if pb.len() != 32 || mb.len() != 32 {
            return Err("prev/miner 长度非 32B".into());
        }
        let seed = pow_seed_with_domain(DOM_SEED_TEST, &pb, &mb, nonce, height, &[0u8; 32]);
        Ok(bytes_hex(&seed))
    }

    /// 便宜层全项。`tip_prev`/`tip_height`/`tip_ts` = 当前链顶（genesis: h=0, prev=GENESIS_PREV, ts=0）。
    /// `now_s` = 校验时刻 unix 秒。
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
            return Err(format!("height 不连续: {} vs tip {}", b.height, tip_height));
        }
        if b.height == 1 {
            if b.prev != bytes_hex(&GENESIS_PREV) {
                return Err("block1 prev ≠ genesis".into());
            }
        } else if b.prev != tip_prev_hex {
            return Err("prev ≠ tip hash".into());
        }
        if b.bits != expected_bits {
            return Err(format!("bits {} ≠ 调度 {}", b.bits, expected_bits));
        }
        if b.ts <= tip_ts {
            return Err(format!("ts {} ≤ tip ts {tip_ts}", b.ts));
        }
        if b.ts > now_s + 300 {
            return Err("ts 未来漂移 >300s".into());
        }
        // 结构
        if hex_to_bytes(&b.miner).map_err(|e| format!("miner: {e}"))?.len() != 32 {
            return Err("miner 非 32B".into());
        }
        if b.unit.toks.len() != N_NEW {
            return Err(format!("toks 数量 {} ≠ 4", b.unit.toks.len()));
        }
        if b.unit.toks.iter().any(|&t| t < 0 || (t as u64) >= VOCAB) {
            return Err("toks 越界".into());
        }
        if hex_to_bytes(&b.unit.seed).map_err(|e| format!("seed: {e}"))?.len() != 32 {
            return Err("seed 非 32B".into());
        }
        // 1. seed 重算
        let seed_calc = pow_seed_test(&b.prev, &b.miner, b.unit.nonce, b.height)?;
        if seed_calc != b.unit.seed {
            return Err("seed 重算不符".into());
        }
        // 2. prompt sha 重算（pow2 PCG64，CPU 便宜层核心）
        let psha = prompt_sha_of(&b.unit.seed)?;
        if psha != b.unit.prompt_sha {
            return Err("prompt_sha 重算不符".into());
        }
        // 3. pow_digest 公式一致性
        let pd = pow_digest_of(&b.unit.toks, &b.unit.logits_digest);
        if pd != b.unit.pow_digest {
            return Err("pow_digest 公式不符".into());
        }
        // 4. 目标（高度门控：h ≥ RETARGET2_HEIGHT 用位粒度 v2，否则历史 hex 规则；
        //    两分支与矿工命中判定同源同门——复盘 §1.1）
        let hit = if b.height >= RETARGET2_HEIGHT {
            check_target_v2(&b.unit.pow_digest, b.bits as usize)
        } else {
            check_target(&b.unit.pow_digest, b.bits as usize)
        };
        if !hit {
            return Err("check_target 未命中".into());
        }
        // 5. coinbase
        let (cm, cs) = coinbase_split(REWARD_ATOMS, b.height);
        if b.coinbase_miner != cm || b.coinbase_stake != cs {
            return Err(format!(
                "coinbase 不符: got {}/{} want {cm}/{cs}",
                b.coinbase_miner, b.coinbase_stake
            ));
        }
        // 6. 矿工签名（v0.1）：miner_pk → 身份绑定 + canonical 无 sig 行验签
        //    miner 字段 = sha256(pk)[..32] hex（pow_seed 身份）；余额记账用 addr(pk)（vidi1 地址）
        let pk_bytes = unhex_res(&b.miner_pk)?;
        if pk_bytes.len() != 1952 {
            return Err("miner_pk 非 1952B".into());
        }
        let sig_bytes = unhex_res(&b.sig)?;
        let pk_sha32: String = {
            let h = Sha256::digest(&pk_bytes);
            h.iter().take(32).map(|x| format!("{x:02x}")).collect()
        };
        if pk_sha32 != b.miner {
            return Err("miner 字段 ≠ sha256(miner_pk)[..32]（身份绑定不符）".into());
        }
        let miner_balance_addr = keys::addr_of_pk(&pk_bytes);
        if !keys::verify(&pk_bytes, canonical_block_without_sig(b).as_bytes(), &sig_bytes) {
            return Err("矿工签名验证失败".into());
        }
        // 7. tx_root 一致性
        let ids: Vec<String> = b.txs.iter().map(crate::tx::tx_id).collect();
        if stake::tx_root(&ids) != b.tx_root {
            return Err("tx_root 不符".into());
        }
        // 8. tx 签名 + 状态转移（推进克隆；成功则返回新状态）
        let mut new_state = state.clone();
        for t in &b.txs {
            crate::tx::verify_tx_sig(t)?;
        }
        new_state
            .advance(b.height, &miner_balance_addr, b.coinbase_miner, b.coinbase_stake, &b.txs)
            .map_err(|e| format!("tx 状态转移失败: {e}"))?;
        Ok(new_state)
    }
}

/// 账本 JSONL 行（追加；重放校验用）。
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LedgerRow {
    #[serde(flatten)]
    pub block: Block,
    pub hash: String,
    #[serde(default)]
    pub gpu_verified: bool,
}

/// gossip / RPC 帧（JSON 行）。
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "t")]
pub enum GossipMsg {
    #[serde(rename = "blk")]
    Blk { b: Block },
    #[serde(rename = "blks")]
    Blks { bs: Vec<Block> },
    #[serde(rename = "tip")]
    Tip { height: u64, hash: String },
    #[serde(rename = "get")]
    /// `to` = 请求窗口上界（不含）。None = 旧对端语义（全量尾部）。
    /// 2026-11-16 复盘 §2.4：15s tick 全量重拉在追块期产生 O(剩余) 冗余批次
    /// （实测 5.5 分钟 7655 条重复拒绝），改为窗口拉取。
    Get {
        from: u64,
        #[serde(default)]
        to: Option<u64>,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum NodeRpcReq {
    #[serde(rename = "tip")]
    Tip,
    #[serde(rename = "hit")]
    Hit { b: Block },
    #[serde(rename = "pool")]
    Pool,
    #[serde(rename = "tx")]
    Tx { t: crate::tx::Tx },
    /// v0.2：地址账目查询（余额/锁定/链上 nonce/mempool 待决数）——钱包与水龙头用。
    #[serde(rename = "acct")]
    Acct { a: String },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum NodeRpcResp {
    #[serde(rename = "tipr")]
    TipR {
        height: u64,
        prev: String,
        bits: u32,
        supply_miner: u64,
        supply_stake: u64,
    },
    #[serde(rename = "okr")]
    OkR { ok: bool, err: Option<String>, hash: Option<String>, height: Option<u64> },
    #[serde(rename = "poolr")]
    PoolR { txs: Vec<crate::tx::Tx> },
    #[serde(rename = "txr")]
    TxR { ok: bool, err: Option<String> },
    #[serde(rename = "accr")]
    AcctR {
        addr: String,
        balance: u64,
        locked: u64,
        nonce: u64,
        pending: u64,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum MinerVerifyReq {
    #[serde(rename = "verify")]
    Verify {
        seed: String,
        nonce: u64,
        height: u64,
        miner: String,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum MinerVerifyResp {
    #[serde(rename = "vr")]
    Vr {
        ok: bool,
        err: Option<String>,
        toks: Option<Vec<i64>>,
        logits_digest: Option<String>,
        pow_digest: Option<String>,
        prompt_sha: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::validate::check_target_v2;

    /// 位粒度目标 KAT（990 行，生成器 verify_check_target_v2_gen.py（随内部工程档），
    /// 指纹 sha16=d7ca03ea8492c3ad 随生成器钉死；改动即对账失败）。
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
                "KAT 不符: {hexs} bits={bits}"
            );
            n += 1;
        }
        assert_eq!(n, 990, "KAT 行数不符");
    }

    /// v1↔v2 高度门控回归：v1 段已知实测样例 + 交替 epoch 构造表（+4/−4 交替
    /// 抵消 → h=1000 时 bits=4）+ v2 三连 epoch（+1/0/−1）。
    #[test]
    fn bits_for_height_v1_v2_gate() {
        // v1 段实测回归（h=11 快 → +4；慢 → −4；带内不变）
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
        // 构造表：奇数 epoch el=100s(+4)、偶数 epoch el=1900s(−4) → 每对抵消
        // h=1000 处 100 个 epoch → bits=4；v2 区间锚 h=1000。
        let ts = |h: u64| -> u64 {
            if h == 0 {
                0
            } else if h == 1030 {
                101000 // epoch1: el = 101000-100000 = 1000s < 1350 → +1
            } else if h == 1060 {
                103000 // epoch2: el = 2000s ∈ [1350,2700] → 0
            } else if h == 1090 {
                106000 // epoch3: el = 3000s > 2700 → −1
            } else if h > 1000 && h < 1030 {
                100000
            } else if h % 20 == 0 {
                (h / 20) * 2000
            } else {
                (h / 20) * 2000 + 100
            }
        };
        assert_eq!(super::bits_for_height(1000, ts), 8, "h=1000 仅结算前 99 epoch（末次 +4）");
        assert_eq!(super::bits_for_height(1030, ts), 4, "h>1000 先结算满 100 epoch → 4；epoch1 未结算不调");
        assert_eq!(super::bits_for_height(1031, ts), 5, "epoch1 el=1000 → +1");
        assert_eq!(super::bits_for_height(1060, ts), 5);
        assert_eq!(super::bits_for_height(1061, ts), 5, "epoch2 带内 → 不变");
        assert_eq!(super::bits_for_height(1090, ts), 5);
        assert_eq!(super::bits_for_height(1091, ts), 4, "epoch3 el=3000 → −1");
    }
}
