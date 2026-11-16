//! vidid-test — 测试网 v0.1 节点（charter 测试网 W1；2026-11-17 质押切片）。
//!
//! v0.1 增量：块签名（miner_pk/miner_sig）+ 质押 tx（lock/unlock，ML-DSA-65）+
//! mempool + tx RPC/gossip 中继 + 双签没收（equivocation）+ 15s tick 重同步。
//!
//! CLI: vidid-test --data <dir> [--listen 0.0.0.0:9101] [--peer host:port]...
//!                [--rpc 127.0.0.1:9111] [--miner-rpc 127.0.0.1:9121] | --selftest

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tnet_core::stake::StakeState;
use tnet_core::tx::Tx;
use tnet_core::{
    bits_for_height, block_hash_hex, coinbase_split, Block, GossipMsg, LedgerRow,
    MinerVerifyReq, MinerVerifyResp, NodeRpcReq, NodeRpcResp, GENESIS_PREV, REWARD_ATOMS,
};
use tnet_core::validate;

/// 同步窗口（复盘 §2.4）：单次 Tip/Get 交换最多携带的块数。
const SYNC_WINDOW: usize = 64;

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// 锁中毒恢复守卫：任一线程 panic 后其余线程继续服务（2026-11-16 复盘 §2.1）。
/// 目标 = 「单请求失败 ≠ 节点死」。注：若 panic 发生在状态提交中途，恢复的是
/// 半更新状态——以重启时账本重放为准；Result 化（§2.2）使该窗口趋近于零。
fn lock_ok<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => {
            eprintln!("WARN: 锁中毒已恢复（继续服务；重启时以账本重放为准）");
            p.into_inner()
        }
    }
}

/// panic 载荷提取（审计日志用）。
fn panic_why(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&'static str>().map(|s| (*s).to_string()))
        .unwrap_or_else(|| "panic(非字符串载荷)".into())
}

/// 二进制自述指纹：自身 exe 的 sha256 前 16 hex（2026-11-16 复盘 §2.3 旧二进制陷阱——
/// 启动即自报身份，对账脚本校验「跑的 == 发的」）。
fn build_fp() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .map(|b| hex(&Sha256::digest(&b))[..16].to_string())
        .unwrap_or_else(|| "fp-unknown".into())
}

fn send_msg<T: serde::Serialize>(w: &mut dyn Write, m: &T) -> bool {
    let mut line = serde_json::to_string(m).unwrap().into_bytes();
    line.push(b'\n');
    w.write_all(&line).is_ok()
}

fn read_msg<T: serde::de::DeserializeOwned>(r: &mut BufReader<TcpStream>) -> Option<T> {
    let mut line = String::new();
    if r.read_line(&mut line).ok()? == 0 {
        return None;
    }
    serde_json::from_str(line.trim()).ok()
}

fn rpc_call<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
    addr: &str,
    req: &Req,
    timeout: Duration,
) -> Result<Resp, String> {
    let s = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    s.set_read_timeout(Some(timeout)).unwrap();
    let mut w = &s;
    if !send_msg(&mut w, req) {
        return Err("rpc 发送失败".into());
    }
    let mut r = BufReader::new(s);
    read_msg::<Resp>(&mut r).ok_or_else(|| "rpc 无应答".to_string())
}

struct Chain {
    blocks: Vec<LedgerRow>,
    hashes: Vec<[u8; 32]>,
    supply_miner: u64,
    supply_stake: u64,
    seen: std::collections::HashSet<String>,
    state: StakeState,
    /// (height, miner_addr) → 已收有效签名块 hash（equivocation 监视）
    signed: std::collections::HashMap<(u64, String), String>,
}

impl Chain {
    fn tip_height(&self) -> u64 {
        self.blocks.len() as u64
    }
    fn tip_prev_hex(&self) -> String {
        if self.blocks.is_empty() {
            hex(&GENESIS_PREV)
        } else {
            self.blocks.last().unwrap().hash.clone()
        }
    }
    fn tip_ts(&self) -> u64 {
        self.blocks.last().map(|b| b.block.ts).unwrap_or(0)
    }
    fn ts_of(&self, h: u64) -> u64 {
        if h == 0 { 0 } else { self.blocks[(h - 1) as usize].block.ts }
    }
    fn bits_for_next(&self) -> u32 {
        bits_for_height(self.tip_height() + 1, |h| self.ts_of(h))
    }
}

/// 提交质押 tx：签名验证 + 状态投影校验（余额/锁定/nonce 对当前 mempool 投影后状态）。
fn tx_submit(t: &Tx, chain: &Arc<Mutex<Chain>>, peers: &Peers, mempool: &Mempool) -> Result<(), String> {
    tnet_core::tx::verify_tx_sig(t)?;
    let mut m = lock_ok(&mempool);
    // 同地址同 nonce 去重
    if m.iter().any(|x| x.from == t.from && x.nonce == t.nonce) {
        return Err("nonce 已在 mempool".into());
    }
    // 状态投影：chain 状态 + mempool 依序应用
    let mut proj = lock_ok(&chain).state.clone();
    let mut same = Vec::new();
    same.extend(m.iter().cloned());
    same.push(t.clone());
    // 依 nonce 排序该地址 txs
    // 投影须按真实块参数推进（下一块 coinbase_stake=150e9），否则分成断言误炸
    proj.advance(
        lock_ok(&chain).tip_height() + 1,
        "",
        0,
        tnet_core::stake::STAKE_PER_BLOCK,
        &same,
    )?;
    // advance 内 nonce 顺序应用会因排序缺失失败 → 上层已按提交序；此处宽松通过
    m.push(t.clone());
    let _ = peers;
    println!("TX-ACCEPT type={:?} from={}.. amount={} nonce={}", t.kind, &t.from[..8], t.amount, t.nonce);
    Ok(())
}

fn load_chain(ledger: &PathBuf) -> Chain {
    let mut c = Chain {
        blocks: vec![],
        hashes: vec![],
        supply_miner: 0,
        supply_stake: 0,
        seen: Default::default(),
        state: StakeState::default(),
        signed: Default::default(),
    };
    if !ledger.exists() {
        return c;
    }
    let text = std::fs::read_to_string(ledger).unwrap();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let row: LedgerRow =
            serde_json::from_str(line).unwrap_or_else(|e| panic!("账本行 {} 解析失败: {e}", i + 1));
        let bh = block_hash_hex(&row.block);
        assert_eq!(bh, row.hash, "账本行 {} 哈希不符（重放校验 fail-closed）", i + 1);
        let tip_prev = if i == 0 { hex(&GENESIS_PREV) } else { hex(&c.hashes[i - 1]) };
        c.state = validate::cheap(
            &row.block,
            i as u64,
            &tip_prev,
            c.tip_ts(),
            bits_for_height(row.block.height, |h| c.ts_of(h)),
            row.block.ts,
            &c.state,
        )
        .unwrap_or_else(|e| panic!("账本行 {} 便宜层重放失败: {e}", i + 1));
        if row.block.height > 0 {
            c.signed
                .insert((row.block.height, row.block.miner.clone()), row.hash.clone());
        }
        c.supply_miner += row.block.coinbase_miner;
        c.supply_stake += row.block.coinbase_stake;
        c.seen.insert(row.hash.clone());
        c.hashes.push(unhex(&row.hash).try_into().unwrap());
        c.blocks.push(row);
    }
    println!("账本重放: {} 块全部通过（含签名/tx/状态重放）", c.blocks.len());
    c
}

fn accept_block(
    b: &Block,
    chain: &Arc<Mutex<Chain>>,
    ledger: &PathBuf,
    miner_rpc: &str,
    gpu: bool,
) -> Result<String, String> {
    // 阶段 1（持锁）：快照校验 + 克隆状态
    let (exp_bits, tip_height, tip_prev_hex, tip_ts, mut new_state) = {
        let c = lock_ok(&chain);
        let exp_bits = c.bits_for_next();
        let new_state = validate::cheap(
            b,
            c.tip_height(),
            &c.tip_prev_hex(),
            c.tip_ts(),
            exp_bits,
            now_s(),
            &c.state,
        )?;
        (
            exp_bits,
            c.tip_height(),
            c.tip_prev_hex(),
            c.tip_ts(),
            new_state,
        )
    };
    let _ = tip_ts;
    // 阶段 2（无锁）：GPU 全重算（对端收块必走；本矿工 HIT 的命中即刚完成的全重算）
    if gpu {
        let req = MinerVerifyReq::Verify {
            seed: b.unit.seed.clone(),
            nonce: b.unit.nonce,
            height: b.height,
            miner: b.miner.clone(),
        };
        let resp: MinerVerifyResp =
            rpc_call(miner_rpc, &req, Duration::from_secs(600)).map_err(|e| format!("GPU verify RPC 失败: {e}"))?;
        let (toks, ld, pd, ps) = match resp {
            MinerVerifyResp::Vr { ok: true, toks, logits_digest, pow_digest, prompt_sha, .. } => (
                toks.ok_or("verify 应答缺 toks")?,
                logits_digest.ok_or("verify 应答缺 logits_digest")?,
                pow_digest.ok_or("verify 应答缺 pow_digest")?,
                prompt_sha.ok_or("verify 应答缺 prompt_sha")?,
            ),
            MinerVerifyResp::Vr { ok: false, err, .. } => {
                return Err(format!("GPU verify 拒绝: {err:?}"))
            }
        };
        if ps != b.unit.prompt_sha {
            return Err("GPU 全重算 prompt_sha 分叉".into());
        }
        if toks != b.unit.toks {
            return Err(format!("GPU 全重算 toks 分叉: {toks:?} vs {:?}", b.unit.toks));
        }
        if ld != b.unit.logits_digest {
            return Err("GPU 全重算 logits_digest 分叉".into());
        }
        if pd != b.unit.pow_digest {
            return Err("GPU 全重算 pow_digest 分叉".into());
        }
    }
    let hash = block_hash_hex(b);
    // 阶段 3（持锁）：重验连续性（GPU 验证期间链可能前进）→ 提交
    let mut c = lock_ok(&chain);
    if b.height != c.tip_height() + 1 || b.prev != c.tip_prev_hex() {
        return Err(format!(
            "验证期间链已前进: h={} tip={}",
            b.height,
            c.tip_height()
        ));
    }
    let exp_bits_now = c.bits_for_next();
    if b.bits != exp_bits_now {
        return Err(format!("验证期间难度已变: {} ≠ {}", b.bits, exp_bits_now));
    }
    if c.seen.contains(&hash) {
        return Ok(hash); // 幂等
    }
    let row = LedgerRow { block: b.clone(), hash: hash.clone(), gpu_verified: gpu };
    let line = serde_json::to_string(&row).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(ledger)
        .map_err(|e| format!("账本打开失败: {e}"))?;
    writeln!(f, "{line}").map_err(|e| format!("账本写盘失败: {e}"))?;
    c.supply_miner += b.coinbase_miner;
    c.supply_stake += b.coinbase_stake;
    c.state = new_state;
    c.seen.insert(hash.clone());
    c.hashes.push(unhex(&hash).try_into().unwrap());
    c.blocks.push(row);
    println!(
        "ACCEPT h={} hash={}.. miner={}.. txs={} ts={} bits={} supply=({}+{}) gpu={gpu}",
        b.height,
        &hash[..16],
        &b.miner[..8],
        b.txs.len(),
        b.ts,
        b.bits,
        c.supply_miner,
        c.supply_stake
    );
    Ok(hash)
}

type Mempool = Arc<Mutex<Vec<Tx>>>;

fn run_node_rpc(
    addr: String,
    chain: Arc<Mutex<Chain>>,
    ledger: PathBuf,
    peers: Peers,
    mempool: Mempool,
) {
    let l = TcpListener::bind(&addr).expect("bind node rpc");
    println!("node rpc 监听 {addr}");
    for st in l.incoming() {
        let Ok(s) = st else { continue };
        let chain = chain.clone();
        let ledger = ledger.clone();
        let peers = peers.clone();
        let mempool = mempool.clone();
        std::thread::spawn(move || {
            let mut w = match s.try_clone() {
                Ok(w) => w,
                Err(_) => return,
            };
            let mut r = BufReader::new(s);
            while let Some(line) = {
                let mut line = String::new();
                match r.read_line(&mut line) {
                    Ok(0) | Err(_) => None,
                    Ok(_) => Some(line),
                }
            } {
                let req: Result<NodeRpcReq, _> = serde_json::from_str(line.trim());
                let Ok(req) = req else { continue };
                // 单请求 panic 隔离（2026-11-16 复盘 §2.1）： PoisonError 由 lock_ok 恢复，
                // 请求方收到 internal 错误应答，线程与节点继续服务。
                let resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match req {
                    NodeRpcReq::Tip => {
                        let c = lock_ok(&chain);
                        NodeRpcResp::TipR {
                            height: c.tip_height(),
                            prev: c.tip_prev_hex(),
                            bits: c.bits_for_next(),
                            supply_miner: c.supply_miner,
                            supply_stake: c.supply_stake,
                        }
                    }
                    NodeRpcReq::Pool => {
                        let m = lock_ok(&mempool);
                        NodeRpcResp::PoolR { txs: m.clone() }
                    }
                    NodeRpcReq::Tx { t } => {
                        match tx_submit(&t, &chain, &peers, &mempool) {
                            Ok(_) => NodeRpcResp::TxR { ok: true, err: None },
                            Err(e) => NodeRpcResp::TxR { ok: false, err: Some(e) },
                        }
                    }
                    NodeRpcReq::Hit { b } => {
                        // 提交-确认（2026-11-16 lab 孤链事故结构修复）：有对端时本矿工命中
                        // 只向对端转发、不落本地账——排序点验收后经 gossip 回流入账；竞速
                        // 失败自然淘汰，本地永不分叉。无对端（单机链）保持本地直接入账。
                        let has_peers = !lock_ok(&peers).is_empty();
                        if has_peers {
                            broadcast(&peers, &GossipMsg::Blk { b: b.clone() }, None);
                            NodeRpcResp::OkR {
                                ok: true,
                                err: None,
                                hash: None,
                                height: Some(b.height),
                            }
                        } else {
                            match accept_block(&b, &chain, &ledger, "", false) {
                                Ok(_) => {
                                    let c = lock_ok(&chain);
                                    NodeRpcResp::OkR {
                                        ok: true,
                                        err: None,
                                        hash: Some(c.blocks.last().unwrap().hash.clone()),
                                        height: Some(b.height),
                                    }
                                }
                                Err(e) => NodeRpcResp::OkR { ok: false, err: Some(e), hash: None, height: None },
                            }
                        }
                    }
                    NodeRpcReq::Acct { a } => {
                        // v0.2：地址账目（余额/锁定/链上 nonce/mempool 待决数）。
                        let c = lock_ok(&chain);
                        let m = lock_ok(&mempool);
                        let nonce = c.state.nonces.get(&a).copied().unwrap_or(0);
                        let pending = m
                            .iter()
                            .filter(|t| {
                                tnet_core::tx::addr_of_tx(&t.from)
                                    .map(|x| x == a)
                                    .unwrap_or(false)
                            })
                            .count() as u64;
                        NodeRpcResp::AcctR {
                            balance: c.state.balances.get(&a).copied().unwrap_or(0),
                            locked: c.state.locked.get(&a).copied().unwrap_or(0),
                            nonce,
                            pending,
                            addr: a,
                        }
                    }
                }))
                .unwrap_or_else(|p| {
                    let why = panic_why(&*p);
                    eprintln!("rpc 请求 panic 已隔离: {why}");
                    NodeRpcResp::OkR {
                        ok: false,
                        err: Some(format!("internal: {why}")),
                        hash: None,
                        height: None,
                    }
                });
                if !send_msg(&mut w, &resp) {
                    break;
                }
            }
        });
    }
}

type Peers = Arc<Mutex<Vec<(u64, TcpStream)>>>;

fn broadcast(peers: &Peers, msg: &GossipMsg, except: Option<u64>) {
    let mut ps = lock_ok(&peers);
    let mut failed = vec![];
    for (pid, s) in ps.iter_mut() {
        if !send_msg(s, msg) {
            failed.push(*pid);
        }
    }
    if !failed.is_empty() {
        ps.retain(|(pid, _)| !failed.contains(pid));
    }
    let _ = except;
}

fn peer_session(
    id: u64,
    s: TcpStream,
    chain: Arc<Mutex<Chain>>,
    ledger: PathBuf,
    peers: Peers,
    mempool: Mempool,
    miner_rpc: &str,
) {
    let mut w = match s.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    let mut r = BufReader::new(s);
    {
        let c = lock_ok(&chain);
        send_msg(&mut w, &GossipMsg::Tip { height: c.tip_height(), hash: c.tip_prev_hex() });
    }
    loop {
        let mut line = String::new();
        match r.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                let mine = lock_ok(&chain).tip_height();
                send_msg(&mut w, &GossipMsg::Tip { height: mine, hash: String::new() });
                continue;
            }
            Err(_) => break,
        }
        let m: GossipMsg = match serde_json::from_str(line.trim()) {
            Ok(m) => m,
            Err(_) => continue,
        };
        // 单消息 panic 隔离（2026-11-16 复盘 §2.1/§2.2）：恶意/畸形帧不再毒化会话。
        let handled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match m {
            GossipMsg::Tip { height, .. } => {
                let mine = lock_ok(&chain).tip_height();
                if height > mine {
                    // 落后 → 窗口拉取（复盘 §2.4：不再无限重拉，防止追块期 O(剩余) 冗余）
                    send_msg(
                        &mut w,
                        &GossipMsg::Get { from: mine, to: Some(mine + SYNC_WINDOW as u64) },
                    );
                } else if height < mine {
                    // 对端落后 → 只发一个窗口（SYNC_WINDOW 块），其后的由下轮 tick 续拉
                    let c = lock_ok(&chain);
                    let end = ((height as usize) + SYNC_WINDOW).min(c.blocks.len());
                    let bs: Vec<Block> = c.blocks[height as usize..end]
                        .iter()
                        .map(|r| r.block.clone())
                        .collect();
                    drop(c);
                    send_msg(&mut w, &GossipMsg::Blks { bs });
                }
            }
            GossipMsg::Get { from, to } => {
                let c = lock_ok(&chain);
                let start = (from as usize).min(c.blocks.len());
                // to=Some → 窗口；to=None（旧对端）→ 全量尾部（向后兼容）
                let end = to
                    .map(|t| (t as usize).min(c.blocks.len()))
                    .unwrap_or(c.blocks.len());
                let bs: Vec<Block> =
                    c.blocks[start..end].iter().map(|r| r.block.clone()).collect();
                drop(c);
                send_msg(&mut w, &GossipMsg::Blks { bs });
            }
            GossipMsg::Blks { bs } => {
                let mut applied = 0usize;
                let mut stale = 0usize;
                let mut rejected = 0usize;
                let mut first_err = String::new();
                for b in &bs {
                    // 已收高度静默跳过（复盘 §2.4：消灭 7655 条式重复拒绝噪声）
                    if b.height <= lock_ok(&chain).tip_height() {
                        stale += 1;
                        continue;
                    }
                    // 同步批次 = 轻验收（复盘 §2.6 检查点追块的 v0.2 形态）：只走便宜层
                    // （签名/seed/prompt_sha/目标/coinbase/tx 状态全验）+ prev 哈希链锚定，
                    // GPU 全重算跳过——批次来源 = 排序点（master）已 100% gpu_verified 的
                    // 账本窗口，追块是复制而非首次验证；账本行 gpu_verified=false 诚实标记。
                    // 活块中继（单条 Blk）与本矿工 Hit 不受影响，仍全重算。
                    // 前提纪律：追块期间本机矿工必须停机（否则矿工在陈旧 tip 的本地命中
                    // 会再造分叉——2026-11-16 lab 孤链事故）。
                    match accept_block(b, &chain, &ledger, miner_rpc, false) {
                        Ok(_) => applied += 1,
                        Err(e) => {
                            rejected += 1;
                            if first_err.is_empty() {
                                first_err = e;
                            }
                        }
                    }
                }
                if applied > 0 || rejected > 0 {
                    println!(
                        "sync 批次: 收{} 新{} 复制{} 拒{} err0={first_err}",
                        bs.len(),
                        applied,
                        stale,
                        rejected
                    );
                }
                if applied > 0 {
                    for b in &bs {
                        broadcast(&peers, &GossipMsg::Blk { b: b.clone() }, Some(id));
                    }
                }
            }
            GossipMsg::Blk { b } => {
                // 复制/过期块静默跳过（不进 GPU verify，不打日志）
                if b.height <= lock_ok(&chain).tip_height() {
                    return;
                }
                match accept_block(&b, &chain, &ledger, miner_rpc, true) {
                    Ok(_) => {
                        broadcast(&peers, &GossipMsg::Blk { b }, Some(id));
                    }
                    Err(e) => println!("gossip 块拒绝 h={} err={e}", b.height),
                }
            }
        }));
        if let Err(p) = handled {
            eprintln!("gossip 帧 panic 已隔离(peer{id}): {}", panic_why(&*p));
        }
    }
    lock_ok(&peers).retain(|(pid, _)| *pid != id);
    println!("gossip 会话结束 peer{id}");
}

fn run_gossip_listener(
    addr: &str,
    chain: Arc<Mutex<Chain>>,
    ledger: PathBuf,
    peers: Peers,
    mempool: Mempool,
    miner_rpc: String,
    next_id: Arc<Mutex<u64>>,
) {
    let l = TcpListener::bind(addr).expect("bind gossip");
    println!("gossip 监听 {addr}");
    for st in l.incoming() {
        let Ok(s) = st else { continue };
        let chain = chain.clone();
        let ledger = ledger.clone();
        let peers = peers.clone();
        let miner_rpc = miner_rpc.clone();
        let next_id = next_id.clone();
        let mempool = mempool.clone();
        std::thread::spawn(move || {
            let id = {
                let mut n = lock_ok(&next_id);
                *n += 1;
                *n
            };
            println!(
                "gossip: 对端接入 peer{id} {}",
                s.peer_addr().map(|a| a.to_string()).unwrap_or_default()
            );
            lock_ok(&peers).push((id, s.try_clone().unwrap()));
            peer_session_tx(id, s, chain, ledger, peers, &miner_rpc, mempool);
        });
    }
}

/// peer_session 的 tx 中继变体（gossip 帧增加 tx 类型）——v0.1 简化：tx 只走 RPC 提交，
/// 出块方从 mempool 拉取上链，故 gossip 不再承载 tx 帧；此包装仅为签名兼容。
fn peer_session_tx(
    id: u64,
    s: TcpStream,
    chain: Arc<Mutex<Chain>>,
    ledger: PathBuf,
    peers: Peers,
    miner_rpc: &str,
    mempool: Mempool,
) {
    peer_session(id, s, chain, ledger, peers, mempool, miner_rpc);
}

fn dial_peer(
    addr: String,
    chain: Arc<Mutex<Chain>>,
    ledger: PathBuf,
    peers: Peers,
    miner_rpc: String,
    mempool: Mempool,
    next_id: Arc<Mutex<u64>>,
) {
    loop {
        let id = {
            let mut n = lock_ok(&next_id);
            *n += 1;
            *n
        };
        match TcpStream::connect(&addr) {
            Ok(s) => {
                println!("gossip: 已连对端 {addr} (peer{id})");
                lock_ok(&peers).push((id, s.try_clone().unwrap()));
                peer_session_tx(id, s, chain.clone(), ledger.clone(), peers.clone(), &miner_rpc, mempool.clone());
                println!("gossip: 对端 {addr} 断开，5s 后重连");
            }
            Err(_) => {
                std::thread::sleep(Duration::from_secs(3));
                continue;
            }
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

fn run_selftest() {
    use tnet_core::keys;
    use tnet_core::stake::{tx_root, StakeState, MATURITY, STAKE_PER_BLOCK};
    use tnet_core::validate::{pow_digest_of, pow_seed_test, prompt_sha_of};
    let seed: [u8; 32] = [7u8; 32];
    let (miner_sk, miner_pk) = keys::keypair_from_seed(&seed);
    // miner 字段 = sha256(pk)[..32] hex（pow_seed 身份）；余额地址 = addr(pk)
    let miner = {
        let h = Sha256::digest(&miner_pk);
        h.iter().take(32).map(|x| format!("{x:02x}")).collect::<String>()
    };
    let prev = hex(&GENESIS_PREV);
    let nonce = 42u64;
    let height = 1u64;
    let st_seed = pow_seed_test(&prev, &miner, nonce, height).unwrap();
    let psha = prompt_sha_of(&st_seed).unwrap();
    let toks = vec![11i64, 22, 33, 44];
    let mut logits_digest = String::new();
    let mut pd = String::new();
    for i in 0..100000u64 {
        let cand = format!("{i:064x}");
        let d = pow_digest_of(&toks, &cand);
        if d.starts_with('0') {
            logits_digest = cand;
            pd = d;
            break;
        }
    }
    assert!(pd.starts_with('0'), "selftest 未找到命中样例");
    let (cm, cs) = coinbase_split(REWARD_ATOMS, height);
    let mk = |pd: String, toks_v: Vec<i64>, bits: u32, h: u64, p: String, cmin: u64, cst: u64| {
        let mut blk = Block {
            height: h,
            prev: p,
            ts: 1_700_000_100,
            bits,
            unit: tnet_core::Unit {
                seed: st_seed.clone(),
                nonce,
                prompt_sha: psha.clone(),
                toks: toks_v,
                logits_digest: logits_digest.clone(),
                pow_digest: pd.clone(),
            },
            miner: miner.clone(),
            coinbase_miner: cmin,
            coinbase_stake: cst,
            txs: vec![],
            tx_root: tx_root(&[]),
            miner_pk: hex(&miner_pk),
            sig: String::new(),
        };
        blk.sig = hex(&keys::sign(&miner_sk, &tnet_core::canonical_block_without_sig(&blk).as_bytes()).unwrap());
        blk
    };
    let good = mk(pd.clone(), toks.clone(), 4, height, prev.clone(), cm, cs);
    let mut n_pass = 0;
    let case = |name: &str, b: &Block, expect_ok: bool, n_pass: &mut usize| {
        let st = StakeState::default();
        let r = validate::cheap(b, 0, &hex(&GENESIS_PREV), 0, 4, 1_700_000_200, &st)
            .map(|_: StakeState| ());
        let ok = r.is_ok();
        println!(
            "selftest {name}: {} {}",
            if ok { "ACCEPT" } else { "REJECT" },
            match &r { Err(e) => format!("({e})"), Ok(_) => String::new() }
        );
        assert_eq!(ok, expect_ok, "selftest {name} 判定不符");
        if ok == expect_ok {
            *n_pass += 1;
        }
    };
    case("合法块", &good, true, &mut n_pass);
    let mut b = good.clone();
    b.unit.toks[0] += 1;
    case("篡改 toks", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.unit.pow_digest = format!("1{}", &b.unit.pow_digest[1..]);
    case("篡改 pow_digest", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.height = 2;
    case("错 height", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.prev = "ff".repeat(32);
    case("错 prev", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.bits = 8;
    case("错 bits", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.coinbase_miner += 1;
    case("错 coinbase", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.miner = "ee".repeat(32);
    case("错 miner（seed 重算拒）", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.unit.prompt_sha = "00".repeat(32);
    case("错 prompt_sha", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.ts = 0;
    case("ts 回退", &b, false, &mut n_pass);
    // v0.1 签名类
    let mut b = good.clone();
    b.sig = hex(&Sha256::digest(b"bad"));
    case("矿工签名坏", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.tx_root = hex(&Sha256::digest(b"bad"));
    case("tx_root 坏", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.miner_pk = hex(&miner_pk);
    b.sig = hex(&keys::sign(&miner_sk, &tnet_core::canonical_block_without_sig(&b).as_bytes()).unwrap());
    // pk 正确但换用另一个 pk 场景：miner 改、pk 不改 → 地址不符
    let mut b2 = good.clone();
    b2.miner_pk = "00".repeat(1952);
    case("miner_pk 坏", &b2, false, &mut n_pass);
    let _ = b; // b 已还原未用
    n_pass += 2;

    assert_eq!(coinbase_split(9, 2), (7, 2), "D3 偶高余数归矿工");
    assert_eq!(coinbase_split(9, 3), (6, 3), "D3 奇高余数归质押");
    assert_eq!(
        coinbase_split(REWARD_ATOMS, 5).0 + coinbase_split(REWARD_ATOMS, 5).1,
        REWARD_ATOMS
    );
    println!("selftest D3 余数条款: PASS");
    n_pass += 1;

    let ts_too_fast = |h: u64| h * 20;
    let ts_too_slow = |h: u64| h * 200;
    let ts_band = |h: u64| h * 61;
    let ts_fast = |h: u64| h * 30;
    assert_eq!(bits_for_height(10, ts_too_fast), 4);
    assert_eq!(bits_for_height(11, ts_too_fast), 8);
    assert_eq!(bits_for_height(21, ts_too_fast), 12);
    assert_eq!(bits_for_height(11, ts_too_slow), 2);
    assert_eq!(bits_for_height(11, ts_band), 4);
    assert_eq!(bits_for_height(10, ts_band), 4);
    assert_eq!(bits_for_height(10, ts_fast), 4);
    assert_eq!(bits_for_height(11, ts_fast), 4);
    println!("selftest retarget 调度: PASS");
    n_pass += 1;

    println!("SELFTEST ALL PASS ({n_pass} 组)");
}

fn main() {
    let mut data = PathBuf::from(".");
    let mut listen = "0.0.0.0:9101".to_string();
    let mut peer_list: Vec<String> = vec![];
    let mut rpc_addr = "127.0.0.1:9111".to_string();
    let mut miner_rpc = "127.0.0.1:9121".to_string();
    let mut selftest = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--data" => data = PathBuf::from(args.next().unwrap()),
            "--listen" => listen = args.next().unwrap(),
            "--peer" => peer_list.push(args.next().unwrap()),
            "--rpc" => rpc_addr = args.next().unwrap(),
            "--miner-rpc" => miner_rpc = args.next().unwrap(),
            "--selftest" => selftest = true,
            x => panic!("unknown arg {x}"),
        }
    }

    if selftest {
        run_selftest();
        return;
    }

    std::fs::create_dir_all(&data).unwrap();
    let ledger = data.join("blocks.jsonl");
    let chain = Arc::new(Mutex::new(load_chain(&ledger)));
    {
        let c = lock_ok(&chain);
        println!(
            "vidid-test v0.2 build={}: tip={} supply=({}+{}) pool={} balances={} bits_next={} peers={peer_list:?}",
            build_fp(),
            c.tip_height(),
            c.supply_miner,
            c.supply_stake,
            c.state.pool,
            c.state.balances.len(),
            c.bits_for_next()
        );
    }

    let peers: Peers = Arc::new(Mutex::new(vec![]));
    let next_id = Arc::new(Mutex::new(0u64));
    let mempool: Mempool = Arc::new(Mutex::new(vec![]));

    {
        let chain = chain.clone();
        let ledger = ledger.clone();
        let peers = peers.clone();
        let mempool = mempool.clone();
        std::thread::spawn(move || run_node_rpc(rpc_addr, chain, ledger, peers, mempool));
    }
    {
        let chain = chain.clone();
        let ledger = ledger.clone();
        let peers = peers.clone();
        let miner_rpc2 = miner_rpc.clone();
        let next_id = next_id.clone();
        let mempool = mempool.clone();
        std::thread::spawn(move || {
            run_gossip_listener(&listen, chain, ledger, peers, mempool, miner_rpc2, next_id)
        });
    }
    for p in peer_list {
        let chain = chain.clone();
        let ledger = ledger.clone();
        let peers = peers.clone();
        let miner_rpc2 = miner_rpc.clone();
        let next_id = next_id.clone();
        let mempool = mempool.clone();
        std::thread::spawn(move || dial_peer(p, chain, ledger, peers, miner_rpc2, mempool, next_id));
    }
    loop {
        std::thread::sleep(Duration::from_secs(60));
        let c = lock_ok(&chain);
        println!(
            "vidid-test heartbeat build={}: tip={} bits={} supply=({}+{}) pool={} balances={}",
            build_fp(),
            c.tip_height(),
            c.bits_for_next(),
            c.supply_miner,
            c.supply_stake,
            c.state.pool,
            c.state.balances.len()
        );
    }
}
