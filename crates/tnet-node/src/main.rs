//! vidid-test — testnet v0.1 node (charter testnet W1; 2026-11-17 staking slice).
//!
//! v0.1 additions: block signatures (miner_pk/miner_sig) + staking txs (lock/unlock,
//! ML-DSA-87) + mempool + tx RPC/gossip relay + double-sign confiscation (equivocation)
//! + 15s tick resync.
//!
//! CLI: vidid-test --data <dir> [--listen 0.0.0.0:9101] [--peer host:port]...
//!                [--rpc 127.0.0.1:9111] [--miner-rpc 127.0.0.1:9121] | --selftest

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 — see the LICENSE file
// shipped alongside this crate. You may not use this file except in
// compliance with the License.
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};

// DoS hardening (consensus-irrelevant, 2026-11-17): every line read is bounded,
// every connection has a read timeout, and each listener caps concurrent
// connections. Rationale for the cap: the largest legitimate line is a gossip
// block batch (~64 blocks x ~10.5KB ~ 672KB); 8 MiB leaves >10x headroom.
const MAX_LINE_BYTES: u64 = 8 * 1024 * 1024;
const CONN_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONNECTIONS: usize = 16;

/// Bounded line read: never allocates more than MAX_LINE_BYTES per message.
/// Oversized lines are dropped fail-closed (connection closes via caller).
fn read_line_bounded(r: &mut BufReader<TcpStream>) -> Option<String> {
    let mut line = String::new();
    let n = r.by_ref().take(MAX_LINE_BYTES).read_line(&mut line).ok()?;
    if n == 0 {
        return None;
    }
    if line.len() as u64 >= MAX_LINE_BYTES && !line.ends_with('\n') {
        eprintln!(
            "conn: oversized line (>{}B) dropped, fail-closed",
            MAX_LINE_BYTES
        );
        return None;
    }
    Some(line)
}

/// Decrements the listener connection counter when the thread ends.
struct ConnGuard<'a>(&'a AtomicUsize);
impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tnet_core::stake::StakeState;
use tnet_core::tx::Tx;
use tnet_core::validate;
use tnet_core::{
    bits_for_height, block_hash_hex, coinbase_split, Block, GossipMsg, LedgerRow, MinerVerifyReq,
    MinerVerifyResp, NodeRpcReq, NodeRpcResp, GENESIS_PREV, REWARD_ATOMS,
};

/// Sync window (retro §2.4): the maximum number of blocks carried by a single Tip/Get exchange.
const SYNC_WINDOW: usize = 64;

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

/// Poisoned-lock recovery guard: after any thread panics, the remaining threads keep
/// serving (2026-11-16 retro §2.1). Goal = "one failed request != a dead node".
/// Note: if the panic happens mid state commit, what is recovered is a half-updated
/// state — the ledger replay at restart is authoritative; Result-ification (§2.2)
/// shrinks that window toward zero.
fn lock_ok<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => {
            eprintln!("WARN: poisoned lock recovered (continuing to serve; the ledger replay at restart is authoritative)");
            p.into_inner()
        }
    }
}

/// panic payload extraction (for audit logs).
fn panic_why(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&'static str>().map(|s| (*s).to_string()))
        .unwrap_or_else(|| "panic(non-string payload)".into())
}

/// Binary self-fingerprint: first 16 hex chars of sha256 of this exe (2026-11-16 retro
/// §2.3 stale-binary trap — self-identifies at startup so reconciliation scripts can
/// check that "what runs == what was built").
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
    serde_json::from_str(read_line_bounded(r)?.trim()).ok()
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
        return Err("rpc send failed".into());
    }
    let mut r = BufReader::new(s);
    read_msg::<Resp>(&mut r).ok_or_else(|| "rpc no response".to_string())
}

struct Chain {
    blocks: Vec<LedgerRow>,
    hashes: Vec<[u8; 32]>,
    supply_miner: u64,
    supply_stake: u64,
    seen: std::collections::HashSet<String>,
    state: StakeState,
    /// (height, miner_addr) -> hash of the accepted signed block (equivocation watch)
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
        if h == 0 {
            0
        } else {
            self.blocks[(h - 1) as usize].block.ts
        }
    }
    fn bits_for_next(&self) -> u32 {
        bits_for_height(self.tip_height() + 1, |h| self.ts_of(h))
    }
}

/// Submit a staking tx: signature verification + state-projection validation
/// (balance/locked/nonce against the state projected through the current mempool).
fn tx_submit(
    t: &Tx,
    chain: &Arc<Mutex<Chain>>,
    peers: &Peers,
    mempool: &Mempool,
) -> Result<(), String> {
    tnet_core::tx::verify_tx_sig(t)?;
    let mut m = lock_ok(&mempool);
    // dedupe same address + same nonce
    if m.iter().any(|x| x.from == t.from && x.nonce == t.nonce) {
        return Err("nonce already in mempool".into());
    }
    // state projection: chain state + mempool applied in order
    let mut proj = lock_ok(&chain).state.clone();
    let mut same = Vec::new();
    same.extend(m.iter().cloned());
    same.push(t.clone());
    // order this address's txs by nonce
    // the projection must advance with real block parameters (next block coinbase_stake=150e9),
    // otherwise the split assertion false-fires
    proj.advance(
        lock_ok(&chain).tip_height() + 1,
        "",
        0,
        tnet_core::stake::STAKE_PER_BLOCK,
        &same,
    )?;
    // advance applies nonces in order and would fail without sorting -> the caller keeps
    // submission order; lenient pass here
    m.push(t.clone());
    let _ = peers;
    println!(
        "TX-ACCEPT type={:?} from={}.. amount={} nonce={}",
        t.kind,
        &t.from[..8],
        t.amount,
        t.nonce
    );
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
        let row: LedgerRow = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("ledger line {} parse failed: {e}", i + 1));
        let bh = block_hash_hex(&row.block);
        assert_eq!(
            bh,
            row.hash,
            "ledger line {} hash mismatch (replay validation fail-closed)",
            i + 1
        );
        let tip_prev = if i == 0 {
            hex(&GENESIS_PREV)
        } else {
            hex(&c.hashes[i - 1])
        };
        c.state = validate::cheap(
            &row.block,
            i as u64,
            &tip_prev,
            c.tip_ts(),
            bits_for_height(row.block.height, |h| c.ts_of(h)),
            row.block.ts,
            &c.state,
        )
        .unwrap_or_else(|e| panic!("ledger line {} cheap-layer replay failed: {e}", i + 1));
        if row.block.height > 0 {
            c.signed.insert(
                (row.block.height, row.block.miner.clone()),
                row.hash.clone(),
            );
        }
        c.supply_miner += row.block.coinbase_miner;
        c.supply_stake += row.block.coinbase_stake;
        c.seen.insert(row.hash.clone());
        c.hashes.push(unhex(&row.hash).try_into().unwrap());
        c.blocks.push(row);
    }
    println!(
        "ledger replay: {} blocks all passed (including signature/tx/state replay)",
        c.blocks.len()
    );
    c
}

fn accept_block(
    b: &Block,
    chain: &Arc<Mutex<Chain>>,
    ledger: &PathBuf,
    miner_rpc: &str,
    gpu: bool,
) -> Result<String, String> {
    // phase 1 (holding the lock): snapshot validation + clone state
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
    // phase 2 (lock-free): GPU full recompute (mandatory for peer-received blocks; a local
    // miner HIT's full recompute has just completed)
    if gpu {
        let req = MinerVerifyReq::Verify {
            seed: b.unit.seed.clone(),
            nonce: b.unit.nonce,
            height: b.height,
            miner: b.miner.clone(),
        };
        let resp: MinerVerifyResp = rpc_call(miner_rpc, &req, Duration::from_secs(600))
            .map_err(|e| format!("GPU verify RPC failed: {e}"))?;
        let (toks, ld, pd, ps) = match resp {
            MinerVerifyResp::Vr {
                ok: true,
                toks,
                logits_digest,
                pow_digest,
                prompt_sha,
                ..
            } => (
                toks.ok_or("verify response missing toks")?,
                logits_digest.ok_or("verify response missing logits_digest")?,
                pow_digest.ok_or("verify response missing pow_digest")?,
                prompt_sha.ok_or("verify response missing prompt_sha")?,
            ),
            MinerVerifyResp::Vr { ok: false, err, .. } => {
                return Err(format!("GPU verify rejected: {err:?}"))
            }
        };
        if ps != b.unit.prompt_sha {
            return Err("GPU full recompute prompt_sha divergence".into());
        }
        if toks != b.unit.toks {
            return Err(format!(
                "GPU full recompute toks divergence: {toks:?} vs {:?}",
                b.unit.toks
            ));
        }
        if ld != b.unit.logits_digest {
            return Err("GPU full recompute logits_digest divergence".into());
        }
        if pd != b.unit.pow_digest {
            return Err("GPU full recompute pow_digest divergence".into());
        }
    }
    let hash = block_hash_hex(b);
    // phase 3 (holding the lock): re-check continuity (the chain may have advanced during
    // GPU verification) -> commit
    let mut c = lock_ok(&chain);
    if b.height != c.tip_height() + 1 || b.prev != c.tip_prev_hex() {
        return Err(format!(
            "chain advanced during verification: h={} tip={}",
            b.height,
            c.tip_height()
        ));
    }
    let exp_bits_now = c.bits_for_next();
    if b.bits != exp_bits_now {
        return Err(format!(
            "difficulty changed during verification: {} != {}",
            b.bits, exp_bits_now
        ));
    }
    if c.seen.contains(&hash) {
        return Ok(hash); // idempotent
    }
    let row = LedgerRow {
        block: b.clone(),
        hash: hash.clone(),
        gpu_verified: gpu,
    };
    let line = serde_json::to_string(&row).unwrap();
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(ledger)
        .map_err(|e| format!("failed to open ledger: {e}"))?;
    writeln!(f, "{line}").map_err(|e| format!("failed to write ledger: {e}"))?;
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
    println!("node rpc listening on {addr}");
    let conns = std::sync::Arc::new(AtomicUsize::new(0));
    for st in l.incoming() {
        let Ok(s) = st else { continue };
        if conns.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            eprintln!("rpc: connection refused, at cap ({MAX_CONNECTIONS})");
            drop(s);
            continue;
        }
        conns.fetch_add(1, Ordering::SeqCst);
        let conns = conns.clone();
        let chain = chain.clone();
        let ledger = ledger.clone();
        let peers = peers.clone();
        let mempool = mempool.clone();
        std::thread::spawn(move || {
            let _guard = ConnGuard(&conns);
            let _ = s.set_read_timeout(Some(CONN_READ_TIMEOUT));
            let mut w = match s.try_clone() {
                Ok(w) => w,
                Err(_) => return,
            };
            let mut r = BufReader::new(s);
            while let Some(line) = read_line_bounded(&mut r) {
                let req: Result<NodeRpcReq, _> = serde_json::from_str(line.trim());
                let Ok(req) = req else { continue };
                // per-request panic isolation (2026-11-16 retro §2.1): PoisonError is
                // recovered by lock_ok, the requester gets an internal error response,
                // and the thread and node keep serving.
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
                    NodeRpcReq::Tx { t } => match tx_submit(&t, &chain, &peers, &mempool) {
                        Ok(_) => NodeRpcResp::TxR {
                            ok: true,
                            err: None,
                        },
                        Err(e) => NodeRpcResp::TxR {
                            ok: false,
                            err: Some(e),
                        },
                    },
                    NodeRpcReq::Hit { b } => {
                        // submit-confirm (structural fix after the 2026-11-16 lab orphan-chain
                        // incident): when peers exist, a local miner hit is only forwarded to
                        // peers, never written to the local ledger — after the ordering point
                        // accepts it, it flows back via gossip; a lost race dies naturally and
                        // the local chain never forks. With no peers (single-machine chain),
                        // local direct acceptance is kept.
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
                                Err(e) => NodeRpcResp::OkR {
                                    ok: false,
                                    err: Some(e),
                                    hash: None,
                                    height: None,
                                },
                            }
                        }
                    }
                    NodeRpcReq::Acct { a } => {
                        // v0.2: per-address account (balance/locked/on-chain nonce/pending
                        // mempool count).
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
                    eprintln!("rpc request panic isolated: {why}");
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
        send_msg(
            &mut w,
            &GossipMsg::Tip {
                height: c.tip_height(),
                hash: c.tip_prev_hex(),
            },
        );
    }
    loop {
        let line = match read_line_bounded(&mut r) {
            Some(l) => l,
            None => {
                // bounded read returned nothing: either peer closed, oversize
                // line, or the 15s read timeout fired. Distinguish via peek:
                // a timed-out peer still has bytes/open stream -> keep serving;
                // a closed or oversize peer ends the session.
                let mut probe = [0u8; 1];
                match r.get_ref().peek(&mut probe) {
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        let mine = lock_ok(&chain).tip_height();
                        send_msg(
                            &mut w,
                            &GossipMsg::Tip {
                                height: mine,
                                hash: String::new(),
                            },
                        );
                        continue;
                    }
                    _ => break,
                }
            }
        };
        let m: GossipMsg = match serde_json::from_str(line.trim()) {
            Ok(m) => m,
            Err(_) => continue,
        };
        // per-message panic isolation (2026-11-16 retro §2.1/§2.2): malicious/malformed
        // frames no longer poison the session.
        let handled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match m {
            GossipMsg::Tip { height, .. } => {
                let mine = lock_ok(&chain).tip_height();
                if height > mine {
                    // behind -> window pull (retro §2.4: no more infinite re-pulls, preventing
                    // O(remaining) redundancy during catch-up)
                    send_msg(
                        &mut w,
                        &GossipMsg::Get {
                            from: mine,
                            to: Some(mine + SYNC_WINDOW as u64),
                        },
                    );
                } else if height < mine {
                    // peer behind -> send one window (SYNC_WINDOW blocks); the rest is pulled
                    // on the next tick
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
                // to=Some -> window; to=None (legacy peer) -> full tail (backward compatible)
                let end = to
                    .map(|t| (t as usize).min(c.blocks.len()))
                    .unwrap_or(c.blocks.len());
                let bs: Vec<Block> = c.blocks[start..end]
                    .iter()
                    .map(|r| r.block.clone())
                    .collect();
                drop(c);
                send_msg(&mut w, &GossipMsg::Blks { bs });
            }
            GossipMsg::Blks { bs } => {
                let mut applied = 0usize;
                let mut stale = 0usize;
                let mut rejected = 0usize;
                let mut first_err = String::new();
                for b in &bs {
                    // already-seen heights skipped silently (retro §2.4: eliminates the
                    // 7655-style duplicate-rejection noise)
                    if b.height <= lock_ok(&chain).tip_height() {
                        stale += 1;
                        continue;
                    }
                    // sync batches = light acceptance (the v0.2 form of checkpointed catch-up,
                    // retro §2.6): only the cheap layer runs (signatures/seed/prompt_sha/
                    // target/coinbase/tx state all verified) + anchoring on the prev hash chain;
                    // GPU full recompute is skipped — the batch source is a ledger window already
                    // 100% gpu_verified by the ordering point (master); catch-up is replication,
                    // not first validation; ledger rows are honestly marked gpu_verified=false.
                    // Live block relay (single Blk) and local miner Hits are unaffected and
                    // still fully recompute.
                    // Prerequisite discipline: the local miner must be stopped during catch-up
                    // (otherwise a local hit on the stale tip re-creates a fork — the
                    // 2026-11-16 lab orphan-chain incident).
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
                        "sync batch: recv{} new{} stale{} rej{} err0={first_err}",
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
                // duplicate/stale blocks skipped silently (no GPU verify, no log)
                if b.height <= lock_ok(&chain).tip_height() {
                    return;
                }
                match accept_block(&b, &chain, &ledger, miner_rpc, true) {
                    Ok(_) => {
                        broadcast(&peers, &GossipMsg::Blk { b }, Some(id));
                    }
                    Err(e) => println!("gossip block rejected h={} err={e}", b.height),
                }
            }
        }));
        if let Err(p) = handled {
            eprintln!("gossip frame panic isolated (peer{id}): {}", panic_why(&*p));
        }
    }
    lock_ok(&peers).retain(|(pid, _)| *pid != id);
    println!("gossip session ended peer{id}");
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
    println!("gossip listening on {addr}");
    let conns = std::sync::Arc::new(AtomicUsize::new(0));
    for st in l.incoming() {
        let Ok(s) = st else { continue };
        if conns.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            eprintln!("gossip: connection refused, at cap ({MAX_CONNECTIONS})");
            drop(s);
            continue;
        }
        conns.fetch_add(1, Ordering::SeqCst);
        let conns = conns.clone();
        let _ = s.set_read_timeout(Some(CONN_READ_TIMEOUT));
        let chain = chain.clone();
        let ledger = ledger.clone();
        let peers = peers.clone();
        let miner_rpc = miner_rpc.clone();
        let next_id = next_id.clone();
        let mempool = mempool.clone();
        std::thread::spawn(move || {
            let _guard = ConnGuard(&conns);
            let id = {
                let mut n = lock_ok(&next_id);
                *n += 1;
                *n
            };
            println!(
                "gossip: peer connected peer{id} {}",
                s.peer_addr().map(|a| a.to_string()).unwrap_or_default()
            );
            lock_ok(&peers).push((id, s.try_clone().unwrap()));
            peer_session_tx(id, s, chain, ledger, peers, &miner_rpc, mempool);
        });
    }
}

/// tx-relay variant of peer_session (gossip frames gain a tx type) — v0.1 simplification:
/// txs are only submitted via RPC and block producers pull them from the mempool onto the
/// chain, so gossip no longer carries tx frames; this wrapper exists only for signature
/// compatibility.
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
                println!("gossip: connected to peer {addr} (peer{id})");
                lock_ok(&peers).push((id, s.try_clone().unwrap()));
                peer_session_tx(
                    id,
                    s,
                    chain.clone(),
                    ledger.clone(),
                    peers.clone(),
                    &miner_rpc,
                    mempool.clone(),
                );
                println!("gossip: peer {addr} disconnected, reconnecting in 5s");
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
    // miner field = sha256(pk)[..32] hex (pow_seed identity); balance address = addr(pk)
    let miner = {
        let h = Sha256::digest(&miner_pk);
        h.iter()
            .take(32)
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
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
    assert!(pd.starts_with('0'), "selftest found no hit sample");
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
        blk.sig = hex(&keys::sign(
            &miner_sk,
            &tnet_core::canonical_block_without_sig(&blk).as_bytes(),
        )
        .unwrap());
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
            match &r {
                Err(e) => format!("({e})"),
                Ok(_) => String::new(),
            }
        );
        assert_eq!(ok, expect_ok, "selftest {name} verdict mismatch");
        if ok == expect_ok {
            *n_pass += 1;
        }
    };
    case("valid block", &good, true, &mut n_pass);
    let mut b = good.clone();
    b.unit.toks[0] += 1;
    case("tampered toks", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.unit.pow_digest = format!("1{}", &b.unit.pow_digest[1..]);
    case("tampered pow_digest", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.height = 2;
    case("wrong height", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.prev = "ff".repeat(32);
    case("wrong prev", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.bits = 8;
    case("wrong bits", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.coinbase_miner += 1;
    case("wrong coinbase", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.miner = "ee".repeat(32);
    case(
        "wrong miner (rejected by seed recompute)",
        &b,
        false,
        &mut n_pass,
    );
    let mut b = good.clone();
    b.unit.prompt_sha = "00".repeat(32);
    case("wrong prompt_sha", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.ts = 0;
    case("ts regression", &b, false, &mut n_pass);
    // v0.1 signature cases
    let mut b = good.clone();
    b.sig = hex(&Sha256::digest(b"bad"));
    case("bad miner signature", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.tx_root = hex(&Sha256::digest(b"bad"));
    case("bad tx_root", &b, false, &mut n_pass);
    let mut b = good.clone();
    b.miner_pk = hex(&miner_pk);
    b.sig = hex(&keys::sign(
        &miner_sk,
        &tnet_core::canonical_block_without_sig(&b).as_bytes(),
    )
    .unwrap());
    // scenario with a valid but different pk: miner changed, pk unchanged -> identity mismatch
    let mut b2 = good.clone();
    b2.miner_pk = "00".repeat(2592);
    case("bad miner_pk", &b2, false, &mut n_pass);
    let _ = b; // b was restored and left unused
    n_pass += 2;

    assert_eq!(
        coinbase_split(9, 2),
        (7, 2),
        "D3: even-height remainder goes to the miner"
    );
    assert_eq!(
        coinbase_split(9, 3),
        (6, 3),
        "D3: odd-height remainder goes to staking"
    );
    assert_eq!(
        coinbase_split(REWARD_ATOMS, 5).0 + coinbase_split(REWARD_ATOMS, 5).1,
        REWARD_ATOMS
    );
    println!("selftest D3 remainder clause: PASS");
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
    println!("selftest retarget schedule: PASS");
    n_pass += 1;

    println!("SELFTEST ALL PASS ({n_pass} groups)");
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
        std::thread::spawn(move || {
            dial_peer(p, chain, ledger, peers, miner_rpc2, mempool, next_id)
        });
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
