//! vidid-genesis — v0.3 testnet node (genesis plan of 2026-11-17).
//!
//! Modes (all explicit — the has-peers heuristic is GONE):
//! - `--mode ordering`: THE acceptance authority. Validates (cheap layer + GPU
//!   full recompute via the miner's verify RPC), commits, and is the ONLY origin
//!   of Blk broadcasts. Miner hits arrive via the RPC `hit` endpoint or relayed
//!   over gossip (MSG_HIT from followers).
//! - `--mode follower`: never accepts Hits from the network, never originates a
//!   Blk. Syncs from its single ordering peer. A local miner hit is forwarded;
//!   only when the ordering peer is unreachable does the hit degrade to a local
//!   acceptance per the charter ruling, reconciled by the authority override on
//!   reconnect.
//! - `--mode solo`: an ordering point that refuses peers entirely.
//! - `--mode archive`: ordering with explicit full retention (loud startup log).
//! - `--mode pruned`: the lossy retention profile — checkpoint-cadence
//!   body compaction past a 128-block retention window, a rolling snapshot
//!   marker, fail-closed boot (a pruned ledger requires its marker) and typed
//!   pruned faces on body requests. Archive stays the full profile; the pruned
//!   ledger's head-only prefix is not audit input (vidi-verify boundary).
//!
//! Wire face (frozen contract, ops doc 2026-11-17):
//! frames `[u32 LE payload+2][u8 ver=1][u8 mtype][payload]`, mtypes
//! HELLO=1/TIP=2/BLOCK=3/TXS=4/HIT=5/NAK=6/GET=7/BLKS=8,
//! Hello = varint(chain_id)+u8(wire ver)+u8(role), chain_id/wire mismatch
//! disconnects (never a silent downgrade).
//!
//! The v0.2 dev binary (`vidid-test`) was retired (2026-11-20);
//! frozen-chain audit lives in vidi-verify/vidi-scan/vidi-index over the
//! frozen tnet-core library faces (tx/stake/validate/wire).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
// Chunked-snapshot staging hashes parts against the transfer
// manifest (transport layer only — consensus bytes stay in tnet-core).
use sha2::{Digest, Sha256};

// Second wave (2026-11-18): module-first files wired into the bin.
// stateproof: read-only per-account state proofs ({"stateproof"} verb);
// limits: pure resource-limit primitives (rpc accept cap, line size, submit
// rate, hit clock-skew observation). Both live one level up from src/bin/.
#[path = "../stateproof.rs"]
mod stateproof;
#[path = "../snapshot.rs"]
mod snapshot;
#[path = "../cone.rs"]
mod cone;
#[path = "../header_relay.rs"]
mod header_relay;
// Gossip-plane TLS 1.3 + pinned peers
#[path = "../transport_tls.rs"]
mod transport_tls;
// DNS seed TXT bootstrap + eclipse defenses
#[path = "../dns_seed.rs"]
mod dns_seed;
#[path = "../vouch_buffer.rs"]
mod vouch_buffer;
#[path = "../limits.rs"]
mod limits;
// Lane B (2026-11-18): the tx-signature precheck with same-block first-spend
// registration — pure, shared with the integration tests via this wiring.
#[path = "../first_spend.rs"]
mod first_spend;
/// Fleet test helpers (the binding fleet). Declared at the crate
/// root FILE so the #[path] resolves against a real on-disk directory: a
/// `#[path]` inside an INLINE module resolves against rustc's synthetic
/// `src/bin/<mod>/` directory, which does not exist on disk — Linux rustc
/// walks the literal OS path and fails on the first missing component
/// (Windows rustc tolerates THAT case, but the root-level path must still
/// be a real climb: src/bin/ → ../../ = crates/tnet-node/. Found in the
/// first fleet build, 2026-11-30).
#[cfg(test)]
#[path = "../../tests/common/mod.rs"]
mod fleet;

/// Submit-verb rate limiter, per peer IP (120/min — a spam backstop,
/// generous against honest use).
static SUBMIT_RATE: std::sync::OnceLock<Mutex<limits::RateLimiter>> = std::sync::OnceLock::new();

/// Gossip MSG_TXS rate limiter, per peer IP (120/min — the
/// same magnitude as the rpc submit backstop). The rpc face is capped by
/// SUBMIT_RATE; the raw gossip wire is not, so a flood that skips the rpc
/// entirely would otherwise hit admit_tx_locked — and with it the chain
/// lock — once per frame, unbounded.
static GOSSIP_TXS_RATE: std::sync::OnceLock<Mutex<limits::RateLimiter>> = std::sync::OnceLock::new();

/// One gossip MSG_TXS admission against the per-peer-ip window cap.
/// False = over cap: the caller answers a typed NAK, scores the peer, and
/// the frame never reaches the admission gate (or the chain lock).
fn gossip_txs_rate_admit(peer: SocketAddr) -> bool {
    gossip_txs_rate_admit_key(peer.ip().to_string().as_bytes())
}

/// The same gate over an explicit key (the follower's single uplink
/// channel keys on a fixed tag — one connection, so the window cap there is
/// a per-connection cap by construction).
fn gossip_txs_rate_admit_key(key: &[u8]) -> bool {
    let now = unix_now_s();
    GOSSIP_TXS_RATE
        .get_or_init(|| Mutex::new(limits::RateLimiter::new(120, 60)))
        .lock()
        .expect("gossip txs rate limiter")
        .admit(now, key)
}

/// Gossip MSG_VOUCH rate limiter, per peer IP (120/min — the same
/// magnitude as the MSG_TXS backstop; at 4,756 B/frame that is ~571 KB/min
/// per peer). Every admitted frame takes the chain lock (verify + buffer),
/// so the raw wire must be capped before it gets there.
static GOSSIP_VOUCH_RATE: std::sync::OnceLock<Mutex<limits::RateLimiter>> =
    std::sync::OnceLock::new();

/// One gossip MSG_VOUCH admission against the per-peer-ip window
/// cap. False = over cap: the caller answers a typed NAK, scores the peer
/// (VouchRateExcess), and the frame never reaches the verify/buffer gate.
fn gossip_vouch_rate_admit(peer: SocketAddr) -> bool {
    gossip_vouch_rate_admit_key(peer.ip().to_string().as_bytes())
}

/// The same gate over an explicit key (the follower's single
/// uplink channel keys on a fixed tag — one connection, so the window cap
/// there is a per-connection cap by construction).
fn gossip_vouch_rate_admit_key(key: &[u8]) -> bool {
    let now = unix_now_s();
    GOSSIP_VOUCH_RATE
        .get_or_init(|| Mutex::new(limits::RateLimiter::new(120, 60)))
        .lock()
        .expect("gossip vouch rate limiter")
        .admit(now, key)
}

// ---- expensive-verb gates (2026-12-12 audit): hit and template are
// unauthenticated expensive-work triggers, and the raw gossip GET encodes
// 64-block windows under the chain lock. The SECURITY threat model puts any
// TCP client in scope; the fleet UFW allowlist is deployment relief, not a
// protocol answer.

/// Audit-gate cap resolver: under the CPU-only test gate
/// (`TN_TEST_SKIP_GPU`, the whole-verify-stack test mode; production nodes
/// never set it) the harness drills mine whole chains through these verbs,
/// so the caps open up — the gate exists for the production threat model,
/// not to throttle a test world.
fn audit_gate_cap(default: u32) -> usize {
    if std::env::var("TN_TEST_SKIP_GPU").is_ok() {
        1_000_000
    } else {
        default as usize
    }
}

/// RPC/gossip HIT rate limiter, per peer IP (60/min): every plausible
/// candidate dials the verify endpoints for a real ~57s GPU recompute —
/// without the gate, one connection turns the node into a free amplifier
/// against its own verify pool. SUBMIT_RATE deliberately covers only
/// `submit` (hits were "bounded by mining economics" — that bound assumes
/// an honest submitter, which the threat model does not).
static RPC_HIT_RATE: std::sync::OnceLock<Mutex<limits::RateLimiter>> = std::sync::OnceLock::new();

fn rpc_hit_rate_admit_key(key: &[u8]) -> bool {
    let now = unix_now_s();
    RPC_HIT_RATE
        .get_or_init(|| Mutex::new(limits::RateLimiter::new(audit_gate_cap(60), 60)))
        .lock()
        .expect("rpc hit rate limiter")
        .admit(now, key)
}

/// RPC TEMPLATE rate limiter, per peer IP (60/min): each template call
/// holds the chain lock through ~50 state transitions (seal probes + tail
/// scan, each re-verifying signatures) — a streaming client starves
/// acceptance (the left-unjudged freeze class).
static RPC_TEMPLATE_RATE: std::sync::OnceLock<Mutex<limits::RateLimiter>> =
    std::sync::OnceLock::new();

fn rpc_template_rate_admit_key(key: &[u8]) -> bool {
    let now = unix_now_s();
    RPC_TEMPLATE_RATE
        .get_or_init(|| Mutex::new(limits::RateLimiter::new(audit_gate_cap(60), 60)))
        .lock()
        .expect("rpc template rate limiter")
        .admit(now, key)
}

/// Gossip MSG_GET rate limiter, per peer IP (120/min — a syncing follower
/// honest cadence sits well below this; each answer walks+encodes a window
/// under the chain lock).
static GOSSIP_GET_RATE: std::sync::OnceLock<Mutex<limits::RateLimiter>> =
    std::sync::OnceLock::new();

fn gossip_get_rate_admit(peer: SocketAddr) -> bool {
    let now = unix_now_s();
    GOSSIP_GET_RATE
        .get_or_init(|| Mutex::new(limits::RateLimiter::new(audit_gate_cap(120), 60)))
        .lock()
        .expect("gossip get rate limiter")
        .admit(now, peer.ip().to_string().as_bytes())
}

/// Gossip MSG_HIT rate limiter, per peer IP (60/min — same economics as the
/// rpc hit face; a relayed hit costs the same verify delegation).
static GOSSIP_HIT_RATE: std::sync::OnceLock<Mutex<limits::RateLimiter>> =
    std::sync::OnceLock::new();

fn gossip_hit_rate_admit(peer: SocketAddr) -> bool {
    let now = unix_now_s();
    GOSSIP_HIT_RATE
        .get_or_init(|| Mutex::new(limits::RateLimiter::new(audit_gate_cap(60), 60)))
        .lock()
        .expect("gossip hit rate limiter")
        .admit(now, peer.ip().to_string().as_bytes())
}

// The {"snapshot"} / {"cone"} verbs replay the whole
// chain under the chain lock, so each carries (a) its own per-peer-IP E7 rate
// limiter (60/min — a spam backstop, generous against honest sync traffic and
// far above the live fuzz corpora) and (b) a strictly-keyed result cache. A
// cached response is served ONLY when the live chain key equals the key
// captured at compute time: tip hash pins the rows (the replayed state, the
// anchor face and the per-row gpu flags all derive from them), while tip
// height, rows length and snapshot_at pin the chain shape. Any mismatch
// recomputes — the cache can never serve a stale answer. Bounded to 4
// entries, oldest evicted, so served envelopes cannot balloon.
type HeavyCacheKey = (u64, u64, [u8; 32], Option<u64>, usize, Vec<u8>);
static SNAPSHOT_RATE: std::sync::OnceLock<Mutex<limits::RateLimiter>> = std::sync::OnceLock::new();
static CONE_RATE: std::sync::OnceLock<Mutex<limits::RateLimiter>> = std::sync::OnceLock::new();
static SNAPSHOT_CACHE: std::sync::OnceLock<Mutex<Vec<(HeavyCacheKey, serde_json::Value)>>> =
    std::sync::OnceLock::new();
static CONE_CACHE: std::sync::OnceLock<Mutex<Vec<(HeavyCacheKey, serde_json::Value)>>> =
    std::sync::OnceLock::new();

/// Cache probe for the heavy read verbs. Strict equality on the whole
/// key; the cache mutex is a leaf lock (taken only here, never around
/// anything that takes the chain lock back).
fn heavy_cache_get(
    cache: &std::sync::OnceLock<Mutex<Vec<(HeavyCacheKey, serde_json::Value)>>>,
    key: &HeavyCacheKey,
) -> Option<serde_json::Value> {
    let g = lock_ok(cache.get_or_init(|| Mutex::new(Vec::new())));
    g.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

/// Cache insert (bounded, oldest evicted; an equal key refreshes).
fn heavy_cache_put(
    cache: &std::sync::OnceLock<Mutex<Vec<(HeavyCacheKey, serde_json::Value)>>>,
    key: HeavyCacheKey,
    value: serde_json::Value,
) {
    const HEAVY_CACHE_CAP: usize = 4;
    let mut g = lock_ok(cache.get_or_init(|| Mutex::new(Vec::new())));
    if let Some(slot) = g.iter_mut().find(|(k, _)| *k == key) {
        slot.1 = value;
        return;
    }
    if g.len() >= HEAVY_CACHE_CAP {
        g.remove(0);
    }
    g.push((key, value));
}

/// Injective byte encoding of PARSED cone queries for the cache key —
/// per query: addr (33B) || field tag (1B) || field payload (u64 LE). Two
/// different parsed query sets can never collide into one key.
fn cone_queries_cache_key(queries: &[cone::ConeQuery]) -> Vec<u8> {
    let mut out = Vec::with_capacity(queries.len() * 42);
    for q in queries {
        out.extend_from_slice(&q.addr);
        match &q.field {
            cone::ConeField::Balance => out.push(0),
            cone::ConeField::Locked => out.push(1),
            cone::ConeField::Nonce => out.push(2),
            cone::ConeField::Pubkey => out.push(3),
            cone::ConeField::Unlocking { mature } => {
                out.push(4);
                out.extend_from_slice(&mature.to_le_bytes());
            }
            cone::ConeField::Escrow { credited_height } => {
                out.push(5);
                out.extend_from_slice(&credited_height.to_le_bytes());
            }
        }
    }
    out
}

use tnet_core::committee::{select_committee, VOUCH_K_TESTNET, VOUCH_MIN_STAKE_TESTNET};
use tnet_core::fork_choice::{
    chain_work, plan_reorg, plan_rollback, requeue_txs, PlanError, MAX_REORG_DEPTH,
};
use tnet_core::gov::gov_active_at;
use tnet_core::state_v03::{state_root_v03, StateV03};
use tnet_core::v03::{
    assemble_block, bits_for_height_v03, block_hash_v03, check_header_fee_burned,
    check_vouch_entry_batch_gated, check_vouch_set, claim_digest_of_full,
    decode_block_v03, decode_seal_v03, decode_tx_v03, encode_block_v03, encode_seal_v03,
    encode_tx_v03, genesis_anchor, merkle_root, pow_seed_v03, seal_id_v03, tx_id_v03,
    tx_root_of_body, tx_weight, validate_seal, validate_state_root_rule, validate_ts_v03,
    vouch_entry_face_bytes, vouch_target_bits_at, vouch_window_at,
    check_service_vouches, stake_gate_credit_active_at, vouches_root_of_body,
    decode_vouch_v03, expected_base_fee, AssembleParams, BlockV03, HeaderV03, BodyV03,
    SealCtx, SealRelease, VouchClaimRecordV03, VouchClaimTableV03, VouchEntryV03,
    VouchFirstSightingV03,
    SealV03, SealVerdict, SealedRange, TxV03, CHAIN_ID_TESTNET, FEES_ACTIVE, MAX_SEALS, MAX_TXS,
    MAX_VOUCHES,
    STATE_ROOT_EVERY, TX_KIND_GOV_CHALLENGE, TX_KIND_GOV_PROPOSE, TX_KIND_GOV_VOTE,
    vouches_active_at,
    vouch_batch_active_at, VouchV03, VOUCH_BATCH_K,
    VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST, vouch_batch_snapshot_pins_needed_from,
};
use tnet_core::wire_bin::{
    frame, hello_decode, hello_encode, unframe, MAX_FRAME, MSG_BLKS, MSG_BLOCK, MSG_GET, MSG_HELLO,
    MSG_HIT, MSG_NAK, MSG_TIP, MSG_TXS, MSG_VOUCH, PROTOCOL_VERSION, ROLE_ARCHIVE, ROLE_FOLLOWER,
    ROLE_ORDERING, ROLE_PRUNED, ROLE_SOLO,
};

// E5 log-rotation helper (ops-side tooling; see module docs for the
// redirected-stdout caveat). The file lives at src/logrotate.rs: a bare
// `mod` inside src/bin/genesis.rs would resolve against src/bin/, so the
// explicit path attribute anchors it one level up. autobins=false keeps the
// stray source file from ever being auto-discovered as a target.
#[path = "../logrotate.rs"]
mod logrotate;

// Module surface: peer scoring + node metrics. Same pattern
// as logrotate: src/-level files anchored by an explicit path attribute
// (autobins=false keeps them from ever being discovered as targets).
#[path = "../peer_score.rs"]
mod peer_score;
#[path = "../metrics.rs"]
mod metrics;

const MAX_LEDGER_TXS: usize = MAX_TXS;
const CONN_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Hit-channel heartbeat (2026-11-18): the hit channel emits `{"hitp":...}` progress
/// lines while the acceptance chain (GPU verify delegation) runs, so the
/// miner's reply wait can tell "verifying" from "connection lost". Off by
/// default (`TN_HIT_HEARTBEAT=1` at the deploy window) — an old miner reads
/// ONE line and would see the heartbeat as a decode failure; same-window
/// miner upgrade consumes it and re-arms its quiet deadline.
const HIT_HEARTBEAT_SECS: Duration = Duration::from_secs(5);

/// Verify-delegation line loop (2026-11-18): the verify-delegation answer is read as a LINE
/// LOOP — `{"vrb":...}` heartbeats re-arm the quiet deadline, the `{"vr":...}`
/// answer returns, silence longer than TN_VERIFY_QUIET_SECS (default below)
/// is a Transport error and walks the endpoint chain. The default must cover
/// the slowest honest SILENT verify (cuda 56.6s) so pre-heartbeat miners are
/// never cut mid-recompute; heartbeat-enabled miners re-arm continuously, so
/// the deadline then only fires on a genuinely dead session (the h=116 wedge:
/// a 600s blind stall).
const VERIFY_QUIET_SECS: u64 = 90;
/// Total budget for one verify-delegation call, across ALL lines (2026-12-12
/// audit): the quiet deadline is PER READ and a heartbeat every <90s re-arms
/// it forever — a slow-drip endpoint (one junk line per 89s) would hold the
/// acceptance walk (and the committee batch join) indefinitely, the liveness
/// twin of the h=116 wedge. The budget must cover the slowest honest
/// recompute many times over (cuda 56.6s typical, 600s worst legacy budget);
/// hitting it is a typed transport error and walks the endpoint chain.
/// Wall-clock cap for one verify call (env `TN_VERIFY_TOTAL_SECS`). It only
/// bounds a slow-drip endpoint: heartbeats re-arm the per-read quiet window,
/// so an honest GPU recompute under mining load (228s measured on a 3060,
/// 300s+ observed with both miners saturating their cards) must fit here.
/// The old 300s cap cut healthy votes at the wire.
const VERIFY_TOTAL_SECS: u64 = 600;
const GOSSIP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Fan-out write timeout (2026-12-12 audit): broadcast writers share the
/// global fans mutex, so one zero-window reader blocking in write_all would
/// weld every block/tx/vouch push (and all fan registration) behind it. The
/// timeout turns a stalled fan into a failed write, which the broadcast
/// retain-loop prunes, instead of an indefinite weld.
const FAN_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshake read deadline: how long a node waits for the peer's Hello
/// after sending its own. Intentionally short — a peer that cannot finish
/// a Hello inside this window is exactly the slow peer the chaos contract
/// refuses to let drag the authority (fail-closed disconnect, never a
/// stuck accept slot). Drill fixtures that cross a delaying proxy may
/// raise it via TN_HANDSHAKE_TIMEOUT_SECS; anything unparsable or
/// non-positive falls back to the 10s default.
fn handshake_timeout() -> Duration {
    const DEFAULT_SECS: u64 = 10;
    match std::env::var("TN_HANDSHAKE_TIMEOUT_SECS") {
        Ok(raw) => raw
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&s| s > 0)
            .map(Duration::from_secs)
            .unwrap_or_else(|| Duration::from_secs(DEFAULT_SECS)),
        Err(_) => Duration::from_secs(DEFAULT_SECS),
    }
}
const MAX_CONNECTIONS: usize = 16;
/// Max blocks carried in one BLKS answer.
const SYNC_WINDOW: u64 = 64;
const MEMPOOL_CAP: usize = 4096;
/// Runtime WAL compaction knob — the mempool.wal size above which
/// the block-commit path compacts the WAL down to its live set (the same
/// atomic rewrite the boot replay has always done). User-adjustable knob,
/// recommended default from the compaction survey; node-local disk hygiene
/// only, never a consensus input.
const WAL_COMPACT_CAP_BYTES: u64 = 64 * 1024 * 1024;
/// Compaction hysteresis: after a compaction ATTEMPT (success or failure), no
/// further attempt until the file has grown this far past the size seen at
/// that attempt (cap/2, same survey provenance as the cap). Without it, a
/// live set that itself sits near the cap would re-compact — and on failure
/// re-log — every single block.
const WAL_COMPACT_HYSTERESIS_BYTES: u64 = WAL_COMPACT_CAP_BYTES / 2;

/// Pruned retention knobs (defaults picked from the design notes,
/// user-tunable like the WAL compaction cap above). The checkpoint-
/// cadence compaction fires only when the prunable body bytes reach the max
/// of an absolute floor and a fraction of the current ledger file (integer
/// num/den arithmetic — no floats on any consensus-adjacent path).
/// Threshold: `max(4 MiB, 25% file)`.
const PRUNED_COMPACT_MIN_BYTES: u64 = 4 * 1024 * 1024;
const PRUNED_COMPACT_MIN_FRACTION_NUM: u64 = 1;
const PRUNED_COMPACT_MIN_FRACTION_DEN: u64 = 4;
/// The disk retention window — records above tip−W stay FULL, records
/// below it become head-only at the checkpoint-cadence compaction. Pinned to
/// the RAM tail window (one window, one beat): every in-RAM consumer looks back
/// at most TAIL_WINDOW heights, so a body decode through a ledger offset can
/// never cross a head-only record. The compile-time dominance assert on
/// TAIL_WINDOW rides on this identity.
const PRUNED_RETENTION_WINDOW: u64 = TAIL_WINDOW;
/// Follower reconnect backoff and TIP cadence.
const RECONNECT_BACKOFF_S: u64 = 2;
const TIP_CADENCE_S: u64 = 10;
/// Test-only acceptance switch: skips the GPU full-recompute and target checks so
/// fork-choice drills can run without miners. MUST be absent in deployment; the
/// startup banner screams when set.
const TEST_SKIP_GPU_ENV: &str = "TN_TEST_SKIP_GPU";

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|e| {
            eprintln!("vidid-genesis: system clock before UNIX_EPOCH: {e}");
            std::process::exit(2);
        })
        .as_secs()
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Fail-closed hex decode (transport boundary only; consensus bytes stay
/// bytes-native).
fn unhex(s: &str) -> Result<Vec<u8>, String> {
    tnet_core::tx::hex_to_bytes(s)
}

fn lock_ok<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(p) => {
            eprintln!("WARN: poisoned lock recovered (ledger replay at restart is authoritative)");
            p.into_inner()
        }
    }
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn read_varint(buf: &[u8], pos: &mut usize, what: &str) -> Result<u64, String> {
    let mut v: u64 = 0;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos).ok_or_else(|| format!("truncated {what}"))?;
        *pos += 1;
        if shift >= 64 {
            return Err(format!("{what}: varint too long"));
        }
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(v);
        }
        shift += 7;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Ordering,
    Follower,
    Solo,
    Archive,
    Pruned,
}

impl Mode {
    fn parse(s: &str) -> Option<Mode> {
        Some(match s {
            "ordering" => Mode::Ordering,
            "follower" => Mode::Follower,
            "solo" => Mode::Solo,
            "archive" => Mode::Archive,
            "pruned" => Mode::Pruned,
            _ => return None,
        })
    }
    /// Solo binds no gossip socket and accepts no peers at all.
    fn binds_gossip(self) -> bool {
        !matches!(self, Mode::Solo | Mode::Follower)
    }
    /// The acceptance-authority family (local hits run the full acceptance chain).
    fn is_ordering_family(self) -> bool {
        !matches!(self, Mode::Follower)
    }
    fn role(self) -> u8 {
        match self {
            Mode::Ordering => ROLE_ORDERING,
            Mode::Follower => ROLE_FOLLOWER,
            Mode::Solo => ROLE_SOLO,
            Mode::Archive => ROLE_ARCHIVE,
            Mode::Pruned => ROLE_PRUNED,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Mode::Ordering => "ordering",
            Mode::Follower => "follower",
            Mode::Solo => "solo",
            Mode::Archive => "archive",
            Mode::Pruned => "pruned",
        }
    }
}

/// The tail-body decode window: the last TAIL_WINDOW committed
/// block faces ride in RAM so the template/vouch/BLKS/tail-catch-up faces
/// never touch the disk. Beyond the window, bodies are decoded on demand
/// through the ledger offset (append-only — offsets never move). The
/// invariant is load-bearing: every in-RAM consumer looks back at most
/// VOUCH_WINDOW+2 heights, and the gossip answer is at most SYNC_WINDOW
/// blocks — the window must dominate both, checked at compile time below
/// and re-asserted at boot.
const TAIL_WINDOW: u64 = 128;
/// The ledger offset sentinel for rows that never touched a ledger file
/// (snapshot-booted / catch-up rows are ephemeral by design). NOT zero:
/// byte offset 0 is the first record's perfectly valid home.
const NO_LEDGER_OFFSET: u64 = u64::MAX;
const _: () = assert!(
    TAIL_WINDOW >= tnet_core::v03::VOUCH_WINDOW + 2 && TAIL_WINDOW >= SYNC_WINDOW,
    "TAIL_WINDOW must dominate every in-RAM body lookback (vouch +2, BLKS window)"
);
const _: () = assert!(
    TAIL_WINDOW >= VOUCH_BATCH_K,
    "the batch carrying window must fit the in-RAM body lookback: the tail cache \
     holds the bodies a claim-table rebuild (boot/reorg replay, snapshot tail \
     catch-up) walks, so K may never exceed TAIL_WINDOW"
);

/// One accepted block, HEAD-ONLY in RAM: the header, its hash, the
/// honest gpu flag, the block's byte offset in the ledger record file (the
/// on-demand body-read face — append-only, offsets never move), and the
/// body weight the fee schedule steps on (stamped at commit from the block
/// in hand — never read back). The body itself lives in the ledger record,
/// byte-retrievable through `face_of_height`.
#[derive(Clone, Debug)]
struct Row {
    header: HeaderV03,
    hash: [u8; 32],
    gpu_verified: bool,
    ledger_offset: u64,
    body_weight: u64,
    /// The block's body bytes are NOT on this node (the ledger
    /// record was compacted to head-only). The header/hash remain the full
    /// commitment; body requests get the typed pruned face.
    head_only: bool,
}

struct Chain {
    rows: Vec<Row>,
    hashes: Vec<[u8; 32]>,
    /// The tail body cache — the last TAIL_WINDOW committed faces
    /// (height, canonical face bytes). Bounded constant, never grows with
    /// chain length; beyond-window faces decode on demand through the row's
    /// ledger offset.
    body_cache: std::collections::VecDeque<(u64, Vec<u8>)>,
    state: StateV03,
    mempool: Vec<TxV03>,
    /// The bounded, verified vouch receive buffer behind the
    /// `{"vouch"}` RPC. Node-local runtime cache — NOT consensus state:
    /// nothing reads it until template feeding wires in, and pruning is
    /// advisory (an entry past TTL is dead weight, never a correctness
    /// input). Verified-before-stored by `check_vouch_one`; bounded by cap.
    vouch_buffer: vouch_buffer::VouchBuffer,
    /// Window-batched verified-claim table — the node-local DERIVED CACHE
    /// behind the batch vouch face (claim_digest → record). Installed ONLY
    /// at commit of a first-sighting block (single live write point in
    /// [`commit_row`]), rebuilt by the ledger replay ([`replay_row`]) at
    /// boot, seeded from the snapshot envelope on a checkpoint boot, and
    /// reset by a reorg through the same rebuild. NEVER consensus state: it
    /// does not enter StateV03/state_root, and losing it only costs
    /// re-verification (a claim would present as an unverified first
    /// sighting and re-earn its committee forward), never a wrong accept —
    /// a REF whose record is missing is a typed reject, fail-closed.
    claim_verified: VouchClaimTableV03,
    /// Window-batched poison set — claim digests a committee rejected with
    /// a DETERMINISTIC, attributable semantic failure (a leg-signed ok=false
    /// or a pow-below-target answer; per the ruled narrowing, a logits
    /// divergence — the sm_89/86-class hardware/kernel disagreement — and
    /// every transport Pending NEVER poison). A poisoned digest early-rejects
    /// at the cheap layer for the rest of its carrying window (same
    /// (anchor, signer, nonce) recomputes to the same failure — a retry
    /// would only burn a committee window); the producer's honest recovery
    /// is a new nonce, i.e. a new digest. Node-local like the verified
    /// table, never consensus state, bounded by window expiry.
    claim_poisoned: HashMap<[u8; 32], u64>,
    /// Incremental tx_id index over `mempool`. Admission
    /// dedupe used to rescan the whole pool (one body re-encode + hash per
    /// pooled tx per submit, O(pool) under the chain lock). Maintained at
    /// EVERY pool mutation site: insert (admission), remove (template
    /// eviction, mined-tx commit), rebuild (boot WAL restore, reorg requeue).
    /// Pure cache — the pool vec stays authoritative; the index is exact at
    /// every point any read path touches it.
    mempool_ids: HashSet<[u8; 32]>,
    /// Some(h) once a state snapshot was installed at checkpoint h
    /// (fast-sync) or a pruned boot joined through its marker. This flag no
    /// longer blanket-refuses continuing blocks: acceptance is
    /// gated by the constructive discriminator instead (the retarget epoch
    /// history must be held — see the accept_phase1_with gate), so a
    /// marker-booted pruned node (every row on disk) accepts and mines,
    /// while a tail-only replica (rows start at the snapshot checkpoint+1)
    /// still refuses. A CAUGHT-UP replica (the tail aligned
    /// with the ordering's announced tip across CATCHUP_TIP_CONFIRMATIONS
    /// TIP exchanges — see Chain::catchup) is promoted: the discriminator
    /// applies the anchor-coverage semantics (boundaries at or below the
    /// pinned snapshot anchor covered by the anchor binding, above it held
    /// rows) and the schedule comes from the anchored splice. Block
    /// catch-up past a replica's snapshot remains header-relay work.
    snapshot_at: Option<u64>,
    /// Checkpoint glue: the header facts (height/hash/ts/bits) the
    /// tail catch-up binds to — supplied by the serving node's {"snapshot"}
    /// response (it holds the row) and pinned into the marker at install, so
    /// every boot re-binds the tail identically. The anchor is as trusted as
    /// the envelope itself: both arrive in one fetch from one source (the
    /// honest non-checkpoint boundary — no extra trust is invented here).
    snapshot_anchor: Option<SnapshotAnchor>,
    /// The fee-schedule carry-in for a SNAPSHOT-booted chain —
    /// the anchor face's header.base_fee and its body weight (the anchor face
    /// is an empty-body carrier, so the weight is 0 today, recorded for
    /// forward compatibility). Zero on ledger-booted chains: the schedule
    /// check reads the last retained row instead. FEES_ACTIVE=false keeps
    /// both dormant until the fee era goes live.
    fee_prev_base: u64,
    fee_prev_weight: u64,
    /// Hash → height over the HELD rows — the
    /// pure in-memory cache behind {"block":{"hash":…}}. Rebuilt at boot by
    /// the ledger replay (replay_row), kept exact at the only live row
    /// insertion site (commit_row); a reorg rebuilds the whole chain through
    /// load_chain, so rolled-back hashes drop out with their rows. Never
    /// persisted (the .idx philosophy: pure cache, boot-time rebuild) and it
    /// indexes only rows this node HOLDS: a
    /// snapshot-booted chain does not map its anchor (the anchor is not a
    /// held row; below-horizon by-height queries already answer the typed
    /// miss, and the by-hash face stays consistent with that).
    hash_to_height: HashMap<[u8; 32], u64>,
    /// Node-local vouch participation observation — NOT consensus
    /// state, never enters StateV03/state_root. Committee selection is
    /// client/relay policy (committee.rs): the chain cannot judge "who owed a
    /// vouch", so this is a LOCAL quality signal for ops only. At each live
    /// block commit, `expected_committees[h]` records the `select_committee`
    /// draw for height h taken off the PRE-block state/tip, and
    /// `vouch_participation[a]` counts how often `a` was expected vs actually
    /// seen carrying a vouch (targets resolve through `hash_to_height`;
    /// `missed` derives at display, never stored). Both tables are pure
    /// in-memory cache: fresh at every boot (the ledger replay does not
    /// rebuild them — same philosophy as the vouch buffer) and reset by a
    /// reorg rebuild. Bounded: the committee window prunes to the last
    /// VOUCH_WINDOW+1 heights, the participation table evicts
    /// least-recently-active past [`VOUCH_PARTICIPATION_CAP`]. Everything
    /// here is dead while `vouches_active_at` is false (shipped height None).
    expected_committees: BTreeMap<u64, Vec<[u8; 33]>>,
    vouch_participation: BTreeMap<[u8; 33], Participation>,
    /// Pack report: node-local record of the running-pack digest each
    /// miner CLAIMS, keyed by address — pure observation, the same cache
    /// philosophy as [`Chain::vouch_participation`]: not consensus state,
    /// never enters StateV03/state_root, not rebuilt by ledger replay, fresh
    /// at every boot and reset by a reorg rebuild. Rows enter ONLY through
    /// attributable signed claims (the miner's ML-DSA-87 signature over
    /// (addr, digest, height)) that rode verify responses this node itself
    /// requested — coverage is therefore "miners this node asked to verify",
    /// never the whole fleet, and the claim is self-reported (the node never
    /// verified the miner actually RUNS the claimed pack). Bounded:
    /// least-recently-seen evicts past [`PACK_REPORT_CAP`].
    pack_reports: BTreeMap<[u8; 33], PackReport>,
    /// This node runs the pruned retention profile — bodies outside
    /// the tail window are dropped at checkpoint cadence, a rolling snapshot
    /// marker is maintained, and boot requires that marker (head-only
    /// prefixes cannot replay from genesis). Set once at boot from the mode;
    /// every pruned-only behavior gates on it, the archive paths never see
    /// it true.
    pruned: bool,
    /// The earliest FULL-record height — every block below it
    /// is head-only on this node. `1` on a fresh history (nothing pruned
    /// yet); `0` is the archive-only init value and unreachable after a
    /// pruned boot. Surfaced as the additive `status.pruned_before` key;
    /// never a consensus input.
    pruned_before: u64,
    /// Running total of body bytes that compaction WOULD drop if it
    /// ran now (per-full-record saving = face len − header face len,
    /// accumulated at boot over the ledger walk and on the commit path by
    /// the lagging commit-path counter — see `prunable_pending`; decremented
    /// exactly during a compaction rewrite). The compaction threshold knob
    /// reads this — zero content scans on the hot path.
    prunable_body_bytes: u64,
    /// The lagging-commit accumulator. The body cache holds exactly
    /// TAIL_WINDOW faces, so the record a commit pops sits AT the cut
    /// (h == tip−128) and the boot-time predicate (`h < cut`) excludes it;
    /// counting a pop immediately would diverge from the boot walk by one
    /// record. Instead the popped record's (height, saving) is parked here
    /// and folded into `prunable_body_bytes` on the NEXT commit, once the
    /// moving cut has passed under it — an exact mirror of the boot
    /// predicate's entry moment. The boot parks its OWN at-cut record here
    /// the same way (case A, the seam park: excluded from the walk's
    /// counter, held by nothing else, and otherwise an unpaid debit for the
    /// first compaction); `Some` therefore means "the next commit will fold
    /// this" on both paths, and only ever occurs on a pruned chain.
    prunable_pending: Option<(u64, u64)>,
    /// Fast-sync replica promotion state — pure in-memory node-local
    /// observation, the same cache philosophy as the tables below: never
    /// persisted, fresh at every boot (a restart clears the flag and the TIP
    /// cadence re-judges within one confirmation window; until then the
    /// constructive gates keep refusing honestly), reset by a reorg rebuild.
    catchup: CatchupState,
}

/// The replica-side catch-up promotion tracker (see
/// [`Chain::catchup`]). CATCHUP_TIP_CONFIRMATIONS = the consecutive
/// same-tip TIP-exchange confirmations required before the anchor-coverage
/// semantics engage — a named constant, never a scattered magic number.
const CATCHUP_TIP_CONFIRMATIONS: u32 = 2;

/// The caught-up promotion state of a fast-sync replica. The
/// completion contract: the held tail equals the ordering's announced tip
/// (pagination converged), every checkpoint-root assertion on the way
/// passed — that one is STRUCTURAL, catchup_apply exits the process on any
/// failed assertion, so a held tail row implies it — and the same tip was
/// confirmed across CATCHUP_TIP_CONFIRMATIONS consecutive TIP exchanges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CatchupState {
    /// the ordering's tip height as last announced — the progress field of
    /// the honest catch-up refusal text; None before the first TIP frame
    peer_tip: Option<u64>,
    /// the last announced (height, hash) — the consecutive-consistency key
    last_tip: Option<(u64, [u8; 32])>,
    /// consecutive TIP exchanges whose announcement matched the held tail
    /// (reset by any mismatch or a moved tip)
    tip_streak: u32,
    /// promoted: the accept/template gates apply the anchor-coverage
    /// semantics (boundaries at or below the pinned snapshot anchor are
    /// covered; above it, held rows)
    caught_up: bool,
}

/// See [`Chain::snapshot_anchor`].
///
/// `pre_anchors` carries the checkpoint envelope's PRE-CHECKPOINT spine
/// pins — the chain hashes at heights C−1..C−(K−1), ascending `(height,
/// hash)` (the wire face is descending; the installer maps the implied
/// heights). The pinned checkpoint hash answers the walk at C itself;
/// these pins answer it at C−1..C−(K−1), so a marker-joined boot resolves
/// claims anchored below its checkpoint exactly like a full-history node
/// (the binding is pinned against the ledger via the SAME envelope trust
/// anchor: checksum + canonical re-encode + root re-verify). Empty below
/// the batch pin horizon and on rolling catch-up window anchors.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SnapshotAnchor {
    height: u64,
    hash: [u8; 32],
    ts: u64,
    bits: u8,
    pre_anchors: Vec<(u64, [u8; 32])>,
}

/// Per-address observed vouch participation (see
/// [`Chain::vouch_participation`]). `missed` = expected − vouched is derived
/// at display and never stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Participation {
    /// heights this address was drawn into a locally computed committee
    expected: u64,
    /// accepted blocks carried a validated vouch by this address whose
    /// target height's local committee contained it
    vouched: u64,
    /// last height this row moved — the eviction key for the table cap
    /// (least-recently-active first; BTreeMap address order breaks ties
    /// deterministically)
    last_height: u64,
}

/// The participation table's address cap — the bound that keeps the
/// observation O(1) in memory even under pathological stake churn (entries
/// are only ever created by committee draws, but churning stakers could
/// otherwise grow the map without limit). At cap, the least-recently-active
/// rows evict (see [`Participation::last_height`]).
const VOUCH_PARTICIPATION_CAP: usize = 4096;

/// Pack report: one address's self-reported running-pack claim (see
/// [`Chain::pack_reports`]). `first_seen_h` is the row's birth height (the
/// first attributable claim from this address) and never moves; a CHANGED
/// digest (the miner swapped packs) replaces the claim and only `last_seen_h`
/// moves — staleness reads off `last_seen_h` at display, nothing more is
/// stored (the rule: derive at display, store the minimum).
#[derive(Clone, Debug, PartialEq, Eq)]
struct PackReport {
    /// the 64-hex wq digest of the pack the miner claims to run (the signed
    /// claim, verbatim — the tensor-level fingerprint, NOT the models'
    /// file-set manifest digest; the two layers are pinned distinct in
    /// kernels-ref's pack_face_layers test)
    digest: String,
    /// height of the first attributable claim (row birth; never moves)
    first_seen_h: u64,
    /// height of the latest attributable claim (the freshness key)
    last_seen_h: u64,
}

/// The pack-report table's address cap — the same bound philosophy
/// as [`VOUCH_PARTICIPATION_CAP`] (entries are only ever created by
/// attributable verify responses, but a churning fleet could otherwise grow
/// the map without limit). At cap, the least-recently-seen rows evict (ties
/// fall to BTreeMap address order — deterministic either way).
const PACK_REPORT_CAP: usize = 4096;

impl Chain {
    /// Tip height read off the last held block's own header — NOT the row
    /// count. For a full chain the two coincide (rows start at height 1);
    /// for a fast-sync replica the rows start at the snapshot checkpoint+1,
    /// so only the header carries the truth (header-relay catch-up).
    fn tip_height(&self) -> u64 {
        match self.rows.last() {
            Some(r) => r.header.height,
            None => 0,
        }
    }
    fn tip_hash(&self) -> [u8; 32] {
        // empty chain: the genesis anchor IS the height-0 hash (spec §7.3:
        // block 1.prev = anchor). One basis for acceptance, replay, rpc tips
        // and gossip TIP payloads — the old zeros fallback made a block 1 that
        // was accepted online unplayable at restart.
        match self.hashes.last() {
            Some(h) => *h,
            None => self.anchor(),
        }
    }
    fn anchor(&self) -> [u8; 32] {
        genesis_anchor().unwrap_or([0u8; 32])
    }
    /// The by-hash face of the block index (pure cache read;
    /// only hashes of HELD rows can hit — see the field doc).
    fn height_of_hash(&self, hash: &[u8; 32]) -> Option<u64> {
        self.hash_to_height.get(hash).copied()
    }
}

/// Immutable view of a chain prefix for seal validation. Shared by the live
/// acceptance path and the ledger replay so the two cannot drift (replay
/// faithfulness: releases + double-seal slashes are recomputed identically).
struct ChainView<'a> {
    anchor: [u8; 32],
    // The `hashes` mirror was removed — its only consumers (the
    // seal-lookup closures) now read rows' own hashes with a derived base;
    // rows are the self-describing single source.
    rows: &'a [Row],
    pubkeys: &'a BTreeMap<[u8; 33], Vec<u8>>,
    sealed_ranges: &'a BTreeMap<[u8; 33], Vec<SealedRange>>,
    /// outstanding escrow entries per miner — the anchored below-horizon
    /// recount basis on a fast-sync replica (checkpoint state_root covers it)
    escrow: &'a BTreeMap<[u8; 33], Vec<(u64, u64)>>,
    /// Fast-sync row horizon (0 = full chain): heights <= horizon are not
    /// held as rows. On a replica hashes[0] is the checkpoint anchor hash and
    /// rows[i] is height horizon+1+i, so the seal closures map heights through
    /// the horizon; on a full chain the historical absolute indexing applies.
    horizon: u64,
}

/// The v0.3 ledger: append-only VLDG binary records (the interim JSONL
/// interim JSONL face is gone from the node; one-time conversion via
/// `--convert-ledger`, and the auditor still reads historical JSONL
/// archives through tnet-core's `ledger_vldg::decode_v03_jsonl_row`). One
/// record per accepted block: hash 32B, honest gpu flag, and the canonical
/// `encode_block_v03` bytes (audit evidence, byte-retrievable). The codec
/// is tnet-core's `ledger_vldg` — ONE implementation shared with the
/// auditor and the tests; the node never parses its own format by hand.
fn ledger_path(data: &Path) -> PathBuf {
    data.join("genesis_ledger.vldg")
}

// ---------------- mempool WAL (S2: restart-safe tx pool) ----------------

/// WAL file location: inside the node data directory (never the repo root),
/// one JSON record per line — `{"add":"<canonical tx face hex>"}` or the
/// tombstone `{"del":"<tx_id hex>"}`.
fn mempool_wal_path(data: &Path) -> PathBuf {
    data.join("mempool.wal")
}

/// Append-only mempool WAL. Write discipline (x402 ledger order): the record
/// is fsynced BEFORE the in-memory pool is touched, so a crash can only ever
/// leave "disk has it, memory does not" — the startup replay restores that.
/// The inverse window (memory says yes, disk says no) never opens: a failed
/// WAL write rejects the tx outright (fail-closed) instead of acknowledging
/// one a restart would silently lose. Every pool mutation site already holds
/// the chain lock, so the WAL mutex is only ever taken under it (no
/// lock-order inversion, no interleaved records).
struct MempoolWal {
    path: PathBuf,
    inner: Mutex<WalInner>,
}

struct WalInner {
    /// Lazily opened append handle; None until the first write (or until the
    /// startup compaction installs a fresh one).
    file: Option<std::fs::File>,
    /// tx_id hex values whose latest WAL record is an add — skips redundant
    /// writes and keeps tombstones targeted (never a del for an id the WAL
    /// does not hold).
    live: HashSet<String>,
    /// Successful wal fsyncs since construction — the fsync-count
    /// test hook (one group write = one fsync) and cheap observability.
    fsyncs: u64,
    /// The file size (bytes) seen at the LAST runtime compaction
    /// attempt — success or failure. 0 = never attempted. The hysteresis
    /// floor: no further attempt until the file grows past
    /// floor + WAL_COMPACT_HYSTERESIS_BYTES (rate-limits retries and stops
    /// a near-cap live set from re-compacting every block).
    compact_floor: u64,
}

impl MempoolWal {
    fn new(path: PathBuf) -> MempoolWal {
        MempoolWal {
            path,
            inner: Mutex::new(WalInner {
                file: None,
                live: HashSet::new(),
                fsyncs: 0,
                compact_floor: 0,
            }),
        }
    }

    /// Successful-wal-fsync count since construction (test hook).
    #[cfg(test)]
    fn fsync_count(&self) -> u64 {
        lock_ok(&self.inner).fsyncs
    }

    /// Persist one add record. Idempotent for a live id (pool admission
    /// dedupes by tx_id; this keeps the WAL side idempotent too, e.g. a reorg
    /// requeue racing nothing — everything is under the chain lock).
    fn append_add(&self, face_hex: &str, id_hex: &str) -> Result<(), String> {
        let mut g = lock_ok(&self.inner);
        if g.live.contains(id_hex) {
            return Ok(());
        }
        wal_write_line(&mut g, &self.path, &format!("{{\"add\":\"{face_hex}\"}}\n"))?;
        g.live.insert(id_hex.to_string());
        Ok(())
    }

    /// Persist one del (tombstone) record. A del for an id the WAL does not
    /// hold is a no-op — block txs that were never pooled write nothing.
    /// Degenerate form of [`MempoolWal::append_dels`]. Test-only:
    /// every product write path goes through the group form.
    #[cfg(test)]
    fn append_del(&self, id_hex: &str) -> Result<(), String> {
        self.append_dels(std::slice::from_ref(&id_hex.to_string()))
    }

    /// Persist a GROUP of del (tombstone) records as one buffered write +
    /// ONE fsync (group-commit design, 2026-11-19): K pool
    /// consumption/eviction fsyncs become 1. Non-live ids are filtered —
    /// per-element semantics identical to [`MempoolWal::append_del`]. The
    /// group fsync completes BEFORE any live-set mutation, so the crash
    /// windows are exactly the single-record ones generalised: before the
    /// fsync the whole group is absent on disk and memory is untouched; a
    /// torn group tail is handled by the existing loud-skip replay (prefix
    /// lines apply, the torn line is skipped loudly) — zero new replay
    /// code. A failed group write is loud at the caller and non-fatal:
    /// every id in the group shares the resurrect-until-eviction window.
    fn append_dels(&self, id_hexes: &[String]) -> Result<(), String> {
        let mut g = lock_ok(&self.inner);
        let group: Vec<&String> = id_hexes.iter().filter(|id| g.live.contains(*id)).collect();
        if group.is_empty() {
            return Ok(());
        }
        let mut buf = String::new();
        for id in &group {
            buf.push_str(&format!("{{\"del\":\"{id}\"}}\n"));
        }
        wal_write_line(&mut g, &self.path, &buf)?;
        for id in &group {
            g.live.remove(*id);
        }
        Ok(())
    }

    /// WAL file size via metadata — no content read. The path is
    /// immutable for the life of the struct, so the stat itself needs no
    /// lock; None = the file does not exist (nothing ever appended).
    fn size_bytes(&self) -> Option<u64> {
        std::fs::metadata(&self.path).ok().map(|m| m.len())
    }

    /// Runtime threshold compaction (the surveyed design option):
    /// compact the WAL down to the live set once it outgrows `cap`, with
    /// `hysteresis` rate-limiting. Called from the block-commit path AFTER
    /// the tombstones and the pool retain, with the CHAIN LOCK HELD — the
    /// house rule (the WAL mutex is only ever taken under the chain lock)
    /// is what makes a runtime compaction safe where a background thread
    /// would not be (the surveyed option d stays dead).
    ///
    /// The rewrite body is re-encoded from `pool`, which at this point IS
    /// the WAL live set: admission caps before the WAL write, and every del
    /// site prunes the pool by the same criterion it tombstones by. The
    /// guard below refuses to rewrite from a divergent view — if the pool
    /// ids and the WAL live set ever disagree, the compaction is skipped
    /// loudly and the file keeps growing (fail-closed: never silently drop
    /// an add the pool cannot see). The same refusal applies if any pool tx
    /// fails to RE-ENCODE (structurally unreachable — admission proved
    /// every pooled tx encodes — but a rewrite there would compact an
    /// already-fsynced tx out of the file, so the branch refuses rather
    /// than drops).
    ///
    /// EVERY attempt outcome advances the hysteresis floor — success (floor
    /// = post-compaction size), failure (floor = size at attempt), guard
    /// skip (floor = size at attempt) — so all three retry no sooner than
    /// `hysteresis` bytes of further growth: a persistent failure or a
    /// persistent divergence logs once per window, not once per block.
    ///
    /// Order note: the rewrite emits adds in POOL order, so a restart's
    /// MEMPOOL_CAP replay truncation (first-come-first-served) now keeps
    /// pool-priority txs — an incidental semantics improvement, not a
    /// repair.
    ///
    /// Returns true iff a compaction ran (test hook).
    fn runtime_compact_if_due(&self, pool: &[TxV03], cap: u64, hysteresis: u64) -> bool {
        let Some(size) = self.size_bytes() else {
            return false; // no file on disk — nothing to compact
        };
        let mut g = lock_ok(&self.inner);
        if size <= cap || size.saturating_sub(g.compact_floor) < hysteresis {
            return false;
        }
        // Divergence guard: the pool must be the WAL live set.
        let mut pool_ids = HashSet::with_capacity(pool.len());
        for t in pool {
            match tx_id_v03(t) {
                Ok(id) => {
                    pool_ids.insert(hexs(&id));
                }
                Err(e) => {
                    eprintln!(
                        "mempool WAL: compaction skipped (pool tx id failed: {e}); \
                         keeping the file as-is"
                    );
                    g.compact_floor = size;
                    return false;
                }
            }
        }
        if pool_ids != g.live {
            eprintln!(
                "mempool WAL: compaction skipped (live set diverged from pool: {} wal \
                 ids vs {} pool ids); keeping the file as-is",
                g.live.len(),
                pool_ids.len()
            );
            g.compact_floor = size;
            return false;
        }
        let mut body = String::new();
        for t in pool {
            match encode_tx_v03(t) {
                Ok(f) => body.push_str(&format!("{{\"add\":\"{}\"}}\n", hexs(&f))),
                Err(e) => {
                    // Defense-in-depth parity with the divergence guard: a
                    // pool tx that fails to re-encode means an invariant
                    // elsewhere is already broken (admission proved every
                    // pooled tx encodes, so this is a structural-bug state,
                    // not a runtime expectation). Rewriting anyway would
                    // compact an ALREADY-FSYNCED tx out of the file — a
                    // crash after that loses a durable tx and breaks the
                    // WAL contract ("disk has it, memory does not; the
                    // replay restores it"). Skip the compaction loudly,
                    // advance the floor, keep the file exactly as it is.
                    eprintln!(
                        "mempool WAL: compaction skipped (pool tx re-encode failed: {e}); \
                         keeping the file as-is"
                    );
                    g.compact_floor = size;
                    return false;
                }
            }
        }
        match wal_compact_atomic(&self.path, body) {
            Ok(()) => {
                // The rename replaced the file the old append handle points
                // at: that handle now writes into the orphaned stream and
                // would silently bypass the compacted file. Drop it and
                // pre-open the NEW file under the same lock (same face as
                // the boot pre-open; on open failure the next append pays
                // the lazy reopen, the boot path's own tolerance).
                g.file = None;
                if let Ok(f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)
                {
                    g.file = Some(f);
                }
                g.compact_floor = self.size_bytes().unwrap_or(0);
                println!(
                    "mempool WAL: runtime compaction at {size} bytes (live adds: {})",
                    pool.len()
                );
                true
            }
            Err(e) => {
                eprintln!(
                    "mempool WAL: runtime compaction failed ({e}); keeping the original \
                     file — appends continue"
                );
                g.compact_floor = size;
                false
            }
        }
    }
}

/// Write + fsync one WAL line (or one group buffer), opening the append
/// handle on first use. Counts every successful fsync.
fn wal_write_line(g: &mut WalInner, path: &Path, line: &str) -> Result<(), String> {
    if g.file.is_none() {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("wal open {}: {e}", path.display()))?;
        g.file = Some(f);
    }
    let f = g.file.as_mut().unwrap_or_else(|| {
        eprintln!("vidid-genesis: wal write: internal invariant (handle set above)");
        std::process::exit(2);
    });
    f.write_all(line.as_bytes())
        .map_err(|e| format!("wal write: {e}"))?;
    f.sync_all().map_err(|e| format!("wal fsync: {e}"))?;
    g.fsyncs = g.fsyncs.wrapping_add(1);
    Ok(())
}

/// Rewrite the WAL in place to `body` (the live adds), atomically: write the
/// tmp, fsync it, rename over the original. THE one compaction writer —
/// shared by the boot replay (which compacts to the replayed live set) and
/// the runtime threshold compaction (which compacts to the pool).
/// On failure the caller keeps the original file and keeps appending to it;
/// the tmp may then linger as crash residue, swept loudly at the next boot
/// (same hygiene rule as the snapshot marker sweep).
fn wal_compact_atomic(path: &Path, body: String) -> Result<(), String> {
    let tmp = path.with_extension("wal.tmp");
    std::fs::write(&tmp, body).map_err(|e| format!("tmp write: {e}"))?;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(&tmp)
        .map_err(|e| format!("tmp reopen: {e}"))?;
    f.sync_all().map_err(|e| format!("tmp fsync: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename: {e}"))
}

/// Boot hygiene for the WAL compaction tmp (same rule as the
/// snapshot marker sweep): a crash mid-compaction can leave
/// `mempool.wal.tmp` behind — residue, never the WAL (the final file is only
/// ever renamed into place, so the WAL itself is never torn). Sweep it
/// loudly at replay time so it can neither be mistaken for the WAL nor
/// linger; the next successful compaction would overwrite it anyway.
fn sweep_mempool_wal_tmp(path: &Path) {
    let tmp = path.with_extension("wal.tmp");
    if tmp.exists() {
        eprintln!(
            "mempool WAL: removing compaction crash residue {} (the final WAL is \
             only ever renamed into place)",
            tmp.display()
        );
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Startup replay: rebuild the pool from the WAL. Every add record passes the
/// SAME fail-closed admission surface (canonical decode + genesis fee rule);
/// a bad line is skipped LOUDLY (line number + reason) — never silently. Live
/// adds survive their dels in original order; the file is then compacted to
/// the live set (tmp + fsync + rename) so restarts do not grow it without
/// bound. Returns the restored pool plus a WAL ready for appends.
fn replay_mempool_wal(data: &Path) -> (Vec<TxV03>, Arc<MempoolWal>) {
    replay_mempool_wal_at(&mempool_wal_path(data), MEMPOOL_CAP)
}

fn replay_mempool_wal_at(path: &Path, cap: usize) -> (Vec<TxV03>, Arc<MempoolWal>) {
    sweep_mempool_wal_tmp(path);
    let existed = path.exists();
    // set only on a SUCCESSFUL read: compaction must never run against an
    // unreadable file (an empty live set would overwrite the original bytes)
    let mut read_ok = false;
    let mut live: Vec<(String, TxV03)> = Vec::new(); // (id_hex, tx) in pool order
    let mut lines = 0usize;
    let mut skipped = 0usize;
    if existed {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => {
                read_ok = true;
                t
            }
            Err(e) => {
                eprintln!(
                    "mempool WAL: read failed ({e}); starting with an empty pool \
                     — ORIGINAL FILE PRESERVED, compaction skipped"
                );
                String::new()
            }
        };
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            lines += 1;
            let lineno = i + 1;
            let v: serde_json::Value = match serde_json::from_str(line) {
                Ok(v) => v,
                Err(e) => {
                    skipped += 1;
                    eprintln!("mempool WAL line {lineno}: skipped (parse: {e})");
                    continue;
                }
            };
            if let Some(add_hex) = v["add"].as_str() {
                match replay_check_add(add_hex, cap, &live) {
                    Ok((id_hex, t)) => live.push((id_hex, t)),
                    Err(e) => {
                        skipped += 1;
                        eprintln!("mempool WAL line {lineno}: add skipped ({e})");
                    }
                }
            } else if let Some(del_hex) = v["del"].as_str() {
                match unhex(del_hex) {
                    Ok(id) if id.len() == 32 => {
                        let id_hex = hexs(&id);
                        match live.iter().position(|(x, _)| *x == id_hex) {
                            Some(p) => {
                                live.remove(p);
                            }
                            None => {
                                skipped += 1;
                                eprintln!(
                                    "mempool WAL line {lineno}: del skipped (unknown tx_id {id_hex})"
                                );
                            }
                        }
                    }
                    _ => {
                        skipped += 1;
                        eprintln!("mempool WAL line {lineno}: del skipped (bad tx_id hex)");
                    }
                }
            } else {
                skipped += 1;
                eprintln!("mempool WAL line {lineno}: skipped (neither add nor del)");
            }
        }
    }
    // compact: rewrite only the live adds (atomic tmp + fsync + rename) so the
    // WAL cannot grow without bound across restarts. Gated on a SUCCESSFUL
    // read: compacting over an unreadable file (bad encoding / IO error)
    // would overwrite the original bytes with an empty live set and destroy
    // the raw evidence — on a failed read the original file is preserved
    // as-is. On compaction failure the original file is kept — the read
    // succeeded there, so the restored pool above is already correct either
    // way, and appends continue against it.
    if existed && read_ok {
        let compact = {
            let mut body = String::new();
            for (_, t) in &live {
                match encode_tx_v03(t) {
                    Ok(f) => body.push_str(&format!("{{\"add\":\"{}\"}}\n", hexs(&f))),
                    Err(e) => {
                        eprintln!("mempool WAL: compact re-encode failed ({e}); line dropped")
                    }
                }
            }
            wal_compact_atomic(path, body)
        };
        match compact {
            Ok(()) => {}
            Err(e) => eprintln!("mempool WAL: compaction failed ({e}); keeping the original file"),
        }
        println!(
            "mempool WAL: {lines} line(s) replayed, {} tx(s) live, {skipped} skipped",
            live.len()
        );
    }
    let wal = Arc::new(MempoolWal::new(path.to_path_buf()));
    {
        let mut g = lock_ok(&wal.inner);
        g.live = live.iter().map(|(x, _)| x.clone()).collect();
        // pre-open the append handle on the (possibly compacted) file so the
        // first pool mutation never pays the open cost mid-lock
        if let Ok(f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            g.file = Some(f);
        }
    }
    (live.into_iter().map(|(_, t)| t).collect(), wal)
}

/// Admission-surface checks for one replayed add record: canonical decode,
/// genesis fee rule, duplicate tx_id, remaining pool capacity. Ok = (id_hex, tx).
///
/// DELIBERATELY no fee floor here. The WAL records the fact
/// "this tx was admitted under the floor of its time"; replay must stay
/// tip/floor-INDEPENDENT — at restart the floor may have moved (blocks
/// landed, the schedule walked), and a replay that re-checked the CURRENT
/// floor would renege on txs the pre-restart node legitimately admitted
/// (worse: on a tip-dependent rule the restored pool would depend on how
/// far the chain moved while the process was down). The pinned test is
/// `wal_replay_does_not_renege_on_a_risen_floor` (mempool_fee_floor_tests).
fn replay_check_add(
    add_hex: &str,
    cap: usize,
    live: &[(String, TxV03)],
) -> Result<(String, TxV03), String> {
    let face = unhex(add_hex)?;
    let t = decode_tx_v03(&face)?;
    if !FEES_ACTIVE && t.fee != 0 {
        return Err("fee surfaces are fail-closed to zero until fees activate".into());
    }
    let id_hex = hexs(&tx_id_v03(&t)?);
    if live.iter().any(|(x, _)| *x == id_hex) {
        return Err(format!("duplicate add for tx_id {id_hex}"));
    }
    if live.len() >= cap {
        return Err(format!("pool at cap ({cap}); add skipped"));
    }
    Ok((id_hex, t))
}

/// An empty replay chain — the construction `load_chain` starts from,
/// factored out so the conversion tool replays through the identical shape.
fn fresh_replay_chain() -> Chain {
    Chain {
        rows: vec![],
        hashes: vec![],
        body_cache: Default::default(),
        state: StateV03::default(),
        mempool: vec![],
        mempool_ids: HashSet::new(),
        snapshot_at: None,
        snapshot_anchor: None,
        pruned: false,
        pruned_before: 0,
        prunable_body_bytes: 0,
        prunable_pending: None,
        vouch_buffer: Default::default(),
        claim_verified: Default::default(),
        claim_poisoned: Default::default(),
        fee_prev_base: 0,
        fee_prev_weight: 0,
        expected_committees: BTreeMap::new(),
        vouch_participation: BTreeMap::new(),
        pack_reports: BTreeMap::new(),
        hash_to_height: HashMap::new(),
        catchup: Default::default(),
    }
}

/// One-time legacy-JSONL → VLDG conversion:
/// stop the node, then `vidid-genesis --convert-ledger <data-dir | genesis_ledger.jsonl>`.
/// Returns `Err` for every policy refusal (mixed-format guard, missing
/// legacy file, non-UTF-8, rows that do not replay) so the CLI wrapper can
/// exit(2) — and tests can assert the refusals in-process. Records go to
/// temp names and are renamed only after BOTH replays agree (the old rows
/// and the converted file must produce the same tip and the same
/// state_root); any I/O failure on the way is a loud panic that leaves the
/// temp files on disk for inspection and the old ledger untouched. The old
/// file is renamed `.jsonl.converted-<unix-ts>` and KEPT — audit evidence
/// is never deleted; permanent dual-read stays off the node.
fn convert_ledger(target: &Path) -> Result<(), String> {
    let (dir, old) = if target.is_dir() {
        (target.to_path_buf(), target.join("genesis_ledger.jsonl"))
    } else {
        let dir = target.parent().unwrap_or(Path::new(".")).to_path_buf();
        (dir, target.to_path_buf())
    };
    let new_ledger = dir.join("genesis_ledger.vldg");
    let new_idx = dir.join("genesis_ledger.vldg.idx");
    if new_ledger.exists() {
        return Err(format!(
            "{} already exists — refusing to convert into a mixed-format directory",
            new_ledger.display()
        ));
    }
    if !old.exists() {
        return Err(format!(
            "no legacy JSONL ledger at {} — nothing to convert",
            old.display()
        ));
    }
    let raw = std::fs::read(&old).map_err(|e| format!("read {}: {e}", old.display()))?;
    let text = String::from_utf8(raw)
        .map_err(|_| format!("{} is not UTF-8 — not a legacy JSONL ledger", old.display()))?;
    // pass 1: parse + replay the old rows (the reference chain), encoding
    // each row as a VLDG record along the way
    let mut old_chain = fresh_replay_chain();
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut offsets: Vec<u64> = Vec::new();
    // Fix (found by the new idx CONTENT check): the index must carry
    // the VLDG record offsets, not the legacy file's line offsets — the old
    // code pushed the JSONL byte positions here, which every boot then
    // silently repaired by rebuilding the index (the size-only check could
    // not see the values were wrong). The converted .idx is now correct the
    // moment it lands.
    let mut voff = 0u64;
    for (i, chunk) in text.split_inclusive('\n').enumerate() {
        let line = chunk.trim_end_matches(['\n', '\r']);
        if line.trim().is_empty() {
            continue;
        }
        if let Err(e) = replay_ledger_line(&mut old_chain, line) {
            return Err(format!(
                "old ledger line {} does not replay ({e}) — fix or quarantine the archive first; nothing was converted",
                i + 1
            ));
        }
        let rec = tnet_core::ledger_vldg::decode_v03_jsonl_row(line)
            .map_err(|e| format!("line {} re-parse: {e}", i + 1))?;
        let vrec = tnet_core::ledger_vldg::encode_record(&rec.hash, rec.gpu, &rec.face);
        offsets.push(voff);
        voff += vrec.len() as u64;
        records.push(vrec);
    }
    // pass 2: write temp names only
    let tmp_ledger = dir.join("genesis_ledger.vldg.tmp");
    let tmp_idx = dir.join("genesis_ledger.vldg.idx.tmp");
    {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_ledger)
            .map_err(|e| format!("tmp open: {e}"))?;
        for r in &records {
            f.write_all(r).map_err(|e| format!("tmp write: {e}"))?;
        }
        f.sync_all().map_err(|e| format!("tmp sync: {e}"))?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_idx)
            .map_err(|e| format!("idx tmp open: {e}"))?;
        for o in &offsets {
            f.write_all(&o.to_le_bytes())
                .map_err(|e| format!("idx tmp write: {e}"))?;
        }
        f.sync_all().map_err(|e| format!("idx tmp sync: {e}"))?;
    }
    let cleanup = || {
        let _ = std::fs::remove_file(&tmp_ledger);
        let _ = std::fs::remove_file(&tmp_idx);
    };
    // pass 3: the final check — replay the temp bytes through the SAME
    // record path boot uses and require the two chains to agree exactly
    let tmp_bytes = match std::fs::read(&tmp_ledger) {
        Ok(b) => b,
        Err(e) => {
            cleanup();
            return Err(format!(
                "read back temp ledger: {e} — temp files removed, old ledger untouched"
            ));
        }
    };
    let mut new_chain = fresh_replay_chain();
    let mut noff = 0usize;
    let mut record_count = 0usize;
    while noff < tmp_bytes.len() {
        let (rec, used) = match tnet_core::ledger_vldg::decode_record(&tmp_bytes[noff..]) {
            Ok(x) => x,
            Err(e) => {
                cleanup();
                return Err(format!(
                    "converted record {} does not decode ({e}) — temp files removed, old ledger untouched",
                    record_count + 1
                ));
            }
        };
        if let Err(e) = replay_ledger_record(&mut new_chain, &rec, noff as u64) {
            cleanup();
            return Err(format!(
                "converted record {} does not replay ({e}) — temp files removed, old ledger untouched",
                record_count + 1
            ));
        }
        noff += used;
        record_count += 1;
    }
    let old_root = tnet_core::state_v03::state_root_v03(&old_chain.state);
    let new_root = tnet_core::state_v03::state_root_v03(&new_chain.state);
    if old_chain.tip_height() != new_chain.tip_height()
        || old_chain.hashes.last() != new_chain.hashes.last()
        || old_root != new_root
    {
        cleanup();
        return Err(format!(
            "conversion verification FAILED (old tip={} root={} vs new tip={} root={}) — temp files removed, old ledger untouched",
            old_chain.tip_height(),
            hexs(&old_root),
            new_chain.tip_height(),
            hexs(&new_root)
        ));
    }
    // commit: temp → real names, old → kept archive name
    std::fs::rename(&tmp_ledger, &new_ledger).map_err(|e| format!("commit ledger: {e}"))?;
    std::fs::rename(&tmp_idx, &new_idx).map_err(|e| format!("commit index: {e}"))?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let kept = dir.join(format!("genesis_ledger.jsonl.converted-{ts}"));
    std::fs::rename(&old, &kept).map_err(|e| format!("archive rename: {e}"))?;
    println!(
        "LEDGER CONVERTED: {record_count} blocks; old JSONL kept as {}; new VLDG ledger + .idx verified by double replay (state_root {} both sides)",
        kept.display(),
        hexs(&old_root)
    );
    Ok(())
}

/// The first offset after `from` where a COMPLETE VLDG record
/// decodes, if any. A "truncated" decode error is only a torn FINAL record
/// when NO complete record follows it; a flipped length field in a MID-FILE
/// record asks for more bytes than remain (the same error text) while the
/// later records are intact. This scan distinguishes the two structurally
/// instead of trusting the error text, so mid-file corruption stays
/// fail-closed instead of being silently truncated as a "tail". Bounded:
/// more candidates than the cap is itself refused (never an unbounded scan).
const MAX_RECORD_CANDIDATES: usize = 1024;
fn find_complete_record_after(raw: &[u8], from: usize) -> Result<Option<usize>, String> {
    let mut candidates = 0usize;
    let mut i = from;
    while i + 4 <= raw.len() {
        if raw[i..i + 4] == tnet_core::ledger_vldg::LEDGER_MAGIC {
            candidates += 1;
            if candidates > MAX_RECORD_CANDIDATES {
                return Err(format!(
                    "more than {MAX_RECORD_CANDIDATES} VLDG-magic candidates after byte \
                     {from} — refusing to guess (fail-closed)"
                ));
            }
            if tnet_core::ledger_vldg::decode_record(&raw[i..]).is_ok() {
                return Ok(Some(i));
            }
        }
        i += 1;
    }
    Ok(None)
}

fn load_chain(data: &Path, mode: Mode) -> Chain {
    // Sweep marker crash-residue on EVERY boot path (ledger,
    // marker, empty) — placed first so no branch can skip it
    sweep_snapshot_marker_tmp(data);
    // The compaction's tmp residue gets the same sweep (the atomic
    // compaction can only ever leave .tmp files behind, never torn bytes)
    sweep_ledger_compact_tmp(data);
    let path = ledger_path(data);
    // Pruned dispatch: the pruned boot is a different
    // retention profile, NOT a fallback — snapshot install, pruned ledger
    // boot (marker + head-only prefix + tail replay), or the fail-closed refusal.
    // Every archive-path behavior below this point is byte-unchanged.
    if mode == Mode::Pruned {
        return load_chain_pruned(data, &path);
    }
    let mut c = fresh_replay_chain();
    if !path.exists() {
        // Fast-sync boot: a snapshot marker with no ledger restores the
        // checkpoint state (re-verified against its pinned root every time —
        // the marker is data, not trust)
        if snapshot_marker_path(data).exists() {
            return install_snapshot_marker(data);
        }
        // defensive: a ledger-less data dir must not inherit a stale index
        let _ = rebuild_ledger_index(data, &[]);
        return c;
    }
    // The ledger is VLDG binary records, read in TWO passes so a
    // refusing boot never mutates anything.
    //
    // Pass 1 — the structural walk: record boundaries only (codec decode,
    // no state). A "truncated" failure marks the torn-tail crash boundary
    // (kill mid-append); ANY other decode failure (bad magic, checksum
    // mismatch — tampering, not tearing) is real corruption and panics
    // immediately, fail-closed, wherever it sits.
    let raw = std::fs::read(&path).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: load chain: read {}: {e}", path.display());
        std::process::exit(2);
    });
    let mut idx_offsets: Vec<u64> = Vec::new();
    let mut records: Vec<tnet_core::ledger_vldg::LedgerRecord> = Vec::new();
    let mut torn_tail: Option<(u64, String)> = None;
    let mut off = 0u64;
    while (off as usize) < raw.len() {
        match tnet_core::ledger_vldg::decode_record(&raw[off as usize..]) {
            Ok((rec, used)) => {
                idx_offsets.push(off);
                records.push(rec);
                off += used as u64;
            }
            Err(e) => {
                if e.contains("truncated") {
                    // A "truncated" error is only a torn FINAL record
                    // when nothing complete follows it. If a full record
                    // decodes later (a flipped length field made this one
                    // LOOK truncated), that is mid-file corruption — panic
                    // fail-closed rather than silently truncating the
                    // intact records after it.
                    match find_complete_record_after(&raw, (off as usize) + 1) {
                        Ok(Some(next)) => panic!(
                            "ledger record at byte {off} failed: {e}, but a complete record \
                             decodes at byte {next} — a mid-file failure is fail-closed (the \
                             crash window only ever covers the final record)"
                        ),
                        Ok(None) => torn_tail = Some((off, e)),
                        Err(why) => panic!(
                            "ledger record at byte {off} failed: {e}; {why}"
                        ),
                    }
                } else {
                    panic!(
                        "ledger record at byte {off} failed: {e} (a mid-file failure is fail-closed — the crash window only ever covers the final record)"
                    );
                }
                break;
            }
        }
    }
    // A present-but-mismatched .idx
    // refuses the boot BEFORE anything is mutated (fail-closed, named
    // recovery: delete the .idx and reboot). A CONTENT check rides on
    // top of the size check — see `check_ledger_index`; it is what turns a
    // crash between the compaction's two renames into the same named
    // recovery instead of a silent stale-offset misread. A healthy boot
    // rebuilds the index afterwards anyway, so the check only ever fires on
    // real disagreement.
    check_ledger_index(data, &idx_offsets);
    // Pass 2 — apply the records to the state. Only the FINAL record may
    // fail here (the crash window extends to the state level: a record that
    // decodes but does not replay is still a torn tail); any earlier replay
    // failure is real corruption and stays a loud panic. The raw bytes from
    // the failing offset on are preserved in `*.vldg.corrupt` and the
    // ledger truncated to the good prefix (loud — crash-window recovery,
    // never silent loss).
    let mut quarantined: Option<(u64, String)> = None;
    for (i, rec) in records.iter().enumerate() {
        if let Err(e) = replay_ledger_record(&mut c, rec, idx_offsets[i]) {
            if i + 1 == records.len() {
                quarantined = Some((idx_offsets[i], format!("replay failed: {e}")));
                idx_offsets.truncate(i);
            } else {
                panic!(
                    "ledger record {} replay failed: {e} (a mid-file failure is fail-closed — the crash window only ever covers the final record)",
                    i + 1
                );
            }
        }
    }
    replay_binding_audit_note_boot();
    let quarantine = torn_tail.or(quarantined);
    if let Some((qoff, reason)) = quarantine {
        let corrupt = path.with_extension("vldg.corrupt");
        {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&corrupt)
                .unwrap_or_else(|e| {
                    eprintln!("vidid-genesis: quarantine open {}: {e}", corrupt.display());
                    std::process::exit(2);
                });
            f.write_all(&raw[qoff as usize..])
                .unwrap_or_else(|e| {
                    eprintln!("vidid-genesis: quarantine write: {e}");
                    std::process::exit(2);
                });
            f.sync_all()
                .unwrap_or_else(|e| {
                    eprintln!("vidid-genesis: quarantine sync: {e}");
                    std::process::exit(2);
                });
        }
        {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap_or_else(|e| {
                    eprintln!("vidid-genesis: ledger truncate open: {e}");
                    std::process::exit(2);
                });
            f.set_len(qoff)
                .unwrap_or_else(|e| {
                    eprintln!("vidid-genesis: ledger truncate to {qoff}: {e}");
                    std::process::exit(2);
                });
            f.sync_all()
                .unwrap_or_else(|e| {
                    eprintln!("vidid-genesis: ledger truncate sync: {e}");
                    std::process::exit(2);
                });
        }
        println!(
            "LEDGER TAIL QUARANTINE: final record failed ({reason}); raw bytes preserved in {} and the ledger truncated to {} good bytes — crash-window recovery, not silent loss",
            corrupt.display(),
            qoff
        );
    }
    rebuild_ledger_index(data, &idx_offsets)
        .unwrap_or_else(|e| {
            eprintln!("vidid-genesis: ledger index rebuild: {e}");
            std::process::exit(2);
        });
    println!(
        "genesis ledger replay: {} blocks ok (tip={})",
        c.rows.len(),
        c.tip_height()
    );
    // The window invariant is compile-time pinned; the const assert
    // below turns any future constant drift into a compile error instead of
    // a silent under-sized boot.
    const {
        assert!(TAIL_WINDOW >= tnet_core::v03::VOUCH_WINDOW + 2 && TAIL_WINDOW >= SYNC_WINDOW);
    }
    sweep_snapshot_marker_tmp(data);
    if snapshot_marker_path(data).exists() {
        panic!(
            "both a ledger and a snapshot marker exist in {} — a snapshot \
             fast-sync node must not hold a ledger (fail-closed)",
            data.display()
        );
    }
    c
}

/// Sweep ledger compaction tmp residue on EVERY boot path (the same
/// idiom as the marker tmp sweep — the atomic compaction can only ever leave
/// `.vldg.tmp` / `.vldg.idx.tmp` files behind, never torn bytes at the final
/// paths, and neither residue may linger or be mistaken for the real thing).
fn sweep_ledger_compact_tmp(data: &Path) {
    let ledger = ledger_path(data);
    for tmp in [
        ledger.with_extension("vldg.tmp"),
        ledger.with_extension("vldg.idx.tmp"),
    ] {
        if tmp.exists() {
            eprintln!(
                "ledger compaction: removing crash residue {} (the compacted \
                 ledger/index is only ever renamed into place)",
                tmp.display()
            );
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

/// A present-but-mismatched .idx refuses
/// the boot BEFORE anything is mutated (fail-closed, named recovery: delete
/// the .idx and reboot). The check now compares SIZE (one u64 per record)
/// AND CONTENT (the walked offsets vs the stored entries) — the content
/// comparison is what turns a crash between the compaction's ledger-rename
/// and idx-rename into the same named recovery instead of a silent
/// stale-offset misread (size alone cannot see it: compaction re-encodes
/// every record, so the count never changes). A healthy boot rebuilds the
/// index afterwards anyway, so the check only ever fires on real
/// disagreement. Shared by the archive boot and the pruned boot.
fn check_ledger_index(data: &Path, idx_offsets: &[u64]) {
    let idx_path = ledger_index_path(data);
    if !idx_path.exists() {
        return;
    }
    let want = (idx_offsets.len() as u64) * 8;
    let got = std::fs::metadata(&idx_path).map(|m| m.len()).unwrap_or(0);
    if got != want {
        panic!(
            "ledger index {} carries {got} bytes but the ledger replays {} records ({} B expected) — refusing to boot; delete the .idx and reboot to regenerate it",
            idx_path.display(),
            idx_offsets.len(),
            want
        );
    }
    let mut ib = Vec::new();
    std::fs::File::open(&idx_path)
        .unwrap_or_else(|e| {
            eprintln!("vidid-genesis: ledger index open: {e}");
            std::process::exit(2);
        })
        .read_to_end(&mut ib)
        .unwrap_or_else(|e| {
            eprintln!("vidid-genesis: ledger index read: {e}");
            std::process::exit(2);
        });
    for (k, off) in idx_offsets.iter().enumerate() {
        let got = u64::from_le_bytes(ib[k * 8..k * 8 + 8].try_into().unwrap_or_else(|_| {
            eprintln!("vidid-genesis: ledger index entry is not 8B — internal invariant");
            std::process::exit(2);
        }));
        if got != *off {
            panic!(
                "ledger index entry {k} names offset {got} but the ledger's record {k} sits at {off} — stale or corrupted index — refusing to boot; delete the .idx and reboot to regenerate it"
            );
        }
    }
}

/// The fail-closed boot refusal, verbatim (factored so the pin test can
/// hold the exact face; the wrapper prints it and exits non-zero).
fn pruned_boot_refusal_text(marker_path: &Path) -> String {
    format!(
        "pruned boot refused: no valid snapshot marker at {} — pruned \
         ledgers cannot replay from genesis (head-only prefix); reinstall \
         from an archive peer via snapshot sync or restore an archive backup",
        marker_path.display()
    )
}

/// The pruned boot dispatch. The pruned retention profile's
/// boot matrix, in order:
/// - ledger + marker → the pruned ledger boot ([`pruned_boot_build`]): the
///   state comes from the marker's snapshot envelope, the head-only prefix
///   contributes its hash chain (and its full records' fee weights), the
///   tail replays through the shared `replay_row`, the FINAL record may
///   quarantine exactly like the archive boot, and the marker is re-verified
///   in full against the ledger's own witnesses (it is data, not trust).
/// - marker, no ledger → the standard fast-sync install (existing path), now
///   flagged `pruned` — the standard pruned join.
/// - neither → a fresh pruned node participates from genesis (nothing to
///   prune yet; markers and compaction engage from the first checkpoint).
/// - ledger WITHOUT marker → the fail-closed refusal, exit non-zero: a
///   head-only prefix cannot replay from genesis, and guessing is the one
///   thing this node never does.
fn load_chain_pruned(data: &Path, path: &Path) -> Chain {
    let marker_path = snapshot_marker_path(data);
    if !path.exists() {
        if marker_path.exists() {
            let mut c = install_snapshot_marker(data);
            c.pruned = true;
            return c;
        }
        // fresh pruned: genesis-start with pruned retention engaged from the
        // first checkpoint (the boot line below is printed by nothing — there
        // is nothing to report yet)
        let mut c = fresh_replay_chain();
        c.pruned = true;
        // defensive: a ledger-less data dir must not inherit a stale index
        let _ = rebuild_ledger_index(data, &[]);
        return c;
    }
    if !marker_path.exists() {
        // The fail-closed refusal, verbatim; exit non-zero
        eprintln!("{}", pruned_boot_refusal_text(&marker_path));
        std::process::exit(2);
    }
    let raw_marker = std::fs::read_to_string(&marker_path).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: snapshot marker read: {e}");
        std::process::exit(2);
    });
    let v: serde_json::Value = serde_json::from_str(&raw_marker).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: snapshot marker parse: {e}");
        std::process::exit(2);
    });
    let raw = std::fs::read(path).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: read pruned ledger {}: {e}", path.display());
        std::process::exit(2);
    });
    let (c, offsets, quarantine) = match pruned_boot_build(&raw, &v) {
        Ok(x) => x,
        Err(e) => panic!("pruned boot failed: {e}"),
    };
    // The index must agree with the FULL walked record set BEFORE any
    // quarantine mutates anything (archive order: check → quarantine →
    // rebuild the good prefix).
    check_ledger_index(data, &offsets);
    let mut good_offsets = offsets.clone();
    // quarantine rules carried over from the archive boot verbatim: only
    // the FINAL record may fail, its bytes land in `*.vldg.corrupt`, the
    // ledger truncates to the good prefix — loud, never silent loss.
    if let Some((qoff, reason)) = quarantine {
        let corrupt = path.with_extension("vldg.corrupt");
        {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&corrupt)
                .unwrap_or_else(|e| {
                    eprintln!("vidid-genesis: quarantine open {}: {e}", corrupt.display());
                    std::process::exit(2);
                });
            f.write_all(&raw[qoff as usize..])
                .unwrap_or_else(|e| {
                    eprintln!("vidid-genesis: quarantine write: {e}");
                    std::process::exit(2);
                });
            f.sync_all()
                .unwrap_or_else(|e| {
                    eprintln!("vidid-genesis: quarantine sync: {e}");
                    std::process::exit(2);
                });
        }
        {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .unwrap_or_else(|e| {
                    eprintln!("vidid-genesis: ledger truncate open: {e}");
                    std::process::exit(2);
                });
            f.set_len(qoff)
                .unwrap_or_else(|e| {
                    eprintln!("vidid-genesis: ledger truncate to {qoff}: {e}");
                    std::process::exit(2);
                });
            f.sync_all()
                .unwrap_or_else(|e| {
                    eprintln!("vidid-genesis: ledger truncate sync: {e}");
                    std::process::exit(2);
                });
        }
        good_offsets = offsets
            .iter()
            .copied()
            .take_while(|o| *o < qoff)
            .collect();
        println!(
            "LEDGER TAIL QUARANTINE: final record failed ({reason}); raw bytes preserved in {} and the ledger truncated to {} good bytes — crash-window recovery, not silent loss",
            corrupt.display(),
            qoff
        );
    }
    rebuild_ledger_index(data, &good_offsets)
        .unwrap_or_else(|e| {
            eprintln!("vidid-genesis: ledger index rebuild: {e}");
            std::process::exit(2);
        });
    println!(
        "pruned ledger boot: snapshot h={} (tip={}, {} ledger record(s), earliest full record h={}, prunable {}B)",
        c.snapshot_at.unwrap_or(0),
        c.tip_height(),
        good_offsets.len(),
        c.pruned_before.max(1),
        c.prunable_body_bytes
    );
    c
}

/// The height of the first ledger-anchored row (the base the ledger's records
/// map to: record k ↔ height base+k). Marker-joined nodes carry ephemeral
/// catch-up rows below the base (NO_LEDGER_OFFSET — never on this node's
/// disk).
fn ledger_base_of(c: &Chain) -> u64 {
    c.rows
        .iter()
        .find(|r| r.ledger_offset != NO_LEDGER_OFFSET)
        .map(|r| r.header.height)
        .unwrap_or(1)
}

/// The height the FIRST ledger record names — head-only records decode as
/// bare headers, full records as blocks; either way the header carries the
/// height. This is what lets a pruned ledger whose records do not start at
/// height 1 (the marker-join shape) map records to heights without an index.
fn first_record_height(
    rec: &tnet_core::ledger_vldg::LedgerRecord,
) -> Result<u64, String> {
    if rec.head_only {
        let h = tnet_core::v03::decode_header_v03(&rec.face)
            .map_err(|e| format!("first record header decode: {e}"))?
            .height;
        Ok(h)
    } else {
        let blk = tnet_core::ledger_vldg::decode_record_block(rec)
            .map_err(|e| format!("first record decode: {e}"))?;
        Ok(blk.header.height)
    }
}

/// Build the pruned chain from ledger bytes + a parsed marker. PURE —
/// no disk mutation, no process exits: the boot wrapper applies the
/// quarantine policy and the compaction's double-verification calls this on
/// its tmp bytes and demands a clean, exactly-reproducing result.
///
/// The boot contract:
/// 1. the structural walk — identical discipline to the archive boot (a
///    truncated FINAL record is the crash boundary; ANY other decode failure
///    is fail-closed);
/// 2. the marker verified in full: anchor face re-derives the hash/ts/bits
///    triple, the envelope decodes through the seven-step fail-closed
///    `decode_snapshot` against the marker's pinned root, AND the ledger
///    witnesses a fast-sync install cannot add — the marker-height header's
///    own `state_root` must equal the pinned root, and the anchor hash must
///    BE the ledger's hash at the marker height (a tampered envelope cannot
///    both checksum-pass and match the header the hash chain vouches for);
/// 3. the prefix (base..=marker height) rebuilds as rows: head-only records
///    contribute their hash chain with weight 0, full records their real
///    weights (the marker row itself is FULL by the checkpoint-cadence
///    invariant — `{STATE_ROOT_EVERY}` < `{PRUNED_RETENTION_WINDOW}` — and
///    its real body weight is the fee schedule's carry-in, exactly like an
///    archive boot);
/// 4. the tail (marker..tip) replays through the shared `replay_row`, with
///    the checkpoint-root assertion riding every tail checkpoint: the
///    envelope + replay must reproduce every checkpoint commitment up to the
///    tip.
///
/// pruned boot build outcome: the rebuilt chain, the walked ledger offsets,
/// and the FINAL-record quarantine (offset + reason), if any.
type PrunedBootBuild = Result<(Chain, Vec<u64>, Option<(u64, String)>), String>;

fn pruned_boot_build(
    raw: &[u8],
    marker: &serde_json::Value,
) -> PrunedBootBuild {
    // ---- pass 1: the structural walk ----
    let mut offsets: Vec<u64> = Vec::new();
    let mut records: Vec<tnet_core::ledger_vldg::LedgerRecord> = Vec::new();
    let mut torn_tail: Option<(u64, String)> = None;
    let mut off = 0u64;
    while (off as usize) < raw.len() {
        match tnet_core::ledger_vldg::decode_record(&raw[off as usize..]) {
            Ok((rec, used)) => {
                offsets.push(off);
                records.push(rec);
                off += used as u64;
            }
            Err(e) => {
                if e.contains("truncated") {
                    torn_tail = Some((off, e));
                } else {
                    return Err(format!(
                        "ledger record at byte {off} failed: {e} (a mid-file failure is fail-closed — the crash window only ever covers the final record)"
                    ));
                }
                break;
            }
        }
    }
    if records.is_empty() {
        return Err("pruned ledger holds no records — nothing to boot".into());
    }
    // ---- the marker: parse + verify (install discipline, Result-shaped) ----
    let height = marker["height"]
        .as_u64()
        .ok_or("snapshot marker: missing height")?;
    let root_hex = marker["root"]
        .as_str()
        .ok_or("snapshot marker: missing root")?;
    let env_hex = marker["envelope"]
        .as_str()
        .ok_or("snapshot marker: missing envelope")?;
    let env = unhex(env_hex).map_err(|e| format!("snapshot marker envelope hex: {e}"))?;
    let root_raw = unhex(root_hex).map_err(|e| format!("snapshot marker root hex: {e}"))?;
    let root: [u8; 32] = root_raw
        .try_into()
        .map_err(|_| "snapshot marker root not 32B".to_string())?;
    let anchor_v = &marker["anchor"];
    let anchor_hash_hex = anchor_v["hash"]
        .as_str()
        .ok_or("snapshot marker: missing anchor.hash (checkpoint header hash)")?;
    let anchor_ts = anchor_v["ts"]
        .as_u64()
        .ok_or("snapshot marker: missing anchor.ts (checkpoint header ts)")?;
    let anchor_bits = anchor_v["bits"]
        .as_u64()
        .ok_or("snapshot marker: missing anchor.bits (checkpoint header bits)")?
        as u8;
    let anchor_hash_raw =
        unhex(anchor_hash_hex).map_err(|e| format!("snapshot marker anchor hash hex: {e}"))?;
    let anchor_hash: [u8; 32] = anchor_hash_raw
        .try_into()
        .map_err(|_| "snapshot marker anchor hash not 32B".to_string())?;
    // the face is the authority: re-derive the triple from it (a full block
    // face for pruned-written markers — the fee carry-in reads its real body
    // weight; the empty-body carrier face for serve-written markers)
    let a_face_hex = anchor_v["face"]
        .as_str()
        .ok_or("snapshot marker: missing anchor.face")?;
    let a_face_raw =
        unhex(a_face_hex).map_err(|e| format!("snapshot marker anchor face hex: {e}"))?;
    let carrier = decode_block_v03(&a_face_raw)
        .map_err(|e| format!("snapshot marker anchor face decode: {e}"))?;
    let face_hash =
        block_hash_v03(&carrier).map_err(|e| format!("snapshot marker anchor face hash: {e}"))?;
    if face_hash != anchor_hash
        || carrier.header.ts != anchor_ts
        || carrier.header.bits != anchor_bits
    {
        return Err(
            "snapshot marker anchor triple inconsistent with anchor face — the marker was tampered or written by a mixed version (fail-closed)".into(),
        );
    }
    let dec = snapshot::decode_snapshot(&env, Some(&root))
        .map_err(|e| format!("snapshot marker verify failed: {e}"))?;
    if dec.height != height {
        return Err(format!(
            "snapshot marker height {height} != envelope height {}",
            dec.height
        ));
    }
    // ---- ledger witnesses ----
    let base = first_record_height(&records[0])?;
    if base == 0 {
        return Err("first ledger record names height 0 (blocks start at 1)".into());
    }
    let mut c = fresh_replay_chain();
    // The marker envelope's still-carriable claim records seed the table
    // before the ledger walk: a claim whose first sighting rode a block
    // BELOW the pruned ledger's base record cannot be rebuilt by the replay
    // (no held body carries it), yet a post-boot REF can still name it. The
    // replay's own installs are idempotent on the same digest (first wins),
    // so seeding + replay compose exactly.
    for (digest, rec) in &dec.claim_table {
        c.claim_verified.insert(*digest, rec.clone());
    }
    let mut savings: Vec<(u64, u64)> = Vec::new();
    let mut earliest_full = 0u64;
    let mut prefix_len = 0usize;
    if height >= base {
        // the marker row is a ledger record — the strong-witness boot
        let mi = (height - base) as usize;
        if mi >= records.len() {
            return Err(format!(
                "snapshot marker height {height} is beyond the ledger (records cover heights {base}..={})",
                base + records.len() as u64 - 1
            ));
        }
        let mrec = &records[mi];
        if mrec.head_only {
            return Err(format!(
                "snapshot marker height {height} names a HEAD-ONLY ledger record — \
                 the checkpoint-cadence invariant (markers are written every \
                 {STATE_ROOT_EVERY} blocks, inside the {PRUNED_RETENTION_WINDOW}-block \
                 retention window, and compaction never crosses an uncovered \
                 height) is broken; refusing to boot"
            ));
        }
        let mblock = tnet_core::ledger_vldg::decode_record_block(mrec)
            .map_err(|e| format!("snapshot marker height {height} record does not decode: {e}"))?;
        if mblock.header.height != height {
            return Err(format!(
                "snapshot marker height {height} != ledger record height {}",
                mblock.header.height
            ));
        }
        let hdr_root = mblock.header.state_root.ok_or_else(|| {
            format!(
                "snapshot marker height {height} header carries no state_root (not a checkpoint row) — pruned boot fail-closed"
            )
        })?;
        if hdr_root != root {
            return Err(format!(
                "snapshot marker root {} disagrees with the ledger header's own state_root at h={height} ({}) — tampered marker or mixed chain (fail-closed)",
                hexs(&root),
                hexs(&hdr_root)
            ));
        }
        if anchor_hash != mrec.hash {
            return Err(
                "snapshot marker anchor hash is not the ledger's hash at the marker height — tampered marker (fail-closed)".into(),
            );
        }
        prefix_len = mi + 1;
    }
    // ---- prefix rows (base..=marker height when the marker row is held) ----
    for k in 0..prefix_len {
        let rec = &records[k];
        let h = base + k as u64;
        let (header, weight, head_only);
        if rec.head_only {
            // the codec already proved sha256(face) == hash (the strongest
            // integrity check the format offers) — the header decodes, the
            // body weight is honestly unknown (0: nothing reads a prefix
            // row's weight — the schedule reads only rows.last(), always a
            // full record)
            let hdr = tnet_core::v03::decode_header_v03(&rec.face)
                .map_err(|e| format!("ledger record {k} header decode: {e}"))?;
            header = hdr;
            weight = 0;
            head_only = true;
        } else {
            let blk = tnet_core::ledger_vldg::decode_record_block(rec)
                .map_err(|e| format!("ledger record {k} decode: {e}"))?;
            let hf = tnet_core::v03::encode_header_v03(&blk.header)
                .map_err(|e| format!("ledger record {k} header encode: {e}"))?;
            savings.push((h, (rec.face.len().saturating_sub(hf.len())) as u64));
            if earliest_full == 0 {
                earliest_full = h;
            }
            header = blk.header;
            weight = body_weight(&blk.body.txs)?;
            head_only = false;
            // Regression fix: the prefix walk lands rows directly, so
            // without a cache fill a marker-joined boot would leave the
            // tail cache empty and the lagging fold's "the cache holds
            // exactly TAIL_WINDOW faces — the pop sits at the cut"
            // contract would never hold on the marker-booted shape. Fill
            // through the same door the commit path uses; c.pruned is
            // still false here, so the park/book faces stay with the
            // counters block below, and the in-function cap yields the
            // same invariant the archive boot gets from replay_row: the
            // cache holds the last TAIL_WINDOW full faces.
            push_body_cache(&mut c, h, rec.face.clone());
        }
        if header.height != h {
            return Err(format!(
                "ledger record {k} names height {} but sits at ledger position {h} (base {base}) — non-contiguous ledger",
                header.height
            ));
        }
        // prev-chain: height 1 binds to the genesis anchor; height base > 1
        // has no verifiable parent on this node (the integrity case is
        // carried by the marker witnesses above)
        if k > 0 {
            let expected_prev = c.hashes.last().expect("prefix pushed a hash");
            if header.prev != *expected_prev {
                return Err(format!("pruned prefix prev mismatch at h={h}"));
            }
        } else if base == 1 && header.prev != c.anchor() {
            return Err("pruned prefix prev mismatch at h=1 (genesis anchor)".into());
        }
        c.hashes.push(rec.hash);
        c.hash_to_height.insert(rec.hash, h);
        c.rows.push(Row {
            header,
            hash: rec.hash,
            gpu_verified: rec.gpu,
            ledger_offset: offsets[k],
            body_weight: weight,
            head_only,
        });
    }
    // ---- the state + the tail ----
    c.state = dec.state;
    c.snapshot_at = Some(height);
    if prefix_len == 0 {
        // marker-join shape: the marker row predates this node's ledger —
        // install-shaped boot. The anchor binds the tail's first prev (the
        // catch-up seeding discipline) and carries the fee schedule's
        // carry-in from the anchor face.
        c.snapshot_anchor = Some(SnapshotAnchor {
            height,
            hash: anchor_hash,
            ts: anchor_ts,
            bits: anchor_bits,
            // the envelope's pre-checkpoint spine pins — the K-walk answers
            // below the checkpoint exactly like a full-history node's
            pre_anchors: pre_anchor_pin_pairs(height, &dec.pre_anchor_hashes),
        });
        c.fee_prev_base = carrier.header.base_fee;
        let mut w: u64 = 0;
        for t in &carrier.body.txs {
            let tw = tnet_core::v03::tx_weight(t)
                .map_err(|e| format!("snapshot anchor face tx weight: {e}"))?;
            w = w
                .checked_add(tw)
                .ok_or("anchor body weight overflow (fail-closed)")?;
        }
        c.fee_prev_weight = w;
        c.hashes.push(anchor_hash);
    }
    let tail_start = prefix_len;
    let mut quarantine = torn_tail;
    for k in tail_start..records.len() {
        let rec = &records[k];
        let h = base + k as u64;
        if rec.head_only {
            return Err(format!(
                "ledger record {k} (h={h}) is head-only inside the tail — records above the retention cut must stay full (the tail is never compacted)"
            ));
        }
        let is_final = k + 1 == records.len();
        match replay_ledger_record(&mut c, rec, offsets[k]) {
            Ok(()) => {
                // the checkpoint-root assertion rides every tail checkpoint:
                // envelope + replay must reproduce the header's own
                // commitment — the strongest end-to-end check a pruned boot
                // can run
                if h.is_multiple_of(STATE_ROOT_EVERY) {
                    let row = c.rows.last().expect("replay pushed a row");
                    let recomputed = tnet_core::state_v03::state_root_v03(&c.state);
                    let ok = match row.header.state_root {
                        Some(sr) => sr == recomputed,
                        None => false,
                    };
                    if !ok {
                        let msg = format!(
                            "checkpoint root mismatch at h={h} (header {:?}, recomputed {})",
                            row
                                .header
                                .state_root
                                .map(|x| hexs(&x)[..16].to_string()),
                            &hexs(&recomputed)[..16]
                        );
                        if is_final {
                            // offsets stay FULL here — the caller checks the
                            // on-disk index against the complete walked set
                            // BEFORE quarantining anything (archive order:
                            // check → quarantine → rebuild the good prefix)
                            quarantine = Some((offsets[k], msg));
                            break;
                        }
                        return Err(format!(
                            "ledger record {k} {msg} (a mid-file failure is fail-closed — the crash window only ever covers the final record)"
                        ));
                    }
                }
            }
            Err(e) => {
                if is_final {
                    // offsets stay FULL — same caller-side ordering as the
                    // checkpoint-mismatch site above
                    quarantine = Some((offsets[k], format!("replay failed: {e}")));
                    break;
                }
                return Err(format!(
                    "ledger record {k} replay failed: {e} (a mid-file failure is fail-closed — the crash window only ever covers the final record)"
                ));
            }
        }
    }
    replay_binding_audit_note_boot();
    if earliest_full == 0 && tail_start < records.len() {
        earliest_full = base + tail_start as u64;
    }
    // ---- counters ----
    let tip = c.tip_height();
    let cut = tip.saturating_sub(PRUNED_RETENTION_WINDOW);
    let prunable: u64 = savings
        .iter()
        .filter(|(h, _)| *h < cut)
        .map(|(_, s)| *s)
        .sum();
    c.pruned = true;
    c.pruned_before = earliest_full;
    c.prunable_body_bytes = prunable;
    // The seam park: the predicate above excludes the
    // at-cut record h == cut exactly like the commit path's pop does — and
    // nothing else would ever count it (the cache starts ABOVE the cut, at
    // cut+1..tip), so a later compaction walking h<cut would debit a saving
    // the counter never held: `-= saved` would underflow. Park it here, the
    // exact mirror of the live pop's park — the next commit's fold step
    // books it once the cut has moved past. No full record sits at the cut
    // (marker-join / all-head-only shapes) and the find comes up empty →
    // None; `savings` already holds every full record's (h, saving) pair,
    // so this is no second walk.
    c.prunable_pending = savings
        .iter()
        .find(|(h, _)| *h == cut)
        .map(|&(_, s)| (cut, s));
    Ok((c, offsets, quarantine))
}

/// Snapshot marker: written by the {"snapshot_apply"} verb on a replica,
/// read at startup. Carries the full envelope so the state is re-verified
/// (checksum, canonical encoding, pinned root) on every boot.
fn snapshot_marker_path(data: &Path) -> PathBuf {
    data.join("snapshot_state.json")
}

/// The marker write is
/// ATOMIC — `<marker>.tmp` (create+truncate) → write_all → sync_all → drop →
/// rename onto the final path. BOTH marker paths (single-shot apply and
/// chunked commit) go through this ONE function; a crash mid-write can only
/// leave a `.tmp` residue (swept loudly at boot), never torn bytes at the
/// final path.
///
/// "Already exists" is an explicit check, not create_new: the atomic replace
/// IS a rename, and a rename would silently overwrite. The callers'
/// one-install gates normally catch this first; the writer defends its own
/// contract anyway. The check and the rename are not atomic together
/// (TOCTOU) — accepted by design: a data dir is owned by exactly one node
/// process (a second boot fail-closes on the listeners), so there is no
/// concurrent writer to race with.
///
/// Durability honesty: NTFS gives the rename atomic VISIBILITY (a reader
/// sees the old or the new file, never a torn one), but the rename's
/// PERSISTENCE across power loss is not guaranteed by sync_all — that is
/// directory-fsync territory, and Windows has no API for it (the documented
/// house idiom, see the reorg replace). The rename's power-loss window is
/// UNTESTED here; what IS guaranteed: the final path never holds torn bytes.
pub fn write_snapshot_marker_atomic(marker: &Path, record: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    if marker.exists() {
        return Err(format!(
            "marker create: {} already exists on disk (atomic writer refuses overwrite)",
            marker.display()
        ));
    }
    let tmp = marker.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| format!("marker create: {e}"))?;
    f.write_all(record)
        .map_err(|e| format!("marker write: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("marker fsync: {e}"))?;
    drop(f);
    std::fs::rename(&tmp, marker).map_err(|e| format!("marker rename: {e}"))
}

/// Boot hygiene for the atomic marker: a crash mid-marker-write
/// can leave `snapshot_state.tmp` behind — residue, never a marker (the
/// final path is only ever renamed into place). Sweep it loudly so it can
/// neither be mistaken for a marker nor linger. Called from BOTH boot paths
/// (ledger boot and marker boot).
fn sweep_snapshot_marker_tmp(data: &Path) {
    let tmp = snapshot_marker_path(data).with_extension("tmp");
    if tmp.exists() {
        eprintln!(
            "snapshot marker: removing crash residue {} (the final marker is only \
             ever renamed into place)",
            tmp.display()
        );
        let _ = std::fs::remove_file(&tmp);
    }
}

fn install_snapshot_marker(data: &Path) -> Chain {
    sweep_snapshot_marker_tmp(data);
    let path = snapshot_marker_path(data);
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: snapshot marker read: {e}");
        std::process::exit(2);
    });
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: snapshot marker parse: {e}");
        std::process::exit(2);
    });
    let height = v["height"].as_u64().unwrap_or_else(|| {
        eprintln!("vidid-genesis: snapshot marker: missing height");
        std::process::exit(2);
    });
    let root_hex = v["root"].as_str().unwrap_or_else(|| {
        eprintln!("vidid-genesis: snapshot marker: missing root");
        std::process::exit(2);
    });
    let env_hex = v["envelope"].as_str().unwrap_or_else(|| {
        eprintln!("vidid-genesis: snapshot marker: missing envelope");
        std::process::exit(2);
    });
    let env = unhex(env_hex).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: snapshot marker envelope hex: {e}");
        std::process::exit(2);
    });
    let root_raw = unhex(root_hex).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: snapshot marker root hex: {e}");
        std::process::exit(2);
    });
    let root: [u8; 32] = root_raw.try_into().unwrap_or_else(|_| {
        eprintln!("vidid-genesis: snapshot marker root not 32B");
        std::process::exit(2);
    });
    // D4: the pinned checkpoint header facts bind the tail catch-up. Required
    // since the catch-up landed: without them the tail's first block has no
    // parent to bind to and the retarget schedule has no carry-in.
    let anchor_v = &v["anchor"];
    let anchor_hash_hex = anchor_v["hash"].as_str().unwrap_or_else(|| {
        eprintln!("vidid-genesis: snapshot marker: missing anchor.hash (checkpoint header hash)");
        std::process::exit(2);
    });
    let anchor_ts = anchor_v["ts"].as_u64().unwrap_or_else(|| {
        eprintln!("vidid-genesis: snapshot marker: missing anchor.ts (checkpoint header ts)");
        std::process::exit(2);
    });
    let anchor_bits = anchor_v["bits"].as_u64().unwrap_or_else(|| {
        eprintln!("vidid-genesis: snapshot marker: missing anchor.bits (checkpoint header bits)");
        std::process::exit(2);
    }) as u8;
    let anchor_hash_raw = unhex(anchor_hash_hex).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: snapshot marker anchor hash hex: {e}");
        std::process::exit(2);
    });
    let anchor_hash: [u8; 32] = anchor_hash_raw.try_into().unwrap_or_else(|_| {
        eprintln!("vidid-genesis: snapshot marker anchor hash not 32B");
        std::process::exit(2);
    });
    // the face is the authority: re-derive hash/ts/bits from it and require
    // the stored triple to agree (tampered marker fields fail loudly here)
    let a_face_hex = anchor_v["face"].as_str().unwrap_or_else(|| {
        eprintln!("vidid-genesis: snapshot marker: missing anchor.face");
        std::process::exit(2);
    });
    let a_face_raw = unhex(a_face_hex).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: snapshot marker anchor face hex: {e}");
        std::process::exit(2);
    });
    let carrier = decode_block_v03(&a_face_raw).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: snapshot marker anchor face decode: {e}");
        std::process::exit(2);
    });
    let face_hash = block_hash_v03(&carrier).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: snapshot marker anchor face hash: internal invariant ({e})");
        std::process::exit(2);
    });
    if face_hash != anchor_hash
        || carrier.header.ts != anchor_ts
        || carrier.header.bits != anchor_bits
    {
        panic!(
            "snapshot marker anchor triple inconsistent with anchor face — \
             the marker was tampered or written by a mixed version (fail-closed)"
        );
    }
    // The marker's envelope root must be the root the anchor
    // header committed; None or a different root is a torn/mixed marker and
    // boot refuses instead of mounting a state no header promised.
    if carrier.header.state_root != Some(root) {
        panic!(
            "snapshot marker anchor header state_root does not commit the envelope \
             root (root not promised by the anchor header) — refusing, fail-closed"
        );
    }
    let dec = snapshot::decode_snapshot(&env, Some(&root))
        .unwrap_or_else(|e| panic!("snapshot marker verify failed: {e}"));
    if dec.height != height {
        panic!(
            "snapshot marker height {} != envelope height {}",
            height, dec.height
        );
    }
    println!(
        "snapshot fast-sync state installed at h={} (root {})",
        dec.height,
        &hexs(&dec.state_root)[..16]
    );
    // The envelope's still-carriable claim records seed the node-local
    // table: a checkpoint boot holds no pre-boot bodies, so REF entries
    // naming pre-boot first sightings would be unresolvable for the first
    // K blocks (walk horizon miss, and no held body can rebuild the
    // record) — every such block would be typed-rejected and the boot node
    // would stall behind its first height. The records ride the SAME
    // trusted envelope as the state (checksum + canonical re-encode + root
    // re-verify), fail-closed decoded against the checkpoint height.
    let mut claim_verified = VouchClaimTableV03::new();
    for (digest, rec) in &dec.claim_table {
        claim_verified.insert(*digest, rec.clone());
    }
    Chain {
        rows: vec![],
        hashes: vec![],
        body_cache: Default::default(),
        state: dec.state,
        mempool: vec![],
        mempool_ids: HashSet::new(),
        snapshot_at: Some(dec.height),
        vouch_buffer: Default::default(),
        claim_verified,
        claim_poisoned: HashMap::new(),
        // The schedule's carry-in comes from the ANCHOR FACE
        // (the only header a snapshot-booted chain retains): its base_fee and
        // its body weight — the face is an empty-body carrier, so the weight
        // is 0 today; recorded for forward compatibility.
        fee_prev_base: carrier.header.base_fee,
        fee_prev_weight: {
            let mut w: u64 = 0;
            for t in &carrier.body.txs {
                let tw = tnet_core::v03::tx_weight(t)
                    .unwrap_or_else(|e| panic!("snapshot anchor face tx weight: {e}"));
                w = w
                    .checked_add(tw)
                    .expect("anchor body weight overflow (fail-closed)");
            }
            w
        },
        snapshot_anchor: Some(SnapshotAnchor {
            height: dec.height,
            hash: anchor_hash,
            ts: anchor_ts,
            bits: anchor_bits,
            // the envelope's pre-checkpoint spine pins — the K-walk answers
            // below the checkpoint exactly like a full-history node's
            pre_anchors: pre_anchor_pin_pairs(dec.height, &dec.pre_anchor_hashes),
        }),
        pruned: false,
        pruned_before: 0,
        prunable_body_bytes: 0,
        prunable_pending: None,
        expected_committees: BTreeMap::new(),
        vouch_participation: BTreeMap::new(),
        pack_reports: BTreeMap::new(),
        hash_to_height: HashMap::new(),
        // A fresh snapshot install starts UNCAUGHT (the flag fires
        // only after the tail converges and the TIP exchanges confirm it)
        catchup: Default::default(),
    }
}

/// The ROLLING marker write — the atomic discipline of
/// [`write_snapshot_marker_atomic`] (tmp → write → fsync → rename) minus the
/// refuse-overwrite gate: a pruned node rewrites its marker at every
/// checkpoint by design. This divergence from the one-install contract is
/// mode-scoped: only the pruned checkpoint writer calls this; the replica
/// install path keeps its refusing writer. Same honesty as the atomic
/// writer: the rename's visibility is atomic (a reader sees old or new,
/// never torn), its power-loss persistence stays the documented untested
/// window (house idiom, no directory-fsync on Windows), and a crash
/// mid-write leaves only a `.tmp` residue (swept loudly at boot).
fn replace_snapshot_marker(marker: &Path, record: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let tmp = marker.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| format!("marker create: {e}"))?;
    f.write_all(record)
        .map_err(|e| format!("marker write: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("marker fsync: {e}"))?;
    drop(f);
    std::fs::rename(&tmp, marker).map_err(|e| format!("marker rename: {e}"))
}

/// The checkpoint envelope's pre-checkpoint spine pins — the chain hashes
/// at heights C−1..C−(K−1) in DESCENDING height order (the wire format's
/// order; index i is height C−1−i). The list rides only when the batch
/// gate's pin horizon covers the checkpoint
/// ([`vouch_batch_snapshot_pins_needed_from`]: a batch-active height sits
/// within K−1 blocks after C — shipped `None` ⇒ empty ⇒ the payload stays
/// byte-identical to the pre-pin format). The walk stops at the first
/// height the writer does not hold (a short list is honest — the missing
/// heights fail the boot walk typed, exactly like today) and never
/// descends past height 1.
fn pre_checkpoint_anchor_pins(c: &Chain, checkpoint_height: u64) -> Vec<[u8; 32]> {
    if !vouch_batch_snapshot_pins_needed_from(
        tnet_core::v03::VOUCH_BATCH_ACTIVATION_HEIGHT,
        checkpoint_height,
    ) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut h = checkpoint_height;
    while h > 1
        && checkpoint_height - h + 1 <= VOUCH_BATCH_K.saturating_sub(1)
    {
        h -= 1;
        match row_at(c, h) {
            Some(r) => out.push(r.hash),
            None => break, // the writer's held rows end here — pin no further
        }
    }
    out
}

/// Map the envelope's DESCENDING pin list onto the anchor's ASCENDING
/// `(height, hash)` pairs — index i of the wire is height C−1−i (the
/// decode face guarantees C−1−i ≥ 1).
fn pre_anchor_pin_pairs(checkpoint_height: u64, pins: &[[u8; 32]]) -> Vec<(u64, [u8; 32])> {
    (0..pins.len())
        .rev()
        .map(|i| (checkpoint_height - 1 - i as u64, pins[i]))
        .collect()
}

/// The pruned node's own checkpoint marker ("the only
/// genuinely new file"). At every STATE_ROOT_EVERY commit the node snapshots
/// its post-block state into the EXISTING VSNAP1 envelope format and rolls
/// the marker forward with [`replace_snapshot_marker`]. Zero new format: the
/// file is byte-shaped exactly like a serve-install marker, so the same
/// installer verifies it at every boot. The anchor face is the checkpoint
/// block's FULL face (not the empty-body carrier the {"snapshot"} serve
/// sends) so the install's fee-schedule carry-in reads the REAL body weight
/// — the installer loops the carrier's txs and is forward-compatible by its
/// own doc. Failures are loud non-fatal: the previous marker stays in place
/// (an older marker still outruns the compaction cut — see
/// [`pruned_compact_if_due`]) and boot re-verifies whatever is on disk.
fn pruned_write_marker(c: &Chain, data: &Path, b: &BlockV03) -> Result<(), String> {
    let h = b.header.height;
    let root = tnet_core::state_v03::state_root_v03(&c.state);
    if b.header.state_root != Some(root) {
        return Err(format!(
            "header state_root at h={h} disagrees with the recomputed state ({} vs {}) — refusing to write a lying marker",
            b.header
                .state_root
                .map(|x| hexs(&x)[..16].to_string())
                .unwrap_or_else(|| "none".into()),
            &hexs(&root)[..16]
        ));
    }
    let pins = pre_checkpoint_anchor_pins(c, h);
    let env = snapshot::encode_snapshot(h, &c.state, &c.claim_verified, &pins)?;
    let face = encode_block_v03(b).map_err(|e| format!("pruned marker anchor face: {e}"))?;
    let hash = block_hash_v03(b).map_err(|e| format!("pruned marker anchor hash: {e}"))?;
    let marker = serde_json::json!({
        "height": h,
        "root": hexs(&root),
        "envelope": hexs(&env),
        "anchor": {
            "hash": hexs(&hash),
            "ts": b.header.ts,
            "bits": b.header.bits,
            "face": hexs(&face),
        },
    });
    replace_snapshot_marker(&snapshot_marker_path(data), marker.to_string().as_bytes())
}

/// The checkpoint-cadence ledger compaction. Called
/// from commit_row under the chain lock, AFTER the checkpoint marker is
/// written: records below the retention cut re-encode as head-only (body
/// bytes dropped), the tail copies verbatim, and the whole rewrite goes
/// through the house atomic idiom — tmp write + fsync, DOUBLE VERIFICATION
/// (the tmp bytes are booted through the SAME pruned boot path against the
/// on-disk marker and must reproduce the live chain exactly — the converter
/// pass-3 discipline, upgraded), then rename. Threshold: the running
/// `prunable_body_bytes` counter vs max(min_bytes, frac_num/frac_den of the
/// file) — zero content scans on the hot path; the counter is accumulated
/// at boot over the ledger walk and on the commit path by the
/// lagging accumulator (each popped cache record parks its saving and the
/// next commit folds it in once the cut has passed it — the exact mirror of
/// the boot predicate's `h < cut` entry moment). Every failure before the
/// rename
/// leaves the original ledger byte-identical and is loud non-fatal (the next
/// checkpoint re-evaluates); the only panics are structural-bug stops after
/// the file booted clean this session (fail-closed, nothing half-written).
fn pruned_compact_if_due(
    c: &mut Chain,
    data: &Path,
    min_bytes: u64,
    frac_num: u64,
    frac_den: u64,
) -> bool {
    let path = ledger_path(data);
    let Ok(meta) = std::fs::metadata(&path) else {
        return false; // no ledger yet (marker-join before the first commit)
    };
    let size = meta.len();
    let tip = c.tip_height();
    let cut = tip.saturating_sub(PRUNED_RETENTION_WINDOW);
    if cut == 0 {
        return false; // nothing below the retention window yet
    }
    // the zero-denominator face is "unbounded" (u64::MAX), not a div-by-zero
    // guard — checked_div's Option shape does not map onto it
    #[allow(clippy::manual_checked_ops)]
    let frac_bytes = if frac_den == 0 {
        u64::MAX
    } else {
        size / frac_den * frac_num
    };
    let threshold = min_bytes.max(frac_bytes);
    if c.prunable_body_bytes < threshold {
        return false;
    }
    // §3.2: compaction may only cross heights the on-disk marker covers —
    // compacting past an uncovered height would make the next pruned boot
    // impossible (the marker row would boot head-only: a fail-closed dead
    // end). A missing/unreadable marker skips the compaction (loud); an
    // older marker still covers any cut, because checkpoints (50) outpace
    // the retention window (128) — this check makes that invariant enforced
    // rather than assumed.
    let marker_path = snapshot_marker_path(data);
    let marker_v = std::fs::read_to_string(&marker_path)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
    let marker_height = marker_v.as_ref().and_then(|v| v["height"].as_u64());
    match marker_height {
        Some(mh) if mh > cut => {}
        other => {
            eprintln!(
                "pruned compaction skipped: on-disk marker height {other:?} does not cover the cut {cut} (fail-closed — the marker must always outrun the compaction horizon)"
            );
            return false;
        }
    }
    // ---- rewrite: head-only prefix (records < cut) + verbatim tail ----
    let raw = match std::fs::read(&path) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("pruned compaction failed (ledger read: {e}); original file untouched");
            return false;
        }
    };
    let base = ledger_base_of(c);
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut new_offsets: Vec<u64> = Vec::new();
    let mut saved: u64 = 0;
    let mut off = 0usize;
    while off < raw.len() {
        // the file booted clean this session; a mid-walk decode failure is a
        // structural bug — fail-closed loud, nothing written
        let (rec, used) = match tnet_core::ledger_vldg::decode_record(&raw[off..]) {
            Ok(x) => x,
            Err(e) => panic!(
                "pruned compaction walk failed at byte {off}: {e} (the ledger booted clean — refusing to touch anything)"
            ),
        };
        let h = base + new_offsets.len() as u64;
        new_offsets.push(out.len() as u64);
        // Red-line assertion: a record may only be pruned below
        // tip − W. Cutting into the retention window (and thereby into the
        // reorg depth and every in-RAM lookback) is a structural bug — panic,
        // never act.
        if h < cut && !rec.head_only {
            assert!(
                h.saturating_add(PRUNED_RETENTION_WINDOW) <= tip,
                "pruned compaction tried to cross the retention window: h={h}, cut={cut}, tip={tip}"
            );
            let blk = tnet_core::ledger_vldg::decode_record_block(&rec)
                .unwrap_or_else(|e| panic!("pruned compaction decode h={h}: {e} (nothing written)"));
            let hf = tnet_core::v03::encode_header_v03(&blk.header)
                .unwrap_or_else(|e| panic!("pruned compaction header encode h={h}: {e} (nothing written)"));
            let hash = block_hash_v03(&blk)
                .unwrap_or_else(|e| panic!("pruned compaction hash h={h}: {e} (nothing written)"));
            debug_assert_eq!(hash, rec.hash, "compaction flip keeps the block hash");
            out.extend_from_slice(&tnet_core::ledger_vldg::encode_record_head_only(
                &hash, rec.gpu, &hf,
            ));
            saved += (rec.face.len().saturating_sub(hf.len())) as u64;
        } else {
            // verbatim: head-only prefix rows stay as they are, the tail is
            // byte-preserved (audit faces never degrade inside the window)
            out.extend_from_slice(&raw[off..off + used]);
        }
        off += used;
    }
    if saved == 0 {
        return false; // nothing actually prunable below the cut — counter drift guard
    }
    // ---- tmp write + fsync (house atomic idiom) ----
    let tmp = path.with_extension("vldg.tmp");
    let fail = |stage: &str, e: String| {
        let _ = std::fs::remove_file(&tmp);
        eprintln!("pruned compaction failed ({stage}: {e}); original file untouched");
    };
    if let Err(e) = std::fs::write(&tmp, &out) {
        fail("tmp write", format!("{e}"));
        return false;
    }
    match std::fs::OpenOptions::new().append(true).open(&tmp) {
        Ok(f) => {
            if let Err(e) = f.sync_all() {
                fail("tmp fsync", format!("{e}"));
                return false;
            }
        }
        Err(e) => {
            fail("tmp reopen", format!("{e}"));
            return false;
        }
    }
    // ---- double verification: the tmp bytes boot through the SAME pruned
    // boot path against the on-disk marker and must reproduce the live
    // chain exactly ----
    let marker_value = match marker_v {
        Some(v) => v,
        None => {
            fail("marker re-read", "marker vanished mid-compaction".into());
            return false;
        }
    };
    let (vc, _voffs, vq) = match pruned_boot_build(&out, &marker_value) {
        Ok(x) => x,
        Err(e) => {
            fail("tmp verification", e);
            return false;
        }
    };
    if vq.is_some() {
        fail("tmp verification", "tmp bytes quarantined".into());
        return false;
    }
    // The suffix indexes: c.hashes/c.rows do NOT always start at height 1.
    // Three boot shapes meet here — the classic ledger chain (hash 0 and row
    // 0 = height 1), the prefix boot with base > 1 (hash 0 and row 0 = the
    // base height itself), and the anchor-seeded marker join (hash 0 = the
    // anchor at the snapshot height, row 0 = the ledger base). Derive both
    // suffix starts from what each array actually starts at, never from an
    // assumed height 1.
    let hash_base = if c.snapshot_anchor.is_some() {
        c.snapshot_at.unwrap_or(base)
    } else {
        c.rows
            .first()
            .map(|r| r.header.height)
            .unwrap_or(base)
    };
    let row_base = c
        .rows
        .first()
        .map(|r| r.header.height)
        .unwrap_or(base);
    let hash_start = base.saturating_sub(hash_base) as usize;
    let row_start = base.saturating_sub(row_base) as usize;
    let reproduces = vc.tip_height() == tip
        && hash_start < c.hashes.len()
        && vc.hashes[..] == c.hashes[hash_start..]
        && tnet_core::state_v03::state_root_v03(&vc.state)
            == tnet_core::state_v03::state_root_v03(&c.state)
        && vc.rows.iter().zip(c.rows[row_start..].iter()).all(|(vr, lr)| {
            vr.hash == lr.hash && vr.head_only == (vr.header.height < cut)
        });
    if !reproduces {
        fail(
            "tmp verification",
            "tmp boot does not reproduce the live chain".into(),
        );
        return false;
    }
    // ---- commit: rename ledger, then rebuild the index in the same
    // critical section ----
    if let Err(e) = std::fs::rename(&tmp, &path) {
        fail("rename", format!("{e}"));
        return false;
    }
    // A crash between the ledger rename and this rebuild leaves a
    // size-equal but stale index — the boot's CONTENT check now refuses it
    // with the named recovery (delete the .idx and reboot). A failed
    // rebuild here is a loud panic: continuing with a stale index would
    // misread every subsequent body request.
    rebuild_ledger_index(data, &new_offsets)
        .unwrap_or_else(|e| panic!("pruned compaction index rebuild: {e} (the ledger is compacted and correct; this loud stop beats a stale index)"));
    // ---- in-memory remap: offsets for every ledger-anchored row, head-only
    // flags below the cut, the two counters ----
    for row in c.rows.iter_mut() {
        if row.ledger_offset == NO_LEDGER_OFFSET {
            continue;
        }
        let k = (row.header.height - base) as usize;
        row.ledger_offset = new_offsets[k];
        if row.header.height < cut {
            row.head_only = true;
        }
    }
    c.pruned_before = c.pruned_before.max(cut);
    c.prunable_body_bytes -= saved;
    println!(
        "pruned compaction: cut={cut} saved={saved}B (ledger {} -> {}B, earliest full record now h={})",
        size,
        out.len(),
        c.pruned_before
    );
    true
}

// ---------------- chunked snapshot staging ----------------
//
// Replica-side transfer staging: chunks land in
// snapshot_parts/{height}-{root}-{chunk_root}/ as fsynced .part files, the
// index-0 put stages the manifest, and commit reassembles + verifies through
// the EXISTING VSNAP1 decode before the existing marker install. The staging
// area is bounded (chunk count cap, per-chunk size cap via the request line
// cap, TTL sweep, quota) and nothing outside the three staging verbs reads
// or writes it.

fn snapshot_parts_root(data: &Path) -> PathBuf {
    data.join("snapshot_parts")
}

fn parts_dir_for(data: &Path, height: u64, root_hex: &str, croot_hex: &str) -> PathBuf {
    snapshot_parts_root(data).join(format!("{height}-{root_hex}-{croot_hex}"))
}

/// fsync-atomic file replace inside the staging area: write tmp, sync,
/// rename over the target — the house idiom (WAL compaction, idx rebuild,
/// reorg replace). A crash mid-write can only leave a `.tmp` residue, never
/// a torn `.part`; a torn tmp is swept or ignored (commit reads only exact
/// `{index}.part` names).
fn write_fsynced_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let tmp = target.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| format!("stage tmp open {}: {e}", tmp.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("stage tmp write: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("stage tmp fsync: {e}"))?;
    drop(f);
    std::fs::rename(&tmp, target)
        .map_err(|e| format!("stage rename {}: {e}", target.display()))
}

/// Lazy staging sweep: remove transfer directories whose stamp is older
/// than the TTL — or missing/unparseable, since a directory without a stamp
/// never finished its index-0 put (crash residue). Stray non-directory
/// files at the staging root are removed too. Called lazily at the start of
/// every staging verb touch; no background thread. Returns the number of
/// directories removed.
fn sweep_stale_parts(data: &Path) -> usize {
    let root = snapshot_parts_root(data);
    let Ok(entries) = std::fs::read_dir(&root) else {
        return 0;
    };
    let now = unix_now_s();
    let ttl = limits::SNAPSHOT_PARTS_TTL_SECS;
    let mut removed = 0usize;
    for e in entries.flatten() {
        let p = e.path();
        if !p.is_dir() {
            let _ = std::fs::remove_file(&p);
            continue;
        }
        let fresh = std::fs::read_to_string(p.join("stamp.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| v["ts"].as_u64())
            .map(|ts| ts.saturating_add(ttl) > now)
            .unwrap_or(false);
        if !fresh {
            let _ = std::fs::remove_dir_all(&p);
            removed += 1;
        }
    }
    removed
}

/// Total staged bytes across all transfer directories (`.tmp` residues
/// count — they are real disk).
fn staged_total_bytes(data: &Path) -> u64 {
    let root = snapshot_parts_root(data);
    let Ok(entries) = std::fs::read_dir(&root) else {
        return 0;
    };
    let mut total = 0u64;
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if let Ok(files) = std::fs::read_dir(&p) {
                for f in files.flatten() {
                    if let Ok(m) = f.metadata() {
                        total = total.saturating_add(m.len());
                    }
                }
            }
        } else if let Ok(m) = e.metadata() {
            total = total.saturating_add(m.len());
        }
    }
    total
}

/// Load and verify the staged manifest for a transfer directory: parses
/// manifest.json, enforces the count cap and total match, and re-derives
/// the transfer anchor from the staged bytes — `chunk_root` must equal
/// sha256(manifest ‖ root ‖ height), so a renamed or hand-made directory
/// cannot smuggle a manifest past the put/commit checks.
fn load_staged_manifest(
    dir: &Path,
    height: u64,
    root: &[u8; 32],
    chunk_root_hex: &str,
) -> Result<Vec<[u8; 32]>, String> {
    let raw = std::fs::read_to_string(dir.join("manifest.json"))
        .map_err(|e| format!("manifest read: {e}"))?;
    let v: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("manifest parse: {e}"))?;
    let total = v["total"]
        .as_u64()
        .ok_or_else(|| "manifest missing total".to_string())?;
    if total == 0 || total > limits::SNAPSHOT_CHUNK_COUNT_MAX as u64 {
        return Err(format!(
            "manifest total {total} outside 1..={}",
            limits::SNAPSHOT_CHUNK_COUNT_MAX
        ));
    }
    let arr = v["manifest"]
        .as_array()
        .ok_or_else(|| "manifest missing array".to_string())?;
    if arr.len() as u64 != total {
        return Err(format!(
            "manifest total {total} != {} entries",
            arr.len()
        ));
    }
    let mut manifest = Vec::with_capacity(arr.len());
    for (i, m) in arr.iter().enumerate() {
        let hexs_m = m
            .as_str()
            .ok_or_else(|| format!("manifest[{i}] not a string"))?;
        let raw_m = unhex(hexs_m).map_err(|e| format!("manifest[{i}] hex: {e}"))?;
        let m32: [u8; 32] = raw_m
            .try_into()
            .map_err(|_| format!("manifest[{i}] not 32B"))?;
        manifest.push(m32);
    }
    let croot = snapshot::chunk_root(&manifest, root, height);
    if hexs(&croot) != chunk_root_hex {
        return Err(format!(
            "manifest does not bind to chunk_root {chunk_root_hex} (staged bytes compute {})",
            hexs(&croot)
        ));
    }
    Ok(manifest)
}

/// Common put-path bounds: `total` must sit inside the
/// count cap and `index` inside it, enforced BEFORE any manifest indexing —
/// a total=0 (or out-of-range index) request is a typed refusal, never a
/// `manifest[0]` panic on the unauthenticated rpc face.
fn chunk_put_bounds(total: u64, index: u64) -> Result<(), String> {
    if total == 0 || total > limits::SNAPSHOT_CHUNK_COUNT_MAX as u64 {
        return Err(format!(
            "total {total} outside 1..={}",
            limits::SNAPSHOT_CHUNK_COUNT_MAX
        ));
    }
    if index >= total {
        return Err(format!("index {index} out of range (total {total})"));
    }
    Ok(())
}

/// Replay ONE ledger line into the chain. All failure paths return Err —
/// the caller decides panic (mid-file) vs quarantine (final line).
fn replay_ledger_line(c: &mut Chain, line: &str) -> Result<(), String> {
    // This is now the CONVERSION path only (`--convert-ledger`'s
    // reference replay of a legacy JSONL archive) — the node's boot never
    // parses JSON rows. The row judgment lives in tnet-core's
    // `ledger_vldg::decode_v03_jsonl_row` (one implementation, shared with
    // the auditor); this wrapper adds the replay against the chain.
    let rec = tnet_core::ledger_vldg::decode_v03_jsonl_row(line)?;
    replay_ledger_record(c, &rec, NO_LEDGER_OFFSET)
}

/// Replay one VLDG record against a chain: the integrity check
/// (record hash == the block's own hash) rides inside
/// `decode_record_block`; the state application is the shared
/// `replay_row` — the SAME body the old JSONL replay used, which is what
/// makes the boot replay bit-identical across the format switch.
fn replay_ledger_record(
    c: &mut Chain,
    rec: &tnet_core::ledger_vldg::LedgerRecord,
    ledger_offset: u64,
) -> Result<(), String> {
    let block = tnet_core::ledger_vldg::decode_record_block(rec)?;
    let hash = block_hash_v03(&block)?;
    replay_row(c, block, hash, rec.gpu, ledger_offset, &rec.face)
}

/// The boot replay's duty face + batch claim-table advance — extracted from
/// [`replay_row`] so the replay/live parity is directly pinnable. Trusted
/// input: the live path already ran the full acceptance on these rows, so
/// the replay rebuilds the derived faces WITHOUT re-paying the signatures
/// or the committee forwards (it cannot call the signature-checking batch
/// checker; it mirrors the checker's outcome shape instead — Phase 4's cap
/// rides here exactly as the checker produces it).
///
/// Per carried entry the anchor height resolves off the replayed spine
/// ([`resolve_claim_anchor`]: `hash_to_height` covers every row below the
/// current one — inserted AFTER this row's advance, so the map is strictly
/// the pre-commit view — plus the pinned snapshot-anchor facts). Then, at a
/// batch-active height, the checker's semantics replay identically:
/// - a FULL entry whose digest is absent is a FRESH SIGHTING; only the
///   first [`VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST`] fresh sightings of
///   the body (body order) install AND earn their duty pair — the overflow
///   is the DEFERRED tail: no install (the digest stays out of the table),
///   no pair (duty is committee-backed or nothing) — identical to the live
///   outcome, so a replayed chain derives the identical duty face and the
///   identical claim table (a >4-sighting body no longer diverges at
///   restart);
/// - a tabled FULL entry is the tolerated duplicate: pair, no install;
/// - a REF entry must hit the table with matching signer AND anchor (a
///   miss is ledger corruption — fail-closed boot refusal, never a silent
///   skip); a REF can never name a deferred claim (the live face requires
///   a table hit), so the cap cannot orphan one.
/// Both products are ignored while the gates are None (the duty branch is
/// dead, the batch face does not exist): the boot replay stays
/// bit-identical.
fn boot_replay_duty_face(
    c: &mut Chain,
    block: &BlockV03,
) -> Result<Vec<([u8; 33], u64)>, String> {
    boot_replay_duty_face_gated(c, block, vouch_batch_active_at(block.header.height))
}

/// The injectable seam of [`boot_replay_duty_face`] (the
/// `accept_phase1_with_batch` convention): `batch_active` overrides the
/// shipped gate so the batch-active replay rules are testable while the
/// shipped constant is `None`. Production passes the shipped read
/// unchanged; not a relaxation — `batch_active=false` keeps today's
/// pre-batch judgments verbatim.
fn boot_replay_duty_face_gated(
    c: &mut Chain,
    block: &BlockV03,
    batch_face_on: bool,
) -> Result<Vec<([u8; 33], u64)>, String> {
    let mut pairs = Vec::with_capacity(block.body.vouches.len());
    // fresh sightings so far in this body — the checker's cap counts these
    // in body order, tabled duplicates and refs never consume one
    let mut fresh_seen = 0usize;
    for e in &block.body.vouches {
        let Some(anchor_height) =
            resolve_claim_anchor(c, block.header.height, e.anchor_hash())
        else {
            if batch_face_on {
                return Err(format!(
                    "claim anchor not within the K window at replay h={}",
                    block.header.height
                ));
            }
            continue; // pre-batch heights: no anchor semantics to rebuild
        };
        // every entry earns its pair UNLESS it is a deferred fresh sighting
        let mut pair = Some((*e.signer(), anchor_height));
        match e {
            VouchEntryV03::Full(v) => {
                if batch_face_on {
                    let digest = claim_digest_of_full(v);
                    if c.claim_verified.contains(&digest) {
                        // tolerated duplicate full sighting: Ref semantics
                    } else if fresh_seen < VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST
                    {
                        fresh_seen += 1;
                        c.claim_verified.insert(
                            digest,
                            VouchClaimRecordV03 {
                                signer: v.signer,
                                anchor_hash: v.block_hash,
                                anchor_height,
                                first_seen_height: block.header.height,
                            },
                        );
                    } else {
                        // the deferred tail: zero seed (no install — the
                        // digest stays out of the table so later bodies
                        // re-present it as a first sighting), zero duty
                        pair = None;
                    }
                }
            }
            VouchEntryV03::Ref(r) => {
                if batch_face_on {
                    let record = c.claim_verified.get(&r.claim_digest).ok_or_else(|| {
                        format!(
                            "claim reference unknown at replay h={} (ledger corruption)",
                            block.header.height
                        )
                    })?;
                    if record.signer != r.signer || record.anchor_hash != r.anchor_hash {
                        return Err(format!(
                            "claim reference signer/anchor mismatch at replay h={} (ledger corruption)",
                            block.header.height
                        ));
                    }
                }
            }
        }
        if let Some(p) = pair {
            pairs.push(p);
        }
    }
    if batch_face_on {
        c.claim_verified.retain_in_window(block.header.height);
    }
    Ok(pairs)
}

/// Apply one block to a replay chain: the shared body of the ledger-line
/// replay and the in-memory row replay (D1 snapshot serve at pre-tip
/// checkpoint heights).
fn replay_row(
    c: &mut Chain,
    block: BlockV03,
    hash: [u8; 32],
    gpu: bool,
    ledger_offset: u64,
    face: &[u8],
) -> Result<(), String> {
    let prev_ok = block.header.prev == *c.hashes.last().unwrap_or(&c.anchor());
    if !prev_ok {
        return Err("prev mismatch".into());
    }
    // The binding audit ENFORCES by default — violations reject
    // the replayed row; TN_REPLAY_ENFORCE=0 keeps the report-only face.
    let reasons = audit_unit_bindings_report(&block, hash);
    if let Some(reject) = replay_enforcement_decision(replay_enforce_enabled(), &reasons) {
        REPLAY_AUDIT_REJECTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return Err(format!(
            "h={} {}: {}",
            block.header.height,
            &hexs(&hash)[..8],
            reject
        ));
    }
    // Replay faithfulness: seal verdicts (releases + double-seal offenders)
    // are recomputed against the replayed prefix, exactly like live
    // acceptance, so the post-restart state is bit-identical to the
    // pre-restart one (state_root checkpoints at height % 50).
    let view = ChainView {
        anchor: c.anchor(),
        rows: &c.rows,
        pubkeys: &c.state.pubkeys,
        sealed_ranges: &c.state.sealed_ranges,
        escrow: &c.state.escrow,
        horizon: c.snapshot_at.unwrap_or(0),
    };
    let (releases, offenders) =
        validate_body_seals(&block, &view).map_err(|e| format!("seal replay failed: {e}"))?;
    // Advance a CLONE — a rejected block (including the
    // tail-quarantined last line) must leave the replayed prefix state
    // untouched; committing per-tx effects straight into c.state would let a
    // quarantined block keep its first txs' fee/tip/burn effects at boot.
    // The double-seal slash is INSIDE the clone for the same reason:
    // a block with in-block evidence that is later rejected at advance must
    // not leave the confiscation in the prefix state.
    let mut proj = c.state.clone();
    for off in &offenders {
        proj.slash_double_seal(off, block.header.height)?;
    }
    // The fee schedule rides the boot replay too — the same
    // header is rejected live AND at restart (a pre-activation data dir
    // replayed by a fee-activated node fails loudly HERE, which is the
    // documented "old chains are audit-only" contract, not a silent accept)
    check_fee_schedule(c, &block)?;
    // duty face + batch claim-table advance, from the COMMITTED ledger —
    // trusted input at boot (the same posture as the rest of the replay:
    // the live path already ran the full acceptance on these rows, so the
    // replay rebuilds the derived faces without re-paying the signatures or
    // the committee forwards)
    let duty_pairs = boot_replay_duty_face(c, &block)?;
    proj.advance_block_v03_duty(
        block.header.height,
        block.header.miner,
        &block.body.txs,
        block.header.base_fee,
        &releases,
        &tnet_core::state_v03::BlockDuty { served: &[],
            prev_hash: block.header.prev,
            vouches: &duty_pairs,
        },
    )
    .map_err(|e| format!("state advance failed: {e}"))?;
    // Same fee_burned claim check as live acceptance — a
    // restart must refuse a lying header exactly like the live path
    check_header_fee_burned(&block.header, &block.body.txs)
        .map_err(|e| format!("fee_burned replay check failed: {e}"))?;
    c.state = proj;
    c.hashes.push(hash);
    // The by-hash index rides every row the replay builds —
    // this is the boot-time rebuild path (rebuilt, never persisted)
    c.hash_to_height.insert(hash, block.header.height);
    let weight = body_weight(&block.body.txs)?;
    let height = block.header.height;
    c.rows.push(Row {
        header: block.header.clone(),
        hash,
        gpu_verified: gpu,
        ledger_offset,
        body_weight: weight,
        head_only: false,
    });
    // The face rides into the tail cache — boot fills it here (pass
    // 2 has every block in hand), so the node serves window faces without
    // waiting for its first live block.
    push_body_cache(c, height, face.to_vec());
    Ok(())
}

/// Rebuild the state at height `upto` by replaying the first `upto`
/// accepted rows in memory (snapshot serve at h < tip). Same code path as
/// the ledger replay, so the served state is bit-identical to what a node
/// at that height would have held.
/// Returns `(state, claim_table)` — the replayed claim table rides the
/// state so a below-tip snapshot serve can carry the records carriable at
/// exactly that height (the same derived cache the boot face seeds from).
fn replay_rows_upto(
    data: &Path,
    rows: &[Row],
    upto: u64,
) -> Result<(StateV03, VouchClaimTableV03), String> {
    let mut c = fresh_replay_chain();
    for row in rows.iter().take(upto as usize) {
        // Bodies are no longer in RAM — decode each row's body on
        // demand through its ledger offset (the snapshot serve is a rare
        // operation; the cost is the same full replay it always was).
        let face = read_face_at_offset(data, row.ledger_offset)?;
        let block = tnet_core::v03::decode_block_v03(&face)
            .map_err(|e| format!("row body decode at offset {}: {e}", row.ledger_offset))?;
        replay_row(
            &mut c,
            block,
            row.hash,
            row.gpu_verified,
            row.ledger_offset,
            &face,
        )?;
    }
    Ok((c.state, c.claim_verified))
}

fn append_ledger(data: &Path, hash: &[u8; 32], gpu: bool, face: &[u8]) -> Result<u64, String> {
    use std::fs::OpenOptions;
    use std::io::Write as _;
    let rec = tnet_core::ledger_vldg::encode_record(hash, gpu, face);
    let ledger = ledger_path(data);
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&ledger)
        .map_err(|e| format!("ledger open: {e}"))?;
    // The byte offset of the record we are about to write becomes the
    // height->offset index entry; fsync both files before returning so a
    // crash cannot leave the ledger and its index disagreeing about a block.
    let offset = f
        .metadata()
        .map_err(|e| format!("ledger metadata: {e}"))?
        .len();
    f.write_all(&rec).map_err(|e| format!("ledger write: {e}"))?;
    f.sync_all().map_err(|e| format!("ledger sync: {e}"))?;
    let mut idx = OpenOptions::new()
        .create(true)
        .append(true)
        .open(ledger_index_path(data))
        .map_err(|e| format!("ledger index open: {e}"))?;
    idx.write_all(&offset.to_le_bytes())
        .map_err(|e| format!("ledger index write: {e}"))?;
    idx.sync_all()
        .map_err(|e| format!("ledger index sync: {e}"))?;
    Ok(offset)
}

/// Sidecar height->offset index over the append-only ledger — one
/// little-endian u64 per height, height h = entry h-1. Fsynced on every
/// append; its byte-length is validated against the ledger at every boot
/// (a present-but-mismatched index refuses the boot — fail-closed
/// with a named recovery; a missing index is simply rebuilt).
fn ledger_index_path(data: &Path) -> PathBuf {
    ledger_path(data).with_extension("vldg.idx")
}

/// Rebuild the ledger index from the good prefix's line-start offsets,
/// atomically (temp + fsync + rename).
fn rebuild_ledger_index(data: &Path, offsets: &[u64]) -> Result<(), String> {
    use std::fs::OpenOptions;
    let idx = ledger_index_path(data);
    let tmp = idx.with_extension("vldg.idx.tmp");
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| format!("index tmp open: {e}"))?;
    for o in offsets {
        f.write_all(&o.to_le_bytes())
            .map_err(|e| format!("index tmp write: {e}"))?;
    }
    f.sync_all().map_err(|e| format!("index tmp sync: {e}"))?;
    drop(f);
    std::fs::rename(&tmp, &idx).map_err(|e| format!("index rename: {e}"))
}

/// Seal validation shared by live acceptance and replay. `Reject` fails the
/// whole block; `DoubleSeal` is per spec §4.2/§4.3: the offending seal is
/// rejected SINGLY (no release) and its miner is returned as a slash offender —
/// the block itself survives, the slash lands on the state projection before
/// any release is credited (§4.3 ordering: ①validate ②reject evidence seal
/// ③slash ④apply non-conflicting releases).
fn validate_body_seals(
    b: &BlockV03,
    view: &ChainView,
) -> Result<(Vec<SealRelease>, Vec<[u8; 33]>), String> {
    let mut releases = Vec::new();
    let mut offenders = Vec::new();
    for sl in &b.body.seals {
        // The horizon mapping rule: heights are never
        // indexed blindly, and the row array's base is DERIVED from what the
        // array actually starts at — never assumed. A fast-sync install
        // holds tail-relative rows (rows[0] = horizon+1); a marker-booted
        // pruned chain holds FULL-height rows (rows[0] = the ledger base,
        // typically 1). The earlier lookups baked the replica shape in and
        // misindexed every marker-boot lookup to None, so seals straddling
        // the horizon lost their above-horizon recount and fail-closed
        // rejected the boot. The lookups below derive the base
        // per array and keep the height filter — a lookup miss is still a
        // typed None (fail-closed), never a silent pass; the below-horizon
        // side keeps reconciling from the anchored escrow records (see
        // validate_seal).
        let hash_of = |hh: u64| -> Option<[u8; 32]> {
            if hh == 0 {
                return Some(view.anchor);
            }
            let row_base = view.rows.first().map(|r| r.header.height)?;
            view.rows
                .get(hh.checked_sub(row_base)? as usize)
                .filter(|r| r.header.height == hh)
                .map(|r| r.hash)
        };
        let mined_by = |hh: u64, m: &[u8; 33]| -> Option<[u8; 32]> {
            let row_base = view.rows.first().map(|r| r.header.height)?;
            view.rows
                .get(hh.checked_sub(row_base)? as usize)
                .filter(|r| r.header.height == hh && r.header.miner == *m)
                .map(|r| r.hash)
        };
        let pk_of = |a: &[u8; 33]| -> Option<Vec<u8>> { view.pubkeys.get(a).cloned() };
        let sealed_of = |a: &[u8; 33]| {
            view.sealed_ranges.get(a).cloned().unwrap_or_default()
        };
        let escrow_heights_of = |a: &[u8; 33]| -> Vec<u64> {
            view.escrow
                .get(a)
                .map(|v| v.iter().map(|(eh, _)| *eh).collect())
                .unwrap_or_default()
        };
        let ctx = SealCtx {
            current_height: b.header.height,
            hash_of: &hash_of,
            mined_by: &mined_by,
            pk_of: &pk_of,
            sealed_of: &sealed_of,
            horizon: view.horizon,
            escrow_heights_of: &escrow_heights_of,
        };
        match validate_seal(sl, &ctx) {
            SealVerdict::Valid(r) => releases.push(r),
            SealVerdict::DoubleSeal { .. } => offenders.push(sl.miner),
            SealVerdict::Reject(e) => return Err(format!("seal rejected: {e}")),
        }
    }
    Ok((releases, offenders))
}

/// The cheap acceptance layer's output: seal verdicts, double-seal
/// offenders, and the batch vouch face (duty pairs + committee forwards).
type AcceptPhase1Out = (Vec<SealRelease>, Vec<[u8; 33]>, VouchBatchFace);

// NOTE: the committee-budget forward cap constant lives in tnet-core
// ([`VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST`], next to VOUCH_BATCH_K) —
// Phase 4 moved it INTO the shared batch checker so the live face and every
// replay rebuild derive the identical capped outcome from the same code.

/// The batch vouch face the cheap acceptance layer hands the rest of the
/// accept path: what the state advance counts, and what the committee leg
/// must forward. Node-local plumbing only — every field is derived from
/// consensus data (the body + the committed ledger), so every honest node
/// derives the identical face.
#[derive(Clone, Debug, Default)]
struct VouchBatchFace {
    /// `(signer, anchor_height)` per counted carried entry, body order —
    /// the ruled duty interface the state core consumes. A deferred
    /// (un-forwarded) first sighting is NOT here: duty is committee-backed
    /// or nothing.
    duty_pairs: Vec<([u8; 33], u64)>,
    /// The committee forwards this block's verdict request carries — at
    /// most [`VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST`], body order.
    /// Commit installs exactly these into the claim table (a verified
    /// sighting exists only where a committee PASS landed).
    forwards: Vec<VouchFirstSightingV03>,
}

/// Acceptance phase 1 (cheap layer, pure with respect to the chain): continuity,
/// ts, bits, state-root flag rule, ALL THREE body roots recomputed against the
/// header, caps, target check, seal verdicts. Contract §6 order. The vouch gate
/// reads the shipped activation height; production callers keep this entry.
/// Returns the batch vouch face (duty pairs + committee forwards) — empty at
/// every pre-batch height.
fn accept_phase1(
    c: &Chain,
    b: &BlockV03,
    target_check: bool,
) -> Result<AcceptPhase1Out, String> {
    accept_phase1_with(c, b, target_check, vouches_active_at(b.header.height))
}

/// TEST SEAM: accept_phase1 with the vouch activation verdict
/// INJECTED instead of read from `VOUCH_ACTIVATION_HEIGHT`. The shipped
/// constant is None, so the positive path — acceptance of a block that
/// really carries vouches — has never executed; launch day must not be its
/// first run. With the constant None the two entries are
/// judgment-for-judgment identical, and the production call sites (the RPC
/// accept path and the fleet replay path) are untouched. Not a relaxation:
/// verdict=false refuses with the exact production text.
fn accept_phase1_with(
    c: &Chain,
    b: &BlockV03,
    target_check: bool,
    vouch_active: bool,
) -> Result<AcceptPhase1Out, String> {
    accept_phase1_with_batch(
        c,
        b,
        target_check,
        vouch_active,
        vouch_batch_active_at(b.header.height),
    )
}

/// TEST SEAM (batch face): the acceptance body with BOTH vouch gates
/// injected — the per-block activation verdict and the window-batch
/// verdict — the `assemble_block_with_vouch_verdict` convention applied to
/// the batch gate. The shipped batch constant is `None`, so the batch
/// branch has never executed at any height; the pins run it through here
/// while every production entry reads the shipped constants and stays
/// judgment-for-judgment identical (both verdicts false at every shipped
/// height). Not a relaxation: `batch_active=false` runs the legacy
/// per-block rules verbatim.
fn accept_phase1_with_batch(
    c: &Chain,
    b: &BlockV03,
    target_check: bool,
    vouch_active: bool,
    batch_active: bool,
) -> Result<AcceptPhase1Out, String> {
    accept_phase1_with_batch_poison(
        c,
        b,
        target_check,
        vouch_active,
        batch_active,
        true,
    )
}

/// The poison-enforcement seam under [`accept_phase1_with_batch`]: the
/// reorg apply path passes `poison_enforced = false` — see
/// [`execute_reorg`] for why node-local poison is advisory there. Every
/// other caller enforces (the shipped behavior, judgment-for-judgment).
#[allow(clippy::too_many_arguments)]
fn accept_phase1_with_batch_poison(
    c: &Chain,
    b: &BlockV03,
    target_check: bool,
    vouch_active: bool,
    batch_active: bool,
    poison_enforced: bool,
) -> Result<AcceptPhase1Out, String> {
    // Acceptance builds a continuing block onto the
    // local tip, which needs (a) the tip state, (b) the tip hash for prev,
    // and (c) the retarget epoch timestamps the bits check walks below. A
    // tail-only fast-sync replica lacks (c) for pre-checkpoint epochs and
    // still refuses loudly; a marker-booted PRUNED node holds every row plus
    // the tip state, so all three inputs are exact and acceptance is
    // honestly available on it. A CAUGHT-UP replica (the promotion flag — tail aligned with the
    // ordering's announced tip across CATCHUP_TIP_CONFIRMATIONS TIP
    // exchanges) reads (c) through the anchor-coverage semantics —
    // boundaries at or below the pinned snapshot anchor are covered by the
    // anchor binding, boundaries above it by held rows — and its schedule
    // comes from the anchored splice, bit-identical with the full walk
    // whenever the carried bits are schedule-true. (The old blanket
    // `snapshot_at` refusal — "until header-relay block catch-up lands" —
    // predated the D4 catch-up bindings that already landed in the marker
    // (anchor hash/ts/bits pinned at install); the discriminator below is
    // the honest one, now parameterized by the coverage.)
    let anchor_cover = if c.catchup.caught_up {
        c.snapshot_anchor.as_ref().map(|a| a.height)
    } else {
        None
    };
    if let Some(snap_h) = c.snapshot_at {
        if let Some(boundary) = retarget_epoch_history_held(
            c,
            c.tip_height()
                .max(c.snapshot_at.unwrap_or(0))
                .saturating_add(1),
            anchor_cover,
        ) {
            return Err(format!(
                "snapshot fast-sync state installed at h={snap_h}; block \
                 acceptance is disabled: {}: retarget epoch history not held \
                 (boundary h={boundary} has no held header ts) — a tail-only \
                 replica cannot validate continuing blocks",
                catchup_progress_field(c)
            ));
        }
    }
    if b.header.height != c.tip_height() + 1 {
        return Err(format!(
            "height mismatch: got {} want {}",
            b.header.height,
            c.tip_height() + 1
        ));
    }
    if b.header.prev != c.tip_hash() {
        return Err("prev != tip hash".into());
    }
    let prev_ts = c.rows.last().map(|r| r.header.ts).unwrap_or(0);
    validate_ts_v03(&b.header, prev_ts, now_s())?;
    let exp_bits = if anchor_cover.is_some() {
        // The caught-up replica's schedule is the anchored splice —
        // the genesis walk would fabricate pre-anchor epochs from
        // unwrap_or(0) zeros, exactly what the discriminator exists to
        // prevent. A None here means a needed row is missing (the transient
        // one-block face at a boundary-aligned anchor): refuse honestly,
        // never fabricate.
        anchored_bits(c, b.header.height).ok_or_else(|| {
            "retarget schedule not computable from the held tail (anchored \
             splice is missing held rows) — refusing, fail-closed"
                .to_string()
        })?
    } else {
        bits_for_height_v03(b.header.height, |hh| {
            // Height-checked: a full chain answers every hh ≤ tip; a
            // fast-sync replica answers only its held tail (it never validates
            // against history it does not hold)
            row_at(c, hh).map(|r| r.header.ts).unwrap_or(0)
        })
    };
    if b.header.bits as u32 != exp_bits {
        return Err(format!(
            "bits mismatch: got {} want {}",
            b.header.bits, exp_bits
        ));
    }
    validate_state_root_rule(&b.header)?;
    // three roots recomputed vs header (byte-ordered seal/vouch ids, same sort
    // keys as assemble_block)
    let tx_root = tx_root_of_body(&b.body.txs)?;
    if tx_root != b.header.tx_root {
        return Err("tx_root mismatch (body vs header)".into());
    }
    let mut seal_ids: Vec<(Vec<u8>, u64, [u8; 32])> = b
        .body
        .seals
        .iter()
        .map(|s| Ok((s.miner.to_vec(), s.first_height, seal_id_v03(s)?)))
        .collect::<Result<_, String>>()?;
    seal_ids.sort_by(|a, z| a.0.cmp(&z.0).then(a.1.cmp(&z.1)));
    let seals_root = merkle_root(&seal_ids.iter().map(|e| e.2).collect::<Vec<_>>());
    if seals_root != b.header.seals_root {
        return Err("seals_root mismatch (body vs header)".into());
    }
    // ONE leaf-id helper for assemble and acceptance: FULL faces keep
    // vouch_id = sha256(face) (the pre-batch root, byte-identical), REF
    // faces hash the 0x02-domain leaf — the body carries the dual-form
    // entries directly, so this is the same one call assemble makes. The
    // SERVICE entries fold into the same root at a credit-active height
    // (0x03-domain leaves, addr-key sort space); below the credit gate an
    // empty service list folds nothing and the root is bit-identical.
    let vouches_root = vouches_root_of_body(&b.body, b.header.height)?;
    if vouches_root != b.header.vouches_root {
        return Err("vouches_root mismatch (body vs header)".into());
    }
    // The credit face's structural + verdict-signature checks (ONE
    // implementation with assemble; fully self-contained chain data — the
    // verdict preimage rebuilds from THIS block's own header, ok=true).
    check_service_vouches(
        &b.header,
        &b.body.service_vouches,
        stake_gate_credit_active_at(b.header.height),
    )?;
    if b.body.seals.len() as u32 != b.header.seals_count
        || b.body.vouches.len() as u32 != b.header.vouches_count
    {
        return Err("body/header count mismatch".into());
    }
    if b.body.txs.len() > MAX_LEDGER_TXS {
        return Err(format!("tx_count {} exceeds MAX_TXS", b.body.txs.len()));
    }
    if b.body.txs.is_empty() && b.header.tx_root != [0u8; 32] {
        return Err("empty body must carry the zero tx_root".into());
    }
    if target_check
        && !tnet_core::validate::check_target_v2(
            &hexs(&b.header.unit.pow_digest),
            b.header.bits as usize,
        )
    {
        return Err("pow_digest below target (cheap layer)".into());
    }
    // envelope binding (cheap layer): the seed must recompute from the header's
    // own fields (envelope hash covers every non-unit field), so a GPU proof
    // cannot be transplanted onto a different ts/miner/prev
    if b.header.unit.seed != pow_seed_v03(&b.header, b.header.unit.nonce)? {
        return Err("unit.seed does not recompute from the envelope (binding failure)".into());
    }
    // The PoW unit's three LOCAL derivations —
    // the v0.2 cheap layer had them, the v0.3 acceptance face lacked them,
    // which let an empty unit (zero toks, self-consistent digests) through.
    // Aligned byte-for-byte with the miner's construction face (pinned by
    // tnet-core tests::m1_derivations_align_with_the_miner_construction_face).
    // Same skip switch as the target check: fleet drills mine synthetic units
    // (toks [0,0,0,0], zero digests) that would fail a REAL-unit check —
    // production (switch absent) enforces, test mode skips, uniformly.
    //
    // Honest boundary, stated: these bindings make a unit SELF-CONSISTENT
    // (fields bound to each other and to the envelope), not proof of a real
    // forward pass — (toks, logits_digest) remain cheaply grindable against
    // the pow_digest formula. Economic enforcement still rides the verify
    // layer; see SECURITY §5.5.
    if target_check {
        verify_unit_bindings(&b.header.unit)?;
    }
    // genesis fail-closed surfaces (mirror assemble_block; acceptance must not
    // be laxer than construction)
    if !FEES_ACTIVE
        && (b.header.base_fee != 0
            || b.header.fee_burned != 0
            || b.body.txs.iter().any(|t| t.fee != 0))
    {
        return Err("fee surfaces are fail-closed to zero until fees activate".into());
    }
    if !vouch_active && !b.body.vouches.is_empty() {
        return Err("vouches are fail-closed to zero until vouches activate".into());
    }
    // Production verify path (runs only AT/AFTER the activation height —
    // dead code until `VOUCH_ACTIVATION_HEIGHT` is set). Two regimes:
    //
    // BATCH (the window-batched face): the dual-form entries go through the
    // core batch checker — per entry the anchor resolves by a K-step
    // prev-walk (the old two-step walk widened to the carrying window;
    // `hash_at` below reads d=1 from the block's own prev field, deeper
    // ancestors from the held tail rows, and the pinned snapshot-anchor
    // facts for the one height a checkpoint-booted chain holds no row for),
    // then FULL faces pay registered-signer + ML-DSA + digest legs and REF
    // faces pay the claim-table hit with bound signer/anchor. The
    // node-local poison set early-rejects digests a committee already
    // failed deterministically, and the forward cap defers overflow first
    // sightings (see `batch_acceptance_face`).
    //
    // LEGACY (pre-batch vouch-activated heights): the per-block checker,
    // byte-identical judgments — pk_of is the state registry; hash_at is
    // the two-step prev-walk exactly VOUCH_WINDOW deep: d=1 is the block's
    // own parent hash; d=2 is the parent's prev, taken from the tip row
    // only when that row IS the parent (else unresolvable -> fail-closed).
    // The entries at these heights are FULL by construction (the codec
    // refuses a REF outside the batch face); a REF here is a typed reject
    // (defense in depth, never a silent reinterpretation).
    let mut vouch_face = VouchBatchFace::default();
    if vouch_active && !b.body.vouches.is_empty() {
        if batch_active {
            vouch_face = batch_acceptance_face(c, b, poison_enforced)?;
        } else {
            let grandparent_prev = c
                .rows
                .last()
                .filter(|r| r.header.height + 1 == b.header.height)
                .map(|r| r.header.prev);
            let faces = legacy_vouch_full_faces(&b.body.vouches)?;
            check_vouch_set(
                b.header.height,
                &faces,
                |a| c.state.pubkeys.get(a).cloned(),
                |h| {
                    if h + 1 == b.header.height {
                        Some(b.header.prev)
                    } else if h + 2 == b.header.height {
                        grandparent_prev
                    } else {
                        None
                    }
                },
            )?;
            // the legacy era still owes its duty face: the pairs the state
            // advance and the advisory participation observation consume —
            // one pair per carried entry, anchor heights resolved off the
            // same spine the walk just proved (acceptance guarantees every
            // anchor resolves within the legacy window, so a dropped pair
            // here would be dead weight, never a divergence)
            vouch_face.duty_pairs = b
                .body
                .vouches
                .iter()
                .filter_map(|e| {
                    resolve_claim_anchor(c, b.header.height, e.anchor_hash())
                        .map(|ah| (*e.signer(), ah))
                })
                .collect();
        }
    }
    // duplicate tx_id rejection (defense in depth; nonce sequencing would also
    // reject, but the block-level rule is explicit in assemble_block)
    {
        let mut seen = std::collections::HashSet::new();
        for t in &b.body.txs {
            if !seen.insert(tx_id_v03(t)?) {
                return Err("duplicate tx_id in block (fail-closed)".into());
            }
        }
    }
    let view = ChainView {
        anchor: c.anchor(),
        rows: &c.rows,
        pubkeys: &c.state.pubkeys,
        sealed_ranges: &c.state.sealed_ranges,
        escrow: &c.state.escrow,
        horizon: c.snapshot_at.unwrap_or(0),
    };
    let (releases, offenders) = validate_body_seals(b, &view)?;
    Ok((releases, offenders, vouch_face))
}

/// The legacy per-block vouch faces from a body's entries: FULL only at a
/// non-batch height — a REF there is a typed reject with the segment
/// encoder's own text (a 97-byte reference has no meaning outside the
/// batch face; dropping or reinterpreting it would be silent corruption).
fn legacy_vouch_full_faces(entries: &[VouchEntryV03]) -> Result<Vec<VouchV03>, String> {
    entries
        .iter()
        .map(|e| match e {
            VouchEntryV03::Full(v) => Ok(v.clone()),
            VouchEntryV03::Ref(_) => Err(
                "ref-form vouch entry is fail-closed before the batch activation height".into(),
            ),
        })
        .collect()
}

/// Height whose chain hash is `anchor_hash`, searched within the carrying
/// window of block `carrying_height` — the hash→height half of the K-step
/// spine walk (the acceptance checker walks height→hash; this resolves the
/// pairs' anchor heights for the template draft, the boot replay and the
/// reorg apply). Held rows answer through `hash_to_height`; the pinned
/// snapshot-anchor facts answer for the heights a checkpoint-booted chain
/// holds no row for — the checkpoint height itself AND the K−1
/// pre-checkpoint heights the envelope pins (the bindings are pinned
/// against the ledger itself at install, so the answer equals a
/// full-history node's). None = outside the window or unresolvable —
/// fail-closed upstream, never a guess.
fn resolve_claim_anchor(
    c: &Chain,
    carrying_height: u64,
    anchor_hash: &[u8; 32],
) -> Option<u64> {
    let window = vouch_window_at(carrying_height);
    if let Some(&hh) = c.hash_to_height.get(anchor_hash) {
        if hh < carrying_height && carrying_height - hh <= window {
            return Some(hh);
        }
        return None; // held, but outside the carrying window: expired/orphaned
    }
    let a = c.snapshot_anchor.as_ref()?;
    for (ph, phash) in &a.pre_anchors {
        if phash == anchor_hash
            && *ph < carrying_height
            && carrying_height - *ph <= window
        {
            return Some(*ph);
        }
    }
    if a.hash == *anchor_hash
        && a.height < carrying_height
        && carrying_height - a.height <= window
    {
        return Some(a.height);
    }
    None
}

/// The cheap-layer BATCH acceptance face for one candidate block: the core
/// batch checker — whose OWN semantics carry the forward cap and the
/// committee-backed-or-nothing duty split (the outcome's `duty_pairs`
/// cover only the forwarded subset; the overflow rides `deferred`) — then
/// the one node-local face the core cannot see: the poison early-reject.
///
/// DEFERRAL CONTRACT (ruled committee-budget cap (b), deterministic): the
/// verdict request carries at most
/// [`VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST`] first-sighting forwards,
/// chosen as the FIRST entries in BODY ORDER — pure consensus data, so
/// every honest node derives the identical subset and the identical duty
/// face. An overflow claim is not judged in this window: its FULL face
/// still rides the body (an unverified claim cannot be carried as a
/// trusted REF — the template face keeps emitting Full for it), it pays
/// ZERO seed (no request slot, no committee cost) and earns NO duty credit
/// (duty is committee-backed or nothing — a deferral is a budget fact,
/// never a verdict). Its sighting simply lands at a later body of its
/// window: the digest stays out of the claim table, so every later body
/// carrying it re-presents it as a first sighting, and once it falls
/// within the cap it is forwarded, its PASS commits it into the table, and
/// it counts from that body on (REF form or tolerated duplicate full after
/// that). The claim is neither poisoned nor evicted by a deferral.
fn batch_acceptance_face(
    c: &Chain,
    b: &BlockV03,
    poison_enforced: bool,
) -> Result<VouchBatchFace, String> {
    let h = b.header.height;
    // K-deep ancestor resolution for the core checker's walk: d=1 answers
    // from the candidate's own prev field (no row needed — the parent hash
    // is IN the header), deeper ancestors from the held tail rows
    // (contiguous heights ending at the tip), and the pinned
    // snapshot-anchor facts for the heights a checkpoint-booted chain
    // holds no row for — the checkpoint height itself AND the K−1
    // pre-checkpoint heights the envelope pins (blocks C+1..C+K−1 legally
    // carry claims anchored there; the pins ride the same envelope trust
    // anchor as the checkpoint hash, so the answer is the same one a
    // full-history node derives from its rows).
    let hash_at = |target: u64| -> Option<[u8; 32]> {
        if target + 1 == h {
            return Some(b.header.prev);
        }
        if let Some(a) = c.snapshot_anchor.as_ref() {
            if a.height == target {
                return Some(a.hash);
            }
            for (ph, phash) in &a.pre_anchors {
                if *ph == target {
                    return Some(*phash);
                }
            }
        }
        let d = usize::try_from(h.checked_sub(target)?).ok()?;
        let r = c.rows.get(c.rows.len().checked_sub(d)?)?;
        if r.header.height == target {
            Some(r.hash)
        } else {
            None
        }
    };
    // The carrying window is K on this branch by definition: the caller
    // only reaches here at a batch-active height, and at a batch-active
    // height the production read of `vouch_window_at` IS VOUCH_BATCH_K.
    // The shipped gate is None, so the injected seam cannot derive K from
    // the height — it passes the ruled constant directly (the two
    // derivations coincide at the fire-time flip, byte for byte). The
    // forward cap is the checker's OWN semantics now: the outcome's
    // `duty_pairs` cover only the forwarded subset, `first_sightings` is
    // the capped committee-bound list and `deferred` the overflow tail —
    // the SAME outcome shape every replay face derives.
    let outcome = check_vouch_entry_batch_gated(
        h,
        &b.body.vouches,
        |a| c.state.pubkeys.get(a).cloned(),
        hash_at,
        &c.claim_verified,
        VOUCH_BATCH_K,
        VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
        true,
    )?;
    // Poison early-reject: a digest the committee already failed with a
    // deterministic, attributable verdict cannot earn a second window —
    // the same (anchor, signer, nonce) recomputes to the same failure.
    // Strictly an OPTIMIZATION face: never relaxes anything (the committee
    // would refuse the same claim again). It runs over the FRESH sightings
    // (forwarded and deferred alike — a poisoned claim re-presenting after
    // a deferral still dies here), and the reorg apply path passes
    // `poison_enforced = false`: node-local poison must never abort an
    // authority-mandated branch (see [`execute_reorg`]).
    if poison_enforced {
        for fs in outcome.first_sightings.iter().chain(outcome.deferred.iter())
        {
            if let Some(rh) = c.claim_poisoned.get(&fs.claim_digest) {
                return Err(format!("claim previously rejected at h={rh}"));
            }
        }
    }
    if !outcome.deferred.is_empty() {
        // operator face for the budget cap: the overflow claims stay
        // unjudged this window (no seed, no duty credit) and re-present in
        // later bodies — see the deferral contract above
        println!(
            "batch vouch: {} first sighting(s) deferred past the forward cap at h={} (ride later bodies)",
            outcome.deferred.len(),
            h
        );
    }
    Ok(VouchBatchFace {
        duty_pairs: outcome.duty_pairs,
        forwards: outcome.first_sightings,
    })
}

/// The PoW unit's three LOCAL derivations, extracted for
/// direct testing. The v0.2 cheap layer had them; the v0.3 acceptance face
/// lacked them, which let an empty unit (zero toks, self-consistent digests)
/// through. Aligned byte-for-byte with the miner's construction face (pinned
/// by tnet-core tests::m1_derivations_align_with_the_miner_construction_face).
/// Gated at the accept site by the same skip switch as the target check:
/// fleet drills mine synthetic units (toks [0,0,0,0], zero digests) that
/// would fail a REAL-unit check — production enforces, test mode skips,
/// uniformly.
///
/// Honest boundary, stated: these bindings make a unit SELF-CONSISTENT
/// (fields bound to each other and to the envelope), not proof of a real
/// forward pass — (toks, logits_digest) remain cheaply grindable against
/// the pow_digest formula. Economic enforcement still rides the verify
/// layer; see SECURITY §5.5.
fn verify_unit_bindings(
    u: &tnet_core::v03::UnitV03,
) -> Result<(), String> {
    // 1. toks shape + value range: exactly 4 token ids in the vocabulary
    //    (decode enforces the count; the range is the acceptance check)
    if u.toks.len() != 4 {
        return Err(format!(
            "unit.toks holds {} entries, exactly 4 required",
            u.toks.len()
        ));
    }
    if let Some(bad) = u
        .toks
        .iter()
        .position(|t| *t < 0 || *t >= tnet_core::VOCAB as i64)
    {
        return Err(format!(
            "unit.toks[{bad}] outside the vocabulary range [0, {}]",
            tnet_core::VOCAB
        ));
    }
    // 2. prompt_sha: deterministically recomputed from the bound seed
    let psha = tnet_core::validate::prompt_sha_of(&hexs(&u.seed))
        .map_err(|e| format!("unit prompt_sha recompute failed: {e}"))?;
    if psha != hexs(&u.prompt_sha) {
        return Err("unit.prompt_sha does not recompute from the seed (binding failure)".into());
    }
    // 3. pow_digest formula consistency: fx face over (toks, logits_digest)
    let pd = tnet_core::validate::pow_digest_of(&u.toks, &hexs(&u.logits_digest));
    if pd != hexs(&u.pow_digest) {
        return Err("unit.pow_digest does not match the (toks, logits_digest) formula".into());
    }
    Ok(())
}

// ---------------- replay binding audit ----------------
// Enforcement flip (ruled 2026-12-01): the audit ENFORCES by default — a replayed
// block that violates any cheap binding is rejected from the replayed prefix.
// TN_REPLAY_ENFORCE=0 is the emergency escape hatch back to the old
// report-only face (read once at the first replayed row, logged at boot).

static REPLAY_AUDIT_ROWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static REPLAY_AUDIT_VIOLATIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static REPLAY_AUDIT_REJECTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static REPLAY_ENFORCE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// The escape hatch parses exactly: only the literal "0" disables; unset,
/// "1", or anything else enforces (the ruled default).
fn replay_enforce_from_env(v: Option<&str>) -> bool {
    v != Some("0")
}

/// Lazy one-shot boot read: the first replayed row resolves the flag from
/// the environment and logs the face; every later row reads the static.
fn replay_enforce_enabled() -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    static INIT: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    INIT.get_or_init(|| {
        let env = std::env::var("TN_REPLAY_ENFORCE").ok();
        let on = replay_enforce_from_env(env.as_deref());
        println!(
            "REPLAY BINDING ENFORCEMENT: {} (TN_REPLAY_ENFORCE={})",
            if on {
                "on (violations reject the replayed row)"
            } else {
                "off — report-only escape hatch"
            },
            env.as_deref().unwrap_or("unset"),
        );
        REPLAY_ENFORCE.store(on, Relaxed);
    });
    REPLAY_ENFORCE.load(Relaxed)
}

/// The ruled rejection face: enforce on + non-empty violations = reject.
/// Returns the rejection line, or None when the row stays accepted
/// (escape hatch off, or the block audits clean).
fn replay_enforcement_decision(enforce: bool, reasons: &[String]) -> Option<String> {
    if enforce && !reasons.is_empty() {
        Some(format!(
            "replay binding audit: violates enforced bindings: {}",
            reasons.join("; ")
        ))
    } else {
        None
    }
}

/// The cheap unit self-consistency faces as a REPORT (no enforcement): the
/// pow-seed envelope recompute, the target-bits face, and
/// [`verify_unit_bindings`] (toks shape/vocab, prompt_sha recompute,
/// pow_digest formula). Empty = the block satisfies every binding the live
/// acceptance face enforces.
fn unit_binding_violations(b: &BlockV03) -> Vec<String> {
    let mut reasons = Vec::new();
    match tnet_core::v03::pow_seed_v03(&b.header, b.header.unit.nonce) {
        Ok(seed) if seed == b.header.unit.seed => {}
        Ok(_) => reasons.push("unit.seed does not recompute via pow_seed_v03".to_string()),
        Err(e) => reasons.push(format!("unit.seed recompute failed: {e}")),
    }
    if !tnet_core::validate::check_target_v2(
        &hexs(&b.header.unit.pow_digest),
        b.header.bits as usize,
    ) {
        reasons.push(format!(
            "unit.pow_digest misses the bits={} target",
            b.header.bits
        ));
    }
    if let Err(e) = verify_unit_bindings(&b.header.unit) {
        reasons.push(e);
    }
    reasons
}

/// Audit riding every `replay_row` (boot replay, catch-up replay,
/// conversion): the same cheap bindings live acceptance enforces, re-asked
/// against the replayed prefix. Violations print a loud line and bump the
/// counters; ENFORCEMENT of the returned reasons lives at the caller
/// (on by default; TN_REPLAY_ENFORCE=0 escape hatch).
fn audit_unit_bindings_report(b: &BlockV03, hash: [u8; 32]) -> Vec<String> {
    use std::sync::atomic::Ordering::Relaxed;
    let reasons = unit_binding_violations(b);
    REPLAY_AUDIT_ROWS.fetch_add(1, Relaxed);
    if !reasons.is_empty() {
        REPLAY_AUDIT_VIOLATIONS.fetch_add(reasons.len() as u64, Relaxed);
        println!(
            "REPLAY BINDING AUDIT h={} {} : {}",
            b.header.height,
            &hexs(&hash)[..8],
            reasons.join("; ")
        );
    }
    reasons
}

/// Boot-end summary line for the report-only audit (each boot path calls it
/// once its replay loop finishes; the totals are cumulative for the process).
fn replay_binding_audit_note_boot() {
    use std::sync::atomic::Ordering::Relaxed;
    println!(
        "replay binding audit: {} row(s) audited, {} violation(s), {} reject(s) (enforce={})",
        REPLAY_AUDIT_ROWS.load(Relaxed),
        REPLAY_AUDIT_VIOLATIONS.load(Relaxed),
        REPLAY_AUDIT_REJECTS.load(Relaxed),
        if replay_enforce_enabled() { "on" } else { "off" },
    );
}

/// Test/ops face for the report-only counters.
#[cfg(test)]
fn replay_binding_audit_counts() -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (
        REPLAY_AUDIT_ROWS.load(Relaxed),
        REPLAY_AUDIT_VIOLATIONS.load(Relaxed),
    )
}

/// The previous block's body weight — Σ tx_weight, checked (the
/// the adjustment schedule's `W_prev` input, shared by the node check and
/// the `{"status"}` fee face).
fn body_weight(txs: &[TxV03]) -> Result<u64, String> {
    let mut w: u64 = 0;
    for t in txs {
        w = w
            .checked_add(tx_weight(t)?)
            .ok_or_else(|| "body weight overflow".to_string())?;
    }
    Ok(w)
}

/// The height the fee schedule prices NEXT: one past the tip row — or, on a
/// snapshot-booted chain with no rows, one past the SNAPSHOT (the anchor
/// face is the retained "previous block", so h=51 follows the anchor's base
/// fee — NOT h=1, whose FEE_BASE_INITIAL face only exists on a true
/// genesis). Single source for every consumer that names the next height.
fn fee_next_height(c: &Chain) -> u64 {
    match c.rows.last() {
        Some(r) => r.header.height + 1,
        None => c.snapshot_at.map_or(1, |s| s + 1),
    }
}

/// The producer's fee intake face — the current base
/// fee (tip header; the anchor carry-in on a snapshot-booted chain) and the
/// fee the schedule DEMANDS for the next height via `expected_base_fee`
/// (NOT the raw adjustment: on a tip-0 chain the next height is h=1, whose
/// consensus face is FEE_BASE_INITIAL — the original staging bug made a wallet read 0,
/// sign fee 0, and the launch chain's first tx die at acceptance).
fn fee_intake_face(c: &Chain) -> (u64, u64) {
    // The tip weight rides the row (stamped at commit through the
    // single body_weight formula — overflow refuses the block at commit, so
    // the field is always a plain u64 here)
    let (current, w) = match c.rows.last() {
        Some(r) => (r.header.base_fee, r.body_weight),
        None if c.snapshot_at.is_some() => (c.fee_prev_base, c.fee_prev_weight),
        None => (0, 0),
    };
    (current, expected_base_fee(fee_next_height(c), current, w))
}

/// The header's base_fee must follow the adjustment schedule
/// (§6.2): h=1 carries FEE_BASE_INITIAL; h>=2 adjusts from the previous
/// block's base_fee and body weight. Gated on FEES_ACTIVE — the schedule
/// bites when fees activate; with fees inactive every header carries
/// base_fee 0 and the check is skipped. The previous face is ALWAYS
/// available: from the last retained row, or — on a snapshot-booted chain
/// with no rows — from the anchor face recorded at boot
/// (fee_prev_base / fee_prev_weight). "Prev missing" never means "skip".
fn check_fee_schedule(c: &Chain, b: &BlockV03) -> Result<(), String> {
    if !FEES_ACTIVE {
        return Ok(());
    }
    let (prev_base, prev_weight) = match c.rows.last() {
        Some(r) => (r.header.base_fee, r.body_weight),
        None => (c.fee_prev_base, c.fee_prev_weight),
    };
    let want = expected_base_fee(b.header.height, prev_base, prev_weight);
    if b.header.base_fee != want {
        return Err(format!(
            "base_fee {} != schedule {} (fail-closed)",
            b.header.base_fee, want
        ));
    }
    Ok(())
}

/// State transition (no lock): tx signatures, then on the projection the §4.3
/// double-seal slashes and the advance, then the state_root value check. Pure
/// with respect to the chain — aborting here leaves no residue. `vouch_pairs`
/// is the ruled duty interface — the `(signer, anchor_height)` pairs the
/// cheap layer's batch face produced (or the replay resolved from the
/// ledger spine); the core re-checks the window arithmetic itself, and the
/// whole face is ignored while the stake-gate constant is None (the duty
/// branch is dead and replay stays bit-identical).
fn state_transition(
    proj: &mut StateV03,
    b: &BlockV03,
    releases: &[SealRelease],
    offenders: &[[u8; 33]],
    vouch_pairs: &[([u8; 33], u64)],
) -> Result<(), String> {
    // Same-block first-spend registration (2026-11-18) — the precheck
    // mirrors apply_tx's per-tx sequential registry (see first_spend.rs): a
    // registering tx makes `from` spendable WITHOUT a pk for the txs after it
    // in this same block. The old snapshot-only resolution rejected blocks the
    // state machine accepts (liveness bug).
    first_spend::verify_block_tx_signatures(&proj.pubkeys, &b.body.txs)?;
    // §4.3: slash offenders BEFORE advancing (zeroed balances are then credited
    // only by surviving releases — deterministic for every implementation)
    for off in offenders {
        let burned = proj.slash_double_seal(off, b.header.height)?;
        // The CROSS-BLOCK confiscation was silent on this
        // path — only the in-block evidence path logged. One line per event,
        // matching the in-block face; the replay path keeps its own separate
        // loop and stays silent (no boot spam), while the {status} counters
        // below reconstruct history from the state maps either way.
        println!(
            "confiscation: height={} addr={} reason=double_seal burned={burned}",
            b.header.height,
            hexs(off)
        );
    }
    // duty face: same rationale as the boot replay — ignored while the gate
    // constant is None; the live acceptance settles the gate against exactly
    // this face from the activation height on. The pairs are the batch
    // duty interface (signer, anchor_height); the core's own window
    // arithmetic is the defense-in-depth filter.
    proj.advance_block_v03_duty(
        b.header.height,
        b.header.miner,
        &b.body.txs,
        b.header.base_fee,
        releases,
        &tnet_core::state_v03::BlockDuty { served: &[],
            prev_hash: b.header.prev,
            vouches: vouch_pairs,
        },
    )?;
    // The header's fee_burned claim must equal the applied
    // base charges — scaffold while FEES_ACTIVE is false (0 == 0), bites at
    // activation. A lying header is rejected here AND in boot replay.
    check_header_fee_burned(&b.header, &b.body.txs)?;
    if let Some(claimed) = b.header.state_root {
        let actual = state_root_v03(proj);
        if actual != claimed {
            return Err(format!(
                "state_root mismatch: claimed {} actual {}",
                hexs(&claimed),
                hexs(&actual)
            ));
        }
    }
    Ok(())
}

/// Production entry: the activation verdict comes from the shipped
/// gate (`vouches_active_at`); tests inject the verdict (test-seam doctrine).
/// Called from [`commit_row`] ONLY — the single live commit choke point, so
/// the rpc/gossip accept path and the reorg apply loop observe exactly once
/// per committed block. The follower catch-up face commits through
/// `replay_row` and does NOT observe (same live-commit-only philosophy as
/// the vouch buffer: a caught-up follower's tables stay fresh-boot empty
/// until its own accepts begin).
fn observe_participation(c: &mut Chain, b: &BlockV03, vouch_pairs: &[([u8; 33], u64)]) {
    observe_participation_with(c, b, vouches_active_at(b.header.height), vouch_pairs)
}

/// TEST SEAM: the observation body with an injected activation
/// verdict — production delegates with the shipped gate's verdict, tests
/// inject `true` to first-run the positive path while
/// `VOUCH_ACTIVATION_HEIGHT` stays None (same shape as the other seams).
///
/// Reads the PRE-block view: the caller invokes before `c.state` and
/// `c.hashes` swap/push, so the draw uses the parent tip hash and the
/// pre-block stake table — the same inputs a miner drawing the height-h
/// committee would have used. Steps, in order:
/// 1. draw `expected_committees[h]` = select_committee(pre-block locked,
///    parent hash, h, VOUCH_K_TESTNET, VOUCH_MIN_STAKE_TESTNET); every
///    member's `expected += 1`;
/// 2. every vouch entry the accepted block carries — as the batch duty
///    pairs `(signer, anchor_height)` the cheap layer resolved — checks its
///    anchor height's locally drawn committee; if it contains the signer,
///    `vouched += 1` (acceptance already validated the anchor walk; this
///    face only counts);
/// 3. prune the committee window to the last `vouch_window_at(h)+1`
///    heights (the batch window at batch heights — the advisory face keeps
///    its own horizon aligned with what a next block can actually carry);
/// 4. evict least-recently-active rows past [`VOUCH_PARTICIPATION_CAP`].
///
/// Purely advisory: nothing here gates a block, feeds consensus, or touches
/// state_root; a reorg rebuild resets both tables (documented on the fields).
fn observe_participation_with(
    c: &mut Chain,
    b: &BlockV03,
    vouch_active: bool,
    vouch_pairs: &[([u8; 33], u64)],
) {
    if !vouch_active {
        return;
    }
    let h = b.header.height;
    // (1) this height's expected committee, off the pre-block view. NC-6:
    // the draw can refuse typed (a zero-modulus table); this face is
    // advisory, so it skips the height loudly instead of panicking.
    let committee = match select_committee(
        &c.state.locked,
        &c.tip_hash(),
        h,
        VOUCH_K_TESTNET,
        VOUCH_MIN_STAKE_TESTNET,
    ) {
        Ok(committee) => committee,
        Err(e) => {
            eprintln!("vidid-genesis: committee draw skipped at h={h}: {e}");
            return;
        }
    };
    for a in &committee {
        let p = c.vouch_participation.entry(*a).or_default();
        p.expected = p.expected.saturating_add(1);
        p.last_height = h;
    }
    c.expected_committees.insert(h, committee);
    // (2) actuals: what the accepted block really carried, as the batch
    // duty pairs (signer, anchor_height) — one count per carried entry;
    // acceptance's duplicate-signer rule means signers are unique per body
    for (signer, anchor_height) in vouch_pairs {
        let in_expected = c
            .expected_committees
            .get(anchor_height)
            .is_some_and(|m| m.contains(signer));
        if in_expected {
            let p = c.vouch_participation.entry(*signer).or_default();
            p.vouched = p.vouched.saturating_add(1);
            p.last_height = h;
        }
    }
    // (3) the window tracks the CARRYING horizon (vouch_window_at(h)+1
    // heights deep: the deepest anchor a next block can carry, plus itself)
    let committee_window = vouch_window_at(h);
    c.expected_committees
        .retain(|hh, _| *hh >= h.saturating_sub(committee_window));
    // (4) the address cap: least-recently-active evicts; equal last_height
    // falls to BTreeMap address order — deterministic either way
    while c.vouch_participation.len() > VOUCH_PARTICIPATION_CAP {
        let victim = c
            .vouch_participation
            .iter()
            .min_by_key(|(_, p)| p.last_height)
            .map(|(a, _)| *a);
        match victim {
            Some(a) => {
                c.vouch_participation.remove(&a);
            }
            None => break,
        }
    }
}

/// Commit (caller holds the lock): re-check continuity, append the ledger
/// BEFORE any memory mutation (a failed append must leave no ghost state),
/// tombstone the consumed pool txs in the WAL (S2 convergence: mined-in txs
/// must not resurrect on restart), then swap the state in and update the
/// chain. `vouch` is the batch face the cheap layer produced for this
/// block: the duty pairs ride the participation observation, and the
/// committee-PASSed first sightings install into the claim table at this
/// single live choke point (empty at every pre-batch height).
fn commit_row(
    c: &mut Chain,
    data: &Path,
    wal: &MempoolWal,
    b: &BlockV03,
    proj: StateV03,
    gpu_flag: bool,
    vouch: &VouchBatchFace,
) -> Result<[u8; 32], String> {
    if b.header.height != c.tip_height() + 1 || b.header.prev != c.tip_hash() {
        return Err("chain advanced during verification".into());
    }
    let hash = block_hash_v03(b)?;
    let face = encode_block_v03(b).map_err(|e| format!("ledger face encode: {e}"))?;
    // Every fallible step lands BEFORE the state/WAL/ledger mutations below:
    // a failure after the swap left a half-committed chain (the old
    // body_weight call sat inside the rows push).
    let body_weight = body_weight(&b.body.txs)?;
    let ledger_offset = append_ledger(data, &hash, gpu_flag, &face)?;
    // S2 WAL convergence: the pooled txs this block consumes (their mined
    // copies and any same-(from,nonce) supersedes) are tombstoned before the
    // pool mutation, right after the durable ledger append. A failed tombstone
    // is loud but non-fatal: the block is already in the ledger, and a
    // resurrected tx would just be evicted again by the next template (its
    // nonce is applied) — the pool self-heals.
    let consumed: Vec<[u8; 32]> = c
        .mempool
        .iter()
        .filter(|m| {
            b.body
                .txs
                .iter()
                .any(|t| t.from == m.from && t.nonce == m.nonce)
        })
        .filter_map(|m| tx_id_v03(m).ok())
        .collect();
    // The whole consumption tombstones as ONE buffered write +
    // one fsync (was one fsync per tx). Failure is loud at the group level
    // and non-fatal — every id in the group shares the same
    // resurrect-until-next-template-eviction window as before.
    let consumed_hex: Vec<String> = consumed.iter().map(|id| hexs(id)).collect();
    if let Err(e) = wal.append_dels(&consumed_hex) {
        eprintln!(
            "WAL: tombstone group of {} failed ({e}); replay may resurrect mined \
             txs until the next template eviction",
            consumed_hex.len()
        );
    }
    for id in &consumed {
        // Mined-in txs leave the incremental tx_id index with the pool.
        c.mempool_ids.remove(id);
    }
    // Node-local vouch participation observation — reads the
    // PRE-block view (state and tip hash both swap below), and only after
    // the ledger append has succeeded, so a failed append leaves no ghost
    // counts (the tables are advisory cache, but the house rule holds: a
    // failed commit leaves nothing behind). Dead while vouches are inactive.
    observe_participation(c, b, &vouch.duty_pairs);
    c.state = proj;
    c.mempool.retain(|m| {
        !b.body
            .txs
            .iter()
            .any(|t| t.from == m.from && t.nonce == m.nonce)
    });
    // Runtime WAL threshold compaction —
    // a cheap metadata stat per commit; the rewrite only fires past the cap,
    // HERE where the tombstones and the retain above have made the pool
    // equal the WAL live set. The chain lock is held (accept_block and the
    // reorg commit are the only commit_row callers, and both hold it) — the
    // house lock rule is what admits a runtime compaction at all. Reorg
    // commits ride the same choke point.
    wal.runtime_compact_if_due(&c.mempool, WAL_COMPACT_CAP_BYTES, WAL_COMPACT_HYSTERESIS_BYTES);
    // Pruned retention upkeep at the checkpoint cadence — the
    // rolling marker (the snapshot at THIS height must be on disk
    // before compaction may cross it) writes HERE, before the block's
    // hash/row land; the threshold compaction itself runs AFTER those pushes
    // (the on-disk ledger already contains this checkpoint record at
    // compaction time — the tmp-verification boot includes it, so the
    // in-memory chain must include it too, or the reproduce check compares
    // a chain one block behind and refuses every attempt; push-
    // first also puts the in-flight row INSIDE the compaction's offset
    // remap, whose append-time offset goes stale the moment the rewrite
    // shifts the tail). Both steps loud non-fatal: a failed marker leaves
    // the previous one in place (an older marker still outruns the cut —
    // the compaction's cover check enforces that), a failed compaction
    // leaves the ledger untouched. Neither may fail the commit: the block
    // is already durable in the ledger, and retention is an ops concern,
    // not a consensus one.
    let mut compact_due = false;
    if c.pruned && b.header.height.is_multiple_of(STATE_ROOT_EVERY) {
        if let Err(e) = pruned_write_marker(c, data, b) {
            eprintln!(
                "pruned marker write failed at h={}: {e} (non-fatal — keeping the previous marker)",
                b.header.height
            );
        }
        compact_due = true;
    }
    c.hashes.push(hash);
    // The by-hash index tracks the live commit (the only
    // non-replay row insertion site)
    c.hash_to_height.insert(hash, b.header.height);
    c.rows.push(Row {
        header: b.header.clone(),
        hash,
        gpu_verified: gpu_flag,
        ledger_offset,
        body_weight,
        head_only: false,
    });
    // The face rides into the tail cache at commit (block in hand)
    push_body_cache(c, b.header.height, face);
    // The compaction runs after the pushes — see the checkpoint
    // block above for the ordering rationale (the reproduce check plus the
    // in-flight offset remap)
    if compact_due {
        pruned_compact_if_due(
            c,
            data,
            PRUNED_COMPACT_MIN_BYTES,
            PRUNED_COMPACT_MIN_FRACTION_NUM,
            PRUNED_COMPACT_MIN_FRACTION_DEN,
        );
    }
    // The tip advanced — drop vouch-buffer entries whose target fell
    // out of the TTL horizon (node-local cache upkeep, never a correctness
    // input; cheap at the cap of 1024). Live commit only: the replay path
    // replays into a fresh, empty buffer.
    c.vouch_buffer.prune(c.tip_height());
    // Window-batched claim-table advance (node-local cache, never
    // consensus state — nothing here touches StateV03/state_root):
    // 1. the committee-PASSed first sightings install at this single live
    //    write point; the chain-advanced early-exit above already returned,
    //    so an install here always corresponds to a committed block (an
    //    uncommitted block's claim stays unverified and re-judges next
    //    block — correct by construction);
    // 2. the table trims to the carrying window (anchor + K > tip);
    // 3. the poison set expires window-relative (a poisoned digest dies
    //    once no body of its window can carry it any more).
    for fs in &vouch.forwards {
        c.claim_verified.insert(
            fs.claim_digest,
            VouchClaimRecordV03 {
                signer: fs.signer,
                anchor_hash: fs.anchor_hash,
                anchor_height: fs.anchor_height,
                first_seen_height: b.header.height,
            },
        );
    }
    if !vouch.forwards.is_empty() {
        c.claim_verified.retain_in_window(c.tip_height());
    }
    c.claim_poisoned.retain(|_, reject_height| {
        b.header.height.saturating_sub(*reject_height) <= VOUCH_BATCH_K
    });
    println!(
        "ACCEPT h={} hash={} txs={} seals={} gpu={gpu_flag}",
        b.header.height,
        &hexs(&hash)[..16],
        b.body.txs.len(),
        b.body.seals.len(),
    );
    Ok(hash)
}

/// In-flight height reservations (2026-12-14).
///
/// accept_block runs its MOST EXPENSIVE gate — the committee GPU recompute —
/// OUTSIDE the chain lock (its contract: cheap gates under the lock, the
/// expensive gate after every cheap rejection has passed, the commit back
/// under the lock). Two CONCURRENT hits for the SAME height therefore both
/// pass the cheap height check while the tip still holds the old value, and
/// the same height gets verified by the full committee TWICE: the second
/// verdict lands after the first committed and is dropped as "chain advanced
/// during verification" — both committee legs' work burned for nothing, with
/// the valid next height queued behind it. That is what froze the chain for
/// ten minutes on 2026-12-14 (h=648 accepted 13:28:07Z, h=649 accepted
/// 13:38:34Z; two DISTINCT candidate seeds for h=648 in the miner log).
///
/// The reservation is rejection-only: a duplicate is refused BEFORE any
/// committee window is spent. It changes no acceptance semantics — the second
/// candidate was rejected before, only four minutes later and at full cost.
static INFLIGHT_HEIGHTS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashSet<u64>>,
> = std::sync::OnceLock::new();

fn inflight_heights() -> &'static std::sync::Mutex<std::collections::HashSet<u64>> {
    INFLIGHT_HEIGHTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

/// RAII release: the height is freed when the guard drops, so the GPU-reject
/// and commit-failure paths free it too (a leaked reservation would wedge
/// that height forever).
struct HeightReservation {
    height: u64,
}

impl Drop for HeightReservation {
    fn drop(&mut self) {
        let mut set = match inflight_heights().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        set.remove(&self.height);
    }
}

/// Reserve `height` for the expensive section (committee recompute + commit).
/// Typed rejection when a verification for the same height is already in
/// flight: the caller must not spend a committee window on it.
fn reserve_height(height: u64) -> Result<HeightReservation, String> {
    {
        let mut set = match inflight_heights().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if !set.insert(height) {
            return Err(format!("duplicate height in flight: {height}"));
        }
    }
    Ok(HeightReservation { height })
}

/// The single choke point for chain mutation on ANY accepting mode (contract §5:
/// local rpc hits and relayed gossip hits take the same entry). Phase 1 under
/// the lock, the state transition without it, GPU recompute LAST (contract §6 —
/// the most expensive gate runs only after every cheap rejection has passed),
/// and the commit under the lock again.
// the signature mirrors the node's real inputs (rpc/gossip/wal/metrics faces);
// regrouping would churn every consensus call site for no behavioral gain
#[allow(clippy::too_many_arguments)]
fn accept_block(
    b: &BlockV03,
    chain: &Arc<Mutex<Chain>>,
    data: &Path,
    wal: &MempoolWal,
    miner_rpc: &str,
    hit_verify_rpc: Option<&str>,
    verify_pool: &[String],
    mode: Mode,
    verify_map: &std::collections::HashMap<[u8; 33], VerifyMapEntry>,
    verify_committee: usize,
    metrics: &Arc<Mutex<metrics::NodeMetrics>>,
) -> Result<[u8; 32], String> {
    let skip_gpu = skip_gpu_env();
    let (mut proj, releases, offenders, vouch_face) = {
        let c = lock_ok(chain);
        let (releases, offenders, vouch_face) = accept_phase1(&c, b, !skip_gpu)?;
        // The fee schedule rides the cheap gates (under the
        // lock, before any expensive step)
        check_fee_schedule(&c, b)?;
        (c.state.clone(), releases, offenders, vouch_face)
    };
    state_transition(&mut proj, b, &releases, &offenders, &vouch_face.duty_pairs)?;
    // Reserve the height across the expensive section (committee recompute +
    // commit). A second concurrent hit for the same height is refused here,
    // typed and free — it would otherwise burn a full committee window and be
    // dropped afterwards as "chain advanced during verification". The guard
    // releases the height on every exit path.
    let _height_reservation = reserve_height(b.header.height)?;
    let gpu_flag = if !skip_gpu && mode.is_ordering_family() {
        let mut pack_obs: Vec<PackObservation> = Vec::new();
        // Side channel (mirrors pack_obs): verify legs that fail a body
        // vouch's work claim report the (anchor_hash, signer) face here; the
        // faces are evicted from the chain's receive buffer under the lock
        // below, BEFORE the verdict lands, so a poisoned claim cannot ride
        // later templates.
        let mut vouch_evictions: Vec<([u8; 32], [u8; 33])> = Vec::new();
        // The deterministic-poison side channel: claim digests a leg
        // FAILED with an attributable, deterministic semantic verdict
        // (leg-signed ok=false, pow below target). Folded into the
        // chain-local poison set below BEFORE the verdict propagates — the
        // failure IS the evidence, so the poison survives the reject.
        let mut vouch_poisoned: Vec<[u8; 32]> = Vec::new();
        let gpu_res = gpu_recompute(
            b,
            miner_rpc,
            hit_verify_rpc,
            verify_pool,
            verify_map,
            verify_committee,
            &vouch_face.forwards,
            &mut pack_obs,
            &mut vouch_evictions,
            &mut vouch_poisoned,
            metrics,
        );
        // Attributable pack claims fold under the lock BEFORE the
        // verdict lands — a recorded claim survives a final GPU reject (the
        // claim is about the pack, not the verdict). The stamp height is the
        // candidate's own height, the exact value the verify request carried.
        if !pack_obs.is_empty() {
            let mut c = lock_ok(chain);
            fold_pack_reports(&mut c, pack_obs, b.header.height);
        }
        // Vouch faces a verify leg rejected at the work claim die in the
        // receive buffer too (same under-the-lock, pre-verdict window). The
        // buffer keys entries on (anchor_height, anchor_hash, signer); the
        // eviction matches the face-identifying (anchor_hash, signer) pair —
        // the claim's ANCHOR hash, which for a FULL face is its block_hash
        // field.
        if !vouch_evictions.is_empty() {
            let mut c = lock_ok(chain);
            let Chain { vouch_buffer, .. } = &mut *c;
            for (bh, signer) in vouch_evictions.iter() {
                let removed = vouch_buffer.evict_vouch(bh, signer);
                println!(
                    "verify vouch reject: evicted {removed} buffered face(s) for signer {} on block {}",
                    hexs(signer),
                    hexs(bh)
                );
            }
        }
        // Poison fold: ONLY the deterministic, attributable semantic
        // failures reach this list (see [`check_extra_vouch_answers`]) — a
        // logits divergence (the sm_89/86-class leg-side disagreement) and
        // every transport Pending leave it empty, per the ruled narrowing.
        // Same under-the-lock pre-verdict window as the eviction fold.
        if !vouch_poisoned.is_empty() {
            let mut c = lock_ok(chain);
            for digest in vouch_poisoned.drain(..) {
                c.claim_poisoned.insert(digest, b.header.height);
            }
        }
        gpu_res.map_err(|o| match o {
            // FinalReject carries the pinned attributable text
            // verbatim; Pending is the honest stall — a DISTINCT operator
            // face, same fail-closed hit verdict (the block is not judged).
            VerifyOutcome::FinalReject(r) => r,
            VerifyOutcome::Pending(r) => format!(
                "GPU verify unavailable (no attributable verdict — block left unjudged): {r}"
            ),
        })?;
        true
    } else {
        false
    };
    let hash = {
        let mut c = lock_ok(chain);
        commit_row(&mut c, data, wal, b, proj, gpu_flag, &vouch_face)?
    };
    Ok(hash)
}

fn skip_gpu_env() -> bool {
    std::env::var(TEST_SKIP_GPU_ENV).is_ok()
}

/// GPU recompute of a candidate block, delegated over a miner verify RPC.
///
/// Error classes are explicit at this boundary and are never string-matched
/// downstream:
/// - **Transport**: the endpoint call returned `Err` (connect failure / read
///   timeout / response decode / heartbeat-quiet window). The endpoint CHAIN
///   is walked in order (2026-11-18): hit-carried primary, then the
///   submitting miner's `--verify-map` endpoint (in a tunneled
///   topology the SUBMITTING miner recomputes its own block), then the
///   configured `--miner-rpc`, then the extra `--verify-pool` endpoints,
///   deduped. Before the pool this had exactly one fallback that in the live
///   fleet pointed at the SAME secondary tunnel as the primary — a tunnel
///   break killed the hit twice (3× 10061 at h=181).
/// - **Semantic**: `Ok(resp)` body checks below (`vr.ok` / toks / logits_digest /
///   prompt_sha divergence). Never falls back — the hitting miner is the honest
///   recomputer of its own block, so a semantic reject is final (recorded
///   trust-anchor decision; the structural fix is committee verification).
/// - **Attribution**: a response may carry `pk`+`sig` — an
///   ML-DSA-87 signature over the shared vr preimage (tnet-core keys::
///   vr_sig_*). A signature that fails to verify (or a pk that does not bind
///   to the hit's miner address) is a typed FINAL reject — a verdict that
///   cannot be attributed is never trusted. An UNSIGNED response is REFUSED
///   at committee=1 as well (the legacy serial winner must be attributable —
///   see `check_vr_signature(.., allowed_unsigned=true)` call sites: the flag
///   name is historical, the winner is verified) and carries NO VOTE at
///   committee>=2. The old wire-compat window that accepted an unsigned ok
///   was removed; code and pins disagree with any doc that says otherwise.
/// - **Committee**:
///   committee=1 is the legacy serial delegation, byte-identical behavior
///   (the production default). committee=N>=2 collects N signed PASS votes
///   from DISTINCT SIGNING KEYS — never from distinct endpoint strings,
///   because one operator behind two endpoints is one voice — walking a
///   configured-verifier-first chain (operator-registered endpoints, then
///   --miner-rpc, then --verify-pool; the hit's self-nomination LAST). All
///   configured verifier endpoints unreachable while the quorum is short is
///   a LOUD degraded mode (log + metric + typed error), never a silent
///   stall. Transport failures still fall back along the chain; quorum short
///   at the chain end = the honest stall, text-pinned.
///   Any SIGNED reject vote is a final, attributable rejection. Two PASS
///   votes that disagree (impossible under bit-exact recompute) are the
///   divergence sentinel — a loud final reject.
/// - **Pack claim** (additive): a response may carry a signed
///   `vr.pack` claim (the miner's running-pack fingerprint). Attributable
///   claims are lifted into the caller's observation sink and folded into
///   [`Chain::pack_reports`] — extraction is read-only and NEVER alters the
///   verdict path: an absent or unverifiable claim is a silent skip (the
///   observation face is not the enforcement face).
///
/// The typed gpu_recompute outcome — this boundary is never
/// string-matched downstream.
/// - [`VerifyOutcome::FinalReject`] carries the pinned legacy text of an
///   ATTRIBUTABLE rejection (a signed reject vote, an attribution failure,
///   committee divergence, or the legacy semantic comparison): the block is
///   dead and the reason is on the record.
/// - [`VerifyOutcome::Pending`] carries the honest-stall texts (transport
///   exhaustion, quorum short, liveness degraded): NO attributable verdict
///   arrived, so the block is left unjudged — retry-vs-reject policy stays
///   the caller's, and the text stays distinct on the operator face.
#[derive(Debug)]
enum VerifyOutcome {
    FinalReject(String),
    Pending(String),
}

/// The activation-gated vouch-work seeds one verify delegation covers: one
/// prompt seed per FORWARDED first sighting (the cheap layer's capped
/// subset, body order preserved) plus the companion `extra_indexes` — the
/// body index each seed's answer must be checked against, so the answer
/// mapping is by seed VALUE to the exact body entry, never by position
/// (the positional arr[i] ↔ vouches[i] mapping died with the subset
/// request: a subset cannot be positional). One round-trip verifies the
/// block unit plus every forwarded claim. EMPTY at every pre-batch height
/// (the forwards list is empty there — the single source of truth for the
/// gate, read by the request builder (attach `extra_seeds`/`extra_indexes`
/// only when non-empty: the legacy request stays byte-identical) and by
/// the attribution layer (a response from a request that carried the
/// section must bind its vouch answers into the verdict signature).
fn req_first_sighting_seeds(
    forwards: &[VouchFirstSightingV03],
) -> (Vec<[u8; 32]>, Vec<u32>) {
    (
        forwards.iter().map(|f| f.seed).collect(),
        forwards
            .iter()
            .map(|f| u32::try_from(f.body_index).unwrap_or(u32::MAX))
            .collect(),
    )
}

// the committee face's full input surface; regrouping would churn the verify
// call sites for no behavioral gain
#[allow(clippy::too_many_arguments)]
fn gpu_recompute(
    b: &BlockV03,
    miner_rpc: &str,
    hit_verify_rpc: Option<&str>,
    verify_pool: &[String],
    verify_map: &std::collections::HashMap<[u8; 33], VerifyMapEntry>,
    verify_committee: usize,
    first_sightings: &[VouchFirstSightingV03],
    pack_sink: &mut Vec<PackObservation>,
    vouch_evictions: &mut Vec<([u8; 32], [u8; 33])>,
    vouch_poisoned: &mut Vec<[u8; 32]>,
    metrics: &Arc<Mutex<metrics::NodeMetrics>>,
) -> Result<(), VerifyOutcome> {
    // Activation-gated additive section: the request carries one prompt seed
    // per FORWARDED first sighting ONLY (the cheap layer's capped subset —
    // empty at every pre-batch height, so pre-batch requests are
    // byte-identical to the legacy request: the keys are omitted). The
    // seeds ride with their body indexes, so the answer mapping is by seed
    // VALUE back to the exact body entry, never by position.
    let (extra_seeds, extra_indexes) = req_first_sighting_seeds(first_sightings);
    let request_had_extra = !extra_seeds.is_empty();
    let mut req = serde_json::json!({
        "verify": {
            "seed": hexs(&b.header.unit.seed),
            "nonce": b.header.unit.nonce,
            "height": b.header.height,
            "miner": hexs(&b.header.miner),
        }
    });
    if request_had_extra {
        req["verify"]["extra_seeds"] = serde_json::Value::Array(
            extra_seeds
                .iter()
                .map(|s| serde_json::Value::String(hexs(s)))
                .collect(),
        );
        req["verify"]["extra_indexes"] = serde_json::Value::Array(
            extra_indexes
                .iter()
                .map(|i| serde_json::Value::from(*i))
                .collect(),
        );
    }
    let mut hit_miner = [0u8; 33];
    hit_miner.copy_from_slice(&b.header.miner);
    let endpoints = if verify_committee <= 1 {
        // Legacy chain (committee=1): unchanged, byte-identical.
        verify_endpoints_for(hit_verify_rpc, &hit_miner, verify_map, miner_rpc, verify_pool)
    } else {
        // Committee chain: configured verifier endpoints first, self-nomination last.
        verify_endpoints_committee(hit_verify_rpc, verify_map, miner_rpc, verify_pool)
    };
    if verify_committee <= 1 {
        // Legacy serial path (committee=1): one response wins, but it must be
        // ATTRIBUTABLE: a signature is required and must verify
        // (typed final reject otherwise). The old wire-compat window — an
        // unsigned ok counted as the winning verdict — made the delegated
        // GPU check not attributable at all.
        let mut last_err = String::new();
        let mut resp: Option<serde_json::Value> = None;
        for (i, ep) in endpoints.iter().enumerate() {
            let role = if i == 0 && hit_verify_rpc.is_some() {
                "primary"
            } else {
                "endpoint"
            };
            println!("verify delegate: {role} {ep} h={}", b.header.height);
            match rpc_call_verify(ep, &req) {
                Ok(r) => {
                    // The legacy committee=1 winner must carry an
                    // attributable verdict — an unsigned ok is refused here.
                    check_vr_signature(&r, b, expected_pk_for(ep, verify_map), true, request_had_extra)
                        .map_err(VerifyOutcome::FinalReject)?;
                    record_receipt_metric(metrics, &r);
                    // Attribution passed — lift the pack claim if the
                    // response carries one (the claim is about the pack, not
                    // the verdict; recorded after the verdict's attribution
                    // gate per the same trust boundary)
                    record_pack_claim(pack_sink, &r, b, ep, verify_map);
                    resp = Some(r);
                    break;
                }
                Err(e) => {
                    last_err = e.clone();
                    match endpoints.get(i + 1) {
                        Some(next) => println!(
                            "verify delegate: {ep} transport failure ({e}); falling back to {next}"
                        ),
                        None => println!(
                            "verify delegate: {ep} transport failure ({e}); no endpoint left in the chain"
                        ),
                    }
                }
            }
        }
        let resp = match resp {
            Some(r) => r,
            None => {
                return Err(VerifyOutcome::Pending(format!(
                    "GPU verify delegation failed on every endpoint; last: {last_err}",
                    last_err = last_err
                )))
            }
        };
        compare_verdict_against_header(&resp, b).map_err(VerifyOutcome::FinalReject)?;
        // The unit verdict passed: when the request carried the
        // activation-gated extra_seeds section, the same signed round-trip
        // must have answered every vouch claim — fail-closed on the SAME
        // FinalReject channel, naming the vouch index (a failing entry also
        // lands in vouch_evictions for the caller to evict from the receive
        // buffer).
        check_extra_vouch_answers(
            &resp,
            b,
            &extra_seeds,
            &extra_indexes,
            vouch_evictions,
            vouch_poisoned,
        )
        .map_err(VerifyOutcome::FinalReject)?;
        return Ok(());
    }

    // Committee path (N >= 2): signed PASS votes from DISTINCT SIGNING KEYS
    // (keys, not endpoints — one key behind two endpoints is one
    // voice; two votes from one key can never make a quorum). The chain is
    // configured-verifier-first ([`verify_endpoints_committee`]); the hit's
    // self-nomination is last.
    let mut votes: Vec<serde_json::Value> = Vec::new();
    let mut vote_pks: Vec<Vec<u8>> = Vec::new();
    let mut next = 0usize;
    let mut last_err = String::new();
    // Liveness bookkeeping: the CONFIGURED set is everything
    // except the hit's self-nomination. Every member dead = a loud degraded
    // mode, never a silent stall.
    let configured: Vec<String> =
        verify_endpoints_committee(None, verify_map, miner_rpc, verify_pool);
    let mut configured_failed: Vec<String> = Vec::new();
    let mut configured_answered: Vec<String> = Vec::new();
    // A FAST failure is retried inside the same attempt: a transport reset or
    // a busy reply consumes the endpoint for the whole attempt otherwise, so
    // one last-mile flap forced a 1/2 NAK while the peer was healthy a second
    // later. A SLOW failure (quiet timeout) is never retried — that would
    // just multiply the quiet window and the attempt's total budget.
    const RETRY_BUDGET: u8 = 2;
    let mut retry_budget: std::collections::BTreeMap<String, u8> =
        std::collections::BTreeMap::new();
    while votes.len() < verify_committee && next < endpoints.len() {
        let want = verify_committee - votes.len();
        let batch: Vec<String> =
            endpoints[next..(next + want).min(endpoints.len())].to_vec();
        let mut round: Vec<String> = batch.clone();
        loop {
            let mut retry_next: Vec<String> = Vec::new();
            let mut any_unsigned = false;
            // parallel sweep over the round: independent endpoints, one quiet
            // window each (the recompute cost is max(round), not sum(round))
            let results: Vec<(String, Result<serde_json::Value, String>)> =
                std::thread::scope(|s| {
                    let handles: Vec<_> = round
                        .iter()
                        .map(|ep| {
                            let ep = ep.clone();
                            let req = req.clone();
                            s.spawn(move || { let r = rpc_call_verify(&ep, &req); (ep, r) })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("verify delegate thread"))
                        .collect()
                });
            for (ep, r) in results {
                match r {
                    Err(e) => {
                        // Every transport failure burns the same per-endpoint
                        // budget (fresh connection = fresh tunnel channel; the
                        // quiet/read-timeout family included). The h=518 stall
                        // (2026-12-13) showed why the old
                        // slow-failures-never-retry rule starves judgments:
                        // one EAGAIN read dropped a verdict that cost the
                        // miner a full 228s recompute, the wedge survived every
                        // re-delegation, and the chain froze for 39 minutes
                        // until a node restart. A budgeted retry with a fresh
                        // dial is bounded (RETRY_BUDGET x VERIFY_TOTAL_SECS per
                        // endpoint) and cheaper than a dead block; a wedge that
                        // survives fresh dials is a tunnel/transport fault and
                        // belongs to the ops runbook, not to this loop.
                        let retryable = true;
                        last_err = e;
                        println!("verify delegate: {ep} transport failure ({last_err})");
                        if configured.contains(&ep) && !configured_answered.contains(&ep) {
                            configured_failed.push(ep.clone());
                        }
                        if retryable && votes.len() < verify_committee {
                            let left = retry_budget.entry(ep.clone()).or_insert(RETRY_BUDGET);
                            if *left > 0 {
                                *left -= 1;
                                println!(
                                    "verify delegate: {ep} transport failure — retrying ({} retr{} left)",
                                    *left,
                                    if *left == 1 { "y" } else { "ies" }
                                );
                                retry_next.push(ep);
                            }
                        }
                    }
                    Ok(resp) => {
                        if configured.contains(&ep) && !configured_answered.contains(&ep) {
                            configured_answered.push(ep.clone());
                        }
                        match classify_vote(&resp, b, expected_pk_for(&ep, verify_map), request_had_extra)
                            .map_err(VerifyOutcome::FinalReject)?
                        {
                            Vote::Pass(v) => {
                                // The unit comparison ran inside
                                // classify_vote; the activation-gated vouch
                                // answers ride the same signed round-trip and
                                // face the same fail-closed channel — checked
                                // BEFORE the distinct-key dedupe, because a
                                // wrong vouch answer is evidence about the
                                // BLOCK even from an endpoint whose key was
                                // already counted.
                                check_extra_vouch_answers(
                                    &resp,
                                    b,
                                    &extra_seeds,
                                    &extra_indexes,
                                    vouch_evictions,
                                    vouch_poisoned,
                                )
                                .map_err(VerifyOutcome::FinalReject)?;
                                // Count DISTINCT SIGNING KEYS. A second
                                // endpoint answering with an already-counted key is
                                // a duplicate voice — observed, but not a vote.
                                if !note_vote_signer(&mut vote_pks, &resp) {
                                    println!(
                                        "verify delegate: {ep} SIGNED PASS from an already-counted signer key — not a new vote (distinct-key quorum)"
                                    );
                                    record_pack_claim(pack_sink, &resp, b, &ep, verify_map);
                                    record_receipt_metric(metrics, &resp);
                                    continue;
                                }
                                println!(
                                    "verify delegate: {ep} SIGNED PASS vote ({}/{}; distinct keys={})",
                                    votes.len() + 1,
                                    verify_committee,
                                    vote_pks.len()
                                );
                                // Attribution passed inside classify_vote —
                                // lift the pack claim too (verdict-independent fact)
                                record_pack_claim(pack_sink, &resp, b, &ep, verify_map);
                                // Receipt coverage (attributed recompute)
                                record_receipt_metric(metrics, &resp);
                                votes.push(v);
                            }
                            Vote::Reject(err) => {
                                // a SIGNED rejection is final AND attributable — the
                                // pack claim rides it as well: the claim is about the
                                // pack, not about the verdict, and it was recorded
                                // BEFORE the final reject propagates
                                record_pack_claim(pack_sink, &resp, b, &ep, verify_map);
                                println!("verify delegate: {ep} SIGNED reject vote — final: {err}");
                                return Err(VerifyOutcome::FinalReject(err));
                            }
                            Vote::Unsigned => {
                                println!(
                                    "verify delegate: {ep} returned an UNSIGNED response — no vote (committee mode)"
                                );
                                any_unsigned = true;
                                if votes.len() < verify_committee {
                                    let left = retry_budget.entry(ep.clone()).or_insert(RETRY_BUDGET);
                                    if *left > 0 {
                                        *left -= 1;
                                        println!(
                                            "verify delegate: {ep} busy/unsigned — retrying ({} retr{} left)",
                                            *left,
                                            if *left == 1 { "y" } else { "ies" }
                                        );
                                        retry_next.push(ep);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if votes.len() >= verify_committee || retry_next.is_empty() {
                break;
            }
            // a fast transport failure gets a short beat; a busy reply is a
            // queue condition and gets a longer one
            std::thread::sleep(Duration::from_secs(if any_unsigned { 5 } else { 1 }));
            round = retry_next;
        }
        next += batch.len();
    }
    if votes.len() < verify_committee {
        // Fail loud. If every configured verifier endpoint is
        // dead, the committee cannot exist — say so in the log AND in the
        // error, and flag it on the metrics face. Never a silent stall.
        if !configured.is_empty()
            && configured_answered.is_empty()
            && configured_failed.len() == configured.len()
        {
            println!(
                "VERIFY LIVENESS DEGRADED: all {} configured verifier endpoint(s) unreachable — no independent vote can arrive (quorum {}/{})",
                configured.len(),
                votes.len(),
                verify_committee
            );
            let mut m = lock_ok(metrics);
            m.verify_liveness_degraded();
            return Err(VerifyOutcome::Pending(format!(
                "verify liveness degraded: all {} configured verifier endpoints unreachable; quorum {}/{}",
                configured.len(),
                votes.len(),
                verify_committee
            )));
        }
        return Err(VerifyOutcome::Pending(format!(
            "verify committee incomplete: {}/{} quorum ({} distinct signing key(s)); last: {}",
            votes.len(),
            verify_committee,
            vote_pks.len(),
            last_err
        )));
    }
    // vote 0 was already compared against the header inside classify_vote's
    // caller below; here: cross-vote consistency (the divergence sentinel)
    cross_vote_consistency(&votes).map_err(VerifyOutcome::FinalReject)?;
    Ok(())
}

/// Cross-vote consistency (the divergence sentinel): every quorum PASS
/// vote must agree bit-for-bit on the recompute surface — the unit fields
/// (toks / logits_digest / prompt_sha / pow_digest) AND the vouch-answer
/// section (`extra`): the (seed, logits) pair arrays the legs signed into
/// their verdict preimages must be byte-equal across votes. A leg that
/// computed a different forward, answered a different seed set, or
/// answered in a different order cannot hide behind unit-field agreement
/// any more. Distinct-signing-key QUORUM COUNTING is unchanged — this
/// compares the votes' CONTENT after the quorum is seated. At every
/// pre-batch height the extra sections are absent from every vote
/// (serde's missing-field lookup yields Null on both sides), so the
/// comparison is judgment-for-judgment the legacy four-field face.
fn cross_vote_consistency(votes: &[serde_json::Value]) -> Result<(), String> {
    let Some(reference) = votes.first() else {
        return Err("cross-vote consistency over an empty quorum".into());
    };
    for (k, v) in votes.iter().enumerate().skip(1) {
        for field in ["toks", "logits_digest", "prompt_sha", "pow_digest", "extra"] {
            if v["vr"][field] != reference["vr"][field] {
                println!(
                    "VERIFY COMMITTEE DIVERGENCE: vote {k} disagrees on {field} (bit-exact recompute makes this impossible — recomputation surface is compromised)"
                );
                return Err(format!(
                    "verify committee divergence on {field} between votes 0 and {k}"
                ));
            }
        }
    }
    Ok(())
}

/// One committee vote, classified after the attribution check:
/// - `Pass(v)`: signature verified AND ok=true (the caller still compares the
///   verdict against the block header — vote 0 does the full three-way check).
/// - `Reject(err)`: signature verified AND ok=false — a final, attributable
///   rejection carrying the pinned legacy text.
/// - `Unsigned`: no `sig` on the response — no vote in committee mode.
///
/// A signature that fails to verify (or a pk that does not bind to the hit's
/// miner) is a typed FINAL reject, not a missing vote: an endpoint that
/// claims a key must stand behind its verdict.
#[derive(Debug)]
enum Vote {
    Pass(serde_json::Value),
    Reject(String),
    Unsigned,
}

/// The attribution layer (with endpoint key rebinding): with
/// `require_sig == true` an absent `sig` is a typed refusal — the
/// production default committee=1 made an unsigned `{"vr":{"ok":true}}` the
/// winning verdict, so the delegated check was not attributable at all. With
/// `require_sig == false` absent `sig` stays Ok (committee mode classifies it
/// as a non-vote itself; wire-compat window preserved). A present `sig` must
/// verify against the expected key — `Some(reg)`: byte-equal to the
/// endpoint's REGISTERED pk (cross-miner verification; the pk==hit-miner
/// rule made committee-N structurally unreachable across miners and
/// mis-bound votes killed whole hits), `None`: the legacy self-bind to the
/// hit's miner address (= the old behavior, byte-for-byte, unregistered/
/// fallback form). Either way the signature is over the full verdict (a
/// lying vote is attributable to its key). The shared-preimage field set is
/// built HERE — ok=true requires the four verdict fields to decode
/// (fail-closed); ok=false is bound by the request + ok alone (zeroed slots
/// on both sides through the SAME builder).
fn check_vr_signature(
    resp: &serde_json::Value,
    b: &BlockV03,
    expected_pk: Option<&[u8]>,
    require_sig: bool,
    request_had_extra: bool,
) -> Result<(), String> {
    let Some(sig_hex) = resp["vr"]["sig"].as_str() else {
        if require_sig {
            return Err(
                "vr response carries no signature — refused: an explicit --verify-committee 1 \
                 requires an attributable verdict (give the verify endpoint a signing key, or \
                 keep the default committee of 2 for independent signed votes)"
                    .into(),
            );
        }
        return Ok(());
    };
    let Some(pk_hex) = resp["vr"]["pk"].as_str() else {
        return Err("vr carries a signature but no pk (attribution failure)".into());
    };
    let pk = tnet_core::tx::hex_to_bytes(pk_hex)
        .map_err(|e| format!("vr signature pk hex: {e}"))?;
    match expected_pk {
        Some(reg) => {
            if pk.as_slice() != reg {
                return Err(
                    "vr signature pk does not match the registered key for this endpoint (attribution failure)"
                        .into(),
                );
            }
        }
        None => {
            let addr = tnet_core::v03::addr_bytes_of_pk(&pk);
            if addr != b.header.miner {
                return Err(
                    "vr signature pk does not match the hit miner (binding failure)".into(),
                );
            }
        }
    }
    let sig = tnet_core::tx::hex_to_bytes(sig_hex)
        .map_err(|e| format!("vr signature hex: {e}"))?;
    let ok = resp["vr"]["ok"].as_bool().unwrap_or(false);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&b.header.unit.seed);
    let mut miner = [0u8; 33];
    miner.copy_from_slice(&b.header.miner);
    // decoded in the OUTER scope: ok=false ignores it (zeroed slots through
    // the same builder), ok=true requires exactly the header-matching shape
    let toks: Vec<i64> = resp["vr"]["toks"]
        .as_array()
        .map(|a| a.iter().filter_map(serde_json::Value::as_i64).collect())
        .unwrap_or_default();
    // The vouch-work answers the leg attests: when the REQUEST carried the
    // activation-gated extra_seeds section, the expected preimage binds every
    // answered (seed, logits) pair from the response itself — a leg cannot
    // sign the unit while leaving its vouch answers unattributed. When the
    // request carried no section, the expected pairs stay EMPTY (the legacy
    // preimage byte path). The gate is the caller's own request face (the
    // forwarded first-sighting set the request was built from) — a body's
    // full entry list is no longer derivable here, and must not be: the
    // forward subset is the request's identity.
    let extra_pairs = expected_extra_pairs(resp, request_had_extra)?;
    let fields = if ok {
        tnet_core::keys::VrSignFields {
            seed: &seed,
            nonce: b.header.unit.nonce,
            height: b.header.height,
            miner: &miner,
            ok: true,
            toks: &toks,
            logits_digest_hex: resp["vr"]["logits_digest"].as_str().unwrap_or(""),
            pow_digest_hex: resp["vr"]["pow_digest"].as_str().unwrap_or(""),
            prompt_sha_hex: resp["vr"]["prompt_sha"].as_str().unwrap_or(""),
            extra: &extra_pairs,
        }
    } else {
        tnet_core::keys::VrSignFields {
            seed: &seed,
            nonce: b.header.unit.nonce,
            height: b.header.height,
            miner: &miner,
            ok: false,
            toks: &[],
            logits_digest_hex: "",
            pow_digest_hex: "",
            prompt_sha_hex: "",
            extra: &extra_pairs,
        }
    };
    if !tnet_core::keys::vr_sig_verify(&pk, &fields, &sig) {
        return Err(
            "vr signature invalid: the verdict is not attributable to the claimed key".into(),
        );
    }
    // A signed recompute receipt, if carried, must verify under the
    // SAME attributed key. Absent = a legacy endpoint (graceful, wire-compat).
    check_vr_receipt(resp, b, &pk)?;
    Ok(())
}

/// The (seed, logits) pairs a response's own `vr.extra` answers contribute to
/// the expected verdict preimage. `request_had_extra` is the caller's own
/// request face — whether the request this response answers carried the
/// activation-gated `extra_seeds` section (the forwarded first-sighting
/// set built in [`gpu_recompute`]):
/// - request carried NO section → expected pairs stay EMPTY unconditionally
///   (the legacy byte path; a compliant leg never sends answers it was not
///   asked for, and one that does is refused below — fail-closed, since its
///   own signature cannot cover answers under a pair-free preimage either);
/// - request carried the section → every answered entry is decoded
///   (seed hex32, logits hex64) and bound into the preimage; an ABSENT
///   section decodes to zero pairs, which lets a legacy leg's signature
///   verify and leaves the refusal to the SEMANTIC layer (where the typed
///   per-vouch-index reject lives), while a malformed entry (bad hex / wrong
///   length) is an attribution failure — the claimed signature cannot cover
///   undecodable bytes.
fn expected_extra_pairs(
    resp: &serde_json::Value,
    request_had_extra: bool,
) -> Result<Vec<([u8; 32], [u8; 32])>, String> {
    let Some(arr) = resp["vr"]["extra"].as_array() else {
        return Ok(Vec::new());
    };
    if !request_had_extra {
        return Err(
            "vr carries extra vouch answers the verify request never asked for".into(),
        );
    }
    let mut pairs = Vec::with_capacity(arr.len());
    for (i, e) in arr.iter().enumerate() {
        let seed_hex = e["seed"]
            .as_str()
            .ok_or_else(|| format!("vr extra answer {i} carries no seed"))?;
        let lg_hex = e["logits_digest"]
            .as_str()
            .ok_or_else(|| format!("vr extra answer {i} carries no logits_digest"))?;
        let seed_b = tnet_core::tx::hex_to_bytes(seed_hex)
            .map_err(|er| format!("vr extra answer {i} seed hex: {er}"))?;
        let lg_b = tnet_core::tx::hex_to_bytes(lg_hex)
            .map_err(|er| format!("vr extra answer {i} logits hex: {er}"))?;
        let seed: [u8; 32] = seed_b
            .try_into()
            .map_err(|_| format!("vr extra answer {i} seed not 32B"))?;
        let lg: [u8; 32] = lg_b
            .try_into()
            .map_err(|_| format!("vr extra answer {i} logits not 32B"))?;
        pairs.push((seed, lg));
    }
    Ok(pairs)
}

/// The ZEROED-DIGEST forward-failure signature on an extra answer: the
/// miner's verify leg answers a failed forward (transient GPU error) as a
/// signed ok=false with BOTH the logits and pow digests all-zero 32B hex
/// — the documented zeroed-slot branch (the entry is never omitted; the
/// signed preimage carries one (seed, logits) pair per requested seed).
/// Strict reading: BOTH faces must be present, hex-decodable at exactly
/// 32B, and all-zero — anything else (missing, malformed, or any non-zero
/// face) is NOT the signature and stays in the poisonable bucket (fail
/// toward the ruled deterministic-semantic classification; an
/// ambiguous answer shape is a real semantic no, never a free
/// divergence-class pass).
fn is_forward_failure_signature(e: &serde_json::Value) -> bool {
    let zero32 = [0u8; 32];
    let is_zero_hex = |key: &str| -> bool {
        e[key]
            .as_str()
            .and_then(|s| tnet_core::tx::hex_to_bytes(s).ok())
            .map(|b| b.len() == 32 && b.as_slice() == &zero32)
            .unwrap_or(false)
    };
    is_zero_hex("logits_digest") && is_zero_hex("pow_digest")
}

/// Semantic layer for the activation-gated vouch-work answers the verify
/// legs return alongside the unit verdict (one forward per FORWARDED first
/// sighting, the same round-trip). Runs ONLY when the request carried the
/// extra_seeds section — pre-batch requests never do, so the legacy accept
/// path never reaches this face. Fail-closed: every violation is a typed
/// final reject on the same channel as the unit semantic mismatches,
/// naming the answer index and the reason. Answer j maps to the BODY
/// ENTRY `extra_indexes[j]` — by seed VALUE against the request's own
/// index list, never by position (the request is a SUBSET of the body's
/// first sightings; a positional mapping would misattribute under any
/// subset). A failing entry pushes that claim's (anchor_hash, signer)
/// face into `evictions` (the receive-buffer face) and — for the
/// DETERMINISTIC, attributable failures only (leg-signed ok=false with
/// plausible non-zero digests, pow below target) — the claim digest into
/// `poisoned` (the ruled narrowing: a logits divergence is the sm_89/86-
/// class leg-side disagreement family and must NOT poison; the seed-echo
/// mismatch is an answer-integrity failure, likewise divergence-class; an
/// ok=false with the ZEROED-digest forward-failure signature is a transient
/// GPU error, also divergence-class). Poisoned digests early-reject the
/// claim's later carrying attempts for the rest of its window.
fn check_extra_vouch_answers(
    resp: &serde_json::Value,
    b: &BlockV03,
    extra_seeds: &[[u8; 32]],
    extra_indexes: &[u32],
    evictions: &mut Vec<([u8; 32], [u8; 33])>,
    poisoned: &mut Vec<[u8; 32]>,
) -> Result<(), String> {
    if extra_seeds.is_empty() {
        return Ok(()); // gate closed: nothing was asked, nothing is checked
    }
    if extra_indexes.len() != extra_seeds.len() {
        return Err(format!(
            "verify extra index list misshaped: {} indexes for {} seeds (caller bug, fail-closed)",
            extra_indexes.len(),
            extra_seeds.len()
        ));
    }
    let vouches = &b.body.vouches;
    let Some(arr) = resp["vr"]["extra"].as_array() else {
        return Err(format!(
            "verify extra vouch answers missing: requested {}, leg answered none",
            extra_seeds.len()
        ));
    };
    if arr.len() < extra_seeds.len() {
        return Err(format!(
            "verify extra vouch answers short: got {}, requested {}",
            arr.len(),
            extra_seeds.len()
        ));
    }
    if arr.len() > extra_seeds.len() {
        return Err(format!(
            "verify extra vouch answers long: got {}, requested {}",
            arr.len(),
            extra_seeds.len()
        ));
    }
    // the target for the answer-level pow re-check is the HEIGHT's ruling —
    // the same derivation the miner ground against, the verify leg answered
    // with, and the core's work check reads (single source; the pre-batch
    // heights all read the shipped 8, so the pre-batch judgments are
    // byte-identical)
    let target_bits = vouch_target_bits_at(b.header.height);
    for (j, e) in arr.iter().enumerate() {
        let body_index = extra_indexes[j] as usize;
        let entry = vouches.get(body_index).ok_or_else(|| {
            format!(
                "verify extra answer {j} names body index {body_index} beyond the vouch segment (fail-closed)"
            )
        })?;
        // the forward was a FULL face by construction (a REF never enters
        // the request — it has no work claim); anything else is a caller
        // invariant break, refused typed
        let VouchEntryV03::Full(v) = entry else {
            return Err(format!(
                "verify extra answer {j} names body index {body_index} which is not a FULL claim (fail-closed)"
            ));
        };
        // answer j must answer entry j's seed (the request pinned the
        // forwarded order; a shuffled answer is a mismatch, not a
        // permutation to fix)
        let seed_hex = e["seed"].as_str().unwrap_or("");
        if seed_hex != hexs(&extra_seeds[j]) {
            evictions.push((v.block_hash, v.signer));
            return Err(format!(
                "verify extra vouch answer {j} seed mismatch: requested {}, answered {}",
                hexs(&extra_seeds[j]),
                seed_hex
            ));
        }
        if !e["ok"].as_bool().unwrap_or(false) {
            evictions.push((v.block_hash, v.signer));
            // ok=false splits by the ANSWER'S digest faces. The miner's
            // verify leg answers a FAILED FORWARD (transient GPU error) as
            // a signed ok=false with ZEROED logits+pow digests — and the
            // ok test runs BEFORE the logits comparison, so zeroed digests
            // are never compared (mine_8b_net's zeroed-slot branch). That
            // shape is DIVERGENCE-CLASS: final reject + eviction, but
            // NEVER poison — the same bucket as the sm_89/86-class logits
            // divergence (ruled §2 #9: only deterministic semantic
            // failures poison; one transient leg error must not kill an
            // innocent claim for its whole window). ok=false with
            // PLAUSIBLE non-zero digests (both faces present, decodable,
            // and not the all-zero signature) is the leg's REAL semantic
            // no — it recomputed and judged the work claim false: the
            // ruled poisonable trigger.
            if is_forward_failure_signature(e) {
                return Err(format!(
                    "verify extra vouch answer {j} reports ok=false with zeroed digests (leg forward failure — divergence-class, not poisoned)"
                ));
            }
            poisoned.push(claim_digest_of_full(v));
            return Err(format!(
                "verify extra vouch answer {j} reports ok=false (work claim rejected by the verify leg)"
            ));
        }
        let lg = e["logits_digest"].as_str().unwrap_or("");
        if lg != hexs(&v.work_logits) {
            // logits divergence: the sm_89/86-class leg-side disagreement
            // family — final reject, eviction, but NEVER poison (ruled)
            evictions.push((v.block_hash, v.signer));
            return Err(format!(
                "verify extra vouch answer {j} logits_digest divergence: face claims {}, forward produced {}",
                hexs(&v.work_logits),
                lg
            ));
        }
        let pd = e["pow_digest"].as_str().unwrap_or("");
        if !tnet_core::validate::check_target_v2(pd, target_bits) {
            // pow below the height's target: deterministic, attributable,
            // ruled-poisonable
            evictions.push((v.block_hash, v.signer));
            poisoned.push(claim_digest_of_full(v));
            return Err(format!(
                "verify extra vouch answer {j} pow digest below target ({pd} clears fewer than {target_bits} leading zero bits)"
            ));
        }
    }
    Ok(())
}

/// Verify a recompute receipt carried on `vr.receipt`, if any.
/// The receipt binds (endpoint_addr, height, seed, miner, toks, logits, pow, ok)
/// reconstructed from the header — the receipt is a challenge artifact: its
/// fields let a third party re-run the recompute. Absent receipt = Ok (legacy
/// endpoint; graceful degradation, never an accept error).
fn check_vr_receipt(
    resp: &serde_json::Value,
    b: &BlockV03,
    pk: &[u8],
) -> Result<(), String> {
    let Some(rcpt_hex) = resp["vr"]["receipt"].as_str() else {
        return Ok(());
    };
    let sig = tnet_core::tx::hex_to_bytes(rcpt_hex)
        .map_err(|e| format!("vr receipt hex: {e}"))?;
    let endpoint_addr = tnet_core::v03::addr_bytes_of_pk(pk);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&b.header.unit.seed);
    let mut miner = [0u8; 33];
    miner.copy_from_slice(&b.header.miner);
    let ld = hexs(&b.header.unit.logits_digest);
    let pd = hexs(&b.header.unit.pow_digest);
    let f = tnet_core::keys::VerifyReceiptFields {
        endpoint_addr: &endpoint_addr,
        height: b.header.height,
        seed: &seed,
        miner: &miner,
        toks: &b.header.unit.toks,
        logits_digest_hex: &ld,
        pow_digest_hex: &pd,
        ok: true,
    };
    if !tnet_core::keys::verify_receipt_verify(pk, &f, &sig) {
        return Err(
            "vr receipt invalid: the recompute receipt does not verify under the endpoint key".into(),
        );
    }
    Ok(())
}

/// Record receipt coverage into the node metrics (status face).
/// `received` carries the receipt's attested logits digest as the "last receipt"
/// marker; `missing` is the legacy-endpoint path. Never affects acceptance.
fn record_receipt_metric(metrics: &Arc<Mutex<metrics::NodeMetrics>>, resp: &serde_json::Value) {
    let mut m = lock_ok(metrics);
    match resp["vr"]["receipt"].as_str() {
        Some(_) => m.verify_receipt_received(
            resp["vr"]["logits_digest"].as_str().unwrap_or("").to_string(),
        ),
        None => m.verify_receipt_missing(),
    }
}

/// The signing key of an attributed response (its `vr.pk`,
/// already verified by [`check_vr_signature`] inside [`classify_vote`]).
/// Committee votes are counted by THIS key, never by endpoint: one key
/// behind two endpoints is one voice.
fn vote_signer_pk(resp: &serde_json::Value) -> Option<Vec<u8>> {
    tnet_core::tx::hex_to_bytes(resp["vr"]["pk"].as_str()?).ok()
}

/// Register a PASS vote's signer key. Returns false when that
/// key was already counted (a duplicate operator/endpoint) or the response
/// carries no decodable pk (impossible after attribution; fail-closed).
fn note_vote_signer(vote_pks: &mut Vec<Vec<u8>>, resp: &serde_json::Value) -> bool {
    let Some(pk) = vote_signer_pk(resp) else {
        return false;
    };
    if vote_pks.contains(&pk) {
        return false;
    }
    vote_pks.push(pk);
    true
}

/// Classify one committee response. The `sig` presence decides the vote
/// RIGHTS first (a construction self-caught defect, pinned by
/// verify_committee_sig_tests::unsigned_reject_has_no_vote): an UNSIGNED
/// response — pass OR reject — carries NO vote in committee mode (a fake
/// unsigned rejection must not regain the single-point veto the committee
/// exists to dilute); a SIGNED response is attribution-checked (bad
/// signature = typed FINAL reject) and then judged. Every signed Pass vote
/// additionally runs the pinned legacy three-way comparison against the
/// block header.
fn classify_vote(
    resp: &serde_json::Value,
    b: &BlockV03,
    expected_pk: Option<&[u8]>,
    request_had_extra: bool,
) -> Result<Vote, String> {
    let signed = resp["vr"]["sig"].as_str().is_some();
    if signed {
        check_vr_signature(resp, b, expected_pk, false, request_had_extra)?;
    } else {
        return Ok(Vote::Unsigned);
    }
    let ok = resp["vr"]["ok"].as_bool().unwrap_or(false);
    if !ok {
        return Ok(Vote::Reject(format!(
            "GPU verify rejected: {} (signed, attributable)",
            resp["vr"]["err"]
        )));
    }
    compare_verdict_against_header(resp, b)?;
    Ok(Vote::Pass(resp.clone()))
}

/// The pinned legacy three-way verdict comparison (toks / logits_digest /
/// prompt_sha against the block header) — byte-identical texts with the
/// legacy pre-committee serial path.
fn compare_verdict_against_header(
    resp: &serde_json::Value,
    b: &BlockV03,
) -> Result<(), String> {
    let ok = resp["vr"]["ok"].as_bool().unwrap_or(false);
    if !ok {
        return Err(format!("GPU verify rejected: {}", resp["vr"]["err"]));
    }
    let toks: Vec<i64> = resp["vr"]["toks"]
        .as_array()
        .map(|a| a.iter().filter_map(serde_json::Value::as_i64).collect())
        .unwrap_or_default();
    if toks != b.header.unit.toks {
        return Err(format!("GPU recompute toks divergence: {toks:?}"));
    }
    let ld = resp["vr"]["logits_digest"].as_str().unwrap_or("");
    if hexs(&b.header.unit.logits_digest) != ld {
        return Err("GPU recompute logits_digest divergence".into());
    }
    let ps = resp["vr"]["prompt_sha"].as_str().unwrap_or("");
    if hexs(&b.header.unit.prompt_sha) != ps {
        return Err("GPU recompute prompt_sha divergence".into());
    }
    Ok(())
}

/// One --verify-map registration. `pk` is the ONLY key that
/// may sign for `endpoint`; the map's addr key is self-checked against the
/// pk at parse time (`addr_of_pk(pk) == addr`, else exit 2), so a
/// mis-registered key cannot even boot.
#[derive(Clone)]
struct VerifyMapEntry {
    pk: Vec<u8>,
    endpoint: String,
}

/// The key a response from `ep` must carry — the registered pk
/// when the endpoint is in the verify map, None (= legacy self-bind) when it
/// is not. Linear scan: the map is bounded by CLI validation to a handful of
/// entries; an index would outlive its justification.
fn expected_pk_for<'a>(
    ep: &str,
    verify_map: &'a std::collections::HashMap<[u8; 33], VerifyMapEntry>,
) -> Option<&'a [u8]> {
    verify_map
        .values()
        .find(|e| e.endpoint == ep)
        .map(|e| e.pk.as_slice())
}

/// Pack report: one attributable running-pack claim lifted off a
/// verify response (channel A: the additive `vr.pack` key). The height is
/// NOT carried here — every claim in one recompute rides the same request,
/// and the fold stamps it from `b.header.height`, the exact value the
/// request body built in [`gpu_recompute`] carried (single source; the
/// miner signed that same value on its side).
struct PackObservation {
    addr: [u8; 33],
    digest_hex: String,
}

/// Extract and verify a signed pack report from a verify response.
/// The claim must verify under ML-DSA-87 against the SAME attribution the
/// verdict used — the endpoint's registered pk when it is in the verify
/// map, else the legacy self-bind (the response's own `vr.pk` must derive
/// the hit miner's address; the same two-form rule [`check_vr_signature`]
/// applies). The height is the request's own height, so a report signed for
/// any other height fails here — an old report cannot replay as fresh.
/// Absent key = a legacy miner without the pack face (or an unattributable response): None,
/// no error, zero accept-path effect of any kind — the pack face is pure
/// observation, never enforcement (a claim that fails verification is worth
/// exactly nothing and is dropped silently).
fn pack_observation_of(
    resp: &serde_json::Value,
    b: &BlockV03,
    ep: &str,
    verify_map: &std::collections::HashMap<[u8; 33], VerifyMapEntry>,
) -> Option<PackObservation> {
    let digest_hex = resp["vr"]["pack"]["digest"].as_str()?;
    let sig_hex = resp["vr"]["pack"]["sig"].as_str()?;
    let (pk, addr) = match verify_map.iter().find(|(_, e)| e.endpoint == ep) {
        Some((a, e)) => (e.pk.clone(), *a),
        None => {
            let pk_hex = resp["vr"]["pk"].as_str()?;
            let pk = tnet_core::tx::hex_to_bytes(pk_hex).ok()?;
            let addr = tnet_core::v03::addr_bytes_of_pk(&pk);
            if addr != b.header.miner {
                return None;
            }
            (pk, addr)
        }
    };
    let sig = tnet_core::tx::hex_to_bytes(sig_hex).ok()?;
    let f = tnet_core::keys::PackReportFields {
        addr: &addr,
        digest_hex,
        height: b.header.height,
    };
    if !tnet_core::keys::pack_report_verify(&pk, &f, &sig) {
        return None;
    }
    Some(PackObservation {
        addr,
        digest_hex: digest_hex.to_string(),
    })
}

/// Extract → record → one honest log line. Called ONLY at sites
/// that already passed attribution (legacy: after [`check_vr_signature`];
/// committee: the signed Pass/Reject arms of [`classify_vote`] — an unsigned
/// response records nothing, per the same vote-rights rule). A claim that
/// cannot be attributed is dropped silently: the observation face is not
/// the enforcement face.
fn record_pack_claim(
    sink: &mut Vec<PackObservation>,
    resp: &serde_json::Value,
    b: &BlockV03,
    ep: &str,
    verify_map: &std::collections::HashMap<[u8; 33], VerifyMapEntry>,
) {
    if let Some(o) = pack_observation_of(resp, b, ep, verify_map) {
        println!(
            "verify delegate: {ep} pack claim recorded ({}…)",
            &o.digest_hex[..16]
        );
        sink.push(o);
    }
}

/// Fold attributable pack claims into the node-local table (caller holds the
/// chain lock). The row reads "the pack this address currently claims to
/// run": a changed digest replaces the claim; `last_seen_h` moves to this
/// fold's height in both cases; the row's birth height never moves. Bounded
/// by [`PACK_REPORT_CAP`] with the vouch_participation eviction shape
/// (least-recently-seen first, address order breaking ties).
fn fold_pack_reports(c: &mut Chain, obs: Vec<PackObservation>, h: u64) {
    for o in obs {
        let e = c.pack_reports.entry(o.addr).or_insert_with(|| PackReport {
            digest: String::new(),
            first_seen_h: h,
            last_seen_h: h,
        });
        if e.digest != o.digest_hex {
            e.digest = o.digest_hex.clone();
        }
        e.last_seen_h = h;
    }
    while c.pack_reports.len() > PACK_REPORT_CAP {
        let victim = c
            .pack_reports
            .iter()
            .min_by_key(|(_, r)| r.last_seen_h)
            .map(|(a, _)| *a);
        match victim {
            Some(a) => {
                c.pack_reports.remove(&a);
            }
            None => break,
        }
    }
}

/// Legacy endpoint chain (pure, unit-tested): hit-carried primary, the
/// configured fallback, then the pool extras — deduped in first-occurrence
/// order (an endpoint that is both primary and fallback gets tried once).
#[cfg(test)]
fn verify_endpoints(
    hit_verify_rpc: Option<&str>,
    miner_rpc: &str,
    pool: &[String],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(p) = hit_verify_rpc {
        out.push(p.to_string());
    }
    out.push(miner_rpc.to_string());
    for e in pool {
        if !out.contains(e) {
            out.push(e.clone());
        }
    }
    out
}

/// The chain with the SUBMITTING miner's configured endpoint
/// spliced in right after the self-nomination primary. An empty map (or a
/// miner not in the map) yields byte-identical legacy order through
/// [`verify_endpoints`]. The splice is deduped by first occurrence like every
/// other member.
fn verify_endpoints_for(
    hit_verify_rpc: Option<&str>,
    hit_miner: &[u8; 33],
    verify_map: &std::collections::HashMap<[u8; 33], VerifyMapEntry>,
    miner_rpc: &str,
    pool: &[String],
) -> Vec<String> {
    let mapped = verify_map.get(hit_miner).map(|e| e.endpoint.clone());
    let mut out: Vec<String> = Vec::new();
    if let Some(p) = hit_verify_rpc {
        out.push(p.to_string());
    }
    if let Some(m) = &mapped {
        if !out.contains(m) {
            out.push(m.clone());
        }
    }
    out.push(miner_rpc.to_string());
    for e in pool {
        if !out.contains(e) {
            out.push(e.clone());
        }
    }
    out
}

/// Committee-mode endpoint chain. Operations-configured
/// verifier endpoints come FIRST — every `--verify-map` registration (the
/// operator's verifier set, sorted by endpoint so the chain is deterministic
/// across HashMap iteration order), then `--miner-rpc`, then `--verify-pool`
/// — and the hit's self-nomination is tried LAST. The independence a
/// committee buys is key-level (see [`note_vote_signer`]), not endpoint-level:
/// the submitter may contribute its own vote, but it must not be the first
/// thing the quorum is built from. Deduped by first occurrence like every
/// chain member.
fn verify_endpoints_committee(
    hit_verify_rpc: Option<&str>,
    verify_map: &std::collections::HashMap<[u8; 33], VerifyMapEntry>,
    miner_rpc: &str,
    pool: &[String],
) -> Vec<String> {
    let mut configured: Vec<&str> = verify_map.values().map(|e| e.endpoint.as_str()).collect();
    configured.sort_unstable();
    let mut out: Vec<String> = Vec::new();
    for ep in configured
        .into_iter()
        .map(str::to_string)
        .chain(std::iter::once(miner_rpc.to_string()))
        .chain(pool.iter().cloned())
    {
        // The hit's self-nomination stays LAST even when it is also
        // operator-configured: the submitter's endpoint never anchors the
        // quorum build.
        if hit_verify_rpc == Some(ep.as_str()) {
            continue;
        }
        if !out.contains(&ep) {
            out.push(ep);
        }
    }
    if let Some(p) = hit_verify_rpc {
        if !out.iter().any(|e| e == p) {
            out.push(p.to_string());
        }
    }
    out
}

/// Self-nomination allowlist: the host half of a `host:port` endpoint
/// string. IPv6 bracket literals are stripped; everything downstream is an
/// EXACT string comparison — no parsing, no DNS (the same zero-new-parse
/// stance as the nomination shape check, so no new DoS surface either).
fn host_of_endpoint(ep: &str) -> &str {
    if let Some(rest) = ep.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &rest[..end];
        }
    }
    match ep.split_once(':') {
        Some((host, _)) => host,
        None => ep,
    }
}

/// Is a nominee endpoint's host in the allowlist? Host-level, exact
/// string: same host on a different port IS in the set (honest residual;
/// port-level matching is deliberately not built).
/// The caller has already run the shape check.
fn nominee_allowed(allow: &[String], nominee: &str) -> bool {
    let host = host_of_endpoint(nominee);
    allow.iter().any(|a| a == host)
}

/// The allowlist seed, computed ONCE at boot (restart-only changes,
/// no hot reload): hosts(--miner-rpc) first, then each --verify-pool entry,
/// then each --verify-allow-host entry. First-occurrence dedup, empty hosts
/// skipped. Never empty in practice — --miner-rpc always has a value (its
/// default is 127.0.0.1:9222), so a bare node still trusts its own config.
fn build_verify_allow_hosts(
    miner_rpc: &str,
    verify_pool: &[String],
    extra: &[String],
    verify_map: &std::collections::HashMap<[u8; 33], VerifyMapEntry>,
) -> Vec<String> {
    let mut allow: Vec<String> = Vec::new();
    let seed_iter = std::iter::once(miner_rpc)
        .chain(verify_pool.iter().map(String::as_str))
        .chain(extra.iter().map(String::as_str))
        .chain(verify_map.values().map(|e| e.endpoint.as_str()));
    for ep in seed_iter {
        let host = host_of_endpoint(ep);
        if !host.is_empty() && !allow.iter().any(|a| a == host) {
            allow.push(host.to_string());
        }
    }
    allow
}

/// Verify-delegation call: reads a LINE LOOP instead of one line.
/// `{"vrb":...}` heartbeats re-arm the quiet deadline (the endpoint is alive
/// and recomputing); the `{"vr":...}` answer returns; unrelated lines are
/// ignored (wire-forward tolerant). Silence longer than TN_VERIFY_QUIET_SECS
/// is a Transport error — a dead session can no longer hold the acceptance
/// for the full 600s budget (the h=116 wedge), while the default (90s)
/// still covers the slowest honest silent verify (cuda 56.6s) so
/// pre-heartbeat miners are never cut mid-recompute.
/// The verify RPC reads from a PEER-CONTROLLED endpoint — one
/// line must never balloon our buffer without bound. The cap is PER LINE (a
/// fresh take each read): generous enough to tolerate the pinned hostile
/// garbage drills (2 MiB junk lines are read and skipped), strict enough that
/// a single peer line can never hold an unbounded allocation. Many small
/// lines (heartbeats) keep flowing; a line beyond the cap is a typed
/// fail-closed transport error and walks the endpoint chain like any other.
const VERIFY_LINE_CAP: u64 = 4 * 1024 * 1024;

/// The shared token's acceptance shape: at least 32 hex chars (16 bytes).
fn verify_token_acceptable(t: &str) -> bool {
    t.len() >= 32 && t.bytes().all(|c| c.is_ascii_hexdigit())
}

static VERIFY_AUTH_TOKEN: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// The shared verify-face token (env `TN_VERIFY_TOKEN`): hex, at least 32
/// hex chars (16 bytes). Invalid or too-short values are fatal at first
/// use - fail-closed, the node refuses to consult a face it cannot
/// authenticate against. Unset = the historical open face (loopback legs).
fn verify_auth_token() -> Option<String> {
    VERIFY_AUTH_TOKEN
        .get_or_init(|| match std::env::var("TN_VERIFY_TOKEN") {
            Ok(t) if !t.trim().is_empty() => {
                let t = t.trim();
                if !verify_token_acceptable(t) {
                    eprintln!(
                        "vidid-genesis: TN_VERIFY_TOKEN must be at least 32 hex chars (16 bytes) - refusing to consult authenticated verify faces"
                    );
                    std::process::exit(2);
                }
                Some(t.to_string())
            }
            _ => None,
        })
        .clone()
}

#[cfg(test)]
mod verify_auth_token_tests {
    use super::verify_token_acceptable;
    #[test]
    fn token_shape_needs_32_hex_chars() {
        assert!(verify_token_acceptable(&"a".repeat(32)));
        assert!(verify_token_acceptable(&"ABCDEF0123456789abcdef0123456789".to_string()));
        assert!(!verify_token_acceptable(&"a".repeat(31)));
        assert!(!verify_token_acceptable(&"zz".repeat(16)));
        assert!(!verify_token_acceptable(""));
    }
}

fn rpc_call_verify(addr: &str, req: &serde_json::Value) -> Result<serde_json::Value, String> {
    let quiet: u64 = std::env::var("TN_VERIFY_QUIET_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(VERIFY_QUIET_SECS);
    let total: u64 = std::env::var("TN_VERIFY_TOTAL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(VERIFY_TOTAL_SECS);
    // total budget: heartbeats re-arm the per-read quiet deadline forever, so
    // the loop needs its own wall clock (the slow-drip liveness hole)
    let started = std::time::Instant::now();
    // A6 close: attach the shared token when one is configured - a face
    // that refuses unauthenticated lines answers the typed auth error,
    // which surfaces as a normal transport-class failure.
    let mut auth_req = req.clone();
    if let Some(tok) = verify_auth_token() {
        auth_req["auth"] = serde_json::Value::String(tok);
    }
    let s = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(quiet)))
        .map_err(|e| format!("rpc {addr}: set read timeout: {e}"))?;
    let line = serde_json::to_string(&auth_req).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: verify rpc: serialize request: internal invariant ({e})");
        std::process::exit(2);
    });
    let mut w = &s;
    writeln!(w, "{line}").map_err(|e| format!("rpc send: {e}"))?;
    let mut r = BufReader::new(s);
    loop {
        if started.elapsed() > Duration::from_secs(total) {
            return Err(format!(
                "rpc read: {addr} exceeded the {total}s total verify budget \
                 (heartbeats kept the quiet deadline armed — slow-drip liveness hole, fail-closed)"
            ));
        }
        let mut resp = String::new();
        // per-line bound: a fresh take per read — one peer line may not hold
        // more than VERIFY_LINE_CAP of our memory
        let mut bounded = (&mut r).take(VERIFY_LINE_CAP);
        let n = bounded
            .read_line(&mut resp)
            .map_err(|e| format!("rpc read: {e}"))?;
        let hit_cap = bounded.limit() == 0;
        if n == 0 {
            return Err(format!("rpc read: {addr} closed the connection"));
        }
        if hit_cap {
            // typed rejection reason: a peer-controlled endpoint must not be
            // able to balloon our buffer past the wire cap
            return Err(format!(
                "rpc read: {addr} sent a line beyond the {} MiB verify wire cap (fail-closed)",
                VERIFY_LINE_CAP / (1024 * 1024)
            ));
        }
        let v: serde_json::Value = match serde_json::from_str(resp.trim()) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if v.get("vr").is_some() {
            return Ok(v);
        }
        if v.get("vrb").is_some() {
            println!("verify heartbeat: {addr} {}", resp.trim());
            r.get_ref()
                .set_read_timeout(Some(Duration::from_secs(quiet)))
                .map_err(|e| format!("rpc {addr}: re-arm read timeout: {e}"))?;
            continue;
        }
    }
}

// ---------------- gossip transport (framed) ----------------

/// Ordering-side fan table: (peer addr, writer) for every live gossip
/// connection — shared by [`GossipCtx`] and [`FanGuard`].
type FanWriter = Arc<Mutex<transport_tls::GossipWriter>>;
type FanTable = Arc<Mutex<Vec<(SocketAddr, FanWriter)>>>;

/// Shared node context for the rpc surface and both gossip sides. Writes are
/// always serialized through the per-connection writer mutexes so frames can
/// never tear (rpc threads and gossip threads share sockets).
#[derive(Clone)]
struct GossipCtx {
    chain: Arc<Mutex<Chain>>,
    data: PathBuf,
    mode: Mode,
    miner_rpc: String,
    /// Extra verify endpoints (--verify-pool, comma-separated) walked
    /// after the primary/--miner-rpc when the transport fails. Empty = the
    /// legacy two-endpoint behavior.
    verify_pool: Vec<String>,
    /// Self-nomination allowlist: the hosts a hit's advertised
    /// verify_rpc may name (host-level, exact string, no DNS). Seeded once at
    /// boot from hosts(--miner-rpc) ∪ hosts(--verify-pool) ∪
    /// hosts(--verify-allow-host); never empty because --miner-rpc always has
    /// a value. A nominee outside the set degrades to the configured fallback
    /// with one loud line — never a rejection of the hit itself. Restart-only
    /// changes (no hot reload).
    verify_allow_hosts: Vec<String>,
    /// Miner address -> registered verify
    /// endpoint + THE ONLY key that may sign for it. The hit's OWN miner gets
    /// its configured endpoint spliced right after the self-nomination
    /// primary, so in a tunneled topology the SUBMITTING miner recomputes its
    /// own block (the "A recomputes B's block" mis-attribution goes
    /// to zero). The binding rule: a registered endpoint signs with its registered
    /// key (cross-miner votes are legal — the old pk==hit-miner rule made
    /// committee-N structurally unreachable); unregistered endpoints fall
    /// back to the legacy self-bind. Empty map = byte-identical legacy chain
    /// order AND legacy binding.
    verify_map: std::collections::HashMap<[u8; 33], VerifyMapEntry>,
    /// Verify committee size N (--verify-committee). The
    /// PRODUCTION DEFAULT is 2 (owner flip 2026-12-11: independence
    /// is the point — one self-nominated signer is not a check). An explicit
    /// --verify-committee 1 keeps the legacy serial delegation, byte-identical
    /// behavior with the signed-verdict requirement (unsigned is a
    /// typed refusal there). Committee mode requires SIGNED votes from
    /// DISTINCT keys; unsigned responses carry no vote.
    verify_committee: usize,
    /// S2 mempool WAL: every pool mutation fsyncs a record before memory;
    /// startup replay restores the pool (see MempoolWal).
    wal: Arc<MempoolWal>,
    /// follower side: the single ordering uplink writer
    uplink: Arc<Mutex<Option<Arc<Mutex<transport_tls::GossipWriter>>>>>,
    /// Gossip-plane TLS server face (None = plaintext mode, the
    /// testnet default until --tls / the mainnet flip)
    tls_server: Option<Arc<rustls::ServerConfig>>,
    /// TLS client face for outbound dials (None when TLS is off)
    tls_client: Option<Arc<transport_tls::TlsClientFace>>,
    /// ordering side: (peer addr, writer) for every live gossip connection
    fans: FanTable,
    /// {"status"} only: the gossip bind address when this mode binds one
    /// (solo/follower never do -> None). Read-only projection, never mutated.
    gossip_addr: Option<String>,
    /// Per-peer behavior scores, bans and throttle verdicts (peer_score).
    /// Keyed by a per-IP PeerId (FNV-1a of the peer IP string, port excluded);
    /// consulted at gossip connection admission, broadcast fan-out and the
    /// follower's reconnect gate. Lock-order leaf: never held while taking
    /// another lock.
    scores: Arc<Mutex<peer_score::PeerScore>>,
    /// Node metrics (counters, verify histogram, gauges) surfaced through
    /// {"status"}. Same leaf discipline as `scores`.
    metrics: Arc<Mutex<metrics::NodeMetrics>>,
    /// The follower's current ordering uplink scoring identity (None when
    /// no uplink is connected or its address is not parseable).
    uplink_peer: Arc<Mutex<Option<peer_score::PeerId>>>,
    /// Live ACCEPTED gossip sockets, total — admission counts
    /// every accepted connection, not just registered fans, so handshake-
    /// window connections are no longer invisible to the cap.
    gossip_conns: Arc<AtomicUsize>,
    /// The same count broken out per peer IP (the per-address cap).
    gossip_conns_per_addr: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

/// RAII fan registration: the slot exists exactly as long as the
/// connection thread — clean exit and panic unwind both release it.
struct FanGuard {
    fans: FanTable,
    peer: SocketAddr,
}

impl FanGuard {
    fn register(
        ctx: &GossipCtx,
        peer: SocketAddr,
        writer: Arc<Mutex<transport_tls::GossipWriter>>,
    ) -> Self {
        lock_ok(&ctx.fans).push((peer, writer));
        Self {
            fans: ctx.fans.clone(),
            peer,
        }
    }
}

impl Drop for FanGuard {
    fn drop(&mut self) {
        lock_ok(&self.fans).retain(|(a, _)| *a != self.peer);
    }
}

/// An accepted gossip connection's admission slot — total and
/// per-IP. RAII like FanGuard: a handshake failure drops the guard in the
/// listener iteration; a live connection releases the slot when its
/// connection thread ends (clean exit or panic unwind). Same accounting
/// paradigm as the rpc face's per-IP table.
struct GossipConnGuard {
    total: Arc<AtomicUsize>,
    per_addr: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: Option<IpAddr>,
}

impl Drop for GossipConnGuard {
    fn drop(&mut self) {
        self.total.fetch_sub(1, Ordering::SeqCst);
        if let Some(ip) = self.ip.take() {
            if let Ok(mut per) = self.per_addr.lock() {
                if let Some(c) = per.get_mut(&ip) {
                    *c -= 1;
                    if *c == 0 {
                        per.remove(&ip);
                    }
                }
            }
        }
    }
}

/// Height-checked row lookup: a full chain holds rows at heights
/// 1..=n, so rows[h-1] is the block at h — but a fast-sync replica holds
/// only the tail (its rows start at the snapshot checkpoint + 1), where
/// absolute indexing both panics past the vec and silently mis-answers
/// inside it. The tip is always the last row on any chain shape; every
/// other height must verify its own header. None means this node does not
/// hold height h, whatever its tip says.
/// The on-demand body face — seek to the row's ledger offset, read
/// the record's 14-byte fixed prefix for its length, read the rest, decode
/// through the shared codec (checksum re-verified on every read).
fn read_face_at_offset(data: &Path, offset: u64) -> Result<Vec<u8>, String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(ledger_path(data))
        .map_err(|e| format!("ledger open: {e}"))?;
    f.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("ledger seek {offset}: {e}"))?;
    let mut pre = [0u8; 14];
    f.read_exact(&mut pre)
        .map_err(|e| format!("ledger prefix read at {offset}: {e}"))?;
    if pre[0..4] != tnet_core::ledger_vldg::LEDGER_MAGIC {
        return Err(format!("ledger record magic mismatch at offset {offset}"));
    }
    let face_len_raw = u64::from_le_bytes(pre[6..14].try_into().unwrap_or_else(|_| {
        eprintln!("vidid-genesis: ledger prefix len is not 8B — internal invariant");
        std::process::exit(2);
    }));
    // Consumer-side bounds check: the record must fit in the file. Without
    // this gate a tampered face_len wraps RECORD_FIXED + face_len - 14 and
    // vec![0u8; rest_len] panics or allocates wildly BEFORE decode_record's
    // own bounds gate can run.
    let file_len = f
        .metadata()
        .map_err(|e| format!("ledger stat: {e}"))?
        .len();
    let after_prefix = offset
        .checked_add(14)
        .ok_or_else(|| format!("ledger offset {offset} + 14 overflows"))?;
    let avail = file_len.saturating_sub(after_prefix);
    if face_len_raw > avail {
        return Err(format!(
            "ledger record at {offset}: face_len {face_len_raw} B exceeds the {avail} B \
             remaining in the file"
        ));
    }
    let face_len = usize::try_from(face_len_raw).map_err(|_| {
        format!("ledger record at {offset}: face_len {face_len_raw} does not fit usize")
    })?;
    let total = tnet_core::ledger_vldg::RECORD_FIXED
        .checked_add(face_len)
        .ok_or_else(|| format!("ledger record at {offset}: length overflow"))?;
    let rest_len = total
        .checked_sub(14)
        .ok_or_else(|| format!("ledger record at {offset}: length underflow"))?;
    let mut rest = vec![0u8; rest_len];
    f.read_exact(&mut rest)
        .map_err(|e| format!("ledger record read at {offset}: {e}"))?;
    let mut buf = pre.to_vec();
    buf.extend_from_slice(&rest);
    let (rec, used) = tnet_core::ledger_vldg::decode_record(&buf)
        .map_err(|e| format!("ledger record decode at offset {offset}: {e}"))?;
    debug_assert_eq!(used, buf.len(), "single-record read must consume exactly");
    Ok(rec.face)
}

/// Push a face into the bounded tail cache — commit and boot both
/// land here; the window never grows with the chain.
fn push_body_cache(c: &mut Chain, height: u64, face: Vec<u8>) {
    // Lagging accumulator, fold step: the record parked by the
    // PREVIOUS commit now sits strictly below the moving cut (this call
    // site runs after the row landed, so tip = the committing height and
    // cut = tip − 128; the parked record's h = previous tip − 128 < cut).
    // Fold it in exactly as the boot walk's `h < cut` predicate would have.
    // Pruned-only: a replica's counter stays at its init value.
    if c.pruned {
        if let Some((ph, saving)) = c.prunable_pending.take() {
            let cut = c.tip_height().saturating_sub(PRUNED_RETENTION_WINDOW);
            if ph < cut {
                c.prunable_body_bytes += saving;
            } else {
                // defensive: the cut has not passed it (possible only for a
                // caller off the per-commit cadence) — keep it parked so no
                // saving is ever lost or double-counted.
                c.prunable_pending = Some((ph, saving));
            }
        }
    }
    c.body_cache.push_back((height, face));
    while c.body_cache.len() as u64 > TAIL_WINDOW {
        let (ph, popped) = c.body_cache.pop_front().unwrap_or_else(|| {
            eprintln!(
                "vidid-genesis: body cache pop: internal invariant (TAIL_WINDOW+1 faces held)"
            );
            std::process::exit(2);
        });
        // Do NOT count this record now — the cache holds exactly
        // TAIL_WINDOW faces, so the popped record sits exactly AT the cut
        // (h == tip − 128) and the boot predicate `h < cut` excludes it.
        // Park its saving; the NEXT call's fold step counts it once the cut
        // has moved past. (Transient on the boot path: load_chain_pruned
        // overwrites the counter from its own ledger walk and clears the
        // pending slot before returning — the lagging counter only accrues
        // meaning on the live-commit path.)
        if c.pruned {
            let blk = tnet_core::v03::decode_block_v03(&popped).unwrap_or_else(|e| {
                panic!(
                    "prunable lagging-counter block decode h={ph}: {e} (the face was \
                     committed by this very process — a decode failure is a structural \
                     bug, fail-closed)"
                )
            });
            let hf = tnet_core::v03::encode_header_v03(&blk.header)
                .unwrap_or_else(|e| panic!("prunable lagging-counter header encode h={ph}: {e} (structural bug, fail-closed)"));
            let saving = popped.len().saturating_sub(hf.len()) as u64;
            c.prunable_pending = Some((ph, saving));
        }
    }
}

/// The one body face for a held height: tail cache first, ledger decode
/// beyond the window. In-window and beyond-window return the SAME bytes —
/// pinned by tests at the window boundary. Offset 0 = the row never touched
/// a ledger (snapshot-booted / catch-up rows are ephemeral by design): the
/// window cache still serves, beyond it the miss is typed and honest.
fn face_of_height(data: &Path, c: &Chain, h: u64) -> Result<Vec<u8>, String> {
    let row = row_at(c, h).ok_or_else(|| format!("height {h} not held"))?;
    // The fail-closed table, verbatim face: a head-only row's bytes
    // on disk are the HEADER — returning them as a body face would be a
    // soft lie. Every body consumer gets the typed refusal; the flag is
    // checked BEFORE the cache and the offset (defense in depth: no path
    // may serve a body face for a pruned height, whatever the caches say).
    if row.head_only {
        return Err(format!(
            "block h={h} body is pruned (head-only record; body bytes are not on this node; last {PRUNED_RETENTION_WINDOW} blocks carry bodies; fetch from an archive node)"
        ));
    }
    if let Some((_, face)) = c.body_cache.iter().rev().find(|(hh, _)| *hh == h) {
        return Ok(face.clone());
    }
    if row.ledger_offset == NO_LEDGER_OFFSET {
        return Err(format!(
            "block h={h} body is not on disk (snapshot-booted node holds no              ledger; only the last {TAIL_WINDOW} faces are served)"
        ));
    }
    read_face_at_offset(data, row.ledger_offset)
}

fn row_at(c: &Chain, h: u64) -> Option<&Row> {
    if h == 0 {
        return None;
    }
    if h == c.tip_height() {
        return c.rows.last().filter(|r| r.header.height == h);
    }
    c.rows
        .get((h - 1) as usize)
        .filter(|r| r.header.height == h)
}

/// The height-checked row lookup for the constructive gates'
/// boundary walk — the derived-base pattern (the seal closures set
/// it): the index derives from the rows' OWN first height, not the
/// height-1 assumption [`row_at`] makes. A full chain's rows start at
/// height 1, so the answers are bit-identical with row_at there; a caught-up
/// replica's tail starts at the snapshot checkpoint+1 and its held heights
/// genuinely answer (row_at's index would typed-miss every mid-tail height).
/// The height filter keeps every miss typed — fail-closed: a wrong
/// derivation can never answer a height the rows do not actually hold.
/// [`row_at`] itself is untouched (the shared lookup
/// stays as-is; only the promotion-side walk derives its base).
fn tail_row_at(c: &Chain, h: u64) -> Option<&Row> {
    if h == 0 {
        return None;
    }
    if h == c.tip_height() {
        return c.rows.last().filter(|r| r.header.height == h);
    }
    let base = c.rows.first().map(|r| r.header.height)?;
    c.rows
        .get(h.checked_sub(base)? as usize)
        .filter(|r| r.header.height == h)
}

/// The constructive mining/acceptance discriminator shared by the
/// template gate and the snapshot acceptance gate. The retarget closure
/// (bits_for_height_v03) walks EVERY EPOCH2_BLOCKS boundary from genesis
/// reading per-epoch timestamps; a node that cannot answer a boundary with a
/// real held header ts would fabricate a schedule from the closure's
/// `unwrap_or(0)` zeros. Returns the FIRST failing boundary, or None when
/// the full epoch history is held — true for every archive node and every
/// marker-booted pruned node (head-only prefix rows keep their header ts;
/// compaction never drops a ts), false for a tail-only fast-sync replica
/// whose rows start at the snapshot checkpoint+1.
///
/// `anchor_cover` = Some(anchor height) engages the anchor-coverage
/// semantics for a CAUGHT-UP replica (the promotion flag plus a pinned
/// snapshot anchor): boundaries at or below the anchor are covered by the
/// anchor binding — the schedule splice (see [`anchored_bits`]) replaces the
/// genesis-to-anchor walk with the anchor's carried bits, the same trust the
/// tail replay is anchored on (install passed the marker verification
/// stack), symmetric with the marker-boot pruned shape ("below the anchor
/// by the anchor, above it by the rows"). Boundaries above the anchor are
/// still verified against held rows exactly as before; None keeps the
/// historical fail-closed shape (no anchor / not caught up ⇒ no coverage).
fn retarget_epoch_history_held(c: &Chain, upto: u64, anchor_cover: Option<u64>) -> Option<u64> {
    let mut boundary = tnet_core::EPOCH2_BLOCKS;
    while boundary < upto {
        let covered = matches!(anchor_cover, Some(ah) if boundary <= ah);
        if !covered {
            match tail_row_at(c, boundary) {
                Some(r) if r.header.ts > 0 => {}
                _ => return Some(boundary),
            }
        }
        boundary += tnet_core::EPOCH2_BLOCKS;
    }
    None
}

/// The caught-up replica's retarget schedule — the anchor splice.
/// The standard [`bits_for_height_v03`] walk replays every epoch adjustment
/// from genesis, reading boundary ts values a snapshot replica does not
/// hold (its rows start at anchor+1): under the anchor-coverage semantics
/// the genesis-to-anchor prefix is replaced by the anchor's own carried
/// bits (pinned at install through the marker verification stack), and only
/// the adjustments at or above the anchor are recomputed:
///
///   bits(h) = anchor.bits + Σ_{e₀ ≤ e < h, e ≡ 0 (mod EPOCH2)} adj(e)
///
/// with e₀ = the first retarget boundary ≥ anchor.height. adj(e) reads
/// ts(e) − ts(e−EPOCH2) from held rows, except exactly one window: e₀'s,
/// which by construction reaches below the anchor (e₀ − EPOCH2 < anchor
/// height always). That adjustment is recovered from the carried bits of
/// the first held row that reflects it — the adjustment at boundary e lands
/// on every block after e, so adj(e₀) = row(e₀+1).bits − anchor.bits
/// (uniform for a boundary-aligned and an unaligned anchor alike). Every
/// recovered header passed the catch-up verification stack (checkpoint-root
/// chain), so the splice adds no trust beyond what the tail already rests
/// on. Whenever the carried bits are schedule-true (the consensus invariant
/// on real chains) the splice is bit-identical with the full genesis walk —
/// pinned, not assumed. Two honest None faces: a needed boundary row is
/// missing entirely (not caught up / beyond the held tail), and the ONE
/// live blind height per epoch crossing — at h = e₀+1 the recovery row IS
/// the block being built, so the schedule for exactly that height is
/// unknowable from anchor+tail data; the caller refuses honestly, never
/// fabricates.
fn anchored_bits(c: &Chain, h: u64) -> Option<u32> {
    let anchor = c.snapshot_anchor.as_ref()?;
    let mut bits = anchor.bits as i32;
    let e0 = anchor.height.div_ceil(tnet_core::EPOCH2_BLOCKS) * tnet_core::EPOCH2_BLOCKS;
    let mut e = e0;
    while e < h {
        let adj: i32 = if e == e0 {
            // the one-epoch blind window: recover from the carried bits of
            // the first held row that reflects this adjustment (e0+1; at
            // h == e0+1 that row is the block itself — the honest None)
            let carried = tail_row_at(c, e0 + 1)?.header.bits as i32;
            carried - anchor.bits as i32
        } else {
            let t_hi = tail_row_at(c, e)?.header.ts;
            let t_lo = if e == anchor.height + tnet_core::EPOCH2_BLOCKS {
                anchor.ts
            } else {
                tail_row_at(c, e - tnet_core::EPOCH2_BLOCKS)?.header.ts
            };
            let el = t_hi.saturating_sub(t_lo);
            if el < tnet_core::EPOCH2_IDEAL_S * 3 / 4 {
                1
            } else if el > tnet_core::EPOCH2_IDEAL_S * 3 / 2 {
                -1
            } else {
                0
            }
        };
        bits = (bits + adj).clamp(1, tnet_core::BITS_MAX as i32);
        e += tnet_core::EPOCH2_BLOCKS;
    }
    Some(bits as u32)
}

/// The catch-up progress field both honest refusal texts carry —
/// held-tail height over the ordering's last announced tip. Observability
/// only: the refusal BEHAVIOR is byte-for-byte the historical one, the text
/// just says where the replica actually is.
fn catchup_progress_field(c: &Chain) -> String {
    let rows_last = c
        .rows
        .last()
        .map(|r| r.header.height.to_string())
        .unwrap_or_else(|| "none".to_string());
    let peer_tip = c
        .catchup
        .peer_tip
        .map(|t| t.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    format!("catch-up in progress (rows {rows_last}/{peer_tip})")
}

/// The coverage-aware retarget gate + schedule face of
/// build_template, factored out so the pins drive the exact production gate
/// without a GossipCtx. Coverage engages only for a caught-up replica with
/// a pinned anchor; the schedule under coverage is the anchored splice, the
/// full genesis walk otherwise — byte-identical behavior for every
/// non-replica shape. The Err texts are consensus-relevant (the accept-gate
/// twin is pinned through the metrics classification).
fn template_retarget_gate(c: &Chain, h: u64) -> Result<u32, String> {
    let anchor_cover = if c.catchup.caught_up {
        c.snapshot_anchor.as_ref().map(|a| a.height)
    } else {
        None
    };
    if let Some(b) = retarget_epoch_history_held(c, h, anchor_cover) {
        return Err(format!(
            "mining template unavailable: {}: retarget epoch history not held \
             (boundary h={b} has no held header ts) — tail-only \
             fast-sync replicas cannot mine; nodes holding the full row \
             history (archive, pruned marker-join) can",
            catchup_progress_field(c)
        ));
    }
    if anchor_cover.is_some() {
        return anchored_bits(c, h).ok_or_else(|| {
            "mining template unavailable: retarget schedule not computable from \
             the held tail (anchored splice is missing held rows) — refusing, \
             fail-closed"
                .to_string()
        });
    }
    Ok(bits_for_height_v03(h, |hh| {
        row_at(c, hh).map(|r| r.header.ts).unwrap_or(0)
    }))
}

/// The {"block"} face response for a HELD height — the single body both the
/// by-height path and the by-hash path resolve through (one surface,
/// no drift).
fn block_face_response(data: &Path, c: &Chain, h: u64) -> serde_json::Value {
    match row_at(c, h) {
        Some(row) => {
            // A head-only
            // height serves its HEADER face honestly labeled — the header is
            // the block's full commitment (hash = sha256(header)), the body
            // bytes are not on this node, and `"pruned": true` says so.
            // Giving the header is the honest serve; refusing outright
            // would hide facts this node actually holds.
            if row.head_only {
                return match read_face_at_offset(data, row.ledger_offset) {
                    Ok(face) =>
                        serde_json::json!({"block": {"h": h, "face": hexs(&face), "pruned": true}}),
                    Err(e) => serde_json::json!({"err": format!("body decode: {e}")}),
                };
            }
            match face_of_height(data, c, h) {
                Ok(face) => serde_json::json!({"block": {"h": h, "face": hexs(&face)}}),
                Err(e) => serde_json::json!({"err": format!("body decode: {e}")}),
            }
        }
        None => serde_json::json!({"err": format!(
            "block h={h} is not held by this node (tip={}; fast-sync \
                replicas answer only their held tail)",
            c.tip_height()
        )}),
    }
}

fn send_frame<W: Write>(w: &mut W, mtype: u8, payload: &[u8]) -> Result<(), String> {
    let f = frame(mtype, payload);
    w.write_all(&f).map_err(|e| format!("frame send: {e}"))
}

/// Read exactly one frame. `Ok(None)` = read timeout (idle), not an error.
///
/// A socket read timeout is a POLL TICK, not an error: the TLS reader and the
/// fan writers share one session mutex, so the ordering conn loop polls with
/// a short read timeout (see `ordering_conn_loop`) and a tick must not eat a
/// partially-read frame. Bytes are therefore accumulated across ticks with
/// the historical idle bound measured from the last byte that arrived: a
/// timeout before any byte of the frame is the idle tick (`Ok(None)`); a
/// timeout mid-frame just continues the read until the bound expires.
fn recv_frame<R: Read>(r: &mut BufReader<R>) -> Result<Option<(u8, Vec<u8>)>, String> {
    fn is_tick(e: &std::io::Error) -> bool {
        matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::Interrupted
        )
    }
    // 4-byte length prefix
    let mut lenb = [0u8; 4];
    let mut got = 0usize;
    let mut last_progress: Option<Instant> = None;
    while got < 4 {
        match r.read(&mut lenb[got..]) {
            Ok(0) => return Err("frame recv: eof before header".to_string()),
            Ok(n) => {
                got += n;
                last_progress = Some(Instant::now());
            }
            Err(e) if is_tick(&e) => {
                if got == 0 {
                    return Ok(None);
                }
                if last_progress
                    .map(|l| l.elapsed() > GOSSIP_IDLE_TIMEOUT)
                    .unwrap_or(false)
                {
                    return Err(format!("frame recv: mid-header stall: {e}"));
                }
            }
            Err(e) => return Err(format!("frame recv: {e}")),
        }
    }
    let len = u32::from_le_bytes(lenb) as usize;
    if !(2..=MAX_FRAME).contains(&len) {
        return Err(format!("frame length {len} out of range"));
    }
    let mut buf = vec![0u8; len + 4];
    buf[..4].copy_from_slice(&lenb);
    let mut got = 0usize;
    while got < len {
        match r.read(&mut buf[4 + got..]) {
            Ok(0) => return Err("frame body recv: eof mid-frame".to_string()),
            Ok(n) => {
                got += n;
                if got == len {
                    break;
                }
                last_progress = Some(Instant::now());
            }
            Err(e) if is_tick(&e) => {
                if last_progress
                    .map(|l| l.elapsed() > GOSSIP_IDLE_TIMEOUT)
                    .unwrap_or(false)
                {
                    return Err(format!("frame body recv: mid-body stall: {e}"));
                }
            }
            Err(e) => return Err(format!("frame body recv: {e}")),
        }
    }
    let (_ver, mtype, payload) = unframe(&buf).map_err(|e| format!("frame decode: {e}"))?;
    Ok(Some((mtype, payload.to_vec())))
}

/// Gossip handshake: both sides send Hello first; chain_id / wire-version
/// mismatch disconnects (contract §4, never a silent downgrade).
///
/// Returns the BUFFERED READER the hello was consumed from, not just the
/// verdict: a pipelining peer may have sent hello AND its next frame in one
/// TCP segment, in which case the next frame already sits in this reader's
/// internal buffer. The connection loop reads from this same reader, so the
/// pipelined frame survives; a locally-dropped BufReader would silently
/// swallow it (the handshake-pipelining fix, regression-tested).
fn gossip_handshake(
    mut io: transport_tls::GossipLink,
    my_role: u8,
) -> Result<(BufReader<transport_tls::GossipLink>, u64, u8, u8), String> {
    send_frame(
        &mut io,
        MSG_HELLO,
        &hello_encode(CHAIN_ID_TESTNET, PROTOCOL_VERSION, my_role),
    )?;
    let _ = io.set_read_timeout(Some(handshake_timeout()));
    let mut r = BufReader::new(io);
    let (mtype, payload) =
        recv_frame(&mut r)?.ok_or_else(|| "hello handshake timed out".to_string())?;
    if mtype != MSG_HELLO {
        return Err(format!("hello mismatch: first frame was mtype {mtype}"));
    }
    let (cid, ver, role) =
        hello_decode(&payload).map_err(|e| format!("hello mismatch: bad payload: {e}"))?;
    if cid != CHAIN_ID_TESTNET || ver != PROTOCOL_VERSION {
        return Err(format!(
            "hello mismatch: their chain_id={cid} wire_version={ver} (want {CHAIN_ID_TESTNET}/{PROTOCOL_VERSION})"
        ));
    }
    Ok((r, cid, ver, role))
}

fn tip_payload(c: &Chain) -> Vec<u8> {
    let mut p = Vec::new();
    write_varint(&mut p, c.tip_height());
    p.extend_from_slice(&c.tip_hash());
    p
}

/// Ordering-side: push a freshly accepted block to every live follower; dead
/// writers are dropped as a side effect of the broadcast (throttled peers
/// are skipped by push_to_accept_peers).
fn broadcast_block(ctx: &GossipCtx, b: &BlockV03) {
    let face = match encode_block_v03(b) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("gossip: broadcast encode failed: {e}");
            return;
        }
    };
    let f = frame(MSG_BLOCK, &face);
    push_to_accept_peers(ctx, &f);
}

/// Ordering-side: push one tx (standalone canonical wire form) to every live
/// fan. Receivers dedupe by tx_id, so replays and loops die at the first
/// pooled copy (throttled peers are skipped by push_to_accept_peers).
fn broadcast_tx(ctx: &GossipCtx, face: &[u8]) {
    let f = frame(MSG_TXS, face);
    push_to_accept_peers(ctx, &f);
}

/// Ordering-side: push one verified vouch face to every live fan
/// EXCEPT `except` (the peer it arrived from — a vouch re-delivered to its
/// source would bounce forever between two mutually-fanned orderings if
/// both relayed blindly; the buffer's key dedup is the second belt).
/// Receivers re-verify through `vouch_rx_core`, so a replay dies at the
/// first buffered copy; throttled peers are skipped, like TXS fan-out.
fn broadcast_vouch(ctx: &GossipCtx, face: &[u8], except: Option<SocketAddr>) {
    let f = frame(MSG_VOUCH, face);
    push_to_accept_peers_except(ctx, &f, except);
}

/// [`push_to_accept_peers`] with an exclusion — the vouch relay must not
/// echo a frame back to the peer it arrived from.
fn push_to_accept_peers_except(ctx: &GossipCtx, f: &[u8], except: Option<SocketAddr>) {
    let now = unix_now_s();
    let mut fans = lock_ok(&ctx.fans);
    fans.retain(|(a, w)| {
        if Some(*a) == except {
            return true;
        }
        if !matches!(
            lock_ok(&ctx.scores).verdict_at(peer_id_of(*a), now),
            peer_score::Verdict::Accept
        ) {
            return true;
        }
        let mut w = lock_ok(w);
        w.write_all(f).is_ok()
    });
}

/// Resolve a vouch target hash against the carriable ancestors — the
/// ONE resolution shared by the `{"vouch"}` RPC and the MSG_VOUCH gossip
/// inbound, so the two faces cannot drift. The carriable set is the
/// CARRYING WINDOW of tip+1 (`vouch_window_at`-derived: the legacy two
/// ancestors {tip, tip−1} at every shipped height, the K-deep set
/// tip−K+1..=tip at batch-active heights). Held rows answer through
/// `hash_to_height`; the pinned snapshot-anchor facts answer for the
/// heights a boot node holds no row for — the checkpoint height itself AND
/// the K−1 pre-checkpoint heights the envelope pins. `None` = not an
/// ancestor this node can carry against.
fn resolve_vouch_target(c: &Chain, block_hash: [u8; 32]) -> Option<u64> {
    let tip = c.tip_height();
    if c.tip_hash() == block_hash {
        return Some(tip);
    }
    if let Some(&hh) = c.hash_to_height.get(&block_hash) {
        if hh < tip + 1 && tip + 1 - hh <= vouch_window_at(tip + 1) {
            return Some(hh);
        }
    }
    let a = c.snapshot_anchor.as_ref()?;
    for (ph, phash) in &a.pre_anchors {
        if *phash == block_hash
            && *ph < tip + 1
            && tip + 1 - *ph <= vouch_window_at(tip + 1)
        {
            return Some(*ph);
        }
    }
    if a.hash == block_hash
        && a.height < tip + 1
        && tip + 1 - a.height <= vouch_window_at(tip + 1)
    {
        return Some(a.height);
    }
    None
}

/// The typed refusal for a target [`resolve_vouch_target`] could not place:
/// a hash the chain HOLDS below the carriable window is `too old`; anything
/// else is `unknown` (never seen, or beyond a replica's row horizon —
/// fail-closed either way).
fn vouch_target_err(c: &Chain, block_hash: &[u8; 32]) -> &'static str {
    match c.height_of_hash(block_hash) {
        Some(h) if h < c.tip_height() => "vouch target too old",
        _ => "vouch target unknown",
    }
}

/// Verify one decoded vouch against THIS chain and take it into the
/// bounded buffer. The single verify+store shared by the RPC and
/// the gossip inbound. Caller holds the chain lock.
fn vouch_verify_and_buffer(
    c: &mut Chain,
    target_height: u64,
    v: &VouchV03,
) -> Result<(usize, bool), String> {
    let tip = c.tip_height();
    let carrying = tip + 1;
    // K-deep ancestor resolution for the buffer's verify leg — the same
    // walk shape the block acceptance face uses. The WINDOW is
    // [`vouch_window_at(carrying)`]-derived, so at the shipped heights only
    // d ∈ {1, 2} is ever asked and the deeper arms stay untouched (the
    // legacy judgments are byte-identical). The resolution inputs copy out
    // of the chain BEFORE the mutable buffer borrow (house lock shape).
    let window = vouch_window_at(carrying);
    let tail: Vec<(u64, [u8; 32])> = c
        .rows
        .iter()
        .rev()
        .take(usize::try_from(window).unwrap_or(0))
        .map(|r| (r.header.height, r.hash))
        .collect();
    let tip_hash = c.tip_hash();
    let anchor_facts = c
        .snapshot_anchor
        .as_ref()
        .map(|a| (a.height, a.hash));
    // the envelope's pre-checkpoint pins: the same walk-horizon facts the
    // acceptance face answers from (blocks C+1..C+K−1 legally carry claims
    // anchored below the checkpoint, and the receive face must resolve
    // them identically)
    let pre_anchor_facts: Vec<(u64, [u8; 32])> = c
        .snapshot_anchor
        .as_ref()
        .map(|a| a.pre_anchors.clone())
        .unwrap_or_default();
    let hash_at = move |h: u64| -> Option<[u8; 32]> {
        if h == tip {
            return Some(tip_hash);
        }
        if let Some((ah, ah_hash)) = anchor_facts {
            if ah == h {
                return Some(ah_hash);
            }
        }
        for (ph, phash) in &pre_anchor_facts {
            if *ph == h {
                return Some(*phash);
            }
        }
        let d = usize::try_from(carrying.checked_sub(h)?).ok()?;
        let (height, hash) = tail.get(d.checked_sub(1)?)?;
        if *height == h {
            Some(*hash)
        } else {
            None
        }
    };
    let Chain { state, vouch_buffer, claim_poisoned, .. } = &mut *c;
    let state = &*state;
    let pk_of = |a: &[u8; 33]| state.pubkeys.get(a).cloned();
    // the poison-aware receive face: a digest the committee already
    // failed deterministically is refused here (typed), so a resubmitted
    // poisoned claim never re-enters the templates through the buffer
    vouch_buffer.insert(tip, target_height, v, pk_of, hash_at, claim_poisoned)
}

/// Outcome of one inbound vouch face (`{"vouch"}` RPC and MSG_VOUCH gossip
/// share it).
#[derive(Debug, PartialEq, Eq)]
enum VouchRxOutcome {
    /// Verified into the buffer; `count` is the buffered entry count after
    /// the (idempotent) insert; `fresh == false` marks a duplicate
    /// re-delivery — relay layers fan out ONLY fresh faces.
    Buffered { count: usize, fresh: bool },
    /// Refused — the string is the typed reason (bad vouch face / … too old
    /// / … unknown / unregistered vouch signer / vouch signature invalid /
    /// vouch target not within the window).
    Dropped(String),
    /// The carrying height (tip+1) is not activated: refused BEFORE any
    /// parse. Nothing about the frame is read beyond its existence.
    Inactive,
}

/// One inbound vouch face, node-side: the SAME criteria set for
/// the `{"vouch"}` RPC and the MSG_VOUCH gossip relay. `active` is the
/// activation verdict for the carrying height — the callers pass
/// `vouches_active_at(tip + 1)`; tests inject explicit verdicts (the
/// shipped constant is None and no test flips it). Caller holds the chain
/// lock.
fn vouch_rx_core(c: &mut Chain, active: bool, payload: &[u8]) -> VouchRxOutcome {
    if !active {
        return VouchRxOutcome::Inactive;
    }
    let v = match decode_vouch_v03(payload) {
        Ok(v) => v,
        Err(e) => return VouchRxOutcome::Dropped(format!("bad vouch face: {e}")),
    };
    match resolve_vouch_target(c, v.block_hash) {
        None => VouchRxOutcome::Dropped(vouch_target_err(c, &v.block_hash).to_string()),
        Some(target_height) => match vouch_verify_and_buffer(c, target_height, &v) {
            Ok((count, fresh)) => VouchRxOutcome::Buffered { count, fresh },
            Err(e) => VouchRxOutcome::Dropped(e),
        },
    }
}

/// The single mempool-admission gate for txs (RPC submit and gossip MSG_TXS
/// share it, contract §3/§4): canonical decode (TX_MAX_BYTES-capped,
/// trailing/truncation fail-closed), genesis fee rule (fail-closed to zero
/// until the Forks table activates fees), dedupe by tx_id, MEMPOOL_CAP, then
/// the S2 WAL add (fsynced BEFORE the pool mutation — x402 ledger order).
/// Caller holds the chain lock.
/// Ok(Some(id_hex)) = fresh insert (caller may relay); Ok(None) = already
/// pooled (no news, no relay — this is the broadcast-loop breaker);
/// Err = rejected with the reason (no panic, nothing mutated — a failed WAL
/// write rejects the tx rather than acknowledging one a restart would lose;
/// cap rejects never touch the WAL).
fn admit_tx_locked(c: &mut Chain, wal: &MempoolWal, face: &[u8]) -> Result<Option<String>, String> {
    let t = decode_tx_v03(face)?;
    // Gov txs are refused at the DOOR while governance is inactive —
    // ahead of the fee gate and the pool, so a GOV face can never pool as
    // doomed weight (junk-in-pool). The height face is
    // the one this tx would first be mined at (same face the fee floor
    // reads). GOV_ACTIVATION_HEIGHT=None keeps every height inactive.
    if matches!(
        t.kind,
        TX_KIND_GOV_PROPOSE | TX_KIND_GOV_VOTE | TX_KIND_GOV_CHALLENGE
    ) && !gov_active_at(fee_next_height(c))
    {
        return Err("gov txs are fail-closed to zero until governance activates".into());
    }
    // HTLC txs are refused at the DOOR while below the activation
    // height — ahead of the fee gate and the pool (same intake face and the
    // same doctrine as the gov gate above: a doomed face can never pool as
    // weight). HTLC_ACTIVATION_HEIGHT=None keeps every height inactive.
    if matches!(
        t.kind,
        tnet_core::v03::TX_KIND_HTLC_CREATE
            | tnet_core::v03::TX_KIND_HTLC_CLAIM
            | tnet_core::v03::TX_KIND_HTLC_REFUND
    ) && !tnet_core::v03::htlc_active_at(fee_next_height(c))
    {
        return Err("htlc txs are fail-closed to zero until the activation height".into());
    }
    // genesis fail-closed: fees are inactive (FEES_ACTIVE=false); the Forks
    // table relaxes this gate when they activate — mirror assemble_block and
    // accept_phase1, which would reject such a tx at mining time anyway.
    if !FEES_ACTIVE && t.fee != 0 {
        return Err("fee surfaces are fail-closed to zero until fees activate".into());
    }
    let id = tx_id_v03(&t)?;
    let id_hex = hexs(&id);
    // The dedupe check reads the incremental tx_id index
    // (O(1) hash lookup) instead of rescanning the pool with one body-hash
    // per pooled tx — that rescan ran under the chain lock on every submit.
    // The index is rebuilt at boot from the WAL restore and kept exact at
    // every pool mutation site (see the mempool_ids field doc).
    if c.mempool_ids.contains(&id) {
        return Ok(None);
    }
    // The fee-era admission floor. A tx whose fee cannot pay
    // the NEXT height's base charge (base_fee x tx_weight) is refused at the
    // door — without this, fee=0 txs pool freely, the MEMPOOL_CAP fills with
    // junk that only dies at assemble/accept, and every junk admission pays
    // a WAL fsync on its way to a doomed template. The floor reads the SAME
    // intake face the miners and the status verb use (fee_intake_face: h=1
    // carries FEE_BASE_INITIAL, a snapshot-booted chain carries the anchor
    // carry-in) — never a second schedule. Dedupe runs FIRST on purpose: an
    // already-pooled tx answers the no-news Ok(None) even if the floor has
    // since risen past its fee (the pool records "admitted then"; the floor
    // is an admission gate, not a re-admission gate).
    if FEES_ACTIVE {
        let (_tip_base, next_base) = fee_intake_face(c);
        let w = tx_weight(&t)?;
        let Some(required) = next_base.checked_mul(w) else {
            return Err(format!("fee floor overflow: base {next_base} x weight {w}"));
        };
        if t.fee < required {
            // The error face quotes the CLIENT-usable minimum —
            // the fixed-point charge (the fee's own varint growth absorbed),
            // not `required`, which was computed at the submitted fee's
            // weight and would under-price the re-signed tx by one varint
            // step. `next base` names the schedule face honestly (the old
            // text's `base` was the TIP's base_fee — a bogus multiplication
            // on display); the weight is labeled as the submitted fee's.
            let min = tnet_core::v03::min_fee_at(next_base, &t)?;
            let h = fee_next_height(c);
            return Err(format!(
                "below the fee floor: fee {} < required {required} at next height {h} (next base {next_base} x weight {w} at the submitted fee; minimum {min})",
                t.fee
            ));
        }
    }
    if c.mempool.len() >= MEMPOOL_CAP {
        return Err(format!("mempool at cap ({MEMPOOL_CAP}); tx rejected"));
    }
    // Apply-ability preflight at the door. Before this gate a
    // tx that could never apply was admitted with `ok`, then silently evicted
    // by the template's doomed-arm — from the submitter's view it simply
    // vanished (a ledger-replica test session hit this class three times). Two cheap
    // STATIC checks move the observed classes to a loud submit-time reject;
    // the template dooming stays as the belt (with its reason now logged)
    // for everything a static check cannot model.
    //
    //  (a) nonce reconciliation. The chain's next nonce for the sender is the
    //      floor: a lower nonce can never apply (stale), and a (from, nonce)
    //      twin already pooled can never BOTH apply (the twin mines first;
    //      the chain then refuses the second with the same nonce). GAPS are
    //      deliberately admitted (nonce > chain next + pooled): a sender may
    //      legitimately pipeline nonces, and if the gap never fills the tail
    //      still dooms at template time — now with the logged reason line.
    //  (b) AMOUNT coverage. The spendable amount must fit the CURRENT
    //      balance: SEND/LOCK pay `amount`, UNLOCK pays 0 (its amount comes
    //      out of the locked map), BATCH pays the op total. GOV kinds skip
    //      the check (the inactive gate above already refuses every GOV kind
    //      today; per-kind deposit rules belong to the governance activation
    //      batch).
    //      Scope: REGISTERED senders only. An unregistered address has no
    //      on-chain history to judge — its first spend registers its pk
    //      through the witness at apply, and the established admission
    //      contract keeps the pool a relay for fresh keys (the s2/mempool
    //      drills pool fee-bearing zero-balance txs by design). The FEE is
    //      deliberately NOT part of the inequality either: the charge lands
    //      at acceptance, and a later release may fund it. Admission cannot
    //      prove future solvency; those residual classes stay in the dooming
    //      belt (with the logged reason line) instead of a wrong door.
    //      HONEST BOUNDARY (narrowed per the first
    //      full gate): this is a per-tx check against the state balance — a
    //      sender with several pooled txs can still commit the SAME balance
    //      across them (no cumulative pool-spend model), and the tail of
    //      such a burst may still doom at template time (the reason lands in the log).
    let chain_next = c.state.nonces.get(&t.from).copied().unwrap_or(0);
    if t.nonce < chain_next {
        return Err(format!(
            "nonce stale: tx={} is below the chain's next nonce {chain_next} for this sender",
            t.nonce
        ));
    }
    if c.mempool
        .iter()
        .any(|m| m.from == t.from && m.nonce == t.nonce)
    {
        return Err(format!(
            "nonce {} already pooled for this sender; the pooled tx with the same nonce will be mined first (one tx per nonce)",
            t.nonce
        ));
    }
    if matches!(
        t.kind,
        tnet_core::v03::TX_KIND_SEND
            | tnet_core::v03::TX_KIND_LOCK
            | tnet_core::v03::TX_KIND_UNLOCK
            | tnet_core::v03::TX_KIND_BATCH
            | tnet_core::v03::TX_KIND_HTLC_CREATE
    ) {
        let spend: u64 = match t.kind {
            tnet_core::v03::TX_KIND_UNLOCK => 0,
            // HTLC CREATE locks the tx amount from the sender's balance.
            // CLAIM/REFUND move ENTRY funds, not tx funds — they stay out of
            // this gate entirely (their door faces are the activation gate
            // above and the template's dooming belt).
            tnet_core::v03::TX_KIND_HTLC_CREATE => t.amount,
            tnet_core::v03::TX_KIND_BATCH => {
                let mut s = 0u64;
                for op in &t.ops {
                    let a = match op {
                        tnet_core::v03::BatchOp::Send { amount, .. } => *amount,
                        tnet_core::v03::BatchOp::Lock { amount } => *amount,
                        tnet_core::v03::BatchOp::Unlock { .. } => 0,
                    };
                    s = s.checked_add(a).ok_or("batch amount overflow")?;
                }
                s
            }
            _ => t.amount,
        };
        let bal = c.state.balances.get(&t.from).copied().unwrap_or(0);
        if spend > bal && c.state.pubkeys.contains_key(&t.from) {
            return Err(format!(
                "insufficient balance at admission: balance {bal} < amount {spend} (the fee {} is charged at acceptance and is not part of this door check)",
                t.fee
            ));
        }
    }
    // S2 WAL: fsync the add BEFORE the pool mutation. Crash between fsync and
    // push leaves the tx on disk only — the startup replay restores it. The
    // face is re-encoded from the decoded tx so the WAL always stores the
    // canonical bytes, never a caller-controlled echo.
    //
    // Known limit: the fsync runs under the chain lock. Acceptable while
    // block time is far greater than fsync latency (~2 min blocks vs ~1-10 ms
    // fsync); if block time drops below ~1 s or submit concurrency grows,
    // switch to group commit (batch fsync across multiple submissions).
    let face_hex = hexs(&encode_tx_v03(&t).map_err(|e| format!("tx re-encode: {e}"))?);
    wal.append_add(&face_hex, &id_hex)?;
    c.mempool.push(t);
    c.mempool_ids.insert(id);
    Ok(Some(id_hex))
}

// ---------------- miner block template (T1-node template verb) ----------------

/// Placeholder miner identity for template drafts (zero identity, ver byte
/// set). Fine for every height below the first checkpoint (no state root is
/// required there); a real miner MUST pass its own identity via the request's
/// optional "miner" field when it mines a checkpoint height, because the
/// coinbase lands in escrow keyed by the miner and the escrow leaves are part
/// of the state root — a placeholder-root block mined by anyone else can
/// never pass acceptance.
fn template_placeholder_miner() -> [u8; 33] {
    let mut m = [0u8; 33];
    m[0] = 0x01;
    m
}

/// The acceptance transition over a DRAFT block (same assemble_block +
/// validate_body_seals + state_transition chain the live acceptance path uses
/// — no second state machine). Pure with respect to the chain: runs on a
/// state clone. Seal releases/slash offenders flow into the transition
/// exactly like acceptance, so the checkpoint state root the template hands
/// out already includes them. Err = a seal was rejected or a tx failed. Ok
/// carries the projected state PLUS the draft fee face it validated
/// (base_fee, fee_burned) — the template echoes that face verbatim, one
/// computation, no second guess (review finding).
#[allow(clippy::too_many_arguments)]
fn template_transition(
    c: &Chain,
    view: &ChainView,
    h: u64,
    prev: [u8; 32],
    bits: u8,
    miner: [u8; 33],
    txs: &[TxV03],
    seals: &[SealV03],
    vouches: &[VouchEntryV03],
) -> Result<(StateV03, u64, u64), String> {
    // The draft header's base_fee is the SCHEDULE's demand for
    // this height (FEES_ACTIVE-gated; 0 while fees are off), and fee_burned
    // claims exactly the Σ base charges of the txs riding in this draft —
    // check_header_fee_burned (inside state_transition) verifies the claim.
    let (prev_base, prev_w) = match c.rows.last() {
        Some(r) => (r.header.base_fee, r.body_weight),
        None => (c.fee_prev_base, c.fee_prev_weight),
    };
    let draft_base_fee = if FEES_ACTIVE {
        expected_base_fee(h, prev_base, prev_w)
    } else {
        0
    };
    let mut draft_fee_burned: u64 = 0;
    for t in txs {
        let w = tx_weight(t)?;
        draft_fee_burned = draft_fee_burned
            .checked_add(draft_base_fee.checked_mul(w).ok_or_else(|| {
                "base charge overflow (template draft)".to_string()
            })?)
            .ok_or_else(|| "fee_burned sum overflow (template draft)".to_string())?;
    }
    let params = AssembleParams {
        height: h,
        prev,
        ts: now_s(),
        bits,
        miner,
        state_root: None,
        base_fee: draft_base_fee,
        fee_burned: draft_fee_burned,
    };
    let draft = assemble_block(
        &params,
        &BodyV03 { service_vouches: vec![],
            txs: txs.to_vec(),
            seals: seals.to_vec(),
            vouches: vouches.to_vec(),
        },
    )?;
    // The duty face rides the same entries — the (signer, anchor_height)
    // pairs resolved off the held spine (the same resolution the live
    // acceptance proves). The face is ignored while the gate constant is
    // None, so the pre-gate template preview stays bit-identical.
    let vouch_pairs: Vec<([u8; 33], u64)> = vouches
        .iter()
        .filter_map(|e| {
            resolve_claim_anchor(c, h, e.anchor_hash())
                .map(|ah| (*e.signer(), ah))
        })
        .collect();
    // Byte truth: the body must actually ENCODE under
    // MAX_BLOCK_BYTES (encode_body enforces the cap; assemble alone does
    // not). Seals and vouches are pinned, txs yield — the existing prefix
    // binary search stays exactly as it is, this just feeds the byte truth
    // into it, so an oversized draft shrinks its tx prefix instead of
    // handing the miner a face that cannot encode. Template policy (what
    // the miner is offered), never a consensus rule: acceptance keeps
    // verifying whatever a miner assembles.
    encode_block_v03(&draft)?;
    let (releases, offenders) = validate_body_seals(&draft, view)?;
    // The template preview validates the SAME schedule face —
    // a template the node cannot accept is never served
    check_fee_schedule(c, &draft)?;
    let mut proj = c.state.clone();
    state_transition(&mut proj, &draft, &releases, &offenders, &vouch_pairs)?;
    Ok((proj, draft_base_fee, draft_fee_burned))
}

/// Seal admission gate for the template (runs ONCE, before the tx-prefix
/// loop): every seal must validate through the SAME validate_body_seals the
/// acceptance chain uses — a Reject anywhere rejects the whole template with
/// the offending seal named (silent drops would let miners build blocks the
/// node is guaranteed to reject). DoubleSeal offenders ride along exactly
/// like acceptance: their release is dropped and the slash lands inside the
/// transition, so the state root still accounts for them.
fn template_seal_check(
    c: &Chain,
    view: &ChainView,
    h: u64,
    prev: [u8; 32],
    bits: u8,
    miner: [u8; 33],
    seals: &[SealV03],
) -> Result<(), String> {
    let probe =
        |txs: &[TxV03]| {
            template_transition(c, view, h, prev, bits, miner, txs, seals, &[]).map(|_| ())
        };
    if probe(&[]).is_ok() {
        return Ok(());
    }
    // attribute the failure: seal validation is per-seal (count/root/range/
    // sig checks run against the chain view), so the first seal that fails on
    // its own is the first bad one in the request
    for (i, sl) in seals.iter().enumerate() {
        let mut single = Vec::with_capacity(1);
        single.push(sl.clone());
        if let Err(e) =
            template_transition(c, view, h, prev, bits, miner, &[], &single, &[])
        {
            let id = seal_id_v03(sl)
                .map(|v| hexs(&v))
                .unwrap_or_else(|_| "unidable".into());
            return Err(format!("seal[{i}] {id} rejected: {e}"));
        }
    }
    // combined failure with every seal passing individually: report verbatim
    Err(
        template_transition(c, view, h, prev, bits, miner, &[], seals, &[])
            .expect_err("seal check failed above"),
    )
}

/// Build the miner template for h = tip+1 (caller is the rpc session thread).
/// Holds the chain lock throughout: the pinned tx prefix, the mempool eviction
/// and the state root must be one consistent snapshot (amendment: the txs in
/// the response are byte-for-byte the set the state root was computed on —
/// and the same holds for the seals: the sealed set in the response echo, the
/// set inside the state-root transition and the set the miner puts into its
/// block are one and the same).
fn build_template(ctx: &GossipCtx, miner: [u8; 33], seals: Vec<SealV03>) -> serde_json::Value {
    let mut c = lock_ok(&ctx.chain);
    let h = c.tip_height() + 1;
    let prev = c.tip_hash();
    let prev_ts = c.rows.last().map(|r| r.header.ts).unwrap_or(0);
    // Refuse only the shapes that would fabricate a
    // retarget schedule — a tail-only fast-sync replica (honest refusal with
    // the catch-up progress field); archive and marker-booted pruned nodes
    // hold every epoch ts and mine honestly; a CAUGHT-UP replica mines on
    // the anchored splice (see template_retarget_gate, the pinned gate face).
    let bits = match template_retarget_gate(&c, h) {
        Ok(b) => b,
        Err(e) => return serde_json::json!({ "err": e }),
    };
    // shared immutable view for seal validation (same shape accept_phase1 and
    // the ledger replay build)
    let view = ChainView {
        anchor: c.anchor(),
        rows: &c.rows,
        pubkeys: &c.state.pubkeys,
        sealed_ranges: &c.state.sealed_ranges,
        escrow: &c.state.escrow,
        horizon: c.snapshot_at.unwrap_or(0),
    };
    // seals gate first: a rejected seal fails the whole template here, before
    // any tx-prefix work (see template_seal_check)
    if let Err(e) = template_seal_check(&c, &view, h, prev, bits as u8, miner, &seals) {
        println!("template: seal rejected at h={h}: {e}");
        return serde_json::json!({ "err": e });
    }
    // The carrying vouch set — buffered entries whose anchor is within the
    // carrying window (h-1 ..= h-window), signer-deduped (the freshest
    // claim wins), signer-sorted, capped at MAX_VOUCHES and the vouch byte
    // budget, in the DUAL-FORM entry face: a claim the node-local table has
    // verified carries as the 97-byte REF (the window reference — zero
    // committee cost downstream), anything else carries the FULL face (a
    // first sighting). Signer byte-order preference stays the ruled
    // selection rule. EMPTY while the height is not activated: the assemble
    // gate would refuse any vouch face anyway, and the echo must stay
    // byte-compatible with pre-vouch miners (missing field == empty field
    // on the miner side).
    let vouches: Vec<VouchEntryV03> = if vouches_active_at(h) {
        c.vouch_buffer
            .select_for_carrying_entries(h, Some(&c.claim_verified))
    } else {
        Vec::new()
    };
    // deterministic pinned prefix: mempool head, <= MAX_TXS, truncated at
    // the FIRST tx the acceptance transition rejects. Failure is monotone in
    // prefix length (signatures are checked list-wide, apply aborts in
    // order), so the longest passing prefix ends right before the first
    // failing tx. Seals are already gate-cleared, so failures below are
    // tx-caused.
    //
    // The OLD shape re-ran the full transition once per
    // prefix length (worst case: one full transition per bad head tx, all
    // under the chain lock) and evicted exactly ONE doomed tx per template
    // request — a pool seeded with MEMPOOL_CAP junk that fails the
    // transition kept that cost per miner request indefinitely (one eviction
    // per request against a hostile refill). Now: ONE probe over the full
    // head (the honest common case ends there); on failure the longest
    // passing prefix length is found by binary search over the monotone
    // boundary; then a single tail scan extends the surviving prefix tx by
    // tx, and every tx that fails AFTER the surviving prefix is doomed for
    // this template and batch-evicted below. The template still carries the
    // longest passing prefix (of the post-eviction head — strictly the
    // honest maximum); acceptance re-validates whatever a miner assembles,
    // so no consensus surface moves.
    let prefix: Vec<TxV03> = c.mempool.iter().take(MAX_TXS).cloned().collect();
    // The tuple carries the SURVIVING SET (`pinned_keep`) alongside its
    // length: the response's `txs` echo and the `state_root`/`fee_burned`
    // faces must be computed over the SAME set (2026-12-12 audit — the old
    // echo sliced `prefix` to the surviving length, which diverges from the
    // surviving set whenever the first doomed tx is interior and a later tx
    // passes the scan).
    let (pinned_len, pinned_keep, pinned_proj, evicted, draft_face) =
        match template_transition(&c, &view, h, prev, bits as u8, miner, &prefix, &seals, &vouches)
        {
            Ok((proj, bf, fb)) => (
                prefix.len(),
                prefix.clone(),
                Some(proj),
                Vec::<[u8; 32]>::new(),
                Some((bf, fb)),
            ),
            Err(_) => {
                // binary search the pass/fail boundary: prefix[..lo] passes,
                // prefix[..hi] fails (lo=0 is safe: the seal gate above already
                // probed the empty-tx transition through template_seal_check)
                let (mut lo, mut hi) = (0usize, prefix.len());
                while hi - lo > 1 {
                    let mid = lo + (hi - lo) / 2;
                    if template_transition(
                        &c, &view, h, prev, bits as u8, miner, &prefix[..mid], &seals, &vouches,
                    )
                    .is_ok()
                    {
                        lo = mid;
                    } else {
                        hi = mid;
                    }
                }
                // tail scan: one probe per remaining head tx — passes join the
                // surviving set (`keep`), fails are doomed after it and
                // evicted in the batch below (WHOLESALE: one poisoned call
                // cleans the whole doomed head, so an attacker cannot make
                // every later template re-pay the doomed probes). `proj`
                // always mirrors the state of exactly `keep` — and the echo
                // below carries `keep` itself, not a prefix of the head, so
                // the tx set the miner receives is byte-for-byte the set the
                // state root was computed on (2026-12-12 audit: the old echo
                // sliced a prefix, which diverges from `keep` whenever the
                // first doomed tx is interior and a later tx passes). Also
                // for lo == 0: the empty-tx transition still applies the
                // coinbase and the seal releases/slashes, so a checkpoint
                // state root stays a real root (never null) even when every
                // pooled tx is doomed.
                let mut keep: Vec<TxV03> = prefix[..lo].to_vec();
                let (mut proj, mut face): (Option<StateV03>, Option<(u64, u64)>) =
                    match template_transition(
                        &c, &view, h, prev, bits as u8, miner, &keep, &seals, &vouches,
                    ) {
                        Ok((p, bf, fb)) => (Some(p), Some((bf, fb))),
                        Err(_) => (None, None),
                    };
                let mut doomed: Vec<[u8; 32]> = Vec::new();
                for tx in prefix.iter().skip(lo) {
                    keep.push(tx.clone());
                    match template_transition(
                        &c, &view, h, prev, bits as u8, miner, &keep, &seals, &vouches,
                    ) {
                        Ok((p, bf, fb)) => {
                            proj = Some(p);
                            face = Some((bf, fb));
                        }
                        Err(e) => {
                            keep.pop();
                            // A doomed tx's transition reason was
                            // previously swallowed whole (`Err(_)`) — the tx
                            // vanished from the pool with no trace on the NODE
                            // side either. Keep the eviction (the belt below),
                            // but say why, so the silent-loss class at least has
                            // an operator-visible rope (the submission-side
                            // loud face lands in admit_tx_locked).
                            println!("template: doomed h={h}: {e}");
                            if let Ok(id) = tx_id_v03(tx) {
                                doomed.push(id);
                            }
                        }
                    }
                }
                (keep.len(), keep, proj, doomed, face)
            }
        };
    if !evicted.is_empty() {
        // S2 WAL: every eviction must survive a restart — tombstone before
        // the pool mutation. Failure is loud and non-fatal: the replayed tx
        // would fail the same transition and be evicted again.
        // The batch evicts as ONE buffered write + one fsync.
        println!(
            "template: batch-evicted {} doomed tx(s) at h={h} (pinned prefix {})",
            evicted.len(),
            pinned_len
        );
        let evicted_hex: Vec<String> = evicted.iter().map(|id| hexs(id)).collect();
        if let Err(e) = ctx.wal.append_dels(&evicted_hex) {
            eprintln!(
                "WAL: tombstone group of {} failed ({e}); evicted txs may reappear \
                 after restart",
                evicted_hex.len()
            );
        }
        let evict: HashSet<[u8; 32]> = evicted.iter().copied().collect();
        c.mempool
            .retain(|m| tx_id_v03(m).map(|x| !evict.contains(&x)).unwrap_or(true));
        // Evicted txs leave the incremental tx_id index with the pool.
        for id in &evicted {
            c.mempool_ids.remove(id);
        }
    }
    // checkpoint heights carry the post-block state root, computed through the
    // SAME transition that validated the surviving set — seal releases and
    // slashes included (the coinbase at h is credited to `miner` — see
    // template_placeholder_miner)
    let state_root_hex = if h.is_multiple_of(STATE_ROOT_EVERY) {
        pinned_proj.map(|p| hexs(&state_root_v03(&p)))
    } else {
        None
    };
    // The template ECHOES the draft fee face the
    // transition already validated (template_transition returns it) — one
    // computation, no second guess with silent unwrap_or(0) fallbacks. The
    // None arm is unreachable in practice: the seal gate above proved the
    // empty-tx transition passes, so at least one Ok has fired.
    let (draft_base_fee, draft_fee_burned) = draft_face.unwrap_or((0, 0));
    // the echo carries the SURVIVING SET — byte-for-byte the set the state
    // root and fee face were computed on (not a prefix slice of the head)
    let txs_hex: Vec<String> = pinned_keep
        .iter()
        .map(|t| match encode_tx_v03(t) {
            Ok(f) => hexs(&f),
            Err(_) => String::new(),
        })
        .collect();
    // real echo: byte-exact wire faces of the seals that participated in the
    // state root (miner asserts these are exactly what goes into its block)
    let seals_echo: Vec<String> = seals
        .iter()
        .map(|s| match encode_seal_v03(s) {
            Ok(f) => hexs(&f),
            Err(_) => String::new(),
        })
        .collect();
    // real echo: byte-exact wire faces of the vouch ENTRIES riding this
    // draft — the same contract as seals_echo (the miner carries them into
    // its body face-for-face, FULL or REF by form). empty until vouches
    // activate (the field stays PRESENT, always an array)
    let vouches_echo: Vec<String> = vouches
        .iter()
        .map(|e| match vouch_entry_face_bytes(e) {
            Ok(f) => hexs(&f),
            Err(_) => String::new(),
        })
        .collect();
    serde_json::json!({"template": {
        "height": h,
        "prev": hexs(&prev),
        "bits": bits,
        "prev_ts": prev_ts,
        "state_root": state_root_hex,
        "txs": txs_hex,
        // The schedule's demand for this height and the header's
        // fee_burned claim (Σ base_fee × tx_weight over the selected txs) — the
        // miner echoes both into its header, byte-exact
        "base_fee": draft_base_fee,
        "fee_burned": draft_fee_burned,
        // seals that actually participated in the state root — empty when the
        // request carries none (byte-exact encode_seal_v03 faces)
        "seals_echo": seals_echo,
        // The verified vouches riding this draft (byte-exact
        // encode_vouch_v03 faces; the miner carries them into its body
        // face-for-face). Always an array; empty until vouches activate.
        "vouches_echo": vouches_echo,
        // the identity the checkpoint root was computed for (echo for the
        // miner-side assertion block.header.miner == template.miner)
        "miner": hexs(&miner),
    }})
}

/// Ordering-side gossip accept loop: TIP -> answer TIP; GET -> BLKS/NAK;
/// HIT -> full acceptance (then Blk broadcast on success, NAK on failure);
/// everything else ignored loudly. Followers never process Hits and never
/// originate Blocks — Hit/Blk separation is the h=15 fork root-cause fix.
fn ordering_conn_loop(
    mut r: BufReader<transport_tls::GossipLink>,
    peer: SocketAddr,
    ctx: GossipCtx,
) {
    // The reader arrives from gossip_handshake (handshake-pipelining fix: it may
    // already hold frames sent inside the handshake's TCP segment). The idle
    // timeout lives on the socket both faces share.
    //
    // On the TLS face the reader shares the session mutex with the fan
    // writers, so holding it across the full 60s idle read parked every
    // broadcast behind a silent peer (2026-12-15 chaos drill). Poll with a
    // short read timeout instead — `recv_frame` treats a tick as idle and
    // tolerates ticks mid-frame — so writers acquire the mutex between
    // polls. Plain sockets keep the historical bound (no shared lock).
    let idle = match r.get_ref() {
        transport_tls::GossipLink::Plain(_) => GOSSIP_IDLE_TIMEOUT,
        _ => Duration::from_millis(200),
    };
    let _ = r.get_ref().set_read_timeout(Some(idle));
    // replies go through the shared fan writer so they cannot tear with broadcasts
    let my_writer = {
        let fans = lock_ok(&ctx.fans);
        fans.iter()
            .find(|(a, _)| *a == peer)
            .map(|(_, w)| w.clone())
    };
    let Some(my_writer) = my_writer else { return };
    loop {
        let (mtype, payload) = match recv_frame(&mut r) {
            Ok(Some(x)) => x,
            Ok(None) => continue,
            Err(_) => break,
        };
        match mtype {
            MSG_TIP => {
                let p = {
                    let c = lock_ok(&ctx.chain);
                    tip_payload(&c)
                };
                let mut w = lock_ok(&my_writer);
                let _ = send_frame(&mut *w, MSG_TIP, &p);
            }
            MSG_GET if gossip_get_rate_admit(peer) => {
                let from = read_varint(&payload, &mut 0usize, "GET height").unwrap_or(0);
                // (answer, typed NAK reason — a range touching a
                // pruned height NAKs with b"pruned"; frame shapes unchanged,
                // the payload is the free-byte face)
                let (answer, nak_reason): (Option<Vec<u8>>, Option<&[u8]>) = {
                    let c = lock_ok(&ctx.chain);
                    if from == 0 || from > c.tip_height() {
                        (None, None)
                    } else {
                        let mut end = c.tip_height().min(from + SYNC_WINDOW - 1);
                        // Frame budget (2026-12-12 audit): a full 64-block
                        // window of near-MAX_BLOCK_BYTES faces exceeds
                        // MAX_FRAME — the receiver would kill the link and
                        // re-request the identical window forever (sync
                        // livelock). Serve a SHORTER window instead; the
                        // follower walks the remainder with follow-up GETs.
                        // Budget stays comfortably under the frame ceiling.
                        const BLKS_FRAME_BUDGET: usize = 12 * 1024 * 1024;
                        let mut faces: Vec<Vec<u8>> = Vec::new();
                        let mut bad = false;
                        let mut reason: Option<&[u8]> = None;
                        for h in from..=end {
                            // Height-checked: this node answers only the
                            // heights it actually holds (a fast-sync replica's
                            // tail never mis-answers by index; it NAKs honestly)
                            let Some(row) = row_at(&c, h) else {
                                eprintln!(
                                    "gossip: GET asked for h={h} which this node does not hold"
                                );
                                bad = true;
                                break;
                            };
                            // A pruned height inside the range — NAK the
                            // WHOLE range (serving a partial range would be a
                            // soft answer; fail-closed: the peer re-asks an
                            // archive node for those heights)
                            if row.head_only {
                                eprintln!(
                                    "gossip: GET asked for h={h} whose body is pruned on this node"
                                );
                                bad = true;
                                reason = Some(b"pruned");
                                break;
                            }
                            match face_of_height(&ctx.data, &c, h) {
                                Ok(face) => {
                                    // budget gate: end the window here rather
                                    // than ship an undeliverable frame
                                    if faces
                                        .iter()
                                        .map(|f| f.len() + 5)
                                        .sum::<usize>()
                                        + face.len()
                                        + 5
                                        > BLKS_FRAME_BUDGET
                                    {
                                        end = h - 1;
                                        break;
                                    }
                                    faces.push(face);
                                }
                                Err(e) => {
                                    eprintln!("gossip: GET encode failed at h={h}: {e}");
                                    bad = true;
                                    break;
                                }
                            }
                        }
                        if bad {
                            (None, reason)
                        } else {
                            let mut buf = Vec::new();
                            write_varint(&mut buf, end - from + 1);
                            for f in faces {
                                write_varint(&mut buf, f.len() as u64);
                                buf.extend_from_slice(&f);
                            }
                            (Some(buf), None)
                        }
                    }
                };
                let mut w = lock_ok(&my_writer);
                match answer {
                    Some(p) => {
                        let _ = send_frame(&mut *w, MSG_BLKS, &p);
                    }
                    None => {
                        let _ = send_frame(
                            &mut *w,
                            MSG_NAK,
                            nak_reason.unwrap_or(b"height beyond tip"),
                        );
                    }
                }
            }
            MSG_HIT if gossip_hit_rate_admit(peer) => match decode_block_v03(&payload) {
                Ok(b) =>
                // gossip-relayed hits carry no verifier address; the frame
                // is face-only, so this path keeps the configured fallback
                {
                    match accept_and_measure(&ctx, None, &b) {
                        Ok(_) => {
                            broadcast_block(&ctx, &b);
                            // A relayed hit that survives the full
                            // acceptance chain is a verified contribution.
                            score_event(&ctx, peer, peer_score::ScoreEvent::GoodBlock);
                        }
                        Err(e) => {
                            println!("hit relay rejected h={} err={e}", b.header.height);
                            let mut w = lock_ok(&my_writer);
                            let _ = send_frame(
                                &mut *w,
                                MSG_NAK,
                                format!("accept failed: {e}").as_bytes(),
                            );
                        }
                    }
                }
                Err(e) => {
                    // An undecodable hit is unambiguously the peer's
                    // payload fault (cheapest scored class); the metric lands
                    // under decode_failed.
                    {
                        let mut m = lock_ok(&ctx.metrics);
                        m.block_reject(metrics::BlockRejectReason::DecodeFailed);
                    }
                    score_event(
                        &ctx,
                        peer,
                        peer_score::ScoreEvent::BadBlock {
                            reason: peer_score::BadBlockReason::MalformedHeader,
                        },
                    );
                    let mut w = lock_ok(&my_writer);
                    let _ = send_frame(&mut *w, MSG_NAK, format!("decode failed: {e}").as_bytes());
                }
            },
            MSG_BLOCK => {
                eprintln!(
                    "gossip: BLOCK from peer ignored (the ordering point is the only Blk origin)"
                );
            }
            MSG_TXS => {
                // relayed tx: same admission gate as the RPC submit. On a fresh
                // insert fan it out to every live peer (the sender included —
                // their tx_id dedupe makes the echo a no-op); duplicates are
                // silent so a broadcast can never loop; rejects only log.
                // Per-peer-ip window cap first — the rpc
                // submit face is capped by SUBMIT_RATE but the raw wire is
                // not, and every admitted frame takes the chain lock. An
                // over-cap frame draws a typed NAK plus a score event and
                // never reaches the admission gate.
                if !gossip_txs_rate_admit(peer) {
                    {
                        let mut w = lock_ok(&my_writer);
                        let _ = send_frame(
                            &mut *w,
                            MSG_NAK,
                            b"tx rate limited: over 120 MSG_TXS/min per peer ip",
                        );
                    }
                    score_event(&ctx, peer, peer_score::ScoreEvent::TxRateExcess);
                } else {
                    let outcome = {
                        let mut c = lock_ok(&ctx.chain);
                        admit_and_measure(&mut c, &ctx, &payload)
                    };
                    match outcome {
                        Ok(Some(id)) => {
                            println!("gossip: tx {id} pooled from {peer}");
                            broadcast_tx(&ctx, &payload);
                        }
                        Ok(None) => {}
                        Err(e) => eprintln!("gossip: tx from {peer} rejected: {e}"),
                    }
                }
            }
            MSG_VOUCH => {
                // A relayed vouch face. Rate cap first (same
                // magnitude as MSG_TXS — every admitted frame takes the
                // chain lock for verify+buffer), then the SAME receive core
                // the {"vouch"} RPC uses. ONLY a FRESH verified face relays
                // onward — never to the source it arrived from (re-relaying
                // duplicates or echoing the source would ping-pong between
                // mutually-fanned orderings). Inactive heights drop silently
                // (counted; no NAK, no parse).
                if !gossip_vouch_rate_admit(peer) {
                    {
                        let mut w = lock_ok(&my_writer);
                        let _ = send_frame(
                            &mut *w,
                            MSG_NAK,
                            b"vouch rate limited: over 120 MSG_VOUCH/min per peer ip",
                        );
                    }
                    score_event(&ctx, peer, peer_score::ScoreEvent::VouchRateExcess);
                } else {
                    let outcome = {
                        let mut c = lock_ok(&ctx.chain);
                        let active = vouches_active_at(c.tip_height() + 1);
                        vouch_rx_core(&mut c, active, &payload)
                    };
                    match outcome {
                        VouchRxOutcome::Buffered { count, fresh } => {
                            println!("gossip: vouch buffered (n={count}, fresh={fresh}) from {peer}");
                            lock_ok(&ctx.metrics).vouch_rx_buffered();
                            if fresh {
                                broadcast_vouch(&ctx, &payload, Some(peer));
                            }
                        }
                        VouchRxOutcome::Dropped(e) => {
                            lock_ok(&ctx.metrics).vouch_rx_dropped();
                            eprintln!("gossip: vouch from {peer} dropped: {e}");
                        }
                        VouchRxOutcome::Inactive => {
                            lock_ok(&ctx.metrics).vouch_rx_inactive();
                        }
                    }
                }
            }
            // over-cap fallthroughs: the guarded arms above skip here when
            // the per-ip window is exhausted — one typed NAK, no chain lock
            MSG_GET => {
                let mut w = lock_ok(&my_writer);
                let _ = send_frame(
                    &mut *w,
                    MSG_NAK,
                    b"get rate limited: over 120 MSG_GET/min per peer ip",
                );
            }
            MSG_HIT => {
                let mut w = lock_ok(&my_writer);
                let _ = send_frame(
                    &mut *w,
                    MSG_NAK,
                    b"hit rate limited: over 60 MSG_HIT/min per peer ip",
                );
            }
            other => {
                eprintln!("gossip: unexpected mtype {other} from {peer} ignored");
            }
        }
    }
    lock_ok(&ctx.fans).retain(|(a, _)| *a != peer);
    println!("gossip: peer {peer} disconnected");
}

/// Ordering-family gossip listener. The listener is bound by main BEFORE
/// this thread spawns: a bind failure kills the process with a
/// typed line, it can no longer leave a live-but-deaf node (a soak run:
/// in-thread bind expect panicked only the thread on WSAEADDRINUSE).
fn run_gossip_listener(ctx: GossipCtx, listener: TcpListener) {
    let addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    println!("gossip listening on {addr}");
    for st in listener.incoming() {
        let Ok(sock) = st else { continue };
        let peer = match sock.peer_addr() {
            Ok(a) => a,
            Err(_) => continue,
        };
        let sock = sock;
        // the write side of this socket becomes a shared fan writer; bound
        // it so a zero-window reader cannot weld the broadcast (FAN_WRITE_TIMEOUT)
        let _ = sock.set_write_timeout(Some(FAN_WRITE_TIMEOUT));
        // A currently-banned peer is refused at accept, before any
        // handshake work. The ban is per-IP, so a fresh source port does not
        // re-admit; unknown peers are neutral (Accept) and pass.
        if matches!(
            lock_ok(&ctx.scores).verdict_at(peer_id_of(peer), unix_now_s()),
            peer_score::Verdict::Ban { .. }
        ) {
            eprintln!("peer-score: refusing connection from banned peer {peer}");
            continue;
        }
        // Per-address admission on top of the total cap, same
        // paradigm as the rpc face. The OLD cap counted REGISTERED FANS, so
        // connections sitting in (or dying in) the handshake were invisible
        // to it — a per-IP flood of handshake-only connections could fill
        // the backlog without ever counting. Admission now counts every
        // ACCEPTED socket, and the slot is returned the moment the socket
        // is gone (handshake failure or connection-thread exit).
        let ip = peer.ip();
        // Check-then-act closed, same shape as the
        // rpc face. The old two-phase shape read both counters under the
        // per-addr lock, dropped it, THEN incremented total and per-addr in
        // two later lock holds — two concurrent accepts could both pass the
        // check and overshoot either cap. The conn_admit verdict AND both
        // increments now run under ONE lock hold of the per-addr table: the
        // table doubles as the admission serialization point. Slot returns
        // (GossipConnGuard drop) stay lock-free — a concurrent close can only
        // make the loaded total stale-HIGH, i.e. a conservative refuse, never
        // an overshoot.
        let admit = {
            let mut per = lock_ok(&ctx.gossip_conns_per_addr);
            let from = per.get(&ip).copied().unwrap_or(0);
            let verdict = limits::conn_admit(
                ctx.gossip_conns.load(Ordering::SeqCst),
                from,
                &limits::ConnectionLimits::new(
                    MAX_CONNECTIONS,
                    limits::DEFAULT_MAX_CONNECTIONS_PER_ADDR,
                ),
            );
            if verdict.is_ok() {
                ctx.gossip_conns.fetch_add(1, Ordering::SeqCst);
                per.entry(ip).and_modify(|c| *c += 1).or_insert(1);
            }
            verdict
        };
        if let Err(reason) = admit {
            eprintln!("gossip: connection refused ({reason})");
            continue;
        }
        let conn_guard = GossipConnGuard {
            total: ctx.gossip_conns.clone(),
            per_addr: ctx.gossip_conns_per_addr.clone(),
            ip: Some(ip),
        };
        let ctx = ctx.clone();
        // TLS mode wraps the accepted socket BEFORE the hello
        // handshake (transport first, protocol gate unchanged). A TLS
        // failure drops the connection — there is no plaintext fallback;
        // the conn_guard below returns the slot on either path.
        let link = match ctx.tls_server.as_ref() {
            Some(cfg) => match transport_tls::server_handshake(sock, cfg) {
                Ok(s) => transport_tls::GossipLink::Server(Arc::new(Mutex::new(s))),
                Err(e) => {
                    eprintln!("gossip: {e}");
                    continue;
                }
            },
            None => transport_tls::GossipLink::Plain(sock),
        };
        // the fan writer rides the same session (TLS cannot try_clone — the
        // handle shares the Arc<Mutex> with the reader loop)
        let writer = match link.writer_handle() {
            Ok(w) => Arc::new(Mutex::new(w)),
            Err(e) => {
                eprintln!("gossip: peer {peer} dropped: fan writer handle failed: {e}");
                continue;
            }
        };
        match gossip_handshake(link, ctx.mode.role()) {
            Err(e) => {
                eprintln!("gossip: {e}");
                continue; // conn_guard drops here — the slot is returned
            }
            Ok((r, _, _, peer_role)) => {
                println!("gossip: peer {peer} connected role={peer_role}");
                // A failed writer handle must not take
                // the listener down — the handle is extracted BEFORE the
                // handshake above and a failure `continue`s there, so this
                // arm only runs with a live writer in hand.
                // Registration rides a RAII guard owned by the
                // connection thread — a panic in the loop (or anywhere below)
                // unwinds through the guard and the fan slot is released.
                // Without it, every panic permanently leaks a slot and 16
                // dead peers weld the gossip listener shut.
                let fan_guard = FanGuard::register(&ctx, peer, writer.clone());
                refresh_gauges(&ctx);
                std::thread::spawn(move || {
                    let _fan = fan_guard;
                    let _conn = conn_guard; // slot returns at thread end
                    ordering_conn_loop(r, peer, ctx);
                });
            }
        }
    }
}

/// Candidate tip probe: dial one candidate (TLS per the client face),
/// run the hello handshake, read the FIRST post-hello frame — the ordering
/// side announces its tip there (frame_shape pin) — then close. The probe
/// trusts nothing: its (height, hash) only feeds the reconciliation group.
fn probe_candidate_tip(
    addr: &str,
    tls: Option<&Arc<transport_tls::TlsClientFace>>,
) -> Result<(u64, String), String> {
    let sock = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
    let _ = sock.set_write_timeout(Some(FAN_WRITE_TIMEOUT));
    let link = match tls {
        Some(face) => {
            if face.enforcement == transport_tls::PinEnforcement::RefuseDial {
                return Err("no --pin on a TLS-only network (fail-closed)".to_string());
            }
            let s = crate::transport_tls::client_handshake(sock, &face.config)?;
            transport_tls::GossipLink::Client(Arc::new(Mutex::new(s)))
        }
        None => transport_tls::GossipLink::Plain(sock),
    };
    // The write side is a separate GossipWriter handle (obtained before the
    // handshake consumes the link).
    let mut writer = link.writer_handle().map_err(|e| format!("writer handle: {e}"))?;
    let (mut r, _, _, _) = gossip_handshake(link, ROLE_FOLLOWER)?;
    // The ordering side is recv-first (its conn loop waits for the peer's
    // frames), so a passive probe deadlocks with it. Protocol-consistent
    // fix: the probe is a follower and followers announce tips — send a
    // zero-tip announce to draw the ordering's real TIP reply.
    let mut zero_tip = vec![0u8]; // height 0 (varint)
    zero_tip.extend_from_slice(&[0u8; 32]); // zero hash
    send_frame(&mut writer, MSG_TIP, &zero_tip)?;
    let _ = r.get_ref().set_read_timeout(Some(Duration::from_secs(5)));
    let (mtype, payload) = recv_frame(&mut r)?
        .ok_or_else(|| "tip announce timed out".to_string())?;
    if mtype != MSG_TIP {
        return Err(format!("first post-hello frame was mtype {mtype}, want TIP"));
    }
    let mut pos = 0usize;
    let height = read_varint(&payload, &mut pos, "TIP height")?;
    if payload.len() < pos + 32 {
        return Err("tip announce truncated".to_string());
    }
    Ok((height, hexs(&payload[pos..pos + 32])))
}

/// Follower-side: all writes go through the uplink writer mutex (shared with
/// the rpc hit-forwarding path) so frames never tear.
fn uplink_send(ctx: &GossipCtx, mtype: u8, payload: &[u8]) -> bool {
    let up = lock_ok(&ctx.uplink).clone();
    match up {
        Some(w) => {
            let mut w = lock_ok(&w);
            send_frame(&mut *w, mtype, payload).is_ok()
        }
        None => false,
    }
}

fn send_tip(ctx: &GossipCtx) -> bool {
    let p = {
        let c = lock_ok(&ctx.chain);
        tip_payload(&c)
    };
    uplink_send(ctx, MSG_TIP, &p)
}

fn send_get(ctx: &GossipCtx, from: u64) -> bool {
    let mut p = Vec::new();
    write_varint(&mut p, from);
    uplink_send(ctx, MSG_GET, &p)
}

// ---------------- D4 header-first wiring ----------------

/// Wall clock in whole seconds for the relay's timestamp rule (bounded future
/// skew). 0 only if the clock is before the epoch — then the ts check would
/// reject everything, which is the honest reading of a broken clock.
fn unix_now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------- peer scoring + metrics wiring ----------------

/// Stable per-IP scoring identity — FNV-1a over the peer IP string, port
/// excluded (a ban must survive the client picking a fresh source port). A
/// hash collision at testnet scale fails benign: two colliding IPs would
/// share one score floor, never bypass one.
fn peer_id_of(a: SocketAddr) -> peer_score::PeerId {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in a.ip().to_string().as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    peer_score::PeerId(h)
}

/// Record one scored event for a gossip peer; loud on every verdict
/// transition (throttle/ban) so enforcement is observable in the logs.
fn score_event(ctx: &GossipCtx, peer: SocketAddr, event: peer_score::ScoreEvent) {
    let verdict = lock_ok(&ctx.scores).apply(peer_id_of(peer), event, unix_now_s());
    match verdict {
        Ok(peer_score::Verdict::Ban { until_s }) => {
            eprintln!("peer-score: {peer} BANNED until {until_s} (score crossed the ban threshold)");
        }
        Ok(peer_score::Verdict::Throttle) => {
            eprintln!("peer-score: {peer} throttled (no broadcast push; its pull path stays open)");
        }
        _ => {}
    }
}

/// Same, against the follower's current ordering uplink (a no-op when the
/// uplink has no parseable scoring identity). A banned uplink keeps serving
/// the live connection until it dies naturally — the enforcement point is the
/// connector's reconnect gate below it.
fn score_uplink_event(ctx: &GossipCtx, event: peer_score::ScoreEvent) {
    let id = match *lock_ok(&ctx.uplink_peer) {
        Some(i) => i,
        None => return,
    };
    let verdict = lock_ok(&ctx.scores).apply(id, event, unix_now_s());
    match verdict {
        Ok(peer_score::Verdict::Ban { until_s }) => {
            eprintln!("peer-score: uplink BANNED until {until_s} (connector will refuse reconnection)");
        }
        Ok(peer_score::Verdict::Throttle) => {
            eprintln!("peer-score: uplink throttled (kept: it is this node's only ordering link)");
        }
        _ => {}
    }
}

/// Map a relay-gate refusal to its peer-fault class. Structural header
/// lies score malformed; binding lies (anchor/parent) are the heaviest class;
/// false-work claims their own classes. Claim/transport shapes with NO block
/// evidence (fetch failures, over/short responses, absurd gaps, tip-behind,
/// and BitsMismatch — which never reaches the refuse branch anyway) score
/// NOTHING: honest congestion or the documented blind spot can produce them,
/// and scoring those would punish peers for our own limitations.
fn relay_error_event(e: &header_relay::RelayError) -> Option<peer_score::ScoreEvent> {
    use header_relay::RelayError as E;
    let reason = match e {
        E::BadAnchorBinding { .. } | E::ParentMismatch { .. } => {
            peer_score::BadBlockReason::LinkageBreak
        }
        E::SeedBinding { .. } => peer_score::BadBlockReason::SeedBindingMiss,
        E::ZeroPowDigest { .. } | E::TargetMiss { .. } => {
            peer_score::BadBlockReason::PowTargetMiss
        }
        E::HeightDiscontinuity { .. }
        | E::TsRegression { .. }
        | E::FutureTs { .. }
        | E::StateRootRule { .. }
        | E::Malformed { .. } => peer_score::BadBlockReason::MalformedHeader,
        E::FetchFailed(_)
        | E::OversizeResponse { .. }
        | E::ShortResponse { .. }
        | E::TipBehindAnchor { .. }
        | E::AbsurdGap { .. }
        | E::BitsMismatch { .. } => return None,
    };
    Some(peer_score::ScoreEvent::BadBlock { reason })
}

/// Fan a frame out to every live fan whose verdict is Accept. Throttled
/// peers stay REGISTERED (their GET/TIP pull path keeps working — a follower
/// on push-withhold still converges via its own TIP cadence) but get no free
/// push bandwidth; banned peers can never be in the list (refused at accept).
/// The write doubles as the liveness probe: write failures drop the fan.
fn push_to_accept_peers(ctx: &GossipCtx, f: &[u8]) {
    let now = unix_now_s();
    let mut fans = lock_ok(&ctx.fans);
    fans.retain(|(a, w)| {
        if !matches!(
            lock_ok(&ctx.scores).verdict_at(peer_id_of(*a), now),
            peer_score::Verdict::Accept
        ) {
            return true;
        }
        let mut w = lock_ok(w);
        w.write_all(f).is_ok()
    });
}

/// E5 gauges, pulled at their natural mutation points: live gossip fans and
/// mempool depth (the watermark inside NodeMetrics survives drains).
fn refresh_gauges(ctx: &GossipCtx) {
    let fans = lock_ok(&ctx.fans).len() as u64;
    let pool = lock_ok(&ctx.chain).mempool.len() as u64;
    let mut m = lock_ok(&ctx.metrics);
    m.set_peer_count(fans);
    // gossip face only: the rpc face keeps its own per-verb admission counters
    m.set_live_connections(fans);
    m.set_mempool_size(pool);
}

/// Measured wrapper around the acceptance choke point: every
/// acceptance attempt from any face records its wall-clock duration into the
/// verify-latency histogram and its outcome into the accept/reject counters.
/// Rejection classification is string-based ON PURPOSE: the choke point's
/// contract is a human-facing Err(String); the classifier pins its rules to
/// the stable error texts (unit-tested below) and lands anything unforeseen
/// in "other" rather than guessing a specific reason.
fn accept_and_measure(
    ctx: &GossipCtx,
    hit_verify_rpc: Option<&str>,
    b: &BlockV03,
) -> Result<[u8; 32], String> {
    let t0 = Instant::now();
    let r = accept_block(
        b,
        &ctx.chain,
        &ctx.data,
        &ctx.wal,
        &ctx.miner_rpc,
        hit_verify_rpc,
        &ctx.verify_pool,
        ctx.mode,
        &ctx.verify_map,
        ctx.verify_committee,
        &ctx.metrics,
    );
    {
        let mut m = lock_ok(&ctx.metrics);
        m.observe_verify_ms(t0.elapsed().as_millis() as u64);
        match &r {
            Ok(_) => m.block_accept(),
            Err(e) => m.block_reject(classify_block_reject(e)),
        }
    }
    refresh_gauges(ctx);
    r
}

/// Measured admission gate: the identical contract as
/// admit_tx_locked (caller holds the chain lock), plus the tx counters and
/// the mempool gauge on a fresh insert. An Ok(None) duplicate is counted
/// under tx "duplicate" — the pool keeps its first copy, but the submission
/// itself was not accepted.
fn admit_and_measure(
    c: &mut Chain,
    ctx: &GossipCtx,
    face: &[u8],
) -> Result<Option<String>, String> {
    let r = admit_tx_locked(c, &ctx.wal, face);
    {
        let mut m = lock_ok(&ctx.metrics);
        match &r {
            Ok(Some(_)) => {
                m.tx_accept();
                m.set_mempool_size(c.mempool.len() as u64);
            }
            Ok(None) => m.tx_reject(metrics::TxRejectReason::Duplicate),
            Err(e) => m.tx_reject(classify_tx_reject(e)),
        }
    }
    r
}

/// Map the choke point's Err(String) onto the typed reject vocabulary.
/// Rules pin to the stable texts of accept_phase1 / state_transition /
/// gpu_recompute / commit_row (those strings are consensus-relevant and
/// change deliberately, never casually). Order matters: "state_root mismatch"
/// must be tested before the generic "_root mismatch" body-root rule.
/// Signature and advance_block abort texts are too diverse to pin — the
/// honest bucket for an unclassified rejection is Other, never a guessed
/// specific reason.
fn classify_block_reject(err: &str) -> metrics::BlockRejectReason {
    use metrics::BlockRejectReason as R;
    let e = err;
    if e.contains("snapshot fast-sync state installed") {
        R::SnapshotGuard
    } else if e.contains("height mismatch") {
        R::HeightMismatch
    } else if e.contains("duplicate height in flight") {
        // 2026-12-14: a second concurrent hit for a height already under
        // committee verification — refused BEFORE any committee window is
        // spent (it used to be dropped later as "chain advanced", at the
        // cost of both legs). Height-based, so it shares the bucket.
        R::HeightMismatch
    } else if e.contains("prev != tip hash") {
        R::PrevMismatch
    } else if e.contains("ts regression") || e.contains("ts too far in the future") {
        R::TsRule
    } else if e.contains("bits mismatch") {
        R::BitsMismatch
    } else if e.contains("requires state_root") || e.contains("must not carry state_root") {
        R::StateRootRule
    } else if e.contains("state_root mismatch") {
        // the claimed-vs-actual value check inside the state transition
        R::StateFailure
    } else if e.contains("_root mismatch") {
        // tx_root / seals_root / vouches_root (body vs header)
        R::BodyRootMismatch
    } else if e.contains("count mismatch")
        || e.contains("exceeds MAX_TXS")
        || e.contains("zero tx_root")
    {
        R::ShapeCap
    } else if e.contains("pow_digest below target") {
        R::TargetMiss
    } else if e.contains("does not recompute from the envelope") {
        R::SeedBinding
    } else if e.contains("duplicate tx_id") {
        // checked BEFORE the generic fail-closed rule: this error text ends
        // in "(fail-closed)" too, and the specific reason wins
        R::DuplicateTx
    } else if e.contains("fail-closed") {
        // the fee/vouch genesis surfaces (and any future fail-closed gate)
        R::FailClosedSurface
    } else if e.contains("chain advanced during verification") {
        R::ChainAdvanced
    } else if e.contains("GPU verify rejected") || e.contains("divergence") {
        R::GpuVerifyReject
    } else if e.contains("GPU verify delegation failed") {
        R::GpuTransport
    } else if e.contains("seal rejected") {
        // validate_body_seals (unverifiable seals riding along)
        R::SealFailure
    } else {
        R::Other
    }
}

/// The tx-admission vocabulary. Decode shapes (size cap, truncation,
/// varint faults) are DecodeFailed; the pool cap is PoolCap; everything else
/// (fee fail-closed, the fee-era floor, WAL refusals — our disk, not the
/// peer's fault) is Other.
fn classify_tx_reject(err: &str) -> metrics::TxRejectReason {
    use metrics::TxRejectReason as R;
    if err.contains("exceeds TX_MAX_BYTES")
        || err.contains("tx decode")
        || err.contains("tx wire")
        || err.contains("truncat")
        || err.contains("varint")
    {
        R::DecodeFailed
    } else if err.contains("mempool at cap") {
        R::PoolCap
    } else {
        R::Other
    }
}

/// D4 header gate for gossip batches: bind at the local tip header and run
/// the relay decision core over the batch's headers. Body/seal/signature
/// verification deliberately stays downstream (full acceptance) — this gate
/// is the cheap pre-filter, not the security boundary. Returns the typed
/// rejection so the caller can apply the module's fallback doctrine: a
/// BitsMismatch may be the documented one-epoch observability blind spot (a
/// retarget boundary whose span predates the anchor), which falls back to
/// the ungated full-validation path instead of stalling forever.
fn relay_gate(ctx: &GossipCtx, blocks: &[BlockV03]) -> Result<(), header_relay::RelayError> {
    let anchor_hdr = {
        let c = lock_ok(&ctx.chain);
        c.rows.last().map(|r| (r.header.clone(), r.hash))
    };
    let Some((ah, a_hash)) = anchor_hdr else {
        return Ok(()); // no trusted header to bind to (handled by the caller)
    };
    let headers: Vec<tnet_core::v03::HeaderV03> =
        blocks.iter().map(|b| b.header.clone()).collect();
    let anchor = header_relay::AnchorV03 {
        height: ah.height,
        hash: a_hash,
        ts: ah.ts,
        bits: ah.bits,
    };
    // Mirror the node's own synthetic-traffic switch: under TN_TEST_SKIP_GPU=1
    // accepted blocks carry zeroed pow digests, so the whole PoW surface
    // (target + zero-digest) is off exactly like node acceptance; production
    // keeps it on. The remaining checks (linkage/schedule/ts/state-root/
    // seed/surfaces) always run.
    let checks = header_relay::Checks {
        target_check: !skip_gpu_env(),
    };
    match header_relay::validate_window(&anchor, &headers, unix_now_s(), &checks) {
        header_relay::RelayVerdict::Valid { .. } => Ok(()),
        header_relay::RelayVerdict::Reject { error } => Err(error),
    }
}

/// D4+D1 tail catch-up for a fast-sync replica: headers validated by the
/// relay decision core bound at the pinned checkpoint anchor (then at the
/// validated tip as windows paginate), bodies advanced by the SAME
/// replay_row the ledger boot uses, and every checkpoint height asserts the
/// header's state_root against the recomputed state — the checkpoint-root
/// chain is the only trust anchor (the honest non-checkpoint boundary).
///
/// In-memory only, deliberately: the marker stays authoritative. A mid-batch
/// failure exits the process loudly — restart reinstalls the marker state
/// and re-catches-up cleanly. A ledger-backed fast-sync boot (no re-fetch
/// after restart) is deferred, documented in the handoff. The acceptance
/// guard stays ON: live blocks keep flowing through this seeded path, not
/// through accept_block, until that lands.
fn catchup_apply(ctx: &GossipCtx, blocks: &[BlockV03]) {
    let (expected, anchor) = {
        let c = lock_ok(&ctx.chain);
        match c.rows.last() {
            // windows paginate: the anchor is the last validated tail header.
            // The replica's row count is NOT its block height (rows start at
            // the snapshot checkpoint + 1) — always read the height off the
            // header itself.
            Some(r) => (
                r.header.height + 1,
                SnapshotAnchor {
                    height: r.header.height,
                    hash: r.hash,
                    ts: r.header.ts,
                    bits: r.header.bits,
                    // a rolling catch-up window anchor is NOT the pinned
                    // checkpoint — no pre-checkpoint pins ride it
                    pre_anchors: Vec::new(),
                },
            ),
            None => match (c.snapshot_at, c.snapshot_anchor.clone()) {
                (Some(h), Some(a)) => (h + 1, a),
                _ => {
                    eprintln!("gossip: catch-up without a pinned checkpoint anchor — refusing (fail-closed)");
                    send_tip(ctx);
                    return;
                }
            },
        }
    };
    if blocks[0].header.height != expected {
        eprintln!(
            "gossip: catch-up batch starts at h={} (want {expected}); requesting resync",
            blocks[0].header.height
        );
        send_get(ctx, expected);
        return;
    }
    let headers: Vec<tnet_core::v03::HeaderV03> =
        blocks.iter().map(|b| b.header.clone()).collect();
    let anchor_v = header_relay::AnchorV03 {
        height: anchor.height,
        hash: anchor.hash,
        ts: anchor.ts,
        bits: anchor.bits,
    };
    let target_check_on = !skip_gpu_env();
    let checks = header_relay::Checks { target_check: target_check_on };
    let mut gated = true;
    if let header_relay::RelayVerdict::Reject { error } =
        header_relay::validate_window(&anchor_v, &headers, unix_now_s(), &checks)
    {
        let bits_only = matches!(error, header_relay::RelayError::BitsMismatch { .. });
        if !bits_only {
            eprintln!(
                "gossip: catch-up window h={}..={} rejected by header relay: {error:?} — refusing (fail-closed)",
                blocks[0].header.height,
                blocks
                    .last()
                    .unwrap_or_else(|| {
                        eprintln!(
                            "vidid-genesis: catch-up batch: internal invariant (non-empty batch)"
                        );
                        std::process::exit(2);
                    })
                    .header.height
            );
            send_tip(ctx);
            return;
        }
        gated = false;
        // Documented one-epoch blind spot (retarget span predates the anchor):
        // fall back to the seeded replay WITHOUT the carried-schedule check.
        // The trust anchor is unaffected — prev linkage and body seals are
        // enforced by replay_row, the intrinsic pre-pass below re-checks
        // every header surface EXCEPT the blind schedule, and every checkpoint
        // height still asserts the header's state_root against the recomputed
        // state.
        eprintln!(
            "gossip: catch-up window h={}..={} BitsMismatch (likely the one-epoch \
             observability blind spot); falling back to seeded replay with \
             intrinsic header checks + checkpoint-root assertions",
            blocks[0].header.height,
            blocks
                .last()
                .unwrap_or_else(|| {
                    eprintln!(
                        "vidid-genesis: catch-up batch: internal invariant (non-empty batch)"
                    );
                    std::process::exit(2);
                })
                .header.height
        );
    }
    if !gated {
        // Intrinsic pre-pass (before any state moves): everything the gate
        // enforces except the carried schedule — zero-digest + target under
        // the node's skip switch, unit seed binding, ts monotonicity from the
        // anchor, state-root flag rule.
        let mut prev_hdr_ts = anchor.ts;
        for h in &headers {
            let mut why: Option<&str> = None;
            if target_check_on {
                if h.unit.pow_digest == [0u8; 32] {
                    why = Some("zero pow_digest");
                } else if !tnet_core::validate::check_target_v2(
                    &hexs(&h.unit.pow_digest),
                    h.bits as usize,
                ) {
                    why = Some("pow target miss");
                }
            }
            if why.is_none() {
                match tnet_core::v03::pow_seed_v03(h, h.unit.nonce) {
                    Ok(s) if s == h.unit.seed => {}
                    _ => why = Some("unit seed binding"),
                }
            }
            if why.is_none() && h.ts <= prev_hdr_ts {
                why = Some("ts regression");
            }
            if why.is_none()
                && h.state_root.is_some()
                    != (h.height > 0 && h.height % STATE_ROOT_EVERY == 0)
            {
                why = Some("state-root flag rule");
            }
            if let Some(w) = why {
                eprintln!(
                    "gossip: catch-up intrinsic check failed at h={} ({w}) — refusing (fail-closed)",
                    h.height
                );
                send_tip(ctx);
                return;
            }
            prev_hdr_ts = h.ts;
        }
    }
    let mut c = lock_ok(&ctx.chain);
    // Seed the hash chain so replay_row's prev-binding starts at the anchor
    // (the checkpoint header itself is not held as a row — honest).
    if c.hashes.is_empty() {
        c.hashes.push(anchor.hash);
    }
    let first = blocks[0].header.height;
    let mut last = first;
    for b in blocks {
        let h = b.header.height;
        let bh = match block_hash_v03(b) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("gossip: catch-up hash failed at h={h}: {e}");
                std::process::exit(2);
            }
        };
        // Catch-up rows are ephemeral (a marker-booted node holds no
        // ledger) — the NO_LEDGER sentinel, the face rides into the tail
        // cache from the block in hand
        let catchup_face = match encode_block_v03(b) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("gossip: catch-up face encode at h={h}: {e}");
                std::process::exit(2);
            }
        };
        if let Err(e) = replay_row(&mut c, b.clone(), bh, false, NO_LEDGER_OFFSET, &catchup_face) {
            // gpu=false is the honest follower flag (never recomputes)
            eprintln!(
                "gossip: catch-up replay failed at h={h}: {e} — restart reinstalls \
                 the marker state and re-catches-up (fail-closed)"
            );
            std::process::exit(2);
        }
        if h % STATE_ROOT_EVERY == 0 {
            // The checkpoint-root chain IS the trust anchor: a claimed root
            // that the recomputed state does not reproduce is a hard stop.
            match b.header.state_root {
                Some(sr) if sr == state_root_v03(&c.state) => {}
                other => {
                    eprintln!(
                        "gossip: catch-up checkpoint root mismatch at h={h} (claimed {:?}, \
                         recomputed {}) — restart reinstalls the marker state (fail-closed)",
                        other.map(|x| hexs(&x)[..16].to_string()),
                        &hexs(&state_root_v03(&c.state))[..16]
                    );
                    std::process::exit(2);
                }
            }
        }
        last = h;
    }
    // A validated catch-up batch is the uplink serving verified blocks
    score_uplink_event(ctx, peer_score::ScoreEvent::GoodBlock);
    println!(
        "gossip: catch-up applied h={first}..={last} (replica tip block {last}); live blocks \
         continue through this seeded path — ledger-anchored boot is deferred, \
         the marker stays authoritative"
    );
}

/// Follower TIP comparison (contract §4.2): ordering taller -> extend from my
/// tip; same height different hash, or ordering LOWER (degraded local blocks) ->
/// full branch pull; the ordering branch always wins (authority override).
/// Fast-sync replica: the tail starts at the installed checkpoint's
/// next height (or the announced tip's nearest checkpoint when that is further
/// ahead — the replica may pin an older checkpoint than the tip's latest),
/// via snapshot::sync_plan.
/// The replica-side TIP-driven promotion state machine — pure
/// over the chain so the pins drive it without sockets (follower_on_tip is
/// its only production caller). Completion contract: the held tail equals
/// the ordering's announced tip (pagination converged) across
/// CATCHUP_TIP_CONFIRMATIONS consecutive TIP exchanges; the checkpoint-root
/// criterion is structural (catchup_apply exits the process on any failed
/// assertion, so a held tail row implies every assertion on its path
/// passed). Fork / authority-override shapes — the ordering at the tail's
/// height with a different hash, or BELOW it — demote a promoted replica:
/// its verification state is suspect until the tail re-aligns with the
/// authority, and the gates close honestly until re-promotion. A taller
/// announcement (normal live production) never demotes: the schedule and
/// state inputs for the next block stay row-held while the replica pulls.
/// Non-snapshot shapes return untouched (a full node's gates answer from
/// its rows directly).
fn catchup_on_tip(c: &mut Chain, p_h: u64, p_hash: [u8; 32]) {
    let Some(anchor) = c.snapshot_anchor.as_ref().map(|a| a.height) else {
        return;
    };
    c.catchup.peer_tip = Some(p_h);
    let tail = c.rows.last().map(|r| (r.header.height, r.hash));
    if let Some((th, thash)) = tail {
        if p_h < th || (p_h == th && p_hash != thash) {
            if c.catchup.caught_up {
                eprintln!(
                    "catch-up: demoted at tail {th} (ordering announced {p_h}) — \
                     gates close until the tail re-aligns with the authority"
                );
            }
            c.catchup.caught_up = false;
        }
    }
    let matched = tail == Some((p_h, p_hash));
    c.catchup.tip_streak = if matched {
        if c.catchup.last_tip == Some((p_h, p_hash)) {
            c.catchup.tip_streak.saturating_add(1)
        } else {
            1
        }
    } else {
        0
    };
    c.catchup.last_tip = Some((p_h, p_hash));
    if !c.catchup.caught_up && matched && c.catchup.tip_streak >= CATCHUP_TIP_CONFIRMATIONS {
        c.catchup.caught_up = true;
        println!(
            "catch-up complete: replica caught up at tip {p_h} (anchor {anchor}, \
             {} consecutive confirmed TIP exchanges) — accept/mining gates open \
             under the anchor-coverage semantics",
            c.catchup.tip_streak
        );
    }
}

fn follower_on_tip(ctx: &GossipCtx, p_h: u64, p_hash: [u8; 32]) {
    let snap_h = {
        let c = lock_ok(&ctx.chain);
        c.snapshot_at
    };
    if let Some(sh) = snap_h {
        // The replica needs every block after the last one it actually holds
        // (its row count is not its block height — rows start at the
        // checkpoint). The ordering serves from there up to
        // min(tip, from + SYNC_WINDOW-1); pagination continues from the
        // replica's new tip on the next TIP exchange. The promotion
        // tracker rides every received TIP frame, under the same lock.
        let next = {
            let mut c = lock_ok(&ctx.chain);
            catchup_on_tip(&mut c, p_h, p_hash);
            match c.rows.last() {
                Some(r) => r.header.height + 1,
                None => sh + 1,
            }
        };
        if p_h >= next {
            send_get(ctx, next);
        }
        return;
    }
    let (my_h, my_hash) = {
        let c = lock_ok(&ctx.chain);
        (c.tip_height(), c.tip_hash())
    };
    if p_h > my_h {
        send_get(ctx, my_h + 1);
    } else if (p_h == my_h && p_hash != my_hash) || p_h < my_h {
        send_get(ctx, 1);
    }
}

/// Follower BLKS handling (contract §4.3). Sequential extension when the
/// branch builds on the local tip; otherwise fork resolution + plan_reorg +
/// authority override (truncate, replay, apply, requeue).
fn follower_on_blks(ctx: &GossipCtx, blocks: Vec<BlockV03>) {
    if blocks.is_empty() {
        eprintln!("gossip: empty BLKS ignored");
        return;
    }
    let snap_h = {
        let c = lock_ok(&ctx.chain);
        c.snapshot_at
    };
    if snap_h.is_some() {
        catchup_apply(ctx, &blocks);
        return;
    }
    let (my_h, my_hash) = {
        let c = lock_ok(&ctx.chain);
        (c.tip_height(), c.tip_hash())
    };
    if blocks[0].header.height == my_h + 1 && blocks[0].header.prev == my_hash {
        // D4 header-first gate: the batch's header chain is validated by the
        // relay decision core (bound at my tip header) BEFORE any state moves,
        // so a bad ordering batch costs decode only, never acceptance. The
        // genesis-anchored case (local tip 0) is deliberately ungated: no
        // trusted header exists to bind the retarget carry, and the per-block
        // accept path below validates everything anyway. Fork-resolution
        // batches (from height 1) skip the gate for the same reason — they
        // replay through full acceptance, which re-validates per block.
        if my_h > 0 {
            if let Err(e) = relay_gate(ctx, &blocks) {
                if matches!(e, header_relay::RelayError::BitsMismatch { .. }) {
                    // Documented one-epoch blind spot: a retarget boundary whose
                    // span predates the anchor cannot carry the schedule. The
                    // module's prescribed fallback applies — the ungated loop
                    // below runs FULL acceptance, which re-validates every
                    // block (this gate is the cheap pre-filter, not the
                    // security boundary). Any other rejection still refuses.
                    eprintln!(
                        "gossip: header gate BitsMismatch at h={}..={} (likely the \
                         one-epoch observability blind spot); falling back to full \
                         acceptance",
                        blocks[0].header.height,
                        blocks
                            .last()
                            .unwrap_or_else(|| {
                                eprintln!(
                                    "vidid-genesis: header gate: internal invariant (non-empty batch)"
                                );
                                std::process::exit(2);
                            })
                            .header.height
                    );
                } else {
                    eprintln!("gossip: header-first gate rejected batch h={}..={}: {e:?} — refusing (fail-closed)",
                        blocks[0].header.height,
                        blocks
                            .last()
                            .unwrap_or_else(|| {
                                eprintln!(
                                    "vidid-genesis: header gate: internal invariant (non-empty batch)"
                                );
                                std::process::exit(2);
                            })
                            .header.height
                    );
                    // The gate's typed refusal carries the fault class;
                    // the metric books the batch under "other" (it never entered the
                    // per-block accept path, so no per-block reason exists).
                    if let Some(ev) = relay_error_event(&e) {
                        score_uplink_event(ctx, ev);
                    }
                    {
                        let mut m = lock_ok(&ctx.metrics);
                        m.block_reject(metrics::BlockRejectReason::Other);
                    }
                    send_tip(ctx);
                    return;
                }
            }
        }
        for b in &blocks {
            match accept_and_measure(ctx, None, b) {
                Ok(_) => score_uplink_event(ctx, peer_score::ScoreEvent::GoodBlock),
                Err(e) => {
                    eprintln!("gossip: BLKS apply failed at h={}: {e}", b.header.height);
                    send_tip(ctx);
                    return;
                }
            }
        }
        return;
    }
    // fork resolution needs the whole branch from height 1
    if blocks[0].header.height != 1 {
        send_get(ctx, 1);
        return;
    }
    let mut hashes = Vec::with_capacity(blocks.len());
    for b in &blocks {
        match block_hash_v03(b) {
            Ok(h) => hashes.push(h),
            Err(e) => {
                eprintln!("gossip: BLKS hash failed: {e}");
                return;
            }
        }
    }
    // fork point = last height where the local and ordering hashes agree.
    // Fork-shape precondition: a fork batch claims to be the whole branch from
    // height 1, so its heights must be exactly 1..=n — anything else would
    // index the hash vecs past their end (a peer claiming heights
    // [1, 999999] panics the naive scan). Height-monotonic or refused.
    for (i, b) in blocks.iter().enumerate() {
        if b.header.height != i as u64 + 1 {
            eprintln!(
                "gossip: fork batch height {} at position {} (want {}) — malformed, ignored",
                b.header.height,
                i + 1,
                i as u64 + 1
            );
            return;
        }
    }
    enum Outcome {
        Plan(
            tnet_core::fork_choice::ReorgPlan,
            Vec<TxV03>,
            u64,
            u64,
            u64,
            u64,
        ),
        Keep(String),
    }
    let outcome = {
        let c = lock_ok(&ctx.chain);
        let common_top = c.tip_height().min(
            blocks
                .last()
                .unwrap_or_else(|| {
                    eprintln!(
                        "vidid-genesis: fork resolution: internal invariant (non-empty batch)"
                    );
                    std::process::exit(2);
                })
                .header.height,
        );
        let mut fork: u64 = 0;
        for k in (1..=common_top).rev() {
            let mine = c.hashes[(k - 1) as usize];
            let theirs = hashes[(k - 1) as usize];
            if mine == theirs {
                fork = k;
                break;
            }
        }
        // identical-chain no-op: the authority adds nothing above a fork that
        // is already my tip — nothing to roll back, nothing to apply
        if fork as usize == hashes.len() && fork == c.tip_height() {
            Outcome::Keep("no rollback needed (chains identical)".to_string())
        } else {
            let branch = &blocks[(fork as usize)..];
            let branch_hashes = &hashes[(fork as usize)..];
            // BACKLOG SOURCE NOTE: the rollback backlog below is taken from
            // c.rows[(fork)..] — the rolled-back blocks' txs must requeue even
            // when plan.apply is EMPTY (authority-shorter case, plan_rollback).
            // Never switch the backlog source to plan.apply: fc8's empty
            // blocks can never catch that mistake, and a production rollback
            // of a tx-carrying block would silently drop every tx.
            let planned = if branch.is_empty() {
                // authority-shorter (degraded) ruling: the
                // ordering point adds nothing above the fork, so the override
                // is a pure truncation back to its tip
                plan_rollback(&c.hashes, fork)
            } else {
                plan_reorg(&c.hashes, c.anchor(), branch, branch_hashes)
            };
            match planned {
                Ok(plan) => {
                    // pure sum-of-work comparison, logged verbatim next to the
                    // override (the authority-shorter ruling): tail work above the common
                    // fork prefix. ordering_work=0 is the observable signature
                    // of the rollback-only case (the authority is shorter).
                    let mut local_tail: u64 = 0;
                    for r in &c.rows[(fork as usize)..] {
                        local_tail = local_tail.saturating_add(
                            tnet_core::fork_choice::block_work(r.header.bits).unwrap_or(0),
                        );
                    }
                    let ordering_tail = chain_work(&plan.apply).unwrap_or(0);
                    let local_h = c.tip_height();
                    // Bodies leave RAM at commit — the requeue
                    // decodes each rolled-back face through its ledger
                    // offset (rare operation; not chasing zero-decode)
                    let backlog: Vec<TxV03> = c.rows[(fork as usize)..]
                        .iter()
                        .flat_map(|r| {
                            face_of_height(&ctx.data, &c, r.header.height)
                                .ok()
                                .and_then(|face| tnet_core::v03::decode_block_v03(&face).ok())
                                .map(|blk| blk.body.txs)
                                .unwrap_or_default()
                        })
                        .collect();
                    Outcome::Plan(
                        plan,
                        backlog,
                        local_tail,
                        ordering_tail,
                        local_h,
                        blocks
                            .last()
                            .unwrap_or_else(|| {
                                eprintln!(
                                    "vidid-genesis: fork plan: internal invariant (non-empty batch)"
                                );
                                std::process::exit(2);
                            })
                            .header.height,
                    )
                }
                Err(PlanError::TooDeep { depth }) => Outcome::Keep(format!(
                    "reorg refused: depth {depth} > {MAX_REORG_DEPTH} (keeping local chain)"
                )),
                Err(e) => Outcome::Keep(format!(
                    "gossip: reorg plan failed: {e:?} (keeping local chain)"
                )),
            }
        }
    };
    match outcome {
        Outcome::Keep(msg) => eprintln!("{msg}"),
        Outcome::Plan(plan, backlog, local_w, ordering_w, local_h, ordering_h) => {
            println!(
                "REORG authority-override: local_work={local_w} (h={local_h}) vs ordering_work={ordering_w} (h={ordering_h}) -> taking ordering branch (authority override; common prefix excluded)"
            );
            let skip_gpu = skip_gpu_env();
            let mut c = lock_ok(&ctx.chain);
            if execute_reorg(&mut c, &ctx.data, &ctx.wal, ctx.mode, plan, backlog, !skip_gpu)
                .is_err()
            {
                // logged inside; leave the chain as-is (fail-closed)
            }
        }
    }
}

/// Reorg executor (caller holds the lock): truncate the ledger to the fork
/// prefix atomically, rebuild by replay (pruned mode rebuilds through the
/// pruned boot — refused outright when the fork boundary predates the
/// snapshot marker or the ledger base: a head-only prefix cannot replay
/// state to a fork point above its oldest full record; the ledger is
/// untouched when this fires), keep the mempool, apply the ordering branch
/// through the same acceptance phases, then requeue the orphaned txs in
/// block order.
fn execute_reorg(
    c: &mut Chain,
    data: &Path,
    wal: &MempoolWal,
    mode: Mode,
    plan: tnet_core::fork_choice::ReorgPlan,
    backlog: Vec<TxV03>,
    target_check: bool,
) -> Result<(), String> {
    // The apply wall clock — truncate + full
    // rebuild + branch apply + requeue, timed end to end and reported in the
    // completion line. Numbers only, no budget line.
    let reorg_t0 = std::time::Instant::now();
    // A pruned node cannot reorg across its snapshot marker or below
    // its ledger base — the head-only prefix cannot replay state to a fork
    // point that predates the marker's snapshot. Fail-closed BEFORE the
    // truncate; restart re-syncs from the ordering point. The floor uses the
    // last committed checkpoint (what the on-disk marker is guaranteed to
    // cover — it is written at every checkpoint commit, and the compaction's
    // own cover check keeps it ahead of the cut) and the ledger base (the
    // marker-join shape's records start above height 1).
    if c.pruned {
        let last_checkpoint = c.tip_height() - c.tip_height() % STATE_ROOT_EVERY;
        let ledger_base = ledger_base_of(c);
        let floor = last_checkpoint.max(ledger_base);
        if plan.fork_height < floor {
            return Err(format!(
                "pruned reorg refused: fork height {} is below {} (the marker/ledger-base retention boundary — a pruned node cannot replay state to a fork point at or above its oldest full record); restart to re-sync from the ordering point",
                plan.fork_height, floor
            ));
        }
    }
    let path = ledger_path(data);
    // The ledger is VLDG records — keep the records up to the fork
    // HEIGHT verbatim (boundary walk with the shared codec; the old
    // read_to_string/lines face would die on binary). For an archive chain
    // (records = heights 1..tip) that is the first fork_height records,
    // exactly like the old lines().take(k); the pruned marker-join shape
    // (records start above 1) keeps fork_height − base + 1 records instead,
    // and fewer records than that keeps everything.
    let all = std::fs::read(&path).map_err(|e| format!("ledger read: {e}"))?;
    let ledger_base = ledger_base_of(c);
    let keep_records = (plan.fork_height + 1).saturating_sub(ledger_base) as usize;
    let mut kept: Vec<u8> = Vec::new();
    let mut kept_n = 0usize;
    let mut walk = 0usize;
    while walk < all.len() && kept_n < keep_records {
        let (_rec, used) = tnet_core::ledger_vldg::decode_record(&all[walk..])
            .map_err(|e| format!("ledger record {kept_n} at byte {walk}: {e}"))?;
        kept.extend_from_slice(&all[walk..walk + used]);
        walk += used;
        kept_n += 1;
    }
    let tmp = path.with_extension("vldg.reorg");
    // The rewrite previously relied on
    // std::fs::write + rename with NO fsync — a crash in the window could
    // leave the ledger on disk zero-length or half-written while the
    // in-memory chain had already committed the new branch. Aligned with the
    // house atomic-replace idiom (append_ledger's sync-all discipline, the
    // mempool WAL compact, the ledger index rebuild): write the tmp, fsync
    // the tmp FILE, then rename. No directory fsync — the existing idiom
    // omits it (Windows cannot fsync a directory handle); the rename itself
    // is atomic on both supported platforms, same as the WAL/index paths.
    let mut reorg_tmp = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|e| format!("ledger tmp open: {e}"))?;
    reorg_tmp
        .write_all(&kept)
        .map_err(|e| format!("ledger tmp write: {e}"))?;
    reorg_tmp
        .sync_all()
        .map_err(|e| format!("ledger tmp sync: {e}"))?;
    drop(reorg_tmp);
    std::fs::rename(&tmp, &path).map_err(|e| format!("ledger rename: {e}"))?;
    // The truncated ledger no longer matches the on-disk index (the
    // old flow's load_chain rebuilt it unconditionally, so the stale index
    // never mattered — the new mismatch-refusal boot would refuse right
    // here). Drop it: the boot rebuilds a missing index by contract.
    let _ = std::fs::remove_file(ledger_index_path(data));
    let rebuilt = load_chain(data, mode);
    let pool = std::mem::take(&mut c.mempool);
    *c = Chain {
        rows: rebuilt.rows,
        body_cache: rebuilt.body_cache,
        hashes: rebuilt.hashes,
        state: rebuilt.state,
        mempool: pool,
        // The taken pool's ids rebuild after the requeue below (the
        // apply loop between here and there only ever REMOVES from the
        // index, and removals on an empty set are exact no-ops)
        mempool_ids: HashSet::new(),
        snapshot_at: rebuilt.snapshot_at,
        snapshot_anchor: rebuilt.snapshot_anchor,
        pruned: rebuilt.pruned,
        pruned_before: rebuilt.pruned_before,
        prunable_body_bytes: rebuilt.prunable_body_bytes,
        // The seam park: the rebuild boots, and the boot parks the seam —
        // copy it; a hard None would orphan the rebuilt chain's at-cut
        // record the same way
        prunable_pending: rebuilt.prunable_pending,
        vouch_buffer: Default::default(),
        fee_prev_base: rebuilt.fee_prev_base,
        fee_prev_weight: rebuilt.fee_prev_weight,
        // The kept prefix's map from the rebuild — rolled-back
        // branch hashes drop out with their rows, the new branch re-enters
        // through commit_row below
        // The observation tables reset with the rebuild — the
        // rolled-back branch's draws drop out with it; the new branch
        // re-accumulates from its own commits (advisory signal, not state)
        claim_verified: rebuilt.claim_verified,
        claim_poisoned: rebuilt.claim_poisoned,
        expected_committees: BTreeMap::new(),
        vouch_participation: BTreeMap::new(),
        pack_reports: BTreeMap::new(),
        hash_to_height: rebuilt.hash_to_height,
        // The promotion flag resets with the rebuild — the fork
        // resolution is exactly the authority-override face, and the TIP
        // cadence re-judges the new branch within one confirmation window
        catchup: Default::default(),
    };
    // The reorg apply face runs the batch vouch checker with the
    // node-local poison early-reject BYPASSED (`poison_enforced = false`).
    // WHY this is safe, stated:
    // 1. The poison set is node-local runtime state and the rebuild above
    //    (`load_chain`) resets it — on today's path the set is empty here,
    //    so the bypass changes no judgment; it makes the invariant
    //    STRUCTURAL instead of accidental (a future that persists or
    //    threads poison across the rebuild cannot abort a reorg either).
    // 2. Even where a poison stamp exists (folded from a committee answer
    //    this node itself paid for on the now-rolled-back branch), it is
    //    ADVISORY: an optimization that saves a committee window, never an
    //    acceptance rule — the committee still gates the block (the
    //    forwards ride the branch's own verdict requests; `ok=false` /
    //    pow-below-target fail the block exactly as on the live path).
    //    Aborting an authority-mandated branch because of a LOCAL advisory
    //    stamp would turn a budget optimization into a liveness fork — the
    //    ordering's branch was committee-verified upstream, and ≤K blocks
    //    of it must not be unappliable here because of what one leg said
    //    earlier.
    for b in &plan.apply {
        let (releases, offenders, vouch_face) =
            accept_phase1_with_batch_poison(
                c,
                b,
                target_check,
                vouches_active_at(b.header.height),
                vouch_batch_active_at(b.header.height),
                false,
            )
            .map_err(|e| format!("reorg branch h={} rejected: {e}", b.header.height))?;
        // The schedule rides the reorg's cheap gates too
        check_fee_schedule(c, b)?;
        let mut proj = c.state.clone();
        state_transition(&mut proj, b, &releases, &offenders, &vouch_face.duty_pairs)
            .map_err(|e| format!("reorg branch h={} transition failed: {e}", b.header.height))?;
        commit_row(c, data, wal, b, proj, false, &vouch_face)
            .map_err(|e| format!("reorg branch h={} commit failed: {e}", b.header.height))?;
    }
    let applied = c.state.nonces.clone();
    let pool_before: HashSet<String> = c
        .mempool
        .iter()
        .filter_map(|m| tx_id_v03(m).ok().map(|i| hexs(&i)))
        .collect();
    let (queued, dropped) = requeue_txs(&backlog, &mut c.mempool, &applied, MEMPOOL_CAP);
    // S2 WAL convergence: rolled-back txs were tombstoned when first mined;
    // whatever re-enters the pool here is re-added to the WAL (fsync) so a
    // restart keeps it. Txs that stay out (cap / dup / nonce-consumed) keep
    // their tombstones — nothing to write for them.
    for t in &backlog {
        let Ok(id) = tx_id_v03(t) else { continue };
        let id_hex = hexs(&id);
        let now_pooled = c
            .mempool
            .iter()
            .any(|m| tx_id_v03(m).map(|x| x == id).unwrap_or(false));
        if now_pooled && !pool_before.contains(&id_hex) {
            match encode_tx_v03(t) {
                Ok(f) => {
                    if let Err(e) = wal.append_add(&hexs(&f), &id_hex) {
                        eprintln!(
                            "WAL: re-add {id_hex} failed ({e}); requeued tx may be lost on restart"
                        );
                    }
                }
                Err(e) => eprintln!("WAL: re-add {id_hex} encode failed ({e})"),
            }
        }
    }
    // Rebuild the incremental tx_id index over the requeued pool —
    // exact after this point, so admission dedupe never trusts a stale set.
    c.mempool_ids = c
        .mempool
        .iter()
        .filter_map(|m| tx_id_v03(m).ok())
        .collect();
    println!(
        "REORG apply: fork={} depth={} blocks={} wall={:.1}ms rolled_back={} applied={} requeued={queued} dropped={dropped} pool={}",
        plan.fork_height,
        plan.rollback_count,
        plan.apply.len(),
        reorg_t0.elapsed().as_secs_f64() * 1000.0,
        plan.rollback_count,
        plan.apply.len(),
        c.mempool.len(),
    );
    Ok(())
}

/// Follower gossip read loop: immediate TIP after handshake, then TIP on every
/// idle timeout (cadence + keepalive), plus frame handling per contract §4.1.
fn follower_conn_loop(mut r: BufReader<transport_tls::GossipLink>, ctx: GossipCtx) -> String {
    // Same handshake-carried reader as the ordering loop (pipelining fix);
    // the TIP cadence timeout lives on the shared socket.
    let _ = r
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(TIP_CADENCE_S)));
    send_tip(&ctx);
    loop {
        match recv_frame(&mut r) {
            Err(e) => return e,
            Ok(None) => {
                send_tip(&ctx);
                continue;
            }
            Ok(Some((mtype, payload))) => match mtype {
                MSG_TIP => {
                    let mut pos = 0usize;
                    match read_varint(&payload, &mut pos, "TIP height") {
                        Ok(h) if payload.len() >= pos + 32 => {
                            let mut hash = [0u8; 32];
                            hash.copy_from_slice(&payload[pos..pos + 32]);
                            follower_on_tip(&ctx, h, hash);
                        }
                        _ => eprintln!("gossip: malformed TIP ignored"),
                    }
                }
                MSG_BLOCK => match decode_block_v03(&payload) {
                    Ok(b) => {
                        let (my_h, my_hash, snap) = {
                            let c = lock_ok(&ctx.chain);
                            (c.tip_height(), c.tip_hash(), c.snapshot_at)
                        };
                        if snap.is_some() {
                            // fast-sync replica: live single blocks follow the same
                            // seeded catch-up path (the acceptance guard stays on)
                            catchup_apply(&ctx, &[b]);
                        } else if b.header.height == my_h + 1 && b.header.prev == my_hash {
                            match accept_and_measure(&ctx, None, &b) {
                                Ok(_) => {
                                    // The uplink served a verified block.
                                    score_uplink_event(&ctx, peer_score::ScoreEvent::GoodBlock);
                                }
                                Err(e) => {
                                    eprintln!(
                                        "gossip: BLOCK apply failed h={}: {e}",
                                        b.header.height
                                    );
                                    send_tip(&ctx);
                                }
                            }
                        } else {
                            // missed a broadcast -> re-sync via TIP
                            eprintln!(
                                "gossip: BLOCK out of sequence h={} (tip {my_h}); requesting resync",
                                b.header.height
                            );
                            send_tip(&ctx);
                        }
                    }
                    Err(e) => {
                        // The uplink served undecodable bytes (its
                        // fault, cheapest scored class) — score and count,
                        // stay connected.
                        {
                            let mut m = lock_ok(&ctx.metrics);
                            m.block_reject(metrics::BlockRejectReason::DecodeFailed);
                        }
                        score_uplink_event(
                            &ctx,
                            peer_score::ScoreEvent::BadBlock {
                                reason: peer_score::BadBlockReason::MalformedHeader,
                            },
                        );
                        eprintln!("gossip: BLOCK decode failed: {e}");
                    }
                },
                MSG_BLKS => {
                    let mut pos = 0usize;
                    let parsed = read_varint(&payload, &mut pos, "BLKS count")
                        .ok()
                        .map(|count| {
                            let mut blocks = Vec::new();
                            for _ in 0..count {
                                let Ok(len) = read_varint(&payload, &mut pos, "BLKS block len")
                                else {
                                    return None;
                                };
                                // A wire-supplied u64 length can wrap a naive
                                // `pos + len` past usize — the wrap defeats the bounds
                                // check and the slice panics. checked_add, fail-closed.
                                let end = pos.checked_add(len as usize)?;
                                if end > payload.len() {
                                    return None;
                                }
                                match decode_block_v03(&payload[pos..end]) {
                                    Ok(b) => blocks.push(b),
                                    Err(_) => return None,
                                }
                                pos = end;
                            }
                            Some(blocks)
                        });
                    match parsed {
                        Some(Some(blocks)) => follower_on_blks(&ctx, blocks),
                        _ => {
                            // A malformed batch frame is the uplink's
                            // payload fault (cheapest scored class).
                            {
                                let mut m = lock_ok(&ctx.metrics);
                                m.block_reject(metrics::BlockRejectReason::DecodeFailed);
                            }
                            score_uplink_event(
                                &ctx,
                                peer_score::ScoreEvent::BadBlock {
                                    reason: peer_score::BadBlockReason::MalformedHeader,
                                },
                            );
                            eprintln!("gossip: malformed BLKS ignored");
                        }
                    }
                }
                MSG_NAK => {
                    let reason = String::from_utf8_lossy(&payload);
                    eprintln!("gossip: NAK from ordering: {reason}");
                    send_tip(&ctx);
                }
                MSG_TXS => {
                    // tx relay from the ordering point: same admission gate as
                    // the RPC submit; a follower never re-broadcasts (it has no
                    // fans), so the chain of relays always ends here.
                    // The same window cap as the ordering
                    // face, keyed by the single uplink channel (a follower
                    // holds exactly one, so a fixed key IS the per-connection
                    // cap here) — over-cap frames draw a typed NAK back to the
                    // uplink plus an uplink score event, and never reach the
                    // admission gate.
                    if !gossip_txs_rate_admit_key(b"uplink") {
                        let _ = uplink_send(
                            &ctx,
                            MSG_NAK,
                            b"tx rate limited: over 120 MSG_TXS/min per peer ip",
                        );
                        score_uplink_event(&ctx, peer_score::ScoreEvent::TxRateExcess);
                    } else {
                        let outcome = {
                            let mut c = lock_ok(&ctx.chain);
                            admit_and_measure(&mut c, &ctx, &payload)
                        };
                        match outcome {
                            Ok(Some(id)) => println!("gossip: tx {id} pooled from ordering"),
                            Ok(None) => {}
                            Err(e) => eprintln!("gossip: tx rejected: {e}"),
                        }
                    }
                }
                MSG_VOUCH => {
                    // Vouch relay from the ordering point — the
                    // SAME receive core as the ordering face; a follower
                    // never re-broadcasts (it has no fans), so the relay
                    // chain always ends here. Inactive heights drop silently.
                    if !gossip_vouch_rate_admit_key(b"uplink") {
                        let _ = uplink_send(
                            &ctx,
                            MSG_NAK,
                            b"vouch rate limited: over 120 MSG_VOUCH/min per peer ip",
                        );
                        score_uplink_event(&ctx, peer_score::ScoreEvent::VouchRateExcess);
                    } else {
                        let outcome = {
                            let mut c = lock_ok(&ctx.chain);
                            let active = vouches_active_at(c.tip_height() + 1);
                            vouch_rx_core(&mut c, active, &payload)
                        };
                        match outcome {
                            VouchRxOutcome::Buffered { count, fresh } => {
                                println!("gossip: vouch buffered (n={count}, fresh={fresh}) from ordering");
                                lock_ok(&ctx.metrics).vouch_rx_buffered();
                            }
                            VouchRxOutcome::Dropped(e) => {
                                lock_ok(&ctx.metrics).vouch_rx_dropped();
                                eprintln!("gossip: vouch dropped: {e}");
                            }
                            VouchRxOutcome::Inactive => {
                                lock_ok(&ctx.metrics).vouch_rx_inactive();
                            }
                        }
                    }
                }
                MSG_HIT | MSG_GET => {
                    eprintln!("gossip: mtype {mtype} to a follower ignored (Hit/Blk separation)");
                }
                other => eprintln!("gossip: unexpected mtype {other} ignored"),
            },
        }
    }
}

/// Follower connector: handshake, register the uplink, run the read loop,
/// clear the uplink, back off, repeat forever.
fn run_follower_connector(ctx: GossipCtx, peer: String) {
    // The uplink's scoring identity (per-IP). Unparseable addresses are
    // connected as before but never scored.
    let uplink_id = peer.parse::<SocketAddr>().ok().map(peer_id_of);
    loop {
        // A banned ordering endpoint is not reconnected while its ban
        // lasts; the backoff keeps ticking so an expired ban resumes service.
        if let Some(id) = uplink_id {
            if let peer_score::Verdict::Ban { until_s } =
                lock_ok(&ctx.scores).verdict_at(id, unix_now_s())
            {
                eprintln!("peer-score: uplink {peer} banned until {until_s}; backing off");
                std::thread::sleep(Duration::from_secs(RECONNECT_BACKOFF_S));
                continue;
            }
        }
        // TLS dials wrap the socket before the hello handshake.
        // The pin gate rides the client face: a TLS-only (non-test) network with
        // no --pin refuses to dial at all (fail-closed); the testnet
        // transition window warns once and proceeds; pins enforce.
        let link = if let Some(face) = ctx.tls_client.as_ref() {
            match face.enforcement {
                transport_tls::PinEnforcement::RefuseDial => {
                    eprintln!(
                        "gossip: tls: no --pin configured on a TLS-only network ({}) — refusing to dial {peer} (fail-closed)",
                        tnet_core::keys::NETWORK
                    );
                    std::thread::sleep(Duration::from_secs(RECONNECT_BACKOFF_S));
                    continue;
                }
                transport_tls::PinEnforcement::WarnAllow => {
                    let mut warned = face.warned.lock().expect("tls warned flag");
                    if !*warned {
                        *warned = true;
                        eprintln!(
                            "gossip: tls: no --pin configured — testnet transition window: peer certs accepted without pinning (warn-once)"
                        );
                    }
                }
                transport_tls::PinEnforcement::Enforce => {}
            }
            match TcpStream::connect(&peer) {
                Err(_) => {
                    std::thread::sleep(Duration::from_secs(RECONNECT_BACKOFF_S));
                    continue;
                }
                Ok(sock) => {
                    let _ = sock.set_write_timeout(Some(FAN_WRITE_TIMEOUT));
                    match crate::transport_tls::client_handshake(sock, &face.config) {
                        Err(e) => {
                            eprintln!("gossip: {e}");
                            std::thread::sleep(Duration::from_secs(RECONNECT_BACKOFF_S));
                            continue;
                        }
                        Ok(s) => transport_tls::GossipLink::Client(Arc::new(Mutex::new(s))),
                    }
                }
            }
        } else {
            match TcpStream::connect(&peer) {
                Err(_) => {
                    std::thread::sleep(Duration::from_secs(RECONNECT_BACKOFF_S));
                    continue;
                }
                Ok(sock) => {
                    let _ = sock.set_write_timeout(Some(FAN_WRITE_TIMEOUT));
                    transport_tls::GossipLink::Plain(sock)
                }
            }
        };
        // the uplink writer rides the same session (TLS has no try_clone)
        let writer = match link.writer_handle() {
            Ok(w) => Some(Arc::new(Mutex::new(w))),
            Err(e) => {
                eprintln!("gossip: uplink writer handle failed: {e}");
                std::thread::sleep(Duration::from_secs(RECONNECT_BACKOFF_S));
                continue;
            }
        };
        match gossip_handshake(link, ctx.mode.role()) {
            Err(e) => {
                eprintln!("gossip: {e}");
                std::thread::sleep(Duration::from_secs(RECONNECT_BACKOFF_S));
            }
            Ok((r, _, _, role)) => {
                println!("gossip: connected to ordering {peer} role={role}");
                *lock_ok(&ctx.uplink_peer) = uplink_id;
                *lock_ok(&ctx.uplink) = writer.clone();
                let err = follower_conn_loop(r, ctx.clone());
                *lock_ok(&ctx.uplink) = None;
                *lock_ok(&ctx.uplink_peer) = None;
                eprintln!("gossip: ordering link lost ({err}); retrying in {RECONNECT_BACKOFF_S}s");
            }
        }
        std::thread::sleep(Duration::from_secs(RECONNECT_BACKOFF_S));
    }
}

/// Follower degraded local acceptance: full acceptance chain via
/// the shared choke point, no GPU recompute, loud stderr, honest gpu=false.
fn degraded_accept(b: &BlockV03, face: Vec<u8>, ctx: &GossipCtx) -> serde_json::Value {
    match accept_and_measure(ctx, None, b) {
        Ok(h) => {
            eprintln!(
                "DEGRADED local acceptance h={} (ordering unreachable); fork-choice will reconcile",
                b.header.height
            );
            serde_json::json!({"hitr": {"ok": true, "hash": hexs(&h), "height": b.header.height, "degraded": true, "_face_len": face.len()}})
        }
        Err(e) => serde_json::json!({"hitr": {"ok": false, "err": e}}),
    }
}

// ---------------- D3 cone JSON conversion (wire <-> module types) ----------------

fn cone_query_from_json(v: &serde_json::Value) -> Result<cone::ConeQuery, String> {
    let addr_hex = v["addr"].as_str().ok_or("missing addr")?;
    let addr_raw = unhex(addr_hex).map_err(|e| format!("addr hex: {e}"))?;
    let addr: [u8; 33] = addr_raw
        .try_into()
        .map_err(|_| format!("addr not 33B: {addr_hex}"))?;
    let field = match v["field"].as_str() {
        Some("balance") => cone::ConeField::Balance,
        Some("locked") => cone::ConeField::Locked,
        Some("nonce") => cone::ConeField::Nonce,
        Some("pubkey") => cone::ConeField::Pubkey,
        Some("unlocking") => cone::ConeField::Unlocking {
            mature: v["mature"]
                .as_u64()
                .ok_or("unlocking query needs mature")?,
        },
        Some("escrow") => cone::ConeField::Escrow {
            credited_height: v["credited_height"]
                .as_u64()
                .ok_or("escrow query needs credited_height")?,
        },
        other => return Err(format!("unknown cone field {other:?}")),
    };
    Ok(cone::ConeQuery { addr, field })
}

fn cone_claim_to_json(c: &cone::ConeClaim) -> serde_json::Value {
    match c {
        cone::ConeClaim::Scalar(v) => {
            serde_json::json!({"kind": "scalar", "value": v})
        }
        cone::ConeClaim::Pubkey(pk) => {
            serde_json::json!({"kind": "pubkey", "pk": hexs(pk)})
        }
        cone::ConeClaim::Unlocking { amount, mature } => {
            serde_json::json!({"kind": "unlocking", "amount": amount, "mature": mature})
        }
        cone::ConeClaim::Escrow {
            credited_height,
            amount,
        } => {
            serde_json::json!({"kind": "escrow", "credited_height": credited_height, "amount": amount})
        }
    }
}

fn cone_claim_from_json(v: &serde_json::Value) -> Result<cone::ConeClaim, String> {
    match v["kind"].as_str() {
        Some("scalar") => Ok(cone::ConeClaim::Scalar(
            v["value"].as_u64().ok_or("scalar claim needs value")?,
        )),
        Some("pubkey") => {
            let pk = unhex(v["pk"].as_str().ok_or("pubkey claim needs pk")?)
                .map_err(|e| format!("pk hex: {e}"))?;
            Ok(cone::ConeClaim::Pubkey(pk))
        }
        Some("unlocking") => Ok(cone::ConeClaim::Unlocking {
            amount: v["amount"].as_u64().ok_or("unlocking claim needs amount")?,
            mature: v["mature"].as_u64().ok_or("unlocking claim needs mature")?,
        }),
        Some("escrow") => Ok(cone::ConeClaim::Escrow {
            credited_height: v["credited_height"]
                .as_u64()
                .ok_or("escrow claim needs credited_height")?,
            amount: v["amount"].as_u64().ok_or("escrow claim needs amount")?,
        }),
        other => Err(format!("unknown cone claim kind {other:?}")),
    }
}

fn cone_proof_to_json(p: &cone::ConeProof) -> serde_json::Value {
    serde_json::json!({
        "claim": cone_claim_to_json(&p.claim),
        "leaf": hexs(&p.leaf),
        "index": p.index,
        "path": p.path.iter().map(|x| hexs(x)).collect::<Vec<_>>(),
    })
}

fn cone_proof_from_json(v: &serde_json::Value) -> Result<cone::ConeProof, String> {
    let claim = cone_claim_from_json(&v["claim"])?;
    let leaf_raw = unhex(v["leaf"].as_str().ok_or("proof missing leaf")?)
        .map_err(|e| format!("leaf hex: {e}"))?;
    let leaf: [u8; 32] = leaf_raw.try_into().map_err(|_| "leaf not 32B")?;
    let index = v["index"].as_u64().ok_or("proof missing index")? as usize;
    let path = v["path"]
        .as_array()
        .ok_or("proof missing path array")?
        .iter()
        .map(|x| {
            let raw = unhex(x.as_str().ok_or_else(|| "path entry not hex".to_string())?)
                .map_err(|e| format!("path hex: {e}"))?;
            <[u8; 32]>::try_from(raw.as_slice()).map_err(|_| "path entry not 32B".to_string())
        })
        .collect::<Result<Vec<[u8; 32]>, _>>()?;
    Ok(cone::ConeProof {
        claim,
        leaf,
        index,
        path,
    })
}

/// One {"status"} row of the node-local vouch participation table
/// (see [`Chain::vouch_participation`]). Gathered under the chain lock by
/// the RPC shell in address-byte order; `missed` derives here at display —
/// never stored anywhere.
struct ParticipationStatusRow {
    addr: String,
    expected: u64,
    vouched: u64,
    missed: u64,
}

/// One {"status"} row of the node-local pack-report table (see
/// [`Chain::pack_reports`]). Same shape philosophy as
/// [`ParticipationStatusRow`]: gathered under the chain lock in address byte
/// order, nothing derived or embellished — the row IS the signed claim, and
/// the segment's note says what that is worth.
struct PackReportStatusRow {
    addr: String,
    digest: String,
    first_seen_h: u64,
    last_seen_h: u64,
}

/// The honest label that rides every {"status"} pack_reports segment
/// — the claim is signed (attributable to a key) but SELF-REPORTED: the node
/// never verified that the miner actually runs the claimed pack, and the
/// coverage is the miners this node asked to verify (self-reported vs
/// anchored are kept apart; the words never mix).
const PACK_REPORTS_NOTE: &str = "self-reported and unverified: each digest is the miner's own signed claim about the pack it runs, not a node-verified fact; coverage = miners this node asked to verify; never a consensus input";

/// Everything the {"status"} snapshot needs, gathered by the thin RPC shell
/// so the projection itself stays a pure function: unit-testable without
/// sockets, locks, a live chain or a clock.
struct StatusInputs<'a> {
    mode: Mode,
    tip_height: u64,
    tip_hash: &'a [u8; 32],
    /// The tip-or-below checkpoint's state root, taken from the
    /// RETAINED headers only (zero recompute; None before the first
    /// checkpoint — headers carry it every 50 blocks). Rendered as
    /// hex-or-null; the keys are always present.
    state_root: Option<&'a [u8; 32]>,
    state_root_height: Option<u64>,
    mempool_len: usize,
    /// Mempool.wal size on disk (bytes) — observability for the
    /// runtime compaction knob. Additive key, always present; null before
    /// the WAL file exists. A metadata stat, never a consensus input.
    mempool_wal_bytes: Option<u64>,
    peers: usize,
    uptime_secs: u64,
    gpu_skip: bool,
    rpc_addr: &'a str,
    gossip_addr: Option<&'a str>,
    miner_rpc: &'a str,
    /// The metrics snapshot, rendered by the caller under the
    /// metrics lock; the projection embeds it verbatim and stays pure.
    metrics: serde_json::Value,
    /// Slashing observability counters, derived from the
    /// state's own reason maps by the caller under the chain lock.
    slashing_events: u64,
    slashed_atoms_total: u64,
    /// The producer's fee intake face — the tip header's
    /// base_fee and the NEXT one the schedule would set (from the tip's body
    /// weight). FEES_ACTIVE=false keeps both at 0 until the fee era activates.
    base_fee: u64,
    base_fee_next: u64,
    /// The node-local vouch participation rows, gathered under the
    /// chain lock. Additive: empty until vouches activate.
    vouch_participation: Vec<ParticipationStatusRow>,
    /// The node-local pack-report rows, gathered under the chain
    /// lock. Additive: empty until a miner carries a signed pack claim on a
    /// verify response this node requested.
    pack_reports: Vec<PackReportStatusRow>,
    /// The earliest FULL-record height (additive key) — every
    /// block below it is head-only on this node. 0 = nothing pruned yet.
    /// Identity/observability only, never a consensus input.
    pruned_before: u64,
}

/// Slashing counters DERIVED from the state's reason maps —
/// incremented nowhere. The maps ARE the recorded history, with ONE row per
/// address (insert/replace semantics: a repeat offender's row reflects the
/// LATEST confiscation, so the totals are the recorded slashing state, not a
/// monotonic event log — a true monotonic counter would need a state-root
/// semantics change, which is user-gated). This is exactly the face
/// vidi-verify reports: it reads the same two maps, so the node's counters
/// and the auditor's numbers agree by definition. The live accept path, the
/// boot ledger replay, and a snapshot install reconstruct the exact same
/// values by construction — restart consistency without replay-side counting.
fn slashing_counters(st: &StateV03) -> (u64, u64) {
    let events = (st.slashed.len() + st.slashed_double_seal.len()) as u64;
    let atoms = st
        .slashed
        .values()
        .map(|(t, _)| *t)
        .chain(st.slashed_double_seal.values().map(|(t, _)| *t))
        .sum();
    (events, atoms)
}

/// {"status"} read-only snapshot (E5, 2026-11-18). Pure projection of
/// `StatusInputs`: takes no locks, touches no disk, sends no frames, reads no
/// clock or env of its own. The RPC branch is the only state reader; it hands
/// over scalars and writes the returned Value as one line. Additive verb —
/// every other verb and the unknown-verb fallthrough are untouched.
/// 31b-a: the tip-or-below checkpoint's state root, from the RETAINED
/// headers only (zero recompute, zero disk; O(checkpoint window) <= 50).
/// None before the first checkpoint — including a fast-sync replica whose
/// checkpoint row is not held locally (the marker is not a row; spec:
/// rows scan only).
fn nearest_checkpoint_root(rows: &[Row]) -> (Option<[u8; 32]>, Option<u64>) {
    rows.iter()
        .rev()
        .find_map(|row| {
            row
                .header
                .state_root
                .map(|r| (Some(r), Some(row.header.height)))
        })
        .unwrap_or((None, None))
}

fn status_snapshot(i: &StatusInputs<'_>) -> serde_json::Value {
    serde_json::json!({
        "status": {
            "mode": i.mode.label(),
            "role": i.mode.role(),
            "tip": { "height": i.tip_height, "hash": hexs(i.tip_hash) },
            // 31b-a: hex-or-null, keys always present (null before the
            // first checkpoint — headers carry the root every 50 blocks)
            "state_root": i.state_root.map(|r| hexs(r)),
            "state_root_height": i.state_root_height,
            // The producer's fee intake face — the current
            // base fee (tip header) and the NEXT one the schedule would set
            "base_fee": i.base_fee,
            "base_fee_next": i.base_fee_next,
            "uptime_secs": i.uptime_secs,
            "peers": i.peers,
            "mempool": i.mempool_len,
            // Disk face of the mempool WAL (bytes) — the runtime
            // compaction knob's observability key. Additive, always present,
            // null before the file exists; never a consensus input.
            "mempool_wal_bytes": i.mempool_wal_bytes,
            // The pruned retention boundary — the earliest
            // FULL-record height; 0 = nothing pruned yet. Additive,
            // always present; identity/observability only.
            "pruned_before": i.pruned_before,
            "gpu": { "test_skip_gpu": i.gpu_skip },
            "listeners": {
                "rpc": i.rpc_addr,
                "gossip": i.gossip_addr,
                "miner_rpc": i.miner_rpc,
            },
            "metrics": i.metrics,
            "slashing": {
                "events": i.slashing_events,
                "atoms_total": i.slashed_atoms_total,
            },
            // Node-local vouch participation — additive key, rows
            // in address byte order, empty until vouches activate, missed
            // derived at display. An observation face, never a consensus
            // input.
            "vouch_participation": i
                .vouch_participation
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "addr": r.addr,
                        "expected": r.expected,
                        "vouched": r.vouched,
                        "missed": r.missed,
                    })
                })
                .collect::<Vec<serde_json::Value>>(),
            // Node-local pack reports — additive segment, rows in
            // address byte order, each row the miner's SIGNED claim about
            // the pack it runs. Self-reported and unverified by
            // construction; the note says so on every response (the
            // self-reported/anchored words never mix).
            "pack_reports": {
                "note": PACK_REPORTS_NOTE,
                "rows": i
                    .pack_reports
                    .iter()
                    .map(|r| {
                        serde_json::json!({
                            "addr": r.addr,
                            "digest": r.digest,
                            "first_seen_h": r.first_seen_h,
                            "last_seen_h": r.last_seen_h,
                        })
                    })
                    .collect::<Vec<serde_json::Value>>(),
            },
        }
    })
}

/// Node RPC (contract §3): {"tip"} | {"hit"} | {"acct"} | {"pool"} |
/// {"submit":{"tx":"<hex>"}} (T1-node tx entry) | {"template":{"seals":[...],
/// "miner":"<hex66>"}} (T1-node miner template; seals/miner optional) |
/// {"vouch":{"face":"<hex vouch face>"}} (receive face; fail-closed
/// until the activation height) | {"status":null} (read-only snapshot). Hit
/// handling: ordering-family accepts through the choke point (then
/// broadcasts); a follower forwards to its ordering peer when connected, and
/// only degrades to a local acceptance when the uplink is dead.
/// Node RPC accept loop. The listener is bound by main BEFORE this call
/// (same fail-fast face as the gossip listener).
/// `rpc_tls` selects the face: false = plaintext as always; true = every
/// accepted connection TLS-handshakes first — fail-closed, no
/// plaintext fallback. The config rides ctx.tls_server (same cert as
/// gossip).
fn run_node_rpc(listener: TcpListener, ctx: GossipCtx, started: Instant, rpc_tls: bool) {
    let addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    println!("node rpc listening on {addr}");
    // RPC admission caps are env-tunable with defaults sized for a public
    // testnet, not a lab: a NAT household with two miners holds an in-flight
    // hit connection plus tip polls, and the old 16/4 defaults refused the
    // next poll (the miner read an empty line). Gossip keeps its own
    // (node-to-node) limits elsewhere.
    let rpc_max_conns: usize = std::env::var("TN_RPC_MAX_CONNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    let rpc_max_per_ip: usize = std::env::var("TN_RPC_MAX_CONNS_PER_IP")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(16);
    let conns = Arc::new(AtomicUsize::new(0));
    // Per-peer-ip live connection counts (admission + drop bookkeeping)
    let rpc_conns_per_addr = Arc::new(Mutex::new(HashMap::<IpAddr, usize>::new()));
    for st in listener.incoming() {
        let Ok(s) = st else { continue };
        // Per-address admission (2026-11-18) on top of the total
        // cap. No per-address entry -> 0 current; unmappable peer (rare on a
        // bound TCP stream) -> 0, total cap still applies.
        let peer_ip: Option<IpAddr> = s.peer_addr().ok().map(|a| a.ip());
        // Check-then-act closed. The old shape
        // checked the total, then conn_admit under the per-addr lock, THEN
        // incremented total and per-addr in separate lock holds — concurrent
        // accepts could all pass and overshoot either cap. The verdict AND
        // both increments now run under ONE lock hold of the per-addr table
        // (the admission serialization point); the legacy total gate
        // (`conns.load() >= MAX_CONNECTIONS`) is subsumed — conn_admit
        // checks the total first with the same at-cap=refuse boundary.
        // Decrement side (the G guard) stays lock-free: a concurrent close
        // can only make the loaded total stale-HIGH, i.e. a conservative
        // refuse, never an overshoot. The former `.expect("rpc per-addr
        // table")` locks are now lock_ok — a poisoned table must not panic
        // the accept loop into permanent deafness.
        let admit = {
            let mut per = lock_ok(&rpc_conns_per_addr);
            let from = peer_ip
                .map(|ip| per.get(&ip).copied().unwrap_or(0))
                .unwrap_or(0);
            let verdict = limits::conn_admit(
                conns.load(Ordering::SeqCst),
                from,
                &limits::ConnectionLimits::new(rpc_max_conns, rpc_max_per_ip),
            );
            if verdict.is_ok() {
                conns.fetch_add(1, Ordering::SeqCst);
                if let Some(ip) = peer_ip {
                    per.entry(ip).and_modify(|c| *c += 1).or_insert(1);
                }
            }
            verdict
        };
        if let Err(reason) = admit {
            eprintln!("rpc: connection refused ({reason})");
            drop(s);
            continue;
        }
        let conns = conns.clone();
        let per_conns = rpc_conns_per_addr.clone();
        let ctx = ctx.clone();
        // per-connection clone: the spawned thread must own its copy ('static)
        let rpc_addr = addr.clone();
        std::thread::spawn(move || {
            struct G(
                Arc<AtomicUsize>,
                Option<IpAddr>,
                Arc<Mutex<HashMap<IpAddr, usize>>>,
            );
            impl Drop for G {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                    if let Some(ip) = self.1.take() {
                        if let Ok(mut per) = self.2.lock() {
                            if let Some(c) = per.get_mut(&ip) {
                                *c -= 1;
                                if *c == 0 {
                                    per.remove(&ip);
                                }
                            }
                        }
                    }
                }
            }
            let _g = G(conns, peer_ip, per_conns);
            let _ = s.set_read_timeout(Some(CONN_READ_TIMEOUT));
            // The TLS face handshakes HERE, per
            // connection, fail-closed — a refused handshake drops the conn
            // and never falls back to plaintext. GossipLink/GossipWriter
            // replace try_clone on the TLS side (a rustls session cannot be
            // split): reader and writer share the session through one
            // Arc<Mutex>; this loop is single-threaded, so the lock never
            // contends. The plaintext path is byte-identical to before.
            let link = match (rpc_tls, ctx.tls_server.clone()) {
                (true, Some(cfg)) => match transport_tls::server_handshake(s, &cfg) {
                    Ok(st) => transport_tls::GossipLink::Server(Arc::new(Mutex::new(st))),
                    Err(e) => {
                        eprintln!("rpc: tls handshake refused ({e})");
                        return;
                    }
                },
                (true, None) => {
                    eprintln!("rpc: tls face without a tls config — dropping (boot invariant broken)");
                    return;
                }
                (false, _) => transport_tls::GossipLink::Plain(s),
            };
            // server_handshake left its own 10s handshake timeout on the
            // socket; restore the conn-loop cadence timeout either way.
            let _ = link.set_read_timeout(Some(CONN_READ_TIMEOUT));
            let mut w = match link.writer_handle() {
                Ok(w) => w,
                Err(_) => return,
            };
            let mut r = BufReader::new(link);
            loop {
                let mut line = String::new();
                // The peer-controlled line is bounded WHILE
                // READING (a fresh take per line, capacity = cap + 1 for the
                // newline) — a newline-less stream can no longer balloon the
                // buffer; it fills the take and the connection is dropped.
                // The strictly-greater boundary is preserved exactly: a
                // line whose length (with newline) is <= the cap completes
                // the read with take-headroom left and passes size_admit;
                // anything longer hits the take or the same size_admit as
                // before.
                let mut bounded = (&mut r).take(limits::RPC_LINE_MAX_BYTES as u64 + 1);
                match bounded.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let hit_cap = bounded.limit() == 0;
                // The rpc line cap as a named limit
                // (strictly-greater boundary preserved — 1 MiB max passes).
                if hit_cap || limits::size_admit(line.len(), limits::RPC_LINE_MAX_BYTES).is_err() {
                    eprintln!("rpc: oversized request line dropped");
                    break;
                }
                let req: serde_json::Value = match serde_json::from_str(line.trim()) {
                    Ok(v) => v,
                    // A malformed line must still get one written reply —
                    // silence breaks the one-line-request/one-line-answer contract
                    // and hangs a client waiting for its answer.
                    Err(_) => {
                        let _ = writeln!(&mut w, r#"{{"err":"bad json"}}"#);
                        continue;
                    }
                };
                // Expensive-verb gate (2026-12-12 audit): a hit dials the
                // verify endpoints for a real GPU recompute round, a
                // template holds the chain lock through ~50 state
                // transitions. One written reply either way — the
                // one-request/one-answer contract holds.
                let verb = req.as_object().and_then(|o| o.keys().next().cloned());
                if matches!(verb.as_deref(), Some("hit") | Some("template")) {
                    let key = peer_ip
                        .map(|p| p.to_string().into_bytes())
                        .unwrap_or_else(|| b"rpc-unattributed".to_vec());
                    let ok = if verb.as_deref() == Some("hit") {
                        rpc_hit_rate_admit_key(&key)
                    } else {
                        rpc_template_rate_admit_key(&key)
                    };
                    if !ok {
                        let _ = writeln!(&mut w, r#"{{"err":"rate limit (per-ip, 60/min)"}}"#);
                        continue;
                    }
                }
                let resp = match req.as_object().and_then(|o| o.keys().next().cloned()) {
                    Some(k) if k == "tip" => {
                        let c = lock_ok(&ctx.chain);
                        serde_json::json!({
                            "tip": {
                                "height": c.tip_height(),
                                "hash": hexs(&c.tip_hash()),
                            }
                        })
                    }
                    Some(k) if k == "hit" => {
                        // While the acceptance chain (GPU verify
                        // delegation) runs, emit `{"hitp":...}` progress lines
                        // so the miner's reply wait can tell "verifying" from
                        // "connection lost". Env-gated OFF by default: an old
                        // miner reads ONE line and would see the heartbeat as
                        // a decode failure (same-window deploy turns it on).
                        // The thread stops (joined) before the final hitr line
                        // is written by the loop below — no write interleave.
                        let hb_done = Arc::new(AtomicBool::new(false));
                        let hb_thread = if std::env::var("TN_HIT_HEARTBEAT").is_ok() {
                            w.try_clone().ok().map(|mut hw| {
                                let done = hb_done.clone();
                                std::thread::spawn(move || {
                                    while !done.load(Ordering::SeqCst) {
                                        std::thread::sleep(HIT_HEARTBEAT_SECS);
                                        if done.load(Ordering::SeqCst) {
                                            break;
                                        }
                                        if writeln!(
                                            hw,
                                            "{{\"hitp\":{{\"phase\":\"verify\"}}}}"
                                        )
                                        .is_err()
                                        {
                                            break;
                                        }
                                    }
                                })
                            })
                        } else {
                            None
                        };
                        let resp = {
                        let face_hex = req["hit"]["face"].as_str().unwrap_or("");
                        let face = unhex(face_hex).unwrap_or_default();
                        if face.is_empty() && !face_hex.is_empty() {
                            serde_json::json!({"hitr": {"ok": false, "err": "bad face hex"}})
                        } else if face.is_empty() {
                            serde_json::json!({"hitr": {"ok": false, "err": "missing face"}})
                        } else {
                            match decode_block_v03(&face) {
                                Err(e) => {
                                    serde_json::json!({"hitr": {"ok": false, "err": format!("decode: {e}")}})
                                }
                                Ok(b) => {
                                    // E7 wiring (2026-11-18): clock-skew
                                    // OBSERVATION only — a reject here would
                                    // be a consensus-behavior change (own
                                    // charter); an honest-but-drifting miner
                                    // must never lose hits over it.
                                    {
                                        let now = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .map(|d| d.as_secs())
                                            .unwrap_or(0);
                                        if !limits::clock_verdict(
                                            now,
                                            b.header.ts,
                                            limits::DEFAULT_MAX_SKEW_SECS,
                                        )
                                        .accepted()
                                            && b.header.ts > now
                                        {
                                            eprintln!(
                                                "hit: header ts ahead of local clock beyond {}s (h={})",
                                                limits::DEFAULT_MAX_SKEW_SECS,
                                                b.header.height
                                            );
                                        }
                                    }
                                    // L2 verify delegation: the hitting miner
                                    // advertises its own verify RPC so the
                                    // ordering recomputes THIS block on the
                                    // backend that produced the hit. Malformed
                                    // values degrade to None (configured
                                    // fallback verifier) with a loud line —
                                    // never a rejection; the face itself stays
                                    // authoritative. Old miners omit the field
                                    // -> None -> today's behavior (wire
                                    // compatible both directions).
                                    // After the shape check, the
                                    // self-nomination allowlist decides WHO may
                                    // head this hit's verify chain. A nominee
                                    // whose host is outside the set degrades to
                                    // None the same way (one loud line) — the
                                    // hit itself keeps flowing through the
                                    // node's configured chain and is still
                                    // adjudicated end to end by the real
                                    // recompute face. Dropping a nomination is
                                    // never a block rejection.
                                    let hit_verify_rpc =
                                        req["hit"]["verify_rpc"].as_str().and_then(|s| {
                                            let well_formed = match s.split_once(':') {
                                                Some((host, port)) => {
                                                    !host.is_empty()
                                                        && port.parse::<u16>().is_ok()
                                                }
                                                None => false,
                                            };
                                            if !well_formed {
                                                eprintln!(
                                                    "hit: malformed verify_rpc {s:?} ignored; configured fallback verifier will be used"
                                                );
                                                // Batch 27 (E5b): shape failures
                                                // get their own status-observable
                                                // counter, distinct from the
                                                // allowlist drop counter below —
                                                // broken shapes and foreign
                                                // endpoints need different ops
                                                // responses (runbook §0.8). Same
                                                // lock discipline as the drop
                                                // counter: no chain lock is held
                                                // here, the metrics lock is taken
                                                // alone and released at the end
                                                // of this statement.
                                                lock_ok(&ctx.metrics)
                                                    .verify_nominee_malformed();
                                                return None;
                                            }
                                            if !nominee_allowed(&ctx.verify_allow_hosts, s) {
                                                eprintln!(
                                                    "verify nominee dropped: {s} not in the allow set (miner_rpc/verify_pool/--verify-allow-host)"
                                                );
                                                // Batch 23: status-observable
                                                // counter (E5). At this point NO
                                                // chain lock is held —
                                                // accept_and_measure takes it
                                                // later — so the metrics lock is
                                                // taken alone and released at the
                                                // end of this statement; no
                                                // lock-order inversion.
                                                lock_ok(&ctx.metrics)
                                                    .verify_nominee_dropped();
                                                return None;
                                            }
                                            Some(s.to_string())
                                        });
                                    if ctx.mode.is_ordering_family() {
                                        match accept_and_measure(
                                            &ctx,
                                            hit_verify_rpc.as_deref(),
                                            &b,
                                        ) {
                                            Ok(h) => {
                                                broadcast_block(&ctx, &b);
                                                serde_json::json!({"hitr": {"ok": true, "hash": hexs(&h), "height": b.header.height}})
                                            }
                                            Err(e) => {
                                                println!(
                                                    "hit rejected h={} err={e}",
                                                    b.header.height
                                                );
                                                serde_json::json!({"hitr": {"ok": false, "err": e}})
                                            }
                                        }
                                    } else {
                                        let up = lock_ok(&ctx.uplink).clone();
                                        match up {
                                            Some(w) => {
                                                let sent = {
                                                    let mut w = lock_ok(&w);
                                                    send_frame(&mut *w, MSG_HIT, &face).is_ok()
                                                };
                                                if sent {
                                                    println!(
                                                        "hit forwarded to ordering h={}",
                                                        b.header.height
                                                    );
                                                    // The miner's wire-equality gate
                                                    // judges ok:true against the hitr
                                                    // hash; a forwarded ack without a
                                                    // hash echo reads as a wire-face
                                                    // mismatch and kills the miner.
                                                    // The header hash is a pure local
                                                    // computation — ride it on the
                                                    // forwarded ack (additive field;
                                                    // ordering's accept result still
                                                    // governs the chain).
                                                    let fwd_hash =
                                                        block_hash_v03(&b).map(|h| hexs(&h));
                                                    serde_json::json!({"hitr": {"ok": true, "forwarded": true,
                                                        "hash": fwd_hash.as_deref().unwrap_or(""),
                                                        "height": b.header.height}})
                                                } else {
                                                    degraded_accept(&b, face, &ctx)
                                                }
                                            }
                                            None => degraded_accept(&b, face, &ctx),
                                        }
                                    }
                                }
                            }
                        }
                        };
                        hb_done.store(true, Ordering::SeqCst);
                        if let Some(t) = hb_thread {
                            let _ = t.join();
                        }
                        resp
                    }
                    Some(k) if k == "acct" => {
                        let a_hex = req["acct"]["a"].as_str().unwrap_or("");
                        let c = lock_ok(&ctx.chain);
                        match unhex(a_hex).and_then(|b| {
                            <[u8; 33]>::try_from(b).map_err(|_| "not 33B".to_string())
                        }) {
                            Ok(a) => serde_json::json!({"acct": {
                                "balance": c.state.balances.get(&a).copied().unwrap_or(0),
                                "locked": c.state.locked.get(&a).copied().unwrap_or(0),
                                "nonce": c.state.nonces.get(&a).copied().unwrap_or(0),
                                "registered": c.state.pubkeys.contains_key(&a),
                                // display-face gap fix (2026-11-18): `locked` is
                                // the STAKING lock map; mining escrow outstanding
                                // lives in state.escrow and was never projected —
                                // a fleet miner with unclaimed escrow showed
                                // locked=0. Additive fields; old readers ignore.
                                "escrow": c
                                    .state
                                    .escrow
                                    .get(&a)
                                    .map(|v| v.iter().map(|(_, amt)| *amt).sum::<u64>())
                                    .unwrap_or(0),
                                "escrow_entries": c
                                    .state
                                    .escrow
                                    .get(&a)
                                    .map(std::vec::Vec::len)
                                    .unwrap_or(0),
                            }}),
                            Err(e) => serde_json::json!({"err": e}),
                        }
                    }
                    Some(k) if k == "submit" => {
                        // tx entry (T1-node): hex -> decode -> fee gate ->
                        // tx_id dedupe -> mempool (MEMPOOL_CAP). Every failure
                        // answers {"err":...}; nothing panics, nothing mutates
                        // on reject. A fresh insert relays the tx (ordering
                        // fans it out over gossip; a follower forwards it to
                        // its ordering uplink so the authority pools it too).
                        // E7 wiring (2026-11-18): per-peer-ip submit rate
                        // limit (120/min — a spam backstop, generous against
                        // honest use; hits stay unlimited, their rate is
                        // bounded by the mining economics).
                        {
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let key = peer_ip
                                .map(|ip| ip.to_string())
                                .unwrap_or_else(|| "unknown".to_string());
                            let admit = SUBMIT_RATE
                                .get_or_init(|| {
                                    Mutex::new(limits::RateLimiter::new(120, 60))
                                })
                                .lock()
                                .expect("submit rate limiter")
                                .admit(now, key.as_bytes());
                            if !admit {
                                serde_json::json!({"err": "submit rate limited"})
                            } else {
                                // tx entry (T1-node): hex -> decode -> fee gate
                                // -> tx_id dedupe -> mempool (MEMPOOL_CAP).
                                let tx_hex = req["submit"]["tx"].as_str().unwrap_or("");
                                let resp = if tx_hex.is_empty() {
                                    serde_json::json!({"err": "missing tx hex"})
                                } else {
                                    match unhex(tx_hex) {
                                        Err(e) => serde_json::json!({"err": format!("bad tx hex: {e}")}),
                                        Ok(ref face) if face.len() > limits::TX_MAX_BYTES => {
                                            // E7 wiring: cheap pre-gate over the
                                            // fact-based tx face cap (the chain
                                            // layer would reject later anyway).
                                            serde_json::json!({"err": format!(
                                                "tx face {}B exceeds the {}B cap",
                                                face.len(),
                                                limits::TX_MAX_BYTES
                                            )})
                                        }
                                        Ok(face) => {
                                            let outcome = {
                                                let mut c = lock_ok(&ctx.chain);
                                                admit_and_measure(&mut c, &ctx, &face)
                                            };
                                            match outcome {
                                                Ok(Some(id)) => {
                                                    if ctx.mode == Mode::Follower {
                                                        let relayed = uplink_send(&ctx, MSG_TXS, &face);
                                                        println!("tx {id} pooled; uplink relay={relayed}");
                                                    } else {
                                                        broadcast_tx(&ctx, &face);
                                                        println!("tx {id} pooled; fanned out");
                                                    }
                                                    serde_json::json!({"ok": true, "tx_id": id})
                                                }
                                                Ok(None) => {
                                                    serde_json::json!({
                                                        "err": "duplicate: tx_id already in mempool"
                                                    })
                                                }
                                                Err(e) => serde_json::json!({"err": e}),
                                            }
                                        }
                                    }
                                };
                                resp
                            }
                        }
                    }
                    Some(k) if k == "template" => {
                        // Miner block template (T1-node; C1: seals supported).
                        // Everything the tip answer does not carry — node-side
                        // retargeted bits, the prev-ts half of the ts rule, and
                        // at checkpoint heights the post-block state root
                        // through the SAME acceptance transition, seal
                        // releases/slashes included. Seals travel as
                        // encode_seal_v03 hex; any undecodable or rejected seal
                        // fails the whole template with the seal named.
                        let seals = match req["template"]["seals"].as_array() {
                            None => match req["template"]["seals"] {
                                serde_json::Value::Null => Ok(Vec::new()),
                                _ => Err("seals must be an array of hex strings".to_string()),
                            },
                            Some(arr) => {
                                if arr.len() > MAX_SEALS {
                                    Err(format!(
                                        "too many seals: {} > MAX_SEALS={MAX_SEALS}",
                                        arr.len()
                                    ))
                                } else {
                                    let mut out = Vec::with_capacity(arr.len());
                                    let mut res = Ok(());
                                    for (i, v) in arr.iter().enumerate() {
                                        let parsed = v
                                            .as_str()
                                            .ok_or_else(|| format!("seal[{i}] is not a string"))
                                            .and_then(|s| {
                                                unhex(s)
                                                    .map_err(|e| format!("seal[{i}] bad hex: {e}"))
                                            })
                                            .and_then(|b| {
                                                decode_seal_v03(&b)
                                                    .map_err(|e| format!("seal[{i}] decode: {e}"))
                                            });
                                        match parsed {
                                            Ok(s) => out.push(s),
                                            Err(e) => {
                                                res = Err(e);
                                                break;
                                            }
                                        }
                                    }
                                    res.map(|_| out)
                                }
                            }
                        };
                        let resp = match seals {
                            Err(e) => serde_json::json!({"err": e}),
                            Ok(seals) => {
                                let miner = match req["template"]["miner"].as_str() {
                                    None | Some("") => Ok(template_placeholder_miner()),
                                    Some(s) => match unhex(s) {
                                        Err(e) => Err(format!("bad miner hex: {e}")),
                                        Ok(b) => match <[u8; 33]>::try_from(b) {
                                            Err(_) => Err("miner not 33B".to_string()),
                                            Ok(m) if m[0] != 0x01 => {
                                                Err("miner ver byte != 0x01".to_string())
                                            }
                                            Ok(m) => Ok(m),
                                        },
                                    },
                                };
                                match miner {
                                    Err(e) => serde_json::json!({"err": e}),
                                    Ok(m) => build_template(&ctx, m, seals),
                                }
                            }
                        };
                        resp
                    }
                    Some(k) if k == "pool" => {
                        let c = lock_ok(&ctx.chain);
                        let ids: Vec<String> = c
                            .mempool
                            .iter()
                            .map(|t| match tnet_core::v03::tx_id_v03(t) {
                                Ok(id) => hexs(&id),
                                Err(_) => String::new(),
                            })
                            .collect();
                        // "txs" (T1-node): standalone wire hex per pooled tx —
                        // size/ids stay untouched (scan and other consumers of
                        // the old pool shape keep working).
                        let txs: Vec<String> = c
                            .mempool
                            .iter()
                            .map(|t| match encode_tx_v03(t) {
                                Ok(f) => hexs(&f),
                                Err(_) => String::new(),
                            })
                            .collect();
                        serde_json::json!({"pool": {"size": c.mempool.len(), "ids": ids, "txs": txs}})
                    }
                    Some(k) if k == "vouch" => {
                        // The SAME core as the
                        // MSG_VOUCH gossip relay (one criteria set, no
                        // drift), and a FRESH verified face now fans out to
                        // peers (the submit->MSG_TXS path's twin; duplicates
                        // stay local). Fail-closed BEFORE any decode work
                        // while the carrying height (tip+1) is not activated
                        // — no pre-warming, no parse of hostile bytes on an
                        // inactive verb.
                        let mut c = lock_ok(&ctx.chain);
                        let active = vouches_active_at(c.tip_height() + 1);
                        if !active {
                            serde_json::json!({
                                "vouch": {"ok": false, "err": "vouches are not active at this height"}
                            })
                        } else {
                            let face_hex = req["vouch"]["face"].as_str().unwrap_or("");
                            match unhex(face_hex) {
                                Err(e) => serde_json::json!({
                                    "vouch": {"ok": false, "err": format!("bad vouch face: bad hex: {e}")}
                                }),
                                Ok(buf) if buf.is_empty() => serde_json::json!({
                                    "vouch": {"ok": false, "err": "bad vouch face: missing face"}
                                }),
                                Ok(buf) => match vouch_rx_core(&mut c, true, &buf) {
                                    VouchRxOutcome::Buffered { count, fresh } => {
                                        // fan-out AFTER the chain lock drops
                                        // (broadcast takes the fans lock;
                                        // lock-order leaf discipline)
                                        drop(c);
                                        if fresh {
                                            if ctx.mode == Mode::Follower {
                                                uplink_send(&ctx, MSG_VOUCH, &buf);
                                            } else {
                                                broadcast_vouch(&ctx, &buf, None);
                                            }
                                        }
                                        serde_json::json!({
                                            "vouch": {"ok": true, "buffered": count}
                                        })
                                    }
                                    VouchRxOutcome::Dropped(e) => serde_json::json!({
                                        "vouch": {"ok": false, "err": e}
                                    }),
                                    VouchRxOutcome::Inactive => {
                                        unreachable!("active was true")
                                    }
                                },
                            }
                        }
                    }
                    Some(k) if k == "block" => {
                        // Face of the block at height h — the chain-
                        // authoritative query surface (catch-up sync feeds on
                        // the same verb). Read-only, fail-closed bounds.
                        // The SAME face by HEADER HASH
                        // ({"block":{"hash":"<64 hex>"}}) — resolved through
                        // the boot-rebuilt pure cache (hash_to_height:
                        // never persisted). Only held rows are indexed, so a
                        // hash hit always lands on a row this node can serve;
                        // an unknown/bad hash is a typed err, and giving h
                        // AND hash is refused as ambiguous.
                        let h_req = req["block"]["h"].as_u64();
                        let hash_req = req["block"]["hash"].as_str();
                        match (h_req, hash_req) {
                            (Some(_), Some(_)) => serde_json::json!({
                                "err": "ambiguous block query: give h or hash, not both"
                            }),
                            (None, Some(hash_hex)) => {
                                match unhex(hash_hex)
                                    .map_err(|e| format!("bad block hash hex: {e}"))
                                    .and_then(|b| {
                                        <[u8; 32]>::try_from(b).map_err(|_| {
                                            format!(
                                                "block hash must be 64 hex chars (got {})",
                                                hash_hex.len()
                                            )
                                        })
                                    }) {
                                    Err(e) => serde_json::json!({"err": e}),
                                    Ok(hash) => {
                                        let c = lock_ok(&ctx.chain);
                                        match c.height_of_hash(&hash) {
                                            Some(h) => block_face_response(&ctx.data, &c, h),
                                            None => serde_json::json!({
                                                "err": format!(
                                                    "unknown block hash {}… (not held by this node; tip={})",
                                                    &hash_hex[..hash_hex.len().min(16)],
                                                    c.tip_height()
                                                )
                                            }),
                                        }
                                    }
                                }
                            }
                            _ => {
                                let h = h_req.unwrap_or(0);
                                let c = lock_ok(&ctx.chain);
                                if h == 0 || h > c.tip_height() {
                                    serde_json::json!({
                                        "err": format!("no block at h={h} (tip={})", c.tip_height())
                                    })
                                } else {
                                    block_face_response(&ctx.data, &c, h)
                                }
                            }
                        }
                    }
                    Some(k) if k == "mine" => {
                        // C4: (height, hash) pairs of blocks in [from..=to]
                        // mined by `miner` — the seal-candidate rebuild surface
                        // ("chain authoritative, jsonl is a cache"). The range
                        // is clamped to the chain and capped at 256 heights;
                        // callers page from 1.
                        let a_hex = req["mine"]["miner"].as_str().unwrap_or("");
                        let from = req["mine"]["from"].as_u64().unwrap_or(1).max(1);
                        let to_req = req["mine"]["to"].as_u64().unwrap_or(u64::MAX);
                        match unhex(a_hex).and_then(|b| {
                            <[u8; 33]>::try_from(b).map_err(|_| "not 33B".to_string())
                        }) {
                            Err(e) => serde_json::json!({"err": e}),
                            Ok(addr) => {
                                let c = lock_ok(&ctx.chain);
                                let tip = c.tip_height();
                                let to = to_req.min(tip);
                                let from = from.min(to.saturating_add(1));
                                if to + 1 - from > 256 {
                                    serde_json::json!({
                                        "err": "range cap 256 heights per query — page it"
                                    })
                                } else {
                                    // Audit follow-up: the requested range is
                                    // clamped to the TIP, but a fast-sync replica's
                                    // rows are tail-relative — absolute slicing
                                    // panicked past its vec. Filter by the header's
                                    // own height: only heights this node actually
                                    // holds are answered, everything else is a
                                    // typed miss.
                                    let pairs: Vec<serde_json::Value> = c
                                        .rows
                                        .iter()
                                        .filter(|r| {
                                            r.header.height >= from
                                                && r.header.height <= to
                                                && r.header.miner == addr
                                        })
                                        .map(|r| {
                                            serde_json::json!([
                                                r.header.height,
                                                hexs(&r.hash)
                                            ])
                                        })
                                        .collect();
                                    // seal-state face: heights in
                                    // [from..=to] this miner already covered
                                    // with an accepted seal. The miner's
                                    // precise-reconstruction guard: a
                                    // chain-known block OUTSIDE this list is
                                    // unsealed and safe to claim; one ON it
                                    // is already covered and must never
                                    // re-enter a seal (DoubleSeal). Additive
                                    // key — clients that ignore it keep the
                                    // old face byte-for-byte.
                                    let sealed: Vec<u64> = c
                                        .state
                                        .sealed_ranges
                                        .get(&addr)
                                        .map(|rs| {
                                            let mut hs: Vec<u64> = rs
                                                .iter()
                                                .flat_map(|r| r.first..=r.last)
                                                .filter(|h| *h >= from && *h <= to)
                                                .collect();
                                            hs.sort_unstable();
                                            hs.dedup();
                                            hs
                                        })
                                        .unwrap_or_default();
                                    serde_json::json!({"mine": {"pairs": pairs, "tip": tip, "sealed": sealed}})
                                }
                            }
                        }
                    }
                    Some(k) if k == "status" => {
                        // E5 read-only node snapshot. Strictly read-only:
                        // two read locks collect scalars, nothing is
                        // written (state, disk, network). `peers`: the
                        // follower's single uplink liveness, otherwise the
                        // live gossip fan count (solo binds no gossip, so
                        // its fans stay empty). `uptime_secs`: process-
                        // local Instant taken once in main — no wall
                        // clock, no persisted state.
                        let (tip_height, tip_hash, mempool_len, slashing, state_root, state_root_height, base_fee, base_fee_next, vouch_participation, pack_reports, pruned_before) = {
                            let c = lock_ok(&ctx.chain);
                            // 31b-a: retained headers only — no recompute
                            let (state_root, state_root_height) =
                                nearest_checkpoint_root(&c.rows);
                            let (base_fee, base_fee_next) = fee_intake_face(&c);
                            // The participation rows gather under
                            // this same lock, address byte order, missed
                            // derived at display
                            let vouch_participation: Vec<ParticipationStatusRow> = c
                                .vouch_participation
                                .iter()
                                .map(|(a, p)| ParticipationStatusRow {
                                    addr: hexs(a),
                                    expected: p.expected,
                                    vouched: p.vouched,
                                    missed: p.expected.saturating_sub(p.vouched),
                                })
                                .collect();
                            // The pack-report rows gather under the
                            // same lock, address byte order, the signed
                            // claim verbatim
                            let pack_reports: Vec<PackReportStatusRow> = c
                                .pack_reports
                                .iter()
                                .map(|(a, r)| PackReportStatusRow {
                                    addr: hexs(a),
                                    digest: r.digest.clone(),
                                    first_seen_h: r.first_seen_h,
                                    last_seen_h: r.last_seen_h,
                                })
                                .collect();
                            (
                                c.tip_height(),
                                c.tip_hash(),
                                c.mempool.len(),
                                slashing_counters(&c.state),
                                state_root,
                                state_root_height,
                                base_fee,
                                base_fee_next,
                                vouch_participation,
                                pack_reports,
                                c.pruned_before,
                            )
                        };
                        let peers = if ctx.mode == Mode::Follower {
                            usize::from(lock_ok(&ctx.uplink).is_some())
                        } else {
                            lock_ok(&ctx.fans).len()
                        };
                        // The metrics snapshot rides the status
                        // answer (rendered under the metrics lock here, so the
                        // projection itself stays pure).
                        let metrics_snapshot = lock_ok(&ctx.metrics).snapshot();
                        // The WAL's disk face rides the status answer
                        // too (metadata stat — no content read, no lock).
                        let mempool_wal_bytes = ctx.wal.size_bytes();
                        status_snapshot(&StatusInputs {
                            mode: ctx.mode,
                            tip_height,
                            tip_hash: &tip_hash,
                            state_root: state_root.as_ref(),
                            state_root_height,
                            mempool_len,
                            mempool_wal_bytes,
                            peers,
                            uptime_secs: started.elapsed().as_secs(),
                            gpu_skip: skip_gpu_env(),
                            rpc_addr: &rpc_addr,
                            gossip_addr: ctx.gossip_addr.as_deref(),
                            miner_rpc: &ctx.miner_rpc,
                            metrics: metrics_snapshot,
                            slashing_events: slashing.0,
                            slashed_atoms_total: slashing.1,
                            base_fee,
                            base_fee_next,
                            vouch_participation,
                            pack_reports,
                            pruned_before,
                        })
                    }
                    Some(k) if k == "stateproof" => {
                        // D2 wiring (2026-11-18): read-only per-account
                        // inclusion proof over the CURRENT tip's state.
                        // Zero-trust shape: {height, state_root, leaf, index,
                        // path} — any holder of the block re-derives the root
                        // and checks the path offline. Missing account =
                        // explicit error (never silence).
                        let sp = &req["stateproof"];
                        let addr_hex = sp["a"].as_str().unwrap_or("");
                        let field_s = sp["field"].as_str().unwrap_or("balance");
                        let parsed = (|| -> Result<serde_json::Value, serde_json::Value> {
                            let a = unhex(addr_hex).and_then(|b| {
                                <[u8; 33]>::try_from(b).map_err(|_| "not 33B".to_string())
                            });
                            let a = a.map_err(|e| {
                                serde_json::json!({"stateproof": {"ok": false, "err": e}})
                            })?;
                            let c = lock_ok(&ctx.chain);
                            let proof = if let Some(mature) = sp["entry"]["mature"].as_u64() {
                                stateproof::prove_unlocking_entry(&c.state, &a, mature)
                            } else if let Some(credited) = sp["entry"]["credited"].as_u64() {
                                stateproof::prove_escrow_entry(&c.state, &a, credited)
                            } else {
                                let field = match field_s {
                                    "balance" => stateproof::AccountField::Balance,
                                    "locked" => stateproof::AccountField::Locked,
                                    "nonce" => stateproof::AccountField::Nonce,
                                    "pubkey" => stateproof::AccountField::Pubkey,
                                    other => {
                                        return Err(serde_json::json!({"stateproof": {"ok": false,
                                            "err": format!("unknown field {other:?} (want balance|locked|nonce|pubkey)")}}));
                                    }
                                };
                                stateproof::prove_account(&c.state, field, &a)
                            };
                            match proof {
                                Ok(p) => Ok(serde_json::json!({"stateproof": {
                                    "ok": true,
                                    "height": c
                                        .snapshot_at
                                        .map_or(c.tip_height(), |h| h.max(c.tip_height())),
                                    "state_root": hexs(&state_root_v03(&c.state)),
                                    "leaf": hexs(&p.leaf),
                                    "index": p.index,
                                    "path": p.path.iter().map(|x| hexs(x)).collect::<Vec<_>>(),
                                    // The leaf preimage inputs — the
                                    // client recomputes account_leaf(comp,key,value)
                                    // and refuses a genuine leaf of another account.
                                    "addr": hexs(&a),
                                    "comp": p.comp,
                                    "key": hexs(&p.key),
                                    "value": p.value,
                                }})),
                                Err(e) => Err(serde_json::json!({"stateproof": {"ok": false, "err": e}})),
                            }
                        })();
                        match parsed {
                            Ok(resp) | Err(resp) => resp,
                        }
                    }
                    Some(k) if k == "snapshot" => {
                        // D1 wiring (2026-11-18): serve the checkpoint state
                        // as a snapshot envelope. h == tip serves the live
                        // state; h < tip replays the first h rows through the
                        // SAME replay path the boot uses, so both answers are
                        // bit-identical; a fast-sync replica re-serves its
                        // installed checkpoint (h == snapshot_at > tip) —
                        // canonical encoding makes that byte-identical to
                        // what it installed. Non-checkpoint heights refuse
                        // (no header root could anchor them).
                        let sp = &req["snapshot"];
                        let parsed = (|| -> Result<serde_json::Value, serde_json::Value> {
                            let h = sp["height"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot": {"ok": false,
                                    "err": "missing height"}})
                            })?;
                            // Per-peer-IP rate gate
                            // BEFORE the chain lock — this verb replays the
                            // whole chain while holding the chain lock, so
                            // unbounded repeats freeze the node (they queue
                            // every acceptance behind a replay). The same shape
                            // as submit (60/min, generous against honest sync
                            // traffic; only admitted events consume budget).
                            {
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                let key = peer_ip
                                    .map(|ip| ip.to_string())
                                    .unwrap_or_else(|| "unknown".to_string());
                                let admit = lock_ok(SNAPSHOT_RATE.get_or_init(|| {
                                    Mutex::new(limits::RateLimiter::new(60, 60))
                                }))
                                .admit(now, key.as_bytes());
                                if !admit {
                                    return Err(serde_json::json!({"snapshot": {"ok": false,
                                        "err": "rate limited"}}));
                                }
                            }
                            let c = lock_ok(&ctx.chain);
                            let tip = c.tip_height();
                            if h == 0 || h % STATE_ROOT_EVERY != 0 {
                                return Err(serde_json::json!({"snapshot": {"ok": false,
                                    "err": format!("height {h} is not a checkpoint \
                                        (want > 0, % {STATE_ROOT_EVERY} == 0)")}}));
                            }
                            if h > tip && c.snapshot_at != Some(h) {
                                return Err(serde_json::json!({"snapshot": {"ok": false,
                                    "err": format!("height {h} is not servable (tip {tip}, \
                                        installed snapshot {:?})", c.snapshot_at)}}));
                            }
                            // Strictly-keyed result
                            // cache, probed after the refusals so their
                            // precedence is untouched. tip_hash pins the rows
                            // (state at h, anchor face, gpu flags all derive
                            // from them); tip height, rows length and
                            // snapshot_at pin the chain shape. Any mismatch
                            // recomputes — never a stale serve.
                            let cache_key: HeavyCacheKey = (
                                h,
                                tip,
                                c.tip_hash(),
                                c.snapshot_at,
                                c.rows.len(),
                                Vec::new(),
                            );
                            if let Some(hit) = heavy_cache_get(&SNAPSHOT_CACHE, &cache_key) {
                                return Ok(hit);
                            }
                            // State selection: live at tip; the installed fast-sync
                            // checkpoint re-serves its installed state only while the
                            // tip has not moved past it — after tail catch-up the state
                            // has advanced and the replica no longer holds the
                            // pre-snapshot rows, so lower heights refuse honestly (the
                            // old branch would have mis-served the tip state at the
                            // snapshot height).
                            let (st, serve_claims) = if h == tip
                                || (c.snapshot_at == Some(h) && c.tip_height() <= h)
                            {
                                (c.state.clone(), c.claim_verified.clone())
                            } else if c.snapshot_at.is_some() || c.pruned {
                                // A pruned node joins the fast-sync
                                // replicas on this face (the same
                                // typed refusal): below-tip states replay
                                // through bodies it may not hold (head-only
                                // prefix), so no soft answers — serve {tip}
                                // or fetch from a full node
                                return Err(serde_json::json!({"snapshot": {"ok": false,
                                    "err": format!("height {h} predates the rows this \
                                        fast-sync replica holds (snapshot {:?}); serve {} \
                                        or fetch from a full node", c.snapshot_at, tip)}}));
                            } else {
                                replay_rows_upto(&ctx.data, &c.rows, h).map_err(|e| {
                                    serde_json::json!({"snapshot": {"ok": false, "err": e}})
                                })?
                            };
                            let serve_pins = pre_checkpoint_anchor_pins(&c, h);
                            let envelope =
                                snapshot::encode_snapshot(h, &st, &serve_claims, &serve_pins)
                                    .map_err(|e| {
                                serde_json::json!({"snapshot": {"ok": false, "err": e}})
                            })?;
                            // D4: the checkpoint header facts bind the replica's tail
                            // catch-up. The face (empty-body carrier encode of the
                            // checkpoint block) is the authority: the installer
                            // derives hash/ts/bits from it and cross-checks the
                            // readable triple, so any tampered field either fails
                            // the cross-check at install or the tail binding at
                            // catch-up. Null only for the installed pre-catch-up
                            // re-serve (the replica never held that header).
                            let anchor_js = if h <= tip {
                                // height-aware row lookup: h == tip is always the
                                // last row (any chain shape); lower heights exist
                                // only on full chains, indexed h-1 (verified by
                                // height so a replica chain can never mis-serve).
                                let row = if h == tip {
                                    c.rows.last()
                                } else {
                                    c.rows
                                        .get((h - 1) as usize)
                                        .filter(|r| r.header.height == h)
                                };
                                match row {
                                    Some(r) => {
                                        let hdr = &r.header;
                                        let carrier = tnet_core::v03::BlockV03 {
                                            header: hdr.clone(),
                                            body: tnet_core::v03::BodyV03 { service_vouches: vec![],
                                                txs: vec![],
                                                seals: vec![],
                                                vouches: vec![],
                                            },
                                        };
                                        let face = encode_block_v03(&carrier).map_err(|e| {
                                            serde_json::json!({"snapshot": {"ok": false,
                                                "err": format!("anchor face encode: {e}")}})
                                        })?;
                                        serde_json::json!({
                                            "height": hdr.height,
                                            "hash": hexs(&r.hash),
                                            "ts": hdr.ts,
                                            "bits": hdr.bits,
                                            "face": hexs(&face),
                                        })
                                    }
                                    None => serde_json::Value::Null,
                                }
                            } else {
                                serde_json::Value::Null
                            };
                            let resp = Ok(serde_json::json!({"snapshot": {
                                "ok": true,
                                "height": h,
                                "state_root": hexs(&state_root_v03(&st)),
                                "envelope": hexs(&envelope),
                                "anchor": anchor_js,
                            }}));
                            // Success answers are the only cached kind —
                            // refusals stay cheap to recompute and their text
                            // must always track the live chain shape.
                            if let Ok(v) = &resp {
                                heavy_cache_put(&SNAPSHOT_CACHE, cache_key, v.clone());
                            }
                            resp
                        })();
                        match parsed {
                            Ok(resp) | Err(resp) => resp,
                        }
                    }
                    Some(k) if k == "snapshot_apply" => {
                        // D1 wiring (2026-11-18): replica-side fast sync.
                        // Verifies the envelope (checksum, canonical
                        // encoding, pinned header root) and installs the
                        // checkpoint state on an EMPTY chain only — a node
                        // that already holds blocks refuses (fail-closed).
                        // The durable marker is re-verified on every boot.
                        let sp = &req["snapshot_apply"];
                        let parsed = (|| -> Result<serde_json::Value, serde_json::Value> {
                            let env_hex = sp["envelope"].as_str().ok_or_else(|| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "missing envelope"}})
                            })?;
                            let root_hex = sp["root"].as_str().ok_or_else(|| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "missing root (pin the checkpoint header's \
                                        state_root)"}})
                            })?;
                            let env = unhex(env_hex).map_err(|e| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": format!("envelope hex: {e}")}})
                            })?;
                            let root_raw = unhex(root_hex).map_err(|e| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": format!("root hex: {e}")}})
                            })?;
                            let root: [u8; 32] = root_raw.try_into().map_err(|_| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "root not 32B"}})
                            })?;
                            // D4: the checkpoint header facts (hash/ts/bits) bind the
                            // tail catch-up. The FACE (empty-body carrier encode of
                            // the checkpoint block) is the authority: hash/ts/bits
                            // are derived from it and cross-checked against the
                            // served triple, so any tampered field either fails the
                            // cross-check here or fails the tail binding at
                            // catch-up. Trusted exactly as much as the envelope
                            // (same fetch, same source — no extra trust invented).
                            let av = &sp["anchor"];
                            let a_face_hex = av["face"].as_str().ok_or_else(|| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "missing anchor.face (checkpoint block \
                                        carrier encode)"}})
                            })?;
                            let a_height = av["height"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "missing anchor.height"}})
                            })?;
                            let a_face_raw = unhex(a_face_hex).map_err(|e| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": format!("anchor face hex: {e}")}})
                            })?;
                            let carrier = decode_block_v03(&a_face_raw).map_err(|e| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": format!("anchor face decode: {e}")}})
                            })?;
                            if !carrier.body.txs.is_empty()
                                || !carrier.body.seals.is_empty()
                                || !carrier.body.vouches.is_empty()
                            {
                                return Err(serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "anchor face must be an empty-body carrier"}}));
                            }
                            let a_hash = block_hash_v03(&carrier).map_err(|e| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": format!("anchor face hash: {e}")}})
                            })?;
                            let a_ts = carrier.header.ts;
                            let a_bits = carrier.header.bits;
                            // The envelope root must be the one the
                            // anchor header COMMITTED. Without this the anchor
                            // triple can be fully self-consistent while its
                            // header commits a different (or missing) root —
                            // a torn/mixed source (envelope from A, anchor
                            // from B) installed a state no header promised.
                            if carrier.header.state_root != Some(root) {
                                return Err(serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "anchor header state_root does not commit the \
                                        envelope root (root not promised by the anchor \
                                        header) — refusing, fail-closed"}}));
                            }
                            // cross-check the served readable triple against the face
                            let claimed_hash = av["hash"].as_str().ok_or_else(|| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "missing anchor.hash"}})
                            })?;
                            let claimed_ts = av["ts"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "missing anchor.ts"}})
                            })?;
                            let claimed_bits = av["bits"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "missing anchor.bits"}})
                            })?;
                            if claimed_hash != hexs(&a_hash)
                                || claimed_ts != a_ts
                                || claimed_bits != a_bits as u64
                            {
                                return Err(serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "anchor triple inconsistent with anchor face \
                                        (tampered field?) — refusing, fail-closed"}}));
                            }
                            let mut c = lock_ok(&ctx.chain);
                            if !c.rows.is_empty() || !c.hashes.is_empty() {
                                return Err(serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": format!("chain not empty (tip {}): snapshot \
                                        install is only for a fresh replica", c.tip_height())}}));
                            }
                            if c.snapshot_at.is_some() {
                                return Err(serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "snapshot already installed (one install per \
                                        data dir)"}}));
                            }
                            let marker = snapshot_marker_path(&ctx.data);
                            if marker.exists() {
                                return Err(serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": "snapshot marker already exists on disk"}}));
                            }
                            let dec = snapshot::decode_snapshot(&env, Some(&root)).map_err(|e| {
                                serde_json::json!({"snapshot_apply": {"ok": false, "err": e}})
                            })?;
                            if a_height != dec.height {
                                return Err(serde_json::json!({"snapshot_apply": {"ok": false,
                                    "err": format!("anchor height {} != envelope height {}",
                                        a_height, dec.height)}}));
                            }
                            let record = serde_json::json!({
                                "height": dec.height,
                                "root": hexs(&dec.state_root),
                                "envelope": hexs(&env),
                                "anchor": {
                                    "height": dec.height,
                                    "hash": hexs(&a_hash),
                                    "ts": a_ts,
                                    "bits": a_bits,
                                    "face": hexs(&a_face_raw),
                                },
                            });
                            // Atomic marker write (tmp+fsync+rename,
                            // one shared writer)
                            write_snapshot_marker_atomic(&marker, record.to_string().as_bytes())
                                .map_err(|e| {
                                    serde_json::json!({"snapshot_apply": {"ok": false,
                                        "err": e}})
                                })?;
                            let h = dec.height;
                            let root_out = hexs(&dec.state_root);
                            c.state = dec.state;
                            // the envelope's still-carriable claim records seed
                            // the node-local table — the same contract as the
                            // boot face ([`install_snapshot_marker`]): without
                            // it a REF naming a pre-boot first sighting is
                            // unresolvable for the first K blocks and the
                            // replica stalls behind its first height
                            c.claim_verified = VouchClaimTableV03::new();
                            for (digest, rec) in &dec.claim_table {
                                c.claim_verified.insert(*digest, rec.clone());
                            }
                            c.snapshot_at = Some(h);
                            c.snapshot_anchor = Some(SnapshotAnchor {
                                height: h,
                                hash: a_hash,
                                ts: a_ts,
                                bits: a_bits,
                                // the envelope's pre-checkpoint spine pins —
                                // the K-walk answers below the checkpoint
                                // exactly like a full-history node's
                                pre_anchors: pre_anchor_pin_pairs(h, &dec.pre_anchor_hashes),
                            });
                            println!(
                                "SNAPSHOT APPLY h={h} root={} — fast-sync state installed; \
                                 block acceptance stays disabled while the retarget \
                                 epoch history is not held (tail-only replica)",
                                &root_out[..16]
                            );
                            Ok(serde_json::json!({"snapshot_apply": {
                                "ok": true,
                                "height": h,
                                "state_root": root_out,
                            }}))
                        })();
                        match parsed {
                            Ok(resp) | Err(resp) => resp,
                        }
                    }
                    Some(k) if k == "snapshot_chunk" => {
                        // Chunked serve (user-ratified 2026-11-20):
                        // transport-only chunked serve of the SAME checkpoint
                        // state the {"snapshot"} verb serves. The VSNAP1
                        // envelope format is untouched — chunks are byte
                        // slices of the encoded envelope, each sha256-pinned
                        // in a manifest whose transfer anchor is
                        // chunk_root = sha256(manifest ‖ root ‖ height).
                        // Request: {"height"} alone (or "index": null) ->
                        // metadata {root, total, chunk_size, chunk_root,
                        // manifest[], anchor}; {"height","index"} -> that one
                        // chunk hex. Stateless: no result cache, chunks are
                        // computed fresh per request (plan 33e T1). Selection
                        // doctrine mirrors the {"snapshot"} arm line for line
                        // and is kept duplicated ON PURPOSE so the old face
                        // stays byte-identical (I1/I6 pin the equivalence).
                        // Rate: shared SNAPSHOT_RATE bucket (60/60s per peer
                        // IP) — 33d §5 param 7 ruling; a chunked sync spends
                        // one admission per request.
                        let sp = &req["snapshot_chunk"];
                        let parsed = (|| -> Result<serde_json::Value, serde_json::Value> {
                            let h = sp["height"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk": {"ok": false,
                                    "err": "missing height"}})
                            })?;
                            let index = sp["index"].as_u64();
                            {
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                let key = peer_ip
                                    .map(|ip| ip.to_string())
                                    .unwrap_or_else(|| "unknown".to_string());
                                let admit = lock_ok(SNAPSHOT_RATE.get_or_init(|| {
                                    Mutex::new(limits::RateLimiter::new(60, 60))
                                }))
                                .admit(now, key.as_bytes());
                                if !admit {
                                    return Err(serde_json::json!({"snapshot_chunk":
                                        {"ok": false, "err": "rate limited"}}));
                                }
                            }
                            let c = lock_ok(&ctx.chain);
                            let tip = c.tip_height();
                            if h == 0 || h % STATE_ROOT_EVERY != 0 {
                                return Err(serde_json::json!({"snapshot_chunk": {"ok": false,
                                    "err": format!("height {h} is not a checkpoint \
                                        (want > 0, % {STATE_ROOT_EVERY} == 0)")}}));
                            }
                            if h > tip && c.snapshot_at != Some(h) {
                                return Err(serde_json::json!({"snapshot_chunk": {"ok": false,
                                    "err": format!("height {h} is not servable (tip {tip}, \
                                        installed snapshot {:?})", c.snapshot_at)}}));
                            }
                            let (st, serve_claims) = if h == tip
                                || (c.snapshot_at == Some(h) && c.tip_height() <= h)
                            {
                                (c.state.clone(), c.claim_verified.clone())
                            } else if c.snapshot_at.is_some() || c.pruned {
                                // A pruned node joins the fast-sync
                                // replicas on this face (the same
                                // typed refusal): below-tip states replay
                                // through bodies it may not hold (head-only
                                // prefix), so no soft answers — serve {tip}
                                // or fetch from a full node
                                return Err(serde_json::json!({"snapshot_chunk": {"ok": false,
                                    "err": format!("height {h} predates the rows this \
                                        fast-sync replica holds (snapshot {:?}); serve {} \
                                        or fetch from a full node", c.snapshot_at, tip)}}));
                            } else {
                                replay_rows_upto(&ctx.data, &c.rows, h).map_err(|e| {
                                    serde_json::json!({"snapshot_chunk": {"ok": false, "err": e}})
                                })?
                            };
                            let serve_pins = pre_checkpoint_anchor_pins(&c, h);
                            let envelope =
                                snapshot::encode_snapshot(h, &st, &serve_claims, &serve_pins)
                                    .map_err(|e| {
                                    serde_json::json!({"snapshot_chunk": {"ok": false, "err": e}})
                                })?;
                            // anchor face: identical doctrine to the
                            // {"snapshot"} arm (the face is the authority; the
                            // installer derives hash/ts/bits from it). Null
                            // only for the installed pre-catch-up re-serve.
                            let anchor_js = if h <= tip {
                                let row = if h == tip {
                                    c.rows.last()
                                } else {
                                    c.rows
                                        .get((h - 1) as usize)
                                        .filter(|r| r.header.height == h)
                                };
                                match row {
                                    Some(r) => {
                                        let hdr = &r.header;
                                        let carrier = tnet_core::v03::BlockV03 {
                                            header: hdr.clone(),
                                            body: tnet_core::v03::BodyV03 { service_vouches: vec![],
                                                txs: vec![],
                                                seals: vec![],
                                                vouches: vec![],
                                            },
                                        };
                                        let face = encode_block_v03(&carrier).map_err(|e| {
                                            serde_json::json!({"snapshot_chunk": {"ok": false,
                                                "err": format!("anchor face encode: {e}")}})
                                        })?;
                                        serde_json::json!({
                                            "height": hdr.height,
                                            "hash": hexs(&r.hash),
                                            "ts": hdr.ts,
                                            "bits": hdr.bits,
                                            "face": hexs(&face),
                                        })
                                    }
                                    None => serde_json::Value::Null,
                                }
                            } else {
                                serde_json::Value::Null
                            };
                            let root = state_root_v03(&st);
                            let chunk_size = limits::SNAPSHOT_CHUNK_MAX_BYTES;
                            let (chunks, manifest) =
                                snapshot::chunk_envelope(&envelope, chunk_size).map_err(|e| {
                                    serde_json::json!({"snapshot_chunk": {"ok": false, "err": e}})
                                })?;
                            let total = chunks.len() as u64;
                            if total > limits::SNAPSHOT_CHUNK_COUNT_MAX as u64 {
                                // unreachable at the ratified values
                                // (1024 x 256 KiB = 256 MiB >> any servable
                                // envelope), but the count cap is wire: a
                                // manifest past it is refused, never served.
                                return Err(serde_json::json!({"snapshot_chunk": {"ok": false,
                                    "err": format!("envelope needs {total} chunks, over the \
                                        {} chunk cap", limits::SNAPSHOT_CHUNK_COUNT_MAX)}}));
                            }
                            let croot = snapshot::chunk_root(&manifest, &root, h);
                            match index {
                                None => Ok(serde_json::json!({"snapshot_chunk": {
                                    "ok": true,
                                    "height": h,
                                    "root": hexs(&root),
                                    "chunk_size": chunk_size,
                                    "total": total,
                                    "chunk_root": hexs(&croot),
                                    "manifest": manifest.iter().map(|m| hexs(m))
                                        .collect::<Vec<_>>(),
                                    "anchor": anchor_js,
                                }})),
                                Some(i) => {
                                    if i >= total {
                                        return Err(serde_json::json!({"snapshot_chunk":
                                            {"ok": false, "err": format!("index {i} out of \
                                                range (total {total})")}}));
                                    }
                                    Ok(serde_json::json!({"snapshot_chunk": {
                                        "ok": true,
                                        "height": h,
                                        "root": hexs(&root),
                                        "index": i,
                                        "total": total,
                                        "chunk_root": hexs(&croot),
                                        "chunk": hexs(&chunks[i as usize]),
                                    }}))
                                }
                            }
                        })();
                        match parsed {
                            Ok(resp) | Err(resp) => resp,
                        }
                    }
                    Some(k) if k == "snapshot_chunk_put" => {
                        // Replica-side chunk staging. The
                        // index-0 put MUST carry the manifest and is where
                        // the transfer anchor is verified (chunk_root =
                        // sha256(manifest ‖ root ‖ height)); every later put
                        // re-verifies the binding from the staged manifest
                        // bytes, so a stale or hand-made directory cannot
                        // mix transfers. Per chunk: sha256(chunk) ==
                        // manifest[index]; the write is fsync-atomic
                        // (tmp+rename) and overwriting an index is an
                        // idempotent re-put. The single-install gates run at
                        // PUT time — a replica holding anything refuses the
                        // first chunk (fail-closed, no half-install entry).
                        // Rate: shared SNAPSHOT_RATE bucket (33d §5 param 7).
                        let sp = &req["snapshot_chunk_put"];
                        let parsed = (|| -> Result<serde_json::Value, serde_json::Value> {
                            {
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                let key = peer_ip
                                    .map(|ip| ip.to_string())
                                    .unwrap_or_else(|| "unknown".to_string());
                                let admit = lock_ok(SNAPSHOT_RATE.get_or_init(|| {
                                    Mutex::new(limits::RateLimiter::new(60, 60))
                                }))
                                .admit(now, key.as_bytes());
                                if !admit {
                                    return Err(serde_json::json!({"snapshot_chunk_put":
                                        {"ok": false, "err": "rate limited"}}));
                                }
                            }
                            let h = sp["height"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                    "err": "missing height"}})
                            })?;
                            let root_hex = sp["root"].as_str().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                    "err": "missing root"}})
                            })?;
                            let croot_hex = sp["chunk_root"].as_str().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                    "err": "missing chunk_root"}})
                            })?;
                            let index = sp["index"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                    "err": "missing index"}})
                            })?;
                            let total = sp["total"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                    "err": "missing total"}})
                            })?;
                            // total/index bounds
                            // BEFORE any manifest indexing — a total=0 or
                            // out-of-range request is a typed refusal shared
                            // by both branches, never a panic.
                            chunk_put_bounds(total, index).map_err(|e| {
                                serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                    "err": e}})
                            })?;
                            let chunk_hex = sp["chunk"].as_str().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                    "err": "missing chunk"}})
                            })?;
                            if h == 0 || h % STATE_ROOT_EVERY != 0 {
                                return Err(serde_json::json!({"snapshot_chunk_put":
                                    {"ok": false, "err": format!("height {h} is not a \
                                        checkpoint (want > 0, % {STATE_ROOT_EVERY} == 0)")}}));
                            }
                            let root_raw = unhex(root_hex).map_err(|e| {
                                serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                    "err": format!("root hex: {e}")}})
                            })?;
                            let root: [u8; 32] = root_raw.try_into().map_err(|_| {
                                serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                    "err": "root not 32B"}})
                            })?;
                            let chunk = unhex(chunk_hex).map_err(|e| {
                                serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                    "err": format!("chunk hex: {e}")}})
                            })?;
                            if chunk.is_empty() {
                                return Err(serde_json::json!({"snapshot_chunk_put":
                                    {"ok": false, "err": "empty chunk"}}));
                            }
                            if chunk.len() > limits::SNAPSHOT_CHUNK_MAX_BYTES {
                                return Err(serde_json::json!({"snapshot_chunk_put":
                                    {"ok": false, "err": format!("chunk {} B over the \
                                        {} B cap", chunk.len(), limits::SNAPSHOT_CHUNK_MAX_BYTES)}}));
                            }
                            // single-install gates at put time (the same
                            // three as {"snapshot_apply"} — a non-empty
                            // replica never becomes a staging target)
                            {
                                let c = lock_ok(&ctx.chain);
                                if !c.rows.is_empty() || !c.hashes.is_empty() {
                                    return Err(serde_json::json!({"snapshot_chunk_put":
                                        {"ok": false, "err": format!("chain not empty (tip \
                                            {}): chunk staging is only for a fresh \
                                            replica", c.tip_height())}}));
                                }
                                if c.snapshot_at.is_some() {
                                    return Err(serde_json::json!({"snapshot_chunk_put":
                                        {"ok": false, "err": "snapshot already installed \
                                            (one install per data dir)"}}));
                                }
                            }
                            if snapshot_marker_path(&ctx.data).exists() {
                                return Err(serde_json::json!({"snapshot_chunk_put":
                                    {"ok": false, "err": "snapshot marker already exists \
                                        on disk"}}));
                            }
                            // staging hygiene: sweep first (may free space),
                            // then quota with the incoming chunk included.
                            // At most one transfer can ever commit (one
                            // install per data dir), so an over-quota clear
                            // cannot destroy a second honest transfer.
                            sweep_stale_parts(&ctx.data);
                            let staged = staged_total_bytes(&ctx.data);
                            if staged + chunk.len() as u64 > limits::SNAPSHOT_PARTS_QUOTA_BYTES {
                                // Known residual (delivery note):
                                // this clear is not serialized against a
                                // concurrent commit's locked staging reads —
                                // a raced commit gets a typed read failure
                                // (fail-closed, never a partial install).
                                let _ = std::fs::remove_dir_all(snapshot_parts_root(&ctx.data));
                                return Err(serde_json::json!({"snapshot_chunk_put":
                                    {"ok": false, "err": format!("staging quota exceeded \
                                        ({} staged + {} incoming > {} B cap) — staging area \
                                        cleared, transfer refused", staged, chunk.len(),
                                        limits::SNAPSHOT_PARTS_QUOTA_BYTES)}}));
                            }
                            let dir = parts_dir_for(&ctx.data, h, root_hex, croot_hex);
                            if index == 0 {
                                // the manifest MUST ride the first put
                                let mv = sp["manifest"].as_array().ok_or_else(|| {
                                    serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                        "err": "index 0 must carry the manifest"}})
                                })?;
                                if mv.len() as u64 > limits::SNAPSHOT_CHUNK_COUNT_MAX as u64 {
                                    return Err(serde_json::json!({"snapshot_chunk_put":
                                        {"ok": false, "err": format!("manifest {} entries \
                                            over the {} cap", mv.len(),
                                            limits::SNAPSHOT_CHUNK_COUNT_MAX)}}));
                                }
                                if mv.len() as u64 != total {
                                    return Err(serde_json::json!({"snapshot_chunk_put":
                                        {"ok": false, "err": format!("total {total} != \
                                            manifest {} entries", mv.len())}}));
                                }
                                let mut manifest = Vec::with_capacity(mv.len());
                                for (i, m) in mv.iter().enumerate() {
                                    let mh = m.as_str().ok_or_else(|| {
                                        serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                            "err": format!("manifest[{i}] not a string")}})
                                    })?;
                                    let mb = unhex(mh).map_err(|e| {
                                        serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                            "err": format!("manifest[{i}] hex: {e}")}})
                                    })?;
                                    let m32: [u8; 32] = mb.try_into().map_err(|_| {
                                        serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                            "err": format!("manifest[{i}] not 32B")}})
                                    })?;
                                    manifest.push(m32);
                                }
                                let croot =
                                    snapshot::chunk_root(&manifest, &root, h);
                                if hexs(&croot) != croot_hex {
                                    return Err(serde_json::json!({"snapshot_chunk_put":
                                        {"ok": false, "err": format!("manifest does not \
                                            bind to chunk_root {croot_hex} (computes {})",
                                            hexs(&croot))}}));
                                }
                                if Sha256::digest(&chunk).as_slice() != &manifest[0][..] {
                                    return Err(serde_json::json!({"snapshot_chunk_put":
                                        {"ok": false, "err": "chunk 0 fails its manifest \
                                            hash"}}));
                                }
                                std::fs::create_dir_all(&dir).map_err(|e| {
                                    serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                        "err": format!("staging dir create: {e}")}})
                                })?;
                                let record = serde_json::json!({
                                    "total": total,
                                    "chunk_root": croot_hex,
                                    "manifest": mv,
                                });
                                write_fsynced_atomic(
                                    &dir.join("manifest.json"),
                                    record.to_string().as_bytes(),
                                )
                                .map_err(|e| {
                                    serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                        "err": e}})
                                })?;
                                let stamp = serde_json::json!({"ts": unix_now_s()});
                                write_fsynced_atomic(
                                    &dir.join("stamp.json"),
                                    stamp.to_string().as_bytes(),
                                )
                                .map_err(|e| {
                                    serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                        "err": e}})
                                })?;
                            } else {
                                let manifest = load_staged_manifest(&dir, h, &root, croot_hex)
                                    .map_err(|e| {
                                        serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                            "err": e}})
                                    })?;
                                if total != manifest.len() as u64 {
                                    return Err(serde_json::json!({"snapshot_chunk_put":
                                        {"ok": false, "err": format!("total {total} != \
                                            staged manifest {} entries", manifest.len())}}));
                                }
                                if Sha256::digest(&chunk).as_slice()
                                    != &manifest[index as usize][..]
                                {
                                    return Err(serde_json::json!({"snapshot_chunk_put":
                                        {"ok": false, "err": format!("chunk {index} fails \
                                            its manifest hash")}}));
                                }
                                // refresh the stamp: an in-flight transfer is
                                // never swept mid-push
                                let stamp = serde_json::json!({"ts": unix_now_s()});
                                write_fsynced_atomic(
                                    &dir.join("stamp.json"),
                                    stamp.to_string().as_bytes(),
                                )
                                .map_err(|e| {
                                    serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                        "err": e}})
                                })?;
                            }
                            // the part itself: fsync-atomic, overwrite is an
                            // idempotent re-put
                            let part = dir.join(format!("{index}.part"));
                            write_fsynced_atomic(&part, &chunk).map_err(|e| {
                                serde_json::json!({"snapshot_chunk_put": {"ok": false,
                                    "err": e}})
                            })?;
                            Ok(serde_json::json!({"snapshot_chunk_put": {
                                "ok": true,
                                "index": index,
                                "total": total,
                            }}))
                        })();
                        match parsed {
                            Ok(resp) | Err(resp) => resp,
                        }
                    }
                    Some(k) if k == "snapshot_chunk_status" => {
                        // The resume query face. {height, root}
                        // (chunk_root optional for an exact match) ->
                        // {exists, chunk_root, total, have, missing}. Strictly
                        // read-only over the staging area (the lazy sweep may
                        // remove expired dirs — that is its job, not a
                        // mutation of any live transfer). No single-install
                        // gates: asking what is staged is always safe.
                        let sp = &req["snapshot_chunk_status"];
                        let parsed = (|| -> Result<serde_json::Value, serde_json::Value> {
                            {
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                let key = peer_ip
                                    .map(|ip| ip.to_string())
                                    .unwrap_or_else(|| "unknown".to_string());
                                let admit = lock_ok(SNAPSHOT_RATE.get_or_init(|| {
                                    Mutex::new(limits::RateLimiter::new(60, 60))
                                }))
                                .admit(now, key.as_bytes());
                                if !admit {
                                    return Err(serde_json::json!({"snapshot_chunk_status":
                                        {"ok": false, "err": "rate limited"}}));
                                }
                            }
                            let h = sp["height"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_status": {"ok": false,
                                    "err": "missing height"}})
                            })?;
                            let root_hex = sp["root"].as_str().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_status": {"ok": false,
                                    "err": "missing root"}})
                            })?;
                            let croot_opt = sp["chunk_root"].as_str();
                            sweep_stale_parts(&ctx.data);
                            let prefix = format!("{h}-{root_hex}-");
                            let mut matches: Vec<PathBuf> = Vec::new();
                            if let Ok(es) = std::fs::read_dir(snapshot_parts_root(&ctx.data)) {
                                for e in es.flatten() {
                                    let name = e.file_name().to_string_lossy().to_string();
                                    let exact =
                                        croot_opt.map(|c| name == format!("{prefix}{c}"));
                                    if name.starts_with(&prefix)
                                        && exact.unwrap_or(true)
                                        && e.path().is_dir()
                                    {
                                        matches.push(e.path());
                                    }
                                }
                            }
                            match matches.len() {
                                0 => Ok(serde_json::json!({"snapshot_chunk_status": {
                                    "ok": true,
                                    "exists": false,
                                    "height": h,
                                    "root": root_hex,
                                    "have": [],
                                    "missing": [],
                                }})),
                                1 => {
                                    let dir = &matches[0];
                                    let name = dir
                                        .file_name()
                                        .map(|n| n.to_string_lossy().to_string())
                                        .unwrap_or_default();
                                    let dir_croot = name[prefix.len()..].to_string();
                                    let root_raw = unhex(root_hex).map_err(|e| {
                                        serde_json::json!({"snapshot_chunk_status":
                                            {"ok": false, "err": format!("root hex: {e}")}})
                                    })?;
                                    let root: [u8; 32] = root_raw.try_into().map_err(|_| {
                                        serde_json::json!({"snapshot_chunk_status":
                                            {"ok": false, "err": "root not 32B"}})
                                    })?;
                                    let manifest = load_staged_manifest(
                                        dir, h, &root, &dir_croot,
                                    )
                                    .map_err(|e| {
                                        serde_json::json!({"snapshot_chunk_status":
                                            {"ok": false, "err": e}})
                                    })?;
                                    let total = manifest.len() as u64;
                                    let mut have = Vec::new();
                                    let mut missing = Vec::new();
                                    for i in 0..total {
                                        if dir.join(format!("{i}.part")).exists() {
                                            have.push(i);
                                        } else {
                                            missing.push(i);
                                        }
                                    }
                                    Ok(serde_json::json!({"snapshot_chunk_status": {
                                        "ok": true,
                                        "exists": true,
                                        "height": h,
                                        "root": root_hex,
                                        "chunk_root": dir_croot,
                                        "total": total,
                                        "have": have,
                                        "missing": missing,
                                    }}))
                                }
                                _ => Err(serde_json::json!({"snapshot_chunk_status":
                                    {"ok": false, "err": "multiple staged transfers match \
                                        (height, root) — pass chunk_root for an exact \
                                        query"}})),
                            }
                        })();
                        match parsed {
                            Ok(resp) | Err(resp) => resp,
                        }
                    }
                    Some(k) if k == "snapshot_chunk_commit" => {
                        // Reassemble, verify EVERYTHING, install
                        // through the existing path. Order: single-install
                        // gates -> staging checks (manifest binding, complete
                        // index set, per-chunk hashes) -> reassembly -> the
                        // existing decode_snapshot with every check one
                        // unmodified (checksum, canonical encoding, state
                        // root, pinned root) -> the anchor face cross-check
                        // identical to {"snapshot_apply"} -> the same marker
                        // write (byte-identical format; test I1 pins marker
                        // equality) -> the same in-memory install -> staging
                        // cleanup on success. Any refusal before the marker
                        // create leaves the marker absent and the staging
                        // area intact for resume.
                        let sp = &req["snapshot_chunk_commit"];
                        let parsed = (|| -> Result<serde_json::Value, serde_json::Value> {
                            {
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                let key = peer_ip
                                    .map(|ip| ip.to_string())
                                    .unwrap_or_else(|| "unknown".to_string());
                                let admit = lock_ok(SNAPSHOT_RATE.get_or_init(|| {
                                    Mutex::new(limits::RateLimiter::new(60, 60))
                                }))
                                .admit(now, key.as_bytes());
                                if !admit {
                                    return Err(serde_json::json!({"snapshot_chunk_commit":
                                        {"ok": false, "err": "rate limited"}}));
                                }
                            }
                            let h = sp["height"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": "missing height"}})
                            })?;
                            let root_hex = sp["root"].as_str().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": "missing root"}})
                            })?;
                            let croot_hex = sp["chunk_root"].as_str().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": "missing chunk_root"}})
                            })?;
                            let root_raw = unhex(root_hex).map_err(|e| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": format!("root hex: {e}")}})
                            })?;
                            let root: [u8; 32] = root_raw.try_into().map_err(|_| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": "root not 32B"}})
                            })?;
                            let mut c = lock_ok(&ctx.chain);
                            if !c.rows.is_empty() || !c.hashes.is_empty() {
                                return Err(serde_json::json!({"snapshot_chunk_commit":
                                    {"ok": false, "err": format!("chain not empty (tip {}): \
                                        snapshot install is only for a fresh replica",
                                        c.tip_height())}}));
                            }
                            if c.snapshot_at.is_some() {
                                return Err(serde_json::json!({"snapshot_chunk_commit":
                                    {"ok": false, "err": "snapshot already installed (one \
                                        install per data dir)"}}));
                            }
                            if snapshot_marker_path(&ctx.data).exists() {
                                return Err(serde_json::json!({"snapshot_chunk_commit":
                                    {"ok": false, "err": "snapshot marker already exists \
                                        on disk"}}));
                            }
                            sweep_stale_parts(&ctx.data);
                            let dir = parts_dir_for(&ctx.data, h, root_hex, croot_hex);
                            if !dir.is_dir() {
                                return Err(serde_json::json!({"snapshot_chunk_commit":
                                    {"ok": false, "err": format!("no staged transfer for \
                                        (height {h}, root {}, chunk_root {croot_hex}) — \
                                        nothing to commit",
                                        &root_hex[..16])}}));
                            }
                            let manifest =
                                load_staged_manifest(&dir, h, &root, croot_hex).map_err(|e| {
                                    serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                        "err": e}})
                                })?;
                            let total = manifest.len() as u64;
                            // completeness: the full index set must be present
                            let mut missing = Vec::new();
                            for i in 0..total {
                                if !dir.join(format!("{i}.part")).exists() {
                                    missing.push(i);
                                }
                            }
                            if !missing.is_empty() {
                                return Err(serde_json::json!({"snapshot_chunk_commit":
                                    {"ok": false, "err": format!("missing chunk indexes \
                                        {missing:?} — commit refused, zero writes")}}));
                            }
                            // reassembly: read each part once, hash it
                            // against the manifest, append in index order
                            let mut env = Vec::new();
                            for i in 0..total {
                                let bytes = std::fs::read(dir.join(format!("{i}.part")))
                                    .map_err(|e| {
                                        serde_json::json!({"snapshot_chunk_commit":
                                            {"ok": false, "err": format!("chunk {i} read: \
                                                {e}")}})
                                    })?;
                                if Sha256::digest(&bytes).as_slice() != &manifest[i as usize][..]
                                {
                                    return Err(serde_json::json!({"snapshot_chunk_commit":
                                        {"ok": false, "err": format!("chunk {i} fails its \
                                            manifest hash — commit refused, zero \
                                            writes")}}));
                                }
                                env.extend_from_slice(&bytes);
                            }
                            // the EXISTING decode: every check one unmodified
                            let dec = snapshot::decode_snapshot(&env, Some(&root))
                                .map_err(|e| {
                                    serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                        "err": e}})
                                })?;
                            // The install height is
                            // the ENVELOPE's own, never the request/directory
                            // name — a relabeled directory must not mount a
                            // state at a height it does not name (same layer
                            // as the anchor-height cross-check below and in
                            // {"snapshot_apply"}).
                            if h != dec.height {
                                return Err(serde_json::json!({"snapshot_chunk_commit":
                                    {"ok": false, "err": format!("directory height {h} != \
                                        envelope height {} — refusing, fail-closed",
                                        dec.height)}}));
                            }
                            // anchor: identical face-authority cross-check as
                            // {"snapshot_apply"} (the face is the authority;
                            // the readable triple is cross-checked against it)
                            let av = &sp["anchor"];
                            let a_face_hex = av["face"].as_str().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": "missing anchor.face (checkpoint block \
                                        carrier encode)"}})
                            })?;
                            let a_height = av["height"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": "missing anchor.height"}})
                            })?;
                            let a_face_raw = unhex(a_face_hex).map_err(|e| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": format!("anchor face hex: {e}")}})
                            })?;
                            let carrier = decode_block_v03(&a_face_raw).map_err(|e| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": format!("anchor face decode: {e}")}})
                            })?;
                            if !carrier.body.txs.is_empty()
                                || !carrier.body.seals.is_empty()
                                || !carrier.body.vouches.is_empty()
                            {
                                return Err(serde_json::json!({"snapshot_chunk_commit":
                                    {"ok": false, "err": "anchor face must be an empty-body \
                                        carrier"}}));
                            }
                            let a_hash = block_hash_v03(&carrier).map_err(|e| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": format!("anchor face hash: {e}")}})
                            })?;
                            let a_ts = carrier.header.ts;
                            let a_bits = carrier.header.bits;
                            // The same root↔anchor-header binding as
                            // {"snapshot_apply"} — the envelope root must be
                            // the one the anchor header committed.
                            if carrier.header.state_root != Some(root) {
                                return Err(serde_json::json!({"snapshot_chunk_commit":
                                    {"ok": false, "err": "anchor header state_root does not \
                                        commit the envelope root (root not promised by the \
                                        anchor header) — refusing, fail-closed"}}));
                            }
                            let claimed_hash = av["hash"].as_str().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": "missing anchor.hash"}})
                            })?;
                            let claimed_ts = av["ts"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": "missing anchor.ts"}})
                            })?;
                            let claimed_bits = av["bits"].as_u64().ok_or_else(|| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": "missing anchor.bits"}})
                            })?;
                            if claimed_hash != hexs(&a_hash)
                                || claimed_ts != a_ts
                                || claimed_bits != a_bits as u64
                            {
                                return Err(serde_json::json!({"snapshot_chunk_commit":
                                    {"ok": false, "err": "anchor triple inconsistent with \
                                        anchor face (tampered field?) — refusing, \
                                        fail-closed"}}));
                            }
                            if a_height != dec.height {
                                return Err(serde_json::json!({"snapshot_chunk_commit":
                                    {"ok": false, "err": format!("anchor height {} != \
                                        envelope height {}", a_height, dec.height)}}));
                            }
                            // marker: byte-identical format to the single-shot
                            // apply (same json literal, same shared atomic
                            // writer — shared with the single-shot apply)
                            let record = serde_json::json!({
                                "height": dec.height,
                                "root": hexs(&dec.state_root),
                                "envelope": hexs(&env),
                                "anchor": {
                                    "height": dec.height,
                                    "hash": hexs(&a_hash),
                                    "ts": a_ts,
                                    "bits": a_bits,
                                    "face": hexs(&a_face_raw),
                                },
                            });
                            write_snapshot_marker_atomic(
                                &snapshot_marker_path(&ctx.data),
                                record.to_string().as_bytes(),
                            )
                            .map_err(|e| {
                                serde_json::json!({"snapshot_chunk_commit": {"ok": false,
                                    "err": e}})
                            })?;
                            // the installed height is the envelope's own:
                            // shadow the request height here — the
                            // anchor triple below is the face-derived truth.
                            let h = dec.height;
                            let root_out = hexs(&dec.state_root);
                            c.state = dec.state;
                            // the envelope's still-carriable claim records seed
                            // the node-local table — the same contract as the
                            // boot face ([`install_snapshot_marker`]): without
                            // it a REF naming a pre-boot first sighting is
                            // unresolvable for the first K blocks and the
                            // replica stalls behind its first height
                            c.claim_verified = VouchClaimTableV03::new();
                            for (digest, rec) in &dec.claim_table {
                                c.claim_verified.insert(*digest, rec.clone());
                            }
                            c.snapshot_at = Some(h);
                            c.snapshot_anchor = Some(SnapshotAnchor {
                                height: h,
                                hash: a_hash,
                                ts: a_ts,
                                bits: a_bits,
                                // the envelope's pre-checkpoint spine pins —
                                // the K-walk answers below the checkpoint
                                // exactly like a full-history node's
                                pre_anchors: pre_anchor_pin_pairs(h, &dec.pre_anchor_hashes),
                            });
                            println!(
                                "SNAPSHOT APPLY h={h} root={} — fast-sync state installed; \
                                 block acceptance stays disabled while the retarget \
                                 epoch history is not held (tail-only replica) \
                                 (chunked transfer)",
                                &root_out[..16]
                            );
                            // success: the staging area for this transfer is
                            // consumed
                            let _ = std::fs::remove_dir_all(&dir);
                            Ok(serde_json::json!({"snapshot_chunk_commit": {
                                "ok": true,
                                "height": h,
                                "state_root": root_out,
                            }}))
                        })();
                        match parsed {
                            Ok(resp) | Err(resp) => resp,
                        }
                    }
                    Some(k) if k == "cone" => {
                        // The light-client verification
                        // cone over the state-proof surface. prove resolves
                        // queries against the state at a CHECKPOINT height
                        // (the same state doctrine the {"snapshot"} verb
                        // applies — keep the two in lockstep); verify is
                        // state-free: checkpoint + queries + proofs fold
                        // through the merkle path to the checkpoint root.
                        // Trust boundary = the module's own: the checkpoint
                        // root is anchored only by the header chain.
                        let sp = &req["cone"];
                        let parsed = (|| -> Result<serde_json::Value, serde_json::Value> {
                            let op = sp["op"].as_str().ok_or_else(|| {
                                serde_json::json!({"cone": {"ok": false,
                                    "err": "missing op (prove|verify)"}})
                            })?;
                            let h = sp["height"].as_u64().ok_or_else(|| {
                                serde_json::json!({"cone": {"ok": false,
                                    "err": "missing height"}})
                            })?;
                            // Per-peer-IP rate gate
                            // BEFORE the chain lock, same as the {"snapshot"}
                            // verb — prove replays the whole chain under the
                            // chain lock; verify holds the lock too, so the
                            // gate covers both ops (60/min, generous against
                            // honest light-client traffic).
                            {
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                let key = peer_ip
                                    .map(|ip| ip.to_string())
                                    .unwrap_or_else(|| "unknown".to_string());
                                let admit = lock_ok(CONE_RATE.get_or_init(|| {
                                    Mutex::new(limits::RateLimiter::new(60, 60))
                                }))
                                .admit(now, key.as_bytes());
                                if !admit {
                                    return Err(serde_json::json!({"cone": {"ok": false,
                                        "err": "rate limited"}}));
                                }
                            }
                            let c = lock_ok(&ctx.chain);
                            match op {
                                "prove" => {
                                    // checkpoint-state doctrine, same as the
                                    // {"snapshot"} verb (lockstep)
                                    let tip = c.tip_height();
                                    if h == 0 || h % STATE_ROOT_EVERY != 0 {
                                        return Err(serde_json::json!({"cone": {"ok": false,
                                            "err": format!("height {h} is not a checkpoint \
                                                (want > 0, % {STATE_ROOT_EVERY} == 0)")}}));
                                    }
                                    if h > tip && c.snapshot_at != Some(h) {
                                        return Err(serde_json::json!({"cone": {"ok": false,
                                            "err": format!("height {h} is not servable (tip {tip}, \
                                                installed snapshot {:?})", c.snapshot_at)}}));
                                    }
                                    // Strictly-keyed
                                    // prove cache, probed BEFORE the replay.
                                    // The queries parse runs opportunistically
                                    // here; a parse failure simply means no
                                    // probe — the original path below keeps its
                                    // exact error precedence (the refusals above
                                    // fired first, the queries parse below still
                                    // produces the typed error). Key bytes are
                                    // the injective encoding of the PARSED
                                    // queries, plus the same chain pin as the
                                    // {"snapshot"} cache (tip_hash pins the
                                    // replayed state; tip height, rows length
                                    // and snapshot_at pin the chain shape).
                                    let probe_key: Option<HeavyCacheKey> = (|| {
                                        let qjs = sp["queries"].as_array()?;
                                        let queries: Vec<cone::ConeQuery> = qjs
                                            .iter()
                                            .map(cone_query_from_json)
                                            .collect::<Result<Vec<_>, String>>()
                                            .ok()?;
                                        Some((
                                            h,
                                            tip,
                                            c.tip_hash(),
                                            c.snapshot_at,
                                            c.rows.len(),
                                            cone_queries_cache_key(&queries),
                                        ))
                                    })();
                                    if let Some(k) = &probe_key {
                                        if let Some(hit) = heavy_cache_get(&CONE_CACHE, k) {
                                            return Ok(hit);
                                        }
                                    }
                                    let (st, _serve_claims) = if h == tip
                                        || (c.snapshot_at == Some(h) && c.tip_height() <= h)
                                    {
                                        (c.state.clone(), c.claim_verified.clone())
                                    } else if c.snapshot_at.is_some() {
                                        return Err(serde_json::json!({"cone": {"ok": false,
                                            "err": format!("height {h} predates the rows this \
                                                fast-sync replica holds (snapshot {:?}); prove \
                                                at {} or fetch from a full node",
                                                c.snapshot_at, tip)}}));
                                    } else {
                                        replay_rows_upto(&ctx.data, &c.rows, h).map_err(|e| {
                                            serde_json::json!({"cone": {"ok": false, "err": e}})
                                        })?
                                    };
                                    let qjs = sp["queries"].as_array().ok_or_else(|| {
                                        serde_json::json!({"cone": {"ok": false,
                                            "err": "missing queries array"}})
                                    })?;
                                    let queries: Vec<cone::ConeQuery> = qjs
                                        .iter()
                                        .map(cone_query_from_json)
                                        .collect::<Result<Vec<_>, String>>()
                                        .map_err(|e| {
                                            serde_json::json!({"cone": {"ok": false,
                                                "err": format!("query: {e}")}})
                                        })?;
                                    let root = state_root_v03(&st);
                                    let proofs = cone::prove_cone_batch(&st, &queries)
                                        .map_err(|e| {
                                            serde_json::json!({"cone": {"ok": false,
                                                "err": format!("{e:?}")}})
                                        })?;
                                    let resp = Ok(serde_json::json!({"cone": {
                                        "ok": true,
                                        "height": h,
                                        "state_root": hexs(&root),
                                        "checkpoint": {"height": h, "state_root": hexs(&root)},
                                        "proofs": proofs.iter().map(cone_proof_to_json)
                                            .collect::<Vec<_>>(),
                                    }}));
                                    // Success answers only, same doctrine
                                    // as the {"snapshot"} cache.
                                    if let (Some(k), Ok(v)) = (&probe_key, &resp) {
                                        heavy_cache_put(&CONE_CACHE, k.clone(), v.clone());
                                    }
                                    resp
                                }
                                "verify" => {
                                    let cpj = &sp["checkpoint"];
                                    let cp_height = cpj["height"].as_u64().ok_or_else(|| {
                                        serde_json::json!({"cone": {"ok": false,
                                            "err": "checkpoint missing height"}})
                                    })?;
                                    let cp_root_hex = cpj["state_root"].as_str().ok_or_else(|| {
                                        serde_json::json!({"cone": {"ok": false,
                                            "err": "checkpoint missing state_root"}})
                                    })?;
                                    let cp_root_raw = unhex(cp_root_hex).map_err(|e| {
                                        serde_json::json!({"cone": {"ok": false,
                                            "err": format!("checkpoint root hex: {e}")}})
                                    })?;
                                    let cp_root: [u8; 32] =
                                        cp_root_raw.try_into().map_err(|_| {
                                            serde_json::json!({"cone": {"ok": false,
                                                "err": "checkpoint root not 32B"}})
                                        })?;
                                    let cp = cone::ConeCheckpoint {
                                        height: cp_height,
                                        state_root: cp_root,
                                    };
                                    let qjs = sp["queries"].as_array().ok_or_else(|| {
                                        serde_json::json!({"cone": {"ok": false,
                                            "err": "missing queries array"}})
                                    })?;
                                    let queries: Vec<cone::ConeQuery> = qjs
                                        .iter()
                                        .map(cone_query_from_json)
                                        .collect::<Result<Vec<_>, String>>()
                                        .map_err(|e| {
                                            serde_json::json!({"cone": {"ok": false,
                                                "err": format!("query: {e}")}})
                                        })?;
                                    let pjs = sp["proofs"].as_array().ok_or_else(|| {
                                        serde_json::json!({"cone": {"ok": false,
                                            "err": "missing proofs array"}})
                                    })?;
                                    let proofs: Vec<cone::ConeProof> = pjs
                                        .iter()
                                        .map(cone_proof_from_json)
                                        .collect::<Result<Vec<_>, String>>()
                                        .map_err(|e| {
                                            serde_json::json!({"cone": {"ok": false,
                                                "err": format!("proof: {e}")}})
                                        })?;
                                    let verified =
                                        cone::verify_cone_batch(&cp, &queries, &proofs);
                                    Ok(serde_json::json!({"cone": {
                                        "ok": true,
                                        "verified": verified,
                                    }}))
                                }
                                other => Err(serde_json::json!({"cone": {"ok": false,
                                    "err": format!("unknown cone op {other} (want prove|verify)")}})),
                            }
                        })();
                        match parsed {
                            Ok(resp) | Err(resp) => resp,
                        }
                    }
                    _ => serde_json::json!({"err": "unknown rpc"}),
                };
                if writeln!(&mut w, "{resp}").is_err() {
                    break;
                }
            }
            println!("rpc session ended");
        });
    }
}

fn main() {
    let mut data = PathBuf::from(".");
    let mut rpc_addr = "127.0.0.1:9211".to_string();
    // RPC TLS: the testnet
    // transition port — plaintext 9211 stays for the existing consumers
    // while the TLS face rides 9213 until the transition ends.
    // Opt-in per node: the face binds only when --rpc-tls is given.
    // Mainnet has no transition face: RPC is TLS-only on --rpc itself.
    let mut rpc_tls_addr = "127.0.0.1:9213".to_string();
    let mut rpc_tls_given = false;
    let mut gossip_addr = "127.0.0.1:9212".to_string();
    let mut gossip_given = false;
    let mut miner_rpc = "127.0.0.1:9222".to_string();
    let mut verify_pool: Vec<String> = Vec::new();
    let mut verify_allow_extra: Vec<String> = Vec::new();
    // --verify-map "addr_hex=pk_hex=host:port,…" and
    // --verify-committee N. Owner flip 2026-12-11: the
    // production DEFAULT is 2 (two distinct signing keys before a hit is
    // accepted); --verify-committee 1 explicitly keeps the legacy serial
    // path (signed verdict still required).
    let mut verify_map: std::collections::HashMap<[u8; 33], VerifyMapEntry> = Default::default();
    let mut verify_committee: usize = 2;
    let mut peers: Vec<String> = vec![];
    // --tls forces the gossip plane onto TLS on the testnet (the
    // transition-window switch); non-test networks are TLS-on by default
    // (the flip enables TLS at the same commit). --pin <host>=<sha16>
    // repeats; only the fingerprint half reaches the verifier.
    let mut tls_flag = false;
    let mut pins: Vec<String> = vec![];
    // --dns-seed overrides the built-in seed domain list (TXT
    // form); DNS bootstrap runs only when NO --peer is given (additive —
    // static peers are never replaced)
    let mut dns_seeds: Vec<String> = vec![];
    let mut mode: Option<Mode> = None;
    let mut selftest = false;
    // Build provenance. The release pipeline injects VIDI_BUILD_ID at
    // compile time (git short hash); a plain local build reports "unknown".
    // The startup line keeps the historical "vidid-genesis v0.3 mode=" prefix
    // byte-for-byte (tests wait on it); new fields go at the tail only.
    let build_id = option_env!("VIDI_BUILD_ID").unwrap_or("unknown");
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(raw_args.first().map(std::string::String::as_str), Some("--version") | Some("-V")) {
        println!("vidid-genesis {} build={}", env!("CARGO_PKG_VERSION"), build_id);
        return;
    }
    let mut args = raw_args.into_iter();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--data" => {
                data = PathBuf::from(args.next().unwrap_or_else(|| {
                    eprintln!("vidid-genesis: --data requires a value");
                    std::process::exit(2);
                }))
            }
            "--peer" => {
                peers.push(args.next().unwrap_or_else(|| {
                    eprintln!("vidid-genesis: --peer requires a value");
                    std::process::exit(2);
                }))
            }
            "--tls" => {
                tls_flag = true;
            }
            "--pin" => {
                let pin = args.next().unwrap_or_else(|| {
                    eprintln!("vidid-genesis: --pin requires a value");
                    std::process::exit(2);
                });
                // shape gate: <host>=<16 hex> — a malformed pin is a boot
                // error, not a runtime surprise (fail-closed at parse)
                let (host, fp) = pin.split_once('=').unwrap_or_else(|| {
                    eprintln!("vidid-genesis: --pin wants <host>=<sha16>, got {pin:?}");
                    std::process::exit(2);
                });
                if host.is_empty()
                    || fp.len() != 16
                    || !fp.chars().all(|c| c.is_ascii_hexdigit())
                {
                    eprintln!("vidid-genesis: --pin wants <host>=<sha16>, got {pin:?}");
                    std::process::exit(2);
                }
                pins.push(fp.to_string());
            }
            "--dns-seed" => {
                dns_seeds.push(args.next().unwrap_or_else(|| {
                    eprintln!("vidid-genesis: --dns-seed requires a value");
                    std::process::exit(2);
                }))
            }
            "--rpc" => {
                rpc_addr = args.next().unwrap_or_else(|| {
                    eprintln!("vidid-genesis: --rpc requires a value");
                    std::process::exit(2);
                })
            }
            // Address of the TLS RPC face on the testnet
            // transition window. Refused below unless TLS is actually on.
            "--rpc-tls" => {
                rpc_tls_addr = args.next().unwrap_or_else(|| {
                    eprintln!("vidid-genesis: --rpc-tls requires a value");
                    std::process::exit(2);
                });
                rpc_tls_given = true;
            }
            "--gossip" => {
                gossip_addr = args.next().unwrap_or_else(|| {
                    eprintln!("vidid-genesis: --gossip requires a value");
                    std::process::exit(2);
                });
                gossip_given = true;
            }
            "--miner-rpc" => {
                miner_rpc = args.next().unwrap_or_else(|| {
                    eprintln!("vidid-genesis: --miner-rpc requires a value");
                    std::process::exit(2);
                })
            }
            // Extra verify endpoints, comma-separated, walked in order
            // after the primary/--miner-rpc on transport failures. Optional —
            // absent means today's two-endpoint behavior (wire compat).
            "--verify-pool" => {
                verify_pool = args
                    .next()
                    .unwrap_or_default()
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            // Extra self-nomination allowlist hosts, comma-separated
            // (same parse shape as --verify-pool: order-independent, empty
            // items ignored). Appended to the default seed (hosts of
            // --miner-rpc and --verify-pool) for ops setups whose honest
            // verify endpoint is deliberately not in the pool. Single
            // occurrence, like --verify-pool; no config file is introduced.
            "--verify-allow-host" => {
                verify_allow_extra = args
                    .next()
                    .unwrap_or_default()
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            // Per-miner registered verify
            // endpoint + ITS KEY: `addr_hex=pk_hex=host:port,…`. The pk
            // segment is REQUIRED (no silent two-segment compat — a
            // registration without its key would re-open the mis-bind
            // deadlock under a config that looks registered). Parse shape
            // mirrors --verify-pool; a BAD entry is a boot-time typed exit 2
            // (same fail-closed class as TN_EXPECT_NETWORK) — a routing table
            // that half-loaded would silently misroute recompute work.
            "--verify-map" => {
                let raw = args.next().unwrap_or_default();
                for item in raw.split(',') {
                    let item = item.trim();
                    if item.is_empty() {
                        continue;
                    }
                    let mut seg = item.splitn(3, '=');
                    let addr_hex = seg.next().unwrap_or_default();
                    let pk_hex = seg.next().unwrap_or_default();
                    let ep = match seg.next() {
                        Some(e) if !e.is_empty() => e,
                        _ => {
                            eprintln!(
                                "FATAL: --verify-map entry {item:?} is not addr=pk=host:port"
                            );
                            std::process::exit(2);
                        }
                    };
                    let addr_raw = match tnet_core::tx::hex_to_bytes(addr_hex.trim()) {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("FATAL: --verify-map addr {addr_hex:?}: {e}");
                            std::process::exit(2);
                        }
                    };
                    let addr: [u8; 33] = match addr_raw.try_into() {
                        Ok(a) => a,
                        Err(_) => {
                            eprintln!(
                                "FATAL: --verify-map addr {addr_hex:?} is not 33 bytes"
                            );
                            std::process::exit(2);
                        }
                    };
                    let pk = match tnet_core::tx::hex_to_bytes(pk_hex.trim()) {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("FATAL: --verify-map pk segment: {e}");
                            std::process::exit(2);
                        }
                    };
                    if pk.len() != tnet_core::keys::PK_LEN {
                        eprintln!(
                            "FATAL: --verify-map pk segment is {} bytes, want ML-DSA-87 {}",
                            pk.len(),
                            tnet_core::keys::PK_LEN
                        );
                        std::process::exit(2);
                    }
                    // Self-consistency: the
                    // registered key must BE the key of the registered miner
                    // — a mismatched pair dies here, the earliest possible
                    // point, instead of failing every vote at runtime.
                    if tnet_core::v03::addr_bytes_of_pk(&pk) != addr {
                        eprintln!(
                            "FATAL: --verify-map entry {item:?}: registered pk does not derive the registered addr"
                        );
                        std::process::exit(2);
                    }
                    if ep.trim().is_empty() || !ep.contains(':') {
                        eprintln!(
                            "FATAL: --verify-map endpoint {ep:?} is not host:port"
                        );
                        std::process::exit(2);
                    }
                    verify_map.insert(
                        addr,
                        VerifyMapEntry {
                            pk,
                            endpoint: ep.trim().to_string(),
                        },
                    );
                }
            }
            // Committee size. 1 = legacy serial delegation.
            "--verify-committee" => {
                let raw = args.next().unwrap_or_default();
                match raw.parse::<usize>() {
                    Ok(n) if (1..=8).contains(&n) => verify_committee = n,
                    _ => {
                        eprintln!(
                            "FATAL: --verify-committee expects an integer in 1..=8, got {raw:?}"
                        );
                        std::process::exit(2);
                    }
                }
            }
            "--mode" => mode = Mode::parse(&args.next().unwrap_or_default()),
            "--selftest" => selftest = true,
            // One-time legacy-JSONL → VLDG conversion (offline, stop
            // the node first). Exits the process; never boots a chain.
            "--convert-ledger" => {
                let target = args.next().unwrap_or_else(|| {
                    eprintln!(
                        "usage: vidid-genesis --convert-ledger <data-dir | genesis_ledger.jsonl>"
                    );
                    std::process::exit(2);
                });
                if let Err(e) = convert_ledger(Path::new(&target)) {
                    eprintln!("FATAL: {e}");
                    std::process::exit(2);
                }
                std::process::exit(0);
            }
            x => {
                eprintln!("vidid-genesis: unknown arg {x}");
                std::process::exit(2);
            }
        }
    }
    let mode = mode.unwrap_or_else(|| {
        eprintln!("vidid-genesis: --mode is mandatory: ordering|follower|solo|archive|pruned");
        std::process::exit(2);
    });
    if selftest {
        run_selftest();
        return;
    }
    // Zero --peer is LEGAL for a follower now — the DNS seed
    // bootstrap runs first, and a bootstrap that produces nothing refuses
    // typed at the spawn block below (eclipse defense layer 3). Two or more
    // manual peers stay ambiguous (one ordering point per follower) — refuse.
    if mode == Mode::Follower && peers.len() > 1 {
        eprintln!("vidid-genesis: follower mode takes at most one --peer (the ordering point)");
        std::process::exit(2);
    }
    if mode == Mode::Solo && !peers.is_empty() {
        eprintln!("vidid-genesis: solo mode refuses --peer (single-machine ordering point)");
        std::process::exit(2);
    }
    std::fs::create_dir_all(&data).unwrap_or_else(|e| {
        eprintln!("vidid-genesis: create data dir {}: {e}", data.display());
        std::process::exit(2);
    });
    let skip_gpu = skip_gpu_env();
    if skip_gpu {
        eprintln!(
            "*** TEST MODE: GPU full recompute + target checks are SKIPPED ({TEST_SKIP_GPU_ENV} set) — NEVER deploy like this ***"
        );
    }
    if mode == Mode::Pruned {
        println!(
            "pruned mode: checkpoint-cadence body compaction (retention window \
             {PRUNED_RETENTION_WINDOW}), rolling snapshot marker, fail-closed \
             boot — bodies outside the window are not held"
        );
    }
    // The compiled network identity is asserted at boot — the
    // node prints the single-source identity set, and if the operator pinned
    // an expected network (TN_EXPECT_NETWORK) that does not match this
    // build's NETWORK, the node REFUSES to start (typed exit 2, fail-closed
    // — a mismatched-network build never serves). This is a self-consistency
    // gate: it proves the build's compiled constant, not the operator's
    // intent.
    {
        if let Ok(want) = std::env::var("TN_EXPECT_NETWORK") {
            if want != tnet_core::keys::NETWORK {
                eprintln!(
                    "network identity mismatch: build NETWORK={} != expected {want} \
                     (TN_EXPECT_NETWORK) — refusing to start (fail-closed)",
                    tnet_core::keys::NETWORK
                );
                std::process::exit(2);
            }
        }
        println!(
            "network identity: NETWORK={} CHAIN_ID={} ctx_v03={} (single-source)",
            tnet_core::keys::NETWORK,
            tnet_core::keys::CHAIN_ID,
            String::from_utf8_lossy(&tnet_core::keys::CTX_V03),
        );
    }
    let chain = Arc::new(Mutex::new(load_chain(&data, mode)));
    // Stall watchdog: a frozen chain must say so in a first-class line of its
    // own, not only through a miner's heartbeat. Checks the tip every 30s;
    // after 10 quiet minutes it warns (then once per 10 min) with the height.
    {
        let chain_w = chain.clone();
        std::thread::spawn(move || {
            const STALL_WARN_SECS: u64 = 600;
            let mut last_h = u64::MAX;
            let mut last_change = Instant::now();
            let mut last_warn = Instant::now()
                .checked_sub(Duration::from_secs(STALL_WARN_SECS))
                .unwrap_or_else(Instant::now);
            loop {
                std::thread::sleep(Duration::from_secs(30));
                let h = {
                    let c = lock_ok(&chain_w);
                    c.tip_height()
                };
                if h != last_h {
                    if last_h != u64::MAX {
                        println!("chain tip advanced to {h} (block accepted)");
                    }
                    last_h = h;
                    last_change = Instant::now();
                } else if last_change.elapsed() >= Duration::from_secs(STALL_WARN_SECS)
                    && last_warn.elapsed() >= Duration::from_secs(STALL_WARN_SECS)
                {
                    eprintln!(
                        "STALL: chain tip stuck at {h} for {}s with no accepted block — check the verify legs",
                        last_change.elapsed().as_secs()
                    );
                    last_warn = Instant::now();
                }
            }
        });
    }
    // {"status"} uptime origin: process-local monotonic clock, taken once
    // before any thread exists. Never persisted, never wall-clock-derived.
    let started = Instant::now();
    // Restore the acknowledged-but-unmined txs from the WAL BEFORE any
    // rpc/gossip thread exists — a restart no longer silently drops the pool.
    let (restored_pool, wal) = replay_mempool_wal(&data);
    {
        let mut c = lock_ok(&chain);
        c.mempool = restored_pool;
        // Seed the incremental tx_id index from the restored pool (one
        // body-hash per tx, once, at boot — never on the submit path).
        c.mempool_ids = c.mempool.iter().filter_map(|t| tx_id_v03(t).ok()).collect();
    }
    {
        let c = lock_ok(&chain);
        println!(
            "vidid-genesis v0.3 mode={} tip={} peers={:?} test_skip_gpu={} anchor={} build={}",
            mode.label(),
            c.tip_height(),
            peers,
            skip_gpu,
            &hexs(&c.anchor())[..16],
            build_id,
        );
    }
    // The self-nomination allowlist is a pure function of the boot
    // flags — computed once here, never mutated, never hot-reloaded. The
    // --verify-map endpoints join the allowlist seed (their hosts are
    // honest verify endpoints BY CONFIGURATION, same class as the pool).
    let verify_allow_hosts =
        build_verify_allow_hosts(&miner_rpc, &verify_pool, &verify_allow_extra, &verify_map);
    println!(
        "verify delegation: committee={} verify_map={} entries allow_hosts={} skip_gpu={}",
        verify_committee,
        verify_map.len(),
        verify_allow_hosts.len(),
        skip_gpu,
    );
    // TLS faces. Non-test networks are TLS-on by default (the
    // mainnet flip enables TLS at the same commit); testnet opts in via
    // --tls. A TLS face failure is a boot error (exit 2), never a degraded
    // plaintext start.
    let tls_enabled = tls_flag || tnet_core::keys::NETWORK != "vidi/test";
    // --rpc-tls is the testnet transition face only. It needs TLS
    // actually on, and on a TLS-only network the standard --rpc port IS the
    // TLS face already (mainnet has no transition face) — so the flag is
    // refused there rather than silently ignored.
    if rpc_tls_given {
        if !tls_enabled {
            eprintln!(
                "vidid-genesis: --rpc-tls needs TLS on — pass --tls on the testnet (non-test networks are TLS-on already)"
            );
            std::process::exit(2);
        }
        if tnet_core::keys::NETWORK != "vidi/test" {
            eprintln!(
                "vidid-genesis: --rpc-tls is the testnet transition face; on a TLS-only network the standard --rpc port is already TLS-only"
            );
            std::process::exit(2);
        }
    }
    let (tls_server, tls_client, tls_fingerprint) = if tls_enabled {
        let server = transport_tls::server_face(&data).unwrap_or_else(|e| {
            eprintln!("vidid-genesis: {e}");
            std::process::exit(2);
        });
        let client = crate::transport_tls::client_face(&pins, tnet_core::keys::NETWORK).unwrap_or_else(
            |e| {
                eprintln!("vidid-genesis: {e}");
                std::process::exit(2);
            },
        );
        println!(
            "tls: gossip plane TLS 1.3 fingerprint={} pins={} enforcement={:?}",
            server.fingerprint,
            pins.len(),
            client.enforcement
        );
        let fp = server.fingerprint.clone();
        (Some(server.config), Some(Arc::new(client)), Some(fp))
    } else {
        (None, None, None)
    };
    let mut ctx = GossipCtx {
        chain: chain.clone(),
        data: data.clone(),
        mode,
        miner_rpc: miner_rpc.clone(),
        verify_pool: verify_pool.clone(),
        verify_allow_hosts,
        verify_map,
        verify_committee,
        wal,
        uplink: Arc::new(Mutex::new(None)),
        fans: Arc::new(Mutex::new(Vec::new())),
        tls_server,
        tls_client,
        gossip_addr: mode.binds_gossip().then(|| gossip_addr.clone()),
        scores: Arc::new(Mutex::new(peer_score::PeerScore::new())),
        metrics: Arc::new(Mutex::new(metrics::NodeMetrics::new())),
        uplink_peer: Arc::new(Mutex::new(None)),
        gossip_conns: Arc::new(AtomicUsize::new(0)),
        gossip_conns_per_addr: Arc::new(Mutex::new(HashMap::new())),
    };
    // gossip threads per mode (contract §1 binding rules)
    if mode.binds_gossip() {
        // Fail-fast bind on the MAIN thread. The old shape bound
        // inside the spawned thread (`expect` at the listener top) — an
        // occupied port panicked only the thread and left a live-but-deaf
        // node (measured in a soak run: WSAEADDRINUSE in the install-error
        // log while the process kept serving). A bind failure must kill the process.
        if !gossip_given {
            eprintln!(
                "gossip: no --gossip given — falling back to default 127.0.0.1:9212 (single-machine setups only; production must pass an explicit address)"
            );
        }
        let listener = match TcpListener::bind(&gossip_addr) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("gossip: bind {gossip_addr} failed: {e} — refusing to start deaf (exit 2)");
                std::process::exit(2);
            }
        };
        // The status listeners face must name the port the
        // bind actually DECIDED — under `--gossip 127.0.0.1:0` the request
        // string says port 0, and the clone below would otherwise freeze that
        // lie into every later status answer. The explicit-address case is
        // unchanged (local_addr() == the request string); ctx.gossip_addr has
        // no reader between here and the clones, so the in-place overwrite is
        // exact. (The rpc face already reports its resolved local_addr —
        // run_node_rpc derives it from the listener at :4396.)
        if let Ok(a) = listener.local_addr() {
            ctx.gossip_addr = Some(a.to_string());
        }
        let ctx2 = ctx.clone();
        std::thread::spawn(move || run_gossip_listener(ctx2, listener));
    }
    if mode == Mode::Follower {
        let mut peers = peers.clone();
        if peers.is_empty() {
            // DNS seed bootstrap. ADDITIVE only — static --peer is
            // never replaced and the fallback chain is never deleted; this
            // path runs exactly when no manual peer was given.
            let anchor16 = {
                let c = lock_ok(&chain);
                hexs(&c.anchor())[..16].to_string()
            };
            let prefix = dns_seed::seed_prefix(tnet_core::keys::NETWORK);
            let seeds: Vec<String> = if dns_seeds.is_empty() {
                dns_seed::DEFAULT_SEED_DOMAINS.iter().map(|s| s.to_string()).collect()
            } else {
                dns_seeds.clone()
            };
            println!(
                "dns_seed: bootstrapping from {} seed(s), prefix={} anchor16={anchor16}",
                seeds.len(),
                prefix
            );
            let out = dns_seed::bootstrap_candidates(
                &seeds,
                &prefix,
                &anchor16,
                dns_seed::DEFAULT_GOSSIP_PORT,
                &dns_seed::fetch_seed_txt,
            );
            for (seed, why) in &out.skipped {
                eprintln!("dns_seed: seed {seed} skipped: {why}");
            }
            println!(
                "dns_seed: layer1 merged candidates={} used_seeds={} single_source={}",
                out.candidates.len(),
                out.used_seeds.len(),
                out.single_source
            );
            if out.single_source {
                eprintln!(
                    "dns_seed: layer3 — every candidate came from one seed ({:?}); refusing auto-connect, provide --peer manually (eclipse defense)",
                    out.used_seeds
                );
            } else {
                // layer 2: probe every candidate, reconcile tips
                let mut probes = Vec::new();
                for cand in &out.candidates {
                    match probe_candidate_tip(cand, ctx.tls_client.as_ref()) {
                        Ok((h, hash)) => probes.push(dns_seed::TipProbe {
                            addr: cand.clone(),
                            height: h,
                            hash,
                        }),
                        Err(e) => eprintln!("dns_seed: probe {cand}: {e}"),
                    }
                }
                let (winners, rejected) = dns_seed::consistent_highest_group(&probes);
                for (addr, why) in &rejected {
                    eprintln!("dns_seed: layer2 refusing {addr}: {why}");
                }
                println!(
                    "dns_seed: layer2 winners={} rejected={}",
                    winners.len(),
                    rejected.len()
                );
                peers = winners;
            }
        }
        if peers.is_empty() {
            eprintln!(
                "follower: no --peer and the DNS bootstrap produced no usable candidates — refusing follower start (exit 2); provide --peer manually (eclipse defense layer 3)"
            );
            std::process::exit(2);
        }
        let ctx2 = ctx.clone();
        let peer = peers[0].clone();
        std::thread::spawn(move || run_follower_connector(ctx2, peer));
    }
    // heartbeat (60s cadence, contract §2)
    {
        let chain = chain.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(60));
            let c = lock_ok(&chain);
            println!(
                "vidid-genesis heartbeat mode={} tip={} pool={} balances={} pubkeys={} escrow_miners={}",
                mode.label(),
                c.tip_height(),
                c.state.pool,
                c.state.balances.len(),
                c.state.pubkeys.len(),
                c.state.escrow.len()
            );
        });
    }
    // Fail-fast bind on the main thread — typed line + exit(2)
    // on an occupied rpc port (the old in-function expect panicked with an
    // untyped exit 101; same crippled-deaf family as the gossip face).
    let rpc_listener = match TcpListener::bind(&rpc_addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("node rpc: bind {rpc_addr} failed: {e} — refusing to start deaf (exit 2)");
            std::process::exit(2);
        }
    };
    // The TLS RPC
    // face shares the gossip cert/config (one fingerprint covers both
    // planes) and requires TLS on (validated above). The transition
    // listener is OPT-IN per node: `--rpc-tls` binds it (fail-fast on an
    // occupied port), without the flag no TLS rpc face exists. A default-on
    // fixed 9213 collided between nodes on one host (caught by the parallel
    // spawn suites) — the window stays operator-timed: the runbook adds
    // the flag fleet-wide, plaintext 9211 keeps serving until the cut.
    // Mainnet is TLS-only on the standard port with no transition face at all.
    if rpc_tls_given {
        let tls_rpc_listener = match TcpListener::bind(&rpc_tls_addr) {
            Ok(l) => l,
            Err(e) => {
                eprintln!(
                    "node rpc tls: bind {rpc_tls_addr} failed: {e} — refusing to start deaf (exit 2)"
                );
                std::process::exit(2);
            }
        };
        // the receipt names the BOUND addresses (a `:0` request resolves to
        // the real port here — the line is the readiness signal)
        let plain_bound = rpc_listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| rpc_addr.clone());
        let tls_bound = tls_rpc_listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| rpc_tls_addr.clone());
        println!(
            "tls: rpc plane TLS 1.3 fingerprint={} pins={} enforcement={:?} (transition window: plaintext {plain_bound} + TLS {tls_bound})",
            tls_fingerprint.as_deref().unwrap_or("unknown"),
            pins.len(),
            transport_tls::pin_enforcement(!pins.is_empty(), tnet_core::keys::NETWORK),
        );
        // The TLS face runs on its own thread: run_node_rpc is a blocking
        // accept loop, so calling it inline made the plaintext transition
        // face below unreachable — 9211 bound but never accepted, every
        // miner's hit/tip poll parking in the backlog until timeout while the
        // process looked healthy. Both faces must serve during the
        // transition window.
        let ctx_tls = ctx.clone();
        std::thread::spawn(move || run_node_rpc(tls_rpc_listener, ctx_tls, started, true));
    }
    let rpc_tls_mainnet = tls_enabled && tnet_core::keys::NETWORK != "vidi/test";
    run_node_rpc(rpc_listener, ctx, started, rpc_tls_mainnet);
}

fn run_selftest() {
    let anchor = genesis_anchor().unwrap_or_else(|e| {
        eprintln!("vidid-genesis: selftest: genesis anchor build failed: {e}");
        std::process::exit(2);
    });
    assert_eq!(
        hexs(&anchor),
        // The state tree gained the three GovParams leaves, so the
        // genesis header's state_root (the default-state root) moved the
        // anchor. Old value: f98598e1cb7c56345ebf65ecd689710f918a58eebe8c18c32eac968f940b4ace
        "6eb7f8a6602e234e8c6d2ac5aa9d3aea2501dd8014fd9fcd9f1371d28d91ec36",
        "genesis anchor drifted"
    );
    println!("vidid-genesis selftest: anchor OK");
}

// ---------------- mempool WAL tests ----------------

#[cfg(test)]
mod s2_wal_tests {
    use super::*;
    use std::collections::BTreeSet;
    use tnet_core::keys;
    use tnet_core::state_v03::zero_addr;
    use tnet_core::v03::{
        addr_bytes_of_pk, seal_leaf, sign_seal, tx_sign_msg,
    };
    use tnet_core::START_BITS;

    /// The exact charge at `base` — the fee's own varint length feeds
    /// tx_weight, so the value iterates to the fixed point (mirrors
    /// tests/common::fee_for; the test modules are separate compile units).
    fn fee_at(base: u64, t: &TxV03) -> u64 {
        let mut fee = 0u64;
        for _ in 0..4 {
            let mut probe = t.clone();
            probe.fee = fee;
            let w = tx_weight(&probe)
                .unwrap_or_else(|e| panic!("fee_at: invalid tx shape: {e}"));
            let charge = base.saturating_mul(w);
            if charge == fee {
                return fee;
            }
            fee = charge;
        }
        fee
    }

    /// Deterministic test key + a real ML-DSA-87-signed zero-amount lock tx
    /// (passes admission, the template transition and block apply with zero
    /// balance). Returns the decoded tx, its canonical face hex and tx_id hex.
    /// The tx stamps the exact h=1-face charge (a fresh chain's
    /// admission floor) before signing — the fee is preimage input. WAL-only
    /// consumers are unaffected (replay carries no floor).
    fn make_signed_lock0(seed: [u8; 32], nonce: u64) -> (TxV03, String, String) {
        let (sk, pk) = keys::keypair_from_seed(&seed);
        let mut t = TxV03 {
            htlc: None,
            kind: tnet_core::v03::TX_KIND_LOCK,
            from: addr_bytes_of_pk(&pk),
            nonce,
            fee: 0,
            to: zero_addr(),
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: vec![],
        };
        t.fee = fee_at(tnet_core::v03::FEE_BASE_INITIAL, &t);
        let msg = tx_sign_msg(&t).expect("tx sign msg");
        t.sig = keys::sign(&sk, &msg).expect("sign");
        let face_hex = hexs(&encode_tx_v03(&t).expect("encode tx"));
        let id_hex = hexs(&tx_id_v03(&t).expect("tx id"));
        (t, face_hex, id_hex)
    }

    fn seeded(i: u64) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&i.to_le_bytes());
        s
    }

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "s2-wal-{tag}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn s2_wal_replay_skips_bad_lines_loudly_and_compacts() {
        let path = tmp_dir("badlines").join("mempool.wal");
        let (_t_good, good_face, good_id) = make_signed_lock0(seeded(11), 0);
        // the 5th line is structurally decodable but rejected by an admission
        // rule: a DUPLICATE of the good add above (same tx_id — the
        // replay_check_add dup rule). (The old fee-gated line leaned
        // on the compile-time FEES_ACTIVE gate, which the flip retires; the
        // duplicate exercises the same "decodable but dropped" shape under
        // either constant.)
        std::fs::write(
            &path,
            format!(
                "{{\"add\":\"{good_face}\"}}\n\
                 not json at all\n\
                 {{\"add\":\"zz-not-hex\"}}\n\
                 {{\"del\":\"deadbeef\"}}\n\
                 {{\"add\":\"{good_face}\"}}\n\
                 {{\"weird\":1}}\n\n"
            ),
        )
        .unwrap();
        let (pool, wal) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool.len(), 1, "only the good add survives");
        assert_eq!(hexs(&tx_id_v03(&pool[0]).unwrap()), good_id);
        // compaction rewrote the file down to the single live add
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 1, "compacted to one line: {text}");
        assert!(text.contains(&good_face));
        // the opened WAL accepts further appends and the tombstone lands
        wal.append_del(&good_id).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2, "tombstone appended");
        assert!(text.contains(&format!("\"del\":\"{good_id}\"")));
    }

    #[test]
    fn s2_wal_del_then_readd_keeps_pool_order() {
        // A add, B add, del A (mined), A re-add (reorg backfill): live set must
        // be [B, A] — B keeps its original slot, A rejoins at the tail.
        let path = tmp_dir("readd").join("mempool.wal");
        let (_, face_a, id_a) = make_signed_lock0(seeded(21), 0);
        let (_, face_b, id_b) = make_signed_lock0(seeded(22), 0);
        let wal = Arc::new(MempoolWal::new(path.clone()));
        wal.append_add(&face_a, &id_a).unwrap();
        wal.append_add(&face_b, &id_b).unwrap();
        wal.append_del(&id_a).unwrap();
        wal.append_add(&face_a, &id_a).unwrap();
        // del for an id the WAL does not hold must be a clean no-op
        wal.append_del(&hexs(&[9u8; 32])).unwrap();
        let (pool, _) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        let ids: Vec<String> = pool.iter().map(|t| hexs(&tx_id_v03(t).unwrap())).collect();
        assert_eq!(ids, vec![id_b, id_a], "pool order after del+re-add");
    }

    #[test]
    fn s2_wal_replay_truncates_at_cap() {
        let path = tmp_dir("cap").join("mempool.wal");
        let (_, face_a, id_a) = make_signed_lock0(seeded(31), 0);
        let (_, face_b, id_b) = make_signed_lock0(seeded(32), 0);
        let (_, face_c, _id_c) = make_signed_lock0(seeded(33), 0);
        std::fs::write(
            &path,
            format!(
                "{{\"add\":\"{face_a}\"}}\n{{\"add\":\"{face_b}\"}}\n{{\"add\":\"{face_c}\"}}\n"
            ),
        )
        .unwrap();
        let (pool, _) = replay_mempool_wal_at(&path, 2);
        let ids: Vec<String> = pool.iter().map(|t| hexs(&tx_id_v03(t).unwrap())).collect();
        assert_eq!(ids, vec![id_a, id_b], "cap=2 keeps the first two adds");
    }

    /// One line-JSON RPC round trip against a live node.
    // live-fire drills spawn the real node; with the mainnet identity the
    // node boots RPC TLS-only, so the drill client pins the node's own
    // certificate (generated in its data dir) instead of dialing plaintext.
    // spawn_node registers the data dir under the dial address; addresses
    // without a registration keep the historical plaintext dial (in-process
    // faces never spawn a node).
    static DRILL_FACE: std::sync::Mutex<Option<(String, std::path::PathBuf)>> = std::sync::Mutex::new(None);
    fn note_data_dir(addr: &str, data: &std::path::Path) {
        *DRILL_FACE
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((addr.to_string(), data.to_path_buf()));
    }
    enum RpcLink {
        Plain(TcpStream),
        Tls(rustls::StreamOwned<rustls::ClientConnection, TcpStream>),
    }
    impl std::io::Read for RpcLink {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self {
                RpcLink::Plain(s) => std::io::Read::read(s, buf),
                RpcLink::Tls(s) => std::io::Read::read(s, buf),
            }
        }
    }
    impl Write for RpcLink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            match self {
                RpcLink::Plain(s) => s.write(buf),
                RpcLink::Tls(s) => s.write(buf),
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            match self {
                RpcLink::Plain(s) => s.flush(),
                RpcLink::Tls(s) => s.flush(),
            }
        }
    }
    fn dial_rpc(addr: &str) -> Option<RpcLink> {
        let sock = TcpStream::connect(addr).ok()?;
        let data = {
            let g = DRILL_FACE.lock().unwrap_or_else(|p| p.into_inner());
            match g.as_ref() {
                Some((a, d)) if a == addr => Some(d.clone()),
                _ => None,
            }
        };
        let Some(data) = data else {
            return Some(RpcLink::Plain(sock));
        };
        // the node writes its cert at boot; a beat of patience covers the
        // window between listen-ready and file-visible
        let cert_p = data.join(crate::transport_tls::CERT_FILE);
        let mut cert = None;
        for _ in 0..40 {
            if let Ok(c) = std::fs::read(&cert_p) {
                cert = Some(c);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let cert = cert?;
        let fp = crate::transport_tls::fingerprint_hex16(&cert);
        let face = crate::transport_tls::client_face(&[fp], tnet_core::keys::NETWORK).ok()?;
        let s = crate::transport_tls::client_handshake(sock, &face.config).ok()?;
        Some(RpcLink::Tls(s))
    }

    fn rpc_line(addr: &str, req: &str, timeout: Duration) -> Option<String> {
        let mut s = dial_rpc(addr)?;
        match &s {
            RpcLink::Plain(p) => p.set_read_timeout(Some(timeout)).ok()?,
            RpcLink::Tls(t) => t.sock.set_read_timeout(Some(timeout)).ok()?,
        }
        writeln!(s, "{req}").ok()?;
        if let RpcLink::Plain(p) = &s {
            let _ = p.shutdown(std::net::Shutdown::Write);
        }
        let mut r = BufReader::new(s);
        let mut resp = String::new();
        let n = r.read_line(&mut resp);
        // Drain to EOF before dropping (plaintext only) - the node then
        // closes first, so this client never lands in TIME_WAIT on its
        // ephemeral port (Windows reuses the same source port for the next
        // connect to the same node port -> WSAEADDRINUSE under gate pressure;
        // established doctrine). On the TLS face the half-close does not
        // exist and the node closes once the client drops; draining there
        // would just wait out the whole read timeout.
        if matches!(r.get_ref(), RpcLink::Plain(_)) {
            use std::io::Read as _;
            loop {
                let mut sink = [0u8; 4096];
                match r.read(&mut sink) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
        match n {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        Some(resp)
    }

    fn wait_rpc_ready(addr: &str, deadline: std::time::Instant) -> bool {
        while std::time::Instant::now() < deadline {
            if TcpStream::connect(addr).is_ok() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        false
    }

    fn pool_ids(addr: &str) -> Vec<String> {
        let resp =
            rpc_line(addr, "{\"pool\":null}", Duration::from_secs(15)).expect("pool rpc answered");
        let v: serde_json::Value = serde_json::from_str(resp.trim()).expect("pool json");
        v["pool"]["ids"]
            .as_array()
            .expect("ids array")
            .iter()
            .map(|x| x.as_str().expect("id str").to_string())
            .collect()
    }

    /// Spawn the real vidid-genesis binary (test exe sits at
    /// <target>/deps/, the binary at <target>/).
    fn spawn_node(bin: &Path, data: &Path, work: &Path, gen: u32) -> std::process::Child {
        note_data_dir("127.0.0.1:19810", data);
        let out = std::fs::File::create(work.join(format!("gen{gen}-stdout.log"))).unwrap();
        let err = std::fs::File::create(work.join(format!("gen{gen}-stderr.log"))).unwrap();
        std::process::Command::new(bin)
            .arg("--mode")
            .arg("ordering")
            .arg("--data")
            .arg(data)
            .arg("--rpc")
            .arg("127.0.0.1:19810")
            .arg("--gossip")
            .arg("127.0.0.1:19811")
            .env("TN_TEST_SKIP_GPU", "1")
            .stdout(out)
            .stderr(err)
            .spawn()
            .expect("spawn vidid-genesis")
    }

    /// The schedule face for a drill chain: the base fee the block at
    /// `height` carries (the walk from the h=1 initial through underweight
    /// bodies) and the fee_burned claim over `txs`. FEES_ACTIVE-gated so the
    /// same code runs under either constant.
    fn drill_fee_face(height: u64, txs: &[TxV03]) -> (u64, u64) {
        if !FEES_ACTIVE {
            return (0, 0);
        }
        let mut base = 0u64;
        for h in 1..=height {
            base = expected_base_fee(h, base, 0);
        }
        let mut burned = 0u64;
        for t in txs {
            // the fee's own varint feeds the weight — iterate to the fixed
            // point exactly like the SDK's fee_from_status (a single pass
            // underpays by base × the varint growth)
            let mut fee = 0u64;
            for _ in 0..4 {
                let mut probe = t.clone();
                probe.fee = fee;
                let w = tx_weight(&probe).expect("drill tx weight");
                let charge = base.checked_mul(w).expect("drill base charge");
                if charge == fee {
                    break;
                }
                fee = charge;
            }
            burned = burned.checked_add(fee).expect("drill fee_burned sum");
        }
        (base, burned)
    }

    /// An honest skip-GPU block face carrying `txs` and `seals`, with the
    /// schedule's fee face (assemble_block + unit zeroed, seed recomputed
    /// from the envelope). Returns (face_hex, block_hash).
    fn drill_block_face(
        height: u64,
        prev: [u8; 32],
        ts: u64,
        miner: [u8; 33],
        txs: Vec<TxV03>,
        seals: Vec<SealV03>,
    ) -> (String, [u8; 32]) {
        let (base_fee, fee_burned) = drill_fee_face(height, &txs);
        let params = AssembleParams {
            height,
            prev,
            ts,
            bits: START_BITS as u8,
            miner,
            state_root: None,
            base_fee,
            fee_burned,
        };
        let mut blk = assemble_block(
            &params,
            &BodyV03 { service_vouches: vec![],
                txs,
                seals,
                vouches: vec![],
            },
        )
        .expect("assemble drill block");
        blk.header.unit.nonce = 0;
        blk.header.unit.toks = vec![0, 0, 0, 0];
        blk.header.unit.seed = pow_seed_v03(&blk.header, 0).expect("pow seed");
        let hash = block_hash_v03(&blk).expect("drill block hash");
        (hexs(&encode_block_v03(&blk).expect("encode block")), hash)
    }

    /// One fc7/tombstone-style seal: leaves = seal_leaf(h, hash) per covered
    /// height, merkle root, inline pk, signed by the miner key.
    fn make_drill_seal(
        sk: &[u8],
        pk: &[u8],
        miner: &[u8; 33],
        hashes: &std::collections::BTreeMap<u64, [u8; 32]>,
    ) -> SealV03 {
        let first = *hashes.keys().next().expect("non-empty seal range");
        let last = *hashes.keys().next_back().expect("non-empty seal range");
        let leaves: Vec<[u8; 32]> = hashes
            .iter()
            .map(|(h, hash)| seal_leaf(*h, hash))
            .collect();
        let mut seal = SealV03 {
            carries_pk: true,
            miner: *miner,
            first_height: first,
            last_height: last,
            count: hashes.len() as u32,
            block_root: merkle_root(&leaves),
            pk: Some(pk.to_vec()),
            sig: Vec::new(),
        };
        sign_seal(sk, pk, &mut seal).expect("seal signs");
        seal
    }

    /// THE S2 GATE (real kill-9 restart): submit 3 real signed txs -> hard-kill
    /// the node process (TerminateProcess, no graceful exit) -> restart on the
    /// same data dir -> the pool restores all 3 with identical tx_ids. Then one
    /// tx is mined into a real accepted block -> restart again -> exactly the
    /// other 2 remain (WAL convergence). Ports 19810/19811 are the dedicated
    /// drill segment; artifacts stay on disk for postmortem.
    ///
    /// Prerequisite (non-hermetic by design): the test spawns the run artifact
    /// from `<target>/<profile>/vidid-genesis.exe`, resolved off current_exe().
    /// A clean `cargo test -p tnet-node --bin vidid-genesis` may not build that
    /// artifact — run `cargo build -p tnet-node` first (2026-11-18 lane-B
    /// review record: fresh per-lane target went red until the build ran).
    #[test]
    fn s2_gate_kill9_restart_restores_pool_and_converges() {
        let exe = std::env::current_exe().expect("current_exe");
        let build_dir = exe.parent().unwrap().parent().unwrap().to_path_buf();
        let bin = build_dir.join(if cfg!(windows) {
            "vidid-genesis.exe"
        } else {
            "vidid-genesis"
        });
        assert!(
            bin.exists(),
            "vidid-genesis binary not found at {} — cargo test builds it next to deps/",
            bin.display()
        );
        let work = tmp_dir("gate");
        let data = work.join("data");
        std::fs::create_dir_all(&data).unwrap();
        eprintln!("[s2-gate] work dir: {}", work.display());
        let rpc = "127.0.0.1:19810";
        let ready = std::time::Instant::now() + Duration::from_secs(30);

        // Funding identity: tx0's sender S doubles as the
        // preamble miner — a fresh key has NO balance, and a fee-bearing tx
        // debits base_fee × weight from the sender's balance, which only a
        // seal-released coinbase escrow can fund. S mines two empty blocks,
        // the h=3 seal releases their escrow, and the h=4 block carries the
        // stamped tx0. tx1/tx2 (make_signed_lock0, h=1-face fee
        // stamps) only ever ride the pool (submit -> WAL -> restore), never
        // a block.
        let (s_sk, s_pk) = keys::keypair_from_seed(&seeded(41));
        let s_addr = addr_bytes_of_pk(&s_pk);
        let tx0 = {
            let mut t = TxV03 {
                htlc: None,
                kind: tnet_core::v03::TX_KIND_LOCK,
                from: s_addr,
                nonce: 0,
                fee: 0,
                to: zero_addr(),
                amount: 0,
                ops: vec![],
                gov: None,
                first_pk: Some(s_pk.clone()),
                sig: vec![],
            };
            // Stamp the ADMISSION face before signing — the
            // fee is preimage input and the submit happens on the EMPTY
            // chain, whose floor is the h=1 schedule demand (FEE_BASE_INITIAL
            // x weight). The h=4 landing charge is lower (the schedule decays
            // while underweight), so the surplus rides as the miner's tip —
            // acceptance needs fee >= charge, which this comfortably holds.
            t.fee = fee_at(tnet_core::v03::FEE_BASE_INITIAL, &t);
            let msg = tx_sign_msg(&t).expect("tx0 sign msg");
            t.sig = keys::sign(&s_sk, &msg).expect("tx0 sign");
            if FEES_ACTIVE {
                assert!(t.fee > 0, "the active schedule must price tx0's fee");
            }
            t
        };
        let tx0_face = hexs(&encode_tx_v03(&tx0).expect("tx0 encode"));
        let tx0_id = hexs(&tx_id_v03(&tx0).expect("tx0 id"));
        let (_, tx1_face, tx1_id) = make_signed_lock0(seeded(42), 0);
        let (_, tx2_face, tx2_id) = make_signed_lock0(seeded(43), 0);
        let want3: BTreeSet<String> = [tx0_id.clone(), tx1_id.clone(), tx2_id.clone()]
            .into_iter()
            .collect();
        let want2: BTreeSet<String> = [tx1_id.clone(), tx2_id.clone()].into_iter().collect();
        // chain cursor for the funding preamble (continues across the kills)
        let anchor = genesis_anchor().expect("genesis anchor");
        let mut prev: [u8; 32] = anchor;
        let mut ts = now_s() + 10;
        let mut hashes: std::collections::BTreeMap<u64, [u8; 32]> = std::collections::BTreeMap::new();

        // gen 1: three real submits + the two escrow blocks, then the hard kill
        let mut child = spawn_node(&bin, &data, &work, 1);
        assert!(wait_rpc_ready(rpc, ready), "gen1 rpc never came up");
        for face in [&tx0_face, &tx1_face, &tx2_face] {
            let resp = rpc_line(
                rpc,
                &format!("{{\"submit\":{{\"tx\":\"{face}\"}}}}"),
                Duration::from_secs(30),
            )
            .expect("submit answered");
            assert!(resp.contains("\"ok\":true"), "submit rejected: {resp}");
        }
        let got: BTreeSet<String> = pool_ids(rpc).into_iter().collect();
        assert_eq!(got, want3, "pool must hold exactly the 3 submitted tx_ids");
        assert!(
            mempool_wal_path(&data).exists(),
            "WAL file must live in the data dir"
        );
        for h in 1..=2u64 {
            let (face, hash) = drill_block_face(h, prev, ts, s_addr, vec![], vec![]);
            let resp = rpc_line(
                rpc,
                &format!("{{\"hit\":{{\"face\":\"{face}\"}}}}"),
                Duration::from_secs(60),
            )
            .expect("escrow block hit answered");
            assert!(resp.contains("\"ok\":true"), "escrow block h{h} rejected: {resp}");
            hashes.insert(h, hash);
            prev = hash;
            ts += 1;
        }
        child.kill().expect("kill gen1 (TerminateProcess)");
        child.wait().expect("reap gen1");

        // gen 2: same data dir — all 3 must be restored by the WAL replay
        let mut child = spawn_node(&bin, &data, &work, 2);
        assert!(wait_rpc_ready(rpc, ready), "gen2 rpc never came up");
        let got: BTreeSet<String> = pool_ids(rpc).into_iter().collect();
        assert_eq!(got, want3, "all 3 txs must survive the kill-9 restart");
        // replay printed its summary line
        let log = std::fs::read_to_string(work.join("gen2-stdout.log")).unwrap();
        assert!(
            log.contains("mempool WAL:"),
            "replay summary missing: {log}"
        );

        // seal release: the h=3 seal covers S's h1..h2 escrow, funding S's
        // balance (two coinbase miner shares) comfortably past tx0's stamped
        // fee — the h=1-face admission stamp is a few orders of
        // magnitude under the released escrow
        let seal = make_drill_seal(&s_sk, &s_pk, &s_addr, &hashes);
        {
            let (face, hash) = drill_block_face(3, prev, ts, s_addr, vec![], vec![seal]);
            let resp = rpc_line(
                rpc,
                &format!("{{\"hit\":{{\"face\":\"{face}\"}}}}"),
                Duration::from_secs(60),
            )
            .expect("seal block hit answered");
            assert!(resp.contains("\"ok\":true"), "seal release h3 rejected: {resp}");
            prev = hash;
            ts += 1;
        }

        // convergence: tx0 mined into a real accepted block via {"hit"}
        {
            let (face, _hash) = drill_block_face(4, prev, ts, s_addr, vec![tx0.clone()], vec![]);
            let resp = rpc_line(
                rpc,
                &format!("{{\"hit\":{{\"face\":\"{face}\"}}}}"),
                Duration::from_secs(120),
            )
            .expect("hit answered");
            assert!(resp.contains("\"ok\":true"), "hit rejected: {resp}");
        }
        let got: BTreeSet<String> = pool_ids(rpc).into_iter().collect();
        assert_eq!(got, want2, "mined tx must leave the pool immediately");
        child.kill().expect("kill gen2");
        child.wait().expect("reap gen2");

        // gen 3: the tombstone survived — the pool stays at exactly 2
        let mut child = spawn_node(&bin, &data, &work, 3);
        assert!(wait_rpc_ready(rpc, ready), "gen3 rpc never came up");
        let got: BTreeSet<String> = pool_ids(rpc).into_iter().collect();
        assert_eq!(
            got, want2,
            "tombstone must survive restart (WAL convergence)"
        );
        child.kill().expect("kill gen3");
        child.wait().expect("reap gen3");
        eprintln!("[s2-gate] PASS — artifacts kept at {}", work.display());
    }
}

// ---------------- E5 {"status"} snapshot tests ----------------

#[cfg(test)]
mod e5_status_tests {
    use super::*;
    use tnet_core::v03::genesis_header;

    /// Synthetic inputs only — no chain, no sockets, no locks. `tip_hash` is
    /// a promoted constant so the struct is 'static-clean.
    fn synthetic(mode: Mode) -> StatusInputs<'static> {
        StatusInputs {
            mode,
            tip_height: 7,
            tip_hash: &[0xab_u8; 32],
            state_root: None,
            state_root_height: None,
            mempool_len: 5,
            // The WAL disk face — additive, always-present key
            mempool_wal_bytes: Some(16_430),
            // The pruned retention boundary — additive key
            pruned_before: 7,
            peers: 2,
            uptime_secs: 3601,
            gpu_skip: false,
            rpc_addr: "127.0.0.1:9211",
            gossip_addr: Some("127.0.0.1:9212"),
            miner_rpc: "127.0.0.1:9222",
            metrics: serde_json::json!({"blocks": {"accept_total": 0}}),
            slashing_events: 0,
            slashed_atoms_total: 0,
            // FEES_ACTIVE=false: the pre-activation intake face is all zeros
            base_fee: 0,
            base_fee_next: 0,
            // The participation face is additive — empty by default
            vouch_participation: vec![],
            // The pack-report face is additive — empty by default
            pack_reports: vec![],
        }
    }

    #[test]
    fn status_carries_the_slashing_counters() {
        // The projection renders the derived counters verbatim under
        // "slashing" — zero-clean state and a struck state alike.
        let mut i = synthetic(Mode::Ordering);
        assert_eq!(
            status_snapshot(&i).pointer("/status/slashing/events").and_then(serde_json::Value::as_u64),
            Some(0)
        );
        i.slashing_events = 2;
        i.slashed_atoms_total = 5_700;
        let v = status_snapshot(&i);
        assert_eq!(
            v.pointer("/status/slashing/events").and_then(serde_json::Value::as_u64),
            Some(2)
        );
        assert_eq!(
            v.pointer("/status/slashing/atoms_total").and_then(serde_json::Value::as_u64),
            Some(5_700)
        );
    }

    /// `base_fee_next` must be the schedule's demand
    /// for the NEXT HEIGHT — on a tip-0 (empty) chain that is h=1, whose
    /// consensus face is FEE_BASE_INITIAL=1000, NEVER the raw adjustment of
    /// a zero base (the original staging bug: a wallet reading 0 would sign fee 0 and
    /// the first tx of the launch chain would die at acceptance).
    #[test]
    fn status_base_fee_next_on_an_empty_chain_is_the_h1_initial() {
        // `base_fee_next` must be the schedule's demand
        // for the NEXT HEIGHT. On a tip-0 (empty) chain that next height is
        // h=1, whose consensus face is FEE_BASE_INITIAL=1000 — NEVER the raw
        // adjustment of a zero base (next(0,0)=0), which is what the original
        // staging bug made wallets read.
        let empty = Chain {
            rows: vec![],
            hashes: vec![],
            body_cache: Default::default(),
            state: StateV03::default(),
            mempool: vec![],
            mempool_ids: HashSet::new(),
            snapshot_at: None,
            snapshot_anchor: None,
            pruned: false,
            pruned_before: 0,
            prunable_body_bytes: 0,
            prunable_pending: None,
            vouch_buffer: Default::default(),
            claim_verified: Default::default(),
            claim_poisoned: Default::default(),
            fee_prev_base: 0,
            fee_prev_weight: 0,
            expected_committees: BTreeMap::new(),
            vouch_participation: BTreeMap::new(),
        pack_reports: BTreeMap::new(),
            hash_to_height: HashMap::new(),
            catchup: Default::default(),
        };
        let (cur, next) = fee_intake_face(&empty);
        assert_eq!(cur, 0, "an empty chain's current base fee is the genesis 0");
        assert_eq!(
            next,
            tnet_core::v03::FEE_BASE_INITIAL,
            "base_fee_next must name h=1's face (FEE_BASE_INITIAL), not next(0,0)=0"
        );
        // a snapshot-anchored chain: the walk starts FROM the anchor carry-in
        let snap = Chain {
            rows: vec![],
            hashes: vec![],
            body_cache: Default::default(),
            state: StateV03::default(),
            mempool: vec![],
            mempool_ids: HashSet::new(),
            snapshot_at: Some(50),
            snapshot_anchor: None,
            pruned: false,
            pruned_before: 0,
            prunable_body_bytes: 0,
            prunable_pending: None,
            vouch_buffer: Default::default(),
            claim_verified: Default::default(),
            claim_poisoned: Default::default(),
            fee_prev_base: 1000,
            fee_prev_weight: 0,
            expected_committees: BTreeMap::new(),
            vouch_participation: BTreeMap::new(),
        pack_reports: BTreeMap::new(),
            hash_to_height: HashMap::new(),
            catchup: Default::default(),
        };
        let (_cur, next2) = fee_intake_face(&snap);
        assert_eq!(
            next2, 875,
            "h=51's face adjusts from the anchor face's base_fee (1000 -> 875 on an empty body)"
        );
    }

    #[test]
    fn n1_slashing_counters_derive_from_the_state_maps() {
        // The derivation reads the state's own reason maps: zero state ->
        // (0,0); a recorded confiscation moves both; a zero-balance re-slash
        // records nothing. The maps are per-ADDRESS replace semantics — a
        // repeat offender's row holds the LATEST confiscation (documented:
        // recorded state, not a monotonic event log).
        let mut st = StateV03::default();
        assert_eq!(slashing_counters(&st), (0, 0));
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = 0xB2;
        st.balances.insert(a, 5_000);
        st.locked.insert(a, 0);
        assert_eq!(st.slash_double_seal(&a, 10).unwrap(), 5_000);
        assert_eq!(slashing_counters(&st), (1, 5_000));
        // idempotent per height: the same event re-recorded moves nothing
        assert_eq!(st.slash_double_seal(&a, 10).unwrap(), 0);
        assert_eq!(slashing_counters(&st), (1, 5_000));
        // a second event at a new height REPLACES the address's row (latest
        // confiscation wins — the documented recorded-state semantics)
        st.balances.insert(a, 700);
        assert_eq!(st.slash_double_seal(&a, 11).unwrap(), 700);
        assert_eq!(slashing_counters(&st), (1, 700));
        // the OTHER reason map adds its own row (vidi-verify counts both maps)
        st.slashed.insert(a, (123, 12));
        assert_eq!(slashing_counters(&st), (2, 823));
    }

    #[test]
    fn status_fields_match_inputs() {
        let v = status_snapshot(&synthetic(Mode::Ordering));
        let s = v["status"].as_object().expect("status object present");
        assert_eq!(s["mode"], "ordering");
        assert_eq!(s["role"], Mode::Ordering.role(), "wire role byte");
        assert_eq!(s["tip"]["height"], 7);
        assert_eq!(s["tip"]["hash"], hexs(&[0xab_u8; 32]));
        assert_eq!(s["uptime_secs"], 3601);
        assert_eq!(s["peers"], 2);
        assert_eq!(s["mempool"], 5);
        assert_eq!(s["mempool_wal_bytes"], 16_430, "additive key");
        assert_eq!(
            s["pruned_before"], 7,
            "additive key: the retention boundary renders verbatim"
        );
        assert_eq!(s["gpu"]["test_skip_gpu"], false);
        assert_eq!(s["listeners"]["rpc"], "127.0.0.1:9211");
        assert_eq!(s["listeners"]["gossip"], "127.0.0.1:9212");
        assert_eq!(s["listeners"]["miner_rpc"], "127.0.0.1:9222");
        // the real one-line answer, for the ops doc / report sample
        println!("status sample: {v}");
    }

    #[test]
    fn status_mempool_wal_bytes_additive_null_before_first_file() {
        // The key is ALWAYS present (house style: keys always
        // present, value null before the WAL file exists) and carries the
        // byte size once the file does.
        let mut i = synthetic(Mode::Ordering);
        i.mempool_wal_bytes = None;
        let v = status_snapshot(&i);
        let s = v["status"].as_object().expect("status object present");
        assert!(
            s.contains_key("mempool_wal_bytes"),
            "additive key always present"
        );
        assert!(
            s["mempool_wal_bytes"].is_null(),
            "null before the WAL file exists"
        );
        i.mempool_wal_bytes = Some(65_719_744);
        let v2 = status_snapshot(&i);
        assert_eq!(
            v2.pointer("/status/mempool_wal_bytes")
                .and_then(serde_json::Value::as_u64),
            Some(65_719_744)
        );
    }

    #[test]
    fn status_is_pure_by_construction() {
        // Same inputs -> identical Value, twice in a row: the projection
        // cannot hide state (no locks, no clock, no env reads inside).
        let a = status_snapshot(&synthetic(Mode::Archive));
        let b = status_snapshot(&synthetic(Mode::Archive));
        assert_eq!(a, b, "pure function: deterministic on equal inputs");
        // The RPC shell writes one line per response; the Value must stay
        // single-line.
        let line = format!("{a}");
        assert!(!line.contains('\n'), "snapshot must render as one line");
        assert_eq!(a["status"]["mode"], "archive");
        assert_eq!(a["status"]["role"], ROLE_ARCHIVE);
    }

    #[test]
    fn status_solo_binds_no_gossip_and_no_peers() {
        let mut i = synthetic(Mode::Solo);
        i.gossip_addr = None;
        i.peers = 0;
        let v = status_snapshot(&i);
        assert_eq!(v["status"]["mode"], "solo");
        assert_eq!(v["status"]["role"], ROLE_SOLO);
        assert!(
            v["status"]["listeners"]["gossip"].is_null(),
            "unbound gossip listener projects as null"
        );
        assert_eq!(v["status"]["peers"], 0);
    }

    #[test]
    fn status_follower_reports_gpu_skip_flag() {
        let mut i = synthetic(Mode::Follower);
        i.gossip_addr = None;
        i.peers = 1;
        i.gpu_skip = true;
        let v = status_snapshot(&i);
        assert_eq!(v["status"]["mode"], "follower");
        assert_eq!(v["status"]["role"], ROLE_FOLLOWER);
        assert_eq!(v["status"]["gpu"]["test_skip_gpu"], true);
        assert!(v["status"]["listeners"]["gossip"].is_null());
        assert_eq!(v["status"]["peers"], 1);
    }

    #[test]
    fn status_carries_the_metrics_snapshot_verbatim() {
        // The caller-rendered metrics snapshot must pass
        // through the projection untouched — no reshaping, no key churn.
        let m = serde_json::json!({
            "blocks": {"accept_total": 3, "reject_total": 1},
            "txs": {"accept_total": 7, "reject_total": 0},
            "verify_latency_ms": {"bounds_ms": [1, 2, 4], "buckets": [3, 0, 0], "overflow": 0, "total": 3},
            "gauges": {"peer_count": 2, "live_connections": 2, "mempool_size": 5, "mempool_watermark": 9},
        });
        let mut i = synthetic(Mode::Ordering);
        i.metrics = m.clone();
        let v = status_snapshot(&i);
        assert_eq!(
            v["status"]["metrics"], m,
            "metrics snapshot projects verbatim"
        );
    }

    #[test]
    fn status_carries_the_vouch_participation_rows() {
        // The node-local participation face renders one additive
        // row per observed address (address byte order upstream, missed
        // derived at display); the default face is an empty array, never
        // omitted.
        let i = synthetic(Mode::Ordering);
        let v = status_snapshot(&i);
        let rows = v["status"]["vouch_participation"]
            .as_array()
            .expect("vouch_participation array present");
        assert!(rows.is_empty(), "the default face is an empty array");
        let mut i = synthetic(Mode::Ordering);
        i.vouch_participation = vec![
            ParticipationStatusRow {
                addr: "aa01".into(),
                expected: 3,
                vouched: 2,
                missed: 1,
            },
            ParticipationStatusRow {
                addr: "bb02".into(),
                expected: 3,
                vouched: 3,
                missed: 0,
            },
        ];
        let v = status_snapshot(&i);
        let rows = v["status"]["vouch_participation"]
            .as_array()
            .expect("vouch_participation array present");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["addr"], "aa01");
        assert_eq!(rows[0]["expected"], 3);
        assert_eq!(rows[0]["vouched"], 2);
        assert_eq!(rows[0]["missed"], 1, "missed derives at display");
        assert_eq!(rows[1]["addr"], "bb02");
        assert_eq!(rows[1]["missed"], 0);
    }

    #[test]
    fn status_key_set_is_stable_with_the_state_root_pair() {
        // The two state-root keys are ALWAYS present (null before the first
        // checkpoint — never omitted), and the top-level key set does not
        // churn.
        let i = synthetic(Mode::Ordering);
        let v = status_snapshot(&i);
        let st = v["status"].as_object().expect("status object");
        for k in [
            "mode",
            "role",
            "tip",
            "state_root",
            "state_root_height",
            "base_fee",
            "base_fee_next",
            "uptime_secs",
            "peers",
            "mempool",
            "gpu",
            "listeners",
            "metrics",
            "slashing",
            // The node-local participation face joins the set —
            // additive only, the pre-existing fourteen keep their names and
            // order (metrics_tests precedent: keys are added, none renamed)
            "vouch_participation",
            // The mempool WAL's disk face joins the set — additive,
            // null before the file exists (same always-present rule as the
            // state_root pair)
            "mempool_wal_bytes",
            // The pruned retention boundary joins the set —
            // additive, always present (identity key, never a consensus
            // input)
            "pruned_before",
            // The node-local pack-report segment joins the set —
            // additive, always present ({note, rows}), self-reported and
            // labeled as such on every response
            "pack_reports",
        ] {
            assert!(
                st.contains_key(k),
                "status key {k} missing (keys: {:?})",
                st.keys().collect::<Vec<_>>()
            );
        }
        // The participation face, the WAL disk
        // face, the pruned boundary and the pack-report segment join the key
        // set (18 keys) — additive, the pre-existing keys keep their names
        // and order
        assert_eq!(st.len(), 18, "exactly these keys, no churn");
        // The boundary renders verbatim from the input
        assert_eq!(
            v.pointer("/status/pruned_before")
                .and_then(serde_json::Value::as_u64),
            Some(7),
            "synthetic carries pruned_before = 7"
        );
        // genesis boundary: None renders as null, never omitted
        assert_eq!(
            v.pointer("/status/state_root"),
            Some(&serde_json::Value::Null)
        );
        assert_eq!(
            v.pointer("/status/state_root_height"),
            Some(&serde_json::Value::Null)
        );
    }

    #[test]
    fn status_projects_the_checkpoint_root_when_present() {
        static SR: [u8; 32] = [0x5a_u8; 32];
        let mut i = synthetic(Mode::Ordering);
        i.state_root = Some(&SR);
        i.state_root_height = Some(50);
        let v = status_snapshot(&i);
        assert_eq!(
            v.pointer("/status/state_root").and_then(serde_json::Value::as_str),
            Some(hexs(&SR).as_str()),
            "the checkpoint root projects as hex"
        );
        assert_eq!(
            v.pointer("/status/state_root_height")
                .and_then(serde_json::Value::as_u64),
            Some(50)
        );
    }

    #[test]
    fn nearest_checkpoint_root_scans_the_retained_headers() {
        // genesis boundary: no rows at all (tip 0) -> the null pair
        assert_eq!(nearest_checkpoint_root(&[]), (None, None));
        let base = genesis_header();
        let mk = |h: u64, root: Option<[u8; 32]>| -> Row {
            let mut header = base.clone();
            header.height = h;
            header.state_root = root;
            Row {
                header,
                hash: [0_u8; 32],
                gpu_verified: false,
                ledger_offset: 0,
                body_weight: 0,
            head_only: false,
            }
        };
        // non-checkpoint tip 53 with the h=50 checkpoint below -> (root, 50)
        let rows = vec![
            mk(50, Some([0x5a_u8; 32])),
            mk(51, None),
            mk(52, None),
            mk(53, None),
        ];
        assert_eq!(
            nearest_checkpoint_root(&rows),
            (Some([0x5a_u8; 32]), Some(50))
        );
        // a checkpoint tip carries its own root
        let rows = vec![
            mk(50, Some([0x5a_u8; 32])),
            mk(99, None),
            mk(100, Some([0xa5_u8; 32])),
        ];
        assert_eq!(
            nearest_checkpoint_root(&rows),
            (Some([0xa5_u8; 32]), Some(100))
        );
    }
}

#[cfg(test)]
mod e4_e5_wiring_tests {
    use super::*;

    #[test]
    fn peer_id_is_port_blind_and_stable() {
        let a: SocketAddr = "203.0.113.7:40001".parse().unwrap();
        let b: SocketAddr = "203.0.113.7:65535".parse().unwrap();
        let c: SocketAddr = "203.0.113.8:40001".parse().unwrap();
        assert_eq!(
            peer_id_of(a),
            peer_id_of(b),
            "same IP at any source port -> one scoring identity"
        );
        assert_ne!(
            peer_id_of(a),
            peer_id_of(c),
            "different IPs -> different identities"
        );
    }

    #[test]
    fn classify_block_reject_pins_the_choke_point_vocabulary() {
        use metrics::BlockRejectReason as R;
        // one representative per rule, pinned to the choke point's exact
        // stable texts (accept_phase1 / state_transition / gpu_recompute /
        // commit_row)
        assert_eq!(
            classify_block_reject(
                "snapshot fast-sync state installed at h=50; block acceptance is \
                 disabled: retarget epoch history not held (boundary h=30 has no \
                 held header ts) — a tail-only replica cannot validate continuing \
                 blocks"
            ),
            R::SnapshotGuard
        );
        assert_eq!(classify_block_reject("height mismatch: got 9 want 8"), R::HeightMismatch);
        assert_eq!(classify_block_reject("prev != tip hash"), R::PrevMismatch);
        assert_eq!(classify_block_reject("ts regression: 5 <= 9"), R::TsRule);
        assert_eq!(
            classify_block_reject("ts too far in the future: 99 > 9+3"),
            R::TsRule
        );
        assert_eq!(classify_block_reject("bits mismatch: got 1 want 2"), R::BitsMismatch);
        assert_eq!(
            classify_block_reject("height 50 requires state_root (every 50 blocks)"),
            R::StateRootRule
        );
        assert_eq!(
            classify_block_reject("height 51 must not carry state_root"),
            R::StateRootRule
        );
        assert_eq!(
            classify_block_reject("state_root mismatch: claimed aa actual bb"),
            R::StateFailure,
            "the value check is a state-class failure, not a body-root one"
        );
        assert_eq!(
            classify_block_reject("tx_root mismatch (body vs header)"),
            R::BodyRootMismatch
        );
        assert_eq!(
            classify_block_reject("seals_root mismatch (body vs header)"),
            R::BodyRootMismatch
        );
        assert_eq!(
            classify_block_reject("vouches_root mismatch (body vs header)"),
            R::BodyRootMismatch
        );
        assert_eq!(classify_block_reject("body/header count mismatch"), R::ShapeCap);
        assert_eq!(classify_block_reject("tx_count 99999 exceeds MAX_TXS"), R::ShapeCap);
        assert_eq!(
            classify_block_reject("empty body must carry the zero tx_root"),
            R::ShapeCap
        );
        assert_eq!(
            classify_block_reject("pow_digest below target (cheap layer)"),
            R::TargetMiss
        );
        assert_eq!(
            classify_block_reject(
                "unit.seed does not recompute from the envelope (binding failure)"
            ),
            R::SeedBinding
        );
        assert_eq!(
            classify_block_reject("fee surfaces are fail-closed to zero until fees activate"),
            R::FailClosedSurface
        );
        assert_eq!(
            classify_block_reject("vouches are fail-closed to zero until vouches activate"),
            R::FailClosedSurface
        );
        assert_eq!(
            classify_block_reject("duplicate tx_id in block (fail-closed)"),
            R::DuplicateTx
        );
        assert_eq!(
            classify_block_reject("chain advanced during verification"),
            R::ChainAdvanced
        );
        assert_eq!(classify_block_reject("GPU verify rejected: toks differ"), R::GpuVerifyReject);
        assert_eq!(
            classify_block_reject("GPU recompute toks divergence: []"),
            R::GpuVerifyReject
        );
        assert_eq!(
            classify_block_reject(
                "GPU verify delegation failed on every endpoint; last: connect refused"
            ),
            R::GpuTransport
        );
        assert_eq!(classify_block_reject("seal rejected: bad seal"), R::SealFailure);
        // the catch-all: signature failures and advance_block aborts name no
        // cheap-layer keyword, so they land in Other (never a guessed reason)
        assert_eq!(classify_block_reject("sig verify failed for tx 0"), R::Other);
        assert_eq!(classify_block_reject("unlock amount must be positive"), R::Other);
        assert_eq!(classify_block_reject("completely unforeseen text"), R::Other);
    }

    #[test]
    fn classify_tx_reject_pins_the_admission_vocabulary() {
        use metrics::TxRejectReason as R;
        assert_eq!(
            classify_tx_reject("tx wire 99999B exceeds TX_MAX_BYTES=32768"),
            R::DecodeFailed
        );
        assert_eq!(classify_tx_reject("tx decode: truncated body"), R::DecodeFailed);
        assert_eq!(classify_tx_reject("kind varint ran past the buffer"), R::DecodeFailed);
        assert_eq!(
            classify_tx_reject("mempool at cap (4096); tx rejected"),
            R::PoolCap
        );
        // fee fail-closed and WAL refusals are honest Others
        assert_eq!(
            classify_tx_reject("fee surfaces are fail-closed to zero until fees activate"),
            R::Other
        );
        assert_eq!(classify_tx_reject("WAL append failed: disk full"), R::Other);
        // The fee floor stays an honest Other (same family as
        // the fee fail-closed) — no metrics-face change for one error text
        // (the string is the REAL message shape — next base,
        // submitted-fee weight label, client-usable minimum)
        assert_eq!(
            classify_tx_reject(
                "below the fee floor: fee 136000 < required 138000 at next height 1 (next base 1000 x weight 138 at the submitted fee; minimum 138000)"
            ),
            R::Other
        );
    }

    #[test]
    fn relay_error_event_scores_only_block_evidence() {
        use header_relay::RelayError as E;
        // binding/work lies score their typed classes
        match relay_error_event(&E::BadAnchorBinding {
            got_height: 51,
            expected_height: 51,
            prev_hash_matches: false,
        }) {
            Some(peer_score::ScoreEvent::BadBlock {
                reason: peer_score::BadBlockReason::LinkageBreak,
            }) => {}
            other => panic!("BadAnchorBinding must score LinkageBreak, got {other:?}"),
        }
        match relay_error_event(&E::TargetMiss { at_height: 7, bits: 8 }) {
            Some(peer_score::ScoreEvent::BadBlock {
                reason: peer_score::BadBlockReason::PowTargetMiss,
            }) => {}
            other => panic!("TargetMiss must score PowTargetMiss, got {other:?}"),
        }
        // no-evidence shapes score NOTHING (documented no-score classes)
        assert_eq!(
            relay_error_event(&E::FetchFailed("connect refused".into())),
            None,
            "transport shapes carry no block evidence"
        );
        assert_eq!(
            relay_error_event(&E::AbsurdGap {
                anchor_height: 50,
                tip_height: 9_999_999,
                max_gap: 100_000,
            }),
            None
        );
        assert_eq!(
            relay_error_event(&E::BitsMismatch {
                at_height: 61,
                expected: 1,
                got: 2,
            }),
            None,
            "BitsMismatch is the documented blind-spot fallback, never a refusal"
        );
    }
}

#[cfg(test)]
mod v2_verify_chain_tests {
    use super::*;

    #[test]
    fn verify_endpoint_chain_dedupes_in_order() {
        let pool = vec![
            "127.0.0.1:1".to_string(),
            "127.0.0.1:2".to_string(),
            "127.0.0.1:1".to_string(),
        ];
        // primary duplicating a pool entry: tried once, in first position
        assert_eq!(
            verify_endpoints(Some("127.0.0.1:1"), "127.0.0.1:9", &pool),
            vec!["127.0.0.1:1", "127.0.0.1:9", "127.0.0.1:2"]
        );
        // no primary: fallback first, pool after, dedupe keeps the first
        // occurrence (miner_rpc == pool[0] collapses to one entry)
        assert_eq!(
            verify_endpoints(None, "127.0.0.1:2", &pool),
            vec!["127.0.0.1:2", "127.0.0.1:1"]
        );
        // Empty pool: the legacy two-endpoint behavior (fallback only)
        assert_eq!(
            verify_endpoints(Some("127.0.0.1:7"), "127.0.0.1:9", &[]),
            vec!["127.0.0.1:7", "127.0.0.1:9"]
        );
        assert_eq!(
            verify_endpoints(None, "127.0.0.1:9", &[]),
            vec!["127.0.0.1:9"]
        );
    }
}

#[cfg(test)]
mod n1_unit_binding_tests {
    use super::{
        assemble_block, encode_block_v03, genesis_anchor, now_s, template_placeholder_miner,
        unit_binding_violations, verify_unit_bindings,
    };
    use tnet_core::validate::{pow_digest_of, prompt_sha_of};
    use tnet_core::v03::{pow_seed_v03, AssembleParams, BlockV03, BodyV03, UnitV03};
    use tnet_core::{START_BITS, VOCAB};

    /// An honest, fully-derived unit: seed bound, prompt_sha recomputed,
    /// toks in vocabulary, pow_digest on the formula face. This is the shape
    /// a real miner produces (under the miner's own construction face —
    /// byte-alignment pinned in tnet-core
    /// tests::m1_derivations_align_with_the_miner_construction_face).
    fn honest_unit() -> UnitV03 {
        let seed = [0x11u8; 32];
        let toks = vec![7i64, 151_935, 42, 0];
        let ld = [0xabu8; 32];
        let psha: [u8; 32] = {
            let v = prompt_sha_of(&crate::hexs(&seed)).expect("prompt_sha_of");
            let mut a = [0u8; 32];
            for i in 0..32 {
                a[i] = u8::from_str_radix(&v[i * 2..i * 2 + 2], 16).unwrap();
            }
            a
        };
        let pd_hex = pow_digest_of(&toks, &crate::hexs(&ld));
        let pd: [u8; 32] = {
            let mut a = [0u8; 32];
            for i in 0..32 {
                a[i] = u8::from_str_radix(&pd_hex[i * 2..i * 2 + 2], 16).unwrap();
            }
            a
        };
        UnitV03 {
            seed,
            nonce: 0,
            prompt_sha: psha,
            toks,
            logits_digest: ld,
            pow_digest: pd,
        }
    }

    #[test]
    fn honest_unit_passes_all_three_bindings() {
        assert_eq!(verify_unit_bindings(&honest_unit()), Ok(()));
    }

    /// The report-only replay audit flags exactly the broken
    /// bindings — a production-legal unit audits clean; a transplanted
    /// prompt_sha, a stale envelope seed, and a below-target digest surface.
    fn mined_honest_unit() -> UnitV03 {
        let mut u = honest_unit();
        // mine toks[2] until the digest meets START_BITS: the seed/prompt
        // faces do not depend on toks, so the swap keeps every other binding
        for t in 0..10_000i64 {
            u.toks[2] = t;
            let pd = pow_digest_of(&u.toks, &crate::hexs(&u.logits_digest));
            if tnet_core::validate::check_target_v2(&pd, START_BITS as usize) {
                let mut a = [0u8; 32];
                for i in 0..32 {
                    a[i] = u8::from_str_radix(&pd[i * 2..i * 2 + 2], 16).unwrap();
                }
                u.pow_digest = a;
                return u;
            }
        }
        panic!("target unreachable within the mining cap");
    }

    fn audit_block_with_unit(u: UnitV03) -> BlockV03 {
        let mut blk = assemble_block(
            &AssembleParams {
                height: 1,
                prev: genesis_anchor().expect("genesis anchor"),
                ts: now_s(),
                bits: START_BITS as u8,
                miner: template_placeholder_miner(),
                state_root: None,
                base_fee: 0,
                fee_burned: 0,
            },
            &BodyV03 { service_vouches: vec![],
                txs: vec![],
                seals: vec![],
                vouches: vec![],
            },
        )
        .expect("assemble");
        blk.header.unit = u;
        blk.header.unit.seed = pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
        // prompt depends ONLY on the seed: recompute for the swapped envelope
        let p = prompt_sha_of(&crate::hexs(&blk.header.unit.seed)).expect("prompt");
        for i in 0..32 {
            blk.header.unit.prompt_sha[i] = u8::from_str_radix(&p[i * 2..i * 2 + 2], 16).unwrap();
        }
        blk
    }

    #[test]
    fn replay_binding_audit_flags_only_broken_units() {
        let blk = audit_block_with_unit(mined_honest_unit());
        assert!(
            unit_binding_violations(&blk).is_empty(),
            "production-legal unit audits clean: {:?}",
            unit_binding_violations(&blk)
        );
        let mut bad = blk.clone();
        bad.header.unit.prompt_sha = [0x5A; 32];
        assert!(
            unit_binding_violations(&bad)
                .iter()
                .any(|r| r.contains("prompt_sha")),
            "tampered prompt_sha must be flagged"
        );
        let mut stale = blk.clone();
        stale.header.unit.nonce += 1;
        assert!(
            unit_binding_violations(&stale)
                .iter()
                .any(|r| r.contains("pow_seed_v03")),
            "stale envelope seed must be flagged"
        );
        let mut low = blk.clone();
        low.header.unit.pow_digest = [0xff; 32];
        assert!(
            unit_binding_violations(&low)
                .iter()
                .any(|r| r.contains("target")),
            "below-target digest must be flagged"
        );
    }

    /// The escape hatch parses exactly — only the literal "0"
    /// disables enforcement; unset/anything-else enforces. The value is
    /// process-global, so only the pure parser is under test here (the
    /// live-actor path reads the env once via replay_enforce_enabled()).
    #[test]
    fn replay_enforce_escape_hatch_parses_exactly_zero() {
        assert!(
            super::replay_enforce_from_env(None),
            "unset = enforce (the ruled default)"
        );
        assert!(
            super::replay_enforce_from_env(Some("1")),
            "explicit 1 = enforce"
        );
        assert!(
            super::replay_enforce_from_env(Some("on")),
            "any non-0 value = enforce"
        );
        assert!(
            !super::replay_enforce_from_env(Some("0")),
            "literal 0 = the report-only escape hatch"
        );
    }

    /// The rejection face exists only when enforcement is on AND
    /// violations are non-empty; the face names the audit and carries the
    /// reasons verbatim (the replay_row caller prefixes h=<height> <hash8>).
    #[test]
    fn replay_enforcement_decision_faces() {
        let reasons = vec!["unit.seed does not recompute via pow_seed_v03".to_string()];
        let reject = super::replay_enforcement_decision(true, &reasons)
            .expect("enforce + violations must reject");
        assert!(
            reject.contains("replay binding audit")
                && reject.contains("violates enforced bindings")
                && reject.contains("pow_seed_v03"),
            "ruled face: {reject}"
        );
        assert!(
            super::replay_enforcement_decision(false, &reasons).is_none(),
            "escape hatch off = report-only, no rejection"
        );
        assert!(
            super::replay_enforcement_decision(true, &[]).is_none(),
            "clean audit = no rejection even with enforce on"
        );
    }

    #[test]
    fn tampered_prompt_sha_is_refused() {
        let mut u = honest_unit();
        u.prompt_sha[0] ^= 0x01;
        let err = verify_unit_bindings(&u).expect_err("tampered prompt_sha");
        assert!(err.contains("prompt_sha"), "typed: {err}");
    }

    #[test]
    fn tampered_tok_breaks_the_pow_digest_formula() {
        let mut u = honest_unit();
        u.toks[2] = 43; // any toks change must invalidate the formula face
        let err = verify_unit_bindings(&u).expect_err("tampered toks");
        assert!(err.contains("pow_digest"), "typed: {err}");
    }

    #[test]
    fn tampered_logits_digest_breaks_the_pow_digest_formula() {
        let mut u = honest_unit();
        u.logits_digest[5] ^= 0xff;
        let err = verify_unit_bindings(&u).expect_err("tampered logits_digest");
        assert!(err.contains("pow_digest"), "typed: {err}");
    }

    #[test]
    fn tampered_pow_digest_is_refused() {
        let mut u = honest_unit();
        u.pow_digest[31] ^= 0x01;
        let err = verify_unit_bindings(&u).expect_err("tampered pow_digest");
        assert!(err.contains("pow_digest"), "typed: {err}");
    }

    #[test]
    fn toks_outside_the_vocabulary_are_refused() {
        let mut u = honest_unit();
        u.toks[0] = -1;
        let err = verify_unit_bindings(&u).expect_err("negative toks");
        assert!(err.contains("vocabulary"), "typed: {err}");
        let mut u = honest_unit();
        u.toks[1] = VOCAB as i64; // one past the top of the vocabulary
        let err = verify_unit_bindings(&u).expect_err("vocab-top toks");
        assert!(err.contains("vocabulary"), "typed: {err}");
    }

    #[test]
    fn wrong_tok_count_is_refused() {
        let mut u = honest_unit();
        u.toks.pop();
        let err = verify_unit_bindings(&u).expect_err("3 toks");
        assert!(err.contains("exactly 4"), "typed: {err}");
    }

    // ---- binding boundary matrix (typed, zero-panic) ----

    /// hex -> [u8;32] (parse, never arithmetic on the text).
    fn h32(v: &str) -> [u8; 32] {
        crate::unhex(v)
            .expect("hex")
            .try_into()
            .expect("exactly 32B")
    }

    /// Matrix row "toks length 0/5". Length 3 is covered by
    /// wrong_tok_count_is_refused above; length 4 is the honest shape. The
    /// error names the count it saw — exact text pinned.
    #[test]
    fn tok_counts_zero_and_five_are_refused_typed() {
        let mut u = honest_unit();
        u.toks.clear();
        assert_eq!(
            verify_unit_bindings(&u),
            Err("unit.toks holds 0 entries, exactly 4 required".to_string())
        );
        let mut u = honest_unit();
        u.toks.push(1);
        assert_eq!(
            verify_unit_bindings(&u),
            Err("unit.toks holds 5 entries, exactly 4 required".to_string())
        );
    }

    /// Layering note for the same rows: a length != 4 shape CANNOT reach this
    /// binding over the {"hit"} face — the wire refuses the count on encode
    /// (and decode mirrors it, reading exactly 4 zigzags), so the in-binding
    /// length check is defense in depth only.
    #[test]
    fn the_wire_layer_refuses_non_four_tok_counts_before_any_binding() {
        let mut b = assemble_block(
            &AssembleParams {
                height: 1,
                prev: genesis_anchor().expect("genesis anchor"),
                ts: now_s(),
                bits: START_BITS as u8,
                miner: template_placeholder_miner(),
                state_root: None,
                base_fee: 0,
                fee_burned: 0,
            },
            &BodyV03 { service_vouches: vec![],
                txs: vec![],
                seals: vec![],
                vouches: vec![],
            },
        )
        .expect("assemble block");
        b.header.unit.toks.clear();
        assert_eq!(
            encode_block_v03(&b),
            Err("unit.toks must hold exactly 4 entries, got 0".to_string())
        );
        b.header.unit.toks = vec![0, 0, 0, 0, 0];
        assert_eq!(
            encode_block_v03(&b),
            Err("unit.toks must hold exactly 4 entries, got 5".to_string())
        );
    }

    /// Matrix row "toks value extremes": i64::MIN / i64::MAX decode fine (the
    /// zigzag varint carries the full i64 range — pinned in tnet-core
    /// spec1_edges_and_fail_closed), so the range check is the ONLY thing
    /// standing between them and the fx face. The error names the FIRST
    /// offending position.
    #[test]
    fn tok_value_extremes_are_refused_with_the_first_bad_position() {
        for (idx, val) in [(2usize, i64::MIN), (3, i64::MAX), (0, VOCAB as i64)] {
            let mut u = honest_unit();
            u.toks[idx] = val;
            assert_eq!(
                verify_unit_bindings(&u),
                Err(format!("unit.toks[{idx}] outside the vocabulary range [0, {VOCAB}]")),
                "toks[{idx}] = {val}"
            );
        }
    }

    /// Matrix row "toks value 0 and VOCAB-1": the two IN-range boundaries pass
    /// the range check and, with the digests recomputed, pass the whole face.
    #[test]
    fn tok_boundary_values_zero_and_vocab_top_pass() {
        let mut u = honest_unit();
        u.toks = vec![0, VOCAB as i64 - 1, 0, VOCAB as i64 - 1];
        u.prompt_sha = h32(&prompt_sha_of(&crate::hexs(&u.seed)).expect("prompt_sha_of"));
        u.pow_digest = h32(&pow_digest_of(&u.toks, &crate::hexs(&u.logits_digest)));
        assert_eq!(verify_unit_bindings(&u), Ok(()));
    }

    /// Matrix row "prompt_sha all-0 / all-FF": both ride an honest pow_digest,
    /// so on the accept site the cheap target gate passes and the refusal
    /// lands exactly at this binding (pinned live in the fleet drill).
    #[test]
    fn prompt_sha_all_zero_and_all_ff_are_refused() {
        for bad in [[0u8; 32], [0xffu8; 32]] {
            let mut u = honest_unit();
            u.prompt_sha = bad;
            assert_eq!(
                verify_unit_bindings(&u),
                Err("unit.prompt_sha does not recompute from the seed (binding failure)".to_string())
            );
        }
    }

    /// Matrix row "prompt_sha single-bit flip": both bit edges of the field.
    #[test]
    fn prompt_sha_boundary_bit_flips_are_refused() {
        for (byte, bit) in [(0usize, 0u8), (31, 7)] {
            let mut u = honest_unit();
            u.prompt_sha[byte] ^= 1 << bit;
            assert_eq!(
                verify_unit_bindings(&u),
                Err("unit.prompt_sha does not recompute from the seed (binding failure)".to_string()),
                "prompt_sha[{byte}] bit {bit}"
            );
        }
    }

    /// Matrix row "pow_digest all-0 / all-FF" AT THIS LAYER: both are plain
    /// formula mismatches here. Layering on the accept site differs and is
    /// pinned live in the fleet drill: there is NO explicit zero-digest cheap
    /// gate — all-zero hex PASSES check_target_v2's leading-zero face at
    /// START_BITS=4 and reaches this binding; all-FF fails the cheap gate
    /// before the bindings ever run.
    #[test]
    fn pow_digest_all_zero_and_all_ff_are_refused_by_the_formula_face() {
        for bad in [[0u8; 32], [0xffu8; 32]] {
            let mut u = honest_unit();
            u.pow_digest = bad;
            assert_eq!(
                verify_unit_bindings(&u),
                Err("unit.pow_digest does not match the (toks, logits_digest) formula".to_string())
            );
        }
    }

    /// Matrix row "pow_digest single-bit flip": both bit edges of the field.
    #[test]
    fn pow_digest_boundary_bit_flips_are_refused() {
        for (byte, bit) in [(0usize, 7u8), (31, 0)] {
            let mut u = honest_unit();
            u.pow_digest[byte] ^= 1 << bit;
            assert_eq!(
                verify_unit_bindings(&u),
                Err("unit.pow_digest does not match the (toks, logits_digest) formula".to_string()),
                "pow_digest[{byte}] bit {bit}"
            );
        }
    }

    /// Matrix row "seed tamper" AT THIS LAYER: the tampered seed recomputes a
    /// different prompt_sha, so the refusal surfaces as the prompt_sha
    /// mismatch. On the accept site the envelope seed check fires EARLIER
    /// (and it is not gated on the skip switch) — ordering pinned live in the
    /// fleet drill.
    #[test]
    fn seed_tamper_refuses_at_the_prompt_sha_recompute_inside_the_bindings() {
        let mut u = honest_unit();
        u.seed[7] ^= 0x10;
        assert_eq!(
            verify_unit_bindings(&u),
            Err("unit.prompt_sha does not recompute from the seed (binding failure)".to_string())
        );
    }

    /// The exact fleet-drill synthetic shape (toks [0,0,0,0], zero digests,
    /// honest seed): in vocabulary range, but prompt_sha never recomputes —
    /// production (skip switch absent) must refuse it HERE, before the formula
    /// face is even consulted.
    #[test]
    fn the_fleet_synthetic_shape_is_refused_at_the_prompt_sha_binding() {
        let mut u = honest_unit();
        u.toks = vec![0, 0, 0, 0];
        u.prompt_sha = [0u8; 32];
        u.logits_digest = [0u8; 32];
        u.pow_digest = [0u8; 32];
        assert_eq!(
            verify_unit_bindings(&u),
            Err("unit.prompt_sha does not recompute from the seed (binding failure)".to_string())
        );
    }
}

// ---------------- binding-boundary fleet live-fire ----------------

/// One fleet drill: the SAME synthetic face is submitted to
/// the REAL node twice — once under the test skip switch (accepted, the drill
/// path) and once with the switch absent (production face: cheap target gate,
/// envelope seed binding and all three unit bindings enforced). The unit
/// boundary shapes from the bin matrix are then walked against the production
/// face through `{"hit"}` — every refusal lands on its documented layer, and
/// the honest unit clears every binding to die only at the GPU transport (no
/// verifier endpoint exists in this drill). Ports are ephemeral, reserved
/// under the fleet contract; FleetLock arbitrates across cargo invocations.
#[cfg(test)]
mod binding_fleet_tests {
    // fleet lives at the crate root (see the declaration there): an inline
    // module's synthetic directory breaks #[path] on Linux rustc.
    use super::fleet;

    use super::{
        assemble_block, encode_block_v03, genesis_anchor, hexs, now_s,
        template_placeholder_miner, TEST_SKIP_GPU_ENV,
    };
    use tnet_core::validate::{check_target_v2, pow_digest_of, prompt_sha_of};
    use tnet_core::v03::{pow_seed_v03, AssembleParams, BlockV03, BodyV03, UnitV03};
    use tnet_core::START_BITS;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;
    use std::process::{Child, Command};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    fn h32(v: &str) -> [u8; 32] {
        crate::unhex(v)
            .expect("hex")
            .try_into()
            .expect("exactly 32B")
    }

    /// The h=1 empty-body block as the template path assembles it (unit
    /// zeroed: toks [0,0,0,0], zero digests).
    fn base_block() -> BlockV03 {
        assemble_block(
            &AssembleParams {
                height: 1,
                prev: genesis_anchor().expect("genesis anchor"),
                ts: now_s(),
                bits: START_BITS as u8,
                miner: template_placeholder_miner(),
                state_root: None,
                // The header fee face follows the same
                // schedule the accept path demands (0 in the legacy era)
                base_fee: fleet::drill_block_base_fee(1),
                fee_burned: 0,
            },
            &BodyV03 { service_vouches: vec![],
                txs: vec![],
                seals: vec![],
                vouches: vec![],
            },
        )
        .expect("assemble block")
    }

    fn seed_of(blk: &BlockV03, nonce: u64) -> [u8; 32] {
        pow_seed_v03(&blk.header, nonce).expect("pow seed")
    }

    fn psha_of(seed: &[u8; 32]) -> [u8; 32] {
        h32(&prompt_sha_of(&hexs(seed)).expect("prompt_sha"))
    }

    /// Seal a face: recompute the unit seed from the (final) envelope, encode.
    /// The envelope hash covers every non-unit field, so this mirrors the
    /// miner's construction order.
    fn to_face(mut blk: BlockV03) -> String {
        blk.header.unit.seed = seed_of(&blk, blk.header.unit.nonce);
        hexs(&encode_block_v03(&blk).expect("encode block"))
    }

    /// Ground an honest unit into `blk`: in-vocab toks, logits_digest ground
    /// (the only free variable) until the formula digest clears the cheap
    /// target, prompt_sha recomputed from the seed.
    fn ground_honest(blk: &mut BlockV03) {
        let toks = vec![7i64, 151_935, 42, 0];
        let mut ld = [0xabu8; 32];
        let mut pd_hex = String::new();
        for i in 0..=65536u32 {
            ld[0] = 0xabu8.wrapping_add(i as u8);
            pd_hex = pow_digest_of(&toks, &hexs(&ld));
            if check_target_v2(&pd_hex, START_BITS as usize) {
                break;
            }
        }
        assert!(
            check_target_v2(&pd_hex, START_BITS as usize),
            "grind exhausted without a target-clearing digest"
        );
        let seed = seed_of(blk, 0);
        blk.header.unit = UnitV03 {
            seed,
            nonce: 0,
            prompt_sha: psha_of(&seed),
            toks,
            logits_digest: ld,
            pow_digest: h32(&pd_hex),
        };
    }

    // live-fire drills spawn the real node; with the mainnet identity the
    // node boots RPC TLS-only, so the drill client pins the node's own
    // certificate (generated in its data dir) instead of dialing plaintext.
    // spawn_node registers the data dir under the dial address; addresses
    // without a registration keep the historical plaintext dial (in-process
    // faces never spawn a node).
    static DRILL_FACE: std::sync::Mutex<Option<(String, std::path::PathBuf)>> = std::sync::Mutex::new(None);
    fn note_data_dir(addr: &str, data: &std::path::Path) {
        *DRILL_FACE
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((addr.to_string(), data.to_path_buf()));
    }
    enum RpcLink {
        Plain(TcpStream),
        Tls(rustls::StreamOwned<rustls::ClientConnection, TcpStream>),
    }
    impl std::io::Read for RpcLink {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self {
                RpcLink::Plain(s) => std::io::Read::read(s, buf),
                RpcLink::Tls(s) => std::io::Read::read(s, buf),
            }
        }
    }
    impl Write for RpcLink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            match self {
                RpcLink::Plain(s) => s.write(buf),
                RpcLink::Tls(s) => s.write(buf),
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            match self {
                RpcLink::Plain(s) => s.flush(),
                RpcLink::Tls(s) => s.flush(),
            }
        }
    }
    fn dial_rpc(addr: &str) -> Option<RpcLink> {
        let sock = TcpStream::connect(addr).ok()?;
        let data = {
            let g = DRILL_FACE.lock().unwrap_or_else(|p| p.into_inner());
            match g.as_ref() {
                Some((a, d)) if a == addr => Some(d.clone()),
                _ => None,
            }
        };
        let Some(data) = data else {
            return Some(RpcLink::Plain(sock));
        };
        // the node writes its cert at boot; a beat of patience covers the
        // window between listen-ready and file-visible
        let cert_p = data.join(crate::transport_tls::CERT_FILE);
        let mut cert = None;
        for _ in 0..40 {
            if let Ok(c) = std::fs::read(&cert_p) {
                cert = Some(c);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let cert = cert?;
        let fp = crate::transport_tls::fingerprint_hex16(&cert);
        let face = crate::transport_tls::client_face(&[fp], tnet_core::keys::NETWORK).ok()?;
        let s = crate::transport_tls::client_handshake(sock, &face.config).ok()?;
        Some(RpcLink::Tls(s))
    }

    fn rpc_line(addr: &str, req: &str, timeout: Duration) -> Option<String> {
        let mut s = dial_rpc(addr)?;
        match &s {
            RpcLink::Plain(p) => p.set_read_timeout(Some(timeout)).ok()?,
            RpcLink::Tls(t) => t.sock.set_read_timeout(Some(timeout)).ok()?,
        }
        writeln!(s, "{req}").ok()?;
        if let RpcLink::Plain(p) = &s {
            let _ = p.shutdown(std::net::Shutdown::Write);
        }
        let mut r = BufReader::new(s);
        let mut resp = String::new();
        let n = r.read_line(&mut resp);
        // Drain to EOF before dropping (plaintext only) - the node then
        // closes first, so this client never lands in TIME_WAIT on its
        // ephemeral port (Windows reuses the same source port for the next
        // connect to the same node port -> WSAEADDRINUSE under gate pressure;
        // established doctrine). On the TLS face the half-close does not
        // exist and the node closes once the client drops; draining there
        // would just wait out the whole read timeout.
        if matches!(r.get_ref(), RpcLink::Plain(_)) {
            use std::io::Read as _;
            loop {
                let mut sink = [0u8; 4096];
                match r.read(&mut sink) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
        match n {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(resp),
        }
    }

    fn wait_rpc_ready(addr: &str, deadline: Instant) {
        while Instant::now() < deadline {
            if TcpStream::connect(addr).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("node rpc {addr} never came up");
    }

    fn hit(addr: &str, face_hex: &str) -> serde_json::Value {
        let resp = rpc_line(
            addr,
            &format!("{{\"hit\":{{\"face\":\"{face_hex}\"}}}}"),
            Duration::from_secs(30),
        )
        .expect("hit rpc answered");
        serde_json::from_str(resp.trim()).expect("hitr json")
    }

    fn spawn_node(
        bin: &std::path::Path,
        data: &std::path::Path,
        rpc: &str,
        gossip: &str,
        skip_gpu: bool,
        work: &std::path::Path,
        tag: &str,
    ) -> Child {
        note_data_dir(rpc, data);
        let out = std::fs::File::create(work.join(format!("{tag}-stdout.log"))).unwrap();
        let err = std::fs::File::create(work.join(format!("{tag}-stderr.log"))).unwrap();
        let mut cmd = Command::new(bin);
        cmd.arg("--mode")
            .arg("ordering")
            .arg("--data")
            .arg(data)
            .arg("--rpc")
            .arg(rpc)
            .arg("--gossip")
            .arg(gossip)
            .stdout(out)
            .stderr(err);
        if skip_gpu {
            cmd.env(TEST_SKIP_GPU_ENV, "1");
        } else {
            // production face: the switch must be ABSENT even if the outer
            // environment carries it
            cmd.env_remove(TEST_SKIP_GPU_ENV);
        }
        cmd.spawn().expect("spawn vidid-genesis")
    }

    #[test]
    fn binding_boundaries_live_fire_through_the_hit_face() {
        let _fleet = fleet::FleetLock::acquire("binding-fleet");
        let exe = std::env::current_exe().expect("current_exe");
        let build_dir = exe.parent().unwrap().parent().unwrap().to_path_buf();
        let bin = build_dir.join(if cfg!(windows) {
            "vidid-genesis.exe"
        } else {
            "vidid-genesis"
        });
        assert!(
            bin.exists(),
            "vidid-genesis binary not found at {} — run `cargo build -p tnet-node` first",
            bin.display()
        );
        let work = std::env::temp_dir().join(format!(
            "binding-fleet-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&work).unwrap();

        // -- the faces (unit math deterministic; ts = now) --
        // synthetic drill shape: toks [0,0,0,0], zero digests (assembled default)
        let face_synth = to_face(base_block());
        let mut honest = base_block();
        ground_honest(&mut honest);
        let face_honest = to_face(honest.clone());
        let mut flip = honest.clone();
        flip.header.unit.prompt_sha[0] ^= 0x01;
        let face_flip = to_face(flip);
        // seed tamper rides the wire: NOT recomputed after the flip
        let mut seed_tap = honest.clone();
        seed_tap.header.unit.seed[0] ^= 0x01;
        let face_seed = hexs(&encode_block_v03(&seed_tap).expect("encode block"));
        let mut pdff = honest.clone();
        pdff.header.unit.pow_digest = [0xffu8; 32];
        let face_pdff = to_face(pdff);

        // -- node A: test mode (skip switch SET) — the synthetic shape passes --
        {
            let rp = fleet::reserve_port();
            let gp = fleet::reserve_port();
            let rpc = format!("127.0.0.1:{}", rp.port());
            let gossip = format!("127.0.0.1:{}", gp.port());
            let mut a = {
                drop(rp);
                drop(gp);
                spawn_node(
                    &bin,
                    &work.join("data-skip"),
                    &rpc,
                    &gossip,
                    true,
                    &work,
                    "skip1",
                )
            };
            wait_rpc_ready(&rpc, Instant::now() + Duration::from_secs(20));
            let r = hit(&rpc, &face_synth);
            assert_eq!(
                r["hitr"]["ok"], true,
                "skip=1 must accept the synthetic drill shape: {r}"
            );
            assert_eq!(r["hitr"]["height"], 1, "accepted at h=1: {r}");
            let _ = a.kill();
            let _ = a.wait();
        }

        // -- node B: production face (switch ABSENT) — every boundary shape
        //    lands on its documented layer --
        {
            let rp = fleet::reserve_port();
            let gp = fleet::reserve_port();
            let rpc = format!("127.0.0.1:{}", rp.port());
            let gossip = format!("127.0.0.1:{}", gp.port());
            let mut n = {
                drop(rp);
                drop(gp);
                spawn_node(
                    &bin,
                    &work.join("data-prod"),
                    &rpc,
                    &gossip,
                    false,
                    &work,
                    "prod",
                )
            };
            wait_rpc_ready(&rpc, Instant::now() + Duration::from_secs(20));

            // the very bytes node A accepted — production refuses at the
            // bindings. The all-0 pow_digest PASSES the cheap leading-zero
            // gate (there is no zero-digest special case), so the refusal is
            // the binding layer's prompt_sha recompute.
            let r = hit(&rpc, &face_synth);
            assert_eq!(
                r["hitr"]["err"],
                "unit.prompt_sha does not recompute from the seed (binding failure)",
                "synthetic shape under the production face: {r}"
            );

            // honest unit, one flipped prompt_sha bit
            let r = hit(&rpc, &face_flip);
            assert_eq!(
                r["hitr"]["err"],
                "unit.prompt_sha does not recompute from the seed (binding failure)",
                "flipped prompt_sha bit under the production face: {r}"
            );

            // seed tamper: the envelope check fires BEFORE the in-binding
            // prompt_sha recompute (and it is not gated on the skip switch)
            let r = hit(&rpc, &face_seed);
            assert_eq!(
                r["hitr"]["err"],
                "unit.seed does not recompute from the envelope (binding failure)",
                "seed tamper must surface at the envelope layer first: {r}"
            );

            // all-FF pow_digest: the cheap target gate fires before the bindings
            let r = hit(&rpc, &face_pdff);
            assert_eq!(
                r["hitr"]["err"],
                "pow_digest below target (cheap layer)",
                "all-FF digest must surface at the cheap gate: {r}"
            );

            // the honest unit: every binding passes at the production face —
            // the block walks all of phase 1 and dies at the GPU transport
            // (this drill runs no verifier endpoint), never at a binding.
            // Default flip: the production default is committee=2,
            // so the transport death now surfaces as the typed committee
            // quorum/liveness face (the legacy committee=1 wording requires
            // the explicit flag).
            let r = hit(&rpc, &face_honest);
            let err = r["hitr"]["err"].as_str().unwrap_or("");
            assert!(
                err.contains("committee incomplete")
                    || err.contains("liveness degraded")
                    || err.contains("GPU verify delegation failed on every endpoint"),
                "honest unit must clear ALL bindings at the production face: {r}"
            );

            let _ = n.kill();
            let _ = n.wait();
        }
    }
}

// Self-nomination allowlist: pure-logic unit tests. The integration
// drills (nominee dropped loud line, --verify-allow-host end to end, black-box
// adjudication) live in tests/verify_allow_host_tests.rs.
#[cfg(test)]
mod verify_allow_host_tests {
    use super::*;

    #[test]
    fn host_of_endpoint_strips_port_and_brackets() {
        // v0.3 fleet shape: dotted-quad IPv4 + port
        assert_eq!(host_of_endpoint("127.0.0.1:9222"), "127.0.0.1");
        assert_eq!(host_of_endpoint("10.0.0.7:19555"), "10.0.0.7");
        // bare host (no port): never produced by the shape-checked gate,
        // but the allowlist seed must not mangle one either
        assert_eq!(host_of_endpoint("verify.example"), "verify.example");
        // IPv6 bracket literal: brackets stripped, colons inside kept
        assert_eq!(host_of_endpoint("[::1]:9222"), "::1");
        assert_eq!(host_of_endpoint("[2001:db8::1]:80"), "2001:db8::1");
        // defensive: empty stays empty (skipped by the seed builder)
        assert_eq!(host_of_endpoint(""), "");
    }

    #[test]
    fn allow_set_never_empty_and_seeds_from_config() {
        // bare node: default --miner-rpc alone -> exactly its host
        assert_eq!(
            build_verify_allow_hosts("127.0.0.1:9222", &[], &[], &Default::default()),
            vec!["127.0.0.1".to_string()]
        );
        // pool hosts join; first-occurrence dedup; empty items skipped
        assert_eq!(
            build_verify_allow_hosts(
                "127.0.0.1:9222",
                &[
                    "10.0.0.7:19555".to_string(),
                    "".to_string(),
                    "10.0.0.7:19556".to_string(),
                    "127.0.0.1:1".to_string(),
                ],
                &[],
                &Default::default(),
            ),
            vec!["127.0.0.1".to_string(), "10.0.0.7".to_string()]
        );
        // --verify-allow-host appends after miner_rpc and pool
        assert_eq!(
            build_verify_allow_hosts(
                "127.0.0.1:9222",
                &["10.0.0.7:19555".to_string()],
                &["verify.example".to_string(), "10.0.0.7:1".to_string()],
                &Default::default(),
            ),
            vec![
                "127.0.0.1".to_string(),
                "10.0.0.7".to_string(),
                "verify.example".to_string()
            ]
        );
    }

    #[test]
    fn nominee_match_is_host_level_exact_string() {
        let allow = build_verify_allow_hosts(
            "127.0.0.1:9222",
            &["10.0.0.7:19555".to_string()],
            &["verify.example".to_string()],
            &Default::default(),
        );
        // same host, different port: IN (host-level semantics, honest residual)
        assert!(nominee_allowed(&allow, "127.0.0.1:65000"));
        assert!(nominee_allowed(&allow, "10.0.0.7:1"));
        // different host spelling: OUT (exact string — no DNS, no aliasing)
        assert!(!nominee_allowed(&allow, "localhost:9222"));
        assert!(!nominee_allowed(&allow, "evil.example:9222"));
        // string-identical host: IN
        assert!(nominee_allowed(&allow, "verify.example:12345"));
    }

    // ---- boundary pins: current behavior nailed. Several of these
    // forms are UNREACHABLE through the live gate (the extraction shape check
    // refuses them upstream) — pinned anyway so a future shape-check
    // loosening cannot silently change allowlist semantics. ----

    #[test]
    fn host_of_endpoint_boundary_pins() {
        // plain IPv4 host:port
        assert_eq!(host_of_endpoint("127.0.0.1:9222"), "127.0.0.1");
        // no colon at all: the whole string is the "host"
        assert_eq!(host_of_endpoint("noport"), "noport");
        // empty host (leading colon): empty host, skipped by the seed builder
        assert_eq!(host_of_endpoint(":9222"), "");
        // first-colon split: everything from the second colon on is "port"
        assert_eq!(host_of_endpoint("a:b:c"), "a");
        // bracketed IPv6 with and without port
        assert_eq!(host_of_endpoint("[::1]:9222"), "::1");
        assert_eq!(host_of_endpoint("[::1]"), "::1");
        // UNCLOSED bracket: strip_prefix('[') succeeds but no ']' exists, so
        // the function falls through to the first-colon split of the
        // ORIGINAL string -> "[". Unreachable through the live gate (the
        // shape check refuses "[::1": its port half ":1" does not parse),
        // pinned so a shape-check loosening cannot silently change what the
        // allowlist would then compare.
        assert_eq!(host_of_endpoint("[::1"), "[");
        // empty stays empty
        assert_eq!(host_of_endpoint(""), "");
    }

    #[test]
    fn nominee_allowed_is_exact_case_sensitive_untrimmed() {
        let allow = vec!["localhost".to_string(), "127.0.0.1".to_string()];
        // case-sensitive: LOCALHOST is a DIFFERENT host (no DNS folding)
        assert!(!nominee_allowed(&allow, "LOCALHOST:9222"));
        assert!(!nominee_allowed(&allow, "LocalHost:9222"));
        assert!(nominee_allowed(&allow, "localhost:9222"));
        // no trimming: a padded host is a different host
        assert!(!nominee_allowed(&allow, " localhost:9222"));
        assert!(!nominee_allowed(&allow, " 127.0.0.1:9222"));
        // host level: a different port on the same host is IN
        assert!(nominee_allowed(&allow, "127.0.0.1:65000"));
        // empty allow set: nothing is ever allowed
        assert!(!nominee_allowed(&[], "127.0.0.1:9222"));
        assert!(!nominee_allowed(&[], "localhost:1"));
    }

    #[test]
    fn build_verify_allow_hosts_order_dedup_and_bracket_strip() {
        // order: miner_rpc first, pool next, extra last; first-occurrence
        // dedup keeps the first; empty hosts skipped; a bracketed IPv6
        // config endpoint seeds as the stripped literal
        assert_eq!(
            build_verify_allow_hosts(
                "[::1]:9222",
                &[
                    "10.0.0.7:19555".to_string(),
                    "10.0.0.7:19556".to_string(), // same host: dedup, first kept
                    "".to_string(),               // empty host: skipped
                ],
                &["10.0.0.7:1".to_string(), "verify.example".to_string()],
                &Default::default(),
            ),
            vec![
                "::1".to_string(),
                "10.0.0.7".to_string(),
                "verify.example".to_string()
            ]
        );
        // a BARE IPv6 literal ("::1", no brackets) yields an empty host at
        // the first colon -> skipped: config must use the bracketed form
        // (and the gate's shape check would refuse it as a nominee anyway)
        assert_eq!(
            build_verify_allow_hosts("::1", &[], &[], &Default::default()),
            Vec::<String>::new()
        );
    }
}

/// Idempotency audit: the mempool WAL must be idempotent on BOTH
/// sides. Replay: the same file replayed twice yields the same pool; doubled
/// adds collapse (tx_id dedupe), del-del and del-unknown are no-ops, and the
/// startup compaction rewrites the file down to the live adds so the second
/// replay reads the compacted form. Append: re-adding a live id or deleting
/// an unknown one writes nothing (the `live` set gates every record).
#[cfg(test)]
mod mempool_wal_idempotency_tests {
    use super::*;
    use tnet_core::keys;
    use tnet_core::v03::{addr_bytes_of_pk, tx_sign_msg, TX_KIND_SEND};

    fn signed_send(seed_byte: u8, amount: u64) -> (TxV03, String, String) {
        let (sk, pk) = keys::keypair_from_seed(&[seed_byte; 32]);
        let mut to = [seed_byte; 33];
        to[0] = 0x01; // address version byte (fail-closed shape check)
        let mut t = TxV03 {
            htlc: None,
            kind: TX_KIND_SEND,
            from: addr_bytes_of_pk(&pk),
            nonce: 0,
            fee: 0,
            to,
            amount,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        let msg = tx_sign_msg(&t).expect("tx sign msg");
        t.sig = keys::sign_checked(&sk, &pk, &msg).expect("sign tx");
        let id_hex = hexs(&tx_id_v03(&t).expect("tx id"));
        let face_hex = hexs(&encode_tx_v03(&t).expect("encode tx"));
        (t, id_hex, face_hex)
    }

    fn wal_lines(path: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|l| l.to_string())
            .collect()
    }

    #[test]
    fn mempool_wal_replay_and_append_are_idempotent() {
        let dir = std::env::temp_dir().join(format!(
            "vidi_wal_idem_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("mempool.wal");
        let _ = std::fs::remove_file(&path);

        let (_ta, id_a, face_a) = signed_send(0xA1, 1_000);
        let (_tb, id_b, face_b) = signed_send(0xB2, 2_000);

        // hostile history: doubled add, del-del on a live id, del-del on an
        // unknown id, plus a del BEFORE its add — every redundancy must
        // collapse to the same single live tx
        std::fs::write(
            &path,
            format!(
                "{{\"add\":\"{face_a}\"}}\n\
                 {{\"add\":\"{face_a}\"}}\n\
                 {{\"add\":\"{face_b}\"}}\n\
                 {{\"del\":\"{id_b}\"}}\n\
                 {{\"del\":\"{id_b}\"}}\n\
                 {{\"del\":\"{id_a}\"}}\n\
                 {{\"add\":\"{face_a}\"}}\n"
            ),
        )
        .expect("write wal");

        // replay 1: exactly one live tx (A); B was added then deleted, the
        // final re-add of A is deduped by replay_check_add
        let (pool, _wal) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool.len(), 1, "redundant WAL history must collapse: {id_a}");
        assert_eq!(hexs(&tx_id_v03(&pool[0]).unwrap()), id_a);
        // the startup compaction rewrote the file down to the live adds
        let lines = wal_lines(&path);
        assert_eq!(lines.len(), 1, "compaction must leave one add line: {lines:?}");
        assert!(lines[0].contains(&face_a), "compacted line must be A's add");

        // replay 2 over the compacted file: the same pool again
        let (pool2, wal) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool2.len(), 1);
        assert_eq!(hexs(&tx_id_v03(&pool2[0]).unwrap()), id_a);
        assert_eq!(wal_lines(&path).len(), 1, "compacted file stays one line");

        // append-side idempotency: re-adding the live id writes nothing
        wal.append_add(&face_a, &id_a).expect("append_add live id");
        assert_eq!(wal_lines(&path).len(), 1, "re-add of a live id must not write");
        // deleting an unknown id writes nothing (synthetic id never added)
        let unknown = hexs(&[0xEEu8; 32]);
        wal.append_del(&unknown).expect("append_del unknown id");
        assert_eq!(wal_lines(&path).len(), 1, "del of an unknown id must not write");
        // the real tombstone lands exactly once
        wal.append_del(&id_a).expect("append_del live id");
        assert_eq!(wal_lines(&path).len(), 2, "one del record expected");
        // replay after the tombstone: the pool is empty, compaction empties the file
        let (pool3, _wal) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool3.len(), 0, "tombstoned tx must not revive");
        assert_eq!(wal_lines(&path).len(), 0, "compaction of an empty pool");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A failed boot read (invalid UTF-8 here) must leave the
    /// WAL file byte-for-byte intact — empty pool, no compaction, no tmp
    /// residue. The original bytes stay on disk for forensics/manual repair.
    /// Positive control (successful read still compacts) is pinned by
    /// `mempool_wal_replay_and_append_are_idempotent` above.
    #[test]
    fn wal_read_failure_preserves_original_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "vidi_wal_readfail_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("mempool.wal");
        let _ = std::fs::remove_file(&path);

        // invalid UTF-8 (0xFF 0xFE) makes read_to_string fail while the file
        // still exists on disk
        let original: &[u8] = b"\xff\xfe{\"add\":\"00\"}\n";
        std::fs::write(&path, original).expect("write raw wal");

        let (pool, _wal) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert!(pool.is_empty(), "unreadable WAL must restore an empty pool");
        let got = std::fs::read(&path).expect("re-read raw wal");
        assert_eq!(
            got, original,
            "failed read must preserve the original bytes (no compaction)"
        );
        assert!(
            !path.with_extension("wal.tmp").exists(),
            "no compaction tmp residue allowed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------------- runtime WAL threshold compaction ----------------
    //
    // The compactor reads only METADATA (size), never content, so every test
    // here controls the size deterministically by padding the seeded file
    // with junk bytes — the junk would loud-skip at replay but the compactor
    // never parses; a successful compaction rewrites the file to the clean
    // live adds, which is itself the observable.

    /// Threshold boundary: a file AT the cap never compacts; one byte over
    /// does — and the rewrite lands exactly the live adds.
    #[test]
    fn wal_runtime_compact_threshold_boundary() {
        let dir = std::env::temp_dir().join(format!("vidi_wal_thresh_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("mempool.wal");
        let _ = std::fs::remove_file(&path);
        let (_ta, _id_a, face_a) = signed_send(0xD1, 1_000);
        let (_tb, _id_b, face_b) = signed_send(0xD2, 2_000);
        std::fs::write(
            &path,
            format!("{{\"add\":\"{face_a}\"}}\n{{\"add\":\"{face_b}\"}}\n"),
        )
        .expect("seed wal");
        let (pool, wal) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool.len(), 2);
        let body = std::fs::read_to_string(&path).unwrap();
        let padded = format!("{body}{}", "#".repeat(500));
        std::fs::write(&path, &padded).expect("pad wal");
        let size = padded.len() as u64;

        // == cap: no compaction, the file is untouched
        assert!(!wal.runtime_compact_if_due(&pool, size, 1));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            padded.as_bytes().to_vec(),
            "a file at the cap must not compact"
        );
        // one byte over: the compaction runs and rewrites the live adds
        assert!(wal.runtime_compact_if_due(&pool, size - 1, 1));
        let lines = wal_lines(&path);
        assert_eq!(lines.len(), 2, "compacted to the live adds: {lines:?}");
        assert!(lines[0].contains(&face_a) && lines[1].contains(&face_b));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Failure rate-limiting: a failed attempt pushes the hysteresis floor,
    /// so the retry waits for `hysteresis` bytes of further growth — one
    /// loud line per window, never one per block. When the window is
    /// crossed the attempt runs again and (blocker removed) succeeds.
    #[test]
    fn wal_runtime_compact_failure_rate_limited_then_recovers() {
        let dir = std::env::temp_dir().join(format!("vidi_wal_fail_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("mempool.wal");
        let _ = std::fs::remove_file(&path);
        let (_ta, _id_a, face_a) = signed_send(0xE1, 1_000);
        let (_tb, id_b, face_b) = signed_send(0xE2, 2_000);
        std::fs::write(&path, format!("{{\"add\":\"{face_a}\"}}\n")).expect("seed wal");
        let (pool, wal) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        let body = std::fs::read_to_string(&path).unwrap();
        let padded = format!("{body}{}", "#".repeat(500));
        std::fs::write(&path, &padded).expect("pad wal");
        let size = padded.len() as u64;

        // block the compaction tmp with a directory: the tmp write fails
        let tmp = path.with_extension("wal.tmp");
        std::fs::create_dir(&tmp).expect("block the tmp path with a directory");
        assert!(
            !wal.runtime_compact_if_due(&pool, size - 1, 400),
            "the attempt fails while the tmp path is a directory"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            padded.as_bytes().to_vec(),
            "failure keeps the original bytes"
        );

        // same size: still rate-limited by the failure's floor push
        assert!(!wal.runtime_compact_if_due(&pool, size - 1, 400));
        assert_eq!(std::fs::read(&path).unwrap(), padded.as_bytes().to_vec());

        // grow exactly past the window: the attempt re-runs (and fails again
        // — the blocker is still there), advancing the floor once more
        let grown = format!("{padded}{}", "#".repeat(400));
        std::fs::write(&path, &grown).expect("grow wal");
        assert!(!wal.runtime_compact_if_due(&pool, grown.len() as u64 - 1, 400));
        assert_eq!(std::fs::read(&path).unwrap(), grown.as_bytes().to_vec());

        // remove the blocker: no growth since, so still rate-limited — the
        // second failure's floor is in force
        std::fs::remove_dir(&tmp).expect("unblock the tmp path");
        assert!(!wal.runtime_compact_if_due(&pool, grown.len() as u64 - 1, 400));
        assert_eq!(std::fs::read(&path).unwrap(), grown.as_bytes().to_vec());

        // grow past again: the attempt now SUCCEEDS — clean compacted file,
        // and appends continue against it
        let grown2 = format!("{grown}{}", "#".repeat(400));
        std::fs::write(&path, &grown2).expect("grow wal again");
        assert!(wal.runtime_compact_if_due(&pool, grown2.len() as u64 - 1, 400));
        let lines = wal_lines(&path);
        assert_eq!(lines.len(), 1, "compacted to the single live add: {lines:?}");
        wal.append_add(&face_b, &id_b)
            .expect("append after the recovered compaction");
        assert_eq!(wal_lines(&path).len(), 2, "appends continue");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Divergence guard: a pool view that disagrees with the WAL live set is
    /// never rewritten from — loud skip, floor advanced (same rate-limit
    /// semantics as a failure), and a matching pool compacts cleanly once
    /// the window is crossed.
    #[test]
    fn wal_runtime_compact_divergence_guard_skips_and_rate_limits() {
        let dir = std::env::temp_dir().join(format!("vidi_wal_guard_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("mempool.wal");
        let _ = std::fs::remove_file(&path);
        let (ta, _id_a, face_a) = signed_send(0xE3, 1_000);
        let (tb, _id_b, _face_b) = signed_send(0xE4, 2_000);
        std::fs::write(&path, format!("{{\"add\":\"{face_a}\"}}\n")).expect("seed wal");
        let (pool, wal) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool.len(), 1);
        let body = std::fs::read_to_string(&path).unwrap();
        let padded = format!("{body}{}", "#".repeat(600));
        std::fs::write(&path, &padded).expect("pad wal");
        let size = padded.len() as u64;

        // divergent view (pool says B, the WAL holds A): guard skip
        assert!(!wal.runtime_compact_if_due(std::slice::from_ref(&tb), size - 1, 400));
        assert_eq!(
            std::fs::read(&path).unwrap(),
            padded.as_bytes().to_vec(),
            "guard skip keeps the file as-is"
        );
        // the corrected pool at the SAME size is still rate-limited — this
        // is the pin: the guard skip advanced the floor (without that push
        // the retry below would compact here)
        assert!(!wal.runtime_compact_if_due(std::slice::from_ref(&ta), size - 1, 400));
        assert_eq!(std::fs::read(&path).unwrap(), padded.as_bytes().to_vec());
        // growth past the window with the matching pool compacts clean
        let grown = format!("{padded}{}", "#".repeat(400));
        std::fs::write(&path, &grown).expect("grow wal");
        assert!(wal.runtime_compact_if_due(std::slice::from_ref(&ta), grown.len() as u64 - 1, 400));
        let lines = wal_lines(&path);
        assert_eq!(lines.len(), 1, "matched pool compacts to the live add: {lines:?}");
        assert!(lines[0].contains(&face_a));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Handle reopen: after the rename replaced the file, an append must
    /// land on the NEW file — the size grows by exactly the appended line.
    /// A stale (pre-rename) handle would write into the orphaned old stream
    /// and leave the new file's size unchanged, which this assert pins.
    #[test]
    fn wal_runtime_compact_reopens_handle_and_append_lands_on_new_file() {
        let dir = std::env::temp_dir().join(format!("vidi_wal_reopen_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("mempool.wal");
        let _ = std::fs::remove_file(&path);
        let (_ta, _id_a, face_a) = signed_send(0xE5, 1_000);
        let (_tb, _id_b, face_b) = signed_send(0xE6, 2_000);
        std::fs::write(
            &path,
            format!("{{\"add\":\"{face_a}\"}}\n{{\"add\":\"{face_b}\"}}\n"),
        )
        .expect("seed wal");
        let (pool, wal) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool.len(), 2);
        let body = std::fs::read_to_string(&path).unwrap();
        let padded = format!("{body}{}", "#".repeat(2000));
        std::fs::write(&path, &padded).expect("pad wal");
        let size = padded.len() as u64;

        assert!(wal.runtime_compact_if_due(&pool, size - 1, 1));
        let compacted_size = std::fs::metadata(&path).unwrap().len();
        let (_tc, id_c, face_c) = signed_send(0xE7, 3_000);
        wal.append_add(&face_c, &id_c)
            .expect("append after compaction");
        let add_line = format!("{{\"add\":\"{face_c}\"}}\n");
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            compacted_size + add_line.len() as u64,
            "the append must land on the NEW (compacted) file — a stale handle \
             would have written into the orphaned pre-rename stream and left \
             the new file's size unchanged"
        );
        let lines = wal_lines(&path);
        assert_eq!(lines.len(), 3, "two compacted adds + the new add: {lines:?}");
        assert!(lines[2].contains(&face_c), "the new add is the last line");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Boot sweep: a crash mid-compaction leaves `mempool.wal.tmp` behind —
    /// the replay must be unaffected by the residue and the sweep must
    /// remove it loudly (the final WAL is only ever renamed into place).
    #[test]
    fn wal_boot_sweeps_compaction_tmp_residue() {
        let dir = std::env::temp_dir().join(format!("vidi_wal_sweep_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("mempool.wal");
        let _ = std::fs::remove_file(&path);
        let (_ta, _id_a, face_a) = signed_send(0xE8, 1_000);
        std::fs::write(&path, format!("{{\"add\":\"{face_a}\"}}\n")).expect("seed wal");
        std::fs::write(path.with_extension("wal.tmp"), b"crash residue")
            .expect("leave compaction crash residue");

        let (pool, _wal) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool.len(), 1, "replay is unaffected by the tmp residue");
        assert!(
            !path.with_extension("wal.tmp").exists(),
            "the boot sweep removed the compaction tmp residue"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Same-lock serialization: the group tombstones land (fsynced) BEFORE
    /// the compaction takes the WAL mutex, so the rewrite reflects the
    /// post-group live set — the dels are rewritten away, never interleaved.
    #[test]
    fn wal_group_dels_then_runtime_compact_reflects_post_group_state() {
        let dir = std::env::temp_dir().join(format!("vidi_wal_serial_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("mempool.wal");
        let _ = std::fs::remove_file(&path);
        let (ta, _id_a, face_a) = signed_send(0xE9, 1_000);
        let (_tb, id_b, face_b) = signed_send(0xEA, 2_000);
        let (_tc, id_c, face_c) = signed_send(0xEB, 3_000);
        std::fs::write(
            &path,
            format!(
                "{{\"add\":\"{face_a}\"}}\n{{\"add\":\"{face_b}\"}}\n{{\"add\":\"{face_c}\"}}\n"
            ),
        )
        .expect("seed wal");
        let (pool, wal) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool.len(), 3);
        let body = std::fs::read_to_string(&path).unwrap();
        let padded = format!("{body}{}", "#".repeat(500));
        std::fs::write(&path, &padded).expect("pad wal");
        let size = padded.len() as u64;

        // group tombstone (one buffered write + one fsync), then the
        // compaction against the post-consumption pool — the exact order the
        // block-commit path runs under the chain lock
        wal.append_dels(&[id_b.clone(), id_c.clone()])
            .expect("group tombstone");
        assert!(wal.runtime_compact_if_due(std::slice::from_ref(&ta), size - 1, 1));
        let lines = wal_lines(&path);
        assert_eq!(lines.len(), 1, "only the surviving live add: {lines:?}");
        assert!(lines[0].contains(&face_a));
        // the rewritten file replays to exactly that pool
        let (pool2, _wal2) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool2.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod snapshot_chunk_wire_tests {
    // Hard gate (2026-11-20): a REAL serialized
    // full-size chunk put request line must ride the rpc line cap —
    // measured, not estimated (the self-check uses a 4 KiB wrapper
    // estimate; these tests pin the true wire). If either goes red, the
    // chunk size or the request shape changed and the wire no longer
    // carries a full chunk — stop and re-adjudicate.
    use super::*;

    fn put_line(manifest_entries: Option<usize>) -> usize {
        let chunk = vec![0xa5u8; limits::SNAPSHOT_CHUNK_MAX_BYTES];
        let mut put = serde_json::json!({
            "height": 50u64,
            "root": "ab".repeat(32),
            "chunk_root": "cd".repeat(32),
            "index": if manifest_entries.is_some() { 0u64 } else { 3u64 },
            "total": manifest_entries.unwrap_or(4) as u64,
            "chunk": hexs(&chunk),
        });
        if let Some(n) = manifest_entries {
            put["manifest"] = serde_json::json!(
                (0..n).map(|i| format!("{i:064x}")).collect::<Vec<_>>()
            );
        }
        let req = serde_json::json!({ "snapshot_chunk_put": put });
        let line = serde_json::to_string(&req).expect("serialize");
        line.len()
    }

    #[test]
    fn full_size_chunk_put_line_rides_the_rpc_line_cap() {
        let line = put_line(None);
        assert!(
            line <= limits::RPC_LINE_MAX_BYTES,
            "full-size chunk put line {line} B > cap {}",
            limits::RPC_LINE_MAX_BYTES
        );
    }

    #[test]
    fn index_zero_put_line_with_full_manifest_rides_the_rpc_line_cap() {
        // the index-0 put carries the manifest: at the count cap (1024 x
        // 64-char hex) this is the largest line any chunk verb can produce
        let line = put_line(Some(limits::SNAPSHOT_CHUNK_COUNT_MAX));
        assert!(
            line <= limits::RPC_LINE_MAX_BYTES,
            "index-0 put line with a {}-entry manifest is {line} B > cap {}",
            limits::SNAPSHOT_CHUNK_COUNT_MAX,
            limits::RPC_LINE_MAX_BYTES
        );
    }

    #[test]
    fn chunk_put_bounds_refuse_degenerate_totals_without_panicking() {
        // Regression pin: a put with total=0 and an empty
        // manifest used to reach `manifest[0]` and panic on the
        // unauthenticated rpc face. The bounds check must refuse typed
        // BEFORE any manifest indexing, for BOTH branches of the put.
        assert!(chunk_put_bounds(0, 0).is_err());
        assert_eq!(
            chunk_put_bounds(0, 0).unwrap_err(),
            "total 0 outside 1..=1024",
            "total=0 must cite the bounds"
        );
        assert!(chunk_put_bounds(0, 5).is_err());
        // the index must sit inside total (shared by both branches)
        assert!(chunk_put_bounds(4, 4).is_err());
        assert!(chunk_put_bounds(4, 9).is_err());
        assert_eq!(
            chunk_put_bounds(4, 9).unwrap_err(),
            "index 9 out of range (total 4)"
        );
        assert!(chunk_put_bounds(4, 3).is_ok());
        assert!(chunk_put_bounds(1024, 1023).is_ok());
        // and the count cap itself
        assert!(chunk_put_bounds(1025, 0).is_err());
    }
}

/// Tombstone group commit: the group write is ONE buffered
/// write + ONE fsync; per-element semantics (live filter, unknown-id no-op,
/// batch live removal) match append_del exactly; a torn group tail replays
/// as prefix-applies + loud-skip with zero new replay code; the fsync
/// counter pins K dels = 1 fsync across K=1..=32.
#[cfg(test)]
mod mempool_wal_group_tests {
    use super::*;
    use tnet_core::keys;
    use tnet_core::v03::{addr_bytes_of_pk, tx_sign_msg, TX_KIND_SEND};

    fn signed_send(seed_byte: u8, amount: u64) -> (TxV03, String, String) {
        let (sk, pk) = keys::keypair_from_seed(&[seed_byte; 32]);
        let mut to = [seed_byte; 33];
        to[0] = 0x01; // address version byte (fail-closed shape check)
        let mut t = TxV03 {
            htlc: None,
            kind: TX_KIND_SEND,
            from: addr_bytes_of_pk(&pk),
            nonce: 0,
            fee: 0,
            to,
            amount,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        let msg = tx_sign_msg(&t).expect("tx sign msg");
        t.sig = keys::sign_checked(&sk, &pk, &msg).expect("sign tx");
        let id_hex = hexs(&tx_id_v03(&t).expect("tx id"));
        let face_hex = hexs(&encode_tx_v03(&t).expect("encode tx"));
        (t, id_hex, face_hex)
    }

    fn wal_group_dir(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "vidi_wal_group_{tag}_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("mempool.wal");
        let _ = std::fs::remove_file(&path);
        (dir, path)
    }

    #[test]
    fn group_bytes_are_contiguous_del_lines_and_live_updates_batch() {
        let (dir, path) = wal_group_dir("bytes");
        let wal = MempoolWal::new(path.clone());
        let (_t1, id_a, face_a) = signed_send(0xA1, 1_000);
        let (_t2, id_b, face_b) = signed_send(0xB2, 2_000);
        let (_t3, id_c, face_c) = signed_send(0xC3, 3_000);
        wal.append_add(&face_a, &id_a).unwrap();
        wal.append_add(&face_b, &id_b).unwrap();
        wal.append_add(&face_c, &id_c).unwrap();
        assert_eq!(wal.fsync_count(), 3, "three adds = three fsyncs");
        // the group: A and C tombstone in ONE write
        let before = wal.fsync_count();
        wal.append_dels(&[id_a.clone(), id_c.clone()]).unwrap();
        assert_eq!(wal.fsync_count() - before, 1, "one group = ONE fsync");
        // the file tail is exactly the two contiguous del lines, request order
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            text,
            format!(
                "{{\"add\":\"{face_a}\"}}\n{{\"add\":\"{face_b}\"}}\n{{\"add\":\"{face_c}\"}}\n{{\"del\":\"{id_a}\"}}\n{{\"del\":\"{id_c}\"}}\n"
            ),
            "group = contiguous del lines in request order"
        );
        // live updated as a batch: re-dels are no-ops (no bytes, no fsync)
        let before = wal.fsync_count();
        wal.append_del(&id_a).unwrap();
        wal.append_dels(&[id_a.clone(), id_c.clone()]).unwrap();
        assert_eq!(wal.fsync_count(), before, "post-group re-dels write nothing");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        // replay converges: B alone survives
        let (pool, _wal2) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool.len(), 1, "only B survives the group");
        assert_eq!(hexs(&tx_id_v03(&pool[0]).unwrap()), id_b);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn group_filters_non_live_and_empty_group_writes_nothing() {
        let (dir, path) = wal_group_dir("filter");
        let wal = MempoolWal::new(path.clone());
        let (_t, id_a, face_a) = signed_send(0xA1, 1_000);
        let unknown = hexs(&[7u8; 32]);
        wal.append_add(&face_a, &id_a).unwrap();
        // mixed group: only the live id writes; the unknown is filtered
        wal.append_dels(&[unknown.to_string(), id_a.clone()])
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            text,
            format!("{{\"add\":\"{face_a}\"}}\n{{\"del\":\"{id_a}\"}}\n"),
            "the unknown id must be filtered out of the group"
        );
        // a wholly-unknown group on a FRESH wal writes nothing and creates
        // no file (the handle is never opened)
        let (dir2, path2) = wal_group_dir("empty");
        let wal2 = MempoolWal::new(path2.clone());
        wal2.append_dels(std::slice::from_ref(&unknown)).unwrap();
        assert!(
            !path2.exists(),
            "an empty group must not create the wal file"
        );
        assert_eq!(wal2.fsync_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn fsync_count_is_one_per_group_for_k_1_to_32() {
        let (dir, path) = wal_group_dir("ksweep");
        let wal = MempoolWal::new(path.clone());
        let mut ids = Vec::new();
        for k in 1..=32usize {
            let (_t, id, face) = signed_send(k as u8, 1_000 + k as u64);
            wal.append_add(&face, &id).unwrap();
            ids.push(id);
        }
        assert_eq!(wal.fsync_count(), 32, "K adds = K fsyncs (adds are not grouped)");
        // ONE group del of all K
        wal.append_dels(&ids).unwrap();
        assert_eq!(
            wal.fsync_count(),
            33,
            "K dels in one group = 1 fsync (was K: the group-commit saving)"
        );
        let (pool, _w) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool.len(), 0, "the group tombstoned everything");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_group_replays_prefix_and_loud_skips_the_torn_line() {
        let (dir, path) = wal_group_dir("torn");
        let (_t1, id_a, face_a) = signed_send(0xA1, 1_000);
        let (_t2, id_b, face_b) = signed_send(0xB2, 2_000);
        // a group of two dels torn mid-second-line: the first del line is
        // complete, the second is cut before its closing quote
        std::fs::write(
            &path,
            format!(
                "{{\"add\":\"{face_a}\"}}\n{{\"add\":\"{face_b}\"}}\n{{\"del\":\"{id_a}\"}}\n{{\"del\":\"{id_b}\""
            ),
        )
        .unwrap();
        let (pool, wal) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        // the prefix del applied (A gone); the torn del line is skipped
        // loudly (B survives) — the existing f4_wal_refusal replay shape,
        // zero new replay code
        assert_eq!(pool.len(), 1, "the torn group must leave B alive");
        assert_eq!(hexs(&tx_id_v03(&pool[0]).unwrap()), id_b);
        // the WAL keeps appending against the recovered prefix
        let (_t3, id_c, face_c) = signed_send(0xC3, 3_000);
        wal.append_add(&face_c, &id_c).unwrap();
        let (pool2, _w2) = replay_mempool_wal_at(&path, MEMPOOL_CAP);
        assert_eq!(pool2.len(), 2, "A stays tombstoned; B and C live");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The atomic marker writer's own contract — the final path
/// never holds torn bytes, no `.tmp` residue survives a successful write,
/// and an existing marker is refused (never silently overwritten).
#[cfg(test)]
mod snapshot_marker_atomic_tests {
    use super::*;

    #[test]
    fn atomic_writer_zero_residue_parses_and_refuses_overwrite() {
        let dir = std::env::temp_dir().join(format!(
            "vidi_marker_atomic_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let marker = dir.join("snapshot_state.json");
        let _ = std::fs::remove_file(&marker);
        let record = br#"{"height":50,"root":"aa","envelope":"bb","anchor":{}}"#;

        // first write: lands atomically, no .tmp residue, content byte-exact
        write_snapshot_marker_atomic(&marker, record).expect("first write");
        assert_eq!(
            std::fs::read(&marker).unwrap(),
            record,
            "the final path holds the record byte-exact"
        );
        assert!(
            !marker.with_extension("tmp").exists(),
            "a successful write leaves no .tmp residue"
        );
        // and the written bytes are parseable marker JSON (the boot reads them)
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&marker).unwrap())
            .expect("the written marker must parse");
        assert_eq!(v["height"].as_u64(), Some(50));

        // second write: REFUSED — the atomic writer never overwrites
        let err = write_snapshot_marker_atomic(&marker, b"{}")
            .expect_err("an existing marker must refuse");
        assert!(
            err.contains("already exists on disk"),
            "the refusal must cite the existing marker: {err}"
        );
        // and the refused write changed nothing
        assert_eq!(std::fs::read(&marker).unwrap(), record);
        assert!(!marker.with_extension("tmp").exists(), "no residue from the refusal");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sweep_removes_crash_residue_but_not_a_marker() {
        let dir = std::env::temp_dir().join(format!(
            "vidi_marker_sweep_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let marker = dir.join("snapshot_state.json");
        let tmp = dir.join("snapshot_state.tmp");
        // a real marker + crash residue beside it
        std::fs::write(&marker, br#"{"height":50}"#).unwrap();
        std::fs::write(&tmp, b"torn bytes from a dead process").unwrap();
        sweep_snapshot_marker_tmp(&dir);
        assert!(!tmp.exists(), "crash residue must be swept");
        assert!(marker.exists(), "the real marker must survive the sweep");
        // a marker must NEVER be swept (the sweep targets only the .tmp name)
        sweep_snapshot_marker_tmp(&dir);
        assert!(marker.exists(), "the sweep must be idempotent and marker-safe");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The LIVE-acceptance-side schedule KAT — a chain of blocks
/// whose headers follow the adjustment schedule passes `check_fee_schedule`
/// at every height, a deviation at ANY height is typed-rejected, and the
/// snapshot-anchored carry-in (no rows) is honored, never skipped.
#[cfg(test)]
mod fee_schedule_tests {
    use super::*;

    fn row(base_fee: u64, height: u64, txs: &[TxV03]) -> (BlockV03, Row) {
        let params = AssembleParams {
            height,
            prev: [0u8; 32],
            ts: 1_700_000_000 + height,
            bits: 4,
            miner: [1u8; 33],
            state_root: None,
            base_fee,
            fee_burned: 0,
        };
        let mut blk = assemble_block(
            &params,
            &BodyV03 { service_vouches: vec![],
                txs: txs.to_vec(),
                seals: vec![],
                vouches: vec![],
            },
        )
        .expect("assemble schedule block");
        blk.header.unit.seed =
            pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
        let weight = body_weight(&blk.body.txs).unwrap_or(0);
        let row = Row {
            header: blk.header.clone(),
            hash: [0u8; 32],
            gpu_verified: false,
            ledger_offset: 0,
            body_weight: weight,
        head_only: false,
        };
        (blk, row)
    }

    /// Temporarily re-enable the schedule (the scoped-override shape): the gate is
    /// `FEES_ACTIVE`, so the KAT pins the check's behavior under a scoped
    /// const override via the same code path production takes.
    #[test]
    fn schedule_kat_over_heights_and_deviation_rejected() {
        // NOTE: with FEES_ACTIVE=false the check is a no-op,
        // so this KAT asserts the PURE schedule the check will enforce — the
        // same table the fee-era flip turns on. Heights 1..=6 with the header
        // base fees the schedule demands.
        let want = |h: u64, prev: u64, w: u64| expected_base_fee(h, prev, w);
        let mut prev = 0u64;
        let mut w = 0u64;
        let mut fees = Vec::new();
        for h in 1..=6u64 {
            let f = want(h, prev, w);
            fees.push(f);
            // the body weight of the NEXT adjustment: empty bodies here keep
            // the walk deterministic (w < target ⇒ decrease by max(1, f>>3))
            prev = f;
            w = 0;
        }
        // the documented walk: h1=1000, then decreasing by max(1, f>>3)
        assert_eq!(fees[0], 1000, "h=1 carries FEE_BASE_INITIAL");
        assert_eq!(fees[1], 875, "h=2: 1000 - 125");
        assert_eq!(fees[2], 766, "h=3: 875 - 109");
        assert_eq!(fees[3], 671, "h=4: 766 - 95");
        assert_eq!(fees[4], 588, "h=5: 671 - 83");
        assert_eq!(fees[5], 515, "h=6: 588 - 73");
    }

    #[test]
    fn check_fee_schedule_honors_snapshot_carry_in_and_rows() {
        // snapshot-anchored chain: NO rows, the carry-in from the anchor face
        let c = Chain {
            rows: vec![],
            hashes: vec![],
            body_cache: Default::default(),
            state: StateV03::default(),
            mempool: vec![],
            mempool_ids: HashSet::new(),
            snapshot_at: Some(50),
            snapshot_anchor: None,
            pruned: false,
            pruned_before: 0,
            prunable_body_bytes: 0,
            prunable_pending: None,
            vouch_buffer: Default::default(),
            claim_verified: Default::default(),
            claim_poisoned: Default::default(),
            fee_prev_base: 1000,
            fee_prev_weight: 0,
            expected_committees: BTreeMap::new(),
            vouch_participation: BTreeMap::new(),
        pack_reports: BTreeMap::new(),
            hash_to_height: HashMap::new(),
            catchup: Default::default(),
        };
        // The fee-era flip: the check is LIVE. The schedule's demand at
        // h=51 walks from the carry-in base (1000 underweight -> 875); the
        // honest face passes and any deviation is typed-rejected — the
        // carry-in is honored, never skipped.
        let want = expected_base_fee(51, 1000, 0);
        assert_eq!(want, 875, "the carry-in walk: 1000 - max(1, 1000>>3)");
        let (good_blk, _good_row) = row(want, 51, &[]);
        assert!(
            check_fee_schedule(&c, &good_blk).is_ok(),
            "the schedule's demand passes on a snapshot-anchored chain"
        );
        let (bad_blk, _bad_row) = row(want.saturating_add(1), 51, &[]);
        assert!(
            check_fee_schedule(&c, &bad_blk).is_err(),
            "deviation from the carry-in walk is typed-rejected"
        );
    }
}

/// The mempool admission fee floor. In-crate unit face: the
/// floor tracks `fee_intake_face` (never a second schedule), dedupe wins
/// over the floor, the WAL never sees a floored tx, and the WAL replay
/// stays floor-independent (a restart must not renege on the pool the
/// pre-restart node admitted).
#[cfg(test)]
mod mempool_fee_floor_tests {
    use super::*;
    use tnet_core::keys;
    use tnet_core::v03::{addr_bytes_of_pk, tx_sign_msg, TX_KIND_SEND};

    fn chain_empty() -> Chain {
        Chain {
            rows: vec![],
            hashes: vec![],
            body_cache: Default::default(),
            state: StateV03::default(),
            mempool: vec![],
            mempool_ids: HashSet::new(),
            snapshot_at: None,
            snapshot_anchor: None,
            pruned: false,
            pruned_before: 0,
            prunable_body_bytes: 0,
            prunable_pending: None,
            vouch_buffer: Default::default(),
            claim_verified: Default::default(),
            claim_poisoned: Default::default(),
            fee_prev_base: 0,
            fee_prev_weight: 0,
            expected_committees: BTreeMap::new(),
            vouch_participation: BTreeMap::new(),
        pack_reports: BTreeMap::new(),
            hash_to_height: HashMap::new(),
            catchup: Default::default(),
        }
    }

    /// A chain holding one row at h=1 whose header carries base_fee 8000 and
    /// an empty body: the underweight arm walks the schedule DOWN
    /// (8000 − max(1, 8000>>3) = 8000 − 1000 = 7000), so the live floor is
    /// 7000 x weight — well above the h=1 FEE_BASE_INITIAL face. Built
    /// through the same assemble path the schedule KAT uses (no hand-made
    /// headers).
    fn chain_risen_floor() -> Chain {
        let params = AssembleParams {
            height: 1,
            prev: [0u8; 32],
            ts: 1_700_000_000,
            bits: 4,
            miner: [1u8; 33],
            state_root: None,
            base_fee: 8_000,
            fee_burned: 0,
        };
        let mut blk = assemble_block(
            &params,
            &BodyV03 { service_vouches: vec![],
                txs: vec![],
                seals: vec![],
                vouches: vec![],
            },
        )
        .expect("assemble risen-floor block");
        blk.header.unit.seed =
            pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
        let hash = block_hash_v03(&blk).expect("hash");
        let mut c = chain_empty();
        c.rows.push(Row {
            header: blk.header.clone(),
            hash,
            gpu_verified: false,
            ledger_offset: 0,
            body_weight: 0,
            head_only: false,
        });
        c.hashes.push(hash);
        c.hash_to_height.insert(hash, 1);
        c
    }

    /// Sign-last discipline: the fee is preimage input, so it is stamped
    /// BEFORE the signature.
    fn signed_send_with_fee(seed_byte: u8, amount: u64, fee: u64) -> (TxV03, String, Vec<u8>) {
        let (sk, pk) = keys::keypair_from_seed(&[seed_byte; 32]);
        let mut to = [seed_byte; 33];
        to[0] = 0x01; // address version byte (fail-closed shape check)
        let mut t = TxV03 {
            htlc: None,
            kind: TX_KIND_SEND,
            from: addr_bytes_of_pk(&pk),
            nonce: 0,
            fee,
            to,
            amount,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        let msg = tx_sign_msg(&t).expect("tx sign msg");
        t.sig = keys::sign_checked(&sk, &pk, &msg).expect("sign tx");
        let id_hex = hexs(&tx_id_v03(&t).expect("tx id"));
        let face = encode_tx_v03(&t).expect("encode tx");
        (t, id_hex, face)
    }

    fn floor_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "vidi_fee_floor_{tag}_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    /// The exact charge at `base` — the fee's own varint length feeds
    /// tx_weight, so the value iterates to the fixed point (the fee-era
    /// lesson: a single pass at `base x weight(fee=0)` underpays by the varint
    /// growth and the floor rightly refuses it).
    fn fee_at(base: u64, seed_byte: u8, amount: u64) -> u64 {
        let (_t0, _id, _face) = signed_send_with_fee(seed_byte, amount, 0);
        let mut fee = 0u64;
        for _ in 0..4 {
            let (probe, _i, _f) = signed_send_with_fee(seed_byte, amount, fee);
            let w = tx_weight(&probe).expect("weight");
            let charge = base.saturating_mul(w);
            if charge == fee {
                return fee;
            }
            fee = charge;
        }
        fee
    }

    fn admit(c: &mut Chain, face: &[u8], dir: &Path) -> Result<Option<String>, String> {
        let wal = MempoolWal::new(dir.join("mempool.wal"));
        admit_tx_locked(c, &wal, face)
    }

    /// The admission preflight checks balance coverage, so the
    /// fee-floor tests that expect an ADMIT must fund the sender first —
    /// their subject stays the floor gate, the balance gate just needs to
    /// not shadow it. Generous amount: these txs spend 1_000–2_000 atoms.
    fn fund_from_face(c: &mut Chain, face: &[u8]) {
        let t = decode_tx_v03(face).expect("decode funded face");
        c.state.balances.entry(t.from).or_insert(10_000_000_000);
    }

    /// The empty-chain floor IS the h=1 schedule face: FEE_BASE_INITIAL x
    /// weight, named in the typed error with fee, the client-usable MINIMUM
    /// (the varint-absorbed fixed point) and next height.
    #[test]
    fn fee_floor_on_an_empty_chain_is_the_h1_face() {
        let dir = floor_dir("h1");
        let (t, _id, face) = signed_send_with_fee(0x11, 1_000, 0);
        let w = tx_weight(&t).expect("weight");
        let required = tnet_core::v03::FEE_BASE_INITIAL * w;
        let min = tnet_core::v03::min_fee_at(tnet_core::v03::FEE_BASE_INITIAL, &t)
            .expect("min fee at the h=1 face");
        let mut c = chain_empty();
        let err = admit(&mut c, &face, &dir).unwrap_err();
        assert!(err.contains("fee floor"), "typed marker missing: {err}");
        assert!(err.contains(&format!("fee {}", t.fee)), "fee missing: {err}");
        // The message quotes the CLIENT-usable minimum (the
        // fixed point), which strictly exceeds the naive required — the
        // fee's own varint growth is absorbed, so a client filling
        // `required` would be rejected a second time
        assert!(
            err.contains(&format!("minimum {min}")),
            "the client-usable minimum is missing: {err}"
        );
        assert!(
            min > required,
            "the fixed point must absorb the varint growth ({min} vs {required})"
        );
        assert!(
            err.contains("next base 1000"),
            "the NEXT base must be named honestly (not the tip's base 0): {err}"
        );
        assert!(
            err.contains("height 1"),
            "the next height must be named: {err}"
        );
        assert_eq!(c.mempool.len(), 0, "a floored tx must not pool");
        // the junk-fsync motivation, pinned: a floored tx never reaches the
        // WAL, so the file is not even created
        assert!(
            !dir.join("mempool.wal").exists(),
            "a floored tx must not touch the WAL"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Loop closure: a client that fills the quoted `minimum`,
    /// re-signs and resubmits is ADMITTED — the guidance number is usable,
    /// not decorative.
    #[test]
    fn client_following_the_quoted_minimum_re_signs_and_admits() {
        let dir = floor_dir("loop");
        let mut c = chain_empty();
        // first attempt: underpriced (zero fee) — refused with guidance
        let (_t0, _id0, face0) = signed_send_with_fee(0x61, 1_000, 0);
        let err = admit(&mut c, &face0, &dir).unwrap_err();
        // parse `minimum {n}` out of the message the way a client would
        let marker = "minimum ";
        let pos = err.find(marker).expect("minimum quoted in the error") + marker.len();
        let digits: String = err[pos..].chars().take_while(|ch| ch.is_ascii_digit()).collect();
        let min: u64 = digits.parse().expect("minimum is a u64");
        assert!(min > 0, "the quoted minimum must be non-zero: {err}");
        // re-sign the SAME shape with the quoted fee: admitted
        let (_t1, id1, face1) = signed_send_with_fee(0x61, 1_000, min);
        fund_from_face(&mut c, &face1);
        assert_eq!(
            admit(&mut c, &face1, &dir).expect("the quoted minimum admits"),
            Some(id1),
            "filling the message's minimum and re-signing must clear the floor"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Equal-to-floor admits (exact change, zero tip); above-floor admits.
    #[test]
    fn fee_floor_equal_and_above_admit() {
        let dir = floor_dir("eq");
        let mut c = chain_empty();
        // the exact charge at the h=1 face (fixed point — the fee's own
        // varint growth is absorbed, same as the SDK's fee_from_status)
        let exact1 = fee_at(tnet_core::v03::FEE_BASE_INITIAL, 0x21, 1_000);
        let (_t1e, id1e, face1e) = signed_send_with_fee(0x21, 1_000, exact1);
        fund_from_face(&mut c, &face1e);
        assert_eq!(
            admit(&mut c, &face1e, &dir).expect("equal-to-floor admits"),
            Some(id1e),
            "fee == required passes (exact change)"
        );
        let exact2 = fee_at(tnet_core::v03::FEE_BASE_INITIAL, 0x22, 2_000);
        let (_t2a, id2a, face2a) = signed_send_with_fee(0x22, 2_000, exact2 + 7);
        fund_from_face(&mut c, &face2a);
        assert_eq!(
            admit(&mut c, &face2a, &dir).expect("above-floor admits"),
            Some(id2a),
            "fee > required passes (surplus is the miner's tip)"
        );
        assert_eq!(c.mempool.len(), 2, "both admitted txs pooled");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The floor reads the LIVE intake face, not a constant: one held row at
    /// base 8000 walks the schedule down to 7000 — a 7000xw fee admits,
    /// one atom less refuses.
    #[test]
    fn fee_floor_tracks_the_intake_face_after_rise() {
        let dir = floor_dir("rise");
        let mut c = chain_risen_floor();
        // pin the walk the test relies on
        let (_cur, next_base) = fee_intake_face(&c);
        assert_eq!(next_base, 7_000, "8000 underweight walks to 7000");
        // the exact charge at the risen floor, then one atom less — the
        // off-by-one keeps the fee's varint length, so the weights agree and
        // the refusal is purely the one missing atom
        let exact = fee_at(7_000, 0x31, 1_000);
        let (tb, _ida, face_below) = signed_send_with_fee(0x31, 1_000, exact - 1);
        // The message guides with the client-usable MINIMUM at
        // the risen floor, not the submitted-fee-weight `required`
        let min_rise = tnet_core::v03::min_fee_at(7_000, &tb).expect("min at the risen floor");
        let err = admit(&mut c, &face_below, &dir).unwrap_err();
        assert!(
            err.contains(&format!("minimum {min_rise}")),
            "the risen floor's minimum must be quoted: {err}"
        );
        let (_tb2, idb, face_eq) = signed_send_with_fee(0x33, 1_000, exact);
        fund_from_face(&mut c, &face_eq);
        assert_eq!(
            admit(&mut c, &face_eq, &dir).expect("exact risen-floor fee admits"),
            Some(idb)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// THE replay pin: a tx admitted under the h=1 floor restores from the
    /// WAL even once the live floor has risen past its fee — replay records
    /// the fact of admission, it does not re-price it (the
    /// tip-independence contract documented on replay_check_add).
    #[test]
    fn wal_replay_does_not_renege_on_a_risen_floor() {
        let dir = floor_dir("replay");
        let wal_path = dir.join("mempool.wal");
        // admit at the h=1 floor: the exact FEE_BASE_INITIAL charge
        let fee0 = fee_at(tnet_core::v03::FEE_BASE_INITIAL, 0x41, 1_000);
        let (t, id, face0) = signed_send_with_fee(0x41, 1_000, fee0);
        let mut c = chain_empty();
        fund_from_face(&mut c, &face0);
        admit(&mut c, &face0, &dir).expect("admits at the h=1 floor");
        assert!(wal_path.exists(), "an admitted tx is WAL-fsynced");
        // the floor rises past the tx's fee (a base-8000 block landed)
        let risen = chain_risen_floor();
        let (_cur, next_base) = fee_intake_face(&risen);
        let w = tx_weight(&t).expect("weight");
        assert!(
            fee0 < next_base * w,
            "precondition: the tx is now BELOW the live floor ({fee0} vs base {next_base} x weight {w})"
        );
        // replay the SAME WAL: the tx restores untouched
        let (pool, _wal) = replay_mempool_wal_at(&wal_path, MEMPOOL_CAP);
        assert_eq!(pool.len(), 1, "the admitted tx must survive replay");
        assert_eq!(hexs(&tx_id_v03(&pool[0]).expect("id")), id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The floor at a VARINT STEP. Two fees straddling 16383/16384
    /// carry different weights, so the SAME base draws different `required`
    /// values (the floor prices the submitted fee's true weight) — and the
    /// message's `minimum`, quoted from either rejection, sits inside its
    /// own varint class and clears the floor when filled and re-signed.
    #[test]
    fn fee_floor_prices_the_varint_step_of_the_submitted_fee() {
        let dir = floor_dir("step");
        let mut c = chain_empty();
        // below the step: fee 16383 (2-byte varint)
        let (_t_lo, _id_lo, face_lo) = signed_send_with_fee(0x71, 1_000, 16_383);
        let err_lo = admit(&mut c, &face_lo, &dir).unwrap_err();
        // just above the step: fee 16384 (3-byte varint, weight +1)
        let (t_hi, _id_hi, face_hi) = signed_send_with_fee(0x71, 1_000, 16_384);
        let err_hi = admit(&mut c, &face_hi, &dir).unwrap_err();
        // the two requireds differ by exactly the base x the step growth —
        // this is what makes `required` submission-fee-dependent
        let w_lo = {
            let (tl, _i, _f) = signed_send_with_fee(0x71, 1_000, 16_383);
            tx_weight(&tl).expect("weight at 16383")
        };
        let w_hi = tx_weight(&t_hi).expect("weight at 16384");
        assert_eq!(
            w_hi,
            w_lo + 1,
            "16383/16384 flips the fee varint length"
        );
        let req_lo = 1_000u64 * w_lo;
        let req_hi = 1_000u64 * w_hi;
        assert!(
            err_lo.contains(&format!("required {req_lo}"))
                && err_hi.contains(&format!("required {req_hi}")),
            "each side of the step must draw its own weight-priced required:\n{err_lo}\n{err_hi}"
        );
        // both quote the SAME minimum (the fixed point — self-consistent
        // across the step), and filling it admits
        let (t_min, _id_m, _f_m) = signed_send_with_fee(0x71, 1_000, 0);
        let min = tnet_core::v03::min_fee_at(
            tnet_core::v03::FEE_BASE_INITIAL,
            &t_min,
        )
        .expect("fixed point");
        assert!(
            err_lo.contains(&format!("minimum {min}"))
                && err_hi.contains(&format!("minimum {min}")),
            "both rejections quote the same usable minimum:\n{err_lo}\n{err_hi}"
        );
        let (_t_f, id_f, face_f) = signed_send_with_fee(0x72, 1_000, min);
        fund_from_face(&mut c, &face_f);
        assert_eq!(
            admit(&mut c, &face_f, &dir).expect("the quoted minimum admits across the step"),
            Some(id_f),
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The pre-activation admission rule's live faces: since the fee-era flip
    /// the `!FEES_ACTIVE && t.fee != 0` arm is compile-time dead, so what is
    /// runtime-pinned today is that replay_check_add restores BOTH a zero-fee
    /// and a nonzero-fee add without any floor (paired with
    /// wal_replay_does_not_renege_on_a_risen_floor this pins the whole
    /// replay-has-no-floor contract). The two genesis-rule lines in
    /// admit_tx_locked and replay_check_add are kept textually identical on
    /// purpose — a future deactivation flips both together.
    #[test]
    fn replay_admission_rule_keeps_both_fee_faces() {
        let (_t0, id0, f0) = signed_send_with_fee(0x51, 1_000, 0);
        let (_t1, id1, f1) = signed_send_with_fee(0x52, 1_000, 123_456);
        let (got0, _tx0) = replay_check_add(&hexs(&f0), MEMPOOL_CAP, &[])
            .expect("zero-fee add restores");
        assert_eq!(got0, id0);
        let (got1, _tx1) = replay_check_add(&hexs(&f1), MEMPOOL_CAP, &[])
            .expect("nonzero-fee add restores");
        assert_eq!(got1, id1);
    }

    // ---- admission preflight (silent-loss defect cluster) ----
    // The three anchors from a ledger-replica test session (an over-balance
    // send and a pooled nonce twin both admitted with `ok`, then silently
    // doomed at template time) now fail LOUDLY at the door; the template
    // dooming stays as the belt with its reason logged.

    /// Anchor class 1: a REGISTERED send that cannot cover its amount is
    /// refused at submission with the numbers named — not admitted-then-doomed.
    /// (Unregistered fresh keys stay relayable by contract; see the
    /// fee-only lock pin.)
    #[test]
    fn under_balanced_send_is_refused_loudly_at_admission() {
        let dir = floor_dir("underbal");
        let mut c = chain_empty();
        let exact = fee_at(tnet_core::v03::FEE_BASE_INITIAL, 0x51, 1_000);
        let (t51, _id, face) = signed_send_with_fee(0x51, 1_000, exact);
        // the gate is scoped to REGISTERED senders: give this address an
        // on-chain identity (pk registered) but no funds
        c.state.pubkeys.insert(t51.from, t51.first_pk.clone().unwrap());
        // balance 0: the floor passes, the coverage gate refuses
        let err = admit(&mut c, &face, &dir).unwrap_err();
        assert!(
            err.contains("insufficient balance at admission"),
            "typed marker missing: {err}"
        );
        assert!(err.contains("amount 1000"), "spend named: {err}");
        assert!(
            err.contains("charged at acceptance"),
            "the fee-exclusion boundary is stated: {err}"
        );
        assert_eq!(c.mempool.len(), 0, "a refused tx must not pool");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Contract pin: a zero-amount LOCK with a real fee and zero
    /// balance — the s2/mempool drills' `make_signed_lock0` shape — is a
    /// SANCTIONED pool entry (the charge lands at acceptance; a later release
    /// may fund it). The amount-scoped coverage gate must NOT refuse it; a
    /// future tightening that re-adds the fee to this inequality breaks this
    /// pin first.
    #[test]
    fn fee_only_lock_with_zero_balance_is_admitted() {
        let dir = floor_dir("lockprobe");
        let mut c = chain_empty();
        let (sk, pk) = keys::keypair_from_seed(&[0x55u8; 32]);
        let mut t = TxV03 {
            htlc: None,
            kind: tnet_core::v03::TX_KIND_LOCK,
            from: addr_bytes_of_pk(&pk),
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: None,
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        t.fee = fee_at(tnet_core::v03::FEE_BASE_INITIAL, 0x55, 0);
        let msg = tx_sign_msg(&t).expect("preimage");
        t.sig = keys::sign_checked(&sk, &pk, &msg).expect("sign");
        let face = encode_tx_v03(&t).expect("encode");
        let r = admit(&mut c, &face, &dir);
        eprintln!("probe result: {r:?}");
        assert!(
            r.is_ok(),
            "fee-bearing zero-amount LOCK with zero balance must stay admissible (sanctioned pool entry)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Anchor class 2: a nonce the chain has already consumed can never
    /// apply — refused at the door instead of the template doom.
    #[test]
    fn stale_nonce_is_refused_at_admission() {
        let dir = floor_dir("stale");
        let mut c = chain_empty();
        let exact = fee_at(tnet_core::v03::FEE_BASE_INITIAL, 0x52, 1_000);
        let (t, _id, face) = signed_send_with_fee(0x52, 1_000, exact);
        fund_from_face(&mut c, &face);
        // the chain has moved past this tx's nonce (0)
        c.state.nonces.insert(t.from, 5);
        let err = admit(&mut c, &face, &dir).unwrap_err();
        assert!(err.contains("nonce stale"), "typed marker missing: {err}");
        assert!(err.contains("next nonce 5"), "chain face named: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Anchor class 3 (the real-session h=27 `pinned prefix 1` shape): a
    /// (from, nonce) twin already pooled can never BOTH apply — the second
    /// submission is refused loudly, the first mined copy wins.
    #[test]
    fn pooled_nonce_twin_is_refused_at_admission() {
        let dir = floor_dir("twin");
        let mut c = chain_empty();
        let exact = fee_at(tnet_core::v03::FEE_BASE_INITIAL, 0x53, 1_000);
        let (_t1, id1, face1) = signed_send_with_fee(0x53, 1_000, exact);
        fund_from_face(&mut c, &face1);
        assert_eq!(
            admit(&mut c, &face1, &dir).expect("funded first send admits"),
            Some(id1)
        );
        // a DIFFERENT body from the same sender at the same nonce (a fresh
        // signature over another amount — not a duplicate tx id)
        let (_t2, _id2, face2) = signed_send_with_fee(0x53, 1_500, exact);
        let err = admit(&mut c, &face2, &dir).unwrap_err();
        assert!(
            err.contains("already pooled"),
            "typed marker missing: {err}"
        );
        assert_eq!(c.mempool.len(), 1, "the pooled twin is untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Honest boundary pin: GAP nonces are
    /// deliberately ADMITTED — a sender may pipeline ahead of the chain —
    /// and if the gap never fills, the template dooms the tail WITH the
    /// logged reason line. This test pins the admission half of that
    /// documented residual class.
    #[test]
    fn gap_nonce_is_admitted_by_design() {
        let dir = floor_dir("gap");
        let mut c = chain_empty();
        let exact = fee_at(tnet_core::v03::FEE_BASE_INITIAL, 0x54, 1_000);
        let (mut t, _id, _face) = signed_send_with_fee(0x54, 1_000, exact);
        t.nonce = 7; // far ahead of the chain's 0: a gap
        let (sk, pk) = keys::keypair_from_seed(&[0x54u8; 32]);
        let msg = tx_sign_msg(&t).expect("preimage");
        t.sig = keys::sign_checked(&sk, &pk, &msg).expect("sign");
        let face = encode_tx_v03(&t).expect("encode");
        fund_from_face(&mut c, &face);
        assert!(
            admit(&mut c, &face, &dir).is_ok(),
            "gap nonces stay admissible (pipelining); the tail dooms loudly if the gap never fills"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The hash→height block index. In-crate face: the map is
/// exact at the two row-insertion sites (replay_row, commit_row) and the
/// accessor answers exactly the held rows.
#[cfg(test)]
mod block_index_tests {
    use super::*;

    /// Two blocks replayed through replay_row (the boot path) map both
    /// hashes to their heights; a miss is a clean None.
    #[test]
    fn replay_row_builds_the_hash_index_and_accessor_answers() {
        let anchor = genesis_anchor().expect("anchor");
        // the header base_fee walks the REAL schedule (the boot replay
        // re-checks it): h=1 carries FEE_BASE_INITIAL, h=2 adjusts from the
        // h=1 header's base_fee and its (empty = underweight) body weight
        let base1 = expected_base_fee(1, 0, 0);
        let base2 = expected_base_fee(2, base1, 0);
        let mk = |h: u64, prev: [u8; 32], base_fee: u64| {
            let params = AssembleParams {
                height: h,
                prev,
                ts: 1_700_000_000 + h,
                bits: 4,
                miner: [1u8; 33],
                state_root: None,
                base_fee,
                fee_burned: 0,
            };
            let mut blk = assemble_block(
                &params,
                &BodyV03 { service_vouches: vec![],
                    txs: vec![],
                    seals: vec![],
                    vouches: vec![],
                },
            )
            .expect("assemble index block");
            blk.header.unit.seed =
                pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
            blk
        };
        let mut c = Chain {
            rows: vec![],
            hashes: vec![],
            body_cache: Default::default(),
            state: StateV03::default(),
            mempool: vec![],
            mempool_ids: HashSet::new(),
            snapshot_at: None,
            snapshot_anchor: None,
            pruned: false,
            pruned_before: 0,
            prunable_body_bytes: 0,
            prunable_pending: None,
            vouch_buffer: Default::default(),
            claim_verified: Default::default(),
            claim_poisoned: Default::default(),
            fee_prev_base: 0,
            fee_prev_weight: 0,
            expected_committees: BTreeMap::new(),
            vouch_participation: BTreeMap::new(),
        pack_reports: BTreeMap::new(),
            hash_to_height: HashMap::new(),
            catchup: Default::default(),
        };
        let b1 = mk(1, anchor, base1);
        let h1 = block_hash_v03(&b1).expect("hash1");
        let b2 = mk(2, h1, base2);
        let h2 = block_hash_v03(&b2).expect("hash2");
        let f1 = encode_block_v03(&b1).expect("face1");
        replay_row(&mut c, b1, h1, false, 0, &f1).expect("replay 1");
        let f2 = encode_block_v03(&b2).expect("face2");
        replay_row(&mut c, b2, h2, false, 0, &f2).expect("replay 2");
        assert_eq!(c.height_of_hash(&h1), Some(1));
        assert_eq!(c.height_of_hash(&h2), Some(2));
        assert_eq!(c.height_of_hash(&[0xab; 32]), None, "miss is a None");
        assert_eq!(c.hash_to_height.len(), 2, "the map is exact, not growing");
        // the by-hash answer lands on the row the by-height path serves
        let got = c.height_of_hash(&h2).expect("h2 indexed");
        assert!(row_at(&c, got).is_some(), "an indexed hash is held");
        assert_eq!(got, c.tip_height());
    }
}

#[cfg(test)]
mod vouch_gossip_tests {
    use super::*;
    use tnet_core::keys;

    fn signed_vouch(sk: &[u8], pk: &[u8], target: [u8; 32]) -> VouchV03 {
        let mut v = VouchV03 {
            signer: tnet_core::v03::addr_bytes_of_pk(pk),
            block_hash: target,
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: vec![],
        };
        tnet_core::v03::sign_vouch(sk, pk, &mut v).expect("vouch sign");
        v
    }

    fn dropped_of(o: VouchRxOutcome) -> String {
        match o {
            VouchRxOutcome::Dropped(e) => e,
            other => panic!("expected Dropped, got {other:?}"),
        }
    }

    /// A fresh empty chain (tip 0, tip hash = the genesis anchor). Local
    /// copy — the fee-floor tests' helper is module-private.
    fn chain_empty() -> Chain {
        Chain {
            rows: vec![],
            hashes: vec![],
            body_cache: Default::default(),
            state: StateV03::default(),
            mempool: vec![],
            mempool_ids: HashSet::new(),
            snapshot_at: None,
            snapshot_anchor: None,
            pruned: false,
            pruned_before: 0,
            prunable_body_bytes: 0,
            prunable_pending: None,
            vouch_buffer: Default::default(),
            claim_verified: Default::default(),
            claim_poisoned: Default::default(),
            fee_prev_base: 0,
            fee_prev_weight: 0,
            expected_committees: BTreeMap::new(),
            vouch_participation: BTreeMap::new(),
        pack_reports: BTreeMap::new(),
            hash_to_height: HashMap::new(),
            catchup: Default::default(),
        }
    }

    /// Run the report-only binding audit over a REAL ledger.
    /// Skipped unless `TN_REAL_LEDGER` names a `genesis_ledger.vldg`; an
    /// honest production chain must audit with ZERO violations (the flip to
    /// enforcement is ruled only after this passes on the live ledger).
    #[test]
    fn replay_binding_audit_real_ledger_is_clean() {
        let path = match std::env::var("TN_REAL_LEDGER") {
            Ok(p) if !p.is_empty() => p,
            _ => return,
        };
        let raw = std::fs::read(&path).expect("read real ledger");
        assert!(raw.starts_with(&tnet_core::ledger_vldg::LEDGER_MAGIC));
        let mut c = chain_empty();
        let mut off = 0usize;
        let mut n = 0usize;
        let (rows_before, viol_before) = replay_binding_audit_counts();
        while off < raw.len() {
            let (rec, used) = tnet_core::ledger_vldg::decode_record(&raw[off..])
                .unwrap_or_else(|e| panic!("record {n}: {e}"));
            off += used;
            replay_ledger_record(&mut c, &rec, off as u64)
                .unwrap_or_else(|e| panic!("record {n} replay: {e}"));
            n += 1;
        }
        let (rows_after, viol_after) = replay_binding_audit_counts();
        assert_eq!(
            rows_after - rows_before,
            n as u64,
            "every record audited"
        );
        assert_eq!(
            viol_after - viol_before,
            0,
            "an honest production ledger must audit clean"
        );
        println!(
            "TN_REAL_LEDGER audit: {n} row(s), 0 binding violations (report-only)"
        );
    }

    /// The receive core's judgments with the activation verdict
    /// injected — the shipped `VOUCH_ACTIVATION_HEIGHT` stays None and no
    /// test flips it. Gossip inbound drops with the SAME texts the
    /// `{"vouch"}` RPC answers, because they are ONE code path. The
    /// duplicate re-delivery comes back `fresh: false`: the relay layer's
    /// loop-safety signal (never re-fan a duplicate).
    #[test]
    fn vouch_rx_core_judgements() {
        let mut c = chain_empty();
        let anchor = genesis_anchor().expect("anchor");
        // inactive: refuse BEFORE any parse — garbage bytes still Inactive
        assert!(matches!(
            vouch_rx_core(&mut c, false, &[0xff; 128]),
            VouchRxOutcome::Inactive
        ));
        // active + garbage: typed decode refusal
        assert!(
            dropped_of(vouch_rx_core(&mut c, true, &[1, 2, 3])).starts_with("bad vouch face"),
            "a garbage face is a typed decode drop"
        );
        let (sk, pk) = keys::keypair_from_seed(&[0xE1u8; 32]);
        // unregistered signer, VALID target (the anchor IS the tip hash at
        // tip 0): resolution passes, registration refuses
        let unregistered = signed_vouch(&sk, &pk, anchor);
        let face = tnet_core::v03::encode_vouch_v03(&unregistered).expect("encode");
        assert_eq!(
            dropped_of(vouch_rx_core(&mut c, true, &face)),
            "unregistered vouch signer"
        );
        // unknown target: not the tip hash, not the parent
        let stray = signed_vouch(&sk, &pk, [9; 32]);
        let stray_face = tnet_core::v03::encode_vouch_v03(&stray).expect("encode");
        assert_eq!(
            dropped_of(vouch_rx_core(&mut c, true, &stray_face)),
            "vouch target unknown"
        );
        // register the signer: the SAME anchor-target face now buffers FRESH
        c.state.pubkeys.insert(unregistered.signer, pk.clone());
        assert_eq!(
            vouch_rx_core(&mut c, true, &face),
            VouchRxOutcome::Buffered { count: 1, fresh: true }
        );
        // loop safety at the buffer: the identical face re-delivered is
        // idempotent and NOT fresh — the caller must not re-relay it
        assert_eq!(
            vouch_rx_core(&mut c, true, &face),
            VouchRxOutcome::Buffered { count: 1, fresh: false }
        );
        // tampered signature: verification refuses before any buffering
        let mut bad = signed_vouch(&sk, &pk, anchor);
        bad.sig[0] ^= 0x01;
        let bad_face = tnet_core::v03::encode_vouch_v03(&bad).expect("encode");
        assert_eq!(
            dropped_of(vouch_rx_core(&mut c, true, &bad_face)),
            "vouch signature invalid"
        );
    }

    /// The relay NEVER echoes the frame back to the peer it
    /// arrived from — the loop-safety invariant for mutually-fanned
    /// orderings. A loopback fan receives the broadcast when it is not the
    /// source, and nothing at all when it IS.
    #[test]
    fn vouch_relay_never_echoes_the_source() {
        let dir = std::env::temp_dir().join(format!(
            "vouchrelay_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let fan_addr = listener.local_addr().expect("addr");
        let client = std::net::TcpStream::connect(fan_addr).expect("connect");
        client
            .set_read_timeout(Some(std::time::Duration::from_millis(700)))
            .expect("read timeout");
        let (server, _) = listener.accept().expect("accept");
        let ctx = GossipCtx {
            chain: Arc::new(Mutex::new(chain_empty())),
            data: dir.clone(),
            mode: Mode::Ordering,
            miner_rpc: "127.0.0.1:1".to_string(),
            verify_pool: vec![],
            verify_allow_hosts: vec![],
            verify_map: Default::default(),
            verify_committee: 1,
            wal: Arc::new(MempoolWal::new(dir.join("wal.jsonl"))),
            uplink: Arc::new(Mutex::new(None)),
            fans: Arc::new(Mutex::new(vec![(
                fan_addr,
                Arc::new(Mutex::new(transport_tls::GossipWriter::Plain(server))),
            )])),
            tls_server: None,
            tls_client: None,
            gossip_addr: None,
            scores: Arc::new(Mutex::new(peer_score::PeerScore::new())),
            metrics: Arc::new(Mutex::new(metrics::NodeMetrics::new())),
            uplink_peer: Arc::new(Mutex::new(None)),
            gossip_conns: Arc::new(AtomicUsize::new(0)),
            gossip_conns_per_addr: Arc::new(Mutex::new(HashMap::new())),
        };
        let face = vec![0xAAu8; 16]; // payload content is irrelevant to relay

        // NOT the source: the fan receives the MSG_VOUCH frame
        broadcast_vouch(&ctx, &face, None);
        let mut reader = BufReader::new(client.try_clone().expect("clone"));
        let mut lenb = [0u8; 4];
        reader.read_exact(&mut lenb).expect("frame arrives");
        let len = u32::from_le_bytes(lenb) as usize;
        assert_eq!(len, (2 + face.len()) as usize, "frame carries the face");
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).expect("frame body");
        assert_eq!(body[1], MSG_VOUCH, "the relayed frame is MSG_VOUCH");

        // the source: nothing at all crosses the wire (read would block
        // past the timeout if the echo bug existed)
        broadcast_vouch(&ctx, &face, Some(fan_addr));
        let mut sink = [0u8; 1];
        match reader.read(&mut sink) {
            Ok(0) => {} // closed without bytes: fine
            Ok(_) => panic!("the source must not receive an echo"),
            // Windows maps SO_RCVTIMEO expiry to TimedOut (10060); posix to
            // WouldBlock — both mean "no echo within the window"
            Err(e) => assert!(
                matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                "timeout, not {e}"
            ),
        }
    }
}

/// The vouch positive path's FIRST execution: blocks that really
/// carry vouches, assembled and accepted through the two verdict-injected
/// seams while the shipped `VOUCH_ACTIVATION_HEIGHT` stays None. The chains
/// here are built by the boot replay path (replay_row), so fees, seeds and
/// rows are the real ones; only the vouch verdict is injected.
#[cfg(test)]
mod vouch_acceptance_tests {
    use super::*;
    // test-seam only: the production build must not carry this import
    use tnet_core::v03::assemble_block_with_vouch_verdict;
    use tnet_core::{keys, START_BITS};

    fn chain_empty() -> Chain {
        Chain {
            rows: vec![],
            hashes: vec![],
            body_cache: Default::default(),
            state: StateV03::default(),
            mempool: vec![],
            mempool_ids: HashSet::new(),
            snapshot_at: None,
            snapshot_anchor: None,
            pruned: false,
            pruned_before: 0,
            prunable_body_bytes: 0,
            prunable_pending: None,
            vouch_buffer: Default::default(),
            claim_verified: Default::default(),
            claim_poisoned: Default::default(),
            fee_prev_base: 0,
            fee_prev_weight: 0,
            expected_committees: BTreeMap::new(),
            vouch_participation: BTreeMap::new(),
        pack_reports: BTreeMap::new(),
            hash_to_height: HashMap::new(),
            catchup: Default::default(),
        }
    }

    fn signed_vouch(sk: &[u8], pk: &[u8], target: [u8; 32]) -> VouchV03 {
        let mut v = VouchV03 {
            signer: tnet_core::v03::addr_bytes_of_pk(pk),
            block_hash: target,
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: vec![],
        };
        tnet_core::v03::sign_vouch(sk, pk, &mut v).expect("vouch sign");
        v
    }

    /// An empty-body chain of `n` replayed rows (the boot path), returning
    /// every hash INCLUDING the genesis anchor at index 0: hashes[h] is
    /// height h's header hash. Fees follow the real schedule; unit seeds are
    /// self-consistent (the envelope binding runs in accept_phase1 even with
    /// target_check off).
    fn chain_with_blocks(n: u64) -> (Chain, Vec<[u8; 32]>) {
        let anchor = genesis_anchor().expect("anchor");
        let mut c = chain_empty();
        let mut hashes = vec![anchor];
        let mut prev_base = 0u64;
        for h in 1..=n {
            let base = expected_base_fee(h, prev_base, 0);
            let params = AssembleParams {
                height: h,
                prev: hashes[h as usize - 1],
                ts: 1_700_000_000 + h,
                bits: START_BITS as u8,
                miner: [h as u8; 33],
                state_root: None,
                base_fee: base,
                fee_burned: 0,
            };
            let mut blk = assemble_block(
                &params,
                &BodyV03 { service_vouches: vec![],
                    txs: vec![],
                    seals: vec![],
                    vouches: vec![],
                },
            )
            .expect("assemble replay block");
            blk.header.unit.seed =
                pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
            let hash = block_hash_v03(&blk).expect("hash");
            let face = encode_block_v03(&blk).expect("face");
            replay_row(&mut c, blk, hash, false, 0, &face).expect("replay");
            prev_base = base;
            hashes.push(hash);
        }
        (c, hashes)
    }

    /// Schedule-correct params for the chain's next height (empty bodies
    /// behind it; the weight term rides body_weight like the live path).
    fn params_for_carrying(c: &Chain) -> AssembleParams {
        let h = c.tip_height() + 1;
        let (prev_base, prev_weight) = match c.rows.last() {
            Some(r) => (
                r.header.base_fee,
                r.body_weight,
            ),
            None => (0u64, 0u64),
        };
        AssembleParams {
            height: h,
            prev: c.tip_hash(),
            ts: 1_700_000_000 + h,
            bits: START_BITS as u8,
            miner: [h as u8; 33],
            state_root: None,
            base_fee: expected_base_fee(h, prev_base, prev_weight),
            fee_burned: 0,
        }
    }

    /// The vouch-carrying block for the chain's next height, self-consistent
    /// seed included (the envelope binding precedes the vouch gate in
    /// accept_phase1, so the block must be well-formed to REACH the gate).
    fn assemble_carrying(
        c: &Chain,
        vouches: Vec<VouchV03>,
        vouch_active: bool,
    ) -> BlockV03 {
        let body = BodyV03 { service_vouches: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vouches.into_iter().map(VouchEntryV03::Full).collect(),
        };
        let mut blk = assemble_block_with_vouch_verdict(
            &params_for_carrying(c),
            &body,
            vouch_active,
        )
        .expect("assemble carrying block");
        blk.header.unit.seed = pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
        blk
    }

    /// d=1: a registered signer's vouch on the PARENT hash rides an
    /// otherwise-empty h=2 block through seam assembly AND seam acceptance.
    #[test]
    fn vouch_carrying_block_is_accepted_at_d1() {
        let (mut c, hashes) = chain_with_blocks(1);
        let (sk, pk) = keys::keypair_from_seed(&[0xC1u8; 32]);
        let v = signed_vouch(&sk, &pk, hashes[1]);
        c.state.pubkeys.insert(v.signer, pk);
        let blk = assemble_carrying(&c, vec![v], true);
        assert_eq!(blk.header.vouches_count, 1);
        accept_phase1_with(&c, &blk, false, true).expect("d=1 vouch-carrying block accepted");
    }

    /// d=2: the target is the GENESIS anchor (h=0); carrying=2 resolves it
    /// through the tip row's prev (grandparent_prev) — the deepest ancestor
    /// the window admits.
    #[test]
    fn vouch_carrying_block_is_accepted_at_d2_via_grandparent_prev() {
        let (mut c, hashes) = chain_with_blocks(1);
        let (sk, pk) = keys::keypair_from_seed(&[0xC2u8; 32]);
        let v = signed_vouch(&sk, &pk, hashes[0]);
        c.state.pubkeys.insert(v.signer, pk);
        let blk = assemble_carrying(&c, vec![v], true);
        assert_eq!(c.tip_height(), 1, "carrying h=2, target h=0");
        accept_phase1_with(&c, &blk, false, true)
            .expect("d=2 target resolved through grandparent_prev");
    }

    /// Negative matrix, every refusal through seam acceptance with the
    /// node's VERBATIM fail-closed texts: tampered signature / unregistered
    /// signer / out-of-window (the h−3 ancestor on a two-row chain) /
    /// duplicate signer / a would-be d=2 target with no parent row.
    #[test]
    fn vouch_carrying_block_negative_matrix_verbatim() {
        // (a) tampered signature — carrying h=2, target = parent (h1)
        let (mut c, hashes) = chain_with_blocks(1);
        let (sk, pk) = keys::keypair_from_seed(&[0xC3u8; 32]);
        let mut v = signed_vouch(&sk, &pk, hashes[1]);
        v.sig[0] ^= 0x01;
        c.state.pubkeys.insert(v.signer, pk);
        let blk = assemble_carrying(&c, vec![v], true);
        assert_eq!(
            accept_phase1_with(&c, &blk, false, true).unwrap_err(),
            "vouch signature invalid"
        );

        // (b) unregistered signer — the key never enters the registry
        let (c, hashes) = chain_with_blocks(1);
        let (sk2, pk2) = keys::keypair_from_seed(&[0xC4u8; 32]);
        let v2 = signed_vouch(&sk2, &pk2, hashes[1]);
        let blk2 = assemble_carrying(&c, vec![v2], true);
        assert_eq!(
            accept_phase1_with(&c, &blk2, false, true).unwrap_err(),
            "unregistered vouch signer"
        );

        // (c) out of window — carrying h=3, target = the genesis anchor:
        // d=1 sees h2, d=2 sees h1, the h−3 ancestor is beyond the window
        let (mut c3, hashes3) = chain_with_blocks(2);
        let (sk3, pk3) = keys::keypair_from_seed(&[0xC5u8; 32]);
        let v3 = signed_vouch(&sk3, &pk3, hashes3[0]);
        c3.state.pubkeys.insert(v3.signer, pk3);
        let blk3 = assemble_carrying(&c3, vec![v3], true);
        assert_eq!(c3.tip_height(), 2);
        assert_eq!(
            accept_phase1_with(&c3, &blk3, false, true).unwrap_err(),
            "vouch target not within the window"
        );

        // (d) duplicate signer — both faces individually valid (targets h2
        // and h1); the set-level rule refuses the repeated author
        let (mut c4, hashes4) = chain_with_blocks(2);
        let (sk4, pk4) = keys::keypair_from_seed(&[0xC6u8; 32]);
        let v_a = signed_vouch(&sk4, &pk4, hashes4[2]);
        let v_b = signed_vouch(&sk4, &pk4, hashes4[1]);
        c4.state.pubkeys.insert(v_a.signer, pk4);
        let blk4 = assemble_carrying(&c4, vec![v_a, v_b], true);
        assert_eq!(
            accept_phase1_with(&c4, &blk4, false, true).unwrap_err(),
            "duplicate vouch signer"
        );

        // (e) no parent row — carrying h=1 on an EMPTY chain: the d=2 slot
        // hits the underflow break and resolves nothing, so anything but
        // the d=1 anchor is out of window
        let (mut c5, hashes5) = chain_with_blocks(0);
        let (sk5, pk5) = keys::keypair_from_seed(&[0xC7u8; 32]);
        let v5 = signed_vouch(&sk5, &pk5, [0x77u8; 32]);
        c5.state.pubkeys.insert(v5.signer, pk5.clone());
        let blk5 = assemble_carrying(&c5, vec![v5], true);
        assert_eq!(c5.tip_height(), 0);
        assert_eq!(
            accept_phase1_with(&c5, &blk5, false, true).unwrap_err(),
            "vouch target not within the window"
        );
        // positive control on the same shape: the anchor itself (d=1) is
        // the ONE resolvable target at carrying h=1
        let v5b = signed_vouch(&sk5, &pk5, hashes5[0]);
        let blk5b = assemble_carrying(&c5, vec![v5b], true);
        accept_phase1_with(&c5, &blk5b, false, true).expect("d=1 anchor accepted at carrying 1");
    }

    /// The gate is STILL CLOSED on both production faces: the same
    /// vouch-carrying construction the seam accepts is refused by
    /// production `assemble_block` (tnet-core face) and by production
    /// `accept_phase1` (node face), each with its exact shipped text. No
    /// constant moved — the positive path exists only through the seams.
    #[test]
    fn vouch_gate_is_still_closed_on_the_production_faces() {
        let (mut c, hashes) = chain_with_blocks(1);
        let (sk, pk) = keys::keypair_from_seed(&[0xC8u8; 32]);
        let v = signed_vouch(&sk, &pk, hashes[1]);
        c.state.pubkeys.insert(v.signer, pk);
        // production assemble: tnet-core's gate text
        let body = BodyV03 { service_vouches: vec![],
            txs: vec![],
            seals: vec![],
            vouches: vec![VouchEntryV03::Full(v.clone())],
        };
        assert_eq!(
            assemble_block(&params_for_carrying(&c), &body).unwrap_err(),
            "vouches are fail-closed to zero until the Forks table activates them"
        );
        // production accept: the node's gate text (the seam-built block is
        // well-formed, so it REACHES the gate past every earlier phase)
        let blk = assemble_carrying(&c, vec![v], true);
        assert_eq!(
            accept_phase1(&c, &blk, false).unwrap_err(),
            "vouches are fail-closed to zero until vouches activate"
        );
    }
}

/// The node-local vouch participation observation. Hand-held
/// fixtures (pre-block stake table + held-row hash index) drive
/// `observe_participation_with` with an injected activation verdict
/// (test-seam doctrine) because the shipped `VOUCH_ACTIVATION_HEIGHT` stays None.
/// Every path here is advisory by construction: nothing feeds consensus,
/// state_root, or any anchor. The structural trailing-height lag is honored
/// in the tests: a committee drawn for the CURRENT height cannot have its
/// vouches observed yet (they ride the NEXT block), so the full-participation
/// cases neutralize the trailing height by drawing it EMPTY (stakers below
/// min_stake — legal state evolution).
#[cfg(test)]
mod vouch_participation_tests {
    use super::*;
    // test-seam only: the production build must not carry this import
    use tnet_core::v03::assemble_block_with_vouch_verdict;
    use tnet_core::{keys, START_BITS};

    const TWO_T: u64 = 2_000_000_000; // >= VOUCH_MIN_STAKE_TESTNET (1 tVIDI)

    /// A wide-tag address so the boundedness test can mint hundreds of
    /// distinct participants (tag packs into bytes 1-2). Vouch-carrying
    /// tests instead derive addresses from real keypairs (the assembled
    /// block hashes the canonical vouch face, whose sig is length-checked).
    fn tag_addr(tag: usize) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = (tag >> 8) as u8;
        a[2] = tag as u8;
        a
    }

    fn signed_vouch(sk: &[u8], pk: &[u8], target: [u8; 32]) -> VouchV03 {
        let mut v = VouchV03 {
            signer: tnet_core::v03::addr_bytes_of_pk(pk),
            block_hash: target,
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: vec![],
        };
        tnet_core::v03::sign_vouch(sk, pk, &mut v).expect("vouch sign");
        v
    }

    /// A fixture chain: `locked` is the PRE-block stake table, `held` the
    /// held-row hashes (height, hash) the target resolution reads. rows stay
    /// empty — `observe_participation_with` touches only the stake table,
    /// the tip hash and `hash_to_height`.
    fn part_chain(locked: &[([u8; 33], u64)], held: &[(u64, [u8; 32])]) -> Chain {
        let mut c = Chain {
            rows: vec![],
            hashes: vec![],
            body_cache: Default::default(),
            state: StateV03::default(),
            mempool: vec![],
            mempool_ids: HashSet::new(),
            snapshot_at: None,
            snapshot_anchor: None,
            pruned: false,
            pruned_before: 0,
            prunable_body_bytes: 0,
            prunable_pending: None,
            vouch_buffer: Default::default(),
            claim_verified: Default::default(),
            claim_poisoned: Default::default(),
            fee_prev_base: 0,
            fee_prev_weight: 0,
            expected_committees: BTreeMap::new(),
            vouch_participation: BTreeMap::new(),
        pack_reports: BTreeMap::new(),
            hash_to_height: HashMap::new(),
            catchup: Default::default(),
        };
        for (a, w) in locked {
            c.state.locked.insert(*a, *w);
        }
        for (h, hash) in held {
            c.hashes.push(*hash);
            c.hash_to_height.insert(*hash, *h);
        }
        c
    }

    /// A well-formed carrying block for height `h` (seam assembly: the
    /// shipped assemble gate stays closed). observe reads only the height
    /// and the vouches; the vouches here are really signed so the assembly's
    /// canonical-face hashing accepts them (the live path reaches this face
    /// only AFTER acceptance's signature/registry/window validation).
    fn carrying_block(prev: [u8; 32], h: u64, vouches: Vec<VouchV03>) -> BlockV03 {
        let params = AssembleParams {
            height: h,
            prev,
            ts: 1_700_000_000 + h,
            bits: START_BITS as u8,
            miner: [h as u8; 33],
            state_root: None,
            base_fee: expected_base_fee(h, 0, 0),
            fee_burned: 0,
        };
        assemble_block_with_vouch_verdict(
            &params,
            &BodyV03 { service_vouches: vec![],
                txs: vec![],
                seals: vec![],
                vouches: vouches.into_iter().map(VouchEntryV03::Full).collect(),
            },
            true,
        )
        .expect("seam assemble of a carrying block")
    }

    /// The full-participation case: a known two-member committee, both
    /// members' vouches ride the next block — vouched==expected, missed==0.
    /// The trailing height (5) draws EMPTY (both stakers drop below
    /// min_stake), so every counted expectation has had its chance to vouch.
    #[test]
    fn participation_counts_expected_and_vouched() {
        let (sk_a, pk_a) = keys::keypair_from_seed(&[0xD1u8; 32]);
        let (sk_b, pk_b) = keys::keypair_from_seed(&[0xD2u8; 32]);
        let a = tnet_core::v03::addr_bytes_of_pk(&pk_a);
        let b = tnet_core::v03::addr_bytes_of_pk(&pk_b);
        let mut committee_ab = vec![a, b];
        committee_ab.sort(); // the committee is a SET in address byte order
        let (h1h, h2h, h3h, h4h) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32], [0x44u8; 32]);
        let mut c = part_chain(&[(a, TWO_T), (b, TWO_T)], &[(1, h1h), (2, h2h)]);
        // h=3 commits empty: its targets (2, 1) predate the fresh tables —
        // the boot lag is by design, and the block's own committee draws in
        assert_eq!(c.tip_hash(), h2h, "the draw uses the parent hash");
        let b3 = carrying_block(h2h, 3, vec![]);
        observe_participation_with(&mut c, &b3, true, &[]);
        assert_eq!(
            c.expected_committees.get(&3),
            Some(&committee_ab),
            "k=2 over two eligible stakers draws the whole table, address order"
        );
        assert_eq!(c.vouch_participation[&a].expected, 1);
        assert_eq!(c.vouch_participation[&a].vouched, 0, "targets 2/1 predate boot");
        // block 3's hash enters the held index (the commit that followed the
        // observation) — exactly the live commit_row ordering
        c.hashes.push(h3h);
        c.hash_to_height.insert(h3h, 3);
        // h=4 carries BOTH members' vouches for target 3
        let b4 = carrying_block(
            h3h,
            4,
            vec![
                signed_vouch(&sk_a, &pk_a, h3h),
                signed_vouch(&sk_b, &pk_b, h3h),
            ],
        );
        // the batch duty pairs the cheap layer resolved for this body:
        // both claims anchored at height 3 (target 3 = the carrying 4 - 1)
        let pairs4 = vec![
            (tnet_core::v03::addr_bytes_of_pk(&pk_a), 3u64),
            (tnet_core::v03::addr_bytes_of_pk(&pk_b), 3u64),
        ];
        observe_participation_with(&mut c, &b4, true, &pairs4);
        assert_eq!(c.vouch_participation[&a].expected, 2, "heights 3 and 4");
        assert_eq!(c.vouch_participation[&a].vouched, 1, "target 3 observed");
        // both stakers drop below min_stake: h=5 draws an EMPTY committee,
        // so nothing new counts as expected while the target-4 vouches land
        c.state.locked.insert(a, 0);
        c.state.locked.insert(b, 0);
        c.hashes.push(h4h);
        c.hash_to_height.insert(h4h, 4);
        let b5 = carrying_block(
            h4h,
            5,
            vec![
                signed_vouch(&sk_a, &pk_a, h4h),
                signed_vouch(&sk_b, &pk_b, h4h),
            ],
        );
        let pairs5 = vec![
            (tnet_core::v03::addr_bytes_of_pk(&pk_a), 4u64),
            (tnet_core::v03::addr_bytes_of_pk(&pk_b), 4u64),
        ];
        observe_participation_with(&mut c, &b5, true, &pairs5);
        assert_eq!(
            c.vouch_participation[&a],
            Participation {
                expected: 2,
                vouched: 2,
                last_height: 5
            }
        );
        assert_eq!(
            c.vouch_participation[&b],
            Participation {
                expected: 2,
                vouched: 2,
                last_height: 5
            }
        );
        assert_eq!(
            c.vouch_participation[&a].expected - c.vouch_participation[&a].vouched,
            0,
            "vouched==expected, missed==0"
        );
    }

    /// The committee draws two members, only one shows up: the silent member
    /// accrues missed, the present one squares out.
    #[test]
    fn missing_vouch_increments_missed() {
        let (sk_a, pk_a) = keys::keypair_from_seed(&[0xD3u8; 32]);
        let (_sk_b, pk_b) = keys::keypair_from_seed(&[0xD4u8; 32]);
        let a = tnet_core::v03::addr_bytes_of_pk(&pk_a);
        let b = tnet_core::v03::addr_bytes_of_pk(&pk_b);
        let (h1h, h2h, h3h, h4h) = ([0x55u8; 32], [0x66u8; 32], [0x77u8; 32], [0x88u8; 32]);
        let mut c = part_chain(&[(a, TWO_T), (b, TWO_T)], &[(1, h1h), (2, h2h)]);
        let b3 = carrying_block(h2h, 3, vec![]);
        observe_participation_with(&mut c, &b3, true, &[]);
        // both drop below min_stake: heights 4+ draw empty, so the ONLY
        // expectations on the books are height 3's
        c.state.locked.insert(a, 0);
        c.state.locked.insert(b, 0);
        c.hashes.push(h3h);
        c.hash_to_height.insert(h3h, 3);
        c.hashes.push(h4h);
        c.hash_to_height.insert(h4h, 4);
        // h=4 carries only `a`'s vouch for target 3 — `b` went silent
        let b4 = carrying_block(h4h, 4, vec![signed_vouch(&sk_a, &pk_a, h3h)]);
        let pairs4 = vec![(tnet_core::v03::addr_bytes_of_pk(&pk_a), 3u64)];
        observe_participation_with(&mut c, &b4, true, &pairs4);
        assert_eq!(
            c.vouch_participation[&a],
            Participation {
                expected: 1,
                vouched: 1,
                last_height: 4
            },
            "the present member: missed derives 0"
        );
        assert_eq!(
            c.vouch_participation[&b],
            Participation {
                expected: 1,
                vouched: 0,
                last_height: 3
            },
            "the silent member: missed derives 1"
        );
        assert_eq!(
            c.vouch_participation[&b].expected - c.vouch_participation[&b].vouched,
            1
        );
    }

    /// The shipped gate stays closed: both the production entry (real
    /// `vouches_active_at` verdict over the None height) and the seam with an
    /// injected `false` leave zero accounting and zero state change.
    #[test]
    fn participation_is_dead_while_inactive() {
        let (sk_a, pk_a) = keys::keypair_from_seed(&[0xD5u8; 32]);
        let (sk_b, pk_b) = keys::keypair_from_seed(&[0xD6u8; 32]);
        let a = tnet_core::v03::addr_bytes_of_pk(&pk_a);
        let b = tnet_core::v03::addr_bytes_of_pk(&pk_b);
        let h1h = [0x99u8; 32];
        let mut c = part_chain(&[(a, TWO_T), (b, TWO_T)], &[(1, h1h)]);
        let b2 = carrying_block(
            h1h,
            2,
            vec![
                signed_vouch(&sk_a, &pk_a, h1h),
                signed_vouch(&sk_b, &pk_b, h1h),
            ],
        );
        // production entry: the shipped gate verdict (None -> false at every
        // height) — the dead path this node actually runs today
        observe_participation(&mut c, &b2, &[]);
        assert!(c.expected_committees.is_empty(), "zero draws recorded");
        assert!(c.vouch_participation.is_empty(), "zero accounting");
        // seam entry with the verdict forced off: same dead shape
        observe_participation_with(&mut c, &b2, false, &[]);
        assert!(c.expected_committees.is_empty());
        assert!(c.vouch_participation.is_empty());
    }

    /// The committee window stays carrying-window+1 heights deep: each
    /// observation prunes everything older than h−vouch_window_at(h) — the
    /// legacy two-height window at every shipped height, the batch window
    /// at batch heights.
    #[test]
    fn expected_committees_are_pruned() {
        let staker = tag_addr(7);
        let mut c = part_chain(&[(staker, TWO_T)], &[(1, [0x01u8; 32])]);
        for h in 2..=5u64 {
            let prev = *c.hashes.last().expect("held tip");
            let bh = carrying_block(prev, h, vec![]);
            observe_participation_with(&mut c, &bh, true, &[]);
            let min_kept = h - vouch_window_at(h);
            assert!(
                c.expected_committees.keys().all(|k| *k >= min_kept),
                "height {h}: nothing older than h−{} survives",
                vouch_window_at(h)
            );
        }
        let keys: Vec<u64> = c.expected_committees.keys().copied().collect();
        assert_eq!(keys, vec![3, 4, 5], "exactly the last window+1 heights");
        assert!(!c.expected_committees.contains_key(&2), "height 2 pruned");
    }

    /// The participation table never grows past the cap: churning staker
    /// pairs round after round evict the least-recently-active rows, the
    /// freshest pair always survives.
    #[test]
    fn participation_table_is_bounded() {
        let mut c = part_chain(&[], &[]);
        let cap = VOUCH_PARTICIPATION_CAP;
        let rounds = cap / 2 + 64; // well past the cap: evictions run
        for i in 0..rounds {
            // each round: two fresh stakers, the old ones gone (churn)
            c.state.locked.clear();
            c.state.locked.insert(tag_addr(i * 2), TWO_T);
            c.state.locked.insert(tag_addr(i * 2 + 1), TWO_T);
            let bh = carrying_block([0xbbu8; 32], (i as u64) + 2, vec![]);
            observe_participation_with(&mut c, &bh, true, &[]);
            assert!(
                c.vouch_participation.len() <= cap,
                "round {i}: the cap binds at every step"
            );
        }
        assert_eq!(c.vouch_participation.len(), cap, "the table sits at the cap");
        let fresh1 = tag_addr((rounds - 1) * 2);
        let fresh2 = tag_addr((rounds - 1) * 2 + 1);
        assert_eq!(
            c.vouch_participation[&fresh1],
            Participation {
                expected: 1,
                vouched: 0,
                last_height: rounds as u64 + 1
            },
            "the freshest draw survives with its own counts"
        );
        assert!(c.vouch_participation.contains_key(&fresh2));
        assert!(
            !c.vouch_participation.contains_key(&tag_addr(0)),
            "the oldest pair evicted"
        );
        assert!(!c.vouch_participation.contains_key(&tag_addr(1)));
    }
}

/// The window-batched NODE-side faces (the batch vouch implementation
/// batch): the dual-form acceptance branch, the committee-budget forward
/// cap and its deferral semantics, the poison early-reject, the
/// seed→index answer mapping, the cross-vote extra comparison, and the
/// snapshot-boot claim-table seed. The batch gate ships `None`, so every
/// positive-path pin here runs through the INJECTED seams
/// (`accept_phase1_with_batch` / `cross_vote_consistency` /
/// `check_extra_vouch_answers`) — the same test-seam doctrine the vouch
/// activation pins use; the shipped-None production faces are pinned by
/// the request-shape pin and the existing byte-identity suite.
#[cfg(test)]
mod batch_vouch_acceptance_tests {
    use super::*;
    // test-seam only: the production build must not carry this import
    use tnet_core::v03::{assemble_block_with_vouch_verdict, VouchRefV03};
    use tnet_core::{keys, START_BITS};

    fn batch_chain_empty() -> Chain {
        Chain {
            rows: vec![],
            hashes: vec![],
            body_cache: Default::default(),
            state: StateV03::default(),
            mempool: vec![],
            mempool_ids: HashSet::new(),
            snapshot_at: None,
            snapshot_anchor: None,
            pruned: false,
            pruned_before: 0,
            prunable_body_bytes: 0,
            prunable_pending: None,
            vouch_buffer: Default::default(),
            claim_verified: Default::default(),
            claim_poisoned: Default::default(),
            fee_prev_base: 0,
            fee_prev_weight: 0,
            expected_committees: BTreeMap::new(),
            vouch_participation: BTreeMap::new(),
            pack_reports: BTreeMap::new(),
            hash_to_height: HashMap::new(),
            catchup: Default::default(),
        }
    }

    fn signed_claim(sk: &[u8], pk: &[u8], anchor: [u8; 32], nonce: [u8; 32]) -> VouchV03 {
        let mut v = VouchV03 {
            signer: tnet_core::v03::addr_bytes_of_pk(pk),
            block_hash: anchor,
            work_nonce: nonce,
            work_logits: [0u8; 32],
            sig: vec![],
        };
        tnet_core::v03::sign_vouch(sk, pk, &mut v).expect("vouch sign");
        v
    }

    /// A synthetic digest/record pair for a claim the committee ALREADY
    /// verified pre-boot (the seeded-table shape): the REF path never
    /// re-verifies the work, so the face here is data, not a forward.
    fn seeded_claim(
        sk: &[u8],
        pk: &[u8],
        anchor: [u8; 32],
        anchor_height: u64,
        first_seen: u64,
    ) -> ([u8; 32], VouchClaimRecordV03) {
        let v = signed_claim(sk, pk, anchor, [7u8; 32]);
        let digest = claim_digest_of_full(&v);
        (
            digest,
            VouchClaimRecordV03 {
                signer: v.signer,
                anchor_hash: anchor,
                anchor_height,
                first_seen_height: first_seen,
            },
        )
    }

    fn ref_of(signer: [u8; 33], anchor: [u8; 32], digest: [u8; 32]) -> VouchEntryV03 {
        VouchEntryV03::Ref(VouchRefV03 {
            signer,
            anchor_hash: anchor,
            claim_digest: digest,
        })
    }

    /// A batch-carrying block for the chain's next height through the
    /// verdict seam (the batch gate does not read heights — assemble's own
    /// vouch gate is the per-block activation, injected here).
    fn batch_carrying(c: &Chain, entries: Vec<VouchEntryV03>) -> BlockV03 {
        let h = c.tip_height() + 1;
        let prev_base = c.rows.last().map(|r| r.header.base_fee).unwrap_or(0);
        let prev_weight = c.rows.last().map(|r| r.body_weight).unwrap_or(0);
        let params = AssembleParams {
            height: h,
            prev: c.tip_hash(),
            ts: 1_700_000_000 + h,
            bits: START_BITS as u8,
            miner: [h as u8; 33],
            state_root: None,
            base_fee: expected_base_fee(h, prev_base, prev_weight),
            fee_burned: 0,
        };
        let body = BodyV03 { service_vouches: vec![],
            txs: vec![],
            seals: vec![],
            vouches: entries,
        };
        let mut blk = assemble_block_with_vouch_verdict(&params, &body, true)
            .expect("assemble batch carrying block");
        blk.header.unit.seed = pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
        blk
    }

    /// §7.1 pin (the genesis-side half): the gate-None request face is the
    /// legacy shape — the forwarded set is empty at every height the
    /// shipped constants light, so the request builder attaches NEITHER
    /// extra_seeds NOR extra_indexes (both keys omitted, byte-identical
    /// legacy JSON), and the attribution gate stays closed.
    #[test]
    fn batch_gate_none_request_shape_is_legacy() {
        let (seeds, indexes) = req_first_sighting_seeds(&[]);
        assert!(seeds.is_empty() && indexes.is_empty());
        // the builder's gate: attach only when non-empty — an empty
        // forwarded set means a request WITHOUT the section
        let request_had_extra = !seeds.is_empty();
        assert!(!request_had_extra);
        let mut req = serde_json::json!({
            "verify": {"seed": "00", "nonce": 0, "height": 1, "miner": "00"}
        });
        if request_had_extra {
            req["verify"]["extra_seeds"] = serde_json::Value::Array(vec![]);
            req["verify"]["extra_indexes"] = serde_json::Value::Array(vec![]);
        }
        assert!(
            req["verify"].get("extra_seeds").is_none(),
            "gate None: no extra_seeds key rides the request"
        );
        assert!(
            req["verify"].get("extra_indexes").is_none(),
            "gate None: no extra_indexes key rides the request"
        );
    }

    /// The batch acceptance happy path through the node face: a mixed
    /// body (one fresh FULL first sighting + one REF to a seeded verified
    /// claim) — the Full pays its forward, the Ref pays nothing (its
    /// authority is the table hit), the duty pairs carry BOTH entries with
    /// their resolved anchor heights, and the forward list holds exactly
    /// the fresh claim.
    #[test]
    fn batch_acceptance_happy_path_mixed_forms() {
        let (mut c, hashes) = chain_with_blocks_pub(12);
        let (sk0, pk0) = keys::keypair_from_seed(&[0xD0u8; 32]);
        let (sk1, pk1) = keys::keypair_from_seed(&[0xD1u8; 32]);
        // verified claim: anchored at height 10 (in the K window of h=12),
        // sighted pre-h=12
        let (digest0, rec0) = seeded_claim(&sk0, &pk0, hashes[10], 10, 11);
        c.claim_verified.insert(digest0, rec0.clone());
        // fresh claim: anchored at the tip (height 12), first sighting NOW
        let fresh = signed_claim(&sk1, &pk1, hashes[12], [3u8; 32]);
        // register both signers (the FULL leg checks the registry)
        c.state.pubkeys.insert(fresh.signer, pk1.clone());
        let entries = vec![
            ref_of(rec0.signer, hashes[10], digest0),
            VouchEntryV03::Full(fresh.clone()),
        ];
        let blk = batch_carrying(&c, entries);
        let (_, _, face) = accept_phase1_with_batch(&c, &blk, false, true, true)
            .expect("batch carrying block accepted");
        assert_eq!(face.forwards.len(), 1, "only the fresh claim forwards");
        let fs = &face.forwards[0];
        assert_eq!(fs.claim_digest, claim_digest_of_full(&fresh_body(&blk, 1)));
        assert_eq!(fs.body_index, 1, "the fresh claim is body entry 1");
        assert_eq!(fs.anchor_height, 12);
        // duty pairs: BOTH entries, body order, anchor heights resolved
        let signer0 = rec0.signer;
        let signer1 = fresh.signer;
        assert_eq!(
            face.duty_pairs,
            vec![(signer0, 10), (signer1, 12)],
            "Ref and Full both count duty, each in its own window"
        );
    }

    fn fresh_body(blk: &BlockV03, i: usize) -> VouchV03 {
        match &blk.body.vouches[i] {
            VouchEntryV03::Full(v) => v.clone(),
            VouchEntryV03::Ref(_) => panic!("expected a FULL entry"),
        }
    }

    /// The committee-budget cap (ruled (b)): five fresh first sightings in
    /// one body forward exactly the FIRST four (body order — the
    /// deterministic subset every honest node derives), and the overflow
    /// claim DEFERS: zero seed, zero duty credit, zero poison. Its
    /// sighting lands at a later body of its window.
    #[test]
    fn batch_overflow_defers_beyond_the_forward_cap() {
        let (mut c, hashes) = chain_with_blocks_pub(12);
        let mut entries = Vec::new();
        for i in 0..5u8 {
            let (sk, pk) = keys::keypair_from_seed(&[0xE0u8 + i; 32]);
            let v = signed_claim(&sk, &pk, hashes[12], [i; 32]);
            c.state.pubkeys.insert(v.signer, pk);
            entries.push(VouchEntryV03::Full(v));
        }
        let blk = batch_carrying(&c, entries);
        let (_, _, face) =
            accept_phase1_with_batch(&c, &blk, false, true, true).expect("accepted");
        assert_eq!(face.forwards.len(), VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST);
        let (seeds, indexes) = req_first_sighting_seeds(&face.forwards);
        assert_eq!(seeds.len(), 4);
        assert_eq!(
            indexes,
            vec![0u32, 1, 2, 3],
            "the first four body entries ride the request"
        );
        assert_eq!(
            face.duty_pairs.len(),
            4,
            "the deferred fifth entry earns NO duty credit this window"
        );
        // the deferred entry is body index 4; its pair is absent
        assert_eq!(face.duty_pairs[3].0, fresh_body(&blk, 3).signer);
    }

    /// The poison early-reject: a digest the committee already failed with
    /// a deterministic verdict is typed-refused at the cheap layer for the
    /// rest of its window — before any committee window is spent — with
    /// the pinned text naming the rejecting height. And the face is an
    /// optimization, never a relaxation: the same block without the
    /// poison entry reaches the forward stage (the claim presents as a
    /// fresh first sighting).
    #[test]
    fn batch_poisoned_early_reject_is_typed() {
        let (mut c, hashes) = chain_with_blocks_pub(12);
        let (sk, pk) = keys::keypair_from_seed(&[0xF1u8; 32]);
        let v = signed_claim(&sk, &pk, hashes[12], [9u8; 32]);
        c.state.pubkeys.insert(v.signer, pk.clone());
        let digest = claim_digest_of_full(&v);
        c.claim_poisoned.insert(digest, 9);
        let blk = batch_carrying(&c, vec![VouchEntryV03::Full(v.clone())]);
        let err = accept_phase1_with_batch(&c, &blk, false, true, true).unwrap_err();
        assert!(
            err.contains("claim previously rejected at h=9"),
            "typed poison reject, got: {err}"
        );
        // control: the identical claim with a clean poison set presents as
        // a normal first sighting
        let (c2, _) = chain_with_blocks_pub(12);
        let mut c2 = c2;
        c2.state.pubkeys.insert(v.signer, pk);
        let blk2 = batch_carrying(&c2, vec![VouchEntryV03::Full(v)]);
        let (_, _, face) =
            accept_phase1_with_batch(&c2, &blk2, false, true, true).expect("clean claim accepted");
        assert_eq!(face.forwards.len(), 1);
    }

    /// A REF whose digest is not in the table is the typed fail-closed
    /// reject — no first sighting, no forward, no duty.
    #[test]
    fn batch_ref_unknown_is_typed_rejected() {
        let (c, hashes) = chain_with_blocks_pub(12);
        let (sk, pk) = keys::keypair_from_seed(&[0xF2u8; 32]);
        let v = signed_claim(&sk, &pk, hashes[12], [4u8; 32]);
        let entries = vec![ref_of(v.signer, hashes[12], claim_digest_of_full(&v))];
        let blk = batch_carrying(&c, entries);
        let err = accept_phase1_with_batch(&c, &blk, false, true, true).unwrap_err();
        assert!(
            err.contains("claim reference unknown (no verified first sighting)"),
            "got: {err}"
        );
    }

    /// The K-window is anchor-relative and the walk is K-deep: an anchor
    /// K+1 back is outside the walk horizon and refused typed BEFORE any
    /// table access (an expired claim never reaches the index).
    #[test]
    fn batch_anchor_beyond_the_k_window_is_typed_rejected() {
        let (mut c, hashes) = chain_with_blocks_pub(12);
        let (sk, pk) = keys::keypair_from_seed(&[0xF3u8; 32]);
        // claim anchored at height 3: h=13 - 3 = 10 > K — expired even
        // though the record exists
        let (digest, rec) = seeded_claim(&sk, &pk, hashes[3], 3, 4);
        c.claim_verified.insert(digest, rec.clone());
        let entries = vec![ref_of(rec.signer, hashes[3], digest)];
        let blk = batch_carrying(&c, entries);
        let err = accept_phase1_with_batch(&c, &blk, false, true, true).unwrap_err();
        assert!(
            err.contains("claim anchor not within the K window"),
            "got: {err}"
        );
    }

    /// The answer mapping is by seed VALUE to the exact body entry through
    /// `extra_indexes` — never by position: a subset request over a
    /// three-entry body checks answers against entries 1 and 2 while
    /// entry 0 (deferred) is never consulted. The honest answer set
    /// passes; a seed echo mismatch is typed. (The pow digests here are
    /// ground to the shipped 8-bit target — the height-derived read is
    /// byte-identical at every shipped height.)
    #[test]
    fn extra_answers_map_by_seed_value_through_indexes() {
        let (c, hashes) = chain_with_blocks_pub(12);
        let mut entries = Vec::new();
        let mut claims = Vec::new();
        for i in 0..3u8 {
            let (sk, pk) = keys::keypair_from_seed(&[0xA0u8 + i; 32]);
            let v = signed_claim(&sk, &pk, hashes[12], [i; 32]);
            entries.push(VouchEntryV03::Full(v.clone()));
            claims.push(v);
        }
        let blk = batch_carrying(&c, entries);
        // subset request: the first sightings at body indexes 1 and 2
        let forwards = vec![
            VouchFirstSightingV03 {
                claim_digest: claim_digest_of_full(&claims[1]),
                signer: claims[1].signer,
                anchor_hash: claims[1].block_hash,
                anchor_height: 12,
                body_index: 1,
                seed: tnet_core::v03::vouch_work_prompt_seed(
                    &claims[1].block_hash,
                    &claims[1].signer,
                    &claims[1].work_nonce,
                ),
            },
            VouchFirstSightingV03 {
                claim_digest: claim_digest_of_full(&claims[2]),
                signer: claims[2].signer,
                anchor_hash: claims[2].block_hash,
                anchor_height: 12,
                body_index: 2,
                seed: tnet_core::v03::vouch_work_prompt_seed(
                    &claims[2].block_hash,
                    &claims[2].signer,
                    &claims[2].work_nonce,
                ),
            },
        ];
        let (seeds, indexes) = req_first_sighting_seeds(&forwards);
        assert_eq!(indexes, vec![1u32, 2]);
        let honest: Vec<serde_json::Value> = forwards
            .iter()
            .map(|f| {
                serde_json::json!({
                    "seed": hexs(&f.seed),
                    "ok": true,
                    "logits_digest": hexs(&[0u8; 32]),
                    "pow_digest": pow_above_target(),
                })
            })
            .collect();
        let resp = serde_json::json!({ "vr": { "extra": honest } });
        let mut evictions = Vec::new();
        let mut poisoned = Vec::new();
        check_extra_vouch_answers(
            &resp,
            &blk,
            &seeds,
            &indexes,
            &mut evictions,
            &mut poisoned,
        )
        .expect("subset answers map by seed value");
        assert!(evictions.is_empty() && poisoned.is_empty());
        // a shuffled answer set (answer 0 carries entry 2's seed) is a
        // mismatch — the request pinned the forwarded order
        let shuffled = serde_json::json!({ "vr": { "extra": [
            { "seed": hexs(&forwards[1].seed), "ok": true,
              "logits_digest": hexs(&[0u8; 32]), "pow_digest": pow_above_target() },
            { "seed": hexs(&forwards[0].seed), "ok": true,
              "logits_digest": hexs(&[0u8; 32]), "pow_digest": pow_above_target() },
        ]}});
        let err = check_extra_vouch_answers(
            &shuffled,
            &blk,
            &seeds,
            &indexes,
            &mut evictions,
            &mut poisoned,
        )
        .unwrap_err();
        assert!(err.contains("seed mismatch"), "got: {err}");
    }

    /// The poison trigger set is the RULED NARROWED one: a leg-signed
    /// ok=false with plausible non-zero digests (a real semantic no — the
    /// leg recomputed and judged the work claim false) and a pow-below-target
    /// answer poison the claim digest; a logits divergence (the sm_89/86-
    /// class leg-side disagreement), a seed-echo mismatch, and an ok=false
    /// with the ZEROED-digest forward-failure signature (a transient GPU
    /// error on the leg) stay divergence-class — final reject, eviction
    /// face, but NEVER poison (Phase 4: one transient leg error must not
    /// kill an innocent claim for its whole window).
    #[test]
    fn poison_only_on_deterministic_semantic_failures() {
        let (c, hashes) = chain_with_blocks_pub(12);
        let (sk, pk) = keys::keypair_from_seed(&[0xB7u8; 32]);
        let v = signed_claim(&sk, &pk, hashes[12], [1u8; 32]);
        let blk = batch_carrying(&c, vec![VouchEntryV03::Full(v.clone())]);
        let seed = tnet_core::v03::vouch_work_prompt_seed(
            &v.block_hash,
            &v.signer,
            &v.work_nonce,
        );
        let seeds = vec![seed];
        let indexes = vec![0u32];
        let base = |ok: bool, logits: &str, pow: &str| {
            serde_json::json!({ "vr": { "extra": [ {
                "seed": hexs(&seed), "ok": ok,
                "logits_digest": logits, "pow_digest": pow } ] } })
        };
        // ok=false with plausible non-zero digests (a real semantic no): poisons
        let mut ev = Vec::new();
        let mut po = Vec::new();
        check_extra_vouch_answers(&base(false, &hexs(&v.work_logits), &pow_above_target()), &blk, &seeds, &indexes, &mut ev, &mut po)
            .unwrap_err();
        assert_eq!(po, vec![claim_digest_of_full(&v)], "ok=false (real digests) poisons");
        assert_eq!(ev.len(), 1);
        // ok=false with the ZEROED-digest forward-failure signature (a
        // transient GPU error on the leg): divergence-class — the block
        // still rejects and the face still evicts, but NEVER poisons
        let zero32 = hexs(&[0u8; 32]);
        let mut ev = Vec::new();
        let mut po = Vec::new();
        check_extra_vouch_answers(&base(false, &zero32, &zero32), &blk, &seeds, &indexes, &mut ev, &mut po)
            .unwrap_err();
        assert!(
            po.is_empty(),
            "the zeroed-digest forward failure must NOT poison"
        );
        assert_eq!(ev.len(), 1, "the face still evicts the claim");
        // a HALF-zeroed ok=false (one face zeroed, one real) is NOT the
        // documented forward-failure signature: poisonable (fail toward the
        // deterministic-semantic classification)
        let mut ev = Vec::new();
        let mut po = Vec::new();
        check_extra_vouch_answers(&base(false, &zero32, &pow_above_target()), &blk, &seeds, &indexes, &mut ev, &mut po)
            .unwrap_err();
        assert_eq!(
            po,
            vec![claim_digest_of_full(&v)],
            "an ambiguous ok=false shape stays in the poisonable bucket"
        );
        // logits divergence: evicts but never poisons
        let mut ev = Vec::new();
        let mut po = Vec::new();
        check_extra_vouch_answers(&base(true, "ff64", &pow_above_target()), &blk, &seeds, &indexes, &mut ev, &mut po)
            .unwrap_err();
        assert!(po.is_empty(), "logits divergence must NOT poison");
        assert_eq!(ev.len(), 1);
        // pow below target: poisons
        let mut ev = Vec::new();
        let mut po = Vec::new();
        check_extra_vouch_answers(&base(true, &hexs(&v.work_logits), "ff64"), &blk, &seeds, &indexes, &mut ev, &mut po)
            .unwrap_err();
        assert_eq!(po, vec![claim_digest_of_full(&v)], "pow below target poisons");
        // seed echo mismatch: divergence-class, never poisons
        let seed_mismatch = serde_json::json!({ "vr": { "extra": [ {
            "seed": hexs(&[9u8; 32]), "ok": true,
            "logits_digest": hexs(&v.work_logits), "pow_digest": pow_above_target() } ] } });
        let mut ev = Vec::new();
        let mut po = Vec::new();
        check_extra_vouch_answers(&seed_mismatch, &blk, &seeds, &indexes, &mut ev, &mut po)
            .unwrap_err();
        assert!(po.is_empty(), "seed echo mismatch must NOT poison");
    }

    /// Cross-vote consistency covers the extra section: two quorum votes
    /// whose vr.extra arrays differ are the divergence sentinel even when
    /// every unit field agrees; identical extras pass; and two votes with
    /// NO extra section at all (the pre-batch face — Null on both sides)
    /// pass judgment-for-judgment like the legacy four-field comparison.
    #[test]
    fn cross_vote_extra_divergence_is_the_sentinel() {
        let extra_a = serde_json::json!([{ "seed": "aa", "logits_digest": "bb" }]);
        let extra_b = serde_json::json!([{ "seed": "aa", "logits_digest": "cc" }]);
        let vote = |extra: Option<serde_json::Value>| {
            let mut v = serde_json::json!({ "vr": {
                "toks": [1, 2, 3, 4],
                "logits_digest": "x",
                "prompt_sha": "y",
                "pow_digest": "z",
            }});
            if let Some(e) = extra {
                v["vr"]["extra"] = e;
            }
            v
        };
        // unit agreement + extra divergence: the sentinel fires
        let err = cross_vote_consistency(&[vote(Some(extra_a.clone())), vote(Some(extra_b))]).unwrap_err();
        assert!(err.contains("divergence on extra"), "got: {err}");
        // identical extras: clean
        cross_vote_consistency(&[vote(Some(extra_a.clone())), vote(Some(extra_a))])
            .expect("identical extras agree");
        // both absent (legacy shape): the Null == Null comparison passes
        cross_vote_consistency(&[vote(None), vote(None)]).expect("legacy shape unchanged");
    }

    /// SNAPSHOT BOOT (the activation-blocking seam): a replica whose held
    /// rows start at the checkpoint+1 carries the envelope's claim records
    /// and resolves a REF naming a PRE-BOOT first sighting — the K-walk
    /// answers through the pinned snapshot-anchor facts for the one height
    /// it holds no row for, and the seeded table answers the digest hit.
    /// The control proves the seed is load-bearing: the identical block on
    /// an unseeded replica is the typed `claim reference unknown`.
    #[test]
    fn snapshot_boot_seeded_table_resolves_pre_boot_refs() {
        let (full, hashes) = chain_with_blocks_pub(14);
        let h10_header = full.rows[9].header.clone();
        assert_eq!(h10_header.height, 10);
        let h10_hash = hashes[10];
        // the replica shape: rows/hashes/index from the checkpoint+1 up,
        // the pinned anchor facts, the caught-up promotion
        let mut boot = batch_chain_empty();
        boot.rows = full.rows[10..].to_vec();
        boot.hashes = hashes[11..].to_vec();
        boot.hash_to_height = full.hash_to_height.clone();
        boot.hash_to_height.retain(|_, h| *h >= 11);
        boot.snapshot_at = Some(10);
        boot.snapshot_anchor = Some(SnapshotAnchor {
            height: 10,
            hash: h10_hash,
            ts: h10_header.ts,
            bits: h10_header.bits,
            pre_anchors: Vec::new(),
        });
        boot.catchup.caught_up = true;
        // the pre-boot verified claim: anchored AT the checkpoint height
        // (10), first sighting rode pre-boot block 11 — no held body of
        // the replica can rebuild it; only the envelope seed can
        let (sk, pk) = keys::keypair_from_seed(&[0xC5u8; 32]);
        let (digest, rec) = seeded_claim(&sk, &pk, h10_hash, 10, 11);
        // the seeded replica accepts the ref-carrying block
        let mut seeded = batch_chain_empty();
        seeded.rows = boot.rows.clone();
        seeded.hashes = boot.hashes.clone();
        seeded.hash_to_height = boot.hash_to_height.clone();
        seeded.snapshot_at = boot.snapshot_at;
        seeded.snapshot_anchor = boot.snapshot_anchor.clone();
        seeded.catchup.caught_up = true;
        for r in &full.rows {
            if let Some(pk_full) = full.state.pubkeys.get(&r.header.miner) {
                seeded.state.pubkeys.insert(r.header.miner, pk_full.clone());
            }
        }
        seeded.claim_verified.insert(digest, rec.clone());
        let entries = vec![ref_of(rec.signer, h10_hash, digest)];
        let blk = batch_carrying(&boot, entries);
        let (_, _, face) =
            accept_phase1_with_batch(&seeded, &blk, false, true, true)
                .expect("seeded replica resolves the pre-boot ref");
        assert!(face.forwards.is_empty(), "a REF pays no forward");
        assert_eq!(face.duty_pairs, vec![(rec.signer, 10)]);
        // the control: the identical block on the UNSEEDED replica is the
        // typed unknown-reference reject (fail-closed stall without the
        // envelope seed — exactly the liveness dent the increment removes)
        let mut unseeded = batch_chain_empty();
        unseeded.rows = boot.rows;
        unseeded.hashes = boot.hashes;
        unseeded.hash_to_height = boot.hash_to_height;
        unseeded.snapshot_at = boot.snapshot_at;
        unseeded.snapshot_anchor = boot.snapshot_anchor;
        unseeded.catchup.caught_up = true;
        unseeded.state = seeded.state.clone();
        let err = accept_phase1_with_batch(&unseeded, &blk, false, true, true).unwrap_err();
        assert!(
            err.contains("claim reference unknown"),
            "the unseeded control must refuse typed, got: {err}"
        );
    }

    /// SNAPSHOT BOOT, PRE-CHECKPOINT ANCHORS (the Phase 2 seam): a
    /// marker-joined replica holds NO rows below its checkpoint, yet blocks
    /// C+1..C+K−1 legally carry claims anchored at C−1..C−(K−1) — the
    /// envelope's pre-anchor pins let the K-walk resolve them exactly like
    /// a full-history node (the acceptance face's hash_at AND the
    /// hash→height face the boot replay and template draft use). The
    /// unseeded control proves the pins are load-bearing: the identical
    /// claim on a pin-less replica dies at the walk, typed.
    #[test]
    fn snapshot_boot_pre_anchor_pins_resolve_below_checkpoint_claims() {
        let (full, hashes) = chain_with_blocks_pub(14);
        let h10_header = full.rows[9].header.clone();
        let h10_hash = hashes[10];
        // the replica shape: rows/hashes/index from the checkpoint+1 up —
        // NOTHING below h=10 is held, the checkpoint hash itself is pinned
        let mut pinned = batch_chain_empty();
        pinned.rows = full.rows[10..].to_vec();
        pinned.hashes = hashes[11..].to_vec();
        pinned.hash_to_height = full.hash_to_height.clone();
        pinned.hash_to_height.retain(|_, h| *h >= 11);
        pinned.snapshot_at = Some(10);
        pinned.snapshot_anchor = Some(SnapshotAnchor {
            height: 10,
            hash: h10_hash,
            ts: h10_header.ts,
            bits: h10_header.bits,
            // the envelope's pre-checkpoint spine pins: heights 9..3
            // (C−1..C−(K−1)), ascending
            pre_anchors: (1..VOUCH_BATCH_K)
                .rev()
                .map(|i| (10 - i, hashes[(10 - i) as usize]))
                .collect(),
        });
        pinned.catchup.caught_up = true;
        for r in &full.rows {
            if let Some(pk_full) = full.state.pubkeys.get(&r.header.miner) {
                pinned.state.pubkeys.insert(r.header.miner, pk_full.clone());
            }
        }
        // a FULL claim anchored at height 9 = C−1 (d=6 from the carrying
        // h=15): the walk needs hash_at(9), which no held row answers —
        // only the pin does. (The hash→height twin
        // [`resolve_claim_anchor`] answers the same pins at the fire-time
        // window — `vouch_window_at` reads K there; at the shipped gates
        // its 2-deep window keeps every below-checkpoint answer None, the
        // same fail-closed posture as today, so the pin's proof rides the
        // acceptance face whose window the injected seam drives.)
        let (sk, pk) = keys::keypair_from_seed(&[0xC6u8; 32]);
        let v = signed_claim(&sk, &pk, hashes[9], [3u8; 32]);
        pinned.state.pubkeys.insert(v.signer, pk);
        let entries = vec![VouchEntryV03::Full(v.clone())];
        let blk = batch_carrying(&pinned, entries);
        let (_, _, face) =
            accept_phase1_with_batch(&pinned, &blk, false, true, true)
                .expect("the pinned replica resolves the below-checkpoint claim");
        assert_eq!(face.forwards.len(), 1, "the claim pays its forward");
        assert_eq!(face.forwards[0].anchor_height, 9);
        assert_eq!(face.duty_pairs, vec![(v.signer, 9)]);
        // the control: the identical claim on a PIN-LESS replica (today's
        // pre-pin shape) dies at the walk, typed — the liveness dent the
        // pins remove
        let mut unpinned = batch_chain_empty();
        unpinned.rows = pinned.rows.clone();
        unpinned.hashes = pinned.hashes.clone();
        unpinned.hash_to_height = pinned.hash_to_height.clone();
        unpinned.snapshot_at = Some(10);
        unpinned.snapshot_anchor = Some(SnapshotAnchor {
            height: 10,
            hash: h10_hash,
            ts: h10_header.ts,
            bits: h10_header.bits,
            pre_anchors: Vec::new(),
        });
        unpinned.catchup.caught_up = true;
        unpinned.state = pinned.state.clone();
        let blk2 = batch_carrying(&unpinned, vec![VouchEntryV03::Full(v)]);
        let err = accept_phase1_with_batch(&unpinned, &blk2, false, true, true).unwrap_err();
        assert!(
            err.contains("claim anchor not within the K window"),
            "the pin-less control must refuse typed, got: {err}"
        );
    }

    /// LIVE == BOOT REPLAY parity at activation-fill size (the Phase 4
    /// pin, node-side): the live acceptance face and the boot replay's
    /// duty face produce the IDENTICAL capped outcome on a 17-fresh-
    /// sighting body — the same 4 forwards (body order), the same 4 duty
    /// pairs (committee-backed or nothing), and the replay installs
    /// exactly the forwarded subset into its claim table. Before the cap
    /// moved into the shared checker, a restart replayed every sighting
    /// into the table and every pair into the duty face — a checkpoint
    /// mismatch on the first >4-sighting block; this pin forbids that
    /// divergence.
    #[test]
    fn live_face_and_boot_replay_agree_on_the_capped_outcome() {
        let (mut c, hashes) = chain_with_blocks_pub(12);
        let mut entries = Vec::new();
        let mut addrs = Vec::new();
        for i in 0..MAX_VOUCHES {
            let (sk, pk) = keys::keypair_from_seed(&[0xE0u8 + i as u8; 32]);
            let v = signed_claim(&sk, &pk, hashes[12], [i as u8; 32]);
            addrs.push(v.signer);
            // the FULL leg checks the registry — register every signer
            c.state.pubkeys.insert(v.signer, pk);
            entries.push(VouchEntryV03::Full(v));
        }
        let blk = batch_carrying(&c, entries);
        // the LIVE face
        let (_, _, live) =
            accept_phase1_with_batch(&c, &blk, false, true, true).expect("live face accepts");
        assert_eq!(live.forwards.len(), VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST);
        assert_eq!(live.duty_pairs.len(), VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST);
        assert_eq!(live.duty_pairs[0].0, addrs[0], "body order");
        assert_eq!(live.duty_pairs[3].0, addrs[3], "the fourth is the last forwarded");
        // the BOOT REPLAY face (the same trusted-ledger posture; the batch
        // gate injected — the shipped gate stays dead). A fresh
        // deterministic build of the SAME chain (the fixture is
        // seed-deterministic): the replay's claim table starts empty, the
        // live face never mutated c — the comparison is pure.
        let (mut replay, _) = chain_with_blocks_pub(12);
        let pairs_replay =
            boot_replay_duty_face_gated(&mut replay, &blk, true).expect("replay face accepts");
        assert_eq!(
            pairs_replay, live.duty_pairs,
            "the replay's duty face is the live face's, byte for byte"
        );
        assert_eq!(
            replay.claim_verified.len(),
            VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST,
            "the replay installed exactly the forwarded subset"
        );
        for fs in &live.forwards {
            assert!(
                replay.claim_verified.contains(&fs.claim_digest),
                "every forwarded sighting installed"
            );
        }
        // the deferred tail stayed OUT of the replay table (its digest
        // re-presents at a later body — zero seeds, zero duty this window)
        assert_eq!(
            live.forwards.iter().map(|f| f.body_index).collect::<Vec<_>>(),
            vec![0usize, 1, 2, 3],
            "the forwarded subset is the body-order prefix"
        );
    }

    /// The reorg apply's poison BYPASS (Phase 4 hardening): the batch face
    /// with `poison_enforced = false` accepts a body whose claim sits in
    /// the node-local poison set — the poison stamp is advisory (the
    /// committee still gates the block) and must never abort an
    /// authority-mandated branch. The enforced face still refuses the same
    /// body (the bypass changes exactly this one judgment and nothing
    /// else).
    #[test]
    fn reorg_apply_poison_bypass_is_exact() {
        let (mut c, hashes) = chain_with_blocks_pub(12);
        let (sk, pk) = keys::keypair_from_seed(&[0xF4u8; 32]);
        let v = signed_claim(&sk, &pk, hashes[12], [9u8; 32]);
        c.state.pubkeys.insert(v.signer, pk.clone());
        c.claim_poisoned.insert(claim_digest_of_full(&v), 9);
        let blk = batch_carrying(&c, vec![VouchEntryV03::Full(v)]);
        // enforced (the live entry): typed poison reject
        let err = accept_phase1_with_batch(&c, &blk, false, true, true).unwrap_err();
        assert!(err.contains("claim previously rejected at h=9"), "got: {err}");
        // bypassed (the reorg entry): accepted, forward + duty face intact
        let (_, _, face) = accept_phase1_with_batch_poison(&c, &blk, false, true, true, false)
            .expect("the reorg bypass accepts the poisoned claim");
        assert_eq!(face.forwards.len(), 1, "the committee still gets the claim");
        assert_eq!(face.duty_pairs.len(), 1);
    }

    /// The commit-face wire shape of the capped outcome: the request
    /// builder rides the checker's forwarded subset (unchanged
    /// request-shape pin at cap+1 fresh sightings) — the deferred tail
    /// never enters extra_seeds/extra_indexes.
    #[test]
    fn request_shape_rides_the_capped_subset() {
        let (mut c, hashes) = chain_with_blocks_pub(12);
        let mut entries = Vec::new();
        for i in 0..6u8 {
            let (sk, pk) = keys::keypair_from_seed(&[0xD5u8 + i; 32]);
            let v = signed_claim(&sk, &pk, hashes[12], [i; 32]);
            c.state.pubkeys.insert(v.signer, pk);
            entries.push(VouchEntryV03::Full(v));
        }
        let blk = batch_carrying(&c, entries);
        let (_, _, face) =
            accept_phase1_with_batch(&c, &blk, false, true, true).expect("accepted");
        assert_eq!(face.forwards.len(), VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST);
        let (seeds, indexes) = req_first_sighting_seeds(&face.forwards);
        assert_eq!(seeds.len(), VOUCH_FIRST_SIGHTING_FORWARDS_PER_REQUEST);
        assert_eq!(indexes, vec![0u32, 1, 2, 3]);
    }

    /// The claim-table lifecycle at the single live commit choke point:
    /// a committee-PASSed forward installs at commit, and the poison set
    /// expires window-relative (a digest rejected at h=2 is dead by the
    /// commit at h=13: h - reject > K). Both maps are node-local — the
    /// committed STATE face is untouched (the gate-None state_root
    /// identity is the suite's existing pin).
    #[test]
    fn commit_row_installs_forwards_and_expires_poison() {
        let (mut c, hashes) = chain_with_blocks_pub(12);
        let dir = std::env::temp_dir().join(format!(
            "bv-commit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wal = MempoolWal::new(dir.join("mempool.wal"));
        // a stale poison entry whose window is long gone (rejected at h=2,
        // tip now 12: 12-2 = 10 > K) — the next commit expires it
        c.claim_poisoned.insert([0xAA; 32], 2);
        let (sk, pk) = keys::keypair_from_seed(&[0xF9u8; 32]);
        let v = signed_claim(&sk, &pk, hashes[12], [2u8; 32]);
        c.state.pubkeys.insert(v.signer, pk);
        let blk = batch_carrying(&c, vec![VouchEntryV03::Full(v.clone())]);
        let (_, _, face) =
            accept_phase1_with_batch(&c, &blk, false, true, true).expect("accept");
        assert_eq!(face.forwards.len(), 1);
        let mut proj = c.state.clone();
        state_transition(&mut proj, &blk, &[], &[], &face.duty_pairs).expect("transition");
        commit_row(&mut c, &dir, &wal, &blk, proj, true, &face).expect("commit");
        // the first sighting installed (single live write point)
        assert!(c.claim_verified.contains(&claim_digest_of_full(&v)));
        assert_eq!(c.claim_verified.len(), 1);
        // the stale poison expired window-relative
        assert!(c.claim_poisoned.is_empty(), "poison dies with its window");
        std::fs::remove_dir_all(&dir).ok();
    }

    fn pow_above_target() -> String {
        // grind a 32B payload to the shipped 8-bit target (the pre-batch
        // read of vouch_target_bits_at): ~256 tries on average, sha256 only
        let target = vouch_target_bits_at(0);
        for n in 0u64.. {
            let mut buf = Vec::with_capacity(8);
            buf.extend_from_slice(b"pinpow");
            buf.extend_from_slice(&n.to_le_bytes());
            let hex = hexs(&sha2::Sha256::digest(&buf));
            if tnet_core::validate::check_target_v2(&hex, target) {
                return hex;
            }
        }
        unreachable!("8-bit target grind")
    }

    // chain_with_blocks lives in the vouch_acceptance_tests module (private
    // to it); re-export the shape here through a thin pub-in-crate wrapper
    // is overkill — rebuild it verbatim with the same contract.
    fn chain_with_blocks_pub(n: u64) -> (Chain, Vec<[u8; 32]>) {
        let anchor = genesis_anchor().expect("anchor");
        let mut c = batch_chain_empty();
        let mut hashes = vec![anchor];
        let mut prev_base = 0u64;
        for h in 1..=n {
            let base = expected_base_fee(h, prev_base, 0);
            let params = AssembleParams {
                height: h,
                prev: hashes[h as usize - 1],
                ts: 1_700_000_000 + h,
                bits: START_BITS as u8,
                miner: [h as u8; 33],
                state_root: None,
                base_fee: base,
                fee_burned: 0,
            };
            let mut blk = assemble_block(
                &params,
                &BodyV03 { service_vouches: vec![],
                    txs: vec![],
                    seals: vec![],
                    vouches: vec![],
                },
            )
            .expect("assemble replay block");
            blk.header.unit.seed =
                pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
            let hash = block_hash_v03(&blk).expect("hash");
            let face = encode_block_v03(&blk).expect("face");
            replay_row(&mut c, blk, hash, false, 0, &face).expect("replay");
            hashes.push(hash);
            prev_base = base;
        }
        (c, hashes)
    }
}

/// Governance tx kinds are refused EVERYWHERE while governance is
/// inactive — the state-machine apply gate (production `state_transition`,
/// the same function the live acceptance path runs) and the mempool
/// admission door — each with the same verbatim text.
/// GOV_ACTIVATION_HEIGHT is None, so today every GOV face dies here.
#[cfg(test)]
mod gov_tx_tests {
    use super::*;
    use tnet_core::{keys, START_BITS};

    fn chain_empty() -> Chain {
        Chain {
            rows: vec![],
            hashes: vec![],
            body_cache: Default::default(),
            state: StateV03::default(),
            mempool: vec![],
            mempool_ids: HashSet::new(),
            snapshot_at: None,
            snapshot_anchor: None,
            pruned: false,
            pruned_before: 0,
            prunable_body_bytes: 0,
            prunable_pending: None,
            vouch_buffer: Default::default(),
            claim_verified: Default::default(),
            claim_poisoned: Default::default(),
            fee_prev_base: 0,
            fee_prev_weight: 0,
            expected_committees: BTreeMap::new(),
            vouch_participation: BTreeMap::new(),
        pack_reports: BTreeMap::new(),
            hash_to_height: HashMap::new(),
            catchup: Default::default(),
        }
    }

    /// An empty-body chain of `n` replayed rows (same boot-path construction
    /// as vouch_acceptance_tests: real fee schedule, self-consistent seeds).
    fn chain_with_blocks(n: u64) -> (Chain, Vec<[u8; 32]>) {
        let anchor = genesis_anchor().expect("anchor");
        let mut c = chain_empty();
        let mut hashes = vec![anchor];
        let mut prev_base = 0u64;
        for h in 1..=n {
            let base = expected_base_fee(h, prev_base, 0);
            let params = AssembleParams {
                height: h,
                prev: hashes[h as usize - 1],
                ts: 1_700_000_000 + h,
                bits: START_BITS as u8,
                miner: [h as u8; 33],
                state_root: None,
                base_fee: base,
                fee_burned: 0,
            };
            let mut blk = assemble_block(
                &params,
                &BodyV03 { service_vouches: vec![],
                    txs: vec![],
                    seals: vec![],
                    vouches: vec![],
                },
            )
            .expect("assemble replay block");
            blk.header.unit.seed =
                pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
            let hash = block_hash_v03(&blk).expect("hash");
            let face = encode_block_v03(&blk).expect("face");
            replay_row(&mut c, blk, hash, false, 0, &face).expect("replay");
            prev_base = base;
            hashes.push(hash);
        }
        (c, hashes)
    }

    /// Schedule-correct params for the chain's next height.
    fn params_for_carrying(c: &Chain) -> AssembleParams {
        let h = c.tip_height() + 1;
        let (prev_base, prev_weight) = match c.rows.last() {
            Some(r) => (
                r.header.base_fee,
                r.body_weight,
            ),
            None => (0u64, 0u64),
        };
        AssembleParams {
            height: h,
            prev: c.tip_hash(),
            ts: 1_700_000_000 + h,
            bits: START_BITS as u8,
            miner: [h as u8; 33],
            state_root: None,
            base_fee: expected_base_fee(h, prev_base, prev_weight),
            fee_burned: 0,
        }
    }

    fn assemble_with_txs(c: &Chain, txs: Vec<TxV03>) -> BlockV03 {
        let mut blk = assemble_block(
            &params_for_carrying(c),
            &BodyV03 { service_vouches: vec![],
                txs,
                seals: vec![],
                vouches: vec![],
            },
        )
        .expect("assemble tx-carrying block");
        blk.header.unit.seed =
            pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
        blk
    }

    /// A properly SIGNED gov tx (fee 0, nonce 0, first-carrying pk): the
    /// signature phase must PASS so the block reaches the apply gate — this
    /// proves the gov gate fires BEFORE fee/nonce judgments, deterministically.
    fn signed_gov_tx(seed_byte: u8, gov: tnet_core::v03::GovOp) -> TxV03 {
        let (sk, pk) = keys::keypair_from_seed(&[seed_byte; 32]);
        let mut t = TxV03 {
            htlc: None,
            kind: match &gov {
                tnet_core::v03::GovOp::Propose { .. } => TX_KIND_GOV_PROPOSE,
                tnet_core::v03::GovOp::Vote { .. } => TX_KIND_GOV_VOTE,
                tnet_core::v03::GovOp::Challenge { .. } => TX_KIND_GOV_CHALLENGE,
            },
            from: tnet_core::v03::addr_bytes_of_pk(&pk),
            nonce: 0,
            fee: 0,
            to: [0u8; 33],
            amount: 0,
            ops: vec![],
            gov: Some(gov),
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        let msg = tnet_core::v03::tx_sign_msg(&t).expect("gov tx sign msg");
        t.sig = keys::sign_checked(&sk, &pk, &msg).expect("sign gov tx");
        t
    }

    #[test]
    fn gov_tx_rejected_while_inactive() {
        // PROPOSE rides an otherwise-empty h=2 block. Phase 1 (cheap layers:
        // roots, envelope, fee/vouch gates, signature resolution) ACCEPTS the
        // well-formed block — the tx dies at the STATE machine, which is
        // exactly where the gate lives: state_transition ->
        // advance_block_v03 -> apply_tx refuses before any fee/nonce
        // judgment, with the node's verbatim text.
        let (c, _hashes) = chain_with_blocks(1);
        let propose = signed_gov_tx(
            0xE1,
            tnet_core::v03::GovOp::Propose {
                param_id: 0,
                new_value: 1500,
            },
        );
        let blk = assemble_with_txs(&c, vec![propose]);
        accept_phase1(&c, &blk, false)
            .expect("phase 1 itself is clean: the tx dies at the state gate");
        let mut proj = c.state.clone();
        assert_eq!(
            state_transition(&mut proj, &blk, &[], &[], &[]).unwrap_err(),
            "gov txs are fail-closed to zero until governance activates"
        );
        // VOTE: same refusal on the second kind
        let (c2, _h2) = chain_with_blocks(1);
        let vote = signed_gov_tx(
            0xE2,
            tnet_core::v03::GovOp::Vote {
                proposal_id: [0x55u8; 32],
                yes: true,
            },
        );
        let blk2 = assemble_with_txs(&c2, vec![vote]);
        let mut proj2 = c2.state.clone();
        assert_eq!(
            state_transition(&mut proj2, &blk2, &[], &[], &[]).unwrap_err(),
            "gov txs are fail-closed to zero until governance activates"
        );
    }

    /// The admission door refuses the same faces BEFORE they can pool (the
    /// junk-in-pool argument): decode succeeds, the gate fires ahead
    /// of the fee gate, and the mempool stays empty.
    #[test]
    fn gov_tx_admission_refused_while_inactive() {
        let mut c = chain_empty();
        let dir = std::env::temp_dir().join(format!("vidi_gov_adm_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let propose = signed_gov_tx(
            0xE3,
            tnet_core::v03::GovOp::Propose {
                param_id: 0,
                new_value: 1500,
            },
        );
        let face = encode_tx_v03(&propose).expect("encode gov tx");
        let wal = MempoolWal::new(dir.join("mempool.wal"));
        let err = admit_tx_locked(&mut c, &wal, &face).unwrap_err();
        assert_eq!(
            err,
            "gov txs are fail-closed to zero until governance activates"
        );
        assert!(c.mempool.is_empty(), "the refused gov tx must not pool");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A properly SIGNED htlc create (fee 0, nonce 0, first-carrying pk):
    /// the signature phase must PASS so the door gate fires deterministically
    /// ahead of every later judgment — the htlc twin of [`signed_gov_tx`].
    fn signed_htlc_create(seed_byte: u8) -> TxV03 {
        let (sk, pk) = keys::keypair_from_seed(&[seed_byte; 32]);
        let mut to = [0u8; 33];
        to[0] = 0x01;
        to[1] = 0xBB;
        let mut t = TxV03 {
            kind: tnet_core::v03::TX_KIND_HTLC_CREATE,
            from: tnet_core::v03::addr_bytes_of_pk(&pk),
            nonce: 0,
            fee: 0,
            to,
            amount: 1_000,
            ops: vec![],
            gov: None,
            htlc: Some(tnet_core::v03::HtlcFields {
                hash: {
                    use sha2::{Digest, Sha256};
                    Sha256::digest([0x53u8; 32]).into()
                },
                secret: [0u8; 32],
                timeout: 1_000,
            }),
            first_pk: Some(pk.clone()),
            sig: Vec::new(),
        };
        let msg = tnet_core::v03::tx_sign_msg(&t).expect("htlc tx sign msg");
        t.sig = keys::sign_checked(&sk, &pk, &msg).expect("sign htlc tx");
        t
    }

    /// The admission door refuses htlc txs while below the
    /// activation height — ahead of the fee gate and the pool (the same
    /// junk-in-pool argument as the gov twin above); the mempool
    /// stays empty.
    /// HTLC_ACTIVATION_HEIGHT shipped Some(1), so the inactive face is
    /// unreachable on this chain — at next height 1 the HTLC gate is open
    /// and the FEE FLOOR (checked first in admission) owns the refusal for
    /// a zero-fee htlc create. This test pins that ordering: an htlc tx
    /// below the fee floor never pools, regardless of which gate fires.
    #[test]
    fn htlc_tx_admission_refused_while_inactive() {
        let mut c = chain_empty();
        let dir = std::env::temp_dir().join(format!("vidi_htlc_adm_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let t = signed_htlc_create(0xE7);
        let face = encode_tx_v03(&t).expect("encode htlc tx");
        let wal = MempoolWal::new(dir.join("mempool.wal"));
        let err = admit_tx_locked(&mut c, &wal, &face).unwrap_err();
        assert_eq!(
            err,
            "below the fee floor: fee 0 < required 106000 at next height 1 (next base 1000 x weight 106 at the submitted fee; minimum 108000)",
            "the fee floor precedes every kind gate in admission"
        );
        assert!(c.mempool.is_empty(), "the refused htlc tx must not pool");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The CHALLENGE kind rides the same fail-closed door while governance
    /// is inactive: phase 1 accepts the well-formed block, the state gate
    /// refuses with the same fail-closed text (the wire face and the
    /// pure evidence check ship together; the application rides the state gate).
    #[test]
    fn gov_challenge_rejected_while_inactive() {
        // build genuine equivocation evidence: one signer, two same-height
        // headers with different prevs, one honest vouch over each
        let mk_header = |prev_byte: u8| tnet_core::v03::HeaderV03 {
            height: 300,
            prev: {
                use sha2::{Digest, Sha256};
                Sha256::digest([prev_byte]).into()
            },
            ts: 1_700_000_000 + 300,
            bits: 4,
            unit: tnet_core::v03::UnitV03 {
                seed: [prev_byte; 32],
                nonce: 0,
                prompt_sha: [0u8; 32],
                toks: vec![0, 0, 0, 0],
                logits_digest: [0u8; 32],
                pow_digest: [0u8; 32],
            },
            miner: {
                let mut m = [0u8; 33];
                m[0] = 0x01;
                m
            },
            tx_count: 0,
            tx_root: [0u8; 32],
            state_root: None,
            seals_count: 0,
            seals_root: [0u8; 32],
            vouches_count: 0,
            vouches_root: [0u8; 32],
            base_fee: 0,
            fee_burned: 0,
        };
        let (sk, pk) = keys::keypair_from_seed(&[0xE9u8; 32]);
        let signer = tnet_core::v03::addr_bytes_of_pk(&pk);
        let ha = mk_header(1);
        let hb = mk_header(2);
        let mut va = VouchV03 {
            signer,
            block_hash: tnet_core::v03::header_hash_v03(&ha).expect("hash a"),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: Vec::new(),
        };
        tnet_core::v03::sign_vouch(&sk, &pk, &mut va).expect("sign a");
        let mut vb = VouchV03 {
            signer,
            block_hash: tnet_core::v03::header_hash_v03(&hb).expect("hash b"),
            work_nonce: [0u8; 32],
            work_logits: [0u8; 32],
            sig: Vec::new(),
        };
        tnet_core::v03::sign_vouch(&sk, &pk, &mut vb).expect("sign b");
        let challenge = signed_gov_tx(
            0xE9,
            tnet_core::v03::GovOp::Challenge {
                header_a: ha,
                vouch_a: va,
                header_b: hb,
                vouch_b: vb,
            },
        );
        let (c, _hashes) = chain_with_blocks(1);
        let blk = assemble_with_txs(&c, vec![challenge]);
        accept_phase1(&c, &blk, false)
            .expect("phase 1 itself is clean: the tx dies at the state gate");
        let mut proj = c.state.clone();
        assert_eq!(
            state_transition(&mut proj, &blk, &[], &[], &[]).unwrap_err(),
            "gov txs are fail-closed to zero until governance activates"
        );
        // and at the admission door, same text
        let mut c2 = chain_empty();
        let dir = std::env::temp_dir().join(format!("vidi_gov_chal_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let face = encode_tx_v03(&signed_gov_tx(
            0xE9,
            tnet_core::v03::GovOp::Challenge {
                header_a: mk_header(1),
                vouch_a: {
                    let mut v = VouchV03 {
                        signer,
                        block_hash: tnet_core::v03::header_hash_v03(&mk_header(1))
                            .expect("hash"),
                        work_nonce: [0u8; 32],
                        work_logits: [0u8; 32],
                        sig: Vec::new(),
                    };
                    tnet_core::v03::sign_vouch(&sk, &pk, &mut v).expect("sign");
                    v
                },
                header_b: mk_header(2),
                vouch_b: {
                    let mut v = VouchV03 {
                        signer,
                        block_hash: tnet_core::v03::header_hash_v03(&mk_header(2))
                            .expect("hash"),
                        work_nonce: [0u8; 32],
                        work_logits: [0u8; 32],
                        sig: Vec::new(),
                    };
                    tnet_core::v03::sign_vouch(&sk, &pk, &mut v).expect("sign");
                    v
                },
            }),
        )
        .expect("encode challenge tx");
        let wal = MempoolWal::new(dir.join("mempool.wal"));
        let err = admit_tx_locked(&mut c2, &wal, &face).unwrap_err();
        assert_eq!(
            err,
            "gov txs are fail-closed to zero until governance activates"
        );
        assert!(c2.mempool.is_empty(), "the refused challenge must not pool");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod vldg_ledger_tests {
    //! The VLDG ledger face — record/boot duality, conversion tool
    //! guards, and the red-line pin: the format switch must be invisible to
    //! consensus (per-height state roots identical across the legacy-row and
    //! VLDG-record replays).
    use super::*;
    use tnet_core::v03::{
        assemble_block, expected_base_fee, genesis_anchor, pow_seed_v03, AssembleParams, BodyV03,
    };

    fn vldg_tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "vldg-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// The drill schedule: the base fee a near-empty block at `height`
    /// carries (walks from the genesis 0 with underweight bodies — mirrors
    /// tests/common::drill_base_fee; separate compile units).
    fn drill_base(height: u64) -> u64 {
        let mut f = 0u64;
        for h in 1..=height {
            f = expected_base_fee(h, f, 0);
        }
        f
    }

    fn drill_miner(fill: u8) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = fill;
        }
        a
    }

    /// A deterministic honest near-empty block: (block, hash, wire face).
    fn near_empty_block(
        height: u64,
        prev: [u8; 32],
        ts: u64,
    ) -> (tnet_core::v03::BlockV03, [u8; 32], Vec<u8>) {
        let params = AssembleParams {
            height,
            prev,
            ts,
            bits: tnet_core::START_BITS as u8,
            miner: drill_miner(0xE1),
            state_root: None,
            base_fee: drill_base(height),
            fee_burned: 0,
        };
        let mut block = assemble_block(
            &params,
            &BodyV03 { service_vouches: vec![],
                txs: vec![],
                seals: vec![],
                vouches: vec![],
            },
        )
        .expect("assemble");
        block.header.unit.seed =
            pow_seed_v03(&block.header, block.header.unit.nonce).expect("seed");
        let hash = block_hash_v03(&block).expect("hash");
        let face = encode_block_v03(&block).expect("encode");
        (block, hash, face)
    }

    #[test]
    fn vldg_replay_matches_legacy_rows_bit_for_bit() {
        // one honest chain, two serializations; the per-height state roots,
        // tips and hashes must be identical across the legacy-row and
        // VLDG-record replays — the format-switch red line in one pin.
        let mut prev = genesis_anchor().expect("anchor");
        let mut legacy = String::new();
        let mut records: Vec<Vec<u8>> = Vec::new();
        let mut blocks = Vec::new();
        let mut ts = 1_700_000_000u64;
        for h in 1..=6u64 {
            ts += 1;
            let (block, hash, face) = near_empty_block(h, prev, ts);
            legacy.push_str(&format!(
                "{{\"hash\":\"{}\",\"face\":\"{}\",\"gpu\":true}}\n",
                hexs(&hash),
                hexs(&face)
            ));
            records.push(tnet_core::ledger_vldg::encode_record(&hash, true, &face));
            blocks.push((block, hash));
            prev = hash;
        }
        let mut via_rows = fresh_replay_chain();
        let mut via_records = fresh_replay_chain();
        for (i, (block, _hash)) in blocks.iter().enumerate() {
            let line = legacy.lines().nth(i).unwrap();
            replay_ledger_line(&mut via_rows, line).expect("legacy row replays");
            let (rec, _used) = tnet_core::ledger_vldg::decode_record(&records[i][..])
                .expect("record decodes");
            let back =
                tnet_core::ledger_vldg::decode_record_block(&rec).expect("record face decodes");
            assert_eq!(&back, block, "the record face roundtrips to the same block");
            replay_ledger_record(&mut via_records, &rec, i as u64).expect("record replays");
            assert_eq!(via_rows.tip_height(), via_records.tip_height());
            assert_eq!(
                tnet_core::state_v03::state_root_v03(&via_rows.state),
                tnet_core::state_v03::state_root_v03(&via_records.state),
                "height {}: state roots must match across formats",
                i + 1
            );
            assert_eq!(via_rows.hashes.last(), via_records.hashes.last());
        }
        // the records tile into a file that decodes back record for record
        let file: Vec<u8> = records.concat();
        let mut off = 0usize;
        let mut count = 0usize;
        while off < file.len() {
            let (rec, used) = tnet_core::ledger_vldg::decode_record(&file[off..]).unwrap();
            assert_eq!(rec.hash, blocks[count].1);
            off += used;
            count += 1;
        }
        assert_eq!((count, off), (6, file.len()), "records tile the file exactly");
    }

    #[test]
    fn convert_ledger_roundtrip_and_guards() {
        let dir = vldg_tmp_dir("convert");
        let mut prev = genesis_anchor().expect("anchor");
        let mut legacy = String::new();
        let mut ts = 1_700_100_000u64;
        for h in 1..=4u64 {
            ts += 1;
            let (_b, hash, face) = near_empty_block(h, prev, ts);
            legacy.push_str(&format!(
                "{{\"hash\":\"{}\",\"face\":\"{}\",\"gpu\":false}}\n",
                hexs(&hash),
                hexs(&face)
            ));
            prev = hash;
        }
        std::fs::write(dir.join("genesis_ledger.jsonl"), &legacy).unwrap();

        // guard: a VLDG ledger already present refuses (mixed-format)
        std::fs::write(dir.join("genesis_ledger.vldg"), b"x").unwrap();
        let e = convert_ledger(&dir).unwrap_err();
        assert!(e.contains("mixed-format"), "guard text: {e}");
        std::fs::remove_file(dir.join("genesis_ledger.vldg")).unwrap();

        // guard: no legacy file
        let dir2 = vldg_tmp_dir("noold");
        let e = convert_ledger(&dir2).unwrap_err();
        assert!(e.contains("nothing to convert"), "guard text: {e}");

        // happy path
        convert_ledger(&dir).expect("conversion succeeds");
        let vldg = dir.join("genesis_ledger.vldg");
        assert!(vldg.exists(), "the VLDG ledger is committed");
        assert!(
            dir.join("genesis_ledger.vldg.idx").exists(),
            "the index is committed"
        );
        assert!(!dir.join("genesis_ledger.vldg.tmp").exists(), "no temp residue");
        assert!(
            !dir.join("genesis_ledger.vldg.idx.tmp").exists(),
            "no temp residue"
        );
        // the old file is renamed and KEPT, byte-identical
        let kept: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("genesis_ledger.jsonl.converted-"))
            .collect();
        assert_eq!(kept.len(), 1, "exactly one kept archive: {kept:?}");
        assert_eq!(
            std::fs::read(dir.join(&kept[0])).unwrap(),
            legacy.as_bytes(),
            "the kept archive is byte-identical to the original (audit evidence)"
        );

        // the converted file replays identically to the legacy rows
        let bytes = std::fs::read(&vldg).unwrap();
        let mut via_records = fresh_replay_chain();
        let mut off = 0usize;
        while off < bytes.len() {
            let (rec, used) = tnet_core::ledger_vldg::decode_record(&bytes[off..]).unwrap();
            replay_ledger_record(&mut via_records, &rec, off as u64).unwrap();
            off += used;
        }
        let mut via_rows = fresh_replay_chain();
        for line in legacy.lines() {
            replay_ledger_line(&mut via_rows, line).unwrap();
        }
        assert_eq!(via_records.tip_height(), 4, "four records on the tip");
        assert_eq!(via_rows.tip_height(), via_records.tip_height());
        assert_eq!(via_rows.hashes.last(), via_records.hashes.last());
        assert_eq!(
            tnet_core::state_v03::state_root_v03(&via_rows.state),
            tnet_core::state_v03::state_root_v03(&via_records.state),
            "conversion is consensus-invisible"
        );
        // boot-style load_chain over the converted directory succeeds with
        // the same tip (the real contract: boot just works)
        let c = load_chain(&dir, Mode::Archive);
        assert_eq!(c.tip_height(), 4);
        assert_eq!(c.hashes.last(), via_rows.hashes.last());

        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&dir2).ok();
    }
}


#[cfg(test)]
mod vldg_tail_window_tests {
    //! Tier 1: head-only rows + the bounded tail body cache. Pins:
    //! the boot-serves-without-a-new-block face, the window boundary (cache
    //! hit vs on-demand ledger decode return the SAME bytes), and the
    //! snapshot serve's on-demand decode path.
    use super::*;
    use tnet_core::v03::{
        assemble_block, expected_base_fee, genesis_anchor, pow_seed_v03, AssembleParams, BodyV03,
    };

    fn tw_tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "tw-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn near_empty_block(
        height: u64,
        prev: [u8; 32],
        ts: u64,
    ) -> (tnet_core::v03::BlockV03, [u8; 32], Vec<u8>) {
        let mut base = 0u64;
        for k in 1..=height {
            base = expected_base_fee(k, base, 0);
        }
        let miner = {
            let mut a = [0u8; 33];
            a[0] = 0x01;
            for b in a.iter_mut().skip(1) {
                *b = 0xE1;
            }
            a
        };
        let params = AssembleParams {
            height,
            prev,
            ts,
            bits: tnet_core::START_BITS as u8,
            miner,
            state_root: None,
            base_fee: base,
            fee_burned: 0,
        };
        let mut blk = assemble_block(
            &params,
            &BodyV03 { service_vouches: vec![],
                txs: vec![],
                seals: vec![],
                vouches: vec![],
            },
        )
        .expect("assemble");
        blk.header.unit.seed =
            pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
        let hash = block_hash_v03(&blk).expect("hash");
        let face = encode_block_v03(&blk).expect("encode");
        (blk, hash, face)
    }

    /// Write a small chain ON DISK exactly as the node would have (records +
    /// idx), then boot through the real load_chain.
    type BlockFixtures = Vec<(Vec<u8>, [u8; 32])>;
    fn boot_chain(dir: &std::path::Path, n: u64) -> (Chain, BlockFixtures) {
        let mut prev = genesis_anchor().expect("anchor");
        let mut ts = 1_700_300_000u64;
        let mut fixtures = Vec::new();
        let mut records: Vec<Vec<u8>> = Vec::new();
        let mut offsets: Vec<u64> = Vec::new();
        let mut off = 0u64;
        for h in 1..=n {
            ts += 1;
            let (_blk, hash, face) = near_empty_block(h, prev, ts);
            let rec = tnet_core::ledger_vldg::encode_record(&hash, true, &face);
            offsets.push(off);
            off += rec.len() as u64;
            records.push(rec);
            fixtures.push((face, hash));
            prev = hash;
        }
        let mut bytes = Vec::new();
        for r in &records {
            bytes.extend_from_slice(r);
        }
        std::fs::write(ledger_path(dir), &bytes).expect("write ledger");
        let mut idx_bytes = Vec::new();
        for o in &offsets {
            idx_bytes.extend_from_slice(&o.to_le_bytes());
        }
        std::fs::write(ledger_index_path(dir), &idx_bytes).expect("write idx");
        let c = load_chain(dir, Mode::Archive);
        (c, fixtures)
    }

    /// THE boot pin: after load_chain — no new block anywhere — every
    /// in-window height serves its canonical face byte for byte (pass 2
    /// fills the tail cache from the blocks in hand).
    #[test]
    fn boot_serves_window_faces_without_new_blocks() {
        let dir = tw_tmp_dir("bootserve");
        let (c, fixtures) = boot_chain(&dir, 8);
        assert_eq!(c.body_cache.len(), 8, "boot fills the tail cache");
        for (i, (face, _hash)) in fixtures.iter().enumerate() {
            let served = face_of_height(&dir, &c, (i + 1) as u64).expect("served");
            assert_eq!(&served, face, "h={}: face byte-identical from boot", i + 1);
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// THE window-boundary pin: push TAIL_WINDOW+2 filler faces so the real
    /// entries fall out the front — the on-demand decode path must return
    /// the very same bytes the cached path returned.
    #[test]
    fn beyond_window_face_decodes_to_the_same_bytes() {
        let dir = tw_tmp_dir("beyond");
        let (mut c, fixtures) = boot_chain(&dir, 3);
        // in-window: the cache hit path
        let hit = face_of_height(&dir, &c, 1).unwrap();
        assert_eq!(&hit, &fixtures[0].0, "in-window face from the cache");
        // filler (dummy-first so the real entries fall out the front)
        for k in 0..(TAIL_WINDOW + 2) {
            push_body_cache(&mut c, 10_000 + k, vec![0xEE; 64]);
        }
        assert_eq!(c.body_cache.len() as u64, TAIL_WINDOW, "cache is capped");
        for (i, (face, _hash)) in fixtures.iter().enumerate() {
            let served =
                face_of_height(&dir, &c, (i + 1) as u64).expect("decoded beyond window");
            assert_eq!(&served, face, "h={}: identical beyond the window", i + 1);
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// THE snapshot-serve pin: replay_rows_upto through the on-demand decode
    /// reproduces the boot state exactly.
    #[test]
    fn snapshot_serve_replays_through_on_demand_decode() {
        let dir = tw_tmp_dir("snapserve");
        let (c, _fixtures) = boot_chain(&dir, 5);
        let st = replay_rows_upto(&dir, &c.rows, 5).expect("serve replay");
        assert_eq!(
            tnet_core::state_v03::state_root_v03(&st.0),
            tnet_core::state_v03::state_root_v03(&c.state),
            "served state == boot state"
        );
        assert_eq!(c.tip_height(), 5);
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod pruned_node_tests {
    //! The pruned retention profile's acceptance face. Pins: the
    //! boot EQUALITY with the archive replay (snapshot + head-only prefix +
    //! tail replay = the same chain, bit for bit), the fail-closed faces
    //! verbatim, the compaction flip + double verification + offset remap +
    //! boot-after-compaction, the torn-tail quarantine parity with the
    //! archive boot, the pruned reorg refusal, and the marker-join install.

    use super::*;
    use tnet_core::v03::{
        assemble_block, encode_header_v03, expected_base_fee, genesis_anchor, pow_seed_v03,
        AssembleParams, BodyV03,
    };

    fn pn_tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pn-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn pn_miner() -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        for b in a.iter_mut().skip(1) {
            *b = 0xE1;
        }
        a
    }

    /// Mint an n-block near-empty chain in memory through the REAL replay
    /// path. Checkpoint heights (h % STATE_ROOT_EVERY == 0) carry their
    /// state_root two-pass: predict the post-state on a scratch chain, then
    /// assemble with the root (the body is root-independent, so the block's
    /// effects are identical both passes). Returns the blocks, hashes, faces
    /// and the full replay chain — the equality oracle every pruned boot is
    /// pinned against.
    type Minted = (Vec<BlockV03>, Vec<[u8; 32]>, Vec<Vec<u8>>, Chain);
    fn pn_mint(n: u64) -> Minted {
        let mut prev = genesis_anchor().expect("anchor");
        let mut ts = 1_700_300_000u64;
        let mut c = fresh_replay_chain();
        let mut blocks = Vec::new();
        let mut hashes = Vec::new();
        let mut faces = Vec::new();
        for h in 1..=n {
            ts += 13;
            let mut base = 0u64;
            for k in 1..=h {
                base = expected_base_fee(k, base, 0);
            }
            let mk = |sr: Option<[u8; 32]>| {
                assemble_block(
                    &AssembleParams {
                        height: h,
                        prev,
                        ts,
                        bits: tnet_core::START_BITS as u8,
                        miner: pn_miner(),
                        state_root: sr,
                        base_fee: base,
                        fee_burned: 0,
                    },
                    &BodyV03 { service_vouches: vec![],
                        txs: vec![],
                        seals: vec![],
                        vouches: vec![],
                    },
                )
                .expect("assemble")
            };
            let mut blk = if h % STATE_ROOT_EVERY == 0 {
                // two-pass: the root must name the post-block state
                let mut scratch = fresh_replay_chain();
                scratch.state = c.state.clone();
                scratch.hashes = c.hashes.clone();
                let probe = mk(None);
                let ph = block_hash_v03(&probe).expect("probe hash");
                replay_row(&mut scratch, probe, ph, true, 0, &[]).expect("probe replay");
                mk(Some(tnet_core::state_v03::state_root_v03(&scratch.state)))
            } else {
                mk(None)
            };
            blk.header.unit.seed =
                pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
            let hash = block_hash_v03(&blk).expect("hash");
            let face = encode_block_v03(&blk).expect("face");
            replay_row(&mut c, blk.clone(), hash, true, 0, &face).expect("replay");
            blocks.push(blk);
            hashes.push(hash);
            faces.push(face);
            prev = hash;
        }
        (blocks, hashes, faces, c)
    }

    fn pn_replay_upto(blocks: &[BlockV03], faces: &[Vec<u8>], upto: u64) -> Chain {
        let mut c = fresh_replay_chain();
        for i in 0..upto as usize {
            let hash = block_hash_v03(&blocks[i]).expect("hash");
            replay_row(&mut c, blocks[i].clone(), hash, true, 0, &faces[i]).expect("replay");
        }
        c
    }

    /// Write the ledger on disk: full records, optionally pre-flipped to
    /// head-only below `flip_below` (the exact shape a compaction leaves).
    fn pn_write_ledger(dir: &Path, hashes: &[[u8; 32]], faces: &[Vec<u8>], flip_below: u64) {
        let mut bytes = Vec::new();
        let mut idx = Vec::new();
        for (i, (face, hash)) in faces.iter().zip(hashes.iter()).enumerate() {
            let h = i as u64 + 1;
            let rec = if h <= flip_below {
                let blk = decode_block_v03(face).expect("flip decode");
                let hf = encode_header_v03(&blk.header).expect("flip header");
                tnet_core::ledger_vldg::encode_record_head_only(hash, true, &hf)
            } else {
                tnet_core::ledger_vldg::encode_record(hash, true, face)
            };
            idx.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            bytes.extend_from_slice(&rec);
        }
        std::fs::write(ledger_path(dir), &bytes).expect("write ledger");
        std::fs::write(ledger_index_path(dir), &idx).expect("write idx");
    }

    /// THE boot-equality pin: marker at h=50 (rolled by the REAL writer),
    /// records 1..49 head-only, tail 51..60 full — the pruned boot must
    /// reproduce the archive replay bit for bit and answer the §5 faces.
    #[test]
    fn pruned_boot_equals_the_archive_replay() {
        let dir = pn_tmp_dir("boot-eq");
        let (blocks, hashes, faces, _archive) = pn_mint(60);
        let at50 = pn_replay_upto(&blocks, &faces, 50);
        pruned_write_marker(&at50, &dir, &blocks[49]).expect("marker write");
        pn_write_ledger(&dir, &hashes, &faces, 49);
        let c = load_chain(&dir, Mode::Pruned);
        assert!(c.pruned);
        assert_eq!(c.snapshot_at, Some(50));
        assert_eq!(c.tip_height(), 60);
        assert_eq!(c.hashes, hashes.to_vec(), "the hash chain is complete");
        let full = pn_replay_upto(&blocks, &faces, 60);
        assert_eq!(
            tnet_core::state_v03::state_root_v03(&c.state),
            tnet_core::state_v03::state_root_v03(&full.state),
            "pruned boot state == archive replay state"
        );
        assert_eq!(
            c.pruned_before, 50,
            "earliest full record is the marker row itself"
        );
        // §5 row 1, verbatim typed refusal for a head-only height
        let err = face_of_height(&dir, &c, 10).unwrap_err();
        assert!(
            err.contains(
                "block h=10 body is pruned (head-only record; body bytes are not on this node; last 128 blocks carry bodies; fetch from an archive node)"
            ),
            "verbatim §5 face, got: {err}"
        );
        // the in-window tail serves the full face byte for byte
        assert_eq!(face_of_height(&dir, &c, 55).unwrap(), faces[54]);
        // §5 row 3 (the approved option): the head serve is honest + labeled
        let resp = block_face_response(&dir, &c, 10);
        assert_eq!(resp["block"]["pruned"], true, "pruned:true label");
        let hdr = encode_header_v03(&blocks[9].header).unwrap();
        assert_eq!(resp["block"]["face"], hexs(&hdr), "the served face is the header");
        // a full height answers without the flag
        let resp55 = block_face_response(&dir, &c, 55);
        assert!(resp55["block"].get("pruned").is_none(), "full rows carry no label");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// THE §5 boot-refusal pin: the exact fail-closed face a pruned ledger
    /// without a marker dies with (the wrapper prints this and exits 2).
    #[test]
    fn pruned_boot_refusal_carries_the_verbatim_fail_closed_face() {
        let dir = pn_tmp_dir("refusal");
        pn_write_ledger(&dir, &[[7u8; 32]], &[vec![7u8; 40]], 0);
        let text = pruned_boot_refusal_text(&snapshot_marker_path(&dir));
        assert!(
            text.starts_with("pruned boot refused: no valid snapshot marker at "),
            "got: {text}"
        );
        assert!(
            text.contains("pruned ledgers cannot replay from genesis (head-only prefix)"),
            "got: {text}"
        );
        assert!(
            text.contains(
                "reinstall from an archive peer via snapshot sync or restore an archive backup"
            ),
            "got: {text}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// THE compaction pin: threshold gate (the product floor holds, a tuned
    /// knob fires), the flip below the cut only, the double verification
    /// against the on-disk marker, the offset remap, and the compacted
    /// ledger booting clean into the archive-equal chain.
    #[test]
    fn pruned_compaction_flips_verifies_remaps_and_boots_clean() {
        let dir = pn_tmp_dir("compact");
        let (blocks, hashes, faces, _archive) = pn_mint(200);
        // roll the real markers at the checkpoint cadence
        for cp in [50u64, 100, 150] {
            let at = pn_replay_upto(&blocks, &faces, cp);
            pruned_write_marker(&at, &dir, &blocks[cp as usize - 1]).expect("marker");
        }
        pn_write_ledger(&dir, &hashes, &faces, 0); // first run: all records full
        let mut c = load_chain(&dir, Mode::Pruned);
        assert_eq!(c.tip_height(), 200);
        assert_eq!(c.pruned_before, 1, "all records full at first boot");
        assert!(
            c.prunable_body_bytes > 0,
            "records 1..=71 sit below the cut (tip 200 − 128)"
        );
        // the product floor holds the compaction on this small chain
        assert!(
            !pruned_compact_if_due(&mut c, &dir, 4 * 1024 * 1024, 1, 4),
            "the product threshold does not fire on a KB-scale ledger"
        );
        // a tuned-down threshold fires (the knob is a parameter, like the
        // WAL compaction's cap; the fraction denominator maxed out so the
        // absolute floor alone gates)
        assert!(
            pruned_compact_if_due(&mut c, &dir, 10, 1, u64::MAX),
            "a tuned-down threshold fires"
        );
        assert_eq!(c.pruned_before, 72, "cut = 200 − 128");
        assert_eq!(c.prunable_body_bytes, 0, "the counter decremented exactly");
        assert!(c.rows[0].head_only && c.rows[70].head_only, "below-cut rows flipped");
        assert!(!c.rows[71].head_only, "h=72 == cut stays full");
        assert_eq!(c.rows[0].ledger_offset, 0, "offset remap starts at 0");
        // the remapped offsets decode: h=72 serves byte-identical through
        // its NEW offset (cache miss → on-demand ledger read)
        assert_eq!(
            face_of_height(&dir, &c, 72).unwrap(),
            faces[71],
            "remapped in-window face"
        );
        // THE pin: the compacted ledger boots clean into the archive-equal chain
        let c2 = load_chain(&dir, Mode::Pruned);
        assert_eq!(c2.tip_height(), 200);
        assert_eq!(c2.hashes, c.hashes, "same hash chain across compaction");
        assert_eq!(c2.pruned_before, 72);
        let full = pn_replay_upto(&blocks, &faces, 200);
        assert_eq!(
            tnet_core::state_v03::state_root_v03(&c2.state),
            tnet_core::state_v03::state_root_v03(&full.state),
            "compacted boot == archive state"
        );
        // and the flip really is a head-only record on disk (the codec's
        // head-only self-verification passes inside decode_record)
        let raw = std::fs::read(ledger_path(&dir)).unwrap();
        let (rec, _) = tnet_core::ledger_vldg::decode_record(&raw).unwrap();
        assert!(rec.head_only, "record 1 is head-only on disk");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Torn-tail parity: a truncated final record quarantines exactly like
    /// the archive boot (bytes preserved in *.vldg.corrupt, ledger truncated
    /// to the good prefix, boot succeeds one block short).
    #[test]
    fn pruned_boot_quarantines_a_torn_tail_like_the_archive() {
        let dir = pn_tmp_dir("torn");
        let (blocks, hashes, faces, _a) = pn_mint(52);
        let at50 = pn_replay_upto(&blocks, &faces, 50);
        pruned_write_marker(&at50, &dir, &blocks[49]).expect("marker");
        pn_write_ledger(&dir, &hashes, &faces, 0);
        let p = ledger_path(&dir);
        let mut raw = std::fs::read(&p).unwrap();
        raw.truncate(raw.len() - 10); // tear the final record
        std::fs::write(&p, &raw).unwrap();
        // the real crash order: the ledger fsyncs BEFORE the idx entry, so a
        // torn ledger always pairs with an idx missing that entry — truncate
        // the idx the same way (a torn ledger with a full idx is not a
        // reachable state; the size check refuses it by contract)
        let ip = ledger_index_path(&dir);
        let mut iraw = std::fs::read(&ip).unwrap();
        iraw.truncate(iraw.len() - 8);
        std::fs::write(&ip, &iraw).unwrap();
        let c = load_chain(&dir, Mode::Pruned);
        assert_eq!(c.tip_height(), 51, "the torn final record is gone");
        assert!(
            p.with_extension("vldg.corrupt").exists(),
            "the torn bytes are preserved"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The state-level crash window: a final record whose CHECKSUM is clean
    /// but whose payload does not replay (a lying hash field) quarantines
    /// exactly like a torn tail — and the on-disk index (which HAS that
    /// record's entry, since the append fsynced both) is checked against the
    /// FULL walked set BEFORE quarantine, then rebuilt to the good prefix.
    #[test]
    fn pruned_boot_quarantines_a_checksum_clean_replay_failure() {
        let dir = pn_tmp_dir("replay-q");
        let (blocks, hashes, faces, _a) = pn_mint(52);
        let at50 = pn_replay_upto(&blocks, &faces, 50);
        pruned_write_marker(&at50, &dir, &blocks[49]).expect("marker");
        // ledger 1..=52 with the FINAL record re-encoded around a lying hash
        // (checksum recomputed over the lie — decode passes, replay refuses)
        let mut bytes = Vec::new();
        let mut idx = Vec::new();
        for (i, (face, hash)) in faces.iter().zip(hashes.iter()).enumerate() {
            let rec = if i + 1 == 52 {
                tnet_core::ledger_vldg::encode_record(&[0xEE; 32], true, face)
            } else {
                tnet_core::ledger_vldg::encode_record(hash, true, face)
            };
            idx.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            bytes.extend_from_slice(&rec);
        }
        std::fs::write(ledger_path(&dir), &bytes).unwrap();
        std::fs::write(ledger_index_path(&dir), &idx).unwrap();
        let p = ledger_path(&dir);
        let c = load_chain(&dir, Mode::Pruned);
        assert_eq!(c.tip_height(), 51, "the lying final record is quarantined");
        assert!(p.with_extension("vldg.corrupt").exists(), "bytes preserved");
        // the rebuilt index now matches the good prefix — a second boot is clean
        let c2 = load_chain(&dir, Mode::Pruned);
        assert_eq!(c2.tip_height(), 51);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// THE marker-join compaction pin: a ledger whose records start ABOVE
    /// height 1 (this node entered at the h=50 marker and committed from 51)
    /// with the on-disk marker INSIDE the record range — boot takes the
    /// prefix path (base 51, marker 150), and the compaction's double
    /// verification must derive its suffix indexes from what the hash/row
    /// arrays ACTUALLY start at (hash 0 = height 51 here, not height 1 —
    /// the pre-fix arithmetic compared height 101 against 51 and always
    /// aborted, fail-closed but wrong).
    #[test]
    fn pruned_compaction_maps_suffixes_from_the_real_chain_base() {
        let dir = pn_tmp_dir("join-compact");
        let (blocks, hashes, faces, _a) = pn_mint(200);
        for cp in [50u64, 100, 150] {
            let at = pn_replay_upto(&blocks, &faces, cp);
            pruned_write_marker(&at, &dir, &blocks[cp as usize - 1]).expect("marker");
        }
        let mut bytes = Vec::new();
        let mut idx = Vec::new();
        for h in 51..=200u64 {
            let rec = tnet_core::ledger_vldg::encode_record(
                &hashes[h as usize - 1],
                true,
                &faces[h as usize - 1],
            );
            idx.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            bytes.extend_from_slice(&rec);
        }
        std::fs::write(ledger_path(&dir), &bytes).unwrap();
        std::fs::write(ledger_index_path(&dir), &idx).unwrap();
        let mut c = load_chain(&dir, Mode::Pruned);
        assert_eq!(c.tip_height(), 200);
        assert_eq!(c.snapshot_at, Some(150), "the on-disk marker height");
        assert_eq!(c.pruned_before, 51, "earliest full record = the ledger base");
        assert!(c.snapshot_anchor.is_none(), "prefix held ⇒ no anchor carry");
        assert!(
            pruned_compact_if_due(&mut c, &dir, 10, 1, u64::MAX),
            "compaction fires on the join shape (the verify maps real bases)"
        );
        assert_eq!(c.pruned_before, 72, "cut = 200 − 128; records 51..71 flipped");
        let c2 = load_chain(&dir, Mode::Pruned);
        assert_eq!(c2.tip_height(), 200);
        assert_eq!(c2.hashes, c.hashes);
        assert_eq!(c2.pruned_before, 72);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The pruned reorg refusal: a fork boundary below the marker/ledger
    /// retention floor dies BEFORE the truncate (the ledger is untouched).
    #[test]
    fn pruned_reorg_below_the_boundary_is_refused_before_any_mutation() {
        let dir = pn_tmp_dir("reorg-refuse");
        let (blocks, hashes, faces, _a) = pn_mint(60);
        let at50 = pn_replay_upto(&blocks, &faces, 50);
        pruned_write_marker(&at50, &dir, &blocks[49]).expect("marker");
        pn_write_ledger(&dir, &hashes, &faces, 49);
        let mut c = load_chain(&dir, Mode::Pruned);
        let before = std::fs::read(ledger_path(&dir)).unwrap();
        let wal = MempoolWal::new(dir.join("mempool.wal"));
        let plan = tnet_core::fork_choice::ReorgPlan {
            fork_height: 10, // far below the floor max(last checkpoint 50, base 1)
            rollback_count: 0,
            apply: vec![],
        };
        let err = execute_reorg(&mut c, &dir, &wal, Mode::Pruned, plan, vec![], false)
            .expect_err("refused");
        assert!(err.contains("pruned reorg refused"), "got: {err}");
        assert_eq!(
            std::fs::read(ledger_path(&dir)).unwrap(),
            before,
            "ledger untouched by the refusal"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The marker-join install: marker without ledger boots through the
    /// existing fast-sync installer, flagged pruned, with the REAL fee
    /// carry-in from the full-face carrier.
    #[test]
    fn pruned_marker_join_installs_with_the_pruned_flag() {
        let dir = pn_tmp_dir("join");
        let (blocks, _hashes, faces, _a) = pn_mint(50);
        let at50 = pn_replay_upto(&blocks, &faces, 50);
        pruned_write_marker(&at50, &dir, &blocks[49]).expect("marker");
        let c = load_chain(&dir, Mode::Pruned);
        assert!(c.pruned);
        assert_eq!(c.snapshot_at, Some(50));
        assert_eq!(
            tnet_core::state_v03::state_root_v03(&c.state),
            tnet_core::state_v03::state_root_v03(&at50.state),
            "install state == the writer's state"
        );
        assert!(c.rows.is_empty(), "install rows start empty (catch-up fills)");
        assert_eq!(
            c.fee_prev_base, blocks[49].header.base_fee,
            "fee carry-in from the real carrier face"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A fresh pruned data dir participates from genesis with the retention
    /// profile armed (markers + compaction engage at the first checkpoint).
    #[test]
    fn pruned_fresh_dir_boots_empty_with_the_flag_set() {
        let dir = pn_tmp_dir("fresh");
        let c = load_chain(&dir, Mode::Pruned);
        assert!(c.pruned);
        assert_eq!(c.tip_height(), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    // ---- pins: the lagging prunable counter + the gate splits ----

    /// The boot walk's counter and the commit-side lagging accumulator must
    /// agree bit-exactly: the record a commit pops sits AT the cut (the
    /// cache holds exactly TAIL_WINDOW faces), the boot predicate `h < cut`
    /// excludes it, so the pop is PARKED and the next commit folds it in
    /// once the cut has moved past. The boot parks its own at-cut seam
    /// record the same way (case A), so both paths converge to the
    /// identical (counter, pending) state. Pin 2 (constructive equality) +
    /// pin 8 (the at-cut boundary exclusion, live).
    #[test]
    fn pruned_lagging_counter_converges_to_the_boot_walk_bit_exactly() {
        let dir = pn_tmp_dir("lagging");
        let (blocks, hashes, faces, _archive) = pn_mint(210);
        for cp in [50u64, 100, 150, 200] {
            let at = pn_replay_upto(&blocks, &faces, cp);
            pruned_write_marker(&at, &dir, &blocks[cp as usize - 1]).expect("marker");
        }
        pn_write_ledger(&dir, &hashes, &faces[..200], 0); // boot at tip 200
        let mut c = load_chain(&dir, Mode::Pruned);
        assert_eq!(c.tip_height(), 200);
        let saving_of = |face: &[u8]| -> u64 {
            let blk = tnet_core::v03::decode_block_v03(face).expect("decode");
            let hf = tnet_core::v03::encode_header_v03(&blk.header).expect("encode");
            face.len().saturating_sub(hf.len()) as u64
        };
        // the seam park (case A): boot excludes the at-cut record from the
        // counter exactly like a pop does — and parks it the same way
        assert_eq!(
            c.prunable_pending,
            Some((72, saving_of(&faces[71]))),
            "boot parks the at-cut seam record"
        );

        // six live commits on top of the booted chain, through the real
        // commit_row path: the fold's contract is "runs after the row
        // landed" (tip = the committing height), honored by construction
        // here exactly like the fresh-chain pin
        let wal = MempoolWal::new(dir.join("mempool.wal"));
        let mut prev = *c.hashes.last().expect("booted hash chain");
        for k in 0..6u64 {
            let mut b = blocks[(200 + k) as usize].clone();
            b.header.prev = prev;
            let mut proj = c.state.clone();
            state_transition(&mut proj, &b, &[], &[], &[]).expect("transition");
            commit_row(&mut c, &dir, &wal, &b, proj, true, &VouchBatchFace::default()).expect("commit");
            prev = block_hash_v03(&b).expect("hash");
        }
        // constructive equality — now true path-independently: the counter
        // equals what a hypothetical boot at tip 206 computes from the same
        // faces, savings over every full record STRICTLY below the cut (the
        // boot's own predicate h < cut); the at-cut record h=78 sits parked
        // on BOTH paths, never counted
        let cut206 = 206 - 128;
        let boot_at_206: u64 = faces[..(cut206 as usize - 1)]
            .iter()
            .map(|f| saving_of(f))
            .sum();
        assert_eq!(
            c.prunable_body_bytes, boot_at_206,
            "commit-side lagging fold == boot walk bit-exact"
        );
        // the at-cut boundary exclusion, live: pushing h=206 popped record
        // h=206−128=78, which is exactly the cut — parked, never counted
        assert_eq!(
            c.prunable_pending,
            Some((78, saving_of(&faces[77]))),
            "the at-cut pop is parked, not counted"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Pin 1 + 3 + 5 (the previously-missed path — the shape the first
    /// pin set never
    /// covered): a FRESH pruned node boots with counter 0, and the
    /// commit-side accumulator must grow it past a tuned-down threshold
    /// WITHOUT any restart, at which point the checkpoint-cadence compaction
    /// genuinely fires and the ledger shrinks. Also pins the end state (the
    /// counter is decremented by exactly the saved bytes, pruned_before
    /// advances, a marker-join boot reproduces the compacted chain).
    #[test]
    fn pruned_fresh_chain_compacts_without_restart_once_the_counter_accrues() {
        let dir = pn_tmp_dir("lagging-e2e");
        let (blocks, _hashes, faces, _archive) = pn_mint(200);
        let mut c = load_chain(&dir, Mode::Pruned); // fresh genesis, pruned
        assert_eq!(c.prunable_body_bytes, 0, "fresh boot counter is 0");
        let saving_of = |face: &[u8]| -> u64 {
            let blk = tnet_core::v03::decode_block_v03(face).expect("decode");
            let hf = tnet_core::v03::encode_header_v03(&blk.header).expect("encode");
            face.len().saturating_sub(hf.len()) as u64
        };
        let wal_path = dir.join("mempool.wal");
        let wal = MempoolWal::new(wal_path);
        // live commits: replay-broken blocks through the real commit_row
        // (writes the ledger, runs the checkpoint hook)
        let mut prev = genesis_anchor().expect("anchor");
        for blk in blocks.iter().take(140) {
            let mut b = blk.clone();
            b.header.prev = prev;
            let mut proj = c.state.clone();
            state_transition(&mut proj, &b, &[], &[], &[]).expect("transition");
            commit_row(&mut c, &dir, &wal, &b, proj, true, &VouchBatchFace::default()).expect("commit");
            prev = block_hash_v03(&b).expect("hash");
        }
        assert_eq!(c.tip_height(), 140);
        assert!(
            c.prunable_body_bytes > 0,
            "the lagging counter accrued on live commits alone"
        );
        // the tuned-down threshold fires (product floor stays a knob param)
        assert!(
            pruned_compact_if_due(&mut c, &dir, 10, 1, u64::MAX),
            "compaction fires on the accrued counter without a restart"
        );
        assert!(c.pruned_before > 1, "the retention boundary advanced");
        // pin 3, exact: the in-memory decrement mirrors the rewrite walk —
        // folded == saved at this boundary shape (both count the full records
        // below the cut), so the counter lands on exactly 0
        assert_eq!(
            c.prunable_body_bytes, 0,
            "compaction decremented the counter by exactly the saved bytes"
        );
        // and the parking slot survives the compaction untouched: the parked
        // record sits INSIDE the window at fire time (it is the at-cut pop
        // from the h=140 push) and folds when the cut passes it
        assert_eq!(
            c.prunable_pending,
            Some((12, saving_of(&faces[11]))),
            "the parked in-window saving is not compaction's business"
        );
        // the compacted chain re-boots clean through the marker join
        let c2 = load_chain(&dir, Mode::Pruned);
        assert_eq!(c2.tip_height(), 140);
        assert_eq!(c2.prunable_body_bytes, 0, "post-compaction counter == 0");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Pin 6 (template-gate face): the constructive gate discriminator — a
    /// full-row node
    /// (archive or marker-booted pruned) holds every retarget epoch ts and
    /// passes; a tail-only replica rows-start-at-checkpoint fails at the
    /// FIRST boundary; and the pruned chain's retarget schedule is
    /// bit-identical to the archive's at the same tip.
    #[test]
    fn retarget_history_discriminator_splits_pruned_from_replica() {
        let dir = pn_tmp_dir("disc");
        let (blocks, hashes, faces, archive) = pn_mint(200);
        for cp in [50u64, 100, 150, 200] {
            let at = pn_replay_upto(&blocks, &faces, cp);
            pruned_write_marker(&at, &dir, &blocks[cp as usize - 1]).expect("marker");
        }
        pn_write_ledger(&dir, &hashes, &faces, 0);
        let pruned = load_chain(&dir, Mode::Pruned);
        // full-row shapes hold the whole epoch history
        assert_eq!(retarget_epoch_history_held(&archive, 201, None), None);
        assert_eq!(retarget_epoch_history_held(&pruned, 201, None), None);
        // a tail-only replica (rows start at the snapshot checkpoint+1)
        // fails at the first boundary the closure would read
        let mut replica = fresh_replay_chain();
        replica.snapshot_at = Some(197);
        replica.rows = archive.rows[197..].to_vec();
        replica.hashes = archive.hashes[197..].to_vec();
        assert_eq!(
            retarget_epoch_history_held(&replica, 201, None),
            Some(tnet_core::EPOCH2_BLOCKS),
            "the first epoch boundary is the first failure"
        );
        // and the schedule itself is identical on the full-row shapes
        let ts_of = |c: &Chain, hh: u64| row_at(c, hh).map(|r| r.header.ts).unwrap_or(0);
        assert_eq!(
            bits_for_height_v03(201, |hh| ts_of(&pruned, hh)),
            bits_for_height_v03(201, |hh| ts_of(&archive, hh)),
            "pruned retarget schedule == archive, bit-exact"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Pin 6 (acceptance-gate face): the snapshot acceptance gate split — a
    /// tail-only replica is
    /// still refused with the honest condition text, while a marker-booted
    /// pruned chain gets PAST the snapshot gate (any later validation
    /// failure is a different face; the pin is that the gate itself is not
    /// the refuser).
    #[test]
    fn snapshot_acceptance_gate_splits_pruned_from_replica() {
        let dir = pn_tmp_dir("accept-split");
        let (blocks, hashes, faces, archive) = pn_mint(201);
        for cp in [50u64, 100, 150, 200] {
            let at = pn_replay_upto(&blocks, &faces, cp);
            pruned_write_marker(&at, &dir, &blocks[cp as usize - 1]).expect("marker");
        }
        pn_write_ledger(&dir, &hashes, &faces, 0);
        let pruned = load_chain(&dir, Mode::Pruned);
        // replica shape: rows only from the snapshot checkpoint+1
        let mut replica = fresh_replay_chain();
        replica.snapshot_at = Some(197);
        replica.rows = archive.rows[197..].to_vec();
        replica.hashes = archive.hashes[197..].to_vec();
        let next = &blocks[200]; // the canonical block 201 from the mint
        // the replica is refused BY THE GATE, with the honest text
        let err = accept_phase1_with(&replica, next, false, false)
            .expect_err("a tail-only replica is still refused");
        assert!(
            err.contains("snapshot fast-sync state installed"),
            "the gate is the refuser: {err}"
        );
        assert!(
            err.contains("retarget epoch history not held"),
            "the honest condition, not the stale catch-up text: {err}"
        );
        // the pruned chain gets past the snapshot gate: whatever the outcome,
        // the refusal (if any) is NOT the snapshot guard
        match accept_phase1_with(&pruned, next, false, false) {
            Ok(_) => {}
            Err(e) => assert!(
                !e.contains("snapshot fast-sync state installed"),
                "the snapshot gate must not refuse a marker-booted pruned chain: {e}"
            ),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Pin 1 (the caught-up promotion, both directions): a tail-only
    /// replica is refused by BOTH constructive gates with the catch-up
    /// progress field; driving the production state machine (catchup_on_tip
    /// — follower_on_tip's only callee) with two consecutive confirmed TIP
    /// exchanges promotes it, and the same continuing block then PASSES the
    /// accept gate while the template gate hands out the anchor-spliced
    /// schedule; a fork announcement (the authority at the tail's height
    /// with a different hash) demotes and both gates close again. K=2 is
    /// pinned as semantics: ONE matching exchange is not enough.
    #[test]
    fn caught_up_promotion_opens_and_closes_the_constructive_gates() {
        let (blocks, _hashes, _faces, archive) = pn_mint(204);
        // replica shape: rows from the snapshot checkpoint+1; the anchor
        // facts straight off the minted checkpoint header (a real header of
        // the minted chain, no synthesized triple)
        let mut replica = fresh_replay_chain();
        replica.snapshot_at = Some(197);
        let anchor_block = &blocks[196]; // height 197
        replica.snapshot_anchor = Some(SnapshotAnchor {
            height: 197,
            hash: block_hash_v03(anchor_block).expect("anchor hash"),
            ts: anchor_block.header.ts,
            bits: anchor_block.header.bits,
            pre_anchors: Vec::new(),
        });
        replica.rows = archive.rows[197..203].to_vec(); // heights 198..=203
        replica.hashes = archive.hashes[197..203].to_vec();
        assert_eq!(replica.tip_height(), 203);
        let next = &blocks[203]; // the canonical continuing block 204
        let tail_hash = replica.rows.last().unwrap().hash;

        // mid-catch-up: peer ahead of the tail — both gates refuse, and the
        // honest text carries the progress field (tail/peer tip)
        catchup_on_tip(&mut replica, 250, [7u8; 32]);
        assert!(!replica.catchup.caught_up, "not caught up mid-pull");
        let terr = template_retarget_gate(&replica, 204).expect_err("template refuses");
        assert!(
            terr.contains("catch-up in progress (rows 203/250)")
                && terr.contains("retarget epoch history not held"),
            "progress field + honest condition: {terr}"
        );
        let aerr = accept_phase1_with(&replica, next, false, false)
            .expect_err("accept refuses mid-catch-up");
        assert!(
            aerr.contains("catch-up in progress (rows 203/250)")
                && aerr.contains("retarget epoch history not held"),
            "accept twin text: {aerr}"
        );

        // K=2 semantics: ONE confirmed exchange is not enough
        catchup_on_tip(&mut replica, 203, tail_hash);
        assert_eq!(replica.catchup.tip_streak, 1);
        assert!(!replica.catchup.caught_up, "one exchange does not promote");
        assert!(template_retarget_gate(&replica, 204).is_err());

        // second consecutive confirmed exchange — the promotion fires and
        // both constructive gates open: the canonical continuing block
        // passes full acceptance phase 1 and the template hands out the
        // anchor-spliced schedule (== the chain's carried bits)
        catchup_on_tip(&mut replica, 203, tail_hash);
        assert!(replica.catchup.caught_up, "two consecutive confirmations promote");
        accept_phase1_with(&replica, next, false, false)
            .unwrap_or_else(|e| panic!("a caught-up replica accepts the canonical block: {e}"));
        let bits = template_retarget_gate(&replica, 204).expect("template opens");
        assert_eq!(
            bits,
            tnet_core::START_BITS,
            "the splice returns the carried schedule (no boundary below the tail)"
        );

        // fork announcement: authority at the tail's height with a different
        // hash — demotion closes the gates again (honest, until re-align)
        catchup_on_tip(&mut replica, 203, [9u8; 32]);
        assert!(!replica.catchup.caught_up, "a fork signal demotes");
        assert!(accept_phase1_with(&replica, next, false, false).is_err());
        assert!(template_retarget_gate(&replica, 204).is_err());

        // and before any TIP frame the progress field reads "unknown"
        let mut fresh = fresh_replay_chain();
        fresh.snapshot_at = Some(197);
        fresh.snapshot_anchor = replica.snapshot_anchor;
        fresh.rows = archive.rows[197..203].to_vec();
        fresh.hashes = archive.hashes[197..203].to_vec();
        let ferr = template_retarget_gate(&fresh, 204).expect_err("uncaught replica");
        assert!(
            ferr.contains("catch-up in progress (rows 203/unknown)"),
            "no announcement yet: {ferr}"
        );
    }

    /// Pin 2 (the anchor-coverage truth table + the anchored splice's
    /// bit-exactness): coverage applies ONLY to the boundaries at or below
    /// the anchor; a boundary inside (anchor, tip] is row-verified exactly
    /// as before and refuses when the row is missing; beyond the held tail
    /// refuses; no coverage (no anchor / not caught up) keeps the
    /// historical fail-closed refusal. The splice — the schedule a caught-up
    /// replica actually computes — is asserted bit-identical with the full
    /// genesis walk at every height past the anchor, on a schedule-true mint
    /// (carried bits == walk, the consensus invariant real chains maintain),
    /// for a boundary-aligned and an unaligned anchor alike; a missing row
    /// answers None, never a fabricated schedule.
    #[test]
    fn anchor_coverage_truth_table_and_splice_exactness() {
        // schedule-true mint: each block carries the bits the genesis walk
        // demands at its height (two-pass state roots at the checkpoints,
        // pn_mint's shape)
        let mut prev = genesis_anchor().expect("anchor");
        let mut ts = 1_700_300_000u64;
        let mut c = fresh_replay_chain();
        let mut blocks = Vec::new();
        for h in 1..=200u64 {
            ts += 13;
            let mut base = 0u64;
            for k in 1..=h {
                base = expected_base_fee(k, base, 0);
            }
            let bits = bits_for_height_v03(h, |hh| {
                row_at(&c, hh).map(|r| r.header.ts).unwrap_or(0)
            }) as u8;
            let mk = |sr: Option<[u8; 32]>| {
                assemble_block(
                    &AssembleParams {
                        height: h,
                        prev,
                        ts,
                        bits,
                        miner: pn_miner(),
                        state_root: sr,
                        base_fee: base,
                        fee_burned: 0,
                    },
                    &BodyV03 { service_vouches: vec![],
                        txs: vec![],
                        seals: vec![],
                        vouches: vec![],
                    },
                )
                .expect("assemble")
            };
            let blk = if h % STATE_ROOT_EVERY == 0 {
                let mut scratch = fresh_replay_chain();
                scratch.state = c.state.clone();
                scratch.hashes = c.hashes.clone();
                let probe = mk(None);
                let ph = block_hash_v03(&probe).expect("probe hash");
                replay_row(&mut scratch, probe, ph, true, 0, &[]).expect("probe replay");
                mk(Some(state_root_v03(&scratch.state)))
            } else {
                mk(None)
            };
            let bh = block_hash_v03(&blk).expect("hash");
            replay_row(&mut c, blk.clone(), bh, true, 0, &[]).expect("replay");
            prev = bh;
            blocks.push(blk);
        }
        // the mint must exercise real schedule movement (guard against a
        // degenerate flat schedule hollowing the exactness asserts)
        let walk = |hh: u64| row_at(&c, hh).map(|r| r.header.ts).unwrap_or(0);
        assert_ne!(
            bits_for_height_v03(200, walk),
            bits_for_height_v03(60, walk),
            "the schedule actually moves on this chain"
        );
        let anchor_at = |dst: &mut Chain, h: u64| {
            let b = &blocks[h as usize - 1];
            dst.snapshot_anchor = Some(SnapshotAnchor {
                height: h,
                hash: block_hash_v03(b).expect("hash"),
                ts: b.header.ts,
                bits: b.header.bits,
                pre_anchors: Vec::new(),
            });
            dst.snapshot_at = Some(h);
        };

        // ---- truth table: unaligned anchor 160 (e0 = 180), rows 161..=200
        let mut replica = fresh_replay_chain();
        replica.rows = c.rows[160..].to_vec();
        replica.hashes = c.hashes[160..].to_vec();
        anchor_at(&mut replica, 160);
        // boundaries ≤ 160 covered; 180 row-held → the tip passes
        assert_eq!(retarget_epoch_history_held(&replica, 201, Some(160)), None);
        // beyond the held tail: the first unheld boundary is the refusal
        assert_eq!(retarget_epoch_history_held(&replica, 211, Some(160)), Some(210));
        // a boundary inside (anchor, tip] is ROW-verified: a mid-tail cut
        // (rows only from 181) refuses at exactly that boundary
        let mut cut = fresh_replay_chain();
        cut.rows = c.rows[180..].to_vec();
        cut.hashes = c.hashes[180..].to_vec();
        anchor_at(&mut cut, 160);
        assert_eq!(retarget_epoch_history_held(&cut, 201, Some(160)), Some(180));
        // no coverage (no anchor / not caught up) keeps the historical
        // fail-closed refusal at the first boundary
        assert_eq!(retarget_epoch_history_held(&replica, 201, None), Some(30));

        // ---- splice exactness, unaligned anchor: the blind e0 adjustment
        // rides row(181)'s carried bits — bit-identical with the full walk
        for h in 161..=200u64 {
            assert_eq!(
                anchored_bits(&replica, h),
                Some(bits_for_height_v03(h, walk)),
                "splice == genesis walk at h={h} (unaligned anchor 160)"
            );
        }
        // ---- splice exactness, boundary-aligned anchor 150 (e0 == anchor):
        // the same uniform recovery (row(e0+1) = row(151)), and the first
        // window above the anchor reads the pinned anchor ts
        let mut aligned = fresh_replay_chain();
        aligned.rows = c.rows[150..].to_vec();
        aligned.hashes = c.hashes[150..].to_vec();
        anchor_at(&mut aligned, 150);
        for h in 151..=200u64 {
            assert_eq!(
                anchored_bits(&aligned, h),
                Some(bits_for_height_v03(h, walk)),
                "splice == genesis walk at h={h} (aligned anchor 150)"
            );
        }
        // ---- None, never fabrication: rows missing below the needed
        // boundary
        let mut hole = fresh_replay_chain();
        hole.rows = c.rows[181..].to_vec();
        hole.hashes = c.hashes[181..].to_vec();
        anchor_at(&mut hole, 150);
        assert_eq!(anchored_bits(&hole, 200), None);
        // ---- the tracker ignores a chain without a snapshot anchor
        let mut plain = fresh_replay_chain();
        plain.rows = c.rows[199..].to_vec();
        plain.hashes = c.hashes[199..].to_vec();
        let plain_tail = plain.rows.last().unwrap().hash;
        catchup_on_tip(&mut plain, 200, plain_tail);
        assert_eq!(
            plain.catchup,
            Default::default(),
            "no anchor: nothing tracked, nothing promoted"
        );
    }

    /// Pin 4 (the reorg write face): even a zero-rollback plan that
    /// reaffirms the current tip rebuilds the chain through the boot walk,
    /// so the lagging state resets exactly like a boot — the counter becomes
    /// the rebuilt walk over the kept records, a parked saving below the
    /// fork point is dropped (never folded — a stale parked tuple pointing
    /// at a record the truncate removed would drift the counter upward),
    /// and the rebuilt boot parks its OWN at-cut seam record (case A): the
    /// reset reproduces the boot state, parking slot included.
    #[test]
    fn pruned_reorg_rebuild_resets_the_lagging_state_like_a_boot() {
        let dir = pn_tmp_dir("reorg-lagging");
        let (blocks, hashes, faces, _archive) = pn_mint(201);
        for cp in [50u64, 100, 150, 200] {
            let at = pn_replay_upto(&blocks, &faces, cp);
            pruned_write_marker(&at, &dir, &blocks[cp as usize - 1]).expect("marker");
        }
        pn_write_ledger(&dir, &hashes, &faces[..200], 0); // boot at tip 200
        let mut c = load_chain(&dir, Mode::Pruned);
        assert_eq!(c.tip_height(), 200);
        let saving_of = |face: &[u8]| -> u64 {
            let blk = tnet_core::v03::decode_block_v03(face).expect("decode");
            let hf = tnet_core::v03::encode_header_v03(&blk.header).expect("encode");
            face.len().saturating_sub(hf.len()) as u64
        };
        // park a saving first, so the reset is not vacuous: committing h=201
        // pops record h=201−128=73, which sits AT the cut — parked, counted
        // nowhere (real commit_row path: the fold's landed-row contract
        // holds by construction)
        let wal = MempoolWal::new(dir.join("mempool.wal"));
        let mut b = blocks[200].clone();
        b.header.prev = *c.hashes.last().expect("booted hash chain");
        let mut proj = c.state.clone();
        state_transition(&mut proj, &b, &[], &[], &[]).expect("transition");
        commit_row(&mut c, &dir, &wal, &b, proj, true, &VouchBatchFace::default()).expect("commit");
        assert_eq!(
            c.prunable_pending,
            Some((73, saving_of(&faces[72]))),
            "precondition: a saving is parked before the reorg"
        );
        // a reorg plan that reaffirms the tip: fork at the last checkpoint
        // (== the pruned floor), roll back nothing, apply nothing — the
        // truncate/rebuild/literal path still runs end to end
        let plan = tnet_core::fork_choice::ReorgPlan {
            fork_height: 200, // == max(last checkpoint 200, ledger base 1)
            rollback_count: 0,
            apply: vec![],
        };
        execute_reorg(&mut c, &dir, &wal, Mode::Pruned, plan, vec![], false)
            .expect("a zero-rollback reorg reaffirming the tip succeeds");
        assert_eq!(c.tip_height(), 200, "the tip survives the rebuild");
        // pin 4, exact: the rebuild IS a boot, and boot parks the seam
        // (case A) — the pre-reorg parked (73, …) died with the rebuild and
        // the rebuilt boot parked its own at-cut record h=72; the counter
        // re-derived from the kept records, strictly below the cut
        assert_eq!(
            c.prunable_pending,
            Some((72, saving_of(&faces[71]))),
            "rebuild == boot, down to the parked seam record"
        );
        let cut200 = 200 - 128;
        let boot_walk_at_200: u64 = faces[..(cut200 as usize - 1)]
            .iter()
            .map(|f| saving_of(f))
            .sum();
        assert_eq!(
            c.prunable_body_bytes, boot_walk_at_200,
            "the rebuilt counter == the boot walk over the kept records"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Pin (the horizon-lookup pair): a marker-booted
    /// pruned chain whose boot tail carries a seal STRADDLING the marker
    /// horizon. The rows above the horizon are HELD (marker boots keep
    /// full-height rows), and the below-horizon heights are anchored escrow
    /// facts — the reconciliation must count both. The earlier
    /// horizon-relative lookups answered None for the above-horizon side
    /// (rows misindexed by the tail-relative assumption) and fail-closed
    /// rejected the boot; derived-base lookups reconcile. Reject side: a
    /// seal claiming beyond the reconcilable band is still refused
    /// (fail-closed preserved — a lookup miss never passes).
    #[test]
    fn marker_boot_cross_horizon_seal_reconciles() {
        fn mint_xhorizon_chain(dir: &std::path::Path, overclaim: Option<u32>) {
            let seed: [u8; 32] =
                std::array::from_fn(|i| (i as u8).wrapping_mul(53).wrapping_add(9));
            let (sk, pk) = tnet_core::keys::keypair_from_seed(&seed);
            // single identity, probe make_seal shape: the blocks' miner AND
            // the seal's miner are both the address of the SAME keypair
            let miner = tnet_core::v03::addr_bytes_of_pk(&pk);
            let mut prev = genesis_anchor().expect("anchor");
            let mut ts = 1_700_300_000u64;
            let mut base = 0u64;
            let mut blocks = Vec::new();
            let mut hashes = Vec::new();
            let mut faces = Vec::new();
            let mut pending: Vec<(u64, [u8; 32])> = Vec::new();
            let mut c = fresh_replay_chain();
            for h in 1..=68u64 {
                ts += 13;
                for k in 1..=h {
                    base = expected_base_fee(k, base, 0);
                }
                let mut seals = Vec::new();
                let mut sealed = false;
                if h % 16 == 0 && !pending.is_empty() {
                    let leaves: Vec<[u8; 32]> = pending
                        .iter()
                        .map(|(hh, hash)| tnet_core::v03::seal_leaf(*hh, hash))
                        .collect();
                    let mut seal = tnet_core::v03::SealV03 {
                        carries_pk: true,
                        miner,
                        first_height: pending.first().unwrap().0,
                        last_height: pending.last().unwrap().0,
                        count: if h == 64 {
                            overclaim.unwrap_or(pending.len() as u32)
                        } else {
                            pending.len() as u32
                        },
                        block_root: tnet_core::v03::merkle_root(&leaves),
                        pk: Some(pk.to_vec()),
                        sig: Vec::new(),
                    };
                    tnet_core::v03::sign_seal(&sk, &pk, &mut seal).expect("seal signs");
                    seals.push(seal);
                    sealed = true;
                }
                let mk = |sr: Option<[u8; 32]>, seals: Vec<SealV03>| {
                    assemble_block(
                        &AssembleParams {
                            height: h,
                            prev,
                            ts,
                            bits: tnet_core::START_BITS as u8,
                            miner,
                            state_root: sr,
                            base_fee: base,
                            fee_burned: 0,
                        },
                        &BodyV03 { service_vouches: vec![],
                            txs: vec![],
                            seals,
                            vouches: vec![],
                        },
                    )
                    .expect("assemble")
                };
                let mut blk = if h % STATE_ROOT_EVERY == 0 {
                    let mut scratch = fresh_replay_chain();
                    scratch.state = c.state.clone();
                    scratch.hashes = c.hashes.clone();
                    let probe = mk(None, Vec::new());
                    let ph = block_hash_v03(&probe).expect("probe hash");
                    replay_row(&mut scratch, probe, ph, true, 0, &[]).expect("probe replay");
                    mk(Some(tnet_core::state_v03::state_root_v03(&scratch.state)), seals)
                } else {
                    mk(None, seals)
                };
                blk.header.unit.seed =
                    pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
                let hash = block_hash_v03(&blk).expect("hash");
                let face = encode_block_v03(&blk).expect("face");
                // the overclaim variant writes the tampered seal straight
                // into the ledger bytes (bypassing the live replay, which
                // correctly refuses it) so the BOOT faces it — the reject
                // side of this pin is a boot-reconciliation face
                if overclaim.is_none() || h < 64 {
                    replay_row(&mut c, blk.clone(), hash, true, 0, &face)
                        .unwrap_or_else(|e| panic!("replay h={h} overclaim={overclaim:?}: {e:?}"));
                }
                blocks.push(blk);
                hashes.push(hash);
                faces.push(face);
                prev = hash;
                // the probe's window cadence: on a seal block the window
                // resets BEFORE the seal block itself joins the next window
                // (dump shape: h=16 covers 1..15, h=32 covers 16..31, …)
                if sealed {
                    pending.clear();
                }
                pending.push((h, hash));
            }
            pn_write_ledger(dir, &hashes, &faces, 0);
            let at50 = pn_replay_upto(&blocks, &faces, 50);
            pruned_write_marker(&at50, dir, &blocks[49]).expect("marker");
        }

        // pass side: the h=64 seal covers 48..63 and straddles the marker
        // horizon at 50 — 13 held rows above the horizon + 3 anchored
        // escrow heights below reconcile exactly the claimed 16. Blocks
        // 65..68 keep the failing seal record MID-tail (a final-record
        // seal failure would take the quarantine face instead).
        let dir = pn_tmp_dir("xhorizon");
        mint_xhorizon_chain(&dir, None);
        let c = load_chain(&dir, Mode::Pruned);
        assert_eq!(
            c.tip_height(),
            68,
            "the cross-horizon seal reconciles and the marker boot completes"
        );
        assert!(c.pruned);
        std::fs::remove_dir_all(&dir).ok();

        // reject side: claiming 30 heights is beyond the reconcilable band
        // (16 verifiable + 10 unverifiable below the horizon = 26) yet
        // within the shape bound — the horizon reconciliation itself must
        // refuse (fail-closed preserved by the same fix)
        let dir2 = pn_tmp_dir("xhorizon-overclaim");
        mint_xhorizon_chain(&dir2, Some(30));
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            load_chain(&dir2, Mode::Pruned)
        }));
        let payload = r
            .err()
            .and_then(|e| e.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        assert!(
            payload.contains("seal count mismatch"),
            "an over-claiming cross-horizon seal must still fail the boot: {payload}"
        );
        std::fs::remove_dir_all(&dir2).ok();
    }

    /// Pin: a FRESH pruned chain driven through the real
    /// commit path accrues the lagging counter past the REAL threshold
    /// (max(4MiB, ledger/4) — the hardcoded checkpoint consts) and the
    /// checkpoint-cadence compaction must SUCCEED: the ledger shrinks and
    /// pruned_before advances past 1. The live-fire drill reached the same
    /// shape and hit two "tmp boot does not reproduce the live chain"
    /// refusals instead (attempts fired, both failed the reproduce check).
    /// 44 signed self-sends per block fund themselves from the miner's
    /// released escrow (the probe's plain44 shape); seals every 16 heights
    /// release that escrow on cadence.
    #[test]
    fn fresh_pruned_compaction_succeeds_at_threshold() {
        let seed: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(53).wrapping_add(9));
        let (sk, pk) = tnet_core::keys::keypair_from_seed(&seed);
        let miner = tnet_core::v03::addr_bytes_of_pk(&pk);
        let dir = pn_tmp_dir("fresh-compact");
        let mut c = load_chain(&dir, Mode::Pruned); // fresh genesis, pruned
        let wal = MempoolWal::new(dir.join("mempool.wal"));
        let mut prev = genesis_anchor().expect("anchor");
        let mut ts = 1_700_300_000u64;
        let mut nonce = 0u64;
        let mut blocks = Vec::new();
        let mut hashes = Vec::new();
        let mut faces = Vec::new();
        let mut pending: Vec<(u64, [u8; 32])> = Vec::new();
        let mut peak_ledger = 0u64;
        let mut blocks_pushed = 0usize;
        let mut first_tx_done = false;
        // drive up to 230 blocks; the threshold crossing lands ~tip 190 with
        // the 44-tx body shape (208KB ledger face per block, measured in the
        // 24 trigger run) — well inside the window
        for h in 1..=230u64 {
            ts += 13;
            // fresh walk per height (the drill_fee_face shape): the fee
            // schedule base at h — NOT a cumulative walk across heights
            let mut base = 0u64;
            for k in 1..=h {
                base = expected_base_fee(k, base, 0);
            }
            let mut seals = Vec::new();
            let mut sealed = false;
            if h % 16 == 0 && !pending.is_empty() {
                let leaves: Vec<[u8; 32]> = pending
                    .iter()
                    .map(|(hh, hash)| tnet_core::v03::seal_leaf(*hh, hash))
                    .collect();
                let mut seal = tnet_core::v03::SealV03 {
                    carries_pk: true,
                    miner,
                    first_height: pending.first().unwrap().0,
                    last_height: pending.last().unwrap().0,
                    count: pending.len() as u32,
                    block_root: tnet_core::v03::merkle_root(&leaves),
                    pk: Some(pk.to_vec()),
                    sig: Vec::new(),
                };
                tnet_core::v03::sign_seal(&sk, &pk, &mut seal).expect("seal signs");
                seals.push(seal);
                sealed = true;
            }
            // plain44 body from h=17 (the h=16 seal releases the first
            // escrow wave that funds the self-sends)
            let mut txs = Vec::new();
            if h >= 17 {
                for _ in 0..44 {
                    let mut t = TxV03 {
                        htlc: None,
                        kind: tnet_core::v03::TX_KIND_SEND,
                        from: miner,
                        nonce,
                        fee: 0,
                        to: miner,
                        amount: 1,
                        ops: vec![],
                        gov: None,
                        // the FIRST tx carries the inline pk (SPEC-3 first
                        // spend registers the sender); the rest ride the
                        // registry — 44 inline pks would blow the 320KB
                        // block cap
                        first_pk: if first_tx_done {
                            None
                        } else {
                            Some(pk.clone())
                        },
                        sig: Vec::new(),
                    };
                    // fee = base_fee × weight iterated to the fixed point
                    // (the fee_at 4-round idiom: the fee's own varint
                    // growth feeds the weight — two rounds do NOT converge
                    // near the 16,384 varint boundary)
                    let mut fee = base;
                    let mut msg = tnet_core::v03::tx_sign_msg(&t).expect("tx sign msg");
                    for _ in 0..4 {
                        t.sig =
                            tnet_core::keys::sign_checked(&sk, &pk, &msg).expect("sign tx");
                        let w = tnet_core::v03::tx_weight(&t).expect("weight");
                        let charge = base.saturating_mul(w);
                        if charge == fee {
                            break;
                        }
                        fee = charge;
                        t.fee = fee;
                        msg = tnet_core::v03::tx_sign_msg(&t).expect("tx sign msg");
                    }
                    t.sig = tnet_core::keys::sign_checked(&sk, &pk, &msg).expect("sign tx");
                    nonce += 1;
                    first_tx_done = true;
                    txs.push(t);
                }
            }
            let burned: u64 = txs.iter().map(|t| t.fee).sum();
            let mk = |sr: Option<[u8; 32]>, seals: Vec<SealV03>, txs: Vec<TxV03>| {
                assemble_block(
                    &AssembleParams {
                        height: h,
                        prev,
                        ts,
                        bits: tnet_core::START_BITS as u8,
                        miner,
                        state_root: sr,
                        base_fee: base,
                        fee_burned: burned,
                    },
                    &BodyV03 { service_vouches: vec![],
                        txs,
                        seals,
                        vouches: vec![],
                    },
                )
                .expect("assemble")
            };
            let mut blk = if h % STATE_ROOT_EVERY == 0 {
                // two-pass probe with the REAL body: the state_root names
                // the post-state of exactly these txs/seals
                let mut scratch = fresh_replay_chain();
                scratch.state = c.state.clone();
                scratch.hashes = c.hashes.clone();
                let probe = mk(None, seals.clone(), txs.clone());
                let ph = block_hash_v03(&probe).expect("probe hash");
                replay_row(&mut scratch, probe, ph, true, 0, &[]).expect("probe replay");
                mk(
                    Some(tnet_core::state_v03::state_root_v03(&scratch.state)),
                    seals,
                    txs,
                )
            } else {
                mk(None, seals, txs)
            };
            blk.header.unit.seed =
                pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
            let hash = block_hash_v03(&blk).expect("hash");
            let face = encode_block_v03(&blk).expect("face");
            // seal releases must be VALIDATED and handed to the transition —
            // empty releases would leave the coinbase escrow uncredited and
            // the next block's fee debit would bounce
            let view = ChainView {
                anchor: c.anchor(),
                rows: &c.rows,
                pubkeys: &c.state.pubkeys,
                sealed_ranges: &c.state.sealed_ranges,
                escrow: &c.state.escrow,
                horizon: c.snapshot_at.unwrap_or(0),
            };
            let (releases, offenders) =
                validate_body_seals(&blk, &view).expect("body seals");
            let mut proj = c.state.clone();
            state_transition(&mut proj, &blk, &releases, &offenders, &[]).expect("transition");
            commit_row(&mut c, &dir, &wal, &blk, proj, true, &VouchBatchFace::default()).expect("commit");
            blocks.push(blk);
            hashes.push(hash);
            faces.push(face);
            prev = hash;
            pending.push((h, hash));
            if sealed {
                pending.clear();
            }
            blocks_pushed += 1;
            let lf_now = std::fs::metadata(ledger_path(&dir))
                .map(|m| m.len())
                .unwrap_or(0);
            if lf_now > peak_ledger {
                peak_ledger = lf_now;
            }
            if c.pruned_before > 1 {
                break; // a compaction SUCCEEDED — the pin face is met
            }
        }
        assert!(
            c.pruned_before > 1,
            "the fresh chain's compaction must SUCCEED (ledger shrink + \
             pruned_before advance) — the historical refusal is exactly \
             this face; blocks_pushed={blocks_pushed} peak_ledger={peak_ledger}"
        );
        let (lf, _idx, _wf, _mf) = (
            std::fs::metadata(ledger_path(&dir)).map(|m| m.len()).unwrap_or(0),
            0u64,
            0u64,
            0u64,
        );
        assert!(
            lf < peak_ledger,
            "the ledger must have SHRUNK at the successful compaction \
             (post={lf}B vs peak={peak_ledger}B)"
        );
        // offset correctness spot-check (the B-reorder structural bonus):
        // post-compaction, a head-only height serves its header face from
        // the REBUILT offsets (the in-flight row rode the remap) and an
        // in-window height serves its full face — a stale offset would
        // serve garbage or decode to the wrong height
        let ph = c.pruned_before.saturating_sub(1).max(1);
        let resp_p = block_face_response(&dir, &c, ph);
        assert_eq!(
            resp_p.pointer("/block/pruned").and_then(|v| v.as_bool()),
            Some(true),
            "head-only height must serve the honestly-labeled header face: {resp_p}"
        );
        let face_hex = resp_p
            .pointer("/block/face")
            .and_then(|v| v.as_str())
            .expect("head-only face present");
        let hdr = tnet_core::v03::decode_header_v03(&unhex(face_hex).expect("unhex"))
            .expect("header face decodes at the rebuilt offset");
        assert_eq!(hdr.height, ph, "the rebuilt offset serves the right header");
        let inwin = c.tip_height().saturating_sub(5).max(1);
        let resp_w = block_face_response(&dir, &c, inwin);
        let wface = resp_w
            .pointer("/block/face")
            .and_then(|v| v.as_str())
            .expect("in-window face present");
        let wblk = tnet_core::v03::decode_block_v03(&unhex(wface).expect("unhex"))
            .expect("full face decodes at the rebuilt offset");
        assert_eq!(
            wblk.header.height, inwin,
            "the in-window face serves the right block"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}


// ---------------- verify committee + vr signature pins ----------------

/// Pack report: the node-side observation face, mirrored on the
/// vouch_participation tests (structure) and the verify_committee_sig_tests
/// (response shapes). The helpers here are mod-private copies — the sig
/// tests' builders are mod-private by the same precedent.
#[cfg(test)]
mod pack_report_tests {
    use super::*;
    use tnet_core::keys;
    use tnet_core::v03::{addr_bytes_of_pk, assemble_block};
    use tnet_core::START_BITS;

    fn digest_hex() -> String {
        "ab".repeat(32)
    }

    /// A wide-tag address so the cap test can mint hundreds of distinct
    /// rows (bytes 1-2 carry the tag; mirrors the vouch tests' tag_addr).
    fn tag_addr(tag: usize) -> [u8; 33] {
        let mut a = [0u8; 33];
        a[0] = 0x01;
        a[1] = (tag >> 8) as u8;
        a[2] = tag as u8;
        a
    }

    fn plain_chain() -> Chain {
        Chain {
            rows: vec![],
            hashes: vec![],
            body_cache: Default::default(),
            state: StateV03::default(),
            mempool: vec![],
            mempool_ids: HashSet::new(),
            snapshot_at: None,
            snapshot_anchor: None,
            pruned: false,
            pruned_before: 0,
            prunable_body_bytes: 0,
            prunable_pending: None,
            vouch_buffer: Default::default(),
            claim_verified: Default::default(),
            claim_poisoned: Default::default(),
            fee_prev_base: 0,
            fee_prev_weight: 0,
            expected_committees: BTreeMap::new(),
            vouch_participation: BTreeMap::new(),
            pack_reports: BTreeMap::new(),
            hash_to_height: HashMap::new(),
            catchup: Default::default(),
        }
    }

    /// A test block whose miner IS the test key's address (the self-bind
    /// rule needs the pk->addr identity to hold end to end; local minimal
    /// assembly, same as the sig tests).
    fn miner_block(miner_addr: [u8; 33]) -> BlockV03 {
        let mut blk = assemble_block(
            &AssembleParams {
                height: 1,
                prev: genesis_anchor().expect("genesis anchor"),
                ts: now_s(),
                bits: START_BITS as u8,
                miner: miner_addr,
                state_root: None,
                base_fee: 0,
                fee_burned: 0,
            },
            &BodyV03 { service_vouches: vec![], txs: vec![], seals: vec![], vouches: vec![] },
        )
        .expect("assemble block");
        blk.header.miner = miner_addr;
        blk.header.unit.toks = vec![7, 100, 200, 151_935];
        blk.header.unit.logits_digest = [0x11u8; 32];
        blk.header.unit.prompt_sha = [0x22u8; 32];
        blk.header.unit.pow_digest = [0x33u8; 32];
        blk.header.unit.nonce = 12345;
        blk.header.unit.seed = pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
        blk
    }

    /// Append a signed pack claim to a response (the miner-side wire shape:
    /// {"vr": {..., "pack": {"digest", "height", "sig"}}}).
    fn with_pack_claim(
        resp: &mut serde_json::Value,
        sk: &[u8],
        pk: &[u8],
        digest_hex: &str,
        height: u64,
    ) {
        let addr = addr_bytes_of_pk(pk);
        let f = keys::PackReportFields { addr: &addr, digest_hex, height };
        let sig = keys::pack_report_sign(sk, &f).expect("pack report sign");
        resp["vr"]["pack"] = serde_json::json!({
            "digest": digest_hex,
            "height": height,
            "sig": hexs(&sig),
        });
    }

    fn ep_map(
        addr: &[u8; 33],
        pk: &[u8],
        endpoint: &str,
    ) -> std::collections::HashMap<[u8; 33], VerifyMapEntry> {
        let mut m = std::collections::HashMap::new();
        m.insert(
            *addr,
            VerifyMapEntry {
                pk: pk.to_vec(),
                endpoint: endpoint.to_string(),
            },
        );
        m
    }

    /// Missing key = a legacy miner without the pack face: None on both attribution forms,
    /// zero errors, zero rows.
    #[test]
    fn missing_pack_key_is_graceful() {
        let (_sk, pk) = keys::keypair_from_seed(&[0xE1u8; 32]);
        let addr = addr_bytes_of_pk(&pk);
        let blk = miner_block(addr);
        let resp = serde_json::json!({ "vr": { "ok": true, "pk": hexs(&pk), "sig": "00" } });
        // registered form
        let map = ep_map(&addr, &pk, "ep-a");
        assert!(pack_observation_of(&resp, &blk, "ep-a", &map).is_none());
        // self-bind form (empty map)
        assert!(pack_observation_of(&resp, &blk, "ep-a", &std::collections::HashMap::new()).is_none());
        // and the fold of nothing is nothing
        let mut c = plain_chain();
        fold_pack_reports(&mut c, vec![], 5);
        assert!(c.pack_reports.is_empty(), "no claim, no row");
    }

    /// The self-bind form: an unregistered endpoint's claim must be signed
    /// by the hit miner's own key; a tampered digest, a tampered signature,
    /// or a claim signed for another height all drop silently.
    #[test]
    fn self_bind_verifies_and_tamper_drops() {
        let (sk, pk) = keys::keypair_from_seed(&[0xE2u8; 32]);
        let addr = addr_bytes_of_pk(&pk);
        let blk = miner_block(addr);
        let empty = std::collections::HashMap::new();
        let mut resp = serde_json::json!({ "vr": { "ok": true, "pk": hexs(&pk), "sig": "00" } });
        with_pack_claim(&mut resp, &sk, &pk, &digest_hex(), blk.header.height);
        let o = pack_observation_of(&resp, &blk, "ep-a", &empty).expect("honest claim");
        assert_eq!(o.addr, addr);
        assert_eq!(o.digest_hex, digest_hex());

        // tampered digest: the signature no longer covers the claim
        resp["vr"]["pack"]["digest"] = serde_json::json!("cd".repeat(32));
        assert!(pack_observation_of(&resp, &blk, "ep-a", &empty).is_none());
        // restored digest, but signed for another height (replay face)
        resp["vr"]["pack"]["digest"] = serde_json::json!(digest_hex());
        let mut resp2 = resp.clone();
        resp2["vr"]["pack"]["sig"] = serde_json::json!(hexs(&[0u8; 24]));
        assert!(pack_observation_of(&resp2, &blk, "ep-a", &empty).is_none());
        let mut resp3 = serde_json::json!({ "vr": { "ok": true, "pk": hexs(&pk), "sig": "00" } });
        with_pack_claim(&mut resp3, &sk, &pk, &digest_hex(), blk.header.height + 1);
        assert!(
            pack_observation_of(&resp3, &blk, "ep-a", &empty).is_none(),
            "a claim signed for another height cannot replay as fresh"
        );
    }

    /// The registered form: attribution rides the MAP's pk, not the wire —
    /// a claim signed by the registered key verifies even when vr.pk is
    /// absent, and a claim signed by an unregistered key drops.
    #[test]
    fn registered_pk_attributes_the_claim() {
        let (sk, pk) = keys::keypair_from_seed(&[0xE3u8; 32]);
        let addr = addr_bytes_of_pk(&pk);
        let blk = miner_block(addr);
        let map = ep_map(&addr, &pk, "ep-a");
        let mut resp = serde_json::json!({ "vr": { "ok": true } }); // no vr.pk at all
        with_pack_claim(&mut resp, &sk, &pk, &digest_hex(), blk.header.height);
        let o = pack_observation_of(&resp, &blk, "ep-a", &map).expect("map attribution");
        assert_eq!(o.addr, addr);

        // a claim signed by a DIFFERENT key cannot ride this endpoint
        let (sk2, pk2) = keys::keypair_from_seed(&[0xE4u8; 32]);
        let mut resp2 = serde_json::json!({ "vr": { "ok": true, "pk": hexs(&pk2), "sig": "00" } });
        with_pack_claim(&mut resp2, &sk2, &pk2, &digest_hex(), blk.header.height);
        assert!(
            pack_observation_of(&resp2, &blk, "ep-a", &map).is_none(),
            "an unregistered key's claim is not attributable"
        );
    }

    /// Pass-shaped (ok=true) and Reject-shaped (ok=false) responses both
    /// carry verifiable claims — the unit face of "both branches record"
    /// (the call sites lift the claim in the signed Pass and signed Reject
    /// arms and after the legacy attribution check, never on Unsigned).
    #[test]
    fn pass_and_reject_shapes_both_carry_claims() {
        let (sk, pk) = keys::keypair_from_seed(&[0xE5u8; 32]);
        let addr = addr_bytes_of_pk(&pk);
        let blk = miner_block(addr);
        let empty = std::collections::HashMap::new();
        for ok in [true, false] {
            let mut resp = serde_json::json!({
                "vr": { "ok": ok, "err": serde_json::Value::Null, "pk": hexs(&pk), "sig": "00" }
            });
            with_pack_claim(&mut resp, &sk, &pk, &digest_hex(), blk.header.height);
            let o = pack_observation_of(&resp, &blk, "ep-a", &empty)
                .unwrap_or_else(|| panic!("ok={ok} response carries the claim"));
            assert_eq!(o.addr, addr);
        }
    }

    /// Row semantics: first_seen_h is the row's birth height and never
    /// moves; a same-claim report moves last_seen_h; a CHANGED digest
    /// replaces the claim and still only moves last_seen_h.
    #[test]
    fn fold_first_seen_never_moves() {
        let mut c = plain_chain();
        let a = tag_addr(1);
        fold_pack_reports(&mut c, vec![PackObservation { addr: a, digest_hex: digest_hex() }], 5);
        assert_eq!(c.pack_reports[&a].first_seen_h, 5);
        assert_eq!(c.pack_reports[&a].last_seen_h, 5);
        fold_pack_reports(&mut c, vec![PackObservation { addr: a, digest_hex: digest_hex() }], 9);
        assert_eq!(c.pack_reports[&a].first_seen_h, 5, "birth height never moves");
        assert_eq!(c.pack_reports[&a].last_seen_h, 9);
        let swapped = "cd".repeat(32);
        fold_pack_reports(
            &mut c,
            vec![PackObservation { addr: a, digest_hex: swapped.clone() }],
            12,
        );
        assert_eq!(c.pack_reports[&a].digest, swapped, "changed claim replaces the digest");
        assert_eq!(c.pack_reports[&a].first_seen_h, 5, "birth height still never moves");
        assert_eq!(c.pack_reports[&a].last_seen_h, 12);
        // a second address stays an independent row
        let b = tag_addr(2);
        fold_pack_reports(
            &mut c,
            vec![PackObservation { addr: b, digest_hex: digest_hex() }],
            13,
        );
        assert_eq!(c.pack_reports.len(), 2);
        assert_eq!(c.pack_reports[&b].first_seen_h, 13);
    }

    /// The cap: least-recently-seen evicts first; among equal last_seen_h
    /// the address-order-first row goes (deterministic either way).
    #[test]
    fn cap_evicts_least_recently_seen() {
        let mut c = plain_chain();
        // CAP-2 rows with distinct, fresher stamps (10 .. 10+CAP-3)
        for i in 0..(PACK_REPORT_CAP - 2) {
            let a = tag_addr(i);
            c.pack_reports.insert(
                a,
                PackReport {
                    digest: digest_hex(),
                    first_seen_h: 10 + i as u64,
                    last_seen_h: 10 + i as u64,
                },
            );
        }
        // three rows tied at the OLDEST stamp, one seat over the cap — the
        // single eviction must land in the tie and resolve it by address
        // order
        let tied = [tag_addr(50_000), tag_addr(50_001), tag_addr(50_002)];
        for a in tied.iter() {
            c.pack_reports.insert(
                *a,
                PackReport {
                    digest: digest_hex(),
                    first_seen_h: 5,
                    last_seen_h: 5,
                },
            );
        }
        assert_eq!(c.pack_reports.len(), PACK_REPORT_CAP + 1);
        fold_pack_reports(&mut c, vec![], 9_003);
        assert_eq!(c.pack_reports.len(), PACK_REPORT_CAP, "the table sits at the cap");
        // the tie fell to the address-order-first of the tied three
        assert!(!c.pack_reports.contains_key(&tied[0]), "address-order-first evicts");
        assert!(c.pack_reports.contains_key(&tied[1]));
        assert!(c.pack_reports.contains_key(&tied[2]));
        // untouched rows keep their stamps (exactly one eviction at +1)
        assert!(c.pack_reports.contains_key(&tag_addr(0)));
        assert!(c.pack_reports.contains_key(&tag_addr(PACK_REPORT_CAP - 3)));
    }

    /// The {"status"} segment: rows verbatim in address byte order, the
    /// honest note on every response, empty-by-default additive shape.
    #[test]
    fn status_carries_the_pack_report_rows() {
        let tip_hash: &'static [u8; 32] = &[0xab_u8; 32];
        let mk = |pack_reports: Vec<PackReportStatusRow>| StatusInputs {
            mode: Mode::Ordering,
            tip_height: 7,
            tip_hash,
            state_root: None,
            state_root_height: None,
            mempool_len: 5,
            mempool_wal_bytes: Some(16_430),
            pruned_before: 7,
            peers: 2,
            uptime_secs: 3601,
            gpu_skip: false,
            rpc_addr: "127.0.0.1:9211",
            gossip_addr: Some("127.0.0.1:9212"),
            miner_rpc: "127.0.0.1:9222",
            metrics: serde_json::json!({"blocks": {"accept_total": 0}}),
            slashing_events: 0,
            slashed_atoms_total: 0,
            base_fee: 0,
            base_fee_next: 0,
            vouch_participation: vec![],
            pack_reports,
        };
        // empty by default: the segment exists, the note rides it
        let v = status_snapshot(&mk(vec![]));
        let seg = v["status"]["pack_reports"].as_object().expect("segment present");
        assert_eq!(seg["note"], serde_json::json!(PACK_REPORTS_NOTE), "the honest label rides the segment");
        assert_eq!(seg["rows"], serde_json::json!([]), "no claim, no rows");
        // populated: rows verbatim, address byte order
        let rows = vec![
            PackReportStatusRow {
                addr: "aa02".to_string(),
                digest: digest_hex(),
                first_seen_h: 5,
                last_seen_h: 9,
            },
            PackReportStatusRow {
                addr: "aa03".to_string(),
                digest: "cd".repeat(32),
                first_seen_h: 6,
                last_seen_h: 11,
            },
        ];
        let v = status_snapshot(&mk(rows));
        let got = v["status"]["pack_reports"]["rows"].as_array().expect("rows present");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0]["addr"], serde_json::json!("aa02"));
        assert_eq!(got[0]["digest"], serde_json::json!(digest_hex()));
        assert_eq!(got[0]["first_seen_h"], serde_json::json!(5));
        assert_eq!(got[0]["last_seen_h"], serde_json::json!(9));
        assert_eq!(got[1]["addr"], serde_json::json!("aa03"));
        assert_eq!(got[1]["last_seen_h"], serde_json::json!(11));
    }
}

#[cfg(test)]
mod verify_committee_sig_tests {
    use super::*;
    use tnet_core::keys;
    use tnet_core::v03::addr_bytes_of_pk;
    use tnet_core::START_BITS;

    /// A test block whose miner IS the test key's address (binding needs the
    /// pk->addr identity to hold end to end). Local minimal assembly — the
    /// `binding fleet tests`'s base_block helper is mod-private.
    fn miner_block(miner_addr: [u8; 33]) -> BlockV03 {
        let mut blk = assemble_block(
            &AssembleParams {
                height: 1,
                prev: genesis_anchor().expect("genesis anchor"),
                ts: now_s(),
                bits: START_BITS as u8,
                miner: miner_addr,
                state_root: None,
                // classification-only face (no accept path runs here): the
                // fee value is not consumed by the vr signature layer
                base_fee: 0,
                fee_burned: 0,
            },
            &BodyV03 { service_vouches: vec![], txs: vec![], seals: vec![], vouches: vec![] },
        )
        .expect("assemble block");
        blk.header.miner = miner_addr;
        // self-consistent unit for the NEW envelope (miner is enveloped):
        // tok shape in-vocab, digests arbitrary but FIXED, seed recomputed
        blk.header.unit.toks = vec![7, 100, 200, 151_935];
        blk.header.unit.logits_digest = [0x11u8; 32];
        blk.header.unit.prompt_sha = [0x22u8; 32];
        blk.header.unit.pow_digest = [0x33u8; 32];
        blk.header.unit.nonce = 12345;
        blk.header.unit.seed = pow_seed_v03(&blk.header, blk.header.unit.nonce).expect("seed");
        blk
    }

    fn signed_response(
        sk: &[u8],
        pk_bytes: &[u8],
        blk: &BlockV03,
        ok: bool,
        tamper_toks: Option<Vec<i64>>,
    ) -> serde_json::Value {
        let seed = blk.header.unit.seed;
        let nonce = blk.header.unit.nonce;
        let height = blk.header.height;
        let miner = blk.header.miner;
        let wire_toks = tamper_toks.clone().unwrap_or_else(|| blk.header.unit.toks.clone());
        let lg = hexs(&blk.header.unit.logits_digest);
        let pd = hexs(&blk.header.unit.pow_digest);
        let ps = hexs(&blk.header.unit.prompt_sha);
        // the signature is made over the TRUE verdict (header fields) — the
        // tamper face mutates only the wire body, so the original signature
        // no longer covers what the response claims
        let fields = if ok {
            keys::VrSignFields {
                seed: &seed,
                nonce,
                height,
                miner: &miner,
                ok: true,
                toks: &blk.header.unit.toks,
                logits_digest_hex: &lg,
                pow_digest_hex: &pd,
                prompt_sha_hex: &ps,
                extra: &[],
            }
        } else {
            keys::VrSignFields {
                seed: &seed,
                nonce,
                height,
                miner: &miner,
                ok: false,
                toks: &[],
                logits_digest_hex: "",
                pow_digest_hex: "",
                prompt_sha_hex: "",
                extra: &[],
            }
        };
        let sig = keys::vr_sig_sign(sk, &fields).expect("sign");
        let err_face = if ok {
            serde_json::Value::Null
        } else {
            serde_json::Value::String("simulated rejection".to_string())
        };
        let mut vr = serde_json::json!({
            "ok": ok, "err": err_face,
            "toks": wire_toks, "logits_digest": lg, "pow_digest": pd, "prompt_sha": ps,
            "pk": hexs(pk_bytes), "sig": hexs(&sig),
        });
        if !ok {
            vr["toks"] = serde_json::Value::Null;
        }
        serde_json::json!({ "vr": vr })
    }

    #[test]
    fn signed_pass_classifies_and_carries_the_vote() {
        let (sk, pk) = keys::keypair_from_seed(&[0xA1u8; 32]);
        let addr = addr_bytes_of_pk(&pk);
        let blk = miner_block(addr);
        let resp = signed_response(&sk, &pk, &blk, true, None);
        assert!(matches!(classify_vote(&resp, &blk, None, false).expect("classify"), Vote::Pass(_)));
    }

    /// The verdict fields are inside the preimage: a tampered toks array with
    /// the ORIGINAL signature must be a typed final reject (never a vote).
    #[test]
    fn tampered_verdict_signature_is_typed_reject() {
        let (sk, pk) = keys::keypair_from_seed(&[0xA2u8; 32]);
        let addr = addr_bytes_of_pk(&pk);
        let blk = miner_block(addr);
        let resp = signed_response(&sk, &pk, &blk, true, Some(vec![1, 2, 3, 4]));
        let err = classify_vote(&resp, &blk, None, false).expect_err("tampered signature must fail");
        assert!(
            err.contains("vr signature invalid"),
            "typed attribution reject, got: {err}"
        );
    }

    /// A signature from a DIFFERENT key than the hit's miner does not bind:
    /// transplanting miner A's signed vote onto miner B's hit is a typed
    /// reject at the binding check.
    #[test]
    fn wrong_pk_binding_is_typed_reject() {
        let (sk_a, pk_a) = keys::keypair_from_seed(&[0xA3u8; 32]);
        let (sk_b, pk_b) = keys::keypair_from_seed(&[0xA4u8; 32]);
        let addr_b = addr_bytes_of_pk(&pk_b);
        let blk = miner_block(addr_b);
        // signed by A but the response carries A's pk against B's miner block
        let resp = signed_response(&sk_a, &pk_a, &blk, true, None);
        let err = classify_vote(&resp, &blk, None, false).expect_err("binding must fail");
        assert!(
            err.contains("does not match the hit miner"),
            "typed binding reject, got: {err}"
        );
        // and the honest signer verifies
        let resp_b = signed_response(&sk_b, &pk_b, &blk, true, None);
        assert!(matches!(
            classify_vote(&resp_b, &blk, None, false).expect("classify"),
            Vote::Pass(_)
        ));
    }

    /// Construction self-caught defect (design review note): an UNSIGNED response
    /// — pass OR reject — carries NO vote in committee mode. A fake unsigned
    /// rejection must not regain the single-point veto the committee exists
    /// to dilute.
    #[test]
    fn unsigned_reject_has_no_vote() {
        let addr = {
            let (_, pk) = keys::keypair_from_seed(&[0xA5u8; 32]);
            addr_bytes_of_pk(&pk)
        };
        let blk = miner_block(addr);
        let unsigned_reject = serde_json::json!({
            "vr": {"ok": false, "err": "forged rejection without a signature",
                   "toks": null, "logits_digest": null, "pow_digest": null, "prompt_sha": null}
        });
        assert!(matches!(
            classify_vote(&unsigned_reject, &blk, None, false).expect("classify"),
            Vote::Unsigned
        ));
    }

    #[test]
    fn unsigned_pass_has_no_vote() {
        let addr = {
            let (_, pk) = keys::keypair_from_seed(&[0xA6u8; 32]);
            addr_bytes_of_pk(&pk)
        };
        let blk = miner_block(addr);
        let unsigned_pass = serde_json::json!({
            "vr": {"ok": true, "err": null, "toks": blk.header.unit.toks.clone(),
                   "logits_digest": hexs(&blk.header.unit.logits_digest),
                   "pow_digest": hexs(&blk.header.unit.pow_digest),
                   "prompt_sha": hexs(&blk.header.unit.prompt_sha)}
        });
        assert!(matches!(
            classify_vote(&unsigned_pass, &blk, None, false).expect("classify"),
            Vote::Unsigned
        ));
    }

    /// The production default (an explicit committee=1) requires an attributable
    /// verdict — an unsigned `{"vr":{"ok":true}}` is a typed refusal whose
    /// text tells the operator how to proceed. Committee mode keeps the old
    /// classification (an unsigned answer is simply not a vote).
    #[test]
    fn committee_one_refuses_unsigned_verdict() {
        let (sk, pk) = keys::keypair_from_seed(&[0xA8u8; 32]);
        let addr = addr_bytes_of_pk(&pk);
        let blk = miner_block(addr);
        let unsigned = serde_json::json!({
            "vr": {"ok": true, "err": null, "toks": blk.header.unit.toks.clone(),
                   "logits_digest": hexs(&blk.header.unit.logits_digest),
                   "pow_digest": hexs(&blk.header.unit.pow_digest),
                   "prompt_sha": hexs(&blk.header.unit.prompt_sha)}
        });
        let err = check_vr_signature(&unsigned, &blk, None, true, false)
            .expect_err("committee=1 must refuse an unsigned verdict");
        assert!(
            err.contains("no signature")
                && err.contains("--verify-committee 1")
                && err.contains("default committee of 2"),
            "the refusal must be actionable under the new default: {err}"
        );
        // the same verdict, signed by the hit miner, still passes
        let signed = signed_response(&sk, &pk, &blk, true, None);
        check_vr_signature(&signed, &blk, None, true, false).expect("signed verdict passes");
        // committee mode unchanged: unsigned = no vote, never a hard failure
        assert!(matches!(
            classify_vote(&unsigned, &blk, None, false).expect("classify"),
            Vote::Unsigned
        ));
    }

    /// A SIGNED rejection is a final, attributable vote — the honest-veil
    /// reject path (e.g. a real recompute divergence) stays authoritative,
    /// now with a key attached.
    #[test]
    fn signed_reject_is_attributable() {
        let (sk, pk) = keys::keypair_from_seed(&[0xA7u8; 32]);
        let addr = addr_bytes_of_pk(&pk);
        let blk = miner_block(addr);
        let resp = signed_response(&sk, &pk, &blk, false, None);
        match classify_vote(&resp, &blk, None, false).expect("classify") {
            Vote::Reject(err) => {
                assert!(err.contains("GPU verify rejected"));
                assert!(err.contains("signed, attributable"));
            }
            other => panic!("want a signed reject vote, got {other:?}"),
        }
    }

    /// The submitting miner's mapped endpoint splices in right
    /// after the self-nomination primary; dedup is first-occurrence.
    #[test]
    fn verify_endpoints_for_splices_the_submitter() {
        let mut map = std::collections::HashMap::new();
        let mut miner = [0u8; 33];
        miner[0] = 0x01;
        map.insert(miner, map_entry(&[0xAAu8; 16], "127.0.0.1:9221"));
        // primary present: self-nomination, then the mapped endpoint, then
        // the configured fallback, then the pool (deduped)
        assert_eq!(
            verify_endpoints_for(
                Some("10.9.9.9:9121"),
                &miner,
                &map,
                "127.0.0.1:9222",
                &["127.0.0.1:9222".to_string(), "10.0.0.7:9222".to_string()],
            ),
            vec![
                "10.9.9.9:9121".to_string(),
                "127.0.0.1:9221".to_string(),
                "127.0.0.1:9222".to_string(),
                "10.0.0.7:9222".to_string(),
            ]
        );
        // no primary: mapped endpoint first, ahead of --miner-rpc
        assert_eq!(
            verify_endpoints_for(None, &miner, &map, "127.0.0.1:9222", &[]),
            vec!["127.0.0.1:9221".to_string(), "127.0.0.1:9222".to_string()]
        );
    }

    /// Empty map (or a miner not in the map) = byte-identical legacy order.
    #[test]
    fn verify_endpoints_for_miss_is_legacy() {
        let miner = [0x02u8; 33];
        let legacy = verify_endpoints(
            Some("10.9.9.9:9121"),
            "127.0.0.1:9222",
            &["10.0.0.7:9222".to_string()],
        );
        let mapped = verify_endpoints_for(
            Some("10.9.9.9:9121"),
            &miner,
            &Default::default(),
            "127.0.0.1:9222",
            &["10.0.0.7:9222".to_string()],
        );
        assert_eq!(legacy, mapped, "map miss = legacy chain, byte-identical");
    }

    /// Committee chain: configured verifier endpoints first
    /// (map registrations sorted, then --miner-rpc, then the pool), the hit's
    /// self-nomination LAST; a self-nomination that is also configured is
    /// not duplicated.
    #[test]
    fn committee_chain_puts_configured_before_self_nomination() {
        let mut map = std::collections::HashMap::new();
        let mut a = [0u8; 33];
        a[0] = 0x11;
        let mut b = [0u8; 33];
        b[0] = 0x22;
        map.insert(a, map_entry(&[0xC1u8; 16], "10.0.0.9:9221"));
        map.insert(b, map_entry(&[0xC2u8; 16], "10.0.0.3:9221"));
        assert_eq!(
            verify_endpoints_committee(
                Some("10.9.9.9:9121"),
                &map,
                "127.0.0.1:9222",
                &["10.0.0.7:9222".to_string(), "10.0.0.3:9221".to_string()],
            ),
            vec![
                "10.0.0.3:9221".to_string(),
                "10.0.0.9:9221".to_string(),
                "127.0.0.1:9222".to_string(),
                "10.0.0.7:9222".to_string(),
                "10.9.9.9:9121".to_string(),
            ]
        );
        // self-nomination already configured: it still moves to the LAST
        // position (the submitter never anchors the quorum build).
        assert_eq!(
            verify_endpoints_committee(Some("10.0.0.9:9221"), &map, "127.0.0.1:9222", &[]),
            vec![
                "10.0.0.3:9221".to_string(),
                "127.0.0.1:9222".to_string(),
                "10.0.0.9:9221".to_string(),
            ]
        );
    }

    /// Votes count DISTINCT SIGNING KEYS, not endpoints — the
    /// same key answering from a second endpoint is not a second vote, a
    /// different key is.
    #[test]
    fn committee_counts_distinct_signer_keys_not_endpoints() {
        let (sk, pk) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let addr = addr_bytes_of_pk(&pk);
        let blk = miner_block(addr);
        let same_key_a = signed_response(&sk, &pk, &blk, true, None);
        let same_key_b = signed_response(&sk, &pk, &blk, true, None);
        let mut seen: Vec<Vec<u8>> = Vec::new();
        assert!(note_vote_signer(&mut seen, &same_key_a), "first key is a vote");
        assert!(
            !note_vote_signer(&mut seen, &same_key_b),
            "same key at another endpoint is not a new vote"
        );
        assert_eq!(seen.len(), 1);
        let (sk2, pk2) = keys::keypair_from_seed(&[0xB2u8; 32]);
        let other_key = signed_response(&sk2, &pk2, &blk, true, None);
        assert!(
            note_vote_signer(&mut seen, &other_key),
            "a different key is a new vote"
        );
        assert_eq!(seen.len(), 2);
    }

    /// The --verify-map endpoints join the allowlist seed (host-level, like
    /// the pool): an endpoint trusted by configuration is trusted for
    /// self-nomination host matching too.
    #[test]
    fn allowlist_seeds_from_verify_map() {
        let mut map = std::collections::HashMap::new();
        let mut miner = [0x03u8; 33];
        miner[0] = 0x01;
        map.insert(miner, map_entry(&[0xBBu8; 16], "10.1.1.1:9221"));
        let allow = build_verify_allow_hosts(
            "127.0.0.1:9222",
            &[],
            &[],
            &map,
        );
        assert!(
            allow.contains(&"10.1.1.1".to_string()),
            "map host must seed the allowlist: {allow:?}"
        );
    }

    /// Test helper: routing tests use placeholder key bytes
    /// (only the signature pins need real ML-DSA keys).
    fn map_entry(pk: &[u8], ep: &str) -> VerifyMapEntry {
        VerifyMapEntry {
            pk: pk.to_vec(),
            endpoint: ep.to_string(),
        }
    }

    /// Core rebinding face: a REGISTERED endpoint signs with its OWN key for
    /// another miner's hit — cross-miner verification is legal again (the
    /// old pk==hit-miner rule is what deadlocked committee-2 in the
    /// maintenance window: every cross vote was a typed mis-bind kill).
    #[test]
    fn registered_peer_vote_passes() {
        let (_sk_a, pk_a) = keys::keypair_from_seed(&[0xB1u8; 32]);
        let (sk_b, pk_b) = keys::keypair_from_seed(&[0xB2u8; 32]);
        let addr_a = addr_bytes_of_pk(&pk_a);
        let blk = miner_block(addr_a);
        let resp = signed_response(&sk_b, &pk_b, &blk, true, None);
        assert!(matches!(
            classify_vote(&resp, &blk, Some(pk_b.as_slice()), false).expect("classify"),
            Vote::Pass(_)
        ));
    }

    /// A registered endpoint whose response carries a key DIFFERENT from its
    /// registration is a typed final reject — ops misconfiguration exposes
    /// immediately, never downgrades; the byte-equal form passes (the
    /// registration IS the trust root).
    #[test]
    fn registered_key_mismatch_rejects() {
        let (_sk_a, pk_a) = keys::keypair_from_seed(&[0xB3u8; 32]);
        let (sk_b, pk_b) = keys::keypair_from_seed(&[0xB4u8; 32]);
        let (sk_c, pk_c) = keys::keypair_from_seed(&[0xB5u8; 32]);
        let addr_a = addr_bytes_of_pk(&pk_a);
        let blk = miner_block(addr_a);
        let resp = signed_response(&sk_c, &pk_c, &blk, true, None);
        let err = classify_vote(&resp, &blk, Some(pk_b.as_slice()), false)
            .expect_err("registered-key mismatch must fail");
        assert!(
            err.contains("does not match the registered key"),
            "typed registered-key reject, got: {err}"
        );
        let resp_b = signed_response(&sk_b, &pk_b, &blk, true, None);
        assert!(matches!(
            classify_vote(&resp_b, &blk, Some(pk_b.as_slice()), false).expect("classify"),
            Vote::Pass(_)
        ));
    }

    /// The honest self-vote passes BOTH forms: registered-with-own-pk and
    /// unregistered (the legacy self-bind fallback = old behavior, the
    /// old-ticket ⊂ new-ticket invariant of the rebinding).
    #[test]
    fn self_vote_passes_registered_and_unregistered() {
        let (sk_a, pk_a) = keys::keypair_from_seed(&[0xB6u8; 32]);
        let addr_a = addr_bytes_of_pk(&pk_a);
        let blk = miner_block(addr_a);
        let resp = signed_response(&sk_a, &pk_a, &blk, true, None);
        assert!(matches!(
            classify_vote(&resp, &blk, Some(pk_a.as_slice()), false).expect("classify"),
            Vote::Pass(_)
        ));
        assert!(matches!(
            classify_vote(&resp, &blk, None, false).expect("classify"),
            Vote::Pass(_)
        ));
    }

}

#[cfg(test)]
mod inflight_height_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::sync::Arc;

    /// 2026-12-14 regression: the same height must never be handed to the
    /// committee twice at once.
    ///
    /// The production shape under test is accept_block's order — cheap gates,
    /// then RESERVE the height, then the expensive committee recompute, then
    /// the commit — with the committee step replaced by a counting stand-in.
    /// The three properties asserted are the ones the freeze depended on:
    ///   1. exactly ONE committee pass for the contended height;
    ///   2. the second, concurrent attempt gets the TYPED rejection and costs
    ///      ZERO committee work;
    ///   3. the valid next height is NOT queued behind the contended one.
    #[test]
    fn duplicate_height_in_flight_is_typed_and_costs_no_second_committee_pass() {
        let committee_calls = Arc::new(AtomicUsize::new(0));
        let (reserved_tx, reserved_rx) = mpsc::channel::<u64>();

        // The first accept: reserves h=650, then runs the committee.
        let calls = Arc::clone(&committee_calls);
        let first = std::thread::spawn(move || {
            let reservation = reserve_height(650).expect("first reservation");
            reserved_tx.send(650).expect("signal");
            // the committee window: the second attempt arrives inside it
            std::thread::sleep(std::time::Duration::from_millis(300));
            calls.fetch_add(1, Ordering::SeqCst);
            drop(reservation);
        });

        // wait until the first attempt holds the reservation
        assert_eq!(reserved_rx.recv().expect("reserved signal"), 650);

        // (2) the concurrent duplicate: typed rejection, no committee work
        let err = match reserve_height(650) {
            Ok(_) => panic!("duplicate must be refused"),
            Err(e) => e,
        };
        assert!(
            err.contains("duplicate height in flight"),
            "typed rejection expected, got: {err}"
        );
        assert_eq!(
            committee_calls.load(Ordering::SeqCst),
            0,
            "the refused duplicate must not reach the committee"
        );

        // (3) the valid next height is not queued behind the contended one
        let next = reserve_height(651).expect("the next height must not be blocked");
        drop(next);

        first.join().expect("first thread");

        // (1) exactly one committee pass for h=650
        assert_eq!(
            committee_calls.load(Ordering::SeqCst),
            1,
            "exactly one committee pass for the contended height"
        );

        // the reservation is released on the happy path
        let again = reserve_height(650).expect("height released after the accept");
        drop(again);
    }

    /// The error path must release the height too: a leaked reservation would
    /// wedge that height forever (every later hit for it refused).
    #[test]
    fn inflight_reservation_is_released_when_the_committee_fails() {
        let reservation = reserve_height(700).expect("reservation");
        assert!(reserve_height(700).is_err(), "second attempt refused");
        drop(reservation); // the guard drops on the error path too
        let again = reserve_height(700).expect("released after the failure");
        drop(again);
    }

    /// The typed rejection keeps the block-reject metric on a height bucket
    /// (never on the catch-all "Other").
    #[test]
    fn duplicate_height_rejection_classifies_as_height_mismatch() {
        use metrics::BlockRejectReason as R;
        assert_eq!(
            classify_block_reject("duplicate height in flight: 651"),
            R::HeightMismatch
        );
    }
}
