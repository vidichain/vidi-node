//! chain_actor — the single-writer face for node chain state (I-38 batch A).
//!
//! Replaces the global `Arc<Mutex<Chain>>` (the futex pile-up point of the
//! 2026-12-22 EMFILE storm) with ONE dedicated thread that exclusively owns
//! the `Chain`. Every chain touch is a request over a bounded slot gate with
//! a per-request deadline:
//!
//! - [`ChainJob::Read`] — read-only projections (the heavy read verbs: acct,
//!   status, pool, block, mine, stateproof, snapshot, cone and the gossip
//!   GET/BLOCK serving face). Disk I/O happens here, exactly the
//!   serialization the old chain lock gave — minus the unbounded waiter
//!   pile-up.
//! - [`ChainJob::Mutate`] — mutating jobs (tx admit, vouch rx, seal admit,
//!   reorg exec, catch-up replay, staging install).
//! - [`ChainJob::HitPhase1`] / [`ChainJob::HitCommit`] — the acceptance
//!   chain's two lock-holding phases, split into two actor round trips; the
//!   GPU verify delegation stays on the caller thread between them (seconds
//!   of verify never park the actor).
//!
//! Cheap reads (tip/poll faces) bypass the actor entirely through the
//! [`ChainSnap`] projection (`ChainHandle::snapshot`).
//!
//! Pre-gate probe face (I-38 batch C): a request whose answer depends only
//! on chain state that is ALREADY reflected in the published projection can
//! settle before the slot gate — the built-template cache probe is the first
//! tenant (a hit costs no slot, no queue turn, no deadline accounting). The
//! tenant proves the projection is current through [`ChainHandle::quiet_snapshot`]:
//! it reads the mutating-job start counter FIRST, then the projection; equal
//! values mean no chain-mutating job has started since the projection was
//! captured, so the chain's key fields provably equal the projection's. A
//! mutating job in flight (or one that completed meanwhile) simply sends the
//! request down the ordinary actor path — the guard can only fall back, never
//! serve on a guess.
//!
//! ORDERING GUARANTEE (design §1.1): the snapshot projection is published
//! BEFORE the reply is sent — a requester that observed its hitr/commit
//! reply never sees a snapshot older than its own commit, so the next
//! template it builds rides the new tip. The actor loop therefore runs
//! execute -> publish -> reply, and the reply pipe lives on the REQUEST (the
//! loop sends, the job closures only compute). This covers EVERY reply face,
//! typed and wire alike: the typed `read`/`mutate` values ride the same
//! request pipe (never a closure-private side channel), so an internal
//! caller that got its value back can never read a stale projection.
//!
//! Backpressure (design §1.2): the slot gate caps in-flight requests at
//! `TN_RPC_ACTOR_QUEUE_DEPTH` (default 128 — paired with the RPC admission
//! caps 64 total / 16 per IP). A saturated gate FAST-FAILS (`SubmitFail::QueueFull`)
//! — callers answer the wire with the existing `{"err":"busy","retry_ms":250}`
//! shape; nothing degrades to a fabricated tip or template (a fake tip would
//! mine an orphan). Every request carries an `Instant` deadline; a request
//! already past it at dequeue is answered with the deadline face and never
//! executed. The gate slot is owned by the QUEUED REQUEST and released by
//! the actor loop after the answer goes out — a caller that gives up
//! waiting (its own recv budget expired) never releases a slot for work
//! that is still queued or executing, so the in-flight cap stays honest
//! under saturation and retry storms.
//!
//! Fail-closed lifecycle: a panic inside any job is fatal — the process
//! exits non-zero and systemd restarts it (ledger replay at boot is
//! authoritative). A half-dead actor is never an option.
//!
//! Lock-order discipline: the small locks (metrics / scores / fans / uplink /
//! template cache) stay leaves exactly as before; the actor thread takes them
//! alone (closures run INSIDE the actor, so any lock a closure takes is
//! taken by the single writer, never concurrently with itself). The ONE
//! off-actor taker is the template cache's pre-gate probe: it only ever
//! `try_lock`s (never waits — contention is a plain miss that falls back to
//! the actor path), and under the lock it compares a key and clones an Arc,
//! so the actor's own probe/store never waits on it either.

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0

use super::*;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};

// ---------------- env faces (read once at boot; unset/unparsable -> default) ---

/// In-flight request cap (queued + executing). Default 128: with the RPC
/// admission caps at 64 total / 16 per IP, every admitted connection holds at
/// most one chain request at a time, so 128 covers two full admission windows
/// of queueing before the fast-fail face takes over.
pub const ACTOR_QUEUE_DEPTH_DEFAULT: usize = 128;

/// Template request deadline (`TN_RPC_TEMPLATE_DEADLINE_MS`): queue wait +
/// actor execution. Templates are the 55ms-class holders; 2000ms sits at
/// ~30x the healthy case, far inside the miner's own retry patience, and
/// matches the ruled 1-2s band the B1 lock-wait used.
pub const TEMPLATE_DEADLINE_MS_DEFAULT: u64 = 2_000;

/// Hit-path actor submission deadline (`TN_RPC_HIT_DEADLINE_MS`). Applied PER
/// SUBMISSION (phase1, the pre-verdict folds, the commit each get their own
/// window measured from THAT submission): the GPU verify between phase1 and
/// commit can legitimately run to the verify-budget ceiling
/// (`TN_VERIFY_TOTAL_SECS`, default 600s) and a VERIFIED commit must never be
/// dropped for time already spent verifying — the deadline bounds queue
/// waiting, not honest verify work.
pub const HIT_DEADLINE_MS_DEFAULT: u64 = 30_000;

/// Mutate/read deadline (`TN_RPC_CHAIN_LOCK_WAIT_MS` inherited: the B1
/// chain-lock wait budget becomes the actor queue deadline, same default
/// 1500ms, same ops dial).
pub const MUTATE_DEADLINE_MS_DEFAULT: u64 = 1_500;

/// Heavy internal chain-job deadline (`TN_RPC_HEAVY_DEADLINE_MS`): the
/// seconds-class internal jobs (snapshot serve/apply, chunk commit, the
/// catch-up window replay, the reorg plan/exec) that are neither the
/// 55ms-class template holders nor the 1500ms interactive mutate class.
/// Default matches the hit-path scale (30s) — these jobs are honest
/// seconds-class holders; the knob is separate from `TN_RPC_HIT_DEADLINE_MS`
/// so ops can dial the two classes independently and no non-hit job ever
/// silently borrows the hit dial (N1).
pub const HEAVY_DEADLINE_MS_DEFAULT: u64 = 30_000;

pub fn actor_queue_depth_from(env: Option<String>) -> usize {
    limits::parse_cap_from_env(env, ACTOR_QUEUE_DEPTH_DEFAULT).max(1)
}

fn deadline_ms_from(env: Option<String>, default: u64) -> u64 {
    limits::parse_cap_from_env(env, default as usize).max(1) as u64
}

pub fn template_deadline_from(env: Option<String>) -> Duration {
    Duration::from_millis(deadline_ms_from(env, TEMPLATE_DEADLINE_MS_DEFAULT))
}

pub fn hit_deadline_from(env: Option<String>) -> Duration {
    Duration::from_millis(deadline_ms_from(env, HIT_DEADLINE_MS_DEFAULT))
}

pub fn mutate_deadline_from(env: Option<String>) -> Duration {
    Duration::from_millis(deadline_ms_from(env, MUTATE_DEADLINE_MS_DEFAULT))
}

pub fn heavy_deadline_from(env: Option<String>) -> Duration {
    Duration::from_millis(deadline_ms_from(env, HEAVY_DEADLINE_MS_DEFAULT))
}

/// Cheap-read snapshot of the chain, published by the actor after EVERY
/// processed job (reads included — the invariant "the snapshot is never
/// older than the last processed job" is cheaper than per-kind bookkeeping).
/// O(1) faces (tip polls, gauge refreshes, tip-cadence announcements, the
/// follower's sequencing reads) consume this without touching the actor
/// queue.
pub struct ChainSnap {
    pub tip_height: u64,
    pub tip_hash: [u8; 32],
    /// Genesis/anchor hash (`Chain::anchor()`) — the DNS bootstrap line and
    /// the catch-up anchor face read it.
    pub anchor: [u8; 32],
    pub mempool_len: usize,
    /// The chain mempool epoch (`Chain::mempool_gen`) — the built-template
    /// cache key reads it, so the pre-gate probe needs it on the projection.
    pub mempool_gen: u64,
    /// The mutating-job start counter at capture time (see
    /// [`ChainHandle::quiet_snapshot`]). Read jobs and phase-1 acceptance
    /// never move it; every other job does, BEFORE it executes.
    pub mutate_seq: u64,
    /// The installed fast-sync checkpoint height, if any.
    pub snapshot_at: Option<u64>,
    /// The retained tip header + hash (the relay gate's binding anchor and
    /// the catch-up pagination read).
    pub last_header: Option<tnet_core::v03::HeaderV03>,
    pub last_hash: Option<[u8; 32]>,
    /// The pinned checkpoint anchor of a fast-sync replica (the catch-up
    /// fallback when no rows exist yet).
    pub snapshot_anchor: Option<SnapshotAnchor>,
}

impl ChainSnap {
    /// `mutate_seq` is the counter value the caller (the actor thread, the
    /// counter's only writer) reads at this capture.
    pub fn capture(c: &Chain, mutate_seq: u64) -> ChainSnap {
        let last = c.rows.last();
        ChainSnap {
            tip_height: c.tip_height(),
            tip_hash: c.tip_hash(),
            anchor: c.anchor(),
            mempool_len: c.mempool.len(),
            mempool_gen: c.mempool_gen,
            mutate_seq,
            snapshot_at: c.snapshot_at,
            last_header: last.map(|r| r.header.clone()),
            last_hash: last.map(|r| r.hash),
            snapshot_anchor: c.snapshot_anchor.clone(),
        }
    }
}

// ---------------- bounded slot gate (FWD_OUT shape, fast-fail face) ---------

struct GateState {
    inflight: usize,
}

/// The slot gate. `cap` bounds in-flight requests (queued + the one under
/// execution). The RAII [`ActorSlot`] releases on drop (panic-safe). No
/// waiter ever queues on this gate: a saturated gate is an immediate
/// `SubmitFail::QueueFull` (the design's fast-fail face — threads never pile
/// up anywhere, which is the whole point of the rework).
struct ActorGate {
    st: Mutex<GateState>,
    cap: usize,
}

/// RAII in-flight slot: owned by the queued [`ChainReq`] and dropped by the
/// actor loop after the answer goes out (panic-safe — a panicked loop exits
/// the process anyway). Held from successful submission until the answer is
/// on the wire, so the cap covers queued + executing work even when callers
/// abandon the wait.
struct ActorSlot {
    gate: Arc<ActorGate>,
}

impl Drop for ActorSlot {
    fn drop(&mut self) {
        let mut st = lock_ok(&self.gate.st);
        st.inflight = st.inflight.saturating_sub(1);
    }
}

impl ActorGate {
    fn new(cap: usize) -> Arc<ActorGate> {
        Arc::new(ActorGate {
            st: Mutex::new(GateState { inflight: 0 }),
            cap: cap.max(1),
        })
    }

    /// Fast-fail acquire. `None` = the gate is saturated — the caller answers
    /// busy and the metrics counter ticks. Poison recovery matches `lock_ok`
    /// (a panicked slot holder must not wedge the gate; the process exits on
    /// an actor panic anyway, this belt covers the submission side).
    fn try_acquire(self: &Arc<Self>) -> Option<ActorSlot> {
        let mut st = match self.st.lock() {
            Ok(g) => g,
            Err(p) => {
                eprintln!("WARN: poisoned actor slot gate recovered");
                p.into_inner()
            }
        };
        if st.inflight >= self.cap {
            return None;
        }
        st.inflight += 1;
        Some(ActorSlot { gate: self.clone() })
    }
}

// ---------------- requests ---------------------------------------------------

/// The typed results the acceptance chain needs back from the actor. JSON
/// jobs reply [`ChainReply::Json`]; the hit path replies typed so the caller
/// keeps the exact accept/reject semantics it had under the lock.
pub enum ChainReply {
    Json(serde_json::Value),
    /// phase1 outcome: (projected tip state, seal releases, offenders,
    /// vouch batch face) — the exact tuple `accept_block` consumed under the
    /// lock before the GPU verify.
    Phase1(Result<(StateV03, Vec<SealRelease>, Vec<[u8; 33]>, VouchBatchFace), String>),
    /// commit outcome: the block hash (or the exact `commit_row` reject text).
    Hash(Result<[u8; 32], String>),
    /// A typed internal-read result (the `read`/`mutate` Rust faces). The
    /// value is boxed `Any` — the reply pipe is inherently type-erased — and
    /// the waiting face downcasts. The actor loop sends it AFTER the
    /// snapshot publish, so the typed faces keep the module-header ordering
    /// guarantee too (B2: never a closure-private side channel).
    Typed(Box<dyn std::any::Any + Send>),
}

/// One unit of chain work. `Read`/`Mutate` closures are self-contained and
/// RETURN their reply value — the actor loop owns the reply pipe and sends
/// it after the snapshot publish (see the module header's ordering
/// guarantee).
pub enum ChainJob {
    Read(Box<dyn FnOnce(&Chain) -> ChainReply + Send>),
    Mutate(Box<dyn FnOnce(&mut Chain) -> ChainReply + Send>),
    /// `accept_phase1` + `check_fee_schedule` under one exclusive visit —
    /// the read-only projection + cheap gates phase of the acceptance chain.
    /// The projected state clone is the caller's transition input; the chain
    /// itself is untouched (the commit is the only write point).
    HitPhase1 { block: BlockV03, skip_gpu: bool },
    /// Attributable pack claims folded under the lock before the verdict
    /// lands (verbatim from the pre-actor shape). Reply-bearing (B4): the
    /// caller waits for completion inside its own deadline window — a fold
    /// that cannot land refuses the hit, so a commit can never jump a lost
    /// fold.
    FoldPackReports {
        obs: Vec<PackObservation>,
        height: u64,
    },
    /// Vouch faces a verify leg rejected at the work claim — evicted from
    /// the receive buffer before the verdict lands. Reply-bearing (B4).
    EvictVouches { pairs: Vec<([u8; 32], [u8; 33])> },
    /// Deterministic attributable poison digests folded before the verdict
    /// lands. Reply-bearing (B4).
    FoldPoison { digests: Vec<[u8; 32]>, height: u64 },
    /// The ONLY chain write point of the acceptance chain: `commit_row` under
    /// one exclusive visit. Runs after the caller's GPU verify finished.
    HitCommit {
        block: BlockV03,
        proj: StateV03,
        gpu_flag: bool,
        vouch_face: VouchBatchFace,
        data: PathBuf,
        wal: Arc<MempoolWal>,
    },
}

pub struct ChainReq {
    /// Drop-at-dequeue deadline. A request already past it is answered with
    /// the deadline face and never executed.
    pub deadline: Instant,
    pub job: ChainJob,
    /// The loop's reply pipe (None for the no-wait test face).
    pub reply: Option<Sender<ChainReply>>,
    /// The in-flight slot, owned by the QUEUED request and released by the
    /// actor loop after the answer goes out (N3: a caller that stops
    /// waiting never frees a slot for work still queued or executing).
    slot: ActorSlot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitFail {
    /// The slot gate is saturated — answer the wire busy face (fast-fail;
    /// the per-IP rate limiter paces the retries).
    QueueFull,
    /// The actor channel is gone (the process is exiting — fail-closed
    /// lifecycle). Callers answer busy; nothing can recover in-process.
    ActorGone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitFail {
    /// The caller's own recv budget expired (the actor may still be working;
    /// the wire answer is the deadline face).
    Deadline,
    ActorGone,
}

/// Typed internal-read failure: the request was refused, dropped at dequeue,
/// or the actor is gone. Internal callers log and degrade — none of these
/// is a chain-state hazard (a read never mutates).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadFail {
    Deadline,
    Gone,
}

/// One submitted request awaiting its reply. The gate slot rides the queued
/// request itself (released by the actor loop after the answer) — dropping
/// the ticket never frees a slot for work that has not completed, so the
/// in-flight cap stays honest when callers give up (N3).
pub struct JobTicket {
    rx: Option<Receiver<ChainReply>>,
    deadline: Instant,
}

impl JobTicket {
    /// Wait up to the request's own deadline for the reply. "First to fire
    /// answers" — the actor's drop-at-dequeue and this local timeout race,
    /// and neither side can hang the other (design §1.2). Only
    /// reply-bearing tickets can be waited on; no-wait tickets are consumed
    /// by dropping.
    pub fn recv(self) -> Result<ChainReply, WaitFail> {
        let rx = self.rx.expect("recv on a fire-and-forget ticket");
        let wait = self.deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(wait.max(Duration::from_millis(1))) {
            Ok(r) => Ok(r),
            Err(RecvTimeoutError::Timeout) => Err(WaitFail::Deadline),
            Err(RecvTimeoutError::Disconnected) => Err(WaitFail::ActorGone),
        }
    }
}

// ---------------- handle ------------------------------------------------------

/// Clone-able actor front. Lives in `GossipCtx.actor` (the old `chain` field's
/// seat) and in `main`'s boot faces.
#[derive(Clone)]
pub struct ChainHandle {
    tx: Sender<ChainReq>,
    gate: Arc<ActorGate>,
    snap: Arc<Mutex<Arc<ChainSnap>>>,
    metrics: Arc<Mutex<metrics::NodeMetrics>>,
    /// The mutating-job start counter the actor bumps before it executes
    /// any job that can change the chain (everything but `Read` and
    /// `HitPhase1`). Shared with the pre-gate probe face — see
    /// [`ChainHandle::quiet_snapshot`].
    mutate_seq: Arc<AtomicU64>,
}

impl ChainHandle {
    /// Spawn the actor thread with exclusive ownership of `chain`. The
    /// initial snapshot publishes BEFORE the handle escapes, so the cheap
    /// faces never see an empty projection.
    pub fn spawn(chain: Chain, metrics: Arc<Mutex<metrics::NodeMetrics>>) -> ChainHandle {
        let (tx, rx) = channel::<ChainReq>();
        let gate = ActorGate::new(actor_queue_depth());
        let mutate_seq = Arc::new(AtomicU64::new(0));
        let snap = Arc::new(Mutex::new(Arc::new(ChainSnap::capture(&chain, 0))));
        let handle = ChainHandle {
            tx,
            gate,
            snap: snap.clone(),
            metrics: metrics.clone(),
            mutate_seq: mutate_seq.clone(),
        };
        std::thread::Builder::new()
            .name("chain-actor".to_string())
            .spawn(move || actor_loop(chain, rx, snap, metrics, mutate_seq))
            .expect("chain actor thread spawn");
        handle
    }

    /// The latest published projection. Nanosecond-class: one Arc clone under
    /// a never-contended mutex (the actor holds it only to swap the Arc).
    pub fn snapshot(&self) -> Arc<ChainSnap> {
        lock_ok(&self.snap).clone()
    }

    /// The latest projection, IF the chain is quiet: `None` whenever a
    /// chain-mutating job has started since the projection was captured
    /// (in flight right now, or completed and re-published meanwhile).
    ///
    /// Order of reads is the whole proof: the counter is read FIRST (an
    /// Acquire load keeps every later access — the projection read included
    /// — behind it), the projection SECOND. Equal values mean the projection
    /// was captured while the counter already stood at the value this call
    /// read, i.e. no mutating job started between that capture and this
    /// read; the actor is single-threaded and captures after each job, so
    /// at that moment the chain's key fields (tip height/hash, mempool
    /// epoch) equal the projection's. A mutating job that starts afterwards
    /// is the same race the in-actor probe has (it lands after the decision,
    /// while the answer is in flight) — nothing older is ever served.
    pub fn quiet_snapshot(&self) -> Option<Arc<ChainSnap>> {
        let seq = self.mutate_seq.load(Ordering::Acquire);
        let snap = self.snapshot();
        (snap.mutate_seq == seq).then_some(snap)
    }

    /// Queue a request. The reply pipe rides OUTSIDE the job: the caller
    /// keeps the Receiver (in the ticket), the loop sends through the
    /// request's Sender AFTER the snapshot publish. The gate slot moves into
    /// the queued request; on a dead channel it is dropped here.
    fn submit(
        &self,
        job: ChainJob,
        deadline: Instant,
        reply: Option<(Sender<ChainReply>, Receiver<ChainReply>)>,
    ) -> Result<JobTicket, SubmitFail> {
        let Some(slot) = self.gate.try_acquire() else {
            lock_ok(&self.metrics).actor_queue_full();
            return Err(SubmitFail::QueueFull);
        };
        let (rtx, rrx) = reply.map(|(a, b)| (Some(a), Some(b))).unwrap_or((None, None));
        match self.tx.send(ChainReq {
            deadline,
            job,
            reply: rtx,
            slot,
        }) {
            Ok(()) => Ok(JobTicket { rx: rrx, deadline }),
            Err(_) => {
                // The request never entered the queue: its slot dies here.
                Err(SubmitFail::ActorGone)
            }
        }
    }

    // -- typed faces for INTERNAL callers ------------------------------------

    /// Typed read face for INTERNAL callers that need Rust values back (the
    /// broadcast committed-face fetch, follower plan steps, catch-up
    /// windows) — the JSON faces (`read_json`/`mutate_json`) are for wire
    /// verbs. The value rides the actor's OWN reply pipe, sent after the
    /// snapshot publish: a caller holding the returned value can never read
    /// a projection older than the job it just ran (B2).
    pub fn read<R: Send + 'static>(
        &self,
        f: impl FnOnce(&Chain) -> R + Send + 'static,
        deadline: Instant,
    ) -> Result<R, ReadFail> {
        let job = ChainJob::Read(Box::new(move |c: &Chain| ChainReply::Typed(Box::new(f(c)))));
        self.run_typed(job, deadline)
    }

    /// Typed mutate face for INTERNAL callers (tx admit, vouch rx, reorg
    /// exec, catch-up replay) — the JSON faces are for wire verbs. The
    /// snapshot publish precedes the reply inside the actor loop, so the
    /// caller's next cheap read observes the mutation (B2).
    pub fn mutate<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Chain) -> R + Send + 'static,
        deadline: Instant,
    ) -> Result<R, ReadFail> {
        let job = ChainJob::Mutate(Box::new(move |c: &mut Chain| {
            ChainReply::Typed(Box::new(f(c)))
        }));
        self.run_typed(job, deadline)
    }

    fn run_typed<R: Send + 'static>(
        &self,
        job: ChainJob,
        deadline: Instant,
    ) -> Result<R, ReadFail> {
        // Queue-full and actor-gone both degrade the same way for internal
        // callers (log and skip) — one failure class here.
        let ticket = self
            .submit(job, deadline, Some(channel()))
            .map_err(|_| ReadFail::Gone)?;
        match ticket.recv() {
            Ok(ChainReply::Typed(v)) => match v.downcast::<R>() {
                Ok(v) => Ok(*v),
                // Unreachable by construction (the pipe carries exactly one
                // typed value of R per request) — degrade, never misuse.
                Err(_) => Err(ReadFail::Gone),
            },
            // Dropped at dequeue: the deadline face answers on this same
            // pipe in its wire shape.
            Ok(ChainReply::Json(_)) => Err(ReadFail::Deadline),
            Ok(_) => Err(ReadFail::Gone),
            Err(WaitFail::Deadline) => Err(ReadFail::Deadline),
            Err(WaitFail::ActorGone) => Err(ReadFail::Gone),
        }
    }

    // -- JSON faces (RPC/gossip verbs) ---------------------------------------

    /// Read-only job, JSON reply. Busy/deadline/gone map into the wire error
    /// shapes here so every verb arm stays a one-liner.
    pub fn read_json(
        &self,
        f: impl FnOnce(&Chain) -> serde_json::Value + Send + 'static,
        deadline: Instant,
    ) -> serde_json::Value {
        let job = ChainJob::Read(Box::new(move |c| ChainReply::Json(f(c))));
        match self.submit(job, deadline, Some(channel())) {
            Ok(ticket) => match ticket.recv() {
                Ok(ChainReply::Json(v)) => v,
                Ok(_) => rpc_busy_resp(),
                Err(WaitFail::Deadline) => rpc_deadline_resp(),
                Err(WaitFail::ActorGone) => rpc_busy_resp(),
            },
            Err(_) => rpc_busy_resp(),
        }
    }

    /// Mutating job, JSON reply. The snapshot is re-published by the actor
    /// BEFORE the reply, so a later job submitted into the FIFO — and the
    /// caller's next cheap read — observes the mutation.
    pub fn mutate_json(
        &self,
        f: impl FnOnce(&mut Chain) -> serde_json::Value + Send + 'static,
        deadline: Instant,
    ) -> serde_json::Value {
        let job = ChainJob::Mutate(Box::new(move |c| ChainReply::Json(f(c))));
        match self.submit(job, deadline, Some(channel())) {
            Ok(ticket) => match ticket.recv() {
                Ok(ChainReply::Json(v)) => v,
                Ok(_) => rpc_busy_resp(),
                Err(WaitFail::Deadline) => rpc_deadline_resp(),
                Err(WaitFail::ActorGone) => rpc_busy_resp(),
            },
            Err(_) => rpc_busy_resp(),
        }
    }

    // -- acceptance chain faces ----------------------------------------------

    /// phase1 of the acceptance chain: read-only projection + cheap gates in
    /// one exclusive visit. `Err(SubmitFail)` = the wire busy face; the
    /// inner `Err(String)` = the exact accept_phase1/check_fee_schedule
    /// reject text (or the deadline face, dropped at dequeue).
    pub fn hit_phase1(
        &self,
        block: BlockV03,
        skip_gpu: bool,
        deadline: Instant,
    ) -> Result<Result<(StateV03, Vec<SealRelease>, Vec<[u8; 33]>, VouchBatchFace), String>, SubmitFail>
    {
        let job = ChainJob::HitPhase1 {
            block,
            skip_gpu,
        };
        let ticket = self.submit(job, deadline, Some(channel()))?;
        match ticket.recv() {
            Ok(ChainReply::Phase1(r)) => Ok(r),
            Ok(_) => Err(SubmitFail::ActorGone),
            Err(WaitFail::Deadline) => Ok(Err("deadline exceeded".to_string())),
            Err(WaitFail::ActorGone) => Err(SubmitFail::ActorGone),
        }
    }

    /// The commit: the only write point of the acceptance chain. The snapshot
    /// publish that precedes the reply (inside the actor loop) guarantees the
    /// requester's next template sees the committed tip.
    pub fn hit_commit(
        &self,
        block: BlockV03,
        proj: StateV03,
        gpu_flag: bool,
        vouch_face: VouchBatchFace,
        data: PathBuf,
        wal: Arc<MempoolWal>,
        deadline: Instant,
    ) -> Result<Result<[u8; 32], String>, SubmitFail> {
        let job = ChainJob::HitCommit {
            block,
            proj,
            gpu_flag,
            vouch_face,
            data,
            wal,
        };
        let ticket = self.submit(job, deadline, Some(channel()))?;
        match ticket.recv() {
            Ok(ChainReply::Hash(r)) => Ok(r),
            Ok(_) => Err(SubmitFail::ActorGone),
            Err(WaitFail::Deadline) => Ok(Err("deadline exceeded".to_string())),
            Err(WaitFail::ActorGone) => Err(SubmitFail::ActorGone),
        }
    }

    // -- pre-verdict fold faces (hygiene that must land before the verdict) --

    /// Pre-verdict hygiene folds, reply-bearing (B4): each submission waits
    /// for the fold's completion inside its own deadline window. A fold that
    /// cannot land (saturated gate, drop-at-dequeue, dead actor) is a typed
    /// refusal the caller maps onto the hit's busy face — so a commit can
    /// never jump a lost fold. This is the pre-actor lock path's synchronous
    /// ordering, made explicit; the FIFO no longer carries the guarantee
    /// alone, the completion does.
    pub fn fold_pack_reports(
        &self,
        obs: Vec<PackObservation>,
        height: u64,
        deadline: Instant,
    ) -> Result<(), SubmitFail> {
        let job = ChainJob::FoldPackReports { obs, height };
        self.wait_fold(job, deadline)
    }

    pub fn evict_vouches(
        &self,
        pairs: Vec<([u8; 32], [u8; 33])>,
        deadline: Instant,
    ) -> Result<(), SubmitFail> {
        let job = ChainJob::EvictVouches { pairs };
        self.wait_fold(job, deadline)
    }

    pub fn fold_poison(
        &self,
        digests: Vec<[u8; 32]>,
        height: u64,
        deadline: Instant,
    ) -> Result<(), SubmitFail> {
        let job = ChainJob::FoldPoison { digests, height };
        self.wait_fold(job, deadline)
    }

    /// Shared completion wait for the fold faces. The fold's own completion
    /// answers the `{"folded":true}` marker; ANY other JSON answer on a fold
    /// pipe is the drop-at-dequeue deadline face. Both the deadline-class
    /// fail and the gate refusal map onto the busy class (`QueueFull`) —
    /// every caller answers the same wire face for both, and neither means
    /// the fold landed.
    fn wait_fold(&self, job: ChainJob, deadline: Instant) -> Result<(), SubmitFail> {
        match self.submit(job, deadline, Some(channel())) {
            Ok(ticket) => match ticket.recv() {
                Ok(ChainReply::Json(v))
                    if v.get("folded").and_then(|f| f.as_bool()) == Some(true) =>
                {
                    Ok(())
                }
                Ok(ChainReply::Json(_)) => Err(SubmitFail::QueueFull),
                Ok(_) => Err(SubmitFail::ActorGone),
                Err(WaitFail::Deadline) => Err(SubmitFail::QueueFull),
                Err(WaitFail::ActorGone) => Err(SubmitFail::ActorGone),
            },
            Err(e) => Err(e),
        }
    }

    // -- test faces -----------------------------------------------------------

    /// Test-only: submit a mutating job and wait for its completion OUTSIDE
    /// any JSON face (the rigs set chain state directly the way the old
    /// `lock_ok(&ctx.chain)` sites did). The reply arrives AFTER the snapshot
    /// publish, so a following cheap read observes the mutation.
    #[cfg(test)]
    pub fn test_mutate(&self, f: impl FnOnce(&mut Chain) + Send + 'static) {
        let job = ChainJob::Mutate(Box::new(move |c| {
            f(c);
            ChainReply::Json(serde_json::Value::Null)
        }));
        let ticket = self
            .submit(job, Instant::now() + Duration::from_secs(60), Some(channel()))
            .expect("test mutate submits");
        ticket.recv().expect("test mutate completes");
    }

    /// Test-only: no-wait mutate (the parking-stall helper's submission —
    /// the caller parks INSIDE the job and holds the actor).
    #[cfg(test)]
    pub fn test_mutate_nowait(&self, f: impl FnOnce(&mut Chain) + Send + 'static) {
        let job = ChainJob::Mutate(Box::new(move |c| {
            f(c);
            ChainReply::Json(serde_json::Value::Null)
        }));
        self.submit(job, Instant::now() + Duration::from_secs(120), None)
            .expect("test mutate (no-wait) submits");
    }

    /// Test-only: submit a read job and return its result (the rigs assert
    /// chain state the way the old `lock_ok(&ctx.chain)` sites did). The
    /// typed face keeps the ordering guarantee (reply after publish).
    #[cfg(test)]
    pub fn test_read<R: Send + 'static>(&self, f: impl FnOnce(&Chain) -> R + Send + 'static) -> R {
        self.read(f, Instant::now() + Duration::from_secs(60))
            .expect("test read completes")
    }
}

pub fn actor_queue_depth() -> usize {
    actor_queue_depth_from(std::env::var("TN_RPC_ACTOR_QUEUE_DEPTH").ok())
}

/// Whether executing this job can change the chain. `Read` closures and the
/// phase-1 acceptance visit only borrow the chain; everything else takes it
/// exclusively and therefore moves the mutating-job start counter before it
/// runs (a `Mutate` closure's intent is opaque to the loop, so every one of
/// them counts — the template job included).
fn job_mutates(job: &ChainJob) -> bool {
    !matches!(job, ChainJob::Read(_) | ChainJob::HitPhase1 { .. })
}

// ---------------- actor loop ---------------------------------------------------

/// The single-writer loop. Owns the `Chain` for the process lifetime; the
/// metrics Arc comes in with the spawn (per-actor, never a process global —
/// tests spawn many actors and each counts on its own face).
fn actor_loop(
    mut chain: Chain,
    rx: Receiver<ChainReq>,
    snap: Arc<Mutex<Arc<ChainSnap>>>,
    metrics: Arc<Mutex<metrics::NodeMetrics>>,
    mutate_seq: Arc<AtomicU64>,
) {
    // busy-ratio window (design §1.2: 1s window, busy_ms/1000). The window
    // is rolled at the TOP of the loop — including on a quiet queue (the
    // recv poll below) — so the ratio falls back to 0 when a load burst
    // ends instead of sticking at its peak on the status face (N6).
    let mut window_start = Instant::now();
    let mut busy_ms: u64 = 0;
    // Idle poll: the loop wakes at least this often to roll the window.
    const IDLE_POLL: Duration = Duration::from_millis(250);
    loop {
        let now = Instant::now();
        if now.duration_since(window_start) >= Duration::from_secs(1) {
            let pct = (busy_ms.min(1000)) / 10;
            lock_ok(&metrics).set_actor_busy_ratio(pct);
            window_start = now;
            busy_ms = 0;
        }
        let req = match rx.recv_timeout(IDLE_POLL) {
            Ok(r) => r,
            // Quiet queue: the window roll above already published the
            // (zero) ratio; nothing else to do.
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return, // every sender dropped — process is exiting
        };
        let ChainReq {
            deadline,
            job,
            reply,
            slot,
        } = req;
        let t0 = Instant::now();
        if Instant::now() > deadline {
            // Drop-at-dequeue: never execute stale work. The deadline face
            // answers through the request's own reply pipe.
            lock_ok(&metrics).actor_deadline_dropped();
            answer_deadline(&job, reply);
        } else {
            let chain_ref = &mut chain;
            // Mark the chain dirty BEFORE the job runs: a pre-gate probe that
            // read the counter past this bump sees a value no published
            // projection carries yet and falls back to this queue (never a
            // stale serve). The Release publish pairs with the probe's
            // Acquire read.
            if job_mutates(&job) {
                mutate_seq.fetch_add(1, Ordering::Release);
            }
            let outcome =
                std::panic::catch_unwind(AssertUnwindSafe(move || execute_job(chain_ref, job)));
            let out = match outcome {
                Ok(out) => out,
                Err(_) => {
                    // Fail-closed: a panicked job means the exclusive owner
                    // may be inconsistent — exit non-zero, let systemd
                    // restart, let the ledger replay rebuild. A half-dead
                    // actor is worse than a dead node.
                    eprintln!(
                        "chain actor: job panicked — exiting (fail-closed; ledger replay at restart is authoritative)"
                    );
                    std::process::exit(3);
                }
            };
            // Publish BEFORE the reply (the ordering guarantee): a requester
            // that observed its reply never sees a stale projection. The
            // capture stamps the counter as it stands now — the only writer
            // is this thread — so a quiet read of this projection means
            // "no mutating job has started since this job finished".
            *lock_ok(&snap) = Arc::new(ChainSnap::capture(
                &chain,
                mutate_seq.load(Ordering::Relaxed),
            ));
            if let (Some(reply), Some(out)) = (reply, out) {
                let _ = reply.send(out);
            }
        }
        // The slot releases here — after the answer — never at the caller's
        // patience (N3: an abandoned waiter does not shrink the gate).
        drop(slot);
        busy_ms = busy_ms.saturating_add(t0.elapsed().as_millis() as u64);
    }
}

/// Execute one job body against the exclusively-owned chain and produce the
/// reply value. The folds answer the `{"folded":true}` completion marker.
fn execute_job(chain: &mut Chain, job: ChainJob) -> Option<ChainReply> {
    match job {
        ChainJob::Read(f) => Some(f(chain)),
        ChainJob::Mutate(f) => Some(f(chain)),
        ChainJob::HitPhase1 { block, skip_gpu } => {
            let out = (|| -> Result<(StateV03, Vec<SealRelease>, Vec<[u8; 33]>, VouchBatchFace), String> {
                let (releases, offenders, vouch_face) =
                    accept_phase1(chain, &block, !skip_gpu)?;
                // The fee schedule rides the cheap gates (under the
                // same exclusive visit, before any expensive step) —
                // verbatim from the pre-actor shape.
                check_fee_schedule(chain, &block)?;
                Ok((chain.state.clone(), releases, offenders, vouch_face))
            })();
            Some(ChainReply::Phase1(out))
        }
        ChainJob::FoldPackReports { obs, height } => {
            fold_pack_reports(chain, obs, height);
            Some(ChainReply::Json(serde_json::json!({ "folded": true })))
        }
        ChainJob::EvictVouches { pairs } => {
            let Chain { vouch_buffer, .. } = chain;
            for (bh, signer) in pairs.iter() {
                let removed = vouch_buffer.evict_vouch(bh, signer);
                println!(
                    "verify vouch reject: evicted {removed} buffered face(s) for signer {} on block {}",
                    hexs(signer),
                    hexs(bh)
                );
            }
            Some(ChainReply::Json(serde_json::json!({ "folded": true })))
        }
        ChainJob::FoldPoison { digests, height } => {
            for digest in digests {
                chain.claim_poisoned.insert(digest, height);
            }
            Some(ChainReply::Json(serde_json::json!({ "folded": true })))
        }
        ChainJob::HitCommit {
            block,
            proj,
            gpu_flag,
            vouch_face,
            data,
            wal,
        } => {
            let out = commit_row(chain, &data, &wal, &block, proj, gpu_flag, &vouch_face);
            Some(ChainReply::Hash(out))
        }
    }
}

/// Deadline answers for requests dropped at dequeue: JSON jobs get the wire
/// deadline shape, typed acceptance jobs get the typed reject text — THE
/// VARIANT THE CALLER MATCHES (B1: a HitCommit dropped at dequeue answers
/// `Hash`, not `Phase1`; a `Phase1` reject on the commit pipe mapped onto
/// the busy face and hid the deadline from the operator). Folds (now
/// reply-bearing) get the wire deadline shape, which `wait_fold` reads as
/// "did not land".
fn answer_deadline(job: &ChainJob, reply: Option<Sender<ChainReply>>) {
    let Some(reply) = reply else { return };
    let msg = match job {
        ChainJob::HitPhase1 { .. } => {
            Some(ChainReply::Phase1(Err("deadline exceeded".to_string())))
        }
        ChainJob::HitCommit { .. } => Some(ChainReply::Hash(Err("deadline exceeded".to_string()))),
        _ => Some(ChainReply::Json(rpc_deadline_resp())),
    };
    if let Some(msg) = msg {
        let _ = reply.send(msg);
    }
}

// ---------------- unit tests -----------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn spawn_for_test() -> (ChainHandle, Arc<Mutex<metrics::NodeMetrics>>) {
        let m = Arc::new(Mutex::new(metrics::NodeMetrics::new()));
        let h = ChainHandle::spawn(crate::fresh_replay_chain(), m.clone());
        (h, m)
    }

    // The snapshot publishes at spawn and after every job — and crucially
    // BEFORE the reply: a mutate's completion implies its snapshot is out.
    #[test]
    fn snapshot_tracks_mutations_without_queueing() {
        let (h, _m) = spawn_for_test();
        assert_eq!(h.snapshot().snapshot_at, None, "fresh chain: no checkpoint");
        h.test_mutate(|c| c.snapshot_at = Some(7));
        let after = h.snapshot();
        assert_eq!(
            after.snapshot_at,
            Some(7),
            "snapshot republished before the mutate's reply"
        );
        assert_eq!(after.tip_height, h.test_read(|c| c.tip_height()));
    }

    // Read/Mutate round trips answer in FIFO order (a mutate submitted
    // before a read lands before it — the single writer's guarantee).
    #[test]
    fn read_mutate_round_trip_is_fifo() {
        let (h, _m) = spawn_for_test();
        h.test_mutate(|c| c.mempool_gen = 41);
        let gen = h.test_read(|c| c.mempool_gen);
        assert_eq!(gen, 41);
    }

    // A saturated gate fast-fails (never queues) and counts the refusal.
    #[test]
    fn queue_full_fast_fails_and_counts() {
        let (h, m) = spawn_for_test();
        // Park the actor inside one job, then fill the gate to its cap.
        let park: &'static Mutex<()> = Box::leak(Box::new(Mutex::new(())));
        let guard = lock_ok(park);
        let (parked_tx, parked_rx) = channel::<()>();
        let job = ChainJob::Mutate(Box::new(move |_c| {
            let _ = parked_tx.send(());
            let _guard = lock_ok(park);
            ChainReply::Json(serde_json::Value::Null)
        }));
        let _park_ticket = h
            .submit(job, Instant::now() + Duration::from_secs(60), None)
            .expect("parking job submits");
        parked_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("actor picked up the parking job");
        // Fill the remaining slots with tickets held open (closures that
        // never reply, queued behind the parked actor).
        let mut held = Vec::new();
        let cap = actor_queue_depth();
        for _ in 1..cap {
            held.push(
                h.submit(
                    ChainJob::Read(Box::new(|_| ChainReply::Json(serde_json::Value::Null))),
                    Instant::now() + Duration::from_secs(60),
                    None,
                )
                .expect("filler submits"),
            );
        }
        // One more: the gate is full — fast-fail, counted.
        let t0 = Instant::now();
        let refused = h.submit(
            ChainJob::Read(Box::new(|_| ChainReply::Json(serde_json::Value::Null))),
            Instant::now() + Duration::from_secs(60),
            None,
        );
        let err = match refused {
            Err(e) => e,
            Ok(_) => panic!("saturated gate refuses"),
        };
        assert_eq!(err, SubmitFail::QueueFull);
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "the refusal is FAST (no queueing behind the gate)"
        );
        assert_eq!(lock_ok(&m).actor_queue_full_total(), 1);
        // Lift the park: everything drains, the gate returns to zero.
        drop(guard);
        drop(held);
        drop(_park_ticket);
    }

    // A request already past its deadline at dequeue is dropped, not
    // executed, and counted. Deterministic: a FIFO barrier (a completing
    // mutate submitted after the expired request) proves the expired one
    // was dequeued first.
    #[test]
    fn expired_requests_drop_at_dequeue_and_count() {
        let (h, m) = spawn_for_test();
        let job = ChainJob::Mutate(Box::new(|c| {
            c.mempool_gen = 777; // must NEVER run
            ChainReply::Json(serde_json::Value::Null)
        }));
        let past = Instant::now() - Duration::from_secs(1);
        let t = h
            .submit(job, past, Some(channel()))
            .expect("expired request still submits");
        // FIFO barrier: the mutate lands behind the expired request; once it
        // completes, the expired request was already dequeued (and dropped).
        h.test_mutate(|c| c.mempool_gen = 41);
        drop(t);
        assert_eq!(lock_ok(&m).actor_deadline_dropped_total(), 1);
        assert_eq!(
            h.test_read(|c| c.mempool_gen),
            41,
            "the expired job never ran; the barrier mutate did"
        );
    }

    // The typed acceptance face answers the deadline reject through the
    // reply channel (never a queue hang) when the deadline is already past.
    #[test]
    fn phase1_deadline_answers_typed_reject() {
        let (h, m) = spawn_for_test();
        let params = crate::AssembleParams {
            height: 9_999_999,
            prev: [7u8; 32],
            ts: crate::now_s() + 1,
            bits: tnet_core::START_BITS as u8,
            miner: [0x02; 33],
            state_root: None,
            base_fee: 0,
            fee_burned: 0,
        };
        let b = crate::assemble_block(
            &params,
            &tnet_core::v03::BodyV03 {
                service_vouches: vec![],
                txs: vec![],
                seals: vec![],
                vouches: vec![],
                seal_votes: vec![],
            },
        )
        .expect("assemble actor test block");
        let phase = h
            .hit_phase1(b, true, Instant::now() - Duration::from_secs(1))
            .expect("phase1 submits");
        assert_eq!(
            phase.unwrap_err(),
            "deadline exceeded",
            "drop-at-dequeue answers the typed deadline face"
        );
        // FIFO barrier: proves the expired request was dequeued (dropped and
        // counted) before the counter assertion — no scheduling race.
        h.test_mutate(|c| c.mempool_gen = 41);
        assert_eq!(lock_ok(&m).actor_deadline_dropped_total(), 1);
        assert_eq!(h.test_read(|c| c.mempool_gen), 41);
    }

    // B1: a HitCommit dropped at dequeue answers the Hash variant — the
    // exact shape the commit caller matches. The Phase1 variant on the
    // commit pipe used to fall through to the ActorGone arm and surface as
    // "chain actor busy (hit commit refused)", hiding the deadline.
    #[test]
    fn commit_deadline_answers_typed_hash_reject() {
        let (h, m) = spawn_for_test();
        let params = crate::AssembleParams {
            height: 9_999_999,
            prev: [7u8; 32],
            ts: crate::now_s() + 1,
            bits: tnet_core::START_BITS as u8,
            miner: [0x02; 33],
            state_root: None,
            base_fee: 0,
            fee_burned: 0,
        };
        let b = crate::assemble_block(
            &params,
            &tnet_core::v03::BodyV03 {
                service_vouches: vec![],
                txs: vec![],
                seals: vec![],
                vouches: vec![],
                seal_votes: vec![],
            },
        )
        .expect("assemble actor test block");
        let dir = std::env::temp_dir().join(format!(
            "i38_actor_commit_dl_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let res = h
            .hit_commit(
                b,
                StateV03::default(),
                false,
                VouchBatchFace::default(),
                dir.clone(),
                std::sync::Arc::new(MempoolWal::new(dir.join("wal.jsonl"))),                Instant::now() - Duration::from_secs(1),
            )
            .expect("commit submits");
        assert_eq!(
            res.unwrap_err(),
            "deadline exceeded",
            "the commit's deadline face is the typed Hash reject, not a busy"
        );
        // FIFO barrier: the expired commit was dequeued (dropped, counted)
        // before the counters are read — no scheduling race.
        h.test_mutate(|c| c.mempool_gen = 41);
        assert_eq!(lock_ok(&m).actor_deadline_dropped_total(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    // B2: the PUBLIC typed mutate answers only after the snapshot publish —
    // the moment the caller holds its return value, the projection is never
    // older than the mutation it just ran.
    #[test]
    fn typed_mutate_publishes_snapshot_before_reply() {
        let (h, _m) = spawn_for_test();
        let marker = 9_999u64;
        let prev: Result<u64, ReadFail> = h.mutate(
            move |c| {
                let prev = c.tip_height();
                c.snapshot_at = Some(marker);
                prev
            },
            Instant::now() + Duration::from_secs(30),
        );
        let prev = prev.expect("typed mutate completes");
        let snap = h.snapshot();
        assert_eq!(
            snap.snapshot_at,
            Some(marker),
            "the snapshot publish precedes the typed reply (B2: no stale projection after a mutate)"
        );
        assert_eq!(snap.tip_height, prev, "the capture rode the same publish");
    }

    // B2 (read twin): the typed read answers after the publish of ITS OWN
    // visit, so the value and the projection agree on the tip.
    #[test]
    fn typed_read_and_snapshot_agree_after_the_reply() {
        let (h, _m) = spawn_for_test();
        h.test_mutate(|c| c.snapshot_at = Some(77));
        let tip: Result<u64, ReadFail> =
            h.read(|c| c.tip_height(), Instant::now() + Duration::from_secs(30));
        let tip = tip.expect("typed read completes");
        let snap = h.snapshot();
        assert_eq!(snap.tip_height, tip, "reply and projection are one visit apart");
        assert_eq!(snap.snapshot_at, Some(77));
    }

    // I-38 batch C: the pre-gate probe's quietness proof. The projection
    // carries the mempool epoch (the template cache key reads it) and the
    // mutating-job counter it was captured with; `quiet_snapshot` answers
    // only while no mutating job has started since that capture — never
    // while one is in flight, again once the actor drained. A READ job in
    // flight leaves it alone: the storm's status/pool reads must not push
    // template hits back into the queue.
    #[test]
    fn quiet_snapshot_refuses_only_while_a_mutating_job_is_in_flight() {
        let (h, _m) = spawn_for_test();
        let quiet = h.quiet_snapshot().expect("a fresh actor is quiet");
        assert_eq!(quiet.mutate_seq, 0, "no mutating job has run at spawn");
        h.test_mutate(|c| c.mempool_gen = 41);
        let quiet = h
            .quiet_snapshot()
            .expect("quiet again once the mutate's reply is in");
        assert_eq!(quiet.mempool_gen, 41, "the epoch rides the projection");
        assert_eq!(quiet.mutate_seq, 1, "one mutating job has started so far");
        // Park the actor INSIDE a mutating job: the counter moved before the
        // job ran, so the quiet face must refuse until the job drains.
        let park: &'static Mutex<()> = Box::leak(Box::new(Mutex::new(())));
        let guard = lock_ok(park);
        let (parked_tx, parked_rx) = channel::<()>();
        h.test_mutate_nowait(move |_c| {
            let _ = parked_tx.send(());
            let _guard = lock_ok(park);
        });
        parked_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("actor picked up the parking job");
        assert!(
            h.quiet_snapshot().is_none(),
            "a mutating job in flight is never quiet"
        );
        drop(guard);
        // FIFO barrier: a completing mutate proves the parked job drained,
        // and its reply lands after the re-publish — the face is quiet again.
        h.test_mutate(|_| {});
        let quiet = h.quiet_snapshot().expect("quiet once the actor drained");
        assert_eq!(quiet.mutate_seq, 3, "parked job + barrier both counted");
        // The same park through a READ job: the counter stays put and the
        // quiet face holds for the whole stall.
        let park2: &'static Mutex<()> = Box::leak(Box::new(Mutex::new(())));
        let guard2 = lock_ok(park2);
        let (inside_tx, inside_rx) = channel::<()>();
        let h2 = h.clone();
        let reader = std::thread::spawn(move || {
            h2.read(
                move |_c| {
                    let _ = inside_tx.send(());
                    let _held = lock_ok(park2);
                    0u64
                },
                Instant::now() + Duration::from_secs(60),
            )
        });
        inside_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("actor picked up the parking read");
        let quiet = h
            .quiet_snapshot()
            .expect("a read job in flight is still quiet");
        assert_eq!(quiet.mutate_seq, 3, "a read job never moves the counter");
        drop(guard2);
        reader
            .join()
            .expect("reader thread")
            .expect("parked read completes");
    }

    // B4: the pre-verdict folds are completion-confirmed — the caller's
    // wait returns only after the fold executed inside the actor, so a
    // following submission (the commit) can never jump a lost fold.
    #[test]
    fn fold_poison_completes_before_the_wait_returns() {
        let (h, _m) = spawn_for_test();
        let digest = [9u8; 32];
        h.fold_poison(vec![digest], 123, Instant::now() + Duration::from_secs(30))
            .expect("fold completes inside its window");
        assert!(
            h.test_read(move |c| c.claim_poisoned.contains_key(&digest)),
            "the fold landed before the completion wait returned (B4)"
        );
    }

    // B4 (refusal face): a fold already past its deadline at dequeue does
    // NOT report completion — it answers the busy class, the caller refuses
    // the hit, no commit can ride a lost fold.
    #[test]
    fn expired_fold_refuses_instead_of_reporting_completion() {
        let (h, _m) = spawn_for_test();
        let past = Instant::now() - Duration::from_secs(1);
        let err = h
            .fold_poison(vec![[1u8; 32]], 5, past)
            .expect_err("an expired fold cannot complete");
        assert_eq!(err, SubmitFail::QueueFull, "the deadline class is the busy class");
        // FIFO barrier: the expired fold was dequeued (dropped, counted) and
        // its poison NEVER landed.
        h.test_mutate(|c| c.mempool_gen = 41);
        assert!(!h.test_read(|c| c.claim_poisoned.contains_key(&[1u8; 32])));
        assert_eq!(h.test_read(|c| c.mempool_gen), 41);
    }

    // N6: the actor counts onto the SAME NodeMetrics Arc the status face
    // serves — the counters flow into the served snapshot segment, not into
    // a parallel counter set.
    #[test]
    fn actor_counters_land_on_the_shared_status_face() {
        let (h, m) = spawn_for_test();
        let past = Instant::now() - Duration::from_secs(1);
        let t = h
            .submit(
                ChainJob::Read(Box::new(|_| ChainReply::Json(serde_json::Value::Null))),
                past,
                Some(channel()),
            )
            .expect("expired read submits");
        h.test_mutate(|c| c.mempool_gen = 41); // FIFO barrier
        drop(t);
        assert_eq!(lock_ok(&m).actor_deadline_dropped_total(), 1);
        let seg = lock_ok(&m).snapshot()["actor"].clone();
        assert_eq!(
            seg["deadline_dropped_total"],
            serde_json::json!(1),
            "the served status face moves with the shared Arc (N6 end-to-end)"
        );
        assert_eq!(seg["queue_full_total"], serde_json::json!(0));
        assert_eq!(seg["busy_ratio_pct"], serde_json::json!(0));
    }
}
