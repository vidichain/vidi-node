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
//!   reorg exec, catch-up replay, staging install). The snapshot face is
//!   re-published after every job.
//! - [`ChainJob::HitPhase1`] / [`ChainJob::HitCommit`] — the acceptance
//!   chain's two lock-holding phases, split into two actor round trips; the
//!   GPU verify delegation stays on the caller thread between them (seconds
//!   of verify never park the actor).
//!
//! Cheap reads (tip/poll faces) bypass the actor entirely through the
//! [`ChainSnap`] projection published after every job (`ChainHandle::snapshot`).
//!
//! Backpressure (design §1.2): the slot gate caps in-flight requests at
//! `TN_RPC_ACTOR_QUEUE_DEPTH` (default 128 — paired with the RPC admission
//! caps 64 total / 16 per IP). A saturated gate FAST-FAILS (`SubmitFail::QueueFull`)
//! — callers answer the wire with the existing `{"err":"busy","retry_ms":250}`
//! shape; nothing degrades to a fabricated tip or template (a fake tip would
//! mine an orphan). Every request carries an `Instant` deadline; a request
//! already past it at dequeue is dropped with a deadline answer and never
//! executed.
//!
//! Fail-closed lifecycle: a panic inside any job is fatal — the process
//! exits non-zero and systemd restarts it (ledger replay at boot is
//! authoritative). A half-dead actor is never an option.
//!
//! Lock-order discipline: the small locks (metrics / scores / fans / uplink /
//! template cache) stay leaves exactly as before; the actor thread takes them
//! alone (closures run INSIDE the actor, so any lock a closure takes is
//! taken by the single writer, never concurrently with itself).

// Copyright 2026 The VIDI Project Authors
// SPDX-License-Identifier: Apache-2.0

use super::*;
use std::panic::AssertUnwindSafe;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};

// ---------------- env faces (read once at boot; unset/unparsable -> default) ---

/// In-flight request cap (queued + executing). Default 128: with the RPC
/// admission caps at 64 total / 16 per IP, every admitted connection holds at
/// most one chain request at a time, so 128 covers two full admission windows
/// of queueing before the fast-fail face takes over.
pub const ACTOR_QUEUE_DEPTH_DEFAULT: usize = 128;

/// Template request deadline (queue wait + actor execution). Templates are
/// the 55ms-class holders; 2000ms sits at ~30x the healthy case, far inside
/// the miner's own retry patience, and matches the ruled 1-2s band the B1
/// lock-wait used (`TN_RPC_TEMPLATE_DEADLINE_MS`).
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
    pub fn capture(c: &Chain) -> ChainSnap {
        let last = c.rows.last();
        ChainSnap {
            tip_height: c.tip_height(),
            tip_hash: c.tip_hash(),
            anchor: c.anchor(),
            mempool_len: c.mempool.len(),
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

/// RAII in-flight slot: held from successful submission until the caller
/// drops the [`JobTicket`] (i.e. after the reply is consumed). A panicked or
/// abandoned waiter releases its slot through the Drop, never wedging the
/// gate.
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
}

/// One unit of chain work. `Read`/`Mutate` closures are self-contained: they
/// capture the Arcs they need (ledger path, WAL, template-cache face,
/// uplink-tip observation) — the actor owns nothing about verb semantics.
pub enum ChainJob {
    Read(Box<dyn FnOnce(&Chain) -> serde_json::Value + Send>),
    Mutate(Box<dyn FnOnce(&mut Chain) -> serde_json::Value + Send>),
    /// `accept_phase1` + `check_fee_schedule` under one exclusive visit —
    /// the read-only projection + cheap gates phase of the acceptance chain.
    /// The projected state clone is the caller's transition input; the chain
    /// itself is untouched (the commit is the only write point).
    HitPhase1 {
        block: BlockV03,
        skip_gpu: bool,
        reply: Sender<ChainReply>,
    },
    /// Attributable pack claims folded under the lock before the verdict
    /// lands (verbatim from the pre-actor shape).
    FoldPackReports {
        obs: Vec<PackObservation>,
        height: u64,
    },
    /// Vouch faces a verify leg rejected at the work claim — evicted from
    /// the receive buffer before the verdict lands.
    EvictVouches { pairs: Vec<([u8; 32], [u8; 33])> },
    /// Deterministic attributable poison digests folded before the verdict
    /// lands.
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
        reply: Sender<ChainReply>,
    },
}

pub struct ChainReq {
    /// Drop-at-dequeue deadline. A request already past it is answered with
    /// the deadline face and never executed.
    pub deadline: Instant,
    pub job: ChainJob,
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

/// One submitted request awaiting its reply. Owns the gate slot — dropping
/// the ticket (with or without consuming the reply) releases the slot.
/// Fire-and-forget submissions (the folds) drop the ticket immediately: the
/// slot is then held only for the enqueue instant, and the actor's FIFO
/// guarantees the folds land before the commit that follows them.
pub struct JobTicket {
    rx: Option<Receiver<ChainReply>>,
    deadline: Instant,
    _slot: ActorSlot,
}

// Manual Debug (the channel receiver has none): the face only reports
// whether the ticket carries a reply and its deadline — never internals.
// Required by the saturation drill's `expect_err` on Result<JobTicket, _>.
impl std::fmt::Debug for JobTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobTicket")
            .field("has_reply", &self.rx.is_some())
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

impl JobTicket {
    /// Wait up to the request's own deadline for the reply. "First to fire
    /// answers" — the actor's drop-at-dequeue and this local timeout race,
    /// and neither side can hang the other (design §1.2). Only
    /// reply-bearing tickets can be waited on; fire-and-forget tickets are
    /// consumed by dropping.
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
}

impl ChainHandle {
    /// Spawn the actor thread with exclusive ownership of `chain`. The
    /// initial snapshot publishes BEFORE the handle escapes, so the cheap
    /// faces never see an empty projection.
    pub fn spawn(chain: Chain, metrics: Arc<Mutex<metrics::NodeMetrics>>) -> ChainHandle {
        let (tx, rx) = channel::<ChainReq>();
        let gate = ActorGate::new(actor_queue_depth());
        let snap = Arc::new(Mutex::new(Arc::new(ChainSnap::capture(&chain))));
        stash_actor_metrics(&metrics);
        let handle = ChainHandle {
            tx,
            gate,
            snap: snap.clone(),
            metrics,
        };
        std::thread::Builder::new()
            .name("chain-actor".to_string())
            .spawn(move || actor_loop(chain, rx, snap))
            .expect("chain actor thread spawn");
        handle
    }

    /// The actor's metrics face (the node passes its ctx metrics into
    /// `spawn`, so this is the same Arc the `{"status"}` face serves).
    pub fn metrics(&self) -> Arc<Mutex<metrics::NodeMetrics>> {
        self.metrics.clone()
    }

    /// The latest published projection. Nanosecond-class: one Arc clone under
    /// a never-contended mutex (the actor holds it only to swap the Arc).
    pub fn snapshot(&self) -> Arc<ChainSnap> {
        lock_ok(&self.snap).clone()
    }

    /// Queue a request. The reply receiver, when the job carries one, rides
    /// OUTSIDE the job (the enum variant owns the matching Sender) so the
    /// ticket can wait on it without touching the queue channel.
    fn submit(
        &self,
        job: ChainJob,
        deadline: Instant,
        reply: Option<Receiver<ChainReply>>,
    ) -> Result<JobTicket, SubmitFail> {
        let Some(slot) = self.gate.try_acquire() else {
            lock_ok(&self.metrics).actor_queue_full();
            return Err(SubmitFail::QueueFull);
        };
        match self.tx.send(ChainReq { deadline, job }) {
            Ok(()) => Ok(JobTicket {
                rx: reply,
                deadline,
                _slot: slot,
            }),
            Err(_) => {
                drop(slot); // releases the gate slot
                Err(SubmitFail::ActorGone)
            }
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
        let (rtx, rrx) = channel();
        let job = ChainJob::Read(Box::new(move |c: &Chain| {
            let v = f(c);
            let _ = rtx.send(ChainReply::Json(v));
            serde_json::Value::Null
        }));
        match self.submit(job, deadline, Some(rrx)) {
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
    /// after the job; a LATER job submitted into the FIFO observes the
    /// mutation (per-request FIFO through the single writer).
    pub fn mutate_json(
        &self,
        f: impl FnOnce(&mut Chain) -> serde_json::Value + Send + 'static,
        deadline: Instant,
    ) -> serde_json::Value {
        let (rtx, rrx) = channel();
        let job = ChainJob::Mutate(Box::new(move |c: &mut Chain| {
            let v = f(c);
            let _ = rtx.send(ChainReply::Json(v));
            serde_json::Value::Null
        }));
        match self.submit(job, deadline, Some(rrx)) {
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
        let (rtx, rrx) = channel();
        let job = ChainJob::HitPhase1 {
            block,
            skip_gpu,
            reply: rtx,
        };
        let ticket = self.submit(job, deadline, Some(rrx))?;
        match ticket.recv() {
            Ok(ChainReply::Phase1(r)) => Ok(r),
            Ok(_) => Err(SubmitFail::ActorGone),
            Err(WaitFail::Deadline) => Ok(Err("deadline exceeded".to_string())),
            Err(WaitFail::ActorGone) => Err(SubmitFail::ActorGone),
        }
    }

    /// The commit: the only write point of the acceptance chain. The snapshot
    /// publish that follows this job (inside the actor loop) happens AFTER
    /// the reply was queued, so a requester building its next template sees
    /// the committed tip.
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
        let (rtx, rrx) = channel();
        let job = ChainJob::HitCommit {
            block,
            proj,
            gpu_flag,
            vouch_face,
            data,
            wal,
            reply: rtx,
        };
        let ticket = self.submit(job, deadline, Some(rrx))?;
        match ticket.recv() {
            Ok(ChainReply::Hash(r)) => Ok(r),
            Ok(_) => Err(SubmitFail::ActorGone),
            Err(WaitFail::Deadline) => Ok(Err("deadline exceeded".to_string())),
            Err(WaitFail::ActorGone) => Err(SubmitFail::ActorGone),
        }
    }

    // -- fire-and-forget fold faces (pre-verdict hygiene, FIFO before commit) --

    pub fn fold_pack_reports(
        &self,
        obs: Vec<PackObservation>,
        height: u64,
        deadline: Instant,
    ) -> Result<(), SubmitFail> {
        self.submit(
            ChainJob::FoldPackReports { obs, height },
            deadline,
            None,
        )
        .map(|_| ())
    }

    pub fn evict_vouches(
        &self,
        pairs: Vec<([u8; 32], [u8; 33])>,
        deadline: Instant,
    ) -> Result<(), SubmitFail> {
        self.submit(ChainJob::EvictVouches { pairs }, deadline, None)
            .map(|_| ())
    }

    pub fn fold_poison(
        &self,
        digests: Vec<[u8; 32]>,
        height: u64,
        deadline: Instant,
    ) -> Result<(), SubmitFail> {
        self.submit(ChainJob::FoldPoison { digests, height }, deadline, None)
            .map(|_| ())
    }

    // -- test faces -----------------------------------------------------------

    /// Test-only: submit a mutating job and wait for its completion OUTSIDE
    /// any JSON face (the rigs set chain state directly the way the old
    /// `lock_ok(&ctx.chain)` sites did).
    #[cfg(test)]
    pub fn test_mutate(&self, f: impl FnOnce(&mut Chain) + Send + 'static) {
        let (rtx, rrx) = channel::<ChainReply>();
        let job = ChainJob::Mutate(Box::new(move |c: &mut Chain| {
            f(c);
            let _ = rtx.send(ChainReply::Json(serde_json::Value::Null));
            serde_json::Value::Null
        }));
        let ticket = self
            .submit(job, Instant::now() + Duration::from_secs(60), Some(rrx))
            .expect("test mutate submits");
        ticket.recv().expect("test mutate completes");
    }

    /// Test-only: submit a read job and return its result (the rigs assert
    /// chain state the way the old `lock_ok(&ctx.chain)` sites did).
    #[cfg(test)]
    pub fn test_read<R: Send + 'static>(&self, f: impl FnOnce(&Chain) -> R + Send + 'static) -> R {
        let (rtx, rrx) = channel::<R>();
        let job = ChainJob::Read(Box::new(move |c: &Chain| {
            let _ = rtx.send(f(c));
            serde_json::Value::Null
        }));
        self.submit(
            job,
            Instant::now() + Duration::from_secs(60),
            None,
        )
        .expect("test read submits");
        rrx.recv_timeout(Duration::from_secs(60))
            .expect("test read completes")
    }
}

pub fn actor_queue_depth() -> usize {
    actor_queue_depth_from(std::env::var("TN_RPC_ACTOR_QUEUE_DEPTH").ok())
}

// ---------------- actor loop ---------------------------------------------------

static ACTOR_METRICS: std::sync::OnceLock<Arc<Mutex<metrics::NodeMetrics>>> =
    std::sync::OnceLock::new();

/// The loop reaches the metrics face through this stash (it cannot reach the
/// handle it was spawned from — the handle owns the sender side). Set by
/// `spawn` BEFORE the thread starts.
fn stash_actor_metrics(metrics: &Arc<Mutex<metrics::NodeMetrics>>) {
    let _ = ACTOR_METRICS.set(metrics.clone());
}

/// The single-writer loop. Owns the `Chain` for the process lifetime.
fn actor_loop(mut chain: Chain, rx: Receiver<ChainReq>, snap: Arc<Mutex<Arc<ChainSnap>>>) {
    let metrics = ACTOR_METRICS
        .get()
        .cloned()
        .expect("chain actor metrics stashed at spawn");
    // busy-ratio window (design §1.2: 1s window, busy_ms/1000)
    let mut window_start = Instant::now();
    let mut busy_ms: u64 = 0;
    loop {
        let req = match rx.recv() {
            Ok(r) => r,
            Err(_) => return, // every sender dropped — process is exiting
        };
        let t0 = Instant::now();
        if Instant::now() > req.deadline {
            // Drop-at-dequeue: never execute stale work. JSON jobs carry
            // their reply pipe inside the closure — the drop answers nothing
            // there, and the caller's own timeout fires the deadline face
            // (first to fire answers; neither side hangs). Typed jobs get
            // the typed reject text.
            lock_ok(&metrics).actor_deadline_dropped();
            answer_deadline(&req.job);
        } else {
            let job = req.job;
            // The closure BORROWS `chain` for the duration of the
            // catch_unwind call only (never `move`s it — the actor loop owns
            // the chain across iterations) and consumes `job` by value. The
            // old `move` closure captured the chain itself, so the SECOND
            // iteration hit E0382 (use of moved value) — the actor could
            // never serve two jobs.
            let r = std::panic::catch_unwind(AssertUnwindSafe(|| {
                let job = job;
                match job {
                ChainJob::Read(f) => {
                    let _ = f(&chain);
                }
                ChainJob::Mutate(f) => {
                    let _ = f(&mut chain);
                }
                ChainJob::HitPhase1 {
                    block,
                    skip_gpu,
                    reply,
                } => {
                    let out = (|| -> Result<(StateV03, Vec<SealRelease>, Vec<[u8; 33]>, VouchBatchFace), String> {
                        let (releases, offenders, vouch_face) =
                            accept_phase1(&chain, &block, !skip_gpu)?;
                        // The fee schedule rides the cheap gates (under the
                        // same exclusive visit, before any expensive step) —
                        // verbatim from the pre-actor shape.
                        check_fee_schedule(&chain, &block)?;
                        Ok((chain.state.clone(), releases, offenders, vouch_face))
                    })();
                    let _ = reply.send(ChainReply::Phase1(out));
                }
                ChainJob::FoldPackReports { obs, height } => {
                    fold_pack_reports(&mut chain, obs, height);
                }
                ChainJob::EvictVouches { pairs } => {
                    let Chain { vouch_buffer, .. } = &mut chain;
                    for (bh, signer) in pairs.iter() {
                        let removed = vouch_buffer.evict_vouch(bh, signer);
                        println!(
                            "verify vouch reject: evicted {removed} buffered face(s) for signer {} on block {}",
                            hexs(signer),
                            hexs(bh)
                        );
                    }
                }
                ChainJob::FoldPoison { digests, height } => {
                    for digest in digests {
                        chain.claim_poisoned.insert(digest, height);
                    }
                }
                ChainJob::HitCommit {
                    block,
                    proj,
                    gpu_flag,
                    vouch_face,
                    data,
                    wal,
                    reply,
                } => {
                    let out = commit_row(
                        &mut chain,
                        &data,
                        &wal,
                        &block,
                        proj,
                        gpu_flag,
                        &vouch_face,
                    );
                    let _ = reply.send(ChainReply::Hash(out));
                }
                };
            }));
            if r.is_err() {
                // Fail-closed: a panicked job means the exclusive owner may
                // be inconsistent — exit non-zero, let systemd restart, let
                // the ledger replay rebuild. A half-dead actor is worse than
                // a dead node.
                eprintln!(
                    "chain actor: job panicked — exiting (fail-closed; ledger replay at restart is authoritative)"
                );
                std::process::exit(3);
            }
        }
        busy_ms = busy_ms.saturating_add(t0.elapsed().as_millis() as u64);
        let now = Instant::now();
        if now.duration_since(window_start) >= Duration::from_secs(1) {
            let pct = (busy_ms.min(1000)) / 10;
            lock_ok(&metrics).set_actor_busy_ratio(pct);
            window_start = now;
            busy_ms = 0;
        }
        // Publish the projection after EVERY job (reads included): the
        // snapshot is never older than the last processed job.
        *lock_ok(&snap) = Arc::new(ChainSnap::capture(&chain));
    }
}

/// Deadline answers for typed jobs dropped at dequeue. JSON jobs carry their
/// reply pipe inside the closure — the caller's own timeout fires the
/// deadline face there (first to fire answers).
fn answer_deadline(job: &ChainJob) {
    match job {
        ChainJob::HitPhase1 { reply, .. } => {
            let _ = reply.send(ChainReply::Phase1(Err("deadline exceeded".to_string())));
        }
        ChainJob::HitCommit { reply, .. } => {
            let _ = reply.send(ChainReply::Hash(Err("deadline exceeded".to_string())));
        }
        _ => {}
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

    // The snapshot publishes at spawn and after every job: a mutate through
    // the actor is visible to a later cheap read with no queueing.
    #[test]
    fn snapshot_tracks_mutations_without_queueing() {
        let (h, _m) = spawn_for_test();
        assert_eq!(h.snapshot().snapshot_at, None, "fresh chain: no checkpoint");
        h.test_mutate(|c| c.snapshot_at = Some(7));
        let after = h.snapshot();
        assert_eq!(
            after.snapshot_at,
            Some(7),
            "snapshot republished after the mutate"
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
        let park = Arc::new(std::sync::Mutex::new(()));
        let guard = lock_ok(&park);
        let park2 = park.clone();
        let (parked_tx, parked_rx) = channel::<()>();
        let job = ChainJob::Mutate(Box::new(move |_c| {
            let _ = parked_tx.send(());
            let _guard = lock_ok(&park2);
            serde_json::Value::Null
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
                    ChainJob::Read(Box::new(|_| serde_json::Value::Null)),
                    Instant::now() + Duration::from_secs(60),
                    None,
                )
                .expect("filler submits"),
            );
        }
        // One more: the gate is full — fast-fail, counted.
        let t0 = Instant::now();
        let err = h
            .submit(
                ChainJob::Read(Box::new(|_| serde_json::Value::Null)),
                Instant::now() + Duration::from_secs(60),
                None,
            )
            .expect_err("saturated gate refuses");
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
    // executed, and counted.
    #[test]
    fn expired_requests_drop_at_dequeue_and_count() {
        let (h, m) = spawn_for_test();
        let job = ChainJob::Mutate(Box::new(|c| {
            c.mempool_gen = 777; // must NEVER run
            serde_json::Value::Null
        }));
        let past = Instant::now() - Duration::from_secs(1);
        let t = h.submit(job, past, None).expect("expired request still submits");
        // A fire-and-forget ticket: the drop is counted, nothing replies.
        drop(t);
        assert_eq!(lock_ok(&m).actor_deadline_dropped_total(), 1);
        assert_eq!(h.test_read(|c| c.mempool_gen), 0, "the job never ran");
    }

    // The typed acceptance face answers the deadline reject through the
    // reply channel (never a queue hang) when the deadline is already past.
    #[test]
    fn phase1_deadline_answers_typed_reject() {
        let (h, _m) = spawn_for_test();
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
        assert_eq!(lock_ok(&_m).actor_deadline_dropped_total(), 1);
    }
}
