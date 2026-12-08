//! The same `engine.gen`/`restart` supervisor handshake used by ComfyUI,
//! with llama-server readiness, an optional fixed text warm-up and the
//! restart budget (`nodeos/text/engine-contract.json` "budget").
//!
//! One owner decides when a llama-server process may serve another job: the
//! holder of the GPU slot, through [`Active`]. A process serves at most
//! [`Budget::jobs`] jobs and only while it is younger than [`Budget::age`];
//! any error, cancel, abandoned request, time-out, reported prompt reuse,
//! failed check or crash ends it before the next job. With a budget of one
//! job (every image without the kiosk) every job gets a new process.

use super::{LlamaHttp, WORKFLOW_ID};
use crate::comfy::recycle::{DEFAULT_RESTART_TIMEOUT, Generation, RESTART_FILE, create_restart_file, read_generation};
use crate::{EngineError, EngineFacts, RestartCounts};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::OwnedMutexGuard;
use tokio::time::Instant;

const READY_POLL: Duration = Duration::from_millis(200);
/// The systemd unit of llama-server (`nodeos/text/engine-contract.json` "unit").
pub(super) const LLAMA_UNIT: &str = "dbnode-llama.service";

/// What the holder of the GPU slot knows about the llama-server process.
pub(super) enum Slot {
    /// The process that the agent asked for is up. `started` is when the
    /// agent asked for it, so the process is younger than `started` says.
    Ready { generation: Generation, served: u32, started: Instant },
    /// A restart was asked for and is not confirmed yet.
    Pending { before: Option<Generation>, requested: Instant },
}

impl Slot {
    pub(super) fn new() -> Self {
        Self::Pending { before: None, requested: Instant::now() }
    }
}

/// How long one process may serve.
#[derive(Debug, Clone, Copy)]
pub(super) struct Budget {
    /// Jobs per process, 1 to 64.
    pub(super) jobs: u32,
    /// Age of a process that has served a job, at most.
    pub(super) age: Duration,
}

/// Why the agent asks for a new process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cause {
    /// The agent started.
    Start,
    /// A job failed, or a response was invalid or reported prompt reuse.
    Error,
    /// A job was cancelled or its request was abandoned.
    Cancel,
    /// A job passed its deadline.
    Timeout,
    /// `/health` failed before a job.
    Health,
    /// The process served its budget of jobs.
    Jobs,
    /// The process reached its age.
    Age,
    /// `engine.gen` is unreadable.
    Crash,
}

/// How a job that reached llama-server ended.
pub(super) enum JobEnd {
    /// A valid response that reports no reused prompt tokens.
    Clean,
    /// A valid response that reports reused prompt tokens, or not whether it did.
    Reused,
    /// An error or an invalid response.
    Failed,
    /// The job was cancelled.
    Cancelled,
    /// The job passed its deadline.
    TimedOut,
}

/// Engine facts for telemetry, kept at every change of [`Slot`].
#[derive(Default)]
struct Facts {
    generation: Option<u64>,
    served: u32,
    started: Option<Instant>,
    restarts: RestartCounts,
}

#[derive(Clone)]
pub(super) struct LlamaRecycler {
    dir: PathBuf,
    http: LlamaHttp,
    model_id: String,
    warmup: bool,
    timeout: Duration,
    budget: Budget,
    facts: Arc<Mutex<Facts>>,
}

/// The result of waiting for a pending restart.
enum Wait {
    /// The slot was already ready.
    Ready,
    /// The new process came up during this wait.
    Started,
    /// The deadline passed.
    TimedOut,
}

impl LlamaRecycler {
    pub(super) fn new(dir: PathBuf, http: LlamaHttp, model_id: String, warmup: bool, budget: Budget) -> Self {
        Self { dir, http, model_id, warmup, timeout: DEFAULT_RESTART_TIMEOUT, budget, facts: Arc::default() }
    }

    pub(super) fn timeout(&self) -> Duration {
        self.timeout
    }

    fn facts(&self) -> std::sync::MutexGuard<'_, Facts> {
        self.facts.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn engine_facts(&self) -> EngineFacts {
        let f = self.facts();
        EngineFacts {
            unit: LLAMA_UNIT,
            generation: f.generation,
            jobs_in_generation: f.served,
            generation_age: f.started.map(|s| s.elapsed()),
            restarts: f.restarts,
        }
    }

    /// Even if the marker cannot be written, keep the slot pending; a later
    /// job must never run in a process that saw an earlier prompt.
    pub(super) fn request(&self, slot: &mut Slot, cause: Cause) {
        let before = read_generation(&self.dir);
        let _ = create_restart_file(&self.dir);
        *slot = Slot::Pending { before, requested: Instant::now() };
        let mut f = self.facts();
        (f.generation, f.served, f.started) = (None, 0, None);
        let r = &mut f.restarts;
        *match cause {
            Cause::Start => &mut r.start,
            Cause::Error => &mut r.error,
            Cause::Cancel => &mut r.cancel,
            Cause::Timeout => &mut r.timeout,
            Cause::Health => &mut r.health,
            Cause::Jobs => &mut r.jobs,
            Cause::Age => &mut r.age,
            Cause::Crash => &mut r.crash,
        } += 1;
    }

    async fn restarted(&self, before: Option<Generation>) -> Option<Generation> {
        if !matches!(self.dir.join(RESTART_FILE).try_exists(), Ok(false)) {
            return None;
        }
        let now = read_generation(&self.dir).filter(|g| Some(*g) != before)?;
        self.http.health().await.then_some(now)
    }

    async fn wait(&self, slot: &mut Slot, deadline: Instant) -> Wait {
        loop {
            let Slot::Pending { before, requested } = *slot else { return Wait::Ready };
            if let Some(generation) = self.restarted(before).await {
                *slot = Slot::Ready { generation, served: 0, started: requested };
                let mut f = self.facts();
                (f.generation, f.served, f.started) = (Some(generation.number()), 0, Some(requested));
                return Wait::Started;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Wait::TimedOut;
            }
            tokio::time::sleep(left.min(READY_POLL)).await;
        }
    }

    pub(super) async fn settle(&self, slot: &mut Slot) -> Result<(), EngineError> {
        let Slot::Pending { requested, .. } = *slot else { return Ok(()) };
        let deadline = requested.checked_add(self.timeout).unwrap_or(requested);
        self.ensure_ready(slot, deadline).await
    }

    /// Waits for a pending restart; runs the warm-up once per new process.
    async fn ensure_ready(&self, slot: &mut Slot, deadline: Instant) -> Result<(), EngineError> {
        match self.wait(slot, deadline).await {
            Wait::Ready => return Ok(()),
            Wait::TimedOut => return Err(EngineError::unavailable()),
            Wait::Started => {}
        }
        if self.warmup {
            let mut request = db_wire::JobRequest::default();
            request.v = 1;
            request.job_id = "warmup".to_owned();
            request.model = self.model_id.clone();
            request.workflow = WORKFLOW_ID.to_owned();
            request.prompt = "warmup".to_owned();
            request.max_tokens = 1;
            // The warm-up contains no consumer data. A failure makes this
            // generation unavailable; another restart is required.
            if self.http.complete(&self.model_id, &request).await.is_err() {
                self.request(slot, Cause::Error);
                return Err(EngineError::unavailable());
            }
        }
        Ok(())
    }

    /// Whether the ready process may serve one more job: it has not reached
    /// its age since its first job, and `/health` answers. A process that the
    /// supervisor started on its own (the one before it ended, for example
    /// at `RuntimeMaxSec=`) has served no job, since only the agent can reach
    /// it: it counts as a fresh process (a `crash`), with the age of the one
    /// before it, which is older.
    async fn check_warm(&self, slot: &mut Slot) -> Result<(), Cause> {
        let Slot::Ready { generation, served, started } = *slot else { return Ok(()) };
        let served = match read_generation(&self.dir) {
            Some(now) if now == generation => served,
            Some(now) => {
                *slot = Slot::Ready { generation: now, served: 0, started };
                let mut f = self.facts();
                (f.generation, f.served) = (Some(now.number()), 0);
                f.restarts.crash += 1;
                0
            }
            None => return Err(Cause::Crash),
        };
        if served > 0 && started.elapsed() >= self.budget.age {
            return Err(Cause::Age);
        }
        if !self.http.health().await {
            return Err(Cause::Health);
        }
        Ok(())
    }

    /// Restarts a process that served a job once it reaches its age, also
    /// when no job comes. It takes the GPU slot first, so it never ends a
    /// running job. Only for a budget above one job: otherwise no process
    /// serves a second job. The task ends with the engine.
    pub(super) fn spawn_age_timer(&self, gpu: Weak<tokio::sync::Mutex<Slot>>) {
        if self.budget.jobs <= 1 {
            return;
        }
        let recycler = self.clone();
        let tick = (self.budget.age / 4).clamp(Duration::from_millis(10), Duration::from_secs(1));
        tokio::spawn(async move {
            loop {
                let due = {
                    let f = recycler.facts();
                    f.started.filter(|_| f.served > 0).and_then(|s| s.checked_add(recycler.budget.age))
                };
                let now = Instant::now();
                let wake = due.filter(|d| *d > now).unwrap_or_else(|| now.checked_add(tick).unwrap_or(now));
                tokio::time::sleep_until(wake).await;
                let Some(gpu) = gpu.upgrade() else { return };
                let mut slot = gpu.lock_owned().await;
                if let Slot::Ready { served, started, .. } = *slot
                    && served > 0
                    && started.elapsed() >= recycler.budget.age
                {
                    recycler.request(&mut slot, Cause::Age);
                    let _ = recycler.settle(&mut slot).await;
                }
            }
        });
    }
}

/// Owns the GPU slot while a request can have reached llama-server. After the
/// job it keeps the process (within the budget) or asks the supervisor to
/// kill it; when the generation future is dropped (a caller timeout) it asks
/// for a restart too. A restart keeps the slot held until the new process is
/// ready, so the next job waits for it, not this job's result.
pub(super) struct Active {
    recycler: LlamaRecycler,
    slot: Option<OwnedMutexGuard<Slot>>,
    reached: bool,
}

impl Active {
    pub(super) fn new(recycler: LlamaRecycler, slot: OwnedMutexGuard<Slot>) -> Self {
        Self { recycler, slot: Some(slot), reached: false }
    }

    /// Before a job: checks a warm process and asks for a restart if a check
    /// fails, then waits for any pending restart until `deadline`. False if
    /// no fresh process is ready by then.
    pub(super) async fn prepare(&mut self, deadline: Instant) -> bool {
        let Some(slot) = self.slot.as_mut() else { return false };
        if let Err(cause) = self.recycler.check_warm(slot).await {
            self.recycler.request(slot, cause);
        }
        if !matches!(**slot, Slot::Pending { .. }) {
            return true;
        }
        // A pending restart may include a fixed warm-up. Keep the slot until
        // that finishes, even if this caller cancels meanwhile. An outer
        // future drop is covered by the restart guard.
        self.reached = true;
        let ready = self.recycler.ensure_ready(slot, deadline).await.is_ok();
        // The new process has seen only the fixed warm-up.
        self.reached = false;
        ready
    }

    pub(super) fn mark_reached(&mut self) {
        self.reached = true;
    }

    /// After a job that reached llama-server: keeps the process for the
    /// next job only after a clean job within the budget; else asks for a
    /// restart and returns at once.
    pub(super) fn finish(mut self, end: JobEnd) {
        let cause = match end {
            JobEnd::Clean => Cause::Jobs,
            JobEnd::Reused | JobEnd::Failed => Cause::Error,
            JobEnd::Cancelled => Cause::Cancel,
            JobEnd::TimedOut => Cause::Timeout,
        };
        if cause == Cause::Jobs
            && let Some(slot) = self.slot.as_mut()
            && let Slot::Ready { served, .. } = &mut **slot
            && *served + 1 < self.recycler.budget.jobs
        {
            *served += 1;
            self.recycler.facts().served = *served;
            self.reached = false;
            return;
        }
        self.hand_off(cause);
    }

    fn hand_off(&mut self, cause: Cause) {
        self.reached = false;
        let Some(mut slot) = self.slot.take() else { return };
        if matches!(*slot, Slot::Ready { .. }) {
            self.recycler.request(&mut slot, cause);
        }
        // Without a runtime the slot is released with the restart still
        // pending: the next job waits for it before it runs.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let recycler = self.recycler.clone();
            runtime.spawn(async move {
                let _ = recycler.settle(&mut slot).await;
            });
        }
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        if self.reached {
            self.hand_off(Cause::Cancel);
        }
    }
}
