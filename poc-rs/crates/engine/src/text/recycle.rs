//! Per-job process restart for the text engines, through the same
//! `engine.gen`/`restart` supervisor handshake as ComfyUI
//! (`comfy/recycle.rs`), and the one job runner both text engines use.
//!
//! A text engine has no purge API: the only purge is a fresh process. So
//! every job that can have reached the engine (finished, failed, cancelled
//! or abandoned) is followed by a supervised restart, the GPU slot stays held
//! until the fresh process answers `GET /health` (and an optional fixed
//! warm-up ran), and the job's result is returned only after that. A restart
//! not confirmed within the engine's restart timeout makes the job, and the
//! jobs after it, fail with [`EngineError::unavailable`] rather than run in a
//! process that may still hold an earlier prompt.

use super::http::TextHttp;
use crate::comfy::recycle::{Generation, RESTART_FILE, create_restart_file, read_generation};
use crate::{BoxFuture, EngineError, Output, Progress};
use db_wire::JobRequest;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::OwnedMutexGuard;
use tokio_util::sync::CancellationToken;

const READY_POLL: Duration = Duration::from_millis(200);

/// A fixed, non-consumer generation run after each restart.
pub(crate) trait Warmup: Send + Sync {
    /// Runs it; an error makes the fresh process unavailable.
    fn run(&self) -> BoxFuture<'_, Result<(), EngineError>>;
}

#[derive(Default)]
pub(crate) struct Slot {
    pending: Option<Pending>,
    /// Lazy start only: no engine process has been confirmed since the
    /// adapter started, so a job checks once and never waits.
    first: bool,
}

struct Pending {
    before: Option<Generation>,
    requested: Instant,
}

#[derive(Clone)]
pub(crate) struct TextRecycler {
    dir: PathBuf,
    http: TextHttp,
    warmup: Option<Arc<dyn Warmup>>,
    timeout: Duration,
}

impl TextRecycler {
    pub(crate) fn new(dir: PathBuf, http: TextHttp, warmup: Option<Arc<dyn Warmup>>, timeout: Duration) -> Self {
        Self { dir, http, warmup, timeout }
    }

    /// Even if the marker cannot be written, keep the slot pending; a later
    /// job must never run in the process that saw the prior prompt.
    fn request(&self, slot: &mut Slot) {
        let before = read_generation(&self.dir);
        let _ = create_restart_file(&self.dir);
        slot.pending = Some(Pending { before, requested: Instant::now() });
    }

    async fn restarted(&self, pending: &Pending) -> bool {
        if !matches!(self.dir.join(RESTART_FILE).try_exists(), Ok(false)) {
            return false;
        }
        let Some(now) = read_generation(&self.dir) else { return false };
        Some(now) != pending.before && self.http.health().await
    }

    async fn wait(&self, slot: &mut Slot, deadline: Instant) -> bool {
        loop {
            let Some(pending) = slot.pending.as_ref() else { return true };
            if self.restarted(pending).await {
                slot.pending = None;
                slot.first = false;
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            tokio::time::sleep(left.min(READY_POLL)).await;
        }
    }

    async fn settle(&self, slot: &mut Slot) -> Result<(), EngineError> {
        let Some(requested) = slot.pending.as_ref().map(|p| p.requested) else { return Ok(()) };
        let deadline = requested.checked_add(self.timeout).unwrap_or(requested);
        self.ensure_ready(slot, deadline).await
    }

    async fn ensure_ready(&self, slot: &mut Slot, deadline: Instant) -> Result<(), EngineError> {
        if !self.wait(slot, deadline).await {
            return Err(EngineError::unavailable());
        }
        if let Some(warmup) = &self.warmup {
            // The warm-up contains no consumer data. A failure makes this
            // generation unavailable; another restart is required.
            if warmup.run().await.is_err() {
                self.request(slot);
                return Err(EngineError::unavailable());
            }
        }
        Ok(())
    }
}

/// Owns the GPU slot while a request can have reached the engine. Dropping
/// the generation future (including a caller timeout) still asks the
/// supervisor to kill that process and keeps the slot held during cleanup.
struct Active {
    recycler: TextRecycler,
    slot: Option<OwnedMutexGuard<Slot>>,
    reached: bool,
}

impl Active {
    fn new(recycler: TextRecycler, slot: OwnedMutexGuard<Slot>) -> Self {
        Self { recycler, slot: Some(slot), reached: false }
    }

    fn pending(&self) -> bool {
        self.slot.as_ref().is_some_and(|slot| slot.pending.is_some())
    }

    fn first(&self) -> bool {
        self.slot.as_ref().is_some_and(|slot| slot.first)
    }

    async fn wait(&mut self, deadline: Instant) -> bool {
        let Some(slot) = self.slot.as_mut() else { return false };
        self.recycler.ensure_ready(slot, deadline).await.is_ok()
    }

    fn mark_reached(&mut self) {
        self.reached = true;
    }

    async fn settle(&mut self) -> Result<(), EngineError> {
        let Some(slot) = self.slot.as_mut() else { return Err(EngineError::unavailable()) };
        if slot.pending.is_none() {
            self.recycler.request(slot);
        }
        let result = self.recycler.settle(slot).await;
        self.reached = false;
        result
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        if !self.reached {
            return;
        }
        let Some(mut slot) = self.slot.take() else { return };
        if slot.pending.is_none() {
            self.recycler.request(&mut slot);
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let recycler = self.recycler.clone();
            runtime.spawn(async move {
                let _ = recycler.settle(&mut slot).await;
            });
        }
    }
}

/// One GPU slot and its restart handshake: the job runner of a text engine.
pub(crate) struct Recycled {
    recycler: TextRecycler,
    gpu: Arc<tokio::sync::Mutex<Slot>>,
}

impl Recycled {
    /// Requests and waits for a fresh engine process before the first
    /// consumer job.
    pub(crate) async fn start(recycler: TextRecycler) -> Result<Self, EngineError> {
        let result = Self { recycler, gpu: Arc::new(tokio::sync::Mutex::new(Slot::default())) };
        {
            let mut slot = result.gpu.lock().await;
            result.recycler.request(&mut slot);
            result.recycler.settle(&mut slot).await?;
        }
        Ok(result)
    }

    /// Starts without an engine process: nothing is waited for, and
    /// `engine.gen` need not exist yet. The first generation published after
    /// this call (a fresh process, which saw no consumer job) is confirmed by
    /// the first job that finds it serving; until then every job returns
    /// [`EngineError::unavailable`] at once. If an engine process already
    /// runs (an earlier agent may have sent it jobs), a restart is requested
    /// so that the first job never runs in it.
    pub(crate) fn lazy(recycler: TextRecycler) -> Self {
        let before = read_generation(&recycler.dir);
        if before.is_some() {
            let _ = create_restart_file(&recycler.dir);
        }
        let slot = Slot { pending: Some(Pending { before, requested: Instant::now() }), first: true };
        Self { recycler, gpu: Arc::new(tokio::sync::Mutex::new(slot)) }
    }

    /// Runs one validated job: takes the GPU slot, waits for a pending
    /// restart (bounded by the restart timeout from the job's arrival), runs
    /// `complete` unless `cancel` fires, then restarts the engine and returns
    /// the result only once the fresh process is confirmed.
    pub(crate) async fn run<F, Fut>(
        &self,
        req: &JobRequest,
        progress: Progress<'_>,
        cancel: CancellationToken,
        complete: F,
    ) -> Result<Output, EngineError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Output, EngineError>>,
    {
        let arrived = Instant::now();
        let slot = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(EngineError::cancelled()),
            slot = self.gpu.clone().lock_owned() => slot,
        };
        let mut active = Active::new(self.recycler.clone(), slot);
        if active.first() {
            // Lazy start, no generation confirmed yet: one check, no wait.
            // Nothing reached the engine, so nothing needs a restart.
            if !active.wait(Instant::now()).await {
                return Err(EngineError::unavailable());
            }
        } else if active.pending() {
            let deadline = arrived.checked_add(self.recycler.timeout).unwrap_or(arrived);
            // A pending restart may include a fixed warm-up. Keep the slot
            // until that finishes, even if this caller cancels meanwhile.
            // An outer future drop is covered by Active's restart guard.
            active.mark_reached();
            if !active.wait(deadline).await {
                return Err(EngineError::unavailable());
            }
            if cancel.is_cancelled() {
                return Err(EngineError::cancelled());
            }
        }
        progress(0, req.max_tokens);
        active.mark_reached();
        let start = Instant::now();
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(EngineError::cancelled()),
            result = complete() => result,
        };
        let inference_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
        // The HTTP future has been dropped before this point on cancellation.
        // A restart is required even when the server rejected the request:
        // it may already have parsed and retained the prompt.
        let cleanup = active.settle().await;
        if cleanup.is_err() {
            return Err(EngineError::unavailable());
        }
        let mut output = outcome?;
        output.units.gpu_millis = inference_ms;
        progress(output.units.completion_tokens, req.max_tokens);
        Ok(output)
    }
}
