//! The shel ("strix-halo-engine-lab") text adapter for DeepSeek V4.1 Flash on
//! a pair of Halo boxes. This is the lead's side only: the lead runs
//! `strix-deepseek41-serve --rank 0`, which serves an OpenAI-style HTTP API
//! on loopback, and the secondary runs `--rank 1` with no HTTP. Consumer
//! text reaches only rank 0's `/v1/completions` (and, inside shel, rank 1
//! over the pair link); the agent encrypts the result for the consumer.
//!
//! What it shares with llama.cpp (`crate::text`): the loopback HTTP client
//! (300 s per-job deadline, 1 MiB response bound), the request bounds, the
//! workflow file check and the per-job restart. What differs:
//!
//! - Model identity: the models-set manifest that the image build writes and
//!   dm-verity protects (`manifest.rs`), not a runtime hash of the files.
//! - Restart timeout: a required setting with no default. A restart reloads
//!   the weights on both ranks; that time is not measured yet.
//! - No adapter warm-up: shel warms up before it reports READY.
//! - Request: shel's `/v1/completions` at commit 697e0a929634
//!   (`src/serve/api.cpp`): greedy (`temperature` 0), `max_tokens`, no
//!   stream, and `state_cache.retain` false so the request inserts nothing
//!   into a prefix or state cache. shel ignores `seed` at temperature 0, so
//!   none is sent.
//! - Response: `finish_reason` must be `stop`, or `length` with exactly
//!   `max_tokens` tokens; shel ends running requests with `length` when it
//!   loses its peer. `usage.prompt_tokens_details.cached_tokens` must be 0.
//!
//! Restart of the pair: the adapter asks the lead's supervisor (the
//! `engine.gen`/`restart` handshake) to restart rank 0 only. Rank 1 on the
//! secondary is expected to exit on its own when its peer goes (shel: a
//! SIGTERM'd rank 0 sends rank 1 a shutdown, rank 1 prints STOPPED and
//! exits 0; a killed rank 0 makes rank 1 lose the link or its watchdog and
//! exit with POISONED), and the secondary's unit to start a fresh rank 1
//! that the fresh rank 0 connects to. Phase 1 must confirm this on the
//! boxes. `GET /health` answers only once the fresh rank 0 has its peer and
//! is READY, so the restart is confirmed for the pair, not for rank 0 alone.
//!
//! Start: [`Shel::connect`] does not wait for the engine. The pair forms only
//! after this agent runs, so the coordinator session must not wait on the
//! engine; jobs return `engine_unavailable` at once until the first fresh
//! rank 0 answers.

mod manifest;

use crate::text::http::{Completion, TextHttp};
use crate::text::recycle::{Recycled, TextRecycler};
use crate::text::{self, COMPLETIONS};
use crate::{BoxFuture, Engine, EngineError, Output, Progress};
use db_release::{Artifact, Model};
use db_tpmattest::ModelReport;
use db_wire::{JobRequest, ModelCap};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

const LABEL: &str = "shel";
/// The engine identity in the release and the attestation statement.
pub const SHEL_ENGINE: &str = "strix-halo-engine-lab";
/// The approved workflow; the bridge names the same ID for this model.
const WORKFLOW_ID: &str = "shel-text-greedy-v1";

/// Whether the engine adds a BOS token to a `/v1/completions` prompt
/// string. The approved workflow states it (`engine_adds_bos`) and must
/// equal this value; the adapter passes the prompt through unchanged.
///
/// `false`: the bridge renders the DeepSeek prompt with its BOS text first,
/// and shel 697e0a929634 adds none. Its `/v1/completions` encodes a string
/// prompt with `BpeTokenizer::encode(text, parse_special = true)`
/// (`src/serve/api.cpp`, `completions`), which turns the BOS text into the
/// BOS ID and adds no implicit BOS ("no implicit BOS",
/// `include/strix/serve/bpe_tokenizer.hpp`); the GGUF's `add_bos_token`
/// is not read. AWAITING the Phase 1 template check on the boxes (`/tokenize`
/// and a completion of a prompt that starts with BOS).
const ENGINE_ADDS_BOS: bool = false;

/// The lead's rank 0 of a shel pair, serving one model set.
#[derive(Debug, Clone)]
pub struct ShelConfig {
    /// Rank 0's plain HTTP loopback URL, e.g. `http://127.0.0.1:8080`.
    pub url: String,
    /// The model ID; shel must serve it under the same ID (`--model-id`),
    /// because the adapter checks the ID in each response.
    pub model_id: String,
    /// The models-set manifest that the image build wrote.
    pub models_manifest: PathBuf,
    /// Approved workflow JSON; its exact bytes are attested.
    pub workflow_path: PathBuf,
    /// Maximum generated tokens, at most 1024.
    pub max_tokens: i64,
    /// The lead's supervisor control directory (`engine.gen`, `restart`).
    pub recycle: PathBuf,
    /// How long a restart of the pair may take before jobs fail with
    /// `engine_unavailable`. Required: zero is refused.
    pub restart_timeout: Duration,
}

/// The shel workflow: data from the signed release. Unknown fields and any
/// other setting are refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Workflow {
    v: u32,
    id: String,
    endpoint: String,
    temperature: f64,
    state_cache_retain: bool,
    engine_adds_bos: bool,
}

fn workflow_artifact(path: &Path) -> Result<Artifact, EngineError> {
    text::workflow_artifact(LABEL, path, WORKFLOW_ID, |w: &Workflow| {
        w.v == 1
            && w.id == WORKFLOW_ID
            && w.endpoint == COMPLETIONS
            && w.temperature == 0.0
            && !w.state_cache_retain
            && w.engine_adds_bos == ENGINE_ADDS_BOS
    })
}

/// Workflow and model artifacts to pin in a signed release manifest, from
/// the workflow file and the models-set manifest. No model file is read.
pub fn shel_release(model_id: &str, models_manifest: &Path, workflow_path: &Path) -> Result<(Vec<Artifact>, Vec<Model>), EngineError> {
    if !text::valid_model_id(model_id) {
        return Err(EngineError("shel model ID is invalid".to_owned()));
    }
    let workflow = workflow_artifact(workflow_path)?;
    let files = manifest::read(models_manifest)?;
    Ok((vec![workflow], vec![text::release_model(model_id, files)]))
}

/// A two-box text engine seen from the lead. Every request that can reach
/// rank 0 is followed by a supervised restart before the GPU slot is reused.
pub struct Shel {
    cfg: ShelConfig,
    http: TextHttp,
    model: ModelReport,
    workflow: Artifact,
    jobs: Recycled,
}

impl std::fmt::Debug for Shel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shel").field("model_id", &self.cfg.model_id).field("url", &self.cfg.url).finish_non_exhaustive()
    }
}

impl Shel {
    /// Checks the configuration and the workflow and reads the models
    /// manifest. It needs no running engine and no `engine.gen`: the pair
    /// forms only after this agent is up (the coordinator session must not
    /// wait on the engine). Jobs return `engine_unavailable` at once until
    /// the first fresh rank 0 answers (`Recycled::lazy` in `text/recycle.rs`).
    pub async fn connect(cfg: ShelConfig) -> Result<Self, EngineError> {
        if !text::valid_limits(&cfg.model_id, cfg.max_tokens) {
            return Err(EngineError("shel model ID or token limit is invalid".to_owned()));
        }
        if cfg.restart_timeout.is_zero() {
            return Err(EngineError("shel restart timeout is required: it has no default".to_owned()));
        }
        let http = TextHttp::new(LABEL, &cfg.url)?;
        let (workflow_path, manifest_path) = (cfg.workflow_path.clone(), cfg.models_manifest.clone());
        let (workflow, files) =
            tokio::task::spawn_blocking(move || Ok::<_, EngineError>((workflow_artifact(&workflow_path)?, manifest::read(&manifest_path)?)))
                .await
                .map_err(|_| EngineError("shel configuration check failed".to_owned()))??;
        let model = text::model_report(&cfg.model_id, files);
        let jobs = Recycled::lazy(TextRecycler::new(cfg.recycle.clone(), http.clone(), None, cfg.restart_timeout));
        Ok(Self { cfg, http, model, workflow, jobs })
    }

    async fn run(&self, req: &JobRequest, progress: Progress<'_>, cancel: CancellationToken) -> Result<Output, EngineError> {
        text::validate_request(LABEL, req, &self.cfg.model_id, WORKFLOW_ID, self.cfg.max_tokens)?;
        self.jobs.run(req, progress, cancel, || complete(&self.http, &self.cfg.model_id, req)).await
    }
}

impl Engine for Shel {
    fn name(&self) -> String {
        SHEL_ENGINE.to_owned()
    }

    fn workflows(&self) -> Vec<Artifact> {
        vec![self.workflow.clone()]
    }

    fn models(&self) -> Vec<ModelReport> {
        vec![self.model.clone()]
    }

    fn caps(&self) -> Vec<ModelCap> {
        text::caps(&self.cfg.model_id, WORKFLOW_ID, self.cfg.max_tokens)
    }

    fn generate<'a>(
        &'a self,
        req: &'a JobRequest,
        progress: Progress<'a>,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Output, EngineError>> {
        Box::pin(self.run(req, progress, cancel))
    }
}

/// shel's `/v1/completions` body. `model` is not checked by shel; it is sent
/// so the request names what it asks for.
#[derive(Serialize)]
struct CompletionRequest<'a> {
    model: &'a str,
    prompt: &'a str,
    max_tokens: i64,
    temperature: i32,
    stream: bool,
    state_cache: StateCache,
}

/// `state_cache.retain` false: shel stores no prefix or state from this
/// request (`CacheRetention::no_store`).
#[derive(Serialize)]
struct StateCache {
    retain: bool,
}

async fn complete(http: &TextHttp, model: &str, req: &JobRequest) -> Result<Output, EngineError> {
    let payload = CompletionRequest {
        model,
        prompt: &req.prompt,
        max_tokens: req.max_tokens,
        temperature: 0,
        stream: false,
        state_cache: StateCache { retain: false },
    };
    let done = http.complete(&payload, model, req.max_tokens).await?;
    finished(done, req.max_tokens)
}

/// A complete answer: `stop`, or `length` at exactly `max_tokens`; and no
/// prompt state reused from an earlier request.
fn finished(done: Completion, max_tokens: i64) -> Result<Output, EngineError> {
    if done.cached_tokens.is_some_and(|n| n != 0) {
        return Err(EngineError("shel reused cached prompt state".to_owned()));
    }
    let complete = match done.finish_reason.as_deref() {
        Some("stop") => true,
        Some("length") => done.output.units.completion_tokens == max_tokens,
        _ => false,
    };
    if !complete {
        return Err(EngineError("shel did not finish the answer".to_owned()));
    }
    Ok(done.output)
}
