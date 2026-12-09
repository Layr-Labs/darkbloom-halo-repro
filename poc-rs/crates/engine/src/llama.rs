//! A bounded llama.cpp text adapter. Consumer text reaches only the local
//! `llama-server`; the agent encrypts the resulting bytes for the consumer.
//! The HTTP client, the workflow file check, the request bounds and the
//! per-job restart are shared with the other text engines (`crate::text`).

use crate::comfy::recycle::{DEFAULT_RESTART_TIMEOUT, GEN_FILE, read_generation};
use crate::text::http::TextHttp;
use crate::text::recycle::{Recycled, TextRecycler, Warmup};
use crate::text::{self, COMPLETIONS};
use crate::{BoxFuture, Engine, EngineError, Output, Progress};
use db_release::{Artifact, Model};
use db_tpmattest::ModelReport;
use db_wire::{JobRequest, ModelCap};
use serde::{Deserialize, Serialize};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

const LABEL: &str = "llama";
const WORKFLOW_ID: &str = "llama-text-greedy-v1";

/// A llama.cpp instance serving one pinned GGUF text model.
#[derive(Debug, Clone)]
pub struct LlamaConfig {
    /// Plain HTTP loopback URL, e.g. `http://127.0.0.1:8080`.
    pub url: String,
    /// Alias advertised by the supervised llama-server.
    pub model_id: String,
    /// GGUF file that the supervisor loads.
    pub model_path: PathBuf,
    /// Lowercase SHA-256 pinned in the release manifest.
    pub model_sha256: String,
    /// Approved workflow JSON; its exact bytes are attested.
    pub workflow_path: PathBuf,
    /// Maximum generated tokens, at most 1024.
    pub max_tokens: i64,
    /// Supervisor control directory with `engine.gen` and `restart`.
    pub recycle: Option<PathBuf>,
    /// Run a fixed, non-consumer warm-up after each process restart.
    pub warmup: bool,
}

/// A single-model text engine. Every request that can reach llama-server is
/// followed by a supervised process restart before the GPU slot is reused.
pub struct Llama {
    cfg: LlamaConfig,
    http: TextHttp,
    model: ModelReport,
    workflow: Artifact,
    jobs: Recycled,
}

impl std::fmt::Debug for Llama {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Llama").field("model_id", &self.cfg.model_id).field("url", &self.cfg.url).finish_non_exhaustive()
    }
}

/// The workflow is data from the signed release, not an arbitrary API
/// template. Reject unknown fields and any setting that could retain a
/// consumer prompt or change the approved endpoint/sampler.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Workflow {
    v: u32,
    id: String,
    endpoint: String,
    temperature: f64,
    cache_prompt: bool,
}

fn workflow_artifact(path: &Path) -> Result<Artifact, EngineError> {
    text::workflow_artifact(LABEL, path, WORKFLOW_ID, |w: &Workflow| {
        w.v == 1 && w.id == WORKFLOW_ID && w.endpoint == COMPLETIONS && w.temperature == 0.0 && !w.cache_prompt
    })
}

fn model_artifact(path: &Path) -> Result<Artifact, EngineError> {
    let mut file = std::fs::File::open(path).map_err(|_| EngineError("llama model file is unavailable".to_owned()))?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).map_err(|_| EngineError("llama model header is invalid".to_owned()))?;
    if &magic != b"GGUF" {
        return Err(EngineError("llama model is not a GGUF file".to_owned()));
    }
    // Always read and hash the full GGUF. An mtime/size hash cache is not a
    // production integrity check, even when the model is many gigabytes.
    let (digest, bytes) = db_release::file_sha256(path).map_err(|_| EngineError("llama model file cannot be hashed".to_owned()))?;
    let sha256 = hex::encode(digest);
    // Logical deployed artifact name, independent of the source filename.
    Ok(Artifact { name: "model.gguf".to_owned(), sha256, bytes: i64::try_from(bytes).unwrap_or(i64::MAX) })
}

/// Workflow and model artifacts to pin in a signed release manifest. This
/// uses the same validation and streaming hash as [`Llama::connect`] without
/// requiring a running server or a supervisor control directory.
pub fn llama_release(model_id: &str, model_path: &Path, workflow_path: &Path) -> Result<(Vec<Artifact>, Vec<Model>), EngineError> {
    if !text::valid_model_id(model_id) {
        return Err(EngineError("llama model ID is invalid".to_owned()));
    }
    let workflow = workflow_artifact(workflow_path)?;
    let model = model_artifact(model_path)?;
    Ok((vec![workflow], vec![text::release_model(model_id, vec![model])]))
}

/// The fixed warm-up: one token of a constant prompt, no consumer data.
struct LlamaWarmup {
    http: TextHttp,
    model_id: String,
}

impl Warmup for LlamaWarmup {
    fn run(&self) -> BoxFuture<'_, Result<(), EngineError>> {
        Box::pin(async move {
            let mut request = JobRequest::default();
            request.v = 1;
            request.job_id = "warmup".to_owned();
            request.model = self.model_id.clone();
            request.workflow = WORKFLOW_ID.to_owned();
            request.prompt = "warmup".to_owned();
            request.max_tokens = 1;
            complete(&self.http, &self.model_id, &request).await.map(drop)
        })
    }
}

impl Llama {
    /// Verifies the workflow and every GGUF byte, then requests and waits
    /// for a fresh supervised llama-server before serving consumer jobs.
    pub async fn connect(cfg: LlamaConfig) -> Result<Self, EngineError> {
        if !text::valid_limits(&cfg.model_id, cfg.max_tokens) {
            return Err(EngineError("llama model ID or token limit is invalid".to_owned()));
        }
        if !text::lowercase_sha256(&cfg.model_sha256) {
            return Err(EngineError("llama model SHA-256 must be 64 lowercase hex characters".to_owned()));
        }
        let Some(dir) = cfg.recycle.clone() else {
            return Err(EngineError("llama process recycling is required for private text".to_owned()));
        };
        let http = TextHttp::new(LABEL, &cfg.url)?;
        let hash_cfg = cfg.clone();
        let (workflow, model_file) = tokio::task::spawn_blocking(move || {
            Ok::<_, EngineError>((workflow_artifact(&hash_cfg.workflow_path)?, model_artifact(&hash_cfg.model_path)?))
        })
        .await
        .map_err(|_| EngineError("llama integrity check failed".to_owned()))??;
        if model_file.sha256 != cfg.model_sha256 {
            return Err(EngineError("llama model SHA-256 mismatch".to_owned()));
        }
        if read_generation(&dir).is_none() {
            return Err(EngineError(format!("llama process recycling needs a valid {GEN_FILE}")));
        }
        let model = text::model_report(&cfg.model_id, vec![model_file]);
        let warmup: Option<Arc<dyn Warmup>> =
            cfg.warmup.then(|| Arc::new(LlamaWarmup { http: http.clone(), model_id: cfg.model_id.clone() }) as Arc<dyn Warmup>);
        let jobs = Recycled::start(TextRecycler::new(dir, http.clone(), warmup, DEFAULT_RESTART_TIMEOUT)).await?;
        Ok(Self { cfg, http, model, workflow, jobs })
    }

    async fn run(&self, req: &JobRequest, progress: Progress<'_>, cancel: CancellationToken) -> Result<Output, EngineError> {
        text::validate_request(LABEL, req, &self.cfg.model_id, WORKFLOW_ID, self.cfg.max_tokens)?;
        self.jobs.run(req, progress, cancel, || complete(&self.http, &self.cfg.model_id, req)).await
    }
}

impl Engine for Llama {
    fn name(&self) -> String {
        "llama.cpp".to_owned()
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

/// llama-server's request body: greedy, the job's seed, no prompt cache, no
/// stream.
#[derive(Serialize)]
struct CompletionRequest<'a> {
    model: &'a str,
    prompt: &'a str,
    max_tokens: i64,
    temperature: i32,
    seed: i64,
    cache_prompt: bool,
    stream: bool,
}

async fn complete(http: &TextHttp, model: &str, req: &JobRequest) -> Result<Output, EngineError> {
    let payload = CompletionRequest {
        model,
        prompt: &req.prompt,
        max_tokens: req.max_tokens,
        temperature: 0,
        seed: req.seed,
        cache_prompt: false,
        stream: false,
    };
    Ok(http.complete(&payload, model, req.max_tokens).await?.output)
}
