//! A bounded llama.cpp text adapter. Consumer text reaches only the local
//! `llama-server`, over its UNIX socket; the agent encrypts the resulting
//! bytes for the consumer. `nodeos/text/engine-contract.json` fixes the
//! routes and the one request this adapter sends.

mod recycle;

use crate::comfy::recycle::{GEN_FILE, read_generation};
use crate::{BoxFuture, Engine, EngineError, EngineFacts, Output, Progress};
use db_release::{Artifact, Model};
use db_tpmattest::ModelReport;
use db_wire::{JobRequest, ModelCap, Units};
use recycle::{Active, Budget, Cause, JobEnd, LlamaRecycler, Slot};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const WORKFLOW_ID: &str = "llama-text-greedy-v1";
const ENDPOINT: &str = "/v1/completions";
const RESPONSE_LIMIT: usize = 1 << 20;
const WORKFLOW_LIMIT: u64 = 4096;
/// A job's deadline: a base plus a time per allowed token
/// (`nodeos/text/engine-contract.json` "job_deadline"), at most 132.4 s.
const DEADLINE_BASE: Duration = Duration::from_millis(30_000);
const DEADLINE_PER_TOKEN: Duration = Duration::from_millis(100);
/// Most jobs one process may serve (the agent's flag range).
pub const MAX_RECYCLE_JOBS: u32 = 64;
/// Most minutes a process that served a job may live (the agent's flag range).
pub const MAX_RECYCLE_AGE: Duration = Duration::from_secs(60 * 60);

fn job_deadline(max_tokens: i64) -> Duration {
    let tokens = u32::try_from(max_tokens.clamp(0, db_wire::MAX_TEXT_TOKENS)).unwrap_or(0);
    DEADLINE_BASE.saturating_add(DEADLINE_PER_TOKEN.saturating_mul(tokens))
}

/// The HTTP client's bound on any one request, the warm-up included.
fn request_timeout() -> Duration {
    job_deadline(db_wire::MAX_TEXT_TOKENS)
}

/// The engine name of llama-server in the release and the attestation.
pub const LLAMA_ENGINE: &str = "llama.cpp";
/// The engine name of strix-halo-engine-lab's `strix-serve`, which the same
/// adapter drives through the same socket and request (single Halo).
pub const SHEL_ENGINE: &str = "strix-halo-engine-lab";

/// A llama.cpp instance serving one pinned GGUF text model, or
/// strix-halo-engine-lab's `strix-serve` behind the same socket.
#[derive(Debug, Clone)]
pub struct LlamaConfig {
    /// [`LLAMA_ENGINE`] or [`SHEL_ENGINE`]: the engine name the agent
    /// attests, which the release must pin.
    pub engine_name: String,
    /// llama-server's UNIX socket (absolute path), e.g.
    /// `/run/dbnode-llama/run/llama.sock`. llama-server has no other listener.
    pub socket: PathBuf,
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
    /// Restart budget: jobs one llama-server process may serve, 1 to
    /// [`MAX_RECYCLE_JOBS`]. 1 (the default everywhere but kiosk images)
    /// restarts it after every job.
    pub recycle_jobs: u32,
    /// Restart budget: a process that served a job is restarted at this
    /// age, also when idle (at most [`MAX_RECYCLE_AGE`]).
    pub recycle_age: Duration,
}

/// A single-model text engine. One llama-server process serves at most the
/// restart budget (`recycle_jobs` jobs, and only until `recycle_age`); any
/// error, cancel, abandoned request, time-out, reported prompt reuse, failed
/// check or crash restarts it before the next job. With a budget of 1 every
/// job that can reach llama-server is followed by a supervised restart.
/// A restart is asked for after the job and runs after its result is
/// returned, as for ComfyUI; the next job waits until the new process is ready.
///
/// Between the jobs of one process, llama.cpp's request code, not a process
/// boundary, separates them: every request is the contract's one fixed
/// request (`cache_prompt: false`, one slot, no speculation), and only the
/// agent and the supervisor can reach the socket. llama.cpp offers no
/// isolation between the requests of one process (its SECURITY.md); a memory
/// bug in it would reach the later jobs of the same process. The budget
/// bounds that, and kiosk images, which serve booth traffic only, are the
/// only ones with a budget above 1.
pub struct Llama {
    cfg: LlamaConfig,
    http: LlamaHttp,
    model: ModelReport,
    workflow: Artifact,
    gpu: Arc<tokio::sync::Mutex<Slot>>,
    recycler: LlamaRecycler,
}

impl std::fmt::Debug for Llama {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Llama").field("model_id", &self.cfg.model_id).field("socket", &self.cfg.socket).finish_non_exhaustive()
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
    let file = std::fs::File::open(path).map_err(|_| EngineError("llama workflow file is unavailable".to_owned()))?;
    let mut raw = Vec::new();
    file.take(WORKFLOW_LIMIT + 1).read_to_end(&mut raw).map_err(|_| EngineError("llama workflow file could not be read".to_owned()))?;
    if raw.len() as u64 > WORKFLOW_LIMIT {
        return Err(EngineError("llama workflow file is too large".to_owned()));
    }
    let workflow: Workflow = serde_json::from_slice(&raw).map_err(|_| EngineError("llama workflow JSON is invalid".to_owned()))?;
    if workflow.v != 1
        || workflow.id != WORKFLOW_ID
        || workflow.endpoint != ENDPOINT
        || workflow.temperature != 0.0
        || workflow.cache_prompt
    {
        return Err(EngineError("llama workflow settings are not approved".to_owned()));
    }
    Ok(Artifact { name: WORKFLOW_ID.to_owned(), sha256: hex::encode(Sha256::digest(&raw)), bytes: raw.len() as i64 })
}

fn model_artifact(path: &Path) -> Result<Artifact, EngineError> {
    let mut file = std::fs::File::open(path).map_err(|_| EngineError("llama model file is unavailable".to_owned()))?;
    let mut head = [0u8; 9];
    file.read_exact(&mut head).map_err(|_| EngineError("llama model header is invalid".to_owned()))?;
    // A GGUF (llama-server) or a safetensors checkpoint (strix-halo-engine-lab:
    // an 8-byte little-endian header length, then the JSON header).
    let name = if &head[..4] == b"GGUF" {
        "model.gguf"
    } else if head[8] == b'{' && u64::from_le_bytes([head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7]]) < (100 << 20) {
        "model.safetensors"
    } else {
        return Err(EngineError("llama model is not a GGUF or safetensors file".to_owned()));
    };
    // Always read and hash the full file. An mtime/size hash cache is not a
    // production integrity check, even when the model is many gigabytes.
    let (digest, bytes) = db_release::file_sha256(path).map_err(|_| EngineError("llama model file cannot be hashed".to_owned()))?;
    let sha256 = hex::encode(digest);
    // Logical deployed artifact name, independent of the source filename.
    Ok(Artifact { name: name.to_owned(), sha256, bytes: i64::try_from(bytes).unwrap_or(i64::MAX) })
}

fn valid_model_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128
}

/// Workflow and model artifacts to pin in a signed release manifest. This
/// uses the same validation and streaming hash as [`Llama::connect`] without
/// requiring a running server or a supervisor control directory.
pub fn llama_release(model_id: &str, model_path: &Path, workflow_path: &Path) -> Result<(Vec<Artifact>, Vec<Model>), EngineError> {
    if !valid_model_id(model_id) {
        return Err(EngineError("llama model ID is invalid".to_owned()));
    }
    let workflow = workflow_artifact(workflow_path)?;
    let model = model_artifact(model_path)?;
    Ok((vec![workflow], vec![Model { id: model_id.to_owned(), kind: "text".to_owned(), files: Some(vec![model]) }]))
}

impl Llama {
    /// Verifies the workflow and every GGUF byte, then requests and waits
    /// for a fresh supervised llama-server before serving consumer jobs.
    pub async fn connect(cfg: LlamaConfig) -> Result<Self, EngineError> {
        if cfg.engine_name != LLAMA_ENGINE && cfg.engine_name != SHEL_ENGINE {
            return Err(EngineError("text engine name is not llama.cpp or strix-halo-engine-lab".to_owned()));
        }
        if !valid_model_id(&cfg.model_id) || !(1..=db_wire::MAX_TEXT_TOKENS).contains(&cfg.max_tokens) {
            return Err(EngineError("llama model ID or token limit is invalid".to_owned()));
        }
        if cfg.model_sha256.len() != 64 || !cfg.model_sha256.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')) {
            return Err(EngineError("llama model SHA-256 must be 64 lowercase hex characters".to_owned()));
        }
        let Some(dir) = cfg.recycle.clone() else {
            return Err(EngineError("llama process recycling is required for private text".to_owned()));
        };
        let http = LlamaHttp::new(&cfg.socket, cfg.engine_name != SHEL_ENGINE)?;
        let hash_cfg = cfg.clone();
        let (workflow, model_file) = tokio::task::spawn_blocking(move || {
            Ok::<_, EngineError>((workflow_artifact(&hash_cfg.workflow_path)?, model_artifact(&hash_cfg.model_path)?))
        })
        .await
        .map_err(|_| EngineError("llama integrity check failed".to_owned()))??;
        if model_file.sha256 != cfg.model_sha256 {
            return Err(EngineError("llama model SHA-256 mismatch".to_owned()));
        }
        if !(1..=MAX_RECYCLE_JOBS).contains(&cfg.recycle_jobs) || cfg.recycle_age.is_zero() || cfg.recycle_age > MAX_RECYCLE_AGE {
            return Err(EngineError("llama restart budget is out of range".to_owned()));
        }
        if read_generation(&dir).is_none() {
            return Err(EngineError(format!("llama process recycling needs a valid {GEN_FILE}")));
        }
        let model = ModelReport { id: cfg.model_id.clone(), files: vec![model_file] };
        let budget = Budget { jobs: cfg.recycle_jobs, age: cfg.recycle_age };
        let recycler = LlamaRecycler::new(dir, http.clone(), cfg.model_id.clone(), cfg.warmup, budget);
        let gpu = Arc::new(tokio::sync::Mutex::new(Slot::new()));
        let result = Self { cfg, http, model, workflow, gpu, recycler };
        {
            let mut slot = result.gpu.lock().await;
            result.recycler.request(&mut slot, Cause::Start);
            result.recycler.settle(&mut slot).await?;
        }
        result.recycler.spawn_age_timer(Arc::downgrade(&result.gpu));
        Ok(result)
    }

    fn validate_request(&self, req: &JobRequest) -> Result<(), EngineError> {
        if req.v != 1
            || req.job_id.is_empty()
            || req.model != self.cfg.model_id
            || req.workflow != WORKFLOW_ID
            || req.prompt.is_empty()
            || req.prompt.len() > db_wire::MAX_PROMPT_BYTES
            || !req.negative_prompt.is_empty()
            || !req.input_image.is_empty()
            || req.width != 0
            || req.height != 0
            || req.steps != 0
            || req.frames != 0
            || req.fps != 0
            || !(1..=self.cfg.max_tokens).contains(&req.max_tokens)
        {
            return Err(EngineError("llama text request is outside the approved workflow".to_owned()));
        }
        Ok(())
    }

    async fn run(&self, req: &JobRequest, progress: Progress<'_>, cancel: CancellationToken) -> Result<Output, EngineError> {
        self.validate_request(req)?;
        let arrived = Instant::now();
        let slot = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(EngineError::cancelled()),
            slot = self.gpu.clone().lock_owned() => slot,
        };
        let mut active = Active::new(self.recycler.clone(), slot);
        let deadline = arrived.checked_add(self.recycler.timeout()).unwrap_or(arrived);
        if !active.prepare(deadline).await {
            return Err(EngineError::unavailable());
        }
        if cancel.is_cancelled() {
            return Err(EngineError::cancelled());
        }
        progress(0, req.max_tokens);
        active.mark_reached();
        let start = Instant::now();
        let outcome = tokio::select! {
            biased;
            () = cancel.cancelled() => Err((EngineError::cancelled(), JobEnd::Cancelled)),
            result = tokio::time::timeout(job_deadline(req.max_tokens), self.http.complete(&self.cfg.model_id, req)) => match result {
                Ok(Ok((output, Reuse::None))) => Ok((output, JobEnd::Clean)),
                Ok(Ok((output, Reuse::Reported | Reuse::Unknown))) => Ok((output, JobEnd::Reused)),
                Ok(Err(e)) => Err((e, JobEnd::Failed)),
                Err(_) => Err((EngineError("llama request passed its deadline".to_owned()), JobEnd::TimedOut)),
            },
        };
        let inference_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
        // The HTTP future has been dropped before this point on cancellation.
        // A restart is required even when the server rejected the request:
        // it may already have parsed and retained the prompt. A restart runs
        // after the result is returned; the next job waits for it.
        let mut output = match outcome {
            Ok((output, end)) => {
                active.finish(end);
                output
            }
            Err((e, end)) => {
                active.finish(end);
                return Err(e);
            }
        };
        output.units.gpu_millis = inference_ms;
        progress(output.units.completion_tokens, req.max_tokens);
        Ok(output)
    }
}

impl Engine for Llama {
    fn name(&self) -> String {
        self.cfg.engine_name.clone()
    }

    fn workflows(&self) -> Vec<Artifact> {
        vec![self.workflow.clone()]
    }

    fn models(&self) -> Vec<ModelReport> {
        vec![self.model.clone()]
    }

    fn caps(&self) -> Vec<ModelCap> {
        vec![ModelCap {
            id: self.cfg.model_id.clone(),
            kind: "text".to_owned(),
            workflows: vec![WORKFLOW_ID.to_owned()],
            max_tokens: self.cfg.max_tokens,
            ..ModelCap::default()
        }]
    }

    fn engine_facts(&self) -> Option<EngineFacts> {
        Some(self.recycler.engine_facts())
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

/// The HTTP origin of every request: the connection goes to the socket, so
/// the host is never resolved or dialed.
const ORIGIN: &str = "http://localhost";

#[derive(Clone)]
struct LlamaHttp {
    client: reqwest::Client,
    /// strix-serve (strix-halo-engine-lab) refuses any `seed` with HTTP 400
    /// ("unsupported or invalid request field: seed"), the warm-up included,
    /// so the shel engine gets no seed; its requests are greedy.
    send_seed: bool,
}

#[derive(Serialize)]
struct CompletionRequest<'a> {
    model: &'a str,
    prompt: &'a str,
    max_tokens: i64,
    temperature: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    seed: Option<i64>,
    cache_prompt: bool,
    stream: bool,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct CompletionResponse {
    #[serde(default)]
    model: String,
    choices: Vec<Choice>,
    usage: Usage,
    /// llama.cpp's reuse reports (`nodeos/text/engine-contract.json`
    /// "reuse_fields"); the OpenAI route sends the last two.
    #[serde(default)]
    tokens_cached: Option<i64>,
    #[serde(default)]
    timings: Option<Timings>,
}

#[derive(Deserialize, Zeroize)]
struct Timings {
    #[serde(default)]
    cache_n: Option<i64>,
}

#[derive(Deserialize, Zeroize)]
struct PromptTokensDetails {
    #[serde(default)]
    cached_tokens: Option<i64>,
}

/// Whether a response reports prompt tokens taken from an earlier request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reuse {
    /// Every reuse field it has is 0.
    None,
    /// A field is above 0.
    Reported,
    /// It has no reuse field.
    Unknown,
}

impl CompletionResponse {
    fn reuse(&self) -> Reuse {
        let fields = [
            self.tokens_cached,
            self.usage.prompt_tokens_details.as_ref().and_then(|d| d.cached_tokens),
            self.timings.as_ref().and_then(|t| t.cache_n),
        ];
        if fields.iter().flatten().any(|n| *n != 0) {
            Reuse::Reported
        } else if fields.iter().all(Option::is_none) {
            Reuse::Unknown
        } else {
            Reuse::None
        }
    }
}

#[derive(Deserialize, Zeroize)]
struct Choice {
    text: String,
}

#[derive(Deserialize, Zeroize)]
struct Usage {
    prompt_tokens: i64,
    completion_tokens: i64,
    #[serde(default)]
    prompt_tokens_details: Option<PromptTokensDetails>,
}

impl LlamaHttp {
    fn new(socket: &Path, send_seed: bool) -> Result<Self, EngineError> {
        if !socket.is_absolute() || socket.as_os_str().len() > 107 {
            return Err(EngineError("llama socket must be an absolute UNIX socket path".to_owned()));
        }
        let no_tls = db_tls::client_config(&db_tls::Trust::Pinned(Vec::new()))
            .map_err(|_| EngineError("llama HTTP client configuration failed".to_owned()))?;
        // No idle connection is kept between jobs: each request opens its
        // own connection to the socket.
        let client = reqwest::Client::builder()
            .unix_socket(socket.to_path_buf())
            .timeout(request_timeout())
            .pool_max_idle_per_host(0)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_backend_preconfigured(no_tls)
            .build()
            .map_err(|_| EngineError("llama HTTP client configuration failed".to_owned()))?;
        Ok(Self { client, send_seed })
    }

    async fn health(&self) -> bool {
        self.client
            .get(format!("{ORIGIN}/health"))
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .is_ok_and(|rsp| rsp.status() == StatusCode::OK)
    }

    async fn complete(&self, model: &str, req: &JobRequest) -> Result<(Output, Reuse), EngineError> {
        let payload = CompletionRequest {
            model,
            prompt: &req.prompt,
            max_tokens: req.max_tokens,
            temperature: 0,
            seed: self.send_seed.then_some(req.seed),
            cache_prompt: false,
            stream: false,
        };
        let body = Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| EngineError("llama request encoding failed".to_owned()))?);
        let rsp = self
            .client
            .post(format!("{ORIGIN}{ENDPOINT}"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes::Bytes::from_owner(body))
            .send()
            .await
            .map_err(|_| EngineError("llama request failed".to_owned()))?;
        if rsp.status() != StatusCode::OK {
            return Err(EngineError(format!("llama rejected the request with HTTP {}", rsp.status().as_u16())));
        }
        let body = read_limited(rsp).await?;
        let mut parsed: CompletionResponse =
            serde_json::from_slice(&body).map_err(|_| EngineError("llama response JSON is invalid".to_owned()))?;
        if !parsed.model.is_empty() && parsed.model != model {
            return Err(EngineError("llama answered for another model".to_owned()));
        }
        // A token is at least one prompt byte; 16 covers the special tokens.
        let prompt_bound = i64::try_from(req.prompt.len()).unwrap_or(i64::MAX).saturating_add(16);
        if parsed.choices.len() != 1
            || !(0..=prompt_bound).contains(&parsed.usage.prompt_tokens)
            || !(0..=req.max_tokens).contains(&parsed.usage.completion_tokens)
        {
            return Err(EngineError("llama response usage or choice count is invalid".to_owned()));
        }
        let reuse = parsed.reuse();
        let Some(mut choice) = parsed.choices.pop() else {
            return Err(EngineError("llama response has no choice".to_owned()));
        };
        let data = Zeroizing::new(std::mem::take(&mut choice.text).into_bytes());
        let units =
            Units { prompt_tokens: parsed.usage.prompt_tokens, completion_tokens: parsed.usage.completion_tokens, ..Units::default() };
        Ok((Output { data, mime: "text/plain; charset=utf-8".to_owned(), units }, reuse))
    }
}

async fn read_limited(mut rsp: reqwest::Response) -> Result<Zeroizing<Vec<u8>>, EngineError> {
    if rsp.content_length().is_some_and(|n| n > RESPONSE_LIMIT as u64) {
        return Err(EngineError("llama response exceeds the size limit".to_owned()));
    }
    let mut out = Zeroizing::new(Vec::new());
    while let Some(chunk) = rsp.chunk().await.map_err(|_| EngineError("llama response read failed".to_owned()))? {
        if out.len().saturating_add(chunk.len()) > RESPONSE_LIMIT {
            return Err(EngineError("llama response exceeds the size limit".to_owned()));
        }
        out.extend_from_slice(&chunk);
        if let Ok(mut bytes) = chunk.try_into_mut() {
            bytes.as_mut().zeroize();
        }
    }
    Ok(out)
}
