//! The HTTP side of the bridge: the Host, Origin and JSON checks, the
//! routes, the job line, the event stream and the app's files.
//!
//! Privacy rule: nothing here logs, stores or echoes a prompt or a reply.
//! The request log is method, path, status and duration only.

use crate::api::{BridgeError, Envelope, MAX_BODY_BYTES, Receipt, SSE_DONE, SSE_KEEPALIVE, errors, sse_event, validate_chat};
use crate::chatml::{Built, build_prompt, clean_reply};
use crate::grid::{Grid, uniform_index};
use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use db_client::TextRequest;
use db_log::{Logger, logf};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use zeroize::Zeroizing;

/// The default comment line interval while a request waits or runs.
pub const KEEPALIVE: Duration = Duration::from_secs(10);
/// How long `GET /v1/models` reuses the grid's state.
pub const GRID_CACHE: Duration = Duration::from_secs(4);
/// The most kiosk screens whose heartbeat the bridge keeps.
pub const MAX_KIOSKS: usize = 64;

/// The model the bridge serves (`GET /v1/models`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Model {
    /// The model ID the Halos attest.
    pub id: String,
    /// The name the app shows.
    pub display_name: String,
    /// The Halo text engine's context size.
    pub context_tokens: usize,
    /// The default and largest `max_tokens`.
    pub max_tokens: usize,
    /// The approved workflow.
    pub workflow: String,
}

/// How the bridge runs.
#[derive(Debug, Clone)]
pub struct Config {
    /// The model.
    pub model: Model,
    /// The system prompt added when a request has none.
    pub system_prompt: String,
    /// The bridge's own names: `Host` values it answers to and the
    /// origins that are its own (see [`own_names`]).
    pub names: OwnNames,
    /// Other origins that may call the API, with CORS headers.
    pub cors_origins: Vec<String>,
    /// The built app, served for every other GET.
    pub static_dir: Option<PathBuf>,
    /// Jobs at once (one per Halo at most). At most the coordinator's
    /// per-consumer cap.
    pub max_jobs: usize,
    /// Requests that may wait for a job; more get 429 `busy`.
    pub queue_limit: usize,
    /// The time limit of one job, from verification to the checked receipt.
    pub job_timeout: Duration,
    /// The comment line interval of an event stream ([`KEEPALIVE`]).
    pub keepalive: Duration,
    /// Request and job log (never content).
    pub logger: Logger,
}

/// The `Host` header values and origins that are the bridge's own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnNames {
    /// Accepted `Host` values, lower case.
    pub hosts: Vec<String>,
    /// Own origins, lower case.
    pub origins: Vec<String>,
}

/// The own names for `names` (IP addresses or DNS names) on `port`. A
/// default port (443 for HTTPS, 80 for HTTP) may also be left out, as
/// browsers do.
pub fn own_names(https: bool, port: u16, names: &[String]) -> OwnNames {
    let scheme = if https { "https" } else { "http" };
    let default_port = if https { 443 } else { 80 };
    let mut out = OwnNames::default();
    for name in names {
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        let host = if name.contains(':') && !name.starts_with('[') { format!("[{name}]") } else { name };
        let mut hosts = vec![format!("{host}:{port}")];
        if port == default_port {
            hosts.push(host.clone());
        }
        for h in hosts {
            out.origins.push(format!("{scheme}://{h}"));
            out.hosts.push(h);
        }
    }
    out
}

/// A job's events, from the worker to the response.
enum Event {
    Stage(&'static str, String),
    Done(Box<Reply>),
    Failed(BridgeError),
}

struct Reply {
    content: Zeroizing<String>,
    receipt: Receipt,
}

/// The job line: at most `max_jobs` jobs, at most one per Halo, and at most
/// `queue_limit` requests waiting.
struct Jobs {
    slots: Arc<Semaphore>,
    busy: Mutex<HashSet<String>>,
    freed: Notify,
    waiting: Arc<AtomicUsize>,
    queue_limit: usize,
}

/// A request admitted to the line; it stops counting once its job starts or
/// it is dropped.
struct Ticket(Arc<AtomicUsize>);

impl Drop for Ticket {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A Halo this bridge has a job on; released on drop.
struct Claim<'a> {
    jobs: &'a Jobs,
    provider: String,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        lock(&self.jobs.busy).remove(&self.provider);
        self.jobs.freed.notify_waiters();
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GridState {
    ok: bool,
    providers_online: usize,
}

/// The bridge.
pub struct App<G> {
    cfg: Config,
    grid: G,
    jobs: Jobs,
    grid_cache: tokio::sync::Mutex<Option<(Instant, GridState)>>,
    kiosks: Mutex<HashMap<String, Value>>,
}

impl<G> std::fmt::Debug for App<G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("App").field("model", &self.cfg.model).finish_non_exhaustive()
    }
}

impl<G: Grid> App<G> {
    /// A bridge over `grid`.
    pub fn new(cfg: Config, grid: G) -> Arc<Self> {
        let jobs = Jobs {
            slots: Arc::new(Semaphore::new(cfg.max_jobs.max(1))),
            busy: Mutex::default(),
            freed: Notify::new(),
            waiting: Arc::new(AtomicUsize::new(0)),
            queue_limit: cfg.queue_limit,
        };
        Arc::new(Self { cfg, grid, jobs, grid_cache: tokio::sync::Mutex::new(None), kiosks: Mutex::default() })
    }

    /// The bridge's routes, on one origin.
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new().fallback(handle::<G>).with_state(self.clone())
    }

    /// The grid's state, at most [`GRID_CACHE`] old.
    async fn grid_state(&self) -> GridState {
        let mut cache = self.grid_cache.lock().await;
        if let Some((at, state)) = *cache
            && at.elapsed() < GRID_CACHE
        {
            return state;
        }
        let state = match self.grid.providers(&self.cfg.model.id).await {
            Ok(ps) => GridState { ok: !ps.is_empty(), providers_online: ps.len() },
            Err(_) => GridState { ok: false, providers_online: 0 },
        };
        *cache = Some((Instant::now(), state));
        state
    }

    /// Takes a place in the line, or `busy`.
    fn admit(&self) -> Result<Ticket, BridgeError> {
        let w = &self.jobs.waiting;
        w.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| (n < self.jobs.queue_limit).then_some(n + 1))
            .map_err(|_| errors::BUSY)?;
        Ok(Ticket(w.clone()))
    }

    /// Waits for a job slot and a Halo that serves the model and has no job
    /// from this bridge, then chooses one of those at random.
    async fn claim(&self) -> Result<(OwnedSemaphorePermit, Claim<'_>), crate::grid::Failure> {
        let permit =
            self.jobs.slots.clone().acquire_owned().await.map_err(|_| crate::grid::Failure::new(errors::BRIDGE_ERROR, "job slots closed"))?;
        loop {
            let freed = self.jobs.freed.notified();
            let candidates = self.grid.providers(&self.cfg.model.id).await?;
            if candidates.is_empty() {
                return Err(crate::grid::Failure::new(errors::NO_PROVIDER, "no leased Halo serves the model"));
            }
            {
                let mut busy = lock(&self.jobs.busy);
                let idle: Vec<&String> = candidates.iter().filter(|p| !busy.contains(*p)).collect();
                if let Some(p) = idle.get(uniform_index(idle.len())) {
                    let provider = (*p).clone();
                    busy.insert(provider.clone());
                    return Ok((permit, Claim { jobs: &self.jobs, provider }));
                }
            }
            // Every Halo has a job from this bridge: wait for one to end, and
            // look at the grid again now and then.
            tokio::select! {
                () = freed => {}
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    }

    /// One request's job. While it waits in line, it gives up when the
    /// client leaves. Once it runs, it runs to the end: the coordinator's
    /// sealed-job routes have no cancel, and the Halo stays busy until then.
    async fn work(self: Arc<Self>, built: Built, max_tokens: usize, ticket: Ticket, tx: mpsc::UnboundedSender<Event>) {
        let claimed = tokio::select! {
            r = self.claim() => r,
            () = tx.closed() => return,
        };
        drop(ticket);
        let (permit, claim) = match claimed {
            Ok(c) => c,
            Err(f) => {
                logf!(self.cfg.logger, "job not started: {}: {}", f.error.code, f.detail);
                let _ = tx.send(Event::Failed(f.error));
                return;
            }
        };
        let provider = claim.provider.clone();
        let _ = tx.send(Event::Stage("verifying", provider.clone()));
        let request = TextRequest {
            model: self.cfg.model.id.clone(),
            workflow: self.cfg.model.workflow.clone(),
            prompt: built.prompt,
            max_tokens: i64::try_from(max_tokens).unwrap_or(i64::MAX),
            seed: 0,
        };
        let mut last = "";
        let progress = |state: &str| {
            let stage = match state {
                "queued" => "queued",
                "running" => "running",
                _ => return,
            };
            if stage != last {
                last = stage;
                let _ = tx.send(Event::Stage(stage, provider.clone()));
            }
        };
        let started = Instant::now();
        let out = tokio::time::timeout(self.cfg.job_timeout, self.grid.run(&provider, &request, progress)).await;
        let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        drop(request);
        drop(claim);
        drop(permit);
        let event = match out {
            Err(_) => {
                logf!(self.cfg.logger, "job on {provider}: timeout after {wall_ms} ms");
                Event::Failed(errors::TIMEOUT)
            }
            Ok(Err(f)) => {
                logf!(self.cfg.logger, "job on {provider}: {}: {}", f.error.code, f.detail);
                Event::Failed(f.error)
            }
            Ok(Ok(ran)) => {
                logf!(self.cfg.logger, "job on {provider}: verified, {}/{} tokens, {wall_ms} ms", ran.prompt_tokens, ran.completion_tokens);
                Event::Done(Box::new(Reply {
                    content: Zeroizing::new(clean_reply(&ran.content).to_owned()),
                    receipt: Receipt {
                        verified: true,
                        tier: ran.tier.to_string(),
                        release: ran.release,
                        provider_id: provider,
                        model: self.cfg.model.id.clone(),
                        workflow: self.cfg.model.workflow.clone(),
                        prompt_tokens: ran.prompt_tokens,
                        completion_tokens: ran.completion_tokens,
                        wall_ms,
                        trimmed_messages: built.trimmed,
                    },
                }))
            }
        };
        let _ = tx.send(event);
    }

    async fn dispatch(self: &Arc<Self>, req: Request) -> Result<Response, BridgeError> {
        if req.method() == Method::OPTIONS {
            return Ok(empty(StatusCode::NO_CONTENT));
        }
        // A page on another origin must not start jobs: refuse unknown Host
        // names (DNS rebinding), unlisted origins, and POSTs that are not
        // JSON (a cross-origin form or text/plain POST needs no preflight).
        let headers = req.headers();
        let host = header_str(headers, header::HOST).map(str::to_ascii_lowercase);
        if !host.is_some_and(|h| self.cfg.names.hosts.contains(&h)) {
            return Err(errors::FORBIDDEN_HOST);
        }
        if let Some(origin) = header_str(headers, header::ORIGIN)
            && !self.own_origin(origin)
            && !self.listed_origin(origin)
        {
            return Err(errors::FORBIDDEN_ORIGIN);
        }
        if req.method() == Method::POST && !is_json(headers) {
            return Err(errors::NOT_JSON);
        }
        let (method, path) = (req.method().clone(), req.uri().path().to_owned());
        let (get, post) = (method == Method::GET, method == Method::POST);
        match path.as_str() {
            "/v1/models" if get => Ok(self.models().await),
            "/v1/chat/completions" if post => self.chat(req).await,
            "/v1/kiosk/heartbeat" if post => self.heartbeat(req).await,
            "/v1/kiosk/status" if get => Ok(self.kiosk_status()),
            // No path under /v1/ is an app file.
            p if p == "/v1" || p.starts_with("/v1/") => Err(errors::NOT_FOUND),
            p if get || method == Method::HEAD => match &self.cfg.static_dir {
                Some(root) => serve_static(root, p, !get).await,
                None => Err(errors::NOT_FOUND),
            },
            _ => Err(errors::NOT_FOUND),
        }
    }

    fn own_origin(&self, origin: &str) -> bool {
        self.cfg.names.origins.iter().any(|o| o.eq_ignore_ascii_case(origin))
    }

    fn listed_origin(&self, origin: &str) -> bool {
        self.cfg.cors_origins.iter().any(|o| o == origin)
    }

    async fn models(&self) -> Response {
        let grid = self.grid_state().await;
        let m = &self.cfg.model;
        json_response(
            StatusCode::OK,
            &json!({
                "object": "list",
                "data": [{
                    "id": m.id,
                    "object": "model",
                    "owned_by": "darkbloom-amd-halo",
                    "darkbloom": {
                        "display_name": m.display_name,
                        "context_tokens": m.context_tokens,
                        "max_tokens": m.max_tokens,
                        "workflow": m.workflow,
                    },
                }],
                "darkbloom": { "grid": if grid.ok { "ok" } else { "unreachable" }, "providers_online": grid.providers_online },
            }),
        )
    }

    async fn chat(self: &Arc<Self>, req: Request) -> Result<Response, BridgeError> {
        let body = read_body(req).await?;
        let m = &self.cfg.model;
        let chat = validate_chat(&body, &m.id, m.max_tokens)?;
        drop(body);
        // Everything that can refuse the request is checked before the 200.
        let built = build_prompt(&chat.messages, chat.max_tokens, m.context_tokens, &self.cfg.system_prompt)
            .map_err(|_| errors::PROMPT_TOO_LONG)?;
        let (max_tokens, stream) = (chat.max_tokens, chat.stream);
        drop(chat);
        let ticket = self.admit()?;
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(self.clone().work(built, max_tokens, ticket, tx));
        let env = Envelope { id: format!("chatcmpl-{}", random_hex::<12>()), created: unix_secs(), model: m.id.clone() };
        if stream { Ok(event_stream(env, rx, max_tokens, self.cfg.keepalive)) } else { one_response(env, rx, max_tokens).await }
    }

    async fn heartbeat(&self, req: Request) -> Result<Response, BridgeError> {
        let body = read_body(req).await?;
        let v: Value = serde_json::from_slice(&body).map_err(|_| errors::BAD_JSON)?;
        let kiosk = v.get("kiosk_id").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("default");
        let kiosk = truncate(kiosk, 64);
        // Only the fields of the contract are kept; a heartbeat never carries
        // conversation content.
        let mut rec = serde_json::Map::new();
        rec.insert("kiosk_id".to_owned(), json!(kiosk));
        rec.insert("received_ms".to_owned(), json!(unix_millis()));
        for (key, max) in [("app_version", 64), ("view", 32), ("grid", 32), ("last_error_code", 64), ("viewport", 32)] {
            if let Some(s) = v.get(key).and_then(Value::as_str) {
                rec.insert(key.to_owned(), json!(truncate(s, max)));
            }
        }
        for key in ["uptime_s", "idle_resets", "replies", "errors"] {
            if let Some(n) = v.get(key).filter(|n| n.is_number()) {
                rec.insert(key.to_owned(), n.clone());
            }
        }
        let mut kiosks = lock(&self.kiosks);
        if !kiosks.contains_key(&kiosk) && kiosks.len() >= MAX_KIOSKS {
            let oldest = kiosks.iter().min_by_key(|(_, r)| r.get("received_ms").and_then(Value::as_u64).unwrap_or(0)).map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                kiosks.remove(&k);
            }
        }
        kiosks.insert(kiosk, Value::Object(rec));
        let mut r = empty(StatusCode::NO_CONTENT);
        r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(r)
    }

    fn kiosk_status(&self) -> Response {
        let kiosks = lock(&self.kiosks);
        let mut list: Vec<&Value> = kiosks.values().collect();
        list.sort_by(|a, b| a.get("kiosk_id").and_then(Value::as_str).cmp(&b.get("kiosk_id").and_then(Value::as_str)));
        json_response(StatusCode::OK, &json!({ "kiosks": list }))
    }
}

/// The one handler: checks, routes, common headers and the request log.
async fn handle<G: Grid>(State(app): State<Arc<App<G>>>, req: Request) -> Response {
    let started = Instant::now();
    let method = req.method().clone();
    let path = truncate(req.uri().path(), 200);
    let origin = header_str(req.headers(), header::ORIGIN).map(str::to_owned);
    let mut rsp = match app.dispatch(req).await {
        Ok(r) => r,
        Err(e) => json_response(StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR), &e.body()),
    };
    let h = rsp.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // CORS headers go only to a listed origin that is not the bridge's own.
    if let Some(o) = origin.filter(|o| !app.own_origin(o) && app.listed_origin(o))
        && let Ok(v) = HeaderValue::from_str(&o)
    {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
        h.insert(header::VARY, HeaderValue::from_static("Origin"));
        h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, OPTIONS"));
        h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("Content-Type"));
        h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
    }
    logf!(app.cfg.logger, "{method} {path} {} {}ms", rsp.status().as_u16(), started.elapsed().as_millis());
    rsp
}

/// `200` with Server-Sent Events: the job's stage events, then the reply,
/// the receipt summary and `[DONE]`, or one error event and `[DONE]`; a
/// comment line every `keepalive` meanwhile. When the client leaves, the
/// body is dropped, and with it the job's channel: a job still in line then
/// never starts.
fn event_stream(env: Envelope, mut rx: mpsc::UnboundedReceiver<Event>, max_tokens: usize, keepalive: Duration) -> Response {
    let (btx, brx) = mpsc::channel::<Bytes>(16);
    tokio::spawn(async move {
        let keepalive = keepalive.max(Duration::from_millis(10));
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + keepalive, keepalive);
        loop {
            let frames: Vec<Bytes> = tokio::select! {
                ev = rx.recv() => match ev {
                    Some(Event::Stage(stage, provider)) => vec![sse_event(&env.stage(stage, Some(&provider)))],
                    Some(Event::Done(reply)) => vec![
                        sse_event(&env.content(&reply.content)),
                        sse_event(&env.done(&reply.receipt, max_tokens)),
                        Bytes::from_static(SSE_DONE),
                    ],
                    Some(Event::Failed(e)) => vec![sse_event(&e.body()), Bytes::from_static(SSE_DONE)],
                    None => vec![sse_event(&errors::BRIDGE_ERROR.body()), Bytes::from_static(SSE_DONE)],
                },
                _ = tick.tick() => vec![Bytes::from_static(SSE_KEEPALIVE)],
                () = btx.closed() => return,
            };
            let last = frames.last().is_some_and(|f| *f == SSE_DONE);
            for f in frames {
                if btx.send(f).await.is_err() {
                    return;
                }
            }
            if last {
                return;
            }
        }
    });
    let body = Body::from_stream(futures_util::stream::unfold(brx, |mut rx| async move {
        rx.recv().await.map(|b| (Ok::<Bytes, Infallible>(b), rx))
    }));
    let mut r = Response::new(body);
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache, no-transform"));
    h.insert("x-accel-buffering", HeaderValue::from_static("no"));
    r
}

/// `stream: false`: waits for the job, then one `chat.completion` or the
/// error with its status.
async fn one_response(env: Envelope, mut rx: mpsc::UnboundedReceiver<Event>, max_tokens: usize) -> Result<Response, BridgeError> {
    loop {
        match rx.recv().await {
            Some(Event::Stage(..)) => {}
            Some(Event::Done(reply)) => {
                return Ok(json_response(StatusCode::OK, &env.completion(&reply.content, &reply.receipt, max_tokens)));
            }
            Some(Event::Failed(e)) => return Err(e),
            None => return Err(errors::BRIDGE_ERROR),
        }
    }
}

fn header_str(h: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn is_json(h: &HeaderMap) -> bool {
    header_str(h, header::CONTENT_TYPE).is_some_and(|ct| {
        let ct = ct.trim_start().to_ascii_lowercase();
        ct.strip_prefix("application/json").is_some_and(|rest| rest.is_empty() || rest.starts_with([';', ' ', '\t']))
    })
}

async fn read_body(req: Request) -> Result<Bytes, BridgeError> {
    let declared = header_str(req.headers(), header::CONTENT_LENGTH).and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > MAX_BODY_BYTES as u64) {
        return Err(errors::TOO_LARGE);
    }
    axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES).await.map_err(|_| errors::TOO_LARGE)
}

fn json_response(status: StatusCode, v: &Value) -> Response {
    let mut r = Response::new(Body::from(serde_json::to_vec(v).unwrap_or_default()));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn empty(status: StatusCode) -> Response {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = status;
    r
}

fn truncate(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn unix_millis() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn random_hex<const N: usize>() -> String {
    let mut b = [0u8; N];
    let _ = getrandom::fill(&mut b);
    hex::encode(b)
}

/// Decodes `%XX` escapes; `None` for a bad escape, invalid UTF-8 or NUL.
pub fn percent_decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hi = char::from(bytes.next()?).to_digit(16)?;
            let lo = char::from(bytes.next()?).to_digit(16)?;
            out.push(u8::try_from(hi * 16 + lo).ok()?);
        } else {
            out.push(b);
        }
    }
    let s = String::from_utf8(out).ok()?;
    (!s.contains('\0')).then_some(s)
}

/// The content type of an app file, by extension.
fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref() {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("webmanifest") => "application/manifest+json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("ttf") => "font/ttf",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Maps a request path to a regular file inside `root` (canonical). It
/// refuses `.` and `..` components, hidden names, backslashes, and any path
/// whose canonical form (after symlinks) leaves `root`.
pub async fn resolve(root: &Path, url_path: &str) -> Option<PathBuf> {
    let decoded = percent_decode(url_path)?;
    let mut rel = PathBuf::new();
    for part in decoded.split('/').filter(|p| !p.is_empty()) {
        if part.starts_with('.') || part.contains('\\') || !matches!(Path::new(part).components().next(), Some(Component::Normal(_))) {
            return None;
        }
        rel.push(part);
    }
    if decoded.is_empty() || decoded.ends_with('/') {
        rel.push("index.html");
    }
    let real = tokio::fs::canonicalize(root.join(&rel)).await.ok()?;
    let meta = tokio::fs::metadata(&real).await.ok()?;
    (real.starts_with(root) && meta.is_file()).then_some(real)
}

/// The built app: hashed files under `assets/` cached for a year, every
/// other file checked again on each load, and `index.html` for a path with
/// no file extension (the app's own routes).
async fn serve_static(root: &Path, url_path: &str, head: bool) -> Result<Response, BridgeError> {
    let file = match resolve(root, url_path).await {
        Some(f) => f,
        None => {
            let last = url_path.rsplit('/').next().unwrap_or_default();
            if Path::new(last).extension().is_some() {
                return Err(errors::NOT_FOUND);
            }
            resolve(root, "/").await.ok_or(errors::NOT_FOUND)?
        }
    };
    let body = tokio::fs::read(&file).await.map_err(|_| errors::NOT_FOUND)?;
    let len = body.len();
    let immutable = file.strip_prefix(root).is_ok_and(|rel| rel.starts_with("assets"));
    let mut r = Response::new(if head { Body::empty() } else { Body::from(body) });
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type(&file)));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if immutable { "public, max-age=31536000, immutable" } else { "no-cache" }),
    );
    Ok(r)
}
