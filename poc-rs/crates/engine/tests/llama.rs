//! The llama.cpp adapter against a bounded loopback mock and the real
//! supervisor marker protocol. No GPU or GGUF weights are needed.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::routing::{get, post};
use axum::{Json, Router};
use db_engine::{Engine, Llama, LlamaConfig, llama_release};
use db_wire::JobRequest;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const MODEL: &str = "test-text-model";
const WORKFLOW: &str = r#"{"v":1,"id":"llama-text-greedy-v1","endpoint":"/v1/completions","temperature":0,"cache_prompt":false}"#;

#[derive(Clone, Copy)]
enum Mode {
    Complete,
    Reject,
    Oversize,
    WrongModel,
    BadUsage,
    Hang,
    /// A valid answer that reports reused prompt tokens.
    Cached,
    /// A valid answer without any reuse field.
    NoReuseFields,
    /// More prompt tokens than the prompt has bytes.
    BigPrompt,
}

struct MockState {
    generation: AtomicU64,
    /// How long the mock supervisor takes to bring up a new process.
    restart_ms: AtomicU64,
    /// `/health` fails until the next restart.
    health_fails: AtomicBool,
    data: Mutex<MockData>,
}

struct MockData {
    mode: Mode,
    requests: Vec<(u64, Value)>,
    /// Every request the adapter sent, as (method, path, content type).
    routes: Vec<(String, String, Option<String>)>,
}

fn record(state: &MockState, method: &Method, uri: &Uri, headers: &HeaderMap) {
    let content_type = headers.get("content-type").map(|v| v.to_str().unwrap().to_owned());
    state.data.lock().unwrap().routes.push((method.to_string(), uri.to_string(), content_type));
}

async fn health(State(state): State<Arc<MockState>>, method: Method, uri: Uri, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    record(&state, &method, &uri, &headers);
    if state.health_fails.load(Ordering::SeqCst) {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"status":"error"})));
    }
    (StatusCode::OK, Json(json!({"status":"ok"})))
}

async fn other(State(state): State<Arc<MockState>>, method: Method, uri: Uri, headers: HeaderMap) -> StatusCode {
    record(&state, &method, &uri, &headers);
    StatusCode::NOT_FOUND
}

async fn complete(
    State(state): State<Arc<MockState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    record(&state, &method, &uri, &headers);
    let mode = {
        let mut data = state.data.lock().unwrap();
        data.requests.push((state.generation.load(Ordering::SeqCst), body.clone()));
        data.mode
    };
    match mode {
        Mode::Complete => (
            StatusCode::OK,
            Json(json!({"model": MODEL, "choices": [{"text": "hello"}], "usage": {
                "prompt_tokens": 3,
                "completion_tokens": body["max_tokens"].as_i64().unwrap_or_default().min(2),
                "prompt_tokens_details": {"cached_tokens": 0}
            }, "timings": {"cache_n": 0, "prompt_n": 3}})),
        ),
        Mode::Cached => (
            StatusCode::OK,
            Json(json!({"model": MODEL, "choices": [{"text": "hello"}], "usage": {
                "prompt_tokens": 3, "completion_tokens": 2, "prompt_tokens_details": {"cached_tokens": 0}
            }, "timings": {"cache_n": 2, "prompt_n": 1}})),
        ),
        Mode::NoReuseFields => (
            StatusCode::OK,
            Json(json!({"model": MODEL, "choices": [{"text": "hello"}], "usage": {"prompt_tokens": 3, "completion_tokens": 2}})),
        ),
        Mode::BigPrompt => (
            StatusCode::OK,
            Json(json!({"model": MODEL, "choices": [{"text": "secret"}], "usage": {"prompt_tokens": 9999, "completion_tokens": 2}})),
        ),
        Mode::Reject => (StatusCode::BAD_REQUEST, Json(json!({"error":"PRIVATE-CANARY escaped by server"}))),
        Mode::Oversize => (
            StatusCode::OK,
            Json(
                json!({"model": MODEL, "choices": [{"text": "X".repeat((1 << 20) + 100)}], "usage": {"prompt_tokens": 3, "completion_tokens": 2}}),
            ),
        ),
        Mode::WrongModel => (
            StatusCode::OK,
            Json(
                json!({"model": "different-model", "choices": [{"text": "secret"}], "usage": {"prompt_tokens": 3, "completion_tokens": 2}}),
            ),
        ),
        Mode::BadUsage => (
            StatusCode::OK,
            Json(json!({"model": MODEL, "choices": [{"text": "secret"}], "usage": {"prompt_tokens": 3, "completion_tokens": 9999}})),
        ),
        Mode::Hang => {
            tokio::time::sleep(Duration::from_secs(60)).await;
            (
                StatusCode::OK,
                Json(json!({"model": MODEL, "choices": [{"text": "late"}], "usage": {"prompt_tokens": 3, "completion_tokens": 2}})),
            )
        }
    }
}

struct Env {
    _tmp: tempfile::TempDir,
    cfg: LlamaConfig,
    state: Arc<MockState>,
    server: JoinHandle<()>,
    supervisor: JoinHandle<()>,
}

impl Drop for Env {
    fn drop(&mut self) {
        self.server.abort();
        self.supervisor.abort();
    }
}

async fn env() -> Env {
    db_tls::install_default_provider();
    let tmp = tempfile::tempdir().unwrap();
    let model_path = tmp.path().join("model.gguf");
    let workflow_path = tmp.path().join("workflow.json");
    std::fs::write(&model_path, b"GGUF toy model bytes for engine tests").unwrap();
    std::fs::write(&workflow_path, WORKFLOW).unwrap();
    let model_sha256 = hex::encode(Sha256::digest(std::fs::read(&model_path).unwrap()));
    let recycle = tmp.path().join("control");
    std::fs::create_dir(&recycle).unwrap();
    std::fs::write(recycle.join("engine.gen"), "1 101\n").unwrap();
    let state = Arc::new(MockState {
        generation: AtomicU64::new(1),
        restart_ms: AtomicU64::new(0),
        health_fails: AtomicBool::new(false),
        data: Mutex::new(MockData { mode: Mode::Complete, requests: Vec::new(), routes: Vec::new() }),
    });
    let router =
        Router::new().route("/health", get(health)).route("/v1/completions", post(complete)).fallback(other).with_state(state.clone());
    let socket = tmp.path().join("llama.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let state_for_supervisor = state.clone();
    let control = recycle.clone();
    let supervisor = tokio::spawn(async move {
        loop {
            if control.join("restart").exists() {
                std::fs::remove_file(control.join("restart")).unwrap();
                tokio::time::sleep(Duration::from_millis(state_for_supervisor.restart_ms.load(Ordering::SeqCst))).await;
                state_for_supervisor.health_fails.store(false, Ordering::SeqCst);
                let next = state_for_supervisor.generation.fetch_add(1, Ordering::SeqCst) + 1;
                std::fs::write(control.join("engine.gen"), format!("{next} {}\n", next + 100)).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    let cfg = LlamaConfig {
        engine_name: db_engine::LLAMA_ENGINE.to_owned(),
        socket,
        model_id: MODEL.to_owned(),
        model_path,
        model_sha256,
        workflow_path,
        max_tokens: 64,
        recycle: Some(recycle),
        warmup: false,
        recycle_jobs: 1,
        recycle_age: Duration::from_secs(600),
    };
    Env { _tmp: tmp, cfg, state, server, supervisor }
}

fn request(prompt: &str, max_tokens: i64) -> JobRequest {
    let mut req = JobRequest::default();
    req.v = 1;
    req.job_id = "job-1".to_owned();
    req.model = MODEL.to_owned();
    req.workflow = "llama-text-greedy-v1".to_owned();
    req.prompt = prompt.to_owned();
    req.max_tokens = max_tokens;
    req
}

async fn generate(engine: &Llama, req: &JobRequest, cancel: CancellationToken) -> Result<db_engine::Output, db_engine::EngineError> {
    engine.generate(req, &|_, _| {}, cancel).await
}

fn count(state: &MockState) -> usize {
    state.data.lock().unwrap().requests.len()
}

async fn eventually(mut predicate: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !predicate() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn release_and_successful_completion_are_pinned_and_bounded() {
    let e = env().await;
    let (workflows, models) = llama_release(MODEL, &e.cfg.model_path, &e.cfg.workflow_path).unwrap();
    assert_eq!(workflows[0].name, "llama-text-greedy-v1");
    assert_eq!(workflows[0].sha256, hex::encode(Sha256::digest(WORKFLOW)));
    assert_eq!(workflows[0].bytes, WORKFLOW.len() as i64);
    assert_eq!(models[0].kind, "text");
    assert_eq!(models[0].files.as_ref().unwrap()[0].name, "model.gguf");
    assert_eq!(models[0].files.as_ref().unwrap()[0].sha256, e.cfg.model_sha256);
    let source_named = e._tmp.path().join("Qwen-source-name.gguf");
    std::fs::copy(&e.cfg.model_path, &source_named).unwrap();
    let (_, from_source_name) = llama_release(MODEL, &source_named, &e.cfg.workflow_path).unwrap();
    assert_eq!(from_source_name[0].files.as_ref().unwrap()[0].name, "model.gguf");
    let engine = Llama::connect(e.cfg.clone()).await.unwrap();
    assert_eq!(engine.name(), "llama.cpp");
    assert_eq!(engine.models()[0].files, models[0].files.clone().unwrap());
    assert_eq!(engine.workflows(), workflows);
    let caps = engine.caps();
    assert_eq!((caps[0].kind.as_str(), caps[0].max_tokens, caps[0].max_width, caps[0].max_height), ("text", 64, 0, 0));
    let req = request("PRIVATE-CANARY", 8);
    let out = generate(&engine, &req, CancellationToken::new()).await.unwrap();
    assert_eq!(&*out.data, b"hello");
    assert_eq!(out.mime, "text/plain; charset=utf-8");
    assert_eq!((out.units.prompt_tokens, out.units.completion_tokens), (3, 2));
    let data = e.state.data.lock().unwrap();
    assert_eq!(data.requests.len(), 1);
    assert_eq!(
        data.requests[0].1,
        json!({
            "model": MODEL, "prompt": "PRIVATE-CANARY", "max_tokens": 8,
            "temperature": 0, "seed": 0, "cache_prompt": false, "stream": false
        })
    );
}

#[tokio::test]
async fn invalid_configuration_and_workflow_fail_before_serving() {
    let e = env().await;
    let mut cfg = e.cfg.clone();
    cfg.socket = "relative/llama.sock".into();
    assert!(Llama::connect(cfg).await.unwrap_err().to_string().contains("absolute UNIX socket"));
    let mut cfg = e.cfg.clone();
    cfg.model_sha256 = "0".repeat(64);
    assert!(Llama::connect(cfg).await.unwrap_err().to_string().contains("SHA-256 mismatch"));
    let mut cfg = e.cfg.clone();
    cfg.recycle = None;
    assert!(Llama::connect(cfg).await.unwrap_err().to_string().contains("recycling is required"));
    std::fs::write(&e.cfg.workflow_path, WORKFLOW.replace("false", "true")).unwrap();
    assert!(llama_release(MODEL, &e.cfg.model_path, &e.cfg.workflow_path).is_err());
    std::fs::write(&e.cfg.workflow_path, WORKFLOW).unwrap();
    std::fs::write(&e.cfg.model_path, b"not a GGUF model").unwrap();
    assert!(llama_release(MODEL, &e.cfg.model_path, &e.cfg.workflow_path).is_err());
}

#[tokio::test]
async fn fixed_warmup_runs_after_each_restart() {
    let e = env().await;
    let mut cfg = e.cfg.clone();
    cfg.warmup = true;
    let engine = Llama::connect(cfg).await.unwrap();
    generate(&engine, &request("consumer text", 8), CancellationToken::new()).await.unwrap();
    // The restart and its warm-up run after the result is returned.
    eventually(|| count(&e.state) == 3).await;
    let data = e.state.data.lock().unwrap();
    assert_eq!(data.requests.len(), 3);
    assert_eq!(data.requests[0].1["prompt"], "warmup");
    assert_eq!(data.requests[0].1["max_tokens"], 1);
    assert_eq!(data.requests[0].1["cache_prompt"], false);
    assert_eq!(data.requests[1].1["prompt"], "consumer text");
    assert_eq!(data.requests[2].1["prompt"], "warmup");
    assert!(data.requests[2].0 > data.requests[1].0);
}

#[tokio::test]
async fn request_and_response_limits_never_echo_canary() {
    let e = env().await;
    let engine = Llama::connect(e.cfg.clone()).await.unwrap();
    let req = request("PRIVATE-CANARY", 65);
    let err = generate(&engine, &req, CancellationToken::new()).await.unwrap_err();
    assert!(!err.to_string().contains("PRIVATE-CANARY"));
    assert_eq!(count(&e.state), 0);
    let req = request("PRIVATE-CANARY", 8);
    for mode in [Mode::Reject, Mode::Oversize, Mode::WrongModel, Mode::BadUsage, Mode::BigPrompt] {
        e.state.data.lock().unwrap().mode = mode;
        let err = generate(&engine, &req, CancellationToken::new()).await.unwrap_err();
        assert!(!err.to_string().contains("PRIVATE-CANARY"), "{err}");
        assert!(!format!("{err:?}").contains("PRIVATE-CANARY"));
    }
    assert!(!format!("{req:?}").contains("PRIVATE-CANARY"));
    assert!(!format!("{engine:?}").contains("PRIVATE-CANARY"));
}

#[tokio::test]
async fn cancellation_and_abandonment_restart_before_next_request() {
    let e = env().await;
    let engine = Llama::connect(e.cfg.clone()).await.unwrap();
    e.state.data.lock().unwrap().mode = Mode::Hang;
    let req = request("PRIVATE-CANARY cancel", 8);
    let cancel = CancellationToken::new();
    let previous = count(&e.state);
    let canceller = async {
        eventually(|| count(&e.state) > previous).await;
        cancel.cancel();
    };
    let (result, ()) = tokio::join!(generate(&engine, &req, cancel.clone()), canceller);
    assert!(result.unwrap_err().is_cancelled());
    let first_generation = e.state.data.lock().unwrap().requests[0].0;
    e.state.data.lock().unwrap().mode = Mode::Complete;
    generate(&engine, &request("second", 8), CancellationToken::new()).await.unwrap();
    let second_generation = e.state.data.lock().unwrap().requests[1].0;
    assert!(second_generation > first_generation);

    e.state.data.lock().unwrap().mode = Mode::Hang;
    let previous = count(&e.state);
    let req = request("PRIVATE-CANARY abandoned", 8);
    // Long enough for the restart after "second" (it runs after that result)
    // to finish, so the abandoned request reaches the server.
    let dropped = tokio::time::timeout(Duration::from_millis(1500), generate(&engine, &req, CancellationToken::new())).await;
    assert!(dropped.is_err());
    assert!(count(&e.state) > previous);
    e.state.data.lock().unwrap().mode = Mode::Complete;
    generate(&engine, &request("fourth", 8), CancellationToken::new()).await.unwrap();
    let data = e.state.data.lock().unwrap();
    let abandoned_generation = data.requests[2].0;
    let fourth_generation = data.requests[3].0;
    assert!(fourth_generation > abandoned_generation);
}

#[tokio::test]
async fn result_returns_before_the_restart_and_the_next_job_waits() {
    let e = env().await;
    let engine = Llama::connect(e.cfg.clone()).await.unwrap();
    // The new process takes 1.5 s to come up after each restart.
    e.state.restart_ms.store(1500, Ordering::SeqCst);
    let before = e.state.generation.load(Ordering::SeqCst);
    let t = std::time::Instant::now();
    generate(&engine, &request("first", 8), CancellationToken::new()).await.unwrap();
    assert!(t.elapsed() < Duration::from_millis(1000), "the result waited for the restart: {:?}", t.elapsed());
    // The restart was asked for: the supervisor took the request.
    eventually(|| !e.cfg.recycle.as_ref().unwrap().join("restart").exists()).await;
    let t = std::time::Instant::now();
    generate(&engine, &request("second", 8), CancellationToken::new()).await.unwrap();
    assert!(t.elapsed() >= Duration::from_millis(500), "the second job did not wait for the new process: {:?}", t.elapsed());
    let data = e.state.data.lock().unwrap();
    assert_eq!(data.requests[0].0, before);
    assert!(data.requests[1].0 > data.requests[0].0, "the second job ran in the first job's process");
}

/// `nodeos/text/engine-contract.json`: the one owner of what the agent may
/// send llama-server.
const CONTRACT: &str = include_str!("../../../../nodeos/text/engine-contract.json");

#[tokio::test]
async fn every_request_is_the_contracts_fixed_request() {
    let contract: Value = serde_json::from_str(CONTRACT).unwrap();
    let e = env().await;
    let mut cfg = e.cfg.clone();
    cfg.warmup = true;
    let engine = Llama::connect(cfg).await.unwrap();
    for (i, prompt) in ["first", "second"].iter().enumerate() {
        let mut req = request(prompt, 8);
        req.seed = i as i64 + 7;
        generate(&engine, &req, CancellationToken::new()).await.unwrap();
    }
    // The warm-up after "second" runs after its result; let it finish first.
    eventually(|| count(&e.state) == 5).await;
    e.state.data.lock().unwrap().mode = Mode::Hang;
    let cancel = CancellationToken::new();
    let previous = count(&e.state);
    let canceller = async {
        eventually(|| count(&e.state) > previous).await;
        cancel.cancel();
    };
    let third = request("third", 8);
    let (result, ()) = tokio::join!(generate(&engine, &third, cancel.clone()), canceller);
    assert!(result.unwrap_err().is_cancelled());
    e.state.data.lock().unwrap().mode = Mode::Complete;
    generate(&engine, &request("fourth", 8), CancellationToken::new()).await.unwrap();
    eventually(|| count(&e.state) >= 9).await;

    let routes: Vec<(String, String)> = contract["routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["method"].as_str().unwrap().to_owned(), r["path"].as_str().unwrap().to_owned()))
        .collect();
    let content_type = contract["request"]["content_type"].as_str().unwrap();
    let fields: Vec<&str> = contract["request"]["fields"].as_array().unwrap().iter().map(|f| f.as_str().unwrap()).collect();
    let fixed = contract["request"]["fixed"].as_object().unwrap();
    let data = e.state.data.lock().unwrap();
    assert!(!data.routes.is_empty());
    for (method, path, ct) in &data.routes {
        assert!(routes.contains(&(method.clone(), path.clone())), "{method} {path} is not a contract route");
        if method == "POST" {
            assert_eq!(ct.as_deref(), Some(content_type));
        }
    }
    assert!(data.requests.len() >= 9, "{}", data.requests.len());
    for (_, body) in &data.requests {
        let body = body.as_object().unwrap();
        let mut keys: Vec<&str> = body.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut want = fields.clone();
        want.sort_unstable();
        assert_eq!(keys, want, "{body:?}");
        for (key, value) in fixed {
            assert_eq!(&body[key], value, "{key}");
        }
        assert_eq!(body["model"], MODEL);
    }
}

/// The generation each consumer request (not a warm-up) ran in, in order.
fn generations(state: &MockState) -> Vec<u64> {
    state.data.lock().unwrap().requests.iter().filter(|(_, b)| b["prompt"] != "warmup").map(|(g, _)| *g).collect()
}

async fn warm_engine(e: &Env, jobs: u32, age: Duration) -> Llama {
    let mut cfg = e.cfg.clone();
    (cfg.recycle_jobs, cfg.recycle_age) = (jobs, age);
    Llama::connect(cfg).await.unwrap()
}

async fn ok(engine: &Llama, prompt: &str) {
    generate(engine, &request(prompt, 8), CancellationToken::new()).await.unwrap();
}

#[tokio::test]
async fn a_warm_process_serves_its_budget_then_restarts() {
    let e = env().await;
    let engine = warm_engine(&e, 3, Duration::from_secs(600)).await;
    for prompt in ["one", "two", "three", "four"] {
        ok(&engine, prompt).await;
    }
    let g = generations(&e.state);
    assert_eq!((g[0], g[1], g[2]), (g[0], g[0], g[0]), "{g:?}");
    assert!(g[3] > g[2], "job 4 ran in the process that served 3 jobs: {g:?}");
    let facts = engine.engine_facts().unwrap();
    assert_eq!((facts.restarts.start, facts.restarts.jobs), (1, 1));
    assert_eq!(facts.jobs_in_generation, 1);
    assert_eq!(facts.generation, Some(g[3]));

    // Budget 1 (every image but the kiosk's): a new process for every job.
    let e = env().await;
    let engine = warm_engine(&e, 1, Duration::from_secs(600)).await;
    for prompt in ["a", "b", "c"] {
        ok(&engine, prompt).await;
    }
    let g = generations(&e.state);
    assert!(g[0] < g[1] && g[1] < g[2], "{g:?}");
}

#[tokio::test]
async fn every_error_and_reuse_report_restarts_a_warm_process() {
    let e = env().await;
    let engine = warm_engine(&e, 16, Duration::from_secs(600)).await;
    let req = request("PRIVATE-CANARY", 8);
    for mode in [Mode::Reject, Mode::Oversize, Mode::WrongModel, Mode::BadUsage, Mode::BigPrompt, Mode::Cached, Mode::NoReuseFields] {
        ok(&engine, "before").await;
        e.state.data.lock().unwrap().mode = mode;
        let result = generate(&engine, &req, CancellationToken::new()).await;
        // A reuse report or a missing one still returns the answer.
        assert_eq!(result.is_ok(), matches!(mode, Mode::Cached | Mode::NoReuseFields));
        e.state.data.lock().unwrap().mode = Mode::Complete;
        ok(&engine, "after").await;
        let g = generations(&e.state);
        let n = g.len();
        assert_eq!(g[n - 3], g[n - 2], "the job before and the failing job share a process");
        assert!(g[n - 1] > g[n - 2], "the job after a failure ran in the failing job's process: {g:?}");
    }
    assert_eq!(engine.engine_facts().unwrap().restarts.error, 7);
}

#[tokio::test]
async fn cancel_and_abandonment_restart_a_warm_process() {
    let e = env().await;
    let engine = warm_engine(&e, 16, Duration::from_secs(600)).await;
    ok(&engine, "warm").await;
    e.state.data.lock().unwrap().mode = Mode::Hang;
    let cancel = CancellationToken::new();
    let previous = count(&e.state);
    let canceller = async {
        eventually(|| count(&e.state) > previous).await;
        cancel.cancel();
    };
    let cancelled = request("PRIVATE-CANARY cancel", 8);
    let (result, ()) = tokio::join!(generate(&engine, &cancelled, cancel.clone()), canceller);
    assert!(result.unwrap_err().is_cancelled());
    e.state.data.lock().unwrap().mode = Mode::Complete;
    ok(&engine, "next").await;
    e.state.data.lock().unwrap().mode = Mode::Hang;
    let dropped = tokio::time::timeout(
        Duration::from_millis(1500),
        generate(&engine, &request("PRIVATE-CANARY abandoned", 8), CancellationToken::new()),
    )
    .await;
    assert!(dropped.is_err());
    e.state.data.lock().unwrap().mode = Mode::Complete;
    ok(&engine, "last").await;
    let g = generations(&e.state);
    assert_eq!(g[0], g[1], "{g:?}");
    assert!(g[2] > g[1] && g[3] == g[2] && g[4] > g[3], "{g:?}");
    assert_eq!(engine.engine_facts().unwrap().restarts.cancel, 2);
}

#[tokio::test]
async fn a_job_past_its_deadline_restarts() {
    let e = env().await;
    let engine = warm_engine(&e, 16, Duration::from_secs(600)).await;
    // The deadline is 30 s plus 100 ms per allowed token; the hang lasts 60 s.
    e.state.data.lock().unwrap().mode = Mode::Hang;
    let t = std::time::Instant::now();
    let err = generate(&engine, &request("PRIVATE-CANARY slow", 1), CancellationToken::new()).await.unwrap_err();
    assert!(err.to_string().contains("deadline"), "{err}");
    assert!(t.elapsed() < Duration::from_secs(40), "{:?}", t.elapsed());
    e.state.data.lock().unwrap().mode = Mode::Complete;
    ok(&engine, "after").await;
    let g = generations(&e.state);
    assert!(g[1] > g[0], "{g:?}");
    assert_eq!(engine.engine_facts().unwrap().restarts.timeout, 1);
}

#[tokio::test]
async fn an_old_process_is_restarted_idle_and_never_serves_past_its_age() {
    let e = env().await;
    let engine = warm_engine(&e, 16, Duration::from_millis(400)).await;
    ok(&engine, "first").await;
    // Idle past the age: the timer restarts it without a job.
    let first = generations(&e.state)[0];
    eventually(|| e.state.generation.load(Ordering::SeqCst) > first).await;
    eventually(|| engine.engine_facts().unwrap().restarts.age == 1).await;
    // A process that has served no job holds no job data: no age restart.
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(engine.engine_facts().unwrap().restarts.age, 1);
    ok(&engine, "second").await;
    let g = generations(&e.state);
    assert!(g[1] > g[0], "{g:?}");
    // Jobs back to back: a process that reaches its age is restarted
    // between them, so no job runs in a process older than the age.
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_millis(1500) {
        ok(&engine, "loop").await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let distinct: std::collections::BTreeSet<u64> = generations(&e.state).into_iter().collect();
    assert!(distinct.len() >= 4, "{distinct:?}");
    assert!(engine.engine_facts().unwrap().restarts.age >= 3);
}

#[tokio::test]
async fn a_failed_health_check_restarts_and_an_unasked_generation_counts_as_fresh() {
    let e = env().await;
    let engine = warm_engine(&e, 16, Duration::from_secs(600)).await;
    ok(&engine, "one").await;
    e.state.health_fails.store(true, Ordering::SeqCst);
    ok(&engine, "two").await;
    // The supervisor starts another process on its own (the old one ended):
    // it has served no job, so it counts as a fresh process.
    let now = e.state.generation.fetch_add(1, Ordering::SeqCst) + 1;
    std::fs::write(e.cfg.recycle.as_ref().unwrap().join("engine.gen"), format!("{now} {}\n", now + 100)).unwrap();
    ok(&engine, "three").await;
    ok(&engine, "four").await;
    let g = generations(&e.state);
    assert!(g[1] > g[0] && g[2] == now && g[3] == now, "{g:?}");
    assert_eq!(engine.engine_facts().unwrap().jobs_in_generation, 2);
    let facts = engine.engine_facts().unwrap();
    assert_eq!((facts.restarts.health, facts.restarts.crash), (1, 1), "{facts:?}");
    assert_eq!(facts.unit, contract_unit().as_str());
}

#[tokio::test]
async fn one_warm_up_per_restart() {
    let e = env().await;
    let mut cfg = e.cfg.clone();
    (cfg.recycle_jobs, cfg.warmup) = (3, true);
    let engine = Llama::connect(cfg).await.unwrap();
    for prompt in ["one", "two", "three"] {
        ok(&engine, prompt).await;
    }
    eventually(|| count(&e.state) == 5).await;
    let data = e.state.data.lock().unwrap();
    let prompts: Vec<&str> = data.requests.iter().map(|(_, b)| b["prompt"].as_str().unwrap()).collect();
    assert_eq!(prompts, ["warmup", "one", "two", "three", "warmup"]);
    assert!(data.requests[4].0 > data.requests[3].0);
}

fn contract_unit() -> String {
    serde_json::from_str::<Value>(CONTRACT).unwrap()["unit"].as_str().unwrap().to_owned()
}

#[test]
fn the_deadline_and_the_budget_ranges_are_the_contracts() {
    let contract: Value = serde_json::from_str(CONTRACT).unwrap();
    assert_eq!(contract["job_deadline"], json!({"base_ms": 30000, "per_token_ms": 100}));
    assert_eq!(db_engine::MAX_RECYCLE_JOBS, 64);
    assert_eq!(db_engine::MAX_RECYCLE_AGE, Duration::from_secs(3600));
    for kind in ["default", "kiosk"] {
        let jobs = contract["budget"][kind]["jobs"].as_u64().unwrap();
        assert!((1..=u64::from(db_engine::MAX_RECYCLE_JOBS)).contains(&jobs));
    }
}
