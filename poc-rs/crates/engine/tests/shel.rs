//! The shel adapter (lead side of the DeepSeek V4.1 pair) against a bounded
//! loopback mock of rank 0's HTTP API and the real supervisor marker
//! protocol. No GPU, no pair and no model files are needed.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use db_engine::{Engine, SHEL_ENGINE, Shel, ShelConfig, shel_release};
use db_wire::JobRequest;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const MODEL: &str = "test-deepseek-model";
const WORKFLOW_ID: &str = "shel-text-greedy-v1";
/// The approved workflow file, the one the pair image installs.
const WORKFLOW: &str = include_str!("../workflows/shel-text-greedy-v1.json");
const SHA_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SHA_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";

#[derive(Clone, Copy, Debug)]
enum Mode {
    Complete,
    Reject,
    EarlyLength,
    FullLength,
    Cached,
    NoFinish,
    WrongModel,
    Hang,
}

struct MockState {
    generation: AtomicU64,
    /// The supervisor takes restart requests while this is set.
    restarts: AtomicBool,
    data: Mutex<MockData>,
}

struct MockData {
    mode: Mode,
    requests: Vec<(u64, Value)>,
}

async fn health() -> Json<Value> {
    Json(json!({"status":"ok"}))
}

fn answer(text: &str, finish: &str, completion: i64, cached: i64, model: &str) -> Json<Value> {
    Json(json!({
        "id": "cmpl-1", "object": "text_completion", "created": 1, "model": model,
        "choices": [{"index": 0, "text": text, "logprobs": null, "finish_reason": finish}],
        "usage": {"prompt_tokens": 5, "completion_tokens": completion, "total_tokens": 5 + completion,
                  "prompt_tokens_details": {"cached_tokens": cached}},
        "strix": {"engine": "mock"}
    }))
}

async fn complete(State(state): State<Arc<MockState>>, Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    let mode = {
        let mut data = state.data.lock().unwrap();
        data.requests.push((state.generation.load(Ordering::SeqCst), body.clone()));
        data.mode
    };
    let max = body["max_tokens"].as_i64().unwrap_or_default();
    match mode {
        Mode::Complete => (StatusCode::OK, answer("hello", "stop", max.min(2), 0, MODEL)),
        Mode::Reject => (StatusCode::BAD_REQUEST, Json(json!({"error": {"message": "PRIVATE-CANARY escaped by server"}}))),
        Mode::EarlyLength => (StatusCode::OK, answer("PRIVATE-CANARY cut", "length", max - 1, 0, MODEL)),
        Mode::FullLength => (StatusCode::OK, answer("full", "length", max, 0, MODEL)),
        Mode::Cached => (StatusCode::OK, answer("PRIVATE-CANARY cached", "stop", 1, 3, MODEL)),
        Mode::NoFinish => (
            StatusCode::OK,
            Json(json!({"model": MODEL, "choices": [{"text": "PRIVATE-CANARY"}], "usage": {"prompt_tokens": 5, "completion_tokens": 1}})),
        ),
        Mode::WrongModel => (StatusCode::OK, answer("PRIVATE-CANARY", "stop", 1, 0, "deepseek-v4.1-flash")),
        Mode::Hang => {
            tokio::time::sleep(Duration::from_secs(60)).await;
            (StatusCode::OK, answer("late", "stop", 1, 0, MODEL))
        }
    }
}

struct Env {
    _tmp: tempfile::TempDir,
    cfg: ShelConfig,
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

fn manifest(files: &Value) -> String {
    json!({"v": 1, "name": "testset", "provenance": {"note": "test"}, "files": files}).to_string()
}

fn small_files() -> Value {
    json!([
        {"path": "model-Q2.gguf", "bytes": 365_713_686_528_u64, "sha256": SHA_A},
        {"path": "aux/vocab/core16k.bin", "bytes": 65536, "sha256": SHA_B}
    ])
}

async fn env() -> Env {
    db_tls::install_default_provider();
    let tmp = tempfile::tempdir().unwrap();
    let models_manifest = tmp.path().join("models.json");
    let workflow_path = tmp.path().join("workflow.json");
    std::fs::write(&models_manifest, manifest(&small_files())).unwrap();
    std::fs::write(&workflow_path, WORKFLOW).unwrap();
    let recycle = tmp.path().join("control");
    std::fs::create_dir(&recycle).unwrap();
    std::fs::write(recycle.join("engine.gen"), "1 101\n").unwrap();
    let state = Arc::new(MockState {
        generation: AtomicU64::new(1),
        restarts: AtomicBool::new(true),
        data: Mutex::new(MockData { mode: Mode::Complete, requests: Vec::new() }),
    });
    let router = Router::new().route("/health", get(health)).route("/v1/completions", post(complete)).with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let supervisor_state = state.clone();
    let control = recycle.clone();
    let supervisor = tokio::spawn(async move {
        loop {
            if supervisor_state.restarts.load(Ordering::SeqCst) && control.join("restart").exists() {
                std::fs::remove_file(control.join("restart")).unwrap();
                let next = supervisor_state.generation.fetch_add(1, Ordering::SeqCst) + 1;
                std::fs::write(control.join("engine.gen"), format!("{next} {}\n", next + 100)).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    let cfg = ShelConfig {
        url,
        model_id: MODEL.to_owned(),
        models_manifest,
        workflow_path,
        max_tokens: 64,
        recycle,
        restart_timeout: Duration::from_secs(5),
    };
    Env { _tmp: tmp, cfg, state, server, supervisor }
}

fn request(prompt: &str, max_tokens: i64) -> JobRequest {
    let mut req = JobRequest::default();
    req.v = 1;
    req.job_id = "job-1".to_owned();
    req.model = MODEL.to_owned();
    req.workflow = WORKFLOW_ID.to_owned();
    req.prompt = prompt.to_owned();
    req.max_tokens = max_tokens;
    req
}

async fn generate(engine: &Shel, req: &JobRequest, cancel: CancellationToken) -> Result<db_engine::Output, db_engine::EngineError> {
    engine.generate(req, &|_, _| {}, cancel).await
}

fn count(state: &MockState) -> usize {
    state.data.lock().unwrap().requests.len()
}

fn generation(state: &MockState) -> u64 {
    state.generation.load(Ordering::SeqCst)
}

fn set_mode(state: &MockState, mode: Mode) {
    state.data.lock().unwrap().mode = mode;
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

/// Connects (which does not wait for the engine) and waits until the
/// supervisor has started the fresh process that connect asked for, so the
/// first job finds it serving.
async fn connect(e: &Env, cfg: ShelConfig) -> Shel {
    let before = generation(&e.state);
    let engine = Shel::connect(cfg).await.unwrap();
    let control = e.cfg.recycle.clone();
    eventually(|| {
        let now = generation(&e.state);
        now > before
            && !control.join("restart").exists()
            && std::fs::read_to_string(control.join("engine.gen")).is_ok_and(|t| t == format!("{now} {}\n", now + 100))
    })
    .await;
    engine
}

#[tokio::test]
async fn request_body_matches_shel_api_greedy_and_bounded() {
    let e = env().await;
    let engine = connect(&e, e.cfg.clone()).await;
    assert_eq!(engine.name(), SHEL_ENGINE);
    let caps = engine.caps();
    assert_eq!((caps[0].id.as_str(), caps[0].kind.as_str(), caps[0].max_tokens), (MODEL, "text", 64));
    assert_eq!(caps[0].workflows, [WORKFLOW_ID]);
    let out = generate(&engine, &request("<BOS>PRIVATE-CANARY", 8), CancellationToken::new()).await.unwrap();
    assert_eq!(&*out.data, b"hello");
    assert_eq!(out.mime, "text/plain; charset=utf-8");
    assert_eq!((out.units.prompt_tokens, out.units.completion_tokens), (5, 2));
    {
        let data = e.state.data.lock().unwrap();
        assert_eq!(data.requests.len(), 1);
        // shel 697e0a929634 /v1/completions: greedy, bounded, no stream,
        // nothing stored in a prefix or state cache; the prompt unchanged.
        assert_eq!(
            data.requests[0].1,
            json!({
                "model": MODEL, "prompt": "<BOS>PRIVATE-CANARY", "max_tokens": 8,
                "temperature": 0, "stream": false, "state_cache": {"retain": false}
            })
        );
    }
    // max_tokens above the configured bound, another workflow or an image
    // field never reach the engine.
    let mut wrong_workflow = request("x", 8);
    wrong_workflow.workflow = "llama-text-greedy-v1".to_owned();
    let mut image = request("x", 8);
    image.width = 512;
    for req in [request("PRIVATE-CANARY", 65), request("x", 0), wrong_workflow, image] {
        let err = generate(&engine, &req, CancellationToken::new()).await.unwrap_err();
        assert!(!err.to_string().contains("PRIVATE-CANARY"));
    }
    assert_eq!(count(&e.state), 1);
}

#[tokio::test]
async fn every_job_that_reached_the_engine_is_followed_by_a_restart() {
    let e = env().await;
    let engine = connect(&e, e.cfg.clone()).await;
    let mut last = generation(&e.state);
    for mode in [Mode::Complete, Mode::Reject, Mode::EarlyLength, Mode::Cached, Mode::Complete] {
        set_mode(&e.state, mode);
        let before = count(&e.state);
        let result = generate(&engine, &request("PRIVATE-CANARY", 8), CancellationToken::new()).await;
        assert_eq!(result.is_ok(), matches!(mode, Mode::Complete), "{mode:?}");
        assert_eq!(count(&e.state), before + 1);
        let served_in = e.state.data.lock().unwrap().requests[before].0;
        assert_eq!(served_in, last, "{mode:?} ran in the process confirmed after the previous job");
        // The result came back only after a fresh process was confirmed.
        assert!(generation(&e.state) > served_in, "{mode:?}");
        last = generation(&e.state);
    }
    // A request refused before the engine needs no restart.
    generate(&engine, &request("x", 65), CancellationToken::new()).await.unwrap_err();
    assert_eq!(generation(&e.state), last);
}

#[tokio::test]
async fn unconfirmed_restart_makes_the_engine_unavailable() {
    let e = env().await;
    let mut cfg = e.cfg.clone();
    cfg.restart_timeout = Duration::from_millis(300);
    let engine = connect(&e, cfg).await;
    e.state.restarts.store(false, Ordering::SeqCst);
    let first = generate(&engine, &request("PRIVATE-CANARY", 8), CancellationToken::new()).await.unwrap_err();
    assert!(first.is_unavailable(), "{first}");
    assert_eq!(count(&e.state), 1);
    let second = generate(&engine, &request("second", 8), CancellationToken::new()).await.unwrap_err();
    assert!(second.is_unavailable(), "{second}");
    assert_eq!(count(&e.state), 1, "a job never runs in the process that saw the previous prompt");
    e.state.restarts.store(true, Ordering::SeqCst);
    generate(&engine, &request("third", 8), CancellationToken::new()).await.unwrap();
    let data = e.state.data.lock().unwrap();
    assert!(data.requests[1].0 > data.requests[0].0);
}

#[tokio::test]
async fn incomplete_or_cached_answers_are_refused_without_echo() {
    let e = env().await;
    let engine = connect(&e, e.cfg.clone()).await;
    for mode in [Mode::EarlyLength, Mode::Cached, Mode::NoFinish, Mode::WrongModel, Mode::Reject] {
        set_mode(&e.state, mode);
        let err = generate(&engine, &request("PRIVATE-CANARY", 8), CancellationToken::new()).await.unwrap_err();
        assert!(!err.to_string().contains("PRIVATE-CANARY"), "{mode:?}: {err}");
        assert!(!err.is_unavailable() && !err.is_cancelled(), "{mode:?}: {err}");
    }
    set_mode(&e.state, Mode::FullLength);
    let out = generate(&engine, &request("x", 8), CancellationToken::new()).await.unwrap();
    assert_eq!(out.units.completion_tokens, 8);
}

#[tokio::test]
async fn cancellation_restarts_before_the_next_request() {
    let e = env().await;
    let engine = connect(&e, e.cfg.clone()).await;
    set_mode(&e.state, Mode::Hang);
    let cancel = CancellationToken::new();
    let canceller = async {
        eventually(|| count(&e.state) > 0).await;
        cancel.cancel();
    };
    let (result, ()) = tokio::join!(generate(&engine, &request("PRIVATE-CANARY", 8), cancel.clone()), canceller);
    assert!(result.unwrap_err().is_cancelled());
    set_mode(&e.state, Mode::Complete);
    generate(&engine, &request("next", 8), CancellationToken::new()).await.unwrap();
    let data = e.state.data.lock().unwrap();
    assert!(data.requests[1].0 > data.requests[0].0);
}

#[tokio::test]
async fn connects_without_a_running_engine_and_jobs_are_unavailable_until_it_serves() {
    let e = env().await;
    let control = e.cfg.recycle.clone();
    std::fs::remove_file(control.join("engine.gen")).unwrap();
    // No engine.gen (the pair has not formed): connect needs no engine,
    // asks for no restart, and reports the manifest's models.
    let engine = Shel::connect(e.cfg.clone()).await.unwrap();
    assert!(!control.join("restart").exists());
    let models = engine.models();
    assert_eq!((models[0].id.as_str(), models[0].files.len()), (MODEL, 2));
    let started = std::time::Instant::now();
    let err = generate(&engine, &request("PRIVATE-CANARY", 8), CancellationToken::new()).await.unwrap_err();
    assert!(err.is_unavailable(), "{err}");
    assert!(started.elapsed() < Duration::from_secs(2), "no wait for the engine (restart timeout is 5 s)");
    assert_eq!(count(&e.state), 0);
    assert!(!control.join("restart").exists(), "nothing reached the engine, so nothing to restart");
    // The supervisor starts the first engine process: the next job runs in
    // it, and a restart follows it.
    std::fs::write(control.join("engine.gen"), "1 101\n").unwrap();
    generate(&engine, &request("first", 8), CancellationToken::new()).await.unwrap();
    assert_eq!(count(&e.state), 1);
    assert!(generation(&e.state) > 1);
}

#[tokio::test]
async fn release_artifacts_equal_the_reported_models() {
    let e = env().await;
    let (workflows, models) = shel_release(MODEL, &e.cfg.models_manifest, &e.cfg.workflow_path).unwrap();
    assert_eq!(workflows.len(), 1);
    assert_eq!(workflows[0].name, WORKFLOW_ID);
    assert_eq!(workflows[0].sha256, hex::encode(Sha256::digest(WORKFLOW)));
    assert_eq!(workflows[0].bytes, WORKFLOW.len() as i64);
    assert_eq!((models.len(), models[0].id.as_str(), models[0].kind.as_str()), (1, MODEL, "text"));
    let files = models[0].files.clone().unwrap();
    let listed: Vec<(&str, &str, i64)> = files.iter().map(|f| (f.name.as_str(), f.sha256.as_str(), f.bytes)).collect();
    assert_eq!(listed, [("model-Q2.gguf", SHA_A, 365_713_686_528), ("aux/vocab/core16k.bin", SHA_B, 65536)]);
    let engine = connect(&e, e.cfg.clone()).await;
    assert_eq!(engine.workflows(), workflows);
    let reported = engine.models();
    assert_eq!((reported.len(), reported[0].id.as_str()), (1, MODEL));
    assert_eq!(reported[0].files, files);
}

#[test]
fn the_pair_models_manifest_is_read_as_listed() {
    // The manifest of the DeepSeek V4.1 pair that the image build stages.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../nodeos/text/pair/deepseek41-models.json");
    let tmp = tempfile::tempdir().unwrap();
    let workflow = tmp.path().join("workflow.json");
    std::fs::write(&workflow, WORKFLOW).unwrap();
    let (_, models) = shel_release("deepseek-v4.1-flash-1017-q2", &path, &workflow).unwrap();
    let raw: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let rows = raw["files"].as_array().unwrap();
    let files = models[0].files.as_ref().unwrap();
    assert_eq!(files.len(), rows.len());
    for (file, row) in files.iter().zip(rows) {
        assert_eq!((file.name.as_str(), file.sha256.as_str()), (row["path"].as_str().unwrap(), row["sha256"].as_str().unwrap()));
        assert_eq!(file.bytes, row["bytes"].as_i64().unwrap());
    }
}

#[tokio::test]
async fn a_manifest_with_a_bad_row_or_shape_is_refused() {
    let e = env().await;
    let good = json!({"path": "ok.bin", "bytes": 1, "sha256": SHA_A});
    let bad_rows = [
        json!({"path": "ok.bin", "bytes": 1, "sha256": SHA_B}),
        json!({"path": "b.bin", "bytes": 1, "sha256": SHA_A.to_uppercase()}),
        json!({"path": "b.bin", "bytes": 1, "sha256": "11"}),
        json!({"path": "b.bin", "bytes": -1, "sha256": SHA_A}),
        json!({"path": "b.bin", "bytes": 1.5, "sha256": SHA_A}),
        json!({"path": "b.bin", "bytes": 1_u64 << 51, "sha256": SHA_A}),
        json!({"path": "", "bytes": 1, "sha256": SHA_A}),
        json!({"path": "b.bin", "sha256": SHA_A}),
        json!({"path": "b.bin", "bytes": 1, "sha256": SHA_A, "mode": "0644"}),
    ];
    for row in bad_rows {
        std::fs::write(&e.cfg.models_manifest, manifest(&json!([good, row]))).unwrap();
        assert!(shel_release(MODEL, &e.cfg.models_manifest, &e.cfg.workflow_path).is_err(), "{row}");
        assert!(Shel::connect(e.cfg.clone()).await.is_err(), "{row}");
    }
    let bad_shapes = [
        json!({"v": 2, "name": "s", "files": [good]}),
        json!({"v": 1, "name": "", "files": [good]}),
        json!({"v": 1, "name": "s", "files": []}),
        json!({"v": 1, "name": "s", "files": [good], "extra": 1}),
        json!({"v": 1, "name": "s", "files": [good], "provenance": "text"}),
        json!({"v": 1, "files": [good]}),
    ];
    for shape in bad_shapes {
        std::fs::write(&e.cfg.models_manifest, shape.to_string()).unwrap();
        assert!(shel_release(MODEL, &e.cfg.models_manifest, &e.cfg.workflow_path).is_err(), "{shape}");
    }
    std::fs::write(&e.cfg.models_manifest, manifest(&json!([good]))).unwrap();
    assert!(shel_release(MODEL, &e.cfg.models_manifest, &e.cfg.workflow_path).is_ok());
    assert_eq!(count(&e.state), 0);
}

#[tokio::test]
async fn configuration_and_workflow_are_checked_before_serving() {
    let e = env().await;
    let mut cfg = e.cfg.clone();
    cfg.restart_timeout = Duration::ZERO;
    assert!(Shel::connect(cfg).await.unwrap_err().to_string().contains("restart timeout is required"));
    let mut cfg = e.cfg.clone();
    cfg.url = "http://example.com:8080".to_owned();
    assert!(Shel::connect(cfg).await.unwrap_err().to_string().contains("loopback"));
    let mut cfg = e.cfg.clone();
    cfg.max_tokens = 1025;
    assert!(Shel::connect(cfg).await.is_err());
    // The workflow states the BOS contract (the engine adds none) and no
    // state cache; any other value, field or ID is refused.
    for bad in [
        WORKFLOW.replace(r#""engine_adds_bos":false"#, r#""engine_adds_bos":true"#),
        WORKFLOW.replace(r#""state_cache_retain":false"#, r#""state_cache_retain":true"#),
        WORKFLOW.replace(r#""temperature":0"#, r#""temperature":0.7"#),
        WORKFLOW.replace(WORKFLOW_ID, "llama-text-greedy-v1"),
        WORKFLOW.replace(r#","engine_adds_bos":false"#, ""),
        WORKFLOW.replace(r#""v":1"#, r#""v":1,"cache_prompt":false"#),
    ] {
        assert_ne!(bad, WORKFLOW);
        std::fs::write(&e.cfg.workflow_path, &bad).unwrap();
        assert!(shel_release(MODEL, &e.cfg.models_manifest, &e.cfg.workflow_path).is_err(), "{bad}");
        assert!(Shel::connect(e.cfg.clone()).await.is_err(), "{bad}");
    }
    assert_eq!(count(&e.state), 0);
}
