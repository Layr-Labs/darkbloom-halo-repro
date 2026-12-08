//! The live booth feed: `GET /v1/live` (the snapshot), the page at `/live`
//! (static files from `-live-assets`), provider telemetry and the optional
//! push of the snapshot to providers. Display data only: nothing here
//! changes admission, routing or billing.

use crate::{Job, Outgoing, Server, State};
use axum::body::Body;
use axum::extract::{Path as UrlPath, State as AxState};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use db_gojson::GoTime;
use db_wire as wire;
use sha2::{Digest as _, Sha256};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

/// Finished jobs kept in a snapshot (newest first).
pub(crate) const FINISHED_JOBS: usize = 64;
/// Telemetry older than this is shown as absent.
const GPU_FRESH_MS: i64 = 10_000;
/// How often the snapshot goes to providers with `-live-to-providers`.
const PUSH_INTERVAL: Duration = Duration::from_secs(1);
const NOT_CONFIGURED: &str = "live page not configured: start dbcoord with -live-assets DIR\n";
const SCREENS_OFF: &str = "live screens not enabled: start dbcoord with -live-screens (display proof only)\n";
/// Screen captures kept per provider with `-live-screens` (the oldest go first).
pub(crate) const SCREENS_KEPT: usize = 120;

/// One provider's kept screen captures (display proof only).
#[derive(Debug, Default)]
pub(crate) struct Screens {
    next: u64,
    frames: std::collections::VecDeque<(wire::LiveScreen, axum::body::Bytes)>,
}

fn ms(t: &GoTime) -> i64 {
    t.datetime().timestamp_millis()
}

/// A short, stable label for a device. The device identity itself can be a
/// chip identifier, so only its kind and a digest prefix are shown.
fn device_label(device_id: &str) -> String {
    let kind = device_id.split(':').next().unwrap_or_default();
    let digest = hex::encode(Sha256::digest(device_id.as_bytes()));
    format!("{kind}-{}", digest.get(..8).unwrap_or_default())
}

/// Parses a provider's telemetry frame and drops values out of range. A
/// frame that does not parse gives `None`.
/// Whether `v` is a systemd state word (`exit-code`, `auto-restart`, ...):
/// the kiosk diagnostics carry systemd's enum values only, never free text.
fn systemd_word(v: &str) -> bool {
    (1..=32).contains(&v.len())
        && v.starts_with(|c: char| c.is_ascii_lowercase())
        && v.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub(crate) fn sane_telemetry(data: &[u8]) -> Option<wire::Telemetry> {
    let mut t: wire::Telemetry = db_gojson::from_slice(data).ok()?;
    t.gpu_busy_pct = t.gpu_busy_pct.filter(|v| (0..=100).contains(v));
    t.mem_used_bytes = t.mem_used_bytes.filter(|v| *v >= 0);
    t.mem_total_bytes = t.mem_total_bytes.filter(|v| *v >= 0);
    t.kiosk_restarts = t.kiosk_restarts.filter(|v| *v >= 0);
    t.kiosk_exit_status = t.kiosk_exit_status.filter(|v| (0..=255).contains(v));
    for word in [&mut t.kiosk_result, &mut t.kiosk_exit_code, &mut t.kiosk_substate] {
        *word = word.take().filter(|v| systemd_word(v));
    }
    t.display_node = t.display_node.filter(|v| wire::drm_node_name(v));
    t.display_state = t.display_state.filter(|v| wire::DISPLAY_STATES.contains(&v.as_str()));
    t.feed_writes = t.feed_writes.filter(|v| *v >= 0);
    t.feed_write_error = t.feed_write_error.map(|e| wire::short_text(&e, wire::FEED_ERROR_MAX));
    // Kiosk-written text: the same bound and filter the agent applies.
    t.kiosk_stderr_tail = t.kiosk_stderr_tail.map(|s| wire::kiosk_stderr_tail(s.as_bytes()));
    // Engine facts: counts only, kept in the provider state and never copied
    // into the live snapshot (restart causes would show which job failed).
    t.engine = t.engine.filter(|e| {
        let r = e.restarts;
        [e.jobs_in_generation, r.start, r.error, r.cancel, r.timeout, r.health, r.jobs, r.age, r.crash].iter().all(|v| *v >= 0)
            && [e.generation, e.generation_age_s, e.mem_current_bytes].iter().flatten().all(|v| *v >= 0)
    });
    Some(t)
}

fn live_job(j: &Job) -> wire::LiveJob {
    wire::LiveJob {
        id: j.id.clone(),
        provider: j.provider_id.clone(),
        model: j.parsed.model.clone(),
        kind: j.parsed.kind.clone(),
        state: j.state.to_owned(),
        created_ms: ms(&j.created),
        started_ms: j.dispatched.as_ref().map(ms),
        finished_ms: j.finished_at.as_ref().map(ms),
        prompt_tokens: j.units.prompt_tokens,
        completion_tokens: j.units.completion_tokens,
        gpu_ms: j.units.gpu_millis,
    }
}

/// The snapshot of `st` at `now`. Every field is copied from coordinator
/// state by name; account and session IDs, keys, receipts, ledger owners
/// and error text are never read.
pub(crate) fn build(st: &State, started: &GoTime, own_provider: Option<String>, now: &GoTime) -> wire::LiveSnapshot {
    let now_ms = ms(now);
    let mut providers: Vec<wire::LiveProvider> = st
        .providers
        .values()
        .filter_map(|c| st.conns.get(c))
        .map(|(p, ps)| {
            let leased = Server::leased(ps, now);
            let mut serving: Vec<&Job> =
                st.jobs.values().filter(|j| j.provider_id == p.id && j.session_id == p.session_id && !j.finished()).collect();
            serving.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
            let fresh = ps.telemetry.as_ref().filter(|(_, at)| now_ms.saturating_sub(ms(at)) <= GPU_FRESH_MS);
            wire::LiveProvider {
                id: p.id.clone(),
                device: device_label(&p.device_id),
                leased,
                joined_ms: if leased { ps.lease_since.as_ref().map(ms) } else { None },
                models: p.hello.models.iter().map(|m| m.id.clone()).collect(),
                gpu: fresh.map(|(t, at)| wire::LiveGpu {
                    busy_pct: t.gpu_busy_pct,
                    mem_used_bytes: t.mem_used_bytes,
                    mem_total_bytes: t.mem_total_bytes,
                    at_ms: ms(at),
                }),
                // Always sent with fresh telemetry (D36): the kiosk facts
                // matter most when no connector is readable.
                display: fresh.map(|(t, _)| wire::LiveDisplay {
                    state: t.display_state.clone(),
                    connected: t.display_connected,
                    lit: t.display_lit,
                    kiosk_active: t.kiosk_active,
                    kiosk_restarts: t.kiosk_restarts,
                    kiosk_result: t.kiosk_result.clone(),
                    kiosk_exit_code: t.kiosk_exit_code.clone(),
                    kiosk_exit_status: t.kiosk_exit_status,
                    kiosk_substate: t.kiosk_substate.clone(),
                    display_device_active: t.display_device_active,
                    display_node: t.display_node.clone(),
                    kiosk_stderr_tail: t.kiosk_stderr_tail.clone(),
                    feed_writes: t.feed_writes,
                    feed_write_error: t.feed_write_error.clone(),
                    page_started: t.page_started,
                }),
                last_tok_s: ps.last_text_usage.and_then(|(tokens, gpu_ms)| (gpu_ms > 0).then(|| tokens as f64 * 1000.0 / gpu_ms as f64)),
                serving: serving.into_iter().map(|j| j.id.clone()).collect(),
            }
        })
        .collect();
    providers.sort_by(|a, b| a.id.cmp(&b.id));
    let mut jobs: Vec<&Job> = st.jobs.values().collect();
    jobs.sort_by(|a, b| (b.created_at, &b.id).cmp(&(a.created_at, &a.id)));
    let mut finished = 0usize;
    jobs.retain(|j| {
        if !j.finished() {
            return true;
        }
        finished += 1;
        finished <= FINISHED_JOBS
    });
    wire::LiveSnapshot {
        v: wire::LIVE_VERSION,
        now_ms,
        started_ms: ms(started),
        own_provider,
        totals: totals(st),
        providers,
        jobs: jobs.into_iter().map(live_job).collect(),
    }
}

/// The snapshot totals of `st`.
fn totals(st: &State) -> wire::LiveTotals {
    let t = &st.totals;
    wire::LiveTotals {
        requests: t.requests,
        delivered: t.delivered,
        failed: t.failed,
        in_flight: st.in_flight(),
        prompt_tokens: t.prompt_tokens,
        completion_tokens: t.completion_tokens,
        billed_micro_usd: t.billed_micro_usd,
    }
}

/// Keeps a display proof capture from `provider`, stamped with its receive
/// time and the snapshot totals at that moment. A capture that is not one
/// whole PNG within the size cap, or has no capture time, is dropped.
pub(crate) fn store_screen(st: &mut State, provider: &str, screen: wire::Screen, now: &GoTime) -> bool {
    if screen.captured_ms <= 0 || !wire::screen_png_complete(&screen.png) {
        return false;
    }
    let stamp = totals(st);
    let kept = st.screens.entry(provider.to_owned()).or_default();
    let item = wire::LiveScreen { n: kept.next, captured_ms: screen.captured_ms, received_ms: ms(now), totals: stamp };
    kept.next += 1;
    kept.frames.push_back((item, axum::body::Bytes::from(screen.png)));
    while kept.frames.len() > SCREENS_KEPT {
        kept.frames.pop_front();
    }
    true
}

/// `GET /v1/live/screens/{provider}`: the kept captures, oldest first
/// (`-live-screens` only).
pub(crate) async fn handle_screens(AxState(s): AxState<Arc<Server>>, UrlPath(provider): UrlPath<String>) -> Response {
    if !s.cfg.live.screens {
        return text(StatusCode::NOT_FOUND, SCREENS_OFF);
    }
    let list: Option<Vec<wire::LiveScreen>> = s.lock().screens.get(&provider).map(|k| k.frames.iter().map(|(i, _)| i.clone()).collect());
    match list {
        Some(list) => no_store(crate::json_response(StatusCode::OK, &list)),
        None => text(StatusCode::NOT_FOUND, "no screen captures from this provider\n"),
    }
}

/// `GET /v1/live/screens/{provider}/{n}.png` (`-live-screens` only).
pub(crate) async fn handle_screen_png(AxState(s): AxState<Arc<Server>>, UrlPath((provider, file)): UrlPath<(String, String)>) -> Response {
    if !s.cfg.live.screens {
        return text(StatusCode::NOT_FOUND, SCREENS_OFF);
    }
    let Some(n) = file.strip_suffix(".png").and_then(|n| n.parse::<u64>().ok()) else {
        return text(StatusCode::NOT_FOUND, "not found\n");
    };
    let png = s.lock().screens.get(&provider).and_then(|k| k.frames.iter().find(|(i, _)| i.n == n).map(|(_, png)| png.clone()));
    let Some(png) = png else {
        return text(StatusCode::NOT_FOUND, "not found\n");
    };
    let r = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/png")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(png))
        .unwrap_or_else(|_| Response::new(Body::empty()));
    no_store(r)
}

fn snapshot(s: &Server) -> wire::LiveSnapshot {
    let st = s.lock();
    build(&st, &s.started, s.cfg.live.own_provider.clone(), &GoTime::now_utc())
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn text(code: StatusCode, body: &'static str) -> Response {
    let r = Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()));
    no_store(r)
}

/// `GET /v1/live`: unauthenticated, like the dashboard at `/`.
pub(crate) async fn handle_snapshot(AxState(s): AxState<Arc<Server>>) -> Response {
    no_store(crate::json_response(StatusCode::OK, &snapshot(&s)))
}

/// `GET /live`: the page's relative asset paths resolve under `/live/`.
pub(crate) async fn handle_page_redirect(AxState(s): AxState<Arc<Server>>) -> Response {
    if s.live_assets.is_none() {
        return text(StatusCode::NOT_FOUND, NOT_CONFIGURED);
    }
    let r = Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header(header::LOCATION, "/live/")
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()));
    no_store(r)
}

/// `GET /live/`: `index.html`.
pub(crate) async fn handle_page_index(AxState(s): AxState<Arc<Server>>) -> Response {
    serve(&s, "index.html").await
}

/// `GET /live/{*path}`.
pub(crate) async fn handle_page_file(AxState(s): AxState<Arc<Server>>, UrlPath(path): UrlPath<String>) -> Response {
    serve(&s, &path).await
}

async fn serve(s: &Server, rel: &str) -> Response {
    let Some(root) = &s.live_assets else {
        return text(StatusCode::NOT_FOUND, NOT_CONFIGURED);
    };
    let Some((path, content_type)) = resolve(root, rel).await else {
        return text(StatusCode::NOT_FOUND, "not found\n");
    };
    let Ok(body) = tokio::fs::read(&path).await else {
        return text(StatusCode::NOT_FOUND, "not found\n");
    };
    let r = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()));
    no_store(r)
}

/// The content type for a page file, by extension; other files are not
/// served.
fn content_type(path: &Path) -> Option<&'static str> {
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "html" => Some("text/html; charset=utf-8"),
        "js" => Some("text/javascript; charset=utf-8"),
        "css" => Some("text/css; charset=utf-8"),
        "json" => Some("application/json"),
        "ttf" => Some("font/ttf"),
        "woff2" => Some("font/woff2"),
        "png" => Some("image/png"),
        "svg" => Some("image/svg+xml"),
        _ => None,
    }
}

/// Maps a request path to a regular file inside `root` (canonical). It
/// refuses absolute paths, `.` and `..` components, hidden names,
/// backslashes, unknown file types, and any path whose canonical form
/// (after symlinks) leaves `root`.
pub(crate) async fn resolve(root: &Path, rel: &str) -> Option<(PathBuf, &'static str)> {
    if rel.is_empty() {
        return None;
    }
    let mut path = root.to_path_buf();
    for c in Path::new(rel).components() {
        let Component::Normal(name) = c else { return None };
        let name_str = name.to_str()?;
        if name_str.starts_with('.') || name_str.contains('\\') {
            return None;
        }
        path.push(name);
    }
    let content_type = content_type(&path)?;
    let real = tokio::fs::canonicalize(&path).await.ok()?;
    let meta = tokio::fs::metadata(&real).await.ok()?;
    (real.starts_with(root) && meta.is_file()).then_some((real, content_type))
}

/// With `-live-to-providers`: sends the snapshot to every enrolled provider
/// each second. A provider whose queue is full skips that snapshot.
pub(crate) async fn push_to_providers(server: Weak<Server>) {
    let mut tick = tokio::time::interval(PUSH_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let Some(s) = server.upgrade() else { return };
        let (snap, txs) = {
            let st = s.lock();
            let snap = build(&st, &s.started, s.cfg.live.own_provider.clone(), &GoTime::now_utc());
            let txs: Vec<_> = st.providers.values().filter_map(|c| st.conns.get(c)).map(|(p, _)| p.tx.clone()).collect();
            (snap, txs)
        };
        if txs.is_empty() {
            continue;
        }
        let frame = wire::Live { msg_type: wire::msg::LIVE.to_owned(), snapshot: snap };
        let Ok(text) = wire::marshal(&frame).map(String::from_utf8) else { continue };
        let Ok(text) = text else { continue };
        for tx in txs {
            let _ = tx.try_send(Outgoing::Text(text.clone(), None));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::{End, LedgerEntry, Provider, ProviderState};
    use db_tpmattest::{Tier, Verdict};
    use std::collections::BTreeSet;
    use std::time::Instant;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    fn provider(tx: mpsc::Sender<Outgoing>) -> Arc<Provider> {
        Arc::new(Provider {
            conn_id: 1,
            id: "prov-1".to_owned(),
            session_id: "SESSION-CANARY".to_owned(),
            account_id: "ACCOUNT-CANARY".to_owned(),
            hello: wire::Hello {
                account_token: "TOKEN-CANARY".to_owned(),
                models: vec![wire::ModelCap { id: "model-a".to_owned(), kind: "text".to_owned(), ..wire::ModelCap::default() }],
                ..wire::Hello::default()
            },
            device_id: "pluton:CHIPID-CANARY".to_owned(),
            root_name: "root".to_owned(),
            activated: true,
            enrollment: wire::SignedBlob { payload: b"ENROLLMENT-CANARY".to_vec(), ..wire::SignedBlob::default() },
            tx,
            cancel: CancellationToken::new(),
        })
    }

    fn job(id: &str, kind: &str, session: &str) -> Job {
        Job {
            id: id.to_owned(),
            provider_id: "prov-1".to_owned(),
            session_id: session.to_owned(),
            owner: "OWNER-CANARY".to_owned(),
            meta: b"META-CANARY".to_vec(),
            parsed: wire::JobMeta { kind: kind.to_owned(), model: "model-a".to_owned(), ..wire::JobMeta::default() },
            request_digest: "DIGEST-CANARY".to_owned(),
            state: "queued",
            step: 0,
            total: 0,
            chunks: Some(vec![axum::body::Bytes::from_static(b"CIPHERTEXT-CANARY")]),
            size: 17,
            receipt: Vec::new(),
            receipt_sig: Vec::new(),
            err: String::new(),
            created: GoTime::now_utc(),
            created_at: Instant::now(),
            dispatched: None,
            finished_at: None,
            units: wire::Units::default(),
            done: tokio::sync::watch::Sender::new(false),
        }
    }

    fn done(job_id: &str, prompt: i64, completion: i64, gpu_ms: i64, price: i64) -> End {
        End::Done {
            receipt: b"RECEIPT-CANARY".to_vec(),
            receipt_sig: b"SIG-CANARY".to_vec(),
            entry: LedgerEntry {
                owner: "OWNER-CANARY".to_owned(),
                job_id: job_id.to_owned(),
                provider_id: "prov-1".to_owned(),
                account: "ACCOUNT-CANARY".to_owned(),
                model: "model-a".to_owned(),
                units: wire::Units { prompt_tokens: prompt, completion_tokens: completion, gpu_millis: gpu_ms, ..wire::Units::default() },
                price_micro: price,
                release: "release".to_owned(),
                at: GoTime::now_utc(),
            },
        }
    }

    /// A state with one leased provider and three jobs: queued, failed with
    /// a provider code, and done with a receipt.
    fn state() -> (State, mpsc::Receiver<Outgoing>) {
        let (tx, rx) = mpsc::channel(4);
        let p = provider(tx);
        let now = GoTime::now_utc();
        let ps = ProviderState {
            verdict: Some(Arc::new(Verdict { ok: true, tier: Tier::Attested, ..Verdict::default() })),
            lease_until: now.add(chrono::Duration::minutes(1)),
            lease_since: Some(now),
            lease_id: "LEASE-CANARY".to_owned(),
            telemetry: Some((
                wire::Telemetry {
                    msg_type: wire::msg::TELEMETRY.to_owned(),
                    gpu_busy_pct: Some(87),
                    mem_used_bytes: Some(1),
                    mem_total_bytes: Some(2),
                    display_connected: Some(true),
                    display_lit: Some(true),
                    ..wire::Telemetry::default()
                },
                now,
            )),
            ..ProviderState::default()
        };
        let mut st = State::default();
        st.providers.insert(p.id.clone(), p.conn_id);
        st.conns.insert(p.conn_id, (p, ps));
        for id in ["job-queued", "job-failed", "job-done"] {
            st.add_job(job(id, "text", "SESSION-CANARY"));
        }
        assert!(st.end_job("job-failed", End::Failed("provider: engine ERROR-TEXT-CANARY".to_owned())));
        assert!(st.end_job("job-done", done("job-done", 4, 30, 1000, 0)));
        (st, rx)
    }

    fn keys(v: &serde_json::Value) -> BTreeSet<String> {
        v.as_object().unwrap().keys().cloned().collect()
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn snapshot_has_the_contract_shape_and_no_private_fields() {
        let (st, _rx) = state();
        let started = GoTime::now_utc();
        let snap = build(&st, &started, Some("prov-1".to_owned()), &GoTime::now_utc());
        let text = String::from_utf8(wire::marshal(&snap).unwrap()).unwrap();
        for canary in [
            "SESSION",
            "ACCOUNT",
            "TOKEN-CANARY",
            "LEASE",
            "OWNER",
            "META",
            "DIGEST",
            "CIPHERTEXT",
            "RECEIPT",
            "SIG-",
            "ENROLLMENT",
            "CHIPID",
            "ERROR-TEXT",
            "provider: ",
        ] {
            assert!(!text.contains(canary), "snapshot contains {canary}: {text}");
        }
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(keys(&v), set(&["v", "now_ms", "started_ms", "own_provider", "totals", "providers", "jobs"]));
        assert_eq!(v["v"], 1);
        assert_eq!(v["own_provider"], "prov-1");
        assert_eq!(
            keys(&v["totals"]),
            set(&["requests", "delivered", "failed", "in_flight", "prompt_tokens", "completion_tokens", "billed_micro_usd"])
        );
        assert_eq!(
            v["totals"],
            serde_json::json!({"requests":3,"delivered":1,"failed":1,"in_flight":1,"prompt_tokens":4,"completion_tokens":30,"billed_micro_usd":0})
        );
        let p = &v["providers"][0];
        assert_eq!(keys(p), set(&["id", "device", "leased", "joined_ms", "models", "gpu", "display", "last_tok_s", "serving"]));
        assert_eq!((p["id"].as_str(), p["leased"].as_bool()), (Some("prov-1"), Some(true)));
        assert!(p["device"].as_str().unwrap().starts_with("pluton-"), "{p}");
        assert!(p["joined_ms"].is_i64());
        assert_eq!(p["models"], serde_json::json!(["model-a"]));
        assert_eq!(keys(&p["gpu"]), set(&["busy_pct", "mem_used_bytes", "mem_total_bytes", "at_ms"]));
        assert_eq!(p["gpu"]["busy_pct"], 87);
        // feed-contract.md: the kiosk fields are null on images without the kiosk.
        assert_eq!(
            p["display"],
            serde_json::json!({"state": null, "connected": true, "lit": true, "kiosk_active": null, "kiosk_restarts": null,
                "kiosk_result": null, "kiosk_exit_code": null, "kiosk_exit_status": null, "kiosk_substate": null,
                "display_device_active": null, "display_node": null, "kiosk_stderr_tail": null,
                "feed_writes": null, "feed_write_error": null, "page_started": null})
        );
        assert_eq!(p["last_tok_s"], 30.0);
        assert_eq!(p["serving"], serde_json::json!(["job-queued"]));
        let jobs = v["jobs"].as_array().unwrap();
        assert_eq!(jobs.len(), 3);
        for j in jobs {
            assert_eq!(
                keys(j),
                set(&[
                    "id",
                    "provider",
                    "model",
                    "kind",
                    "state",
                    "created_ms",
                    "started_ms",
                    "finished_ms",
                    "prompt_tokens",
                    "completion_tokens",
                    "gpu_ms"
                ])
            );
        }
        let by_id = |id: &str| jobs.iter().find(|j| j["id"] == id).unwrap().clone();
        let d = by_id("job-done");
        assert_eq!((d["state"].as_str(), d["kind"].as_str()), (Some("done"), Some("text")));
        assert_eq!((d["prompt_tokens"].as_i64(), d["completion_tokens"].as_i64(), d["gpu_ms"].as_i64()), (Some(4), Some(30), Some(1000)));
        assert!(d["finished_ms"].is_i64());
        let f = by_id("job-failed");
        assert_eq!(f["state"], "error");
        let q = by_id("job-queued");
        assert_eq!((q["state"].as_str(), q["started_ms"].is_null(), q["finished_ms"].is_null()), (Some("queued"), true, true));
    }

    #[test]
    fn counters_count_each_end_once_and_survive_eviction() {
        let (mut st, _rx) = state();
        let before = st.totals.clone();
        // A second end of an ended job changes nothing.
        assert!(!st.end_job("job-done", done("job-done", 100, 100, 1, 100)));
        assert!(!st.end_job("job-failed", End::Failed("again".to_owned())));
        assert!(!st.end_job("no-such-job", End::Failed("x".to_owned())));
        assert_eq!(st.totals, before);
        assert_eq!(st.ledger.len(), 1);
        // The failed job's ciphertext already left the budget; the done and
        // queued jobs still hold theirs.
        st.stored_bytes = 2 * 17;
        st.evict_finished();
        st.drop_job("job-done");
        st.drop_job("job-failed");
        assert_eq!(st.totals, before, "evicting ended jobs changed the counters");
        // Dropping a job that never ended counts it as failed.
        st.drop_job("job-queued");
        assert!(st.jobs.is_empty());
        assert_eq!(st.stored_bytes, 0, "ciphertext budget not released");
        assert_eq!((st.totals.requests, st.totals.delivered, st.totals.failed), (3, 1, 2));
        assert_eq!(st.in_flight(), 0);
        let snap = build(&st, &GoTime::now_utc(), None, &GoTime::now_utc());
        assert_eq!((snap.totals.requests, snap.totals.delivered, snap.totals.failed, snap.totals.in_flight), (3, 1, 2, 0));
        assert_eq!((snap.totals.prompt_tokens, snap.totals.completion_tokens), (4, 30));
        assert!(snap.jobs.is_empty());
        assert_eq!(snap.own_provider, None);
    }

    #[test]
    fn in_flight_matches_unfinished_jobs() {
        let mut st = State::default();
        for i in 0..10 {
            st.add_job(job(&format!("j{i}"), "image", "s"));
        }
        for i in 0..4 {
            st.end_job(&format!("j{i}"), done(&format!("j{i}"), 0, 0, 10, 1450));
        }
        st.end_job("j4", End::Failed("dispatch failed".to_owned()));
        let unfinished = st.jobs.values().filter(|j| !j.finished()).count() as u64;
        assert_eq!(st.in_flight(), unfinished);
        assert_eq!(st.totals.billed_micro_usd, 4 * 1450);
    }

    #[test]
    fn finished_jobs_are_capped_newest_first() {
        let mut st = State::default();
        st.add_job(job("open", "text", "s"));
        for i in 0..(FINISHED_JOBS + 10) {
            let id = format!("f{i:03}");
            st.add_job(job(&id, "image", "s"));
            st.end_job(&id, End::Failed("x".to_owned()));
        }
        let snap = build(&st, &GoTime::now_utc(), None, &GoTime::now_utc());
        assert_eq!(snap.jobs.len(), FINISHED_JOBS + 1);
        assert!(snap.jobs.iter().any(|j| j.id == "open"), "unfinished job dropped");
        let first = snap.jobs.iter().find(|j| j.state == "error").unwrap();
        assert_eq!(first.id, format!("f{:03}", FINISHED_JOBS + 9), "not newest first");
        assert!(!snap.jobs.iter().any(|j| j.id == "f000"), "oldest finished job kept");
    }

    #[test]
    fn engine_telemetry_stays_out_of_the_live_snapshot() {
        let (mut st, _rx) = state();
        let t = sane_telemetry(
            br#"{"type":"telemetry","gpu_busy_pct":5,"engine":{"generation":4,"jobs_in_generation":2,"generation_age_s":30,"restarts":{"start":1,"error":3,"jobs":1},"mem_current_bytes":7}}"#,
        )
        .unwrap();
        let engine = t.engine.clone().unwrap();
        assert_eq!((engine.generation, engine.restarts.error, engine.mem_current_bytes), (Some(4), 3, Some(7)));
        st.conns.get_mut(&1).unwrap().1.telemetry = Some((t, GoTime::now_utc()));
        let snap = build(&st, &GoTime::now_utc(), None, &GoTime::now_utc());
        let text = serde_json::to_string(&snap).unwrap();
        for word in ["\"engine\"", "jobs_in_generation", "generation_age_s", "mem_current_bytes", "\"crash\""] {
            assert!(!text.contains(word), "{word} reached the live snapshot: {text}");
        }
        assert!(snap.providers[0].gpu.is_some());
        let t = sane_telemetry(br#"{"type":"telemetry","engine":{"jobs_in_generation":-1,"restarts":{}}}"#).unwrap();
        assert_eq!(t.engine, None);
    }

    #[test]
    fn stale_telemetry_and_missing_receipts_are_null() {
        let (mut st, _rx) = state();
        let later = GoTime::now_utc().add(chrono::Duration::seconds(11));
        let snap = build(&st, &GoTime::now_utc(), None, &later);
        let p = &snap.providers[0];
        assert_eq!(p.gpu, None, "telemetry older than 10 s shown");
        assert_eq!(p.display, None, "monitor state older than 10 s shown");
        // Telemetry without monitor fields (a card with no readable
        // connector) still carries the display block, with the kiosk facts
        // (D36: they matter most then), and keeps the GPU figures.
        let t = &mut st.conns.get_mut(&1).unwrap().1.telemetry.as_mut().unwrap().0;
        (t.display_connected, t.display_lit) = (None, None);
        (t.display_state, t.kiosk_active, t.kiosk_restarts) = (Some("no_display".to_owned()), Some(false), Some(0));
        let p = build(&st, &GoTime::now_utc(), None, &GoTime::now_utc()).providers.remove(0);
        assert_eq!(p.gpu.map(|g| g.busy_pct), Some(Some(87)));
        assert_eq!(
            p.display,
            Some(wire::LiveDisplay {
                state: Some("no_display".to_owned()),
                kiosk_active: Some(false),
                kiosk_restarts: Some(0),
                ..wire::LiveDisplay::default()
            })
        );
        let t = &mut st.conns.get_mut(&1).unwrap().1.telemetry.as_mut().unwrap().0;
        (t.display_connected, t.display_lit) = (Some(true), Some(false));
        (t.display_state, t.kiosk_active, t.kiosk_restarts) = (None, None, None);
        let p = build(&st, &GoTime::now_utc(), None, &GoTime::now_utc()).providers.remove(0);
        assert_eq!(p.display, Some(wire::LiveDisplay { connected: Some(true), lit: Some(false), ..wire::LiveDisplay::default() }));
        // A kiosk image's kiosk state is carried with the monitor state.
        let t = &mut st.conns.get_mut(&1).unwrap().1.telemetry.as_mut().unwrap().0;
        (t.kiosk_active, t.kiosk_restarts) = (Some(false), Some(4));
        (t.kiosk_result, t.kiosk_exit_code, t.kiosk_exit_status) = (Some("exit-code".to_owned()), Some("exited".to_owned()), Some(159));
        (t.kiosk_substate, t.display_device_active) = (Some("auto-restart".to_owned()), Some(true));
        t.kiosk_stderr_tail = Some("[render/allocator] Failed to create allocator\n".to_owned());
        t.display_node = Some("card0".to_owned());
        (t.feed_writes, t.feed_write_error) = (Some(0), Some("display directory missing".to_owned()));
        (t.display_state, t.page_started) = (Some("crashed".to_owned()), Some(false));
        let p = build(&st, &GoTime::now_utc(), None, &GoTime::now_utc()).providers.remove(0);
        assert_eq!(
            p.display,
            Some(wire::LiveDisplay {
                state: Some("crashed".to_owned()),
                connected: Some(true),
                lit: Some(false),
                kiosk_active: Some(false),
                kiosk_restarts: Some(4),
                kiosk_result: Some("exit-code".to_owned()),
                kiosk_exit_code: Some("exited".to_owned()),
                kiosk_exit_status: Some(159),
                kiosk_substate: Some("auto-restart".to_owned()),
                display_device_active: Some(true),
                display_node: Some("card0".to_owned()),
                kiosk_stderr_tail: Some("[render/allocator] Failed to create allocator\n".to_owned()),
                feed_writes: Some(0),
                feed_write_error: Some("display directory missing".to_owned()),
                page_started: Some(false),
            })
        );
        st.conns.get_mut(&1).unwrap().1.last_text_usage = None;
        // An expired lease shows no join time.
        let much_later = GoTime::now_utc().add(chrono::Duration::minutes(5));
        let snap = build(&st, &GoTime::now_utc(), None, &much_later);
        let p = &snap.providers[0];
        assert_eq!((p.leased, p.joined_ms, p.last_tok_s), (false, None, None));
    }

    fn png(tag: &[u8]) -> Vec<u8> {
        [b"\x89PNG\r\n\x1a\n".as_slice(), tag, b"\0\0\0\0IEND\xaeB`\x82"].concat()
    }

    #[test]
    fn screens_keep_the_last_120_whole_captures_with_their_totals() {
        let (mut st, _rx) = state();
        let now = GoTime::now_utc();
        let screen = |captured_ms, png| wire::Screen { msg_type: wire::msg::SCREEN.to_owned(), captured_ms, png };
        assert!(!store_screen(&mut st, "p", screen(5, png(b"x")[..10].to_vec()), &now), "partial capture kept");
        assert!(!store_screen(&mut st, "p", screen(0, png(b"x")), &now), "capture without a time kept");
        assert!(st.screens.is_empty());
        st.totals.requests = 9;
        assert!(store_screen(&mut st, "p", screen(5, png(b"first")), &now));
        let kept = &st.screens["p"];
        let (item, bytes) = &kept.frames[0];
        assert_eq!((item.n, item.captured_ms, item.received_ms, item.totals.requests), (0, 5, ms(&now), 9));
        assert_eq!(bytes.as_ref(), png(b"first").as_slice());
        for i in 1..=SCREENS_KEPT as i64 + 5 {
            assert!(store_screen(&mut st, "p", screen(5 + i, png(b"later")), &now));
        }
        let kept = &st.screens["p"];
        assert_eq!(kept.frames.len(), SCREENS_KEPT);
        assert_eq!(kept.frames.front().unwrap().0.n, 6, "oldest dropped first");
        assert_eq!(kept.frames.back().unwrap().0.n, SCREENS_KEPT as u64 + 5);
    }

    #[test]
    fn telemetry_values_out_of_range_are_dropped() {
        let t = sane_telemetry(br#"{"type":"telemetry","gpu_busy_pct":150,"mem_used_bytes":-1,"mem_total_bytes":9}"#).unwrap();
        assert_eq!((t.gpu_busy_pct, t.mem_used_bytes, t.mem_total_bytes), (None, None, Some(9)));
        let t = sane_telemetry(br#"{"type":"telemetry","gpu_busy_pct":0}"#).unwrap();
        assert_eq!(t.gpu_busy_pct, Some(0));
        assert!(sane_telemetry(b"{not json").is_none());
        assert!(sane_telemetry(br#"{"type":"telemetry","gpu_busy_pct":"busy"}"#).is_none());
        let t = sane_telemetry(br#"{"type":"telemetry","display_connected":true,"display_lit":false}"#).unwrap();
        assert_eq!((t.display_connected, t.display_lit), (Some(true), Some(false)));
        assert!(sane_telemetry(br#"{"type":"telemetry","display_lit":"yes"}"#).is_none());
        let t = sane_telemetry(br#"{"type":"telemetry","kiosk_active":false,"kiosk_restarts":-1}"#).unwrap();
        assert_eq!((t.kiosk_active, t.kiosk_restarts), (Some(false), None));
        let t = sane_telemetry(br#"{"type":"telemetry","kiosk_active":true,"kiosk_restarts":7}"#).unwrap();
        assert_eq!((t.kiosk_active, t.kiosk_restarts), (Some(true), Some(7)));
        assert!(sane_telemetry(br#"{"type":"telemetry","kiosk_active":"yes"}"#).is_none());
        // Diagnostics are systemd words and an 8-bit status; anything else is dropped.
        let t = sane_telemetry(
            br#"{"type":"telemetry","kiosk_result":"core-dump","kiosk_exit_code":"dumped","kiosk_exit_status":11,"kiosk_substate":"auto-restart","display_device_active":false}"#,
        )
        .unwrap();
        assert_eq!(
            (t.kiosk_result.as_deref(), t.kiosk_exit_code.as_deref(), t.kiosk_exit_status, t.kiosk_substate.as_deref()),
            (Some("core-dump"), Some("dumped"), Some(11), Some("auto-restart"))
        );
        assert_eq!(t.display_device_active, Some(false));
        let t = sane_telemetry(
            br#"{"type":"telemetry","kiosk_result":"<b>x</b>","kiosk_exit_code":"Exited","kiosk_exit_status":256,"kiosk_substate":"a very long text that is not a systemd state"}"#,
        )
        .unwrap();
        assert_eq!((t.kiosk_result, t.kiosk_exit_code, t.kiosk_exit_status, t.kiosk_substate), (None, None, None, None));
        // Feed write diagnostics: a count and a short printable reason.
        let t = sane_telemetry(br#"{"type":"telemetry","feed_writes":-2,"feed_write_error":"bad\nline\u001b"}"#).unwrap();
        assert_eq!((t.feed_writes, t.feed_write_error.as_deref()), (None, Some("badline")));
        let long = format!(r#"{{"type":"telemetry","feed_writes":5,"feed_write_error":"{}"}}"#, "e".repeat(500));
        let t = sane_telemetry(long.as_bytes()).unwrap();
        assert_eq!((t.feed_writes, t.feed_write_error.map(|e| e.len())), (Some(5), Some(wire::FEED_ERROR_MAX)));
        // The display node is a DRM kernel name or nothing.
        for (node, kept) in [("card0", true), ("renderD128", true), ("card", false), ("card0;x", false), ("../card0", false)] {
            let t = sane_telemetry(format!(r#"{{"type":"telemetry","display_node":"{node}"}}"#).as_bytes()).unwrap();
            assert_eq!(t.display_node.is_some(), kept, "{node}");
        }
        // The display state is one of the four words or nothing.
        for (state, kept) in [
            ("no_display", true),
            ("starting", true),
            ("showing", true),
            ("crashed", true),
            ("Showing", false),
            ("lit", false),
            ("", false),
        ] {
            let t = sane_telemetry(format!(r#"{{"type":"telemetry","display_state":"{state}"}}"#).as_bytes()).unwrap();
            assert_eq!(t.display_state.is_some(), kept, "{state}");
        }
        // The kiosk's stderr tail is bounded and filtered again on arrival.
        let long = format!(r#"{{"type":"telemetry","kiosk_stderr_tail":"{}\u001b[1mend\r\n"}}"#, "y".repeat(3000));
        let t = sane_telemetry(long.as_bytes()).unwrap();
        let tail = t.kiosk_stderr_tail.unwrap();
        assert!(tail.len() <= wire::KIOSK_STDERR_MAX && tail.ends_with("y[1mend\n"), "{tail:?}");
    }

    #[tokio::test]
    async fn resolve_refuses_paths_outside_the_assets() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("assets");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("index.html"), b"<p>").unwrap();
        std::fs::write(root.join("sub/a.css"), b"a{}").unwrap();
        std::fs::write(root.join("tool.exe"), b"x").unwrap();
        std::fs::write(root.join(".env.json"), b"{}").unwrap();
        std::fs::write(tmp.path().join("secret.js"), b"x").unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        assert_eq!(resolve(&root, "index.html").await.map(|r| r.1), Some("text/html; charset=utf-8"));
        assert_eq!(resolve(&root, "sub/a.css").await.map(|r| r.1), Some("text/css; charset=utf-8"));
        let outside = std::fs::canonicalize(tmp.path().join("secret.js")).unwrap();
        for bad in [
            "",
            "../secret.js",
            "sub/../../secret.js",
            "./index.html",
            ".env.json",
            "tool.exe",
            "sub",
            "missing.js",
            "sub\\a.css",
            outside.to_str().unwrap(),
        ] {
            assert!(resolve(&root, bad).await.is_none(), "{bad:?} served");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(tmp.path().join("secret.js"), root.join("out.js")).unwrap();
            std::os::unix::fs::symlink(root.join("sub/a.css"), root.join("in.css")).unwrap();
            assert!(resolve(&root, "out.js").await.is_none(), "symlink out of the assets served");
            assert!(resolve(&root, "in.css").await.is_some(), "symlink inside the assets refused");
        }
    }
}
