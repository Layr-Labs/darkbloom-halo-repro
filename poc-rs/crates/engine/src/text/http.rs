//! The text engines' HTTP client: plain HTTP on a loopback origin, no proxy,
//! no redirects (a redirected POST would re-send the prompt elsewhere), a
//! 300 s bound on each request (the per-job deadline) and a 1 MiB bound on
//! each response. Error texts never echo the server's body, which may quote
//! the prompt.

use super::{COMPLETIONS, TEXT_MIME};
use crate::{EngineError, Output};
use db_wire::Units;
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Bound on one completion response.
const RESPONSE_LIMIT: usize = 1 << 20;
/// Bound on one completion request, from send to the last response byte:
/// the per-job deadline.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
/// Bound on one `GET /health` probe.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(5);

/// A text engine's loopback endpoint.
#[derive(Clone)]
pub(crate) struct TextHttp {
    label: &'static str,
    base: String,
    client: reqwest::Client,
}

/// A checked completion: the output, and the fields an engine may add
/// rules on.
pub(crate) struct Completion {
    pub(crate) output: Output,
    /// `choices[0].finish_reason`, when the server sent one.
    pub(crate) finish_reason: Option<String>,
    /// `usage.prompt_tokens_details.cached_tokens`, when the server sent it.
    pub(crate) cached_tokens: Option<i64>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct CompletionResponse {
    #[serde(default)]
    model: String,
    choices: Vec<Choice>,
    usage: Usage,
}

#[derive(Deserialize, Zeroize)]
struct Choice {
    text: String,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Deserialize, Zeroize)]
struct Usage {
    prompt_tokens: i64,
    completion_tokens: i64,
    #[serde(default)]
    prompt_tokens_details: Option<PromptDetails>,
}

#[derive(Deserialize, Zeroize)]
struct PromptDetails {
    #[serde(default)]
    cached_tokens: Option<i64>,
}

impl TextHttp {
    /// Accepts only `http://127.0.0.1`, `localhost` or `[::1]` origins with
    /// no path, query, fragment or user information.
    pub(crate) fn new(label: &'static str, url: &str) -> Result<Self, EngineError> {
        let parsed = Url::parse(url).map_err(|_| EngineError(format!("{label} URL is invalid")))?;
        if parsed.scheme() != "http"
            || !matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(EngineError(format!("{label} URL must be a plain HTTP loopback origin")));
        }
        let no_tls = db_tls::client_config(&db_tls::Trust::Pinned(Vec::new()))
            .map_err(|_| EngineError(format!("{label} HTTP client configuration failed")))?;
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_backend_preconfigured(no_tls)
            .build()
            .map_err(|_| EngineError(format!("{label} HTTP client configuration failed")))?;
        Ok(Self { label, base: parsed.as_str().trim_end_matches('/').to_owned(), client })
    }

    /// `GET /health` answers 200.
    pub(crate) async fn health(&self) -> bool {
        self.client
            .get(format!("{}/health", self.base))
            .timeout(HEALTH_TIMEOUT)
            .send()
            .await
            .is_ok_and(|rsp| rsp.status() == StatusCode::OK)
    }

    /// Posts `payload` to the completion endpoint and checks the answer: one
    /// choice, the expected model (when the server names one), and token
    /// counts within `0..=max_tokens`.
    pub(crate) async fn complete(&self, payload: &impl Serialize, model: &str, max_tokens: i64) -> Result<Completion, EngineError> {
        let label = self.label;
        let body = Zeroizing::new(serde_json::to_vec(payload).map_err(|_| EngineError(format!("{label} request encoding failed")))?);
        let rsp = self
            .client
            .post(format!("{}{COMPLETIONS}", self.base))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(bytes::Bytes::from_owner(body))
            .send()
            .await
            .map_err(|_| EngineError(format!("{label} request failed")))?;
        if rsp.status() != StatusCode::OK {
            return Err(EngineError(format!("{label} rejected the request with HTTP {}", rsp.status().as_u16())));
        }
        let body = self.read_limited(rsp).await?;
        let mut parsed: CompletionResponse =
            serde_json::from_slice(&body).map_err(|_| EngineError(format!("{label} response JSON is invalid")))?;
        if !parsed.model.is_empty() && parsed.model != model {
            return Err(EngineError(format!("{label} answered for another model")));
        }
        if parsed.choices.len() != 1 || parsed.usage.prompt_tokens < 0 || !(0..=max_tokens).contains(&parsed.usage.completion_tokens) {
            return Err(EngineError(format!("{label} response usage or choice count is invalid")));
        }
        let Some(mut choice) = parsed.choices.pop() else {
            return Err(EngineError(format!("{label} response has no choice")));
        };
        let data = Zeroizing::new(std::mem::take(&mut choice.text).into_bytes());
        let units =
            Units { prompt_tokens: parsed.usage.prompt_tokens, completion_tokens: parsed.usage.completion_tokens, ..Units::default() };
        Ok(Completion {
            output: Output { data, mime: TEXT_MIME.to_owned(), units },
            finish_reason: choice.finish_reason.take(),
            cached_tokens: parsed.usage.prompt_tokens_details.as_ref().and_then(|d| d.cached_tokens),
        })
    }

    async fn read_limited(&self, mut rsp: reqwest::Response) -> Result<Zeroizing<Vec<u8>>, EngineError> {
        let label = self.label;
        if rsp.content_length().is_some_and(|n| n > RESPONSE_LIMIT as u64) {
            return Err(EngineError(format!("{label} response exceeds the size limit")));
        }
        let mut out = Zeroizing::new(Vec::new());
        while let Some(chunk) = rsp.chunk().await.map_err(|_| EngineError(format!("{label} response read failed")))? {
            if out.len().saturating_add(chunk.len()) > RESPONSE_LIMIT {
                return Err(EngineError(format!("{label} response exceeds the size limit")));
            }
            out.extend_from_slice(&chunk);
            if let Ok(mut bytes) = chunk.try_into_mut() {
                bytes.as_mut().zeroize();
            }
        }
        Ok(out)
    }
}
