//! The bridge's API shapes: errors, request rules, the receipt summary, the
//! OpenAI-style chunks and the Server-Sent Events framing.

use crate::models::Served;
use crate::template::{Message, Role};
use bytes::Bytes;
use serde::Serialize;
use serde_json::{Value, json};

/// The largest request body.
pub const MAX_BODY_BYTES: usize = 256 * 1024;
/// The most messages in one request.
pub const MAX_MESSAGES: usize = 64;

/// A failure the bridge reports: HTTP status, OpenAI-style type and the
/// stable code the app maps to its own text. `message` is for operators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeError {
    /// HTTP status (before the stream starts).
    pub status: u16,
    /// Stable code.
    pub code: &'static str,
    /// Operator text. Never carries a prompt or a reply.
    pub message: &'static str,
}

impl BridgeError {
    /// A new error.
    pub const fn new(status: u16, code: &'static str, message: &'static str) -> Self {
        Self { status, code, message }
    }

    /// `invalid_request_error` below 500, `server_error` from 500.
    pub fn kind(&self) -> &'static str {
        if self.status >= 500 { "server_error" } else { "invalid_request_error" }
    }

    /// The OpenAI error body.
    pub fn body(&self) -> Value {
        json!({ "error": { "message": self.message, "type": self.kind(), "code": self.code } })
    }
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}: {}", self.status, self.code, self.message)
    }
}

/// The errors of the contract (BRIDGE.md, "Errors").
pub mod errors {
    use super::BridgeError;

    /// A POST that is not JSON.
    pub const NOT_JSON: BridgeError = BridgeError::new(415, "invalid_request", "Send JSON (Content-Type: application/json).");
    /// A body over [`super::MAX_BODY_BYTES`].
    pub const TOO_LARGE: BridgeError = BridgeError::new(413, "invalid_request", "Request body is too large.");
    /// A body that does not parse.
    pub const BAD_JSON: BridgeError = BridgeError::new(400, "invalid_request", "Request body is not JSON.");
    /// A body that is not an object.
    pub const NOT_OBJECT: BridgeError = BridgeError::new(400, "invalid_request", "Request body must be an object.");
    /// Too few or too many messages.
    pub const MESSAGE_COUNT: BridgeError = BridgeError::new(400, "invalid_request", "messages must hold 1 to 64 messages.");
    /// A message without a known role or string content.
    pub const MESSAGE_SHAPE: BridgeError =
        BridgeError::new(400, "invalid_request", "Each message needs a role (system, user or assistant) and string content.");
    /// The newest message is not the user's.
    pub const LAST_NOT_USER: BridgeError = BridgeError::new(400, "invalid_request", "The last message must be the user's.");
    /// `max_tokens` out of range.
    pub const MAX_TOKENS: BridgeError = BridgeError::new(400, "invalid_request", "max_tokens is out of range.");
    /// A model this bridge does not serve (no table row, or not served).
    pub const MODEL_NOT_FOUND: BridgeError = BridgeError::new(404, "model_not_found", "Unknown model.");
    /// The system messages and the newest message do not fit one job.
    pub const PROMPT_TOO_LONG: BridgeError = BridgeError::new(400, "prompt_too_long", "The message is too long for one request.");
    /// A Host or Origin that is not the bridge's own or listed.
    pub const FORBIDDEN_HOST: BridgeError = BridgeError::new(403, "forbidden_origin", "Unknown Host.");
    /// An Origin that may not use the bridge.
    pub const FORBIDDEN_ORIGIN: BridgeError = BridgeError::new(403, "forbidden_origin", "This origin may not use the bridge.");
    /// No such route.
    pub const NOT_FOUND: BridgeError = BridgeError::new(404, "not_found", "No such route.");
    /// The bridge's queue is full.
    pub const BUSY: BridgeError = BridgeError::new(429, "busy", "The bridge's queue is full.");
    /// A fault in the bridge itself.
    pub const BRIDGE_ERROR: BridgeError = BridgeError::new(500, "bridge_error", "The bridge failed.");
    /// The Halo or the coordinator reported that the job failed.
    pub const JOB_FAILED: BridgeError = BridgeError::new(502, "job_failed", "The grid could not complete this request.");
    /// The attestation, the tier or the receipt did not pass the checks.
    pub const RECEIPT_UNVERIFIED: BridgeError =
        BridgeError::new(502, "receipt_unverified", "The reply could not be verified, so it was discarded.");
    /// The coordinator is not reachable.
    pub const GRID_UNREACHABLE: BridgeError = BridgeError::new(503, "grid_unreachable", "The coordinator is not reachable.");
    /// No leased provider serves the model.
    pub const NO_PROVIDER: BridgeError = BridgeError::new(503, "no_provider", "No Halo is serving the model right now.");
    /// The job did not end in time.
    pub const TIMEOUT: BridgeError = BridgeError::new(504, "timeout", "The grid did not answer in time.");
}

/// A checked chat request.
#[derive(Debug)]
pub struct ChatRequest {
    /// The requested model: an index into the served models.
    pub model: usize,
    /// The conversation.
    pub messages: Vec<Message>,
    /// Generated-token limit.
    pub max_tokens: usize,
    /// Server-Sent Events, or one JSON response.
    pub stream: bool,
}

/// Checks a chat request body against the contract's rules, in the order
/// the reference bridge checks them. `models` are the served models; the
/// first is the default when the request names none. `max_tokens` is
/// checked against the requested model's limit.
pub fn validate_chat(body: &[u8], models: &[Served]) -> Result<ChatRequest, BridgeError> {
    let body: Value = serde_json::from_slice(body).map_err(|_| errors::BAD_JSON)?;
    let Value::Object(body) = body else { return Err(errors::NOT_OBJECT) };
    let Some(Value::Array(raw)) = body.get("messages") else { return Err(errors::MESSAGE_COUNT) };
    if raw.is_empty() || raw.len() > MAX_MESSAGES {
        return Err(errors::MESSAGE_COUNT);
    }
    let mut messages = Vec::with_capacity(raw.len());
    for m in raw {
        let role = m.get("role").and_then(Value::as_str).and_then(Role::parse);
        let (Some(role), Some(Value::String(content))) = (role, m.get("content")) else { return Err(errors::MESSAGE_SHAPE) };
        messages.push(Message::new(role, content.as_str()));
    }
    if messages.last().map(|m| m.role) != Some(Role::User) {
        return Err(errors::LAST_NOT_USER);
    }
    let model = match body.get("model") {
        None => 0,
        Some(m) => m.as_str().and_then(|id| models.iter().position(|s| s.id() == id)).ok_or(errors::MODEL_NOT_FOUND)?,
    };
    let limit = models.get(model).ok_or(errors::MODEL_NOT_FOUND)?.spec.max_tokens;
    let max_tokens = match body.get("max_tokens") {
        None | Some(Value::Null) => limit,
        Some(v) => integer(v).and_then(|n| usize::try_from(n).ok()).ok_or(errors::MAX_TOKENS)?,
    };
    if !(1..=limit).contains(&max_tokens) {
        return Err(errors::MAX_TOKENS);
    }
    Ok(ChatRequest { model, messages, max_tokens, stream: body.get("stream") == Some(&Value::Bool(true)) })
}

/// A JSON number with no fraction (`5` or `5.0`, as JavaScript's
/// `Number.isInteger`).
fn integer(v: &Value) -> Option<i64> {
    if let Some(n) = v.as_i64() {
        return Some(n);
    }
    let f = v.as_f64()?;
    (f.fract() == 0.0 && f.abs() < 1e15).then_some(f as i64)
}

/// The receipt summary sent with every reply (BRIDGE.md, "The darkbloom
/// object").
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Receipt {
    /// Always true: a reply that fails the checks is an error.
    pub verified: bool,
    /// The verifier's trust tier for the Halo.
    pub tier: String,
    /// The Node OS release the Halo attested.
    pub release: String,
    /// The Halo's provider ID.
    pub provider_id: String,
    /// The model that ran.
    pub model: String,
    /// The approved workflow that ran.
    pub workflow: String,
    /// Prompt tokens from the signed receipt.
    pub prompt_tokens: i64,
    /// Completion tokens from the signed receipt.
    pub completion_tokens: i64,
    /// Job start to checked receipt, measured by the bridge.
    pub wall_ms: u64,
    /// How many of the oldest messages the bridge left out.
    pub trimmed_messages: usize,
}

impl Receipt {
    /// The OpenAI `usage` object.
    pub fn usage(&self) -> Value {
        json!({
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.prompt_tokens + self.completion_tokens,
        })
    }

    /// `"length"` when the reply reached `max_tokens`, `"stop"` otherwise.
    pub fn finish_reason(&self, max_tokens: usize) -> &'static str {
        if usize::try_from(self.completion_tokens).is_ok_and(|n| n >= max_tokens) { "length" } else { "stop" }
    }
}

/// The OpenAI response or chunk envelope shared by one request's answers.
#[derive(Debug, Clone)]
pub struct Envelope {
    /// `chatcmpl-…`.
    pub id: String,
    /// Unix seconds.
    pub created: u64,
    /// The model ID.
    pub model: String,
}

impl Envelope {
    fn object(&self, object: &str) -> serde_json::Map<String, Value> {
        let mut m = serde_json::Map::new();
        m.insert("id".to_owned(), json!(self.id));
        m.insert("object".to_owned(), json!(object));
        m.insert("created".to_owned(), json!(self.created));
        m.insert("model".to_owned(), json!(self.model));
        m
    }

    fn chunk(&self, delta: Value, finish: Option<&str>) -> serde_json::Map<String, Value> {
        let mut m = self.object("chat.completion.chunk");
        m.insert("choices".to_owned(), json!([{ "index": 0, "delta": delta, "finish_reason": finish }]));
        m
    }

    /// A stage event: empty delta, `darkbloom.stage` and the provider when
    /// known.
    pub fn stage(&self, stage: &str, provider_id: Option<&str>) -> Value {
        let mut m = self.chunk(json!({}), None);
        let mut d = json!({ "stage": stage });
        if let (Some(p), Value::Object(o)) = (provider_id, &mut d) {
            o.insert("provider_id".to_owned(), json!(p));
        }
        m.insert("darkbloom".to_owned(), d);
        Value::Object(m)
    }

    /// The content event: the whole reply.
    pub fn content(&self, content: &str) -> Value {
        Value::Object(self.chunk(json!({ "role": "assistant", "content": content }), None))
    }

    /// The final event: finish reason, usage and the receipt summary with
    /// `stage: "done"`.
    pub fn done(&self, receipt: &Receipt, max_tokens: usize) -> Value {
        let mut m = self.chunk(json!({}), Some(receipt.finish_reason(max_tokens)));
        m.insert("usage".to_owned(), receipt.usage());
        let mut d = serde_json::to_value(receipt).unwrap_or_else(|_| json!({}));
        if let Value::Object(o) = &mut d {
            o.insert("stage".to_owned(), json!("done"));
        }
        m.insert("darkbloom".to_owned(), d);
        Value::Object(m)
    }

    /// The one JSON response of `stream: false`.
    pub fn completion(&self, content: &str, receipt: &Receipt, max_tokens: usize) -> Value {
        let mut m = self.object("chat.completion");
        m.insert(
            "choices".to_owned(),
            json!([{
                "index": 0,
                "message": { "role": "assistant", "content": content },
                "finish_reason": receipt.finish_reason(max_tokens),
            }]),
        );
        m.insert("usage".to_owned(), receipt.usage());
        m.insert("darkbloom".to_owned(), serde_json::to_value(receipt).unwrap_or_else(|_| json!({})));
        Value::Object(m)
    }
}

/// One Server-Sent Event: `data: <json>` and a blank line. JSON never holds
/// a raw newline, so one `data:` line carries the whole event.
pub fn sse_event(payload: &Value) -> Bytes {
    let mut out = b"data: ".to_vec();
    // Serializing a Value cannot fail.
    let _ = serde_json::to_writer(&mut out, payload);
    out.extend_from_slice(b"\n\n");
    Bytes::from(out)
}

/// The stream's last event.
pub const SSE_DONE: &[u8] = b"data: [DONE]\n\n";
/// The comment line sent while a job runs.
pub const SSE_KEEPALIVE: &[u8] = b": keep-alive\n\n";

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const MODEL: &str = "qwen4-35b-a3b-q4-k-m";

    fn served() -> Vec<Served> {
        vec![Served::new(MODEL, 4).unwrap()]
    }

    fn check(body: &str) -> Result<ChatRequest, BridgeError> {
        validate_chat(body.as_bytes(), &served())
    }

    #[test]
    fn accepts_the_contract_example() {
        let r = check(&format!(
            r#"{{"model":"{MODEL}","messages":[{{"role":"user","content":"Explain."}},{{"role":"assistant","content":"A hash table..."}},{{"role":"user","content":"Show one."}}],"max_tokens":512,"stream":true}}"#
        ))
        .unwrap();
        assert_eq!(r.messages.len(), 3);
        assert_eq!(r.messages[1].role, Role::Assistant);
        assert_eq!(r.messages[2].content, "Show one.");
        assert_eq!(r.max_tokens, 512);
        assert!(r.stream);
    }

    #[test]
    fn defaults_max_tokens_and_stream() {
        let r = check(r#"{"messages":[{"role":"user","content":"Hi"}]}"#).unwrap();
        assert_eq!((r.max_tokens, r.stream), (1024, false));
        let r = check(r#"{"messages":[{"role":"user","content":"Hi"}],"max_tokens":null,"stream":"yes"}"#).unwrap();
        assert_eq!((r.max_tokens, r.stream), (1024, false));
        assert_eq!(check(r#"{"messages":[{"role":"user","content":"Hi"}],"max_tokens":7.0}"#).unwrap().max_tokens, 7);
    }

    #[test]
    fn refuses_bodies_that_break_a_rule() {
        let user = r#"{"role":"user","content":"Hi"}"#;
        let many = vec![user; 65].join(",");
        let cases: Vec<(String, BridgeError)> = vec![
            ("not json".to_owned(), errors::BAD_JSON),
            ("[]".to_owned(), errors::NOT_OBJECT),
            ("{}".to_owned(), errors::MESSAGE_COUNT),
            (r#"{"messages":[]}"#.to_owned(), errors::MESSAGE_COUNT),
            (format!(r#"{{"messages":[{many}]}}"#), errors::MESSAGE_COUNT),
            (r#"{"messages":[{"role":"tool","content":"x"}]}"#.to_owned(), errors::MESSAGE_SHAPE),
            (r#"{"messages":[{"role":"user","content":["x"]}]}"#.to_owned(), errors::MESSAGE_SHAPE),
            (r#"{"messages":[{"role":"user"}]}"#.to_owned(), errors::MESSAGE_SHAPE),
            (r#"{"messages":["Hi"]}"#.to_owned(), errors::MESSAGE_SHAPE),
            (r#"{"messages":[{"role":"user","content":"a"},{"role":"assistant","content":"b"}]}"#.to_owned(), errors::LAST_NOT_USER),
            (format!(r#"{{"model":"other","messages":[{user}]}}"#), errors::MODEL_NOT_FOUND),
            (format!(r#"{{"model":null,"messages":[{user}]}}"#), errors::MODEL_NOT_FOUND),
            (format!(r#"{{"max_tokens":0,"messages":[{user}]}}"#), errors::MAX_TOKENS),
            (format!(r#"{{"max_tokens":1025,"messages":[{user}]}}"#), errors::MAX_TOKENS),
            (format!(r#"{{"max_tokens":-1,"messages":[{user}]}}"#), errors::MAX_TOKENS),
            (format!(r#"{{"max_tokens":1.5,"messages":[{user}]}}"#), errors::MAX_TOKENS),
            (format!(r#"{{"max_tokens":"64","messages":[{user}]}}"#), errors::MAX_TOKENS),
        ];
        for (body, want) in cases {
            assert_eq!(check(&body).unwrap_err(), want, "{body}");
        }
        assert!(check(&format!(r#"{{"messages":[{}]}}"#, vec![user; 64].join(","))).is_ok());
    }

    #[test]
    fn picks_the_named_model_or_the_first_and_checks_its_own_limit() {
        let both = vec![Served::new(MODEL, 4).unwrap(), Served::new("test-plain-7b", 1).unwrap()];
        let pick = |body: &str| validate_chat(body.as_bytes(), &both);
        let user = r#"[{"role":"user","content":"Hi"}]"#;
        let r = pick(&format!(r#"{{"messages":{user}}}"#)).unwrap();
        assert_eq!((r.model, r.max_tokens), (0, 1024));
        let r = pick(&format!(r#"{{"model":"test-plain-7b","messages":{user}}}"#)).unwrap();
        assert_eq!((r.model, r.max_tokens), (1, 256));
        assert_eq!(pick(&format!(r#"{{"model":"test-plain-7b","max_tokens":257,"messages":{user}}}"#)).unwrap_err(), errors::MAX_TOKENS);
        assert_eq!(pick(&format!(r#"{{"model":"{MODEL}","max_tokens":257,"messages":{user}}}"#)).unwrap().max_tokens, 257);
        // A model with a table row that this bridge does not serve, and one
        // with no row, are both unknown here.
        assert_eq!(check(&format!(r#"{{"model":"test-plain-7b","messages":{user}}}"#)).unwrap_err(), errors::MODEL_NOT_FOUND);
        assert_eq!(pick(&format!(r#"{{"model":"deepseek-v4.1","messages":{user}}}"#)).unwrap_err(), errors::MODEL_NOT_FOUND);
        assert_eq!(pick(&format!(r#"{{"model":7,"messages":{user}}}"#)).unwrap_err(), errors::MODEL_NOT_FOUND);
    }

    #[test]
    fn error_codes_have_the_contract_status_and_type() {
        let table = [
            (errors::NOT_JSON, 415, "invalid_request"),
            (errors::TOO_LARGE, 413, "invalid_request"),
            (errors::BAD_JSON, 400, "invalid_request"),
            (errors::PROMPT_TOO_LONG, 400, "prompt_too_long"),
            (errors::FORBIDDEN_ORIGIN, 403, "forbidden_origin"),
            (errors::FORBIDDEN_HOST, 403, "forbidden_origin"),
            (errors::NOT_FOUND, 404, "not_found"),
            (errors::MODEL_NOT_FOUND, 404, "model_not_found"),
            (errors::BUSY, 429, "busy"),
            (errors::BRIDGE_ERROR, 500, "bridge_error"),
            (errors::JOB_FAILED, 502, "job_failed"),
            (errors::RECEIPT_UNVERIFIED, 502, "receipt_unverified"),
            (errors::GRID_UNREACHABLE, 503, "grid_unreachable"),
            (errors::NO_PROVIDER, 503, "no_provider"),
            (errors::TIMEOUT, 504, "timeout"),
        ];
        for (e, status, code) in table {
            assert_eq!((e.status, e.code), (status, code));
            let body = e.body();
            assert_eq!(body["error"]["code"], code);
            assert_eq!(body["error"]["type"], if status >= 500 { "server_error" } else { "invalid_request_error" });
            assert!(body["error"]["message"].is_string());
        }
    }

    fn receipt(completion_tokens: i64) -> Receipt {
        Receipt {
            verified: true,
            tier: "attested".to_owned(),
            release: "darkbloom-nodeos@0.1.0-demo#svn1".to_owned(),
            provider_id: "07d64da64e52041a502d883e5dce059f".to_owned(),
            model: MODEL.to_owned(),
            workflow: "llama-text-greedy-v1".to_owned(),
            prompt_tokens: 122,
            completion_tokens,
            wall_ms: 25635,
            trimmed_messages: 0,
        }
    }

    fn env() -> Envelope {
        Envelope { id: "chatcmpl-1".to_owned(), created: 1_796_585_896, model: MODEL.to_owned() }
    }

    #[test]
    fn sse_events_are_one_data_line_and_a_blank_line() {
        let e = env();
        let frame = sse_event(&e.content("line one\nline two"));
        let text = std::str::from_utf8(&frame).unwrap();
        assert!(text.starts_with("data: {") && text.ends_with("}\n\n"), "{text:?}");
        assert_eq!(text.matches('\n').count(), 2, "a raw newline split the event: {text:?}");
        let v: Value = serde_json::from_str(text.strip_prefix("data: ").unwrap().trim_end()).unwrap();
        assert_eq!(v["choices"][0]["delta"]["content"], "line one\nline two");
        assert_eq!(SSE_DONE, b"data: [DONE]\n\n");
        assert_eq!(SSE_KEEPALIVE, b": keep-alive\n\n");
    }

    #[test]
    fn chunks_have_the_contract_shape() {
        let e = env();
        let s = e.stage("verifying", Some("07d64da6"));
        assert_eq!(s["object"], "chat.completion.chunk");
        assert_eq!((s["id"].as_str(), s["created"].as_u64(), s["model"].as_str()), (Some("chatcmpl-1"), Some(1_796_585_896), Some(MODEL)));
        assert_eq!(s["choices"], json!([{ "index": 0, "delta": {}, "finish_reason": null }]));
        assert_eq!(s["darkbloom"], json!({ "stage": "verifying", "provider_id": "07d64da6" }));
        assert_eq!(e.stage("running", None)["darkbloom"], json!({ "stage": "running" }));

        let c = e.content("A hash table is …");
        assert_eq!(c["choices"][0]["delta"], json!({ "role": "assistant", "content": "A hash table is …" }));
        assert!(c.get("darkbloom").is_none());

        let d = e.done(&receipt(64), 1024);
        assert_eq!(d["choices"], json!([{ "index": 0, "delta": {}, "finish_reason": "stop" }]));
        assert_eq!(d["usage"], json!({ "prompt_tokens": 122, "completion_tokens": 64, "total_tokens": 186 }));
        assert_eq!(
            d["darkbloom"],
            json!({
                "stage": "done", "verified": true, "tier": "attested", "release": "darkbloom-nodeos@0.1.0-demo#svn1",
                "provider_id": "07d64da64e52041a502d883e5dce059f", "model": MODEL, "workflow": "llama-text-greedy-v1",
                "prompt_tokens": 122, "completion_tokens": 64, "wall_ms": 25635, "trimmed_messages": 0,
            })
        );
        assert_eq!(e.done(&receipt(1024), 1024)["choices"][0]["finish_reason"], "length");

        let one = e.completion("Hi", &receipt(5), 5);
        assert_eq!(one["object"], "chat.completion");
        assert_eq!(one["choices"][0]["message"], json!({ "role": "assistant", "content": "Hi" }));
        assert_eq!(one["choices"][0]["finish_reason"], "length");
        assert!(one["darkbloom"].get("stage").is_none());
        assert_eq!(one["darkbloom"]["verified"], true);
    }
}
