//! The protocol between provider agents, the coordinator and consumers.
//!
//! Provider <-> coordinator: JSON text frames over an outbound WebSocket
//! from the provider (no inbound ports on the provider; NAT friendly).
//! Consumer <-> coordinator: HTTP JSON plus a binary result stream.

#![forbid(unsafe_code)]

use db_gojson::GoTime;
use db_release::Inclusion;
use db_sealbox::Sealed;
use db_tpmattest::{Check, Evidence, Tier, Verdict};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The provider protocol version.
pub const PROTOCOL: &str = "darkbloom-amd/provider/v0";

/// Message types.
pub mod msg {
    // provider -> coordinator
    /// [`super::Hello`].
    pub const HELLO: &str = "hello";
    /// [`super::CredentialResponse`].
    pub const CREDENTIAL_RESPONSE: &str = "credential_response";
    /// [`super::Attestation`].
    pub const ATTESTATION: &str = "attestation";
    /// [`super::JobAccepted`].
    pub const JOB_ACCEPTED: &str = "job_accepted";
    /// [`super::JobProgress`].
    pub const JOB_PROGRESS: &str = "job_progress";
    /// [`super::JobChunk`].
    pub const JOB_CHUNK: &str = "job_chunk";
    /// [`super::JobDone`].
    pub const JOB_DONE: &str = "job_done";
    /// [`super::JobError`].
    pub const JOB_ERROR: &str = "job_error";
    /// [`super::Telemetry`].
    pub const TELEMETRY: &str = "telemetry";
    /// [`super::Screen`] (display proof images only).
    pub const SCREEN: &str = "screen";
    // coordinator -> provider
    /// [`super::Welcome`].
    pub const WELCOME: &str = "welcome";
    /// [`super::CredentialChallenge`].
    pub const CREDENTIAL_CHALLENGE: &str = "credential_challenge";
    /// [`super::AttestChallenge`].
    pub const ATTEST_CHALLENGE: &str = "attest_challenge";
    /// [`super::Lease`].
    pub const LEASE: &str = "lease";
    /// [`super::Job`].
    pub const JOB: &str = "job";
    /// [`super::JobCancel`].
    pub const JOB_CANCEL: &str = "job_cancel";
    /// [`super::ErrorMsg`].
    pub const ERROR: &str = "error";
    /// [`super::Live`].
    pub const LIVE: &str = "live";
}

/// Encodes a frame or API body exactly like Go's `json.Marshal`.
pub fn marshal<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, serde_json::Error> {
    db_gojson::to_vec(v)
}

/// Peeks at a frame's type (unknown fields allowed).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Typed {
    /// Message type.
    #[serde(rename = "type")]
    pub msg_type: String,
}

/// Peeks at a job frame's job ID (unknown fields allowed).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct JobHead {
    /// Job ID.
    pub job_id: String,
}

/// A model a provider serves.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ModelCap {
    /// Model ID.
    pub id: String,
    /// `"image"` or `"video"`.
    pub kind: String,
    /// Workflows.
    #[serde(with = "db_gojson::nil_vec")]
    pub workflows: Vec<String>,
    /// Max width.
    pub max_width: i64,
    /// Max height.
    pub max_height: i64,
    /// Max steps.
    pub max_steps: i64,
    /// Max frames (video).
    #[serde(skip_serializing_if = "db_gojson::is_zero_i64")]
    pub max_frames: i64,
    /// Maximum generated tokens for text models (zero for media models).
    #[serde(skip_serializing_if = "db_gojson::is_zero_i64")]
    pub max_tokens: i64,
}

/// The provider's first frame.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Hello {
    /// [`msg::HELLO`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// [`PROTOCOL`].
    pub protocol: String,
    /// Pairing token.
    pub account_token: String,
    /// Agent version.
    pub agent_version: String,
    /// `"hardware"` or `"swtpm"`.
    pub tpm_mode: String,
    /// EK TPMT_PUBLIC.
    #[serde(with = "db_gojson::b64")]
    pub ek_public: Vec<u8>,
    /// EK certificate.
    #[serde(with = "db_gojson::b64")]
    pub ek_cert: Vec<u8>,
    /// On-chip ICAs.
    #[serde(with = "db_gojson::b64_list")]
    pub ek_icas: Vec<Vec<u8>>,
    /// AK TPMT_PUBLIC.
    #[serde(with = "db_gojson::b64")]
    pub ak_public: Vec<u8>,
    /// Models served.
    #[serde(with = "db_gojson::nil_vec")]
    pub models: Vec<ModelCap>,
    /// GPU target.
    pub gpu: String,
}

/// Binds the connection to an account and a session.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Welcome {
    /// [`msg::WELCOME`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Session.
    pub session_id: String,
    /// Account.
    pub account_id: String,
    /// Provider ID (from the EK).
    pub provider_id: String,
    /// Challenge interval (s).
    #[serde(rename = "challenge_interval_s")]
    pub challenge_interval: i64,
    /// Lease TTL (s).
    #[serde(rename = "lease_ttl_s")]
    pub lease_ttl: i64,
}

/// TPM2_MakeCredential output for the provider's AK. `request_id` is set
/// when a consumer made the challenge (relayed by the coordinator, which
/// cannot answer it because it lacks the EK).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CredentialChallenge {
    /// [`msg::CREDENTIAL_CHALLENGE`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Consumer request this challenge belongs to.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub request_id: String,
    /// TPM2B_ID_OBJECT contents.
    #[serde(with = "db_gojson::b64")]
    pub id_object: Vec<u8>,
    /// TPM2B_ENCRYPTED_SECRET contents.
    #[serde(with = "db_gojson::b64")]
    pub enc_secret: Vec<u8>,
}

/// Returns the activated secret.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CredentialResponse {
    /// [`msg::CREDENTIAL_RESPONSE`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// The consumer request being answered.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub request_id: String,
    /// Recovered secret (zeroized on drop).
    #[serde(with = "db_gojson::b64_zeroizing")]
    pub secret: Zeroizing<Vec<u8>>,
}

/// A consumer's own credential-activation challenge
/// (`POST /v1/providers/{id}/activate`). Decoded strictly.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ActivateRequest {
    /// TPM2B_ID_OBJECT contents.
    #[serde(with = "db_gojson::b64")]
    pub id_object: Vec<u8>,
    /// TPM2B_ENCRYPTED_SECRET contents.
    #[serde(with = "db_gojson::b64")]
    pub enc_secret: Vec<u8>,
}

/// The provider TPM's answer to an [`ActivateRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ActivateResponse {
    /// The recovered secret (empty when the TPM could not activate; zeroized
    /// on drop).
    #[serde(with = "db_gojson::b64_zeroizing")]
    pub secret: Zeroizing<Vec<u8>>,
}

/// Asks for a fresh quote.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AttestChallenge {
    /// [`msg::ATTEST_CHALLENGE`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Nonce.
    #[serde(with = "db_gojson::b64")]
    pub nonce: Vec<u8>,
    /// PCRs to quote (Go ints; validated by the agent).
    #[serde(with = "db_gojson::nil_vec")]
    pub pcrs: Vec<i64>,
}

/// Answers an [`AttestChallenge`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Attestation {
    /// [`msg::ATTESTATION`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// The challenge nonce.
    #[serde(with = "db_gojson::b64")]
    pub nonce: Vec<u8>,
    /// Statement JSON.
    #[serde(with = "db_gojson::b64")]
    pub statement: Vec<u8>,
    /// TPMS_ATTEST.
    #[serde(with = "db_gojson::b64")]
    pub quote_attest: Vec<u8>,
    /// TPMT_SIGNATURE.
    #[serde(with = "db_gojson::b64")]
    pub quote_sig: Vec<u8>,
    /// Event log.
    #[serde(with = "db_gojson::b64")]
    pub event_log: Vec<u8>,
}

/// Grants (or extends) the right to receive jobs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Lease {
    /// [`msg::LEASE`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Lease ID.
    pub lease_id: String,
    /// Tier.
    pub tier: Tier,
    /// Expiry.
    pub expires_at: GoTime,
    /// Release ID.
    pub release: String,
    /// Verdict checks.
    #[serde(skip_serializing_if = "Vec::is_empty", deserialize_with = "db_gojson::null_default")]
    pub checks: Vec<Check>,
}

/// A terminal error.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ErrorMsg {
    /// [`msg::ERROR`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Message.
    pub message: String,
}

/// The plaintext routing metadata of a job. It is also the HPKE additional
/// authenticated data, so the provider rejects a job whose sealed request
/// disagrees with what the coordinator routed and priced. Decoded strictly.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JobMeta {
    /// Version (1).
    pub v: i64,
    /// Job ID.
    pub job_id: String,
    /// Provider.
    pub provider_id: String,
    /// Provider session the job is sealed for.
    pub session_id: String,
    /// Model.
    pub model: String,
    /// Workflow.
    pub workflow: String,
    /// `"image"` or `"video"`.
    pub kind: String,
    /// Width.
    pub width: i64,
    /// Height.
    pub height: i64,
    /// Steps.
    pub steps: i64,
    /// Frames (video).
    #[serde(skip_serializing_if = "db_gojson::is_zero_i64")]
    pub frames: i64,
    /// Frames per second (video).
    #[serde(skip_serializing_if = "db_gojson::is_zero_i64")]
    pub fps: i64,
    /// Generated-token limit for text jobs (zero for media jobs).
    #[serde(skip_serializing_if = "db_gojson::is_zero_i64")]
    pub max_tokens: i64,
    /// Creation time.
    pub created_at: GoTime,
}

/// The sealed part of a job. Zeroized on drop (prompt and input image are
/// the private content).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct JobRequest {
    /// Version (1).
    #[serde(default)]
    pub v: i64,
    /// Job ID.
    #[serde(default)]
    pub job_id: String,
    /// Model.
    #[serde(default)]
    pub model: String,
    /// Workflow.
    #[serde(default)]
    pub workflow: String,
    /// Prompt.
    #[serde(default)]
    pub prompt: String,
    /// Negative prompt.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub negative_prompt: String,
    /// Seed.
    #[serde(default)]
    pub seed: i64,
    /// Width.
    #[serde(default)]
    pub width: i64,
    /// Height.
    #[serde(default)]
    pub height: i64,
    /// Steps.
    #[serde(default)]
    pub steps: i64,
    /// Frames (video).
    #[serde(default, skip_serializing_if = "db_gojson::is_zero_i64")]
    pub frames: i64,
    /// Frames per second (video).
    #[serde(default, skip_serializing_if = "db_gojson::is_zero_i64")]
    pub fps: i64,
    /// Generated-token limit, authenticated against the routing metadata.
    #[serde(default, skip_serializing_if = "db_gojson::is_zero_i64")]
    pub max_tokens: i64,
    /// Optional input image.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "db_gojson::b64")]
    pub input_image: Vec<u8>,
    /// Hides the prompt length from anyone who sees the ciphertext size:
    /// clients fill the request up to a size bucket (see [`pad_request`]).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pad: String,
}

/// Smallest padded request size; larger requests pad to the next power of two.
pub const REQUEST_PAD_BUCKET: usize = 4096;

/// Returns the request encoded and padded to the next bucket (powers of two
/// from [`REQUEST_PAD_BUCKET`]), so the sealed size reveals only a coarse
/// class. Byte-identical to Go's `wire.PadRequest`; `r.pad` is left empty.
pub fn pad_request(r: &mut JobRequest) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
    // `"pad":""` plus its separating comma; the pad (spaces, never escaped)
    // fills the rest of the bucket.
    const PAD_FIELD: usize = r#","pad":"""#.len();
    r.pad = String::new();
    let plain = Zeroizing::new(marshal(r)?);
    let mut target = REQUEST_PAD_BUCKET;
    while target < plain.len() + 16 {
        target = target.saturating_mul(2);
    }
    r.pad = " ".repeat(target - plain.len() - PAD_FIELD);
    let out = marshal(r).map(Zeroizing::new);
    r.pad = String::new();
    out
}

impl std::fmt::Debug for JobRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobRequest")
            .field("job_id", &self.job_id)
            .field("model", &self.model)
            .field("workflow", &self.workflow)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("steps", &self.steps)
            .finish_non_exhaustive()
    }
}

/// Bound on prompt bytes.
pub const MAX_PROMPT_BYTES: usize = 8 << 10;
/// Bound on input image bytes.
pub const MAX_INPUT_IMAGE_BYTES: usize = 16 << 20;
/// Smallest side.
pub const MIN_SIDE: i64 = 256;
/// Largest side.
pub const MAX_SIDE: i64 = 2048;
/// Most steps.
pub const MAX_STEPS: i64 = 64;
/// Most video frames.
pub const MAX_FRAMES: i64 = 241;
/// Maximum generated-token limit accepted by the private text pilot.
pub const MAX_TEXT_TOKENS: i64 = 1024;

/// A job request or metadata that fails validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("wire: {0}")]
pub struct ValidationError(pub String);

impl JobRequest {
    /// Validates a decrypted request against its routing metadata.
    pub fn check_against(&self, m: &JobMeta) -> Result<(), ValidationError> {
        if self.v != 1 || m.v != 1 {
            return Err(ValidationError("unknown job version".to_owned()));
        }
        if self.job_id != m.job_id
            || self.model != m.model
            || self.workflow != m.workflow
            || self.width != m.width
            || self.height != m.height
            || self.steps != m.steps
            || self.frames != m.frames
            || self.fps != m.fps
            || self.max_tokens != m.max_tokens
        {
            return Err(ValidationError("sealed request does not match its routing metadata".to_owned()));
        }
        if self.prompt.is_empty() || self.prompt.len() > MAX_PROMPT_BYTES || self.negative_prompt.len() > MAX_PROMPT_BYTES {
            return Err(ValidationError("prompt length out of range".to_owned()));
        }
        if self.input_image.len() > MAX_INPUT_IMAGE_BYTES {
            return Err(ValidationError("input image too large".to_owned()));
        }
        if m.kind == "text" && (!self.input_image.is_empty() || !self.negative_prompt.is_empty()) {
            return Err(ValidationError("text jobs cannot contain media inputs".to_owned()));
        }
        m.validate()
    }
}

impl JobMeta {
    /// Checks routing metadata bounds.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.v != 1 || self.job_id.is_empty() || self.job_id.len() > 64 || self.model.is_empty() || self.workflow.is_empty() {
            return Err(ValidationError("incomplete job metadata".to_owned()));
        }
        if self.kind == "text" {
            if [self.width, self.height, self.steps, self.frames, self.fps].iter().any(|v| *v != 0)
                || !(1..=MAX_TEXT_TOKENS).contains(&self.max_tokens)
            {
                return Err(ValidationError("text token limit or media fields out of range".to_owned()));
            }
            return Ok(());
        }
        if self.max_tokens != 0 {
            return Err(ValidationError("media jobs cannot contain text limits".to_owned()));
        }
        let side_ok = |s: i64| (MIN_SIDE..=MAX_SIDE).contains(&s) && s % 16 == 0;
        if !side_ok(self.width) || !side_ok(self.height) {
            return Err(ValidationError(format!("size {}x{} out of range", self.width, self.height)));
        }
        if !(1..=MAX_STEPS).contains(&self.steps) {
            return Err(ValidationError(format!("steps {} out of range", self.steps)));
        }
        match self.kind.as_str() {
            "image" => {
                if self.frames != 0 {
                    return Err(ValidationError("image jobs have no frames".to_owned()));
                }
            }
            "video" => {
                if !(1..=MAX_FRAMES).contains(&self.frames) || !(1..=60).contains(&self.fps) {
                    return Err(ValidationError("video frames/fps out of range".to_owned()));
                }
            }
            other => return Err(ValidationError(format!("unknown job kind {other:?}"))),
        }
        Ok(())
    }
}

/// Dispatches a sealed job to a provider.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Job {
    /// [`msg::JOB`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Job ID.
    pub job_id: String,
    /// Exact routing metadata bytes (the HPKE AAD).
    #[serde(with = "db_gojson::b64")]
    pub meta: Vec<u8>,
    /// Sealed request.
    pub sealed: Sealed,
}

/// Acknowledges a job.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct JobAccepted {
    /// [`msg::JOB_ACCEPTED`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Job ID.
    pub job_id: String,
}

/// Reports progress (metadata only).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct JobProgress {
    /// [`msg::JOB_PROGRESS`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Job ID.
    pub job_id: String,
    /// Current step.
    pub step: i64,
    /// Total steps.
    pub total: i64,
}

/// Carries one sealed result chunk.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct JobChunk {
    /// [`msg::JOB_CHUNK`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Job ID.
    pub job_id: String,
    /// Sequence number.
    pub seq: u64,
    /// Ciphertext.
    #[serde(with = "db_gojson::b64")]
    pub data: Vec<u8>,
}

/// Ends a job with a signed receipt.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct JobDone {
    /// [`msg::JOB_DONE`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Job ID.
    pub job_id: String,
    /// Receipt JSON (exact signed bytes).
    #[serde(with = "db_gojson::b64")]
    pub receipt: Vec<u8>,
    /// Ed25519 signature by the attested receipt key.
    #[serde(with = "db_gojson::b64")]
    pub receipt_sig: Vec<u8>,
}

/// Ends a job without a result. Carries only a fixed code and the fixed
/// text for it ([`error_text`]): failure details can contain request
/// content, so they stay in the provider's local log.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct JobError {
    /// [`msg::JOB_ERROR`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Job ID.
    pub job_id: String,
    /// Fixed error code.
    pub code: String,
    /// Fixed text for the code.
    pub message: String,
}

/// Cancels a job.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct JobCancel {
    /// [`msg::JOB_CANCEL`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Job ID.
    pub job_id: String,
}

/// Job error codes.
pub mod codes {
    /// Duplicate job or queue full.
    pub const REJECTED: &str = "rejected";
    /// Metadata does not parse or names another job.
    pub const BAD_META: &str = "bad_meta";
    /// Sealed for another provider session.
    pub const WRONG_SESSION: &str = "wrong_session";
    /// Does not open with the attested key.
    pub const DECRYPT: &str = "decrypt";
    /// Sealed request does not parse.
    pub const BAD_REQUEST: &str = "bad_request";
    /// Sealed request differs from its metadata.
    pub const META_MISMATCH: &str = "meta_mismatch";
    /// Cancelled or timed out.
    pub const CANCELLED: &str = "cancelled";
    /// The engine failed.
    pub const ENGINE: &str = "engine";
    /// The engine did not come back from its per-job restart in time.
    pub const ENGINE_UNAVAILABLE: &str = "engine_unavailable";
    /// Result sealing failed.
    pub const SEAL: &str = "seal";
}

/// The only text a provider may attach to a job error: a fixed message per
/// code, so failures cannot carry request content.
pub fn error_text(code: &str) -> &'static str {
    match code {
        "rejected" => "provider rejected the job (duplicate or queue full)",
        "bad_meta" | "meta_mismatch" | "wrong_session" | "bad_request" => "job does not match its routing metadata or session",
        "decrypt" => "job does not open with the attested key",
        "cancelled" => "job cancelled",
        "engine" => "generation failed",
        "engine_unavailable" => "engine unavailable (restarting)",
        "seal" => "result sealing failed",
        _ => "job failed",
    }
}

/// `POST /v1/images/generations` and `/v1/videos/generations`: an
/// OpenAI-style request to the trusted coordinator, which seals the job to an
/// attested provider. Decoded strictly; the prompts are zeroized on drop.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct GenerateRequest {
    /// Model ID.
    #[serde(default, deserialize_with = "db_gojson::null_default")]
    pub model: String,
    /// Prompt.
    #[serde(default, deserialize_with = "db_gojson::null_default")]
    pub prompt: String,
    /// Negative prompt.
    #[serde(default, deserialize_with = "db_gojson::null_default", skip_serializing_if = "String::is_empty")]
    pub negative_prompt: String,
    /// "WIDTHxHEIGHT" (default 1024x1024 images, 832x480 video).
    #[serde(default, deserialize_with = "db_gojson::null_default", skip_serializing_if = "String::is_empty")]
    pub size: String,
    /// Steps (0 = model default).
    #[serde(default, deserialize_with = "db_gojson::null_default", skip_serializing_if = "db_gojson::is_zero_i64")]
    pub steps: i64,
    /// Seed (0 = random).
    #[serde(default, deserialize_with = "db_gojson::null_default", skip_serializing_if = "db_gojson::is_zero_i64")]
    pub seed: i64,
    /// Video frames (0 = 33).
    #[serde(default, deserialize_with = "db_gojson::null_default", skip_serializing_if = "db_gojson::is_zero_i64")]
    pub frames: i64,
    /// Video frames per second (0 = 16).
    #[serde(default, deserialize_with = "db_gojson::null_default", skip_serializing_if = "db_gojson::is_zero_i64")]
    pub fps: i64,
}

/// The coordinator-sealed API's answer: the result inline (base64) and where
/// and under which attestation the job ran.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GenerateResponse {
    /// Unix seconds.
    pub created: i64,
    /// One output.
    pub data: Vec<GeneratedObject>,
    /// Provenance.
    #[serde(rename = "darkbloom")]
    pub provenance: Provenance,
}

/// One output; the content is zeroized on drop.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GeneratedObject {
    /// Base64 (standard, padded) content.
    #[serde(default)]
    pub b64_json: String,
    /// MIME type.
    #[serde(default)]
    pub mime_type: String,
}

/// Debug output for private content: its size, never the content.
pub struct Redacted(pub usize);

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<redacted {} bytes>", self.0)
    }
}

impl std::fmt::Debug for GenerateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenerateRequest")
            .field("model", &self.model)
            .field("prompt", &Redacted(self.prompt.len()))
            .field("negative_prompt", &Redacted(self.negative_prompt.len()))
            .field("size", &self.size)
            .field("steps", &self.steps)
            .field("seed", &self.seed)
            .field("frames", &self.frames)
            .field("fps", &self.fps)
            .finish()
    }
}

impl std::fmt::Debug for GeneratedObject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedObject").field("b64_json", &Redacted(self.b64_json.len())).field("mime_type", &self.mime_type).finish()
    }
}

/// Where and under which attestation a job ran.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Provenance {
    /// Provider ID.
    pub provider_id: String,
    /// Attested tier.
    pub tier: String,
    /// Release ID.
    pub release: String,
    /// Whether decryption needed the provider TPM's PolicyPCR-gated ECDH.
    pub tpm_bound_decryption: bool,
    /// Billable units (from the routed metadata).
    pub units: Units,
    /// Coordinator-side wall time, Go duration syntax.
    pub elapsed: String,
}

/// What the consumer is billed for.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Units {
    /// Images.
    #[serde(skip_serializing_if = "db_gojson::is_zero_i64")]
    pub images: i64,
    /// Megapixels.
    #[serde(skip_serializing_if = "db_gojson::is_zero_f64")]
    pub megapixels: f64,
    /// Steps.
    pub steps: i64,
    /// Seconds of video.
    #[serde(skip_serializing_if = "db_gojson::is_zero_f64")]
    pub video_seconds: f64,
    /// GPU time.
    #[serde(rename = "gpu_ms")]
    pub gpu_millis: i64,
    /// Input tokens reported by the approved text engine.
    #[serde(skip_serializing_if = "db_gojson::is_zero_i64")]
    pub prompt_tokens: i64,
    /// Generated tokens reported by the approved text engine.
    #[serde(skip_serializing_if = "db_gojson::is_zero_i64")]
    pub completion_tokens: i64,
}

/// A bounded, one-prompt text generation request to the trusted coordinator.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct GenerateTextRequest {
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub max_tokens: i64,
    #[serde(default)]
    pub seed: i64,
}

impl std::fmt::Debug for GenerateTextRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenerateTextRequest")
            .field("model", &self.model)
            .field("prompt", &Redacted(self.prompt.len()))
            .field("max_tokens", &self.max_tokens)
            .finish_non_exhaustive()
    }
}

/// Text token accounting; content is never included in these metadata.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize)]
pub struct TextUsage {
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
}

/// A text result from the trusted-coordinator API. The consumer-sealed API
/// transports the same text in encrypted result chunks instead.
#[derive(Clone, PartialEq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GenerateTextResponse {
    pub id: String,
    pub model: String,
    pub text: String,
    pub usage: TextUsage,
    #[serde(rename = "darkbloom")]
    #[zeroize(skip)]
    pub provenance: Provenance,
}

impl std::fmt::Debug for GenerateTextResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenerateTextResponse")
            .field("id", &self.id)
            .field("model", &self.model)
            .field("text", &Redacted(self.text.len()))
            .field("usage", &self.usage)
            .finish_non_exhaustive()
    }
}

/// Signed by the provider's attested receipt key. The coordinator bills from
/// receipts without seeing prompts or outputs; consumers can check that
/// their result came from the attested provider. Decoded strictly.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Receipt {
    /// Version (1).
    pub v: i64,
    /// Job ID.
    pub job_id: String,
    /// Provider.
    pub provider_id: String,
    /// Session.
    pub session_id: String,
    /// Release ID of the lease.
    pub release: String,
    /// Model.
    pub model: String,
    /// Workflow.
    pub workflow: String,
    /// SHA-256 of the exact metadata bytes.
    pub meta_sha256: String,
    /// [`request_digest`] of the sealed request.
    pub request_sha256: String,
    /// [`result_digest`] of the delivered chunks.
    pub result_sha256: String,
    /// Total ciphertext bytes.
    pub result_bytes: i64,
    /// Result MIME type.
    pub result_mime: String,
    /// Units.
    pub units: Units,
    /// Start time.
    pub started_at: GoTime,
    /// Finish time.
    pub finished_at: GoTime,
}

/// A provider as listed to consumers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProviderInfo {
    /// Provider.
    pub provider_id: String,
    /// Session.
    pub session_id: String,
    /// Tier.
    pub tier: Tier,
    /// Release.
    pub release: String,
    /// Lease expiry.
    pub lease_until: GoTime,
    /// Models.
    #[serde(with = "db_gojson::nil_vec")]
    pub models: Vec<ModelCap>,
    /// Job KEM.
    pub job_kem: String,
    /// GPU.
    pub gpu: String,
    /// TPM mode.
    pub tpm_mode: String,
}

/// The coordinator's signed record that an AK was activated against an EK
/// with a verified AMD (or dev) chain: the one fact a consumer cannot
/// re-derive. Decoded strictly.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Enrollment {
    /// Version (1).
    pub v: i64,
    /// Provider.
    pub provider_id: String,
    /// Device identity.
    pub device_id: String,
    /// SHA-256 of the EK TPMT_PUBLIC.
    pub ek_public_sha256: String,
    /// AK name.
    #[serde(with = "db_gojson::b64")]
    pub ak_name: Vec<u8>,
    /// Endorsement root.
    pub root: String,
    /// Root kind.
    pub root_kind: String,
    /// Session.
    pub session_id: String,
    /// Activation time.
    pub activated_at: GoTime,
}

/// A JSON payload with an Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SignedBlob {
    /// Payload bytes.
    #[serde(with = "db_gojson::b64")]
    pub payload: Vec<u8>,
    /// Signature.
    #[serde(with = "db_gojson::b64")]
    pub sig: Vec<u8>,
    /// Signing key ID.
    pub keyid: String,
}

/// Lets a consumer verify a provider before sealing a job.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AttestationBundle {
    /// Provider.
    pub provider_id: String,
    /// Session.
    pub session_id: String,
    /// Evidence (quote over the consumer's nonce when requested).
    pub evidence: Evidence,
    /// Signed enrollment record.
    pub enrollment: SignedBlob,
    /// Release envelope with its log inclusion proof.
    pub release: Option<Inclusion>,
    /// The coordinator's verdict (informational).
    pub verdict: Option<Verdict>,
    /// Lease expiry.
    pub lease_until: GoTime,
}

/// Publishes the coordinator's keys and policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CoordinatorInfo {
    /// Enrollment record signing key.
    #[serde(with = "db_gojson::b64")]
    pub enrollment_key: Vec<u8>,
    /// Release-log key.
    #[serde(with = "db_gojson::b64")]
    pub release_log_key: Vec<u8>,
    /// Trusted release keys by key ID.
    #[serde(with = "b64_map")]
    pub release_keys: BTreeMap<String, Vec<u8>>,
    /// SVN floor.
    pub min_svn: u32,
    /// Whether dev releases are accepted.
    pub allow_dev: bool,
}

/// A consumer's sealed job. Decoded strictly.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SubmitJob {
    /// Provider.
    pub provider_id: String,
    /// Exact metadata bytes.
    #[serde(with = "db_gojson::b64")]
    pub meta: Vec<u8>,
    /// Sealed request.
    pub sealed: Sealed,
}

/// A job's status.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct JobStatus {
    /// Job ID.
    pub job_id: String,
    /// queued, running, done, error.
    pub state: String,
    /// Current step.
    #[serde(skip_serializing_if = "db_gojson::is_zero_i64")]
    pub step: i64,
    /// Total steps.
    #[serde(skip_serializing_if = "db_gojson::is_zero_i64")]
    pub total: i64,
    /// Receipt.
    #[serde(skip_serializing_if = "Vec::is_empty", with = "db_gojson::b64")]
    pub receipt: Vec<u8>,
    /// Receipt signature.
    #[serde(skip_serializing_if = "Vec::is_empty", with = "db_gojson::b64")]
    pub receipt_sig: Vec<u8>,
    /// Error.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Chunks held.
    pub chunks: i64,
}

/// GPU load, memory and monitor state from the provider's amdgpu sysfs,
/// sent every 2 s after the first lease. Display data only: it never changes
/// admission, routing or billing. A field the device does not expose is left
/// out.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Telemetry {
    /// [`msg::TELEMETRY`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// `gpu_busy_percent` (0..=100).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gpu_busy_pct: Option<i64>,
    /// VRAM plus GTT in use (the Halo has unified memory).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_used_bytes: Option<i64>,
    /// VRAM plus GTT size.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_total_bytes: Option<i64>,
    /// Whether a connector of the amdgpu card has a monitor (`status` is
    /// `connected`). Absent when no connector is readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_connected: Option<bool>,
    /// Whether a connected connector is driven by a CRTC (`enabled` is
    /// `enabled`): something set a mode on the monitor. Absent with
    /// [`Self::display_connected`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_lit: Option<bool>,
    /// Whether the kiosk unit is running (systemd `ActiveState` is
    /// `active`). Kiosk images only. The kernel console also lights the
    /// monitor, so this, not [`Self::display_lit`], shows the kiosk runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kiosk_active: Option<bool>,
    /// How often systemd restarted the kiosk unit since boot (`NRestarts`).
    /// Kiosk images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kiosk_restarts: Option<i64>,
    /// The kiosk unit's `Result` (`success`, `exit-code`, `signal`,
    /// `core-dump`, `resources`, ...). Kiosk images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kiosk_result: Option<String>,
    /// How the kiosk's main process last ended (`ExecMainCode`: `exited`,
    /// `killed` or `dumped`). Kiosk images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kiosk_exit_code: Option<String>,
    /// Its exit status or signal number (`ExecMainStatus`). Kiosk images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kiosk_exit_status: Option<i64>,
    /// The kiosk unit's `SubState` (`running`, `auto-restart`, ...). Kiosk
    /// images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kiosk_substate: Option<String>,
    /// Whether the display node's device unit, which the kiosk unit binds
    /// to, is active. Kiosk images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_device_active: Option<bool>,
    /// The display node's kernel name (`card0`), from its device unit. The
    /// kiosk binds the node at `/dev/dri/card0`. Kiosk images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_node: Option<String>,
    /// The end of the kiosk's stderr since its last start (cage's and cog's
    /// error messages), at most [`KIOSK_STDERR_MAX`] bytes of printable
    /// ASCII and newlines ([`kiosk_stderr_tail`]). Kiosk-written text.
    /// Kiosk images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kiosk_stderr_tail: Option<String>,
    /// How often the agent wrote the kiosk's `live.json` since it started.
    /// Kiosk images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub feed_writes: Option<i64>,
    /// The last reason a `live.json` write failed or was skipped (at most
    /// [`FEED_ERROR_MAX`] printable ASCII bytes, [`short_text`]). Kiosk images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub feed_write_error: Option<String>,
    /// The booth display's state, one of [`DISPLAY_STATES`]: derived by the
    /// agent from the display decision file (root-written) and systemd and
    /// kernel facts only, never from kiosk-written text. Kiosk images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_state: Option<String>,
    /// Page-reported, kiosk-written: whether the kiosk's diagnostics file,
    /// since the kiosk's last start, holds the page's start line (and the
    /// kiosk unit is active). Never used to derive [`Self::display_state`]
    /// (ruling of 2026-12-04). Kiosk images only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_started: Option<bool>,
    /// The text engine process (llama-server), from agents with a
    /// restartable engine. Kept by the coordinator in its provider state
    /// only, never in the public live feed: restart causes would show which
    /// job failed. Never part of a receipt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<EngineTelemetry>,
}

/// The text engine process as the agent sees it ([`Telemetry::engine`]).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineTelemetry {
    /// The supervisor's generation of the running process; absent while a
    /// restart is pending.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<i64>,
    /// Jobs the running process has served.
    pub jobs_in_generation: i64,
    /// Seconds since the agent asked for the running process.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation_age_s: Option<i64>,
    /// Restarts since the agent started, by cause.
    pub restarts: EngineRestarts,
    /// The engine unit's `MemoryCurrent` (systemd), when readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_current_bytes: Option<i64>,
}

/// Engine restarts by cause ([`EngineTelemetry::restarts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineRestarts {
    /// The agent started.
    pub start: i64,
    /// A job failed, a response was invalid or reported prompt reuse, or a warm-up failed.
    pub error: i64,
    /// A job was cancelled or abandoned.
    pub cancel: i64,
    /// A job passed its deadline.
    pub timeout: i64,
    /// `/health` failed before a job.
    pub health: i64,
    /// A process served its budget of jobs.
    pub jobs: i64,
    /// A process reached its age.
    pub age: i64,
    /// The supervisor replaced a process that the agent did not ask it to (it ended).
    pub crash: i64,
}

/// The booth display's states ([`Telemetry::display_state`], [`LiveDisplay::state`]):
/// - `no_display`: no monitor is connected to the display card (or there is no
///   display card); the kiosk is not started. A normal state, not a fault.
/// - `starting`: the display decision found a monitor, and the kiosk is
///   starting or does not show the page yet.
/// - `showing`: the kiosk unit is active and a connector of the decision is
///   driven by a CRTC (`enabled`). Kernel and systemd facts only; the page's
///   own report is [`Telemetry::page_started`].
/// - `crashed`: the kiosk's last run failed and systemd is waiting to restart it.
pub const DISPLAY_STATES: [&str; 4] = ["no_display", "starting", "showing", "crashed"];

/// One of [`DISPLAY_STATES`], as the agent derives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayState {
    /// `no_display`.
    NoDisplay,
    /// `starting`.
    Starting,
    /// `showing`.
    Showing,
    /// `crashed`.
    Crashed,
}

impl DisplayState {
    /// The state's word in [`DISPLAY_STATES`].
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoDisplay => "no_display",
            Self::Starting => "starting",
            Self::Showing => "showing",
            Self::Crashed => "crashed",
        }
    }
}

/// The most kiosk stderr text a telemetry report carries ([`Telemetry::kiosk_stderr_tail`]).
pub const KIOSK_STDERR_MAX: usize = 1024;

/// The last [`KIOSK_STDERR_MAX`] bytes of `text` with only printable ASCII
/// and newlines kept: the one rule for kiosk-written text, applied by the
/// agent that reads it and again by the coordinator that receives it.
pub fn kiosk_stderr_tail(text: &[u8]) -> String {
    let start = text.len().saturating_sub(KIOSK_STDERR_MAX);
    text.get(start..)
        .unwrap_or_default()
        .iter()
        .filter(|b| b.is_ascii_graphic() || **b == b' ' || **b == b'\n')
        .map(|b| char::from(*b))
        .collect()
}

/// Whether `name` is a DRM node's kernel name (`card0`, `renderD128`): the
/// only form [`Telemetry::display_node`] takes, on both sides of the wire.
pub fn drm_node_name(name: &str) -> bool {
    ["card", "renderD"]
        .iter()
        .any(|p| name.strip_prefix(p).is_some_and(|n| (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit())))
}

/// The largest screen capture a [`Screen`] message may carry.
pub const SCREEN_MAX_BYTES: usize = 512 * 1024;

/// Whether `png` is one whole PNG file of at most [`SCREEN_MAX_BYTES`]: the
/// PNG signature first and the `IEND` chunk (with its fixed CRC) last. A
/// capture still being written ends elsewhere, so the agent never sends it
/// and the coordinator never stores it.
pub fn screen_png_complete(png: &[u8]) -> bool {
    const SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
    const IEND: &[u8] = b"\0\0\0\0IEND\xaeB`\x82";
    png.len() <= SCREEN_MAX_BYTES && png.len() >= SIGNATURE.len() + IEND.len() && png.starts_with(SIGNATURE) && png.ends_with(IEND)
}

/// One screen capture of a display proof image's monitor (what the kiosk
/// shows), sent when a new capture exists. Display proof only: it never
/// changes admission, routing or billing.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Screen {
    /// [`msg::SCREEN`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// When the capture was written (the file's modification time, the
    /// provider's clock, unix ms).
    pub captured_ms: i64,
    /// The PNG ([`screen_png_complete`]).
    #[serde(with = "db_gojson::b64")]
    pub png: Vec<u8>,
}

/// One stored capture, as `GET /v1/live/screens/{provider}` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveScreen {
    /// Sequence number per provider: the PNG is `/v1/live/screens/{provider}/{n}.png`.
    pub n: u64,
    /// [`Screen::captured_ms`].
    pub captured_ms: i64,
    /// When the coordinator received it (coordinator clock).
    pub received_ms: i64,
    /// The snapshot totals at that moment.
    pub totals: LiveTotals,
}

/// The longest [`Telemetry::feed_write_error`].
pub const FEED_ERROR_MAX: usize = 160;

/// The first `max` bytes of `text` with only printable ASCII kept (no
/// newlines): the rule for [`Telemetry::feed_write_error`], on both sides.
pub fn short_text(text: &str, max: usize) -> String {
    text.bytes().filter(|b| b.is_ascii_graphic() || *b == b' ').take(max).map(char::from).collect()
}

/// The live feed snapshot version.
pub const LIVE_VERSION: i64 = 1;

/// The coordinator's live feed (`GET /v1/live`, and the [`Live`] frame).
/// All times are unix milliseconds on the coordinator clock. It holds
/// routing metadata and counters only: never prompts, outputs, keys,
/// tokens, account or session IDs, or provider error text.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveSnapshot {
    /// [`LIVE_VERSION`].
    pub v: i64,
    /// Coordinator time of the snapshot.
    pub now_ms: i64,
    /// Coordinator start.
    pub started_ms: i64,
    /// The provider this screen belongs to (`dbcoord -live-own-provider`).
    pub own_provider: Option<String>,
    /// Counters since the coordinator started.
    pub totals: LiveTotals,
    /// Connected providers, by ID.
    pub providers: Vec<LiveProvider>,
    /// Every unfinished job and the newest finished ones, newest first.
    pub jobs: Vec<LiveJob>,
}

/// Monotonic counters since the coordinator started (`in_flight` is the
/// difference). Tokens come only from verified receipts; the billed amount
/// is the sum of ledger prices.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveTotals {
    /// Jobs accepted for routing.
    pub requests: u64,
    /// Jobs that ended with a verified receipt.
    pub delivered: u64,
    /// Jobs that ended without one.
    pub failed: u64,
    /// Jobs not yet ended.
    pub in_flight: u64,
    /// Input tokens from verified text receipts.
    pub prompt_tokens: i64,
    /// Generated tokens from verified text receipts.
    pub completion_tokens: i64,
    /// Sum of ledger prices (micro-USD).
    pub billed_micro_usd: i64,
}

/// A connected provider on the live feed.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveProvider {
    /// Provider ID.
    pub id: String,
    /// A short label derived from the device identity (not the identity).
    pub device: String,
    /// Whether it holds a live TPM-attested lease.
    pub leased: bool,
    /// Start of the current lease.
    pub joined_ms: Option<i64>,
    /// Model IDs it serves.
    pub models: Vec<String>,
    /// Its latest telemetry, if fresh.
    pub gpu: Option<LiveGpu>,
    /// Its monitor state from the same telemetry, if fresh and reported.
    pub display: Option<LiveDisplay>,
    /// Generated tokens per GPU second from its latest verified text receipt.
    pub last_tok_s: Option<f64>,
    /// IDs of its unfinished jobs.
    pub serving: Vec<String>,
}

/// A provider's latest [`Telemetry`] and when the coordinator received it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveGpu {
    /// GPU busy percent.
    pub busy_pct: Option<i64>,
    /// Memory in use.
    pub mem_used_bytes: Option<i64>,
    /// Memory size.
    pub mem_total_bytes: Option<i64>,
    /// Receive time.
    pub at_ms: i64,
}

/// A provider's monitor and kiosk state from its latest [`Telemetry`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveDisplay {
    /// The display's state (one of [`DISPLAY_STATES`]); `null` on images
    /// without the kiosk.
    pub state: Option<String>,
    /// A monitor is connected to the amdgpu card; `null` when no connector
    /// is readable (no display card).
    pub connected: Option<bool>,
    /// A connected monitor has a mode set (by the kiosk or the kernel
    /// console); `null` with [`Self::connected`].
    pub lit: Option<bool>,
    /// The kiosk unit is running; `null` on images without the kiosk.
    pub kiosk_active: Option<bool>,
    /// Restarts of the kiosk unit since boot; `null` on images without the kiosk.
    pub kiosk_restarts: Option<i64>,
    /// The kiosk unit's `Result`; `null` on images without the kiosk.
    pub kiosk_result: Option<String>,
    /// How its main process last ended (`exited`, `killed`, `dumped`); `null`
    /// on images without the kiosk or before it first ended.
    pub kiosk_exit_code: Option<String>,
    /// That exit status or signal number; `null` as [`Self::kiosk_exit_code`].
    pub kiosk_exit_status: Option<i64>,
    /// The kiosk unit's `SubState`; `null` on images without the kiosk.
    pub kiosk_substate: Option<String>,
    /// The display node's device unit is active; `null` on images without the kiosk.
    pub display_device_active: Option<bool>,
    /// The display node's kernel name (`card0`); `null` on images without the kiosk.
    pub display_node: Option<String>,
    /// The end of the kiosk's stderr (kiosk-written, bounded and filtered by
    /// [`kiosk_stderr_tail`]); `null` on images without the kiosk.
    pub kiosk_stderr_tail: Option<String>,
    /// `live.json` writes since the agent started; `null` on images without the kiosk.
    pub feed_writes: Option<i64>,
    /// The last failed or skipped `live.json` write; `null` if none or without the kiosk.
    pub feed_write_error: Option<String>,
    /// Page-reported (kiosk-written, [`Telemetry::page_started`]): the page
    /// printed its start line since the kiosk started; `null` on images
    /// without the kiosk.
    pub page_started: Option<bool>,
}

/// A job on the live feed (metadata only).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveJob {
    /// Job ID.
    pub id: String,
    /// Provider ID.
    pub provider: String,
    /// Model ID.
    pub model: String,
    /// `text`, `image` or `video`.
    pub kind: String,
    /// `queued`, `running`, `done` or `error`.
    pub state: String,
    /// Accepted for routing.
    pub created_ms: i64,
    /// Handed to the provider's connection.
    pub started_ms: Option<i64>,
    /// Ended.
    pub finished_ms: Option<i64>,
    /// Input tokens from the verified receipt.
    pub prompt_tokens: i64,
    /// Generated tokens from the verified receipt.
    pub completion_tokens: i64,
    /// GPU time from the verified receipt.
    pub gpu_ms: i64,
}

/// Pushes the live feed to a provider's display (only with
/// `dbcoord -live-to-providers`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Live {
    /// [`msg::LIVE`].
    #[serde(rename = "type")]
    pub msg_type: String,
    /// The snapshot.
    pub snapshot: LiveSnapshot,
}

/// SHA-256 (hex) of a sealed request: each of `enc`, `tpm_ephemeral` and
/// `ciphertext` with a 4-byte big-endian length prefix.
pub fn request_digest(s: &Sealed) -> String {
    let mut h = Sha256::new();
    for f in [&s.enc, &s.tpm_ephemeral, &s.ciphertext] {
        h.update((f.len() as u32).to_be_bytes());
        h.update(f);
    }
    hex::encode(h.finalize())
}

/// SHA-256 (hex) of a sealed result stream with 4-byte big-endian length
/// framing per chunk.
pub fn result_digest<C: AsRef<[u8]>>(chunks: &[C]) -> String {
    let mut h = Sha256::new();
    for c in chunks {
        let c = c.as_ref();
        h.update((c.len() as u32).to_be_bytes());
        h.update(c);
    }
    hex::encode(h.finalize())
}

/// Total ciphertext bytes of a result stream.
pub fn result_bytes<C: AsRef<[u8]>>(chunks: &[C]) -> i64 {
    chunks.iter().map(|c| c.as_ref().len() as i64).sum()
}

/// Base64 values in a string-keyed map (Go `map[string][]byte`).
mod b64_map {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::ser::SerializeMap;
    use serde::{Deserialize, Deserializer, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S: Serializer>(m: &BTreeMap<String, Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(m.len()))?;
        for (k, v) in m {
            map.serialize_entry(k, &STANDARD.encode(v))?;
        }
        map.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, Vec<u8>>, D::Error> {
        let m: Option<BTreeMap<String, Option<String>>> = Option::deserialize(d)?;
        m.unwrap_or_default()
            .into_iter()
            .map(|(k, v)| {
                let b = match v {
                    None => Vec::new(),
                    Some(v) => STANDARD.decode(v.as_bytes()).map_err(serde::de::Error::custom)?,
                };
                Ok((k, b))
            })
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_redacts_private_content() {
        let mut jr = JobRequest::default();
        jr.prompt = "SECRET-PROMPT".to_owned();
        jr.negative_prompt = "SECRET-NEGATIVE".to_owned();
        jr.input_image = b"SECRET-IMAGE".to_vec();
        let mut gr = GenerateRequest::default();
        gr.prompt = "SECRET-PROMPT".to_owned();
        gr.negative_prompt = "SECRET-NEGATIVE".to_owned();
        let mut obj = GeneratedObject::default();
        obj.b64_json = "SECRET-IMAGE".to_owned();
        for out in [
            format!("{jr:?}"),
            format!("{gr:?}"),
            format!("{obj:?}"),
            format!("{:?}", GenerateResponse { data: vec![obj.clone()], ..Default::default() }),
        ] {
            assert!(!out.contains("SECRET"), "{out}");
        }
        assert!(format!("{gr:?}").contains("prompt: <redacted 13 bytes>"));
    }

    /// Port of Go's TestPadRequestBuckets.
    #[test]
    fn pad_request_buckets() {
        let mut sizes = std::collections::BTreeSet::new();
        for n in [1usize, 50, 900, 3000] {
            let mut r = JobRequest::default();
            r.v = 1;
            r.job_id = "j".to_owned();
            r.model = "m".to_owned();
            r.workflow = "w".to_owned();
            r.prompt = "a".repeat(n);
            r.width = 512;
            r.height = 512;
            r.steps = 8;
            let b = pad_request(&mut r).unwrap();
            assert!(r.pad.is_empty());
            sizes.insert(b.len());
            let back: JobRequest = serde_json::from_slice(&b).unwrap();
            assert_eq!(back.prompt, r.prompt, "padded request does not round-trip");
            assert!(back.pad.bytes().all(|c| c == b' '));
        }
        assert_eq!(sizes.into_iter().collect::<Vec<_>>(), vec![4096], "prompts of different lengths should pad to one 4 KiB bucket");
        let mut big = JobRequest::default();
        big.v = 1;
        big.prompt = "b".repeat(5000);
        assert_eq!(pad_request(&mut big).unwrap().len(), 8192, "5000-byte prompt");
        // HTML-escaped characters count at their encoded length, as in Go.
        let mut esc = JobRequest::default();
        esc.prompt = "<&>".repeat(1000);
        assert_eq!(pad_request(&mut esc).unwrap().len(), 32768);
    }

    fn meta() -> JobMeta {
        JobMeta {
            v: 1,
            job_id: "job-1".to_owned(),
            provider_id: "p".to_owned(),
            session_id: "s".to_owned(),
            model: "m".to_owned(),
            workflow: "w".to_owned(),
            kind: "image".to_owned(),
            width: 512,
            height: 512,
            steps: 4,
            ..JobMeta::default()
        }
    }

    #[test]
    fn meta_validation() {
        meta().validate().unwrap();
        for bad in [
            JobMeta { width: 500, ..meta() },
            JobMeta { height: 4096, ..meta() },
            JobMeta { steps: 0, ..meta() },
            JobMeta { steps: 65, ..meta() },
            JobMeta { frames: 1, ..meta() },
            JobMeta { kind: "audio".to_owned(), ..meta() },
            JobMeta { kind: "video".to_owned(), frames: 33, fps: 0, ..meta() },
            JobMeta { job_id: "x".repeat(65), ..meta() },
            JobMeta { v: 2, ..meta() },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        JobMeta { kind: "video".to_owned(), frames: 33, fps: 16, ..meta() }.validate().unwrap();
    }

    #[test]
    fn request_checks() {
        let m = meta();
        let mut req = JobRequest::default();
        req.v = 1;
        req.job_id = m.job_id.clone();
        req.model = m.model.clone();
        req.workflow = m.workflow.clone();
        req.prompt = "a lighthouse".to_owned();
        req.width = 512;
        req.height = 512;
        req.steps = 4;
        req.check_against(&m).unwrap();
        let mut other = req.clone();
        other.width = 256;
        assert!(other.check_against(&m).is_err(), "sealed size differs from metadata");
        let mut empty = req.clone();
        empty.prompt.clear();
        assert!(empty.check_against(&m).is_err());
        let mut long = req.clone();
        long.prompt = "x".repeat(MAX_PROMPT_BYTES + 1);
        assert!(long.check_against(&m).is_err());
    }

    #[test]
    fn private_text_is_bounded_and_cannot_mix_media_or_change_its_limit() {
        let m = JobMeta { kind: "text".to_owned(), width: 0, height: 0, steps: 0, max_tokens: 64, ..meta() };
        m.validate().unwrap();
        let mut req = JobRequest::default();
        req.v = 1;
        req.job_id = m.job_id.clone();
        req.model = m.model.clone();
        req.workflow = m.workflow.clone();
        req.prompt = "private canary".to_owned();
        req.max_tokens = 64;
        req.check_against(&m).unwrap();
        req.max_tokens = 65;
        assert!(req.check_against(&m).is_err());
        req.max_tokens = 64;
        req.input_image.push(1);
        assert!(req.check_against(&m).is_err());
        for invalid in [
            JobMeta { max_tokens: 0, ..m.clone() },
            JobMeta { max_tokens: MAX_TEXT_TOKENS + 1, ..m.clone() },
            JobMeta { steps: 1, ..m.clone() },
            JobMeta { width: 512, ..m.clone() },
        ] {
            assert!(invalid.validate().is_err());
        }
        assert!(JobMeta { max_tokens: 64, ..meta() }.validate().is_err());
    }

    #[test]
    fn text_api_is_strict_and_debug_redacts_content() {
        let request: GenerateTextRequest = db_gojson::from_slice(br#"{"model":"qwen","prompt":"secret-canary","max_tokens":64}"#).unwrap();
        assert_eq!(request.seed, 0);
        assert!(!format!("{request:?}").contains("secret-canary"));
        assert!(
            db_gojson::from_slice::<GenerateTextRequest>(br#"{"model":"qwen","prompt":"secret-canary","max_tokens":64,"debug":true}"#,)
                .is_err()
        );
        let mut response = GenerateTextResponse::default();
        response.text = "private-response".to_owned();
        assert!(!format!("{response:?}").contains("private-response"));
    }

    #[test]
    fn go_shapes() {
        let m = JobMeta { created_at: GoTime::parse("2026-11-02T15:04:05Z").unwrap(), ..meta() };
        assert_eq!(
            String::from_utf8(marshal(&m).unwrap()).unwrap(),
            r#"{"v":1,"job_id":"job-1","provider_id":"p","session_id":"s","model":"m","workflow":"w","kind":"image","width":512,"height":512,"steps":4,"created_at":"2026-11-02T15:04:05Z"}"#
        );
        let u = Units { images: 1, megapixels: 1.048576, steps: 8, video_seconds: 0.0, gpu_millis: 21000, ..Units::default() };
        assert_eq!(String::from_utf8(marshal(&u).unwrap()).unwrap(), r#"{"images":1,"megapixels":1.048576,"steps":8,"gpu_ms":21000}"#);
        let st = JobStatus { job_id: "j".to_owned(), state: "queued".to_owned(), ..JobStatus::default() };
        assert_eq!(String::from_utf8(marshal(&st).unwrap()).unwrap(), r#"{"job_id":"j","state":"queued","chunks":0}"#);
        // Strict types reject unknown fields; lenient ones do not.
        assert!(db_gojson::from_slice::<JobMeta>(br#"{"v":1,"extra":1}"#).is_err());
        assert!(db_gojson::from_slice::<Welcome>(br#"{"type":"welcome","extra":1}"#).is_ok());
        let sub: SubmitJob =
            db_gojson::from_slice(br#"{"provider_id":"p","meta":"e30=","sealed":{"enc":null,"ciphertext":null}}"#).unwrap();
        assert_eq!(sub.meta, b"{}");
        assert!(sub.sealed.enc.is_empty());
    }

    #[test]
    fn telemetry_and_live_shapes() {
        let t = Telemetry {
            msg_type: msg::TELEMETRY.to_owned(),
            gpu_busy_pct: Some(87),
            mem_used_bytes: Some(5),
            mem_total_bytes: Some(9),
            display_connected: Some(true),
            display_lit: Some(false),
            kiosk_active: Some(false),
            kiosk_restarts: Some(2),
            kiosk_result: Some("exit-code".to_owned()),
            kiosk_exit_code: Some("exited".to_owned()),
            kiosk_exit_status: Some(159),
            kiosk_substate: Some("auto-restart".to_owned()),
            display_device_active: Some(true),
            display_node: Some("card0".to_owned()),
            kiosk_stderr_tail: Some("[backend/drm] no outputs\n".to_owned()),
            feed_writes: Some(3),
            feed_write_error: Some("display directory missing".to_owned()),
            display_state: Some("crashed".to_owned()),
            page_started: Some(false),
            engine: None,
        };
        assert_eq!(
            String::from_utf8(marshal(&t).unwrap()).unwrap(),
            concat!(
                r#"{"type":"telemetry","gpu_busy_pct":87,"mem_used_bytes":5,"mem_total_bytes":9,"display_connected":true,"#,
                r#""display_lit":false,"kiosk_active":false,"kiosk_restarts":2,"kiosk_result":"exit-code","#,
                r#""kiosk_exit_code":"exited","kiosk_exit_status":159,"kiosk_substate":"auto-restart","display_device_active":true,"#,
                r#""display_node":"card0","kiosk_stderr_tail":"[backend/drm] no outputs\n","feed_writes":3,"#,
                r#""feed_write_error":"display directory missing","display_state":"crashed","page_started":false}"#
            )
        );
        let back: Telemetry = db_gojson::from_slice(marshal(&t).unwrap().as_slice()).unwrap();
        assert_eq!(back, t);
        // Fields a device does not expose are left out, and parse back as absent.
        let partial = Telemetry { msg_type: msg::TELEMETRY.to_owned(), gpu_busy_pct: Some(3), ..Telemetry::default() };
        assert_eq!(String::from_utf8(marshal(&partial).unwrap()).unwrap(), r#"{"type":"telemetry","gpu_busy_pct":3}"#);
        let back: Telemetry = db_gojson::from_slice(br#"{"type":"telemetry","gpu_busy_pct":3,"later_field":1}"#).unwrap();
        assert_eq!(back, partial);
        assert!(db_gojson::from_slice::<Telemetry>(br#"{"type":"telemetry","gpu_busy_pct":"high"}"#).is_err());
        // The engine block: counts only.
        let engine = Telemetry {
            msg_type: msg::TELEMETRY.to_owned(),
            engine: Some(EngineTelemetry {
                generation: Some(4),
                jobs_in_generation: 2,
                generation_age_s: None,
                restarts: EngineRestarts { start: 1, jobs: 3, ..EngineRestarts::default() },
                mem_current_bytes: Some(7),
            }),
            ..Telemetry::default()
        };
        assert_eq!(
            String::from_utf8(marshal(&engine).unwrap()).unwrap(),
            concat!(
                r#"{"type":"telemetry","engine":{"generation":4,"jobs_in_generation":2,"restarts":{"start":1,"error":0,"#,
                r#""cancel":0,"timeout":0,"health":0,"jobs":3,"age":0,"crash":0},"mem_current_bytes":7}}"#
            )
        );
        let back: Telemetry = db_gojson::from_slice(marshal(&engine).unwrap().as_slice()).unwrap();
        assert_eq!(back, engine);

        let snap = LiveSnapshot {
            v: LIVE_VERSION,
            now_ms: 2,
            started_ms: 1,
            totals: LiveTotals { requests: 1, ..LiveTotals::default() },
            providers: vec![LiveProvider { id: "p".to_owned(), ..LiveProvider::default() }],
            jobs: vec![LiveJob { id: "j".to_owned(), state: "queued".to_owned(), ..LiveJob::default() }],
            ..LiveSnapshot::default()
        };
        let live = Live { msg_type: msg::LIVE.to_owned(), snapshot: snap.clone() };
        let text = String::from_utf8(marshal(&live).unwrap()).unwrap();
        assert!(
            text.starts_with(r#"{"type":"live","snapshot":{"v":1,"now_ms":2,"started_ms":1,"own_provider":null,"totals":{"requests":1,"#),
            "{text}"
        );
        assert!(text.contains(r#""gpu":null,"display":null,"last_tok_s":null,"serving":[]"#), "{text}");
        assert!(text.contains(r#""started_ms":null,"finished_ms":null"#), "{text}");
        let back: Live = db_gojson::from_slice(text.as_bytes()).unwrap();
        assert_eq!(back.snapshot, snap);
        // The kiosk fields are null, not left out, on images without the kiosk.
        let display = LiveDisplay { connected: Some(true), lit: Some(true), ..LiveDisplay::default() };
        assert_eq!(
            String::from_utf8(marshal(&display).unwrap()).unwrap(),
            concat!(
                r#"{"state":null,"connected":true,"lit":true,"kiosk_active":null,"kiosk_restarts":null,"kiosk_result":null,"#,
                r#""kiosk_exit_code":null,"kiosk_exit_status":null,"kiosk_substate":null,"display_device_active":null,"#,
                r#""display_node":null,"kiosk_stderr_tail":null,"feed_writes":null,"feed_write_error":null,"page_started":null}"#
            )
        );
        let kiosk = LiveDisplay {
            kiosk_active: Some(false),
            kiosk_restarts: Some(3),
            kiosk_result: Some("signal".to_owned()),
            kiosk_exit_code: Some("killed".to_owned()),
            kiosk_exit_status: Some(31),
            kiosk_substate: Some("auto-restart".to_owned()),
            display_device_active: Some(true),
            state: Some("crashed".to_owned()),
            ..display
        };
        assert_eq!(
            String::from_utf8(marshal(&kiosk).unwrap()).unwrap(),
            concat!(
                r#"{"state":"crashed","connected":true,"lit":true,"kiosk_active":false,"kiosk_restarts":3,"kiosk_result":"signal","#,
                r#""kiosk_exit_code":"killed","kiosk_exit_status":31,"kiosk_substate":"auto-restart","display_device_active":true,"#,
                r#""display_node":null,"kiosk_stderr_tail":null,"feed_writes":null,"feed_write_error":null,"page_started":null}"#
            )
        );
        assert_eq!(short_text("os error 2:\n\x1b[1m no such file", 18), "os error 2:[1m no ");
        assert_eq!(short_text(&"e".repeat(400), FEED_ERROR_MAX).len(), FEED_ERROR_MAX);
        // Kiosk text keeps only its last KIOSK_STDERR_MAX bytes of printable ASCII and newlines.
        assert_eq!(kiosk_stderr_tail(b"ok \x1b[31mred\x1b[0m\r\n\xff\tend"), "ok [31mred[0m\nend");
        let long = [b"x".repeat(2000), b"tail\n".to_vec()].concat();
        let tail = kiosk_stderr_tail(&long);
        assert_eq!(tail.len(), KIOSK_STDERR_MAX);
        assert!(tail.ends_with("tail\n"));
        assert_eq!(kiosk_stderr_tail(b""), "");
        // A screen capture is one whole PNG within the size cap.
        let png = [b"\x89PNG\r\n\x1a\n".as_slice(), b"IHDR-and-data", b"\0\0\0\0IEND\xaeB`\x82"].concat();
        assert!(screen_png_complete(&png));
        assert!(!screen_png_complete(&png[..png.len() - 1]), "a capture still being written");
        assert!(!screen_png_complete(b""));
        assert!(!screen_png_complete(&[b"GIF89a".as_slice(), &png[8..]].concat()));
        let big = [&png[..8], &vec![0u8; SCREEN_MAX_BYTES], &png[png.len() - 12..]].concat();
        assert!(!screen_png_complete(&big), "over the size cap");
        let s = Screen { msg_type: msg::SCREEN.to_owned(), captured_ms: 7, png: b"ab".to_vec() };
        assert_eq!(String::from_utf8(marshal(&s).unwrap()).unwrap(), r#"{"type":"screen","captured_ms":7,"png":"YWI="}"#);
        assert_eq!(db_gojson::from_slice::<Screen>(br#"{"type":"screen","captured_ms":7,"png":"YWI="}"#).unwrap(), s);
        let words: Vec<&str> = [DisplayState::NoDisplay, DisplayState::Starting, DisplayState::Showing, DisplayState::Crashed]
            .map(DisplayState::as_str)
            .to_vec();
        assert_eq!(words, DISPLAY_STATES);
        for (name, ok) in [
            ("card0", true),
            ("card12", true),
            ("renderD128", true),
            ("card", false),
            ("card0000", false),
            ("cardx", false),
            ("dri/card0", false),
        ] {
            assert_eq!(drm_node_name(name), ok, "{name}");
        }
    }

    #[test]
    fn digests() {
        let s = Sealed { enc: b"enc".to_vec(), tpm_ephemeral: Vec::new(), ciphertext: b"ct".to_vec() };
        assert_eq!(request_digest(&s), hex::encode(Sha256::digest(b"\0\0\0\x03enc\0\0\0\0\0\0\0\x02ct")));
        let chunks = vec![b"ab".to_vec(), b"c".to_vec()];
        let mut framed = vec![0, 0, 0, 2, b'a', b'b', 0, 0, 0, 1, b'c'];
        assert_eq!(result_digest(&chunks), hex::encode(Sha256::digest(&framed)));
        framed.clear();
        assert_eq!(result_bytes(&chunks), 3);
        assert_eq!(error_text("decrypt"), "job does not open with the attested key");
        assert_eq!(error_text("anything else"), "job failed");
    }
}
