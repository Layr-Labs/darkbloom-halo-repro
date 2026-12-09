//! What the loopback text engines (llama.cpp and shel) share: the approved
//! workflow file, the request bounds, the HTTP client, the per-job process
//! restart and the job runner. Each engine module keeps only what differs:
//! its configuration, its workflow fields, its request body and its model
//! identity. Error texts carry the engine's label (`"llama"`, `"shel"`).

pub(crate) mod http;
pub(crate) mod recycle;

use crate::EngineError;
use db_release::{Artifact, Model};
use db_tpmattest::ModelReport;
use db_wire::{JobRequest, ModelCap};
use serde::de::DeserializeOwned;
use sha2::{Digest as _, Sha256};
use std::io::Read as _;
use std::path::Path;

/// The one completion endpoint every approved text workflow names.
pub(crate) const COMPLETIONS: &str = "/v1/completions";
/// Bound on an approved workflow file.
const WORKFLOW_LIMIT: u64 = 4096;
/// MIME type of every text result.
pub(crate) const TEXT_MIME: &str = "text/plain; charset=utf-8";
/// The `kind` of a text model in a release and in `caps`.
const TEXT_KIND: &str = "text";

/// A model ID the coordinator and the release can carry.
pub(crate) fn valid_model_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128
}

/// 64 lowercase hex characters.
pub(crate) fn lowercase_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Reads the approved workflow file (bounded), parses it as `W` (each engine
/// declares `W` with `deny_unknown_fields`), lets the engine approve its
/// settings, and returns the artifact that the release pins: the exact bytes'
/// SHA-256 under the workflow ID `id`.
pub(crate) fn workflow_artifact<W: DeserializeOwned>(
    label: &str,
    path: &Path,
    id: &str,
    approved: impl FnOnce(&W) -> bool,
) -> Result<Artifact, EngineError> {
    let file = std::fs::File::open(path).map_err(|_| EngineError(format!("{label} workflow file is unavailable")))?;
    let mut raw = Vec::new();
    file.take(WORKFLOW_LIMIT + 1).read_to_end(&mut raw).map_err(|_| EngineError(format!("{label} workflow file could not be read")))?;
    if raw.len() as u64 > WORKFLOW_LIMIT {
        return Err(EngineError(format!("{label} workflow file is too large")));
    }
    let workflow: W = serde_json::from_slice(&raw).map_err(|_| EngineError(format!("{label} workflow JSON is invalid")))?;
    if !approved(&workflow) {
        return Err(EngineError(format!("{label} workflow settings are not approved")));
    }
    Ok(Artifact { name: id.to_owned(), sha256: hex::encode(Sha256::digest(&raw)), bytes: raw.len() as i64 })
}

/// The release entry of a text model with its pinned files.
pub(crate) fn release_model(id: &str, files: Vec<Artifact>) -> Model {
    Model { id: id.to_owned(), kind: TEXT_KIND.to_owned(), files: Some(files) }
}

/// The attested report of a text model with its pinned files.
pub(crate) fn model_report(id: &str, files: Vec<Artifact>) -> ModelReport {
    ModelReport { id: id.to_owned(), files }
}

/// What a text engine serves: one model, one workflow, a token bound.
pub(crate) fn caps(model_id: &str, workflow_id: &str, max_tokens: i64) -> Vec<ModelCap> {
    vec![ModelCap {
        id: model_id.to_owned(),
        kind: TEXT_KIND.to_owned(),
        workflows: vec![workflow_id.to_owned()],
        max_tokens,
        ..ModelCap::default()
    }]
}

/// The token bound and model ID every text engine checks at connect.
pub(crate) fn valid_limits(model_id: &str, max_tokens: i64) -> bool {
    valid_model_id(model_id) && (1..=db_wire::MAX_TEXT_TOKENS).contains(&max_tokens)
}

/// A text job must name this engine's model and workflow, carry a bounded
/// prompt and no image or video field, and ask for at most `max_tokens`.
pub(crate) fn validate_request(label: &str, req: &JobRequest, model_id: &str, workflow_id: &str, max_tokens: i64) -> Result<(), EngineError> {
    if req.v != 1
        || req.job_id.is_empty()
        || req.model != model_id
        || req.workflow != workflow_id
        || req.prompt.is_empty()
        || req.prompt.len() > db_wire::MAX_PROMPT_BYTES
        || !req.negative_prompt.is_empty()
        || !req.input_image.is_empty()
        || req.width != 0
        || req.height != 0
        || req.steps != 0
        || req.frames != 0
        || req.fps != 0
        || !(1..=max_tokens).contains(&req.max_tokens)
    {
        return Err(EngineError(format!("{label} text request is outside the approved workflow")));
    }
    Ok(())
}
