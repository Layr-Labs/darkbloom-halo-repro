//! The models-set manifest: the file list of a multi-file model, written by
//! the image build (`nodeos/text/scripts/stage-models.py`, which owns the
//! format and checks every file's bytes against it) and protected with the
//! models image by dm-verity. The adapter reads the list; it never hashes
//! the files (about 389 GB for the DeepSeek V4.1 pair). The list becomes the
//! release's model files and the model report of the attestation statement.
//!
//! Format: `{"v": 1, "name": NAME, "files": [{"path", "bytes", "sha256"},
//! ...], "provenance": {...}}` (provenance optional, not read). This reader
//! refuses what would make the attested list wrong or ambiguous: another
//! version, unknown or missing fields, a bad hash, a duplicate path, an
//! empty list. Path syntax is the build tool's check; the adapter opens no
//! listed path.

use crate::EngineError;
use db_release::Artifact;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::Path;

/// Bound on the manifest file (the pair's list of 150 files is ~25 KB).
const MANIFEST_LIMIT: u64 = 4 << 20;
/// Bounds that `stage-models.py` also applies (`MAX_FILES`, `MAX_BYTES`).
const MAX_FILES: usize = 10_000;
const MAX_BYTES: u64 = 1 << 50;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    v: u32,
    name: String,
    files: Vec<Row>,
    #[serde(default)]
    #[allow(dead_code)]
    provenance: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    path: String,
    bytes: u64,
    sha256: String,
}

/// The manifest's files as release artifacts: name = the path inside the
/// model set, with its size and SHA-256, in manifest order.
pub(crate) fn read(path: &Path) -> Result<Vec<Artifact>, EngineError> {
    let file = std::fs::File::open(path).map_err(|_| EngineError("shel models manifest is unavailable".to_owned()))?;
    let mut raw = Vec::new();
    file.take(MANIFEST_LIMIT + 1).read_to_end(&mut raw).map_err(|_| EngineError("shel models manifest could not be read".to_owned()))?;
    if raw.len() as u64 > MANIFEST_LIMIT {
        return Err(EngineError("shel models manifest is too large".to_owned()));
    }
    let manifest: Manifest = serde_json::from_slice(&raw).map_err(|_| EngineError("shel models manifest JSON is invalid".to_owned()))?;
    if manifest.v != 1 || manifest.name.is_empty() {
        return Err(EngineError("shel models manifest version or name is invalid".to_owned()));
    }
    if manifest.files.is_empty() || manifest.files.len() > MAX_FILES {
        return Err(EngineError("shel models manifest must list between 1 and 10000 files".to_owned()));
    }
    let mut seen = BTreeSet::new();
    let mut files = Vec::with_capacity(manifest.files.len());
    for (index, row) in manifest.files.into_iter().enumerate() {
        let bytes = i64::try_from(row.bytes).ok().filter(|_| row.bytes <= MAX_BYTES);
        let valid = !row.path.is_empty() && crate::text::lowercase_sha256(&row.sha256) && bytes.is_some();
        if !valid || !seen.insert(row.path.clone()) {
            return Err(EngineError(format!("shel models manifest row {index} is invalid or a duplicate")));
        }
        files.push(Artifact { name: row.path, sha256: row.sha256, bytes: bytes.unwrap_or_default() });
    }
    Ok(files)
}
