//! The models the bridge can serve: a fixed, reviewed table keyed by model
//! ID. Each row names the model's chat template, so a prompt is never
//! rendered with another model's template. A model with no row is refused:
//! `dbchat` will not start with it, and a request for it gets
//! `model_not_found`.
//!
//! To add a model, add its [`Template`] first (see there), then its row
//! here, with the values of the deployed engine. A test checks every row.

use crate::template::Template;
use std::time::Duration;

/// One row of the table.
#[derive(Debug, PartialEq, Eq)]
pub struct ModelSpec {
    /// The model ID that providers list and the release attests.
    pub id: &'static str,
    /// The name the app shows.
    pub display_name: &'static str,
    /// The approved text workflow.
    pub workflow: &'static str,
    /// The engine's context size, in tokens.
    pub context_tokens: usize,
    /// The default and largest `max_tokens` of a request (at most
    /// [`db_wire::MAX_TEXT_TOKENS`]).
    pub max_tokens: usize,
    /// The default time limit of one job, from verification to the checked
    /// receipt (`dbchat -model-job-timeout` changes it).
    pub job_timeout: Duration,
    /// The reviewed chat template.
    pub template: Template,
}

/// The table.
pub static TABLE: &[ModelSpec] = &[
    // Node OS text build: llama-server, 4096-token context
    // (`TEXT_CONTEXT_SIZE` in `nodeos/text/build.sh`), thinking off.
    ModelSpec {
        id: "qwen4-35b-a3b-q4-k-m",
        display_name: "Qwen4 35B A3B",
        workflow: "llama-text-greedy-v1",
        context_tokens: 4096,
        max_tokens: 1024,
        job_timeout: Duration::from_secs(300),
        template: Template::Qwen4ThinkingOff,
    },
    // TODO(second model): DeepSeek V4.1 Flash on a two-box pair, chat mode
    // with thinking off. Its model ID, workflow, context size, max_tokens,
    // job time limit and chat template are not final. Add its Template
    // variant (rendered from its own template, with its special-token list
    // generated from the served GGUF) and then its row here. Until then the
    // bridge refuses it as a model with no row.
];

/// Rows for the tests only: a second model with another template, for the
/// routing tests.
#[cfg(test)]
pub static TEST_TABLE: &[ModelSpec] = &[ModelSpec {
    id: "test-plain-7b",
    display_name: "Test Plain 7B",
    workflow: "test-text-v1",
    context_tokens: 2048,
    max_tokens: 256,
    job_timeout: Duration::from_secs(30),
    template: Template::TestPlain,
}];

/// The row of `id`, or `None` for a model the bridge must refuse.
pub fn lookup(id: &str) -> Option<&'static ModelSpec> {
    #[cfg(test)]
    if let Some(m) = TEST_TABLE.iter().find(|m| m.id == id) {
        return Some(m);
    }
    TABLE.iter().find(|m| m.id == id)
}

/// A model this bridge serves: its row and its job limits here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// The table row.
    pub spec: &'static ModelSpec,
    /// Jobs of this model at once; at most the bridge's `max_jobs`.
    pub max_jobs: usize,
    /// The time limit of one job of this model.
    pub job_timeout: Duration,
}

impl Served {
    /// The model `id` with its table defaults, or `None` when it has no row.
    pub fn new(id: &str, max_jobs: usize) -> Option<Self> {
        lookup(id).map(|spec| Self { spec, max_jobs, job_timeout: spec.job_timeout })
    }

    /// The model ID.
    pub fn id(&self) -> &'static str {
        self.spec.id
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn every_row_is_complete_and_ids_are_unique() {
        let mut ids: Vec<&str> = TABLE.iter().chain(TEST_TABLE).map(|m| m.id).collect();
        for m in TABLE.iter().chain(TEST_TABLE) {
            assert!(!m.id.is_empty() && !m.display_name.is_empty() && !m.workflow.is_empty(), "{m:?}");
            assert!(m.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'), "{m:?}");
            assert!((1..=db_wire::MAX_TEXT_TOKENS.unsigned_abs() as usize).contains(&m.max_tokens), "{m:?}");
            assert!(m.context_tokens > m.max_tokens + crate::template::CONTEXT_MARGIN_TOKENS, "{m:?}");
            assert!(m.job_timeout >= Duration::from_secs(10), "{m:?}");
        }
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), n, "a model ID has two rows");
    }

    #[test]
    fn the_release_table_has_qwen4_with_thinking_off_and_no_test_rows() {
        let q = lookup("qwen4-35b-a3b-q4-k-m").unwrap();
        assert_eq!(q.template, Template::Qwen4ThinkingOff);
        assert_eq!((q.workflow, q.context_tokens, q.max_tokens), ("llama-text-greedy-v1", 4096, 1024));
        assert!(TABLE.iter().all(|m| m.template != Template::TestPlain));
    }

    #[test]
    fn a_model_without_a_row_is_refused() {
        for id in ["", "qwen4-35b-a3b", "QWEN4-35B-A3B-Q4-K-M", "deepseek-v4.1", "qwen4-35b-a3b-q4-k-m "] {
            assert!(lookup(id).is_none(), "{id:?}");
            assert!(Served::new(id, 4).is_none(), "{id:?}");
        }
        let s = Served::new("qwen4-35b-a3b-q4-k-m", 3).unwrap();
        assert_eq!((s.id(), s.max_jobs, s.job_timeout), ("qwen4-35b-a3b-q4-k-m", 3, Duration::from_secs(300)));
    }
}
