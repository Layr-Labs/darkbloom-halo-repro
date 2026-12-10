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
    // Node OS pair images: DeepSeek V4.1 Flash 1017 (Q2 GGUF, DSpark
    // drafter, dense and trellis overlays) on strix-halo-engine-lab across
    // two Halos, chat mode, thinking off, greedy. Limits as for Qwen4 (design
    // D10: 4,096-token context, 1,024 output tokens). The ID and the workflow
    // are proposed here: the pair's release must list the same ID, and the
    // shel engine adapter must name the same workflow.
    //
    // Job time limit: shel's slowest published pair decode on its own USB4
    // transport is 24.6 tok/s (HTTP, one request, no draft; DSpark gives
    // 31.7-60.2), so 1,024 tokens take about 42 s, plus a few seconds of
    // prefill (695.7 tok/s) and of verification and sealing: about 50 s.
    // Our toolchain (ROCm 10.0, IOMMU on) is not what shel measured, so the
    // limit keeps a wide margin: 300 s, the same as the lead adapter's
    // per-job deadline in the design, so the bridge does not give up on a
    // job that the lead still runs.
    ModelSpec {
        id: "deepseek-v4.1-flash-1017-q2",
        display_name: "DeepSeek V4.1 Flash",
        workflow: "shel-text-greedy-v1",
        context_tokens: 4096,
        max_tokens: 1024,
        job_timeout: Duration::from_secs(300),
        template: Template::DeepSeekV41Chat,
    },
    // Node OS text build, as for Qwen4: llama-server, 4096-token context,
    // thinking off. The file is Google's QAT Q4_0 of Gemma 4 26B A4B:
    // `ggml-org/gemma-4-26B-A4B-it-GGUF` revision
    // `1ca99aae748b4b01f609fa51eb23682ee5f00b85`,
    // `gemma-4-26B-A4B-it-Q4_0.gguf`, 14,618,145,824 bytes, SHA-256
    // `d208665ab1cd3a69f7a9a4bc59430e8448c8093d9b06334f566ac59d6d504a03`.
    ModelSpec {
        id: "gemma4-26b-a4b-it-q4-0",
        display_name: "Gemma 4 26B A4B",
        workflow: "llama-text-greedy-v1",
        context_tokens: 4096,
        max_tokens: 1024,
        job_timeout: Duration::from_secs(300),
        template: Template::Gemma4ThinkingOff,
    },
    // Node OS text build with strix-halo-engine-lab ("shel") at 697e0a929634,
    // single Halo, HIP: `strix-serve --model inkling2-mini --profile fast`,
    // 8192-token context, one slot, the model's own MTP head
    // (`mtp.safetensors`) on, DFlash 2 off. Checkpoint
    // `thinkingmachines/Inkling-2-Mini` revision
    // `ed40e7da625f594fc9c4990f5f66be24873c22d7`,
    // `model-00001-of-00001.safetensors`, 19,526,019,168 bytes, SHA-256
    // `65e60f51aa1284d4fb022584908c315270334d991828bb774af60584523539d1`.
    // The engine reports its model as `inkling2-mini`, so the ID is that name.
    // The agent drives it through the llama text adapter's request
    // (`llama-text-greedy-v1`, /v1/completions, greedy).
    ModelSpec {
        id: "inkling2-mini",
        display_name: "Inkling 2 Mini",
        workflow: "llama-text-greedy-v1",
        context_tokens: 8192,
        max_tokens: 1024,
        job_timeout: Duration::from_secs(300),
        template: Template::Inkling2EffortNone,
    },
    // Plasm's Qwen4 engine (MTP=3, greedy) behind the llama text adapter's
    // request (`llama-text-greedy-v1`, /v1/completions with the prompt
    // rendered here). The model is Qwen4 35B A3B, so the template is Qwen4's
    // with thinking off. The file is Unsloth's: `unsloth/Qwen4-35B-A3B-GGUF`
    // revision `3260a77d6f04ad2a5b227b1915b6a1d148140fad`,
    // `UD-Q4_K_M/Qwen4-35B-A3B-UD-Q4_K_M-00001-of-00002.gguf` (SHA-256
    // `d37d19099ff3c2eebc58c0bea9e0919fb4a1a4697d61e6081660762489b5f433`)
    // and `-00002-of-00002.gguf` (SHA-256
    // `419b93856e79a6f2338160d98d3b6b75042c57786af92c3010405b7b808dc4b4`).
    // `tools/text-model/gguf-special-tokens.py` gives the same 33 special
    // tokens for it as `qwen4-special-tokens.txt`.
    //
    // Plasm's full-context serve build holds 1,048,572 tokens, prompt and
    // reply together (1,048,576 positions less one MTP=3 verify step of 4).
    // So the bridge's own 8 KiB prompt cap (`db_wire::MAX_PROMPT_BYTES`), not
    // the context, bounds a chat here (older messages trimmed first). The
    // engine is persistent (loaded once); the job time limit is Qwen4's.
    ModelSpec {
        id: "qwen4-35b-a3b-plasm-ud-q4-k-m",
        display_name: "Qwen4 35B A3B · Plasm",
        workflow: "llama-text-greedy-v1",
        context_tokens: 1_048_572,
        max_tokens: 1024,
        job_timeout: Duration::from_secs(300),
        template: Template::Qwen4ThinkingOff,
    },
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
    fn the_release_table_has_deepseek_in_chat_mode() {
        let d = lookup("deepseek-v4.1-flash-1017-q2").unwrap();
        assert_eq!(d.template, Template::DeepSeekV41Chat);
        assert_eq!(
            (d.workflow, d.context_tokens, d.max_tokens, d.job_timeout),
            ("shel-text-greedy-v1", 4096, 1024, Duration::from_secs(300))
        );
    }

    #[test]
    fn the_release_table_has_gemma4_with_thinking_off_on_the_text_engine() {
        let g = lookup("gemma4-26b-a4b-it-q4-0").unwrap();
        assert_eq!(g.template, Template::Gemma4ThinkingOff);
        assert_eq!(
            (g.display_name, g.workflow, g.context_tokens, g.max_tokens, g.job_timeout),
            ("Gemma 4 26B A4B", "llama-text-greedy-v1", 4096, 1024, Duration::from_secs(300))
        );
    }

    #[test]
    fn the_release_table_has_inkling2_with_effort_none_on_shel() {
        let i = lookup("inkling2-mini").unwrap();
        assert_eq!(i.template, Template::Inkling2EffortNone);
        assert_eq!(
            (i.display_name, i.workflow, i.context_tokens, i.max_tokens, i.job_timeout),
            ("Inkling 2 Mini", "llama-text-greedy-v1", 8192, 1024, Duration::from_secs(300))
        );
    }

    #[test]
    fn the_release_table_has_qwen4_on_plasm_with_its_full_context() {
        use crate::template::{DEFAULT_SYSTEM_PROMPT, Message, Role, TooLong, build_prompt};
        let p = lookup("qwen4-35b-a3b-plasm-ud-q4-k-m").unwrap();
        assert_eq!(p.template, lookup("qwen4-35b-a3b-q4-k-m").unwrap().template);
        assert_eq!(
            (p.display_name, p.workflow, p.context_tokens, p.max_tokens, p.job_timeout),
            ("Qwen4 35B A3B · Plasm", "llama-text-greedy-v1", 1_048_572, 1024, Duration::from_secs(300))
        );
        // The 8 KiB prompt cap, not the context, bounds a chat here: a 7 KB
        // question fits with the whole reply; a 9 KB one does not.
        let ask = |n: usize| {
            let m = [Message::new(Role::User, "a".repeat(n))];
            build_prompt(p.template, &m, p.max_tokens, p.context_tokens, DEFAULT_SYSTEM_PROMPT).map(|b| b.trimmed)
        };
        assert_eq!(ask(7000), Ok(0));
        assert_eq!(ask(9000), Err(TooLong));
    }


    #[test]
    fn the_release_table_order_starts_with_qwen4() {
        // Qwen4 stays first, so it stays the default model.
        assert_eq!(
            TABLE.iter().map(|m| m.id).collect::<Vec<_>>(),
            [
                "qwen4-35b-a3b-q4-k-m",
                "deepseek-v4.1-flash-1017-q2",
                "gemma4-26b-a4b-it-q4-0",
                "inkling2-mini",
                "qwen4-35b-a3b-plasm-ud-q4-k-m"
            ]
        );
    }

    #[test]
    fn a_model_without_a_row_is_refused() {
        for id in [
            "",
            "qwen4-35b-a3b",
            "QWEN4-35B-A3B-Q4-K-M",
            "deepseek-v4.1",
            "qwen4-35b-a3b-q4-k-m ",
            "gemma4-26b-a4b-it",
            "gemma-4-26b-a4b-it-q4_0",
        ] {
            assert!(lookup(id).is_none(), "{id:?}");
            assert!(Served::new(id, 4).is_none(), "{id:?}");
        }
        let s = Served::new("qwen4-35b-a3b-q4-k-m", 3).unwrap();
        assert_eq!((s.id(), s.max_jobs, s.job_timeout), ("qwen4-35b-a3b-q4-k-m", 3, Duration::from_secs(300)));
    }
}
