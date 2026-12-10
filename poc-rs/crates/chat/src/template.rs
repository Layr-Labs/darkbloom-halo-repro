//! How a conversation becomes the one prompt string of a text job, for any
//! model in the table ([`crate::models`]).
//!
//! The Halo text engine sends the job's prompt to llama-server's raw
//! `/v1/completions` endpoint (`crates/engine/src/llama.rs`). That endpoint
//! applies no chat template, and llama-server parses the special tokens of
//! the model's vocabulary in the prompt text. So the bridge renders each
//! model's own template, and message text never contains a special token of
//! that model ([`neutralize`]).
//!
//! This module holds what every template shares: the messages, the
//! special-token rule and the fitting of a conversation into one job. Each
//! [`Template`] variant is one reviewed renderer, in its own module.

use crate::{deepseek, gemma4, inkling2, qwen4};
use db_wire::MAX_PROMPT_BYTES;
use std::collections::HashSet;
use std::sync::OnceLock;
use zeroize::{Zeroize as _, Zeroizing};

/// The system prompt the bridge adds when a request carries none. A booth
/// passes its own with `dbchat -system-prompt-file`.
pub const DEFAULT_SYSTEM_PROMPT: &str = "You are a helpful assistant. \
Keep answers short and clear: a few sentences, a short list, or one short code example. \
Use Markdown. Put code in fenced code blocks with a language tag.";

/// Tokens kept free beyond `max_tokens`, for the estimate's error.
pub const CONTEXT_MARGIN_TOKENS: usize = 64;

/// The word joiner (U+2060) that [`neutralize`] puts after the first
/// character of a special token.
pub const WORD_JOINER: char = '\u{2060}';

/// A model's special tokens: the strings that the model's engine matches as
/// whole tokens in prompt text.
#[derive(Debug)]
pub struct Vocabulary {
    /// Every special token, one per line: generated data from the served
    /// model's files, never a hand-kept list.
    pub tokens: &'static str,
    /// Prefixes treated as special tokens too, as a second line of defence
    /// for a token family (ChatML's `<|`).
    pub prefixes: &'static [&'static str],
    /// The markers as a set, built at first use, so that [`neutralize`]
    /// costs a few look-ups per character, not one comparison per marker
    /// (DeepSeek V4.1 has 1,283 special tokens).
    index: OnceLock<MarkerIndex>,
}

/// The markers of a [`Vocabulary`], for look-up.
#[derive(Debug)]
struct MarkerIndex {
    /// Every marker.
    set: HashSet<&'static str>,
    /// The distinct byte lengths of the markers.
    lengths: Vec<usize>,
    /// The first bytes of the markers.
    first_bytes: [bool; 256],
}

impl Vocabulary {
    /// The vocabulary of these special tokens and extra prefixes.
    pub const fn new(tokens: &'static str, prefixes: &'static [&'static str]) -> Self {
        Self { tokens, prefixes, index: OnceLock::new() }
    }

    /// The special tokens, then the extra prefixes.
    pub fn markers(&self) -> impl Iterator<Item = &'static str> {
        self.tokens.lines().filter(|t| !t.is_empty()).chain(self.prefixes.iter().copied())
    }

    /// Whether a marker starts `text`: the same as
    /// `self.markers().any(|t| text.starts_with(t))`.
    fn marker_starts(&self, text: &str) -> bool {
        let ix = self.index.get_or_init(|| {
            let set: HashSet<&'static str> = self.markers().collect();
            let mut lengths: Vec<usize> = set.iter().map(|t| t.len()).collect();
            lengths.sort_unstable();
            lengths.dedup();
            let mut first_bytes = [false; 256];
            for t in &set {
                if let Some(slot) = t.as_bytes().first().and_then(|&b| first_bytes.get_mut(usize::from(b))) {
                    *slot = true;
                }
            }
            MarkerIndex { set, lengths, first_bytes }
        });
        let Some(&b) = text.as_bytes().first() else { return false };
        ix.first_bytes.get(usize::from(b)).is_some_and(|&first| first)
            && ix.lengths.iter().any(|&n| text.get(..n).is_some_and(|head| ix.set.contains(head)))
    }
}

/// Message text can never contain a special token of `vocabulary`, so it
/// can never open or close a turn. Where a special token (or an extra
/// prefix) starts, its first character gets a word joiner after it. Every
/// marker is at least two characters long and holds no word joiner, so no
/// marker is left in the text, which stays visible. Other text is unchanged.
pub fn neutralize(text: &str, vocabulary: &Vocabulary) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, c) in text.char_indices() {
        out.push(c);
        if vocabulary.marker_starts(text.get(i..).unwrap_or_default()) {
            out.push(WORD_JOINER);
        }
    }
    out
}

/// Who wrote a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Instructions for the model.
    System,
    /// The visitor.
    User,
    /// The model.
    Assistant,
}

impl Role {
    /// The role name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Assistant => "assistant",
        }
    }

    /// Parses an OpenAI role name.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "system" => Some(Self::System),
            "user" => Some(Self::User),
            "assistant" => Some(Self::Assistant),
            _ => None,
        }
    }
}

/// One chat message. The content is wiped on drop and never shown by
/// `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Message {
    /// Who wrote it.
    pub role: Role,
    /// The text.
    pub content: String,
}

impl Message {
    /// A message.
    pub fn new(role: Role, content: impl Into<String>) -> Self {
        Self { role, content: content.into() }
    }
}

impl Drop for Message {
    fn drop(&mut self) {
        self.content.zeroize();
    }
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Message").field("role", &self.role).field("content", &db_wire::Redacted(self.content.len())).finish()
    }
}

/// A reviewed chat template. Each variant renders one model family's
/// template exactly, with that model's vocabulary.
///
/// To add a model: generate its special-token list from the served model's
/// files with a generator in `tools/text-model/` (`gguf-special-tokens.py`
/// for llama-server, `hf-added-tokens.py` for an engine that matches every
/// added token), add a module that renders
/// its template (with a test that pins the token file's SHA-256 and tests
/// that compare the output with the template's own output), add a variant
/// here, and add the model's row to [`crate::models::TABLE`]. Never reuse
/// another model's variant for a model whose template is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Template {
    /// Qwen4's ChatML with thinking off (`reasoning_effort = off`).
    Qwen4ThinkingOff,
    /// DeepSeek V4.1's encoding in chat mode, thinking off.
    DeepSeekV41Chat,
    /// Gemma 4's own template with thinking off (`enable_thinking = false`).
    Gemma4ThinkingOff,
    /// Inkling 2 Mini's template with `reasoning_effort = "none"`, as
    /// strix-halo-engine-lab renders it.
    Inkling2EffortNone,
    /// A small made-up template with its own vocabulary, for the tests of
    /// the bridge's per-model routing. Never in a release build.
    #[cfg(test)]
    TestPlain,
}

impl Template {
    /// The model's special tokens.
    pub fn vocabulary(self) -> &'static Vocabulary {
        match self {
            Self::Qwen4ThinkingOff => &qwen4::VOCABULARY,
            Self::DeepSeekV41Chat => &deepseek::VOCABULARY,
            Self::Gemma4ThinkingOff => &gemma4::VOCABULARY,
            Self::Inkling2EffortNone => &inkling2::VOCABULARY,
            #[cfg(test)]
            Self::TestPlain => &test_plain::VOCABULARY,
        }
    }

    /// The prompt for these messages, ending with an open assistant turn.
    /// Message text is neutralized with this template's vocabulary. The
    /// prompt holds every message's kept text, so it is never shorter than
    /// the sum of [`Template::kept_len`] over the messages ([`build_prompt`]
    /// relies on it).
    pub fn render<'a>(self, messages: impl IntoIterator<Item = &'a Message>) -> Zeroizing<String> {
        match self {
            Self::Qwen4ThinkingOff => qwen4::render(messages),
            Self::DeepSeekV41Chat => deepseek::render(messages),
            Self::Gemma4ThinkingOff => gemma4::render(messages),
            Self::Inkling2EffortNone => inkling2::render(messages),
            #[cfg(test)]
            Self::TestPlain => test_plain::render(messages),
        }
    }

    /// The bytes of a message's text that [`Template::render`] keeps at
    /// least: the text trimmed, and for Gemma 4, also without the thinking
    /// blocks of an earlier reply. Neutralizing only adds bytes.
    pub fn kept_len(self, m: &Message) -> usize {
        match self {
            Self::Qwen4ThinkingOff | Self::DeepSeekV41Chat | Self::Inkling2EffortNone => m.content.trim().len(),
            Self::Gemma4ThinkingOff => gemma4::kept_text(m).len(),
            #[cfg(test)]
            Self::TestPlain => m.content.trim().len(),
        }
    }

    /// The reply text without the template's end-of-turn tokens and blank
    /// space.
    pub fn clean_reply(self, text: &str) -> &str {
        match self {
            Self::Qwen4ThinkingOff => qwen4::clean_reply(text),
            Self::DeepSeekV41Chat => deepseek::clean_reply(text),
            Self::Gemma4ThinkingOff => gemma4::clean_reply(text),
            Self::Inkling2EffortNone => inkling2::clean_reply(text),
            #[cfg(test)]
            Self::TestPlain => text.trim().strip_suffix("[/s]").unwrap_or(text.trim()).trim(),
        }
    }

    /// A deliberately high token estimate for the model's tokenizer.
    pub fn estimate_tokens(self, text: &str) -> usize {
        match self {
            Self::Qwen4ThinkingOff => qwen4::estimate_tokens(text),
            Self::DeepSeekV41Chat => deepseek::estimate_tokens(text),
            Self::Gemma4ThinkingOff => gemma4::estimate_tokens(text),
            Self::Inkling2EffortNone => inkling2::estimate_tokens(text),
            #[cfg(test)]
            Self::TestPlain => text.len(),
        }
    }
}

/// A prompt that fits one job.
#[derive(Clone)]
pub struct Built {
    /// The rendered prompt.
    pub prompt: Zeroizing<String>,
    /// How many of the oldest messages were left out.
    pub trimmed: usize,
}

impl std::fmt::Debug for Built {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Built").field("prompt", &db_wire::Redacted(self.prompt.len())).field("trimmed", &self.trimmed).finish()
    }
}

/// The system messages and the newest user message alone do not fit one job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLong;

/// Fits a conversation into one job of `template`. The system messages (the
/// bridge's own when the request has none) and the newest message always
/// stay. Older messages leave oldest first, then any messages before the
/// next user message, until the prompt is at most [`MAX_PROMPT_BYTES`] and
/// its estimated tokens plus `max_tokens` plus [`CONTEXT_MARGIN_TOKENS`] fit
/// `context_tokens`.
pub fn build_prompt(
    template: Template,
    messages: &[Message],
    max_tokens: usize,
    context_tokens: usize,
    system_prompt: &str,
) -> Result<Built, TooLong> {
    let default_system = [Message::new(Role::System, system_prompt)];
    let system: Vec<&Message> = messages.iter().filter(|m| m.role == Role::System).collect();
    let head: Vec<&Message> = if system.is_empty() { default_system.iter().collect() } else { system };
    // Each message other than a system message, with its kept length.
    let mut rest: &[(&Message, usize)] =
        &messages.iter().filter(|m| m.role != Role::System).map(|m| (m, template.kept_len(m))).collect::<Vec<_>>();
    let fits = |prompt: &str| {
        prompt.len() <= MAX_PROMPT_BYTES && template.estimate_tokens(prompt) + max_tokens + CONTEXT_MARGIN_TOKENS <= context_tokens
    };
    // A prompt is never shorter than its messages' kept texts (see
    // [`Template::render`]), so messages whose kept texts alone pass the
    // byte limit cannot fit: they are not rendered. That bounds the work for
    // a large request to a few renders of at most `MAX_PROMPT_BYTES`.
    let head_bytes = head.iter().map(|m| template.kept_len(m)).sum::<usize>();
    let mut trimmed = 0;
    loop {
        if head_bytes + rest.iter().map(|&(_, n)| n).sum::<usize>() <= MAX_PROMPT_BYTES {
            let prompt = template.render(head.iter().copied().chain(rest.iter().map(|&(m, _)| m)));
            if fits(&prompt) {
                return Ok(Built { prompt, trimmed });
            }
        }
        // Drop the oldest message, then anything before the next user
        // message, so the history starts with the user.
        let Some((_, tail)) = rest.split_first().filter(|_| rest.len() > 1) else { return Err(TooLong) };
        rest = tail;
        trimmed += 1;
        while let [(first, _), tail @ ..] = rest
            && !tail.is_empty()
            && first.role != Role::User
        {
            rest = tail;
            trimmed += 1;
        }
    }
}

/// The test template: `[role]text[/s]` turns, ending with an open
/// `[assistant]` turn, with a vocabulary that shares no token with Qwen4's.
#[cfg(test)]
mod test_plain {
    use super::{Message, Vocabulary, neutralize};
    use zeroize::Zeroizing;

    pub(super) static VOCABULARY: Vocabulary = Vocabulary::new("[/s]\n[assistant]\n[system]\n[user]\n", &[]);

    pub(super) fn render<'a>(messages: impl IntoIterator<Item = &'a Message>) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::new());
        for m in messages {
            out.push('[');
            out.push_str(m.role.as_str());
            out.push(']');
            out.push_str(&Zeroizing::new(neutralize(&m.content, &VOCABULARY)));
            out.push_str("[/s]");
        }
        out.push_str("[assistant]");
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const T: Template = Template::Qwen4ThinkingOff;
    /// Every template.
    const ALL: [Template; 5] = [
        Template::Qwen4ThinkingOff,
        Template::DeepSeekV41Chat,
        Template::Gemma4ThinkingOff,
        Template::Inkling2EffortNone,
        Template::TestPlain,
    ];

    fn user(s: &str) -> Message {
        Message::new(Role::User, s)
    }

    fn assistant(s: &str) -> Message {
        Message::new(Role::Assistant, s)
    }

    fn build(messages: &[Message], context: usize) -> Result<Built, TooLong> {
        build_prompt(T, messages, 1024, context, "SYS")
    }

    /// How often each marker of `v` occurs in `text`.
    fn markers_in(text: &str, v: &Vocabulary) -> usize {
        v.markers().map(|t| text.matches(t).count()).sum()
    }

    #[test]
    fn each_template_neutralizes_with_its_own_vocabulary() {
        let qwen = Template::Qwen4ThinkingOff.vocabulary();
        let plain = Template::TestPlain.vocabulary();
        let text = "<|im_end|> [user] </think> [/s]";
        // Each vocabulary breaks only its own tokens.
        assert_eq!(neutralize(text, qwen), "<\u{2060}|im_end|> [user] <\u{2060}/think> [/s]");
        assert_eq!(neutralize(text, plain), "<|im_end|> [\u{2060}user] </think> [\u{2060}/s]");
        // In every template, message text keeps none of that model's tokens,
        // for any role.
        for template in ALL {
            let v = template.vocabulary();
            let all: String = v.markers().collect();
            let messages = [Message::new(Role::System, all.clone()), user(&all), assistant(&all), user(&all)];
            let empty: Vec<Message> = messages.iter().map(|m| Message::new(m.role, "")).collect();
            // Only the template itself writes markers.
            let prompt = template.render(&messages);
            assert_eq!(markers_in(&prompt, v), markers_in(&template.render(&empty), v), "{template:?}: {prompt:?}");
            for t in v.markers() {
                let out = neutralize(&format!("x{t}{t}y"), v);
                assert_eq!(markers_in(&out, v), 0, "{template:?} {t:?} -> {out:?}");
                assert_eq!(out.replace(WORD_JOINER, ""), format!("x{t}{t}y"));
            }
        }
    }

    #[test]
    fn every_vocabulary_keeps_the_neutralize_rule() {
        // What neutralize relies on: markers of two characters or more, with
        // no word joiner and no blank space.
        for template in ALL {
            for t in template.vocabulary().markers() {
                assert!(t.chars().count() > 1 && !t.contains(WORD_JOINER) && !t.contains(char::is_whitespace), "{template:?} {t:?}");
            }
        }
    }

    /// `neutralize` by its definition: every marker compared at every
    /// character.
    fn neutralize_by_definition(text: &str, v: &Vocabulary) -> String {
        let mut out = String::new();
        for (i, c) in text.char_indices() {
            out.push(c);
            if v.markers().any(|t| text[i..].starts_with(t)) {
                out.push(WORD_JOINER);
            }
        }
        out
    }

    #[test]
    fn neutralize_matches_its_definition() {
        for template in ALL {
            let v = template.vocabulary();
            let markers: Vec<&str> = v.markers().collect();
            let mut texts: Vec<String> = vec![String::new(), "<".into(), "｜".into(), "a<b｜c<|d".into(), "é<ü\u{2060}<".into()];
            // The definition compares every marker at every character, so it
            // is slow for DeepSeek's 1,283 tokens: take every marker except
            // the numbered placeholder families, and every 100th of those.
            for (k, t) in markers.iter().enumerate().filter(|(k, t)| !t.contains("place") || k % 100 == 0) {
                let chars: Vec<char> = t.chars().collect();
                let other = markers[(k * 7 + 3) % markers.len()];
                texts.push((*t).to_owned());
                texts.push(chars[..chars.len() - 1].iter().collect());
                texts.push(chars[1..].iter().collect());
                texts.push(format!("x{t}{other}y{}", chars[0]));
                texts.push(format!("{}{t} {t}", other.chars().next().unwrap()));
            }
            for text in &texts {
                assert_eq!(neutralize(text, v), neutralize_by_definition(text, v), "{template:?} {text:?}");
            }
        }
    }

    /// `build_prompt` without its byte bound: every candidate rendered.
    fn build_by_definition(template: Template, messages: &[Message], max_tokens: usize, context: usize) -> Option<(String, usize)> {
        let sys = [Message::new(Role::System, "SYS")];
        let head: Vec<&Message> = sys.iter().collect();
        let mut rest: Vec<&Message> = messages.iter().filter(|m| m.role != Role::System).collect();
        let mut trimmed = 0;
        loop {
            let p = template.render(head.iter().chain(rest.iter()).copied());
            if p.len() <= MAX_PROMPT_BYTES && template.estimate_tokens(&p) + max_tokens + CONTEXT_MARGIN_TOKENS <= context {
                return Some((p.to_string(), trimmed));
            }
            if rest.len() < 2 {
                return None;
            }
            rest.remove(0);
            trimmed += 1;
            while rest.len() > 1 && rest[0].role != Role::User {
                rest.remove(0);
                trimmed += 1;
            }
        }
    }

    #[test]
    fn the_byte_bound_changes_no_result() {
        let sizes = [0, 1, 7, 900, 3000, 4090, 4096, 8000, 8192, 9000];
        for template in ALL {
            let marker = template.vocabulary().markers().next().unwrap();
            for (k, &a) in sizes.iter().enumerate() {
                let b = sizes[(k * 3 + 1) % sizes.len()];
                let filler = |n: usize| " x".repeat(n / 2);
                let msgs = [
                    user(&filler(a)),
                    assistant(&format!("  {}  ", filler(b))),
                    user(&marker.repeat(a / marker.len().max(1) / 4)),
                    assistant(&filler(b / 2)),
                    user(&filler(a / 3)),
                ];
                for context in [1300, 4096, 1 << 20] {
                    let want = build_by_definition(template, &msgs, 256, context);
                    let got = build_prompt(template, &msgs, 256, context, "SYS").ok().map(|b| (b.prompt.to_string(), b.trimmed));
                    assert_eq!(got, want, "{template:?} {a} {b} {context}");
                }
            }
        }
    }

    #[test]
    fn a_large_request_is_cheap_to_fit() {
        // 64 messages of 4 KiB that are all marker openings: the most work a
        // request can ask for. The byte bound renders only what can fit.
        for template in [Template::Qwen4ThinkingOff, Template::DeepSeekV41Chat, Template::Gemma4ThinkingOff, Template::Inkling2EffortNone] {
            let opening = template.vocabulary().prefixes[0];
            let big = opening.repeat(4096 / opening.len());
            let mut msgs: Vec<Message> = (0..63).map(|k| if k % 2 == 0 { user(&big) } else { assistant(&big) }).collect();
            msgs.push(user("last"));
            let start = std::time::Instant::now();
            let b = build_prompt(template, &msgs, 1024, 4096, "SYS").unwrap();
            assert!(b.trimmed >= 62, "{template:?} {}", b.trimmed);
            assert!(start.elapsed() < std::time::Duration::from_secs(2), "{template:?} {:?}", start.elapsed());
        }
    }

    #[test]
    fn the_byte_bound_uses_the_kept_text() {
        // Gemma 4 drops the thinking blocks of earlier replies, so a reply
        // whose raw text alone passes the byte limit can still fit. The
        // other templates keep such a reply's text and trim it.
        let thought = format!("<|channel>thought\n{}<channel|>", "x".repeat(MAX_PROMPT_BYTES));
        let msgs = [user("a"), assistant(&format!("{thought}Yo.")), user("b")];
        for template in ALL {
            let want = build_by_definition(template, &msgs, 256, 4096);
            let got = build_prompt(template, &msgs, 256, 4096, "SYS").ok().map(|b| (b.prompt.to_string(), b.trimmed));
            assert_eq!(got, want, "{template:?}");
        }
        let b = build_prompt(Template::Gemma4ThinkingOff, &msgs, 256, 4096, "SYS").unwrap();
        assert_eq!(b.trimmed, 0);
        assert!(b.prompt.contains("<|turn>model\nYo.<turn|>\n"), "{:?}", b.prompt);
        assert_eq!(build_prompt(T, &msgs, 256, 4096, "SYS").unwrap().trimmed, 2);
    }

    #[test]
    fn plain_text_with_angle_brackets_is_unchanged() {
        let v = T.vocabulary();
        for text in ["<div>", "</div>", "a < b", "a <b", "std::vector<int>", "<thinking>", "</think", "<tool", "x<", "<", "", "<<>>", "é<ü"]
        {
            assert_eq!(neutralize(text, v), text);
        }
    }

    #[test]
    fn adds_the_bridge_system_prompt_when_the_request_has_none() {
        let b = build(&[user("Hi")], 4096).unwrap();
        assert!(b.prompt.starts_with(&format!("{}<|im_start|>system\nSYS<|im_end|>\n", qwen4::EFFORT_TURN)));
        assert_eq!(b.trimmed, 0);
    }

    #[test]
    fn keeps_every_system_message_first_and_in_order() {
        let msgs = [user("Hi"), Message::new(Role::System, "Mine"), assistant("Yo"), Message::new(Role::System, "Two"), user("Q")];
        let b = build(&msgs, 4096).unwrap();
        assert!(b.prompt.starts_with(&format!(
            "{}<|im_start|>system\nMine<|im_end|>\n<|im_start|>system\nTwo<|im_end|>\n<|im_start|>user\nHi",
            qwen4::EFFORT_TURN
        )));
        assert!(!b.prompt.contains("SYS"));
    }

    #[test]
    fn drops_the_oldest_exchanges_first_and_keeps_the_newest_message() {
        let long = "y".repeat(4500);
        let msgs = [
            user(&format!("old {long}")),
            assistant(&format!("old reply {long}")),
            user("middle"),
            assistant("middle reply"),
            user("newest"),
        ];
        let b = build(&msgs, 4096).unwrap();
        assert_eq!(b.trimmed, 2);
        assert!(!b.prompt.contains("old"));
        assert!(b.prompt.contains("user\nmiddle<|im_end|>"));
        assert!(b.prompt.ends_with("user\nnewest<|im_end|>\n<|im_start|>assistant\n<think></think>"));
        assert!(b.prompt.len() <= MAX_PROMPT_BYTES);
        assert!(T.estimate_tokens(&b.prompt) + 1024 <= 4096);
    }

    #[test]
    fn the_history_after_trimming_starts_with_a_user_message() {
        // An assistant message first (as after a failed reply) goes with the
        // oldest user message.
        let msgs = [user(&"a".repeat(9000)), assistant("b"), assistant("c"), user("d")];
        let b = build(&msgs, 4096).unwrap();
        assert_eq!(b.trimmed, 3);
        assert_eq!(
            b.prompt.as_str(),
            format!(
                "{}<|im_start|>system\nSYS<|im_end|>\n<|im_start|>user\nd<|im_end|>\n<|im_start|>assistant\n<think></think>",
                qwen4::EFFORT_TURN
            )
        );
    }

    #[test]
    fn refuses_a_newest_message_that_cannot_fit_alone() {
        assert_eq!(build(&[user(&"z".repeat(MAX_PROMPT_BYTES))], 4096).unwrap_err(), TooLong);
        // The byte limit binds even with a large context.
        assert_eq!(build_prompt(T, &[user(&"z".repeat(MAX_PROMPT_BYTES))], 1, 1 << 20, "S").unwrap_err(), TooLong);
    }

    #[test]
    fn a_smaller_context_trims_more() {
        let msgs = [user(&"a".repeat(900)), assistant(&"b".repeat(900)), user("c")];
        assert_eq!(build(&msgs, 4096).unwrap().trimmed, 0);
        assert_eq!(build(&msgs, 1300).unwrap().trimmed, 2);
    }

    #[test]
    fn the_token_limit_counts_max_tokens_and_the_margin() {
        let msgs = [user("x")];
        let prompt = T.render(&[Message::new(Role::System, "SYS"), user("x")]);
        let need = T.estimate_tokens(&prompt) + 1024 + CONTEXT_MARGIN_TOKENS;
        assert!(build(&msgs, need).is_ok());
        assert_eq!(build(&msgs, need - 1).unwrap_err(), TooLong);
    }

    #[test]
    fn the_estimate_is_the_templates_own() {
        // The test template counts one token per byte, so it trims where
        // Qwen4's one-per-three-bytes estimate does not.
        let msgs = [user(&"a".repeat(1500)), assistant("b"), user("c")];
        assert_eq!(build_prompt(T, &msgs, 1024, 4096, "S").unwrap().trimmed, 0);
        assert_eq!(build_prompt(Template::TestPlain, &msgs, 1024, 2048, "S").unwrap().trimmed, 2);
    }

    #[test]
    fn debug_output_redacts_message_text() {
        let b = build(&[user("SECRET-PROMPT")], 4096).unwrap();
        for out in [format!("{:?}", user("SECRET-PROMPT")), format!("{b:?}")] {
            assert!(!out.contains("SECRET"), "{out}");
        }
    }
}
