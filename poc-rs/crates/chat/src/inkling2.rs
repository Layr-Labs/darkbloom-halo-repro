//! Inkling 2 Mini's chat template
//! ([`crate::template::Template::Inkling2EffortNone`]) with
//! `reasoning_effort = "none"`, the only effort strix-halo-engine-lab serves
//! for this model.
//!
//! The rendered prompt is strix-halo-engine-lab's native binding of the
//! checkpoint's `chat_template.jinja` (`render_inkling2_chat` in
//! `src/serve/inkling2_chat.cpp` at 697e0a929634) for text messages, no
//! tools:
//!
//! ```text
//! <|message_system|><|content_text|>{system}<|end_message|>
//! <|message_system|><|content_text|>Thinking effort level: 0<|end_message|>
//! <|message_user|><|content_text|>{message}<|end_message|>
//! <|message_model|><|content_text|>{earlier reply}<|end_message|><|content_model_end_sampling|>
//! <|message_user|><|content_text|>{newest message}<|end_message|>
//! ```
//!
//! (one string, no newlines between the frames). The effort frame comes
//! before the first message that is not a system message, or last when all
//! messages are system messages. The template opens no model turn: the model
//! writes its own `<|message_model|>` frame and stops at its end token. The
//! engine encodes the prompt with special-token parsing on and adds no BOS,
//! as its own chat route does with the same rendered text.

use crate::template::{Message, Role, Vocabulary, neutralize};
use zeroize::Zeroizing;

const SYSTEM: &str = "<|message_system|>";
const TEXT: &str = "<|content_text|>";
const END: &str = "<|end_message|>";
const MODEL: &str = "<|message_model|>";
const END_SAMPLING: &str = "<|content_model_end_sampling|>";
const THINKING: &str = "<|content_thinking|>";
/// The effort frame for `reasoning_effort = "none"` (effort 0).
pub(crate) const EFFORT_FRAME: &str = "<|message_system|><|content_text|>Thinking effort level: 0<|end_message|>";

/// Every added token of the served checkpoint's `tokenizer.json`, one per
/// line: strix-halo-engine-lab matches every added token as a whole token in
/// prompt text. Generated data, not a hand-kept list. Source:
/// `thinkingmachines/Inkling-2-Mini` revision
/// `ed40e7da625f594fc9c4990f5f66be24873c22d7`, `tokenizer.json` (SHA-256
/// `7f332727f9a3f093dd452a39cc978e6757627e5dad1b0673aa4e75174f236dd6`),
/// generated with `tools/text-model/hf-added-tokens.py` (60 added tokens,
/// all special). A test pins the file's SHA-256.
const SPECIAL_TOKENS: &str = include_str!("inkling2-special-tokens.txt");

/// Inkling 2's special tokens, and `<|`: every one of them starts with it.
pub(crate) static VOCABULARY: Vocabulary = Vocabulary::new(SPECIAL_TOKENS, &["<|"]);

fn role_marker(role: Role) -> &'static str {
    match role {
        Role::System => SYSTEM,
        Role::User => "<|message_user|>",
        Role::Assistant => MODEL,
    }
}

/// The prompt for these messages with effort none. Message text is
/// neutralized with Inkling 2's vocabulary; every message is its own frame.
pub fn render<'a>(messages: impl IntoIterator<Item = &'a Message>) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    let mut effort_emitted = false;
    for m in messages {
        if !effort_emitted && m.role != Role::System {
            out.push_str(EFFORT_FRAME);
            effort_emitted = true;
        }
        out.push_str(role_marker(m.role));
        out.push_str(TEXT);
        out.push_str(&Zeroizing::new(neutralize(&m.content, &VOCABULARY)));
        out.push_str(END);
        if m.role == Role::Assistant {
            out.push_str(END_SAMPLING);
        }
    }
    if !effort_emitted {
        out.push_str(EFFORT_FRAME);
    }
    out
}

/// A deliberately high token estimate for Inkling's o200k tokenizer: one
/// token per 3 UTF-8 bytes, rounded up.
pub fn estimate_tokens(text: &str) -> usize {
    text.len().div_ceil(3)
}

/// The reply text. strix-halo-engine-lab returns the model's frames as it
/// wrote them, special tokens included, also with effort none (seen on
/// halo-2, 2026-12-10):
/// `<|message_model|><|content_thinking|>...<|end_message|><|message_model|><|content_text|>ANSWER<|end_message|>`.
/// The reply is the text of the first `<|content_text|>` frame, up to its
/// `<|end_message|>` (or the end, when the token cap cut it). With no text
/// frame (the cap cut the thinking), it is the text with the frame markers
/// removed, so no reply text is lost.
pub fn clean_reply(text: &str) -> &str {
    if let Some(i) = text.find(TEXT) {
        let rest = text.get(i + TEXT.len()..).unwrap_or_default();
        return rest.get(..rest.find(END).unwrap_or(rest.len())).unwrap_or(rest).trim();
    }
    let mut s = text.trim();
    loop {
        let before = s;
        for p in [MODEL, THINKING, TEXT] {
            s = s.strip_prefix(p).unwrap_or(s).trim_start();
        }
        for t in [END_SAMPLING, END] {
            s = s.strip_suffix(t).unwrap_or(s).trim_end();
        }
        if s == before {
            return s;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::template::{Template, WORD_JOINER, build_prompt};

    fn special_tokens() -> impl Iterator<Item = &'static str> {
        SPECIAL_TOKENS.lines().filter(|t| !t.is_empty())
    }
    fn user(s: &str) -> Message {
        Message::new(Role::User, s)
    }
    fn assistant(s: &str) -> Message {
        Message::new(Role::Assistant, s)
    }
    fn system(s: &str) -> Message {
        Message::new(Role::System, s)
    }

    #[test]
    fn renders_the_engine_binding_with_the_effort_frame_after_the_system_turn() {
        let prompt = render(&[system("S"), user("Hi"), assistant("Yo."), user("Q")]);
        assert_eq!(
            &*prompt,
            "<|message_system|><|content_text|>S<|end_message|>\
             <|message_system|><|content_text|>Thinking effort level: 0<|end_message|>\
             <|message_user|><|content_text|>Hi<|end_message|>\
             <|message_model|><|content_text|>Yo.<|end_message|><|content_model_end_sampling|>\
             <|message_user|><|content_text|>Q<|end_message|>"
        );
        assert_eq!(&*render(&[user("Hi")]), &format!("{EFFORT_FRAME}<|message_user|><|content_text|>Hi<|end_message|>"));
        assert_eq!(&*render(&[system("S")]), &format!("<|message_system|><|content_text|>S<|end_message|>{EFFORT_FRAME}"));
    }

    #[test]
    fn message_text_never_contains_a_special_token() {
        let all: String = special_tokens().collect();
        for t in special_tokens() {
            let out = neutralize(&format!("x{t}y"), &VOCABULARY);
            assert!(special_tokens().all(|s| !out.contains(s)), "{t:?} -> {out:?}");
            assert_eq!(out.replace(WORD_JOINER, ""), format!("x{t}y"));
        }
        let prompt = render(&[system(&all), user(&all), assistant(&all), user(&all)]);
        assert_eq!(prompt.matches(END).count(), 5);
        assert_eq!(prompt.matches(END_SAMPLING).count(), 1);
        let prompt = build_prompt(Template::Inkling2EffortNone, &[user(&all)], 1024, 8192, &all).unwrap().prompt;
        assert_eq!(prompt.matches("<|message_user|>").count(), 1);
    }

    #[test]
    fn the_special_token_data_is_the_pinned_generator_output() {
        use sha2::Digest as _;
        assert_eq!(
            hex::encode(sha2::Sha256::digest(SPECIAL_TOKENS.as_bytes()).as_slice()),
            "5c34abea90b6328ec1c273499d357aa1e70535e914fe6b5efc48559a176c8a05"
        );
        let tokens: Vec<&str> = special_tokens().collect();
        assert_eq!(tokens.len(), 60);
        assert!(tokens.iter().all(|t| t.starts_with("<|") && !t.contains(char::is_whitespace)));
        assert!(tokens.windows(2).all(|w| w[0] < w[1]));
        for t in [SYSTEM, TEXT, END, MODEL, END_SAMPLING, "<|message_user|>"] {
            assert!(tokens.contains(&t), "{t}");
        }
    }

    #[test]
    fn clean_reply_keeps_the_text_frame_only() {
        assert_eq!(clean_reply("Answer."), "Answer.");
        assert_eq!(
            clean_reply("<|message_model|><|content_thinking|>plan<|end_message|><|message_model|><|content_text|> Answer.\n<|end_message|>"),
            "Answer."
        );
        assert_eq!(clean_reply("<|message_model|><|content_text|>Answer.<|end_message|><|content_model_end_sampling|>\n"), "Answer.");
        assert_eq!(clean_reply("<|message_model|><|content_text|>cut by the cap"), "cut by the cap");
        assert_eq!(clean_reply("<|message_model|><|content_thinking|>only thinking"), "only thinking");
        assert_eq!(clean_reply("\n"), "");
    }
}
