//! The booth chat bridge (`dbchat`): a small subset of the OpenAI chat API
//! for a kiosk chat app, over consumer-sealed text jobs.
//!
//! The bridge serves the models of a fixed, reviewed table ([`models`]). For
//! each chat request it renders the whole conversation into one prompt with
//! the requested model's template ([`template`]), chooses at random a leased
//! provider that serves that model, and runs one
//! sealed text job with the consumer library, as `dbclient text` does: the
//! library verifies the Halo's attestation itself, seals the prompt to its
//! TPM-bound key and checks the signed receipt before it opens the reply
//! ([`grid`]). The bridge returns the reply with a summary of the checked
//! receipt, as Server-Sent Events or one JSON response ([`api`], [`http`]).
//! It also serves the app's built files on the same origin.
//!
//! The bridge sees the prompt and the reply in plain text. It never logs or
//! stores either one; private text is wiped when it is dropped.

#![forbid(unsafe_code)]

pub mod api;
pub mod deepseek;
pub mod gemma4;
pub mod inkling2;
pub mod grid;
pub mod http;
pub mod models;
pub mod qwen4;
pub mod template;

pub use api::BridgeError;
pub use grid::{Failure, Grid, Provider, Ran};
pub use http::{App, Config, OwnNames, own_names};
pub use models::{ModelSpec, Served};

#[cfg(test)]
mod tests;
