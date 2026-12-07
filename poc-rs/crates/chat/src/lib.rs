//! The booth chat bridge (`dbchat`): a small subset of the OpenAI chat API
//! for a kiosk chat app, over consumer-sealed text jobs.
//!
//! For each chat request the bridge renders the whole conversation into one
//! ChatML prompt ([`chatml`]), chooses a leased Halo at random, and runs one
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
pub mod chatml;
pub mod grid;
pub mod http;

pub use api::BridgeError;
pub use grid::{Failure, Grid, Ran};
pub use http::{App, Config, Model, OwnNames, own_names};

#[cfg(test)]
mod tests;
