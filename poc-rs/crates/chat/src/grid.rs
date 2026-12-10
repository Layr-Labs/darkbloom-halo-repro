//! The grid side: which providers serve which text models, and one sealed
//! text job, as
//! `dbclient text` runs it. [`Grid`] is implemented for the consumer
//! library's [`db_client::Client`], which verifies the Halo's attestation
//! itself, seals the prompt to its TPM-bound key and checks the signed
//! receipt before it opens the result.

use crate::api::{BridgeError, errors};
use db_client::{Client, TextRequest};
use db_tpmattest::Tier;
use std::future::Future;
use zeroize::Zeroizing;

/// A grid failure: the code the app sees, and detail for the operator log.
/// Neither carries a prompt or a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// What the app sees.
    pub error: BridgeError,
    /// For the bridge's log.
    pub detail: String,
}

impl Failure {
    /// A failure with its detail.
    pub fn new(error: BridgeError, detail: impl Into<String>) -> Self {
        Self { error, detail: detail.into() }
    }
}

/// A finished, receipt-checked job.
pub struct Ran {
    /// The opened result.
    pub content: Zeroizing<String>,
    /// The verifier's tier for the Halo.
    pub tier: Tier,
    /// The release the Halo attested.
    pub release: String,
    /// Prompt tokens from the signed receipt.
    pub prompt_tokens: i64,
    /// Completion tokens from the signed receipt.
    pub completion_tokens: i64,
}

impl std::fmt::Debug for Ran {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ran")
            .field("content", &db_wire::Redacted(self.content.len()))
            .field("tier", &self.tier)
            .field("release", &self.release)
            .field("prompt_tokens", &self.prompt_tokens)
            .field("completion_tokens", &self.completion_tokens)
            .finish()
    }
}

/// A leased provider and the text models its hello lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    /// The provider ID.
    pub id: String,
    /// The IDs of its text models.
    pub models: Vec<String>,
}

impl Provider {
    /// Whether it serves `model` as a text model.
    pub fn serves(&self, model: &str) -> bool {
        self.models.iter().any(|m| m == model)
    }
}

/// What the bridge needs from the grid.
pub trait Grid: Send + Sync + 'static {
    /// The leased providers with their text models.
    fn providers(&self) -> impl Future<Output = Result<Vec<Provider>, Failure>> + Send;

    /// Runs one text job on `provider`: verify, seal, submit, wait, check
    /// the receipt, open. `progress` gets each job state the coordinator
    /// reports.
    fn run(
        &self,
        provider: &str,
        request: &TextRequest,
        progress: impl FnMut(&str) + Send,
    ) -> impl Future<Output = Result<Ran, Failure>> + Send;
}

/// The trust tiers that may answer a chat (`crates/tpmattest/src/policy.rs`).
/// host-os reaches here only for a provider the operator lists
/// (`dbchat -host-provider`): the client's verifier grants it to no other.
pub fn text_tier(tier: &Tier) -> bool {
    matches!(tier, Tier::Attested | Tier::AttestedEncryptedMemory | Tier::HostOs)
}

/// The contract's code for a consumer library error (BRIDGE.md, "Grid
/// side"):
///
/// - a failed connection, TLS or DNS, or an unreadable response:
///   `grid_unreachable`;
/// - an error status from the coordinator, or a job in state `error`:
///   `job_failed`;
/// - a failed attestation, tier or receipt check: `receipt_unverified`.
///   The library reports every other check as `Error::Invalid`; those fail
///   closed as `receipt_unverified` too, and the result is discarded.
pub fn classify(e: &db_client::Error) -> BridgeError {
    match e {
        db_client::Error::Http(_) => errors::GRID_UNREACHABLE,
        db_client::Error::Status { .. } | db_client::Error::JobFailed(_) => errors::JOB_FAILED,
        db_client::Error::Verification { .. } | db_client::Error::Invalid(_) => errors::RECEIPT_UNVERIFIED,
    }
}

fn failure(e: &db_client::Error) -> Failure {
    Failure::new(classify(e), e.to_string())
}

impl Grid for Client {
    async fn providers(&self) -> Result<Vec<Provider>, Failure> {
        let all = Client::providers(self).await.map_err(|e| failure(&e))?;
        Ok(all
            .into_iter()
            .map(|p| Provider { models: p.models.into_iter().filter(|m| m.kind == "text").map(|m| m.id).collect(), id: p.provider_id })
            .collect())
    }

    async fn run(&self, provider: &str, request: &TextRequest, mut progress: impl FnMut(&str) + Send) -> Result<Ran, Failure> {
        let r = self.generate_text(provider, request, |state, _, _| progress(state)).await.map_err(|e| failure(&e))?;
        let tier = r.verified.verdict.tier.clone();
        if !text_tier(&tier) {
            return Err(Failure::new(errors::RECEIPT_UNVERIFIED, format!("tier {tier} may not answer a chat")));
        }
        let content = std::str::from_utf8(&r.data).map_err(|_| Failure::new(errors::RECEIPT_UNVERIFIED, "result is not UTF-8"))?;
        Ok(Ran {
            content: Zeroizing::new(content.to_owned()),
            tier,
            release: r.verified.verdict.release.clone(),
            prompt_tokens: r.receipt.units.prompt_tokens,
            completion_tokens: r.receipt.units.completion_tokens,
        })
    }
}

/// A uniform index in `0..n` from the OS CSPRNG (rejection sampling), so
/// the consumer, not the coordinator, chooses the Halo.
pub fn uniform_index(n: usize) -> usize {
    let n64 = n as u64;
    if n64 <= 1 {
        return 0;
    }
    let zone = u64::MAX - (u64::MAX % n64);
    loop {
        let mut b = [0u8; 8];
        if getrandom::fill(&mut b).is_err() {
            return 0;
        }
        let v = u64::from_le_bytes(b);
        if v < zone {
            return usize::try_from(v % n64).unwrap_or(0);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn library_errors_map_to_the_contract_codes() {
        let verdict = Box::new(db_tpmattest::Verdict::default());
        let cases = [
            (db_client::Error::Http("GET /v1/providers: error sending request: connection refused".to_owned()), "grid_unreachable", 503),
            (db_client::Error::Status { status: 503, message: "POST /v1/jobs: 503: provider gone".to_owned() }, "job_failed", 502),
            (
                db_client::Error::Status { status: 429, message: "POST /v1/jobs: 429: too many jobs in flight".to_owned() },
                "job_failed",
                502,
            ),
            (db_client::Error::JobFailed("provider: engine_unavailable".to_owned()), "job_failed", 502),
            (db_client::Error::Verification { message: "quote: bad signature".to_owned(), verdict }, "receipt_unverified", 502),
            (db_client::Error::Invalid("receipt does not match this job".to_owned()), "receipt_unverified", 502),
            (db_client::Error::Invalid("receipt is not signed by the attested provider".to_owned()), "receipt_unverified", 502),
            (
                db_client::Error::Invalid("private text requires an approved boot and a TPM-bound job key".to_owned()),
                "receipt_unverified",
                502,
            ),
        ];
        for (e, code, status) in cases {
            let got = classify(&e);
            assert_eq!((got.code, got.status), (code, status), "{e}");
        }
    }

    #[test]
    fn only_production_and_listed_host_tiers_answer() {
        assert!(text_tier(&Tier::Attested));
        assert!(text_tier(&Tier::AttestedEncryptedMemory));
        assert!(text_tier(&Tier::HostOs));
        for t in [Tier::DevSimulated, Tier::HardwareDevOs, Tier::Rejected, Tier::Other("x".to_owned())] {
            assert!(!text_tier(&t), "{t}");
        }
    }

    #[test]
    fn uniform_index_stays_in_range_and_reaches_every_index() {
        assert_eq!(uniform_index(0), 0);
        assert_eq!(uniform_index(1), 0);
        let mut seen = [false; 4];
        for _ in 0..400 {
            let i = uniform_index(4);
            assert!(i < 4);
            if let Some(s) = seen.get_mut(i) {
                *s = true;
            }
        }
        assert!(seen.iter().all(|s| *s), "{seen:?}");
    }
}
