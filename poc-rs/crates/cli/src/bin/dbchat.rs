//! dbchat is the booth chat bridge. It serves a kiosk chat app and a small
//! subset of the OpenAI chat API on one origin, and turns each chat request
//! into one consumer-sealed text job, as `dbclient text` runs it: it
//! verifies the Halo's attestation itself, seals the prompt to the Halo's
//! TPM-bound key and checks the signed receipt before it opens the reply.
//!
//! ```text
//! dbchat -listen 127.0.0.1:8794 -tls-cert bridge.pem -tls-key bridge.key -host localhost -host 127.0.0.1 \
//!   -static app/dist -coordinator https://127.0.0.1:8790 -ca-cert coord-ca.pem -key-file consumer-key \
//!   -pluton-certs certs/amd-pluton -release-pub release.pub -log-pub release-log.pub -min-svn 1
//! ```
//!
//! The consumer key and the TLS key are read from files that only their
//! owner can read. dbchat never logs a prompt or a reply.

#![forbid(unsafe_code)]

use db_cli::goflag::FlagSet;
use db_cli::{cli_args, die, shutdown_signal};
use db_client::Client;
use db_log::{Logger, logf};
use db_tpmattest::{RootKind, TrustBundle, load_certificates, pinned_root, pluton_root};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

const TOOL: &str = "dbchat";

fn fail(msg: impl std::fmt::Display) -> ! {
    die(TOOL, msg)
}

/// Reads a secret from a regular file that only its owner can read.
fn read_private(path: &str, what: &str) -> Zeroizing<String> {
    let p = Path::new(path);
    let meta = std::fs::metadata(p).unwrap_or_else(|e| fail(format!("{what} {path}: {e}")));
    if !meta.is_file() {
        fail(format!("{what} {path} is not a regular file"));
    }
    check_private(path, what, &meta);
    let text = Zeroizing::new(std::fs::read_to_string(p).unwrap_or_else(|e| fail(format!("{what} {path}: {e}"))));
    Zeroizing::new(text.trim().to_owned())
}

#[cfg(unix)]
fn check_private(path: &str, what: &str, meta: &std::fs::Metadata) {
    use std::os::unix::fs::PermissionsExt as _;
    if meta.permissions().mode() & 0o077 != 0 {
        fail(format!("{what} {path} can be read by other users; run chmod 600 on it"));
    }
}

#[cfg(not(unix))]
fn check_private(_: &str, _: &str, _: &std::fs::Metadata) {}

fn main() {
    db_tls::install_default_provider();
    let mut fs = FlagSet::new(TOOL);
    fs.string("listen", "127.0.0.1:8794", "listen address (host:port)")
        .string("tls-cert", "", "PEM certificate chain: serve HTTPS (TLS 1.3 only)")
        .string("tls-key", "", "PEM private key for -tls-cert (mode 0600)")
        .multi("host", "a name the bridge answers to: an IP address or DNS name in its certificate (default with a loopback -listen: 127.0.0.1 and localhost)")
        .string("static", "", "directory of the built chat app, served for every other GET")
        .multi("cors-origin", "another origin that may call the API (scheme://host:port), with CORS headers")
        .string("coordinator", "https://127.0.0.1:8790", "coordinator URL")
        .string("ca-cert", "", "PEM bundle: the only trust anchors for an https:// coordinator (default: Mozilla's roots)")
        .string("key-file", "", "file with the consumer API key (mode 0600)")
        .string("pluton-certs", "", "AMD Pluton anchors directory")
        .multi("ftpm-root", "AMD fTPM anchor")
        .multi("release-pub", "pinned release-signing public key")
        .string("log-pub", "", "pinned release-log key file (hex)")
        .string("enrollment-pub", "", "pinned coordinator enrollment key file (hex), with -trust-enrollment")
        .boolean(
            "trust-enrollment",
            false,
            "accept the coordinator's signed enrollment record instead of our own credential-activation challenge",
        )
        .uint("min-svn", 1, "release security-version floor")
        .string("model", "qwen3-coder-30b-a3b-instruct-q4-k-m", "approved text model")
        .string("workflow", "llama-text-greedy-v1", "approved text workflow")
        .string("display-name", "Qwen3 Coder 30B A3B", "model name the app shows")
        .uint("context-tokens", 4096, "the Halo text engine's context size")
        .uint("max-tokens", 1024, "default and largest max_tokens (1..1024)")
        .string("system-prompt-file", "", "file with the system prompt added when a request has none (default: a short built-in prompt)")
        .uint("max-jobs", db_coord::MAX_JOBS_PER_CONSUMER as u64, "jobs at once, at most one per Halo (at most the coordinator's per-consumer cap)")
        .uint("queue", 8, "requests that may wait for a job; more get 429 busy")
        .duration("job-timeout", Duration::from_secs(300), "time limit of one job");
    fs.parse_or_exit(&cli_args());
    if !fs.args().is_empty() {
        fail(format!("unexpected arguments: {:?}", fs.args()));
    }

    // Listening: HTTPS, or plain HTTP on loopback only.
    let listen = fs.str("listen");
    let addr: SocketAddr = listen.parse().unwrap_or_else(|_| fail(format!("-listen {listen:?} is not an IP address and port")));
    let (cert, key) = (fs.str("tls-cert"), fs.str("tls-key"));
    if cert.is_empty() != key.is_empty() {
        fail("-tls-cert and -tls-key go together");
    }
    let https = !cert.is_empty();
    db_tls::check_listen(&listen, https, false)
        .unwrap_or_else(|_| fail(format!("refusing to serve plain HTTP on {listen}, which is not a loopback address: pass -tls-cert and -tls-key")));
    let tls = https.then(|| {
        read_private(&key, "TLS key");
        Arc::new(db_tls::server_config(Path::new(&cert), Path::new(&key)).unwrap_or_else(|e| fail(e)))
    });
    let mut hosts = fs.multi_values("host");
    if hosts.is_empty() {
        if !addr.ip().is_loopback() {
            fail("pass -host for each name the bridge answers to (the names in its certificate)");
        }
        hosts = vec!["127.0.0.1".to_owned(), "localhost".to_owned()];
    }
    let static_dir = match fs.str("static") {
        s if s.is_empty() => None,
        s => {
            let dir = std::fs::canonicalize(&s).unwrap_or_else(|e| fail(format!("-static {s}: {e}")));
            if !dir.join("index.html").is_file() {
                fail(format!("-static {s} has no index.html"));
            }
            Some(dir)
        }
    };

    // The model and the job line.
    let max_tokens = fs.uint_value("max-tokens");
    if !(1..=db_wire::MAX_TEXT_TOKENS.unsigned_abs()).contains(&max_tokens) {
        fail(format!("-max-tokens must be 1 to {}", db_wire::MAX_TEXT_TOKENS));
    }
    let max_jobs = usize::try_from(fs.uint_value("max-jobs")).unwrap_or(usize::MAX);
    if !(1..=db_coord::MAX_JOBS_PER_CONSUMER).contains(&max_jobs) {
        fail(format!("-max-jobs must be 1 to {} (the coordinator's per-consumer cap)", db_coord::MAX_JOBS_PER_CONSUMER));
    }
    let system_prompt = match fs.str("system-prompt-file") {
        p if p.is_empty() => db_chat::chatml::DEFAULT_SYSTEM_PROMPT.to_owned(),
        p => std::fs::read_to_string(&p).unwrap_or_else(|e| fail(format!("-system-prompt-file {p}: {e}"))).trim().to_owned(),
    };

    // The consumer, as dbclient text builds it.
    let coordinator = fs.str("coordinator");
    let ca = fs.str("ca-cert");
    let key_file = fs.str("key-file");
    if key_file.is_empty() {
        fail("-key-file is required (a file with the consumer API key, mode 0600)");
    }
    let api_key = read_private(&key_file, "consumer key");
    let mut cl = if ca.is_empty() {
        Client::new(&coordinator, &api_key).unwrap_or_else(|e| fail(e))
    } else {
        if !coordinator.starts_with("https://") {
            fail("-ca-cert needs an https:// coordinator URL");
        }
        let tls = db_tls::client_config_for(Some(Path::new(&ca))).unwrap_or_else(|e| fail(e));
        Client::with_tls(&coordinator, &api_key, tls).unwrap_or_else(|e| fail(e))
    };
    drop(api_key);
    let mut bundle = TrustBundle::default();
    let pluton = fs.str("pluton-certs");
    if !pluton.is_empty() {
        bundle.roots.push(pluton_root(Path::new(&pluton), 6).unwrap_or_else(|e| fail(e)));
    }
    let ftpm = fs.multi_values("ftpm-root");
    if !ftpm.is_empty() {
        let certs = load_certificates(&ftpm).unwrap_or_else(|e| fail(e));
        bundle.roots.push(pinned_root("AMD fTPM", RootKind::AmdFtpm, certs, Vec::new(), true));
    }
    if bundle.roots.is_empty() {
        fail("pass -pluton-certs or -ftpm-root: the endorsement roots that Halos are verified against");
    }
    cl.bundle = bundle;
    for p in fs.multi_values("release-pub") {
        let public = db_release::load_public_key(Path::new(&p)).unwrap_or_else(|e| fail(e));
        cl.release_keys.insert(db_release::key_id(&public), public);
    }
    if cl.release_keys.is_empty() {
        fail("-release-pub is required (pin the release-signing key)");
    }
    cl.min_svn = u32::try_from(fs.uint_value("min-svn")).unwrap_or_else(|_| fail("-min-svn out of range"));
    let load_pub = |flag: &str| {
        let path = fs.str(flag);
        if path.is_empty() {
            fail(format!("-{flag} is required (pin the coordinator's key)"));
        }
        db_release::load_public_key(Path::new(&path)).unwrap_or_else(|e| fail(e))
    };
    cl.release_log_key = Some(load_pub("log-pub"));
    cl.trust_enrollment = fs.bool("trust-enrollment");
    if cl.trust_enrollment {
        cl.enrollment_key = Some(load_pub("enrollment-pub"));
    }

    let logger = Logger::stderr("dbchat ");
    let cfg = db_chat::Config {
        model: db_chat::Model {
            id: fs.str("model"),
            display_name: fs.str("display-name"),
            context_tokens: usize::try_from(fs.uint_value("context-tokens")).unwrap_or(usize::MAX),
            max_tokens: usize::try_from(max_tokens).unwrap_or(1),
            workflow: fs.str("workflow"),
        },
        system_prompt,
        names: db_chat::own_names(https, addr.port(), &hosts),
        cors_origins: fs.multi_values("cors-origin"),
        static_dir: static_dir.clone(),
        max_jobs,
        queue_limit: usize::try_from(fs.uint_value("queue")).unwrap_or(usize::MAX),
        job_timeout: fs.duration_value("job-timeout"),
        keepalive: db_chat::http::KEEPALIVE,
        logger: logger.clone(),
    };
    let names = cfg.names.origins.join(", ");

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap_or_else(|e| fail(e));
    rt.block_on(async move {
        let router = db_chat::App::new(cfg, cl).router();
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap_or_else(|e| fail(format!("listen {addr}: {e}")));
        logf!(
            logger,
            "serving {names}{} with coordinator {coordinator}",
            static_dir.map(|d| format!(" (app from {})", d.display())).unwrap_or_default()
        );
        let serve = async {
            let res = match tls {
                Some(config) => {
                    let listener = db_coord::TlsListener::new(listener, config, logger.clone()).unwrap_or_else(|e| fail(e));
                    axum::serve(listener, router).await
                }
                None => axum::serve(listener, router).await,
            };
            if let Err(e) = res {
                fail(e);
            }
        };
        tokio::select! {
            () = serve => {}
            () = shutdown_signal() => logf!(logger, "stopping"),
        }
    });
}
