//! Shared helpers for the PoC command-line tools.

#![forbid(unsafe_code)]

pub mod calibration;
pub mod goflag;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Prints `<tool>: <message>` to stderr and exits with status 1.
pub fn die(tool: &str, msg: impl std::fmt::Display) -> ! {
    eprintln!("{tool}: {msg}");
    std::process::exit(1)
}

/// Sorted files in `dir` whose names end with `suffix` (a tiny
/// `filepath.Glob(dir/*suffix)`).
pub fn glob_suffix(dir: &Path, suffix: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with(suffix)))
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// Reads a secret from a private file, like OpenSSH's checks on key files: the
/// opened file must be a regular file owned by the effective user with no group
/// or other permission bits. One trailing newline (`\n` or `\r\n`) is removed;
/// an empty secret is refused. Errors name the path, never the contents.
pub fn read_secret_file(path: &Path) -> Result<String, String> {
    use std::io::Read as _;
    const MAX: u64 = 64 * 1024;
    let name = path.display();
    let file = std::fs::File::open(path).map_err(|e| format!("{name}: {e}"))?;
    let meta = file.metadata().map_err(|e| format!("{name}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{name}: not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != euid {
            return Err(format!("{name}: owned by uid {}, not by the running user (uid {euid})", meta.uid()));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(format!("{name}: mode {:04o} gives group or other access; use 0600", meta.mode() & 0o7777));
        }
    }
    let mut raw = String::new();
    file.take(MAX + 1).read_to_string(&mut raw).map_err(|e| format!("{name}: {e}"))?;
    if raw.len() as u64 > MAX {
        return Err(format!("{name}: larger than {MAX} bytes"));
    }
    let secret = raw.strip_suffix('\n').map_or(raw.as_str(), |s| s.strip_suffix('\r').unwrap_or(s));
    if secret.is_empty() {
        return Err(format!("{name}: empty"));
    }
    Ok(secret.to_owned())
}

/// The coordinator's credentials from argv values and private files.
/// `tokens` are `TOKEN=account` pairings; `token_files` are `FILE=account`
/// (split at the last `=`; the file holds the token); `keys` are consumer API
/// keys; `key_files` are files that each hold one key.
pub fn coordinator_credentials(
    tokens: &[String],
    token_files: &[String],
    keys: &[String],
    key_files: &[String],
) -> Result<(BTreeMap<String, String>, BTreeSet<String>), String> {
    let mut pairings = BTreeMap::new();
    for t in tokens {
        let Some((token, account)) = t.split_once('=') else { return Err("-provider-token wants TOKEN=account".into()) };
        if token.is_empty() || account.is_empty() {
            return Err("-provider-token wants TOKEN=account".into());
        }
        pairings.insert(token.to_owned(), account.to_owned());
    }
    for t in token_files {
        let Some((file, account)) = t.rsplit_once('=') else { return Err("-provider-token-file wants FILE=account".into()) };
        if file.is_empty() || account.is_empty() {
            return Err("-provider-token-file wants FILE=account".into());
        }
        pairings.insert(read_secret_file(Path::new(file))?, account.to_owned());
    }
    let mut consumer = keys.iter().cloned().collect::<BTreeSet<_>>();
    for f in key_files {
        consumer.insert(read_secret_file(Path::new(f))?);
    }
    Ok((pairings, consumer))
}

/// Arguments after the program name.
pub fn cli_args() -> Vec<String> {
    std::env::args().skip(1).collect()
}

/// Reads `/proc/cmdline` as the boot loader passed it (trailing newline
/// removed, invalid UTF-8 replaced like Go's []rune conversion).
pub fn proc_cmdline() -> std::io::Result<String> {
    let b = std::fs::read("/proc/cmdline")?;
    Ok(String::from_utf8_lossy(&b).trim_end_matches('\n').to_owned())
}

/// Resolves when SIGINT or SIGTERM arrives.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;

    fn secret(dir: &Path, name: &str, body: &[u8], mode: u32) -> PathBuf {
        let path = dir.join(name);
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(body).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let _ = mode;
        path
    }

    #[test]
    fn secret_file_trims_one_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_secret_file(&secret(dir.path(), "a", b"abc\n", 0o600)).unwrap(), "abc");
        assert_eq!(read_secret_file(&secret(dir.path(), "b", b"abc\r\n", 0o600)).unwrap(), "abc");
        assert_eq!(read_secret_file(&secret(dir.path(), "c", b"abc", 0o400)).unwrap(), "abc");
        assert_eq!(read_secret_file(&secret(dir.path(), "d", b"abc\n\n", 0o600)).unwrap(), "abc\n");
        assert!(read_secret_file(&secret(dir.path(), "e", b"\n", 0o600)).unwrap_err().ends_with(": empty"));
        assert!(read_secret_file(&secret(dir.path(), "f", b"", 0o600)).unwrap_err().ends_with(": empty"));
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_refuses_group_or_other_access() {
        let dir = tempfile::tempdir().unwrap();
        for mode in [0o640, 0o604, 0o660, 0o644, 0o601, 0o610] {
            let path = secret(dir.path(), &format!("m{mode:o}"), b"abc\n", mode);
            let err = read_secret_file(&path).unwrap_err();
            assert!(err.contains("gives group or other access"), "{mode:o}: {err}");
            assert!(!err.contains("abc"), "the error must not show the secret");
        }
    }

    #[test]
    fn secret_file_refuses_missing_and_non_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_secret_file(&dir.path().join("missing")).is_err());
        #[cfg(unix)]
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(read_secret_file(dir.path()).unwrap_err().ends_with("not a regular file"));
    }

    #[test]
    fn credentials_from_old_flags_still_work() {
        let (tokens, keys) =
            coordinator_credentials(&["tok=acct".into()], &[], &["key1".into(), "key2".into()], &[]).unwrap();
        assert_eq!(tokens, BTreeMap::from([("tok".to_owned(), "acct".to_owned())]));
        assert_eq!(keys, BTreeSet::from(["key1".to_owned(), "key2".to_owned()]));
        assert!(coordinator_credentials(&["no-account".into()], &[], &[], &[]).is_err());
        assert!(coordinator_credentials(&["tok=".into()], &[], &[], &[]).is_err());
    }

    #[test]
    fn credentials_from_files_match_the_old_flags() {
        let dir = tempfile::tempdir().unwrap();
        let token = secret(dir.path(), "provider-token", b"tok\n", 0o600);
        let key = secret(dir.path(), "consumer-key", b"key1\n", 0o600);
        let from_files = coordinator_credentials(
            &[],
            &[format!("{}=acct", token.display())],
            &[],
            &[key.display().to_string()],
        )
        .unwrap();
        let from_argv = coordinator_credentials(&["tok=acct".into()], &[], &["key1".into()], &[]).unwrap();
        assert_eq!(from_files, from_argv);
        // Both forms together merge.
        let both = coordinator_credentials(&["t2=acct2".into()], &[format!("{}=acct", token.display())], &[], &[]).unwrap();
        assert_eq!(both.0.len(), 2);
        assert!(coordinator_credentials(&[], &[token.display().to_string()], &[], &[]).is_err(), "FILE=account required");
        #[cfg(unix)]
        {
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(coordinator_credentials(&[], &[], &[], &[key.display().to_string()]).is_err());
        }
    }
}
