//! `dbnode run -engine shel` refuses an incomplete configuration before it
//! opens the TPM or connects anywhere: the pair's restart timeout has no
//! default.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::process::Command;

fn run(extra: &[&str]) -> (i32, String) {
    let base = ["run", "-tpm", "/nonexistent-tpm", "-coordinator", "ws://127.0.0.1:9/v1/provider/ws", "-token", "t", "-engine", "shel"];
    let out = Command::new(env!("CARGO_BIN_EXE_dbnode")).args(base).args(extra).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn shel_needs_a_restart_timeout_and_its_paths() {
    let all = [
        "-engine-recycle",
        "/nonexistent-control",
        "-text-models-manifest",
        "/nonexistent-models.json",
        "-text-workflow",
        "/nonexistent-workflow.json",
    ];
    let (code, err) = run(&all);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("-shel-restart-timeout (no default)"), "{err}");

    let (code, err) = run(&["-shel-restart-timeout", "10m", "-text-models-manifest", "/m.json", "-text-workflow", "/w.json"]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("needs -engine-recycle"), "{err}");

    let (code, err) = run(&["-shel-restart-timeout", "10m", "-engine-recycle", "/nonexistent-control", "-text-workflow", "/w.json"]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("-text-models-manifest"), "{err}");

    // Complete: the configuration passes and dbnode goes on to the TPM,
    // which does not exist here.
    let mut complete = all.to_vec();
    complete.extend(["-shel-restart-timeout", "10m"]);
    let (code, err) = run(&complete);
    assert_ne!(code, 0);
    assert!(!err.contains("-engine shel needs"), "{err}");
}
