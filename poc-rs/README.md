# Rust components for the Halo text demo

Follow the repository [runbook](../RUNBOOK.md) for the hardware workflow. It
covers fresh keys, a reviewed Node OS image, physical MOK enrollment, TPM
calibration and release approval, and one encrypted text request. This folder
contains the mock coordinator, provider agent, consumer, release tool, and
focused test fixtures used by that workflow.

## Binaries

`cargo build --locked -p db-cli --bins` builds:

| Binary | Role |
| --- | --- |
| `dbcoord` | TLS coordinator, TPM challenge/admission and worker lease |
| `dbnode` | Sealed Node OS provider agent and local Llama engine client |
| `dbclient` | Consumer-side attestation, TPM-bound text sealing, result and receipt verification |
| `dbrelease` | Release signing, verification and boot measurement tooling |

[`scripts/halo-text.py`](scripts/halo-text.py) runs the Mac-side private state,
coordinator and consumer for the demo. [`scripts/sign-text-uki.sh`](scripts/sign-text-uki.sh)
signs the measured UKI on the workstation with a separately enrolled boot key.
The signer key, TLS and release keys, pairing token, Wi-Fi profile, model
weights, event logs and generated images belong in ignored private directories.

## Live booth feed

The coordinator keeps a live feed for a booth screen. It holds routing
metadata and counters only. It never holds prompts, outputs, keys, tokens,
account IDs, session IDs or provider error text.

| Endpoint | Content |
| --- | --- |
| `GET /v1/live` | The snapshot as JSON (version 1). No API key, like the dashboard at `/`. Not cached. |
| `GET /live` | Redirects to `/live/`. |
| `GET /live/` and `GET /live/{path}` | The page files from `-live-assets`. 404 with a one-line hint when the flag is not set. |

The snapshot has counters since the coordinator started (requests, delivered,
failed, in flight, tokens from verified receipts, billed micro-USD from the
ledger), the connected providers, every unfinished job and the newest 64
finished jobs. Every time is in unix milliseconds on the coordinator clock.

| Flag | Use |
| --- | --- |
| `dbcoord -live-assets DIR` | Serve the page from `DIR`: `index.html` and its `.html`, `.js`, `.css`, `.json`, `.ttf`, `.woff2`, `.png` and `.svg` files. The coordinator refuses absolute paths, `..`, hidden names and symlinks that lead out of `DIR`. The page files are not in this repository. |
| `dbcoord -live-own-provider ID` | Report `ID` as `own_provider`. |
| `dbcoord -live-to-providers` | Send the snapshot to each connected provider every second. Each provider then sees the job metadata of all providers. Use it only for a booth. Off by default. |
| `dbcoord -live-screens` | Display proof only. Keep the last 120 screen captures each display proof image sends (with receive time and the snapshot totals at that moment) and serve them: `GET /v1/live/screens/{provider}` lists them (`n`, `captured_ms`, `received_ms`, `totals`), `GET /v1/live/screens/{provider}/{n}.png` returns one. Off by default: captures are dropped and the routes answer 404. |
| `dbnode run -display-dir DIR` | Write each received snapshot to `DIR/live.json`. The default is empty: off. Only kiosk images set it, to `/run/darkbloom/display`, through a generated `dbnode.service` drop-in. The agent does not create `DIR`; while it is absent, the agent writes nothing. |
| `dbnode run -display-unit UNIT` | Kiosk images set it to the template `dbnode-display@.service`: for the display card's instance (the amdgpu card with the lowest number, `dbnode-display@card0.service`) the agent reads the unit's state read-only with `systemctl show` (`ActiveState`, `NRestarts`, `SubState`, `Result`, `ExecMainCode`, `ExecMainStatus`, and the `ActiveState` of the device unit in its `BindsTo`) and sends it as `kiosk_*` and `display_device_active` telemetry, with `display_state` (`no_display`, `starting`, `showing`, `crashed`) derived from `/run/darkbloom/display-decision/decision.json`, systemd and sysfs. The default is empty: not reported. |
| `dbnode display-decide check\|reconcile CARD` | Kiosk images, root-side. `check` is the kiosk unit's `ExecCondition=`: it waits until the card's connectors (status and EDID) hold for 2 s, writes `decision.json` and exits 0 if a monitor is connected, else 1 (systemd skips the start). `reconcile` runs after a connector hotplug and starts, stops or restarts the kiosk with `systemctl`. |
| `dbnode run -display-stderr FILE` | Kiosk images set it to `/run/darkbloom/display-diag/kiosk.err`, the kiosk unit's `StandardError=` file: with the kiosk state, the agent sends its last 1024 bytes, printable ASCII and newlines only, as `kiosk_stderr_tail`. The default is empty: not reported. |
| `dbnode run -display-proof FILE` | Display proof images set it to `/run/darkbloom/display-proof/frame.png`, the screen capture unit's `StandardOutput=` file: each new capture that is one whole PNG of at most 512 KB is sent once as a `screen` message (`captured_ms` is the file's modification time). The default is empty: never. |
| `dbnode run -display-manifest FILE` | When `FILE` exists (default `/usr/share/darkbloom/display-assets.sha256`, present only in kiosk images), the agent attests its SHA-256 as `runtime.display_sha256`. The verifier then requires a release that pins the same digest in `runtime.display`. |

After its first lease, `dbnode` sends a `telemetry` frame every 2 s. It reads
`gpu_busy_percent` and VRAM plus GTT memory from the amdgpu card in
`/sys/class/drm`, and leaves out values that the card does not expose. It
also reads the card's connectors (`cardN-*/status` and `enabled`):
`display_connected` is true when a monitor is connected, and `display_lit` is
true when a connected monitor has a mode set, by the kiosk or by the kernel
console. On kiosk images (`-display-unit`) it adds `kiosk_active` (the kiosk
unit's `ActiveState` is `active`), `kiosk_restarts` (`NRestarts`), and the
diagnostics `kiosk_result`, `kiosk_exit_code`, `kiosk_exit_status`,
`kiosk_substate`, `display_device_active`, `display_node`, `kiosk_stderr_tail`,
`feed_writes` and `feed_write_error` (see the
[text image README](../nodeos/text/README.md) to read them). The coordinator
keeps systemd state words and 8-bit statuses only, keeps the latest report per
connection and shows them as `providers[].display` (`connected`, `lit` and the
kiosk fields, which are `null` on other images; or `null` when the Halo did not
report the monitor). Kiosk images keep the kernel console on, so `display.lit` is true
without the kiosk too; `display.kiosk_active` is the signal that the kiosk runs.
It does not prove what the page shows. This data never changes admission,
routing or billing.

On images with a text engine the telemetry also carries `engine`: the
supervisor's generation of the running llama-server, the jobs it served, its
age, restarts since the agent started by cause (`start`, `error`, `cancel`,
`timeout`, `health`, `jobs`, `age`, `crash`) and the unit's `MemoryCurrent`.
The coordinator keeps it in its provider state only; it is not in
`/v1/live`, because restart causes would show which job failed.

`dbnode run -engine llama` reaches llama-server only over its UNIX socket
(`-llama-socket`, default `/run/dbnode-llama/run/llama.sock`). Its restart
budget: `-engine-recycle-jobs` (1-64, default 1: a new process for every job)
and `-engine-recycle-age` (1m-60m, default 10m). Only the kiosk image's
`dbnode` drop-in sets a budget (1 today, see `budget_note`), from
[`nodeos/text/engine-contract.json`](../nodeos/text/engine-contract.json).

## Local source checks

From the repository root, run `bash tools/repro/check.sh`. For focused Rust
checks from this directory:

```bash
cargo check --locked -p db-cli --bins
cargo test --locked -p db-engine --test llama
cargo test --locked -p db-coord --test http
cargo test --locked -p db-cli --test runtime_from
```

The `db-testenv` and `db-e2e` crates use a local software TPM for development
tests; their results do not authenticate a physical Halo. The hardware path
requires the fresh TPM quote, enrolled boot certificate, measured UKI and
approved release described in the runbook.

## Source layout

- `crates/tpm2`, `crates/tpmdev`, `crates/tpmattest`: TPM transport, device
  commands, quote and key binding, EK-chain and release verification.
- `crates/release`, `crates/gojson`: signed release policy, boot measurements
  and canonical JSON encoding.
- `crates/wire`, `crates/sealbox`, `crates/tls`: protocol, end-to-end sealing
  and TLS.
- `crates/engine`, `crates/node`: local Llama inference adapter and provider
  agent.
- `crates/coord`, `crates/client`, `crates/cli`: coordinator, consumer and
  command-line entrypoints.

The text request requires consumer-side production-tier attestation and a
TPM-bound job key. The coordinator and sealed Node OS remain trusted at
runtime; boot attestation alone does not protect live plaintext after a
privileged compromise of the serving OS.
