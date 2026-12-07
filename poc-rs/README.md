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
| `dbchat` | Booth chat bridge: a kiosk chat app and a small OpenAI-style chat API over consumer-sealed text jobs |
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
| `dbnode run -display-unit UNIT` | Kiosk images set it to `dbnode-display.service`: the agent reads the unit's state read-only with `systemctl show` (`ActiveState`, `NRestarts`, `SubState`, `Result`, `ExecMainCode`, `ExecMainStatus`, and the `ActiveState` of the device unit in its `BindsTo`) and sends it as `kiosk_*` and `display_device_active` telemetry. The default is empty: not reported. |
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

## Booth chat bridge

`dbchat` lets a kiosk chat app use the Halo grid. The app sends a conversation in a small subset of the OpenAI chat
API. For each new message, the bridge renders the whole conversation into one prompt and runs one sealed text job, as
`dbclient text` does. The consumer library verifies the Halo's attestation, seals the prompt to the Halo's TPM-bound
key and checks the signed receipt before it opens the reply. The bridge then returns the reply with a summary of the
checked receipt. It also serves the app's built files, so the app and the API have one HTTPS origin.

The bridge sees each prompt and reply in plain text, because it seals and opens them. It does not log or store either
one. Its log has the method, path, status and duration of each request, and the provider, token counts and error code
of each job. The coordinator sees only ciphertext on this path.

### What it serves

| Route | Use |
| --- | --- |
| `GET /v1/models` | The model, and the grid state: `"ok"` when the coordinator lists at least one leased Halo that serves the model as text, otherwise `"unreachable"`. |
| `POST /v1/chat/completions` | One chat request. With `"stream": true`, Server-Sent Events: stage events (`verifying`, `queued`, `running`), one event with the whole reply, one event with the usage and the receipt summary, then `[DONE]`. Without it, one `chat.completion` object. |
| `POST /v1/kiosk/heartbeat`, `GET /v1/kiosk/status` | The latest heartbeat of each kiosk screen (state and counters only, never conversation text). |
| Every other `GET` | The app's files from `-static`. |

The prompt is Qwen3-Coder's ChatML with an open assistant turn, because the Halo text engine sends the prompt to
llama-server's raw completions endpoint. The bridge puts a word joiner (U+2060) between `<` and `|` in message text, so
a visitor cannot open or close a turn. When a request has no system message, the bridge adds its own. It leaves out
the oldest messages until the prompt is at most 8 KiB and its estimated tokens (one per 3 bytes), plus `max_tokens`,
plus 64 fit `-context-tokens`.

The bridge refuses a request before any job starts when the `Host` header is not one of its `-host` names, when the
`Origin` is not its own or listed with `-cors-origin`, when a POST is not `application/json`, when the body is over
256 KiB or breaks a request rule, and when the prompt cannot fit. It runs at most one job on each Halo, and at most
`-max-jobs` jobs at once. A request that waits in line and loses its client never starts. A job that started runs to
its end, because the coordinator's sealed-job routes have no cancel route.

Errors use the OpenAI error shape with a stable `code`:

| Code | Status | When |
| --- | --- | --- |
| `invalid_request` | 400, 413, 415 | The body breaks a rule, is over 256 KiB, or is not JSON. |
| `prompt_too_long` | 400 | The system messages and the newest message do not fit one job. |
| `forbidden_origin` | 403 | An unknown `Host` or an unlisted `Origin`. |
| `not_found`, `model_not_found` | 404 | No such route, or another model. |
| `busy` | 429 | `-queue` requests already wait. |
| `job_failed` | 502 | The coordinator answered with an error status, or the job ended in state `error`. |
| `receipt_unverified` | 502 | The attestation, the trust tier or the receipt failed a check. The bridge discards the reply. |
| `grid_unreachable` | 503 | The bridge cannot connect to the coordinator. |
| `no_provider` | 503 | No leased Halo serves the model. |
| `timeout` | 504 | The job did not end within `-job-timeout`. |

With `"stream": true`, a failure after the `200` arrives as one event with the error object, then `[DONE]`.

### Build and run it in WSL2

These steps run the bridge in Debian under WSL2 on the kiosk PC, next to the coordinator, with mirrored networking.
Edge on the same PC opens `https://localhost:8794/`. Run every command in the Debian shell, as an ordinary user. Keep
the repository and all keys in the Linux file system, not under `/mnt/c`: Windows drives show every file as readable
by all users, and `dbchat` refuses key files that other users can read.

1. Install the build tools and Rust. The repository's `rust-toolchain.toml` selects the pinned toolchain.

   ```bash
   sudo apt-get install -y build-essential curl git
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
   ```

2. Build the bridge from `poc-rs`.

   ```bash
   cargo build --release --locked -p db-cli --bin dbchat
   ```

3. Make the bridge's TLS certificate. `dbcoord devcert` writes a new CA certificate (`ca.pem`), a server
   certificate for the names you list (`server.pem`, 90 days), and its key (`server.key`, mode 0600). It discards
   the CA key, so the CA cannot sign anything else. List `localhost`, `127.0.0.1` and the PC's wired IP address.
   Then make the kiosk PC's Windows trust `ca.pem` as a root certificate, so that Edge accepts the bridge.

   ```bash
   cargo build --release --locked -p db-cli --bin dbcoord
   target/release/dbcoord devcert -out ~/.dbchat/tls -hosts "localhost,127.0.0.1,$WIRED_IP"
   ```

4. Start the bridge. The coordinator settings come from the coordinator's private state directory
   (`.halo-e2e` when `scripts/halo-text.py` runs the coordinator). Copy the built app (its `dist` folder) to
   `~/.dbchat/app`.

   ```bash
   STATE=../.halo-e2e
   target/release/dbchat -listen 127.0.0.1:8794 \
     -tls-cert ~/.dbchat/tls/server.pem -tls-key ~/.dbchat/tls/server.key -host localhost -host 127.0.0.1 \
     -static ~/.dbchat/app \
     -coordinator https://127.0.0.1:8790 -ca-cert "$STATE/tls/ca.pem" -key-file "$STATE/consumer-key" \
     -pluton-certs ../certs/amd-pluton -release-pub "$STATE/keys/release.pub" \
     -log-pub "$STATE/coord/release-log.pub" -min-svn 1
   ```

5. Check it from the Debian shell.

   ```bash
   curl --cacert ~/.dbchat/tls/ca.pem https://localhost:8794/v1/models
   ```

To start the bridge before Edge starts, run it as a systemd service in the distribution. Turn systemd on with
`[boot]` and `systemd=true` in `/etc/wsl.conf`, then restart WSL (`wsl.exe --shutdown` in Windows). WSL starts a
distribution only when a Windows process uses it, and stops it when none does. So a Windows logon task must start the
distribution and keep it running, for example with `wsl.exe -d Debian --exec sleep infinity`, before it starts Edge.
The Windows side of the kiosk is set up outside this repository.

```ini
# /etc/systemd/system/dbchat.service. Replace USER and the paths with your own.
[Unit]
Description=Darkbloom booth chat bridge
After=network-online.target
Wants=network-online.target

[Service]
User=USER
WorkingDirectory=/home/USER/darkbloom-halo-repro/poc-rs
ExecStart=/home/USER/darkbloom-halo-repro/poc-rs/target/release/dbchat -listen 127.0.0.1:8794 \
  -tls-cert /home/USER/.dbchat/tls/server.pem -tls-key /home/USER/.dbchat/tls/server.key \
  -host localhost -host 127.0.0.1 -static /home/USER/.dbchat/app \
  -coordinator https://127.0.0.1:8790 -ca-cert ../.halo-e2e/tls/ca.pem -key-file ../.halo-e2e/consumer-key \
  -pluton-certs ../certs/amd-pluton -release-pub ../.halo-e2e/keys/release.pub \
  -log-pub ../.halo-e2e/coord/release-log.pub -min-svn 1
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now dbchat
journalctl -u dbchat -f
```

To serve other machines on the wired LAN too, listen on `0.0.0.0:8794`, add `-host $WIRED_IP`, and allow the port in
the Windows firewall. The kiosk PC itself does not need this.

### Flags

| Flag | Default | Use |
| --- | --- | --- |
| `-listen` | `127.0.0.1:8794` | Listen address and port. Plain HTTP is allowed only on a loopback address. |
| `-tls-cert`, `-tls-key` | none | Serve HTTPS (TLS 1.3 only). The key file must have mode 0600. |
| `-host` | `127.0.0.1`, `localhost` with a loopback `-listen` | A name the bridge answers to, as `Host` and as its own origin. Give each name in the certificate. Required with a non-loopback `-listen`. |
| `-static` | none | The built app. Files under `assets/` are cached for a year; other files are checked again on each load. A path with no file extension gets `index.html`. |
| `-cors-origin` | none | Another origin that may call the API, with CORS headers. Repeat for more. |
| `-coordinator`, `-ca-cert` | `https://127.0.0.1:8790`, none | The coordinator, and the CA bundle that is the only trust anchor for it. |
| `-key-file` | required | A file with the consumer API key, mode 0600. The key never appears on a command line. |
| `-pluton-certs`, `-ftpm-root`, `-release-pub`, `-log-pub`, `-min-svn`, `-trust-enrollment`, `-enrollment-pub` | as `dbclient` | The pinned roots and keys the Halos are verified against. Text jobs accept only the `attested` and `attested+encrypted-memory` tiers. |
| `-model`, `-workflow`, `-display-name` | `qwen3-coder-30b-a3b-instruct-q4-k-m`, `llama-text-greedy-v1`, `Qwen3 Coder 30B A3B` | The approved text model and workflow, and the name the app shows. |
| `-context-tokens` | `4096` | The Halo text engine's context size (`TEXT_CONTEXT_SIZE` in the Node OS text build). |
| `-max-tokens` | `1024` | The default and the largest `max_tokens` of a request. |
| `-system-prompt-file` | a short built-in prompt | The system prompt the bridge adds when a request has none. |
| `-max-jobs` | `16` | Jobs at once. At most the coordinator's per-consumer cap, which is 16. |
| `-queue` | `8` | Requests that may wait for a job. More get `busy`. |
| `-job-timeout` | `300s` | The time limit of one job, from verification to the checked receipt. |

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
