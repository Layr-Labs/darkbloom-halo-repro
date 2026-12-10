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
API. For each new message, the bridge renders the whole conversation into one prompt. It picks one leased Halo at
random and runs one sealed text job on it, as `dbclient text` does. The consumer library verifies the Halo's
attestation, seals the prompt to the Halo's TPM-bound key and checks the signed receipt before it opens the reply.
The bridge returns the reply with a summary of the checked receipt. It also serves the app's built files, so the app
and the API have one HTTPS origin.

The bridge sees each prompt and reply in plain text, because it seals and opens them. It does not log or store either
one. Its log has the method, path, status and duration of each request. For each job it logs the provider, the token
counts, the wall time, and the error code and error text of a failure. The coordinator sees the prompt and the reply
only as ciphertext. It sees the job metadata (model, workflow, `max_tokens`, provider) and the token counts.

### Build and run it in WSL2

These steps run the bridge in Debian under WSL2 on the kiosk PC, next to the coordinator. Edge on the same PC opens
`https://localhost:8794/`. Mirrored networking (`networkingMode=mirrored` under `[wsl2]` in
`%UserProfile%\.wslconfig`, Windows 11 22H2 or later) lets the Halos reach the coordinator on the PC's wired address.
The bridge itself needs only `localhost`.

Keep the repository and all keys in the Linux file system, not under `/mnt/c`. Windows drives show every file as
readable by all users. `dbchat` refuses key files that other users can read. Run every command below in the Debian
shell, as the user that owns the coordinator's state folder.

1. Install the build tools and Rust. The repository's `rust-toolchain.toml` selects the pinned toolchain.

   ```bash
   sudo apt-get update && sudo apt-get install -y build-essential curl git
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
   . "$HOME/.cargo/env"
   ```

2. Clone the repository into your Linux home folder, then build the bridge. Run every later command from `poc-rs`.

   ```bash
   cd darkbloom-halo-repro/poc-rs
   cargo build --release --locked -p db-cli --bin dbchat --bin dbcoord
   ```

3. Make the bridge's TLS certificate. `dbcoord devcert` writes three files: `ca.pem` (a new CA certificate),
   `server.pem` (the server certificate, valid for 90 days) and `server.key` (mode 0600). It discards the CA key, so
   the CA cannot sign anything else. Set `WIRED_IP` to the PC's wired IPv4 address. You can leave it out when only
   Edge on this PC uses the bridge.

   ```bash
   target/release/dbcoord devcert -out ~/.dbchat/tls -hosts "localhost,127.0.0.1,$WIRED_IP"
   ```

   Windows must trust `ca.pem` as a root certificate, so that Edge accepts the bridge. In an administrator
   PowerShell, run `certutil -addstore Root \\wsl.localhost\Debian\home\USER\.dbchat\tls\ca.pem`. Windows lists it
   as "Darkbloom DEV coordinator TLS CA … (NOT FOR PRODUCTION)", the name that `devcert` gives every CA. Run this
   step again before the server certificate expires, and trust the new `ca.pem`.

4. Copy the built chat app to `~/.dbchat/app`. The app is built outside this repository. Its folder must contain
   `index.html`.

5. Start the bridge. The CA certificate of the coordinator, the consumer key and the pinned keys come from the
   coordinator's state folder (`.halo-e2e` when `scripts/halo-text.py` runs the coordinator). `-min-svn` must be the
   `svn` value in that folder's `settings.json`.

   ```bash
   STATE=../.halo-e2e
   SVN=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["svn"])' "$STATE/settings.json")
   target/release/dbchat -listen 127.0.0.1:8794 \
     -tls-cert ~/.dbchat/tls/server.pem -tls-key ~/.dbchat/tls/server.key -host localhost -host 127.0.0.1 \
     -static ~/.dbchat/app \
     -coordinator https://127.0.0.1:8790 -ca-cert "$STATE/tls/ca.pem" -key-file "$STATE/consumer-key" \
     -pluton-certs ../certs/amd-pluton -release-pub "$STATE/keys/release.pub" \
     -log-pub "$STATE/coord/release-log.pub" -min-svn "$SVN"
   ```

6. Open a second Debian shell and check the bridge. `grid` is `"unreachable"` until the coordinator runs and lists a
   leased Halo that serves the model. Stop the bridge with Ctrl+C before you install the service below.

   ```bash
   curl --cacert ~/.dbchat/tls/ca.pem https://localhost:8794/v1/models
   ```

### Start it before Edge

Run the bridge as a systemd service in the distribution. The bridge starts without the coordinator, but the files
in the state folder must exist.

1. Turn on systemd: put `systemd=true` under `[boot]` in `/etc/wsl.conf`. Then run `wsl.exe --shutdown` in Windows.
2. Write the unit below to `/etc/systemd/system/dbchat.service`. Replace `USER` with the user that owns the state
   folder, and `SVN` with the `svn` value from step 5.

   ```ini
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
     -log-pub ../.halo-e2e/coord/release-log.pub -min-svn SVN
   Restart=on-failure
   RestartSec=5

   [Install]
   WantedBy=multi-user.target
   ```

3. Turn on the service and read its log.

   ```bash
   sudo systemctl daemon-reload && sudo systemctl enable --now dbchat
   journalctl -u dbchat -f
   ```

WSL starts a distribution only when a Windows process uses it, and stops it some seconds after the last one ends.
The Windows logon task that starts Edge must first start a process that keeps the distribution running, for example
`wsl.exe -d Debian --exec sleep infinity` in a separate hidden process (`Start-Process -WindowStyle Hidden`). The
task must have no time limit. It must wait until `curl.exe -s https://localhost:8794/v1/models` answers before it
starts Edge. The rest of the Windows side of the kiosk is set up outside this repository.

To serve other machines on the wired LAN too, listen on `0.0.0.0:8794` and add `-host` with the wired address. Each
of those machines must trust `ca.pem`, and the WSL firewall rules must allow the port. The kiosk PC itself does not
need this.

### Flags

| Flag | Default | Use |
| --- | --- | --- |
| `-listen` | `127.0.0.1:8794` | Listen address and port. Plain HTTP is allowed only on a loopback address. |
| `-tls-cert`, `-tls-key` | none | Serve HTTPS (TLS 1.3 only). Only the owner may read the key file, for example mode 0600. |
| `-host` | `127.0.0.1` and `localhost` with a loopback `-listen` | A name the bridge answers to, as `Host` and as its own origin. Each name must be in the certificate. Repeat for more. Required with a non-loopback `-listen`. |
| `-static` | none | The built app. It must contain `index.html`. |
| `-cors-origin` | none | Another origin that may call the API, with CORS headers. Repeat for more. |
| `-coordinator` | `https://127.0.0.1:8790` | The coordinator. |
| `-ca-cert` | none: Mozilla's roots | The CA bundle that is the only trust anchor for the coordinator. Needs an `https://` coordinator. |
| `-key-file` | required | A file with the consumer API key. Only the owner may read it. The key never appears on a command line. |
| `-pluton-certs`, `-ftpm-root` | one of them required | The endorsement roots that the Halos are verified against. There are no development roots. |
| `-release-pub`, `-log-pub` | required | The pinned release-signing key and release-log key. |
| `-min-svn` | `1` | The release security-version floor. Use the coordinator's value. |
| `-trust-enrollment`, `-enrollment-pub` | off | Accept the coordinator's signed enrollment record instead of the bridge's own credential challenge. `-enrollment-pub` is then required. |
| `-model` | every model in the model table, in table order | A model to serve, by its ID in the model table. Repeat for more. The first is the default. A model with no row in the table is refused, and the bridge does not start. |
| `-model-max-jobs` | `-max-jobs` | `ID=N`: at most N jobs of model ID at once, from 1 to `-max-jobs`. Repeat for each model. |
| `-model-job-timeout` | the model table's | `ID=DURATION`, for example `qwen4-35b-a3b-q4-k-m=300s`: the time limit of one job of model ID, from verification to the checked receipt. |
| `-system-prompt-file` | a short built-in prompt | The system prompt that the bridge adds when a request has none. |
| `-max-jobs` | `16` | Jobs at once, over all models. At most the coordinator's per-consumer cap, which is 16. |
| `-queue` | `8` | Requests that may wait for a job. More get `busy`. |

Text jobs accept only the `attested` and `attested+encrypted-memory` tiers.

### Models

The bridge serves the models of a fixed, reviewed table, `crates/chat/src/models.rs`. Each row has the model ID, the
name the app shows, the approved workflow, the engine's context size, the largest `max_tokens`, the default job time
limit and the model's chat template:

| Model ID | Name | Workflow | Context | `max_tokens` | Job time limit | Template |
| --- | --- | --- | --- | --- | --- | --- |
| `qwen4-35b-a3b-q4-k-m` | Qwen4 35B A3B | `llama-text-greedy-v1` | 4096 | 1024 | 300 s | Qwen4 ChatML, thinking off |
| `deepseek-v4.1-flash-1017-q2` | DeepSeek V4.1 Flash | `shel-text-greedy-v1` | 4096 | 1024 | 300 s | DeepSeek V4.1 encoding, chat mode (thinking off) |
| `gemma4-26b-a4b-it-q4-0` | Gemma 4 26B A4B | `llama-text-greedy-v1` | 4096 | 1024 | 300 s | Gemma 4 template, thinking off |
| `qwen4-35b-a3b-plasm-ud-q4-k-m` | Qwen4 35B A3B · Plasm | `llama-text-greedy-v1` | 1048572 | 1024 | 300 s | Qwen4 ChatML, thinking off |

The DeepSeek row is for the two-Halo pair that runs strix-halo-engine-lab. No release serves it yet. Its model ID and
workflow are proposals: the pair's release must list the same model ID, and the pair's engine adapter must name the
same workflow. Without `-model`, the bridge serves every row, and the app shows a model as offline until a provider
lists it.

The Gemma 4 row runs on the same text engine as Qwen4 (llama-server in the text Node OS) with Google's QAT Q4_0 file:
`gemma-4-26B-A4B-it-Q4_0.gguf` from `ggml-org/gemma-4-26B-A4B-it-GGUF` at revision
`1ca99aae748b4b01f609fa51eb23682ee5f00b85` (SHA-256
`d208665ab1cd3a69f7a9a4bc59430e8448c8093d9b06334f566ac59d6d504a03`).

The Plasm row is the same Qwen4 model on Plasm's engine (MTP=3, greedy) with Unsloth's UD-Q4_K_M file, so it uses the
Qwen4 template; the file has the same special tokens. Plasm's full-context build holds 1,048,572 tokens, prompt and
reply together, so the bridge's 8 KiB prompt cap bounds a chat on this row, not the context. Its provider may run the
agent on its owner's OS with no release; the bridge then needs `-host-provider` with that provider's ID (tier
`host-os`).

To add a model, add its template to `crates/chat/src/template.rs` (one `Template` variant, rendered in its own module
with its own special-token list from a generator in `tools/text-model/`), then its row to the table. A model never
uses another model's template.

### API

| Route | Use |
| --- | --- |
| `GET /v1/models` | Every served model, in `-model` order, with its name, context size, `max_tokens`, workflow and `providers_online`: the leased providers that serve it as text. Then the grid state: `"ok"` when the coordinator lists at least one leased provider of a served model, otherwise `"unreachable"`; `providers_online`, the providers that serve at least one served model; and `default_model`. |
| `POST /v1/chat/completions` | One chat request. With `"stream": true`, the answer is Server-Sent Events: stage events (`verifying`, `queued`, `running`), one event with the whole reply, one event with the usage and the receipt summary, then `[DONE]`. Without it, the answer is one `chat.completion` object. |
| `POST /v1/kiosk/heartbeat`, `GET /v1/kiosk/status` | The latest heartbeat of each kiosk screen: state and counters only, never conversation text. |
| `GET` and `HEAD` of other paths | The app's files from `-static`. Files under `assets/` are cached for a year. Other files are checked again on each load. A path with no file extension gets `index.html`. No path under `/v1/` is an app file. |

A chat request has 1 to 64 messages. Each message has the role `system`, `user` or `assistant` and string content.
The last message is the user's. `model` is optional: without it the request goes to the default model. A model that
the bridge does not serve gets `model_not_found`. `max_tokens` is optional, from 1 to the model's `max_tokens`.

The bridge renders the prompt with the requested model's template, and sends the job to a leased provider that
lists that model, chosen at random. For Qwen4, the prompt is Qwen4's ChatML with thinking off and an open assistant turn, because the Halo text engine sends the
prompt to llama-server's raw completions endpoint. The model's template renders it this way with
`reasoning_effort = off`. The prompt starts with the fixed turn `<|im_start|>system\nReasoning effort is set to
off.<|im_end|>\n`. Every assistant turn starts with an empty thinking block, `<|im_start|>assistant\n<think></think>`,
and the template trims the text of earlier replies. The prompt ends with that open turn. In message text, the bridge
puts a word joiner (U+2060) after each `<` that starts `<|` or a special token of the model's vocabulary, such as
`</think>` or `<tool_call>`. So a visitor cannot open or close a turn or a thinking block. The token list is
`crates/chat/src/qwen4-special-tokens.txt`, the output of `tools/text-model/gguf-special-tokens.py` for the served
GGUF. When a request has no system message, the bridge adds its own. From the reply, the bridge removes end-of-turn
tokens at the end, and a thinking block or a stray `</think>` at the start.

For DeepSeek V4.1, the prompt is what DeepSeek's reference encoder (`encoding/encoding.py` in the model repository)
renders with `thinking_mode="chat"`: `<｜begin▁of▁sentence｜>`, each system message after `<｜System｜>`, each user
turn after `<｜User｜>`, then `<｜Assistant｜></think>` to open a reply with thinking closed. An earlier reply is its
text, not trimmed, then `<｜end▁of▁sentence｜>`. As in the encoder, user messages that follow each other become one
turn, joined by a blank line. The tests compare the prompt with the encoder's own test output and with cases that the
pinned encoder rendered (`crates/chat/src/testdata/deepseek-v4.1/`). The token list is
`crates/chat/src/deepseek-v4.1-special-tokens.txt`: all 1,283 added tokens of the model's `tokenizer.json`, the
output of `tools/text-model/hf-added-tokens.py`. The served GGUF types only 1,229 of them as special, but the engine
matches all of them, special or not. The bridge also breaks `<｜` and `<|`.

For Gemma 4, the prompt is what the model's own chat template (the GGUF's `tokenizer.chat_template`, "Google Gemma 4
Canonical Chat Template", published 2026-07-09) renders with `enable_thinking = false`, without the template's
`<bos>`: llama-server adds BOS itself. A system message first is the turn `<|turn>system\n{text}<turn|>\n`, each user
message is `<|turn>user\n{text}<turn|>\n`, and each earlier reply is `<|turn>model\n{text}<turn|>\n`. The prompt
ends with the open turn `<|turn>model\n<|channel>thought\n<channel|>`, an empty thought channel. As in the template,
every text is trimmed, consecutive replies are one model turn, and an earlier reply loses its thinking blocks
(`<|channel>...<channel|>`). The bridge removes the blocks from the reply as the client sent it, then neutralizes the
text, so text that the removal joins into a token is broken too. The tests compare the prompt with cases that the
template rendered (`crates/chat/src/testdata/gemma4/`, from `tools/text-model/gemma4-template-cases.py`). The token
list is `crates/chat/src/gemma4-special-tokens.txt`, the output of `tools/text-model/gguf-special-tokens.py` for the
served GGUF: 24 tokens. Several of them do not start with `<|`, such as `<turn|>`, `<channel|>` and `<eos>`. From the
reply, the bridge removes `<turn|>` and `<eos>` at the end, and a thought block or a stray `<channel|>` at the start.

The bridge
drops the oldest messages until the prompt fits. The prompt must be at most 8 KiB. Its estimated tokens plus
`max_tokens` plus 64 must fit the model's context size. For Qwen4, DeepSeek and Gemma 4 the estimate is one token per
3 bytes.

The bridge refuses a request before any job starts when:

- the `Host` header is not one of its `-host` names;
- the `Origin` is not its own and not listed with `-cors-origin`;
- a POST is not `application/json`;
- the body is over 256 KiB or breaks a request rule;
- the prompt cannot fit.

The bridge runs at most `-max-jobs` jobs at once, and at most each model's `-model-max-jobs`. It gives each provider
one job at a time, whatever the model. A request takes its model's slot, then waits for a free provider of its model,
then takes a bridge slot, so a request that waits for a busy model never holds up another model. A streamed request
that waits in line and loses its client never starts. A job that started runs to its end, because the coordinator's
sealed-job routes have no cancel route. After the model's job time limit, the bridge answers `timeout` and may give
that provider a new job while the old one still runs. While a request waits or runs, the stream carries a comment
line every 10 s, so a slow model's reply is not cut off by an idle connection.

Errors use the OpenAI error shape with a stable `code`:

| Code | Status | When |
| --- | --- | --- |
| `invalid_request` | 400 | The body is not valid JSON or breaks a request rule. |
| `invalid_request` | 413 | The body is over 256 KiB. |
| `invalid_request` | 415 | A POST is not `application/json`. |
| `prompt_too_long` | 400 | The system messages and the newest message do not fit one job. |
| `forbidden_origin` | 403 | An unknown `Host` or an unlisted `Origin`. |
| `not_found`, `model_not_found` | 404 | No such route, or another model. |
| `busy` | 429 | `-queue` requests already wait. |
| `bridge_error` | 500 | The bridge failed internally. |
| `job_failed` | 502 | The coordinator answered with an error status, or the job ended in state `error`. |
| `receipt_unverified` | 502 | The attestation, the trust tier or the receipt failed a check. The bridge discards the reply. |
| `grid_unreachable` | 503 | The bridge cannot connect to the coordinator. |
| `no_provider` | 503 | No leased Halo serves the model. |
| `timeout` | 504 | The job did not end within its model's job time limit. |

With `"stream": true`, a failure after the `200` arrives as one event with the error object, then `[DONE]`.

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
