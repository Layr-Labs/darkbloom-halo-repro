# Build the text inference image

Run these steps from the repository root as the ordinary Linux user on the Halo.
They create verified root/model images and an unsigned UKI. Installation and a
one-time boot use the separate [reviewed root helper](../../tools/halo-e2e/README.md).
Follow the [main runbook](../../RUNBOOK.md) for the complete build, signing,
and inference sequence.

Required inputs:

- The vendor x86-64 kernel and its signed modules, AMD's ROCm SDK packages
  (`therock-gfx1151`, `amdrocm-core-sdk10.0-gfx1151`) and AMD microcode
  package. The systemd patch requires `257.13-1~deb13u1`. The package locks
  (below) must pin the host's ROCm SDK, TheRock and microcode versions.
- The llama.cpp source tarball that [`llama-source.json`](llama-source.json)
  names, as `LLAMA_SOURCE`. `prepare` checks its SHA-256 and then the commit
  that its pax header records
  ([`scripts/check-llama-source.py`](scripts/check-llama-source.py)), so the
  commit that the build stamps into `llama-server` names the compiled source.
  The Containerfile's `llama-build` stage compiles it with HIP for gfx1151
  against AMD's ROCm development packages at the host's ROCm version, with no
  network during the compile. The image gets only `llama-server` and the
  libraries it loads, and no llama or ggml package.
- Rootless Podman, Python 3, OpenSSL, curl and space for the selected model,
  root images and staging copies.
- A generated per-device `device.json`, a private pairing-token file, the
  coordinator CA, a Linux `dbnode`, and the selected GGUF. The direct shim
  build also takes a private Wi-Fi keyfile.
- Image storage on the configured Btrfs filesystem's top-level subvolume
  (`subvolid=5`), visible at `/var/lib/darkbloom-text-nodeos` in both OSes.
  The kernel must expose the configured partition's PARTUUID in sysfs uevents.

Every stage starts from one base image, named by digest in the
Containerfile's `BASE` (Debian trixie); `Containerfile.builder` and the
systemd patch scripts use the same reference. Each stage that installs
Debian packages holds them to its lock in [`packages/`](packages/): `rootfs`
(the image), `llama-build`, `kiosk-root` and `tools` (`Containerfile.builder`).
A lock lists every package of the stage's resolved install with its exact
version, the ROCm tree included. [`scripts/apt-lock.sh`](scripts/apt-lock.sh)
turns the lock into apt pins before the stage's first install and fails the
stage after its last install unless every installed package is in the lock
at that version. A lock covers all build variants, so a stage installs a
subset of it. The build stops when the archive no longer has a locked
version or a stage needs a new package. Then rerun
[`scripts/lock-packages.py`](scripts/lock-packages.py) on the Halo (it reads
package indices and installs nothing) and review the lock changes. `prepare`
records the base image as `base_image` and each lock, with its SHA-256, as
`apt_packages` in `build-inputs.json`; `rootfs` stops if a staged lock
changed after `prepare`. The image carries AMD's full ROCm SDK, as the two
metapackages install it, development files included.

Build with the commands in [runbook step 2](../../RUNBOOK.md#2-start-the-mac-side-mock-coordinator-and-build-the-image).
The systemd patch requires the matched core library and adjacent executor,
with their checksum files. The builder verifies the device configuration and
pins the partition in the signed boot arguments. Both build modes include the
test provider pairing token. Keep build inputs and images in private storage.

- `WIFI_MODE=tpm-sealed` omits the Wi-Fi profile from the image. Use the
  [wizard test](../../tools/halo-e2e/WIZARD-TEST.md) to calibrate the measured
  boot and seal a copy of the Halo's saved profile on the device. The serving
  boot recovers the profile into a root-only RAM directory.
- `WIFI_MODE=embedded` includes the lab profile specified by `WIFI_PROFILE`
  and uses the direct shim path. This remains the builder's default.

`DARKBLOOM_DISPLAY_ASSETS` is optional. It names a private directory that holds
the booth display page (`index.html` and its scripts, fonts and images). The
page is not in this repository. When the variable is set, `prepare` copies the
directory to `/usr/share/darkbloom/display/`, lists each file's SHA-256 in
`/usr/share/darkbloom/display-assets.sha256` (also `out/display-assets.sha256`)
and records the same rows in `build-inputs.json`. Only then does the image get
the kiosk root tree, the `dbdisplay` user, the kiosk unit, tmpfiles entry and
udev rule from [`display/`](display/), and a `dbnode.service` drop-in that
turns on the feed and the kiosk state report. Without the variable, the image
has none of these. Both kinds of image get the same kernel command line.

The kiosk root tree is `/usr/lib/darkbloom/kiosk-root`, inside the measured
root image. A separate Containerfile stage unpacks into it exactly the Debian
packages that [`display/grants.allow`](display/grants.allow) lists: `cage`,
`cog` and their libraries at pinned versions, without seatd, Xwayland, a shell
or any other program. The kiosk unit runs with that tree as its root, so the
host `/etc`, the engine libraries, the pairing token and the Wi-Fi profile are
not in its view. The build stops if a pinned version is no longer in the
archive; update `grants.allow` in a reviewed change.

The kiosk shows the page on the Halo's own monitor. It starts after the boot
health census and runs as `dbdisplay` with no capability and no supplementary
group. cage opens the display (card) node itself and is its DRM master; no
seat manager or other root process takes part. The kiosk renders in software,
holds no other device node, and has no network, input device, JIT or
inspector. It reads only the page and the live feed that `dbnode` writes to
`/run/darkbloom/display/`. The engine holds only its render node and
`/dev/kfd`. The kernel's fbdev console stays on, so the monitor stays awake and
keeps hotplug detect until cage takes it over.

A monitor is optional. The kiosk is a template unit, one instance per DRM card
(`dbnode-display@card0.service`); the amdgpu card's own device starts it under
the card's kernel name. Before every start, systemd's own restarts included,
one root-side decision (`dbnode display-decide check`, the unit's
`ExecCondition=`) reads the card's connectors until their status and EDID hold
for 2 s. With no monitor connected the start is skipped quietly: no crash, no
restart, and the telemetry reports `no_display`. Serving never depends on the
display, and no boot step waits for a monitor. When a monitor is plugged in,
unplugged or swapped, udev starts `dbnode-display-reconcile@<card>.service`,
which compares the settled connectors with the ones the kiosk started on and
starts, stops or restarts the kiosk: the page is on screen about 3 s after a
monitor is plugged in, with no reboot. While a monitor is connected, every
exit of the kiosk is restarted with systemd's backoff (5 s growing to 60 s),
without end. The decision is written to
`/run/darkbloom/display-decision/decision.json` (a root-owned directory outside
the kiosk's view), which `dbnode` reads for its telemetry.
`dbnode` attests the digest of the asset list, so the release must approve the
kiosk with `dbrelease build -display-manifest`. `dbnode` also reports the kiosk
unit's state (`kiosk_active`, `kiosk_restarts`) in its telemetry, read-only
from systemd; with the console on, that, not a lit monitor, shows the kiosk
runs.

The udev rule makes the card node `dbdisplay`-owned with mode 0600 and
replaces its tags with `systemd` alone (`TAG=`). That removes the uaccess tag
that `70-uaccess.rules` adds, sticky copy included, so `73-seat-late.rules`
never runs the uaccess (seat ACL) builtin for the node. `TAG-=` would not: udev
matches `TAG==` against the sticky tags on a device's first event. The checks
simulate the node's tags through every rule file to prove it.

`display/grants.allow` is the one list of what the kiosk holds: the kiosk
unit's grants, the identity, device access and guarded-path settings of every
unit, the udev rules and tmpfiles lines that reach the card node, the feed, the
page or the tree, all group memberships and the tree's packages. The source
checks read this repository; `build.sh rootfs` reads the built root file system
with the same rules (`scripts/check-image-grants.py`), so grants that Debian
packages ship are checked too. Both fail on any grant that is not on the list.

Residual risks of a kiosk image, accepted for booth use:

- cage, as DRM master, can submit GPU work on the display node. No narrower
  amdgpu grant exists; `enforce_isolation` still separates GPU clients.
- cage and WebKit share one uid and view (WebKit's own sandbox would need user
  namespaces). With `PrivatePIDs=yes` cage is PID 1 of the kiosk's PID
  namespace, so when cage exits every kiosk process is killed and none remains
  to take DRM master.
- `AF_NETLINK` is allowed for the whole unit (wlroots needs a udev monitor),
  inside an empty network namespace.
- The kiosk can read all of `/sys`. Narrowing gains little: `/sys/devices` is
  most of sysfs. This is marked for a ruling.
- `ExecPaths=` includes `/usr/lib/x86_64-linux-gnu` inside the kiosk tree, for
  the loader and the libraries; it also allows the helper programs there. Exec
  of a `memfd` is not blocked. Code that can use either already runs as the
  kiosk user.
- The system call filter adds `mincore` to `@system-service` (Mesa's EGL calls
  it). It shows which pages of a mapping are in the page cache; since Linux 5.2
  only for anonymous memory and for files the caller could write.
- The kernel console stays on: before cage starts, and if it stops, the
  console can drive the monitor.
- Display proof images (`DARKBLOOM_DISPLAY_PROOF=1`) send screen pixels to
  the coordinator: only what the page shows, which holds no secret. They also
  give the kiosk a host-backed `/tmp` and add grim to its tree. Proof images
  are not for shipping.
- Side channels: the kiosk shares CPU cores and caches with the engine and can
  time the engine's load (when jobs run and how long), not their content. With
  the warm engine there are fewer restarts in that view.
- The warm text engine (see "The text engine between jobs" below): with a
  kiosk budget above 1, one llama-server process serves several jobs, so a
  memory bug in llama.cpp reached by one prompt reaches the later jobs of that
  process. The budget is 1 today.
- Diagnostics leave the box: the kiosk unit's systemd state (its exit status
  is 8 bits the kiosk controls per exit) and the last 1024 printable bytes of
  its stderr, written to a root-owned file outside its view. The kiosk sees no
  secrets, so it can send only what it can already see.

### Display proof images (not for shipping)

`DARKBLOOM_DISPLAY_PROOF=1`, only together with `DARKBLOOM_DISPLAY_ASSETS`,
builds a display proof image: direct evidence that the monitor shows the page
with live data (ruling of 2026-12-01). Without it, kiosk images are unchanged.
A proof image adds:

- `grim` (Debian trixie 1.4.0+ds-2+b1) to the kiosk root tree;
- `dbnode-display-proof@<card>.service`, started every 10 s by
  `dbnode-display-proof@<card>.timer`, which the card's kiosk pulls: grim asks cage for the output's frame over
  wlr-screencopy and writes a half-size PNG to its stdout, the root-owned file
  `/run/darkbloom/display-proof/frame.png`. The unit runs in the kiosk tree as
  the kiosk user with the kiosk's confinement, joins the kiosk's `/tmp`
  (`JoinsNamespaceOf=`, where cage's Wayland socket is) and holds only its
  output descriptor, never the directory;
- a kiosk drop-in, `PrivateTmp=yes`: systemd shares a private `/tmp` only
  between units with `PrivateTmp=yes`, not `disconnected`;
- `-display-proof` for `dbnode`, which sends each new complete capture (one
  whole PNG of at most 512 KB) to the coordinator as a `screen` message.

The proof files' hashes are lines of `display-assets.sha256`, so a proof
image's attested display digest differs from a plain kiosk image's: a release
approves one kind or the other, never both. A coordinator keeps the captures
only when started with `-live-screens`; see the
[runbook](../../RUNBOOK.md#booth-screen-optional).

### Kiosk troubleshooting

Node OS has no console session. `dbnode` reports the kiosk unit's state in its
telemetry, read-only from systemd, and the booth feed shows it as
`providers[].display`:

| Field | systemd property | Meaning |
|---|---|---|
| `kiosk_active` | `ActiveState` | `true`: the kiosk runs. |
| `kiosk_restarts` | `NRestarts` | Restarts since boot; a rising count is a crash loop. |
| `kiosk_substate` | `SubState` | For example `running`, or `auto-restart` between tries. |
| `kiosk_result` | `Result` | `success`, `exit-code`, `signal`, `core-dump`, `timeout`, `resources` (systemd could not set the unit up). |
| `kiosk_exit_code` | `ExecMainCode` | How cage last ended: `exited`, `killed` or `dumped`. |
| `kiosk_exit_status` | `ExecMainStatus` | With `exited` the exit status, with `killed` or `dumped` the signal number. |
| `display_state` | `dbnode`, from `decision.json`, systemd and sysfs | `no_display`: no monitor is connected, the kiosk is not started (normal). `starting`: a monitor is connected and the kiosk is starting. `showing`: the kiosk runs and the decided connector has a mode set (`enabled`); kernel and systemd facts only. `crashed`: the last run failed and systemd waits to restart it. |
| `page_started` | the unit's diagnostics file (page-reported, kiosk-written) | `true`: the page printed its start line since the kiosk started. Never used for `display_state`. |
| `display_device_active` | the display card's device unit `ActiveState` | `false`: udev has not announced the card. |
| `display_node` | the device unit's `SysFSPath` | The display card's kernel name, the kiosk unit's instance. |
| `kiosk_stderr_tail` | the unit's `StandardOutput=`/`StandardError=` file | The last 1024 bytes cage and cog wrote since the last start (printable ASCII only): wlroots and WebKit errors, and the page's console messages (`--enable-write-console-messages-to-stdout`), including WebKit's own reason when it refuses to load the feed. |
| `feed_writes` | `dbnode` | How often `dbnode` wrote `/run/darkbloom/display/live.json` since it started. `0` while the coordinator pushes snapshots means the feed never reached the file. |
| `feed_write_error` | `dbnode` | The last reason a write failed or was skipped (`display directory missing`, an OS error, `malformed live snapshot`); it stays after later writes succeed. |

The kiosk binds the card node into its private `/dev` at its kernel name
(`/dev/dri/card0` for the instance `card0`), because libdrm tells a primary
node from a render node only by the name `/dev/dri/card<minor>`, and wlroots
refuses a node it cannot classify ("Cannot use DRM dumb buffers with
non-primary DRM FD"). The udev rule instantiates the unit with the card's
kernel name (`ENV{SYSTEMD_WANTS}+="dbnode-display@%k.service"`), so any name
works. The display card is the amdgpu card with the lowest number; the
decision and `dbnode`'s telemetry use the same selection.

Read `kiosk_exit_code` and `kiosk_exit_status` together:

- `killed` or `dumped` with signal 31 (SIGSYS): cage made a system call that
  the unit's `SystemCallFilter=` denies; 11 (SIGSEGV) or 6 (SIGABRT): cage
  crashed.
- `exited` with 128 + N: cog, cage's client, was killed by signal N (cage
  returns its client's status). 159 is SIGSYS in cog or a WebKit library it
  loaded, 139 SIGSEGV, 134 SIGABRT.
- `exited` with 1: cage or cog failed to start (no output, no display node,
  no Wayland socket), or cog exited with an error. `kiosk_stderr_tail` names
  which: cage's wlroots messages start with a time and `[backend/...]` or
  `[render/...]`; cog's start with `cog` or a GLib domain.
- `exited` with 200 to 245: systemd could not set the unit up, before cage
  ran. Common ones: 200 `CHDIR`, 203 `EXEC` (the program is missing or not
  executable in the tree, see `ExecPaths=`), 210 `CHROOT` (`RootDirectory=`),
  216 `GROUP`, 217 `USER`, 218 `CAPABILITIES`, 219 `CGROUP`, 225 `NETWORK`,
  226 `NAMESPACE` (a bind, tmpfs or `/dev` setup failed), 228 `SECCOMP`,
  232 `ADDRESS_FAMILIES`, 233 `RUNTIME_DIRECTORY`, 245 `BPF`. The full list is
  "Process Exit Codes" in systemd.exec(5).

**Kiosk images serve booth or synthetic traffic only.** The kiosk adds a
browser engine without Debian security support to the measured image, and it
shares the CPU with the engine. Never send real consumer traffic to a kiosk
image.

`TIME_CA_CERT` is optional. Without it the image has no time service, and
the clock runs from the RTC. With it, the image synchronizes its clock from
the coordinator's host by NTS (RFC 8915) and from no other source:

- `COORDINATOR` must name an IPv4 address; that address is the time server.
- `TIME_CA_CERT` is the public PEM of the time CA: the CA that issued the
  time server's NTS certificate. `prepare` refuses a file that holds anything
  but CA certificates valid now, so a key cannot enter the image. It also
  refuses a certificate that is in `CA_CERT`: the time CA must be separate
  from the coordinator's TLS CA. The image trusts only the time CA for NTS
  (`/usr/share/darkbloom/time-ca.pem`, `nosystemcert`).
- The image gets Debian's `chrony` and runs its restricted client unit,
  `chronyd-restricted.service` (user `_chrony` from the start, `CAP_SYS_TIME`
  only, no NTP server port, no command port). `chrony.service` and
  `chrony-dnssrv@.service` are masked.
- `chrony.conf` lets chronyd step the clock only in its first three accepted
  updates after it starts, and no update may correct more than 300 s; a larger
  offset is ignored every time. After that, the clock can move at most
  1000 ppm (3.6 s an hour) from its own rate. chronyd does not write the clock
  back to the RTC.
- `/etc/nftables.d/darkbloom-time.nft` lets `_chrony` send only NTP (UDP 123)
  and NTS-KE (TCP 4460) to the time server, and stops every other process
  from sending NTP or NTS-KE. `nftables.conf` includes the directory.

`scripts/stage-time-sync.py` is the one definition of these files. It also
writes their SHA-256 list, `/usr/share/darkbloom/time-sync.sha256`; the
Containerfile checks the image against it, and `chronyd -p` must accept the
configuration. `build-inputs.json` records the time server, the time CA's
SHA-256 and the list's SHA-256 as `time_sync` (`null` without time sync);
`rootfs` checks the image's list against it and writes the image's chrony
version to `out/chrony.version`. `scripts/test-network-policy.sh` sends real
NTP and NTS-KE as `_chrony` and as `dbnode` through the image's ruleset.

The runbook sets `NODEOS_TEXT_WORK` to a private absolute directory. Read
outputs in its `out/` subdirectory. The default is ignored
`nodeos/text/.work/out/`. The builder hashes the entire model.
If supplied, `TEXT_MODEL_SHA256` must match. `RETURN_AFTER` accepts 5–120 minutes
and defaults to 25 minutes. With `RETURN_AFTER=never` the image has no return
timer: `nodeos-return.timer` is masked and not enabled, and Node OS runs until
it is rebooted or powered off. `BootNext` is one-shot, so the next boot is the
factory OS. The offline calibration boot still returns through
`nodeos-return.service`. `build-inputs.json` records the value.
The text workflow uses greedy generation without prompt caching and accepts a
generated-token limit of 1–1024.

## The text engine between jobs

[`engine-contract.json`](engine-contract.json) is the one owner of the
boundary between text jobs in llama-server. It fixes llama-server's exact
arguments (one slot, no prompt cache, no slot, metrics or props route, and
speculative decoding only with the model's pinned MTP draft while every
budget is 1 job), its environment, its UNIX socket, the two routes and the
one request the agent sends (`cache_prompt: false`), the job deadline and the
restart budget per image kind. Its checks: `tests/test_engine_contract.py` on
this source, `scripts/check-image-grants.py` on the built root file system,
the agent's `poc-rs/crates/engine/tests/llama.rs` on every request, and
`scripts/test-engine-boundary.py` on the pinned binary on a Halo GPU
([runbook step 2](../../RUNBOOK.md#2-start-the-mac-side-mock-coordinator-and-build-the-image)).
Change the contract, the llama.cpp pin or a flag only with a new passing run
of that last test.

Speculative decoding (D7): llama-server loads the model's multi-token
prediction (MTP) layer as a draft model (`--spec-draft-model
/usr/share/darkbloom/models/text/mtp.gguf --spec-type draft-mtp
--spec-draft-n-max 3`) and drafts up to 3 tokens per step. With temperature 0
the target model checks every drafted token, so the text is the target's own
greedy text; the draft changes only the speed. That speed depends on how well
the draft predicts the text (code and repeated text decode faster than free
prose), so a job's decode time, which the coordinator receives and the kiosk
can observe as GPU load, shows that rate: a coarse property of the text, not
the text. The draft file is
[`draft-model.json`](draft-model.json): ggml-org's `mtp-Qwen4-35B-A3B-Q4_0.gguf`
at the pinned revision, pinned by size and SHA-256 and to the target model's
SHA-256. `build.sh prepare` checks it (`TEXT_DRAFT_MODEL`,
`scripts/check-draft-model.py`) and records it in `build-inputs.json`;
`build.sh models` checks it again and puts it beside `model.gguf` in
`models.erofs`, so dm-verity and the measured UKI cover it like the model.
It adds one read-only file to what the engine reads, and no device, route,
environment or socket. The draft state (llama.cpp's MTP `pending_h` row and
draft context) is not reset between the requests of one process, so a later
job's draft acceptance would depend on an earlier job's text. The contract
therefore allows speculation only while every budget is 1 job:
`scripts/engine_contract.py` fails a contract with any speculation argument
and a budget above 1. To raise the kiosk budget, first remove the speculation
arguments, or map the draft state and pass the real-binary test with them.

Only `dbnode` and the root supervisor (both in group `dbjobs`) can reach
llama-server. It listens on `/run/dbnode-llama/run/llama.sock`: `run/` is the
engine unit's `RuntimeDirectory=`, new at each start, under the tmpfiles
directory `/run/dbnode-llama` (root:dbjobs 0750). The engine has no network
(`PrivateNetwork=yes`, only `AF_UNIX` and `AF_NETLINK`), and its `HOME`, `/tmp`,
`/dev/shm` and IPC objects are new at each start. NetworkManager, its
dispatcher and wpa_supplicant (all its units), the root daemons that act on
network input, cannot see the socket directory (drop-ins). The image check lists every other service that
can reach the directory; each one must be on the contract's reviewed lists.

The agent restarts llama-server after every job on images without the kiosk.
The kiosk budget is 1 job today too: the real-binary test failed at the
llama.cpp pin 1579b025 (a probe's log-probabilities depend on the job before
it in the same process; `budget_note` in the contract). With a kiosk budget
above 1 (booth or synthetic traffic only, see above), one process serves up to
that many jobs, and only until 10 minutes after the agent asked for it;
an idle process that served a job is restarted at 10 minutes too
(`-engine-recycle-jobs`, `-engine-recycle-age`, set by the kiosk's `dbnode`
drop-in from the contract). Any error, cancel, abandoned request, time-out,
failed health check, a crash, or a response that reports reused prompt tokens
restarts the process before the next job. Every restart runs after the job's
result and receipt are sent; the next job waits for it, at most 180 s, else it
fails with `engine_unavailable`. `RuntimeMaxSec=15min` ends a process whose
restart was never confirmed. A job's deadline is 30 s plus 100 ms per allowed
token. The agent reports the engine's generation, jobs, age, restarts by cause
and `MemoryCurrent` in its telemetry; the coordinator keeps them out of its
public live feed, and the receipt does not change.

Residual risk of a warm engine (kiosk images only): between the jobs of one
process, llama.cpp's own request code separates them, not a process boundary,
and llama.cpp does not offer that as a security boundary. If a prompt can
corrupt llama-server's memory (CVE-2025-52566 was such a bug, fixed long
before our pin), the attacker can read and change the prompts, answers and
token counts of the later jobs of that process, and read what earlier ones
left in memory, until the next restart: at most 16 jobs, or 10 minutes plus
one job's deadline. The agent signs receipts over what llama-server returns.
One address-space layout and one copy of the weights in writable memory serve
up to 16 jobs. Without such a bug no job's answer can depend on what an earlier
job left in the process. On images without the kiosk the bug gives the attacker
only its own job, as before.

Use [runbook step 3](../../RUNBOOK.md#3-sign-install-and-take-a-calibration-capture)
to sign and install. The signer produces `signed.efi`, `signed.efi.sha256` and
`signer-environment.txt`. Transfer the signed EFI image and its checksum
to the Halo. Keep the private key on the signer.
