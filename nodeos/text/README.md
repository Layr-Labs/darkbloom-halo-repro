# Build the text inference image

Run these steps from the repository root as the ordinary Linux user on the Halo.
They create verified root/model images and an unsigned UKI. Installation and a
one-time boot use the separate [reviewed root helper](../../tools/halo-e2e/README.md).
Follow the [main runbook](../../RUNBOOK.md) for the complete build, signing,
and inference sequence.

Required inputs:

- The vendor x86-64 kernel and its signed modules, AMD's ROCm SDK packages
  (`therock-gfx1151`, `amdrocm-core-sdk10.0-gfx1151`) and AMD microcode
  package. The systemd patch requires `257.13-1~deb13u1`.
- The llama.cpp source tarball that [`llama-source.json`](llama-source.json)
  names, as `LLAMA_SOURCE`. `prepare` checks its SHA-256. The Containerfile's
  `llama-build` stage compiles it with HIP for gfx1151 against AMD's ROCm
  development packages at the host's ROCm version, with no network during the
  compile. The image gets only `llama-server` and the libraries it loads, and
  no llama or ggml package.
- Rootless Podman, Python 3, OpenSSL, curl and space for the selected model,
  root images and staging copies.
- A generated per-device `device.json`, a private pairing-token file, the
  coordinator CA, a Linux `dbnode`, and the selected GGUF. The direct shim
  build also takes a private Wi-Fi keyfile.
- Image storage on the configured Btrfs filesystem's top-level subvolume
  (`subvolid=5`), visible at `/var/lib/darkbloom-text-nodeos` in both OSes.
  The kernel must expose the configured partition's PARTUUID in sysfs uevents.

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

Use [runbook step 3](../../RUNBOOK.md#3-sign-install-and-take-a-calibration-capture)
to sign and install. The signer produces `signed.efi`, `signed.efi.sha256` and
`signer-environment.txt`. Transfer the signed EFI image and its checksum
to the Halo. Keep the private key on the signer.

## Pair images

A pair image runs DeepSeek V4.1 Flash on two Halos that two USB4 cables
join. The two boxes are one provider. The lead runs rank 0 of the engine and
the coordinator session. The secondary runs rank 1 and has no coordinator
session. The engine is strix-halo-engine-lab ("shel") with its own USB4
stream driver, unchanged.

This branch builds the parts of a pair image that do not depend on how the
two boxes protect their link. It has no pairing, link encryption, peer
attestation, network or address code. A pair image from this branch does not
serve jobs yet (see "Not in this branch").

Every option below is off by default. Without `PAIR_ROLE`, the builder makes
the same image as before: the same kernel, units, files, command line and
`build-inputs.json` fields.

### Options

- `PAIR_ROLE=lead` or `PAIR_ROLE=secondary` at `prepare` makes a pair image.
  [`pair/roles.json`](pair/roles.json) is the one definition of what differs
  between the two roles. `scripts/pair-image.py role-inputs` checks the
  inputs against it before `prepare` does anything else. `build.sh` and the
  Containerfile hold no role value.
- Both roles need these inputs, and `prepare` refuses each of them without
  `PAIR_ROLE`:
  - `SHEL_SOURCES`, the directory with the source tarballs that
    [`shel-source.json`](shel-source.json) and
    [`pair/kernel-source.json`](pair/kernel-source.json) pin. To download and
    check them, run `pair-image.py fetch` once for each pin file (see below).
  - `MODELS_MANIFEST`, the model file list, for example
    [`pair/deepseek41-models.json`](pair/deepseek41-models.json).
  - `PAIR_KERNEL_DEB`, the kernel package that shel's kernel route builds
    (see "The kernel").
  - `PAIR_ENGINE_START_TIMEOUT`, in seconds (60 to 7200). The supervisor
    waits this long for the engine to become ready, and systemd waits this
    long for the supervisor. It has no default. Phase 1 measured shel on the
    factory Linux of two Halos, with TCP over 10 GbE between them: a cold
    start of 351.5 s and a warm restart of 46.8 s. Node OS reads the weights
    through dm-verity and uses the USB4 streams, so these times are a guide,
    not the value.
- The lead takes the inputs of today's text image: `COORDINATOR`, `CA_CERT`,
  `PAIRING_TOKEN_FILE` and a Wi-Fi mode (`embedded` or `tpm-sealed`).
- The secondary refuses `COORDINATOR`, `CA_CERT`, `PAIRING_TOKEN_FILE` and
  `WIFI_PROFILE`. Its Wi-Fi mode is `none`: no Wi-Fi profile and no sealed
  Wi-Fi code enter the image. It needs `PAIR_RANK1_READY_AFTER` (see "The
  engine").
- Pair images refuse `TEXT_MODEL`, `TEXT_MODEL_SHA256`, `TEXT_CONTEXT_SIZE`,
  `TEXT_GPU_LAYERS` and `TEXT_THREADS`. These are inputs of the llama.cpp
  engine. Both roles still need `AGENT` and `TEXT_MODEL_ID`.

```bash
python3 -I nodeos/text/scripts/pair-image.py fetch nodeos/text/shel-source.json "$SHEL_SOURCES"
python3 -I nodeos/text/scripts/pair-image.py fetch nodeos/text/pair/kernel-source.json "$SHEL_SOURCES"
```

The script keeps a tarball only if its size and SHA-256 match the pin.

Build pair images with `RETURN_AFTER=never`.

### What each role gets

| | Lead | Secondary |
| --- | --- | --- |
| shel rank | 0 | 1 |
| Engine HTTP | `127.0.0.1:8080` | none |
| Coordinator session (`dbnode.service` enabled) | yes | no |
| `agent.env`, coordinator CA, pairing token | yes | no |
| Wi-Fi modes | `embedded`, `tpm-sealed` | `none` |
| Engine network check (`check-network.py`) | yes | no (it reads the coordinator address) |
| Supervisor readiness | `GET /health` on the engine | unit still running after `PAIR_RANK1_READY_AFTER` seconds |

Both roles get the same kernel, the same USB4 stream files, the same models
image and the same GPU memory settings.

### The engine

The Containerfile stage `shel-build` compiles shel at `697e0a929634` and its
strix-trellis library at `a34516bf91b9`. The stage checks the SHA-256 of both
tarballs, compiles with no network, and uses shel's own pair build options
with OpenSSL off. The host code gets the Debian hardening of the llama.cpp
stage. The stage ships only `strix-deepseek41-serve` and `strix-tokenize`.

`pair-image.py` writes the engine unit `dbnode-shel.service` from
[`pair/dbnode-shel.service.in`](pair/dbnode-shel.service.in) and
`roles.json`. The unit runs shel's documented production command unchanged
(shel `docs/pair-setup.md` and `scripts/pair/ds41-pair-launch` at
`697e0a929634`):

```text
STRIX_DS41_PACKS=/usr/share/darkbloom/models/deepseek41
strix-deepseek41-serve /usr/share/darkbloom/models/deepseek41/DeepSeek-V4.1-Flash-1017-Q2.gguf \
  --rank R --transport usb4auto --profile default [rank 0 only: --http-bind 127.0.0.1 --http-port 8080]
```

shel's launcher gives the HTTP arguments to rank 0 only. Rank 1 parses them
but never opens a listener.

The unit keeps every confinement setting of `dbnode-llama.service`. It adds
`DeviceAllow=` for `/dev/tbstream0` to `/dev/tbstream3`, the four stream
nodes that shel's `setup-usb4stream-lab` makes (two services, two streams
each). It starts after `usb4stream-lab.service`, so these nodes exist when
systemd builds the device allow list.

`dbnode-engine.service` and `run-engine.sh` still own the engine process. A
pair image adds the drop-in `dbnode-engine.service.d/30-pair.conf`. It names
the shel unit, the start timeout and the readiness check. Without the
drop-in, `run-engine.sh` uses the llama.cpp unit and its `/health` check as
before. A pair image has no `dbnode-llama.service`.

`PAIR_RANK1_READY_AFTER` is a placeholder. Rank 1 prints `READY` only on
standard output, and the unit discards standard output. Until that signal is
connected, the supervisor counts rank 1 as ready when its unit still runs
after this many seconds. The value must be less than
`PAIR_ENGINE_START_TIMEOUT`.

By default shel keeps a host prefix cache of 512 MiB per rank across
requests (`--cache-profile agent`, shel's production default). The llama.cpp
engine of the single-box image runs with its prompt cache off.

### The kernel

shel's own pair route needs the USB4 stream driver at
`4668b95451cddd613c1268a0c85eedf0c7ae2898`. Its DKMS route refuses the
vendor kernel `7.2.7+rex-amd64`: 14 vendor modules (`typec` and others)
depend on the stock `thunderbolt` core. The documented fallback is
`ds41-pair driver --kernel`, which builds a whole patched kernel. A pair
image carries that kernel.

[`pair/kernel-source.json`](pair/kernel-source.json) pins the kernel package:

| Field | Value |
| --- | --- |
| Release | `7.3.0-rc5-strix-gpu-bosgame-pair4668b954` |
| Package SHA-256 | `08862d0aeaadf0be8a67cddd39ef20a5a45557543a9bd9a152bf6b182eb50030` |
| Linux tree | torvalds/linux `72d3fcf802c45d00b300f25b848a93c3a2bd7c7e` (7.3-rc5) |
| Driver series | strix-halo-usb4-driver `4668b95451cddd613c1268a0c85eedf0c7ae2898` (48 patches) |
| Recipe | shel `537533da6f019ee5878a3d9f054d4df4d81bc738`, `scripts/pair/ds41-pair driver --kernel` |

`prepare` refuses a package with another SHA-256. It reads the package with
Python, without `dpkg`, and takes out only `boot/vmlinuz-RELEASE`,
`boot/config-RELEASE` and the regular files under `lib/modules/RELEASE`. It
refuses a link, a device or a hard link in the modules directory. It checks
that the configuration has `CONFIG_EFI_STUB=y`, `CONFIG_MODULE_SIG=y`,
`CONFIG_MODULE_SIG_ALL=y`, `CONFIG_SECURITY_LOCKDOWN_LSM=y`, `CONFIG_USB4=m`
and `CONFIG_USB4_STREAM=m`, and that `thunderbolt` and `thunderbolt_stream`
are in the package. Then `depmod` indexes the modules. The `initrd` and `uki`
steps use this kernel in place of the host's `/boot/vmlinuz-$KVER` and
`/usr/lib/modules/$KVER`.

The UKI carries this kernel. The Node OS boot key signs the UKI on the Mac,
as for every text image. No key is added or moved. The kernel build signed
its modules with its own temporary key, and the kernel trusts only that key
for modules. The command line keeps `module.sig_enforce=1`,
`lockdown=confidentiality` and `iommu.strict=1`.

To make the package again, run shel's recipe on a Halo with the vendor
kernel:

1. Check out shel at `537533da6` and run `scripts/pair/ds41-pair init` for
   the node.
2. Run `scripts/pair/ds41-pair driver --kernel --dry-run` to see the plan.
   Then run `scripts/pair/ds41-pair driver --kernel`. It needs no root to
   build. It takes the vendor `/boot/config-7.2.7+rex-amd64`, adds the
   driver's `config/usb4-gpu.fragment`, and runs `make bindeb-pkg`.
3. Take `linux-image-7.3.0-rc5-strix-gpu-bosgame-pair4668b954_*.deb` from the
   parent directory of the kernel tree.

The kernel build is not reproducible bit for bit. Each build makes a new
module signing key, so the signatures on the modules and the key inside
`vmlinuz` differ. The build time stamp and the package revision also change.
A new build therefore has a new SHA-256. To use it, put its release and
SHA-256 in `pair/kernel-source.json` in a reviewed commit. Delete the
build's `certs/signing_key.pem` after the build, so that nobody can sign more
modules for that kernel.

### The USB4 stream files

A pair image installs exactly the files that shel's kernel route installs.
Each one comes from a pinned source tarball and is checked by SHA-256:

| File in the image | Source |
| --- | --- |
| `/etc/modprobe.d/usb4stream-dedicated.conf` | driver `tools/lab/usb4stream-dedicated.conf` |
| `/etc/systemd/system/usb4stream-lab.service` (enabled) | driver `tools/lab/usb4stream-lab.service` |
| `/usr/local/sbin/usb4stream-describe` | driver `tools/lab/usb4stream_describe.py` |
| `/usr/local/sbin/setup-usb4stream-lab` | shel `537533da6` `scripts/pair/setup-usb4stream-lab` |
| `/etc/udev/rules.d/70-strix-tbstream.rules` | the rule that shel's `ds41-pair` writes |

shel's recipe writes the udev rule for the group of the user that builds.
Here the group is `render`, the GPU group of the engine user `dbengine`. The
engine's primary group, `dbjobs`, also holds `dbnode`, so it would open the
stream nodes to the agent. The build checks that the rule text is in the
pinned recipe. The image lists all these files, the engine unit and the
supervisor drop-in with their SHA-256 in
`/usr/share/darkbloom/pair-files.sha256`, and the Containerfile checks them.

The pair image installs Debian's full `python3`, because these scripts are
written for it. The build imports every module that the two scripts import.

Every Node OS image blocks the `thunderbolt` module with
`install thunderbolt /bin/false` in `nodeos/rootfs/etc/modprobe.d/90-darkbloom.conf`.
`prepare` removes only that line from the pair image's staged copy. The
repository file and every other image keep it. The FireWire block stays in
all images.

The command line of a pair image adds `ttm.pages_limit=30720000 kho=off`,
shel's GPU memory settings. The limit is 30,720,000 pages of 4 KiB, about
117 GiB of GTT. It is a ceiling, not a reservation.

### The models image

[`pair/deepseek41-models.json`](pair/deepseek41-models.json) lists the 150
files of the pair set: 389,329,133,899 bytes (389.33 GB).
`scripts/pair-models-manifest.py` writes the list from the mirrors'
`SHA256SUMS` and file listings at the revisions that shel pins. It reads no
model file. The list is the directory that shel's `ds41-pair fetch` makes.

`prepare` checks `MODELS_MANIFEST` and keeps a copy as
`out/models-manifest.json`. Run `build.sh models-set` with `MODELS_DIR` set
to the directory that holds the files. A pair image refuses `build.sh models`.

`models-set` checks each path and that each file is a regular file with the
listed size, reached without a symbolic link. It does this for all files
before it hashes any file. Then it places each file in the stage and hashes
the staged bytes. Other files in `MODELS_DIR` stay out of the image. The
stage uses no new disk space when it can:

- If `MODELS_DIR` and the build directory are on the same file system, the
  stage uses hard links. The source files must have mode 0644.
- Otherwise the stage uses reflinks, as `cp --reflink` does.
- A full copy needs `MODELS_ALLOW_COPY=1`.

The stage also gets the exact manifest bytes as `models-set.json`. In Node OS
the files are in `/usr/share/darkbloom/models/deepseek41/`, and the manifest
is `/usr/share/darkbloom/models/models-set.json`. The verity root hash on the
signed command line covers both. The SHA-256 of the manifest is the model
identity: the lead's `agent.env` gives it as `DB_TEXT_MODEL_SHA256`. Nothing
has to hash the 389 GB at run time to name the model.

The two roles use one models image. `mkfs.erofs` gets the options that
`scripts/stage-models.py --mkfs-options` prints. They make the image bytes
depend only on the staged names, sizes, modes and bytes:

| Option | Effect |
| --- | --- |
| `--all-root` | Owner and group 0 |
| `-T0` | Every time stamp, and the build time, is 0 |
| `-Uclear` | The null file system UUID |
| `-x-1` | No extended attributes |
| `--hard-dereference` | Each path is its own inode, also where source files are hard links |

`mkfs.erofs` sorts each directory by name. The same erofs-utils version
therefore makes the same bytes; `out/models-set.json` records the version,
the options and the root hash. The builder image installs erofs-utils from
Debian trixie (1.8.6). Build the models image on one box and copy
`models.erofs`, `models.verity` and `models.roothash` to the other work
directory, or build it on both and compare the root hashes.

### Install path

`tools/halo-e2e` installs a pair bundle as any other bundle, with three
changes:

- The signed manifest may list a `models.erofs` up to 512 GiB. Every other
  file keeps the 100 GiB limit.
- The root controller places each accepted file once. Where the file system
  supports reflinks (btrfs, XFS), the accepted file is a copy-on-write clone
  of the staging file, which uses no new space. Otherwise it is one streamed
  copy. Either way the controller reads the hash from the accepted file, so
  a later write to the owner's staging file cannot change it.
- `install.sh` hard-links the accepted files into
  `/var/lib/darkbloom-text-nodeos/ID/` and checks their hashes there. It
  falls back to a copy only across file systems.

The signed manifest, the size and SHA-256 checks and the regular-file and
no-link rules stay the same. Place `models.erofs` and `models.verity` in the
staging directory with `ln` (both are the owner's files on one file system);
`cp --reflink=auto` also uses no space on btrfs.

Disk use on one Halo that builds and installs a pair image, in GB:

| Part | btrfs or XFS | ext4 |
| --- | ---: | ---: |
| Model files in `MODELS_DIR` | 389.33 | 389.33 |
| Stage (hard links) | 0 | 0 |
| `models.erofs` (not compressed) | 389.33 | 389.33 |
| `models.verity` (1/127 of the image) | 3.07 | 3.07 |
| Staging directory (`ln`) | 0 | 0 |
| Accepted bundle (reflink or one copy) | 0 | 392.39 |
| Installed files (hard links) | 0 | 0 |
| **Total** | **781.7** | **1,174.1** |
| Before this change | 1,174.1 | 1,958.9 |

The root image, its tar file and the Podman storage come on top. After
`models-set` you can delete the files in `MODELS_DIR` (389.33 GB). After the
install you can delete the work directory and the staging directory; the
installed files keep the data. A box with 1,012 GB free before the download
fits the btrfs or XFS case with about 230 GB left. On ext4 it fits only if
you delete `MODELS_DIR` before the install (784.8 GB at the peak).

The controller reads the 392 GB once to hash it. `install.sh` reads it two
more times, before and after the link.

### Not in this branch

These wait for the encryption and attestation ruling:

- The binding between the two boxes, link protection and peer attestation.
- Any network, address or firewall change for the pair.
- Coordinator changes, and statement and receipt version 2.

Also not here:

- The shel adapter in `dbnode`. The lead's `dbnode.service` still names the
  llama.cpp engine; the adapter branch changes it.
- A real readiness signal for rank 1 (see `PAIR_RANK1_READY_AFTER`).
- A measured value for `PAIR_ENGINE_START_TIMEOUT`.
- A pair image still contains `llama-server`, which nothing starts.
