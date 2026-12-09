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

## Pair images (scaffold)

A pair image runs DeepSeek V4.1 Flash on two Halos that USB4 cables join,
with the pair setup of strix-halo-engine-lab ("shel"). This branch has only
the engine build, the GPU memory limit and the models image. A pair image
built from this branch cannot serve yet.

Every option below is off by default. Without `PAIR_ROLE`, the builder makes
the same image as before. The command line is the same. No shel file enters
the image. `build-inputs.json` has the same fields. All images, pair images
included, keep the module block of `nodeos/rootfs` unchanged.

### Options

- `PAIR_ROLE=lead` or `PAIR_ROLE=secondary` at `prepare` makes a pair image.
  Both roles make the same image in this branch. `build-inputs.json` records
  the role and the shel source pin. `prepare` refuses any other value.
- `SHEL_SOURCES` names a directory with the two source tarballs that
  [`shel-source.json`](shel-source.json) pins. `prepare` needs it with
  `PAIR_ROLE` and refuses it without `PAIR_ROLE`. To download and check the
  tarballs, run
  `python3 -I nodeos/text/scripts/pair-image.py fetch nodeos/text/shel-source.json "$SHEL_SOURCES"`.
  The script keeps a tarball only if its size and SHA-256 match the pin.
- `MODELS_MANIFEST` and `MODELS_DIR` are the inputs of `build.sh models-set`.
  This step makes the models image from many files. Use it in place of
  `build.sh models`.

### What a pair image adds

- **The shel engine.** The Containerfile stage `shel-build` compiles
  strix-halo-engine-lab ("shel") at `697e0a929634` and its strix-trellis
  library at `a34516bf91b9`. The stage checks the SHA-256 of both tarballs.
  The compile has no network. It uses the ROCm packages of the llama.cpp
  stage, the target gfx1151 and shel's own pair build options. OpenSSL is
  off. The host code gets the same Debian hardening as llama.cpp. The stage
  checks RELRO, bind-now and an empty RPATH on each file that it ships. It
  ships only `strix-deepseek41-serve` and `strix-tokenize` in `/usr/bin`, with
  their SHA-256 in `/usr/share/darkbloom/shel-files.sha256`. The image
  stage refuses a library that no installed package owns.
- **The GPU memory limit.** The signed command line gets
  `ttm.pages_limit=30720000 kho=off`. The limit is 30,720,000 pages of 4 KiB,
  about 117 GiB of GTT. These are shel's pair settings. The limit is a
  ceiling, not a reservation.

Build pair images with `RETURN_AFTER=never`.

### The models set

[`pair/deepseek41-models.json`](pair/deepseek41-models.json) lists the 150
files of the pair set: 389,329,133,899 bytes (389.33 GB). Both boxes use the
same set. `scripts/pair-models-manifest.py` writes the list from the mirrors'
`SHA256SUMS` and file listings at the revisions that shel pins. It reads no
model file. The list is the directory that shel's `ds41-pair fetch` makes:
the selected files of each mirror, and `vocab/` copies of `aux/vocab/*.bin`.

`build.sh models-set` reads the manifest. It refuses an unsafe path, a
duplicate path and a path that is also a directory. It checks that each file
is a regular file with the listed size, reached without a symbolic link. It
does this for all files before it hashes any file. Then it places each file
in the stage and hashes the staged bytes. Other files in `MODELS_DIR` stay out
of the image. In Node OS the files are in `/usr/share/darkbloom/models/deepseek41/`.

The stage uses no new disk space when it can:

- If `MODELS_DIR` and the build directory are on the same file system device,
  the stage uses hard links. The source files must have mode 0644, because a
  link shares the mode.
- Otherwise the stage uses reflinks, as `cp --reflink` does. Btrfs makes
  reflinks across subvolumes of the same file system.
- A full copy needs `MODELS_ALLOW_COPY=1`. Without it, the step stops before
  it copies.

Before `mkfs.erofs`, the step checks the free space for the image and its
verity tree. The image is not compressed.

### Disk space for the models image

| Part | GB |
| --- | ---: |
| The model files in `MODELS_DIR` | 389.33 |
| The stage (hard links or reflinks) | 0 |
| `models.erofs`: the files, not compressed, plus a small metadata area | 389.33 |
| `models.verity`: 1/127 of the image (SHA-256, 4 KiB blocks) | 3.07 |
| Compression scratch | 0 |
| **Total at the end of `models-set`** | **781.7** |
| A full copy as the stage (`MODELS_ALLOW_COPY=1`) | +389.33 |
| **Total with a full copy** | **1,171.1** |

The root image, its tar file and the Podman storage come on top. A box with
1,012 GB free before the download has about 230 GB left after `models-set`.
It cannot hold the full-copy case. A box with 1.2 TB free has about 418 GB
left, or about 29 GB in the full-copy case. After the image is built and
checked, you can delete the files in `MODELS_DIR`. That gives back 389 GB.

The install path is not ready for a pair models image. `tools/halo-e2e`
refuses a payload file larger than 100 GiB, and it copies each payload file
into the bundle directory. That copy needs another 392 GB.

### Link: what shel's own pair setup needs in the image

This is a list, not a build. Nothing in it is built in this branch. It comes
after Phase 1 reproduces shel's numbers on the factory OS. The paths are in
strix-halo-engine-lab at `697e0a929634`; `ds41-pair` is
`scripts/pair/ds41-pair`.

- **The USB4 stream driver.** shel's link is host USB4 streams through the
  `thunderbolt_stream` module of
  [strix-halo-usb4-driver](https://github.com/hyukudan/strix-halo-usb4-driver)
  at `DRIVER_COMMIT` `4668b95451cddd613c1268a0c85eedf0c7ae2898`
  (`ds41-pair` line 53). The series is a set of patches to `thunderbolt` and
  a new `thunderbolt_stream`, for Linux `7.3-rc5` at
  `72d3fcf802c45d00b300f25b848a93c3a2bd7c7e` (line 54;
  `docs/pair-setup.md` lines 100-102). `ds41-pair driver` (lines 692-724)
  builds `thunderbolt.ko`, `thunderbolt_stream.ko` and `thunderbolt_net.ko`
  only if the running kernel is the series' version (lines 727-785). For any
  other kernel, or with `CONFIG_USB4=y`, it builds a whole patched kernel
  next to the current one (lines 788-834; `docs/pair-setup.md` lines
  113-116). The image uses the vendor kernel `7.2.7+rex-amd64`, so this is the
  route that applies. A `thunderbolt_stream` that the vendor kernel may carry
  is not enough: shel wants the configfs attributes of the pinned series
  (`ds41-pair` lines 636-639). An image build would compile the pinned tree in a
  no-network stage like `shel-build`, from the running kernel's configuration
  plus the driver's `config/usb4-gpu.fragment`, and put that kernel in the
  UKI in place of the vendor kernel.
- **Module signing.** `module.sig_enforce=1` and `lockdown=confidentiality`
  stay. `ds41-pair` warns that Secure Boot refuses unsigned modules (lines
  845-849). Modules for the vendor kernel need a key that the kernel
  trusts: our own module key enrolled as a MOK, with a person at each box.
  A whole kernel from the patched tree can sign its modules with the build's
  own key; our boot key signs that kernel in the UKI, as today. Either way
  this needs a security review before it is built.
- **`thunderbolt_net` absent.** The stream driver needs every ring pair of a
  controller, and `thunderbolt_net` takes one (`docs/pair-setup.md` lines
  118-120). shel's route installs `strix-usb4.conf` with
  `blacklist thunderbolt_net` (`ds41-pair` lines 767-769). `ds41-pair check`
  warns when it is loaded (lines 493-494).
- **The IOMMU.** shel's check fails on `amd_iommu=off` or `iommu=off`, warns
  on `iommu=pt`, and wants each USB4 controller in a translated domain, `DMA`
  or `DMA-FQ` (`ds41-pair` lines 466-484; `docs/pair-setup.md` lines 49-50
  and 92). It reports `iommu_dma_protection` and warns when it is 0. Our
  command line has `iommu.strict=1` and no `amd_iommu=off`. Strict mode gives
  `DMA` domains, so the check should pass. Phase 3 reads it in Node OS.
- **The udev rule.** `70-strix-tbstream.rules` makes `/dev/tbstream*` mode
  0660 for the group that runs the engine (`ds41-pair` lines 764-766 and
  814-816; installed by lines 837-842).
- **The boot service.** `usb4stream-pair.service` (lines 770-775) is a
  oneshot after `systemd-modules-load.service` that runs
  `setup-usb4stream-lab` from the driver repository. It makes two streams per
  cable and writes `/run/usb4stream-layout.json` (line 514). The route also
  installs `usb4stream-describe` (lines 837-842). The whole-kernel route uses
  the driver's `usb4stream-dedicated.conf` and `usb4stream-lab.service`
  instead (lines 826-829). These driver files were not read for this list.
- **`kho=off`** on the command line (lines 456-457 and 652-660). This branch
  has it with the GPU memory limit.
- **Two cables.** `ds41-pair check` expects two cables at Gen3 x2. One cable
  works at about half the bandwidth (lines 495-503).

### Not in this branch

These wait for the security ruling:

- Pairing, the binding between the two boxes, and peer attestation.
- The secondary role.
- Coordinator changes.
- Statement and receipt version 2.

Also not here:

- Everything in "Link" above.
- The shel adapter in `dbnode`. A pair image still runs the llama.cpp engine.
- OOM and unit changes.
- Persistent crash evidence (pstore, decision D14).
- The BIOS check for PCIe tunnelling over USB4 (decision D6).
- The install path for a models image larger than 100 GiB.
