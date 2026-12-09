#!/usr/bin/python3
r"""Write the Debian package locks of the text image's Containerfile stages.

Usage: lock-packages.py --base-root DIR --vendor-source FILE... --vendor-keyring FILE...
                        --rocm VERSION --therock VERSION --microcode VERSION OUT_DIR

The locks are packages/<stage>.lock (scripts/apt-lock.sh reads them). Each
one is the resolved install of its stage: apt-get resolves the stage's
install commands, step by step as the stage runs them, against the dpkg
status of the pinned base image, and the lock lists every package that is
then installed, with its version. A stage with build variants (the root's
Wi-Fi mode and time sync) gets the union of its variants; the run fails if
two variants need different versions of one package.

--base-root is the unpacked base image that the Containerfile's BASE digest
names: its dpkg status, Debian sources, Debian keyring and apt.conf.d. Each
lock's "# Base:" line records that reference.
--vendor-source and --vendor-keyring name the vendor feed's .sources files
and keyrings: the files that build.sh prepare copies from the Halo host into
build/apt and build/keyrings. The versions are the host's AMD ROCm SDK,
TheRock and microcode packages, as prepare reads them. apt runs as the
calling user in a private directory and only reads package indices
(apt-get update, apt-get --simulate install); it installs nothing.

On the Halo, from the repository root:

    base=$(sed -n 's/^ARG BASE=//p' nodeos/text/Containerfile)
    mkdir base-root && podman create --name lock-base "$base" /bin/true
    podman export lock-base | tar -x -C base-root && podman rm lock-base
    python3 -I nodeos/text/scripts/lock-packages.py --base-root base-root \
      --vendor-source /etc/apt/sources.list.d/ryai.sources \
      --vendor-source /etc/apt/sources.list.d/ryai-security.sources \
      --vendor-keyring /usr/share/keyrings/ryai-archive-keyring.gpg \
      --rocm "$(dpkg-query -W -f='${Version}' amdrocm-core-sdk10.0-gfx1151)" \
      --therock "$(dpkg-query -W -f='${Version}' therock-gfx1151)" \
      --microcode "$(dpkg-query -W -f='${Version}' amd64-microcode)" nodeos/text/packages
"""
import argparse
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import sys
import tempfile

SYSTEMD = "257.13-1~deb13u1"
ROCM = ("therock-gfx1151={therock}", "amdrocm-core-sdk10.0-gfx1151={rocm}")

# Each stage's install steps, in Containerfile order: (uses the vendor feed,
# packages). "{name}" fields are filled from the arguments. A variant adds
# its packages to the stage's last step.
STAGES = {
    # Containerfile.builder: the image tools.
    "tools": dict(steps=[(False, ["erofs-utils", "cryptsetup-bin", "busybox-static", "kmod", "cpio", "gzip",
                                  "xz-utils", "zstd", "systemd-ukify", "systemd-boot-efi", "python3-pefile",
                                  "python3-zstandard"])]),
    # kiosk-root: python3 for kiosk-root.py, then the tools it installs
    # (scripts/kiosk-root.py tool_versions) before it unpacks the tree.
    "kiosk-root": dict(steps=[(False, ["ca-certificates", "python3"]),
                              (True, ["fontconfig={fontconfig}", "libcap2-bin"])]),
    "llama-build": dict(steps=[(False, ["ca-certificates"]),
                               (True, ["cmake", "ninja-build", "g++", "dpkg-dev", *ROCM])]),
    "rootfs": dict(
        steps=[(False, ["ca-certificates"]),
               (True, [*(f"{name}={SYSTEMD}" for name in ("systemd", "systemd-sysv", "libsystemd-shared",
                                                           "libsystemd0", "udev", "libudev1")),
                       "kmod", "dbus", "network-manager", "wpasupplicant", "wireless-regdb",
                       "iproute2", "nftables", "ca-certificates", "tpm-udev", "cryptsetup-bin", "curl", *ROCM,
                       "firmware-amd-graphics", "firmware-mediatek", "firmware-realtek",
                       "amd64-microcode={microcode}", "python3-minimal"])],
        variants={"embedded": [],
                  "tpm-sealed": ["tpm2-tools", "python3-cryptography", "mount", "util-linux"],
                  "time-sync": ["chrony"]}),
}
INST = re.compile(r"^Inst (\S+) (?:\[\S+\] )?\((\S+) ", re.M)


def die(message):
    raise SystemExit(f"lock-packages: {message}")


def dpkg_status(path):
    """Installed packages of a dpkg status file: {name: version}."""
    installed = {}
    for stanza in path.read_text().split("\n\n"):
        fields = dict(re.findall(r"^([A-Za-z-]+): (.*)$", stanza, re.M))
        if fields.get("Status", "").endswith(" installed"):
            installed[fields["Package"]] = fields["Version"]
    if not installed:
        die(f"no installed package in {path}")
    return installed


def signed_by(text, keyrings):
    """Point each Signed-By path at the copy in the private keyring directory."""
    def move(match):
        name = Path(match.group(1)).name
        if not (keyrings / name).is_file():
            die(f"keyring {name} is not in the keyring directories")
        return f"Signed-By: {keyrings / name}"
    return re.sub(r"^Signed-By: (/\S+)$", move, text, flags=re.M)


class Apt:
    """apt-get over one set of sources, in a private directory, as this user."""

    def __init__(self, root, base, sources):
        self.root = root
        for sub in ("etc/apt/sources.list.d", "etc/apt/preferences.d", "var/lib/apt/lists/partial",
                    "var/cache/apt/archives/partial", "var/lib/dpkg", "keyrings"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        shutil.copytree(base / "etc/apt/apt.conf.d", root / "etc/apt/apt.conf.d", dirs_exist_ok=True)
        shutil.copy(base / "var/lib/dpkg/status", root / "var/lib/dpkg/status")
        for keyrings, files in sources:
            for key in keyrings:
                shutil.copy(key, root / "keyrings" / key.name)
        for keyrings, files in sources:
            for source in files:
                (root / "etc/apt/sources.list.d" / source.name).write_text(
                    signed_by(source.read_text(), root / "keyrings"))
        user = pwd.getpwuid(os.getuid()).pw_name
        (root / "apt.conf").write_text(
            f'Dir "{root}/";\nDir::State::status "{root}/var/lib/dpkg/status";\n'
            f'APT::Architecture "amd64";\nAPT::Architectures {{ "amd64"; }};\n'
            f'APT::Sandbox::User "{user}";\nDebug::NoLocking "true";\nAPT::Solver "internal";\n'
            'Acquire::Languages "none";\n')
        self.run("update", "-q")

    def run(self, *argv):
        env = dict(os.environ, APT_CONFIG=str(self.root / "apt.conf"), LC_ALL="C")
        done = subprocess.run(["apt-get", *argv], env=env, capture_output=True, text=True)
        if done.returncode:
            die(f"apt-get {' '.join(argv)} failed:\n{done.stdout}{done.stderr}")
        return done.stdout

    def resolve(self, packages):
        """The packages that apt-get install would install or upgrade: {name: version}."""
        out = self.run("--simulate", "--no-install-recommends", "install", *packages)
        if re.search(r"^Remv ", out, re.M):
            die(f"installing {' '.join(packages)} would remove packages:\n{out}")
        return dict(INST.findall(out))


def resolve_stage(spec, base, apts, fields):
    """Installed packages after the stage's steps, for each variant: {variant: {name: version}}."""
    results = {}
    for variant, extra in (spec.get("variants") or {"": []}).items():
        installed = dict(base)
        steps = [list(packages) for _, packages in spec["steps"]]
        steps[-1] += extra
        for (vendor, _), packages in zip(spec["steps"], steps):
            # The earlier steps' packages stay at the versions they got.
            held = [f"{name}={version}" for name, version in installed.items() if name not in base or base[name] != version]
            wanted = [p.format(**fields) for p in packages]
            installed.update(apts[vendor].resolve(wanted + held))
        results[variant] = installed
    return results


def union(results):
    lock = {}
    for variant, installed in results.items():
        for name, version in installed.items():
            if lock.setdefault(name, version) != version:
                die(f"variants need two versions of {name}: {lock[name]} and {version}")
    return lock


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--base-root", type=Path, required=True)
    parser.add_argument("--vendor-source", type=Path, action="append", required=True)
    parser.add_argument("--vendor-keyring", type=Path, action="append", required=True)
    for name in ("rocm", "therock", "microcode"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("out", type=Path)
    args = parser.parse_args(argv)
    text = Path(__file__).resolve().parents[1]
    grants = (text / "display/grants.allow").read_text()
    base_image = re.search(r"^ARG BASE=(\S+)$", (text / "Containerfile").read_text(), re.M).group(1)
    fields = dict(rocm=args.rocm, therock=args.therock, microcode=args.microcode,
                  fontconfig=re.search(r"^package fontconfig-config (\S+)$", grants, re.M).group(1))
    base = dpkg_status(args.base_root / "var/lib/dpkg/status")
    debian = ([k for k in (args.base_root / "usr/share/keyrings").iterdir() if k.is_file()],
              sorted((args.base_root / "etc/apt/sources.list.d").glob("*.sources")))
    vendor = (args.vendor_keyring, args.vendor_source)
    if not debian[1]:
        die("the base image has no .sources file")
    with tempfile.TemporaryDirectory() as work:
        apts = {False: Apt(Path(work) / "debian", args.base_root, [debian]),
                True: Apt(Path(work) / "vendor", args.base_root, [debian, vendor])}
        locks = {stage: union(resolve_stage(spec, base, apts, fields)) for stage, spec in STAGES.items()}
    args.out.mkdir(parents=True, exist_ok=True)
    for stage, lock in locks.items():
        lines = [f"{name}={version}" for name, version in sorted(lock.items())]
        (args.out / f"{stage}.lock").write_text(
            "# Generated by scripts/lock-packages.py; review changes like code.\n"
            f"# Base: {base_image}\n" + "\n".join(lines) + "\n")
        print(f"{stage}: {len(lines)} packages")


if __name__ == "__main__":
    main(sys.argv[1:])
