#!/usr/bin/python3
"""Record the staged package locks in build-inputs.json, and verify them.

Usage: package-locks.py record BUILD_INPUTS LOCK_DIR CONTAINERFILE ROCM THEROCK MICROCODE SYSTEMD
       package-locks.py verify BUILD_INPUTS LOCK_DIR

record (build.sh prepare) reads the image stages' locks in LOCK_DIR
(rootfs, llama-build, kiosk-root; scripts/apt-lock.sh's format) and fails
unless the root and llama-build locks pin the AMD ROCm SDK, TheRock and
microcode packages at the host's versions and systemd at the patched
version. It adds two keys to BUILD_INPUTS: "base_image", the Containerfile's
BASE reference with its digest, and "apt_packages", each stage's lock
SHA-256 and its packages with their versions. verify (build.sh rootfs) fails
unless the staged locks still have the recorded SHA-256.
"""
import hashlib
import json
from pathlib import Path
import re
import sys

STAGES = ("rootfs", "llama-build", "kiosk-root")
LINE = re.compile(r"[a-z0-9][a-z0-9+.-]*=[A-Za-z0-9.+~:-]+")
BASE = re.compile(r"^ARG BASE=(\S+@sha256:[0-9a-f]{64})$", re.M)


def read_lock(path):
    lines = [l for l in path.read_text().splitlines() if not l.startswith("#")]
    if not lines or any(not LINE.fullmatch(l) for l in lines):
        raise SystemExit(f"{path}: empty or malformed lock")
    names = [l.split("=", 1)[0] for l in lines]
    if names != sorted(set(names)):
        raise SystemExit(f"{path}: not sorted by unique name")
    return dict(l.split("=", 1) for l in lines)


def record(build_inputs, lock_dir, containerfile, rocm, therock, microcode, systemd):
    match = BASE.search(Path(containerfile).read_text())
    if not match:
        raise SystemExit("The Containerfile's BASE must name a digest")
    locks = {stage: read_lock(Path(lock_dir) / f"{stage}.lock") for stage in STAGES}
    host = {"amdrocm-core-sdk10.0-gfx1151": rocm, "therock-gfx1151": therock}
    for stage, wanted in (("llama-build", host),
                          ("rootfs", dict(host, **{"amd64-microcode": microcode, "systemd": systemd}))):
        for name, version in wanted.items():
            if locks[stage].get(name) != version:
                raise SystemExit(f"packages/{stage}.lock pins {name} {locks[stage].get(name)}, the build needs {version}")
    inputs = json.loads(Path(build_inputs).read_text())
    inputs["base_image"] = match.group(1)
    inputs["apt_packages"] = {
        stage: dict(lock_sha256=hashlib.sha256((Path(lock_dir) / f"{stage}.lock").read_bytes()).hexdigest(),
                    packages=locks[stage])
        for stage in STAGES}
    Path(build_inputs).write_text(json.dumps(inputs, indent=2) + "\n")


def verify(build_inputs, lock_dir):
    recorded = json.loads(Path(build_inputs).read_text()).get("apt_packages")
    if not recorded or set(recorded) != set(STAGES):
        raise SystemExit("build-inputs.json has no package locks; run prepare")
    for stage in STAGES:
        if hashlib.sha256((Path(lock_dir) / f"{stage}.lock").read_bytes()).hexdigest() != recorded[stage]["lock_sha256"]:
            raise SystemExit(f"Staged {stage}.lock changed after prepare")


if __name__ == "__main__":
    commands = {"record": (record, 7), "verify": (verify, 2)}
    command, count = commands.get(sys.argv[1] if len(sys.argv) > 1 else "", (None, -1))
    if command is None or len(sys.argv) - 2 != count:
        raise SystemExit(__doc__.split("\n\n", 1)[1].split("\n\n", 1)[0])
    command(*sys.argv[2:])
