#!/usr/bin/python3
"""Pair image inputs: the pinned shel sources.

Usage:
  pair-image.py check PIN
  pair-image.py fetch PIN DIRECTORY
  pair-image.py stage ROLE PIN SOURCES BUILD
  pair-image.py build-args BUILD_INPUTS SHEL_BUILD_DIRECTORY

PIN is shel-source.json. It names two GitHub source tarballs: shel
(strix-halo-engine-lab) and its strix-trellis library, each by commit, URL,
size and SHA-256. The URL must be GitHub's tarball URL of that commit.

fetch downloads each tarball into DIRECTORY as NAME-COMMIT.tar.gz. It writes a
.part file first and renames it only after the size and SHA-256 match. It never
unpacks the tarball.

stage runs in build.sh prepare. ROLE is empty for a single-box image, or lead
or secondary for a pair image. Empty ROLE stages nothing, and SOURCES must be
empty. For a pair image it checks both tarballs in SOURCES and copies them
into BUILD/shel/ (shel.tar.gz, trellis.tar.gz).

build-args runs in build.sh rootfs. It checks the staged tarballs against the
pin recorded in BUILD_INPUTS and prints the podman build arguments, one per
line.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import urllib.parse
import urllib.request

ROLES = ("lead", "secondary")
SOURCES = ("shel", "trellis")
FIELDS = {"name", "repository", "commit", "url", "bytes", "sha256"}
MAX_TARBALL = 1 << 30
BUILD_ARGS = {"shel": ("SHEL_SOURCE_SHA256", "SHEL_COMMIT"), "trellis": ("TRELLIS_SOURCE_SHA256", "TRELLIS_COMMIT")}


def check_pin(pin):
    if not isinstance(pin, dict) or set(pin) != set(SOURCES):
        raise ValueError("shel-source.json must name exactly shel and trellis")
    for key in SOURCES:
        source = pin[key]
        if not isinstance(source, dict) or set(source) != FIELDS:
            raise ValueError(f"{key}: fields must be exactly {sorted(FIELDS)}")
        repository, commit = source["repository"], source["commit"]
        if not isinstance(repository, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}", repository):
            raise ValueError(f"{key}: invalid repository")
        if source["name"] != repository.split("/")[1]:
            raise ValueError(f"{key}: name must be the repository name")
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise ValueError(f"{key}: commit must be a full lowercase SHA-1")
        if source["url"] != f"https://codeload.github.com/{repository}/tar.gz/{commit}":
            raise ValueError(f"{key}: url must be the GitHub tarball of the commit")
        if type(source["bytes"]) is not int or not 0 < source["bytes"] <= MAX_TARBALL:
            raise ValueError(f"{key}: invalid size")
        if not isinstance(source["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", source["sha256"]):
            raise ValueError(f"{key}: sha256 must be 64 lowercase hex digits")
    return pin


def load_pin(path):
    return check_pin(json.loads(Path(path).read_text()))


def tarball_name(source):
    return f"{source['name']}-{source['commit']}.tar.gz"


def read_checked(path, source, output=None):
    """Stream a regular file, opened without following a link, and check it
    against its pin. With OUTPUT, the same bytes are written there."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{path}: not a regular file")
        if info.st_size != source["bytes"]:
            raise ValueError(f"{path}: size {info.st_size} differs from the pinned {source['bytes']}")
        digest, length = hashlib.sha256(), 0
        for block in iter(lambda: handle.read(1 << 20), b""):
            length += len(block)
            if length > source["bytes"]:
                raise ValueError(f"{path}: grew while reading")
            digest.update(block)
            if output is not None:
                output.write(block)
    if length != source["bytes"] or digest.hexdigest() != source["sha256"]:
        raise ValueError(f"{path}: SHA-256 or size differs from shel-source.json")


def copy_checked(path, target, source):
    output = open(target, "xb")
    try:
        with output:
            read_checked(path, source, output)
        os.chmod(target, 0o644)
    except BaseException:
        Path(target).unlink(missing_ok=True)
        raise


def fetch(pin, directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for key in SOURCES:
        source = pin[key]
        target = directory / tarball_name(source)
        if target.exists():
            read_checked(target, source)
            print(f"present {target}")
            continue
        part = target.with_name(target.name + ".part")
        request = urllib.request.Request(source["url"], headers={"User-Agent": "darkbloom-nodeos-build"})
        try:
            with urllib.request.urlopen(request, timeout=60) as response, open(part, "wb") as output:
                if urllib.parse.urlsplit(response.geturl()).scheme != "https":
                    raise ValueError(f"{key}: download left HTTPS")
                length = 0
                for block in iter(lambda: response.read(1 << 20), b""):
                    length += len(block)
                    if length > source["bytes"]:
                        raise ValueError(f"{key}: download is larger than the pinned size")
                    output.write(block)
            read_checked(part, source)
        except BaseException:
            part.unlink(missing_ok=True)
            raise
        os.replace(part, target)
        print(f"fetched {target}")


def stage(role, pin_path, sources, build):
    build = Path(build)
    shel_dir = build / "shel"
    if role == "":
        if sources:
            raise ValueError("SHEL_SOURCES needs PAIR_ROLE")
        return
    if role not in ROLES:
        raise ValueError("PAIR_ROLE must be lead, secondary or unset")
    if not sources:
        raise ValueError("a pair image needs SHEL_SOURCES: the directory with the tarballs named in shel-source.json")
    pin = load_pin(pin_path)
    shel_dir.mkdir(parents=True, exist_ok=True)
    for key in SOURCES:
        source = pin[key]
        copy_checked(Path(sources) / tarball_name(source), shel_dir / f"{key}.tar.gz", source)


def build_args(inputs_path, shel_dir):
    inputs = json.loads(Path(inputs_path).read_text())
    if inputs.get("pair_role") not in ROLES:
        raise ValueError("build inputs are not a pair image")
    pin = check_pin(inputs.get("shel_source"))
    args = ["PAIR_IMAGE=1"]
    for key in SOURCES:
        read_checked(Path(shel_dir) / f"{key}.tar.gz", pin[key])
        digest_arg, commit_arg = BUILD_ARGS[key]
        args += [f"{digest_arg}={pin[key]['sha256']}", f"{commit_arg}={pin[key]['commit']}"]
    return [part for arg in args for part in ("--build-arg", arg)]


def main(argv):
    try:
        if len(argv) == 3 and argv[1] == "check":
            load_pin(argv[2])
        elif len(argv) == 4 and argv[1] == "fetch":
            fetch(load_pin(argv[2]), argv[3])
        elif len(argv) == 6 and argv[1] == "stage":
            stage(*argv[2:])
        elif len(argv) == 4 and argv[1] == "build-args":
            print("\n".join(build_args(argv[2], argv[3])))
        else:
            raise SystemExit(__doc__.split("\n\n")[1])
    except (OSError, ValueError, KeyError) as error:
        raise SystemExit(f"pair-image: {error}")


if __name__ == "__main__":
    main(sys.argv)
