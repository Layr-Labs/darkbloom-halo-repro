#!/usr/bin/python3
"""Check the llama.cpp source tarball against llama-source.json.

Usage: check-llama-source.py PIN TARBALL

The tarball's SHA-256 must equal the pin's "sha256". Only then is the tarball
opened: its pax global header comment, the commit that `git archive` (and
GitHub's tag archives) records, must equal the pin's "commit", so the commit
and build number that the build stamps into llama-server name the source that
it compiles. Prints the commit.
"""
import hashlib
import json
import re
import sys
import tarfile


def check(pin_path, tarball):
    with open(pin_path) as source:
        pin = json.load(source)
    if not re.fullmatch(r"[0-9a-f]{40}", pin.get("commit", "")) or not re.fullmatch(r"[0-9a-f]{64}", pin.get("sha256", "")):
        raise SystemExit("llama-source.json needs a 40-hex commit and a 64-hex sha256")
    digest = hashlib.sha256()
    with open(tarball, "rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    if digest.hexdigest() != pin["sha256"]:
        raise SystemExit("llama.cpp source differs from llama-source.json")
    with tarfile.open(tarball, "r:gz") as archive:
        archive.next()
        commit = archive.pax_headers.get("comment", "")
    if commit != pin["commit"]:
        raise SystemExit(f"llama.cpp source records commit {commit or '(none)'}, llama-source.json pins {pin['commit']}")
    return commit


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__.split("\n\n", 1)[1].split("\n", 1)[0])
    print(check(*sys.argv[1:]))
