#!/usr/bin/python3
"""Check the multi-token prediction (MTP) draft model against draft-model.json.

Usage: check-draft-model.py PIN TARGET_MODEL_SHA256 DRAFT_GGUF

The draft model is the MTP layer that llama-server loads with
--spec-draft-model (engine-contract.json). It belongs to one target model, so
the pin names the target's SHA-256 and the image must be built with that
model. The file's size must equal the pin's "bytes" (checked first, so a
truncated download fails fast), then its SHA-256 the pin's "sha256" (the
Hugging Face LFS object id of the pinned revision). Prints the SHA-256.
"""
import hashlib
import json
import os
import re
import sys


def check(pin_path, target_sha256, draft):
    with open(pin_path) as source:
        pin = json.load(source)
    for key in ("sha256", "target_model_sha256"):
        if not re.fullmatch(r"[0-9a-f]{64}", pin.get(key, "")):
            raise SystemExit(f"draft-model.json needs a 64-hex {key}")
    if not isinstance(pin.get("bytes"), int) or pin["bytes"] <= 0:
        raise SystemExit("draft-model.json needs a positive byte count")
    if target_sha256.lower() != pin["target_model_sha256"]:
        raise SystemExit(f"the draft model is pinned for target model {pin['target_model_sha256']}, not {target_sha256}")
    size = os.stat(draft).st_size
    if size != pin["bytes"]:
        raise SystemExit(f"draft model is {size} bytes, draft-model.json pins {pin['bytes']}")
    digest = hashlib.sha256()
    with open(draft, "rb") as source:
        if source.read(4) != b"GGUF":
            raise SystemExit("draft model is not a GGUF file")
        source.seek(0)
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    if digest.hexdigest() != pin["sha256"]:
        raise SystemExit("draft model differs from draft-model.json")
    return pin["sha256"]


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit(__doc__.split("\n\n", 1)[1].split("\n", 1)[0])
    print(check(*sys.argv[1:]))
