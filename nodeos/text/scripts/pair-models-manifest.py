#!/usr/bin/python3
"""Write the models-image manifest of the DeepSeek V4.1 Flash pair set.

Usage: pair-models-manifest.py METADATA_DIR OUTPUT

The file set is the model directory that shel's `ds41-pair fetch` makes
(strix-halo-engine-lab 697e0a929634, scripts/pair/ds41-pair and
scripts/bench/lib/fetch_models.py, recipe('deepseek', 'default')):

  - from each mirror at its pinned revision, the SHA256SUMS entries that match
    the recipe's patterns or LICENSE* or README* (fnmatch, as shel does);
  - vocab/NAME for every aux/vocab/NAME.bin, a copy that ds41-pair makes.

METADATA_DIR holds, for each mirror REPO, the mirror's SHA256SUMS as
REPO.SHA256SUMS and its Hugging Face tree listing
(api/models/hyukudan/REPO/tree/REVISION?recursive=1) as REPO.tree.json. Both
are metadata; no model file is read. Sizes come from the tree listing. Where
the listing gives a Git LFS object ID, it must equal the SHA256SUMS digest.
A path that two mirrors both provide must have the same digest and size.
"""
import fnmatch
import json
from pathlib import Path, PurePosixPath
import re
import sys

SHEL_COMMIT = "697e0a929634790e4cc636390839a8e5ca6b6b88"
# fetch_models.REVISION and recipe('deepseek', 'default') at SHEL_COMMIT.
RECIPE = (
    ("deepseek-v4.1-flash-gguf-mirror", "311b7b64963b8eaa38ef18800c62e8046fd44faf",
     ("DeepSeek-V4.1-Flash-1017-Q2.gguf", "DeepSeek-V4.1-Flash-1017-DSpark-MXFP4.gguf")),
    ("DeepSeek-V4.1-Flash-1017-strix-dense-U6", "289359b3992d3f7838c5c7cbde9390efa09fd870",
     ("c-u6.gguf", "c-u6.json", "aux/vocab/*.bin", "aux/draft-keep-stats.jsonl")),
    ("DeepSeek-V4.1-Flash-1017-strix-trellis-EXL3", "1cb035dd585e0b6d8b9838f6ebeee1d90c611745",
     ("ours-K4/*", "ours-K5/*", "mixB.txt")),
)
ALWAYS = ("LICENSE*", "README*")
NAME = "deepseek41"


def read_sums(path):
    entries = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})\s+\*?(.+)", line.strip())
        if not match:
            continue
        name = match[2]
        pure = PurePosixPath(name)
        if pure.is_absolute() or ".." in pure.parts or "\\" in name:
            raise ValueError(f"unsafe path in {path}: {name}")
        entries[name] = match[1]
    return entries


def read_tree(path):
    sizes = {}
    for entry in json.loads(Path(path).read_text()):
        if entry.get("type") == "file":
            sizes[entry["path"]] = (entry["size"], (entry.get("lfs") or {}).get("oid"))
    return sizes


def build(metadata):
    metadata = Path(metadata)
    files, provenance = {}, {"shel_commit": SHEL_COMMIT, "mirrors": {}}

    def add(path, digest, size):
        if path in files and files[path] != {"path": path, "bytes": size, "sha256": digest}:
            raise ValueError(f"{path}: two mirrors give different files")
        files[path] = {"path": path, "bytes": size, "sha256": digest}

    for repo, revision, patterns in RECIPE:
        sums = read_sums(metadata / f"{repo}.SHA256SUMS")
        tree = read_tree(metadata / f"{repo}.tree.json")
        for pattern in patterns:
            if not any(fnmatch.fnmatch(name, pattern) for name in sums):
                raise ValueError(f"{repo}: no file for {pattern}")
        provenance["mirrors"][f"hyukudan/{repo}"] = revision
        for name in sorted(sums):
            if not any(fnmatch.fnmatch(name, pattern) for pattern in patterns + ALWAYS):
                continue
            if name not in tree:
                raise ValueError(f"{repo}: {name} is not in the tree listing")
            size, oid = tree[name]
            if oid is not None and oid != sums[name]:
                raise ValueError(f"{repo}: {name} LFS object differs from SHA256SUMS")
            add(name, sums[name], size)
            if name.startswith("aux/vocab/") and name.count("/") == 2 and name.endswith(".bin"):
                add("vocab/" + name.split("/")[2], sums[name], size)
    return {"v": 1, "name": NAME, "provenance": provenance,
            "files": [files[path] for path in sorted(files)]}


def main(argv):
    if len(argv) != 3:
        raise SystemExit(__doc__.split("\n\n")[1])
    try:
        manifest = build(argv[1])
    except (OSError, ValueError, KeyError) as error:
        raise SystemExit(f"pair-models-manifest: {error}")
    Path(argv[2]).write_text(json.dumps(manifest, indent=1) + "\n")
    total = sum(row["bytes"] for row in manifest["files"])
    print(f"{len(manifest['files'])} files, {total} bytes")


if __name__ == "__main__":
    main(sys.argv)
