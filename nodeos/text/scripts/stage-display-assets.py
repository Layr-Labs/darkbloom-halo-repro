#!/usr/bin/python3
"""Stage the optional, private GridLive display page into the image context.

Usage: stage-display-assets.py SOURCE_DIR SHARE_DIR RECORD_JSON

SOURCE_DIR is the administrator's private asset directory. It must hold
index.html at its top level and only regular files and directories. The page
is copied to SHARE_DIR/display/ (in the image: /usr/share/darkbloom/display/).
SHARE_DIR/display-assets.sha256 lists every copied file for the image-time
check. RECORD_JSON receives the same rows for build-inputs.json. The hash is
taken from the bytes written, never from a second read of the source.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

IMAGE_DIR = "/usr/share/darkbloom/display"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
MAX_FILES = 512
MAX_BYTES = 64 * 1024 * 1024


def read_regular(dir_fd, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SystemExit(f"Display asset is not a regular file: {name}")
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
    finally:
        os.close(fd)


def walk(dir_fd, relative, out, rows, total):
    for name in sorted(os.listdir(dir_fd)):
        if not NAME.fullmatch(name):
            raise SystemExit(f"Display asset name is not allowed: {relative / name}")
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        path = relative / name
        if stat.S_ISDIR(info.st_mode):
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
            try:
                (out / path).mkdir()
                (out / path).chmod(0o755)
                total = walk(child, path, out, rows, total)
            finally:
                os.close(child)
        elif stat.S_ISREG(info.st_mode):
            data = read_regular(dir_fd, name)
            total += len(data)
            if len(rows) >= MAX_FILES or total > MAX_BYTES:
                raise SystemExit("Display assets exceed the file count or size bound")
            target = out / path
            target.write_bytes(data)
            target.chmod(0o644)
            rows.append(dict(path=path.as_posix(), bytes=len(data), sha256=hashlib.sha256(data).hexdigest()))
        else:
            raise SystemExit(f"Display asset is not a regular file or directory: {path}")
    return total


def main(argv):
    if len(argv) != 4:
        raise SystemExit(__doc__)
    source, share, record = (Path(a) for a in argv[1:])
    root = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        out = share / "display"
        out.mkdir()
        out.chmod(0o755)
        rows = []
        walk(root, Path(), out, rows, 0)
    finally:
        os.close(root)
    if not any(row["path"] == "index.html" for row in rows):
        raise SystemExit("Display assets need index.html at the top level")
    manifest = "".join(f"{row['sha256']}  {IMAGE_DIR}/{row['path']}\n" for row in rows)
    (share / "display-assets.sha256").write_text(manifest)
    Path(record).write_text(json.dumps(rows, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main(sys.argv)
