#!/usr/bin/python3
"""Stage the optional booth display kiosk into the image build context.

Usage: stage-display.py ASSETS_DIR PROFILE_DIR GENERATED_ROOT RECORD_JSON MANIFEST_OUT KIOSK_DIR

build.sh runs this only when DARKBLOOM_DISPLAY_ASSETS is set. Without it, the
image gets none of these files.

- ASSETS_DIR is the administrator's private page directory. It must hold
  index.html at its top level and only regular files and directories. It is
  copied to GENERATED_ROOT/usr/share/darkbloom/display/.
- GENERATED_ROOT/usr/share/darkbloom/display-assets.sha256 lists every copied
  file, sorted by path. Its SHA-256 is the kiosk digest that dbnode attests and
  the release pins. MANIFEST_OUT receives the same bytes for dbrelease, and
  RECORD_JSON the same rows for build-inputs.json. Hashes are taken from the
  bytes written, never from a second read of the source.
- The kiosk unit, tmpfiles entry and udev rule under PROFILE_DIR/display/etc/
  are copied into GENERATED_ROOT/etc/.
- PROFILE_DIR/display/grants.allow and scripts/kiosk-root.py are copied to
  KIOSK_DIR, the input of the Containerfile's kiosk-root stage, which builds
  the kiosk root tree from the packages that grants.allow lists.
- A dbnode.service drop-in turns on the feed: it repeats the reviewed
  ExecStart from PROFILE_DIR/rootfs with -display-dir, -display-unit and
  -display-stderr appended (dbnode reports the kiosk unit's state and the
  tail of its stderr file, read-only, in its telemetry), and grants write
  access to the feed directory only.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

IMAGE_DIR = "/usr/share/darkbloom/display"
FEED_DIR = "/run/darkbloom/display"
KIOSK_UNIT = "dbnode-display.service"
# The kiosk unit's StandardError= file (display/etc/systemd/system/dbnode-display.service).
KIOSK_STDERR = "/run/darkbloom/display-diag/kiosk.err"
DROP_IN = "etc/systemd/system/dbnode.service.d/30-display.conf"
KIOSK_INPUTS = {"grants.allow": "display/grants.allow", "kiosk-root.py": "scripts/kiosk-root.py"}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
MAX_FILES = 512
MAX_BYTES = 64 * 1024 * 1024


def read_regular(dir_fd, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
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


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o644)


def stage_assets(source, generated):
    share = generated / "usr/share/darkbloom"
    share.mkdir(parents=True, exist_ok=True)
    out = share / "display"
    root = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        out.mkdir()
        out.chmod(0o755)
        rows = []
        walk(root, Path(), out, rows, 0)
    finally:
        os.close(root)
    if not any(row["path"] == "index.html" for row in rows):
        raise SystemExit("Display assets need index.html at the top level")
    rows.sort(key=lambda row: row["path"])
    manifest = "".join(f"{row['sha256']}  {IMAGE_DIR}/{row['path']}\n" for row in rows).encode()
    write(share / "display-assets.sha256", manifest)
    return rows, manifest


def exec_start(unit_text):
    """The reviewed ExecStart= of dbnode.service, continuation lines kept."""
    lines = unit_text.splitlines()
    start = [i for i, line in enumerate(lines) if line.startswith("ExecStart=")]
    if len(start) != 1:
        raise SystemExit("dbnode.service must have exactly one ExecStart=")
    end = start[0]
    while lines[end].endswith("\\"):
        end += 1
    return lines[start[0]:end + 1]


def stage_units(profile, generated):
    display = profile / "display"
    for source in sorted(p for p in (display / "etc").rglob("*") if p.is_file()):
        write(generated / source.relative_to(display), source.read_bytes())
    command = exec_start((profile / "rootfs/etc/systemd/system/dbnode.service").read_text())
    command[-1] += " \\"
    text = "\n".join([
        "# Kiosk images only: generated by stage-display.py from the reviewed dbnode.service.",
        "[Service]",
        "ExecStart=",
        *command,
        f"  -display-dir {FEED_DIR} -display-unit {KIOSK_UNIT} -display-stderr {KIOSK_STDERR}",
        f"ReadWritePaths={FEED_DIR}",
        "",
    ])
    write(generated / DROP_IN, text.encode())


def stage_kiosk_inputs(profile, kiosk):
    kiosk.mkdir(parents=True, exist_ok=True)
    for name, relative in KIOSK_INPUTS.items():
        write(kiosk / name, (profile / relative).read_bytes())


def main(argv):
    if len(argv) != 7:
        raise SystemExit(__doc__)
    source, profile, generated, record, manifest_out, kiosk = (Path(a) for a in argv[1:])
    rows, manifest = stage_assets(source, generated)
    stage_units(profile, generated)
    stage_kiosk_inputs(profile, kiosk)
    manifest_out.write_bytes(manifest)
    record.write_text(json.dumps(dict(manifest_sha256=hashlib.sha256(manifest).hexdigest(), files=rows),
                                 sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main(sys.argv)
