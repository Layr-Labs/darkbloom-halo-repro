#!/usr/bin/python3
"""Stage the optional booth display kiosk into the image build context.

Usage: stage-display.py ASSETS_DIR PROFILE_DIR GENERATED_ROOT RECORD_JSON MANIFEST_OUT KIOSK_DIR PROOF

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
- The kiosk and reconcile units, tmpfiles entry and udev rule under PROFILE_DIR/display/etc/
  are copied into GENERATED_ROOT/etc/.
- PROFILE_DIR/display/grants.allow and scripts/kiosk-root.py are copied to
  KIOSK_DIR, the input of the Containerfile's kiosk-root stage, which builds
  the kiosk root tree from the packages that grants.allow lists.
- A dbnode.service drop-in turns on the feed: it repeats the reviewed
  ExecStart from PROFILE_DIR/rootfs with -display-dir, -display-unit and
  -display-stderr appended (dbnode reports the kiosk unit's state and the
  tail of its stderr file, read-only, in its telemetry), and grants write
  access to the feed directory only. It also sets the kiosk's text engine
  restart budget (-engine-recycle-jobs, -engine-recycle-age) from
  PROFILE_DIR/engine-contract.json "budget"."kiosk", the only copy of those
  values; images without the kiosk keep the agent's default of a new engine
  process for every job.
- PROOF is 1 for a display proof image (DARKBLOOM_DISPLAY_PROOF=1), else 0.
  Only then are the files under PROFILE_DIR/display/proof/etc/ (the screen
  capture unit, its timer, the kiosk drop-in and the tmpfiles entry) copied
  into GENERATED_ROOT/etc/, the drop-in also passes -display-proof, and the
  manifest ends with one `sha256  /etc/...` line per proof file. So a proof
  image's attested display digest differs from every plain kiosk image's, and
  a release pins one kind or the other, never both.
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
# The kiosk unit template; dbnode reports the display card's instance.
KIOSK_UNIT = "dbnode-display@.service"
# The kiosk unit's StandardError= file (display/etc/systemd/system/dbnode-display@.service).
KIOSK_STDERR = "/run/darkbloom/display-diag/kiosk.err"
# The capture unit's StandardOutput= file (display/proof/etc/systemd/system/dbnode-display-proof@.service).
PROOF_FRAME = "/run/darkbloom/display-proof/frame.png"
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
    return rows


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


def stage_units(profile, generated, proof):
    """Copies the kiosk files (and the proof files) into generated/etc. Returns
    the proof files as manifest rows (image path, SHA-256 of the bytes written)."""
    display = profile / "display"
    for source in sorted(p for p in (display / "etc").rglob("*") if p.is_file()):
        write(generated / source.relative_to(display), source.read_bytes())
    proof_rows = []
    if proof:
        base = display / "proof"
        for source in sorted(p for p in (base / "etc").rglob("*") if p.is_file()):
            data = source.read_bytes()
            write(generated / source.relative_to(base), data)
            proof_rows.append(dict(path="/" + source.relative_to(base).as_posix(), sha256=hashlib.sha256(data).hexdigest()))
    command = exec_start((profile / "rootfs/etc/systemd/system/dbnode.service").read_text())
    command[-1] += " \\"
    flags = f"  -display-dir {FEED_DIR} -display-unit {KIOSK_UNIT} -display-stderr {KIOSK_STDERR}"
    if proof:
        flags += f" -display-proof {PROOF_FRAME}"
    budget = json.loads((profile / "engine-contract.json").read_text())["budget"]["kiosk"]
    if not (isinstance(budget["jobs"], int) and 1 <= budget["jobs"] <= 64 and re.fullmatch(r"[1-9][0-9]?m", budget["age"])):
        raise SystemExit("engine-contract.json: the kiosk budget is invalid")
    flags += f" -engine-recycle-jobs {budget['jobs']} -engine-recycle-age {budget['age']}"
    text = "\n".join([
        "# Kiosk images only: generated by stage-display.py from the reviewed dbnode.service.",
        "[Service]",
        "ExecStart=",
        *command,
        flags,
        f"ReadWritePaths={FEED_DIR}",
        "",
    ])
    write(generated / DROP_IN, text.encode())
    return proof_rows


def stage_kiosk_inputs(profile, kiosk):
    kiosk.mkdir(parents=True, exist_ok=True)
    for name, relative in KIOSK_INPUTS.items():
        write(kiosk / name, (profile / relative).read_bytes())


def main(argv):
    if len(argv) != 8 or argv[7] not in ("0", "1"):
        raise SystemExit(__doc__)
    source, profile, generated, record, manifest_out, kiosk = (Path(a) for a in argv[1:7])
    proof = argv[7] == "1"
    rows = stage_assets(source, generated)
    proof_rows = stage_units(profile, generated, proof)
    stage_kiosk_inputs(profile, kiosk)
    manifest = "".join([*(f"{r['sha256']}  {IMAGE_DIR}/{r['path']}\n" for r in rows),
                        *(f"{r['sha256']}  {r['path']}\n" for r in proof_rows)]).encode()
    write(generated / "usr/share/darkbloom/display-assets.sha256", manifest)
    manifest_out.write_bytes(manifest)
    out = dict(manifest_sha256=hashlib.sha256(manifest).hexdigest(), files=rows)
    if proof:
        out.update(proof=True, proof_files=proof_rows)
    record.write_text(json.dumps(out, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main(sys.argv)
