#!/usr/bin/python3
"""Check a multi-file model set and stage it for the models image.

Usage: stage-models.py MANIFEST SOURCE STAGE SUMMARY [--allow-copy]
       stage-models.py --mkfs-options

MANIFEST is JSON: {"v": 1, "name": NAME, "files": [{"path", "bytes",
"sha256"}, ...]} with an optional "provenance" object, which is recorded but
not read. NAME is one path component; it becomes the top directory of the
image, so the files appear under /usr/share/darkbloom/models/NAME/ in Node OS.
Each path is relative, with components of letters, digits and ._+- that do
not start with a dot. A path never names a directory of another path.

SOURCE is the directory that holds the files at their manifest paths. Other
files in SOURCE are ignored. A listed file must be a regular file, reached
without a symbolic link, with the listed size; this is checked for every
file before any file is hashed.

STAGE must not exist. Each file is placed at STAGE/NAME/PATH without a new
data copy where possible:
  - a hard link when SOURCE and STAGE are on the same file system device;
    the file's mode must then already be 0644, because a link shares the
    mode and the image keeps it;
  - otherwise a reflink (FICLONE), as cp --reflink does, mode 0644;
  - otherwise, only with --allow-copy, a full copy, mode 0644.
The staged bytes are then hashed and compared with the manifest. The exact
manifest bytes go to STAGE/models-set.json (mode 0644), so the image's verity
root hash covers the file list and its digests: in Node OS the file is
/usr/share/darkbloom/models/models-set.json, and its SHA-256 is the model
set's identity. Any error removes STAGE. SUMMARY gets the manifest digest, the
file count, the total size and the staging method of each file.

--mkfs-options prints the mkfs.erofs options for the stage, one per line. They
make the image a function of the staged names, sizes, modes and bytes only:
owner root, every time stamp 0 (which is also the build time in the super
block), the null UUID, no extended attributes, and every path its own inode
even where the source files are hard links of each other. mkfs.erofs sorts
each directory by name. The same erofs-utils version then gives the same
image bytes, so both pair roles share one models image and one root hash.
"""
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys

FICLONE = 0x40049409
MANIFEST_IN_IMAGE = "models-set.json"
MKFS_OPTIONS = ("--quiet", "--all-root", "-T0", "-Uclear", "-x-1", "--hard-dereference")
COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+-]{0,254}")
MAX_FILES = 10000
MAX_BYTES = 1 << 50
MAX_PATH = 1024
MAX_DEPTH = 16
CHUNK = 8 << 20
NO_REFLINK = {errno.EXDEV, errno.EOPNOTSUPP, errno.ENOTTY, errno.EINVAL, errno.ENOSYS}


def check_manifest(manifest):
    if not isinstance(manifest, dict) or not {"v", "name", "files"} <= set(manifest) <= {"v", "name", "files", "provenance"}:
        raise ValueError("manifest fields must be v, name, files and an optional provenance")
    if manifest["v"] != 1 or type(manifest["v"]) is not int:
        raise ValueError("manifest version must be 1")
    if not isinstance(manifest["name"], str) or not COMPONENT.fullmatch(manifest["name"]) \
            or manifest["name"] == MANIFEST_IN_IMAGE:
        raise ValueError("manifest name must be one safe path component")
    if "provenance" in manifest and not isinstance(manifest["provenance"], dict):
        raise ValueError("provenance must be an object")
    files = manifest["files"]
    if not isinstance(files, list) or not 0 < len(files) <= MAX_FILES:
        raise ValueError("files must be a non-empty list")
    paths, directories = set(), set()
    for row in files:
        if not isinstance(row, dict) or set(row) != {"path", "bytes", "sha256"}:
            raise ValueError("each file needs exactly path, bytes and sha256")
        path = row["path"]
        if not isinstance(path, str) or not 0 < len(path) <= MAX_PATH:
            raise ValueError("invalid file path")
        parts = path.split("/")
        if len(parts) > MAX_DEPTH or not all(COMPONENT.fullmatch(part) for part in parts):
            raise ValueError(f"unsafe file path: {path!r}")
        if path in paths:
            raise ValueError(f"duplicate file path: {path}")
        paths.add(path)
        directories.update("/".join(parts[:end]) for end in range(1, len(parts)))
        if type(row["bytes"]) is not int or not 0 <= row["bytes"] <= MAX_BYTES:
            raise ValueError(f"invalid size for {path}")
        if not isinstance(row["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]):
            raise ValueError(f"invalid sha256 for {path}")
    clash = sorted(paths & directories)
    if clash:
        raise ValueError(f"path is both a file and a directory: {clash[0]}")
    return manifest


def open_dir_chain(root_fd, parts, create=False):
    """Open the directory ROOT/parts without following a link at any step."""
    fd = os.dup(root_fd)
    try:
        for part in parts:
            made = False
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    made = True
                except FileExistsError:
                    pass
            following = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = following
            if made:
                # The build runs with umask 077; the engine user must traverse.
                os.fchmod(fd, 0o755)
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_source(source_fd, path, expected):
    """(directory fd, file fd, stat) of a listed file; refuses links and sizes."""
    parts = path.split("/")
    try:
        directory = open_dir_chain(source_fd, parts[:-1])
    except OSError as error:
        raise ValueError(f"{path}: missing, or a directory on its path is a link ({error.strerror})") from error
    try:
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    except OSError as error:
        os.close(directory)
        raise ValueError(f"{path}: missing or a link ({error.strerror})") from error
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_size != expected:
        os.close(fd)
        os.close(directory)
        kind = "size " + str(info.st_size) if stat.S_ISREG(info.st_mode) else "not a regular file"
        raise ValueError(f"{path}: {kind}, manifest says {expected} bytes")
    return directory, fd, info


def hash_fd(fd, expected):
    digest, length = hashlib.sha256(), 0
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        block = os.read(fd, CHUNK)
        if not block:
            break
        length += len(block)
        if length > expected:
            break
        digest.update(block)
    return digest.hexdigest(), length


def copy_fd(src, dst, expected):
    os.lseek(src, 0, os.SEEK_SET)
    length = 0
    while True:
        block = os.read(src, CHUNK)
        if not block:
            break
        length += len(block)
        if length > expected:
            raise ValueError("file grew while copying")
        view = memoryview(block)
        while view:
            view = view[os.write(dst, view):]


def place(row, directory, fd, info, target_dir, name, same_device, allow_copy):
    """Stage one file; returns the method and an fd that reads the staged bytes."""
    if same_device:
        mode = stat.S_IMODE(info.st_mode)
        if mode != 0o644:
            raise ValueError(f"{row['path']}: mode {mode:04o} cannot be linked; make it 0644")
        os.link(os.path.basename(row["path"]), name, src_dir_fd=directory, dst_dir_fd=target_dir, follow_symlinks=False)
        if os.stat(name, dir_fd=target_dir, follow_symlinks=False).st_ino != info.st_ino:
            raise ValueError(f"{row['path']}: changed while linking")
        return "link", os.dup(fd)
    out = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=target_dir)
    try:
        try:
            fcntl.ioctl(out, FICLONE, fd)
            method = "reflink"
        except OSError as error:
            if error.errno not in NO_REFLINK:
                raise
            if not allow_copy:
                raise ValueError(f"{row['path']}: no hard link or reflink is possible here; a full copy needs "
                                 f"MODELS_ALLOW_COPY=1 and as much free space again as the model set") from error
            copy_fd(fd, out, row["bytes"])
            method = "copy"
        os.fchmod(out, 0o644)
        return method, out
    except BaseException:
        os.close(out)
        raise


def close_source(opened):
    directory, fd, _ = opened
    os.close(fd)
    os.close(directory)


def stage(manifest_path, source, stage_dir, allow_copy=False):
    raw = Path(manifest_path).read_bytes()
    manifest = check_manifest(json.loads(raw))
    rows = sorted(manifest["files"], key=lambda row: row["path"])
    stage_dir = Path(stage_dir)
    source_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        # First pass, before any hashing: every file exists, is a regular file
        # reached without a link, and has its listed size.
        for row in rows:
            close_source(open_source(source_fd, row["path"], row["bytes"]))
        os.mkdir(stage_dir, 0o700)
        try:
            stage_fd = os.open(stage_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                os.fchmod(stage_fd, 0o755)
                same_device = os.fstat(stage_fd).st_dev == os.fstat(source_fd).st_dev
                methods = {}
                for row in rows:
                    parts = [manifest["name"]] + row["path"].split("/")
                    target_dir = open_dir_chain(stage_fd, parts[:-1], create=True)
                    opened = open_source(source_fd, row["path"], row["bytes"])
                    try:
                        method, staged_fd = place(row, *opened, target_dir, parts[-1], same_device, allow_copy)
                    finally:
                        close_source(opened)
                        os.close(target_dir)
                    try:
                        digest, length = hash_fd(staged_fd, row["bytes"])
                    finally:
                        os.close(staged_fd)
                    if length != row["bytes"] or digest != row["sha256"]:
                        raise ValueError(f"{row['path']}: SHA-256 or size differs from the manifest")
                    methods[method] = methods.get(method, 0) + 1
                out = os.open(MANIFEST_IN_IMAGE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                              0o644, dir_fd=stage_fd)
                try:
                    os.fchmod(out, 0o644)
                    view = memoryview(raw)
                    while view:
                        view = view[os.write(out, view):]
                finally:
                    os.close(out)
            finally:
                os.close(stage_fd)
            if sorted(path.name for path in stage_dir.iterdir()) != sorted([manifest["name"], MANIFEST_IN_IMAGE]):
                raise ValueError("staged tree differs from the manifest")
            top = stage_dir / manifest["name"]
            staged = {path.relative_to(top).as_posix() for path in top.rglob("*") if not path.is_dir() or path.is_symlink()}
            if staged != {row["path"] for row in rows}:
                raise ValueError("staged tree differs from the manifest")
        except BaseException:
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise
    finally:
        os.close(source_fd)
    return {"v": 1, "name": manifest["name"], "manifest_sha256": hashlib.sha256(raw).hexdigest(),
            "image_manifest": MANIFEST_IN_IMAGE, "files": len(rows), "bytes": sum(row["bytes"] for row in rows),
            "methods": methods}


def main(argv):
    args = argv[1:]
    if args == ["--mkfs-options"]:
        print("\n".join(MKFS_OPTIONS))
        return
    allow_copy = "--allow-copy" in args
    args = [arg for arg in args if arg != "--allow-copy"]
    if len(args) != 4:
        raise SystemExit(__doc__.split("\n\n")[1])
    manifest, source, stage_dir, summary = args
    try:
        result = stage(manifest, source, stage_dir, allow_copy)
    except (OSError, ValueError, KeyError) as error:
        raise SystemExit(f"stage-models: {error}")
    Path(summary).write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(f"staged {result['files']} files, {result['bytes']} bytes: {result['methods']}")


if __name__ == "__main__":
    main(sys.argv)
