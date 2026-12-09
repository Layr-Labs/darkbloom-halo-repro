#!/usr/bin/python3
"""Pair image inputs: the pinned shel sources, the role definition, the
patched kernel and the USB4 stream files.

Usage:
  pair-image.py check PIN
  pair-image.py fetch PIN DIRECTORY
  pair-image.py stage ROLE PIN SOURCES BUILD
  pair-image.py role-inputs ROLE
  pair-image.py stage-pair ROLE BUILD WORK OUT
  pair-image.py build-args BUILD_INPUTS SHEL_BUILD_DIRECTORY

PIN is shel-source.json or pair/kernel-source.json. Each names GitHub source
tarballs by commit, URL, size and SHA-256. The URL must be GitHub's tarball URL
of that commit. shel-source.json names shel (strix-halo-engine-lab) and its
strix-trellis library. pair/kernel-source.json names the USB4 stream driver
(strix-halo-usb4-driver) and the shel commit whose recipe built the kernel.

fetch downloads each tarball of PIN into DIRECTORY as NAME-COMMIT.tar.gz. It
writes a .part file first and renames it only after the size and SHA-256
match. It never unpacks the tarball.

stage checks the two tarballs of shel-source.json in SOURCES and copies them
into BUILD/shel/ (shel.tar.gz, trellis.tar.gz). Empty ROLE stages nothing, and
SOURCES must then be empty.

role-inputs runs first in build.sh prepare. It reads the build inputs from the
environment and checks them against pair/roles.json, the one definition of
what differs between the roles. With an empty ROLE it refuses every pair-only
input. For a pair role it prints "COORDINATOR_SESSION WIFI_MODE ENGINE_UNIT".

stage-pair runs in build.sh prepare for a pair role. It stages the shel
tarballs, the kernel from PAIR_KERNEL_DEB (BUILD/kernel/vmlinuz-RELEASE and
BUILD/kroot/usr/lib/modules/RELEASE, for depmod), the USB4 stream files, the
engine unit and the supervisor settings of the role (BUILD/generated), and
the checked models manifest (OUT/models-manifest.json). It removes the
Thunderbolt block from the staged rootfs copy under WORK. It writes
OUT/pair-inputs.json, which build.sh adds to build-inputs.json.

build-args runs in build.sh rootfs. It checks the staged shel tarballs against
the pin recorded in BUILD_INPUTS and prints the podman build arguments, one per
line.
"""
import hashlib
import importlib.util
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
import urllib.parse
import urllib.request

PROFILE = Path(__file__).resolve().parents[1]
ROLES_PATH = PROFILE / "pair/roles.json"
KERNEL_PIN_PATH = PROFILE / "pair/kernel-source.json"
SHEL_PIN_PATH = PROFILE / "shel-source.json"
UNIT_TEMPLATE = PROFILE / "pair/dbnode-shel.service.in"
MODELS_ROOT = "/usr/share/darkbloom/models"

ROLES = ("lead", "secondary")
SOURCES = ("shel", "trellis")
FIELDS = {"name", "repository", "commit", "url", "bytes", "sha256"}
MAX_TARBALL = 1 << 30
MAX_MEMBER = 16 << 20
MAX_DEB = 4 << 30
MAX_KERNEL_FILE = 1 << 30
BUILD_ARGS = {"shel": ("SHEL_SOURCE_SHA256", "SHEL_COMMIT"), "trellis": ("TRELLIS_SOURCE_SHA256", "TRELLIS_COMMIT")}
# The one input whose value sets when the supervisor counts rank 1 as ready
# (see roles.json: a role without HTTP needs it; a role with HTTP refuses it).
READY_AFTER_INPUT = "PAIR_RANK1_READY_AFTER"
START_TIMEOUT_INPUT = "PAIR_ENGINE_START_TIMEOUT"
START_TIMEOUT_RANGE = (60, 7200)
NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
HEX64 = re.compile(r"[0-9a-f]{64}")
# ds41-pair (recipe commit) writes this rule for the group that runs the
# engine: lab_file_steps / driver_kernel, the two lines below verbatim.
UDEV_HEADER = "# USB4 stream devices of the DeepSeek pair: read/write for the group that runs the engine\n"
UDEV_RULE = 'KERNEL=="tbstream*", MODE="0660", GROUP="{group}"\n'
THUNDERBOLT_BLOCK = "install thunderbolt /bin/false\n"


def check_source(key, source):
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
    if not isinstance(source["sha256"], str) or not HEX64.fullmatch(source["sha256"]):
        raise ValueError(f"{key}: sha256 must be 64 lowercase hex digits")
    return source


def check_pin(pin):
    if not isinstance(pin, dict) or set(pin) != set(SOURCES):
        raise ValueError("shel-source.json must name exactly shel and trellis")
    for key in SOURCES:
        check_source(key, pin[key])
    return pin


def load_pin(path):
    return check_pin(json.loads(Path(path).read_text()))


def load_sources(path):
    """The source tarballs of either pin file."""
    data = json.loads(Path(path).read_text())
    if isinstance(data, dict) and "sources" in data:
        return check_kernel_pin(data)["sources"]
    return check_pin(data)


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
        raise ValueError(f"{path}: SHA-256 or size differs from the pin")


def copy_checked(path, target, source):
    output = open(target, "xb")
    try:
        with output:
            read_checked(path, source, output)
        os.chmod(target, 0o644)
    except BaseException:
        Path(target).unlink(missing_ok=True)
        raise


def fetch(sources, directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for key, source in sources.items():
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


# ------------------------------------------------------------------ the roles

def names(value, what):
    if not isinstance(value, list) or not all(isinstance(n, str) and NAME.fullmatch(n) for n in value) \
            or len(set(value)) != len(value):
        raise ValueError(f"roles.json: {what} must be a list of distinct input names")
    return value


def check_roles(roles):
    if not isinstance(roles, dict) or set(roles) != {"v", "engine", "pair_inputs", "roles"} or roles["v"] != 1:
        raise ValueError("roles.json: fields must be v (1), engine, pair_inputs and roles")
    engine = roles["engine"]
    if not isinstance(engine, dict) or set(engine) != {"unit", "binary", "model", "packs_env", "args", "device_group",
                                                         "stream_devices"}:
        raise ValueError("roles.json: invalid engine")
    if not re.fullmatch(r"dbnode-[a-z0-9-]+\.service", engine["unit"]) or engine["unit"] == "dbnode-llama.service":
        raise ValueError("roles.json: invalid engine unit")
    if not re.fullmatch(r"/usr/bin/[a-z0-9-]+", engine["binary"]):
        raise ValueError("roles.json: invalid engine binary")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,254}", engine["model"]) or not NAME.fullmatch(engine["packs_env"]):
        raise ValueError("roles.json: invalid engine model or packs variable")
    if not isinstance(engine["args"], list) or not all(isinstance(a, str) and re.fullmatch(r"[A-Za-z0-9._-]+", a)
                                                       for a in engine["args"]):
        raise ValueError("roles.json: invalid engine arguments")
    # The GPU group of the engine user. dbjobs, the engine's primary group,
    # also holds dbnode, so it would open the stream nodes to the agent.
    if engine["device_group"] != "render":
        raise ValueError("roles.json: the stream device group must be render, the engine's GPU group")
    devices = engine["stream_devices"]
    if not isinstance(devices, list) or not devices or len(set(devices)) != len(devices) \
            or not all(isinstance(d, str) and re.fullmatch(r"/dev/tbstream[0-9]{1,2}", d) for d in devices):
        raise ValueError("roles.json: invalid stream devices")
    pair_inputs = roles["pair_inputs"]
    if not isinstance(pair_inputs, dict) or set(pair_inputs) != {"required", "refused"}:
        raise ValueError("roles.json: invalid pair_inputs")
    names(pair_inputs["required"], "pair_inputs.required")
    names(pair_inputs["refused"], "pair_inputs.refused")
    if START_TIMEOUT_INPUT not in pair_inputs["required"]:
        raise ValueError(f"roles.json: pair images need {START_TIMEOUT_INPUT}")
    if not isinstance(roles["roles"], dict) or tuple(roles["roles"]) != ROLES:
        raise ValueError("roles.json: roles must be lead and secondary")
    ranks = set()
    for role, value in roles["roles"].items():
        if not isinstance(value, dict) or set(value) != {"rank", "coordinator_session", "wifi_modes", "http", "inputs"}:
            raise ValueError(f"roles.json: invalid role {role}")
        if type(value["rank"]) is not int or value["rank"] not in (0, 1) or value["rank"] in ranks:
            raise ValueError(f"roles.json: {role}: rank must be 0 or 1, once each")
        ranks.add(value["rank"])
        if type(value["coordinator_session"]) is not bool:
            raise ValueError(f"roles.json: {role}: coordinator_session must be true or false")
        modes = value["wifi_modes"]
        allowed = ("embedded", "tpm-sealed") if value["coordinator_session"] else ("none",)
        if not isinstance(modes, list) or not modes or not set(modes) <= set(allowed) or len(set(modes)) != len(modes):
            raise ValueError(f"roles.json: {role}: Wi-Fi modes must be from {allowed}")
        http = value["http"]
        if http is not None:
            if not isinstance(http, dict) or set(http) != {"bind", "port", "health"} or http["bind"] != "127.0.0.1" \
                    or type(http["port"]) is not int or not 1024 <= http["port"] <= 65535 \
                    or not re.fullmatch(r"/[a-z]+", http["health"]):
                raise ValueError(f"roles.json: {role}: http must be a loopback bind, port and health path")
        inputs = value["inputs"]
        if not isinstance(inputs, dict) or set(inputs) != {"required", "refused"}:
            raise ValueError(f"roles.json: {role}: invalid inputs")
        required = names(inputs["required"], f"{role}.inputs.required")
        refused = names(inputs["refused"], f"{role}.inputs.refused")
        if set(required) & set(refused) or set(required + refused) & set(pair_inputs["required"] + pair_inputs["refused"]):
            raise ValueError(f"roles.json: {role}: an input is both required and refused")
        # Rank 1 has no HTTP; its readiness waits for its own input.
        if (http is None) != (READY_AFTER_INPUT in required) or (http is not None) != (READY_AFTER_INPUT in refused):
            raise ValueError(f"roles.json: {role}: {READY_AFTER_INPUT} goes with a role without HTTP")
        coordinator = {"COORDINATOR", "CA_CERT", "PAIRING_TOKEN_FILE"}
        if value["coordinator_session"] and not coordinator <= set(required) \
                or not value["coordinator_session"] and not coordinator | {"WIFI_PROFILE"} <= set(refused):
            raise ValueError(f"roles.json: {role}: coordinator inputs must follow coordinator_session")
    if ranks != {0, 1}:
        raise ValueError("roles.json: the pair needs ranks 0 and 1")
    return roles


def load_roles(path=None):
    return check_roles(json.loads(Path(path or ROLES_PATH).read_text()))


def pair_only_inputs(roles):
    return roles["pair_inputs"]["required"] + [READY_AFTER_INPUT]


def seconds(env, name, low, high):
    value = env.get(name, "")
    if not re.fullmatch(r"[0-9]{1,6}", value) or not low <= int(value) <= high:
        raise ValueError(f"{name} must be a whole number of seconds from {low} to {high}")
    return int(value)


def role_inputs(role, env, roles):
    """Check the build inputs of ROLE; returns (coordinator_session, wifi_mode, engine_unit)."""
    present = {key for key, value in env.items() if value != ""}
    if role == "":
        for name in pair_only_inputs(roles):
            if name in present:
                raise ValueError(f"{name} needs PAIR_ROLE")
        if env.get("WIFI_MODE") == "none":
            raise ValueError("WIFI_MODE=none is only for a pair role without a coordinator session")
        return None
    if role not in roles["roles"]:
        raise ValueError("PAIR_ROLE must be lead, secondary or unset")
    definition = roles["roles"][role]
    for name in roles["pair_inputs"]["required"] + definition["inputs"]["required"]:
        if name not in present:
            raise ValueError(f"PAIR_ROLE={role} needs {name}")
    for name in roles["pair_inputs"]["refused"] + definition["inputs"]["refused"]:
        if name in present:
            raise ValueError(f"{name} is not an input of PAIR_ROLE={role}")
    wifi_mode = env.get("WIFI_MODE") or definition["wifi_modes"][0]
    if wifi_mode not in definition["wifi_modes"]:
        raise ValueError(f"PAIR_ROLE={role} takes WIFI_MODE {' or '.join(definition['wifi_modes'])}")
    start_timeout = seconds(env, START_TIMEOUT_INPUT, *START_TIMEOUT_RANGE)
    if READY_AFTER_INPUT in definition["inputs"]["required"]:
        seconds(env, READY_AFTER_INPUT, 1, start_timeout - 1)
    return definition["coordinator_session"], wifi_mode, roles["engine"]["unit"]


# ------------------------------------------------------- the kernel and files

def check_kernel_pin(pin):
    if not isinstance(pin, dict) or set(pin) != {"v", "kernel", "sources", "files", "udev_rule"} or pin["v"] != 1:
        raise ValueError("kernel-source.json: fields must be v (1), kernel, sources, files and udev_rule")
    kernel = pin["kernel"]
    keys = {"release", "deb_name", "deb_sha256", "linux_commit", "driver_commit", "recipe_commit", "recipe", "config",
            "config_requires", "modules_require"}
    if not isinstance(kernel, dict) or set(kernel) != keys:
        raise ValueError("kernel-source.json: invalid kernel")
    if not isinstance(kernel["release"], str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._+-]{0,64}", kernel["release"]):
        raise ValueError("kernel-source.json: invalid kernel release")
    if not isinstance(kernel["deb_name"], str) or not kernel["deb_name"].startswith(f"linux-image-{kernel['release']}_"):
        raise ValueError("kernel-source.json: the deb must be the linux-image package of the release")
    if not isinstance(kernel["deb_sha256"], str) or not HEX64.fullmatch(kernel["deb_sha256"]):
        raise ValueError("kernel-source.json: invalid deb sha256")
    for key in ("linux_commit", "driver_commit", "recipe_commit"):
        if not isinstance(kernel[key], str) or not re.fullmatch(r"[0-9a-f]{40}", kernel[key]):
            raise ValueError(f"kernel-source.json: {key} must be a full lowercase SHA-1")
    if not all(isinstance(line, str) and re.fullmatch(r"CONFIG_[A-Z0-9_]+=[ym]", line) for line in kernel["config_requires"]):
        raise ValueError("kernel-source.json: invalid config_requires")
    if not all(isinstance(path, str) and re.fullmatch(r"kernel/[a-z0-9_/-]+", path) for path in kernel["modules_require"]):
        raise ValueError("kernel-source.json: invalid modules_require")
    sources = pin["sources"]
    if not isinstance(sources, dict) or set(sources) != {"driver", "recipe"}:
        raise ValueError("kernel-source.json: sources must be driver and recipe")
    for key, source in sources.items():
        check_source(key, source)
    if sources["driver"]["commit"] != kernel["driver_commit"] or sources["recipe"]["commit"] != kernel["recipe_commit"]:
        raise ValueError("kernel-source.json: the source tarballs must be the driver and recipe commits")
    installs = set()
    for row in pin["files"]:
        if not isinstance(row, dict) or set(row) != {"source", "path", "install", "mode", "sha256"} \
                or row["source"] not in sources or row["mode"] not in ("0644", "0755") \
                or not isinstance(row["sha256"], str) or not HEX64.fullmatch(row["sha256"]):
            raise ValueError("kernel-source.json: invalid file row")
        safe_member(row["path"])
        install_path(row["install"])
        installs.add(row["install"])
    rule = pin["udev_rule"]
    if not isinstance(rule, dict) or set(rule) != {"install", "template"}:
        raise ValueError("kernel-source.json: invalid udev_rule")
    template = rule["template"]
    if not isinstance(template, dict) or set(template) != {"source", "path", "sha256"} or template["source"] not in sources \
            or not isinstance(template["sha256"], str) or not HEX64.fullmatch(template["sha256"]):
        raise ValueError("kernel-source.json: invalid udev_rule template")
    safe_member(template["path"])
    install_path(rule["install"])
    installs.add(rule["install"])
    if len(installs) != len(pin["files"]) + 1:
        raise ValueError("kernel-source.json: two files have the same install path")
    return pin


def load_kernel_pin(path=None):
    return check_kernel_pin(json.loads(Path(path or KERNEL_PIN_PATH).read_text()))


def safe_member(path):
    parts = path.split("/") if isinstance(path, str) else []
    if not parts or not all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._+-]{0,254}", part) for part in parts):
        raise ValueError(f"unsafe path: {path!r}")
    return path


def install_path(path):
    if not isinstance(path, str) or not re.fullmatch(r"/(etc|usr)(/[A-Za-z0-9_][A-Za-z0-9._@+-]{0,254}){1,8}", path):
        raise ValueError(f"invalid install path: {path!r}")
    return path


def tarball_member(sources_dir, source, member):
    """Bytes of one regular file of a pinned GitHub tarball (top directory NAME-COMMIT)."""
    path = Path(sources_dir) / tarball_name(source)
    read_checked(path, source)
    wanted = f"{source['name']}-{source['commit']}/{safe_member(member)}"
    with tarfile.open(path, "r:gz") as archive:
        found = [item for item in archive.getmembers() if item.name == wanted]
        if len(found) != 1 or not found[0].isreg() or found[0].size > MAX_MEMBER:
            raise ValueError(f"{tarball_name(source)}: {member} is not one regular file")
        data = archive.extractfile(found[0]).read()
    # The tarball was checked before it was opened; check again that nothing
    # replaced it while it was read.
    read_checked(path, source)
    return data


def write_file(root, install, data, mode):
    target = Path(root) / install.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "xb") as output:
        output.write(data)
    os.chmod(target, mode)
    return target


def udev_rule(group):
    return UDEV_HEADER + UDEV_RULE.format(group=group)


def stage_link_files(pin, roles, sources_dir, generated):
    """Install the pinned USB4 stream files and the generated udev rule."""
    rows = {}
    for row in pin["files"]:
        data = tarball_member(sources_dir, pin["sources"][row["source"]], row["path"])
        if hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise ValueError(f"{row['path']}: SHA-256 differs from kernel-source.json")
        write_file(generated, row["install"], data, int(row["mode"], 8))
        rows[row["install"]] = row["sha256"]
    rule = pin["udev_rule"]
    template = rule["template"]
    recipe = tarball_member(sources_dir, pin["sources"][template["source"]], template["path"])
    if hashlib.sha256(recipe).hexdigest() != template["sha256"]:
        raise ValueError(f"{template['path']}: SHA-256 differs from kernel-source.json")
    text = recipe.decode("utf-8")
    if repr(UDEV_HEADER) not in text or UDEV_RULE.split("{", 1)[0] not in text:
        raise ValueError(f"{template['path']}: the udev rule template is not in the pinned recipe")
    data = udev_rule(roles["engine"]["device_group"]).encode()
    write_file(generated, rule["install"], data, 0o644)
    rows[rule["install"]] = hashlib.sha256(data).hexdigest()
    return rows


class Bounded:
    """A read-only view of SIZE bytes of HANDLE from its current offset."""

    def __init__(self, handle, size):
        self.handle, self.left = handle, size

    def read(self, size=-1):
        size = self.left if size is None or size < 0 else min(size, self.left)
        data = self.handle.read(size)
        self.left -= len(data)
        return data


def deb_data(handle):
    """Position HANDLE at the data.tar member of a Debian package; returns (name, size)."""
    if handle.read(8) != b"!<arch>\n":
        raise ValueError("PAIR_KERNEL_DEB is not a Debian package (ar archive)")
    while True:
        header = handle.read(60)
        if len(header) == 0:
            raise ValueError("PAIR_KERNEL_DEB has no data.tar member")
        if len(header) != 60 or header[58:60] != b"`\n":
            raise ValueError("PAIR_KERNEL_DEB: damaged ar header")
        name = header[:16].decode("ascii").strip().rstrip("/")
        size = int(header[48:58].decode("ascii").strip())
        if name.startswith("data.tar"):
            return name, size
        handle.seek(size + (size & 1), os.SEEK_CUR)


TAR_MODES = {"data.tar": "r|", "data.tar.gz": "r|gz", "data.tar.xz": "r|xz", "data.tar.zst": "r|zst"}


def tar_stream(name, view):
    if name not in TAR_MODES:
        raise ValueError(f"PAIR_KERNEL_DEB: unsupported member {name}")
    try:
        return tarfile.open(fileobj=view, mode=TAR_MODES[name])
    except (tarfile.CompressionError, ValueError) as error:
        raise ValueError(f"PAIR_KERNEL_DEB: cannot read {name} ({error}); zstd needs Python 3.14 or later") from error


def sha256_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError(f"{path}: not a regular file of at most {limit} bytes")
        digest = hashlib.sha256()
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def extract_kernel(pin, deb, build):
    """Check PAIR_KERNEL_DEB against the pin and take vmlinuz and the modules out of it.

    Only boot/vmlinuz-RELEASE, boot/config-RELEASE and the regular files and
    directories under lib/modules/RELEASE (or usr/lib/modules/RELEASE) are
    read; the build and source links there are skipped. Anything else under
    the modules directory (a link, a device, a hard link) is refused. Every
    file gets mode 0644 and every directory 0755.
    """
    kernel = pin["kernel"]
    release = kernel["release"]
    if sha256_file(deb, MAX_DEB) != kernel["deb_sha256"]:
        raise ValueError("PAIR_KERNEL_DEB: SHA-256 differs from kernel-source.json")
    build = Path(build)
    vmlinuz = build / "kernel" / f"vmlinuz-{release}"
    modules = build / "kroot/usr/lib/modules" / release
    modules.mkdir(parents=True)
    os.symlink("usr/lib", build / "kroot/lib")
    vmlinuz.parent.mkdir(parents=True, exist_ok=True)
    prefixes = (f"lib/modules/{release}/", f"usr/lib/modules/{release}/")
    config = None
    count = 0
    fd = os.open(deb, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        name, size = deb_data(handle)
        with tar_stream(name, Bounded(handle, size)) as archive:
            for item in archive:
                path = item.name.removeprefix("./")
                if path in (f"boot/vmlinuz-{release}", f"boot/config-{release}"):
                    if not item.isreg() or item.size > MAX_KERNEL_FILE:
                        raise ValueError(f"PAIR_KERNEL_DEB: {path} is not a regular file")
                    data = archive.extractfile(item).read()
                    if path.startswith("boot/vmlinuz-"):
                        write_file(build / "kernel", "/" + vmlinuz.name, data, 0o644)
                    else:
                        config = data
                    continue
                prefix = next((p for p in prefixes if path.startswith(p) or path + "/" == p), None)
                if prefix is None:
                    continue
                relative = path[len(prefix):]
                if relative == "":
                    continue
                safe_member(relative)
                if item.issym() and relative in ("build", "source"):
                    continue
                if item.isdir():
                    (modules / relative).mkdir(parents=True, exist_ok=True)
                    os.chmod(modules / relative, 0o755)
                elif item.isreg() and item.size <= MAX_KERNEL_FILE:
                    write_file(modules, "/" + relative, archive.extractfile(item).read(), 0o644)
                    count += 1
                else:
                    raise ValueError(f"PAIR_KERNEL_DEB: {path} is not a regular file or directory")
    if not vmlinuz.is_file() or config is None:
        raise ValueError(f"PAIR_KERNEL_DEB: no boot/vmlinuz-{release} or boot/config-{release}")
    lines = set(config.decode("utf-8", "replace").splitlines())
    missing = [line for line in kernel["config_requires"] if line not in lines]
    if missing:
        raise ValueError(f"PAIR_KERNEL_DEB: the kernel configuration lacks {', '.join(missing)}")
    for module in kernel["modules_require"]:
        if not any((modules / (module + suffix)).is_file() for suffix in (".ko", ".ko.xz", ".ko.zst")):
            raise ValueError(f"PAIR_KERNEL_DEB: no module {module}")
    for directory in [modules, *(path for path in modules.rglob("*") if path.is_dir() and not path.is_symlink())]:
        os.chmod(directory, 0o755)
    return {"release": release, "deb_sha256": kernel["deb_sha256"],
            "vmlinuz_sha256": hashlib.sha256(vmlinuz.read_bytes()).hexdigest(),
            "config_sha256": hashlib.sha256(config).hexdigest(), "module_files": count,
            "linux_commit": kernel["linux_commit"], "driver_commit": kernel["driver_commit"],
            "recipe_commit": kernel["recipe_commit"]}


# ------------------------------------------------------- the engine of a role

def engine_command(role, roles, manifest_name):
    engine = roles["engine"]
    definition = roles["roles"][role]
    packs = f"{MODELS_ROOT}/{manifest_name}"
    command = [engine["binary"], f"{packs}/{engine['model']}", "--rank", str(definition["rank"])] + engine["args"]
    if definition["http"] is not None:
        command += ["--http-bind", definition["http"]["bind"], "--http-port", str(definition["http"]["port"])]
    return command, packs


def engine_unit(role, roles, manifest_name):
    engine = roles["engine"]
    definition = roles["roles"][role]
    command, packs = engine_command(role, roles, manifest_name)
    # The network policy check reads the coordinator origin, which only a role
    # with a coordinator session has.
    pre = ("ExecStartPre=/usr/bin/python3 -I /usr/lib/darkbloom/engine/check-network.py\n"
           if definition["coordinator_session"] else "")
    text = UNIT_TEMPLATE.read_text()
    values = {"@RANK@": str(definition["rank"]), "@DEVICE_GROUP@": engine["device_group"],
              "@PACKS_ENV@": engine["packs_env"], "@PACKS@": packs, "@EXEC_START_PRE@": pre,
              "@EXEC_START@": " ".join(command),
              "@STREAM_DEVICE_ALLOW@": "".join(f"DeviceAllow={device} rw\n" for device in engine["stream_devices"])}
    for key, value in values.items():
        if text.count(key) != 1:
            raise ValueError(f"{UNIT_TEMPLATE.name}: {key} must appear once")
        text = text.replace(key, value)
    return text


def supervisor_dropin(role, roles, start_timeout, ready_after):
    """dbnode-engine.service settings of the role: the engine unit and its readiness."""
    definition = roles["roles"][role]
    http = definition["http"]
    health = f"http://{http['bind']}:{http['port']}{http['health']}" if http else ""
    return ("[Service]\n"
            f"TimeoutStartSec={start_timeout}\n"
            f"Environment=DB_ENGINE_UNIT={roles['engine']['unit']} DB_ENGINE_START_TIMEOUT={start_timeout}\n"
            f"Environment=DB_ENGINE_HEALTH={health} DB_ENGINE_READY_AFTER={ready_after or 0}\n")


def check_models_manifest(path, roles):
    """The models-set manifest (stage-models.py rules); the engine's model file must be in it."""
    spec = importlib.util.spec_from_file_location("stage_models", Path(__file__).resolve().parent / "stage-models.py")
    stage_models = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stage_models)
    raw = Path(path).read_bytes()
    manifest = stage_models.check_manifest(json.loads(raw))
    if roles["engine"]["model"] not in {row["path"] for row in manifest["files"]}:
        raise ValueError(f"MODELS_MANIFEST does not list the engine model {roles['engine']['model']}")
    return raw, manifest


def strip_thunderbolt_block(work):
    """Pair images load thunderbolt: drop only that one line from the staged rootfs copy."""
    path = Path(work) / "nodeos/rootfs/etc/modprobe.d/90-darkbloom.conf"
    lines = path.read_text().splitlines(keepends=True)
    if lines.count(THUNDERBOLT_BLOCK) != 1:
        raise ValueError(f"{path}: expected one line {THUNDERBOLT_BLOCK.strip()!r}")
    path.write_text("".join(line for line in lines if line != THUNDERBOLT_BLOCK))


def stage_pair(role, build, work, out, env):
    roles = load_roles()
    coordinator_session, _, unit = role_inputs(role, env, roles)
    start_timeout = int(env[START_TIMEOUT_INPUT])
    ready_after = int(env[READY_AFTER_INPUT]) if env.get(READY_AFTER_INPUT) else None
    build, out = Path(build), Path(out)
    raw, manifest = check_models_manifest(env["MODELS_MANIFEST"], roles)
    stage(role, SHEL_PIN_PATH, env["SHEL_SOURCES"], build)
    pin = load_kernel_pin()
    kernel = extract_kernel(pin, env["PAIR_KERNEL_DEB"], build)
    generated = build / "generated"
    files = stage_link_files(pin, roles, env["SHEL_SOURCES"], generated)
    unit_text = engine_unit(role, roles, manifest["name"]).encode()
    write_file(generated, f"/etc/systemd/system/{unit}", unit_text, 0o644)
    files[f"/etc/systemd/system/{unit}"] = hashlib.sha256(unit_text).hexdigest()
    dropin = supervisor_dropin(role, roles, start_timeout, ready_after).encode()
    write_file(generated, "/etc/systemd/system/dbnode-engine.service.d/30-pair.conf", dropin, 0o644)
    files["/etc/systemd/system/dbnode-engine.service.d/30-pair.conf"] = hashlib.sha256(dropin).hexdigest()
    listing = "".join(f"{digest}  {path}\n" for path, digest in sorted(files.items())).encode()
    write_file(generated, "/usr/share/darkbloom/pair-files.sha256", listing, 0o644)
    strip_thunderbolt_block(work)
    target = out / "models-manifest.json"
    target.unlink(missing_ok=True)
    write_file(out, "/models-manifest.json", raw, 0o600)
    result = {"pair_kernel": kernel, "pair_files": files, "coordinator_session": coordinator_session,
              "pair_engine": {"unit": unit, "command": engine_command(role, roles, manifest["name"])[0],
                              "start_timeout": start_timeout, "ready_after": ready_after},
              "models_manifest_sha256": hashlib.sha256(raw).hexdigest(), "models_manifest_name": manifest["name"]}
    (out / "pair-inputs.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    return result


def build_args(inputs_path, shel_dir):
    inputs = json.loads(Path(inputs_path).read_text())
    if inputs.get("pair_role") not in ROLES:
        raise ValueError("build inputs are not a pair image")
    pin = check_pin(inputs.get("shel_source"))
    roles = load_roles()
    session = roles["roles"][inputs["pair_role"]]["coordinator_session"]
    if inputs.get("coordinator_session") is not session:
        raise ValueError("build inputs and roles.json differ on the coordinator session")
    args = ["PAIR_IMAGE=1"]
    for key in SOURCES:
        read_checked(Path(shel_dir) / f"{key}.tar.gz", pin[key])
        digest_arg, commit_arg = BUILD_ARGS[key]
        args += [f"{digest_arg}={pin[key]['sha256']}", f"{commit_arg}={pin[key]['commit']}"]
    args.append(f"COORDINATOR_SESSION={int(session)}")
    return [part for arg in args for part in ("--build-arg", arg)]


def main(argv):
    try:
        if len(argv) == 3 and argv[1] == "check":
            load_sources(argv[2])
        elif len(argv) == 4 and argv[1] == "fetch":
            fetch(load_sources(argv[2]), argv[3])
        elif len(argv) == 6 and argv[1] == "stage":
            stage(*argv[2:])
        elif len(argv) == 3 and argv[1] == "role-inputs":
            result = role_inputs(argv[2], dict(os.environ), load_roles())
            if result is not None:
                session, wifi_mode, unit = result
                print(int(session), wifi_mode, unit)
        elif len(argv) == 6 and argv[1] == "stage-pair":
            stage_pair(argv[2], argv[3], argv[4], argv[5], dict(os.environ))
        elif len(argv) == 4 and argv[1] == "build-args":
            print("\n".join(build_args(argv[2], argv[3])))
        else:
            raise SystemExit(__doc__.split("\n\n")[1])
    except (OSError, ValueError, KeyError, tarfile.TarError, lzma.LZMAError, UnicodeError) as error:
        raise SystemExit(f"pair-image: {error}")


if __name__ == "__main__":
    main(sys.argv)
