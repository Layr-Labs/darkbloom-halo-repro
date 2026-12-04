"""Read the grants an image makes to the display stack, and compare them with display/grants.allow.

One module owns the reading, so the source checks (tests/test_display_kiosk.py,
over the repository's image source) and the image-build check
(check-image-grants.py, over the built root file system) apply the same rules.

A view is any object with two methods over paths relative to the image root:
`entries(directory)` returns {name: kind} with kind "file", "link" or "dir",
and `read(path)` returns the text of a regular file.

Rows are tuples; their first field is the kind of grant, as in grants.allow:
  kiosk KEY VALUE            a grant-bearing setting of the kiosk unit
  identity UNIT USER GROUP SUPPLEMENTARY
  policy UNIT POLICY         the unit's device policy
  device UNIT NODE PERMS     DeviceAllow=, plus grants systemd adds implicitly
  path UNIT KEY VALUE        a path setting that names a guarded object
  udev FILE ASSIGNMENTS...   a udev rule that can match the DRM card node
  joins UNIT TARGET          a unit that shares a display unit's namespaces
  activates UNIT TARGET      a timer, path or socket unit that starts a display unit
  tmpfiles FILE LINE...      a tmpfiles line that names a guarded object
  member USER GROUP          a supplementary group membership
Rows whose kind starts with "package-" are grants that Debian packages ship in
the built image; only the image-build check can see them.
"""
import fnmatch
import re

# Templates, one instance per DRM card (dbnode-display@card0.service); rows
# name the template.
KIOSK_UNIT = "dbnode-display@.service"
# Display proof images only: the screen capture unit.
CAPTURE_UNIT = "dbnode-display-proof@.service"
# The display decision's reconcile step: root, started by udev on a hotplug.
RECONCILE_UNIT = "dbnode-display-reconcile@.service"
# The display stack's own units and the row kind of each one's grant settings.
DISPLAY_UNITS = {KIOSK_UNIT: "kiosk", CAPTURE_UNIT: "capture", RECONCILE_UNIT: "reconcile"}
UNIT_DIRS = ("etc/systemd/system", "usr/lib/systemd/system")
RULE_DIRS = ("etc/udev/rules.d", "usr/lib/udev/rules.d")
TREE = "usr/lib/darkbloom/kiosk-root"
TMPFILES_DIRS = ("etc/tmpfiles.d", "usr/lib/tmpfiles.d", f"{TREE}/etc/tmpfiles.d", f"{TREE}/usr/lib/tmpfiles.d")
UNIT_TYPES = ("service", "socket", "mount", "automount", "swap", "target", "path", "timer", "slice", "scope", "device")
# Objects of the display stack. A setting names one if it is the object, is
# under it, or is one of the parent directories below the top level.
GUARDED = ("/dev/dri", "/dev/darkbloom-display", "/dev/char", "/run/darkbloom/display", "/run/darkbloom/display-diag",
           "/run/darkbloom/display-decision",
           "/run/darkbloom/display-proof",
           "/usr/share/darkbloom/display", "/usr/lib/darkbloom/kiosk-root")
PARENTS = ("/run/darkbloom", "/usr/share/darkbloom", "/usr/lib/darkbloom")
# Relative directory settings and the directory they live under.
DIRECTORY_BASES = {"RuntimeDirectory": "/run", "StateDirectory": "/var/lib", "CacheDirectory": "/var/cache",
                   "LogsDirectory": "/var/log", "ConfigurationDirectory": "/etc"}
# Present only in kiosk images: a row that names one is expected only there.
KIOSK_MARKERS = ("dbnode-display", "darkbloom-display\\x2ddiag", "72-darkbloom-display.rules", "darkbloom-display.conf",
                 "darkbloom-display-proof.conf", "dbdisplay", "/run/darkbloom/display-proof",
                 "/dev/darkbloom-display", "/run/darkbloom/display", "/usr/share/darkbloom/display",
                 "/usr/lib/darkbloom/kiosk-root")
PATH_KEYS = ("ReadWritePaths", "ReadOnlyPaths", "InaccessiblePaths", "ExecPaths", "NoExecPaths", "BindPaths",
             "BindReadOnlyPaths", "TemporaryFileSystem", "RootDirectory", "RootImage", "MountImages",
             "WorkingDirectory", "RuntimeDirectory", "StateDirectory", "CacheDirectory", "LogsDirectory",
             "ConfigurationDirectory", "What", "Where", "ListenStream", "ListenSequentialPacket",
             "ListenFIFO", "ListenSpecial", "PathExists", "PathChanged", "PathModified", "DirectoryNotEmpty",
             "StandardInput", "StandardOutput", "StandardError")
UDEV_GRANT_KEYS = ("OWNER", "GROUP", "MODE", "TAG", "SYMLINK", "RUN", "SECLABEL")
# Device properties that act like a grant: SYSTEMD_WANTS makes the device's
# unit start the named units.
UDEV_GRANT_ENV = ("{SYSTEMD_WANTS}",)
CARD_NAMES = tuple(f"card{n}" for n in range(256))

# The display units. Identity (User=, Group=, SupplementaryGroups=) and
# devices are rows of their own; every other key must be a grant key, a fixed
# confinement setting or a neutral setting, or the check fails.
GRANT_KEYS = ("SystemCallFilter", "ExecCondition", "RootDirectoryStartOnly", "PrivateTmp", "StandardInput", "StandardOutput", "StandardError", "DynamicUser", "CapabilityBoundingSet", "AmbientCapabilities", "RootDirectory", "RootImage",
              "MountImages", "BindPaths", "BindReadOnlyPaths", "ReadWritePaths", "TemporaryFileSystem", "ExecPaths",
              "RestrictAddressFamilies", "RuntimeDirectory", "StateDirectory", "CacheDirectory", "LogsDirectory",
              "ConfigurationDirectory", "LoadCredential", "ImportCredential", "SetCredential",
              "NetworkNamespacePath", "IPCNamespacePath", "IPAddressAllow")
# Settings where a later assignment replaces an earlier one (a drop-in's wins).
SCALAR_KEYS = ("PrivateTmp", "StandardInput", "StandardOutput", "StandardError", "DynamicUser", "RootDirectory",
               "RootDirectoryStartOnly", "RootImage", "NetworkNamespacePath", "IPCNamespacePath")
# Settings whose values are kept whole (a value's meaning depends on all its words).
# ExecCondition= is a command line: a `+` one runs as root outside the sandbox.
WHOLE_VALUE_KEYS = ("SystemCallFilter", "ExecCondition")
FIXED = {
    "NoNewPrivileges": ["yes"], "ProtectSystem": ["strict"], "ProtectHome": ["yes"],
    "PrivateDevices": ["yes"], "DevicePolicy": ["strict"], "PrivateNetwork": ["yes"], "PrivateIPC": ["yes"],
    "PrivatePIDs": ["yes"], "IPAddressDeny": ["any"], "NoExecPaths": ["+/"], "ProtectKernelTunables": ["yes"],
    "ProtectKernelModules": ["yes"], "ProtectKernelLogs": ["yes"], "ProtectControlGroups": ["strict"],
    "ProtectHostname": ["yes"], "ProtectProc": ["invisible"], "LockPersonality": ["yes"],
    "RestrictRealtime": ["yes"], "RestrictSUIDSGID": ["yes"], "RestrictNamespaces": ["yes"],
    "SystemCallArchitectures": ["native"],
    "KillMode": ["control-group"], "UMask": ["0077"],
    "LimitCORE": ["0"],
}
# The reconcile unit runs as root: every key is fixed or a grant, its command
# included (an `ExecStart reconcile` row).
RECONCILE_FIXED = {
    "Type": ["oneshot"], "KillMode": ["control-group"], "UMask": ["0077"], "LimitCORE": ["0"],
    "NoNewPrivileges": ["yes"], "ProtectSystem": ["strict"], "ProtectHome": ["yes"],
    "PrivateDevices": ["yes"], "DevicePolicy": ["closed"], "PrivateNetwork": ["yes"], "IPAddressDeny": ["any"],
    "PrivateIPC": ["yes"], "ProtectKernelTunables": ["yes"], "ProtectKernelModules": ["yes"],
    "ProtectKernelLogs": ["yes"], "ProtectControlGroups": ["strict"], "ProtectHostname": ["yes"],
    "ProtectProc": ["invisible"], "ProcSubset": ["pid"], "LockPersonality": ["yes"],
    "MemoryDenyWriteExecute": ["yes"], "RestrictRealtime": ["yes"], "RestrictSUIDSGID": ["yes"],
    "RestrictNamespaces": ["yes"], "SystemCallArchitectures": ["native"],
}
RECONCILE_NEUTRAL = {"TimeoutStartSec"}
# Per row kind: the fixed settings, the neutral ones, and grant keys beyond GRANT_KEYS.
KIND_RULES = {"kiosk": None, "capture": None, "reconcile": (RECONCILE_FIXED, RECONCILE_NEUTRAL, ("ExecStart",))}
NEUTRAL = {"User", "Group", "SupplementaryGroups", "Environment", "UnsetEnvironment", "ExecStart", "Restart",
           "RestartSec", "RestartSteps", "RestartMaxDelaySec", "TimeoutStopSec", "TimeoutStartSec", "Type", "Nice", "CPUWeight", "MemoryMax", "DeviceAllow"}


# --- systemd units ------------------------------------------------------
def parse(text):
    """Return {section: {key: [values]}} for unit text, joining continuations."""
    sections, current, pending = {}, None, ""
    for raw in text.splitlines():
        line = pending + raw.strip()
        if line.endswith("\\"):
            pending = line[:-1] + " "
            continue
        pending = ""
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("["):
            current = sections.setdefault(line.strip("[]"), {})
            continue
        key, _, value = line.partition("=")
        current.setdefault(key.strip(), []).append(value.strip())
    return sections


def overlay(view, directories):
    """{name: (directory, kind)}: the first directory that has a name wins (/etc over /usr/lib)."""
    found = {}
    for directory in directories:
        for name, kind in view.entries(directory).items():
            found.setdefault(name, (directory, kind))
    return found


def drop_in_names(name):
    stem, _, kind = name.rpartition(".")
    parts = stem.split("-")
    return [f"{kind}.d"] + [f"{'-'.join(parts[:i])}-.{kind}.d" for i in range(1, len(parts))] + [f"{name}.d"]


def unit_names(view):
    names = set()
    for name, (_, kind) in overlay(view, UNIT_DIRS).items():
        stem, _, suffix = name.rpartition(".")
        if kind == "file" and suffix in UNIT_TYPES:
            names.add(name)
        elif kind == "dir" and suffix == "d" and stem.rpartition(".")[2] in UNIT_TYPES:
            unit = stem
            base = unit.rpartition(".")[0]
            if base and not base.endswith("-"):
                names.add(unit)
    return sorted(names)


def effective(view, name):
    """The unit with every drop-in applied; an empty assignment resets a list. A masked unit is empty."""
    top = overlay(view, UNIT_DIRS)
    files = []
    if name in top:
        directory, kind = top[name]
        if kind != "file":
            return {}
        files.append(f"{directory}/{name}")
    confs = {}
    for dropin in drop_in_names(name):
        for directory in UNIT_DIRS:
            for conf, kind in view.entries(f"{directory}/{dropin}").items():
                if conf.endswith(".conf"):
                    confs.setdefault((drop_in_names(name).index(dropin), conf), (f"{directory}/{dropin}/{conf}", kind))
    files += [path for _, (path, kind) in sorted(confs.items(), key=lambda kv: (kv[0][1], kv[0][0])) if kind == "file"]
    merged = {}
    for path in files:
        for section, keys in parse(view.read(path)).items():
            target = merged.setdefault(section, {})
            for key, values in keys.items():
                for value in values:
                    if value == "":
                        target[key] = []
                    else:
                        target.setdefault(key, []).append(value)
    return merged


def settings(unit):
    merged = {}
    for section, keys in unit.items():
        if section not in ("Unit", "Install"):
            for key, values in keys.items():
                merged.setdefault(key, []).extend(values)
    return merged


def last(values, default=""):
    return values[-1] if values else default


def device_rows(name, s):
    policy = last(s.get("DevicePolicy", [])) or ("closed" if last(s.get("PrivateDevices", []), "no") == "yes" else "auto")
    devices = {tuple(v.split()) for v in s.get("DeviceAllow", [])}
    if policy != "auto" or devices:
        if last(s.get("ProtectClock", []), "no") == "yes":
            devices.add(("char-rtc", "r"))
        if any(k in s for k in ("LoadCredentialEncrypted", "SetCredentialEncrypted")):
            devices.add(("char-tpm", "rw"))
        if any(k in s for k in ("RootImage", "MountImages")):
            devices |= {("/dev/loop-control", "rw"), ("/dev/mapper/control", "rw"), ("block-loop", "rwm"),
                        ("block-blkext", "rwm"), ("block-device-mapper", "rwm")}
    return {("policy", name, policy)}, {("device", name, *d) for d in devices}


def covers_card(spec):
    if spec.startswith("char-"):
        return fnmatch.fnmatchcase("drm", spec[5:])
    if spec.startswith("/dev/char/226:"):
        return spec[len("/dev/char/226:"):].isdigit() and int(spec[len("/dev/char/226:"):]) < 128
    # /dev/dri/%i: a unit instanced by the card's kernel name (dbnode-display@card0.service).
    return spec == "/dev/darkbloom-display" or spec.startswith(("/dev/dri/card", "/dev/dri/%")) or spec == "/dev/dri"


def names_guarded(value, base=None):
    for token in re.split(r"[\s:]+", value):
        path = token.lstrip("-+!")
        if base and path and not path.startswith("/"):
            path = f"{base}/{path}"
        path = path.rstrip("/") or "/"
        if any(path == g or path.startswith(g + "/") for g in GUARDED) or path in PARENTS:
            return True
    return False


def identity_row(name, s):
    supplementary = ",".join(w for v in s.get("SupplementaryGroups", []) for w in v.split()) or "-"
    return ("identity", name, last(s.get("User", []), "-"), last(s.get("Group", []), "-"), supplementary)


def kind_rules(kind):
    """(fixed, neutral, grant keys) for a display unit's row kind."""
    rules = KIND_RULES.get(kind)
    if rules is None:
        return FIXED, NEUTRAL, GRANT_KEYS
    fixed, neutral, extra = rules
    return fixed, neutral, GRANT_KEYS + extra


def kiosk_rows(s, kind="kiosk"):
    """The grant settings of a display unit, as rows of `kind`."""
    rows = set()
    for key in kind_rules(kind)[2]:
        if key in s:
            if key in SCALAR_KEYS:
                tokens = s[key][-1:]
            elif key in WHOLE_VALUE_KEYS or key == "ExecStart":
                tokens = list(s[key])
            else:
                tokens = [t for v in s[key] for t in v.split()]
            rows |= {(kind, key, t) for t in tokens} if tokens else {(kind, key, "")}
    return rows


def kiosk_errors(s, name=KIOSK_UNIT):
    fixed, neutral, grants = kind_rules(DISPLAY_UNITS.get(name, "kiosk"))
    errors = [f"{name}: unreviewed directive {k}" for k in sorted(set(s) - set(grants) - set(fixed) - neutral)]
    errors += [f"{name}: {k} is {s.get(k)}, must be {v}" for k, v in fixed.items() if s.get(k) != v]
    return errors


def template(name):
    """A unit instance name as its template (dbnode-display@%i.service -> dbnode-display@.service)."""
    return re.sub(r"@[^.@]*\.", "@.", name, count=1)


def link_rows(name, unit, s):
    """A unit that shares a display unit's namespaces, or that starts one."""
    rows = set()
    for target in (template(w) for v in unit.get("Unit", {}).get("JoinsNamespaceOf", []) for w in v.split()):
        if name in DISPLAY_UNITS or target in DISPLAY_UNITS:
            rows.add(("joins", name, target))
    stem, _, kind = name.rpartition(".")
    if kind in ("timer", "path", "socket"):
        target = template(last(s.get("Unit", []), f"{stem}.service"))
        if target in DISPLAY_UNITS:
            rows.add(("activates", name, target))
    return rows


def unit_rows(view, card_only=False):
    """All unit grant rows. card_only keeps device rows that cover the card node (for the built image)."""
    rows, errors = set(), []
    for name in unit_names(view):
        unit = effective(view, name)
        s = settings(unit)
        rows |= link_rows(name, unit, s)
        if not s:
            continue
        policies, devices = device_rows(name, s)
        if card_only:
            rows |= {d for d in devices if covers_card(d[2])}
        else:
            rows |= devices
            if name.rpartition(".")[2] in ("service", "socket", "mount", "swap"):
                rows |= policies
            if any(k in s for k in ("User", "Group", "SupplementaryGroups", "DynamicUser")) or name.endswith(".service"):
                rows.add(identity_row(name, s))
        if name in DISPLAY_UNITS:
            rows |= kiosk_rows(s, DISPLAY_UNITS[name])
            errors += kiosk_errors(s, name)
        else:
            for key in PATH_KEYS:
                rows |= {("path", name, key, v) for v in s.get(key, []) if names_guarded(v, DIRECTORY_BASES.get(key))}
    return rows, errors


# --- udev ---------------------------------------------------------------
TOKEN = re.compile(r'([A-Z_]+)(\{[^}]*\})?\s*(==|!=|\+=|-=|:=|=)\s*"([^"]*)"')


def rule_lines(text):
    for line in text.replace("\\\n", " ").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield TOKEN.findall(line)


def udev_match(pattern, value):
    return any(fnmatch.fnmatchcase(value, alt) for alt in pattern.split("|"))


def card_verdict(tokens, tags=None):
    """Does a rule line's match hold for a DRM card node? True, False or None (cannot tell).

    The node is the amdgpu card node on an add or change event (a remove
    event grants nothing). Known: ACTION is add or change, SUBSYSTEM is drm,
    ENV{DEVTYPE} is drm_minor, a parent's driver is amdgpu, and the kernel name
    is one of card0..card255. A match is true only if every known value
    satisfies it, false if none does. With `tags`, a TAG match is decided
    against them. Every other match is unknown.
    """
    verdict = True
    for key, attr, op, value in tokens:
        if op not in ("==", "!="):
            continue
        if key == "TAG" and tags is not None:
            if any(udev_match(value, t) for t in tags) != (op == "=="):
                return False
            continue
        if key == "DRIVERS" and op == "==" and udev_match(value, "amdgpu"):
            continue
        if key == "ACTION":
            names = ("add", "change")
        elif key == "SUBSYSTEM":
            names = ("drm",)
        elif key == "KERNEL":
            names = CARD_NAMES
        elif key == "ENV" and attr == "{DEVTYPE}":
            names = ("drm_minor",)
        else:
            verdict = None
            continue
        hits = [udev_match(value, n) == (op == "==") for n in names]
        if not any(hits):
            return False
        if not all(hits):
            verdict = None
    return verdict


def card_rules(text):
    """Grant assignments of the rule lines a card node can reach, following GOTO and LABEL."""
    reachable, targets, found = True, set(), []
    for tokens in rule_lines(text):
        labels = [v for k, a, op, v in tokens if k == "LABEL"]
        if labels:
            reachable = reachable or labels[0] in targets
            continue
        if not reachable:
            continue
        verdict = card_verdict(tokens)
        if verdict is False:
            continue
        assigns = sorted(f'{k}{a}{op}"{v}"' for k, a, op, v in tokens if op not in ("==", "!=")
                         and (k in UDEV_GRANT_KEYS or (k == "ENV" and a in UDEV_GRANT_ENV)))
        if assigns:
            found.append(assigns)
        gotos = [v for k, a, op, v in tokens if k == "GOTO"]
        if gotos:
            targets.add(gotos[0])
            if verdict is True:
                reachable = False
    return found


def uaccess_reached(view):
    """Whether a DRM card node can reach udev's uaccess (seat ACL) builtin.

    Walks every rule file in udev's order (by file name, /etc over /usr/lib),
    following GOTO and LABEL, and keeps the node's tags as udev does: TAG+= adds
    to the current and the sticky set, TAG-= removes from the current set only,
    TAG= clears both and adds. TAG== is matched against the sticky set, which is
    what udev does while the device has no database entry yet (its first event
    at boot). A line whose other matches cannot be decided is assumed to run,
    but then only adds tags, never removes them.
    """
    sticky = set()
    for name, (directory, kind) in sorted(overlay(view, RULE_DIRS).items()):
        if kind != "file" or not name.endswith(".rules"):
            continue
        reachable, targets = True, set()
        for tokens in rule_lines(view.read(f"{directory}/{name}")):
            labels = [v for k, a, op, v in tokens if k == "LABEL"]
            if labels:
                reachable = reachable or labels[0] in targets
                continue
            if not reachable:
                continue
            verdict = card_verdict(tokens, sticky)
            if verdict is False:
                continue
            if any(k == "RUN" and a == "{builtin}" and v.split()[:1] == ["uaccess"] for k, a, op, v in tokens):
                return True
            for key, attr, op, value in tokens:
                if key != "TAG" or op in ("==", "!="):
                    continue
                if op in ("=", ":=") and verdict is True:
                    sticky = {value}
                elif op != "-=":
                    sticky.add(value)
            gotos = [v for k, a, op, v in tokens if k == "GOTO"]
            if gotos:
                targets.add(gotos[0])
                if verdict is True:
                    reachable = False
    return False


def udev_rows(view):
    rows = set()
    for name, (directory, kind) in sorted(overlay(view, RULE_DIRS).items()):
        if kind == "file" and name.endswith(".rules"):
            rows |= {("udev", name, *assigns) for assigns in card_rules(view.read(f"{directory}/{name}"))}
    return rows


# --- tmpfiles -----------------------------------------------------------
def tmpfiles_rows(view):
    rows = set()
    for directories in (TMPFILES_DIRS[:2], TMPFILES_DIRS[2:]):
        for name, (directory, kind) in sorted(overlay(view, directories).items()):
            if kind != "file" or not name.endswith(".conf"):
                continue
            label = name if directory in TMPFILES_DIRS[:2] else f"kiosk-root:{name}"
            for line in view.read(f"{directory}/{name}").splitlines():
                fields = line.split()
                if len(fields) >= 2 and not fields[0].startswith("#") and (
                        names_guarded(fields[1]) or any(fnmatch.fnmatchcase(g, fields[1]) for g in GUARDED)):
                    rows.add(("tmpfiles", label, *fields))
    return rows


# --- groups -------------------------------------------------------------
def member_rows(group_text):
    rows = set()
    for line in group_text.splitlines():
        fields = line.split(":")
        if len(fields) == 4:
            rows |= {("member", user, fields[0]) for user in fields[3].split(",") if user}
    return rows


# --- grants.allow -------------------------------------------------------
def allow_rows(text, proof=False):
    """The rows grants.allow lists for one kind of image. A line that starts
    with `proof` counts only for a display proof image, one that starts with
    `noproof` only for other images."""
    rows = set()
    for raw in text.splitlines():
        body = raw.split("#", 1)[0]
        line = body.split()
        if line and line[0] in ("proof", "noproof"):
            if (line[0] == "proof") != proof:
                continue
            body = body.split(None, 1)[1]
            line = line[1:]
        if not line:
            continue
        if line[0] in ("udev", "package-udev"):
            rest = body.split(None, 2)[2]
            line = [line[0], line[1], *sorted(f'{k}{a}{op}"{v}"' for k, a, op, v in TOKEN.findall(rest))]
        if line[0] in DISPLAY_UNITS.values() and len(line) == 2:
            line.append("")
        if line[0] in DISPLAY_UNITS.values() and len(line) > 3:
            line = line[:2] + [" ".join(line[2:])]
        if line[0] in ("path", "package-path") and len(line) > 4:
            line = line[:3] + [" ".join(line[3:])]
        rows.add(tuple(line))
    return rows


def plain(row):
    """A package-* row as the row the image shows."""
    return (row[0][len("package-"):], *row[1:]) if row[0].startswith("package-") else row


def is_kiosk_only(row):
    return any(marker in field for field in row[1:] for marker in KIOSK_MARKERS)


def compare(found, expected, label):
    errors = [f"{label}: not on grants.allow: {' '.join(r)}" for r in sorted(found - expected)]
    errors += [f"{label}: on grants.allow but not granted: {' '.join(r)}" for r in sorted(expected - found)]
    return errors
