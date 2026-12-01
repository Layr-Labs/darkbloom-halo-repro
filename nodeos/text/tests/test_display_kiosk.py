"""Static invariants of the optional display kiosk, and staging fixtures.

No compositor, browser, GPU or image build runs here. One check owns the proof
of the kiosk's reach: GrantsTests compares every grant the image source makes
(the kiosk unit with drop-ins, every udev rule that can match the DRM card node,
the device access of every unit, every group membership and the kiosk root
package list) with the checked-in display/grants.allow, and fails on any
difference in either direction. The other classes keep the confinement
settings, ordering and staging from silently regressing, and prove that an
image built without the page has no kiosk file.
"""
import fnmatch
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
TEXT = ROOT / "nodeos/text"
DISPLAY = TEXT / "display"
UNITS = DISPLAY / "etc/systemd/system"
STAGE = TEXT / "scripts/stage-display.py"
KIOSK_ROOT_SCRIPT = TEXT / "scripts/kiosk-root.py"
ALLOW = DISPLAY / "grants.allow"
UNIT_DIRS = (ROOT / "nodeos/rootfs/etc/systemd/system", TEXT / "rootfs/etc/systemd/system", UNITS)
RULE_DIRS = (ROOT / "nodeos/rootfs/etc/udev/rules.d", TEXT / "rootfs/etc/udev/rules.d", DISPLAY / "etc/udev/rules.d")
KIOSK_UNIT = "dbnode-display.service"
KIOSK_RULE = "72-darkbloom-display.rules"
KIOSK_TREE = "/usr/lib/darkbloom/kiosk-root"
KIOSK_CMDLINE = "drm_kms_helper.fbdev_emulation=0"
KIOSK_FILES = ("etc/systemd/system/dbnode-display.service",
               "etc/systemd/system/dbnode.service.d/30-display.conf", "etc/tmpfiles.d/darkbloom-display.conf",
               "etc/udev/rules.d/72-darkbloom-display.rules", "usr/share/darkbloom/display",
               "usr/share/darkbloom/display-assets.sha256")

SPEC = importlib.util.spec_from_file_location("kiosk_root", KIOSK_ROOT_SCRIPT)
KIOSK_ROOT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(KIOSK_ROOT)


def parse(text):
    """Return {section: {key: [values]}} for unit text, joining continuations."""
    sections, current, pending = {}, None, ""
    for raw in text.splitlines():
        line = pending + raw.strip()
        if line.endswith("\\"):
            pending = line[:-1] + " "
            continue
        pending = ""
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            current = sections.setdefault(line.strip("[]"), {})
            continue
        key, _, value = line.partition("=")
        current.setdefault(key, []).append(value)
    return sections


def unit(path):
    return parse(Path(path).read_text())


def words(values):
    return {w for v in values for w in v.split()}


def drop_in_dirs(name):
    """systemd.unit(5) drop-in directories for NAME: type-wide, dash prefixes, then the unit."""
    stem, _, kind = name.rpartition(".")
    parts = stem.split("-")
    names = [f"{kind}.d"] + [f"{'-'.join(parts[:i])}-.{kind}.d" for i in range(1, len(parts))] + [f"{name}.d"]
    return [d / n for n in names for d in UNIT_DIRS]


def effective(name, extra_drop_ins=()):
    """The unit with every drop-in applied; an empty assignment resets a list."""
    (base,) = [d / name for d in UNIT_DIRS if (d / name).is_file()]
    files = [base] + sorted((f for d in drop_in_dirs(name) if d.is_dir() for f in d.glob("*.conf")),
                            key=lambda f: f.name) + list(extra_drop_ins)
    merged = {}
    for f in files:
        for section, keys in parse(f.read_text()).items():
            target = merged.setdefault(section, {})
            for key, values in keys.items():
                for value in values:
                    if value == "":
                        target[key] = []
                    else:
                        target.setdefault(key, []).append(value)
    return merged


def all_units():
    return sorted({p.name for d in UNIT_DIRS if d.is_dir() for p in d.glob("*.service")})


def allow_lines(kind):
    rows = []
    for raw in ALLOW.read_text().splitlines():
        line = raw.split("#", 1)[0].split()
        if line and line[0] == kind:
            rows.append(tuple(line[1:]))
    return rows


def generated_drop_ins():
    """{unit: [drop-in path]} that stage-display.py writes for a kiosk image."""
    temp = tempfile.TemporaryDirectory(prefix="display-drop-ins-")
    base = Path(temp.name)
    (base / "assets").mkdir()
    (base / "assets/index.html").write_text("<!doctype html>\n")
    subprocess.run([sys.executable, "-I", str(STAGE), str(base / "assets"), str(TEXT), str(base / "gen"),
                    str(base / "record.json"), str(base / "manifest"), str(base / "kiosk")], check=True)
    found = {}
    for f in (base / "gen/etc/systemd/system").glob("*.d/*.conf"):
        found.setdefault(f.parent.name[:-2], []).append(f)
    return temp, found


# --- udev ---------------------------------------------------------------
TOKEN = re.compile(r'([A-Z_]+)(\{[^}]*\})?\s*(==|!=|\+=|-=|:=|=)\s*"([^"]*)"')


def rules(path):
    text = path.read_text().replace("\\\n", " ")
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield TOKEN.findall(line)


def udev_match(pattern, value):
    return any(fnmatch.fnmatchcase(value, alt) for alt in pattern.split("|"))


def can_match_card(tokens):
    """False only when a rule's SUBSYSTEM= or KERNEL= match excludes an amdgpu card node."""
    for key, attr, op, value in tokens:
        if op not in ("==", "!="):
            continue
        want = {"SUBSYSTEM": "drm", "KERNEL": "card1"}.get(key)
        if want is not None and udev_match(value, want) != (op == "=="):
            return False
    return True


def card_rule_grants():
    found = []
    for directory in RULE_DIRS:
        for path in sorted(directory.glob("*.rules")) if directory.is_dir() else ():
            for tokens in rules(path):
                assigns = sorted(f'{k}{a}{op}"{v}"' for k, a, op, v in tokens if op not in ("==", "!="))
                if assigns and can_match_card(tokens):
                    found.append((path.name, *assigns))
    return found


# --- groups -------------------------------------------------------------
def containerfile_users():
    users, members = set(), set()
    for line in (TEXT / "Containerfile").read_text().splitlines():
        if "useradd" not in line:
            continue
        argv = [a for a in line.split("useradd", 1)[1].split(";")[0].split("&&")[0].split() if a != "\\"]
        name = argv[-1]
        primary = name if "--user-group" in argv else argv[argv.index("--gid") + 1]
        users.add((name, primary))
        if "--groups" in argv:
            members |= {(name, g) for g in argv[argv.index("--groups") + 1].split(",")}
    return users, members


# --- devices ------------------------------------------------------------
def device_grants(name, extra=()):
    s = effective(name, extra).get("Service", {})
    policy = (s.get("DevicePolicy") or [""])[-1]
    if not policy:
        policy = "closed" if (s.get("PrivateDevices") or ["no"])[-1] == "yes" else "auto"
    devices = {tuple(v.split()) for v in s.get("DeviceAllow", [])}
    if policy != "auto" or devices:
        if (s.get("ProtectClock") or ["no"])[-1] == "yes":
            devices.add(("char-rtc", "r"))
        if any(k in s for k in ("LoadCredentialEncrypted", "SetCredentialEncrypted")):
            devices.add(("char-tpm", "rw"))
        if any(k in s for k in ("RootImage", "MountImages")):
            devices.add(("/dev/loop-control", "rw"))
    return policy, devices


class GrantsTests(unittest.TestCase):
    """The one check: every grant in the image source is on grants.allow, and nothing else."""

    @classmethod
    def setUpClass(cls):
        cls.temp, cls.generated = generated_drop_ins()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_kiosk_unit_grants_are_exactly_the_allowlist(self):
        s = effective(KIOSK_UNIT)["Service"]
        unknown = set(s) - set(GRANT_KEYS) - set(FIXED) - NEUTRAL
        self.assertEqual(unknown, set(), "unreviewed directive in the kiosk unit")
        granted = set()
        for key in GRANT_KEYS:
            if key in s:
                tokens = [t for v in s[key] for t in v.split()]
                granted |= {(key, t) for t in tokens} if tokens else {(key, "")}
        listed = {(k, (v[0] if v else "")) for k, *v in allow_lines("kiosk")}
        self.assertEqual(granted, listed)

    def test_kiosk_confinement_is_fixed(self):
        s = effective(KIOSK_UNIT)["Service"]
        for key, value in FIXED.items():
            self.assertEqual(s.get(key), value, key)

    def test_every_unit_device_access_is_on_the_allowlist(self):
        policies, devices = set(), set()
        for name in all_units():
            policy, granted = device_grants(name, self.generated.get(name, ()))
            policies.add((name, policy))
            devices |= {(name, *d) for d in granted}
        build = (TEXT / "build.sh").read_text()
        (line,) = [l for l in build.splitlines() if "DeviceAllow=" in l]
        self.assertIn("darkbloom-offline-calibration.service.d/20-device.conf", line)
        self.assertIn("DeviceAllow=%s rw\\n' \"$esp_device\"", line)
        devices.add(("darkbloom-offline-calibration.service", "ESP_DEVICE", "rw"))
        self.assertEqual(policies, set(allow_lines("policy")))
        self.assertEqual(devices, set(allow_lines("device")))

    def test_no_unit_grants_a_device_class(self):
        for name in all_units():
            _, granted = device_grants(name, self.generated.get(name, ()))
            for spec, _ in granted:
                self.assertFalse(spec.startswith(("char-", "block-")), (name, spec))

    def test_card_node_udev_rules_are_exactly_the_allowlist(self):
        listed = {(row[0], *sorted(row[1:])) for row in allow_lines("udev")}
        self.assertEqual(set(card_rule_grants()), listed)

    def test_group_memberships_are_exactly_the_allowlist(self):
        users, members = containerfile_users()
        self.assertEqual(users, set(allow_lines("user")))
        self.assertEqual(members, set(allow_lines("member")))
        unit_groups = {(n, *s["SupplementaryGroups"][-1].split()) for n in all_units()
                       for s in [effective(n, self.generated.get(n, ())).get("Service", {})]
                       if s.get("SupplementaryGroups")}
        self.assertEqual(unit_groups, set(allow_lines("unit-groups")))
        for tool in ("usermod", "gpasswd", "adduser", "groupmems"):
            for path in (TEXT / "Containerfile", TEXT / "build.sh"):
                self.assertNotIn(tool, path.read_text(), (tool, path))

    def test_kiosk_tree_is_the_listed_packages(self):
        packages, excluded = KIOSK_ROOT.parse_allow(ALLOW.read_text())
        self.assertTrue({"cage", "cog", "libwlroots-0.18", "libwpewebkit-2.0-1", "libseat1"} <= set(packages))
        self.assertTrue({"seatd", "xwayland", "bubblewrap", "xdg-dbus-proxy"} <= set(excluded))
        for name in packages:
            self.assertNotIn(name, ("seatd", "xwayland", "bash", "dash", "coreutils", "busybox", "systemd", "dbus"))
        source = (TEXT / "Containerfile").read_text()
        stage = source.split("FROM ${BASE} AS kiosk-root", 1)[1].split("\nFROM ${BASE}\n", 1)[0]
        self.assertIn("python3 -I /kiosk-build/kiosk-root.py /kiosk-build/grants.allow /out", stage)
        # The script imports tempfile, which python3-minimal does not ship.
        self.assertIn("import tempfile", (TEXT / "scripts/kiosk-root.py").read_text())
        self.assertIn("--no-install-recommends ca-certificates python3 ;;", stage)
        self.assertNotIn("python3-minimal", stage)
        self.assertIn('test -z "$(getcap -r /out)"', stage)
        self.assertEqual(source.count("COPY --from=kiosk-root"), 1)
        self.assertIn("COPY --from=kiosk-root /out/ /\n", source)


GRANT_KEYS = ("User", "Group", "SupplementaryGroups", "DynamicUser", "CapabilityBoundingSet", "AmbientCapabilities",
              "RootDirectory", "RootImage", "MountImages", "BindPaths", "BindReadOnlyPaths", "ReadWritePaths",
              "TemporaryFileSystem", "ExecPaths", "RestrictAddressFamilies", "RuntimeDirectory", "StateDirectory",
              "CacheDirectory", "LogsDirectory", "ConfigurationDirectory", "LoadCredential", "ImportCredential",
              "SetCredential", "JoinsNamespaceOf", "NetworkNamespacePath", "IPCNamespacePath", "IPAddressAllow")
FIXED = {
    "NoNewPrivileges": ["yes"], "ProtectSystem": ["strict"], "ProtectHome": ["yes"], "PrivateTmp": ["disconnected"],
    "PrivateDevices": ["yes"], "DevicePolicy": ["strict"], "PrivateNetwork": ["yes"], "PrivateIPC": ["yes"],
    "PrivatePIDs": ["yes"], "IPAddressDeny": ["any"], "NoExecPaths": ["+/"], "ProtectKernelTunables": ["yes"],
    "ProtectKernelModules": ["yes"], "ProtectKernelLogs": ["yes"], "ProtectControlGroups": ["strict"],
    "ProtectHostname": ["yes"], "ProtectProc": ["invisible"], "LockPersonality": ["yes"],
    "RestrictRealtime": ["yes"], "RestrictSUIDSGID": ["yes"], "RestrictNamespaces": ["yes"],
    "SystemCallArchitectures": ["native"],
    "SystemCallFilter": ["@system-service", "~@debug @mount @module @raw-io @reboot @swap @clock"],
    "StandardOutput": ["null"], "StandardError": ["null"], "KillMode": ["control-group"], "UMask": ["0077"],
    "LimitCORE": ["0"],
}
NEUTRAL = {"Environment", "UnsetEnvironment", "ExecStart", "Restart", "RestartSec", "TimeoutStopSec", "Nice",
           "CPUWeight", "MemoryMax", "DeviceAllow"}
ENVIRONMENT = {
    "HOME=/tmp", "XDG_RUNTIME_DIR=/tmp", "TMPDIR=/tmp", "XDG_CACHE_HOME=/tmp/cache", "XDG_DATA_HOME=/tmp/data",
    "XDG_CONFIG_HOME=/tmp/config", "LIBSEAT_BACKEND=noop", "WLR_BACKENDS=drm", "WLR_DRM_DEVICES=/dev/dri/display",
    "WLR_RENDERER=pixman", "LIBGL_ALWAYS_SOFTWARE=1", "WEBKIT_SKIA_ENABLE_CPU_RENDERING=1", "JSC_useJIT=false",
    "JSC_useWasm=false", "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1", "GST_REGISTRY_FORK=no",
    "GSETTINGS_BACKEND=memory", "COG_PLATFORM_WL_VIEW_FULLSCREEN=1",
}


def systemd_escape_path(path):
    out = []
    for i, ch in enumerate(path.strip("/")):
        if ch == "/":
            out.append("-")
        elif ch.isalnum() or ch in ":_" or (ch == "." and i > 0):
            out.append(ch)
        else:
            out.append("\\x%02x" % ord(ch))
    return "".join(out)


class KioskUnitTests(unittest.TestCase):
    def setUp(self):
        self.kiosk = effective(KIOSK_UNIT)
        self.service = self.kiosk["Service"]

    def test_kiosk_starts_only_with_assets_the_display_node_and_after_the_census(self):
        u = self.kiosk["Unit"]
        device = "dev-" + systemd_escape_path("darkbloom-display") + ".device"
        self.assertEqual(device, r"dev-darkbloom\x2ddisplay.device")
        self.assertIn("/usr/share/darkbloom/display/index.html", u["ConditionPathExists"])
        self.assertEqual(u["BindsTo"], [device])
        self.assertTrue({device, "dbnode-boot-health.service", "dbnode-gpu.service"} <= words(u["After"]))
        self.assertEqual(self.kiosk["Install"]["WantedBy"], ["multi-user.target"])
        self.assertEqual(set(self.kiosk), {"Unit", "Service", "Install"})
        self.assertEqual(set(u), {"Description", "ConditionPathExists", "BindsTo", "After"})

    def test_display_node_names_agree(self):
        # udev SYMLINK -> DeviceAllow (host path, resolved by PID 1) -> BindPaths source;
        # BindPaths destination -> WLR_DRM_DEVICES (a real node, opened with O_NOFOLLOW).
        rule = [t for t in next(rules(DISPLAY / "etc/udev/rules.d" / KIOSK_RULE))]
        (symlink,) = [v for k, a, op, v in rule if k == "SYMLINK"]
        (bind,) = self.service["BindPaths"]
        source, destination = bind.split(":")
        self.assertEqual(source, "/dev/" + symlink)
        self.assertIn(f"/dev/{symlink} rw", self.service["DeviceAllow"])
        self.assertIn(f"WLR_DRM_DEVICES={destination}", words(self.service["Environment"]))
        self.assertTrue(destination.startswith("/dev/dri/"))

    def test_kiosk_environment_and_command(self):
        self.assertEqual(words(self.service["Environment"]), ENVIRONMENT)
        self.assertTrue({"WEBKIT_INSPECTOR_SERVER", "WEBKIT_INSPECTOR_HTTP_SERVER", "DISPLAY",
                         "WAYLAND_DISPLAY"} <= words(self.service["UnsetEnvironment"]))
        (command,) = self.service["ExecStart"]
        argv = command.split()
        self.assertEqual(argv[:4], ["/usr/bin/cage", "--", "/usr/bin/cog", "--platform=wl"])
        for flag in ("--allow-file-access-from-file-urls=true", "--allow-universal-access-from-file-urls=false",
                     "--enable-developer-extras=false"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[-1], "file:///usr/share/darkbloom/display/index.html?feed=file:///run/darkbloom/display/live.json")
        for forbidden in ("--automation", "--ignore-tls-errors", "--proxy", "--web-extensions-dir", "--enable-sandbox", "-s"):
            self.assertFalse(any(a == forbidden or a.startswith(forbidden + "=") for a in argv), forbidden)
        for key in ("ExecStartPre", "ExecStartPost", "ExecStop", "ExecReload"):
            self.assertNotIn(key, self.service, key)

    def test_programs_and_mount_points_exist_in_the_tree(self):
        # Binds need a mount point in the read-only tree; executables resolve inside it.
        self.assertEqual(self.service["RootDirectory"], [KIOSK_TREE])
        self.assertEqual("/" + KIOSK_ROOT.TREE, KIOSK_TREE)
        points = set(KIOSK_ROOT.MOUNT_POINTS)
        for value in self.service["BindReadOnlyPaths"]:
            for path in value.split():
                inside = path.split(":")[-1].lstrip("/")
                self.assertTrue(inside in points or inside.startswith("run/"), inside)
        self.assertTrue({"dev", "proc", "sys", "run", "tmp", "var/tmp"} <= points)

    def test_old_design_is_gone(self):
        self.assertFalse((UNITS / "seatd.service").exists())
        for name in all_units():
            text = "\n".join(l for d in UNIT_DIRS for p in [d / name] if p.is_file()
                             for l in p.read_text().splitlines() if not l.lstrip().startswith("#"))
            self.assertNotIn("seatd", text, name)
            self.assertNotIn("char-drm", text, name)
            self.assertNotIn("char-tty", text, name)
        self.assertNotIn("LIBSEAT_BACKEND=seatd", (UNITS / KIOSK_UNIT).read_text())
        containerfile = (TEXT / "Containerfile").read_text()
        self.assertNotIn("SEATD_VERSION", containerfile)
        self.assertNotIn('"seatd=', containerfile)
        self.assertNotIn("render,video", containerfile)
        users, members = containerfile_users()
        self.assertNotIn("video", {g for _, g in members})
        llama = effective("dbnode-llama.service")["Service"]
        self.assertEqual(llama["SupplementaryGroups"], ["render"])
        self.assertEqual(sorted(llama["DeviceAllow"]), ["/dev/dri/renderD128 rw", "/dev/kfd rw"])


class CardNodeRuleTests(unittest.TestCase):
    def test_rule_names_only_the_amdgpu_primary_node_and_is_final(self):
        (tokens,) = list(rules(DISPLAY / "etc/udev/rules.d" / KIOSK_RULE))
        matches = {(k + a, op, v) for k, a, op, v in tokens if op in ("==", "!=")}
        self.assertEqual(matches, {("ACTION", "!=", "remove"), ("SUBSYSTEM", "==", "drm"),
                                   ("ENV{DEVTYPE}", "==", "drm_minor"), ("KERNEL", "==", "card[0-9]*"),
                                   ("DRIVERS", "==", "amdgpu")})
        assigns = {(k + a, op, v) for k, a, op, v in tokens if op not in ("==", "!=")}
        self.assertIn(("OWNER", ":=", "dbdisplay"), assigns)
        (mode,) = [v for k, op, v in assigns if k == "MODE"]
        self.assertEqual(int(mode, 8) & 0o077, 0)
        self.assertIn(("TAG", "-=", "uaccess"), assigns)
        self.assertIn(("TAG", "+=", "systemd"), assigns)
        self.assertFalse(any(k == "GROUP" or k == "RUN" for k, _, _ in assigns))
        self.assertFalse(udev_match("card[0-9]*", "renderD128"))

    def test_rule_runs_after_uaccess_tagging_and_before_the_uaccess_builtin(self):
        # 70-uaccess.rules adds the tag; 73-seat-late.rules runs the ACL builtin for tagged nodes.
        self.assertLess("70-uaccess.rules", KIOSK_RULE)
        self.assertLess("71-seat.rules", KIOSK_RULE)
        self.assertLess(KIOSK_RULE, "73-seat-late.rules")
        self.assertEqual([p.name for p in (DISPLAY / "etc/udev/rules.d").iterdir()], [KIOSK_RULE])


class KioskRootScriptTests(unittest.TestCase):
    @staticmethod
    def compare(left, op, right):
        a, b = tuple(map(int, left.split("."))), tuple(map(int, right.split(".")))
        return {"<<": a < b, "<=": a <= b, "=": a == b, ">=": a >= b, ">>": a > b}[op]

    def control(self, **extra):
        base = {
            "cage": {"Version": "1.0", "Depends": "libc (>= 2.0), xwayland"},
            "cog": {"Version": "1.0", "Depends": "libc, libweb | libother, fonts-x | fonts"},
            "libc": {"Version": "2.1"},
            "libweb": {"Version": "3.0", "Pre-Depends": "libc (>= 2.1)", "Depends": "bwrap"},
            "fontpack": {"Version": "1.0", "Provides": "fonts"},
        }
        base.update(extra)
        return base

    def test_accepts_the_closure_with_reviewed_exclusions(self):
        KIOSK_ROOT.check_closure(self.control(), {"xwayland": "x", "bwrap": "x"}, self.compare)

    def test_rejects_gaps_extras_versions_and_stale_exclusions(self):
        cases = {
            "missing dependency": (self.control(), {"xwayland": "x"}),
            "unneeded package": (self.control(extra={"Version": "1.0"}), {"xwayland": "x", "bwrap": "x"}),
            "stale exclusion": (self.control(), {"xwayland": "x", "bwrap": "x", "seatd": "x"}),
            "version too old": (self.control(libc={"Version": "1.9"}), {"xwayland": "x", "bwrap": "x"}),
        }
        for label, (control, excluded) in cases.items():
            with self.subTest(label), self.assertRaises(SystemExit):
                KIOSK_ROOT.check_closure(control, excluded, self.compare)

    def test_allowlist_parser_rejects_duplicates_and_needs_cage_and_cog(self):
        with self.assertRaises(SystemExit):
            KIOSK_ROOT.parse_allow("package cage 1\npackage cog 1\nexclude cage dup\n")
        with self.assertRaises(SystemExit):
            KIOSK_ROOT.parse_allow("package cage 1\n")
        packages, excluded = KIOSK_ROOT.parse_allow("kiosk User x\npackage cage 1.0-1\npackage cog 2:1.0\nexclude seatd noop\n")
        self.assertEqual((packages, excluded), ({"cage": "1.0-1", "cog": "2:1.0"}, {"seatd": "noop"}))

    def test_builder_tools_never_enter_the_tree(self):
        packages, _ = KIOSK_ROOT.parse_allow(ALLOW.read_text())
        tools = KIOSK_ROOT.tool_versions(packages)
        self.assertEqual(tools[0], "fontconfig=" + packages["fontconfig-config"])
        for tool in tools:
            self.assertNotIn(tool.split("=")[0], packages)


class FeedDirectoryTests(unittest.TestCase):
    def test_tmpfiles_match_boot_health_and_contract(self):
        lines = [l.split() for l in (DISPLAY / "etc/tmpfiles.d/darkbloom-display.conf").read_text().splitlines()
                 if l and not l.startswith("#")]
        self.assertEqual(lines, [["d", "/run/darkbloom", "0750", "root", "dbnode", "-", "-"],
                                 ["d", "/run/darkbloom/display", "2750", "dbnode", "dbdisplay", "-", "-"]])
        health = unit(TEXT / "rootfs/etc/systemd/system/dbnode-boot-health.service")["Service"]
        self.assertEqual((health["User"], health["Group"], health["RuntimeDirectory"], health["RuntimeDirectoryMode"]),
                         (["root"], ["dbnode"], ["darkbloom"], ["0750"]))


class NoAssetsImageTests(unittest.TestCase):
    def test_always_copied_rootfs_has_no_kiosk_file(self):
        for base in (ROOT / "nodeos/rootfs", TEXT / "rootfs"):
            for relative in KIOSK_FILES:
                self.assertFalse((base / relative).exists(), base / relative)
            self.assertEqual(list(base.rglob("*display*")), [])
            self.assertEqual(list(base.rglob("seatd*")), [])
            self.assertEqual(list(base.rglob("kiosk*")), [])
        agent = unit(TEXT / "rootfs/etc/systemd/system/dbnode.service")["Service"]
        self.assertEqual(words(agent["ReadWritePaths"]), {"/run/dbnode-engine", "/run/dbnode-control"})
        self.assertEqual(words(agent["SupplementaryGroups"]), {"tss", "dbjobs"})
        self.assertNotIn("-display-dir", agent["ExecStart"][0])

    def test_build_stages_kiosk_files_only_with_the_page(self):
        source = (TEXT / "build.sh").read_text()
        self.assertEqual(source.count("stage-display.py"), 1)
        guard = source.split("stage-display.py", 1)[0].rsplit("\n", 2)[-2]
        self.assertEqual(guard.strip(), "if [[ $DISPLAY_KIOSK == 1 ]]; then")
        self.assertIn("DISPLAY_KIOSK=0\n", source)
        self.assertIn('if [[ -n $DISPLAY_ASSETS ]]; then', source)
        self.assertIn('"$B/kiosk"', source.split("stage-display.py", 1)[1].split("\n", 1)[0])
        self.assertIn('mkdir -p "$B/apt" "$B/keyrings" "$B/kiosk"', source)

    def test_image_check_proves_absence_and_kiosk_adds_no_privilege(self):
        source = (TEXT / "Containerfile").read_text()
        absent = source.split("! getent passwd dbdisplay", 1)[1].split("fi \\", 1)[0]
        for relative in KIOSK_FILES + ("usr/lib/darkbloom/kiosk-root", "usr/bin/cage", "usr/bin/cog", "usr/sbin/seatd"):
            self.assertIn("/" + relative, absent)
        self.assertIn("0) test ! -e /usr/lib/darkbloom/kiosk-root ;;", source)
        for needed in ("'find / -xdev -type f \\( -perm -4000 -o -perm -2000 \\) -print | sort'",
                       "'getcap -r /usr /etc /var /opt /srv /root /home 2>/dev/null | sort'",
                       "-path '*.wants/*' -o -path '*.requires/*'", "test -x /usr/sbin/getcap",
                       "diff /var/tmp/kiosk-privileges.before /var/tmp/kiosk-privileges.after",
                       'test "$(id -nG dbdisplay)" = dbdisplay', 'test "$(id -nG dbengine)" = "dbjobs render"',
                       'test -z "$(getent group video | cut -d: -f4)"',
                       "test -z \"$(dpkg-query -W -f='${Package}\\n' cage cog seatd libseat1 xwayland 2>/dev/null)\""):
            self.assertIn(needed, source)
        # The before snapshot precedes the tree and the user; the after snapshot follows both.
        before = source.index("/var/tmp/kiosk-privileges.before ;;")
        self.assertLess(before, source.index("COPY --from=kiosk-root"))
        self.assertLess(source.index("COPY --from=kiosk-root"), source.index("useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin dbdisplay"))
        (line,) = [l for l in source.splitlines() if "useradd" in l and "dbdisplay" in l]
        self.assertNotIn("--groups", line)
        self.assertIn("--shell /usr/sbin/nologin", line)
        first_users = source.split("# AMD PMF opens", 1)[0]
        self.assertNotIn("useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin dbdisplay", first_users)
        # The tree's own passwd and group carry the host uid and gid.
        self.assertIn('"$(id -u dbdisplay)" "$(id -g dbdisplay)" >"$kiosk/etc/passwd"', source)
        self.assertIn('>"$kiosk/etc/group"', source)

    def test_kiosk_enablement_and_assets_check_are_kept(self):
        source = (TEXT / "Containerfile").read_text()
        for pin in ('ARG DISPLAY_KIOSK=0', 'systemctl enable dbnode-display.service',
                    'sha256sum -c --quiet /usr/share/darkbloom/display-assets.sha256'):
            self.assertIn(pin, source)
        self.assertEqual(source.count("ARG DISPLAY_KIOSK=0"), 2)

    def test_console_and_login_masks_are_kept(self):
        masks = (TEXT / "Containerfile").read_text().split("systemctl mask getty@.service", 1)[1]
        for name in ("serial-getty@.service", "autovt@.service", "console-getty.service", "container-getty@.service",
                     "debug-shell.service", "ssh.service", "sshd.service", "ssh.socket"):
            self.assertIn(" " + name, masks)


GOOD_DEVICE = {
    "v": 1, "hostname": "example-halo", "owner_user": "operator",
    "host_partuuid": "11111111-2222-4333-8444-555555555555", "host_root_uuid": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    "esp_mount": "/efi", "esp_device": "/dev/nvme1n1p2", "esp_partuuid": "99999999-8888-4777-8666-555555555555",
    "esp_disk": "/dev/nvme1n1", "esp_partition": 2, "factory_efi_dir": "EFI/factory-shim",
    "factory_boot_label": "Factory Secure Boot", "mok_cert_sha256": "a" * 64, "wifi_iface": "wlp8s0",
}


class KernelCommandLineTests(unittest.TestCase):
    def test_option_is_appended_for_kiosk_images_only(self):
        source = (TEXT / "build.sh").read_text()
        self.assertEqual(source.count(KIOSK_CMDLINE), 1)
        self.assertIn(f"KIOSK_CMDLINE={KIOSK_CMDLINE}\n", source)
        self.assertIn('        KIOSK_OPTION=" $KIOSK_CMDLINE"\n', source)
        self.assertIn('panic=10 quiet loglevel=4$KIOSK_OPTION" >"$OUT/options"', source)

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64",
                         "build.sh runs only on x86_64 Linux")
    def test_options_step_output(self):
        outputs = {}
        for kiosk in (0, 1):
            with tempfile.TemporaryDirectory(prefix="options-") as temp:
                work = Path(temp) / "work"
                out = work / "out"
                out.mkdir(parents=True)
                device = (json.dumps(GOOD_DEVICE, sort_keys=True, separators=(",", ":")) + "\n").encode()
                (out / "device.json").write_bytes(device)
                (out / "build-inputs.json").write_text(json.dumps(dict(
                    device_config_sha256=hashlib.sha256(device).hexdigest(), wifi_mode="embedded", display_kiosk=kiosk)))
                (out / "root.roothash").write_text("1" * 64 + "\n")
                (out / "models.roothash").write_text("2" * 64 + "\n")
                env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "NODEOS_TEXT_WORK": str(work), "ID": "fixture-001"}
                result = subprocess.run(["bash", str(TEXT / "build.sh"), "options"], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs[kiosk] = (out / "options").read_text()
        self.assertNotIn("drm_kms_helper", outputs[0])
        self.assertTrue(outputs[0].endswith(" quiet loglevel=4\n"))
        self.assertEqual(outputs[1], outputs[0][:-1] + " " + KIOSK_CMDLINE + "\n")
        self.assertEqual(outputs[1].split().count(KIOSK_CMDLINE), 1)


class StagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="display-stage-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "assets"
        (self.source / "fonts").mkdir(parents=True)
        (self.source / "index.html").write_text("<!doctype html><title>fixture</title>\n")
        (self.source / "grid-live.js").write_text("// fixture\n")
        (self.source / "fonts/Fixture-Regular.woff2").write_bytes(b"\0fixture")

    def stage(self):
        generated, kiosk = self.base / "generated", self.base / "kiosk"
        shutil.rmtree(generated, ignore_errors=True)
        shutil.rmtree(kiosk, ignore_errors=True)
        generated.mkdir()
        record, manifest = self.base / "record.json", self.base / "manifest.sha256"
        result = subprocess.run([sys.executable, "-I", str(STAGE), str(self.source), str(TEXT), str(generated),
                                 str(record), str(manifest), str(kiosk)], capture_output=True, text=True)
        return result, generated, record, manifest

    def test_copy_manifest_record_units_and_drop_in_agree(self):
        result, generated, record, manifest = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = json.loads(record.read_text())
        self.assertEqual([r["path"] for r in rows["files"]], ["fonts/Fixture-Regular.woff2", "grid-live.js", "index.html"])
        in_image = (generated / "usr/share/darkbloom/display-assets.sha256").read_bytes()
        self.assertEqual(in_image, manifest.read_bytes())
        self.assertEqual(rows["manifest_sha256"], hashlib.sha256(in_image).hexdigest())
        self.assertEqual(in_image.decode().splitlines(),
                         [f"{r['sha256']}  /usr/share/darkbloom/display/{r['path']}" for r in rows["files"]])
        copied = generated / "usr/share/darkbloom/display/fonts/Fixture-Regular.woff2"
        self.assertEqual(copied.read_bytes(), b"\0fixture")
        self.assertEqual(stat.S_IMODE(copied.stat().st_mode), 0o644)
        for relative in KIOSK_FILES:
            self.assertTrue((generated / relative).exists(), relative)
        self.assertFalse((generated / "grants.allow").exists())
        staged = sorted(str(p.relative_to(generated)) for p in generated.rglob("*") if p.is_file()
                        and not str(p.relative_to(generated)).startswith("usr/share/darkbloom/display/"))
        self.assertEqual(staged, sorted(["etc/systemd/system/dbnode-display.service",
                                         "etc/systemd/system/dbnode.service.d/30-display.conf",
                                         "etc/tmpfiles.d/darkbloom-display.conf",
                                         "etc/udev/rules.d/72-darkbloom-display.rules",
                                         "usr/share/darkbloom/display-assets.sha256"]))
        kiosk = self.base / "kiosk"
        self.assertEqual(sorted(p.name for p in kiosk.iterdir()), ["grants.allow", "kiosk-root.py"])
        self.assertEqual((kiosk / "grants.allow").read_bytes(), ALLOW.read_bytes())
        self.assertEqual((kiosk / "kiosk-root.py").read_bytes(), KIOSK_ROOT_SCRIPT.read_bytes())
        base = unit(TEXT / "rootfs/etc/systemd/system/dbnode.service")["Service"]["ExecStart"][0]
        drop_in = parse((generated / "etc/systemd/system/dbnode.service.d/30-display.conf").read_text())["Service"]
        self.assertEqual(drop_in["ExecStart"][0], "")
        self.assertEqual(drop_in["ExecStart"][1].split(), base.split() + ["-display-dir", "/run/darkbloom/display"])
        self.assertEqual(len(drop_in["ExecStart"]), 2)
        self.assertEqual(drop_in["ReadWritePaths"], ["/run/darkbloom/display"])

    def test_rejects_links_hidden_names_and_missing_index(self):
        cases = {
            "symlink": lambda: os.symlink("/etc/hostname", self.source / "leak.txt"),
            "hidden": lambda: (self.source / ".git").mkdir(),
            "no-index": lambda: (self.source / "index.html").unlink(),
        }
        for label, mutate in cases.items():
            with self.subTest(label):
                self.setUp()
                mutate()
                result, generated, _, manifest = self.stage()
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(manifest.exists())
                self.assertFalse((generated / "usr/share/darkbloom/display-assets.sha256").exists())


if __name__ == "__main__":
    unittest.main()
