"""Static invariants of the optional display kiosk, and staging fixtures.

No compositor, browser, GPU or image build runs here. One check owns the proof
of the kiosk's reach: GrantsTests reads every grant the repository's image
source makes, with the same rules (scripts/kiosk_grants.py) that the image-build
check (scripts/check-image-grants.py) applies to the built root file system, and
compares them with display/grants.allow in both directions: the kiosk unit with
drop-ins, the identity, device access and guarded path settings of every unit of
every type, every udev rule line a DRM card node can reach, every tmpfiles line
that names a guarded object, every group membership and the kiosk tree's package
list. The other classes keep the confinement settings, ordering and staging from
silently regressing, and prove that an image built without the page has no kiosk
file.
"""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
TEXT = ROOT / "nodeos/text"
DISPLAY = TEXT / "display"
UNITS = DISPLAY / "etc/systemd/system"
SCRIPTS = TEXT / "scripts"
STAGE = SCRIPTS / "stage-display.py"
ALLOW = DISPLAY / "grants.allow"
KIOSK_UNIT = "dbnode-display@.service"
RECONCILE_UNIT = "dbnode-display-reconcile@.service"
KIOSK_RULE = "72-darkbloom-display.rules"
KIOSK_TREE = "/usr/lib/darkbloom/kiosk-root"
DBNODE = "/usr/lib/darkbloom/dbnode"
KIOSK_FILES = ("etc/systemd/system/dbnode-display@.service", "etc/systemd/system/dbnode-display-reconcile@.service",
               "etc/systemd/system/dbnode.service.d/30-display.conf", "etc/tmpfiles.d/darkbloom-display.conf",
               "etc/udev/rules.d/72-darkbloom-display.rules", "usr/share/darkbloom/display",
               "usr/share/darkbloom/display-assets.sha256", "etc/systemd/system/run-darkbloom-display\\x2ddiag.mount")
SOURCE_KINDS = ("kiosk", "capture", "reconcile", "joins", "activates", "policy", "device", "identity", "path", "udev", "tmpfiles")
CAPTURE_UNIT = "dbnode-display-proof@.service"
PROOF_FILES = ("etc/systemd/system/dbnode-display-proof@.service", "etc/systemd/system/dbnode-display-proof@.timer",
               "etc/systemd/system/dbnode-display@.service.d/40-proof.conf", "etc/tmpfiles.d/darkbloom-display-proof.conf")
# The display decision in the agent's source (one definition of these names).
DECISION_RS = ROOT / "poc-rs/crates/node/src/display.rs"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


KIOSK_ROOT = load("kiosk_root", SCRIPTS / "kiosk-root.py")
KG = load("kiosk_grants", SCRIPTS / "kiosk_grants.py")
CHECK = load("check_image_grants", SCRIPTS / "check-image-grants.py")


class SourceView:
    """The image root as the repository builds it: later roots are COPYed later."""

    def __init__(self, roots):
        self.roots = roots

    def entries(self, directory):
        found = {}
        for root in self.roots:
            base = root / directory
            if base.is_dir():
                for entry in base.iterdir():
                    found[entry.name] = "dir" if entry.is_dir() else "link" if entry.is_symlink() else "file"
        return found

    def read(self, path):
        for root in reversed(self.roots):
            if (root / path).is_file():
                return (root / path).read_text()
        raise FileNotFoundError(path)


class DictView:
    """A small image root from {path: text}; a value of None is a symlink."""

    def __init__(self, files):
        self.files = files

    def entries(self, directory):
        found = {}
        for path, text in self.files.items():
            if path.startswith(directory + "/"):
                first, _, rest = path[len(directory) + 1:].partition("/")
                found[first] = "dir" if rest else "link" if text is None else "file"
        return found

    def read(self, path):
        return self.files[path]


VIEW = PROOF_VIEW = NO_ASSETS_VIEW = None
_STAGED = None


def setUpModule():
    """Stage a kiosk image's generated files once, as build.sh does."""
    global VIEW, PROOF_VIEW, NO_ASSETS_VIEW, _STAGED
    _STAGED = tempfile.TemporaryDirectory(prefix="display-source-")
    base = Path(_STAGED.name)
    (base / "assets").mkdir()
    (base / "assets/index.html").write_text("<!doctype html>\n")
    for proof in ("0", "1"):
        subprocess.run([sys.executable, "-I", str(STAGE), str(base / "assets"), str(TEXT), str(base / f"generated-{proof}"),
                        str(base / f"record-{proof}.json"), str(base / f"manifest-{proof}"), str(base / f"kiosk-{proof}"),
                        proof], check=True)
    plain = [ROOT / "nodeos/rootfs", TEXT / "rootfs"]
    VIEW = SourceView(plain + [base / "generated-0"])
    PROOF_VIEW = SourceView(plain + [base / "generated-1"])
    NO_ASSETS_VIEW = SourceView(plain)


def tearDownModule():
    _STAGED.cleanup()


def allow(proof=False):
    return KG.allow_rows(ALLOW.read_text(), proof)


def kinds(rows, wanted):
    return {r for r in rows if r[0] in wanted}


def words(values):
    return {w for v in values for w in v.split()}


def unit(path):
    return KG.parse(Path(path).read_text())


def containerfile_users():
    users, members = set(), set()
    for line in (TEXT / "Containerfile").read_text().splitlines():
        if "useradd" not in line:
            continue
        argv = [a for a in line.split("useradd", 1)[1].split(";")[0].split("&&")[0].split() if a != "\\"]
        name = argv[-1]
        primary = name if "--user-group" in argv else argv[argv.index("--gid") + 1]
        users.add(("user", name, primary))
        if "--groups" in argv:
            members |= {("member", name, g) for g in argv[argv.index("--groups") + 1].split(",")}
    return users, members


def source_rows(view):
    rows, errors = KG.unit_rows(view)
    rows |= KG.udev_rows(view) | KG.tmpfiles_rows(view)
    # build.sh's only generated device grant: the ESP, in tpm-sealed images.
    build = (TEXT / "build.sh").read_text()
    (line,) = [l for l in build.splitlines() if "DeviceAllow=" in l]
    assert "darkbloom-offline-calibration.service.d/20-device.conf" in line, line
    assert "DeviceAllow=%s rw\\n' \"$esp_device\"" in line, line
    rows.add(("device", "darkbloom-offline-calibration.service", "ESP_DEVICE", "rw"))
    return rows, errors


class GrantsTests(unittest.TestCase):
    """The one check: every grant in the image source is on grants.allow, and nothing else."""

    def test_source_grants_are_exactly_the_allowlist(self):
        rows, errors = source_rows(VIEW)
        self.assertEqual(errors, [])
        self.assertEqual(KG.compare(rows, kinds(allow(), SOURCE_KINDS), "source"), [])

    def test_proof_image_grants_are_exactly_the_allowlist_with_its_proof_lines(self):
        rows, errors = source_rows(PROOF_VIEW)
        self.assertEqual(errors, [])
        self.assertEqual(KG.compare(rows, kinds(allow(True), SOURCE_KINDS), "proof source"), [])
        # The proof adds exactly the capture unit, its timer, the kiosk's
        # joinable /tmp, the frame file and grim; nothing else changes.
        plain, proof = kinds(allow(), SOURCE_KINDS), kinds(allow(True), SOURCE_KINDS)
        self.assertEqual(plain - proof, {("kiosk", "PrivateTmp", "disconnected")})
        for row in proof - plain:
            self.assertTrue(row == ("kiosk", "PrivateTmp", "yes") or row[0] == "capture"
                            or any("display-proof" in f for f in row), row)

    def test_image_without_the_page_has_exactly_the_non_kiosk_grants(self):
        rows, errors = source_rows(NO_ASSETS_VIEW)
        self.assertEqual(errors, [])
        expected = {r for r in kinds(allow(), SOURCE_KINDS)
                    if r[0] not in KG.DISPLAY_UNITS.values() and not KG.is_kiosk_only(r)}
        self.assertEqual(KG.compare(rows, expected, "no-assets source"), [])

    def test_group_memberships_are_exactly_the_allowlist(self):
        users, members = containerfile_users()
        self.assertEqual(users, kinds(allow(), ("user",)))
        self.assertEqual(members, kinds(allow(), ("member",)))
        for tool in ("usermod", "gpasswd", "adduser", "groupmems"):
            for path in (TEXT / "Containerfile", TEXT / "build.sh"):
                self.assertNotIn(tool, path.read_text(), (tool, path))

    def test_every_unit_type_and_drop_in_is_read(self):
        names = KG.unit_names(VIEW)
        self.assertIn("dbnode.service", names)
        # The return timer is staged by build.sh's RETURN_AFTER: a time keeps it
        # with its OnBootSec drop-in; never masks it, and its service stays.
        stage = load("stage_return_timer", SCRIPTS / "stage-return-timer.py")
        with tempfile.TemporaryDirectory(prefix="return-timer-") as tmp:
            for value, staged in (("25min", "25min"), ("007min", "7min"), ("120min", "120min"), ("never", "never")):
                generated = Path(tmp) / value
                self.assertEqual(stage.stage(value, generated), staged)
                view = SourceView(VIEW.roots + [generated])
                names = KG.unit_names(view)
                self.assertIn("nodeos-return.service", names)
                if value == "never":
                    self.assertNotIn("nodeos-return.timer", names)
                    self.assertEqual(os.readlink(generated / "etc/systemd/system/nodeos-return.timer"), "/dev/null")
                    self.assertFalse((generated / "etc/systemd/system/nodeos-return.timer.d").exists())
                else:
                    self.assertIn("nodeos-return.timer", names)
                    self.assertIn(f"OnBootSec={staged}\n",
                                  view.read("etc/systemd/system/nodeos-return.timer.d/after.conf"))
            for value in ("4min", "121min", "0min", "25", "25m", "forever", "never ", ""):
                with self.assertRaises(ValueError, msg=value):
                    stage.stage(value, Path(tmp) / "rejected")
        view = DictView({
            "etc/systemd/system/a.socket": "[Socket]\nDeviceAllow=char-drm rw\n",
            "etc/systemd/system/b.mount": "[Mount]\nWhat=/dev/dri/card0\nWhere=/mnt/x\n",
            "usr/lib/systemd/system/c.path": "[Path]\nPathExists=/run/darkbloom/display/live.json\n",
            "etc/systemd/system/d.device.d/x.conf": "[Unit]\nDescription=x\n",
            "etc/systemd/system/e.service.d/10-x.conf": "[Service]\nSupplementaryGroups=video\n",
            "etc/systemd/system/service.d/90-all.conf": "[Service]\nDeviceAllow=/dev/dri/card1 rw\n",
            "usr/lib/systemd/system/f.service": "[Service]\nUser=nobody\n",
            "etc/systemd/system/f.service": None,
        })
        self.assertEqual(KG.unit_names(view), ["a.socket", "b.mount", "c.path", "d.device", "e.service"])
        rows, _ = KG.unit_rows(view)
        self.assertIn(("device", "a.socket", "char-drm", "rw"), rows)
        self.assertIn(("path", "b.mount", "What", "/dev/dri/card0"), rows)
        self.assertIn(("path", "c.path", "PathExists", "/run/darkbloom/display/live.json"), rows)
        self.assertIn(("identity", "e.service", "-", "-", "video"), rows)
        self.assertIn(("device", "e.service", "/dev/dri/card1", "rw"), rows)  # type-wide drop-in
        self.assertFalse([r for r in rows if r[1] == "f.service"])  # masked in /etc
        card, _ = KG.unit_rows(view, card_only=True)
        self.assertEqual({r for r in card if r[0] == "device"},
                         {("device", "a.socket", "char-drm", "rw"), ("device", "e.service", "/dev/dri/card1", "rw")})

    def test_no_unit_grants_a_device_class(self):
        rows, _ = source_rows(VIEW)
        for row in kinds(rows, ("device",)):
            self.assertFalse(row[2].startswith(("char-", "block-")), row)

    def test_package_rows_name_no_repository_file(self):
        repository = set(KG.unit_names(VIEW)) | set(KG.overlay(VIEW, KG.RULE_DIRS)) | set(KG.overlay(VIEW, KG.TMPFILES_DIRS))
        for row in allow():
            if row[0].startswith("package-") and row[0] != "package":
                self.assertIn(row[0], ("package-device", "package-udev", "package-path", "package-tmpfiles"), row)
                self.assertNotIn(row[1], repository, row)

    def test_kiosk_tree_is_the_listed_packages(self):
        packages, excluded = KIOSK_ROOT.parse_allow(ALLOW.read_text(), False)
        proof_packages, proof_excluded = KIOSK_ROOT.parse_allow(ALLOW.read_text(), True)
        self.assertNotIn("grim", packages)
        self.assertEqual((set(proof_packages) - set(packages), proof_excluded), ({"grim"}, excluded))
        self.assertTrue({"cage", "cog", "libwlroots-0.18", "libwpewebkit-2.0-1", "libseat1"} <= set(packages))
        self.assertTrue({"seatd", "xwayland", "bubblewrap", "xdg-dbus-proxy"} <= set(excluded))
        for name in packages:
            self.assertNotIn(name, ("seatd", "xwayland", "bash", "dash", "coreutils", "busybox", "systemd", "dbus"))
        source = (TEXT / "Containerfile").read_text()
        stage = source.split("FROM ${BASE} AS kiosk-root", 1)[1].split("\nFROM ${BASE}\n", 1)[0]
        self.assertIn('python3 -I /kiosk-build/kiosk-root.py /kiosk-build/grants.allow /out "$DISPLAY_PROOF"', stage)
        self.assertIn('case "$DISPLAY_KIOSK$DISPLAY_PROOF" in', stage)
        self.assertIn("00) test -z", stage)
        self.assertIn("10|11) apt-get update", stage)
        # The script imports tempfile, which python3-minimal does not ship.
        self.assertIn("import tempfile", (TEXT / "scripts/kiosk-root.py").read_text())
        self.assertIn("--no-install-recommends ca-certificates python3 ;;", stage)
        self.assertNotIn("python3-minimal", stage)
        self.assertIn('test -z "$(getcap -r /out)"', stage)
        self.assertEqual(source.count("COPY --from=kiosk-root"), 1)
        self.assertIn("COPY --from=kiosk-root /out/ /\n", source)


class GrantRulesTests(unittest.TestCase):
    """The reading rules themselves, on small fixtures."""

    def test_any_card_minor_matches(self):
        for pattern, op, expected in (("card0", "==", None), ("card[0-9]*", "==", True), ("card*", "==", True),
                                      ("c*", "==", True), ("*", "==", True), ("card17|card3", "==", None),
                                      ("renderD*", "==", False), ("renderD*", "!=", True), ("card0", "!=", None),
                                      ("tty[0-9]*", "==", False)):
            with self.subTest(pattern=pattern, op=op):
                self.assertEqual(KG.card_verdict([("KERNEL", "", op, pattern)]), expected)
        self.assertFalse(KG.card_verdict([("SUBSYSTEM", "", "==", "pci")]))
        self.assertTrue(KG.card_verdict([("SUBSYSTEM", "", "!=", "block|ubi")]))
        # The node is the amdgpu card node, so a parent driver of amdgpu is known;
        # any other driver match cannot be decided.
        self.assertTrue(KG.card_verdict([("SUBSYSTEM", "", "==", "drm"), ("DRIVERS", "", "==", "amdgpu")]))
        self.assertIsNone(KG.card_verdict([("SUBSYSTEM", "", "==", "drm"), ("DRIVERS", "", "==", "i915")]))
        self.assertIsNone(KG.card_verdict([("SUBSYSTEM", "", "==", "drm"), ("DRIVERS", "", "!=", "amdgpu")]))
        self.assertFalse(KG.card_verdict([("ACTION", "", "==", "remove")]))
        self.assertTrue(KG.card_verdict([("ACTION", "", "!=", "remove")]))

    def test_udev_rules_follow_goto_and_label(self):
        text = "\n".join([
            'ACTION=="remove", GOTO="a_end"',
            'KERNEL=="card0", MODE="0666"',
            'SUBSYSTEM!="block", GOTO="a_end"',
            'SYMLINK+="disk/by-x/$kernel"',
            'LABEL="a_end"',
            'SUBSYSTEM=="drm", GROUP="video"',
            'SUBSYSTEM=="sound", GROUP="audio"',
            'ENV{ID_X}=="1", GOTO="b_end"',
            'TAG+="uaccess"',
            'LABEL="b_end"',
        ])
        self.assertEqual(KG.card_rules(text), [['MODE="0666"'], ['GROUP="video"'], ['TAG+="uaccess"']])

    def test_guarded_paths(self):
        for value, guarded in (("/dev/dri/card0", True), ("/dev/dri", True), ("/dev/drivers", False),
                               ("-/run/darkbloom/display/live.json", True), ("/run/darkbloom", True),
                               ("/run/darkbloom-wifi", False), ("/run", False), ("+/usr/lib/darkbloom/kiosk-root", True),
                               ("/usr/lib/darkbloom", True), ("/usr/lib", False), ("/x:/dev/darkbloom-display", True),
                               ("/dev/char/226:0", True)):
            with self.subTest(value):
                self.assertEqual(KG.names_guarded(value), guarded)
        self.assertTrue(KG.names_guarded("darkbloom", "/run"))
        self.assertFalse(KG.names_guarded("darkbloom-calibration", "/run"))

    def test_devices_that_cover_the_card_node(self):
        for spec, covered in (("char-drm", True), ("char-*", True), ("char-d*", True), ("char-tty", False),
                              ("/dev/dri/card1", True), ("/dev/dri/renderD128", False), ("/dev/darkbloom-display", True),
                              ("/dev/char/226:1", True), ("/dev/char/226:128", False), ("block-*", False)):
            with self.subTest(spec):
                self.assertEqual(KG.covers_card(spec), covered)

    def test_tmpfiles_lines_that_name_guarded_objects(self):
        view = DictView({
            "usr/lib/tmpfiles.d/a.conf": "d /run/lock 0755 root root -\nz /dev/dri/card* 0666 - - -\n",
            "etc/tmpfiles.d/a.conf": "# overrides the package file\nZ /dev/* 0666 - - -\n",
            f"{KG.TREE}/usr/lib/tmpfiles.d/b.conf": "d /run/darkbloom/display 0777 - - -\n",
        })
        self.assertEqual(KG.tmpfiles_rows(view), {("tmpfiles", "a.conf", "Z", "/dev/*", "0666", "-", "-", "-"),
                                                  ("tmpfiles", "kiosk-root:b.conf", "d", "/run/darkbloom/display",
                                                   "0777", "-", "-", "-")})

    def test_group_file_memberships(self):
        self.assertEqual(KG.member_rows("video:x:44:\ntss:x:990:dbnode\nrender:x:991:dbengine,other\n"),
                         {("member", "dbnode", "tss"), ("member", "dbengine", "render"), ("member", "other", "render")})


class ImageCheckTests(unittest.TestCase):
    """check-image-grants.py on small image roots."""
    ALLOW = "\n".join([
        "device dbnode-display@.service /dev/dri/%i rw",
        "device dbnode-display@.service /dev/null rw",
        "policy dbnode-display@.service strict",
        "package-device systemd-logind.service char-drm rw",
        'udev 72-darkbloom-display.rules OWNER:="dbdisplay" MODE:="0600"',
        'package-udev 50-udev-default.rules GROUP="video"',
        "member dbnode tss",
        "",
    ])

    def files(self, kiosk):
        files = {
            "etc/group": "video:x:44:\ntss:x:990:dbnode\n",
            "usr/lib/systemd/system/systemd-logind.service": "[Service]\nDeviceAllow=char-drm rw\nDeviceAllow=char-input rw\n",
            "usr/lib/udev/rules.d/50-udev-default.rules": 'SUBSYSTEM=="drm", KERNEL!="renderD*", GROUP="video"\n'
                                                         'SUBSYSTEM=="sound", GROUP="audio"\n',
        }
        if kiosk:
            kiosk_unit = "\n".join(["[Service]"] + [f"{k}={v}" for k, values in KG.FIXED.items() for v in values]
                                   + ["DeviceAllow=/dev/dri/%i rw", "DeviceAllow=/dev/null rw"]) + "\n"
            files["etc/systemd/system/dbnode-display@.service"] = kiosk_unit
            files["etc/udev/rules.d/72-darkbloom-display.rules"] = ('SUBSYSTEM=="drm", KERNEL=="card[0-9]*", '
                                                                   'OWNER:="dbdisplay", MODE:="0600"\n')
        return files

    def test_matching_images_pass_in_both_modes(self):
        for kiosk in (True, False):
            with self.subTest(kiosk=kiosk):
                self.assertEqual(CHECK.check(DictView(self.files(kiosk)), self.ALLOW, kiosk), [])

    def test_package_grants_outside_the_list_fail(self):
        cases = {
            "rule": ("usr/lib/udev/rules.d/60-x.rules", 'KERNEL=="card0", MODE="0666"\n'),
            "unit": ("usr/lib/systemd/system/x.service", "[Service]\nDeviceAllow=char-* rw\n"),
            "path": ("usr/lib/systemd/system/y.service", "[Service]\nBindPaths=/dev/dri\n"),
            "tmpfiles": ("usr/lib/tmpfiles.d/z.conf", "z /dev/darkbloom-display 0666 - - -\n"),
            "group": ("etc/group", "video:x:44:someone\ntss:x:990:dbnode\n"),
        }
        for label, (path, text) in cases.items():
            with self.subTest(label):
                files = self.files(True)
                files[path] = text
                errors = CHECK.check(DictView(files), self.ALLOW, True)
                self.assertTrue(errors and all("not on grants.allow" in e for e in errors), errors)

    def test_a_kiosk_image_whose_card_node_gets_the_seat_acl_fails(self):
        files = self.files(True)
        files.update(CardNodeRuleTests.SEAT_RULES)
        errors = CHECK.check(DictView(files), self.ALLOW, True)
        self.assertTrue(any("uaccess builtin" in e for e in errors), errors)

    def test_missing_and_misconfigured_grants_fail(self):
        files = self.files(True)
        del files["usr/lib/udev/rules.d/50-udev-default.rules"]
        self.assertTrue(any("not granted" in e for e in CHECK.check(DictView(files), self.ALLOW, True)))
        files = self.files(True)
        files["etc/systemd/system/dbnode-display@.service"] += "PrivateNetwork=no\n"
        self.assertTrue(any("PrivateNetwork" in e for e in CHECK.check(DictView(files), self.ALLOW, True)))

    def test_tar_view_reads_the_export(self):
        with tempfile.TemporaryDirectory(prefix="image-tar-") as temp:
            path = Path(temp) / "rootfs.tar"
            with tarfile.open(path, "w") as tar:
                for name, text in self.files(True).items():
                    data = text.encode()
                    info = tarfile.TarInfo("./" + name)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
                link = tarfile.TarInfo("etc/systemd/system/masked.service")
                link.type, link.linkname = tarfile.SYMTYPE, "/dev/null"
                tar.addfile(link)
            with CHECK.TarView(path) as view:
                self.assertEqual(view.entries("etc/systemd/system"),
                                 {"dbnode-display@.service": "file", "masked.service": "link"})
                self.assertEqual(CHECK.check(view, self.ALLOW, True), [])

    def test_build_runs_the_check_on_every_image(self):
        source = (TEXT / "build.sh").read_text()
        rootfs = source.split("\nrootfs)\n", 1)[1].split("\n    ;;\n", 1)[0]
        check = 'python3 -I "$PROFILE/scripts/check-image-grants.py" "$OUT/rootfs.tar" "$PROFILE/display/grants.allow" "$DISPLAY_KIOSK" "$DISPLAY_PROOF"'
        self.assertEqual(rootfs.count(check), 1)
        self.assertLess(rootfs.index('podman export -o "$OUT/rootfs.tar"'), rootfs.index(check))
        self.assertLess(rootfs.index(check), rootfs.index("mkfs.erofs"))


ENVIRONMENT = {
    "HOME=/tmp", "XDG_RUNTIME_DIR=/tmp", "TMPDIR=/tmp", "XDG_CACHE_HOME=/tmp/cache", "XDG_DATA_HOME=/tmp/data",
    "XDG_CONFIG_HOME=/tmp/config", "LIBSEAT_BACKEND=noop", "WLR_BACKENDS=drm", "WLR_DRM_DEVICES=/dev/dri/%i",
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


class CaptureUnitTests(unittest.TestCase):
    """The display proof's screen capture (proof images only)."""

    def setUp(self):
        self.unit = KG.effective(PROOF_VIEW, CAPTURE_UNIT)
        self.service = self.unit["Service"]
        self.kiosk = KG.effective(PROOF_VIEW, KIOSK_UNIT)["Service"]

    def test_only_proof_images_have_it(self):
        self.assertEqual(KG.effective(VIEW, CAPTURE_UNIT), {})
        self.assertNotIn("dbnode-display-proof@.timer", KG.unit_names(VIEW))
        self.assertNotIn("Wants", KG.effective(VIEW, KIOSK_UNIT)["Unit"])
        self.assertEqual(KG.effective(VIEW, KIOSK_UNIT)["Service"]["PrivateTmp"], ["disconnected"])

    def test_it_reaches_cages_socket_through_the_kiosks_tmp(self):
        # systemd shares /tmp between units only with PrivateTmp=yes on both.
        # The kiosk of the same card (the template's instance).
        self.assertEqual(self.unit["Unit"]["JoinsNamespaceOf"], ["dbnode-display@%i.service"])
        self.assertEqual(KG.template("dbnode-display@%i.service"), KIOSK_UNIT)
        self.assertEqual(self.service["PrivateTmp"], ["yes"])
        self.assertEqual(self.kiosk["PrivateTmp"][-1], "yes")
        self.assertEqual(self.service["RootDirectory"], self.kiosk["RootDirectory"])
        self.assertEqual((self.service["User"], self.service["Group"]), (self.kiosk["User"], self.kiosk["Group"]))
        kiosk_env = dict(w.split("=", 1) for w in words(self.kiosk["Environment"]))
        env = dict(w.split("=", 1) for w in words(self.service["Environment"]))
        self.assertEqual(env["XDG_RUNTIME_DIR"], kiosk_env["XDG_RUNTIME_DIR"])
        self.assertEqual(env["WAYLAND_DISPLAY"], "wayland-0")

    def test_it_writes_one_half_size_png_to_the_file_dbnode_reads(self):
        self.assertEqual(self.service["Type"], ["oneshot"])
        self.assertEqual(self.service["ExecStart"], ["/usr/bin/grim -s 0.5 -t png -"])
        (stdout,) = self.service["StandardOutput"]
        kind, _, path = stdout.partition(":")
        stage = load("stage_display", STAGE)
        self.assertEqual((kind, path), ("truncate", stage.PROOF_FRAME))
        tmpfiles = [l.split() for l in (DISPLAY / "proof/etc/tmpfiles.d/darkbloom-display-proof.conf").read_text().splitlines()
                    if l and not l.startswith("#")]
        self.assertEqual(tmpfiles, [["d", str(Path(path).parent), "0750", "root", "dbnode", "-", "-"],
                                    ["f", path, "0640", "root", "dbnode", "-", "-"]])
        # No bind: the frame directory is outside the capture's (and the kiosk's) view.
        for unit in (self.service, self.kiosk):
            for key in ("BindPaths", "BindReadOnlyPaths"):
                self.assertFalse(any("display-proof" in v for v in unit.get(key, [])), key)

    def test_the_timer_starts_it_every_10_seconds(self):
        timer = KG.effective(PROOF_VIEW, "dbnode-display-proof@.timer")
        self.assertEqual(timer["Timer"]["OnCalendar"], ["*-*-* *:*:00/10"])
        self.assertEqual(timer["Timer"]["Unit"], ["dbnode-display-proof@%i.service"])
        # Not enabled: the kiosk of a card pulls its card's timer.
        self.assertNotIn("Install", timer)
        kiosk = KG.effective(PROOF_VIEW, KIOSK_UNIT)
        self.assertEqual(kiosk["Unit"]["Wants"], ["dbnode-display-proof@%i.timer"])
        self.assertNotIn("dbnode-display-proof", (TEXT / "Containerfile").read_text().split("systemctl enable", 1)[1].split("\n", 1)[0])


class KioskUnitTests(unittest.TestCase):
    def setUp(self):
        self.kiosk = KG.effective(VIEW, KIOSK_UNIT)
        self.service = self.kiosk["Service"]

    def test_the_cards_device_starts_the_kiosk_after_the_census(self):
        # D05, D06: the card's device pulls the kiosk (udev SYSTEMD_WANTS), so a
        # late card or a card that comes back starts it; no fixed device unit,
        # no device job timeout, and the unit is not enabled.
        u = self.kiosk["Unit"]
        self.assertIn("/usr/share/darkbloom/display/index.html", u["ConditionPathExists"])
        self.assertEqual(u["BindsTo"], ["dev-dri-%i.device"])
        self.assertTrue({"dev-dri-%i.device", "dbnode-boot-health.service", "dbnode-gpu.service"} <= words(u["After"]))
        self.assertEqual(u["StartLimitIntervalSec"], ["0"], "a start limit would give up for the rest of the boot")
        self.assertEqual(set(self.kiosk), {"Unit", "Service"})
        self.assertEqual(set(u), {"Description", "ConditionPathExists", "BindsTo", "After", "StartLimitIntervalSec",
                                  "RequiresMountsFor"})
        self.assertEqual(u["RequiresMountsFor"], ["/run/darkbloom/display-diag"])
        # dev-dri-<card>.device is systemd's name for /dev/dri/<card>.
        self.assertEqual("dev-" + systemd_escape_path("dri/card0") + ".device", "dev-dri-card0.device")

    def test_one_card_name_from_the_kernel_everywhere(self):
        # D08: the card's kernel name (%i, from udev's %k) names the device
        # unit, the bind, the device grant and the wlroots device; no build-time
        # card0 and no second selector (the old /dev/darkbloom-display symlink).
        rule_text = (DISPLAY / "etc/udev/rules.d" / KIOSK_RULE).read_text()
        add, change = list(KG.rule_lines(rule_text))
        (wants,) = [v for k, a, op, v in add if k == "ENV" and a == "{SYSTEMD_WANTS}"]
        self.assertEqual(wants, "dbnode-display@%k.service")
        self.assertEqual(self.service["BindPaths"], ["/dev/dri/%i"])
        self.assertIn("/dev/dri/%i rw", self.service["DeviceAllow"])
        self.assertIn("WLR_DRM_DEVICES=/dev/dri/%i", words(self.service["Environment"]))
        self.assertFalse(any(k == "SYMLINK" for k, _, _, _ in add + change))
        for path in [p for p in DISPLAY.rglob("*") if p.is_file() and p.name != "grants.allow"]:
            text = "\n".join(l for l in path.read_text().splitlines() if not l.lstrip().startswith("#"))
            self.assertNotIn("darkbloom-display.device", text.replace("\\x2d", "-"), path)
            self.assertNotIn("/dev/darkbloom-display", text, path)
            self.assertNotIn("card0", text, path)

    def test_the_display_decision_gates_every_start(self):
        # Invariant I-D: one root-side decision before every start, systemd's
        # restarts included; it runs on the host (+, RootDirectoryStartOnly=),
        # not in the kiosk's tree, sandbox or user.
        self.assertEqual(self.service["ExecCondition"], [f"+{DBNODE} display-decide check %i"])
        self.assertEqual(self.service["RootDirectoryStartOnly"], ["yes"])
        self.assertEqual(self.service["RootDirectory"], [KIOSK_TREE])
        # The agent's decision code names the same unit template and file.
        rust = DECISION_RS.read_text()
        self.assertIn(f'pub const KIOSK_TEMPLATE: &str = "{KIOSK_UNIT}";', rust)
        self.assertIn('pub const DECISION_FILE: &str = "/run/darkbloom/display-decision/decision.json";', rust)
        self.assertIn('pub const DECISION_DIR: &str = "/run/darkbloom/display-decision";', rust)
        # Root-owned state: only root writes the directory, and the kiosk has no bind of it.
        tmpfiles = [l.split() for l in (DISPLAY / "etc/tmpfiles.d/darkbloom-display.conf").read_text().splitlines()
                    if l and not l.startswith("#")]
        self.assertIn(["d", "/run/darkbloom/display-decision", "0755", "root", "root", "-", "-"], tmpfiles)
        binds = words(self.service["BindReadOnlyPaths"]) | words(self.service["BindPaths"])
        self.assertFalse(any(b.split(":")[0].startswith("/run/darkbloom/display-decision") for b in binds))
        self.assertIn('"display-decide" => display_decide(rest),', (ROOT / "poc-rs/crates/cli/src/bin/dbnode.rs").read_text())
        stage = load("stage_display", STAGE)
        self.assertEqual(stage.KIOSK_UNIT, KIOSK_UNIT)

    def test_every_exit_restarts_with_backoff_and_never_gives_up(self):
        # Invariant I-D: with a monitor connected the kiosk runs, so every exit
        # (cog's clean exit makes cage exit 0) is restarted; the backoff grows to
        # 60 s and each restart asks the decision again.
        self.assertEqual(self.service["Restart"], ["always"])
        self.assertEqual((self.service["RestartSec"], self.service["RestartSteps"], self.service["RestartMaxDelaySec"]),
                         (["5"], ["5"], ["60"]))
        for key in ("StartLimitBurst", "StartLimitAction", "RestartPreventExitStatus", "SuccessExitStatus"):
            self.assertNotIn(key, self.service)
            self.assertNotIn(key, self.kiosk["Unit"])
        self.assertNotIn("cage exits 0 when cog exits", (UNITS / KIOSK_UNIT).read_text())

    def test_hotplug_starts_the_reconcile_step_outside_the_kiosk(self):
        rule = list(KG.rule_lines((DISPLAY / "etc/udev/rules.d" / KIOSK_RULE).read_text()))[1]
        matches = {(k + a, op, v) for k, a, op, v in rule if op in ("==", "!=")}
        self.assertEqual(matches, {("ACTION", "==", "change"), ("ENV{HOTPLUG}", "==", "1"), ("SUBSYSTEM", "==", "drm"),
                                   ("ENV{DEVTYPE}", "==", "drm_minor"), ("KERNEL", "==", "card[0-9]*"),
                                   ("DRIVERS", "==", "amdgpu")})
        assigns = [(k + a, op, v) for k, a, op, v in rule if op not in ("==", "!=")]
        # restart, not start: an event during a running step starts it again
        # instead of merging into it (and being lost).
        self.assertEqual(assigns, [("RUN", "+=", "/usr/bin/systemctl --no-block restart dbnode-display-reconcile@%k.service")])
        unit = KG.effective(VIEW, RECONCILE_UNIT)
        service = unit["Service"]
        self.assertEqual(service["Type"], ["oneshot"])
        self.assertEqual(service["ExecStart"], [f"{DBNODE} display-decide reconcile %i"])
        self.assertNotIn("Install", unit)
        # uid 0 with no capability, no device, no network and no writable file
        # system beyond the decision file's directory (security review,
        # finding 1). Every key is fixed or a listed grant (kiosk_grants
        # DISPLAY_UNITS), so the image-build check covers it too.
        self.assertEqual(KG.DISPLAY_UNITS[RECONCILE_UNIT], "reconcile")
        self.assertEqual(KG.kiosk_errors(KG.settings(unit), RECONCILE_UNIT), [])
        self.assertNotIn("User", service)
        # An empty assignment (no capability at all) reads as an empty list.
        self.assertEqual((service["CapabilityBoundingSet"], service["AmbientCapabilities"]), ([], []))
        for key, value in (("ProtectSystem", "strict"),
                           ("ReadWritePaths", "/run/darkbloom/display-decision"), ("PrivateDevices", "yes"),
                           ("DevicePolicy", "closed"), ("PrivateNetwork", "yes"), ("RestrictAddressFamilies", "AF_UNIX"),
                           ("NoNewPrivileges", "yes"), ("ProtectHome", "yes"), ("PrivateTmp", "yes"),
                           ("ProtectKernelTunables", "yes"), ("ProtectControlGroups", "strict"),
                           ("ProtectProc", "invisible"), ("ProcSubset", "pid"), ("UMask", "0077")):
            self.assertEqual(service[key], [value], key)
        self.assertIn("@privileged", service["SystemCallFilter"][-1].split())
        self.assertIn("@resources", service["SystemCallFilter"][-1].split())
        self.assertNotIn("DeviceAllow", service)
        # A later drop-in that widens the root unit fails the grant check.
        widened = dict(KG.settings(unit), ReadWritePaths=["/"], ExecStartPost=["/bin/sh"])
        errors = KG.kiosk_errors(widened, RECONCILE_UNIT)
        self.assertTrue(any("ExecStartPost" in e for e in errors), errors)
        rows = KG.kiosk_rows(widened, "reconcile")
        self.assertIn(("reconcile", "ReadWritePaths", "/"), rows)

    def test_the_diagnostics_file_lives_on_a_1_mib_tmpfs(self):
        # Security review, finding 8: kiosk.err is capped at 1 MiB, mounted
        # before tmpfiles creates the file, and enabled in kiosk images.
        name = "run-" + systemd_escape_path("darkbloom/display-diag") + ".mount"
        self.assertEqual(name, "run-darkbloom-display\\x2ddiag.mount")
        mount = KG.effective(VIEW, name)
        self.assertEqual((mount["Mount"]["What"], mount["Mount"]["Where"], mount["Mount"]["Type"]),
                         (["tmpfs"], ["/run/darkbloom/display-diag"], ["tmpfs"]))
        options = mount["Mount"]["Options"][0].split(",")
        self.assertIn("size=1M", options)
        self.assertTrue({"nosuid", "nodev", "noexec", "mode=0750"} <= set(options))
        self.assertIn("systemd-tmpfiles-setup.service", words(mount["Unit"]["Before"]))
        self.assertEqual(mount["Unit"]["DefaultDependencies"], ["no"])
        self.assertEqual(mount["Install"]["WantedBy"], ["local-fs.target"])
        self.assertIn(f"systemctl enable '{name}'", (TEXT / "Containerfile").read_text())

    def test_stderr_goes_to_the_file_dbnode_reads_outside_the_kiosk_view(self):
        # systemd opens the file on the host, as root, before RootDirectory=;
        # tmpfiles makes it root:dbnode 0640 and truncate: keeps that.
        # stdout (the page's console messages) and stderr name the same file,
        # so systemd opens it once and duplicates the descriptor.
        self.assertEqual(self.service["StandardOutput"], self.service["StandardError"])
        (stderr,) = self.service["StandardError"]
        kind, _, path = stderr.partition(":")
        self.assertEqual(kind, "truncate")
        stage = load("stage_display", STAGE)
        self.assertEqual(path, stage.KIOSK_STDERR)
        tmpfiles = [l.split() for l in (DISPLAY / "etc/tmpfiles.d/darkbloom-display.conf").read_text().splitlines()
                    if l and not l.startswith("#")]
        self.assertIn(["f", path, "0640", "root", "dbnode", "-", "-"], tmpfiles)
        self.assertIn(["d", str(Path(path).parent), "0750", "root", "dbnode", "-", "-"], tmpfiles)
        # Not in the kiosk's view: no bind, and not inside its tree.
        binds = words(self.service["BindReadOnlyPaths"]) | words(self.service["BindPaths"])
        for bind in binds:
            source = bind.split(":")[0]
            self.assertFalse(path.startswith(source.rstrip("/") + "/") or path == source, bind)
        self.assertFalse(path.startswith(KIOSK_TREE + "/"))

    def test_system_calls_are_the_service_set_plus_mincore(self):
        # Ruling of 2026-12-01: Mesa's EGL calls mincore, which @system-service lacks.
        self.assertEqual(self.service["SystemCallFilter"],
                         ["@system-service", "~@debug @mount @module @raw-io @reboot @swap @clock", "mincore"])

    def test_kiosk_environment_and_command(self):
        self.assertEqual(words(self.service["Environment"]), ENVIRONMENT)
        self.assertTrue({"WEBKIT_INSPECTOR_SERVER", "WEBKIT_INSPECTOR_HTTP_SERVER", "DISPLAY",
                         "WAYLAND_DISPLAY"} <= words(self.service["UnsetEnvironment"]))
        (command,) = self.service["ExecStart"]
        argv = command.split()
        self.assertEqual(argv[:4], ["/usr/bin/cage", "--", "/usr/bin/cog", "--platform=wl"])
        for flag in ("--allow-file-access-from-file-urls=true", "--allow-universal-access-from-file-urls=false",
                     "--enable-developer-extras=false", "--enable-write-console-messages-to-stdout=true"):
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
                self.assertIn(inside, points)
        self.assertTrue({"dev", "proc", "sys", "run", "tmp", "var/tmp"} <= points)

    def test_old_design_is_gone(self):
        self.assertFalse((UNITS / "seatd.service").exists())
        for path in [p for d in (ROOT / "nodeos/rootfs", TEXT / "rootfs", DISPLAY) for p in d.rglob("*")
                     if p.is_file() and "systemd" in p.parts]:
            name = path.name
            text = "\n".join(l for l in path.read_text().splitlines() if not l.lstrip().startswith("#"))
            self.assertNotIn("seatd", text, name)
            self.assertNotIn("char-drm", text, name)
            self.assertNotIn("char-tty", text, name)
        self.assertNotIn("LIBSEAT_BACKEND=seatd", (UNITS / KIOSK_UNIT).read_text())
        # The fixed-name kiosk unit and its "connect the monitor before boot" rule.
        self.assertFalse((UNITS / "dbnode-display.service").exists())
        self.assertNotIn("monitor before boot", (TEXT / "README.md").read_text())
        containerfile = (TEXT / "Containerfile").read_text()
        self.assertNotIn("SEATD_VERSION", containerfile)
        self.assertNotIn('"seatd=', containerfile)
        self.assertNotIn("render,video", containerfile)
        users, members = containerfile_users()
        self.assertNotIn("video", {g for _, _, g in members})
        llama = KG.effective(VIEW, "dbnode-llama.service")["Service"]
        self.assertEqual(llama["SupplementaryGroups"], ["render"])
        self.assertEqual(sorted(llama["DeviceAllow"]), ["/dev/dri/renderD128 rw", "/dev/kfd rw"])


class CardNodeRuleTests(unittest.TestCase):
    def test_rule_names_only_the_amdgpu_primary_node_and_is_final(self):
        tokens, hotplug = list(KG.rule_lines((DISPLAY / "etc/udev/rules.d" / KIOSK_RULE).read_text()))
        matches = {(k + a, op, v) for k, a, op, v in tokens if op in ("==", "!=")}
        self.assertEqual(matches, {("ACTION", "!=", "remove"), ("SUBSYSTEM", "==", "drm"),
                                   ("ENV{DEVTYPE}", "==", "drm_minor"), ("KERNEL", "==", "card[0-9]*"),
                                   ("DRIVERS", "==", "amdgpu")})
        assigns = {(k + a, op, v) for k, a, op, v in tokens if op not in ("==", "!=")}
        self.assertIn(("OWNER", ":=", "dbdisplay"), assigns)
        (mode,) = [v for k, op, v in assigns if k == "MODE"]
        self.assertEqual(int(mode, 8) & 0o077, 0)
        # TAG= (assign), not TAG-=: it clears the sticky tags too.
        self.assertEqual({a for a in assigns if a[0] == "TAG"}, {("TAG", "=", "systemd")})
        self.assertFalse(any(k == "GROUP" or k == "RUN" or k == "SYMLINK" for k, _, _ in assigns))
        # The hotplug line grants nothing on the node: it only queues the reconcile step.
        self.assertEqual({k for k, a, op, v in hotplug if op not in ("==", "!=")}, {"RUN"})
        self.assertFalse(KG.udev_match("card[0-9]*", "renderD128"))

    def test_rule_runs_after_uaccess_tagging_and_before_the_uaccess_builtin(self):
        # 70-uaccess.rules adds the tag; 73-seat-late.rules runs the ACL builtin for tagged nodes.
        self.assertLess("70-uaccess.rules", KIOSK_RULE)
        self.assertLess("71-seat.rules", KIOSK_RULE)
        self.assertLess(KIOSK_RULE, "73-seat-late.rules")
        self.assertEqual([p.name for p in (DISPLAY / "etc/udev/rules.d").iterdir()], [KIOSK_RULE])

    # The card node's lines of Debian trixie's systemd 257 rules (70-uaccess.rules,
    # 71-seat.rules) and all of 73-seat-late.rules.
    SEAT_RULES = {
        "usr/lib/udev/rules.d/70-uaccess.rules": "\n".join([
            'ACTION=="remove", GOTO="uaccess_end"', 'ENV{MAJOR}=="", GOTO="uaccess_end"',
            'ENV{ID_GPHOTO2}=="?*", TAG+="uaccess"', 'SUBSYSTEM=="drm", KERNEL=="card*", TAG+="uaccess"',
            'LABEL="uaccess_end"']),
        "usr/lib/udev/rules.d/71-seat.rules": "\n".join([
            'ACTION=="remove", GOTO="seat_end"', 'TAG=="uaccess", SUBSYSTEM!="sound", TAG+="seat"',
            'SUBSYSTEM=="drm", KERNEL=="card[0-9]*", TAG+="seat", TAG+="master-of-seat"', 'LABEL="seat_end"']),
        "usr/lib/udev/rules.d/73-seat-late.rules": "\n".join([
            'ACTION=="remove", GOTO="seat_late_end"',
            'ENV{ID_SEAT}=="", ENV{ID_AUTOSEAT}=="1", ENV{ID_FOR_SEAT}!="", ENV{ID_SEAT}="seat-$env{ID_FOR_SEAT}"',
            'ENV{ID_SEAT}=="", IMPORT{parent}="ID_SEAT"', 'ENV{ID_SEAT}!="", TAG+="$env{ID_SEAT}"',
            'TAG=="uaccess", ENV{MAJOR}!="", RUN{builtin}+="uaccess"', 'LABEL="seat_late_end"']),
    }
    OLD_RULE = ('ACTION!="remove", SUBSYSTEM=="drm", ENV{DEVTYPE}=="drm_minor", KERNEL=="card[0-9]*", '
                'DRIVERS=="amdgpu", OWNER:="dbdisplay", MODE:="0600", TAG-="uaccess", TAG+="systemd", '
                'SYMLINK+="darkbloom-display"\n')

    def test_the_card_node_never_reaches_the_uaccess_builtin(self):
        rule = (DISPLAY / "etc/udev/rules.d" / KIOSK_RULE).read_text()
        ours = dict(self.SEAT_RULES, **{f"etc/udev/rules.d/{KIOSK_RULE}": rule})
        self.assertFalse(KG.uaccess_reached(DictView(ours)))
        # Without the rule, and with 651d5aa's TAG-= rule (the hardware run's
        # udevadm test showed RUN 'uaccess'), the builtin is reached.
        self.assertTrue(KG.uaccess_reached(DictView(self.SEAT_RULES)))
        old = dict(self.SEAT_RULES, **{f"etc/udev/rules.d/{KIOSK_RULE}": self.OLD_RULE})
        self.assertTrue(KG.uaccess_reached(DictView(old)))
        # A later rule that adds the tag back is caught too.
        later = dict(ours, **{"etc/udev/rules.d/72-zz.rules": 'SUBSYSTEM=="drm", TAG+="uaccess"\n'})
        self.assertTrue(KG.uaccess_reached(DictView(later)))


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
        # A proof tree has grim as a third root; a plain tree may not list it.
        grim = self.control(grim={"Version": "1.0", "Depends": "libc"})
        KIOSK_ROOT.check_closure(grim, {"xwayland": "x", "bwrap": "x"}, self.compare, proof=True)
        with self.assertRaises(SystemExit):
            KIOSK_ROOT.check_closure(grim, {"xwayland": "x", "bwrap": "x"}, self.compare)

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
            KIOSK_ROOT.parse_allow("package cage 1\npackage cog 1\nexclude cage dup\n", False)
        with self.assertRaises(SystemExit):
            KIOSK_ROOT.parse_allow("package cage 1\n", False)
        with self.assertRaises(SystemExit):
            KIOSK_ROOT.parse_allow("package cage 1\npackage cog 1\n", True)  # a proof tree needs grim
        text = "kiosk User x\npackage cage 1.0-1\npackage cog 2:1.0\nexclude seatd noop\nproof package grim 1\n"
        self.assertEqual(KIOSK_ROOT.parse_allow(text, True)[0]["grim"], "1")
        packages, excluded = KIOSK_ROOT.parse_allow(text, False)
        self.assertEqual((packages, excluded), ({"cage": "1.0-1", "cog": "2:1.0"}, {"seatd": "noop"}))

    def test_builder_tools_never_enter_the_tree(self):
        packages, _ = KIOSK_ROOT.parse_allow(ALLOW.read_text(), True)
        tools = KIOSK_ROOT.tool_versions(packages)
        self.assertEqual(tools[0], "fontconfig=" + packages["fontconfig-config"])
        for tool in tools:
            self.assertNotIn(tool.split("=")[0], packages)


class FeedDirectoryTests(unittest.TestCase):
    def test_tmpfiles_match_boot_health_and_contract(self):
        lines = [l.split() for l in (DISPLAY / "etc/tmpfiles.d/darkbloom-display.conf").read_text().splitlines()
                 if l and not l.startswith("#")]
        self.assertEqual(lines, [["d", "/run/darkbloom", "0750", "root", "dbnode", "-", "-"],
                                 ["d", "/run/darkbloom/display", "2750", "dbnode", "dbdisplay", "-", "-"],
                                 ["d", "/run/darkbloom/display-diag", "0750", "root", "dbnode", "-", "-"],
                                 ["f", "/run/darkbloom/display-diag/kiosk.err", "0640", "root", "dbnode", "-", "-"],
                                 ["d", "/run/darkbloom/display-decision", "0755", "root", "root", "-", "-"]])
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
        self.assertEqual(words(agent["ReadWritePaths"]), {"/run/dbnode-control"})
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
        for pin in ('ARG DISPLAY_KIOSK=0', 'test -s /etc/systemd/system/dbnode-display@.service',
                    'test -s /etc/systemd/system/dbnode-display-reconcile@.service',
                    'sha256sum -c --quiet /usr/share/darkbloom/display-assets.sha256'):
            self.assertIn(pin, source)
        # No kiosk unit is enabled: the card's device pulls the kiosk, the kiosk
        # its capture timer, and udev the reconcile step.
        self.assertNotIn("systemctl enable dbnode-display", source)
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
    """Ruling of 2026-12-01: kiosk images keep the kernel's fbdev console, so the
    monitor stays awake and keeps hotplug detect; both kinds of image get the
    same command line."""

    def test_kiosk_images_get_no_command_line_option_of_their_own(self):
        source = (TEXT / "build.sh").read_text()
        options = source.split("\noptions)\n", 1)[1].split("\n    ;;\n", 1)[0]
        self.assertNotIn("DISPLAY_KIOSK", options)
        self.assertIn('panic=10 quiet loglevel=4" >"$OUT/options"', options)
        for path in (TEXT / "build.sh", ROOT / "poc-rs/crates/release/src/manifest.rs",
                     ROOT / "poc-rs/crates/tpmattest/src/policy.rs", ROOT / "poc-rs/crates/cli/src/bin/dbrelease.rs"):
            self.assertNotIn("fbdev_emulation", path.read_text(), path)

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
        self.assertEqual(outputs[1], outputs[0])


def user_manager():
    """Whether this user's systemd manager answers (systemctl --user)."""
    if shutil.which("systemd-run") is None or shutil.which("systemctl") is None:
        return False
    result = subprocess.run(["systemctl", "--user", "is-system-running"], capture_output=True, text=True)
    return result.stdout.strip() in ("running", "degraded")


@unittest.skipUnless(os.environ.get("DISPLAY_DECIDE_DBNODE") and user_manager(),
                     "needs DISPLAY_DECIDE_DBNODE (a built dbnode) and a user systemd manager")
class LifecycleUnderSystemdTests(unittest.TestCase):
    """The kiosk unit's start settings under a real (user) systemd, rootless.

    A transient unit gets the template's ExecCondition=, Restart=,
    RestartSec=, RestartSteps=, RestartMaxDelaySec= and StartLimitIntervalSec=
    as written, with the built dbnode's display-decide pointed at a fake
    connector tree, and a stand-in for cage that dies like cog does (exit 139)
    when its output goes away. The sandbox settings need the system manager
    and stay out of this test.
    """

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="display-lifecycle-")
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.drm, self.dir = base / "drm", base / "display"
        (self.drm / "card0/device").mkdir(parents=True)
        (self.drm / "drivers/amdgpu").mkdir(parents=True)
        os.symlink(self.drm / "drivers/amdgpu", self.drm / "card0/device/driver")
        self.dir.mkdir()
        self.connector("disconnected")
        tag = f"{os.getpid()}-{len(os.listdir(base))}"
        self.unit, self.holder = f"dbdisplay-lifecycle-{tag}.service", f"dbdisplay-lifecycle-hold-{tag}.service"
        # A transient unit is collected once inactive; a unit that wants it keeps it loaded.
        subprocess.run(["systemd-run", "--user", "--quiet", f"--unit={self.holder}", f"--property=Wants={self.unit}",
                        "sleep", "600"], check=True)
        self.addCleanup(subprocess.run, ["systemctl", "--user", "stop", self.unit, self.holder], capture_output=True)
    def start_argv(self, cage):
        """systemd-run for the stand-in kiosk running `cage` (a shell command)."""
        kiosk = KG.effective(VIEW, KIOSK_UNIT)
        service, unit = kiosk["Service"], kiosk["Unit"]
        (condition,) = service["ExecCondition"]
        dbnode = os.environ["DISPLAY_DECIDE_DBNODE"]
        condition = condition.replace(f"+{DBNODE} display-decide",
                                      f"+{dbnode} display-decide -drm {self.drm} -dir {self.dir}").replace("%i", "card0")
        properties = [f"ExecCondition={condition}"] + [f"{k}={service[k][-1]}" for k in
                                                        ("Restart", "RestartSec", "RestartSteps", "RestartMaxDelaySec")]
        properties.append(f"StartLimitIntervalSec={unit['StartLimitIntervalSec'][-1]}")
        argv = ["systemd-run", "--user", "--quiet", "--no-block", f"--unit={self.unit}"]
        return argv + [f"--property={p}" for p in properties] + ["/bin/sh", "-c", cage]

    # cog dies with SIGSEGV (cage exits 139) once its output is gone.
    def crashing_cage(self):
        return (f"while grep -qx connected {self.drm}/card0-HDMI-A-1/status; do sleep 0.2; done; "
                "echo 'cog: no wl_output' >&2; exit 139")

    def connector(self, status):
        path = self.drm / "card0-HDMI-A-1"
        path.mkdir(exist_ok=True)
        (path / "status").write_text(status + "\n")
        (path / "edid").write_bytes(b"\x00\xff\xff\xff\xff\xff\xff\x00fixture" if status == "connected" else b"")

    def show(self):
        out = subprocess.run(["systemctl", "--user", "show", self.unit,
                              "--property=ActiveState,SubState,Result,NRestarts"], capture_output=True, text=True).stdout
        return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)

    def wait(self, predicate, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            state = self.show()
            if predicate(state):
                return state
            time.sleep(0.2)
        self.fail(f"timed out: {self.show()}")

    def decision(self):
        return json.loads((self.dir / "decision.json").read_text())

    def test_no_monitor_is_quiet_a_monitor_starts_it_and_its_loss_ends_quietly(self):
        # No monitor: the condition skips the start. Not failed, no restart.
        subprocess.run(self.start_argv(self.crashing_cage()), check=True)
        state = self.wait(lambda s: s.get("Result") == "exec-condition", 20)
        self.assertEqual((state["ActiveState"], state["NRestarts"]), ("inactive", "0"))
        self.assertFalse(self.decision()["show"])
        # A monitor: the next start runs the stand-in.
        self.connector("connected")
        subprocess.run(["systemctl", "--user", "start", self.unit], check=True)
        state = self.wait(lambda s: s.get("SubState") == "running", 20)
        self.assertEqual(self.decision()["connected"], ["card0-HDMI-A-1"])
        # The monitor goes: the stand-in dies with 139, systemd restarts it
        # after RestartSec=, the condition skips that start, and it stays quiet.
        self.connector("disconnected")
        state = self.wait(lambda s: s.get("Result") == "exec-condition", 30)
        self.assertEqual((state["ActiveState"], state["NRestarts"]), ("inactive", "1"))
        time.sleep(7)
        self.assertEqual(self.show()["NRestarts"], "1", "a restart loop without a monitor")
        self.assertFalse(self.decision()["show"])

    def test_a_clean_exit_with_a_monitor_is_restarted_and_without_one_skipped(self):
        # cog exits cleanly (cage exits 0) after a second. Invariant I-D: with
        # a monitor connected the kiosk runs, so systemd restarts it.
        self.connector("connected")
        subprocess.run(self.start_argv("sleep 1; exit 0"), check=True)
        state = self.wait(lambda s: s.get("NRestarts", "0") != "0" and s.get("SubState") == "running", 30)
        self.assertEqual(state["ActiveState"], "active")
        # The monitor goes: the next restart is skipped by the condition, quietly.
        self.connector("disconnected")
        state = self.wait(lambda s: s.get("Result") == "exec-condition", 30)
        restarts = state["NRestarts"]
        time.sleep(7)
        self.assertEqual((self.show()["ActiveState"], self.show()["NRestarts"]), ("inactive", restarts))

    def test_a_clean_exit_without_a_monitor_never_starts(self):
        subprocess.run(self.start_argv("exit 0"), check=True)
        state = self.wait(lambda s: s.get("Result") == "exec-condition", 20)
        time.sleep(7)
        self.assertEqual((self.show()["ActiveState"], self.show()["NRestarts"]), ("inactive", "0"))
        self.assertEqual(state["NRestarts"], "0")

    def test_a_hotplug_during_a_reconcile_run_runs_it_again(self):
        # The udev rule's command for the reconcile oneshot is restart, not
        # start: a start request for a running oneshot merges into it, so the
        # event would be lost; a restart runs the step again.
        rule = list(KG.rule_lines((DISPLAY / "etc/udev/rules.d" / KIOSK_RULE).read_text()))[1]
        (run,) = [v.split() for k, a, op, v in rule if k == "RUN"]
        self.assertEqual(run[:3], ["/usr/bin/systemctl", "--no-block", "restart"])
        log = Path(self.temp.name) / "runs"
        step = f"echo run >>{log}; sleep 2; echo done >>{log}"
        oneshot = self.unit.replace("lifecycle-", "reconcile-")
        holder = self.holder.replace("lifecycle-", "reconcile-")
        subprocess.run(["systemd-run", "--user", "--quiet", f"--unit={holder}", f"--property=Wants={oneshot}",
                        "sleep", "600"], check=True)
        self.addCleanup(subprocess.run, ["systemctl", "--user", "stop", oneshot, holder], capture_output=True)
        subprocess.run(["systemd-run", "--user", "--quiet", "--no-block", f"--unit={oneshot}", "--property=Type=oneshot",
                        "/bin/sh", "-c", step], check=True)
        def runs(expected, seconds=15):
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                got = log.read_text().split() if log.exists() else []
                if got == expected:
                    return got
                time.sleep(0.1)
            return log.read_text().split() if log.exists() else []

        def ask(verb):
            subprocess.run(["systemctl", "--user", "--no-block", verb, oneshot], check=True)

        self.assertEqual(runs(["run"]), ["run"])
        # start during a run: merged, nothing runs again.
        ask("start")
        self.assertEqual(runs(["run", "done"]), ["run", "done"])
        time.sleep(1.5)
        self.assertEqual(runs(["run", "done"], 0), ["run", "done"], "a merged start ran the step again")
        # restart during a run: the run is ended and the step runs again to its end.
        ask("start")
        self.assertEqual(runs(["run", "done", "run"]), ["run", "done", "run"])
        ask("restart")
        self.assertEqual(runs(["run", "done", "run", "run", "done"]), ["run", "done", "run", "run", "done"])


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

    def stage(self, proof="0"):
        generated, kiosk = self.base / "generated", self.base / "kiosk"
        shutil.rmtree(generated, ignore_errors=True)
        shutil.rmtree(kiosk, ignore_errors=True)
        generated.mkdir()
        record, manifest = self.base / "record.json", self.base / "manifest.sha256"
        result = subprocess.run([sys.executable, "-I", str(STAGE), str(self.source), str(TEXT), str(generated),
                                 str(record), str(manifest), str(kiosk), proof], capture_output=True, text=True)
        return result, generated, record, manifest

    def test_proof_adds_its_files_to_the_attested_manifest(self):
        result, generated, record, manifest = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        plain_manifest, plain_record = manifest.read_bytes(), json.loads(record.read_text())
        for relative in PROOF_FILES:
            self.assertFalse((generated / relative).exists(), relative)
        self.assertNotIn("-display-proof", (generated / "etc/systemd/system/dbnode.service.d/30-display.conf").read_text())
        self.assertNotIn("proof", plain_record)
        result, generated, record, manifest = self.stage("1")
        self.assertEqual(result.returncode, 0, result.stderr)
        proof_manifest, proof_record = manifest.read_bytes(), json.loads(record.read_text())
        # The plain lines first, unchanged; then one line per proof file.
        self.assertTrue(proof_manifest.startswith(plain_manifest))
        extra = proof_manifest[len(plain_manifest):].decode().splitlines()
        self.assertEqual([l.split("  ", 1)[1] for l in extra], sorted("/" + r for r in PROOF_FILES))
        for line in extra:
            digest, path = line.split("  ", 1)
            self.assertEqual(digest, hashlib.sha256((generated / path.lstrip("/")).read_bytes()).hexdigest())
            self.assertEqual((generated / path.lstrip("/")).read_bytes(), (DISPLAY / "proof" / path.lstrip("/")).read_bytes())
        # So the attested display digest differs: a release pins one kind only.
        self.assertNotEqual(proof_record["manifest_sha256"], plain_record["manifest_sha256"])
        self.assertEqual(proof_record["manifest_sha256"], hashlib.sha256(proof_manifest).hexdigest())
        self.assertEqual((proof_record["proof"], proof_record["files"]), (True, plain_record["files"]))
        drop_in = KG.parse((generated / "etc/systemd/system/dbnode.service.d/30-display.conf").read_text())["Service"]
        argv = drop_in["ExecStart"][1].split()
        self.assertEqual(argv[argv.index("-display-proof"):argv.index("-display-proof") + 2],
                         ["-display-proof", "/run/darkbloom/display-proof/frame.png"])
        self.assertEqual(self.stage("2")[0].returncode != 0, True)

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
        self.assertEqual(staged, sorted(["etc/systemd/system/dbnode-display@.service",
                                         "etc/systemd/system/dbnode-display-reconcile@.service",
                                         "etc/systemd/system/run-darkbloom-display\\x2ddiag.mount",
                                         "etc/systemd/system/dbnode.service.d/30-display.conf",
                                         "etc/tmpfiles.d/darkbloom-display.conf",
                                         "etc/udev/rules.d/72-darkbloom-display.rules",
                                         "usr/share/darkbloom/display-assets.sha256"]))
        kiosk = self.base / "kiosk"
        self.assertEqual(sorted(p.name for p in kiosk.iterdir()), ["grants.allow", "kiosk-root.py"])
        self.assertEqual((kiosk / "grants.allow").read_bytes(), ALLOW.read_bytes())
        self.assertEqual((kiosk / "kiosk-root.py").read_bytes(), (SCRIPTS / "kiosk-root.py").read_bytes())
        base = unit(TEXT / "rootfs/etc/systemd/system/dbnode.service")["Service"]["ExecStart"][0]
        drop_in = KG.parse((generated / "etc/systemd/system/dbnode.service.d/30-display.conf").read_text())["Service"]
        self.assertEqual(drop_in["ExecStart"][0], "")
        budget = json.loads((TEXT / "engine-contract.json").read_text())["budget"]["kiosk"]
        self.assertEqual(drop_in["ExecStart"][1].split(),
                         base.split() + ["-display-dir", "/run/darkbloom/display", "-display-unit", KIOSK_UNIT,
                                         "-display-stderr", "/run/darkbloom/display-diag/kiosk.err",
                                         "-engine-recycle-jobs", str(budget["jobs"]), "-engine-recycle-age", budget["age"]])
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
