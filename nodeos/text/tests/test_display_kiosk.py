"""Static invariants of the optional display kiosk, and staging fixtures.

No compositor, browser, GPU or image build runs here. The checks keep the
kiosk's sandboxing, device reach, ordering and package pins from silently
regressing, and prove that an image built without the page has no kiosk file.
"""
import hashlib
import json
import os
from pathlib import Path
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
KIOSK_FILES = ("etc/systemd/system/dbnode-display.service", "etc/systemd/system/seatd.service",
               "etc/systemd/system/dbnode.service.d/30-display.conf", "etc/tmpfiles.d/darkbloom-display.conf",
               "etc/udev/rules.d/90-darkbloom-display.rules", "usr/share/darkbloom/display",
               "usr/share/darkbloom/display-assets.sha256")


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


class KioskUnitTests(unittest.TestCase):
    def setUp(self):
        self.kiosk = unit(UNITS / "dbnode-display.service")
        self.service = self.kiosk["Service"]

    def test_kiosk_starts_only_with_assets_and_after_the_census(self):
        u = self.kiosk["Unit"]
        self.assertIn("/usr/share/darkbloom/display/index.html", u["ConditionPathExists"])
        self.assertTrue({"dbnode-boot-health.service", "dbnode-gpu.service", "seatd.service"} <= words(u["After"]))
        self.assertEqual(u["BindsTo"], ["seatd.service"])
        self.assertEqual(self.kiosk["Install"]["WantedBy"], ["multi-user.target"])

    def test_kiosk_identity_and_sandbox(self):
        s = self.service
        self.assertEqual((s["User"], s["Group"]), (["dbdisplay"], ["dbdisplay"]))
        self.assertNotIn("SupplementaryGroups", s)
        for key, value in {"NoNewPrivileges": "yes", "ProtectSystem": "strict", "ProtectHome": "yes",
                           "PrivateTmp": "yes", "PrivateDevices": "yes", "PrivateNetwork": "yes",
                           "PrivateIPC": "yes", "IPAddressDeny": "any", "DevicePolicy": "closed",
                           "RestrictNamespaces": "yes", "RestrictSUIDSGID": "yes",
                           "ProtectKernelTunables": "yes", "ProtectKernelModules": "yes",
                           "ProtectKernelLogs": "yes", "ProtectControlGroups": "yes",
                           "StandardOutput": "null", "StandardError": "null"}.items():
            self.assertEqual(s.get(key), [value], key)
        self.assertEqual(s["CapabilityBoundingSet"], [""])
        self.assertEqual(words(s["RestrictAddressFamilies"]), {"AF_UNIX", "AF_NETLINK"})
        self.assertIn("@system-service", s["SystemCallFilter"])
        for key in ("DeviceAllow", "ReadWritePaths", "BindPaths", "RuntimeDirectory"):
            self.assertNotIn(key, s, key)

    def test_kiosk_file_view_is_the_page_the_feed_and_the_seat_socket(self):
        s = self.service
        self.assertEqual(words(s["TemporaryFileSystem"]), {"/run:ro", "/usr/share/darkbloom:ro", "/var:ro"})
        self.assertEqual(words(s["BindReadOnlyPaths"]), {"/run/darkbloom/display", "/run/seatd", "/usr/share/darkbloom/display"})
        hidden = words(s["InaccessiblePaths"])
        for path in ("-/etc/NetworkManager", "-/etc/darkbloom-nodeos-release", "-/usr/lib/darkbloom",
                     "-/usr/bin/Xwayland", "-/usr/bin/bwrap", "-/usr/bin/xdg-dbus-proxy", "-/usr/bin/seatd-launch"):
            self.assertIn(path, hidden)

    def test_kiosk_renders_in_software_without_input_jit_or_inspector(self):
        env = words(self.service["Environment"])
        for item in ("WLR_BACKENDS=drm", "WLR_DRM_DEVICES=/dev/dri/display", "WLR_RENDERER=pixman",
                     "LIBGL_ALWAYS_SOFTWARE=1", "LIBSEAT_BACKEND=seatd", "SEATD_SOCK=/run/seatd/seatd.sock",
                     "JSC_useJIT=false", "JSC_useWasm=false", "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1",
                     "XDG_RUNTIME_DIR=/tmp/kiosk"):
            self.assertIn(item, env)
        self.assertTrue({"WEBKIT_INSPECTOR_SERVER", "WEBKIT_INSPECTOR_HTTP_SERVER"} <= words(self.service["UnsetEnvironment"]))
        (command,) = self.service["ExecStart"]
        argv = command.split()
        self.assertEqual(argv[:4], ["/usr/bin/cage", "--", "/usr/bin/cog", "--platform=wl"])
        for flag in ("--allow-file-access-from-file-urls=true", "--allow-universal-access-from-file-urls=false",
                     "--enable-developer-extras=false"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[-1], "file:///usr/share/darkbloom/display/index.html?feed=file:///run/darkbloom/display/live.json")
        for forbidden in ("--automation", "--ignore-tls-errors", "--proxy", "--web-extensions-dir", "--enable-sandbox", "-s"):
            self.assertFalse(any(a == forbidden or a.startswith(forbidden + "=") for a in argv), forbidden)


class SeatUnitTests(unittest.TestCase):
    def test_seatd_sees_only_its_socket_directory_and_one_display_node(self):
        seat = unit(UNITS / "seatd.service")
        u, s = seat["Unit"], seat["Service"]
        self.assertNotIn("Install", seat)
        self.assertIn("/usr/share/darkbloom/display/index.html", u["ConditionPathExists"])
        self.assertIn("dbnode-boot-health.service", words(u["After"]))
        self.assertEqual(s["ExecStart"], ["/usr/sbin/seatd -g dbdisplay -l error"])
        self.assertEqual(sorted(s["BindPaths"]), ["/dev/darkbloom-display:/dev/dri/display", "/run/seatd:/run"])
        self.assertEqual(s["TemporaryFileSystem"], ["/dev/dri"])
        self.assertNotIn("ReadWritePaths", s)
        self.assertEqual(s["DevicePolicy"], ["closed"])
        self.assertEqual(sorted(s["DeviceAllow"]), ["char-drm rw", "char-tty rw"])
        self.assertEqual(words(s["CapabilityBoundingSet"]), {"CAP_CHOWN", "CAP_SYS_TTY_CONFIG"})
        self.assertEqual((s["PrivateNetwork"], s["ProtectSystem"]), (["yes"], ["strict"]))

    def test_udev_names_only_the_amdgpu_primary_node(self):
        rule = (DISPLAY / "etc/udev/rules.d/90-darkbloom-display.rules").read_text()
        (line,) = [l for l in rule.splitlines() if l and not l.startswith("#")]
        for match in ('SUBSYSTEM=="drm"', 'ENV{DEVTYPE}=="drm_minor"', 'KERNEL=="card[0-9]*"', 'DRIVERS=="amdgpu"',
                      'SYMLINK+="darkbloom-display"'):
            self.assertIn(match, line)
        self.assertNotIn("render", line)


class FeedDirectoryTests(unittest.TestCase):
    def test_tmpfiles_match_boot_health_and_contract(self):
        lines = [l.split() for l in (DISPLAY / "etc/tmpfiles.d/darkbloom-display.conf").read_text().splitlines()
                 if l and not l.startswith("#")]
        self.assertEqual(lines, [["d", "/run/darkbloom", "0750", "root", "dbnode", "-", "-"],
                                 ["d", "/run/darkbloom/display", "2750", "dbnode", "dbdisplay", "-", "-"],
                                 ["d", "/run/seatd", "0755", "root", "root", "-", "-"]])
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

    def test_image_check_proves_absence_and_packages_add_no_privilege(self):
        source = (TEXT / "Containerfile").read_text()
        absent = source.split("! getent passwd dbdisplay", 1)[1].split("fi \\", 1)[0]
        for relative in KIOSK_FILES:
            self.assertIn("/" + relative, absent)
        for needed in ("diff /tmp/before.setid /tmp/after.setid", "diff /tmp/before.enabled /tmp/after.enabled",
                       "rm -f /etc/systemd/system/multi-user.target.wants/seatd.service",
                       "systemctl mask x11-common.service", 'test "$(id -nG dbdisplay)" = dbdisplay'):
            self.assertIn(needed, source)
        (line,) = [l for l in source.splitlines() if "useradd" in l and "dbdisplay" in l]
        self.assertNotIn("--groups", line)
        self.assertIn("--shell /usr/sbin/nologin", line)
        first_users = source.split("# AMD PMF opens", 1)[0]
        self.assertNotIn("dbdisplay", first_users)

    def test_kiosk_packages_are_pinned(self):
        source = (TEXT / "Containerfile").read_text()
        for pin in ('ARG CAGE_VERSION=0.2.0-2', 'ARG COG_VERSION=0.18.4-1', 'ARG SEATD_VERSION=0.9.1-1',
                    '"cage=$CAGE_VERSION"', '"cog=$COG_VERSION"', '"seatd=$SEATD_VERSION"', '"libseat1=$SEATD_VERSION"',
                    'ARG DISPLAY_KIOSK=0', 'systemctl enable dbnode-display.service',
                    'sha256sum -c --quiet /usr/share/darkbloom/display-assets.sha256'):
            self.assertIn(pin, source)

    def test_console_and_login_masks_are_kept(self):
        masks = (TEXT / "Containerfile").read_text().split("systemctl mask getty@.service", 1)[1]
        for name in ("serial-getty@.service", "autovt@.service", "console-getty.service", "container-getty@.service",
                     "debug-shell.service", "ssh.service", "sshd.service", "ssh.socket"):
            self.assertIn(" " + name, masks)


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
        generated = self.base / "generated"
        shutil.rmtree(generated, ignore_errors=True)
        generated.mkdir()
        record, manifest = self.base / "record.json", self.base / "manifest.sha256"
        result = subprocess.run([sys.executable, "-I", str(STAGE), str(self.source), str(TEXT), str(generated),
                                 str(record), str(manifest)], capture_output=True, text=True)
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
