"""Static invariants of the optional display kiosk, and asset staging fixtures.

No compositor, browser, GPU or image build runs here. The checks keep the
kiosk's sandboxing, ordering and package pins from silently regressing.
"""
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
UNITS = TEXT / "rootfs/etc/systemd/system"
STAGE = TEXT / "scripts/stage-display-assets.py"


def unit(name):
    """Return {section: {key: [values]}} for a unit file, joining continuations."""
    sections, current, pending = {}, None, ""
    for raw in (UNITS / name).read_text().splitlines():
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


def words(values):
    return {w for v in values for w in v.split()}


class KioskUnitTests(unittest.TestCase):
    def setUp(self):
        self.kiosk = unit("dbnode-display.service")
        self.service = self.kiosk["Service"]

    def test_kiosk_starts_only_with_assets_and_after_the_census(self):
        u = self.kiosk["Unit"]
        self.assertIn("/usr/share/darkbloom/display/index.html", u["ConditionPathExists"])
        self.assertIn("dbnode-boot-health.service", words(u["After"]))
        self.assertIn("dbnode-gpu.service", words(u["After"]))
        self.assertEqual(u["BindsTo"], ["seatd.service"])
        self.assertEqual(self.kiosk["Install"]["WantedBy"], ["multi-user.target"])

    def test_kiosk_identity_and_sandbox(self):
        s = self.service
        self.assertEqual(s["User"], ["dbdisplay"])
        self.assertEqual(s["Group"], ["dbdisplay"])
        self.assertEqual(words(s["SupplementaryGroups"]), {"video"})
        for key, value in {"NoNewPrivileges": "yes", "ProtectSystem": "strict", "ProtectHome": "yes",
                           "PrivateTmp": "yes", "PrivateNetwork": "yes", "IPAddressDeny": "any",
                           "DevicePolicy": "closed", "RestrictNamespaces": "yes", "RestrictSUIDSGID": "yes",
                           "ProtectKernelTunables": "yes", "ProtectKernelModules": "yes",
                           "ProtectKernelLogs": "yes", "ProtectControlGroups": "yes",
                           "StandardOutput": "null", "StandardError": "null"}.items():
            self.assertEqual(s.get(key), [value], key)
        self.assertEqual(s["CapabilityBoundingSet"], [""])
        self.assertEqual(words(s["RestrictAddressFamilies"]), {"AF_UNIX", "AF_NETLINK"})
        self.assertEqual(s["DeviceAllow"], ["char-drm rw"])
        self.assertNotIn("ReadWritePaths", s)
        self.assertIn("@system-service", s["SystemCallFilter"])

    def test_kiosk_reads_only_the_feed_and_never_the_engine_or_compute_nodes(self):
        s = self.service
        self.assertEqual(s["TemporaryFileSystem"], ["/run/darkbloom:ro"])
        self.assertEqual(s["BindReadOnlyPaths"], ["/run/darkbloom/display"])
        hidden = words(s["InaccessiblePaths"])
        for path in ("/run/nodeos/host", "/run/dbnode-control", "/run/dbnode-engine",
                     "-/dev/kfd", "-/dev/dri/renderD128", "-/usr/bin/Xwayland", "-/run/dbus"):
            self.assertIn(path, hidden)

    def test_kiosk_renders_in_software_without_input_or_inspector(self):
        env = words(self.service["Environment"])
        for item in ("WLR_BACKENDS=drm", "WLR_RENDERER=pixman", "LIBGL_ALWAYS_SOFTWARE=1",
                     "LIBSEAT_BACKEND=seatd", "SEATD_SOCK=/run/seatd.sock"):
            self.assertIn(item, env)
        self.assertTrue({"WEBKIT_INSPECTOR_SERVER", "WEBKIT_INSPECTOR_HTTP_SERVER"} <= words(self.service["UnsetEnvironment"]))
        (command,) = self.service["ExecStart"]
        argv = command.split()
        self.assertEqual(argv[:4], ["/usr/bin/cage", "--", "/usr/bin/cog", "--platform=wl"])
        self.assertIn("--allow-file-access-from-file-urls=true", argv)
        self.assertIn("--allow-universal-access-from-file-urls=false", argv)
        self.assertIn("--enable-developer-extras=false", argv)
        self.assertEqual(argv[-1], "file:///usr/share/darkbloom/display/index.html?feed=file:///run/darkbloom/display/live.json")
        for forbidden in ("--automation", "--ignore-tls-errors", "--proxy", "--web-extensions-dir", "-s"):
            self.assertFalse(any(a == forbidden or a.startswith(forbidden + "=") for a in argv), forbidden)


class SeatUnitTests(unittest.TestCase):
    def test_seatd_serves_only_the_kiosk_with_no_input_devices(self):
        seat = unit("seatd.service")
        u, s = seat["Unit"], seat["Service"]
        self.assertNotIn("Install", seat)
        self.assertIn("/usr/share/darkbloom/display/index.html", u["ConditionPathExists"])
        self.assertIn("dbnode-boot-health.service", words(u["After"]))
        self.assertEqual(s["ExecStart"], ["/usr/sbin/seatd -g dbdisplay -l error"])
        self.assertEqual(s["DevicePolicy"], ["closed"])
        self.assertEqual(sorted(s["DeviceAllow"]), ["char-drm rw", "char-tty rw"])
        self.assertEqual(words(s["CapabilityBoundingSet"]), {"CAP_CHOWN", "CAP_SYS_TTY_CONFIG"})
        self.assertEqual(s["PrivateNetwork"], ["yes"])
        self.assertEqual(s["ProtectSystem"], ["strict"])
        hidden = words(s["InaccessiblePaths"])
        for path in ("/run/nodeos/host", "/run/darkbloom", "/run/dbnode-control", "/run/dbnode-engine",
                     "-/dev/kfd", "-/dev/dri/renderD128"):
            self.assertIn(path, hidden)


class FeedDirectoryTests(unittest.TestCase):
    def test_tmpfiles_match_boot_health_and_contract(self):
        lines = [l.split() for l in (TEXT / "rootfs/etc/tmpfiles.d/darkbloom-display.conf").read_text().splitlines()
                 if l and not l.startswith("#")]
        self.assertEqual(lines, [["d", "/run/darkbloom", "0750", "root", "dbnode", "-", "-"],
                                 ["d", "/run/darkbloom/display", "2750", "dbnode", "dbdisplay", "-", "-"]])
        health = unit("dbnode-boot-health.service")["Service"]
        self.assertEqual((health["User"], health["Group"], health["RuntimeDirectory"], health["RuntimeDirectoryMode"]),
                         (["root"], ["dbnode"], ["darkbloom"], ["0750"]))

    def test_agent_gains_only_the_feed_directory(self):
        agent = unit("dbnode.service")["Service"]
        self.assertEqual(words(agent["ReadWritePaths"]), {"/run/dbnode-engine", "/run/dbnode-control", "-/run/darkbloom/display"})
        self.assertEqual(words(agent["SupplementaryGroups"]), {"tss", "dbjobs"})


class ContainerfileTests(unittest.TestCase):
    def setUp(self):
        self.source = (TEXT / "Containerfile").read_text()

    def test_kiosk_packages_are_pinned_and_optional(self):
        for pin in ('ARG CAGE_VERSION=0.2.0-2', 'ARG COG_VERSION=0.18.4-1', 'ARG SEATD_VERSION=0.9.1-1',
                    '"cage=$CAGE_VERSION"', '"cog=$COG_VERSION"', '"seatd=$SEATD_VERSION"', '"libseat1=$SEATD_VERSION"',
                    'ARG DISPLAY_KIOSK=0', 'systemctl enable dbnode-display.service',
                    'rm -f /etc/systemd/system/multi-user.target.wants/seatd.service',
                    'sha256sum -c --quiet /usr/share/darkbloom/display-assets.sha256'):
            self.assertIn(pin, self.source)
        self.assertNotIn("dbnode-display.service seatd", self.source)

    def test_display_user_has_no_job_or_tpm_group(self):
        (line,) = [l for l in self.source.splitlines() if "useradd" in l and l.rstrip(" \\").endswith(" dbdisplay")]
        self.assertIn("--groups video dbdisplay", line)
        self.assertIn("--shell /usr/sbin/nologin", line)
        self.assertIn("--no-create-home", line)
        self.assertNotIn("dbjobs", line)
        self.assertNotIn("tss", line)
        self.assertIn("= 'dbdisplay video'", self.source)

    def test_console_and_login_masks_are_kept(self):
        for name in ("getty@.service", "serial-getty@.service", "autovt@.service", "console-getty.service",
                     "container-getty@.service", "debug-shell.service", "ssh.service", "sshd.service", "ssh.socket"):
            self.assertIn(" " + name, self.source.split("systemctl mask", 1)[1])


class StagingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="display-assets-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "assets"
        (self.source / "fonts").mkdir(parents=True)
        (self.source / "index.html").write_text("<!doctype html><title>fixture</title>\n")
        (self.source / "grid-live.js").write_text("// fixture\n")
        (self.source / "fonts/Fixture-Regular.woff2").write_bytes(b"\0fixture")

    def stage(self):
        share = self.base / "share"
        shutil.rmtree(share, ignore_errors=True)
        share.mkdir()
        record = self.base / "record.json"
        result = subprocess.run([sys.executable, "-I", str(STAGE), str(self.source), str(share), str(record)],
                                capture_output=True, text=True)
        return result, share, record

    def test_copy_manifest_and_record_agree(self):
        result, share, record = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = json.loads(record.read_text())
        self.assertEqual([r["path"] for r in rows], ["fonts/Fixture-Regular.woff2", "grid-live.js", "index.html"])
        manifest = (share / "display-assets.sha256").read_text().splitlines()
        self.assertEqual(manifest, [f"{r['sha256']}  /usr/share/darkbloom/display/{r['path']}" for r in rows])
        copied = share / "display/fonts/Fixture-Regular.woff2"
        self.assertEqual(copied.read_bytes(), b"\0fixture")
        self.assertEqual(stat.S_IMODE(copied.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE((share / "display/fonts").stat().st_mode), 0o755)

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
                result, share, _ = self.stage()
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((share / "display-assets.sha256").exists())


if __name__ == "__main__":
    unittest.main()
