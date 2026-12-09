"""The text image's pinned base image digest and Debian package locks.

No container or package manager runs here. The tests read the image source,
run scripts/apt-lock.sh against a fake dpkg-query, and run the prepare-side
record and verify steps (scripts/package-locks.py) on fixtures.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
TEXT = ROOT / "nodeos/text"
SCRIPTS = TEXT / "scripts"
PACKAGES = TEXT / "packages"
CONTAINERFILE = (TEXT / "Containerfile").read_text()
BUILDER = (TEXT / "Containerfile.builder").read_text()
DIGEST = re.compile(r"docker\.io/library/debian:trixie@sha256:[0-9a-f]{64}")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LOCKS = load("package_locks", SCRIPTS / "package-locks.py")
GENERATOR = load("lock_packages", SCRIPTS / "lock-packages.py")


def stages():
    """Containerfile stage name -> its text; the final stage is "rootfs"."""
    parts = re.split(r"^FROM \$\{BASE\}(?: AS (\S+))?$", CONTAINERFILE, flags=re.M)
    found = {(name or "rootfs"): text for name, text in zip(parts[1::2], parts[2::2])}
    found["tools"] = BUILDER
    return found


def installed_names(text):
    """Package names that a stage's apt-get install commands name."""
    names = set()
    for command in re.findall(r"apt-get install -y --no-install-recommends ([^;&]*)", text):
        for token in command.replace("\\\n", " ").split():
            names.add(token.strip('"').split("=", 1)[0])
    return names


class BaseImageTests(unittest.TestCase):
    def test_every_debian_base_reference_is_the_one_digest(self):
        (base,) = re.findall(r"^ARG BASE=(\S+)$", CONTAINERFILE, re.M)
        self.assertRegex(base, DIGEST)
        seen = 0
        for path in sorted(TEXT.rglob("*")):
            if path.is_file() and not {".work", "tests"} & set(path.parts) and path.suffix not in (".lock", ".md"):
                for ref in re.findall(r"debian:trixie\S*", path.read_text(errors="ignore")):
                    seen += 1
                    self.assertEqual("docker.io/library/" + ref, base, path)
        self.assertGreaterEqual(seen, 4)
        self.assertEqual(LOCKS.BASE.search(CONTAINERFILE).group(1), base)
        # A new base digest needs new locks.
        for lock in sorted(PACKAGES.glob("*.lock")):
            self.assertIn(f"# Base: {base}\n", lock.read_text(), lock.name)


class LockTests(unittest.TestCase):
    def test_locks_parse_and_the_formats_agree(self):
        for stage in ("tools", *LOCKS.STAGES):
            lock = LOCKS.read_lock(PACKAGES / f"{stage}.lock")
            self.assertGreater(len(lock), 50, stage)
        shell = re.search(r"grep -vqE '\^(\S+)\$'", (SCRIPTS / "apt-lock.sh").read_text()).group(1)
        self.assertEqual(shell, LOCKS.LINE.pattern)

    def test_every_stage_pins_before_and_checks_after_its_installs(self):
        for stage, text in stages().items():
            with self.subTest(stage=stage):
                self.assertIn(f"apt-lock.sh pin /var/lib/darkbloom-lock/{stage}.lock", text)
                self.assertIn(f"apt-lock.sh check /var/lib/darkbloom-lock/{stage}.lock", text)
                installs = [m.start() for m in re.finditer(r"apt-get install", text)]
                self.assertTrue(installs)
                self.assertLess(text.index("apt-lock.sh pin"), installs[0])
                self.assertGreater(text.rindex("apt-lock.sh check"), installs[-1])
        self.assertIn("rm -r /var/lib/darkbloom-lock /etc/apt/preferences.d/darkbloom-lock", stages()["rootfs"])

    def test_locks_cover_every_installed_package_and_the_generator(self):
        found = stages()
        tools = {"fontconfig", "libcap2-bin"}  # scripts/kiosk-root.py tool_versions
        for stage, spec in GENERATOR.STAGES.items():
            with self.subTest(stage=stage):
                lock = LOCKS.read_lock(PACKAGES / f"{stage}.lock")
                generated = {p.split("=", 1)[0] for _, packages in spec["steps"] for p in packages}
                generated |= {p for extra in (spec.get("variants") or {}).values() for p in extra}
                named = installed_names(found[stage])
                if stage == "kiosk-root":
                    named |= tools
                self.assertEqual(named - generated, set())
                self.assertEqual(generated - set(lock), set())
        self.assertIn('return [f"fontconfig={packages[\'fontconfig-config\']}", "libcap2-bin"]',
                      (SCRIPTS / "kiosk-root.py").read_text())

    def test_literal_versions_in_the_image_source_match_the_locks(self):
        systemd = re.search(r"^ARG SYSTEMD_VERSION=(\S+)$", CONTAINERFILE, re.M).group(1)
        self.assertEqual(systemd, GENERATOR.SYSTEMD)
        rootfs = LOCKS.read_lock(PACKAGES / "rootfs.lock")
        for name in ("systemd", "systemd-sysv", "libsystemd-shared", "libsystemd0", "udev", "libudev1"):
            self.assertEqual(rootfs[name], systemd, name)
        grants = (TEXT / "display/grants.allow").read_text()
        fontconfig = re.search(r"^package fontconfig-config (\S+)$", grants, re.M).group(1)
        self.assertEqual(LOCKS.read_lock(PACKAGES / "kiosk-root.lock")["fontconfig"], fontconfig)
        rocm = {LOCKS.read_lock(PACKAGES / f"{s}.lock")["amdrocm-core-sdk10.0-gfx1151"] for s in ("rootfs", "llama-build")}
        therock = {LOCKS.read_lock(PACKAGES / f"{s}.lock")["therock-gfx1151"] for s in ("rootfs", "llama-build")}
        self.assertEqual((len(rocm), len(therock)), (1, 1))

    def test_build_stages_the_locks_and_tags_the_tools_image_by_its_inputs(self):
        build = (TEXT / "build.sh").read_text()
        self.assertIn('"$PROFILE/packages/rootfs.lock" "$PROFILE/packages/llama-build.lock" '
                      '"$PROFILE/packages/kiosk-root.lock" "$PROFILE/scripts/apt-lock.sh" "$B/packages/"', build)
        self.assertIn('package-locks.py" record "$OUT/build-inputs.json"', build)
        self.assertIn('package-locks.py" verify "$OUT/build-inputs.json" "$WORK/build/packages"', build)
        self.assertIn('"$PROFILE/Containerfile.builder" "$PROFILE/packages/tools.lock" "$PROFILE/scripts/apt-lock.sh"',
                      build.split("ensure_builder() {", 1)[1].split("\n}", 1)[0])


class AptLockScriptTests(unittest.TestCase):
    def run_lock(self, command, lock_lines, installed=()):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            lock = base / "stage.lock"
            lock.write_text("# comment\n" + "".join(f"{l}\n" for l in lock_lines))
            fake = base / "bin"
            fake.mkdir()
            listing = base / "installed"
            listing.write_text("".join(f"{state} {entry}\n" for state, entry in installed))
            (fake / "dpkg-query").write_text(f'#!/bin/sh\ncat "{listing}"\n')
            (fake / "dpkg-query").chmod(0o755)
            env = dict(os.environ, PATH=f"{fake}:{os.environ['PATH']}", APT_LOCK_PREFERENCES=str(base / "pref"))
            done = subprocess.run(["sh", str(SCRIPTS / "apt-lock.sh"), command, str(lock)], env=env,
                                  capture_output=True, text=True)
            pref = (base / "pref").read_text() if (base / "pref").exists() else None
            return done, pref

    def test_check_accepts_a_subset_at_the_locked_versions(self):
        lock = ["libfoo=1.0-1", "libfoo-bin=2:1.0~rc1+b1", "zlib1g=1:1.3"]
        done, _ = self.run_lock("check", lock, [("installed", "zlib1g=1:1.3"), ("installed", "libfoo-bin=2:1.0~rc1+b1"),
                                                ("config-files", "old=1")])
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_check_refuses_other_versions_and_unlocked_packages(self):
        lock = ["libfoo=1.0-1", "zlib1g=1:1.3"]
        for installed in ([("installed", "libfoo=1.0-2")], [("installed", "extra=1")], []):
            done, _ = self.run_lock("check", lock, installed)
            self.assertNotEqual(done.returncode, 0, installed)

    def test_malformed_or_unsorted_locks_are_refused(self):
        for lock in (["zlib1g=1", "libfoo=1"], ["libfoo=1", "libfoo=2"], ["libfoo 1"], ["libfoo=1;rm"], []):
            for command in ("pin", "check"):
                done, pref = self.run_lock(command, lock, [("installed", "libfoo=1")])
                self.assertNotEqual(done.returncode, 0, (command, lock))
                self.assertIsNone(pref)

    def test_pin_writes_one_preference_per_package(self):
        done, pref = self.run_lock("pin", ["libfoo=1.0-1", "zlib1g=1:1.3"])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(pref, "Package: libfoo\nPin: version 1.0-1\nPin-Priority: 1001\n\n"
                               "Package: zlib1g\nPin: version 1:1.3\nPin-Priority: 1001\n\n")


class PackageLocksTests(unittest.TestCase):
    def fixture(self, base, rocm="10.0.0-4"):
        locks = base / "packages"
        locks.mkdir()
        common = [f"amdrocm-core-sdk10.0-gfx1151={rocm}", "therock-gfx1151=10.0+rex1"]
        rows = {"rootfs": ["amd64-microcode=3.1", *common, "systemd=257.13-1~deb13u1"],
                "llama-build": common, "kiosk-root": ["python3=3.13.5-1"]}
        for stage, lines in rows.items():
            (locks / f"{stage}.lock").write_text("# generated\n" + "\n".join(sorted(lines)) + "\n")
        inputs = base / "build-inputs.json"
        inputs.write_text(json.dumps(dict(profile="text-uki")))
        return inputs, locks

    def record(self, inputs, locks):
        LOCKS.record(inputs, locks, TEXT / "Containerfile", "10.0.0-4", "10.0+rex1", "3.1", "257.13-1~deb13u1")

    def test_record_adds_the_base_image_and_every_stage_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            inputs, locks = self.fixture(Path(temporary))
            self.record(inputs, locks)
            recorded = json.loads(inputs.read_text())
            self.assertEqual(recorded["profile"], "text-uki")
            self.assertRegex(recorded["base_image"], DIGEST)
            self.assertEqual(set(recorded["apt_packages"]), set(LOCKS.STAGES))
            self.assertEqual(recorded["apt_packages"]["rootfs"]["packages"]["systemd"], "257.13-1~deb13u1")
            self.assertEqual(recorded["apt_packages"]["kiosk-root"]["lock_sha256"],
                             hashlib.sha256((locks / "kiosk-root.lock").read_bytes()).hexdigest())
            LOCKS.verify(inputs, locks)
            with open(locks / "rootfs.lock", "a") as lock:
                lock.write("zstd=1.5\n")
            with self.assertRaisesRegex(SystemExit, "changed after prepare"):
                LOCKS.verify(inputs, locks)

    def test_record_refuses_a_lock_that_differs_from_the_host(self):
        with tempfile.TemporaryDirectory() as temporary:
            inputs, locks = self.fixture(Path(temporary), rocm="10.0.0-5")
            with self.assertRaisesRegex(SystemExit, "amdrocm-core-sdk10.0-gfx1151"):
                self.record(inputs, locks)
            self.assertNotIn("apt_packages", json.loads(inputs.read_text()))


class GeneratorTests(unittest.TestCase):
    def test_resolved_installs_parse_and_variants_must_agree(self):
        out = ("Inst libfoo (1.0-1 Debian:13.2/stable [amd64])\n"
               "Inst libc6 [2.41-12] (2.41-12+deb13u1 Debian-Security:13/stable-security [amd64])\nConf libfoo\n")
        self.assertEqual(dict(GENERATOR.INST.findall(out)), {"libfoo": "1.0-1", "libc6": "2.41-12+deb13u1"})
        self.assertEqual(GENERATOR.union({"a": {"x": "1"}, "b": {"x": "1", "y": "2"}}), {"x": "1", "y": "2"})
        with self.assertRaises(SystemExit):
            GENERATOR.union({"a": {"x": "1"}, "b": {"x": "2"}})

    def test_status_reads_installed_packages_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            status = Path(temporary) / "status"
            status.write_text("Package: a\nStatus: install ok installed\nVersion: 1\n\n"
                              "Package: b\nStatus: deinstall ok config-files\nVersion: 2\n")
            self.assertEqual(GENERATOR.dpkg_status(status), {"a": "1"})


if __name__ == "__main__":
    unittest.main()
