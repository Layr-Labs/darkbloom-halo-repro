"""Pair images: shel source pin, role definition, kernel and USB4 stream
files, build mode and models set.

Every test runs the repository's own scripts (scripts/pair-image.py,
scripts/stage-models.py, scripts/pair-models-manifest.py and build.sh) on
small synthetic inputs. No container, compiler or model file is used. One
test runs mkfs.erofs when it is installed (MKFS_EROFS names another binary).
"""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
TEXT = ROOT / "nodeos/text"
SCRIPTS = TEXT / "scripts"
PAIR_TOKENS = ["ttm.pages_limit=30720000", "kho=off"]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PAIR = load("pair_image", "pair-image.py")
STAGE = load("stage_models", "stage-models.py")
GENERATOR = load("pair_models_manifest", "pair-models-manifest.py")
DEVICE = importlib.util.module_from_spec(spec := importlib.util.spec_from_file_location(
    "device_config", ROOT / "tools/halo-e2e/device_config.py"))
spec.loader.exec_module(DEVICE)
GOOD_DEVICE = dict(v=1, hostname="fixture-halo", owner_user="operator",
                   host_partuuid="11111111-2222-3333-4444-555555555555",
                   host_root_uuid="22222222-3333-4444-5555-666666666666",
                   esp_mount="/boot/efi", esp_device="/dev/nvme4n2p3",
                   esp_partuuid="33333333-4444-5555-6666-777777777777",
                   esp_disk="/dev/nvme4n2", esp_partition=3, factory_efi_dir="EFI/vendor",
                   factory_boot_label="Vendor Boot", mok_cert_sha256="a" * 64, wifi_iface="wlan0")


def run(*argv, env=None):
    return subprocess.run([str(arg) for arg in argv], env=env, capture_output=True, text=True)


def source_entry(name, data, commit):
    repository = f"fixture-owner/{name}"
    return {"name": name, "repository": repository, "commit": commit,
            "url": f"https://codeload.github.com/{repository}/tar.gz/{commit}",
            "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def PAIR_INPUTS(base):
    """Every input a pair role needs, as placeholders (prepare stops before it reads them)."""
    return {"SHEL_SOURCES": str(base), "MODELS_MANIFEST": str(base / "models.json"),
            "PAIR_KERNEL_DEB": str(base / "kernel.deb"), "PAIR_ENGINE_START_TIMEOUT": "900"}


def LEAD_INPUTS(base):
    return PAIR_INPUTS(base) | {"COORDINATOR": "wss://coordinator.invalid/v1/provider/ws",
                                "CA_CERT": str(base / "ca.pem"), "PAIRING_TOKEN_FILE": str(base / "token")}


def stage_section(containerfile):
    """The text of the shel-build stage, up to the next FROM."""
    start = containerfile.index("FROM rocm-dev AS shel-build")
    return containerfile[start:containerfile.index("\nFROM ", start + 1)]


class SourcePinTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pair-pin-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.data = {"shel": b"synthetic shel tarball bytes", "trellis": b"synthetic trellis tarball"}
        self.pin = {"shel": source_entry("strix-halo-engine-lab", self.data["shel"], "1" * 40),
                    "trellis": source_entry("strix-trellis", self.data["trellis"], "2" * 40)}
        self.pin_path = self.base / "shel-source.json"
        self.pin_path.write_text(json.dumps(self.pin))
        self.sources = self.base / "sources"
        self.sources.mkdir()
        for key, data in self.data.items():
            (self.sources / PAIR.tarball_name(self.pin[key])).write_bytes(data)

    def test_checked_in_pin_is_valid_and_the_stage_consumes_what_build_sh_passes(self):
        self.assertEqual(run(sys.executable, "-I", SCRIPTS / "pair-image.py", "check", TEXT / "shel-source.json").returncode, 0)
        pin = json.loads((TEXT / "shel-source.json").read_text())
        build = self.base / "build"
        PAIR.stage("lead", self.pin_path, self.sources, build)
        inputs = self.base / "build-inputs.json"
        inputs.write_text(json.dumps({"pair_role": "lead", "shel_source": self.pin, "coordinator_session": True}))
        args = PAIR.build_args(inputs, build / "shel")
        names = [arg.split("=", 1)[0] for arg in args[1::2]]
        section = stage_section((TEXT / "Containerfile").read_text())
        # The role's coordinator session is an argument of the final stage.
        self.assertEqual(names[-1], "COORDINATOR_SESSION")
        final = (TEXT / "Containerfile").read_text().rsplit("\nFROM ${BASE}\n", 1)[1]
        self.assertIn("ARG COORDINATOR_SESSION=1", final)
        self.assertIn('"$COORDINATOR_SESSION"', final)
        for name in names[:-1]:
            self.assertIn(f"ARG {name}", section)
            self.assertIn(f'"${name}"', section)
        for staged in sorted(path.name for path in (build / "shel").iterdir()):
            self.assertIn(f"/shel/{staged}", section)
        self.assertIn("COPY build/shel/ /shel/", section)
        self.assertIn("RUN --network=none", section)
        self.assertIn("| sha256sum -c -", section)
        self.assertIn("COPY --from=shel-build /stage/ /", (TEXT / "Containerfile").read_text())
        self.assertIn('SHEL_PIN=$PROFILE/shel-source.json', (TEXT / "build.sh").read_text())
        self.assertEqual({pin["shel"]["commit"][:12], pin["trellis"]["commit"][:12]}, {"697e0a929634", "a34516bf91b9"})

    def test_pin_refuses_wrong_shape(self):
        PAIR.check_pin(self.pin)
        bad = [
            {"shel": self.pin["shel"]},
            {**self.pin, "extra": self.pin["shel"]},
            {**self.pin, "shel": {**self.pin["shel"], "url": "https://example.invalid/x.tar.gz"}},
            {**self.pin, "shel": {**self.pin["shel"], "url": self.pin["trellis"]["url"]}},
            {**self.pin, "shel": {**self.pin["shel"], "commit": "1" * 12}},
            {**self.pin, "shel": {**self.pin["shel"], "sha256": "A" * 64}},
            {**self.pin, "shel": {**self.pin["shel"], "bytes": True}},
            {**self.pin, "shel": {**self.pin["shel"], "bytes": 0}},
            {**self.pin, "shel": {**self.pin["shel"], "name": "other"}},
            {**self.pin, "shel": {**self.pin["shel"], "mirror": "x"}},
        ]
        for pin in bad:
            with self.subTest(pin=pin), self.assertRaises(ValueError):
                PAIR.check_pin(pin)

    def test_default_build_stages_nothing_and_refuses_pair_inputs(self):
        build = self.base / "build"
        PAIR.stage("", self.pin_path, "", build)
        self.assertFalse(build.exists())
        with self.assertRaisesRegex(ValueError, "SHEL_SOURCES needs PAIR_ROLE"):
            PAIR.stage("", self.pin_path, self.sources, build)
        for role, sources in (("primary", self.sources), ("lead", "")):
            with self.subTest(role=role), self.assertRaises(ValueError):
                PAIR.stage(role, self.pin_path, sources, build)

    def test_pair_stage_copies_only_the_checked_tarballs(self):
        build = self.base / "build"
        PAIR.stage("secondary", self.pin_path, self.sources, build)
        for key, data in self.data.items():
            staged = build / "shel" / f"{key}.tar.gz"
            self.assertEqual(staged.read_bytes(), data)
            self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o644)
        # A pair image changes no other build input (the module block included).
        self.assertEqual(sorted(path.relative_to(build).as_posix() for path in build.rglob("*")),
                         ["shel", "shel/shel.tar.gz", "shel/trellis.tar.gz"])

    def test_stage_refuses_a_changed_or_linked_tarball(self):
        name = PAIR.tarball_name(self.pin["shel"])
        tampered = bytearray(self.data["shel"])
        tampered[0] ^= 1
        (self.sources / name).write_bytes(bytes(tampered))
        build = self.base / "build"
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            PAIR.stage("lead", self.pin_path, self.sources, build)
        self.assertFalse((build / "shel/shel.tar.gz").exists())
        (self.sources / name).write_bytes(self.data["shel"] + b"x")
        with self.assertRaisesRegex(ValueError, "size"):
            PAIR.stage("lead", self.pin_path, self.sources, self.base / "build2")
        real = self.base / "real.tar.gz"
        real.write_bytes(self.data["shel"])
        (self.sources / name).unlink()
        (self.sources / name).symlink_to(real)
        with self.assertRaises(OSError):
            PAIR.stage("lead", self.pin_path, self.sources, self.base / "build3")

    def test_build_args_recheck_the_staged_tarballs(self):
        build = self.base / "build"
        PAIR.stage("lead", self.pin_path, self.sources, build)
        inputs = self.base / "build-inputs.json"
        inputs.write_text(json.dumps({"pair_role": "lead", "shel_source": self.pin, "coordinator_session": True}))
        result = run(sys.executable, "-I", SCRIPTS / "pair-image.py", "build-args", inputs, build / "shel")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        # build.sh rootfs expects exactly this count.
        self.assertIn("${#PAIR_ARGS[@]} -eq 12", (TEXT / "build.sh").read_text())
        self.assertEqual(lines[0::2], ["--build-arg"] * 6)
        self.assertEqual(lines[1], "PAIR_IMAGE=1")
        self.assertIn("SHEL_COMMIT=" + "1" * 40, lines)
        self.assertEqual(lines[-1], "COORDINATOR_SESSION=1")
        inputs.write_text(json.dumps({"pair_role": "secondary", "shel_source": self.pin, "coordinator_session": False}))
        self.assertEqual(PAIR.build_args(inputs, build / "shel")[-1], "COORDINATOR_SESSION=0")
        inputs.write_text(json.dumps({"pair_role": "secondary", "shel_source": self.pin, "coordinator_session": True}))
        with self.assertRaisesRegex(ValueError, "coordinator session"):
            PAIR.build_args(inputs, build / "shel")
        inputs.write_text(json.dumps({"pair_role": "lead", "shel_source": self.pin, "coordinator_session": True}))
        (build / "shel/trellis.tar.gz").write_bytes(b"x" * len(self.data["trellis"]))
        self.assertNotEqual(run(sys.executable, "-I", SCRIPTS / "pair-image.py", "build-args", inputs, build / "shel").returncode, 0)
        inputs.write_text(json.dumps({"shel_source": self.pin}))
        with self.assertRaisesRegex(ValueError, "not a pair image"):
            PAIR.build_args(inputs, build / "shel")


class BuildModeTests(unittest.TestCase):
    """build.sh itself: prepare's pair checks and the signed command line."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pair-build-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.envfile = self.base / "environment.sh"
        self.envfile.write_text(
            "python3() { " + shlex.quote(sys.executable) + ' "$@"; }\n'
            'uname() { case "$1" in -s) echo Linux;; -m) echo x86_64;; -r) echo fixture-kernel;; esac; }\n'
            'sha256sum() { python3 -c \'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())\' "$1"; }\n')
        roles = PAIR.load_roles()
        cleared = {"PAIR_ROLE", "WIFI_MODE", "WIFI_PROFILE", "AGENT", "COORDINATOR", "CA_CERT", "PAIRING_TOKEN_FILE",
                   "KVER", *PAIR.pair_only_inputs(roles), *roles["pair_inputs"]["refused"]}
        self.env = {key: value for key, value in os.environ.items() if key not in cleared}
        self.env |= {"BASH_ENV": str(self.envfile), "NODEOS_TEXT_WORK": str(self.base / "work")}

    def build(self, *args, **extra):
        return run("bash", TEXT / "build.sh", *args, env=self.env | extra)

    def options(self, inputs):
        out = self.base / "work/out"
        out.mkdir(parents=True, exist_ok=True)
        config = out / "device.json"
        config.write_bytes(DEVICE.canonical(GOOD_DEVICE))
        (out / "root.roothash").write_text("b" * 64 + "\n")
        (out / "models.roothash").write_text("c" * 64 + "\n")
        inputs = {"device_config_sha256": hashlib.sha256(config.read_bytes()).hexdigest()} | inputs
        (out / "build-inputs.json").write_text(json.dumps(inputs))
        result = self.build("options", ID="fixture-v1")
        return result, (out / "options").read_text().split() if result.returncode == 0 else None

    def test_default_options_have_no_pair_arguments_and_pair_adds_exactly_them(self):
        result, default = self.options({})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse([token for token in default if token.startswith(("ttm.", "kho"))])
        for role in ("lead", "secondary"):
            with self.subTest(role=role):
                result, pair = self.options({"pair_role": role})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual([token for token in pair if token not in default], PAIR_TOKENS)
                self.assertEqual([token for token in pair if token not in PAIR_TOKENS], default)
                self.assertEqual(len(pair), len(default) + 2)
        result, _ = self.options({"pair_role": "primary"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid prepared pair role", result.stderr)

    def test_prepare_checks_pair_inputs_before_anything_else(self):
        sealed = {"WIFI_MODE": "tpm-sealed"}
        result = self.build("prepare", **sealed, PAIR_ROLE="primary")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PAIR_ROLE must be lead, secondary or unset", result.stderr)
        result = self.build("prepare", **sealed, SHEL_SOURCES=str(self.base))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHEL_SOURCES needs PAIR_ROLE", result.stderr)
        result = self.build("prepare", **sealed, PAIR_ROLE="lead")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHEL_SOURCES", result.stderr)
        for extra in ({}, {"PAIR_ROLE": "lead", **LEAD_INPUTS(self.base)},
                      {"PAIR_ROLE": "secondary", **PAIR_INPUTS(self.base), "WIFI_MODE": "none",
                       "PAIR_RANK1_READY_AFTER": "30"}):
            with self.subTest(extra=extra):
                result = self.build("prepare", **(sealed | extra))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("AGENT", result.stderr)

    def test_prepare_refuses_pair_only_inputs_without_a_role_and_role_inputs_by_role(self):
        sealed = {"WIFI_MODE": "tpm-sealed"}
        roles = PAIR.load_roles()
        for name in PAIR.pair_only_inputs(roles):
            with self.subTest(name=name):
                result = self.build("prepare", **sealed, **{name: "x"})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{name} needs PAIR_ROLE", result.stderr)
        result = self.build("prepare", WIFI_MODE="none")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("WIFI_MODE=none", result.stderr)
        secondary = {"PAIR_ROLE": "secondary", **PAIR_INPUTS(self.base), "PAIR_RANK1_READY_AFTER": "30"}
        for name in ("COORDINATOR", "CA_CERT", "PAIRING_TOKEN_FILE", "WIFI_PROFILE", "TEXT_MODEL"):
            with self.subTest(refused=name):
                result = self.build("prepare", **secondary, **{name: str(self.base / "x")})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{name} is not an input of PAIR_ROLE=secondary", result.stderr)
        result = self.build("prepare", **secondary, WIFI_MODE="embedded")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("takes WIFI_MODE none", result.stderr)
        result = self.build("prepare", **(secondary | {"PAIR_RANK1_READY_AFTER": ""}), WIFI_MODE="none")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("needs PAIR_RANK1_READY_AFTER", result.stderr)
        lead = {"PAIR_ROLE": "lead", **LEAD_INPUTS(self.base)}
        result = self.build("prepare", **lead, **sealed, PAIR_RANK1_READY_AFTER="30")
        self.assertIn("PAIR_RANK1_READY_AFTER is not an input of PAIR_ROLE=lead", result.stderr)
        result = self.build("prepare", **lead, WIFI_MODE="none")
        self.assertIn("takes WIFI_MODE embedded or tpm-sealed", result.stderr)
        result = self.build("prepare", **(lead | {"COORDINATOR": ""}), **sealed)
        self.assertIn("PAIR_ROLE=lead needs COORDINATOR", result.stderr)

    def test_a_secondary_has_no_wifi_and_no_coordinator_on_the_command_line(self):
        result, default = self.options({})
        self.assertEqual(result.returncode, 0, result.stderr)
        result, secondary = self.options({"pair_role": "secondary", "wifi_mode": "none"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([token for token in secondary if token not in PAIR_TOKENS], default)
        result, _ = self.options({"wifi_mode": "other"})
        self.assertNotEqual(result.returncode, 0)


class ModelSetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pair-models-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "source"
        (self.source / "ours-K4").mkdir(parents=True)
        self.files = {"weights.gguf": b"synthetic weights" * 100, "ours-K4/dense.L0.safetensors": b"pack",
                      "mixB.txt": b"head=K5\n"}
        for path, data in self.files.items():
            (self.source / path).write_bytes(data)
            (self.source / path).chmod(0o644)
        (self.source / "weights.gguf.part").write_bytes(b"left over")
        self.manifest = {"v": 1, "name": "fixture", "files": [
            {"path": path, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for path, data in self.files.items()]}

    def stage(self, manifest=None, name="stage"):
        path = self.base / f"{name}.json"
        path.write_text(json.dumps(manifest or self.manifest))
        stage, summary = self.base / name, self.base / f"{name}-summary.json"
        return run(sys.executable, "-I", SCRIPTS / "stage-models.py", path, self.source, stage, summary), stage, summary

    def test_stages_exactly_the_listed_files_without_copying(self):
        result, stage, summary = self.stage()
        self.assertEqual(result.returncode, 0, result.stderr)
        staged = {path.relative_to(stage / "fixture").as_posix(): path for path in (stage / "fixture").rglob("*") if path.is_file()}
        self.assertEqual(set(staged), set(self.files))
        for path, data in self.files.items():
            self.assertEqual(staged[path].read_bytes(), data)
            self.assertEqual(staged[path].stat().st_ino, (self.source / path).stat().st_ino)
        self.assertEqual(stat.S_IMODE((stage / "fixture/ours-K4").stat().st_mode), 0o755)
        report = json.loads(summary.read_text())
        self.assertEqual((report["files"], report["bytes"], report["methods"]),
                         (3, sum(map(len, self.files.values())), {"link": 3}))

    def test_refuses_wrong_size_or_digest_and_leaves_no_stage(self):
        wrong_size = json.loads(json.dumps(self.manifest))
        wrong_size["files"][0]["bytes"] += 1
        wrong_digest = json.loads(json.dumps(self.manifest))
        wrong_digest["files"][1]["sha256"] = "0" * 64
        for label, manifest, message in (("size", wrong_size, "manifest says"), ("digest", wrong_digest, "SHA-256")):
            with self.subTest(label=label):
                result, stage, _ = self.stage(manifest, label)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse(stage.exists())

    def test_refuses_unsafe_paths_and_bad_rows(self):
        row = self.manifest["files"][0]
        bad_paths = ["../weights.gguf", "/etc/passwd", "a/../weights.gguf", "./weights.gguf", "a//b", ".hidden",
                     "dir/", "", "a\\b", "x/" * 20 + "y"]
        for path in bad_paths:
            with self.subTest(path=path), self.assertRaises(ValueError):
                STAGE.check_manifest({**self.manifest, "files": [{**row, "path": path}]})
        bad = [{**self.manifest, "name": "../x"}, {**self.manifest, "v": True}, {**self.manifest, "files": []},
               {**self.manifest, "extra": 1}, {**self.manifest, "files": [row, row]},
               {**self.manifest, "files": [{**row, "path": "a"}, {**row, "path": "a/b"}]},
               {**self.manifest, "files": [{**row, "bytes": -1}]}, {**self.manifest, "files": [{**row, "bytes": 1.0}]},
               {**self.manifest, "files": [{**row, "sha256": row["sha256"].upper()}]},
               {**self.manifest, "files": [{**row, "mode": 420}]}]
        for manifest in bad:
            with self.subTest(manifest=manifest), self.assertRaises(ValueError):
                STAGE.check_manifest(manifest)
        result, stage, _ = self.stage({**self.manifest, "files": [{**row, "path": "../source/weights.gguf"}]}, "escape")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsafe file path", result.stderr)
        self.assertFalse(stage.exists())

    def test_refuses_links_in_the_source_and_unlinkable_modes(self):
        outside = self.base / "outside.gguf"
        outside.write_bytes(self.files["weights.gguf"])
        (self.source / "weights.gguf").unlink()
        (self.source / "weights.gguf").symlink_to(outside)
        result, stage, _ = self.stage(name="file-link")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("weights.gguf", result.stderr)
        self.assertFalse(stage.exists())
        (self.source / "weights.gguf").unlink()
        (self.source / "weights.gguf").write_bytes(self.files["weights.gguf"])
        (self.source / "weights.gguf").chmod(0o644)
        (self.source / "ours-K4").rename(self.base / "packs")
        (self.source / "ours-K4").symlink_to(self.base / "packs")
        result, stage, _ = self.stage(name="dir-link")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ours-K4", result.stderr)
        (self.source / "ours-K4").unlink()
        (self.base / "packs").rename(self.source / "ours-K4")
        (self.source / "mixB.txt").chmod(0o666)
        result, stage, _ = self.stage(name="mode")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("make it 0644", result.stderr)
        self.assertFalse(stage.exists())
        (self.source / "mixB.txt").chmod(0o644)
        result, stage, _ = self.stage(name="again")
        self.assertEqual(result.returncode, 0, result.stderr)
        result, _, _ = self.stage(name="again")
        self.assertNotEqual(result.returncode, 0)


class PairManifestTests(unittest.TestCase):
    def test_checked_in_manifest_is_the_pair_set(self):
        manifest = STAGE.check_manifest(json.loads((TEXT / "pair/deepseek41-models.json").read_text()))
        rows = {row["path"]: row for row in manifest["files"]}
        self.assertEqual(manifest["name"], "deepseek41")
        self.assertEqual(manifest["provenance"]["shel_commit"], json.loads((TEXT / "shel-source.json").read_text())["shel"]["commit"])
        # The Q2 weights pin in shel's deepseek41_model.hpp.
        self.assertEqual(rows["DeepSeek-V4.1-Flash-1017-Q2.gguf"]["sha256"],
                         "5365629079214ff28becbbab7c0900ef9865b79c0f0c64d951924bb362ae5b67")
        for name in ("core48k.bin", "core32k.bin"):
            self.assertEqual(rows["vocab/" + name], {**rows["aux/vocab/" + name], "path": "vocab/" + name})

    def test_generator_follows_the_recipe_and_refuses_conflicts(self):
        with tempfile.TemporaryDirectory(prefix="pair-metadata-") as temporary:
            metadata = Path(temporary)
            def mirror(repo, rows, lfs=True):
                (metadata / f"{repo}.SHA256SUMS").write_text("".join(f"{digest}  {name}\n" for name, digest, _ in rows))
                tree = [{"type": "file", "path": name, "size": size, **({"lfs": {"oid": digest}} if lfs else {})}
                        for name, digest, size in rows]
                (metadata / f"{repo}.tree.json").write_text(json.dumps(tree))
            license_row = ("LICENSE", "e" * 64, 10)
            (gguf, _, _), (u6, _, _), (trellis, _, _) = GENERATOR.RECIPE
            mirror(gguf, [("DeepSeek-V4.1-Flash-1017-Q2.gguf", "a" * 64, 100),
                          ("DeepSeek-V4.1-Flash-1017-DSpark-MXFP4.gguf", "b" * 64, 20),
                          ("calibration/README.md", "f" * 64, 5), license_row])
            mirror(u6, [("c-u6.gguf", "c" * 64, 30), ("c-u6.json", "d" * 64, 3), ("aux/vocab/core48k.bin", "1" * 64, 4),
                        ("aux/draft-keep-stats.jsonl", "2" * 64, 2), ("calib/cpu.imat", "3" * 64, 9), license_row])
            mirror(trellis, [("ours-K4/index.json", "4" * 64, 1), ("ours-K5/index.json", "5" * 64, 1),
                             ("ours-K3/index.json", "6" * 64, 1), ("mixB.txt", "7" * 64, 1), license_row])
            paths = [row["path"] for row in GENERATOR.build(metadata)["files"]]
            self.assertEqual(paths, sorted(["DeepSeek-V4.1-Flash-1017-Q2.gguf", "DeepSeek-V4.1-Flash-1017-DSpark-MXFP4.gguf",
                                            "LICENSE", "c-u6.gguf", "c-u6.json", "aux/vocab/core48k.bin", "vocab/core48k.bin",
                                            "aux/draft-keep-stats.jsonl", "ours-K4/index.json", "ours-K5/index.json", "mixB.txt"]))
            mirror(trellis, [("ours-K4/index.json", "4" * 64, 1), ("ours-K5/index.json", "5" * 64, 1),
                             ("mixB.txt", "7" * 64, 1), ("LICENSE", "9" * 64, 10)])
            with self.assertRaisesRegex(ValueError, "different files"):
                GENERATOR.build(metadata)
            mirror(trellis, [("ours-K4/index.json", "4" * 64, 1), ("mixB.txt", "7" * 64, 1)])
            with self.assertRaisesRegex(ValueError, "no file for ours-K5"):
                GENERATOR.build(metadata)
            mirror(trellis, [("ours-K4/index.json", "4" * 64, 1), ("ours-K5/index.json", "5" * 64, 1), ("mixB.txt", "7" * 64, 1)])
            tree = json.loads((metadata / f"{trellis}.tree.json").read_text())
            tree[0]["lfs"]["oid"] = "8" * 64
            (metadata / f"{trellis}.tree.json").write_text(json.dumps(tree))
            with self.assertRaisesRegex(ValueError, "LFS object differs"):
                GENERATOR.build(metadata)


class RoleDefinitionTests(unittest.TestCase):
    """pair/roles.json is the one definition of what differs between the roles."""

    def setUp(self):
        self.roles = PAIR.load_roles()

    def env(self, role, **extra):
        base = {"SHEL_SOURCES": "s", "MODELS_MANIFEST": "m", "PAIR_KERNEL_DEB": "k", "PAIR_ENGINE_START_TIMEOUT": "900"}
        if role == "lead":
            base |= {"COORDINATOR": "c", "CA_CERT": "a", "PAIRING_TOKEN_FILE": "t"}
        else:
            base |= {"PAIR_RANK1_READY_AFTER": "60"}
        return base | extra

    def test_checked_in_roles(self):
        lead, secondary = self.roles["roles"]["lead"], self.roles["roles"]["secondary"]
        self.assertEqual((lead["rank"], secondary["rank"]), (0, 1))
        self.assertEqual((lead["coordinator_session"], secondary["coordinator_session"]), (True, False))
        self.assertEqual(secondary["wifi_modes"], ["none"])
        self.assertIsNone(secondary["http"])
        self.assertEqual(lead["http"], {"bind": "127.0.0.1", "port": 8080, "health": "/health"})
        self.assertEqual(PAIR.role_inputs("lead", self.env("lead"), self.roles), (True, "embedded", "dbnode-shel.service"))
        self.assertEqual(PAIR.role_inputs("secondary", self.env("secondary"), self.roles), (False, "none", "dbnode-shel.service"))
        self.assertIsNone(PAIR.role_inputs("", {"WIFI_MODE": "embedded"}, self.roles))

    def test_role_inputs_refusals(self):
        cases = [
            ("", {"MODELS_MANIFEST": "m"}, "MODELS_MANIFEST needs PAIR_ROLE"),
            ("", {"PAIR_KERNEL_DEB": "k"}, "PAIR_KERNEL_DEB needs PAIR_ROLE"),
            ("", {"WIFI_MODE": "none"}, "WIFI_MODE=none"),
            ("other", {}, "PAIR_ROLE must be"),
            ("lead", self.env("lead", TEXT_MODEL="x"), "TEXT_MODEL is not an input"),
            ("lead", self.env("lead", TEXT_CONTEXT_SIZE="8192"), "TEXT_CONTEXT_SIZE is not an input"),
            ("lead", self.env("lead", PAIR_ENGINE_START_TIMEOUT="59"), "PAIR_ENGINE_START_TIMEOUT must be"),
            ("lead", self.env("lead", PAIR_ENGINE_START_TIMEOUT="7201"), "PAIR_ENGINE_START_TIMEOUT must be"),
            ("lead", self.env("lead", PAIR_ENGINE_START_TIMEOUT="1e3"), "PAIR_ENGINE_START_TIMEOUT must be"),
            ("lead", self.env("lead", WIFI_MODE="none"), "takes WIFI_MODE"),
            ("secondary", self.env("secondary", PAIR_RANK1_READY_AFTER="900"), "PAIR_RANK1_READY_AFTER must be"),
            ("secondary", self.env("secondary", PAIR_RANK1_READY_AFTER="0"), "PAIR_RANK1_READY_AFTER must be"),
            ("secondary", self.env("secondary", WIFI_PROFILE="p"), "WIFI_PROFILE is not an input"),
            ("secondary", self.env("secondary", WIFI_MODE="tpm-sealed"), "takes WIFI_MODE none"),
        ]
        for role, env, message in cases:
            with self.subTest(role=role, message=message), self.assertRaisesRegex(ValueError, message):
                PAIR.role_inputs(role, env, self.roles)
        env = self.env("lead")
        env.pop("PAIR_KERNEL_DEB")
        with self.assertRaisesRegex(ValueError, "PAIR_ROLE=lead needs PAIR_KERNEL_DEB"):
            PAIR.role_inputs("lead", env, self.roles)

    def test_role_definition_refuses_inconsistent_roles(self):
        def changed(edit):
            roles = json.loads(json.dumps(self.roles))
            edit(roles)
            return roles
        bad = [
            lambda r: r["roles"]["secondary"].update(rank=0),
            lambda r: r["roles"]["secondary"].update(wifi_modes=["embedded"]),
            lambda r: r["roles"]["lead"].update(wifi_modes=["none"]),
            lambda r: r["roles"]["secondary"]["inputs"]["refused"].remove("CA_CERT"),
            lambda r: r["roles"]["lead"]["inputs"]["required"].remove("COORDINATOR"),
            lambda r: r["roles"]["secondary"].update(http={"bind": "127.0.0.1", "port": 8080, "health": "/health"}),
            lambda r: r["roles"]["lead"].update(http={"bind": "0.0.0.0", "port": 8080, "health": "/health"}),
            lambda r: r["engine"].update(device_group="dbjobs"),
            lambda r: r["engine"].update(unit="dbnode-llama.service"),
            lambda r: r["engine"].update(stream_devices=["/dev/kvm"]),
            lambda r: r["engine"].update(args=["--transport", "tcp listen"]),
            lambda r: r["pair_inputs"]["required"].remove("PAIR_ENGINE_START_TIMEOUT"),
            lambda r: r.update(extra=1),
        ]
        for edit in bad:
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                PAIR.check_roles(changed(edit))

    def test_build_files_hold_no_role_value(self):
        # Every value that differs by role lives in roles.json: build.sh and the
        # Containerfile only read what pair-image.py derives from it.
        for path in (TEXT / "build.sh", TEXT / "Containerfile"):
            text = path.read_text()
            for value in ("--rank", "--http-port", "--http-bind", "usb4auto", "PAIR_RANK1_READY_AFTER",
                          "tbstream", "strix-deepseek41-serve MODEL", "dbnode-shel"):
                self.assertNotIn(value, text, f"{path.name}: {value}")
            self.assertNotIn('"$PAIR_ROLE" = lead', text)
            self.assertNotIn('"$PAIR_ROLE" = secondary', text)

    def test_engine_unit_runs_the_documented_command_per_role(self):
        # shel 697e0a929634 docs/pair-setup.md and scripts/pair/ds41-pair-launch:
        #   STRIX_DS41_PACKS=DIR strix-deepseek41-serve DIR/DeepSeek-V4.1-Flash-1017-Q2.gguf
        #     --rank R --transport usb4auto --profile default [rank 0: --http-bind 127.0.0.1 --http-port 8080]
        packs = "/usr/share/darkbloom/models/deepseek41"
        documented = ["/usr/bin/strix-deepseek41-serve", f"{packs}/DeepSeek-V4.1-Flash-1017-Q2.gguf",
                      "--rank", "R", "--transport", "usb4auto", "--profile", "default"]
        for role, rank, http in (("lead", "0", ["--http-bind", "127.0.0.1", "--http-port", "8080"]), ("secondary", "1", [])):
            with self.subTest(role=role):
                command, packs_dir = PAIR.engine_command(role, self.roles, "deepseek41")
                self.assertEqual(command, [rank if a == "R" else a for a in documented] + http)
                self.assertEqual(packs_dir, packs)
                unit = PAIR.engine_unit(role, self.roles, "deepseek41")
                self.assertNotIn("@", "".join(line for line in unit.splitlines() if not line.startswith("SystemCallFilter=")))
                service = unit_settings(unit)
                self.assertEqual(service["ExecStart"], [" ".join(command)])
                self.assertEqual(service["Environment"][1], f"STRIX_DS41_PACKS={packs}")
                self.assertEqual(sorted(service["DeviceAllow"]),
                                 sorted(["/dev/kfd rw", "/dev/dri/renderD128 rw"] +
                                        [f"/dev/tbstream{i} rw" for i in range(4)]))
                self.assertEqual(service["SupplementaryGroups"], ["render"])
                self.assertIn("usb4stream-lab.service", service["Requires"][0].split())
                self.assertIn("usb4stream-lab.service", service["After"][0].split())
                # The network policy check reads the coordinator origin: the lead only.
                self.assertEqual("ExecStartPre" in service, role == "lead")

    def test_engine_unit_keeps_every_llama_unit_confinement(self):
        llama = unit_settings((TEXT / "rootfs/etc/systemd/system/dbnode-llama.service").read_text())
        for role in ("lead", "secondary"):
            shel = unit_settings(PAIR.engine_unit(role, self.roles, "deepseek41"))
            for key, values in llama.items():
                if key in ("Description", "ExecStart", "ExecStartPre", "EnvironmentFile", "Requires", "After"):
                    continue
                with self.subTest(role=role, key=key):
                    if key == "DeviceAllow":
                        self.assertLessEqual(set(values), set(shel[key]))
                    elif key == "Environment":
                        self.assertEqual(shel[key][0], values[0])
                    else:
                        self.assertEqual(shel[key], values)
            for dependency in llama["Requires"][0].split():
                self.assertIn(dependency, shel["Requires"][0].split())

    def test_supervisor_settings_per_role_and_run_engine_defaults(self):
        lead = PAIR.supervisor_dropin("lead", self.roles, 900, None)
        self.assertIn("TimeoutStartSec=900\n", lead)
        self.assertIn("DB_ENGINE_UNIT=dbnode-shel.service DB_ENGINE_START_TIMEOUT=900", lead)
        self.assertIn("DB_ENGINE_HEALTH=http://127.0.0.1:8080/health DB_ENGINE_READY_AFTER=0", lead)
        secondary = PAIR.supervisor_dropin("secondary", self.roles, 900, 120)
        self.assertIn("Environment=DB_ENGINE_HEALTH= DB_ENGINE_READY_AFTER=120\n", secondary)
        script = (TEXT / "rootfs/usr/lib/darkbloom/engine/run-engine.sh").read_text()
        # Without the pair drop-in the supervisor runs the llama.cpp engine as before.
        for line in ("UNIT=${DB_ENGINE_UNIT:-dbnode-llama.service}", "HEALTH=${DB_ENGINE_HEALTH-http://127.0.0.1:8080/health}",
                     "START_TIMEOUT=${DB_ENGINE_START_TIMEOUT:-1200}"):
            self.assertIn(line, script)
        self.assertIn("TimeoutStartSec=120", (TEXT / "rootfs/etc/systemd/system/dbnode-engine.service").read_text())
        self.assertFalse((TEXT / "rootfs/etc/systemd/system/dbnode-engine.service.d").exists())


def unit_settings(text):
    settings = {}
    for line in text.splitlines():
        if line and not line.startswith(("#", "[")):
            key, _, value = line.partition("=")
            settings.setdefault(key, []).append(value)
    return settings


def tarball(path, top, files):
    with tarfile.open(path, "w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size = len(data)
            info.mode = 0o664
            archive.addfile(info, io.BytesIO(data))
    data = path.read_bytes()
    return len(data), hashlib.sha256(data).hexdigest()


def ar_member(name, payload):
    header = f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(payload):<10}`\n".encode()
    return header + payload + (b"\n" if len(payload) % 2 else b"")


RECIPE_TEXT = ("    (staged / '70-strix-tbstream.rules').write_text(\n"
               "        '# USB4 stream devices of the DeepSeek pair: read/write for the group that runs the engine\\n'\n"
               "        f'KERNEL==\"tbstream*\", MODE=\"0660\", GROUP=\"{group}\"\\n')\n").encode()


class KernelAndLinkTests(unittest.TestCase):
    """The pinned kernel package and the files of shel's own kernel route."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pair-kernel-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.pin = json.loads((TEXT / "pair/kernel-source.json").read_text())
        self.release = self.pin["kernel"]["release"]
        self.roles = PAIR.load_roles()
        self.sources = self.base / "sources"
        self.sources.mkdir()
        # Synthetic tarballs in place of the pinned ones, with the same layout.
        contents = {"driver": {}, "recipe": {"scripts/pair/ds41-pair": RECIPE_TEXT}}
        for row in self.pin["files"]:
            data = f"synthetic {row['path']}\n".encode()
            contents[row["source"]][row["path"]] = data
            row["sha256"] = hashlib.sha256(data).hexdigest()
        self.pin["udev_rule"]["template"]["sha256"] = hashlib.sha256(RECIPE_TEXT).hexdigest()
        for key, files in contents.items():
            source = self.pin["sources"][key]
            size, digest = tarball(self.sources / PAIR.tarball_name(source), f"{source['name']}-{source['commit']}", files)
            source.update(bytes=size, sha256=digest)
        PAIR.check_kernel_pin(self.pin)

    def deb(self, name="kernel.deb", config=None, extra=(), drop=(), compress="xz"):
        release = self.release
        config = config if config is not None else "\n".join(self.pin["kernel"]["config_requires"] + ["CONFIG_X=y"]) + "\n"
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode=f"w:{compress}") as archive:
            def add(path, data=None, kind=tarfile.REGTYPE, link=""):
                info = tarfile.TarInfo(path)
                info.type = kind
                info.linkname = link
                info.mode = 0o755 if kind == tarfile.DIRTYPE else 0o644
                if data is not None:
                    info.size = len(data)
                archive.addfile(info, io.BytesIO(data) if data is not None else None)
            entries = [("./boot/", None, tarfile.DIRTYPE, ""),
                       (f"./boot/vmlinuz-{release}", b"synthetic kernel image", tarfile.REGTYPE, ""),
                       (f"./boot/config-{release}", config.encode(), tarfile.REGTYPE, ""),
                       (f"./boot/System.map-{release}", b"map", tarfile.REGTYPE, ""),
                       (f"./lib/modules/{release}/", None, tarfile.DIRTYPE, ""),
                       (f"./lib/modules/{release}/kernel/drivers/thunderbolt/thunderbolt.ko.xz", b"tb", tarfile.REGTYPE, ""),
                       (f"./lib/modules/{release}/kernel/drivers/thunderbolt/thunderbolt_stream.ko.xz", b"tbs", tarfile.REGTYPE, ""),
                       (f"./lib/modules/{release}/modules.order", b"kernel/drivers/thunderbolt/thunderbolt.ko\n", tarfile.REGTYPE, ""),
                       (f"./lib/modules/{release}/build", None, tarfile.SYMTYPE, f"/usr/src/linux-headers-{release}"),
                       ("./usr/share/doc/linux-image/copyright", b"GPL", tarfile.REGTYPE, "")]
            for path, data, kind, link in entries + list(extra):
                if not any(path.endswith(d) for d in drop):
                    add(path, data, kind, link)
        data = buffer.getvalue()
        path = self.base / name
        suffix = {"xz": ".xz", "gz": ".gz"}[compress]
        path.write_bytes(b"!<arch>\n" + ar_member("debian-binary", b"2.0\n") + ar_member("control.tar.xz", b"c")
                         + ar_member("data.tar" + suffix, data))
        return path

    def pinned(self, deb):
        pin = json.loads(json.dumps(self.pin))
        pin["kernel"]["deb_sha256"] = hashlib.sha256(deb.read_bytes()).hexdigest()
        return pin

    def test_checked_in_pin(self):
        pin = PAIR.load_kernel_pin()
        kernel = pin["kernel"]
        self.assertEqual(kernel["release"], "7.3.0-rc5-strix-gpu-bosgame-pair4668b954")
        self.assertEqual(kernel["deb_sha256"], "08862d0aeaadf0be8a67cddd39ef20a5a45557543a9bd9a152bf6b182eb50030")
        self.assertEqual(kernel["linux_commit"], "72d3fcf802c45d00b300f25b848a93c3a2bd7c7e")
        self.assertEqual(kernel["driver_commit"], "4668b95451cddd613c1268a0c85eedf0c7ae2898")
        self.assertTrue(kernel["recipe_commit"].startswith("537533da6"))
        self.assertEqual(sorted(row["install"] for row in pin["files"]),
                         ["/etc/modprobe.d/usb4stream-dedicated.conf", "/etc/systemd/system/usb4stream-lab.service",
                          "/usr/local/sbin/setup-usb4stream-lab", "/usr/local/sbin/usb4stream-describe"])
        self.assertEqual(PAIR.load_sources(TEXT / "pair/kernel-source.json"), pin["sources"])
        self.assertEqual(run(sys.executable, "-I", SCRIPTS / "pair-image.py", "check", TEXT / "pair/kernel-source.json").returncode, 0)
        # The engine rule's file count in the Containerfile: the pinned files,
        # the udev rule, the engine unit and the supervisor drop-in.
        self.assertIn(f'= {len(pin["files"]) + 3} \\', (TEXT / "Containerfile").read_text())

    def test_extracts_only_vmlinuz_and_the_modules(self):
        deb = self.deb()
        build = self.base / "build"
        info = PAIR.extract_kernel(self.pinned(deb), deb, build)
        modules = build / "kroot/usr/lib/modules" / self.release
        self.assertEqual((build / f"kernel/vmlinuz-{self.release}").read_bytes(), b"synthetic kernel image")
        self.assertEqual(sorted(p.relative_to(modules).as_posix() for p in modules.rglob("*") if p.is_file()),
                         ["kernel/drivers/thunderbolt/thunderbolt.ko.xz", "kernel/drivers/thunderbolt/thunderbolt_stream.ko.xz",
                          "modules.order"])
        self.assertFalse((modules / "build").exists() or (modules / "build").is_symlink())
        self.assertEqual(os.readlink(build / "kroot/lib"), "usr/lib")
        self.assertEqual(stat.S_IMODE((modules / "kernel/drivers").stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE((modules / "modules.order").stat().st_mode), 0o644)
        self.assertEqual(info["module_files"], 3)
        self.assertEqual(info["vmlinuz_sha256"], hashlib.sha256(b"synthetic kernel image").hexdigest())
        gz = self.deb("gz.deb", compress="gz")
        PAIR.extract_kernel(self.pinned(gz), gz, self.base / "build-gz")

    def test_refuses_another_deb_or_a_kernel_without_the_driver_or_lockdown(self):
        deb = self.deb()
        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            PAIR.extract_kernel(self.pin, deb, self.base / "b0")
        release = self.release
        cases = [
            ("no-stream", dict(drop=("thunderbolt_stream.ko.xz",)), "no module"),
            ("no-lockdown", dict(config="CONFIG_USB4=m\n"), "lacks"),
            ("link", dict(extra=[(f"./lib/modules/{release}/kernel/evil.ko", None, tarfile.SYMTYPE, "/etc/shadow")]), "not a regular"),
            ("hardlink", dict(extra=[(f"./lib/modules/{release}/kernel/dup.ko", None, tarfile.LNKTYPE,
                                      f"./lib/modules/{release}/modules.order")]), "not a regular"),
            ("device", dict(extra=[(f"./lib/modules/{release}/null", None, tarfile.CHRTYPE, "")]), "not a regular"),
            ("dotdot", dict(extra=[(f"./lib/modules/{release}/../../../etc/x", b"x", tarfile.REGTYPE, "")]), "unsafe path"),
            ("no-kernel", dict(drop=(f"vmlinuz-{release}",)), "no boot/vmlinuz"),
        ]
        for index, (label, options, message) in enumerate(cases):
            with self.subTest(label=label):
                deb = self.deb(f"{label}.deb", **options)
                with self.assertRaisesRegex(ValueError, message):
                    PAIR.extract_kernel(self.pinned(deb), deb, self.base / f"b{index + 1}")
        not_deb = self.base / "plain.deb"
        not_deb.write_bytes(b"not an archive")
        pin = self.pinned(not_deb)
        with self.assertRaisesRegex(ValueError, "not a Debian package"):
            PAIR.extract_kernel(pin, not_deb, self.base / "b-plain")

    def test_link_files_are_the_pinned_bytes_and_the_recipe_rule(self):
        generated = self.base / "generated"
        rows = PAIR.stage_link_files(self.pin, self.roles, self.sources, generated)
        for row in self.pin["files"]:
            target = generated / row["install"].lstrip("/")
            self.assertEqual(target.read_bytes(), f"synthetic {row['path']}\n".encode())
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), int(row["mode"], 8))
            self.assertEqual(rows[row["install"]], row["sha256"])
        rule = (generated / "etc/udev/rules.d/70-strix-tbstream.rules").read_text()
        self.assertEqual(rule, "# USB4 stream devices of the DeepSeek pair: read/write for the group that runs the engine\n"
                               'KERNEL=="tbstream*", MODE="0660", GROUP="render"\n')
        self.assertEqual(len(rows), len(self.pin["files"]) + 1)

    def test_link_files_refuse_changed_sources(self):
        pin = json.loads(json.dumps(self.pin))
        pin["files"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            PAIR.stage_link_files(pin, self.roles, self.sources, self.base / "g1")
        recipe = self.pin["sources"]["recipe"]
        files = {row["path"]: f"synthetic {row['path']}\n".encode() for row in self.pin["files"] if row["source"] == "recipe"}
        files["scripts/pair/ds41-pair"] = b"no rule here\n"
        size, digest = tarball(self.sources / PAIR.tarball_name(recipe), f"{recipe['name']}-{recipe['commit']}", files)
        pin = json.loads(json.dumps(self.pin))
        pin["sources"]["recipe"].update(bytes=size, sha256=digest)
        pin["udev_rule"]["template"]["sha256"] = hashlib.sha256(b"no rule here\n").hexdigest()
        with self.assertRaisesRegex(ValueError, "template is not in the pinned recipe"):
            PAIR.stage_link_files(pin, self.roles, self.sources, self.base / "g2")
        with self.assertRaisesRegex(ValueError, "differs from the pin"):
            PAIR.stage_link_files(self.pin, self.roles, self.sources, self.base / "g3")

    def test_only_the_pair_rootfs_copy_loses_the_thunderbolt_block(self):
        source = ROOT / "nodeos/rootfs/etc/modprobe.d/90-darkbloom.conf"
        original = source.read_text()
        self.assertIn("install thunderbolt /bin/false\n", original.splitlines(keepends=True))
        work = self.base / "work"
        staged = work / "nodeos/rootfs/etc/modprobe.d/90-darkbloom.conf"
        staged.parent.mkdir(parents=True)
        staged.write_text(original)
        PAIR.strip_thunderbolt_block(work)
        self.assertEqual(staged.read_text().splitlines(keepends=True),
                         [line for line in original.splitlines(keepends=True) if line != "install thunderbolt /bin/false\n"])
        self.assertIn("install firewire-core /bin/false", staged.read_text())
        self.assertEqual(source.read_text(), original)
        with self.assertRaisesRegex(ValueError, "expected one line"):
            PAIR.strip_thunderbolt_block(work)

    def test_stage_pair_end_to_end(self):
        shel_data = {"shel": b"synthetic shel", "trellis": b"synthetic trellis"}
        shel_pin = {"shel": source_entry("strix-halo-engine-lab", shel_data["shel"], "1" * 40),
                    "trellis": source_entry("strix-trellis", shel_data["trellis"], "2" * 40)}
        for key, data in shel_data.items():
            (self.sources / PAIR.tarball_name(shel_pin[key])).write_bytes(data)
        shel_pin_path, kernel_pin_path = self.base / "shel-source.json", self.base / "kernel-source.json"
        shel_pin_path.write_text(json.dumps(shel_pin))
        deb = self.deb()
        kernel_pin_path.write_text(json.dumps(self.pinned(deb)))
        manifest = self.base / "models.json"
        manifest.write_text(json.dumps({"v": 1, "name": "deepseek41", "files": [
            {"path": "DeepSeek-V4.1-Flash-1017-Q2.gguf", "bytes": 1, "sha256": "a" * 64}]}))
        work, out = self.base / "work", self.base / "out"
        out.mkdir()
        rootfs_conf = work / "nodeos/rootfs/etc/modprobe.d/90-darkbloom.conf"
        rootfs_conf.parent.mkdir(parents=True)
        rootfs_conf.write_text((ROOT / "nodeos/rootfs/etc/modprobe.d/90-darkbloom.conf").read_text())
        for name, value in (("SHEL_PIN_PATH", shel_pin_path), ("KERNEL_PIN_PATH", kernel_pin_path)):
            original = getattr(PAIR, name)
            setattr(PAIR, name, value)
            self.addCleanup(setattr, PAIR, name, original)
        env = {"SHEL_SOURCES": str(self.sources), "MODELS_MANIFEST": str(manifest), "PAIR_KERNEL_DEB": str(deb),
               "PAIR_ENGINE_START_TIMEOUT": "900", "PAIR_RANK1_READY_AFTER": "300"}
        build = self.base / "build"
        result = PAIR.stage_pair("secondary", build, work, out, env)
        self.assertEqual(json.loads((out / "pair-inputs.json").read_text()), json.loads(json.dumps(result)))
        self.assertIs(result["coordinator_session"], False)
        self.assertEqual(result["pair_engine"]["ready_after"], 300)
        self.assertEqual((out / "models-manifest.json").read_bytes(), manifest.read_bytes())
        self.assertEqual(result["models_manifest_sha256"], hashlib.sha256(manifest.read_bytes()).hexdigest())
        generated = build / "generated"
        listing = (generated / "usr/share/darkbloom/pair-files.sha256").read_text().splitlines()
        self.assertEqual(len(listing), len(self.pin["files"]) + 3)
        for line in listing:
            digest, path = line.split("  ")
            self.assertEqual(hashlib.sha256((generated / path.lstrip("/")).read_bytes()).hexdigest(), digest)
        unit = (generated / "etc/systemd/system/dbnode-shel.service").read_text()
        self.assertIn("--rank 1 --transport usb4auto --profile default\n", unit)
        self.assertNotIn("--http", unit)
        self.assertNotIn("install thunderbolt ", rootfs_conf.read_text())
        self.assertEqual(sorted(p.name for p in (build / "shel").iterdir()), ["shel.tar.gz", "trellis.tar.gz"])
        # A lead with the secondary's inputs is refused before anything is staged.
        with self.assertRaisesRegex(ValueError, "needs COORDINATOR"):
            PAIR.stage_pair("lead", self.base / "build-lead", work, out, env)
        self.assertFalse((self.base / "build-lead").exists())
        manifest.write_text(json.dumps({"v": 1, "name": "deepseek41", "files": [{"path": "other.gguf", "bytes": 1, "sha256": "a" * 64}]}))
        with self.assertRaisesRegex(ValueError, "does not list the engine model"):
            PAIR.stage_pair("secondary", self.base / "build-2", work, out, env)


class ModelsImageTests(unittest.TestCase):
    """models-set: the manifest inside the image and a deterministic mkfs.erofs."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="pair-image-models-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.files = {"w.gguf": b"weights" * 300, "vocab/a.bin": b"vocab-a", "aux/vocab/a.bin": b"vocab-a",
                      "ours-K4/x.safetensors": b"pack" * 2000}
        self.manifest = {"v": 1, "name": "set", "files": [
            {"path": path, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for path, data in self.files.items()]}
        self.manifest_path = self.base / "manifest.json"
        self.manifest_path.write_text(json.dumps(self.manifest, indent=1) + "\n")

    def source(self, name, order, link_duplicates=False, mtime=0):
        source = self.base / name
        twins = {"vocab/a.bin": "aux/vocab/a.bin", "aux/vocab/a.bin": "vocab/a.bin"}
        for path in order:
            target = source / path
            target.parent.mkdir(parents=True, exist_ok=True)
            if link_duplicates and path in twins and (source / twins[path]).exists():
                os.link(source / twins[path], target)
            else:
                target.write_bytes(self.files[path])
                target.chmod(0o644)
            os.utime(target, (mtime, mtime))
        return source

    def stage(self, source, name):
        stage = self.base / f"stage-{name}"
        STAGE.stage(self.manifest_path, source, stage)
        return stage

    def test_the_image_carries_the_exact_manifest(self):
        stage = self.stage(self.source("src", list(self.files)), "one")
        carried = stage / STAGE.MANIFEST_IN_IMAGE
        self.assertEqual(carried.read_bytes(), self.manifest_path.read_bytes())
        self.assertEqual(stat.S_IMODE(carried.stat().st_mode), 0o644)
        self.assertEqual(sorted(p.name for p in stage.iterdir()), ["models-set.json", "set"])
        bad = dict(self.manifest, name="models-set.json")
        with self.assertRaises(ValueError):
            STAGE.check_manifest(bad)

    def test_linked_files_must_be_exactly_0644(self):
        source = self.source("src", list(self.files))
        (source / "w.gguf").chmod(0o444)
        with self.assertRaisesRegex(ValueError, "make it 0644"):
            self.stage(source, "ro")

    def test_mkfs_options_are_one_definition(self):
        result = run(sys.executable, "-I", SCRIPTS / "stage-models.py", "--mkfs-options")
        self.assertEqual(result.stdout.split(), list(STAGE.MKFS_OPTIONS))
        build = (TEXT / "build.sh").read_text()
        self.assertIn('builder mkfs.erofs "${mkfs_options[@]}" out/models.erofs models-stage', build)
        # The single-model image of a non-pair build keeps its command.
        self.assertIn("builder mkfs.erofs --quiet --all-root out/models.erofs models-stage\n    verity models", build)
        for option in ("--all-root", "-T0", "-Uclear", "-x-1", "--hard-dereference"):
            self.assertIn(option, STAGE.MKFS_OPTIONS)

    @unittest.skipUnless(shutil.which(os.environ.get("MKFS_EROFS", "mkfs.erofs")), "mkfs.erofs is not installed")
    def test_same_files_give_the_same_image_bytes(self):
        mkfs = shutil.which(os.environ.get("MKFS_EROFS", "mkfs.erofs"))
        order = list(self.files)
        stages = [self.stage(self.source("a", order, mtime=1_000_000), "a"),
                  self.stage(self.source("b", list(reversed(order)), link_duplicates=True, mtime=2_000_000), "b")]
        os.utime(stages[1] / "set", (5, 5))
        self.assertEqual((stages[1] / "set/vocab/a.bin").stat().st_ino, (stages[1] / "set/aux/vocab/a.bin").stat().st_ino)
        images = []
        for index, stage in enumerate(stages):
            image = self.base / f"models-{index}.erofs"
            result = run(mkfs, *STAGE.MKFS_OPTIONS, image, stage)
            self.assertEqual(result.returncode, 0, result.stderr)
            images.append(image.read_bytes())
        self.assertEqual(hashlib.sha256(images[0]).hexdigest(), hashlib.sha256(images[1]).hexdigest())
        changed = self.source("c", order)
        (changed / "w.gguf").write_bytes(b"x" * len(self.files["w.gguf"]))
        (changed / "w.gguf").chmod(0o644)
        stage = self.base / "stage-c"
        shutil.copytree(stages[0], stage)
        (stage / "set/w.gguf").unlink()
        shutil.copy(changed / "w.gguf", stage / "set/w.gguf")
        (stage / "set/w.gguf").chmod(0o644)
        image = self.base / "models-c.erofs"
        self.assertEqual(run(mkfs, *STAGE.MKFS_OPTIONS, image, stage).returncode, 0)
        self.assertNotEqual(image.read_bytes(), images[0])


if __name__ == "__main__":
    unittest.main()
