"""Pair image scaffold: shel source pin, pair build mode and models set.

Every test runs the repository's own scripts (scripts/pair-image.py,
scripts/stage-models.py, scripts/pair-models-manifest.py and build.sh) on
small synthetic inputs. No container, compiler, mkfs or model file is used.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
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
        inputs.write_text(json.dumps({"pair_role": "lead", "shel_source": self.pin}))
        args = PAIR.build_args(inputs, build / "shel")
        names = [arg.split("=", 1)[0] for arg in args[1::2]]
        section = stage_section((TEXT / "Containerfile").read_text())
        for name in names:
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
        inputs.write_text(json.dumps({"pair_role": "lead", "shel_source": self.pin}))
        result = run(sys.executable, "-I", SCRIPTS / "pair-image.py", "build-args", inputs, build / "shel")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(lines[0::2], ["--build-arg"] * 5)
        self.assertEqual(lines[1], "PAIR_IMAGE=1")
        self.assertIn("SHEL_COMMIT=" + "1" * 40, lines)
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
        self.env = {key: value for key, value in os.environ.items()
                    if key not in ("PAIR_ROLE", "SHEL_SOURCES", "WIFI_MODE", "WIFI_PROFILE", "AGENT")}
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
        for extra in ({}, {"PAIR_ROLE": "lead", "SHEL_SOURCES": str(self.base)}):
            with self.subTest(extra=extra):
                result = self.build("prepare", **sealed, **extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("AGENT", result.stderr)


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


if __name__ == "__main__":
    unittest.main()
