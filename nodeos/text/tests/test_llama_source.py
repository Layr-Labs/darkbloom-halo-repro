"""llama.cpp source pin: prepare checks the tarball's SHA-256, then its recorded commit."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
TEXT = ROOT / "nodeos/text"
spec = importlib.util.spec_from_file_location("check_llama_source", TEXT / "scripts/check-llama-source.py")
SOURCE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SOURCE)


class LlamaSourceTests(unittest.TestCase):
    COMMIT = "1579b02545274244eb159d204218d8dfab37baf0"

    def tarball(self, base, comment):
        path = base / "src.tar.gz"
        headers = {"comment": comment} if comment else {}
        with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT, pax_headers=headers) as archive:
            data = b"int main(void) { return 0; }\n"
            info = tarfile.TarInfo("llama.cpp-1.1.1/main.c")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        return path

    def pin(self, base, tarball, commit=COMMIT):
        path = base / "llama-source.json"
        path.write_text(json.dumps(dict(commit=commit, sha256=hashlib.sha256(tarball.read_bytes()).hexdigest())))
        return path

    def test_the_recorded_commit_must_equal_the_pin(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            good = self.tarball(base, self.COMMIT)
            self.assertEqual(SOURCE.check(self.pin(base, good), good), self.COMMIT)
            with self.assertRaisesRegex(SystemExit, "records commit"):
                SOURCE.check(self.pin(base, good, "0" * 40), good)
            bare = self.tarball(base, None)
            with self.assertRaisesRegex(SystemExit, r"\(none\)"):
                SOURCE.check(self.pin(base, bare), bare)

    def test_the_sha256_is_checked_before_the_tarball_is_opened(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            tarball = base / "src.tar.gz"
            tarball.write_bytes(b"not a tarball")
            pin = base / "llama-source.json"
            pin.write_text(json.dumps(dict(commit=self.COMMIT, sha256="0" * 64)))
            with self.assertRaisesRegex(SystemExit, "differs"):
                SOURCE.check(pin, tarball)

    def test_the_repository_pin_is_well_formed(self):
        pin = json.loads((TEXT / "llama-source.json").read_text())
        self.assertEqual(pin["commit"], self.COMMIT)
        self.assertRegex(pin["sha256"], r"^[0-9a-f]{64}$")

    def test_prepare_runs_the_check_before_it_reads_the_host(self):
        build = (TEXT / "build.sh").read_text()
        self.assertIn('check-llama-source.py" "$LLAMA_PIN" "$LLAMA_SOURCE"',
                      build.split("prepare)", 1)[1].split("ROCM_VERSION=", 1)[0])
        self.assertIn("check-llama-source.py nodeos/text/llama-source.json", (ROOT / "RUNBOOK.md").read_text())


if __name__ == "__main__":
    unittest.main()
