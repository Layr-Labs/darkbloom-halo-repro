"""The text engine against its contract (nodeos/text/engine-contract.json).

The contract owns the boundary between text jobs in llama-server (invariant J,
warm-engine design rev 2.1): only the agent and the supervisor can reach
llama-server, over a UNIX socket in a directory that is new at each start, and
the engine runs with exactly the contract's command, environment and limits.
These checks read the image source with the rules that the image-build check
applies to the built root file system (scripts/engine_contract.py). The
agent's own request is checked against the same file by
poc-rs/crates/engine/tests/llama.rs; the pinned binary by
scripts/test-engine-boundary.py on a Halo GPU.
"""
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
TEXT = ROOT / "nodeos/text"
SCRIPTS = TEXT / "scripts"
UNITS = TEXT / "rootfs/etc/systemd/system"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


KG = load("kiosk_grants", SCRIPTS / "kiosk_grants.py")
EC = load("engine_contract", SCRIPTS / "engine_contract.py")
CHECK_NETWORK = load("check_network", TEXT / "rootfs/usr/lib/darkbloom/engine/check-network.py")
CONTRACT = EC.load()


class SourceView:
    """The image root as the repository builds it: later roots are COPYed later."""

    def __init__(self, roots, extra=None):
        self.roots, self.extra = roots, extra or {}

    def entries(self, directory):
        found = {}
        for root in self.roots:
            base = root / directory
            if base.is_dir():
                for entry in base.iterdir():
                    found[entry.name] = "dir" if entry.is_dir() else "link" if entry.is_symlink() else "file"
        for path in self.extra:
            if path.startswith(directory + "/"):
                first, _, rest = path[len(directory) + 1:].partition("/")
                found[first] = "dir" if rest else "file"
        return found

    def read(self, path):
        if path in self.extra:
            return self.extra[path]
        for root in reversed(self.roots):
            if (root / path).is_file():
                return (root / path).read_text()
        raise FileNotFoundError(path)


PLAIN = [ROOT / "nodeos/rootfs", TEXT / "rootfs"]
_STAGED = None
KIOSK_ROOT = None


def setUpModule():
    """Stage a kiosk image's generated files once, as build.sh does."""
    global _STAGED, KIOSK_ROOT
    _STAGED = tempfile.TemporaryDirectory(prefix="engine-contract-")
    base = Path(_STAGED.name)
    (base / "assets").mkdir()
    (base / "assets/index.html").write_text("<!doctype html>\n")
    subprocess.run([sys.executable, "-I", str(SCRIPTS / "stage-display.py"), str(base / "assets"), str(TEXT),
                    str(base / "generated"), str(base / "record.json"), str(base / "manifest"), str(base / "kiosk"), "0"],
                   check=True)
    KIOSK_ROOT = base / "generated"


def tearDownModule():
    _STAGED.cleanup()


def members():
    """Supplementary memberships from grants.allow (test_display_kiosk.py proves they are the Containerfile's)."""
    found = {}
    for row in KG.allow_rows((TEXT / "display/grants.allow").read_text(), False):
        if row[0] == "member":
            found.setdefault(row[2], set()).add(row[1])
    return found


def views():
    return {"plain": SourceView(PLAIN), "kiosk": SourceView(PLAIN + [KIOSK_ROOT])}


class ContractTests(unittest.TestCase):
    def test_the_contract_keeps_its_own_rules(self):
        self.assertEqual(EC.contract_errors(CONTRACT), [])
        self.assertEqual(CONTRACT["budget"]["default"]["jobs"], 1)
        # The kiosk budget is 1 while the real-binary test fails at this pin
        # (engine-contract.json "budget_note").
        self.assertEqual(CONTRACT["budget"]["kiosk"]["jobs"], 1)

    def test_denied_arguments_and_environment_fail(self):
        for arg in ("--slots", "--metrics", "--port", "--cache-reuse", "--cache-prompt", "--slot-save-path", "--props"):
            bad = copy.deepcopy(CONTRACT)
            bad["args"].append(arg)
            self.assertTrue(EC.contract_errors(bad), arg)
        bad = copy.deepcopy(CONTRACT)
        bad["environment"]["LLAMA_SERVER_SLOTS_DEBUG"] = "1"
        self.assertTrue(EC.contract_errors(bad))
        bad = copy.deepcopy(CONTRACT)
        bad["budget"]["default"]["jobs"] = 2
        self.assertTrue(EC.contract_errors(bad))
        bad = copy.deepcopy(CONTRACT)
        bad["budget"]["kiosk"]["age"] = "90m"
        self.assertTrue(EC.contract_errors(bad))


class SpeculationTests(unittest.TestCase):
    """D7: speculative decoding only while every budget is 1 job, and only with
    the pinned MTP draft model (draft-model.json)."""

    PIN = json.loads((TEXT / "draft-model.json").read_text())

    def test_the_contract_loads_the_pinned_mtp_draft_at_budget_1(self):
        args = CONTRACT["args"]
        self.assertEqual(args[args.index("--spec-draft-model") + 1], self.PIN["image_path"])
        self.assertEqual(args[args.index("--spec-type") + 1], "draft-mtp")
        self.assertEqual(args[args.index("--spec-draft-n-max") + 1], "3")
        self.assertEqual(EC.draft_errors(CONTRACT, self.PIN), [])
        self.assertTrue(all(b["jobs"] == 1 for b in CONTRACT["budget"].values()))

    def test_speculation_fails_with_a_budget_above_1(self):
        for kind in ("kiosk", "default"):
            bad = copy.deepcopy(CONTRACT)
            bad["budget"][kind]["jobs"] = 2
            with self.subTest(kind):
                self.assertTrue([e for e in EC.contract_errors(bad) if "D7" in e])
        for arg in ("--spec-default", "--model-draft", "--mtp", "--draft-max", "-md", "--lookup-cache-static"):
            bad = self.without_speculation()
            bad["args"].append(arg)
            bad["budget"]["kiosk"]["jobs"] = 16
            with self.subTest(arg):
                self.assertTrue([e for e in EC.contract_errors(bad) if "D7" in e])
        # Without speculation a budget above 1 keeps only the other rules.
        plain = self.without_speculation()
        plain["budget"]["kiosk"]["jobs"] = 16
        self.assertEqual(EC.contract_errors(plain), [])

    @staticmethod
    def without_speculation():
        contract = copy.deepcopy(CONTRACT)
        i = contract["args"].index("--spec-draft-model")
        del contract["args"][i:i + 8]
        assert not [a for a in contract["args"] if a.startswith("--spec-")]
        return contract

    def test_another_draft_model_or_type_fails(self):
        for flag, value in (("--spec-draft-model", "/run/dbnode-llama/run/x.gguf"), ("--spec-type", "ngram-mod")):
            bad = copy.deepcopy(CONTRACT)
            bad["args"][bad["args"].index(flag) + 1] = value
            with self.subTest(flag):
                self.assertTrue(EC.draft_errors(bad, self.PIN))
                self.assertTrue(EC.image_errors(views()["plain"], bad, KG, members()))

    def test_the_draft_pin_is_the_published_file_and_build_stages_it(self):
        self.assertEqual(self.PIN["kind"], "draft-mtp")
        self.assertRegex(self.PIN["sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(self.PIN["target_model_sha256"], r"^[0-9a-f]{64}$")
        self.assertIn(f"/resolve/{self.PIN['revision']}/{self.PIN['name']}", self.PIN["url"])
        self.assertRegex(self.PIN["image_path"], r"^/usr/share/darkbloom/models/text/[a-z0-9]+\.gguf$")
        build = (TEXT / "build.sh").read_text()
        self.assertIn('check-draft-model.py" "$DRAFT_PIN" "$actual_model" "$TEXT_DRAFT_MODEL"', build)
        self.assertIn('"$WORK/models-stage/text/${draft_path##*/}"', build)


class DraftModelCheckTests(unittest.TestCase):
    CHECK = load("check_draft_model", SCRIPTS / "check-draft-model.py")

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.base = Path(self.dir.name)
        self.draft = self.base / "mtp.gguf"
        self.draft.write_bytes(b"GGUF" + b"\0" * 60)
        self.sha = hashlib.sha256(self.draft.read_bytes()).hexdigest()
        self.target = "ab" * 32

    def tearDown(self):
        self.dir.cleanup()

    def pin(self, **changes):
        path = self.base / "draft-model.json"
        pin = dict(kind="draft-mtp", bytes=64, sha256=self.sha, target_model_sha256=self.target,
                   image_path="/usr/share/darkbloom/models/text/mtp.gguf")
        pin.update(changes)
        path.write_text(json.dumps(pin))
        return path

    def test_the_pinned_file_passes(self):
        self.assertEqual(self.CHECK.check(self.pin(), self.target, self.draft), self.sha)

    def test_size_digest_and_target_are_checked(self):
        with self.assertRaisesRegex(SystemExit, "bytes"):
            self.CHECK.check(self.pin(bytes=65), self.target, self.draft)
        with self.assertRaisesRegex(SystemExit, "differs"):
            self.CHECK.check(self.pin(sha256="0" * 64), self.target, self.draft)
        with self.assertRaisesRegex(SystemExit, "target model"):
            self.CHECK.check(self.pin(), "cd" * 32, self.draft)
        self.draft.write_bytes(b"XXXX" + b"\0" * 60)
        with self.assertRaisesRegex(SystemExit, "GGUF"):
            self.CHECK.check(self.pin(), self.target, self.draft)


class SourceImageTests(unittest.TestCase):
    def test_both_image_kinds_match_the_contract(self):
        for kind, view in views().items():
            with self.subTest(kind):
                self.assertEqual(EC.image_errors(view, CONTRACT, KG, members()), [])

    def test_the_repository_root_units_that_reach_the_socket_are_exactly_the_listed_ones(self):
        for kind, view in views().items():
            reach = EC.socket_reach(view, CONTRACT, KG, members())
            present = set(KG.unit_names(view))
            self.assertEqual(reach - set(CONTRACT["socket_clients"]), set(CONTRACT["trusted_root_units"]) & present, kind)
            self.assertLessEqual(set(CONTRACT["socket_clients"]), reach)
            # The kiosk has its own root and sees no socket.
            self.assertNotIn("dbnode-display@.service", reach)

    def test_only_the_kiosk_image_gets_a_budget_above_one_job(self):
        for kind, view in views().items():
            with self.subTest(kind):
                self.assertEqual(EC.budget_errors(view, CONTRACT, KG, kind == "kiosk"), [])
                self.assertTrue(EC.budget_errors(view, CONTRACT, KG, kind != "kiosk"))
        plain = KG.settings(KG.effective(views()["plain"], "dbnode.service"))["ExecStart"][0]
        self.assertNotIn("-engine-recycle-jobs", plain)
        self.assertNotIn("-engine-recycle-age", plain)
        # The agent's defaults are the contract's default budget (D2).
        dbnode = (ROOT / "poc-rs/crates/cli/src/bin/dbnode.rs").read_text()
        jobs = re.search(r'\.int\(\s*"engine-recycle-jobs",\s*(\d+),', dbnode)
        age = re.search(r'"engine-recycle-age",\s*std::time::Duration::from_secs\((\d+)\),', dbnode)
        self.assertEqual(int(jobs.group(1)), CONTRACT["budget"]["default"]["jobs"])
        self.assertEqual(f"{int(age.group(1)) // 60}m", CONTRACT["budget"]["default"]["age"])

    def test_engine_env_has_exactly_the_contract_keys(self):
        build = (TEXT / "build.sh").read_text()
        heredoc = build.split('cat >"$B/generated/usr/share/darkbloom/engine.env" <<EOF\n', 1)[1].split("\nEOF\n", 1)[0]
        self.assertEqual(EC.environment_file_errors(heredoc, CONTRACT), [])
        self.assertTrue(EC.environment_file_errors(heredoc + "\nLLAMA_ARG_SLOTS=1", CONTRACT))

    def test_the_agent_and_the_supervisor_use_the_contract_socket(self):
        agent = KG.settings(KG.effective(views()["plain"], "dbnode.service"))
        argv = agent["ExecStart"][0].split()
        self.assertEqual(argv[argv.index("-llama-socket") + 1], CONTRACT["socket"])
        self.assertNotIn("-llama-url", argv)
        self.assertEqual(agent["ReadWritePaths"], ["/run/dbnode-control"])
        supervisor = (TEXT / "rootfs/usr/lib/darkbloom/engine/run-engine.sh").read_text()
        self.assertIn(f"SOCKET={CONTRACT['socket']}\n", supervisor)
        self.assertIn('--unix-socket "$SOCKET"', supervisor)
        self.assertNotIn("127.0.0.1", supervisor)
        self.assertIn(f"UNIT={CONTRACT['unit']}\n", supervisor)
        dbnode = (ROOT / "poc-rs/crates/cli/src/bin/dbnode.rs").read_text()
        self.assertIn(f'.string("llama-socket", "{CONTRACT["socket"]}"', dbnode)
        engine = KG.settings(KG.effective(views()["plain"], "dbnode-engine.service"))
        self.assertEqual(engine["SupplementaryGroups"], [CONTRACT["socket_group"]])
        self.assertEqual(engine["CapabilityBoundingSet"], [])

    def test_no_unit_names_the_old_tcp_listener_or_engine_dirs(self):
        for path in [p for d in PLAIN for p in d.rglob("*") if p.is_file()]:
            text = path.read_text(errors="replace")
            self.assertNotIn("127.0.0.1:8080", text, path)
            self.assertNotIn("/run/dbnode-engine/home", text, path)
            self.assertNotIn("/run/dbnode-engine/tmp", text, path)


class RuleTests(unittest.TestCase):
    """Each rule fails on the change it exists to catch."""

    def errors(self, extra):
        return EC.image_errors(SourceView(PLAIN, extra), CONTRACT, KG, members())

    def test_engine_unit_changes_fail(self):
        drop = "etc/systemd/system/dbnode-llama.service.d/90-test.conf"
        for text in ("[Service]\nPrivateNetwork=no\n", "[Service]\nReadWritePaths=/var/lib\n",
                     "[Service]\nEnvironment=LLAMA_ARG_SLOTS=1\n", "[Service]\nRuntimeDirectoryPreserve=yes\n",
                     "[Service]\nMemoryMax=infinity\n", "[Service]\nIPAddressAllow=localhost\n",
                     "[Service]\nExecStart=\nExecStart=/usr/bin/llama-server --host 127.0.0.1 --port 8080\n",
                     "[Service]\nRestrictAddressFamilies=AF_INET\n", "[Service]\nPrivateIPC=no\n"):
            with self.subTest(text):
                self.assertTrue(self.errors({drop: text}))

    def test_manager_environment_fails(self):
        self.assertTrue(self.errors({"etc/systemd/system.conf.d/90-env.conf": "[Manager]\nDefaultEnvironment=LLAMA_ARG_SLOTS=1\n"}))

    def test_a_new_root_unit_that_reaches_the_socket_fails(self):
        errors = self.errors({"etc/systemd/system/new-daemon.service": "[Service]\nExecStart=/usr/bin/true\n"})
        self.assertEqual([e for e in errors if "new-daemon" in e], [
            "new-daemon.service: can reach /run/dbnode-llama and is not listed in engine-contract.json"])
        # Hidden, without the mode-bypassing capabilities, or as another user: no reach.
        for text in ("[Service]\nInaccessiblePaths=/run\n", "[Service]\nCapabilityBoundingSet=CAP_NET_ADMIN\n",
                     "[Service]\nCapabilityBoundingSet=\n",
                     "[Service]\nUser=nobody\n", "[Service]\nDynamicUser=yes\n",
                     "[Service]\nCapabilityBoundingSet=~" + " ".join(sorted(EC.DAC_CAPS)) + "\n"):
            with self.subTest(text):
                self.assertFalse([e for e in self.errors({"etc/systemd/system/new-daemon.service": text}) if "new-daemon" in e])
        self.assertTrue(self.errors({"etc/systemd/system/new-daemon.service": "[Service]\nUser=nobody\nSupplementaryGroups=dbjobs\n"}))

    def test_network_daemons_without_the_mask_fail(self):
        for name in CONTRACT["socket_hidden_from"]:
            drop = f"etc/systemd/system/{name}.d/40-no-engine-socket.conf"
            with self.subTest(name):
                self.assertTrue(self.errors({drop: "[Service]\nInaccessiblePaths=\n"}))

    def test_tmpfiles_change_fails(self):
        self.assertTrue(self.errors({"etc/tmpfiles.d/zz.conf": "d /run/dbnode-llama/run 0777 root root - -\n"}))


class BoundaryScriptTests(unittest.TestCase):
    """scripts/test-engine-boundary.py against a stand-in server: it passes a
    clean job boundary and fails one that keeps state between requests. The
    real run needs the pinned binary and a Halo GPU (RUNBOOK step 2)."""

    def run_script(self, mode):
        mock_server = Path(__file__).with_name("mock_llama_server.py")
        command = f"{sys.executable} -I {mock_server}"
        return subprocess.run([sys.executable, "-I", str(SCRIPTS / "test-engine-boundary.py"), "--server-cmd", command,
                               "--memory-jobs", "3"], capture_output=True, text=True, timeout=120,
                              env={**os.environ, "MOCK_MODE": mode})

    def test_a_clean_boundary_passes(self):
        result = self.run_script("ok")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        summary = json.loads(result.stdout)
        self.assertTrue(summary["pass"])
        self.assertEqual(summary["warm"]["oversize"]["status"], 400)
        self.assertEqual(summary["memory"]["jobs"], 9)

    def test_a_leaking_boundary_fails(self):
        result = self.run_script("leak")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        failures = "\n".join(json.loads(result.stdout)["failures"])
        self.assertIn("reuse", failures)
        self.assertIn("log-probabilities", failures)


class NetworkCheckTests(unittest.TestCase):
    def run_check(self, names):
        err = io.StringIO()
        with mock.patch.object(CHECK_NETWORK.socket, "if_nameindex", return_value=list(enumerate(names, 1))), \
                mock.patch.object(CHECK_NETWORK.sys, "argv", ["check-network.py"]), redirect_stderr(err):
            return CHECK_NETWORK.main()

    def test_only_loopback_passes(self):
        self.assertEqual(self.run_check(["lo"]), 0)
        self.assertEqual(self.run_check(["lo", "wlp8s0"]), 1)
        self.assertEqual(self.run_check([]), 1)
        with mock.patch.object(CHECK_NETWORK.socket, "if_nameindex", side_effect=OSError), \
                mock.patch.object(CHECK_NETWORK.sys, "argv", ["check-network.py"]), redirect_stderr(io.StringIO()):
            self.assertEqual(CHECK_NETWORK.main(), 1)


if __name__ == "__main__":
    unittest.main()
