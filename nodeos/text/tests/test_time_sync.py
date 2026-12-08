"""Booth time sync staging (scripts/stage-time-sync.py), with fixture CAs only.

No image build runs here. Optional checks run when their tools are present:
chronyd parses the generated chrony.conf; nft (NFT names the binary) loads
nftables.conf with and without the staged include; as root, the whole ruleset
runs in a new network namespace and decides real IPv4 and IPv6 sends by the
_chrony user, another user and root. With DARKBLOOM_TIME_LIVE_CA (a time
server's CA file) and DARKBLOOM_TIME_LIVE_COORDINATOR (a coordinator URL on
that server's address) set, chronyd queries the server by NTS with the
generated settings, and again with a CA that did not issue the server's
certificate. It never sets the clock.
"""
import hashlib
import importlib.util
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
TEXT = ROOT / "nodeos/text"
SCRIPT = TEXT / "scripts/stage-time-sync.py"
SPEC = importlib.util.spec_from_file_location("stage_time_sync", SCRIPT)
TS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TS)
COORDINATOR = "wss://192.0.2.1:8793/v1/provider/ws"
SERVER = "192.0.2.1"
NFT = os.environ.get("NFT") or shutil.which("nft") or shutil.which("nft", path="/usr/sbin:/sbin")
CHRONYD = shutil.which("chronyd", path="/usr/sbin:/usr/bin:/sbin")
STAGED = sorted([TS.CA_PATH, TS.CHRONY_CONF, TS.NFT_RULES, TS.MANIFEST])


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def make_ca(d, name, days="30"):
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", f"{name}.key",
            "-out", f"{name}.pem", "-days", days, "-subj", f"/CN=fixture {name}",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", cwd=d)


@unittest.skipIf(shutil.which("openssl") is None, "needs openssl for fixture certificates")
class StageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="time-sync-")
        d = Path(cls.temp.name)
        cls.dir = d
        make_ca(d, "ca")
        make_ca(d, "coord")
        make_ca(d, "other")
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "leaf.key",
                "-out", "leaf.csr", "-subj", "/CN=fixture time server", cwd=d)
        (d / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:192.0.2.1\n")
        openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                "-out", "leaf.pem", "-days", "30", "-extfile", "leaf.ext", cwd=d)
        ca = (d / "ca.pem").read_text()
        (d / "ca-and-key.pem").write_text(ca + (d / "ca.key").read_text())
        (d / "ca-and-leaf.pem").write_text(ca + (d / "leaf.pem").read_text())
        (d / "ca-and-text.pem").write_text("note\n" + ca)
        (d / "ca-twice.pem").write_text(ca + ca)
        (d / "coord-and-ca.pem").write_text((d / "coord.pem").read_text() + ca)
        (d / "empty.pem").write_text("")

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def staged(self, coordinator=COORDINATOR, ca="ca.pem"):
        generated = Path(tempfile.mkdtemp(prefix="generated-", dir=self.dir))
        return generated, TS.stage(coordinator, self.dir / "coord.pem", self.dir / ca, generated)

    def test_the_server_is_the_coordinators_ipv4_address(self):
        for url, server in ((COORDINATOR, SERVER), ("wss://198.51.100.10:8793/v1/provider/ws", "198.51.100.10"),
                            ("wss://203.0.113.7/v1/provider/ws", "203.0.113.7")):
            self.assertEqual(TS.server_address(url), server)
        for url in ("wss://coordinator.example/v1/provider/ws", "wss://[2001:db8::1]:8793/v1/provider/ws",
                    "wss://127.0.0.1:8793/v1/provider/ws", "wss://0.0.0.0/v1/provider/ws",
                    "wss://224.0.0.1/v1/provider/ws", "wss://169.254.1.1/v1/provider/ws",
                    "wss://240.0.0.1/v1/provider/ws", "wss://255.255.255.255/v1/provider/ws",
                    "ws://192.0.2.1:8793/v1/provider/ws", "wss://192.0.2.1:8793/other",
                    "wss://192.0.2.1:8793/v1/provider/ws?x=1", "wss://user@192.0.2.1/v1/provider/ws", ""):
            with self.subTest(url=url), self.assertRaises(ValueError):
                TS.server_address(url)

    def test_only_valid_ca_certificates_of_their_own_are_pinned(self):
        self.assertIn("BEGIN CERTIFICATE", TS.ca_text(self.dir / "ca.pem", self.dir / "coord.pem"))
        for name in ("leaf.pem", "ca-and-key.pem", "ca-and-leaf.pem", "ca-and-text.pem", "ca-twice.pem",
                     "empty.pem", "ca.key"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                TS.ca_text(self.dir / name, self.dir / "coord.pem")
        for now in (0, 4102444800):  # before issue; 2100-01-01, after expiry
            with self.subTest(now=now), self.assertRaises(ValueError):
                TS.ca_text(self.dir / "ca.pem", self.dir / "coord.pem", now)
        # The time CA must not be, or contain, the coordinator's TLS CA.
        for coordinator_ca in ("ca.pem", "coord-and-ca.pem"):
            with self.subTest(coordinator_ca=coordinator_ca), self.assertRaises(ValueError):
                TS.ca_text(self.dir / "ca.pem", self.dir / coordinator_ca)

    def test_staged_files_match_their_list_and_are_never_replaced(self):
        generated, server = self.staged()
        self.assertEqual(server, SERVER)
        files = sorted(str(p.relative_to(generated)) for p in generated.rglob("*") if p.is_file())
        self.assertEqual(files, STAGED)
        self.assertEqual((generated / TS.CA_PATH).read_text(), (self.dir / "ca.pem").read_text())
        # The list names the other three files by image path, as sha256sum -c reads it.
        rows = [line.split("  ", 1) for line in (generated / TS.MANIFEST).read_text().splitlines()]
        self.assertEqual(sorted(path for _, path in rows), sorted("/" + p for p in (TS.CA_PATH, TS.CHRONY_CONF, TS.NFT_RULES)))
        for digest, path in rows:
            self.assertEqual(hashlib.sha256((generated / path.lstrip("/")).read_bytes()).hexdigest(), digest)
        with self.assertRaises(FileExistsError):
            TS.stage(COORDINATOR, self.dir / "coord.pem", self.dir / "ca.pem", generated)
        # A refused input stages nothing.
        refused = Path(tempfile.mkdtemp(prefix="refused-", dir=self.dir))
        for coordinator, ca in ((COORDINATOR, "ca-and-key.pem"), ("wss://coordinator.example/v1/provider/ws", "ca.pem"),
                                (COORDINATOR, "coord.pem")):
            with self.subTest(coordinator=coordinator, ca=ca), self.assertRaises(ValueError):
                TS.stage(coordinator, self.dir / "coord.pem", self.dir / ca, refused)
        self.assertEqual(list(refused.rglob("*")), [])

    def test_chrony_conf_is_one_nts_server_with_the_bounds(self):
        generated, _ = self.staged()
        lines = [l for l in (generated / TS.CHRONY_CONF).read_text().splitlines() if l and not l.startswith("#")]
        self.assertEqual(lines, [
            f"server {SERVER} iburst minpoll 4 maxpoll 6 nts",
            "ntstrustedcerts /usr/share/darkbloom/time-ca.pem",
            "nosystemcert",
            "makestep 0.1 3",
            "maxchange 300 0 -1",
            "maxslewrate 500",
            "maxdrift 500",
            "port 0",
            "cmdport 0",
        ])

    def run_build_block(self, extra):
        """build.sh prepare's own time sync block, as it runs in the build."""
        source = (TEXT / "build.sh").read_text()
        check = source.split("    TIME_CA=${TIME_CA_CERT:-}\n", 1)[1].split("\n", 1)[0]
        marker = "    # Time sync files enter the image only here"
        block = marker + source.split(marker, 1)[1].split("\n    fi\n", 1)[0] + "\n    fi\n"
        build = Path(tempfile.mkdtemp(prefix="build-", dir=self.dir))
        (build / "generated").mkdir()
        env = os.environ | {"PROFILE": str(TEXT), "B": str(build), "COORDINATOR": COORDINATOR,
                            "CA_CERT": str(self.dir / "coord.pem")} | extra
        script = ("die() { printf '%s\\n' \"$*\" >&2; exit 1; }\nTIME_CA=${TIME_CA_CERT:-}\n" + check + "\n" + block
                  + 'printf "%s %s %s\\n" "${TIME_SERVER:--}" "${TIME_CA_SHA256:--}" "${TIME_FILES_SHA256:--}"\n')
        return build, subprocess.run(["bash", "-eu", "-c", script], env=env, capture_output=True, text=True)

    def test_build_stages_time_sync_only_with_a_time_ca(self):
        env = {k: v for k, v in os.environ.items() if k != "TIME_CA_CERT"}
        with mock.patch.dict(os.environ, env, clear=True):
            build, out = self.run_build_block({})
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.split(), ["-", "-", "-"])
        self.assertEqual(list((build / "generated").rglob("*")), [])
        build, out = self.run_build_block({"TIME_CA_CERT": str(self.dir / "ca.pem")})
        self.assertEqual(out.returncode, 0, out.stderr)
        server, ca_sha, files_sha = out.stdout.split()
        generated = build / "generated"
        self.assertEqual(server, SERVER)
        self.assertEqual(ca_sha, hashlib.sha256((self.dir / "ca.pem").read_bytes()).hexdigest())
        self.assertEqual(files_sha, hashlib.sha256((generated / TS.MANIFEST).read_bytes()).hexdigest())
        self.assertEqual(sorted(str(p.relative_to(generated)) for p in generated.rglob("*") if p.is_file()), STAGED)
        for extra, message in (({"TIME_CA_CERT": str(self.dir / "absent.pem")}, "Missing TIME_CA_CERT"),
                               ({"TIME_CA_CERT": str(self.dir / "coord.pem")}, "Time sync staging failed"),
                               ({"TIME_CA_CERT": str(self.dir / "ca.pem"),
                                 "COORDINATOR": "wss://coordinator.example/v1/provider/ws"}, "Time sync staging failed")):
            with self.subTest(extra=extra):
                _, out = self.run_build_block(extra)
                self.assertNotEqual(out.returncode, 0)
                self.assertIn(message, out.stderr)

    @unittest.skipIf(CHRONYD is None, "needs chronyd")
    def test_chronyd_accepts_the_generated_conf(self):
        generated, _ = self.staged()
        out = subprocess.run([CHRONYD, "-p", "-f", str(generated / TS.CHRONY_CONF)], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual([l for l in out.stdout.splitlines() if l.startswith(("server ", "pool ", "peer "))],
                         [f"server {SERVER} iburst minpoll 4 maxpoll 6 nts"])
        bad = generated / "bad.conf"
        bad.write_text((generated / TS.CHRONY_CONF).read_text() + "notadirective 1\n")
        self.assertNotEqual(subprocess.run([CHRONYD, "-p", "-f", str(bad)], capture_output=True).returncode, 0)

    def ruleset(self, generated, directory=None):
        """nftables.conf with its include pointed at `directory` (default: the staged one).
        The test host has no dbengine user; daemon stands in for it."""
        conf = (TEXT / "rootfs/etc/nftables.conf").read_text()
        self.assertEqual(conf.count('include "/etc/nftables.d/*.nft"'), 1)
        target = directory or generated / "etc/nftables.d"
        copy = Path(tempfile.mkdtemp(prefix="nft-", dir=self.dir)) / "nftables.conf"
        copy.write_text(conf.replace('"dbengine"', '"daemon"').replace("/etc/nftables.d", str(target)))
        return copy

    @unittest.skipIf(NFT is None or shutil.which("unshare") is None, "needs nft and unshare")
    def test_the_include_adds_the_rules_and_no_file_adds_nothing(self):
        generated, _ = self.staged()
        # Root needs no user namespace (one would hide files that root reaches
        # only through its host capabilities).
        namespace = ["-n"] if os.geteuid() == 0 else ["-rn"]
        for directory, tables in ((None, {"filter", "darkbloom_time"}), (self.dir / "absent", {"filter"})):
            copy = self.ruleset(generated, directory)
            out = subprocess.run(["unshare", *namespace, "sh", "-c", f"{NFT} -f {copy} && {NFT} list tables"],
                                 capture_output=True, text=True)
            if out.returncode != 0 and "Operation not permitted" in out.stderr:
                self.skipTest("unprivileged network namespaces are not available")
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual({l.split()[-1] for l in out.stdout.splitlines()}, tables)

    @unittest.skipUnless(os.geteuid() == 0 and NFT and shutil.which("unshare") and shutil.which("setpriv"),
                         "needs root, nft, unshare and setpriv")
    def test_the_ruleset_decides_real_sends_in_a_new_network_namespace(self):
        try:
            pwd.getpwnam("_chrony")
            pwd.getpwnam("nobody")
        except KeyError:
            self.skipTest("needs the _chrony and nobody users")
        generated, _ = self.staged()
        ruleset = self.ruleset(generated)
        probe = self.dir / "probe.py"
        probe.write_text(textwrap.dedent('''\
            import errno, socket, sys
            proto, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            try:
                if proto == "udp":
                    with socket.socket(family, socket.SOCK_DGRAM) as s:
                        s.sendto(b"x", (host, port))
                else:
                    socket.create_connection((host, port), timeout=2).close()
                print("sent")
            except OSError as e:
                # A rejected UDP send fails with EPERM; a TCP connect that the
                # reject answers with ICMP admin-prohibited, with EHOSTUNREACH.
                denied = (errno.EPERM, errno.EACCES, errno.EHOSTUNREACH)
                print("denied" if e.errno in denied else "error " + str(e.errno))
            '''))
        probe.chmod(0o644)
        self.dir.chmod(0o755)
        other, v6 = "192.0.2.3", "2001:db8::1"
        cases = [("_chrony", "udp", SERVER, 123, "sent"), ("_chrony", "tcp", SERVER, 4460, "sent"),
                 ("_chrony", "udp", other, 123, "denied"), ("_chrony", "tcp", other, 4460, "denied"),
                 ("_chrony", "tcp", SERVER, 8000, "denied"), ("_chrony", "udp", SERVER, 53, "denied"),
                 ("_chrony", "udp", v6, 123, "denied"), ("_chrony", "tcp", v6, 4460, "denied"),
                 ("nobody", "udp", SERVER, 123, "denied"), ("nobody", "tcp", SERVER, 4460, "denied"),
                 ("nobody", "udp", other, 123, "denied"), ("nobody", "udp", v6, 123, "denied"),
                 ("nobody", "tcp", v6, 4460, "denied"), ("nobody", "tcp", SERVER, 8000, "sent"),
                 ("nobody", "udp", SERVER, 53, "sent"), ("nobody", "udp", v6, 53, "sent"),
                 ("root", "udp", SERVER, 123, "denied"), ("root", "tcp", SERVER, 4460, "denied"),
                 ("root", "tcp", SERVER, 8000, "sent")]
        runs = "\n".join(f"printf '%s ' {u} {p} {h} {port}; setpriv --reuid={u} --regid={'root' if u == 'root' else 'nogroup'} "
                         f"--clear-groups {sys.executable} -I {probe} {p} {h} {port}" for u, p, h, port, _ in cases)
        script = textwrap.dedent(f'''\
            set -eu
            pids=
            ip link set lo up
            ip link add dbtime type dummy
            ip addr add {SERVER}/24 dev dbtime
            ip addr add {other}/24 dev dbtime
            ip -6 addr add {v6}/64 dev dbtime nodad
            ip link set dbtime up
            {NFT} -f {ruleset}
            for a in {SERVER} {other} {v6}; do
                {sys.executable} -I -c "import socket,time,sys
            l=[]
            f=socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
            for p,t in ((4460,socket.SOCK_STREAM),(8000,socket.SOCK_STREAM),(123,socket.SOCK_DGRAM),(53,socket.SOCK_DGRAM)):
                s=socket.socket(f,t); s.bind((sys.argv[1],p))
                if t==socket.SOCK_STREAM: s.listen(8)
                l.append(s)
            time.sleep(30)" $a &
                pids="$pids $!"
            done
            sleep 1
            ''') + runs + "\nkill $pids\n"
        out = subprocess.run(["unshare", "--net", "sh", "-c", script], capture_output=True, text=True, timeout=60)
        results = {tuple(l.split()[:4]): l.split()[4:] for l in out.stdout.splitlines()}
        for user, proto, host, port, expected in cases:
            with self.subTest(user=user, proto=proto, host=host, port=port):
                self.assertEqual(results.get((user, proto, host, str(port))), expected.split(), out.stderr)

    def live_query(self, ca_file):
        generated = Path(tempfile.mkdtemp(prefix="live-", dir=self.dir))
        coordinator_ca = self.dir / "coord.pem"
        TS.stage(os.environ["DARKBLOOM_TIME_LIVE_COORDINATOR"], coordinator_ca, ca_file, generated)
        ca = generated / TS.CA_PATH
        directives = [l.replace("/" + TS.CA_PATH, str(ca)) for l in (generated / TS.CHRONY_CONF).read_text().splitlines()
                      if l and not l.startswith("#")]
        directives.append(f"pidfile {generated / 'chronyd.pid'}")
        # -Q: measure and print the offset; the clock is not set.
        out = subprocess.run([CHRONYD, "-U", "-Q", "-t", "20", *directives], capture_output=True, text=True, timeout=60)
        return out.returncode, out.stdout + out.stderr

    @unittest.skipUnless(os.environ.get("DARKBLOOM_TIME_LIVE_CA") and os.environ.get("DARKBLOOM_TIME_LIVE_COORDINATOR")
                         and CHRONYD, "needs DARKBLOOM_TIME_LIVE_CA, DARKBLOOM_TIME_LIVE_COORDINATOR and chronyd")
    def test_live_server_answers_by_nts_only_to_its_own_ca(self):
        code, text = self.live_query(Path(os.environ["DARKBLOOM_TIME_LIVE_CA"]))
        print("\n" + text, file=sys.stderr)
        self.assertEqual(code, 0, text)
        self.assertRegex(text, r"System clock wrong by -?[0-9.]+ seconds \(ignored\)")
        code, text = self.live_query(self.dir / "other.pem")
        print("\n" + text, file=sys.stderr)
        self.assertIn("certificate", text)
        self.assertNotRegex(text, r"System clock wrong by")


if __name__ == "__main__":
    unittest.main()
