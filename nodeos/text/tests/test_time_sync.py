"""Booth time sync staging (scripts/stage-time-sync.py), with fixture CAs only.

No image build runs here. Optional checks run when their tools are present:
chronyd parses the generated chrony.conf; nft (NFT names the binary) checks
the include in nftables.conf; as root, the rules run in a new network namespace
and decide real sends by the _chrony user and another user; with
DARKBLOOM_TIME_LIVE_CA (a time server's CA file) and
DARKBLOOM_TIME_LIVE_COORDINATOR (a coordinator URL on that server's address)
set, chronyd queries the server once by NTS with the generated settings and
does not set the clock.
"""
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


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


@unittest.skipIf(shutil.which("openssl") is None, "needs openssl for fixture certificates")
class StageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="time-sync-")
        d = Path(cls.temp.name)
        cls.dir = d
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ca.key",
                "-out", "ca.pem", "-days", "30", "-subj", "/CN=fixture time CA",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", cwd=d)
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "leaf.key",
                "-out", "leaf.csr", "-subj", "/CN=fixture time server", cwd=d)
        (d / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:192.0.2.1\n")
        openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                "-out", "leaf.pem", "-days", "30", "-extfile", "leaf.ext", cwd=d)
        (d / "ca-and-key.pem").write_text((d / "ca.pem").read_text() + (d / "ca.key").read_text())
        (d / "ca-and-leaf.pem").write_text((d / "ca.pem").read_text() + (d / "leaf.pem").read_text())
        (d / "ca-and-text.pem").write_text("note\n" + (d / "ca.pem").read_text())
        (d / "empty.pem").write_text("")

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def staged(self, coordinator=COORDINATOR, ca="ca.pem"):
        generated = Path(tempfile.mkdtemp(prefix="generated-", dir=self.dir))
        return generated, TS.stage(coordinator, self.dir / ca, generated)

    def test_the_server_is_the_coordinators_ipv4_address(self):
        for url, server in ((COORDINATOR, SERVER), ("wss://198.51.100.10:8793/v1/provider/ws", "198.51.100.10"),
                            ("wss://203.0.113.7/v1/provider/ws", "203.0.113.7")):
            self.assertEqual(TS.server_address(url), server)
        for url in ("wss://coordinator.example/v1/provider/ws", "wss://[2001:db8::1]:8793/v1/provider/ws",
                    "wss://127.0.0.1:8793/v1/provider/ws", "wss://0.0.0.0/v1/provider/ws",
                    "wss://224.0.0.1/v1/provider/ws", "wss://169.254.1.1/v1/provider/ws",
                    "ws://192.0.2.1:8793/v1/provider/ws", "wss://192.0.2.1:8793/other",
                    "wss://192.0.2.1:8793/v1/provider/ws?x=1", "wss://user@192.0.2.1/v1/provider/ws", ""):
            with self.subTest(url=url), self.assertRaises(ValueError):
                TS.server_address(url)

    def test_only_valid_ca_certificates_are_pinned(self):
        self.assertIn("BEGIN CERTIFICATE", TS.ca_text(self.dir / "ca.pem"))
        for name in ("leaf.pem", "ca-and-key.pem", "ca-and-leaf.pem", "ca-and-text.pem", "empty.pem", "ca.key"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                TS.ca_text(self.dir / name)
        for now in (0, 4102444800):  # before issue; 2100-01-01, after expiry
            with self.subTest(now=now), self.assertRaises(ValueError):
                TS.ca_text(self.dir / "ca.pem", now)

    def test_staged_files_are_exactly_the_three_reviewed_ones(self):
        generated, server = self.staged()
        self.assertEqual(server, SERVER)
        files = sorted(str(p.relative_to(generated)) for p in generated.rglob("*") if p.is_file())
        self.assertEqual(files, sorted([TS.CA_PATH, TS.CHRONY_CONF, TS.NFT_RULES]))
        self.assertEqual((generated / TS.CA_PATH).read_text(), (self.dir / "ca.pem").read_text())
        self.assertNotIn("PRIVATE KEY", (generated / TS.CA_PATH).read_text())
        # Staging never replaces a file.
        with self.assertRaises(FileExistsError):
            TS.stage(COORDINATOR, self.dir / "ca.pem", generated)
        # A refused input stages nothing.
        refused = Path(tempfile.mkdtemp(prefix="refused-", dir=self.dir))
        with self.assertRaises(ValueError):
            TS.stage(COORDINATOR, self.dir / "ca-and-key.pem", refused)
        with self.assertRaises(ValueError):
            TS.stage("wss://coordinator.example/v1/provider/ws", self.dir / "ca.pem", refused)
        self.assertEqual(list(refused.rglob("*")), [])

    def test_chrony_conf_has_one_nts_server_and_the_bounds(self):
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

    def test_nft_rules_name_only_the_server_and_the_two_ports(self):
        generated, _ = self.staged()
        rules = (generated / TS.NFT_RULES).read_text()
        accepts = [l.strip() for l in rules.splitlines() if l.strip().endswith(" accept")]
        self.assertEqual(accepts, [f'meta skuid "_chrony" ip daddr {SERVER} udp dport 123 accept',
                                   f'meta skuid "_chrony" ip daddr {SERVER} tcp dport 4460 accept'])
        self.assertIn('meta skuid "_chrony" reject with icmpx type admin-prohibited', rules)
        self.assertIn("udp dport 123 reject with icmpx type admin-prohibited", rules)
        self.assertIn("tcp dport 4460 reject with icmpx type admin-prohibited", rules)
        self.assertNotIn("flush", rules)
        self.assertNotIn("drop", rules)

    def test_nftables_conf_includes_the_staged_directory_last(self):
        lines = [l for l in (TEXT / "rootfs/etc/nftables.conf").read_text().splitlines() if l and not l.startswith("#")]
        self.assertEqual(lines[0], "flush ruleset")
        self.assertEqual(lines[-1], 'include "/etc/nftables.d/*.nft"')

    def test_build_passes_the_coordinator_and_records_the_pin(self):
        build = (TEXT / "build.sh").read_text()
        self.assertIn('"$PROFILE/scripts/stage-time-sync.py" "$COORDINATOR" "$TIME_CA" "$B/generated"', build)
        self.assertIn("time_sync=dict(server=time_server,ca_sha256=time_ca_sha256) if time_server else None", build)
        self.assertIn('--build-arg TIME_SYNC="$TIME_SYNC"', build)
        source = (TEXT / "Containerfile").read_text()
        self.assertEqual(source.count("ARG TIME_SYNC=0"), 1)
        for pin in ("apt-get install -y --no-install-recommends chrony", "systemctl mask chrony.service",
                    "systemctl enable chronyd-restricted.service", "chronyd -p -f /etc/chrony/chrony.conf",
                    "test ! -e /etc/chrony && test ! -e /etc/nftables.d"):
            self.assertIn(pin, source)
        # chrony enters before the kiosk's privilege census, so the census
        # compares like with like.
        self.assertLess(source.index("--no-install-recommends chrony"), source.index("kiosk-privileges.before"))

    @unittest.skipIf(CHRONYD is None, "needs chronyd")
    def test_chronyd_parses_the_generated_conf(self):
        generated, _ = self.staged()
        out = subprocess.run([CHRONYD, "-p", "-f", str(generated / TS.CHRONY_CONF)], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        effective = out.stdout.splitlines()
        self.assertEqual([l for l in effective if l.startswith(("server ", "pool ", "peer "))],
                         [f"server {SERVER} iburst minpoll 4 maxpoll 6 nts"])
        for line in ("nosystemcert", "cmdport 0", "port 0", "maxchange 300 0 -1", "makestep 0.1 3"):
            self.assertIn(line, effective)

    @unittest.skipIf(NFT is None or shutil.which("unshare") is None, "needs nft and unshare")
    def test_the_include_adds_the_rules_and_an_empty_directory_adds_nothing(self):
        generated, _ = self.staged()
        conf = (TEXT / "rootfs/etc/nftables.conf").read_text()
        # The test host has no dbengine user; the include is what is under test.
        for directory, tables in ((generated / "etc/nftables.d", {"filter", "darkbloom_time"}),
                                  (self.dir / "absent", {"filter"})):
            copy = Path(tempfile.mkdtemp(prefix="nft-", dir=self.dir)) / "nftables.conf"
            copy.write_text(conf.replace('"dbengine"', '"root"').replace("/etc/nftables.d", str(directory)))
            script = f"{NFT} -f {copy} && {NFT} list tables"
            # Root needs no user namespace (one would hide files that root
            # reaches only through its host capabilities).
            namespace = ["-n"] if os.geteuid() == 0 else ["-rn"]
            out = subprocess.run(["unshare", *namespace, "sh", "-c", script], capture_output=True, text=True)
            if out.returncode != 0 and "Operation not permitted" in out.stderr:
                self.skipTest("unprivileged network namespaces are not available")
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual({l.split()[-1] for l in out.stdout.splitlines()}, tables)

    @unittest.skipUnless(os.geteuid() == 0 and NFT and shutil.which("unshare") and shutil.which("setpriv"),
                         "needs root, nft, unshare and setpriv")
    def test_rules_decide_real_sends_in_a_new_network_namespace(self):
        try:
            pwd.getpwnam("_chrony")
            pwd.getpwnam("nobody")
        except KeyError:
            self.skipTest("needs the _chrony and nobody users")
        generated, _ = self.staged()
        probe = self.dir / "probe.py"
        probe.write_text(textwrap.dedent('''\
            import errno, socket, sys
            proto, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
            try:
                if proto == "udp":
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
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
        cases = [("_chrony", "udp", SERVER, 123, "sent"), ("_chrony", "tcp", SERVER, 4460, "sent"),
                 ("_chrony", "udp", "192.0.2.3", 123, "denied"), ("_chrony", "tcp", "192.0.2.3", 4460, "denied"),
                 ("_chrony", "tcp", SERVER, 8000, "denied"), ("_chrony", "udp", SERVER, 53, "denied"),
                 ("nobody", "udp", SERVER, 123, "denied"), ("nobody", "tcp", SERVER, 4460, "denied"),
                 ("nobody", "udp", "192.0.2.3", 123, "denied"), ("nobody", "tcp", SERVER, 8000, "sent"),
                 ("nobody", "udp", SERVER, 53, "sent")]
        runs = "\n".join(f"printf '%s ' {u} {p} {h} {port}; setpriv --reuid={u} --regid=nogroup --clear-groups "
                         f"{sys.executable} -I {probe} {p} {h} {port}" for u, p, h, port, _ in cases)
        script = textwrap.dedent(f'''\
            set -eu
            pids=
            ip link set lo up
            ip link add dbtime type dummy
            ip addr add {SERVER}/24 dev dbtime
            ip addr add 192.0.2.3/24 dev dbtime
            ip link set dbtime up
            {NFT} -f {generated / TS.NFT_RULES}
            for a in {SERVER} 192.0.2.3; do
                {sys.executable} -I -c "import socket,time,sys
            l=[]
            for p,t in ((4460,socket.SOCK_STREAM),(8000,socket.SOCK_STREAM),(123,socket.SOCK_DGRAM),(53,socket.SOCK_DGRAM)):
                s=socket.socket(socket.AF_INET,t); s.bind((sys.argv[1],p))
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

    @unittest.skipUnless(os.environ.get("DARKBLOOM_TIME_LIVE_CA") and os.environ.get("DARKBLOOM_TIME_LIVE_COORDINATOR")
                         and CHRONYD, "needs DARKBLOOM_TIME_LIVE_CA, DARKBLOOM_TIME_LIVE_COORDINATOR and chronyd")
    def test_live_server_answers_by_nts_with_the_generated_settings(self):
        coordinator = os.environ["DARKBLOOM_TIME_LIVE_COORDINATOR"]
        generated = Path(tempfile.mkdtemp(prefix="live-", dir=self.dir))
        TS.stage(coordinator, os.environ["DARKBLOOM_TIME_LIVE_CA"], generated)
        ca = generated / TS.CA_PATH
        directives = [l.replace("/" + TS.CA_PATH, str(ca)) for l in (generated / TS.CHRONY_CONF).read_text().splitlines()
                      if l and not l.startswith("#")]
        directives.append(f"pidfile {self.dir / 'chronyd-live.pid'}")
        # -Q: measure once and print the offset; the clock is not set.
        out = subprocess.run([CHRONYD, "-U", "-Q", "-t", "30", *directives], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertRegex(out.stdout + out.stderr, r"System clock wrong by -?[0-9.]+ seconds \(ignored\)")


if __name__ == "__main__":
    unittest.main()
