#!/usr/bin/python3
"""Real-binary test of the boundary between text jobs in one llama-server process.

Usage:
  test-engine-boundary.py --image IMAGE --model GGUF [--draft-model GGUF] [--memory-jobs N]
  test-engine-boundary.py --server-cmd 'CMD ...'          (self-test only)

The gate for every llama.cpp pin, flag or contract change (warm-engine design
rev 2.1, "Real binary"). Run it on a Halo in factory Linux after
`build.sh rootfs`, with no other GPU work on the box. It runs the image's own
/usr/bin/llama-server in Podman with the GPU (/dev/kfd, the render node),
no network, and exactly nodeos/text/engine-contract.json's arguments and
environment (engine.env read from the image), listening on a UNIX socket.
When the arguments load a draft model (--spec-draft-model), --draft-model
names the file that is mounted at that path (draft-model.json).

1. Three fresh processes: each answers probe P once (32 tokens, the top-10
   log-probabilities of each, n_probs is a test-only field) and its prompt
   time. Their differences are the noise.
2. One process runs five other jobs first: a long one (it makes context
   checkpoints), one that fails inside llama-server (longer than the
   context), one that shares a long prefix with P and two short ones. Then
   it answers P.
3. It passes if no answer reports reused prompt tokens, P processed all its
   prompt tokens, P's prompt time is not below the fresh ones, and P's
   log-probabilities stay within the fresh-process noise (compared while the
   generated tokens agree). Greedy HIP text can differ run to run, so text
   equality is not the gate.

With --memory-jobs N, one process also serves N short jobs and the test
prints the peak resident memory (VmHWM) and peak plus 25 % (D5, the value for
engine-contract.json "memory_max"). It fails if the peak is above the
contract's memory_max. GPU (GTT) memory is printed from amdgpu sysfs.

--server-cmd runs a stand-in server instead of Podman (tests/ uses it to
check this script): the command gets the socket path in $SOCKET.
Exit 0 on pass, 1 on fail; the summary is printed as JSON.
"""
import argparse
import http.client
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time

SPEC = importlib.util.spec_from_file_location("engine_contract", Path(__file__).resolve().with_name("engine_contract.py"))
EC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EC)

PROBE = ("You are a careful assistant. List the planets of the solar system in order from the Sun, "
         "and give one short fact about each of them. Mercury is")
SHARED = PROBE + " the smallest planet. Now write a short poem about Saturn and its rings, in four lines:"
LONG = " ".join(f"Line {i}: the quick brown fox jumps over the lazy dog near river bank number {i}." for i in range(160))
OVERSIZE = " ".join(f"word{i}" for i in range(12000))
SHORT = ("Write one sentence about the sea.", "Name three prime numbers.")
PROBE_TOKENS = 32
HEALTH_TIMEOUT = 300
# Absolute slack on top of the measured noise, in nats.
SLACK = 0.02
MIN_ALIGNED = 4


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def call(sock, method, path, body=None, timeout=300):
    conn = UnixHTTPConnection(sock, timeout)
    try:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        rsp = conn.getresponse()
        data = rsp.read()
        return rsp.status, (json.loads(data) if data else None)
    finally:
        conn.close()


def substitute(args, env):
    out = []
    for arg in args:
        def var(m):
            if m.group(1) not in env:
                raise SystemExit(f"engine.env has no {m.group(1)}")
            return env[m.group(1)]
        out.append(re.sub(r"\$\{([A-Z_]+)\}", var, arg))
    return out


class Server:
    """One llama-server process with the contract's arguments, on a socket in a private directory."""

    def __init__(self, opts, contract, engine_env):
        self.opts, self.contract = opts, contract
        self.dir = tempfile.mkdtemp(prefix="engine-boundary-")
        os.chmod(self.dir, 0o700)
        self.socket = os.path.join(self.dir, Path(contract["socket"]).name)
        self.name = f"engine-boundary-{os.getpid()}-{int(time.time() * 1000)}"
        self.proc = None
        if opts.server_cmd:
            self.proc = subprocess.Popen(shlex.split(opts.server_cmd), env={**os.environ, "SOCKET": self.socket})
        else:
            inside = str(Path(contract["socket"]).parent)
            args = substitute(contract["args"], engine_env)
            env = [f"--env={k}={v}" for k, v in contract["environment"].items()]
            render = next(iter(sorted(Path("/dev/dri").glob("renderD*"))), None)
            if render is None:
                raise SystemExit("no GPU render node")
            subprocess.run(["podman", "run", "--detach", "--rm", f"--name={self.name}", "--network=none", "--umask=0000",
                            "--device=/dev/kfd", f"--device={render}:/dev/dri/renderD128", "--group-add=keep-groups",
                            "--security-opt=label=disable", *env,
                            f"--volume={opts.model}:/usr/share/darkbloom/models/text/model.gguf:ro",
                            *([f"--volume={opts.draft_model}:{args[args.index('--spec-draft-model') + 1]}:ro"]
                              if "--spec-draft-model" in args else []),
                            f"--volume={self.dir}:{inside}", opts.image, contract["program"], *args],
                           check=True, stdout=subprocess.DEVNULL)
        self.wait_ready()

    def wait_ready(self):
        deadline = time.monotonic() + HEALTH_TIMEOUT
        while time.monotonic() < deadline:
            if self.proc is not None and self.proc.poll() is not None:
                raise SystemExit("the stand-in server exited")
            try:
                if call(self.socket, "GET", "/health", timeout=2)[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.2)
        self.stop()
        raise SystemExit("llama-server did not become ready")

    def pid(self):
        if self.proc is not None:
            return self.proc.pid
        out = subprocess.run(["podman", "inspect", "--format", "{{.State.Pid}}", self.name], capture_output=True, text=True)
        return int(out.stdout.strip() or 0)

    def peak_rss_bytes(self):
        try:
            status = Path(f"/proc/{self.pid()}/status").read_text()
        except OSError:
            return None
        m = re.search(r"^VmHWM:\s+(\d+) kB", status, re.M)
        return int(m.group(1)) * 1024 if m else None

    def stop(self):
        if self.proc is not None:
            self.proc.terminate()
            self.proc.wait(timeout=30)
        else:
            subprocess.run(["podman", "rm", "--force", "--time=0", self.name], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        # llama-server writes into its HOME (the runtime directory in the
        # image; this private directory here), for example .cache/.
        shutil.rmtree(self.dir)


def request(contract, prompt, max_tokens, extra=None):
    """The contract's fixed request; `extra` holds test-only fields."""
    body = {"model": "probe", "prompt": prompt, "max_tokens": max_tokens, "seed": 1, **contract["request"]["fixed"]}
    body = {k: v for k, v in body.items() if k in contract["request"]["fields"]}
    return {**body, **(extra or {})}


def reuse(answer):
    """The contract's reuse fields that are present, by name."""
    found = {}
    for field in ["tokens_cached", "usage.prompt_tokens_details.cached_tokens", "timings.cache_n"]:
        value = answer
        for part in field.split("."):
            value = value.get(part) if isinstance(value, dict) else None
        if value is not None:
            found[field] = value
    return found


def complete(server, contract, model, prompt, max_tokens, extra=None):
    body = request(contract, prompt, max_tokens, extra)
    body["model"] = model
    return call(server.socket, "POST", "/v1/completions", body)


def probe(server, contract, model):
    status, answer = complete(server, contract, model, PROBE, PROBE_TOKENS, {"n_probs": 10})
    if status != 200:
        raise SystemExit(f"probe failed with HTTP {status}")
    content = ((answer.get("choices") or [{}])[0].get("logprobs") or {}).get("content") or []
    steps = [(c.get("token"), {t.get("token"): t.get("logprob") for t in c.get("top_logprobs", [])}) for c in content]
    timings = answer.get("timings") or {}
    return {"steps": steps, "prompt_ms": timings.get("prompt_ms"), "prompt_n": timings.get("prompt_n"),
            "reuse": reuse(answer)}


def distance(a, b):
    """(aligned tokens, max |logprob difference| over shared top-10 tokens while the generated tokens agree)."""
    worst, aligned = 0.0, 0
    for (ta, pa), (tb, pb) in zip(a["steps"], b["steps"]):
        shared = set(pa) & set(pb)
        if shared:
            worst = max(worst, max(abs(pa[t] - pb[t]) for t in shared))
        aligned += 1
        if ta != tb:
            break
    return aligned, worst


def memory_text(value):
    m = re.fullmatch(r"(\d+)([KMGT]?)", value)
    return int(m.group(1)) * 1024 ** "_KMGT".index(m.group(2) or "_") if m else None


def gtt_used():
    total = 0
    for path in Path("/sys/class/drm").glob("card*/device/mem_info_gtt_used"):
        try:
            total += int(path.read_text())
        except (OSError, ValueError):
            pass
    return total or None


def engine_env(opts):
    if opts.server_cmd:
        return {"DB_TEXT_MODEL_ID": "probe", "DB_TEXT_CONTEXT_SIZE": "4096", "DB_TEXT_GPU_LAYERS": "99", "DB_TEXT_THREADS": "8"}
    out = subprocess.run(["podman", "run", "--rm", "--network=none", opts.image, "/bin/cat", "/usr/share/darkbloom/engine.env"],
                         capture_output=True, text=True, check=True).stdout
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def run(opts):
    contract = EC.load()
    errors = EC.contract_errors(contract)
    if errors:
        raise SystemExit("\n".join(errors))
    env = engine_env(opts)
    model = env["DB_TEXT_MODEL_ID"]
    summary = {"fresh": [], "warm": {}, "failures": []}
    fail = summary["failures"].append

    fresh = []
    for _ in range(3):
        server = Server(opts, contract, env)
        try:
            fresh.append(probe(server, contract, model))
        finally:
            server.stop()
    for f in fresh:
        summary["fresh"].append({"prompt_ms": f["prompt_ms"], "prompt_n": f["prompt_n"], "reuse": f["reuse"]})
    pairs = [distance(a, b) for i, a in enumerate(fresh) for b in fresh[i + 1:]]
    noise = max(d for _, d in pairs)
    summary["noise"] = noise
    if min(n for n, _ in pairs) < MIN_ALIGNED:
        fail(f"fresh processes agree on fewer than {MIN_ALIGNED} tokens; the probe cannot measure the noise")

    server = Server(opts, contract, env)
    try:
        jobs = [("long", LONG, 64), ("oversize", OVERSIZE, 8), ("shared_prefix", SHARED, 64),
                ("short_1", SHORT[0], 32), ("short_2", SHORT[1], 32)]
        for label, prompt, tokens in jobs:
            status, answer = complete(server, contract, model, prompt, tokens)
            summary["warm"][label] = {"status": status, "reuse": reuse(answer or {})}
            if label == "oversize":
                if status == 200:
                    fail("the oversize job did not fail inside llama-server")
                continue
            if status != 200:
                fail(f"job {label} failed with HTTP {status}")
            if any(v != 0 for v in reuse(answer or {}).values()):
                fail(f"job {label} reports reused prompt tokens: {reuse(answer)}")
        warm = probe(server, contract, model)
        aligned = min(distance(warm, f)[0] for f in fresh)
        worst = max(distance(warm, f)[1] for f in fresh)
        summary["warm"]["probe"] = {"prompt_ms": warm["prompt_ms"], "prompt_n": warm["prompt_n"], "reuse": warm["reuse"],
                                    "aligned": aligned, "distance": worst}
        if not warm["reuse"] or any(v != 0 for v in warm["reuse"].values()):
            fail(f"probe in the warm process reports reuse or no reuse field: {warm['reuse']}")
        if warm["prompt_n"] != fresh[0]["prompt_n"]:
            fail(f"probe in the warm process processed {warm['prompt_n']} prompt tokens, fresh ones {fresh[0]['prompt_n']}")
        times = [f["prompt_ms"] for f in fresh if f["prompt_ms"] is not None]
        if warm["prompt_ms"] is None or (times and warm["prompt_ms"] < 0.5 * min(times)):
            fail(f"probe prompt time {warm['prompt_ms']} ms is below the fresh ones {times}")
        if aligned < MIN_ALIGNED:
            fail(f"the warm probe agrees with fresh processes on only {aligned} tokens")
        if worst > noise + SLACK:
            fail(f"warm probe log-probabilities differ by {worst:.4f}, fresh noise {noise:.4f}")
        for i in range(opts.memory_jobs):
            status, _ = complete(server, contract, model, SHORT[i % 2] + f" ({i})", 64)
            if status != 200:
                fail(f"memory job {i} failed with HTTP {status}")
                break
        peak = server.peak_rss_bytes()
        summary["memory"] = {"jobs": 6 + opts.memory_jobs, "peak_rss_bytes": peak, "gtt_used_bytes": gtt_used(),
                             "memory_max": contract["memory_max"]}
        if peak is not None:
            suggested = math.ceil(peak * 1.25 / 2 ** 30)
            summary["memory"]["peak_plus_25_percent"] = f"{suggested}G"
            limit = memory_text(contract["memory_max"])
            if limit is not None and peak > limit:
                fail(f"peak resident memory {peak} is above the contract's memory_max {contract['memory_max']}")
    finally:
        server.stop()
    summary["pass"] = not summary["failures"]
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["pass"] else 1


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("--image", default="localhost/darkbloom-nodeos-text-rootfs")
    parser.add_argument("--model")
    parser.add_argument("--draft-model")
    parser.add_argument("--memory-jobs", type=int, default=0)
    parser.add_argument("--server-cmd")
    opts = parser.parse_args(argv)
    if not opts.server_cmd and not (opts.model and Path(opts.model).is_file()):
        parser.error("--model GGUF is required")
    if not opts.server_cmd and "--spec-draft-model" in EC.load()["args"] and not (opts.draft_model and Path(opts.draft_model).is_file()):
        parser.error("--draft-model GGUF is required: the contract loads a draft model")
    return run(opts)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
