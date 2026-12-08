#!/usr/bin/env python3
"""Booth load driver: real encrypted text requests to the local mock coordinator.

Each request runs the repository's consumer (`dbclient text`) through
poc-rs/scripts/halo-text.py. The consumer verifies the provider, seals the
prompt to its TPM-bound key and verifies the signed receipt before it writes
the result. A request without a verified receipt counts as failed.

The prompts are synthetic and fixed in this file. Stop with Ctrl-C.
"""
import argparse
import itertools
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]
RUNNER = REPO / "poc-rs/scripts/halo-text.py"
MAX_TOKENS_LIMIT = 1024

# Synthetic only: never add real or customer prompts here.
PROMPTS = (
    "Write a Python function that returns the n-th Fibonacci number.",
    "Explain in two sentences what a hash table is.",
    "Write a haiku about a lighthouse at dawn.",
    "List three uses of a binary search.",
    "Write a SQL query that counts rows per day in a table named events.",
    "Explain the difference between a process and a thread.",
    "Write a Rust function that reverses a string.",
    "Describe a sunrise over the ocean in one sentence.",
    "Write a shell command that counts the lines in every .txt file.",
    "Give three tips for naming variables well.",
    "Write a JavaScript function that removes duplicates from an array.",
    "Explain what a checksum is in one paragraph.",
)


def text_command(prompt_file, out_file, max_tokens, provider=None, model=None):
    """The consumer command for one request. The prompt goes in a file, never on argv."""
    args = [sys.executable, str(RUNNER), "client", "--", "text"]
    if provider:
        args += ["-provider", provider]
    if model:
        args += ["-model", model]
    args += ["-prompt-file", str(prompt_file), "-max-tokens", str(max_tokens), "-out", str(out_file)]
    return args


def send_one(workdir, number, prompt, max_tokens, provider=None, run=subprocess.run, model=None):
    """Sends one request; returns (verified, summary line)."""
    prompt_file = workdir / f"prompt-{number}.txt"
    out_file = workdir / f"out-{number}.txt"
    prompt_file.write_text(prompt + "\n")
    try:
        result = run(text_command(prompt_file, out_file, max_tokens, provider, model), stdout=subprocess.PIPE,
                     stderr=subprocess.STDOUT, text=True, check=False)
        lines = [line for line in (result.stdout or "").splitlines() if line.strip()]
        verified = result.returncode == 0 and any("receipt verified" in line for line in lines) and out_file.exists()
        summary = lines[-1] if lines else f"exit status {result.returncode}"
        return verified, summary
    finally:
        # The output is the model's answer to a synthetic prompt; it is not kept.
        for path in (prompt_file, out_file):
            if path.exists():
                path.unlink()


def parse_args(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rate", type=float, default=6.0, help="requests per minute (default 6)")
    p.add_argument("--max-tokens", type=int, default=64, help=f"generated-token limit per request (1..{MAX_TOKENS_LIMIT})")
    p.add_argument("--count", type=int, default=0, help="stop after this many requests (default 0: until Ctrl-C)")
    p.add_argument("--provider", help="provider ID (default: a random leased text provider per request)")
    p.add_argument("--model", help="text model ID (default: dbclient's approved text model)")
    a = p.parse_args(argv)
    if not a.rate > 0:
        p.error("--rate must be above 0")
    if not 1 <= a.max_tokens <= MAX_TOKENS_LIMIT:
        p.error(f"--max-tokens must be 1..{MAX_TOKENS_LIMIT}")
    if a.count < 0:
        p.error("--count must be 0 or more")
    return a


def main(argv=None, run=subprocess.run, sleep=time.sleep, clock=time.monotonic):
    a = parse_args(argv)
    interval = 60.0 / a.rate
    sent = verified = 0
    interrupted = False
    with tempfile.TemporaryDirectory(prefix="booth-load-") as tmp:
        workdir = Path(tmp)
        os.chmod(workdir, 0o700)
        try:
            for number in itertools.count(1):
                if a.count and number > a.count:
                    break
                start = clock()
                prompt = PROMPTS[(number - 1) % len(PROMPTS)]
                ok, summary = send_one(workdir, number, prompt, a.max_tokens, a.provider, run, a.model)
                sent += 1
                verified += ok
                print(f"request {number}: {'verified' if ok else 'FAILED'}: {summary}", flush=True)
                if a.count and number >= a.count:
                    break
                sleep(max(0.0, interval - (clock() - start)))
        except KeyboardInterrupt:
            interrupted = True
    print(f"{'stopped' if interrupted else 'done'}: {sent} sent, {verified} verified, {sent - verified} failed", flush=True)
    return 0 if verified == sent else 1


if __name__ == "__main__":
    sys.exit(main())
