#!/usr/bin/env python3
"""Booth load driver tests replace the consumer process; only temp files are real."""
import contextlib
import io
from pathlib import Path
import subprocess
import unittest

import booth_load


class FakeRun:
    """Records each consumer command and answers like dbclient text."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.commands = []
        self.prompts = []

    def __call__(self, args, **kwargs):
        self.commands.append(args)
        self.prompts.append(Path(args[args.index("-prompt-file") + 1]).read_text())
        outcome = self.outcomes.pop(0)
        if outcome == "interrupt":
            raise KeyboardInterrupt
        out = Path(args[args.index("-out") + 1])
        if outcome == "ok":
            out.write_text("answer")
            stdout = f"verifying provider p\nwrote {out} (6 bytes); tier=attested release=r tokens=4/3 receipt verified\n"
            return subprocess.CompletedProcess(args, 0, stdout=stdout)
        if outcome == "no-receipt":
            out.write_text("answer")
            return subprocess.CompletedProcess(args, 0, stdout="wrote output\n")
        return subprocess.CompletedProcess(args, 1, stdout="dbclient: client: receipt signature does not verify\n")


def run_main(argv, fake):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = booth_load.main(argv, run=fake, sleep=lambda s: None)
    return code, out.getvalue()


class BoothLoadTests(unittest.TestCase):
    def test_prompts_are_sent_in_files_and_receipts_are_required(self):
        fake = FakeRun(["ok", "fail", "no-receipt"])
        code, out = run_main(["--count", "3", "--max-tokens", "32", "--provider", "prov-1"], fake)
        self.assertEqual(code, 1)
        self.assertIn("request 1: verified", out)
        self.assertIn("request 2: FAILED: dbclient: client: receipt signature does not verify", out)
        self.assertIn("request 3: FAILED", out)
        self.assertIn("done: 3 sent, 1 verified, 2 failed", out)
        for args, prompt in zip(fake.commands, fake.prompts):
            self.assertEqual(args[1:5], [str(booth_load.RUNNER), "client", "--", "text"])
            self.assertEqual(args[args.index("-max-tokens") + 1], "32")
            self.assertEqual(args[args.index("-provider") + 1], "prov-1")
            self.assertIn(prompt.strip(), booth_load.PROMPTS)
            self.assertFalse(any(prompt.strip() in a for a in args), "prompt on the command line")
        self.assertEqual(len({p for p in fake.prompts}), 3, "prompts do not rotate")
        for args in fake.commands:
            self.assertFalse(Path(args[args.index("-out") + 1]).exists(), "output kept")
            self.assertFalse(Path(args[args.index("-prompt-file") + 1]).exists(), "prompt file kept")

    def test_all_verified_exits_zero_and_ctrl_c_stops_cleanly(self):
        code, out = run_main(["--count", "2"], FakeRun(["ok", "ok"]))
        self.assertEqual((code, out.strip().splitlines()[-1]), (0, "done: 2 sent, 2 verified, 0 failed"))
        fake = FakeRun(["ok", "interrupt"])
        code, out = run_main([], fake)
        self.assertEqual(code, 0)
        self.assertIn("stopped: 1 sent, 1 verified, 0 failed", out)
        self.assertNotIn("-provider", fake.commands[0])
        self.assertNotIn("-model", fake.commands[0])

    def test_model_is_passed_to_the_consumer(self):
        fake = FakeRun(["ok"])
        code, _ = run_main(["--count", "1", "--model", "model-a", "--provider", "prov-1"], fake)
        self.assertEqual(code, 0)
        args = fake.commands[0]
        self.assertEqual(args[args.index("-model") + 1], "model-a")
        self.assertLess(args.index("-model"), args.index("-prompt-file"))

    def test_rate_spaces_request_starts(self):
        sleeps = []
        times = iter([0.0, 2.0, 10.0, 11.0])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            booth_load.main(["--count", "2", "--rate", "6"], run=FakeRun(["ok", "ok"]), sleep=sleeps.append,
                            clock=lambda: next(times))
        self.assertEqual(sleeps, [8.0])

    def test_arguments_are_bounded(self):
        for bad in (["--rate", "0"], ["--max-tokens", "0"], ["--max-tokens", "1025"], ["--count", "-1"]):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                booth_load.parse_args(bad)


if __name__ == "__main__":
    unittest.main()
