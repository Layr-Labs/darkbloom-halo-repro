#!/usr/bin/python3
"""Stage the Node OS return timer into the image build context.

Usage: stage-return-timer.py RETURN_AFTER GENERATED_ROOT

RETURN_AFTER is 5min..120min or never. For a time, the timer drop-in
GENERATED_ROOT/etc/systemd/system/nodeos-return.timer.d/after.conf sets
OnBootSec to it, and the Containerfile enables nodeos-return.timer. For never,
GENERATED_ROOT/etc/systemd/system/nodeos-return.timer is a symlink to /dev/null
(the unit is masked, the standard systemd way); it replaces the unit file from
nodeos/rootfs, and the Containerfile does not enable it. nodeos-return.service
stays in both cases, so the calibration boot's OnSuccess= still returns.
Prints the normalized value for build-inputs.json.
"""
import os
from pathlib import Path
import re
import sys

UNIT_DIR = Path("etc/systemd/system")
TIMER = "nodeos-return.timer"


def normalize(value):
    if value == "never":
        return value
    match = re.fullmatch(r"([0-9]{1,3})min", value)
    if not match or not 5 <= int(match.group(1)) <= 120:
        raise ValueError("Return interval must be 5..120min or never")
    return f"{int(match.group(1))}min"


def stage(value, generated):
    value = normalize(value)
    units = Path(generated) / UNIT_DIR
    units.mkdir(parents=True, exist_ok=True)
    if value == "never":
        os.symlink("/dev/null", units / TIMER)
    else:
        (units / f"{TIMER}.d").mkdir(exist_ok=True)
        (units / f"{TIMER}.d/after.conf").write_text(f"[Timer]\nOnBootSec=\nOnBootSec={value}\n")
    return value


def main(argv):
    if len(argv) != 3:
        raise SystemExit(__doc__.split("\n\n")[1])
    try:
        print(stage(argv[1], argv[2]))
    except ValueError as error:
        raise SystemExit(str(error))


if __name__ == "__main__":
    main(sys.argv)
