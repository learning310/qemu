#!/usr/bin/env python3
#
# Run an x86_64 bare-metal system TCG test and assert expected/forbidden output
# and optional cpu_reset log messages.
#
# SPDX-License-Identifier: GPL-2.0-or-later

import argparse
import os
import subprocess
import sys
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--expect", action="append", default=[])
    parser.add_argument("--forbid", action="append", default=[])
    parser.add_argument("--expect-reset", action="append", default=[])
    parser.add_argument("cmd", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    cmd = args.cmd
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("check-fred-test: missing qemu command", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory() as tmpdir:
        reset_log = None
        if args.expect_reset:
            reset_log = os.path.join(tmpdir, "reset.log")
            cmd = [cmd[0], "-d", "cpu_reset", "-D", reset_log] + cmd[1:]

        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True,
                              errors="replace")
        output = proc.stdout
        reset_text = ""
        if reset_log and os.path.exists(reset_log):
            with open(reset_log, "r", errors="replace") as f:
                reset_text = f.read()

    errors = []
    if proc.returncode != 0:
        errors.append(f"QEMU exited with status {proc.returncode}")
    for pat in args.expect:
        if pat not in output:
            errors.append(f"missing expected output: {pat!r}")
    for pat in args.forbid:
        if pat in output:
            errors.append(f"found forbidden output: {pat!r}")
    for pat in args.expect_reset:
        if pat not in reset_text:
            errors.append(f"missing expected cpu_reset log: {pat!r}")

    if errors:
        sys.stdout.write(output)
        if reset_text:
            sys.stderr.write("--- cpu_reset log ---\n" + reset_text)
        for err in errors:
            print(f"check-fred-test: {err}", file=sys.stderr)
        return 1

    sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
