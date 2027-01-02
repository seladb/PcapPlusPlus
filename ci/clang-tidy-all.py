#!/usr/bin/env python3
"""Run clang-tidy --fix on all files or changed files."""

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

IGNORE = re.compile(r"dirent|PackageSmokeTest")

THIRD_PARTY = re.compile(r"3rdParty")

CHECKS = (
    "modernize-use-nullptr,modernize-use-override,performance-unnecessary-value-param"
)


def is_ignored(relative):
    return IGNORE.search(relative) is not None


def is_3rdparty(relative):
    return THIRD_PARTY.search(relative) is not None


def changed_files():
    subprocess.run(["git", "fetch", "origin", "dev"], cwd=ROOT, check=True)
    out = subprocess.run(
        [
            "git",
            "diff",
            "--name-only",
            "-z",
            "--diff-filter=d",
            "origin/dev",
            "--",
            "*.cpp",
            "*.h",
        ],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    ).stdout
    return [name for name in out.split("\0") if name]


def all_files():
    out = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.cpp", "*.h"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    ).stdout
    return [name for name in out.split("\0") if name]


def run(build_dir, files, werror):
    if not files:
        print("No files to process.")
        return 0

    files = [name for name in files if not is_ignored(name)]
    tidy = shutil.which("clang-tidy")
    if not tidy:
        sys.exit("clang-tidy not found")

    result = 0
    for name in files:
        if is_ignored(name):
            print(f"Ignoring: {name}", flush=True)
            continue

        print(f"Checking: {name}", flush=True)
        command = [
            tidy,
            str(ROOT / name),
            "-p",
            str(build_dir),
            "--fix",
            f"--checks={CHECKS}",
            # Apply a header filter to avoid checking/fixing 3rd party headers included by project files.
            "--exclude-header-filter=.*(3rdParty|dirent).*",
        ]
        if werror:
            command.append("--warnings-as-errors=*")
        if subprocess.run(command).returncode != 0:
            result = 1  # keep going so every file gets checked
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode",
        nargs="?",
        default="all",
        choices=["all", "changed"],
        help="Which files to check. Default: %(default)s",
    )
    parser.add_argument(
        "build_dir",
        nargs="?",
        default=Path("build"),
        type=Path,
        help="Build directory where compile_commands.json is located. Default: %(default)s",
    )
    parser.add_argument(
        "--werror", action="store_true", help="Exit non-zero on any warning"
    )
    args = parser.parse_args()

    build_dir = args.build_dir.resolve()

    files = all_files() if args.mode == "all" else changed_files()
    files = [f for f in files if not is_3rdparty(f)]
    return run(build_dir, files, args.werror)


if __name__ == "__main__":
    sys.exit(main())
