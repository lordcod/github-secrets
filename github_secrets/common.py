from __future__ import annotations

import argparse
import re
import shutil
import subprocess
from pathlib import Path

DEFAULT_ENV_FILE = Path(".env")
DEFAULT_ENV_FILES = (DEFAULT_ENV_FILE, Path(".env.local"))


def configure_common_parser(parser: argparse.ArgumentParser, *, upload: bool) -> None:
    parser.add_argument(
        "--repo",
        help="GitHub repository in owner/name format. Defaults to the current gh repo or origin URL.",
    )
    if upload:
        parser.add_argument(
            "-f", "--file", dest="env_files", type=Path, nargs=1, action="extend",
            metavar="PATH", help="File to read. Repeat for multiple files. Defaults to .env and .env.local.",
        )
        parser.add_argument(
            "--files", dest="env_files", type=Path, nargs="+", action="extend",
            metavar="PATH", help="Files to read in order; later files override earlier values.",
        )
    else:
        parser.add_argument(
            "-f", "--file", "--output", dest="file", type=Path, default=DEFAULT_ENV_FILE,
            metavar="PATH", help="File to write. Defaults to .env. --output is a compatibility alias.",
        )


def detect_repo(explicit_repo: str | None) -> str:
    if explicit_repo:
        return explicit_repo
    try:
        return command_output("gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner")
    except CommandError:
        remote = command_output("git", "config", "--get", "remote.origin.url")
        match = re.search(r"github\.com[:/](.+?)(?:\.git)?$", remote)
        if not match:
            raise SystemExit("Could not detect GitHub repository. Pass --repo owner/name.")
        return match.group(1)


class CommandError(RuntimeError):
    """Raised when an external command fails."""


def require_commands(*commands: str) -> None:
    missing = [command for command in commands if shutil.which(command) is None]
    if missing:
        joined = ", ".join(sorted(missing))
        raise SystemExit(f"Missing required commands: {joined}")


def run_command(
    *args: str,
    capture_output: bool = False,
    check: bool = True,
    cwd: Path | None = None,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        list(args),
        check=False,
        cwd=str(cwd) if cwd else None,
        input=input_text,
        text=True,
        capture_output=capture_output,
    )
    if check and completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        stdout = (completed.stdout or "").strip()
        details = stderr or stdout or f"exit code {completed.returncode}"
        raise CommandError(f"Command failed: {' '.join(args)}\n{details}")
    return completed


def command_output(*args: str, cwd: Path | None = None) -> str:
    return run_command(*args, capture_output=True, cwd=cwd).stdout.strip()
