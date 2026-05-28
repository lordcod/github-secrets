from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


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
