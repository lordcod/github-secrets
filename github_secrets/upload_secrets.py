from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from .common import CommandError, command_output, require_commands, run_command

VALID_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def configure_parser(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "files",
        nargs="*",
        type=Path,
        default=[Path(".env"), Path(".env.local")],
        help="Files to read. Defaults to .env and .env.local.",
    )
    parser.add_argument(
        "--repo",
        help="GitHub repository in owner/name format. Defaults to the current gh repo or origin URL.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print what would be uploaded without calling gh secret set.",
    )
    parser.add_argument(
        "--fail-on-invalid",
        action="store_true",
        help="Exit on the first invalid line or key instead of skipping it.",
    )


def trim(text: str) -> str:
    return text.strip()


def strip_outer_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def decode_escapes(value: str) -> str:
    return bytes(value, "utf-8").decode("unicode_escape")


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


def ensure_auth() -> None:
    run_command("gh", "auth", "status", check=True)


def parse_env_line(line: str) -> tuple[str, str] | None:
    trimmed = trim(line.rstrip("\r"))
    if not trimmed or trimmed.startswith("#"):
        return None

    if trimmed.startswith("export "):
        trimmed = trim(trimmed[len("export ") :])

    if "=" not in trimmed:
        raise ValueError(f"Invalid line: {trimmed}")

    key, value = trimmed.split("=", maxsplit=1)
    key = trim(key)
    value = trim(value)

    if not VALID_KEY_RE.match(key):
        raise ValueError(f"Invalid key: {key}")

    value = decode_escapes(strip_outer_quotes(value))
    return key, value


def iter_file_entries(path: Path, fail_on_invalid: bool) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    with path.open("r", encoding="utf-8") as handle:
        for index, raw_line in enumerate(handle, start=1):
            try:
                parsed = parse_env_line(raw_line)
            except ValueError as exc:
                message = f"{path}:{index}: {exc}"
                if fail_on_invalid:
                    raise SystemExit(message) from exc
                print(f"Warning: {message}")
                continue
            if parsed is not None:
                entries.append(parsed)
    return entries


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="github-secrets upload",
        description="Upload variables from .env-style files into GitHub Actions secrets.",
    )
    configure_parser(parser)
    args = parser.parse_args(argv)

    require_commands("gh", "git")
    repo = detect_repo(args.repo)
    ensure_auth()

    print(f"[github-secrets] upload -> {repo}")

    try:
        for file_path in args.files:
            if not file_path.exists():
                print(f"skip: file not found: {file_path}")
                continue

            print(f"read: {file_path}")
            for key, value in iter_file_entries(file_path, args.fail_on_invalid):
                if args.dry_run:
                    print(f"plan: set {key}")
                    continue
                run_command("gh", "secret", "set", key, "--repo", repo, "--body", value)
                print(f"set: {key}")
    except CommandError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    print("done: upload complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
