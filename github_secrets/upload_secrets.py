from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from .common import (
    DEFAULT_ENV_FILES,
    CommandError,
    configure_common_parser,
    detect_repo,
    require_commands,
    run_command,
)

VALID_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def configure_parser(parser: argparse.ArgumentParser) -> None:
    configure_common_parser(parser, upload=True)
    parser.add_argument(
        "files",
        nargs="*",
        type=Path,
        help=argparse.SUPPRESS,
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
    if args.files and args.env_files:
        parser.error("Use --file/--files or positional files, not both.")
    file_paths = args.env_files or args.files or DEFAULT_ENV_FILES

    require_commands("gh", "git")
    repo = detect_repo(args.repo)
    ensure_auth()

    print(f"[github-secrets] upload -> {repo}")

    try:
        for file_path in file_paths:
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
