from __future__ import annotations

import argparse
import sys

from .import_secrets import main as import_main
from .import_secrets import configure_parser as configure_import_parser
from .upload_secrets import main as upload_main
from .upload_secrets import configure_parser as configure_upload_parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="github-secrets",
        description="Transfer secrets between local .env files and GitHub Actions: import from GitHub, upload to GitHub.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    import_parser = subparsers.add_parser(
        "import",
        help="Import GitHub Actions secrets into a local .env file.",
        description="Import GitHub Actions secrets into a local .env file through a temporary PR workflow.",
    )
    configure_import_parser(import_parser)

    upload_parser = subparsers.add_parser(
        "upload",
        help="Upload .env-style files into GitHub Actions secrets.",
        description="Upload .env-style files into GitHub Actions secrets.",
    )
    configure_upload_parser(upload_parser)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(raw_argv)
    command = args.command
    command_argv = raw_argv[1:]

    if command == "import":
        return import_main(command_argv)
    if command == "upload":
        return upload_main(command_argv)

    parser.error(f"unknown command: {command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
