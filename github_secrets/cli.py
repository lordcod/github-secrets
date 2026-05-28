from __future__ import annotations

import argparse

from .import_secrets import main as import_main
from .import_secrets import configure_parser as configure_import_parser
from .upload_secrets import main as upload_main
from .upload_secrets import configure_parser as configure_upload_parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="github-secrets",
        description="Manage GitHub Actions secrets from .env files and temporary export workflows.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    import_parser = subparsers.add_parser(
        "import",
        help="Export repository secrets into a local .env file.",
        description="Export repository secrets into a local .env file through a temporary PR workflow.",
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
    args = parser.parse_args(argv)
    command = args.command
    command_argv = argv[1:] if argv is not None else None

    if command == "import":
        return import_main(command_argv)
    if command == "upload":
        return upload_main(command_argv)

    parser.error(f"unknown command: {command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
