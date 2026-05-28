from __future__ import annotations

import argparse
import json
import re
import secrets
import shutil
import stat
import sys
import tempfile
import time
from pathlib import Path

from .common import CommandError, command_output, require_commands, run_command


def configure_parser(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--repo",
        help="GitHub repository in owner/name format. Defaults to the current gh repo.",
    )
    parser.add_argument(
        "--base-branch",
        help="Base branch for the temporary pull request. Defaults to the current git branch.",
    )
    parser.add_argument(
        "--workflow-file",
        default=".github/workflows/export-secrets.yml",
        help="Path to the temporary workflow file.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Output .env file path. Defaults to .env.export.<random> in the current directory.",
    )
    parser.add_argument(
        "--branch-prefix",
        default="export-secrets",
        help="Prefix for the temporary branch name.",
    )
    parser.add_argument(
        "--poll-attempts",
        type=int,
        default=20,
        help="How many times to poll for the workflow run.",
    )
    parser.add_argument(
        "--poll-delay",
        type=float,
        default=3.0,
        help="Seconds between workflow polling attempts.",
    )
    parser.add_argument(
        "--overwrite-workflow",
        action="store_true",
        help="Overwrite an existing workflow file without prompting.",
    )
    parser.add_argument(
        "--pause-before-cleanup",
        action="store_true",
        help="Wait for Enter before removing the temporary PR, branch, and files.",
    )


def normalize_key(key: str) -> str:
    normalized = re.sub(r"[^A-Za-z0-9_]", "_", key)
    if not re.match(r"^[A-Za-z_]", normalized):
        normalized = f"_{normalized}"
    return normalized


def encode_value(value: object) -> str:
    if value is None:
        return "''"
    text = str(value)
    text = text.replace("\\", "\\\\")
    text = text.replace("\n", "\\n")
    text = text.replace("\r", "\\r")
    text = text.replace('"', '\\"')
    return f'"{text}"'


def chmod_owner_only(path: Path) -> None:
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)


def detect_repo(explicit_repo: str | None) -> str:
    if explicit_repo:
        return explicit_repo
    return command_output("gh", "repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner")


def detect_branch(explicit_branch: str | None) -> str:
    if explicit_branch:
        return explicit_branch
    return command_output("git", "rev-parse", "--abbrev-ref", "HEAD")


def make_output_path(explicit_output: Path | None) -> Path:
    if explicit_output:
        return explicit_output.resolve()
    token = secrets.token_hex(8)
    return (Path.cwd() / f".env.export.{token}").resolve()


def make_workflow(public_key: str) -> str:
    return (
        "name: Export Secrets\n"
        "on: pull_request\n\n"
        "jobs:\n"
        "  export:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: gerrywastaken/github-secrets-exporter@v1.1\n"
        "        with:\n"
        "          secrets_json: ${{ toJSON(secrets) }}\n"
        f"          public_encryption_key: '{public_key}'\n"
    )


def write_env_file(secrets_json: Path, output_path: Path) -> None:
    data = json.loads(secrets_json.read_text(encoding="utf-8"))
    with output_path.open("w", encoding="utf-8", newline="\n") as handle:
        for key, value in data.items():
            handle.write(f"{normalize_key(key)}={encode_value(value)}\n")
    chmod_owner_only(output_path)


def extract_public_key(private_key: Path) -> str:
    for line in private_key.read_text(encoding="utf-8").splitlines():
        if line.startswith("# public key:"):
            return line.split(":", maxsplit=1)[1].strip()
    raise SystemExit("Could not extract public key from generated age key")


def prompt_overwrite(workflow_file: Path) -> None:
    reply = input(f"{workflow_file} already exists. Overwrite it? [y/N] ").strip().lower()
    if reply not in {"y", "yes"}:
        raise SystemExit("Aborted.")


def wait_for_run(repo: str, branch_name: str, workflow_name: str, attempts: int, delay: float) -> str:
    for attempt in range(1, attempts + 1):
        run_id = command_output(
            "gh",
            "run",
            "list",
            "--repo",
            repo,
            "--branch",
            branch_name,
            f"--workflow={workflow_name}",
            "--limit",
            "1",
            "--json",
            "databaseId",
            "--jq",
            ".[0].databaseId",
        )
        if run_id and run_id != "null":
            print(f"Workflow run detected: {run_id}")
            return run_id
        if attempt == attempts:
            raise SystemExit("Workflow run not found.")
        print(f"Waiting for workflow run... ({attempt}/{attempts})")
        time.sleep(delay)
    raise AssertionError("unreachable")


def cleanup_workflow_file(workflow_file: Path) -> None:
    if workflow_file.exists():
        workflow_file.unlink()

    parent = workflow_file.parent
    while parent != Path.cwd().parent and parent.exists():
        try:
            parent.rmdir()
        except OSError:
            break
        parent = parent.parent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="github-secrets import",
        description="Export GitHub Actions secrets into a local .env file through a temporary PR workflow.",
    )
    configure_parser(parser)
    args = parser.parse_args(argv)

    require_commands("age", "age-keygen", "gh", "git")

    repo = detect_repo(args.repo)
    base_branch = detect_branch(args.base_branch)
    workflow_file = Path(args.workflow_file).resolve()
    output_path = make_output_path(args.output)
    branch_name = f"{args.branch_prefix}-{int(time.time())}"
    repo_root = Path.cwd()

    workflow_existed_before = workflow_file.exists()
    if workflow_existed_before and not args.overwrite_workflow:
        prompt_overwrite(workflow_file)

    temp_dir_path = Path(tempfile.mkdtemp(prefix="github-secrets-"))
    private_key = temp_dir_path / "private.key"
    encrypted_secrets = temp_dir_path / "encrypted-secrets.age"
    decrypted_json = temp_dir_path / "secrets.json"

    run_id = ""
    pr_url = ""
    remote_branch_deleted = False

    try:
        print(f"[github-secrets] import -> {repo}")
        print(f"output: {output_path}")
        print("step 1/5: generate age key")
        run_command("age-keygen", "-o", str(private_key))
        chmod_owner_only(private_key)
        public_key = extract_public_key(private_key)
        print(f"public key: {public_key}")

        print("step 2/5: write temporary workflow")
        workflow_file.parent.mkdir(parents=True, exist_ok=True)
        workflow_file.write_text(make_workflow(public_key), encoding="utf-8", newline="\n")
        print(f"workflow: {workflow_file}")

        print("step 3/5: create temporary branch and PR")
        run_command("git", "checkout", "-b", branch_name)
        run_command("git", "add", str(workflow_file))
        run_command("git", "commit", "-m", "DO NOT MERGE: Export secrets")
        run_command("git", "push", "-u", "origin", branch_name)
        pr_url = command_output(
            "gh",
            "pr",
            "create",
            "--repo",
            repo,
            "--title",
            "DO NOT MERGE: Export secrets",
            "--body",
            "Temporary PR to trigger export-secrets workflow",
            "--base",
            base_branch,
            "--head",
            branch_name,
        )
        print(f"pr: {pr_url}")

        print("step 4/5: wait for workflow and download artifact")
        run_id = wait_for_run(repo, branch_name, workflow_file.name, args.poll_attempts, args.poll_delay)
        watch = run_command("gh", "run", "watch", run_id, "--repo", repo, check=False)
        if watch.returncode != 0:
            print("warn: workflow watch returned non-zero; continuing")

        run_command(
            "gh",
            "run",
            "download",
            run_id,
            "--repo",
            repo,
            "--name",
            "encrypted-secrets",
            "-D",
            str(temp_dir_path),
        )
        if not encrypted_secrets.exists():
            raise SystemExit("encrypted-secrets.age was not downloaded.")

        print("step 5/5: decrypt and write env")
        decrypted = run_command(
            "age",
            "--decrypt",
            "--identity",
            str(private_key),
            str(encrypted_secrets),
            capture_output=True,
        ).stdout
        decrypted_json.write_text(decrypted, encoding="utf-8", newline="\n")
        write_env_file(decrypted_json, output_path)
        print(f"saved: {output_path}")
        print("hint: add .env.export.* to .gitignore if needed")

        if args.pause_before_cleanup:
            input("Press Enter to start cleanup...")

        return 0
    except CommandError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        print("cleanup: remove temporary resources")
        if pr_url:
            run_command("gh", "pr", "close", pr_url, "--repo", repo, check=False)
        if run_id and run_id != "null":
            run_command("gh", "run", "delete", run_id, "--repo", repo, check=False)
        run_command("git", "checkout", base_branch, check=False)
        run_command("git", "branch", "-D", branch_name, check=False)
        delete_remote = run_command("git", "push", "origin", "--delete", branch_name, check=False)
        remote_branch_deleted = delete_remote.returncode == 0
        if not workflow_existed_before:
            cleanup_workflow_file(workflow_file)
        if temp_dir_path.exists():
            shutil.rmtree(temp_dir_path, ignore_errors=True)
        print("cleanup: local temporary files removed")
        if not remote_branch_deleted:
            print("warn: remote branch may still exist or was already removed")


if __name__ == "__main__":
    raise SystemExit(main())


if __name__ == "__main__":
    raise SystemExit(main())
