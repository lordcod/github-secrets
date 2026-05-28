from __future__ import annotations

import argparse
import base64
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

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
except ImportError as exc:  # pragma: no cover - import guard for CLI usage
    raise SystemExit(
        "Missing required Python package: cryptography. Install project dependencies and try again."
    ) from exc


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


def generate_rsa_keypair(private_key_path: Path) -> str:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    private_key_path.write_bytes(private_key_pem)
    chmod_owner_only(private_key_path)

    public_key_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(public_key_pem).decode("ascii")


def make_workflow(public_key_pem_b64: str) -> str:
    return (
        "name: Export Secrets\n"
        "on: pull_request\n\n"
        "jobs:\n"
        "  export:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Install cryptography\n"
        "        run: python -m pip install cryptography\n"
        "      - name: Encrypt secrets JSON\n"
        "        shell: python\n"
        "        env:\n"
        "          SECRETS_JSON: ${{ toJSON(secrets) }}\n"
        f"          PUBLIC_KEY_PEM_B64: {public_key_pem_b64}\n"
        "        run: |\n"
        "          import base64\n"
        "          import os\n"
        "          from pathlib import Path\n"
        "          from cryptography.fernet import Fernet\n"
        "          from cryptography.hazmat.primitives import hashes, serialization\n"
        "          from cryptography.hazmat.primitives.asymmetric import padding\n"
        "          public_key = serialization.load_pem_public_key(base64.b64decode(os.environ['PUBLIC_KEY_PEM_B64']))\n"
        "          payload = os.environ['SECRETS_JSON'].encode('utf-8')\n"
        "          file_key = Fernet.generate_key()\n"
        "          encrypted_payload = Fernet(file_key).encrypt(payload)\n"
        "          encrypted_key = public_key.encrypt(\n"
        "              file_key,\n"
        "              padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),\n"
        "          )\n"
        "          Path('secrets.json.enc').write_bytes(encrypted_payload)\n"
        "          Path('secrets.key.enc').write_bytes(encrypted_key)\n"
        "      - uses: actions/upload-artifact@v4\n"
        "        with:\n"
        "          name: exported-secrets\n"
        "          path: |\n"
        "            secrets.json.enc\n"
        "            secrets.key.enc\n"
    )


def write_env_file(secrets_json: Path, output_path: Path) -> None:
    data = json.loads(secrets_json.read_text(encoding="utf-8"))
    with output_path.open("w", encoding="utf-8", newline="\n") as handle:
        for key, value in data.items():
            handle.write(f"{normalize_key(key)}={encode_value(value)}\n")
    chmod_owner_only(output_path)


def prompt_overwrite(workflow_file: Path) -> None:
    reply = input(f"{workflow_file} already exists. Overwrite it? [y/N] ").strip().lower()
    if reply not in {"y", "yes"}:
        raise SystemExit("Aborted.")


def decrypt_payload(private_key_path: Path, encrypted_key_path: Path, encrypted_payload_path: Path) -> str:
    private_key = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    encrypted_key = encrypted_key_path.read_bytes()
    file_key = private_key.decrypt(
        encrypted_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    encrypted_payload = encrypted_payload_path.read_bytes()
    return Fernet(file_key).decrypt(encrypted_payload).decode("utf-8")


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

    require_commands("gh", "git")

    repo = detect_repo(args.repo)
    base_branch = detect_branch(args.base_branch)
    workflow_file = Path(args.workflow_file).resolve()
    output_path = make_output_path(args.output)
    branch_name = f"{args.branch_prefix}-{int(time.time())}"
    workflow_existed_before = workflow_file.exists()
    if workflow_existed_before and not args.overwrite_workflow:
        prompt_overwrite(workflow_file)

    temp_dir_path = Path(tempfile.mkdtemp(prefix="github-secrets-"))
    private_key_path = temp_dir_path / "private_key.pem"
    encrypted_key_path = temp_dir_path / "secrets.key.enc"
    encrypted_payload_path = temp_dir_path / "secrets.json.enc"
    decrypted_json = temp_dir_path / "secrets.json"

    run_id = ""
    pr_url = ""
    remote_branch_deleted = False

    try:
        print(f"[github-secrets] import -> {repo}")
        print(f"output: {output_path}")
        print("step 1/5: generate encryption key")
        public_key_pem_b64 = generate_rsa_keypair(private_key_path)
        print("encryption: RSA-OAEP + Fernet")

        print("step 2/5: write temporary workflow")

        workflow_file.parent.mkdir(parents=True, exist_ok=True)
        workflow_file.write_text(make_workflow(public_key_pem_b64), encoding="utf-8", newline="\n")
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
            "exported-secrets",
            "-D",
            str(temp_dir_path),
        )
        if not encrypted_key_path.exists() or not encrypted_payload_path.exists():
            raise SystemExit("Encrypted secrets artifact was not downloaded correctly.")

        print("step 5/5: decrypt and write env")
        decrypted_json.write_text(
            decrypt_payload(private_key_path, encrypted_key_path, encrypted_payload_path),
            encoding="utf-8",
            newline="\n",
        )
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
