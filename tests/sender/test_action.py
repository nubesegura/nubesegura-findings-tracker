"""The script of `action.yml`, run as the runner does: a tool that cannot be trusted gives a failed scan.

Nothing is sent: without the address of the reception the program only says so.
"""

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).parents[2]
STEPS = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))["runs"]["steps"]


def stub(path: Path, script: str) -> Path:
    path.write_text(f"#!/bin/sh\n{script}\n")
    path.chmod(0o755)
    return path


def run_action(
    tmp_path: Path,
    tool: str,
    *,
    root: Path = ROOT,
    cwd: Path | None = None,
    variables: dict[str, str] | None = None,
    code: int = 0,
) -> str:
    """Everything the step prints. `curl` is a stub that downloads something else than the pinned file."""
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    program = stub(tmp_path / "gitleaks", "exit 0")
    with tarfile.open(tmp_path / "other.tar.gz", "w:gz") as archive:
        archive.add(program, "gitleaks")
    stub(
        stubs / "curl",
        f'env > "{tmp_path}/curl-env"\nwhile [ "$1" != --output ]; do shift; done\ncp "{tmp_path}/other.tar.gz" "$2"',
    )
    environment = {
        "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "RUNNER_TEMP": str(tmp_path),
        "ACTION_ROOT": str(root),
        "SETUP_PYTHON": sys.executable,
        "TOOL": tool,
        "REPOSITORY": str(ROOT),
        "RULES": "",
        "FOLDERS": "templates",
        "ENVIRONMENT": "prod",
        "LIMIT_SECONDS": "600",
        "MODE": "send",
        "EXCEPTIONS": "files",
        "ANSWER": "",
    } | (variables or {})
    command = ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", STEPS[-1]["run"]]
    done = subprocess.run(command, env=environment, cwd=cwd, capture_output=True, text=True, timeout=100, check=False)  # noqa: S603 - the script of this repository
    assert done.returncode == code, done.stderr
    assert not list(tmp_path.glob("findings.*"))
    return done.stdout + done.stderr


def test_a_download_with_another_checksum_is_a_failed_scan(tmp_path: Path) -> None:
    # The last argument of the program that sends is the path of gitleaks: nothing may have been extracted there.
    python = stub(
        tmp_path / "python",
        'case "$*" in *sender/main.py*)\n'
        f'for last; do :; done; [ ! -e "$last" ] || touch "{tmp_path}/extracted";; esac\n'
        f'exec "{sys.executable}" "$@"',
    )

    output = run_action(tmp_path, "gitleaks", variables={"SETUP_PYTHON": str(python)})

    assert "The gitleaks scan failed (setup_failed)." in output
    assert not (tmp_path / "extracted").exists()


def test_the_address_and_the_token_reach_only_the_step_that_sends(tmp_path: Path) -> None:
    secrets = {
        "FINDINGS_INGEST_URL": "https://reception.invalid/reports",
        "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.invalid/token",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fake",
    }
    python = stub(
        tmp_path / "python",
        f'case "$*" in *sender/main.py*) env > "{tmp_path}/main-env"; exit 0;; esac\nexec "{sys.executable}" "$@"',
    )

    run_action(tmp_path, "gitleaks", variables={"SETUP_PYTHON": str(python)} | secrets)

    before, sending = (tmp_path / "curl-env").read_text(), (tmp_path / "main-env").read_text()
    assert not [name for name in secrets if f"{name}=" in before]
    assert all(f"{name}={value}" in sending for name, value in secrets.items())


def action_with_another_hash(tmp_path: Path, tool: str) -> Path:
    root = tmp_path / "action"
    for folder in ("sender", "src"):
        shutil.copytree(ROOT / folder, root / folder, ignore=shutil.ignore_patterns("__pycache__"))
    # A wheel of its own, so that pip compares a real hash without a network.
    wheel = root / "sample-1.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("sample-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: sample\nVersion: 1.0\n")
        archive.writestr("sample-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nTag: py3-none-any\n")
        archive.writestr("sample-1.0.dist-info/RECORD", "")
    other = hashlib.sha256(base64.b64encode(wheel.read_bytes())).hexdigest()
    lock = f"--no-index\n--find-links {root}\nsample==1.0 --hash=sha256:{other}\n"
    (root / "sender/locks" / f"requirements-{tool}.txt").write_text(lock)
    return root


@pytest.mark.parametrize("tool", ["pip-audit", "checkov"])
def test_a_package_with_another_hash_is_a_failed_scan(tmp_path: Path, tool: str) -> None:
    output = run_action(tmp_path, tool, root=action_with_another_hash(tmp_path, tool))

    assert "DO NOT MATCH THE HASHES" in output
    assert f"The {tool} scan failed (setup_failed)." in output


@pytest.mark.parametrize("variable", [None, "PYTHONPATH"])
def test_a_module_of_the_scanned_repository_does_not_run(tmp_path: Path, variable: str | None) -> None:
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "venv.py").write_text(f"open({str(tmp_path / 'ran')!r}, 'w').close()\n")
    variables = {variable: str(checkout)} if variable else {}
    cwd = tmp_path if variable else checkout

    run_action(
        tmp_path, "pip-audit", root=action_with_another_hash(tmp_path, "pip-audit"), cwd=cwd, variables=variables
    )

    assert not (tmp_path / "ran").exists()


def test_no_configuration_file_reaches_pip(tmp_path: Path) -> None:
    # `--isolated` alone still reads the file of this variable.
    configuration = tmp_path / "pip.conf"
    configuration.write_text(f"[global]\nlog = {tmp_path / 'pip.log'}\n")
    root = action_with_another_hash(tmp_path, "pip-audit")

    run_action(tmp_path, "pip-audit", root=root, variables={"PIP_CONFIG_FILE": str(configuration)})

    assert not (tmp_path / "pip.log").exists()


def test_a_scan_over_its_time_is_sent_as_failed(tmp_path: Path) -> None:
    output = run_action(tmp_path, "gitleaks", variables={"LIMIT_SECONDS": "0.01"})

    assert "The gitleaks scan did not end in time." in output
    # The mark was built and given to the client, which has no address here.
    assert "The findings report was not sent." in output
    assert "Traceback" not in output


@pytest.mark.parametrize(
    ("variables", "said"),
    [
        ({"MODE": "check"}, "The gitleaks scan failed (setup_failed)."),
        ({"MODE": "check", "LIMIT_SECONDS": "0.01"}, "The gitleaks scan did not end in time."),
        ({"MODE": "chek"}, "::error::Unknown mode or exceptions."),
        ({"EXCEPTIONS": "none"}, "::error::Unknown mode or exceptions."),
    ],
)
def test_a_check_or_a_wrong_input_that_cannot_run_is_never_a_pass(
    tmp_path: Path, variables: dict[str, str], said: str
) -> None:
    output = run_action(tmp_path, "gitleaks", variables=variables, code=2)
    assert said in output and "findings report" not in output


@pytest.mark.parametrize("code", [0, 1])
def test_the_exit_of_a_comparison_is_the_exit_of_the_step(tmp_path: Path, code: int) -> None:
    python = stub(
        tmp_path / "python", f'case "$*" in *sender/main.py*) exit {code};; esac\nexec "{sys.executable}" "$@"'
    )
    run_action(tmp_path, "gitleaks", variables={"SETUP_PYTHON": str(python), "MODE": "check"}, code=code)


def test_the_rules_of_checkov_are_never_next_to_the_token(tmp_path: Path) -> None:
    python = stub(
        tmp_path / "python",
        f'case "$*" in *sender/main.py*) env > "{tmp_path}/main-env"; exit 0;; esac\nexec "{sys.executable}" "$@"',
    )
    token = {"ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fake", "FINDINGS_INGEST_URL": "https://reception.invalid/v1/reports"}
    variables = {"SETUP_PYTHON": str(python), "MODE": "check"} | token
    run_action(tmp_path, "checkov", root=action_with_another_hash(tmp_path, "checkov"), variables=variables)
    assert not [name for name in token if f"{name}=" in (tmp_path / "main-env").read_text()]


def test_the_actions_it_uses_are_pinned_by_commit() -> None:
    used = [step["uses"] for step in STEPS if "uses" in step]
    assert used and all(len(name.rpartition("@")[2]) == 40 for name in used)


ECR_SECRETS = {
    "ECR_READ_ROLE_ARN": "arn:aws:iam::000000000000:role/demo-reader",
    "FINDINGS_INGEST_URL": "https://reception.invalid/reports",
    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.invalid/token",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fake",
}


def false_reader(tmp_path: Path) -> str:
    """A Python that records what the installer and the program that reads and sends receive."""
    program = stub(
        tmp_path / "in-venv",
        f'case "$*" in *sender/main.py*) env > "{tmp_path}/main-env"; printf "%s\\n" "$@" > "{tmp_path}/main-args";;\n'
        f'*) env > "{tmp_path}/pip-env";; esac',
    )
    python = stub(
        tmp_path / "python",
        f'case "$*" in *"-m venv"*) env > "{tmp_path}/venv-env"; mkdir -p "$4/bin"; cp "{program}" "$4/bin/python";;\n'
        f'*) exec "{program}" "$@";; esac',
    )
    return str(python)


def names_in(path: Path) -> set[str]:
    return {line.partition("=")[0] for line in path.read_text().splitlines()}


@pytest.mark.parametrize("images", ["", "none", "ecr-useast2-demo-web-org  ecr-useast2-demo-api-org; $(touch ran) *"])
def test_the_images_reach_the_reader_as_they_are(tmp_path: Path, images: str) -> None:
    variables = {"SETUP_PYTHON": false_reader(tmp_path), "IMAGES": images}

    run_action(tmp_path, "ecr", cwd=tmp_path, variables=variables)

    assert (tmp_path / "main-args").read_text().splitlines()[-1] == f"--images={images}"
    assert not (tmp_path / "ran").exists()


def test_the_installer_gets_neither_the_role_nor_the_address_nor_the_token(tmp_path: Path) -> None:
    run_action(tmp_path, "ecr", variables={"SETUP_PYTHON": false_reader(tmp_path)} | ECR_SECRETS)

    for name in ("venv-env", "pip-env"):
        assert not ECR_SECRETS.keys() & names_in(tmp_path / name)
    assert ECR_SECRETS.keys() <= names_in(tmp_path / "main-env")
    # The preparation of Python is a step of its own: its values are blanked there.
    assert STEPS[0]["env"] == {"FINDINGS_INGEST_URL": "", "ECR_READ_ROLE_ARN": ""}


def test_the_other_tools_get_neither_the_role_nor_the_images(tmp_path: Path) -> None:
    variables = {"SETUP_PYTHON": false_reader(tmp_path), "IMAGES": "none"} | ECR_SECRETS

    run_action(tmp_path, "gitleaks", variables=variables)

    assert not {"ECR_READ_ROLE_ARN", "IMAGES"} & names_in(tmp_path / "main-env")
    assert "--images" not in (tmp_path / "main-args").read_text()


def test_the_images_are_an_input_that_is_empty_by_default() -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))

    assert action["inputs"]["images"]["default"] == ""
    assert STEPS[-1]["env"]["IMAGES"] == "${{ inputs.images }}"


# The real program, with a transport that answers the token and keeps what is posted instead of a network.
NO_NETWORK = """
import gzip, os, runpy, sys
from pathlib import Path

program = runpy.run_path(sys.argv[1])
from sender import send


def transport(method, url, headers, body, **_):
    if method == "GET":
        return 200, b'{"value": "token"}'
    Path(__file__).with_name("posted.json").write_bytes(gzip.decompress(body))
    return 202, b""


raise SystemExit(program["main"](sys.argv[2:], send.Runtime(os.environ, transport)))
"""


@pytest.mark.parametrize(
    ("missing", "images", "reason"),
    [
        ("ECR_READ_ROLE_ARN", "ecr-useast2-demo-web-org", "registry_unreadable"),
        ("", "", "tool_error"),
        ("boto3", "ecr-useast2-demo-web-org", "setup_failed"),
        ("FINDINGS_INGEST_URL", "none", None),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "none", None),
    ],
)
def test_a_missing_value_never_stops_the_job(tmp_path: Path, missing: str, images: str, reason: str | None) -> None:
    checkout = tmp_path / "checkout"
    git = ["git", "-c", "user.name=demo", "-c", "user.email=demo@example.invalid", "-C", str(checkout)]
    subprocess.run(["git", "init", "--quiet", str(checkout)], check=True, timeout=30)  # noqa: S603, S607 - fixed words
    subprocess.run([*git, "commit", "--quiet", "--allow-empty", "-m", "demo"], check=True, timeout=30)  # noqa: S603
    (tmp_path / "no_network.py").write_text(NO_NETWORK)
    # The installation fails, so the program runs with this Python; with `-S` it has no package, so no boto3.
    isolated = "-I -S" if missing == "boto3" else "-I"
    python = stub(
        tmp_path / "python",
        'case "$*" in *"-m venv"*) exit 1;;\n'
        f'*sender/main.py*) shift; exec "{sys.executable}" {isolated} "{tmp_path}/no_network.py" "$@";; esac\n'
        f'exec "{sys.executable}" "$@"',
    )
    variables = {name: value for name, value in ECR_SECRETS.items() if name != missing}

    output = run_action(
        tmp_path,
        "ecr",
        variables=variables | {"SETUP_PYTHON": str(python), "IMAGES": images, "REPOSITORY": str(checkout)},
    )

    posted = tmp_path / "posted.json"
    if reason is None:
        assert "The findings report was not sent." in output
        assert not posted.exists()
    else:
        assert f"The ecr scan failed ({reason})." in output
        assert json.loads(posted.read_bytes())["reason"] == reason
    assert "arn:aws" not in output
