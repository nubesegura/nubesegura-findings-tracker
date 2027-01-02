"""The gitleaks scan with the real program on disposable repositories, followed through the history rules of the
portal (design 4.6, checks C3 to C5). Every secret is made up when the test runs."""

import base64
import gzip
import hashlib
import json
import os
import secrets
import shutil
import string
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml  # type: ignore[import-untyped]
from sender import gitleaks, send
from sender import main as step_main
from sender.evidence import ScanFailed
from tests.backend.test_history import Stream

from findings_tracker.domain.history import Status
from findings_tracker.domain.identity import GitleaksIdentity
from findings_tracker.domain.report import FailureReason, Tool, parse_report

GITLEAKS = os.environ.get("GITLEAKS_BIN") or shutil.which("gitleaks") or ""
ROOT = Path(__file__).resolve().parents[2]
OPEN, SOLVED = Status.OPEN, Status.SOLVED


def token() -> str:
    return "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


def key() -> str:
    """The first and last lines are the same in every key, as in a real one."""
    kind = "PRIVATE " + "KEY-----"
    body = [base64.b64encode(secrets.token_bytes(48)).decode() for _ in range(5)]
    return "\n".join([f"-----BEGIN {kind}", *body, f"-----END {kind}", ""])


class Repository:
    def __init__(self, root: Path) -> None:
        self.root = root
        root.mkdir()
        self.git("init", "-q", "-b", "main")

    def git(self, *arguments: str) -> str:
        identity = ["-c", "user.name=fake", "-c", "user.email=fake@example.invalid"]
        command = ["git", "-C", str(self.root), *identity, *arguments]
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()  # noqa: S603

    def write(self, name: str, text: str) -> None:
        (self.root / name).parent.mkdir(parents=True, exist_ok=True)
        (self.root / name).write_bytes(text.encode())

    def commit(self, name: str = "", text: str = "", message: str = "change") -> str:
        if name:
            self.write(name, text)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def exclude(self, *found: tuple[str, str, str, int]) -> None:
        self.commit(".gitleaksignore", "".join(f"{c}:{f}:{r}:{n}\n" for c, f, r, n in found))

    def scan(self, **options: Any) -> dict[str, Any]:
        data = gitleaks.scan(GITLEAKS, self.root, **options)
        parse_report(data, Tool.GITLEAKS)
        report: dict[str, Any] = json.loads(data)
        return report

    def failure(self, **options: Any) -> FailureReason:
        with pytest.raises(ScanFailed) as failed:
            self.scan(**options)
        return failed.value.reason


def require_program(program: str) -> None:
    """A machine without the program skips these tests; in CI that would pass a step that was never tried."""
    if not program:
        missing = "needs the gitleaks program: install it or set GITLEAKS_BIN"
        (pytest.fail if os.environ.get("CI") else pytest.skip)(missing)


@pytest.fixture
def repo(tmp_path: Path) -> Repository:
    require_program(GITLEAKS)
    return Repository(tmp_path / "repo")


def states(stream: Stream) -> list[tuple[str, str, Status]]:
    found = stream.findings.values()
    return sorted((f.identity.file, f.identity.first_commit, f.status) for f in found)  # type: ignore[union-attr]


def rows(report: dict[str, Any]) -> list[tuple[str, str, int, int, str]]:
    return sorted((r["scan"], r["file"], r["line"], r["value"], r["commit"]) for r in report["findings"])


def test_a_key_replaced_in_place_opens_and_stays_when_the_first_is_excluded(repo: Repository) -> None:
    stream = Stream()
    one = repo.commit("key.pem", key())
    stream.scan(repo.scan())
    two = repo.commit("key.pem", key())
    report = repo.scan()
    assert rows(report) == [("files", "key.pem", 1, 2, two), ("history", "key.pem", 1, 1, one)]
    stream.scan(report)
    assert states(stream) == sorted([("key.pem", one, OPEN), ("key.pem", two, OPEN)])
    repo.exclude((one, "key.pem", "private-key", 1))
    stream.scan(repo.scan())
    assert states(stream) == sorted([("key.pem", one, SOLVED), ("key.pem", two, OPEN)])


def test_with_the_api_no_exclusion_of_the_repository_hides_a_key(repo: Repository) -> None:
    first = repo.commit("app.txt", f"key = {key()}  # gitleaks:allow\n")
    repo.exclude((first, "app.txt", "generic-api-key", 1))
    report = repo.scan(exclude=False)
    assert report["exclusions"] == [] and {row["file"] for row in report["findings"]} == {"app.txt"}


def test_a_key_only_of_the_files_closes_only_with_its_exclusion(repo: Repository) -> None:
    stream = Stream()
    repo.commit("README.md", "sample\n")
    one = repo.commit("key.pem", key())
    two = repo.commit("key.pem", key())
    stream.scan(repo.scan())
    # Excluded but still in the file: it closes and does not open again.
    repo.exclude((two, "key.pem", "private-key", 1))
    stream.scan(repo.scan())
    stream.scan(repo.scan())
    assert states(stream) == sorted([("key.pem", one, OPEN), ("key.pem", two, SOLVED)])
    three = repo.commit("key.pem", key())
    stream.scan(repo.scan())
    (repo.root / "key.pem").unlink()
    repo.commit()
    stream.scan(repo.scan())
    assert ("key.pem", three, OPEN) in states(stream)
    repo.exclude((two, "key.pem", "private-key", 1), (three, "key.pem", "private-key", 1))
    stream.scan(repo.scan())
    assert ("key.pem", three, SOLVED) in states(stream)


def test_a_key_that_the_history_sees_later_does_not_open_twice(repo: Repository) -> None:
    stream = Stream()
    repo.commit("key.pem", key())
    replaced = key()
    two = repo.commit("key.pem", replaced)
    stream.scan(repo.scan())
    (repo.root / "key.pem").unlink()
    repo.commit()
    repo.commit("key.pem", replaced)
    stream.scan(repo.scan())
    assert len(stream.findings) == 2 and all(f.is_open for f in stream.findings.values())
    assert stream.one(first_commit=two).identity.files_only is False  # type: ignore[union-attr]


def test_secrets_of_one_file_are_apart_and_a_moved_one_is_the_same(repo: Repository) -> None:
    stream = Stream()
    first, second = token(), token()
    one = repo.commit("a.txt", f"{first}\n{second}\n")
    stream.scan(repo.scan())
    moved = repo.commit("a.txt", f"x\ny\n{second}\nz\n  other = {first}\n")
    report = repo.scan()
    assert len({row["value"] for row in report["findings"]}) == 2
    stream.scan(report)
    assert states(stream) == [("a.txt", one, OPEN)] * 2
    # One leaves and another enters in the same push.
    two = repo.commit("a.txt", f"{token()}\n{second}\n")
    repo.exclude((one, "a.txt", "github-pat", 1))
    stream.scan(repo.scan())
    # The history also has the line where it moved to: each line of the history needs its own exclusion.
    assert states(stream) == sorted([("a.txt", one, OPEN)] * 2 + [("a.txt", two, OPEN)])
    repo.exclude((one, "a.txt", "github-pat", 1), (moved, "a.txt", "github-pat", 5))
    stream.scan(repo.scan())
    assert states(stream) == sorted([("a.txt", one, OPEN), ("a.txt", one, SOLVED), ("a.txt", two, OPEN)])


def test_two_keys_of_one_file_are_two_and_one_that_leaves_does_not_hide_one_that_enters(repo: Repository) -> None:
    stream = Stream()
    first, second = key(), key()
    one = repo.commit("k.pem", first + second)
    stream.scan(repo.scan())
    assert states(stream) == [("k.pem", one, OPEN)] * 2
    two = repo.commit("k.pem", key() + second)
    repo.exclude((one, "k.pem", "private-key", 1))
    stream.scan(repo.scan())
    assert states(stream) == sorted([("k.pem", one, OPEN), ("k.pem", one, SOLVED), ("k.pem", two, OPEN)])


def test_a_renamed_file_keeps_its_finding(repo: Repository) -> None:
    stream = Stream()
    one = repo.commit("old name é.txt", f"value: {token()}\n")
    stream.scan(repo.scan())
    repo.git("mv", "old name é.txt", "new name é.txt")
    repo.commit()
    report = repo.scan()
    assert [(row["scan"], row["file"]) for row in report["findings"]] == [
        ("history", "old name é.txt"),
        ("files", "new name é.txt"),
    ]
    stream.scan(report)
    assert states(stream) == [("old name é.txt", one, OPEN)]


def test_a_renamed_key_only_of_the_files_shows_again_and_the_first_one_stays(repo: Repository) -> None:
    stream = Stream()
    repo.commit("key.pem", key())
    two = repo.commit("key.pem", key())
    stream.scan(repo.scan())
    repo.git("mv", "key.pem", "moved.pem")
    moved = repo.commit()
    stream.scan(repo.scan())
    assert {("key.pem", two, OPEN), ("moved.pem", moved, OPEN)} <= set(states(stream))


def test_a_secret_that_only_a_merge_brings_is_seen_in_the_files(repo: Repository) -> None:
    repo.commit("a.txt", "a\n")
    repo.git("checkout", "-q", "-b", "side")
    repo.commit("side.txt", "side\n")
    repo.git("checkout", "-q", "main")
    repo.commit("main.txt", "main\n")
    repo.git("merge", "-q", "--no-commit", "side")
    merge = repo.commit("merged.txt", f"{token()}\n")
    report = repo.scan()
    assert rows(report) == [("files", "merged.txt", 1, 1, merge)]
    stream = Stream()
    stream.scan(report)
    (repo.root / "merged.txt").unlink()
    repo.commit()
    stream.scan(repo.scan())
    assert states(stream) == [("merged.txt", merge, OPEN)]


def test_an_encoded_value_is_one_value_in_both_scans(repo: Repository) -> None:
    def encoded() -> str:
        return base64.b64encode(f"token={token()}".encode()).decode()

    old = encoded()
    one = repo.commit("a.yaml", f"a: 1\nv: {old}\n")
    repo.commit("a.yaml", f"b: 2\na: 1\nw: x\nv: {old}\n")
    assert [(row["scan"], row["value"]) for row in repo.scan()["findings"]] == [("history", 1), ("files", 1)]
    two = repo.commit("a.yaml", f"v: {encoded()}\n")
    assert rows(repo.scan()) == [
        ("files", "a.yaml", 1, 2, two),
        ("history", "a.yaml", 1, 2, two),
        ("history", "a.yaml", 2, 1, one),
    ]


def test_a_value_that_only_the_decoding_finds_is_one_value_in_every_scan(repo: Repository) -> None:
    def encoded(label: str) -> str:
        digest = base64.b64encode(hashlib.sha256(label.encode()).digest()).decode()
        value = "".join(filter(str.isalnum, digest))
        return base64.b64encode(f"password={value}".encode()).decode()

    # The key is inside the encoded text, so no row has an end column inside the line of the value.
    first, second = encoded("first"), encoded("second")
    one = repo.commit("a.yaml", f"v: {first}\n")
    assert rows(repo.scan()) == [("files", "a.yaml", 1, 1, one), ("history", "a.yaml", 1, 1, one)]
    repo.commit("a.yaml", f"v: {first}\nnext: 1\n")
    assert rows(repo.scan()) == [("files", "a.yaml", 1, 1, one), ("history", "a.yaml", 1, 1, one)]
    two = repo.commit("a.yaml", f"v: {first}\nw: {second}\n")
    assert rows(repo.scan()) == [
        ("files", "a.yaml", 1, 1, one),
        ("files", "a.yaml", 2, 2, two),
        ("history", "a.yaml", 1, 1, one),
        ("history", "a.yaml", 2, 2, two),
    ]


def test_a_large_file_gives_one_value_for_each_secret(repo: Repository) -> None:
    # gitleaks reads a file in pieces of 100 kB that end at a blank line: the columns start again in each one.
    filler = ("x" * 99 + "\n") * 999 + "\n"
    values = [token(), token(), token()]
    text = f"{filler}{values[0]}\n  {values[1]}\n{filler}{filler}{values[2]}\n"
    repo.commit("big.txt", "start\n")
    repo.commit("big.txt", text)
    report = repo.scan()
    assert sorted((row["scan"], row["line"], row["value"]) for row in report["findings"]) == sorted(
        (scan, text.split("\n").index(line) + 1, number)
        for scan in ("history", "files")
        for number, line in enumerate((values[0], f"  {values[1]}", values[2]), 1)
    )


def test_windows_line_ends_and_attributes_of_the_repository_change_nothing(repo: Repository) -> None:
    repo.commit(".gitattributes", "* -diff\n")
    repo.commit("key.pem", key().replace("\n", "\r\n"))
    (repo.root / "key.pem").chmod(0)
    # The content comes from git, not from the checkout.
    assert [(row["scan"], row["value"]) for row in repo.scan()["findings"]] == [("history", 1), ("files", 1)]


def test_a_history_that_is_not_complete_fails_the_scan(repo: Repository, tmp_path: Path) -> None:
    assert repo.failure() == FailureReason.SETUP_FAILED  # No commit: an unknown reference.
    repo.commit()
    assert repo.failure() == FailureReason.EMPTY_SCOPE  # No commit with content and no file.
    repo.commit("a.txt", "a\n")
    repo.commit("a.txt", "b\n")
    shallow = tmp_path / "shallow"
    repo.git("clone", "-q", "--depth", "1", f"file://{repo.root}", str(shallow))
    with pytest.raises(ScanFailed) as failed:
        gitleaks.scan(GITLEAKS, shallow)
    assert failed.value.reason == FailureReason.SETUP_FAILED
    with pytest.raises(ScanFailed) as missing:
        gitleaks.scan("no-such-program", repo.root)
    assert missing.value.reason == FailureReason.SETUP_FAILED


def _at(subcommand: str, change: Callable[[Path], None]) -> Callable[..., Any]:
    """Runs everything for real, after `change` when the command is that scan."""

    def run(command: list[str], **options: Any) -> Any:
        if command[1] == subcommand:
            change(options["cwd"])
        return subprocess.run(command, **options)  # noqa: S603

    return run


@pytest.mark.parametrize("subcommand", ["git", "dir"])
def test_a_scan_that_times_out_or_skips_a_file_fails(repo: Repository, subcommand: str) -> None:
    repo.commit("a.txt", "a\n")

    def late(_: Path) -> None:
        raise subprocess.TimeoutExpired("gitleaks", 1)

    assert repo.failure(run=_at(subcommand, late)) == FailureReason.TIMEOUT
    if subcommand == "dir":
        assert repo.failure(run=_at("dir", lambda cwd: (cwd / "a.txt").chmod(0))) == FailureReason.TOOL_ERROR


def test_nothing_of_a_value_or_of_a_commit_leaves(
    repo: Repository, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    leaked, in_message, private = token(), token(), key()
    text = f"# internal-comment\npassword_of_service = {leaked}\n"
    repo.commit("a.txt", text, message=f"add {in_message}")
    repo.commit("key.pem", private)
    repo.commit(".gitleaksignore", f"# reason-of-the-exclusion {leaked}\n")
    posted: list[bytes] = []

    def transport(method: str, url: str, headers: object, body: bytes | None) -> tuple[int, bytes]:
        if method == "GET":
            return 200, b'{"value": "fake-token"}'
        posted.append(gzip.decompress(body or b""))
        return 202, b""

    environ = {send.URL_VARIABLE: "https://reception.example/reports", send.TOKEN_URL_VARIABLE: "https://t.example/i"}
    runtime = send.Runtime(environ | {send.TOKEN_REQUEST_VARIABLE: "fake-request"}, transport)
    argv = ["gitleaks", "--repository", str(repo.root), "--gitleaks", GITLEAKS]
    assert step_main.main(argv, runtime) == 0
    assert json.loads(posted[-1])["result"] == "ok"
    # A file with the name of a value: nothing is sent but the failure.
    repo.commit(f"{leaked}.txt", f"{leaked}\n")
    assert step_main.main(argv, runtime) == 0
    assert json.loads(posted[-1])["reason"] == "tool_error"
    output = "".join(capfd.readouterr())
    hidden = [leaked, in_message, *private.split("\n")[1:-2], "internal-comment", "reason-of-the", "fake@example"]
    assert not [value for value in hidden if value in output or any(value.encode() in data for data in posted)]
    assert list(scratch.iterdir()) == []


@pytest.mark.parametrize(("ci", "outcome"), [("true", pytest.fail.Exception), ("", pytest.skip.Exception)])
def test_a_missing_program_fails_in_ci(monkeypatch: pytest.MonkeyPatch, ci: str, outcome: type[BaseException]) -> None:
    monkeypatch.setenv("CI", ci)
    # Both are caught, so that a skip where a failure is due does not skip this test too.
    with pytest.raises((pytest.fail.Exception, pytest.skip.Exception)) as raised:
        require_program("")
    assert raised.type is outcome


def test_ci_installs_the_pinned_program_before_the_tests() -> None:
    steps = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]["python"]["steps"]
    runs = [step.get("run", "") for step in steps]
    [install] = [number for number, run in enumerate(runs) if "fetch_tool" in run and "GITLEAKS_BIN" in run]
    assert install < runs.index("bash scripts/ci_local.sh test")


def test_the_configuration_of_the_repository_changes_nothing(
    repo: Repository, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    allow_all = '[extend]\nuseDefault = true\n[allowlist]\npaths = ["a.txt"]\n'
    other = tmp_path / "other.toml"
    other.write_text(allow_all)
    monkeypatch.setenv("GITLEAKS_CONFIG", str(other))
    monkeypatch.setenv("GITLEAKS_CONFIG_TOML", allow_all)
    repo.commit("a.txt", f"{token()}\n")
    for config in (allow_all, 'title = "no rules"\n'):
        repo.commit(".gitleaks.toml", config)
        assert [(row["scan"], row["file"]) for row in repo.scan()["findings"]] == [
            ("history", "a.txt"),
            ("files", "a.txt"),
        ]


def test_rows_of_a_file_name_and_repeated_rows_do_not_stop_the_scan(repo: Repository) -> None:
    password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))
    encoded = base64.b64encode(password.encode()).decode()
    manifest = f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: x\ndata:\n  password: {encoded}\n"
    (repo.root / "certificate-of-the-service.p12").write_bytes(b"\0" + secrets.token_bytes(200))
    repo.write("b.pfx", "text\n")
    one = repo.commit("s.yaml", manifest)
    report = repo.scan()
    assert password not in json.dumps(report) and encoded not in json.dumps(report)
    found = [(row["rule_id"], row["file"], row["scan"], row["line"]) for row in report["findings"]]
    assert sorted(found) == [
        ("generic-api-key", "s.yaml", "files", 6),
        ("generic-api-key", "s.yaml", "history", 6),
        ("kubernetes-secret-yaml", "s.yaml", "files", 2),
        ("kubernetes-secret-yaml", "s.yaml", "history", 2),
        ("pkcs12-file", "b.pfx", "files", 0),
        ("pkcs12-file", "b.pfx", "history", 0),
        ("pkcs12-file", "certificate-of-the-service.p12", "files", 0),
    ]
    stream = Stream()
    stream.scan(report)
    assert len(stream.findings) == 4
    # A binary file is only in the files: without it, it stays open until its exclusion.
    (repo.root / "certificate-of-the-service.p12").unlink()
    repo.commit()
    stream.scan(repo.scan())
    assert all(finding.is_open for finding in stream.findings.values())
    repo.exclude((one, "certificate-of-the-service.p12", "pkcs12-file", 0))
    stream.scan(repo.scan())
    closed = [f.identity for f in stream.findings.values() if not f.is_open]
    assert [each.file for each in closed if isinstance(each, GitleaksIdentity)] == ["certificate-of-the-service.p12"]


def test_a_value_with_other_letters_in_the_name_of_a_file_is_not_sent(repo: Repository) -> None:
    value = "Zm9" + "ñandú" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24))
    repo.commit("nuget.config", f'<add key="Password" value="{value}" />\n')
    assert {row["rule_id"] for row in repo.scan()["findings"]} == {"nuget-config-password"}
    repo.commit(f"{value}/nuget.config", f'<add key="Password" value="{value}" />\n')
    assert repo.failure() == FailureReason.TOOL_ERROR


@pytest.mark.parametrize("name", ["cert.p12", "cert.pfx"])
def test_another_certificate_in_the_path_of_an_excluded_one_opens(repo: Repository, name: str) -> None:
    def certificate() -> str:
        # A `.p12` is binary, so only the scan of the files sees it; a `.pfx` of text is also in the history.
        return ("\0" if name.endswith(".p12") else "") + secrets.token_hex(64) + "\n"

    def open_ones() -> list[str]:
        return [f.identity.first_commit for f in stream.findings.values() if f.is_open]  # type: ignore[union-attr]

    repo.commit("README.md", "sample\n")
    stream = Stream()
    old, new = certificate(), certificate()
    one = repo.commit(name, old)
    stream.scan(repo.scan())
    repo.exclude((one, name, "pkcs12-file", 0))
    stream.scan(repo.scan())
    assert open_ones() == []
    # Deleted, and the same one added again: it stays excluded.
    (repo.root / name).unlink()
    repo.commit()
    stream.scan(repo.scan())
    repo.commit(name, old)
    if name.endswith(".p12"):
        assert repo.scan()["findings"] == []
    stream.scan(repo.scan())
    # A `.pfx` of text is in the history as a new row for each commit that adds it.
    assert len(open_ones()) == (0 if name.endswith(".p12") else 1)
    three = repo.commit(name, new)
    report = repo.scan()
    assert [row["commit"] for row in report["findings"] if row["scan"] == "files"] == [three]
    stream.scan(report)
    assert three in open_ones()
    # Neither the content nor a hash of it goes out.
    sent = json.dumps(report)
    for content in (old, new):
        hashes = [hashlib.new(kind, content.encode()).hexdigest() for kind in ("sha1", "sha256", "md5")]
        blob = hashlib.sha1(f"blob {len(content)}\0{content}".encode()).hexdigest()  # noqa: S324 - the id of git
        assert not [text for text in (content.strip("\0\n"), blob, *hashes) if text in sent]


def test_a_certificate_that_cannot_be_read_fails_the_scan(repo: Repository) -> None:
    repo.commit("README.md", "sample\n")
    repo.commit("cert.p12", "\0" + secrets.token_hex(64))

    def unreadable(command: list[str], **options: Any) -> Any:
        if "blob" in command:
            return subprocess.CompletedProcess(command, 128, b"", b"")
        return subprocess.run(command, **options)  # noqa: S603

    assert repo.failure(run=unreadable) == FailureReason.VALUE_UNREADABLE
