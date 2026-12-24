"""The sending client: each answer of the reception, the attempts, the limits and the token that never shows."""

import gzip
import json
import secrets
import subprocess
import sys
import threading
from collections.abc import Iterator, Mapping
from functools import partial
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

import pytest
from sender import send

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "samples" / "checkov" / "appeared.json"
NOT_SENT = "::warning::The checkov report was not sent.\n"


class Portal:
    """Stub of the token service of GitHub and of the reception, with a clock that only moves when it sleeps."""

    def __init__(self, *answers: int | Exception, token_answers: tuple[int, ...] = ()) -> None:
        self.answers = list(answers)
        self.token_answers = list(token_answers)
        self.tokens: list[str] = []
        self.audiences: list[str] = []
        self.posts: list[tuple[float, str, Mapping[str, str], bytes]] = []
        self.now = 100.0
        self.request_token = secrets.token_hex(16)

    def transport(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> tuple[int, bytes]:
        if method == "GET":
            assert headers == {"Authorization": f"Bearer {self.request_token}"}
            self.audiences.append(url.split("&audience=")[1])
            status = self.token_answers.pop(0) if self.token_answers else 200
            self.tokens.append(secrets.token_hex(32))
            return status, json.dumps({"value": self.tokens[-1]}).encode()
        assert body is not None
        self.posts.append((self.now - 100.0, url, headers, body))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer, b""

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def runtime(self, **environ: str) -> send.Runtime:
        defaults = {
            send.URL_VARIABLE: "https://reception.example/reports",
            send.TOKEN_URL_VARIABLE: "https://token.example/id?api-version=2",
            send.TOKEN_REQUEST_VARIABLE: self.request_token,
        }
        return send.Runtime(defaults | environ, self.transport, lambda: self.now, self.sleep)


def run(portal: Portal, capsys: pytest.CaptureFixture[str], *argv: str, **environ: str) -> tuple[int, str]:
    code = send.main([*argv] or ["checkov", str(SAMPLE)], portal.runtime(**environ))
    output = "".join(capsys.readouterr())
    for secret in [portal.request_token, *portal.tokens]:
        assert secret not in output
    return code, output


def test_a_report_is_posted_in_gzip_with_a_token_of_the_audience(capsys: pytest.CaptureFixture[str]) -> None:
    portal = Portal(202)
    assert run(portal, capsys) == (0, "The checkov report was received.\n")
    _, url, headers, body = portal.posts[0]
    assert url == "https://reception.example/reports?tool=checkov"
    assert headers["Authorization"] == f"Bearer {portal.tokens[0]}"
    assert headers["Content-Type"] == "application/gzip"
    assert "Content-Encoding" not in headers
    assert gzip.decompress(body) == SAMPLE.read_bytes()
    assert portal.audiences == ["nubesegura-findings-tracker"]


@pytest.mark.parametrize("status", [401, 403, 422, 302, 413])
def test_a_refusal_is_not_repeated(status: int, capsys: pytest.CaptureFixture[str]) -> None:
    portal = Portal(status)
    assert run(portal, capsys) == (0, NOT_SENT)
    assert len(portal.posts) == 1


@pytest.mark.parametrize("answer", [429, 500, 503, ConnectionResetError(), TimeoutError()])
def test_attempts_at_0_1_and_4_minutes_with_a_new_token(
    answer: int | Exception, capsys: pytest.CaptureFixture[str]
) -> None:
    portal = Portal(answer, answer, answer)
    assert run(portal, capsys) == (0, NOT_SENT)
    assert [at for at, *_ in portal.posts] == [0, 60, 240]
    assert [headers["Authorization"] for _, _, headers, _ in portal.posts] == [f"Bearer {t}" for t in portal.tokens]
    assert len(set(portal.tokens)) == 3


def test_already_received_warns_only_if_nothing_had_been_posted(capsys: pytest.CaptureFixture[str]) -> None:
    warning = "::warning::The checkov report of this run had already been received before it was sent.\n"
    assert run(Portal(200), capsys) == (0, warning)
    assert run(Portal(200, token_answers=(503,)), capsys) == (0, warning)
    assert run(Portal(500, 200), capsys) == (0, "The checkov report was received.\n")
    # A 429 refused the first request, so what is stored is not it; after a 503 nobody knows.
    assert run(Portal(429, 200), capsys) == (0, warning)
    unknown = "::warning::The checkov report of this run had already been received; it may not be this one.\n"
    assert run(Portal(503, 200), capsys) == (0, unknown)


@pytest.mark.parametrize(
    "environ",
    [
        {send.URL_VARIABLE: ""},
        {send.URL_VARIABLE: "http://reception.example/reports"},
        {send.URL_VARIABLE: "https://user@reception.example/reports"},
        {send.URL_VARIABLE: "https://reception.example/reports?tool=gitleaks"},
    ],
)
def test_only_a_plain_https_address_gets_a_report(environ: dict[str, str], capsys: pytest.CaptureFixture[str]) -> None:
    portal = Portal()
    assert run(portal, capsys, **environ) == (0, "::warning::The findings report was not sent.\n")
    assert not portal.tokens


@pytest.mark.parametrize(
    "portal",
    [Portal(token_answers=(403,)), Portal(RuntimeError("a programming error with detail"))],
    ids=["no-token", "programming-error"],
)
def test_any_error_is_one_warning_without_detail(portal: Portal, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(portal, capsys) == (0, "::warning::The findings report was not sent.\n")


def sent_report(tmp_path: Path, data: bytes, capsys: pytest.CaptureFixture[str]) -> dict[str, object]:
    path = tmp_path / "report.json"
    path.write_bytes(data)
    portal = Portal(202)
    run(portal, capsys, "checkov", str(path))
    sent: dict[str, object] = json.loads(gzip.decompress(portal.posts[0][3]))
    return sent


def test_a_report_over_a_limit_or_out_of_the_contract_becomes_a_failed_mark(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    over_open_limit = SAMPLE.read_bytes() + b" " * (20 * 1024 * 1024)
    assert sent_report(tmp_path, over_open_limit, capsys)["reason"] == "too_large"

    report = json.loads(SAMPLE.read_bytes())
    report["findings"][0]["Secret"] = "not-in-the-contract"  # noqa: S105
    mark = sent_report(tmp_path, json.dumps(report).encode(), capsys)
    assert mark == {"schema_version": 1, "tool": "checkov", "result": "failed", "reason": "tool_error"}

    monkeypatch.setattr(send, "MAX_COMPRESSED_BYTES", 100)
    assert sent_report(tmp_path, SAMPLE.read_bytes(), capsys)["reason"] == "too_large"


@pytest.mark.parametrize(
    ("answers", "output"),
    [((202,), None), ((500, 200), None), ((403,), NOT_SENT)],
    ids=["received", "received-on-retry", "refused"],
)
def test_a_report_replaced_by_a_failed_mark_leaves_one_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], answers: tuple[int, ...], output: str | None
) -> None:
    path = tmp_path / "report.json"
    path.write_text('{"tool": "checkov", "Secret": "not-in-the-contract"}')
    warning = "::warning::The checkov report was not accepted (tool_error); the scan was recorded as failed.\n"

    assert run(Portal(*answers), capsys, "checkov", str(path)) == (0, output or warning)


def test_the_negative_check_passes_only_when_every_request_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    argv = ("--expect-rejected", "checkov", str(SAMPLE))
    portal = Portal(401, 401, 403)
    assert run(portal, capsys, *argv)[0] == 0
    assert "Authorization" not in portal.posts[0][2]
    assert portal.audiences == ["nubesegura-findings-tracker-other", "nubesegura-findings-tracker"]

    code, output = run(Portal(401, 401, 202), capsys, *argv)
    assert code == 1
    assert "Expected 403 and got 202" in output

    fork = Portal(401)
    assert run(fork, capsys, *argv, **{send.TOKEN_URL_VARIABLE: ""})[0] == 0
    assert not fork.tokens
    assert run(Portal(), capsys, *argv, **{send.URL_VARIABLE: ""})[0] == 1


class Handler(BaseHTTPRequestHandler):
    paths: ClassVar[list[str]] = []
    release = threading.Event()

    def do_POST(self) -> None:
        self.paths.append(self.path)
        self.rfile.read(int(self.headers["Content-Length"]))
        if self.path.startswith("/slow"):
            self.release.wait(5)
            return
        self.send_response(307)
        self.send_header("Location", "/elsewhere")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def server() -> Iterator[str]:
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as running:
        threading.Thread(target=running.serve_forever, daemon=True).start()
        yield f"https://127.0.0.1:{running.server_port}"
        Handler.release.set()
        running.shutdown()


def test_the_transport_follows_no_redirect_and_limits_each_request(server: str) -> None:
    plain = partial(send.https_request, connect=HTTPConnection)
    assert plain("POST", f"{server}/reports?tool=checkov", {}, b"x")[0] == 307
    assert Handler.paths == ["/reports?tool=checkov"]
    with pytest.raises(TimeoutError):
        plain("POST", f"{server}/slow", {}, b"x", seconds=0.2)
    with pytest.raises(ValueError, match="https"):
        send.https_request("POST", "http://127.0.0.1/reports", {}, b"x")


def test_the_script_runs_isolated_from_any_folder_and_never_fails(tmp_path: Path) -> None:
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-I", str(ROOT / "sender" / "send.py"), "checkov", str(SAMPLE)],
        cwd=tmp_path,
        env={},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert (done.returncode, done.stdout, done.stderr) == (0, "::warning::The findings report was not sent.\n", "")
