"""The page of stage 1: what it says, two writers at once and a write that fails."""

import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from tests.backend.test_process import (
    BUCKET,
    ENVIRON,
    NOW,
    TABLE,
    Cloud,
    checkov,
    cloud,
    credentials,
    event,
    history,
    put,
)

from findings_tracker.adapters import summary_page
from findings_tracker.adapters.history_table import DynamoHistory
from findings_tracker.adapters.report_store import S3ReportStore
from findings_tracker.application.summary import MAX_ATTEMPTS, Summary
from findings_tracker.domain.report import Tool
from services.process.app import App, ProcessingFailedError, build

__all__ = ["cloud", "credentials"]
ROOT = Path(__file__).parents[2]
PRIVATE_NAME = "sample-hidden-name"


class Page:
    """The real page, with `before` run ahead of each write."""

    def __init__(self, cloud: Cloud, before: Callable[[int], None] = lambda call: None) -> None:
        self.real = summary_page.S3SummaryPage(cloud.s3, BUCKET)
        self.before = before
        self.writes = 0

    def write(self, summary: Summary) -> None:
        self.writes += 1
        self.before(self.writes)
        self.real.write(summary)


def app(cloud: Cloud, page: Any = None, names: str = "{}", table: Any = None) -> App:
    environ = ENVIRON | {"PRIVATE_REPOSITORY_NAMES": names}
    stored = DynamoHistory(table or cloud.table, TABLE)
    return build(environ, S3ReportStore(cloud.s3, BUCKET), stored, page, lambda: NOW)


def text(cloud: Cloud) -> str:
    body: bytes = cloud.s3.get_object(Bucket=BUCKET, Key=summary_page.PAGE_KEY)["Body"].read()
    return body.decode()


def test_the_page_lists_every_repository_and_names_the_private_one(
    cloud: Cloud, capsys: pytest.CaptureFixture[str]
) -> None:
    found = app(cloud, names=json.dumps({"1482442696": PRIVATE_NAME}))

    found(event(put(cloud, 1, checkov(range(1)))))

    page = text(cloud)
    assert f"== {PRIVATE_NAME} - With findings" in page
    assert "== nubesegura-aws-cfn-hooks - Not scanned" in page
    assert "Checkov: Finished on 16 Jan 2030" in page
    assert "gitleaks: Not scanned" in page
    assert "[Open] High | Checkov" in page
    assert "No findings\n" not in page
    assert PRIVATE_NAME not in capsys.readouterr().out


@pytest.mark.parametrize("names", ["{}", '{"7": "other"}'])
def test_a_private_repository_without_a_name_shows_its_number(cloud: Cloud, names: str) -> None:
    app(cloud, names=names)(event(put(cloud, 1, checkov(range(1)))))

    assert "== Private repository 1482442696 - With findings" in text(cloud)


@pytest.mark.parametrize("wrong", ["", "not json", "[]", '{"one": "name"}', f'{{"7": ["{PRIVATE_NAME}"]}}'])
def test_wrong_names_stop_the_function_without_showing_them(
    cloud: Cloud, capsys: pytest.CaptureFixture[str], wrong: str
) -> None:
    with pytest.raises(Exception, match=r"^PRIVATE_REPOSITORY_NAMES$"):
        app(cloud, names=wrong)(event())

    assert PRIVATE_NAME not in capsys.readouterr().out


def test_a_text_of_a_report_cannot_fake_a_line(cloud: Cloud) -> None:
    report = checkov(range(1))
    # A line separator and a change of writing direction, which the reception admits.
    report["findings"][0]["check_name"] = "a\u2028== fake\u202e" + "x" * 300

    app(cloud)(event(put(cloud, 1, report)))

    page = text(cloud)
    assert "a?== fake?xxx" in page
    assert "\u2028" not in page and "\u202e" not in page
    assert max(map(len, page.splitlines())) < 500


def test_findings_that_do_not_fit_are_counted(cloud: Cloud, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(summary_page, "MAX_PAGE_BYTES", 2500)

    app(cloud)(event(put(cloud, 1, checkov(range(30)))))

    page = text(cloud)
    assert len(page.encode()) <= 2500
    hidden = 30 - page.count("[Open]")
    assert 0 < hidden < 30
    assert f"NOT SHOWN: {hidden} more findings" in page
    assert "== nubesegura-controls-portal - Not scanned" in page


@pytest.mark.parametrize("when", ["before-the-write", "after-the-write"])
def test_two_reports_at_once_leave_the_newer_page(cloud: Cloud, monkeypatch: pytest.MonkeyPatch, when: str) -> None:
    newer = put(cloud, 2, checkov(range(3)))
    slow = Page(cloud)

    def other(call: int) -> None:
        if call == 1:
            app(cloud)(event(newer))

    if when == "before-the-write":
        # The other one writes first, and this one overwrites it with what it had read.
        slow.before = other
    else:
        write = slow.real.write

        def write_and_be_overtaken(summary: Summary) -> None:
            write(summary)
            other(slow.writes)

        monkeypatch.setattr(slow.real, "write", write_and_be_overtaken)

    app(cloud, slow)(event(put(cloud, 1, checkov(range(1)))))

    assert slow.writes == 2
    assert text(cloud).count("[Open]") == 3


def test_a_page_that_is_always_stale_is_not_silent(cloud: Cloud) -> None:
    runs = iter(range(2, 99))
    busy = Page(cloud, lambda call: app(cloud)(event(put(cloud, next(runs), checkov(range(1))))))

    with pytest.raises(ProcessingFailedError):
        app(cloud, busy)(event(put(cloud, 1, checkov(range(1)))))

    assert busy.writes == MAX_ATTEMPTS


def test_a_page_that_cannot_be_written_keeps_the_history_and_is_written_by_the_retry(
    cloud: Cloud, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(call: int) -> None:
        raise OSError(PRIVATE_NAME)

    key = put(cloud, 1, checkov(range(2)))
    with pytest.raises(ProcessingFailedError):
        app(cloud, Page(cloud, fail))(event(key))
    stored = history(cloud)

    app(cloud)(event(key))

    assert history(cloud) == stored
    assert text(cloud).count("[Open]") == 2
    out = capsys.readouterr().out
    assert "PageNotWrittenError" in out and PRIVATE_NAME not in out


def test_a_half_written_scan_is_shown_as_it_was_before(cloud: Cloud) -> None:
    app(cloud)(event(put(cloud, 1, checkov(range(3)))))

    class Stops:
        calls = 0

        def __getattr__(self, name: str) -> Any:
            return getattr(cloud.table, name)

        def transact_write_items(self, **request: Any) -> Any:
            self.calls += 1
            if self.calls > 1:
                raise cloud.table.exceptions.ProvisionedThroughputExceededException({"Error": {}}, "write")
            return cloud.table.transact_write_items(**request)

    with pytest.raises(ProcessingFailedError):
        app(cloud, table=Stops())(event(put(cloud, 2, checkov(range(3, 63)))))
    app(cloud)(event(put(cloud, 1, checkov(range(1), tool="x") | {"tool": "gitleaks"}, Tool.GITLEAKS)))

    page = text(cloud)
    assert "Checkov: Finished on 16 Jan 2030 - update in progress" in page
    assert page.count("| Checkov |") == 3


def test_the_local_demonstration_runs_and_leaves_its_page(tmp_path: Path) -> None:
    done = subprocess.run(  # noqa: S603 - this interpreter and a script of the repository
        [sys.executable, str(ROOT / "scripts/demo.py")],
        env=os.environ | {"TMPDIR": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )

    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    assert "ALL DATA IS FAKE" in done.stdout
    assert len(list(tmp_path.glob("findings-demo-*/latest.txt"))) == 1
