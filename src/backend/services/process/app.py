"""The records of the S3 event and the composition of the function.

A record that fails does not stop the others; then the invocation fails, so that the event is delivered again and ends
in the dead-letter queue. Reports already processed change nothing the second time.
"""

import logging
import secrets
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Protocol
from urllib.parse import unquote_plus

from findings_tracker.adapters import history_table, osv, report_store, summary_page
from findings_tracker.adapters.tools import read_scan
from findings_tracker.application.process import History, Process, Reports, Result
from findings_tracker.application.severity import Answers, Severities, Source
from findings_tracker.application.summary import Overview, Page
from findings_tracker.config.logs import configure_logging
from findings_tracker.config.settings import ConfigurationError, private_names_of, registry_of, required

App = Callable[[object], None]


class Store(History, Answers, Protocol):
    """The history table: the findings and the answers about their severity."""


class ProcessingFailedError(Exception):
    """One report or more were not processed. It carries only how many."""


def _keys(event: object) -> list[str | None]:
    """The object key of each record; `None` for what is not a record of S3."""
    records = event.get("Records") if isinstance(event, dict) else None
    if not isinstance(records, list) or not records:
        return [None]
    keys: list[str | None] = []
    for record in records:
        try:
            keys.append(unquote_plus(record["s3"]["object"]["key"]))
        except KeyError, TypeError, AttributeError:
            keys.append(None)
    return keys


def _fields(result: Result) -> dict[str, object]:
    return {
        # Without the mark of the test sender.
        "repository_id": int(result.stream.repository_key.removeprefix("T")),
        "tool": result.stream.tool.value,
        "run": str(result.order),
        "result": result.outcome.value,
        "reason": result.reason and result.reason.value,
        "changes": result.changes,
        "unanswered": result.unanswered or None,
        "error": ",".join(result.errors) or None,
    }


def _app(log: logging.Logger, process: Process) -> App:
    def app(event: object) -> None:
        failed = 0
        for key in _keys(event):
            try:
                if key is None:
                    raise ValueError
                log.info("report", extra=_fields(process(key)))
            except Exception as error:
                # Only the type: the message of an error can quote the report or a resource.
                failed += 1
                log.error("report", extra={"result": "not_processed", "error": type(error).__name__})
        if failed:
            raise ProcessingFailedError(failed)

    return app


def build(
    environ: Mapping[str, str],
    reports: Reports | None = None,
    history: Store | None = None,
    page: Page | None = None,
    clock: Callable[[], datetime] | None = None,
    source: Source | None = None,
) -> App:
    """Wire the function at cold start. With a wrong configuration every event fails, and so reaches the queue."""
    log = configure_logging("process")
    try:
        bucket = required(environ, "REPORTS_BUCKET")
        table = required(environ, "HISTORY_TABLE")
        registry = registry_of(environ)
        private_names = private_names_of(environ)
    except ConfigurationError as error:
        variable = error.variable
        log.error("configuration_error", extra={"variable": variable})

        def closed(event: object) -> None:
            raise ConfigurationError(variable)

        return closed
    reports = reports or report_store.S3ReportStore(report_store.create_client(), bucket)
    history = history or history_table.DynamoHistory(history_table.create_client(), table)
    page = page or summary_page.S3SummaryPage(report_store.create_client(), bucket)
    clock = clock or (lambda: datetime.now(UTC))
    overview = Overview(registry, history, page, private_names, clock)
    severities = Severities(source or osv.OsvSource(), history, clock, time.monotonic)
    process = Process(
        registry, reports, history, read_scan, lambda: secrets.token_hex(16), severities, overview.publish
    )
    return _app(log, process)
