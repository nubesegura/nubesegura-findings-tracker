"""The composition of the reader. What the schedule sends is not used.

Every failed reading ends the invocation with the same error, so that nothing of AWS or of a report reaches the failure
queue; what happened is in the log, with closed codes only.
"""

import logging
import secrets
from collections.abc import Callable, Mapping
from datetime import UTC, datetime

from findings_tracker.adapters import sechub_reports, sechub_table
from findings_tracker.application.collect_sechub import CollectSechub, Outcome, Result, SechubStore, SourceReports
from findings_tracker.config.logs import configure_logging
from findings_tracker.config.settings import ConfigurationError, required

# Takes what is left of the execution, in milliseconds.
App = Callable[[Callable[[], int]], None]


class ReadingFailedError(Exception):
    """A report or the list was not read. It carries nothing."""


def _fields(outcome: Outcome) -> dict[str, object]:
    return {
        "run": outcome.run_id,
        "result": outcome.result.value,
        "reason": outcome.reason and outcome.reason.value,
        "changes": outcome.changes,
    }


def _app(log: logging.Logger, collect: CollectSechub) -> App:
    def note(outcome: Outcome) -> None:
        level = logging.ERROR if outcome.result is Result.FAILED else logging.INFO
        log.log(level, "reading", extra=_fields(outcome))

    def app(remaining_ms: Callable[[], int]) -> None:
        try:
            failed = collect(remaining_ms, note)
        except Exception as error:
            # Only the type: the message of an error of AWS has ARNs, and another one can quote the report.
            log.error("reading", extra={"result": "not_processed", "error": type(error).__name__})
            failed = True
        if failed:
            # Out of the handler above, so that the runtime has no other error to print with this one.
            raise ReadingFailedError

    return app


def build(
    environ: Mapping[str, str],
    reports: SourceReports | None = None,
    store: SechubStore | None = None,
    clock: Callable[[], datetime] | None = None,
) -> App:
    """Wire the function at cold start. With the source off there is no client and nothing is called."""
    log = configure_logging("sechub")
    if environ.get("SECURITY_HUB_SOURCE") != "on":

        def off(remaining_ms: Callable[[], int]) -> None:
            log.info("reading", extra={"result": "off"})

        return off
    try:
        table = required(environ, "SECHUB_TABLE")
        bucket = required(environ, "SOURCE_BUCKET")
    except ConfigurationError as error:
        variable = error.variable
        log.error("configuration_error", extra={"variable": variable})

        def closed(remaining_ms: Callable[[], int]) -> None:
            raise ConfigurationError(variable)

        return closed
    reports = reports or sechub_reports.S3SechubReports(sechub_reports.create_client(), bucket)
    store = store or sechub_table.DynamoSechub(sechub_table.create_client(), table)
    clock = clock or (lambda: datetime.now(UTC))
    # 128 random bits, for the identifiers of findings and the references of accounts.
    return _app(log, CollectSechub(reports, store, clock, lambda: secrets.token_hex(16)))
