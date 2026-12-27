"""The composition of the function of `GET /api/scans/{repository_id}/{tool}/{order}/report`."""

import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime

from findings_tracker.adapters import findings_reader, identity_store, report_store, state_reader
from findings_tracker.adapters.http_api import App, Download, Response, refusal, report_path, serve
from findings_tracker.application.authorize import Authorizer, Directory
from findings_tracker.application.process import Reports
from findings_tracker.application.read_report import ReadReport, ScanRecords
from findings_tracker.config.logs import configure_logging
from findings_tracker.config.settings import ConfigurationError, registry_of, required

ROUTE = "report"


def build(
    environ: Mapping[str, str],
    directory: Directory | None = None,
    scans: ScanRecords | None = None,
    reports: Reports | None = None,
    clock: Callable[[], datetime] | None = None,
) -> App:
    """Wire the function at cold start; with a wrong configuration it answers 503 and nothing else."""
    log = configure_logging(ROUTE)
    try:
        store_id = required(environ, "IDENTITY_STORE_ID")
        group_id = required(environ, "SECOPS_GROUP_ID")
        client_id = required(environ, "CLIENT_ID")
        table = required(environ, "HISTORY_TABLE")
        bucket = required(environ, "REPORTS_BUCKET")
        registry = registry_of(environ)
    except ConfigurationError as error:
        log.error("configuration_error", extra={"variable": error.variable})

        def closed(event: object) -> Response:
            return refusal(503, event)

        return closed
    directory = directory or identity_store.IdentityStoreDirectory(identity_store.create_client(), store_id)
    scans = scans or findings_reader.FindingsReader(state_reader.create_client(), table)
    reports = reports or report_store.S3ReportStore(report_store.create_client(), bucket)
    read = ReadReport(registry, scans, reports, clock or (lambda: datetime.now(UTC)))
    # Wall clock: a monotonic one may stand still while the execution environment is frozen.
    authorizer = Authorizer(directory, group_id, time.time)

    def download(event: object, about: dict[str, object]) -> Download:
        repository_id, tool, order = report_path(event)
        # Which scan was asked for, also when it cannot be given (6.3).
        about.update(repository_id=repository_id, tool=tool.value, run=str(order))
        return Download(read(repository_id, tool, order), f"{repository_id}-{tool}-{order}.json")

    def app(event: object) -> Response:
        about: dict[str, object] = {}
        return serve(
            event,
            route=ROUTE,
            client_id=client_id,
            authorizer=authorizer,
            produce=lambda: download(event, about),
            log=log,
            about=about,
        )

    return app
