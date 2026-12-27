"""The composition of the function of `GET /api/findings`, `/api/findings/{id}` and `/api/scans`."""

import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime

from findings_tracker.adapters import findings_reader, identity_store, state_reader
from findings_tracker.adapters.http_api import (
    App,
    Response,
    finding_body,
    finding_path,
    findings_body,
    findings_query,
    refusal,
    scans_body,
    scans_query,
    serve,
)
from findings_tracker.application.authorize import Authorizer, Directory
from findings_tracker.application.read_findings import Findings, ReadFindings
from findings_tracker.application.read_report import NotFoundError
from findings_tracker.config.logs import configure_logging
from findings_tracker.config.settings import ConfigurationError, private_names_of, registry_of, required

# The route of the access record, by the route of the API.
ROUTES = {"GET /api/findings": "findings", "GET /api/findings/{id}": "finding", "GET /api/scans": "scans"}


def build(
    environ: Mapping[str, str],
    directory: Directory | None = None,
    findings: Findings | None = None,
    clock: Callable[[], datetime] | None = None,
) -> App:
    """Wire the function at cold start; with a wrong configuration it answers 503 and nothing else."""
    log = configure_logging("findings")
    try:
        store_id = required(environ, "IDENTITY_STORE_ID")
        group_id = required(environ, "SECOPS_GROUP_ID")
        client_id = required(environ, "CLIENT_ID")
        table = required(environ, "HISTORY_TABLE")
        registry = registry_of(environ)
        private_names = private_names_of(environ)
    except ConfigurationError as error:
        log.error("configuration_error", extra={"variable": error.variable})

        def closed(event: object) -> Response:
            return refusal(503, event)

        return closed
    directory = directory or identity_store.IdentityStoreDirectory(identity_store.create_client(), store_id)
    findings = findings or findings_reader.FindingsReader(state_reader.create_client(), table)
    read = ReadFindings(registry, findings, private_names, clock or (lambda: datetime.now(UTC)))
    # Wall clock: a monotonic one may stand still while the execution environment is frozen.
    authorizer = Authorizer(directory, group_id, time.time)

    def answer(route: str, event: object) -> Mapping[str, object]:
        match route:
            case "findings":
                return findings_body(read.page(*findings_query(event)))
            case "finding":
                return finding_body(read.detail(finding_path(event)))
            case "scans":
                return scans_body(read.scans(*scans_query(event)))
        raise NotFoundError

    def app(event: object) -> Response:
        key = event.get("routeKey") if isinstance(event, dict) else None
        route = ROUTES.get(str(key), "unknown")
        return serve(
            event,
            route=route,
            client_id=client_id,
            authorizer=authorizer,
            produce=lambda: answer(route, event),
            log=log,
        )

    return app
