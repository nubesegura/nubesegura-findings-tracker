"""The composition of the function of `GET /api/state`."""

from collections.abc import Callable, Mapping
from datetime import UTC, datetime

from findings_tracker.adapters import exceptions_table, identity_store, state_reader
from findings_tracker.adapters.http_api import App, Response, refusal, serve, state_body
from findings_tracker.application.authorize import Authorizer, Directory
from findings_tracker.application.read_findings import Exceptions
from findings_tracker.application.read_state import ReadState, States
from findings_tracker.config.logs import configure_logging
from findings_tracker.config.settings import ConfigurationError, private_names_of, registry_of, required

ROUTE = "state"


def build(
    environ: Mapping[str, str],
    directory: Directory | None = None,
    states: States | None = None,
    clock: Callable[[], datetime] | None = None,
    exceptions: Exceptions | None = None,
) -> App:
    """Wire the function at cold start; with a wrong configuration it answers 503 and nothing else."""
    log = configure_logging(ROUTE)
    try:
        store_id = required(environ, "IDENTITY_STORE_ID")
        group_id = required(environ, "SECOPS_GROUP_ID")
        client_id = required(environ, "CLIENT_ID")
        table = required(environ, "HISTORY_TABLE")
        exceptions_name = required(environ, "EXCEPTIONS_TABLE")
        registry = registry_of(environ)
        private_names = private_names_of(environ)
    except ConfigurationError as error:
        log.error("configuration_error", extra={"variable": error.variable})

        def closed(event: object) -> Response:
            return refusal(503, event)

        return closed
    directory = directory or identity_store.IdentityStoreDirectory(identity_store.create_client(), store_id)
    states = states or state_reader.StateReader(state_reader.create_client(), table)
    exceptions = exceptions or exceptions_table.ExceptionsTable(state_reader.create_client(), exceptions_name)
    read = ReadState(registry, states, exceptions, private_names, clock or (lambda: datetime.now(UTC)))
    authorizer = Authorizer(directory, group_id)

    def app(event: object) -> Response:
        return serve(
            event,
            route=ROUTE,
            client_id=client_id,
            authorizer=authorizer,
            produce=lambda: state_body(read()),
            log=log,
        )

    return app
