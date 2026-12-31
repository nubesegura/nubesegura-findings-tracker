"""The composition of the function of the `POST` routes of `/api/exceptions` and `/api/marks`."""

import secrets
from collections.abc import Callable, Mapping
from datetime import UTC, datetime

from findings_tracker.adapters import (
    change_notice,
    exceptions_audit,
    exceptions_table,
    findings_reader,
    hooks_table,
    identity_store,
    state_reader,
)
from findings_tracker.adapters.http_api import Caller, Response, refusal
from findings_tracker.adapters.write_api import record_path, reference_of, reviewed_body, serve_write, written_body
from findings_tracker.application.authorize import Authorizer, Directory
from findings_tracker.application.manage_exceptions import (
    Actor,
    AuditWriter,
    ManageExceptions,
    Notice,
    Store,
)
from findings_tracker.application.manage_hooks import HookStore, ManageHooks
from findings_tracker.application.read_findings import Findings, ReadFindings
from findings_tracker.application.read_report import NotFoundError
from findings_tracker.config.logs import configure_logging
from findings_tracker.config.settings import (
    ConfigurationError,
    hook_controls_of,
    hooks_table_of,
    private_names_of,
    registry_of,
    required,
)
from findings_tracker.domain.hook_exceptions import ID_PREFIX, HookType

# The route of the access record, by the route of the API.
ROUTES = {
    "POST /api/exceptions/review": "review",
    "POST /api/exceptions": "register",
    "POST /api/exceptions/{id}/change": "change",
    "POST /api/exceptions/{id}/withdraw": "withdraw",
    "POST /api/marks": "mark",
    "POST /api/marks/{id}/undo": "undo",
}

App = Callable[[object, object], Response]


def build(
    environ: Mapping[str, str],
    directory: Directory | None = None,
    findings: Findings | None = None,
    store: Store | None = None,
    audit: AuditWriter | None = None,
    notice: Notice | None = None,
    clock: Callable[[], datetime] | None = None,
    hooks: HookStore | None = None,
) -> App:
    """Wire the function at cold start; with a wrong configuration it answers 503 and nothing else."""
    log = configure_logging("exceptions")
    try:
        store_id = required(environ, "IDENTITY_STORE_ID")
        group_id = required(environ, "SECOPS_GROUP_ID")
        client_id = required(environ, "CLIENT_ID")
        origin = required(environ, "SITE_ORIGIN")
        history_table = required(environ, "HISTORY_TABLE")
        table = required(environ, "EXCEPTIONS_TABLE")
        bucket = required(environ, "REPORTS_BUCKET")
        topic = required(environ, "ALERTS_TOPIC_ARN")
        registry = registry_of(environ)
        private_names = private_names_of(environ)
        hooks_name = hooks_table_of(environ, ("write",))
        controls = hook_controls_of(environ) if hooks_name else {}
    except ConfigurationError as error:
        log.error("configuration_error", extra={"variable": error.variable})

        def closed(event: object, context: object) -> Response:
            return refusal(503, event)

        return closed
    directory = directory or identity_store.IdentityStoreDirectory(identity_store.create_client(), store_id)
    findings = findings or findings_reader.FindingsReader(state_reader.create_client(), history_table)
    store = store or exceptions_table.ExceptionsWriter(
        state_reader.create_client(), table, exceptions_table.create_write_client()
    )
    writer = audit or exceptions_audit.ExceptionsAudit(exceptions_audit.create_write_client(), bucket)
    notice = notice or change_notice.TopicNotice(change_notice.create_client(), topic)
    now = clock or (lambda: datetime.now(UTC))
    read = ReadFindings(registry, findings, store, private_names, now)

    def new_id() -> str:
        return secrets.token_hex(16)

    def report(event: str) -> None:
        log.error(event)

    manage_hooks: ManageHooks | None = None
    if hooks_name:
        hooks = hooks or hooks_table.HooksWriter(
            state_reader.create_client(), hooks_name, exceptions_table.create_write_client()
        )
        manage_hooks = ManageHooks(hooks, controls, writer, notice, now, new_id, report)
    manage = ManageExceptions(
        registry,
        store,
        findings,
        read,
        private_names,
        writer,
        notice,
        now,
        new_id,
        report,
    )
    authorizer = Authorizer(directory, group_id)

    def app(event: object, context: object) -> Response:
        key = event.get("routeKey") if isinstance(event, dict) else None
        route = ROUTES.get(str(key), "unknown")
        about: dict[str, object] = {}

        def remaining() -> float:
            return float(context.get_remaining_time_in_millis()) / 1000  # type: ignore[attr-defined]

        def produce(caller: Caller, body: Mapping[str, object]) -> tuple[int, Mapping[str, object]]:
            assert caller.user_name  # noqa: S101 - the authorization needs it
            actor = Actor(caller.subject, caller.user_name, str(reference_of(event)))
            if route == "review":
                return 200, reviewed_body(manage.review(body, actor))
            if route == "register":
                of_hook = manage_hooks is not None and body.get("type") == HookType.HOOK.value
                register = manage_hooks.register if manage_hooks and of_hook else manage.register
                written = register(body, actor, remaining)
            elif route == "mark":
                written = manage.mark(body, actor, remaining)
            elif route in ("change", "withdraw", "undo"):
                record_id = record_path(event, hooks=manage_hooks is not None and route != "undo")
                owner = manage_hooks if record_id.startswith(ID_PREFIX) else manage
                written = getattr(owner, route)(record_id, body, actor, remaining)
            else:
                raise NotFoundError
            about.update(type=written.shown.record.type.value, id=written.shown.record.id)
            return 201 if route in ("register", "mark") else 200, written_body(written)

        return serve_write(
            event,
            route=route,
            client_id=client_id,
            origin=origin,
            authorizer=authorizer,
            produce=produce,
            log=log,
            about=about,
        )

    return app
