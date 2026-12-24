"""Rebuild the history from the stored reports into a new table (design 4.8). See docs/runbook.md.

Usage: python scripts/rebuild.py --reports-bucket <name> --source-table <name> --target-table <name with "rebuild">
[--max-reports N]. It reads the source and writes only the target, which has to exist. Use a new, empty table for each
attempt and one run at a time (a second one on the same computer stops). A run that stops is run again. It shows
repository IDs, tools, run numbers and counts, never what a report or a finding says.

The creation, policy and permissions of that table are not defined yet: do not use this on AWS.
"""

import argparse
import hashlib
import secrets
import sys
import tempfile
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/backend"))

from findings_tracker.adapters import history_table, osv, report_store  # noqa: E402
from findings_tracker.adapters.tools import read_scan  # noqa: E402
from findings_tracker.application.process import Result  # noqa: E402
from findings_tracker.application.rebuild import CopiedAnswers, Rebuild, check_tables  # noqa: E402
from findings_tracker.application.severity import Severities, Source  # noqa: E402
from findings_tracker.domain.registry import load_registry  # noqa: E402


class AnotherRunError(Exception):
    """A run on the same target table is going on, or one was killed and left its lock file."""


@contextmanager
def _only_run(target: str) -> Iterator[None]:
    """One run at a time for each target on this computer."""
    lock = Path(tempfile.gettempdir()) / f"findings-rebuild-{hashlib.sha256(target.encode()).hexdigest()[:16]}.lock"
    try:
        lock.open("x").close()
    except FileExistsError:
        print(f"lock file: {lock}. Delete it only if no run is going on.")
        raise AnotherRunError from None
    try:
        yield
    finally:
        lock.unlink()


def _arguments(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports-bucket", required=True)
    parser.add_argument("--source-table", required=True)
    parser.add_argument("--target-table", required=True)
    parser.add_argument("--registry", type=Path, default=ROOT / "config/repositories.json")
    parser.add_argument("--max-reports", type=int)
    return parser.parse_args(argv)


def _show(result: Result) -> None:
    print(
        f"repository {result.stream.repository_key} tool {result.stream.tool} run {result.order} "
        f"result {result.outcome} changes {result.changes}"
    )


def main(argv: Sequence[str], table: Any = None, s3: Any = None, source: Source | None = None) -> int:
    arguments = _arguments(argv)
    try:
        check_tables(arguments.source_table, arguments.target_table)
        with _only_run(arguments.target_table):
            table = table or history_table.create_client()
            current = history_table.DynamoHistory(table, arguments.source_table)
            new = history_table.DynamoHistory(table, arguments.target_table)
            severities = Severities(
                source or osv.OsvSource(), CopiedAnswers(current, new), lambda: datetime.now(UTC), time.monotonic
            )
            rebuild = Rebuild(
                load_registry(arguments.registry.read_bytes()),
                report_store.S3ReportStore(s3 or report_store.create_client(), arguments.reports_bucket),
                current,
                new,
                read_scan,
                lambda: secrets.token_hex(16),
                severities,
            )
            progress = rebuild(arguments.max_reports, _show)
    except Exception as error:
        # Only the type: a message can quote a report or a resource.
        print(f"stopped: {type(error).__name__}. Fix the cause and run it again.")
        return 1
    print(
        f"applied {progress.applied}, left {progress.left}, already applied {progress.already}, "
        f"expired without being applied {progress.expired}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
