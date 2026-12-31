"""JSON logs made of a fixed set of fields, so that no body, claim or exception text can reach them."""

import json
import logging
import sys
from datetime import UTC, datetime

FIELDS = (
    *("repository_id", "tool", "run", "result", "reason", "path", "changes", "unanswered", "variable", "error"),
    # The question of a pipeline: the event that started the run and the entries answered.
    *("trigger", "count"),
    # A write of an exception or a mark: what it is, never what it covers.
    *("type", "id"),
    # The access record of the portal (6.3): an opaque user, when it signed in, what it asked for and the result.
    *("route", "user", "signed_in", "reference"),
)
THIRD_PARTY_LOGGERS = ("boto3", "botocore", "urllib3", "s3transfer")


class JsonLines(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        line = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "event": record.getMessage(),
        }
        line |= {name: record.__dict__[name] for name in FIELDS if record.__dict__.get(name) is not None}
        sys.stdout.write(json.dumps(line) + "\n")


def configure_logging(name: str) -> logging.Logger:
    """The logger of one function."""
    logger = logging.getLogger(name)
    logger.handlers = [JsonLines()]
    logger.propagate = False
    logger.setLevel(logging.INFO)
    for third_party in THIRD_PARTY_LOGGERS:
        logging.getLogger(third_party).setLevel(logging.WARNING)
    return logger
