"""An exception of a hook (design-hooks 5.3 and 5.4): an item of the table that the hooks of CloudFormation read, in
another account. Its key and its expiry are what the hooks obey. `problems` and the rules of the item are those of
their loader (`scripts/exceptions.py` of `nubesegura-aws-cfn-hooks`)."""

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from enum import StrEnum
from typing import Any

from findings_tracker.domain.exception_record import RecordState

ID_PREFIX = "h"
# What a write is conditioned on, and what makes the version that is shown.
CONDITION_ATTRIBUTES = ("reason", "expires_on", "created_by", "created_at")
# The parts of an item that repeat its key.
KEY_ATTRIBUTES = ("control_id", "region", "stack_name", "scope", "logical_id")
# The furthest that the hooks obey an expiry.
MAX_DAYS_IN_FORCE = 180
_DAYS_KEPT_AFTER_EXPIRY = 30
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_NO_LOGICAL_ID = "-"
LOGICAL_ID = r"[A-Za-z0-9]{1,255}"
STACK_NAME = r"[A-Za-z][A-Za-z0-9-]{0,127}"
# The ending of the instances of a StackSet, which the hooks remove before they look up a stack.
STACK_SET_INSTANCE = r"(StackSet-.+)-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
# The ending of a nested stack: the hooks remove it when the stack is nested, and only they can know that.
_NESTED_STACK = r".+-[A-Za-z0-9]+-[A-Z0-9]{8,14}"


class HookType(StrEnum):
    HOOK = "hook"


@dataclass(frozen=True)
class Foreign:
    """An attribute that is not a string, as the table gave it: kept only to compare it."""

    raw: Mapping[str, Any]


Value = str | Foreign


@dataclass(frozen=True)
class KeyParts:
    """What the key says; without a logical ID it covers the complete stack."""

    region: str
    stack_name: str
    control: str
    logical_id: str | None


def looks_nested(stack_name: str) -> bool:
    """`looks_nested` of the loader, for a name without the ending of a StackSet."""
    return re.fullmatch(_NESTED_STACK, stack_name) is not None and not re.fullmatch(STACK_SET_INSTANCE, stack_name)


@dataclass(frozen=True)
class HookControl:
    control_id: str
    regions: frozenset[str]
    whole_stack: bool


def _asked(key: KeyParts, controls: Mapping[str, HookControl]) -> bool:
    """Whether the hooks can build this key. A control that the copy does not have yet is taken as it is."""
    if not re.fullmatch(STACK_NAME, key.stack_name) or re.fullmatch(STACK_SET_INSTANCE, key.stack_name):
        return False
    control = controls.get(key.control)
    if control is None:
        return True
    if key.region not in control.regions or control.whole_stack != (key.logical_id is None):
        return False
    return key.logical_id is None or re.fullmatch(LOGICAL_ID, key.logical_id) is not None


@dataclass(frozen=True)
class HookRecord:
    account_id: str
    exception_key: str
    # Every attribute of the item other than its two keys.
    attributes: Mapping[str, Value]

    @property
    def id(self) -> str:
        return hook_id(self.account_id, self.exception_key)

    @property
    def type(self) -> HookType:
        return HookType.HOOK

    @property
    def key_parts(self) -> KeyParts | None:
        """`None` for a key that the hooks never ask for."""
        parts = self.exception_key.split("#")
        if len(parts) != 4:
            return None
        region, stack_name, control, last = parts
        return KeyParts(region, stack_name, control, None if last == _NO_LOGICAL_ID else last)

    @property
    def version(self) -> str:
        """Changes with any of the four attributes; an absent one counts as absent."""
        values = [self.attributes.get(name) for name in CONDITION_ATTRIBUTES]
        text = json.dumps([["raw", repr(v.raw)] if isinstance(v, Foreign) else v for v in values])
        return hashlib.sha256(text.encode()).hexdigest()[:32]

    def text(self, name: str) -> str | None:
        value = self.attributes.get(name)
        return value if isinstance(value, str) else None

    @property
    def last_day(self) -> date | None:
        """As the hooks read it, or `None` when they cannot."""
        value = self.text("expires_on") or ""
        try:
            return date.fromisoformat(value) if _DAY.fullmatch(value) else None
        except ValueError:
            return None

    @property
    def created_at(self) -> datetime | None:
        try:
            moment = datetime.fromisoformat(self.text("created_at") or "")
        except ValueError:
            return None
        return moment if moment.tzinfo else moment.replace(tzinfo=UTC)

    def problems(self, today: date, controls: Mapping[str, HookControl]) -> list[str]:
        """Why a record is not what its attributes say, or is not in force."""
        key = self.key_parts
        found = []
        if key is None:
            found.append("never_asked")
        else:
            said = {
                "control_id": key.control,
                "region": key.region,
                "stack_name": key.stack_name,
                "scope": "stack" if key.logical_id is None else "resource",
                "logical_id": key.logical_id,
            }
            found += [
                f"differs:{name}"
                for name in KEY_ATTRIBUTES
                if name in self.attributes and self.attributes[name] != said[name]
            ]
            if not _asked(key, controls):
                found.append("never_asked")
        if self.last_day is None:
            found.append("no_date")
        elif self.last_day > today + timedelta(days=MAX_DAYS_IN_FORCE):
            found.append("too_far")
        return found

    def state(self, today: date, controls: Mapping[str, HookControl]) -> RecordState:
        """The key decides: an attribute that disagrees with it changes nothing."""
        if {"never_asked", "no_date", "too_far"}.intersection(self.problems(today, controls)):
            return RecordState.NOT_VALID
        assert self.last_day  # noqa: S101 - without it there is a problem
        return RecordState.EXPIRED if self.last_day < today else RecordState.IN_FORCE


def hook_id(account_id: str, exception_key: str) -> str:
    """The table has no room for a random one: it comes from the key."""
    digest = hashlib.sha256(json.dumps([account_id, exception_key]).encode()).hexdigest()
    return ID_PREFIX + digest[:32]


def new_record(account_id: str, key: KeyParts, reason: str, last_day: date, author: str, now: datetime) -> HookRecord:
    """The item that the loader writes (`new_item`), without the time to delete it."""
    sort_key = "#".join((key.region, key.stack_name, key.control, key.logical_id or _NO_LOGICAL_ID))
    attributes: dict[str, Value] = {
        "control_id": key.control,
        "region": key.region,
        "stack_name": key.stack_name,
        "scope": "stack" if key.logical_id is None else "resource",
        "source": "hook",
        "reason": reason,
        "expires_on": last_day.isoformat(),
        "created_at": now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "created_by": author,
    }
    if key.logical_id is not None:
        attributes["logical_id"] = key.logical_id
    return HookRecord(account_id, sort_key, attributes)


def delete_after(last_day: date) -> int:
    """When the table drops the item: 00:00 UTC, 31 days after its last day."""
    moment = datetime.combine(last_day, time(), UTC) + timedelta(days=_DAYS_KEPT_AFTER_EXPIRY + 1)
    return int(moment.timestamp())


class CatalogError(Exception):
    """The list of controls of the hooks cannot be read."""


def load_controls(content: bytes) -> Mapping[str, HookControl]:
    """By ID, from `config/hook-controls.json`."""
    try:
        controls = {
            str(each["id"]): HookControl(str(each["id"]), frozenset(each["regions"]), bool(each["whole_stack"]))
            for each in json.loads(content)["controls"]
        }
    except ValueError, KeyError, TypeError:
        raise CatalogError from None
    if not controls:
        raise CatalogError
    return controls
