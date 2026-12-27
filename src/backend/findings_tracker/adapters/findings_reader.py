"""What the functions `findings` and `report` read of the history table (design 4.5). It only reads."""

from collections.abc import Iterator, Mapping
from typing import Any

from findings_tracker.adapters.history_table import DynamoHistory, read_event, read_finding, read_scan_record
from findings_tracker.application.process import Stream, StreamRecord
from findings_tracker.application.read_findings import History, Listed, ReceivedScan
from findings_tracker.domain.history import ScanRecord
from findings_tracker.domain.report import ScanOrder, Tool

# A change of identity leaves one mark; more than a few in a row is not a history that can be followed.
MAX_MOVES = 10


def _stream(partition: str) -> Stream:
    _, repository_key, tool = partition.split("#")
    return Stream(repository_key, Tool(tool))


class FindingsReader:
    def __init__(self, client: Any, table: str) -> None:
        self._history = DynamoHistory(client, table)

    def records(self) -> Mapping[Stream, StreamRecord]:
        return self._history.records()

    def listed(self, *, solved: bool) -> Iterator[Listed]:
        for values in self._history.indexed("SOLVED" if solved else "ACTIVE"):
            stream = _stream(values["PK"])
            yield Listed(values["G1SK"], stream, read_finding(stream.tool, values))

    def history(self, finding_id: str) -> History | None:
        events = list(self._history.event_items(finding_id))
        if not events:
            return None
        partition, sort = events[-1]["finding_pk"], events[-1]["finding_sk"]
        item = self._history.item(partition, sort)
        for _ in range(MAX_MOVES):
            if item is None or "replaced_by" not in item:
                break
            item = self._history.item(partition, item["replaced_by"])
        if item is None or "replaced_by" in item:
            return None
        stream = _stream(partition)
        finding = read_finding(stream.tool, item)
        # Two findings can become one: the history is that of all of them, from any of their addresses.
        others = {finding.finding_id}
        # Only a change of identity joins findings, and it leaves them under a later version.
        if finding.key.version > 1:
            others |= self._joined(partition, str(finding.key))
        found = [read_event(finding_id, values) for values in events]
        for other in others - {finding_id}:
            found += [read_event(other, values) for values in self._history.event_items(other)]
        return History(stream, finding, sorted(found, key=lambda event: (event.order, event.at)))

    def _joined(self, partition: str, survivor: str) -> set[str]:
        """The identifiers of the findings whose marks lead to the key `survivor`."""
        marks = [values for values in self._history.finding_items(partition) if "replaced_by" in values]
        keys, joined = {survivor}, set[str]()
        for _ in range(MAX_MOVES):
            found = [values for values in marks if values["replaced_by"] in keys]
            keys |= {values["SK"] for values in found}
            joined |= {values["finding_id"] for values in found}
        return joined

    def received(self, before: str | None) -> Iterator[ReceivedScan]:
        for values in self._history.indexed("SCAN", before):
            yield ReceivedScan(values["G1SK"], _stream(values["PK"]), read_scan_record(values))

    def scan(self, stream: Stream, order: ScanOrder) -> ScanRecord | None:
        values = self._history.item(f"S#{stream.repository_key}#{stream.tool}", f"R#{order}")
        return read_scan_record(values) if values else None
