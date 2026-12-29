/// The answers of `GET /api/findings` and `GET /api/findings/{id}`. Every text
/// comes from a report: it is only shown, never interpreted.
library;

import 'json.dart';
import 'state.dart';

enum FindingStatus {
  open('open'),
  reopened('reopened'),
  solved('solved');

  const FindingStatus(this.wire);

  final String wire;
}

enum EventType {
  opened('opened'),
  reopened('reopened'),
  solved('solved');

  const EventType(this.wire);

  final String wire;
}

/// The conditions of the list. Without a status: the open and reopened ones.
class FindingsFilter {
  const FindingsFilter({
    this.repository,
    this.tool,
    this.severity,
    this.status,
  });

  final int? repository;
  final Tool? tool;
  final Severity? severity;
  final FindingStatus? status;

  /// Conditions that differ from the list as it starts.
  int get active =>
      <Object?>[repository, tool, severity, status].nonNulls.length;

  Map<String, String> get query => <String, String>{
    if (repository != null) 'repository': '$repository',
    if (tool != null) 'tool': tool!.wire,
    if (severity != null) 'severity': severity!.wire,
    if (status != null) 'state': status!.wire,
  };
}

/// The whole identifier of a rule of the organization.
final RegExp _organizationRule = RegExp(r'^SC-[A-Z0-9]+-[A-Z0-9]+-[0-9]{3}$');

/// The page of a rule in the controls portal, without the rule.
const String _controlPage = 'https://controls.nube-segura.com/#/controls/';

class Finding {
  const Finding({
    required this.id,
    required this.repositoryId,
    required this.repository,
    required this.tool,
    required this.rule,
    required this.severity,
    required this.status,
    required this.file,
    required this.line,
    required this.resource,
    required this.package,
    required this.versions,
    required this.daysOpen,
    required this.overdue,
  });

  factory Finding.fromJson(Object? json) {
    if (json case {
      'finding_id': final String id,
      'repository_id': final int repositoryId,
      'repository': final String? repository,
      'tool': final String tool,
      'rule': final String rule,
      'severity': final String? severity,
      'state': final String status,
      'file': final String file,
      'line': final int? line,
      'resource': final String? resource,
      'package': final String? package,
      'versions': final List<Object?> versions,
      'days_open': final int daysOpen,
      'overdue': final bool overdue,
    }) {
      return Finding(
        id: id,
        repositoryId: repositoryId,
        repository: repository,
        tool: one(Tool.values, tool, (v) => v.wire),
        rule: rule,
        severity: severity == null
            ? Severity.noSeverity
            : one(Severity.values, severity, (v) => v.wire),
        status: one(FindingStatus.values, status, (v) => v.wire),
        file: file,
        line: line,
        resource: resource,
        package: package,
        versions: texts(versions),
        daysOpen: count(daysOpen),
        overdue: overdue,
      );
    }
    throw const FormatException('invalid finding');
  }

  final String id;
  final int repositoryId;

  /// Null for a private repository without a configured name.
  final String? repository;
  final Tool tool;
  final String rule;
  final Severity severity;
  final FindingStatus status;
  final String file;
  final int? line;
  final String? resource;
  final String? package;
  final List<String> versions;
  final int daysOpen;
  final bool overdue;

  /// The page of the control of a Checkov rule of the organization, or null.
  /// The checked identifier is the only text of a report in the address.
  Uri? get controlPage =>
      tool == Tool.checkov && _organizationRule.hasMatch(rule)
      ? Uri.parse('$_controlPage$rule')
      : null;

  /// The package with its versions, or null for a finding of a file.
  String? get packageVersions => package == null
      ? null
      : <String>[
          package!,
          if (versions.isNotEmpty) versions.join(', '),
        ].join(' ');
}

PageResult<Finding> findingsFromJson(Object? json) {
  if (json case {
    'total': final int total,
    'findings': final List<Object?> findings,
    'next': final String? next,
  }) {
    return PageResult<Finding>(
      findings.map(Finding.fromJson).toList(),
      next: next,
      total: count(total),
    );
  }
  throw const FormatException('invalid findings');
}

class HistoryEvent {
  const HistoryEvent({
    required this.type,
    required this.at,
    required this.commit,
  });

  factory HistoryEvent.fromJson(Object? json) {
    if (json case {
      'type': final String type,
      'at': final String at,
      'commit': final String commit,
    }) {
      return HistoryEvent(
        type: one(EventType.values, type, (v) => v.wire),
        at: utcDate(at),
        commit: commit,
      );
    }
    throw const FormatException('invalid event');
  }

  final EventType type;
  final DateTime at;
  final String commit;
}

class FindingDetail {
  const FindingDetail({
    required this.finding,
    required this.lastSeen,
    required this.history,
  });

  factory FindingDetail.fromJson(Object? json) {
    if (json case {
      'last_seen': final String lastSeen,
      'history': final List<Object?> history,
    }) {
      return FindingDetail(
        finding: Finding.fromJson(json),
        lastSeen: utcDate(lastSeen),
        history: history.map(HistoryEvent.fromJson).toList(),
      );
    }
    throw const FormatException('invalid finding detail');
  }

  final Finding finding;
  final DateTime lastSeen;

  /// Oldest first, as the server sends it.
  final List<HistoryEvent> history;
}
