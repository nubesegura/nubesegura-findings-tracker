/// The answers of `GET /api/findings` and `GET /api/findings/{id}`. Every text
/// comes from a report: it is only shown, never interpreted.
library;

import 'exceptions.dart';
import 'json.dart';
import 'state.dart';

enum FindingStatus {
  open('open'),
  reopened('reopened'),
  solved('solved'),
  accepted('accepted'),
  falsePositive('false_positive'),
  revoked('revoked');

  const FindingStatus(this.wire);

  final String wire;

  /// An exception or a mark applies to it.
  bool get covered =>
      this == accepted || this == falsePositive || this == revoked;

  /// Still to be seen to.
  bool get isOpen => this == open || this == reopened;
}

enum EventType {
  opened('opened'),
  reopened('reopened'),
  solved('solved'),
  acceptedUntil('accepted'),
  dateChanged('date_changed'),
  expired('expired'),
  withdrawn('withdrawn'),
  falsePositive('false_positive'),
  revoked('revoked'),
  undone('undone'),
  countExceeded('count_exceeded'),

  /// One that this version of the site does not know.
  other('');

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

int? _results(Object? value) => value == null ? null : count(value);

/// The exception or mark that covers a finding.
class Cover {
  const Cover({required this.id, required this.until});

  static Cover? fromJson(Object? json) {
    if (json == null) return null;
    if (json case {'id': final String id}) {
      final String? until = json is Map<String, Object?>
          ? optionalDay(json['until'])
          : null;
      // The id goes into an address.
      if (!exceptionIdPattern.hasMatch(id)) {
        throw const FormatException('invalid cover');
      }
      return Cover(id: id, until: until);
    }
    throw const FormatException('invalid cover');
  }

  final String id;

  /// Null for a mark, which has no end date.
  final String? until;
}

/// The whole identifier of a rule of the organization.
final RegExp _organizationRule = RegExp(r'^SC-[A-Z0-9]+-[A-Z0-9]+-[0-9]{3}$');

/// The page of a rule in the controls portal, without the rule.
const String _controlPage = 'https://controls.nube-segura.com/#/controls/';

/// The whole identifier of a CVE, and nothing that only looks like one.
final RegExp _cve = RegExp(r'^CVE-[0-9]{4}-[0-9]{4,19}$');

/// The page of a CVE in the public database, without the identifier.
const String _cvePage = 'https://nvd.nist.gov/vuln/detail/';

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
    this.cover,
    this.results,
    this.image,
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
      'file': final String? file,
      'line': final int? line,
      'resource': final String? resource,
      'package': final String? package,
      'versions': final List<Object?> versions,
      'days_open': final int daysOpen,
      'overdue': final bool overdue,
    }) {
      // Only a finding of an image has no file.
      if (file == null && tool != Tool.ecr.wire) {
        throw const FormatException('invalid finding');
      }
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
        file: file ?? '',
        line: line,
        resource: resource,
        package: package,
        versions: texts(versions),
        daysOpen: count(daysOpen),
        overdue: overdue,
        cover: Cover.fromJson(json['cover']),
        results: _results(json['count']),
        image: optionalText(json['image']),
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

  /// Empty for a finding of an image.
  final String file;
  final int? line;
  final String? resource;
  final String? package;
  final List<String> versions;
  final int daysOpen;
  final bool overdue;
  final Cover? cover;

  /// Equal results at its place; null when the server does not say it.
  final int? results;

  /// The name of the image, only for a finding of one.
  final String? image;

  /// The page of the CVE of a finding of an image, or null. The checked
  /// identifier is the only text of a report in the address.
  Uri? get cvePage => tool == Tool.ecr && _cve.hasMatch(rule)
      ? Uri.parse('$_cvePage$rule')
      : null;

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
    this.until,
    this.cause,
  });

  factory HistoryEvent.fromJson(Object? json) {
    if (json case {'type': final String type, 'at': final String at}) {
      return HistoryEvent(
        // A later server can add types: they never stop the detail.
        type: EventType.values.firstWhere(
          (EventType v) => v.wire == type,
          orElse: () => EventType.other,
        ),
        at: utcDate(at),
        commit: optionalText(json['commit']),
        until: optionalDay(json['until']),
        cause: optionalText(json['cause']),
      );
    }
    throw const FormatException('invalid event');
  }

  final EventType type;
  final DateTime at;

  /// Null for what a person did here.
  final String? commit;

  /// The last day of the exception it speaks of.
  final String? until;

  /// Why it was closed, when the server says more than the type.
  final String? cause;

  /// Closed because its repository no longer publishes the image.
  bool get imageRetired => cause == 'image_retired';
}

class FindingDetail {
  const FindingDetail({
    required this.finding,
    required this.lastSeen,
    required this.history,
    this.imageCommit,
    this.imageDigest,
    this.imageScannedAt,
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
        imageCommit: optionalText(json['image_commit']),
        imageDigest: optionalText(json['image_digest']),
        imageScannedAt: switch (optionalText(json['image_scanned_at'])) {
          null => null,
          final String at => utcDate(at),
        },
      );
    }
    throw const FormatException('invalid finding detail');
  }

  final Finding finding;
  final DateTime lastSeen;

  /// Oldest first, as the server sends it.
  final List<HistoryEvent> history;

  /// The last image that had the finding; null for the other tools.
  final String? imageCommit;
  final String? imageDigest;
  final DateTime? imageScannedAt;
}
