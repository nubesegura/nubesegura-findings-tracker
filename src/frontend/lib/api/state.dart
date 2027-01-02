/// The answer of `GET /api/state` (design 4.5). The server computes the state,
/// the order and the 30-day warning; an answer out of this shape is refused.
library;

import 'json.dart';

enum RepositoryState {
  withFindings('with_findings'),
  scanFailed('scan_failed'),
  notScanned('not_scanned'),
  noOpenFindings('no_open_findings'),
  noFindings('no_findings');

  const RepositoryState(this.wire);

  final String wire;
}

enum ToolState {
  finished('finished'),
  failed('failed'),
  notScanned('not_scanned');

  const ToolState(this.wire);

  final String wire;
}

enum Tool {
  checkov('checkov', 'Checkov'),
  gitleaks('gitleaks', 'gitleaks'),
  pipAudit('pip-audit', 'pip-audit'),
  ecr('ecr', 'ECR image scan');

  const Tool(this.wire, this.label);

  final String wire;

  /// The name of the tool: the same in every language.
  final String label;
}

enum Severity {
  critical('critical'),
  high('high'),
  medium('medium'),
  low('low'),
  informational('informational'),
  noSeverity('no_severity');

  const Severity(this.wire);

  final String wire;
}

class RepositoriesState {
  const RepositoriesState({required this.repositories});

  factory RepositoriesState.fromJson(Object? json) {
    if (json case {'repositories': final List<Object?> repositories}) {
      return RepositoriesState(
        repositories: repositories.map(RepositoryStatus.fromJson).toList(),
      );
    }
    throw const FormatException('invalid state');
  }

  /// In the order to show them.
  final List<RepositoryStatus> repositories;
}

class RepositoryStatus {
  const RepositoryStatus({
    required this.id,
    required this.name,
    required this.state,
    required this.open,
    required this.tools,
    this.accepted = 0,
    this.falsePositives = 0,
    this.revoked = 0,
  });

  factory RepositoryStatus.fromJson(Object? json) {
    if (json case {
      'repository_id': final int id,
      'name': final String? name,
      'state': final String state,
      'open_by_severity': final Map<String, Object?> open,
      'tools': final List<Object?> tools,
    }) {
      final Object covered = json['covered'] ?? const <String, Object?>{};
      if (covered is! Map<String, Object?>) {
        throw const FormatException('invalid covered');
      }
      return RepositoryStatus(
        accepted: count(covered['accepted'] ?? 0),
        falsePositives: count(covered['false_positive'] ?? 0),
        revoked: count(covered['revoked'] ?? 0),
        id: id,
        name: name,
        state: one(RepositoryState.values, state, (v) => v.wire),
        open: <Severity, int>{
          for (final Severity severity in Severity.values)
            // A server without images does not send this one.
            severity: count(
              open[severity.wire] ??
                  (severity == Severity.informational ? 0 : null),
            ),
        },
        tools: tools.map(ToolStatus.fromJson).toList(),
      );
    }
    throw const FormatException('invalid repository');
  }

  final int id;

  /// Null for a private repository without a configured name.
  final String? name;
  final RepositoryState state;

  /// Every severity, also the ones without findings.
  final Map<Severity, int> open;
  final List<ToolStatus> tools;

  /// Active findings that an exception or a mark covers.
  final int accepted;
  final int falsePositives;
  final int revoked;
}

class ToolStatus {
  const ToolStatus({
    required this.tool,
    required this.state,
    required this.lastScanAt,
    required this.oldByDays,
    this.reason,
    this.oldSince,
  });

  factory ToolStatus.fromJson(Object? json) {
    if (json case {
      'tool': final String tool,
      'state': final String state,
      'last_scan_at': final String? lastScanAt,
      'old_by_days': final int? oldByDays,
    }) {
      final ToolState parsed = one(ToolState.values, state, (v) => v.wire);
      final DateTime? at = lastScanAt == null
          ? null
          : DateTime.parse(lastScanAt);
      // Only a tool that was never scanned has no date, and dates say UTC.
      if ((at == null) != (parsed == ToolState.notScanned) ||
          (at != null && !at.isUtc)) {
        throw const FormatException('invalid scan date');
      }
      return ToolStatus(
        tool: one(Tool.values, tool, (v) => v.wire),
        state: parsed,
        lastScanAt: at,
        oldByDays: oldByDays,
        reason: optionalText(json['reason']),
        oldSince: switch (optionalText(json['old_since'])) {
          null => null,
          final String since => utcDate(since),
        },
      );
    }
    throw const FormatException('invalid tool');
  }

  final Tool tool;
  final ToolState state;
  final DateTime? lastScanAt;

  /// Days since the last scan, only when the server warns about them.
  final int? oldByDays;

  /// Why the last scan of the images failed; null when not said.
  final String? reason;

  /// The oldest scan of the images, only when the server warns about its age.
  final DateTime? oldSince;
}
