/// The answer of `GET /api/state` (design 4.5). The server computes the state,
/// the order and the 30-day warning; an answer out of this shape is refused.
library;

enum RepositoryState {
  withFindings('with_findings'),
  scanFailed('scan_failed'),
  notScanned('not_scanned'),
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
  pipAudit('pip-audit', 'pip-audit');

  const Tool(this.wire, this.label);

  final String wire;

  /// The name of the product: the same in every language.
  final String label;
}

enum Severity {
  critical('critical'),
  high('high'),
  medium('medium'),
  low('low'),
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
  });

  factory RepositoryStatus.fromJson(Object? json) {
    if (json case {
      'repository_id': final int id,
      'name': final String? name,
      'state': final String state,
      'open_by_severity': final Map<String, Object?> open,
      'tools': final List<Object?> tools,
    }) {
      return RepositoryStatus(
        id: id,
        name: name,
        state: _one(RepositoryState.values, state, (v) => v.wire),
        open: <Severity, int>{
          for (final Severity severity in Severity.values)
            severity: _count(open[severity.wire]),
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
}

class ToolStatus {
  const ToolStatus({
    required this.tool,
    required this.state,
    required this.lastScanAt,
    required this.oldByDays,
  });

  factory ToolStatus.fromJson(Object? json) {
    if (json case {
      'tool': final String tool,
      'state': final String state,
      'last_scan_at': final String? lastScanAt,
      'old_by_days': final int? oldByDays,
    }) {
      final ToolState parsed = _one(ToolState.values, state, (v) => v.wire);
      final DateTime? at = lastScanAt == null
          ? null
          : DateTime.parse(lastScanAt);
      // Only a tool that was never scanned has no date, and dates say UTC.
      if ((at == null) != (parsed == ToolState.notScanned) ||
          (at != null && !at.isUtc)) {
        throw const FormatException('invalid scan date');
      }
      return ToolStatus(
        tool: _one(Tool.values, tool, (v) => v.wire),
        state: parsed,
        lastScanAt: at,
        oldByDays: oldByDays,
      );
    }
    throw const FormatException('invalid tool');
  }

  final Tool tool;
  final ToolState state;
  final DateTime? lastScanAt;

  /// Days since the last scan, only when the server warns about them.
  final int? oldByDays;
}

T _one<T>(List<T> values, String wire, String Function(T) name) {
  return values.firstWhere(
    (T value) => name(value) == wire,
    orElse: () => throw const FormatException('unknown value'),
  );
}

int _count(Object? value) {
  if (value is int && value >= 0) return value;
  throw const FormatException('invalid count');
}
