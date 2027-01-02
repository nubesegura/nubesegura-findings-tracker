/// The answer of `GET /api/scans`.
library;

import 'json.dart';
import 'state.dart';

/// Whether the original report of a scan can be downloaded, and why not.
enum ReportAvailability {
  available('available'),
  notKept('not_kept'),
  deleted('deleted');

  const ReportAvailability(this.wire);

  final String wire;
}

const Set<String> _outcomes = <String>{
  'processed',
  'failed',
  'late',
  'repeated',
};

final RegExp _run = RegExp(r'^[0-9]{4}-[0-9]{10}-[0-9]{4}$');

class ScansFilter {
  const ScansFilter({this.repository, this.tool});

  final int? repository;
  final Tool? tool;

  int get active => <Object?>[repository, tool].nonNulls.length;

  Map<String, String> get query => <String, String>{
    if (repository != null) 'repository': '$repository',
    if (tool != null) 'tool': tool!.wire,
  };
}

class Scan {
  const Scan({
    required this.repositoryId,
    required this.repository,
    required this.tool,
    required this.run,
    required this.at,
    required this.commit,
    required this.failed,
    required this.report,
    required this.findingsCount,
    this.reason,
  });

  factory Scan.fromJson(Object? json) {
    if (json case {
      'repository_id': final int repositoryId,
      'repository': final String? repository,
      'tool': final String tool,
      'run': final String run,
      'at': final String at,
      'commit': final String commit,
      'outcome': final String outcome,
      'report': final String report,
    }) {
      // The run goes into an address and a file name.
      if (!_run.hasMatch(run) || !_outcomes.contains(outcome)) {
        throw const FormatException('invalid scan');
      }
      final Object? findings = json['findings_count'];
      return Scan(
        repositoryId: count(repositoryId),
        repository: repository,
        tool: one(Tool.values, tool, (v) => v.wire),
        run: run,
        at: utcDate(at),
        commit: commit,
        failed: outcome == 'failed',
        report: one(ReportAvailability.values, report, (v) => v.wire),
        findingsCount: findings == null ? null : count(findings),
        reason: optionalText(json['reason']),
      );
    }
    throw const FormatException('invalid scan');
  }

  final int repositoryId;

  /// Null for a private repository without a configured name.
  final String? repository;
  final Tool tool;
  final String run;
  final DateTime at;
  final String commit;
  final bool failed;
  final ReportAvailability report;

  /// Null when the server does not know it.
  final int? findingsCount;

  /// Why a scan failed; null when it did not, or not said.
  final String? reason;

  /// What tells one scan from another.
  String get key => '$repositoryId/${tool.wire}/$run';

  /// The name the server gives to the file.
  String get fileName => '$repositoryId-${tool.wire}-$run.json';
}

PageResult<Scan> scansFromJson(Object? json) {
  if (json case {
    'scans': final List<Object?> scans,
    'next': final String? next,
  }) {
    return PageResult<Scan>(scans.map(Scan.fromJson).toList(), next: next);
  }
  throw const FormatException('invalid scans');
}
