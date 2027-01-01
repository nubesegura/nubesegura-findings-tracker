/// The answers of `GET /api/accounts`, `GET /api/failures` and
/// `GET /api/failures/{finding_id}`: what Security Hub reports. Every text
/// comes from a report: it is only shown, never interpreted.
library;

import '../session/return_address.dart';
import 'json.dart';

enum AccountState {
  withFindings('with_findings'),
  scanFailed('scan_failed'),
  notScanned('not_scanned'),
  noOpenFindings('no_open_findings'),
  noFindings('no_findings');

  const AccountState(this.wire);

  final String wire;
}

enum FailureSeverity {
  critical('critical'),
  high('high'),
  medium('medium'),
  low('low'),
  informational('informational');

  const FailureSeverity(this.wire);

  final String wire;
}

enum FailureStatus {
  open('open'),
  reopened('reopened'),
  suppressed('suppressed'),
  solved('solved');

  const FailureStatus(this.wire);

  final String wire;
}

/// What the state filter asks for. Without one: the open and reopened ones.
enum FailureStateFilter {
  open('open'),
  reopened('reopened'),
  suppressed('suppressed'),
  solved('solved'),
  notEvaluated('not_evaluated');

  const FailureStateFilter(this.wire);

  final String wire;
}

enum FailedSource { list, report }

enum FailedReason {
  unreadable('unreadable'),
  notValid('not_valid'),
  tooLarge('too_large'),
  unknownVersion('unknown_version'),
  noFindings('no_findings');

  const FailedReason(this.wire);

  final String wire;
}

enum FailureEventType {
  opened('opened'),
  reopened('reopened'),
  suppressed('suppressed'),
  suppressionEnded('suppression_ended'),
  notEvaluated('not_evaluated'),
  evaluatedAgain('evaluated_again'),
  solved('solved'),

  /// One that this version of the site does not know.
  other('');

  const FailureEventType(this.wire);

  final String wire;
}

enum SolvedCause {
  complies('complies'),
  notReported('not_reported');

  const SolvedCause(this.wire);

  final String wire;
}

DateTime? _date(Object? value) {
  final String? text = optionalText(value);
  return text == null ? null : utcDate(text);
}

class AccountRef {
  const AccountRef({
    required this.ref,
    required this.name,
    required this.idEnding,
  });

  factory AccountRef.fromJson(Object? json) {
    if (json case {
      'ref': final String ref,
      'name': final String? name,
      'id_ending': final String idEnding,
    }) {
      return AccountRef(ref: ref, name: name, idEnding: idEnding);
    }
    throw const FormatException('invalid account');
  }

  /// Says nothing about the account.
  final String ref;

  /// Null when the source gave only the ID.
  final String? name;

  /// The last digits of the ID, never the whole one.
  final String idEnding;
}

class AccountSummary {
  const AccountSummary({
    required this.account,
    required this.state,
    required this.open,
    required this.suppressed,
    required this.controlsNotEvaluated,
    required this.lastReportAt,
  });

  factory AccountSummary.fromJson(Object? json) {
    if (json case {
      'state': final String state,
      'open_by_severity': final Map<String, Object?> open,
      'suppressed': final int suppressed,
      'controls_not_evaluated': final int? notEvaluated,
      'last_report_at': final String lastReportAt,
    }) {
      return AccountSummary(
        account: AccountRef.fromJson(json),
        state: one(AccountState.values, state, (v) => v.wire),
        open: <FailureSeverity, int>{
          for (final FailureSeverity severity in FailureSeverity.values)
            severity: count(open[severity.wire]),
        },
        suppressed: count(suppressed),
        controlsNotEvaluated: notEvaluated == null ? null : count(notEvaluated),
        lastReportAt: utcDate(lastReportAt),
      );
    }
    throw const FormatException('invalid account summary');
  }

  final AccountRef account;
  final AccountState state;
  final Map<FailureSeverity, int> open;
  final int suppressed;

  /// Null when the account is not in the last report.
  final int? controlsNotEvaluated;

  /// The date of the last report that has the account.
  final DateTime lastReportAt;
}

/// The last reading that could not be used.
class FailedReading {
  const FailedReading({
    required this.source,
    required this.at,
    required this.reason,
  });

  static FailedReading? fromJson(Object? json) {
    if (json == null) return null;
    if (json case {
      'source': final String source,
      'at': final String at,
      'reason': final String reason,
    }) {
      return FailedReading(
        source: one(FailedSource.values, source, (v) => v.name),
        at: utcDate(at),
        reason: one(FailedReason.values, reason, (v) => v.wire),
      );
    }
    throw const FormatException('invalid failed reading');
  }

  final FailedSource source;

  /// The date of the report, or of the reading if the list failed.
  final DateTime at;
  final FailedReason reason;
}

class Accounts {
  const Accounts({
    required this.reportAt,
    required this.old,
    required this.failedReading,
    required this.accounts,
  });

  factory Accounts.fromJson(Object? json) {
    if (json case {
      'report_at': final String? reportAt,
      'old': final bool old,
      'failed_reading': final Object? failed,
      'accounts': final List<Object?> accounts,
    }) {
      return Accounts(
        reportAt: _date(reportAt),
        old: old,
        failedReading: FailedReading.fromJson(failed),
        accounts: accounts.map(AccountSummary.fromJson).toList(),
      );
    }
    throw const FormatException('invalid accounts');
  }

  /// Null when no report was read yet.
  final DateTime? reportAt;
  final bool old;
  final FailedReading? failedReading;

  /// In the order to show them.
  final List<AccountSummary> accounts;

  AccountSummary? account(String? ref) {
    for (final AccountSummary each in accounts) {
      if (each.account.ref == ref) return each;
    }
    return null;
  }

  /// The account of [ref] when the last report does not have it, or null.
  AccountSummary? notInLastReport(String? ref) {
    final AccountSummary? found = account(ref);
    final DateTime? last = reportAt;
    if (found == null || last == null) return null;
    return found.state == AccountState.notScanned ||
            found.lastReportAt.isBefore(last)
        ? found
        : null;
  }
}

/// The conditions of the list. Without a state: the open and reopened ones.
class FailuresFilter {
  const FailuresFilter({
    this.account,
    this.region,
    this.control,
    this.severity,
    this.state,
  });

  /// The `ref` of an account, never its ID.
  final String? account;
  final String? region;
  final String? control;
  final FailureSeverity? severity;
  final FailureStateFilter? state;

  /// Conditions that differ from the list as it starts.
  int get active =>
      <Object?>[account, region, control, severity, state].nonNulls.length;

  Map<String, String> get query => <String, String>{
    'account': ?account,
    'region': ?region,
    'control': ?control,
    'severity': ?severity?.wire,
    'state': ?state?.wire,
  };
}

const String _guides = 'https://docs.aws.amazon.com/';

class Failure {
  const Failure({
    required this.id,
    required this.account,
    required this.region,
    required this.control,
    required this.title,
    required this.severity,
    required this.status,
    required this.notEvaluatedSince,
    required this.resource,
    required this.resourceType,
    required this.repository,
    required this.daysOpen,
    required this.daysLeft,
    required this.overdue,
    required this.firstSeen,
    required this.remediationUrl,
  });

  factory Failure.fromJson(Object? json) {
    if (json case {
      'finding_id': final String id,
      'account': final Object? account,
      'region': final String region,
      'control': final String control,
      'title': final String title,
      'severity': final String severity,
      'state': final String status,
      'not_evaluated_since': final String? notEvaluatedSince,
      'resource': final String resource,
      'resource_type': final String resourceType,
      'repo_name': final String? repository,
      'days_open': final int daysOpen,
      'days_left': final int? daysLeft,
      'overdue': final bool overdue,
      'first_seen': final String firstSeen,
      'remediation_url': final String? url,
    }) {
      // The id goes into an address.
      if (!findingIdPattern.hasMatch(id)) {
        throw const FormatException('invalid failure id');
      }
      return Failure(
        id: id,
        account: AccountRef.fromJson(account),
        region: region,
        control: control,
        title: title,
        severity: one(FailureSeverity.values, severity, (v) => v.wire),
        status: one(FailureStatus.values, status, (v) => v.wire),
        notEvaluatedSince: _date(notEvaluatedSince),
        resource: resource,
        resourceType: resourceType,
        repository: repository,
        daysOpen: count(daysOpen),
        daysLeft: daysLeft,
        overdue: overdue,
        firstSeen: utcDate(firstSeen),
        remediationUrl: url,
      );
    }
    throw const FormatException('invalid failure');
  }

  final String id;
  final AccountRef account;
  final String region;
  final String control;
  final String title;
  final FailureSeverity severity;
  final FailureStatus status;
  final DateTime? notEvaluatedSince;
  final String resource;
  final String resourceType;

  /// The tag `repo-name` of the resource; null without it.
  final String? repository;
  final int daysOpen;

  /// Negative when overdue; null without a deadline or once solved.
  final int? daysLeft;
  final bool overdue;
  final DateTime firstSeen;
  final String? remediationUrl;

  /// The guide of AWS, or null: no other address is ever opened.
  Uri? get guide {
    final String? url = remediationUrl;
    return url != null && url.startsWith(_guides) ? Uri.tryParse(url) : null;
  }
}

/// One page of the list, with every Region and control that has a failure.
class FailurePage extends PageResult<Failure> {
  const FailurePage(
    super.items, {
    required this.regions,
    required this.controls,
    super.next,
    super.total,
  });

  factory FailurePage.fromJson(Object? json) {
    if (json case {
      'total': final int total,
      'regions': final List<Object?> regions,
      'controls': final List<Object?> controls,
      'failures': final List<Object?> failures,
      'next': final String? next,
    }) {
      return FailurePage(
        failures.map(Failure.fromJson).toList(),
        regions: texts(regions),
        controls: texts(controls),
        next: next,
        total: count(total),
      );
    }
    throw const FormatException('invalid failures');
  }

  final List<String> regions;
  final List<String> controls;
}

class FailureEvent {
  const FailureEvent({
    required this.type,
    required this.at,
    required this.cause,
  });

  factory FailureEvent.fromJson(Object? json) {
    if (json case {'type': final String type, 'at': final String at}) {
      final String? cause = optionalText(json['cause']);
      return FailureEvent(
        // A later server can add types: they never stop the detail.
        type: FailureEventType.values.firstWhere(
          (FailureEventType v) => v.wire == type,
          orElse: () => FailureEventType.other,
        ),
        at: utcDate(at),
        cause: cause == null
            ? null
            : one<SolvedCause>(SolvedCause.values, cause, (v) => v.wire),
      );
    }
    throw const FormatException('invalid event');
  }

  final FailureEventType type;
  final DateTime at;

  /// Why it was solved; null for the other events.
  final SolvedCause? cause;
}

class FailureDetail {
  const FailureDetail({required this.failure, required this.history});

  factory FailureDetail.fromJson(Object? json) {
    if (json case {'history': final List<Object?> history}) {
      return FailureDetail(
        failure: Failure.fromJson(json),
        history: history.map(FailureEvent.fromJson).toList(),
      );
    }
    throw const FormatException('invalid failure detail');
  }

  final Failure failure;

  /// Oldest first, as the server sends it.
  final List<FailureEvent> history;
}
