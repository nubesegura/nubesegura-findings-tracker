import 'package:flutter/foundation.dart';

import '../api/api_client.dart';
import '../api/exceptions.dart';
import '../api/failures.dart';
import '../api/findings.dart';
import '../api/scans.dart';
import '../session/session.dart';

/// The known data the form of an exception starts with.
class ExceptionDraft {
  const ExceptionDraft({
    required this.type,
    this.repositoryId,
    this.package = '',
    this.vulnerability = '',
    this.rule = '',
    this.branch = '',
    this.resource = '',
    this.accountId = '',
    this.region = '',
    this.stackName = '',
    this.control = '',
    this.logicalId = '',
    this.back,
  });

  final ExceptionType type;
  final int? repositoryId;
  final String package;
  final String vulnerability;
  final String rule;
  final String branch;
  final String resource;

  /// Those of a hook.
  final String accountId;
  final String region;
  final String stackName;
  final String control;
  final String logicalId;

  /// The screen the form was opened from.
  final String? back;
}

/// The finding that a mark is about to cover.
class MarkDraft {
  const MarkDraft({required this.mark, required this.finding});

  final ExceptionType mark;
  final Finding finding;
}

/// What every screen with a session shares. The filters and the drafts live
/// here, in memory, and never in the address.
class Portal {
  Portal({required this.session, required this.api});

  final Session session;
  final ApiClient api;

  /// The accounts as last read, for the screens that do not ask for them.
  final ValueNotifier<Accounts?> accounts = ValueNotifier<Accounts?>(null);

  Future<Accounts> readAccounts() async =>
      accounts.value = await api.accounts();

  /// The conditions the lists open with.
  FindingsFilter findingsFilter = const FindingsFilter();
  ScansFilter scansFilter = const ScansFilter();
  FailuresFilter failuresFilter = const FailuresFilter();
  ExceptionQuery exceptionQuery = const ExceptionQuery();

  /// Taken by the screen it opens.
  ExceptionDraft? exceptionDraft;
  MarkDraft? markDraft;

  /// Asked before the form of an exception or a mark is left.
  Future<bool> Function()? canLeave;
}
