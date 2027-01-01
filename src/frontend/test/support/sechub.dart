/// The answers of the Security Hub routes that the backend and the site share
/// (`tests/data/sechub`), served by the fake backend. They are only read.
library;

import 'dart:convert';
import 'dart:io';

import 'fakes.dart';

final String openId = '1'.padLeft(32, '0');
final String reopenedId = '2'.padLeft(32, '0');
final String notEvaluatedId = '3'.padLeft(32, '0');
final String suppressedId = '5'.padLeft(32, '0');
final String notReportedId = '6'.padLeft(32, '0');
final String compliesId = '7'.padLeft(32, '0');

/// The `ref` of the account `demo-prod`.
final String prodRef = 'a' * 32;

Map<String, Object?> sechub(String name) =>
    jsonDecode(File('../../tests/data/sechub/$name.json').readAsStringSync())
        as Map<String, Object?>;

void serve(Harness h, String route, String file) =>
    h.backend.answers['GET $route'] = (200, sechub(file));

/// The portal with the accounts, the failures and every detail of them.
Harness sechubHarness() {
  final Harness h = Harness()..now = DateTime.utc(2030, 1, 21, 12);
  serve(h, '/api/accounts', 'accounts');
  serve(h, '/api/failures', 'failures');
  for (final (String id, String file) in <(String, String)>[
    (openId, 'failure_open'),
    (reopenedId, 'failure_reopened'),
    (notEvaluatedId, 'failure_not_evaluated'),
    (suppressedId, 'failure_suppressed'),
    (notReportedId, 'failure_not_reported'),
    (compliesId, 'failure_complies'),
  ]) {
    serve(h, '/api/failures/$id', file);
  }
  return h;
}

/// The five states in one list, only to draw them: after a failed reading the
/// server never mixes them.
Map<String, Object?> fiveStates() {
  final Map<String, Object?> answer = sechub('accounts');
  final List<Object?> accounts = answer['accounts']! as List<Object?>;
  final Map<String, Object?> failed = <String, Object?>{
    ...accounts.last! as Map<String, Object?>,
    'ref': 'f' * 32,
    'name': 'demo-jobs',
    'state': 'scan_failed',
  };
  return <String, Object?>{
    ...answer,
    'accounts': <Object?>[...accounts.take(2), failed, ...accounts.skip(2)],
  };
}
