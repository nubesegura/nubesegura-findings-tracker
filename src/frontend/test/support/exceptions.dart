/// The answers that the backend and the site share (`tests/data/exceptions`),
/// served by the fake backend. They are only read.
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'fakes.dart';

const String softwareId = '11111111111111111111111111111111';
const String revokedId = '22222222222222222222222222222222';
const String expiredId = '33333333333333333333333333333333';
const String acceptedFinding = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const String secretFinding = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

Map<String, Object?> shared(String name) => jsonDecode(
  File('../../tests/data/exceptions/$name.json').readAsStringSync(),
) as Map<String, Object?>;

Map<String, Object?> part(String file, String name) =>
    shared(file)[name]! as Map<String, Object?>;

/// A status and body of `errors.json` or `writes.json`.
(int, Object?) answer(String file, String name) {
  final Map<String, Object?> found = part(file, name);
  return (found['status']! as int, found['body']);
}

/// An entry of the shared list, with [changes].
Map<String, Object?> entry(int index, [Map<String, Object?>? changes]) =>
    <String, Object?>{
      ...(shared('list')['exceptions']! as List<Object?>)[index]!
          as Map<String, Object?>,
      ...?changes,
    };

Map<String, Object?> detailOf(
  Map<String, Object?> of, {
  List<Object?> findings = const <Object?>[],
  List<Object?> audit = const <Object?>[],
}) => <String, Object?>{...of, 'findings': findings, 'audit': audit};

/// A finding as it is before anything covers it.
Map<String, Object?> openFinding([Map<String, Object?>? changes]) =>
    <String, Object?>{
      ...shared('finding'),
      'state': 'open',
      'cover': null,
      ...?changes,
    };

Map<String, Object?> secret() => openFinding(<String, Object?>{
  'finding_id': secretFinding,
  'tool': 'gitleaks',
  'rule': 'generic-api-key',
  'file': 'src/sample.txt',
  'line': 12,
  'package': null,
  'versions': <String>[],
});

/// A portal whose "now" is the one of the shared answers.
Harness exceptionsHarness({bool sample = false}) {
  final Harness h = Harness(sample: sample)
    ..now = DateTime.utc(2030, 1, 21, 12);
  h.backend.answers.addAll(<String, (int, Object?)>{
    'GET /api/exceptions': (200, shared('list')),
    'GET /api/exceptions/$softwareId': (200, shared('detail')),
    'GET /api/exception-form': (200, shared('form')),
    'POST /api/exceptions/review': (200, shared('review')),
    'GET /api/findings/$acceptedFinding': (200, openFinding()),
    'GET /api/findings/$secretFinding': (200, secret()),
  });
  return h;
}

/// The bodies of the writes sent to a path.
List<Object?> bodies(Harness h, String path) => <Object?>[
  for (final request in h.backend.to(path))
    if (request.method == 'POST') jsonDecode(request.body),
];

Future<void> press(WidgetTester tester, String text) async {
  final Finder target = find.text(text).last;
  await tester.ensureVisible(target);
  await tester.pumpAndSettle();
  await tester.tap(target);
  await tester.pumpAndSettle();
}

Future<void> write(WidgetTester tester, String label, String text) async {
  final Finder field = find.widgetWithText(TextField, label);
  await tester.ensureVisible(field);
  await tester.enterText(field, text);
  await tester.pumpAndSettle();
}

Future<void> pick(WidgetTester tester, String menu, String option) async {
  await press(tester, menu);
  await tester.tap(find.widgetWithText(MenuItemButton, option));
  await tester.pumpAndSettle();
}
