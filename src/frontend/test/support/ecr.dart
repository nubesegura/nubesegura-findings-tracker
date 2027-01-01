/// The answers with ECR images that the backend and the site share
/// (`tests/data/ecr`), served by the fake backend. They are only read.
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import 'fakes.dart';

const String coverage =
    'This scan covers only operating system packages. '
    'It does not check the libraries of the application.';

String ecrId(int n) => '$n'.padLeft(32, '0');

Map<String, Object?> ecr(String name) =>
    jsonDecode(File('../../tests/data/ecr/$name.json').readAsStringSync())
        as Map<String, Object?>;

/// The portal with the repositories, findings and scans of the images.
Harness ecrHarness({
  String state = 'state',
  String findings = 'findings',
  String detail = 'finding_open',
  Map<String, Object?>? scans,
}) {
  final Harness h = Harness()..now = DateTime.utc(2030, 1, 21, 12);
  final Map<String, Object?> finding = ecr(detail);
  h.backend.answers.addAll(<String, (int, Object?)>{
    'GET /api/state': (200, ecr(state)),
    'GET /api/findings': (200, ecr(findings)),
    'GET /api/findings/${finding['finding_id']}': (200, finding),
    // One page: the example asks for a following one.
    'GET /api/scans': (
      200,
      <String, Object?>{...scans ?? ecr('scans'), 'next': null},
    ),
  });
  return h;
}

/// The repositories with only those of the names given.
Harness ecrRepositories(List<String> names) {
  final Harness h = ecrHarness();
  final Map<String, Object?> answer = ecr('state');
  h.backend.answers['GET /api/state'] = (
    200,
    <String, Object?>{
      ...answer,
      'repositories': <Object?>[
        for (final Object? r in answer['repositories']! as List<Object?>)
          if (names.contains((r! as Map<String, Object?>)['name'])) r,
      ],
    },
  );
  return h;
}

/// One scan of each kind that the screens draw apart.
Map<String, Object?> fewScans() {
  final Map<String, Object?> answer = ecr('scans');
  final List<Object?> scans = answer['scans']! as List<Object?>;
  return <String, Object?>{
    ...answer,
    'scans': <Object?>[scans[1], scans[4], scans[5], scans[0]],
  };
}

/// Opens the findings of the images of a repository by its row, which leaves
/// the tool chosen in the filter. [index] counts the rows of the tool.
Future<void> openImageFindings(WidgetTester tester, [int index = 0]) async {
  final Finder row = find.text('ECR image scan').at(index);
  await tester.ensureVisible(row);
  await tester.pumpAndSettle();
  await tester.tap(row);
  await tester.pumpAndSettle();
}
