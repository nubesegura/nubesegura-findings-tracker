import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import 'screens_test.dart' show expectPlain, narrow, web;
import 'support/exceptions.dart';
import 'support/fakes.dart';

Future<Harness> openAt(
  WidgetTester tester,
  String path, {
  Harness? harness,
  Size size = web,
  double textScale = 1,
}) async {
  final Harness h = harness ?? exceptionsHarness();
  await open(tester, h, size: size, textScale: textScale);
  await goTo(tester, path);
  return h;
}

/// No value of a form or a filter reaches the address.
void expectCleanAddress(WidgetTester tester) {
  final String address = GoRouter.of(
    tester.element(find.byType(Scaffold).first),
  ).state.uri.toString();
  expect(address, isNot(contains('?')));
  expect(address, isNot(contains('samplelib')));
}

Future<void> fillSoftware(WidgetTester tester) async {
  await press(tester, 'Software');
  await pick(tester, 'Repository', 'demo-web');
  await write(tester, 'Package', 'samplelib');
  await write(tester, 'Vulnerability', 'SAMPLE-2030-0001');
  await write(tester, 'Last day', '2030-02-15');
  await write(tester, 'Reason', 'No fixed version yet.');
}

void main() {
  group('list and detail', () {
    testWidgets('the menu opens those in force, and search narrows them', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      await open(tester, h, size: narrow);
      await press(tester, 'Exceptions');
      expect(find.text('SAMPLE-2030-0001'), findsOneWidget);
      expect(find.text('25 days left (15 Feb 2030)'), findsOneWidget);
      expect(find.text('No end date'), findsOneWidget);
      expect(find.text('SC-AWS-S3-002'), findsNothing);

      await write(tester, 'Search', 'nothing like it');
      expect(
        find.text('No exceptions match. Clear the filters.'),
        findsOneWidget,
      );
      expectCleanAddress(tester);
    });

    testWidgets('a list without the hooks never says that there is none', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['GET /api/exceptions'] = (
        200,
        <String, Object?>{'hooks': 'unavailable', 'exceptions': <Object?>[]},
      );
      await openAt(tester, '/exceptions', harness: h);
      expect(find.textContaining('The list is incomplete.'), findsOneWidget);
      expect(find.text('No exceptions in force'), findsNothing);
    });

    testWidgets('the detail has its findings, its audit and plain texts', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      const String link = 'https://example.com/<b>reason</b>';
      h.backend.answers['GET /api/exceptions/$softwareId'] = (
        200,
        <String, Object?>{...shared('detail'), 'reason': link},
      );
      await openAt(tester, '/exceptions/$softwareId', harness: h);
      expectPlain(tester, link);
      expect(
        find.text('Its pipeline does not use this exception yet'),
        findsOneWidget,
      );
      expect(find.textContaining('Registered · sample.user'), findsOneWidget);
      await press(tester, 'samplelib 1.0.0');
      expect(h.backend.to('/api/findings/$acceptedFinding'), isNotEmpty);
    });

    testWidgets('a mark without findings offers only to undo it', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['GET /api/exceptions/$revokedId'] = (
        200,
        detailOf(entry(1)),
      );
      h.backend.answers['POST /api/marks/$revokedId/undo'] = answer(
        'writes',
        'undo',
      );
      await openAt(tester, '/exceptions/$revokedId', harness: h);
      expect(find.text('No matching finding'), findsOneWidget);
      expect(find.text('Change'), findsNothing);
      await press(tester, 'Undo');
      await press(tester, 'Undo mark');
      expect(bodies(h, '/api/marks/$revokedId/undo'), <Object?>[
        part('requests', 'undo'),
      ]);
      expect(find.textContaining('Undone. Its findings'), findsOneWidget);
    });

    testWidgets('an expired one can be registered again, empty of reason', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['GET /api/exceptions/$expiredId'] = (
        200,
        detailOf(entry(2)),
      );
      await openAt(tester, '/exceptions/$expiredId', harness: h);
      expect(find.text('Withdraw'), findsNothing);
      await press(tester, 'Register again');
      expect(find.text('Rule: SC-AWS-S3-002'), findsOneWidget);
      expect(
        find.widgetWithText(TextField, 'AWS::S3::Bucket.Logs'),
        findsOneWidget,
      );
      expect(
        find.widgetWithText(TextField, 'No fixed version yet.'),
        findsNothing,
      );
    });
  });

  group('change and withdraw', () {
    testWidgets('a change shows before and after and sends its version', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/exceptions/$softwareId/change'] = answer(
        'writes',
        'change',
      );
      await openAt(tester, '/exceptions/$softwareId', harness: h, size: narrow);
      await press(tester, 'Change');
      await press(tester, 'Review change');
      expect(find.text('Change the date or the reason.'), findsOneWidget);
      await write(tester, 'Last day', '2030-02-25');
      await press(tester, 'Review change');
      expect(find.text('Before: 15 Feb 2030'), findsOneWidget);
      expect(find.text('After: 25 Feb 2030'), findsOneWidget);
      await press(tester, 'Save change');
      expect(bodies(h, '/api/exceptions/$softwareId/change'), <Object?>[
        part('requests', 'change'),
      ]);
      expect(find.text('Change saved.'), findsOneWidget);
    });

    testWidgets('a change of another person is not overwritten', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/exceptions/$softwareId/change'] = answer(
        'errors',
        'changed',
      );
      await openAt(tester, '/exceptions/$softwareId', harness: h);
      await press(tester, 'Change');
      await write(tester, 'Last day', '2030-02-25');
      await press(tester, 'Review change');
      final int reads = h.backend.to('/api/exceptions/$softwareId').length;
      await press(tester, 'Save change');
      expect(
        find.text('This exception changed. These are its present values.'),
        findsOneWidget,
      );
      expect(h.backend.to('/api/exceptions/$softwareId').length, reads + 1);
    });

    testWidgets('withdrawing asks first', (WidgetTester tester) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/exceptions/$softwareId/withdraw'] = answer(
        'writes',
        'withdraw',
      );
      await openAt(tester, '/exceptions/$softwareId', harness: h);
      await press(tester, 'Withdraw');
      expect(find.text('Its findings may be open again.'), findsOneWidget);
      await press(tester, 'Keep it');
      expect(bodies(h, '/api/exceptions/$softwareId/withdraw'), isEmpty);
      await press(tester, 'Withdraw');
      await press(tester, 'Withdraw exception');
      expect(
        find.text('Withdrawn. Its findings may be open again.'),
        findsOneWidget,
      );
    });

    testWidgets('a 503 with another body never says that nothing changed', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      final String path = '/api/exceptions/$softwareId/withdraw';
      h.backend.answers['POST $path'] = answer('errors', 'unavailable');
      await openAt(tester, '/exceptions/$softwareId', harness: h);
      await press(tester, 'Withdraw');
      await press(tester, 'Withdraw exception');
      expect(find.textContaining('Nothing changed.'), findsOneWidget);

      h.backend.answers['POST $path'] = (503, '<html>busy</html>');
      final int reads = h.backend.to('/api/exceptions/$softwareId').length;
      await press(tester, 'Withdraw');
      await press(tester, 'Withdraw exception');
      expect(find.textContaining('Nothing changed'), findsNothing);
      expect(find.textContaining('Not confirmed.'), findsOneWidget);
      expect(h.backend.to('/api/exceptions/$softwareId').length, reads + 1);
    });

    testWidgets('a write refused with 403 removes the data', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/exceptions/$softwareId/withdraw'] = answer(
        'errors',
        'forbidden',
      );
      await openAt(tester, '/exceptions/$softwareId', harness: h);
      await press(tester, 'Withdraw');
      await press(tester, 'Withdraw exception');
      expect(find.text('No fixed version yet.'), findsNothing);
      expect(find.textContaining('has no access'), findsOneWidget);
    });
  });

  group('form', () {
    testWidgets('registers after a review with every identifier', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/exceptions/review'] = (
        200,
        <String, Object?>{
          ...shared('review'),
          'scope': <String, Object?>{
            'package': 'samplelib',
            'identifiers': <String>['SAMPLE-2030-0001', 'SAMPLE-2030-0009'],
          },
        },
      );
      h.backend.answers['POST /api/exceptions'] = answer(
        'writes',
        'register_email_not_sent',
      );
      await openAt(tester, '/exceptions/new', harness: h, size: narrow);
      await fillSoftware(tester);
      await press(tester, 'Review exception');
      expect(find.text('SAMPLE-2030-0001, SAMPLE-2030-0009'), findsOneWidget);
      expect(
        find.text('Added from the findings: SAMPLE-2030-0009'),
        findsOneWidget,
      );
      expect(find.text('It covers 1 finding now'), findsOneWidget);
      expect(bodies(h, '/api/exceptions'), isEmpty);
      expectCleanAddress(tester);
      await press(tester, 'Register exception');
      expect(bodies(h, '/api/exceptions'), <Object?>[
        part('requests', 'register_software'),
      ]);
      expect(
        find.text('Registered. The pipelines use it from their next scan.'),
        findsOneWidget,
      );
      expect(find.text('The email was not sent.'), findsOneWidget);
    });

    testWidgets('a Checkov one takes the registered branch', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/exceptions/review'] = (
        200,
        <String, Object?>{
          'scope': <String, Object?>{},
          'findings': <Object?>[],
          'total': 0,
        },
      );
      h.backend.answers['POST /api/exceptions'] = (502, null);
      await openAt(tester, '/exceptions/new', harness: h);
      await pick(tester, 'Repository', 'demo-tools');
      await pick(tester, 'Rule', 'SC-AWS-S3-002');
      await write(tester, 'Resource (optional)', 'AWS::S3::Bucket.Logs');
      await write(tester, 'Last day', '2030-02-15');
      await write(tester, 'Reason', 'No fixed version yet.');
      await press(tester, 'Review exception');
      expect(find.text('No finding matches: check the values'), findsOneWidget);
      await press(tester, 'Register exception');
      expect(bodies(h, '/api/exceptions'), <Object?>[
        part('requests', 'register_checkov'),
      ]);
      expect(find.textContaining('Not confirmed.'), findsOneWidget);
      expect(find.textContaining('Nothing changed'), findsNothing);
    });

    testWidgets('an empty form names what is missing and sends nothing', (
      WidgetTester tester,
    ) async {
      final Harness h = await openAt(tester, '/exceptions/new');
      await press(tester, 'Review exception');
      expect(find.text('Choose one.'), findsWidgets);
      expect(find.text('Write a value.'), findsOneWidget);
      expect(h.backend.to('/api/exceptions/review'), isEmpty);
    });

    testWidgets('an equal one in force offers to open it', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/exceptions/review'] = answer(
        'errors',
        'duplicate',
      );
      await openAt(tester, '/exceptions/new', harness: h);
      await fillSoftware(tester);
      await press(tester, 'Review exception');
      expect(
        find.textContaining('An equal exception is in force until 15 Feb 2030'),
        findsOneWidget,
      );
      await press(tester, 'Open it');
      await press(tester, 'Discard');
      expect(h.backend.to('/api/exceptions/$softwareId'), isNotEmpty);
    });

    testWidgets('leaving with data asks; back from the review edits', (
      WidgetTester tester,
    ) async {
      await openAt(tester, '/exceptions/new');
      await fillSoftware(tester);
      await press(tester, 'Review exception');
      await tester.tap(find.byType(BackButton));
      await tester.pumpAndSettle();
      expect(find.text('Review exception'), findsOneWidget);
      await tester.tap(find.byType(BackButton));
      await tester.pumpAndSettle();
      await press(tester, 'Keep editing');
      expect(find.widgetWithText(TextField, 'samplelib'), findsOneWidget);
      await press(tester, 'Cancel');
      await press(tester, 'Discard');
      expect(find.text('New exception'), findsOneWidget);
      expect(find.widgetWithText(TextField, 'samplelib'), findsNothing);
    });

    testWidgets('one request at a time', (WidgetTester tester) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/exceptions'] = answer('writes', 'register');
      await openAt(tester, '/exceptions/new', harness: h);
      await fillSoftware(tester);
      await press(tester, 'Review exception');
      final Finder register = find.text('Register exception');
      await tester.ensureVisible(register);
      await tester.tap(register);
      await tester.tap(register);
      await tester.pumpAndSettle();
      expect(bodies(h, '/api/exceptions'), hasLength(1));
    });
  });

  group('findings and marks', () {
    testWidgets('an open package finding fills the form', (
      WidgetTester tester,
    ) async {
      await openAt(tester, '/findings/$acceptedFinding', size: narrow);
      await press(tester, 'Accept for a time');
      expect(find.widgetWithText(TextField, 'samplelib'), findsOneWidget);
      expect(
        find.widgetWithText(TextField, 'SAMPLE-2030-0001'),
        findsOneWidget,
      );
      expect(find.text('Repository: demo-web'), findsOneWidget);
      expectCleanAddress(tester);
    });

    testWidgets('a covered finding only leads to what covers it', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['GET /api/findings/$acceptedFinding'] = (
        200,
        shared('finding'),
      );
      await openAt(tester, '/findings/$acceptedFinding', harness: h);
      expect(find.text('Accepted until 15 Feb 2030'), findsWidgets);
      expect(find.text('Accept for a time'), findsNothing);
      expect(find.text('False positive'), findsNothing);
      await press(tester, 'See exception');
      expect(h.backend.to('/api/exceptions/$softwareId'), isNotEmpty);
    });

    testWidgets('a secret is never accepted, and is confirmed as not real', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/marks'] = answer('writes', 'mark');
      await openAt(tester, '/findings/$secretFinding', harness: h);
      expect(find.text('Accept for a time'), findsNothing);
      expect(find.text('Revoked'), findsOneWidget);
      await press(tester, 'False positive');
      expect(
        find.textContaining('A real secret must be revoked'),
        findsOneWidget,
      );
      await write(tester, 'Reason', 'A sample value of the documentation.');
      await press(tester, 'Mark');
      expect(find.text('Confirm that it is not real.'), findsOneWidget);
      expect(
        tester
            .widget<CheckboxListTile>(find.byType(CheckboxListTile))
            .focusNode!
            .hasFocus,
        isTrue,
      );
      expect(bodies(h, '/api/marks'), isEmpty);
      await press(tester, 'It is not real');
      await press(tester, 'Mark');
      expect(bodies(h, '/api/marks'), <Object?>[
        part('requests', 'mark_false_positive'),
      ]);
    });

    testWidgets('a pasted finding of a scan is marked as revoked', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/marks'] = answer('errors', 'covered');
      await openAt(tester, '/exceptions', harness: h, size: narrow);
      await press(tester, 'Mark from a scan');
      await press(tester, 'Revoked');
      const String label = 'Finding printed by the scan (JSON)';
      await write(tester, label, 'not json');
      expect(
        find.text('This is not a finding printed by the scan'),
        findsOneWidget,
      );
      final Map<String, Object?> sent = part('requests', 'mark_scanned');
      await write(tester, label, jsonEncode(sent['finding']));
      await write(tester, 'Reason', sent['reason']! as String);
      expect(
        find.text('The portal cannot check that the secret was revoked.'),
        findsOneWidget,
      );
      await press(tester, 'Mark');
      expect(bodies(h, '/api/marks'), <Object?>[sent]);
      expect(find.text('This finding is already covered.'), findsOneWidget);
      expect(find.text('See mark'), findsOneWidget);
    });

    testWidgets('the repository says what is covered, never "No findings"', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.repositories =
          shared('state')['repositories']! as List<Object?>;
      await openAt(tester, '/repositories', harness: h);
      expect(find.text('No open findings'), findsOneWidget);
      expect(find.text('1 accepted, 1 revoked'), findsOneWidget);
    });
  });

  group('access', () {
    testWidgets('the list and the form fit a phone at 200 %', (
      WidgetTester tester,
    ) async {
      await openAt(tester, '/exceptions', size: narrow, textScale: 2);
      expect(tester.takeException(), isNull);
      await goTo(tester, '/exceptions/new');
      await fillSoftware(tester);
      await press(tester, 'Review exception');
      expect(tester.takeException(), isNull);
    });

    testWidgets('a row opens with the keyboard', (WidgetTester tester) async {
      final Harness h = await openAt(tester, '/exceptions');
      for (int i = 0; i < 20; i++) {
        await tester.sendKeyEvent(LogicalKeyboardKey.tab);
        await tester.pump();
        final BuildContext focused =
            FocusManager.instance.primaryFocus!.context!;
        if (focused.findAncestorWidgetOfExactType<InkWell>()?.child
            is Padding) {
          break;
        }
      }
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();
      expect(h.backend.to('/api/exceptions/$softwareId'), isNotEmpty);
    });
  });
}
