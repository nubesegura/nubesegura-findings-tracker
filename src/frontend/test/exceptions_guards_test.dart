/// What a slow or missing answer, a refusal or leaving must never do.
library;

import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'exceptions_test.dart' show fillSoftware, openAt;
import 'screens_test.dart' show narrow;
import 'support/exceptions.dart';
import 'support/fakes.dart';

const String review = 'POST /api/exceptions/review';
const String register = 'POST /api/exceptions';
const String withdraw = 'POST /api/exceptions/$softwareId/withdraw';

TextField field(WidgetTester tester, String label) =>
    tester.widget(find.widgetWithText(TextField, label));

/// Presses without waiting: the answer is held.
Future<void> send(WidgetTester tester, String text) async {
  final Finder target = find.text(text).last;
  await tester.ensureVisible(target);
  await tester.pump();
  await tester.tap(target);
  await tester.pump();
}

Future<void> goBack(WidgetTester tester) async {
  await tester.tap(find.byType(BackButton));
  await tester.pumpAndSettle();
}

bool focusedOn(WidgetTester tester, String text) {
  final BuildContext focused = FocusManager.instance.primaryFocus!.context!;
  return find
      .descendant(
        of: find.byElementPredicate((Element e) => e == focused),
        matching: find.textContaining(text),
      )
      .evaluate()
      .isNotEmpty;
}

Harness changing() =>
    exceptionsHarness()
      ..backend.answers[withdraw] = answer('writes', 'withdraw');

void main() {
  testWidgets('what is registered is exactly what was reviewed', (
    WidgetTester tester,
  ) async {
    final Harness h = exceptionsHarness();
    h.backend.answers[register] = answer('writes', 'register');
    final Completer<void> held = h.backend.gates[review] = Completer<void>();
    await openAt(tester, '/exceptions/new', harness: h, size: narrow);
    await fillSoftware(tester);
    await send(tester, 'Review exception');
    expect(find.text('Checking...'), findsOneWidget);
    expect(h.browser.asks, isTrue);

    await tester.tap(find.text('Checkov'), warnIfMissed: false);
    await tester.pump();
    expect(find.widgetWithText(TextField, 'Package'), findsOneWidget);
    // Even a value that changes meanwhile is not the one reviewed.
    field(tester, 'Package').onChanged!('otherlib');
    held.complete();
    await tester.pumpAndSettle();
    expect(find.text('samplelib'), findsOneWidget);
    expect(find.text('otherlib'), findsNothing);
    expect(focusedOn(tester, 'Check before you register'), isTrue);

    final Completer<void> saving = h.backend.gates[register] =
        Completer<void>();
    await send(tester, 'Register exception');
    expect(find.text('Registering...'), findsOneWidget);
    saving.complete();
    await tester.pumpAndSettle();
    expect(bodies(h, '/api/exceptions'), <Object?>[
      part('requests', 'register_software'),
    ]);
    expect(h.browser.asks, isFalse);
    expect(focusedOn(tester, 'Registered.'), isTrue);
  });

  testWidgets('cancel and back return to where the form was opened', (
    WidgetTester tester,
  ) async {
    final Harness h = exceptionsHarness();
    h.backend.answers['GET /api/exceptions/$expiredId'] = (
      200,
      detailOf(entry(2)),
    );
    await openAt(tester, '/findings/$acceptedFinding', harness: h);
    await press(tester, 'Accept for a time');
    await press(tester, 'Cancel');
    expect(find.text('Accept for a time'), findsOneWidget);

    await goTo(tester, '/exceptions/$expiredId');
    await press(tester, 'Register again');
    await goBack(tester);
    expect(find.text('Register again'), findsOneWidget);
  });

  testWidgets('a change is not lost without asking', (
    WidgetTester tester,
  ) async {
    final Harness h = await openAt(tester, '/exceptions/$softwareId');
    await press(tester, 'Change');
    await write(tester, 'Reason', 'Another reason, typed.');
    expect(h.browser.asks, isTrue);
    await goBack(tester);
    await press(tester, 'Keep editing');
    await press(tester, 'Review change');
    await goBack(tester);
    expect(
      find.widgetWithText(TextField, 'Another reason, typed.'),
      findsOneWidget,
    );
    // The back of the browser and the menu follow the same rule.
    await goTo(tester, '/exceptions');
    await press(tester, 'Keep editing');
    expect(find.text('Review change'), findsOneWidget);
    await press(tester, 'Cancel');
    await press(tester, 'Discard');
    expect(find.text('Withdraw'), findsOneWidget);
    expect(h.browser.asks, isFalse);
  });

  testWidgets('nothing leaves while a change is being saved', (
    WidgetTester tester,
  ) async {
    final Harness h = exceptionsHarness();
    const String change = 'POST /api/exceptions/$softwareId/change';
    h.backend.answers[change] = answer('errors', 'unavailable');
    final Completer<void> held = h.backend.gates[change] = Completer<void>();
    await openAt(tester, '/exceptions/$softwareId', harness: h);
    await press(tester, 'Change');
    await write(tester, 'Last day', '2030-02-25');
    await press(tester, 'Review change');
    await send(tester, 'Save change');
    expect(find.text('Saving...'), findsOneWidget);
    await tester.tap(find.byType(BackButton));
    await tester.pump();
    expect(find.text('After: 25 Feb 2030'), findsOneWidget);
    held.complete();
    await tester.pumpAndSettle();
    expect(find.text('After: 25 Feb 2030'), findsOneWidget);
  });

  testWidgets('a proposed branch follows the repository, a typed one stays', (
    WidgetTester tester,
  ) async {
    final Harness h = exceptionsHarness();
    Map<String, Object?> repository(int id, String name, String branch) =>
        <String, Object?>{
          'repository_id': id,
          'repository': name,
          'branch': branch,
          'tools': <String>['checkov'],
        };
    h.backend.answers['GET /api/exception-form'] = (
      200,
      <String, Object?>{
        'repositories': <Object?>[
          repository(1, 'one', 'main'),
          repository(2, 'two', 'develop'),
        ],
        'checkov_rules': <String>[],
      },
    );
    await openAt(tester, '/exceptions/new', harness: h);
    await pick(tester, 'Repository', 'one');
    await pick(tester, 'Repository: one', 'two');
    expect(find.widgetWithText(TextField, 'develop'), findsOneWidget);
    await write(tester, 'Branch', 'release');
    await pick(tester, 'Repository: two', 'one');
    expect(find.widgetWithText(TextField, 'release'), findsOneWidget);
    // A type that the repository does not send forgets it.
    await press(tester, 'Software');
    expect(find.text('Repository'), findsOneWidget);
    expect(find.textContaining('Repository: '), findsNothing);
  });

  testWidgets('the first error takes the focus and names its field', (
    WidgetTester tester,
  ) async {
    await openAt(tester, '/exceptions/new', size: narrow);
    await press(tester, 'Software');
    await pick(tester, 'Repository', 'demo-web');
    await press(tester, 'Review exception');
    expect(find.text('Package: Write a value.'), findsOneWidget);
    expect(field(tester, 'Package').focusNode!.hasFocus, isTrue);
  });

  testWidgets('a 404 says something', (WidgetTester tester) async {
    final Harness h = exceptionsHarness();
    h.backend.answers[review] = answer('errors', 'not_found');
    await openAt(tester, '/exceptions/new', harness: h);
    await fillSoftware(tester);
    await press(tester, 'Review exception');
    expect(find.textContaining('Not found.'), findsOneWidget);
  });

  group('without an answer', () {
    Future<Harness> withdrawing(WidgetTester tester, Harness h) async {
      await openAt(tester, '/exceptions/$softwareId', harness: h);
      await press(tester, 'Withdraw');
      expect(find.text('Its findings may be open again.'), findsOneWidget);
      return h;
    }

    testWidgets('a failed connection is not confirmed', (
      WidgetTester tester,
    ) async {
      final Harness h = changing();
      h.backend.once[withdraw] = <(int, Object?)>[(0, null)];
      await withdrawing(tester, h);
      await press(tester, 'Withdraw exception');
      expect(find.textContaining('Not confirmed.'), findsOneWidget);
      expect(find.textContaining('Nothing changed'), findsNothing);
    });

    testWidgets('a timeout is not confirmed', (WidgetTester tester) async {
      final Harness h = changing();
      h.backend.gates[withdraw] = Completer<void>();
      await withdrawing(tester, h);
      await send(tester, 'Withdraw exception');
      await tester.pump(const Duration(seconds: 21));
      await tester.pumpAndSettle();
      expect(find.textContaining('Not confirmed.'), findsOneWidget);
    });

    testWidgets('without a token nothing was sent', (
      WidgetTester tester,
    ) async {
      final Harness h = changing();
      await withdrawing(tester, h);
      h.now = h.now.add(const Duration(hours: 1));
      h.backend.refreshStatus = 500;
      await press(tester, 'Withdraw exception');
      expect(find.textContaining('Nothing changed.'), findsOneWidget);
      expect(bodies(h, '/api/exceptions/$softwareId/withdraw'), isEmpty);
    });

    testWidgets('a 401 is sent again once, with a new token', (
      WidgetTester tester,
    ) async {
      final Harness h = changing();
      h.backend.once[withdraw] = <(int, Object?)>[
        answer('errors', 'unauthorized'),
      ];
      await withdrawing(tester, h);
      h.now = h.now.add(const Duration(minutes: 2));
      await press(tester, 'Withdraw exception');
      final List<Object?> sent = bodies(
        h,
        '/api/exceptions/$softwareId/withdraw',
      );
      expect(sent, hasLength(2));
      expect(sent[0], sent[1]);
      expect(find.textContaining('Withdrawn.'), findsWidgets);
    });
  });

  testWidgets('a mark with a reason asks before it is left', (
    WidgetTester tester,
  ) async {
    final Harness h = await openAt(tester, '/findings/$secretFinding');
    await press(tester, 'False positive');
    await write(tester, 'Reason', 'A sample value of the documentation.');
    expect(h.browser.asks, isTrue);
    await press(tester, 'Cancel');
    await press(tester, 'Keep editing');
    await press(tester, 'Cancel');
    await press(tester, 'Discard');
    expect(find.text('False positive'), findsOneWidget);
    expect(h.browser.asks, isFalse);
  });

  testWidgets('a mark says how many results it covers', (
    WidgetTester tester,
  ) async {
    final Harness h = exceptionsHarness();
    h.backend.answers['GET /api/findings/$secretFinding'] = (
      200,
      <String, Object?>{...secret(), 'count': 3},
    );
    await openAt(tester, '/findings/$secretFinding', harness: h);
    await press(tester, 'False positive');
    expect(find.text('It marks the 3 results at this place.'), findsOneWidget);

    await goTo(tester, '/findings');
    h.backend.answers['GET /api/findings/$secretFinding'] = (
      200,
      secret()..remove('count'),
    );
    await goTo(tester, '/findings/$secretFinding');
    await press(tester, 'False positive');
    expect(find.textContaining('results at this place'), findsNothing);
  });

  testWidgets('a bad date shows the error view', (WidgetTester tester) async {
    final Harness h = exceptionsHarness();
    h.backend.answers['GET /api/findings/$acceptedFinding'] = (
      200,
      openFinding(<String, Object?>{
        'history': <Object?>[
          <String, Object?>{
            'type': 'accepted',
            'at': '2030-01-06T09:00:00+00:00',
            'until': 'soon',
          },
        ],
      }),
    );
    await openAt(tester, '/findings/$acceptedFinding', harness: h);
    expect(tester.takeException(), isNull);
    expect(find.text('Something went wrong.'), findsOneWidget);
  });

  testWidgets('a new or unknown event never stops the detail', (
    WidgetTester tester,
  ) async {
    final Harness h = exceptionsHarness();
    Map<String, Object?> event(String type) => <String, Object?>{
      'type': type,
      'at': '2030-01-06T09:00:00+00:00',
    };
    h.backend.answers['GET /api/findings/$acceptedFinding'] = (
      200,
      openFinding(<String, Object?>{
        'history': <Object?>[event('count_exceeded'), event('something_new')],
      }),
    );
    await openAt(tester, '/findings/$acceptedFinding', harness: h);
    expect(find.text('Open again: more results than marked'), findsOneWidget);
    expect(find.text('Other change'), findsOneWidget);
  });

  testWidgets('dates in force say UTC', (WidgetTester tester) async {
    final Harness h = exceptionsHarness();
    h.backend.answers['GET /api/findings/$acceptedFinding'] = (
      200,
      shared('finding'),
    );
    await openAt(tester, '/findings/$acceptedFinding', harness: h);
    expect(find.text('Accepted until 15 Feb 2030 (UTC)'), findsOneWidget);
    await press(tester, 'See exception');
    expect(find.text('15 Feb 2030 (UTC)'), findsOneWidget);
  });

  testWidgets('a short window with large text scrolls the whole list', (
    WidgetTester tester,
  ) async {
    final Harness h = exceptionsHarness();
    h.backend.answers['GET /api/exceptions'] = (
      200,
      <String, Object?>{
        'hooks': 'unavailable',
        'exceptions': <Object?>[entry(0)],
      },
    );
    await openAt(
      tester,
      '/exceptions',
      harness: h,
      size: const Size(800, 360),
      textScale: 2,
    );
    expect(tester.takeException(), isNull);
  });
}
