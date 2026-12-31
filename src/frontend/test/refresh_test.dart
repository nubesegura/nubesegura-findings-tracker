/// What stays open is asked again after a write, and the button "Refresh".
library;

import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'exceptions_test.dart' show fillSoftware;
import 'screens_test.dart' show web;
import 'support/exceptions.dart';
import 'support/fakes.dart';

const String list = '/api/exceptions';
const String changePath = '/api/exceptions/$softwareId/change';
const String newPackage = 'otherlib';

int asked(Harness h, String path) =>
    h.backend.to(path).where((r) => r.method == 'GET').length;

/// From now on the list has one exception more, with [newPackage].
void addException(Harness h) {
  final List<Object?> entries = <Object?>[
    ...shared('list')['exceptions']! as List<Object?>,
    entry(0, <String, Object?>{
      'id': '44444444444444444444444444444444',
      'scope': <String, Object?>{
        'package': newPackage,
        'identifiers': <String>['SAMPLE-2030-0009'],
      },
    }),
  ];
  h.backend.answers['GET $list'] = (
    200,
    <String, Object?>{...shared('list'), 'exceptions': entries},
  );
}

String manyId(int n) => '$n'.padLeft(32, '5');

/// A list longer than the window.
Map<String, Object?> many(int count) => <String, Object?>{
  ...shared('list'),
  'exceptions': <Object?>[
    for (int n = 0; n < count; n++)
      entry(0, <String, Object?>{
        'id': manyId(n),
        'scope': <String, Object?>{'package': 'lib$n'},
      }),
  ],
};

Future<Harness> openList(WidgetTester tester, [Harness? harness]) async {
  final Harness h = harness ?? exceptionsHarness();
  await open(tester, h, size: web);
  await press(tester, 'Exceptions');
  return h;
}

/// Changes the last day of the exception that is open.
Future<void> change(WidgetTester tester) async {
  await press(tester, 'Change');
  await write(tester, 'Last day', '2030-02-25');
  await press(tester, 'Review change');
  await press(tester, 'Save change');
}

Finder get refresh => find.byTooltip('Refresh');

bool enabled(WidgetTester tester) =>
    tester
        .widget<IconButton>(
          find.ancestor(of: refresh, matching: find.byType(IconButton)),
        )
        .onPressed !=
    null;

Future<void> pressRefresh(WidgetTester tester) async {
  await tester.tap(refresh);
  await tester.pumpAndSettle();
}

void main() {
  group('after a write', () {
    for (final (String name, (int, Object?) result)
        in <(String, (int, Object?))>[
          ('done', (200, entry(0))),
          ('not confirmed', (500, <String, Object?>{})),
          ('without an answer', (0, null)),
        ]) {
      testWidgets('a change $name asks for the list again', (
        WidgetTester tester,
      ) async {
        final Harness h = exceptionsHarness();
        h.backend.answers['POST $changePath'] = result;
        await openList(tester, h);
        await write(tester, 'Search', 'lib');
        await tester.tap(find.textContaining('SAMPLE-2030-0001'));
        await tester.pumpAndSettle();
        addException(h);
        await change(tester);
        await tester.tap(find.byType(BackButton));
        await tester.pumpAndSettle();

        expect(asked(h, list), 2);
        // The search stays.
        expect(find.widgetWithText(TextField, 'lib'), findsOneWidget);
        expect(find.textContaining('SAMPLE-2030-0009'), findsOneWidget);
      });
    }

    for (final String name in <String>[
      'changed',
      'duplicate',
      'covered',
      'not_found',
    ]) {
      testWidgets('the answer $name asks for the list again', (
        WidgetTester tester,
      ) async {
        final Harness h = exceptionsHarness();
        h.backend.answers['POST $changePath'] = answer('errors', name);
        await openList(tester, h);
        await press(tester, 'SAMPLE-2030-0001');
        await change(tester);
        expect(asked(h, list), 2);
      });
    }

    for (final (String name, (int, Object?) result)
        in <(String, (int, Object?))>[
          ('not valid', answer('errors', 'not_valid')),
          ('forbidden', answer('errors', 'forbidden')),
          ('too many requests', (429, <String, Object?>{})),
        ]) {
      testWidgets('the answer $name asks for nothing', (
        WidgetTester tester,
      ) async {
        final Harness h = exceptionsHarness();
        h.backend.answers['POST $changePath'] = result;
        await openList(tester, h);
        await press(tester, 'SAMPLE-2030-0001');
        await change(tester);
        expect(asked(h, list), 1);
      });
    }

    testWidgets('a review that finds an equal one asks for the list again', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/exceptions/review'] = answer(
        'errors',
        'duplicate',
      );
      await openList(tester, h);
      await press(tester, 'New exception');
      await fillSoftware(tester);
      // The form reads the list too, to know whether hooks can be written.
      final int before = asked(h, list);
      await press(tester, 'Review exception');
      expect(asked(h, list), before + 1);
    });

    testWidgets('a refused change, or none, asks for nothing', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST $changePath'] = answer('errors', 'unavailable');
      await openList(tester, h);
      await press(tester, 'SAMPLE-2030-0001');
      await change(tester);
      // Back to the fields, and then out of the change.
      await tester.tap(find.byType(BackButton));
      await tester.pumpAndSettle();
      await tester.tap(find.byType(BackButton));
      await tester.pumpAndSettle();
      await press(tester, 'Discard');
      await tester.tap(find.byType(BackButton));
      await tester.pumpAndSettle();
      expect(asked(h, list), 1);
    });

    testWidgets('an undone mark asks again, also for who goes back', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['GET $list/$revokedId'] = (200, detailOf(entry(1)));
      h.backend.answers['POST /api/marks/$revokedId/undo'] = answer(
        'writes',
        'undo',
      );
      await openList(tester, h);
      await goTo(tester, '/exceptions/$revokedId');
      await press(tester, 'Undo');
      await press(tester, 'Undo mark');
      expect(asked(h, list), 2);
      await tester.binding.handlePopRoute();
      await tester.pumpAndSettle();
      expect(asked(h, list), 2);
    });

    testWidgets('a mark set from a finding shows fresh finding and list', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/marks'] = (201, entry(1));
      await open(tester, h, size: web);
      const String finding = '/api/findings/$secretFinding';
      await goTo(tester, '/findings/$secretFinding');
      await press(tester, 'False positive');
      await write(tester, 'Reason', 'A sample value.');
      addException(h);
      await press(tester, 'It is not real');
      await press(tester, 'Mark');
      final int before = asked(h, finding);
      // The list under the form was asked when it opened and after the write.
      expect(asked(h, list), 2);
      final int findings = asked(h, '/api/findings');
      // The button back of the browser.
      await goTo(tester, '/findings/$secretFinding');
      expect(asked(h, finding), before + 1);
      // The list under the finding is a new one, so it is fresh too.
      expect(asked(h, '/api/findings'), findings + 1);
      await tester.tap(find.byType(BackButton));
      await tester.pumpAndSettle();
      final int repositories = asked(h, '/api/state');
      await press(tester, 'Repositories');
      expect(asked(h, '/api/state'), repositories + 1);
    });

    testWidgets('a registration shows on the list behind its link', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['POST /api/exceptions'] = (201, entry(0));
      await openList(tester, h);
      await press(tester, 'New exception');
      await fillSoftware(tester);
      await press(tester, 'Review exception');
      // The form reads the list too, to know whether hooks can be written.
      final int before = asked(h, list);
      addException(h);
      await press(tester, 'Register exception');
      await press(tester, 'Go to exceptions');
      expect(asked(h, list), before + 1);
      expect(find.textContaining('SAMPLE-2030-0009'), findsOneWidget);
    });

    testWidgets('a withdrawal keeps the place and the filters of the list', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['GET $list'] = (200, many(40));
      h.backend.answers['GET $list/${manyId(30)}'] = (
        200,
        detailOf(entry(0, <String, Object?>{'id': manyId(30)})),
      );
      h.backend.answers['POST /api/exceptions/${manyId(30)}/withdraw'] = answer(
        'writes',
        'withdraw',
      );
      await openList(tester, h);
      await write(tester, 'Search', 'lib');
      await tester.scrollUntilVisible(
        find.textContaining('lib30'),
        200,
        scrollable: find.byType(Scrollable).last,
      );
      await tester.pumpAndSettle();
      final double top = tester.getTopLeft(find.textContaining('lib30')).dy;
      await tester.tap(find.textContaining('lib30'));
      await tester.pumpAndSettle();
      await press(tester, 'Withdraw');
      await press(tester, 'Withdraw exception');
      await tester.tap(find.byType(BackButton));
      await tester.pumpAndSettle();
      expect(asked(h, list), 2);
      expect(tester.getTopLeft(find.textContaining('lib30')).dy, top);
      expect(find.widgetWithText(TextField, 'lib'), findsOneWidget);
    });

    testWidgets('a batch of hooks asks for the list once, after the last', (
      WidgetTester tester,
    ) async {
      final Harness h = hooksHarness();
      h.backend.answers['POST /api/exceptions'] = (201, entry(0));
      await openList(tester, h);
      await press(tester, 'New exception');
      await fillHook(
        tester,
        accounts: <String>['111111111111', '222222222222'],
      );
      await press(tester, 'Review exception');
      final int before = asked(h, list);
      await press(tester, 'Register 2 exceptions');
      expect(bodies(h, list), hasLength(2));
      expect(asked(h, list), before + 1);
      final List<String> sent = <String>[
        for (final r in h.backend.to(list)) r.method,
      ];
      expect(sent.lastIndexOf('GET'), greaterThan(sent.lastIndexOf('POST')));
    });

    testWidgets('a list still loading is asked for again', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      await openList(tester, h);
      final Completer<void> gate = Completer<void>();
      h.backend.gates['GET $list'] = gate;
      h.api.outdated.value++;
      h.api.outdated.value++;
      await tester.pump();
      expect(asked(h, list), 3);
      expect(enabled(tester), isFalse);
      gate.complete();
      await tester.pumpAndSettle();
      expect(enabled(tester), isTrue);
    });
  });

  group('the button Refresh', () {
    testWidgets('asks no following page while it loads, and then does', (
      WidgetTester tester,
    ) async {
      final Harness h = Harness();
      h.backend.findingPages = <List<Object?>>[
        <Object?>[finding(1, rule: 'SC-FIRST')],
        <Object?>[finding(2, rule: 'SC-SECOND')],
      ];
      await open(tester, h, size: web);
      const String key = 'GET /api/findings';
      final Completer<void> first = Completer<void>();
      final Completer<void> following = Completer<void>();
      final Completer<void> again = Completer<void>();
      h.backend.gates[key] = first;
      await tester.tap(find.text('Findings'));
      await tester.pump();
      h.backend.gates[key] = following;
      first.complete();
      await tester.pump();
      await tester.pump();
      h.backend.gates[key] = again;
      await tester.tap(refresh);
      await tester.pump();
      final int before = asked(h, '/api/findings');
      h.backend.gates.remove(key);
      following.complete();
      await tester.pump();
      await tester.pump();
      expect(asked(h, '/api/findings'), before);
      again.complete();
      await tester.pumpAndSettle();
      expect(find.text('SC-SECOND'), findsOneWidget);
    });

    testWidgets('a failure fits a short window with large text', (
      WidgetTester tester,
    ) async {
      final Harness h = Harness();
      await open(tester, h, size: const Size(640, 360), textScale: 2);
      await goTo(tester, '/findings');
      h.backend.once['GET /api/findings'] = <(int, Object?)>[
        (500, <String, Object?>{'reference': 'ref-1234'}),
      ];
      await pressRefresh(tester);
      expect(find.textContaining('ref-1234'), findsOneWidget);
      expect(tester.takeException(), isNull);
    });

    testWidgets('keeps the data while it loads and after an error', (
      WidgetTester tester,
    ) async {
      final Harness h = await openList(tester);
      final Completer<void> gate = Completer<void>();
      h.backend.gates['GET $list'] = gate;
      h.backend.once['GET $list'] = <(int, Object?)>[(500, null)];
      await tester.tap(refresh);
      await tester.pump();
      expect(enabled(tester), isFalse);
      expect(find.textContaining('SAMPLE-2030-0001'), findsOneWidget);
      gate.complete();
      await tester.pumpAndSettle();
      expect(find.textContaining('Something went wrong'), findsOneWidget);
      expect(find.textContaining('SAMPLE-2030-0001'), findsOneWidget);
      addException(h);
      await press(tester, 'Try again');
      expect(find.textContaining('Something went wrong'), findsNothing);
      expect(find.textContaining('SAMPLE-2030-0009'), findsOneWidget);
    });

    testWidgets('removes the data after a refusal of access, and goes away', (
      WidgetTester tester,
    ) async {
      final Harness h = await openList(tester);
      h.backend.answers['GET $list'] = (403, null);
      await pressRefresh(tester);
      expect(find.textContaining('SAMPLE-2030-0001'), findsNothing);
      expect(refresh, findsNothing);
    });

    for (final (String menu, String path) in <(String, String)>[
      ('Findings', '/api/findings'),
      ('Scans', '/api/scans'),
    ]) {
      testWidgets('of $menu starts from the first page and keeps the data', (
        WidgetTester tester,
      ) async {
        final Harness h = Harness();
        await open(tester, h, size: web);
        await press(tester, menu);
        final int first = asked(h, path);
        final int repositories = asked(h, '/api/state');
        await pressRefresh(tester);
        expect(asked(h, path), first + 1);
        expect(asked(h, '/api/state'), repositories + 1);
        expect(h.backend.to(path).last.url.query, isNot(contains('cursor')));

        h.backend.once['GET $path'] = <(int, Object?)>[(500, null)];
        await pressRefresh(tester);
        expect(find.textContaining('Something went wrong'), findsOneWidget);
        expect(find.text('demo-web'), findsWidgets);
        await press(tester, 'Try again');
        expect(find.textContaining('Something went wrong'), findsNothing);

        h.backend.once['GET /api/state'] = <(int, Object?)>[(500, null)];
        await pressRefresh(tester);
        expect(find.textContaining('Something went wrong'), findsOneWidget);
        expect(find.text('demo-web'), findsWidgets);
      });
    }
  });
}
