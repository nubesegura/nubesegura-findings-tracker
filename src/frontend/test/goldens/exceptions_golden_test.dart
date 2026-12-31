@Tags(<String>['golden'])
library;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import '../support/exceptions.dart';
import '../support/fakes.dart';

/// The screens of the brief, at phone and web widths, light and dark.
void goldens(
  String name, {
  required String path,
  Harness Function() harness = exceptionsHarness,
  void Function(Harness h)? arrange,
  Future<void> Function(WidgetTester tester)? act,
}) {
  for (final (String device, Size size) in <(String, Size)>[
    ('phone', const Size(412, 915)),
    ('web', const Size(1280, 800)),
  ]) {
    for (final ThemeMode mode in <ThemeMode>[ThemeMode.light, ThemeMode.dark]) {
      testWidgets('$name $device ${mode.name}', (WidgetTester tester) async {
        final Harness h = harness();
        arrange?.call(h);
        await open(tester, h, size: size, mode: mode);
        await goTo(tester, path);
        await act?.call(tester);
        await expectLater(
          find.byType(MaterialApp),
          matchesGoldenFile('images/${name}_${device}_${mode.name}.png'),
        );
      });
    }
  }
}

void list(Harness h, String hooks, List<Object?> entries) {
  h.backend.answers['GET /api/exceptions'] = (
    200,
    <String, Object?>{'hooks': hooks, 'exceptions': entries},
  );
}

void main() {
  goldens('exceptions_data', path: '/exceptions');
  goldens(
    'exceptions_empty',
    path: '/exceptions',
    arrange: (Harness h) => list(h, 'off', <Object?>[]),
  );
  goldens(
    'exceptions_no_hooks',
    path: '/exceptions',
    arrange: (Harness h) => list(h, 'unavailable', <Object?>[entry(0)]),
  );
  goldens('exception_in_force', path: '/exceptions/$softwareId');
  goldens(
    'exception_expired',
    path: '/exceptions/$expiredId',
    arrange: (Harness h) =>
        h.backend.answers['GET /api/exceptions/$expiredId'] = (
          200,
          detailOf(entry(2)),
        ),
  );
  goldens(
    'exception_form_filled',
    path: '/findings/$acceptedFinding',
    act: (WidgetTester tester) => press(tester, 'Accept for a time'),
  );
  goldens(
    'exception_change',
    path: '/exceptions/$softwareId',
    act: (WidgetTester tester) async {
      await press(tester, 'Change');
      await write(tester, 'Last day', '2030-02-25');
      await press(tester, 'Review change');
    },
  );
  goldens(
    'mark_false_positive',
    path: '/findings/$secretFinding',
    act: (WidgetTester tester) => press(tester, 'False positive'),
  );
  goldens(
    'mark_revoked',
    path: '/findings/$secretFinding',
    act: (WidgetTester tester) => press(tester, 'Revoked'),
  );
  goldens(
    'finding_accepted',
    path: '/findings/$acceptedFinding',
    arrange: (Harness h) =>
        h.backend.answers['GET /api/findings/$acceptedFinding'] = (
          200,
          shared('finding'),
        ),
  );
  goldens(
    'repositories_no_open',
    path: '/repositories',
    arrange: (Harness h) => h.backend.repositories =
        shared('state')['repositories']! as List<Object?>,
  );

  // The hooks on.
  Harness one() => hookDetail(shared('hooks_detail'));
  goldens('exception_hook', path: '/exceptions/$hookId', harness: one);
  goldens(
    'exception_hook_withdraw',
    path: '/exceptions/$hookId',
    harness: one,
    act: (WidgetTester tester) => press(tester, 'Withdraw'),
  );
  goldens('exceptions_hooks', path: '/exceptions', harness: hooksHarness);
  goldens(
    'exception_form_hook',
    path: '/exceptions/new',
    harness: hooksHarness,
    act: (WidgetTester tester) async {
      await fillHook(
        tester,
        accounts: <String>['111111111111', '222222222222'],
      );
      await press(tester, 'us-west-2');
      // The control, the accounts and the Regions are at the top.
      await tester.ensureVisible(find.text('Checkov'));
      await tester.pumpAndSettle();
    },
  );
  goldens(
    'exception_review_hook',
    path: '/exceptions/new',
    harness: hooksHarness,
    act: (WidgetTester tester) async {
      await fillHook(tester);
      await write(tester, 'Stack name', 'parent-Child-1A2B3C4D5E6F');
      await press(tester, 'us-west-2');
      await press(tester, 'Review exception');
    },
  );
  goldens(
    'exception_result_hook',
    path: '/exceptions/new',
    harness: () => hooksHarness()
      ..backend.once['POST /api/exceptions'] = <(int, Object?)>[
        answer('hooks_writes', 'register'),
        answer('errors', 'duplicate'),
        (502, null),
      ],
    act: (WidgetTester tester) async {
      await fillHook(
        tester,
        accounts: <String>['111111111111', '222222222222'],
      );
      await press(tester, 'us-west-2');
      await press(tester, 'Review exception');
      await press(tester, 'Register 4 exceptions');
    },
  );
  testWidgets('exception_form_hook_360_light_text2x', (
    WidgetTester tester,
  ) async {
    await open(
      tester,
      hooksHarness(),
      size: const Size(360, 800),
      textScale: 2,
    );
    await goTo(tester, '/exceptions/new');
    await fillHook(tester);
    await press(tester, 'us-west-2');
    await expectLater(
      find.byType(MaterialApp),
      matchesGoldenFile('images/exception_form_hook_360_light_text2x.png'),
    );
  });

  for (final (String name, String path, Future<void> Function(WidgetTester) act)
      in <(String, String, Future<void> Function(WidgetTester))>[
        ('exception_hook', '/exceptions/$hookId', (_) async {}),
        (
          'exception_review_hook',
          '/exceptions/new',
          (WidgetTester tester) async {
            await fillHook(tester);
            await press(tester, 'Review exception');
          },
        ),
        (
          'exception_result_hook',
          '/exceptions/new',
          (WidgetTester tester) async {
            await fillHook(tester);
            await press(tester, 'Review exception');
            await press(tester, 'Register exception');
          },
        ),
      ]) {
    testWidgets('${name}_360_light_text2x', (WidgetTester tester) async {
      final Harness h = hookDetail(shared('hooks_detail'))
        ..backend.answers['POST /api/exceptions'] = (502, null);
      await open(tester, h, size: const Size(360, 800), textScale: 2);
      await goTo(tester, path);
      await act(tester);
      await expectLater(
        find.byType(MaterialApp),
        matchesGoldenFile('images/${name}_360_light_text2x.png'),
      );
    });
  }

  // The narrowest phone, also with large text: the labels of the menu and the
  // form.
  for (final (String name, String path, double scale)
      in <(String, String, double)>[
        ('exceptions_data_360_light', '/exceptions', 1),
        ('exceptions_data_360_light_text2x', '/exceptions', 2),
        ('exception_form_360_light_text2x', '/exceptions/new', 2),
      ]) {
    testWidgets(name, (WidgetTester tester) async {
      await open(
        tester,
        exceptionsHarness(),
        size: const Size(360, 800),
        textScale: scale,
      );
      await goTo(tester, path);
      await expectLater(
        find.byType(MaterialApp),
        matchesGoldenFile('images/$name.png'),
      );
    });
  }
}
