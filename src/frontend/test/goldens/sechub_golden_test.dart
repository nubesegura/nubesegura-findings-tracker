@Tags(<String>['golden'])
library;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import '../support/fakes.dart';
import '../support/sechub.dart';

Harness five() =>
    sechubHarness()..backend.answers['GET /api/accounts'] = (200, fiveStates());

Harness accounts(String file) {
  final Harness h = sechubHarness();
  serve(h, '/api/accounts', file);
  return h;
}

/// The screens of the brief, at phone and web widths, light and dark.
void goldens(
  String name, {
  required String path,
  Harness Function() harness = sechubHarness,
}) {
  for (final (String device, Size size) in <(String, Size)>[
    ('phone', const Size(412, 915)),
    ('web', const Size(1280, 800)),
  ]) {
    for (final ThemeMode mode in <ThemeMode>[ThemeMode.light, ThemeMode.dark]) {
      testWidgets('$name $device ${mode.name}', (WidgetTester tester) async {
        await open(tester, harness(), size: size, mode: mode);
        await goTo(tester, path);
        await expectLater(
          find.byType(MaterialApp),
          matchesGoldenFile('images/${name}_${device}_${mode.name}.png'),
        );
      });
    }
  }
}

void main() {
  goldens('accounts_data', path: '/accounts', harness: five);
  goldens(
    'accounts_old',
    path: '/accounts',
    harness: () => accounts('accounts_old'),
  );
  goldens(
    'accounts_failed',
    path: '/accounts',
    harness: () => accounts('accounts_report_failed'),
  );
  goldens(
    'accounts_no_report',
    path: '/accounts',
    harness: () => accounts('accounts_no_report'),
  );
  goldens('failures_data', path: '/failures');
  goldens(
    'failures_none',
    path: '/failures',
    harness: () {
      final Harness h = sechubHarness();
      serve(h, '/api/failures', 'failures_none');
      return h;
    },
  );
  goldens('failure_overdue', path: '/failures/$openId');
  goldens('failure_not_evaluated', path: '/failures/$notEvaluatedId');
  goldens('failure_suppressed', path: '/failures/$suppressedId');
  goldens('failure_not_reported', path: '/failures/$notReportedId');

  // The narrowest phone: the five labels of the menu, also with large text.
  for (final (String name, String path, Harness Function() harness, double s)
      in <(String, String, Harness Function(), double)>[
        ('accounts_data_360_light', '/accounts', five, 1),
        ('accounts_data_360_light_text2x', '/accounts', five, 2),
        (
          'failure_overdue_360_light_text2x',
          '/failures/$openId',
          sechubHarness,
          2,
        ),
        ('failures_data_360_light_text2x', '/failures', sechubHarness, 2),
      ]) {
    testWidgets(name, (WidgetTester tester) async {
      await open(tester, harness(), size: const Size(360, 800), textScale: s);
      await goTo(tester, path);
      await expectLater(
        find.byType(MaterialApp),
        matchesGoldenFile('images/$name.png'),
      );
    });
  }
}
