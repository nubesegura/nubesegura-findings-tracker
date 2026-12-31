@Tags(<String>['golden'])
library;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import '../support/exceptions.dart';
import '../support/fakes.dart';

/// The screens of the brief, at phone and web widths, light and dark. Those of
/// the hooks arrive with their milestone.
void goldens(
  String name, {
  required String path,
  void Function(Harness h)? arrange,
  Future<void> Function(WidgetTester tester)? act,
}) {
  for (final (String device, Size size) in <(String, Size)>[
    ('phone', const Size(412, 915)),
    ('web', const Size(1280, 800)),
  ]) {
    for (final ThemeMode mode in <ThemeMode>[ThemeMode.light, ThemeMode.dark]) {
      testWidgets('$name $device ${mode.name}', (WidgetTester tester) async {
        final Harness h = exceptionsHarness();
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
