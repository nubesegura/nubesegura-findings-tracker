@Tags(<String>['golden'])
library;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import '../support/fakes.dart';

/// Opens a screen as the wireframes draw it and compares it, at phone and web
/// widths, light and dark.
void goldens(
  String name, {
  required String path,
  void Function(Harness h)? arrange,
  Future<void> Function(WidgetTester tester, Size size)? act,
}) {
  for (final (String device, Size size) in <(String, Size)>[
    ('phone', const Size(412, 915)),
    ('web', const Size(1280, 800)),
  ]) {
    for (final ThemeMode mode in <ThemeMode>[ThemeMode.light, ThemeMode.dark]) {
      testWidgets('$name $device ${mode.name}', (WidgetTester tester) async {
        final Harness h = Harness();
        arrange?.call(h);
        await open(tester, h, size: size, mode: mode);
        await goTo(tester, path);
        await act?.call(tester, size);
        await expectLater(
          find.byType(MaterialApp),
          matchesGoldenFile('images/${name}_${device}_${mode.name}.png'),
        );
      });
    }
  }
}

void main() {
  goldens('findings_data', path: '/findings');
  goldens(
    'findings_none',
    path: '/findings',
    arrange: (Harness h) =>
        h.backend.findingPages = <List<Object?>>[<Object?>[]],
  );
  goldens(
    'findings_no_matches',
    path: '/findings',
    act: (WidgetTester tester, Size size) async {
      final bool phone = size.width < 600;
      if (phone) {
        await tester.tap(find.text('Filters'));
        await tester.pumpAndSettle();
      }
      await tester.tap(find.widgetWithText(OutlinedButton, 'Severity'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(MenuItemButton, 'Low'));
      await tester.pumpAndSettle();
      if (phone) {
        await tester.tapAt(const Offset(10, 10));
        await tester.pumpAndSettle();
      }
    },
  );
  goldens('finding_reopened', path: '/findings/${findingId(2)}');
  goldens(
    'finding_solved',
    path: '/findings/${findingId(4)}',
    arrange: (Harness h) => h.backend.detail = solvedDetail(),
  );
  goldens('scans', path: '/scans');

  // The narrowest phone: the three labels of the menu and the longest rows.
  for (final (String name, String path, double scale)
      in <(String, String, double)>[
        ('findings_data_360_light', '/findings', 1),
        ('findings_data_360_light_text2x', '/findings', 2),
      ]) {
    testWidgets(name, (WidgetTester tester) async {
      await open(
        tester,
        Harness(),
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
