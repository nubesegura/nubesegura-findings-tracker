@Tags(<String>['golden'])
library;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import '../support/fakes.dart';

Future<void> matches(String name) => expectLater(
  find.byType(MaterialApp),
  matchesGoldenFile('images/repositories_$name.png'),
);

void main() {
  const Size phone = Size(412, 915);
  const Size narrow = Size(360, 800);
  const Size web = Size(1280, 800);

  for (final (String name, Size size, double scale, ThemeMode mode)
      in <(String, Size, double, ThemeMode)>[
        ('data_phone_light', phone, 1, ThemeMode.light),
        ('data_phone_dark', phone, 1, ThemeMode.dark),
        ('data_web_light', web, 1, ThemeMode.light),
        ('data_web_dark', web, 1, ThemeMode.dark),
        ('data_phone_light_text2x', phone, 2, ThemeMode.light),
        ('data_360_light', narrow, 1, ThemeMode.light),
        ('data_360_light_text2x', narrow, 2, ThemeMode.light),
      ]) {
    testWidgets(name, (WidgetTester tester) async {
      await open(tester, Harness(), size: size, textScale: scale, mode: mode);
      await matches(name);
    });
  }

  // A 429 over data that was already on screen.
  for (final (String name, Size size) in <(String, Size)>[
    ('throttled_phone_light', phone),
    ('throttled_web_light', web),
  ]) {
    testWidgets(name, (WidgetTester tester) async {
      final Harness h = Harness();
      await open(tester, h, size: size);
      h.backend.stateStatus = 429;
      await tester.pump(const Duration(minutes: 5));
      await tester.pumpAndSettle();
      await matches(name);
    });
  }
}
