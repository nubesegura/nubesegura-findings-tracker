@Tags(<String>['golden'])
library;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import '../support/fakes.dart';

void main() {
  const Map<String, Size> devices = <String, Size>{
    'phone': Size(412, 915),
    'web': Size(1280, 800),
  };
  // How each message is reached from a signed-in session.
  final Map<String, Future<void> Function(WidgetTester, Harness)> cases =
      <String, Future<void> Function(WidgetTester, Harness)>{
        'no_access': (_, Harness h) async => h.backend.stateStatus = 403,
        'too_many_requests': (_, Harness h) async =>
            h.backend.stateStatus = 429,
        'unexpected_error': (_, Harness h) async => h.backend.stateStatus = 503,
        'session_ended': (_, Harness h) async => h.browser.elsewhere!(),
        'signed_out': (_, Harness h) async {
          await h.session.signOut();
          h.browser.location = Uri.parse('$site/?signed-out');
          await h.session.start();
        },
        'login_failed': (_, Harness h) async => h.session.reject(),
      };

  for (final MapEntry<String, Future<void> Function(WidgetTester, Harness)> c
      in cases.entries) {
    for (final MapEntry<String, Size> device in devices.entries) {
      for (final ThemeMode mode in <ThemeMode>[
        ThemeMode.light,
        ThemeMode.dark,
      ]) {
        final String name = '${c.key}_${device.key}_${mode.name}';
        testWidgets(name, (WidgetTester tester) async {
          tester.view.physicalSize = device.value;
          tester.view.devicePixelRatio = 1;
          addTearDown(tester.view.reset);
          final Harness h = Harness();
          await h.signedIn();
          await c.value(tester, h);
          await tester.pumpWidget(h.app(mode));
          await tester.pumpAndSettle();

          await expectLater(
            find.byType(MaterialApp),
            matchesGoldenFile('images/$name.png'),
          );
        });
      }
    }
  }
}
