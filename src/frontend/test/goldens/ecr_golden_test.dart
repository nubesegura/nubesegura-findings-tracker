@Tags(<String>['golden'])
library;

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import '../support/ecr.dart';
import '../support/fakes.dart';

Future<void> compare(String name) => expectLater(
  find.byType(MaterialApp),
  matchesGoldenFile('images/$name.png'),
);

/// The screens of the brief, at phone and web widths, light and dark.
void goldens(
  String name, {
  String path = '/',
  Harness Function() harness = ecrHarness,
  Future<void> Function(WidgetTester tester)? act,
}) {
  for (final (String device, Size size) in <(String, Size)>[
    ('phone', const Size(412, 915)),
    ('web', const Size(1280, 800)),
  ]) {
    for (final ThemeMode mode in <ThemeMode>[ThemeMode.light, ThemeMode.dark]) {
      testWidgets('$name $device ${mode.name}', (WidgetTester tester) async {
        await open(tester, harness(), size: size, mode: mode);
        if (path != '/') await goTo(tester, path);
        await act?.call(tester);
        await compare('${name}_${device}_${mode.name}');
      });
    }
  }
}

void main() {
  goldens('ecr_repositories');
  goldens(
    'ecr_repositories_old',
    harness: () => ecrRepositories(<String>['demo-ledger', 'demo-portal']),
  );
  goldens('ecr_findings_data', act: openImageFindings);
  goldens(
    'ecr_findings_none',
    harness: () => ecrHarness(findings: 'findings_none'),
    act: openImageFindings,
  );
  for (final (String name, String file, int id) in <(String, String, int)>[
    ('ecr_finding_open', 'finding_open', 1),
    ('ecr_finding_informational', 'finding_informational', 6),
    ('ecr_finding_not_reported', 'finding_not_reported', 8),
    ('ecr_finding_retired', 'finding_image_retired', 9),
  ]) {
    goldens(
      name,
      path: '/findings/${ecrId(id)}',
      harness: () => ecrHarness(detail: file),
    );
  }
  goldens(
    'ecr_scans',
    path: '/scans',
    harness: () => ecrHarness(scans: fewScans()),
  );

  // The narrowest phone with large text.
  for (final (String name, String path) in <(String, String)>[
    ('ecr_repositories_360_light_text2x', '/'),
    ('ecr_finding_360_light_text2x', '/findings/${ecrId(1)}'),
  ]) {
    testWidgets(name, (WidgetTester tester) async {
      await open(
        tester,
        ecrHarness(),
        size: const Size(360, 800),
        textScale: 2,
      );
      if (path != '/') await goTo(tester, path);
      await compare(name);
    });
  }
}
