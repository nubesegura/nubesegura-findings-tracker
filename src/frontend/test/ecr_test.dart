import 'package:findings_tracker/api/exceptions.dart';
import 'package:findings_tracker/api/findings.dart';
import 'package:findings_tracker/api/state.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'support/ecr.dart';
import 'support/fakes.dart';

const Size web = Size(1280, 900);

/// Tall enough to build every row of the examples.
const Size tall = Size(1280, 2400);

Map<String, Object?> changed(String file, Map<String, Object?> changes) =>
    <String, Object?>{...ecr(file), ...changes};

Future<void> openDetail(
  WidgetTester tester,
  Map<String, Object?> detail, {
  Size size = web,
  Harness? harness,
}) async {
  final Harness h = harness ?? ecrHarness();
  final String id = detail['finding_id']! as String;
  h.backend.answers['GET /api/findings/$id'] = (200, detail);
  await open(tester, h, size: size);
  await goTo(tester, '/findings/$id');
}

void main() {
  test('the link is only of a whole CVE identifier of an image', () {
    Uri? link(String rule, [String tool = 'ecr']) => Finding.fromJson(
      changed('finding_open', <String, Object?>{
        'rule': rule,
        'tool': tool,
        'file': 'requirements.txt',
      }),
    ).cvePage;

    expect(
      link('CVE-2099-0001'),
      Uri.parse('https://nvd.nist.gov/vuln/detail/CVE-2099-0001'),
    );
    for (final String rule in <String>[
      'CVE-2099-0003-demo',
      'CVE-2099-001',
      'CVE-2099-0001\n',
      'xCVE-2099-0001',
      'GHSA-demo-demo-demo',
    ]) {
      expect(link(rule), isNull, reason: rule);
    }
    expect(link('CVE-2099-0001', 'pip-audit'), isNull);
  });

  test('only a finding of an image can come without a file', () {
    expect(
      () => Finding.fromJson(
        changed('finding_open', <String, Object?>{'tool': 'pip-audit'}),
      ),
      throwsFormatException,
    );
  });

  test('the new fields can be missing', () {
    final Map<String, Object?> old = ecr('finding_open')
      ..remove('image')
      ..remove('image_commit')
      ..remove('image_digest')
      ..remove('image_scanned_at');
    expect(FindingDetail.fromJson(old).finding.image, isNull);
    expect(FindingDetail.fromJson(old).imageCommit, isNull);

    // A repository as a server without images sends it.
    final RepositoryStatus status = RepositoryStatus.fromJson(
      repository('demo-web', 'no_findings'),
    );
    expect(status.open[Severity.informational], 0);
  });

  test('a finding of an image printed by a scan is not marked', () {
    expect(PastedFinding.parse('{"version":1,"tool":"ecr"}'), isNull);
  });

  testWidgets('repositories say the coverage, the failure and the age', (
    WidgetTester tester,
  ) async {
    await open(tester, ecrHarness(), size: tall);

    // Every repository registered for the images, and no other.
    expect(find.text(coverage), findsNWidgets(4));
    expect(find.text('Scan failed: no image found'), findsOneWidget);
    expect(
      find.text(
        'Last successful scan: 18 Jan 2030. It is more than 48 hours old.',
      ),
      findsOneWidget,
    );
    expect(find.text('1 Informational'), findsOneWidget);
    expect(find.text('0 Informational'), findsNothing);
  });

  testWidgets('the findings of the tool keep the coverage note when empty', (
    WidgetTester tester,
  ) async {
    await open(
      tester,
      ecrHarness(findings: 'findings_none'),
      size: const Size(412, 915),
    );
    await openImageFindings(tester);

    expect(find.text(coverage), findsOneWidget);
    expect(find.textContaining('No open findings.'), findsOneWidget);
  });

  testWidgets('a row has identifier, package and image', (
    WidgetTester tester,
  ) async {
    await open(tester, ecrHarness(), size: tall);
    await openImageFindings(tester);

    expect(find.text('CVE-2099-0001'), findsOneWidget);
    expect(find.text('samplelib 1.2.3'), findsWidgets);
    expect(find.text('Package not given'), findsOneWidget);
    expect(find.text('ecr-useast2-demo-shop-worker-org'), findsWidgets);
    await tester.tap(find.widgetWithText(OutlinedButton, 'Severity'));
    await tester.pumpAndSettle();
    expect(
      find.widgetWithText(MenuItemButton, 'Informational'),
      findsOneWidget,
    );
  });

  testWidgets('a finding shows its image and links its CVE, nothing else', (
    WidgetTester tester,
  ) async {
    final Harness h = ecrHarness();
    final List<String> copied = <String>[];
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (MethodCall call) async {
        if (call.method == 'Clipboard.setData') {
          copied.add(
            (call.arguments as Map<Object?, Object?>)['text']! as String,
          );
        }
        return null;
      },
    );
    await openDetail(tester, ecr('finding_open'), harness: h);

    for (final String text in <String>[
      'ecr-useast2-demo-shop-api-org',
      'samplelib 1.2.3',
      'a1a1a1a',
      'sha256:0f0f0f0f0f0f',
      '21 Jan 2030 07:20 UTC',
      'run at commit d4d4d4d',
      'Exceptions are not available for images',
    ]) {
      expect(find.text(text), findsOneWidget, reason: text);
    }
    expect(find.text('Not given by this scan'), findsNWidgets(2));
    expect(find.text('Accept for a time'), findsNothing);
    expect(find.text('False positive'), findsNothing);

    await tester.tap(find.text('Copy').first);
    await tester.pumpAndSettle();
    expect(copied, <String>['a1' * 20]);

    expect(
      find.bySemanticsLabel('View CVE, opens in a new tab'),
      findsOneWidget,
    );
    await tester.tap(find.text('View CVE'));
    expect(h.browser.opened, <Uri>[
      Uri.parse('https://nvd.nist.gov/vuln/detail/CVE-2099-0001'),
    ]);
  });

  testWidgets('without package nor whole CVE there is no link', (
    WidgetTester tester,
  ) async {
    await openDetail(tester, ecr('finding_informational'));

    expect(find.text('Package not given'), findsOneWidget);
    expect(find.text('Informational'), findsOneWidget);
    expect(find.text('View CVE'), findsNothing);
  });

  testWidgets('a closed finding says why it was closed', (
    WidgetTester tester,
  ) async {
    await openDetail(tester, ecr('finding_not_reported'));
    expect(
      find.text(
        'The scan of the current image does not have it. It may have been '
        'corrected, or its source may have withdrawn it.',
      ),
      findsOneWidget,
    );
    expect(find.text('Exceptions are not available for images'), findsNothing);
  });

  testWidgets('a retired image is not said to be corrected', (
    WidgetTester tester,
  ) async {
    await openDetail(tester, ecr('finding_image_retired'));
    // The state at the top and the event of the history.
    expect(find.text('Image no longer published'), findsNWidgets(2));
    expect(find.text('No longer reported'), findsNothing);
    expect(
      find.text('The portal does not know if it is still running somewhere.'),
      findsOneWidget,
    );
  });

  testWidgets('a finding closed again shows the last cause', (
    WidgetTester tester,
  ) async {
    final Map<String, Object?> retired = ecr('finding_image_retired');
    final List<Object?> history = retired['history']! as List<Object?>;
    final Map<String, Object?> closed = history.last! as Map<String, Object?>;
    await openDetail(tester, <String, Object?>{
      ...retired,
      'history': <Object?>[
        ...history,
        <String, Object?>{...closed, 'type': 'reopened', 'cause': null},
        <String, Object?>{...closed, 'cause': null},
      ],
    });

    // The top and the last closing; the earlier one keeps its own cause.
    expect(find.text('No longer reported'), findsNWidgets(2));
    expect(find.text('Image no longer published'), findsOneWidget);
  });

  testWidgets('each failed scan says its reason', (WidgetTester tester) async {
    await open(tester, ecrHarness(), size: tall);
    await goTo(tester, '/scans');

    for (final String reason in <String>[
      'no image found',
      'the scan did not finish in time',
      'ECR could not scan this image',
      'ECR does not support this image',
      'the last result is more than 48 hours old',
      'the result is not complete',
      'there are too many findings or images',
      'the registry could not be read',
    ]) {
      expect(find.text('Scan failed: $reason'), findsOneWidget, reason: reason);
    }
    // The two reasons without words of their own.
    expect(find.text('Scan failed'), findsNWidgets(2));
    // Only under "No findings".
    expect(find.text(coverage), findsOneWidget);
  });

  testWidgets('a repository only of images is not offered in the form', (
    WidgetTester tester,
  ) async {
    final Harness h = ecrHarness();
    h.backend.answers['GET /api/exception-form'] = (200, ecr('exception_form'));
    await open(tester, h, size: tall);
    await goTo(tester, '/exceptions/new');
    await tester.tap(find.text('Software'));
    await tester.pumpAndSettle();
    await tester.tap(find.widgetWithText(OutlinedButton, 'Repository'));
    await tester.pumpAndSettle();

    expect(find.widgetWithText(MenuItemButton, 'demo-shop'), findsOneWidget);
    expect(find.widgetWithText(MenuItemButton, 'demo-batch'), findsNothing);
  });
}
