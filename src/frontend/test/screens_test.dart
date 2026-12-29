import 'dart:async';

import 'package:findings_tracker/ui/keyboard_list.dart';
import 'package:flutter/gestures.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';

import 'support/fakes.dart';

const Size web = Size(1280, 800);
const Size narrow = Size(360, 800);
const String noAccess =
    'Your user has no access to this portal. Contact SecOps.';
const String throttled = 'Too many requests. Try again in a moment.';

Map<String, String> lastQuery(Harness h, String path) =>
    h.backend.to(path).last.url.queryParameters;

/// Opens the site on a screen of the menu or on one finding.
Future<Harness> openAt(
  WidgetTester tester,
  String path, {
  Harness? harness,
  Size size = web,
  double textScale = 1,
}) async {
  final Harness h = harness ?? Harness();
  await open(tester, h, size: size, textScale: textScale);
  await goTo(tester, path);
  return h;
}

Future<void> choose(WidgetTester tester, String menu, String option) async {
  await tester.tap(find.widgetWithText(OutlinedButton, menu));
  await tester.pumpAndSettle();
  await tester.tap(find.widgetWithText(MenuItemButton, option));
  await tester.pumpAndSettle();
}

/// Text of a report is shown, and nothing in it can be pressed as a link.
void expectPlain(WidgetTester tester, String text) {
  final RenderParagraph shown = tester.renderObject(find.text(text).first);
  shown.text.visitChildren((InlineSpan span) {
    expect((span as TextSpan).recognizer, isNot(isA<GestureRecognizer>()));
    return true;
  });
}

void main() {
  group('menu and repositories', () {
    testWidgets('the menu is a rail on a wide window and a bar on a phone', (
      WidgetTester tester,
    ) async {
      await open(tester, Harness(), size: web);
      expect(find.byType(NavigationRail), findsOneWidget);
      expect(find.byType(NavigationBar), findsNothing);

      tester.view.physicalSize = narrow;
      await tester.pumpAndSettle();
      expect(find.byType(NavigationBar), findsOneWidget);
      await tester.tap(find.text('Scans'));
      await tester.pumpAndSettle();
      expect(find.text('Download report'), findsOneWidget);
    });

    testWidgets('a repository and a tool open their findings', (
      WidgetTester tester,
    ) async {
      final Harness h = Harness();
      await open(tester, h, size: web);

      await tester.tap(find.text('demo-web'));
      await tester.pumpAndSettle();
      expect(lastQuery(h, '/api/findings'), <String, String>{
        'repository': '900001',
      });
      expect(find.text('Repository: demo-web'), findsOneWidget);

      await tester.tap(find.text('Repositories'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('pip-audit').first);
      await tester.pumpAndSettle();
      expect(lastQuery(h, '/api/findings'), <String, String>{
        'repository': '900001',
        'tool': 'pip-audit',
      });

      // The menu opens the whole list.
      await tester.tap(find.text('Repositories'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Findings'));
      await tester.pumpAndSettle();
      expect(lastQuery(h, '/api/findings'), isEmpty);
    });

    testWidgets('an address with a query loses it', (WidgetTester t) async {
      final Harness h = await openAt(t, '/findings?repository=900001');
      expect(lastQuery(h, '/api/findings'), isEmpty);
    });
  });

  group('findings', () {
    testWidgets('lists what the server sends, with the count', (
      WidgetTester tester,
    ) async {
      await openAt(tester, '/findings');

      expect(find.text('generic-api-key'), findsOneWidget);
      expect(find.text('samplelib 1.0.0'), findsOneWidget);
      expect(find.text('13 days'), findsOneWidget);
      expect(find.text('Overdue'), findsOneWidget);
      expect(find.text('No severity'), findsOneWidget);
      expect(find.text('3 findings'), findsOneWidget);
      expect(
        tester.getSemantics(find.text('generic-api-key')),
        isSemantics(isButton: true),
      );
      // No control edits or closes a finding.
      for (final String word in <String>[
        'Close',
        'Accept',
        'Assign',
        'Fixed',
      ]) {
        expect(find.textContaining(word), findsNothing);
      }
    });

    testWidgets('each filter asks the server and Clear removes them', (
      WidgetTester tester,
    ) async {
      final Harness h = await openAt(tester, '/findings');

      await choose(tester, 'Repository', 'demo-api');
      await choose(tester, 'Tool', 'gitleaks');
      await choose(tester, 'Severity', 'No severity');
      await choose(tester, 'State: Open and reopened', 'No longer reported');
      expect(lastQuery(h, '/api/findings'), <String, String>{
        'repository': '900004',
        'tool': 'gitleaks',
        'severity': 'no_severity',
        'state': 'solved',
      });

      await tester.tap(find.text('Clear'));
      await tester.pumpAndSettle();
      expect(lastQuery(h, '/api/findings'), isEmpty);
    });

    testWidgets('a phone keeps the filters in a sheet', (
      WidgetTester tester,
    ) async {
      final Harness h = await openAt(tester, '/findings', size: narrow);

      await tester.tap(find.text('Filters'));
      await tester.pumpAndSettle();
      await choose(tester, 'Severity', 'High');

      expect(lastQuery(h, '/api/findings'), <String, String>{
        'severity': 'high',
      });
      expect(find.text('Severity: High'), findsOneWidget);
      expect(find.text('Filters (1)'), findsOneWidget);
    });

    testWidgets('without open findings it says whether scans are missing', (
      WidgetTester tester,
    ) async {
      final Harness h = Harness()
        ..backend.findingPages = <List<Object?>>[<Object?>[]];
      await openAt(tester, '/findings', harness: h);

      expect(
        find.text(
          'No open findings. Change the State filter to see earlier ones.'
          '\n\nSome scans are missing. See Repositories.',
        ),
        findsOneWidget,
      );

      // Every tool of this repository finished.
      h.backend.repositories = <Object?>[
        repository(
          'demo-web',
          'no_findings',
          tools: <Object?>[
            tool('checkov', 'finished', at: '2026-12-22T10:05:00Z'),
          ],
        ),
      ];
      await tester.pump(const Duration(minutes: 5));
      await tester.pumpAndSettle();
      expect(find.textContaining('Some scans are missing'), findsNothing);

      await choose(tester, 'Severity', 'Low');
      expect(
        find.text('No findings match. Clear the filters.'),
        findsOneWidget,
      );
    });

    testWidgets('"none" is not said without knowing the scans', (
      WidgetTester tester,
    ) async {
      final Harness h = Harness()
        ..backend.findingPages = <List<Object?>>[<Object?>[]];
      await open(tester, h, size: web);
      h.backend.stateStatus = 503;
      await goTo(tester, '/findings');

      expect(find.textContaining('No open findings'), findsNothing);
      expect(find.textContaining('ref-1234'), findsOneWidget);
    });

    testWidgets('loads the following page at the end of the list', (
      WidgetTester tester,
    ) async {
      final List<Object?> all = <Object?>[
        for (int i = 1; i <= 45; i++) finding(i, rule: 'RULE-$i'),
      ];
      final Harness h = Harness()
        ..backend.findingPages = <List<Object?>>[
          all.sublist(0, 20),
          // A row that moved between two requests comes twice.
          all.sublist(19, 40),
          all.sublist(40),
        ];
      await openAt(tester, '/findings', harness: h);
      expect(h.backend.to('/api/findings'), hasLength(1));

      await tester.sendKeyEvent(LogicalKeyboardKey.end);
      await tester.pumpAndSettle();
      await tester.sendKeyEvent(LogicalKeyboardKey.end);
      await tester.pumpAndSettle();
      await tester.sendKeyEvent(LogicalKeyboardKey.end);
      await tester.pumpAndSettle();

      final http.Request second = h.backend.to('/api/findings').elementAt(1);
      expect(second.url.query, contains('%23'));
      expect(second.url.query, contains('%2B'));
      expect(
        second.url.queryParameters['cursor'],
        '1#2026-12-01T00:00:00+00:00',
      );
      expect(h.backend.to('/api/findings'), hasLength(3));
      expect(find.text('RULE-45'), findsOneWidget);

      // A new check asks for as many pages as are shown.
      await tester.pump(const Duration(minutes: 5));
      await tester.pumpAndSettle();
      expect(h.backend.to('/api/findings'), hasLength(6));
    });

    testWidgets('a refused refresh keeps the rows and can be retried', (
      WidgetTester tester,
    ) async {
      final Harness h = Harness()
        ..backend.findingPages = <List<Object?>>[
          sampleFindings(),
          <Object?>[finding(9, rule: 'LAST-RULE')],
        ];
      await open(tester, h, size: web);
      h.backend.findingsStatus = 200;
      await goTo(tester, '/findings');
      expect(find.text('LAST-RULE'), findsOneWidget);

      await choose(tester, 'Tool', 'Checkov');
      h.backend.findingsStatus = 429;
      await tester.pump(const Duration(minutes: 5));
      await tester.pumpAndSettle();
      expect(find.text(throttled), findsOneWidget);
      expect(find.text('generic-api-key'), findsOneWidget);

      h.backend.findingsStatus = 200;
      await tester.tap(find.text('Try again'));
      await tester.pumpAndSettle();
      expect(find.text(throttled), findsNothing);
    });

    for (final (int status, String words) in <(int, String)>[
      (429, throttled),
      (500, 'Something went wrong. Reference: ref-1234'),
      (403, noAccess),
    ]) {
      testWidgets('a following page answered $status', (
        WidgetTester tester,
      ) async {
        final Harness h = Harness()
          ..backend.moreStatus = status
          ..backend.findingPages = <List<Object?>>[
            sampleFindings(),
            <Object?>[finding(9, rule: 'LAST-RULE')],
          ];
        await openAt(tester, '/findings', harness: h);

        expect(find.text(words), findsOneWidget);
        if (status == 403) {
          expect(find.text('generic-api-key'), findsNothing);
          return;
        }
        expect(find.text('generic-api-key'), findsOneWidget);
        h.backend.moreStatus = 200;
        await tester.tap(find.text('Try again'));
        await tester.pumpAndSettle();
        expect(find.text('LAST-RULE'), findsOneWidget);
        expect(find.text(words), findsNothing);
      });
    }

    testWidgets('long texts of a report are cut and never a link', (
      WidgetTester tester,
    ) async {
      final String rule = '[x](https://example.com) ${'long-' * 80}';
      final Harness h = Harness()
        ..backend.findingPages = <List<Object?>>[
          <Object?>[
            finding(1, rule: rule, file: 'https://example.com/${'f' * 300}'),
          ],
        ];
      await openAt(tester, '/findings', harness: h, size: narrow, textScale: 2);

      expect(tester.widget<Text>(find.text(rule)).maxLines, 1);
      expectPlain(tester, rule);
      expect(tester.takeException(), isNull);
    });
  });

  group('one finding', () {
    final String address = '/findings/${findingId(2)}';

    testWidgets('a row opens it, and back returns to the same list', (
      WidgetTester tester,
    ) async {
      final Harness h = await openAt(tester, '/findings');
      await choose(tester, 'Severity', 'High');

      await tester.tap(find.text('SAMPLE-2026-0001'));
      await tester.pumpAndSettle();
      expect(h.backend.to('/api/findings/${findingId(2)}'), hasLength(1));
      expect(find.text('3 days open'), findsOneWidget);
      expect(find.byType(NavigationRail), findsNothing);

      await tester.tap(find.byType(BackButton));
      await tester.pumpAndSettle();
      expect(find.text('Severity: High'), findsOneWidget);
    });

    testWidgets('shows the history newest first and copies a commit', (
      WidgetTester tester,
    ) async {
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
      await openAt(tester, address);

      expect(find.text('samplelib 1.0.0'), findsOneWidget);
      expect(find.text('20 Dec 2026 10:05 UTC'), findsOneWidget);
      expect(
        tester.getTopLeft(find.text('commit c3d4e5f')).dy,
        lessThan(tester.getTopLeft(find.text('commit a1b2c3d')).dy),
      );
      expect(
        find.textContaining('The tool stopped reporting it.'),
        findsOneWidget,
      );

      await tester.tap(find.text('Copy').first);
      await tester.pump();
      expect(copied, <String>['c3d4e5f6a1b2']);
      expect(find.text('Commit copied'), findsOneWidget);
    });

    testWidgets('says when the commit could not be copied', (
      WidgetTester tester,
    ) async {
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (MethodCall call) async {
          if (call.method == 'Clipboard.setData') {
            throw PlatformException(code: 'copy_fail');
          }
          return null;
        },
      );
      await openAt(tester, address);
      await tester.tap(find.text('Copy').first);
      await tester.pump();

      expect(find.text('Could not copy the commit'), findsOneWidget);
      expect(find.text('Commit copied'), findsNothing);
    });

    for (final (String name, String path, int status)
        in <(String, String, int)>[
          ('one that does not exist', address, 404),
          ('an address that is no identifier', '/findings/demo', 200),
        ]) {
      testWidgets('says so for $name', (WidgetTester tester) async {
        final Harness h = Harness()..backend.detailStatus = status;
        await openAt(tester, path, harness: h);

        expect(find.text('This finding does not exist'), findsOneWidget);
        expect(h.backend.to('/api/findings/demo'), isEmpty);
        await tester.tap(find.text('Go to findings'));
        await tester.pumpAndSettle();
        expect(find.text('generic-api-key'), findsOneWidget);
      });
    }

    testWidgets('a shared address opens after the login', (
      WidgetTester tester,
    ) async {
      final Harness h = Harness(address: '$site/#$address');
      await h.signedIn();
      await tester.pumpWidget(h.app());
      await tester.pumpAndSettle();

      expect('${h.browser.location}', '$site/#$address');
      expect(find.text('SAMPLE-2026-0001'), findsWidgets);
    });

    testWidgets('a 403 removes the data of every screen', (
      WidgetTester tester,
    ) async {
      final Harness h = await openAt(tester, '/findings');
      h.backend.detailStatus = 403;
      await tester.tap(find.text('SAMPLE-2026-0001'));
      await tester.pumpAndSettle();

      expect(find.text(noAccess), findsOneWidget);
      expect(find.byType(BackButton), findsNothing);
      await goTo(tester, '/findings');
      expect(find.text(noAccess), findsOneWidget);
      expect(find.text('generic-api-key'), findsNothing);
      expect(find.byType(NavigationRail), findsNothing);
    });

    testWidgets('a 429 on load offers to try again', (
      WidgetTester tester,
    ) async {
      final Harness h = Harness()..backend.detailStatus = 429;
      await openAt(tester, address, harness: h);
      expect(find.text(throttled), findsOneWidget);

      h.backend.detailStatus = 200;
      await tester.tap(find.text('Try again'));
      await tester.pumpAndSettle();
      expect(find.text('3 days open'), findsOneWidget);
    });

    testWidgets('a rule of the organization links to its control', (
      WidgetTester tester,
    ) async {
      final SemanticsHandle semantics = tester.ensureSemantics();
      final Harness h = Harness()..backend.detail = solvedDetail();
      await openAt(tester, address, harness: h);
      final Uri control = Uri.parse(
        'https://controls.nube-segura.com/#/controls/SC-SAMPLE-S3-002',
      );

      expect(
        tester.getSemantics(find.text('View control')),
        isSemantics(isButton: true, label: 'View control, opens in a new tab'),
      );
      await tester.tap(find.text('View control'));
      expect(h.browser.opened, <Uri>[control]);

      final FocusNode link = Focus.of(
        tester.element(find.text('View control')),
      );
      for (int i = 0; i < 10 && !link.hasPrimaryFocus; i++) {
        await tester.sendKeyEvent(LogicalKeyboardKey.tab);
        await tester.pump();
      }
      expect(link.hasPrimaryFocus, isTrue);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      expect(h.browser.opened, <Uri>[control, control]);
      semantics.dispose();
    });

    for (final (String name, String tool, String rule)
        in <(String, String, String)>[
          ('pip-audit', 'pip-audit', 'SC-AWS-S3-001'),
          ('gitleaks', 'gitleaks', 'SC-AWS-S3-001'),
          ('a rule of another kind', 'checkov', 'CKV_AWS_1'),
          ('lower case', 'checkov', 'sc-aws-s3-001'),
          ('text before', 'checkov', 'XSC-AWS-S3-001'),
          ('text after', 'checkov', 'SC-AWS-S3-0012'),
          ('a line break', 'checkov', 'SC-AWS-S3-001\n'),
          ('a second line', 'checkov', 'SC-AWS-S3-001\nx'),
          ('path characters', 'checkov', 'SC-AWS-../-001'),
          ('a query', 'checkov', 'SC-AWS-S3-001?a=1'),
        ]) {
      testWidgets('no link for $name', (WidgetTester tester) async {
        final Harness h = Harness()
          ..backend.detail = <String, Object?>{
            ...solvedDetail(),
            'tool': tool,
            'rule': rule,
          };
        await openAt(tester, address, harness: h);

        expect(find.text('11 days open'), findsOneWidget);
        expect(find.text('View control'), findsNothing);
        expectPlain(tester, rule);
      });
    }

    testWidgets('fits a phone at 200 %', (WidgetTester tester) async {
      final Harness h = Harness()..backend.detail = solvedDetail();
      await openAt(tester, address, harness: h, size: narrow, textScale: 2);

      expect(find.byType(KeyboardList), findsOneWidget);
      expect(tester.takeException(), isNull);
    });
  });

  group('scans', () {
    testWidgets('shows each result and what is left of its report', (
      WidgetTester tester,
    ) async {
      await openAt(tester, '/scans');

      expect(find.text('1 finding'), findsOneWidget);
      expect(find.text('Scan failed'), findsOneWidget);
      expect(find.text('No findings'), findsOneWidget);
      expect(find.text('No report kept'), findsOneWidget);
      expect(find.text('Deleted after 1 year'), findsOneWidget);
      expect(find.text('commit d4e5f6a'), findsNWidgets(2));
      expect(find.text('Download report'), findsOneWidget);
    });

    testWidgets('an unknown count is never shown as none', (
      WidgetTester tester,
    ) async {
      final Map<String, Object?> missing = scan(2)..remove('findings_count');
      final Harness h = Harness()
        ..backend.scanPages = <List<Object?>>[
          <Object?>[scan(3, findings: 12), missing, scan(1)],
        ];
      await openAt(tester, '/scans', harness: h, size: narrow);

      expect(find.text('12 findings'), findsOneWidget);
      expect(find.text('Finished'), findsNWidgets(2));
      expect(find.text('No findings'), findsNothing);
      expect(find.textContaining('0 finding'), findsNothing);
    });

    testWidgets('downloads a report with the name of the server', (
      WidgetTester tester,
    ) async {
      final Harness h = await openAt(tester, '/scans');
      h.backend.reportGate = Completer<void>();

      await tester.tap(find.text('Download report'));
      await tester.pump();
      expect(find.text('Preparing report…'), findsOneWidget);
      h.backend.reportGate!.complete();
      await tester.pumpAndSettle();

      final String name = '900001-gitleaks-${scanRun(3)}.json';
      expect(h.browser.saved.keys, <String>[name]);
      expect(String.fromCharCodes(h.browser.saved[name]!), '{"sample":true}');
      expect(find.text('Report downloaded'), findsOneWidget);
    });

    for (final (int status, String code, String words)
        in <(int, String, String)>[
          (410, 'deleted', 'Deleted after 1 year'),
          (404, 'not_kept', 'No report kept'),
          (404, 'not_found', 'Something went wrong. Reference: ref-1234'),
        ]) {
      testWidgets('a download answered $status $code', (
        WidgetTester tester,
      ) async {
        final Harness h = Harness()
          ..backend.scanPages = <List<Object?>>[
            <Object?>[scan(3)],
          ]
          ..backend.reportStatus = status
          ..backend.reportCode = code;
        await openAt(tester, '/scans', harness: h);
        await tester.tap(find.text('Download report'));
        await tester.pumpAndSettle();

        expect(find.text(words), findsOneWidget);
        // Only a report known to be gone takes the button away.
        expect(
          find.text('Download report'),
          code == 'not_found' ? findsOneWidget : findsNothing,
        );
        expect(
          find.text('No report kept'),
          findsExactly(code == 'not_kept' ? 1 : 0),
        );
        expect(h.browser.saved, isEmpty);
      });
    }

    testWidgets('a refused download can be tried again', (
      WidgetTester tester,
    ) async {
      final Harness h = Harness()..backend.reportStatus = 429;
      await openAt(tester, '/scans', harness: h);
      await tester.tap(find.text('Download report'));
      await tester.pumpAndSettle();
      expect(find.text(throttled), findsOneWidget);

      h.backend.reportStatus = 200;
      await tester.tap(find.text('Try again'));
      await tester.pumpAndSettle();
      expect(h.browser.saved, hasLength(1));
    });

    testWidgets('filters, and says when nothing was received or matches', (
      WidgetTester tester,
    ) async {
      final Harness h = Harness()
        ..backend.scanPages = <List<Object?>>[<Object?>[]];
      await openAt(tester, '/scans', harness: h);
      expect(find.text('No reports received yet'), findsOneWidget);

      await choose(tester, 'Tool', 'Checkov');
      expect(lastQuery(h, '/api/scans'), <String, String>{'tool': 'checkov'});
      expect(find.text('No scans match. Clear the filters.'), findsOneWidget);
    });

    testWidgets('fits a phone at 200 %', (WidgetTester tester) async {
      await openAt(tester, '/scans', size: narrow, textScale: 2);
      expect(tester.takeException(), isNull);
    });
  });
}
