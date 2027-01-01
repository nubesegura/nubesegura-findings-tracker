/// Accounts and failures of Security Hub: the shared answers and the screens.
library;

import 'dart:async';
import 'dart:io';

import 'package:findings_tracker/api/failures.dart';
import 'package:findings_tracker/session/return_address.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import 'support/fakes.dart';
import 'support/sechub.dart';

const Size web = Size(1280, 800);
const Size phone = Size(412, 915);
const String guide =
    'https://docs.aws.amazon.com/console/securityhub/SAMPLE.1/remediation';

Future<Harness> openAt(
  WidgetTester tester,
  String path, {
  Harness? harness,
  Size size = web,
}) async {
  final Harness h = harness ?? sechubHarness();
  await open(tester, h, size: size);
  await goTo(tester, path);
  return h;
}

Future<void> choose(WidgetTester tester, String menu, String option) async {
  await tester.tap(find.widgetWithText(OutlinedButton, menu));
  await tester.pumpAndSettle();
  await tester.tap(find.widgetWithText(MenuItemButton, option));
  await tester.pumpAndSettle();
}

/// The address of the screen on top, with its query.
String address(WidgetTester tester) =>
    GoRouter.of(tester.element(find.byType(Scaffold).first))
        .routeInformationProvider
        .value
        .uri
        .toString();

Map<String, String> lastQuery(Harness h, String path) =>
    h.backend.to(path).last.url.queryParameters;

Set<String> keys(Object? json) => (json! as Map<String, Object?>).keys.toSet();

Set<String> words(String text) => text.split(' ').toSet();

const String accountKeys = 'ref name id_ending';
const String rowKeys =
    'finding_id account region control title severity state '
    'not_evaluated_since resource resource_type repo_name days_open days_left '
    'overdue opened_at open_since solved_at first_seen remediation_url';

void main() {
  test('the shared answers have exactly the fields of the contract', () {
    final List<String> files = Directory('../../tests/data/sechub')
        .listSync()
        .map((FileSystemEntity f) => f.uri.pathSegments.last)
        .where((String n) => n.endsWith('.json') && n != 'errors.json')
        .map((String n) => n.substring(0, n.length - 5))
        .toList();
    expect(files, hasLength(17));
    for (final String file in files) {
      final Map<String, Object?> answer = sechub(file);
      if (file.startsWith('accounts')) {
        Accounts.fromJson(answer);
        expect(
          keys(answer),
          words('generated_at report_at old failed_reading accounts'),
        );
        for (final Object? row in answer['accounts']! as List<Object?>) {
          expect(
            keys(row),
            words(
              '$accountKeys state open_by_severity suppressed '
              'controls_not_evaluated last_report_at',
            ),
          );
        }
      } else if (file.startsWith('failures')) {
        FailurePage.fromJson(answer);
        expect(
          keys(answer),
          words('generated_at total regions controls failures next'),
        );
        for (final Object? row in answer['failures']! as List<Object?>) {
          expect(keys(row), words(rowKeys));
          expect(keys((row! as Map<String, Object?>)['account']), {
            ...words(accountKeys),
          });
        }
      } else {
        FailureDetail.fromJson(answer);
        expect(
          keys(answer),
          words('$rowKeys last_seen suppressed_since history'),
        );
        for (final Object? event in answer['history']! as List<Object?>) {
          expect(keys(event), words('type at run_id cause'));
        }
      }
    }
  });

  test('an answer out of its shape is refused', () {
    expect(() => Accounts.fromJson(<Object?>[]), throwsFormatException);
    expect(() => FailurePage.fromJson(<Object?>[]), throwsFormatException);
    expect(() => FailureDetail.fromJson(<Object?>[]), throwsFormatException);
    final Map<String, Object?> detail = sechub('failure_open');
    expect(
      () => FailureDetail.fromJson(<String, Object?>{
        ...detail,
        'finding_id': '../state',
      }),
      throwsFormatException,
    );
    final FailureDetail later = FailureDetail.fromJson(<String, Object?>{
      ...detail,
      'history': <Object?>[
        <String, Object?>{'type': 'later', 'at': '2030-01-01T00:00:00+00:00'},
      ],
    });
    expect(later.history.single.type, FailureEventType.other);
  });

  test('only a guide of AWS is a link', () {
    Uri? of(String? url) => Failure.fromJson(<String, Object?>{
      ...sechub('failure_open'),
      'remediation_url': url,
    }).guide;

    expect(of(guide), Uri.parse(guide));
    for (final String? url in <String?>[
      null,
      'http://docs.aws.amazon.com/x',
      'https://docs.aws.amazon.com.example.com/x',
      'https://docs.aws.amazon.com@example.com/x',
      'https://example.com/https://docs.aws.amazon.com/',
      'javascript:alert(1)',
    ]) {
      expect(of(url), isNull, reason: '$url');
    }
  });

  group('accounts', () {
    testWidgets('each account says its state and its numbers', (
      WidgetTester tester,
    ) async {
      await openAt(tester, '/accounts');

      for (final String text in <String>[
        'Report of 21 Jan 2030 11:00 UTC',
        'demo-prod',
        'ID ending 0000',
        'With findings',
        'Not scanned. Last seen 15 Jan 2030',
        'No open findings',
        'No findings',
        '26 controls not evaluated',
        '1 suppressed · 1 control not evaluated',
        '3 controls not evaluated',
        '2 High',
        '1 Informational',
      ]) {
        expect(find.text(text), findsWidgets, reason: text);
      }
      expect(
        find.text('The last report is more than 26 hours old'),
        findsNothing,
      );
      for (final String word in <String>['Close', 'Accept', 'Assign']) {
        expect(find.textContaining(word), findsNothing);
      }
    });

    for (final (String file, List<String> said) in <(String, List<String>)>[
      ('accounts_old', <String>['The last report is more than 26 hours old']),
      (
        'accounts_report_failed',
        <String>[
          'The report of 21 Jan 2030 11:00 UTC could not be used: its version '
              'is not known. The data is of 20 Jan 2030 11:00 UTC.',
          'Scan failed',
        ],
      ),
      (
        'accounts_list_failed',
        <String>[
          'The list of reports could not be read on 21 Jan 2030 11:50 UTC: it '
              'could not be read. The data is of 20 Jan 2030 11:00 UTC.',
        ],
      ),
      ('accounts_no_report', <String>['No report read yet']),
      (
        'accounts_first_failed',
        <String>[
          'The report of 21 Jan 2030 11:00 UTC could not be used: its content '
              'is not valid.',
          'No report read yet',
        ],
      ),
    ]) {
      testWidgets('$file says so', (WidgetTester tester) async {
        final Harness h = sechubHarness();
        serve(h, '/api/accounts', file);
        await openAt(tester, '/accounts', harness: h);

        for (final String text in said) {
          expect(find.text(text), findsWidgets, reason: text);
        }
      });
    }

    testWidgets('an account opens its failures, never in the address', (
      WidgetTester tester,
    ) async {
      final Harness h = await openAt(tester, '/accounts');

      await tester.tap(find.text('demo-prod'));
      await tester.pumpAndSettle();
      expect(lastQuery(h, '/api/failures'), <String, String>{
        'account': prodRef,
      });
      expect(find.text('Account: demo-prod'), findsOneWidget);
      expect(address(tester), '/failures');

      // "Accounts" stays selected in the menu and leads back.
      await tester.tap(
        find.descendant(
          of: find.byType(NavigationRail),
          matching: find.text('Accounts'),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('See all failures'));
      await tester.pumpAndSettle();
      expect(lastQuery(h, '/api/failures'), isEmpty);
      await tester.tap(find.byType(BackButton));
      await tester.pumpAndSettle();
      expect(find.text('See all failures'), findsOneWidget);
    });

    testWidgets('Refresh asks again and a refusal shows no name', (
      WidgetTester tester,
    ) async {
      final Harness h = await openAt(tester, '/accounts', size: phone);
      final int before = h.backend.to('/api/accounts').length;

      h.backend.answers['GET /api/accounts'] = (403, sechub('errors'));
      await tester.tap(find.byTooltip('Refresh'));
      await tester.pumpAndSettle();

      expect(h.backend.to('/api/accounts'), hasLength(before + 1));
      expect(find.textContaining('demo-'), findsNothing);
      expect(
        find.text('Your user has no access to this portal. Contact SecOps.'),
        findsOneWidget,
      );
    });

    testWidgets('a failure to load offers to try again', (
      WidgetTester tester,
    ) async {
      final Harness h = sechubHarness();
      h.backend.answers['GET /api/accounts'] = (503, <String, Object?>{});
      await openAt(tester, '/accounts', harness: h);
      expect(find.text('Try again'), findsOneWidget);
    });
  });

  // A first reading that stopped half way: rows, and no report closed yet.
  testWidgets('rows without a closed report are shown', (
    WidgetTester tester,
  ) async {
    final Harness h = sechubHarness();
    h.backend.answers['GET /api/accounts'] = (
      200,
      <String, Object?>{...sechub('accounts'), 'report_at': null},
    );
    await openAt(tester, '/accounts', harness: h);
    expect(find.text('demo-prod'), findsOneWidget);
    expect(find.text('No report read yet'), findsOneWidget);
    expect(find.textContaining('Report of'), findsNothing);

    await tester.tap(find.text('See all failures'));
    await tester.pumpAndSettle();
    expect(find.text('sample-bucket'), findsOneWidget);
  });

  group('failures', () {
    testWidgets('the chosen account keeps its name while it is asked', (
      WidgetTester tester,
    ) async {
      final Harness h = await openAt(tester, '/accounts');
      final Completer<void> held = Completer<void>();
      h.backend.gates['GET /api/accounts'] = held;
      await tester.tap(find.text('demo-prod'));
      await tester.pump();
      await tester.pump();

      expect(find.text('Account: demo-prod'), findsOneWidget);
      held.complete();
      await tester.pumpAndSettle();
    });

    testWidgets('each filter asks the server and stays out of the address', (
      WidgetTester tester,
    ) async {
      final Harness h = await openAt(tester, '/failures');

      await choose(tester, 'Account', 'ID ending 0000');
      await choose(tester, 'Region', 'us-west-2');
      await choose(tester, 'Control', 'SAMPLE.7');
      await choose(tester, 'Severity', 'Informational');
      await choose(tester, 'State: Open and reopened', 'Not evaluated');
      expect(lastQuery(h, '/api/failures'), <String, String>{
        'account': 'b' * 32,
        'region': 'us-west-2',
        'control': 'SAMPLE.7',
        'severity': 'informational',
        'state': 'not_evaluated',
      });
      expect(address(tester), '/failures');

      await tester.tap(find.text('Clear'));
      await tester.pumpAndSettle();
      expect(lastQuery(h, '/api/failures'), isEmpty);
    });

    testWidgets('lists the rows with their marks and opens one', (
      WidgetTester tester,
    ) async {
      final Harness h = await openAt(tester, '/failures', size: phone);

      expect(find.text('Overdue'), findsOneWidget);
      expect(find.text('Not evaluated since 19 Jan 2030'), findsOneWidget);
      expect(find.text('4 failures'), findsOneWidget);
      await tester.tap(find.text('sample-role'));
      await tester.pumpAndSettle();
      expect(h.backend.to('/api/failures/$notEvaluatedId'), isNotEmpty);
    });

    testWidgets('none open, no matches and no report are told apart', (
      WidgetTester tester,
    ) async {
      final Harness h = sechubHarness();
      serve(h, '/api/failures', 'failures_none');
      await openAt(tester, '/failures', harness: h);
      expect(
        find.text(
          'No open failures. Change the State filter to see earlier ones.',
        ),
        findsOneWidget,
      );

      await choose(tester, 'Severity', 'Low');
      expect(
        find.text('No failures match. Clear the filters.'),
        findsOneWidget,
      );

      serve(h, '/api/accounts', 'accounts_no_report');
      await tester.pump(const Duration(minutes: 5));
      await tester.pumpAndSettle();
      expect(find.text('No report read yet'), findsOneWidget);
    });
  });

  testWidgets('the menu says "Repositories" whole at 360 pixels', (
    WidgetTester tester,
  ) async {
    await openAt(tester, '/accounts', size: const Size(360, 800));
    final Finder label = find.text('Repositories');
    // One line: a second one would double its height.
    expect(tester.getSize(label).height, lessThan(20));
  });

  testWidgets('an account out of the last report is not "none open"', (
    WidgetTester tester,
  ) async {
    final Harness h = sechubHarness();
    serve(h, '/api/failures', 'failures_none');
    await openAt(tester, '/accounts', harness: h);
    await tester.tap(find.text('demo-new'));
    await tester.pumpAndSettle();

    expect(find.text('Not scanned. Last seen 15 Jan 2030'), findsOneWidget);
    expect(find.textContaining('No open failures'), findsNothing);
  });

  group('one failure', () {
    testWidgets('a passed deadline of a suppressed one is not a number', (
      WidgetTester tester,
    ) async {
      final Harness h = sechubHarness();
      h.backend.answers['GET /api/failures/$suppressedId'] = (
        200,
        <String, Object?>{...sechub('failure_suppressed'), 'days_left': -5},
      );
      await openAt(tester, '/failures/$suppressedId', harness: h);

      expect(find.textContaining('days left'), findsNothing);
      expect(find.text('4 days open'), findsOneWidget);
    });

    testWidgets('a link opened directly says the report is old', (
      WidgetTester tester,
    ) async {
      final Harness h = sechubHarness();
      serve(h, '/api/accounts', 'accounts_old');
      await openAt(tester, '/failures/$openId', harness: h);

      expect(
        find.text('The last report is more than 26 hours old'),
        findsOneWidget,
      );
    });

    testWidgets('its Copy says what it copies', (WidgetTester tester) async {
      await openAt(tester, '/failures/$openId');
      expect(find.bySemanticsLabel('Copy the resource'), findsOneWidget);
    });

    testWidgets('shows its fields, its history and only reads', (
      WidgetTester tester,
    ) async {
      final Harness h = await openAt(tester, '/failures/$openId');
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

      for (final String text in <String>[
        'SAMPLE.1',
        'Sample storage must block public access',
        'High',
        'Open',
        '35 days open',
        'Overdue',
        'demo-prod (ID ending 0000)',
        'us-east-2',
        'sample-bucket (AwsS3Bucket)',
        'demo-web',
        '2 Oct 2029',
        'Opened',
      ]) {
        expect(find.text(text), findsOneWidget, reason: text);
      }
      await tester.tap(find.text('Copy'));
      await tester.pumpAndSettle();
      expect(copied, <String>['sample-bucket']);
      expect(find.text('Resource copied'), findsOneWidget);
      await tester.tap(find.text('View AWS guide'));
      expect(h.browser.opened, <Uri>[Uri.parse(guide)]);
      for (final String word in <String>['Close', 'Accept', 'Assign']) {
        expect(find.textContaining(word), findsNothing);
      }
      await tester.tap(find.byType(BackButton));
      await tester.pumpAndSettle();
      expect(address(tester), '/failures');
    });

    for (final (String name, String id, List<String> said)
        in <(String, String, List<String>)>[
          (
            'reopened',
            reopenedId,
            <String>[
              'Reopened',
              '27 days left',
              'The control complies',
              'No repository',
            ],
          ),
          (
            'not evaluated',
            notEvaluatedId,
            <String>[
              'Not evaluated since 19 Jan 2030. It stays open until a report '
                  'proves that it was corrected.',
              'Suppressed in Security Hub',
              'No longer suppressed in Security Hub. Its deadline continues.',
              'Not evaluated in this report',
              'Evaluated again. It still fails.',
            ],
          ),
          (
            'suppressed',
            suppressedId,
            <String>[
              'Suppressed in Security Hub. Its deadline is paused.',
              '3 days left',
            ],
          ),
          (
            'not reported',
            notReportedId,
            <String>['Solved', 'The resource is no longer reported'],
          ),
        ]) {
      testWidgets(name, (WidgetTester tester) async {
        await openAt(tester, '/failures/$id');
        for (final String text in said) {
          expect(find.text(text), findsWidgets, reason: text);
        }
      });
    }

    testWidgets('a report gives plain text and no other link', (
      WidgetTester tester,
    ) async {
      final Harness h = sechubHarness();
      h.backend.answers['GET /api/failures/$openId'] = (
        200,
        <String, Object?>{
          ...sechub('failure_open'),
          'title': '<a href="https://example.com">demo</a>',
          'remediation_url': 'https://example.com/guide',
        },
      );
      await openAt(tester, '/failures/$openId', harness: h);

      expect(
        find.text('<a href="https://example.com">demo</a>'),
        findsOneWidget,
      );
      expect(find.text('View AWS guide'), findsNothing);
    });

    testWidgets('an unknown one says so and a wrong id asks nothing', (
      WidgetTester tester,
    ) async {
      final Harness h = sechubHarness();
      h.backend.answers['GET /api/failures/$openId'] = (404, null);
      await openAt(tester, '/failures/$openId', harness: h);
      expect(find.text('This failure does not exist'), findsOneWidget);

      await goTo(tester, '/failures/nothing');
      expect(find.text('This failure does not exist'), findsOneWidget);
      expect(h.backend.to('/api/failures/nothing'), isEmpty);
      await tester.tap(find.text('Go to failures'));
      await tester.pumpAndSettle();
      expect(address(tester), '/failures');
    });

    test('only its address is kept across the login', () async {
      final Harness h = Harness(address: '$site/#${failurePath(openId)}');
      await h.signedIn();
      expect(h.browser.location.fragment, '/failures/$openId');

      final Harness other = Harness(address: '$site/#$failuresPath');
      await other.signedIn();
      expect(other.browser.location.fragment, repositoriesPath);
    });
  });
}
