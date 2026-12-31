/// Exceptions of hooks: the shared answers, the form for several accounts and
/// Regions, and what happens when some of its requests fail.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:findings_tracker/api/exceptions.dart';
import 'package:findings_tracker/api/hook_controls.dart';
import 'package:findings_tracker/api/hook_registration.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'exceptions_test.dart' show openAt;
import 'screens_test.dart' show narrow;
import 'support/exceptions.dart';
import 'support/fakes.dart';

const String register = 'POST /api/exceptions';

(int, Object?) registered() => answer('hooks_writes', 'register');

void main() {
  test('the controls are those of config/hook-controls.json', () {
    final Object? file = jsonDecode(
      File('../../config/hook-controls.json').readAsStringSync(),
    );
    expect(<Object?>[
      for (final HookControl control in hookControls)
        <String, Object?>{
          'id': control.id,
          'title': control.title,
          'regions': control.regions,
          'whole_stack': control.wholeStack,
        },
    ], (file! as Map<String, Object?>)['controls']);
  });

  test('the shared hook answers are read, and a bad entry only drops out', () {
    final Map<String, Object?> json = shared('hooks_list');
    final List<Object?> entries = json['exceptions']! as List<Object?>;
    final ExceptionList list = ExceptionList.fromJson(json);
    expect(list.entries, hasLength(entries.length));
    expect(list.unread, 0);
    final Map<String, Object?> first = entries.first! as Map<String, Object?>;
    final ExceptionList broken = ExceptionList.fromJson(<String, Object?>{
      ...json,
      'exceptions': <Object?>[
        ...entries,
        null,
        <String, Object?>{...first, 'type': 'x'},
        // A hook without the keys that its writes send back.
        <String, Object?>{...first, 'scope': <String, Object?>{}},
      ],
    });
    expect(broken.entries, hasLength(entries.length));
    expect(broken.unread, 3);
  });

  test('an unknown warning, and a key never asked for, do not break', () {
    final Map<String, Object?> body =
        part('hooks_writes', 'register')['body']! as Map<String, Object?>;
    for (final Object warning in <Object>['another_one', 7]) {
      final ExceptionEntry entry = ExceptionEntry.fromJson(<String, Object?>{
        ...body,
        'warning': warning,
      });
      expect(entry.nestedStackName, isFalse);
    }
    final ExceptionEntry loose = ExceptionEntry.fromJson(<String, Object?>{
      ...hookEntry(2),
      'scope': <String, Object?>{
        'account_id': '111111111111',
        'exception_key': 'eu-west-1#sample#SC-AWS-S3-005#Sample',
        'region': null,
        'stack_name': null,
        'control': null,
        'logical_id': null,
      },
    });
    expect(loose.title, 'eu-west-1#sample#SC-AWS-S3-005#Sample');
    expect(loose.subject, isNull);
  });

  test('the names of stacks follow the rules of the hooks', () {
    expect(
      storedStackName('StackSet-base-0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f'),
      'StackSet-base',
    );
    expect(storedStackName('sample'), 'sample');
    expect(looksNested('parent-Child-1A2B3C4D5E6F'), isTrue);
    expect(looksNested('my-sample-stack'), isFalse);
    expect(looksNested('StackSet-base'), isFalse);
  });

  group('form', () {
    testWidgets('one reviewed request for each account and Region, in turn', (
      WidgetTester tester,
    ) async {
      final Harness h = hooksHarness()
        ..backend.answers[register] = registered();
      await openAt(tester, '/exceptions/new', harness: h, size: narrow);
      await fillHook(tester);
      // The one left in the field is added by the review.
      await write(tester, 'AWS account', '222222222222');
      await press(tester, 'us-west-2');
      await press(tester, 'Review exception');
      expect(find.text('4 exceptions will be registered'), findsOneWidget);
      expect(find.text('4. 222222222222 · us-west-2'), findsOneWidget);
      expect(find.textContaining('nested stack'), findsNothing);
      expect(h.backend.to('/api/exceptions/review'), isEmpty);
      expect(bodies(h, '/api/exceptions'), isEmpty);

      final Completer<void> held = h.backend.gates[register] =
          Completer<void>();
      await tester.tap(find.text('Register 4 exceptions'));
      await tester.pump();
      expect(find.text('Registering 1 of 4...'), findsOneWidget);
      expect(h.browser.asks, isTrue);
      await tester.tap(find.text('Back to edit'), warnIfMissed: false);
      await tester.pump();
      expect(bodies(h, '/api/exceptions'), hasLength(1));
      held.complete();
      await tester.pumpAndSettle();
      final Map<String, Object?> reviewed = part('hooks_requests', 'register');
      expect(bodies(h, '/api/exceptions'), <Object?>[
        for (final String account in <String>['111111111111', '222222222222'])
          for (final String region in <String>['us-east-2', 'us-west-2'])
            <String, Object?>{
              ...reviewed,
              'account_id': account,
              'region': region,
            },
      ]);
      expect(find.text('4 of 4 registered'), findsOneWidget);
      expect(h.browser.asks, isFalse);
    });

    testWidgets('a name like a nested stack is warned about, not stopped', (
      WidgetTester tester,
    ) async {
      final Harness h = hooksHarness()
        ..backend.answers[register] = answer('hooks_writes', 'register_nested');
      await openAt(tester, '/exceptions/new', harness: h);
      await fillHook(tester);
      await write(tester, 'Stack name', ' parent-Child-1A2B3C4D5E6F ');
      await press(tester, 'Review exception');
      expect(
        find.textContaining('this exception may have no effect'),
        findsOneWidget,
      );
      await press(tester, 'Register exception');
      expect(bodies(h, '/api/exceptions'), <Object?>[
        part('hooks_requests', 'register_nested'),
      ]);
      expect(find.textContaining('It was saved, but'), findsOneWidget);
    });

    testWidgets('a whole stack has no logical ID', (WidgetTester tester) async {
      final Harness h = hooksHarness()
        ..backend.answers[register] = registered();
      await openAt(tester, '/exceptions/new', harness: h);
      await fillHook(tester, control: 'SC-AWS-TAG-001');
      expect(find.widgetWithText(TextField, 'Logical ID'), findsNothing);
      await press(tester, 'Review exception');
      await press(tester, 'Register exception');
      expect(bodies(h, '/api/exceptions'), <Object?>[
        part('hooks_requests', 'register_whole_stack'),
      ]);
    });

    testWidgets('10 combinations pass and 11 do not', (
      WidgetTester tester,
    ) async {
      await openAt(tester, '/exceptions/new', harness: hooksHarness());
      await fillHook(
        tester,
        accounts: <String>[for (int i = 1; i <= 5; i++) '11111111111$i'],
      );
      await press(tester, 'us-west-2');
      expect(
        find.text('5 accounts x 2 Regions = 10 exceptions (max 10)'),
        findsOneWidget,
      );
      await press(tester, 'Review exception');
      expect(find.text('10 exceptions will be registered'), findsOneWidget);
      await press(tester, 'Back to edit');
      await press(tester, 'us-west-2');
      for (int i = 1; i <= 6; i++) {
        await write(tester, 'AWS account', '22222222222$i');
        await press(tester, 'Add');
      }
      await press(tester, 'Review exception');
      expect(
        find.text('11 accounts x 1 Region = 11 exceptions (max 10)'),
        findsOneWidget,
      );
      expect(find.textContaining('At most 10'), findsOneWidget);
      expect(find.textContaining('will be registered'), findsNothing);
    });

    testWidgets('accounts are checked, never repeated and can be removed', (
      WidgetTester tester,
    ) async {
      await openAt(tester, '/exceptions/new', harness: hooksHarness());
      await press(tester, 'Hook');
      await press(tester, 'Review exception');
      expect(find.text('Add at least one account.'), findsOneWidget);
      await write(tester, 'AWS account', '123');
      await press(tester, 'Add');
      expect(find.text('Write the 12 digits of the account.'), findsOneWidget);
      await write(tester, 'AWS account', '111111111111');
      await tester.testTextInput.receiveAction(TextInputAction.done);
      await tester.pumpAndSettle();
      await write(tester, 'AWS account', '111111111111');
      await press(tester, 'Add');
      expect(find.text('This account is already in the list.'), findsOneWidget);
      await tester.tap(find.byTooltip('Remove account 111111111111'));
      await tester.pumpAndSettle();
      expect(find.byTooltip('Remove account 111111111111'), findsNothing);
    });

    testWidgets('some fail: nothing unknown is called done or unchanged', (
      WidgetTester tester,
    ) async {
      final Harness h = hooksHarness();
      h.backend.once[register] = <(int, Object?)>[
        registered(),
        answer('errors', 'duplicate'),
        (502, '<html>busy</html>'),
      ];
      await openAt(tester, '/exceptions/new', harness: h, size: narrow);
      await fillHook(
        tester,
        accounts: <String>['111111111111', '222222222222'],
      );
      await press(tester, 'us-west-2');
      await press(tester, 'Review exception');
      await press(tester, 'Register 4 exceptions');
      // It stops at the unknown answer: the fourth is not sent.
      expect(bodies(h, '/api/exceptions'), hasLength(3));
      expect(find.text('1 of 4 registered'), findsOneWidget);
      expect(find.text('Registered'), findsOneWidget);
      expect(find.text('Not registered'), findsOneWidget);
      expect(find.text('Not confirmed'), findsOneWidget);
      expect(find.text('Not sent'), findsOneWidget);
      expect(find.textContaining('Nothing changed'), findsNothing);
      expect(find.text('Back to edit'), findsNothing);

      // A refusal after an unknown answer does not make it known.
      h.backend.once[register] = <(int, Object?)>[
        answer('errors', 'unavailable'),
      ];
      await press(tester, 'Try again (2)');
      expect(bodies(h, '/api/exceptions'), hasLength(4));
      expect(bodies(h, '/api/exceptions')[3], bodies(h, '/api/exceptions')[2]);
      expect(find.text('Not confirmed'), findsOneWidget);
      expect(find.textContaining('Nothing changed'), findsNothing);

      h.backend.once[register] = <(int, Object?)>[
        answer('errors', 'duplicate'),
        registered(),
      ];
      await press(tester, 'Try again (2)');
      expect(find.text('2 of 4 registered'), findsOneWidget);
      expect(find.text('Not confirmed'), findsOneWidget);
      expect(find.textContaining('may be the one you sent'), findsOneWidget);
      expect(find.textContaining('check before you try'), findsNothing);
      expect(find.textContaining('Try again ('), findsNothing);
    });

    testWidgets('when none was registered the values are kept', (
      WidgetTester tester,
    ) async {
      final Harness h = hooksHarness()
        ..backend.answers[register] = answer('errors', 'unavailable');
      await openAt(tester, '/exceptions/new', harness: h);
      await fillHook(tester);
      await press(tester, 'Review exception');
      await press(tester, 'Register exception');
      expect(find.text('0 of 1 registered'), findsOneWidget);
      expect(h.browser.asks, isTrue);
      await press(tester, 'Back to edit');
      expect(find.widgetWithText(TextField, 'sample'), findsOneWidget);
    });

    testWidgets('a loss of access stops the sending', (
      WidgetTester tester,
    ) async {
      final Harness h = hooksHarness()
        ..backend.answers[register] = answer('errors', 'forbidden');
      await openAt(tester, '/exceptions/new', harness: h);
      await fillHook(
        tester,
        accounts: <String>['111111111111', '222222222222'],
      );
      await press(tester, 'Review exception');
      await press(tester, 'Register 2 exceptions');
      expect(bodies(h, '/api/exceptions'), hasLength(1));
      expect(find.textContaining('has no access'), findsOneWidget);
    });

    testWidgets('a duplicate that the hooks ignore is withdrawn first', (
      WidgetTester tester,
    ) async {
      final Harness h = hooksHarness();
      h.backend.answers[register] = answer(
        'hooks_writes',
        'duplicate_not_valid',
      );
      await openAt(tester, '/exceptions/new', harness: h);
      await fillHook(tester);
      await press(tester, 'Review exception');
      await press(tester, 'Register exception');
      expect(find.textContaining('Withdraw it first.'), findsOneWidget);
      expect(find.textContaining('is in force'), findsNothing);
    });

    testWidgets('leaving with requests not registered asks first', (
      WidgetTester tester,
    ) async {
      final Harness h = hooksHarness();
      h.backend.once[register] = <(int, Object?)>[
        registered(),
        answer('errors', 'unavailable'),
      ];
      await openAt(tester, '/exceptions/new', harness: h);
      await fillHook(
        tester,
        accounts: <String>['111111111111', '222222222222', '333333333333'],
      );
      await press(tester, 'Review exception');
      await press(tester, 'Register 3 exceptions');
      expect(find.text('The sending stopped after an error.'), findsOneWidget);
      expect(h.browser.asks, isTrue);
      await press(tester, 'Go to exceptions');
      expect(find.text('Leave without them?'), findsOneWidget);
      await press(tester, 'Stay');
      expect(find.text('Try again (2)'), findsOneWidget);
      await press(tester, 'View exception');
      await press(tester, 'Leave');
      expect(find.text('Try again (2)'), findsNothing);
    });

    testWidgets('back returns from the review, and waits while sending', (
      WidgetTester tester,
    ) async {
      final Harness h = hooksHarness()
        ..backend.answers[register] = registered();
      await openAt(tester, '/exceptions/new', harness: h);
      await fillHook(tester);
      await press(tester, 'Review exception');
      await tester.binding.handlePopRoute();
      await tester.pumpAndSettle();
      expect(find.widgetWithText(TextField, 'sample'), findsOneWidget);
      await press(tester, 'Review exception');
      final Completer<void> held = h.backend.gates[register] =
          Completer<void>();
      await tester.tap(find.text('Register exception'));
      await tester.pump();
      await tester.tap(find.byType(BackButton));
      await tester.pump(const Duration(seconds: 1));
      expect(find.text('Registering 1 of 1...'), findsOneWidget);
      expect(find.text('Discard what you wrote?'), findsNothing);
      held.complete();
      await tester.pumpAndSettle();
      expect(find.text('1 of 1 registered'), findsOneWidget);
    });

    testWidgets('a screen that is gone sends no more', (
      WidgetTester tester,
    ) async {
      final Harness h = hooksHarness()
        ..backend.answers[register] = registered();
      await openAt(tester, '/exceptions/new', harness: h);
      await fillHook(
        tester,
        accounts: <String>['111111111111', '222222222222'],
      );
      await press(tester, 'Review exception');
      final Completer<void> held = h.backend.gates[register] =
          Completer<void>();
      await tester.tap(find.text('Register 2 exceptions'));
      await tester.pump();
      await tester.pumpWidget(const SizedBox.shrink());
      held.complete();
      await tester.pumpAndSettle();
      expect(bodies(h, '/api/exceptions'), hasLength(1));
    });

    testWidgets('a StackSet instance is sent by the name of its set', (
      WidgetTester tester,
    ) async {
      final Harness h = hooksHarness()
        ..backend.answers[register] = registered();
      await openAt(tester, '/exceptions/new', harness: h);
      await fillHook(tester);
      await write(
        tester,
        'Stack name',
        'StackSet-base-0a1b2c3d-0a1b-0a1b-0a1b-0a1b2c3d4e5f',
      );
      await press(tester, 'Review exception');
      expect(
        find.text('The random ending was removed: StackSet-base'),
        findsOneWidget,
      );
      await press(tester, 'Register exception');
      expect(
        (bodies(h, '/api/exceptions').single!
            as Map<String, Object?>)['stack_name'],
        'StackSet-base',
      );
    });

    testWidgets('without a control, the Regions ask for one', (
      WidgetTester tester,
    ) async {
      await openAt(tester, '/exceptions/new', harness: hooksHarness());
      await press(tester, 'Hook');
      await press(tester, 'Review exception');
      expect(find.text('Choose a control first.'), findsOneWidget);
      expect(find.text('Choose at least one Region.'), findsNothing);
    });

    testWidgets('a list that fails is said, and keeps the values', (
      WidgetTester tester,
    ) async {
      final Map<String, Object?> old = hookEntry(4);
      final Harness h = hookDetail(old);
      await openAt(tester, '/exceptions/${old['id']}', harness: h);
      h.backend.once['GET /api/exceptions'] = <(int, Object?)>[(500, null)];
      await press(tester, 'Register again');
      expect(
        find.text('Exceptions of hooks are not available now.'),
        findsOneWidget,
      );
      expect(find.widgetWithText(TextField, 'sample'), findsOneWidget);
      await press(tester, 'Try again');
      expect(
        find.text('Exceptions of hooks are not available now.'),
        findsNothing,
      );
      expect(find.widgetWithText(TextField, 'sample'), findsOneWidget);
    });

    testWidgets('the form does not wait for the list', (
      WidgetTester tester,
    ) async {
      final Harness h = hooksHarness();
      final Completer<void> held = h.backend.gates['GET /api/exceptions'] =
          Completer<void>();
      await open(tester, h);
      await goTo(tester, '/exceptions/new');
      expect(find.text('Software'), findsOneWidget);
      expect(find.text('Hook'), findsNothing);
      held.complete();
      await tester.pumpAndSettle();
      expect(find.text('Hook'), findsOneWidget);
    });

    testWidgets('fits a phone at 200 %', (WidgetTester tester) async {
      final Harness h = hooksHarness()
        ..backend.answers[register] = registered();
      await openAt(
        tester,
        '/exceptions/new',
        harness: h,
        size: narrow,
        textScale: 2,
      );
      await fillHook(tester);
      await press(tester, 'Review exception');
      await press(tester, 'Register exception');
      expect(tester.takeException(), isNull);
    });
  });

  group('list and detail', () {
    testWidgets('with hooks off they are not offered', (
      WidgetTester tester,
    ) async {
      await openAt(tester, '/exceptions');
      await press(tester, 'Type');
      expect(find.widgetWithText(MenuItemButton, 'Hook'), findsNothing);
      expect(find.text('AWS account'), findsNothing);
      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      await press(tester, 'New exception');
      expect(find.text('Hook'), findsNothing);
      expect(find.textContaining('hooks'), findsNothing);
    });

    testWidgets('while they are read only, they are shown and not written', (
      WidgetTester tester,
    ) async {
      for (final int index in <int>[0, 4]) {
        final Map<String, Object?> record = hookEntry(index);
        final Harness h = hookDetail(record);
        h.backend.answers['GET /api/exceptions'] = (
          200,
          <String, Object?>{...shared('hooks_list')}..remove('hooks_writable'),
        );
        await openAt(tester, '/exceptions/${record['id']}', harness: h);
        expect(find.textContaining('managed with the command'), findsOneWidget);
        for (final String action in <String>[
          'Change',
          'Withdraw',
          'Register again',
        ]) {
          expect(find.text(action), findsNothing);
        }
        await goTo(tester, '/exceptions/new');
        expect(find.text('Software'), findsOneWidget);
        expect(find.text('Hook'), findsNothing);
        await tester.pumpWidget(const SizedBox.shrink());
      }
    });

    testWidgets('the account narrows the list; not valid ones have a filter', (
      WidgetTester tester,
    ) async {
      await openAt(tester, '/exceptions', harness: hooksHarness());
      expect(find.text('SC-AWS-S3-005'), findsOneWidget);
      expect(find.text('loose'), findsNothing);
      await pick(tester, 'AWS account', '111111111111');
      await pick(tester, 'State: In force', 'Not valid');
      expect(find.text('loose'), findsOneWidget);
    });

    testWidgets('a bad entry is said, and the others are shown', (
      WidgetTester tester,
    ) async {
      final Harness h = exceptionsHarness();
      h.backend.answers['GET /api/exceptions'] = (
        200,
        <String, Object?>{
          'hooks': 'off',
          'exceptions': <Object?>[entry(0), <String, Object?>{}],
        },
      );
      await openAt(tester, '/exceptions', harness: h);
      expect(find.text('SAMPLE-2030-0001'), findsOneWidget);
      expect(find.textContaining('The list is incomplete.'), findsOneWidget);
    });

    testWidgets('a change sends the version and the keys', (
      WidgetTester tester,
    ) async {
      final Harness h = hookDetail(shared('hooks_detail'));
      h.backend.answers['POST /api/exceptions/$hookId/change'] = answer(
        'hooks_writes',
        'change',
      );
      await openAt(tester, '/exceptions/$hookId', harness: h);
      expect(find.text('Hooks do not send findings here'), findsOneWidget);
      await press(tester, 'Change');
      await write(tester, 'Last day', '2030-02-25');
      await write(tester, 'Reason', 'No fixed version yet.');
      await press(tester, 'Review change');
      await press(tester, 'Save change');
      expect(bodies(h, '/api/exceptions/$hookId/change'), <Object?>[
        <String, Object?>{...hookKeys(), ...part('hooks_requests', 'change')},
      ]);
      expect(find.text('Change saved.'), findsOneWidget);
    });

    testWidgets('a withdrawal says what it deletes, and ends in its audit', (
      WidgetTester tester,
    ) async {
      final Harness h = hookDetail(shared('hooks_detail'));
      final String path = '/api/exceptions/$hookId/withdraw';
      h.backend.answers['POST $path'] = (502, null);
      await openAt(tester, '/exceptions/$hookId', harness: h);
      await press(tester, 'Withdraw');
      expect(
        find.textContaining('The record is deleted. Its audit stays here.'),
        findsOneWidget,
      );
      expect(
        find.textContaining('The next deployment of this stack'),
        findsOneWidget,
      );
      await press(tester, 'Withdraw exception');
      expect(bodies(h, path), <Object?>[hookKeys()]);
      expect(find.textContaining('Not confirmed.'), findsOneWidget);
      expect(find.textContaining('Nothing changed'), findsNothing);
      h.backend.answers['POST $path'] = answer('hooks_writes', 'withdraw');
      // The server now answers from the audit.
      h.backend.answers['GET /api/exceptions/$hookId'] = (
        200,
        detailOf(
          part('hooks_writes', 'withdraw')['body']! as Map<String, Object?>,
          audit: <Object?>[
            <String, Object?>{
              'action': 'withdraw',
              'at': '2030-01-21T12:00:00+00:00',
              'by': 'sample',
              'result': 'done',
              'before': <String, Object?>{'reason': 'No fixed version yet.'},
              'after': null,
            },
          ],
        ),
      );
      await press(tester, 'Withdraw');
      await press(tester, 'Withdraw exception');
      expect(find.textContaining('Withdrawn. The next'), findsOneWidget);
      expect(find.text('Withdrawn'), findsOneWidget);
      expect(find.textContaining('Withdrawn · sample'), findsOneWidget);
      expect(find.text('Withdraw'), findsNothing);
      expect(find.textContaining('managed with the command'), findsNothing);
    });

    testWidgets('a withdrawal without an audit to show says it was removed', (
      WidgetTester tester,
    ) async {
      final Harness h = hookDetail(shared('hooks_detail'));
      h.backend.answers['POST /api/exceptions/$hookId/withdraw'] = answer(
        'hooks_writes',
        'withdraw',
      );
      await openAt(tester, '/exceptions/$hookId', harness: h);
      h.backend.answers['GET /api/exceptions/$hookId'] = (
        404,
        <String, Object?>{'code': 'not_found'},
      );
      await press(tester, 'Withdraw');
      await press(tester, 'Withdraw exception');
      expect(find.text('It was removed.'), findsOneWidget);
      expect(find.text('This exception does not exist'), findsNothing);
    });

    testWidgets('a record that is not valid can only be withdrawn', (
      WidgetTester tester,
    ) async {
      // Also one without a date, a reason or an author.
      for (final Map<String, Object?> record in <Map<String, Object?>>[
        hookEntry(2),
        <String, Object?>{
          ...hookEntry(2),
          'reason': null,
          'created_at': null,
          'created_by': null,
          'last_day': null,
        },
      ]) {
        await openAt(
          tester,
          '/exceptions/${record['id']}',
          harness: hookDetail(record),
        );
        expect(find.textContaining('The hooks do not use it'), findsOneWidget);
        expect(find.text('Withdraw'), findsOneWidget);
        expect(find.text('Change'), findsNothing);
        expect(find.text('Register again'), findsNothing);
        await tester.pumpWidget(const SizedBox.shrink());
      }
    });

    testWidgets('an expired one fills the form again', (
      WidgetTester tester,
    ) async {
      final Map<String, Object?> old = hookEntry(4);
      await openAt(
        tester,
        '/exceptions/${old['id']}',
        harness: hookDetail(old),
      );
      expect(find.text('Withdraw'), findsOneWidget);
      await press(tester, 'Register again');
      expect(find.byTooltip('Remove account 111111111111'), findsOneWidget);
      expect(find.widgetWithText(TextField, 'sample'), findsOneWidget);
      expect(find.text('Whole stack'), findsOneWidget);
      expect(
        find.widgetWithText(TextField, 'Loaded by the command.'),
        findsNothing,
      );
    });
  });
}
