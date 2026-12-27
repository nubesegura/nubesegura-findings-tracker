import 'package:findings_tracker/app/app_theme.dart';
import 'package:findings_tracker/session/session.dart';
import 'package:findings_tracker/ui/keyboard_list.dart';
import 'package:flutter/gestures.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

import 'support/fakes.dart';

/// The check of the tab coming back to the front.
Future<void> comeBack(WidgetTester tester) async {
  for (final AppLifecycleState state in <AppLifecycleState>[
    AppLifecycleState.inactive,
    AppLifecycleState.hidden,
    AppLifecycleState.inactive,
    AppLifecycleState.resumed,
  ]) {
    tester.binding.handleAppLifecycleStateChanged(state);
  }
  await tester.pumpAndSettle();
}

const String noAccess =
    'Your user has no access to this portal. Contact SecOps.';

void main() {
  testWidgets('every repository shows its state, counts and tools', (
    WidgetTester tester,
  ) async {
    await open(tester, Harness(), size: const Size(1280, 800));

    for (final String text in <String>[
      'demo-web',
      'With findings',
      '1 Critical',
      '1 High',
      '0 Medium',
      '1 No severity',
      'Not scanned',
      'No findings',
      'Never',
      'Last scan 42 days ago',
      '11 Nov 2026',
      'Sample data',
    ]) {
      expect(find.text(text), findsWidgets, reason: text);
    }
    // demo-jobs and demo-tools; demo-api has none and says so as its state.
    expect(find.text('No open findings'), findsNWidgets(2));
    expect(
      tester.getTopLeft(find.text('demo-web')).dy,
      lessThan(tester.getTopLeft(find.text('demo-api')).dy),
    );
  });

  testWidgets('a phone leaves out the severities without findings', (
    WidgetTester tester,
  ) async {
    await open(tester, Harness());

    // The title and its tab in the menu.
    expect(find.text('Repositories'), findsNWidgets(2));
    expect(find.text('1 Critical'), findsOneWidget);
    expect(find.text('0 Medium'), findsNothing);
  });

  testWidgets('a private repository without a name shows its number', (
    WidgetTester tester,
  ) async {
    final Harness h = Harness(sample: false)
      ..backend.repositories = <Object?>[repository(null, 'no_findings')];
    await open(tester, h);

    expect(find.text('Private repository 900001'), findsOneWidget);
    expect(find.text('Sample data'), findsNothing);
  });

  testWidgets('no registered repositories is said', (
    WidgetTester tester,
  ) async {
    await open(tester, Harness()..backend.repositories = <Object?>[]);

    expect(find.text('There are no registered repositories'), findsOneWidget);
  });

  testWidgets('HTML and links in a name are shown as text', (
    WidgetTester tester,
  ) async {
    const String name = '<b>demo</b> <a href="https://example.com">x</a>';
    final Harness h = Harness()
      ..backend.repositories = <Object?>[repository(name, 'no_findings')];
    await open(tester, h);

    expect(find.text(name), findsOneWidget);
    final RenderParagraph shown = tester.renderObject(find.text(name));
    shown.text.visitChildren((InlineSpan span) {
      expect((span as TextSpan).recognizer, isNot(isA<GestureRecognizer>()));
      return true;
    });
  });

  for (final Size size in <Size>[const Size(360, 800), const Size(1280, 800)]) {
    testWidgets('text at 200 % fits at ${size.width.round()} px', (
      WidgetTester tester,
    ) async {
      final Harness h = Harness()
        ..backend.repositories = <Object?>[
          ...sampleRepositories(),
          repository('demo-${'long-name-' * 9}', 'no_findings', id: 900005),
        ];
      // An overflow fails the test by itself.
      await open(tester, h, size: size, textScale: 2);
      await tester.scrollUntilVisible(
        find.textContaining('long-name'),
        300,
        scrollable: find.descendant(
          of: find.byType(KeyboardList),
          matching: find.byType(Scrollable),
        ),
      );

      expect(tester.takeException(), isNull);
    });
  }

  testWidgets('a 403 clears the data and offers only sign out', (
    WidgetTester tester,
  ) async {
    final Harness h = Harness();
    await open(tester, h);
    h.backend.stateStatus = 403;
    await comeBack(tester);

    expect(find.text(noAccess), findsOneWidget);
    expect(find.text('demo-web'), findsNothing);
    expect(find.text('Try again'), findsNothing);
    await tester.tap(find.text('Sign out'));
    await tester.pump(const Duration(seconds: 1));
    expect(h.browser.left!.path, '/logout');
  });

  testWidgets('a 401 clears the data', (WidgetTester tester) async {
    final Harness h = Harness();
    await open(tester, h);
    h.now = h.now.add(const Duration(minutes: 2));
    h.backend.stateStatus = 401;
    await comeBack(tester);

    expect(h.session.phase, SessionPhase.ended);
    expect(find.text('demo-web'), findsNothing);
    expect(
      find.text('Your session ended. Sign in to continue.'),
      findsOneWidget,
    );
  });

  testWidgets('an expired session is found without any click', (
    WidgetTester tester,
  ) async {
    final Harness h = Harness();
    await open(tester, h);
    h.now = h.now.add(const Duration(minutes: 5));
    h.backend.refreshStatus = 400;
    await tester.pump(const Duration(minutes: 5));
    await tester.pumpAndSettle();

    expect(find.text('demo-web'), findsNothing);
    expect(
      find.text('Your session ended. Sign in to continue.'),
      findsOneWidget,
    );
    await tester.tap(find.text('Sign in'));
    await tester.pump();
    expect(h.browser.left!.path, '/oauth2/authorize');
  });

  testWidgets('a 429 keeps the data and can be retried', (
    WidgetTester tester,
  ) async {
    final Harness h = Harness();
    await open(tester, h);
    h.backend.stateStatus = 429;
    await comeBack(tester);

    expect(
      find.text('Too many requests. Try again in a moment.'),
      findsOneWidget,
    );
    expect(find.text('demo-web'), findsOneWidget);

    h.backend.stateStatus = 200;
    await tester.tap(find.text('Try again'));
    await tester.pumpAndSettle();
    expect(
      find.text('Too many requests. Try again in a moment.'),
      findsNothing,
    );
    expect(find.text('demo-web'), findsOneWidget);
  });

  testWidgets('a 429 that outlasts the session leaves no data', (
    WidgetTester tester,
  ) async {
    final Harness h = Harness();
    await open(tester, h);
    h.backend.stateStatus = 429;
    await comeBack(tester);
    expect(find.text('demo-web'), findsOneWidget);

    h.now = h.now.add(const Duration(minutes: 61));
    h.backend.refreshStatus = 400;
    await tester.pump(const Duration(minutes: 5));
    await tester.pumpAndSettle();

    expect(find.text('demo-web'), findsNothing);
    expect(
      find.text('Your session ended. Sign in to continue.'),
      findsOneWidget,
    );
  });

  testWidgets('the keyboard scrolls the list', (WidgetTester tester) async {
    await open(tester, Harness(), size: const Size(1000, 300));
    final ScrollPosition position = tester
        .state<ScrollableState>(
          find.descendant(
            of: find.byType(KeyboardList),
            matching: find.byType(Scrollable),
          ),
        )
        .position;
    Future<double> press(LogicalKeyboardKey key) async {
      await tester.sendKeyEvent(key);
      await tester.pumpAndSettle();
      return position.pixels;
    }

    final double line = await press(LogicalKeyboardKey.arrowDown);
    expect(line, greaterThan(0));
    final double page = await press(LogicalKeyboardKey.pageDown);
    expect(page, greaterThan(line));
    expect(await press(LogicalKeyboardKey.arrowUp), lessThan(page));
    expect(await press(LogicalKeyboardKey.end), position.maxScrollExtent);
    expect(
      await press(LogicalKeyboardKey.pageUp),
      lessThan(position.maxScrollExtent),
    );
    expect(await press(LogicalKeyboardKey.home), 0);
  });

  for (final (FocusHighlightStrategy strategy, String use, bool framed)
      in <(FocusHighlightStrategy, String, bool)>[
        (FocusHighlightStrategy.alwaysTraditional, 'a keyboard', true),
        (FocusHighlightStrategy.alwaysTouch, 'touch', false),
      ]) {
    testWidgets('the list has a focus frame with $use: $framed', (
      WidgetTester tester,
    ) async {
      FocusManager.instance.highlightStrategy = strategy;
      addTearDown(
        () => FocusManager.instance.highlightStrategy =
            FocusHighlightStrategy.automatic,
      );
      await open(tester, Harness());

      final DecoratedBox box = tester.widget(
        find.descendant(
          of: find.byType(KeyboardList),
          matching: find.byWidgetPredicate(
            (Widget w) =>
                w is DecoratedBox &&
                w.position == DecorationPosition.foreground,
          ),
        ),
      );
      final Border border = (box.decoration as BoxDecoration).border! as Border;
      expect(
        border.top.color,
        framed ? AppTheme.light().colorScheme.primary : Colors.transparent,
      );
    });
  }

  testWidgets('errors are general, without data, and can be retried', (
    WidgetTester tester,
  ) async {
    final Harness h = Harness();
    await open(tester, h);
    h.backend.stateStatus = 503;
    await comeBack(tester);

    expect(
      find.text('Something went wrong. Reference: ref-1234'),
      findsOneWidget,
    );
    expect(find.text('demo-web'), findsNothing);

    h.backend.stateStatus = 200;
    await tester.tap(find.text('Try again'));
    await tester.pumpAndSettle();
    expect(find.text('demo-web'), findsOneWidget);
  });

  testWidgets('any typed address opens the repositories without it', (
    WidgetTester tester,
  ) async {
    final Harness h = Harness();
    await h.signedIn();
    h.browser.location = Uri.parse('$site/#/other?repository=demo');
    await tester.pumpWidget(h.app());
    await tester.pumpAndSettle();

    expect(find.text('demo-web'), findsOneWidget);
  });

  testWidgets('the account menu names the user and signs out', (
    WidgetTester tester,
  ) async {
    final Harness h = Harness();
    await open(tester, h);

    await tester.tap(find.byTooltip('Account'));
    await tester.pumpAndSettle();
    expect(find.text('sample.user'), findsOneWidget);
    await tester.tap(find.text('Sign out'));
    await tester.pump(const Duration(seconds: 1));

    expect(find.text('demo-web'), findsNothing);
    expect(h.browser.left!.path, '/logout');
  });
}
