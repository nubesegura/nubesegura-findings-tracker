import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../l10n/app_localizations.dart';
import '../session/return_address.dart';
import '../session/session.dart';
import '../ui/accounts_screen.dart';
import '../ui/exception_form_screen.dart';
import '../ui/exception_screen.dart';
import '../ui/exceptions_screen.dart';
import '../ui/failure_screen.dart';
import '../ui/failures_screen.dart';
import '../ui/finding_screen.dart';
import '../ui/findings_screen.dart';
import '../ui/mark_screen.dart';
import '../ui/message_view.dart';
import '../ui/repositories_screen.dart';
import '../ui/sample_strip.dart';
import '../ui/scans_screen.dart';
import 'app_theme.dart';
import 'portal.dart';

/// The portal: login screens without a session, the router with one.
class PortalApp extends StatefulWidget {
  const PortalApp({
    super.key,
    required this.session,
    required this.api,
    this.themeMode = ThemeMode.system,
  });

  final Session session;
  final ApiClient api;
  final ThemeMode themeMode;

  @override
  State<PortalApp> createState() => _PortalAppState();
}

class _PortalAppState extends State<PortalApp> {
  GoRouter? _router;

  @override
  void initState() {
    super.initState();
    widget.session.addListener(_dropData);
  }

  @override
  void dispose() {
    widget.session.removeListener(_dropData);
    _router?.dispose();
    super.dispose();
  }

  /// Without a session the screens go away, and their data with them.
  void _dropData() {
    if (widget.session.phase == SessionPhase.signedIn) return;
    final GoRouter? router = _router;
    _router = null;
    // At once: the page leaves for the login before the next frame.
    widget.session.browser.askBeforeLeaving(ask: false);
    // After the frame that removes the widgets that listen to it.
    WidgetsBinding.instance.addPostFrameCallback((_) => router?.dispose());
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.session,
      builder: (BuildContext context, _) {
        if (widget.session.phase != SessionPhase.signedIn) {
          return PlainApp(
            themeMode: widget.themeMode,
            sample: widget.session.config.sampleData,
            builder: _sessionScreen,
          );
        }
        return MaterialApp.router(
          debugShowCheckedModeBanner: false,
          onGenerateTitle: (BuildContext context) =>
              AppLocalizations.of(context).appTitle,
          theme: AppTheme.light(),
          darkTheme: AppTheme.dark(),
          themeMode: widget.themeMode,
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          routerConfig: _router ??= _buildRouter(),
        );
      },
    );
  }

  Widget _sessionScreen(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final MessageAction signIn = MessageAction(
      l10n.signIn,
      widget.session.signIn,
    );
    return switch (widget.session.phase) {
      SessionPhase.signedOut => MessageView(
        icon: Icons.logout,
        message: l10n.signedOutMessage,
        primary: signIn,
      ),
      SessionPhase.ended => MessageView(
        icon: Icons.lock_clock_outlined,
        message: l10n.sessionEndedMessage,
        primary: signIn,
      ),
      SessionPhase.loginFailed => MessageView(
        icon: Icons.error_outline,
        message: l10n.loginFailedMessage,
        primary: signIn,
      ),
      // Starting, or leaving for the login or the logout.
      _ => Center(
        child: CircularProgressIndicator(semanticsLabel: l10n.loading),
      ),
    };
  }

  GoRouter _buildRouter() {
    // Dropped with the router, so a new session starts without filters.
    final Portal portal = Portal(session: widget.session, api: widget.api);
    return GoRouter(
      // The session already put the screen to open in the address.
      initialLocation: widget.session.browser.location.fragment,
      overridePlatformDefaultLocation: true,
      onException: (_, _, GoRouter router) => router.go(repositoriesPath),
      // An address never carries filters or anything else.
      redirect: (_, GoRouterState state) =>
          state.uri.hasQuery ? state.uri.path : null,
      routes: <RouteBase>[
        _destination(repositoriesPath, RepositoriesScreen(portal: portal)),
        _destination(accountsPath, AccountsScreen(portal: portal)),
        _destination(
          failuresPath,
          FailuresScreen(portal: portal),
          routes: <RouteBase>[
            GoRoute(
              path: ':id',
              builder: (_, GoRouterState state) {
                final String id = state.pathParameters['id']!;
                return FailureScreen(
                  key: ValueKey<String>(id),
                  portal: portal,
                  id: id,
                );
              },
            ),
          ],
        ),
        _destination(
          findingsPath,
          FindingsScreen(portal: portal),
          routes: <RouteBase>[
            GoRoute(
              path: ':id',
              builder: (_, GoRouterState state) {
                final String id = state.pathParameters['id']!;
                return FindingScreen(
                  key: ValueKey<String>(id),
                  portal: portal,
                  id: id,
                );
              },
            ),
          ],
        ),
        _destination(
          exceptionsPath,
          ExceptionsScreen(portal: portal),
          routes: <RouteBase>[
            _form(portal, 'new', () => ExceptionFormScreen(portal: portal)),
            _form(portal, 'mark', () => MarkScreen(portal: portal)),
            GoRoute(
              path: ':id',
              onExit: (_, _) => portal.canLeave?.call() ?? true,
              builder: (_, GoRouterState state) {
                final String id = state.pathParameters['id']!;
                return ExceptionScreen(
                  key: ValueKey<String>(id),
                  portal: portal,
                  id: id,
                );
              },
            ),
          ],
        ),
        _destination(scansPath, ScansScreen(portal: portal)),
      ],
    );
  }

  /// A screen that asks before the data typed in it is lost.
  GoRoute _form(Portal portal, String path, Widget Function() screen) {
    return GoRoute(
      path: path,
      onExit: (_, _) => portal.canLeave?.call() ?? true,
      builder: (_, _) => screen(),
    );
  }

  /// A screen of the menu: it changes without a transition.
  GoRoute _destination(
    String path,
    Widget screen, {
    List<RouteBase> routes = const <RouteBase>[],
  }) {
    return GoRoute(
      path: path,
      pageBuilder: (_, GoRouterState state) =>
          NoTransitionPage<void>(key: state.pageKey, child: screen),
      routes: routes,
    );
  }
}

/// An app without navigator, so it never rewrites the address: for the screens
/// without a session.
class PlainApp extends StatelessWidget {
  const PlainApp({
    super.key,
    required this.builder,
    this.sample = false,
    this.themeMode = ThemeMode.system,
  });

  final WidgetBuilder builder;
  final bool sample;
  final ThemeMode themeMode;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      onGenerateTitle: (BuildContext context) =>
          AppLocalizations.of(context).appTitle,
      theme: AppTheme.light(),
      darkTheme: AppTheme.dark(),
      themeMode: themeMode,
      localizationsDelegates: AppLocalizations.localizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      builder: (BuildContext context, _) => Scaffold(
        appBar: AppBar(title: Text(AppLocalizations.of(context).appTitle)),
        body: SafeArea(
          child: WithSampleStrip(
            sample: sample,
            child: Builder(builder: builder),
          ),
        ),
      ),
    );
  }
}
