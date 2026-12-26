import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../l10n/app_localizations.dart';
import '../session/return_address.dart';
import '../session/session.dart';
import '../ui/message_view.dart';
import '../ui/repositories_screen.dart';
import '../ui/sample_strip.dart';
import 'app_theme.dart';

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
    return GoRouter(
      // The session already put the screen to open in the address.
      initialLocation: widget.session.browser.location.fragment,
      overridePlatformDefaultLocation: true,
      onException: (_, _, GoRouter router) => router.go(repositoriesPath),
      routes: <RouteBase>[
        GoRoute(
          path: repositoriesPath,
          // Its address never carries anything.
          redirect: (_, GoRouterState state) =>
              state.uri.hasQuery ? repositoriesPath : null,
          builder: (BuildContext context, _) =>
              RepositoriesScreen(session: widget.session, api: widget.api),
        ),
      ],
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
