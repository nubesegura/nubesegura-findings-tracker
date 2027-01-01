import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/exceptions.dart';
import '../api/failures.dart';
import '../api/findings.dart';
import '../api/scans.dart';
import '../l10n/app_localizations.dart';
import '../session/return_address.dart';
import '../session/session.dart';
import '../ui/failure_view.dart';
import '../ui/sample_strip.dart';
import 'app_theme.dart';
import 'portal.dart';

/// The destinations of the menu, in its order.
enum PortalDestination {
  repositories(repositoriesPath, Icons.folder_outlined, Icons.folder),
  accounts(accountsPath, Icons.cloud_outlined, Icons.cloud),
  findings(findingsPath, Icons.bug_report_outlined, Icons.bug_report),
  exceptions(exceptionsPath, Icons.verified_user_outlined, Icons.verified_user),
  scans(scansPath, Icons.fact_check_outlined, Icons.fact_check);

  const PortalDestination(this.path, this.icon, this.selectedIcon);

  final String path;
  final IconData icon;
  final IconData selectedIcon;

  String label(AppLocalizations l10n) => switch (this) {
    PortalDestination.repositories => l10n.repositories,
    PortalDestination.accounts => l10n.accounts,
    PortalDestination.findings => l10n.findings,
    PortalDestination.exceptions => l10n.exceptions,
    PortalDestination.scans => l10n.scans,
  };
}

/// Frame of every screen with a session: title, account menu, sample strip and
/// the menu of destinations. After a refusal of access it shows only that.
class PortalShell extends StatelessWidget {
  const PortalShell({
    super.key,
    required this.portal,
    required this.name,
    required this.title,
    required this.child,
    this.destination,
    this.onBack,
    this.actions = const <Widget>[],
  });

  final Portal portal;

  /// Name of the screen in the title of the browser tab.
  final String name;

  /// Text of the bar on top.
  final String title;
  final Widget child;

  /// Null for a full page, without a menu.
  final PortalDestination? destination;
  final VoidCallback? onBack;

  /// Buttons of the screen in the bar on top, before the account.
  final List<Widget> actions;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return Title(
      title: '$name - ${l10n.appTitle}',
      color: Theme.of(context).colorScheme.primary,
      child: ValueListenableBuilder<bool>(
        valueListenable: portal.api.forbidden,
        builder: (BuildContext context, bool forbidden, _) =>
            _frame(context, forbidden),
      ),
    );
  }

  Widget _frame(BuildContext context, bool forbidden) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final PortalDestination? current = forbidden ? null : destination;
    final VoidCallback? back = forbidden ? null : onBack;
    final Widget content = forbidden ? NoAccessView(portal.session) : child;
    final bool compact = isCompact(context);
    return Scaffold(
      appBar: AppBar(
        automaticallyImplyLeading: false,
        leading: back == null ? null : BackButton(onPressed: back),
        title: Semantics(
          header: true,
          child: Text(forbidden ? l10n.appTitle : title),
        ),
        actions: <Widget>[
          if (!forbidden) ...actions,
          _AccountMenu(session: portal.session),
        ],
      ),
      body: SafeArea(
        child: WithSampleStrip(
          sample: portal.session.config.sampleData,
          child: current == null || compact
              ? content
              : Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    _rail(context, current),
                    const VerticalDivider(width: 1),
                    Expanded(child: content),
                  ],
                ),
        ),
      ),
      bottomNavigationBar: current != null && compact
          ? _bar(context, current)
          : null,
    );
  }

  /// Five labels share the width: on a narrow phone their text grows less and
  /// the longest ones are shortened.
  Widget _bar(BuildContext context, PortalDestination current) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final double width = MediaQuery.sizeOf(context).width;
    return MediaQuery.withClampedTextScaling(
      maxScaleFactor: (width / 325).clamp(1, 1.3),
      child: Builder(
        builder: (BuildContext context) => _labels(
          context,
          NavigationBar(
            selectedIndex: current.index,
            onDestinationSelected: (int i) => _go(context, i),
            destinations: <Widget>[
              for (final PortalDestination d in PortalDestination.values)
                NavigationDestination(
                  icon: Icon(d.icon),
                  selectedIcon: Icon(d.selectedIcon),
                  label: _label(context, l10n, d),
                  tooltip: d.label(l10n),
                ),
            ],
          ),
        ),
      ),
    );
  }

  /// Without the letter spacing "Repositories" fits a slot of 70 pixels, that
  /// of a phone of 360, at the normal text size.
  static Widget _labels(BuildContext context, Widget bar) {
    if (!_noSpacing(context)) return bar;
    final ThemeData theme = Theme.of(context);
    return Theme(
      data: theme.copyWith(
        textTheme: theme.textTheme.copyWith(
          labelMedium: theme.textTheme.labelMedium!.copyWith(letterSpacing: 0),
        ),
      ),
      child: bar,
    );
  }

  static bool _noSpacing(BuildContext context) =>
      _slot(context) < 80 && MediaQuery.textScalerOf(context).scale(10) <= 10;

  static double _slot(BuildContext context) =>
      MediaQuery.sizeOf(context).width / PortalDestination.values.length;

  /// "Repositories" needs about 80 pixels for each size of the text, 70
  /// without spacing; "Accounts" only does not fit with large text.
  static String _label(
    BuildContext context,
    AppLocalizations l10n,
    PortalDestination d,
  ) {
    final double slot = _slot(context);
    final double scale = MediaQuery.textScalerOf(context).scale(10) / 10;
    return switch (d) {
      PortalDestination.repositories
          when slot < (_noSpacing(context) ? 70 : 80 * scale) =>
        l10n.repositoriesShort,
      PortalDestination.accounts when slot < 80 && scale > 1 =>
        l10n.accountsShort,
      _ => d.label(l10n),
    };
  }

  Widget _rail(BuildContext context, PortalDestination current) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final bool extended = MediaQuery.sizeOf(context).width >= 840;
    return NavigationRail(
      scrollable: true,
      extended: extended,
      minExtendedWidth: 200,
      labelType: extended
          ? NavigationRailLabelType.none
          : NavigationRailLabelType.all,
      selectedIndex: current.index,
      onDestinationSelected: (int i) => _go(context, i),
      destinations: <NavigationRailDestination>[
        for (final PortalDestination d in PortalDestination.values)
          NavigationRailDestination(
            icon: Icon(d.icon),
            selectedIcon: Icon(d.selectedIcon),
            label: Text(d.label(l10n)),
          ),
      ],
    );
  }

  /// The menu opens each list with all of it.
  void _go(BuildContext context, int index) {
    final PortalDestination next = PortalDestination.values[index];
    // A list under a destination goes back to it.
    if (next == destination && onBack == null) return;
    portal.findingsFilter = const FindingsFilter();
    portal.scansFilter = const ScansFilter();
    portal.exceptionQuery = const ExceptionQuery();
    portal.failuresFilter = const FailuresFilter();
    context.go(next.path);
  }
}

class _AccountMenu extends StatelessWidget {
  const _AccountMenu({required this.session});

  final Session session;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return PopupMenuButton<void>(
      tooltip: l10n.account,
      icon: const Icon(Icons.account_circle_outlined),
      itemBuilder: (BuildContext context) => <PopupMenuEntry<void>>[
        _UserHeader(session.userName),
        PopupMenuItem<void>(onTap: session.signOut, child: Text(l10n.signOut)),
      ],
    );
  }
}

/// The user name on top of the account menu: a heading, not an option.
class _UserHeader extends PopupMenuEntry<void> {
  const _UserHeader(this.name);

  final String name;

  @override
  double get height => kMinInteractiveDimension;

  @override
  bool represents(void value) => false;

  @override
  State<_UserHeader> createState() => _UserHeaderState();
}

class _UserHeaderState extends State<_UserHeader> {
  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.all(AppSpacing.md),
      child: Semantics(
        header: true,
        child: Text(
          widget.name,
          style: theme.textTheme.titleSmall?.copyWith(
            color: theme.colorScheme.onSurface,
          ),
        ),
      ),
    );
  }
}
