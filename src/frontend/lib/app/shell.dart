import 'package:material_ui/material_ui.dart';

import '../l10n/app_localizations.dart';
import '../session/session.dart';
import '../ui/sample_strip.dart';
import 'app_theme.dart';

/// Frame of every screen with a session: title, account menu and sample strip.
/// Stage 2 has one screen, so there is no menu of destinations.
class PortalShell extends StatelessWidget {
  const PortalShell({
    super.key,
    required this.session,
    required this.title,
    required this.sample,
    required this.child,
  });

  final Session session;
  final String title;
  final bool sample;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Semantics(header: true, child: Text(title)),
        actions: <Widget>[_AccountMenu(session: session)],
      ),
      body: SafeArea(
        child: WithSampleStrip(sample: sample, child: child),
      ),
    );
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
