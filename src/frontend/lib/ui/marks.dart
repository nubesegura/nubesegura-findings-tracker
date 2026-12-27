/// The words and icons shared by the screens. A state is always an icon and its
/// words, never a color alone.
library;

import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../api/findings.dart';
import '../api/state.dart';
import '../app/app_theme.dart';
import '../l10n/app_localizations.dart';

String formatDate(DateTime at) => DateFormat('d MMM y').format(at);

String formatMoment(DateTime at) =>
    "${DateFormat('d MMM y HH:mm').format(at)} UTC";

String shortCommit(String commit) =>
    commit.length > 7 ? commit.substring(0, 7) : commit;

String severityLabel(AppLocalizations l10n, Severity severity) =>
    switch (severity) {
      Severity.critical => l10n.severityCritical,
      Severity.high => l10n.severityHigh,
      Severity.medium => l10n.severityMedium,
      Severity.low => l10n.severityLow,
      Severity.noSeverity => l10n.severityNone,
    };

String statusLabel(AppLocalizations l10n, FindingStatus status) =>
    switch (status) {
      FindingStatus.open => l10n.findingOpen,
      FindingStatus.reopened => l10n.findingReopened,
      FindingStatus.solved => l10n.noLongerReported,
    };

class Mark extends StatelessWidget {
  const Mark(this.icon, this.text, this.color, {super.key});

  final IconData icon;
  final String text;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        Icon(
          icon,
          color: color,
          size: MediaQuery.textScalerOf(context).scale(18),
        ),
        const SizedBox(width: AppSpacing.xs),
        Flexible(
          child: Text(text, style: TextStyle(color: color)),
        ),
      ],
    );
  }
}

class StatusMark extends StatelessWidget {
  const StatusMark(this.status, {super.key});

  final FindingStatus status;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    final Color neutral = theme.colorScheme.onSurfaceVariant;
    final (IconData icon, Color color) = switch (status) {
      FindingStatus.open => (Icons.radio_button_unchecked, neutral),
      FindingStatus.reopened => (
        Icons.replay,
        theme.extension<StatusColors>()!.warning,
      ),
      // No success color: it does not prove a correction.
      FindingStatus.solved => (Icons.history, neutral),
    };
    return Mark(icon, statusLabel(AppLocalizations.of(context), status), color);
  }
}

class OverdueMark extends StatelessWidget {
  const OverdueMark({super.key});

  @override
  Widget build(BuildContext context) {
    return Mark(
      Icons.alarm,
      AppLocalizations.of(context).overdue,
      Theme.of(context).colorScheme.error,
    );
  }
}
