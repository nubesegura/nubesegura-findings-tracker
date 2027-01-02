/// The words and icons shared by the screens. A state is always an icon and its
/// words, never a color alone.
library;

import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../api/exception_rules.dart';
import '../api/exceptions.dart';
import '../api/failures.dart';
import '../api/findings.dart';
import '../api/state.dart';
import '../app/app_theme.dart';
import '../l10n/app_localizations.dart';

String formatDate(DateTime at) => DateFormat('d MMM y').format(at);

/// A date of the contract, such as `25 Jan 2027`.
String longDate(String date) => formatDate(parseDay(date)!);

String typeLabel(AppLocalizations l10n, ExceptionType type) => switch (type) {
  ExceptionType.hook => l10n.typeHook,
  ExceptionType.checkov => l10n.typeCheckov,
  ExceptionType.software => l10n.typeSoftware,
  ExceptionType.falsePositive => l10n.typeFalsePositive,
  ExceptionType.revoked => l10n.typeRevoked,
};

String repositoryLabel(AppLocalizations l10n, int? id, String? name) =>
    name ?? l10n.privateRepository('$id');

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
      Severity.informational => l10n.severityInformational,
      Severity.noSeverity => l10n.severityNone,
    };

/// That a scan failed and, for the images, why. A reason without its own words
/// says only that it failed.
String scanFailure(AppLocalizations l10n, Tool tool, String? reason) {
  final String? why = tool != Tool.ecr
      ? null
      : switch (reason) {
          'no_image' => l10n.ecrNoImage,
          'timeout' => l10n.ecrTimeout,
          'scan_failed' => l10n.ecrScanFailed,
          'image_not_supported' => l10n.ecrImageNotSupported,
          'old_result' => l10n.ecrOldResult,
          'incomplete_result' => l10n.ecrIncompleteResult,
          'too_large' => l10n.ecrTooLarge,
          'registry_unreadable' => l10n.ecrRegistryUnreadable,
          _ => null,
        };
  return why == null ? l10n.stateScanFailed : l10n.scanFailedReason(why);
}

String statusLabel(AppLocalizations l10n, FindingStatus status) =>
    switch (status) {
      FindingStatus.open => l10n.findingOpen,
      FindingStatus.reopened => l10n.findingReopened,
      FindingStatus.solved => l10n.noLongerReported,
      FindingStatus.accepted => l10n.filterAccepted,
      FindingStatus.falsePositive => l10n.typeFalsePositive,
      FindingStatus.revoked => l10n.typeRevoked,
    };

String failureSeverityLabel(AppLocalizations l10n, FailureSeverity severity) =>
    switch (severity) {
      FailureSeverity.critical => l10n.severityCritical,
      FailureSeverity.high => l10n.severityHigh,
      FailureSeverity.medium => l10n.severityMedium,
      FailureSeverity.low => l10n.severityLow,
      FailureSeverity.informational => l10n.severityInformational,
    };

String failureStateLabel(AppLocalizations l10n, FailureStateFilter state) =>
    switch (state) {
      FailureStateFilter.open => l10n.findingOpen,
      FailureStateFilter.reopened => l10n.findingReopened,
      FailureStateFilter.suppressed => l10n.suppressed,
      FailureStateFilter.solved => l10n.solved,
      FailureStateFilter.notEvaluated => l10n.notEvaluated,
    };

/// The name of an account, or the end of its ID.
String accountLabel(AppLocalizations l10n, AccountRef account) =>
    account.name ?? l10n.idEnding(account.idEnding);

/// The state of a failure, without what says whether it was evaluated.
class FailureStatusMark extends StatelessWidget {
  const FailureStatusMark(this.status, {super.key});

  final FailureStatus status;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ThemeData theme = Theme.of(context);
    final Color neutral = theme.colorScheme.onSurfaceVariant;
    final (IconData icon, String text, Color color) = switch (status) {
      FailureStatus.open => (
        Icons.radio_button_unchecked,
        l10n.findingOpen,
        neutral,
      ),
      FailureStatus.reopened => (
        Icons.replay,
        l10n.findingReopened,
        theme.extension<StatusColors>()!.warning,
      ),
      FailureStatus.suppressed => (
        Icons.visibility_off,
        l10n.suppressed,
        neutral,
      ),
      // No success color: a resource that is gone proves no correction.
      FailureStatus.solved => (Icons.history, l10n.solved, neutral),
    };
    return Mark(icon, text, color);
  }
}

/// A warning mark for what the last report did not evaluate.
class NotEvaluatedMark extends StatelessWidget {
  const NotEvaluatedMark(this.text, {super.key});

  final String text;

  @override
  Widget build(BuildContext context) {
    return Mark(
      Icons.help_outline,
      text,
      Theme.of(context).extension<StatusColors>()!.warning,
    );
  }
}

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
  const StatusMark(this.status, {super.key, this.until, this.utc = false});

  /// Says that the date is in UTC: in a detail, not in the rows.
  final bool utc;

  final FindingStatus status;

  /// The last day of the exception that accepts it.
  final String? until;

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
      // Nor for a covered one: it is not corrected.
      FindingStatus.accepted => (Icons.event_available, neutral),
      FindingStatus.falsePositive => (Icons.block, neutral),
      FindingStatus.revoked => (Icons.key_off, neutral),
    };
    final AppLocalizations l10n = AppLocalizations.of(context);
    return Mark(
      icon,
      status == FindingStatus.accepted && until != null
          ? l10n.acceptedUntil(
              utc ? l10n.dateUtc(longDate(until!)) : longDate(until!),
            )
          : statusLabel(l10n, status),
      color,
    );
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

/// When an exception or a mark ends, or how it ended.
class EntryStateMark extends StatelessWidget {
  const EntryStateMark(this.entry, {super.key, required this.now});

  final ExceptionEntry entry;
  final DateTime now;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ThemeData theme = Theme.of(context);
    final Color neutral = theme.colorScheme.onSurfaceVariant;
    final String? last = entry.lastDay;
    return switch (entry.stateAt(now)) {
      EntryState.inForce when last == null => Mark(
        entry.type == ExceptionType.revoked ? Icons.key_off : Icons.block,
        l10n.noEndDate,
        neutral,
      ),
      EntryState.inForce when entry.expiresSoon(now) => Mark(
        Icons.schedule,
        l10n.expiresSoon(daysUntil(last!, now), longDate(last)),
        theme.extension<StatusColors>()!.warning,
      ),
      EntryState.inForce => Mark(
        Icons.event_available,
        l10n.untilDate(longDate(last!)),
        neutral,
      ),
      EntryState.expired => Mark(
        Icons.event_busy,
        last == null ? l10n.stateExpired : l10n.expiredOn(longDate(last)),
        neutral,
      ),
      EntryState.withdrawn => Mark(
        Icons.remove_circle_outline,
        l10n.stateWithdrawn,
        neutral,
      ),
      EntryState.undone => Mark(Icons.undo, l10n.stateUndone, neutral),
      EntryState.notValid => Mark(
        Icons.error_outline,
        l10n.stateNotValid,
        theme.colorScheme.error,
      ),
    };
  }
}
