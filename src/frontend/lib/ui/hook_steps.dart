/// The review of the requests of a hook exception, built by the site, and what
/// happened to each one.
library;

import 'package:material_ui/material_ui.dart';

import '../api/hook_controls.dart';
import '../api/hook_registration.dart';
import '../api/writes.dart';
import '../app/app_theme.dart';
import '../l10n/app_localizations.dart';
import 'form_widgets.dart';
import 'marks.dart';
import 'sample_strip.dart';

/// Every request that is about to be sent. Nothing leaves before its button.
class HookReview extends StatelessWidget {
  const HookReview({
    super.key,
    required this.batch,
    required this.control,
    required this.typedStack,
    required this.progress,
    required this.onRegister,
    required this.onEdit,
  });

  final HookBatch batch;
  final HookControl control;

  /// The stack name as it was written.
  final String typedStack;

  /// The request on its way and their number; null when nothing is sent.
  final (int, int)? progress;
  final VoidCallback onRegister;
  final VoidCallback onEdit;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final Map<String, Object?> body = batch.lines.first.body;
    final String stack = body['stack_name']! as String;
    final int count = batch.lines.length;
    final (int, int)? progress = this.progress;
    return FormPage(
      busy: progress == null
          ? null
          : l10n.registeringCount(progress.$1, progress.$2),
      secondary: TextButton(
        onPressed: progress == null ? onEdit : null,
        child: Text(l10n.backToEdit),
      ),
      primary: FilledButton(
        onPressed: progress == null ? onRegister : null,
        child: Text(
          count == 1 ? l10n.registerException : l10n.registerCount(count),
        ),
      ),
      children: <Widget>[
        FocusedHeading(l10n.checkRegistration),
        ValueLine(l10n.type, l10n.typeHook),
        ValueLine(l10n.control, '${control.id} - ${control.title}'),
        ValueLine(l10n.stackName, stack),
        if (stack != typedStack) WarningLine(l10n.stackEndingRemoved(stack)),
        if (looksNested(stack)) WarningLine(l10n.looksNested),
        // A warning ends away from the next value.
        if (stack != typedStack || looksNested(stack))
          const SizedBox(height: AppSpacing.md),
        ValueLine(
          l10n.resource,
          body['logical_id'] as String? ?? l10n.wholeStack,
        ),
        ValueLine(l10n.lastDay, longDate(body['last_day']! as String)),
        ValueLine(l10n.reason, body['reason']! as String),
        Text(l10n.hookApplies),
        SectionTitle(l10n.hooksToRegister(count)),
        for (final (int index, HookLine line) in batch.lines.indexed)
          Text('${index + 1}. ${line.account} · ${line.region}'),
      ],
    );
  }
}

/// One result for each request. Nothing is called done unless the server said
/// so.
class HookResult extends StatelessWidget {
  const HookResult({
    super.key,
    required this.batch,
    required this.attempt,
    required this.progress,
    required this.onRetry,
    required this.onEdit,
    required this.onList,
    required this.onOpen,
  });

  final HookBatch batch;

  /// The summary takes the focus again after each attempt.
  final int attempt;
  final (int, int)? progress;
  final VoidCallback onRetry;
  final VoidCallback onEdit;
  final VoidCallback onList;
  final ValueChanged<String> onOpen;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final (int, int)? progress = this.progress;
    final bool idle = progress == null;
    return FormPage(
      busy: idle ? null : l10n.registeringCount(progress.$1, progress.$2),
      // With nothing saved, the values can be corrected.
      secondary: batch.settled
          ? null
          : TextButton(
              onPressed: idle ? onEdit : null,
              child: Text(l10n.backToEdit),
            ),
      primary: FilledButton(
        onPressed: idle ? onList : null,
        child: Text(l10n.goToExceptions),
      ),
      children: <Widget>[
        FocusedHeading(
          l10n.registeredCount(batch.registered, batch.lines.length),
          key: ValueKey<int>(attempt),
        ),
        if (batch.lines.any(
          (HookLine line) => line.state == LineState.notConfirmed,
        ))
          WarningLine(l10n.someNotConfirmed),
        if (idle && batch.lines.any((HookLine line) => line.outcome == null))
          WarningLine(l10n.sendingStopped),
        const SizedBox(height: AppSpacing.md),
        for (final HookLine line in batch.lines) _line(context, line),
        if (batch.pending > 0)
          Align(
            alignment: Alignment.centerLeft,
            child: OutlinedButton(
              onPressed: idle ? onRetry : null,
              child: Text(l10n.tryAgainCount(batch.pending)),
            ),
          ),
      ],
    );
  }

  Widget _line(BuildContext context, HookLine line) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ThemeData theme = Theme.of(context);
    final (IconData icon, Color color, String state) = switch (line.state) {
      LineState.registered => (
        Icons.check_circle_outline,
        theme.extension<StatusColors>()!.success,
        l10n.lineRegistered,
      ),
      LineState.notRegistered => (
        Icons.cancel_outlined,
        theme.colorScheme.error,
        l10n.lineNotRegistered,
      ),
      LineState.notConfirmed => (
        Icons.help_outline,
        theme.extension<StatusColors>()!.warning,
        l10n.auditNotConfirmed,
      ),
      LineState.notSent => (
        Icons.remove_circle_outline,
        theme.colorScheme.onSurfaceVariant,
        l10n.lineNotSent,
      ),
    };
    return Padding(
      padding: const EdgeInsets.only(bottom: AppSpacing.md),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          MergeSemantics(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  '${line.account} · ${line.region}',
                  style: theme.textTheme.titleSmall,
                ),
                Mark(icon, state, color),
              ],
            ),
          ),
          ..._details(l10n, line),
        ],
      ),
    );
  }

  List<Widget> _details(AppLocalizations l10n, HookLine line) {
    Widget open(String id, String label) => TextButton(
      onPressed: progress == null ? () => onOpen(id) : null,
      child: Text(label),
    );
    return switch (line.outcome) {
      null => const <Widget>[],
      WriteDone(:final entry) => <Widget>[
        if (entry.emailNotSent) Text(l10n.emailNotSent),
        if (entry.nestedStackName) WarningLine(l10n.savedLooksNested),
        open(entry.id, l10n.viewException),
      ],
      WriteDuplicate(:final String id, ignored: true) => <Widget>[
        Text(l10n.lineIgnoredDuplicate),
        open(id, l10n.openIt),
      ],
      WriteDuplicate(:final String id, :final String? lastDay) => <Widget>[
        Text(switch ((line.unclear, lastDay)) {
          (true, null) => l10n.lineMayBeThisNoDate,
          (true, final String day) => l10n.lineMayBeThis(longDate(day)),
          (false, null) => l10n.duplicateMark,
          (false, final String day) => l10n.duplicate(longDate(day)),
        }),
        open(id, l10n.openIt),
      ],
      // After an unclear attempt, only that it is not known.
      WriteNotConfirmed(:final String? reference) => <Widget>[
        Text(
          reference == null
              ? l10n.lineNotConfirmed
              : l10n.lineNotConfirmedReference(reference),
        ),
      ],
      _ when line.unclear => <Widget>[Text(l10n.lineNotConfirmed)],
      WriteInvalid(:final fields) => <Widget>[
        for (final field in fields.entries)
          Text(namedProblem(l10n, field.key, field.value)),
      ],
      WriteRefused(:final String? reference) => <Widget>[
        Text(
          reference == null
              ? l10n.lineRefused
              : l10n.lineRefusedReference(reference),
        ),
      ],
      _ => <Widget>[Text(l10n.lineRefused)],
    };
  }
}
