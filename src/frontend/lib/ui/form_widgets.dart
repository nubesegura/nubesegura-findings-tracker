/// The pieces of the forms of exceptions and marks, copied from the form of
/// the controls portal. The browser is asked not to suggest, correct, learn or
/// fill in anything.
library;

import 'package:material_ui/material_ui.dart';

import '../api/exception_rules.dart';
import '../api/exceptions.dart';
import '../api/findings.dart';
import '../api/hook_registration.dart';
import '../api/writes.dart';
import '../app/app_theme.dart';
import '../l10n/app_localizations.dart';
import 'marks.dart';
import 'sample_strip.dart';

/// What is said next to a field, for the page and for the server.
String problemText(AppLocalizations l10n, String field, Problem problem) {
  if (problem == Problem.wildcard) return l10n.errorWildcard;
  return switch ((field, problem)) {
    ('finding', _) => l10n.notAFinding,
    ('confirmed_not_real', _) => l10n.confirmNotReal,
    ('account_id', Problem.required) => l10n.errorAccountRequired,
    ('account_id', Problem.alreadyListed) => l10n.errorAccountListed,
    ('account_id', _) => l10n.errorAccount,
    ('region', Problem.required) => l10n.errorRegion,
    ('region', Problem.tooMany) => l10n.errorCombinations(maxCombinations),
    ('stack_name', Problem.format) => l10n.errorStack,
    ('logical_id', Problem.format) => l10n.errorLogicalId,
    ('control', Problem.required) ||
    ('repository_id' || 'type', _) ||
    ('rule', Problem.required) => l10n.errorChoose,
    ('reason', Problem.multiline) => l10n.errorReasonLine,
    ('reason', Problem.hiddenCharacter) => l10n.errorReasonHidden,
    ('reason', Problem.combinedEmoji) => l10n.errorReasonEmoji,
    ('reason', _) => l10n.errorReason(minReason, maxReason),
    ('last_day', Problem.beforeFirstDate) => l10n.errorDatePast,
    ('last_day', Problem.afterLastDate) => l10n.errorDateLast(maxDays),
    ('last_day', _) => l10n.errorDate,
    (_, Problem.required) => l10n.errorRequired,
    (_, Problem.notInCatalog) => l10n.errorNotInCatalog,
    (_, Problem.tooMany) => l10n.errorTooMany,
    _ => l10n.errorFormat,
  };
}

/// The problem with the name of its field, for a notice away from it.
String namedProblem(AppLocalizations l10n, String field, Problem problem) {
  final String? name = switch (field) {
    'type' => l10n.type,
    'repository_id' => l10n.repository,
    'package' => l10n.package,
    'vulnerability' => l10n.vulnerability,
    'rule' => l10n.rule,
    'branch' => l10n.branch,
    'resource' => l10n.resource,
    'control' => l10n.control,
    'account_id' => l10n.awsAccount,
    'region' => l10n.region,
    'stack_name' => l10n.stackName,
    'logical_id' => l10n.logicalId,
    'last_day' => l10n.lastDay,
    'reason' => l10n.reason,
    _ => null,
  };
  final String text = problemText(l10n, field, problem);
  return name == null ? text : l10n.fieldProblem(name, text);
}

/// Said when a write was refused without naming a field, or may have been done.
String? outcomeText(AppLocalizations l10n, WriteOutcome outcome) =>
    switch (outcome) {
      WriteRefused(:final String? reference) =>
        reference == null
            ? l10n.nothingChanged
            : l10n.nothingChangedReference(reference),
      WriteNotConfirmed(:final String? reference) =>
        reference == null
            ? l10n.notConfirmed
            : l10n.notConfirmedReference(reference),
      WriteNotFound() => l10n.writeNotFound,
      _ => null,
    };

/// A column that scrolls, with the actions pinned under it. While a request is
/// on its way nothing in it can be edited.
class FormPage extends StatelessWidget {
  const FormPage({
    super.key,
    required this.children,
    required this.primary,
    this.secondary,
    this.notice,
    this.busy,
  });

  final List<Widget> children;
  final Widget primary;
  final Widget? secondary;

  /// Said next to the actions, so it is in sight when they are used.
  final String? notice;

  /// What is being done, while a request is on its way.
  final String? busy;

  @override
  Widget build(BuildContext context) {
    final Widget actions = Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        if (busy != null)
          Semantics(
            liveRegion: true,
            child: Padding(
              padding: const EdgeInsets.only(bottom: AppSpacing.sm),
              child: Text(busy!, textAlign: TextAlign.end),
            ),
          ),
        if (notice != null)
          Padding(
            padding: const EdgeInsets.only(bottom: AppSpacing.sm),
            child: ErrorText(notice!),
          ),
        OverflowBar(
          alignment: MainAxisAlignment.end,
          overflowAlignment: OverflowBarAlignment.end,
          spacing: AppSpacing.md,
          overflowSpacing: AppSpacing.sm,
          children: <Widget>[?secondary, primary],
        ),
      ],
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Expanded(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(AppSpacing.md),
            child: ExcludeFocus(
              excluding: busy != null,
              child: AbsorbPointer(
                absorbing: busy != null,
                child: Center(
                  child: ConstrainedBox(
                    constraints: const BoxConstraints(
                      maxWidth: AppSpacing.maxContentWidth,
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: children,
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
        Padding(
          padding: const EdgeInsets.all(AppSpacing.md),
          child: Center(
            child: ConstrainedBox(
              constraints: const BoxConstraints(
                maxWidth: AppSpacing.maxContentWidth,
              ),
              child: SizedBox(width: double.infinity, child: actions),
            ),
          ),
        ),
      ],
    );
  }
}

/// The title of a step or of a result: it takes the focus when it appears.
class FocusedHeading extends StatefulWidget {
  const FocusedHeading(this.text, {super.key});

  final String text;

  @override
  State<FocusedHeading> createState() => _FocusedHeadingState();
}

class _FocusedHeadingState extends State<FocusedHeading> {
  final FocusNode _focus = FocusNode();

  @override
  void initState() {
    super.initState();
    // The button that had the focus is gone.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _focus.requestFocus();
    });
  }

  @override
  void dispose() {
    _focus.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: AppSpacing.md),
      child: Focus(
        focusNode: _focus,
        child: Semantics(
          header: true,
          liveRegion: true,
          child: Text(
            widget.text,
            style: Theme.of(context).textTheme.titleMedium,
          ),
        ),
      ),
    );
  }
}

/// The end of a registration or of a mark.
class ResultPage extends StatelessWidget {
  const ResultPage({
    super.key,
    required this.message,
    required this.onList,
    this.entry,
    this.viewLabel,
    this.onView,
    this.details = const <String>[],
  });

  final String message;
  final VoidCallback onList;

  /// Null when the result is not confirmed.
  final ExceptionEntry? entry;
  final String? viewLabel;
  final VoidCallback? onView;
  final List<String> details;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return FormPage(
      secondary: entry == null
          ? null
          : TextButton(onPressed: onView, child: Text(viewLabel!)),
      // The list is loaded anew when it opens.
      primary: FilledButton(
        onPressed: onList,
        child: Text(l10n.goToExceptions),
      ),
      children: <Widget>[
        FocusedHeading(message),
        for (final String detail in details) Text(detail),
        if (entry?.emailNotSent ?? false) WarningLine(l10n.emailNotSent),
      ],
    );
  }
}

/// Focus on the first field with a problem, once it is on screen.
void focusFirst(Map<String, FocusNode> fields, Map<String, Problem> problems) {
  final String? first = fields.keys.where(problems.containsKey).firstOrNull;
  if (first == null) return;
  // After the frame that draws the errors and lets the form be used again.
  WidgetsBinding.instance.addPostFrameCallback((_) {
    final FocusNode node = fields[first]!;
    node.requestFocus();
    if (node.context case final BuildContext context when context.mounted) {
      Scrollable.ensureVisible(context, alignment: 0.5);
    }
  });
}

/// The title of a group.
class SectionTitle extends StatelessWidget {
  const SectionTitle(this.text, {super.key});

  final String text;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(top: AppSpacing.lg, bottom: AppSpacing.sm),
      child: Semantics(
        header: true,
        child: Text(text, style: Theme.of(context).textTheme.titleMedium),
      ),
    );
  }
}

/// A name with its plain value, read together by a screen reader.
class ValueLine extends StatelessWidget {
  const ValueLine(this.name, this.value, {super.key});

  final String name;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: AppSpacing.md),
      child: MergeSemantics(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(name, style: Theme.of(context).textTheme.labelLarge),
            Text(value),
          ],
        ),
      ),
    );
  }
}

/// An error with its icon, announced when it appears.
class ErrorText extends StatelessWidget {
  const ErrorText(this.text, {super.key});

  final String text;

  @override
  Widget build(BuildContext context) {
    final Color color = Theme.of(context).colorScheme.error;
    return Semantics(
      liveRegion: true,
      child: Row(
        children: <Widget>[
          Icon(Icons.error_outline, color: color),
          const SizedBox(width: AppSpacing.sm),
          Expanded(
            child: Text(text, style: TextStyle(color: color)),
          ),
        ],
      ),
    );
  }
}

/// One finding of a list of an exception; pressing it opens it.
class CoveredFinding extends StatelessWidget {
  const CoveredFinding(this.finding, {super.key, this.onTap});

  final Finding finding;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    // Texts of a report: plain.
    return ListTile(
      contentPadding: EdgeInsets.zero,
      title: Text(finding.rule),
      subtitle: Text(finding.packageVersions ?? finding.file),
      trailing: onTap == null
          ? Text(
              repositoryLabel(
                AppLocalizations.of(context),
                finding.repositoryId,
                finding.repository,
              ),
            )
          : const Icon(Icons.chevron_right),
      onTap: onTap,
    );
  }
}

/// A text field that follows the value of its form.
class TextEntry extends StatefulWidget {
  const TextEntry({
    super.key,
    required this.value,
    required this.onChanged,
    required this.label,
    this.error,
    this.help,
    this.hint,
    this.counter,
    this.suffix,
    this.minLines,
    this.focusNode,
    this.onSubmitted,
  });

  final String value;
  final ValueChanged<String> onChanged;
  final String label;
  final String? error;
  final String? help;
  final String? hint;
  final String? counter;
  final Widget? suffix;

  /// Set for a field that grows with its text.
  final int? minLines;
  final FocusNode? focusNode;

  /// What Enter does.
  final VoidCallback? onSubmitted;

  @override
  State<TextEntry> createState() => _TextEntryState();
}

class _TextEntryState extends State<TextEntry> {
  late final TextEditingController _controller = TextEditingController(
    text: widget.value,
  );

  @override
  void didUpdateWidget(TextEntry oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (_controller.text != widget.value) _controller.text = widget.value;
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: AppSpacing.md),
      child: TextField(
        controller: _controller,
        focusNode: widget.focusNode,
        onChanged: widget.onChanged,
        // Enter does not take the focus away.
        onEditingComplete: widget.onSubmitted,
        minLines: widget.minLines,
        maxLines: widget.minLines == null ? 1 : widget.minLines! + 3,
        enableSuggestions: false,
        autocorrect: false,
        autofillHints: null,
        spellCheckConfiguration: const SpellCheckConfiguration.disabled(),
        decoration: InputDecoration(
          labelText: widget.label,
          alignLabelWithHint: true,
          hintText: widget.hint,
          helperText: widget.help,
          helperMaxLines: 4,
          errorText: widget.error,
          errorMaxLines: 4,
          counterText: widget.counter,
          suffixIcon: widget.suffix,
          border: const OutlineInputBorder(),
        ),
      ),
    );
  }
}

class ReasonEntry extends StatelessWidget {
  const ReasonEntry({
    super.key,
    required this.value,
    required this.onChanged,
    this.error,
    this.focusNode,
  });

  final String value;
  final ValueChanged<String> onChanged;
  final String? error;
  final FocusNode? focusNode;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return TextEntry(
      value: value,
      onChanged: onChanged,
      focusNode: focusNode,
      label: l10n.reason,
      error: error,
      help: l10n.reasonHelp,
      // In code points, as the server counts.
      counter: l10n.reasonCount(trimmedReason(value).runes.length, maxReason),
      minLines: 3,
    );
  }
}

/// The last day: quick durations, the text and the calendar.
class LastDayEntry extends StatelessWidget {
  const LastDayEntry({
    super.key,
    required this.value,
    required this.now,
    required this.onChanged,
    this.error,
    this.focusNode,
  });

  final FocusNode? focusNode;
  final String value;
  final DateTime now;
  final ValueChanged<String> onChanged;
  final String? error;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final Map<QuickDuration, String> quick = quickDurations(now);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Wrap(
          spacing: AppSpacing.sm,
          runSpacing: AppSpacing.sm,
          children: <Widget>[
            for (final MapEntry<QuickDuration, String> duration
                in quick.entries)
              ChoiceChip(
                label: Text(switch (duration.key) {
                  QuickDuration.week => l10n.quickWeek,
                  QuickDuration.month => l10n.quickMonth,
                  QuickDuration.threeMonths => l10n.quickThreeMonths,
                  QuickDuration.maximum => l10n.quickMaximum(maxDays),
                }),
                selected: value == duration.value,
                onSelected: (_) => onChanged(duration.value),
              ),
          ],
        ),
        const SizedBox(height: AppSpacing.md),
        TextEntry(
          value: value,
          onChanged: onChanged,
          focusNode: focusNode,
          label: l10n.lastDay,
          hint: l10n.dateFormat,
          error: error,
          help: l10n.lastDateAllowed(
            longDate(quick[QuickDuration.maximum]!),
            maxDays,
          ),
          suffix: IconButton(
            tooltip: l10n.openCalendar,
            icon: const Icon(Icons.calendar_today),
            onPressed: () => _openCalendar(context),
          ),
        ),
      ],
    );
  }

  /// Only the dates the server allows, both ends included.
  Future<void> _openCalendar(BuildContext context) async {
    DateTime local(DateTime day) => DateTime(day.year, day.month, day.day);
    final DateTime today = utcDay(now);
    final DateTime? picked = await showDatePicker(
      context: context,
      firstDate: local(today),
      lastDate: local(today.add(const Duration(days: maxDays))),
      currentDate: local(today),
      initialDate: dateProblem(value, now) == null
          ? local(parseDay(value)!)
          : null,
      initialEntryMode: DatePickerEntryMode.calendarOnly,
    );
    if (picked == null) return;
    onChanged(dayText(DateTime.utc(picked.year, picked.month, picked.day)));
  }
}

/// Whether to leave a form with data that is not saved anywhere.
Future<bool> confirmDiscard(
  BuildContext context, {
  String? title,
  String? message,
  String? leave,
  String? stay,
}) async {
  // A second attempt to leave while the question is open changes nothing.
  if (ModalRoute.of(context)?.isCurrent == false) return false;
  final AppLocalizations l10n = AppLocalizations.of(context);
  final bool? discard = await showDialog<bool>(
    context: context,
    builder: (BuildContext context) => AlertDialog(
      scrollable: true,
      title: Text(title ?? l10n.discardTitle),
      content: Text(message ?? l10n.discardMessage),
      actions: <Widget>[
        TextButton(
          onPressed: () => Navigator.pop(context, true),
          child: Text(leave ?? l10n.discard),
        ),
        FilledButton(
          autofocus: true,
          onPressed: () => Navigator.pop(context, false),
          child: Text(stay ?? l10n.keepEditing),
        ),
      ],
    ),
  );
  return discard ?? false;
}
