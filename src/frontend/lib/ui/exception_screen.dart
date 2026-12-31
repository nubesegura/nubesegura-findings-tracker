import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../api/exception_rules.dart';
import '../api/exceptions.dart';
import '../api/findings.dart';
import '../api/load_controller.dart';
import '../api/writes.dart';
import '../app/app_theme.dart';
import '../app/portal.dart';
import '../app/shell.dart';
import '../l10n/app_localizations.dart';
import '../session/return_address.dart';
import '../session/session.dart';
import 'failure_view.dart';
import 'form_widgets.dart';
import 'marks.dart';
import 'message_view.dart';
import 'paged_list.dart';
import 'recheck.dart';
import 'sample_strip.dart';

/// One exception or mark: its detail, its change and its end.
class ExceptionScreen extends StatefulWidget {
  const ExceptionScreen({super.key, required this.portal, required this.id});

  final Portal portal;

  /// As it comes in the address, so it is checked before it is used.
  final String id;

  @override
  State<ExceptionScreen> createState() => _ExceptionScreenState();
}

class _ExceptionScreenState extends State<ExceptionScreen> {
  late final LoadController<ExceptionDetail> _detail = LoadController(_fetch)
    ..load();

  /// The entry as it was when "Change" was pressed: its version is the one
  /// sent, so a change of another person in between is not overwritten.
  ExceptionEntry? _editing;

  /// A hook exception was withdrawn here: its record is gone.
  bool _removed = false;

  /// Of a hook exception: `ok` when the portal can write it.
  HooksSource? _hooks;
  bool _reviewing = false;
  bool _sending = false;
  String _lastDay = '';
  String _reason = '';
  Map<String, Problem> _problems = const <String, Problem>{};

  /// What the last write ended in.
  List<String> _messages = const <String>[];
  final Map<String, FocusNode> _focus = <String, FocusNode>{
    for (final String field in <String>['last_day', 'reason'])
      field: FocusNode(),
  };

  @override
  void initState() {
    super.initState();
    widget.portal.canLeave = _canLeave;
  }

  @override
  void setState(VoidCallback fn) {
    super.setState(fn);
    widget.portal.session.browser.askBeforeLeaving(ask: _sending || _unsaved);
  }

  bool get _unsaved => _editing != null && _differs(_editing!);

  /// The rule of the new form: the review goes back to the fields, and changed
  /// data asks first.
  Future<bool> _canLeave() async {
    if (!mounted ||
        widget.portal.api.forbidden.value ||
        widget.portal.session.phase != SessionPhase.signedIn) {
      return true;
    }
    if (_sending) return false;
    if (_reviewing) {
      setState(() => _reviewing = false);
      return false;
    }
    return !_unsaved || await confirmDiscard(context);
  }

  /// "Cancel" and the arrow of the change.
  Future<void> _leaveChange() async {
    if (await _canLeave() && mounted) _stopEditing();
  }

  Future<ExceptionDetail> _fetch() async {
    if (!exceptionIdPattern.hasMatch(widget.id)) {
      return Future<ExceptionDetail>.error(
        const ApiFailure(ApiFailureKind.notFound),
      );
    }
    final ExceptionDetail detail = await widget.portal.api.exception(widget.id);
    if (detail.entry.isHook &&
        detail.entry.entryState != EntryState.withdrawn) {
      _hooks = await widget.portal.api.hooksForWriting();
    }
    return detail;
  }

  @override
  void dispose() {
    if (widget.portal.canLeave == _canLeave) widget.portal.canLeave = null;
    for (final FocusNode node in _focus.values) {
      node.dispose();
    }
    widget.portal.session.browser.askBeforeLeaving(ask: false);
    _detail.dispose();
    super.dispose();
  }

  DateTime get _now => widget.portal.session.clock();

  void _change(ExceptionEntry entry) => setState(() {
    _editing = entry;
    _reviewing = false;
    _lastDay = entry.lastDay ?? '';
    _reason = entry.reason ?? '';
    _problems = const <String, Problem>{};
    _messages = const <String>[];
  });

  void _stopEditing() => setState(() {
    _editing = null;
    _reviewing = false;
  });

  bool _differs(ExceptionEntry entry) =>
      _lastDay != entry.lastDay || trimmedReason(_reason) != entry.reason;

  void _review() {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final Problem? date = dateProblem(_lastDay, _now);
    final Problem? reason = reasonProblem(_reason);
    setState(() {
      _problems = <String, Problem>{'last_day': ?date, 'reason': ?reason};
      _reviewing = _problems.isEmpty && _differs(_editing!);
      _messages = _problems.isEmpty && !_reviewing
          ? <String>[l10n.noDifference]
          : const <String>[];
    });
    focusFirst(_focus, _problems);
  }

  Future<void> _save() async {
    final AppLocalizations l10n = AppLocalizations.of(context);
    await _write(
      () => widget.portal.api.change(
        _editing!,
        lastDay: _lastDay,
        reason: trimmedReason(_reason),
      ),
      done: l10n.changeSaved,
    );
  }

  /// Asks first; withdraws an exception or undoes a mark.
  Future<void> _end(ExceptionEntry entry) async {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final bool mark = entry.type.isMark;
    final ColorScheme colors = Theme.of(context).colorScheme;
    final bool? confirmed = await showDialog<bool>(
      context: context,
      builder: (BuildContext context) => AlertDialog(
        scrollable: true,
        title: Text(mark ? l10n.undoTitle : l10n.withdrawTitle),
        content: entry.isHook
            ? Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(l10n.hookWithdrawDeletes),
                  const SizedBox(height: AppSpacing.sm),
                  WarningLine(l10n.hookWithdrawWarning),
                ],
              )
            : Text(l10n.withdrawMessage),
        actions: <Widget>[
          TextButton(
            autofocus: true,
            onPressed: () => Navigator.pop(context, false),
            child: Text(l10n.keepIt),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: colors.error,
              foregroundColor: colors.onError,
            ),
            onPressed: () => Navigator.pop(context, true),
            child: Text(mark ? l10n.undoMark : l10n.withdrawException),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    await _write(
      () => widget.portal.api.end(entry),
      done: mark
          ? l10n.undone
          : entry.isHook
          ? l10n.hookWithdrawn
          : l10n.withdrawn,
    );
  }

  /// One request at a time. Whatever may have changed the entry loads it
  /// again, so nothing old stays on the screen.
  Future<void> _write(
    Future<WriteOutcome> Function() send, {
    required String done,
  }) async {
    if (_sending) return;
    final AppLocalizations l10n = AppLocalizations.of(context);
    setState(() {
      _sending = true;
      _messages = const <String>[];
    });
    final WriteOutcome outcome;
    try {
      outcome = await send();
    } on SessionEnded {
      return;
    }
    if (!mounted) return;
    final String? said = outcomeText(l10n, outcome);
    setState(() {
      _sending = false;
      switch (outcome) {
        // The values stay, to try again.
        case WriteRefused():
          _messages = <String>[said!];
          return;
        case WriteInvalid(:final Map<String, Problem> fields):
          _problems = fields;
          _reviewing = false;
          _messages = <String>[
            for (final MapEntry<String, Problem> field in fields.entries)
              if (field.key != 'last_day' && field.key != 'reason')
                namedProblem(l10n, field.key, field.value),
          ];
          focusFirst(_focus, _problems);
          return;
        case WriteDone(:final ExceptionEntry entry):
          _removed = entry.isHook && entry.entryState == EntryState.withdrawn;
          _messages = <String>[done, if (entry.emailNotSent) l10n.emailNotSent];
        case WriteChanged():
          _messages = <String>[l10n.changedByAnother];
        case WriteNotConfirmed():
          _messages = <String>[said!];
        case WriteDuplicate() ||
            WriteCovered() ||
            WriteNotFound() ||
            WriteForbidden():
          _messages = const <String>[];
      }
      _editing = null;
      _reviewing = false;
      _detail.load();
    });
  }

  void _registerAgain(ExceptionEntry entry) {
    widget.portal.exceptionDraft = ExceptionDraft(
      type: entry.type,
      repositoryId: entry.repositoryId,
      package: entry.scope['package'] ?? '',
      vulnerability: entry.identifiers.firstOrNull ?? '',
      rule: entry.scope['rule'] ?? '',
      branch: entry.scope['branch'] ?? '',
      resource: entry.scope['resource'] ?? '',
      accountId: entry.scope['account_id'] ?? '',
      region: entry.scope['region'] ?? '',
      stackName: entry.scope['stack_name'] ?? '',
      control: entry.scope['control'] ?? '',
      logicalId: entry.scope['logical_id'] ?? '',
      back: exceptionPath(entry.id),
    );
    context.go(newExceptionPath);
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(listenable: _detail, builder: _build);
  }

  Widget _build(BuildContext context, Widget? _) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final LoadState<ExceptionDetail> state = _detail.state;
    final ExceptionEntry? editing = _editing;
    final String title = editing != null
        ? l10n.changeException
        : state is Loaded<ExceptionDetail>
        ? state.data.entry.title
        : l10n.exception;
    void list() => context.go(exceptionsPath);

    return PortalShell(
      portal: widget.portal,
      name: l10n.exception,
      title: title,
      onBack: editing == null ? list : _leaveChange,
      child: Recheck(
        onRecheck: _detail.refresh,
        child: editing != null
            ? _form(context, editing)
            : switch (state) {
                Loading<ExceptionDetail>() => Center(
                  child: CircularProgressIndicator(
                    semanticsLabel: l10n.loading,
                  ),
                ),
                Failed<ExceptionDetail>(:final ApiFailure failure) => Column(
                  children: <Widget>[
                    for (final String message in _messages)
                      WarningLine(message),
                    Expanded(
                      child: failure.kind == ApiFailureKind.notFound
                          ? MessageView(
                              icon: Icons.search_off,
                              message: _removed
                                  ? l10n.wasRemoved
                                  : l10n.exceptionNotFound,
                              primary: MessageAction(l10n.goToExceptions, list),
                            )
                          : FailureView(failure, onRetry: _detail.load),
                    ),
                  ],
                ),
                Loaded<ExceptionDetail>(
                  :final ExceptionDetail data,
                  :final bool throttled,
                ) =>
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: <Widget>[
                      if (throttled)
                        RetryLine(
                          l10n.tooManyRequests,
                          onRetry: _detail.refresh,
                        ),
                      Expanded(
                        child: SingleChildScrollView(
                          padding: const EdgeInsets.all(AppSpacing.md),
                          child: Contained(child: _content(context, data)),
                        ),
                      ),
                    ],
                  ),
              },
      ),
    );
  }

  Widget _form(BuildContext context, ExceptionEntry entry) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    String? error(String field) => switch (_problems[field]) {
      null => null,
      final Problem problem => problemText(l10n, field, problem),
    };
    final String before = entry.lastDay == null
        ? l10n.noEndDate
        : longDate(entry.lastDay!);
    return FormPage(
      notice: _messages.isEmpty ? null : _messages.join(' '),
      busy: _sending ? l10n.saving : null,
      secondary: TextButton(
        onPressed: _sending ? null : _leaveChange,
        child: Text(_reviewing ? l10n.backToEdit : l10n.cancel),
      ),
      primary: FilledButton(
        onPressed: _sending
            ? null
            : _reviewing
            ? _save
            : _review,
        child: Text(_reviewing ? l10n.saveChange : l10n.reviewChange),
      ),
      children: <Widget>[
        Text(
          <String>[
            entry.title,
            if (entry.isHook) ...<String>[
              ?entry.scope['account_id'],
              ?entry.scope['region'],
              ?entry.subject,
            ] else
              repositoryLabel(l10n, entry.repositoryId, entry.repository),
          ].join(' · '),
          style: Theme.of(context).textTheme.titleMedium,
        ),
        const SizedBox(height: AppSpacing.md),
        if (_reviewing) ...<Widget>[
          FocusedHeading(l10n.checkChange),
          SectionTitle(l10n.lastDay),
          Text(l10n.before(before)),
          Text(l10n.after(longDate(_lastDay))),
          SectionTitle(l10n.reason),
          Text(l10n.before(entry.reason ?? l10n.noReason)),
          Text(l10n.after(trimmedReason(_reason))),
        ] else ...<Widget>[
          LastDayEntry(
            focusNode: _focus['last_day'],
            value: _lastDay,
            now: _now,
            error: error('last_day'),
            onChanged: (String value) => setState(() => _lastDay = value),
          ),
          Padding(
            padding: const EdgeInsets.only(bottom: AppSpacing.md),
            child: Text(l10n.before(before)),
          ),
          ReasonEntry(
            focusNode: _focus['reason'],
            value: _reason,
            error: error('reason'),
            onChanged: (String value) => setState(() => _reason = value),
          ),
        ],
      ],
    );
  }

  Widget _content(BuildContext context, ExceptionDetail data) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ExceptionEntry entry = data.entry;
    final EntryState state = entry.stateAt(_now);
    final bool inForce =
        state == EntryState.inForce || state == EntryState.notValid;
    // A withdrawn one has no action, so there is nothing to say about them.
    final bool writable =
        !entry.isHook ||
        state == EntryState.withdrawn ||
        _hooks == HooksSource.ok;
    String moment(String? who, DateTime? at) =>
        <String>[?who, if (at != null) formatMoment(at)].join(', ');
    final Map<String, String> names = <String, String>{
      'package': l10n.package,
      'identifiers': l10n.identifiers,
      'rule': l10n.rule,
      'branch': l10n.branch,
      'resource': l10n.resource,
      'file': l10n.file,
      'commit': l10n.commitName,
      'line': l10n.line,
      'count': l10n.results,
      'account_id': l10n.awsAccount,
      'exception_key': l10n.recordKey,
      'region': l10n.region,
      'stack_name': l10n.stackName,
      'control': l10n.control,
      'logical_id': l10n.logicalId,
    };

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        if (_sending) Semantics(liveRegion: true, child: Text(l10n.saving)),
        for (final String message in _messages)
          Semantics(
            liveRegion: true,
            child: Padding(
              padding: const EdgeInsets.only(bottom: AppSpacing.sm),
              child: Text(
                message,
                style: Theme.of(context).textTheme.titleSmall,
              ),
            ),
          ),
        Wrap(
          spacing: AppSpacing.md,
          children: <Widget>[
            Text(typeLabel(l10n, entry.type)),
            EntryStateMark(entry, now: _now),
          ],
        ),
        if (inForce && !entry.pipelineUsesIt && entry.repositoryId != null)
          WarningLine(l10n.pipelineNotUsing),
        if (entry.isHook && state == EntryState.notValid)
          WarningLine(writable ? l10n.hookNotValid : l10n.hookIgnored),
        if (!writable)
          WarningLine(
            _hooks == HooksSource.off ? l10n.hookByCommand : l10n.hooksNotNow,
          ),
        const SizedBox(height: AppSpacing.md),
        if (entry.repositoryId != null)
          ValueLine(
            l10n.repository,
            repositoryLabel(l10n, entry.repositoryId, entry.repository),
          ),
        for (final MapEntry<String, String> value in entry.scope.entries)
          // The key of a hook repeats its other values, when it has them.
          if (value.key != 'exception_key' || entry.control == null)
            ValueLine(names[value.key] ?? value.key, value.value),
        if (entry.isHook &&
            entry.control != null &&
            entry.scope['logical_id'] == null)
          ValueLine(l10n.resource, l10n.wholeStack),
        if (entry.type == ExceptionType.checkov &&
            entry.scope['resource'] == null)
          ValueLine(l10n.resource, l10n.allResources),
        if (entry.lastDay != null)
          ValueLine(
            l10n.lastDay,
            inForce
                ? l10n.dateUtc(longDate(entry.lastDay!))
                : longDate(entry.lastDay!),
          ),
        if (entry.reason != null) ValueLine(l10n.reason, entry.reason!),
        if (entry.createdBy != null)
          ValueLine(l10n.createdBy, moment(entry.createdBy, entry.createdAt)),
        if (entry.updatedBy != null)
          ValueLine(l10n.updatedBy, moment(entry.updatedBy, entry.updatedAt)),
        Wrap(
          spacing: AppSpacing.sm,
          runSpacing: AppSpacing.sm,
          children: <Widget>[
            if (writable && state == EntryState.inForce && !entry.type.isMark)
              FilledButton(
                onPressed: _sending ? null : () => _change(entry),
                child: Text(l10n.change),
              ),
            // Also an expired hook one, whose record is still in its table.
            if (writable &&
                ((inForce && !entry.type.isMark) ||
                    (entry.isHook && state == EntryState.expired)))
              OutlinedButton(
                onPressed: _sending ? null : () => _end(entry),
                child: Text(l10n.withdraw),
              ),
            if (inForce && entry.type.isMark)
              OutlinedButton(
                onPressed: _sending ? null : () => _end(entry),
                child: Text(l10n.undo),
              ),
            if (writable &&
                state == EntryState.expired &&
                formTypes.contains(entry.type))
              FilledButton(
                onPressed: () => _registerAgain(entry),
                child: Text(l10n.registerAgain),
              ),
          ],
        ),
        SectionTitle(l10n.coveredFindings),
        if (entry.findingsCount == null)
          Text(l10n.hooksNoFindings)
        else if (data.findings.isEmpty)
          Text(l10n.noMatchingFinding)
        else ...<Widget>[
          for (final Finding finding in data.findings)
            CoveredFinding(
              finding,
              onTap: () => context.go(findingPath(finding.id)),
            ),
          if (entry.findingsCount! > data.findings.length)
            Text(
              l10n.moreFindings(entry.findingsCount! - data.findings.length),
            ),
        ],
        SectionTitle(l10n.audit),
        if (data.audit.isEmpty) Text(l10n.noAudit),
        for (final AuditRecord record in data.audit) _Audit(record),
      ],
    );
  }
}

class _Audit extends StatelessWidget {
  const _Audit(this.record);

  final AuditRecord record;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final String action = switch (record.action) {
      'register' => l10n.auditRegister,
      'change' => l10n.auditChange,
      'withdraw' => l10n.auditWithdraw,
      'mark' => l10n.auditMark,
      'undo' => l10n.auditUndo,
      final String other => other,
    };
    final String? result = switch (record.result) {
      null => null,
      'done' => l10n.auditDone,
      'refused' => l10n.auditRefused,
      'not_confirmed' => l10n.auditNotConfirmed,
      final String other => other,
    };
    String values(Map<String, String> of) => <String>[
      if (of['last_day'] case final String day)
        parseDay(day) == null ? day : longDate(day),
      ?of['reason'],
    ].join(' · ');
    final String before = values(record.before);
    final String after = values(record.after);
    return Padding(
      padding: const EdgeInsets.only(bottom: AppSpacing.md),
      child: MergeSemantics(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(
              <String>[
                formatMoment(record.at),
                action,
                record.by,
                ?result,
              ].join(' · '),
            ),
            if (before.isNotEmpty) Text(l10n.before(before)),
            if (after.isNotEmpty) Text(l10n.after(after)),
          ],
        ),
      ),
    );
  }
}
