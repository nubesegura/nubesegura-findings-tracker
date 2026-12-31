import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/exception_rules.dart';
import '../api/exceptions.dart';
import '../api/state.dart';
import '../api/writes.dart';
import '../app/app_theme.dart';
import '../app/portal.dart';
import '../app/shell.dart';
import '../l10n/app_localizations.dart';
import '../session/return_address.dart';
import '../session/session.dart';
import 'form_widgets.dart';
import 'marks.dart';
import 'sample_strip.dart';

/// Marks a finding as a false positive or as revoked: one of this portal, or
/// one printed by a scan.
class MarkScreen extends StatefulWidget {
  const MarkScreen({super.key, required this.portal});

  final Portal portal;

  @override
  State<MarkScreen> createState() => _MarkScreenState();
}

class _MarkScreenState extends State<MarkScreen> {
  late final MarkDraft? _draft;
  late ExceptionType _mark;
  String _pasted = '';
  String _reason = '';
  bool _notReal = false;
  bool _sending = false;
  Map<String, Problem> _problems = const <String, Problem>{};
  WriteOutcome? _outcome;
  final Map<String, FocusNode> _focus = <String, FocusNode>{
    for (final String field in <String>[
      'finding',
      'confirmed_not_real',
      'reason',
    ])
      field: FocusNode(),
  };

  @override
  void initState() {
    super.initState();
    _draft = widget.portal.markDraft;
    widget.portal.markDraft = null;
    _mark = _draft?.mark ?? ExceptionType.falsePositive;
    widget.portal.canLeave = _canLeave;
  }

  @override
  void dispose() {
    if (widget.portal.canLeave == _canLeave) widget.portal.canLeave = null;
    for (final FocusNode node in _focus.values) {
      node.dispose();
    }
    widget.portal.session.browser.askBeforeLeaving(ask: false);
    super.dispose();
  }

  bool get _unsaved => !_done && (_pasted.isNotEmpty || _reason.isNotEmpty);

  @override
  void setState(VoidCallback fn) {
    super.setState(fn);
    widget.portal.session.browser.askBeforeLeaving(ask: _sending || _unsaved);
  }

  String get _back =>
      _draft == null ? exceptionsPath : findingPath(_draft.finding.id);

  bool get _done => _outcome is WriteDone || _outcome is WriteNotConfirmed;

  Future<bool> _canLeave() async {
    if (!mounted ||
        widget.portal.api.forbidden.value ||
        widget.portal.session.phase != SessionPhase.signedIn) {
      return true;
    }
    if (_sending) return false;
    return !_unsaved || await confirmDiscard(context);
  }

  PastedFinding? get _finding =>
      _draft == null ? PastedFinding.parse(_pasted) : null;

  Tool? get _tool => _draft?.finding.tool ?? _finding?.tool;

  void _update(VoidCallback change) => setState(() {
    change();
    _outcome = null;
    _problems = const <String, Problem>{};
  });

  Future<void> _send() async {
    if (_sending) return;
    final PastedFinding? pasted = _finding;
    final bool secret = _tool == Tool.gitleaks;
    final bool falsePositive = _mark == ExceptionType.falsePositive;
    final Map<String, Problem> problems = <String, Problem>{
      if (_draft == null && pasted == null)
        'finding': Problem.format
      else if (!falsePositive && !secret)
        'mark': Problem.format,
      if (falsePositive && secret && !_notReal)
        'confirmed_not_real': Problem.required,
      'reason': ?reasonProblem(_reason),
    };
    setState(() {
      _problems = problems;
      _outcome = null;
    });
    if (problems.isNotEmpty) return focusFirst(_focus, problems);
    setState(() => _sending = true);
    final WriteOutcome outcome;
    try {
      outcome = await widget.portal.api.mark(<String, Object?>{
        'mark': _mark.wire,
        if (_draft == null)
          'finding': pasted!.json
        else
          'finding_id': _draft.finding.id,
        if (falsePositive && secret) 'confirmed_not_real': true,
        'reason': trimmedReason(_reason),
      });
    } on SessionEnded {
      return;
    }
    if (!mounted) return;
    setState(() {
      _sending = false;
      _outcome = outcome;
      if (outcome is WriteInvalid) _problems = outcome.fields;
    });
    focusFirst(_focus, _problems);
  }

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return PortalShell(
      portal: widget.portal,
      name: l10n.markTitle,
      title: _draft == null ? l10n.markTitle : typeLabel(l10n, _mark),
      onBack: () => context.go(_back),
      child: _done ? _result(context) : _form(context),
    );
  }

  String? _error(AppLocalizations l10n, String field) =>
      switch (_problems[field]) {
        null => null,
        _ when field == 'mark' => l10n.revokedOnlySecrets,
        final Problem problem => problemText(l10n, field, problem),
      };

  Widget _form(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final MarkDraft? draft = _draft;
    final Tool? tool = _tool;
    final bool secret = tool == Tool.gitleaks;
    final int results = draft?.finding.results ?? _finding?.count ?? 1;
    final WriteOutcome? outcome = _outcome;
    final String? covered = switch (outcome) {
      WriteCovered(:final String id) || WriteDuplicate(:final String id) => id,
      _ => null,
    };
    final String? notice = switch (outcome) {
      WriteNotFound() => l10n.findingNotFound,
      WriteCovered() || WriteDuplicate() => l10n.alreadyCovered,
      // A field this screen has no control for.
      WriteInvalid() => <String>[
        for (final MapEntry<String, Problem> field in _problems.entries)
          namedProblem(l10n, field.key, field.value),
      ].firstOrNull,
      null => null,
      _ => outcomeText(l10n, outcome),
    };
    return FormPage(
      notice: notice,
      busy: _sending ? l10n.marking : null,
      secondary: TextButton(
        onPressed: () => context.go(_back),
        child: Text(l10n.cancel),
      ),
      primary: FilledButton(
        onPressed: _sending ? null : _send,
        child: Text(l10n.mark),
      ),
      children: <Widget>[
        if (covered != null)
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton(
              onPressed: () => context.go(exceptionPath(covered)),
              child: Text(l10n.seeMark),
            ),
          ),
        if (draft == null) ...<Widget>[
          Wrap(
            spacing: AppSpacing.sm,
            children: <Widget>[
              for (final ExceptionType mark in <ExceptionType>[
                ExceptionType.falsePositive,
                ExceptionType.revoked,
              ])
                ChoiceChip(
                  label: Text(typeLabel(l10n, mark)),
                  selected: _mark == mark,
                  onSelected: (_) => _update(() => _mark = mark),
                ),
            ],
          ),
          if (_error(l10n, 'mark') case final String text) ErrorText(text),
          const SizedBox(height: AppSpacing.md),
          TextEntry(
            focusNode: _focus['finding'],
            value: _pasted,
            label: l10n.pasteJson,
            error:
                _error(l10n, 'finding') ??
                (_pasted.isNotEmpty && _finding == null
                    ? l10n.notAFinding
                    : null),
            minLines: 3,
            onChanged: (String v) => _update(() {
              _pasted = v;
              _notReal = false;
            }),
          ),
        ] else ...<Widget>[
          // Texts of a report: plain.
          Text(
            draft.finding.rule,
            style: Theme.of(context).textTheme.titleMedium,
          ),
          Text(draft.finding.packageVersions ?? draft.finding.file),
          const SizedBox(height: AppSpacing.md),
        ],
        if (results > 1) WarningLine(l10n.marksResults(results)),
        if (_mark == ExceptionType.revoked)
          WarningLine(l10n.revokedNote)
        else if (secret) ...<Widget>[
          WarningLine(l10n.secretWarning),
          CheckboxListTile(
            focusNode: _focus['confirmed_not_real'],
            contentPadding: EdgeInsets.zero,
            controlAffinity: ListTileControlAffinity.leading,
            title: Text(l10n.notReal),
            value: _notReal,
            onChanged: (bool? v) => _update(() => _notReal = v ?? false),
          ),
          if (_error(l10n, 'confirmed_not_real') case final String text)
            ErrorText(text),
        ],
        const SizedBox(height: AppSpacing.sm),
        ReasonEntry(
          focusNode: _focus['reason'],
          value: _reason,
          error: _error(l10n, 'reason'),
          onChanged: (String v) => _update(() => _reason = v),
        ),
        Text(l10n.markNoEnd),
      ],
    );
  }

  Widget _result(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final WriteOutcome outcome = _outcome!;
    final ExceptionEntry? entry = outcome is WriteDone ? outcome.entry : null;
    final int? results = int.tryParse(entry?.scope['count'] ?? '');
    return ResultPage(
      message: entry == null
          ? outcomeText(l10n, outcome)!
          : entry.type == ExceptionType.revoked
          ? l10n.markedRevoked
          : l10n.markedFalsePositive,
      entry: entry,
      viewLabel: l10n.seeMark,
      onView: () => context.go(exceptionPath(entry!.id)),
      details: <String>[
        if (results != null && results > 1) l10n.marksResults(results),
      ],
      onList: () => context.go(exceptionsPath),
    );
  }
}
