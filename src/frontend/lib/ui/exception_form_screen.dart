import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../api/exception_rules.dart';
import '../api/exceptions.dart';
import '../api/findings.dart';
import '../api/hook_controls.dart';
import '../api/hook_registration.dart';
import '../api/load_controller.dart';
import '../api/state.dart';
import '../api/writes.dart';
import '../app/app_theme.dart';
import '../app/portal.dart';
import '../app/shell.dart';
import '../l10n/app_localizations.dart';
import '../session/return_address.dart';
import '../session/session.dart';
import 'failure_view.dart';
import 'filters.dart';
import 'form_widgets.dart';
import 'hook_fields.dart';
import 'hook_steps.dart';
import 'marks.dart';
import 'sample_strip.dart';

/// A new exception: the form, its review and its result on one address. What
/// is typed stays in memory, only while the screen is open.
class ExceptionFormScreen extends StatefulWidget {
  const ExceptionFormScreen({super.key, required this.portal});

  final Portal portal;

  @override
  State<ExceptionFormScreen> createState() => _ExceptionFormScreenState();
}

class _ExceptionFormScreenState extends State<ExceptionFormScreen> {
  late final LoadController<FormOptions> _options = LoadController(
    widget.portal.api.exceptionForm,
  );
  late final String _back;

  /// In the order of the screen, which is the order of the first error.
  final Map<String, FocusNode> _focus = <String, FocusNode>{
    for (final String field in <String>[
      'repository_id',
      'package',
      'vulnerability',
      'rule',
      'branch',
      'resource',
      'control',
      'account_id',
      'region',
      'stack_name',
      'logical_id',
      'last_day',
      'reason',
    ])
      field: FocusNode(),
  };

  /// The request that was reviewed: the one that is registered.
  Map<String, Object?> _reviewed = const <String, Object?>{};

  /// A branch of the user, never replaced by a proposed one.
  bool _branchTyped = false;

  ExceptionType _type = ExceptionType.checkov;
  int? _repository;

  /// By the names of the contract.
  final Map<String, String> _values = <String, String>{};
  Map<String, Problem> _problems = const <String, Problem>{};
  Review? _review;

  /// The accounts and Regions of a hook.
  final List<String> _accounts = <String>[];
  final Set<String> _regions = <String>{};

  /// Whether hooks can be written; null before the answer, and after a
  /// failed one when [_hooksRead].
  HooksSource? _hooks;
  bool _hooksRead = false;

  /// The reviewed requests of a hook, then their results.
  HookBatch? _batch;
  bool _sent = false;
  (int, int) _progress = (0, 0);
  int _attempts = 0;

  /// Set when it was registered or may have been.
  WriteOutcome? _result;

  /// What the last request was refused with.
  WriteOutcome? _refusal;
  bool _sending = false;
  bool _dirty = false;

  @override
  void initState() {
    super.initState();
    final ExceptionDraft? draft = widget.portal.exceptionDraft;
    widget.portal.exceptionDraft = null;
    _back = draft?.back ?? exceptionsPath;
    if (draft != null) {
      _type = draft.type;
      _repository = draft.repositoryId;
      _values.addAll(<String, String>{
        'package': draft.package,
        'vulnerability': draft.vulnerability,
        'rule': draft.rule,
        'branch': draft.branch,
        'resource': draft.resource,
        'control': draft.control,
        'stack_name': draft.stackName,
        'logical_id': draft.logicalId,
      });
      if (draft.accountId.isNotEmpty) _accounts.add(draft.accountId);
      if (_control?.regions.contains(draft.region) ?? false) {
        _regions.add(draft.region);
      }
      _branchTyped = draft.branch.isNotEmpty;
    }
    widget.portal.canLeave = _canLeave;
    _options
      ..addListener(_loaded)
      ..load();
    WidgetsBinding.instance.addPostFrameCallback((_) => _readHooks());
  }

  /// Apart from the form, which does not wait for it.
  Future<void> _readHooks() async {
    setState(() => _hooksRead = false);
    final HooksSource? hooks = await widget.portal.api.hooksForWriting();
    if (!mounted) return;
    setState(() {
      _hooks = hooks;
      _hooksRead = true;
      // Only a known "off" drops a hook draft: a failure keeps its values.
      if (hooks == HooksSource.off && _type == ExceptionType.hook) {
        _type = ExceptionType.checkov;
        if (_options.state case Loaded<FormOptions>(:final FormOptions data)) {
          _fit(data);
        }
      }
    });
  }

  /// A form filled from a finding does not know its branch.
  void _loaded() {
    if (_options.state case Loaded<FormOptions>(:final FormOptions data)) {
      _fit(data);
    }
  }

  @override
  void setState(VoidCallback fn) {
    super.setState(fn);
    widget.portal.session.browser.askBeforeLeaving(
      ask: _sending || _unsent > 0 || (_dirty && !_finished),
    );
  }

  @override
  void dispose() {
    if (widget.portal.canLeave == _canLeave) widget.portal.canLeave = null;
    _options.dispose();
    for (final FocusNode node in _focus.values) {
      node.dispose();
    }
    widget.portal.session.browser.askBeforeLeaving(ask: false);
    super.dispose();
  }

  /// Something was registered or may have been.
  bool get _finished => _result != null || (_batch?.settled ?? false);

  /// The requests of a hook that were sent in vain, or not sent.
  int get _unsent => _sent ? _batch!.pending : 0;

  /// Back from the review goes to the form, and a form with data asks first.
  Future<bool> _canLeave() async {
    if (!mounted ||
        widget.portal.api.forbidden.value ||
        widget.portal.session.phase != SessionPhase.signedIn) {
      return true;
    }
    if (_sending) return false;
    if (_unsent > 0) {
      final AppLocalizations l10n = AppLocalizations.of(context);
      return confirmDiscard(
        context,
        title: l10n.leaveUnsentTitle,
        message: l10n.leaveUnsentMessage(_unsent),
        leave: l10n.leave,
        stay: l10n.stay,
      );
    }
    if (_finished) return true;
    if (_review != null || (_batch != null && !_sent)) {
      _edit();
      return false;
    }
    return !_dirty || await confirmDiscard(context);
  }

  String _value(String field) => _values[field] ?? '';

  Tool get _tool =>
      _type == ExceptionType.software ? Tool.pipAudit : Tool.checkov;

  /// A repository that the type does not offer is forgotten, and the branch
  /// follows the chosen one unless one was typed.
  void _fit(FormOptions options) {
    final FormRepository? repository = options.repositories
        .where(
          (FormRepository r) =>
              r.id == _repository && r.tools.contains(_tool.wire),
        )
        .firstOrNull;
    _repository = repository?.id;
    if (!_branchTyped) _values['branch'] = repository?.branch ?? '';
  }

  void _set(String field, String value) => setState(() {
    _values[field] = value;
    if (field == 'branch') _branchTyped = value.isNotEmpty;
    _changed(field);
  });

  void _changed(String field) {
    _dirty = true;
    _refusal = null;
    _problems = <String, Problem>{..._problems}..remove(field);
  }

  void _edit() => setState(() {
    _batch = null;
    _sent = false;
    _review = null;
    _refusal = null;
  });

  Map<String, Problem> _validate() {
    final DateTime now = widget.portal.session.clock();
    final bool hook = _type == ExceptionType.hook;
    return <String, Problem>{
      if (!hook && _repository == null) 'repository_id': Problem.required,
      if (hook)
        ..._hookProblems()
      else if (_type == ExceptionType.software) ...<String, Problem>{
        'package': ?packageProblem(_value('package')),
        'vulnerability': ?vulnerabilityProblem(_value('vulnerability')),
      } else ...<String, Problem>{
        if (_value('rule').isEmpty) 'rule': Problem.required,
        'branch': ?branchProblem(_value('branch')),
        'resource': ?resourceProblem(_value('resource')),
      },
      'last_day': ?dateProblem(_value('last_day'), now),
      'reason': ?reasonProblem(_value('reason')),
    };
  }

  HookControl? get _control => hookControls
      .where((HookControl c) => c.id == _value('control'))
      .firstOrNull;

  bool get _wholeStack => _control?.wholeStack ?? false;

  Map<String, Problem> _hookProblems() {
    final String typed = _value('account_id').trim();
    return <String, Problem>{
      if (_control == null) 'control': Problem.required,
      if (typed.isNotEmpty)
        'account_id': ?accountProblem(typed)
      else if (_accounts.isEmpty)
        'account_id': Problem.required,
      if (_control != null && _regions.isEmpty)
        'region': Problem.required
      else if (_accounts.length * _regions.length > maxCombinations)
        'region': Problem.tooMany,
      'stack_name': ?stackProblem(_value('stack_name').trim()),
      if (!_wholeStack) 'logical_id': ?logicalIdProblem(_value('logical_id')),
    };
  }

  /// Takes the typed account into the list; a wrong one stays with its error.
  void _addAccount() {
    final String typed = _value('account_id').trim();
    if (typed.isEmpty) return;
    final Problem? problem = _accounts.contains(typed)
        ? Problem.alreadyListed
        : accountProblem(typed);
    setState(() {
      _changed('account_id');
      _changed('region');
      if (problem != null) {
        _problems = <String, Problem>{..._problems, 'account_id': problem};
      } else {
        _accounts.add(typed);
        _values['account_id'] = '';
      }
    });
  }

  /// There is no review call for hooks: the site builds it.
  void _reviewHooks() {
    // A valid account left in the field counts; a listed one is only cleared.
    final String typed = _value('account_id').trim();
    if (_accounts.contains(typed)) {
      _values['account_id'] = '';
    } else if (accountProblem(typed) == null) {
      _addAccount();
    }
    final Map<String, Problem> problems = _validate();
    setState(() {
      _problems = problems;
      _refusal = null;
      if (problems.isNotEmpty) return;
      final HookControl control = _control!;
      _batch = HookBatch(
        hookRequests(
          accounts: _accounts,
          regions: <String>[
            for (final String region in control.regions)
              if (_regions.contains(region)) region,
          ],
          stackName: _value('stack_name').trim(),
          control: control.id,
          logicalId: _wholeStack ? null : _value('logical_id'),
          lastDay: _value('last_day'),
          reason: trimmedReason(_value('reason')),
        ),
      );
    });
    focusFirst(_focus, problems);
  }

  /// The pending requests of the reviewed ones, one at a time. It ends if the
  /// screen or the access is gone.
  Future<void> _sendHooks() async {
    if (_sending) return;
    setState(() => _sending = true);
    try {
      await widget.portal.api.together(
        () => _batch!.send(
          widget.portal.api.register,
          stop: () => !mounted || widget.portal.api.forbidden.value,
          progress: (int number, int total) {
            if (mounted) setState(() => _progress = (number, total));
          },
        ),
      );
    } on SessionEnded {
      return;
    }
    if (!mounted) return;
    setState(() {
      _sending = false;
      _sent = true;
      _attempts++;
    });
  }

  Map<String, Object?> get _body => <String, Object?>{
    'type': _type.wire,
    'repository_id': _repository,
    if (_type == ExceptionType.software) ...<String, Object?>{
      'package': _value('package'),
      'vulnerability': _value('vulnerability'),
    } else ...<String, Object?>{
      'rule': _value('rule'),
      'branch': _value('branch'),
      if (_value('resource').isNotEmpty) 'resource': _value('resource'),
    },
    'last_day': _value('last_day'),
    'reason': trimmedReason(_value('reason')),
  };

  Future<void> _check() async {
    if (_sending) return;
    if (_type == ExceptionType.hook) return _reviewHooks();
    final Map<String, Problem> problems = _validate();
    setState(() {
      _problems = problems;
      _refusal = null;
    });
    if (problems.isNotEmpty) return focusFirst(_focus, problems);
    final Map<String, Object?> body = _body;
    setState(() => _sending = true);
    final (Review?, WriteOutcome?) answer;
    try {
      answer = await widget.portal.api.review(body);
    } on SessionEnded {
      return;
    }
    if (!mounted) return;
    setState(() {
      _sending = false;
      _reviewed = body;
      _review = answer.$1;
      if (answer.$2 case final WriteOutcome outcome) _refused(outcome);
    });
  }

  Future<void> _register() async {
    if (_sending) return;
    setState(() {
      _sending = true;
      _refusal = null;
    });
    final WriteOutcome outcome;
    try {
      outcome = await widget.portal.api.register(_reviewed);
    } on SessionEnded {
      return;
    }
    if (!mounted) return;
    setState(() {
      _sending = false;
      if (outcome is WriteDone || outcome is WriteNotConfirmed) {
        _result = outcome;
      } else {
        _refused(outcome);
      }
    });
  }

  /// Nothing was written: the values stay.
  void _refused(WriteOutcome outcome) {
    _refusal = outcome;
    if (outcome is WriteInvalid) {
      _problems = outcome.fields;
      _review = null;
      focusFirst(_focus, _problems);
    }
    if (outcome is WriteDuplicate) _review = null;
  }

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return PortalShell(
      portal: widget.portal,
      name: l10n.newException,
      title: l10n.newException,
      onBack: () => context.go(_back),
      child: ListenableBuilder(
        listenable: _options,
        builder: (BuildContext context, _) => switch (_options.state) {
          _ when _result != null => _done(context, _result!),
          _ when _batch != null && _sent => HookResult(
            batch: _batch!,
            attempt: _attempts,
            progress: _sending ? _progress : null,
            onRetry: _sendHooks,
            onEdit: _edit,
            onList: () => context.go(exceptionsPath),
            onOpen: (String id) => context.go(exceptionPath(id)),
          ),
          _ when _batch != null => HookReview(
            batch: _batch!,
            control: _control!,
            typedStack: _value('stack_name').trim(),
            progress: _sending ? _progress : null,
            onRegister: _sendHooks,
            onEdit: _edit,
          ),
          Loading<FormOptions>() => Center(
            child: CircularProgressIndicator(semanticsLabel: l10n.loading),
          ),
          Failed<FormOptions>(:final ApiFailure failure) => FailureView(
            failure,
            onRetry: _options.load,
          ),
          Loaded<FormOptions>(:final FormOptions data) =>
            _review == null
                ? _form(context, data)
                : _reviewStep(context, data, _review!),
        },
      ),
    );
  }

  Widget _form(BuildContext context, FormOptions options) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    String? error(String field) => switch (_problems[field]) {
      null => null,
      final Problem problem => problemText(l10n, field, problem),
    };
    final WriteOutcome? refusal = _refusal;
    Widget menu<T>(
      String field,
      String name,
      T? value,
      Map<T, String> options,
      ValueChanged<T?> onChanged, {
      bool wrapItems = false,
    }) => Padding(
      padding: const EdgeInsets.only(bottom: AppSpacing.md),
      child: Focus(
        focusNode: _focus[field],
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            FilterMenu<T>(
              name: name,
              all: l10n.choose,
              value: value,
              fallback: '$value',
              options: options,
              onChanged: onChanged,
              wrapItems: wrapItems,
            ),
            if (error(field) case final String text) ErrorText(text),
          ],
        ),
      ),
    );
    return FormPage(
      notice: _problems.isNotEmpty
          ? <String>[
              for (final MapEntry<String, Problem> problem in _problems.entries)
                namedProblem(l10n, problem.key, problem.value),
            ].first
          : refusal == null
          ? null
          : outcomeText(l10n, refusal),
      busy: _sending ? l10n.checking : null,
      secondary: TextButton(
        onPressed: () => context.go(_back),
        child: Text(l10n.cancel),
      ),
      primary: FilledButton(
        onPressed:
            _sending ||
                (_type == ExceptionType.hook && _hooks != HooksSource.ok)
            ? null
            : _check,
        child: Text(l10n.reviewException),
      ),
      children: <Widget>[
        if (refusal is WriteDuplicate) ...<Widget>[
          ErrorText(
            refusal.lastDay == null
                ? l10n.duplicateMark
                : l10n.duplicate(longDate(refusal.lastDay!)),
          ),
          Align(
            alignment: Alignment.centerLeft,
            child: TextButton(
              onPressed: () => context.go(exceptionPath(refusal.id)),
              child: Text(l10n.openIt),
            ),
          ),
        ],
        // A list that failed is as unavailable as a table that did.
        if (_hooksRead && (_hooks == null || _hooks == HooksSource.unavailable))
          WarningLine(
            l10n.hooksNotNow,
            action: TextButton(
              onPressed: _readHooks,
              child: Text(l10n.tryAgain),
            ),
          ),
        SectionTitle(l10n.type),
        Wrap(
          spacing: AppSpacing.sm,
          children: <Widget>[
            for (final ExceptionType type in formTypes)
              if (type != ExceptionType.hook ||
                  _type == ExceptionType.hook ||
                  _hooks == HooksSource.ok)
                ChoiceChip(
                  label: Text(typeLabel(l10n, type)),
                  selected: _type == type,
                  onSelected: (_) => setState(() {
                    _type = type;
                    _problems = const <String, Problem>{};
                    _refusal = null;
                    _fit(options);
                  }),
                ),
          ],
        ),
        const SizedBox(height: AppSpacing.md),
        if (_type != ExceptionType.hook)
          menu<int>(
            'repository_id',
            l10n.repository,
            _repository,
            <int, String>{
              for (final FormRepository r in options.repositories)
                if (r.tools.contains(_tool.wire))
                  r.id: repositoryLabel(l10n, r.id, r.name),
            },
            (int? id) => setState(() {
              _repository = id;
              _changed('repository_id');
              _fit(options);
            }),
          ),
        if (_type == ExceptionType.hook) ...<Widget>[
          menu<String>(
            'control',
            l10n.control,
            _control?.id,
            <String, String>{
              for (final HookControl c in hookControls)
                c.id: '${c.id} - ${c.title}',
            },
            (String? id) => setState(() {
              _values['control'] = id ?? '';
              _regions.retainAll(_control?.regions ?? _regions);
              _changed('control');
              _changed('logical_id');
            }),
            wrapItems: true,
          ),
          // The button cuts a long title.
          if (_control case final HookControl control)
            Padding(
              padding: const EdgeInsets.only(bottom: AppSpacing.md),
              child: Text(control.title),
            ),
          HookFields(
            control: _control,
            accounts: _accounts,
            regions: _regions,
            values: _values,
            focus: _focus,
            error: error,
            onChanged: _set,
            onAdd: _addAccount,
            onRemove: (String account) => setState(() {
              _accounts.remove(account);
              _changed('account_id');
              _changed('region');
              // Its button is gone.
              _focus['account_id']!.requestFocus();
            }),
            onRegion: (String region, bool chosen) => setState(() {
              chosen ? _regions.add(region) : _regions.remove(region);
              _changed('region');
            }),
          ),
        ] else if (_type == ExceptionType.software) ...<Widget>[
          TextEntry(
            key: const ValueKey<String>('package'),
            focusNode: _focus['package'],
            value: _value('package'),
            label: l10n.package,
            error: error('package'),
            onChanged: (String v) => _set('package', v),
          ),
          TextEntry(
            key: const ValueKey<String>('vulnerability'),
            focusNode: _focus['vulnerability'],
            value: _value('vulnerability'),
            label: l10n.vulnerability,
            error: error('vulnerability'),
            onChanged: (String v) => _set('vulnerability', v),
          ),
        ] else ...<Widget>[
          menu<String>(
            'rule',
            l10n.rule,
            _value('rule').isEmpty ? null : _value('rule'),
            <String, String>{
              for (final String rule in options.checkovRules) rule: rule,
            },
            (String? rule) => _set('rule', rule ?? ''),
          ),
          TextEntry(
            key: const ValueKey<String>('branch'),
            focusNode: _focus['branch'],
            value: _value('branch'),
            label: l10n.branch,
            help: l10n.branchHelp,
            error: error('branch'),
            onChanged: (String v) => _set('branch', v),
          ),
          if (_value('branch') == '*') WarningLine(l10n.everyBranch),
          TextEntry(
            key: const ValueKey<String>('resource'),
            focusNode: _focus['resource'],
            value: _value('resource'),
            label: l10n.resourceOptional,
            error: error('resource'),
            onChanged: (String v) => _set('resource', v),
          ),
          if (_value('resource').isEmpty) WarningLine(l10n.everyResource),
        ],
        SectionTitle(l10n.lastDay),
        LastDayEntry(
          value: _value('last_day'),
          now: widget.portal.session.clock(),
          focusNode: _focus['last_day'],
          error: error('last_day'),
          onChanged: (String v) => _set('last_day', v),
        ),
        ReasonEntry(
          key: const ValueKey<String>('reason'),
          focusNode: _focus['reason'],
          value: _value('reason'),
          error: error('reason'),
          onChanged: (String v) => _set('reason', v),
        ),
      ],
    );
  }

  Widget _reviewStep(BuildContext context, FormOptions options, Review review) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    String sent(String field) => _reviewed[field] as String? ?? '';
    final String typed = sent('vulnerability').toUpperCase();
    final List<String> added = <String>[
      for (final String name in review.identifiers)
        if (name.toUpperCase() != typed) name,
    ];
    final Object? id = _reviewed['repository_id'];
    final String? repository = options.repositories
        .where((FormRepository r) => r.id == id)
        .firstOrNull
        ?.name;
    final WriteOutcome? refusal = _refusal;
    return FormPage(
      notice: refusal == null ? null : outcomeText(l10n, refusal),
      busy: _sending ? l10n.registering : null,
      secondary: TextButton(
        onPressed: _sending ? null : _edit,
        child: Text(l10n.backToEdit),
      ),
      primary: FilledButton(
        onPressed: _sending ? null : _register,
        child: Text(l10n.registerException),
      ),
      children: <Widget>[
        FocusedHeading(l10n.checkRegistration),
        ValueLine(l10n.type, typeLabel(l10n, _type)),
        ValueLine(
          l10n.repository,
          repositoryLabel(l10n, id as int?, repository),
        ),
        if (_type == ExceptionType.software) ...<Widget>[
          ValueLine(l10n.package, sent('package')),
          // Every one of them: they come from reports.
          ValueLine(l10n.identifiers, review.identifiers.join(', ')),
          if (added.isNotEmpty)
            WarningLine(l10n.identifiersAdded(added.join(', '))),
        ] else ...<Widget>[
          ValueLine(l10n.rule, sent('rule')),
          ValueLine(l10n.branch, sent('branch')),
          ValueLine(
            l10n.resource,
            sent('resource').isEmpty ? l10n.allResources : sent('resource'),
          ),
          if (sent('branch') == '*') WarningLine(l10n.everyBranch),
          if (sent('resource').isEmpty) WarningLine(l10n.everyResource),
        ],
        ValueLine(l10n.lastDay, longDate(sent('last_day'))),
        ValueLine(l10n.reason, trimmedReason(sent('reason'))),
        SectionTitle(l10n.coveredFindings),
        if (review.total == 0)
          WarningLine(l10n.noFindingMatches)
        else ...<Widget>[
          Text(l10n.findingsCovered(review.total)),
          for (final Finding finding in review.findings)
            CoveredFinding(finding),
          if (review.total > review.findings.length)
            Text(l10n.moreFindings(review.total - review.findings.length)),
        ],
      ],
    );
  }

  Widget _done(BuildContext context, WriteOutcome result) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ExceptionEntry? entry = result is WriteDone ? result.entry : null;
    return ResultPage(
      message: entry == null ? outcomeText(l10n, result)! : l10n.registered,
      entry: entry,
      viewLabel: l10n.viewException,
      onView: () => context.go(exceptionPath(entry!.id)),
      onList: () => context.go(exceptionsPath),
    );
  }
}
