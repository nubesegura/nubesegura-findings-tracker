import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../api/exceptions.dart';
import '../api/load_controller.dart';
import '../app/app_theme.dart';
import '../app/portal.dart';
import '../app/shell.dart';
import '../l10n/app_localizations.dart';
import '../session/return_address.dart';
import 'failure_view.dart';
import 'filters.dart';
import 'keyboard_list.dart';
import 'marks.dart';
import 'message_view.dart';
import 'paged_list.dart';
import 'recheck.dart';
import 'refresh_button.dart';
import 'sample_strip.dart';

/// Every exception and mark, with search and filters. The list is whole, so
/// they run here and never reach an address.
class ExceptionsScreen extends StatefulWidget {
  const ExceptionsScreen({super.key, required this.portal});

  final Portal portal;

  @override
  State<ExceptionsScreen> createState() => _ExceptionsScreenState();
}

class _ExceptionsScreenState extends State<ExceptionsScreen> {
  /// It stays open under the forms and the detail, where the writes happen.
  late final LoadController<ExceptionList> _list = LoadController(
    widget.portal.api.exceptions,
    changes: widget.portal.api.outdated,
  )..load();
  late final ValueNotifier<ExceptionQuery> _query = ValueNotifier(
    widget.portal.exceptionQuery,
  )..addListener(_remember);
  late final TextEditingController _search = TextEditingController(
    text: _query.value.text,
  );

  void _remember() {
    widget.portal.exceptionQuery = _query.value;
    if (_search.text != _query.value.text) _search.text = _query.value.text;
  }

  @override
  void dispose() {
    _list.dispose();
    _query.dispose();
    _search.dispose();
    super.dispose();
  }

  void _refresh() => _list.refresh(keep: true);

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return PortalShell(
      portal: widget.portal,
      name: l10n.exceptions,
      title: l10n.exceptions,
      destination: PortalDestination.exceptions,
      actions: <Widget>[
        RefreshButton(
          lists: <LoadController<Object?>>[_list],
          onPressed: _refresh,
        ),
      ],
      child: Recheck(
        onRecheck: _list.refresh,
        child: ListenableBuilder(
          listenable: Listenable.merge(<Listenable>[_list, _query]),
          builder: (BuildContext context, _) => switch (_list.state) {
            Loading<ExceptionList>() => Center(
              child: CircularProgressIndicator(semanticsLabel: l10n.loading),
            ),
            Failed<ExceptionList>(:final ApiFailure failure) => FailureView(
              failure,
              onRetry: _list.load,
            ),
            Loaded<ExceptionList>(
              :final ExceptionList data,
              :final ApiFailure? failure,
            ) =>
              Contained(child: _content(context, data, failure)),
          },
        ),
      ),
    );
  }

  Widget _content(
    BuildContext context,
    ExceptionList data,
    ApiFailure? failure,
  ) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final bool compact = isCompact(context);
    final DateTime now = widget.portal.session.clock();
    final List<ExceptionEntry> shown = _query.value.apply(data.entries, now);
    final Widget search = TextField(
      controller: _search,
      onChanged: (String text) => _query.value = _query.value.copy(text: text),
      enableSuggestions: false,
      autocorrect: false,
      autofillHints: null,
      spellCheckConfiguration: const SpellCheckConfiguration.disabled(),
      decoration: InputDecoration(
        labelText: l10n.search,
        prefixIcon: const Icon(Icons.search),
        border: const OutlineInputBorder(),
        isDense: true,
      ),
    );
    final Widget filters = FilterPanel(
      changes: Listenable.merge(<Listenable>[_query, _list]),
      forbidden: widget.portal.api.forbidden,
      active: () => _query.value.active,
      onClear: () => _query.value = const ExceptionQuery(),
      menus: _menus,
    );
    final Widget actions = Padding(
      padding: const EdgeInsets.symmetric(
        horizontal: AppSpacing.md,
        vertical: AppSpacing.sm,
      ),
      child: OverflowBar(
        alignment: MainAxisAlignment.end,
        overflowAlignment: OverflowBarAlignment.end,
        spacing: AppSpacing.sm,
        overflowSpacing: AppSpacing.xs,
        children: <Widget>[
          TextButton(
            onPressed: () => context.go(markPath),
            child: Text(l10n.markFromScan),
          ),
          FilledButton.icon(
            onPressed: () => context.go(newExceptionPath),
            icon: const Icon(Icons.add),
            label: Text(l10n.newException),
          ),
        ],
      ),
    );
    final Widget rows;
    if (shown.isNotEmpty) {
      rows = KeyboardList(
        itemCount: shown.length,
        itemBuilder: (BuildContext context, int index) =>
            _Row(shown[index], now: now),
      );
    } else if (_query.value.isEmpty) {
      rows = MessageView(
        icon: Icons.verified_user_outlined,
        // "None" is only said of a complete list.
        message: data.hooks == HooksSource.unavailable || data.unread > 0
            ? l10n.noExceptionsInState
            : l10n.noExceptions,
      );
    } else {
      rows = MessageView(
        icon: Icons.filter_alt_off_outlined,
        message: l10n.noExceptionMatches,
      );
    }
    final List<Widget> header = <Widget>[
      if (failure != null)
        RetryLine(failureMessage(l10n, failure), onRetry: _refresh),
      if (data.hooks == HooksSource.unavailable)
        WarningLine(
          l10n.hooksUnavailable,
          action: TextButton(onPressed: _list.load, child: Text(l10n.tryAgain)),
        ),
      if (data.unread > 0) WarningLine(l10n.entriesUnread(data.unread)),
      if (!compact) actions,
      Padding(
        padding: const EdgeInsets.fromLTRB(
          AppSpacing.md,
          AppSpacing.sm,
          AppSpacing.md,
          0,
        ),
        child: search,
      ),
      filters,
    ];
    final double least = MediaQuery.textScalerOf(context).scale(400);
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        // In a short window the header would leave no room for the rows.
        if (constraints.maxHeight < least) {
          return SingleChildScrollView(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                ...header,
                if (shown.isEmpty)
                  SizedBox(height: constraints.maxHeight, child: rows)
                else
                  for (final ExceptionEntry entry in shown) ...<Widget>[
                    _Row(entry, now: now),
                    const Divider(),
                  ],
                if (compact) actions,
              ],
            ),
          );
        }
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            ...header,
            Expanded(child: rows),
            if (compact) actions,
          ],
        );
      },
    );
  }

  List<Widget> _menus(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ExceptionQuery query = _query.value;
    final LoadState<ExceptionList> state = _list.state;
    final List<ExceptionEntry> entries = state is Loaded<ExceptionList>
        ? state.data.entries
        : const <ExceptionEntry>[];
    final List<String> rules = <String>{
      for (final ExceptionEntry entry in entries) ?entry.control,
    }.toList()..sort();
    final List<String> accounts = <String>{
      for (final ExceptionEntry entry in entries) ?entry.scope['account_id'],
    }.toList()..sort();
    // Neither is offered while there is nothing of the hooks.
    final bool hooks =
        query.type == ExceptionType.hook ||
        (state is Loaded<ExceptionList> && state.data.hooks != HooksSource.off);
    final bool notValid =
        query.state == StateFilter.notValid ||
        entries.any((ExceptionEntry e) => e.entryState == EntryState.notValid);
    final int? repository = query.repository;
    return <Widget>[
      FilterMenu<ExceptionType>(
        name: l10n.type,
        all: l10n.filterAll,
        value: query.type,
        options: <ExceptionType, String>{
          for (final ExceptionType t in ExceptionType.values)
            if (hooks || t != ExceptionType.hook) t: typeLabel(l10n, t),
        },
        onChanged: (ExceptionType? value) =>
            _query.value = query.copy(type: () => value),
      ),
      FilterMenu<int>(
        name: l10n.repository,
        all: l10n.filterAll,
        value: repository,
        fallback: '$repository',
        options: <int, String>{
          for (final ExceptionEntry e in entries)
            if (e.repositoryId case final int id)
              id: repositoryLabel(l10n, id, e.repository),
        },
        onChanged: (int? value) =>
            _query.value = query.copy(repository: () => value),
      ),
      FilterMenu<String>(
        name: l10n.control,
        all: l10n.filterAll,
        value: query.control,
        fallback: query.control,
        options: <String, String>{for (final String r in rules) r: r},
        onChanged: (String? value) =>
            _query.value = query.copy(control: () => value),
      ),
      if (accounts.isNotEmpty || query.account != null)
        FilterMenu<String>(
          name: l10n.awsAccount,
          all: l10n.filterAll,
          value: query.account,
          fallback: query.account,
          options: <String, String>{for (final String a in accounts) a: a},
          onChanged: (String? value) =>
              _query.value = query.copy(account: () => value),
        ),
      FilterMenu<StateFilter>(
        name: l10n.state,
        all: l10n.stateInForce,
        showAll: true,
        value: query.state == StateFilter.inForce ? null : query.state,
        options: <StateFilter, String>{
          StateFilter.expired: l10n.stateExpired,
          StateFilter.withdrawn: l10n.stateWithdrawn,
          if (notValid) StateFilter.notValid: l10n.stateNotValid,
          StateFilter.all: l10n.filterAll,
        },
        onChanged: (StateFilter? value) =>
            _query.value = query.copy(state: value ?? StateFilter.inForce),
      ),
    ];
  }
}

class _Row extends StatelessWidget {
  const _Row(this.entry, {required this.now});

  final ExceptionEntry entry;
  final DateTime now;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    Widget line(String text) =>
        Text(text, maxLines: 1, overflow: TextOverflow.ellipsis);
    return MergeSemantics(
      child: Semantics(
        button: true,
        child: InkWell(
          onTap: () => context.go(exceptionPath(entry.id)),
          child: Padding(
            padding: EdgeInsets.symmetric(
              horizontal: isCompact(context) ? AppSpacing.md : AppSpacing.lg,
              vertical: AppSpacing.xs,
            ),
            child: Row(
              children: <Widget>[
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Wrap(
                        spacing: AppSpacing.md,
                        children: <Widget>[
                          Text(
                            entry.title,
                            style: Theme.of(context).textTheme.titleSmall,
                          ),
                          if (entry.subject case final String subject)
                            Text(subject),
                        ],
                      ),
                      line(
                        <String>[
                          typeLabel(l10n, entry.type),
                          ?entry.scope['account_id'],
                          ?entry.scope['region'],
                          if (entry.repositoryId != null)
                            repositoryLabel(
                              l10n,
                              entry.repositoryId,
                              entry.repository,
                            ),
                        ].join(' · '),
                      ),
                      EntryStateMark(entry, now: now),
                    ],
                  ),
                ),
                const Icon(Icons.chevron_right),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
