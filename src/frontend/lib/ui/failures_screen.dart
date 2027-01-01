import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../api/failures.dart';
import '../api/load_controller.dart';
import '../app/app_theme.dart';
import '../app/portal.dart';
import '../app/shell.dart';
import '../l10n/app_localizations.dart';
import '../session/return_address.dart';
import 'failure_view.dart';
import 'filters.dart';
import 'marks.dart';
import 'message_view.dart';
import 'paged_list.dart';
import 'recheck.dart';
import 'report_warnings.dart';

/// The failures of the accounts, with filters.
class FailuresScreen extends StatefulWidget {
  const FailuresScreen({super.key, required this.portal});

  final Portal portal;

  @override
  State<FailuresScreen> createState() => _FailuresScreenState();
}

class _FailuresScreenState extends State<FailuresScreen> {
  late final ValueNotifier<FailuresFilter> _filter = ValueNotifier(
    widget.portal.failuresFilter,
  )..addListener(_filtered);

  /// The Regions and controls to filter by.
  final ValueNotifier<FailurePage?> _options = ValueNotifier(null);
  late final PagedController<Failure> _list = PagedController<Failure>(
    page: _page,
    key: (Failure failure) => failure.id,
  )..load();

  /// For the names of the filter and to say when no report was read.
  late final LoadController<Accounts> _accounts = LoadController(
    widget.portal.readAccounts,
  )..load();
  bool _disposed = false;

  Future<FailurePage> _page(String? cursor) async {
    final FailurePage page = await widget.portal.api.failures(
      _filter.value,
      cursor,
    );
    if (!_disposed) _options.value = page;
    return page;
  }

  @override
  void dispose() {
    _disposed = true;
    _filter.dispose();
    _options.dispose();
    _list.dispose();
    _accounts.dispose();
    super.dispose();
  }

  void _filtered() {
    widget.portal.failuresFilter = _filter.value;
    _list.load();
  }

  void _recheck() {
    _list.refresh();
    _accounts.refresh();
  }

  void _retry() {
    _list.load();
    _accounts.load();
  }

  /// What failed is asked for again; what is shown stays meanwhile.
  void _refresh() {
    _list.refresh(keep: true);
    if (_accounts.state is Failed<Accounts>) {
      _accounts.load();
    } else {
      _accounts.refresh(keep: true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final Listenable panel = Listenable.merge(<Listenable>[
      _filter,
      _options,
      _accounts,
    ]);
    return PortalShell(
      portal: widget.portal,
      name: l10n.failures,
      title: l10n.failures,
      destination: PortalDestination.accounts,
      onBack: () => context.go(accountsPath),
      child: Recheck(
        onRecheck: _recheck,
        child: Contained(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              ListenableBuilder(
                listenable: panel,
                builder: (BuildContext context, _) => FilterPanel(
                  changes: panel,
                  forbidden: widget.portal.api.forbidden,
                  active: () => _filter.value.active,
                  onClear: () => _filter.value = const FailuresFilter(),
                  menus: _menus,
                ),
              ),
              Expanded(
                child: ListenableBuilder(
                  listenable: Listenable.merge(<Listenable>[_list, _accounts]),
                  builder: (BuildContext context, _) => _content(context),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  List<Widget> _menus(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final FailuresFilter filter = _filter.value;
    final LoadState<Accounts> accounts = _accounts.state;
    final FailurePage? options = _options.value;
    Map<String, String> same(List<String>? values) => <String, String>{
      for (final String value in values ?? const <String>[]) value: value,
    };
    return <Widget>[
      FilterMenu<String>(
        name: l10n.account,
        all: l10n.filterAll,
        value: filter.account,
        // Named also while the accounts are asked.
        fallback: switch (widget.portal.accounts.value?.account(
          filter.account,
        )) {
          final AccountSummary chosen => accountLabel(l10n, chosen.account),
          null => null,
        },
        options: <String, String>{
          if (accounts is Loaded<Accounts>)
            for (final AccountSummary each in accounts.data.accounts)
              each.account.ref: accountLabel(l10n, each.account),
        },
        onChanged: (String? value) => _filter.value = FailuresFilter(
          account: value,
          region: filter.region,
          control: filter.control,
          severity: filter.severity,
          state: filter.state,
        ),
      ),
      FilterMenu<String>(
        name: l10n.region,
        all: l10n.filterAll,
        value: filter.region,
        fallback: filter.region,
        options: same(options?.regions),
        onChanged: (String? value) => _filter.value = FailuresFilter(
          account: filter.account,
          region: value,
          control: filter.control,
          severity: filter.severity,
          state: filter.state,
        ),
      ),
      FilterMenu<String>(
        name: l10n.control,
        all: l10n.filterAll,
        value: filter.control,
        fallback: filter.control,
        options: same(options?.controls),
        onChanged: (String? value) => _filter.value = FailuresFilter(
          account: filter.account,
          region: filter.region,
          control: value,
          severity: filter.severity,
          state: filter.state,
        ),
      ),
      FilterMenu<FailureSeverity>(
        name: l10n.severity,
        all: l10n.filterAll,
        value: filter.severity,
        options: <FailureSeverity, String>{
          for (final FailureSeverity s in FailureSeverity.values)
            s: failureSeverityLabel(l10n, s),
        },
        onChanged: (FailureSeverity? value) => _filter.value = FailuresFilter(
          account: filter.account,
          region: filter.region,
          control: filter.control,
          severity: value,
          state: filter.state,
        ),
      ),
      FilterMenu<FailureStateFilter>(
        name: l10n.state,
        all: l10n.openAndReopened,
        showAll: true,
        value: filter.state,
        options: <FailureStateFilter, String>{
          for (final FailureStateFilter s in FailureStateFilter.values)
            s: failureStateLabel(l10n, s),
        },
        onChanged: (FailureStateFilter? value) =>
            _filter.value = FailuresFilter(
              account: filter.account,
              region: filter.region,
              control: filter.control,
              severity: filter.severity,
              state: value,
            ),
      ),
    ];
  }

  Widget _content(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final Widget spinner = Center(
      child: CircularProgressIndicator(semanticsLabel: l10n.loading),
    );
    return switch (_list.state) {
      Loading<Paged<Failure>>() => spinner,
      Failed<Paged<Failure>>(:final ApiFailure failure) => FailureView(
        failure,
        onRetry: _retry,
      ),
      Loaded<Paged<Failure>>(:final Paged<Failure> data, :final failure) =>
        data.items.isEmpty && data.next == null
            // Whether a report was read must be known before saying "none".
            ? switch (_accounts.state) {
                Loading<Accounts>() => spinner,
                Failed<Accounts>(:final ApiFailure failure) => FailureView(
                  failure,
                  onRetry: _retry,
                ),
                Loaded<Accounts>(data: final Accounts accounts) => _column(
                  l10n,
                  failure,
                  _empty(l10n, accounts),
                ),
              }
            : _column(l10n, failure, _rows(l10n, data)),
    };
  }

  Widget _column(AppLocalizations l10n, ApiFailure? failure, Widget child) {
    final LoadState<Accounts> accounts = _accounts.state;
    final ApiFailure? shown =
        failure ??
        switch (accounts) {
          Loaded<Accounts>(:final ApiFailure? failure) => failure,
          Failed<Accounts>(:final ApiFailure failure) => failure,
          Loading<Accounts>() => null,
        };
    final List<Widget> warnings = <Widget>[
      if (shown != null)
        RetryLine(failureMessage(l10n, shown), onRetry: _refresh),
      // The accounts screen is not the only place that must say it.
      if (accounts is Loaded<Accounts>) ...reportWarnings(l10n, accounts.data),
    ];
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) => Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          // In a short window with large text the warnings scroll.
          if (warnings.isNotEmpty)
            ConstrainedBox(
              constraints: BoxConstraints(maxHeight: constraints.maxHeight / 2),
              child: SingleChildScrollView(child: Column(children: warnings)),
            ),
          Expanded(child: child),
        ],
      ),
    );
  }

  Widget _empty(AppLocalizations l10n, Accounts accounts) {
    final FailuresFilter filter = _filter.value;
    if (accounts.reportAt == null) {
      return MessageView(
        icon: Icons.cloud_off_outlined,
        message: l10n.noReportRead,
      );
    }
    // With the list as it starts, a place or a control may still be chosen.
    if (filter.severity != null || filter.state != null) {
      return MessageView(
        icon: Icons.filter_alt_off_outlined,
        message: l10n.noFailureMatches,
      );
    }
    // Nothing is known about an account that the last report does not have.
    final AccountSummary? missing = accounts.notInLastReport(filter.account);
    return missing == null
        ? MessageView(icon: Icons.cloud_outlined, message: l10n.noOpenFailures)
        : MessageView(
            icon: Icons.help_outline,
            message: l10n.notScannedSeen(formatDate(missing.lastReportAt)),
          );
  }

  Widget _rows(AppLocalizations l10n, Paged<Failure> data) {
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool table =
            constraints.maxWidth >= MediaQuery.textScalerOf(context).scale(560);
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            if (table)
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: AppSpacing.lg),
                child: DefaultTextStyle.merge(
                  style: Theme.of(context).textTheme.labelLarge,
                  child: _Columns(
                    Text(l10n.severity),
                    Text(l10n.controlResource),
                    Text(l10n.account),
                    Text(l10n.state),
                  ),
                ),
              ),
            Expanded(
              child: PagedListView<Failure>(
                list: data,
                onMore: _list.loadMore,
                complete: l10n.failuresCount(data.total ?? data.items.length),
                row: (Failure failure) => _Row(failure, table: table),
              ),
            ),
          ],
        );
      },
    );
  }
}

/// The columns of the list on a wide window.
class _Columns extends StatelessWidget {
  const _Columns(this.severity, this.subject, this.account, this.state);

  final Widget severity;
  final Widget subject;
  final Widget account;
  final Widget state;

  @override
  Widget build(BuildContext context) {
    final TextScaler scaler = MediaQuery.textScalerOf(context);
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: AppSpacing.md,
      children: <Widget>[
        SizedBox(width: scaler.scale(96), child: severity),
        Expanded(child: subject),
        SizedBox(width: scaler.scale(128), child: account),
        SizedBox(width: scaler.scale(208), child: state),
        const SizedBox(width: 24),
      ],
    );
  }
}

class _Row extends StatelessWidget {
  const _Row(this.failure, {required this.table});

  final Failure failure;
  final bool table;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    // Texts of a report: plain, and cut here; the detail has them complete.
    Widget line(String text) =>
        Text(text, maxLines: 1, overflow: TextOverflow.ellipsis);
    final String severity = failureSeverityLabel(l10n, failure.severity);
    final String account = accountLabel(l10n, failure.account);
    final String days = l10n.days(failure.daysOpen);
    final DateTime? since = failure.notEvaluatedSince;
    final List<Widget> marks = <Widget>[
      FailureStatusMark(failure.status),
      if (since != null)
        NotEvaluatedMark(l10n.notEvaluatedSince(formatDate(since))),
      if (failure.overdue) const OverdueMark(),
    ];
    const Icon chevron = Icon(Icons.chevron_right);

    return MergeSemantics(
      child: Semantics(
        button: true,
        child: InkWell(
          onTap: () => context.go(failurePath(failure.id)),
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: AppSpacing.xs),
            child: table
                ? _Columns(
                    Text(severity),
                    Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        line(failure.control),
                        line(failure.resource),
                      ],
                    ),
                    Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[line(account), line(failure.region)],
                    ),
                    Row(
                      children: <Widget>[
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[...marks, Text(days)],
                          ),
                        ),
                        chevron,
                      ],
                    ),
                  )
                : Row(
                    children: <Widget>[
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: <Widget>[
                            Wrap(
                              spacing: AppSpacing.md,
                              children: <Widget>[
                                Text(severity),
                                Text(failure.control),
                              ],
                            ),
                            line(failure.resource),
                            line('$account · ${failure.region}'),
                            Wrap(
                              spacing: AppSpacing.sm,
                              crossAxisAlignment: WrapCrossAlignment.center,
                              children: <Widget>[...marks, Text(days)],
                            ),
                          ],
                        ),
                      ),
                      chevron,
                    ],
                  ),
          ),
        ),
      ),
    );
  }
}
