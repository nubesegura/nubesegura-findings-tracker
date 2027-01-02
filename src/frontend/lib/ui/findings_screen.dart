import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../api/findings.dart';
import '../api/load_controller.dart';
import '../api/state.dart';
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
import 'refresh_button.dart';

/// All the findings, with filters.
class FindingsScreen extends StatefulWidget {
  const FindingsScreen({super.key, required this.portal});

  final Portal portal;

  @override
  State<FindingsScreen> createState() => _FindingsScreenState();
}

class _FindingsScreenState extends State<FindingsScreen> {
  late final ValueNotifier<FindingsFilter> _filter = ValueNotifier(
    widget.portal.findingsFilter,
  )..addListener(_filtered);
  late final PagedController<Finding> _list = PagedController<Finding>(
    page: (String? cursor) => widget.portal.api.findings(_filter.value, cursor),
    key: (Finding finding) => finding.id,
  )..load();

  /// For the names of the filter and to say when scans are missing.
  late final LoadController<RepositoriesState> _state = LoadController(
    widget.portal.api.repositories,
  )..load();

  @override
  void dispose() {
    _filter.dispose();
    _list.dispose();
    _state.dispose();
    super.dispose();
  }

  void _filtered() {
    widget.portal.findingsFilter = _filter.value;
    _list.load();
  }

  void _refresh({bool keep = false}) {
    _list.refresh(keep: keep);
    _state.refresh(keep: keep);
  }

  void _retry() {
    _list.load();
    _state.load();
  }

  List<RepositoryStatus>? get _repositories => switch (_state.state) {
    Loaded<RepositoriesState>(:final RepositoriesState data) =>
      data.repositories,
    _ => null,
  };

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return PortalShell(
      portal: widget.portal,
      name: l10n.findings,
      title: l10n.findings,
      destination: PortalDestination.findings,
      actions: <Widget>[
        RefreshButton(
          lists: <LoadController<Object?>>[_list, _state],
          onPressed: () => _refresh(keep: true),
        ),
      ],
      child: Recheck(
        onRecheck: _refresh,
        child: Contained(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              ListenableBuilder(
                listenable: Listenable.merge(<Listenable>[_filter, _state]),
                builder: (BuildContext context, _) => _panel(),
              ),
              Expanded(
                child: ListenableBuilder(
                  listenable: Listenable.merge(<Listenable>[_list, _state]),
                  builder: (BuildContext context, _) => _content(context),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _panel() {
    return FilterPanel(
      changes: Listenable.merge(<Listenable>[_filter, _state]),
      forbidden: widget.portal.api.forbidden,
      active: () => _filter.value.active,
      onClear: () => _filter.value = const FindingsFilter(),
      menus: _menus,
    );
  }

  List<Widget> _menus(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final FindingsFilter filter = _filter.value;
    final int? repository = filter.repository;
    return <Widget>[
      FilterMenu<int>(
        name: l10n.repository,
        all: l10n.filterAll,
        value: repository,
        fallback: '$repository',
        options: repositoryOptions(l10n, _repositories ?? const []),
        onChanged: (int? value) => _filter.value = FindingsFilter(
          repository: value,
          tool: filter.tool,
          severity: filter.severity,
          status: filter.status,
        ),
      ),
      FilterMenu<Tool>(
        name: l10n.tool,
        all: l10n.filterAll,
        value: filter.tool,
        options: <Tool, String>{for (final Tool t in Tool.values) t: t.label},
        onChanged: (Tool? value) => _filter.value = FindingsFilter(
          repository: repository,
          tool: value,
          severity: filter.severity,
          status: filter.status,
        ),
      ),
      FilterMenu<Severity>(
        name: l10n.severity,
        all: l10n.filterAll,
        value: filter.severity,
        options: <Severity, String>{
          for (final Severity s in Severity.values) s: severityLabel(l10n, s),
        },
        onChanged: (Severity? value) => _filter.value = FindingsFilter(
          repository: repository,
          tool: filter.tool,
          severity: value,
          status: filter.status,
        ),
      ),
      FilterMenu<FindingStatus>(
        name: l10n.state,
        all: l10n.openAndReopened,
        showAll: true,
        value: filter.status,
        options: <FindingStatus, String>{
          for (final FindingStatus s in FindingStatus.values)
            s: statusLabel(l10n, s),
        },
        onChanged: (FindingStatus? value) => _filter.value = FindingsFilter(
          repository: repository,
          tool: filter.tool,
          severity: filter.severity,
          status: value,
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
      Loading<Paged<Finding>>() => spinner,
      Failed<Paged<Finding>>(:final ApiFailure failure) => FailureView(
        failure,
        onRetry: _retry,
      ),
      Loaded<Paged<Finding>>(:final Paged<Finding> data, :final failure) =>
        data.items.isEmpty && data.next == null
            // Whether scans are missing must be known before saying "none".
            ? switch (_state.state) {
                Loading<RepositoriesState>() => spinner,
                Failed<RepositoriesState>(:final ApiFailure failure) =>
                  FailureView(failure, onRetry: _retry),
                Loaded<RepositoriesState>() => _column(
                  l10n,
                  failure,
                  _empty(l10n),
                ),
              }
            : _column(l10n, failure, _rows(l10n, data)),
    };
  }

  Widget _column(AppLocalizations l10n, ApiFailure? failure, Widget child) {
    final ApiFailure? shown =
        failure ??
        switch (_state.state) {
          Loaded<RepositoriesState>(:final ApiFailure? failure) => failure,
          Failed<RepositoriesState>(:final ApiFailure failure) => failure,
          Loading<RepositoriesState>() => null,
        };
    final String? warning = shown == null ? null : failureMessage(l10n, shown);
    final bool images = _filter.value.tool == Tool.ecr;
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) => Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          // In a short window with large text the lines above the list scroll.
          if (warning != null || images)
            ConstrainedBox(
              constraints: BoxConstraints(maxHeight: constraints.maxHeight / 2),
              child: SingleChildScrollView(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: <Widget>[
                    if (warning != null)
                      RetryLine(warning, onRetry: _refreshOrRetry),
                    if (images)
                      Padding(
                        padding: EdgeInsets.symmetric(
                          horizontal: isCompact(context)
                              ? AppSpacing.md
                              : AppSpacing.lg,
                          vertical: AppSpacing.sm,
                        ),
                        child: Text(l10n.imageCoverage),
                      ),
                  ],
                ),
              ),
            ),
          Expanded(child: child),
        ],
      ),
    );
  }

  /// What failed is asked for again; what is shown stays meanwhile.
  void _refreshOrRetry() {
    _list.refresh(keep: true);
    if (_state.state is Failed<RepositoriesState>) {
      _state.load();
    } else {
      _state.refresh(keep: true);
    }
  }

  Widget _empty(AppLocalizations l10n) {
    final FindingsFilter filter = _filter.value;
    // With the list as it starts, a repository or a tool may still be chosen.
    if (filter.severity != null || filter.status != null) {
      return MessageView(
        icon: Icons.filter_alt_off_outlined,
        message: l10n.noMatches,
      );
    }
    final bool missing = _repositories!
        .where(
          (RepositoryStatus r) =>
              filter.repository == null || r.id == filter.repository,
        )
        .expand((RepositoryStatus r) => r.tools)
        .any(
          (ToolStatus t) =>
              (filter.tool == null || t.tool == filter.tool) &&
              t.state != ToolState.finished,
        );
    return MessageView(
      icon: Icons.bug_report_outlined,
      message: <String>[
        l10n.noOpenFindingsHint,
        if (missing) l10n.scansMissing,
      ].join('\n\n'),
    );
  }

  Widget _rows(AppLocalizations l10n, Paged<Finding> data) {
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool table =
            constraints.maxWidth >= MediaQuery.textScalerOf(context).scale(560);
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            if (table) const _Header(),
            Expanded(
              child: PagedListView<Finding>(
                list: data,
                onMore: _list.loadMore,
                complete: l10n.findingsCount(data.total ?? data.items.length),
                row: (Finding finding) => _Row(
                  finding,
                  table: table,
                  // With one repository chosen, the filter already says it.
                  named: _filter.value.repository == null,
                ),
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
  const _Columns(this.severity, this.subject, this.tool, this.state);

  final Widget severity;
  final Widget subject;
  final Widget tool;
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
        SizedBox(width: scaler.scale(88), child: tool),
        SizedBox(width: scaler.scale(176), child: state),
        const SizedBox(width: 24),
      ],
    );
  }
}

class _Header extends StatelessWidget {
  const _Header();

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final TextStyle? style = Theme.of(context).textTheme.labelLarge;
    Widget cell(String text) => Text(text, style: style);
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: AppSpacing.lg),
      child: _Columns(
        cell(l10n.severity),
        cell(l10n.ruleFile),
        cell(l10n.tool),
        cell(l10n.state),
      ),
    );
  }
}

class _Row extends StatelessWidget {
  const _Row(this.finding, {required this.table, required this.named});

  final Finding finding;
  final bool table;
  final bool named;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    // Texts of a report: plain, and cut here; the detail has them complete.
    Widget line(String text) =>
        Text(text, maxLines: 1, overflow: TextOverflow.ellipsis);
    final String? image = finding.image;
    final List<Widget> subject = <Widget>[
      line(finding.rule),
      line(
        finding.packageVersions ??
            (finding.tool == Tool.ecr ? l10n.packageNotGiven : finding.file),
      ),
      if (image != null) line(image),
      if (named)
        line(
          finding.repository ??
              l10n.privateRepository('${finding.repositoryId}'),
        ),
    ];
    final String severity = severityLabel(l10n, finding.severity);
    final String days = l10n.days(finding.daysOpen);
    const Icon chevron = Icon(Icons.chevron_right);

    return MergeSemantics(
      child: Semantics(
        button: true,
        child: InkWell(
          onTap: () => context.go(findingPath(finding.id)),
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: AppSpacing.xs),
            child: table
                ? _Columns(
                    Text(severity),
                    Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: subject,
                    ),
                    Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[Text(finding.tool.label), Text(days)],
                    ),
                    Row(
                      children: <Widget>[
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              StatusMark(
                                finding.status,
                                until: finding.cover?.until,
                              ),
                              if (finding.overdue) const OverdueMark(),
                            ],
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
                              spacing: AppSpacing.sm,
                              crossAxisAlignment: WrapCrossAlignment.center,
                              children: <Widget>[
                                Text(severity),
                                const Text('·'),
                                StatusMark(
                                  finding.status,
                                  until: finding.cover?.until,
                                ),
                              ],
                            ),
                            if (finding.overdue) const OverdueMark(),
                            ...subject,
                            Text('${finding.tool.label} · $days'),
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
