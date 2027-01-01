import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../api/load_controller.dart';
import '../api/scans.dart';
import '../api/state.dart';
import '../app/app_theme.dart';
import '../app/portal.dart';
import '../app/shell.dart';
import '../l10n/app_localizations.dart';
import '../session/session.dart';
import 'failure_view.dart';
import 'filters.dart';
import 'marks.dart';
import 'message_view.dart';
import 'paged_list.dart';
import 'recheck.dart';
import 'refresh_button.dart';

/// Every scan received and its original report.
class ScansScreen extends StatefulWidget {
  const ScansScreen({super.key, required this.portal});

  final Portal portal;

  @override
  State<ScansScreen> createState() => _ScansScreenState();
}

class _ScansScreenState extends State<ScansScreen> {
  late final ValueNotifier<ScansFilter> _filter = ValueNotifier(
    widget.portal.scansFilter,
  )..addListener(_filtered);
  late final PagedController<Scan> _list = PagedController<Scan>(
    page: (String? cursor) => widget.portal.api.scans(_filter.value, cursor),
    key: (Scan scan) => scan.key,
  )..load();
  late final LoadController<RepositoriesState> _state = LoadController(
    widget.portal.api.repositories,
  )..load();

  /// Reports being prepared, and those a download found gone.
  final Set<String> _preparing = <String>{};
  final Map<String, ReportAvailability> _gone = <String, ReportAvailability>{};

  @override
  void dispose() {
    _filter.dispose();
    _list.dispose();
    _state.dispose();
    super.dispose();
  }

  void _filtered() {
    widget.portal.scansFilter = _filter.value;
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

  Future<void> _download(Scan scan) async {
    if (!_preparing.add(scan.key)) return;
    setState(() {});
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ScaffoldMessengerState messenger = ScaffoldMessenger.of(context);
    final ApiClient api = widget.portal.api;
    SnackBar? notice;
    try {
      final bytes = await api.report(scan);
      // A refusal of another request meanwhile: nothing is handed over.
      if (!api.forbidden.value) {
        widget.portal.session.browser.saveFile(scan.fileName, bytes);
        notice = SnackBar(content: Text(l10n.reportDownloaded));
      }
    } on ApiFailure catch (failure) {
      switch (failure.kind) {
        case ApiFailureKind.deleted:
          _gone[scan.key] = ReportAvailability.deleted;
        case ApiFailureKind.notKept:
          _gone[scan.key] = ReportAvailability.notKept;
        case ApiFailureKind.forbidden:
          break;
        case ApiFailureKind.tooManyRequests ||
            ApiFailureKind.notFound ||
            ApiFailureKind.unexpected:
          notice = SnackBar(
            content: Text(failureMessage(l10n, failure)),
            persist: false,
            action: SnackBarAction(
              label: l10n.tryAgain,
              onPressed: () {
                if (mounted) _download(scan);
              },
            ),
          );
      }
    } on SessionEnded {
      return;
    }
    _preparing.remove(scan.key);
    if (!mounted) return;
    setState(() {});
    if (notice != null) messenger.showSnackBar(notice);
  }

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return PortalShell(
      portal: widget.portal,
      name: l10n.scans,
      title: l10n.scans,
      destination: PortalDestination.scans,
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
                builder: (BuildContext context, _) => FilterPanel(
                  changes: Listenable.merge(<Listenable>[_filter, _state]),
                  forbidden: widget.portal.api.forbidden,
                  active: () => _filter.value.active,
                  onClear: () => _filter.value = const ScansFilter(),
                  menus: _menus,
                ),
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

  List<Widget> _menus(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ScansFilter filter = _filter.value;
    final LoadState<RepositoriesState> state = _state.state;
    return <Widget>[
      FilterMenu<int>(
        name: l10n.repository,
        all: l10n.filterAll,
        value: filter.repository,
        fallback: '${filter.repository}',
        options: repositoryOptions(
          l10n,
          state is Loaded<RepositoriesState> ? state.data.repositories : [],
        ),
        onChanged: (int? value) =>
            _filter.value = ScansFilter(repository: value, tool: filter.tool),
      ),
      FilterMenu<Tool>(
        name: l10n.tool,
        all: l10n.filterAll,
        value: filter.tool,
        options: <Tool, String>{for (final Tool t in Tool.values) t: t.label},
        onChanged: (Tool? value) => _filter.value = ScansFilter(
          repository: filter.repository,
          tool: value,
        ),
      ),
    ];
  }

  Widget _content(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return switch (_list.state) {
      Loading<Paged<Scan>>() => Center(
        child: CircularProgressIndicator(semanticsLabel: l10n.loading),
      ),
      Failed<Paged<Scan>>(:final ApiFailure failure) => FailureView(
        failure,
        onRetry: _retry,
      ),
      Loaded<Paged<Scan>>(:final Paged<Scan> data, :final failure) => Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          if (_warning(l10n, failure) case final String warning)
            RetryLine(warning, onRetry: _refreshOrRetry),
          Expanded(
            child: data.items.isEmpty && data.next == null
                ? MessageView(
                    icon: Icons.fact_check_outlined,
                    message: _filter.value.active == 0
                        ? l10n.noScans
                        : l10n.noScanMatches,
                  )
                : _rows(data),
          ),
        ],
      ),
    };
  }

  String? _warning(AppLocalizations l10n, ApiFailure? failure) {
    final ApiFailure? shown =
        failure ??
        switch (_state.state) {
          Loaded<RepositoriesState>(:final ApiFailure? failure) => failure,
          Failed<RepositoriesState>(:final ApiFailure failure) => failure,
          Loading<RepositoriesState>() => null,
        };
    return shown == null ? null : failureMessage(l10n, shown);
  }

  void _refreshOrRetry() {
    _list.refresh(keep: true);
    if (_state.state is Failed<RepositoriesState>) {
      _state.load();
    } else {
      _state.refresh(keep: true);
    }
  }

  Widget _rows(Paged<Scan> data) {
    return LayoutBuilder(
      builder: (BuildContext context, BoxConstraints constraints) {
        final bool table =
            constraints.maxWidth >= MediaQuery.textScalerOf(context).scale(560);
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            if (table) const _Header(),
            Expanded(
              child: PagedListView<Scan>(
                list: data,
                onMore: _list.loadMore,
                row: (Scan scan) => _Row(
                  scan,
                  table: table,
                  report: _gone[scan.key] ?? scan.report,
                  preparing: _preparing.contains(scan.key),
                  onDownload: () => _download(scan),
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
  const _Columns(this.date, this.repository, this.tool, this.result);

  static const double dateWidth = 104;
  static const double toolWidth = 96;
  static const double resultWidth = 184;

  final Widget date;
  final Widget repository;
  final Widget tool;
  final Widget result;

  @override
  Widget build(BuildContext context) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      spacing: AppSpacing.md,
      children: <Widget>[
        SizedBox(width: _scaled(context, dateWidth), child: date),
        Expanded(child: repository),
        SizedBox(width: _scaled(context, toolWidth), child: tool),
        SizedBox(width: _scaled(context, resultWidth), child: result),
      ],
    );
  }
}

/// A width of a column, which grows with the text size.
double _scaled(BuildContext context, double width) =>
    MediaQuery.textScalerOf(context).scale(width);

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
        cell(l10n.date),
        cell(l10n.repository),
        cell(l10n.tool),
        cell(l10n.result),
      ),
    );
  }
}

class _Row extends StatelessWidget {
  const _Row(
    this.scan, {
    required this.table,
    required this.report,
    required this.preparing,
    required this.onDownload,
  });

  final Scan scan;
  final bool table;
  final ReportAvailability report;
  final bool preparing;
  final VoidCallback onDownload;

  /// For the images, with what their scan does not check.
  Widget _noFindings(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final Widget none = Mark(
      Icons.check_circle,
      l10n.stateNoFindings,
      Theme.of(context).extension<StatusColors>()!.success,
    );
    if (scan.tool != Tool.ecr) return none;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[none, Text(l10n.imageCoverage)],
    );
  }

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ThemeData theme = Theme.of(context);
    final Widget date = Text(formatDate(scan.at));
    final Widget repository = Text(
      scan.repository ?? l10n.privateRepository('${scan.repositoryId}'),
      maxLines: 1,
      overflow: TextOverflow.ellipsis,
    );
    final Widget commit = Text(l10n.commit(shortCommit(scan.commit)));
    final Widget tool = Text(scan.tool.label);
    final int? findings = scan.findingsCount;
    final Widget result = switch (findings) {
      _ when scan.failed => Mark(
        Icons.sync_problem,
        scanFailure(l10n, scan.tool, scan.reason),
        theme.colorScheme.error,
      ),
      // Unknown: only that it finished, never "none".
      null => Text(l10n.toolFinished),
      0 => _noFindings(context),
      _ => Text(l10n.findingsCount(findings)),
    };
    final Widget original = switch (report) {
      ReportAvailability.available => OutlinedButton.icon(
        onPressed: preparing ? null : onDownload,
        icon: const Icon(Icons.download),
        label: Text(preparing ? l10n.preparingReport : l10n.downloadReport),
      ),
      ReportAvailability.notKept => Text(l10n.noReportKept),
      ReportAvailability.deleted => Text(l10n.deletedAfterYear),
    };

    if (table) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          MergeSemantics(child: _Columns(date, repository, tool, result)),
          Row(
            spacing: AppSpacing.md,
            children: <Widget>[
              SizedBox(width: _scaled(context, _Columns.dateWidth)),
              Expanded(child: commit),
              SizedBox(width: _scaled(context, _Columns.toolWidth)),
              // Under the column of the result.
              SizedBox(
                width: _scaled(context, _Columns.resultWidth),
                child: Align(alignment: Alignment.centerLeft, child: original),
              ),
            ],
          ),
        ],
      );
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        MergeSemantics(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Wrap(
                spacing: AppSpacing.md,
                children: <Widget>[date, repository, tool],
              ),
              result,
              commit,
            ],
          ),
        ),
        const SizedBox(height: AppSpacing.xs),
        original,
      ],
    );
  }
}
