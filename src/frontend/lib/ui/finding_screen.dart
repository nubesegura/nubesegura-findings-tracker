import 'package:flutter/services.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../api/findings.dart';
import '../api/load_controller.dart';
import '../app/app_theme.dart';
import '../app/portal.dart';
import '../app/shell.dart';
import '../l10n/app_localizations.dart';
import '../session/return_address.dart';
import 'failure_view.dart';
import 'keyboard_list.dart';
import 'marks.dart';
import 'message_view.dart';
import 'paged_list.dart';
import 'recheck.dart';

/// One finding and its history. It is only read.
class FindingScreen extends StatefulWidget {
  const FindingScreen({super.key, required this.portal, required this.id});

  final Portal portal;

  /// As it comes in the address, so it is checked before it is used.
  final String id;

  @override
  State<FindingScreen> createState() => _FindingScreenState();
}

class _FindingScreenState extends State<FindingScreen> {
  late final LoadController<FindingDetail> _detail = LoadController(_fetch)
    ..load();

  Future<FindingDetail> _fetch() {
    if (!findingIdPattern.hasMatch(widget.id)) {
      return Future<FindingDetail>.error(
        const ApiFailure(ApiFailureKind.notFound),
      );
    }
    return widget.portal.api.finding(widget.id);
  }

  @override
  void dispose() {
    _detail.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(listenable: _detail, builder: _build);
  }

  Widget _build(BuildContext context, Widget? _) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final LoadState<FindingDetail> state = _detail.state;
    final String title = state is Loaded<FindingDetail>
        ? state.data.finding.rule
        : l10n.finding;
    void list() => context.go(findingsPath);

    return PortalShell(
      portal: widget.portal,
      name: l10n.finding,
      title: title,
      onBack: list,
      child: Recheck(
        onRecheck: _detail.refresh,
        child: switch (state) {
          Loading<FindingDetail>() => Center(
            child: CircularProgressIndicator(semanticsLabel: l10n.loading),
          ),
          Failed<FindingDetail>(:final ApiFailure failure) =>
            failure.kind == ApiFailureKind.notFound
                ? MessageView(
                    icon: Icons.search_off,
                    message: l10n.findingNotFound,
                    primary: MessageAction(l10n.goToFindings, list),
                  )
                : FailureView(failure, onRetry: _detail.load),
          Loaded<FindingDetail>(:final FindingDetail data, :final throttled) =>
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                if (throttled)
                  RetryLine(l10n.tooManyRequests, onRetry: _detail.refresh),
                Expanded(
                  child: Contained(
                    child: KeyboardList(
                      itemCount: 1,
                      itemBuilder: (_, _) => Padding(
                        padding: EdgeInsets.all(
                          isCompact(context) ? AppSpacing.md : AppSpacing.lg,
                        ),
                        child: _Detail(
                          data,
                          onOpen: widget.portal.session.browser.openTab,
                        ),
                      ),
                    ),
                  ),
                ),
              ],
            ),
        },
      ),
    );
  }
}

class _Detail extends StatelessWidget {
  const _Detail(this.detail, {required this.onOpen});

  final FindingDetail detail;

  /// Opens an address in a new tab.
  final ValueChanged<Uri> onOpen;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ThemeData theme = Theme.of(context);
    final Finding finding = detail.finding;
    final String? package = finding.packageVersions;
    final String? resource = finding.resource;
    final int? line = finding.line;
    final Uri? control = finding.controlPage;
    // Texts of a report, complete and plain.
    final List<(String, String)> fields = <(String, String)>[
      (
        l10n.repository,
        finding.repository ?? l10n.privateRepository('${finding.repositoryId}'),
      ),
      (l10n.tool, finding.tool.label),
      (l10n.rule, finding.rule),
      if (package != null) (l10n.package, package),
      (
        l10n.file,
        line == null ? finding.file : l10n.fileLine(finding.file, line),
      ),
      if (resource != null) (l10n.resource, resource),
      (l10n.lastSeen, formatDate(detail.lastSeen)),
    ];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Wrap(
          spacing: AppSpacing.md,
          runSpacing: AppSpacing.xs,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: <Widget>[
            Text(severityLabel(l10n, finding.severity)),
            StatusMark(finding.status),
            Text(l10n.daysOpen(finding.daysOpen)),
            if (finding.overdue) const OverdueMark(),
          ],
        ),
        const SizedBox(height: AppSpacing.md),
        LayoutBuilder(
          builder: (BuildContext context, BoxConstraints constraints) {
            // Two columns on a wide window.
            final double width = isCompact(context)
                ? constraints.maxWidth
                : (constraints.maxWidth - AppSpacing.md) / 2;
            return Wrap(
              spacing: AppSpacing.md,
              runSpacing: AppSpacing.sm,
              children: <Widget>[
                for (final (String name, String value) in fields)
                  SizedBox(width: width, child: _Field(name, value)),
              ],
            );
          },
        ),
        if (control != null) ...<Widget>[
          const SizedBox(height: AppSpacing.sm),
          TextButton.icon(
            onPressed: () => onOpen(control),
            icon: const Icon(Icons.open_in_new),
            label: Text(
              l10n.viewControl,
              semanticsLabel: l10n.viewControlNewTab,
            ),
          ),
        ],
        const SizedBox(height: AppSpacing.lg),
        Semantics(
          header: true,
          child: Text(l10n.history, style: theme.textTheme.titleMedium),
        ),
        const SizedBox(height: AppSpacing.sm),
        // Newest first.
        for (final HistoryEvent event in detail.history.reversed) _Event(event),
      ],
    );
  }
}

class _Field extends StatelessWidget {
  const _Field(this.name, this.value);

  final String name;
  final String value;

  @override
  Widget build(BuildContext context) {
    final Widget label = Text(
      name,
      style: TextStyle(color: Theme.of(context).colorScheme.onSurfaceVariant),
    );
    return MergeSemantics(
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        spacing: AppSpacing.sm,
        children: <Widget>[
          SizedBox(
            width: MediaQuery.textScalerOf(context).scale(88),
            child: label,
          ),
          Expanded(child: Text(value)),
        ],
      ),
    );
  }
}

class _Event extends StatelessWidget {
  const _Event(this.event);

  final HistoryEvent event;

  Future<void> _copy(BuildContext context) async {
    final ScaffoldMessengerState messenger = ScaffoldMessenger.of(context);
    final AppLocalizations l10n = AppLocalizations.of(context);
    String outcome = l10n.commitCopied;
    try {
      await Clipboard.setData(ClipboardData(text: event.commit));
    } on Exception {
      // The browser may refuse the access to the clipboard.
      outcome = l10n.commitNotCopied;
    }
    messenger.showSnackBar(SnackBar(content: Text(outcome)));
  }

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final bool compact = isCompact(context);
    final TextScaler scaler = MediaQuery.textScalerOf(context);
    final String type = switch (event.type) {
      EventType.opened => l10n.eventOpened,
      EventType.reopened => l10n.findingReopened,
      EventType.solved => l10n.noLongerReported,
    };
    final String sha = shortCommit(event.commit);
    Widget column(String text, double width) => ConstrainedBox(
      constraints: BoxConstraints(minWidth: scaler.scale(width)),
      child: Text(text),
    );
    final Widget commit = Row(
      mainAxisSize: MainAxisSize.min,
      spacing: AppSpacing.sm,
      children: <Widget>[
        Text(compact ? sha : l10n.commit(sha)),
        TextButton(onPressed: () => _copy(context), child: Text(l10n.copy)),
      ],
    );

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: AppSpacing.xs),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Wrap(
            spacing: AppSpacing.md,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: <Widget>[
              column(
                compact ? formatDate(event.at) : formatMoment(event.at),
                compact ? 88 : 164,
              ),
              column(type, compact ? 0 : 144),
              if (!compact) commit,
            ],
          ),
          // A phone puts the commit on a line of its own.
          if (compact) commit,
          if (event.type == EventType.solved)
            Padding(
              padding: const EdgeInsets.only(left: AppSpacing.lg),
              child: Text(
                l10n.noLongerReportedExplanation,
                style: TextStyle(
                  color: Theme.of(context).colorScheme.onSurfaceVariant,
                ),
              ),
            ),
        ],
      ),
    );
  }
}
