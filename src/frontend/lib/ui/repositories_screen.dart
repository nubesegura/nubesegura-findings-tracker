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
import 'keyboard_list.dart';
import 'marks.dart';
import 'message_view.dart';
import 'paged_list.dart';
import 'recheck.dart';

/// The state of every registered repository. It only reads; a repository or
/// one of its tools opens its findings.
class RepositoriesScreen extends StatefulWidget {
  const RepositoriesScreen({super.key, required this.portal});

  final Portal portal;

  @override
  State<RepositoriesScreen> createState() => _RepositoriesScreenState();
}

class _RepositoriesScreenState extends State<RepositoriesScreen> {
  late final LoadController<RepositoriesState> _state = LoadController(
    widget.portal.api.repositories,
  )..load();

  @override
  void dispose() {
    _state.dispose();
    super.dispose();
  }

  void _open(int repository, Tool? tool) {
    widget.portal.findingsFilter = FindingsFilter(
      repository: repository,
      tool: tool,
    );
    context.go(findingsPath);
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(listenable: _state, builder: _build);
  }

  Widget _build(BuildContext context, Widget? _) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final LoadState<RepositoriesState> state = _state.state;

    return PortalShell(
      portal: widget.portal,
      name: l10n.repositories,
      title: isCompact(context) ? l10n.repositories : l10n.appTitle,
      destination: PortalDestination.repositories,
      child: Recheck(
        onRecheck: _state.refresh,
        child: switch (state) {
          Loading<RepositoriesState>() => Center(
            child: CircularProgressIndicator(semanticsLabel: l10n.loading),
          ),
          Loaded<RepositoriesState>(
            :final RepositoriesState data,
            :final bool throttled,
          ) =>
            Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                if (throttled)
                  RetryLine(l10n.tooManyRequests, onRetry: _state.refresh),
                Expanded(child: _List(data.repositories, _open)),
              ],
            ),
          Failed<RepositoriesState>(:final ApiFailure failure) => FailureView(
            failure,
            onRetry: _state.load,
          ),
        },
      ),
    );
  }
}

class _List extends StatelessWidget {
  const _List(this.repositories, this.onOpen);

  final List<RepositoryStatus> repositories;
  final void Function(int repository, Tool? tool) onOpen;

  @override
  Widget build(BuildContext context) {
    if (repositories.isEmpty) {
      return MessageView(
        icon: Icons.folder_off_outlined,
        message: AppLocalizations.of(context).noRepositories,
      );
    }
    final double side = isCompact(context) ? AppSpacing.md : AppSpacing.lg;
    return Contained(
      child: KeyboardList(
        itemCount: repositories.length,
        itemBuilder: (_, int index) => Padding(
          padding: EdgeInsets.symmetric(
            horizontal: side,
            vertical: AppSpacing.sm,
          ),
          child: _Repository(repositories[index], onOpen),
        ),
      ),
    );
  }
}

class _Repository extends StatelessWidget {
  const _Repository(this.repository, this.onOpen);

  final RepositoryStatus repository;
  final void Function(int repository, Tool? tool) onOpen;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ThemeData theme = Theme.of(context);
    final StatusColors status = theme.extension<StatusColors>()!;
    final bool compact = isCompact(context);
    final Widget name = Semantics(
      header: true,
      // A name comes from the server: always plain text.
      child: Text(
        repository.name ?? l10n.privateRepository('${repository.id}'),
        style: theme.textTheme.titleMedium,
      ),
    );
    final Widget state = switch (repository.state) {
      RepositoryState.withFindings => Mark(
        Icons.report_problem,
        l10n.stateWithFindings,
        status.warning,
      ),
      RepositoryState.scanFailed => Mark(
        Icons.sync_problem,
        l10n.stateScanFailed,
        theme.colorScheme.error,
      ),
      RepositoryState.notScanned => Mark(
        Icons.help_outline,
        l10n.stateNotScanned,
        theme.colorScheme.onSurfaceVariant,
      ),
      // Not green: a covered finding is not corrected.
      RepositoryState.noOpenFindings => Mark(
        Icons.rule,
        l10n.stateNoOpenFindings,
        theme.colorScheme.onSurfaceVariant,
      ),
      RepositoryState.noFindings => Mark(
        Icons.check_circle,
        l10n.stateNoFindings,
        status.success,
      ),
    };
    final Map<Severity, int> open = repository.open;
    String count(Severity severity) {
      final int n = open[severity]!;
      return switch (severity) {
        Severity.critical => l10n.criticalCount(n),
        Severity.high => l10n.highCount(n),
        Severity.medium => l10n.mediumCount(n),
        Severity.low => l10n.lowCount(n),
        Severity.informational => l10n.informationalCount(n),
        Severity.noSeverity => l10n.noSeverityCount(n),
      };
    }

    final bool findings = open.values.any((int n) => n > 0);

    final List<String> covered = <String>[
      if (repository.accepted > 0) l10n.acceptedCount(repository.accepted),
      if (repository.falsePositives > 0)
        l10n.falsePositiveCount(repository.falsePositives),
      if (repository.revoked > 0) l10n.revokedCount(repository.revoked),
    ];

    final Widget summary = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        if (compact) ...<Widget>[
          name,
          const SizedBox(height: AppSpacing.xs),
          state,
        ] else
          Wrap(
            spacing: AppSpacing.lg,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: <Widget>[name, state],
          ),
        const SizedBox(height: AppSpacing.xs),
        if (findings)
          Wrap(
            spacing: AppSpacing.md,
            children: <Widget>[
              // A phone leaves out the severities without findings, and
              // "Informational" is only said when there is one.
              for (final Severity severity in Severity.values)
                if (open[severity]! > 0 ||
                    (!compact && severity != Severity.informational))
                  Text(count(severity)),
            ],
          )
        else if (repository.state != RepositoryState.noFindings &&
            repository.state != RepositoryState.noOpenFindings)
          Text(l10n.noOpenFindings),
        if (covered.isNotEmpty) Text(covered.join(', ')),
      ],
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        MergeSemantics(
          child: Semantics(
            button: true,
            child: InkWell(
              onTap: () => onOpen(repository.id, null),
              child: Row(
                children: <Widget>[
                  Expanded(child: summary),
                  const Icon(Icons.chevron_right),
                ],
              ),
            ),
          ),
        ),
        const SizedBox(height: AppSpacing.xs),
        for (final ToolStatus tool in repository.tools)
          _ToolRow(tool, () => onOpen(repository.id, tool.tool)),
      ],
    );
  }
}

class _ToolRow extends StatelessWidget {
  const _ToolRow(this.status, this.onTap);

  final ToolStatus status;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ThemeData theme = Theme.of(context);
    final Color warning = theme.extension<StatusColors>()!.warning;
    final TextScaler scaler = MediaQuery.textScalerOf(context);
    final DateTime? at = status.lastScanAt;
    final int? age = status.oldByDays;
    final DateTime? oldSince = status.oldSince;
    final bool images = status.tool == Tool.ecr;
    // Columns that grow with the text size; a row that does not fit wraps.
    Widget column(String text, double width) => ConstrainedBox(
      constraints: BoxConstraints(minWidth: scaler.scale(width)),
      child: Text(text),
    );

    final Widget row = Wrap(
      spacing: AppSpacing.md,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: <Widget>[
        column(status.tool.label, 80),
        column(at == null ? l10n.never : formatDate(at), 88),
        if (status.state == ToolState.failed)
          Mark(
            Icons.sync_problem,
            scanFailure(l10n, status.tool, status.reason),
            theme.colorScheme.error,
          ),
        if (status.state == ToolState.notScanned)
          Mark(
            Icons.help_outline,
            l10n.stateNotScanned,
            theme.colorScheme.onSurfaceVariant,
          ),
        if (age != null)
          Mark(Icons.warning_amber, l10n.lastScanAge(age), warning),
        if (oldSince != null)
          Mark(
            Icons.warning_amber,
            l10n.oldImageScan(formatDate(oldSince)),
            warning,
          ),
        if (status.state == ToolState.finished &&
            age == null &&
            oldSince == null)
          Text(l10n.toolFinished),
      ],
    );

    return MergeSemantics(
      child: Semantics(
        button: true,
        child: InkWell(
          onTap: onTap,
          child: Container(
            // Tall enough for a finger, also on a wide tablet.
            constraints: const BoxConstraints(
              minHeight: kMinInteractiveDimension,
            ),
            width: double.infinity,
            alignment: Alignment.centerLeft,
            child: images
                ? Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      row,
                      Padding(
                        padding: const EdgeInsets.only(
                          left: AppSpacing.md,
                          bottom: AppSpacing.xs,
                        ),
                        child: Text(l10n.imageCoverage),
                      ),
                    ],
                  )
                : row,
          ),
        ),
      ),
    );
  }
}
