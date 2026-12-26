import 'dart:async';

import 'package:intl/intl.dart';
import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../api/load_controller.dart';
import '../api/state.dart';
import '../app/app_theme.dart';
import '../app/shell.dart';
import '../l10n/app_localizations.dart';
import '../session/session.dart';
import 'keyboard_list.dart';
import 'message_view.dart';
import 'sample_strip.dart';

/// How often an open screen asks again, so that a removed access or an ended
/// session do not leave data on it.
const Duration stateRecheck = Duration(minutes: 5);

/// The state of every registered repository. It only reads, and in stage 2 its
/// rows do not open.
class RepositoriesScreen extends StatefulWidget {
  const RepositoriesScreen({
    super.key,
    required this.session,
    required this.api,
  });

  final Session session;
  final ApiClient api;

  @override
  State<RepositoriesScreen> createState() => _RepositoriesScreenState();
}

class _RepositoriesScreenState extends State<RepositoriesScreen> {
  late final LoadController<RepositoriesState> _state = LoadController(
    widget.api.repositories,
  )..load();
  late final Timer _timer;
  late final AppLifecycleListener _lifecycle;

  @override
  void initState() {
    super.initState();
    _timer = Timer.periodic(stateRecheck, (_) => _state.refresh());
    _lifecycle = AppLifecycleListener(onShow: _state.refresh);
  }

  @override
  void dispose() {
    _lifecycle.dispose();
    _timer.cancel();
    _state.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(listenable: _state, builder: _build);
  }

  Widget _build(BuildContext context, Widget? _) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final LoadState<RepositoriesState> state = _state.state;
    final bool forbidden =
        state is Failed<RepositoriesState> &&
        state.failure.kind == ApiFailureKind.forbidden;
    final String title = !forbidden && isCompact(context)
        ? l10n.repositories
        : l10n.appTitle;

    return Title(
      title: '${l10n.repositories} - ${l10n.appTitle}',
      color: Theme.of(context).colorScheme.primary,
      child: PortalShell(
        session: widget.session,
        title: title,
        sample: widget.session.config.sampleData,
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
                  Semantics(
                    liveRegion: true,
                    child: WarningLine(
                      l10n.tooManyRequests,
                      action: TextButton(
                        onPressed: _state.refresh,
                        child: Text(l10n.tryAgain),
                      ),
                    ),
                  ),
                Expanded(child: _List(data.repositories)),
              ],
            ),
          Failed<RepositoriesState>(:final ApiFailure failure) => _failure(
            l10n,
            failure,
          ),
        },
      ),
    );
  }

  Widget _failure(AppLocalizations l10n, ApiFailure failure) {
    final String? reference = failure.reference;
    final MessageAction retry = MessageAction(l10n.tryAgain, _state.load);
    return switch (failure.kind) {
      ApiFailureKind.forbidden => MessageView(
        icon: Icons.lock_outline,
        message: l10n.noAccessMessage,
        secondary: MessageAction(l10n.signOut, widget.session.signOut),
      ),
      ApiFailureKind.tooManyRequests => MessageView(
        icon: Icons.hourglass_empty,
        message: l10n.tooManyRequests,
        primary: retry,
      ),
      ApiFailureKind.unexpected => MessageView(
        icon: Icons.error_outline,
        message: reference == null
            ? l10n.unexpectedError
            : l10n.unexpectedErrorReference(reference),
        primary: retry,
      ),
    };
  }
}

class _List extends StatelessWidget {
  const _List(this.repositories);

  final List<RepositoryStatus> repositories;

  @override
  Widget build(BuildContext context) {
    if (repositories.isEmpty) {
      return MessageView(
        icon: Icons.folder_off_outlined,
        message: AppLocalizations.of(context).noRepositories,
      );
    }
    final double side = isCompact(context) ? AppSpacing.md : AppSpacing.lg;
    return Align(
      alignment: Alignment.topCenter,
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: AppSpacing.maxContentWidth),
        child: KeyboardList(
          itemCount: repositories.length,
          itemBuilder: (_, int index) => Padding(
            padding: EdgeInsets.symmetric(
              horizontal: side,
              vertical: AppSpacing.sm,
            ),
            child: _Repository(repositories[index]),
          ),
        ),
      ),
    );
  }
}

class _Repository extends StatelessWidget {
  const _Repository(this.repository);

  final RepositoryStatus repository;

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
      RepositoryState.withFindings => _Mark(
        Icons.report_problem,
        l10n.stateWithFindings,
        status.warning,
      ),
      RepositoryState.scanFailed => _Mark(
        Icons.sync_problem,
        l10n.stateScanFailed,
        theme.colorScheme.error,
      ),
      RepositoryState.notScanned => _Mark(
        Icons.help_outline,
        l10n.stateNotScanned,
        theme.colorScheme.onSurfaceVariant,
      ),
      RepositoryState.noFindings => _Mark(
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
        Severity.noSeverity => l10n.noSeverityCount(n),
      };
    }

    final bool findings = open.values.any((int n) => n > 0);

    return Column(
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
              // A phone leaves out the severities without findings.
              for (final Severity severity in Severity.values)
                if (!compact || open[severity]! > 0) Text(count(severity)),
            ],
          )
        else if (repository.state != RepositoryState.noFindings)
          Text(l10n.noOpenFindings),
        const SizedBox(height: AppSpacing.xs),
        for (final ToolStatus tool in repository.tools) _ToolRow(tool),
      ],
    );
  }
}

class _ToolRow extends StatelessWidget {
  const _ToolRow(this.status);

  final ToolStatus status;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ThemeData theme = Theme.of(context);
    final Color warning = theme.extension<StatusColors>()!.warning;
    final TextScaler scaler = MediaQuery.textScalerOf(context);
    final DateTime? at = status.lastScanAt;
    final int? age = status.oldByDays;
    // Columns that grow with the text size; a row that does not fit wraps.
    Widget column(String text, double width) => ConstrainedBox(
      constraints: BoxConstraints(minWidth: scaler.scale(width)),
      child: Text(text),
    );

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: AppSpacing.xs / 2),
      child: MergeSemantics(
        child: Wrap(
          spacing: AppSpacing.md,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: <Widget>[
            column(status.tool.label, 80),
            column(
              at == null ? l10n.never : DateFormat('d MMM y').format(at),
              88,
            ),
            if (status.state == ToolState.failed)
              _Mark(
                Icons.sync_problem,
                l10n.stateScanFailed,
                theme.colorScheme.error,
              ),
            if (status.state == ToolState.notScanned)
              _Mark(
                Icons.help_outline,
                l10n.stateNotScanned,
                theme.colorScheme.onSurfaceVariant,
              ),
            if (age != null)
              _Mark(Icons.warning_amber, l10n.lastScanAge(age), warning),
            if (status.state == ToolState.finished && age == null)
              Text(l10n.toolFinished),
          ],
        ),
      ),
    );
  }
}

/// A state: always an icon and its words, never a color alone.
class _Mark extends StatelessWidget {
  const _Mark(this.icon, this.text, this.color);

  final IconData icon;
  final String text;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: <Widget>[
        Icon(
          icon,
          color: color,
          size: MediaQuery.textScalerOf(context).scale(18),
        ),
        const SizedBox(width: AppSpacing.xs),
        Flexible(
          child: Text(text, style: TextStyle(color: color)),
        ),
      ],
    );
  }
}
