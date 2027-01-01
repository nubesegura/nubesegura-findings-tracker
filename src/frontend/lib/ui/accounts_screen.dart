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
import 'keyboard_list.dart';
import 'marks.dart';
import 'message_view.dart';
import 'paged_list.dart';
import 'recheck.dart';
import 'refresh_button.dart';
import 'report_warnings.dart';

/// Every account of the Security Hub report. It only reads; an account opens
/// its failures.
class AccountsScreen extends StatefulWidget {
  const AccountsScreen({super.key, required this.portal});

  final Portal portal;

  @override
  State<AccountsScreen> createState() => _AccountsScreenState();
}

class _AccountsScreenState extends State<AccountsScreen> {
  late final LoadController<Accounts> _accounts = LoadController(
    widget.portal.readAccounts,
  )..load();

  @override
  void dispose() {
    _accounts.dispose();
    super.dispose();
  }

  void _open(String? account) {
    widget.portal.failuresFilter = FailuresFilter(account: account);
    context.go(failuresPath);
  }

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return PortalShell(
      portal: widget.portal,
      name: l10n.accounts,
      title: l10n.accounts,
      destination: PortalDestination.accounts,
      actions: <Widget>[
        RefreshButton(
          lists: <LoadController<Object?>>[_accounts],
          onPressed: () => _accounts.refresh(keep: true),
        ),
      ],
      child: Recheck(
        onRecheck: _accounts.refresh,
        child: ListenableBuilder(listenable: _accounts, builder: _content),
      ),
    );
  }

  Widget _content(BuildContext context, Widget? _) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return switch (_accounts.state) {
      Loading<Accounts>() => Center(
        child: CircularProgressIndicator(semanticsLabel: l10n.loading),
      ),
      Failed<Accounts>(:final ApiFailure failure) => FailureView(
        failure,
        onRetry: _accounts.load,
      ),
      Loaded<Accounts>(:final Accounts data, :final ApiFailure? failure) =>
        Contained(child: _list(l10n, data, failure)),
    };
  }

  /// The warnings scroll with the accounts, so large text never hides them.
  Widget _list(AppLocalizations l10n, Accounts data, ApiFailure? failure) {
    final List<Widget> warnings = <Widget>[
      if (failure != null)
        RetryLine(
          failureMessage(l10n, failure),
          onRetry: () => _accounts.refresh(keep: true),
        ),
      ...reportWarnings(l10n, data),
    ];
    final DateTime? reportAt = data.reportAt;
    // A reading that stopped half way leaves rows: they are shown.
    if (reportAt == null && data.accounts.isEmpty) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          ...warnings,
          Expanded(
            child: MessageView(
              icon: Icons.cloud_off_outlined,
              message: l10n.noReportRead,
            ),
          ),
        ],
      );
    }
    final double side = isCompact(context) ? AppSpacing.md : AppSpacing.lg;
    return KeyboardList(
      itemCount: data.accounts.length + 1,
      itemBuilder: (BuildContext context, int index) => index == 0
          ? Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                Padding(
                  padding: EdgeInsets.symmetric(horizontal: side),
                  child: Wrap(
                    alignment: WrapAlignment.spaceBetween,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    spacing: AppSpacing.md,
                    children: <Widget>[
                      Text(
                        reportAt == null
                            ? l10n.noReportRead
                            : l10n.reportOf(formatMoment(reportAt)),
                      ),
                      OutlinedButton(
                        onPressed: () => _open(null),
                        child: Text(l10n.seeAllFailures),
                      ),
                    ],
                  ),
                ),
                ...warnings,
              ],
            )
          : Padding(
              padding: EdgeInsets.symmetric(
                horizontal: side,
                vertical: AppSpacing.sm,
              ),
              child: _Account(
                data.accounts[index - 1],
                reportAt: reportAt,
                onOpen: _open,
              ),
            ),
    );
  }
}

class _Account extends StatelessWidget {
  const _Account(this.summary, {required this.reportAt, required this.onOpen});

  final AccountSummary summary;

  /// Null while no report was read whole.
  final DateTime? reportAt;
  final void Function(String account) onOpen;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ThemeData theme = Theme.of(context);
    final StatusColors status = theme.extension<StatusColors>()!;
    final Color neutral = theme.colorScheme.onSurfaceVariant;
    final bool compact = isCompact(context);
    final String seen = l10n.notScannedSeen(formatDate(summary.lastReportAt));
    final Widget name = Semantics(
      header: true,
      child: Text(
        accountLabel(l10n, summary.account),
        style: theme.textTheme.titleMedium,
      ),
    );
    final Widget state = switch (summary.state) {
      AccountState.withFindings => Mark(
        Icons.report_problem,
        l10n.stateWithFindings,
        status.warning,
      ),
      AccountState.scanFailed => Mark(
        Icons.sync_problem,
        l10n.stateScanFailed,
        theme.colorScheme.error,
      ),
      AccountState.notScanned => Mark(Icons.help_outline, seen, neutral),
      // Not green: a suppressed failure is not corrected.
      AccountState.noOpenFindings => Mark(
        Icons.rule,
        l10n.stateNoOpenFindings,
        neutral,
      ),
      AccountState.noFindings => Mark(
        Icons.check_circle,
        l10n.stateNoFindings,
        status.success,
      ),
    };
    final Map<FailureSeverity, int> open = summary.open;
    String count(FailureSeverity severity) {
      final int n = open[severity]!;
      return switch (severity) {
        FailureSeverity.critical => l10n.criticalCount(n),
        FailureSeverity.high => l10n.highCount(n),
        FailureSeverity.medium => l10n.mediumCount(n),
        FailureSeverity.low => l10n.lowCount(n),
        FailureSeverity.informational => l10n.informationalCount(n),
      };
    }

    // An open failure keeps the account "With findings" also when the last
    // report does not have it.
    final bool missing =
        summary.state != AccountState.notScanned &&
        reportAt != null &&
        summary.lastReportAt.isBefore(reportAt!);
    final int suppressed = summary.suppressed;
    final int unknown = summary.controlsNotEvaluated ?? 0;
    final List<String> apart = <String>[
      if (suppressed > 0) l10n.suppressedCount(suppressed),
      if (unknown > 0) l10n.controlsNotEvaluated(unknown),
    ];

    return MergeSemantics(
      child: Semantics(
        button: true,
        child: InkWell(
          onTap: () => onOpen(summary.account.ref),
          child: Row(
            children: <Widget>[
              Expanded(
                child: Column(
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
                    if (missing) Mark(Icons.help_outline, seen, neutral),
                    if (open.values.any((int n) => n > 0))
                      Wrap(
                        spacing: AppSpacing.md,
                        children: <Widget>[
                          // Informational only when there are some; a phone
                          // leaves out every severity without failures.
                          for (final FailureSeverity s
                              in FailureSeverity.values)
                            if (open[s]! > 0 ||
                                !compact && s != FailureSeverity.informational)
                              Text(count(s)),
                        ],
                      ),
                    if (apart.isNotEmpty) Text(apart.join(' · ')),
                  ],
                ),
              ),
              const Icon(Icons.chevron_right),
            ],
          ),
        ),
      ),
    );
  }
}
