import 'package:flutter/services.dart';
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
import 'report_warnings.dart';
import 'sample_strip.dart';

/// One failure of an account and its history. Nothing is changed here.
class FailureScreen extends StatefulWidget {
  const FailureScreen({super.key, required this.portal, required this.id});

  final Portal portal;

  /// As it comes in the address, so it is checked before it is used.
  final String id;

  @override
  State<FailureScreen> createState() => _FailureScreenState();
}

class _FailureScreenState extends State<FailureScreen> {
  late final LoadController<FailureDetail> _detail = LoadController(_fetch)
    ..load();

  Future<FailureDetail> _fetch() {
    if (!findingIdPattern.hasMatch(widget.id)) {
      return Future<FailureDetail>.error(
        const ApiFailure(ApiFailureKind.notFound),
      );
    }
    return widget.portal.api.failure(widget.id);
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
    final LoadState<FailureDetail> state = _detail.state;
    final String title = state is Loaded<FailureDetail>
        ? state.data.failure.control
        : l10n.failure;
    void list() => context.go(failuresPath);

    return PortalShell(
      portal: widget.portal,
      name: l10n.failure,
      title: title,
      onBack: list,
      child: Recheck(
        onRecheck: _detail.refresh,
        child: switch (state) {
          Loading<FailureDetail>() => Center(
            child: CircularProgressIndicator(semanticsLabel: l10n.loading),
          ),
          Failed<FailureDetail>(:final ApiFailure failure) =>
            failure.kind == ApiFailureKind.notFound
                ? MessageView(
                    icon: Icons.search_off,
                    message: l10n.failureNotFound,
                    primary: MessageAction(l10n.goToFailures, list),
                  )
                : FailureView(failure, onRetry: _detail.load),
          Loaded<FailureDetail>(:final FailureDetail data, :final throttled) =>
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
                        child: ValueListenableBuilder<Accounts?>(
                          valueListenable: widget.portal.accounts,
                          builder: (_, Accounts? accounts, _) => _Detail(
                            data,
                            accounts: accounts,
                            onOpen: widget.portal.session.browser.openTab,
                          ),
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
  const _Detail(this.detail, {required this.accounts, required this.onOpen});

  final FailureDetail detail;

  /// Null until the list under this screen has read them.
  final Accounts? accounts;

  /// Opens an address in a new tab.
  final ValueChanged<Uri> onOpen;

  Future<void> _copy(BuildContext context) async {
    final ScaffoldMessengerState messenger = ScaffoldMessenger.of(context);
    final AppLocalizations l10n = AppLocalizations.of(context);
    String outcome = l10n.resourceCopied;
    try {
      await Clipboard.setData(ClipboardData(text: detail.failure.resource));
    } on Exception {
      // The browser may refuse the access to the clipboard.
      outcome = l10n.resourceNotCopied;
    }
    messenger.showSnackBar(SnackBar(content: Text(outcome)));
  }

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ThemeData theme = Theme.of(context);
    final Failure failure = detail.failure;
    final DateTime? since = failure.notEvaluatedSince;
    final bool suppressed = failure.status == FailureStatus.suppressed;
    final int? left = failure.daysLeft;
    final Uri? guide = failure.guide;
    final String? name = failure.account.name;
    final Accounts? accounts = this.accounts;
    final AccountSummary? missing = accounts?.notInLastReport(
      failure.account.ref,
    );
    // Texts of a report, complete and plain.
    final Widget resource = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text('${failure.resource} (${failure.resourceType})'),
        TextButton(
          style: TextButton.styleFrom(
            padding: EdgeInsets.zero,
            alignment: Alignment.centerLeft,
          ),
          onPressed: () => _copy(context),
          child: Text(l10n.copy, semanticsLabel: l10n.copyResource),
        ),
      ],
    );
    final List<(String, Widget)> fields = <(String, Widget)>[
      (
        l10n.account,
        Text(
          name == null
              ? l10n.idEnding(failure.account.idEnding)
              : l10n.accountWithId(name, failure.account.idEnding),
        ),
      ),
      (l10n.region, Text(failure.region)),
      (l10n.resource, resource),
      (l10n.repository, Text(failure.repository ?? l10n.noRepository)),
      (l10n.firstSeenSecurityHub, Text(formatDate(failure.firstSeen))),
    ];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        // A link opened directly must not look current when it is not.
        if (accounts != null) ...reportWarnings(l10n, accounts),
        if (missing != null)
          WarningLine(l10n.notScannedSeen(formatDate(missing.lastReportAt))),
        Text(failure.title, style: theme.textTheme.titleMedium),
        const SizedBox(height: AppSpacing.sm),
        Wrap(
          spacing: AppSpacing.md,
          runSpacing: AppSpacing.xs,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: <Widget>[
            Text(failureSeverityLabel(l10n, failure.severity)),
            // The sentence below says it for a suppressed one.
            if (!suppressed) FailureStatusMark(failure.status),
            Text(l10n.daysOpen(failure.daysOpen)),
            if (failure.overdue)
              const OverdueMark()
            // A suppressed one can be past its deadline: no number then.
            else if (left != null && left >= 0)
              Text(l10n.daysLeft(left)),
          ],
        ),
        const SizedBox(height: AppSpacing.xs),
        if (suppressed)
          Mark(
            Icons.visibility_off,
            l10n.suppressedExplanation,
            theme.colorScheme.onSurfaceVariant,
          ),
        if (since != null)
          NotEvaluatedMark(l10n.notEvaluatedExplanation(formatDate(since))),
        const SizedBox(height: AppSpacing.md),
        for (final (String label, Widget value) in fields) _Field(label, value),
        if (guide != null) ...<Widget>[
          const SizedBox(height: AppSpacing.md),
          FilledButton.icon(
            onPressed: () => onOpen(guide),
            icon: const Icon(Icons.open_in_new),
            label: Text(l10n.viewGuide, semanticsLabel: l10n.viewGuideNewTab),
          ),
        ],
        const SizedBox(height: AppSpacing.lg),
        Semantics(
          header: true,
          child: Text(l10n.history, style: theme.textTheme.titleMedium),
        ),
        const SizedBox(height: AppSpacing.sm),
        // Newest first.
        for (final FailureEvent event in detail.history.reversed) _Event(event),
      ],
    );
  }
}

/// A name and its value: side by side, or one over the other where large text
/// would squeeze the value.
class _Field extends StatelessWidget {
  const _Field(this.name, this.value);

  final String name;
  final Widget value;

  @override
  Widget build(BuildContext context) {
    final TextScaler scaler = MediaQuery.textScalerOf(context);
    final Widget label = Text(
      name,
      style: TextStyle(color: Theme.of(context).colorScheme.onSurfaceVariant),
    );
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: AppSpacing.xs),
      child: LayoutBuilder(
        builder: (BuildContext context, BoxConstraints constraints) =>
            constraints.maxWidth < scaler.scale(320)
            ? Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[label, value],
              )
            : Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                spacing: AppSpacing.md,
                children: <Widget>[
                  SizedBox(width: scaler.scale(104), child: label),
                  Expanded(child: value),
                ],
              ),
      ),
    );
  }
}

class _Event extends StatelessWidget {
  const _Event(this.event);

  final FailureEvent event;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final String type = switch (event.type) {
      FailureEventType.opened => l10n.eventOpened,
      FailureEventType.reopened => l10n.findingReopened,
      FailureEventType.suppressed => l10n.suppressed,
      FailureEventType.suppressionEnded => l10n.eventNoLongerSuppressed,
      FailureEventType.notEvaluated => l10n.eventNotEvaluated,
      FailureEventType.evaluatedAgain => l10n.eventEvaluatedAgain,
      FailureEventType.solved => l10n.solved,
      FailureEventType.other => l10n.eventOther,
    };
    final SolvedCause? cause = event.cause;

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: AppSpacing.xs),
      child: MergeSemantics(
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          spacing: AppSpacing.md,
          children: <Widget>[
            ConstrainedBox(
              constraints: BoxConstraints(
                minWidth: MediaQuery.textScalerOf(context).scale(88),
              ),
              child: Text(formatDate(event.at)),
            ),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(type),
                  if (cause != null)
                    Text(
                      switch (cause) {
                        SolvedCause.complies => l10n.causeComplies,
                        SolvedCause.notReported => l10n.causeNotReported,
                      },
                      style: TextStyle(
                        color: Theme.of(context).colorScheme.onSurfaceVariant,
                      ),
                    ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
