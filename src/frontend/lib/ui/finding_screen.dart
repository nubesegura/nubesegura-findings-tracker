import 'package:flutter/services.dart';
import 'package:go_router/go_router.dart';
import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../api/exceptions.dart';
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

/// One finding, its history and what can be done about it.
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

  void _accept(Finding finding) {
    final bool software = finding.tool == Tool.pipAudit;
    widget.portal.exceptionDraft = ExceptionDraft(
      type: software ? ExceptionType.software : ExceptionType.checkov,
      repositoryId: finding.repositoryId,
      package: finding.package ?? '',
      vulnerability: software ? finding.rule : '',
      rule: software ? '' : finding.rule,
      resource: finding.resource ?? '',
      back: findingPath(finding.id),
    );
    context.go(newExceptionPath);
  }

  void _mark(Finding finding, ExceptionType mark) {
    widget.portal.markDraft = MarkDraft(mark: mark, finding: finding);
    context.go(markPath);
  }

  /// A covered finding only leads to what covers it; a solved one has nothing
  /// to do. A secret is never accepted.
  List<Widget> _actions(BuildContext context, Finding finding) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final Cover? cover = finding.cover;
    if (cover != null && finding.status.covered) {
      return <Widget>[
        FilledButton(
          onPressed: () => context.go(exceptionPath(cover.id)),
          child: Text(
            finding.status == FindingStatus.accepted
                ? l10n.seeException
                : l10n.seeMark,
          ),
        ),
      ];
    }
    if (!finding.status.isOpen) return const <Widget>[];
    if (finding.tool == Tool.ecr) {
      return <Widget>[Text(l10n.noImageExceptions)];
    }
    Widget falsePositive() => Text(l10n.falsePositive);
    void asFalsePositive() => _mark(finding, ExceptionType.falsePositive);
    if (finding.tool == Tool.gitleaks) {
      return <Widget>[
        FilledButton(onPressed: asFalsePositive, child: falsePositive()),
        TextButton(
          onPressed: () => _mark(finding, ExceptionType.revoked),
          child: Text(l10n.revoked),
        ),
      ];
    }
    return <Widget>[
      FilledButton(onPressed: () => _accept(finding), child: Text(l10n.accept)),
      TextButton(onPressed: asFalsePositive, child: falsePositive()),
    ];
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
                          actions: _actions(context, data.finding),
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
  const _Detail(this.detail, {required this.onOpen, required this.actions});

  final FindingDetail detail;

  /// Opens an address in a new tab.
  final ValueChanged<Uri> onOpen;
  final List<Widget> actions;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ThemeData theme = Theme.of(context);
    final Finding finding = detail.finding;
    final String? package = finding.packageVersions;
    final String? resource = finding.resource;
    final int? line = finding.line;
    final Uri? control = finding.controlPage;
    final Uri? cve = finding.cvePage;
    final bool images = finding.tool == Tool.ecr;
    final String? image = finding.image;
    final String? commit = detail.imageCommit;
    final String? digest = detail.imageDigest;
    final DateTime? scanned = detail.imageScannedAt;
    // Only the last closing says why the finding is closed now.
    final bool retired =
        images &&
        finding.status == FindingStatus.solved &&
        (detail.history
                .where((HistoryEvent e) => e.type == EventType.solved)
                .lastOrNull
                ?.imageRetired ??
            false);
    // Texts of a report, complete and plain.
    final List<Widget> fields = <Widget>[
      _Field(
        l10n.repository,
        finding.repository ?? l10n.privateRepository('${finding.repositoryId}'),
      ),
      _Field(l10n.tool, finding.tool.label),
      if (images) ...<Widget>[
        if (image != null) _Field(l10n.image, image),
        _Field(l10n.package, package ?? l10n.packageNotGiven),
        _Field(l10n.fixedVersion, l10n.notGivenByScan),
        _Field(l10n.architectures, l10n.notGivenByScan),
        if (commit != null)
          _Field(l10n.imageCommit, shortCommit(commit), copy: commit),
        if (digest != null) _Field(l10n.digest, _shortDigest(digest)),
        if (scanned != null) _Field(l10n.scannedByEcr, formatMoment(scanned)),
      ] else ...<Widget>[
        _Field(l10n.rule, finding.rule),
        if (package != null) _Field(l10n.package, package),
        _Field(
          l10n.file,
          line == null ? finding.file : l10n.fileLine(finding.file, line),
        ),
        if (resource != null) _Field(l10n.resource, resource),
        _Field(l10n.lastSeen, formatDate(detail.lastSeen)),
      ],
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
            if (retired)
              Mark(
                Icons.history,
                l10n.imageRetired,
                theme.colorScheme.onSurfaceVariant,
              )
            else
              StatusMark(
                finding.status,
                until: finding.cover?.until,
                utc: true,
              ),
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
                for (final Widget field in fields)
                  SizedBox(width: width, child: field),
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
        if (cve != null) ...<Widget>[
          const SizedBox(height: AppSpacing.md),
          FilledButton.icon(
            onPressed: () => onOpen(cve),
            icon: const Icon(Icons.open_in_new),
            label: Text(l10n.viewCve, semanticsLabel: l10n.viewCveNewTab),
          ),
        ],
        if (actions.isNotEmpty) ...<Widget>[
          const SizedBox(height: AppSpacing.md),
          Wrap(
            spacing: AppSpacing.sm,
            runSpacing: AppSpacing.sm,
            children: actions,
          ),
        ],
        const SizedBox(height: AppSpacing.lg),
        Semantics(
          header: true,
          child: Text(l10n.history, style: theme.textTheme.titleMedium),
        ),
        const SizedBox(height: AppSpacing.sm),
        // Newest first.
        for (final HistoryEvent event in detail.history.reversed)
          _Event(event, images: images),
      ],
    );
  }
}

/// The algorithm and the start of the digest of an image.
String _shortDigest(String digest) =>
    digest.length > 19 ? digest.substring(0, 19) : digest;

Future<void> _copyCommit(BuildContext context, String commit) async {
  final ScaffoldMessengerState messenger = ScaffoldMessenger.of(context);
  final AppLocalizations l10n = AppLocalizations.of(context);
  String outcome = l10n.commitCopied;
  try {
    await Clipboard.setData(ClipboardData(text: commit));
  } on Exception {
    // The browser may refuse the access to the clipboard.
    outcome = l10n.commitNotCopied;
  }
  messenger.showSnackBar(SnackBar(content: Text(outcome)));
}

class _Field extends StatelessWidget {
  const _Field(this.name, this.value, {this.copy});

  final String name;
  final String value;

  /// What a button copies, the whole commit that `value` starts.
  final String? copy;

  @override
  Widget build(BuildContext context) {
    final Widget label = Text(
      name,
      style: TextStyle(color: Theme.of(context).colorScheme.onSurfaceVariant),
    );
    final String? copy = this.copy;
    return MergeSemantics(
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        spacing: AppSpacing.sm,
        children: <Widget>[
          SizedBox(
            width: MediaQuery.textScalerOf(context).scale(88),
            child: label,
          ),
          Expanded(
            child: copy == null
                ? Text(value)
                : Wrap(
                    spacing: AppSpacing.sm,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: <Widget>[
                      Text(value),
                      TextButton(
                        onPressed: () => _copyCommit(context, copy),
                        child: Text(AppLocalizations.of(context).copy),
                      ),
                    ],
                  ),
          ),
        ],
      ),
    );
  }
}

class _Event extends StatelessWidget {
  const _Event(this.event, {required this.images});

  final HistoryEvent event;

  /// Of a finding of an image: the commit is that of the run.
  final bool images;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final bool compact = isCompact(context);
    final TextScaler scaler = MediaQuery.textScalerOf(context);
    final String? until = event.until;
    final String type = switch (event.type) {
      EventType.opened => l10n.eventOpened,
      EventType.reopened => l10n.findingReopened,
      EventType.solved =>
        event.imageRetired ? l10n.imageRetired : l10n.noLongerReported,
      EventType.acceptedUntil =>
        until == null
            ? l10n.filterAccepted
            : l10n.acceptedUntil(longDate(until)),
      EventType.dateChanged =>
        until == null
            ? l10n.auditChange
            : l10n.eventDateChanged(longDate(until)),
      EventType.expired => l10n.eventExpired,
      EventType.withdrawn => l10n.eventWithdrawn,
      EventType.falsePositive => l10n.typeFalsePositive,
      EventType.revoked => l10n.typeRevoked,
      EventType.undone => l10n.eventUndone,
      EventType.countExceeded => l10n.eventCountExceeded,
      EventType.other => l10n.eventOther,
    };
    final String? commitName = event.commit;
    final String sha = shortCommit(commitName ?? '');
    Widget column(String text, double width) => ConstrainedBox(
      constraints: BoxConstraints(minWidth: scaler.scale(width)),
      child: Text(text),
    );
    final Widget commit = Row(
      mainAxisSize: MainAxisSize.min,
      spacing: AppSpacing.sm,
      children: <Widget>[
        Flexible(
          child: Text(
            images
                ? l10n.runAtCommit(sha)
                : compact
                ? sha
                : l10n.commit(sha),
          ),
        ),
        TextButton(
          onPressed: () => _copyCommit(context, commitName!),
          child: Text(l10n.copy),
        ),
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
              if (!compact && commitName != null) commit,
            ],
          ),
          // A phone puts the commit on a line of its own.
          if (compact && commitName != null) commit,
          if (event.type == EventType.solved)
            Padding(
              padding: const EdgeInsets.only(left: AppSpacing.lg),
              child: Text(
                !images
                    ? l10n.noLongerReportedExplanation
                    : event.imageRetired
                    ? l10n.imageRetiredExplanation
                    : l10n.imageNotReportedExplanation,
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
