import 'package:material_ui/material_ui.dart';

import '../api/failures.dart';
import '../l10n/app_localizations.dart';
import 'marks.dart';
import 'sample_strip.dart';

/// What makes the data of the accounts less than current.
List<Widget> reportWarnings(AppLocalizations l10n, Accounts data) {
  final FailedReading? failed = data.failedReading;
  final DateTime? reportAt = data.reportAt;
  return <Widget>[
    if (data.old) WarningLine(l10n.reportOld),
    if (failed != null)
      WarningLine(
        <String>[
          switch (failed.source) {
            FailedSource.report => l10n.reportUnused,
            FailedSource.list => l10n.reportListUnread,
          }(formatMoment(failed.at), _reason(l10n, failed.reason)),
          if (reportAt != null) l10n.dataOf(formatMoment(reportAt)),
        ].join(' '),
      ),
  ];
}

String _reason(AppLocalizations l10n, FailedReason reason) => switch (reason) {
  FailedReason.unreadable => l10n.reasonUnreadable,
  FailedReason.notValid => l10n.reasonNotValid,
  FailedReason.tooLarge => l10n.reasonTooLarge,
  FailedReason.unknownVersion => l10n.reasonUnknownVersion,
  FailedReason.noFindings => l10n.reasonNoFindings,
};
