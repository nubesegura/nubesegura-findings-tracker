// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class AppLocalizationsEn extends AppLocalizations {
  AppLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get appTitle => 'Findings tracker';

  @override
  String get repositories => 'Repositories';

  @override
  String get account => 'Account';

  @override
  String get signOut => 'Sign out';

  @override
  String get signIn => 'Sign in';

  @override
  String get sampleData => 'Sample data';

  @override
  String get loading => 'Loading';

  @override
  String get signedOutMessage => 'You are signed out.';

  @override
  String get sessionEndedMessage => 'Your session ended. Sign in to continue.';

  @override
  String get loginFailedMessage => 'Login failed. Try again.';

  @override
  String get noAccessMessage =>
      'Your user has no access to this portal. Contact SecOps.';

  @override
  String get tooManyRequests => 'Too many requests. Try again in a moment.';

  @override
  String get unexpectedError => 'Something went wrong.';

  @override
  String unexpectedErrorReference(String reference) {
    return 'Something went wrong. Reference: $reference';
  }

  @override
  String get tryAgain => 'Try again';

  @override
  String get noRepositories => 'There are no registered repositories';

  @override
  String privateRepository(String id) {
    return 'Private repository $id';
  }

  @override
  String get stateWithFindings => 'With findings';

  @override
  String get stateScanFailed => 'Scan failed';

  @override
  String get stateNotScanned => 'Not scanned';

  @override
  String get stateNoFindings => 'No findings';

  @override
  String get toolFinished => 'Finished';

  @override
  String get never => 'Never';

  @override
  String lastScanAge(int days) {
    return 'Last scan $days days ago';
  }

  @override
  String get noOpenFindings => 'No open findings';

  @override
  String criticalCount(int count) {
    return '$count Critical';
  }

  @override
  String highCount(int count) {
    return '$count High';
  }

  @override
  String mediumCount(int count) {
    return '$count Medium';
  }

  @override
  String lowCount(int count) {
    return '$count Low';
  }

  @override
  String noSeverityCount(int count) {
    return '$count No severity';
  }
}
