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

  @override
  String get findings => 'Findings';

  @override
  String get finding => 'Finding';

  @override
  String get scans => 'Scans';

  @override
  String get repository => 'Repository';

  @override
  String get tool => 'Tool';

  @override
  String get severity => 'Severity';

  @override
  String get state => 'State';

  @override
  String get ruleFile => 'Rule / File';

  @override
  String get rule => 'Rule';

  @override
  String get filterAll => 'All';

  @override
  String get openAndReopened => 'Open and reopened';

  @override
  String get clearFilters => 'Clear';

  @override
  String get filters => 'Filters';

  @override
  String filtersCount(int count) {
    return 'Filters ($count)';
  }

  @override
  String selectedFilter(String name, String value) {
    return '$name: $value';
  }

  @override
  String get severityCritical => 'Critical';

  @override
  String get severityHigh => 'High';

  @override
  String get severityMedium => 'Medium';

  @override
  String get severityLow => 'Low';

  @override
  String get severityNone => 'No severity';

  @override
  String get findingOpen => 'Open';

  @override
  String get findingReopened => 'Reopened';

  @override
  String get noLongerReported => 'No longer reported';

  @override
  String get overdue => 'Overdue';

  @override
  String days(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count days',
      one: '1 day',
    );
    return '$_temp0';
  }

  @override
  String daysOpen(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count days open',
      one: '1 day open',
    );
    return '$_temp0';
  }

  @override
  String findingsCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count findings',
      one: '1 finding',
    );
    return '$_temp0';
  }

  @override
  String get noOpenFindingsHint =>
      'No open findings. Change the State filter to see earlier ones.';

  @override
  String get scansMissing => 'Some scans are missing. See Repositories.';

  @override
  String get noMatches => 'No findings match. Clear the filters.';

  @override
  String get noScanMatches => 'No scans match. Clear the filters.';

  @override
  String get noLongerReportedExplanation =>
      'The tool stopped reporting it. It may have been corrected, or excluded in the repository.';

  @override
  String get findingNotFound => 'This finding does not exist';

  @override
  String get goToFindings => 'Go to findings';

  @override
  String get viewControl => 'View control';

  @override
  String get viewControlNewTab => 'View control, opens in a new tab';

  @override
  String get history => 'History';

  @override
  String get eventOpened => 'Opened';

  @override
  String get lastSeen => 'Last seen';

  @override
  String get package => 'Package';

  @override
  String get file => 'File';

  @override
  String get resource => 'Resource';

  @override
  String fileLine(String file, int line) {
    return '$file, line $line';
  }

  @override
  String get copy => 'Copy';

  @override
  String get commitCopied => 'Commit copied';

  @override
  String get commitNotCopied => 'Could not copy the commit';

  @override
  String commit(String sha) {
    return 'commit $sha';
  }

  @override
  String get date => 'Date';

  @override
  String get result => 'Result';

  @override
  String get downloadReport => 'Download report';

  @override
  String get preparingReport => 'Preparing report…';

  @override
  String get reportDownloaded => 'Report downloaded';

  @override
  String get deletedAfterYear => 'Deleted after 1 year';

  @override
  String get noReportKept => 'No report kept';

  @override
  String get noScans => 'No reports received yet';
}
