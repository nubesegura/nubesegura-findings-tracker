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
  String get repositoriesShort => 'Repos.';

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
  String get refresh => 'Refresh';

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
  String get accounts => 'Accounts';

  @override
  String get accountsShort => 'Accts.';

  @override
  String reportOf(String date) {
    return 'Report of $date';
  }

  @override
  String get seeAllFailures => 'See all failures';

  @override
  String get noReportRead => 'No report read yet';

  @override
  String get reportOld => 'The last report is more than 26 hours old';

  @override
  String reportUnused(String date, String reason) {
    return 'The report of $date could not be used: $reason.';
  }

  @override
  String reportListUnread(String date, String reason) {
    return 'The list of reports could not be read on $date: $reason.';
  }

  @override
  String dataOf(String date) {
    return 'The data is of $date.';
  }

  @override
  String get reasonUnreadable => 'it could not be read';

  @override
  String get reasonNotValid => 'its content is not valid';

  @override
  String get reasonTooLarge => 'it is too large';

  @override
  String get reasonUnknownVersion => 'its version is not known';

  @override
  String get reasonNoFindings => 'it has no findings';

  @override
  String idEnding(String digits) {
    return 'ID ending $digits';
  }

  @override
  String accountWithId(String name, String digits) {
    return '$name (ID ending $digits)';
  }

  @override
  String notScannedSeen(String date) {
    return 'Not scanned. Last seen $date';
  }

  @override
  String suppressedCount(int count) {
    return '$count suppressed';
  }

  @override
  String controlsNotEvaluated(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count controls not evaluated',
      one: '1 control not evaluated',
    );
    return '$_temp0';
  }

  @override
  String informationalCount(int count) {
    return '$count Informational';
  }

  @override
  String get severityInformational => 'Informational';

  @override
  String get failures => 'Failures';

  @override
  String get failure => 'Failure';

  @override
  String get controlResource => 'Control / Resource';

  @override
  String get region => 'Region';

  @override
  String get suppressed => 'Suppressed in Security Hub';

  @override
  String get solved => 'Solved';

  @override
  String get notEvaluated => 'Not evaluated';

  @override
  String notEvaluatedSince(String date) {
    return 'Not evaluated since $date';
  }

  @override
  String notEvaluatedExplanation(String date) {
    return 'Not evaluated since $date. It stays open until a report proves that it was corrected.';
  }

  @override
  String get suppressedExplanation =>
      'Suppressed in Security Hub. Its deadline is paused.';

  @override
  String get noOpenFailures =>
      'No open failures. Change the State filter to see earlier ones.';

  @override
  String get noFailureMatches => 'No failures match. Clear the filters.';

  @override
  String failuresCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count failures',
      one: '1 failure',
    );
    return '$_temp0';
  }

  @override
  String get failureNotFound => 'This failure does not exist';

  @override
  String get goToFailures => 'Go to failures';

  @override
  String daysLeft(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count days left',
      one: '1 day left',
    );
    return '$_temp0';
  }

  @override
  String get noRepository => 'No repository';

  @override
  String get firstSeenSecurityHub => 'First seen by Security Hub';

  @override
  String get viewGuide => 'View AWS guide';

  @override
  String get viewGuideNewTab => 'View AWS guide, opens in a new tab';

  @override
  String get copyResource => 'Copy the resource';

  @override
  String get resourceCopied => 'Resource copied';

  @override
  String get resourceNotCopied => 'Could not copy the resource';

  @override
  String get eventNoLongerSuppressed =>
      'No longer suppressed in Security Hub. Its deadline continues.';

  @override
  String get eventNotEvaluated => 'Not evaluated in this report';

  @override
  String get eventEvaluatedAgain => 'Evaluated again. It still fails.';

  @override
  String get causeComplies => 'The control complies';

  @override
  String get causeNotReported => 'The resource is no longer reported';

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

  @override
  String get exceptions => 'Exceptions';

  @override
  String get exception => 'Exception';

  @override
  String get newException => 'New exception';

  @override
  String get markFromScan => 'Mark from a scan';

  @override
  String get search => 'Search';

  @override
  String get type => 'Type';

  @override
  String get control => 'Control';

  @override
  String get typeCheckov => 'Checkov';

  @override
  String get typeSoftware => 'Software';

  @override
  String get typeFalsePositive => 'False positive';

  @override
  String get typeRevoked => 'Revoked';

  @override
  String get stateInForce => 'In force';

  @override
  String get stateExpired => 'Expired';

  @override
  String get stateWithdrawn => 'Withdrawn';

  @override
  String get filterAccepted => 'Accepted';

  @override
  String get stateUndone => 'Undone';

  @override
  String get stateNotValid => 'Not valid';

  @override
  String get noExceptions => 'No exceptions in force';

  @override
  String get noExceptionMatches => 'No exceptions match. Clear the filters.';

  @override
  String get noExceptionsInState => 'No exceptions to show';

  @override
  String get hooksUnavailable =>
      'Exceptions of hooks are not available now. The list is incomplete.';

  @override
  String untilDate(String date) {
    return 'Until $date';
  }

  @override
  String expiresSoon(int count, String date) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count days left',
      one: '1 day left',
      zero: 'Last day today',
    );
    return '$_temp0 ($date)';
  }

  @override
  String expiredOn(String date) {
    return 'Expired $date';
  }

  @override
  String get noEndDate => 'No end date';

  @override
  String acceptedUntil(String date) {
    return 'Accepted until $date';
  }

  @override
  String get accept => 'Accept for a time';

  @override
  String get falsePositive => 'False positive';

  @override
  String get revoked => 'Revoked';

  @override
  String get seeException => 'See exception';

  @override
  String get seeMark => 'See mark';

  @override
  String get change => 'Change';

  @override
  String get withdraw => 'Withdraw';

  @override
  String get undo => 'Undo';

  @override
  String get registerAgain => 'Register again';

  @override
  String get lastDay => 'Last day';

  @override
  String get reason => 'Reason';

  @override
  String get vulnerability => 'Vulnerability';

  @override
  String get identifiers => 'Identifiers';

  @override
  String get branch => 'Branch';

  @override
  String get allResources => 'All resources';

  @override
  String get commitName => 'Commit';

  @override
  String get line => 'Line';

  @override
  String get results => 'Results at this place';

  @override
  String get createdBy => 'Registered by';

  @override
  String get updatedBy => 'Changed by';

  @override
  String get pipelineNotUsing => 'Its pipeline does not use this exception yet';

  @override
  String get coveredFindings => 'Findings it covers';

  @override
  String get noMatchingFinding => 'No matching finding';

  @override
  String get hooksNoFindings => 'Hooks do not send findings here';

  @override
  String moreFindings(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count more findings',
      one: '1 more finding',
    );
    return '$_temp0';
  }

  @override
  String get audit => 'Audit';

  @override
  String get auditRegister => 'Registered';

  @override
  String get auditChange => 'Changed';

  @override
  String get auditWithdraw => 'Withdrawn';

  @override
  String get auditMark => 'Marked';

  @override
  String get auditUndo => 'Undone';

  @override
  String get auditDone => 'Done';

  @override
  String get auditRefused => 'Refused';

  @override
  String get auditNotConfirmed => 'Not confirmed';

  @override
  String get noAudit => 'No audit records';

  @override
  String get exceptionNotFound => 'This exception does not exist';

  @override
  String get goToExceptions => 'Go to exceptions';

  @override
  String get viewException => 'View exception';

  @override
  String get cancel => 'Cancel';

  @override
  String get backToEdit => 'Back to edit';

  @override
  String get choose => 'Choose';

  @override
  String fieldProblem(String field, String problem) {
    return '$field: $problem';
  }

  @override
  String get checking => 'Checking...';

  @override
  String get registering => 'Registering...';

  @override
  String get saving => 'Saving...';

  @override
  String get marking => 'Marking...';

  @override
  String get checkRegistration => 'Check before you register';

  @override
  String get checkChange => 'Check the change';

  @override
  String get writeNotFound =>
      'Not found. Reload and try again. Nothing changed.';

  @override
  String dateUtc(String date) {
    return '$date (UTC)';
  }

  @override
  String get everyBranch => 'It applies to every branch.';

  @override
  String get everyResource => 'It applies to every resource of this rule.';

  @override
  String get branchHelp => 'A branch name, or * for every branch.';

  @override
  String get resourceOptional => 'Resource (optional)';

  @override
  String get dateFormat => 'YYYY-MM-DD';

  @override
  String get openCalendar => 'Open the calendar';

  @override
  String get quickWeek => '1 week';

  @override
  String get quickMonth => '1 month';

  @override
  String get quickThreeMonths => '3 months';

  @override
  String quickMaximum(int days) {
    return 'Maximum ($days days)';
  }

  @override
  String lastDateAllowed(String date, int days) {
    return 'At most $date, in $days days (UTC).';
  }

  @override
  String get reasonHelp => 'Do not write secrets or personal data.';

  @override
  String reasonCount(int count, int max) {
    return '$count/$max';
  }

  @override
  String get reviewException => 'Review exception';

  @override
  String get registerException => 'Register exception';

  @override
  String identifiersAdded(String names) {
    return 'Added from the findings: $names';
  }

  @override
  String findingsCovered(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: 'It covers $count findings now',
      one: 'It covers 1 finding now',
    );
    return '$_temp0';
  }

  @override
  String get noFindingMatches => 'No finding matches: check the values';

  @override
  String get registered =>
      'Registered. The pipelines use it from their next scan.';

  @override
  String duplicate(String date) {
    return 'An equal exception is in force until $date. Change it instead.';
  }

  @override
  String get duplicateMark => 'An equal one is in force. Change it instead.';

  @override
  String get openIt => 'Open it';

  @override
  String get nothingChanged => 'Nothing changed. Try again.';

  @override
  String nothingChangedReference(String reference) {
    return 'Nothing changed. Try again. Reference: $reference';
  }

  @override
  String get notConfirmed =>
      'Not confirmed. It may have been saved: check before you try again.';

  @override
  String notConfirmedReference(String reference) {
    return 'Not confirmed. It may have been saved: check before you try again. Reference: $reference';
  }

  @override
  String get emailNotSent => 'The email was not sent.';

  @override
  String get discardTitle => 'Discard what you wrote?';

  @override
  String get discardMessage => 'It is not saved anywhere.';

  @override
  String get discard => 'Discard';

  @override
  String get keepEditing => 'Keep editing';

  @override
  String get changeException => 'Change exception';

  @override
  String get reviewChange => 'Review change';

  @override
  String get saveChange => 'Save change';

  @override
  String before(String value) {
    return 'Before: $value';
  }

  @override
  String after(String value) {
    return 'After: $value';
  }

  @override
  String get noDifference => 'Change the date or the reason.';

  @override
  String get changeSaved => 'Change saved.';

  @override
  String get changedByAnother =>
      'This exception changed. These are its present values.';

  @override
  String get withdrawTitle => 'Withdraw this exception?';

  @override
  String get withdrawMessage => 'Its findings may be open again.';

  @override
  String get keepIt => 'Keep it';

  @override
  String get withdrawException => 'Withdraw exception';

  @override
  String get withdrawn => 'Withdrawn. Its findings may be open again.';

  @override
  String get undoTitle => 'Undo this mark?';

  @override
  String get undoMark => 'Undo mark';

  @override
  String get undone => 'Undone. Its findings may be open again.';

  @override
  String get markTitle => 'Mark a finding';

  @override
  String get mark => 'Mark';

  @override
  String get pasteJson => 'Finding printed by the scan (JSON)';

  @override
  String get notAFinding => 'This is not a finding printed by the scan';

  @override
  String get secretWarning =>
      'A real secret must be revoked, never marked as a false positive.';

  @override
  String get notReal => 'It is not real';

  @override
  String get confirmNotReal => 'Confirm that it is not real.';

  @override
  String get revokedNote =>
      'The portal cannot check that the secret was revoked.';

  @override
  String get revokedOnlySecrets =>
      'Only a secret found by gitleaks can be marked as revoked.';

  @override
  String marksResults(int count) {
    return 'It marks the $count results at this place.';
  }

  @override
  String get markNoEnd => 'It has no end date. It can be undone.';

  @override
  String get markedFalsePositive => 'Marked as a false positive.';

  @override
  String get markedRevoked => 'Marked as revoked.';

  @override
  String get alreadyCovered => 'This finding is already covered.';

  @override
  String get errorRequired => 'Write a value.';

  @override
  String get errorChoose => 'Choose one.';

  @override
  String get errorFormat => 'This value is not valid.';

  @override
  String get errorWildcard => 'Wildcards are not allowed.';

  @override
  String get errorNotInCatalog => 'This value is not registered.';

  @override
  String get errorDate => 'Write a date as YYYY-MM-DD.';

  @override
  String get errorDatePast => 'Choose today or a later day.';

  @override
  String errorDateLast(int days) {
    return 'Choose at most $days days from today.';
  }

  @override
  String errorReason(int min, int max) {
    return 'Write $min to $max characters.';
  }

  @override
  String get errorReasonLine => 'Write it in one line.';

  @override
  String get errorReasonHidden => 'Remove hidden or control characters.';

  @override
  String get errorReasonEmoji => 'Remove combined emoji.';

  @override
  String get errorTooMany =>
      'It has changed too many times. Withdraw it and register another.';

  @override
  String eventDateChanged(String date) {
    return 'Date changed, until $date';
  }

  @override
  String get eventExpired => 'Open again (expired)';

  @override
  String get eventWithdrawn => 'Open again (withdrawn)';

  @override
  String get eventUndone => 'Undone';

  @override
  String get eventCountExceeded => 'Open again: more results than marked';

  @override
  String get eventOther => 'Other change';

  @override
  String get stateNoOpenFindings => 'No open findings';

  @override
  String acceptedCount(int count) {
    return '$count accepted';
  }

  @override
  String falsePositiveCount(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count false positives',
      one: '1 false positive',
    );
    return '$_temp0';
  }

  @override
  String revokedCount(int count) {
    return '$count revoked';
  }

  @override
  String get typeHook => 'Hook';

  @override
  String get awsAccount => 'AWS account';

  @override
  String get accountHelp => '12 digits';

  @override
  String get addAccount => 'Add';

  @override
  String removeAccount(String id) {
    return 'Remove account $id';
  }

  @override
  String get regions => 'Regions';

  @override
  String combinations(int accounts, int regions, int total, int max) {
    String _temp0 = intl.Intl.pluralLogic(
      accounts,
      locale: localeName,
      other: '$accounts accounts',
      one: '1 account',
    );
    String _temp1 = intl.Intl.pluralLogic(
      regions,
      locale: localeName,
      other: '$regions Regions',
      one: '1 Region',
    );
    String _temp2 = intl.Intl.pluralLogic(
      total,
      locale: localeName,
      other: '$total exceptions',
      one: '1 exception',
    );
    return '$_temp0 x $_temp1 = $_temp2 (max $max)';
  }

  @override
  String get stackName => 'Stack name';

  @override
  String get stackHelp => 'For a nested stack, leave out the random ending.';

  @override
  String get logicalId => 'Logical ID';

  @override
  String get logicalIdHelp =>
      'The name of the resource in the template. No wildcards.';

  @override
  String get wholeStack => 'Whole stack';

  @override
  String stackEndingRemoved(String name) {
    return 'The random ending was removed: $name';
  }

  @override
  String get looksNested =>
      'This name ends like the name of a nested stack. The hooks look for a nested stack without that ending, so this exception may have no effect. If it is a nested stack, write its name without the ending.';

  @override
  String get savedLooksNested =>
      'It was saved, but the name ends like the name of a nested stack. It may have no effect. Check the name of the stack.';

  @override
  String get hookByCommand =>
      'Exceptions of hooks are managed with the command for now.';

  @override
  String get hookIgnored => 'The hooks do not use it.';

  @override
  String get lineIgnoredDuplicate =>
      'A record that the hooks do not use has the same values. Withdraw it first.';

  @override
  String get lineNotConfirmed =>
      'Not confirmed. It may have been saved. It is safe to try again.';

  @override
  String lineNotConfirmedReference(String reference) {
    return 'Not confirmed. It may have been saved. It is safe to try again. Reference: $reference';
  }

  @override
  String get sendingStopped => 'The sending stopped after an error.';

  @override
  String get chooseControlFirst => 'Choose a control first.';

  @override
  String get leaveUnsentTitle => 'Leave without them?';

  @override
  String leaveUnsentMessage(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count requests are not registered or not confirmed.',
      one: '1 request is not registered or not confirmed.',
    );
    return '$_temp0';
  }

  @override
  String get leave => 'Leave';

  @override
  String get stay => 'Stay';

  @override
  String get hookWithdrawDeletes =>
      'The record is deleted. Its audit stays here.';

  @override
  String get wasRemoved => 'It was removed.';

  @override
  String get hookApplies =>
      'It applies as soon as it is registered. No second person approves it.';

  @override
  String hooksToRegister(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count exceptions will be registered',
      one: '1 exception will be registered',
    );
    return '$_temp0';
  }

  @override
  String registerCount(int count) {
    return 'Register $count exceptions';
  }

  @override
  String registeringCount(int number, int total) {
    return 'Registering $number of $total...';
  }

  @override
  String registeredCount(int done, int total) {
    return '$done of $total registered';
  }

  @override
  String get someNotConfirmed =>
      'Some are not confirmed. You can try again: the portal never registers the same one twice.';

  @override
  String get lineRegistered => 'Registered';

  @override
  String get lineNotRegistered => 'Not registered';

  @override
  String get lineNotSent => 'Not sent';

  @override
  String get lineRefused => 'The portal could not register it.';

  @override
  String lineRefusedReference(String reference) {
    return 'The portal could not register it. Reference: $reference';
  }

  @override
  String lineMayBeThis(String date) {
    return 'An equal exception is in force until $date. It may be the one you sent.';
  }

  @override
  String get lineMayBeThisNoDate =>
      'An equal exception is in force. It may be the one you sent.';

  @override
  String tryAgainCount(int count) {
    return 'Try again ($count)';
  }

  @override
  String get hooksNotNow => 'Exceptions of hooks are not available now.';

  @override
  String entriesUnread(int count) {
    String _temp0 = intl.Intl.pluralLogic(
      count,
      locale: localeName,
      other: '$count exceptions cannot be shown. The list is incomplete.',
      one: '1 exception cannot be shown. The list is incomplete.',
    );
    return '$_temp0';
  }

  @override
  String get hookWithdrawWarning =>
      'The next deployment of this stack can be blocked.';

  @override
  String get hookWithdrawn =>
      'Withdrawn. The next deployment of this stack can be blocked.';

  @override
  String get hookNotValid =>
      'The hooks do not use it. You can only withdraw it.';

  @override
  String get noReason => 'No reason';

  @override
  String get recordKey => 'Record key';

  @override
  String get errorAccountRequired => 'Add at least one account.';

  @override
  String get errorAccount => 'Write the 12 digits of the account.';

  @override
  String get errorAccountListed => 'This account is already in the list.';

  @override
  String get errorRegion => 'Choose at least one Region.';

  @override
  String errorCombinations(int max) {
    return 'At most $max exceptions at once. Remove an account or a Region.';
  }

  @override
  String get errorStack =>
      'Use letters, numbers and hyphens, and start with a letter.';

  @override
  String get errorLogicalId => 'Use only letters and numbers.';

  @override
  String get ecrNoImage => 'no image found';

  @override
  String get ecrTimeout => 'the scan did not finish in time';

  @override
  String get ecrScanFailed => 'ECR could not scan this image';

  @override
  String get ecrImageNotSupported => 'ECR does not support this image';

  @override
  String get ecrOldResult => 'the last result is more than 48 hours old';

  @override
  String get ecrIncompleteResult => 'the result is not complete';

  @override
  String get ecrTooLarge => 'there are too many findings or images';

  @override
  String get ecrRegistryUnreadable => 'the registry could not be read';

  @override
  String get imageCoverage =>
      'This scan covers only operating system packages. It does not check the libraries of the application.';

  @override
  String get packageNotGiven => 'Package not given';

  @override
  String get image => 'Image';

  @override
  String get fixedVersion => 'Fixed version';

  @override
  String get architectures => 'Architectures';

  @override
  String get notGivenByScan => 'Not given by this scan';

  @override
  String get imageCommit => 'Image commit';

  @override
  String get digest => 'Digest';

  @override
  String get scannedByEcr => 'Scanned by ECR';

  @override
  String get viewCve => 'View CVE';

  @override
  String get viewCveNewTab => 'View CVE, opens in a new tab';

  @override
  String get noImageExceptions => 'Exceptions are not available for images';

  @override
  String get imageNotReportedExplanation =>
      'The scan of the current image does not have it. It may have been corrected, or its source may have withdrawn it.';

  @override
  String get imageRetired => 'Image no longer published';

  @override
  String get imageRetiredExplanation =>
      'The portal does not know if it is still running somewhere.';

  @override
  String scanFailedReason(String reason) {
    return 'Scan failed: $reason';
  }

  @override
  String oldImageScan(String date) {
    return 'Last successful scan: $date. It is more than 48 hours old.';
  }

  @override
  String runAtCommit(String sha) {
    return 'run at commit $sha';
  }
}
