import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:intl/intl.dart' as intl;

import 'app_localizations_en.dart';

// ignore_for_file: type=lint

/// Callers can lookup localized strings with an instance of AppLocalizations
/// returned by `AppLocalizations.of(context)`.
///
/// Applications need to include `AppLocalizations.delegate()` in their app's
/// `localizationDelegates` list, and the locales they support in the app's
/// `supportedLocales` list. For example:
///
/// ```dart
/// import 'l10n/app_localizations.dart';
///
/// return MaterialApp(
///   localizationsDelegates: AppLocalizations.localizationsDelegates,
///   supportedLocales: AppLocalizations.supportedLocales,
///   home: MyApplicationHome(),
/// );
/// ```
///
/// ## Update pubspec.yaml
///
/// Please make sure to update your pubspec.yaml to include the following
/// packages:
///
/// ```yaml
/// dependencies:
///   # Internationalization support.
///   flutter_localizations:
///     sdk: flutter
///   intl: any # Use the pinned version from flutter_localizations
///
///   # Rest of dependencies
/// ```
///
/// ## iOS Applications
///
/// iOS applications define key application metadata, including supported
/// locales, in an Info.plist file that is built into the application bundle.
/// To configure the locales supported by your app, you’ll need to edit this
/// file.
///
/// First, open your project’s ios/Runner.xcworkspace Xcode workspace file.
/// Then, in the Project Navigator, open the Info.plist file under the Runner
/// project’s Runner folder.
///
/// Next, select the Information Property List item, select Add Item from the
/// Editor menu, then select Localizations from the pop-up menu.
///
/// Select and expand the newly-created Localizations item then, for each
/// locale your application supports, add a new item and select the locale
/// you wish to add from the pop-up menu in the Value field. This list should
/// be consistent with the languages listed in the AppLocalizations.supportedLocales
/// property.
abstract class AppLocalizations {
  AppLocalizations(String locale)
    : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static AppLocalizations of(BuildContext context) {
    return Localizations.of<AppLocalizations>(context, AppLocalizations)!;
  }

  static const LocalizationsDelegate<AppLocalizations> delegate =
      _AppLocalizationsDelegate();

  /// A list of this localizations delegate along with the default localizations
  /// delegates.
  ///
  /// Returns a list of localizations delegates containing this delegate along with
  /// GlobalMaterialLocalizations.delegate, GlobalCupertinoLocalizations.delegate,
  /// and GlobalWidgetsLocalizations.delegate.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates =
      <LocalizationsDelegate<dynamic>>[
        delegate,
        GlobalMaterialLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
      ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[Locale('en')];

  /// No description provided for @appTitle.
  ///
  /// In en, this message translates to:
  /// **'Findings tracker'**
  String get appTitle;

  /// No description provided for @repositories.
  ///
  /// In en, this message translates to:
  /// **'Repositories'**
  String get repositories;

  /// No description provided for @repositoriesShort.
  ///
  /// In en, this message translates to:
  /// **'Repos.'**
  String get repositoriesShort;

  /// No description provided for @account.
  ///
  /// In en, this message translates to:
  /// **'Account'**
  String get account;

  /// No description provided for @signOut.
  ///
  /// In en, this message translates to:
  /// **'Sign out'**
  String get signOut;

  /// No description provided for @signIn.
  ///
  /// In en, this message translates to:
  /// **'Sign in'**
  String get signIn;

  /// No description provided for @sampleData.
  ///
  /// In en, this message translates to:
  /// **'Sample data'**
  String get sampleData;

  /// No description provided for @loading.
  ///
  /// In en, this message translates to:
  /// **'Loading'**
  String get loading;

  /// No description provided for @signedOutMessage.
  ///
  /// In en, this message translates to:
  /// **'You are signed out.'**
  String get signedOutMessage;

  /// No description provided for @sessionEndedMessage.
  ///
  /// In en, this message translates to:
  /// **'Your session ended. Sign in to continue.'**
  String get sessionEndedMessage;

  /// No description provided for @loginFailedMessage.
  ///
  /// In en, this message translates to:
  /// **'Login failed. Try again.'**
  String get loginFailedMessage;

  /// No description provided for @noAccessMessage.
  ///
  /// In en, this message translates to:
  /// **'Your user has no access to this portal. Contact SecOps.'**
  String get noAccessMessage;

  /// No description provided for @tooManyRequests.
  ///
  /// In en, this message translates to:
  /// **'Too many requests. Try again in a moment.'**
  String get tooManyRequests;

  /// No description provided for @unexpectedError.
  ///
  /// In en, this message translates to:
  /// **'Something went wrong.'**
  String get unexpectedError;

  /// No description provided for @unexpectedErrorReference.
  ///
  /// In en, this message translates to:
  /// **'Something went wrong. Reference: {reference}'**
  String unexpectedErrorReference(String reference);

  /// No description provided for @tryAgain.
  ///
  /// In en, this message translates to:
  /// **'Try again'**
  String get tryAgain;

  /// No description provided for @refresh.
  ///
  /// In en, this message translates to:
  /// **'Refresh'**
  String get refresh;

  /// No description provided for @noRepositories.
  ///
  /// In en, this message translates to:
  /// **'There are no registered repositories'**
  String get noRepositories;

  /// No description provided for @privateRepository.
  ///
  /// In en, this message translates to:
  /// **'Private repository {id}'**
  String privateRepository(String id);

  /// No description provided for @stateWithFindings.
  ///
  /// In en, this message translates to:
  /// **'With findings'**
  String get stateWithFindings;

  /// No description provided for @stateScanFailed.
  ///
  /// In en, this message translates to:
  /// **'Scan failed'**
  String get stateScanFailed;

  /// No description provided for @stateNotScanned.
  ///
  /// In en, this message translates to:
  /// **'Not scanned'**
  String get stateNotScanned;

  /// No description provided for @stateNoFindings.
  ///
  /// In en, this message translates to:
  /// **'No findings'**
  String get stateNoFindings;

  /// No description provided for @toolFinished.
  ///
  /// In en, this message translates to:
  /// **'Finished'**
  String get toolFinished;

  /// No description provided for @never.
  ///
  /// In en, this message translates to:
  /// **'Never'**
  String get never;

  /// No description provided for @lastScanAge.
  ///
  /// In en, this message translates to:
  /// **'Last scan {days} days ago'**
  String lastScanAge(int days);

  /// No description provided for @noOpenFindings.
  ///
  /// In en, this message translates to:
  /// **'No open findings'**
  String get noOpenFindings;

  /// No description provided for @criticalCount.
  ///
  /// In en, this message translates to:
  /// **'{count} Critical'**
  String criticalCount(int count);

  /// No description provided for @highCount.
  ///
  /// In en, this message translates to:
  /// **'{count} High'**
  String highCount(int count);

  /// No description provided for @mediumCount.
  ///
  /// In en, this message translates to:
  /// **'{count} Medium'**
  String mediumCount(int count);

  /// No description provided for @lowCount.
  ///
  /// In en, this message translates to:
  /// **'{count} Low'**
  String lowCount(int count);

  /// No description provided for @noSeverityCount.
  ///
  /// In en, this message translates to:
  /// **'{count} No severity'**
  String noSeverityCount(int count);

  /// No description provided for @accounts.
  ///
  /// In en, this message translates to:
  /// **'Accounts'**
  String get accounts;

  /// No description provided for @accountsShort.
  ///
  /// In en, this message translates to:
  /// **'Accts.'**
  String get accountsShort;

  /// No description provided for @reportOf.
  ///
  /// In en, this message translates to:
  /// **'Report of {date}'**
  String reportOf(String date);

  /// No description provided for @seeAllFailures.
  ///
  /// In en, this message translates to:
  /// **'See all failures'**
  String get seeAllFailures;

  /// No description provided for @noReportRead.
  ///
  /// In en, this message translates to:
  /// **'No report read yet'**
  String get noReportRead;

  /// No description provided for @reportOld.
  ///
  /// In en, this message translates to:
  /// **'The last report is more than 26 hours old'**
  String get reportOld;

  /// No description provided for @reportUnused.
  ///
  /// In en, this message translates to:
  /// **'The report of {date} could not be used: {reason}.'**
  String reportUnused(String date, String reason);

  /// No description provided for @reportListUnread.
  ///
  /// In en, this message translates to:
  /// **'The list of reports could not be read on {date}: {reason}.'**
  String reportListUnread(String date, String reason);

  /// No description provided for @dataOf.
  ///
  /// In en, this message translates to:
  /// **'The data is of {date}.'**
  String dataOf(String date);

  /// No description provided for @reasonUnreadable.
  ///
  /// In en, this message translates to:
  /// **'it could not be read'**
  String get reasonUnreadable;

  /// No description provided for @reasonNotValid.
  ///
  /// In en, this message translates to:
  /// **'its content is not valid'**
  String get reasonNotValid;

  /// No description provided for @reasonTooLarge.
  ///
  /// In en, this message translates to:
  /// **'it is too large'**
  String get reasonTooLarge;

  /// No description provided for @reasonUnknownVersion.
  ///
  /// In en, this message translates to:
  /// **'its version is not known'**
  String get reasonUnknownVersion;

  /// No description provided for @reasonNoFindings.
  ///
  /// In en, this message translates to:
  /// **'it has no findings'**
  String get reasonNoFindings;

  /// No description provided for @idEnding.
  ///
  /// In en, this message translates to:
  /// **'ID ending {digits}'**
  String idEnding(String digits);

  /// No description provided for @accountWithId.
  ///
  /// In en, this message translates to:
  /// **'{name} (ID ending {digits})'**
  String accountWithId(String name, String digits);

  /// No description provided for @notScannedSeen.
  ///
  /// In en, this message translates to:
  /// **'Not scanned. Last seen {date}'**
  String notScannedSeen(String date);

  /// No description provided for @suppressedCount.
  ///
  /// In en, this message translates to:
  /// **'{count} suppressed'**
  String suppressedCount(int count);

  /// No description provided for @controlsNotEvaluated.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 control not evaluated} other{{count} controls not evaluated}}'**
  String controlsNotEvaluated(int count);

  /// No description provided for @informationalCount.
  ///
  /// In en, this message translates to:
  /// **'{count} Informational'**
  String informationalCount(int count);

  /// No description provided for @severityInformational.
  ///
  /// In en, this message translates to:
  /// **'Informational'**
  String get severityInformational;

  /// No description provided for @failures.
  ///
  /// In en, this message translates to:
  /// **'Failures'**
  String get failures;

  /// No description provided for @failure.
  ///
  /// In en, this message translates to:
  /// **'Failure'**
  String get failure;

  /// No description provided for @controlResource.
  ///
  /// In en, this message translates to:
  /// **'Control / Resource'**
  String get controlResource;

  /// No description provided for @region.
  ///
  /// In en, this message translates to:
  /// **'Region'**
  String get region;

  /// No description provided for @suppressed.
  ///
  /// In en, this message translates to:
  /// **'Suppressed in Security Hub'**
  String get suppressed;

  /// No description provided for @solved.
  ///
  /// In en, this message translates to:
  /// **'Solved'**
  String get solved;

  /// No description provided for @notEvaluated.
  ///
  /// In en, this message translates to:
  /// **'Not evaluated'**
  String get notEvaluated;

  /// No description provided for @notEvaluatedSince.
  ///
  /// In en, this message translates to:
  /// **'Not evaluated since {date}'**
  String notEvaluatedSince(String date);

  /// No description provided for @notEvaluatedExplanation.
  ///
  /// In en, this message translates to:
  /// **'Not evaluated since {date}. It stays open until a report proves that it was corrected.'**
  String notEvaluatedExplanation(String date);

  /// No description provided for @suppressedExplanation.
  ///
  /// In en, this message translates to:
  /// **'Suppressed in Security Hub. Its deadline is paused.'**
  String get suppressedExplanation;

  /// No description provided for @noOpenFailures.
  ///
  /// In en, this message translates to:
  /// **'No open failures. Change the State filter to see earlier ones.'**
  String get noOpenFailures;

  /// No description provided for @noFailureMatches.
  ///
  /// In en, this message translates to:
  /// **'No failures match. Clear the filters.'**
  String get noFailureMatches;

  /// No description provided for @failuresCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 failure} other{{count} failures}}'**
  String failuresCount(int count);

  /// No description provided for @failureNotFound.
  ///
  /// In en, this message translates to:
  /// **'This failure does not exist'**
  String get failureNotFound;

  /// No description provided for @goToFailures.
  ///
  /// In en, this message translates to:
  /// **'Go to failures'**
  String get goToFailures;

  /// No description provided for @daysLeft.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 day left} other{{count} days left}}'**
  String daysLeft(int count);

  /// No description provided for @noRepository.
  ///
  /// In en, this message translates to:
  /// **'No repository'**
  String get noRepository;

  /// No description provided for @firstSeenSecurityHub.
  ///
  /// In en, this message translates to:
  /// **'First seen by Security Hub'**
  String get firstSeenSecurityHub;

  /// No description provided for @viewGuide.
  ///
  /// In en, this message translates to:
  /// **'View AWS guide'**
  String get viewGuide;

  /// No description provided for @viewGuideNewTab.
  ///
  /// In en, this message translates to:
  /// **'View AWS guide, opens in a new tab'**
  String get viewGuideNewTab;

  /// No description provided for @copyResource.
  ///
  /// In en, this message translates to:
  /// **'Copy the resource'**
  String get copyResource;

  /// No description provided for @resourceCopied.
  ///
  /// In en, this message translates to:
  /// **'Resource copied'**
  String get resourceCopied;

  /// No description provided for @resourceNotCopied.
  ///
  /// In en, this message translates to:
  /// **'Could not copy the resource'**
  String get resourceNotCopied;

  /// No description provided for @eventNoLongerSuppressed.
  ///
  /// In en, this message translates to:
  /// **'No longer suppressed in Security Hub. Its deadline continues.'**
  String get eventNoLongerSuppressed;

  /// No description provided for @eventNotEvaluated.
  ///
  /// In en, this message translates to:
  /// **'Not evaluated in this report'**
  String get eventNotEvaluated;

  /// No description provided for @eventEvaluatedAgain.
  ///
  /// In en, this message translates to:
  /// **'Evaluated again. It still fails.'**
  String get eventEvaluatedAgain;

  /// No description provided for @causeComplies.
  ///
  /// In en, this message translates to:
  /// **'The control complies'**
  String get causeComplies;

  /// No description provided for @causeNotReported.
  ///
  /// In en, this message translates to:
  /// **'The resource is no longer reported'**
  String get causeNotReported;

  /// No description provided for @findings.
  ///
  /// In en, this message translates to:
  /// **'Findings'**
  String get findings;

  /// No description provided for @finding.
  ///
  /// In en, this message translates to:
  /// **'Finding'**
  String get finding;

  /// No description provided for @scans.
  ///
  /// In en, this message translates to:
  /// **'Scans'**
  String get scans;

  /// No description provided for @repository.
  ///
  /// In en, this message translates to:
  /// **'Repository'**
  String get repository;

  /// No description provided for @tool.
  ///
  /// In en, this message translates to:
  /// **'Tool'**
  String get tool;

  /// No description provided for @severity.
  ///
  /// In en, this message translates to:
  /// **'Severity'**
  String get severity;

  /// No description provided for @state.
  ///
  /// In en, this message translates to:
  /// **'State'**
  String get state;

  /// No description provided for @ruleFile.
  ///
  /// In en, this message translates to:
  /// **'Rule / File'**
  String get ruleFile;

  /// No description provided for @rule.
  ///
  /// In en, this message translates to:
  /// **'Rule'**
  String get rule;

  /// No description provided for @filterAll.
  ///
  /// In en, this message translates to:
  /// **'All'**
  String get filterAll;

  /// No description provided for @openAndReopened.
  ///
  /// In en, this message translates to:
  /// **'Open and reopened'**
  String get openAndReopened;

  /// No description provided for @clearFilters.
  ///
  /// In en, this message translates to:
  /// **'Clear'**
  String get clearFilters;

  /// No description provided for @filters.
  ///
  /// In en, this message translates to:
  /// **'Filters'**
  String get filters;

  /// No description provided for @filtersCount.
  ///
  /// In en, this message translates to:
  /// **'Filters ({count})'**
  String filtersCount(int count);

  /// No description provided for @selectedFilter.
  ///
  /// In en, this message translates to:
  /// **'{name}: {value}'**
  String selectedFilter(String name, String value);

  /// No description provided for @severityCritical.
  ///
  /// In en, this message translates to:
  /// **'Critical'**
  String get severityCritical;

  /// No description provided for @severityHigh.
  ///
  /// In en, this message translates to:
  /// **'High'**
  String get severityHigh;

  /// No description provided for @severityMedium.
  ///
  /// In en, this message translates to:
  /// **'Medium'**
  String get severityMedium;

  /// No description provided for @severityLow.
  ///
  /// In en, this message translates to:
  /// **'Low'**
  String get severityLow;

  /// No description provided for @severityNone.
  ///
  /// In en, this message translates to:
  /// **'No severity'**
  String get severityNone;

  /// No description provided for @findingOpen.
  ///
  /// In en, this message translates to:
  /// **'Open'**
  String get findingOpen;

  /// No description provided for @findingReopened.
  ///
  /// In en, this message translates to:
  /// **'Reopened'**
  String get findingReopened;

  /// No description provided for @noLongerReported.
  ///
  /// In en, this message translates to:
  /// **'No longer reported'**
  String get noLongerReported;

  /// No description provided for @overdue.
  ///
  /// In en, this message translates to:
  /// **'Overdue'**
  String get overdue;

  /// No description provided for @days.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 day} other{{count} days}}'**
  String days(int count);

  /// No description provided for @daysOpen.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 day open} other{{count} days open}}'**
  String daysOpen(int count);

  /// No description provided for @findingsCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 finding} other{{count} findings}}'**
  String findingsCount(int count);

  /// No description provided for @noOpenFindingsHint.
  ///
  /// In en, this message translates to:
  /// **'No open findings. Change the State filter to see earlier ones.'**
  String get noOpenFindingsHint;

  /// No description provided for @scansMissing.
  ///
  /// In en, this message translates to:
  /// **'Some scans are missing. See Repositories.'**
  String get scansMissing;

  /// No description provided for @noMatches.
  ///
  /// In en, this message translates to:
  /// **'No findings match. Clear the filters.'**
  String get noMatches;

  /// No description provided for @noScanMatches.
  ///
  /// In en, this message translates to:
  /// **'No scans match. Clear the filters.'**
  String get noScanMatches;

  /// No description provided for @noLongerReportedExplanation.
  ///
  /// In en, this message translates to:
  /// **'The tool stopped reporting it. It may have been corrected, or excluded in the repository.'**
  String get noLongerReportedExplanation;

  /// No description provided for @findingNotFound.
  ///
  /// In en, this message translates to:
  /// **'This finding does not exist'**
  String get findingNotFound;

  /// No description provided for @goToFindings.
  ///
  /// In en, this message translates to:
  /// **'Go to findings'**
  String get goToFindings;

  /// No description provided for @viewControl.
  ///
  /// In en, this message translates to:
  /// **'View control'**
  String get viewControl;

  /// No description provided for @viewControlNewTab.
  ///
  /// In en, this message translates to:
  /// **'View control, opens in a new tab'**
  String get viewControlNewTab;

  /// No description provided for @history.
  ///
  /// In en, this message translates to:
  /// **'History'**
  String get history;

  /// No description provided for @eventOpened.
  ///
  /// In en, this message translates to:
  /// **'Opened'**
  String get eventOpened;

  /// No description provided for @lastSeen.
  ///
  /// In en, this message translates to:
  /// **'Last seen'**
  String get lastSeen;

  /// No description provided for @package.
  ///
  /// In en, this message translates to:
  /// **'Package'**
  String get package;

  /// No description provided for @file.
  ///
  /// In en, this message translates to:
  /// **'File'**
  String get file;

  /// No description provided for @resource.
  ///
  /// In en, this message translates to:
  /// **'Resource'**
  String get resource;

  /// No description provided for @fileLine.
  ///
  /// In en, this message translates to:
  /// **'{file}, line {line}'**
  String fileLine(String file, int line);

  /// No description provided for @copy.
  ///
  /// In en, this message translates to:
  /// **'Copy'**
  String get copy;

  /// No description provided for @commitCopied.
  ///
  /// In en, this message translates to:
  /// **'Commit copied'**
  String get commitCopied;

  /// No description provided for @commitNotCopied.
  ///
  /// In en, this message translates to:
  /// **'Could not copy the commit'**
  String get commitNotCopied;

  /// No description provided for @commit.
  ///
  /// In en, this message translates to:
  /// **'commit {sha}'**
  String commit(String sha);

  /// No description provided for @date.
  ///
  /// In en, this message translates to:
  /// **'Date'**
  String get date;

  /// No description provided for @result.
  ///
  /// In en, this message translates to:
  /// **'Result'**
  String get result;

  /// No description provided for @downloadReport.
  ///
  /// In en, this message translates to:
  /// **'Download report'**
  String get downloadReport;

  /// No description provided for @preparingReport.
  ///
  /// In en, this message translates to:
  /// **'Preparing report…'**
  String get preparingReport;

  /// No description provided for @reportDownloaded.
  ///
  /// In en, this message translates to:
  /// **'Report downloaded'**
  String get reportDownloaded;

  /// No description provided for @deletedAfterYear.
  ///
  /// In en, this message translates to:
  /// **'Deleted after 1 year'**
  String get deletedAfterYear;

  /// No description provided for @noReportKept.
  ///
  /// In en, this message translates to:
  /// **'No report kept'**
  String get noReportKept;

  /// No description provided for @noScans.
  ///
  /// In en, this message translates to:
  /// **'No reports received yet'**
  String get noScans;

  /// No description provided for @exceptions.
  ///
  /// In en, this message translates to:
  /// **'Exceptions'**
  String get exceptions;

  /// No description provided for @exception.
  ///
  /// In en, this message translates to:
  /// **'Exception'**
  String get exception;

  /// No description provided for @newException.
  ///
  /// In en, this message translates to:
  /// **'New exception'**
  String get newException;

  /// No description provided for @markFromScan.
  ///
  /// In en, this message translates to:
  /// **'Mark from a scan'**
  String get markFromScan;

  /// No description provided for @search.
  ///
  /// In en, this message translates to:
  /// **'Search'**
  String get search;

  /// No description provided for @type.
  ///
  /// In en, this message translates to:
  /// **'Type'**
  String get type;

  /// No description provided for @control.
  ///
  /// In en, this message translates to:
  /// **'Control'**
  String get control;

  /// No description provided for @typeCheckov.
  ///
  /// In en, this message translates to:
  /// **'Checkov'**
  String get typeCheckov;

  /// No description provided for @typeSoftware.
  ///
  /// In en, this message translates to:
  /// **'Software'**
  String get typeSoftware;

  /// No description provided for @typeFalsePositive.
  ///
  /// In en, this message translates to:
  /// **'False positive'**
  String get typeFalsePositive;

  /// No description provided for @typeRevoked.
  ///
  /// In en, this message translates to:
  /// **'Revoked'**
  String get typeRevoked;

  /// No description provided for @stateInForce.
  ///
  /// In en, this message translates to:
  /// **'In force'**
  String get stateInForce;

  /// No description provided for @stateExpired.
  ///
  /// In en, this message translates to:
  /// **'Expired'**
  String get stateExpired;

  /// No description provided for @stateWithdrawn.
  ///
  /// In en, this message translates to:
  /// **'Withdrawn'**
  String get stateWithdrawn;

  /// No description provided for @filterAccepted.
  ///
  /// In en, this message translates to:
  /// **'Accepted'**
  String get filterAccepted;

  /// No description provided for @stateUndone.
  ///
  /// In en, this message translates to:
  /// **'Undone'**
  String get stateUndone;

  /// No description provided for @stateNotValid.
  ///
  /// In en, this message translates to:
  /// **'Not valid'**
  String get stateNotValid;

  /// No description provided for @noExceptions.
  ///
  /// In en, this message translates to:
  /// **'No exceptions in force'**
  String get noExceptions;

  /// No description provided for @noExceptionMatches.
  ///
  /// In en, this message translates to:
  /// **'No exceptions match. Clear the filters.'**
  String get noExceptionMatches;

  /// No description provided for @noExceptionsInState.
  ///
  /// In en, this message translates to:
  /// **'No exceptions to show'**
  String get noExceptionsInState;

  /// No description provided for @hooksUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Exceptions of hooks are not available now. The list is incomplete.'**
  String get hooksUnavailable;

  /// No description provided for @untilDate.
  ///
  /// In en, this message translates to:
  /// **'Until {date}'**
  String untilDate(String date);

  /// No description provided for @expiresSoon.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =0{Last day today} =1{1 day left} other{{count} days left}} ({date})'**
  String expiresSoon(int count, String date);

  /// No description provided for @expiredOn.
  ///
  /// In en, this message translates to:
  /// **'Expired {date}'**
  String expiredOn(String date);

  /// No description provided for @noEndDate.
  ///
  /// In en, this message translates to:
  /// **'No end date'**
  String get noEndDate;

  /// No description provided for @acceptedUntil.
  ///
  /// In en, this message translates to:
  /// **'Accepted until {date}'**
  String acceptedUntil(String date);

  /// No description provided for @accept.
  ///
  /// In en, this message translates to:
  /// **'Accept for a time'**
  String get accept;

  /// No description provided for @falsePositive.
  ///
  /// In en, this message translates to:
  /// **'False positive'**
  String get falsePositive;

  /// No description provided for @revoked.
  ///
  /// In en, this message translates to:
  /// **'Revoked'**
  String get revoked;

  /// No description provided for @seeException.
  ///
  /// In en, this message translates to:
  /// **'See exception'**
  String get seeException;

  /// No description provided for @seeMark.
  ///
  /// In en, this message translates to:
  /// **'See mark'**
  String get seeMark;

  /// No description provided for @change.
  ///
  /// In en, this message translates to:
  /// **'Change'**
  String get change;

  /// No description provided for @withdraw.
  ///
  /// In en, this message translates to:
  /// **'Withdraw'**
  String get withdraw;

  /// No description provided for @undo.
  ///
  /// In en, this message translates to:
  /// **'Undo'**
  String get undo;

  /// No description provided for @registerAgain.
  ///
  /// In en, this message translates to:
  /// **'Register again'**
  String get registerAgain;

  /// No description provided for @lastDay.
  ///
  /// In en, this message translates to:
  /// **'Last day'**
  String get lastDay;

  /// No description provided for @reason.
  ///
  /// In en, this message translates to:
  /// **'Reason'**
  String get reason;

  /// No description provided for @vulnerability.
  ///
  /// In en, this message translates to:
  /// **'Vulnerability'**
  String get vulnerability;

  /// No description provided for @identifiers.
  ///
  /// In en, this message translates to:
  /// **'Identifiers'**
  String get identifiers;

  /// No description provided for @branch.
  ///
  /// In en, this message translates to:
  /// **'Branch'**
  String get branch;

  /// No description provided for @allResources.
  ///
  /// In en, this message translates to:
  /// **'All resources'**
  String get allResources;

  /// No description provided for @commitName.
  ///
  /// In en, this message translates to:
  /// **'Commit'**
  String get commitName;

  /// No description provided for @line.
  ///
  /// In en, this message translates to:
  /// **'Line'**
  String get line;

  /// No description provided for @results.
  ///
  /// In en, this message translates to:
  /// **'Results at this place'**
  String get results;

  /// No description provided for @createdBy.
  ///
  /// In en, this message translates to:
  /// **'Registered by'**
  String get createdBy;

  /// No description provided for @updatedBy.
  ///
  /// In en, this message translates to:
  /// **'Changed by'**
  String get updatedBy;

  /// No description provided for @pipelineNotUsing.
  ///
  /// In en, this message translates to:
  /// **'Its pipeline does not use this exception yet'**
  String get pipelineNotUsing;

  /// No description provided for @coveredFindings.
  ///
  /// In en, this message translates to:
  /// **'Findings it covers'**
  String get coveredFindings;

  /// No description provided for @noMatchingFinding.
  ///
  /// In en, this message translates to:
  /// **'No matching finding'**
  String get noMatchingFinding;

  /// No description provided for @hooksNoFindings.
  ///
  /// In en, this message translates to:
  /// **'Hooks do not send findings here'**
  String get hooksNoFindings;

  /// No description provided for @moreFindings.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 more finding} other{{count} more findings}}'**
  String moreFindings(int count);

  /// No description provided for @audit.
  ///
  /// In en, this message translates to:
  /// **'Audit'**
  String get audit;

  /// No description provided for @auditRegister.
  ///
  /// In en, this message translates to:
  /// **'Registered'**
  String get auditRegister;

  /// No description provided for @auditChange.
  ///
  /// In en, this message translates to:
  /// **'Changed'**
  String get auditChange;

  /// No description provided for @auditWithdraw.
  ///
  /// In en, this message translates to:
  /// **'Withdrawn'**
  String get auditWithdraw;

  /// No description provided for @auditMark.
  ///
  /// In en, this message translates to:
  /// **'Marked'**
  String get auditMark;

  /// No description provided for @auditUndo.
  ///
  /// In en, this message translates to:
  /// **'Undone'**
  String get auditUndo;

  /// No description provided for @auditDone.
  ///
  /// In en, this message translates to:
  /// **'Done'**
  String get auditDone;

  /// No description provided for @auditRefused.
  ///
  /// In en, this message translates to:
  /// **'Refused'**
  String get auditRefused;

  /// No description provided for @auditNotConfirmed.
  ///
  /// In en, this message translates to:
  /// **'Not confirmed'**
  String get auditNotConfirmed;

  /// No description provided for @noAudit.
  ///
  /// In en, this message translates to:
  /// **'No audit records'**
  String get noAudit;

  /// No description provided for @exceptionNotFound.
  ///
  /// In en, this message translates to:
  /// **'This exception does not exist'**
  String get exceptionNotFound;

  /// No description provided for @goToExceptions.
  ///
  /// In en, this message translates to:
  /// **'Go to exceptions'**
  String get goToExceptions;

  /// No description provided for @viewException.
  ///
  /// In en, this message translates to:
  /// **'View exception'**
  String get viewException;

  /// No description provided for @cancel.
  ///
  /// In en, this message translates to:
  /// **'Cancel'**
  String get cancel;

  /// No description provided for @backToEdit.
  ///
  /// In en, this message translates to:
  /// **'Back to edit'**
  String get backToEdit;

  /// No description provided for @choose.
  ///
  /// In en, this message translates to:
  /// **'Choose'**
  String get choose;

  /// No description provided for @fieldProblem.
  ///
  /// In en, this message translates to:
  /// **'{field}: {problem}'**
  String fieldProblem(String field, String problem);

  /// No description provided for @checking.
  ///
  /// In en, this message translates to:
  /// **'Checking...'**
  String get checking;

  /// No description provided for @registering.
  ///
  /// In en, this message translates to:
  /// **'Registering...'**
  String get registering;

  /// No description provided for @saving.
  ///
  /// In en, this message translates to:
  /// **'Saving...'**
  String get saving;

  /// No description provided for @marking.
  ///
  /// In en, this message translates to:
  /// **'Marking...'**
  String get marking;

  /// No description provided for @checkRegistration.
  ///
  /// In en, this message translates to:
  /// **'Check before you register'**
  String get checkRegistration;

  /// No description provided for @checkChange.
  ///
  /// In en, this message translates to:
  /// **'Check the change'**
  String get checkChange;

  /// No description provided for @writeNotFound.
  ///
  /// In en, this message translates to:
  /// **'Not found. Reload and try again. Nothing changed.'**
  String get writeNotFound;

  /// No description provided for @dateUtc.
  ///
  /// In en, this message translates to:
  /// **'{date} (UTC)'**
  String dateUtc(String date);

  /// No description provided for @everyBranch.
  ///
  /// In en, this message translates to:
  /// **'It applies to every branch.'**
  String get everyBranch;

  /// No description provided for @everyResource.
  ///
  /// In en, this message translates to:
  /// **'It applies to every resource of this rule.'**
  String get everyResource;

  /// No description provided for @branchHelp.
  ///
  /// In en, this message translates to:
  /// **'A branch name, or * for every branch.'**
  String get branchHelp;

  /// No description provided for @resourceOptional.
  ///
  /// In en, this message translates to:
  /// **'Resource (optional)'**
  String get resourceOptional;

  /// No description provided for @dateFormat.
  ///
  /// In en, this message translates to:
  /// **'YYYY-MM-DD'**
  String get dateFormat;

  /// No description provided for @openCalendar.
  ///
  /// In en, this message translates to:
  /// **'Open the calendar'**
  String get openCalendar;

  /// No description provided for @quickWeek.
  ///
  /// In en, this message translates to:
  /// **'1 week'**
  String get quickWeek;

  /// No description provided for @quickMonth.
  ///
  /// In en, this message translates to:
  /// **'1 month'**
  String get quickMonth;

  /// No description provided for @quickThreeMonths.
  ///
  /// In en, this message translates to:
  /// **'3 months'**
  String get quickThreeMonths;

  /// No description provided for @quickMaximum.
  ///
  /// In en, this message translates to:
  /// **'Maximum ({days} days)'**
  String quickMaximum(int days);

  /// No description provided for @lastDateAllowed.
  ///
  /// In en, this message translates to:
  /// **'At most {date}, in {days} days (UTC).'**
  String lastDateAllowed(String date, int days);

  /// No description provided for @reasonHelp.
  ///
  /// In en, this message translates to:
  /// **'Do not write secrets or personal data.'**
  String get reasonHelp;

  /// No description provided for @reasonCount.
  ///
  /// In en, this message translates to:
  /// **'{count}/{max}'**
  String reasonCount(int count, int max);

  /// No description provided for @reviewException.
  ///
  /// In en, this message translates to:
  /// **'Review exception'**
  String get reviewException;

  /// No description provided for @registerException.
  ///
  /// In en, this message translates to:
  /// **'Register exception'**
  String get registerException;

  /// No description provided for @identifiersAdded.
  ///
  /// In en, this message translates to:
  /// **'Added from the findings: {names}'**
  String identifiersAdded(String names);

  /// No description provided for @findingsCovered.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{It covers 1 finding now} other{It covers {count} findings now}}'**
  String findingsCovered(int count);

  /// No description provided for @noFindingMatches.
  ///
  /// In en, this message translates to:
  /// **'No finding matches: check the values'**
  String get noFindingMatches;

  /// No description provided for @registered.
  ///
  /// In en, this message translates to:
  /// **'Registered. The pipelines use it from their next scan.'**
  String get registered;

  /// No description provided for @duplicate.
  ///
  /// In en, this message translates to:
  /// **'An equal exception is in force until {date}. Change it instead.'**
  String duplicate(String date);

  /// No description provided for @duplicateMark.
  ///
  /// In en, this message translates to:
  /// **'An equal one is in force. Change it instead.'**
  String get duplicateMark;

  /// No description provided for @openIt.
  ///
  /// In en, this message translates to:
  /// **'Open it'**
  String get openIt;

  /// No description provided for @nothingChanged.
  ///
  /// In en, this message translates to:
  /// **'Nothing changed. Try again.'**
  String get nothingChanged;

  /// No description provided for @nothingChangedReference.
  ///
  /// In en, this message translates to:
  /// **'Nothing changed. Try again. Reference: {reference}'**
  String nothingChangedReference(String reference);

  /// No description provided for @notConfirmed.
  ///
  /// In en, this message translates to:
  /// **'Not confirmed. It may have been saved: check before you try again.'**
  String get notConfirmed;

  /// No description provided for @notConfirmedReference.
  ///
  /// In en, this message translates to:
  /// **'Not confirmed. It may have been saved: check before you try again. Reference: {reference}'**
  String notConfirmedReference(String reference);

  /// No description provided for @emailNotSent.
  ///
  /// In en, this message translates to:
  /// **'The email was not sent.'**
  String get emailNotSent;

  /// No description provided for @discardTitle.
  ///
  /// In en, this message translates to:
  /// **'Discard what you wrote?'**
  String get discardTitle;

  /// No description provided for @discardMessage.
  ///
  /// In en, this message translates to:
  /// **'It is not saved anywhere.'**
  String get discardMessage;

  /// No description provided for @discard.
  ///
  /// In en, this message translates to:
  /// **'Discard'**
  String get discard;

  /// No description provided for @keepEditing.
  ///
  /// In en, this message translates to:
  /// **'Keep editing'**
  String get keepEditing;

  /// No description provided for @changeException.
  ///
  /// In en, this message translates to:
  /// **'Change exception'**
  String get changeException;

  /// No description provided for @reviewChange.
  ///
  /// In en, this message translates to:
  /// **'Review change'**
  String get reviewChange;

  /// No description provided for @saveChange.
  ///
  /// In en, this message translates to:
  /// **'Save change'**
  String get saveChange;

  /// No description provided for @before.
  ///
  /// In en, this message translates to:
  /// **'Before: {value}'**
  String before(String value);

  /// No description provided for @after.
  ///
  /// In en, this message translates to:
  /// **'After: {value}'**
  String after(String value);

  /// No description provided for @noDifference.
  ///
  /// In en, this message translates to:
  /// **'Change the date or the reason.'**
  String get noDifference;

  /// No description provided for @changeSaved.
  ///
  /// In en, this message translates to:
  /// **'Change saved.'**
  String get changeSaved;

  /// No description provided for @changedByAnother.
  ///
  /// In en, this message translates to:
  /// **'This exception changed. These are its present values.'**
  String get changedByAnother;

  /// No description provided for @withdrawTitle.
  ///
  /// In en, this message translates to:
  /// **'Withdraw this exception?'**
  String get withdrawTitle;

  /// No description provided for @withdrawMessage.
  ///
  /// In en, this message translates to:
  /// **'Its findings may be open again.'**
  String get withdrawMessage;

  /// No description provided for @keepIt.
  ///
  /// In en, this message translates to:
  /// **'Keep it'**
  String get keepIt;

  /// No description provided for @withdrawException.
  ///
  /// In en, this message translates to:
  /// **'Withdraw exception'**
  String get withdrawException;

  /// No description provided for @withdrawn.
  ///
  /// In en, this message translates to:
  /// **'Withdrawn. Its findings may be open again.'**
  String get withdrawn;

  /// No description provided for @undoTitle.
  ///
  /// In en, this message translates to:
  /// **'Undo this mark?'**
  String get undoTitle;

  /// No description provided for @undoMark.
  ///
  /// In en, this message translates to:
  /// **'Undo mark'**
  String get undoMark;

  /// No description provided for @undone.
  ///
  /// In en, this message translates to:
  /// **'Undone. Its findings may be open again.'**
  String get undone;

  /// No description provided for @markTitle.
  ///
  /// In en, this message translates to:
  /// **'Mark a finding'**
  String get markTitle;

  /// No description provided for @mark.
  ///
  /// In en, this message translates to:
  /// **'Mark'**
  String get mark;

  /// No description provided for @pasteJson.
  ///
  /// In en, this message translates to:
  /// **'Finding printed by the scan (JSON)'**
  String get pasteJson;

  /// No description provided for @notAFinding.
  ///
  /// In en, this message translates to:
  /// **'This is not a finding printed by the scan'**
  String get notAFinding;

  /// No description provided for @secretWarning.
  ///
  /// In en, this message translates to:
  /// **'A real secret must be revoked, never marked as a false positive.'**
  String get secretWarning;

  /// No description provided for @notReal.
  ///
  /// In en, this message translates to:
  /// **'It is not real'**
  String get notReal;

  /// No description provided for @confirmNotReal.
  ///
  /// In en, this message translates to:
  /// **'Confirm that it is not real.'**
  String get confirmNotReal;

  /// No description provided for @revokedNote.
  ///
  /// In en, this message translates to:
  /// **'The portal cannot check that the secret was revoked.'**
  String get revokedNote;

  /// No description provided for @revokedOnlySecrets.
  ///
  /// In en, this message translates to:
  /// **'Only a secret found by gitleaks can be marked as revoked.'**
  String get revokedOnlySecrets;

  /// No description provided for @marksResults.
  ///
  /// In en, this message translates to:
  /// **'It marks the {count} results at this place.'**
  String marksResults(int count);

  /// No description provided for @markNoEnd.
  ///
  /// In en, this message translates to:
  /// **'It has no end date. It can be undone.'**
  String get markNoEnd;

  /// No description provided for @markedFalsePositive.
  ///
  /// In en, this message translates to:
  /// **'Marked as a false positive.'**
  String get markedFalsePositive;

  /// No description provided for @markedRevoked.
  ///
  /// In en, this message translates to:
  /// **'Marked as revoked.'**
  String get markedRevoked;

  /// No description provided for @alreadyCovered.
  ///
  /// In en, this message translates to:
  /// **'This finding is already covered.'**
  String get alreadyCovered;

  /// No description provided for @errorRequired.
  ///
  /// In en, this message translates to:
  /// **'Write a value.'**
  String get errorRequired;

  /// No description provided for @errorChoose.
  ///
  /// In en, this message translates to:
  /// **'Choose one.'**
  String get errorChoose;

  /// No description provided for @errorFormat.
  ///
  /// In en, this message translates to:
  /// **'This value is not valid.'**
  String get errorFormat;

  /// No description provided for @errorWildcard.
  ///
  /// In en, this message translates to:
  /// **'Wildcards are not allowed.'**
  String get errorWildcard;

  /// No description provided for @errorNotInCatalog.
  ///
  /// In en, this message translates to:
  /// **'This value is not registered.'**
  String get errorNotInCatalog;

  /// No description provided for @errorDate.
  ///
  /// In en, this message translates to:
  /// **'Write a date as YYYY-MM-DD.'**
  String get errorDate;

  /// No description provided for @errorDatePast.
  ///
  /// In en, this message translates to:
  /// **'Choose today or a later day.'**
  String get errorDatePast;

  /// No description provided for @errorDateLast.
  ///
  /// In en, this message translates to:
  /// **'Choose at most {days} days from today.'**
  String errorDateLast(int days);

  /// No description provided for @errorReason.
  ///
  /// In en, this message translates to:
  /// **'Write {min} to {max} characters.'**
  String errorReason(int min, int max);

  /// No description provided for @errorReasonLine.
  ///
  /// In en, this message translates to:
  /// **'Write it in one line.'**
  String get errorReasonLine;

  /// No description provided for @errorReasonHidden.
  ///
  /// In en, this message translates to:
  /// **'Remove hidden or control characters.'**
  String get errorReasonHidden;

  /// No description provided for @errorReasonEmoji.
  ///
  /// In en, this message translates to:
  /// **'Remove combined emoji.'**
  String get errorReasonEmoji;

  /// No description provided for @errorTooMany.
  ///
  /// In en, this message translates to:
  /// **'It has changed too many times. Withdraw it and register another.'**
  String get errorTooMany;

  /// No description provided for @eventDateChanged.
  ///
  /// In en, this message translates to:
  /// **'Date changed, until {date}'**
  String eventDateChanged(String date);

  /// No description provided for @eventExpired.
  ///
  /// In en, this message translates to:
  /// **'Open again (expired)'**
  String get eventExpired;

  /// No description provided for @eventWithdrawn.
  ///
  /// In en, this message translates to:
  /// **'Open again (withdrawn)'**
  String get eventWithdrawn;

  /// No description provided for @eventUndone.
  ///
  /// In en, this message translates to:
  /// **'Undone'**
  String get eventUndone;

  /// No description provided for @eventCountExceeded.
  ///
  /// In en, this message translates to:
  /// **'Open again: more results than marked'**
  String get eventCountExceeded;

  /// No description provided for @eventOther.
  ///
  /// In en, this message translates to:
  /// **'Other change'**
  String get eventOther;

  /// No description provided for @stateNoOpenFindings.
  ///
  /// In en, this message translates to:
  /// **'No open findings'**
  String get stateNoOpenFindings;

  /// No description provided for @acceptedCount.
  ///
  /// In en, this message translates to:
  /// **'{count} accepted'**
  String acceptedCount(int count);

  /// No description provided for @falsePositiveCount.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 false positive} other{{count} false positives}}'**
  String falsePositiveCount(int count);

  /// No description provided for @revokedCount.
  ///
  /// In en, this message translates to:
  /// **'{count} revoked'**
  String revokedCount(int count);

  /// No description provided for @typeHook.
  ///
  /// In en, this message translates to:
  /// **'Hook'**
  String get typeHook;

  /// No description provided for @awsAccount.
  ///
  /// In en, this message translates to:
  /// **'AWS account'**
  String get awsAccount;

  /// No description provided for @accountHelp.
  ///
  /// In en, this message translates to:
  /// **'12 digits'**
  String get accountHelp;

  /// No description provided for @addAccount.
  ///
  /// In en, this message translates to:
  /// **'Add'**
  String get addAccount;

  /// No description provided for @removeAccount.
  ///
  /// In en, this message translates to:
  /// **'Remove account {id}'**
  String removeAccount(String id);

  /// No description provided for @regions.
  ///
  /// In en, this message translates to:
  /// **'Regions'**
  String get regions;

  /// No description provided for @combinations.
  ///
  /// In en, this message translates to:
  /// **'{accounts, plural, =1{1 account} other{{accounts} accounts}} x {regions, plural, =1{1 Region} other{{regions} Regions}} = {total, plural, =1{1 exception} other{{total} exceptions}} (max {max})'**
  String combinations(int accounts, int regions, int total, int max);

  /// No description provided for @stackName.
  ///
  /// In en, this message translates to:
  /// **'Stack name'**
  String get stackName;

  /// No description provided for @stackHelp.
  ///
  /// In en, this message translates to:
  /// **'For a nested stack, leave out the random ending.'**
  String get stackHelp;

  /// No description provided for @logicalId.
  ///
  /// In en, this message translates to:
  /// **'Logical ID'**
  String get logicalId;

  /// No description provided for @logicalIdHelp.
  ///
  /// In en, this message translates to:
  /// **'The name of the resource in the template. No wildcards.'**
  String get logicalIdHelp;

  /// No description provided for @wholeStack.
  ///
  /// In en, this message translates to:
  /// **'Whole stack'**
  String get wholeStack;

  /// No description provided for @stackEndingRemoved.
  ///
  /// In en, this message translates to:
  /// **'The random ending was removed: {name}'**
  String stackEndingRemoved(String name);

  /// No description provided for @looksNested.
  ///
  /// In en, this message translates to:
  /// **'This name ends like the name of a nested stack. The hooks look for a nested stack without that ending, so this exception may have no effect. If it is a nested stack, write its name without the ending.'**
  String get looksNested;

  /// No description provided for @savedLooksNested.
  ///
  /// In en, this message translates to:
  /// **'It was saved, but the name ends like the name of a nested stack. It may have no effect. Check the name of the stack.'**
  String get savedLooksNested;

  /// No description provided for @hookByCommand.
  ///
  /// In en, this message translates to:
  /// **'Exceptions of hooks are managed with the command for now.'**
  String get hookByCommand;

  /// No description provided for @hookIgnored.
  ///
  /// In en, this message translates to:
  /// **'The hooks do not use it.'**
  String get hookIgnored;

  /// No description provided for @lineIgnoredDuplicate.
  ///
  /// In en, this message translates to:
  /// **'A record that the hooks do not use has the same values. Withdraw it first.'**
  String get lineIgnoredDuplicate;

  /// No description provided for @lineNotConfirmed.
  ///
  /// In en, this message translates to:
  /// **'Not confirmed. It may have been saved. It is safe to try again.'**
  String get lineNotConfirmed;

  /// No description provided for @lineNotConfirmedReference.
  ///
  /// In en, this message translates to:
  /// **'Not confirmed. It may have been saved. It is safe to try again. Reference: {reference}'**
  String lineNotConfirmedReference(String reference);

  /// No description provided for @sendingStopped.
  ///
  /// In en, this message translates to:
  /// **'The sending stopped after an error.'**
  String get sendingStopped;

  /// No description provided for @chooseControlFirst.
  ///
  /// In en, this message translates to:
  /// **'Choose a control first.'**
  String get chooseControlFirst;

  /// No description provided for @leaveUnsentTitle.
  ///
  /// In en, this message translates to:
  /// **'Leave without them?'**
  String get leaveUnsentTitle;

  /// No description provided for @leaveUnsentMessage.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 request is not registered or not confirmed.} other{{count} requests are not registered or not confirmed.}}'**
  String leaveUnsentMessage(int count);

  /// No description provided for @leave.
  ///
  /// In en, this message translates to:
  /// **'Leave'**
  String get leave;

  /// No description provided for @stay.
  ///
  /// In en, this message translates to:
  /// **'Stay'**
  String get stay;

  /// No description provided for @hookWithdrawDeletes.
  ///
  /// In en, this message translates to:
  /// **'The record is deleted. Its audit stays here.'**
  String get hookWithdrawDeletes;

  /// No description provided for @wasRemoved.
  ///
  /// In en, this message translates to:
  /// **'It was removed.'**
  String get wasRemoved;

  /// No description provided for @hookApplies.
  ///
  /// In en, this message translates to:
  /// **'It applies as soon as it is registered. No second person approves it.'**
  String get hookApplies;

  /// No description provided for @hooksToRegister.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 exception will be registered} other{{count} exceptions will be registered}}'**
  String hooksToRegister(int count);

  /// No description provided for @registerCount.
  ///
  /// In en, this message translates to:
  /// **'Register {count} exceptions'**
  String registerCount(int count);

  /// No description provided for @registeringCount.
  ///
  /// In en, this message translates to:
  /// **'Registering {number} of {total}...'**
  String registeringCount(int number, int total);

  /// No description provided for @registeredCount.
  ///
  /// In en, this message translates to:
  /// **'{done} of {total} registered'**
  String registeredCount(int done, int total);

  /// No description provided for @someNotConfirmed.
  ///
  /// In en, this message translates to:
  /// **'Some are not confirmed. You can try again: the portal never registers the same one twice.'**
  String get someNotConfirmed;

  /// No description provided for @lineRegistered.
  ///
  /// In en, this message translates to:
  /// **'Registered'**
  String get lineRegistered;

  /// No description provided for @lineNotRegistered.
  ///
  /// In en, this message translates to:
  /// **'Not registered'**
  String get lineNotRegistered;

  /// No description provided for @lineNotSent.
  ///
  /// In en, this message translates to:
  /// **'Not sent'**
  String get lineNotSent;

  /// No description provided for @lineRefused.
  ///
  /// In en, this message translates to:
  /// **'The portal could not register it.'**
  String get lineRefused;

  /// No description provided for @lineRefusedReference.
  ///
  /// In en, this message translates to:
  /// **'The portal could not register it. Reference: {reference}'**
  String lineRefusedReference(String reference);

  /// No description provided for @lineMayBeThis.
  ///
  /// In en, this message translates to:
  /// **'An equal exception is in force until {date}. It may be the one you sent.'**
  String lineMayBeThis(String date);

  /// No description provided for @lineMayBeThisNoDate.
  ///
  /// In en, this message translates to:
  /// **'An equal exception is in force. It may be the one you sent.'**
  String get lineMayBeThisNoDate;

  /// No description provided for @tryAgainCount.
  ///
  /// In en, this message translates to:
  /// **'Try again ({count})'**
  String tryAgainCount(int count);

  /// No description provided for @hooksNotNow.
  ///
  /// In en, this message translates to:
  /// **'Exceptions of hooks are not available now.'**
  String get hooksNotNow;

  /// No description provided for @entriesUnread.
  ///
  /// In en, this message translates to:
  /// **'{count, plural, =1{1 exception cannot be shown. The list is incomplete.} other{{count} exceptions cannot be shown. The list is incomplete.}}'**
  String entriesUnread(int count);

  /// No description provided for @hookWithdrawWarning.
  ///
  /// In en, this message translates to:
  /// **'The next deployment of this stack can be blocked.'**
  String get hookWithdrawWarning;

  /// No description provided for @hookWithdrawn.
  ///
  /// In en, this message translates to:
  /// **'Withdrawn. The next deployment of this stack can be blocked.'**
  String get hookWithdrawn;

  /// No description provided for @hookNotValid.
  ///
  /// In en, this message translates to:
  /// **'The hooks do not use it. You can only withdraw it.'**
  String get hookNotValid;

  /// No description provided for @noReason.
  ///
  /// In en, this message translates to:
  /// **'No reason'**
  String get noReason;

  /// No description provided for @recordKey.
  ///
  /// In en, this message translates to:
  /// **'Record key'**
  String get recordKey;

  /// No description provided for @errorAccountRequired.
  ///
  /// In en, this message translates to:
  /// **'Add at least one account.'**
  String get errorAccountRequired;

  /// No description provided for @errorAccount.
  ///
  /// In en, this message translates to:
  /// **'Write the 12 digits of the account.'**
  String get errorAccount;

  /// No description provided for @errorAccountListed.
  ///
  /// In en, this message translates to:
  /// **'This account is already in the list.'**
  String get errorAccountListed;

  /// No description provided for @errorRegion.
  ///
  /// In en, this message translates to:
  /// **'Choose at least one Region.'**
  String get errorRegion;

  /// No description provided for @errorCombinations.
  ///
  /// In en, this message translates to:
  /// **'At most {max} exceptions at once. Remove an account or a Region.'**
  String errorCombinations(int max);

  /// No description provided for @errorStack.
  ///
  /// In en, this message translates to:
  /// **'Use letters, numbers and hyphens, and start with a letter.'**
  String get errorStack;

  /// No description provided for @errorLogicalId.
  ///
  /// In en, this message translates to:
  /// **'Use only letters and numbers.'**
  String get errorLogicalId;

  /// No description provided for @ecrNoImage.
  ///
  /// In en, this message translates to:
  /// **'no image found'**
  String get ecrNoImage;

  /// No description provided for @ecrTimeout.
  ///
  /// In en, this message translates to:
  /// **'the scan did not finish in time'**
  String get ecrTimeout;

  /// No description provided for @ecrScanFailed.
  ///
  /// In en, this message translates to:
  /// **'ECR could not scan this image'**
  String get ecrScanFailed;

  /// No description provided for @ecrImageNotSupported.
  ///
  /// In en, this message translates to:
  /// **'ECR does not support this image'**
  String get ecrImageNotSupported;

  /// No description provided for @ecrOldResult.
  ///
  /// In en, this message translates to:
  /// **'the last result is more than 48 hours old'**
  String get ecrOldResult;

  /// No description provided for @ecrIncompleteResult.
  ///
  /// In en, this message translates to:
  /// **'the result is not complete'**
  String get ecrIncompleteResult;

  /// No description provided for @ecrTooLarge.
  ///
  /// In en, this message translates to:
  /// **'there are too many findings or images'**
  String get ecrTooLarge;

  /// No description provided for @ecrRegistryUnreadable.
  ///
  /// In en, this message translates to:
  /// **'the registry could not be read'**
  String get ecrRegistryUnreadable;

  /// No description provided for @imageCoverage.
  ///
  /// In en, this message translates to:
  /// **'This scan covers only operating system packages. It does not check the libraries of the application.'**
  String get imageCoverage;

  /// No description provided for @packageNotGiven.
  ///
  /// In en, this message translates to:
  /// **'Package not given'**
  String get packageNotGiven;

  /// No description provided for @image.
  ///
  /// In en, this message translates to:
  /// **'Image'**
  String get image;

  /// No description provided for @fixedVersion.
  ///
  /// In en, this message translates to:
  /// **'Fixed version'**
  String get fixedVersion;

  /// No description provided for @architectures.
  ///
  /// In en, this message translates to:
  /// **'Architectures'**
  String get architectures;

  /// No description provided for @notGivenByScan.
  ///
  /// In en, this message translates to:
  /// **'Not given by this scan'**
  String get notGivenByScan;

  /// No description provided for @imageCommit.
  ///
  /// In en, this message translates to:
  /// **'Image commit'**
  String get imageCommit;

  /// No description provided for @digest.
  ///
  /// In en, this message translates to:
  /// **'Digest'**
  String get digest;

  /// No description provided for @scannedByEcr.
  ///
  /// In en, this message translates to:
  /// **'Scanned by ECR'**
  String get scannedByEcr;

  /// No description provided for @viewCve.
  ///
  /// In en, this message translates to:
  /// **'View CVE'**
  String get viewCve;

  /// No description provided for @viewCveNewTab.
  ///
  /// In en, this message translates to:
  /// **'View CVE, opens in a new tab'**
  String get viewCveNewTab;

  /// No description provided for @noImageExceptions.
  ///
  /// In en, this message translates to:
  /// **'Exceptions are not available for images'**
  String get noImageExceptions;

  /// No description provided for @imageNotReportedExplanation.
  ///
  /// In en, this message translates to:
  /// **'The scan of the current image does not have it. It may have been corrected, or its source may have withdrawn it.'**
  String get imageNotReportedExplanation;

  /// No description provided for @imageRetired.
  ///
  /// In en, this message translates to:
  /// **'Image no longer published'**
  String get imageRetired;

  /// No description provided for @imageRetiredExplanation.
  ///
  /// In en, this message translates to:
  /// **'The portal does not know if it is still running somewhere.'**
  String get imageRetiredExplanation;

  /// No description provided for @scanFailedReason.
  ///
  /// In en, this message translates to:
  /// **'Scan failed: {reason}'**
  String scanFailedReason(String reason);

  /// No description provided for @oldImageScan.
  ///
  /// In en, this message translates to:
  /// **'Last successful scan: {date}. It is more than 48 hours old.'**
  String oldImageScan(String date);

  /// No description provided for @runAtCommit.
  ///
  /// In en, this message translates to:
  /// **'run at commit {sha}'**
  String runAtCommit(String sha);
}

class _AppLocalizationsDelegate
    extends LocalizationsDelegate<AppLocalizations> {
  const _AppLocalizationsDelegate();

  @override
  Future<AppLocalizations> load(Locale locale) {
    return SynchronousFuture<AppLocalizations>(lookupAppLocalizations(locale));
  }

  @override
  bool isSupported(Locale locale) =>
      <String>['en'].contains(locale.languageCode);

  @override
  bool shouldReload(_AppLocalizationsDelegate old) => false;
}

AppLocalizations lookupAppLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'en':
      return AppLocalizationsEn();
  }

  throw FlutterError(
    'AppLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
