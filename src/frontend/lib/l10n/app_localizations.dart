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
