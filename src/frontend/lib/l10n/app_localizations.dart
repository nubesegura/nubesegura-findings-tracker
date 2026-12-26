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
