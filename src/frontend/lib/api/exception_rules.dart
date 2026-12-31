/// The rules of a registration, the same ones the server applies, copied from
/// the controls portal. The server checks every one of them again.
library;

enum Problem {
  required('required'),
  format('format'),
  wildcard('wildcard'),
  notInCatalog('not_in_catalog'),
  notADate('not_a_date'),
  beforeFirstDate('before_first_date'),
  afterLastDate('after_last_date'),
  multiline('multiline'),
  combinedEmoji('combined_emoji'),
  hiddenCharacter('hidden_character'),
  tooShort('too_short'),
  tooLong('too_long'),

  /// Only of the site: an account that was added before.
  alreadyListed('already_listed'),
  tooMany('too_many');

  const Problem(this.wire);

  final String wire;
}

/// The longest time an exception can last.
const int maxDays = 180;

const int minReason = 10;
const int maxReason = 500;

final RegExp _branch = RegExp(r'^(\*|[A-Za-z0-9._/@+#-]{1,255})$');
final RegExp _resource = RegExp(
  r'^(?! *$)[\x20-\x29\x2B-\x3E\x40-\x7E]{1,512}$',
);
final RegExp _package = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$');
final RegExp _vulnerability = RegExp(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$');
final RegExp _wildcard = RegExp(r'[*?]');
final RegExp _outerSpace = RegExp(
  r'^[\t\n\r\p{Zs}]+|[\t\n\r\p{Zs}]+$',
  unicode: true,
);
final RegExp _lineBreak = RegExp(r'[\n\v\f\r\u0085\u2028\u2029]');
final RegExp _controlOrFormat = RegExp(r'[\p{Cc}\p{Cf}]', unicode: true);
final RegExp _visible = RegExp(r'[\p{L}\p{N}\p{P}\p{S}]', unicode: true);

/// Code points of those categories that show nothing.
const Set<int> _blank = <int>{0x115F, 0x1160, 0x2800, 0x3164, 0xFFA0};
final RegExp _date = RegExp(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}$');

/// The reason as it is sent. Not the default trim of the language.
String trimmedReason(String reason) => reason.replaceAll(_outerSpace, '');

Problem? reasonProblem(String reason) {
  final String text = trimmedReason(reason);
  if (text.isEmpty) return Problem.required;
  if (_lineBreak.hasMatch(text)) return Problem.multiline;
  if (text.contains('\u200D')) return Problem.combinedEmoji;
  if (text.runes.any(_hidden) || !text.runes.any(_shows)) {
    return Problem.hiddenCharacter;
  }
  final int length = text.runes.length;
  if (length < minReason) return Problem.tooShort;
  return length > maxReason ? Problem.tooLong : null;
}

/// Control, format, surrogate and noncharacter code points.
bool _hidden(int rune) =>
    (rune >= 0xD800 && rune <= 0xDFFF) ||
    (rune >= 0xFDD0 && rune <= 0xFDEF) ||
    rune & 0xFFFE == 0xFFFE ||
    _controlOrFormat.hasMatch(String.fromCharCode(rune));

bool _shows(int rune) =>
    !_blank.contains(rune) && _visible.hasMatch(String.fromCharCode(rune));

Problem? packageProblem(String value) => _scope(_package, value);

Problem? vulnerabilityProblem(String value) => _scope(_vulnerability, value);

/// `*` alone stands for every branch.
Problem? branchProblem(String value) {
  if (value.isEmpty) return Problem.required;
  return _branch.hasMatch(value) ? null : Problem.format;
}

/// No resource stands for all of them.
Problem? resourceProblem(String value) =>
    value.isEmpty ? null : _scope(_resource, value);

Problem? _scope(RegExp pattern, String value) {
  if (value.isEmpty) return Problem.required;
  if (_wildcard.hasMatch(value)) return Problem.wildcard;
  return pattern.hasMatch(value) ? null : Problem.format;
}

/// The day of `yyyy-mm-dd`, in UTC; null when it is not a real date.
DateTime? parseDay(String text) {
  if (!_date.hasMatch(text)) return null;
  final DateTime? day = DateTime.tryParse('${text}T00:00:00Z');
  return day != null && dayText(day) == text ? day : null;
}

String dayText(DateTime day) => day.toIso8601String().substring(0, 10);

/// The day in UTC of a moment.
DateTime utcDay(DateTime now) {
  final DateTime at = now.toUtc();
  return DateTime.utc(at.year, at.month, at.day);
}

/// Days from today to the last day: 0 on that day, negative after it.
int daysUntil(String lastDay, DateTime now) =>
    parseDay(lastDay)!.difference(utcDay(now)).inDays;

Problem? dateProblem(String date, DateTime now) {
  if (date.isEmpty) return Problem.required;
  if (parseDay(date) == null) return Problem.notADate;
  final int days = daysUntil(date, now);
  if (days < 0) return Problem.beforeFirstDate;
  return days > maxDays ? Problem.afterLastDate : null;
}

enum QuickDuration { week, month, threeMonths, maximum }

/// The quick durations, with the date each one fills in.
Map<QuickDuration, String> quickDurations(DateTime now) {
  final DateTime first = utcDay(now);
  String months(int count) {
    final int lastDay = DateTime.utc(
      first.year,
      first.month + count + 1,
      0,
    ).day;
    return dayText(
      DateTime.utc(
        first.year,
        first.month + count,
        first.day < lastDay ? first.day : lastDay,
      ),
    );
  }

  return <QuickDuration, String>{
    QuickDuration.week: dayText(first.add(const Duration(days: 7))),
    QuickDuration.month: months(1),
    QuickDuration.threeMonths: months(3),
    QuickDuration.maximum: dayText(first.add(const Duration(days: maxDays))),
  };
}
