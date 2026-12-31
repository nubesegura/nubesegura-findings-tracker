/// Checks shared by the readers of the answers of the API. An answer out of its
/// shape is refused.
library;

import 'exception_rules.dart';

T one<T>(List<T> values, String wire, String Function(T) name) {
  return values.firstWhere(
    (T value) => name(value) == wire,
    orElse: () => throw const FormatException('unknown value'),
  );
}

int count(Object? value) {
  if (value is int && value >= 0) return value;
  throw const FormatException('invalid count');
}

/// A date of the server: it always says UTC.
DateTime utcDate(String value) {
  final DateTime at = DateTime.parse(value);
  if (!at.isUtc) throw const FormatException('invalid date');
  return at;
}

List<String> texts(List<Object?> values) => <String>[
  for (final Object? value in values)
    if (value is String) value else throw const FormatException('invalid text'),
];

String? optionalText(Object? value) {
  if (value == null || value is String) return value as String?;
  throw const FormatException('invalid text');
}

/// A `yyyy-mm-dd` of the contract, or none.
String? optionalDay(Object? value) {
  final String? day = optionalText(value);
  if (day == null || parseDay(day) != null) return day;
  throw const FormatException('invalid date');
}

/// One page of a list; `next` asks for the following one.
class PageResult<T> {
  const PageResult(this.items, {this.next, this.total});

  final List<T> items;
  final String? next;

  /// Items of every page, when the server counts them.
  final int? total;
}
