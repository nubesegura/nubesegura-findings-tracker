/// What a write of exceptions or marks ended in (design 3.1).
library;

import 'exception_rules.dart';
import 'exceptions.dart';

sealed class WriteOutcome {
  const WriteOutcome();
}

final class WriteDone extends WriteOutcome {
  const WriteDone(this.entry);

  final ExceptionEntry entry;
}

/// An equal one is in force.
final class WriteDuplicate extends WriteOutcome {
  const WriteDuplicate(this.id, this.lastDay, {this.ignored = false});

  final String id;
  final String? lastDay;

  /// The equal record is one that the hooks do not use: it cannot be changed.
  final bool ignored;
}

/// The shown version is old; these are the present values.
final class WriteChanged extends WriteOutcome {
  const WriteChanged(this.entry);

  final ExceptionEntry entry;
}

/// The finding to mark is already covered.
final class WriteCovered extends WriteOutcome {
  const WriteCovered(this.id);

  final String id;
}

/// The server refused some fields, by their names in the contract.
final class WriteInvalid extends WriteOutcome {
  const WriteInvalid(this.fields);

  final Map<String, Problem> fields;
}

/// The server said that nothing changed, or could not read the request.
final class WriteRefused extends WriteOutcome {
  const WriteRefused({this.reference});

  final String? reference;
}

final class WriteNotFound extends WriteOutcome {
  const WriteNotFound();
}

final class WriteForbidden extends WriteOutcome {
  const WriteForbidden();
}

/// It may have changed: the page never says that nothing did.
final class WriteNotConfirmed extends WriteOutcome {
  const WriteNotConfirmed({this.reference});

  final String? reference;
}

/// The outcome of an answer. Whatever is not exactly of the contract is
/// [WriteNotConfirmed], as it can come after the write.
WriteOutcome readWrite(int status, Object? body) {
  final Map<String, Object?> json = body is Map<String, Object?>
      ? body
      : const <String, Object?>{};
  final Object? reference = json['reference'];
  final String? named = reference is String ? reference : null;
  try {
    return switch ((status, json['code'])) {
      (200 || 201, _) => WriteDone(ExceptionEntry.fromJson(json)),
      (400 || 413 || 415, 'bad_request') => const WriteRefused(),
      (404, 'not_found') => const WriteNotFound(),
      (409, 'duplicate') => _duplicate(json),
      (409, 'changed') => WriteChanged(
        ExceptionEntry.fromJson(json['exception']),
      ),
      (409, 'covered') => WriteCovered(_id(json['id'])),
      (422, 'not_valid') => _invalid(json['fields']),
      (503, 'unavailable') => WriteRefused(reference: named),
      _ => WriteNotConfirmed(reference: named),
    };
  } on FormatException {
    return WriteNotConfirmed(reference: named);
  }
}

String _id(Object? value) {
  if (value is String && exceptionIdPattern.hasMatch(value)) return value;
  throw const FormatException('invalid id');
}

WriteDuplicate _duplicate(Map<String, Object?> json) {
  final Object? lastDay = json['last_day'];
  return WriteDuplicate(
    _id(json['id']),
    lastDay is String && parseDay(lastDay) != null ? lastDay : null,
    ignored: json['state'] == 'not_valid',
  );
}

/// An unknown word for a field is shown as a wrong value.
WriteInvalid _invalid(Object? fields) {
  if (fields is! Map<String, Object?>) {
    throw const FormatException('invalid fields');
  }
  return WriteInvalid(<String, Problem>{
    for (final MapEntry<String, Object?> field in fields.entries)
      field.key: Problem.values.firstWhere(
        (Problem problem) => problem.wire == field.value,
        orElse: () => Problem.format,
      ),
  });
}
