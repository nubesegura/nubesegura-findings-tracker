/// The registration of exceptions of hooks (design-hooks 5.3): one request for
/// each account and Region, sent one at a time, each with its own result.
library;

import 'exception_rules.dart';
import 'writes.dart';

/// The most requests of one submission.
const int maxCombinations = 10;

final RegExp _account = RegExp(r'^[0-9]{12}$');
final RegExp _stack = RegExp(r'^[A-Za-z][A-Za-z0-9-]{0,127}$');
final RegExp _logicalId = RegExp(r'^[A-Za-z0-9]{1,255}$');
final RegExp _stackSetInstance = RegExp(
  r'^(StackSet-.+)-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$',
);
final RegExp _nestedEnding = RegExp(r'^.+-[A-Za-z0-9]+-[A-Z0-9]{8,14}$');

Problem? accountProblem(String value) => _check(_account, value);

Problem? stackProblem(String value) => _check(_stack, value);

Problem? logicalIdProblem(String value) => _check(_logicalId, value);

Problem? _check(RegExp pattern, String value) {
  if (value.isEmpty) return Problem.required;
  if (value.contains('*') || value.contains('?')) return Problem.wildcard;
  return pattern.hasMatch(value) ? null : Problem.format;
}

/// The hooks look up an instance of a StackSet without its random ending. It is
/// removed here, so the review shows the name that is stored.
String storedStackName(String name) =>
    _stackSetInstance.firstMatch(name)?.group(1) ?? name;

/// The stored name ends like a nested stack, which the hooks look up without
/// that ending. Only a warning: another stack can have such a name. The rule is
/// the one of the loader of the hooks.
bool looksNested(String name) =>
    storedStackName(name) == name && _nestedEnding.hasMatch(name);

/// The requests of a submission, by account and then by Region. Without a
/// [logicalId] they cover the complete stack.
List<Map<String, Object?>> hookRequests({
  required List<String> accounts,
  required List<String> regions,
  required String stackName,
  required String control,
  required String? logicalId,
  required String lastDay,
  required String reason,
}) => <Map<String, Object?>>[
  for (final String account in accounts)
    for (final String region in regions)
      Map<String, Object?>.unmodifiable(<String, Object?>{
        'type': 'hook',
        'account_id': account,
        'region': region,
        'stack_name': storedStackName(stackName),
        'control': control,
        'logical_id': ?logicalId,
        'last_day': lastDay,
        'reason': reason,
      }),
];

enum LineState { registered, notRegistered, notConfirmed, notSent }

/// One request and what is known of it.
class HookLine {
  HookLine(this.body);

  /// The reviewed request, sent as it is.
  final Map<String, Object?> body;

  /// Of the last attempt; null while it was not sent.
  WriteOutcome? outcome;

  /// An attempt had no clear answer: it may have been saved.
  bool _unclear = false;

  String get account => body['account_id']! as String;

  String get region => body['region']! as String;

  bool get unclear => _unclear;

  LineState get state => switch (outcome) {
    WriteDone() => LineState.registered,
    _ when _unclear => LineState.notConfirmed,
    null => LineState.notSent,
    _ => LineState.notRegistered,
  };

  /// Whether sending it again can give another answer. It is safe: the server
  /// registers only where no exception is in force.
  bool get retryable =>
      outcome == null ||
      outcome is WriteNotConfirmed ||
      outcome is WriteRefused;
}

/// A submission, from its review to its result.
class HookBatch {
  HookBatch(List<Map<String, Object?>> requests)
    : lines = <HookLine>[for (final body in requests) HookLine(body)];

  final List<HookLine> lines;

  int get registered =>
      lines.where((HookLine l) => l.state == LineState.registered).length;

  int get pending => lines.where((HookLine l) => l.retryable).length;

  /// Something was saved or may have been: the form cannot be edited again.
  bool get settled => lines.any(
    (HookLine l) =>
        l.state == LineState.registered || l.state == LineState.notConfirmed,
  );

  /// Sends what is pending, one at a time. After an answer about that request
  /// alone it goes on; after any other it sends no more.
  Future<void> send(
    Future<WriteOutcome> Function(Map<String, Object?> body) register, {
    required bool Function() stop,
    required void Function(int number, int total) progress,
  }) async {
    final List<HookLine> waiting = lines
        .where((HookLine l) => l.retryable)
        .toList();
    for (final (int index, HookLine line) in waiting.indexed) {
      if (stop()) return;
      progress(index + 1, waiting.length);
      final WriteOutcome outcome = await register(line.body);
      line.outcome = outcome;
      if (outcome is WriteNotConfirmed) line._unclear = true;
      if (outcome is! WriteDone &&
          outcome is! WriteDuplicate &&
          outcome is! WriteInvalid) {
        return;
      }
    }
  }
}
