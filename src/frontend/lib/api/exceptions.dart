/// The answers about exceptions and marks. Every text comes from a person or
/// from a report: it is only shown, never interpreted.
library;

import 'dart:convert';

import 'exception_rules.dart';
import 'findings.dart';
import 'json.dart';
import 'state.dart';

enum ExceptionType {
  hook('hook'),
  checkov('checkov'),
  software('software'),
  falsePositive('false_positive'),
  revoked('revoked');

  const ExceptionType(this.wire);

  final String wire;

  /// A mark has no last day and no change, only its undo.
  bool get isMark => this == falsePositive || this == revoked;
}

/// The types the form registers; the hook type only while the hooks are on.
const List<ExceptionType> formTypes = <ExceptionType>[
  ExceptionType.checkov,
  ExceptionType.software,
  ExceptionType.hook,
];

enum EntryState {
  inForce('in_force'),
  expired('expired'),
  withdrawn('withdrawn'),
  undone('undone'),
  notValid('not_valid');

  const EntryState(this.wire);

  final String wire;
}

/// How long before the last day an exception "expires soon".
const int soonDays = 30;

/// The values of a scope, as texts: only the ones the entry has.
Map<String, String> _scope(Map<String, Object?> scope) => <String, String>{
  for (final MapEntry<String, Object?> value in scope.entries)
    if (value.value != null)
      value.key: switch (value.value) {
        final List<Object?> list => texts(list).join(', '),
        final Object? other => '$other',
      },
};

class ExceptionEntry {
  const ExceptionEntry({
    required this.id,
    required this.type,
    required this.entryState,
    required this.version,
    required this.repositoryId,
    required this.repository,
    required this.scope,
    required this.identifiers,
    required this.lastDay,
    required this.reason,
    required this.createdAt,
    required this.createdBy,
    required this.updatedAt,
    required this.updatedBy,
    required this.findingsCount,
    required this.pipelineUsesIt,
    required this.notice,
    required this.nestedStackName,
  });

  factory ExceptionEntry.fromJson(Object? json) {
    if (json case {
      'id': final String id,
      'type': final String type,
      'state': final String state,
      'version': final String version,
      'repository_id': final int? repositoryId,
      'repository': final String? repository,
      'scope': final Map<String, Object?> scope,
      'reason': final String? reason,
      'created_at': final String? createdAt,
      'created_by': final String? createdBy,
      'updated_at': final String? updatedAt,
      'updated_by': final String? updatedBy,
      'findings_count': final int? findingsCount,
      'pipeline_uses_it': final bool pipelineUsesIt,
    }) {
      // A mark has no last day, so the key may be absent.
      final String? lastDay = optionalDay(json['last_day']);
      final Object? identifiers = scope['identifiers'];
      // The id goes into an address. A hook one starts with `h`, and its writes
      // send its two keys back.
      final bool hook = type == ExceptionType.hook.wire;
      if (!exceptionIdPattern.hasMatch(id) ||
          hook != id.startsWith('h') ||
          (hook &&
              (scope['account_id'] is! String ||
                  scope['exception_key'] is! String))) {
        throw const FormatException('invalid exception');
      }
      return ExceptionEntry(
        id: id,
        type: one(ExceptionType.values, type, (v) => v.wire),
        entryState: one(EntryState.values, state, (v) => v.wire),
        version: version,
        repositoryId: repositoryId,
        repository: repository,
        scope: _scope(scope),
        identifiers: identifiers is List<Object?>
            ? texts(identifiers)
            : const <String>[],
        lastDay: lastDay,
        reason: reason,
        createdAt: createdAt == null ? null : utcDate(createdAt),
        createdBy: createdBy,
        updatedAt: updatedAt == null ? null : utcDate(updatedAt),
        updatedBy: updatedBy,
        findingsCount: findingsCount == null ? null : count(findingsCount),
        pipelineUsesIt: pipelineUsesIt,
        notice: optionalText(json['notice']),
        // A warning that is not known here is left out, whatever it is.
        nestedStackName: json['warning'] == 'nested_stack_name',
      );
    }
    throw const FormatException('invalid exception');
  }

  final String id;
  final ExceptionType type;

  /// As the server said it; see [stateAt].
  final EntryState entryState;

  /// Opaque: sent back with every change.
  final String version;
  final int? repositoryId;
  final String? repository;

  /// What it covers, by the names of the contract.
  final Map<String, String> scope;
  final List<String> identifiers;
  final String? lastDay;
  final String? reason;
  final DateTime? createdAt;
  final String? createdBy;
  final DateTime? updatedAt;
  final String? updatedBy;

  /// Null when the findings of this type do not come here.
  final int? findingsCount;
  final bool pipelineUsesIt;

  /// `sent` or `not_sent`, only right after a write.
  final String? notice;

  bool get emailNotSent => notice == 'not_sent';

  /// Only right after a registration of a hook: it was saved, but the hooks may
  /// never look up this stack name.
  final bool nestedStackName;

  bool get isHook => type == ExceptionType.hook;

  /// The control of a Checkov or hook exception.
  String? get control => scope['rule'] ?? scope['control'];

  /// What names it: the vulnerability, or else the control, or else the key of
  /// a record that the hooks never ask for.
  String get title =>
      identifiers.firstOrNull ?? control ?? scope['exception_key'] ?? type.wire;

  /// What it applies to, under the title.
  String? get subject {
    if (!isHook) {
      return scope['package'] ?? scope['resource'] ?? scope['file'];
    }
    final String? stack = scope['stack_name'];
    if (stack == null) return null;
    return <String>[stack, ?scope['logical_id']].join(' · ');
  }

  /// What a change or a withdrawal names it with.
  Map<String, Object?> get writeKeys => <String, Object?>{
    'version': version,
    if (isHook)
      'scope': <String, Object?>{
        'account_id': scope['account_id'],
        'exception_key': scope['exception_key'],
      },
  };

  /// It ends at 00:00 UTC after its last day, without asking again.
  EntryState stateAt(DateTime now) =>
      entryState == EntryState.inForce &&
          lastDay != null &&
          daysUntil(lastDay!, now) < 0
      ? EntryState.expired
      : entryState;

  bool expiresSoon(DateTime now) =>
      lastDay != null &&
      stateAt(now) == EntryState.inForce &&
      daysUntil(lastDay!, now) <= soonDays;
}

/// An identifier that says nothing about the exception; `h` marks a hook one.
final RegExp exceptionIdPattern = RegExp(r'^h?[0-9a-f]{32}$');

enum HooksSource { ok, unavailable, off }

class ExceptionList {
  const ExceptionList({
    required this.hooks,
    required this.entries,
    this.unread = 0,
    this.hooksWritable = false,
  });

  factory ExceptionList.fromJson(Object? json) {
    if (json case {
      'hooks': final String hooks,
      'exceptions': final List<Object?> entries,
    }) {
      // One entry that cannot be read never hides the others.
      final List<ExceptionEntry> read = <ExceptionEntry>[];
      for (final Object? entry in entries) {
        try {
          read.add(ExceptionEntry.fromJson(entry));
        } on FormatException {
          continue;
        }
      }
      return ExceptionList(
        hooks: one(HooksSource.values, hooks, (v) => v.name),
        entries: read,
        unread: entries.length - read.length,
        hooksWritable: json['hooks_writable'] == true,
      );
    }
    throw const FormatException('invalid exceptions');
  }

  final HooksSource hooks;

  /// In the order of the server.
  final List<ExceptionEntry> entries;

  /// The entries that could not be read.
  final int unread;

  /// Whether the portal can write the exceptions of hooks.
  final bool hooksWritable;
}

/// One line of the audit of an exception.
class AuditRecord {
  const AuditRecord({
    required this.action,
    required this.at,
    required this.by,
    required this.result,
    required this.before,
    required this.after,
  });

  factory AuditRecord.fromJson(Object? json) {
    if (json case {
      'action': final String action,
      'at': final String at,
      'by': final String by,
    }) {
      return AuditRecord(
        action: action,
        at: utcDate(at),
        by: by,
        result: optionalText(json['result']),
        before: _values(json['before']),
        after: _values(json['after']),
      );
    }
    throw const FormatException('invalid audit');
  }

  /// The two values a change can touch.
  static Map<String, String> _values(Object? record) =>
      record is Map<String, Object?>
      ? <String, String>{
          for (final String name in <String>['last_day', 'reason'])
            if (record[name] case final String value) name: value,
        }
      : const <String, String>{};

  final String action;
  final DateTime at;
  final String by;

  /// `done`, `refused` or `not_confirmed`; null when no result was written.
  final String? result;
  final Map<String, String> before;
  final Map<String, String> after;
}

class ExceptionDetail {
  const ExceptionDetail({
    required this.entry,
    required this.findings,
    required this.audit,
  });

  factory ExceptionDetail.fromJson(Object? json) {
    if (json case {
      'findings': final List<Object?> findings,
      'audit': final List<Object?> audit,
    }) {
      return ExceptionDetail(
        entry: ExceptionEntry.fromJson(json),
        findings: findings.map(Finding.fromJson).toList(),
        audit: audit.map(AuditRecord.fromJson).toList(),
      );
    }
    throw const FormatException('invalid exception detail');
  }

  final ExceptionEntry entry;
  final List<Finding> findings;
  final List<AuditRecord> audit;
}

class FormRepository {
  const FormRepository(
    this.id,
    this.name, {
    required this.branch,
    required this.tools,
  });

  factory FormRepository.fromJson(Object? json) {
    if (json case {
      'repository_id': final int id,
      'repository': final String? name,
      'branch': final String? branch,
      'tools': final List<Object?> tools,
    }) {
      return FormRepository(id, name, branch: branch, tools: texts(tools));
    }
    throw const FormatException('invalid repository');
  }

  final int id;
  final String? name;

  /// The branch it sends its reports from.
  final String? branch;

  /// The tools it sends.
  final List<String> tools;
}

/// What the form offers.
class FormOptions {
  const FormOptions({required this.repositories, required this.checkovRules});

  factory FormOptions.fromJson(Object? json) {
    if (json case {
      'repositories': final List<Object?> repositories,
      'checkov_rules': final List<Object?> rules,
    }) {
      return FormOptions(
        repositories: repositories.map(FormRepository.fromJson).toList(),
        checkovRules: texts(rules),
      );
    }
    throw const FormatException('invalid form');
  }

  final List<FormRepository> repositories;
  final List<String> checkovRules;
}

/// What would be registered and what it would cover now.
class Review {
  const Review({
    required this.identifiers,
    required this.findings,
    required this.total,
  });

  factory Review.fromJson(Object? json) {
    if (json case {
      'scope': final Map<String, Object?> scope,
      'findings': final List<Object?> findings,
      'total': final int total,
    }) {
      final Object? identifiers = scope['identifiers'];
      return Review(
        identifiers: identifiers is List<Object?>
            ? texts(identifiers)
            : const <String>[],
        findings: findings.map(Finding.fromJson).toList(),
        total: count(total),
      );
    }
    throw const FormatException('invalid review');
  }

  /// Every identifier a software exception would have.
  final List<String> identifiers;
  final List<Finding> findings;
  final int total;
}

enum StateFilter { inForce, expired, withdrawn, notValid, all }

/// The search and filters of the exceptions. They are confidential, so they
/// only live in memory, never in the address.
class ExceptionQuery {
  const ExceptionQuery({
    this.text = '',
    this.type,
    this.repository,
    this.control,
    this.account,
    this.state = StateFilter.inForce,
  });

  final String text;
  final ExceptionType? type;
  final int? repository;
  final String? control;
  final String? account;
  final StateFilter state;

  /// Conditions that differ from the list as it starts.
  int get active =>
      <Object?>[type, repository, control, account].nonNulls.length +
      (state == StateFilter.inForce ? 0 : 1);

  bool get isEmpty => text.isEmpty && active == 0;

  ExceptionQuery copy({
    String? text,
    ExceptionType? Function()? type,
    int? Function()? repository,
    String? Function()? control,
    String? Function()? account,
    StateFilter? state,
  }) => ExceptionQuery(
    text: text ?? this.text,
    type: type == null ? this.type : type(),
    repository: repository == null ? this.repository : repository(),
    control: control == null ? this.control : control(),
    account: account == null ? this.account : account(),
    state: state ?? this.state,
  );

  bool _inState(EntryState entry) => switch (state) {
    StateFilter.inForce => entry == EntryState.inForce,
    StateFilter.expired => entry == EntryState.expired,
    StateFilter.withdrawn =>
      entry == EntryState.withdrawn || entry == EntryState.undone,
    StateFilter.notValid => entry == EntryState.notValid,
    StateFilter.all => true,
  };

  /// The entries that meet the text and every filter, in the given order.
  List<ExceptionEntry> apply(List<ExceptionEntry> entries, DateTime now) {
    final String needle = text.trim().toLowerCase();
    return entries.where((ExceptionEntry entry) {
      return _inState(entry.stateAt(now)) &&
          (type == null || entry.type == type) &&
          (repository == null || entry.repositoryId == repository) &&
          (control == null || entry.control == control) &&
          (account == null || entry.scope['account_id'] == account) &&
          (needle.isEmpty ||
              <String?>[
                entry.reason,
                entry.createdBy,
                entry.repository,
                ...entry.scope.values,
              ].nonNulls.any(
                (String value) => value.toLowerCase().contains(needle),
              ));
    }).toList();
  }
}

/// A finding as a scan printed it, to mark one that is not in this portal.
class PastedFinding {
  const PastedFinding({
    required this.json,
    required this.tool,
    required this.count,
  });

  /// The text is the finding or the whole line of the scan; null otherwise.
  static PastedFinding? parse(String text) {
    Object? value;
    try {
      value = jsonDecode(text.trim());
    } on FormatException {
      return null;
    }
    if (value case {'finding': final Map<String, Object?> inner}) {
      value = inner;
    }
    if (value case {'version': 1, 'tool': final String tool}
        when value is Map<String, Object?>) {
      final Tool? known = Tool.values.where((t) => t.wire == tool).firstOrNull;
      // A finding of an image is never marked.
      if (known == null || known == Tool.ecr) return null;
      final Object? count = value['count'];
      return PastedFinding(
        json: value,
        tool: known,
        count: count is int ? count : null,
      );
    }
    return null;
  }

  /// Sent as it is: the server checks every value.
  final Map<String, Object?> json;
  final Tool tool;
  final int? count;
}
