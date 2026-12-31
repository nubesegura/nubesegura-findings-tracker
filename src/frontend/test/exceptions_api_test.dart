import 'package:findings_tracker/api/exception_rules.dart';
import 'package:findings_tracker/api/exceptions.dart';
import 'package:findings_tracker/api/findings.dart';
import 'package:findings_tracker/api/state.dart';
import 'package:findings_tracker/api/writes.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/exceptions.dart';

WriteOutcome read((int, Object?) answer) => readWrite(answer.$1, answer.$2);

void main() {
  test('the shared answers are read as they are', () {
    final ExceptionList list = ExceptionList.fromJson(shared('list'));
    expect(list.hooks, HooksSource.off);
    expect(
      list.entries.map((ExceptionEntry e) => e.type),
      // The hook ones have their own file.
      containsAll(ExceptionType.values.where((t) => t != ExceptionType.hook)),
    );
    expect(list.entries[1].title, 'generic-api-key');
    expect(list.entries[1].scope['line'], '12');

    final ExceptionDetail detail = ExceptionDetail.fromJson(shared('detail'));
    expect(detail.findings.single.cover!.until, '2030-02-15');
    expect(detail.audit.single.after['last_day'], '2030-02-15');

    final FormOptions form = FormOptions.fromJson(shared('form'));
    expect(form.repositories.first.branch, 'main');
    expect(Review.fromJson(shared('review')).total, 1);

    final List<Finding> findings = findingsFromJson(shared('findings')).items;
    expect(findings.single.status, FindingStatus.accepted);
    final Finding revoked = findingsFromJson(shared('findings_revoked'))
        .items
        .first;
    expect(revoked.status, FindingStatus.revoked);
    expect(revoked.cover!.until, isNull);
    expect(findingsFromJson(shared('findings_open')).items.first.cover, isNull);
    expect(
      FindingDetail.fromJson(shared('finding')).history.last.commit,
      isNull,
    );

    final RepositoryStatus web = RepositoriesState.fromJson(shared('state'))
        .repositories
        .singleWhere((RepositoryStatus r) => r.name == 'demo-web');
    expect(web.state, RepositoryState.noOpenFindings);
    expect((web.accepted, web.falsePositives, web.revoked), (1, 0, 1));
  });

  test('a list filters by state, type, control and text', () {
    final List<ExceptionEntry> entries = ExceptionList.fromJson(shared('list'))
        .entries;
    final DateTime now = DateTime.utc(2030, 1, 21);
    List<String> ids(ExceptionQuery query) => <String>[
      for (final ExceptionEntry e in query.apply(entries, now)) e.id[0],
    ];

    expect(ids(const ExceptionQuery()), <String>['1', '2']);
    expect(ids(const ExceptionQuery(state: StateFilter.expired)), <String>[
      '3',
    ]);
    expect(ids(const ExceptionQuery(state: StateFilter.withdrawn)), <String>[
      '4',
      '5',
    ]);
    expect(ids(const ExceptionQuery(type: ExceptionType.revoked)), <String>[
      '2',
    ]);
    expect(
      ids(
        const ExceptionQuery(control: 'SC-AWS-S3-002', state: StateFilter.all),
      ),
      <String>['3'],
    );
    expect(ids(const ExceptionQuery(text: 'SampleLib')), <String>['1']);
    // It ends at 00:00 UTC after its last day, without asking again.
    expect(
      entries.first.stateAt(DateTime.utc(2030, 2, 15, 23, 59)),
      EntryState.inForce,
    );
    expect(
      entries.first.stateAt(DateTime.utc(2030, 2, 16)),
      EntryState.expired,
    );
  });

  test('180 days pass and 181 do not', () {
    final DateTime now = DateTime.utc(2030, 1, 21, 23);
    final String last = quickDurations(now)[QuickDuration.maximum]!;
    expect(last, '2030-07-20');
    expect(dateProblem(last, now), isNull);
    expect(dateProblem('2030-07-21', now), Problem.afterLastDate);
    expect(dateProblem('2030-01-20', now), Problem.beforeFirstDate);
    expect(dateProblem('2030-02-30', now), Problem.notADate);
    expect(dateProblem('', now), Problem.required);
  });

  test('the values are checked as the server does', () {
    expect(reasonProblem('  short  '), Problem.tooShort);
    expect(reasonProblem('two lines\nof a reason'), Problem.multiline);
    expect(reasonProblem('hidden \u200B character'), Problem.hiddenCharacter);
    expect(reasonProblem('x' * 501), Problem.tooLong);
    expect(reasonProblem('No fixed version yet.'), isNull);
    expect(packageProblem('sample*'), Problem.wildcard);
    expect(vulnerabilityProblem('a b'), Problem.format);
    expect(branchProblem('*'), isNull);
    expect(resourceProblem(''), isNull);
    expect(resourceProblem('AWS::S3::Bucket.?'), Problem.wildcard);
  });

  test('each refusal of a write is told apart', () {
    expect(read(answer('writes', 'register')), isA<WriteDone>());
    expect(read(answer('errors', 'bad_request')), isA<WriteRefused>());
    expect(read(answer('errors', 'not_found')), isA<WriteNotFound>());
    expect(read(answer('errors', 'duplicate')), isA<WriteDuplicate>());
    expect(
      (read(answer('errors', 'changed')) as WriteChanged).entry.version,
      '2',
    );
    expect(read(answer('errors', 'covered')), isA<WriteCovered>());
    expect(
      (read(answer('errors', 'not_valid')) as WriteInvalid).fields,
      <String, Problem>{
        'last_day': Problem.afterLastDate,
        'reason': Problem.tooShort,
      },
    );
    expect(read(answer('errors', 'unavailable')), isA<WriteRefused>());
  });

  test('every shared answer of a write is done', () {
    for (final String name in shared('writes').keys) {
      expect(read(answer('writes', name)), isA<WriteDone>(), reason: name);
    }
  });

  test('any other answer to a write may have changed something', () {
    for (final (int, Object?) other in <(int, Object?)>[
      answer('errors', 'not_confirmed'),
      (503, <String, Object?>{'message': 'Service Unavailable'}),
      (503, null),
      (502, null),
      (429, null),
      (200, <String, Object?>{}),
      (409, <String, Object?>{'code': 'duplicate', 'id': '../x'}),
    ]) {
      expect(read(other), isA<WriteNotConfirmed>(), reason: '${other.$1}');
    }
  });

  test('a finding printed by the scan is taken alone or with its line', () {
    const String finding =
        '{"version":1,"tool":"gitleaks","rule":"generic-api-key","count":2}';
    expect(PastedFinding.parse(finding)!.count, 2);
    expect(
      PastedFinding.parse('{"result":"open","finding":$finding}')!.tool,
      Tool.gitleaks,
    );
    for (final String bad in <String>[
      'not json',
      '[]',
      '{"version":2,"tool":"gitleaks"}',
      '{"version":1,"tool":"other"}',
    ]) {
      expect(PastedFinding.parse(bad), isNull, reason: bad);
    }
  });
}
