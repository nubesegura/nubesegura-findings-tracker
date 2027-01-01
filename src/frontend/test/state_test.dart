import 'dart:async';

import 'package:findings_tracker/api/api_client.dart';
import 'package:findings_tracker/api/json.dart';
import 'package:findings_tracker/api/load_controller.dart';
import 'package:findings_tracker/api/state.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/fakes.dart';

Object? answer(List<Object?> repositories) => <String, Object?>{
  'repositories': repositories,
};

void main() {
  test('the answer keeps the order and the values of the server', () {
    final RepositoriesState state = RepositoriesState.fromJson(
      answer(sampleRepositories()),
    );

    expect(
      state.repositories.map((RepositoryStatus r) => r.state),
      // The samples have no covered findings.
      RepositoryState.values.where(
        (RepositoryState s) => s != RepositoryState.noOpenFindings,
      ),
    );
    final RepositoryStatus web = state.repositories.first;
    expect(web.id, 900001);
    expect(web.open, <Severity, int>{
      Severity.critical: 1,
      Severity.high: 1,
      Severity.medium: 0,
      Severity.low: 0,
      Severity.informational: 0,
      Severity.noSeverity: 1,
    });
    expect(web.tools.first.lastScanAt, DateTime.utc(2026, 12, 22, 10, 5));
    expect(state.repositories[2].tools[2].lastScanAt, isNull);
    expect(state.repositories.last.tools[1].oldByDays, 42);
  });

  test('a date with a numeric UTC offset is accepted', () {
    final Map<String, Object?> scanned = repository(
      'demo',
      'no_findings',
      tools: <Object?>[
        tool('checkov', 'finished', at: '2026-12-22T10:05:00.123456+00:00'),
      ],
    );

    final RepositoriesState state = RepositoriesState.fromJson(
      answer(<Object?>[scanned]),
    );

    expect(state.repositories.single.tools.single.lastScanAt!.isUtc, isTrue);
  });

  test('an answer out of the contract is refused, never guessed', () {
    final Map<String, Object?> good = repository('demo', 'no_findings');
    for (final Map<String, Object?> bad in <Map<String, Object?>>[
      <String, Object?>{...good, 'state': 'clean'},
      <String, Object?>{...good, 'name': 7},
      <String, Object?>{...good, 'repository_id': '1'},
      <String, Object?>{
        ...good,
        'open_by_severity': <String, int>{'critical': 1},
      },
      <String, Object?>{
        ...good,
        'tools': <Object?>[tool('other', 'finished')],
      },
      <String, Object?>{
        ...good,
        'tools': <Object?>[tool('checkov', 'finished')],
      },
      <String, Object?>{
        ...good,
        'tools': <Object?>[
          tool('checkov', 'finished', at: '2026-12-22T10:05:00'),
        ],
      },
    ]) {
      expect(
        () => RepositoriesState.fromJson(answer(<Object?>[bad])),
        throwsFormatException,
        reason: '$bad',
      );
    }
    expect(
      () => RepositoriesState.fromJson(<Object?>[]),
      throwsFormatException,
    );
  });

  test('a 403 clears the data also when it answers an older request', () async {
    final List<Completer<int>> requests = <Completer<int>>[];
    final LoadController<int> controller = LoadController<int>(() {
      requests.add(Completer<int>());
      return requests.last.future;
    });
    addTearDown(controller.dispose);
    final Future<void> first = controller.load();
    requests[0].complete(1);
    await first;

    final Future<void> older = controller.refresh();
    final Future<void> newer = controller.refresh();
    requests[2].completeError(const ApiFailure(ApiFailureKind.tooManyRequests));
    await newer;
    requests[1].completeError(const ApiFailure(ApiFailureKind.forbidden));
    await older;

    expect(
      controller.state,
      isA<Failed<int>>().having(
        (Failed<int> s) => s.failure.kind,
        'kind',
        ApiFailureKind.forbidden,
      ),
    );
  });

  test('only a 429 keeps what was loaded', () async {
    ApiFailureKind? next;
    final LoadController<int> controller = LoadController<int>(() async {
      if (next != null) throw ApiFailure(next);
      return 1;
    });
    addTearDown(controller.dispose);
    await controller.load();

    next = ApiFailureKind.tooManyRequests;
    await controller.refresh();
    expect(
      controller.state,
      isA<Loaded<int>>().having(
        (Loaded<int> s) => s.throttled,
        'throttled',
        isTrue,
      ),
    );

    for (final ApiFailureKind kind in <ApiFailureKind>[
      ApiFailureKind.forbidden,
      ApiFailureKind.unexpected,
    ]) {
      next = null;
      await controller.load();
      next = kind;
      await controller.refresh();
      expect(controller.state, isA<Failed<int>>(), reason: kind.name);
    }
  });

  test('a following page never brings back rows that were refreshed', () async {
    final List<Completer<PageResult<String>>> requests =
        <Completer<PageResult<String>>>[];
    final PagedController<String> list = PagedController<String>(
      page: (String? cursor) {
        requests.add(Completer<PageResult<String>>());
        return requests.last.future;
      },
      key: (String row) => row,
    );
    final Future<void> first = list.load();
    requests[0].complete(
      const PageResult<String>(<String>['old-1'], next: 'a'),
    );
    await first;

    // The following page is on its way when the refresh starts.
    final Future<void> more = list.loadMore();
    final Future<void> refresh = list.refresh();
    requests[2].complete(const PageResult<String>(<String>['fresh-1']));
    await refresh;
    requests[1].complete(const PageResult<String>(<String>['old-2']));
    await more;

    expect((list.state as Loaded<Paged<String>>).data.items, <String>[
      'fresh-1',
    ]);
  });

  test('no following page is asked while the list is asked again', () async {
    final List<Completer<PageResult<String>>> requests =
        <Completer<PageResult<String>>>[];
    final PagedController<String> list = PagedController<String>(
      page: (String? cursor) {
        requests.add(Completer<PageResult<String>>());
        return requests.last.future;
      },
      key: (String row) => row,
    );
    addTearDown(list.dispose);
    final Future<void> first = list.load();
    requests[0].complete(
      const PageResult<String>(<String>['old-1'], next: 'a'),
    );
    await first;

    final Future<void> refresh = list.refresh(keep: true);
    await list.loadMore();
    expect(requests, hasLength(2));
    requests[1].completeError(const ApiFailure(ApiFailureKind.unexpected));
    await refresh;

    final Future<void> more = list.loadMore();
    requests[2].complete(const PageResult<String>(<String>['old-2']));
    await more;
    expect((list.state as Loaded<Paged<String>>).data.items, <String>[
      'old-1',
      'old-2',
    ]);
  });

  group('a list told that its data changed', () {
    late ValueNotifier<int> changes;
    late LoadController<int> controller;
    ApiFailureKind? next;
    int fetched = 0;

    setUp(() async {
      next = null;
      fetched = 0;
      changes = ValueNotifier<int>(0);
      controller = LoadController<int>(() async {
        fetched++;
        if (next case final ApiFailureKind kind) throw ApiFailure(kind);
        return 1;
      }, changes: changes);
      await controller.load();
    });

    test('keeps the data when that read fails', () async {
      addTearDown(controller.dispose);
      next = ApiFailureKind.unexpected;
      changes.value++;
      await pumpEventQueue();
      expect(fetched, 2);
      expect(controller.state, isA<Loaded<int>>());
    });

    test('removes them after a refusal of access, also when kept', () async {
      addTearDown(controller.dispose);
      next = ApiFailureKind.forbidden;
      await controller.refresh(keep: true);
      expect(controller.state, isA<Failed<int>>());
    });

    test('asks no more once it is gone', () async {
      controller.dispose();
      changes.value++;
      await pumpEventQueue();
      expect(fetched, 1);
    });
  });
}
