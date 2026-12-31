import 'package:flutter/foundation.dart';

import '../session/session.dart';
import 'api_client.dart';
import 'json.dart';

sealed class LoadState<T> {
  const LoadState();
}

final class Loading<T> extends LoadState<T> {
  const Loading();
}

final class Loaded<T> extends LoadState<T> {
  const Loaded(this.data, {this.failure});

  final T data;

  /// Why the data could not be asked again: it is the one before.
  final ApiFailure? failure;

  bool get throttled => failure?.kind == ApiFailureKind.tooManyRequests;
}

final class Failed<T> extends LoadState<T> {
  const Failed(this.failure);

  final ApiFailure failure;
}

/// The requests of a screen and their outcome.
class LoadController<T> extends ChangeNotifier {
  /// [changes] tells that the data was changed: it is asked again, also while
  /// a request that may have the old data is on its way.
  LoadController(this._fetch, {this._changes}) {
    _changes?.addListener(_changed);
  }

  final Future<T> Function() _fetch;
  final Listenable? _changes;
  int _running = 0;
  LoadState<T> _state = Loading<T>();
  bool _disposed = false;
  int _newest = 0;

  LoadState<T> get state => _state;

  /// A request of the whole data is on its way.
  bool get busy => _running > 0;

  Future<void> load() {
    _set(Loading<T>());
    return _run();
  }

  /// Asks again and keeps what is shown meanwhile. A refusal for too many
  /// requests keeps it afterwards too; any other failure removes it, unless
  /// [keep] is set. A refusal of access always removes it.
  Future<void> refresh({bool keep = false}) async {
    if (_state is! Loading<T>) await _run(keep: keep);
  }

  void _changed() => _run(keep: true);

  /// Only the newest request changes the state, except a refusal of access,
  /// which always removes the data.
  Future<void> _run({bool keep = false}) async {
    final int request = ++_newest;
    _running++;
    _notify();
    LoadState<T> outcome;
    bool refused = false;
    try {
      outcome = Loaded<T>(await _fetch());
    } on ApiFailure catch (failure) {
      refused = failure.kind == ApiFailureKind.forbidden;
      final LoadState<T> shown = _state;
      final bool kept =
          !refused && (keep || failure.kind == ApiFailureKind.tooManyRequests);
      outcome = kept && shown is Loaded<T>
          ? Loaded<T>(shown.data, failure: failure)
          : Failed<T>(failure);
    } on SessionEnded {
      // The page shows the screens without a session: nothing to change here.
      return;
    } finally {
      _running--;
    }
    if (refused || request == _newest) {
      _set(outcome);
    } else {
      _notify();
    }
  }

  void _set(LoadState<T> state) {
    if (_disposed) return;
    _state = state;
    notifyListeners();
  }

  void _notify() {
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    _changes?.removeListener(_changed);
    _disposed = true;
    super.dispose();
  }
}

/// The pages of a list loaded so far.
class Paged<T> {
  const Paged(
    this.items, {
    required this.next,
    required this.total,
    required this.pages,
    this.moreFailure,
  });

  final List<T> items;

  /// Null when the list is complete.
  final String? next;
  final int? total;
  final int pages;

  /// Why the following page could not be loaded.
  final ApiFailure? moreFailure;
}

/// A list that loads page by page, on demand. A refresh asks again for as many
/// pages as are shown.
class PagedController<T> extends LoadController<Paged<T>> {
  factory PagedController({
    required Future<PageResult<T>> Function(String? cursor) page,
    required Object Function(T item) key,
  }) {
    late final PagedController<T> controller;
    return controller = PagedController<T>._(
      () => controller._collect(),
      page,
      key,
    );
  }

  PagedController._(super.fetch, this._page, this._key);

  final Future<PageResult<T>> Function(String? cursor) _page;
  final Object Function(T item) _key;
  bool _loadingMore = false;

  Future<Paged<T>> _collect() async {
    final LoadState<Paged<T>> shown = state;
    final int wanted = shown is Loaded<Paged<T>> ? shown.data.pages : 1;
    Paged<T> list = _added(
      Paged<T>(<T>[], next: null, total: null, pages: 0),
      await _page(null),
      null,
    );
    while (list.pages < wanted && list.next != null) {
      list = _added(list, await _page(list.next), list.next);
    }
    return list;
  }

  /// A row that moved between two requests is not shown twice.
  Paged<T> _added(Paged<T> list, PageResult<T> page, String? cursor) {
    // A server that repeats a cursor would be asked without end.
    if (cursor != null && page.next == cursor) {
      throw const ApiFailure(ApiFailureKind.unexpected);
    }
    final Set<Object> known = list.items.map(_key).toSet();
    return Paged<T>(
      <T>[
        ...list.items,
        ...page.items.where((T item) => known.add(_key(item))),
      ],
      next: page.next,
      total: page.total,
      pages: list.pages + 1,
    );
  }

  Future<void> loadMore() async {
    final LoadState<Paged<T>> shown = state;
    // Not while the list is asked again: its pages would not be of one read.
    if (_loadingMore || busy || shown is! Loaded<Paged<T>>) return;
    final String? cursor = shown.data.next;
    if (cursor == null) return;
    _loadingMore = true;
    final int request = _newest;
    LoadState<Paged<T>> outcome;
    try {
      if (shown.data.moreFailure != null) _set(_moreState(shown, null));
      outcome = Loaded<Paged<T>>(
        _added(shown.data, await _page(cursor), cursor),
        failure: shown.failure,
      );
    } on ApiFailure catch (failure) {
      outcome = failure.kind == ApiFailureKind.forbidden
          ? Failed<Paged<T>>(failure)
          : _moreState(shown, failure);
    } on SessionEnded {
      return;
    } finally {
      _loadingMore = false;
    }
    // The list was loaded anew, or is being loaded: this page belongs to the
    // old one. A refusal of access removes the data whatever its order.
    final LoadState<Paged<T>> current = state;
    final bool same =
        current is Loaded<Paged<T>> &&
        identical(current.data.items, shown.data.items);
    if (outcome is Failed<Paged<T>> || (request == _newest && same)) {
      _set(outcome);
    } else {
      _notify();
    }
  }

  Loaded<Paged<T>> _moreState(Loaded<Paged<T>> shown, ApiFailure? failure) {
    final Paged<T> list = shown.data;
    return Loaded<Paged<T>>(
      Paged<T>(
        list.items,
        next: list.next,
        total: list.total,
        pages: list.pages,
        moreFailure: failure,
      ),
      failure: shown.failure,
    );
  }
}
