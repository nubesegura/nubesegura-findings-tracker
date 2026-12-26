import 'package:flutter/foundation.dart';

import '../session/session.dart';
import 'api_client.dart';

sealed class LoadState<T> {
  const LoadState();
}

final class Loading<T> extends LoadState<T> {
  const Loading();
}

final class Loaded<T> extends LoadState<T> {
  const Loaded(this.data, {this.throttled = false});

  final T data;

  /// The last request was refused for too many: the data is the one before.
  final bool throttled;
}

final class Failed<T> extends LoadState<T> {
  const Failed(this.failure);

  final ApiFailure failure;
}

/// The requests of a screen and their outcome.
class LoadController<T> extends ChangeNotifier {
  LoadController(this._fetch);

  final Future<T> Function() _fetch;
  LoadState<T> _state = Loading<T>();
  bool _disposed = false;
  int _newest = 0;

  LoadState<T> get state => _state;

  Future<void> load() {
    _set(Loading<T>());
    return _run();
  }

  /// Asks again and keeps what is shown meanwhile. Only a refusal for too many
  /// requests keeps it afterwards: any other failure removes it.
  Future<void> refresh() async {
    if (_state is! Loading<T>) await _run();
  }

  /// Only the newest request changes the state, except a refusal of access,
  /// which always removes the data.
  Future<void> _run() async {
    final int request = ++_newest;
    LoadState<T> outcome;
    bool refused = false;
    try {
      outcome = Loaded<T>(await _fetch());
    } on ApiFailure catch (failure) {
      refused = failure.kind == ApiFailureKind.forbidden;
      final LoadState<T> shown = _state;
      outcome =
          failure.kind == ApiFailureKind.tooManyRequests && shown is Loaded<T>
          ? Loaded<T>(shown.data, throttled: true)
          : Failed<T>(failure);
    } on SessionEnded {
      // The page shows the screens without a session: nothing to change here.
      return;
    }
    if (refused || request == _newest) _set(outcome);
  }

  void _set(LoadState<T> state) {
    if (_disposed) return;
    _state = state;
    notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }
}
