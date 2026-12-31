import 'dart:async';
import 'dart:js_interop';
import 'dart:typed_data';

import 'package:web/web.dart' as web;

import 'browser.dart';
import 'return_address.dart';

class WebBrowser implements Browser {
  /// A page restored by "Back" keeps what it showed before, so it is loaded
  /// again.
  WebBrowser() {
    web.window.addEventListener(
      'pageshow',
      ((web.Event event) {
        if ((event as web.PageTransitionEvent).persisted) reload();
      }).toJS,
    );
    // The router cannot report an address whose encoding is not text. This
    // runs before it reads one typed with the page open.
    web.window.addEventListener(
      'popstate',
      ((web.Event _) {
        if (!isReadable(Uri.parse(location.fragment))) {
          web.window.history.replaceState(
            web.window.history.state,
            '',
            '${location.origin}/#$repositoriesPath',
          );
        }
      }).toJS,
    );
  }

  static const String _key = 'findings-tracker.login';
  final web.BroadcastChannel _channel = web.BroadcastChannel(
    'findings-tracker.session',
  );

  static final web.EventListener _beforeUnload = ((web.Event event) {
    event.preventDefault();
  }).toJS;

  /// The same listener is added once, however often it is asked.
  @override
  void askBeforeLeaving({required bool ask}) => ask
      ? web.window.addEventListener('beforeunload', _beforeUnload)
      : web.window.removeEventListener('beforeunload', _beforeUnload);

  @override
  void saveFile(String name, Uint8List bytes) {
    final String url = web.URL.createObjectURL(
      web.Blob(
        <JSUint8Array>[bytes.toJS].toJS,
        web.BlobPropertyBag(type: 'application/json'),
      ),
    );
    web.HTMLAnchorElement()
      ..href = url
      ..download = name
      ..click();
    // Later, so that the browser has read it.
    Timer(const Duration(minutes: 1), () => web.URL.revokeObjectURL(url));
  }

  @override
  void announceSignOut() => _channel.postMessage('sign-out'.toJS);

  @override
  void onSignOutElsewhere(void Function() listener) {
    _channel.onmessage = ((web.MessageEvent _) => listener()).toJS;
  }

  @override
  Uri get location => Uri.parse(web.window.location.href);

  @override
  void replaceAddress(Uri address) {
    web.window.history.replaceState(null, '', address.toString());
  }

  @override
  void leaveTo(Uri address) => web.window.location.replace(address.toString());

  @override
  void openTab(Uri address) {
    web.window.open(address.toString(), '_blank', 'noopener,noreferrer');
  }

  void reload() => web.window.location.reload();

  @override
  String? readPending() => web.window.sessionStorage.getItem(_key);

  @override
  void writePending(String value) {
    web.window.sessionStorage.setItem(_key, value);
  }

  @override
  void clearPending() => web.window.sessionStorage.removeItem(_key);
}
