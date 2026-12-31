import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

import '../config/app_config.dart';
import 'browser.dart';
import 'pkce.dart';
import 'return_address.dart';

enum SessionPhase {
  starting,
  redirecting,
  signedIn,
  signedOut,
  loginFailed,

  /// The session ended with the page open: nothing of it is left.
  ended,
}

/// The session is over: there is no token and there will be none.
class SessionEnded implements Exception {
  const SessionEnded();
}

/// The login service did not answer, so the tokens could not be renewed.
class SessionUnavailable implements Exception {
  const SessionUnavailable({this.tooManyRequests = false});

  final bool tooManyRequests;
}

/// Query of the sign-out address. It must be registered at the login service.
const String signedOutQuery = 'signed-out';

/// Login with authorization code and PKCE. Tokens live only in this object.
class Session extends ChangeNotifier {
  Session({
    required this.config,
    required this.browser,
    required this.client,
    DateTime Function()? now,
    Random? random,
  }) : _now = now ?? DateTime.now,
       _random = random ?? Random.secure() {
    browser.onSignOutElsewhere(_signedOutElsewhere);
  }

  static const String _userPrefix = 'IdentityCenter_';
  static const Duration _renewMargin = Duration(seconds: 30);
  static const Duration _freshLogin = Duration(seconds: 30);
  static const Duration _timeout = Duration(seconds: 15);
  static const String _signedOutKey = 'signed_out';
  static const String _screenKey = 'screen';

  final AppConfig config;
  final Browser browser;
  final http.Client client;
  final DateTime Function() _now;

  /// The moment of the clock of the session, for the dates of a screen.
  DateTime clock() => _now();

  final Random _random;

  SessionPhase _phase = SessionPhase.starting;
  String? _idToken;
  String? _refreshToken;
  DateTime? _expiresAt;
  DateTime? _signedInAt;
  Future<String?>? _renewal;

  /// Advances when the session ends, so answers in flight are dropped.
  int _generation = 0;
  String _userName = '';

  SessionPhase get phase => _phase;

  String get userName => _userName;

  @visibleForTesting
  bool get holdsTokens => _idToken != null || _refreshToken != null;

  /// True just after a login: a rejected token then means a new login would
  /// be rejected too.
  bool get justSignedIn =>
      _signedInAt != null && _now().difference(_signedInAt!) < _freshLogin;

  /// Callback and sign-out address registered for the site: its root.
  Uri get _redirectUri => Uri.parse('${browser.location.origin}/');

  Uri _screen(String path) => Uri.parse('$_redirectUri#$path');

  /// Reads the address the page was loaded with and continues from there.
  Future<void> start() async {
    final Uri address = browser.location;
    final Map<String, String> query;
    try {
      query = address.queryParameters;
    } on FormatException {
      _takePending();
      _failLogin();
      return;
    }
    final Map<String, String> pending = _takePending();

    if (query.containsKey('code') || query.containsKey('error')) {
      final String? code = query['code'];
      final String? verifier = pending['verifier'];
      final String? nonce = pending['nonce'];
      final bool expected =
          pending['state'] != null && query['state'] == pending['state'];
      // Before any wait, so the code and state leave the address at once.
      if (code == null || verifier == null || nonce == null || !expected) {
        _failLogin();
        return;
      }
      final String screen = pending[_screenKey] ?? '';
      browser.replaceAddress(
        _screen(isFindingPath(screen) ? screen : repositoriesPath),
      );
      await _exchange(code, verifier, nonce);
    } else if (pending.containsKey(_signedOutKey) &&
        (query.containsKey(signedOutQuery) ||
            address.fragment == signedOutPath)) {
      browser.replaceAddress(_screen(signedOutPath));
      _enter(SessionPhase.signedOut);
    } else if (address.fragment == loginFailedPath) {
      _enter(SessionPhase.loginFailed);
    } else {
      signIn();
    }
  }

  /// Goes to the login.
  void signIn() {
    final String verifier = randomToken(_random);
    final String state = randomToken(_random);
    final String nonce = randomToken(_random);
    // The address of a finding can be shared: it is opened after the login.
    final String screen = browser.location.fragment;
    browser.writePending(
      jsonEncode(<String, String>{
        'state': state,
        'nonce': nonce,
        'verifier': verifier,
        if (isFindingPath(screen)) _screenKey: screen,
      }),
    );
    _enter(SessionPhase.redirecting);
    browser.leaveTo(
      config.loginBase.replace(
        path: '/oauth2/authorize',
        queryParameters: <String, String>{
          'response_type': 'code',
          'client_id': config.clientId,
          'redirect_uri': '$_redirectUri',
          'scope': 'openid',
          'identity_provider': 'IdentityCenter',
          'state': state,
          'nonce': nonce,
          'code_challenge': codeChallenge(verifier),
          'code_challenge_method': 'S256',
        },
      ),
    );
  }

  /// A token that is valid now, renewed when it is about to expire.
  Future<String> idToken() async {
    _requireSession();
    final DateTime? expiresAt = _expiresAt;
    if (_idToken != null &&
        expiresAt != null &&
        expiresAt.difference(_now()) > _renewMargin) {
      return _idToken!;
    }
    return renew();
  }

  /// Renews the tokens; concurrent callers share one request. When the login
  /// service refuses, the session ends.
  Future<String> renew() async {
    _requireSession();
    final String? token = await (_renewal ??= _refresh().whenComplete(
      () => _renewal = null,
    ));
    if (token != null) return token;
    // The login service refused. Only the first caller reacts.
    if (_phase == SessionPhase.signedIn) {
      _end();
      browser.replaceAddress(_screen(repositoriesPath));
      _enter(SessionPhase.ended);
    }
    throw const SessionEnded();
  }

  /// Gives up after the server rejected tokens that are new. Right after a
  /// login this is a failed login; later, the end of the session.
  void reject() {
    if (_phase != SessionPhase.signedIn) return;
    final String? refreshToken = _refreshToken;
    final bool failedLogin = justSignedIn;
    _end();
    if (failedLogin) {
      _failLogin();
    } else {
      _enter(SessionPhase.ended);
    }
    unawaited(_revoke(refreshToken));
  }

  Future<void> signOut() async {
    if (_phase != SessionPhase.signedIn) return;
    final String? refreshToken = _refreshToken;
    _end();
    _enter(SessionPhase.redirecting);
    browser.announceSignOut();
    await _revoke(refreshToken);
    browser.writePending(jsonEncode(<String, String>{_signedOutKey: 'true'}));
    browser.leaveTo(
      config.loginBase.replace(
        path: '/logout',
        queryParameters: <String, String>{
          'client_id': config.clientId,
          'logout_uri': '$_redirectUri?$signedOutQuery',
        },
      ),
    );
  }

  void _signedOutElsewhere() {
    if (_phase != SessionPhase.signedIn && _phase != SessionPhase.starting) {
      return;
    }
    final String? refreshToken = _refreshToken;
    _end();
    _enter(SessionPhase.ended);
    unawaited(_revoke(refreshToken));
  }

  void _requireSession() {
    if (_phase != SessionPhase.signedIn) throw const SessionEnded();
  }

  void _end() {
    _generation++;
    _renewal = null;
    _forgetTokens();
  }

  /// Best effort: the tokens are already forgotten here.
  Future<void> _revoke(String? refreshToken) async {
    if (refreshToken == null) return;
    try {
      await _post('/oauth2/revoke', <String, String>{
        'token': refreshToken,
        'client_id': config.clientId,
      });
    } on Exception {
      // The token still expires on its own.
    }
  }

  Map<String, String> _takePending() {
    final String? stored = browser.readPending();
    browser.clearPending();
    if (stored == null) return const <String, String>{};
    try {
      final Object? decoded = jsonDecode(stored);
      if (decoded is! Map<String, Object?>) return const <String, String>{};
      return <String, String>{
        for (final MapEntry<String, Object?> entry in decoded.entries)
          if (entry.value case final String value) entry.key: value,
      };
    } on FormatException {
      return const <String, String>{};
    }
  }

  Future<http.Response> _post(String path, Map<String, String> form) {
    return client
        .post(config.loginBase.replace(path: path), body: form)
        .timeout(_timeout);
  }

  Future<void> _exchange(String code, String verifier, String nonce) async {
    final int generation = _generation;
    try {
      final http.Response response = await _post(
        '/oauth2/token',
        <String, String>{
          'grant_type': 'authorization_code',
          'client_id': config.clientId,
          'code': code,
          'redirect_uri': '$_redirectUri',
          'code_verifier': verifier,
        },
      );
      if (generation != _generation) {
        // The session ended meanwhile: what arrived is not used.
        if (jsonDecode(response.body) case {
          'refresh_token': final String late,
        }) {
          await _revoke(late);
        }
        return;
      }
      if (response.statusCode != 200) return _failLogin();
      final Map<String, Object?> claims = _keepTokens(response.body);
      if (claims['nonce'] != nonce) {
        final String? refreshToken = _refreshToken;
        _end();
        _failLogin();
        await _revoke(refreshToken);
        return;
      }
      _signedInAt = _now();
      _enter(SessionPhase.signedIn);
    } on Exception {
      if (generation != _generation) return;
      _forgetTokens();
      _failLogin();
    }
  }

  /// The new ID token, or null when the login service refused to renew.
  Future<String?> _refresh() async {
    final String? refreshToken = _refreshToken;
    if (refreshToken == null) return null;
    final int generation = _generation;
    try {
      final http.Response response = await _post(
        '/oauth2/token',
        <String, String>{
          'grant_type': 'refresh_token',
          'client_id': config.clientId,
          'refresh_token': refreshToken,
        },
      );
      if (generation != _generation) throw const SessionEnded();
      if (response.statusCode == 200) {
        _keepTokens(response.body);
        return _idToken!;
      }
      if (response.statusCode >= 500 || response.statusCode == 429) {
        throw SessionUnavailable(tooManyRequests: response.statusCode == 429);
      }
      return null;
    } on SessionEnded {
      rethrow;
    } on SessionUnavailable {
      rethrow;
    } on Exception {
      if (generation != _generation) throw const SessionEnded();
      throw const SessionUnavailable();
    }
  }

  /// Stores the tokens of an answer and returns the claims of the ID token.
  /// The signature is checked by the server on every request.
  Map<String, Object?> _keepTokens(String body) {
    if (jsonDecode(body)
        case {
              'id_token': final String idToken,
              'expires_in': final int expiresIn,
            } &&
            final Map<String, Object?> answer) {
      final List<String> parts = idToken.split('.');
      if (parts.length != 3) throw const FormatException('invalid token');
      final Object? claims = jsonDecode(
        utf8.decode(base64Url.decode(base64Url.normalize(parts[1]))),
      );
      if (claims is Map<String, Object?>) {
        _idToken = idToken;
        _expiresAt = _now().add(Duration(seconds: expiresIn));
        if (answer['refresh_token'] case final String refreshToken) {
          _refreshToken = refreshToken;
        }
        if (claims['cognito:username'] case final String name) {
          _userName = name.startsWith(_userPrefix)
              ? name.substring(_userPrefix.length)
              : name;
        }
        return claims;
      }
    }
    throw const FormatException('invalid token answer');
  }

  void _forgetTokens() {
    _idToken = null;
    _refreshToken = null;
    _expiresAt = null;
    _signedInAt = null;
    _userName = '';
  }

  void _failLogin() {
    browser.replaceAddress(_screen(loginFailedPath));
    _enter(SessionPhase.loginFailed);
  }

  void _enter(SessionPhase phase) {
    _phase = phase;
    notifyListeners();
  }
}
