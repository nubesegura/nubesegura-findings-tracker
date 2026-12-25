import 'dart:async';
import 'dart:convert';

import 'package:findings_tracker/api/api_client.dart';
import 'package:findings_tracker/config/app_config.dart';
import 'package:findings_tracker/session/pkce.dart';
import 'package:findings_tracker/session/session.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

import 'support/fakes.dart';

void main() {
  test('the code challenge follows the example of RFC 7636', () {
    expect(
      codeChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'),
      'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    );
  });

  test('the login asks for a code with PKCE and comes back', () async {
    final Harness h = Harness();
    await h.session.start();

    final Uri authorize = h.browser.left!;
    expect(authorize.host, 'login.example.com');
    expect(authorize.path, '/oauth2/authorize');
    expect(authorize.queryParameters, containsPair('response_type', 'code'));
    expect(authorize.queryParameters, containsPair('scope', 'openid'));
    expect(authorize.queryParameters['identity_provider'], 'IdentityCenter');
    expect(authorize.queryParameters['code_challenge_method'], 'S256');
    expect(authorize.queryParameters['redirect_uri'], '$site/');

    await h.completeLogin();

    final Map<String, String> form = h.backend
        .to('/oauth2/token')
        .single
        .bodyFields;
    expect(
      codeChallenge(form['code_verifier']!),
      authorize.queryParameters['code_challenge'],
    );
    expect(form, isNot(contains('client_secret')));
    expect(h.session.phase, SessionPhase.signedIn);
    expect(h.session.userName, 'sample.user');
    expect('${h.browser.location}', '$site/#/repositories');
    expect(h.browser.pending, isNull);
  });

  test('no token is written to the address or to the tab storage', () async {
    final Harness h = Harness();
    await h.session.start();
    final Map<String, Object?> pending =
        jsonDecode(h.browser.pending!) as Map<String, Object?>;
    expect(pending.keys, <String>['state', 'nonce', 'verifier']);

    await h.completeLogin();

    final String token = await h.session.idToken();
    expect('${h.browser.location}', isNot(contains(token)));
    expect('${h.browser.location}', isNot(contains('code=')));
    expect(h.browser.pending, isNull);
  });

  test('a wrong state fails the login without asking for tokens', () async {
    final Harness h = Harness();
    await h.session.start();
    h.browser.location = Uri.parse('$site/?code=abc&state=other');
    await h.session.start();

    expect(h.session.phase, SessionPhase.loginFailed);
    expect(h.backend.requests, isEmpty);
    expect('${h.browser.location}', '$site/#/login-failed');
    expect(h.browser.pending, isNull);
  });

  for (final (String name, String address) in <(String, String)>[
    ('a callback without a login in this tab', '$site/?code=abc&state=xyz'),
    ('an address that is not text', '$site/?x=%FF'),
    ('a reload of the failed login', '$site/#/login-failed'),
  ]) {
    test('$name asks for no token and starts no login', () async {
      final Harness h = Harness(address: address);
      await h.session.start();

      expect(h.session.phase, SessionPhase.loginFailed);
      expect(h.backend.requests, isEmpty);
      expect(h.browser.left, isNull);
    });
  }

  test('a cancelled login fails', () async {
    final Harness h = Harness();
    await h.session.start();
    final String state = h.browser.left!.queryParameters['state']!;
    h.browser.location = Uri.parse('$site/?error=access_denied&state=$state');
    await h.session.start();

    expect(h.session.phase, SessionPhase.loginFailed);
    expect(h.backend.requests, isEmpty);
  });

  test('a token with another nonce is refused and revoked', () async {
    final Harness h = Harness();
    await h.session.start();
    final String state = h.browser.left!.queryParameters['state']!;
    h.backend.nonce = 'another';
    h.browser.location = Uri.parse('$site/?code=abc&state=$state');
    await h.session.start();

    expect(h.session.phase, SessionPhase.loginFailed);
    expect(h.session.holdsTokens, isFalse);
    expect(h.backend.to('/oauth2/revoke'), hasLength(1));
  });

  test('every login has its own state, nonce and verifier', () async {
    final Harness h = Harness();
    final List<String> values = <String>[];
    for (int login = 0; login < 2; login++) {
      h.session.signIn();
      values.addAll(
        (jsonDecode(h.browser.pending!) as Map<String, Object?>).values
            .cast<String>(),
      );
    }

    expect(values.toSet(), hasLength(6));
  });

  test('the code leaves the address before the token answers', () async {
    final Harness h = Harness();
    await h.session.start();
    h.backend.tokenGate = Completer<void>();
    final Future<void> login = h.completeLogin();

    expect('${h.browser.location}', '$site/#/repositories');
    h.backend.tokenGate!.complete();
    await login;
  });

  test('an expired token is renewed once for concurrent requests', () async {
    final Harness h = Harness();
    await h.signedIn();
    final String first = await h.session.idToken();
    h.now = h.now.add(const Duration(minutes: 5));

    final List<String> tokens = await Future.wait(<Future<String>>[
      h.session.idToken(),
      h.session.idToken(),
    ]);

    expect(tokens.toSet(), hasLength(1));
    expect(tokens.first, isNot(first));
    expect(h.backend.to('/oauth2/token'), hasLength(2));
  });

  test('a session that cannot be renewed ends without its tokens', () async {
    final Harness h = Harness();
    await h.signedIn();
    h.now = h.now.add(const Duration(minutes: 5));
    h.backend.refreshStatus = 400;

    await expectLater(h.api.repositories(), throwsA(isA<SessionEnded>()));

    expect(h.session.phase, SessionPhase.ended);
    expect(h.session.holdsTokens, isFalse);
    expect(h.backend.to('/api/state'), isEmpty);
  });

  for (final (int status, ApiFailureKind kind) in <(int, ApiFailureKind)>[
    (429, ApiFailureKind.tooManyRequests),
    (503, ApiFailureKind.unexpected),
  ]) {
    test('a login service that answers $status keeps the session', () async {
      final Harness h = Harness();
      await h.signedIn();
      h.now = h.now.add(const Duration(minutes: 5));
      h.backend.refreshStatus = status;

      await expectLater(
        h.api.repositories(),
        throwsA(
          isA<ApiFailure>().having((ApiFailure f) => f.kind, 'kind', kind),
        ),
      );
      expect(h.session.phase, SessionPhase.signedIn);
    });
  }

  test('a renewal answer that is not tokens is a failed service', () async {
    final Harness h = Harness();
    await h.signedIn();
    h.now = h.now.add(const Duration(minutes: 5));
    h.backend.tokenBody = '{"unexpected":true}';

    await expectLater(h.session.idToken(), throwsA(isA<SessionUnavailable>()));
  });

  test('a token rejected right after the login fails without a loop', () async {
    final Harness h = Harness();
    await h.signedIn();
    h.backend.stateStatus = 401;

    await expectLater(h.api.repositories(), throwsA(isA<SessionEnded>()));

    expect(h.session.phase, SessionPhase.loginFailed);
    expect(h.session.holdsTokens, isFalse);
    expect(h.backend.to('/api/state'), hasLength(1));
  });

  test('a rejected token is renewed once before giving up', () async {
    final Harness h = Harness();
    await h.signedIn();
    h.now = h.now.add(const Duration(minutes: 2));
    h.backend.stateStatus = 401;

    await expectLater(h.api.repositories(), throwsA(isA<SessionEnded>()));

    expect(h.backend.to('/api/state'), hasLength(2));
    expect(h.session.phase, SessionPhase.ended);
    expect(h.session.holdsTokens, isFalse);
  });

  test('the token travels only in the header of the same origin', () async {
    final Harness h = Harness();
    await h.signedIn();
    final String token = await h.session.idToken();

    await h.api.repositories();

    final http.Request request = h.backend.to('/api/state').single;
    expect('${request.url}', '$site/api/state');
    expect(request.headers['Authorization'], 'Bearer $token');
  });

  test('sign out revokes, forgets and shows the signed out screen', () async {
    final Harness h = Harness();
    await h.signedIn();

    await h.session.signOut();

    final http.Request revoke = h.backend.to('/oauth2/revoke').single;
    expect(revoke.bodyFields['token'], 'refresh-1');
    expect(h.browser.left!.path, '/logout');
    expect(h.browser.left!.queryParameters['logout_uri'], '$site/?signed-out');
    expect(h.session.userName, isEmpty);
    expect(h.session.holdsTokens, isFalse);
    expect(h.browser.announced, 1);
    await expectLater(h.api.repositories(), throwsA(isA<SessionEnded>()));
    expect(h.backend.to('/api/state'), isEmpty);

    h.browser
      ..left = null
      ..location = Uri.parse('$site/?signed-out');
    await h.session.start();
    expect(h.session.phase, SessionPhase.signedOut);
    expect(h.browser.left, isNull);
    expect(h.browser.pending, isNull);
    expect(h.browser.location.fragment, '/signed-out');
  });

  test('sign out reaches the logout when the revoke fails', () async {
    final Harness h = Harness();
    await h.signedIn();
    h.backend.revokeFails = true;

    await h.session.signOut();

    expect(h.browser.left!.path, '/logout');
  });

  test('signed out is only said when the logout came back', () async {
    for (final (String address, String? pending) in <(String, String?)>[
      ('$site/', '{"signed_out":"true"}'),
      ('$site/?signed-out', null),
      ('$site/#/signed-out', null),
    ]) {
      final Harness h = Harness(address: address);
      h.browser.pending = pending;
      await h.session.start();

      expect(h.session.phase, SessionPhase.redirecting, reason: address);
    }
  });

  test('a renewal that answers after sign out changes nothing', () async {
    final Harness h = Harness();
    await h.signedIn();
    h.now = h.now.add(const Duration(minutes: 5));
    h.backend.tokenGate = Completer<void>();
    final Future<void> renewal = expectLater(
      h.session.idToken(),
      throwsA(isA<SessionEnded>()),
    );
    await h.session.signOut();

    h.backend.tokenGate!.complete();
    await renewal;
    h.session.reject();

    expect(h.session.holdsTokens, isFalse);
    expect(h.session.phase, SessionPhase.redirecting);
  });

  test('a sign out in another tab ends this session', () async {
    final Harness h = Harness();
    await h.signedIn();

    h.browser.elsewhere!();
    await pumpEventQueue();

    expect(h.session.phase, SessionPhase.ended);
    expect(h.session.holdsTokens, isFalse);
    expect(h.backend.to('/oauth2/revoke'), hasLength(1));
  });

  test('a refresh token that arrives after the end is revoked', () async {
    // A new page on the way back from the login.
    final Harness h = Harness(address: '$site/?code=abc&state=s');
    h.browser.pending = '{"state":"s","nonce":"n","verifier":"v"}';
    h.backend.tokenGate = Completer<void>();
    final Future<void> login = h.session.start();

    h.browser.elsewhere!();
    h.backend.tokenGate!.complete();
    await login;

    expect(h.session.phase, SessionPhase.ended);
    expect(h.session.holdsTokens, isFalse);
    expect(
      h.backend.to('/oauth2/revoke').single.bodyFields['token'],
      'refresh-1',
    );
  });

  test('the public settings are validated', () async {
    final AppConfig config = await loadConfig(
      MockClient(
        (_) async => http.Response(
          '{"login_domain":"a.example.com","client_id":"c",'
          '"data_mode":"real"}',
          200,
        ),
      ),
      Uri.parse('$site/config.json'),
    );
    expect('${config.loginBase}', 'https://a.example.com');
    expect(config.sampleData, isFalse);

    for (final String body in <String>[
      '{}',
      '{"login_domain":"http://a.example.com","client_id":"c","data_mode":"x"}',
      '{"login_domain":"a.example.com","client_id":"","data_mode":"real"}',
    ]) {
      expect(() => AppConfig.parse(body), throwsFormatException);
    }
    await expectLater(
      loadConfig(
        MockClient((_) async => http.Response('', 404)),
        Uri.parse('$site/config.json'),
      ),
      throwsFormatException,
    );
  });
}
