import 'dart:convert';

import 'package:http/http.dart' as http;

import '../session/session.dart';
import 'state.dart';

enum ApiFailureKind { forbidden, tooManyRequests, unexpected }

class ApiFailure implements Exception {
  const ApiFailure(this.kind, {this.reference});

  final ApiFailureKind kind;
  final String? reference;
}

/// Reads of the API of the same origin, with the ID token as bearer.
class ApiClient {
  ApiClient({required this.session, required this.client});

  static const Duration _timeout = Duration(seconds: 15);

  final Session session;
  final http.Client client;

  Future<RepositoriesState> repositories() =>
      _get('/api/state', RepositoriesState.fromJson);

  Future<T> _get<T>(String path, T Function(Object?) parse) async {
    final Uri url = Uri.parse('${session.browser.location.origin}$path');
    try {
      http.Response response = await _send(url, await session.idToken());
      if (response.statusCode == 401 && !session.justSignedIn) {
        response = await _send(url, await session.renew());
      }
      // An answer that arrives after the session ended is not shown.
      if (session.phase != SessionPhase.signedIn) throw const SessionEnded();
      return switch (response.statusCode) {
        200 => parse(jsonDecode(utf8.decode(response.bodyBytes))),
        401 => _rejected(),
        403 => throw const ApiFailure(ApiFailureKind.forbidden),
        429 => throw const ApiFailure(ApiFailureKind.tooManyRequests),
        _ => throw ApiFailure(
          ApiFailureKind.unexpected,
          reference: _reference(response),
        ),
      };
    } on ApiFailure {
      rethrow;
    } on SessionEnded {
      rethrow;
    } on SessionUnavailable catch (error) {
      throw ApiFailure(
        error.tooManyRequests
            ? ApiFailureKind.tooManyRequests
            : ApiFailureKind.unexpected,
      );
    } on Exception {
      throw const ApiFailure(ApiFailureKind.unexpected);
    }
  }

  Future<http.Response> _send(Uri url, String token) {
    return client
        .get(url, headers: <String, String>{'Authorization': 'Bearer $token'})
        .timeout(_timeout);
  }

  Never _rejected() {
    session.reject();
    throw const SessionEnded();
  }

  String? _reference(http.Response response) {
    try {
      return switch (jsonDecode(response.body)) {
        {'reference': final String reference} => reference,
        _ => null,
      };
    } on FormatException {
      return null;
    }
  }
}
