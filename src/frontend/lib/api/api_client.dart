import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

import '../session/session.dart';
import 'findings.dart';
import 'json.dart';
import 'scans.dart';
import 'state.dart';

enum ApiFailureKind {
  forbidden,
  tooManyRequests,
  notFound,

  /// The original report of the scan was not stored.
  notKept,

  /// The original report was deleted by its age.
  deleted,
  unexpected,
}

class ApiFailure implements Exception {
  const ApiFailure(this.kind, {this.reference});

  final ApiFailureKind kind;
  final String? reference;
}

/// Reads of the API of the same origin, with the ID token as bearer.
class ApiClient {
  ApiClient({required this.session, required this.client});

  static const Duration _timeout = Duration(seconds: 15);

  /// A report can have several megabytes.
  static const Duration _downloadTimeout = Duration(seconds: 60);

  final Session session;
  final http.Client client;

  /// True once the server refused the access. It stays: no screen shows data
  /// again until the site is loaded anew.
  final ValueNotifier<bool> forbidden = ValueNotifier<bool>(false);

  Future<RepositoriesState> repositories() =>
      _json('/api/state', RepositoriesState.fromJson);

  Future<PageResult<Finding>> findings(FindingsFilter filter, String? cursor) =>
      _json(
        '/api/findings',
        findingsFromJson,
        query: <String, String>{...filter.query, 'cursor': ?cursor},
      );

  Future<FindingDetail> finding(String id) =>
      _json('/api/findings/${Uri.encodeComponent(id)}', FindingDetail.fromJson);

  Future<PageResult<Scan>> scans(ScansFilter filter, String? cursor) => _json(
    '/api/scans',
    scansFromJson,
    query: <String, String>{...filter.query, 'cursor': ?cursor},
  );

  /// The original report of a scan. It travels as gzip and the browser opens it.
  Future<Uint8List> report(Scan scan) => _get(
    '/api/scans/${scan.repositoryId}/${scan.tool.wire}/${scan.run}/report',
    (http.Response response) => response.bodyBytes,
    timeout: _downloadTimeout,
  );

  Future<T> _json<T>(
    String path,
    T Function(Object?) parse, {
    Map<String, String> query = const <String, String>{},
  }) => _get(
    path,
    (http.Response response) =>
        parse(jsonDecode(utf8.decode(response.bodyBytes))),
    query: query,
  );

  Future<T> _get<T>(
    String path,
    T Function(http.Response) read, {
    Map<String, String> query = const <String, String>{},
    Duration timeout = _timeout,
  }) async {
    final Uri base = Uri.parse('${session.browser.location.origin}$path');
    // Encodes the `+` and `#` of a cursor.
    final Uri url = query.isEmpty ? base : base.replace(queryParameters: query);
    try {
      http.Response response = await _send(
        url,
        await session.idToken(),
        timeout,
      );
      if (response.statusCode == 401 && !session.justSignedIn) {
        response = await _send(url, await session.renew(), timeout);
      }
      // An answer that arrives after the session ended is not shown.
      if (session.phase != SessionPhase.signedIn) throw const SessionEnded();
      return switch (response.statusCode) {
        200 => read(response),
        401 => _rejected(),
        403 => _refused(),
        404 => throw ApiFailure(
          _field(response, 'code') == 'not_kept'
              ? ApiFailureKind.notKept
              : ApiFailureKind.notFound,
          reference: _field(response, 'reference'),
        ),
        410 => throw const ApiFailure(ApiFailureKind.deleted),
        429 => throw const ApiFailure(ApiFailureKind.tooManyRequests),
        _ => throw ApiFailure(
          ApiFailureKind.unexpected,
          reference: _field(response, 'reference'),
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

  Future<http.Response> _send(Uri url, String token, Duration timeout) {
    return client
        .get(url, headers: <String, String>{'Authorization': 'Bearer $token'})
        .timeout(timeout);
  }

  Never _refused() {
    forbidden.value = true;
    throw const ApiFailure(ApiFailureKind.forbidden);
  }

  Never _rejected() {
    session.reject();
    throw const SessionEnded();
  }

  String? _field(http.Response response, String name) {
    try {
      final Object? body = jsonDecode(response.body);
      final Object? value = body is Map<String, Object?> ? body[name] : null;
      return value is String ? value : null;
    } on FormatException {
      return null;
    }
  }
}
