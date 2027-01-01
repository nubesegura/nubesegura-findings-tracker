import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

import '../session/session.dart';
import 'exceptions.dart';
import 'failures.dart';
import 'findings.dart';
import 'json.dart';
import 'scans.dart';
import 'state.dart';
import 'writes.dart';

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

/// Calls to the API of the same origin, with the ID token as bearer.
class ApiClient {
  ApiClient({required this.session, required this.client});

  static const Duration _timeout = Duration(seconds: 15);

  /// A report can have several megabytes.
  static const Duration _downloadTimeout = Duration(seconds: 60);

  /// Longer than the 15 seconds the writing function has to answer.
  static const Duration writeTimeout = Duration(seconds: 20);

  final Session session;
  final http.Client client;

  /// True once the server refused the access. It stays: no screen shows data
  /// again until the site is loaded anew.
  final ValueNotifier<bool> forbidden = ValueNotifier<bool>(false);

  /// Counts the answers after which the data on screen may be old, so that what
  /// stays open is asked again.
  final ValueNotifier<int> outdated = ValueNotifier<int>(0);
  bool _holding = false;
  bool _held = false;

  /// Runs several writes and counts their answers once, after the last one, so
  /// that what stays open is asked once.
  Future<void> together(Future<void> Function() writes) async {
    _holding = true;
    try {
      await writes();
    } finally {
      _holding = false;
      if (_held) {
        _held = false;
        outdated.value++;
      }
    }
  }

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

  Future<Accounts> accounts() => _json('/api/accounts', Accounts.fromJson);

  Future<FailurePage> failures(FailuresFilter filter, String? cursor) => _json(
    '/api/failures',
    FailurePage.fromJson,
    query: <String, String>{...filter.query, 'cursor': ?cursor},
  );

  Future<FailureDetail> failure(String id) =>
      _json('/api/failures/${Uri.encodeComponent(id)}', FailureDetail.fromJson);

  Future<ExceptionList> exceptions() =>
      _json('/api/exceptions', ExceptionList.fromJson);

  Future<ExceptionDetail> exception(String id) => _json(
    '/api/exceptions/${Uri.encodeComponent(id)}',
    ExceptionDetail.fromJson,
  );

  Future<FormOptions> exceptionForm() =>
      _json('/api/exception-form', FormOptions.fromJson);

  /// Whether exceptions of hooks can be written: `off` also while they are only
  /// read. Null when the list could not be read.
  Future<HooksSource?> hooksForWriting() async {
    try {
      final ExceptionList list = await exceptions();
      return list.hooks == HooksSource.ok && !list.hooksWritable
          ? HooksSource.off
          : list.hooks;
    } on Exception {
      return null;
    }
  }

  /// What [body] would register. It writes nothing: a refusal comes as the
  /// outcome of the registration would.
  Future<(Review?, WriteOutcome?)> review(Map<String, Object?> body) async {
    final http.Response response;
    try {
      response = await _post('/api/exceptions/review', body);
    } on SessionEnded {
      rethrow;
    } on Exception {
      return (null, const WriteRefused());
    }
    final Object? answer = _body(response);
    if (response.statusCode == 200) {
      try {
        return (Review.fromJson(answer), null);
      } on FormatException {
        return (null, const WriteRefused());
      }
    }
    final WriteOutcome outcome = response.statusCode == 403
        ? _noAccess()
        : readWrite(response.statusCode, answer);
    if (outcome is! WriteNotConfirmed) _note(outcome);
    // Nothing is written here, so nothing is left to confirm.
    return (
      null,
      outcome is WriteNotConfirmed
          ? WriteRefused(reference: outcome.reference)
          : outcome,
    );
  }

  Future<WriteOutcome> register(Map<String, Object?> body) =>
      _write('/api/exceptions', body);

  Future<WriteOutcome> change(
    ExceptionEntry entry, {
    required String lastDay,
    required String reason,
  }) => _write(
    '/api/exceptions/${Uri.encodeComponent(entry.id)}/change',
    <String, Object?>{
      ...entry.writeKeys,
      'last_day': lastDay,
      'reason': reason,
    },
  );

  /// Withdraws an exception, or undoes a mark.
  Future<WriteOutcome> end(ExceptionEntry entry) {
    final String id = Uri.encodeComponent(entry.id);
    return _write(
      entry.type.isMark
          ? '/api/marks/$id/undo'
          : '/api/exceptions/$id/withdraw',
      entry.writeKeys,
    );
  }

  Future<WriteOutcome> mark(Map<String, Object?> body) =>
      _write('/api/marks', body);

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

  /// One write. Only the end of the session is thrown.
  Future<WriteOutcome> _write(String path, Map<String, Object?> body) async {
    try {
      final http.Response response = await _post(path, body);
      final WriteOutcome outcome = response.statusCode == 403
          ? _noAccess()
          : readWrite(response.statusCode, _body(response));
      // Too many requests: asking for more would not help.
      if (response.statusCode != 429) _note(outcome);
      return outcome;
    } on SessionEnded {
      rethrow;
    } on SessionUnavailable {
      // Nothing was sent.
      return const WriteRefused();
    } on Exception {
      const WriteOutcome outcome = WriteNotConfirmed();
      _note(outcome);
      return outcome;
    }
  }

  /// It was written, or may have been, or the answer shows that what the page
  /// holds is no longer so.
  void _note(WriteOutcome outcome) {
    switch (outcome) {
      case WriteDone() ||
          WriteNotConfirmed() ||
          WriteChanged() ||
          WriteDuplicate() ||
          WriteCovered() ||
          WriteNotFound():
        if (_holding) {
          _held = true;
        } else {
          outdated.value++;
        }
      case WriteRefused() || WriteInvalid() || WriteForbidden():
        break;
    }
  }

  /// A 401 is answered before anything runs, so it is safe to send again.
  Future<http.Response> _post(String path, Map<String, Object?> body) async {
    final Uri url = Uri.parse('${session.browser.location.origin}$path');
    Future<http.Response> send(String token) => client
        .post(
          url,
          headers: <String, String>{
            'Authorization': 'Bearer $token',
            'Content-Type': 'application/json',
          },
          body: jsonEncode(body),
        )
        .timeout(writeTimeout);
    http.Response response = await send(await session.idToken());
    if (response.statusCode == 401 && !session.justSignedIn) {
      response = await send(await session.renew());
    }
    if (session.phase != SessionPhase.signedIn) throw const SessionEnded();
    if (response.statusCode == 401) _rejected();
    return response;
  }

  Object? _body(http.Response response) {
    try {
      return jsonDecode(utf8.decode(response.bodyBytes));
    } on FormatException {
      return null;
    }
  }

  WriteForbidden _noAccess() {
    forbidden.value = true;
    return const WriteForbidden();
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
