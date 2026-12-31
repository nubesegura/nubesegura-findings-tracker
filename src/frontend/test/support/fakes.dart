import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:findings_tracker/api/api_client.dart';
import 'package:findings_tracker/app/app.dart';
import 'package:findings_tracker/config/app_config.dart';
import 'package:findings_tracker/session/browser.dart';
import 'package:findings_tracker/session/session.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';

const String site = 'https://portal.example.com';

class FakeBrowser implements Browser {
  FakeBrowser([String address = '$site/']) : location = Uri.parse(address);

  @override
  Uri location;
  String? pending;
  Uri? left;
  int announced = 0;
  bool asks = false;
  final List<Uri> opened = <Uri>[];
  void Function()? elsewhere;

  final Map<String, Uint8List> saved = <String, Uint8List>{};

  @override
  void askBeforeLeaving({required bool ask}) => asks = ask;

  @override
  void saveFile(String name, Uint8List bytes) => saved[name] = bytes;

  @override
  void replaceAddress(Uri address) => location = address;

  @override
  void leaveTo(Uri address) => left = address;

  @override
  void openTab(Uri address) => opened.add(address);

  @override
  String? readPending() => pending;

  @override
  void writePending(String value) => pending = value;

  @override
  void clearPending() => pending = null;

  @override
  void announceSignOut() => announced++;

  @override
  void onSignOutElsewhere(void Function() listener) => elsewhere = listener;
}

Map<String, Object?> tool(
  String name,
  String state, {
  String? at,
  int? oldByDays,
}) => <String, Object?>{
  'tool': name,
  'state': state,
  'last_scan_at': at,
  'old_by_days': oldByDays,
};

Map<String, Object?> repository(
  String? name,
  String state, {
  int id = 900001,
  List<int> open = const <int>[0, 0, 0, 0, 0],
  List<Object?>? tools,
}) => <String, Object?>{
  'repository_id': id,
  'name': name,
  'state': state,
  'open_by_severity': <String, int>{
    'critical': open[0],
    'high': open[1],
    'medium': open[2],
    'low': open[3],
    'no_severity': open[4],
  },
  'tools': tools ?? <Object?>[],
};

/// The invented repositories of the wireframe: the four states and an old scan.
List<Object?> sampleRepositories() {
  const String recent = '2026-12-22T10:05:00Z';
  const String earlier = '2026-12-20T09:40:00Z';
  return <Object?>[
    repository(
      'demo-web',
      'with_findings',
      open: <int>[1, 1, 0, 0, 1],
      tools: <Object?>[
        tool('checkov', 'finished', at: recent),
        tool('pip-audit', 'failed', at: recent),
        tool('gitleaks', 'finished', at: recent),
      ],
    ),
    repository(
      'demo-jobs',
      'scan_failed',
      id: 900002,
      tools: <Object?>[
        tool('checkov', 'failed', at: recent),
        tool('pip-audit', 'finished', at: recent),
        tool('gitleaks', 'finished', at: recent),
      ],
    ),
    repository(
      'demo-tools',
      'not_scanned',
      id: 900003,
      tools: <Object?>[
        tool('checkov', 'finished', at: earlier),
        tool('pip-audit', 'finished', at: earlier),
        tool('gitleaks', 'not_scanned'),
      ],
    ),
    repository(
      'demo-api',
      'no_findings',
      id: 900004,
      tools: <Object?>[
        tool('checkov', 'finished', at: recent),
        tool(
          'pip-audit',
          'finished',
          at: '2026-11-11T08:00:00Z',
          oldByDays: 42,
        ),
        tool('gitleaks', 'finished', at: recent),
      ],
    ),
  ];
}

String findingId(int n) => n.toRadixString(16).padLeft(32, '0');

Map<String, Object?> finding(
  int n, {
  String rule = 'SC-SAMPLE-001',
  String? severity,
  String state = 'open',
  String tool = 'checkov',
  String file = 'template.yaml',
  int? line,
  String? resource,
  String? package,
  List<String> versions = const <String>[],
  int days = 1,
  bool overdue = false,
  String? repository = 'demo-web',
  int repositoryId = 900001,
}) => <String, Object?>{
  'finding_id': findingId(n),
  'repository_id': repositoryId,
  'repository': repository,
  'tool': tool,
  'rule': rule,
  'rule_name': null,
  'severity': severity,
  'state': state,
  'file': file,
  'line': line,
  'resource': resource,
  'package': package,
  'versions': versions,
  'fix_versions': <String>[],
  'check_status': null,
  'days_open': days,
  'overdue': overdue,
};

/// The invented findings of the wireframe.
List<Object?> sampleFindings() => <Object?>[
  finding(
    1,
    rule: 'generic-api-key',
    severity: 'critical',
    tool: 'gitleaks',
    file: 'src/sample.txt',
    days: 13,
    overdue: true,
  ),
  finding(
    2,
    rule: 'SAMPLE-2026-0001',
    severity: 'high',
    state: 'reopened',
    tool: 'pip-audit',
    file: 'requirements.txt',
    package: 'samplelib',
    versions: <String>['1.0.0'],
    days: 3,
  ),
  finding(3, days: 40),
];

Map<String, Object?> event(String type, String at, String commit) =>
    <String, Object?>{
      'type': type,
      'at': at,
      'commit': commit,
      'tool_version': '1.0',
    };

/// The finding of the wireframe: opened, no longer reported and back.
Map<String, Object?> reopenedDetail() => <String, Object?>{
  ...sampleFindings()[1]! as Map<String, Object?>,
  'last_seen': '2026-12-20T10:05:00+00:00',
  'history': <Object?>[
    event('opened', '2026-12-01T16:20:00+00:00', 'a1b2c3d4e5f6'),
    event('solved', '2026-12-12T09:40:00+00:00', 'b2c3d4e5f6a1'),
    event('reopened', '2026-12-20T10:05:00.123456+00:00', 'c3d4e5f6a1b2'),
  ],
};

Map<String, Object?> solvedDetail() => <String, Object?>{
  ...finding(
    4,
    rule: 'SC-SAMPLE-S3-002',
    severity: 'medium',
    state: 'solved',
    line: 12,
    resource: 'AWS::S3::Bucket.SampleBucket',
    days: 11,
  ),
  'last_seen': '2026-12-01T16:20:00+00:00',
  'history': <Object?>[
    event('opened', '2026-12-01T16:20:00+00:00', 'a1b2c3d4e5f6'),
    event('solved', '2026-12-12T09:40:00+00:00', 'b2c3d4e5f6a1'),
  ],
};

String scanRun(int n) => '0001-${'$n'.padLeft(10, '0')}-0001';

Map<String, Object?> scan(
  int n, {
  String at = '2026-12-22T10:05:00+00:00',
  String tool = 'gitleaks',
  String commit = 'd4e5f6a1b2c3',
  String outcome = 'processed',
  String report = 'available',
  Object? findings,
  String? repository = 'demo-web',
}) => <String, Object?>{
  'repository_id': 900001,
  'repository': repository,
  'tool': tool,
  'run': scanRun(n),
  'at': at,
  'commit': commit,
  'tool_version': outcome == 'failed' ? null : '1.0',
  'outcome': outcome,
  'reason': outcome == 'failed' ? 'tool_error' : null,
  'report': report,
  'findings_count': findings,
};

List<Object?> sampleScans() => <Object?>[
  scan(3, findings: 1),
  scan(2, tool: 'pip-audit', outcome: 'failed', report: 'not_kept'),
  scan(
    1,
    at: '2025-12-15T08:00:00+00:00',
    commit: '9f8e7d6c5b4a',
    report: 'deleted',
    findings: 0,
  ),
];

/// Login service and API in memory.
class FakeBackend {
  int stateStatus = 200;
  int refreshStatus = 200;
  List<Object?> repositories = sampleRepositories();
  String? nonce;
  String? tokenBody;
  bool revokeFails = false;
  Completer<void>? tokenGate;
  final List<http.Request> requests = <http.Request>[];
  int issued = 0;

  int findingsStatus = 200;

  /// Answers the requests of a following page.
  int moreStatus = 200;
  int detailStatus = 200;
  int scansStatus = 200;
  int reportStatus = 200;
  String reportCode = 'not_found';
  Completer<void>? reportGate;

  /// The pages of each list: the first one and then one for each cursor.
  List<List<Object?>> findingPages = <List<Object?>>[sampleFindings()];
  List<List<Object?>> scanPages = <List<Object?>>[sampleScans()];
  Map<String, Object?> detail = reopenedDetail();

  /// Holds the answer of a method and path until it is completed.
  final Map<String, Completer<void>> gates = <String, Completer<void>>{};

  /// Answers used once, before the fixed ones. A status 0 is no answer.
  final Map<String, List<(int, Object?)>> once =
      <String, List<(int, Object?)>>{};

  /// Fixed answers, by method and path.
  final Map<String, (int, Object?)> answers = <String, (int, Object?)>{};

  late final http.Client client = MockClient(_handle);

  Iterable<http.Request> to(String path) =>
      requests.where((http.Request r) => r.url.path == path);

  Future<http.Response> _handle(http.Request request) async {
    requests.add(request);
    final String key = '${request.method} ${request.url.path}';
    await gates[key]?.future;
    final (int, Object?)? given = once[key]?.isNotEmpty ?? false
        ? once[key]!.removeAt(0)
        : answers[key];
    if (given != null) {
      if (given.$1 == 0) throw http.ClientException('offline');
      final Object? body = given.$2;
      return http.Response(body is String ? body : jsonEncode(body), given.$1);
    }
    switch (request.url.path) {
      case '/oauth2/revoke':
        if (revokeFails) throw http.ClientException('offline');
        return http.Response('', 200);
      case '/oauth2/token':
        await tokenGate?.future;
        if (tokenBody != null) return http.Response(tokenBody!, 200);
        final bool refresh =
            request.bodyFields['grant_type'] == 'refresh_token';
        if (refresh && refreshStatus != 200) {
          return http.Response('{}', refreshStatus);
        }
        issued++;
        final String claims = base64Url.encode(
          utf8.encode(
            jsonEncode(<String, Object?>{
              'nonce': nonce,
              'cognito:username': 'IdentityCenter_sample.user',
              'n': issued,
            }),
          ),
        );
        return _json(<String, Object?>{
          'id_token': 'header.$claims.signature',
          'expires_in': 300,
          if (!refresh) 'refresh_token': 'refresh-1',
        });
      case '/api/state':
        if (stateStatus != 200) {
          return http.Response(
            jsonEncode(<String, String>{'reference': 'ref-1234'}),
            stateStatus,
          );
        }
        return _json(<String, Object?>{'repositories': repositories});
      case '/api/findings':
        if (findingsStatus != 200) return _failure(findingsStatus);
        if (moreStatus != 200 && _page(request) > 0) {
          return _failure(moreStatus);
        }
        // No finding of the samples has this severity.
        if (request.url.queryParameters['severity'] == 'low') {
          return _json(<String, Object?>{
            'total': 0,
            'findings': <Object?>[],
            'next': null,
          });
        }
        final int page = _page(request);
        return _json(<String, Object?>{
          'generated_at': '2026-12-23T00:00:00+00:00',
          'total': findingPages.expand((List<Object?> p) => p).length,
          'findings': findingPages[page],
          'next': page + 1 < findingPages.length ? _cursor(page + 1) : null,
        });
      case '/api/scans':
        if (scansStatus != 200) return _failure(scansStatus);
        final int page = _page(request);
        return _json(<String, Object?>{
          'scans': scanPages[page],
          'next': page + 1 < scanPages.length ? _cursor(page + 1) : null,
        });
      case final String path when path.endsWith('/report'):
        await reportGate?.future;
        if (reportStatus != 200) return _failure(reportStatus, reportCode);
        return http.Response('{"sample":true}', 200);
      case final String path when path.startsWith('/api/findings/'):
        if (detailStatus != 200) return _failure(detailStatus);
        return _json(detail);
      default:
        return http.Response('', 404);
    }
  }

  /// A cursor with the characters that an address has to encode.
  static String _cursor(int page) => '$page#2026-12-01T00:00:00+00:00';

  static int _page(http.Request request) {
    final String? cursor = request.url.queryParameters['cursor'];
    return cursor == null ? 0 : int.parse(cursor.split('#').first);
  }

  http.Response _failure(int status, [String code = 'error']) => http.Response(
    jsonEncode(<String, String>{'code': code, 'reference': 'ref-1234'}),
    status,
  );

  http.Response _json(Object body) => http.Response(jsonEncode(body), 200);
}

class Harness {
  Harness({String address = '$site/', this.sample = true})
    : browser = FakeBrowser(address);

  final FakeBrowser browser;
  final FakeBackend backend = FakeBackend();
  final bool sample;
  DateTime now = DateTime.utc(2026, 12, 23);

  late final Session session = Session(
    config: AppConfig(
      loginBase: Uri.parse('https://login.example.com'),
      clientId: 'example-client',
      sampleData: sample,
    ),
    browser: browser,
    client: backend.client,
    now: () => now,
  );

  late final ApiClient api = ApiClient(
    session: session,
    client: backend.client,
  );

  Widget app([ThemeMode mode = ThemeMode.system]) =>
      PortalApp(session: session, api: api, themeMode: mode);

  /// Comes back from the login, as the browser would.
  Future<void> completeLogin() async {
    final Uri authorize = browser.left!;
    backend.nonce = authorize.queryParameters['nonce'];
    browser.location = Uri.parse(
      '$site/?code=abc&state=${authorize.queryParameters['state']}',
    );
    await session.start();
  }

  Future<void> signedIn() async {
    await session.start();
    await completeLogin();
  }
}

Future<void> open(
  WidgetTester tester,
  Harness h, {
  Size size = const Size(412, 915),
  double textScale = 1,
  ThemeMode mode = ThemeMode.light,
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  tester.platformDispatcher.textScaleFactorTestValue = textScale;
  addTearDown(tester.view.reset);
  addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
  await h.signedIn();
  await tester.pumpWidget(h.app(mode));
  await tester.pumpAndSettle();
}

/// Goes to a screen of the site, as a typed or shared address would.
Future<void> goTo(WidgetTester tester, String path) async {
  final BuildContext context = tester.element(find.byType(Scaffold).first);
  GoRouter.of(context).go(path);
  await tester.pumpAndSettle();
}
