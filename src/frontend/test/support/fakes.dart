import 'dart:async';
import 'dart:convert';

import 'package:findings_tracker/api/api_client.dart';
import 'package:findings_tracker/app/app.dart';
import 'package:findings_tracker/config/app_config.dart';
import 'package:findings_tracker/session/browser.dart';
import 'package:findings_tracker/session/session.dart';
import 'package:flutter_test/flutter_test.dart';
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
  void Function()? elsewhere;

  @override
  void replaceAddress(Uri address) => location = address;

  @override
  void leaveTo(Uri address) => left = address;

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

  late final http.Client client = MockClient(_handle);

  Iterable<http.Request> to(String path) =>
      requests.where((http.Request r) => r.url.path == path);

  Future<http.Response> _handle(http.Request request) async {
    requests.add(request);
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
      default:
        return http.Response('', 404);
    }
  }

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
