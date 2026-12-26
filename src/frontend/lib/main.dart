import 'package:http/http.dart' as http;
import 'package:material_ui/material_ui.dart';

import 'api/api_client.dart';
import 'app/app.dart';
import 'config/app_config.dart';
import 'l10n/app_localizations.dart';
import 'session/session.dart';
import 'session/web_browser.dart';
import 'ui/message_view.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final WebBrowser browser = WebBrowser();
  final http.Client client = http.Client();
  final AppConfig config;
  try {
    // Blocked session storage fails here and not in the middle of the login.
    browser.readPending();
    config = await loadConfig(
      client,
      Uri.parse('${browser.location.origin}/config.json'),
    );
  } on Object {
    runApp(
      PlainApp(
        builder: (BuildContext context) {
          final AppLocalizations l10n = AppLocalizations.of(context);
          return MessageView(
            icon: Icons.error_outline,
            message: l10n.unexpectedError,
            primary: MessageAction(l10n.tryAgain, browser.reload),
          );
        },
      ),
    );
    return;
  }
  final Session session = Session(
    config: config,
    browser: browser,
    client: client,
  );
  final ApiClient api = ApiClient(session: session, client: client);
  runApp(PortalApp(session: session, api: api));
  await session.start();
}
