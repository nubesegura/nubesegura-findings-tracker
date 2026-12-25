import 'dart:convert';

import 'package:http/http.dart' as http;

/// Reads `config.json` from the site.
Future<AppConfig> loadConfig(http.Client client, Uri url) async {
  final http.Response response = await client
      .get(url)
      .timeout(const Duration(seconds: 15));
  if (response.statusCode != 200) {
    throw const FormatException('no configuration');
  }
  return AppConfig.parse(response.body);
}

/// Public settings written by the deployment to `config.json`.
class AppConfig {
  const AppConfig({
    required this.loginBase,
    required this.clientId,
    required this.sampleData,
  });

  /// Reads `config.json`. Data is taken as sample unless it says `real`.
  factory AppConfig.parse(String body) {
    if (jsonDecode(body)
        case {
          'login_domain': final String domain,
          'client_id': final String clientId,
          'data_mode': final String dataMode,
        }
        when clientId.isNotEmpty) {
      final Uri base = Uri.parse(
        domain.contains('://') ? domain : 'https://$domain',
      );
      if (base.scheme == 'https' && base.host.isNotEmpty) {
        return AppConfig(
          loginBase: Uri(scheme: 'https', host: base.host),
          clientId: clientId,
          sampleData: dataMode != 'real',
        );
      }
    }
    throw const FormatException('invalid configuration');
  }

  final Uri loginBase;
  final String clientId;
  final bool sampleData;
}
