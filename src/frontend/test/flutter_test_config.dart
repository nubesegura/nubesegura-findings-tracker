import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

/// Loads the real fonts, so golden images show text and icons.
Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  TestWidgetsFlutterBinding.ensureInitialized();
  final String manifest = await rootBundle.loadString('FontManifest.json');
  for (final Object? family in json.decode(manifest) as List<Object?>) {
    if (family case {
      'family': final String name,
      'fonts': final List<Object?> fonts,
    }) {
      final FontLoader loader = FontLoader(name);
      for (final Object? font in fonts) {
        if (font case {'asset': final String asset}) {
          loader.addFont(rootBundle.load(asset));
        }
      }
      await loader.load();
    }
  }
  return testMain();
}
