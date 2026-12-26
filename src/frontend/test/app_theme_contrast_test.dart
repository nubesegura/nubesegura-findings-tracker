import 'package:findings_tracker/app/app_theme.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

double contrastRatio(Color a, Color b) {
  final double la = a.computeLuminance();
  final double lb = b.computeLuminance();
  return ((la > lb ? la : lb) + 0.05) / ((la > lb ? lb : la) + 0.05);
}

void main() {
  for (final (String name, ThemeData theme) in <(String, ThemeData)>[
    ('light', AppTheme.light()),
    ('dark', AppTheme.dark()),
  ]) {
    test('$name theme: text pairs reach 4.5 to 1', () {
      final ColorScheme c = theme.colorScheme;
      final StatusColors s = theme.extension<StatusColors>()!;
      final Map<String, (Color, Color)> pairs = <String, (Color, Color)>{
        'onPrimary/primary': (c.onPrimary, c.primary),
        // Text on the page, on cards and on the menus.
        for (final (String ground, Color surface) in <(String, Color)>[
          ('surface', c.surface),
          ('card', c.surfaceContainerLow),
          ('menu', c.surfaceContainer),
        ]) ...<String, (Color, Color)>{
          'onSurface/$ground': (c.onSurface, surface),
          'neutral/$ground': (c.onSurfaceVariant, surface),
          'primary/$ground': (c.primary, surface),
          'error/$ground': (c.error, surface),
          'success/$ground': (s.success, surface),
          'warning/$ground': (s.warning, surface),
        },
      };
      for (final MapEntry<String, (Color, Color)> pair in pairs.entries) {
        expect(
          contrastRatio(pair.value.$1, pair.value.$2),
          greaterThanOrEqualTo(4.5),
          reason: pair.key,
        );
      }
    });
  }
}
