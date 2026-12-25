import 'package:material_ui/material_ui.dart';

import '../app/app_theme.dart';
import '../l10n/app_localizations.dart';

/// A warning line with its icon, for text that must not rely on color alone.
/// The action goes under the text, so neither is squeezed on a narrow screen.
class WarningLine extends StatelessWidget {
  const WarningLine(this.text, {super.key, this.action});

  final String text;
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    final Color color = Theme.of(context).extension<StatusColors>()!.warning;
    return Padding(
      padding: const EdgeInsets.symmetric(
        horizontal: AppSpacing.md,
        vertical: AppSpacing.xs,
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(Icons.warning_amber, color: color),
          const SizedBox(width: AppSpacing.sm),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(text, style: TextStyle(color: color)),
                ?action,
              ],
            ),
          ),
        ],
      ),
    );
  }
}

/// Puts the "Sample data" strip above a screen while the data is fake.
class WithSampleStrip extends StatelessWidget {
  const WithSampleStrip({super.key, required this.sample, required this.child});

  final bool sample;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        if (sample) WarningLine(AppLocalizations.of(context).sampleData),
        Expanded(child: child),
      ],
    );
  }
}
