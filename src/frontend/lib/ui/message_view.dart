import 'package:material_ui/material_ui.dart';

import '../app/app_theme.dart';

class MessageAction {
  const MessageAction(this.label, this.onPressed);

  final String label;
  final VoidCallback onPressed;
}

/// A centered message with at most one main and one secondary action.
class MessageView extends StatelessWidget {
  const MessageView({
    super.key,
    required this.icon,
    required this.message,
    this.primary,
    this.secondary,
  });

  final IconData icon;
  final String message;
  final MessageAction? primary;
  final MessageAction? secondary;

  @override
  Widget build(BuildContext context) {
    final MessageAction? primary = this.primary;
    final MessageAction? secondary = this.secondary;
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(AppSpacing.lg),
        child: ConstrainedBox(
          constraints: const BoxConstraints(
            maxWidth: AppSpacing.maxMessageWidth,
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              Icon(icon, size: 48),
              const SizedBox(height: AppSpacing.md),
              Semantics(
                header: true,
                liveRegion: true,
                child: Text(
                  message,
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.titleMedium,
                ),
              ),
              if (primary != null) ...<Widget>[
                const SizedBox(height: AppSpacing.lg),
                FilledButton(
                  autofocus: true,
                  onPressed: primary.onPressed,
                  child: Text(primary.label),
                ),
              ],
              if (secondary != null) ...<Widget>[
                const SizedBox(height: AppSpacing.sm),
                TextButton(
                  onPressed: secondary.onPressed,
                  child: Text(secondary.label),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
