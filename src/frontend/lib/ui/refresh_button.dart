import 'package:material_ui/material_ui.dart';

import '../api/load_controller.dart';
import '../l10n/app_localizations.dart';

/// Asks the data of a screen again. Off while any of it is on its way.
class RefreshButton extends StatelessWidget {
  const RefreshButton({
    super.key,
    required this.lists,
    required this.onPressed,
  });

  final List<LoadController<Object?>> lists;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: Listenable.merge(lists),
      builder: (BuildContext context, _) => IconButton(
        tooltip: AppLocalizations.of(context).refresh,
        icon: const Icon(Icons.refresh),
        onPressed: lists.any((LoadController<Object?> l) => l.busy)
            ? null
            : onPressed,
      ),
    );
  }
}
