import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../api/load_controller.dart';
import '../app/app_theme.dart';
import '../l10n/app_localizations.dart';
import 'failure_view.dart';
import 'keyboard_list.dart';

/// The rows loaded so far. The following page is asked for when the end of the
/// list comes into view.
class PagedListView<T> extends StatelessWidget {
  const PagedListView({
    super.key,
    required this.list,
    required this.row,
    required this.onMore,
    this.complete,
  });

  final Paged<T> list;
  final Widget Function(T item) row;
  final VoidCallback onMore;

  /// Words under a complete list.
  final String? complete;

  @override
  Widget build(BuildContext context) {
    final bool footer = list.next != null || complete != null;
    final double side = isCompact(context) ? AppSpacing.md : AppSpacing.lg;
    return KeyboardList(
      itemCount: list.items.length + (footer ? 1 : 0),
      itemBuilder: (BuildContext context, int index) => Padding(
        padding: EdgeInsets.symmetric(
          horizontal: side,
          vertical: AppSpacing.xs,
        ),
        child: index < list.items.length
            ? row(list.items[index])
            : _footer(context),
      ),
    );
  }

  Widget _footer(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final ApiFailure? failure = list.moreFailure;
    if (failure != null) {
      return RetryLine(failureMessage(l10n, failure), onRetry: onMore);
    }
    if (list.next == null) return Text(complete!);
    return _More(onMore);
  }
}

class _More extends StatelessWidget {
  const _More(this.onShown);

  final VoidCallback onShown;

  @override
  Widget build(BuildContext context) {
    // The controller asks only once, however often this is built.
    WidgetsBinding.instance.addPostFrameCallback((_) => onShown());
    return Center(
      child: CircularProgressIndicator(
        semanticsLabel: AppLocalizations.of(context).loading,
      ),
    );
  }
}

/// Keeps the content of a wide window at a width that can be read.
class Contained extends StatelessWidget {
  const Contained({super.key, required this.child});

  final Widget child;

  @override
  Widget build(BuildContext context) {
    return Align(
      alignment: Alignment.topCenter,
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: AppSpacing.maxContentWidth),
        child: child,
      ),
    );
  }
}
