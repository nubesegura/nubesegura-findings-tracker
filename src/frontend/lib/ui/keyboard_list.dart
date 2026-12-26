import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../app/app_theme.dart';

/// A list that takes the keyboard focus and scrolls with the arrow, page, Home
/// and End keys. The focus is framed only for who uses a keyboard, never on a
/// touch screen.
class KeyboardList extends StatefulWidget {
  const KeyboardList({
    super.key,
    required this.itemCount,
    required this.itemBuilder,
  });

  final int itemCount;
  final IndexedWidgetBuilder itemBuilder;

  @override
  State<KeyboardList> createState() => _KeyboardListState();
}

class _KeyboardListState extends State<KeyboardList> {
  static const double _line = 50;

  /// Share of the visible height that a page key moves.
  static const double _page = 0.8;

  final ScrollController _controller = ScrollController();
  bool _framed = false;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _scrollTo(double Function(ScrollPosition position) target) {
    final ScrollPosition position = _controller.position;
    _controller.jumpTo(
      target(position)
          .clamp(position.minScrollExtent, position.maxScrollExtent),
    );
  }

  void _scrollBy(double Function(ScrollPosition position) distance) =>
      _scrollTo((ScrollPosition p) => p.pixels + distance(p));

  @override
  Widget build(BuildContext context) {
    return CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        const SingleActivator(LogicalKeyboardKey.arrowUp): () =>
            _scrollBy((_) => -_line),
        const SingleActivator(LogicalKeyboardKey.arrowDown): () =>
            _scrollBy((_) => _line),
        const SingleActivator(LogicalKeyboardKey.pageUp): () =>
            _scrollBy((ScrollPosition p) => -p.viewportDimension * _page),
        const SingleActivator(LogicalKeyboardKey.pageDown): () =>
            _scrollBy((ScrollPosition p) => p.viewportDimension * _page),
        const SingleActivator(LogicalKeyboardKey.home): () =>
            _scrollTo((ScrollPosition p) => p.minScrollExtent),
        const SingleActivator(LogicalKeyboardKey.end): () =>
            _scrollTo((ScrollPosition p) => p.maxScrollExtent),
      },
      child: FocusableActionDetector(
        autofocus: true,
        onShowFocusHighlight: (bool show) => setState(() => _framed = show),
        child: DecoratedBox(
          position: DecorationPosition.foreground,
          decoration: BoxDecoration(
            border: Border.all(
              width: 2,
              color: _framed
                  ? Theme.of(context).colorScheme.primary
                  : Colors.transparent,
            ),
          ),
          child: ListView.separated(
            controller: _controller,
            padding: const EdgeInsets.symmetric(vertical: AppSpacing.sm),
            itemCount: widget.itemCount,
            separatorBuilder: (_, _) => const Divider(),
            itemBuilder: widget.itemBuilder,
          ),
        ),
      ),
    );
  }
}
