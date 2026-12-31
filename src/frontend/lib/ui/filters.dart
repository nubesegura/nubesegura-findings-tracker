import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import '../api/state.dart';
import '../app/app_theme.dart';
import '../l10n/app_localizations.dart';

/// One condition of a list: a button that opens its values.
class FilterMenu<T> extends StatelessWidget {
  const FilterMenu({
    super.key,
    required this.name,
    required this.all,
    required this.value,
    required this.options,
    required this.onChanged,
    this.showAll = false,
    this.fallback,
    this.wrapItems = false,
  });

  final String name;

  /// Words for no condition.
  final String all;
  final T? value;
  final Map<T, String> options;
  final ValueChanged<T?> onChanged;

  /// The button also says the words for no condition.
  final bool showAll;

  /// Words for a value that is not among the options.
  final String? fallback;

  /// For long options: they take more than one line.
  final bool wrapItems;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final T? value = this.value;
    final String? chosen = value == null
        ? (showAll ? all : null)
        : options[value] ?? fallback;
    final String label = chosen == null
        ? name
        : l10n.selectedFilter(name, chosen);
    Widget item(T? option, String text) => Semantics(
      selected: option == value,
      child: MenuItemButton(
        leadingIcon: Icon(
          Icons.check,
          color: option == value ? null : Colors.transparent,
        ),
        onPressed: () => onChanged(option),
        child: wrapItems
            ? ConstrainedBox(
                constraints: BoxConstraints(
                  // Room for the check and the edges of the menu.
                  maxWidth: math.min(
                    MediaQuery.sizeOf(context).width - AppSpacing.lg * 5,
                    AppSpacing.maxMessageWidth,
                  ),
                ),
                child: Padding(
                  padding: const EdgeInsets.symmetric(vertical: AppSpacing.xs),
                  child: Text(text),
                ),
              )
            : Text(text),
      ),
    );

    return MenuAnchor(
      menuChildren: <Widget>[
        item(null, all),
        for (final MapEntry<T, String> option in options.entries)
          item(option.key, option.value),
      ],
      builder: (BuildContext context, MenuController menu, _) => OutlinedButton(
        onPressed: () => menu.isOpen ? menu.close() : menu.open(),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            Flexible(child: Text(label, overflow: TextOverflow.ellipsis)),
            const Icon(Icons.arrow_drop_down),
          ],
        ),
      ),
    );
  }
}

/// The names to filter by repository.
Map<int, String> repositoryOptions(
  AppLocalizations l10n,
  List<RepositoryStatus> repositories,
) => <int, String>{
  for (final RepositoryStatus repository in repositories)
    repository.id:
        repository.name ?? l10n.privateRepository('${repository.id}'),
};

/// The filters of a list: in a row on a wide window, behind a button on a phone.
class FilterPanel extends StatelessWidget {
  const FilterPanel({
    super.key,
    required this.changes,
    required this.forbidden,
    required this.menus,
    required this.active,
    required this.onClear,
  });

  /// What the menus show.
  final Listenable changes;

  /// After a refusal of access the open sheet shows nothing.
  final ValueListenable<bool> forbidden;
  final List<Widget> Function(BuildContext context) menus;
  final int Function() active;
  final VoidCallback onClear;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    if (!isCompact(context)) {
      return Padding(
        padding: const EdgeInsets.symmetric(
          horizontal: AppSpacing.lg,
          vertical: AppSpacing.sm,
        ),
        child: Wrap(
          spacing: AppSpacing.sm,
          runSpacing: AppSpacing.sm,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: <Widget>[
            ...menus(context),
            TextButton(onPressed: onClear, child: Text(l10n.clearFilters)),
          ],
        ),
      );
    }
    final int count = active();
    return Padding(
      padding: const EdgeInsets.symmetric(
        horizontal: AppSpacing.md,
        vertical: AppSpacing.sm,
      ),
      child: OutlinedButton.icon(
        onPressed: () => _open(context),
        icon: const Icon(Icons.filter_list),
        label: Text(count == 0 ? l10n.filters : l10n.filtersCount(count)),
      ),
    );
  }

  Future<void> _open(BuildContext context) {
    return showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (BuildContext context) => ListenableBuilder(
        listenable: Listenable.merge(<Listenable>[changes, forbidden]),
        builder: (BuildContext context, _) => forbidden.value
            ? const SizedBox.shrink()
            : SingleChildScrollView(
                padding: const EdgeInsets.all(AppSpacing.md),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  spacing: AppSpacing.sm,
                  children: <Widget>[
                    ...menus(context),
                    TextButton(
                      onPressed: onClear,
                      child: Text(AppLocalizations.of(context).clearFilters),
                    ),
                  ],
                ),
              ),
      ),
    );
  }
}
