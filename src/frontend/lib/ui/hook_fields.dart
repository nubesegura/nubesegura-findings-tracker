/// Where an exception of a hook applies: accounts, Regions, stack and resource.
library;

import 'package:material_ui/material_ui.dart';

import '../api/hook_controls.dart';
import '../api/hook_registration.dart';
import '../app/app_theme.dart';
import '../l10n/app_localizations.dart';
import 'form_widgets.dart';

class HookFields extends StatelessWidget {
  const HookFields({
    super.key,
    required this.control,
    required this.accounts,
    required this.regions,
    required this.values,
    required this.focus,
    required this.error,
    required this.onChanged,
    required this.onAdd,
    required this.onRemove,
    required this.onRegion,
  });

  /// Null while none is chosen: the Regions come from it.
  final HookControl? control;
  final List<String> accounts;
  final Set<String> regions;

  /// The texts of the form and its focus nodes, by the names of the contract.
  final Map<String, String> values;
  final Map<String, FocusNode> focus;
  final String? Function(String field) error;
  final void Function(String field, String value) onChanged;
  final VoidCallback onAdd;
  final ValueChanged<String> onRemove;
  final void Function(String region, bool chosen) onRegion;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    final HookControl? control = this.control;
    final int total = accounts.length * regions.length;
    final String count = l10n.combinations(
      accounts.length,
      regions.length,
      total,
      maxCombinations,
    );
    Widget entry(
      String field,
      String label, {
      String? help,
      VoidCallback? onSubmitted,
    }) => TextEntry(
      key: ValueKey<String>(field),
      focusNode: focus[field],
      value: values[field] ?? '',
      label: label,
      help: help,
      error: error(field),
      onChanged: (String value) => onChanged(field, value),
      onSubmitted: onSubmitted,
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Expanded(
              child: entry(
                'account_id',
                l10n.awsAccount,
                help: l10n.accountHelp,
                onSubmitted: onAdd,
              ),
            ),
            const SizedBox(width: AppSpacing.sm),
            Padding(
              padding: const EdgeInsets.only(top: AppSpacing.sm),
              child: OutlinedButton(
                onPressed: onAdd,
                child: Text(l10n.addAccount),
              ),
            ),
          ],
        ),
        Wrap(
          spacing: AppSpacing.sm,
          runSpacing: AppSpacing.sm,
          children: <Widget>[
            for (final String account in accounts)
              Card.outlined(
                margin: EdgeInsets.zero,
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    const SizedBox(width: AppSpacing.md),
                    Flexible(child: Text(account)),
                    IconButton(
                      tooltip: l10n.removeAccount(account),
                      icon: const Icon(Icons.close),
                      onPressed: () => onRemove(account),
                    ),
                  ],
                ),
              ),
          ],
        ),
        SectionTitle(l10n.regions),
        if (control == null)
          Padding(
            padding: const EdgeInsets.only(bottom: AppSpacing.sm),
            child: Text(l10n.chooseControlFirst),
          )
        else
          Focus(
            focusNode: focus['region'],
            child: Semantics(
              container: true,
              explicitChildNodes: true,
              label: l10n.regions,
              child: Column(
                children: <Widget>[
                  for (final String region in control.regions)
                    CheckboxListTile(
                      contentPadding: EdgeInsets.zero,
                      controlAffinity: ListTileControlAffinity.leading,
                      title: Text(region),
                      value: regions.contains(region),
                      onChanged: (bool? chosen) => onRegion(region, chosen!),
                    ),
                ],
              ),
            ),
          ),
        // Above the maximum the count itself is the error.
        if (total <= maxCombinations)
          if (error('region') case final String text) ErrorText(text),
        Padding(
          padding: const EdgeInsets.only(bottom: AppSpacing.md),
          child: total > maxCombinations
              ? ErrorText(count)
              : Semantics(liveRegion: true, child: Text(count)),
        ),
        entry('stack_name', l10n.stackName, help: l10n.stackHelp),
        if (control?.wholeStack ?? false)
          ValueLine(l10n.resource, l10n.wholeStack)
        else
          entry('logical_id', l10n.logicalId, help: l10n.logicalIdHelp),
      ],
    );
  }
}
