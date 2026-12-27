import 'package:material_ui/material_ui.dart';

import '../api/api_client.dart';
import '../l10n/app_localizations.dart';
import '../session/session.dart';
import 'message_view.dart';
import 'sample_strip.dart';

/// The words for a request that failed.
String failureMessage(AppLocalizations l10n, ApiFailure failure) {
  final String? reference = failure.reference;
  return switch (failure.kind) {
    ApiFailureKind.tooManyRequests => l10n.tooManyRequests,
    _ =>
      reference == null
          ? l10n.unexpectedError
          : l10n.unexpectedErrorReference(reference),
  };
}

/// A screen that could not load, with its way to try again.
class FailureView extends StatelessWidget {
  const FailureView(this.failure, {super.key, required this.onRetry});

  final ApiFailure failure;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return MessageView(
      icon: failure.kind == ApiFailureKind.tooManyRequests
          ? Icons.hourglass_empty
          : Icons.error_outline,
      message: failureMessage(l10n, failure),
      primary: MessageAction(l10n.tryAgain, onRetry),
    );
  }
}

class NoAccessView extends StatelessWidget {
  const NoAccessView(this.session, {super.key});

  final Session session;

  @override
  Widget build(BuildContext context) {
    final AppLocalizations l10n = AppLocalizations.of(context);
    return MessageView(
      icon: Icons.lock_outline,
      message: l10n.noAccessMessage,
      secondary: MessageAction(l10n.signOut, session.signOut),
    );
  }
}

/// Above data that stays on screen after a request failed.
class RetryLine extends StatelessWidget {
  const RetryLine(this.message, {super.key, required this.onRetry});

  final String message;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    return Semantics(
      liveRegion: true,
      child: WarningLine(
        message,
        action: TextButton(
          onPressed: onRetry,
          child: Text(AppLocalizations.of(context).tryAgain),
        ),
      ),
    );
  }
}
