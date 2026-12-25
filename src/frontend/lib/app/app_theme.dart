import 'package:material_ui/material_ui.dart';

const String kFontFamily = 'Roboto';

/// 4-point spacing scale.
abstract final class AppSpacing {
  static const double xs = 4;
  static const double sm = 8;
  static const double md = 16;
  static const double lg = 24;

  /// Maximum width of a message on wide screens.
  static const double maxMessageWidth = 480;

  /// Maximum width of the content of a screen.
  static const double maxContentWidth = 840;
}

/// Below this width the layout is the one of a phone (Material 3 compact).
bool isCompact(BuildContext context) => MediaQuery.sizeOf(context).width < 600;

/// Status colors of the UI brief that Material 3 does not provide.
@immutable
class StatusColors extends ThemeExtension<StatusColors> {
  const StatusColors({required this.success, required this.warning});

  static const StatusColors light = StatusColors(
    success: Color(0xFF1E6B34),
    warning: Color(0xFF7A5900),
  );

  static const StatusColors dark = StatusColors(
    success: Color(0xFF8CD9A0),
    warning: Color(0xFFF2C14E),
  );

  final Color success;
  final Color warning;

  @override
  StatusColors copyWith({Color? success, Color? warning}) {
    return StatusColors(
      success: success ?? this.success,
      warning: warning ?? this.warning,
    );
  }

  @override
  StatusColors lerp(StatusColors? other, double t) {
    if (other == null) return this;
    return StatusColors(
      success: Color.lerp(success, other.success, t)!,
      warning: Color.lerp(warning, other.warning, t)!,
    );
  }
}

/// The palette of the UI brief. The neutral color is `onSurfaceVariant`.
abstract final class AppTheme {
  static const Color _brandLight = Color(0xFF195073);
  static const Color _brandDark = Color(0xFF93CDF6);

  static ThemeData light() => _build(
    ColorScheme.fromSeed(seedColor: _brandLight).copyWith(
      primary: _brandLight,
      onPrimary: const Color(0xFFFFFFFF),
      error: const Color(0xFFBA1A1A),
      onError: const Color(0xFFFFFFFF),
    ),
    StatusColors.light,
  );

  static ThemeData dark() => _build(
    ColorScheme.fromSeed(
      seedColor: _brandLight,
      brightness: Brightness.dark,
    ).copyWith(
      primary: _brandDark,
      onPrimary: const Color(0xFF00344F),
      error: const Color(0xFFFFB4AB),
      onError: const Color(0xFF690005),
    ),
    StatusColors.dark,
  );

  static ThemeData _build(ColorScheme scheme, StatusColors status) {
    final ThemeData base = ThemeData(
      colorScheme: scheme,
      fontFamily: kFontFamily,
      visualDensity: VisualDensity.standard,
      materialTapTargetSize: MaterialTapTargetSize.padded,
    );
    return base.copyWith(
      extensions: <ThemeExtension<dynamic>>[status],
      appBarTheme: AppBarTheme(
        centerTitle: false,
        backgroundColor: scheme.surface,
        foregroundColor: scheme.onSurface,
        scrolledUnderElevation: 1,
      ),
    );
  }
}
