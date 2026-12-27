import 'dart:async';

import 'package:material_ui/material_ui.dart';

/// How often an open screen asks again, so that a removed access or an ended
/// session do not leave data on it.
const Duration stateRecheck = Duration(minutes: 5);

/// Asks again from time to time and when the page is shown again.
class Recheck extends StatefulWidget {
  const Recheck({super.key, required this.onRecheck, required this.child});

  final VoidCallback onRecheck;
  final Widget child;

  @override
  State<Recheck> createState() => _RecheckState();
}

class _RecheckState extends State<Recheck> {
  late final Timer _timer;
  late final AppLifecycleListener _lifecycle;

  @override
  void initState() {
    super.initState();
    _timer = Timer.periodic(stateRecheck, (_) => widget.onRecheck());
    _lifecycle = AppLifecycleListener(onShow: () => widget.onRecheck());
  }

  @override
  void dispose() {
    _lifecycle.dispose();
    _timer.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
