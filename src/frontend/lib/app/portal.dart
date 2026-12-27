import '../api/api_client.dart';
import '../api/findings.dart';
import '../api/scans.dart';
import '../session/session.dart';

/// What every screen with a session shares. The filters live here, in memory,
/// and never in the address.
class Portal {
  Portal({required this.session, required this.api});

  final Session session;
  final ApiClient api;

  /// The conditions the lists open with.
  FindingsFilter findingsFilter = const FindingsFilter();
  ScansFilter scansFilter = const ScansFilter();
}
