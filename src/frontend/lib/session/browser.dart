import 'dart:typed_data';

/// What the session needs from the browser.
abstract interface class Browser {
  /// The current address of the page.
  Uri get location;

  /// Changes the address without loading and without a new history entry.
  void replaceAddress(Uri address);

  /// Leaves the page, replacing the current history entry.
  void leaveTo(Uri address);

  /// Opens `address` in a new tab, which gets no access to this one.
  void openTab(Uri address);

  /// The only value kept across the visit to the login, for this tab. It never
  /// holds a token.
  String? readPending();

  void writePending(String value);

  void clearPending();

  /// Whether closing or reloading the page asks first.
  void askBeforeLeaving({required bool ask});

  /// Offers `bytes` to the user as a file with that name.
  void saveFile(String name, Uint8List bytes);

  /// Tells the other tabs of this site that the user signed out. The message
  /// carries no token and no name.
  void announceSignOut();

  void onSignOutElsewhere(void Function() listener);
}
