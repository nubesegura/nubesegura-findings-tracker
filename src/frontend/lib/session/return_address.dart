/// The screens of the site, after the `#` of its address.
const String repositoriesPath = '/repositories';
const String signedOutPath = '/signed-out';
const String loginFailedPath = '/login-failed';

/// False when the percent encoding of an address is not text.
bool isReadable(Uri uri) {
  try {
    uri.pathSegments;
    uri.queryParametersAll;
    return true;
  } on FormatException {
    return false;
  }
}
