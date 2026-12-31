/// The screens of the site, after the `#` of its address.
const String repositoriesPath = '/repositories';
const String signedOutPath = '/signed-out';
const String loginFailedPath = '/login-failed';
const String findingsPath = '/findings';
const String scansPath = '/scans';
const String exceptionsPath = '/exceptions';
const String newExceptionPath = '$exceptionsPath/new';
const String markPath = '$exceptionsPath/mark';

/// An identifier that says nothing about the finding.
final RegExp findingIdPattern = RegExp(r'^[0-9a-f]{32}$');

String findingPath(String id) => '$findingsPath/$id';

String exceptionPath(String id) => '$exceptionsPath/$id';

/// True for the address of one finding, the only one kept across the login.
bool isFindingPath(String path) =>
    path.startsWith('$findingsPath/') &&
    findingIdPattern.hasMatch(path.substring(findingsPath.length + 1));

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
