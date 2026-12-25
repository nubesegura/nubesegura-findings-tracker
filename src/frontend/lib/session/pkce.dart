import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';

String _base64Url(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// 256 random bits, for the state, the nonce and the code verifier.
String randomToken(Random random) =>
    _base64Url(List<int>.generate(32, (_) => random.nextInt(256)));

/// The S256 code challenge of RFC 7636.
String codeChallenge(String verifier) =>
    _base64Url(sha256.convert(ascii.encode(verifier)).bytes);
