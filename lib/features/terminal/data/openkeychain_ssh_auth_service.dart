import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';

typedef OpenKeychainAndroidCheck = bool Function();

class OpenKeychainSshKeySelection {
  const OpenKeychainSshKeySelection({
    required this.keyId,
    required this.description,
    this.sshPublicKey,
  });

  final String keyId;
  final String description;
  final String? sshPublicKey;

  OpenKeychainSshKeySelection copyWith({String? sshPublicKey}) {
    return OpenKeychainSshKeySelection(
      keyId: keyId,
      description: description,
      sshPublicKey: sshPublicKey ?? this.sshPublicKey,
    );
  }
}

class OpenKeychainSshAuthException implements Exception {
  const OpenKeychainSshAuthException({
    required this.code,
    required this.message,
    this.cause,
  });

  factory OpenKeychainSshAuthException.fromPlatformException(
    PlatformException exception,
  ) {
    return OpenKeychainSshAuthException(
      code: exception.code,
      message: exception.message ?? 'OpenKeychain SSH authentication failed.',
      cause: exception,
    );
  }

  static const unsupportedCode = 'unsupported';
  static const unavailableCode = 'unavailable';
  static const badArgumentsCode = 'bad_arguments';
  static const cancelledCode = 'cancelled';
  static const openKeychainErrorCode = 'openkeychain_error';
  static const userInteractionFailedCode = 'user_interaction_failed';
  static const malformedResponseCode = 'malformed_response';

  final String code;
  final String message;
  final Object? cause;

  bool get isUnsupported => code == unsupportedCode;
  bool get isUnavailable => code == unavailableCode || isUnsupported;
  bool get isCancelled => code == cancelledCode;

  @override
  String toString() => 'OpenKeychainSshAuthException($code): $message';
}

String describeOpenKeychainSshAuthException(
  OpenKeychainSshAuthException error,
) {
  return switch (error.code) {
    OpenKeychainSshAuthException.unsupportedCode ||
    OpenKeychainSshAuthException.unavailableCode =>
      'OpenKeychain SSH auth is only available on Android with OpenKeychain '
          'installed. Install OpenKeychain and try again.',
    OpenKeychainSshAuthException.cancelledCode =>
      'OpenKeychain SSH authentication was cancelled.',
    OpenKeychainSshAuthException.badArgumentsCode =>
      'OpenKeychain SSH auth was given invalid key data. Select the key '
          'again.',
    OpenKeychainSshAuthException.openKeychainErrorCode =>
      'OpenKeychain could not complete SSH authentication. Open OpenKeychain, '
          'check the selected key, and try again.',
    OpenKeychainSshAuthException.userInteractionFailedCode =>
      'OpenKeychain could not open the approval prompt. Unlock OpenKeychain '
          'and try again.',
    OpenKeychainSshAuthException.malformedResponseCode =>
      'OpenKeychain returned an unexpected SSH response. Select the key '
          'again.',
    _ => 'OpenKeychain SSH authentication failed.',
  };
}

abstract interface class OpenKeychainSshAuthService {
  Future<bool> isAvailable();
  Future<OpenKeychainSshKeySelection> selectKey();
  Future<String> getSshPublicKey(String keyId);
  Future<Uint8List> sign({
    required String keyId,
    required Uint8List challenge,
    required int hashAlgorithm,
  });
}

class OpenKeychainSshHashAlgorithm {
  const OpenKeychainSshHashAlgorithm._();

  static const sha1 = 0;
  static const sha224 = 1;
  static const sha256 = 2;
  static const sha384 = 3;
  static const sha512 = 4;
  static const ripemd160 = 5;
}

class MethodChannelOpenKeychainSshAuthService
    implements OpenKeychainSshAuthService {
  const MethodChannelOpenKeychainSshAuthService({
    MethodChannel channel = const MethodChannel('conduit/openkeychain_ssh_auth'),
    OpenKeychainAndroidCheck isAndroid = _defaultIsAndroid,
  }) : _channel = channel,
       _isAndroid = isAndroid;

  final MethodChannel _channel;
  final OpenKeychainAndroidCheck _isAndroid;

  static bool _defaultIsAndroid() => Platform.isAndroid;

  @override
  Future<bool> isAvailable() async {
    if (!_isAndroid()) return false;
    try {
      return await _channel.invokeMethod<bool>('isAvailable') ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException catch (exception) {
      throw OpenKeychainSshAuthException.fromPlatformException(exception);
    }
  }

  @override
  Future<OpenKeychainSshKeySelection> selectKey() async {
    _ensureAndroid();
    try {
      final result = await _channel.invokeMapMethod<String, Object?>(
        'selectKey',
      );
      return _parseSelection(result);
    } on MissingPluginException catch (exception) {
      throw _unsupported(cause: exception);
    } on PlatformException catch (exception) {
      throw OpenKeychainSshAuthException.fromPlatformException(exception);
    }
  }

  @override
  Future<String> getSshPublicKey(String keyId) async {
    _ensureAndroid();
    try {
      final result = await _channel.invokeMapMethod<String, Object?>(
        'getSshPublicKey',
        <String, Object?>{'keyId': keyId},
      );
      return _parseSshPublicKey(result);
    } on MissingPluginException catch (exception) {
      throw _unsupported(cause: exception);
    } on PlatformException catch (exception) {
      throw OpenKeychainSshAuthException.fromPlatformException(exception);
    }
  }

  @override
  Future<Uint8List> sign({
    required String keyId,
    required Uint8List challenge,
    required int hashAlgorithm,
  }) async {
    _ensureAndroid();
    try {
      final signature = await _channel.invokeMethod<Uint8List>(
        'sign',
        <String, Object?>{
          'keyId': keyId,
          'challenge': challenge,
          'hashAlgorithm': hashAlgorithm,
        },
      );
      if (signature == null) {
        throw _malformed('OpenKeychain sign returned no signature bytes.');
      }
      return signature;
    } on MissingPluginException catch (exception) {
      throw _unsupported(cause: exception);
    } on PlatformException catch (exception) {
      throw OpenKeychainSshAuthException.fromPlatformException(exception);
    }
  }

  void _ensureAndroid() {
    if (!_isAndroid()) throw _unsupported();
  }

  OpenKeychainSshKeySelection _parseSelection(Map<String, Object?>? result) {
    final keyId = result?['keyId'];
    final description = result?['keyDescription'];
    if (keyId is! String || keyId.isEmpty) {
      throw _malformed('OpenKeychain key selection returned no key id.');
    }
    if (description is! String || description.isEmpty) {
      throw _malformed('OpenKeychain key selection returned no description.');
    }
    final sshPublicKey = result?['sshPublicKey'];
    return OpenKeychainSshKeySelection(
      keyId: keyId,
      description: description,
      sshPublicKey: sshPublicKey is String && sshPublicKey.isNotEmpty
          ? sshPublicKey
          : null,
    );
  }

  String _parseSshPublicKey(Map<String, Object?>? result) {
    final sshPublicKey = result?['sshPublicKey'];
    if (sshPublicKey is! String || sshPublicKey.isEmpty) {
      throw _malformed('OpenKeychain returned no SSH public key.');
    }
    return sshPublicKey;
  }

  OpenKeychainSshAuthException _unsupported({Object? cause}) {
    return OpenKeychainSshAuthException(
      code: OpenKeychainSshAuthException.unsupportedCode,
      message: 'OpenKeychain SSH authentication is only supported on Android.',
      cause: cause,
    );
  }

  OpenKeychainSshAuthException _malformed(String message) {
    return OpenKeychainSshAuthException(
      code: OpenKeychainSshAuthException.malformedResponseCode,
      message: message,
    );
  }
}
