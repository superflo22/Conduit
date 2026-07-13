import 'dart:async';
import 'dart:convert';

import 'package:conduit/core/app_failure.dart';
import 'package:conduit/features/hosts/domain/saved_host.dart';
import 'package:conduit/features/terminal/data/fido_hardware_key_ctap_device.dart';
import 'package:conduit/features/terminal/data/openkeychain_ssh_auth_service.dart';
import 'package:conduit/features/terminal/data/openssh_security_key_signer.dart';
import 'package:conduit/features/terminal/data/tcp_ssh_socket.dart';
import 'package:conduit/features/terminal/domain/host_key_verifier.dart';
import 'package:conduit/features/terminal/domain/security_key_interaction.dart';
import 'package:dartssh2/dartssh2.dart';
import 'package:flutter/foundation.dart' show Uint8List, visibleForTesting;
import 'package:pinenacl/ed25519.dart' as ed25519;

typedef SshKeyPairParser =
    List<SSHKeyPair> Function(String pemText, String? passphrase);

class SshClientFactory {
  SshClientFactory(
    this._hostKeyVerifier, {
    OpenSshSecurityKeySigner? securityKeySigner,
    OpenKeychainSshAuthService? openKeychainSshAuthService,
    SshKeyPairParser? keyPairParser,
  }) : _securityKeySigner =
           securityKeySigner ??
           OpenSshSecurityKeySigner(
             openDevice: FidoHardwareKeyCtapDevice.open,
             closeDevice: FidoHardwareKeyCtapDevice.close,
             onStatus: SecurityKeyInteraction.instance.announce,
             onPinRequest: SecurityKeyInteraction.instance.requestPin,
             onKeySelect: SecurityKeyInteraction.instance.requestKeySelection,
           ),
       _openKeychainSshAuthService =
           openKeychainSshAuthService ??
           const MethodChannelOpenKeychainSshAuthService(),
       _keyPairParser = keyPairParser ?? SSHKeyPair.fromPem;

  final HostKeyVerifier _hostKeyVerifier;
  final OpenSshSecurityKeySigner _securityKeySigner;
  final OpenKeychainSshAuthService _openKeychainSshAuthService;
  final SshKeyPairParser _keyPairParser;
  SSHKeyPair? _externalAuthIdentity;

  Future<SSHClient> connect(SavedHost host) async {
    SSHSocket? socket;
    try {
      socket = await TcpSshSocket.connect(
        host.host.trim(),
        host.port,
        timeout: Duration(seconds: host.connectionTimeoutSeconds),
      );
      final identities = await _identitiesFor(host);
      return SSHClient(
        socket,
        username: host.username.trim(),
        identities: identities,
        agentHandler: _agentHandlerFor(host, identities),
        onPasswordRequest: _passwordRequestFor(host),
        onUserInfoRequest: _userInfoRequestFor(host),
        onVerifyHostKey: (type, fingerprint) {
          return _hostKeyVerifier.verify(
            host: host.host.trim(),
            port: host.port,
            type: type,
            fingerprint: _formatFingerprint(fingerprint),
          );
        },
      );
    } catch (_) {
      unawaited(socket?.close() ?? Future<void>.value());
      rethrow;
    }
  }

  Future<List<SSHKeyPair>?> _identitiesFor(SavedHost host) async {
    if (host.authMethod == SshAuthMethod.openKeychain) {
      return _openKeychainIdentitiesFor(host);
    }
    if (host.authMethod == SshAuthMethod.external &&
        host.externalAuthOfferKey) {
      return [_externalAuthIdentity ??= _generateExternalAuthIdentity()];
    }
    if (host.authMethod == SshAuthMethod.hardwareKey) {
      return _hardwareKeyIdentitiesFor(host);
    }
    if (host.authMethod != SshAuthMethod.privateKey) {
      return null;
    }
    try {
      final keyPairs = _keyPairParser(
        host.privateKey,
        host.passphrase.isEmpty ? null : host.passphrase,
      );
      if (keyPairs.any((keyPair) => keyPair is OpenSSHSecurityKeyPair)) {
        throw const AppFailure(
          'This is a hardware-key stub. Choose Hardware key instead.',
        );
      }
      return _securityKeySigner.attach(keyPairs);
    } catch (error) {
      if (error is AppFailure) {
        rethrow;
      }
      throw AppFailure('Private key could not be loaded.', error);
    }
  }

  List<SSHKeyPair> _hardwareKeyIdentitiesFor(SavedHost host) {
    final entries = host.effectiveHardwareKeys;
    if (entries.isEmpty) {
      throw const AppFailure('Add at least one hardware key to this host.');
    }
    final keyPairs = <SSHKeyPair>[];
    final labels = <String>[];
    for (var i = 0; i < entries.length; i++) {
      final entry = entries[i];
      final label = entry.label.trim().isEmpty
          ? 'hardware key ${i + 1}'
          : entry.label.trim();
      final List<SSHKeyPair> parsed;
      try {
        parsed = _keyPairParser(
          entry.privateKey,
          entry.passphrase.isEmpty ? null : entry.passphrase,
        );
      } catch (error) {
        throw AppFailure('Hardware key "$label" could not be loaded.', error);
      }
      final securityKeyPairs = parsed
          .whereType<OpenSSHSecurityKeyPair>()
          .toList(growable: false);
      if (securityKeyPairs.isEmpty) {
        throw AppFailure(
          'Hardware key "$label" requires an OpenSSH security-key stub '
          '(id_ed25519_sk or id_ecdsa_sk), not a normal private key.',
        );
      }
      for (final keyPair in securityKeyPairs) {
        keyPairs.add(keyPair);
        labels.add(label);
      }
    }
    return _securityKeySigner.attach(keyPairs, labels: labels);
  }

  Future<List<SSHKeyPair>> _openKeychainIdentitiesFor(SavedHost host) async {
    final keyId = host.openKeychainKeyId.trim();
    if (keyId.isEmpty) {
      throw const AppFailure('OpenKeychain SSH key metadata is incomplete.');
    }

    try {
      final cachedPublicKeyText = host.openKeychainSshPublicKey.trim();
      final publicKeyText = cachedPublicKeyText.isNotEmpty
          ? cachedPublicKeyText
          : (await _openKeychainSshAuthService.getSshPublicKey(keyId)).trim();
      if (publicKeyText.isEmpty) {
        throw const AppFailure('OpenKeychain SSH public key is empty.');
      }
      final parsedKey = _parseOpenKeychainPublicKey(publicKeyText);
      return [
        SSHCallbackKeyPair(
          name: parsedKey.algorithm,
          type: parsedKey.algorithm,
          publicKey: _RawSshHostKey(parsedKey.blob),
          signer: (data) async {
            try {
              final signature = await _openKeychainSshAuthService.sign(
                keyId: keyId,
                challenge: data,
                hashAlgorithm: _openKeychainHashAlgorithmFor(
                  parsedKey.algorithm,
                ),
              );
              return _RawSshSignature(signature);
            } on OpenKeychainSshAuthException catch (error) {
              throw AppFailure(
                describeOpenKeychainSshAuthException(error),
                error,
              );
            } catch (error) {
              throw AppFailure(
                'OpenKeychain SSH authentication failed.',
                error,
              );
            }
          },
        ),
      ];
    } on AppFailure {
      rethrow;
    } catch (error) {
      throw AppFailure(
        'OpenKeychain SSH public key could not be loaded.',
        error,
      );
    }
  }

  _ParsedOpenKeychainPublicKey _parseOpenKeychainPublicKey(String text) {
    final fields = text.split(RegExp(r'\s+'));
    if (fields.length < 2 || fields[0].isEmpty || fields[1].isEmpty) {
      throw const AppFailure('OpenKeychain SSH public key is malformed.');
    }
    final algorithm = fields[0];
    final blob = Uint8List.fromList(base64Decode(fields[1]));
    final blobType = SSHHostKey.getType(blob);
    if (blobType != algorithm) {
      throw AppFailure(
        'OpenKeychain SSH public key type mismatch: expected $algorithm but got $blobType.',
      );
    }
    _openKeychainHashAlgorithmFor(algorithm);
    return _ParsedOpenKeychainPublicKey(algorithm: algorithm, blob: blob);
  }

  int _openKeychainHashAlgorithmFor(String algorithm) {
    return switch (algorithm) {
      'ecdsa-sha2-nistp256' => OpenKeychainSshHashAlgorithm.sha256,
      'ecdsa-sha2-nistp384' => OpenKeychainSshHashAlgorithm.sha384,
      'ecdsa-sha2-nistp521' => OpenKeychainSshHashAlgorithm.sha512,
      // OpenKeychain ignores the hash for EdDSA; sha512 matches Ed25519 size.
      'ssh-ed25519' => OpenKeychainSshHashAlgorithm.sha512,
      'ssh-rsa' ||
      'rsa-sha2-256' ||
      'rsa-sha2-512' => OpenKeychainSshHashAlgorithm.sha256,
      _ => throw AppFailure(
        'OpenKeychain SSH key type "$algorithm" is not supported.',
      ),
    };
  }

  @visibleForTesting
  Future<List<SSHKeyPair>?> identitiesForTesting(SavedHost host) =>
      _identitiesFor(host);

  SSHAgentHandler? _agentHandlerFor(
    SavedHost host,
    List<SSHKeyPair>? identities,
  ) {
    if (host.authMethod == SshAuthMethod.external ||
        host.authMethod == SshAuthMethod.openKeychain ||
        !host.forwardAgent ||
        identities == null ||
        identities.isEmpty) {
      return null;
    }
    return SSHKeyPairAgent(identities);
  }

  @visibleForTesting
  Future<SSHAgentHandler?> agentHandlerForTesting(SavedHost host) async =>
      _agentHandlerFor(host, await _identitiesFor(host));

  @visibleForTesting
  String formatFingerprintForTesting(Uint8List bytes) =>
      _formatFingerprint(bytes);

  @visibleForTesting
  String Function()? passwordRequestForTesting(SavedHost host) =>
      _passwordRequestFor(host);

  @visibleForTesting
  SSHUserInfoRequestHandler? userInfoRequestForTesting(SavedHost host) =>
      _userInfoRequestFor(host);

  String Function()? _passwordRequestFor(SavedHost host) {
    return host.authMethod == SshAuthMethod.password
        ? () => host.password
        : null;
  }

  SSHUserInfoRequestHandler? _userInfoRequestFor(SavedHost host) {
    if (host.authMethod != SshAuthMethod.password) {
      return null;
    }
    return (request) {
      var answered = false;
      return [
        for (final prompt in request.prompts)
          if (!prompt.echo && !answered)
            (() {
              answered = true;
              return host.password;
            })()
          else
            '',
      ];
    };
  }

  SSHKeyPair _generateExternalAuthIdentity() {
    final signingKey = ed25519.SigningKey.generate();
    return OpenSSHEd25519KeyPair(
      Uint8List.fromList(signingKey.verifyKey.asTypedList),
      Uint8List.fromList(signingKey.asTypedList),
      'conduit-external-auth',
    );
  }

  String _formatFingerprint(Uint8List bytes) {
    final text = utf8.decode(bytes, allowMalformed: true);
    if (text.startsWith('SHA256:')) {
      return text;
    }
    final parts = bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0'));
    return 'MD5:${parts.join(':')}';
  }
}

final class _ParsedOpenKeychainPublicKey {
  const _ParsedOpenKeychainPublicKey({
    required this.algorithm,
    required this.blob,
  });

  final String algorithm;
  final Uint8List blob;
}

final class _RawSshHostKey implements SSHHostKey {
  const _RawSshHostKey(this._encoded);

  final Uint8List _encoded;

  @override
  Uint8List encode() => _encoded;
}

final class _RawSshSignature implements SSHSignature {
  const _RawSshSignature(this._encoded);

  final Uint8List _encoded;

  @override
  Uint8List encode() => _encoded;
}
