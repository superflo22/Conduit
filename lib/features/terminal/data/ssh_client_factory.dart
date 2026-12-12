import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:conduit/core/app_failure.dart';
import 'package:conduit/core/l10n/l10n.dart';
import 'package:conduit/features/hosts/domain/saved_host.dart';
import 'package:conduit/features/hosts/domain/saved_key.dart';
import 'package:conduit/features/hosts/domain/wake_on_lan.dart';
import 'package:conduit/features/terminal/data/bastion_ssh_socket.dart';
import 'package:conduit/features/terminal/data/fido_hardware_key_ctap_device.dart';
import 'package:conduit/features/terminal/data/openkeychain_ssh_auth_service.dart';
import 'package:conduit/features/terminal/data/openssh_security_key_signer.dart';
import 'package:conduit/features/terminal/data/tcp_ssh_socket.dart';
import 'package:conduit/features/terminal/data/wake_on_lan_sender.dart';
import 'package:conduit/features/terminal/domain/cert_authority.dart';
import 'package:conduit/features/terminal/domain/host_key_verifier.dart';
import 'package:conduit/features/terminal/domain/security_key_interaction.dart';
import 'package:conduit/features/terminal/domain/ssh_password_interaction.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:dartssh2/dartssh2.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:pinenacl/ed25519.dart' as ed25519;

typedef SshKeyPairParser =
    List<SSHKeyPair> Function(String pemText, String? passphrase);

/// Looks up a saved machine by id so it can be used as a bastion.
typedef BastionHostResolver = SavedHost? Function(String id);

class SshClientFactory {
  SshClientFactory(
    this._hostKeyVerifier, {
    this.resolveBastionHost,
    this.resolveKey,
    OpenSshSecurityKeySigner? securityKeySigner,
    OpenKeychainSshAuthService? openKeychainSshAuthService,
    SshKeyPairParser? keyPairParser,
    SshPasswordPrompt? passwordPrompt,
    WakeOnLanSender? wakeOnLanSender,
    this.wakeTimeout = const Duration(seconds: 90),
  }) : _wakeOnLan = wakeOnLanSender ?? sendWakeOnLan,
       _passwordPrompt =
           passwordPrompt ?? SshPasswordInteraction.instance.requestPassword,
       _securityKeySigner =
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
  final BastionHostResolver? resolveBastionHost;

  /// Looks up the keychain keys a machine references (#158).
  final SavedKeyResolver? resolveKey;
  final OpenSshSecurityKeySigner _securityKeySigner;
  final OpenKeychainSshAuthService _openKeychainSshAuthService;
  final SshKeyPairParser _keyPairParser;
  final SshPasswordPrompt _passwordPrompt;
  final WakeOnLanSender _wakeOnLan;

  /// How long to keep trying to reach a machine after waking it.
  final Duration wakeTimeout;
  SSHKeyPair? _externalAuthIdentity;

  /// Connects and authenticates. [onBanner] receives the server's login
  /// banners (#152).
  Future<SSHClient> connect(
    SavedHost host, {
    void Function(String banner)? onBanner,
  }) async {
    SSHSocket? socket;
    try {
      socket = await _socketFor(host);
      final identities = await _identitiesFor(host);
      final promptState = _PasswordPromptState();
      final authorities = await _certAuthoritiesFor(host);
      return SSHClient(
        socket,
        username: host.username.trim(),
        identities: identities,
        agentHandler: _agentHandlerFor(host, identities),
        onPasswordRequest: _passwordRequestFor(host, promptState),
        onUserInfoRequest: _userInfoRequestFor(host, promptState),
        // Ask for a host certificate only when a CA could vouch for it, as
        // ssh does; otherwise the host's plain key is trusted on first use.
        algorithms: authorities.isEmpty
            ? const SSHAlgorithms()
            : SSHAlgorithms(
                hostkey: [
                  ...SSHHostkeyType.certificates,
                  ...const SSHAlgorithms().hostkey,
                ],
              ),
        onVerifyHostKeyBlob: (type, hostKey) =>
            verifyHostKey(host, type, hostKey, authorities),
        onUserauthBanner: onBanner,
      );
    } catch (_) {
      socket?.destroy();
      rethrow;
    }
  }

  /// The trusted certificate authorities that cover [host].
  Future<List<CertAuthority>> _certAuthoritiesFor(SavedHost host) async {
    try {
      final authorities = await _hostKeyVerifier.loadCertAuthorities();
      return [
        for (final authority in authorities)
          if (authority.matchesHost(host.host.trim(), host.port)) authority,
      ];
    } on Object {
      return const [];
    }
  }

  /// Trusts a valid host certificate from one of [authorities] (#153).
  /// Anything else, including a certificate that fails the checks, falls
  /// back to the saved fingerprint of the host's plain key, like ssh.
  @visibleForTesting
  Future<bool> verifyHostKey(
    SavedHost host,
    String type,
    Uint8List hostKey,
    List<CertAuthority> authorities, {
    DateTime? now,
  }) async {
    final hostName = host.host.trim();
    var keyType = type;
    var key = hostKey;
    if (SSHCertificate.isCertificateType(type)) {
      final SSHCertificate certificate;
      try {
        certificate = SSHCertificate.decode(hostKey);
      } on FormatException {
        return false;
      }
      final problem = checkHostCertificate(
        certificate: certificate,
        host: hostName,
        port: host.port,
        authorities: authorities,
        now: now,
      );
      if (problem == null) return true;
      keyType = SSHCertificate.plainType(type);
      key = certificate.publicKey;
    }
    return _hostKeyVerifier.verify(
      host: hostName,
      port: host.port,
      type: keyType,
      fingerprint: _formatFingerprint(
        Uint8List.fromList(crypto.md5.convert(key).bytes),
      ),
    );
  }

  Future<SSHSocket> _socketFor(SavedHost host) async {
    final referencedBastion = _referencedBastionProfile(host);
    if (referencedBastion != null) {
      return _socketThroughBastion(host, referencedBastion);
    }
    final bastion = host.bastion;
    if (bastion == null || !bastion.isConfigured) {
      final wake = WakeOnLanTarget.tryParse(host.wakeOnLan);
      if (wake != null) return _wakeAndConnect(host, wake);
      return TcpSshSocket.connect(
        host.host.trim(),
        host.port,
        timeout: Duration(seconds: host.connectionTimeoutSeconds),
      );
    }
    return _socketThroughBastion(
      host,
      bastion.toSavedHost(
        connectionTimeoutSeconds: host.connectionTimeoutSeconds,
      ),
    );
  }

  /// Wakes the machine, then retries the connection while it boots,
  /// re-sending the packet every 10 seconds, until [wakeTimeout] (#167).
  Future<SSHSocket> _wakeAndConnect(
    SavedHost host,
    WakeOnLanTarget wake,
  ) async {
    final stopwatch = Stopwatch()..start();
    var lastWake = -1;
    while (true) {
      final elapsed = stopwatch.elapsed;
      if (lastWake < 0 || elapsed.inSeconds - lastWake >= 10) {
        lastWake = elapsed.inSeconds;
        try {
          await _wakeOnLan(wake);
        } on Object {
          // No network for broadcasts: still try to connect.
        }
      }
      final remaining = wakeTimeout - elapsed;
      final attempt = Duration(seconds: host.connectionTimeoutSeconds);
      try {
        return await TcpSshSocket.connect(
          host.host.trim(),
          host.port,
          timeout: attempt < remaining ? attempt : remaining,
        );
      } on Object {
        if (stopwatch.elapsed + _wakeRetryDelay >= wakeTimeout) rethrow;
        await Future<void>.delayed(_wakeRetryDelay);
      }
    }
  }

  static const _wakeRetryDelay = Duration(seconds: 2);

  /// Resolves [SavedHost.bastionHostId] to a direct connection profile.
  ///
  /// The returned host has its own bastion cleared so hopping stays single
  /// level, and its Mosh/tmux settings are ignored because only its SSH
  /// transport is used.
  SavedHost? _referencedBastionProfile(SavedHost host) {
    final id = host.bastionHostId.trim();
    if (id.isEmpty) {
      return null;
    }
    final resolver = resolveBastionHost;
    final resolved = resolver?.call(id);
    if (resolved == null) {
      throw const AppFailure(
        'The bastion machine for this host is no longer available.',
      );
    }
    if (resolved.id == host.id) {
      throw const AppFailure('A machine cannot use itself as its own bastion.');
    }
    if (resolved.isLocal) {
      throw const AppFailure('A local shell cannot be used as an SSH bastion.');
    }
    return resolved.copyWith(
      bastionHostId: '',
      clearBastion: true,
      forwardAgent: false,
    );
  }

  @visibleForTesting
  SavedHost? referencedBastionProfileForTesting(SavedHost host) =>
      _referencedBastionProfile(host);

  Future<SSHSocket> _socketThroughBastion(
    SavedHost host,
    SavedHost bastion,
  ) async {
    SSHClient? bastionClient;
    try {
      bastionClient = await connect(bastion);
      final tunnel = await bastionClient
          .forwardLocal(host.host.trim(), host.port)
          .timeout(
            Duration(seconds: host.connectionTimeoutSeconds),
            onTimeout: () => throw TimeoutException(
              'Timed out opening the SSH tunnel through '
              '${bastion.endpoint}.',
            ),
          );
      final client = bastionClient;
      bastionClient = null;
      return BastionSshSocket(tunnel: tunnel, closeBastion: client.close);
    } catch (error) {
      bastionClient?.close();
      if (error is AppFailure) {
        rethrow;
      }
      throw AppFailure(
        'Could not reach ${host.host.trim()}:${host.port} through the bastion '
        '${bastion.endpoint}.',
        error,
      );
    }
  }

  Future<List<SSHKeyPair>?> _identitiesFor(SavedHost host) async {
    if (host.authMethod == SshAuthMethod.openKeychain) {
      return [await _openKeychainIdentityFor(host)];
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
    final sources = [
      if (host.privateKey.trim().isNotEmpty)
        (pem: host.privateKey, passphrase: host.passphrase),
      for (final key in _savedKeysFor(host, SavedKeyKind.privateKey))
        (pem: key.privateKey, passphrase: key.passphrase),
    ];
    if (sources.isEmpty) {
      throw AppFailure(AppLocalizationsHolder.current.sshErrorSavedKeyMissing);
    }
    try {
      final keyPairs = [
        for (final source in sources)
          ..._keyPairParser(
            source.pem,
            source.passphrase.isEmpty ? null : source.passphrase,
          ),
      ];
      if (keyPairs.any((keyPair) => keyPair is OpenSSHSecurityKeyPair)) {
        throw AppFailure(
          AppLocalizationsHolder.current.hostFormStubUseHardwareKey,
        );
      }
      return _securityKeySigner.attach(keyPairs);
    } catch (error) {
      if (error is AppFailure) {
        rethrow;
      }
      throw AppFailure(
        AppLocalizationsHolder.current.sshErrorPrivateKeyUnreadable,
        error,
      );
    }
  }

  /// The machine's keychain keys of [kind]; references to deleted keys are
  /// skipped.
  List<SavedKey> _savedKeysFor(SavedHost host, SavedKeyKind kind) {
    final resolver = resolveKey;
    if (resolver == null) return const [];
    return [
      for (final id in host.keyIds)
        if (resolver(id) case final key? when key.kind == kind) key,
    ];
  }

  List<SSHKeyPair> _hardwareKeyIdentitiesFor(SavedHost host) {
    final entries = [
      ...host.effectiveHardwareKeys,
      for (final key in _savedKeysFor(host, SavedKeyKind.hardwareKey))
        key.toHardwareKeyEntry(),
    ];
    if (entries.isEmpty) {
      throw AppFailure(AppLocalizationsHolder.current.sshErrorNoHardwareKeys);
    }
    final keyPairs = <SSHKeyPair>[];
    final labels = <String>[];
    for (var i = 0; i < entries.length; i++) {
      final entry = entries[i];
      final label = entry.label.trim().isEmpty
          ? AppLocalizationsHolder.current.hardwareKeyFallbackName('${i + 1}')
          : entry.label.trim();
      final List<SSHKeyPair> parsed;
      try {
        parsed = _keyPairParser(
          entry.privateKey,
          entry.passphrase.isEmpty ? null : entry.passphrase,
        );
      } catch (error) {
        throw AppFailure(
          AppLocalizationsHolder.current.sshErrorHardwareKeyUnreadable(label),
          error,
        );
      }
      final securityKeyPairs = parsed
          .whereType<OpenSSHSecurityKeyPair>()
          .toList(growable: false);
      if (securityKeyPairs.isEmpty) {
        throw AppFailure(
          AppLocalizationsHolder.current.sshErrorHardwareKeyNeedsStub(label),
        );
      }
      for (final keyPair in securityKeyPairs) {
        keyPairs.add(keyPair);
        labels.add(label);
      }
    }
    return _securityKeySigner.attach(keyPairs, labels: labels);
  }

  Future<SSHKeyPair> _openKeychainIdentityFor(SavedHost host) async {
    final keyId = host.openKeychainKeyId.trim();
    if (keyId.isEmpty) {
      throw const AppFailure('OpenKeychain SSH key metadata is incomplete.');
    }

    var text = host.openKeychainSshPublicKey.trim();
    if (text.isEmpty) {
      try {
        text = (await _openKeychainSshAuthService.getSshPublicKey(
          keyId,
        )).trim();
      } on OpenKeychainSshAuthException catch (error) {
        throw AppFailure(describeOpenKeychainSshAuthException(error), error);
      }
    }

    const malformed = AppFailure('OpenKeychain SSH public key is malformed.');
    final fields = text.split(RegExp(r'\s+'));
    if (fields.length < 2) throw malformed;
    final Uint8List blob;
    final String name;
    try {
      blob = base64Decode(fields[1]);
      name = SSHHostKey.getType(blob);
    } on FormatException {
      throw malformed;
    } on ArgumentError {
      throw malformed;
    }
    if (fields.first != name) {
      throw const AppFailure('OpenKeychain SSH public key type mismatch.');
    }

    // RFC 8332 keeps ssh-rsa in the key blob but names the SHA-2 signature
    // algorithm in the SSH authentication challenge.
    return _openKeychainKeyPair(
      keyId,
      _RawSshHostKey(blob),
      name,
      name == 'ssh-rsa' ? 'rsa-sha2-256' : name,
    );
  }

  SSHCallbackKeyPair _openKeychainKeyPair(
    String keyId,
    SSHHostKey publicKey,
    String name,
    String type,
  ) {
    final hashAlgorithm = switch (type) {
      'ecdsa-sha2-nistp256' ||
      'rsa-sha2-256' => OpenKeychainSshHashAlgorithm.sha256,
      'ecdsa-sha2-nistp384' => OpenKeychainSshHashAlgorithm.sha384,
      'ecdsa-sha2-nistp521' ||
      'rsa-sha2-512' ||
      'ssh-ed25519' => OpenKeychainSshHashAlgorithm.sha512,
      _ => throw AppFailure(
        'OpenKeychain SSH key type "$type" is not supported.',
      ),
    };
    return SSHCallbackKeyPair(
      name: name,
      type: type,
      publicKey: publicKey,
      signer: (challenge) async {
        try {
          final signature = await _openKeychainSshAuthService.sign(
            keyId: keyId,
            challenge: challenge,
            hashAlgorithm: hashAlgorithm,
          );
          // OpenKeychain already includes the SSH signature algorithm and
          // length fields. Re-encoding the result would wrap them twice.
          return _RawSshSignature(signature);
        } on OpenKeychainSshAuthException catch (error) {
          throw AppFailure(describeOpenKeychainSshAuthException(error), error);
        }
      },
    );
  }

  @visibleForTesting
  Future<List<SSHKeyPair>?> identitiesForTesting(SavedHost host) =>
      _identitiesFor(host);

  SSHAgentHandler? _agentHandlerFor(
    SavedHost host,
    List<SSHKeyPair>? identities,
  ) {
    if (host.authMethod == SshAuthMethod.external ||
        !host.forwardAgent ||
        identities == null ||
        identities.isEmpty) {
      return null;
    }
    if (host.authMethod == SshAuthMethod.openKeychain &&
        identities.single.name == 'ssh-rsa') {
      return _OpenKeychainRsaAgent(
        identities,
        _openKeychainKeyPair(
          host.openKeychainKeyId.trim(),
          identities.single.toPublicKey(),
          'ssh-rsa',
          'rsa-sha2-512',
        ),
      );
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
  SSHPasswordRequestHandler? passwordRequestForTesting(SavedHost host) =>
      _passwordRequestFor(host);

  @visibleForTesting
  SSHUserInfoRequestHandler? userInfoRequestForTesting(SavedHost host) =>
      _userInfoRequestFor(host);

  /// Both handlers of one connection, sharing its prompt-cancel state.
  @visibleForTesting
  ({SSHPasswordRequestHandler? password, SSHUserInfoRequestHandler? userInfo})
  authHandlersForTesting(SavedHost host) {
    final state = _PasswordPromptState();
    return (
      password: _passwordRequestFor(host, state),
      userInfo: _userInfoRequestFor(host, state),
    );
  }

  /// Key-based hosts can still be asked for a password: OpenSSH servers with
  /// `AuthenticationMethods publickey,password` (or `…,keyboard-interactive`)
  /// accept the key with partial success and then require a second method.
  /// dartssh2 only continues if these handlers exist, so key hosts get them
  /// too. A password saved on the host is used as-is; otherwise the user is
  /// prompted, like OpenSSH does.
  static bool _mayAskForPassword(SavedHost host) =>
      host.authMethod == SshAuthMethod.privateKey ||
      host.authMethod == SshAuthMethod.hardwareKey;

  SSHPasswordRequestHandler? _passwordRequestFor(
    SavedHost host, [
    _PasswordPromptState? state,
  ]) {
    if (host.authMethod == SshAuthMethod.password) {
      return () => host.password;
    }
    if (!_mayAskForPassword(host)) {
      return null;
    }
    final promptState = state ?? _PasswordPromptState();
    return () {
      if (host.password.isNotEmpty) {
        return host.password;
      }
      return _prompt(
        promptState,
        SshPasswordPromptRequest(
          username: host.username.trim(),
          host: host.host.trim(),
        ),
      );
    };
  }

  SSHUserInfoRequestHandler? _userInfoRequestFor(
    SavedHost host, [
    _PasswordPromptState? state,
  ]) {
    if (host.authMethod == SshAuthMethod.password ||
        (_mayAskForPassword(host) && host.password.isNotEmpty)) {
      return (request) => _answerWithPassword(
        request.prompts.map((prompt) => prompt.echo),
        host.password,
      );
    }
    if (!_mayAskForPassword(host)) {
      return null;
    }
    final promptState = state ?? _PasswordPromptState();
    return (request) async {
      final answers = <String>[];
      for (final prompt in request.prompts) {
        final answer = await _prompt(
          promptState,
          SshPasswordPromptRequest(
            username: host.username.trim(),
            host: host.host.trim(),
            prompt: prompt.promptText,
            instruction: request.instruction,
            echo: prompt.echo,
          ),
        );
        if (answer == null) {
          return null;
        }
        answers.add(answer);
      }
      return answers;
    };
  }

  /// Once the user cancels a prompt, later methods of the same connection
  /// (password, then keyboard-interactive) fail silently instead of asking
  /// again.
  Future<String?> _prompt(
    _PasswordPromptState state,
    SshPasswordPromptRequest request,
  ) async {
    if (state.cancelled) {
      return null;
    }
    final answer = await _passwordPrompt(request);
    if (answer == null) {
      state.cancelled = true;
    }
    return answer;
  }

  static List<String> _answerWithPassword(
    Iterable<bool> echoes,
    String password,
  ) {
    var answered = false;
    return [
      for (final echo in echoes)
        if (!echo && !answered)
          (() {
            answered = true;
            return password;
          })()
        else
          '',
    ];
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

class _PasswordPromptState {
  bool cancelled = false;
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

// dartssh2 handles RSA flags for local private keys, but a callback signer
// only receives the challenge. Route SHA-512 requests to the matching signer
// without listing the same public key twice or enabling legacy RSA/SHA-1.
final class _OpenKeychainRsaAgent extends SSHKeyPairAgent {
  _OpenKeychainRsaAgent(super.identities, SSHKeyPair sha512)
    : _sha512 = SSHKeyPairAgent([sha512]);

  final SSHKeyPairAgent _sha512;

  @override
  Future<Uint8List> handleRequest(Uint8List request) async {
    if (request.length >= 5 && request.first == SSHAgentProtocol.signRequest) {
      final flags = ByteData.sublistView(
        request,
        request.length - 4,
      ).getUint32(0);
      if (flags & SSHAgentProtocol.rsaSha2_512 != 0) {
        return _sha512.handleRequest(request);
      }
      if (flags & SSHAgentProtocol.rsaSha2_256 == 0) {
        return Uint8List.fromList([SSHAgentProtocol.failure]);
      }
    }
    return super.handleRequest(request);
  }
}
