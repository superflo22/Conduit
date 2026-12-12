import 'dart:convert';
import 'dart:typed_data';

import 'package:conduit/core/app_failure.dart';
import 'package:conduit/features/hosts/domain/saved_host.dart';
import 'package:conduit/features/terminal/data/openkeychain_ssh_auth_service.dart';
import 'package:conduit/features/terminal/data/ssh_client_factory.dart';
import 'package:conduit/features/terminal/data/ssh_error_formatter.dart';
import 'package:dartssh2/dartssh2.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../support/test_doubles.dart';

const _keyType = 'ecdsa-sha2-nistp384';
const _publicBlob =
    'AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAECAwQFBgcICQoL'
    'DA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+'
    'P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYA==';
const _host = SavedHost(
  id: 'key-host',
  name: 'Host',
  host: 'example.com',
  port: 22,
  username: 'root',
  authMethod: SshAuthMethod.openKeychain,
  openKeychainKeyId: 'openpgp-key-id',
  openKeychainSshPublicKey: '$_keyType $_publicBlob openpgp:0x0D1369B6',
);
const _keyFailure = OpenKeychainSshAuthException(
  code: OpenKeychainSshAuthException.openKeychainErrorCode,
  message: 'No such key',
);
const _keyErrorMessage =
    'OpenKeychain could not complete SSH authentication. Open '
    'OpenKeychain, check the selected key, and try again.';

void main() {
  final publicKey = base64Decode(_publicBlob);
  final challenge = Uint8List.fromList([0, 1, 2, 250, 255]);
  final signature = Uint8List.fromList([
    ..._sshString(utf8.encode(_keyType)),
    ..._sshString([
      ..._sshString([3]),
      ..._sshString([5]),
    ]),
  ]);
  late FakeOpenKeychainSshAuthService service;
  late SshClientFactory factory;

  setUp(() {
    service = FakeOpenKeychainSshAuthService(
      sshPublicKey: _host.openKeychainSshPublicKey,
      signature: signature,
    );
    factory = SshClientFactory(
      NoopVerifier(),
      openKeychainSshAuthService: service,
    );
  });

  Future<SSHKeyPair> identityFor(SavedHost host) async =>
      (await factory.identitiesForTesting(host))!.single;

  test(
    'uses only the selected cached key and passes SSH bytes unchanged',
    () async {
      final host = _host.copyWith(
        privateKey: 'unrelated private key',
        keyIds: ['unrelated saved key'],
        password: 'unrelated password',
      );
      final identity = await identityFor(host);
      expect(identity.type, _keyType);
      expect(identity.toPublicKey().encode(), orderedEquals(publicKey));
      expect(service.getSshPublicKeyCalls, 0);
      expect(service.signCalls, 0);
      expect(factory.passwordRequestForTesting(host), isNull);
      expect(factory.userInfoRequestForTesting(host), isNull);

      final signed = await identity.signAsync(challenge);
      expect(service.lastSignedKeyId, _host.openKeychainKeyId);
      expect(service.lastHashAlgorithm, OpenKeychainSshHashAlgorithm.sha384);
      expect(service.lastChallenge, orderedEquals(challenge));
      expect(signed.encode(), orderedEquals(signature));
    },
  );

  test('resolves a missing public key by id without signing', () async {
    final identity = await identityFor(
      _host.copyWith(openKeychainSshPublicKey: ''),
    );
    expect(identity.toPublicKey().encode(), orderedEquals(publicKey));
    expect(service.getSshPublicKeyCalls, 1);
    expect(service.lastPublicKeyRequestKeyId, _host.openKeychainKeyId);
    expect(service.signCalls, 0);
  });

  test('reports a public key lookup failure without signing', () async {
    service.getSshPublicKeyFailure = _keyFailure;
    await expectLater(
      identityFor(_host.copyWith(openKeychainSshPublicKey: '')),
      throwsA(
        isA<AppFailure>().having(
          describeSshConnectionError,
          'description',
          _keyErrorMessage,
        ),
      ),
    );
    expect(service.signCalls, 0);
  });

  test(
    'rejects missing key ids and malformed or mismatched cached keys',
    () async {
      for (final host in [
        _host.copyWith(openKeychainKeyId: ' '),
        _host.copyWith(openKeychainSshPublicKey: 'ssh-ed25519 not-base64'),
        _host.copyWith(openKeychainSshPublicKey: 'ssh-ed25519 AAAA'),
        _host.copyWith(openKeychainSshPublicKey: 'ssh-ed25519 $_publicBlob'),
      ]) {
        await expectLater(identityFor(host), throwsA(isA<AppFailure>()));
      }
      expect(service.getSshPublicKeyCalls, 0);
      expect(service.signCalls, 0);
    },
  );

  test(
    'reports cancellation and a deleted key through signing failures',
    () async {
      final identity = await identityFor(_host);
      service.signFailure = const OpenKeychainSshAuthException(
        code: OpenKeychainSshAuthException.cancelledCode,
        message: 'cancelled',
      );
      await expectLater(
        identity.signAsync(challenge),
        throwsA(
          isA<AppFailure>().having(
            (failure) => failure.message,
            'message',
            'OpenKeychain SSH authentication was cancelled.',
          ),
        ),
      );
      service.signFailure = _keyFailure;
      await expectLater(
        identity.signAsync(challenge),
        throwsA(
          isA<AppFailure>().having(
            describeSshConnectionError,
            'description',
            _keyErrorMessage,
          ),
        ),
      );
    },
  );

  test(
    'only an opted-in agent lists the selected key and signs for it',
    () async {
      expect(await factory.agentHandlerForTesting(_host), isNull);
      final agent = (await factory.agentHandlerForTesting(
        _host.copyWith(forwardAgent: true),
      ))!;
      final listed = await agent.handleRequest(
        Uint8List.fromList([SSHAgentProtocol.requestIdentities]),
      );
      expect(
        listed,
        orderedEquals([
          SSHAgentProtocol.identitiesAnswer,
          ..._uint32(1),
          ..._sshString(publicKey),
          ..._sshString([]),
        ]),
      );
      final rejected = await agent.handleRequest(
        _signRequest([1, 2, 3], challenge),
      );
      expect(rejected, orderedEquals([SSHAgentProtocol.failure]));
      expect(service.signCalls, 0);

      final response = await agent.handleRequest(
        _signRequest(publicKey, challenge),
      );
      expect(
        response,
        orderedEquals([
          SSHAgentProtocol.signResponse,
          ..._sshString(signature),
        ]),
      );
      expect(service.signCalls, 1);
      expect(service.lastSignedKeyId, _host.openKeychainKeyId);
      expect(service.lastChallenge, orderedEquals(challenge));
      expect(service.lastHashAlgorithm, OpenKeychainSshHashAlgorithm.sha384);
    },
  );

  test(
    'a referenced bastion authenticates with its key but receives no agent',
    () async {
      final jump = _host.copyWith(forwardAgent: true);
      final viaJump = SshClientFactory(
        NoopVerifier(),
        resolveBastionHost: (id) => id == jump.id ? jump : null,
        openKeychainSshAuthService: service,
      );
      final profile = viaJump.referencedBastionProfileForTesting(
        buildHost('target').copyWith(bastionHostId: jump.id),
      )!;
      final identity = (await viaJump.identitiesForTesting(profile))!.single;
      await identity.signAsync(challenge);
      expect(service.lastSignedKeyId, jump.openKeychainKeyId);
      expect(await viaJump.agentHandlerForTesting(profile), isNull);
    },
  );

  test(
    'RSA keeps its key blob and uses the requested SHA-2 signature',
    () async {
      final key = [
        ..._sshString(utf8.encode('ssh-rsa')),
        ..._sshString([1, 0, 1]),
        ..._sshString([0, 255, 7]),
      ];
      final host = _host.copyWith(
        openKeychainSshPublicKey: 'ssh-rsa ${base64Encode(key)}',
        forwardAgent: true,
      );
      final identity = await identityFor(host);
      expect(identity.type, 'rsa-sha2-256');
      expect(identity.toPublicKey().encode(), orderedEquals(key));
      await identity.signAsync(challenge);
      expect(service.lastHashAlgorithm, OpenKeychainSshHashAlgorithm.sha256);

      final agent = (await factory.agentHandlerForTesting(host))!;
      await agent.handleRequest(
        _signRequest(key, challenge, SSHAgentProtocol.rsaSha2_512),
      );
      expect(service.lastHashAlgorithm, OpenKeychainSshHashAlgorithm.sha512);
      await agent.handleRequest(
        _signRequest(key, challenge, SSHAgentProtocol.rsaSha2_256),
      );
      expect(service.lastHashAlgorithm, OpenKeychainSshHashAlgorithm.sha256);
      expect(
        await agent.handleRequest(_signRequest(key, challenge)),
        orderedEquals([SSHAgentProtocol.failure]),
      );
      expect(service.signCalls, 3);
    },
  );
}

Uint8List _uint32(int value) =>
    (ByteData(4)..setUint32(0, value)).buffer.asUint8List();

List<int> _sshString(List<int> bytes) => [..._uint32(bytes.length), ...bytes];

Uint8List _signRequest(List<int> key, Uint8List challenge, [int flags = 0]) =>
    Uint8List.fromList([
      SSHAgentProtocol.signRequest,
      ..._sshString(key),
      ..._sshString(challenge),
      ..._uint32(flags),
    ]);
