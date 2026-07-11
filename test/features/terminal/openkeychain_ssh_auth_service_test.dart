import 'dart:typed_data';

import 'package:conduit/features/terminal/data/openkeychain_ssh_auth_service.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const channel = MethodChannel('conduit/openkeychain_ssh_auth_test');

  MethodChannelOpenKeychainSshAuthService service() {
    return MethodChannelOpenKeychainSshAuthService(
      channel: channel,
      isAndroid: _isAndroid,
    );
  }

  void mockHandler(Future<Object?>? Function(MethodCall call)? handler) {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, handler);
  }

  tearDown(() => mockHandler(null));

  test('isAvailable invokes native availability method', () async {
    mockHandler((call) async {
      expect(call.method, 'isAvailable');
      return true;
    });

    expect(await service().isAvailable(), isTrue);
  });

  test('selection model exposes SSH public key when present', () {
    const selection = OpenKeychainSshKeySelection(
      keyId: 'openpgp-key-id',
      description: 'Personal OpenPGP key',
      sshPublicKey: 'ssh-rsa AAAA test@example',
    );

    expect(selection.keyId, 'openpgp-key-id');
    expect(selection.description, 'Personal OpenPGP key');
    expect(selection.sshPublicKey, 'ssh-rsa AAAA test@example');
  });

  test('selectKey parses selected key metadata', () async {
    mockHandler((call) async {
      expect(call.method, 'selectKey');
      expect(call.arguments, isNull);
      return <String, Object?>{
        'keyId': 'openpgp-key-id',
        'keyDescription': 'Personal OpenPGP key',
      };
    });

    final selection = await service().selectKey();

    expect(selection.keyId, 'openpgp-key-id');
    expect(selection.description, 'Personal OpenPGP key');
    expect(selection.sshPublicKey, isNull);
  });

  test('getSshPublicKey parses returned SSH public key', () async {
    mockHandler((call) async {
      expect(call.method, 'getSshPublicKey');
      expect(call.arguments, <String, Object?>{'keyId': 'openpgp-key-id'});
      return <String, Object?>{'sshPublicKey': 'ssh-rsa AAAA test@example'};
    });

    final publicKey = await service().getSshPublicKey('openpgp-key-id');

    expect(publicKey, 'ssh-rsa AAAA test@example');
  });

  test('sign sends challenge and returns byte-identical signature', () async {
    final challenge = Uint8List.fromList(const [0, 1, 2, 255]);
    final signature = Uint8List.fromList(const [9, 8, 7, 6]);

    mockHandler((call) async {
      expect(call.method, 'sign');
      final arguments = call.arguments as Map<Object?, Object?>;
      expect(arguments['keyId'], 'openpgp-key-id');
      expect(arguments['challenge'], challenge);
      expect(
        arguments['hashAlgorithm'],
        OpenKeychainSshHashAlgorithm.sha256,
      );
      return signature;
    });

    final result = await service().sign(
      keyId: 'openpgp-key-id',
      challenge: challenge,
      hashAlgorithm: OpenKeychainSshHashAlgorithm.sha256,
    );

    expect(result, signature);
  });

  test('maps platform cancellation to typed exception', () async {
    mockHandler((call) async {
      throw PlatformException(code: 'cancelled', message: 'User cancelled');
    });

    await expectLater(
      service().selectKey(),
      throwsA(
        isA<OpenKeychainSshAuthException>()
            .having((error) => error.code, 'code', 'cancelled')
            .having((error) => error.message, 'message', 'User cancelled')
            .having((error) => error.isCancelled, 'isCancelled', isTrue),
      ),
    );
  });

  test('describes cancellation without exposing platform text', () {
    expect(
      describeOpenKeychainSshAuthException(
        const OpenKeychainSshAuthException(
          code: OpenKeychainSshAuthException.cancelledCode,
          message: 'User cancelled',
        ),
      ),
      'OpenKeychain SSH authentication was cancelled.',
    );
  });

  test('describes missing app with install guidance', () {
    expect(
      describeOpenKeychainSshAuthException(
        const OpenKeychainSshAuthException(
          code: OpenKeychainSshAuthException.unavailableCode,
          message: 'OpenKeychain not installed',
        ),
      ),
      'OpenKeychain SSH auth is only available on Android with OpenKeychain '
          'installed. Install OpenKeychain and try again.',
    );
  });

  test('describes every known failure code deterministically', () {
    const expectedMessages = <String, String>{
      OpenKeychainSshAuthException.unsupportedCode:
          'OpenKeychain SSH auth is only available on Android with OpenKeychain '
          'installed. Install OpenKeychain and try again.',
      OpenKeychainSshAuthException.unavailableCode:
          'OpenKeychain SSH auth is only available on Android with OpenKeychain '
          'installed. Install OpenKeychain and try again.',
      OpenKeychainSshAuthException.cancelledCode:
          'OpenKeychain SSH authentication was cancelled.',
      OpenKeychainSshAuthException.badArgumentsCode:
          'OpenKeychain SSH auth was given invalid key data. Select the key '
          'again.',
      OpenKeychainSshAuthException.openKeychainErrorCode:
          'OpenKeychain could not complete SSH authentication. Open '
          'OpenKeychain, check the selected key, and try again.',
      OpenKeychainSshAuthException.userInteractionFailedCode:
          'OpenKeychain could not open the approval prompt. Unlock OpenKeychain '
          'and try again.',
      OpenKeychainSshAuthException.malformedResponseCode:
          'OpenKeychain returned an unexpected SSH response. Select the key '
          'again.',
      'new_native_code': 'OpenKeychain SSH authentication failed.',
    };

    for (final entry in expectedMessages.entries) {
      expect(
        describeOpenKeychainSshAuthException(
          OpenKeychainSshAuthException(
            code: entry.key,
            message: 'native detail',
          ),
        ),
        entry.value,
      );
    }
  });

  test('maps missing plugin to unavailable or unsupported behavior', () async {
    mockHandler((call) async => throw MissingPluginException());

    expect(await service().isAvailable(), isFalse);

    await expectLater(
      service().sign(
        keyId: 'openpgp-key-id',
        challenge: Uint8List.fromList(const [1]),
        hashAlgorithm: OpenKeychainSshHashAlgorithm.sha512,
      ),
      throwsA(
        isA<OpenKeychainSshAuthException>()
            .having(
              (error) => error.code,
              'code',
              OpenKeychainSshAuthException.unsupportedCode,
            )
            .having((error) => error.isUnavailable, 'isUnavailable', isTrue),
      ),
    );
  });

  test('handles malformed native payloads with typed exception', () async {
    mockHandler((call) async => <String, Object?>{'keyDescription': 'No id'});

    await expectLater(
      service().selectKey(),
      throwsA(
        isA<OpenKeychainSshAuthException>().having(
          (error) => error.code,
          'code',
          OpenKeychainSshAuthException.malformedResponseCode,
        ),
      ),
    );

    mockHandler((call) async => <String, Object?>{'sshPublicKey': 42});

    await expectLater(
      service().getSshPublicKey('openpgp-key-id'),
      throwsA(
        isA<OpenKeychainSshAuthException>().having(
          (error) => error.code,
          'code',
          OpenKeychainSshAuthException.malformedResponseCode,
        ),
      ),
    );
  });

  test('non-Android reports unavailable and throws unsupported exception', () async {
    final service = MethodChannelOpenKeychainSshAuthService(
      channel: channel,
      isAndroid: _isNotAndroid,
    );

    expect(await service.isAvailable(), isFalse);

    await expectLater(
      service.selectKey(),
      throwsA(
        isA<OpenKeychainSshAuthException>()
            .having(
              (error) => error.code,
              'code',
              OpenKeychainSshAuthException.unsupportedCode,
            )
            .having((error) => error.isUnsupported, 'isUnsupported', isTrue),
      ),
    );
  });
}

bool _isAndroid() => true;
bool _isNotAndroid() => false;
