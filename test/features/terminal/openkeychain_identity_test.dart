import 'dart:convert';
import 'dart:typed_data';

import 'package:dartssh2/dartssh2.dart';
import 'package:flutter_test/flutter_test.dart';

const _keyType = 'ecdsa-sha2-nistp384';
const _openSshPublicKeyFixture =
    'ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYA== openpgp:0x0D1369B6';

void main() {
  group('OpenKeychain SSH callback identity', () {
    test('offers ecdsa-sha2-nistp384 public key blob unchanged', () {
      final publicKeyBlob = _decodeOpenSshPublicKeyFixture();

      final keyPair = SSHCallbackKeyPair(
        name: _keyType,
        type: _keyType,
        publicKey: RawSshHostKey(publicKeyBlob),
        signer: (_) => RawSshSignature(_openKeychainSignatureBytes()),
      );

      expect(SSHHostKey.getType(publicKeyBlob), _keyType);
      expect(keyPair.toPublicKey().encode(), orderedEquals(publicKeyBlob));
    });

    test('passes exact auth challenge to async signer and returns raw signature',
        () async {
      final publicKeyBlob = _decodeOpenSshPublicKeyFixture();
      final challenge = Uint8List.fromList(<int>[0, 1, 2, 3, 4, 250, 255]);
      final rawOpenKeychainSignature = _openKeychainSignatureBytes();
      Uint8List? signerInput;

      final keyPair = SSHCallbackKeyPair(
        name: _keyType,
        type: _keyType,
        publicKey: RawSshHostKey(publicKeyBlob),
        signer: (data) async {
          signerInput = data;
          return RawSshSignature(rawOpenKeychainSignature);
        },
      );

      final signature = await keyPair.signAsync(challenge);

      expect(signerInput, same(challenge));
      expect(signerInput, orderedEquals(challenge));
      expect(signature.encode(), orderedEquals(rawOpenKeychainSignature));
      _expectOpenKeychainSignaturePassthrough(
        signature,
        rawOpenKeychainSignature,
      );
    });

    test('detects malformed double-wrapped signature bytes', () {
      final rawOpenKeychainSignature = _openKeychainSignatureBytes();
      final doubleWrappedSignature = _sshSignatureBlob(
        _keyType,
        rawOpenKeychainSignature,
      );
      final signature = RawSshSignature(doubleWrappedSignature);

      expect(SSHSignature.getType(signature.encode()), _keyType);
      expect(
        _isOpenKeychainSignaturePassthrough(
          signature,
          rawOpenKeychainSignature,
        ),
        isFalse,
      );
    });
  });
}

Uint8List _decodeOpenSshPublicKeyFixture() {
  final fields = _openSshPublicKeyFixture.split(RegExp(r'\s+'));

  expect(fields, hasLength(3));
  expect(fields[0], _keyType);
  expect(fields[2], 'openpgp:0x0D1369B6');

  return base64Decode(fields[1]);
}

Uint8List _openKeychainSignatureBytes() {
  return _sshSignatureBlob(
    _keyType,
    Uint8List.fromList(<int>[9, 8, 7, 6, 5, 4, 3, 2]),
  );
}

Uint8List _sshSignatureBlob(String type, Uint8List signature) {
  final builder = BytesBuilder(copy: false)
    ..add(_sshUtf8(type))
    ..add(_sshBytes(signature));

  return builder.takeBytes();
}

Uint8List _sshUtf8(String value) => _sshBytes(utf8.encode(value));

Uint8List _sshBytes(List<int> bytes) {
  final length = ByteData(4)..setUint32(0, bytes.length);
  final builder = BytesBuilder(copy: false)
    ..add(length.buffer.asUint8List())
    ..add(bytes);

  return builder.takeBytes();
}

void _expectOpenKeychainSignaturePassthrough(
  SSHSignature signature,
  Uint8List rawOpenKeychainSignature,
) {
  expect(
    _isOpenKeychainSignaturePassthrough(signature, rawOpenKeychainSignature),
    isTrue,
  );
}

bool _isOpenKeychainSignaturePassthrough(
  SSHSignature signature,
  Uint8List rawOpenKeychainSignature,
) {
  final encodedSignature = signature.encode();

  if (encodedSignature.length != rawOpenKeychainSignature.length) {
    return false;
  }

  for (var index = 0; index < encodedSignature.length; index += 1) {
    if (encodedSignature[index] != rawOpenKeychainSignature[index]) {
      return false;
    }
  }

  return true;
}

// dartssh2 does not export SSHEcdsaPublicKey, but it exports SSHHostKey.
final class RawSshHostKey implements SSHHostKey {
  RawSshHostKey(this._encoded);

  final Uint8List _encoded;

  @override
  Uint8List encode() => _encoded;
}

// dartssh2 does not export SSHEcdsaSignature, but it exports SSHSignature.
final class RawSshSignature implements SSHSignature {
  RawSshSignature(this._encoded);

  final Uint8List _encoded;

  @override
  Uint8List encode() => _encoded;
}
