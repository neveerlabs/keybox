import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:keybox/vault/storage/vault_file_format.dart';

void main() {
  Uint8List validHeader({int memoryKib = 65536, int iterations = 3}) {
    final header = Uint8List(64);
    final data = ByteData.sublistView(header);
    header.setRange(0, 8, [80, 75, 86, 76, 84, 0, 13, 10]);
    data.setUint16(8, 1, Endian.big);
    data.setUint16(10, 64, Endian.big);
    header[12] = 1;
    header[13] = 1;
    data.setUint32(44, memoryKib, Endian.big);
    data.setUint32(48, iterations, Endian.big);
    data.setUint32(52, 1, Endian.big);
    data.setUint64(56, 16, Endian.big);
    return header;
  }

  test('accepts a bounded version-1 Argon2id vault header', () {
    final parsed = VaultFileFormat.parseHeader(validHeader());

    expect(parsed.ciphertextLength, VaultFileFormat.tagSize);
    expect(parsed.bytes, hasLength(VaultFileFormat.headerSize));
  });

  test('rejects hostile KDF parameters before decryption', () {
    expect(
      () => VaultFileFormat.parseHeader(validHeader(memoryKib: 0)),
      throwsFormatException,
    );
    expect(
      () => VaultFileFormat.parseHeader(validHeader(iterations: 1000000)),
      throwsFormatException,
    );
  });

  test('rejects ciphertext lengths that do not match the file', () {
    final file = Uint8List(79);
    file.setRange(0, 64, validHeader());

    expect(
      () => VaultFileFormat.validateFile(file),
      throwsFormatException,
    );
  });
}
