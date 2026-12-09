import 'dart:typed_data';

final class VaultFileFormat {
  VaultFileFormat._();

  static const headerSize = 64;
  static const tagSize = 16;
  static const maxPlaintextSize = 1024 * 1024 * 1024;
  static const minMemoryKib = 19456;
  static const maxMemoryKib = 524288;
  static const minIterations = 2;
  static const maxIterations = 10;

  static final _magic = Uint8List.fromList([80, 75, 86, 76, 84, 0, 13, 10]);

  static VaultHeader parseHeader(Uint8List header) {
    if (header.length != headerSize) {
      throw const FormatException('Vault header must be exactly 64 bytes.');
    }
    final data = ByteData.sublistView(header);
    for (var index = 0; index < _magic.length; index++) {
      if (header[index] != _magic[index]) {
        throw const FormatException('Invalid vault magic.');
      }
    }
    if (data.getUint16(8, Endian.big) != 1 ||
        data.getUint16(10, Endian.big) != headerSize ||
        header[12] != 1 ||
        header[13] != 1 ||
        data.getUint16(14, Endian.big) != 0) {
      throw const FormatException('Unsupported vault header version or flags.');
    }

    final memoryKib = data.getUint32(44, Endian.big);
    final iterations = data.getUint32(48, Endian.big);
    final parallelism = data.getUint32(52, Endian.big);
    final ciphertextLength = data.getUint64(56, Endian.big);
    if (memoryKib < minMemoryKib ||
        memoryKib > maxMemoryKib ||
        iterations < minIterations ||
        iterations > maxIterations ||
        parallelism != 1) {
      throw const FormatException('Vault KDF parameters are out of bounds.');
    }
    if (ciphertextLength < tagSize ||
        ciphertextLength > maxPlaintextSize + tagSize) {
      throw const FormatException('Vault ciphertext length is invalid.');
    }
    return VaultHeader(
      bytes: Uint8List.fromList(header),
      ciphertextLength: ciphertextLength,
    );
  }

  static Uint8List validateFile(Uint8List file) {
    if (file.length < headerSize) {
      throw const FormatException('Vault file is truncated.');
    }
    final header = parseHeader(Uint8List.sublistView(file, 0, headerSize));
    if (file.length - headerSize != header.ciphertextLength) {
      throw const FormatException('Vault ciphertext length does not match file.');
    }
    return header.bytes;
  }
}

final class VaultHeader {
  const VaultHeader({
    required this.bytes,
    required this.ciphertextLength,
  });

  final Uint8List bytes;
  final int ciphertextLength;
}
