import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:path_provider/path_provider.dart';

import '../crypto/vault_crypto.dart';
import 'vault_file_format.dart';

final class VaultStorage {
  VaultStorage(this.crypto, this.path);

  final VaultCrypto crypto;
  final String path;

  static Future<VaultStorage> inApplicationSupport(VaultCrypto crypto) async {
    final support = await getApplicationSupportDirectory();
    final directory = Directory('${support.path}${Platform.pathSeparator}keybox');
    await directory.create(recursive: true);
    return VaultStorage(
      crypto,
      '${directory.path}${Platform.pathSeparator}keybox.vault',
    );
  }

  Future<bool> get exists => File(path).exists();

  Future<Uint8List> readEncrypted() async {
    final file = File(path);
    final raf = await file.open(mode: FileMode.read);
    try {
      final length = await raf.length();
      if (length < VaultFileFormat.headerSize + VaultFileFormat.tagSize ||
          length >
              VaultFileFormat.headerSize +
                  VaultFileFormat.maxPlaintextSize +
                  VaultFileFormat.tagSize) {
        throw const FormatException('Vault file size is invalid.');
      }
      final headerBytes = await raf.read(VaultFileFormat.headerSize);
      if (headerBytes.length != VaultFileFormat.headerSize) {
        throw const FormatException('Vault file is truncated.');
      }
      final header = VaultFileFormat.parseHeader(headerBytes);
      if (length - VaultFileFormat.headerSize != header.ciphertextLength) {
        throw const FormatException('Vault ciphertext length does not match file.');
      }
      await raf.setPosition(0);
      final bytes = await raf.read(length);
      if (bytes.length != length) {
        throw const FormatException('Vault file changed while being read.');
      }
      return Uint8List.fromList(bytes);
    } finally {
      await raf.close();
    }
  }

  Future<void> writeEncrypted(Uint8List bytes) async {
    VaultFileFormat.validateFile(bytes);
    final destination = File(path);
    await destination.parent.create(recursive: true);
    final temporaryPath = '$path.tmp-${_randomSuffix()}';
    final temporary = File(temporaryPath);
    try {
      await temporary.create(exclusive: true);
      final output = await temporary.open(mode: FileMode.writeOnly);
      try {
        await output.writeFrom(bytes);
        await output.flush();
      } finally {
        await output.close();
      }
      crypto.atomicReplace(temporaryPath, path);
    } finally {
      if (await temporary.exists()) {
        await temporary.delete();
      }
    }
  }

  static String _randomSuffix() {
    final random = Random.secure();
    return List<int>.generate(16, (_) => random.nextInt(256))
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join();
  }
}
