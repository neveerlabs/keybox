import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';

import '../storage/vault_file_format.dart';
import 'vault_service.dart';

final class VaultTransfer {
  const VaultTransfer(this.vault);

  final VaultService vault;

  Future<Uint8List?> chooseImportFile() async {
    final file = await FilePicker.pickFile(
      type: FileType.custom,
      allowedExtensions: const ['vault'],
    );
    if (file == null) return null;
    final length = await file.length();
    if (length == null ||
        length < VaultFileFormat.headerSize + VaultFileFormat.tagSize ||
        length >
            VaultFileFormat.headerSize +
                VaultFileFormat.maxPlaintextSize +
                VaultFileFormat.tagSize) {
      throw const FormatException('Selected vault file size is invalid.');
    }
    return Uint8List.fromList(await file.readAsBytes());
  }

  Future<void> exportToChosenPath() async {
    final encrypted = await vault.exportEncrypted();
    try {
      await FilePicker.saveFile(
        fileName: 'keybox.vault',
        bytes: encrypted,
        mimeType: 'application/octet-stream',
        type: FileType.custom,
        allowedExtensions: const ['vault'],
      );
    } finally {
      encrypted.fillRange(0, encrypted.length, 0);
    }
  }
}
