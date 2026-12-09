import 'dart:convert';
import 'dart:math';

import 'vault_entry.dart';

final class VaultDocument {
  const VaultDocument({
    required this.vaultId,
    required this.entries,
  });

  static const schemaVersion = 1;
  final String vaultId;
  final List<VaultEntry> entries;

  factory VaultDocument.create({List<VaultEntry> entries = const []}) =>
      VaultDocument(vaultId: _randomId(), entries: List.unmodifiable(entries));

  factory VaultDocument.fromJson(Object? value) {
    if (value is! Map<String, Object?>) {
      throw const FormatException('Vault payload must be a JSON object.');
    }
    if (value['schema_version'] != schemaVersion) {
      throw const FormatException('Unsupported vault payload version.');
    }
    final id = value['vault_id'];
    final rawEntries = value['entries'];
    if (id is! String || id.isEmpty || rawEntries is! List<Object?>) {
      throw const FormatException('Vault payload is missing required fields.');
    }
    if (rawEntries.length > 100000) {
      throw const FormatException('Vault contains too many entries.');
    }
    final entries = rawEntries.map((entry) {
      if (entry is! Map<String, Object?>) {
        throw const FormatException('Vault entry must be an object.');
      }
      return VaultEntry.fromJson(entry);
    }).toList(growable: false);
    return VaultDocument(vaultId: id, entries: List.unmodifiable(entries));
  }

  Map<String, Object?> toJson() => {
        'schema_version': schemaVersion,
        'vault_id': vaultId,
        'entries': entries.map((entry) => entry.toJson()).toList(),
      };

  List<int> encode() => utf8.encode(jsonEncode(toJson()));

  static VaultDocument decode(List<int> bytes) =>
      VaultDocument.fromJson(jsonDecode(utf8.decode(bytes)));
}

String _randomId() {
  final random = Random.secure();
  return List<int>.generate(16, (_) => random.nextInt(256))
      .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
      .join();
}
