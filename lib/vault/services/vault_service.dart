import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import '../crypto/vault_crypto.dart';
import '../domain/vault_document.dart';
import '../domain/vault_entry.dart';
import '../domain/passkey_credential.dart';
import '../storage/vault_file_format.dart';
import '../storage/vault_storage.dart';

enum VaultImportStrategy { replace, merge }

final class VaultService {
  VaultService(this.crypto, this.storage);

  final VaultCrypto crypto;
  final VaultStorage storage;
  VaultSession? _session;
  VaultDocument? _document;
  void Function()? onActivity;

  bool get isUnlocked => _session?.isUnlocked == true && _document != null;

  VaultSession get currentSession {
    _requireUnlocked();
    return _session!;
  }

  List<VaultEntry> get entries {
    _requireUnlocked();
    _touch();
    return List.unmodifiable(_document!.entries);
  }

  Future<void> create(String masterPassword) async {
    _validateMasterPassword(masterPassword);
    if (await storage.exists) {
      throw StateError('A vault already exists. Unlock it instead.');
    }
    final session = crypto.unlockOrCreate(password: masterPassword);
    final document = VaultDocument.create();
    try {
      await _writeDocument(session, document);
      _session = session;
      _document = document;
      _touch();
    } catch (_) {
      session.lockAndWipe();
      rethrow;
    }
  }

  Future<void> unlock(String masterPassword) async {
    final file = await storage.readEncrypted();
    final header = VaultFileFormat.validateFile(file);
    final session = crypto.unlockOrCreate(
      password: masterPassword,
      header: header,
    );
    Uint8List? plaintext;
    try {
      plaintext = session.decrypt(file);
      final document = VaultDocument.decode(plaintext);
      _session?.lockAndWipe();
      _session = session;
      _document = document;
      _touch();
    } catch (_) {
      session.lockAndWipe();
      rethrow;
    } finally {
      plaintext?.fillRange(0, plaintext.length, 0);
      file.fillRange(0, file.length, 0);
    }
  }

  Future<VaultEntry> createEntry({
    required String serviceName,
    required String username,
    required String credentialData,
    String notes = '',
  }) async {
    _requireUnlocked();
    final now = DateTime.now().toUtc();
    final entry = VaultEntry(
      id: _randomId(),
      serviceName: serviceName,
      username: username,
      credentialData: credentialData,
      notes: notes,
      createdAt: now,
      updatedAt: now,
    );
    await _commit([..._document!.entries, entry]);
    return entry;
  }

  Future<VaultEntry> createPasskey({
    required String relyingPartyId,
    required String username,
    required String credentialId,
    required String userId,
    required String publicKeyCose,
    required String sealedPrivateKey,
  }) {
    return createEntry(
      serviceName: relyingPartyId,
      username: username,
      credentialData: PasskeyCredential.encodeCredentialData(
        credentialId: credentialId,
        userId: userId,
        publicKeyCose: publicKeyCose,
        sealedPrivateKey: sealedPrivateKey,
        signCount: 0,
      ),
    );
  }

  List<PasskeyCredential> passkeysForRelyingParty(String relyingPartyId) {
    return entries
        .where((entry) =>
            entry.serviceName == relyingPartyId &&
            PasskeyCredential.isPasskeyData(entry.credentialData))
        .map(PasskeyCredential.fromEntry)
        .toList(growable: false);
  }

  Future<void> updatePasskeySignCount(
    PasskeyCredential credential,
    int signCount,
  ) async {
    if (signCount <= credential.signCount) {
      throw ArgumentError.value(
        signCount,
        'signCount',
        'Must be greater than the current sign counter.',
      );
    }
    await updateEntry(
      credential.entry.id,
      credentialData: PasskeyCredential(
        entry: credential.entry,
        credentialId: credential.credentialId,
        userId: credential.userId,
        publicKeyCose: credential.publicKeyCose,
        sealedPrivateKey: credential.sealedPrivateKey,
        signCount: signCount,
      ).encodedCredentialData,
    );
  }

  Future<VaultEntry> updateEntry(
    String id, {
    String? serviceName,
    String? username,
    String? credentialData,
    String? notes,
  }) async {
    _requireUnlocked();
    final index = _document!.entries.indexWhere((entry) => entry.id == id);
    if (index < 0) throw StateError('Vault entry "$id" was not found.');
    final updated = _document!.entries[index].copyWith(
      serviceName: serviceName,
      username: username,
      credentialData: credentialData,
      notes: notes,
      updatedAt: DateTime.now().toUtc(),
    );
    final entries = [..._document!.entries]..[index] = updated;
    await _commit(entries);
    return updated;
  }

  Future<void> deleteEntry(String id) async {
    _requireUnlocked();
    final entries = _document!.entries.where((entry) => entry.id != id).toList();
    if (entries.length == _document!.entries.length) {
      throw StateError('Vault entry "$id" was not found.');
    }
    await _commit(entries);
  }

  Future<void> changeMasterPassword(String newPassword) async {
    _requireUnlocked();
    _validateMasterPassword(newPassword);
    final replacement = crypto.unlockOrCreate(password: newPassword);
    try {
      await _writeDocument(replacement, _document!);
      final oldSession = _session!;
      _session = replacement;
      oldSession.lockAndWipe();
      _touch();
    } catch (_) {
      replacement.lockAndWipe();
      rethrow;
    }
  }

  Future<Uint8List> exportEncrypted() async {
    _requireUnlocked();
    _touch();
    return storage.readEncrypted();
  }

  Future<void> importVault({
    required Uint8List backupFile,
    required String backupPassword,
    required VaultImportStrategy strategy,
  }) async {
    _requireUnlocked();
    final header = VaultFileFormat.validateFile(backupFile);
    final importedSession =
        crypto.unlockOrCreate(password: backupPassword, header: header);
    Uint8List? plaintext;
    try {
      plaintext = importedSession.decrypt(backupFile);
      final importedDocument = VaultDocument.decode(plaintext);
      final entries = switch (strategy) {
        VaultImportStrategy.replace => _deduplicate(importedDocument.entries),
        VaultImportStrategy.merge => _merge(
            _document!.entries,
            importedDocument.entries,
          ),
      };
      final result = strategy == VaultImportStrategy.replace
          ? VaultDocument(
              vaultId: importedDocument.vaultId,
              entries: List.unmodifiable(entries),
            )
          : VaultDocument(
              vaultId: _document!.vaultId,
              entries: List.unmodifiable(entries),
            );
      await _writeDocument(_session!, result);
      _document = result;
      _touch();
    } finally {
      importedSession.lockAndWipe();
      plaintext?.fillRange(0, plaintext.length, 0);
    }
  }

  void lockAndWipe() {
    _session?.lockAndWipe();
    _session = null;
    _document = null;
  }

  Future<void> _commit(List<VaultEntry> entries) async {
    final document = VaultDocument(
      vaultId: _document!.vaultId,
      entries: List.unmodifiable(entries),
    );
    await _writeDocument(_session!, document);
    _document = document;
    _touch();
  }

  Future<void> _writeDocument(
    VaultSession session,
    VaultDocument document,
  ) async {
    final plaintext = Uint8List.fromList(document.encode());
    Uint8List? encrypted;
    try {
      encrypted = session.encrypt(plaintext);
      await storage.writeEncrypted(encrypted);
    } finally {
      plaintext.fillRange(0, plaintext.length, 0);
      encrypted?.fillRange(0, encrypted.length, 0);
    }
  }

  void _requireUnlocked() {
    if (!isUnlocked) throw StateError('Vault is locked.');
  }

  void _touch() => onActivity?.call();

  static List<VaultEntry> _deduplicate(List<VaultEntry> entries) {
    return _merge(const [], entries);
  }

  static List<VaultEntry> _merge(
    List<VaultEntry> local,
    List<VaultEntry> imported,
  ) {
    final result = List<VaultEntry>.of(local);
    for (final candidate in imported) {
      final matches = result.where((entry) {
        return entry.id == candidate.id ||
            (entry.serviceName == candidate.serviceName &&
                entry.username == candidate.username);
      }).toList();
      if (matches.any((entry) =>
          entry.updatedAt.isAfter(candidate.updatedAt) ||
          entry.updatedAt.isAtSameMomentAs(candidate.updatedAt))) {
        continue;
      }
      result.removeWhere((entry) => matches.contains(entry));
      result.add(candidate);
    }
    return result;
  }

  static String _randomId() {
    final random = Random.secure();
    return List<int>.generate(16, (_) => random.nextInt(256))
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join();
  }

  static void _validateMasterPassword(String password) {
    if (password.length < 5) {
      throw const FormatException(
        'Master password must contain at least 5 characters.',
      );
    }
  }
}
