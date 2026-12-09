import 'dart:convert';

import 'vault_entry.dart';

final class PasskeyCredential {
  const PasskeyCredential({
    required this.entry,
    required this.credentialId,
    required this.userId,
    required this.publicKeyCose,
    required this.sealedPrivateKey,
    required this.signCount,
  });

  static const _prefix = 'keybox-passkey-v1:';

  final VaultEntry entry;
  final String credentialId;
  final String userId;
  final String publicKeyCose;
  final String sealedPrivateKey;
  final int signCount;

  String get relyingPartyId => entry.serviceName;
  String get username => entry.username;

  static bool isPasskeyData(String value) => value.startsWith(_prefix);

  factory PasskeyCredential.fromEntry(VaultEntry entry) {
    if (!isPasskeyData(entry.credentialData)) {
      throw const FormatException('Vault entry is not a passkey record.');
    }
    final value = jsonDecode(entry.credentialData.substring(_prefix.length));
    if (value is! Map<String, Object?>) {
      throw const FormatException('Passkey record must be a JSON object.');
    }
    final signCount = value['sign_count'];
    if (signCount is! int || signCount < 0) {
      throw const FormatException('Passkey sign counter is invalid.');
    }
    return PasskeyCredential(
      entry: entry,
      credentialId: _requiredString(value, 'credential_id'),
      userId: _requiredString(value, 'user_id'),
      publicKeyCose: _requiredString(value, 'public_key_cose'),
      sealedPrivateKey: _requiredString(value, 'sealed_private_key'),
      signCount: signCount,
    );
  }

  static String encodeCredentialData({
    required String credentialId,
    required String userId,
    required String publicKeyCose,
    required String sealedPrivateKey,
    required int signCount,
  }) {
    if (credentialId.isEmpty ||
        userId.isEmpty ||
        publicKeyCose.isEmpty ||
        sealedPrivateKey.isEmpty) {
      throw const FormatException('Passkey credential fields cannot be empty.');
    }
    if (signCount < 0) {
      throw const FormatException('Passkey sign counter is invalid.');
    }
    return '$_prefix${jsonEncode({
      'credential_id': credentialId,
      'user_id': userId,
      'public_key_cose': publicKeyCose,
      'sealed_private_key': sealedPrivateKey,
      'sign_count': signCount,
    })}';
  }

  String get encodedCredentialData => encodeCredentialData(
        credentialId: credentialId,
        userId: userId,
        publicKeyCose: publicKeyCose,
        sealedPrivateKey: sealedPrivateKey,
        signCount: signCount,
      );

  static String _requiredString(Map<String, Object?> value, String key) {
    final item = value[key];
    if (item is! String || item.isEmpty) {
      throw FormatException('Passkey field "$key" is invalid.');
    }
    return item;
  }
}
