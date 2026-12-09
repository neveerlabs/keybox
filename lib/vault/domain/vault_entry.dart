final class VaultEntry {
  const VaultEntry({
    required this.id,
    required this.serviceName,
    required this.username,
    required this.credentialData,
    required this.notes,
    required this.createdAt,
    required this.updatedAt,
  });

  final String id;
  final String serviceName;
  final String username;
  final String credentialData;
  final String notes;
  final DateTime createdAt;
  final DateTime updatedAt;

  factory VaultEntry.fromJson(Map<String, Object?> json) => VaultEntry(
        id: _string(json, 'id'),
        serviceName: _string(json, 'service_name'),
        username: _string(json, 'username'),
        credentialData: _string(json, 'credential_data'),
        notes: _string(json, 'notes'),
        createdAt: DateTime.parse(_string(json, 'created_at')).toUtc(),
        updatedAt: DateTime.parse(_string(json, 'updated_at')).toUtc(),
      );

  Map<String, Object?> toJson() => {
        'id': id,
        'service_name': serviceName,
        'username': username,
        'credential_data': credentialData,
        'notes': notes,
        'created_at': createdAt.toUtc().toIso8601String(),
        'updated_at': updatedAt.toUtc().toIso8601String(),
      };

  VaultEntry copyWith({
    String? serviceName,
    String? username,
    String? credentialData,
    String? notes,
    DateTime? updatedAt,
  }) =>
      VaultEntry(
        id: id,
        serviceName: serviceName ?? this.serviceName,
        username: username ?? this.username,
        credentialData: credentialData ?? this.credentialData,
        notes: notes ?? this.notes,
        createdAt: createdAt,
        updatedAt: updatedAt ?? this.updatedAt,
      );

  static String _string(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value is! String) {
      throw FormatException('Vault entry field "$key" must be a string.');
    }
    return value;
  }
}
