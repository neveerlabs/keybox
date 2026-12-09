import 'package:flutter/material.dart';

import '../vault/domain/passkey_credential.dart';
import '../vault/domain/vault_entry.dart';

const _surface = Color(0xff22252c);
const _border = Color(0xff2e323b);
const _accent = Color(0xff4c8df6);
const _muted = Color(0xff8e95a2);
const _danger = Color(0xffef4444);
const _greenBg = Color(0xff1f3d2b);
const _greenText = Color(0xff4ade80);

final class VaultDashboard extends StatelessWidget {
  const VaultDashboard({
    required this.entries,
    required this.error,
    required this.authenticatorAvailable,
    required this.authenticatorAttached,
    required this.onAuthenticatorToggle,
    required this.onDelete,
    required this.onImport,
    required this.onExport,
    required this.onLock,
    this.passkeys = const [],
    this.onAddEntry,
    this.onEditEntry,
    this.onDeleteEntry,
    this.onDeletePasskey,
    this.onDismissError,
    super.key,
  });

  final List<VaultEntry> entries;
  final List<PasskeyCredential> passkeys;
  final String? error;
  final bool authenticatorAvailable;
  final bool authenticatorAttached;
  final VoidCallback onAuthenticatorToggle;
  final ValueChanged<VaultEntry> onDelete;
  final VoidCallback? onAddEntry;
  final ValueChanged<VaultEntry>? onEditEntry;
  final ValueChanged<VaultEntry>? onDeleteEntry;
  final ValueChanged<PasskeyCredential>? onDeletePasskey;
  final VoidCallback? onDismissError;
  final VoidCallback onImport;
  final VoidCallback onExport;
  final VoidCallback onLock;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.all(10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              const Text(
                'Keybox',
                style: TextStyle(
                  color: Colors.white,
                  fontSize: 13,
                  fontWeight: FontWeight.w700,
                ),
              ),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                decoration: BoxDecoration(
                  color: authenticatorAttached ? _greenBg : _surface,
                  borderRadius: BorderRadius.circular(4),
                  border: Border.all(
                    color: authenticatorAttached
                        ? _greenText.withValues(alpha: 0.4)
                        : _border,
                  ),
                ),
                child: Text(
                  authenticatorAttached ? 'attached' : 'detached',
                  style: TextStyle(
                    color: authenticatorAttached ? _greenText : _muted,
                    fontSize: 9.5,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 6),
            decoration: BoxDecoration(
              color: _surface,
              borderRadius: BorderRadius.circular(6),
              border: Border.all(color: _border),
            ),
            child: Row(
              children: [
                const Expanded(
                  child: Text(
                    'Virtual Authenticator',
                    style: TextStyle(
                      color: Colors.white,
                      fontSize: 11,
                      fontWeight: FontWeight.w500,
                    ),
                  ),
                ),
                SizedBox(
                  height: 22,
                  child: OutlinedButton(
                    onPressed:
                        authenticatorAvailable ? onAuthenticatorToggle : null,
                    style: OutlinedButton.styleFrom(
                      foregroundColor:
                          authenticatorAttached ? _muted : _accent,
                      side: BorderSide(
                        color: authenticatorAttached ? _border : _accent,
                      ),
                      padding: const EdgeInsets.symmetric(horizontal: 8),
                      minimumSize: Size.zero,
                      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                      textStyle: const TextStyle(
                        fontSize: 10,
                        fontWeight: FontWeight.w600,
                      ),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(4),
                      ),
                    ),
                    child: Text(authenticatorAttached ? 'Detach' : 'Attach'),
                  ),
                ),
              ],
            ),
          ),
          if (error != null) ...[
            const SizedBox(height: 5),
            GestureDetector(
              onTap: onDismissError,
              child: Text(
                error!,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(color: _danger, fontSize: 10),
              ),
            ),
          ],
          const SizedBox(height: 8),
          Text(
            'STORED PASSKEYS (${entries.length})',
            style: const TextStyle(
              color: _muted,
              fontSize: 9.5,
              fontWeight: FontWeight.w700,
              letterSpacing: 0.8,
            ),
          ),
          const SizedBox(height: 4),
          Expanded(
            child: entries.isEmpty
                ? Container(
                    alignment: Alignment.center,
                    decoration: BoxDecoration(
                      color: _surface.withValues(alpha: 0.5),
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(color: _border),
                    ),
                    child: const Text(
                      'No passkeys stored yet.',
                      style: TextStyle(color: _muted, fontSize: 10.5),
                    ),
                  )
                : ListView.separated(
                    itemCount: entries.length,
                    separatorBuilder: (_, _) => const SizedBox(height: 4),
                    itemBuilder: (context, index) {
                      final item = entries[index];
                      return Container(
                        padding: const EdgeInsets.symmetric(
                            horizontal: 8, vertical: 5),
                        decoration: BoxDecoration(
                          color: _surface,
                          borderRadius: BorderRadius.circular(6),
                          border: Border.all(color: _border),
                        ),
                        child: Row(
                          children: [
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(
                                    item.serviceName,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                      color: Colors.white,
                                      fontSize: 11,
                                      fontWeight: FontWeight.w600,
                                    ),
                                  ),
                                  Text(
                                    item.username,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: const TextStyle(
                                        color: _muted, fontSize: 9.5),
                                  ),
                                ],
                              ),
                            ),
                            SizedBox(
                              height: 20,
                              child: OutlinedButton(
                                onPressed: () => onDelete(item),
                                style: OutlinedButton.styleFrom(
                                  foregroundColor: _danger,
                                  side: BorderSide(
                                      color: _danger.withValues(alpha: 0.5)),
                                  padding:
                                      const EdgeInsets.symmetric(horizontal: 6),
                                  minimumSize: Size.zero,
                                  tapTargetSize:
                                      MaterialTapTargetSize.shrinkWrap,
                                  textStyle: const TextStyle(fontSize: 9.5),
                                  shape: RoundedRectangleBorder(
                                    borderRadius: BorderRadius.circular(4),
                                  ),
                                ),
                                child: const Text('Del'),
                              ),
                            ),
                          ],
                        ),
                      );
                    },
                  ),
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              _footerBtn('Import', onImport),
              const SizedBox(width: 5),
              _footerBtn('Export', onExport),
              const Spacer(),
              _footerBtn('Lock', onLock, isAccent: true),
            ],
          ),
        ],
      ),
    );
  }

  Widget _footerBtn(String label, VoidCallback onTap, {bool isAccent = false}) {
    return SizedBox(
      height: 24,
      child: OutlinedButton(
        onPressed: onTap,
        style: OutlinedButton.styleFrom(
          foregroundColor: isAccent ? _accent : Colors.white,
          backgroundColor: _surface,
          side: BorderSide(
              color: isAccent ? _accent.withValues(alpha: 0.5) : _border),
          padding: const EdgeInsets.symmetric(horizontal: 8),
          minimumSize: Size.zero,
          tapTargetSize: MaterialTapTargetSize.shrinkWrap,
          textStyle: const TextStyle(fontSize: 10, fontWeight: FontWeight.w600),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(5)),
        ),
        child: Text(label),
      ),
    );
  }
}
