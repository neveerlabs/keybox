import 'package:flutter/material.dart';

import '../vault/domain/passkey_credential.dart';
import '../vault/domain/vault_entry.dart';

const _surface = Color(0xff22252c);
const _border = Color(0xff2e323b);
const _accent = Color(0xff4c8df6);
const _muted = Color(0xff8e95a2);
const _attachedBackground = Color(0xff1f3d2b);
const _attachedText = Color(0xff4ade80);
const _danger = Color(0xffef4444);

final class VaultDashboard extends StatelessWidget {
  const VaultDashboard({
    required this.entries,
    required this.authenticatorAttached,
    required this.authenticatorAvailable,
    required this.onAuthenticatorToggle,
    required this.onDelete,
    required this.onImport,
    required this.onExport,
    required this.onLock,
    required this.error,
    required this.onDismissError,
    super.key,
  });

  final List<VaultEntry> entries;
  final bool authenticatorAttached;
  final bool authenticatorAvailable;
  final VoidCallback onAuthenticatorToggle;
  final ValueChanged<VaultEntry> onDelete;
  final Future<void> Function() onImport;
  final Future<void> Function() onExport;
  final Future<void> Function() onLock;
  final String? error;
  final VoidCallback onDismissError;

  @override
  Widget build(BuildContext context) {
    final passkeys = entries
        .where((entry) => PasskeyCredential.isPasskeyData(entry.credentialData))
        .toList(growable: false);
    return Padding(
      padding: const EdgeInsets.fromLTRB(10, 8, 10, 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          const _DashboardHeader(),
          const Divider(height: 12, color: _border),
          _AuthenticatorCard(
            attached: authenticatorAttached,
            available: authenticatorAvailable,
            onToggle: onAuthenticatorToggle,
          ),
          const SizedBox(height: 7),
          Text(
            'STORED PASSKEYS (${passkeys.length})',
            style: const TextStyle(
              color: _muted,
              fontSize: 11,
              fontWeight: FontWeight.w700,
              letterSpacing: 1,
            ),
          ),
          const SizedBox(height: 3),
          if (passkeys.isEmpty)
            const SizedBox(
              height: 38,
              child: Center(
                child: Text(
                  'No passkeys stored yet',
                  style: TextStyle(color: _muted, fontSize: 11),
                ),
              ),
            )
          else
            Expanded(
              child: ListView.separated(
                    padding: EdgeInsets.zero,
                    itemCount: passkeys.length,
                    separatorBuilder: (_, __) =>
                        const Divider(height: 1, color: _border),
                    itemBuilder: (context, index) =>
                        _PasskeyRow(entry: passkeys[index], onDelete: onDelete),
                  ),
            ),
          if (error != null)
            Padding(
              padding: const EdgeInsets.only(bottom: 5),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      error!,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(color: _danger, fontSize: 11),
                    ),
                  ),
                  IconButton(
                    visualDensity: VisualDensity.compact,
                    tooltip: 'Dismiss',
                    onPressed: onDismissError,
                    icon: const Icon(Icons.close, size: 14),
                  ),
                ],
              ),
            ),
          const Divider(height: 10, color: _border),
          Align(
            alignment: Alignment.centerRight,
            child: Wrap(
              spacing: 5,
              children: [
                _FooterButton(
                  label: 'Import',
                  icon: Icons.file_open_outlined,
                  onPressed: onImport,
                ),
                _FooterButton(
                  label: 'Export',
                  icon: Icons.file_upload_outlined,
                  onPressed: onExport,
                ),
                _FooterButton(
                  label: 'Lock vault',
                  icon: Icons.lock_outline,
                  onPressed: onLock,
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

final class _DashboardHeader extends StatelessWidget {
  const _DashboardHeader();

  @override
  Widget build(BuildContext context) => const Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            'Keybox',
            style: TextStyle(
              color: Colors.white,
              fontSize: 13,
              fontWeight: FontWeight.w700,
            ),
          ),
          SizedBox(height: 2),
          Text(
            'Vault unlocked.',
            style: TextStyle(color: _muted, fontSize: 11),
          ),
        ],
      );
}

final class _AuthenticatorCard extends StatelessWidget {
  const _AuthenticatorCard({
    required this.attached,
    required this.available,
    required this.onToggle,
  });

  final bool attached;
  final bool available;
  final VoidCallback onToggle;

  @override
  Widget build(BuildContext context) => Container(
        padding: const EdgeInsets.fromLTRB(8, 7, 7, 7),
        decoration: BoxDecoration(
          color: _surface,
          borderRadius: BorderRadius.circular(9),
          border: Border.all(color: _border),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Expanded(
                  child: Text(
                    'Authenticator',
                    style: TextStyle(
                      color: Colors.white,
                      fontSize: 11,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                _StatusBadge(attached: attached),
                const SizedBox(width: 6),
                SizedBox(
                  height: 28,
                  child: OutlinedButton(
                    onPressed: available ? onToggle : null,
                    style: OutlinedButton.styleFrom(
                      foregroundColor: _accent,
                      side: const BorderSide(color: _border),
                      padding: const EdgeInsets.symmetric(horizontal: 9),
                      minimumSize: Size.zero,
                      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(6),
                      ),
                      textStyle: const TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    child: Text(attached ? 'Detach' : 'Attach'),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 4),
            Text(
              available
                  ? 'Approve passkey requests on this device.'
                  : 'Native authenticator is unavailable on this platform.',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(color: _muted, fontSize: 11),
            ),
          ],
        ),
      );
}

final class _StatusBadge extends StatelessWidget {
  const _StatusBadge({required this.attached});

  final bool attached;

  @override
  Widget build(BuildContext context) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 4),
        decoration: BoxDecoration(
          color: attached ? _attachedBackground : _border,
          borderRadius: BorderRadius.circular(99),
        ),
        child: Text(
          attached ? 'attached' : 'detached',
          style: TextStyle(
            color: attached ? _attachedText : _muted,
            fontSize: 11,
            fontWeight: FontWeight.w600,
          ),
        ),
      );
}

final class _PasskeyRow extends StatelessWidget {
  const _PasskeyRow({required this.entry, required this.onDelete});

  final VaultEntry entry;
  final ValueChanged<VaultEntry> onDelete;

  @override
  Widget build(BuildContext context) => SizedBox(
        height: 44,
        child: Row(
          children: [
            Expanded(
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    entry.serviceName,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 11,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    entry.username,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(color: _muted, fontSize: 11),
                  ),
                ],
              ),
            ),
            const SizedBox(width: 8),
            SizedBox(
              height: 28,
              child: OutlinedButton(
                onPressed: () => onDelete(entry),
                style: OutlinedButton.styleFrom(
                  foregroundColor: _danger,
                  side: const BorderSide(color: _danger),
                  padding: const EdgeInsets.symmetric(horizontal: 8),
                  minimumSize: Size.zero,
                  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(6),
                  ),
                  textStyle: const TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                child: const Text('Delete'),
              ),
            ),
          ],
        ),
      );
}

final class _FooterButton extends StatelessWidget {
  const _FooterButton({
    required this.label,
    required this.icon,
    required this.onPressed,
  });

  final String label;
  final IconData icon;
  final Future<void> Function() onPressed;

  @override
  Widget build(BuildContext context) => TextButton.icon(
        onPressed: onPressed,
        icon: Icon(icon, size: 12),
        label: Text(label),
        style: TextButton.styleFrom(
          foregroundColor: _muted,
          backgroundColor: _surface,
          side: const BorderSide(color: _border),
          padding: const EdgeInsets.symmetric(horizontal: 7),
          minimumSize: const Size(0, 29),
          tapTargetSize: MaterialTapTargetSize.shrinkWrap,
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(6),
          ),
          textStyle: const TextStyle(fontSize: 11, fontWeight: FontWeight.w500),
        ),
      );
}
