import 'package:flutter/material.dart';

const _surface = Color(0xff22252c);
const _border = Color(0xff2e323b);
const _accent = Color(0xff4c8df6);
const _muted = Color(0xff8e95a2);
const _danger = Color(0xffef4444);

final class UnlockScreen extends StatefulWidget {
  const UnlockScreen({
    required this.isFirstRun,
    required this.onSubmit,
    required this.error,
    super.key,
  });

  final bool isFirstRun;
  final Future<void> Function(String password, String confirmation) onSubmit;
  final String? error;

  @override
  State<UnlockScreen> createState() => _UnlockScreenState();
}

final class _UnlockScreenState extends State<UnlockScreen> {
  final _password = TextEditingController();
  final _confirmation = TextEditingController();

  @override
  void dispose() {
    _password.clear();
    _confirmation.clear();
    _password.dispose();
    _confirmation.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.fromLTRB(12, 10, 12, 10),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text('Keybox',
                style: TextStyle(
                    color: Colors.white,
                    fontSize: 13,
                    fontWeight: FontWeight.w700)),
            const SizedBox(height: 2),
            Text(
              widget.isFirstRun ? 'Set up local vault.' : 'Vault is locked.',
              style: const TextStyle(color: _muted, fontSize: 11),
            ),
            const Divider(height: 14, color: _border),
            Text(
              widget.isFirstRun ? 'SETUP VAULT' : 'UNLOCK',
              style: const TextStyle(
                  color: _muted,
                  fontSize: 11,
                  fontWeight: FontWeight.w700,
                  letterSpacing: 1.0),
            ),
            const SizedBox(height: 8),
            _field(_password, 'Vault password',
                hint: widget.isFirstRun ? 'Min 5 characters' : null),
            if (widget.isFirstRun) ...[
              const SizedBox(height: 8),
              _field(_confirmation, 'Confirm password'),
            ],
            if (widget.error != null) ...[
              const SizedBox(height: 6),
              Text(widget.error!,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(color: _danger, fontSize: 11)),
            ],
            const SizedBox(height: 10),
            SizedBox(
              height: 30,
              child: FilledButton(
                onPressed: () =>
                    widget.onSubmit(_password.text, _confirmation.text),
                style: FilledButton.styleFrom(
                  backgroundColor: _accent,
                  foregroundColor: Colors.white,
                  textStyle: const TextStyle(
                      fontSize: 12, fontWeight: FontWeight.w600),
                  shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(6)),
                ),
                child: Text(widget.isFirstRun ? 'Create Vault' : 'Unlock'),
              ),
            ),
          ],
        ),
      );

  Widget _field(TextEditingController ctrl, String label, {String? hint}) =>
      TextField(
        controller: ctrl,
        autofocus: ctrl == _password,
        obscureText: true,
        onSubmitted: (_) =>
            widget.onSubmit(_password.text, _confirmation.text),
        style: const TextStyle(color: Colors.white, fontSize: 12),
        decoration: InputDecoration(
          labelText: label,
          labelStyle: const TextStyle(color: _muted, fontSize: 11),
          helperText: hint,
          helperStyle: const TextStyle(color: _muted, fontSize: 11),
          filled: true,
          fillColor: _surface,
          isDense: true,
          contentPadding:
              const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
          enabledBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(6),
              borderSide: const BorderSide(color: _border)),
          focusedBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(6),
              borderSide: const BorderSide(color: _accent)),
        ),
      );
}
