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
  void initState() {
    super.initState();
  }

  @override
  void dispose() {
    _password.clear();
    _confirmation.clear();
    _password.dispose();
    _confirmation.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.all(10),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              const Text('Keybox',
                  style: TextStyle(
                      color: Colors.white,
                      fontSize: 13,
                      fontWeight: FontWeight.w700)),
              Text(
                widget.isFirstRun ? 'Setup vault' : 'Locked',
                style: const TextStyle(color: _muted, fontSize: 10.5),
              ),
            ],
          ),
          const Divider(height: 12, color: _border),
          _field(_password, 'Master password',
              hint: widget.isFirstRun ? 'Min 5 characters' : null),
          if (widget.isFirstRun) ...[
            const SizedBox(height: 6),
            _field(_confirmation, 'Confirm password'),
          ],
          if (widget.error != null) ...[
            const SizedBox(height: 5),
            Text(widget.error!,
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(color: _danger, fontSize: 10)),
          ],
          const SizedBox(height: 8),
          SizedBox(
            height: 28,
            child: FilledButton(
              onPressed: () =>
                  widget.onSubmit(_password.text, _confirmation.text),
              style: FilledButton.styleFrom(
                backgroundColor: _accent,
                foregroundColor: Colors.white,
                padding: EdgeInsets.zero,
                textStyle: const TextStyle(
                    fontSize: 11.5, fontWeight: FontWeight.w600),
                shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(6)),
              ),
              child: Text(widget.isFirstRun ? 'Create Vault' : 'Unlock'),
            ),
          ),
        ],
      ),
    );
  }

  Widget _field(TextEditingController ctrl, String label, {String? hint}) =>
      TextField(
        controller: ctrl,
        autofocus: ctrl == _password,
        obscureText: true,
        onSubmitted: (_) =>
            widget.onSubmit(_password.text, _confirmation.text),
        style: const TextStyle(color: Colors.white, fontSize: 11.5),
        decoration: InputDecoration(
          hintText: label,
          hintStyle: const TextStyle(color: _muted, fontSize: 11),
          helperText: hint,
          helperStyle: const TextStyle(color: _muted, fontSize: 9.5),
          filled: true,
          fillColor: _surface,
          isDense: true,
          contentPadding:
              const EdgeInsets.symmetric(horizontal: 9, vertical: 8),
          enabledBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(6),
              borderSide: const BorderSide(color: _border)),
          focusedBorder: OutlineInputBorder(
              borderRadius: BorderRadius.circular(6),
              borderSide: const BorderSide(color: _accent)),
        ),
      );
}
