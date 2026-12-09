import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:window_manager/legacy.dart';

import 'core/lifecycle/keybox_runtime.dart';
import 'core/lifecycle/user_activity_listener.dart';
import 'platform/fido2/virtual_authenticator.dart';
import 'vault/domain/passkey_credential.dart';
import 'vault/domain/vault_entry.dart';
import 'vault/services/vault_service.dart';
import 'vault/services/vault_transfer.dart';
import 'ui/unlock_screen.dart';
import 'ui/vault_dashboard.dart';

const _windowBackground = Color(0xff181a1f);
const _windowBorder = Color(0xff2e323b);
const _primaryAccent = Color(0xff4c8df6);
const _dangerColor = Color(0xffef4444);

Future<void> main(List<String> arguments) async {
  WidgetsFlutterBinding.ensureInitialized();
  await windowManager.ensureInitialized();
  const windowOptions = WindowOptions(
    size: Size(280, 300),
    center: false,
    backgroundColor: _windowBackground,
    skipTaskbar: true,
    titleBarStyle: TitleBarStyle.hidden,
  );
  unawaited(windowManager.waitUntilReadyToShow(windowOptions, () async {
    await windowManager.setAsFrameless();
    await windowManager.setSize(const Size(280, 300));
    await windowManager.setMinimumSize(const Size(280, 300));
    await windowManager.setMaximumSize(const Size(280, 300));
    await windowManager.setAlwaysOnTop(true);
    await windowManager.setHasShadow(false);
    await windowManager.setPreventClose(true);
  }));
  runApp(KeyboxApp(startInBackground: arguments.contains('--background')));
}

final class KeyboxApp extends StatefulWidget {
  const KeyboxApp({required this.startInBackground, super.key});

  final bool startInBackground;

  @override
  State<KeyboxApp> createState() => _KeyboxAppState();
}

final class _KeyboxAppState extends State<KeyboxApp> with WindowListener {
  final GlobalKey<NavigatorState> _navigatorKey = GlobalKey<NavigatorState>();

  KeyboxRuntime? _runtime;
  bool _busy = true;
  bool _locked = true;
  bool _isFirstRun = false;
  bool _approvalPromptActive = false;
  VirtualAuthenticator? _authenticator;
  Fido2Request? _pendingFidoRequest;
  String? _pendingAction;
  String? _error;

  @override
  void initState() {
    super.initState();
    windowManager.addListener(this);
    _start();
  }

  Future<void> _start() async {
    try {
      final runtime = await KeyboxRuntime.start(
        onUnlockRequested: _showUnlock,
        onImportRequested: _importVault,
        onExportRequested: _exportVault,
        onPlatformWarning: _showError,
      );
      if (runtime == null) {
        exit(0);
      }
      runtime.onLocked = () {
        if (!mounted) return;
        setState(() {
          _locked = true;
          _busy = false;
        });
      };
      runtime.onPlatformWarning = _showError;
      if (Platform.isLinux) {
        _authenticator = VirtualAuthenticator(
          onRequest: _receiveFidoRequest,
        )..onRequestError = (error) => _showError(
            'Could not handle authenticator request: $error',
          );
      }
      final isFirstRun = !await runtime.vault.storage.exists;
      if (!mounted) return;
      setState(() {
        _runtime = runtime;
        _isFirstRun = isFirstRun;
        _busy = false;
      });
      if (!widget.startInBackground) await _showUnlock();
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _error = 'Keybox could not start: $error';
        _busy = false;
      });
    }
  }

  Future<void> _showUnlock() async {
    if (!mounted) return;
    await windowManager.show();
    await windowManager.focus();
    setState(() {
      _locked = true;
      _error = null;
    });
  }

  Future<void> _submitMasterPassword(
    String password,
    String confirmation,
  ) async {
    final runtime = _runtime;
    if (runtime == null) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      if (await runtime.vault.storage.exists) {
        await runtime.vault.unlock(password);
      } else {
        if (password != confirmation) {
          throw const FormatException('The master passwords do not match.');
        }
        if (password.length < 5) {
          throw const FormatException(
            'Choose a master password with at least 5 characters.',
          );
        }
        await runtime.vault.create(password);
      }
      runtime.notifyVaultUnlocked();
      if (!mounted) return;
      setState(() {
        _locked = false;
        _isFirstRun = false;
        _busy = false;
      });
      final pendingAction = _pendingAction;
      _pendingAction = null;
      if (pendingAction == 'import') {
        await _importVault();
      } else if (pendingAction == 'export') {
        await _exportVault();
      }
      final pendingFidoRequest = _pendingFidoRequest;
      if (pendingFidoRequest != null) {
        unawaited(_showFidoApproval(pendingFidoRequest));
      }
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _error = error.toString();
        _busy = false;
      });
    }
  }

  Future<void> _importVault() async {
    final runtime = _runtime;
    if (runtime == null) return;
    if (!runtime.vault.isUnlocked) {
      _pendingAction = 'import';
      await _showUnlock();
      return;
    }
    final transfer = VaultTransfer(runtime.vault);
    final file = await transfer.chooseImportFile();
    if (file == null || !mounted) return;
    final details = await showDialog<(String, VaultImportStrategy)>(
      context: _navigatorKey.currentContext!,
      builder: (context) => const _ImportDialog(),
    );
    if (details == null) {
      file.fillRange(0, file.length, 0);
      return;
    }
    try {
      await runtime.vault.importVault(
        backupFile: file,
        backupPassword: details.$1,
        strategy: details.$2,
      );
      _showError('Vault import completed.');
    } catch (error) {
      _showError('Vault import failed: $error');
    } finally {
      file.fillRange(0, file.length, 0);
    }
  }

  Future<void> _exportVault() async {
    final runtime = _runtime;
    if (runtime == null) return;
    if (!runtime.vault.isUnlocked) {
      _pendingAction = 'export';
      await _showUnlock();
      return;
    }
    try {
      await VaultTransfer(runtime.vault).exportToChosenPath();
    } catch (error) {
      _showError('Vault export failed: $error');
    }
  }

  Future<void> _deleteEntry(VaultEntry entry) async {
    final confirmed = await showDialog<bool>(
      context: _navigatorKey.currentContext!,
      builder: (context) => AlertDialog(
        title: const Text('Delete account?'),
        content: Text('Remove ${entry.serviceName} from this vault?'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Delete'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    try {
      await _runtime!.vault.deleteEntry(entry.id);
      if (mounted) setState(() {});
    } catch (error) {
      _showError('Entry could not be deleted: $error');
    }
  }

  Future<void> _toggleAuthenticator() async {
    final authenticator = _authenticator;
    if (authenticator == null) {
      _showError('The virtual authenticator is supported on Linux only.');
      return;
    }
    try {
      if (authenticator.isAttached) {
        authenticator.detach();
      } else {
        authenticator.attach();
      }
      if (mounted) setState(() {});
      _runtime?.recordUserActivity();
    } catch (error) {
      _showError('Virtual authenticator could not be toggled: $error');
    }
  }

  void _receiveFidoRequest(Fido2Request request) {
    unawaited(_handleFidoRequest(request));
  }

  Future<void> _handleFidoRequest(Fido2Request request) async {
    final authenticator = _authenticator;
    final runtime = _runtime;
    if (!mounted || authenticator == null || runtime == null) return;
    if (_pendingFidoRequest != null) {
      _rejectFidoRequest(authenticator, request);
      _showError('Another authenticator request is already being handled.');
      return;
    }
    _pendingFidoRequest = request;
    _approvalPromptActive = true;
    try {
      await windowManager.show();
      await windowManager.focus();
      if (!runtime.vault.isUnlocked) {
        setState(() {
          _locked = true;
          _error = null;
        });
        return;
      }
      await _showFidoApproval(request);
    } catch (error) {
      _rejectFidoRequest(authenticator, request);
      _finishFidoRequest(request);
      _showError('Could not present authenticator request: $error');
    }
  }

  Future<void> _showFidoApproval(Fido2Request request) async {
    final runtime = _runtime;
    final authenticator = _authenticator;
    if (!mounted || runtime == null || authenticator == null ||
        !runtime.vault.isUnlocked) {
      return;
    }
    var requestCompleted = false;
    try {
      final isMake = request.type == Fido2Request.makeCredential;
      final allPasskeys = isMake
          ? const <PasskeyCredential>[]
          : runtime.vault.passkeysForRelyingParty(request.relyingPartyId);
      final matchingPasskeys = request.allowedCredentialIds.isEmpty
          ? allPasskeys
          : allPasskeys.where((passkey) {
              final credentialId = _decodeBase64Url(passkey.credentialId);
              return request.allowedCredentialIds.any(
                (allowedId) => _bytesEqual(credentialId, allowedId),
              );
            }).toList(growable: false);
      if (!isMake && matchingPasskeys.isEmpty) {
        _rejectFidoRequest(authenticator, request);
        requestCompleted = true;
        _showError('No passkey is stored for ${request.relyingPartyId}.');
        return;
      }

      _approvalPromptActive = true;
      final dialogContext = _navigatorKey.currentContext;
      if (dialogContext == null) {
        throw StateError('The authenticator approval window is unavailable.');
      }
      final result = await showDialog<_PasskeyApprovalResult>(
        context: dialogContext,
        barrierDismissible: false,
        builder: (context) => _PasskeyApprovalDialog(
          request: request,
          isMakeCredential: isMake,
          passkeys: matchingPasskeys,
        ),
      );
      if (result == null || !result.approved) {
        _rejectFidoRequest(authenticator, request);
        requestCompleted = true;
        return;
      }

      if (isMake) {
        final prepared = authenticator.prepareMakeCredential(
          request.id,
          runtime.vault.currentSession,
        );
        final credentialId = _encodeBase64Url(prepared.credentialId);
        await runtime.vault.createPasskey(
          relyingPartyId: request.relyingPartyId,
          username: request.userName,
          credentialId: credentialId,
          userId: _encodeBase64Url(request.userId),
          publicKeyCose: _encodeBase64Url(prepared.publicKeyCose),
          sealedPrivateKey: _encodeBase64Url(prepared.sealedPrivateKey),
        );
        authenticator.completeMakeCredential(request.id, approved: true);
      } else {
        final passkey = result.passkey!;
        if (passkey.signCount >= 0xffffffff) {
          throw StateError('Passkey signature counter is exhausted.');
        }
        final nextCount = passkey.signCount + 1;
        await runtime.vault.updatePasskeySignCount(passkey, nextCount);
        authenticator.completeGetAssertion(
          requestId: request.id,
          session: runtime.vault.currentSession,
          credentialId: _decodeBase64Url(passkey.credentialId),
          userId: _decodeBase64Url(passkey.userId),
          userName: passkey.username,
          publicKeyCose: _decodeBase64Url(passkey.publicKeyCose),
          sealedPrivateKey: _decodeBase64Url(passkey.sealedPrivateKey),
          signCount: nextCount,
          approved: true,
        );
      }
      requestCompleted = true;
      if (mounted) setState(() {});
    } catch (error) {
      if (!requestCompleted) _rejectFidoRequest(authenticator, request);
      _showError('Passkey request failed: $error');
    } finally {
      _finishFidoRequest(request);
    }
  }

  void _rejectFidoRequest(
    VirtualAuthenticator authenticator,
    Fido2Request request,
  ) {
    try {
      if (request.type == Fido2Request.makeCredential) {
        authenticator.completeMakeCredential(request.id, approved: false);
      } else {
        authenticator.completeGetAssertion(
          requestId: request.id,
          session: null,
          credentialId: Uint8List(0),
          userId: Uint8List(0),
          userName: '',
          publicKeyCose: Uint8List(0),
          sealedPrivateKey: Uint8List(0),
          signCount: 0,
          approved: false,
        );
      }
    } catch (error) {
      _showError('Could not decline authenticator request: $error');
    }
  }

  void _finishFidoRequest(Fido2Request request) {
    if (_pendingFidoRequest?.id != request.id) return;
    _pendingFidoRequest = null;
    _approvalPromptActive = false;
  }

  void _showError(String message) {
    if (!mounted) return;
    setState(() => _error = message);
  }

  @override
  void onWindowClose() {
    unawaited(windowManager.hide());
  }

  @override
  void dispose() {
    unawaited(_authenticator?.close());
    windowManager.removeListener(this);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => MaterialApp(
        navigatorKey: _navigatorKey,
        title: 'Keybox',
        debugShowCheckedModeBanner: false,
        theme: ThemeData(
          colorScheme: ColorScheme.fromSeed(
            seedColor: _primaryAccent,
            brightness: Brightness.dark,
          ).copyWith(
            primary: _primaryAccent,
            error: _dangerColor,
            surface: _windowBackground,
            onSurface: Colors.white,
          ),
          useMaterial3: true,
          scaffoldBackgroundColor: _windowBackground,
        ),
        home: UserActivityListener(
          onActivity: () => _runtime?.recordUserActivity(),
          child: SizedBox.expand(
            child: DecoratedBox(
              decoration: const BoxDecoration(
                color: _windowBackground,
                border: Border.fromBorderSide(BorderSide(color: _windowBorder)),
              ),
              child: Padding(
                padding: const EdgeInsets.all(1),
                child: Scaffold(
                  backgroundColor: _windowBackground,
                  body: SafeArea(child: _body()),
                ),
              ),
            ),
          ),
        ),
      );

  Widget _body() {
    if (_busy) return const Center(child: CircularProgressIndicator());
    if (_locked) {
      return UnlockScreen(
        isFirstRun: _isFirstRun,
        onSubmit: _submitMasterPassword,
        error: _error,
      );
    }
    final entries = _runtime!.vault.entries;
    return VaultDashboard(
      entries: entries,
      authenticatorAttached: _authenticator?.isAttached ?? false,
      authenticatorAvailable: _authenticator != null,
      onAuthenticatorToggle: () => unawaited(_toggleAuthenticator()),
      onDelete: _deleteEntry,
      onImport: _importVault,
      onExport: _exportVault,
      onLock: () async {
        await _runtime?.lockImmediately();
      },
      error: _error,
      onDismissError: () => setState(() => _error = null),
    );
  }
}

String _encodeBase64Url(Uint8List bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

Uint8List _decodeBase64Url(String value) =>
    Uint8List.fromList(base64Url.decode(value));

bool _bytesEqual(Uint8List left, Uint8List right) {
  if (left.length != right.length) return false;
  for (var index = 0; index < left.length; index++) {
    if (left[index] != right[index]) return false;
  }
  return true;
}

final class _PasskeyApprovalResult {
  const _PasskeyApprovalResult({
    required this.approved,
    this.passkey,
  });

  final bool approved;
  final PasskeyCredential? passkey;
}

final class _PasskeyApprovalDialog extends StatelessWidget {
  const _PasskeyApprovalDialog({
    required this.request,
    required this.isMakeCredential,
    required this.passkeys,
  });

  final Fido2Request request;
  final bool isMakeCredential;
  final List<PasskeyCredential> passkeys;

  @override
  Widget build(BuildContext context) {
    final relyingParty = request.relyingPartyName.isEmpty
        ? request.relyingPartyId
        : request.relyingPartyName;
    return AlertDialog(
      title: Text(isMakeCredential ? 'Approve passkey' : 'Sign in'),
      content: isMakeCredential
          ? Text(
              'Create a passkey for $relyingParty'
              '${request.userName.isEmpty ? '' : ' as ${request.userName}'}?',
            )
          : SizedBox(
              width: 300,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Text('Choose a passkey for $relyingParty.'),
                  const SizedBox(height: 8),
                  for (final passkey in passkeys)
                    Padding(
                      padding: const EdgeInsets.only(top: 6),
                      child: OutlinedButton(
                        onPressed: () => Navigator.pop(
                          context,
                          _PasskeyApprovalResult(
                            approved: true,
                            passkey: passkey,
                          ),
                        ),
                        child: Text(passkey.username),
                      ),
                    ),
                ],
              ),
            ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(
            context,
            const _PasskeyApprovalResult(approved: false),
          ),
          child: const Text('Cancel'),
        ),
        if (isMakeCredential)
          FilledButton(
            onPressed: () => Navigator.pop(
              context,
              const _PasskeyApprovalResult(approved: true),
            ),
            child: const Text('Approve & Generate Passkey'),
          ),
      ],
    );
  }
}

final class _ImportDialog extends StatefulWidget {
  const _ImportDialog();

  @override
  State<_ImportDialog> createState() => _ImportDialogState();
}

final class _ImportDialogState extends State<_ImportDialog> {
  final _password = TextEditingController();
  VaultImportStrategy _strategy = VaultImportStrategy.merge;

  @override
  void dispose() {
    _password.clear();
    _password.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
        title: const Text('Import encrypted vault'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
              controller: _password,
              obscureText: true,
              decoration:
                  const InputDecoration(labelText: 'Backup master password'),
            ),
            DropdownButton<VaultImportStrategy>(
              value: _strategy,
              items: const [
                DropdownMenuItem(
                  value: VaultImportStrategy.merge,
                  child: Text('Merge by newest update'),
                ),
                DropdownMenuItem(
                  value: VaultImportStrategy.replace,
                  child: Text('Replace local vault'),
                ),
              ],
              onChanged: (value) {
                if (value != null) setState(() => _strategy = value);
              },
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () {
              if (_password.text.isEmpty) return;
              Navigator.pop(context, (_password.text, _strategy));
            },
            child: const Text('Import'),
          ),
        ],
      );
}
