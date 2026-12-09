import 'dart:io';

import 'package:window_manager/legacy.dart';

import '../../platform/os_events/linux_lock_monitor.dart';
import '../../platform/os_events/windows_lock_listener.dart';
import '../../platform/single_instance/single_instance_lock.dart';
import '../../platform/tray/tray_service.dart';
import '../../vault/crypto/vault_crypto.dart';
import '../../vault/services/vault_service.dart';
import '../../vault/storage/vault_storage.dart';
import 'activity_watchdog.dart';

final class KeyboxRuntime {
  KeyboxRuntime._({
    required this.vault,
    required this.watchdog,
    required this.instanceLock,
    required this.tray,
    this.linuxLockMonitor,
    this.windowsLockListener,
  });

  final VaultService vault;
  final ActivityWatchdog watchdog;
  final SingleInstanceLock instanceLock;
  final TrayService tray;
  LinuxLockMonitor? linuxLockMonitor;
  WindowsLockListener? windowsLockListener;
  Future<void> Function()? onUnlockRequested;
  Future<void> Function()? onImportRequested;
  Future<void> Function()? onExportRequested;
  void Function()? onLocked;
  void Function(String message)? onPlatformWarning;
  bool _closed = false;

  static Future<KeyboxRuntime?> start({
    required Future<void> Function() onUnlockRequested,
    required Future<void> Function() onImportRequested,
    required Future<void> Function() onExportRequested,
    required void Function(String message) onPlatformWarning,
  }) async {
    final instanceLock = await SingleInstanceLock.acquire();
    if (instanceLock == null) return null;

    TrayService? trayForCleanup;
    LinuxLockMonitor? linuxMonitorForCleanup;
    WindowsLockListener? windowsListenerForCleanup;
    try {
      final crypto = VaultCrypto.load();
      final storage = await VaultStorage.inApplicationSupport(crypto);
      final vault = VaultService(crypto, storage);
      late final KeyboxRuntime runtime;
      late final ActivityWatchdog watchdog;
      watchdog = ActivityWatchdog(onTimeout: () async {
        await runtime.lockImmediately();
      });
      vault.onActivity = watchdog.recordActivity;

      late final TrayService tray;
      tray = TrayService(
        onOpen: () async {
          await _showWindow();
          runtime.recordUserActivity();
          if (!vault.isUnlocked) await onUnlockRequested();
        },
        onImport: () async {
          await _showWindow();
          runtime.recordUserActivity();
          await onImportRequested();
        },
        onExport: () async {
          await _showWindow();
          runtime.recordUserActivity();
          await onExportRequested();
        },
        onQuit: () async {
          await runtime.quit();
        },
      );
      trayForCleanup = tray;
      runtime = KeyboxRuntime._(
        vault: vault,
        watchdog: watchdog,
        instanceLock: instanceLock,
        tray: tray,
      )
        ..onUnlockRequested = onUnlockRequested
        ..onImportRequested = onImportRequested
        ..onExportRequested = onExportRequested
        ..onPlatformWarning = onPlatformWarning;

      await tray.start();
      instanceLock.onFocusRequest = _showWindow;

      if (Platform.isWindows) {
        final listener = WindowsLockListener(
          onLock: runtime.lockImmediately,
          onError: (error, _) =>
              onPlatformWarning('Windows lock listener failed: $error'),
        )..start();
        runtime.windowsLockListener = listener;
        windowsListenerForCleanup = listener;
      } else if (Platform.isLinux) {
        final monitor = LinuxLockMonitor(
          onLock: runtime.lockImmediately,
          onUnavailable: onPlatformWarning,
          onError: (error, _) =>
              onPlatformWarning('Linux lock monitor failed: $error'),
        );
        runtime.linuxLockMonitor = monitor;
        linuxMonitorForCleanup = monitor;
        await monitor.start();
      }

      await _hideWindow();
      return runtime;
    } catch (_) {
      windowsListenerForCleanup?.close();
      await linuxMonitorForCleanup?.close();
      await trayForCleanup?.close();
      await instanceLock.close();
      rethrow;
    }
  }

  void notifyVaultUnlocked() {
    if (_closed) return;
    watchdog.start();
  }

  void recordUserActivity() {
    if (!_closed && vault.isUnlocked) watchdog.recordActivity();
  }

  Future<void> lockImmediately() async {
    if (_closed) return;
    await _lockVault(vault, watchdog, onLocked: onLocked);
  }

  Future<void> quit() async {
    if (_closed) return;
    _closed = true;
    await _shutdown(
      vault,
      watchdog,
      tray: tray,
      linuxLockMonitor: linuxLockMonitor,
      windowsLockListener: windowsLockListener,
      instanceLock: instanceLock,
    );
    exit(0);
  }
}

Future<void> _lockVault(
  VaultService vault,
  ActivityWatchdog watchdog, {
  required void Function()? onLocked,
}) async {
  watchdog.stop();
  vault.lockAndWipe();
  onLocked?.call();
}

Future<void> _shutdown(
  VaultService vault,
  ActivityWatchdog watchdog, {
  required TrayService tray,
  LinuxLockMonitor? linuxLockMonitor,
  WindowsLockListener? windowsLockListener,
  SingleInstanceLock? instanceLock,
}) async {
  watchdog.stop();
  vault.lockAndWipe();
  windowsLockListener?.close();
  await linuxLockMonitor?.close();
  await tray.close();
  await instanceLock?.close();
}

Future<void> _showWindow() async {
  await windowManager.show();
  await windowManager.focus();
}

Future<void> _hideWindow() => windowManager.hide();
