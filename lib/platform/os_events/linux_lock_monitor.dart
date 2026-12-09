import 'dart:async';

import 'package:dbus/dbus.dart';

/// Polls common screen-saver state and logind's pre-suspend state.
final class LinuxLockMonitor {
  LinuxLockMonitor({
    required this.onLock,
    required this.onUnavailable,
    required this.onError,
  });

  final Future<void> Function() onLock;
  final void Function(String message) onUnavailable;
  final void Function(Object error, StackTrace stack) onError;
  DBusClient? _session;
  DBusClient? _system;
  Timer? _timer;
  bool _polling = false;
  bool _hasScreenLockService = false;
  bool _hasLogind = false;

  Future<void> start() async {
    if (_timer != null) return;
    _session = DBusClient.session();
    _system = DBusClient.system();
    _hasScreenLockService =
        await _session!.nameHasOwner('org.freedesktop.ScreenSaver') ||
            await _session!.nameHasOwner('org.gnome.ScreenSaver');
    _hasLogind = await _system!.nameHasOwner('org.freedesktop.login1');
    if (!_hasScreenLockService || !_hasLogind) {
      onUnavailable(
        'Linux desktop lock/suspend detection is incomplete: '
        'screen-saver service=${_hasScreenLockService ? "available" : "missing"}, '
        'logind=${_hasLogind ? "available" : "missing"}.',
      );
    }
    _timer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (!_polling) unawaited(_poll());
    });
    await _poll();
  }

  Future<void> _poll() async {
    _polling = true;
    try {
      if (_hasScreenLockService) {
        final freedesktop = await _session!.nameHasOwner(
          'org.freedesktop.ScreenSaver',
        );
        final name = freedesktop
            ? 'org.freedesktop.ScreenSaver'
            : 'org.gnome.ScreenSaver';
        final response = await _session!.callMethod(
          destination: name,
          path: DBusObjectPath(
            freedesktop
                ? '/org/freedesktop/ScreenSaver'
                : '/org/gnome/ScreenSaver',
          ),
          interface: name,
          name: 'GetActive',
          replySignature: DBusSignature('b'),
        );
        if (response.values.isNotEmpty &&
            response.values.first is DBusBoolean &&
            (response.values.first as DBusBoolean).value) {
          await onLock();
        }
      }
      if (_hasLogind) {
        final logind = DBusRemoteObject(
          _system!,
          name: 'org.freedesktop.login1',
          path: DBusObjectPath('/org/freedesktop/login1'),
        );
        final preparing = await logind.getProperty(
          'org.freedesktop.login1.Manager',
          'PreparingForSleep',
          signature: DBusSignature('b'),
        );
        if (preparing is DBusBoolean && preparing.value) {
          await onLock();
        }
      }
    } catch (error, stack) {
      _timer?.cancel();
      _timer = null;
      onError(error, stack);
    } finally {
      _polling = false;
    }
  }

  Future<void> close() async {
    _timer?.cancel();
    _timer = null;
    final session = _session;
    final system = _system;
    _session = null;
    _system = null;
    if (session != null) await session.close();
    if (system != null) await system.close();
  }
}
