import 'dart:async';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef _PlatformCallbackNative = Void Function(Int32);
typedef _StartNative = Int32 Function(
  Pointer<NativeFunction<_PlatformCallbackNative>>,
);
typedef _StartDart = int Function(
  Pointer<NativeFunction<_PlatformCallbackNative>>,
);
typedef _StopNative = Void Function();
typedef _StopDart = void Function();
typedef _StatusStringNative = Pointer<Char> Function(Int32);
typedef _StatusStringDart = Pointer<Char> Function(int);

final class WindowsLockListener {
  WindowsLockListener({
    required this.onLock,
    required this.onError,
  }) : _library = DynamicLibrary.open('keybox_vault_crypto.dll') {
    _start = _library.lookupFunction<_StartNative, _StartDart>(
      'kb_platform_events_start',
    );
    _stop = _library.lookupFunction<_StopNative, _StopDart>(
      'kb_platform_events_stop',
    );
    _statusString =
        _library.lookupFunction<_StatusStringNative, _StatusStringDart>(
      'kb_status_string',
    );
  }

  static const _eventScreenLock = 1;
  static const _eventSuspend = 2;
  final DynamicLibrary _library;
  final Future<void> Function() onLock;
  final void Function(Object error, StackTrace stack) onError;
  late final _StartDart _start;
  late final _StopDart _stop;
  late final _StatusStringDart _statusString;
  NativeCallable<_PlatformCallbackNative>? _callback;

  void start() {
    if (!Platform.isWindows) {
      throw UnsupportedError('Windows lock listener called on another OS.');
    }
    _callback = NativeCallable<_PlatformCallbackNative>.listener((int event) {
      _handlePlatformEvent(event);
    });
    final status = _start(_callback!.nativeFunction);
    if (status != 0) {
      _callback!.close();
      _callback = null;
      throw StateError(
        _statusString(status).cast<Utf8>().toDartString(),
      );
    }
  }

  void _handlePlatformEvent(int event) {
    if (event == _eventScreenLock || event == _eventSuspend) {
      unawaited(_handleLock());
    }
  }

  Future<void> _handleLock() async {
    try {
      await onLock();
    } catch (error, stack) {
      onError(error, stack);
    }
  }

  void close() {
    _stop();
    _callback?.close();
    _callback = null;
  }
}
