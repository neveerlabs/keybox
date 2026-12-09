import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path_provider/path_provider.dart';

/// A held OS file lock prevents concurrent instances; loopback IPC asks it to focus.
final class SingleInstanceLock {
  SingleInstanceLock._(this._handle, this._server);

  static const _attempts = 40;
  final RandomAccessFile _handle;
  final ServerSocket _server;
  Future<void> Function()? onFocusRequest;

  static Future<SingleInstanceLock?> acquire() async {
    final support = await getApplicationSupportDirectory();
    final directory = Directory('${support.path}${Platform.pathSeparator}keybox');
    await directory.create(recursive: true);
    final file = File('${directory.path}${Platform.pathSeparator}keybox.lock');
    final handle = await file.open(mode: FileMode.append);

    try {
      await handle.lock(FileLock.exclusive);
    } on FileSystemException catch (error) {
      await handle.close();
      final code = error.osError?.errorCode;
      if (code != 11 && code != 33) rethrow;
      await _notifyOwner(file);
      return null;
    }

    final server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final lock = SingleInstanceLock._(handle, server);
    await lock._writeLockRecord();
    server.listen(lock._handleConnection);
    return lock;
  }

  Future<void> _writeLockRecord() async {
    await _handle.truncate(0);
    await _handle.setPosition(0);
    await _handle.writeString('${_server.port}\n');
    await _handle.flush();
  }

  void _handleConnection(Socket socket) {
    socket
        .cast<List<int>>()
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen((message) {
      if (message == 'FOCUS') {
        final callback = onFocusRequest;
        if (callback != null) unawaited(callback());
      }
    }, onError: (Object error, StackTrace stack) {
      Zone.current.handleUncaughtError(error, stack);
    }, onDone: socket.destroy);
  }

  Future<void> close() async {
    await _server.close();
    await _handle.unlock();
    await _handle.close();
  }

  static Future<void> _notifyOwner(File file) async {
    for (var attempt = 0; attempt < _attempts; attempt++) {
      try {
        final port = int.tryParse((await file.readAsString()).trim());
        if (port != null && port > 0 && port <= 65535) {
          final socket = await Socket.connect(
            InternetAddress.loopbackIPv4,
            port,
            timeout: const Duration(milliseconds: 250),
          );
          socket.writeln('FOCUS');
          await socket.flush();
          await socket.close();
          return;
        }
      } on SocketException {
        // The lock holder may be starting or shutting down.
      } on FileSystemException {
        // The lock holder may be starting or shutting down.
      }
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    throw StateError(
      'Keybox is already running, but its focus request could not be delivered.',
    );
  }
}
