import 'dart:async';
import 'dart:io';

import 'package:tray_manager/legacy.dart';
import 'package:window_manager/legacy.dart';

import 'tray_icon_file.dart';

enum TrayAction { open, import, export, quit }

final class TrayService with TrayListener {
  TrayService({
    required this.onOpen,
    required this.onImport,
    required this.onExport,
    required this.onQuit,
  });

  final Future<void> Function() onOpen;
  final Future<void> Function() onImport;
  final Future<void> Function() onExport;
  final Future<void> Function() onQuit;
  bool _started = false;

  Future<void> start() async {
    if (!Platform.isLinux && !Platform.isWindows) {
      throw UnsupportedError('Keybox tray is supported on Linux and Windows.');
    }
    if (_started) return;
    trayManager.addListener(this);
    try {
      await trayManager.setIcon(await createKeyboxTrayIcon());
      await trayManager.setToolTip('Keybox');
      await trayManager.setContextMenu(
        Menu(items: [
          MenuItem(key: 'open', label: 'Open'),
          MenuItem(key: 'import', label: 'Import'),
          MenuItem(key: 'export', label: 'Export'),
          MenuItem(key: 'quit', label: 'Quit'),
        ]),
      );
      _started = true;
    } catch (_) {
      trayManager.removeListener(this);
      rethrow;
    }
  }

  @override
  void onTrayIconMouseDown() {
    unawaited(_togglePopup());
  }

  @override
  void onTrayIconRightMouseDown() {
    unawaited(trayManager.popUpContextMenu());
  }

  @override
  void onTrayMenuItemClick(MenuItem menuItem) {
    switch (menuItem.key) {
      case 'open':
        unawaited(onOpen());
        break;
      case 'import':
        unawaited(onImport());
        break;
      case 'export':
        unawaited(onExport());
        break;
      case 'quit':
        unawaited(onQuit());
        break;
    }
  }

  Future<void> close() async {
    if (!_started) return;
    trayManager.removeListener(this);
    await trayManager.destroy();
    _started = false;
  }

  Future<void> _togglePopup() async {
    if (await windowManager.isVisible()) {
      await windowManager.hide();
    } else {
      await onOpen();
    }
  }
}
