import 'dart:async';

final class ActivityWatchdog {
  ActivityWatchdog({
    required this.onTimeout,
    this.timeout = const Duration(seconds: 60),
  });

  final Future<void> Function() onTimeout;
  final Duration timeout;
  Timer? _timer;
  bool _enabled = false;

  void start() {
    _enabled = true;
    recordActivity();
  }

  void recordActivity() {
    if (!_enabled) return;
    _timer?.cancel();
    _timer = Timer(timeout, onTimeout);
  }

  void stop() {
    _enabled = false;
    _timer?.cancel();
    _timer = null;
  }

  void dispose() => stop();
}
