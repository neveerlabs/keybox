import 'package:flutter/widgets.dart';

final class UserActivityListener extends StatelessWidget {
  const UserActivityListener({
    required this.onActivity,
    required this.child,
    super.key,
  });

  final VoidCallback onActivity;
  final Widget child;

  @override
  Widget build(BuildContext context) => Focus(
        onKeyEvent: (context, event) {
          onActivity();
          return KeyEventResult.ignored;
        },
        child: Listener(
          behavior: HitTestBehavior.translucent,
          onPointerDown: (_) => onActivity(),
          onPointerMove: (_) => onActivity(),
          onPointerSignal: (_) => onActivity(),
          child: MouseRegion(
            onHover: (_) => onActivity(),
            child: child,
          ),
        ),
      );
}
