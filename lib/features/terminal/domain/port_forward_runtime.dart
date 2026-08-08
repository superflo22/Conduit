import 'package:conduit/features/hosts/domain/saved_host.dart';

enum PortForwardRuntimeState { stopped, starting, running, failed }

class PortForwardRuntimeStatus {
  const PortForwardRuntimeStatus._(this.state, {this.message = ''});

  const PortForwardRuntimeStatus.stopped()
    : this._(PortForwardRuntimeState.stopped);

  const PortForwardRuntimeStatus.starting()
    : this._(PortForwardRuntimeState.starting);

  const PortForwardRuntimeStatus.running()
    : this._(PortForwardRuntimeState.running);

  const PortForwardRuntimeStatus.failed(String message)
    : this._(PortForwardRuntimeState.failed, message: message);

  final PortForwardRuntimeState state;
  final String message;

  bool get isFailed => state == PortForwardRuntimeState.failed;

  @override
  bool operator ==(Object other) {
    return other is PortForwardRuntimeStatus &&
        other.state == state &&
        other.message == message;
  }

  @override
  int get hashCode => Object.hash(state, message);

  @override
  String toString() {
    if (message.isEmpty) {
      return 'PortForwardRuntimeStatus($state)';
    }
    return 'PortForwardRuntimeStatus($state, $message)';
  }
}

abstract interface class PortForwardRuntime {
  Map<String, PortForwardRuntimeStatus> get statusesByRuleId;

  PortForwardRuntimeStatus statusFor(String ruleId);

  Future<void> apply(List<PortForwardRule> rules);

  Future<void> stopAll();
}
