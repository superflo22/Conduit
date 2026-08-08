import 'package:conduit/features/hosts/domain/saved_host.dart';
import 'package:conduit/features/terminal/domain/port_forward_runtime.dart';

abstract interface class SshTerminalSession {
  Stream<List<int>> get stdout;

  Stream<List<int>> get stderr;

  Future<void> get done;

  Future<void> send(List<int> data);

  void resize(int columns, int rows, int pixelWidth, int pixelHeight);

  Future<void> close();
}

abstract interface class PortForwardTerminalSession {
  Future<void> applyPortForwards(List<PortForwardRule> rules);
}

abstract interface class PortForwardStatusTerminalSession {
  Map<String, PortForwardRuntimeStatus> get portForwardStatusesByRuleId;

  PortForwardRuntimeStatus portForwardStatusFor(String ruleId);
}
