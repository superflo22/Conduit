import 'dart:typed_data';

import 'package:conduit/core/app_failure.dart';
import 'package:conduit/features/hosts/domain/saved_host.dart';
import 'package:conduit/features/terminal/data/dart_ssh_port_forward_runtime.dart';
import 'package:conduit/features/terminal/data/ssh_client_factory.dart';
import 'package:conduit/features/terminal/data/ssh_error_formatter.dart';
import 'package:conduit/features/terminal/domain/host_key_verifier.dart';
import 'package:conduit/features/terminal/domain/port_forward_runtime.dart';
import 'package:conduit/features/terminal/domain/ssh_terminal_repository.dart';
import 'package:conduit/features/terminal/domain/ssh_terminal_session.dart';
import 'package:dartssh2/dartssh2.dart';

class DartSshTerminalRepository implements SshTerminalRepository {
  const DartSshTerminalRepository(this._hostKeyVerifier);

  final HostKeyVerifier _hostKeyVerifier;
  SshClientFactory get _clientFactory => SshClientFactory(_hostKeyVerifier);

  HostKeyVerifier get hostKeyVerifier => _hostKeyVerifier;

  @override
  Future<SshTerminalSession> connect(
    SavedHost host, {
    required int columns,
    required int rows,
  }) async {
    SSHClient? client;
    try {
      client = await _clientFactory.connect(host);

      final shell = await client.shell(
        pty: SSHPtyConfig(width: columns, height: rows),
      );

      final session = DartSshTerminalSession(
        client: client,
        shell: shell,
        portForwardRuntime: DartSshPortForwardRuntime(
          DartSshPortForwardClientAdapter(client),
        ),
      );
      await session.applyPortForwards(host.portForwards);
      return session;
    } catch (error) {
      client?.close();
      throw AppFailure(
        'Could not connect to ${host.host}:${host.port}.',
        describeSshConnectionError(error),
      );
    }
  }
}

class DartSshTerminalSession
    implements
        SshTerminalSession,
        PortForwardTerminalSession,
        PortForwardStatusTerminalSession {
  DartSshTerminalSession({
    required this.client,
    required this.shell,
    required this._portForwardRuntime,
  });

  final SSHClient client;
  final SSHSession shell;
  final PortForwardRuntime _portForwardRuntime;
  bool _closed = false;

  @override
  Stream<List<int>> get stdout => shell.stdout;

  @override
  Stream<List<int>> get stderr => shell.stderr;

  @override
  Future<void> get done => shell.done;

  @override
  Future<void> send(List<int> data) async {
    if (_closed) {
      throw const AppFailure('The SSH session is closed.');
    }

    shell.write(Uint8List.fromList(data));
  }

  @override
  void resize(int columns, int rows, int pixelWidth, int pixelHeight) {
    if (_closed) {
      return;
    }

    shell.resizeTerminal(columns, rows, pixelWidth, pixelHeight);
  }

  @override
  Future<void> applyPortForwards(List<PortForwardRule> rules) {
    if (_closed) {
      return Future<void>.value();
    }

    return _portForwardRuntime.apply(rules);
  }

  @override
  Map<String, PortForwardRuntimeStatus> get portForwardStatusesByRuleId {
    return _portForwardRuntime.statusesByRuleId;
  }

  @override
  PortForwardRuntimeStatus portForwardStatusFor(String ruleId) {
    return _portForwardRuntime.statusFor(ruleId);
  }

  @override
  Future<void> close() async {
    if (_closed) {
      return;
    }

    _closed = true;
    try {
      await _portForwardRuntime.stopAll();
    } finally {
      shell.close();
      client.close();
      await client.done;
    }
  }
}
