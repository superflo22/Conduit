import 'dart:async';
import 'dart:io';

import 'package:conduit/features/hosts/domain/saved_host.dart';
import 'package:conduit/features/terminal/data/dart_ssh_port_forward_runtime.dart';
import 'package:conduit/features/terminal/domain/port_forward_runtime.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../support/test_doubles.dart';

void main() {
  group('DartSshPortForwardRuntime', () {
    test('diffs by rule id and full rule value', () async {
      final client = FakeDartSshPortForwardClient();
      final runtime = DartSshPortForwardRuntime(client);
      final ruleA = portForwardRule(
        'a',
        mode: PortForwardMode.dynamic,
        bindPort: 1001,
      );
      final ruleB = portForwardRule(
        'b',
        mode: PortForwardMode.dynamic,
        bindPort: 1002,
      );
      final unchangedRule = portForwardRule(
        'unchanged',
        mode: PortForwardMode.dynamic,
        bindPort: 1004,
      );

      await runtime.apply([ruleA, ruleB, unchangedRule]);

      final firstAHandle = client.dynamicForBindPort(1001);
      final firstBHandle = client.dynamicForBindPort(1002);
      final unchangedHandle = client.dynamicForBindPort(1004);
      final editedRuleA = portForwardRule(
        'a',
        mode: PortForwardMode.dynamic,
        bindPort: 1101,
      );
      final disabledRuleB = portForwardRule(
        'b',
        mode: PortForwardMode.dynamic,
        enabled: false,
        bindPort: 1002,
      );
      final ruleC = portForwardRule(
        'c',
        mode: PortForwardMode.dynamic,
        bindPort: 1003,
      );

      await runtime.apply([editedRuleA, disabledRuleB, ruleC, unchangedRule]);

      expect(client.dynamicBindPorts, [1001, 1002, 1004, 1101, 1003]);
      expect(firstAHandle.closeCalls, 1);
      expect(firstBHandle.closeCalls, 1);
      expect(unchangedHandle.closeCalls, 0);
      expect(runtime.statusFor('a'), const PortForwardRuntimeStatus.running());
      expect(runtime.statusFor('b'), const PortForwardRuntimeStatus.stopped());
      expect(runtime.statusFor('c'), const PortForwardRuntimeStatus.running());
      expect(
        runtime.statusFor('unchanged'),
        const PortForwardRuntimeStatus.running(),
      );
    });

    test('stores failed status when remote forwarding is rejected', () async {
      final client = FakeDartSshPortForwardClient(rejectRemote: true);
      final runtime = DartSshPortForwardRuntime(client);

      await runtime.apply([
        portForwardRule('remote', mode: PortForwardMode.remote, bindPort: 9000),
      ]);

      final status = runtime.statusFor('remote');
      expect(status.state, PortForwardRuntimeState.failed);
      expect(status.message, 'Server rejected remote forwarding');
      expect(client.remoteForwards, isEmpty);
    });

    test('stopAll is idempotent and leaves known rules stopped', () async {
      final client = FakeDartSshPortForwardClient();
      final runtime = DartSshPortForwardRuntime(client);

      await runtime.apply([
        portForwardRule(
          'dynamic',
          mode: PortForwardMode.dynamic,
          bindPort: 1080,
        ),
      ]);
      final handle = client.dynamicForBindPort(1080);

      await runtime.stopAll();
      await runtime.stopAll();

      expect(handle.closeCalls, 1);
      expect(
        runtime.statusFor('dynamic'),
        const PortForwardRuntimeStatus.stopped(),
      );
      expect(
        runtime.statusFor('missing'),
        const PortForwardRuntimeStatus.stopped(),
      );
    });

    test('dynamic forwarding closes the dartssh2 handle', () async {
      final client = FakeDartSshPortForwardClient();
      final runtime = DartSshPortForwardRuntime(client);

      await runtime.apply([
        portForwardRule('socks', mode: PortForwardMode.dynamic, bindPort: 1081),
      ]);

      await runtime.apply(const []);

      expect(client.dynamicForBindPort(1081).closeCalls, 1);
      expect(
        runtime.statusFor('socks'),
        const PortForwardRuntimeStatus.stopped(),
      );
    });

    test('local connection failures update the rule status', () async {
      ServerSocket? server;
      final client = FakeDartSshPortForwardClient(failLocalConnections: true);
      final runtime = DartSshPortForwardRuntime(
        client,
        bindServerSocket: (host, port) async {
          server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
          return server!;
        },
      );
      addTearDown(() async => server?.close());

      await runtime.apply([portForwardRule('local')]);
      final socket = await Socket.connect(
        InternetAddress.loopbackIPv4,
        server!.port,
      );
      addTearDown(socket.destroy);

      await _pumpUntil(() => runtime.statusFor('local').isFailed);

      expect(runtime.statusFor('local').message, contains('local failed'));
    });

    test('remote destination failures update the rule status', () async {
      final client = FakeDartSshPortForwardClient();
      final runtime = DartSshPortForwardRuntime(
        client,
        connectSocket: (host, port) async =>
            throw const SocketException('destination failed'),
      );

      await runtime.apply([
        portForwardRule('remote', mode: PortForwardMode.remote, bindPort: 9000),
      ]);
      client.remoteForwards.single.addConnection(FakePortForwardChannel());

      await _pumpUntil(() => runtime.statusFor('remote').isFailed);

      expect(runtime.statusFor('remote').message, 'destination failed');
    });

    test('local completed pipes are untracked before rule stop', () async {
      ServerSocket? server;
      final channel = FakePortForwardChannel();
      final localCompleter = Completer<PortForwardChannel>()..complete(channel);
      final client = FakeDartSshPortForwardClient(
        localConnectionCompleter: localCompleter,
      );
      final runtime = DartSshPortForwardRuntime(
        client,
        bindServerSocket: (host, port) async {
          server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
          return server!;
        },
      );
      addTearDown(() async => server?.close());

      await runtime.apply([portForwardRule('local')]);
      final socket = await Socket.connect(
        InternetAddress.loopbackIPv4,
        server!.port,
      );
      addTearDown(socket.destroy);
      await _pumpUntil(() => client.localForwardCalls == 1);

      await socket.close();
      await _pumpUntil(() => channel.closeCalls == 1);
      await runtime.stopAll();

      expect(channel.closeCalls, 1);
      expect(
        runtime.statusFor('local'),
        const PortForwardRuntimeStatus.stopped(),
      );
    });

    test('remote completed pipes are untracked before rule stop', () async {
      ServerSocket? server;
      final acceptedSockets = <Socket>[];
      final client = FakeDartSshPortForwardClient();
      final runtime = DartSshPortForwardRuntime(
        client,
        connectSocket: (host, port) async {
          final socket = await Socket.connect(
            InternetAddress.loopbackIPv4,
            server!.port,
          );
          addTearDown(socket.destroy);
          return socket;
        },
      );
      server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final acceptSubscription = server.listen(acceptedSockets.add);
      addTearDown(() async {
        await acceptSubscription.cancel();
        for (final socket in acceptedSockets) {
          socket.destroy();
        }
        await server?.close();
      });
      final channel = FakePortForwardChannel();

      await runtime.apply([
        portForwardRule('remote', mode: PortForwardMode.remote, bindPort: 9000),
      ]);
      client.remoteForwards.single.addConnection(channel);
      await _pumpUntil(() => acceptedSockets.isNotEmpty);

      channel.completeStream();
      await Future<void>.delayed(Duration.zero);
      await runtime.stopAll();

      expect(channel.closeCalls, 0);
      expect(
        runtime.statusFor('remote'),
        const PortForwardRuntimeStatus.stopped(),
      );
    });

    test(
      'local setup completing after stop destroys the new channel',
      () async {
        ServerSocket? server;
        final channel = FakePortForwardChannel();
        final localCompleter = Completer<PortForwardChannel>();
        final client = FakeDartSshPortForwardClient(
          localConnectionCompleter: localCompleter,
        );
        final runtime = DartSshPortForwardRuntime(
          client,
          bindServerSocket: (host, port) async {
            server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
            return server!;
          },
        );
        addTearDown(() async => server?.close());

        await runtime.apply([portForwardRule('local')]);
        final socket = await Socket.connect(
          InternetAddress.loopbackIPv4,
          server!.port,
        );
        addTearDown(socket.destroy);
        await _pumpUntil(() => client.localForwardCalls == 1);

        await runtime.stopAll();
        localCompleter.complete(channel);
        await Future<void>.delayed(Duration.zero);

        expect(channel.destroyCalls, 1);
        expect(
          runtime.statusFor('local'),
          const PortForwardRuntimeStatus.stopped(),
        );
      },
    );

    test(
      'remote cancellation failure leaves a visible failed status',
      () async {
        final client = FakeDartSshPortForwardClient(cancelRemoteResult: false);
        final runtime = DartSshPortForwardRuntime(client);

        await runtime.apply([
          portForwardRule(
            'remote',
            mode: PortForwardMode.remote,
            bindPort: 9000,
          ),
        ]);
        await runtime.stopAll();

        expect(
          runtime.statusFor('remote').state,
          PortForwardRuntimeState.failed,
        );
        expect(runtime.statusFor('remote').message, contains('cancellation'));
      },
    );

    test(
      'stopAll attempts cleanup for remaining rules after a failure',
      () async {
        final client = FakeDartSshPortForwardClient(cancelRemoteResult: false);
        final runtime = DartSshPortForwardRuntime(client);

        await runtime.apply([
          portForwardRule(
            'remote',
            mode: PortForwardMode.remote,
            bindPort: 9000,
          ),
          portForwardRule(
            'socks',
            mode: PortForwardMode.dynamic,
            bindPort: 1081,
          ),
        ]);
        final dynamic = client.dynamicForBindPort(1081);

        await runtime.stopAll();

        expect(client.remoteCancelCalls, 1);
        expect(dynamic.closeCalls, 1);
        expect(
          runtime.statusFor('remote').state,
          PortForwardRuntimeState.failed,
        );
        expect(
          runtime.statusFor('socks'),
          const PortForwardRuntimeStatus.stopped(),
        );
      },
    );
  });
}

Future<void> _pumpUntil(bool Function() condition) async {
  for (var attempt = 0; attempt < 20; attempt += 1) {
    if (condition()) {
      return;
    }
    await Future<void>.delayed(Duration.zero);
  }
  fail('Condition was not met');
}

class FakeDartSshPortForwardClient implements DartSshPortForwardClient {
  FakeDartSshPortForwardClient({
    this.rejectRemote = false,
    this.failLocalConnections = false,
    this.cancelRemoteResult = true,
    this.localConnectionCompleter,
  });

  final bool rejectRemote;
  final bool failLocalConnections;
  final bool cancelRemoteResult;
  final Completer<PortForwardChannel>? localConnectionCompleter;
  final List<int> dynamicBindPorts = <int>[];
  final List<FakeDynamicPortForwardHandle> dynamicForwards =
      <FakeDynamicPortForwardHandle>[];
  final List<FakeRemotePortForwardHandle> remoteForwards =
      <FakeRemotePortForwardHandle>[];
  int localForwardCalls = 0;
  int remoteCancelCalls = 0;

  FakeDynamicPortForwardHandle dynamicForBindPort(int bindPort) {
    return dynamicForwards.lastWhere((forward) => forward.bindPort == bindPort);
  }

  @override
  Future<PortForwardChannel> forwardLocal(
    String remoteHost,
    int remotePort, {
    required String localHost,
    required int localPort,
  }) async {
    localForwardCalls += 1;
    if (failLocalConnections) {
      throw Exception('local failed');
    }
    final completer = localConnectionCompleter;
    if (completer != null) {
      return completer.future;
    }
    return FakePortForwardChannel();
  }

  @override
  Future<RemotePortForwardHandle?> forwardRemote({
    required String host,
    required int port,
  }) async {
    if (rejectRemote) {
      return null;
    }
    final forward = FakeRemotePortForwardHandle();
    remoteForwards.add(forward);
    return forward;
  }

  @override
  Future<bool> cancelForwardRemote(RemotePortForwardHandle forward) async {
    remoteCancelCalls += 1;
    return cancelRemoteResult;
  }

  @override
  Future<DynamicPortForwardHandle> forwardDynamic({
    required String bindHost,
    required int bindPort,
  }) async {
    dynamicBindPorts.add(bindPort);
    final forward = FakeDynamicPortForwardHandle(bindPort);
    dynamicForwards.add(forward);
    return forward;
  }
}

class FakePortForwardChannel implements PortForwardChannel {
  final StreamController<List<int>> _streamController =
      StreamController<List<int>>();
  final StreamController<List<int>> _sinkController =
      StreamController<List<int>>();
  int closeCalls = 0;
  int destroyCalls = 0;

  @override
  Stream<List<int>> get stream => _streamController.stream;

  @override
  StreamSink<List<int>> get sink => _sinkController.sink;

  @override
  Future<void> close() async {
    closeCalls += 1;
    await _streamController.close();
    await _sinkController.close();
  }

  void completeStream() {
    unawaited(_streamController.close());
  }

  @override
  void destroy() {
    destroyCalls += 1;
    unawaited(_streamController.close());
    unawaited(_sinkController.close());
  }
}

class FakeRemotePortForwardHandle implements RemotePortForwardHandle {
  final StreamController<PortForwardChannel> _connectionsController =
      StreamController<PortForwardChannel>();

  @override
  Stream<PortForwardChannel> get connections => _connectionsController.stream;

  void addConnection(PortForwardChannel channel) {
    _connectionsController.add(channel);
  }
}

class FakeDynamicPortForwardHandle implements DynamicPortForwardHandle {
  FakeDynamicPortForwardHandle(this.bindPort);

  final int bindPort;
  int closeCalls = 0;

  @override
  Future<void> close() async {
    closeCalls += 1;
  }
}
