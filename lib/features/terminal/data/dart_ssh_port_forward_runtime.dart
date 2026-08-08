import 'dart:async';
import 'dart:io';

import 'package:conduit/features/hosts/domain/saved_host.dart';
import 'package:conduit/features/terminal/domain/port_forward_runtime.dart';
import 'package:dartssh2/dartssh2.dart';

typedef PortForwardServerSocketBinder =
    Future<ServerSocket> Function(String host, int port);

typedef PortForwardSocketConnector =
    Future<Socket> Function(String host, int port);

abstract interface class DartSshPortForwardClient {
  Future<PortForwardChannel> forwardLocal(
    String remoteHost,
    int remotePort, {
    required String localHost,
    required int localPort,
  });

  Future<RemotePortForwardHandle?> forwardRemote({
    required String host,
    required int port,
  });

  Future<bool> cancelForwardRemote(RemotePortForwardHandle forward);

  Future<DynamicPortForwardHandle> forwardDynamic({
    required String bindHost,
    required int bindPort,
  });
}

abstract interface class PortForwardChannel {
  Stream<List<int>> get stream;

  StreamSink<List<int>> get sink;

  Future<void> close();

  void destroy();
}

abstract interface class RemotePortForwardHandle {
  Stream<PortForwardChannel> get connections;
}

abstract interface class DynamicPortForwardHandle {
  Future<void> close();
}

class DartSshPortForwardClientAdapter implements DartSshPortForwardClient {
  const DartSshPortForwardClientAdapter(this._client);

  final SSHClient _client;

  @override
  Future<PortForwardChannel> forwardLocal(
    String remoteHost,
    int remotePort, {
    required String localHost,
    required int localPort,
  }) async {
    final channel = await _client.forwardLocal(
      remoteHost,
      remotePort,
      localHost: localHost,
      localPort: localPort,
    );
    return _SshForwardChannelAdapter(channel);
  }

  @override
  Future<RemotePortForwardHandle?> forwardRemote({
    required String host,
    required int port,
  }) async {
    final forward = await _client.forwardRemote(host: host, port: port);
    return forward == null ? null : _SshRemoteForwardAdapter(forward);
  }

  @override
  Future<bool> cancelForwardRemote(RemotePortForwardHandle forward) {
    return _client.cancelForwardRemote(
      (forward as _SshRemoteForwardAdapter)._forward,
    );
  }

  @override
  Future<DynamicPortForwardHandle> forwardDynamic({
    required String bindHost,
    required int bindPort,
  }) async {
    final forward = await _client.forwardDynamic(
      bindHost: bindHost,
      bindPort: bindPort,
    );
    return _SshDynamicForwardAdapter(forward);
  }
}

class DartSshPortForwardRuntime implements PortForwardRuntime {
  DartSshPortForwardRuntime(
    this._client, {
    PortForwardServerSocketBinder? bindServerSocket,
    PortForwardSocketConnector? connectSocket,
  }) : _bindServerSocket = bindServerSocket ?? ServerSocket.bind,
       _connectSocket = connectSocket ?? Socket.connect;

  final DartSshPortForwardClient _client;
  final PortForwardServerSocketBinder _bindServerSocket;
  final PortForwardSocketConnector _connectSocket;
  final Map<String, _RunningForward> _runningByRuleId =
      <String, _RunningForward>{};
  final Map<String, PortForwardRuntimeStatus> _statusesByRuleId =
      <String, PortForwardRuntimeStatus>{};

  @override
  Map<String, PortForwardRuntimeStatus> get statusesByRuleId {
    return Map.unmodifiable(_statusesByRuleId);
  }

  @override
  PortForwardRuntimeStatus statusFor(String ruleId) {
    return _statusesByRuleId[ruleId] ??
        const PortForwardRuntimeStatus.stopped();
  }

  @override
  Future<void> apply(List<PortForwardRule> rules) async {
    final nextRuleIds = rules.map((rule) => rule.id).toSet();
    for (final existingId in _runningByRuleId.keys.toList()) {
      if (!nextRuleIds.contains(existingId)) {
        await _stopRule(existingId);
      }
    }
    for (final existingId in _statusesByRuleId.keys.toList()) {
      if (!nextRuleIds.contains(existingId)) {
        _statusesByRuleId[existingId] =
            const PortForwardRuntimeStatus.stopped();
      }
    }

    for (final rule in rules) {
      if (!rule.enabled) {
        await _stopRule(rule.id);
        _statusesByRuleId[rule.id] = const PortForwardRuntimeStatus.stopped();
        continue;
      }

      final running = _runningByRuleId[rule.id];
      if (running != null && _sameRule(running.rule, rule)) {
        _statusesByRuleId[rule.id] = const PortForwardRuntimeStatus.running();
        continue;
      }

      await _stopRule(rule.id);
      await _startRule(rule);
    }
  }

  @override
  Future<void> stopAll() async {
    for (final ruleId in _runningByRuleId.keys.toList()) {
      await _stopRule(ruleId);
    }
    for (final ruleId in _statusesByRuleId.keys.toList()) {
      if (!_statusesByRuleId[ruleId]!.isFailed) {
        _statusesByRuleId[ruleId] = const PortForwardRuntimeStatus.stopped();
      }
    }
  }

  Future<void> _startRule(PortForwardRule rule) async {
    _statusesByRuleId[rule.id] = const PortForwardRuntimeStatus.starting();
    try {
      final running = switch (rule.mode) {
        PortForwardMode.local => await _startLocal(rule),
        PortForwardMode.remote => await _startRemote(rule),
        PortForwardMode.dynamic => await _startDynamic(rule),
      };
      _runningByRuleId[rule.id] = running;
      _statusesByRuleId[rule.id] = const PortForwardRuntimeStatus.running();
    } catch (error) {
      _statusesByRuleId[rule.id] = PortForwardRuntimeStatus.failed(
        _describeError(error),
      );
    }
  }

  Future<_RunningForward> _startLocal(PortForwardRule rule) async {
    final server = await _bindServerSocket(rule.bindHost, rule.bindPort);
    final running = _LocalRunningForward(
      rule,
      server,
      onConnectionFailed: (error) => _markRunningFailure(rule.id, error),
    );
    running.acceptSubscription = server.listen((socket) async {
      if (!running.trackSocket(socket)) {
        socket.destroy();
        return;
      }
      try {
        final channel = await _client.forwardLocal(
          rule.destinationHost,
          rule.destinationPort!,
          localHost: rule.bindHost,
          localPort: rule.bindPort,
        );
        if (!running.trackChannel(channel)) {
          running.untrackSocket(socket);
          socket.destroy();
          channel.destroy();
          return;
        }
        late final List<StreamSubscription<List<int>>> subscriptions;
        var cleanedUp = false;
        void cleanupConnection() {
          if (cleanedUp) {
            return;
          }
          cleanedUp = true;
          running.untrackSocket(socket);
          running.untrackChannel(channel);
          running.untrackSubscriptions(subscriptions);
          for (final subscription in subscriptions) {
            unawaited(subscription.cancel());
          }
        }

        subscriptions = _pipe(socket, channel, onFinished: cleanupConnection);
        if (!running.trackSubscriptions(subscriptions)) {
          cleanupConnection();
          socket.destroy();
          channel.destroy();
        }
      } catch (error) {
        running.untrackSocket(socket);
        socket.destroy();
        running.markConnectionFailed(error);
      }
    });
    return running;
  }

  Future<_RunningForward> _startRemote(PortForwardRule rule) async {
    final forward = await _client.forwardRemote(
      host: rule.bindHost,
      port: rule.bindPort,
    );
    if (forward == null) {
      throw const _PortForwardRejectedException(
        'Server rejected remote forwarding',
      );
    }

    final running = _RemoteRunningForward(
      rule,
      _client,
      forward,
      onConnectionFailed: (error) => _markRunningFailure(rule.id, error),
    );
    running.connectionSubscription = forward.connections.listen((
      channel,
    ) async {
      if (!running.trackChannel(channel)) {
        channel.destroy();
        return;
      }
      try {
        final socket = await _connectSocket(
          rule.destinationHost,
          rule.destinationPort!,
        );
        if (!running.trackSocket(socket)) {
          running.untrackChannel(channel);
          socket.destroy();
          channel.destroy();
          return;
        }
        late final List<StreamSubscription<List<int>>> subscriptions;
        var cleanedUp = false;
        void cleanupConnection() {
          if (cleanedUp) {
            return;
          }
          cleanedUp = true;
          running.untrackSocket(socket);
          running.untrackChannel(channel);
          running.untrackSubscriptions(subscriptions);
          for (final subscription in subscriptions) {
            unawaited(subscription.cancel());
          }
        }

        subscriptions = _pipe(socket, channel, onFinished: cleanupConnection);
        if (!running.trackSubscriptions(subscriptions)) {
          cleanupConnection();
          socket.destroy();
          channel.destroy();
        }
      } catch (error) {
        running.untrackChannel(channel);
        channel.destroy();
        running.markConnectionFailed(error);
      }
    });
    return running;
  }

  Future<_RunningForward> _startDynamic(PortForwardRule rule) async {
    final forward = await _client.forwardDynamic(
      bindHost: rule.bindHost,
      bindPort: rule.bindPort,
    );
    return _DynamicRunningForward(rule, forward);
  }

  Future<void> _stopRule(String ruleId) async {
    final running = _runningByRuleId.remove(ruleId);
    if (running == null) {
      return;
    }

    try {
      await running.stop();
      _statusesByRuleId[ruleId] = const PortForwardRuntimeStatus.stopped();
    } catch (error) {
      _statusesByRuleId[ruleId] = PortForwardRuntimeStatus.failed(
        _describeError(error),
      );
    }
  }

  void _markRunningFailure(String ruleId, Object error) {
    if (_runningByRuleId.containsKey(ruleId)) {
      _statusesByRuleId[ruleId] = PortForwardRuntimeStatus.failed(
        _describeError(error),
      );
    }
  }
}

List<StreamSubscription<List<int>>> _pipe(
  Socket socket,
  PortForwardChannel channel, {
  required void Function() onFinished,
}) {
  final socketToChannel = socket.cast<List<int>>().listen(
    channel.sink.add,
    onDone: () {
      unawaited(channel.close());
      onFinished();
    },
    onError: (_) {
      channel.destroy();
      onFinished();
    },
    cancelOnError: true,
  );
  final channelToSocket = channel.stream.listen(
    socket.add,
    onDone: () {
      unawaited(socket.close());
      onFinished();
    },
    onError: (_) {
      socket.destroy();
      onFinished();
    },
    cancelOnError: true,
  );
  return [socketToChannel, channelToSocket];
}

bool _sameRule(PortForwardRule left, PortForwardRule right) {
  return left.id == right.id &&
      left.name == right.name &&
      left.mode == right.mode &&
      left.enabled == right.enabled &&
      left.bindHost == right.bindHost &&
      left.bindPort == right.bindPort &&
      left.destinationHost == right.destinationHost &&
      left.destinationPort == right.destinationPort;
}

String _describeError(Object error) {
  if (error is _PortForwardRejectedException) {
    return error.message;
  }
  if (error is SocketException && error.message.isNotEmpty) {
    return error.message;
  }
  final message = error.toString();
  return message.startsWith('Exception: ')
      ? message.substring('Exception: '.length)
      : message;
}

abstract class _RunningForward {
  _RunningForward(this.rule);

  final PortForwardRule rule;
  bool _stopped = false;

  bool get isStopped => _stopped;

  void markStopped() {
    _stopped = true;
  }

  Future<void> stop();
}

class _LocalRunningForward extends _RunningForward {
  _LocalRunningForward(
    super.rule,
    this.server, {
    required this._onConnectionFailed,
  });

  final ServerSocket server;
  final void Function(Object error) _onConnectionFailed;
  StreamSubscription<Socket>? acceptSubscription;
  final Set<Socket> _sockets = <Socket>{};
  final Set<PortForwardChannel> _channels = <PortForwardChannel>{};
  final Set<StreamSubscription<List<int>>> _subscriptions =
      <StreamSubscription<List<int>>>{};

  bool trackSocket(Socket socket) {
    if (isStopped) {
      return false;
    }
    _sockets.add(socket);
    return true;
  }

  void untrackSocket(Socket socket) => _sockets.remove(socket);

  bool trackChannel(PortForwardChannel channel) {
    if (isStopped) {
      return false;
    }
    _channels.add(channel);
    return true;
  }

  void untrackChannel(PortForwardChannel channel) => _channels.remove(channel);

  void untrackSubscriptions(List<StreamSubscription<List<int>>> subscriptions) {
    for (final subscription in subscriptions) {
      _subscriptions.remove(subscription);
    }
  }

  bool trackSubscriptions(List<StreamSubscription<List<int>>> subscriptions) {
    if (isStopped) {
      return false;
    }
    _subscriptions.addAll(subscriptions);
    return true;
  }

  void markConnectionFailed(Object error) {
    if (!isStopped) {
      _onConnectionFailed(error);
    }
  }

  @override
  Future<void> stop() async {
    markStopped();
    final futures = <Future<void>>[];
    final subscription = acceptSubscription;
    if (subscription != null) {
      futures.add(subscription.cancel());
    }
    futures.add(server.close());
    for (final subscription in _subscriptions.toList()) {
      futures.add(subscription.cancel());
    }
    for (final socket in _sockets.toList()) {
      futures.add(socket.close());
    }
    for (final channel in _channels.toList()) {
      futures.add(channel.close());
    }
    await _waitBestEffort(futures);
    _sockets.clear();
    _channels.clear();
    _subscriptions.clear();
  }
}

class _RemoteRunningForward extends _RunningForward {
  _RemoteRunningForward(
    super.rule,
    this.client,
    this.forward, {
    required this._onConnectionFailed,
  });

  final DartSshPortForwardClient client;
  final RemotePortForwardHandle forward;
  final void Function(Object error) _onConnectionFailed;
  StreamSubscription<PortForwardChannel>? connectionSubscription;
  final Set<Socket> _sockets = <Socket>{};
  final Set<PortForwardChannel> _channels = <PortForwardChannel>{};
  final Set<StreamSubscription<List<int>>> _subscriptions =
      <StreamSubscription<List<int>>>{};

  bool trackSocket(Socket socket) {
    if (isStopped) {
      return false;
    }
    _sockets.add(socket);
    return true;
  }

  void untrackSocket(Socket socket) => _sockets.remove(socket);

  bool trackChannel(PortForwardChannel channel) {
    if (isStopped) {
      return false;
    }
    _channels.add(channel);
    return true;
  }

  void untrackChannel(PortForwardChannel channel) => _channels.remove(channel);

  void untrackSubscriptions(List<StreamSubscription<List<int>>> subscriptions) {
    for (final subscription in subscriptions) {
      _subscriptions.remove(subscription);
    }
  }

  bool trackSubscriptions(List<StreamSubscription<List<int>>> subscriptions) {
    if (isStopped) {
      return false;
    }
    _subscriptions.addAll(subscriptions);
    return true;
  }

  void markConnectionFailed(Object error) {
    if (!isStopped) {
      _onConnectionFailed(error);
    }
  }

  @override
  Future<void> stop() async {
    markStopped();
    final futures = <Future<void>>[
      client.cancelForwardRemote(forward).then((cancelled) {
        if (!cancelled) {
          throw const _PortForwardRejectedException(
            'Server did not confirm remote forwarding cancellation',
          );
        }
      }),
    ];
    final subscription = connectionSubscription;
    if (subscription != null) {
      futures.add(subscription.cancel());
    }
    for (final subscription in _subscriptions.toList()) {
      futures.add(subscription.cancel());
    }
    for (final socket in _sockets.toList()) {
      futures.add(socket.close());
    }
    for (final channel in _channels.toList()) {
      futures.add(channel.close());
    }
    await _waitBestEffort(futures);
    _sockets.clear();
    _channels.clear();
    _subscriptions.clear();
  }
}

class _DynamicRunningForward extends _RunningForward {
  _DynamicRunningForward(super.rule, this.forward);

  final DynamicPortForwardHandle forward;

  @override
  Future<void> stop() {
    markStopped();
    return forward.close();
  }
}

Future<void> _waitBestEffort(List<Future<void>> futures) async {
  Object? firstError;
  for (final future in futures) {
    try {
      await future;
    } catch (error) {
      firstError ??= error;
    }
  }
  if (firstError != null) {
    throw firstError;
  }
}

class _SshForwardChannelAdapter implements PortForwardChannel {
  const _SshForwardChannelAdapter(this._channel);

  final SSHForwardChannel _channel;

  @override
  Stream<List<int>> get stream => _channel.stream;

  @override
  StreamSink<List<int>> get sink => _channel.sink;

  @override
  Future<void> close() => _channel.close();

  @override
  void destroy() => _channel.destroy();
}

class _SshRemoteForwardAdapter implements RemotePortForwardHandle {
  const _SshRemoteForwardAdapter(this._forward);

  final SSHRemoteForward _forward;

  @override
  Stream<PortForwardChannel> get connections {
    return _forward.connections.map(_SshForwardChannelAdapter.new);
  }
}

class _SshDynamicForwardAdapter implements DynamicPortForwardHandle {
  const _SshDynamicForwardAdapter(this._forward);

  final SSHDynamicForward _forward;

  @override
  Future<void> close() => _forward.close();
}

class _PortForwardRejectedException implements Exception {
  const _PortForwardRejectedException(this.message);

  final String message;
}
