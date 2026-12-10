import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:web_socket_channel/web_socket_channel.dart';

void main() {
  runApp(const L3nzoNexusBridgeApp());
}

class L3nzoNexusBridgeApp extends StatelessWidget {
  const L3nzoNexusBridgeApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'L3NZO-NEXUS Bridge',
      debugShowCheckedModeBanner: false,
      theme: ThemeData.dark().copyWith(
        scaffoldBackgroundColor: const Color(0xFF0E1117),
        colorScheme: const ColorScheme.dark(
          primary: Color(0xFF00F5D4),
          secondary: Color(0xFF00BBF9),
        ),
      ),
      home: const NexusHomeScreen(),
    );
  }
}

class NexusHomeScreen extends StatefulWidget {
  const NexusHomeScreen({super.key});

  @override
  State<NexusHomeScreen> createState() => _NexusHomeScreenState();
}

class _NexusHomeScreenState extends State<NexusHomeScreen> {
  static const MethodChannel _platform = MethodChannel('com.l3nzo.nexus/bridge');

  final TextEditingController _nexusIdCtrl = TextEditingController();
  final TextEditingController _relayUrlCtrl = TextEditingController(
    text: 'https://l3nzo-nexus-relay.vasanthvarman07.workers.dev',
  );
  WebSocketChannel? _channel;

  bool _isShutDown = false;
  bool _isConnected = false;
  final List<String> _auditEntries = <String>[];

  Future<void> _toggleShutdown(bool shutDown) async {
    final nexusId = _nexusIdCtrl.text.trim();
    final relayUrl = _relayUrlCtrl.text.trim();
    setState(() => _isShutDown = shutDown);

    if (shutDown) {
      _channel?.sink.close();
      _channel = null;
      _isConnected = false;
      await _platform.invokeMethod('stopBridgeService');
      await http.post(
        Uri.parse('$relayUrl/api/v1/node/shutdown'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({'nexusId': nexusId}),
      );
      _log('⛔ Full Shutdown enabled — all listeners stopped, SMS fallback disabled.');
    } else {
      await _platform.invokeMethod('startBridgeService', {'nexusId': nexusId});
      await http.post(
        Uri.parse('$relayUrl/api/v1/node/start'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({'nexusId': nexusId}),
      );
      _connectWebSocket();
      _log('✓ Node resumed — WebSocket & FCM wake listener active.');
    }
  }

  void _connectWebSocket() {
    if (_isShutDown) return;
    final nexusId = _nexusIdCtrl.text.trim();
    if (nexusId.isEmpty) return;
    final wsBase = _relayUrlCtrl.text.trim().replaceFirst('http', 'ws');
    _channel = WebSocketChannel.connect(Uri.parse('$wsBase/?nexusId=${Uri.encodeQueryComponent(nexusId)}'));
    setState(() => _isConnected = true);

    _channel!.stream.listen((raw) async {
      if (_isShutDown) return;
      final msg = jsonDecode(raw as String) as Map<String, dynamic>;
      if (msg['type'] == 'INTENT_PACKET') {
        final taskId = msg['taskId'] as String;
        final intent = msg['intent'] as String;
        final senderId = msg['senderId'] as String;
        final senderDisplayName = (msg['senderDisplayName'] as String?) ?? senderId.split('@').first;
        final payload = (msg['payload'] as Map<String, dynamic>?) ?? <String, dynamic>{};

        final ok = await _executeNativeIntent(intent, payload, senderDisplayName);
        _channel?.sink.add(jsonEncode({
          'type': 'ACK',
          'taskId': taskId,
          'senderId': senderId,
          'recipientId': nexusId,
          'status': ok ? 'ACK_SUCCESS' : 'ACK_DENIED',
          'message': ok ? '✓ Executed $intent on Android' : 'Denied on device',
        }));
        _log('${ok ? '✓' : '⛔'} $intent from $senderId');
      }
    }, onDone: () {
      if (mounted) setState(() => _isConnected = false);
    });
  }

  String _withSenderTag(String text, String senderName) {
    final clean = senderName.trim().split(RegExp(r'\s+')).first;
    final tag = '~$clean';
    final trimmed = text.trimRight();
    return trimmed.endsWith(tag) ? trimmed : (trimmed.isEmpty ? tag : '$trimmed $tag');
  }

  Future<bool> _executeNativeIntent(
    String intent,
    Map<String, dynamic> payload,
    String senderName,
  ) async {
    final clean = senderName.trim().split(RegExp(r'\s+')).first;
    try {
      switch (intent) {
        case 'SET_ALARM':
          await _platform.invokeMethod('setAlarmClock', {
            'time12h': payload['time'] ?? '6:00 AM',
            'label': _withSenderTag((payload['label'] as String?) ?? '6:00 AM Wake Up', clean),
          });
          return true;
        case 'ADD_CALENDAR':
          await _platform.invokeMethod('insertCalendarEvent', {
            'title': _withSenderTag((payload['title'] as String?) ?? 'Team Sync', clean),
            'start': payload['start'] ?? '',
            'notes': payload['notes'] ?? 'Added by ~$clean',
          });
          return true;
        case 'WAKE_RING':
        case 'VOICE_WAKE':
        case 'DISTRESS_SOS':
          final callerName = (payload['callerName'] as String?) ?? '~$clean (L3NZO-NEXUS)';
          final ttsAnnouncement = (payload['ttsAnnouncement'] as String?) ?? 'Urgent wake call from ~$clean';
          await _platform.invokeMethod('triggerWakeRingAndTts', {
            'callerName': callerName,
            'ttsAnnouncement': ttsAnnouncement,
            'message': _withSenderTag((payload['message'] as String?) ?? 'Urgent wake call', clean),
            'urgent': intent == 'DISTRESS_SOS' || (payload['urgent'] == true),
          });
          return true;
        case 'SEND_NOTE':
        case 'AI_MESSAGE':
          await _platform.invokeMethod('showNexusNote', {
            'senderName': '~$clean',
            'note': _withSenderTag((payload['note'] ?? payload['message'] ?? '') as String, clean),
          });
          return true;
        default:
          return true;
      }
    } catch (_) {
      return false;
    }
  }

  void _log(String line) {
    setState(() {
      _auditEntries.insert(0, '${DateTime.now().toIso8601String().substring(11, 19)}  $line');
      if (_auditEntries.length > 200) {
        _auditEntries.removeLast();
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('L3NZO-NEXUS Android Bridge'),
        backgroundColor: const Color(0xFF0E1117),
      ),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              controller: _nexusIdCtrl,
              decoration: const InputDecoration(
                labelText: 'Nexus ID',
                hintText: 'user@l3nzo.nexus',
              ),
            ),
            const SizedBox(height: 8),
            TextField(
              controller: _relayUrlCtrl,
              decoration: const InputDecoration(labelText: 'Relay Server URL'),
            ),
            const SizedBox(height: 16),
            SwitchListTile(
              title: Text(
                _isShutDown ? '⛔ Full Shutdown ACTIVE' : (_isConnected ? '🟢 Node ONLINE' : '🟡 Node Standby'),
                style: const TextStyle(fontWeight: FontWeight.bold),
              ),
              subtitle: const Text('1-Tap Full Shutdown stops all listeners and blocks incoming tasks'),
              value: !_isShutDown,
              activeColor: const Color(0xFF00F5D4),
              onChanged: (online) => _toggleShutdown(!online),
            ),
            const Divider(),
            const Text('Local Audit Log ("Who did what & when")', style: TextStyle(color: Color(0xFF00F5D4))),
            const SizedBox(height: 8),
            Expanded(
              child: ListView.builder(
                itemCount: _auditEntries.length,
                itemBuilder: (_, idx) => Text(_auditEntries[idx], style: const TextStyle(fontSize: 12)),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

