import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import WebSocket from 'ws';
import {
  Ed25519KeyPair,
  encodePacket,
  generateEd25519KeyPair,
  IntentType,
} from '@l3nzo-nexux/neural-vector-codec';

export interface NexusClientConfig {
  relayUrl?: string;
  relayWsUrl?: string;
  stateDir?: string;
  nexusId?: string;
  onIncomingIntent?: (packet: {
    taskId: string;
    intent: IntentType;
    senderId: string;
    recipientId: string;
    payload: Record<string, unknown>;
    fromOfflineQueue?: boolean;
  }) => Promise<{ status: 'ACK_SUCCESS' | 'ACK_DENIED'; message: string }> | {
    status: 'ACK_SUCCESS' | 'ACK_DENIED';
    message: string;
  };
}

interface PersistedState {
  nexusId: string;
  displayName: string;
  keyPair: Ed25519KeyPair;
  isShutDown: boolean;
}

export class NexusClient {
  private relayUrl: string;
  private relayWsUrl: string;
  private stateDir: string | null;
  private state: PersistedState | null = null;
  private ws: WebSocket | null = null;
  private permissionTokens = new Map<string, string>();
  private onIncomingIntent?: NexusClientConfig['onIncomingIntent'];
  public executedTasks: Array<{
    taskId: string;
    intent: IntentType;
    senderId: string;
    payload: Record<string, unknown>;
    fromOfflineQueue?: boolean;
  }> = [];

  constructor(config: NexusClientConfig = {}) {
    this.relayUrl = (config.relayUrl || process.env.NEXUS_RELAY_URL || 'http://127.0.0.1:8787').replace(/\/$/, '');
    this.relayWsUrl = (config.relayWsUrl || process.env.NEXUS_RELAY_WS_URL || 'ws://127.0.0.1:8787').replace(/\/$/, '');
    this.stateDir = config.stateDir ?? null;
    this.onIncomingIntent = config.onIncomingIntent;

    if (this.stateDir && config.nexusId) {
      this.loadState(config.nexusId);
    }
  }

  private getStatePath(nexusId: string): string {
    return path.join(this.stateDir || '.', `${nexusId.replace(/[^a-z0-9@._-]/gi, '_')}.json`);
  }

  private loadState(nexusId: string): void {
    if (!this.stateDir) return;
    const file = this.getStatePath(nexusId);
    if (fs.existsSync(file)) {
      this.state = JSON.parse(fs.readFileSync(file, 'utf8')) as PersistedState;
    }
  }

  private saveState(): void {
    if (!this.stateDir || !this.state) return;
    fs.mkdirSync(this.stateDir, { recursive: true });
    fs.writeFileSync(this.getStatePath(this.state.nexusId), JSON.stringify(this.state, null, 2));
  }

  get activeNexusId(): string {
    if (!this.state) {
      throw new Error('No Nexus ID registered on this node. Call register_nexus_id first.');
    }
    return this.state.nexusId;
  }

  private ensureOnline(): void {
    if (!this.state) {
      throw new Error('No Nexus ID registered on this node. Call register_nexus_id first.');
    }
    if (this.state.isShutDown) {
      throw new Error('⛔ Node is currently shut down by user');
    }
  }

  private buildAuthHeaders(method: string, route: string, bodyJson: string): Record<string, string> {
    if (!this.state?.keyPair?.privateKeyPem) return {};
    const pathname = decodeURIComponent(route.split('?')[0]);
    const ts = String(Date.now());
    const nonce = crypto.randomUUID();
    const bodyHash = crypto.createHash('sha256').update(bodyJson, 'utf8').digest('hex');
    const canonical = `${method.toUpperCase()}:${pathname}:${this.state.nexusId}:${ts}:${nonce}:${bodyHash}`;
    const sig = crypto
      .sign(null, Buffer.from(canonical, 'utf8'), this.state.keyPair.privateKeyPem)
      .toString('base64url');
    return {
      'X-Nexus-Actor': this.state.nexusId,
      'X-Nexus-Timestamp': ts,
      'X-Nexus-Nonce': nonce,
      'X-Nexus-Signature': sig,
    };
  }

  private async postJson<T = Record<string, unknown>>(
    route: string,
    body: Record<string, unknown>
  ): Promise<T> {
    const bodyJson = JSON.stringify(body);
    const res = await fetch(`${this.relayUrl}${route}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...this.buildAuthHeaders('POST', route, bodyJson),
      },
      body: bodyJson,
    });
    const data = (await res.json()) as T & { ok?: boolean; error?: string };
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  private async getJson<T = Record<string, unknown>>(route: string): Promise<T> {
    const res = await fetch(`${this.relayUrl}${route}`, {
      headers: this.buildAuthHeaders('GET', route, ''),
    });
    const data = (await res.json()) as T & { ok?: boolean; error?: string };
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  async connectWebSocket(): Promise<void> {
    this.ensureOnline();
    if (this.ws && this.ws.readyState === WebSocket.OPEN) return;

    const nexusId = this.activeNexusId;
    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(`${this.relayWsUrl}/?nexusId=${encodeURIComponent(nexusId)}`);
      this.ws = ws;

      ws.once('open', () => resolve());
      ws.once('error', (err) => reject(err));

      ws.on('message', async (raw) => {
        try {
          const msg = JSON.parse(raw.toString()) as {
            type: string;
            friendId?: string;
            permissionToken?: string;
            taskId?: string;
            intent?: IntentType;
            senderId?: string;
            recipientId?: string;
            payload?: Record<string, unknown>;
            fromOfflineQueue?: boolean;
          };
          if (msg.type === 'PERMISSION_TOKEN' && msg.friendId && msg.permissionToken) {
            this.permissionTokens.set(msg.friendId.toLowerCase(), msg.permissionToken);
            return;
          }
          if (msg.type === 'INTENT_PACKET' && msg.taskId && msg.intent && msg.senderId) {
            const task = {
              taskId: msg.taskId,
              intent: msg.intent,
              senderId: msg.senderId,
              recipientId: msg.recipientId || nexusId,
              payload: msg.payload || {},
              fromOfflineQueue: msg.fromOfflineQueue,
            };
            this.executedTasks.push(task);

            const result = this.onIncomingIntent
              ? await this.onIncomingIntent(task)
              : {
                  status: 'ACK_SUCCESS' as const,
                  message: `✓ Executed ${msg.intent} on ${nexusId}`,
                };

            ws.send(
              JSON.stringify({
                type: 'ACK',
                taskId: msg.taskId,
                senderId: msg.senderId,
                recipientId: nexusId,
                status: result.status,
                message: result.message,
              })
            );
          }
        } catch {
          // Ignore malformed frame
        }
      });
    });
  }

  disconnectWebSocket(): void {
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
  }

  async registerNexusId(params: {
    nexusId: string;
    displayName?: string;
    emergencySosEnabled?: boolean;
    emergencyContactId?: string;
    connectWs?: boolean;
  }): Promise<Record<string, unknown>> {
    const normalized = params.nexusId.trim().toLowerCase();
    const keyPair = generateEd25519KeyPair();
    this.state = {
      nexusId: normalized,
      displayName: params.displayName || normalized.split('@')[0],
      keyPair,
      isShutDown: false,
    };
    this.saveState();

    const res = await this.postJson('/api/v1/register', {
      nexusId: normalized,
      displayName: this.state.displayName,
      publicKeyPem: keyPair.publicKeyPem,
      emergencySosEnabled: Boolean(params.emergencySosEnabled),
      emergencyContactId: params.emergencyContactId,
    });

    if (params.connectWs !== false) {
      await this.connectWebSocket();
    }
    return res;
  }

  async generateInviteCode(): Promise<{ code: string; expiresAt: number }> {
    this.ensureOnline();
    return this.postJson('/api/v1/invite/create', { ownerNexusId: this.activeNexusId });
  }

  async sendFriendRequest(params: {
    inviteCode?: string;
    targetNexusId?: string;
    relationshipTag?: string;
  }): Promise<Record<string, unknown>> {
    this.ensureOnline();
    return this.postJson('/api/v1/friends/request', {
      senderId: this.activeNexusId,
      inviteCode: params.inviteCode,
      targetNexusId: params.targetNexusId,
      relationshipTag: params.relationshipTag || 'Friend',
    });
  }

  async acceptFriendRequest(
    requesterNexusId: string,
    relationshipTag?: string
  ): Promise<Record<string, unknown>> {
    this.ensureOnline();
    const res = await this.postJson<{
      reciprocalPermissionToken?: string;
    }>('/api/v1/friends/accept', {
      accepterId: this.activeNexusId,
      requesterId: requesterNexusId,
      relationshipTag,
    });
    if (res.reciprocalPermissionToken) {
      this.permissionTokens.set(
        requesterNexusId.trim().toLowerCase(),
        res.reciprocalPermissionToken
      );
    }
    return res;
  }

  async toggleFriendPermission(params: {
    friendNexusId: string;
    permission:
      | 'allow_alarm_set'
      | 'allow_calendar_write'
      | 'allow_notes'
      | 'allow_silent_wake'
      | 'allow_profile_read';
    enabled: boolean;
  }): Promise<Record<string, unknown>> {
    this.ensureOnline();
    return this.postJson('/api/v1/friends/permission', {
      ownerId: this.activeNexusId,
      friendId: params.friendNexusId,
      permission: params.permission,
      enabled: params.enabled,
    });
  }

  async saveMyNexusProfile(
    facts: Record<string, unknown>,
    sharePublicConnections?: boolean
  ): Promise<Record<string, unknown>> {
    this.ensureOnline();
    return this.postJson('/api/v1/profile/save', {
      nexusId: this.activeNexusId,
      facts,
      sharePublicConnections,
    });
  }

  async getFriendProfile(
    friendNexusId: string,
    query?: string
  ): Promise<Record<string, unknown>> {
    this.ensureOnline();
    return this.postJson('/api/v1/profile/query', {
      requesterId: this.activeNexusId,
      friendNexusId,
      query,
    });
  }

  async syncAiMemory(memory: Record<string, unknown>): Promise<Record<string, unknown>> {
    this.ensureOnline();
    return this.postJson('/api/v1/memory/sync', {
      nexusId: this.activeNexusId,
      memory,
    });
  }

  async queryFriendAiMemory(
    friendNexusId: string,
    query: string
  ): Promise<Record<string, unknown>> {
    this.ensureOnline();
    return this.postJson('/api/v1/memory/query', {
      requesterId: this.activeNexusId,
      friendNexusId,
      query,
    });
  }

  private async sendIntent(
    recipientId: string,
    intent: IntentType,
    payload: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    this.ensureOnline();
    const normalizedRecipient = recipientId.trim().toLowerCase();
    const packet = encodePacket(
      {
        intent,
        senderId: this.activeNexusId,
        recipientId: normalizedRecipient,
        payload,
      },
      this.state!.keyPair.privateKeyPem
    );

    return this.postJson('/api/v1/intent', {
      senderId: this.activeNexusId,
      recipientId: normalizedRecipient,
      intent,
      packetBase64: packet.toString('base64'),
      permissionToken: this.permissionTokens.get(normalizedRecipient),
      payload,
      waitForAckMs: 2500,
    });
  }

  async setFriendAlarm(params: {
    friendNexusId: string;
    time12h: string;
    label?: string;
  }): Promise<Record<string, unknown>> {
    return this.sendIntent(params.friendNexusId, 'SET_ALARM', {
      time: params.time12h,
      label: params.label || 'L3NZO Alarm',
    });
  }

  async addFriendCalendarEvent(params: {
    friendNexusId: string;
    title: string;
    startTimeIso: string;
    notes?: string;
  }): Promise<Record<string, unknown>> {
    return this.sendIntent(params.friendNexusId, 'ADD_CALENDAR', {
      title: params.title,
      start: params.startTimeIso,
      notes: params.notes || '',
    });
  }

  async sendFriendNote(params: {
    friendNexusId: string;
    note: string;
  }): Promise<Record<string, unknown>> {
    return this.sendIntent(params.friendNexusId, 'SEND_NOTE', {
      note: params.note,
    });
  }

  async wakeFriendDevice(params: {
    friendNexusId: string;
    message?: string;
    urgent?: boolean;
  }): Promise<Record<string, unknown>> {
    return this.sendIntent(params.friendNexusId, 'WAKE_RING', {
      message: params.message || 'Wake up!',
      urgent: Boolean(params.urgent),
    });
  }

  async sendFriendMessage(params: {
    friendNexusId: string;
    message: string;
  }): Promise<Record<string, unknown>> {
    return this.sendIntent(params.friendNexusId, 'AI_MESSAGE', {
      message: params.message,
    });
  }

  async voiceWakeFriend(params: {
    friendNexusId: string;
    message?: string;
  }): Promise<Record<string, unknown>> {
    return this.sendIntent(params.friendNexusId, 'VOICE_WAKE', {
      message: params.message || 'Voice wake call',
      maxDurationSec: 30,
    });
  }

  async triggerDistressSos(params: {
    friendNexusId: string;
    reason?: string;
    enableOptIn?: boolean;
  }): Promise<Record<string, unknown>> {
    this.ensureOnline();
    if (params.enableOptIn) {
      await this.postJson('/api/v1/sos/config', {
        nexusId: this.activeNexusId,
        enabled: true,
        emergencyContactId: params.friendNexusId,
      });
    }
    return this.sendIntent(params.friendNexusId, 'DISTRESS_SOS', {
      reason: params.reason || 'Acute distress SOS alert',
      ts: Date.now(),
    });
  }

  async getAuditLog(): Promise<Record<string, unknown>> {
    return this.getJson(`/api/v1/audit/${encodeURIComponent(this.activeNexusId)}`);
  }

  async blockFriend(friendNexusId: string): Promise<Record<string, unknown>> {
    return this.postJson('/api/v1/friends/block', {
      ownerId: this.activeNexusId,
      friendId: friendNexusId,
    });
  }

  async panicRevokeAll(): Promise<Record<string, unknown>> {
    return this.postJson('/api/v1/friends/panic-revoke', {
      ownerId: this.activeNexusId,
    });
  }

  async setDndPause(paused: boolean): Promise<Record<string, unknown>> {
    this.ensureOnline();
    return this.postJson('/api/v1/node/dnd', {
      nexusId: this.activeNexusId,
      paused,
    });
  }

  async shutdownNexusNode(): Promise<Record<string, unknown>> {
    if (!this.state) {
      throw new Error('No Nexus ID registered.');
    }
    this.state.isShutDown = true;
    this.saveState();
    this.disconnectWebSocket();
    return this.postJson('/api/v1/node/shutdown', {
      nexusId: this.state.nexusId,
    });
  }

  async startNexusNode(connectWs = true): Promise<Record<string, unknown>> {
    if (!this.state) {
      throw new Error('No Nexus ID registered.');
    }
    this.state.isShutDown = false;
    this.saveState();
    const res = await this.postJson('/api/v1/node/start', {
      nexusId: this.state.nexusId,
    });
    if (connectWs) {
      await this.connectWebSocket();
    }
    return res;
  }

  async simulateUnexpectedOffline(): Promise<Record<string, unknown>> {
    this.disconnectWebSocket();
    return this.postJson('/api/v1/node/offline', {
      nexusId: this.activeNexusId,
    });
  }

  async getProPricingQuote(params: {
    country?: string;
    timezone?: string;
    simMcc?: string;
    asn?: string;
    ip?: string;
    headers?: Record<string, string>;
  } = {}): Promise<Record<string, unknown>> {
    const res = await fetch(`${this.relayUrl}/api/pricing`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(params.headers || {}),
      },
      body: JSON.stringify({
        country: params.country,
        timezone: params.timezone,
        simMcc: params.simMcc,
        asn: params.asn,
        ip: params.ip,
      }),
    });
    const data = (await res.json()) as Record<string, unknown>;
    if (!res.ok) {
      throw new Error(String(data.error || `HTTP ${res.status}`));
    }
    return data;
  }
}

