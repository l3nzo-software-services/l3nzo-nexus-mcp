import http from 'node:http';
import crypto from 'node:crypto';
import { WebSocketServer, WebSocket } from 'ws';
import {
  decodePacket,
  decodeSmsFallbackToken,
  encodeSmsFallbackToken,
  IntentType,
  verifyPacketSignature,
} from '@l3nzo-nexux/neural-vector-codec';
import {
  NexusDatabase,
  PermissionKey,
  PRO_RELATIONSHIP_TAGS,
  QuotaCategory,
  RelationshipTag,
  SubscriptionTier,
} from './db';
import {
  appendSenderAttribution,
  checkRestrictedContent,
  MAX_DISPLAY_NAME_LEN,
  MAX_NEXUS_ID_LEN,
  MAX_TEXT_FIELD_LEN,
  sanitizeMemoryFacts,
  sanitizePlainText,
} from './sanitizer';
import { EdgeRateLimiter, StatelessPermissionJwt } from './edge-auth';
// eslint-disable-next-line @typescript-eslint/no-var-requires
const {
  computeServerOrderAmount,
  evaluatePricingQuote,
  verifyLicenseActivation,
} = require('./pricing');

export interface RelayServerOptions {
  port?: number;
  host?: string;
  dbPath?: string;
  smsSigningSecret?: string;
  adminMasterKey?: string;
  paymentEnabled?: boolean;
  razorpayKeyId?: string;
  razorpayWebhookSecret?: string;
  lemonsqueezyWebhookSecret?: string;
  promoCodes?: Record<string, SubscriptionTier>;
}

class HttpError extends Error {
  constructor(
    public readonly statusCode: number,
    message: string,
    public readonly code?: string
  ) {
    super(message);
  }
}

const RESTRICTED_CORS_ORIGINS = new Set([
  'https://l3nzo-nexus-mcp.web.app',
  'https://l3nzo-nexus-mcp.firebaseapp.com',
  'https://l3nzo.web.app',
]);

function isAllowedRestrictedOrigin(origin: string): boolean {
  if (!origin) return false;
  if (RESTRICTED_CORS_ORIGINS.has(origin)) return true;
  return /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin);
}

const MAX_SEEN_NONCES = 10000;
const REPLAY_WINDOW_MS = 5 * 60 * 1000;

interface PendingAckWaiter {
  resolve: (receipt: {
    status: 'ACK_SUCCESS' | 'ACK_DENIED';
    message: string;
    taskId: string;
  }) => void;
  timer: NodeJS.Timeout;
}

export class NexusRelayServer {
  public readonly db: NexusDatabase;
  public readonly smsSigningSecret: string;
  private httpServer: http.Server;
  private wss: WebSocketServer;
  private connections = new Map<string, WebSocket>();
  private ackWaiters = new Map<string, PendingAckWaiter>();
  private port: number;
  private host: string;
  private adminMasterKey: string;
  private systemPowerState: 'ONLINE' | 'SHUTDOWN' = 'ONLINE';
  private paymentEnabled: boolean;
  private razorpayKeyId: string;
  private razorpayWebhookSecret: string;
  private lemonsqueezyWebhookSecret: string;
  private promoCodes: Map<string, SubscriptionTier>;

  // Near-Zero DB Read/Write Edge Caches
  private permissionJwt = new StatelessPermissionJwt();
  private rateLimiter = new EdgeRateLimiter();
  private userPublicKeyCache = new Map<string, string>();
  private userDisplayNameCache = new Map<string, string>();
  private userTierCache = new Map<string, SubscriptionTier>();
  private userPlanExpiresCache = new Map<string, number | null>();
  private userPowerCache = new Map<string, 'ONLINE' | 'OFFLINE' | 'SHUTDOWN'>();
  private userDndCache = new Map<string, boolean>();
  private revokedPairs = new Set<string>();
  private pairMinIat = new Map<string, number>();
  private seenNonces = new Map<string, number>();
  private rawBodyByReq = new WeakMap<http.IncomingMessage, string>();

  public readonly metrics = {
    dbReadsForRouting: 0,
    dbWritesForRateLimits: 0,
    jwtZeroDbRouted: 0,
  };

  constructor(options: RelayServerOptions = {}) {
    this.port = options.port ?? Number(process.env.NEXUS_RELAY_PORT || 8787);
    this.host = options.host ?? (process.env.NEXUS_RELAY_HOST || '127.0.0.1');
    const dbPath =
      options.dbPath ?? (process.env.NEXUS_DB_PATH || './data/nexus-relay.db');
    this.smsSigningSecret =
      options.smsSigningSecret ??
      process.env.NEXUS_SMS_SIGNING_SECRET ??
      crypto.randomBytes(32).toString('hex');
    this.adminMasterKey =
      options.adminMasterKey ?? process.env.NEXUS_ADMIN_MASTER_KEY ?? '';
    this.razorpayKeyId = options.razorpayKeyId ?? process.env.RAZORPAY_KEY_ID ?? '';
    this.razorpayWebhookSecret =
      options.razorpayWebhookSecret ?? process.env.RAZORPAY_WEBHOOK_SECRET ?? '';
    this.lemonsqueezyWebhookSecret =
      options.lemonsqueezyWebhookSecret ?? process.env.LEMONSQUEEZY_WEBHOOK_SECRET ?? '';
    this.paymentEnabled =
      options.paymentEnabled ??
      (process.env.PAYMENT_ENABLED === 'true' ||
        Boolean(this.razorpayKeyId && this.razorpayWebhookSecret));
    this.promoCodes = new Map<string, SubscriptionTier>(
      Object.entries(options.promoCodes ?? {})
    );

    this.db = new NexusDatabase(dbPath);
    this.httpServer = http.createServer((req, res) => {
      this.handleHttp(req, res).catch((err) => {
        if (err instanceof HttpError) {
          this.sendJson(
            res,
            err.statusCode,
            {
              ok: false,
              error: err.message,
              ...(err.code ? { code: err.code } : {}),
            },
            req
          );
          return;
        }
        // Never leak raw stack traces, SQL schemas, file paths, or env vars to clients
        this.sendJson(
          res,
          500,
          {
            ok: false,
            error: 'Internal server error',
          },
          req
        );
      });
    });

    this.wss = new WebSocketServer({ server: this.httpServer });
    this.wss.on('connection', (ws, req) => this.handleWsConnection(ws, req));
  }

  async start(): Promise<{ port: number; host: string; url: string; wsUrl: string }> {
    return new Promise((resolve) => {
      this.httpServer.listen(this.port, this.host, () => {
        const addr = this.httpServer.address();
        const actualPort = typeof addr === 'object' && addr ? addr.port : this.port;
        this.port = actualPort;
        resolve({
          port: actualPort,
          host: this.host,
          url: `http://${this.host}:${actualPort}`,
          wsUrl: `ws://${this.host}:${actualPort}`,
        });
      });
    });
  }

  async stop(): Promise<void> {
    for (const waiter of this.ackWaiters.values()) {
      clearTimeout(waiter.timer);
    }
    this.ackWaiters.clear();
    for (const ws of this.connections.values()) {
      ws.close();
    }
    this.connections.clear();
    await new Promise<void>((resolve) => this.wss.close(() => resolve()));
    await new Promise<void>((resolve) => this.httpServer.close(() => resolve()));
    this.db.close();
  }

  private handleWsConnection(ws: WebSocket, req: http.IncomingMessage): void {
    if (this.systemPowerState === 'SHUTDOWN') {
      ws.close(4003, '⛔ L3NZO-NEXUS is temporarily offline by administrator');
      return;
    }

    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const nexusId = url.searchParams.get('nexusId');

    if (!nexusId) {
      ws.close(4001, 'Missing nexusId query parameter');
      return;
    }

    const user = this.db.getUser(nexusId);
    if (!user) {
      ws.close(4004, `Unknown Nexus ID: ${nexusId}`);
      return;
    }

    if (user.power_state === 'SHUTDOWN') {
      ws.close(4003, '⛔ Node is currently shut down by user');
      return;
    }

    this.connections.set(nexusId, ws);
    this.db.setPowerState(nexusId, 'ONLINE');
    this.userPowerCache.set(nexusId, 'ONLINE');

    ws.send(
      JSON.stringify({
        type: 'CONNECTED',
        nexusId,
        powerState: 'ONLINE',
      })
    );

    // Flush any queued offline tasks immediately on reconnect
    this.flushOfflineQueue(nexusId, ws);

    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString()) as {
          type: string;
          taskId?: string;
          senderId?: string;
          recipientId?: string;
          status?: 'ACK_SUCCESS' | 'ACK_DENIED';
          message?: string;
        };
        if (msg.type === 'ACK' && msg.taskId && msg.status) {
          this.handleAck({
            taskId: msg.taskId,
            senderId: msg.senderId || '',
            recipientId: msg.recipientId || nexusId,
            status: msg.status,
            message: msg.message || (msg.status === 'ACK_SUCCESS' ? '✓ Executed' : 'Denied'),
          });
        }
      } catch {
        // Ignore malformed WS frames
      }
    });

    ws.on('close', () => {
      if (this.connections.get(nexusId) === ws) {
        this.connections.delete(nexusId);
      }
      const latest = this.db.getUser(nexusId);
      if (latest && latest.power_state !== 'SHUTDOWN') {
        this.db.setPowerState(nexusId, 'OFFLINE');
        this.userPowerCache.set(nexusId, 'OFFLINE');
      }
    });
  }

  private flushOfflineQueue(nexusId: string, ws: WebSocket): void {
    const queued = this.db.getQueuedTasks(nexusId);
    for (const item of queued) {
      let decodedPayload: Record<string, unknown> = {};
      try {
        const buf = Buffer.from(item.packet_base64, 'base64');
        decodedPayload = decodePacket(buf).payload;
      } catch {
        decodedPayload = {};
      }
      ws.send(
        JSON.stringify({
          type: 'INTENT_PACKET',
          taskId: item.task_id,
          intent: item.intent,
          senderId: item.sender_id,
          recipientId: item.recipient_id,
          packetBase64: item.packet_base64,
          payload: decodedPayload,
          fromOfflineQueue: true,
        })
      );
      this.db.updateQueueStatus(item.task_id, 'DELIVERED');
    }
  }

  private handleAck(ack: {
    taskId: string;
    senderId: string;
    recipientId: string;
    status: 'ACK_SUCCESS' | 'ACK_DENIED';
    message: string;
  }): void {
    this.db.saveReceipt(ack);
    this.db.updateQueueStatus(ack.taskId, ack.status);
    this.db.addAuditLog({
      actorId: ack.recipientId,
      targetId: ack.senderId,
      action: ack.status,
      status: ack.status,
      detail: `${ack.taskId}: ${ack.message}`,
    });

    const senderWs = this.connections.get(ack.senderId);
    if (senderWs && senderWs.readyState === WebSocket.OPEN) {
      senderWs.send(
        JSON.stringify({
          type: 'RECEIPT',
          ...ack,
        })
      );
    }

    const waiter = this.ackWaiters.get(ack.taskId);
    if (waiter) {
      clearTimeout(waiter.timer);
      this.ackWaiters.delete(ack.taskId);
      waiter.resolve(ack);
    }
  }

  private async readRawBody(req: http.IncomingMessage): Promise<string> {
    const existing = this.rawBodyByReq.get(req);
    if (existing !== undefined) return existing;
    const MAX_BODY_BYTES = 64 * 1024;
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of req) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > MAX_BODY_BYTES) {
        throw new HttpError(413, '⛔ Payload Too Large: Request body exceeds 64 KB limit', 'PAYLOAD_TOO_LARGE');
      }
      chunks.push(buf);
    }
    const raw = Buffer.concat(chunks).toString('utf8');
    this.rawBodyByReq.set(req, raw);
    return raw;
  }

  private async readBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
    const raw = (await this.readRawBody(req)).trim();
    if (!raw) return {};
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new HttpError(400, 'Request JSON body must be an object');
      }
      return parsed as Record<string, unknown>;
    } catch (err) {
      if (err instanceof HttpError) throw err;
      throw new HttpError(400, 'Malformed JSON payload');
    }
  }

  private timingSafeEqualStrings(a: string, b: string): boolean {
    const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
    const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
    return crypto.timingSafeEqual(hashA, hashB);
  }

  private recordNonceOrThrow(nonce: string, now = Date.now()): void {
    if (!nonce || nonce.length > 128) {
      throw new HttpError(400, '⛔ Invalid or missing request nonce');
    }
    for (const [k, seenAt] of this.seenNonces.entries()) {
      if (now - seenAt > REPLAY_WINDOW_MS) {
        this.seenNonces.delete(k);
      } else {
        break;
      }
    }
    if (this.seenNonces.has(nonce)) {
      throw new HttpError(409, '⛔ Replay rejected: request nonce already used', 'REPLAY_DETECTED');
    }
    while (this.seenNonces.size >= MAX_SEEN_NONCES) {
      const oldest = this.seenNonces.keys().next().value;
      if (!oldest) break;
      this.seenNonces.delete(oldest);
    }
    this.seenNonces.set(nonce, now);
  }

  private requireActorProof(req: http.IncomingMessage, expectedActorId: string): void {
    const actorHeader = String(req.headers['x-nexus-actor'] || '').trim().toLowerCase();
    const tsHeader = String(req.headers['x-nexus-timestamp'] || '').trim();
    const nonceHeader = String(req.headers['x-nexus-nonce'] || '').trim();
    const sigHeader = String(req.headers['x-nexus-signature'] || '').trim();

    if (!actorHeader || !tsHeader || !nonceHeader || !sigHeader) {
      throw new HttpError(
        403,
        '⛔ IDOR protection: signed Ed25519 actor headers required',
        'IDOR_BLOCKED'
      );
    }
    if (actorHeader !== expectedActorId.toLowerCase()) {
      throw new HttpError(
        403,
        '⛔ IDOR blocked: authenticated actor does not match target Nexus ID',
        'IDOR_BLOCKED'
      );
    }
    const ts = Number(tsHeader);
    if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > REPLAY_WINDOW_MS) {
      throw new HttpError(401, '⛔ Replay rejected: stale or invalid request timestamp', 'STALE_REQUEST');
    }
    const user = this.db.getUser(actorHeader);
    if (!user) {
      throw new HttpError(404, `Unknown Nexus ID: ${actorHeader}`);
    }
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = decodeURIComponent(url.pathname);
    const rawBody = this.rawBodyByReq.get(req) ?? '';
    const bodyHash = crypto.createHash('sha256').update(rawBody, 'utf8').digest('hex');
    const canonical = `${(req.method || 'POST').toUpperCase()}:${pathname}:${actorHeader}:${tsHeader}:${nonceHeader}:${bodyHash}`;

    let validSig = false;
    try {
      validSig = crypto.verify(
        null,
        Buffer.from(canonical, 'utf8'),
        user.public_key_pem,
        Buffer.from(sigHeader, 'base64url')
      );
    } catch {
      validSig = false;
    }
    if (!validSig) {
      this.rateLimiter.recordViolation(actorHeader, 'INVALID_ACTOR_SIG');
      throw new HttpError(401, '⛔ Invalid Ed25519 actor signature', 'INVALID_SIGNATURE');
    }
    this.recordNonceOrThrow(`req:${actorHeader}:${nonceHeader}`);
  }

  private assertSafeTextLength(rawValue: unknown, fieldName: string, maxLen = MAX_TEXT_FIELD_LEN): string {
    const raw = String(rawValue ?? '');
    if (raw.length > maxLen) {
      throw new HttpError(
        400,
        `⛔ Input validation: ${fieldName} exceeds maximum length of ${maxLen} characters`,
        'INPUT_TOO_LONG'
      );
    }
    return sanitizePlainText(raw, maxLen);
  }

  private buildCorsAndSecurityHeaders(
    req?: http.IncomingMessage,
    restricted = false
  ): Record<string, string> {
    const origin = String(req?.headers?.origin || '');
    const headers: Record<string, string> = {
      'Content-Type': 'application/json; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
      'Cache-Control': 'no-store',
    };
    if (restricted) {
      if (isAllowedRestrictedOrigin(origin)) {
        headers['Access-Control-Allow-Origin'] = origin;
        headers['Vary'] = 'Origin';
      }
    } else {
      headers['Access-Control-Allow-Origin'] = '*';
    }
    return headers;
  }

  private isRestrictedRoute(pathname: string): boolean {
    return (
      pathname.startsWith('/api/admin/') ||
      pathname.startsWith('/api/payments/') ||
      pathname === '/api/pricing/activate' ||
      pathname === '/api/pricing/redeem-promo'
    );
  }

  private sendJson(
    res: http.ServerResponse,
    statusCode: number,
    data: unknown,
    req?: http.IncomingMessage
  ): void {
    const urlPath = req ? new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`).pathname : '/';
    const restricted = this.isRestrictedRoute(urlPath);
    res.writeHead(statusCode, this.buildCorsAndSecurityHeaders(req, restricted));
    res.end(JSON.stringify(data));
  }

  private verifyAdminAuth(req: http.IncomingMessage): boolean {
    if (!this.adminMasterKey) return false;
    const authHeader = String(req.headers.authorization || '');
    if (!authHeader.startsWith('Bearer ')) return false;
    const token = authHeader.slice('Bearer '.length).trim();
    return this.timingSafeEqualStrings(token, this.adminMasterKey);
  }

  private async handleHttp(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;

    if (req.method === 'OPTIONS') {
      const origin = String(req.headers.origin || '');
      const restricted = this.isRestrictedRoute(pathname);
      if (restricted && origin && !isAllowedRestrictedOrigin(origin)) {
        res.writeHead(403, this.buildCorsAndSecurityHeaders(req, true));
        res.end();
        return;
      }
      const corsHeaders = this.buildCorsAndSecurityHeaders(req, restricted);
      res.writeHead(204, {
        ...corsHeaders,
        'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
        'Access-Control-Allow-Headers':
          'Content-Type, Authorization, X-Nexus-Actor, X-Nexus-Timestamp, X-Nexus-Nonce, X-Nexus-Signature',
      });
      res.end();
      return;
    }

    if (req.method === 'GET' && pathname === '/health') {
      this.sendJson(res, 200, {
        ok: true,
        mode: 'node-sqlite',
        systemPowerState: this.systemPowerState,
        timestamp: Date.now(),
      });
      return;
    }

    // Admin-Only Master Kill-Switch Endpoint (Protected by NEXUS_ADMIN_MASTER_KEY)
    if (pathname === '/api/admin/system-power') {
      if (!this.verifyAdminAuth(req)) {
        this.sendJson(res, 401, { ok: false, error: 'Unauthorized' }, req);
        return;
      }
      if (req.method === 'GET') {
        this.sendJson(res, 200, { ok: true, state: this.systemPowerState }, req);
        return;
      }
      if (req.method === 'POST') {
        const body = await this.readBody(req);
        const state = String(body.state || '').toUpperCase();
        if (state !== 'ONLINE' && state !== 'SHUTDOWN') {
          this.sendJson(res, 400, { ok: false, error: 'state must be ONLINE or SHUTDOWN' }, req);
          return;
        }
        this.systemPowerState = state;
        if (state === 'SHUTDOWN') {
          for (const ws of this.connections.values()) {
            ws.close(4003, '⛔ L3NZO-NEXUS is temporarily offline by administrator');
          }
          this.connections.clear();
        }
        this.db.addAuditLog({
          actorId: 'ADMIN_MASTER',
          targetId: '*',
          action: 'ADMIN_SYSTEM_POWER',
          status: state,
          detail: `Administrator set global system power to ${state}`,
        });
        this.sendJson(res, 200, { ok: true, state: this.systemPowerState }, req);
        return;
      }
    }

    // Global Admin Maintenance Mode Guardrail
    if (this.systemPowerState === 'SHUTDOWN') {
      this.sendJson(res, 503, {
        ok: false,
        code: 'SYSTEM_SHUTDOWN',
        error: '⛔ L3NZO-NEXUS is temporarily offline by administrator',
      });
      return;
    }

    if ((req.method === 'GET' || req.method === 'POST') && pathname === '/api/pricing') {
      const body = req.method === 'POST' ? await this.readBody(req) : {};
      const quote = evaluatePricingQuote({
        headers: req.headers,
        country: (body.country as string) || url.searchParams.get('country') || undefined,
        timezone: (body.timezone as string) || url.searchParams.get('timezone') || undefined,
        simMcc: (body.simMcc as string) || url.searchParams.get('simMcc') || undefined,
        asn: (body.asn as string) || url.searchParams.get('asn') || undefined,
        ip: (body.ip as string) || url.searchParams.get('ip') || undefined,
      });
      this.sendJson(res, 200, {
        ...quote,
        paymentEnabled: this.paymentEnabled,
        razorpayKeyId: this.paymentEnabled ? this.razorpayKeyId || null : null,
        dormantMessage: this.paymentEnabled
          ? null
          : 'Payments launching soon — early access open',
      });
      return;
    }

    if (req.method === 'POST' && (pathname === '/api/payments/create-order' || pathname === '/api/pricing/create-order')) {
      if (!this.paymentEnabled || !this.razorpayKeyId) {
        this.sendJson(res, 503, {
          ok: false,
          paymentEnabled: false,
          message: 'Payments launching soon — early access open',
        }, req);
        return;
      }
      const body = await this.readBody(req);
      const nexusId = String(body.nexusId || '').trim().toLowerCase();
      if (!nexusId || !nexusId.includes('@')) {
        this.sendJson(res, 400, { ok: false, error: 'Valid Nexus ID (e.g. alex@l3nzo.nexus) is required' }, req);
        return;
      }
      const quote = evaluatePricingQuote({
        headers: req.headers,
        country: body.country as string | undefined,
        timezone: body.timezone as string | undefined,
        simMcc: body.simMcc as string | undefined,
        asn: body.asn as string | undefined,
        ip: body.ip as string | undefined,
      });
      const orderInfo = computeServerOrderAmount(
        quote.tier,
        body.plan,
        body.cycle
      );
      this.sendJson(res, 200, {
        ok: true,
        orderId: `order_local_${crypto.randomUUID().replace(/-/g, '').slice(0, 14)}`,
        amount: orderInfo.subunits,
        displayAmount: orderInfo.formatted,
        currency: orderInfo.currency,
        keyId: this.razorpayKeyId,
        tier: orderInfo.tier,
        plan: orderInfo.plan,
        cycle: orderInfo.cycle,
        nexusId,
      }, req);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/pricing/redeem-promo') {
      const body = await this.readBody(req);
      const nexusId = String(body.nexusId || '').trim().toLowerCase();
      const promoCode = String(body.promoCode || '').trim().toUpperCase();
      const tier = this.promoCodes.get(promoCode);
      if (!tier) {
        this.sendJson(res, 400, { ok: false, error: 'Invalid or expired promo/license key' }, req);
        return;
      }
      if (!this.db.getUser(nexusId)) {
        this.sendJson(res, 404, { ok: false, error: `Unknown Nexus ID: ${nexusId}` }, req);
        return;
      }
      const exp = this.db.setSubscriptionTier(nexusId, tier, String(body.cycle || '1m'));
      this.userTierCache.set(nexusId, tier);
      this.userPlanExpiresCache.set(nexusId, exp);
      this.sendJson(res, 200, {
        ok: true,
        nexusId,
        tier,
        planExpiresAt: exp,
        message: `✓ Activated ${tier} via promo key`,
      }, req);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/webhooks/razorpay') {
      if (!this.paymentEnabled || !this.razorpayWebhookSecret) {
        this.sendJson(res, 503, {
          ok: false,
          paymentEnabled: false,
          message: 'Payments launching soon — early access open',
        });
        return;
      }
      const rawBody = await this.readRawBody(req);
      const sig = String(req.headers['x-razorpay-signature'] || '');
      const expected = crypto
        .createHmac('sha256', this.razorpayWebhookSecret)
        .update(rawBody)
        .digest('hex');
      if (!sig || !this.timingSafeEqualStrings(sig, expected)) {
        this.sendJson(res, 401, { ok: false, error: 'Invalid Razorpay webhook signature' });
        return;
      }
      let event: {
        event?: string;
        eventId?: string;
        nexusId?: string;
        plan?: string;
        cycle?: string;
        payload?: {
          payment?: {
            entity?: { id?: string; notes?: { nexus_id?: string; plan?: string; cycle?: string } };
          };
        };
      };
      try {
        event = JSON.parse(rawBody);
      } catch {
        this.sendJson(res, 400, { ok: false, error: 'Malformed webhook JSON' });
        return;
      }
      const notes = event.payload?.payment?.entity?.notes;
      const nexusId = String(event.nexusId || notes?.nexus_id || '').trim().toLowerCase();
      const newTier: SubscriptionTier =
        String(event.plan || notes?.plan || '').toUpperCase() === 'SQUAD' ? 'SQUAD' : 'PRO';
      const cycle = String(event.cycle || notes?.cycle || '1m');
      const eventId = String(
        req.headers['x-razorpay-event-id'] ||
          event.eventId ||
          event.payload?.payment?.entity?.id ||
          ''
      ).trim();
      if (eventId && !this.db.recordWebhookEventOnce(eventId, 'razorpay', nexusId || null)) {
        const existingUser = nexusId ? this.db.getUser(nexusId) : undefined;
        this.sendJson(res, 200, {
          ok: true,
          duplicate: true,
          upgraded: false,
          nexusId,
          tier: existingUser?.subscription_tier || newTier,
          planExpiresAt: existingUser?.plan_expires_at ?? null,
        });
        return;
      }
      let planExpiresAt: number | null = null;
      if (nexusId && this.db.getUser(nexusId)) {
        planExpiresAt = this.db.setSubscriptionTier(nexusId, newTier, cycle);
        this.userTierCache.set(nexusId, newTier);
        this.userPlanExpiresCache.set(nexusId, planExpiresAt);
      }
      this.sendJson(res, 200, {
        ok: true,
        upgraded: true,
        nexusId,
        tier: newTier,
        planExpiresAt,
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/webhooks/lemonsqueezy') {
      if (!this.paymentEnabled || !this.lemonsqueezyWebhookSecret) {
        this.sendJson(res, 503, {
          ok: false,
          paymentEnabled: false,
          message: 'Payments launching soon — early access open',
        });
        return;
      }
      const rawBody = await this.readRawBody(req);
      const sig = String(req.headers['x-signature'] || '');
      const expected = crypto
        .createHmac('sha256', this.lemonsqueezyWebhookSecret)
        .update(rawBody)
        .digest('hex');
      if (!sig || !this.timingSafeEqualStrings(sig, expected)) {
        this.sendJson(res, 401, { ok: false, error: 'Invalid LemonSqueezy webhook signature' });
        return;
      }
      let event: { eventId?: string; meta?: { event_id?: string }; nexusId?: string; plan?: string; cycle?: string };
      try {
        event = JSON.parse(rawBody);
      } catch {
        this.sendJson(res, 400, { ok: false, error: 'Malformed webhook JSON' });
        return;
      }
      const nexusId = String(event.nexusId || '').trim().toLowerCase();
      const newTier: SubscriptionTier =
        String(event.plan || '').toUpperCase() === 'SQUAD' ? 'SQUAD' : 'PRO';
      const cycle = String(event.cycle || '1m');
      const lsEventId = String(event.meta?.event_id || event.eventId || '').trim();
      if (lsEventId && !this.db.recordWebhookEventOnce(lsEventId, 'lemonsqueezy', nexusId || null)) {
        const existingUser = nexusId ? this.db.getUser(nexusId) : undefined;
        this.sendJson(res, 200, {
          ok: true,
          duplicate: true,
          upgraded: false,
          nexusId,
          tier: existingUser?.subscription_tier || newTier,
          planExpiresAt: existingUser?.plan_expires_at ?? null,
        });
        return;
      }
      let planExpiresAt: number | null = null;
      if (nexusId && this.db.getUser(nexusId)) {
        planExpiresAt = this.db.setSubscriptionTier(nexusId, newTier, cycle);
        this.userTierCache.set(nexusId, newTier);
        this.userPlanExpiresCache.set(nexusId, planExpiresAt);
      }
      this.sendJson(res, 200, { ok: true, upgraded: true, nexusId, tier: newTier, planExpiresAt });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/pricing/activate') {
      if (!this.verifyAdminAuth(req)) {
        this.sendJson(res, 401, {
          ok: false,
          error: '⛔ Unauthorized: License activation requires verified payment webhook or admin authorization',
        }, req);
        return;
      }
      const body = await this.readBody(req);
      const quote = evaluatePricingQuote({
        headers: req.headers,
        country: body.country as string | undefined,
        timezone: body.timezone as string | undefined,
        simMcc: body.simMcc as string | undefined,
        asn: body.asn as string | undefined,
        ip: body.ip as string | undefined,
      });
      if (quote.vpnDetected && String(body.requestedTier || '').toUpperCase() === 'TIER_3') {
        this.sendJson(res, 403, {
          ok: false,
          code: 'VPN_DETECTED',
          error: quote.warning,
          fallbackQuote: quote,
        });
        return;
      }
      const activation = verifyLicenseActivation({
        tier: body.requestedTier || quote.tier,
        paymentMethod: body.paymentMethod,
        binCountry: body.binCountry,
        webhookVerified: body.webhookVerified,
      });
      if (activation.ok && body.nexusId) {
        const nexusId = String(body.nexusId).trim().toLowerCase();
        const plan = String(body.plan || '').toUpperCase();
        const newTier: SubscriptionTier = plan === 'SQUAD' ? 'SQUAD' : 'PRO';
        const cycleOrExp =
          typeof body.expiresAt === 'number' ? body.expiresAt : String(body.cycle || '1m');
        if (this.db.getUser(nexusId)) {
          const exp = this.db.setSubscriptionTier(nexusId, newTier, cycleOrExp);
          this.userTierCache.set(nexusId, newTier);
          this.userPlanExpiresCache.set(nexusId, exp);
          this.db.addAuditLog({
            actorId: nexusId,
            targetId: nexusId,
            action: 'UPGRADE_TIER',
            status: newTier,
            detail: `Activated ${newTier} license (expires ${exp})`,
          });
        }
      }
      this.sendJson(res, activation.ok ? 200 : 403, activation);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/register') {
      const body = await this.readBody(req);
      const nexusId = String(body.nexusId || '').trim().toLowerCase();
      if (
        !nexusId ||
        nexusId.length > MAX_NEXUS_ID_LEN ||
        !/^[a-z0-9._+-]+@[a-z0-9.-]+$/.test(nexusId)
      ) {
        this.sendJson(res, 400, { ok: false, error: 'Valid nexusId (max 80 chars) is required' });
        return;
      }
      const displayName = this.assertSafeTextLength(
        body.displayName || nexusId.split('@')[0] || 'Friend',
        'displayName',
        MAX_DISPLAY_NAME_LEN
      );
      const publicKeyPem = String(body.publicKeyPem || '');
      if (!publicKeyPem || publicKeyPem.length > 4096) {
        this.sendJson(res, 400, { ok: false, error: 'Valid publicKeyPem is required' });
        return;
      }
      const user = this.db.registerUser({
        nexusId,
        displayName,
        publicKeyPem,
        emergencySosEnabled: Boolean(body.emergencySosEnabled),
        emergencyContactId: body.emergencyContactId ? String(body.emergencyContactId) : null,
        fcmToken: body.fcmToken ? String(body.fcmToken) : null,
      });
      this.userPublicKeyCache.set(nexusId, user.public_key_pem);
      this.userDisplayNameCache.set(nexusId, user.display_name);
      this.userTierCache.set(nexusId, user.subscription_tier);
      this.userPowerCache.set(nexusId, user.power_state);
      this.userDndCache.set(nexusId, Boolean(user.dnd_paused));
      this.db.addAuditLog({
        actorId: nexusId,
        targetId: nexusId,
        action: 'REGISTER_NODE',
        status: 'SUCCESS',
        detail: `Registered ${nexusId}`,
      });
      this.sendJson(res, 200, { ok: true, user });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/invite/create') {
      const body = await this.readBody(req);
      const ownerNexusId = String(body.ownerNexusId || '').trim().toLowerCase();
      if (!this.db.getUser(ownerNexusId)) {
        this.sendJson(res, 404, { ok: false, error: `Unknown Nexus ID: ${ownerNexusId}` });
        return;
      }
      this.requireActorProof(req, ownerNexusId);
      const invite = this.db.createInviteCode(ownerNexusId);
      this.db.addAuditLog({
        actorId: ownerNexusId,
        targetId: ownerNexusId,
        action: 'CREATE_INVITE',
        status: 'SUCCESS',
        detail: `Generated 8-char invite code ${invite.code}`,
      });
      this.sendJson(res, 200, { ok: true, ...invite });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/friends/request') {
      const body = await this.readBody(req);
      const senderId = String(body.senderId || '').trim().toLowerCase();
      const inviteCode = body.inviteCode ? String(body.inviteCode).trim().toUpperCase() : '';
      let targetNexusId = body.targetNexusId ? String(body.targetNexusId).trim().toLowerCase() : '';
      const relationshipTag = (
        body.relationshipTag ? String(body.relationshipTag).trim() : 'Friend'
      ) as RelationshipTag;

      if (!this.db.getUser(senderId)) {
        this.sendJson(res, 404, { ok: false, error: `Unknown sender Nexus ID: ${senderId}` });
        return;
      }
      this.requireActorProof(req, senderId);

      try {
        if (inviteCode) {
          const redeemed = this.db.redeemInviteCode(inviteCode, senderId, relationshipTag);
          targetNexusId = redeemed.ownerNexusId;
        } else if (targetNexusId) {
          if (!this.db.getUser(targetNexusId)) {
            this.sendJson(res, 404, { ok: false, error: `Unknown target Nexus ID: ${targetNexusId}` });
            return;
          }
          this.db.createFriendRequest(senderId, targetNexusId, relationshipTag);
        } else {
          this.sendJson(res, 400, { ok: false, error: 'Provide inviteCode or targetNexusId' });
          return;
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.sendJson(res, msg.startsWith('🔒') || msg.startsWith('⛔') ? 403 : 400, {
          ok: false,
          error: msg,
        });
        return;
      }

      this.db.addAuditLog({
        actorId: senderId,
        targetId: targetNexusId,
        action: 'FRIEND_REQUEST',
        status: 'PENDING',
        detail: `${relationshipTag} (${inviteCode ? `invite ${inviteCode}` : 'direct'})`,
      });
      this.sendJson(res, 200, {
        ok: true,
        senderId,
        targetNexusId,
        relationshipTag,
        status: 'PENDING',
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/friends/accept') {
      const body = await this.readBody(req);
      const accepterId = String(body.accepterId || '').trim().toLowerCase();
      const requesterId = String(body.requesterId || '').trim().toLowerCase();
      this.requireActorProof(req, accepterId);
      const relationshipTag = body.relationshipTag
        ? (String(body.relationshipTag).trim() as RelationshipTag)
        : undefined;
      try {
        const record = this.db.acceptFriendRequest(accepterId, requesterId, relationshipTag);
        this.revokedPairs.delete(`${requesterId}->${accepterId}`);
        this.revokedPairs.delete(`${accepterId}->${requesterId}`);

        const reqUser = this.db.getUser(requesterId);
        const accUser = this.db.getUser(accepterId);
        const permissionToken = this.permissionJwt.issue({
          senderId: requesterId,
          recipientId: accepterId,
          tier: reqUser?.subscription_tier || 'FREE',
          planExpiresAt: reqUser?.plan_expires_at ?? null,
          connRank: this.db.getConnectionRank(requesterId, accepterId),
          tag: record.relationship_tag,
          perms: {
            allow_alarm_set: Boolean(record.allow_alarm_set),
            allow_calendar_write: Boolean(record.allow_calendar_write),
            allow_notes: Boolean(record.allow_notes),
            allow_silent_wake: Boolean(record.allow_silent_wake),
            allow_profile_read: Boolean(record.allow_profile_read),
          },
        });
        const reciprocalPermissionToken = this.permissionJwt.issue({
          senderId: accepterId,
          recipientId: requesterId,
          tier: accUser?.subscription_tier || 'FREE',
          planExpiresAt: accUser?.plan_expires_at ?? null,
          connRank: this.db.getConnectionRank(accepterId, requesterId),
          tag: record.relationship_tag,
          perms: {
            allow_alarm_set: true,
            allow_calendar_write: true,
            allow_notes: true,
            allow_silent_wake: true,
            allow_profile_read: true,
          },
        });

        // Deliver permission tokens to both peers over live WebSocket if connected
        const reqWs = this.connections.get(requesterId);
        if (reqWs && reqWs.readyState === WebSocket.OPEN) {
          reqWs.send(
            JSON.stringify({
              type: 'PERMISSION_TOKEN',
              friendId: accepterId,
              permissionToken,
            })
          );
        }
        const accWs = this.connections.get(accepterId);
        if (accWs && accWs.readyState === WebSocket.OPEN) {
          accWs.send(
            JSON.stringify({
              type: 'PERMISSION_TOKEN',
              friendId: requesterId,
              permissionToken: reciprocalPermissionToken,
            })
          );
        }

        this.db.addAuditLog({
          actorId: accepterId,
          targetId: requesterId,
          action: 'ACCEPT_FRIEND',
          status: 'ACCEPTED',
          detail: `Tag=${record.relationship_tag}; utility permissions auto-enabled`,
        });
        this.sendJson(res, 200, {
          ok: true,
          friendship: record,
          permissionToken,
          reciprocalPermissionToken,
          autoEnabledPermissions: [
            'allow_alarm_set',
            'allow_calendar_write',
            'allow_notes',
            'allow_silent_wake',
            'allow_profile_read',
          ],
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.sendJson(res, msg.startsWith('🔒') || msg.startsWith('⛔') ? 403 : 400, {
          ok: false,
          error: msg,
        });
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/friends/permission') {
      const body = await this.readBody(req);
      const ownerId = String(body.ownerId || '').trim().toLowerCase();
      this.requireActorProof(req, ownerId);
      const friendId = String(body.friendId || '').trim().toLowerCase();
      const permission = String(body.permission || '') as PermissionKey;
      const enabled = Boolean(body.enabled);
      const updated = this.db.toggleFriendPermission(ownerId, friendId, permission, enabled);
      // Invalidate any previously issued JWTs for friendId -> ownerId
      this.pairMinIat.set(`${friendId}->${ownerId}`, Math.floor(Date.now() / 1000) + 1);
      this.db.addAuditLog({
        actorId: ownerId,
        targetId: friendId,
        action: 'TOGGLE_PERMISSION',
        status: enabled ? 'ENABLED' : 'DISABLED',
        detail: `${permission}=${enabled}`,
      });
      this.sendJson(res, 200, { ok: true, friendship: updated });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/friends/block') {
      const body = await this.readBody(req);
      const ownerId = String(body.ownerId || '').trim().toLowerCase();
      this.requireActorProof(req, ownerId);
      const friendId = String(body.friendId || '').trim().toLowerCase();
      this.db.blockFriend(ownerId, friendId);
      this.revokedPairs.add(`${friendId}->${ownerId}`);
      this.revokedPairs.add(`${ownerId}->${friendId}`);
      this.db.addAuditLog({
        actorId: ownerId,
        targetId: friendId,
        action: 'BLOCK_FRIEND',
        status: 'BLOCKED',
        detail: `Instant kill-switch blocked ${friendId}`,
      });
      this.sendJson(res, 200, { ok: true, blocked: friendId });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/friends/panic-revoke') {
      const body = await this.readBody(req);
      const ownerId = String(body.ownerId || '').trim().toLowerCase();
      this.requireActorProof(req, ownerId);
      const accepted = this.db.listAcceptedFriends(ownerId);
      for (const f of accepted) {
        this.revokedPairs.add(`${f.friend_id}->${ownerId}`);
        this.revokedPairs.add(`${ownerId}->${f.friend_id}`);
      }
      const revokedCount = this.db.panicRevokeAll(ownerId);
      this.db.addAuditLog({
        actorId: ownerId,
        targetId: '*',
        action: 'PANIC_REVOKE_ALL',
        status: 'REVOKED',
        detail: `Revoked ${revokedCount} friend links`,
      });
      this.sendJson(res, 200, { ok: true, revokedCount });
      return;
    }

    if (req.method === 'GET' && pathname.startsWith('/api/v1/friends/')) {
      const nexusId = decodeURIComponent(pathname.slice('/api/v1/friends/'.length)).toLowerCase();
      // Friend-List Privacy Lock: only expose public-safe tags when explicitly shared
      this.sendJson(res, 200, { ok: true, friends: this.db.getPublicSafeConnections(nexusId) });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/profile/save') {
      const body = await this.readBody(req);
      const nexusId = String(body.nexusId || '').trim().toLowerCase();
      const facts = (body.facts && typeof body.facts === 'object' ? body.facts : {}) as Record<
        string,
        unknown
      >;
      if (!this.db.getUser(nexusId)) {
        this.sendJson(res, 404, { ok: false, error: `Unknown Nexus ID: ${nexusId}` });
        return;
      }
      this.requireActorProof(req, nexusId);
      if (typeof body.sharePublicConnections === 'boolean') {
        this.db.setSharePublicConnections(nexusId, body.sharePublicConnections);
      }
      const saved = this.db.saveProfileCard(nexusId, facts);
      this.db.addAuditLog({
        actorId: nexusId,
        targetId: nexusId,
        action: 'SAVE_PROFILE_CARD',
        status: 'SUCCESS',
        detail: `Updated safe profile fields: ${Object.keys(facts).join(', ')}`,
      });
      this.sendJson(res, 200, {
        ok: true,
        profile: saved,
        sharePublicConnections: Boolean(this.db.getUser(nexusId)?.share_public_connections),
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/profile/query') {
      const body = await this.readBody(req);
      const requesterId = String(body.requesterId || '').trim().toLowerCase();
      this.requireActorProof(req, requesterId);
      const friendNexusId = String(body.friendNexusId || '').trim().toLowerCase();
      const query = this.assertSafeTextLength(body.query || '', 'query', MAX_TEXT_FIELD_LEN).toLowerCase();

      const targetUser = this.db.getUser(friendNexusId);
      if (!targetUser) {
        this.sendJson(res, 404, { ok: false, error: `Unknown Nexus ID: ${friendNexusId}` });
        return;
      }

      if (targetUser.power_state === 'SHUTDOWN') {
        this.sendJson(res, 423, {
          ok: false,
          error: '⛔ Node is currently shut down by user',
          code: 'NODE_SHUTDOWN',
        });
        return;
      }

      const friendship = this.db.getFriendship(friendNexusId, requesterId);
      if (!friendship || friendship.status !== 'ACCEPTED') {
        this.sendJson(res, 403, { ok: false, error: '⛔ Not an accepted friend' });
        return;
      }
      if (!friendship.allow_profile_read) {
        this.sendJson(res, 403, {
          ok: false,
          error: '⛔ Permission allow_profile_read is disabled by friend',
        });
        return;
      }
      if (this.db.isConnectionLockedByExpiry(requesterId, friendNexusId)) {
        this.sendJson(res, 403, {
          ok: false,
          code: 'PLAN_EXPIRED',
          error:
            '⏰ Your L3NZO-NEXUS Pro/Squad plan has expired. Renew at your portal to unlock priority tags & higher daily limits.',
        });
        return;
      }

      const quota = this.db.checkAndIncrementQuota(
        requesterId,
        friendNexusId,
        'profile_queries',
        'Profile Card Queries'
      );
      if (!quota.allowed) {
        this.db.addAuditLog({
          actorId: requesterId,
          targetId: friendNexusId,
          action: 'PROFILE_QUERY',
          status: 'QUOTA_EXCEEDED',
          detail: quota.errorMessage,
        });
        this.sendJson(res, 429, {
          ok: false,
          error: quota.errorMessage || '⛔ Daily safe task quota reached',
          code: 'QUOTA_EXCEEDED',
        });
        return;
      }

      const card = sanitizeMemoryFacts(this.db.getProfileCard(friendNexusId));
      let result: Record<string, unknown> = card;
      if (query) {
        const filtered: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(card)) {
          if (
            k.toLowerCase().includes(query) ||
            String(v).toLowerCase().includes(query)
          ) {
            filtered[k] = v;
          }
        }
        result = filtered;
      }

      // Friend-List Privacy Lock: never expose connections unless share_public_connections = true,
      // and even then ONLY Friend/Brother/Sister (never Boyfriend/Girlfriend/Bestie).
      const publicConnections = this.db.getPublicSafeConnections(friendNexusId);

      this.db.addAuditLog({
        actorId: requesterId,
        targetId: friendNexusId,
        action: 'PROFILE_QUERY',
        status: 'SUCCESS',
        detail: query ? `query=${query}` : 'full safe card',
      });

      this.sendJson(res, 200, {
        ok: true,
        friendNexusId,
        profile: result,
        ...(targetUser.share_public_connections ? { publicConnections } : {}),
        quotaRemaining:
          quota.limit === Number.POSITIVE_INFINITY ? 'UNLIMITED' : quota.limit - quota.count,
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/memory/sync') {
      const body = await this.readBody(req);
      const nexusId = String(body.nexusId || '').trim().toLowerCase();
      const memory = (body.memory && typeof body.memory === 'object' ? body.memory : {}) as Record<
        string,
        unknown
      >;
      if (!this.db.getUser(nexusId)) {
        this.sendJson(res, 404, { ok: false, error: `Unknown Nexus ID: ${nexusId}` });
        return;
      }
      this.requireActorProof(req, nexusId);
      const saved = this.db.saveAiMemory(nexusId, memory);
      this.db.addAuditLog({
        actorId: nexusId,
        targetId: nexusId,
        action: 'SYNC_AI_MEMORY',
        status: 'SUCCESS',
        detail: `Synced ${Object.keys(memory).length} memory keys`,
      });
      this.sendJson(res, 200, { ok: true, memoryKeys: Object.keys(saved) });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/memory/query') {
      const body = await this.readBody(req);
      const requesterId = String(body.requesterId || '').trim().toLowerCase();
      this.requireActorProof(req, requesterId);
      const friendNexusId = String(body.friendNexusId || '').trim().toLowerCase();
      const query = this.assertSafeTextLength(body.query || '', 'query', MAX_TEXT_FIELD_LEN);

      const targetUser = this.db.getUser(friendNexusId);
      if (!targetUser) {
        this.sendJson(res, 404, { ok: false, error: `Unknown Nexus ID: ${friendNexusId}` });
        return;
      }
      if (targetUser.power_state === 'SHUTDOWN') {
        this.sendJson(res, 423, {
          ok: false,
          error: '⛔ Node is currently shut down by user',
          code: 'NODE_SHUTDOWN',
        });
        return;
      }

      const friendship = this.db.getFriendship(friendNexusId, requesterId);
      if (!friendship || friendship.status !== 'ACCEPTED') {
        this.sendJson(res, 403, { ok: false, error: '⛔ Not an accepted friend' });
        return;
      }
      if (!friendship.allow_profile_read) {
        this.sendJson(res, 403, {
          ok: false,
          error: '⛔ Permission allow_profile_read is disabled by friend',
        });
        return;
      }
      if (this.db.isConnectionLockedByExpiry(requesterId, friendNexusId)) {
        this.sendJson(res, 403, {
          ok: false,
          code: 'PLAN_EXPIRED',
          error:
            '⏰ Your L3NZO-NEXUS Pro/Squad plan has expired. Renew at your portal to unlock priority tags & higher daily limits.',
        });
        return;
      }

      const cooldown = this.rateLimiter.checkCooldown(requesterId);
      if (cooldown.blocked) {
        this.sendJson(res, 429, {
          ok: false,
          code: 'ACCOUNT_COOLDOWN',
          error: cooldown.errorMessage,
        });
        return;
      }

      // Mandatory Safety & Privacy Sanitizer on incoming query
      const queryCheck = checkRestrictedContent(query);
      if (queryCheck.blocked) {
        const vio = this.rateLimiter.recordViolation(requesterId, 'SAFETY_BLOCK');
        this.db.addAuditLog({
          actorId: requesterId,
          targetId: friendNexusId,
          action: 'AI_MEMORY_QUERY',
          status: 'BLOCKED_SAFETY',
          detail: `Blocked restricted query (${queryCheck.category})`,
        });
        this.sendJson(res, vio.triggered ? 429 : 403, {
          ok: false,
          blocked: true,
          category: queryCheck.category,
          error:
            vio.triggered && vio.errorMessage
              ? vio.errorMessage
              : '🛡️ Blocked by L3NZO-NEXUS Safety Guardrail: Query involves restricted content (NSFW, credentials, financial data, abuse, or private relationships).',
        });
        return;
      }

      const quota = this.db.checkAndIncrementQuota(
        requesterId,
        friendNexusId,
        'profile_queries',
        'Profile Card Queries'
      );
      if (!quota.allowed) {
        this.sendJson(res, 429, {
          ok: false,
          error: quota.errorMessage || '⛔ Daily safe task quota reached',
          code: 'QUOTA_EXCEEDED',
        });
        return;
      }

      const combinedRaw = {
        ...this.db.getProfileCard(friendNexusId),
        ...this.db.getAiMemory(friendNexusId),
      };
      const sanitizedFacts = sanitizeMemoryFacts(combinedRaw);

      let matched: Record<string, unknown> = sanitizedFacts;
      if (query) {
        const qLower = query.toLowerCase();
        const filtered: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(sanitizedFacts)) {
          if (
            qLower.includes(k.toLowerCase()) ||
            k.toLowerCase().includes(qLower) ||
            String(v).toLowerCase().includes(qLower)
          ) {
            filtered[k] = v;
          }
        }
        matched = filtered;
      }

      const summaryParts = Object.entries(matched).map(([k, v]) => `${k}: ${v}`);
      const answerText = appendSenderAttribution(
        summaryParts.length > 0 ? summaryParts.join(', ') : 'No matching safe facts found',
        targetUser.display_name
      );

      this.db.addAuditLog({
        actorId: requesterId,
        targetId: friendNexusId,
        action: 'AI_MEMORY_QUERY',
        status: 'SUCCESS',
        detail: `Safe memory query answered (${Object.keys(matched).length} fields)`,
      });

      this.sendJson(res, 200, {
        ok: true,
        friendNexusId,
        facts: matched,
        answer: answerText,
        signedBy: appendSenderAttribution('', targetUser.display_name),
      });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/node/dnd') {
      const body = await this.readBody(req);
      const nexusId = String(body.nexusId || '').trim().toLowerCase();
      const paused = Boolean(body.paused);
      if (!this.db.getUser(nexusId)) {
        this.sendJson(res, 404, { ok: false, error: `Unknown Nexus ID: ${nexusId}` });
        return;
      }
      this.requireActorProof(req, nexusId);
      this.db.setDndPause(nexusId, paused);
      this.userDndCache.set(nexusId, paused);
      this.db.addAuditLog({
        actorId: nexusId,
        targetId: nexusId,
        action: 'DND_PAUSE',
        status: paused ? 'PAUSED' : 'ACTIVE',
        detail: `User set personal DND pause=${paused}`,
      });
      this.sendJson(res, 200, { ok: true, nexusId, dndPaused: paused });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/node/shutdown') {
      const body = await this.readBody(req);
      const nexusId = String(body.nexusId || '').trim().toLowerCase();
      if (!this.db.getUser(nexusId)) {
        this.sendJson(res, 404, { ok: false, error: `Unknown Nexus ID: ${nexusId}` });
        return;
      }
      this.requireActorProof(req, nexusId);
      this.db.setPowerState(nexusId, 'SHUTDOWN');
      this.userPowerCache.set(nexusId, 'SHUTDOWN');
      const ws = this.connections.get(nexusId);
      if (ws) {
        this.connections.delete(nexusId);
        ws.close(4003, '⛔ Node is currently shut down by user');
      }
      this.db.addAuditLog({
        actorId: nexusId,
        targetId: nexusId,
        action: 'NODE_SHUTDOWN',
        status: 'SHUTDOWN',
        detail: 'User initiated full node shutdown',
      });
      this.sendJson(res, 200, { ok: true, nexusId, powerState: 'SHUTDOWN' });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/node/start') {
      const body = await this.readBody(req);
      const nexusId = String(body.nexusId || '').trim().toLowerCase();
      if (!this.db.getUser(nexusId)) {
        this.sendJson(res, 404, { ok: false, error: `Unknown Nexus ID: ${nexusId}` });
        return;
      }
      this.requireActorProof(req, nexusId);
      this.db.setPowerState(nexusId, 'ONLINE');
      this.userPowerCache.set(nexusId, 'ONLINE');
      this.db.addAuditLog({
        actorId: nexusId,
        targetId: nexusId,
        action: 'NODE_START',
        status: 'ONLINE',
        detail: 'User resumed Nexus node',
      });
      this.sendJson(res, 200, { ok: true, nexusId, powerState: 'ONLINE' });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/node/offline') {
      const body = await this.readBody(req);
      const nexusId = String(body.nexusId || '').trim().toLowerCase();
      const user = this.db.getUser(nexusId);
      if (!user) {
        this.sendJson(res, 404, { ok: false, error: `Unknown Nexus ID: ${nexusId}` });
        return;
      }
      this.requireActorProof(req, nexusId);
      if (user.power_state !== 'SHUTDOWN') {
        this.db.setPowerState(nexusId, 'OFFLINE');
        this.userPowerCache.set(nexusId, 'OFFLINE');
      }
      const ws = this.connections.get(nexusId);
      if (ws) {
        this.connections.delete(nexusId);
        ws.close(4000, 'Simulated unexpected offline');
      }
      this.sendJson(res, 200, { ok: true, nexusId, powerState: 'OFFLINE' });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/sos/config') {
      const body = await this.readBody(req);
      const nexusId = String(body.nexusId || '').trim().toLowerCase();
      this.requireActorProof(req, nexusId);
      const enabled = Boolean(body.enabled);
      const emergencyContactId = body.emergencyContactId
        ? String(body.emergencyContactId).trim().toLowerCase()
        : null;
      this.db.setEmergencySos(nexusId, enabled, emergencyContactId);
      this.db.addAuditLog({
        actorId: nexusId,
        targetId: emergencyContactId || nexusId,
        action: 'SOS_CONFIG',
        status: enabled ? 'ENABLED' : 'DISABLED',
        detail: `emergency_sos_enabled=${enabled}`,
      });
      this.sendJson(res, 200, { ok: true, nexusId, emergencySosEnabled: enabled });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/sms/verify') {
      const body = await this.readBody(req);
      const token = String(body.smsFallbackToken || '');
      const decoded = decodeSmsFallbackToken(token, this.smsSigningSecret, REPLAY_WINDOW_MS);
      const recipient = this.db.getUser(decoded.to);
      if (!recipient) {
        this.sendJson(res, 404, { ok: false, error: `Unknown recipient: ${decoded.to}` });
        return;
      }
      if (recipient.power_state === 'SHUTDOWN') {
        this.sendJson(res, 423, { ok: false, error: '⛔ Node is currently shut down by user', code: 'NODE_SHUTDOWN' });
        return;
      }
      if (!this.db.markSmsTokenUsedOnce(`sms:${decoded.taskId}`)) {
        this.sendJson(res, 409, { ok: false, error: '⛔ Replay rejected: SMS fallback token already consumed', code: 'REPLAY_DETECTED' });
        return;
      }
      this.sendJson(res, 200, { ok: true, payload: decoded });
      return;
    }

    if (req.method === 'POST' && pathname === '/api/v1/intent') {
      await this.handleIntentPost(req, res);
      return;
    }

    if (req.method === 'GET' && pathname.startsWith('/api/v1/receipt/')) {
      const taskId = decodeURIComponent(pathname.slice('/api/v1/receipt/'.length));
      const receipt = this.db.getReceipt(taskId);
      this.sendJson(res, receipt ? 200 : 404, { ok: Boolean(receipt), receipt });
      return;
    }

    if (req.method === 'GET' && pathname.startsWith('/api/v1/audit/')) {
      const nexusId = decodeURIComponent(pathname.slice('/api/v1/audit/'.length)).toLowerCase();
      this.requireActorProof(req, nexusId);
      const logs = this.db.getAuditLogs(nexusId);
      this.sendJson(res, 200, { ok: true, logs });
      return;
    }

    this.sendJson(res, 404, { ok: false, error: `Route not found: ${req.method} ${pathname}` });
  }

  private async handleIntentPost(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const body = await this.readBody(req);
    const senderId = String(body.senderId || '').trim().toLowerCase();
    const recipientId = String(body.recipientId || '').trim().toLowerCase();
    const intent = String(body.intent || '') as IntentType;
    const packetBase64 = String(body.packetBase64 || '');
    const permissionToken = body.permissionToken ? String(body.permissionToken) : '';
    const rawWait = Number(body.waitForAckMs ?? 2500);
    const waitForAckMs = Number.isFinite(rawWait) ? Math.max(0, Math.min(10000, rawWait)) : 2500;

    if (req.headers['x-nexus-actor']) {
      this.requireActorProof(req, senderId);
    }

    const actorIp = String(req.headers['cf-connecting-ip'] || req.socket.remoteAddress || '');
    const senderCooldown = this.rateLimiter.checkCooldown(senderId);
    const ipCooldown = actorIp ? this.rateLimiter.checkCooldown(actorIp) : { blocked: false };
    if (senderCooldown.blocked || ipCooldown.blocked) {
      this.sendJson(res, 429, {
        ok: false,
        code: 'ACCOUNT_COOLDOWN',
        error: senderCooldown.errorMessage || ipCooldown.errorMessage,
      });
      return;
    }

    // Strict IDOR & Stateless Ed25519 Friend-Permission JWT Verification
    const pairKey = `${senderId}->${recipientId}`;
    const jwtClaims =
      permissionToken && !this.revokedPairs.has(pairKey)
        ? this.permissionJwt.verify(permissionToken)
        : null;
    if (permissionToken && !this.revokedPairs.has(pairKey)) {
      if (!jwtClaims) {
        const vio = this.rateLimiter.recordViolation(senderId || actorIp, 'TAMPERED_JWT');
        this.sendJson(res, vio.triggered ? 429 : 403, {
          ok: false,
          code: vio.triggered ? 'ACCOUNT_COOLDOWN' : 'IDOR_BLOCKED',
          error: vio.triggered && vio.errorMessage ? vio.errorMessage : '⛔ Invalid or tampered Friend-Permission JWT',
        });
        return;
      }
      if (jwtClaims.sub !== senderId || jwtClaims.aud !== recipientId) {
        const vio = this.rateLimiter.recordViolation(senderId || actorIp, 'JWT_IDOR_MISMATCH');
        this.sendJson(res, vio.triggered ? 429 : 403, {
          ok: false,
          code: vio.triggered ? 'ACCOUNT_COOLDOWN' : 'IDOR_BLOCKED',
          error:
            vio.triggered && vio.errorMessage
              ? vio.errorMessage
              : '⛔ IDOR blocked: Friend-Permission JWT does not match sender/recipient',
        });
        return;
      }
    }
    const minIat = this.pairMinIat.get(pairKey) ?? 0;
    const validJwt =
      jwtClaims &&
      jwtClaims.sub === senderId &&
      jwtClaims.aud === recipientId &&
      jwtClaims.iat >= minIat &&
      intent !== 'DISTRESS_SOS';

    let senderPublicKey = this.userPublicKeyCache.get(senderId);
    let senderDisplayName = this.userDisplayNameCache.get(senderId);
    let senderPower = this.userPowerCache.get(senderId);
    let senderTier: SubscriptionTier = this.userTierCache.get(senderId) || jwtClaims?.tier || 'FREE';
    let senderPlanExpiresAt =
      this.userPlanExpiresCache.has(senderId)
        ? (this.userPlanExpiresCache.get(senderId) ?? null)
        : (jwtClaims?.plan_expires_at ?? null);
    let recipientPower = this.userPowerCache.get(recipientId);
    let recipientDnd = this.userDndCache.get(recipientId);

    // Only read DB if not already cached or if JWT is absent/invalid
    if (!validJwt || !senderPublicKey || !senderDisplayName || !senderPower || !recipientPower || recipientDnd === undefined) {
      this.metrics.dbReadsForRouting++;
      const sender = this.db.getUser(senderId);
      const recipient = this.db.getUser(recipientId);
      if (!sender || !recipient) {
        this.sendJson(res, 404, { ok: false, error: 'Unknown sender or recipient Nexus ID' });
        return;
      }
      senderPublicKey = sender.public_key_pem;
      senderDisplayName = sender.display_name;
      senderPower = sender.power_state;
      senderTier = sender.subscription_tier;
      senderPlanExpiresAt = sender.plan_expires_at ?? null;
      recipientPower = recipient.power_state;
      recipientDnd = Boolean(recipient.dnd_paused);

      this.userPublicKeyCache.set(senderId, senderPublicKey);
      this.userDisplayNameCache.set(senderId, senderDisplayName);
      this.userTierCache.set(senderId, senderTier);
      this.userPlanExpiresCache.set(senderId, senderPlanExpiresAt);
      this.userPowerCache.set(senderId, senderPower);
      this.userPowerCache.set(recipientId, recipientPower);
      this.userDndCache.set(recipientId, recipientDnd);
    }

    // Automatic Subscription Expiry Check & Free-Tier Downgrade Enforcement
    const isPlanExpired =
      senderTier !== 'FREE' &&
      senderPlanExpiresAt !== null &&
      Date.now() > senderPlanExpiresAt;
    const effectiveSenderTier: SubscriptionTier = isPlanExpired ? 'FREE' : senderTier;

    if (senderPower === 'SHUTDOWN') {
      this.sendJson(res, 423, {
        ok: false,
        error: '⛔ Node is currently shut down by user',
        code: 'SENDER_SHUTDOWN',
      });
      return;
    }

    if (recipientPower === 'SHUTDOWN') {
      this.db.addAuditLog({
        actorId: senderId,
        targetId: recipientId,
        action: intent,
        status: 'REJECTED_SHUTDOWN',
        detail: 'Recipient node is shut down by user; no SMS fallback triggered',
      });
      this.sendJson(res, 423, {
        ok: false,
        error: '⛔ Node is currently shut down by user',
        code: 'NODE_SHUTDOWN',
      });
      return;
    }

    if (recipientDnd && intent !== 'DISTRESS_SOS') {
      this.sendJson(res, 423, {
        ok: false,
        error: '⏸️ Recipient has Do-Not-Disturb pause enabled',
        code: 'DND_PAUSED',
      });
      return;
    }

    // Verify 512-byte Ed25519 packet signature
    const packetBuf = Buffer.from(packetBase64, 'base64');
    if (!verifyPacketSignature(packetBuf, senderPublicKey)) {
      this.sendJson(res, 401, {
        ok: false,
        error: '⛔ Invalid Ed25519 signature on 512-byte Neural Vector packet',
      });
      return;
    }
    const decoded = decodePacket(packetBuf, senderPublicKey);
    if (
      decoded.senderId !== senderId ||
      decoded.recipientId !== recipientId ||
      decoded.intent !== intent
    ) {
      this.sendJson(res, 403, {
        ok: false,
        error: '⛔ Packet header mismatch: sender, recipient, or intent does not match signed packet',
      });
      return;
    }
    if (Math.abs(Date.now() - decoded.timestamp) > REPLAY_WINDOW_MS) {
      this.sendJson(res, 401, { ok: false, error: '⛔ Stale Neural Vector packet timestamp', code: 'REPLAY_DETECTED' });
      return;
    }
    this.recordNonceOrThrow(`pkt:${decoded.nonceHex}`);

    // Enforce field length limits & strip HTML/XSS on packet payload before dispatch
    for (const fieldKey of ['label', 'title', 'notes', 'note', 'message', 'reason']) {
      if (decoded.payload[fieldKey] !== undefined) {
        decoded.payload[fieldKey] = this.assertSafeTextLength(
          decoded.payload[fieldKey],
          fieldKey,
          MAX_TEXT_FIELD_LEN
        );
      }
    }

    // Opt-in Distress SOS check
    if (intent === 'DISTRESS_SOS') {
      const sender = this.db.getUser(senderId);
      if (!sender?.emergency_sos_enabled) {
        this.sendJson(res, 403, {
          ok: false,
          error: '⛔ Opt-in emergency_sos_enabled is disabled for this user',
        });
        return;
      }
      const friendship = this.db.getFriendship(recipientId, senderId);
      if (!friendship || friendship.status !== 'ACCEPTED') {
        this.sendJson(res, 403, { ok: false, error: '⛔ Emergency contact is not an accepted friend' });
        return;
      }
    } else {
      const permMap: Partial<Record<IntentType, PermissionKey>> = {
        SET_ALARM: 'allow_alarm_set',
        WAKE_RING: 'allow_silent_wake',
        VOICE_WAKE: 'allow_silent_wake',
        ADD_CALENDAR: 'allow_calendar_write',
        SEND_NOTE: 'allow_notes',
        AI_MESSAGE: 'allow_notes',
      };
      const reqPerm = permMap[intent];

      if (validJwt && jwtClaims) {
        // 0-DB-read permission & expiry check via Ed25519-signed Friend-Permission JWT
        this.metrics.jwtZeroDbRouted++;
        if (
          isPlanExpired &&
          (PRO_RELATIONSHIP_TAGS.includes(jwtClaims.tag) || jwtClaims.conn_rank > 2)
        ) {
          this.sendJson(res, 403, {
            ok: false,
            code: 'PLAN_EXPIRED',
            error:
              '⏰ Your L3NZO-NEXUS Pro/Squad plan has expired. Renew at your portal to unlock priority tags & higher daily limits.',
          });
          return;
        }
        if (reqPerm && !jwtClaims.perms[reqPerm]) {
          this.sendJson(res, 403, {
            ok: false,
            error: `⛔ Permission ${reqPerm} is turned OFF by ${recipientId}`,
            code: 'PERMISSION_DENIED',
          });
          return;
        }
      } else {
        this.metrics.dbReadsForRouting++;
        const friendship = this.db.getFriendship(recipientId, senderId);
        if (!friendship || friendship.status !== 'ACCEPTED') {
          this.sendJson(res, 403, { ok: false, error: '⛔ Not an accepted friend' });
          return;
        }
        if (isPlanExpired && this.db.isConnectionLockedByExpiry(senderId, recipientId)) {
          this.sendJson(res, 403, {
            ok: false,
            code: 'PLAN_EXPIRED',
            error:
              '⏰ Your L3NZO-NEXUS Pro/Squad plan has expired. Renew at your portal to unlock priority tags & higher daily limits.',
          });
          return;
        }
        if (reqPerm && !friendship[reqPerm]) {
          this.sendJson(res, 403, {
            ok: false,
            error: `⛔ Permission ${reqPerm} is turned OFF by ${recipientId}`,
            code: 'PERMISSION_DENIED',
          });
          return;
        }
      }

      // Edge In-Memory Rate Limit Enforcement (0 SQLite/D1 writes per routine request)
      const quotaMap: Partial<Record<IntentType, { cat: QuotaCategory; label: string }>> = {
        SET_ALARM: { cat: 'alarms_wakes', label: 'Alarms & Silent Wakes' },
        WAKE_RING: { cat: 'alarms_wakes', label: 'Alarms & Silent Wakes' },
        VOICE_WAKE: { cat: 'voice_wake', label: 'Voice Wake Calls' },
        AI_MESSAGE: { cat: 'messages', label: 'AI-to-AI Messages' },
        ADD_CALENDAR: { cat: 'calendar_notes', label: 'Calendar & Notes' },
        SEND_NOTE: { cat: 'calendar_notes', label: 'Calendar & Notes' },
      };
      const quotaInfo = quotaMap[intent];
      if (quotaInfo) {
        const quota = this.rateLimiter.checkAndIncrement(
          senderId,
          effectiveSenderTier,
          quotaInfo.cat,
          quotaInfo.label
        );
        if (!quota.allowed) {
          const vio = this.rateLimiter.recordViolation(senderId || actorIp, 'QUOTA_EXCEEDED');
          this.sendJson(res, 429, {
            ok: false,
            error:
              vio.triggered && vio.errorMessage
                ? vio.errorMessage
                : quota.errorMessage || '⛔ Daily safe task quota reached',
            code: vio.triggered ? 'ACCOUNT_COOLDOWN' : 'QUOTA_EXCEEDED',
          });
          return;
        }
      }
    }

    const taskId = `task_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
    const attributedPayload = this.applySenderAttribution(
      intent,
      { ...decoded.payload },
      senderDisplayName
    );
    const recipientWs = this.connections.get(recipientId);

    if (recipientWs && recipientWs.readyState === WebSocket.OPEN) {
      const ackPromise =
        waitForAckMs > 0
          ? new Promise<{
              status: 'ACK_SUCCESS' | 'ACK_DENIED';
              message: string;
              taskId: string;
            } | null>((resolve) => {
              const timer = setTimeout(() => {
                this.ackWaiters.delete(taskId);
                resolve(null);
              }, waitForAckMs);
              this.ackWaiters.set(taskId, { resolve, timer });
            })
          : Promise.resolve(null);

      recipientWs.send(
        JSON.stringify({
          type: 'INTENT_PACKET',
          taskId,
          intent,
          senderId,
          senderDisplayName,
          recipientId,
          packetBase64,
          payload: attributedPayload,
        })
      );

      const receipt = await ackPromise;
      this.sendJson(res, 200, {
        ok: true,
        taskId,
        delivered: true,
        routedViaJwt: Boolean(validJwt),
        attributedPayload,
        receipt: receipt ?? { status: 'DISPATCHED', taskId, message: 'Sent to online node' },
      });
      return;
    }

    // Recipient is OFFLINE (unexpectedly disconnected, not SHUTDOWN):
    // Check monthly Offline SMS Fallback quota in-memory (Free = 0/mo, Pro = 3/mo, Squad = 15/mo)
    const smsQuota = this.rateLimiter.checkAndIncrement(
      senderId,
      effectiveSenderTier,
      'offline_sms',
      'Offline SMS Fallback'
    );

    const smsFallbackToken = smsQuota.allowed
      ? encodeSmsFallbackToken(
          {
            intent,
            from: senderId,
            to: recipientId,
            taskId,
            ts: Date.now(),
            data: attributedPayload,
          },
          this.smsSigningSecret
        )
      : null;

    this.db.enqueueOfflineTask({
      taskId,
      senderId,
      recipientId,
      intent,
      packetBase64,
      smsFallbackToken,
    });

    this.db.addAuditLog({
      actorId: senderId,
      targetId: recipientId,
      action: intent,
      status: 'QUEUED_OFFLINE',
      detail: smsQuota.allowed
        ? `Recipient offline; queued ${taskId} with L3NZO-WAKE SMS fallback`
        : `Recipient offline; queued ${taskId} (SMS fallback disabled on ${smsQuota.tier} tier)`,
    });

    this.sendJson(res, 202, {
      ok: true,
      taskId,
      queued: true,
      status: 'QUEUED_OFFLINE',
      attributedPayload,
      smsFallbackToken,
      smsFallbackDisabled: !smsQuota.allowed,
    });
  }

  private applySenderAttribution(
    intent: IntentType,
    payload: Record<string, unknown>,
    senderDisplayName: string
  ): Record<string, unknown> {
    const cleanName = senderDisplayName.trim().split(/\s+/)[0] || senderDisplayName.trim();
    switch (intent) {
      case 'SET_ALARM':
        payload.label = appendSenderAttribution(
          String(payload.label || `${payload.time || '6:00 AM'} Wake Up`),
          cleanName
        );
        break;
      case 'ADD_CALENDAR':
        payload.title = appendSenderAttribution(
          String(payload.title || 'Calendar Event'),
          cleanName
        );
        break;
      case 'SEND_NOTE':
        payload.note = appendSenderAttribution(String(payload.note || ''), cleanName);
        break;
      case 'AI_MESSAGE':
        payload.message = appendSenderAttribution(String(payload.message || ''), cleanName);
        break;
      case 'WAKE_RING':
      case 'VOICE_WAKE':
        payload.callerName = `~${cleanName} (L3NZO-NEXUS)`;
        payload.ttsAnnouncement = `Urgent wake call from ~${cleanName}`;
        payload.message = appendSenderAttribution(
          String(payload.message || 'Urgent wake call'),
          cleanName
        );
        break;
      default:
        break;
    }
    return payload;
  }
}

