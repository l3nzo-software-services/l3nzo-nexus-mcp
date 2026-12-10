import pricing from './pricing';
import {
  appendSenderAttribution,
  checkRestrictedContent,
  MAX_DISPLAY_NAME_LEN,
  MAX_NEXUS_ID_LEN,
  MAX_TEXT_FIELD_LEN,
  sanitizeMemoryFacts,
  sanitizePlainText,
} from './sanitizer';

const { evaluatePricingQuote } = pricing as unknown as {
  evaluatePricingQuote: (input: Record<string, unknown>) => Record<string, unknown>;
};

export interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<{ success: boolean }>;
}

export interface D1Database {
  prepare(query: string): D1PreparedStatement;
}

const FREE_TAGS = new Set(['Sister', 'Brother', 'Parent', 'Friend']);
const PRO_TAGS = new Set(['Boyfriend', 'Girlfriend', 'Bestie', 'Spouse', 'Guardian']);
const ALL_TAGS = new Set([...FREE_TAGS, ...PRO_TAGS]);
const PUBLIC_SAFE_TAGS = new Set(['Friend', 'Brother', 'Sister']);
const ALLOWED_PERMISSIONS = new Set([
  'allow_alarm_set',
  'allow_calendar_write',
  'allow_notes',
  'allow_silent_wake',
  'allow_profile_read',
]);

const TIER_LIMITS: Record<string, Record<string, number>> = {
  FREE: { connections: 2, alarms_wakes: 1, voice_wake: 1, messages: 10, calendar_notes: 2, profile_queries: 2 },
  PRO: { connections: 6, alarms_wakes: 5, voice_wake: 10, messages: 100, calendar_notes: 20, profile_queries: 25 },
  SQUAD: { connections: 15, alarms_wakes: 15, voice_wake: 30, messages: 500, calendar_notes: 100, profile_queries: 999999 },
};

const MCP_TOOLS = [
  {
    name: 'register_nexus_id',
    description: 'Register a Nexus ID (e.g. alex@l3nzo.nexus) on the L3NZO-NEXUS network',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        nexus_id: { type: 'string', description: 'Unique Nexus ID, e.g. alex@l3nzo.nexus' },
        display_name: { type: 'string', description: 'Display name used for ~SenderName attribution' },
        emergency_sos_enabled: { type: 'boolean' },
        emergency_contact_id: { type: 'string' },
      },
      required: ['nexus_id'],
    },
  },
  {
    name: 'generate_invite_code',
    description: 'Generate an 8-character invite code (L3NZO-XXXX-XXXX, 10-min TTL) for mutual friend pairing',
    inputSchema: {
      type: 'object',
      properties: { nexus_id: { type: 'string' } },
      required: ['nexus_id'],
    },
  },
  {
    name: 'send_friend_request',
    description: 'Pair with a friend using invite_code or target_nexus_id and relationship_tag',
    inputSchema: {
      type: 'object',
      properties: {
        sender_nexus_id: { type: 'string' },
        invite_code: { type: 'string' },
        target_nexus_id: { type: 'string' },
        relationship_tag: {
          type: 'string',
          enum: ['Sister', 'Brother', 'Parent', 'Friend', 'Boyfriend', 'Girlfriend', 'Bestie', 'Spouse', 'Guardian'],
        },
      },
      required: ['sender_nexus_id'],
    },
  },
  {
    name: 'accept_friend_request',
    description: 'Accept a pending friend request with mutual consent (auto-enables utility permissions)',
    inputSchema: {
      type: 'object',
      properties: {
        accepter_nexus_id: { type: 'string' },
        requester_nexus_id: { type: 'string' },
        relationship_tag: { type: 'string' },
      },
      required: ['accepter_nexus_id', 'requester_nexus_id'],
    },
  },
  {
    name: 'toggle_friend_permission',
    description: 'Turn an individual utility permission ON or OFF for a friend',
    inputSchema: {
      type: 'object',
      properties: {
        owner_nexus_id: { type: 'string' },
        friend_nexus_id: { type: 'string' },
        permission: {
          type: 'string',
          enum: ['allow_alarm_set', 'allow_calendar_write', 'allow_notes', 'allow_silent_wake', 'allow_profile_read'],
        },
        enabled: { type: 'boolean' },
      },
      required: ['owner_nexus_id', 'friend_nexus_id', 'permission', 'enabled'],
    },
  },
  {
    name: 'save_my_nexus_profile',
    description: 'Save explicit Safe Friend Profile Card facts (zero AI chat history ever leaked)',
    inputSchema: {
      type: 'object',
      properties: {
        nexus_id: { type: 'string' },
        facts: { type: 'object' },
        share_public_connections: { type: 'boolean' },
      },
      required: ['nexus_id', 'facts'],
    },
  },
  {
    name: 'get_friend_profile',
    description: 'Query an approved friend Safe Profile Card (strictly hides Boyfriend/Girlfriend/Bestie)',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        requester_nexus_id: { type: 'string' },
        friend_nexus_id: { type: 'string' },
        query: { type: 'string' },
      },
      required: ['requester_nexus_id', 'friend_nexus_id'],
    },
  },
  {
    name: 'sync_ai_memory',
    description: 'Sync basic everyday AI memory/context (hobbies, projects, schedule) for Safe AI-Memory Answering',
    inputSchema: {
      type: 'object',
      properties: {
        nexus_id: { type: 'string' },
        memory: { type: 'object' },
      },
      required: ['nexus_id', 'memory'],
    },
  },
  {
    name: 'query_friend_ai_memory',
    description: 'Query an approved friend synced AI memory with mandatory Safety & Privacy Sanitizer',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        requester_nexus_id: { type: 'string' },
        friend_nexus_id: { type: 'string' },
        query: { type: 'string' },
      },
      required: ['requester_nexus_id', 'friend_nexus_id', 'query'],
    },
  },
  {
    name: 'set_friend_alarm',
    description: 'Set a 12-hour AM/PM alarm on an approved friend phone with automatic ~SenderName attribution',
    inputSchema: {
      type: 'object',
      properties: {
        sender_nexus_id: { type: 'string' },
        friend_nexus_id: { type: 'string' },
        time_12h: { type: 'string' },
        label: { type: 'string' },
      },
      required: ['sender_nexus_id', 'friend_nexus_id', 'time_12h'],
    },
  },
  {
    name: 'add_friend_calendar_event',
    description: 'Add a calendar event on an approved friend device with automatic ~SenderName attribution',
    inputSchema: {
      type: 'object',
      properties: {
        sender_nexus_id: { type: 'string' },
        friend_nexus_id: { type: 'string' },
        title: { type: 'string' },
        start_time_iso: { type: 'string' },
        notes: { type: 'string' },
      },
      required: ['sender_nexus_id', 'friend_nexus_id', 'title', 'start_time_iso'],
    },
  },
  {
    name: 'send_friend_note',
    description: 'Send a priority note to an approved friend device with ~SenderName attribution',
    inputSchema: {
      type: 'object',
      properties: {
        sender_nexus_id: { type: 'string' },
        friend_nexus_id: { type: 'string' },
        note: { type: 'string' },
      },
      required: ['sender_nexus_id', 'friend_nexus_id', 'note'],
    },
  },
  {
    name: 'send_friend_message',
    description: 'Send an AI-to-AI message/ping to an approved friend with ~SenderName attribution',
    inputSchema: {
      type: 'object',
      properties: {
        sender_nexus_id: { type: 'string' },
        friend_nexus_id: { type: 'string' },
        message: { type: 'string' },
      },
      required: ['sender_nexus_id', 'friend_nexus_id', 'message'],
    },
  },
  {
    name: 'wake_friend_device',
    description: 'Ring/wake an approved friend device (~SenderName caller UI + TTS)',
    inputSchema: {
      type: 'object',
      properties: {
        sender_nexus_id: { type: 'string' },
        friend_nexus_id: { type: 'string' },
        message: { type: 'string' },
        urgent: { type: 'boolean' },
      },
      required: ['sender_nexus_id', 'friend_nexus_id'],
    },
  },
  {
    name: 'voice_wake_friend',
    description: 'Trigger a 30s voice wake call on an approved friend device',
    inputSchema: {
      type: 'object',
      properties: {
        sender_nexus_id: { type: 'string' },
        friend_nexus_id: { type: 'string' },
        message: { type: 'string' },
      },
      required: ['sender_nexus_id', 'friend_nexus_id'],
    },
  },
  {
    name: 'trigger_distress_sos',
    description: 'Opt-in Distress SOS alert triggered only when user directly expresses acute self-harm intent',
    inputSchema: {
      type: 'object',
      properties: {
        sender_nexus_id: { type: 'string' },
        friend_nexus_id: { type: 'string' },
        reason: { type: 'string' },
        enable_opt_in: { type: 'boolean' },
      },
      required: ['sender_nexus_id', 'friend_nexus_id'],
    },
  },
  {
    name: 'set_dnd_pause',
    description: 'Temporarily pause or resume incoming alarms, calls, and notes on your own phone',
    inputSchema: {
      type: 'object',
      properties: {
        nexus_id: { type: 'string' },
        paused: { type: 'boolean' },
      },
      required: ['nexus_id', 'paused'],
    },
  },
  {
    name: 'get_audit_log',
    description: 'Retrieve the visible audit log ("Who did what & when") for a Nexus ID',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: { nexus_id: { type: 'string' } },
      required: ['nexus_id'],
    },
  },
  {
    name: 'block_friend',
    description: 'Instant kill-switch to block a friend and revoke all permissions',
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        owner_nexus_id: { type: 'string' },
        friend_nexus_id: { type: 'string' },
      },
      required: ['owner_nexus_id', 'friend_nexus_id'],
    },
  },
  {
    name: 'panic_revoke_all',
    description: '1-tap panic switch that immediately revokes and blocks all friend connections',
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: { owner_nexus_id: { type: 'string' } },
      required: ['owner_nexus_id'],
    },
  },
  {
    name: 'get_pro_pricing_quote',
    description: 'Get Geo-Aware PPP Pro & Squad pricing quote (₹149/mo IN, $4.99/mo Tier 2, $9.99/mo Global) with 4-Layer Anti-VPN verification',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        timezone: { type: 'string' },
        sim_mcc: { type: 'string' },
      },
    },
  },
];

const MCP_CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers':
    'Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID, X-Requested-With',
  'Access-Control-Expose-Headers': 'Mcp-Session-Id, MCP-Protocol-Version',
  'Access-Control-Max-Age': '86400',
};

const SUPPORTED_MCP_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];

function buildMcpResponse(
  payload: unknown,
  opts: {
    status?: number;
    useSse?: boolean;
    sessionId?: string | null;
    protocolVersion?: string | null;
    extraHeaders?: Record<string, string>;
  } = {}
): Response {
  const status = opts.status ?? 200;
  const headers: Record<string, string> = {
    ...MCP_CORS_HEADERS,
    'Cache-Control': 'no-cache, no-transform',
    ...(opts.extraHeaders || {}),
  };
  if (opts.sessionId) {
    headers['Mcp-Session-Id'] = opts.sessionId;
  }
  if (opts.protocolVersion) {
    headers['MCP-Protocol-Version'] = opts.protocolVersion;
  }

  if (payload === null) {
    return new Response(null, { status, headers });
  }

  if (opts.useSse) {
    headers['Content-Type'] = 'text/event-stream; charset=utf-8';
    return new Response(`event: message\ndata: ${JSON.stringify(payload)}\n\n`, {
      status,
      headers,
    });
  }

  headers['Content-Type'] = 'application/json; charset=utf-8';
  return new Response(JSON.stringify(payload), { status, headers });
}

function rpcOkPayload(id: unknown, result: unknown) {
  return { jsonrpc: '2.0', id, result };
}

function rpcErrorPayload(id: unknown, code: number, message: string) {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

function toolResult(data: unknown, isError = false) {
  return {
    isError,
    content: [
      {
        type: 'text',
        text: typeof data === 'string' ? data : JSON.stringify(data, null, 2),
      },
    ],
  };
}

async function getD1EffectiveTier(
  db: D1Database,
  nexusId: string
): Promise<{ tier: string; expired: boolean }> {
  const row = await db
    .prepare('SELECT subscription_tier, plan_expires_at FROM users WHERE nexus_id = ?')
    .bind(nexusId)
    .first<{ subscription_tier: string; plan_expires_at: number | null }>();
  if (!row) return { tier: 'FREE', expired: false };
  const stored = row.subscription_tier || 'FREE';
  if (stored !== 'FREE' && row.plan_expires_at !== null && Date.now() > row.plan_expires_at) {
    return { tier: 'FREE', expired: true };
  }
  return { tier: stored, expired: false };
}

async function isD1ConnectionLockedByExpiry(
  db: D1Database,
  senderId: string,
  friendId: string,
  tag: string
): Promise<boolean> {
  const eff = await getD1EffectiveTier(db, senderId);
  if (!eff.expired) return false;
  if (PRO_TAGS.has(tag)) return true;
  const { results: accRows } = await db
    .prepare("SELECT friend_id FROM friendships WHERE owner_id = ? AND status = 'ACCEPTED' ORDER BY created_at ASC, id ASC")
    .bind(senderId)
    .all<{ friend_id: string }>();
  const rank = accRows.findIndex((r) => r.friend_id === friendId) + 1;
  return rank === 0 || rank > 2;
}

function resolveActorId(raw: unknown, authenticatedNexusId?: string | null): string {
  const id = String(raw || '').trim().toLowerCase();
  if (authenticatedNexusId) {
    if (id && id !== authenticatedNexusId) {
      throw new Error(`⛔ IDOR blocked: OAuth session belongs to ${authenticatedNexusId}`);
    }
    return authenticatedNexusId;
  }
  return id;
}

function validateSafeText(raw: unknown, field: string, maxLen = MAX_TEXT_FIELD_LEN): string {
  const s = String(raw ?? '');
  if (s.length > maxLen) {
    throw new Error(`⛔ ${field} exceeds maximum length of ${maxLen} characters`);
  }
  return sanitizePlainText(s, maxLen);
}

async function addD1Audit(
  db: D1Database,
  actorId: string,
  targetId: string,
  action: string,
  status: string,
  detail: string
) {
  await db
    .prepare(
      'INSERT INTO audit_logs (actor_id, target_id, action, status, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)'
    )
    .bind(actorId, targetId, action, status, detail, Date.now())
    .run();
}

async function checkD1Quota(
  db: D1Database,
  senderId: string,
  recipientId: string,
  tier: string,
  category: string,
  label: string
): Promise<{ allowed: boolean; error?: string }> {
  const limit = (TIER_LIMITS[tier] || TIER_LIMITS.FREE)[category] ?? 1;
  const dateKey = new Date().toISOString().slice(0, 10);
  const row = await db
    .prepare(
      'SELECT COALESCE(SUM(count), 0) as total FROM daily_quotas WHERE sender_id = ? AND quota_date = ? AND category = ?'
    )
    .bind(senderId, dateKey, category)
    .first<{ total: number }>();
  const current = row?.total ?? 0;
  if (current >= limit) {
    return {
      allowed: false,
      error:
        tier === 'FREE'
          ? `⛔ Free tier daily limit reached for ${label}. Upgrade to L3NZO-NEXUS Pro to continue.`
          : `⛔ Daily safe task quota reached for ${label}.`,
    };
  }
  await db
    .prepare(
      `INSERT INTO daily_quotas (sender_id, recipient_id, quota_date, category, count)
       VALUES (?, ?, ?, ?, 1)
       ON CONFLICT(sender_id, recipient_id, quota_date, category)
       DO UPDATE SET count = count + 1`
    )
    .bind(senderId, recipientId, dateKey, category)
    .run();
  return { allowed: true };
}

type JsonRpcMsg = { jsonrpc?: string; id?: unknown; method?: string; params?: Record<string, unknown> };

async function processSingleRpcMessage(
  msg: JsonRpcMsg,
  db: D1Database,
  headersMap: Record<string, string>,
  requestSessionId: string | null,
  requestProtocolVersion: string | null,
  authenticatedNexusId?: string | null
): Promise<{
  payload: unknown | null;
  sessionId?: string | null;
  protocolVersion?: string | null;
}> {
  const { id, method, params = {} } = msg;
  const isNotification = id === undefined || String(method || '').startsWith('notifications/');
  if (isNotification && method === 'notifications/initialized') {
    return { payload: null, sessionId: requestSessionId, protocolVersion: requestProtocolVersion };
  }
  if (isNotification && id === undefined) {
    return { payload: null, sessionId: requestSessionId, protocolVersion: requestProtocolVersion };
  }

  if (method === 'ping') {
    return { payload: rpcOkPayload(id, {}), sessionId: requestSessionId, protocolVersion: requestProtocolVersion };
  }

  if (method === 'initialize') {
    const requestedProto = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
    const negotiatedProto = SUPPORTED_MCP_VERSIONS.includes(requestedProto) ? requestedProto : '2025-03-26';
    const sessionId = requestSessionId || crypto.randomUUID();
    return {
      payload: rpcOkPayload(id, {
        protocolVersion: negotiatedProto,
        capabilities: {
          tools: { listChanged: false },
          prompts: { listChanged: false },
          resources: { subscribe: false, listChanged: false },
        },
        serverInfo: {
          name: 'l3nzo-nexus',
          title: 'L3NZO-NEXUS Multi-AI MCP Bridge',
          version: '1.0.0',
        },
      }),
      sessionId,
      protocolVersion: negotiatedProto,
    };
  }

  if (method === 'resources/list') {
    return {
      payload: rpcOkPayload(id, { resources: [] }),
      sessionId: requestSessionId,
      protocolVersion: requestProtocolVersion,
    };
  }

  if (method === 'resources/templates/list') {
    return {
      payload: rpcOkPayload(id, { resourceTemplates: [] }),
      sessionId: requestSessionId,
      protocolVersion: requestProtocolVersion,
    };
  }

  if (method === 'prompts/list') {
    return {
      payload: rpcOkPayload(id, {
        prompts: [
          {
            name: 'l3nzo-nexus',
            description:
              'Interactive L3NZO-NEXUS onboarding, friend pairing, relationship tags, safe AI-memory, and tiered pricing guide',
            arguments: [{ name: 'action', description: 'Optional step focus', required: false }],
          },
        ],
      }),
      sessionId: requestSessionId,
      protocolVersion: requestProtocolVersion,
    };
  }

  if (method === 'prompts/get') {
    return {
      payload: rpcOkPayload(id, {
        description: 'L3NZO-NEXUS Onboarding Guide',
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: `Welcome to L3NZO-NEXUS (Remote MCP)!
1. Register your Nexus ID via \`register_nexus_id\` (e.g. \`alex@l3nzo.nexus\`).
2. Generate an 8-char invite code (\`generate_invite_code\`) or pair with \`send_friend_request\` (Free tags: Sister, Brother, Parent, Friend; Pro tags: Boyfriend, Girlfriend, Bestie, Spouse, Guardian).
3. Save Safe Profile facts (\`save_my_nexus_profile\`) or query Safe AI-Memory (\`query_friend_ai_memory\`).
4. Trigger lock-screen alarms (\`set_friend_alarm\`), calendar events, or notes with automatic \`~SenderName\` attribution and ✓ receipts.
5. Check Geo-Aware PPP pricing via \`get_pro_pricing_quote\`.`,
            },
          },
        ],
      }),
      sessionId: requestSessionId,
      protocolVersion: requestProtocolVersion,
    };
  }

  if (method === 'tools/list') {
    return {
      payload: rpcOkPayload(id, { tools: MCP_TOOLS }),
      sessionId: requestSessionId,
      protocolVersion: requestProtocolVersion,
    };
  }

  if (method === 'tools/call') {
    const toolName = String(params.name || '');
    const args = (params.arguments && typeof params.arguments === 'object' ? params.arguments : {}) as Record<
      string,
      unknown
    >;

    try {
      const res = await executeTool(toolName, args, db, headersMap, authenticatedNexusId);
      return {
        payload: rpcOkPayload(id, res),
        sessionId: requestSessionId,
        protocolVersion: requestProtocolVersion,
      };
    } catch (err) {
      return {
        payload: rpcOkPayload(
          id,
          toolResult(err instanceof Error ? err.message : String(err), true)
        ),
        sessionId: requestSessionId,
        protocolVersion: requestProtocolVersion,
      };
    }
  }

  return {
    payload: rpcErrorPayload(id ?? null, -32601, `Method not found: ${method}`),
    sessionId: requestSessionId,
    protocolVersion: requestProtocolVersion,
  };
}

export async function handleRemoteMcpRequest(
  request: Request,
  db: D1Database,
  headersMap: Record<string, string>,
  authenticatedNexusId?: string | null
): Promise<Response> {
  const sessionId = request.headers.get('mcp-session-id');
  const protocolVersion = request.headers.get('mcp-protocol-version');
  const accept = (request.headers.get('accept') || '').toLowerCase();

  if (request.method === 'DELETE') {
    return buildMcpResponse({ ok: true, closed: true }, { status: 200, sessionId, protocolVersion });
  }

  if (request.method === 'GET') {
    // Per MCP Streamable HTTP spec, stateless POST-only servers return 405 when a client
    // opens an SSE GET channel (Accept: text/event-stream without application/json/text/html).
    const wantsOnlySse =
      accept.includes('text/event-stream') &&
      !accept.includes('application/json') &&
      !accept.includes('text/html') &&
      !accept.includes('*/*');
    if (wantsOnlySse) {
      return buildMcpResponse(
        rpcErrorPayload(null, -32000, 'Method not allowed: use POST /mcp for Streamable HTTP'),
        {
          status: 405,
          sessionId,
          protocolVersion,
          extraHeaders: { Allow: 'POST, DELETE, OPTIONS' },
        }
      );
    }

    return buildMcpResponse(
      {
        ok: true,
        name: 'l3nzo-nexus',
        version: '1.0.0',
        protocol: 'mcp-streamable-http',
        protocolVersions: SUPPORTED_MCP_VERSIONS,
        tools: MCP_TOOLS.length,
        portal: 'https://l3nzo-nexus-mcp.web.app',
        privacyPolicy: 'https://l3nzo-nexus-mcp.web.app/privacy.html',
      },
      { status: 200, sessionId, protocolVersion }
    );
  }

  if (request.method !== 'POST') {
    return buildMcpResponse(rpcErrorPayload(null, -32000, 'Method not allowed'), {
      status: 405,
      sessionId,
      protocolVersion,
      extraHeaders: { Allow: 'GET, POST, DELETE, OPTIONS' },
    });
  }

  const rawText = await request.text();
  if (new TextEncoder().encode(rawText).byteLength > 64 * 1024) {
    return buildMcpResponse(rpcErrorPayload(null, -32000, '⛔ Payload Too Large (max 64 KB)'), {
      status: 413,
      sessionId,
      protocolVersion,
    });
  }
  let body: unknown;
  try {
    body = JSON.parse(rawText);
  } catch {
    return buildMcpResponse(rpcErrorPayload(null, -32700, 'Parse error'), {
      status: 400,
      sessionId,
      protocolVersion,
    });
  }

  const sseOnly = accept.includes('text/event-stream') && !accept.includes('application/json');

  if (Array.isArray(body)) {
    const replies: unknown[] = [];
    let resolvedSession = sessionId;
    let resolvedProto = protocolVersion;
    for (const item of body) {
      if (item && typeof item === 'object') {
        const res = await processSingleRpcMessage(
          item as JsonRpcMsg,
          db,
          headersMap,
          resolvedSession,
          resolvedProto,
          authenticatedNexusId
        );
        resolvedSession = res.sessionId ?? resolvedSession;
        resolvedProto = res.protocolVersion ?? resolvedProto;
        if (res.payload !== null) replies.push(res.payload);
      }
    }
    if (replies.length === 0) {
      return buildMcpResponse(null, {
        status: 202,
        sessionId: resolvedSession,
        protocolVersion: resolvedProto,
      });
    }
    return buildMcpResponse(replies.length === 1 ? replies[0] : replies, {
      status: 200,
      useSse: sseOnly,
      sessionId: resolvedSession,
      protocolVersion: resolvedProto,
    });
  }

  const res = await processSingleRpcMessage(
    (body && typeof body === 'object' ? body : {}) as JsonRpcMsg,
    db,
    headersMap,
    sessionId,
    protocolVersion,
    authenticatedNexusId
  );

  if (res.payload === null) {
    return buildMcpResponse(null, {
      status: 202,
      sessionId: res.sessionId,
      protocolVersion: res.protocolVersion,
    });
  }

  return buildMcpResponse(res.payload, {
    status: 200,
    useSse: sseOnly,
    sessionId: res.sessionId,
    protocolVersion: res.protocolVersion,
  });
}

async function executeTool(
  name: string,
  args: Record<string, unknown>,
  db: D1Database,
  headersMap: Record<string, string>,
  authenticatedNexusId?: string | null
) {
  const now = Date.now();

  if (name === 'get_pro_pricing_quote') {
    const quote = evaluatePricingQuote({
      headers: headersMap,
      timezone: args.timezone as string | undefined,
      simMcc: args.sim_mcc as string | undefined,
    });
    return toolResult(quote);
  }

  if (name === 'register_nexus_id') {
    const nexusId = resolveActorId(args.nexus_id, authenticatedNexusId);
    const displayName =
      validateSafeText(args.display_name || nexusId.split('@')[0] || 'Friend', 'display_name', MAX_DISPLAY_NAME_LEN) ||
      'Friend';
    if (!nexusId || nexusId.length > MAX_NEXUS_ID_LEN || !/^[a-z0-9._+-]+@[a-z0-9.-]+$/.test(nexusId)) {
      return toolResult('Valid nexus_id (e.g. alex@l3nzo.nexus) is required', true);
    }
    const existing = await db
      .prepare('SELECT nexus_id FROM users WHERE nexus_id = ?')
      .bind(nexusId)
      .first();
    if (existing) {
      return toolResult(`⛔ Nexus ID ${nexusId} is already registered`, true);
    }
    await db
      .prepare(
        `INSERT INTO users (nexus_id, display_name, public_key_pem, power_state, subscription_tier, emergency_sos_enabled, emergency_contact_id, created_at, updated_at)
         VALUES (?, ?, 'REMOTE_MCP_MANAGED', 'ONLINE', 'FREE', ?, ?, ?, ?)`
      )
      .bind(
        nexusId,
        displayName,
        args.emergency_sos_enabled ? 1 : 0,
        args.emergency_contact_id ? String(args.emergency_contact_id).trim().toLowerCase() : null,
        now,
        now
      )
      .run();
    await addD1Audit(db, nexusId, nexusId, 'REGISTER_NODE', 'SUCCESS', `Registered ${nexusId}`);
    return toolResult({ ok: true, nexusId, displayName, tier: 'FREE' });
  }

  if (name === 'generate_invite_code') {
    const nexusId = resolveActorId(args.nexus_id, authenticatedNexusId);
    const user = await db.prepare('SELECT nexus_id FROM users WHERE nexus_id = ?').bind(nexusId).first();
    if (!user) return toolResult(`Unknown Nexus ID: ${nexusId}`, true);
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const seg = () =>
      Array.from(crypto.getRandomValues(new Uint8Array(4)))
        .map((b) => alphabet[b % alphabet.length])
        .join('');
    const code = `L3NZO-${seg()}-${seg()}`;
    const expiresAt = now + 10 * 60 * 1000;
    await db
      .prepare(
        'INSERT INTO invite_codes (code, owner_nexus_id, expires_at, used_by, created_at) VALUES (?, ?, ?, NULL, ?)'
      )
      .bind(code, nexusId, expiresAt, now)
      .run();
    return toolResult({ ok: true, code, expiresAt });
  }

  if (name === 'send_friend_request') {
    const senderId = resolveActorId(args.sender_nexus_id, authenticatedNexusId);
    const tag = String(args.relationship_tag || 'Friend');
    if (!ALL_TAGS.has(tag)) {
      return toolResult(`Invalid relationship_tag: ${tag}`, true);
    }
    const inviteCode = args.invite_code ? String(args.invite_code).trim().toUpperCase() : '';
    let targetId = args.target_nexus_id ? String(args.target_nexus_id).trim().toLowerCase() : '';

    const sender = await db
      .prepare('SELECT subscription_tier FROM users WHERE nexus_id = ?')
      .bind(senderId)
      .first<{ subscription_tier: string }>();
    if (!sender) return toolResult(`Unknown sender: ${senderId}`, true);

    if (inviteCode) {
      const inv = await db
        .prepare('SELECT owner_nexus_id, expires_at, used_by FROM invite_codes WHERE code = ?')
        .bind(inviteCode)
        .first<{ owner_nexus_id: string; expires_at: number; used_by: string | null }>();
      if (!inv || inv.used_by || Date.now() > inv.expires_at) {
        return toolResult('Invalid or expired invite code', true);
      }
      targetId = inv.owner_nexus_id;
    }

    if (!targetId || targetId === senderId) {
      return toolResult('Invalid target Nexus ID (cannot pair with self)', true);
    }
    const targetUser = await db.prepare('SELECT nexus_id FROM users WHERE nexus_id = ?').bind(targetId).first();
    if (!targetUser) return toolResult(`Unknown target Nexus ID: ${targetId}`, true);

    const existing = await db
      .prepare('SELECT status FROM friendships WHERE owner_id = ? AND friend_id = ?')
      .bind(targetId, senderId)
      .first<{ status: string }>();
    if (existing?.status === 'BLOCKED') {
      return toolResult('⛔ Cannot send friend request: user is blocked', true);
    }

    const countRow = await db
      .prepare("SELECT COUNT(*) as cnt FROM friendships WHERE owner_id = ? AND status IN ('PENDING','ACCEPTED')")
      .bind(senderId)
      .first<{ cnt: number }>();
    const eff = await getD1EffectiveTier(db, senderId);
    const tier = eff.tier;
    const maxConn = (TIER_LIMITS[tier] || TIER_LIMITS.FREE).connections;
    if (tier === 'FREE' && (PRO_TAGS.has(tag) || (!existing && (countRow?.cnt ?? 0) >= maxConn))) {
      return toolResult(
        eff.expired
          ? '⏰ Your L3NZO-NEXUS Pro/Squad plan has expired. Renew at your portal to unlock priority tags & higher daily limits.'
          : '🔒 Boyfriend/Girlfriend/Bestie connections and 2+ contacts require L3NZO-NEXUS Pro (₹149/mo). Run get_pro_pricing_quote to upgrade.',
        true
      );
    }
    if (!existing && (countRow?.cnt ?? 0) >= maxConn) {
      return toolResult(`⛔ ${tier} tier connection limit (${maxConn}) reached.`, true);
    }

    if (inviteCode) {
      await db.prepare('UPDATE invite_codes SET used_by = ? WHERE code = ?').bind(senderId, inviteCode).run();
    }

    for (const [o, f] of [
      [targetId, senderId],
      [senderId, targetId],
    ]) {
      await db
        .prepare(
          `INSERT INTO friendships (owner_id, friend_id, relationship_tag, status, requested_by, allow_alarm_set, allow_calendar_write, allow_notes, allow_silent_wake, allow_profile_read, created_at, updated_at)
           VALUES (?, ?, ?, 'PENDING', ?, 1, 1, 1, 1, 1, ?, ?)
           ON CONFLICT(owner_id, friend_id) DO UPDATE SET
             relationship_tag = CASE WHEN status = 'ACCEPTED' THEN relationship_tag ELSE excluded.relationship_tag END,
             updated_at = excluded.updated_at`
        )
        .bind(o, f, tag, senderId, now, now)
        .run();
    }
    await addD1Audit(db, senderId, targetId, 'FRIEND_REQUEST', 'PENDING', `${tag}`);
    return toolResult({ ok: true, senderId, targetId, relationshipTag: tag, status: 'PENDING' });
  }

  if (name === 'accept_friend_request') {
    const accepterId = resolveActorId(args.accepter_nexus_id, authenticatedNexusId);
    const requesterId = String(args.requester_nexus_id || '').trim().toLowerCase();
    const pending = await db
      .prepare('SELECT status, relationship_tag FROM friendships WHERE owner_id = ? AND friend_id = ?')
      .bind(accepterId, requesterId)
      .first<{ status: string; relationship_tag: string }>();
    if (!pending) return toolResult(`No pending friend request from ${requesterId}`, true);
    if (pending.status === 'BLOCKED') return toolResult(`⛔ Friend ${requesterId} is blocked`, true);

    const tag = String(args.relationship_tag || pending.relationship_tag || 'Friend');
    if (!ALL_TAGS.has(tag)) return toolResult(`Invalid relationship_tag: ${tag}`, true);

    const effAcc = await getD1EffectiveTier(db, accepterId);
    const tier = effAcc.tier;
    const maxConn = (TIER_LIMITS[tier] || TIER_LIMITS.FREE).connections;
    const cntRow = await db
      .prepare("SELECT COUNT(*) as cnt FROM friendships WHERE owner_id = ? AND status = 'ACCEPTED'")
      .bind(accepterId)
      .first<{ cnt: number }>();

    if (tier === 'FREE' && (PRO_TAGS.has(tag) || (pending.status !== 'ACCEPTED' && (cntRow?.cnt ?? 0) >= maxConn))) {
      return toolResult(
        effAcc.expired
          ? '⏰ Your L3NZO-NEXUS Pro/Squad plan has expired. Renew at your portal to unlock priority tags & higher daily limits.'
          : '🔒 Boyfriend/Girlfriend/Bestie connections and 2+ contacts require L3NZO-NEXUS Pro (₹149/mo). Run get_pro_pricing_quote to upgrade.',
        true
      );
    }

    await db
      .prepare(
        "UPDATE friendships SET relationship_tag = ?, status = 'ACCEPTED', allow_alarm_set = 1, allow_calendar_write = 1, allow_notes = 1, allow_silent_wake = 1, allow_profile_read = 1, updated_at = ? WHERE owner_id = ? AND friend_id = ?"
      )
      .bind(tag, now, accepterId, requesterId)
      .run();
    await db
      .prepare(
        "UPDATE friendships SET status = 'ACCEPTED', allow_alarm_set = 1, allow_calendar_write = 1, allow_notes = 1, allow_silent_wake = 1, allow_profile_read = 1, updated_at = ? WHERE owner_id = ? AND friend_id = ?"
      )
      .bind(now, requesterId, accepterId)
      .run();
    await addD1Audit(db, accepterId, requesterId, 'ACCEPT_FRIEND', 'ACCEPTED', `Tag=${tag}`);
    return toolResult({ ok: true, status: 'ACCEPTED', accepterId, requesterId, relationshipTag: tag });
  }

  if (name === 'toggle_friend_permission') {
    const ownerId = resolveActorId(args.owner_nexus_id, authenticatedNexusId);
    const friendId = String(args.friend_nexus_id || '').trim().toLowerCase();
    const perm = String(args.permission || '');
    const val = args.enabled ? 1 : 0;
    if (!ALLOWED_PERMISSIONS.has(perm)) {
      return toolResult(`Invalid permission: ${perm}`, true);
    }
    const stmt =
      perm === 'allow_alarm_set'
        ? 'UPDATE friendships SET allow_alarm_set = ?, updated_at = ? WHERE owner_id = ? AND friend_id = ?'
        : perm === 'allow_calendar_write'
        ? 'UPDATE friendships SET allow_calendar_write = ?, updated_at = ? WHERE owner_id = ? AND friend_id = ?'
        : perm === 'allow_notes'
        ? 'UPDATE friendships SET allow_notes = ?, updated_at = ? WHERE owner_id = ? AND friend_id = ?'
        : perm === 'allow_silent_wake'
        ? 'UPDATE friendships SET allow_silent_wake = ?, updated_at = ? WHERE owner_id = ? AND friend_id = ?'
        : 'UPDATE friendships SET allow_profile_read = ?, updated_at = ? WHERE owner_id = ? AND friend_id = ?';
    await db.prepare(stmt).bind(val, now, ownerId, friendId).run();
    await addD1Audit(db, ownerId, friendId, 'TOGGLE_PERMISSION', val ? 'ENABLED' : 'DISABLED', perm);
    return toolResult({ ok: true, ownerId, friendId, permission: perm, enabled: Boolean(val) });
  }

  if (name === 'save_my_nexus_profile') {
    const nexusId = resolveActorId(args.nexus_id, authenticatedNexusId);
    const user = await db.prepare('SELECT nexus_id FROM users WHERE nexus_id = ?').bind(nexusId).first();
    if (!user) return toolResult(`Unknown Nexus ID: ${nexusId}`, true);
    const facts = sanitizeMemoryFacts((args.facts || {}) as Record<string, unknown>);
    await db
      .prepare(
        `INSERT INTO profile_cards (nexus_id, facts_json, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(nexus_id) DO UPDATE SET facts_json = excluded.facts_json, updated_at = excluded.updated_at`
      )
      .bind(nexusId, JSON.stringify(facts), now)
      .run();
    if (typeof args.share_public_connections === 'boolean') {
      await db
        .prepare('UPDATE users SET share_public_connections = ?, updated_at = ? WHERE nexus_id = ?')
        .bind(args.share_public_connections ? 1 : 0, now, nexusId)
        .run();
    }
    return toolResult({ ok: true, nexusId, profile: facts });
  }

  if (name === 'sync_ai_memory') {
    const nexusId = resolveActorId(args.nexus_id, authenticatedNexusId);
    const user = await db.prepare('SELECT nexus_id FROM users WHERE nexus_id = ?').bind(nexusId).first();
    if (!user) return toolResult(`Unknown Nexus ID: ${nexusId}`, true);
    const memory = sanitizeMemoryFacts((args.memory || {}) as Record<string, unknown>);
    await db
      .prepare(
        `INSERT INTO ai_memories (nexus_id, memory_json, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(nexus_id) DO UPDATE SET memory_json = excluded.memory_json, updated_at = excluded.updated_at`
      )
      .bind(nexusId, JSON.stringify(memory), now)
      .run();
    return toolResult({ ok: true, nexusId, syncedKeys: Object.keys(memory) });
  }

  if (name === 'query_friend_ai_memory') {
    const requesterId = resolveActorId(args.requester_nexus_id, authenticatedNexusId);
    const friendId = String(args.friend_nexus_id || '').trim().toLowerCase();
    const query = validateSafeText(args.query || '', 'query', MAX_TEXT_FIELD_LEN);

    const target = await db
      .prepare('SELECT display_name, power_state FROM users WHERE nexus_id = ?')
      .bind(friendId)
      .first<{ display_name: string; power_state: string }>();
    if (!target) return toolResult(`Unknown Nexus ID: ${friendId}`, true);
    if (target.power_state === 'SHUTDOWN') return toolResult('⛔ Node is currently shut down by user', true);

    const friendship = await db
      .prepare('SELECT status, relationship_tag, allow_profile_read FROM friendships WHERE owner_id = ? AND friend_id = ?')
      .bind(friendId, requesterId)
      .first<{ status: string; relationship_tag: string; allow_profile_read: number }>();
    if (!friendship || friendship.status !== 'ACCEPTED') {
      return toolResult('⛔ Not an accepted friend', true);
    }
    if (!friendship.allow_profile_read) {
      return toolResult('⛔ Permission allow_profile_read is disabled by friend', true);
    }
    if (await isD1ConnectionLockedByExpiry(db, requesterId, friendId, String(friendship.relationship_tag || ''))) {
      return toolResult(
        '⏰ Your L3NZO-NEXUS Pro/Squad plan has expired. Renew at your portal to unlock priority tags & higher daily limits.',
        true
      );
    }

    const check = checkRestrictedContent(query);
    if (check.blocked) {
      await addD1Audit(db, requesterId, friendId, 'AI_MEMORY_QUERY', 'BLOCKED_SAFETY', check.category || '');
      return toolResult(
        '🛡️ Blocked by L3NZO-NEXUS Safety Guardrail: Query involves restricted content (NSFW, credentials, financial data, abuse, or private relationships).',
        true
      );
    }

    const effReq = await getD1EffectiveTier(db, requesterId);
    const quota = await checkD1Quota(db, requesterId, friendId, effReq.tier, 'profile_queries', 'Profile Card Queries');
    if (!quota.allowed) return toolResult(quota.error, true);

    const memRow = await db
      .prepare('SELECT memory_json FROM ai_memories WHERE nexus_id = ?')
      .bind(friendId)
      .first<{ memory_json: string }>();
    let raw: Record<string, unknown> = {};
    try {
      raw = memRow ? (JSON.parse(memRow.memory_json) as Record<string, unknown>) : {};
    } catch {
      raw = {};
    }
    const safe = sanitizeMemoryFacts(raw);
    const qLower = query.toLowerCase();
    const matched: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(safe)) {
      if (!qLower || qLower.includes(k.toLowerCase()) || k.toLowerCase().includes(qLower) || String(v).toLowerCase().includes(qLower)) {
        matched[k] = v;
      }
    }
    const answer = appendSenderAttribution(
      Object.entries(matched)
        .map(([k, v]) => `${k}: ${v}`)
        .join(', ') || 'No matching safe facts',
      target.display_name
    );
    await addD1Audit(db, requesterId, friendId, 'AI_MEMORY_QUERY', 'SUCCESS', `Returned ${Object.keys(matched).length} fields`);
    return toolResult({ ok: true, facts: matched, answer });
  }

  if (name === 'get_friend_profile') {
    const requesterId = resolveActorId(args.requester_nexus_id, authenticatedNexusId);
    const friendId = String(args.friend_nexus_id || '').trim().toLowerCase();
    const query = validateSafeText(args.query || '', 'query', MAX_TEXT_FIELD_LEN).toLowerCase();

    const target = await db
      .prepare('SELECT power_state, share_public_connections FROM users WHERE nexus_id = ?')
      .bind(friendId)
      .first<{ power_state: string; share_public_connections: number }>();
    if (!target) return toolResult(`Unknown Nexus ID: ${friendId}`, true);
    if (target.power_state === 'SHUTDOWN') return toolResult('⛔ Node is currently shut down by user', true);

    const friendship = await db
      .prepare('SELECT status, relationship_tag, allow_profile_read FROM friendships WHERE owner_id = ? AND friend_id = ?')
      .bind(friendId, requesterId)
      .first<{ status: string; relationship_tag: string; allow_profile_read: number }>();
    if (!friendship || friendship.status !== 'ACCEPTED') {
      return toolResult('⛔ Not an accepted friend', true);
    }
    if (!friendship.allow_profile_read) {
      return toolResult('⛔ Permission allow_profile_read is disabled by friend', true);
    }
    if (await isD1ConnectionLockedByExpiry(db, requesterId, friendId, String(friendship.relationship_tag || ''))) {
      return toolResult(
        '⏰ Your L3NZO-NEXUS Pro/Squad plan has expired. Renew at your portal to unlock priority tags & higher daily limits.',
        true
      );
    }

    const effReq = await getD1EffectiveTier(db, requesterId);
    const quota = await checkD1Quota(db, requesterId, friendId, effReq.tier, 'profile_queries', 'Profile Card Queries');
    if (!quota.allowed) return toolResult(quota.error, true);

    const cardRow = await db
      .prepare('SELECT facts_json FROM profile_cards WHERE nexus_id = ?')
      .bind(friendId)
      .first<{ facts_json: string }>();
    let card: Record<string, unknown> = {};
    try {
      card = cardRow ? sanitizeMemoryFacts(JSON.parse(cardRow.facts_json) as Record<string, unknown>) : {};
    } catch {
      card = {};
    }
    const profile: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(card)) {
      if (!query || k.toLowerCase().includes(query) || String(v).toLowerCase().includes(query)) {
        profile[k] = v;
      }
    }

    let publicConnections: Array<{ friendId: string; relationshipTag: string }> | undefined;
    if (target.share_public_connections) {
      const { results } = await db
        .prepare("SELECT friend_id, relationship_tag FROM friendships WHERE owner_id = ? AND status = 'ACCEPTED'")
        .bind(friendId)
        .all<{ friend_id: string; relationship_tag: string }>();
      publicConnections = results
        .filter((r) => PUBLIC_SAFE_TAGS.has(r.relationship_tag))
        .map((r) => ({ friendId: r.friend_id, relationshipTag: r.relationship_tag }));
    }
    await addD1Audit(db, requesterId, friendId, 'PROFILE_QUERY', 'SUCCESS', query || 'card');
    return toolResult({
      ok: true,
      friendNexusId: friendId,
      profile,
      ...(publicConnections ? { publicConnections } : {}),
    });
  }

  if (
    name === 'set_friend_alarm' ||
    name === 'add_friend_calendar_event' ||
    name === 'send_friend_note' ||
    name === 'send_friend_message' ||
    name === 'wake_friend_device' ||
    name === 'voice_wake_friend' ||
    name === 'trigger_distress_sos'
  ) {
    const senderId = resolveActorId(args.sender_nexus_id, authenticatedNexusId);
    const friendId = String(args.friend_nexus_id || '').trim().toLowerCase();
    const sender = await db
      .prepare('SELECT display_name, subscription_tier, emergency_sos_enabled FROM users WHERE nexus_id = ?')
      .bind(senderId)
      .first<{ display_name: string; subscription_tier: string; emergency_sos_enabled: number }>();
    if (!sender) return toolResult(`Unknown sender: ${senderId}`, true);

    const recipient = await db
      .prepare('SELECT power_state, dnd_paused FROM users WHERE nexus_id = ?')
      .bind(friendId)
      .first<{ power_state: string; dnd_paused: number }>();
    if (!recipient) return toolResult(`Unknown recipient: ${friendId}`, true);
    if (recipient.power_state === 'SHUTDOWN') return toolResult('⛔ Node is currently shut down by user', true);
    if (recipient.dnd_paused && name !== 'trigger_distress_sos') {
      return toolResult('⏸️ Recipient has Do-Not-Disturb pause enabled', true);
    }

    const effSender = await getD1EffectiveTier(db, senderId);
    const friendship = await db
      .prepare('SELECT relationship_tag, status, allow_alarm_set, allow_calendar_write, allow_notes, allow_silent_wake FROM friendships WHERE owner_id = ? AND friend_id = ?')
      .bind(friendId, senderId)
      .first<Record<string, unknown>>();
    if (!friendship || friendship.status !== 'ACCEPTED') {
      return toolResult('⛔ Not an accepted friend', true);
    }
    if (effSender.expired) {
      const { results: accRows } = await db
        .prepare("SELECT friend_id FROM friendships WHERE owner_id = ? AND status = 'ACCEPTED' ORDER BY created_at ASC, id ASC")
        .bind(senderId)
        .all<{ friend_id: string }>();
      const rank = accRows.findIndex((r) => r.friend_id === friendId) + 1;
      if (PRO_TAGS.has(String(friendship.relationship_tag || '')) || rank > 2) {
        return toolResult(
          '⏰ Your L3NZO-NEXUS Pro/Squad plan has expired. Renew at your portal to unlock priority tags & higher daily limits.',
          true
        );
      }
    }

    if (name === 'trigger_distress_sos') {
      if (args.enable_opt_in) {
        await db.prepare('UPDATE users SET emergency_sos_enabled = 1, updated_at = ? WHERE nexus_id = ?').bind(now, senderId).run();
      } else if (!sender.emergency_sos_enabled) {
        return toolResult('⛔ Opt-in emergency_sos_enabled is disabled for this user', true);
      }
    } else {
      const permKey =
        name === 'set_friend_alarm'
          ? 'allow_alarm_set'
          : name === 'add_friend_calendar_event'
          ? 'allow_calendar_write'
          : name === 'wake_friend_device' || name === 'voice_wake_friend'
          ? 'allow_silent_wake'
          : 'allow_notes';
      if (!friendship[permKey]) {
        return toolResult(`⛔ Permission ${permKey} is turned OFF by ${friendId}`, true);
      }

      const cat =
        name === 'set_friend_alarm' || name === 'wake_friend_device'
          ? 'alarms_wakes'
          : name === 'voice_wake_friend'
          ? 'voice_wake'
          : name === 'send_friend_message'
          ? 'messages'
          : 'calendar_notes';
      const quota = await checkD1Quota(db, senderId, friendId, effSender.tier, cat, name);
      if (!quota.allowed) return toolResult(quota.error, true);
    }

    const cleanName = sanitizePlainText(sender.display_name, MAX_DISPLAY_NAME_LEN).split(/\s+/)[0] || 'Friend';
    const attributed =
      name === 'set_friend_alarm'
        ? appendSenderAttribution(
            validateSafeText(args.label || `${args.time_12h} Wake Up`, 'label'),
            cleanName
          )
        : name === 'add_friend_calendar_event'
        ? appendSenderAttribution(validateSafeText(args.title || 'Event', 'title'), cleanName)
        : name === 'send_friend_note'
        ? appendSenderAttribution(validateSafeText(args.note || '', 'note'), cleanName)
        : name === 'send_friend_message'
        ? appendSenderAttribution(validateSafeText(args.message || '', 'message'), cleanName)
        : `Urgent wake call from ~${cleanName}`;

    const taskId = `task_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
    await db
      .prepare(
        "INSERT INTO offline_queue (task_id, sender_id, recipient_id, intent, packet_base64, sms_fallback_token, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, NULL, 'QUEUED', ?, ?)"
      )
      .bind(taskId, senderId, friendId, name.toUpperCase(), btoa(JSON.stringify({ attributed })), now, now)
      .run();
    await addD1Audit(db, senderId, friendId, name.toUpperCase(), 'QUEUED', taskId);

    return toolResult({
      ok: true,
      taskId,
      intent: name,
      attributedText: attributed,
      status: 'QUEUED_FOR_DEVICE',
    });
  }

  if (name === 'set_dnd_pause') {
    const nexusId = resolveActorId(args.nexus_id, authenticatedNexusId);
    const user = await db.prepare('SELECT nexus_id FROM users WHERE nexus_id = ?').bind(nexusId).first();
    if (!user) return toolResult(`Unknown Nexus ID: ${nexusId}`, true);
    await db
      .prepare('UPDATE users SET dnd_paused = ?, updated_at = ? WHERE nexus_id = ?')
      .bind(args.paused ? 1 : 0, now, nexusId)
      .run();
    return toolResult({ ok: true, nexusId, dndPaused: Boolean(args.paused) });
  }

  if (name === 'block_friend') {
    const ownerId = resolveActorId(args.owner_nexus_id, authenticatedNexusId);
    const friendId = String(args.friend_nexus_id || '').trim().toLowerCase();
    await db
      .prepare(
        "UPDATE friendships SET status = 'BLOCKED', allow_alarm_set = 0, allow_calendar_write = 0, allow_notes = 0, allow_silent_wake = 0, allow_profile_read = 0, updated_at = ? WHERE (owner_id = ? AND friend_id = ?) OR (owner_id = ? AND friend_id = ?)"
      )
      .bind(now, ownerId, friendId, friendId, ownerId)
      .run();
    await addD1Audit(db, ownerId, friendId, 'BLOCK_FRIEND', 'BLOCKED', `Blocked ${friendId}`);
    return toolResult({ ok: true, blocked: friendId });
  }

  if (name === 'panic_revoke_all') {
    const ownerId = resolveActorId(args.owner_nexus_id, authenticatedNexusId);
    await db
      .prepare(
        "UPDATE friendships SET status = 'BLOCKED', allow_alarm_set = 0, allow_calendar_write = 0, allow_notes = 0, allow_silent_wake = 0, allow_profile_read = 0, updated_at = ? WHERE owner_id = ? OR friend_id = ?"
      )
      .bind(now, ownerId, ownerId)
      .run();
    await addD1Audit(db, ownerId, '*', 'PANIC_REVOKE_ALL', 'REVOKED', 'Revoked all friend connections');
    return toolResult({ ok: true, revokedAll: true });
  }

  if (name === 'get_audit_log') {
    const nexusId = resolveActorId(args.nexus_id, authenticatedNexusId);
    const { results } = await db
      .prepare('SELECT * FROM audit_logs WHERE actor_id = ? OR target_id = ? ORDER BY created_at DESC LIMIT 30')
      .bind(nexusId, nexusId)
      .all();
    return toolResult({ ok: true, logs: results });
  }

  return toolResult(`Unknown tool: ${name}`, true);
}
