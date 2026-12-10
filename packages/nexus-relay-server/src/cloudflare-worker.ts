/**
 * Cloudflare Workers + D1 Serverless Adapter for L3NZO-NEXUS Relay + Remote MCP (/mcp)
 * Free Tier: 100,000 requests/day + D1 5M reads / 100k writes/day = ₹0/month.
 */
import crypto from 'node:crypto';
import pricing from './pricing';
import { MAX_DISPLAY_NAME_LEN, MAX_NEXUS_ID_LEN, sanitizePlainText } from './sanitizer';
import { handleRemoteMcpRequest } from './worker-mcp';

const { computeServerOrderAmount, evaluatePricingQuote } = pricing as unknown as {
  computeServerOrderAmount: (
    tierKey: string,
    plan: unknown,
    cycle: unknown
  ) => {
    tier: string;
    currency: string;
    plan: string;
    cycle: string;
    amount: number;
    subunits: number;
    formatted: string;
  };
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

export interface WorkerEnv {
  DB: D1Database;
  NEXUS_SMS_SIGNING_SECRET?: string;
  NEXUS_ADMIN_MASTER_KEY?: string;
  PAYMENT_ENABLED?: string;
  RAZORPAY_KEY_ID?: string;
  RAZORPAY_KEY_SECRET?: string;
  RAZORPAY_WEBHOOK_SECRET?: string;
  LEMONSQUEEZY_WEBHOOK_SECRET?: string;
  NEXUS_PROMO_CODES?: string;
  RELAY_MODE?: string;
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

function isRestrictedPath(pathname: string): boolean {
  return (
    pathname.startsWith('/api/admin/') ||
    pathname.startsWith('/api/payments/') ||
    pathname === '/api/pricing/activate' ||
    pathname === '/api/pricing/redeem-promo'
  );
}

const MCP_CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers':
    'Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID, X-Requested-With, X-Nexus-Actor, X-Nexus-Timestamp, X-Nexus-Nonce, X-Nexus-Signature',
  'Access-Control-Expose-Headers': 'Mcp-Session-Id, MCP-Protocol-Version',
  'Access-Control-Max-Age': '86400',
};

const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'Cache-Control': 'no-store',
};

function buildCorsForRequest(request?: Request): Record<string, string> {
  if (!request) {
    return { ...MCP_CORS_HEADERS, ...SECURITY_HEADERS };
  }
  const url = new URL(request.url);
  if (isRestrictedPath(url.pathname)) {
    const origin = request.headers.get('Origin') || '';
    const out: Record<string, string> = {
      ...SECURITY_HEADERS,
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Max-Age': '86400',
    };
    if (isAllowedRestrictedOrigin(origin)) {
      out['Access-Control-Allow-Origin'] = origin;
      out['Vary'] = 'Origin';
    }
    return out;
  }
  return { ...MCP_CORS_HEADERS, ...SECURITY_HEADERS };
}

class WorkerHttpError extends Error {
  constructor(
    public readonly statusCode: number,
    message: string,
    public readonly code?: string
  ) {
    super(message);
  }
}

function json(data: unknown, status = 200, request?: Request, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...buildCorsForRequest(request),
      ...extraHeaders,
    },
  });
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function hmacSignHex(secret: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return toBase64Url(new Uint8Array(mac));
}

async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return toBase64Url(new Uint8Array(digest));
}

async function hashPinSalted(nexusId: string, pin: string): Promise<string> {
  return sha256Base64Url(`l3nzo-pin-v1:${nexusId}:${pin}`);
}

async function issueOAuthBearerToken(secret: string, nexusId: string): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const payloadObj = { sub: nexusId, iat: nowSec, exp: nowSec + 30 * 24 * 3600, scope: 'nexus:read nexus:write' };
  const payloadB64 = toBase64Url(new TextEncoder().encode(JSON.stringify(payloadObj)));
  const sig = await hmacSignHex(secret, payloadB64);
  return `nexus_tok.${payloadB64}.${sig}`;
}

async function verifyOAuthBearerToken(secret: string, token: string): Promise<string | null> {
  if (!secret) return null;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'nexus_tok') return null;
  const [, payloadB64, sig] = parts;
  const expected = await hmacSignHex(secret, payloadB64);
  if (!(await timingSafeEqualStrings(sig, expected))) return null;
  try {
    const pad = payloadB64.replace(/-/g, '+').replace(/_/g, '/');
    const jsonStr = atob(pad);
    const parsed = JSON.parse(jsonStr) as { sub?: string; exp?: number };
    if (!parsed.sub || !parsed.exp || Math.floor(Date.now() / 1000) > parsed.exp) return null;
    return parsed.sub;
  } catch {
    return null;
  }
}

async function timingSafeEqualStrings(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(a)),
    crypto.subtle.digest('SHA-256', enc.encode(b)),
  ]);
  const bytesA = new Uint8Array(hashA);
  const bytesB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

async function getSystemPowerState(db: D1Database): Promise<'ONLINE' | 'SHUTDOWN'> {
  try {
    const row = await db
      .prepare("SELECT setting_value FROM system_settings WHERE setting_key = 'system_power_state'")
      .first<{ setting_value: string }>();
    return row?.setting_value === 'SHUTDOWN' ? 'SHUTDOWN' : 'ONLINE';
  } catch {
    return 'ONLINE';
  }
}

function extractEdgeHeaders(request: Request): Record<string, string> {
  const headers: Record<string, string> = {};
  request.headers.forEach((v, k) => {
    headers[k.toLowerCase()] = v;
  });
  const cf = (request as unknown as { cf?: { country?: string; asn?: number } }).cf;
  if (cf?.country) {
    headers['cf-ipcountry'] = String(cf.country);
  }
  if (cf?.asn) {
    headers['cf-asn'] = `AS${cf.asn}`;
  }
  return headers;
}

const MAX_WORKER_BODY_BYTES = 64 * 1024;

async function readTextWithLimit(request: Request): Promise<string> {
  const contentLength = Number(request.headers.get('content-length') || 0);
  if (Number.isFinite(contentLength) && contentLength > MAX_WORKER_BODY_BYTES) {
    throw new WorkerHttpError(413, '⛔ Payload Too Large: Request body exceeds 64 KB limit', 'PAYLOAD_TOO_LARGE');
  }
  const raw = await request.text();
  if (new TextEncoder().encode(raw).byteLength > MAX_WORKER_BODY_BYTES) {
    throw new WorkerHttpError(413, '⛔ Payload Too Large: Request body exceeds 64 KB limit', 'PAYLOAD_TOO_LARGE');
  }
  return raw;
}

async function readJsonSafe<T = Record<string, unknown>>(request: Request): Promise<T | null> {
  const raw = await readTextWithLimit(request);
  if (!raw.trim()) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

async function computeNextExpiry(
  db: D1Database,
  nexusId: string,
  cycle: string
): Promise<number> {
  const now = Date.now();
  const row = await db
    .prepare('SELECT plan_expires_at FROM users WHERE nexus_id = ?')
    .bind(nexusId)
    .first<{ plan_expires_at: number | null }>();
  const base = Math.max(now, row?.plan_expires_at ?? 0);
  const c = String(cycle || '1m').toLowerCase();
  const days = c === '1y' || c === 'yearly' ? 365 : c === '3m' || c === 'quarterly' ? 90 : 30;
  return base + days * 24 * 60 * 60 * 1000;
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    try {
      return await handleWorkerRequest(request, env);
    } catch (err) {
      if (err instanceof WorkerHttpError) {
        return json(
          { ok: false, error: err.message, ...(err.code ? { code: err.code } : {}) },
          err.statusCode,
          request
        );
      }
      // Never leak raw stack traces, D1 schemas, or secret names to clients
      return json({ ok: false, error: 'Internal server error' }, 500, request);
    }
  },
};

async function handleWorkerRequest(request: Request, env: WorkerEnv): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      const origin = request.headers.get('Origin') || '';
      if (isRestrictedPath(url.pathname) && origin && !isAllowedRestrictedOrigin(origin)) {
        return new Response(null, { status: 403, headers: SECURITY_HEADERS });
      }
      return new Response(null, {
        status: 204,
        headers: buildCorsForRequest(request),
      });
    }

    if (request.method === 'GET' && url.pathname === '/.well-known/mcp.json') {
      return json({
        $schema: 'https://modelcontextprotocol.io/schemas/mcp-manifest.json',
        name: 'l3nzo-nexus',
        displayName: 'L3NZO-NEXUS Universal Multi-AI MCP Bridge',
        version: '1.0.0',
        homepage: 'https://l3nzo-nexus-mcp.web.app',
        privacyPolicy: 'https://l3nzo-nexus-mcp.web.app/privacy.html',
        termsOfService: 'https://l3nzo-nexus-mcp.web.app/terms.html',
        repository: 'https://github.com/l3nzo-software-services/l3nzo-nexus-mcp',
        license: 'MIT',
        transport: {
          type: 'streamable-http',
          url: `${url.origin}/mcp`,
        },
        authentication: {
          type: 'oauth2',
          metadataUrl: `${url.origin}/.well-known/oauth-authorization-server`,
        },
      }, 200, request);
    }

    if (
      request.method === 'GET' &&
      (url.pathname === '/.well-known/oauth-protected-resource' ||
        url.pathname === '/.well-known/oauth-protected-resource/mcp')
    ) {
      return json({
        resource: `${url.origin}/mcp`,
        authorization_servers: [url.origin],
        scopes_supported: ['nexus:read', 'nexus:write'],
        bearer_methods_supported: ['header'],
      }, 200, request);
    }

    if (
      request.method === 'GET' &&
      (url.pathname === '/.well-known/oauth-authorization-server' ||
        url.pathname === '/.well-known/openid-configuration')
    ) {
      return json({
        issuer: url.origin,
        authorization_endpoint: `${url.origin}/oauth/authorize`,
        token_endpoint: `${url.origin}/oauth/token`,
        registration_endpoint: `${url.origin}/oauth/register`,
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code'],
        code_challenge_methods_supported: ['S256'],
        token_endpoint_auth_methods_supported: ['none', 'client_secret_post'],
        scopes_supported: ['nexus:read', 'nexus:write'],
      }, 200, request);
    }

    if (request.method === 'POST' && url.pathname === '/oauth/register') {
      const body = await readJsonSafe<{ client_name?: string; redirect_uris?: string[] }>(request);
      const uris = Array.isArray(body?.redirect_uris) ? body.redirect_uris.filter((u) => typeof u === 'string') : [];
      if (uris.length === 0 || !uris.every((u) => /^https:\/\/|^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?\//i.test(u))) {
        return json({ error: 'invalid_redirect_uri', error_description: 'Valid HTTPS or localhost redirect_uri required' }, 400, request);
      }
      const clientId = `l3nzo_cli_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
      const clientName = sanitizePlainText(body?.client_name || 'AI MCP Client', 80);
      await env.DB.prepare(
        'INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, created_at) VALUES (?, ?, ?, ?)'
      )
        .bind(clientId, clientName, JSON.stringify(uris), Date.now())
        .run();
      return json({
        client_id: clientId,
        client_name: clientName,
        redirect_uris: uris,
        grant_types: ['authorization_code'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
      }, 201, request);
    }

    if (url.pathname === '/oauth/authorize') {
      if (request.method === 'GET') {
        const clientId = url.searchParams.get('client_id') || '';
        const redirectUri = url.searchParams.get('redirect_uri') || '';
        const state = url.searchParams.get('state') || '';
        const codeChallenge = url.searchParams.get('code_challenge') || '';
        const errorMsg = url.searchParams.get('err') || '';
        const html = `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1.0"/><title>Connect L3NZO-NEXUS</title><style>body{margin:0;font-family:Inter,system-ui,sans-serif;background:#0E1117;color:#E6EDF3;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:20px}.card{background:#161B22;border:1px solid #262C36;border-radius:14px;padding:28px;max-width:420px;width:100%}h1{font-size:20px;margin:0 0 8px;color:#00F5D4}p{color:#8B949E;font-size:14px;line-height:1.5}label{display:block;font-size:13px;color:#8B949E;margin-top:14px}input{width:100%;box-sizing:border-box;margin-top:6px;padding:11px 12px;border-radius:8px;border:1px solid #262C36;background:#0E1117;color:#E6EDF3;font-size:14px}button{margin-top:20px;width:100%;padding:12px;border:0;border-radius:8px;background:#00F5D4;color:#061014;font-weight:700;font-size:15px;cursor:pointer}.err{background:rgba(248,113,113,0.12);border:1px solid #f87171;color:#fca5a5;padding:10px;border-radius:8px;font-size:13px;margin-top:12px}</style></head><body><div class="card"><h1>Authorize L3NZO-NEXUS</h1><p>Sign in with your Nexus ID and personal 4+ char PIN to connect your AI assistant securely. New users auto-create their ID.</p>${errorMsg ? `<div class="err">${escapeHtml(errorMsg)}</div>` : ''}<form method="POST" action="/oauth/authorize"><input type="hidden" name="client_id" value="${escapeHtml(clientId)}"/><input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}"/><input type="hidden" name="state" value="${escapeHtml(state)}"/><input type="hidden" name="code_challenge" value="${escapeHtml(codeChallenge)}"/><label>Nexus ID<input name="nexus_id" type="text" placeholder="alex@l3nzo.nexus" required maxlength="80"/></label><label>Display Name (shown as ~Name)<input name="display_name" type="text" placeholder="Alex" maxlength="50"/></label><label>Personal PIN / Passphrase (min 4 chars)<input name="pin" type="password" required minlength="4" maxlength="64"/></label><button type="submit">Allow &amp; Connect</button></form></div></body></html>`;
        return new Response(html, {
          status: 200,
          headers: {
            'Content-Type': 'text/html; charset=utf-8',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'Referrer-Policy': 'strict-origin-when-cross-origin',
            'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
          },
        });
      }
      if (request.method === 'POST') {
        const rawForm = await readTextWithLimit(request);
        const form = new URLSearchParams(rawForm);
        const clientId = (form.get('client_id') || '').trim();
        const redirectUri = (form.get('redirect_uri') || '').trim();
        const state = form.get('state') || '';
        const codeChallenge = (form.get('code_challenge') || '').trim();
        let nexusId = (form.get('nexus_id') || '').trim().toLowerCase();
        if (nexusId && !nexusId.includes('@')) nexusId = `${nexusId}@l3nzo.nexus`;
        const displayName = sanitizePlainText(form.get('display_name') || nexusId.split('@')[0] || 'Friend', MAX_DISPLAY_NAME_LEN) || 'Friend';
        const pin = (form.get('pin') || '').trim();

        const clientRow = await env.DB.prepare('SELECT redirect_uris_json FROM oauth_clients WHERE client_id = ?')
          .bind(clientId)
          .first<{ redirect_uris_json: string }>();
        if (!clientRow) {
          return json({ error: 'invalid_client', error_description: 'Unknown OAuth client_id' }, 400, request);
        }
        let allowedUris: string[] = [];
        try {
          allowedUris = JSON.parse(clientRow.redirect_uris_json) as string[];
        } catch {
          allowedUris = [];
        }
        if (!redirectUri || !allowedUris.includes(redirectUri)) {
          return json({ error: 'invalid_redirect_uri' }, 400, request);
        }
        if (!nexusId || nexusId.length > MAX_NEXUS_ID_LEN || !/^[a-z0-9._+-]+@[a-z0-9.-]+$/.test(nexusId) || pin.length < 4) {
          const back = new URL(`${url.origin}/oauth/authorize`);
          back.searchParams.set('client_id', clientId);
          back.searchParams.set('redirect_uri', redirectUri);
          back.searchParams.set('state', state);
          back.searchParams.set('code_challenge', codeChallenge);
          back.searchParams.set('err', 'Enter a valid Nexus ID and PIN (min 4 characters).');
          return Response.redirect(back.toString(), 302);
        }
        const pinHash = await hashPinSalted(nexusId, pin);
        const existingUser = await env.DB.prepare('SELECT nexus_id, pin_hash FROM users WHERE nexus_id = ?')
          .bind(nexusId)
          .first<{ nexus_id: string; pin_hash: string | null }>();
        const now = Date.now();
        if (!existingUser) {
          await env.DB.prepare(
            `INSERT INTO users (nexus_id, display_name, public_key_pem, power_state, subscription_tier, pin_hash, created_at, updated_at)
             VALUES (?, ?, 'OAUTH_MANAGED', 'ONLINE', 'FREE', ?, ?, ?)`
          )
            .bind(nexusId, displayName, pinHash, now, now)
            .run();
        } else if (!existingUser.pin_hash) {
          await env.DB.prepare('UPDATE users SET pin_hash = ?, updated_at = ? WHERE nexus_id = ?')
            .bind(pinHash, now, nexusId)
            .run();
        } else if (!(await timingSafeEqualStrings(existingUser.pin_hash, pinHash))) {
          const back = new URL(`${url.origin}/oauth/authorize`);
          back.searchParams.set('client_id', clientId);
          back.searchParams.set('redirect_uri', redirectUri);
          back.searchParams.set('state', state);
          back.searchParams.set('code_challenge', codeChallenge);
          back.searchParams.set('err', 'Incorrect PIN for this Nexus ID.');
          return Response.redirect(back.toString(), 302);
        }
        const authCode = `l3c_${crypto.randomUUID().replace(/-/g, '')}`;
        await env.DB.prepare(
          'INSERT INTO oauth_codes (code, client_id, nexus_id, redirect_uri, code_challenge, expires_at, used, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?)'
        )
          .bind(authCode, clientId, nexusId, redirectUri, codeChallenge, now + 5 * 60 * 1000, now)
          .run();
        const dest = new URL(redirectUri);
        dest.searchParams.set('code', authCode);
        if (state) dest.searchParams.set('state', state);
        return Response.redirect(dest.toString(), 302);
      }
    }

    if (request.method === 'POST' && url.pathname === '/oauth/token') {
      const raw = await readTextWithLimit(request);
      const ct = (request.headers.get('content-type') || '').toLowerCase();
      let paramsMap: Record<string, string> = {};
      if (ct.includes('application/json')) {
        try {
          paramsMap = JSON.parse(raw) as Record<string, string>;
        } catch {
          return json({ error: 'invalid_request' }, 400, request);
        }
      } else {
        const sp = new URLSearchParams(raw);
        sp.forEach((v, k) => {
          paramsMap[k] = v;
        });
      }
      const code = (paramsMap.code || '').trim();
      const codeVerifier = (paramsMap.code_verifier || '').trim();
      const redirectUri = (paramsMap.redirect_uri || '').trim();
      const clientId = (paramsMap.client_id || '').trim();
      const row = await env.DB.prepare(
        'SELECT code, client_id, nexus_id, redirect_uri, code_challenge, expires_at, used FROM oauth_codes WHERE code = ?'
      )
        .bind(code)
        .first<{
          code: string;
          client_id: string;
          nexus_id: string;
          redirect_uri: string;
          code_challenge: string;
          expires_at: number;
          used: number;
        }>();
      if (!row || row.used || Date.now() > row.expires_at) {
        return json({ error: 'invalid_grant', error_description: 'Authorization code invalid or expired' }, 400, request);
      }
      if ((clientId && row.client_id !== clientId) || (redirectUri && row.redirect_uri !== redirectUri)) {
        return json({ error: 'invalid_grant' }, 400, request);
      }
      if (row.code_challenge) {
        const computedChallenge = await sha256Base64Url(codeVerifier);
        if (!(await timingSafeEqualStrings(computedChallenge, row.code_challenge))) {
          return json({ error: 'invalid_grant', error_description: 'PKCE code_verifier mismatch' }, 400, request);
        }
      }
      await env.DB.prepare('UPDATE oauth_codes SET used = 1 WHERE code = ?').bind(code).run();
      const signingSecret = (env.NEXUS_SMS_SIGNING_SECRET || '').trim();
      if (!signingSecret) {
        return json({ error: 'server_error' }, 500, request);
      }
      const accessToken = await issueOAuthBearerToken(signingSecret, row.nexus_id);
      return json({
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: 30 * 24 * 3600,
        scope: 'nexus:read nexus:write',
        nexus_id: row.nexus_id,
      }, 200, request);
    }

    if (request.method === 'GET' && url.pathname === '/health') {
      const systemPowerState = await getSystemPowerState(env.DB);
      return json({
        ok: true,
        mode: env.RELAY_MODE || 'cloudflare-d1',
        systemPowerState,
        timestamp: Date.now(),
      });
    }

    // Admin-Only Master Kill-Switch (Protected by NEXUS_ADMIN_MASTER_KEY)
    if (url.pathname === '/api/admin/system-power') {
      const authHeader = request.headers.get('Authorization') || '';
      const masterKey = (env.NEXUS_ADMIN_MASTER_KEY || '').trim();
      const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      const authorized = Boolean(masterKey && token && (await timingSafeEqualStrings(token, masterKey)));
      if (!authorized) {
        return json({ ok: false, error: 'Unauthorized' }, 401, request);
      }

      if (request.method === 'GET') {
        const currentState = await getSystemPowerState(env.DB);
        return json({ ok: true, state: currentState }, 200, request);
      }

      if (request.method === 'POST') {
        const body = await readJsonSafe<{ state?: string }>(request);
        const state = String(body?.state || '').toUpperCase();
        if (state !== 'ONLINE' && state !== 'SHUTDOWN') {
          return json({ ok: false, error: 'state must be ONLINE or SHUTDOWN' }, 400, request);
        }
        const now = Date.now();
        await env.DB.prepare(
          `INSERT INTO system_settings (setting_key, setting_value, updated_at)
           VALUES ('system_power_state', ?, ?)
           ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_at = excluded.updated_at`
        )
          .bind(state, now)
          .run();
        await env.DB.prepare(
          `INSERT INTO audit_logs (actor_id, target_id, action, status, detail, created_at)
           VALUES ('ADMIN_MASTER', '*', 'ADMIN_SYSTEM_POWER', ?, ?, ?)`
        )
          .bind(state, `Administrator set global system power to ${state}`, now)
          .run();
        return json({ ok: true, state }, 200, request);
      }
      return json({ ok: false, error: 'Method not allowed' }, 405, request);
    }

    // Global Admin Maintenance Mode Guardrail (enforced across /mcp & all user endpoints)
    const systemPowerState = await getSystemPowerState(env.DB);
    if (systemPowerState === 'SHUTDOWN') {
      return json(
        {
          ok: false,
          code: 'SYSTEM_SHUTDOWN',
          error: '⛔ L3NZO-NEXUS is temporarily offline by administrator',
        },
        503,
        request
      );
    }

    if (url.pathname === '/mcp' || url.pathname === '/mcp/') {
      const authHeader = request.headers.get('Authorization') || '';
      let authenticatedNexusId: string | null = null;
      if (authHeader.startsWith('Bearer ')) {
        const bearerToken = authHeader.slice(7).trim();
        const signingSecret = (env.NEXUS_SMS_SIGNING_SECRET || '').trim();
        authenticatedNexusId = await verifyOAuthBearerToken(signingSecret, bearerToken);
        if (!authenticatedNexusId) {
          return json(
            { error: 'invalid_token', error_description: 'Invalid or expired OAuth Bearer token' },
            401,
            request,
            {
              'WWW-Authenticate': `Bearer resource_metadata="${url.origin}/.well-known/oauth-protected-resource"`,
            }
          );
        }
      }
      const headersMap = extractEdgeHeaders(request);
      return handleRemoteMcpRequest(request, env.DB, headersMap, authenticatedNexusId);
    }

    if ((request.method === 'GET' || request.method === 'POST') && url.pathname === '/api/pricing') {
      const headers = extractEdgeHeaders(request);
      const body =
        request.method === 'POST'
          ? (await readJsonSafe<Record<string, string>>(request)) || {}
          : {};
      const quote = evaluatePricingQuote({
        headers,
        timezone: body.timezone || url.searchParams.get('timezone') || undefined,
        simMcc: body.simMcc || url.searchParams.get('simMcc') || undefined,
      });
      const paymentEnabled = env.PAYMENT_ENABLED === 'true';
      return json({
        ...quote,
        paymentEnabled,
        razorpayKeyId: paymentEnabled ? (env.RAZORPAY_KEY_ID || '').trim() || null : null,
        dormantMessage: paymentEnabled ? null : 'Payments launching soon — early access open',
      });
    }

    if (
      request.method === 'POST' &&
      (url.pathname === '/api/payments/create-order' || url.pathname === '/api/pricing/create-order')
    ) {
      if (env.PAYMENT_ENABLED !== 'true' || !env.RAZORPAY_KEY_ID || !env.RAZORPAY_KEY_SECRET) {
        return json(
          { ok: false, paymentEnabled: false, message: 'Payments launching soon — early access open' },
          503,
          request
        );
      }
      const headers = extractEdgeHeaders(request);
      const body = await readJsonSafe<{
        nexusId?: string;
        cycle?: string;
        plan?: string;
        timezone?: string;
      }>(request);
      if (!body?.nexusId || !String(body.nexusId).includes('@')) {
        return json({ ok: false, error: 'Valid Nexus ID (e.g. alex@l3nzo.nexus) is required' }, 400, request);
      }
      const quote = evaluatePricingQuote({ headers, timezone: body.timezone }) as {
        tier: string;
      };
      // Strictly server-side paise/cents calculation — ignores any client-submitted amount
      const orderInfo = computeServerOrderAmount(quote.tier, body.plan, body.cycle);
      const rzpKeyId = env.RAZORPAY_KEY_ID.trim();
      const rzpKeySecret = env.RAZORPAY_KEY_SECRET.trim();
      const auth = btoa(`${rzpKeyId}:${rzpKeySecret}`);

      const rzpRes = await fetch('https://api.razorpay.com/v1/orders', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Basic ${auth}`,
        },
        body: JSON.stringify({
          amount: orderInfo.subunits,
          currency: orderInfo.currency,
          receipt: `l3nzo_${Date.now()}`,
          notes: {
            nexus_id: String(body.nexusId).trim().toLowerCase(),
            plan: orderInfo.plan,
            tier: orderInfo.tier,
            cycle: orderInfo.cycle,
          },
        }),
      });
      const order = (await rzpRes.json()) as { id?: string; error?: { description?: string } };
      if (!rzpRes.ok || !order.id) {
        return json(
          { ok: false, error: order.error?.description || 'Razorpay order creation failed' },
          502,
          request
        );
      }
      return json({
        ok: true,
        orderId: order.id,
        amount: orderInfo.subunits,
        displayAmount: orderInfo.formatted,
        currency: orderInfo.currency,
        keyId: rzpKeyId,
        tier: orderInfo.tier,
        plan: orderInfo.plan,
        cycle: orderInfo.cycle,
      }, 200, request);
    }

    if (request.method === 'POST' && url.pathname === '/api/pricing/redeem-promo') {
      const body = await readJsonSafe<{ nexusId?: string; promoCode?: string; cycle?: string }>(request);
      const nexusId = String(body?.nexusId || '').trim().toLowerCase();
      const promoCode = String(body?.promoCode || '').trim().toUpperCase();
      let promoMap: Record<string, string> = {};
      try {
        if (env.NEXUS_PROMO_CODES) {
          promoMap = JSON.parse(env.NEXUS_PROMO_CODES) as Record<string, string>;
        }
      } catch {
        promoMap = {};
      }
      const tier = promoMap[promoCode];
      if (!tier) {
        return json({ ok: false, error: 'Invalid or expired promo/license key' }, 400, request);
      }
      const user = await env.DB.prepare('SELECT nexus_id FROM users WHERE nexus_id = ?')
        .bind(nexusId)
        .first();
      if (!user) {
        return json({ ok: false, error: `Unknown Nexus ID: ${nexusId}` }, 404, request);
      }
      const planExpiresAt = await computeNextExpiry(env.DB, nexusId, String(body?.cycle || '1m'));
      await env.DB.prepare(
        'UPDATE users SET subscription_tier = ?, plan_expires_at = ?, updated_at = ? WHERE nexus_id = ?'
      )
        .bind(tier, planExpiresAt, Date.now(), nexusId)
        .run();
      return json({
        ok: true,
        nexusId,
        tier,
        planExpiresAt,
        message: `✓ Activated ${tier} via promo key`,
      }, 200, request);
    }

    if (request.method === 'POST' && url.pathname === '/api/webhooks/razorpay') {
      const webhookSecret = (env.RAZORPAY_WEBHOOK_SECRET || '').trim();
      if (env.PAYMENT_ENABLED !== 'true' || !webhookSecret) {
        return json(
          { ok: false, paymentEnabled: false, message: 'Payments launching soon — early access open' },
          503
        );
      }
      const rawBody = await readTextWithLimit(request);
      const sig = (request.headers.get('x-razorpay-signature') || '').trim();
      const key = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(webhookSecret),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
      );
      const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(rawBody));
      const expectedHex = Array.from(new Uint8Array(mac))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
      if (!sig || !(await timingSafeEqualStrings(sig, expectedHex))) {
        return json({ ok: false, error: 'Invalid Razorpay webhook signature' }, 401);
      }
      let event: {
        event?: string;
        eventId?: string;
        nexusId?: string;
        plan?: string;
        cycle?: string;
        payload?: {
          payment?: { entity?: { id?: string; notes?: { nexus_id?: string; plan?: string; cycle?: string } } };
        };
      };
      try {
        event = JSON.parse(rawBody);
      } catch {
        return json({ ok: false, error: 'Malformed webhook JSON' }, 400);
      }
      if (event.event && event.event !== 'payment.captured' && event.event !== 'order.paid') {
        return json({ ok: true, ignored: true, event: event.event });
      }
      const notes = event.payload?.payment?.entity?.notes;
      const nexusId = (event.nexusId || notes?.nexus_id || '').trim().toLowerCase();
      const plan = (event.plan || notes?.plan || 'PRO').toUpperCase() === 'SQUAD' ? 'SQUAD' : 'PRO';
      const cycle = String(event.cycle || notes?.cycle || '1m');
      const eventId = String(
        request.headers.get('x-razorpay-event-id') ||
          event.eventId ||
          event.payload?.payment?.entity?.id ||
          ''
      ).trim();
      if (eventId) {
        try {
          await env.DB.prepare(
            'INSERT INTO webhook_events (event_id, provider, nexus_id, created_at) VALUES (?, ?, ?, ?)'
          )
            .bind(eventId, 'razorpay', nexusId || null, Date.now())
            .run();
        } catch {
          return json({ ok: true, duplicate: true, upgraded: false, nexusId, tier: plan });
        }
      }
      let planExpiresAt: number | null = null;
      if (nexusId) {
        planExpiresAt = await computeNextExpiry(env.DB, nexusId, cycle);
        await env.DB.prepare(
          'UPDATE users SET subscription_tier = ?, plan_expires_at = ?, updated_at = ? WHERE nexus_id = ?'
        )
          .bind(plan, planExpiresAt, Date.now(), nexusId)
          .run();
      }
      return json({ ok: true, upgraded: true, nexusId, tier: plan, planExpiresAt });
    }

    if (request.method === 'POST' && url.pathname === '/api/webhooks/lemonsqueezy') {
      const lsSecret = (env.LEMONSQUEEZY_WEBHOOK_SECRET || '').trim();
      if (env.PAYMENT_ENABLED !== 'true' || !lsSecret) {
        return json(
          { ok: false, paymentEnabled: false, message: 'Payments launching soon — early access open' },
          503
        );
      }
      const rawBody = await readTextWithLimit(request);
      const sig = (request.headers.get('x-signature') || '').trim();
      const key = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(lsSecret),
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
      );
      const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(rawBody));
      const expectedHex = Array.from(new Uint8Array(mac))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
      if (!sig || !(await timingSafeEqualStrings(sig, expectedHex))) {
        return json({ ok: false, error: 'Invalid LemonSqueezy webhook signature' }, 401);
      }
      let event: { eventId?: string; meta?: { event_id?: string }; nexusId?: string; plan?: string; cycle?: string };
      try {
        event = JSON.parse(rawBody);
      } catch {
        return json({ ok: false, error: 'Malformed webhook JSON' }, 400);
      }
      const nexusId = String(event.nexusId || '').trim().toLowerCase();
      const plan = String(event.plan || 'PRO').toUpperCase() === 'SQUAD' ? 'SQUAD' : 'PRO';
      const cycle = String(event.cycle || '1m');
      const lsEventId = String(event.meta?.event_id || event.eventId || '').trim();
      if (lsEventId) {
        try {
          await env.DB.prepare(
            'INSERT INTO webhook_events (event_id, provider, nexus_id, created_at) VALUES (?, ?, ?, ?)'
          )
            .bind(lsEventId, 'lemonsqueezy', nexusId || null, Date.now())
            .run();
        } catch {
          return json({ ok: true, duplicate: true, upgraded: false, nexusId, tier: plan });
        }
      }
      let planExpiresAt: number | null = null;
      if (nexusId) {
        planExpiresAt = await computeNextExpiry(env.DB, nexusId, cycle);
        await env.DB.prepare(
          'UPDATE users SET subscription_tier = ?, plan_expires_at = ?, updated_at = ? WHERE nexus_id = ?'
        )
          .bind(plan, planExpiresAt, Date.now(), nexusId)
          .run();
      }
      return json({ ok: true, upgraded: true, nexusId, tier: plan, planExpiresAt });
    }

    if (request.method === 'POST' && url.pathname === '/api/v1/register') {
      const body = await readJsonSafe<{
        nexusId?: string;
        displayName?: string;
        publicKeyPem?: string;
        fcmToken?: string;
      }>(request);
      const nexusId = String(body?.nexusId || '').trim().toLowerCase();
      const publicKeyPem = String(body?.publicKeyPem || '').trim();
      if (
        !nexusId ||
        nexusId.length > MAX_NEXUS_ID_LEN ||
        !/^[a-z0-9._+-]+@[a-z0-9.-]+$/.test(nexusId) ||
        !publicKeyPem ||
        publicKeyPem.length > 4096
      ) {
        return json({ ok: false, error: 'Valid nexusId and publicKeyPem are required' }, 400);
      }
      const existing = await env.DB.prepare('SELECT public_key_pem FROM users WHERE nexus_id = ?')
        .bind(nexusId)
        .first<{ public_key_pem: string }>();
      if (existing && existing.public_key_pem !== publicKeyPem) {
        return json({ ok: false, error: '⛔ Nexus ID already registered with a different Ed25519 key' }, 409);
      }
      const now = Date.now();
      const displayName =
        sanitizePlainText(body?.displayName || nexusId.split('@')[0], MAX_DISPLAY_NAME_LEN) ||
        nexusId.split('@')[0] ||
        'Friend';
      if (existing) {
        await env.DB.prepare(
          'UPDATE users SET display_name = ?, fcm_token = COALESCE(?, fcm_token), updated_at = ? WHERE nexus_id = ?'
        )
          .bind(displayName, body?.fcmToken || null, now, nexusId)
          .run();
      } else {
        await env.DB.prepare(
          `INSERT INTO users (nexus_id, display_name, public_key_pem, power_state, fcm_token, created_at, updated_at)
           VALUES (?, ?, ?, 'ONLINE', ?, ?, ?)`
        )
          .bind(nexusId, displayName, publicKeyPem, body?.fcmToken || null, now, now)
          .run();
      }
      return json({ ok: true, nexusId, displayName }, 200, request);
    }

    if (request.method === 'POST' && url.pathname === '/api/v1/invite/create') {
      const rawBody = await readTextWithLimit(request);
      let parsed: { ownerNexusId?: string } | null = null;
      try {
        parsed = rawBody ? (JSON.parse(rawBody) as { ownerNexusId?: string }) : null;
      } catch {
        parsed = null;
      }
      const ownerNexusId = String(parsed?.ownerNexusId || '').trim().toLowerCase();
      const user = await env.DB.prepare('SELECT nexus_id, public_key_pem FROM users WHERE nexus_id = ?')
        .bind(ownerNexusId)
        .first<{ nexus_id: string; public_key_pem: string }>();
      if (!user) {
        return json({ ok: false, error: `Unknown Nexus ID: ${ownerNexusId}` }, 404, request);
      }
      const actorHeader = (request.headers.get('X-Nexus-Actor') || '').trim().toLowerCase();
      const tsHeader = (request.headers.get('X-Nexus-Timestamp') || '').trim();
      const nonceHeader = (request.headers.get('X-Nexus-Nonce') || '').trim();
      const sigHeader = (request.headers.get('X-Nexus-Signature') || '').trim();
      if (!actorHeader || !tsHeader || !nonceHeader || !sigHeader || actorHeader !== ownerNexusId) {
        return json({ ok: false, error: '⛔ IDOR protection: signed Ed25519 actor headers required', code: 'IDOR_BLOCKED' }, 403, request);
      }
      const ts = Number(tsHeader);
      if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > 5 * 60 * 1000) {
        return json({ ok: false, error: '⛔ Replay rejected: stale timestamp' }, 401, request);
      }
      const bodyHash = crypto.createHash('sha256').update(rawBody, 'utf8').digest('hex');
      const canonical = `POST:/api/v1/invite/create:${actorHeader}:${tsHeader}:${nonceHeader}:${bodyHash}`;
      let okSig = false;
      try {
        okSig = crypto.verify(null, Buffer.from(canonical, 'utf8'), user.public_key_pem, Buffer.from(sigHeader, 'base64url'));
      } catch {
        okSig = false;
      }
      if (!okSig) {
        return json({ ok: false, error: '⛔ Invalid Ed25519 actor signature' }, 401, request);
      }
      const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
      const seg = () =>
        Array.from(crypto.getRandomValues(new Uint8Array(4)))
          .map((b) => alphabet[b % alphabet.length])
          .join('');
      const code = `L3NZO-${seg()}-${seg()}`;
      const now = Date.now();
      const expiresAt = now + 10 * 60 * 1000;
      await env.DB.prepare(
        'INSERT INTO invite_codes (code, owner_nexus_id, expires_at, used_by, created_at) VALUES (?, ?, ?, NULL, ?)'
      )
        .bind(code, ownerNexusId, expiresAt, now)
        .run();
      return json({ ok: true, code, expiresAt }, 200, request);
    }

    if (request.method === 'POST' && url.pathname === '/api/v1/node/shutdown') {
      const body = await readJsonSafe<{ nexusId?: string }>(request);
      const nexusId = String(body?.nexusId || '').trim().toLowerCase();
      if (!nexusId || nexusId.length > MAX_NEXUS_ID_LEN) return json({ ok: false, error: 'Valid nexusId is required' }, 400, request);
      await env.DB.prepare("UPDATE users SET power_state = 'SHUTDOWN', updated_at = ? WHERE nexus_id = ?")
        .bind(Date.now(), nexusId)
        .run();
      return json({ ok: true, nexusId, powerState: 'SHUTDOWN' }, 200, request);
    }

    if (request.method === 'POST' && url.pathname === '/api/v1/node/start') {
      const body = await readJsonSafe<{ nexusId?: string }>(request);
      const nexusId = String(body?.nexusId || '').trim().toLowerCase();
      if (!nexusId || nexusId.length > MAX_NEXUS_ID_LEN) return json({ ok: false, error: 'Valid nexusId is required' }, 400, request);
      await env.DB.prepare("UPDATE users SET power_state = 'ONLINE', updated_at = ? WHERE nexus_id = ?")
        .bind(Date.now(), nexusId)
        .run();
      return json({ ok: true, nexusId, powerState: 'ONLINE' }, 200, request);
    }

    if (request.method === 'GET' && url.pathname.startsWith('/api/v1/queue/')) {
      const nexusId = decodeURIComponent(url.pathname.slice('/api/v1/queue/'.length)).toLowerCase();
      const user = await env.DB.prepare('SELECT power_state FROM users WHERE nexus_id = ?')
        .bind(nexusId)
        .first<{ power_state: string }>();
      if (!user) {
        return json({ ok: false, error: 'Unknown Nexus ID' }, 404, request);
      }
      if (user.power_state === 'SHUTDOWN') {
        return json({ ok: false, error: '⛔ Node is currently shut down by user' }, 423, request);
      }
      const { results } = await env.DB.prepare(
        "SELECT task_id, sender_id, recipient_id, intent, status, created_at FROM offline_queue WHERE recipient_id = ? AND status = 'QUEUED' ORDER BY created_at ASC"
      )
        .bind(nexusId)
        .all();
      return json({ ok: true, tasks: results }, 200, request);
    }

    return json({ ok: false, error: 'Route not found' }, 404, request);
}
