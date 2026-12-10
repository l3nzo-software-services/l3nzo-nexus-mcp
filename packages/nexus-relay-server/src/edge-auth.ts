import crypto from 'node:crypto';
import {
  PermissionKey,
  QuotaCategory,
  RelationshipTag,
  SubscriptionTier,
  TIER_LIMITS,
} from './db';

export interface FriendPermissionJwtClaims {
  jti: string;
  iss: string;
  sub: string; // sender / friendId
  aud: string; // recipient / ownerId
  tier: SubscriptionTier;
  plan_expires_at: number | null;
  conn_rank: number;
  tag: RelationshipTag;
  perms: Record<PermissionKey, boolean>;
  iat: number;
  exp: number;
}

/**
 * Stateless Ed25519 JWT Issuer & Verifier for 0-DB-read Friend-Permission routing.
 */
export class StatelessPermissionJwt {
  private publicKeyPem: string;
  private privateKeyPem: string;

  constructor(keyPair?: { publicKeyPem: string; privateKeyPem: string }) {
    if (keyPair) {
      this.publicKeyPem = keyPair.publicKeyPem;
      this.privateKeyPem = keyPair.privateKeyPem;
    } else {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
      this.publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
      this.privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    }
  }

  issue(params: {
    senderId: string;
    recipientId: string;
    tier: SubscriptionTier;
    planExpiresAt?: number | null;
    connRank?: number;
    tag: RelationshipTag;
    perms: Record<PermissionKey, boolean>;
    ttlSeconds?: number;
  }): string {
    const nowSec = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' })).toString('base64url');
    const claims: FriendPermissionJwtClaims = {
      jti: crypto.randomUUID(),
      iss: 'l3nzo-nexus-relay',
      sub: params.senderId,
      aud: params.recipientId,
      tier: params.tier,
      plan_expires_at: params.planExpiresAt ?? null,
      conn_rank: params.connRank ?? 1,
      tag: params.tag,
      perms: params.perms,
      iat: nowSec,
      exp: nowSec + (params.ttlSeconds ?? 30 * 24 * 3600),
    };
    const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const signingInput = `${header}.${payload}`;
    const sig = crypto.sign(null, Buffer.from(signingInput), this.privateKeyPem).toString('base64url');
    return `${signingInput}.${sig}`;
  }

  verify(token: string): FriendPermissionJwtClaims | null {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) return null;
      const [header, payload, sig] = parts;
      const ok = crypto.verify(
        null,
        Buffer.from(`${header}.${payload}`),
        this.publicKeyPem,
        Buffer.from(sig, 'base64url')
      );
      if (!ok) return null;
      const claims = JSON.parse(
        Buffer.from(payload, 'base64url').toString('utf8')
      ) as FriendPermissionJwtClaims;
      if (Math.floor(Date.now() / 1000) > claims.exp) return null;
      return claims;
    } catch {
      return null;
    }
  }
}

interface ViolationState {
  timestamps: number[];
  cooldownUntil: number;
  offenseCount: number;
  lastReason?: string;
}

const TEN_MINUTES_MS = 10 * 60 * 1000;
const ONE_HOUR_MS = 60 * 60 * 1000;
const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;
const MAX_CACHE_ENTRIES = 5000;

interface CounterEntry {
  count: number;
  periodKey: string;
  updatedAt: number;
}

/**
 * Edge / Process In-Memory Rate Limiter & Anti-Abuse Violation Auto-Cooldown Guard
 * (0 SQLite/D1 writes per routine request) with bounded TTL eviction to prevent isolate OOM.
 */
export class EdgeRateLimiter {
  private counters = new Map<string, CounterEntry>();
  private violations = new Map<string, ViolationState>();
  private opCount = 0;

  private maybeEvict(now = Date.now()): void {
    this.opCount += 1;
    if (
      this.opCount % 100 !== 0 &&
      this.counters.size <= MAX_CACHE_ENTRIES &&
      this.violations.size <= MAX_CACHE_ENTRIES
    ) {
      return;
    }

    const todayKey = new Date(now).toISOString().slice(0, 10);
    const monthKey = todayKey.slice(0, 7);

    for (const [key, entry] of this.counters.entries()) {
      const isStaleDaily = entry.periodKey.length === 10 && entry.periodKey !== todayKey;
      const isStaleMonthly = entry.periodKey.length === 7 && entry.periodKey !== monthKey;
      if (isStaleDaily || isStaleMonthly || now - entry.updatedAt > 35 * TWENTY_FOUR_HOURS_MS) {
        this.counters.delete(key);
      }
    }

    for (const [actor, state] of this.violations.entries()) {
      const activeTimestamps = state.timestamps.filter((t) => now - t <= TEN_MINUTES_MS);
      if (state.cooldownUntil <= now && activeTimestamps.length === 0) {
        this.violations.delete(actor);
      } else {
        state.timestamps = activeTimestamps;
      }
    }

    // Hard cap safeguard for extreme floods
    while (this.counters.size > MAX_CACHE_ENTRIES) {
      const oldestKey = this.counters.keys().next().value;
      if (!oldestKey) break;
      this.counters.delete(oldestKey);
    }
    while (this.violations.size > MAX_CACHE_ENTRIES) {
      const oldestActor = this.violations.keys().next().value;
      if (!oldestActor) break;
      this.violations.delete(oldestActor);
    }
  }

  /**
   * Checks whether an actor (Nexus ID or IP) is currently under an active cooldown/suspension.
   */
  checkCooldown(actorKey: string, now = Date.now()): {
    blocked: boolean;
    until?: number;
    offenseCount?: number;
    errorMessage?: string;
  } {
    this.maybeEvict(now);
    const state = this.violations.get(actorKey);
    if (!state || state.cooldownUntil <= now) {
      return { blocked: false };
    }
    const is24h = state.offenseCount >= 2;
    return {
      blocked: true,
      until: state.cooldownUntil,
      offenseCount: state.offenseCount,
      errorMessage: is24h
        ? '⛔ Account suspended for 24 hours due to repeated quota/policy violations'
        : '⛔ Account temporarily paused due to repeated quota/policy violations',
    };
  }

  /**
   * Records a quota/policy violation (blocked quota attempts, tampered JWTs, or safety filter hits).
   * >10 violations within 10 minutes triggers a 1-hour cooldown; repeat offenses escalate to 24 hours.
   */
  recordViolation(
    actorKey: string,
    reason: string,
    now = Date.now()
  ): { triggered: boolean; offenseCount: number; cooldownUntil: number; errorMessage?: string } {
    this.maybeEvict(now);
    const state = this.violations.get(actorKey) ?? {
      timestamps: [],
      cooldownUntil: 0,
      offenseCount: 0,
    };

    const recent = state.timestamps.filter((t) => now - t <= TEN_MINUTES_MS);
    recent.push(now);
    state.timestamps = recent;
    state.lastReason = reason;

    if (recent.length > 10) {
      state.offenseCount += 1;
      state.timestamps = []; // reset window for next repeat-offense escalation
      const duration = state.offenseCount >= 2 ? TWENTY_FOUR_HOURS_MS : ONE_HOUR_MS;
      state.cooldownUntil = now + duration;
      this.violations.set(actorKey, state);
      const check = this.checkCooldown(actorKey, now);
      return {
        triggered: true,
        offenseCount: state.offenseCount,
        cooldownUntil: state.cooldownUntil,
        errorMessage: check.errorMessage,
      };
    }

    this.violations.set(actorKey, state);
    return { triggered: false, offenseCount: state.offenseCount, cooldownUntil: state.cooldownUntil };
  }

  checkAndIncrement(
    senderId: string,
    tier: SubscriptionTier,
    category: QuotaCategory,
    featureLabel?: string
  ): {
    allowed: boolean;
    count: number;
    limit: number;
    tier: SubscriptionTier;
    errorMessage?: string;
  } {
    const now = Date.now();
    this.maybeEvict(now);
    const limit = TIER_LIMITS[tier][category];
    const periodKey =
      category === 'offline_sms'
        ? new Date(now).toISOString().slice(0, 7)
        : new Date(now).toISOString().slice(0, 10);

    const key = `${senderId}:${periodKey}:${category}`;
    const existing = this.counters.get(key);
    const current = existing ? existing.count : 0;

    if (current >= limit) {
      const label = featureLabel || category;
      const errorMessage =
        tier === 'FREE'
          ? `⛔ Free tier daily limit reached for ${label}. Upgrade to L3NZO-NEXUS Pro to continue.`
          : `⛔ Daily safe task quota reached for ${label} (${tier} limit: ${limit}).`;
      return { allowed: false, count: current, limit, tier, errorMessage };
    }

    const next = current + 1;
    this.counters.set(key, { count: next, periodKey, updatedAt: now });
    return { allowed: true, count: next, limit, tier };
  }
}
