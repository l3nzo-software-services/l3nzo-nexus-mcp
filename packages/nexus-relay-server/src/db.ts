import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { MAX_DISPLAY_NAME_LEN, sanitizePlainText } from './sanitizer';

// Node.js 22+/24+ built-in SQLite (zero native compilation required)
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { DatabaseSync } = require('node:sqlite') as {
  DatabaseSync: new (path: string) => {
    exec: (sql: string) => void;
    prepare: (sql: string) => {
      run: (...params: unknown[]) => { changes: number; lastInsertRowid: number };
      get: (...params: unknown[]) => Record<string, unknown> | undefined;
      all: (...params: unknown[]) => Record<string, unknown>[];
    };
    close: () => void;
  };
};

export type PowerState = 'ONLINE' | 'OFFLINE' | 'SHUTDOWN';
export type SubscriptionTier = 'FREE' | 'PRO' | 'SQUAD';
export type QuotaCategory =
  | 'alarms_wakes'
  | 'voice_wake'
  | 'messages'
  | 'calendar_notes'
  | 'profile_queries'
  | 'offline_sms';

export type RelationshipTag =
  | 'Sister'
  | 'Brother'
  | 'Parent'
  | 'Friend'
  | 'Boyfriend'
  | 'Girlfriend'
  | 'Bestie'
  | 'Spouse'
  | 'Guardian';

export const FREE_RELATIONSHIP_TAGS: RelationshipTag[] = ['Sister', 'Brother', 'Parent', 'Friend'];
export const PRO_RELATIONSHIP_TAGS: RelationshipTag[] = [
  'Boyfriend',
  'Girlfriend',
  'Bestie',
  'Spouse',
  'Guardian',
];
export const ALL_RELATIONSHIP_TAGS: RelationshipTag[] = [
  ...FREE_RELATIONSHIP_TAGS,
  ...PRO_RELATIONSHIP_TAGS,
];

// Strictly only these tags can ever be listed when share_public_connections = true
export const PUBLIC_SAFE_TAGS = new Set<RelationshipTag>(['Friend', 'Brother', 'Sister']);

export type PermissionKey =
  | 'allow_alarm_set'
  | 'allow_calendar_write'
  | 'allow_notes'
  | 'allow_silent_wake'
  | 'allow_profile_read';

export const TIER_LIMITS: Record<
  SubscriptionTier,
  {
    connections: number;
    alarms_wakes: number;
    voice_wake: number;
    messages: number;
    calendar_notes: number;
    profile_queries: number;
    offline_sms: number;
  }
> = {
  FREE: {
    connections: 2,
    alarms_wakes: 1,
    voice_wake: 1,
    messages: 10,
    calendar_notes: 2,
    profile_queries: 2,
    offline_sms: 0,
  },
  PRO: {
    connections: 6,
    alarms_wakes: 5,
    voice_wake: 10,
    messages: 100,
    calendar_notes: 20,
    profile_queries: 25,
    offline_sms: 3,
  },
  SQUAD: {
    connections: 15,
    alarms_wakes: 15,
    voice_wake: 30,
    messages: 500,
    calendar_notes: 100,
    profile_queries: Number.POSITIVE_INFINITY,
    offline_sms: 15,
  },
};

export interface UserRecord {
  nexus_id: string;
  display_name: string;
  public_key_pem: string;
  power_state: PowerState;
  dnd_paused: number;
  subscription_tier: SubscriptionTier;
  plan_expires_at: number | null;
  share_public_connections: number;
  emergency_sos_enabled: number;
  emergency_contact_id: string | null;
  fcm_token: string | null;
  created_at: number;
  updated_at: number;
}

export interface FriendshipRecord {
  id: number;
  owner_id: string;
  friend_id: string;
  relationship_tag: RelationshipTag;
  status: 'PENDING' | 'ACCEPTED' | 'BLOCKED';
  requested_by: string;
  allow_alarm_set: number;
  allow_calendar_write: number;
  allow_notes: number;
  allow_silent_wake: number;
  allow_profile_read: number;
  created_at: number;
  updated_at: number;
}

export class NexusDatabase {
  private db: InstanceType<typeof DatabaseSync>;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    const schemaPath = path.resolve(__dirname, '..', 'schema.sql');
    const schemaSql = fs.readFileSync(schemaPath, 'utf8');
    this.db.exec(schemaSql);
    try {
      this.db.exec('ALTER TABLE users ADD COLUMN plan_expires_at INTEGER');
    } catch {
      // Column already exists on fresh or migrated databases
    }
    try {
      this.db.exec('ALTER TABLE users ADD COLUMN pin_hash TEXT');
    } catch {
      // Column already exists on fresh or migrated databases
    }
  }

  close(): void {
    this.db.close();
  }

  registerUser(params: {
    nexusId: string;
    displayName: string;
    publicKeyPem: string;
    subscriptionTier?: SubscriptionTier;
    sharePublicConnections?: boolean;
    emergencySosEnabled?: boolean;
    emergencyContactId?: string | null;
    fcmToken?: string | null;
  }): UserRecord {
    const now = Date.now();
    const safeDisplayName =
      sanitizePlainText(params.displayName, MAX_DISPLAY_NAME_LEN) ||
      params.nexusId.split('@')[0] ||
      'Friend';
    const existing = this.getUser(params.nexusId);
    if (existing) {
      if (existing.public_key_pem !== params.publicKeyPem) {
        throw new Error('⛔ Nexus ID already registered with a different Ed25519 key');
      }
      this.db
        .prepare(
          `UPDATE users
           SET display_name = ?,
               fcm_token = COALESCE(?, fcm_token), updated_at = ?
           WHERE nexus_id = ?`
        )
        .run(
          safeDisplayName,
          params.fcmToken ?? null,
          now,
          params.nexusId
        );
    } else {
      this.db
        .prepare(
          `INSERT INTO users (
            nexus_id, display_name, public_key_pem, power_state, subscription_tier,
            share_public_connections, emergency_sos_enabled, emergency_contact_id, fcm_token,
            created_at, updated_at
          ) VALUES (?, ?, ?, 'ONLINE', ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          params.nexusId,
          safeDisplayName,
          params.publicKeyPem,
          params.subscriptionTier || 'FREE',
          params.sharePublicConnections ? 1 : 0,
          params.emergencySosEnabled ? 1 : 0,
          params.emergencyContactId ?? null,
          params.fcmToken ?? null,
          now,
          now
        );
    }
    return this.getUser(params.nexusId)!;
  }

  getUser(nexusId: string): UserRecord | undefined {
    return this.db
      .prepare('SELECT * FROM users WHERE nexus_id = ?')
      .get(nexusId) as UserRecord | undefined;
  }

  setPowerState(nexusId: string, state: PowerState): void {
    this.db
      .prepare('UPDATE users SET power_state = ?, updated_at = ? WHERE nexus_id = ?')
      .run(state, Date.now(), nexusId);
  }

  setDndPause(nexusId: string, paused: boolean): void {
    this.db
      .prepare('UPDATE users SET dnd_paused = ?, updated_at = ? WHERE nexus_id = ?')
      .run(paused ? 1 : 0, Date.now(), nexusId);
  }

  setSubscriptionTier(
    nexusId: string,
    tier: SubscriptionTier,
    cycleOrExpiresAt?: string | number | null
  ): number | null {
    const now = Date.now();
    let expiresAt: number | null = null;
    if (tier === 'FREE') {
      expiresAt = null;
    } else if (typeof cycleOrExpiresAt === 'number') {
      expiresAt = cycleOrExpiresAt;
    } else {
      const existing = this.getUser(nexusId);
      const baseMs = Math.max(now, existing?.plan_expires_at ?? 0);
      const c = String(cycleOrExpiresAt || '1m').toLowerCase();
      const days = c === '1y' || c === 'yearly' ? 365 : c === '3m' || c === 'quarterly' ? 90 : 30;
      expiresAt = baseMs + days * 24 * 60 * 60 * 1000;
    }
    this.db
      .prepare(
        'UPDATE users SET subscription_tier = ?, plan_expires_at = ?, updated_at = ? WHERE nexus_id = ?'
      )
      .run(tier, expiresAt, now, nexusId);
    return expiresAt;
  }

  getEffectiveSubscription(user?: UserRecord): {
    tier: SubscriptionTier;
    expired: boolean;
    planExpiresAt: number | null;
  } {
    if (!user) return { tier: 'FREE', expired: false, planExpiresAt: null };
    const stored = user.subscription_tier || 'FREE';
    const exp = user.plan_expires_at ?? null;
    if (stored !== 'FREE' && exp !== null && Date.now() > exp) {
      return { tier: 'FREE', expired: true, planExpiresAt: exp };
    }
    return { tier: stored, expired: false, planExpiresAt: exp };
  }

  getConnectionRank(ownerId: string, friendId: string): number {
    const rows = this.db
      .prepare(
        "SELECT friend_id FROM friendships WHERE owner_id = ? AND status = 'ACCEPTED' ORDER BY created_at ASC, id ASC"
      )
      .all(ownerId) as Array<{ friend_id: string }>;
    const idx = rows.findIndex((r) => r.friend_id === friendId);
    return idx === -1 ? rows.length + 1 : idx + 1;
  }

  isConnectionLockedByExpiry(senderId: string, recipientId: string): boolean {
    const sender = this.getUser(senderId);
    const eff = this.getEffectiveSubscription(sender);
    if (!eff.expired) return false;
    const friendship = this.getFriendship(senderId, recipientId);
    if (!friendship) return false;
    if (PRO_RELATIONSHIP_TAGS.includes(friendship.relationship_tag)) {
      return true;
    }
    return this.getConnectionRank(senderId, recipientId) > 2;
  }

  setSharePublicConnections(nexusId: string, enabled: boolean): void {
    this.db
      .prepare('UPDATE users SET share_public_connections = ?, updated_at = ? WHERE nexus_id = ?')
      .run(enabled ? 1 : 0, Date.now(), nexusId);
  }

  setEmergencySos(nexusId: string, enabled: boolean, contactId?: string | null): void {
    this.db
      .prepare(
        `UPDATE users
         SET emergency_sos_enabled = ?,
             emergency_contact_id = COALESCE(?, emergency_contact_id),
             updated_at = ?
         WHERE nexus_id = ?`
      )
      .run(enabled ? 1 : 0, contactId ?? null, Date.now(), nexusId);
  }

  createInviteCode(ownerNexusId: string, ttlMs = 10 * 60 * 1000): {
    code: string;
    expiresAt: number;
  } {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const genSegment = () =>
      Array.from(crypto.randomBytes(4))
        .map((b) => alphabet[b % alphabet.length])
        .join('');

    let code = '';
    for (let attempt = 0; attempt < 10; attempt++) {
      const candidate = `L3NZO-${genSegment()}-${genSegment()}`;
      const exists = this.db
        .prepare('SELECT code FROM invite_codes WHERE code = ?')
        .get(candidate);
      if (!exists) {
        code = candidate;
        break;
      }
    }
    if (!code) {
      throw new Error('Failed to generate collision-free invite code');
    }

    const now = Date.now();
    const expiresAt = now + ttlMs;
    this.db
      .prepare(
        'INSERT INTO invite_codes (code, owner_nexus_id, expires_at, used_by, created_at) VALUES (?, ?, ?, NULL, ?)'
      )
      .run(code, ownerNexusId, expiresAt, now);

    return { code, expiresAt };
  }

  redeemInviteCode(
    code: string,
    requesterId: string,
    relationshipTag: RelationshipTag = 'Friend'
  ): { ownerNexusId: string } {
    const row = this.db
      .prepare('SELECT * FROM invite_codes WHERE code = ?')
      .get(code) as {
      code: string;
      owner_nexus_id: string;
      expires_at: number;
      used_by: string | null;
    } | undefined;

    if (!row) {
      throw new Error('Invalid invite code');
    }
    if (row.used_by) {
      throw new Error('Invite code already redeemed');
    }
    if (Date.now() > row.expires_at) {
      throw new Error('Invite code expired (10-minute TTL)');
    }
    if (row.owner_nexus_id === requesterId) {
      throw new Error('Cannot pair with your own Nexus ID');
    }

    this.validateConnectionPolicy(requesterId, row.owner_nexus_id, relationshipTag);

    this.db
      .prepare('UPDATE invite_codes SET used_by = ? WHERE code = ?')
      .run(requesterId, code);

    this.createFriendRequest(requesterId, row.owner_nexus_id, relationshipTag);
    return { ownerNexusId: row.owner_nexus_id };
  }

  countActiveConnections(ownerId: string): number {
    const row = this.db
      .prepare(
        "SELECT COUNT(*) as cnt FROM friendships WHERE owner_id = ? AND status IN ('PENDING', 'ACCEPTED')"
      )
      .get(ownerId) as { cnt: number } | undefined;
    return row?.cnt ?? 0;
  }

  validateConnectionPolicy(
    userId: string,
    otherId: string,
    relationshipTag: RelationshipTag
  ): void {
    if (!ALL_RELATIONSHIP_TAGS.includes(relationshipTag)) {
      throw new Error(
        `Invalid relationship_tag "${relationshipTag}". Allowed: ${ALL_RELATIONSHIP_TAGS.join(', ')}`
      );
    }

    const user = this.getUser(userId);
    if (!user) {
      throw new Error(`Unknown Nexus ID: ${userId}`);
    }

    const eff = this.getEffectiveSubscription(user);
    const tier = eff.tier;
    const existing = this.getFriendship(userId, otherId);
    const isNewConnection = !existing || existing.status === 'BLOCKED';
    const activeCount = this.countActiveConnections(userId);
    const maxConnections = TIER_LIMITS[tier].connections;

    if (tier === 'FREE') {
      if (PRO_RELATIONSHIP_TAGS.includes(relationshipTag) || (isNewConnection && activeCount >= maxConnections)) {
        throw new Error(
          eff.expired
            ? '⏰ Your L3NZO-NEXUS Pro/Squad plan has expired. Renew at your portal to unlock priority tags & higher daily limits.'
            : '🔒 Boyfriend/Girlfriend/Bestie connections and 2+ contacts require L3NZO-NEXUS Pro (₹149/mo). Run get_pro_pricing_quote to upgrade.'
        );
      }
    } else if (isNewConnection && activeCount >= maxConnections) {
      throw new Error(
        `⛔ ${tier} tier connection limit (${maxConnections}) reached.`
      );
    }
  }

  createFriendRequest(
    fromId: string,
    toId: string,
    relationshipTag: RelationshipTag = 'Friend'
  ): void {
    const now = Date.now();
    const existing = this.getFriendship(toId, fromId);
    if (existing?.status === 'BLOCKED') {
      throw new Error('Cannot send friend request: user is blocked');
    }

    this.validateConnectionPolicy(fromId, toId, relationshipTag);

    for (const [owner, friend] of [
      [toId, fromId],
      [fromId, toId],
    ]) {
      this.db
        .prepare(
          `INSERT INTO friendships (
            owner_id, friend_id, relationship_tag, status, requested_by,
            allow_alarm_set, allow_calendar_write, allow_notes, allow_silent_wake, allow_profile_read,
            created_at, updated_at
          ) VALUES (?, ?, ?, 'PENDING', ?, 1, 1, 1, 1, 1, ?, ?)
          ON CONFLICT(owner_id, friend_id) DO UPDATE SET
            relationship_tag = CASE WHEN status = 'ACCEPTED' THEN relationship_tag ELSE excluded.relationship_tag END,
            status = CASE WHEN status = 'ACCEPTED' THEN 'ACCEPTED' ELSE 'PENDING' END,
            requested_by = excluded.requested_by,
            updated_at = excluded.updated_at`
        )
        .run(owner, friend, relationshipTag, fromId, now, now);
    }
  }

  acceptFriendRequest(
    accepterId: string,
    requesterId: string,
    relationshipTag?: RelationshipTag
  ): FriendshipRecord {
    const row = this.getFriendship(accepterId, requesterId);
    if (!row) {
      throw new Error(`No pending friend request from ${requesterId}`);
    }
    if (row.status === 'BLOCKED') {
      throw new Error(`Friend ${requesterId} is blocked`);
    }

    const effectiveTag = relationshipTag || row.relationship_tag || 'Friend';
    this.validateConnectionPolicy(accepterId, requesterId, effectiveTag);

    const now = Date.now();
    this.db
      .prepare(
        `UPDATE friendships
         SET relationship_tag = ?,
             status = 'ACCEPTED',
             allow_alarm_set = 1,
             allow_calendar_write = 1,
             allow_notes = 1,
             allow_silent_wake = 1,
             allow_profile_read = 1,
             updated_at = ?
         WHERE owner_id = ? AND friend_id = ?`
      )
      .run(effectiveTag, now, accepterId, requesterId);

    this.db
      .prepare(
        `UPDATE friendships
         SET status = 'ACCEPTED',
             allow_alarm_set = 1,
             allow_calendar_write = 1,
             allow_notes = 1,
             allow_silent_wake = 1,
             allow_profile_read = 1,
             updated_at = ?
         WHERE owner_id = ? AND friend_id = ?`
      )
      .run(now, requesterId, accepterId);

    return this.getFriendship(accepterId, requesterId)!;
  }

  getFriendship(ownerId: string, friendId: string): FriendshipRecord | undefined {
    return this.db
      .prepare('SELECT * FROM friendships WHERE owner_id = ? AND friend_id = ?')
      .get(ownerId, friendId) as FriendshipRecord | undefined;
  }

  listAcceptedFriends(ownerId: string): FriendshipRecord[] {
    return this.db
      .prepare("SELECT * FROM friendships WHERE owner_id = ? AND status = 'ACCEPTED'")
      .all(ownerId) as unknown as FriendshipRecord[];
  }

  /**
   * Friend-List Privacy Lock:
   * Never exposes connections by default. When share_public_connections = true,
   * ONLY exposes Friend/Brother/Sister; Boyfriend/Girlfriend/Bestie remain strictly hidden.
   */
  getPublicSafeConnections(ownerId: string): Array<{
    friendNexusId: string;
    relationshipTag: RelationshipTag;
  }> {
    const owner = this.getUser(ownerId);
    if (!owner || !owner.share_public_connections) {
      return [];
    }
    const accepted = this.listAcceptedFriends(ownerId);
    return accepted
      .filter((f) => PUBLIC_SAFE_TAGS.has(f.relationship_tag))
      .map((f) => ({
        friendNexusId: f.friend_id,
        relationshipTag: f.relationship_tag,
      }));
  }

  toggleFriendPermission(
    ownerId: string,
    friendId: string,
    permission: PermissionKey,
    enabled: boolean
  ): FriendshipRecord {
    const allowedCols: PermissionKey[] = [
      'allow_alarm_set',
      'allow_calendar_write',
      'allow_notes',
      'allow_silent_wake',
      'allow_profile_read',
    ];
    if (!allowedCols.includes(permission)) {
      throw new Error(`Invalid permission key: ${permission}`);
    }
    const existing = this.getFriendship(ownerId, friendId);
    if (!existing) {
      throw new Error(`Friendship with ${friendId} not found`);
    }
    this.db
      .prepare(`UPDATE friendships SET ${permission} = ?, updated_at = ? WHERE owner_id = ? AND friend_id = ?`)
      .run(enabled ? 1 : 0, Date.now(), ownerId, friendId);
    return this.getFriendship(ownerId, friendId)!;
  }

  blockFriend(ownerId: string, friendId: string): void {
    const now = Date.now();
    this.db
      .prepare(
        `UPDATE friendships
         SET status = 'BLOCKED',
             allow_alarm_set = 0,
             allow_calendar_write = 0,
             allow_notes = 0,
             allow_silent_wake = 0,
             allow_profile_read = 0,
             updated_at = ?
         WHERE (owner_id = ? AND friend_id = ?) OR (owner_id = ? AND friend_id = ?)`
      )
      .run(now, ownerId, friendId, friendId, ownerId);
  }

  panicRevokeAll(ownerId: string): number {
    const now = Date.now();
    const res = this.db
      .prepare(
        `UPDATE friendships
         SET status = 'BLOCKED',
             allow_alarm_set = 0,
             allow_calendar_write = 0,
             allow_notes = 0,
             allow_silent_wake = 0,
             allow_profile_read = 0,
             updated_at = ?
         WHERE owner_id = ? OR friend_id = ?`
      )
      .run(now, ownerId, ownerId);
    return res.changes;
  }

  saveProfileCard(nexusId: string, facts: Record<string, unknown>): Record<string, unknown> {
    const existing = this.getProfileCard(nexusId);
    const merged = { ...existing, ...facts };
    this.db
      .prepare(
        `INSERT INTO profile_cards (nexus_id, facts_json, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(nexus_id) DO UPDATE SET facts_json = excluded.facts_json, updated_at = excluded.updated_at`
      )
      .run(nexusId, JSON.stringify(merged), Date.now());
    return merged;
  }

  getProfileCard(nexusId: string): Record<string, unknown> {
    const row = this.db
      .prepare('SELECT facts_json FROM profile_cards WHERE nexus_id = ?')
      .get(nexusId) as { facts_json: string } | undefined;
    if (!row) return {};
    try {
      return JSON.parse(row.facts_json) as Record<string, unknown>;
    } catch {
      return {};
    }
  }

  saveAiMemory(nexusId: string, memory: Record<string, unknown>): Record<string, unknown> {
    const existing = this.getAiMemory(nexusId);
    const merged = { ...existing, ...memory };
    this.db
      .prepare(
        `INSERT INTO ai_memories (nexus_id, memory_json, updated_at)
         VALUES (?, ?, ?)
         ON CONFLICT(nexus_id) DO UPDATE SET memory_json = excluded.memory_json, updated_at = excluded.updated_at`
      )
      .run(nexusId, JSON.stringify(merged), Date.now());
    return merged;
  }

  getAiMemory(nexusId: string): Record<string, unknown> {
    const row = this.db
      .prepare('SELECT memory_json FROM ai_memories WHERE nexus_id = ?')
      .get(nexusId) as { memory_json: string } | undefined;
    if (!row) return {};
    try {
      return JSON.parse(row.memory_json) as Record<string, unknown>;
    } catch {
      return {};
    }
  }

  checkAndIncrementQuota(
    senderId: string,
    recipientId: string,
    category: QuotaCategory,
    featureLabel?: string
  ): {
    allowed: boolean;
    count: number;
    limit: number;
    tier: SubscriptionTier;
    errorMessage?: string;
  } {
    const sender = this.getUser(senderId);
    const eff = this.getEffectiveSubscription(sender);
    const tier: SubscriptionTier = eff.tier;
    const limit = TIER_LIMITS[tier][category];
    const periodKey =
      category === 'offline_sms'
        ? new Date().toISOString().slice(0, 7) // YYYY-MM monthly
        : new Date().toISOString().slice(0, 10); // YYYY-MM-DD daily

    // Sum across all recipients for per-user daily/monthly rate limits
    const row = this.db
      .prepare(
        'SELECT COALESCE(SUM(count), 0) as total FROM daily_quotas WHERE sender_id = ? AND quota_date = ? AND category = ?'
      )
      .get(senderId, periodKey, category) as { total: number } | undefined;

    const current = row?.total ?? 0;
    if (current >= limit) {
      const label = featureLabel || category;
      const errorMessage =
        tier === 'FREE'
          ? `⛔ Free tier daily limit reached for ${label}. Upgrade to L3NZO-NEXUS Pro to continue.`
          : `⛔ Daily safe task quota reached for ${label} (${tier} limit: ${limit}).`;
      return { allowed: false, count: current, limit, tier, errorMessage };
    }

    const pairRow = this.db
      .prepare(
        'SELECT count FROM daily_quotas WHERE sender_id = ? AND recipient_id = ? AND quota_date = ? AND category = ?'
      )
      .get(senderId, recipientId, periodKey, category) as { count: number } | undefined;
    const nextPairCount = (pairRow?.count ?? 0) + 1;

    this.db
      .prepare(
        `INSERT INTO daily_quotas (sender_id, recipient_id, quota_date, category, count)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(sender_id, recipient_id, quota_date, category)
         DO UPDATE SET count = excluded.count`
      )
      .run(senderId, recipientId, periodKey, category, nextPairCount);

    return { allowed: true, count: current + 1, limit, tier };
  }

  enqueueOfflineTask(params: {
    taskId: string;
    senderId: string;
    recipientId: string;
    intent: string;
    packetBase64: string;
    smsFallbackToken: string | null;
  }): void {
    const now = Date.now();
    this.db
      .prepare(
        `INSERT INTO offline_queue (
          task_id, sender_id, recipient_id, intent, packet_base64, sms_fallback_token, status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'QUEUED', ?, ?)`
      )
      .run(
        params.taskId,
        params.senderId,
        params.recipientId,
        params.intent,
        params.packetBase64,
        params.smsFallbackToken,
        now,
        now
      );
  }

  getQueuedTasks(recipientId: string): Array<{
    task_id: string;
    sender_id: string;
    recipient_id: string;
    intent: string;
    packet_base64: string;
    sms_fallback_token: string | null;
    status: string;
    created_at: number;
  }> {
    return this.db
      .prepare("SELECT * FROM offline_queue WHERE recipient_id = ? AND status = 'QUEUED' ORDER BY created_at ASC")
      .all(recipientId) as Array<{
      task_id: string;
      sender_id: string;
      recipient_id: string;
      intent: string;
      packet_base64: string;
      sms_fallback_token: string | null;
      status: string;
      created_at: number;
    }>;
  }

  updateQueueStatus(
    taskId: string,
    status: 'DELIVERED' | 'ACK_SUCCESS' | 'ACK_DENIED'
  ): void {
    this.db
      .prepare('UPDATE offline_queue SET status = ?, updated_at = ? WHERE task_id = ?')
      .run(status, Date.now(), taskId);
  }

  saveReceipt(params: {
    taskId: string;
    senderId: string;
    recipientId: string;
    status: 'ACK_SUCCESS' | 'ACK_DENIED';
    message: string;
  }): void {
    this.db
      .prepare(
        `INSERT INTO receipts (task_id, sender_id, recipient_id, status, message, created_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(task_id) DO UPDATE SET status = excluded.status, message = excluded.message`
      )
      .run(params.taskId, params.senderId, params.recipientId, params.status, params.message, Date.now());
  }

  getReceipt(taskId: string): {
    task_id: string;
    sender_id: string;
    recipient_id: string;
    status: 'ACK_SUCCESS' | 'ACK_DENIED';
    message: string;
    created_at: number;
  } | undefined {
    return this.db
      .prepare('SELECT * FROM receipts WHERE task_id = ?')
      .get(taskId) as
      | {
          task_id: string;
          sender_id: string;
          recipient_id: string;
          status: 'ACK_SUCCESS' | 'ACK_DENIED';
          message: string;
          created_at: number;
        }
      | undefined;
  }

  addAuditLog(params: {
    actorId: string;
    targetId: string;
    action: string;
    status: string;
    detail?: string;
  }): void {
    this.db
      .prepare(
        'INSERT INTO audit_logs (actor_id, target_id, action, status, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      )
      .run(
        params.actorId,
        params.targetId,
        params.action,
        params.status,
        params.detail ?? null,
        Date.now()
      );
  }

  getAuditLogs(nexusId: string, limit = 50): Array<{
    id: number;
    actor_id: string;
    target_id: string;
    action: string;
    status: string;
    detail: string | null;
    created_at: number;
  }> {
    return this.db
      .prepare(
        'SELECT * FROM audit_logs WHERE actor_id = ? OR target_id = ? ORDER BY created_at DESC LIMIT ?'
      )
      .all(nexusId, nexusId, limit) as Array<{
      id: number;
      actor_id: string;
      target_id: string;
      action: string;
      status: string;
      detail: string | null;
      created_at: number;
    }>;
  }

  recordWebhookEventOnce(eventId: string, provider: string, nexusId: string | null): boolean {
    const res = this.db
      .prepare(
        'INSERT OR IGNORE INTO webhook_events (event_id, provider, nexus_id, created_at) VALUES (?, ?, ?, ?)'
      )
      .run(eventId, provider, nexusId, Date.now());
    return res.changes > 0;
  }

  markSmsTokenUsedOnce(tokenId: string): boolean {
    const res = this.db
      .prepare('INSERT OR IGNORE INTO used_sms_tokens (token_id, seen_at) VALUES (?, ?)')
      .run(tokenId, Date.now());
    return res.changes > 0;
  }
}
