-- L3NZO-NEXUS Relay Schema (Compatible with both Node.js SQLite and Cloudflare D1)

CREATE TABLE IF NOT EXISTS users (
  nexus_id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  public_key_pem TEXT NOT NULL,
  power_state TEXT NOT NULL DEFAULT 'ONLINE' CHECK (power_state IN ('ONLINE', 'OFFLINE', 'SHUTDOWN')),
  dnd_paused INTEGER NOT NULL DEFAULT 0,
  subscription_tier TEXT NOT NULL DEFAULT 'FREE' CHECK (subscription_tier IN ('FREE', 'PRO', 'SQUAD')),
  plan_expires_at INTEGER,
  pin_hash TEXT,
  share_public_connections INTEGER NOT NULL DEFAULT 0,
  emergency_sos_enabled INTEGER NOT NULL DEFAULT 0,
  emergency_contact_id TEXT,
  fcm_token TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS invite_codes (
  code TEXT PRIMARY KEY,
  owner_nexus_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_by TEXT,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (owner_nexus_id) REFERENCES users(nexus_id)
);

-- Directional permission & friendship table: owner_id controls what friend_id can do on owner_id's device
CREATE TABLE IF NOT EXISTS friendships (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id TEXT NOT NULL,
  friend_id TEXT NOT NULL,
  relationship_tag TEXT NOT NULL DEFAULT 'Friend' CHECK (
    relationship_tag IN ('Sister', 'Brother', 'Parent', 'Friend', 'Boyfriend', 'Girlfriend', 'Bestie', 'Spouse', 'Guardian')
  ),
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'ACCEPTED', 'BLOCKED')),
  requested_by TEXT NOT NULL,
  allow_alarm_set INTEGER NOT NULL DEFAULT 1,
  allow_calendar_write INTEGER NOT NULL DEFAULT 1,
  allow_notes INTEGER NOT NULL DEFAULT 1,
  allow_silent_wake INTEGER NOT NULL DEFAULT 1,
  allow_profile_read INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE(owner_id, friend_id)
);

CREATE TABLE IF NOT EXISTS profile_cards (
  nexus_id TEXT PRIMARY KEY,
  facts_json TEXT NOT NULL DEFAULT '{}',
  updated_at INTEGER NOT NULL,
  FOREIGN KEY (nexus_id) REFERENCES users(nexus_id)
);

CREATE TABLE IF NOT EXISTS ai_memories (
  nexus_id TEXT PRIMARY KEY,
  memory_json TEXT NOT NULL DEFAULT '{}',
  updated_at INTEGER NOT NULL,
  FOREIGN KEY (nexus_id) REFERENCES users(nexus_id)
);

CREATE TABLE IF NOT EXISTS daily_quotas (
  sender_id TEXT NOT NULL,
  recipient_id TEXT NOT NULL,
  quota_date TEXT NOT NULL,
  category TEXT NOT NULL CHECK (
    category IN ('alarms_wakes', 'voice_wake', 'messages', 'calendar_notes', 'profile_queries', 'offline_sms')
  ),
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (sender_id, recipient_id, quota_date, category)
);

CREATE TABLE IF NOT EXISTS offline_queue (
  task_id TEXT PRIMARY KEY,
  sender_id TEXT NOT NULL,
  recipient_id TEXT NOT NULL,
  intent TEXT NOT NULL,
  packet_base64 TEXT NOT NULL,
  sms_fallback_token TEXT,
  status TEXT NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'DELIVERED', 'ACK_SUCCESS', 'ACK_DENIED')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  action TEXT NOT NULL,
  status TEXT NOT NULL,
  detail TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS receipts (
  task_id TEXT PRIMARY KEY,
  sender_id TEXT NOT NULL,
  recipient_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACK_SUCCESS', 'ACK_DENIED')),
  message TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS system_settings (
  setting_key TEXT PRIMARY KEY,
  setting_value TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_events (
  event_id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  nexus_id TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS used_sms_tokens (
  token_id TEXT PRIMARY KEY,
  seen_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY,
  client_name TEXT NOT NULL,
  redirect_uris_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_codes (
  code TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  nexus_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
