# L3NZO-NEXUS (V1)

> **Zero-Cost, Serverless-Ready Universal Multi-AI MCP Protocol with Zero-Word Intent Vector Bridge**

Connect **ChatGPT, Gemini, Claude, and Antigravity IDE** across trusted friends using compact **512-byte Ed25519-signed binary packets**, mutual consent pairing, lock-screen alarms & calendar sync with `✓` return receipts, safe profile card sharing, offline store-and-forward queue + signed `L3NZO-WAKE:<token>` SMS fallback, opt-in Distress SOS, and on-demand Full Shutdown.

---

## Architecture

```mermaid
flowchart LR
    A["User A AI Client<br/>(Gemini / Antigravity / Claude / ChatGPT)"] -->|MCP stdio| M1["nexus-mcp-server<br/>512B Ed25519 Packet"]
    B["User B AI Client<br/>(ChatGPT / Claude / Gemini)"] -->|MCP stdio| M2["nexus-mcp-server<br/>512B Ed25519 Packet"]

    M1 <-->|WSS / HTTPS| R["nexus-relay-server<br/>Node.js + SQLite OR Cloudflare Workers + D1"]
    M2 <-->|WSS / HTTPS| R

    R -->|Online Push / WS| AND["nexus-android-bridge<br/>AlarmManager + CalendarContract + TTS"]
    R -->|Offline Fallback| SMS["Signed L3NZO-WAKE:&lt;token&gt; SMS"]
    SMS -->|NotificationListenerService| AND
    AND -->|✓ ACK_SUCCESS Receipt| R
```

---

## Strict Safety, Privacy, Daily Quota & Power Control Rules

1. **Zero-Cost Serverless-Ready Relay (`₹0/month`)**: Runs locally with Node.js + built-in SQLite (`node:sqlite`), or deploys to Cloudflare Workers + D1 (100k free requests/day) + FCM free push.
2. **Strict Tiered Daily Caps**: Per-user daily limits prevent spam:
   - **Free Tier**: 2 connections, **1** alarm/wake/day, **1** voice wake/day (30s), **10** AI messages/day, **2** calendar/note tasks/day, **2** profile card queries/day.
   - **Pro Tier (₹99/mo · \$7.99/mo)** & **Squad Tier (₹249/mo · \$14.99/mo)** unlock expanded limits & offline SMS fallbacks.
   - Excess Free-tier requests are rejected with `⛔ Free tier daily limit reached for <feature>. Upgrade to L3NZO-NEXUS Pro to continue.`
3. **Safe Friend Profile Card (Zero Chat History Leak)**: Only explicit facts saved via `save_my_nexus_profile` are shared. Raw AI chat history is never read, stored, or exposed.
4. **On-Demand Full Shutdown & Sleep Switch**: `shutdown_nexus_node` (or Android 1-tap toggle) powers off the node. Incoming requests immediately fail with `⛔ Node is currently shut down by user`, zero background listeners remain active, and no offline SMS fallback triggers. Resume anytime with `start_nexus_node`.
5. **Zero Silent Spying & Zero Lock-Screen Bypass**: Never accesses mic, camera, or browsing history in the background; never bypasses PIN/biometrics. Uses official `AlarmManager.setAlarmClock`, `CalendarContract`, and standard notifications.
6. **Mutual Consent with Auto-Enabled Utility Permissions**: Pairing via `user@l3nzo.nexus` + 8-character invite code (`L3NZO-XXXX-XXXX`, 10-min TTL) clearly discloses and auto-enables `allow_alarm_set`, `allow_calendar_write`, `allow_notes`, `allow_silent_wake`, and `allow_profile_read`, each toggleable OFF anytime.
7. **Audit Log & Opt-In Distress SOS**: Visible local/relay audit log (`get_audit_log`), 1-tap `panic_revoke_all`, instant `block_friend`, and opt-in `emergency_sos_enabled` triggered only on acute self-harm intent.

---

## Packages

- [`packages/neural-vector-codec`](packages/neural-vector-codec): 512-byte Ed25519-signed binary packet encoder/decoder + `L3NZO-WAKE:<token>` HMAC-SHA256 SMS fallback codec.
- [`packages/nexus-relay-server`](packages/nexus-relay-server): Node.js + WebSocket + SQLite relay server with Cloudflare Workers + D1 adapter (`wrangler.toml.example`, `schema.sql`).
- [`packages/nexus-mcp-server`](packages/nexus-mcp-server): Standard MCP server exposing `/l3nzo-nexus` onboarding prompt and all 17 safety-guarded tools.
- [`packages/nexus-android-bridge`](packages/nexus-android-bridge): Flutter + Kotlin Android companion service (`AlarmManager.setAlarmClock`, `CalendarContract`, `TextToSpeech`, `NotificationListenerService`, 1-tap Full Shutdown).
- [`packages/nexus-web-portal`](packages/nexus-web-portal): Dark-mode (`#0E1117` + `#00F5D4`) landing, Nexus ID setup, and Privacy/Terms page.

---

## Quick Start (Local Zero-Cost Mode)

```bash
npm install
npm run build
npm test
```

Start the local relay server:
```bash
npm run start:relay
```

---

## Multi-AI MCP Client Setup

Add the following MCP server configuration to **Claude Desktop**, **Gemini CLI**, **Antigravity IDE**, or **ChatGPT Desktop/MCP**:

```json
{
  "mcpServers": {
    "l3nzo-nexus": {
      "command": "node",
      "args": ["E:/l3nzo_nexus_mcp/packages/nexus-mcp-server/dist/index.js"],
      "env": {
        "NEXUS_RELAY_URL": "http://127.0.0.1:8787",
        "NEXUS_RELAY_WS_URL": "ws://127.0.0.1:8787",
        "NEXUS_STATE_DIR": "./.nexus-state"
      }
    }
  }
}
```

Then run `/l3nzo-nexus` in your AI chat to start interactive onboarding!

---

## Cloudflare Workers + D1 Free-Tier Deployment

1. Install Wrangler: `npm install -g wrangler`
2. Create D1 database: `wrangler d1 create l3nzo-nexus-db`
3. Copy `packages/nexus-relay-server/wrangler.toml.example` to `packages/nexus-relay-server/wrangler.toml` (gitignored) and set your returned `database_id`.
4. Apply schema:
   ```bash
   wrangler d1 execute l3nzo-nexus-db --remote --file=packages/nexus-relay-server/schema.sql
   ```
5. Set SMS signing secret & deploy:
   ```bash
   cd packages/nexus-relay-server
   wrangler secret put NEXUS_SMS_SIGNING_SECRET
   wrangler deploy
   ```

