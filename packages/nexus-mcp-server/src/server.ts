import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { NexusClient } from './client';

export function createNexusMcpServer(client?: NexusClient): {
  server: McpServer;
  client: NexusClient;
} {
  const nexusClient =
    client ??
    new NexusClient({
      stateDir: process.env.NEXUS_STATE_DIR || './.nexus-state',
      nexusId: process.env.NEXUS_ID || undefined,
    });

  const server = new McpServer({
    name: 'l3nzo-nexus',
    version: '1.0.0',
  });

  // Interactive /l3nzo-nexus Onboarding & Control Prompt
  (server as unknown as {
    prompt: (
      name: string,
      description: string,
      argsSchema: Record<string, unknown>,
      cb: (args: { action?: string }) => Promise<unknown>
    ) => void;
  }).prompt(
    'l3nzo-nexus',
    'Interactive L3NZO-NEXUS onboarding, friend pairing, safe profile setup, power control, and friend action guide',
    {
      action: z
        .string()
        .optional()
        .describe('Optional starting step: onboard, pair, profile, permissions, shutdown, or action'),
    },
    async ({ action }: { action?: string }) => {
      const focus = action ? `Focused step: ${action}\n\n` : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: `${focus}Welcome to L3NZO-NEXUS (Zero-Cost Multi-AI Intent Vector Bridge).
Guide me step-by-step through the following options:
1. **Create / Register Nexus ID**: Call \`register_nexus_id\` with my chosen ID (e.g. \`alex@l3nzo.nexus\`).
2. **Pair with a Friend (Mutual Consent & Relationship Tag Dropdown)**:
   - Share my 8-character invite code via \`generate_invite_code\` (format \`L3NZO-XXXX-XXXX\`, 10-min TTL), OR
   - Enter a friend's invite code via \`send_friend_request\` and choose a \`relationship_tag\`:
     * **Free Tier Tags (max 2 connections)**: \`Sister\`, \`Brother\`, \`Parent\`, \`Friend\`
     * **Pro / Squad Tags (🔒 requires Pro ₹149/mo or Squad ₹349/mo)**: \`Boyfriend\`, \`Girlfriend\`, \`Bestie\`, \`Spouse\`, \`Guardian\`
   - Accepting via \`accept_friend_request\` clearly discloses & auto-enables \`allow_alarm_set\`, \`allow_calendar_write\`, \`allow_notes\`, \`allow_silent_wake\`, and \`allow_profile_read\`.
3. **Save Safe Friend Profile Card & Friend-List Privacy Lock**:
   - Call \`save_my_nexus_profile\` with only the exact facts I want friends to see. Raw AI chat history is never read or shared.
   - Other connections are NEVER exposed by default; even if \`share_public_connections = true\`, only \`Friend\`, \`Brother\`, and \`Sister\` can be listed (\`Boyfriend\`, \`Girlfriend\`, \`Bestie\` stay strictly private).
4. **Tiered Rate Limits & Pro Upgrade (\`get_pro_pricing_quote\`)**:
   - **Free**: 2 connections, 1 alarm/wake/day, 1 voice wake/day (30s), 10 messages/day, 2 calendar/notes/day, 2 profile queries/day, 0 offline SMS/mo.
   - **Pro (₹149/mo or \$9.99/mo)**: 6 connections, 5 alarms/wakes/day, 10 voice wakes/day, 100 messages/day, 20 calendar/notes/day, 25 profile queries/day, 3 offline SMS/mo.
   - **Squad (₹349/mo or \$19.99/mo)**: 15 connections, 15 alarms/wakes/day, 30 voice wakes/day, 500 messages/day, 100 calendar/notes/day, unlimited profile queries, 15 offline SMS/mo.
5. **Safety, Audit & Personal Do-Not-Disturb**:
   - View activity via \`get_audit_log\`, block via \`block_friend\`, revoke all via \`panic_revoke_all\`, or temporarily pause incoming alarms/calls on your own phone via \`set_dnd_pause\`.`,
            },
          },
        ],
      };
    }
  );

  const wrap = async (fn: () => Promise<unknown>) => {
    try {
      const result = await fn();
      return {
        content: [{ type: 'text' as const, text: JSON.stringify(result, null, 2) }],
      };
    } catch (err) {
      return {
        isError: true,
        content: [
          {
            type: 'text' as const,
            text: err instanceof Error ? err.message : String(err),
          },
        ],
      };
    }
  };

  // Helper to avoid exponential TypeScript generic instantiation in McpServer.tool overloads
  const registerTool = <T extends z.ZodRawShape>(
    name: string,
    description: string,
    shape: T,
    handler: (args: z.infer<z.ZodObject<T>>) => Promise<{
      isError?: boolean;
      content: Array<{ type: 'text'; text: string }>;
    }>
  ) => {
    (server as unknown as {
      tool: (
        n: string,
        d: string,
        s: Record<string, unknown>,
        h: (a: unknown) => Promise<unknown>
      ) => void;
    }).tool(name, description, shape, handler as (a: unknown) => Promise<unknown>);
  };

  registerTool(
    'register_nexus_id',
    'Register or load a Nexus ID (e.g. user@l3nzo.nexus) with an Ed25519 keypair and connect to the relay',
    {
      nexus_id: z.string().describe('Unique Nexus ID, e.g. alex@l3nzo.nexus'),
      display_name: z.string().optional().describe('Human-friendly display name'),
      emergency_sos_enabled: z
        .boolean()
        .optional()
        .describe('Opt-in flag for acute distress SOS (default false)'),
      emergency_contact_id: z
        .string()
        .optional()
        .describe('Optional trusted friend Nexus ID for opt-in SOS'),
    },
    async ({ nexus_id, display_name, emergency_sos_enabled, emergency_contact_id }) =>
      wrap(() =>
        nexusClient.registerNexusId({
          nexusId: nexus_id,
          displayName: display_name,
          emergencySosEnabled: emergency_sos_enabled,
          emergencyContactId: emergency_contact_id,
        })
      )
  );

  registerTool(
    'generate_invite_code',
    'Generate a collision-free 8-character invite code (L3NZO-XXXX-XXXX) with a 10-minute TTL',
    {},
    async () => wrap(() => nexusClient.generateInviteCode())
  );

  const relationshipEnum = z.enum([
    'Sister',
    'Brother',
    'Parent',
    'Friend',
    'Boyfriend',
    'Girlfriend',
    'Bestie',
    'Spouse',
    'Guardian',
  ]);

  registerTool(
    'send_friend_request',
    'Pair with a friend using their 8-char invite code (L3NZO-XXXX-XXXX) or Nexus ID and a relationship tag',
    {
      invite_code: z.string().optional().describe('8-char invite code (L3NZO-XXXX-XXXX)'),
      target_nexus_id: z.string().optional().describe('Target friend Nexus ID'),
      relationship_tag: relationshipEnum
        .optional()
        .describe('Free: Sister, Brother, Parent, Friend. Pro: Boyfriend, Girlfriend, Bestie, Spouse, Guardian'),
    },
    async ({ invite_code, target_nexus_id, relationship_tag }) =>
      wrap(() =>
        nexusClient.sendFriendRequest({
          inviteCode: invite_code,
          targetNexusId: target_nexus_id,
          relationshipTag: relationship_tag,
        })
      )
  );

  registerTool(
    'accept_friend_request',
    'Accept a friend request with mutual consent (auto-enables utility permissions by default)',
    {
      requester_nexus_id: z.string().describe('Nexus ID of the friend who sent the request'),
      relationship_tag: relationshipEnum.optional(),
    },
    async ({ requester_nexus_id, relationship_tag }) =>
      wrap(() => nexusClient.acceptFriendRequest(requester_nexus_id, relationship_tag))
  );

  registerTool(
    'toggle_friend_permission',
    'Turn an individual utility permission ON or OFF for a specific friend',
    {
      friend_nexus_id: z.string(),
      permission: z.enum([
        'allow_alarm_set',
        'allow_calendar_write',
        'allow_notes',
        'allow_silent_wake',
        'allow_profile_read',
      ]),
      enabled: z.boolean(),
    },
    async ({ friend_nexus_id, permission, enabled }) =>
      wrap(() =>
        nexusClient.toggleFriendPermission({
          friendNexusId: friend_nexus_id,
          permission,
          enabled,
        })
      )
  );

  registerTool(
    'save_my_nexus_profile',
    'Save explicit Safe Friend Profile Card facts (zero AI chat history is ever stored or shared)',
    {
      facts: z
        .record(z.unknown())
        .describe('Key-value safe facts, e.g. {"birthday":"Aug 7","blood_group":"O+","city":"Chennai"}'),
      share_public_connections: z
        .boolean()
        .optional()
        .describe('Optional: if true, only Friend/Brother/Sister tags can be listed (never Boyfriend/Girlfriend/Bestie)'),
    },
    async ({ facts, share_public_connections }) =>
      wrap(() => nexusClient.saveMyNexusProfile(facts, share_public_connections))
  );

  registerTool(
    'get_friend_profile',
    'Query an approved friend Safe Profile Card (max 5 queries/day; never accesses chat history)',
    {
      friend_nexus_id: z.string(),
      query: z.string().optional().describe('Optional field filter like birthday or blood_group'),
    },
    async ({ friend_nexus_id, query }) =>
      wrap(() => nexusClient.getFriendProfile(friend_nexus_id, query))
  );

  registerTool(
    'sync_ai_memory',
    'Sync basic everyday AI memory/context (hobbies, current projects, schedule) for Safe AI-Memory Answering',
    {
      memory: z.record(z.unknown()).describe('Key-value memory facts; sensitive items are auto-redacted on query'),
    },
    async ({ memory }) => wrap(() => nexusClient.syncAiMemory(memory))
  );

  registerTool(
    'query_friend_ai_memory',
    'Query an approved friend synced AI memory with mandatory Safety & Privacy Sanitizer (blocks NSFW, passwords/OTPs, bank details, abuse, and private relationships)',
    {
      friend_nexus_id: z.string(),
      query: z.string().describe('Safe question or topic, e.g. birthday, hobbies, current_project, schedule'),
    },
    async ({ friend_nexus_id, query }) =>
      wrap(() => nexusClient.queryFriendAiMemory(friend_nexus_id, query))
  );

  registerTool(
    'set_friend_alarm',
    'Set a 12-hour AM/PM alarm on an approved friend phone (max 3 wake/alarm triggers/day)',
    {
      friend_nexus_id: z.string(),
      time_12h: z.string().describe('12-hour time e.g. "6:00 AM"'),
      label: z.string().optional(),
    },
    async ({ friend_nexus_id, time_12h, label }) =>
      wrap(() =>
        nexusClient.setFriendAlarm({
          friendNexusId: friend_nexus_id,
          time12h: time_12h,
          label,
        })
      )
  );

  registerTool(
    'add_friend_calendar_event',
    'Add a calendar event on an approved friend device (max 5 calendar/note tasks/day)',
    {
      friend_nexus_id: z.string(),
      title: z.string(),
      start_time_iso: z.string().describe('ISO-8601 timestamp or human-readable date/time'),
      notes: z.string().optional(),
    },
    async ({ friend_nexus_id, title, start_time_iso, notes }) =>
      wrap(() =>
        nexusClient.addFriendCalendarEvent({
          friendNexusId: friend_nexus_id,
          title,
          startTimeIso: start_time_iso,
          notes,
        })
      )
  );

  registerTool(
    'send_friend_note',
    'Send a quick note to an approved friend device (max 5 calendar/note tasks/day)',
    {
      friend_nexus_id: z.string(),
      note: z.string(),
    },
    async ({ friend_nexus_id, note }) =>
      wrap(() =>
        nexusClient.sendFriendNote({
          friendNexusId: friend_nexus_id,
          note,
        })
      )
  );

  registerTool(
    'wake_friend_device',
    'Ring/wake an approved friend device even on lock-screen/silent',
    {
      friend_nexus_id: z.string(),
      message: z.string().optional(),
      urgent: z.boolean().optional(),
    },
    async ({ friend_nexus_id, message, urgent }) =>
      wrap(() =>
        nexusClient.wakeFriendDevice({
          friendNexusId: friend_nexus_id,
          message,
          urgent,
        })
      )
  );

  registerTool(
    'send_friend_message',
    'Send an AI-to-AI message/ping to an approved friend (Free: 10/day, Pro: 100/day, Squad: 500/day)',
    {
      friend_nexus_id: z.string(),
      message: z.string(),
    },
    async ({ friend_nexus_id, message }) =>
      wrap(() =>
        nexusClient.sendFriendMessage({
          friendNexusId: friend_nexus_id,
          message,
        })
      )
  );

  registerTool(
    'voice_wake_friend',
    'Trigger a 30s voice wake call on an approved friend device (Free: 1/day, Pro: 10/day, Squad: 30/day)',
    {
      friend_nexus_id: z.string(),
      message: z.string().optional(),
    },
    async ({ friend_nexus_id, message }) =>
      wrap(() =>
        nexusClient.voiceWakeFriend({
          friendNexusId: friend_nexus_id,
          message,
        })
      )
  );

  registerTool(
    'trigger_distress_sos',
    'Opt-in Distress SOS alert triggered only when user directly expresses acute self-harm intent',
    {
      friend_nexus_id: z.string(),
      reason: z.string().optional(),
      enable_opt_in: z
        .boolean()
        .optional()
        .describe('Explicitly opt in if not already enabled'),
    },
    async ({ friend_nexus_id, reason, enable_opt_in }) =>
      wrap(() =>
        nexusClient.triggerDistressSos({
          friendNexusId: friend_nexus_id,
          reason,
          enableOptIn: enable_opt_in,
        })
      )
  );

  registerTool(
    'get_audit_log',
    'Retrieve the local/relay audit log ("Who did what & when") for the active Nexus ID',
    {},
    async () => wrap(() => nexusClient.getAuditLog())
  );

  registerTool(
    'block_friend',
    'Instant kill-switch to block a friend and revoke all their permissions',
    {
      friend_nexus_id: z.string(),
    },
    async ({ friend_nexus_id }) => wrap(() => nexusClient.blockFriend(friend_nexus_id))
  );

  registerTool(
    'panic_revoke_all',
    '1-tap panic switch that immediately revokes and blocks all friend connections',
    {},
    async () => wrap(() => nexusClient.panicRevokeAll())
  );

  registerTool(
    'set_dnd_pause',
    'Temporarily pause or resume incoming alarms, calls, and notes on your own phone (Do-Not-Disturb)',
    {
      paused: z.boolean().describe('true to pause incoming alarms/calls, false to resume'),
    },
    async ({ paused }) => wrap(() => nexusClient.setDndPause(paused))
  );

  registerTool(
    'get_pro_pricing_quote',
    'Get Geo-Aware PPP Pro pricing quote (INR ₹149/mo, USD $4.99/mo, or USD $9.99/mo) with 4-layer Anti-VPN verification',
    {
      country: z.string().optional().describe('Optional ISO-3166-1 alpha-2 country code (e.g. IN, US, BR)'),
      timezone: z.string().optional().describe('Client IANA timezone (e.g. Asia/Kolkata, America/New_York)'),
      sim_mcc: z.string().optional().describe('Android SIM MCC (e.g. 404 for India, 310 for US)'),
      asn: z.string().optional().describe('Optional client ASN (e.g. AS14061)'),
      ip: z.string().optional().describe('Optional client IP address'),
    },
    async ({ country, timezone, sim_mcc, asn, ip }) =>
      wrap(() =>
        nexusClient.getProPricingQuote({
          country,
          timezone,
          simMcc: sim_mcc,
          asn,
          ip,
        })
      )
  );

  return { server, client: nexusClient };
}

export async function startStdioMcpServer(): Promise<void> {
  const { server } = createNexusMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

