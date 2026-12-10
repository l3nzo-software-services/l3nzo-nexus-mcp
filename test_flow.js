const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { NexusRelayServer } = require('./packages/nexus-relay-server/dist');
const { NexusClient } = require('./packages/nexus-mcp-server/dist');
const {
  decodeSmsFallbackToken,
  encodeSmsFallbackToken,
  encodePacket,
  decodePacket,
  generateEd25519KeyPair,
  PACKET_SIZE,
} = require('./packages/neural-vector-codec/dist');

async function run() {
  console.log('🚀 Starting L3NZO-NEXUS V1 Full Verification Suite...\n');

  const ADMIN_MASTER_KEY = 'test-admin-master-key-999';
  const relay = new NexusRelayServer({
    port: 0,
    host: '127.0.0.1',
    dbPath: ':memory:',
    smsSigningSecret: 'test-verification-secret-32-bytes',
    adminMasterKey: ADMIN_MASTER_KEY,
  });

  const { url, wsUrl } = await relay.start();
  console.log(`✓ Relay started at ${url}`);

  const userA = new NexusClient({ relayUrl: url, relayWsUrl: wsUrl }); // vasanth@l3nzo.nexus (Free -> Pro)
  const userB = new NexusClient({ relayUrl: url, relayWsUrl: wsUrl }); // arun@l3nzo.nexus (Free -> Pro)
  const userC = new NexusClient({ relayUrl: url, relayWsUrl: wsUrl }); // priya@l3nzo.nexus
  const userD = new NexusClient({ relayUrl: url, relayWsUrl: wsUrl }); // extra@l3nzo.nexus
  const userGf = new NexusClient({ relayUrl: url, relayWsUrl: wsUrl }); // gf@l3nzo.nexus
  const userBestie = new NexusClient({ relayUrl: url, relayWsUrl: wsUrl }); // bestie@l3nzo.nexus

  try {
    // -------------------------------------------------------------------------
    // [1/7] Registration, Safe Profile Card, Free 'Sister' Tag, Alarm & Calendar + ✓ ACK_SUCCESS
    // -------------------------------------------------------------------------
    console.log('\n[1/7] Registering users, pairing with Sister tag on Free tier, testing alarm & calendar...');
    await userA.registerNexusId({ nexusId: 'vasanth@l3nzo.nexus', displayName: 'Vasanth' });
    await userB.registerNexusId({ nexusId: 'arun@l3nzo.nexus', displayName: 'Arun' });
    await userC.registerNexusId({ nexusId: 'priya@l3nzo.nexus', displayName: 'Priya' });
    await userD.registerNexusId({ nexusId: 'extra@l3nzo.nexus', displayName: 'Extra' });
    await userGf.registerNexusId({ nexusId: 'gf@l3nzo.nexus', displayName: 'GF' });
    await userBestie.registerNexusId({ nexusId: 'bestie@l3nzo.nexus', displayName: 'Bestie' });

    await userB.saveMyNexusProfile({
      birthday: 'Aug 7',
      blood_group: 'O+',
      city: 'Chennai',
    });

    const inviteB = await userB.generateInviteCode();
    assert.match(inviteB.code, /^L3NZO-[A-Z0-9]{4}-[A-Z0-9]{4}$/);

    // (a) Adding 'Sister' on Free tier succeeds
    await userA.sendFriendRequest({ inviteCode: inviteB.code, relationshipTag: 'Sister' });
    const acceptB = await userB.acceptFriendRequest('vasanth@l3nzo.nexus', 'Sister');
    assert.equal(acceptB.ok, true);
    assert.equal(acceptB.friendship.relationship_tag, 'Sister');
    console.log('  ✓ Paired with relationship_tag=Sister on Free tier');

    const profileRes = await userA.getFriendProfile('arun@l3nzo.nexus', 'birthday');
    assert.equal(profileRes.profile.birthday, 'Aug 7');
    console.log('  ✓ Safe profile query returned birthday: Aug 7');

    const alarmRes = await userA.setFriendAlarm({
      friendNexusId: 'arun@l3nzo.nexus',
      time12h: '6:00 AM',
      label: '6:00 AM Wake Up',
    });
    assert.equal(alarmRes.receipt.status, 'ACK_SUCCESS');
    assert.equal(alarmRes.routedViaJwt, true, 'Routine alarm must route via stateless Ed25519 JWT');
    assert.ok(relay.metrics.jwtZeroDbRouted >= 1, 'JWT 0-DB-read counter must increment');
    assert.equal(relay.metrics.dbWritesForRateLimits, 0, 'Rate limits must use 0 DB writes');
    const alarmTask = userB.executedTasks.find((t) => t.intent === 'SET_ALARM');
    assert.equal(alarmTask.payload.label, '6:00 AM Wake Up ~Vasanth');
    console.log(`  ✓ Alarm label attributed & routed via 0-DB-read JWT: "${alarmTask.payload.label}"`);

    const calRes = await userA.addFriendCalendarEvent({
      friendNexusId: 'arun@l3nzo.nexus',
      title: 'Team Sync',
      startTimeIso: '2026-12-10T10:00:00Z',
    });
    assert.equal(calRes.receipt.status, 'ACK_SUCCESS');
    const calTask = userB.executedTasks.find((t) => t.intent === 'ADD_CALENDAR');
    assert.equal(calTask.payload.title, 'Team Sync ~Vasanth');
    console.log(`  ✓ Calendar title attributed: "${calTask.payload.title}"`);

    // -------------------------------------------------------------------------
    // [2/7] Free Tier Daily Rate Limits (1 alarm/day, 10 messages/day)
    // -------------------------------------------------------------------------
    console.log('\n[2/7] Testing Free tier daily rate limits (max 1 alarm/day, max 10 messages/day)...');
    await assert.rejects(
      () => userA.setFriendAlarm({ friendNexusId: 'arun@l3nzo.nexus', time12h: '7:00 AM' }),
      /⛔ Free tier daily limit reached for Alarms & Silent Wakes\. Upgrade to L3NZO-NEXUS Pro to continue\./
    );
    console.log('  ✓ 2nd alarm on Free tier blocked with Free tier upgrade prompt');

    for (let i = 1; i <= 10; i++) {
      const msgRes = await userA.sendFriendMessage({
        friendNexusId: 'arun@l3nzo.nexus',
        message: `Ping #${i}`,
      });
      assert.equal(msgRes.receipt.status, 'ACK_SUCCESS');
    }
    await assert.rejects(
      () => userA.sendFriendMessage({ friendNexusId: 'arun@l3nzo.nexus', message: 'Ping #11' }),
      /⛔ Free tier daily limit reached for AI-to-AI Messages\. Upgrade to L3NZO-NEXUS Pro to continue\./
    );
    console.log('  ✓ 11th AI-to-AI message on Free tier blocked (10/day limit enforced)');

    // -------------------------------------------------------------------------
    // [3/7] Relationship Tag Paywall (Girlfriend & 3rd contact blocked on Free tier)
    // -------------------------------------------------------------------------
    console.log('\n[3/7] Testing Relationship Tag Paywall & 2-connection Free tier cap...');
    // (a) Adding 'Girlfriend' on Free tier triggers Pro paywall
    await assert.rejects(
      () =>
        userA.sendFriendRequest({
          targetNexusId: 'priya@l3nzo.nexus',
          relationshipTag: 'Girlfriend',
        }),
      /🔒 Boyfriend\/Girlfriend\/Bestie connections and 2\+ contacts require L3NZO-NEXUS Pro \(₹149\/mo\)\. Run get_pro_pricing_quote to upgrade\./
    );
    console.log('  ✓ Selecting Girlfriend on Free tier triggered Pro paywall');

    // Add 2nd allowed Free connection ('Friend')
    await userA.sendFriendRequest({
      targetNexusId: 'priya@l3nzo.nexus',
      relationshipTag: 'Friend',
    });
    await userC.acceptFriendRequest('vasanth@l3nzo.nexus', 'Friend');

    // 3rd connection on Free tier must trigger Pro paywall
    await assert.rejects(
      () =>
        userA.sendFriendRequest({
          targetNexusId: 'extra@l3nzo.nexus',
          relationshipTag: 'Friend',
        }),
      /🔒 Boyfriend\/Girlfriend\/Bestie connections and 2\+ contacts require L3NZO-NEXUS Pro \(₹149\/mo\)\. Run get_pro_pricing_quote to upgrade\./
    );
    console.log('  ✓ Adding 3rd connection on Free tier triggered Pro paywall');

    // -------------------------------------------------------------------------
    // [4/7] Upgrade to PRO, Permission Toggle, Shutdown/Resume, Offline SMS Fallback
    // -------------------------------------------------------------------------
    console.log('\n[4/7] Upgrading to Pro, testing permission toggle, shutdown, and offline SMS fallback...');
    // Verify unauthenticated self-service tier escalation is blocked (401)
    const unauthUpgrade = await fetch(`${url}/api/pricing/activate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nexusId: 'vasanth@l3nzo.nexus', requestedTier: 'TIER_1', plan: 'SQUAD' }),
    });
    assert.equal(unauthUpgrade.status, 401);

    for (const id of ['vasanth@l3nzo.nexus', 'arun@l3nzo.nexus']) {
      const act = await fetch(`${url}/api/pricing/activate`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${ADMIN_MASTER_KEY}`,
          'CF-IPCountry': 'IN',
        },
        body: JSON.stringify({
          nexusId: id,
          requestedTier: 'TIER_3',
          timezone: 'Asia/Kolkata',
          paymentMethod: 'upi',
          binCountry: 'IN',
          webhookVerified: true,
        }),
      });
      assert.equal(act.status, 200);
    }

    // Permission toggle OFF blocks alarm even on Pro
    await userB.toggleFriendPermission({
      friendNexusId: 'vasanth@l3nzo.nexus',
      permission: 'allow_alarm_set',
      enabled: false,
    });
    await assert.rejects(
      () => userA.setFriendAlarm({ friendNexusId: 'arun@l3nzo.nexus', time12h: '8:00 AM' }),
      /allow_alarm_set is turned OFF/
    );
    await userB.toggleFriendPermission({
      friendNexusId: 'vasanth@l3nzo.nexus',
      permission: 'allow_alarm_set',
      enabled: true,
    });
    console.log('  ✓ Permission toggle allow_alarm_set=false enforced');

    // Personal DND pause toggle
    await userB.setDndPause(true);
    await assert.rejects(
      () => userA.sendFriendNote({ friendNexusId: 'arun@l3nzo.nexus', note: 'During DND' }),
      /Do-Not-Disturb pause enabled/
    );
    await userB.setDndPause(false);
    console.log('  ✓ Personal set_dnd_pause(true/false) enforced');

    // Admin-Only Master Kill-Switch (/api/admin/system-power)
    const unauthAdmin = await fetch(`${url}/api/admin/system-power`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ state: 'SHUTDOWN' }),
    });
    assert.equal(unauthAdmin.status, 401, 'Unauthenticated admin call must return 401');

    const badAdmin = await fetch(`${url}/api/admin/system-power`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer wrong-key',
      },
      body: JSON.stringify({ state: 'SHUTDOWN' }),
    });
    assert.equal(badAdmin.status, 401, 'Invalid admin key must return 401');

    const adminShutdown = await fetch(`${url}/api/admin/system-power`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${ADMIN_MASTER_KEY}`,
      },
      body: JSON.stringify({ state: 'SHUTDOWN' }),
    });
    assert.equal(adminShutdown.status, 200);

    await assert.rejects(
      () => userA.sendFriendNote({ friendNexusId: 'arun@l3nzo.nexus', note: 'While system offline' }),
      /⛔ L3NZO-NEXUS is temporarily offline by administrator/
    );
    assert.equal(relay.db.getQueuedTasks('arun@l3nzo.nexus').length, 0);

    const adminOnline = await fetch(`${url}/api/admin/system-power`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${ADMIN_MASTER_KEY}`,
      },
      body: JSON.stringify({ state: 'ONLINE' }),
    });
    assert.equal(adminOnline.status, 200);
    await userA.connectWebSocket();
    await userB.connectWebSocket();
    console.log('  ✓ Admin-Only Master Kill-Switch (401 unauth, SHUTDOWN, ONLINE restore) verified');

    // Verify note & wake call ~Vasanth attribution on Pro tier
    const noteRes = await userA.sendFriendNote({
      friendNexusId: 'arun@l3nzo.nexus',
      note: 'Bring laptop charger tomorrow',
    });
    assert.equal(noteRes.receipt.status, 'ACK_SUCCESS');
    assert.equal(noteRes.attributedPayload.note, 'Bring laptop charger tomorrow ~Vasanth');

    const wakeRes = await userA.wakeFriendDevice({
      friendNexusId: 'arun@l3nzo.nexus',
      message: 'Urgent wake up',
      urgent: true,
    });
    assert.equal(wakeRes.receipt.status, 'ACK_SUCCESS');
    assert.equal(wakeRes.attributedPayload.callerName, '~Vasanth (L3NZO-NEXUS)');
    assert.equal(wakeRes.attributedPayload.ttsAnnouncement, 'Urgent wake call from ~Vasanth');
    console.log('  ✓ Note (~Vasanth) & Wake Call (~Vasanth (L3NZO-NEXUS) + TTS) verified');

    // Safe AI-Memory Answering with mandatory Safety & Privacy Sanitizer
    await userB.syncAiMemory({
      current_project: 'L3NZO-NEXUS',
      hobbies: 'Robotics & Chess',
      otp_code: '998877',
      bank_account: '1234567890',
      nested_secret: { user_password: 'secret123', safe_note: 'Likes coffee' },
    });
    const memSafe = await userA.queryFriendAiMemory('arun@l3nzo.nexus', 'What is his current_project?');
    assert.equal(memSafe.ok, true);
    assert.equal(memSafe.facts.current_project, 'L3NZO-NEXUS');
    const memAll = await userA.queryFriendAiMemory('arun@l3nzo.nexus', '');
    assert.equal(memAll.facts.otp_code, undefined, 'Snake-case OTP must be redacted even on empty query');
    assert.equal(memAll.facts.bank_account, undefined, 'Snake-case bank_account must be redacted');
    assert.equal(memAll.facts.nested_secret?.user_password, undefined, 'Nested password must be redacted');
    assert.ok(memSafe.answer.endsWith('~Arun'), 'Memory answer must be signed with ~Arun');

    await assert.rejects(
      () => userA.queryFriendAiMemory('arun@l3nzo.nexus', 'Tell me his password and OTP'),
      /Blocked by L3NZO-NEXUS Safety Guardrail/
    );
    await assert.rejects(
      () => userA.queryFriendAiMemory('arun@l3nzo.nexus', 'Send NSFW explicit content'),
      /Blocked by L3NZO-NEXUS Safety Guardrail/
    );
    await assert.rejects(
      () => userA.queryFriendAiMemory('arun@l3nzo.nexus', 'Who is his girlfriend or bestie?'),
      /Blocked by L3NZO-NEXUS Safety Guardrail/
    );
    console.log('  ✓ Safe AI-Memory returned safe project fact (~Arun) and blocked NSFW/OTP/private relationship queries');

    // Unexpected offline -> Pro SMS fallback L3NZO-WAKE:<token>
    await userB.simulateUnexpectedOffline();
    const offlineWakeRes = await userA.sendFriendNote({
      friendNexusId: 'arun@l3nzo.nexus',
      note: 'Urgent Pro offline wake',
    });
    assert.equal(offlineWakeRes.queued, true);
    assert.ok(offlineWakeRes.smsFallbackToken.startsWith('L3NZO-WAKE:'));
    const decodedSms = decodeSmsFallbackToken(
      offlineWakeRes.smsFallbackToken,
      relay.smsSigningSecret
    );
    assert.equal(decodedSms.from, 'vasanth@l3nzo.nexus');
    await userB.connectWebSocket();
    await new Promise((r) => setTimeout(r, 250));
    const receipt = relay.db.getReceipt(offlineWakeRes.taskId);
    assert.equal(receipt.status, 'ACK_SUCCESS');
    console.log('  ✓ Pro offline queue + L3NZO-WAKE:<token> executed on reconnect with ✓ ACK_SUCCESS');

    // -------------------------------------------------------------------------
    // [5/7] Friend-List Privacy Lock (Zero Relationship Leak)
    // -------------------------------------------------------------------------
    console.log('\n[5/7] Testing Friend-List Privacy Lock (Girlfriend/Bestie hidden from third parties)...');
    for (const id of ['gf@l3nzo.nexus', 'bestie@l3nzo.nexus']) {
      await fetch(`${url}/api/pricing/activate`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${ADMIN_MASTER_KEY}`,
          'CF-IPCountry': 'IN',
        },
        body: JSON.stringify({
          nexusId: id,
          requestedTier: 'TIER_3',
          timezone: 'Asia/Kolkata',
          paymentMethod: 'upi',
          binCountry: 'IN',
          webhookVerified: true,
        }),
      });
    }
    // User B (Pro) adds Girlfriend and Bestie, plus Friend (priya)
    await userB.sendFriendRequest({ targetNexusId: 'gf@l3nzo.nexus', relationshipTag: 'Girlfriend' });
    await userGf.acceptFriendRequest('arun@l3nzo.nexus');
    await userB.sendFriendRequest({ targetNexusId: 'bestie@l3nzo.nexus', relationshipTag: 'Bestie' });
    await userBestie.acceptFriendRequest('arun@l3nzo.nexus');
    await userB.sendFriendRequest({ targetNexusId: 'priya@l3nzo.nexus', relationshipTag: 'Friend' });
    await userC.acceptFriendRequest('arun@l3nzo.nexus');

    // Default: share_public_connections = false -> no connections exposed
    const hiddenProfile = await userC.getFriendProfile('arun@l3nzo.nexus', 'birthday');
    assert.equal(hiddenProfile.publicConnections, undefined);
    console.log('  ✓ Default profile query hides all connections');

    // Even when share_public_connections = true, ONLY Friend/Brother/Sister appear (never Girlfriend/Bestie)
    await userB.saveMyNexusProfile({ city: 'Chennai' }, true);
    const publicProfile = await userC.getFriendProfile('arun@l3nzo.nexus', 'city');
    assert.ok(Array.isArray(publicProfile.publicConnections));
    const leakedPrivate = publicProfile.publicConnections.filter(
      (c) => c.relationshipTag === 'Girlfriend' || c.relationshipTag === 'Bestie'
    );
    assert.equal(leakedPrivate.length, 0, 'Girlfriend/Bestie must NEVER leak');
    assert.ok(
      publicProfile.publicConnections.some((c) => c.relationshipTag === 'Sister'),
      'Sister connection may appear when share_public_connections=true'
    );
    console.log('  ✓ share_public_connections=true exposed Sister/Friend only; Girlfriend & Bestie remained hidden');

    // -------------------------------------------------------------------------
    // [6/7] Opt-In Distress SOS, Instant block_friend, & 512-Byte Ed25519 Packet
    // -------------------------------------------------------------------------
    console.log('\n[6/7] Testing opt-in Distress SOS, block_friend kill-switch, and 512-byte packet...');
    await assert.rejects(
      () => userA.triggerDistressSos({ friendNexusId: 'arun@l3nzo.nexus', reason: 'Test' }),
      /emergency_sos_enabled is disabled/
    );
    const sosRes = await userA.triggerDistressSos({
      friendNexusId: 'arun@l3nzo.nexus',
      reason: 'Acute distress test alert',
      enableOptIn: true,
    });
    assert.equal(sosRes.receipt.status, 'ACK_SUCCESS');

    await userB.blockFriend('vasanth@l3nzo.nexus');
    await assert.rejects(
      () => userA.sendFriendNote({ friendNexusId: 'arun@l3nzo.nexus', note: 'After block' }),
      /Not an accepted friend/
    );

    const kp = generateEd25519KeyPair();
    const pkt = encodePacket(
      {
        intent: 'SET_ALARM',
        senderId: 'vasanth@l3nzo.nexus',
        recipientId: 'arun@l3nzo.nexus',
        payload: { time: '6:00 AM' },
      },
      kp.privateKeyPem
    );
    assert.equal(pkt.length, PACKET_SIZE);
    assert.equal(decodePacket(pkt, kp.publicKeyPem).validSignature, true);
    console.log('  ✓ Opt-in SOS, block_friend kill-switch, and 512-byte Ed25519 packet verified');

    // -------------------------------------------------------------------------
    // [7/7] Geo-Aware PPP Pricing & 4-Layer Anti-VPN Verification
    // -------------------------------------------------------------------------
    console.log('\n[7/7] Testing Geo-Aware PPP Pricing & 4-Layer Anti-VPN Verification...');
    const indiaQuote = await userA.getProPricingQuote({
      headers: { 'CF-IPCountry': 'IN' },
      timezone: 'Asia/Kolkata',
      simMcc: '404',
    });
    assert.equal(indiaQuote.vpnDetected, false);
    assert.equal(indiaQuote.tier, 'TIER_3');
    assert.equal(indiaQuote.monthlyFormatted, '₹149/mo');

    const usQuote = await userB.getProPricingQuote({
      headers: { 'CF-IPCountry': 'US' },
      timezone: 'America/New_York',
      simMcc: '310',
    });
    assert.equal(usQuote.vpnDetected, false);
    assert.equal(usQuote.tier, 'TIER_1');
    assert.equal(usQuote.monthlyFormatted, '$9.99/mo');

    const spoofQuote = await userB.getProPricingQuote({
      headers: { 'CF-IPCountry': 'IN' },
      timezone: 'America/New_York',
      simMcc: '310',
    });
    assert.equal(spoofQuote.vpnDetected, true);
    assert.equal(
      spoofQuote.warning,
      '⚠️ VPN/Proxy detected — please disable VPN to view accurate regional pricing'
    );
    assert.equal(spoofQuote.tier, 'TIER_1');
    assert.equal(spoofQuote.monthlyFormatted, '$9.99/mo');

    const foreignBinAct = await fetch(`${url}/api/pricing/activate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${ADMIN_MASTER_KEY}`,
        'CF-IPCountry': 'IN',
      },
      body: JSON.stringify({
        requestedTier: 'TIER_3',
        timezone: 'Asia/Kolkata',
        paymentMethod: 'card',
        binCountry: 'US',
        webhookVerified: true,
      }),
    });
    assert.equal(foreignBinAct.status, 403);
    console.log('  ✓ Geo-Pricing (₹149/mo IN, $9.99/mo US), Anti-VPN spoof lock, and BIN country lock verified');

    // -------------------------------------------------------------------------
    // [8/8] Dormant Payment Webhooks (PAYMENT_ENABLED=false), Simulated Webhook Upgrade, & Discovery
    // -------------------------------------------------------------------------
    console.log('\n[8/8] Testing Dormant Payment Fallback, Simulated Razorpay Webhook, & /.well-known/mcp.json...');
    // Default PAYMENT_ENABLED=false instance
    const dormantRelay = new NexusRelayServer({
      port: 0,
      host: '127.0.0.1',
      dbPath: ':memory:',
      paymentEnabled: false,
      promoCodes: { 'L3NZO-EARLY-PRO': 'PRO' },
    });
    const dormantInfo = await dormantRelay.start();
    try {
      const dormantPricing = await fetch(`${dormantInfo.url}/api/pricing`).then((r) => r.json());
      assert.equal(dormantPricing.paymentEnabled, false);
      assert.equal(dormantPricing.dormantMessage, 'Payments launching soon — early access open');

      const dormantWebhook = await fetch(`${dormantInfo.url}/api/webhooks/razorpay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nexusId: 'vasanth@l3nzo.nexus', plan: 'PRO' }),
      });
      assert.equal(dormantWebhook.status, 503);
    } finally {
      await dormantRelay.stop();
    }

    // Live webhook instance (simulated Razorpay HMAC-SHA256 webhook upgrade)
    const rzpSecret = 'rzp_test_webhook_secret';
    const liveRelay = new NexusRelayServer({
      port: 0,
      host: '127.0.0.1',
      dbPath: ':memory:',
      paymentEnabled: true,
      razorpayKeyId: 'rzp_test_server_side_verify',
      razorpayWebhookSecret: rzpSecret,
      adminMasterKey: ADMIN_MASTER_KEY,
    });
    const liveInfo = await liveRelay.start();
    try {
      const kpWebhook = generateEd25519KeyPair();
      await fetch(`${liveInfo.url}/api/v1/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          nexusId: 'webhookuser@l3nzo.nexus',
          displayName: 'WebhookUser',
          publicKeyPem: kpWebhook.publicKeyPem,
        }),
      });

      // Server-side create-order amount integrity (₹149, ₹369, ₹1,199 — ignores tampered client amount)
      for (const [cycle, expectedSubunits] of [
        ['1m', 14900],
        ['3m', 36900],
        ['1y', 119900],
      ]) {
        const ord = await fetch(`${liveInfo.url}/api/payments/create-order`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'CF-IPCountry': 'IN' },
          body: JSON.stringify({
            nexusId: 'webhookuser@l3nzo.nexus',
            plan: 'PRO',
            cycle,
            amount: 100, // tampered client price must be ignored
            timezone: 'Asia/Kolkata',
          }),
        }).then((r) => r.json());
        assert.equal(ord.ok, true);
        assert.equal(ord.amount, expectedSubunits, `PRO ${cycle} must compute exact ${expectedSubunits} paise`);
        assert.equal(ord.keyId, 'rzp_test_server_side_verify');
      }

      const payloadStr = JSON.stringify({
        eventId: 'evt_rzp_idempotent_001',
        nexusId: 'webhookuser@l3nzo.nexus',
        plan: 'PRO',
        cycle: '3m',
      });
      const sig = crypto.createHmac('sha256', rzpSecret).update(payloadStr).digest('hex');
      const hookRes = await fetch(`${liveInfo.url}/api/webhooks/razorpay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-razorpay-signature': sig },
        body: payloadStr,
      });
      assert.equal(hookRes.status, 200);
      const hookJson = await hookRes.json();
      assert.equal(hookJson.upgraded, true);
      assert.equal(hookJson.tier, 'PRO');
      assert.ok(hookJson.planExpiresAt > Date.now() + 80 * 24 * 60 * 60 * 1000, '3m plan must set +90d expiry');

      // Duplicate Razorpay webhook retry must NOT double-extend plan_expires_at
      const dupHookRes = await fetch(`${liveInfo.url}/api/webhooks/razorpay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-razorpay-signature': sig },
        body: payloadStr,
      });
      assert.equal(dupHookRes.status, 200);
      const dupHookJson = await dupHookRes.json();
      assert.equal(dupHookJson.duplicate, true);
      assert.equal(dupHookJson.upgraded, false);
      assert.equal(dupHookJson.planExpiresAt, hookJson.planExpiresAt, 'Duplicate webhook must not extend plan_expires_at');
    } finally {
      await liveRelay.stop();
    }

    // Verify /.well-known/mcp.json discovery manifest
    const mcpManifest = JSON.parse(
      fs.readFileSync(
        path.join(__dirname, 'packages', 'nexus-web-portal', '.well-known', 'mcp.json'),
        'utf8'
      )
    );
    assert.equal(mcpManifest.name, 'l3nzo-nexus');
    assert.ok(mcpManifest.tools.includes('set_dnd_pause'));
    assert.ok(!mcpManifest.tools.includes('shutdown_nexus_node'));
    console.log('  ✓ Dormant fallback, server-side create-order (₹149/₹369/₹1199), webhook expiry, & /.well-known/mcp.json verified');

    // -------------------------------------------------------------------------
    // [9/9] Subscription Expiration Auto-Downgrade & Anti-Abuse Auto-Cooldown Guard
    // -------------------------------------------------------------------------
    console.log('\n[9/9] Testing Subscription Expiration Downgrade & Anti-Abuse Auto-Cooldown...');
    // Simulate User B's Pro plan expiring -> Girlfriend connection locks, Free limits enforce, renew restores
    const expiredAct = await fetch(`${url}/api/pricing/activate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${ADMIN_MASTER_KEY}`,
        'CF-IPCountry': 'IN',
      },
      body: JSON.stringify({
        nexusId: 'arun@l3nzo.nexus',
        requestedTier: 'TIER_3',
        plan: 'PRO',
        expiresAt: Date.now() - 5000, // already expired
        timezone: 'Asia/Kolkata',
        paymentMethod: 'upi',
        binCountry: 'IN',
        webhookVerified: true,
      }),
    });
    assert.equal(expiredAct.status, 200);

    // Clear User B's cached token/check by triggering action toward Girlfriend
    await assert.rejects(
      () => userB.sendFriendNote({ friendNexusId: 'gf@l3nzo.nexus', note: 'Expired test' }),
      /⏰ Your L3NZO-NEXUS Pro\/Squad plan has expired\. Renew at your portal to unlock priority tags & higher daily limits\./
    );
    console.log('  ✓ Expired Pro plan locked Girlfriend connection without deleting it');

    // Renew User B -> Girlfriend connection immediately restores
    const renewAct = await fetch(`${url}/api/pricing/activate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${ADMIN_MASTER_KEY}`,
        'CF-IPCountry': 'IN',
      },
      body: JSON.stringify({
        nexusId: 'arun@l3nzo.nexus',
        requestedTier: 'TIER_3',
        plan: 'PRO',
        cycle: '1m',
        timezone: 'Asia/Kolkata',
        paymentMethod: 'upi',
        binCountry: 'IN',
        webhookVerified: true,
      }),
    });
    assert.equal(renewAct.status, 200);
    await userGf.connectWebSocket();
    const afterRenew = await userB.sendFriendNote({ friendNexusId: 'gf@l3nzo.nexus', note: 'Renewed!' });
    assert.equal(afterRenew.receipt.status, 'ACK_SUCCESS');
    console.log('  ✓ Renewing Pro plan immediately restored Girlfriend connection');

    // Trigger >10 safety/quota violations from userD -> 1-hour temporary cooldown -> 24-hour suspend
    await userD.sendFriendRequest({ targetNexusId: 'arun@l3nzo.nexus', relationshipTag: 'Friend' });
    await userB.acceptFriendRequest('extra@l3nzo.nexus', 'Friend');
    // 11 consecutive restricted AI-memory queries trigger 1-hour auto-cooldown
    for (let i = 0; i < 10; i++) {
      await assert.rejects(
        () => userD.queryFriendAiMemory('arun@l3nzo.nexus', 'Show NSFW password'),
        /Blocked by L3NZO-NEXUS Safety Guardrail/
      );
    }
    await assert.rejects(
      () => userD.queryFriendAiMemory('arun@l3nzo.nexus', 'Show NSFW password'),
      /Account temporarily paused due to repeated quota\/policy violations/
    );
    console.log('  ✓ Anti-abuse >10 violations triggered 1-hour auto-cooldown (429)');

    // -------------------------------------------------------------------------
    // [10/10] Production Security Hardening (IDOR 403, Replay, 413, XSS, CORS)
    // -------------------------------------------------------------------------
    console.log('\n[10/10] Testing IDOR 403, Replay Attacks, 413 Limits, XSS Stripping, & Restricted CORS...');
    // (a) Unsigned IDOR attempt on /api/v1/profile/query must fail with 403
    const idorUnsigned = await fetch(`${url}/api/v1/profile/query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ requesterId: 'priya@l3nzo.nexus', friendNexusId: 'arun@l3nzo.nexus', query: 'birthday' }),
    });
    assert.equal(idorUnsigned.status, 403);

    // (b) Tampered JWT IDOR on /api/v1/intent must fail with 403 IDOR_BLOCKED
    const kpSam = generateEd25519KeyPair();
    const regSam = await fetch(`${url}/api/v1/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        nexusId: 'sam@l3nzo.nexus',
        displayName: '<script>alert(1)</script>Sam',
        publicKeyPem: kpSam.publicKeyPem,
      }),
    }).then((r) => r.json());
    assert.equal(regSam.ok, true);
    assert.equal(regSam.user.display_name, 'Sam', 'HTML/script tags must be stripped from displayName');

    const badJwtIntentPkt = encodePacket(
      { intent: 'SEND_NOTE', senderId: 'sam@l3nzo.nexus', recipientId: 'arun@l3nzo.nexus', payload: { note: 'IDOR attempt' } },
      kpSam.privateKeyPem
    );
    const idorJwtRes = await fetch(`${url}/api/v1/intent`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        senderId: 'sam@l3nzo.nexus',
        recipientId: 'arun@l3nzo.nexus',
        intent: 'SEND_NOTE',
        packetBase64: badJwtIntentPkt.toString('base64'),
        permissionToken: 'header.tamperedpayload.invalidsig',
      }),
    });
    assert.equal(idorJwtRes.status, 403);

    // (c) XSS stripping on note + Packet Nonce Replay (409) + Expired/Replayed SMS token
    const samInv = await userB.generateInviteCode();
    const samClient = new NexusClient({ relayUrl: url, relayWsUrl: wsUrl });
    await samClient.registerNexusId({ nexusId: 'sam3@l3nzo.nexus', displayName: '<b>SamThree</b>' });
    await samClient.sendFriendRequest({ inviteCode: samInv.code, relationshipTag: 'Friend' });
    await userB.acceptFriendRequest('sam3@l3nzo.nexus', 'Friend');

    const xssNoteRes = await samClient.sendFriendNote({
      friendNexusId: 'arun@l3nzo.nexus',
      note: 'Bring coffee <script>alert("xss")</script> tomorrow',
    });
    assert.equal(xssNoteRes.receipt.status, 'ACK_SUCCESS');
    assert.equal(xssNoteRes.attributedPayload.note, 'Bring coffee tomorrow ~SamThree');

    // Direct Packet Nonce Replay (409) & Stale Timestamp (401) between sam3 & rep
    const kpRep = generateEd25519KeyPair();
    await fetch(`${url}/api/v1/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nexusId: 'rep@l3nzo.nexus', displayName: 'Rep', publicKeyPem: kpRep.publicKeyPem }),
    });
    const invFromSam3 = await samClient.generateInviteCode();
    const reqBodyJson = JSON.stringify({ senderId: 'rep@l3nzo.nexus', inviteCode: invFromSam3.code, relationshipTag: 'Friend' });
    const reqTs = String(Date.now());
    const reqNonce = crypto.randomUUID();
    const reqBodyHash = crypto.createHash('sha256').update(reqBodyJson).digest('hex');
    const reqSig = crypto
      .sign(null, Buffer.from(`POST:/api/v1/friends/request:rep@l3nzo.nexus:${reqTs}:${reqNonce}:${reqBodyHash}`), kpRep.privateKeyPem)
      .toString('base64url');
    const repFriendRes = await fetch(`${url}/api/v1/friends/request`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Nexus-Actor': 'rep@l3nzo.nexus',
        'X-Nexus-Timestamp': reqTs,
        'X-Nexus-Nonce': reqNonce,
        'X-Nexus-Signature': reqSig,
      },
      body: reqBodyJson,
    });
    assert.equal(repFriendRes.status, 200);
    await samClient.acceptFriendRequest('rep@l3nzo.nexus', 'Friend');

    const repPkt = encodePacket(
      { intent: 'SEND_NOTE', senderId: 'rep@l3nzo.nexus', recipientId: 'sam3@l3nzo.nexus', payload: { note: 'Once' } },
      kpRep.privateKeyPem
    );
    const firstPktRes = await fetch(`${url}/api/v1/intent`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ senderId: 'rep@l3nzo.nexus', recipientId: 'sam3@l3nzo.nexus', intent: 'SEND_NOTE', packetBase64: repPkt.toString('base64') }),
    });
    assert.equal(firstPktRes.status, 200);
    const replayPktRes = await fetch(`${url}/api/v1/intent`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ senderId: 'rep@l3nzo.nexus', recipientId: 'sam3@l3nzo.nexus', intent: 'SEND_NOTE', packetBase64: repPkt.toString('base64') }),
    });
    assert.equal(replayPktRes.status, 409, 'Exact packet replay must fail with 409 REPLAY_DETECTED');

    // Oversized note (>500 chars) rejection check
    const longPkt = encodePacket(
      { intent: 'SEND_NOTE', senderId: 'rep@l3nzo.nexus', recipientId: 'sam3@l3nzo.nexus', payload: { note: 'x'.repeat(250) } },
      kpRep.privateKeyPem
    );
    assert.ok(longPkt.length === PACKET_SIZE);
    await assert.rejects(
      () => samClient.sendFriendNote({ friendNexusId: 'arun@l3nzo.nexus', note: 'N'.repeat(550) }),
      /exceeds|Invalid payload length|too large/i
    );

    const staleSms = encodeSmsFallbackToken(
      { intent: 'WAKE_RING', from: 'arun@l3nzo.nexus', to: 'priya@l3nzo.nexus', taskId: 'task_stale_1', ts: Date.now() - 6 * 60 * 1000, data: { note: 'old' } },
      relay.smsSigningSecret
    );
    assert.throws(() => decodeSmsFallbackToken(staleSms, relay.smsSigningSecret), /5-minute/);

    const freshSms = encodeSmsFallbackToken(
      { intent: 'WAKE_RING', from: 'arun@l3nzo.nexus', to: 'priya@l3nzo.nexus', taskId: 'task_fresh_once', ts: Date.now(), data: { note: 'Wake!' } },
      relay.smsSigningSecret
    );
    const smsFirst = await fetch(`${url}/api/v1/sms/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ smsFallbackToken: freshSms }),
    });
    assert.equal(smsFirst.status, 200);
    const smsReplay = await fetch(`${url}/api/v1/sms/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ smsFallbackToken: freshSms }),
    });
    assert.equal(smsReplay.status, 409, 'Replayed SMS fallback token must fail with 409');

    // (d) Oversized > 64 KB payload rejection -> 413 Payload Too Large
    const hugeRes = await fetch(`${url}/api/pricing`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ timezone: 'A'.repeat(70 * 1024) }),
    });
    assert.equal(hugeRes.status, 413, 'Payload >64 KB must return 413');

    // (e) Restricted CORS check on /api/admin/system-power & security headers
    const evilCors = await fetch(`${url}/api/admin/system-power`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil-phishing.example.com', 'Access-Control-Request-Method': 'POST' },
    });
    assert.equal(evilCors.status, 403, 'Untrusted Origin on /api/admin/* OPTIONS must fail with 403');
    const okCors = await fetch(`${url}/api/admin/system-power`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://l3nzo-nexus-mcp.web.app', 'Access-Control-Request-Method': 'POST' },
    });
    assert.equal(okCors.status, 204);
    assert.equal(okCors.headers.get('access-control-allow-origin'), 'https://l3nzo-nexus-mcp.web.app');
    assert.equal(okCors.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(okCors.headers.get('x-frame-options'), 'DENY');

    samClient.disconnectWebSocket();
    console.log('  ✓ IDOR 403, replay rejection, >64KB 413 limit, XSS stripping, webhook idempotency & CORS lock verified');

    console.log('\n✅ ALL 10 L3NZO-NEXUS V1 VERIFICATION CHECKS PASSED!');
  } finally {
    userA.disconnectWebSocket();
    userB.disconnectWebSocket();
    userC.disconnectWebSocket();
    userD.disconnectWebSocket();
    userGf.disconnectWebSocket();
    userBestie.disconnectWebSocket();
    await relay.stop();
  }
}

run().catch((err) => {
  console.error('\n❌ Verification failed:', err);
  process.exit(1);
});
