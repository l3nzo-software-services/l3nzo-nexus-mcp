function showToast(message) {
  const toast = document.getElementById('toastNotice');
  if (!toast) return;
  toast.textContent = message;
  toast.classList.remove('hidden');
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => {
    toast.classList.add('hidden');
  }, 3500);
}

function toBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function signInviteRequestHeaders(nexusId, keyPair, bodyJson) {
  const ts = String(Date.now());
  const nonce = (window.crypto.randomUUID && window.crypto.randomUUID()) || `${ts}-${Math.random().toString(36).slice(2)}`;
  const bodyDigest = await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(bodyJson));
  const bodyHashHex = Array.from(new Uint8Array(bodyDigest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  const canonical = `POST:/api/v1/invite/create:${nexusId}:${ts}:${nonce}:${bodyHashHex}`;
  const sigBuf = await window.crypto.subtle.sign(
    { name: 'Ed25519' },
    keyPair.privateKey,
    new TextEncoder().encode(canonical)
  );
  return {
    'X-Nexus-Actor': nexusId,
    'X-Nexus-Timestamp': ts,
    'X-Nexus-Nonce': nonce,
    'X-Nexus-Signature': toBase64Url(new Uint8Array(sigBuf)),
  };
}

// 3-Tap No-Code Setup Wizard Tabs & 1-Tap Copy Link
(function initSetupWizard() {
  const copyBtn = document.getElementById('btnCopyMcpUrl');
  const urlDisplay = document.getElementById('mcpUrlDisplay');
  const tabs = document.querySelectorAll('.ai-tab');
  const panels = {
    chatgpt: document.getElementById('guide-chatgpt'),
    claude: document.getElementById('guide-claude'),
    gemini: document.getElementById('guide-gemini'),
    dev: document.getElementById('guide-dev'),
  };

  tabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      const selected = tab.getAttribute('data-ai');
      tabs.forEach((t) => {
        t.className = t === tab ? 'btn primary ai-tab' : 'btn ghost ai-tab';
      });
      Object.entries(panels).forEach(([key, panel]) => {
        if (!panel) return;
        panel.classList.toggle('hidden', key !== selected);
      });
    });
  });

  copyBtn?.addEventListener('click', async () => {
    const link = (urlDisplay?.textContent || '').trim();
    if (!link) return;
    try {
      await navigator.clipboard.writeText(link);
      const original = copyBtn.textContent;
      copyBtn.textContent = '✓ Link Copied!';
      showToast('✓ Connection Link copied! Paste it in ChatGPT / Claude / Gemini Settings.');
      setTimeout(() => {
        copyBtn.textContent = original;
      }, 2200);
    } catch {
      showToast('Select the URL box below and copy manually.');
    }
  });
})();

let latestInviteMessage = '';

document.getElementById('nexusSetupForm')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const submitBtn = document.getElementById('btnRegisterSubmit');
  const relayUrl = (document.getElementById('relayUrl')?.value || 'https://l3nzo-nexus-relay.vasanthvarman07.workers.dev')
    .trim()
    .replace(/\/$/, '');
  let nexusId = document.getElementById('nexusId').value.trim().toLowerCase();
  if (nexusId && !nexusId.includes('@')) {
    nexusId = `${nexusId.replace(/[^a-z0-9._+-]/g, '')}@l3nzo.nexus`;
    document.getElementById('nexusId').value = nexusId;
  }
  const displayNameInput = document.getElementById('displayName').value.trim();
  const displayName = displayNameInput || nexusId.split('@')[0] || 'Friend';
  const output = document.getElementById('setupResult');
  const shareActions = document.getElementById('shareActions');
  const waBtn = document.getElementById('btnShareWhatsApp');

  output.classList.remove('hidden');
  output.textContent = 'Creating your Nexus ID & 8-char invite code...';
  shareActions?.classList.add('hidden');
  if (submitBtn) submitBtn.disabled = true;

  try {
    if (!window.crypto?.subtle) {
      throw new Error('Secure browser cryptography (WebCrypto) is required.');
    }
    const kp = await window.crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
    const spki = await window.crypto.subtle.exportKey('spki', kp.publicKey);
    const b64 = btoa(String.fromCharCode(...new Uint8Array(spki)));
    const publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${b64}\n-----END PUBLIC KEY-----`;

    const regRes = await fetch(`${relayUrl}/api/v1/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nexusId, displayName, publicKeyPem }),
    });
    const regJson = await regRes.json();
    if (!regRes.ok || !regJson.ok) {
      throw new Error(regJson.error || 'Registration failed');
    }

    const invBodyJson = JSON.stringify({ ownerNexusId: nexusId });
    const sigHeaders = await signInviteRequestHeaders(nexusId, kp, invBodyJson);
    const invRes = await fetch(`${relayUrl}/api/v1/invite/create`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...sigHeaders,
      },
      body: invBodyJson,
    });
    const invJson = await invRes.json();
    if (!invRes.ok || !invJson.ok || !invJson.code) {
      throw new Error(invJson.error || 'Invite code generation failed');
    }

    output.textContent =
      `✓ Registered: ${nexusId}\n` +
      `8-Char Invite Code (10-min TTL): ${invJson.code}\n` +
      `Status: ONLINE`;

    latestInviteMessage =
      `Hey! Connect with my AI on L3NZO-NEXUS (${nexusId}). Open https://l3nzo-nexus-mcp.web.app and enter my invite code: ${invJson.code}`;
    if (waBtn) {
      waBtn.setAttribute('href', `https://wa.me/?text=${encodeURIComponent(latestInviteMessage)}`);
    }
    shareActions?.classList.remove('hidden');
    showToast('✓ Nexus ID created! Share your invite code with a friend.');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    output.textContent = `⛔ ${msg}`;
    showToast(`⛔ ${msg}`);
  } finally {
    if (submitBtn) submitBtn.disabled = false;
  }
});

document.getElementById('btnCopyInviteMsg')?.addEventListener('click', async () => {
  if (!latestInviteMessage) return;
  try {
    await navigator.clipboard.writeText(latestInviteMessage);
    showToast('✓ Invite message copied!');
  } catch {
    showToast('Could not access clipboard.');
  }
});

// Dynamic Geo-Aware PPP Pricing & Razorpay Server-Side Checkout
(function initGeoPricing() {
  const regionBadge = document.getElementById('regionBadge');
  const tierLabel = document.getElementById('pricingTierLabel');
  const proPriceAmount = document.getElementById('proPriceAmount');
  const squadPriceAmount = document.getElementById('squadPriceAmount');
  const proSavings = document.getElementById('proSavings');
  const squadSavings = document.getElementById('squadSavings');
  const priceProvider = document.getElementById('priceProvider');
  const vpnWarning = document.getElementById('vpnWarning');
  const dormantBanner = document.getElementById('dormantBanner');
  const promoBox = document.getElementById('promoBox');
  const btnRedeemPromo = document.getElementById('btnRedeemPromo');
  const btnUpgradePro = document.getElementById('btnUpgradePro');
  const btnUpgradeSquad = document.getElementById('btnUpgradeSquad');
  const btn1m = document.getElementById('btn1m');
  const btn3m = document.getElementById('btn3m');
  const btn1y = document.getElementById('btn1y');

  if (!proPriceAmount) return;

  let currentQuote = null;
  let cycle = '1m';

  function renderQuote() {
    if (!currentQuote) return;
    regionBadge.textContent = currentQuote.vpnDetected
      ? 'Region: Global Fallback (VPN Flagged)'
      : `Region: ${currentQuote.countryCode} (${currentQuote.tier.replace('_', ' ')})`;
    tierLabel.textContent = currentQuote.tierLabel;

    const proEntry = currentQuote.plans?.PRO?.[cycle];
    const squadEntry = currentQuote.plans?.SQUAD?.[cycle];

    proPriceAmount.textContent = proEntry ? proEntry.formatted : currentQuote.monthlyFormatted;
    squadPriceAmount.textContent = squadEntry ? squadEntry.formatted : '--';
    proSavings.textContent = proEntry?.savings
      ? `${proEntry.savings} • Up to 6 connections (Boyfriend, Girlfriend, Bestie, Spouse)`
      : 'Up to 6 connections • Unlocks Boyfriend, Girlfriend, Bestie, Spouse';
    squadSavings.textContent = squadEntry?.savings
      ? `${squadEntry.savings} • Up to 15 connections (Guardian & Emergency SOS)`
      : 'Up to 15 connections • Unlocks Guardian & Emergency SOS';

    priceProvider.textContent = `Payment via ${currentQuote.provider}`;

    if (currentQuote.vpnDetected && currentQuote.warning) {
      vpnWarning.textContent = currentQuote.warning;
      vpnWarning.classList.remove('hidden');
    } else {
      vpnWarning.classList.add('hidden');
    }

    if (currentQuote.paymentEnabled === false) {
      promoBox?.classList.remove('hidden');
    } else {
      promoBox?.classList.add('hidden');
    }

    btn1m.className = cycle === '1m' ? 'btn primary' : 'btn ghost';
    btn3m.className = cycle === '3m' ? 'btn primary' : 'btn ghost';
    btn1y.className = cycle === '1y' ? 'btn primary' : 'btn ghost';
  }

  async function startUpgrade(plan) {
    if (!currentQuote) return;
    if (currentQuote.paymentEnabled === false) {
      if (dormantBanner) {
        dormantBanner.textContent =
          currentQuote.dormantMessage || 'Payments launching soon — early access open';
        dormantBanner.classList.remove('hidden');
      }
      promoBox?.classList.remove('hidden');
      return;
    }

    const relayUrl = (document.getElementById('relayUrl')?.value || 'https://l3nzo-nexus-relay.vasanthvarman07.workers.dev')
      .trim()
      .replace(/\/$/, '');
    let nexusId = (document.getElementById('nexusId')?.value || '').trim().toLowerCase();
    if (nexusId && !nexusId.includes('@')) nexusId = `${nexusId}@l3nzo.nexus`;
    if (!nexusId || !nexusId.includes('@')) {
      if (dormantBanner) {
        dormantBanner.textContent = '⛔ Enter and register your Nexus ID (e.g. alex@l3nzo.nexus) above before upgrading.';
        dormantBanner.classList.remove('hidden');
      }
      showToast('⛔ Create your Nexus ID above before upgrading.');
      return;
    }

    const activeBtn = plan === 'SQUAD' ? btnUpgradeSquad : btnUpgradePro;
    const prevLabel = activeBtn?.textContent;
    if (btnUpgradePro) btnUpgradePro.disabled = true;
    if (btnUpgradeSquad) btnUpgradeSquad.disabled = true;
    if (activeBtn) activeBtn.textContent = 'Preparing secure checkout...';

    const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    try {
      if (dormantBanner) {
        dormantBanner.textContent = `Creating secure server-side ${plan} order...`;
        dormantBanner.classList.remove('hidden');
      }
      const orderRes = await fetch(`${relayUrl}/api/payments/create-order`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nexusId, plan, cycle, timezone }),
      });
      const order = await orderRes.json();
      if (!orderRes.ok || !order.ok) {
        throw new Error(order.error || order.message || 'Order creation failed');
      }
      if (!window.Razorpay) {
        throw new Error('Razorpay Checkout SDK could not be loaded.');
      }
      const rzp = new window.Razorpay({
        key: order.keyId,
        amount: order.amount,
        currency: order.currency,
        name: `L3NZO-NEXUS ${order.plan}`,
        description: `${currentQuote.tierLabel} (${order.displayAmount})`,
        order_id: order.orderId,
        notes: { nexus_id: nexusId, plan: order.plan, cycle: order.cycle },
        handler: function (response) {
          if (dormantBanner) {
            dormantBanner.textContent = `✓ Payment authorized (${response.razorpay_payment_id})! Webhook will activate ${order.plan}.`;
          }
          showToast(`✓ Payment authorized! ${order.plan} activates shortly.`);
        },
      });
      rzp.open();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (dormantBanner) {
        dormantBanner.textContent = `⛔ ${msg}`;
        dormantBanner.classList.remove('hidden');
      }
      showToast(`⛔ ${msg}`);
    } finally {
      if (btnUpgradePro) btnUpgradePro.disabled = false;
      if (btnUpgradeSquad) btnUpgradeSquad.disabled = false;
      if (activeBtn && prevLabel) activeBtn.textContent = prevLabel;
    }
  }

  btnUpgradePro?.addEventListener('click', () => startUpgrade('PRO'));
  btnUpgradeSquad?.addEventListener('click', () => startUpgrade('SQUAD'));

  btnRedeemPromo?.addEventListener('click', async () => {
    const relayUrl = (document.getElementById('relayUrl')?.value || 'https://l3nzo-nexus-relay.vasanthvarman07.workers.dev')
      .trim()
      .replace(/\/$/, '');
    let nexusId = document.getElementById('nexusId')?.value.trim().toLowerCase();
    if (nexusId && !nexusId.includes('@')) nexusId = `${nexusId}@l3nzo.nexus`;
    const promoCode = document.getElementById('promoCodeInput')?.value.trim().toUpperCase();
    if (!dormantBanner) return;
    dormantBanner.classList.remove('hidden');
    btnRedeemPromo.disabled = true;
    try {
      const res = await fetch(`${relayUrl}/api/pricing/redeem-promo`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ nexusId, promoCode }),
      });
      const data = await res.json();
      dormantBanner.textContent = data.ok ? data.message : `⛔ ${data.error}`;
      if (!data.ok) showToast(`⛔ ${data.error}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      dormantBanner.textContent = `⛔ ${msg}`;
      showToast(`⛔ ${msg}`);
    } finally {
      btnRedeemPromo.disabled = false;
    }
  });

  btn1m?.addEventListener('click', () => {
    cycle = '1m';
    renderQuote();
  });
  btn3m?.addEventListener('click', () => {
    cycle = '3m';
    renderQuote();
  });
  btn1y?.addEventListener('click', () => {
    cycle = '1y';
    renderQuote();
  });

  async function loadPricing() {
    const relayInput = document.getElementById('relayUrl');
    const relayUrl = (relayInput?.value || 'https://l3nzo-nexus-relay.vasanthvarman07.workers.dev').trim().replace(/\/$/, '');
    const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';

    try {
      const res = await fetch(`${relayUrl}/api/pricing`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ timezone }),
      });
      currentQuote = await res.json();
      renderQuote();
    } catch {
      regionBadge.textContent = 'Region: Global Standard';
      proPriceAmount.textContent = '$9.99 / 1 mo';
      squadPriceAmount.textContent = '$19.99 / 1 mo';
      priceProvider.textContent = 'Connect relay server to fetch live regional quote';
      showToast('⚠️ Offline or unreachable relay — showing default global pricing.');
    }
  }

  loadPricing();
})();

document.getElementById('relationshipTag')?.addEventListener('change', (e) => {
  const proTags = new Set(['Boyfriend', 'Girlfriend', 'Bestie', 'Spouse', 'Guardian']);
  const note = document.getElementById('tagPaywallNote');
  if (!note) return;
  if (proTags.has(e.target.value)) {
    note.classList.remove('hidden');
  } else {
    note.classList.add('hidden');
  }
});
