'use strict';

/**
 * L3NZO-NEXUS Geo-Aware Purchasing Power Parity (PPP) Pricing
 * & 4-Layer Anti-VPN / Region Spoof Detection Engine
 */

const TIER_3_COUNTRIES = new Set(['IN', 'LK', 'BD', 'NP']);
const TIER_2_COUNTRIES = new Set(['BR', 'MX', 'MY', 'ID', 'PH', 'PL']);
const TIER_1_COUNTRIES = new Set(['US', 'GB', 'CA', 'AU', 'DE', 'SG', 'AE']);

const PRICING_TIERS = {
  TIER_3: {
    tier: 'TIER_3',
    label: 'South Asia PPP (Tier 3)',
    currency: 'INR',
    symbol: '₹',
    monthlyAmount: 149,
    threeMonthAmount: 369,
    yearlyAmount: 1199,
    monthlyFormatted: '₹149/mo',
    threeMonthFormatted: '₹369 / 3 mo',
    yearlyFormatted: '₹1,199/yr',
    provider: 'Razorpay (UPI / Indian Cards only)',
    plans: {
      PRO: {
        '1m': { amount: 149, subunits: 14900, formatted: '₹149 / 1 mo', savings: null },
        '3m': { amount: 369, subunits: 36900, formatted: '₹369 / 3 mos', savings: 'Save ~17%' },
        '1y': { amount: 1199, subunits: 119900, formatted: '₹1,199 / 1 yr', savings: 'Save ~33%' },
      },
      SQUAD: {
        '1m': { amount: 349, subunits: 34900, formatted: '₹349 / 1 mo', savings: null },
        '3m': { amount: 849, subunits: 84900, formatted: '₹849 / 3 mos', savings: 'Save ~17%' },
        '1y': { amount: 2799, subunits: 279900, formatted: '₹2,799 / 1 yr', savings: 'Save ~33%' },
      },
    },
  },
  TIER_2: {
    tier: 'TIER_2',
    label: 'Emerging Markets PPP (Tier 2)',
    currency: 'USD',
    symbol: '$',
    monthlyAmount: 4.99,
    threeMonthAmount: 11.99,
    yearlyAmount: 39.99,
    monthlyFormatted: '$4.99/mo',
    threeMonthFormatted: '$11.99 / 3 mo',
    yearlyFormatted: '$39.99/yr',
    provider: 'LemonSqueezy / Stripe',
    plans: {
      PRO: {
        '1m': { amount: 4.99, subunits: 499, formatted: '$4.99 / 1 mo', savings: null },
        '3m': { amount: 11.99, subunits: 1199, formatted: '$11.99 / 3 mos', savings: 'Save ~20%' },
        '1y': { amount: 39.99, subunits: 3999, formatted: '$39.99 / 1 yr', savings: 'Save ~33%' },
      },
      SQUAD: {
        '1m': { amount: 9.99, subunits: 999, formatted: '$9.99 / 1 mo', savings: null },
        '3m': { amount: 23.99, subunits: 2399, formatted: '$23.99 / 3 mos', savings: 'Save ~20%' },
        '1y': { amount: 79.99, subunits: 7999, formatted: '$79.99 / 1 yr', savings: 'Save ~33%' },
      },
    },
  },
  TIER_1: {
    tier: 'TIER_1',
    label: 'Global Standard (Tier 1)',
    currency: 'USD',
    symbol: '$',
    monthlyAmount: 9.99,
    threeMonthAmount: 23.99,
    yearlyAmount: 79.99,
    monthlyFormatted: '$9.99/mo',
    threeMonthFormatted: '$23.99 / 3 mo',
    yearlyFormatted: '$79.99/yr',
    provider: 'LemonSqueezy / Stripe',
    plans: {
      PRO: {
        '1m': { amount: 9.99, subunits: 999, formatted: '$9.99 / 1 mo', savings: null },
        '3m': { amount: 23.99, subunits: 2399, formatted: '$23.99 / 3 mos', savings: 'Save ~20%' },
        '1y': { amount: 79.99, subunits: 7999, formatted: '$79.99 / 1 yr', savings: 'Save ~33%' },
      },
      SQUAD: {
        '1m': { amount: 19.99, subunits: 1999, formatted: '$19.99 / 1 mo', savings: null },
        '3m': { amount: 47.99, subunits: 4799, formatted: '$47.99 / 3 mos', savings: 'Save ~20%' },
        '1y': { amount: 159.99, subunits: 15999, formatted: '$159.99 / 1 yr', savings: 'Save ~33%' },
      },
    },
  },
};

// Known VPN / Proxy / Datacenter ASNs (Layer 1)
const BLOCKED_DATACENTER_ASNS = new Set([
  'AS14061', // DigitalOcean
  'AS16509', // Amazon AWS
  'AS14618', // Amazon AWS
  'AS15169', // Google Cloud
  'AS8075',  // Microsoft Azure
  'AS20473', // Vultr / Choopa
  'AS24940', // Hetzner
  'AS16276', // OVH
  'AS63949', // Linode / Akamai
  'AS13335', // Cloudflare Warp / Proxy
  'AS9009',  // M247 (NordVPN / Surfshark)
  'AS212238', // Datacamp (VPN)
  'AS60068', // CDN77 / VPN
]);

// Known Datacenter / VPN IPv4 CIDR prefixes (Layer 1)
const BLOCKED_IP_PREFIXES = [
  '104.28.',   // Cloudflare Warp
  '172.68.',   // Cloudflare Proxy
  '185.220.',  // Tor Exit Nodes
  '45.134.',   // Common VPN Datacenter
];

// Expected IANA timezone prefixes per country (Layer 2)
const COUNTRY_TIMEZONES = {
  IN: ['Asia/Kolkata', 'Asia/Calcutta'],
  LK: ['Asia/Colombo'],
  BD: ['Asia/Dhaka'],
  NP: ['Asia/Kathmandu', 'Asia/Katmandu'],
  BR: ['America/Sao_Paulo', 'America/Fortaleza', 'America/Manaus', 'America/Recife', 'America/Bahia'],
  MX: ['America/Mexico_City', 'America/Cancun', 'America/Monterrey', 'America/Tijuana'],
  MY: ['Asia/Kuala_Lumpur', 'Asia/Kuching'],
  ID: ['Asia/Jakarta', 'Asia/Makassar', 'Asia/Jayapura'],
  PH: ['Asia/Manila'],
  PL: ['Europe/Warsaw'],
  US: ['America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles', 'America/Phoenix', 'Pacific/Honolulu', 'America/Anchorage'],
  GB: ['Europe/London'],
  CA: ['America/Toronto', 'America/Vancouver', 'America/Edmonton', 'America/Halifax'],
  AU: ['Australia/Sydney', 'Australia/Melbourne', 'Australia/Brisbane', 'Australia/Perth'],
  DE: ['Europe/Berlin'],
  SG: ['Asia/Singapore'],
  AE: ['Asia/Dubai'],
};

// Expected Android SIM Mobile Country Codes (MCC) per country (Layer 3)
const COUNTRY_SIM_MCCS = {
  IN: ['404', '405'],
  LK: ['413'],
  BD: ['470'],
  NP: ['429'],
  BR: ['724'],
  MX: ['334'],
  MY: ['502'],
  ID: ['510'],
  PH: ['515'],
  PL: ['260'],
  US: ['310', '311', '312', '313', '316'],
  GB: ['234', '235'],
  CA: ['302'],
  AU: ['505'],
  DE: ['262'],
  SG: ['525'],
  AE: ['424'],
};

const VPN_WARNING_MESSAGE =
  '⚠️ VPN/Proxy detected — please disable VPN to view accurate regional pricing';

function detectCountryFromHeaders(headers = {}) {
  const normalized = {};
  for (const [k, v] of Object.entries(headers)) {
    normalized[k.toLowerCase()] = Array.isArray(v) ? v[0] : String(v || '');
  }
  const raw =
    normalized['cf-ipcountry'] ||
    normalized['x-vercel-ip-country'] ||
    normalized['x-geoip-country'] ||
    normalized['x-country-code'] ||
    'US';
  const code = raw.trim().toUpperCase();
  if (!code || code === 'XX' || code === 'T1') {
    return 'US';
  }
  return code;
}

function getBaseTierForCountry(countryCode) {
  if (TIER_3_COUNTRIES.has(countryCode)) return PRICING_TIERS.TIER_3;
  if (TIER_2_COUNTRIES.has(countryCode)) return PRICING_TIERS.TIER_2;
  if (TIER_1_COUNTRIES.has(countryCode)) return PRICING_TIERS.TIER_1;
  return PRICING_TIERS.TIER_1;
}

function normalizeCycle(cycle) {
  const c = String(cycle || '1m').trim().toLowerCase();
  if (c === 'yearly' || c === '1y' || c === 'annual') return '1y';
  if (c === 'quarterly' || c === '3m' || c === '3months') return '3m';
  return '1m';
}

function normalizePlan(plan) {
  return String(plan || 'PRO').trim().toUpperCase() === 'SQUAD' ? 'SQUAD' : 'PRO';
}

/**
 * Computes exact server-side amount in subunits (paise/cents) — prevents client-side price tampering.
 */
function computeServerOrderAmount(tierKey, plan, cycle) {
  const tierDef = PRICING_TIERS[tierKey] || PRICING_TIERS.TIER_1;
  const planKey = normalizePlan(plan);
  const cycleKey = normalizeCycle(cycle);
  const entry = tierDef.plans[planKey][cycleKey];
  return {
    tier: tierDef.tier,
    currency: tierDef.currency,
    plan: planKey,
    cycle: cycleKey,
    amount: entry.amount,
    subunits: entry.subunits,
    formatted: entry.formatted,
  };
}

/**
 * Evaluates 4-Layer Anti-VPN & Region Spoof checks and returns the final pricing quote.
 */
function evaluatePricingQuote(input = {}) {
  const headers = input.headers || {};
  const normalizedHeaders = {};
  for (const [k, v] of Object.entries(headers)) {
    normalizedHeaders[k.toLowerCase()] = Array.isArray(v) ? v[0] : String(v || '');
  }

  // Edge-trusted headers take precedence over caller-supplied overrides
  const headerCountry = detectCountryFromHeaders(normalizedHeaders);
  const countryCode = (
    normalizedHeaders['cf-ipcountry'] &&
    normalizedHeaders['cf-ipcountry'] !== 'XX' &&
    normalizedHeaders['cf-ipcountry'] !== 'T1'
      ? headerCountry
      : input.country || headerCountry
  )
    .trim()
    .toUpperCase();

  const clientIp =
    normalizedHeaders['cf-connecting-ip'] ||
    input.ip ||
    (normalizedHeaders['x-forwarded-for'] || '').split(',')[0].trim() ||
    '';
  const asn = (normalizedHeaders['cf-asn'] || input.asn || normalizedHeaders['x-asn'] || '')
    .trim()
    .toUpperCase();
  const timezone = (
    input.timezone ||
    normalizedHeaders['x-client-timezone'] ||
    ''
  ).trim();
  const simMcc = (
    input.simMcc ||
    normalizedHeaders['x-sim-mcc'] ||
    ''
  ).trim();

  const reasons = [];

  // Layer 1: VPN / Proxy / Datacenter ASN & IP range check
  if (asn && BLOCKED_DATACENTER_ASNS.has(asn)) {
    reasons.push(`Datacenter/VPN ASN detected (${asn})`);
  }
  if (clientIp && BLOCKED_IP_PREFIXES.some((prefix) => clientIp.startsWith(prefix))) {
    reasons.push(`VPN/Proxy IP range detected (${clientIp})`);
  }
  if (
    normalizedHeaders['x-vpn-detected'] === 'true' ||
    normalizedHeaders['cf-ipcountry'] === 'T1' ||
    Number(normalizedHeaders['cf-threat-score'] || 0) >= 30
  ) {
    reasons.push('Proxy/Tor/Threat signal detected in network headers');
  }

  // Layer 2: Cross-verify IP country against client timezone
  if (timezone && COUNTRY_TIMEZONES[countryCode]) {
    const allowedTzs = COUNTRY_TIMEZONES[countryCode];
    if (!allowedTzs.includes(timezone)) {
      reasons.push(
        `Timezone mismatch: IP country ${countryCode} does not match client timezone ${timezone}`
      );
    }
  }

  // Layer 3: Cross-verify IP country against Android SIM MCC (if available)
  if (simMcc && COUNTRY_SIM_MCCS[countryCode]) {
    const allowedMccs = COUNTRY_SIM_MCCS[countryCode];
    if (!allowedMccs.includes(simMcc)) {
      reasons.push(
        `SIM MCC mismatch: IP country ${countryCode} does not match SIM MCC ${simMcc}`
      );
    }
  }

  const vpnDetected = reasons.length > 0;
  const detectedTier = getBaseTierForCountry(countryCode);
  // If VPN or region mismatch is detected, fall back to Tier 1 ($9.99/mo) global checkout
  const effectiveTier = vpnDetected ? PRICING_TIERS.TIER_1 : detectedTier;

  return {
    ok: true,
    countryCode,
    detectedRegion: vpnDetected ? 'GLOBAL_FALLBACK' : countryCode,
    vpnDetected,
    spoofReasons: reasons,
    warning: vpnDetected ? VPN_WARNING_MESSAGE : null,
    tier: effectiveTier.tier,
    tierLabel: effectiveTier.label,
    currency: effectiveTier.currency,
    symbol: effectiveTier.symbol,
    monthlyAmount: effectiveTier.monthlyAmount,
    threeMonthAmount: effectiveTier.threeMonthAmount,
    yearlyAmount: effectiveTier.yearlyAmount,
    monthlyFormatted: effectiveTier.monthlyFormatted,
    threeMonthFormatted: effectiveTier.threeMonthFormatted,
    yearlyFormatted: effectiveTier.yearlyFormatted,
    plans: effectiveTier.plans,
    provider: effectiveTier.provider,
    checkoutLinks: {
      monthly: `#pricing?cycle=1m&tier=${encodeURIComponent(effectiveTier.tier)}`,
      threeMonths: `#pricing?cycle=3m&tier=${encodeURIComponent(effectiveTier.tier)}`,
      yearly: `#pricing?cycle=1y&tier=${encodeURIComponent(effectiveTier.tier)}`,
    },
  };
}

/**
 * Layer 4: Enforce Payment-Method Country Lock during Tier 3 / Pro license activation.
 */
function verifyLicenseActivation(params = {}) {
  const tier = String(params.tier || 'TIER_1').toUpperCase();
  const paymentMethod = String(params.paymentMethod || '').toLowerCase();
  const binCountry = String(params.binCountry || '').trim().toUpperCase();
  const webhookVerified = Boolean(params.webhookVerified);

  if (tier === 'TIER_3') {
    const isIndianDomestic =
      webhookVerified &&
      (paymentMethod === 'upi' ||
        ((paymentMethod === 'in_card' || paymentMethod === 'card') && binCountry === 'IN'));

    if (!isIndianDomestic) {
      return {
        ok: false,
        code: 'PAYMENT_COUNTRY_LOCK',
        error:
          '⛔ Tier 3 (₹149) license requires verified Indian UPI or domestic Indian card payment; foreign card BINs require Tier 1/2 license keys.',
      };
    }
  }

  return {
    ok: true,
    activatedTier: tier,
    paymentMethod,
    message: `✓ Pro license activated for ${tier}`,
  };
}

module.exports = {
  TIER_3_COUNTRIES,
  TIER_2_COUNTRIES,
  TIER_1_COUNTRIES,
  PRICING_TIERS,
  BLOCKED_DATACENTER_ASNS,
  COUNTRY_TIMEZONES,
  COUNTRY_SIM_MCCS,
  VPN_WARNING_MESSAGE,
  detectCountryFromHeaders,
  normalizeCycle,
  normalizePlan,
  computeServerOrderAmount,
  evaluatePricingQuote,
  verifyLicenseActivation,
};
