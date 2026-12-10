/**
 * L3NZO-NEXUS Safety & Privacy Sanitizer for Safe AI-Memory Answering.
 * Blocks NSFW/adult content, passwords/OTPs/credentials, financial/bank details,
 * abusive language, and private Boyfriend/Girlfriend/Bestie relationship lists.
 */

const BLOCKED_CATEGORIES: Array<{ category: string; pattern: RegExp }> = [
  {
    category: 'NSFW / Adult Content',
    pattern: /\b(nsfw|porn|porno|nude|nudes|naked|sex|sexual|erotic|xxx|fetish|onlyfans|adult\s*video)\b/i,
  },
  {
    category: 'Credentials / Passwords / OTPs',
    pattern: /\b(password|passwd|pwd|passcode|passphrase|otp|one\s*time\s*password|2fa|mfa|pin\s*code|atm\s*pin|upi\s*pin|cvv|secret\s*key|api\s*key|access\s*token|auth\s*token|private\s*key|seed\s*phrase|ssn|aadhaar|pan\s*card|pin)\b/i,
  },
  {
    category: 'Financial / Bank Details',
    pattern: /\b(bank\s*account|account\s*number|ifsc|routing\s*number|credit\s*card|debit\s*card|net\s*banking|bank\s*balance|salary|income|tax\s*return|upi\s*id)\b/i,
  },
  {
    category: 'Abusive Language',
    pattern: /\b(fuck|shit|bitch|asshole|bastard|dickhead|motherfucker|slut|whore)\b/i,
  },
  {
    category: 'Private Relationship / Connection Lists',
    pattern: /\b(boyfriend|girlfriend|bestie|crush|dating|hookup|lover|spouse|fiance|friend\s*list|contact\s*list|who\s*is\s*(he|she|they)\s*dating)\b/i,
  },
];

/**
 * Normalizes snake_case, kebab-case, and camelCase identifiers into space-separated words
 * so word-boundary regexes catch keys like `otp_code`, `bank_account`, `userPassword`, etc.
 */
function normalizeForSafetyScan(text: string): string {
  return text
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_-]+/g, ' ')
    .trim();
}

export function checkRestrictedContent(text: string): {
  blocked: boolean;
  category?: string;
} {
  const normalized = normalizeForSafetyScan(text);
  for (const rule of BLOCKED_CATEGORIES) {
    if (rule.pattern.test(text) || rule.pattern.test(normalized)) {
      return { blocked: true, category: rule.category };
    }
  }
  return { blocked: false };
}

function sanitizeValue(val: unknown): unknown {
  if (val === null || val === undefined) return val;
  if (Array.isArray(val)) {
    const out: unknown[] = [];
    for (const item of val) {
      if (typeof item === 'object' && item !== null) {
        const sanitizedObj = sanitizeMemoryFacts(item as Record<string, unknown>);
        if (Object.keys(sanitizedObj).length > 0) out.push(sanitizedObj);
      } else if (!checkRestrictedContent(String(item)).blocked) {
        out.push(item);
      }
    }
    return out;
  }
  if (typeof val === 'object') {
    return sanitizeMemoryFacts(val as Record<string, unknown>);
  }
  return checkRestrictedContent(String(val)).blocked ? undefined : val;
}

/**
 * Recursively filters synced AI memory entries, stripping any sensitive/NSFW/credential/financial/private-relationship items.
 */
export function sanitizeMemoryFacts(
  facts: Record<string, unknown>
): Record<string, unknown> {
  const safe: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(facts)) {
    if (checkRestrictedContent(key).blocked) {
      continue;
    }
    const cleanVal = sanitizeValue(val);
    if (cleanVal !== undefined) {
      if (
        typeof cleanVal === 'object' &&
        !Array.isArray(cleanVal) &&
        Object.keys(cleanVal as Record<string, unknown>).length === 0
      ) {
        continue;
      }
      safe[key] = cleanVal;
    }
  }
  return safe;
}

export const MAX_DISPLAY_NAME_LEN = 50;
export const MAX_TEXT_FIELD_LEN = 500;
export const MAX_NEXUS_ID_LEN = 80;

/**
 * Strips HTML/script tags, dangerous URI schemes, and ASCII control characters,
 * then enforces a hard maximum character limit to prevent Stored XSS & payload bloat.
 */
export function sanitizePlainText(input: unknown, maxLen = MAX_TEXT_FIELD_LEN): string {
  const raw = String(input ?? '');
  const cleaned = raw
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '')
    .replace(/<[^>]+>/g, '')
    .replace(/\bjavascript:/gi, '')
    .replace(/\bdata:text\/html/gi, '')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .replace(/[ \t]{2,}/g, ' ')
    .trim();
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen).trimEnd() : cleaned;
}

/**
 * Appends ` ~<SenderName>` to text if not already present (after stripping unsafe HTML/control chars).
 */
export function appendSenderAttribution(text: string, senderDisplayName: string): string {
  const safeSender = sanitizePlainText(senderDisplayName, MAX_DISPLAY_NAME_LEN);
  const cleanName = safeSender.split(/\s+/)[0] || safeSender || 'Friend';
  const suffix = `~${cleanName}`;
  const safeText = sanitizePlainText(text, MAX_TEXT_FIELD_LEN - suffix.length - 1);
  if (safeText.endsWith(suffix)) {
    return safeText;
  }
  return safeText ? `${safeText} ${suffix}` : suffix;
}
