import crypto from 'node:crypto';
import zlib from 'node:zlib';

export const PACKET_SIZE = 512;
export const MAGIC_BYTES = Buffer.from('L3NZ', 'ascii');
export const PROTOCOL_VERSION = 1;
export const MAX_ID_BYTES = 48;
export const MAX_PAYLOAD_BYTES = 320;
export const SIGNATURE_BYTES = 64;
export const HEADER_AND_BODY_END = 448; // 32 (header) + 48 (sender) + 48 (recipient) + 320 (payload)

export type IntentType =
  | 'SET_ALARM'
  | 'ADD_CALENDAR'
  | 'SEND_NOTE'
  | 'WAKE_RING'
  | 'VOICE_WAKE'
  | 'AI_MESSAGE'
  | 'PROFILE_QUERY'
  | 'DISTRESS_SOS'
  | 'NODE_SHUTDOWN'
  | 'ACK_SUCCESS'
  | 'ACK_DENIED';

export const INTENT_OPCODES: Record<IntentType, number> = {
  SET_ALARM: 0x01,
  ADD_CALENDAR: 0x02,
  SEND_NOTE: 0x03,
  WAKE_RING: 0x04,
  PROFILE_QUERY: 0x05,
  DISTRESS_SOS: 0x06,
  NODE_SHUTDOWN: 0x07,
  ACK_SUCCESS: 0x08,
  ACK_DENIED: 0x09,
  VOICE_WAKE: 0x0a,
  AI_MESSAGE: 0x0b,
};

const OPCODE_TO_INTENT: Record<number, IntentType> = Object.fromEntries(
  Object.entries(INTENT_OPCODES).map(([k, v]) => [v, k as IntentType])
) as Record<number, IntentType>;

export interface Ed25519KeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
  publicKeyBase64: string;
}

export interface NexusPacketInput {
  intent: IntentType;
  senderId: string;
  recipientId: string;
  payload: Record<string, unknown>;
  timestamp?: number;
  nonce?: Buffer;
}

export interface DecodedNexusPacket {
  magic: string;
  version: number;
  intent: IntentType;
  timestamp: number;
  nonceHex: string;
  senderId: string;
  recipientId: string;
  payload: Record<string, unknown>;
  signatureHex: string;
  validSignature: boolean | null;
}

/**
 * Generates an Ed25519 keypair for signing 512-byte Neural Vector packets.
 */
export function generateEd25519KeyPair(): Ed25519KeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const der = publicKey.export({ type: 'spki', format: 'der' });
  return {
    publicKeyPem,
    privateKeyPem,
    publicKeyBase64: der.toString('base64'),
  };
}

/**
 * Encodes and Ed25519-signs an intent into an exact 512-byte binary packet.
 * Layout:
 *  [0..3]     Magic "L3NZ"
 *  [4]        Version (1)
 *  [5]        Intent OpCode
 *  [6..7]     Compressed Payload Length (uint16 BE)
 *  [8..15]    Timestamp ms (uint64 BE)
 *  [16..31]   16-byte Nonce
 *  [32..79]   Sender Nexus ID (48 bytes UTF-8 null-padded)
 *  [80..127]  Recipient Nexus ID (48 bytes UTF-8 null-padded)
 *  [128..447] Deflate-compressed JSON payload (320 bytes zero-padded)
 *  [448..511] Ed25519 Signature over bytes [0..447] (64 bytes)
 */
export function encodePacket(input: NexusPacketInput, privateKeyPem: string): Buffer {
  const opcode = INTENT_OPCODES[input.intent];
  if (!opcode) {
    throw new Error(`Unsupported intent: ${input.intent}`);
  }

  const jsonBytes = Buffer.from(JSON.stringify(input.payload ?? {}), 'utf8');
  const compressed = zlib.deflateRawSync(jsonBytes, { level: 9 });
  // Use raw deflate if smaller than raw JSON, else store raw JSON with bit flag in version or prefix byte
  // Prefix byte: 0x01 = deflateRaw, 0x00 = raw UTF-8 JSON
  const useCompressed = compressed.length + 1 < jsonBytes.length + 1;
  const body = useCompressed
    ? Buffer.concat([Buffer.from([0x01]), compressed])
    : Buffer.concat([Buffer.from([0x00]), jsonBytes]);

  if (body.length > MAX_PAYLOAD_BYTES) {
    throw new Error(
      `Payload exceeds 512-byte packet capacity (${body.length} > ${MAX_PAYLOAD_BYTES} bytes)`
    );
  }

  const packet = Buffer.alloc(PACKET_SIZE, 0);
  MAGIC_BYTES.copy(packet, 0);
  packet.writeUInt8(PROTOCOL_VERSION, 4);
  packet.writeUInt8(opcode, 5);
  packet.writeUInt16BE(body.length, 6);
  packet.writeBigUInt64BE(BigInt(input.timestamp ?? Date.now()), 8);

  const nonce = input.nonce ? Buffer.from(input.nonce) : crypto.randomBytes(16);
  if (nonce.length !== 16) {
    throw new Error('Nonce must be exactly 16 bytes');
  }
  nonce.copy(packet, 16);

  const senderBuf = Buffer.from(input.senderId, 'utf8');
  const recipientBuf = Buffer.from(input.recipientId, 'utf8');
  if (senderBuf.length > MAX_ID_BYTES || recipientBuf.length > MAX_ID_BYTES) {
    throw new Error(`Nexus ID exceeds ${MAX_ID_BYTES} bytes`);
  }
  senderBuf.copy(packet, 32);
  recipientBuf.copy(packet, 80);

  body.copy(packet, 128);

  const signingSlice = packet.subarray(0, HEADER_AND_BODY_END);
  const signature = crypto.sign(null, signingSlice, privateKeyPem);
  if (signature.length !== SIGNATURE_BYTES) {
    throw new Error(`Unexpected Ed25519 signature length: ${signature.length}`);
  }
  signature.copy(packet, HEADER_AND_BODY_END);

  return packet;
}

/**
 * Verifies an Ed25519 signature on a 512-byte packet.
 */
export function verifyPacketSignature(packet: Buffer, publicKeyPem: string): boolean {
  if (packet.length !== PACKET_SIZE) {
    return false;
  }
  const signingSlice = packet.subarray(0, HEADER_AND_BODY_END);
  const signature = packet.subarray(HEADER_AND_BODY_END, PACKET_SIZE);
  try {
    return crypto.verify(null, signingSlice, publicKeyPem, signature);
  } catch {
    return false;
  }
}

/**
 * Decodes a 512-byte Neural Vector packet and optionally verifies its Ed25519 signature.
 */
export function decodePacket(packet: Buffer, publicKeyPem?: string): DecodedNexusPacket {
  if (packet.length !== PACKET_SIZE) {
    throw new Error(`Invalid packet size: expected ${PACKET_SIZE} bytes, got ${packet.length}`);
  }

  const magic = packet.subarray(0, 4).toString('ascii');
  if (magic !== 'L3NZ') {
    throw new Error(`Invalid packet magic: ${magic}`);
  }

  const version = packet.readUInt8(4);
  if (version !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported protocol version: ${version}`);
  }

  const opcode = packet.readUInt8(5);
  const intent = OPCODE_TO_INTENT[opcode];
  if (!intent) {
    throw new Error(`Unknown intent opcode: 0x${opcode.toString(16)}`);
  }

  const payloadLen = packet.readUInt16BE(6);
  if (payloadLen === 0 || payloadLen > MAX_PAYLOAD_BYTES) {
    throw new Error(`Invalid payload length: ${payloadLen}`);
  }

  const timestamp = Number(packet.readBigUInt64BE(8));
  const nonceHex = packet.subarray(16, 32).toString('hex');
  const senderId = packet.subarray(32, 80).toString('utf8').replace(/\0+$/, '');
  const recipientId = packet.subarray(80, 128).toString('utf8').replace(/\0+$/, '');

  const rawBody = packet.subarray(128, 128 + payloadLen);
  const compressionFlag = rawBody.readUInt8(0);
  const encodedPayload = rawBody.subarray(1);

  const jsonBuffer =
    compressionFlag === 0x01 ? zlib.inflateRawSync(encodedPayload) : encodedPayload;
  const payload = JSON.parse(jsonBuffer.toString('utf8')) as Record<string, unknown>;

  const signature = packet.subarray(HEADER_AND_BODY_END, PACKET_SIZE);
  const validSignature = publicKeyPem ? verifyPacketSignature(packet, publicKeyPem) : null;

  return {
    magic,
    version,
    intent,
    timestamp,
    nonceHex,
    senderId,
    recipientId,
    payload,
    signatureHex: signature.toString('hex'),
    validSignature,
  };
}

export interface SmsFallbackPayload {
  intent: IntentType;
  from: string;
  to: string;
  taskId: string;
  ts: number;
  data: Record<string, unknown>;
}

/**
 * Encodes an offline wake/task payload into a compact HMAC-SHA256 signed `L3NZO-WAKE:<token>` string
 * suitable for 160-char SMS notification fallback.
 */
export function encodeSmsFallbackToken(
  payload: SmsFallbackPayload,
  hmacSecret: string
): string {
  const compact = Buffer.from(
    JSON.stringify({
      i: INTENT_OPCODES[payload.intent],
      f: payload.from,
      t: payload.to,
      id: payload.taskId,
      ts: payload.ts,
      d: payload.data,
    }),
    'utf8'
  );
  const compressed = zlib.deflateRawSync(compact, { level: 9 }).toString('base64url');
  const sig = crypto
    .createHmac('sha256', hmacSecret)
    .update(compressed)
    .digest('base64url')
    .slice(0, 16);
  return `L3NZO-WAKE:${compressed}.${sig}`;
}

/**
 * Verifies and decodes an `L3NZO-WAKE:<token>` SMS fallback message.
 * Rejects stale or future-skewed tokens outside the 5-minute replay window.
 */
export function decodeSmsFallbackToken(
  tokenString: string,
  hmacSecret: string,
  maxAgeMs = 5 * 60 * 1000
): SmsFallbackPayload {
  if (!tokenString.startsWith('L3NZO-WAKE:')) {
    throw new Error('Invalid L3NZO-WAKE prefix');
  }
  const token = tokenString.slice('L3NZO-WAKE:'.length).trim();
  const [compressed, sig] = token.split('.');
  if (!compressed || !sig) {
    throw new Error('Malformed L3NZO-WAKE token');
  }
  const expectedSig = crypto
    .createHmac('sha256', hmacSecret)
    .update(compressed)
    .digest('base64url')
    .slice(0, 16);

  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    throw new Error('Invalid L3NZO-WAKE signature');
  }

  const raw = zlib.inflateRawSync(Buffer.from(compressed, 'base64url')).toString('utf8');
  const parsed = JSON.parse(raw) as {
    i: number;
    f: string;
    t: string;
    id: string;
    ts: number;
    d: Record<string, unknown>;
  };
  if (!Number.isFinite(parsed.ts) || Math.abs(Date.now() - parsed.ts) > maxAgeMs) {
    throw new Error('⛔ Expired or stale L3NZO-WAKE token (exceeds 5-minute window)');
  }
  const intent = OPCODE_TO_INTENT[parsed.i];
  if (!intent) {
    throw new Error('Unknown intent opcode in SMS token');
  }
  return {
    intent,
    from: parsed.f,
    to: parsed.t,
    taskId: parsed.id,
    ts: parsed.ts,
    data: parsed.d,
  };
}

