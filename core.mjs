// Server-side core. Run only under a separate credential-service identity.
import { createHash, timingSafeEqual } from 'node:crypto';

export function normalize(input) {
  if (!input || typeof input !== 'object') throw Error('Invalid server.');
  const { alias, host, port, username, fingerprint, auth, secret } = input;
  if (typeof alias !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(alias) ||
      typeof host !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9.:-]{0,252}$/.test(host) ||
      !Number.isInteger(port) || port < 1 || port > 65535 ||
      typeof username !== 'string' || !/^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$/.test(username) ||
      typeof fingerprint !== 'string' || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint) ||
      !['password', 'privateKey'].includes(auth) || typeof secret !== 'string' ||
      !secret.length || Buffer.byteLength(secret) > 16384 || secret.includes('\0')) throw Error('Invalid server.');
  return { alias, host, port, username, fingerprint, auth, secret };
}

export function publicRecord(record) {
  const { alias, host, port, username, fingerprint, auth } = record;
  return { alias, host, port, username, fingerprint, auth, credentialConfigured: true };
}

export function connectionOptions(record) {
  const { host, port, username, fingerprint, auth, secret } = normalize(record);
  const expected = Buffer.from(fingerprint.slice(7), 'base64');
  return { host, port, username, [auth]: secret, readyTimeout: 8000, tryKeyboard: false,
    hostVerifier(raw) {
      return Buffer.isBuffer(raw) && timingSafeEqual(expected, createHash('sha256').update(raw).digest());
    }
  };
}

export async function pingAlias(records, alias, connect) {
  if (typeof alias !== 'string' || !records.has(alias)) return { ok: false, error: 'Unknown alias.' };
  try {
    await connect(connectionOptions(records.get(alias)));
    return { alias, ok: true };
  } catch {
    // Never echo provider errors, which may contain credential inputs.
    return { alias, ok: false, error: 'SSH connection not verified.' };
  }
}
