// Device checks. Each attestor answers one question: has this physical phone already used a trial?
// verify(req) -> Apple:   { used, mark() }            (Apple keeps the flag; mark() sets it after a new account is created)
//                Android: { device, issued:{trialId} } (the store decides "used" atomically from its device table)
import { b64u, fail, pemToDer, randomBytes, utf8 } from './util.mjs';
import { NONCE_TTL_MS } from './limits.mjs';

const jwt = async (alg, header, claims, signer) => { const head = `${b64u(utf8(JSON.stringify({ alg, typ: 'JWT', ...header })))}.${b64u(utf8(JSON.stringify(claims)))}`; return `${head}.${b64u(await signer(utf8(head)))}`; };

/** Apple DeviceCheck: two bits Apple keeps per device that survive reinstalls. bit0 = "trial used". */
export function appleAttestor({ teamId, keyId, privateKeyPem, production = true, fetchImpl = fetch, now = Date.now }) {
  const host = production ? 'https://api.devicecheck.apple.com' : 'https://api.development.devicecheck.apple.com';
  let key; const getKey = () => key ??= crypto.subtle.importKey('pkcs8', pemToDer(privateKeyPem), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const call = async (path, body) => {
    const token = await jwt('ES256', { kid: keyId }, { iss: teamId, iat: Math.floor(now() / 1000) }, async data => new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, await getKey(), data)));
    return fetchImpl(`${host}${path}`, { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ transaction_id: crypto.randomUUID(), timestamp: now(), ...body }) });
  };
  return {
    async verify({ token }) {
      if (!token) throw fail(400, 'Missing device token');
      const r = await call('/v1/query_two_bits', { device_token: token });
      if (r.status !== 200) throw fail(403, 'Device check refused');
      const text = await r.text(); let bits = null; try { bits = JSON.parse(text); } catch { /* "Bit State Not Found": nothing set yet */ }
      return { used: bits?.bit0 === true, async mark() { const u = await call('/v1/update_two_bits', { device_token: token, bit0: true, bit1: false }); if (u.status !== 200) throw new Error('Could not record the device'); } };
    },
  };
}

/**
 * Android: Play Integrity proves the app and device are genuine; a trial id the phone keeps in Block Store (survives reinstalls) says which phone it is.
 * A phone with no stored id (reset, or a new Google account) gets a new one.
 */
export function androidAttestor({ packageName, serviceAccount, nonces, fetchImpl = fetch, now = Date.now }) {
  let cached = null, key;
  const getKey = () => key ??= crypto.subtle.importKey('pkcs8', pemToDer(serviceAccount.private_key), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const accessToken = async () => {
    if (cached && cached.exp > now() + 60000) return cached.value;
    const iat = Math.floor(now() / 1000);
    const assertion = await jwt('RS256', {}, { iss: serviceAccount.client_email, scope: 'https://www.googleapis.com/auth/playintegrity', aud: 'https://oauth2.googleapis.com/token', iat, exp: iat + 3600 }, async data => new Uint8Array(await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, await getKey(), data)));
    const r = await fetchImpl('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }) });
    if (r.status !== 200) throw fail(503, 'Device check unavailable');
    const j = await r.json(); cached = { value: j.access_token, exp: now() + (j.expires_in ?? 3600) * 1000 }; return cached.value;
  };
  return {
    async verify({ token, nonce, trialId }) {
      if (!token || !nonce || !(await nonces.consume(nonce))) throw fail(400, 'Device check expired. Try again.');
      const r = await fetchImpl(`https://playintegrity.googleapis.com/v1/${packageName}:decodeIntegrityToken`, { method: 'POST', headers: { Authorization: `Bearer ${await accessToken()}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ integrity_token: token }) });
      if (r.status !== 200) throw fail(403, 'Device check refused');
      const p = (await r.json()).tokenPayloadExternal ?? {};
      const ok = p.requestDetails?.requestPackageName === packageName && p.requestDetails?.nonce === nonce && Math.abs(now() - Number(p.requestDetails?.timestampMillis)) < 5 * 60000
        && p.appIntegrity?.appRecognitionVerdict === 'PLAY_RECOGNIZED' && (p.deviceIntegrity?.deviceRecognitionVerdict ?? []).includes('MEETS_DEVICE_INTEGRITY');
      if (!ok) throw fail(403, 'This device could not be verified');
      const id = typeof trialId === 'string' && /^[A-Za-z0-9_-]{22}$/.test(trialId) ? trialId : b64u(randomBytes(16));
      return { device: id, issued: { trialId: id } };
    },
  };
}

/** Development and tests only: trusts the caller. Never enabled unless ALLOW_UNATTESTED=1. */
export function unattestedAttestor() {
  return { async verify({ trialId }) { const id = trialId || 'dev'; return { device: id, issued: { trialId: id } }; } };
}

/** Single-use nonces with a 5-minute life, kept in the store so every Worker instance sees them. */
export function createNonces(store, now = Date.now) {
  return {
    async issue() { const n = b64u(randomBytes(24)); await store.nonceIssue(n, now() + NONCE_TTL_MS, now()); return n; },
    consume: n => store.nonceConsume(String(n), now()),
  };
}

/**
 * Nonces when no Play Integrity check runs (ANDROID_CHECK=off, or no Android check set up). The phone app still asks for one,
 * but nothing will check it, so it is not written to the database: no storage call for GET /v1/nonce.
 */
export function unstoredNonces() {
  return { async issue() { return b64u(randomBytes(24)); }, consume: async () => false };
}
