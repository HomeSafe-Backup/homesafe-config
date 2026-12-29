// HomeSafe Vault checks (Dec 2026): the Free Trial's MB, phones and phone changes per email, for every Vault.
//
// 1. POST /v1/vault/link     {accessToken, vaultId}           -> {email, key}   the person's sign-in links this Vault to the email
// 2. The Vault then sends its key in the x-vault-key header:
//    POST /v1/vault/check    {email, vaultId, nonce}          -> signed status (trial, plan, phones) before every backup and pairing
//    POST /v1/vault/reserve  {email, vaultId, bytes, nonce}   -> signed {reservationId, bytes}: trial MB set aside for one backup
//    POST /v1/vault/settle   {email, vaultId, reservationId, savedBytes}  what the backup really saved
//    POST /v1/vault/phone    {email, vaultId, action, deviceHash, replaces?, nonce} -> signed {ok, reason?}: phone limit and changes
// 3. POST /v1/vault/receipt  {email, vaultId, reservationId, savedBytes, mac}  the same figure, passed on by HomeSafe Mobile
//    (mac: HMAC-SHA256 made by the Vault, see receiptMac), for when the Vault itself can't report.
// Signed answers: {body, sig}, body a JSON string, sig Ed25519 over it with the licensing key the Vault already trusts.
import { TRIAL_MS } from './license.mjs';
import { b64, fail, hex, randomBytes, sha256hex, utf8, b64u } from './util.mjs';

export const TRIAL_BYTES = 500 * 1024 * 1024;
export const TRIAL_PHONES = 1;
export const CHANGES_PER_PHONE = 3;
export const CHANGE_WINDOW_MS = 365 * 24 * 60 * 60 * 1000;
/** MB set aside for a backup that never reports back are given back after this long. */
export const HOLD_MS = 24 * 60 * 60 * 1000;

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}$/, VAULT = /^[A-Za-z0-9_-]{8,128}$/, ID = /^[A-Za-z0-9_-]{16,64}$/, HASH = /^[a-f0-9]{64}$/, NONCE = /^[A-Za-z0-9_-]{8,128}$/;
const clean = v => String(v ?? '').trim().toLowerCase();
const bytesOf = v => (Number.isSafeInteger(v) && v >= 0 ? v : null);

/** The receipt's MAC: HMAC-SHA256, key = sha256 hex of the Vault's key, over a fixed text. Hex. */
export async function receiptMac(keyHash, { email, vaultId, reservationId, savedBytes }) {
  const k = await crypto.subtle.importKey('raw', utf8(keyHash), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, utf8(`homesafe-receipt-v1|${email}|${vaultId}|${reservationId}|${savedBytes}`)));
}

/** The paid plan's phone count while it lasts, else the trial's one phone. */
const phoneLimit = (st, now) => (st.subscriptionEndsAt > now ? (Number.isInteger(st.maxPhones) && st.maxPhones > 0 ? st.maxPhones : 1) : TRIAL_PHONES);

export function vaultRoutes({ store, signKey, verifyAccount, now = Date.now }) {
  const signed = async obj => { const body = JSON.stringify(obj); return { body, sig: b64(await crypto.subtle.sign({ name: 'Ed25519' }, await signKey, utf8(body))) }; };
  // email + vaultId from the body, the Vault's key from the header (only its hash is compared, in the database).
  const who = async (request, b) => {
    const email = clean(b.email), vaultId = String(b.vaultId ?? ''), key = String(request.headers.get('x-vault-key') ?? '');
    if (!EMAIL.test(email) || !VAULT.test(vaultId)) throw fail(400, 'email and vaultId are required');
    if (key.length < 32 || key.length > 128) throw fail(401, 'vault_not_linked');
    return { email, vaultId, keyHash: await sha256hex(key) };
  };
  const nonceOf = b => { const n = String(b.nonce ?? ''); if (!NONCE.test(n)) throw fail(400, 'nonce is required'); return n; };

  return async function route(request, pathname, readJson, send) {
    if (request.method !== 'POST' || !pathname.startsWith('/v1/vault/')) return null;
    const b = await readJson(request), t = now();

    if (pathname === '/v1/vault/link') {
      const vaultId = String(b.vaultId ?? ''); if (!VAULT.test(vaultId)) return send(400, { error: 'vaultId is required' });
      const person = verifyAccount ? await verifyAccount(b.accessToken) : null;
      if (!person) return send(401, { error: 'sign_in_required' });
      if (!person.aal2) return send(403, { error: 'second_factor_required' });
      const key = b64u(randomBytes(32));
      await store.vaultLink({ email: person.email, vaultId, keyHash: await sha256hex(key), confirmedAt: person.confirmedAt ?? null, now: t });
      return send(200, { email: person.email, key });
    }

    if (pathname === '/v1/vault/receipt') {
      // From HomeSafe Mobile: no Vault key, but a MAC only the Vault (or this service) can make.
      const email = clean(b.email), vaultId = String(b.vaultId ?? ''), reservationId = String(b.reservationId ?? ''), savedBytes = bytesOf(b.savedBytes);
      if (!EMAIL.test(email) || !VAULT.test(vaultId) || !ID.test(reservationId) || savedBytes === null || !/^[a-f0-9]{64}$/.test(String(b.mac ?? ''))) return send(400, { error: 'Invalid receipt' });
      const keyHash = await store.vaultKey({ email, vaultId });
      if (!keyHash || (await receiptMac(keyHash, { email, vaultId, reservationId, savedBytes })) !== b.mac) return send(401, { error: 'Invalid receipt' });
      const r = await store.vaultSettle({ email, vaultId, keyHash, reservationId, savedBytes, now: t });
      return send(200, { settled: r?.settled === true });
    }

    const id = await who(request, b);
    if (pathname === '/v1/vault/check') {
      const nonce = nonceOf(b), st = await store.vaultStatus({ ...id, now: t, holdMs: HOLD_MS, windowMs: CHANGE_WINDOW_MS });
      if (!st) return send(401, { error: 'vault_not_linked' });
      const max = phoneLimit(st, t), used = st.bytesUsed, held = st.bytesHeld;
      return send(200, await signed({
        v: 1, kind: 'vault-status', email: id.email, vaultId: id.vaultId, nonce, at: t,
        trial: { startedAt: st.confirmedAt ?? null, endsAt: Number.isFinite(st.confirmedAt) ? st.confirmedAt + TRIAL_MS : null, bytes: TRIAL_BYTES, bytesUsed: used, bytesHeld: held, bytesLeft: Math.max(0, TRIAL_BYTES - used - held) },
        subscriptionEndsAt: st.subscriptionEndsAt, maxPhones: max, phones: st.phones, changes: st.changes, maxChanges: max * CHANGES_PER_PHONE,
      }));
    }
    if (pathname === '/v1/vault/reserve') {
      const nonce = nonceOf(b), bytes = bytesOf(b.bytes); if (bytes === null) return send(400, { error: 'bytes is required' });
      const reservationId = b64u(randomBytes(18));
      const r = await store.vaultReserve({ ...id, reservationId, bytes, limit: TRIAL_BYTES, now: t, holdMs: HOLD_MS });
      if (!r) return send(401, { error: 'vault_not_linked' });
      return send(200, await signed({ v: 1, kind: 'vault-reserve', email: id.email, vaultId: id.vaultId, nonce, at: t, reservationId: r.reservationId ?? null, bytes: r.bytes, left: r.left }));
    }
    if (pathname === '/v1/vault/settle') {
      const reservationId = String(b.reservationId ?? ''), savedBytes = bytesOf(b.savedBytes);
      if (!ID.test(reservationId) || savedBytes === null) return send(400, { error: 'reservationId and savedBytes are required' });
      const r = await store.vaultSettle({ ...id, reservationId, savedBytes, now: t });
      if (!r) return send(401, { error: 'vault_not_linked' });
      return send(200, { settled: r.settled === true });
    }
    if (pathname === '/v1/vault/phone') {
      const nonce = nonceOf(b), action = b.action === 'remove' ? 'remove' : 'add', deviceHash = String(b.deviceHash ?? ''), replaces = b.replaces == null ? null : String(b.replaces);
      if (!HASH.test(deviceHash) || (replaces !== null && !HASH.test(replaces))) return send(400, { error: 'deviceHash must be a sha256 hex' });
      const st = await store.vaultStatus({ ...id, now: t, holdMs: HOLD_MS, windowMs: CHANGE_WINDOW_MS });
      if (!st) return send(401, { error: 'vault_not_linked' });
      const max = phoneLimit(st, t);
      const r = await store.vaultPhone({ ...id, action, deviceHash, replaces, max, maxChanges: max * CHANGES_PER_PHONE, now: t, windowMs: CHANGE_WINDOW_MS });
      return send(200, await signed({ v: 1, kind: 'vault-phone', email: id.email, vaultId: id.vaultId, nonce, at: t, deviceHash, ok: r.ok === true, ...(r.reason ? { reason: r.reason } : {}), phones: r.phones, changes: r.changes, maxPhones: max, maxChanges: max * CHANGES_PER_PHONE }));
    }
    return send(404, { error: 'Not found' });
  };
}
