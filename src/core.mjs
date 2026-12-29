// The licensing API as one function: Request -> Response (Web standards, so it runs in a Cloudflare Worker and in Node tests).
import { mint, TRIAL_MS, validMaxPhones } from './license.mjs';
import { fail, randomCode, sameSecret, sha256hex } from './util.mjs';
import { vaultRoutes } from './vault.mjs';

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}$/;
const cleanEmail = v => String(v ?? '').trim().toLowerCase();

/**
 * store: store-supabase.mjs (or store-memory.mjs in tests). attestors: { ios, android }. nonces: createNonces(store).
 * signKey: Ed25519 CryptoKey (or a promise of one). The Apple bit and the Android trial id are the only per-phone memory;
 * the account (email) holds the trial start and subscription end.
 * limiters: optional Cloudflare rate-limit bindings { general, email }. They count in Cloudflare's memory, so a request costs no
 * database call for its rate check; without them (tests, local dev) the counts go to the store (one Supabase call each).
 */
export function createHandler({ store, attestors, nonces, signKey, adminSecret, origins = [], now = Date.now, rateLimit = 60, emailRateLimit = 5, mailer = null, requireEmailVerify = false, verifyAccount = null, requireAccountAuth = false, limiters = null }) {
  const vaultRoute = vaultRoutes({ store, signKey, verifyAccount, now });
  const codeHash = (email, code) => sha256hex(`${adminSecret}|${email}|${code}`);
  const grant = async (email, acc) => mint(await signKey, { email, issuedAt: now(), subscriptionEndsAt: acc.subscriptionEndsAt ?? 0, trialStartedAt: acc.trialStartedAt, ...(acc.subscriptionEndsAt > now() && validMaxPhones(acc.maxPhones) ? { maxPhones: acc.maxPhones } : {}) });
  const readJson = async request => {
    if (Number(request.headers.get('content-length') ?? 0) > 16384) throw fail(413, 'Too large');
    const text = await request.text();
    if (text.length > 16384) throw fail(413, 'Too large');
    try { return JSON.parse(text || '{}') ?? {}; } catch { throw fail(400, 'Invalid JSON'); }
  };

  // true when this caller has gone over its allowance for the minute.
  const over = async (kind, ip, minute, max) => {
    const binding = limiters?.[kind];
    if (binding) { try { return !(await binding.limit({ key: ip })).success; } catch (e) { console.warn('rate limiter unavailable, using the store', e?.message ?? e); } }
    return (await store.rateHit(`${kind === 'email' ? 'mail:' : ''}${ip}:${minute}`, minute)) > max;
  };

  return async function handle(request) {
    const origin = request.headers.get('origin'), allowed = !!origin && origins.includes(origin);
    const cors = allowed ? { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' } : {};
    const send = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...cors } });
    try {
      const { pathname } = new URL(request.url), method = request.method;
      if (method === 'OPTIONS') return new Response(null, { status: 204, headers: allowed ? { ...cors, 'Access-Control-Allow-Methods': 'GET,POST', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '7200' } : {} });
      if (method === 'GET' && pathname === '/healthz') return send(200, { ok: true });
      const ip = request.headers.get('cf-connecting-ip') ?? 'unknown', minute = Math.floor(now() / 60000);
      if (await over('general', ip, minute, rateLimit)) return send(429, { error: 'Too many requests. Try again in a minute.' });
      if (method === 'GET' && pathname === '/v1/nonce') return send(200, { nonce: await nonces.issue() });

      if (method === 'POST' && pathname === '/v1/access/claim') {
        const b = await readJson(request);
        if (b.platform !== 'ios' && b.platform !== 'android') return send(400, { error: 'This device type is not supported.' });
        let email = cleanEmail(b.email);
        if (requireAccountAuth) {
          // The email comes from the signed-in account, never from what the phone typed. The account must have passed the Authy step.
          const who = verifyAccount ? await verifyAccount(b.accessToken) : null;
          if (!who) return send(401, { error: 'sign_in_required' });
          if (!who.aal2) return send(403, { error: 'second_factor_required' });
          email = who.email;
        } else if (!EMAIL.test(email)) return send(400, { error: 'Check the email address and try again.' });
        const attestor = attestors[b.platform]; if (!attestor) return send(400, { error: 'This device type is not supported.' });
        // Legacy path: with email verification on, an account is only created for an address that has proved it can receive email.
        if (!requireAccountAuth && requireEmailVerify && !(await store.emailKnown(email))) return send(403, { error: 'email_unverified' });
        const proof = await attestor.verify(b.attestation ?? {});
        const acc = await store.claimAccount({ email, device: proof.device ?? null, used: proof.used === true, now: now(), trialMs: TRIAL_MS });
        if (acc.created && !acc.used && proof.mark) await proof.mark();
        return send(200, { grant: await grant(email, acc), ...(proof.issued ?? {}) });
      }

      if (method === 'POST' && pathname === '/v1/email/request') {
        const b = await readJson(request), email = cleanEmail(b.email);
        if (!EMAIL.test(email)) return send(400, { error: 'Check the email address and try again.' });
        if (!mailer) return send(501, { error: 'Email verification is not set up.' });
        if (await over('email', ip, minute, emailRateLimit)) throw fail(429, 'Too many codes asked for. Try again in a minute.');
        const code = randomCode(), res = await store.emailRequest({ email, hash: await codeHash(email, code), now: now() });
        if (res === 'verified') return send(200, { verified: true });
        if (res === 'wait') throw fail(429, 'Wait a minute before asking for another code.');
        try { await mailer.sendCode(email, code); } catch (e) { await store.emailForget(email); throw e; }
        return send(200, { sent: true });
      }

      if (method === 'POST' && pathname === '/v1/email/verify') {
        const b = await readJson(request), email = cleanEmail(b.email), code = String(b.code ?? '').trim();
        if (!EMAIL.test(email) || !/^\d{6}$/.test(code)) return send(400, { error: 'Enter the 6-digit code from the email.' });
        const ok = await store.emailVerify({ email, hash: await codeHash(email, code), now: now() });
        return ok ? send(200, { verified: true }) : send(400, { error: 'That code did not work. Ask for a new one.' });
      }

      if (method === 'POST' && pathname === '/v1/admin/subscription') {
        // Called by the website after a payment or cancellation. The secret never reaches the apps.
        if (!adminSecret || !(await sameSecret(String(request.headers.get('authorization') ?? ''), `Bearer ${adminSecret}`))) return send(401, { error: 'Not allowed' });
        const b = await readJson(request), email = cleanEmail(b.email);
        if (!EMAIL.test(email) || !Number.isFinite(b.subscriptionEndsAt)) return send(400, { error: 'email and subscriptionEndsAt (milliseconds) are required' });
        if (b.maxPhones !== undefined && !validMaxPhones(b.maxPhones)) return send(400, { error: 'maxPhones must be a whole number from 1 to 1000' });
        // End date plus the number of phones the plan covers (signed into the grants the phones fetch; the Vault then limits new phones to it).
        const acc = await store.adminUpdate({ email, endsAt: b.subscriptionEndsAt, replace: b.replace === true, now: now(), trialMs: TRIAL_MS, maxPhones: b.maxPhones });
        return send(200, { email, subscriptionEndsAt: acc.subscriptionEndsAt, ...(validMaxPhones(acc.maxPhones) ? { maxPhones: acc.maxPhones } : {}) });
      }
      // HomeSafe Vault checks: the Free Trial's MB, phones and phone changes per email (src/vault.mjs).
      const vaultAnswer = await vaultRoute(request, pathname, readJson, send); if (vaultAnswer) return vaultAnswer;
      return send(404, { error: 'Not found' });
    } catch (e) {
      if (!e.status) console.error('licensing error', e?.message ?? e);
      return send(e.status ?? 500, { error: e.status ? e.message : 'Something went wrong. Try again.' });
    }
  };
}
