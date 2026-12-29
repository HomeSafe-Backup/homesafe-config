// Fewer storage calls: rate checks in Cloudflare's memory, nonces not stored when nothing checks them, expired sign-ins refused locally.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import worker, { resetForTests } from '../src/worker.mjs';
import { supabaseAccountVerifier } from '../src/account.mjs';
import { boot, pgBackend } from './helpers.mjs';

const fakeLimiter = max => { const n = new Map(); return { keys: n, async limit({ key }) { const c = (n.get(key) ?? 0) + 1; n.set(key, c); return { success: c <= max }; } }; };

test('with Cloudflare rate-limit bindings, a request makes no storage call for its rate check', async () => {
  const general = fakeLimiter(3), email = fakeLimiter(1);
  const h = await boot('postgres', { limiters: { general, email } });
  for (let i = 0; i < 3; i++) assert.equal((await h.call('/v1/nonce')).status, 200);
  assert.equal((await h.call('/v1/nonce')).status, 429);
  assert.equal(h.calls.filter(c => c.fn === 'hs_rate_hit').length, 0);
  assert.deepEqual([...general.keys.keys()], ['1.2.3.4']);
});

test('a broken rate-limit binding falls back to counting in the store', async () => {
  const h = await boot('postgres', { limiters: { general: { limit: async () => { throw new Error('down'); } } } });
  assert.equal((await h.call('/v1/nonce')).status, 200);
  assert.equal(h.calls.filter(c => c.fn === 'hs_rate_hit').length, 1);
});

test('CORS preflight answers can be cached by the phone for 2 hours', async () => {
  const h = await boot('memory');
  const r = await h.handle(new Request('https://license.test/v1/access/claim', { method: 'OPTIONS', headers: { origin: 'https://localhost' } }));
  assert.equal(r.headers.get('access-control-max-age'), '7200');
});

test('an expired sign-in is refused without asking Supabase', async () => {
  let asked = 0; const fetchFn = async () => { asked++; return new Response(JSON.stringify({ email: 'a@b.co', email_confirmed_at: 'x' })); };
  const jwt = c => `h.${Buffer.from(JSON.stringify(c)).toString('base64url')}.signature-part`;
  const v = supabaseAccountVerifier({ url: 'https://p.supabase.co', key: 'k', fetchFn, now: () => 2_000_000_000_000 });
  assert.equal(await v(jwt({ aal: 'aal2', exp: 1_999_999_999 })), null);
  assert.equal(asked, 0);
  assert.deepEqual(await v(jwt({ aal: 'aal2', exp: 2_000_000_100 })), { email: 'a@b.co', aal2: true, confirmedAt: null });
  assert.equal(asked, 1);
});

test('with ANDROID_CHECK=off, GET /v1/nonce writes nothing to the database and claims still work', async () => {
  const { privateKey } = generateKeyPairSync('ed25519'), { db } = await pgBackend(), seen = [];
  resetForTests(); const real = globalThis.fetch;
  globalThis.fetch = async (url, init) => { const fn = new URL(url).pathname.split('/').pop(); seen.push(fn); const a = JSON.parse(init.body), k = Object.keys(a); const r = await db.query(`select ${fn}(${k.map((x, i) => `${x} => $${i + 1}`).join(', ')}) as r`, k.map(x => a[x])); return new Response(JSON.stringify(r.rows[0].r), { status: 200 }); };
  try {
    const env = { SUPABASE_URL: 'https://x.supabase.co', SUPABASE_SECRET_KEY: 'sb_secret_x', ADMIN_SECRET: 'adm', ANDROID_CHECK: 'off', RATE_GENERAL: fakeLimiter(60), RATE_EMAIL: fakeLimiter(5), LICENSE_PRIVATE_KEY: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64') };
    const n = await worker.fetch(new Request('https://l.test/v1/nonce'), env);
    assert.equal(n.status, 200); assert.ok((await n.json()).nonce.length >= 16);
    const c = await worker.fetch(new Request('https://l.test/v1/access/claim', { method: 'POST', body: JSON.stringify({ platform: 'android', email: 'a@example.com', attestation: { token: 't', nonce: 'x' } }) }), env);
    assert.equal(c.status, 200);
    assert.deepEqual(seen, ['hs_claim_account']); // one storage call in total for nonce + claim
  } finally { globalThis.fetch = real; resetForTests(); }
});

test('a payment update with a phone count is one storage call', async () => {
  const h = await boot('postgres'), auth = { authorization: 'Bearer s3cret' };
  const r = await h.call('/v1/admin/subscription', { email: 'p@example.com', subscriptionEndsAt: 1_900_000_000_000, maxPhones: 3 }, auth);
  assert.equal(r.status, 200); assert.equal(r.body.maxPhones, 3);
  const r2 = await h.call('/v1/admin/subscription', { email: 'p@example.com', subscriptionEndsAt: 1_850_000_000_000 }, auth);
  assert.equal(r2.body.subscriptionEndsAt, 1_900_000_000_000); assert.equal(r2.body.maxPhones, 3); // never shortened; count kept
  assert.deepEqual(h.calls.filter(c => c.fn.startsWith('hs_admin') || c.fn === 'hs_set_max_phones').map(c => c.fn), ['hs_admin_update', 'hs_admin_update']);
});

test('before schema.sql is re-run, the payment update falls back to the two older calls', async () => {
  const h = await boot('postgres'), auth = { authorization: 'Bearer s3cret' };
  await h.db.exec('drop function hs_admin_update(text, bigint, boolean, bigint, bigint, int)');
  const r = await h.call('/v1/admin/subscription', { email: 'q@example.com', subscriptionEndsAt: 1_900_000_000_000, maxPhones: 2 }, auth);
  assert.equal(r.status, 200); assert.equal(r.body.maxPhones, 2);
});

test('the daily Cron Trigger makes one small read in Supabase (keep-alive)', async () => {
  const { keepAlive } = await import('../src/worker.mjs');
  const seen = []; const f = async (url, init) => { seen.push([new URL(url).pathname, JSON.parse(init.body)]); return new Response('false', { status: 200 }); };
  assert.equal(await keepAlive({ SUPABASE_URL: 'https://x.supabase.co', SUPABASE_SECRET_KEY: 'sb_secret_x' }, f), true);
  assert.deepEqual(seen, [['/rest/v1/rpc/hs_email_known', { p_email: 'keep-alive@homesafe.invalid' }]]);
  assert.equal(await keepAlive({}, f), false);
});
