import { test } from 'node:test';
import assert from 'node:assert/strict';
import { supabaseAccountVerifier } from '../src/account.mjs';
import { boot, claim } from './helpers.mjs';

const jwt = claims => `h.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.sig`;
const fakeSupabase = (user, status = 200) => { const seen = []; const fn = async (url, init) => { seen.push({ url, init }); return new Response(JSON.stringify(user), { status }); }; fn.seen = seen; return fn; };

test('the verifier asks Supabase and reports the email and whether Authy was entered', async () => {
  const f = fakeSupabase({ email: 'Me@Home.com', email_confirmed_at: '2026-01-01' });
  const v = supabaseAccountVerifier({ url: 'https://p.supabase.co/', key: 'sb_secret_x', fetchFn: f });
  assert.deepEqual(await v(jwt({ aal: 'aal2' })), { email: 'me@home.com', aal2: true, confirmedAt: Date.parse('2026-01-01') });
  assert.deepEqual(await v(jwt({ aal: 'aal1' })), { email: 'me@home.com', aal2: false, confirmedAt: Date.parse('2026-01-01') });
  assert.equal(f.seen[0].url, 'https://p.supabase.co/auth/v1/user');
  assert.match(f.seen[0].init.headers.Authorization, /^Bearer h\./);
});

test('the verifier refuses bad, expired or unconfirmed sign-ins', async () => {
  const ok = { email: 'a@b.co', email_confirmed_at: 'x' };
  const make = (user, status) => supabaseAccountVerifier({ url: 'https://p.supabase.co', key: 'k', fetchFn: fakeSupabase(user, status) });
  assert.equal(await make(ok, 401)(jwt({ aal: 'aal2' })), null);
  assert.equal(await make({ email: 'a@b.co' }, 200)(jwt({ aal: 'aal2' })), null);
  assert.equal(await make(ok, 200)('short'), null);
  assert.equal(await make(ok, 200)('not.a-jwt-but-long-enough-xx.sig'), null);
  assert.equal(await make(ok, 200)(undefined), null);
});

for (const kind of ['memory', 'postgres']) {
  test(`[${kind}] with account sign-in required, the email comes from the account and Authy is required`, async () => {
    const accounts = { good: { email: 'owner@example.com', aal2: true }, noauthy: { email: 'owner@example.com', aal2: false } };
    const h = await boot(kind, { requireAccountAuth: true, verifyAccount: async t => accounts[t] ?? null });
    const call = (accessToken, email = 'typed@other.com') => h.call('/v1/access/claim', { platform: 'android', email, accessToken, attestation: { trialId: 't1' } });
    assert.equal((await call(undefined)).status, 401);
    assert.equal((await call('bogus')).status, 401);
    const weak = await call('noauthy'); assert.equal(weak.status, 403); assert.equal(weak.body.error, 'second_factor_required');
    const ok = await call('good'); assert.equal(ok.status, 200);
    assert.equal(ok.body.grant.email, 'owner@example.com');      // not the typed address
    assert.ok(h.valid(ok.body.grant));
  });
}

test('without the requirement, the old typed-email claim still works', async () => {
  const h = await boot('memory'); assert.equal((await claim(h, 'x@example.com')).status, 200);
});
