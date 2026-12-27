import { test } from 'node:test';
import assert from 'node:assert/strict';
import { boot, claim, DAY, kinds } from './helpers.mjs';
import { TRIAL_MS } from '../src/license.mjs';

// The same rules must hold on the in-memory store and on the real SQL functions.
for (const kind of Object.keys(kinds)) {
  test(`[${kind}] a new phone and account get a trial; the same account keeps its start date`, async () => {
    const h = await boot(kind);
    const a = await claim(h, 'A@Example.com'); assert.equal(a.status, 200); assert.ok(h.valid(a.body.grant));
    assert.equal(a.body.grant.email, 'a@example.com'); assert.equal(a.body.grant.trialStartedAt, h.clock.t); assert.equal(a.body.grant.subscriptionEndsAt, 0);
    h.clock.t += 2 * DAY;
    const again = await claim(h, 'a@example.com', a.body.trialId); assert.equal(again.body.grant.trialStartedAt, a.body.grant.trialStartedAt);
  });

  test(`[${kind}] a phone that already had a trial cannot get another with a new email`, async () => {
    const h = await boot(kind);
    const first = await claim(h, 'one@example.com'); const id = first.body.trialId;
    h.clock.t += 5 * DAY;
    const second = await claim(h, 'two@example.com', id);
    assert.ok(h.clock.t - second.body.grant.trialStartedAt > TRIAL_MS, 'the trial start is already over');
    const other = await claim(h, 'three@example.com', 'different-phone'); assert.equal(other.body.grant.trialStartedAt, h.clock.t);
  });

  test(`[${kind}] two requests at once for one account give one account and one trial`, async () => {
    const h = await boot(kind);
    const [x, y] = await Promise.all([claim(h, 'race@example.com', 'phone-1'), claim(h, 'race@example.com', 'phone-1')]);
    assert.equal(x.status, 200); assert.equal(y.status, 200);
    assert.equal(x.body.grant.trialStartedAt, y.body.grant.trialStartedAt);
    assert.equal(x.body.grant.trialStartedAt, h.clock.t);
  });

  test(`[${kind}] two accounts at once on one new phone: only one gets the trial`, async () => {
    const h = await boot(kind);
    const rs = await Promise.all([claim(h, 'p@example.com', 'same-phone'), claim(h, 'q@example.com', 'same-phone')]);
    const fresh = rs.filter(r => r.body.grant.trialStartedAt === h.clock.t).length;
    assert.equal(fresh, 1);
  });

  test(`[${kind}] only the website, with its secret, can extend a subscription, and it never shortens one`, async () => {
    const h = await boot(kind);
    assert.equal((await h.call('/v1/admin/subscription', { email: 'a@example.com', subscriptionEndsAt: 1 })).status, 401);
    assert.equal((await h.call('/v1/admin/subscription', { email: 'a@example.com', subscriptionEndsAt: 1 }, { Authorization: 'Bearer wrong' })).status, 401);
    const end = h.clock.t + 30 * DAY, auth = { Authorization: 'Bearer s3cret' };
    assert.equal((await h.call('/v1/admin/subscription', { email: 'a@example.com', subscriptionEndsAt: end }, auth)).status, 200);
    await h.call('/v1/admin/subscription', { email: 'a@example.com', subscriptionEndsAt: end - 10 * DAY }, auth);
    const g = (await claim(h, 'a@example.com')).body.grant; assert.equal(g.subscriptionEndsAt, end); assert.ok(h.valid(g));
    const cut = await h.call('/v1/admin/subscription', { email: 'a@example.com', subscriptionEndsAt: h.clock.t, replace: true }, auth);
    assert.equal(cut.body.subscriptionEndsAt, h.clock.t);
    assert.equal((await h.call('/v1/admin/subscription', { email: 'bad', subscriptionEndsAt: 5 }, auth)).status, 400);
  });

  test(`[${kind}] the plan's phone count is signed into grants (sig2), and older Vaults still accept them`, async () => {
    const h = await boot(kind), auth = { Authorization: 'Bearer s3cret' }, end = h.clock.t + 30 * DAY;
    assert.equal((await claim(h, 'f@example.com')).status, 200);
    let g = (await claim(h, 'f@example.com')).body.grant; assert.equal(g.maxPhones, undefined, 'a trial has no phone count'); assert.equal(g.sig2, undefined);
    assert.equal((await h.call('/v1/admin/subscription', { email: 'f@example.com', subscriptionEndsAt: end, maxPhones: 0 }, auth)).status, 400);
    const set = await h.call('/v1/admin/subscription', { email: 'f@example.com', subscriptionEndsAt: end, maxPhones: 5 }, auth);
    assert.equal(set.status, 200); assert.equal(set.body.maxPhones, 5);
    g = (await claim(h, 'f@example.com')).body.grant;
    assert.equal(g.maxPhones, 5); assert.ok(h.valid(g), 'the version 1 signature still checks (older Vaults)'); assert.ok(h.validV2(g));
    assert.ok(!h.validV2({ ...g, maxPhones: 50 }), 'changing the count breaks sig2');
    // Once the subscription has ended, grants carry no phone count.
    await h.call('/v1/admin/subscription', { email: 'f@example.com', subscriptionEndsAt: h.clock.t, replace: true }, auth);
    assert.equal((await claim(h, 'f@example.com')).body.grant.maxPhones, undefined);
  });

  test(`[${kind}] rejects bad input, limits request bursts, and answers CORS only for allowed origins`, async () => {
    const h = await boot(kind, { rateLimit: 5 });
    assert.equal((await h.call('/v1/access/claim', { platform: 'android', email: 'nope' })).status, 400);
    assert.equal((await h.call('/v1/access/claim', { platform: 'windows', email: 'a@example.com' })).status, 400);
    assert.equal((await h.call('/nope')).status, 404);
    assert.equal((await h.call('/healthz')).status, 200);
    let last; for (let i = 0; i < 8; i++) last = await h.call('/v1/nonce'); assert.equal(last.status, 429);
    const ok = await h.call('/healthz', null, { Origin: 'https://localhost' }), bad = await h.call('/healthz', null, { Origin: 'https://evil.example' });
    assert.equal(ok.headers.get('access-control-allow-origin'), 'https://localhost'); assert.equal(bad.headers.get('access-control-allow-origin'), null);
    const pre = await h.handle(new Request('https://license.test/v1/nonce', { method: 'OPTIONS', headers: { Origin: 'https://localhost' } })); assert.equal(pre.status, 204);
  });

  test(`[${kind}] a different caller address has its own request allowance`, async () => {
    const h = await boot(kind, { rateLimit: 2 });
    for (let i = 0; i < 4; i++) await h.call('/v1/nonce');
    assert.equal((await h.call('/v1/nonce')).status, 429);
    assert.equal((await h.call('/v1/nonce', null, { 'cf-connecting-ip': '9.9.9.9' })).status, 200);
  });

  test(`[${kind}] oversized or broken bodies are refused`, async () => {
    const h = await boot(kind);
    const big = await h.handle(new Request('https://license.test/v1/access/claim', { method: 'POST', body: JSON.stringify({ email: 'a@b.co', pad: 'x'.repeat(20000) }), headers: { 'cf-connecting-ip': '1.1.1.1' } }));
    assert.equal(big.status, 413);
    const broken = await h.handle(new Request('https://license.test/v1/access/claim', { method: 'POST', body: '{nope', headers: { 'cf-connecting-ip': '1.1.1.1' } }));
    assert.equal(broken.status, 400);
  });

  test(`[${kind}] email verification: no account without a code, wrong codes are limited, a right code opens it once`, async () => {
    const sent = [];
    const h = await boot(kind, { requireEmailVerify: true, mailer: { sendCode: async (to, code) => { sent.push({ to, code }); } } });
    assert.equal((await claim(h, 'new@example.com')).body.error, 'email_unverified');
    assert.equal((await h.call('/v1/email/request', { email: 'new@example.com' })).body.sent, true);
    assert.match(sent[0].code, /^\d{6}$/);
    assert.equal((await h.call('/v1/email/request', { email: 'new@example.com' })).status, 429); // too soon
    const wrong = sent[0].code === '000000' ? '111111' : '000000';
    assert.equal((await h.call('/v1/email/verify', { email: 'new@example.com', code: wrong })).status, 400);
    assert.equal((await claim(h, 'new@example.com')).status, 403);
    assert.equal((await h.call('/v1/email/verify', { email: 'new@example.com', code: sent[0].code })).body.verified, true);
    const ok = await claim(h, 'new@example.com'); assert.equal(ok.status, 200); assert.ok(h.valid(ok.body.grant));
    assert.equal((await h.call('/v1/email/request', { email: 'new@example.com' })).body.verified, true); // already has an account: no new code
    assert.equal(sent.length, 1);
  });

  test(`[${kind}] email verification: five wrong tries burn the code; codes expire; payment-created accounts need no code`, async () => {
    const sent = [];
    const h = await boot(kind, { requireEmailVerify: true, mailer: { sendCode: async (to, code) => { sent.push(code); } } });
    await h.call('/v1/email/request', { email: 'a@example.com' });
    const bad = sent[0] === '123456' ? '654321' : '123456';
    for (let i = 0; i < 5; i++) await h.call('/v1/email/verify', { email: 'a@example.com', code: bad });
    assert.equal((await h.call('/v1/email/verify', { email: 'a@example.com', code: sent[0] })).status, 400); // burnt
    h.clock.t += 61000; await h.call('/v1/email/request', { email: 'a@example.com' });
    h.clock.t += 11 * 60000;
    assert.equal((await h.call('/v1/email/verify', { email: 'a@example.com', code: sent[1] })).status, 400); // expired
    await h.call('/v1/admin/subscription', { email: 'paid@example.com', subscriptionEndsAt: h.clock.t + 30 * DAY }, { Authorization: 'Bearer s3cret' });
    assert.equal((await claim(h, 'paid@example.com')).status, 200);
  });

  test(`[${kind}] email: a failed send does not use up the one-per-minute allowance; one caller cannot ask for many codes`, async () => {
    let fail = true; const sent = [];
    const h = await boot(kind, { requireEmailVerify: true, emailRateLimit: 3, mailer: { sendCode: async (to, code) => { if (fail) throw Object.assign(new Error('Could not send the email. Try again in a minute.'), { status: 502 }); sent.push(code); } } });
    assert.equal((await h.call('/v1/email/request', { email: 'a@example.com' })).status, 502);
    fail = false;
    assert.equal((await h.call('/v1/email/request', { email: 'a@example.com' })).body.sent, true);
    await h.call('/v1/email/request', { email: 'b@example.com' });
    assert.equal((await h.call('/v1/email/request', { email: 'c@example.com' })).status, 429); // 4th from one address in a minute
  });

  test(`[${kind}] email requests answer 501 when no mail service is set up`, async () => {
    const h = await boot(kind);
    assert.equal((await h.call('/v1/email/request', { email: 'a@example.com' })).status, 501);
  });
}
