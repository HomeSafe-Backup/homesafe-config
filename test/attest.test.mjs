import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { androidAttestor, appleAttestor, createNonces } from '../src/attest.mjs';
import { createMemoryStore } from '../src/store-memory.mjs';
import { boot, claim, DAY } from './helpers.mjs';

test('Apple DeviceCheck: reads and sets the per-device bit', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' }), pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const calls = []; let bit0 = false;
  const fetchImpl = async (url, init) => { calls.push({ url, auth: init.headers.Authorization, body: JSON.parse(init.body) }); if (url.endsWith('query_two_bits')) return { status: 200, text: async () => bit0 ? JSON.stringify({ bit0: true, bit1: false }) : 'Bit State Not Found' }; bit0 = true; return { status: 200, text: async () => '' }; };
  const a = appleAttestor({ teamId: 'TEAM123456', keyId: 'KEY1234567', privateKeyPem: pem, fetchImpl });
  const first = await a.verify({ token: 'tok' }); assert.equal(first.used, false); await first.mark();
  assert.equal((await a.verify({ token: 'tok2' })).used, true);
  assert.match(calls[0].auth, /^Bearer [\w-]+\.[\w-]+\.[\w-]+$/); assert.equal(calls[0].body.device_token, 'tok');
  // The ES256 signature must verify with the matching public key (raw r||s form, as Apple expects).
  const [h, c, s] = calls[0].auth.slice(7).split('.');
  assert.equal(JSON.parse(Buffer.from(h, 'base64url')).alg, 'ES256'); assert.equal(JSON.parse(Buffer.from(h, 'base64url')).kid, 'KEY1234567');
  const { verify } = await import('node:crypto');
  assert.ok(verify('sha256', Buffer.from(`${h}.${c}`), { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url')));
  await assert.rejects(a.verify({}), /Missing device token/);
});

test('Apple end to end: the bit is set only when a new account is created with a fresh phone', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' }), pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  let bit0 = false, updates = 0;
  const fetchImpl = async url => url.endsWith('query_two_bits') ? { status: 200, text: async () => bit0 ? JSON.stringify({ bit0: true }) : 'Bit State Not Found' } : (updates++, bit0 = true, { status: 200, text: async () => '' });
  const h = await boot('postgres', {}); // reuse the handler wiring, swap the iOS attestor
  const { createHandler } = await import('../src/core.mjs'); const { importSigningKey } = await import('../src/license.mjs');
  const handle = createHandler({ store: h.store, nonces: h.nonces, attestors: { ios: appleAttestor({ teamId: 'T', keyId: 'K', privateKeyPem: pem, fetchImpl }) }, signKey: importSigningKey(h.privateKeyPem), adminSecret: 'x', now: () => h.clock.t });
  const go = email => handle(new Request('https://l.test/v1/access/claim', { method: 'POST', body: JSON.stringify({ platform: 'ios', email, attestation: { token: 't' } }) })).then(async r => ({ status: r.status, body: await r.json() }));
  const a = await go('one@example.com'); assert.equal(a.status, 200); assert.equal(a.body.grant.trialStartedAt, h.clock.t); assert.equal(updates, 1);
  const again = await go('one@example.com'); assert.equal(again.status, 200); assert.equal(updates, 1);                 // existing account: nothing more to mark
  h.clock.t += DAY; const b = await go('two@example.com'); assert.ok(h.clock.t - b.body.grant.trialStartedAt > 3 * DAY); // Apple already has the bit: expired trial
});

test('Android Play Integrity: needs a fresh nonce, a recognised app and a genuine device', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 }), pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const store = createMemoryStore(), nonces = createNonces(store); let verdict, assertion;
  const fetchImpl = async (url, init) => { if (url.includes('oauth2')) { assertion = new URLSearchParams(init.body).get('assertion'); return { status: 200, json: async () => ({ access_token: 't', expires_in: 3600 }) }; } return { status: 200, json: async () => ({ tokenPayloadExternal: verdict() }) }; };
  const a = androidAttestor({ packageName: 'app.homesafe.vault', serviceAccount: { client_email: 'x@y.iam', private_key: pem }, nonces, fetchImpl });
  const good = nonce => ({ requestDetails: { requestPackageName: 'app.homesafe.vault', nonce, timestampMillis: String(Date.now()) }, appIntegrity: { appRecognitionVerdict: 'PLAY_RECOGNIZED' }, deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_DEVICE_INTEGRITY'] } });
  let n = await nonces.issue(); verdict = () => good(n);
  const ok = await a.verify({ token: 't', nonce: n }); assert.match(ok.device, /^[A-Za-z0-9_-]{22}$/); assert.equal(ok.issued.trialId, ok.device);
  const [h, c, s] = assertion.split('.'); const { verify } = await import('node:crypto');
  assert.equal(JSON.parse(Buffer.from(h, 'base64url')).alg, 'RS256'); assert.ok(verify('RSA-SHA256', Buffer.from(`${h}.${c}`), publicKey, Buffer.from(s, 'base64url')));
  n = await nonces.issue();
  assert.equal((await a.verify({ token: 't', nonce: n, trialId: ok.device })).device, ok.device);   // the phone's stored id is kept
  await assert.rejects(a.verify({ token: 't', nonce: n }), /expired/);                               // nonce already used
  n = await nonces.issue(); verdict = () => ({ ...good(n), appIntegrity: { appRecognitionVerdict: 'UNRECOGNIZED_VERSION' } });
  await assert.rejects(a.verify({ token: 't', nonce: n }), /could not be verified/);                // sideloaded or modified app
  n = await nonces.issue(); verdict = () => ({ ...good(n), deviceIntegrity: { deviceRecognitionVerdict: [] } });
  await assert.rejects(a.verify({ token: 't', nonce: n }), /could not be verified/);
});

test('nonces: single use, expire after five minutes, and are shared through the store', async () => {
  let t = 1000; const store = createMemoryStore(), a = createNonces(store, () => t), b = createNonces(store, () => t); // b = another Worker instance
  const n = await a.issue(); assert.equal(await b.consume(n), true); assert.equal(await a.consume(n), false);
  const m = await a.issue(); t += 5 * 60000 + 1; assert.equal(await b.consume(m), false);
  assert.equal(await a.consume('never-issued'), false);
});
