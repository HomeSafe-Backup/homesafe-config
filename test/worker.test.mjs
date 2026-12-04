import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import worker, { resetForTests } from '../src/worker.mjs';
import { pgBackend } from './helpers.mjs';
import { licenseBody } from '../src/license.mjs';

test('the Worker entry answers 500 (not a crash) while settings are missing', async () => {
  resetForTests(); const r = await worker.fetch(new Request('https://l.test/healthz'), {});
  assert.equal(r.status, 500); assert.equal((await r.json()).error, 'Service is not set up.');
});

test('the Worker entry works end to end with only its settings (Supabase faked by real Postgres)', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519'), { db } = await pgBackend();
  resetForTests(); const real = globalThis.fetch;
  globalThis.fetch = async (url, init) => { const fn = new URL(url).pathname.split('/').pop(), a = JSON.parse(init.body), k = Object.keys(a); const r = await db.query(`select ${fn}(${k.map((x, i) => `${x} => $${i + 1}`).join(', ')}) as r`, k.map(x => a[x])); return new Response(JSON.stringify(r.rows[0].r), { status: 200 }); };
  try {
    const env = { SUPABASE_URL: 'https://x.supabase.co', SUPABASE_SECRET_KEY: 'sb_secret_x', ADMIN_SECRET: 'adm', ALLOW_UNATTESTED: '1', LICENSE_PRIVATE_KEY: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64') };
    const res = await worker.fetch(new Request('https://l.test/v1/access/claim', { method: 'POST', body: JSON.stringify({ platform: 'android', email: 'W@Example.com', attestation: {} }) }), env);
    const body = await res.json(); assert.equal(res.status, 200);
    assert.ok(verify(null, Buffer.from(JSON.stringify(licenseBody(body.grant))), publicKey, Buffer.from(body.grant.sig, 'base64')));
    assert.equal(body.grant.email, 'w@example.com');
  } finally { globalThis.fetch = real; }
});

test('ANDROID_CHECK=off skips only the Android device check; iPhone still needs its own', async () => {
  const { privateKey } = generateKeyPairSync('ed25519'), { db } = await pgBackend();
  resetForTests(); const real = globalThis.fetch;
  globalThis.fetch = async (url, init) => { const fn = new URL(url).pathname.split('/').pop(), a = JSON.parse(init.body), k = Object.keys(a); const r = await db.query(`select ${fn}(${k.map((x, i) => `${x} => $${i + 1}`).join(', ')}) as r`, k.map(x => a[x])); return new Response(JSON.stringify(r.rows[0].r), { status: 200 }); };
  try {
    const env = { SUPABASE_URL: 'https://x.supabase.co', SUPABASE_SECRET_KEY: 'sb_secret_x', ADMIN_SECRET: 'adm', ANDROID_CHECK: 'off', LICENSE_PRIVATE_KEY: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64') };
    const go = platform => worker.fetch(new Request('https://l.test/v1/access/claim', { method: 'POST', body: JSON.stringify({ platform, email: 'a@example.com', attestation: {} }) }), env);
    assert.equal((await go('android')).status, 200);
    assert.equal((await go('ios')).status, 400); // no Apple key configured, so iPhone claims are refused rather than trusted
  } finally { globalThis.fetch = real; }
});
