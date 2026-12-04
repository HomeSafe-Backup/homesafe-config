import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pgBackend, schema } from './helpers.mjs';
import { supabaseStore } from '../src/store-supabase.mjs';

test('the schema can be run twice without error', async () => {
  const { db } = await pgBackend(); await db.exec(schema);
});

test('public roles cannot read tables or call the functions; the service role can', async () => {
  const { db } = await pgBackend();
  for (const role of ['anon', 'authenticated']) {
    await db.exec(`set role ${role}`);
    await assert.rejects(db.query('select * from hs_accounts'), /permission denied/);
    await assert.rejects(db.query("select hs_claim_account('a@b.co', null, false, 1, 2)"), /permission denied/);
    await assert.rejects(db.query("select hs_admin_subscription('a@b.co', 5, true, 1, 2)"), /permission denied/);
    await db.exec('reset role');
  }
  // Supabase gives service_role full table rights and bypasses row security by default; mirror that here.
  await db.exec('alter role service_role bypassrls; grant all on all tables in schema public to service_role');
  await db.exec('set role service_role');
  assert.equal((await db.query("select hs_email_known('a@b.co') as r")).rows[0].r, false);
  assert.equal((await db.query("select (hs_claim_account('a@b.co', 'dev1', false, 1000, 5) ->> 'created') as r")).rows[0].r, 'true');
  await db.exec('reset role');
});

test('Supabase store sends the secret key as apikey (and as a bearer token only for legacy JWT keys)', async () => {
  const seen = []; const f = async (u, i) => { seen.push({ u, h: i.headers }); return new Response('true', { status: 200 }); };
  await supabaseStore({ url: 'https://x.supabase.co/', key: 'sb_secret_abc', fetchImpl: f }).emailKnown('a@b.co');
  await supabaseStore({ url: 'https://x.supabase.co', key: 'eyJhbGciOi.legacy', fetchImpl: f }).emailKnown('a@b.co');
  assert.equal(seen[0].u, 'https://x.supabase.co/rest/v1/rpc/hs_email_known'); assert.equal(seen[0].h.apikey, 'sb_secret_abc'); assert.equal(seen[0].h.Authorization, undefined);
  assert.equal(seen[1].h.Authorization, 'Bearer eyJhbGciOi.legacy');
});

test('a Supabase outage gives a calm 503-style error, not a crash', async () => {
  const down = supabaseStore({ url: 'https://x.supabase.co', key: 'k', fetchImpl: async () => { throw new Error('network'); } });
  await assert.rejects(down.emailKnown('a@b.co'), e => e.status === 503 && /try again/i.test(e.message));
  const bad = supabaseStore({ url: 'https://x.supabase.co', key: 'k', fetchImpl: async () => new Response('nope', { status: 401 }) });
  await assert.rejects(bad.emailKnown('a@b.co'), e => e.status === 503);
});
