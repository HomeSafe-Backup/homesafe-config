import { readFileSync } from 'node:fs';
import { generateKeyPairSync, verify } from 'node:crypto';
import { PGlite } from '@electric-sql/pglite';
import { createHandler } from '../src/core.mjs';
import { createNonces, unattestedAttestor } from '../src/attest.mjs';
import { importSigningKey, licenseBody, licenseBodyV2 } from '../src/license.mjs';
import { createMemoryStore } from '../src/store-memory.mjs';
import { supabaseStore } from '../src/store-supabase.mjs';

export const DAY = 24 * 3600 * 1000;
export const schema = readFileSync(new URL('../supabase/schema.sql', import.meta.url), 'utf8');

/** A real Postgres (in-process) behind a fake of Supabase's REST "rpc" endpoint, so the SQL functions are what the tests exercise. */
export async function pgBackend() {
  const db = new PGlite();
  await db.exec('create role anon; create role authenticated; create role service_role;');
  await db.exec(schema);
  const calls = [];
  const fetchImpl = async (url, init) => {
    const fn = new URL(url).pathname.split('/').pop(), args = JSON.parse(init.body), keys = Object.keys(args);
    calls.push({ fn, headers: init.headers });
    let r; try { r = await db.query(`select ${fn}(${keys.map((k, i) => `${k} => $${i + 1}`).join(', ')}) as r`, keys.map(k => args[k])); }
    catch (e) { if (/does not exist/.test(e.message)) return new Response(JSON.stringify({ code: 'PGRST202', message: e.message }), { status: 404 }); throw e; }
    return new Response(JSON.stringify(r.rows[0].r), { status: 200 });
  };
  return { db, calls, store: supabaseStore({ url: 'https://x.supabase.co', key: 'sb_secret_test', fetchImpl }) };
}

export const kinds = { memory: async () => ({ store: createMemoryStore() }), postgres: pgBackend };

export async function boot(kind, extra = {}) {
  const backend = await kinds[kind](), { store } = backend;
  const { privateKey, publicKey } = generateKeyPairSync('ed25519'), pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const clock = { t: 1_800_000_000_000 }, nonces = createNonces(store, () => clock.t);
  const handle = createHandler({ store, nonces, attestors: { ios: unattestedAttestor(), android: unattestedAttestor() }, signKey: importSigningKey(pem), adminSecret: 's3cret', origins: ['https://localhost'], now: () => clock.t, ...extra });
  const call = async (p, body, headers = {}) => {
    const r = await handle(new Request('https://license.test' + p, { method: body ? 'POST' : 'GET', headers: { 'Content-Type': 'application/json', 'cf-connecting-ip': '1.2.3.4', ...headers }, body: body ? JSON.stringify(body) : undefined }));
    return { status: r.status, body: await r.json(), headers: r.headers };
  };
  const valid = g => verify(null, Buffer.from(JSON.stringify(licenseBody(g))), publicKey, Buffer.from(g.sig, 'base64'));
  const validV2 = g => Boolean(g.sig2) && verify(null, Buffer.from(JSON.stringify(licenseBodyV2(g))), publicKey, Buffer.from(g.sig2, 'base64'));
  return { call, clock, valid, validV2, handle, nonces, ...backend, privateKeyPem: pem };
}
export const claim = (h, email, trialId, platform = 'android') => h.call('/v1/access/claim', { platform, email, attestation: { trialId } });
