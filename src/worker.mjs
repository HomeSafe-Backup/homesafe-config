// Cloudflare Worker entry. Settings come from the Worker's variables and secrets (see README.md).
import { createHandler } from './core.mjs';
import { supabaseAccountVerifier } from './account.mjs';
import { createNonces, androidAttestor, appleAttestor, unattestedAttestor, unstoredNonces } from './attest.mjs';
import { importSigningKey } from './license.mjs';
import { resendMailer } from './mail.mjs';
import { supabaseStore } from './store-supabase.mjs';
import { fromB64 } from './util.mjs';

const text = b64 => new TextDecoder().decode(fromB64(b64));

export function build(env) {
  const need = n => { if (!env[n]) throw new Error(`Missing setting ${n}`); return env[n]; };
  const url = need('SUPABASE_URL'); if (!/^https:\/\/|^http:\/\/(localhost|127\.0\.0\.1)[:/]/.test(url)) throw new Error('SUPABASE_URL must start with https://');
  const store = supabaseStore({ url, key: need('SUPABASE_SECRET_KEY') }), storedNonces = createNonces(store), attestors = {};
  let playIntegrity = false;
  if (env.ALLOW_UNATTESTED === '1') { console.warn('ALLOW_UNATTESTED=1: device checks are OFF. Development only.'); attestors.ios = attestors.android = unattestedAttestor(); }
  else {
    if (env.APPLE_TEAM_ID) attestors.ios = appleAttestor({ teamId: env.APPLE_TEAM_ID, keyId: need('APPLE_KEY_ID'), privateKeyPem: text(need('APPLE_PRIVATE_KEY')), production: env.APPLE_ENV !== 'development' });
    if (env.ANDROID_CHECK === 'off') { console.warn('ANDROID_CHECK=off: Android devices are not verified (no Play Integrity).'); attestors.android = unattestedAttestor(); }
    else if (env.ANDROID_PACKAGE) { attestors.android = androidAttestor({ packageName: env.ANDROID_PACKAGE, serviceAccount: JSON.parse(text(need('GOOGLE_SERVICE_ACCOUNT_JSON'))), nonces: storedNonces }); playIntegrity = true; }
  }
  // Only Play Integrity checks nonces; otherwise they are handed out without a database write.
  const nonces = playIntegrity ? storedNonces : unstoredNonces();
  const requireEmailVerify = env.REQUIRE_EMAIL_VERIFY === '1';
  const mailer = env.RESEND_API_KEY ? resendMailer({ apiKey: env.RESEND_API_KEY, from: need('MAIL_FROM') }) : null;
  if (requireEmailVerify && !mailer) throw new Error('REQUIRE_EMAIL_VERIFY=1 needs RESEND_API_KEY and MAIL_FROM');
  const requireAccountAuth = env.REQUIRE_ACCOUNT_AUTH === '1';
  return createHandler({
    store, attestors, nonces, mailer, requireEmailVerify, requireAccountAuth, verifyAccount: supabaseAccountVerifier({ url, key: env.SUPABASE_SECRET_KEY }), adminSecret: need('ADMIN_SECRET'),
    signKey: importSigningKey(text(need('LICENSE_PRIVATE_KEY'))),
    origins: (env.ALLOWED_ORIGINS || 'https://localhost,capacitor://localhost,http://localhost').split(',').map(s => s.trim()),
    rateLimit: Number(env.RATE_LIMIT) || 60,
    // Cloudflare rate-limit bindings from wrangler.toml ([[ratelimits]]). Missing (tests, older deploys) = counts kept in Supabase.
    limiters: env.RATE_GENERAL || env.RATE_EMAIL ? { general: env.RATE_GENERAL, email: env.RATE_EMAIL } : null,
  });
}

let handler;
export const resetForTests = () => { handler = undefined; };
export default {
  async fetch(request, env) {
    try { handler ??= build(env); } catch (e) {
      console.error('licensing Worker is not set up:', e.message);
      return new Response(JSON.stringify({ error: 'Service is not set up.' }), { status: 500, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
    }
    return handler(request);
  },
  // Cron Trigger (wrangler.toml [triggers]): one tiny read so the Supabase free project never counts as inactive and pauses.
  // Replaces the website repo's "Supabase keep-alive" GitHub workflow, which needs Actions minutes.
  async scheduled(event, env, ctx) { ctx.waitUntil(keepAlive(env)); },
};

export async function keepAlive(env, fetchImpl = fetch) {
  if (!env.SUPABASE_URL || !env.SUPABASE_SECRET_KEY) { console.error('keep-alive: SUPABASE_URL or SUPABASE_SECRET_KEY missing'); return false; }
  const known = await supabaseStore({ url: env.SUPABASE_URL, key: env.SUPABASE_SECRET_KEY, fetchImpl }).emailKnown('keep-alive@homesafe.invalid');
  console.log('keep-alive: Supabase answered', known);
  return true;
}
