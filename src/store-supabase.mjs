// Storage on Supabase (Postgres) through its REST "rpc" endpoint. Every multi-step change is one SQL function (supabase/schema.sql), so
// two phones or two Worker instances cannot both win a race. Needs the project URL and the secret (service-role) key; never use the public key.
import { fail } from './util.mjs';

const MISSING = Symbol('missing');

export function supabaseStore({ url, key, fetchImpl = fetch }) {
  const base = String(url).replace(/\/+$/, '');
  const headers = { apikey: key, 'Content-Type': 'application/json', ...(String(key).startsWith('eyJ') ? { Authorization: `Bearer ${key}` } : {}) };
  const rpc = async (fn, args, { missingOk = false } = {}) => {
    let r;
    try { r = await fetchImpl(`${base}/rest/v1/rpc/${fn}`, { method: 'POST', headers, body: JSON.stringify(args) }); } catch { throw fail(503, 'Storage unavailable. Try again.'); }
    if (missingOk && r.status === 404) return MISSING; // the function is not in the database yet (schema.sql not re-run)
    if (!r.ok) { console.error(`storage ${fn} failed: ${r.status} ${(await r.text()).slice(0, 300)}`); throw fail(503, 'Storage unavailable. Try again.'); }
    return r.json();
  };
  let oneCallUpdate = true; // false once the database says hs_admin_update is missing, until this Worker instance restarts
  return {
    /** Payment update: one call with hs_admin_update; two (the older functions) if the database has not got it yet. */
    async adminUpdate({ email, endsAt, replace, now, trialMs, maxPhones }) {
      if (oneCallUpdate) {
        const r = await rpc('hs_admin_update', { p_email: email, p_ends: endsAt, p_replace: replace === true, p_now: now, p_trial_ms: trialMs, p_max: maxPhones ?? null }, { missingOk: true });
        if (r !== MISSING) return r;
        oneCallUpdate = false; console.warn('hs_admin_update is missing: run supabase/schema.sql again. Using two calls meanwhile.');
      }
      const acc = await rpc('hs_admin_subscription', { p_email: email, p_ends: endsAt, p_replace: replace === true, p_now: now, p_trial_ms: trialMs });
      return maxPhones === undefined ? acc : ((await rpc('hs_set_max_phones', { p_email: email, p_max: maxPhones })) ?? acc);
    },
    // HomeSafe Vault checks (src/vault.mjs, schema.sql hs_vault_*).
    vaultLink: ({ email, vaultId, keyHash, confirmedAt, now }) => rpc('hs_vault_link', { p_email: email, p_vault: vaultId, p_key_hash: keyHash, p_confirmed: confirmedAt, p_now: now }),
    vaultKey: ({ email, vaultId }) => rpc('hs_vault_key', { p_email: email, p_vault: vaultId }),
    vaultStatus: ({ email, vaultId, keyHash, now, holdMs, windowMs }) => rpc('hs_vault_status', { p_email: email, p_vault: vaultId, p_key_hash: keyHash, p_now: now, p_hold_ms: holdMs, p_window_ms: windowMs }),
    vaultReserve: ({ email, vaultId, keyHash, reservationId, bytes, limit, now, holdMs }) => rpc('hs_vault_reserve', { p_email: email, p_vault: vaultId, p_key_hash: keyHash, p_id: reservationId, p_bytes: bytes, p_limit: limit, p_now: now, p_hold_ms: holdMs }),
    vaultSettle: ({ email, vaultId, keyHash, reservationId, savedBytes, now }) => rpc('hs_vault_settle', { p_email: email, p_vault: vaultId, p_key_hash: keyHash, p_id: reservationId, p_saved: savedBytes, p_now: now }),
    vaultPhone: ({ email, vaultId, keyHash, action, deviceHash, replaces, max, maxChanges, now, windowMs }) => rpc('hs_vault_phone', { p_email: email, p_vault: vaultId, p_key_hash: keyHash, p_action: action, p_device: deviceHash, p_replaces: replaces ?? null, p_max: max, p_max_changes: maxChanges, p_now: now, p_window_ms: windowMs }),
    rateHit: (key, minute) => rpc('hs_rate_hit', { p_key: key, p_minute: minute }),
    nonceIssue: (nonce, exp, now) => rpc('hs_nonce_issue', { p_nonce: nonce, p_exp: exp, p_now: now }),
    nonceConsume: (nonce, now) => rpc('hs_nonce_consume', { p_nonce: nonce, p_now: now }),
    emailKnown: email => rpc('hs_email_known', { p_email: email }),
    claimAccount: ({ email, device, used, now, trialMs }) => rpc('hs_claim_account', { p_email: email, p_device: device ?? null, p_used: used === true, p_now: now, p_trial_ms: trialMs }),
    adminSubscription: ({ email, endsAt, replace, now, trialMs }) => rpc('hs_admin_subscription', { p_email: email, p_ends: endsAt, p_replace: replace === true, p_now: now, p_trial_ms: trialMs }),
    setMaxPhones: ({ email, maxPhones }) => rpc('hs_set_max_phones', { p_email: email, p_max: maxPhones }),
    emailRequest: ({ email, hash, now }) => rpc('hs_email_request', { p_email: email, p_hash: hash, p_now: now }),
    emailForget: email => rpc('hs_email_forget', { p_email: email }),
    emailVerify: ({ email, hash, now }) => rpc('hs_email_verify', { p_email: email, p_hash: hash, p_now: now }),
  };
}
