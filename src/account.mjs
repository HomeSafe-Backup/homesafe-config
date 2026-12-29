// Checks a HomeSafe account sign-in (a Supabase access token) for the licensing service.
// The token is validated by Supabase itself (signature, expiry, revoked sessions); we then read the
// "aal" claim, which is "aal2" only when the person also entered their Authy code.
import { fromB64 } from './util.mjs';

const payload = token => { try { return JSON.parse(new TextDecoder().decode(fromB64(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')))); } catch { return null; } };

/** Returns async token => { email, aal2, confirmedAt } (confirmedAt: when the email was confirmed, ms) or null when the token is not a valid, current sign-in. */
export function supabaseAccountVerifier({ url, key, fetchFn = fetch, now = Date.now }) {
  return async token => {
    if (typeof token !== 'string' || token.length < 20 || token.length > 4096) return null;
    const claims = payload(token); if (!claims) return null;
    // An expired sign-in is refused here, without asking Supabase (it would refuse it too).
    if (typeof claims.exp === 'number' && claims.exp * 1000 <= now()) return null;
    let r; try { r = await fetchFn(`${url.replace(/\/+$/, '')}/auth/v1/user`, { headers: { apikey: key, Authorization: `Bearer ${token}` } }); } catch { return null; }
    if (!r.ok) return null;
    const user = await r.json().catch(() => null);
    if (!user || typeof user.email !== 'string' || !user.email_confirmed_at) return null;
    const confirmedAt = Date.parse(user.email_confirmed_at);
    return { email: user.email.trim().toLowerCase(), aal2: claims.aal === 'aal2', confirmedAt: Number.isFinite(confirmedAt) ? confirmedAt : null };
  };
}
