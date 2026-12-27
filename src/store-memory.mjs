// In-memory store with the same methods and rules as supabase/schema.sql. Used by tests; never in production (it forgets everything on restart).
import { CODE_GAP_MS, CODE_TTL_MS, MAX_TRIES } from './limits.mjs';

export function createMemoryStore() {
  const accounts = new Map(), devices = new Set(), verified = new Set(), pending = new Map(), nonces = new Map(), rate = new Map();
  return {
    async rateHit(key) { const n = (rate.get(key) ?? 0) + 1; rate.set(key, n); return n; },
    async nonceIssue(nonce, exp, now) { for (const [k, e] of nonces) if (e < now) nonces.delete(k); nonces.set(nonce, exp); return true; },
    async nonceConsume(nonce, now) { const exp = nonces.get(nonce); nonces.delete(nonce); return exp !== undefined && exp >= now; },
    async emailKnown(email) { return accounts.has(email) || verified.has(email); },
    async claimAccount({ email, device, used, now, trialMs }) {
      let a = accounts.get(email), created = false;
      if (!a) {
        if (device != null) { used = devices.has(device); devices.add(device); }
        a = { createdAt: now, subscriptionEndsAt: 0, trialStartedAt: used ? now - trialMs - 1000 : now }; accounts.set(email, a); created = true;
      }
      return { created, used, ...a };
    },
    async adminSubscription({ email, endsAt, replace, now, trialMs }) {
      const a = accounts.get(email) ?? { createdAt: now, subscriptionEndsAt: 0, trialStartedAt: now - trialMs - 1000 };
      a.subscriptionEndsAt = replace ? endsAt : Math.max(a.subscriptionEndsAt, endsAt); accounts.set(email, a);
      return { ...a };
    },
    async adminUpdate({ maxPhones, ...rest }) { const a = await this.adminSubscription(rest); return maxPhones === undefined ? a : (await this.setMaxPhones({ email: rest.email, maxPhones })) ?? a; },
    async setMaxPhones({ email, maxPhones }) { const a = accounts.get(email); if (!a) return null; a.maxPhones = maxPhones; return { ...a }; },
    async emailRequest({ email, hash, now }) {
      if (accounts.has(email) || verified.has(email)) return 'verified';
      const p = pending.get(email);
      if (p && now - p.sentAt < CODE_GAP_MS) return 'wait';
      pending.set(email, { hash, sentAt: now, tries: 0 }); return 'ok';
    },
    async emailForget(email) { pending.delete(email); return true; },
    async emailVerify({ email, hash, now }) {
      const p = pending.get(email);
      if (!p || now - p.sentAt > CODE_TTL_MS || p.tries >= MAX_TRIES) return false;
      p.tries++;
      if (p.hash !== hash) return false;
      verified.add(email); pending.delete(email); return true;
    },
  };
}
