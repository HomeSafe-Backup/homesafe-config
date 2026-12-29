// In-memory store with the same methods and rules as supabase/schema.sql. Used by tests; never in production (it forgets everything on restart).
import { CODE_GAP_MS, CODE_TTL_MS, MAX_TRIES } from './limits.mjs';

export function createMemoryStore() {
  const accounts = new Map(), devices = new Set(), verified = new Set(), pending = new Map(), nonces = new Map(), rate = new Map();
  // HomeSafe Vault checks: the same rules as hs_vault_* in schema.sql.
  const trial = new Map(), links = new Map(), holds = new Map(), phones = new Map(), changes = [];
  const linked = (email, vaultId, keyHash) => links.get(`${email}|${vaultId}`)?.keyHash === keyHash;
  const held = (email, now, holdMs) => [...holds.values()].filter(r => r.email === email && r.settledAt == null && r.createdAt > now - holdMs).reduce((n, r) => n + r.bytes, 0);
  const tr = email => { if (!trial.has(email)) trial.set(email, { confirmedAt: null, bytesUsed: 0 }); return trial.get(email); };
  const active = (email, except = null) => [...phones.values()].filter(p => p.email === email && p.removedAt == null && p.deviceHash !== except).length;
  const recent = (email, now, windowMs) => changes.filter(c => c.email === email && c.at > now - windowMs).length;
  const vault = {
    async vaultLink({ email, vaultId, keyHash, confirmedAt, now }) { links.set(`${email}|${vaultId}`, { keyHash, createdAt: now }); const t = tr(email); t.confirmedAt = Math.max(t.confirmedAt ?? 0, confirmedAt ?? 0) || null; return true; },
    async vaultKey({ email, vaultId }) { return links.get(`${email}|${vaultId}`)?.keyHash ?? null; },
    async vaultStatus({ email, vaultId, keyHash, now, holdMs, windowMs }) {
      if (!linked(email, vaultId, keyHash)) return null;
      const t = trial.get(email), a = accounts.get(email);
      return { confirmedAt: t?.confirmedAt ?? null, bytesUsed: t?.bytesUsed ?? 0, bytesHeld: held(email, now, holdMs), subscriptionEndsAt: a?.subscriptionEndsAt ?? 0, maxPhones: a?.maxPhones ?? null, phones: active(email), changes: recent(email, now, windowMs) };
    },
    async vaultReserve({ email, vaultId, keyHash, reservationId, bytes, limit, now, holdMs }) {
      if (!linked(email, vaultId, keyHash)) return null;
      const used = tr(email).bytesUsed, h = held(email, now, holdMs), g = Math.min(Math.max(bytes, 0), Math.max(limit - used - h, 0));
      if (g > 0) holds.set(reservationId, { email, vaultId, bytes: g, createdAt: now, settledAt: null, savedBytes: null });
      return { reservationId: g > 0 ? reservationId : null, bytes: g, left: Math.max(limit - used - h - g, 0) };
    },
    async vaultSettle({ email, vaultId, keyHash, reservationId, savedBytes, now }) {
      if (!linked(email, vaultId, keyHash)) return null;
      const r = holds.get(reservationId); if (!r || r.email !== email || r.vaultId !== vaultId) return { settled: false };
      const saved = Math.min(Math.max(savedBytes ?? 0, 0), r.bytes), add = Math.max(saved - (r.savedBytes ?? 0), 0);
      r.settledAt ??= now; r.savedBytes = Math.max(r.savedBytes ?? 0, saved); tr(email).bytesUsed += add;
      return { settled: true, savedBytes: r.savedBytes };
    },
    async vaultPhone({ email, vaultId, keyHash, action, deviceHash, replaces, max, maxChanges, now, windowMs }) {
      if (!linked(email, vaultId, keyHash)) return null;
      const k = `${email}|${deviceHash}`, known = phones.get(k);
      if (action === 'remove') { if (known && known.removedAt == null) known.removedAt = now; }
      else if (known) Object.assign(known, { lastSeenAt: now, vaultId, removedAt: null });
      else {
        const n = active(email, replaces), c = recent(email, now, windowMs);
        if (n >= max) return { ok: false, reason: 'phones', phones: n, changes: c };
        if (c >= maxChanges) return { ok: false, reason: 'changes', phones: n, changes: c };
        if (replaces) { const old = phones.get(`${email}|${replaces}`); if (old && old.removedAt == null) old.removedAt = now; }
        phones.set(k, { email, deviceHash, vaultId, firstSeenAt: now, lastSeenAt: now, removedAt: null }); changes.push({ email, at: now });
      }
      return { ok: true, phones: active(email), changes: recent(email, now, windowMs) };
    },
  };
  return {
    ...vault,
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
