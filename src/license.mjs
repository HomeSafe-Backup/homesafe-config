import { b64, pemToDer, utf8 } from './util.mjs';

export const TRIAL_MS = 3 * 24 * 60 * 60 * 1000;

// The signed object and its key order must match the Vault's licenseBody exactly.
export const licenseBody = l => ({ v: 1, email: l.email, issuedAt: l.issuedAt, subscriptionEndsAt: l.subscriptionEndsAt, ...(Number.isFinite(l.trialStartedAt) ? { trialStartedAt: l.trialStartedAt } : {}) });

/** Imports the Ed25519 private key (PKCS#8 PEM, the format `npm run genkey` prints). */
export const importSigningKey = pem => crypto.subtle.importKey('pkcs8', pemToDer(pem), { name: 'Ed25519' }, false, ['sign']);

/**
 * Version 2 adds how many phones the plan covers. It has its own signature (sig2) next to the version 1 one, so Vaults that
 * only know version 1 still accept the grant, and a newer Vault trusts maxPhones only when sig2 covers it.
 */
export const licenseBodyV2 = l => ({ v: 2, email: l.email, issuedAt: l.issuedAt, subscriptionEndsAt: l.subscriptionEndsAt, ...(Number.isFinite(l.trialStartedAt) ? { trialStartedAt: l.trialStartedAt } : {}), maxPhones: l.maxPhones });
export const validMaxPhones = n => Number.isInteger(n) && n >= 1 && n <= 1000;

/** A grant the Vault verifies offline with the licensing public key. maxPhones (1 to 1000) is added when the plan's phone count is known. */
export async function mint(key, { email, issuedAt, subscriptionEndsAt = 0, trialStartedAt, maxPhones }) {
  const body = licenseBody({ email, issuedAt, subscriptionEndsAt, trialStartedAt }), sign = async v => b64(await crypto.subtle.sign({ name: 'Ed25519' }, key, utf8(JSON.stringify(v))));
  const sig = await sign(body);
  if (!validMaxPhones(maxPhones)) return { ...body, sig };
  return { ...body, sig, maxPhones, sig2: await sign(licenseBodyV2({ email, issuedAt, subscriptionEndsAt, trialStartedAt, maxPhones })) };
}
