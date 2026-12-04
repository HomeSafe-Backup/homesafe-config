import { b64, pemToDer, utf8 } from './util.mjs';

export const TRIAL_MS = 3 * 24 * 60 * 60 * 1000;

// The signed object and its key order must match the Vault's licenseBody exactly.
export const licenseBody = l => ({ v: 1, email: l.email, issuedAt: l.issuedAt, subscriptionEndsAt: l.subscriptionEndsAt, ...(Number.isFinite(l.trialStartedAt) ? { trialStartedAt: l.trialStartedAt } : {}) });

/** Imports the Ed25519 private key (PKCS#8 PEM, the format `npm run genkey` prints). */
export const importSigningKey = pem => crypto.subtle.importKey('pkcs8', pemToDer(pem), { name: 'Ed25519' }, false, ['sign']);

/** A grant the Vault verifies offline with the licensing public key. */
export async function mint(key, { email, issuedAt, subscriptionEndsAt = 0, trialStartedAt }) {
  const body = licenseBody({ email, issuedAt, subscriptionEndsAt, trialStartedAt });
  const sig = b64(await crypto.subtle.sign({ name: 'Ed25519' }, key, utf8(JSON.stringify(body))));
  return { ...body, sig };
}
