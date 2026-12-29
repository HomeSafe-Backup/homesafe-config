// HomeSafe Vault checks: per-email Free Trial MB, reservations, receipts, phones and phone changes (src/vault.mjs).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { boot, kinds } from './helpers.mjs';
import { receiptMac, TRIAL_BYTES, HOLD_MS } from '../src/vault.mjs';
import { sha256hex } from '../src/util.mjs';

const MB = 1024 * 1024, DAY = 24 * 60 * 60 * 1000;
const people = { 'tok-alice-xxxxxxxxxxxxxxxxxx': { email: 'alice@example.com', aal2: true, confirmedAt: 1_799_000_000_000 }, 'tok-aal1-xxxxxxxxxxxxxxxxxxx': { email: 'bob@example.com', aal2: false, confirmedAt: 1 } };
const hexOf = c => c.repeat(64);

async function setup(kind) {
  const h = await boot(kind, { verifyAccount: async t => people[t] ?? null });
  const pub = createPublicKey(h.privateKeyPem);
  const open = r => { assert.equal(r.status, 200, JSON.stringify(r.body)); assert.ok(verify(null, Buffer.from(r.body.body), pub, Buffer.from(r.body.sig, 'base64')), 'signed'); return JSON.parse(r.body.body); };
  const link = async (vaultId = 'vault-aaaa-1') => (await h.call('/v1/vault/link', { accessToken: 'tok-alice-xxxxxxxxxxxxxxxxxx', vaultId })).body;
  const as = key => ({ 'x-vault-key': key });
  return { h, open, link, as };
}

for (const kind of Object.keys(kinds)) {
  test(`${kind}: link needs a current sign-in with the second factor`, async () => {
    const { h } = await setup(kind);
    assert.equal((await h.call('/v1/vault/link', { accessToken: 'nope', vaultId: 'vault-aaaa-1' })).status, 401);
    assert.equal((await h.call('/v1/vault/link', { accessToken: 'tok-aal1-xxxxxxxxxxxxxxxxxxx', vaultId: 'vault-aaaa-1' })).status, 403);
    const r = await h.call('/v1/vault/link', { accessToken: 'tok-alice-xxxxxxxxxxxxxxxxxx', vaultId: 'vault-aaaa-1' });
    assert.equal(r.status, 200); assert.equal(r.body.email, 'alice@example.com'); assert.ok(r.body.key.length >= 32);
  });

  test(`${kind}: check is signed, echoes the nonce and needs the Vault's key`, async () => {
    const { h, open, link, as } = await setup(kind), { key } = await link();
    assert.equal((await h.call('/v1/vault/check', { email: 'alice@example.com', vaultId: 'vault-aaaa-1', nonce: 'n1234567' }, as('x'.repeat(43)))).status, 401);
    const s = open(await h.call('/v1/vault/check', { email: 'alice@example.com', vaultId: 'vault-aaaa-1', nonce: 'n1234567' }, as(key)));
    assert.equal(s.nonce, 'n1234567'); assert.equal(s.trial.startedAt, 1_799_000_000_000); assert.equal(s.trial.bytesLeft, TRIAL_BYTES);
    assert.equal(s.maxPhones, 1); assert.equal(s.subscriptionEndsAt, 0);
  });

  test(`${kind}: trial MB are per email, shared by all of its Vaults, and a stopped backup keeps the rest`, async () => {
    const { h, open, link, as } = await setup(kind), a = await link('vault-aaaa-1'), b = await link('vault-bbbb-2');
    const body = (vaultId, extra) => ({ email: 'alice@example.com', vaultId, nonce: 'n1234567', ...extra });
    const r1 = open(await h.call('/v1/vault/reserve', body('vault-aaaa-1', { bytes: 400 * MB }), as(a.key)));
    assert.equal(r1.bytes, 400 * MB);
    // The other Vault sees only what is left while the first backup is running.
    const r2 = open(await h.call('/v1/vault/reserve', body('vault-bbbb-2', { bytes: 400 * MB }), as(b.key)));
    assert.equal(r2.bytes, 100 * MB);
    // The first backup stopped after 200 MB: 200 MB more become free again.
    assert.equal((await h.call('/v1/vault/settle', body('vault-aaaa-1', { reservationId: r1.reservationId, savedBytes: 200 * MB }), as(a.key))).body.settled, true);
    const s = open(await h.call('/v1/vault/check', body('vault-bbbb-2'), as(b.key)));
    assert.equal(s.trial.bytesUsed, 200 * MB); assert.equal(s.trial.bytesHeld, 100 * MB); assert.equal(s.trial.bytesLeft, 200 * MB);
    // Never more than was set aside, and settling twice with the same figure adds nothing.
    await h.call('/v1/vault/settle', body('vault-bbbb-2', { reservationId: r2.reservationId, savedBytes: 999 * MB }), as(b.key));
    await h.call('/v1/vault/settle', body('vault-bbbb-2', { reservationId: r2.reservationId, savedBytes: 999 * MB }), as(b.key));
    assert.equal(open(await h.call('/v1/vault/check', body('vault-aaaa-1'), as(a.key))).trial.bytesUsed, 300 * MB);
  });

  test(`${kind}: MB set aside by a backup that never reports are given back after 24 hours`, async () => {
    const { h, open, link, as } = await setup(kind), a = await link();
    const body = extra => ({ email: 'alice@example.com', vaultId: 'vault-aaaa-1', nonce: 'n1234567', ...extra });
    const r = open(await h.call('/v1/vault/reserve', body({ bytes: 500 * MB }), as(a.key)));
    assert.equal(open(await h.call('/v1/vault/reserve', body({ bytes: 1 }), as(a.key))).bytes, 0);
    h.clock.t += HOLD_MS + 1;
    assert.equal(open(await h.call('/v1/vault/check', body(), as(a.key))).trial.bytesLeft, TRIAL_BYTES);
    // If it does report later, what it saved still counts.
    await h.call('/v1/vault/settle', body({ reservationId: r.reservationId, savedBytes: 50 * MB }), as(a.key));
    assert.equal(open(await h.call('/v1/vault/check', body(), as(a.key))).trial.bytesUsed, 50 * MB);
  });

  test(`${kind}: the phone's receipt settles a backup; the larger of two figures counts; a forged receipt is refused`, async () => {
    const { h, open, link, as } = await setup(kind), a = await link();
    const base = { email: 'alice@example.com', vaultId: 'vault-aaaa-1' };
    const r = open(await h.call('/v1/vault/reserve', { ...base, nonce: 'n1234567', bytes: 300 * MB }, as(a.key)));
    const receipt = { ...base, reservationId: r.reservationId, savedBytes: 120 * MB };
    assert.equal((await h.call('/v1/vault/receipt', { ...receipt, mac: hexOf('0') })).status, 401);
    const mac = await receiptMac(await sha256hex(a.key), receipt);
    assert.equal((await h.call('/v1/vault/receipt', { ...receipt, mac })).body.settled, true);
    await h.call('/v1/vault/settle', { ...base, reservationId: r.reservationId, savedBytes: 100 * MB }, as(a.key));
    assert.equal(open(await h.call('/v1/vault/check', { ...base, nonce: 'n1234567' }, as(a.key))).trial.bytesUsed, 120 * MB);
  });

  test(`${kind}: re-linking (a new sign-in) keeps the MB used; the latest confirmation starts the 3 days`, async () => {
    const { h, open, link, as } = await setup(kind), a = await link();
    const base = { email: 'alice@example.com', vaultId: 'vault-aaaa-1', nonce: 'n1234567' };
    const r = open(await h.call('/v1/vault/reserve', { ...base, bytes: 500 * MB }, as(a.key)));
    await h.call('/v1/vault/settle', { ...base, reservationId: r.reservationId, savedBytes: 500 * MB }, as(a.key));
    people['tok-alice-xxxxxxxxxxxxxxxxxx'].confirmedAt = 1_800_000_000_000;
    const again = await link();
    assert.equal((await h.call('/v1/vault/check', base, as(a.key))).status, 401); // the old key no longer works
    const s = open(await h.call('/v1/vault/check', base, as(again.key)));
    assert.equal(s.trial.startedAt, 1_800_000_000_000); assert.equal(s.trial.bytesLeft, 0);
    people['tok-alice-xxxxxxxxxxxxxxxxxx'].confirmedAt = 1_799_000_000_000;
  });

  test(`${kind}: phones per email: trial 1, a reinstall is free, phone changes counted across Vaults`, async () => {
    const { h, open, link, as } = await setup(kind), a = await link('vault-aaaa-1'), b = await link('vault-bbbb-2');
    const ph = (vaultId, key, extra) => h.call('/v1/vault/phone', { email: 'alice@example.com', vaultId, nonce: 'n1234567', action: 'add', ...extra }, as(key));
    assert.equal(open(await ph('vault-aaaa-1', a.key, { deviceHash: hexOf('a') })).ok, true);
    assert.equal(open(await ph('vault-aaaa-1', a.key, { deviceHash: hexOf('a') })).ok, true); // same phone again: free
    const second = open(await ph('vault-bbbb-2', b.key, { deviceHash: hexOf('b') }));
    assert.equal(second.ok, false); assert.equal(second.reason, 'phones');
    // Paid for 2 phones: the second fits, on the other Vault.
    await h.call('/v1/admin/subscription', { email: 'alice@example.com', subscriptionEndsAt: h.clock.t + 30 * DAY, maxPhones: 2 }, { authorization: 'Bearer s3cret' });
    assert.equal(open(await ph('vault-bbbb-2', b.key, { deviceHash: hexOf('b') })).ok, true);
    // 2 phones x 3 changes = 6 per 12 months: 2 used, 4 replacements left.
    for (const c of ['c', 'd', 'e', 'f']) assert.equal(open(await ph('vault-aaaa-1', a.key, { deviceHash: hexOf(c), replaces: null })).reason ?? 'ok', 'phones');
    let prev = hexOf('b');
    for (const c of ['c', 'd', 'e', 'f']) { assert.equal(open(await ph('vault-bbbb-2', b.key, { deviceHash: hexOf(c), replaces: prev })).ok, true); prev = hexOf(c); }
    const over = open(await ph('vault-bbbb-2', b.key, { deviceHash: hexOf('9'), replaces: prev }));
    assert.equal(over.ok, false); assert.equal(over.reason, 'changes');
    h.clock.t += 366 * DAY;
    const later = open(await ph('vault-bbbb-2', b.key, { deviceHash: hexOf('9'), replaces: prev }));
    assert.equal(later.maxPhones, 1); // the paid plan has ended by now
  });
}
