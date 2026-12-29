# HomeSafe licensing service (Cloudflare Worker + Supabase)

Signs **access grants** that the Vault verifies offline, remembers which phones have had a trial, and takes subscription updates from your website. The apps never handle payments.

It runs as a **Cloudflare Worker** (free plan is enough to start) and keeps its data in **Supabase** (tables prefixed `hs_`). The endpoints and the data they return are unchanged from the earlier Node version, so the phone app, the Vault and the website need no code change.

## How it fits
1. **Phone** gets a nonce (`GET /v1/nonce`, Android), proves it is genuine (DeviceCheck on iPhone, Play Integrity on Android), and calls `POST /v1/access/claim {platform,email,attestation}`.
2. **Service** returns a signed grant `{email, issuedAt, subscriptionEndsAt, trialStartedAt, sig}`. A phone that already had a trial gets a trial start that has already run out, even for a new email.
3. **Phone** gives the grant to the **Vault**, which checks the signature with the public key bundled in the desktop app and enforces the dates.
4. **Website** calls `POST /v1/admin/subscription` (Bearer `ADMIN_SECRET`) after a payment: `{"email":"a@b.com","subscriptionEndsAt":1798000000000,"maxPhones":2}` (milliseconds; `maxPhones` = phones the plan covers, 1 to 1000, optional). It never shortens an existing end date unless `"replace": true`.
5. **Phone limit**: while the subscription runs, grants also carry `maxPhones` with a second signature `sig2` over `{v:2, …, maxPhones}`. The `sig` over the version 1 body is unchanged, so Vaults that predate this still accept the grant; newer Vaults trust `maxPhones` only when `sig2` checks and limit new phones to it.

Other endpoints: `GET /healthz`, `POST /v1/email/request`, `POST /v1/email/verify`.

## Deploying
Pushing a change to `src/`, `wrangler.toml` or the packages on `main` runs **Deploy licensing Worker** (`.github/workflows/deploy.yml`, GitHub's own runners, free for this public repo): tests, then `wrangler deploy`. It can also be started by hand (Actions → Deploy licensing Worker → Run workflow). It needs two repository secrets: `CLOUDFLARE_API_TOKEN` (a Cloudflare API token from the **Edit Cloudflare Workers** template) and `CLOUDFLARE_ACCOUNT_ID`. The Worker's own secrets stay in Cloudflare. Note: the `[vars]` in `wrangler.toml` are applied on every deploy, so change those values here, not in the dashboard.

## Updating the database
`supabase/schema.sql` is safe to run again. After pulling a change to it (for example `max_phones` and `hs_set_max_phones`, Dec 2026), run the whole file once in the Supabase SQL editor **before** deploying the Worker.

## Files
| Path | What it is |
|---|---|
| `src/worker.mjs` | Worker entry: reads settings, builds the service |
| `src/core.mjs` | The API (Request in, Response out) |
| `src/store-supabase.mjs`, `supabase/schema.sql` | Storage. Every multi-step change is one SQL function, so two requests at once cannot both win a trial |
| `src/attest.mjs`, `src/license.mjs`, `src/mail.mjs` | Apple/Google checks, grant signing (Ed25519), Resend email |
| `src/store-memory.mjs` | Test-only store with the same rules |
| `scripts/genkey.mjs` | Makes the signing key pair (`npm run genkey`) |
| `wrangler.toml` | Worker name and non-secret settings |

## Settings
Secrets are set with `npx wrangler secret put NAME` (never committed). The two non-secret ones live in `wrangler.toml`.

| Name | Meaning |
|---|---|
| `SUPABASE_URL` | Project URL, e.g. `https://abcd.supabase.co` |
| `SUPABASE_SECRET_KEY` | Supabase **secret** key (`sb_secret_...`) or legacy `service_role` key. Never the public/anon key |
| `LICENSE_PRIVATE_KEY` | base64 private key from `npm run genkey` |
| `ADMIN_SECRET` | long random string shared only with the website's server code |
| `ALLOWED_ORIGINS` (toml) | comma list; default covers the Capacitor webviews |
| `REQUIRE_EMAIL_VERIFY` (toml) | `"1"` = a new account needs the emailed 6-digit code (needs `RESEND_API_KEY` and `MAIL_FROM`). Accounts created by the website after a payment need no code |
| `RESEND_API_KEY`, `MAIL_FROM` | Resend key and a sender on a domain verified in Resend |
| `APPLE_TEAM_ID`, `APPLE_KEY_ID`, `APPLE_PRIVATE_KEY` (base64 of the .p8), `APPLE_ENV` | Apple DeviceCheck |
| `ANDROID_PACKAGE`, `GOOGLE_SERVICE_ACCOUNT_JSON` (base64) | Play Integrity |
| `RATE_LIMIT` | requests per caller per minute (default 60) **only when the `[[ratelimits]]` bindings are missing**. Normally the limits are the `RATE_GENERAL` (60/min) and `RATE_EMAIL` (5 email codes/min) bindings in `wrangler.toml`, counted by Cloudflare in memory |
| `ANDROID_CHECK=off` | skips the Android device check only (no Play Integrity, no Google service account needed). Weaker trial protection, see below. iPhone is unaffected |
| `ALLOW_UNATTESTED=1` | development only: device checks off for both platforms |

## Develop and test
```
npm install
npm test                 # runs against an in-memory store and a real in-process Postgres
```
`npm run dev` starts the Worker locally (`wrangler dev`) with settings from a `.dev.vars` file (never commit it).

## Calls per request (Dec 2026)
| Endpoint | Database (Supabase) calls | Other calls |
|---|---|---|
| `GET /v1/nonce` | none while `ANDROID_CHECK = "off"` (the nonce is not stored, since nothing checks it); 1 with Play Integrity | none |
| `POST /v1/access/claim` | 1 (`hs_claim_account`); +1 only with `REQUIRE_EMAIL_VERIFY = "1"` | Supabase Auth once with `REQUIRE_ACCOUNT_AUTH = "1"` (an expired sign-in is refused without it); Apple 1–2 on iPhone; Google 1 with Play Integrity |
| `POST /v1/email/request`, `/verify` | 1 (+1 if sending fails) | Resend 1 |
| `POST /v1/admin/subscription` | 1, or 2 when `maxPhones` is sent | none |
Rate checks use Cloudflare's rate-limit bindings, so they cost no database call. If the bindings are removed, each request adds one `hs_rate_hit` call.
The phone caches the CORS preflight answer for 2 hours.

## HomeSafe Vault checks per email (Dec 2026)
The Free Trial (3 days from the email confirmation, 500 MB, photos only, 1 phone), the number of phones and phone changes
are kept here **per email**, the same for every Vault (`src/vault.mjs`, tables `hs_trial`, `hs_vault_links`,
`hs_reservations`, `hs_phones`, `hs_phone_changes` in `supabase/schema.sql`). **Run `supabase/schema.sql` again in the
Supabase SQL Editor before deploying this** (it only adds tables and functions).
| Endpoint | Who | What |
|---|---|---|
| `POST /v1/vault/link` `{accessToken, vaultId}` | Vault (the person's sign-in, Authy step done) | links the Vault to the email; returns a key for it (only its hash is stored); records the latest email confirmation (the 3 days start there) |
| `POST /v1/vault/check` `{email, vaultId, nonce}` + `x-vault-key` | Vault, before every backup and new phone | signed status: trial start/end, MB used, set aside and left, paid end (from `hs_accounts`), phone limit, phones, changes |
| `POST /v1/vault/reserve` `{email, vaultId, bytes, nonce}` | Vault, Free Trial backup start | signed `{reservationId, bytes}`: MB set aside (never more than is left) |
| `POST /v1/vault/settle` `{email, vaultId, reservationId, savedBytes}` | Vault, after the backup | counts what was really saved (never more than set aside; a larger later figure adds the difference) |
| `POST /v1/vault/receipt` `{…, mac}` | HomeSafe Mobile | the same, from the Vault's signed receipt (HMAC with the hash of the Vault's key) |
| `POST /v1/vault/phone` `{email, vaultId, action, deviceHash, replaces?, nonce}` | Vault, pairing / removing | phone limit (trial 1, paid N) and 3 changes per phone per 12 months, per email |
Set-aside MB that nobody reports are released after 24 hours. Records stay when a website account is closed, so signing up
again with the same email gives 3 new days (new confirmation) but not new MB. Signed answers are `{body, sig}`: Ed25519
over the JSON text with the licensing key the Vault already trusts, echoing the Vault's nonce.

## Limits to know
- Free Workers allow 100,000 requests a day and a few milliseconds of CPU per request. Play Integrity checks (signing a Google login) are the heaviest call; if the Worker's logs show "exceeded CPU", move to Workers Paid (about US$5 a month).
- Supabase free projects pause after about a week with no activity. A daily Cron Trigger (`[triggers]` in `wrangler.toml`) makes one tiny read at 02:23 UTC so this never happens; it replaced the website repo's keep-alive workflow (no GitHub Actions minutes needed). See its runs under the Worker's Logs in Cloudflare.
- Android memory of a phone is a Block Store id; a factory reset or a new Google account gives a new trial. Apple's flag is stronger.
- With `ANDROID_CHECK=off`, the phone's trial id is taken on trust, so a modified app can claim a fresh trial by sending a new id; the emailed code (`REQUIRE_EMAIL_VERIFY`) is then the main guard. In return, sideloaded and non-Play builds work and the heaviest CPU call is gone.
- Play Integrity (when on) only trusts apps installed from Google Play. Sideloaded builds fail the check; test through an internal testing track, or use a private test deployment with `ALLOW_UNATTESTED=1`.
- The Apple and Google adapters are tested against mocks only; try them once with real credentials.
- A single caller address cannot be told apart behind shared networks; the per-caller limit is a safety net, not a guarantee. Add a Cloudflare rate-limiting rule on the Worker's route if you see abuse.

## Account sign-in for phones (`REQUIRE_ACCOUNT_AUTH`)

Set `REQUIRE_ACCOUNT_AUTH = "1"` in `wrangler.toml` once the phone app build that signs in is installed.
`POST /v1/access/claim` then needs `accessToken` (the HomeSafe account's Supabase access token). The Worker asks Supabase to
validate it, requires that the sign-in passed the Authy step (`aal2`), and uses the **account's** email, ignoring any typed one.
Missing or invalid token: HTTP 401 `sign_in_required`. Authy not entered: HTTP 403 `second_factor_required`.
This replaces the emailed-code check, so `REQUIRE_EMAIL_VERIFY` is not needed with it. No new secrets: it uses `SUPABASE_URL` and `SUPABASE_SECRET_KEY`.
