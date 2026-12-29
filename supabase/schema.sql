-- HomeSafe licensing tables and functions. Run once in the Supabase SQL editor (safe to run again).
-- All names start with hs_ so they cannot clash with the website's tables.
-- Only the Worker's secret (service-role) key can touch them: row security is on with no policies, and the public roles have no rights.

create table if not exists hs_accounts (
  email text primary key,
  created_at bigint not null,
  subscription_ends_at bigint not null default 0,
  trial_started_at bigint not null
);
create table if not exists hs_devices  (id text primary key, at bigint not null);
create table if not exists hs_verified (email text primary key, at bigint not null);
create table if not exists hs_pending  (email text primary key, hash text not null, sent_at bigint not null, tries int not null default 0);
create table if not exists hs_nonces   (nonce text primary key, exp bigint not null);
create table if not exists hs_rate     (k text primary key, n int not null, minute bigint not null);
-- How many phones the account's paid plan covers (set by the website with the subscription; null = not known, e.g. a trial).
alter table hs_accounts add column if not exists max_phones int;
create index if not exists hs_nonces_exp on hs_nonces (exp);
create index if not exists hs_rate_minute on hs_rate (minute);

alter table hs_accounts enable row level security;
alter table hs_devices  enable row level security;
alter table hs_verified enable row level security;
alter table hs_pending  enable row level security;
alter table hs_nonces   enable row level security;
alter table hs_rate     enable row level security;
revoke all on hs_accounts, hs_devices, hs_verified, hs_pending, hs_nonces, hs_rate from anon, authenticated;

-- Request counter per caller per minute.
create or replace function hs_rate_hit(p_key text, p_minute bigint) returns int language plpgsql as $$
declare c int;
begin
  if random() < 0.02 then delete from hs_rate where minute < p_minute - 5; end if;
  insert into hs_rate (k, n, minute) values (p_key, 1, p_minute)
    on conflict (k) do update set n = hs_rate.n + 1
    returning n into c;
  return c;
end $$;

-- Android device-check nonces: single use, short life.
create or replace function hs_nonce_issue(p_nonce text, p_exp bigint, p_now bigint) returns boolean language plpgsql as $$
begin
  delete from hs_nonces where exp < p_now;
  insert into hs_nonces (nonce, exp) values (p_nonce, p_exp);
  return true;
end $$;

create or replace function hs_nonce_consume(p_nonce text, p_now bigint) returns boolean language plpgsql as $$
declare e bigint;
begin
  delete from hs_nonces where nonce = p_nonce returning exp into e;
  return found and e >= p_now;
end $$;

create or replace function hs_email_known(p_email text) returns boolean language sql as $$
  select exists (select 1 from hs_accounts where email = p_email) or exists (select 1 from hs_verified where email = p_email);
$$;

-- Creates the account once. A phone (device id) that was seen before gives the new account a trial that has already run out.
-- For iPhone the caller passes p_used from Apple and p_device is null.
create or replace function hs_claim_account(p_email text, p_device text, p_used boolean, p_now bigint, p_trial_ms bigint) returns jsonb language plpgsql as $$
declare a hs_accounts; u boolean := p_used; made boolean := false; n int;
begin
  select * into a from hs_accounts where email = p_email;
  if not found then
    if p_device is not null then
      insert into hs_devices (id, at) values (p_device, p_now) on conflict (id) do nothing;
      get diagnostics n = row_count;
      u := (n = 0);
    end if;
    insert into hs_accounts (email, created_at, subscription_ends_at, trial_started_at)
      values (p_email, p_now, 0, case when u then p_now - p_trial_ms - 1000 else p_now end)
      on conflict (email) do nothing;
    get diagnostics n = row_count;
    made := (n = 1);
    select * into a from hs_accounts where email = p_email;
  end if;
  return jsonb_build_object('created', made, 'used', u, 'createdAt', a.created_at, 'subscriptionEndsAt', a.subscription_ends_at, 'trialStartedAt', a.trial_started_at, 'maxPhones', a.max_phones);
end $$;

-- Called by the website after a payment. Never shortens an end date unless p_replace is true.
create or replace function hs_admin_subscription(p_email text, p_ends bigint, p_replace boolean, p_now bigint, p_trial_ms bigint) returns jsonb language plpgsql as $$
declare a hs_accounts;
begin
  insert into hs_accounts (email, created_at, subscription_ends_at, trial_started_at)
    values (p_email, p_now, p_ends, p_now - p_trial_ms - 1000)
    on conflict (email) do update set subscription_ends_at = case when p_replace then p_ends else greatest(hs_accounts.subscription_ends_at, p_ends) end
    returning * into a;
  return jsonb_build_object('createdAt', a.created_at, 'subscriptionEndsAt', a.subscription_ends_at, 'trialStartedAt', a.trial_started_at, 'maxPhones', a.max_phones);
end $$;

-- Called by the website with the subscription: how many phones the plan covers (1 to 1000). Signed into grants as maxPhones.
create or replace function hs_set_max_phones(p_email text, p_max int) returns jsonb language plpgsql as $$
declare a hs_accounts;
begin
  update hs_accounts set max_phones = p_max where email = p_email returning * into a;
  if not found then return null; end if;
  return jsonb_build_object('createdAt', a.created_at, 'subscriptionEndsAt', a.subscription_ends_at, 'trialStartedAt', a.trial_started_at, 'maxPhones', a.max_phones);
end $$;

-- The website's payment update in one call (Dec 2026): end date (never shortened unless p_replace) and, when given, the phone count.
-- Replaces calling hs_admin_subscription and then hs_set_max_phones; those two stay for Workers deployed before this.
create or replace function hs_admin_update(p_email text, p_ends bigint, p_replace boolean, p_now bigint, p_trial_ms bigint, p_max int default null) returns jsonb language plpgsql as $$
declare a hs_accounts;
begin
  insert into hs_accounts (email, created_at, subscription_ends_at, trial_started_at, max_phones)
    values (p_email, p_now, p_ends, p_now - p_trial_ms - 1000, p_max)
    on conflict (email) do update set
      subscription_ends_at = case when p_replace then p_ends else greatest(hs_accounts.subscription_ends_at, p_ends) end,
      max_phones = coalesce(p_max, hs_accounts.max_phones)
    returning * into a;
  return jsonb_build_object('createdAt', a.created_at, 'subscriptionEndsAt', a.subscription_ends_at, 'trialStartedAt', a.trial_started_at, 'maxPhones', a.max_phones);
end $$;

-- Email codes: one per address per minute, 10 minutes to use, 5 tries (same numbers as src/limits.mjs).
create or replace function hs_email_request(p_email text, p_hash text, p_now bigint) returns text language plpgsql as $$
declare pr hs_pending;
begin
  if hs_email_known(p_email) then return 'verified'; end if;
  delete from hs_pending where sent_at < p_now - 86400000;
  select * into pr from hs_pending where email = p_email for update;
  if found and p_now - pr.sent_at < 60000 then return 'wait'; end if;
  insert into hs_pending (email, hash, sent_at, tries) values (p_email, p_hash, p_now, 0)
    on conflict (email) do update set hash = excluded.hash, sent_at = excluded.sent_at, tries = 0;
  return 'ok';
end $$;

create or replace function hs_email_forget(p_email text) returns boolean language plpgsql as $$
begin
  delete from hs_pending where email = p_email;
  return true;
end $$;

create or replace function hs_email_verify(p_email text, p_hash text, p_now bigint) returns boolean language plpgsql as $$
declare pr hs_pending;
begin
  select * into pr from hs_pending where email = p_email for update;
  if not found or p_now - pr.sent_at > 600000 or pr.tries >= 5 then return false; end if;
  update hs_pending set tries = tries + 1 where email = p_email;
  if pr.hash = p_hash then
    insert into hs_verified (email, at) values (p_email, p_now) on conflict (email) do nothing;
    delete from hs_pending where email = p_email;
    return true;
  end if;
  return false;
end $$;

-- Only the Worker's secret key may call these.
revoke all on function hs_rate_hit(text, bigint), hs_nonce_issue(text, bigint, bigint), hs_nonce_consume(text, bigint), hs_email_known(text),
  hs_claim_account(text, text, boolean, bigint, bigint), hs_admin_subscription(text, bigint, boolean, bigint, bigint), hs_set_max_phones(text, int), hs_admin_update(text, bigint, boolean, bigint, bigint, int),
  hs_email_request(text, text, bigint), hs_email_forget(text), hs_email_verify(text, text, bigint) from public, anon, authenticated;
grant execute on function hs_rate_hit(text, bigint), hs_nonce_issue(text, bigint, bigint), hs_nonce_consume(text, bigint), hs_email_known(text),
  hs_claim_account(text, text, boolean, bigint, bigint), hs_admin_subscription(text, bigint, boolean, bigint, bigint), hs_set_max_phones(text, int), hs_admin_update(text, bigint, boolean, bigint, bigint, int),
  hs_email_request(text, text, bigint), hs_email_forget(text), hs_email_verify(text, text, bigint) to service_role;

-- ===================================================================================================================
-- HomeSafe Vault checks (Dec 2026): the Free Trial's MB, phones and phone changes, kept per email for every Vault.
-- A Vault links itself to an email once (POST /v1/vault/link, with the person's sign-in); after that it checks before
-- every backup and pairing with its own key. Rows are kept when a website account is deleted, so signing up again with
-- the same email gives 3 new days but not new MB (the privacy notice says so). Times are milliseconds.
create table if not exists hs_trial (
  email text primary key,
  confirmed_at bigint,                          -- when the email address was last confirmed (the 3 days start here)
  bytes_used bigint not null default 0 check (bytes_used >= 0),
  updated_at bigint not null default 0
);
create table if not exists hs_vault_links (
  email text not null,
  vault_id text not null check (char_length(vault_id) between 8 and 128),
  key_hash text not null check (key_hash ~ '^[a-f0-9]{64}$'),   -- sha256 of the Vault's key; the key itself is never stored
  created_at bigint not null,
  last_check_at bigint,
  primary key (email, vault_id)
);
create table if not exists hs_reservations (
  id text primary key check (id ~ '^[A-Za-z0-9_-]{16,64}$'),
  email text not null,
  vault_id text not null,
  bytes bigint not null check (bytes > 0),
  created_at bigint not null,
  settled_at bigint,
  saved_bytes bigint
);
create index if not exists hs_reservations_open on hs_reservations (email, created_at) where settled_at is null;
create table if not exists hs_phones (
  email text not null,
  device_hash text not null check (device_hash ~ '^[a-f0-9]{64}$'),
  vault_id text not null,
  first_seen_at bigint not null,
  last_seen_at bigint not null,
  removed_at bigint,
  primary key (email, device_hash)
);
create table if not exists hs_phone_changes (email text not null, at bigint not null);
create index if not exists hs_phone_changes_email on hs_phone_changes (email, at);
alter table hs_trial enable row level security;
alter table hs_vault_links enable row level security;
alter table hs_reservations enable row level security;
alter table hs_phones enable row level security;
alter table hs_phone_changes enable row level security;
revoke all on hs_trial, hs_vault_links, hs_reservations, hs_phones, hs_phone_changes from anon, authenticated;

-- Links a Vault to an email (a new key replaces the old one) and records the latest email confirmation.
create or replace function hs_vault_link(p_email text, p_vault text, p_key_hash text, p_confirmed bigint, p_now bigint) returns boolean language plpgsql as $$
begin
  insert into hs_vault_links (email, vault_id, key_hash, created_at) values (p_email, p_vault, p_key_hash, p_now)
    on conflict (email, vault_id) do update set key_hash = excluded.key_hash, created_at = excluded.created_at;
  insert into hs_trial (email, confirmed_at, updated_at) values (p_email, p_confirmed, p_now)
    on conflict (email) do update set confirmed_at = greatest(coalesce(hs_trial.confirmed_at, 0), coalesce(excluded.confirmed_at, 0)), updated_at = p_now;
  return true;
end $$;

-- The key hash of a linked Vault (null when not linked): used to check a phone's receipt.
create or replace function hs_vault_key(p_email text, p_vault text) returns text language sql stable as $$
  select key_hash from hs_vault_links where email = p_email and vault_id = p_vault
$$;

-- Everything a Vault needs before a backup: the trial (start, MB used, MB set aside by unfinished backups that are less
-- than p_hold_ms old), the paid plan (from hs_accounts, kept up to date by the website), phones and phone changes.
-- Null when the Vault's key does not match.
create or replace function hs_vault_status(p_email text, p_vault text, p_key_hash text, p_now bigint, p_hold_ms bigint, p_window_ms bigint) returns jsonb language plpgsql as $$
declare t hs_trial; a hs_accounts; held bigint; phones int; changes int;
begin
  update hs_vault_links set last_check_at = p_now where email = p_email and vault_id = p_vault and key_hash = p_key_hash;
  if not found then return null; end if;
  select * into t from hs_trial where email = p_email;
  select * into a from hs_accounts where email = p_email;
  select coalesce(sum(bytes), 0) into held from hs_reservations where email = p_email and settled_at is null and created_at > p_now - p_hold_ms;
  select count(*) into phones from hs_phones where email = p_email and removed_at is null;
  select count(*) into changes from hs_phone_changes where email = p_email and at > p_now - p_window_ms;
  return jsonb_build_object('confirmedAt', t.confirmed_at, 'bytesUsed', coalesce(t.bytes_used, 0), 'bytesHeld', held,
    'subscriptionEndsAt', coalesce(a.subscription_ends_at, 0), 'maxPhones', a.max_phones, 'phones', phones, 'changes', changes);
end $$;

-- Sets aside up to p_bytes of the trial's MB for one backup (what is left after used and held MB, never more).
create or replace function hs_vault_reserve(p_email text, p_vault text, p_key_hash text, p_id text, p_bytes bigint, p_limit bigint, p_now bigint, p_hold_ms bigint) returns jsonb language plpgsql as $$
declare used bigint; held bigint; grant_bytes bigint;
begin
  perform 1 from hs_vault_links where email = p_email and vault_id = p_vault and key_hash = p_key_hash;
  if not found then return null; end if;
  insert into hs_trial (email, updated_at) values (p_email, p_now) on conflict (email) do nothing;
  select bytes_used into used from hs_trial where email = p_email for update;   -- one reservation at a time per email
  select coalesce(sum(bytes), 0) into held from hs_reservations where email = p_email and settled_at is null and created_at > p_now - p_hold_ms;
  grant_bytes := least(greatest(p_bytes, 0), greatest(p_limit - used - held, 0));
  if grant_bytes > 0 then
    insert into hs_reservations (id, email, vault_id, bytes, created_at) values (p_id, p_email, p_vault, grant_bytes, p_now);
  end if;
  return jsonb_build_object('reservationId', case when grant_bytes > 0 then p_id end, 'bytes', grant_bytes, 'left', greatest(p_limit - used - held - grant_bytes, 0));
end $$;

-- What a backup really saved, from the Vault or from the phone's receipt. Counted once; a later, larger figure adds the
-- difference (so whichever arrives, the larger counts). Never more than was set aside. Works after the 24 hours too.
create or replace function hs_vault_settle(p_email text, p_vault text, p_key_hash text, p_id text, p_saved bigint, p_now bigint) returns jsonb language plpgsql as $$
declare r hs_reservations; add_bytes bigint; saved bigint;
begin
  perform 1 from hs_vault_links where email = p_email and vault_id = p_vault and key_hash = p_key_hash;
  if not found then return null; end if;
  select * into r from hs_reservations where id = p_id and email = p_email and vault_id = p_vault for update;
  if not found then return jsonb_build_object('settled', false); end if;
  saved := least(greatest(coalesce(p_saved, 0), 0), r.bytes);
  add_bytes := greatest(saved - coalesce(r.saved_bytes, 0), 0);
  update hs_reservations set settled_at = coalesce(settled_at, p_now), saved_bytes = greatest(coalesce(saved_bytes, 0), saved) where id = p_id;
  update hs_trial set bytes_used = bytes_used + add_bytes, updated_at = p_now where email = p_email;
  return jsonb_build_object('settled', true, 'savedBytes', greatest(coalesce(r.saved_bytes, 0), saved));
end $$;

-- A phone for this email: p_action 'add' (pairing) or 'remove'. A phone already known (same hardware hash) is free; a new
-- one must fit the phone limit (p_max) and the phone changes (p_max_changes in p_window_ms), and counts as one change.
-- p_replaces: the hash of the phone it replaces under the same name, which is then removed. Returns {ok, reason?, phones, changes}.
create or replace function hs_vault_phone(p_email text, p_vault text, p_key_hash text, p_action text, p_device text, p_replaces text, p_max int, p_max_changes int, p_now bigint, p_window_ms bigint) returns jsonb language plpgsql as $$
declare known hs_phones; phones int; changes int;
begin
  perform 1 from hs_vault_links where email = p_email and vault_id = p_vault and key_hash = p_key_hash;
  if not found then return null; end if;
  insert into hs_trial (email, updated_at) values (p_email, p_now) on conflict (email) do nothing;
  perform 1 from hs_trial where email = p_email for update;   -- one change at a time per email
  if p_action = 'remove' then
    update hs_phones set removed_at = p_now where email = p_email and device_hash = p_device and removed_at is null;
  else
    select * into known from hs_phones where email = p_email and device_hash = p_device;
    if found then
      update hs_phones set last_seen_at = p_now, vault_id = p_vault, removed_at = null where email = p_email and device_hash = p_device;
    else
      select count(*) into phones from hs_phones where email = p_email and removed_at is null and device_hash is distinct from p_replaces;
      select count(*) into changes from hs_phone_changes where email = p_email and at > p_now - p_window_ms;
      if phones >= p_max then return jsonb_build_object('ok', false, 'reason', 'phones', 'phones', phones, 'changes', changes); end if;
      if changes >= p_max_changes then return jsonb_build_object('ok', false, 'reason', 'changes', 'phones', phones, 'changes', changes); end if;
      if p_replaces is not null then update hs_phones set removed_at = p_now where email = p_email and device_hash = p_replaces and removed_at is null; end if;
      insert into hs_phones (email, device_hash, vault_id, first_seen_at, last_seen_at) values (p_email, p_device, p_vault, p_now, p_now);
      insert into hs_phone_changes (email, at) values (p_email, p_now);
      delete from hs_phone_changes where email = p_email and at <= p_now - p_window_ms;
    end if;
  end if;
  select count(*) into phones from hs_phones where email = p_email and removed_at is null;
  select count(*) into changes from hs_phone_changes where email = p_email and at > p_now - p_window_ms;
  return jsonb_build_object('ok', true, 'phones', phones, 'changes', changes);
end $$;

revoke all on function hs_vault_link(text, text, text, bigint, bigint), hs_vault_key(text, text), hs_vault_status(text, text, text, bigint, bigint, bigint),
  hs_vault_reserve(text, text, text, text, bigint, bigint, bigint, bigint), hs_vault_settle(text, text, text, text, bigint, bigint),
  hs_vault_phone(text, text, text, text, text, text, int, int, bigint, bigint) from public, anon, authenticated;
grant execute on function hs_vault_link(text, text, text, bigint, bigint), hs_vault_key(text, text), hs_vault_status(text, text, text, bigint, bigint, bigint),
  hs_vault_reserve(text, text, text, text, bigint, bigint, bigint, bigint), hs_vault_settle(text, text, text, text, bigint, bigint),
  hs_vault_phone(text, text, text, text, text, text, int, int, bigint, bigint) to service_role;

notify pgrst, 'reload schema';
