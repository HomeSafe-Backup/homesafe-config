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

notify pgrst, 'reload schema';
