-- ============================================================
-- SHE RISES — DATABASE SCHEMA (Supabase / Postgres)
-- ============================================================
-- Design notes:
--   - profiles.id references Supabase's built-in auth.users, so
--     real login (email/password or magic link) replaces the
--     current name-picker prototype.
--   - Row Level Security (RLS) is what actually enforces "a
--     counsellor only sees their own assigned cases" — this is
--     NOT optional for a platform holding domestic violence /
--     self-harm disclosures. It must be enabled on every table
--     that holds sensitive data.
--   - Tags are kept as a simple text[] array on `cases` and
--     `media` for now (fast to build, fine at this scale).
--     If reporting needs grow later (e.g. "trend of DV cases by
--     month"), these can be normalized into a `tags` lookup
--     table + join table without breaking the app.
-- ============================================================

-- ---------- ENUMS ----------
create type user_role as enum ('volunteer', 'counsellor', 'admin', 'media_manager');
create type case_status as enum ('new', 'triaged', 'assigned', 'in_progress', 'resolved', 'closed');
create type case_severity as enum ('standard', 'high', 'crisis');
create type case_source as enum ('whatsapp_bot', 'manual', 'web_form', 'chat');
create type media_type as enum ('podcast', 'article', 'reel');

-- ---------- PROFILES ----------
-- One row per team member (volunteer / counsellor / admin / media manager).
-- id matches the Supabase auth.users id, so RLS can use auth.uid() directly.
create table profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  full_name text not null,
  role user_role not null default 'volunteer',
  is_active boolean not null default true,

  -- public-facing fields, only shown on /find-a-counsellor when is_public_listed = true
  is_public_listed boolean not null default false,
  credential text,               -- e.g. "Clinical Psychologist"
  public_bio text,
  location text,                 -- e.g. "Mumbai" or "Online only"
  languages text,                -- e.g. "English, Gujarati"
  specialties text[] default '{}',  -- e.g. {'Depression','Grief'}

  created_at timestamptz not null default now()
);

-- ---------- CASES ----------
create table cases (
  id uuid primary key default gen_random_uuid(),
  case_ref text not null unique,      -- human-readable, e.g. 'SR-1042'
  alias text not null,                -- non-identifying reference, e.g. "Caller, initials S.A."
  note text not null,                 -- what they shared, as summarized by the volunteer

  source case_source not null default 'manual',
  status case_status not null default 'new',
  severity case_severity not null default 'standard',
  tags text[] not null default '{}', -- e.g. {'Depression','Anxiety'}

  assigned_to uuid references profiles(id),   -- the counsellor, null until triaged
  created_by uuid references profiles(id),    -- the volunteer who logged/triaged it

  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  resolved_at timestamptz
);

-- ---------- CASE UPDATES (timeline / session notes) ----------
create table case_updates (
  id uuid primary key default gen_random_uuid(),
  case_id uuid not null references cases(id) on delete cascade,
  author_id uuid references profiles(id),
  note text not null,
  created_at timestamptz not null default now()
);

-- ---------- CRISIS ALERT LOG ----------
-- Audit trail proving crisis-tagged cases were actually seen fast —
-- important for accountability once the auto-escalation protocol exists.
create table crisis_alerts (
  id uuid primary key default gen_random_uuid(),
  case_id uuid not null references cases(id) on delete cascade,
  triggered_at timestamptz not null default now(),
  notified_user_id uuid references profiles(id),
  acknowledged_at timestamptz
);

-- ---------- MEDIA (Voices library) ----------
create table media (
  id uuid primary key default gen_random_uuid(),
  type media_type not null,
  tag text not null,
  title text not null,
  teaser text not null,
  url text not null,
  gradient_start text default '#E3A9BE',
  gradient_end text default '#E3C68C',
  published boolean not null default true,
  created_by uuid references profiles(id),
  created_at timestamptz not null default now()
);

-- ============================================================
-- ROW LEVEL SECURITY
-- ============================================================
alter table profiles enable row level security;
alter table cases enable row level security;
alter table case_updates enable row level security;
alter table crisis_alerts enable row level security;
alter table media enable row level security;

-- Helper: read the caller's role from their profile row
create or replace function current_role_name() returns user_role as $$
  select role from profiles where id = auth.uid();
$$ language sql stable security definer;

-- ---------- profiles ----------
-- Anyone signed in can see their own profile row.
create policy "own profile" on profiles
  for select using (id = auth.uid());
-- Public directory: anyone (including anonymous website visitors) can see
-- listed counsellors — this powers the public /find-a-counsellor page.
create policy "public counsellor listing" on profiles
  for select using (is_public_listed = true);
-- Admins can see and manage everyone.
create policy "admin manages profiles" on profiles
  for all using (current_role_name() = 'admin');

-- ---------- cases ----------
-- Volunteers can see every case (they run triage).
create policy "volunteers see all cases" on cases
  for select using (current_role_name() in ('volunteer','admin'));
-- Volunteers can insert new cases (simulating the WhatsApp bot, or manual log)
-- and update tags/severity/assignment during triage.
create policy "volunteers manage cases" on cases
  for insert with check (current_role_name() in ('volunteer','admin'));
create policy "volunteers update cases" on cases
  for update using (current_role_name() in ('volunteer','admin'));
-- Counsellors can ONLY see cases assigned to them. This is the core privacy rule.
create policy "counsellors see own cases" on cases
  for select using (assigned_to = auth.uid());
-- Counsellors can update status/notes only on their own assigned cases.
create policy "counsellors update own cases" on cases
  for update using (assigned_to = auth.uid());

-- ---------- case_updates ----------
-- Visible to whoever can see the parent case (volunteers = all, counsellors = their own).
create policy "read updates via parent case" on case_updates
  for select using (
    exists (
      select 1 from cases c
      where c.id = case_updates.case_id
      and (current_role_name() in ('volunteer','admin') or c.assigned_to = auth.uid())
    )
  );
create policy "add updates to accessible cases" on case_updates
  for insert with check (
    exists (
      select 1 from cases c
      where c.id = case_updates.case_id
      and (current_role_name() in ('volunteer','admin') or c.assigned_to = auth.uid())
    )
  );

-- ---------- crisis_alerts ----------
create policy "team reads crisis alerts" on crisis_alerts
  for select using (current_role_name() in ('volunteer','counsellor','admin'));

-- ---------- media ----------
-- Public (anonymous) read for published pieces — this is what the public
-- Voices page and homepage preview query.
create policy "public reads published media" on media
  for select using (published = true);
-- Only the media manager / admin can add or edit.
create policy "media manager writes" on media
  for insert with check (current_role_name() in ('media_manager','admin'));
create policy "media manager updates" on media
  for update using (current_role_name() in ('media_manager','admin'));
create policy "media manager deletes" on media
  for delete using (current_role_name() in ('media_manager','admin'));

-- ============================================================
-- AUTO-CREATE PENDING PROFILE ON SELF-SIGNUP (/join page)
-- ============================================================
-- New team members sign up themselves (email + password) via /join.
-- This creates their auth.users row. This trigger then creates a matching
-- profiles row automatically — starting as an INACTIVE volunteer until an
-- admin reviews them in /admin, sets their real role, and activates them.
-- security definer means this runs with elevated privileges and bypasses
-- RLS, which is required since the new user has no profile (and therefore
-- no role) yet at the moment this fires.
create or replace function handle_new_user() returns trigger as $$
begin
  insert into public.profiles (id, email, full_name, role, is_active)
  values (
    new.id,
    new.email,
    coalesce(new.raw_user_meta_data->>'full_name', new.email),
    'volunteer',
    false
  );
  return new;
end;
$$ language plpgsql security definer;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function handle_new_user();

-- ============================================================
-- CHAT SYSTEM (replaces WhatsApp bot intake)
-- ============================================================
-- A woman never creates an account. She gets a private, unguessable
-- access_code tied to her case, and uses it to resume the same
-- conversation later. All access for her is through the security
-- definer functions below — NOT through direct table RLS — because
-- she has no auth.uid() to check against.

alter table cases add column if not exists access_code text unique;
alter table profiles add column if not exists is_away boolean not null default false;

create type message_sender as enum ('seeker', 'volunteer', 'counsellor');

create table case_messages (
  id uuid primary key default gen_random_uuid(),
  case_id uuid not null references cases(id) on delete cascade,
  sender_type message_sender not null,
  sender_id uuid references profiles(id), -- null when sender_type = 'seeker'
  body text not null,
  created_at timestamptz not null default now()
);

alter table case_messages enable row level security;

-- Staff access mirrors the existing cases policies: volunteers/admins see
-- every conversation, counsellors only see messages on cases assigned to them.
create policy "staff read messages via parent case" on case_messages
  for select using (
    exists (
      select 1 from cases c
      where c.id = case_messages.case_id
      and (current_role_name() in ('volunteer','admin') or c.assigned_to = auth.uid())
    )
  );

create policy "staff send messages on accessible cases" on case_messages
  for insert with check (
    sender_type in ('volunteer','counsellor')
    and exists (
      select 1 from cases c
      where c.id = case_messages.case_id
      and (current_role_name() in ('volunteer','admin') or c.assigned_to = auth.uid())
    )
  );

-- No direct anon policy on cases/case_messages for the seeker side —
-- everything she does goes through these three functions instead.

-- ---------- helper: generate a short, unguessable, typeable code ----------
create or replace function generate_access_code() returns text as $$
declare
  alphabet text := 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; -- no O/0, I/1 — avoids typos
  code text := '';
  i int;
begin
  for i in 1..10 loop
    code := code || substr(alphabet, floor(random() * length(alphabet) + 1)::int, 1);
  end loop;
  return code;
end;
$$ language plpgsql;

-- ---------- start a new conversation (called by the public chat page) ----------
create or replace function start_conversation(first_message text)
returns table(out_access_code text, out_case_ref text) as $$
declare
  v_code text;
  v_case_id uuid;
  v_case_ref text;
  v_assignee uuid;
begin
  -- pick the active, non-away volunteer with the fewest currently-open cases
  select p.id into v_assignee
  from profiles p
  where p.role = 'volunteer' and p.is_active = true and p.is_away = false
  order by (
    select count(*) from cases c
    where c.assigned_to = p.id and c.status not in ('resolved','closed')
  ) asc
  limit 1;

  v_code := generate_access_code();
  -- extremely unlikely to collide given the keyspace, but guard anyway
  while exists (select 1 from cases where access_code = v_code) loop
    v_code := generate_access_code();
  end loop;

  insert into cases (alias, note, source, status, severity, assigned_to, access_code)
  values ('Anonymous conversation', first_message, 'chat', 'new', 'standard', v_assignee, v_code)
  returning id, case_ref into v_case_id, v_case_ref;

  insert into case_messages (case_id, sender_type, body)
  values (v_case_id, 'seeker', first_message);

  return query select v_code, v_case_ref;
end;
$$ language plpgsql security definer;

-- ---------- resume a conversation (validates the code, returns everything) ----------
create or replace function get_conversation(p_access_code text)
returns table(
  case_ref text, status case_status, severity case_severity,
  assigned_name text, message_id uuid, sender_type message_sender, body text, sent_at timestamptz
) as $$
begin
  return query
  select c.case_ref, c.status, c.severity, p.full_name,
         m.id, m.sender_type, m.body, m.created_at
  from cases c
  left join profiles p on p.id = c.assigned_to
  join case_messages m on m.case_id = c.id
  where c.access_code = p_access_code
  order by m.created_at asc;
end;
$$ language plpgsql security definer;

-- ---------- send a message as the seeker (validates the code before inserting) ----------
create or replace function send_message_as_seeker(p_access_code text, p_body text)
returns boolean as $$
declare
  v_case_id uuid;
begin
  select id into v_case_id from cases where access_code = p_access_code;
  if v_case_id is null then
    return false;
  end if;
  insert into case_messages (case_id, sender_type, body)
  values (v_case_id, 'seeker', p_body);
  -- Clearing seeker_typing_at here, atomically with the send, is what stops
  -- the "she's typing…" note lingering on staff's side after she's actually
  -- sent it — same fix as staff_typing_at getting cleared in sendConvReply.
  update cases set updated_at = now(), seeker_typing_at = null where id = v_case_id;
  return true;
end;
$$ language plpgsql security definer;

create index idx_case_messages_case_id on case_messages(case_id);
create index idx_cases_access_code on cases(access_code);

-- ============================================================
-- COUNSELLOR APPLICATIONS
-- ============================================================
-- Counsellors don't get the lightweight self-signup/approve path that
-- volunteers and the media manager get. They submit a real application —
-- credentials, license, motivation — reviewed by an admin or any
-- already-approved counsellor before their account is ever activated
-- as a counsellor.

create type application_status as enum ('pending', 'approved', 'rejected');

create table counsellor_applications (
  id uuid primary key default gen_random_uuid(),
  applicant_id uuid not null references auth.users(id) on delete cascade,

  full_name text not null,
  email text not null,
  phone text,
  qualification text,
  institution text,
  license_number text,
  license_document_path text,   -- path within the private storage bucket, not a public URL
  years_experience text,
  current_practice text,
  specialties text[] default '{}',
  languages text,
  location text,
  motivation_statement text,
  weekly_availability text,
  confidentiality_consent boolean not null default false,

  status application_status not null default 'pending',
  reviewed_by uuid references profiles(id),
  reviewed_at timestamptz,
  rejection_reason text,

  created_at timestamptz not null default now()
);

alter table counsellor_applications enable row level security;

-- The applicant can see their own application(s), to check status/reason.
create policy "applicant reads own applications" on counsellor_applications
  for select using (applicant_id = auth.uid());

-- The applicant can submit (insert) their own application.
create policy "applicant submits application" on counsellor_applications
  for insert with check (applicant_id = auth.uid());

-- Admins or any already-approved counsellor can see and review every application.
create policy "reviewers read all applications" on counsellor_applications
  for select using (current_role_name() in ('admin','counsellor'));

create policy "reviewers update applications" on counsellor_applications
  for update using (current_role_name() in ('admin','counsellor'));

-- ---------- Private storage for license/certificate documents ----------
insert into storage.buckets (id, name, public)
values ('counsellor-documents', 'counsellor-documents', false)
on conflict (id) do nothing;

-- Applicants can upload only into their own folder (path starts with their user id).
create policy "applicant uploads own documents" on storage.objects
  for insert with check (
    bucket_id = 'counsellor-documents'
    and (storage.foldername(name))[1] = auth.uid()::text
  );

-- Only admins/counsellors can read these documents — never public, and
-- not even the applicant themselves can read it back (avoids needing to
-- distinguish "their own" vs "everyone's" read access on a sensitive
-- document; they already have their own copy of what they uploaded).
create policy "reviewers read documents" on storage.objects
  for select using (
    bucket_id = 'counsellor-documents'
    and current_role_name() in ('admin','counsellor')
  );

create index idx_counsellor_applications_status on counsellor_applications(status);
create index idx_counsellor_applications_applicant on counsellor_applications(applicant_id);

-- ============================================================
-- GENERAL CONTRIBUTOR INTEREST (/volunteer)
-- ============================================================
-- Distinct from the team accounts above — this is for anyone who wants
-- to help in some way (doctor, lawyer, social media, design, etc.) but
-- isn't signing up for helpline duty or applying as a counsellor. No
-- account is created; it's just a contact list for admins to follow up
-- with by email.

create table contribution_interest (
  id uuid primary key default gen_random_uuid(),
  full_name text not null,
  email text not null,
  profession text not null,
  message text,
  contacted boolean not null default false,
  contacted_by uuid references profiles(id),
  contacted_at timestamptz,
  created_at timestamptz not null default now()
);

alter table contribution_interest enable row level security;

-- Anyone (anonymous, no login) can submit the form.
create policy "public submits contribution interest" on contribution_interest
  for insert with check (true);

-- Only admins can see or manage the resulting list.
create policy "admin reads contribution interest" on contribution_interest
  for select using (current_role_name() = 'admin');

create policy "admin updates contribution interest" on contribution_interest
  for update using (current_role_name() = 'admin');

create index idx_contribution_interest_contacted on contribution_interest(contacted);

-- ============================================================
-- USEFUL INDEXES
-- ============================================================
create index idx_cases_status on cases(status);
create index idx_cases_severity on cases(severity);
create index idx_cases_assigned_to on cases(assigned_to);
create index idx_cases_tags on cases using gin(tags);
create index idx_media_tag on media(tag);
create index idx_media_published on media(published);
create index idx_profiles_is_active on profiles(is_active);
create index idx_profiles_role on profiles(role);

-- ============================================================
-- AUTO-GENERATE case_ref (e.g. SR-1042) ON INSERT
-- ============================================================
create sequence case_ref_seq start 1042;
create or replace function set_case_ref() returns trigger as $$
begin
  if new.case_ref is null then
    new.case_ref := 'SR-' || nextval('case_ref_seq');
  end if;
  return new;
end;
$$ language plpgsql;

create trigger trg_set_case_ref before insert on cases
  for each row execute function set_case_ref();

-- ============================================================
-- INTAKE → VOLUNTEER → COUNSELLOR ASSIGNMENT FLOW
-- ============================================================
-- Adds: the intake-form fields captured before a chat begins, the
-- consent/escalation trail, the counsellor request queue, the
-- "assigned counsellor" handoff (separate from assigned_to, which
-- stays the volunteer who owns/triages the chat), and the system
-- message that tells the seeker who she's been connected to.
--
-- Nothing here changes existing columns or drops anything — it's
-- safe to run on top of the schema above on a live project.
-- ============================================================

-- ---------- intake form fields, captured at start_conversation ----------
alter table cases add column if not exists seeker_name text;
alter table cases add column if not exists seeker_location text;
alter table cases add column if not exists its_number text;
alter table cases add column if not exists problem_category text; -- the "one word" problem from the intake form

-- ---------- counsellor handoff ----------
-- assigned_to stays the volunteer who owns the chat throughout.
-- assigned_counsellor is null until a counsellor is actually confirmed.
alter table cases add column if not exists assigned_counsellor uuid references profiles(id);
alter table cases add column if not exists consent_given_at timestamptz;   -- when the seeker agreed to see a counsellor
alter table cases add column if not exists escalated_at timestamptz;       -- when it entered the pending_counsellor queue — this is what the 24h admin check is based on
alter table cases add column if not exists closed_by uuid references profiles(id);
alter table cases add column if not exists close_reason text;

-- pending_counsellor: consent given, sitting in the open queue for any counsellor to request.
-- (assigned already existed in the original enum and now specifically means "counsellor confirmed".)
alter type case_status add value if not exists 'pending_counsellor';

-- the auto system message ("X has been assigned to you...") needs a non-human sender type
alter type message_sender add value if not exists 'system';

create index if not exists idx_cases_escalated_at on cases(escalated_at);
create index if not exists idx_cases_assigned_counsellor on cases(assigned_counsellor);

-- ---------- counsellor request queue ----------
-- A counsellor viewing the pending_counsellor list asks permission rather
-- than grabbing the case outright. The assigned volunteer approves or
-- declines. Approving one request auto-declines the others for that case.
create type request_status as enum ('pending', 'approved', 'declined');

create table if not exists counsellor_case_requests (
  id uuid primary key default gen_random_uuid(),
  case_id uuid not null references cases(id) on delete cascade,
  counsellor_id uuid not null references profiles(id),
  status request_status not null default 'pending',
  requested_at timestamptz not null default now(),
  responded_at timestamptz,
  responded_by uuid references profiles(id),
  unique (case_id, counsellor_id)   -- a counsellor can't double-request the same case
);

alter table counsellor_case_requests enable row level security;

-- Counsellors see their own requests (so they know what they've already asked for).
create policy "counsellor reads own requests" on counsellor_case_requests
  for select using (counsellor_id = auth.uid());
-- Volunteers/admins see requests on cases they can already see (i.e. all of them).
create policy "volunteers read requests" on counsellor_case_requests
  for select using (current_role_name() in ('volunteer', 'admin'));
-- A counsellor can request any case that's actually open for requests.
create policy "counsellor creates request" on counsellor_case_requests
  for insert with check (
    counsellor_id = auth.uid()
    and exists (select 1 from cases c where c.id = case_id and c.status = 'pending_counsellor')
  );
-- Only the volunteer/admin side responds (approve/decline) to requests.
create policy "volunteers respond to requests" on counsellor_case_requests
  for update using (current_role_name() in ('volunteer', 'admin'));

-- ---------- counsellors need to browse (not just their own cases) ----------
-- Existing policy "counsellors see own cases" only covers assigned_to =
-- auth.uid() (which is the volunteer field, not relevant to counsellors).
-- This adds: any counsellor can see the open pending_counsellor queue,
-- and a counsellor can see a case once she's the one assigned to it.
create policy "counsellors browse pending queue" on cases
  for select using (
    current_role_name() = 'counsellor'
    and (status = 'pending_counsellor' or assigned_counsellor = auth.uid())
  );

-- Counsellors can update (close) only cases actually assigned to them.
create policy "counsellors update own assigned cases" on cases
  for update using (assigned_counsellor = auth.uid());

-- case_messages: counsellors also need to read/send on cases assigned to them
-- via assigned_counsellor, not just the old assigned_to check.
create policy "counsellor reads messages on own case" on case_messages
  for select using (
    exists (select 1 from cases c where c.id = case_messages.case_id and c.assigned_counsellor = auth.uid())
  );
create policy "counsellor sends messages on own case" on case_messages
  for insert with check (
    sender_type = 'counsellor'
    and exists (select 1 from cases c where c.id = case_messages.case_id and c.assigned_counsellor = auth.uid())
  );

-- ---------- start_conversation: now takes the intake form fields ----------
create or replace function start_conversation(
  p_name text,
  p_location text,
  p_its_number text,
  p_problem_category text,
  p_first_message text
)
returns table(out_access_code text, out_case_ref text) as $$
declare
  v_code text;
  v_case_id uuid;
  v_case_ref text;
  v_assignee uuid;
begin
  select p.id into v_assignee
  from profiles p
  where p.role = 'volunteer' and p.is_active = true and p.is_away = false
  order by (
    select count(*) from cases c
    where c.assigned_to = p.id and c.status not in ('resolved','closed')
  ) asc
  limit 1;

  v_code := generate_access_code();
  while exists (select 1 from cases where access_code = v_code) loop
    v_code := generate_access_code();
  end loop;

  insert into cases (
    alias, note, source, status, severity, assigned_to, access_code,
    seeker_name, seeker_location, its_number, problem_category
  )
  values (
    coalesce(p_name, 'Anonymous conversation'), p_first_message, 'chat', 'new', 'standard', v_assignee, v_code,
    p_name, p_location, p_its_number, p_problem_category
  )
  returning id, case_ref into v_case_id, v_case_ref;

  insert into case_messages (case_id, sender_type, body)
  values (v_case_id, 'seeker', p_first_message);

  return query select v_code, v_case_ref;
end;
$$ language plpgsql security definer;

-- ---------- get_conversation: show the counsellor's name once confirmed ----------
-- Overrides the original definition above. "Speaking with X" should point to
-- the counsellor once she's confirmed, not the volunteer who still owns the
-- chat behind the scenes. Defined here (not in-place above) because
-- assigned_counsellor doesn't exist until this migration section runs.
create or replace function get_conversation(p_access_code text)
returns table(
  case_ref text, status case_status, severity case_severity,
  assigned_name text, message_id uuid, sender_type message_sender, body text, sent_at timestamptz
) as $$
begin
  return query
  select c.case_ref, c.status, c.severity, p.full_name,
         m.id, m.sender_type, m.body, m.created_at
  from cases c
  left join profiles p on p.id = coalesce(c.assigned_counsellor, c.assigned_to)
  join case_messages m on m.case_id = c.id
  where c.access_code = p_access_code
  order by m.created_at asc;
end;
$$ language plpgsql security definer;

-- ---------- escalate: volunteer moves a case into the counsellor queue ----------
-- Called after the volunteer has asked for, and received, the seeker's
-- consent in-chat. p_actor_id must be the volunteer (or admin) who owns it.
create or replace function escalate_case_to_counsellor_queue(p_case_id uuid, p_actor_id uuid)
returns boolean as $$
begin
  update cases
  set status = 'pending_counsellor',
      consent_given_at = now(),
      escalated_at = now()
  where id = p_case_id
    and status not in ('assigned','resolved','closed');

  return found;
end;
$$ language plpgsql security definer;

-- ---------- counsellor requests permission to take a case ----------
create or replace function request_case(p_case_id uuid, p_counsellor_id uuid)
returns boolean as $$
begin
  insert into counsellor_case_requests (case_id, counsellor_id)
  values (p_case_id, p_counsellor_id)
  on conflict (case_id, counsellor_id) do nothing;
  return found;
end;
$$ language plpgsql security definer;

-- ---------- volunteer/admin approves a request → confirms the counsellor ----------
-- This is the single place that: sets assigned_counsellor, flips status to
-- 'assigned', declines every other pending request on the case, and drops
-- the system message into the chat so the seeker sees it immediately.
-- Also used directly by admins for the "unclaimed after 24h" tab (they can
-- call this by first inserting a request for the counsellor they picked,
-- or a UI can call assign_counsellor_directly below instead).
create or replace function approve_counsellor_request(p_request_id uuid, p_responder_id uuid)
returns boolean as $$
declare
  v_case_id uuid;
  v_counsellor_id uuid;
  v_counsellor_name text;
begin
  select case_id, counsellor_id into v_case_id, v_counsellor_id
  from counsellor_case_requests where id = p_request_id and status = 'pending';

  if v_case_id is null then
    return false;
  end if;

  select full_name into v_counsellor_name from profiles where id = v_counsellor_id;

  update counsellor_case_requests
  set status = 'approved', responded_at = now(), responded_by = p_responder_id
  where id = p_request_id;

  update counsellor_case_requests
  set status = 'declined', responded_at = now(), responded_by = p_responder_id
  where case_id = v_case_id and status = 'pending' and id <> p_request_id;

  update cases
  set assigned_counsellor = v_counsellor_id, status = 'assigned'
  where id = v_case_id;

  insert into case_messages (case_id, sender_type, body)
  values (v_case_id, 'system', v_counsellor_name || ' has been assigned to you. She will connect with you shortly.');

  return true;
end;
$$ language plpgsql security definer;

-- ---------- volunteer/admin declines a specific request ----------
create or replace function decline_counsellor_request(p_request_id uuid, p_responder_id uuid)
returns boolean as $$
begin
  update counsellor_case_requests
  set status = 'declined', responded_at = now(), responded_by = p_responder_id
  where id = p_request_id and status = 'pending';
  return found;
end;
$$ language plpgsql security definer;

-- ---------- admin direct assignment (24h-unclaimed tab) ----------
-- Skips the request/approve dance entirely — admin picks a counsellor
-- herself for a case nobody has claimed after 24 hours.
create or replace function assign_counsellor_directly(p_case_id uuid, p_counsellor_id uuid, p_admin_id uuid)
returns boolean as $$
declare
  v_counsellor_name text;
begin
  select full_name into v_counsellor_name from profiles where id = p_counsellor_id;

  update cases
  set assigned_counsellor = p_counsellor_id, status = 'assigned'
  where id = p_case_id;

  update counsellor_case_requests
  set status = 'declined', responded_at = now(), responded_by = p_admin_id
  where case_id = p_case_id and status = 'pending';

  insert into case_messages (case_id, sender_type, body)
  values (p_case_id, 'system', v_counsellor_name || ' has been assigned to you. She will connect with you shortly.');

  return true;
end;
$$ language plpgsql security definer;

-- ---------- close case: volunteer side (no counselling needed) ----------
create or replace function close_case_as_volunteer(p_case_id uuid, p_actor_id uuid, p_reason text)
returns boolean as $$
begin
  update cases
  set status = 'resolved', resolved_at = now(), closed_by = p_actor_id, close_reason = p_reason
  where id = p_case_id and assigned_counsellor is null;
  return found;
end;
$$ language plpgsql security definer;

-- ---------- close case: counsellor side (counselling concluded) ----------
create or replace function close_case_as_counsellor(p_case_id uuid, p_actor_id uuid, p_reason text)
returns boolean as $$
begin
  update cases
  set status = 'closed', resolved_at = now(), closed_by = p_actor_id, close_reason = p_reason
  where id = p_case_id and assigned_counsellor = p_actor_id;
  return found;
end;
$$ language plpgsql security definer;

create index if not exists idx_counsellor_case_requests_case on counsellor_case_requests(case_id);
create index if not exists idx_counsellor_case_requests_status on counsellor_case_requests(status);

-- ============================================================
-- PUSH NOTIFICATIONS ON CASE ASSIGNMENT (Firebase Cloud Messaging)
-- ============================================================
-- A volunteer/counsellor won't have the dashboard open all the time, so
-- the moment a case is assigned to them, Postgres calls out (via pg_net)
-- to a small Vercel serverless function, which uses the Firebase Admin
-- SDK to push a phone/browser notification straight to them.
--
-- Setup this requires OUTSIDE of this file (see the accompanying notes):
--   1. A Firebase project with Cloud Messaging enabled.
--   2. The /api/notify-assignment.js function deployed on Vercel with its
--      Firebase service account + Supabase service role key as env vars.
--   3. The two app_config rows below filled in with your real values.
-- ============================================================

-- Where each volunteer/counsellor's device push token lives.
alter table profiles add column if not exists fcm_token text;
-- When that token was saved — read by ops.html's notification-setup table,
-- and written by dashboard-volunteer.html / dashboard-admin.html whenever a
-- device successfully registers. (This was referenced by both of those
-- files without ever actually being added to the schema — the missing
-- column caused every save attempt to fail silently.)
alter table profiles add column if not exists fcm_token_set_at timestamptz;

-- Small key/value config table so the webhook URL + shared secret can be
-- set/rotated without editing SQL or redeploying anything.
create table if not exists app_config (
  key text primary key,
  value text
);
alter table app_config enable row level security;
-- No one needs client-side access to this — only server-side (postgres
-- trigger, using security definer) and you via the SQL editor.
create policy "no client access" on app_config for all using (false);

-- Fill these in once you have your real Vercel URL and a secret you make up:
insert into app_config (key, value) values
  ('notify_webhook_url', 'https://REPLACE-WITH-YOUR-VERCEL-DOMAIN.vercel.app/api/notify-assignment'),
  ('notify_webhook_secret', 'REPLACE-WITH-A-RANDOM-SECRET')
on conflict (key) do nothing;

create extension if not exists pg_net;

create or replace function notify_case_assignment() returns trigger as $$
declare
  v_webhook_url text;
  v_webhook_secret text;
begin
  select value into v_webhook_url from app_config where key = 'notify_webhook_url';
  select value into v_webhook_secret from app_config where key = 'notify_webhook_secret';
  if v_webhook_url is null or v_webhook_url like '%REPLACE-WITH%' then
    return new; -- not configured yet — skip quietly rather than error
  end if;

  -- New chat just auto-assigned to a volunteer
  if (TG_OP = 'INSERT' and new.assigned_to is not null) then
    perform net.http_post(
      url := v_webhook_url,
      body := jsonb_build_object('profile_id', new.assigned_to, 'case_ref', new.case_ref, 'role', 'volunteer'),
      headers := jsonb_build_object('Content-Type','application/json','x-webhook-secret', v_webhook_secret)
    );
  end if;

  -- A counsellor was just confirmed on a case (via approval or direct admin assignment)
  if (TG_OP = 'UPDATE' and new.assigned_counsellor is not null
      and new.assigned_counsellor is distinct from old.assigned_counsellor) then
    perform net.http_post(
      url := v_webhook_url,
      body := jsonb_build_object('profile_id', new.assigned_counsellor, 'case_ref', new.case_ref, 'role', 'counsellor'),
      headers := jsonb_build_object('Content-Type','application/json','x-webhook-secret', v_webhook_secret)
    );
  end if;

  return new;
end;
$$ language plpgsql security definer;

create trigger trg_notify_case_assignment
  after insert or update on cases
  for each row execute function notify_case_assignment();

-- ============================================================
-- GENDER FIELD ON INTAKE
-- ============================================================
alter table cases add column if not exists gender text;

-- start_conversation's signature is changing (new p_gender param), so the
-- old 5-argument version needs to be dropped explicitly first — CREATE OR
-- REPLACE with a different parameter list creates a second overloaded
-- function instead of truly replacing the old one.
drop function if exists start_conversation(text, text, text, text, text);

create or replace function start_conversation(
  p_name text,
  p_gender text,
  p_location text,
  p_its_number text,
  p_problem_category text,
  p_first_message text
)
returns table(out_access_code text, out_case_ref text) as $$
declare
  v_code text;
  v_case_id uuid;
  v_case_ref text;
  v_assignee uuid;
begin
  select p.id into v_assignee
  from profiles p
  where p.role = 'volunteer' and p.is_active = true and p.is_away = false
  order by (
    select count(*) from cases c
    where c.assigned_to = p.id and c.status not in ('resolved','closed')
  ) asc
  limit 1;

  v_code := generate_access_code();
  while exists (select 1 from cases where access_code = v_code) loop
    v_code := generate_access_code();
  end loop;

  insert into cases (
    alias, note, source, status, severity, assigned_to, access_code,
    seeker_name, gender, seeker_location, its_number, problem_category
  )
  values (
    coalesce(p_name, 'Anonymous conversation'), p_first_message, 'chat', 'new', 'standard', v_assignee, v_code,
    p_name, p_gender, p_location, p_its_number, p_problem_category
  )
  returning id, case_ref into v_case_id, v_case_ref;

  insert into case_messages (case_id, sender_type, body)
  values (v_case_id, 'seeker', p_first_message);

  return query select v_code, v_case_ref;
end;
$$ language plpgsql security definer;
-- ============================================================
-- COUNSELLOR SELF-CLAIM (no volunteer approval needed)
-- ============================================================
-- During the first 24 hours a case sits in the open queue, any counsellor
-- can take it up directly — first one to successfully claim it wins. The
-- WHERE clause (status = 'pending_counsellor' and assigned_counsellor is
-- null) is what makes this race-safe: if two counsellors click at the same
-- instant, Postgres serializes the two UPDATEs on that row — whichever
-- commits first flips the status, so the second one's WHERE clause no
-- longer matches and it cleanly returns false instead of double-assigning.
--
-- This supersedes the old request/approve flow for the first 24 hours —
-- request_case/approve_counsellor_request/decline_counsellor_request and
-- the counsellor_case_requests table are left in place (harmless, unused)
-- rather than dropped, in case you want an audit trail or want to bring
-- back an approval step later.
create or replace function claim_case_as_counsellor(p_case_id uuid, p_counsellor_id uuid)
returns boolean as $$
declare
  v_counsellor_name text;
  v_claimed boolean := false;
begin
  update cases
  set assigned_counsellor = p_counsellor_id, status = 'assigned'
  where id = p_case_id and status = 'pending_counsellor' and assigned_counsellor is null;

  get diagnostics v_claimed = row_count;
  if not v_claimed then
    return false; -- someone else already claimed it, or it's no longer open
  end if;

  select full_name into v_counsellor_name from profiles where id = p_counsellor_id;

  insert into case_messages (case_id, sender_type, body)
  values (p_case_id, 'system', v_counsellor_name || ' has been assigned to you. She will connect with you shortly.');

  return true;
end;
$$ language plpgsql security definer;
-- ============================================================
-- SEEKER PHONE + ESCALATION HANDOFF FORM (counsellors stop seeing the
-- live chat entirely)
-- ============================================================
-- Counsellors were never meant to read the live seeker<->volunteer chat —
-- once a case is escalated, all further contact happens outside this app
-- (a call/WhatsApp), which is exactly why she needs the seeker's phone
-- number. What she works from instead is a structured handoff: the
-- intake details plus a one-time written summary the volunteer provides
-- at the moment of escalation (`escalation_note`), never the ongoing
-- message thread. Her own progress notes after that live in
-- `case_updates`, same as the rest of the platform.

alter table cases add column if not exists seeker_phone text;
alter table cases add column if not exists escalation_note text;

-- start_conversation gets a new p_phone parameter, right after p_gender.
-- Changing the argument list creates an overload rather than replacing
-- the function, so the previous 6-arg version must be dropped explicitly.
drop function if exists start_conversation(text, text, text, text, text, text);

create or replace function start_conversation(
  p_name text,
  p_gender text,
  p_phone text,
  p_location text,
  p_its_number text,
  p_problem_category text,
  p_first_message text
)
returns table(out_access_code text, out_case_ref text) as $$
declare
  v_code text;
  v_case_id uuid;
  v_case_ref text;
  v_assignee uuid;
begin
  select p.id into v_assignee
  from profiles p
  where p.role = 'volunteer' and p.is_active = true and p.is_away = false
  order by (
    select count(*) from cases c
    where c.assigned_to = p.id and c.status not in ('resolved','closed')
  ) asc
  limit 1;

  v_code := generate_access_code();
  while exists (select 1 from cases where access_code = v_code) loop
    v_code := generate_access_code();
  end loop;

  insert into cases (
    alias, note, source, status, severity, assigned_to, access_code,
    seeker_name, gender, seeker_phone, seeker_location, its_number, problem_category
  )
  values (
    coalesce(p_name, 'Anonymous conversation'), p_first_message, 'chat', 'new', 'standard', v_assignee, v_code,
    p_name, p_gender, p_phone, p_location, p_its_number, p_problem_category
  )
  returning id, case_ref into v_case_id, v_case_ref;

  insert into case_messages (case_id, sender_type, body)
  values (v_case_id, 'seeker', p_first_message);

  return query select v_code, v_case_ref;
end;
$$ language plpgsql security definer;

-- escalate_case_to_counsellor_queue now takes the volunteer's write-up —
-- this text is what a counsellor actually sees, frozen at the moment of
-- escalation, instead of the live chat.
create or replace function escalate_case_to_counsellor_queue(p_case_id uuid, p_actor_id uuid, p_summary text)
returns boolean as $$
begin
  update cases
  set status = 'pending_counsellor',
      consent_given_at = now(),
      escalated_at = now(),
      escalation_note = p_summary
  where id = p_case_id
    and status not in ('assigned','resolved','closed');

  return found;
end;
$$ language plpgsql security definer;

-- Counsellors no longer get any access to case_messages — replaces the
-- two policies added earlier in this file. They work entirely from the
-- escalation form (cases columns) and their own case_updates instead.
drop policy if exists "counsellor reads messages on own case" on case_messages;
drop policy if exists "counsellor sends messages on own case" on case_messages;

-- The original case_updates policies only check assigned_to (the
-- volunteer field) — a counsellor working a chat-sourced case (linked via
-- assigned_counsellor instead) could never actually read or add her own
-- progress notes without this.
create policy "counsellor reads updates on own case" on case_updates
  for select using (
    exists (select 1 from cases c where c.id = case_updates.case_id and c.assigned_counsellor = auth.uid())
  );
create policy "counsellor adds updates on own case" on case_updates
  for insert with check (
    exists (select 1 from cases c where c.id = case_updates.case_id and c.assigned_counsellor = auth.uid())
  );

-- ============================================================
-- INTAKE SIMPLIFIED: PROBLEM CATEGORY ONLY, EVERYTHING ELSE
-- COLLECTED NATURALLY BY THE VOLUNTEER DURING THE CHAT
-- ============================================================
-- The upfront form (name/gender/location/phone/ITS number/first message)
-- was creating friction right at the point a woman is reaching out. She
-- now only picks a problem category before landing straight in the live
-- chat — no first message captured at creation either; her opening line
-- becomes an ordinary chat message via the existing send_message_as_seeker,
-- same as every message after it.
--
-- Gender is dropped from intake entirely rather than made volunteer-filled
-- like the rest — the round-robin assignment below was already gender-blind
-- (it never filtered by gender), so this was purely a display field with no
-- effect on routing.
--
-- name/location/phone/ITS number/problem_category all stay as columns —
-- they're just null until a volunteer fills them in via the dashboard as
-- she learns them (existing "volunteers update cases" RLS policy already
-- permits this, no new policy needed).
--
-- Defensively drops every historical signature this function has had, so
-- this runs cleanly regardless of which version is currently live.
drop function if exists start_conversation(text);
drop function if exists start_conversation(text, text, text, text, text);
drop function if exists start_conversation(text, text, text, text, text, text);
drop function if exists start_conversation(text, text, text, text, text, text, text);

create or replace function start_conversation(p_problem_category text)
returns table(out_access_code text, out_case_ref text) as $$
declare
  v_code text;
  v_case_id uuid;
  v_case_ref text;
  v_assignee uuid;
begin
  select p.id into v_assignee
  from profiles p
  where p.role = 'volunteer' and p.is_active = true and p.is_away = false
  order by (
    select count(*) from cases c
    where c.assigned_to = p.id and c.status not in ('resolved','closed')
  ) asc
  limit 1;

  v_code := generate_access_code();
  while exists (select 1 from cases where access_code = v_code) loop
    v_code := generate_access_code();
  end loop;

  -- note is not-null, and there's no first message to put there anymore —
  -- the problem category is a reasonable placeholder until a volunteer
  -- adds real context via case_updates.
  insert into cases (
    alias, note, source, status, severity, assigned_to, access_code, problem_category
  )
  values (
    'Anonymous conversation', coalesce(p_problem_category, 'Not specified'), 'chat', 'new', 'standard',
    v_assignee, v_code, p_problem_category
  )
  returning id, case_ref into v_case_id, v_case_ref;

  return query select v_code, v_case_ref;
end;
$$ language plpgsql security definer;

-- ============================================================
-- get_conversation: fix for the simplified intake above
-- ============================================================
-- A freshly-started conversation now has zero messages (no more
-- first-message-at-creation), but this function used a plain `join` against
-- case_messages — meaning a brand new conversation with no messages yet
-- returned NO ROWS AT ALL, which the chat page reads as "code not found"
-- right after someone just created that exact code. Switched to a left
-- join so the case's own info (status/severity/who's assigned) always
-- comes back, with message fields simply null until a first message exists.
--
-- Also added two columns the frontend already expects but never actually
-- got: `assigned_role` (chat.html has always read this to show "Speaking
-- with a volunteer" vs "a counsellor", silently falling back to "Waiting
-- for a volunteer" every time since this column never existed here) and
-- `audio_path` (needed for voice-message playback — may already exist on
-- whatever version is actually live, but wasn't reflected in this file).
drop function if exists get_conversation(text);

create or replace function get_conversation(p_access_code text)
returns table(
  case_ref text, status case_status, severity case_severity,
  assigned_name text, assigned_role text,
  message_id uuid, sender_type message_sender, body text, sent_at timestamptz, audio_path text
) as $$
begin
  return query
  select c.case_ref, c.status, c.severity, p.full_name,
         case when c.assigned_counsellor is not null then 'counsellor'
              when c.assigned_to is not null then 'volunteer'
              else null end,
         m.id, m.sender_type, m.body, m.created_at, m.audio_path
  from cases c
  left join profiles p on p.id = coalesce(c.assigned_counsellor, c.assigned_to)
  left join case_messages m on m.case_id = c.id
  where c.access_code = p_access_code
  order by m.created_at asc nulls last;
end;
$$ language plpgsql security definer;

-- ============================================================
-- Pending signups need a way to be declined, not just activated
-- ============================================================
-- Until now, a pending /join signup could only ever be activated (as a
-- volunteer or media manager) — there was no way to distinguish "declined"
-- from "not yet reviewed," so a spam or mistaken signup would sit in
-- Pending Approvals forever with no way to resolve it.
alter table profiles add column if not exists declined boolean not null default false;

-- ============================================================
-- Typing indicator for the seeker's chat
-- ============================================================
-- A simple staleness-based timestamp rather than a realtime broadcast —
-- this page already polls every 6s instead of using Supabase Realtime
-- (anonymous seekers have no RLS permission to subscribe to case_messages
-- directly), so a typing indicator with the same lag stays consistent
-- with everything else here rather than adding a whole separate realtime
-- layer for one feature. Staff's reply box bumps this (debounced) while
-- she's typing; the seeker's page shows "…is typing" if it's recent, and
-- it naturally goes stale — no separate "stopped typing" event needed.
alter table cases add column if not exists staff_typing_at timestamptz;

-- ============================================================
-- Reverse typing indicator: staff seeing when SHE is typing
-- ============================================================
-- Same staleness-based approach as staff_typing_at above, but she's
-- anonymous with no direct UPDATE permission on `cases` — everything she
-- does goes through a security-definer function, so this needs its own
-- RPC rather than a plain client-side update like staff use.
alter table cases add column if not exists seeker_typing_at timestamptz;

create or replace function ping_seeker_typing(p_access_code text)
returns void as $$
begin
  update cases set seeker_typing_at = now() where access_code = p_access_code;
end;
$$ language plpgsql security definer;

drop function if exists get_conversation(text);

create or replace function get_conversation(p_access_code text)
returns table(
  case_ref text, status case_status, severity case_severity,
  assigned_name text, assigned_role text,
  message_id uuid, sender_type message_sender, body text, sent_at timestamptz, audio_path text,
  staff_typing_at timestamptz
) as $$
begin
  return query
  select c.case_ref, c.status, c.severity, p.full_name,
         case when c.assigned_counsellor is not null then 'counsellor'
              when c.assigned_to is not null then 'volunteer'
              else null end,
         m.id, m.sender_type, m.body, m.created_at, m.audio_path,
         c.staff_typing_at
  from cases c
  left join profiles p on p.id = coalesce(c.assigned_counsellor, c.assigned_to)
  left join case_messages m on m.case_id = c.id
  where c.access_code = p_access_code
  order by m.created_at asc nulls last;
end;
$$ language plpgsql security definer;
-- ============================================================================
-- ==========  RECONSTRUCTED SECTION — NOT VERIFIED AGAINST LIVE DB  ==========
-- ============================================================================
-- Everything above this line is your original schema.sql, byte-for-byte.
-- Everything below is reconstructed by reverse-engineering the exact RPC
-- calls, column names, and RLS-dependent behaviour in the frontend
-- (dashboard-volunteer.html, dashboard-counsellor.html, dashboard-admin.html,
-- chat.html). It is NOT a pull from the live Supabase project — treat it as
-- a best-effort rebuild to diff against the real thing, not a guaranteed
-- match. Run each block against a staging copy first if possible.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. SENIOR VOLUNTEER ROLE
-- ----------------------------------------------------------------------------
-- Confirmed live via: dashboard.html routes it to /dashboard-volunteer;
-- ALLOWED_ROLES = ['volunteer','super_volunteer'] gate in dashboard-volunteer.html;
-- shown in UI as "Senior Volunteer".
alter type user_role add value if not exists 'super_volunteer';

-- ----------------------------------------------------------------------------
-- 2. STAFF DIRECTORY READ ON PROFILES  (previously undocumented gap)
-- ----------------------------------------------------------------------------
-- dashboard-volunteer.html's loadVolunteerList()/loadCounsellorList() populate
-- dropdowns (e.g. "choose a senior volunteer to transfer to") by reading OTHER
-- staff members' profile rows. The existing policies ("own profile",
-- "public counsellor listing", "admin manages profiles") do not cover this —
-- a plain volunteer has no documented way to see a colleague's row. This adds
-- the minimum needed: any logged-in staff member can see every staff profile.
create policy "staff reads team directory" on profiles
  for select using (current_role_name() in ('volunteer','super_volunteer','counsellor','admin'));

-- ----------------------------------------------------------------------------
-- 3. SENIOR VOLUNTEER PARITY WITH VOLUNTEER (cases / case_updates / case_messages / counsellor_case_requests)
-- ----------------------------------------------------------------------------
-- The existing policies check current_role_name() in ('volunteer','admin')
-- in several places. Rather than dropping and rewriting those (higher risk
-- on a live table), this adds supplementary policies granting the same
-- access to 'super_volunteer', matching how the file already layers new
-- policies on top of old ones elsewhere (e.g. "counsellors browse pending queue").

create policy "super volunteers see all cases" on cases
  for select using (current_role_name() = 'super_volunteer');
create policy "super volunteers insert cases" on cases
  for insert with check (current_role_name() = 'super_volunteer');
create policy "super volunteers update cases" on cases
  for update using (current_role_name() = 'super_volunteer');

create policy "super volunteer reads updates" on case_updates
  for select using (
    exists (select 1 from cases c where c.id = case_updates.case_id)
    and current_role_name() = 'super_volunteer'
  );
create policy "super volunteer adds updates" on case_updates
  for insert with check (current_role_name() = 'super_volunteer');

create policy "super volunteer reads messages" on case_messages
  for select using (current_role_name() = 'super_volunteer');
create policy "super volunteer sends messages" on case_messages
  for insert with check (
    sender_type = 'volunteer' and current_role_name() = 'super_volunteer'
  );

create policy "super volunteer reads requests" on counsellor_case_requests
  for select using (current_role_name() = 'super_volunteer');
create policy "super volunteer responds to requests" on counsellor_case_requests
  for update using (current_role_name() = 'super_volunteer');

-- ----------------------------------------------------------------------------
-- 4. CASE TRANSFER TO / FROM A SENIOR VOLUNTEER
-- ----------------------------------------------------------------------------
-- Confirmed exact behaviour from dashboard-volunteer.html's renderConversationThread:
--   const currentHandlerId = c.transferred_to || c.assigned_to;
--   const isCurrentHandler = currentUser.role==='admin' || currentHandlerId===currentUser.id;
--   const canReply = (isOwnerSide && isCurrentHandler) || isMyCounsellorCase;
-- This proves: assigned_to (the original volunteer) is NEVER changed by a
-- transfer. Only `transferred_to` is set/cleared. Everyone on the owner side
-- (volunteer/super_volunteer/admin) can still SELECT the case throughout —
-- reply-gating is enforced client-side only (per the file's existing pattern
-- of not restricting staff writes at the RLS layer), so this reconstruction
-- does the same rather than inventing stricter backend enforcement that
-- doesn't match how the rest of the schema behaves.

alter table cases add column if not exists transferred_to uuid references profiles(id);
alter table cases add column if not exists transferred_at timestamptz;

-- ---------- volunteer/super_volunteer/admin transfers a case to a senior volunteer ----------
create or replace function transfer_case_to_lead(p_case_id uuid, p_actor_id uuid, p_lead_id uuid)
returns boolean as $$
begin
  update cases
  set transferred_to = p_lead_id, transferred_at = now()
  where id = p_case_id
    and transferred_to is null
    and status not in ('resolved','closed');

  return found;
end;
$$ language plpgsql security definer;

-- ---------- the senior volunteer currently holding it hands it back ----------
create or replace function transfer_case_back(p_case_id uuid, p_actor_id uuid)
returns boolean as $$
begin
  update cases
  set transferred_to = null
  where id = p_case_id
    and transferred_to = p_actor_id;

  return found;
end;
$$ language plpgsql security definer;

-- ---------- push notification on transfer ----------
-- The UI shows "Transferred — she has been notified", implying the same FCM
-- push flow as regular assignment. The existing trigger only fires on INSERT
-- (new case) and on assigned_counsellor changing — it does not cover
-- transferred_to changing. This extends it. NOT confirmed against the live
-- trigger definition; if the real one differs, this create-or-replace will
-- overwrite it, so diff carefully before running on production.
create or replace function notify_case_assignment() returns trigger as $$
declare
  v_webhook_url text;
  v_webhook_secret text;
  v_counsellor_id uuid;
begin
  select value into v_webhook_url from app_config where key = 'notify_webhook_url';
  select value into v_webhook_secret from app_config where key = 'notify_webhook_secret';
  if v_webhook_url is null or v_webhook_url like '%REPLACE-WITH%' then
    return new;
  end if;

  if (TG_OP = 'INSERT' and new.assigned_to is not null) then
    perform net.http_post(
      url := v_webhook_url,
      body := jsonb_build_object('profile_id', new.assigned_to, 'case_ref', new.case_ref, 'role', 'volunteer'),
      headers := jsonb_build_object('Content-Type','application/json','x-webhook-secret', v_webhook_secret)
    );
  end if;

  if (TG_OP = 'UPDATE' and new.assigned_counsellor is not null
      and new.assigned_counsellor is distinct from old.assigned_counsellor) then
    perform net.http_post(
      url := v_webhook_url,
      body := jsonb_build_object('profile_id', new.assigned_counsellor, 'case_ref', new.case_ref, 'role', 'counsellor'),
      headers := jsonb_build_object('Content-Type','application/json','x-webhook-secret', v_webhook_secret)
    );
  end if;

  -- Case just entered the open counsellor queue (escalate_case_to_counsellor_queue
  -- sets status = 'pending_counsellor' but never touches assigned_counsellor,
  -- since it's not assigned to anyone specific yet — first-come claim). The
  -- block above only fires once someone actually claims it, so until now no
  -- one was told a case was waiting at all; a counsellor only found out by
  -- happening to check the queue herself. Notify every active counsellor
  -- once, at the moment of escalation. Guarded on the status *transition*
  -- (old.status wasn't already pending_counsellor) so this doesn't refire
  -- on every later edit while the case sits in the queue.
  if (TG_OP = 'UPDATE' and new.status = 'pending_counsellor'
      and old.status is distinct from 'pending_counsellor') then
    for v_counsellor_id in
      select id from profiles where role = 'counsellor' and is_active = true and is_away = false
    loop
      perform net.http_post(
        url := v_webhook_url,
        body := jsonb_build_object('profile_id', v_counsellor_id, 'case_ref', new.case_ref, 'role', 'counsellor'),
        headers := jsonb_build_object('Content-Type','application/json','x-webhook-secret', v_webhook_secret)
      );
    end loop;
  end if;

  -- NEW: case transferred to a senior volunteer
  if (TG_OP = 'UPDATE' and new.transferred_to is not null
      and new.transferred_to is distinct from old.transferred_to) then
    perform net.http_post(
      url := v_webhook_url,
      body := jsonb_build_object('profile_id', new.transferred_to, 'case_ref', new.case_ref, 'role', 'volunteer'),
      headers := jsonb_build_object('Content-Type','application/json','x-webhook-secret', v_webhook_secret)
    );
  end if;

  return new;
end;
$$ language plpgsql security definer;
-- (trigger trg_notify_case_assignment already exists and points at this
-- function name, so no need to recreate the trigger itself.)

-- ----------------------------------------------------------------------------
-- 5. VOICE MESSAGES FROM THE SEEKER
-- ----------------------------------------------------------------------------
-- get_conversation already selects m.audio_path, but case_messages never
-- actually got that column added anywhere in the original file — this closes
-- that gap. chat.html uploads the recording to a 'voice-notes' storage
-- bucket first, then calls send_voice_message_as_seeker with the path.

alter table case_messages add column if not exists audio_path text;

insert into storage.buckets (id, name, public)
values ('voice-notes', 'voice-notes', false)
on conflict (id) do nothing;

-- The seeker is anonymous (no auth.uid()), so — unlike counsellor-documents —
-- there's no user id to scope the folder to. This allows any anon upload into
-- the bucket; the effective secrecy comes from the unguessable folder name
-- (currentAccessCode) that chat.html uses as the path prefix, same trust
-- model as the access_code itself.
create policy "public uploads voice notes" on storage.objects
  for insert with check (bucket_id = 'voice-notes');

-- Staff (any role) can read voice notes for playback in the dashboards.
create policy "staff reads voice notes" on storage.objects
  for select using (
    bucket_id = 'voice-notes'
    and current_role_name() in ('volunteer','super_volunteer','counsellor','admin')
  );

create or replace function send_voice_message_as_seeker(p_access_code text, p_storage_path text)
returns boolean as $$
declare
  v_case_id uuid;
begin
  select id into v_case_id from cases where access_code = p_access_code;
  if v_case_id is null then
    return false;
  end if;

  insert into case_messages (case_id, sender_type, body, audio_path)
  values (v_case_id, 'seeker', '[Voice message]', p_storage_path);

  update cases set updated_at = now(), seeker_typing_at = null where id = v_case_id;
  return true;
end;
$$ language plpgsql security definer;

-- get_conversation needs to return transferred_to-aware handler info too
-- (assigned_name/assigned_role currently only look at assigned_counsellor/
-- assigned_to, never transferred_to — meaning a seeker's chat header would
-- still show the original volunteer's name even after a transfer). Not
-- confirmed this gap exists live, but it follows directly from the transfer
-- feature above, so included for completeness.
drop function if exists get_conversation(text);

create or replace function get_conversation(p_access_code text)
returns table(
  case_ref text, status case_status, severity case_severity,
  assigned_name text, assigned_role text,
  message_id uuid, sender_type message_sender, body text, sent_at timestamptz, audio_path text,
  staff_typing_at timestamptz
) as $$
begin
  return query
  select c.case_ref, c.status, c.severity, p.full_name,
         case when c.assigned_counsellor is not null then 'counsellor'
              else 'volunteer' end,
         m.id, m.sender_type, m.body, m.created_at, m.audio_path,
         c.staff_typing_at
  from cases c
  left join profiles p on p.id = coalesce(c.assigned_counsellor, c.transferred_to, c.assigned_to)
  left join case_messages m on m.case_id = c.id
  where c.access_code = p_access_code
  order by m.created_at asc nulls last;
end;
$$ language plpgsql security definer;

-- ----------------------------------------------------------------------------
-- 6. ARAZ → AUTO-ASSIGN TO A SENIOR VOLUNTEER (per your last request)
-- ----------------------------------------------------------------------------
-- Senior volunteers rejoin the normal round-robin for every category EXCEPT
-- "Araz" (exact token — distinct from the separate "Dua & Istirshaadan Araz"
-- checkbox), which skips round-robin and goes straight to the
-- least-loaded active super_volunteer, falling back to the normal pool if
-- none is available.

create or replace function start_conversation(p_problem_category text)
returns table(out_access_code text, out_case_ref text) as $$
declare
  v_code text;
  v_case_id uuid;
  v_case_ref text;
  v_assignee uuid;
  v_is_araz boolean;
begin
  v_is_araz := 'Araz' = any(string_to_array(coalesce(p_problem_category, ''), ', '));

  -- FOR UPDATE SKIP LOCKED (not just SELECT ... ORDER BY count LIMIT 1):
  -- without this, concurrent calls each read the same "currently least
  -- busy" count before any of them commit, so a burst of simultaneous
  -- signups (e.g. launch-day traffic) could all pick the *same* volunteer
  -- and stack a dozen cases on her at once instead of spreading out. This
  -- locks the picked profile row for the rest of this transaction, so a
  -- second concurrent call skips it and picks the next-least-busy one
  -- instead — the standard "SELECT FOR UPDATE SKIP LOCKED" queue pattern.
  if v_is_araz then
    select p.id into v_assignee
    from profiles p
    where p.role = 'super_volunteer' and p.is_active = true and p.is_away = false
    order by (
      select count(*) from cases c
      where c.assigned_to = p.id and c.status not in ('resolved','closed')
    ) asc
    for update skip locked
    limit 1;
  end if;

  if v_assignee is null then
    select p.id into v_assignee
    from profiles p
    where p.role in ('volunteer','super_volunteer') and p.is_active = true and p.is_away = false
    order by (
      select count(*) from cases c
      where c.assigned_to = p.id and c.status not in ('resolved','closed')
    ) asc
    for update skip locked
    limit 1;
  end if;

  v_code := generate_access_code();
  while exists (select 1 from cases where access_code = v_code) loop
    v_code := generate_access_code();
  end loop;

  insert into cases (
    alias, note, source, status, severity, assigned_to, access_code, problem_category
  )
  values (
    'Anonymous conversation', coalesce(p_problem_category, 'Not specified'), 'chat', 'new', 'standard',
    v_assignee, v_code, p_problem_category
  )
  returning id, case_ref into v_case_id, v_case_ref;

  return query select v_code, v_case_ref;
end;
$$ language plpgsql security definer;
-- ============================================================================
-- ==================  IMPACT COUNTER (homepage feature)  =====================
-- ============================================================================
-- This part IS newly built by us (not reconstructed guesswork like the
-- section above it) — added for the "women helped" live counter on the
-- public homepage. Safe to run directly.
-- ============================================================================

-- ============================================================
-- PUBLIC "WOMEN HELPED" IMPACT COUNTER
-- ============================================================
-- Design recap (per discussion):
--   - Counts every real chat conversation ever started — i.e. every row
--     in `cases` with source = 'chat' (created by start_conversation()).
--     Manually-logged volunteer cases (source = 'manual') do NOT count.
--   - No baseline offset — starts from the real number, 0 if the table
--     is empty.
--   - No test/spam exclusion — counts everything, kept simple.
--   - True realtime: pushes a live "+1" to the homepage the instant a
--     new conversation starts, via Supabase's Broadcast-from-Database
--     (realtime.send), NOT postgres_changes.
--
-- Why NOT postgres_changes: `cases` is fully RLS-locked to staff (see
-- "volunteers see all cases" etc. in schema.sql) — a public/anon
-- subscriber would receive nothing, or you'd have to loosen RLS on a
-- table that holds DV/self-harm disclosures, which is not acceptable.
-- realtime.send() instead sends a bare, contentless event ('a new
-- conversation happened') with zero row data attached, so nothing
-- sensitive ever reaches the public homepage.
-- ============================================================

-- ---------- 1. Public, read-only count (no row data exposed) ----------
create or replace function get_conversations_helped_count()
returns bigint as $$
  select count(*) from cases where source = 'chat';
$$ language sql stable security definer;

-- security definer bypasses RLS internally, but this only ever returns
-- a single integer — never exposes any case fields. Grant to anon so the
-- public homepage (using the anon key, no login) can call it.
grant execute on function get_conversations_helped_count() to anon, authenticated;

-- ---------- 2. Realtime ping on every new conversation ----------
create or replace function broadcast_new_conversation() returns trigger as $$
begin
  if new.source = 'chat' then
    perform realtime.send(
      jsonb_build_object('event', 'new_conversation'),
      'new_conversation',        -- event name
      'public:conversations-counter',  -- channel/topic name
      false                        -- private = false: no Realtime Authorization
                                    -- policy needed, anon key can subscribe directly.
                                    -- Safe because the payload carries no row data.
    );
  end if;
  return new;
end;
$$ language plpgsql security definer;

create trigger trg_broadcast_new_conversation
  after insert on cases
  for each row execute function broadcast_new_conversation();

-- ============================================================
-- SETUP NOTE (outside this file, needs manual confirmation):
-- Supabase Realtime must be enabled for this project for
-- realtime.send()/broadcast to work at all. If the project has ever
-- been paused, or Realtime was toggled off, re-check it in the Supabase
-- dashboard under Project Settings → API → Realtime before relying on
-- this going live automatically.
-- ============================================================
-- ============================================================================
-- ==============  7. ARAZ RETIRED — ZAINAB REJOINS ROUND-ROBIN  ==============
-- ============================================================================
-- Supersedes section 6 above. The "Araz" and "Dua & Istirshaadan Araz"
-- options have been removed from the intake picker (chat.html) and from the
-- PROBLEM_CATEGORIES list the dashboards use, so the special-case branch that
-- routed an "Araz" conversation straight to the least-loaded senior volunteer
-- no longer has any trigger — and more to the point, it should no longer
-- exist: senior volunteers (Zainab included) now take cases through the exact
-- same round-robin as every other active volunteer, for every category.
--
-- Note this only changes AUTOMATIC intake routing. Everything else about the
-- senior volunteer role is untouched and still works:
--   - transfer_case_to_lead / transfer_case_back (manual escalation to her)
--   - the "Transferred to Me" tab in her dashboard
--   - all the super_volunteer RLS policies in section 3
-- So a volunteer who wants Zainab specifically on a case still hands it to
-- her deliberately; she just isn't force-fed a whole category any more.
--
-- Running this on a live DB is safe: same function name, same single text
-- argument, same return shape, so nothing downstream (chat.html's
-- sb.rpc('start_conversation', { p_problem_category: problem })) changes.
-- Existing cases already tagged "Araz" keep their value and their current
-- assignee — this only affects conversations started from now on.
-- ============================================================================

create or replace function start_conversation(p_problem_category text)
returns table(out_access_code text, out_case_ref text) as $$
declare
  v_code text;
  v_case_id uuid;
  v_case_ref text;
  v_assignee uuid;
begin
  -- Single, unconditional round-robin over the whole active owner-side pool.
  -- 'super_volunteer' sits in this list exactly like 'volunteer' does, which
  -- is what "Zainab gets assigned normally like everyone else" means in
  -- practice — she's picked when she's the least busy, and skipped when
  -- she's away or inactive, same as anyone.
  --
  -- FOR UPDATE SKIP LOCKED (kept from the previous version): without it,
  -- concurrent calls each read the same "currently least busy" count before
  -- any of them commit, so a burst of simultaneous signups could all pick the
  -- same volunteer and stack a dozen cases on her at once. This locks the
  -- picked profile row for the rest of the transaction, so a second
  -- concurrent call skips it and takes the next-least-busy one instead.
  select p.id into v_assignee
  from profiles p
  where p.role in ('volunteer','super_volunteer')
    and p.is_active = true
    and p.is_away = false
  order by (
    select count(*) from cases c
    where c.assigned_to = p.id and c.status not in ('resolved','closed')
  ) asc
  for update skip locked
  limit 1;

  v_code := generate_access_code();
  while exists (select 1 from cases where access_code = v_code) loop
    v_code := generate_access_code();
  end loop;

  insert into cases (
    alias, note, source, status, severity, assigned_to, access_code, problem_category
  )
  values (
    'Anonymous conversation', coalesce(p_problem_category, 'Not specified'), 'chat', 'new', 'standard',
    v_assignee, v_code, p_problem_category
  )
  returning id, case_ref into v_case_id, v_case_ref;

  return query select v_code, v_case_ref;
end;
$$ language plpgsql security definer;
-- ============================================================================
-- ============  8. DEACTIVATE / REACTIVATE — REAL SIGN-IN BLOCK  =============
-- ============================================================================
-- This section IS newly built by us for this request (not reconstructed
-- guesswork) — safe to run directly, additive only, nothing dropped.
--
-- Two independent problems, both required to make "Deactivate" actually do
-- what it says:
--
-- (a) profiles.is_active alone was never checked by RLS. current_role_name()
--     — the function nearly every policy in this file relies on — only ever
--     looked at `role`, never `is_active`. So a deactivated person holding
--     an already-issued, unexpired session could keep reading/writing
--     everything their role allowed at the database level, regardless of
--     what any dashboard's UI gate showed her. Fixed by having
--     current_role_name() return null once is_active is false, which makes
--     every policy built on top of it (current_role_name() = 'admin',
--     current_role_name() in (...), etc.) evaluate false automatically —
--     no need to touch each individual policy.
--
-- (b) Actually preventing sign-in at all (not just cutting off an existing
--     session) requires banning the Supabase Auth user via the Admin API
--     (auth.admin.updateUserById + ban_duration), which needs the
--     service-role key — done in api/set-user-active.js, server-side only,
--     same pattern as api/delete-user.js. deactivated_at here is just a
--     timestamp so Manage Team can tell "genuinely deactivated" apart from
--     "brand new signup still waiting for first approval" (both currently
--     have is_active = false, but mean very different things).
-- ============================================================================

-- ---------- (a) is_active-aware role check ----------
create or replace function current_role_name() returns user_role as $$
  select role from profiles where id = auth.uid() and is_active = true;
$$ language sql stable security definer;

-- ---------- (b) tracks when (and that) a real deactivation happened ----------
-- Distinct from is_active=false on a freshly-signed-up, never-yet-approved
-- profile — that case has deactivated_at still null. Only api/set-user-active.js
-- sets/clears this.
alter table profiles add column if not exists deactivated_at timestamptz;
-- ============================================================================
-- ==========  9. WHATSAPP INTERIM — 3 VOLUNTEER NUMBERS, ROUND-ROBIN  ========
-- ============================================================================
-- Run from this banner to the end in the Supabase SQL editor. Idempotent.
--
-- Until the official Meta helpline number exists, a woman who submits the
-- intake form is sent to WhatsApp (wa.me link) to ONE of three volunteers'
-- personal numbers, chosen by the same least-open-cases rule as before
-- (tie-break: whoever was assigned a case longest ago = true rotation).
-- The organization has accepted that this exposes those numbers.
--
-- !! EDIT THE NAME LIST BELOW if the profiles' full_name values differ. The
-- !! block raises an error (and changes nothing) unless each first name
-- !! matches exactly ONE active volunteer/senior-volunteer profile.
-- ============================================================================

alter table profiles add column if not exists whatsapp_number text;       -- digits only, with country code
alter table cases    add column if not exists seeker_consent_at timestamptz;
alter table cases    add column if not exists seeker_email text;
alter table cases    add column if not exists marital_status text;

do $$
declare
  rec record;
  n int;
begin
  for rec in
    select * from (values
      ('Zainab',  '917039055965'),
      ('Nafeesa', '917506210671'),
      ('Naquiyah','447341001992')
    ) as t(first_name, wa)
  loop
    select count(*) into n from profiles
      where role in ('volunteer','super_volunteer') and full_name ilike rec.first_name || '%';
    if n <> 1 then
      raise exception 'Expected exactly 1 volunteer profile starting with "%", found %. Edit the list in section 9.', rec.first_name, n;
    end if;
    update profiles set whatsapp_number = rec.wa
      where role in ('volunteer','super_volunteer') and full_name ilike rec.first_name || '%';
  end loop;
end $$;

-- ---------- intake + assignment, returns the assigned volunteer's number ----------
drop function if exists start_whatsapp_case(text,text,text,text,text,boolean);

create or replace function start_whatsapp_case(
  p_name text,
  p_its_number text,
  p_phone text,
  p_email text,
  p_marital_status text,
  p_location text,
  p_problem_category text,
  p_consent boolean
)
returns table(out_case_ref text, out_volunteer_first_name text, out_wa_number text) as $$
declare
  v_assignee uuid;
  v_first text;
  v_wa text;
  v_case_ref text;
  v_sev case_severity := 'standard';
begin
  if p_consent is not true then raise exception 'Consent is required'; end if;
  if coalesce(trim(p_name),'') = '' or length(p_name) > 80 then raise exception 'Invalid name'; end if;
  if p_phone is null or p_phone !~ '^\+[0-9]{8,15}$' then raise exception 'Invalid phone number'; end if;
  if coalesce(trim(p_problem_category),'') = '' or length(p_problem_category) > 600 then raise exception 'Invalid problem'; end if;
  if coalesce(trim(p_its_number),'') = '' or length(p_its_number) > 20 then raise exception 'Invalid ITS number'; end if;
  if p_email is null or p_email !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' or length(p_email) > 120 then raise exception 'Invalid email'; end if;
  if p_marital_status not in ('Single','Married','Divorced','Separated','Widowed') then raise exception 'Invalid marital status'; end if;
  if coalesce(trim(p_location),'') = '' or length(p_location) > 120 then raise exception 'Invalid place'; end if;

  if p_problem_category ilike '%Suicidal Thoughts%' or p_problem_category ilike '%Abuse or Safety Concerns%' then
    v_sev := 'high';
  end if;

  -- Preferred: not away, has a number; fewest open cases, then longest since last assignment.
  select p.id, split_part(p.full_name,' ',1), p.whatsapp_number
    into v_assignee, v_first, v_wa
  from profiles p
  where p.role in ('volunteer','super_volunteer')
    and p.is_active = true and p.is_away = false
    and p.whatsapp_number is not null
  order by
    (select count(*) from cases c where c.assigned_to = p.id and c.status not in ('resolved','closed')) asc,
    coalesce((select max(c.created_at) from cases c where c.assigned_to = p.id), 'epoch'::timestamptz) asc
  for update of p skip locked
  limit 1;

  -- Fallback: everyone with a number is away or locked — still connect her rather than turn her away.
  if v_assignee is null then
    select p.id, split_part(p.full_name,' ',1), p.whatsapp_number
      into v_assignee, v_first, v_wa
    from profiles p
    where p.role in ('volunteer','super_volunteer')
      and p.is_active = true and p.whatsapp_number is not null
    order by p.is_away asc,
      (select count(*) from cases c where c.assigned_to = p.id and c.status not in ('resolved','closed')) asc,
      coalesce((select max(c.created_at) from cases c where c.assigned_to = p.id), 'epoch'::timestamptz) asc
    limit 1;
  end if;

  if v_assignee is null then
    return query select null::text, null::text, null::text;   -- nobody available: no case created
    return;
  end if;

  insert into cases (
    alias, note, source, status, severity, assigned_to, access_code, problem_category,
    seeker_name, seeker_phone, seeker_email, marital_status, seeker_location, its_number, seeker_consent_at
  )
  values (
    trim(p_name), p_problem_category, 'chat', 'new', v_sev, v_assignee, null, p_problem_category,
    trim(p_name), p_phone, trim(p_email), p_marital_status, trim(p_location), trim(p_its_number), now()
  )
  returning case_ref into v_case_ref;

  return query select v_case_ref, v_first, v_wa;
end;
$$ language plpgsql security definer;

revoke all on function start_whatsapp_case(text,text,text,text,text,text,text,boolean) from public;
grant execute on function start_whatsapp_case(text,text,text,text,text,text,text,boolean) to anon, authenticated;

-- ---------- notes privacy fix ----------
-- The counsellor screen promises her notes are private, but this policy let her
-- read EVERY note on her case, including the volunteer's. Now: her own notes only.
drop policy if exists "counsellor reads updates on own case" on case_updates;
create policy "counsellor reads updates on own case" on case_updates
  for select using (
    author_id = auth.uid()
    and exists (select 1 from cases c where c.id = case_updates.case_id and c.assigned_counsellor = auth.uid())
  );