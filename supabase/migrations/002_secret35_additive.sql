-- Additive only. No DROP / no recreate. Safe to re-run.
-- Matches the real schema: challenges.challenge_number, *.challenge_id (uuid),
-- hint_usage.hint_level, challenge_secrets.correct_answer / accepted_answers / hints.
create table if not exists player_sessions (
  id uuid primary key default gen_random_uuid(),
  player_id uuid not null references players(id),
  token_hash text not null unique,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);
create table if not exists admin_users (
  user_id uuid primary key,           -- auth.users.id
  role text not null default 'admin' check (role in ('admin','superadmin')),
  created_at timestamptz not null default now()
);
create table if not exists claim_code_config (
  id int primary key default 1 check (id = 1),   -- singleton
  code_hash text,
  salt text,
  enabled boolean not null default false,
  expires_at timestamptz,
  updated_at timestamptz not null default now(),
  updated_by uuid
);
insert into claim_code_config (id) values (1) on conflict do nothing;

-- Duplicate-submission / duplicate-hint protection (fails only if duplicate rows already exist).
create unique index if not exists uq_progress_once on player_progress (player_id, challenge_id);
create unique index if not exists uq_hint_once on hint_usage (player_id, challenge_id, hint_level);
create index if not exists ix_attempts_rate on answer_attempts (player_id, submitted_at desc);
create unique index if not exists uq_challenge_number on challenges (challenge_number);

alter table player_sessions enable row level security;
alter table admin_users enable row level security;
alter table claim_code_config enable row level security;
-- No policies on purpose: only the service role (Edge Functions) can touch these.
