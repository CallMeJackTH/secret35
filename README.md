# SECRET35 (work in progress)

## Implemented (code written, matches your real schema)
- `002_secret35_additive.sql`: adds player_sessions, admin_users, claim_code_config (hash+salt, enabled, expiry); unique indexes on player_progress(player_id, challenge_id), hint_usage(player_id, challenge_id, hint_level), challenges(challenge_number); RLS on, no client policies. No existing table is altered.
- `supabase/functions/api`: player-create (Player ID `S35-XXXXXXXX`, hashed session token), challenges (unlocked only), submit (server-side, sequential, 10/min limit, compares against challenge_secrets.correct_answer + accepted_answers), hint (max 3 via hint_usage.hint_level), admin claim-code GET/POST (admin JWT + admin_users role, logged to admin_logs.metadata without the code).
- `public/index.html`: dark Thai UI (create player, answer, hint). Set API and ANON constants.

## Tested here
- `node tests/logic.test.mjs` PASSES (answer matching, sequential lock, claim-code validation, IDs, tokens).

## NOT verified (no Supabase access here)
- The migration and every Edge Function route have not been run.
- Assumptions to check: players.status default allows active play and uses 'banned'/'disabled' for blocks; player_progress.status accepts 'completed'; challenge_secrets.hints is a JSON array of 3 strings; accepted_answers is text[].

## NOT built yet
15 puzzles + seeding, bonus/AI Help, reward issuance, admin.html and admin operations, claim verification, ban/reset, login recovery, end-to-end tests.

## Deploy
1. Run the migration. 2. `supabase secrets set ALLOWED_ORIGIN=https://your-site.vercel.app` (SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are injected automatically). 3. `supabase functions deploy api`. 4. `insert into admin_users(user_id) values ('<auth user id>');` 5. Fill API/ANON in `public/index.html`, deploy `public/` to Vercel.
