# SECRET35

A Thai Sherlock-style mystery game with 15 sequential cases, server-side answer validation, hints, player sessions, and an administrator control room.

## Stack
- Static HTML/CSS/JS hosted on Vercel (no Next.js)
- Supabase Postgres + Edge Function
- All challenge answers and hints stay server-side in `challenge_secrets`
- RLS enabled; browser clients have no direct table policies

## Current features
- Create an investigator profile and a 30-day session token
- Unlock cases strictly in order
- Validate answers on the server; 10 attempts/minute/player
- Three hints per case
- Claim the admin-managed secret only after all 15 cases are complete
- Admin login with an 8-hour signed token
- Admin can change the claim code, set expiry, enable/disable claims, edit cases, ban/unban/reset players, and rotate the admin password
- Claim code encrypted at rest using AES-GCM; only the hash is stored in the reward record

## Deploy

### 1. Supabase
Project: `apjoutzwhwyqcjnodezv`

Migration `003_runtime_seed.sql` has been applied and the `api` Edge Function is deployed.

In Supabase Dashboard → Edge Functions → Secrets, add:

| Name | Value |
|---|---|
| `ADMIN_PASSWORD` | A strong initial admin password (12+ characters) |
| `ADMIN_JWT_SECRET` | A random secret of at least 32 characters |

Supabase automatically provides `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` to Edge Functions. Never expose the service-role key to the browser.

After first admin login, change the password from the Control Room. The new password is stored as a salted SHA-256 hash in the private `system_settings` table. Keep `ADMIN_JWT_SECRET` unchanged; rotating it invalidates active admin sessions and makes existing encrypted claim codes unreadable.

### 2. Vercel
Connect repository `CallMeJackTH/secret35` with the repository root as the project root. The project is static; no build command is required and output directory is `public`.

After deployment, set the Supabase Edge Function secret `ALLOWED_ORIGIN` to the exact production origin (for example `https://secret35.vercel.app`) and redeploy the Edge Function if your platform requires a restart.

Routes:
- `/` — player experience
- `/admin` — administrator control room

## Tests
Run `npm test` (or `node tests/logic.test.mjs`).

## Security notes
- The public anon key is intentionally present in the static client. RLS is enabled and no public table policies are created.
- The service-role key, admin password and admin JWT secret must never be committed to GitHub or embedded in HTML.
- Player tokens are random and only SHA-256 hashes are stored in the database.
- Admin tokens expire after 8 hours.
