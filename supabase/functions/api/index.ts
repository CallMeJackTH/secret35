import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import { answerMatches, canAttempt, newPlayerCode, randomToken, sha256 } from "../_shared/logic.js";

const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const db = createClient(supabaseUrl, serviceKey, { auth: { persistSession: false } });
const origin = Deno.env.get("ALLOWED_ORIGIN") ?? "*";
const cors = {
  "Access-Control-Allow-Origin": origin,
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-player-token, x-admin-jwt",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Max-Age": "86400",
  "Vary": "Origin",
};
const out = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json; charset=utf-8" } });
const jsonBody = async (req: Request) => await req.json().catch(() => ({}));
const hex = (bytes: Uint8Array) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const unb64 = (value: string) => Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
const b64url = (bytes: Uint8Array) => b64(bytes).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
const unb64url = (value: string) => unb64(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4));

async function setting(key: string) {
  const { data } = await db.from("system_settings").select("value").eq("key", key).maybeSingle();
  return data?.value ?? null;
}
async function hmacKey() {
  const secret = Deno.env.get("ADMIN_JWT_SECRET") ?? "";
  if (secret.length < 32) throw new Error("ADMIN_JWT_SECRET must contain at least 32 characters");
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function issueAdminToken() {
  const header = b64url(new TextEncoder().encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const payload = b64url(new TextEncoder().encode(JSON.stringify({ sub: "secret35-admin", role: "admin", exp: Math.floor(Date.now() / 1000) + 8 * 60 * 60 })));
  const input = `${header}.${payload}`;
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(), new TextEncoder().encode(input)));
  return `${input}.${b64url(signature)}`;
}
async function adminFrom(req: Request) {
  try {
    const token = req.headers.get("x-admin-jwt") ?? "";
    const parts = token.split(".");
    if (parts.length !== 3) return false;
    const input = `${parts[0]}.${parts[1]}`;
    const valid = await crypto.subtle.verify("HMAC", await hmacKey(), unb64url(parts[2]), new TextEncoder().encode(input));
    if (!valid) return false;
    const payload = JSON.parse(new TextDecoder().decode(unb64url(parts[1])));
    return payload.role === "admin" && payload.sub === "secret35-admin" && payload.exp > Math.floor(Date.now() / 1000);
  } catch { return false; }
}
async function sameSecret(a: string, b: string) {
  const [x, y] = await Promise.all([sha256(a), sha256(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}
async function claimAesKey() {
  const secret = Deno.env.get("ADMIN_JWT_SECRET") ?? "";
  const raw = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret + ":SECRET35:CLAIM-CODE:v1"));
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function encryptClaimCode(code: string) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await claimAesKey(), new TextEncoder().encode(code));
  return { code_ciphertext: b64(new Uint8Array(encrypted)), code_iv: b64(iv) };
}
async function decryptClaimCode(ciphertext: string, iv: string) {
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv) }, await claimAesKey(), unb64(ciphertext));
  return new TextDecoder().decode(plain);
}
async function playerFrom(req: Request) {
  const token = req.headers.get("x-player-token") ?? "";
  if (!token) return null;
  const { data: session } = await db.from("player_sessions").select("player_id,expires_at")
    .eq("token_hash", await sha256(token)).maybeSingle();
  if (!session || new Date(session.expires_at).getTime() <= Date.now()) return null;
  const { data: player } = await db.from("players").select("id,player_id,nickname,status")
    .eq("id", session.player_id).maybeSingle();
  if (!player || player.status !== "active") return null;
  await db.from("players").update({ last_active_at: new Date().toISOString() }).eq("id", player.id);
  return player;
}
type Challenge = { id: string; challenge_number: number; category: string; title: string; difficulty: string; question: string; options: { id: string; text: string }[]; evidence: Record<string, unknown> };
async function allChallenges(): Promise<Challenge[]> {
  const { data, error } = await db.from("challenges")
    .select("id,challenge_number,category,title,difficulty,question,options,evidence")
    .eq("active", true).order("challenge_number");
  if (error) throw error;
  return (data ?? []) as Challenge[];
}
async function completedIds(playerId: string) {
  const { data, error } = await db.from("player_progress").select("challenge_id")
    .eq("player_id", playerId).eq("status", "completed").not("completed_at", "is", null);
  if (error) throw error;
  return new Set((data ?? []).map((row) => row.challenge_id as string));
}
async function logAdmin(action: string, metadata: Record<string, unknown> = {}) {
  await db.from("admin_logs").insert({ action, metadata });
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  const route = new URL(req.url).pathname.split("/").filter(Boolean).pop() ?? "";
  const body = req.method === "POST" ? await jsonBody(req) : {};

  try {
    if (route === "health") return out({ ok: true, service: "SECRET35 API" });

    if (route === "admin-login" && req.method === "POST") {
      const config = await setting("secret35_admin_password");
      const password = String(body.password ?? "");
      const initialPassword = Deno.env.get("ADMIN_PASSWORD") ?? "";
      const valid = config?.salt && config?.hash
        ? await sameSecret(await sha256(config.salt + ":" + password), config.hash)
        : initialPassword.length >= 12 && password.length <= 256 && await sameSecret(password, initialPassword);
      if (!valid) return out({ error: "invalid_credentials" }, 401);
      return out({ token: await issueAdminToken(), expiresIn: 28800 });
    }

    if (route === "player-create" && req.method === "POST") {
      const nickname = String(body.nickname ?? "นักสืบ").trim().slice(0, 24).replace(/[<>&"'\`]/g, "") || "นักสืบ";
      let player: { id: string; player_id: string } | null = null;
      for (let attempt = 0; attempt < 5 && !player; attempt++) {
        const result = await db.from("players").insert({ player_id: newPlayerCode(), nickname })
          .select("id,player_id").single();
        if (!result.error) player = result.data;
      }
      if (!player) return out({ error: "player_create_failed" }, 500);
      const token = randomToken();
      const { error } = await db.from("player_sessions").insert({
        player_id: player.id, token_hash: await sha256(token),
        expires_at: new Date(Date.now() + 30 * 86400000).toISOString(),
      });
      if (error) return out({ error: "session_create_failed" }, 500);
      return out({ playerId: player.player_id, nickname, token });
    }

    if (route === "claim-code" && req.method === "POST") {
      const player = await playerFrom(req);
      if (!player) return out({ error: "unauthorized" }, 401);
      const challenges = await allChallenges();
      const done = await completedIds(player.id);
      if (challenges.length !== 15 || challenges.some((challenge) => !done.has(challenge.id))) {
        return out({ error: "all_15_challenges_required" }, 403);
      }
      const { data: config } = await db.from("claim_code_config").select("enabled,expires_at,code_ciphertext,code_iv")
        .eq("id", 1).maybeSingle();
      if (!config?.enabled || !config.code_ciphertext || !config.code_iv) return out({ error: "claim_code_unavailable" }, 403);
      if (config.expires_at && new Date(config.expires_at).getTime() <= Date.now()) return out({ error: "claim_code_expired" }, 403);
      const code = await decryptClaimCode(config.code_ciphertext, config.code_iv);
      const { data: existing } = await db.from("secret_rewards").select("id").eq("player_id", player.id).maybeSingle();
      if (existing) {
        await db.from("secret_rewards").update({ claimed: true, claimed_at: new Date().toISOString() }).eq("id", existing.id);
      } else {
        await db.from("secret_rewards").insert({ player_id: player.id, code_hash: await sha256(code), claimed: true, claimed_at: new Date().toISOString() });
      }
      return out({ ok: true, code, message: "คุณไขคดี SECRET35 สำเร็จแล้ว" });
    }

    if (route.startsWith("admin-")) {
      if (!(await adminFrom(req))) return out({ error: "admin_unauthorized" }, 401);

      if (route === "admin-overview" && req.method === "GET") {
        const [players, completed, challenges, config, recent] = await Promise.all([
          db.from("players").select("id", { count: "exact", head: true }),
          db.from("player_progress").select("id", { count: "exact", head: true }).eq("status", "completed"),
          allChallenges(),
          db.from("claim_code_config").select("enabled,expires_at,updated_at,code_hash").eq("id", 1).maybeSingle(),
          db.from("players").select("player_id,nickname,status,created_at,last_active_at").order("created_at", { ascending: false }).limit(30),
        ]);
        return out({
          stats: { players: players.count ?? 0, completedStages: completed.count ?? 0, challenges: challenges.length },
          challenges,
          claimCode: { enabled: !!config.data?.enabled, isSet: !!config.data?.code_hash, expiresAt: config.data?.expires_at ?? null, updatedAt: config.data?.updated_at ?? null },
          players: recent.data ?? [],
        });
      }

      if (route === "admin-password" && req.method === "POST") {
        const current = String(body.currentPassword ?? "");
        const next = String(body.newPassword ?? "");
        const config = await setting("secret35_admin_password");
        const initialPassword = Deno.env.get("ADMIN_PASSWORD") ?? "";
        const currentValid = config?.salt && config?.hash
          ? await sameSecret(await sha256(config.salt + ":" + current), config.hash)
          : initialPassword.length >= 12 && await sameSecret(current, initialPassword);
        if (!currentValid) return out({ error: "current_password_invalid" }, 401);
        if (next.length < 12 || next.length > 256) return out({ error: "password_must_be_12_to_256_chars" }, 400);
        const salt = randomToken(16);
        const { error } = await db.from("system_settings").upsert({
          key: "secret35_admin_password", value: { salt, hash: await sha256(salt + ":" + next) },
          updated_at: new Date().toISOString(),
        }, { onConflict: "key" });
        if (error) return out({ error: "password_update_failed" }, 500);
        await logAdmin("admin_password_changed");
        return out({ ok: true });
      }

      if (route === "admin-claim-code" && req.method === "POST") {
        const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
        if (body.code !== undefined) {
          const code = String(body.code);
          if (code.length < 4 || code.length > 128) return out({ error: "code_must_be_4_to_128_chars" }, 400);
          const salt = randomToken(16);
          const encrypted = await encryptClaimCode(code);
          patch.code_hash = await sha256(salt + ":" + code);
          patch.salt = salt;
          Object.assign(patch, encrypted);
        }
        if (typeof body.enabled === "boolean") patch.enabled = body.enabled;
        if (body.expiresAt !== undefined) {
          const date = body.expiresAt ? new Date(body.expiresAt) : null;
          if (date && Number.isNaN(date.getTime())) return out({ error: "invalid_expiry" }, 400);
          patch.expires_at = date?.toISOString() ?? null;
        }
        const { error } = await db.from("claim_code_config").update(patch).eq("id", 1);
        if (error) return out({ error: "claim_code_update_failed" }, 500);
        await logAdmin("claim_code_updated", { changedCode: body.code !== undefined, enabled: body.enabled, expiresAt: body.expiresAt });
        return out({ ok: true });
      }

      if (route === "admin-challenge" && req.method === "POST") {
        const number = Number(body.number);
        if (!Number.isInteger(number) || number < 1 || number > 15) return out({ error: "invalid_challenge_number" }, 400);
        const { data: challenge } = await db.from("challenges").select("id").eq("challenge_number", number).maybeSingle();
        if (!challenge) return out({ error: "challenge_not_found" }, 404);
        const fields: Record<string, unknown> = {};
        for (const key of ["title", "question", "category", "difficulty"]) {
          if (typeof body[key] === "string") fields[key] = body[key].slice(0, key === "question" ? 5000 : 160);
        }
        if (Object.keys(fields).length) {
          const { error } = await db.from("challenges").update(fields).eq("id", challenge.id);
          if (error) return out({ error: "challenge_update_failed" }, 500);
        }
        const secretFields: Record<string, unknown> = {};
        if (typeof body.answer === "string") secretFields.correct_answer = body.answer.slice(0, 200);
        if (Array.isArray(body.acceptedAnswers)) secretFields.accepted_answers = body.acceptedAnswers.slice(0, 20).map((v: unknown) => String(v).slice(0, 200));
        if (Array.isArray(body.hints)) secretFields.hints = body.hints.slice(0, 3).map((v: unknown) => String(v).slice(0, 500));
        if (typeof body.explanation === "string") secretFields.explanation = body.explanation.slice(0, 2000);
        if (Object.keys(secretFields).length) {
          const { error } = await db.from("challenge_secrets").update(secretFields).eq("challenge_id", challenge.id);
          if (error) return out({ error: "challenge_secret_update_failed" }, 500);
        }
        await logAdmin("challenge_updated", { number });
        return out({ ok: true });
      }

      if (route === "admin-player-action" && req.method === "POST") {
        const playerCode = String(body.playerId ?? "").trim().toUpperCase();
        const action = String(body.action ?? "");
        const { data: target } = await db.from("players").select("id,player_id,status").eq("player_id", playerCode).maybeSingle();
        if (!target) return out({ error: "player_not_found" }, 404);
        if (action === "ban" || action === "unban") {
          const { error } = await db.from("players").update({ status: action === "ban" ? "banned" : "active" }).eq("id", target.id);
          if (error) return out({ error: "player_update_failed" }, 500);
        } else if (action === "reset") {
          const deletions = await Promise.all([
            db.from("player_progress").delete().eq("player_id", target.id),
            db.from("hint_usage").delete().eq("player_id", target.id),
            db.from("answer_attempts").delete().eq("player_id", target.id),
            db.from("bonus_attempts").delete().eq("player_id", target.id),
            db.from("secret_rewards").delete().eq("player_id", target.id),
            db.from("player_sessions").delete().eq("player_id", target.id),
          ]);
          if (deletions.some((result) => result.error)) return out({ error: "player_reset_failed" }, 500);
        } else if (action === "delete") {
          // Delete dependent records before deleting the player.
          const dependentTables = ["player_progress", "hint_usage", "answer_attempts", "bonus_attempts", "secret_rewards", "player_sessions"];
          for (const table of dependentTables) {
            const { error } = await db.from(table).delete().eq("player_id", target.id);
            if (error) {
              console.error("[SECRET35] Player deletion failed in table " + table, error);
              return out({ error: "player_delete_failed", table }, 500);
            }
          }
          const { error: playerDeleteError } = await db.from("players").delete().eq("id", target.id);
          if (playerDeleteError) {
            console.error("[SECRET35] Player row deletion failed", playerDeleteError);
            return out({ error: "player_delete_failed", table: "players" }, 500);
          }
        } else return out({ error: "invalid_action" }, 400);
        await logAdmin("player_" + action, { playerId: target.player_id });
        return out({ ok: true });
      }
    }

    const player = await playerFrom(req);
    if (!player) return out({ error: "unauthorized" }, 401);
    const challenges = await allChallenges();
    const done = await completedIds(player.id);
    const doneNumbers = challenges.filter((challenge) => done.has(challenge.id)).map((challenge) => challenge.challenge_number);

    if (route === "challenges" && req.method === "GET") {
      const current = doneNumbers.length + 1;
      return out({
        player: { playerId: player.player_id, nickname: player.nickname },
        completed: doneNumbers.length,
        total: 15,
        current,
        challenges: challenges.filter((challenge) => challenge.challenge_number <= current)
          .map(({ id: _id, ...challenge }) => challenge),
      });
    }

    const number = Number(body.number);
    const challenge = challenges.find((item) => item.challenge_number === number);
    if (!challenge || !canAttempt(doneNumbers, number)) return out({ error: "challenge_locked" }, 403);

    if (route === "submit" && req.method === "POST") {
      // Prefer the selected option ID, then resolve it server-side to the canonical option text.
      // This prevents UI formatting or stale client text from causing a valid choice to be rejected.
      const optionId = String(body.optionId ?? "").trim();
      const selectedOption = optionId ? challenge.options.find((option) => option.id === optionId) : null;
      if (optionId && !selectedOption) return out({ error: "invalid_option" }, 400);
      const answer = String(selectedOption?.text ?? body.answer ?? "").trim().slice(0, 200);
      if (!answer) return out({ error: "answer_required" }, 400);
      const { data: secret, error: secretError } = await db.from("challenge_secrets")
        .select("correct_answer,accepted_answers").eq("challenge_id", challenge.id).maybeSingle();
      if (secretError) throw secretError;
      const correct = !!secret && answerMatches(answer, secret.correct_answer, secret.accepted_answers);

      // The database function serializes submissions per player and enforces
      // the retry cooldown, rate limit, completed-stage lock and stage order.
      const { data: submission, error: submissionError } = await db.rpc("secret35_submit_answer", {
        p_player_id: player.id,
        p_challenge_id: challenge.id,
        p_challenge_number: number,
        p_submitted_answer: answer,
        p_is_correct: correct,
      });
      if (submissionError) throw submissionError;
      if (submission?.error === "retry_cooldown") {
        return out({ error: "retry_cooldown", retryAfterMs: submission.retry_after_ms ?? 2000 }, 429);
      }
      if (submission?.error === "rate_limited") return out({ error: "rate_limited" }, 429);
      if (submission?.error === "challenge_locked") return out({ error: "challenge_locked" }, 403);
      if (submission?.error === "already_completed") return out({ error: "already_completed" }, 409);
      if (submission?.error) return out({ error: submission.error }, 400);
      return out({ correct: !!submission?.correct, completed: submission?.completed ?? doneNumbers.length, total: 15 });
    }

    if (route === "hint" && req.method === "POST") {
      const { data: used } = await db.from("hint_usage").select("hint_level")
        .eq("player_id", player.id).eq("challenge_id", challenge.id).order("hint_level");
      const level = (used?.length ?? 0) + 1;
      if (level > 3) return out({ error: "no_hints_left" }, 403);
      const { error } = await db.from("hint_usage").insert({ player_id: player.id, challenge_id: challenge.id, hint_level: level });
      if (error) return out({ error: "hint_already_used" }, 409);
      const { data: secret } = await db.from("challenge_secrets").select("hints")
        .eq("challenge_id", challenge.id).maybeSingle();
      await db.from("player_progress").upsert({
        player_id: player.id, challenge_id: challenge.id, status: "unlocked", hints_used: level,
      }, { onConflict: "player_id,challenge_id", ignoreDuplicates: false });
      return out({ hint: secret?.hints?.[level - 1] ?? "ลองสังเกตรายละเอียดอีกครั้ง", index: level, remaining: 3 - level });
    }

    return out({ error: "not_found" }, 404);
  } catch (error) {
    console.error("[SECRET35 API]", error);
    return out({ error: "internal_error" }, 500);
  }
});
