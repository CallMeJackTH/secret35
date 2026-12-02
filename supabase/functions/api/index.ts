import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import { answerMatches, canAttempt, claimCodeValid, newPlayerCode, randomToken, sha256 } from "../_shared/logic.js";

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const cors = {
  "Access-Control-Allow-Origin": Deno.env.get("ALLOWED_ORIGIN") ?? "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
};
const out = (b: unknown, s = 200) =>
  new Response(JSON.stringify(b), { status: s, headers: { ...cors, "Content-Type": "application/json" } });

// Player token travels in x-player-token so the Authorization header can carry the Supabase anon key.
async function playerFrom(req: Request) {
  const t = req.headers.get("x-player-token") ?? "";
  if (!t) return null;
  const { data } = await db.from("player_sessions").select("player_id,expires_at")
    .eq("token_hash", await sha256(t)).maybeSingle();
  if (!data || new Date(data.expires_at) < new Date()) return null;
  const { data: p } = await db.from("players").select("id,status").eq("id", data.player_id).maybeSingle();
  if (!p || ["banned", "disabled"].includes(p.status)) return null;
  await db.from("players").update({ last_active_at: new Date().toISOString() }).eq("id", p.id);
  return p;
}
async function adminFrom(req: Request) {
  const jwt = req.headers.get("x-admin-jwt") ?? "";
  const { data } = await db.auth.getUser(jwt);
  if (!data?.user) return null;
  const { data: a } = await db.from("admin_users").select("role").eq("user_id", data.user.id).maybeSingle();
  return a ? { id: data.user.id, role: a.role } : null;
}

type Ch = { id: string; challenge_number: number; category: string; title: string; question: string };
const allChallenges = async (): Promise<Ch[]> =>
  ((await db.from("challenges").select("id,challenge_number,category,title,question")
    .eq("active", true).order("challenge_number")).data ?? []) as Ch[];
const completedIds = async (pid: string) =>
  new Set(((await db.from("player_progress").select("challenge_id").eq("player_id", pid)
    .not("completed_at", "is", null)).data ?? []).map((r) => r.challenge_id as string));

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  const route = new URL(req.url).pathname.split("/").pop();
  const body = req.method === "POST" ? await req.json().catch(() => ({})) : {};

  if (route === "player-create") {
    const nickname = String(body.nickname ?? "").trim().slice(0, 24).replace(/[<>&"'`]/g, "");
    let p = null;
    for (let i = 0; i < 3 && !p; i++) { // retry on the rare Player ID collision
      const r = await db.from("players").insert({ player_id: newPlayerCode(), nickname: nickname || null })
        .select("id,player_id").single();
      p = r.data;
    }
    if (!p) return out({ error: "create_failed" }, 500);
    const token = randomToken();
    await db.from("player_sessions").insert({
      player_id: p.id, token_hash: await sha256(token),
      expires_at: new Date(Date.now() + 30 * 864e5).toISOString(),
    });
    return out({ playerId: p.player_id, token }); // token returned once; only its hash is stored
  }

  if (route === "claim-code") { // admin only
    const admin = await adminFrom(req);
    if (!admin) return out({ error: "forbidden" }, 403);
    if (req.method === "GET") {
      const { data } = await db.from("claim_code_config").select("enabled,expires_at,updated_at,code_hash").eq("id", 1).single();
      return out({ enabled: data.enabled, expiresAt: data.expires_at, updatedAt: data.updated_at, isSet: !!data.code_hash });
    }
    const patch: Record<string, unknown> = { updated_at: new Date().toISOString(), updated_by: admin.id };
    if (body.code !== undefined) {
      if (!claimCodeValid(body.code)) return out({ error: "code_must_be_8_to_64_chars" }, 400);
      const salt = randomToken(16);
      patch.salt = salt; patch.code_hash = await sha256(`${salt}:${body.code}`);
    }
    if (typeof body.enabled === "boolean") patch.enabled = body.enabled;
    if (body.expiresAt !== undefined) {
      const d = body.expiresAt ? new Date(body.expiresAt) : null;
      if (d && isNaN(+d)) return out({ error: "bad_date" }, 400);
      patch.expires_at = d ? d.toISOString() : null;
    }
    await db.from("claim_code_config").update(patch).eq("id", 1);
    // Log what changed, never the code itself.
    await db.from("admin_logs").insert({ admin_id: admin.id, action: "claim_code_update",
      metadata: { changedCode: body.code !== undefined, enabled: body.enabled, expiresAt: body.expiresAt } });
    return out({ ok: true });
  }

  const player = await playerFrom(req);
  if (!player) return out({ error: "unauthorized" }, 401);
  const chs = await allChallenges();
  const done = await completedIds(player.id);
  const doneNums = chs.filter((c) => done.has(c.id)).map((c) => c.challenge_number);

  if (route === "challenges") { // only unlocked ones are ever returned
    const cur = doneNums.length + 1;
    return out({
      completed: doneNums.length, current: cur,
      challenges: chs.filter((c) => c.challenge_number <= cur).map(({ id: _id, ...c }) => c),
    });
  }

  const n = Number(body.number);
  const ch = chs.find((c) => c.challenge_number === n);
  if (!ch || !canAttempt(doneNums, n)) return out({ error: "locked" }, 403);

  if (route === "submit") {
    const since = new Date(Date.now() - 60_000).toISOString();
    const { count } = await db.from("answer_attempts").select("id", { count: "exact", head: true })
      .eq("player_id", player.id).gte("submitted_at", since);
    if ((count ?? 0) >= 10) return out({ error: "rate_limited" }, 429);
    const answer = String(body.answer ?? "").slice(0, 200);
    const { data: s } = await db.from("challenge_secrets").select("correct_answer,accepted_answers")
      .eq("challenge_id", ch.id).single();
    const correct = !!s && answerMatches(answer, s.correct_answer, s.accepted_answers);
    await db.from("answer_attempts").insert({ player_id: player.id, challenge_id: ch.id,
      submitted_answer: answer, is_correct: correct });
    if (correct) await db.from("player_progress").upsert(
      { player_id: player.id, challenge_id: ch.id, status: "completed", completed_at: new Date().toISOString() },
      { onConflict: "player_id,challenge_id" });
    return out({ correct, completed: doneNums.length + (correct ? 1 : 0) });
  }

  if (route === "hint") {
    const { data: used } = await db.from("hint_usage").select("hint_level")
      .eq("player_id", player.id).eq("challenge_id", ch.id);
    const level = (used?.length ?? 0) + 1;
    if (level > 3) return out({ error: "no_hints_left" }, 403);
    const { error } = await db.from("hint_usage").insert({ player_id: player.id, challenge_id: ch.id, hint_level: level });
    if (error) return out({ error: "duplicate" }, 409); // unique index blocks double-spend
    const { data: s } = await db.from("challenge_secrets").select("hints").eq("challenge_id", ch.id).single();
    return out({ hint: s?.hints?.[level - 1] ?? null, index: level, remaining: 3 - level });
  }
  return out({ error: "not_found" }, 404);
});
