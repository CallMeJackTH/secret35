// Pure helpers shared by the Edge Function and tests (runs in Deno and Node).
export const norm = (s) =>
  String(s ?? "").normalize("NFKC").toLowerCase().replace(/[\s\-_.,'"]/g, "").slice(0, 200);

export async function sha256(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Compares against correct_answer + accepted_answers (service-role-only table).
export const answerMatches = (answer, correct, accepted = []) => {
  const a = norm(answer);
  return a.length > 0 && [correct, ...(accepted ?? [])].some((x) => norm(x) === a);
};

// Public-facing Player ID, e.g. S35-K7M2QX9D (no look-alike characters).
export function newPlayerCode() {
  const abc = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const r = crypto.getRandomValues(new Uint8Array(8));
  return "S35-" + [...r].map((b) => abc[b % abc.length]).join("");
}

export function randomToken(bytes = 32) {
  const a = crypto.getRandomValues(new Uint8Array(bytes));
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Strict sequential rule: a player may only act on completed+1.
export const canAttempt = (completedNumbers, n) => {
  const done = new Set(completedNumbers);
  for (let i = 1; i <= done.size; i++) if (!done.has(i)) return false;
  return n === done.size + 1 && n <= 15;
};

export const claimCodeValid = (c) => typeof c === "string" && c.length >= 8 && c.length <= 64;
