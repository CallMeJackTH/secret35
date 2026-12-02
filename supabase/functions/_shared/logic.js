// Shared, dependency-free helpers for Deno Edge Functions and Node tests.
export const norm = (value) => String(value ?? "").normalize("NFKC").toLocaleLowerCase("th")
  .replace(/[\s\-_.,'"“”‘’!?():;，。ฯๆ]/gu, "").slice(0, 200);

export async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export const answerMatches = (answer, expected, accepted = []) => {
  const candidate = norm(answer);
  return candidate.length > 0 && [expected, ...(accepted ?? [])].some((item) => norm(item) === candidate);
};

export function newPlayerCode() {
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  return "S35-" + [...bytes].map((byte) => alphabet[byte % alphabet.length]).join("");
}

export function randomToken(bytes = 32) {
  return [...crypto.getRandomValues(new Uint8Array(bytes))]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export const canAttempt = (completedNumbers, number) => {
  const completed = new Set(completedNumbers);
  for (let i = 1; i <= completed.size; i++) if (!completed.has(i)) return false;
  return number === completed.size + 1 && number <= 15;
};
