import assert from "node:assert/strict";
import { norm, answerMatches, newPlayerCode, canAttempt, randomToken, sha256 } from "../supabase/functions/_shared/logic.js";

assert.equal(norm("  Ab-C. d "), "abcd");
assert.ok(answerMatches(" A-B ", "ab", []));
assert.ok(answerMatches("สาม", "3", ["สาม", "three"]));
assert.ok(!answerMatches("", "", []));
assert.ok(!answerMatches("x", "y", ["z"]));
assert.ok(/^S35-[A-Z2-9]{8}$/.test(newPlayerCode()));
assert.ok(canAttempt([], 1));
assert.ok(!canAttempt([], 2));
assert.ok(canAttempt([1, 2], 3));
assert.ok(!canAttempt([1, 2], 2));
assert.ok(!canAttempt([1, 2], 5));
assert.ok(!canAttempt([1, 3], 2) && !canAttempt([1, 3], 3));
assert.ok(!canAttempt(Array.from({ length: 15 }, (_, i) => i + 1), 16));
assert.notEqual(randomToken(), randomToken());
assert.equal((await sha256("x")).length, 64);
console.log("all SECRET35 logic tests passed");
