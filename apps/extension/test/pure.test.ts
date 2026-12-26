import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { TabMemory, TTL } from "../src/background/memory.ts";
import { looksLikeUsername, newPasswordIndexes } from "../src/content/fields.ts";
import { accountOf, browserName, copiedMessage, hostOf, inFolder, shown, UNFILED } from "../src/lib/display.ts";

test("which password fields take a new password", () => {
  assert.deepEqual(newPasswordIndexes([""]), []);
  assert.deepEqual(newPasswordIndexes(["current-password"]), []);
  assert.deepEqual(newPasswordIndexes(["section-a new-password"]), [0]);
  assert.deepEqual(newPasswordIndexes(["", ""]), [0, 1]);
  assert.deepEqual(newPasswordIndexes(["current-password", ""]), [1]);
  assert.deepEqual(newPasswordIndexes(["", "", ""]), [1, 2]);
  assert.deepEqual(newPasswordIndexes(["current-password", "new-password", "new-password"]), [1, 2]);
});

test("which inputs ask who is signing in", () => {
  const input = (type: string, name = "", autocomplete = "") => ({ type, name, autocomplete, id: "" });
  assert.ok(looksLikeUsername(input("email")));
  assert.ok(looksLikeUsername(input("text", "userid")));
  assert.ok(looksLikeUsername(input("text", "q", "username")));
  assert.ok(!looksLikeUsername(input("text", "q")));
  assert.ok(!looksLikeUsername(input("search", "username")));
  assert.ok(!looksLikeUsername(input("password", "login")));
});

test("tab memory expires and is per tab", () => {
  let now = 0;
  const memory = new TabMemory(() => now);
  memory.set(1, "chosen", { item: "a", username: "sam" });
  memory.set(1, "submitted", { origin: "https://a.example", username: "sam", password: "pw" });
  memory.set(2, "sso", { origin: "https://b.example", provider: "google" });
  assert.equal(memory.get(2, "chosen"), undefined);
  assert.deepEqual(memory.waiting(), [1, 2]);
  memory.forgetChosen();
  assert.equal(memory.get(1, "chosen"), undefined);
  assert.equal(memory.get(1, "submitted")?.password, "pw");
  now = TTL.sso;
  assert.equal(memory.get(2, "sso"), undefined);
  assert.deepEqual(memory.waiting(), [1]);
  memory.closeTab(1);
  assert.deepEqual(memory.waiting(), []);
  memory.set(3, "chosen", { username: "x" });
  now += TTL.chosen - 1;
  assert.ok(memory.get(3, "chosen"));
  now += 1;
  assert.equal(memory.get(3, "chosen"), undefined);
});

test("text that reorders what follows is shown without doing so", () => {
  assert.equal(shown("a\u202Egpj.exe"), "agpj.exe");
  assert.equal(shown("\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069\u200E\u200F\u061C"), "");
  // Right-to-left letters, a zero-width non-joiner and a joiner stay.
  const kept = "\u05E9\u05DC\u05D5\u05DD \u0645\u06CC\u200C\u062E \u{1F468}\u200D\u{1F469}";
  assert.equal(shown(kept), kept);
  assert.equal(accountOf({ username: "\u202Etxt", sso: [] }), "txt");
});

test("a related login is filled into a page only once, where it was offered", () => {
  const memory = new TabMemory(() => 0);
  memory.set(1, "offered", { documentId: "d1", items: ["a", "b"] });
  assert.ok(!memory.takeOffer(2, "d1", "a"), "another tab");
  assert.ok(!memory.takeOffer(1, "d2", "a"), "another document");
  assert.ok(!memory.takeOffer(1, "d1", "c"), "never offered");
  assert.ok(memory.takeOffer(1, "d1", "a"));
  assert.ok(!memory.takeOffer(1, "d1", "a"), "twice");
  memory.forgetChosen();
  assert.ok(!memory.takeOffer(1, "d1", "b"), "after a lock");
});

test("captured passwords do not stay in memory once expired", (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const memory = new TabMemory();
  memory.set(1, "submitted", { origin: "https://a.example", username: "sam", password: "pw" });
  // Nothing reads it again: it must go by itself.
  t.mock.timers.tick(TTL.submitted + 1000);
  assert.equal(memory["tabs"].size, 0);
});

test("display helpers", () => {
  assert.equal(hostOf("https://www.github.com/login"), "github.com");
  assert.equal(accountOf({ username: "", sso: [{ provider: "github", account: "" }] }), "Sign in with GitHub");
  assert.equal(accountOf({ username: "", sso: [{ provider: "google", account: "a@b.c" }] }), "a@b.c");
  const logins = [{ folder: "f" }, { folder: null }];
  assert.equal(inFolder(logins, null).length, 2);
  assert.deepEqual(inFolder(logins, "f"), [logins[0]]);
  assert.deepEqual(inFolder(logins, UNFILED), [logins[1]]);
  assert.equal(copiedMessage(30), "Copied. Clears in 30 s");
  assert.equal(copiedMessage(0), "Copied.");
  assert.equal(browserName([{ brand: "Chromium" }, { brand: "Google Chrome" }]), "Chrome");
  assert.equal(browserName([]), "Chromium");
});

test("the manifest asks for no more than it needs", () => {
  const manifest = JSON.parse(readFileSync(new URL("../src/manifest.json", import.meta.url), "utf8"));
  assert.deepEqual(manifest.permissions, ["nativeMessaging", "storage", "activeTab", "scripting"]);
  assert.equal(manifest.host_permissions, undefined);
  assert.equal(manifest.web_accessible_resources, undefined);
  assert.equal(manifest.externally_connectable, undefined);
  assert.ok(Buffer.from(manifest.key, "base64").length > 250);
  assert.equal(manifest.content_scripts[0].all_frames, false);
});
