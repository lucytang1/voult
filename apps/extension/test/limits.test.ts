import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import * as content from "../src/content/fields.ts";
import * as worker from "../src/lib/limits.ts";

const rust = (file: string, name: string) => {
  const source = readFileSync(new URL(`../../../crates/${file}`, import.meta.url), "utf8");
  return Number(source.match(new RegExp(`const ${name}: usize = ([\\d_ *]+);`))![1].replaceAll("_", "").split("*").reduce((a, b) => a * Number(b), 1));
};

test("the content script and the worker hold the daemon's limits", () => {
  for (const limits of [content, worker]) {
    assert.equal(limits.MAX_USERNAME, rust("voultd/src/engine/items.rs", "MAX_LINE"));
    assert.equal(limits.MAX_PASSWORD, rust("voultd/src/engine/items.rs", "MAX_PASSWORD"));
    // Counted in characters, as the daemon counts, not in UTF-16 units.
    assert.ok(limits.fits("\u{1F511}".repeat(10), 10));
    assert.ok(!limits.fits("\u{1F511}".repeat(11), 10));
    assert.ok(!limits.fits("a".repeat(11), 10));
    assert.ok(!limits.fits(undefined, 10));
  }
  assert.equal(worker.MAX_ACCOUNT, rust("voult-core/src/items.rs", "MAX_ACCOUNT"));
});

test("the largest login a page can send fits in one host message", () => {
  // A control character is the longest thing JSON makes of one character.
  const body = {
    do: "save",
    origin: "\u0001".repeat(worker.MAX_ORIGIN),
    username: "\u0001".repeat(worker.MAX_USERNAME),
    password: "\u0001".repeat(worker.MAX_PASSWORD),
    favicon: "\u0001".repeat(2048),
  };
  assert.ok(Buffer.byteLength(JSON.stringify(body)) < rust("voult-proto/src/frame.rs", "MAX_BROWSER"));
});
