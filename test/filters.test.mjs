import assert from "node:assert/strict";
import test from "node:test";
import { FILTER_EXTENSIONS, createFilterTracker, detectFilterExtensions } from "../src/shared/filters.js";

test("the catalog has valid IDs and lists no extension twice", () => {
  for (const ext of FILTER_EXTENSIONS) assert.match(ext.id, /^[a-p]{32}$/, `invalid Chrome extension ID for ${ext.slug}`);
  // A repeated ID would count one install as two filters.
  assert.equal(new Set(FILTER_EXTENSIONS.map((e) => e.id)).size, FILTER_EXTENSIONS.length);
});

test("detectFilterExtensions probes chrome-extension resources and returns matched slugs", async () => {
  const fakeFetch = async (url) => ({
    ok: url.startsWith("chrome-extension://haldlgldplgnggkjaafhelgiaglafanh/"),
  });
  const detected = await detectFilterExtensions({ fetchImpl: fakeFetch, timeoutMs: 200 });
  assert.deepEqual(detected, ["goguardian_main"]);
});

test("createFilterTracker deduplicates visitors, ignores unknown slugs, and computes percentages", () => {
  const tracker = createFilterTracker();
  assert.equal(tracker.record("v1", ["goguardian_main", "securly-for-chromebooks", "unknown_slug"], { chromeOs: true }), true);
  assert.equal(tracker.record("v1", ["goguardian_main"], { chromeOs: true }), false);
  assert.equal(tracker.record("v2", ["goguardian_main"], { chromeOs: true }), true);
  assert.equal(tracker.record("v3", [], { chromeOs: false }), true);
  assert.equal(tracker.record("v4", ["lightspeed_insight_agent"], { chromeOs: true }), true);

  const s = tracker.summary();
  assert.equal(s.totalScans, 4);
  assert.equal(s.filteredUsers, 3);
  assert.equal(s.unfilteredUsers, 1);
  assert.equal(s.chromeOsUsers, 3);
  assert.equal(s.items[0].slug, "goguardian_main");
  assert.equal(s.items[0].users, 2);
  assert.equal(s.items[0].percent, 50);
});

test("a full tracker forgets the oldest visitor only", () => {
  const tracker = createFilterTracker({ maxVisitors: 2 });
  for (const key of ["a", "b", "c"]) assert.equal(tracker.record(key, []), true);
  assert.equal(tracker.record("b", []), false);
  assert.equal(tracker.record("c", []), false);
  assert.equal(tracker.record("a", []), true);
});
