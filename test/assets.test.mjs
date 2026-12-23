import assert from "node:assert/strict";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { assetsVersion } from "../scripts/assets-version.mjs";
import { ASSET_VERSION } from "../src/server/assets.js";

test("the committed browser bundle was built from the current sources", () => {
  assert.equal(ASSET_VERSION, assetsVersion(fileURLToPath(new URL("..", import.meta.url))), "run: bun scripts/build.mjs");
});
