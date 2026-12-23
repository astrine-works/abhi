// The version of the browser bundle: a hash of every source that can go into
// it. The build stamps it into assets.js, and a test catches a forgotten build.
import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

export function assetsVersion(root) {
  const files = ["src/client", "src/shared"]
    .flatMap((dir) => readdirSync(join(root, dir)).filter((f) => f.endsWith(".js")).map((f) => join(root, dir, f)))
    .sort();
  return createHash("sha256").update(files.map((f) => readFileSync(f)).join("\0")).digest("hex").slice(0, 10);
}
