// Does every browser agree with the layout probe? Run this after changing
// src/server/probe.js, and open the address in each engine you can get hold of,
// at a few zoom levels. A wrong answer here is a real visitor blocked.
//   node scripts/probe.mjs [how many]
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createProbe, wrongBoxes } from "../src/server/probe.js";

const count = +process.argv[2] || 5000;
const client = readFileSync(new URL("../src/client/probe.js", import.meta.url), "utf8").replace(/^export /gm, "");
const seeds = Array.from({ length: count }, () => randomBytes(32).toString("hex"));
const probes = seeds.map((seed) => createProbe(Buffer.from(seed, "hex")));

createServer((req, res) => {
  if (req.method !== "POST") {
    res.setHeader("content-type", "text/html; charset=utf-8");
    return res.end(`<!doctype html><title>probe</title><p>measuring…</p><script>${client}
const answers = ${JSON.stringify(probes.map((p) => p.tree))}.map(measure);
fetch("/", { method: "POST", body: JSON.stringify(answers) }).then((r) => r.text()).then((t) => { document.querySelector("p").textContent = t; });</script>`);
  }
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const answers = JSON.parse(Buffer.concat(chunks));
    const wrong = seeds.filter((_, i) => wrongBoxes(probes[i].boxes, answers[i]) !== 0);
    const text = `${wrong.length} of ${count} wrong`;
    console.log(`${text}  ${req.headers["user-agent"]}`);
    for (const seed of wrong.slice(0, 5)) console.log(`  seed ${seed}`);
    res.end(text);
  });
}).listen(8788, "127.0.0.1", () => console.log("open http://localhost:8788"));
