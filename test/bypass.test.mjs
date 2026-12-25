// Ways past the check that worked once, or that someone would try next.
import assert from "node:assert/strict";
import { createHash, createHmac, scryptSync } from "node:crypto";
import test from "node:test";
import { abhi } from "../src/server/index.js";
import { createProbe, wrongBoxes } from "../src/server/probe.js";

const SECRET = "test-secret-0123456789", ORIGIN = "https://site.test";
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const BROWSER = {
  "user-agent": UA, accept: "text/html", "accept-language": "en-US,en;q=0.9", "accept-encoding": "gzip, br",
  "sec-fetch-site": "none", "sec-fetch-dest": "document", "sec-fetch-mode": "navigate",
  "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131"', "sec-ch-ua-mobile": "?0",
};
const API = { ...BROWSER, accept: "*/*", "sec-fetch-site": "same-origin", "sec-fetch-dest": "empty", "sec-fetch-mode": "cors" };
const mk = (options) => abhi({ secret: SECRET, strikes: 1000, pow: { N: 16, count: 4, bits: [2, 2, 2] }, ...options });
const send = (g, path, headers, body, ip = "203.0.113.9") =>
  g.fetch(new Request(ORIGIN + path, { headers, ...(body && { method: "POST", body: JSON.stringify(body) }) }), { ip });
const page = async (g) => JSON.parse(/id="abhi-d">(.*?)<\/script>/.exec(await (await send(g, "/", BROWSER)).text())[1]);

// The script that got through 0.6.0: no browser, the puzzle solved natively, and
// a report that says what a clean Chrome would. It uses nothing from src/.
function forge(c, extra) {
  const seed = Buffer.from(c.s, "base64url"), n = [];
  for (let i = 0; i < c.c; i++) {
    for (let x = 0; ; x++) {
      const p = Buffer.alloc(21);
      seed.copy(p);
      p[16] = i;
      p.writeUInt32LE(x, 17);
      if (scryptSync(p, seed, 32, { N: c.n, r: c.r, p: 1 }).readUInt32BE() >>> (32 - c.b) === 0) { n.push(x); break; }
    }
  }
  const sig = Buffer.from(JSON.stringify({
    ua: UA, pl: "Win32", lang: ["en-US", "en"], tz: "Europe/Paris", hc: 8, sc: true, uad: { b: ["Chromium/131"], m: false },
    scr: [1920, 1080, 1920, 1040, 1920, 1040, 1920, 960], plg: 5, gl: ["Google Inc.", "ANGLE (NVIDIA)"], chr: true, all: true, nat: true,
    eng: "blink", hl: 2, ev: 3, lay: c.lw + 2 * c.lp + 2, ...extra,
  }));
  for (let o = 0; o < sig.length; o += 32) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(o / 32);
    const key = createHash("sha256").update(Buffer.concat([seed, Buffer.from("abhi-sig"), counter])).digest();
    for (let i = 0; i < 32 && o + i < sig.length; i++) sig[o + i] ^= key[i];
  }
  return { t: c.t, n, g: sig.toString("base64url") };
}
const idOf = (c) => JSON.parse(Buffer.from(c.t.split(".")[0], "base64url")).id;
const right = (c) => createProbe(createHmac("sha256", SECRET).update(`probe.${idOf(c)}`).digest()).boxes;
const asked = (tree) => (tree[2] ? 4 : 0) + tree[1].reduce((n, kid) => n + asked(kid), 0);

test("a script without a browser gets no pass, whatever it says about itself", async () => {
  const g = mk();
  const earlier = right(await page(g));
  const tries = {
    "the original": () => ({}),
    "nothing measured": () => ({ box: null }),
    "jsdom, which has no layout": (c) => ({ box: Array(asked(c.d)).fill(0) }),
    "a guess": (c) => ({ box: Array(asked(c.d)).fill(100) }),
    "the answer to another challenge": () => ({ box: earlier }),
    "our own code, without the secret": (c) => ({ box: createProbe(Buffer.from(idOf(c))).boxes }),
    "all but one box": (c) => ({ box: right(c).with(2, -1) }),
  };
  for (const [name, extra] of Object.entries(tries)) {
    const c = await page(g);
    const res = await send(g, "/.abhi/verify", API, forge(c, extra(c)));
    assert.equal(res.status, 403, name);
    assert.equal(res.headers.get("set-cookie"), null, name);
    assert.equal((await res.json()).cookie, undefined, name);
  }
  // The same script with the right boxes does pass: it's them that stop it.
  const c = await page(g);
  assert.equal((await send(g, "/.abhi/verify", API, forge(c, { box: right(c) }))).status, 200);
});

test("nor by the ways around the checking page: the widget and the GET for CDNs", async () => {
  const g = mk();
  const { challenge } = await (await send(g, "/.abhi/challenge", API, {})).json();
  const widget = await send(g, "/.abhi/verify", API, forge(challenge));
  assert.equal(widget.status, 403);
  assert.equal((await widget.json()).token, undefined);
  const c = await page(g);
  assert.equal((await send(g, "/.abhi/verify/x", { ...API, "x-abhi-body": JSON.stringify(forge(c)) })).status, 403);
});

test("the answer is judged by its own headers, not only by those of the page", async () => {
  const events = [];
  const g = mk({ log: (e) => events.push(e) });
  const c = await page(g);
  const data = await (await send(g, "/.abhi/verify", { "user-agent": UA }, forge(c, { box: right(c) }))).json();
  assert.notEqual(data.ok, true);
  assert.equal(data.cookie, undefined);
  assert.notEqual(events.at(-1).type, "pass");
});

test("a challenge from another release reloads the page instead of blocking the visitor", async () => {
  const g = mk();
  const c = await page(g);
  const body = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(c.t.split(".")[0], "base64url")), v: "other" })).toString("base64url");
  c.t = `${body}.${createHmac("sha256", SECRET).update(`chl.${body}`).digest().subarray(0, 24).toString("base64url")}`;
  const res = await send(g, "/.abhi/verify", API, forge(c));
  assert.equal((await res.json()).r, "binding");
  assert.equal(await g.store.get("st:203.0.113.9/32"), undefined, "no strike");
});

test("no challenge is easier than the others: each uses every layout rule", () => {
  const seen = new Set();
  for (let i = 0; i < 500; i++) {
    const { tree, boxes } = createProbe(createHash("sha256").update(`rules ${i}`).digest());
    const css = JSON.stringify(tree);
    for (const rule of ["display:flex", "display:grid", "display:inline-block", "float:", "margin-block-end:auto|margin-(?:block|top|left|right)", "position:absolute;(?:left|right|top|bottom|width|height)"]) {
      assert.match(css, new RegExp(rule), `${i}: ${rule}`);
    }
    assert.equal(css.match(/box-sizing/g).length, 6, "one container per rule");
    assert.equal(asked(tree), boxes.length);
    assert.ok(boxes.every(Number.isFinite));
    assert.doesNotMatch(css, /NaN|undefined|Infinity|null/);
    seen.add(css);
  }
  assert.equal(seen.size, 500);
});

// Measured by Chrome 150. If one of these fails, real visitors would be blocked:
// check the new rules with scripts/probe.mjs before replacing the numbers.
const MEASURED = [
  [5,302,995,94,688,363,169,18,563,363,125,16,402,364,161,17,160,366,205,15,5,435,995,140,154,448,408,53,475,483,87,7,388,448,174,29,388,490,49,5,493,490,69,10,25,436,348,38,403,478,169,49,546,485,13,16,518,491,21,14,473,483,18,33,439,485,31,16,5,575,259,219,169,498,62,62,85,677,49,56,134,540,57,85,128,671,54,79],
  [677,-3,353,174,989,25,34,23,972,54,51,23,935,77,82,35,935,112,88,55,1012,65,12,4,946,65,12,8,958,65,30,12,1000,65,12,18,49,187,400,115,205,218,92,35,233,192,120,17,105,234,192,33,49,-3,599,174,145,8,62,77,124,42,22,13,127,53,66,16,144,69,41,15,130,74,44,17,207,8,94,77,301,8,86,77,677,432,177,112],
  [2,81,266,203,167,146,91,29,91,146,76,38,172,184,96,40,108,184,64,25,2,284,296,508,-22,717,154,83,-51,613,202,142,-19,733,20,12,-23,717,19,11,7,700,45,41,-47,657,38,22,-144,633,247,157,-112,673,63,101,-40,671,55,71,-2,685,49,49,22,640,42,55,2,11,987,70,13,21,89,8,13,29,123,7,135,40,118,9,135,21,98,10],
];
test("the server expects what a browser measures", () => {
  MEASURED.forEach((boxes, i) => {
    assert.equal(wrongBoxes(createProbe(createHash("sha256").update(`fixture ${i}`).digest()).boxes, boxes), 0, `fixture ${i}`);
  });
});
