// The layout probe: every challenge carries a small tree of boxes, and the
// answer has to say where a browser puts each of them.
//
// Everything else the client reports is its own word, which a script without a
// browser can copy. This has to be computed. The tree is built from the outside
// in: pick a layout rule, work out where its boxes end up, write the CSS that
// makes it so. That is cheap arithmetic here. Going from the CSS back to the
// boxes takes a CSS parser and a layout engine, which every browser has and
// jsdom, happy-dom and HTTP clients don't.
//
// It raises the price of going without a browser, no more. Whoever writes a
// small CSS engine for exactly these rules gets through (a hundred dense lines
// did, in testing), and so does a real browser under a program's control.
//
// Measured here in Chrome for Testing 151.0.7922.34 and Firefox 162.0.1; WebKitGTK 2.54.3 was checked in PR review. Flex gap is required (Safari 14.1+, iOS 14.5+). After a
// change here, check again: scripts/probe.mjs. No text or fonts (visitors change
// their size), no borders (they snap to device pixels) and no media queries.

import { sha256 } from "../shared/pow.js";

const WIDTH = 1000, HEIGHT = 800; // the root box, in CSS pixels
const TOLERANCE = 5; // zoomed out, a device pixel is several of ours, and boxes round to fractions of it
const NEAR = 4; // whether a box still fits on a line is never this close a call
const VARS = ["--a", "--b", "--c"];

/**
 * `seed` has to be secret and unpredictable: with it, this very function gives
 * the answer. Hence also SHA-256 for the random numbers, which can't be run
 * backwards from the CSS.
 * Returns `tree`, for the client, and `boxes`: x, y, width, height of every
 * box the client measures, in tree order.
 */
export function createProbe(seed) {
  const rnd = random(seed);
  for (;;) {
    const probe = attempt(rnd);
    if (probe) return probe;
  }
}

// Null if not all of the layout rules found a place. Clients choose which
// challenges they answer, so there can't be easy ones among them.
function attempt(rnd) {
  const boxes = [];
  // The outermost one is of the kind that leaves the most room for the others.
  const modes = shuffle(rnd, [flex, grid, absolute]);
  modes.push(...shuffle(rnd, [modes.pop(), modes.pop(), inline, float, block]));
  let turn = 0;

  // A box that fills a `w` by `h` one and lays out its children by one rule.
  // `place` turns a point inside that box into one inside the root.
  function container(w, h, place, depth, vars) {
    const mode = modes[turn++];
    const css = style(rnd, vars);
    vars = css.vars;
    const wm = rnd(2) ? 0 : 1 + rnd(2); // horizontal-tb, vertical-rl, vertical-lr
    const rtl = rnd(3) === 0;
    const flow = writing(wm, rtl);
    css.put("position", "absolute");
    css.put(rnd(2) ? "left" : "right", rnd(2) ? "0" : "0%");
    css.put(rnd(2) ? "top" : "bottom", "0");
    css.size("width", w, w);
    css.size("height", h, h);
    css.put("box-sizing", "border-box");
    css.put("writing-mode", ["horizontal-tb", "vertical-rl", "vertical-lr"][wm]);
    css.put("direction", rtl ? "rtl" : "ltr");

    const pad = mode === absolute ? [0, 0, 0, 0] : [0, 0, 0, 0].map(() => rnd(12));
    ["left", "top", "right", "bottom"].forEach((side, i) => { if (pad[i]) css.size(`padding-${side}`, pad[i]); }); // Chrome 150 gets some percentages wrong here
    const cw = w - pad[0] - pad[2], ch = h - pad[1] - pad[3];

    const turned = depth || rnd(2) ? transform(rnd, css, w, h) : (x, y) => [x, y];
    // From along the text and across it to right and down.
    const point = (i, b) => {
      const x = wm === 0 ? (rtl ? cw - i : i) : wm === 1 ? cw - b : b;
      const y = wm === 0 ? b : rtl ? ch - i : i;
      return [x + pad[0], y + pad[1]];
    };

    const out = [];
    const node = [css, out, 0];
    const [I, B] = wm ? [ch, cw] : [cw, ch];
    // `r`: [along, across, size along, size across]. Without it: not measured.
    const item = (r, itemDeg) => {
      const c = style(rnd, vars, flow);
      const el = [c, [], r ? 1 : 0];
      out.push(el);
      if (r) {
        const [i, b, iw, bh] = r;
        const [xa, ya] = point(i, b), [xb, yb] = point(i + iw, b + bh);
        const left = Math.min(xa, xb), top = Math.min(ya, yb), bw = Math.abs(xa - xb), bt = Math.abs(ya - yb);
        const itemTurn = itemDeg ? (() => {
          const rad = itemDeg * Math.PI / 180, cos = Math.cos(rad), sin = Math.sin(rad);
          const ox = bw / 2, oy = bt / 2;
          return (x, y) => { const px = x - ox, py = y - oy; return [cos * px - sin * py + ox, sin * px + cos * py + oy]; };
        })() : (x, y) => [x, y];
        const inside = (x, y) => { const [tx, ty] = itemTurn(x, y); return place(...turned(left + tx, top + ty)); };
        const corners = [inside(0, 0), inside(bw, 0), inside(0, bt), inside(bw, bt)];
        const x = Math.min(...corners.map((p) => p[0])), y = Math.min(...corners.map((p) => p[1]));
        boxes.push(x, y, Math.max(...corners.map((p) => p[0])) - x, Math.max(...corners.map((p) => p[1])) - y);
        if (depth < 3 && turn < modes.length && bw > 70 && bt > 45) {
          c.put("position", "relative");
          el[1].push(container(bw, bt, inside, depth + 1, c.vars));
        }
      }
      return c;
    };
    mode({ rnd, css, item, I, B, rtl, wm, w, h });
    return node;
  }

  const tree = container(WIDTH, HEIGHT, (x, y) => [x, y], 0, {});
  if (turn < modes.length) return null;
  return { tree: [`position:relative;width:${WIDTH}px;height:${HEIGHT}px`, [write(tree)], 0], boxes };
}

/** How many of the boxes a client measured are wrong. `null`: not even an answer. */
export function wrongBoxes(boxes, answer) {
  if (!Array.isArray(answer) || answer.length !== boxes.length) return null;
  let wrong = 0;
  for (let i = 0; i < boxes.length; i += 4) {
    let ok = true;
    for (let k = i; k < i + 4; k++) if (!(typeof answer[k] === "number" && Math.abs(answer[k] - boxes[k]) <= TOLERANCE)) ok = false;
    if (!ok) wrong++;
  }
  return wrong;
}

const write = ([css, kids, read]) => [css.text(), kids.map(write), read];

// --------------------------------------------------------------- randomness

function random(seed) {
  const input = new Uint8Array(seed.length + 4);
  input.set(seed);
  const counter = new DataView(input.buffer, seed.length);
  let block = null, blocks = 0, at = 32;
  const byte = () => {
    if (at === 32) { counter.setUint32(0, blocks++); block = sha256(input); at = 0; }
    return block[at++];
  };
  /** A whole number from 0 up to, not including, `n`. */
  return (n) => (n <= 16 ? byte() : (byte() << 8) | byte()) % n;
}

function shuffle(rnd, list) {
  list = [...list];
  for (let i = list.length - 1; i > 0; i--) {
    const j = rnd(i + 1);
    [list[i], list[j]] = [list[j], list[i]];
  }
  return list;
}

// ---------------------------------------------------------------- writing CSS

const fix = (n) => String(Math.round(n * 1e4) / 1e4); // toFixed is slow
const UNITS = [["in", 96], ["pc", 16], ["pt", 4 / 3], ["cm", 96 / 2.54], ["mm", 96 / 25.4], ["Q", 96 / 101.6]];

// The physical names of logical directions, per writing mode.
function writing(wm, rtl) {
  const across = wm === 0 ? ["top", "bottom"] : wm === 1 ? ["right", "left"] : ["left", "right"];
  const along = wm === 0 ? ["left", "right"] : ["top", "bottom"];
  if (rtl) along.reverse();
  return {
    "inline-size": wm ? "height" : "width", "block-size": wm ? "width" : "height",
    "inline-start": along[0], "inline-end": along[1], "block-start": across[0], "block-end": across[1],
  };
}

// The declarations of one box, each written in one of many ways that mean the same.
function style(rnd, inherited, flow) {
  const out = [];
  let vars = inherited;
  if (rnd(3) === 0) {
    const name = VARS[rnd(VARS.length)], v = 5 + rnd(90);
    vars = { ...vars, [name]: v };
    out.push(`${name}:${v}px`);
  }

  function length(v, base, depth = 0) {
    const other = 3 + rnd(80);
    const inner = (x) => (depth ? `${fix(x)}px` : length(x, base, 1));
    switch (rnd(9)) {
      case 0: case 1: if (base) return `${fix((v / base) * 100)}%`; break;
      case 2: return `calc(${inner(v - other)} + ${other}px)`;
      case 3: return `calc(${inner(v + other)} - ${other}px)`;
      case 4: { const k = 2 + rnd(4); return `calc(${k}*${inner(v / k)})`; }
      case 5: return rnd(2) ? `min(${inner(v)},${fix(v + other)}px)` : `max(${fix(v - other)}px,${inner(v)})`;
      case 6: return `clamp(${fix(v - other)}px,${inner(v)},${fix(v + 9)}px)`;
      case 7: { const [unit, px] = UNITS[rnd(UNITS.length)]; return `${fix(v / px)}${unit}`; }
      case 8: {
        const known = Object.keys(vars);
        if (!known.length) return `var(--z,${inner(v)})`;
        const name = known[rnd(known.length)];
        return `calc(var(${name}) + ${fix(v - vars[name])}px)`;
      }
    }
    return `${fix(v)}px`;
  }

  const name = (prop) => {
    if (!flow || rnd(2)) return prop;
    if (flow[prop]) return flow[prop];
    const m = /^(max-|margin-)(.*)$/.exec(prop);
    return m ? m[1] + flow[m[2]] : prop;
  };

  return {
    vars,
    length,
    put(prop, value) {
      out.push(`${prop}:${value}`);
    },
    /** A property whose value is a length. `base`: what its percentages are of, if they can be used. */
    size(prop, v, base) {
      const value = length(v, base), junk = 10 + rnd(300);
      switch (rnd(8)) {
        case 0: out.push(`${name(prop)}:${junk}px`, `${name(prop)}:${value}`); break; // overridden
        case 1: out.push(`${name(prop)}:${value}!important`, `${name(prop)}:${junk}px`); break;
        case 2: out.push(`${name(prop)}:${value}`, `${name(prop)}:${junk}${["xp", "px px", "%%"][rnd(3)]}`); break; // invalid, so ignored
        default: out.push(`${name(prop)}:${value}`);
      }
    },
    text: () => out.join(";"),
  };
}

function transform(rnd, css, w, h) {
  if (rnd(3) === 0) return (x, y) => [x, y];
  const ox = rnd(w), oy = rnd(h);
  css.put("transform-origin", `${css.length(ox, w)} ${css.length(oy, h)}`);
  const steps = [], names = [];
  for (let n = 1 + rnd(2); n > 0; n--) {
    const kind = rnd(6);
    if (kind === 0) {
      const deg = 5 * (1 + rnd(71)), t = (deg * Math.PI) / 180, c = Math.cos(t), s = Math.sin(t);
      names.push(rnd(2) ? `rotate(${deg}deg)` : `rotate(${fix(deg / 360)}turn)`);
      steps.push((x, y) => [c * x - s * y, s * x + c * y]);
    } else if (kind === 1) {
      const a = (5 + rnd(8)) / 10, b = rnd(4) ? a : -a;
      names.push(`scale(${a},${b})`);
      steps.push((x, y) => [a * x, b * y]);
    } else if (kind === 2) {
      const a = rnd(120) - 60, b = rnd(120) - 60;
      names.push(`translate(${css.length(a, w)},${css.length(b, h)})`);
      steps.push((x, y) => [x + a, y + b]);
    } else if (kind === 3) {
      const a = (rnd(9) - 4) / 10, b = (rnd(9) - 4) / 10;
      names.push(`matrix(1,${a},${b},1,0,0)`);
      steps.push((x, y) => [x + b * y, a * x + y]);
    } else if (kind === 4) {
      const deg = 5 + rnd(30), t = (deg * Math.PI) / 180, tan = Math.tan(t);
      names.push(`skewX(${deg}deg)`);
      steps.push((x, y) => [x + tan * y, y]);
    } else {
      const deg = 5 + rnd(30), t = (deg * Math.PI) / 180, tan = Math.tan(t);
      names.push(`skewY(${deg}deg)`);
      steps.push((x, y) => [x, tan * x + y]);
    }
  }
  css.put("transform", names.join(" "));
  steps.reverse(); // the last one is applied first
  return (x, y) => {
    let p = [x - ox, y - oy];
    for (const step of steps) p = step(...p);
    return [p[0] + ox, p[1] + oy];
  };
}

// -------------------------------------------------------------- layout rules
// Each gets the container's content box, `I` along the text and `B` across it.

// Flexible lengths, lines, order, alignment, gap and cross-axis distribution.
function flex({ rnd, css, item, I, B }) {
  const column = rnd(3) === 0, back = rnd(3) === 0, wrap = !column && rnd(2) === 0, up = wrap && rnd(3) === 0;
  const [M, C] = column ? [B, I] : [I, B];
  css.put("display", "flex");
  css.put("flex-direction", (column ? "column" : "row") + (back ? "-reverse" : ""));

  // Gap between items (main axis) and between lines (cross axis).
  const mainGap = Math.round(M * (2 + rnd(6)) / 100);
  const crossGap = wrap ? Math.round(C * (2 + rnd(5)) / 100) : 0;
  const rg = column ? mainGap : crossGap, cg = column ? crossGap : mainGap;
  if (rnd(3) === 0) { css.put("row-gap", rg ? css.length(rg) : "0"); css.put("column-gap", cg ? css.length(cg) : "0"); }
  else css.put("gap", `${rg ? css.length(rg) : "0"} ${cg ? css.length(cg) : "0"}`);

  const acNames = ["flex-start", "center", "flex-end", "space-between", "space-around"];
  const ac = wrap ? 1 + rnd(acNames.length - 1) : 0;
  // `place-content` is a shorthand for both align-content and justify-content.
  const placeContent = wrap && rnd(3) === 0;
  if (wrap) {
    css.put("flex-wrap", up ? "wrap-reverse" : "wrap");
    if (placeContent) css.put("place-content", acNames[ac]);
    else css.put("align-content", acNames[ac]);
  }
  const grows = rnd(3) > 0;
  const justify = placeContent ? ac : grows ? 0 : rnd(6);
  if (justify) css.put("justify-content", ["", "center", "flex-end", "space-between", "space-around", "space-evenly"][justify]);

  const n = 3;
  const items = Array.from({ length: n }, (_, at) => {
    const base = Math.round(M * (0.08 + rnd(wrap ? 40 : 28) / 100));
    const it = { at, order: rnd(3) - 1, base, grow: grows ? rnd(4) : 0, shrink: justify ? 1 + rnd(3) : rnd(3), before: rnd(3) ? 0 : Math.round((M * rnd(10)) / 100), max: Infinity, min: 0, cross: 0, align: 0, autoEnd: false };
    if (it.grow && rnd(3) === 0) it.max = base + rnd(40);
    if (it.shrink && !it.grow && rnd(3) === 0) it.min = Math.round(base * (0.4 + rnd(40) / 100));

    else if (wrap || rnd(2)) { it.cross = Math.round(C * (0.15 + rnd(25) / 100)); it.align = rnd(4); }
    if (!justify && !wrap && rnd(5) === 0) it.autoEnd = true;
    return it;
  });

  const lines = [[]];
  let used = 0;
  for (const it of items.slice().sort((a, b) => a.order - b.order || a.at - b.at)) {
    const lineLen = lines[lines.length - 1].length;
    const gapBefore = lineLen > 0 ? mainGap : 0;
    if (wrap && used && Math.abs(used + gapBefore + it.base + it.before - M) < NEAR) it.base += it.base > 20 ? -2 * NEAR : 2 * NEAR;
    it.max = Math.max(it.max, it.base);
    const outer = it.base + it.before;
    if (wrap && used && used + gapBefore + outer > M) { lines.push([]); used = 0; }
    lines[lines.length - 1].push(it);
    used += (lines[lines.length - 1].length > 1 ? mainGap : 0) + outer;
  }

  // Cross-axis sizing and align-content distribution.
  const lineHeights = lines.map((line) => wrap ? Math.max(...line.map((it) => it.cross)) : C);
  const nLines = lines.length;
  const linesSize = lineHeights.reduce((s, h) => s + h, 0) + crossGap * Math.max(0, nLines - 1);
  const crossFree = Math.max(0, C - linesSize);
  let acStart = 0, acExtra = 0;
  if (ac === 1) acStart = crossFree / 2;
  else if (ac === 2) acStart = crossFree;
  else if (ac === 3 && nLines > 1) acExtra = crossFree / (nLines - 1);
  else if (ac === 4) { acExtra = crossFree / nLines; acStart = acExtra / 2; }

  let across = acStart;
  for (let li = 0; li < nLines; li++) {
    const line = lines[li];
    const gaps = mainGap * Math.max(0, line.length - 1);
    resolve(line, M - gaps);
    const height = lineHeights[li];
    const free = Math.max(0, M - line.reduce((s, it) => s + it.size + it.before, 0) - gaps), k = line.length;
    const autoCount = line.filter((it) => it.autoEnd).length;
    const hasAuto = autoCount > 0;
    let [m, jGap] = hasAuto ? [0, 0] : [[0, 0], [free / 2, 0], [free, 0], k > 1 ? [0, free / (k - 1)] : [0, 0], [free / k / 2, free / k], [free / (k + 1), free / (k + 1)]][justify];
    let autoFree = hasAuto ? free : 0;
    const autoShare = hasAuto ? free / autoCount : 0;
    for (let ki = 0; ki < k; ki++) {
      const it = line[ki];
      if (ki > 0) m += mainGap;
      m += it.before;
      const c = it.cross || height;
      const shift = [0, 0, (height - c) / 2, height - c][it.align];
      const x = back ? M - m - it.size : m;
      const y = up ? C - across - shift - c : across + shift;
      it.r = column ? [y, x, c, it.size] : [x, y, it.size, c];
      m += it.size + jGap;
      if (it.autoEnd && autoFree > 0) { m += autoShare; autoFree -= autoShare; }
    }
    across += height + crossGap + acExtra;
  }

  for (const it of items) {
    const raw = rnd(21) - 10;
    const deg = raw === 0 ? (rnd(2) ? 3 : -3) : raw;
    const c = item(it.r, deg);
    c.put("transform", `rotate(${deg}deg)`);
    c.put("transform-origin", "center");
    if (rnd(2)) c.put("flex", `${it.grow} ${it.shrink} ${c.length(it.base, M)}`);
    else {
      c.put("flex-grow", it.grow);
      c.put("flex-shrink", it.shrink);
      c.size("flex-basis", it.base, M);
    }
    if (it.order) c.put("order", it.order);
    const side = column ? (back ? "margin-block-end" : "margin-block-start") : back ? "margin-inline-end" : "margin-inline-start";
    if (it.before) c.size(side, it.before, I);
    if (it.max < Infinity) c.size(column ? "max-block-size" : "max-inline-size", it.max, M);
    if (it.min) c.size(column ? "min-block-size" : "min-inline-size", it.min, M);
    if (it.cross) c.size(column ? "inline-size" : "block-size", it.cross, C);
    if (it.align) c.put("align-self", ["", "flex-start", "center", "flex-end"][it.align]);
    if (it.autoEnd) { const aeSide = column ? (back ? "margin-block-start" : "margin-block-end") : back ? "margin-inline-start" : "margin-inline-end"; c.put(aeSide, "auto"); }
  }
}

// "Resolving flexible lengths" from the flexbox spec with min/max clamping.
function resolve(line, M) {
  const room = M - line.reduce((s, it) => s + it.base + it.before, 0);
  const factor = (it) => (room > 0 ? it.grow : it.shrink * it.base);
  let open = [];
  for (const it of line) {
    it.size = it.base;
    if (factor(it)) open.push(it);
  }
  while (open.length) {
    const free = M - line.reduce((s, it) => s + it.before + (open.includes(it) ? it.base : it.size), 0);
    const sum = open.reduce((s, it) => s + factor(it), 0);
    let clamped = false;
    for (const it of open) {
      const size = it.base + (free * factor(it)) / sum;
      const lo = it.min || 0;
      it.over = size > it.max || size < lo;
      it.size = Math.max(lo, Math.min(size, it.max));
      clamped ||= it.over;
    }
    open = clamped ? open.filter((it) => !it.over) : [];
  }
}

// Track sizes, spans, gaps, and boxes finding their own cell.
function grid({ rnd, css, item, I, B }) {
  const cols = 3 + rnd(2), rows = 3;
  const gapI = Math.round((I * rnd(4)) / 100), gapB = Math.round((B * rnd(4)) / 100);
  const tracks = [];
  let left = I - gapI * (cols - 1), fr = 0;
  const flexible = rnd(cols); // at least one
  for (let i = 0; i < cols; i++) {
    const px = Math.round((I / cols) * (0.4 + rnd(50) / 100));
    if (i === flexible || rnd(3) === 0) {
      const f = 1 + rnd(3);
      fr += f;
      tracks.push({ f, text: `minmax(0,${f}fr)` }); // a bare "1fr" also grows with what's in it
    } else {
      left -= px;
      const text = css.length(px, I);
      tracks.push({ size: px, text: rnd(4) ? text : `minmax(${text},${fix(px)}px)` });
    }
  }
  for (const t of tracks) t.size ??= (left * t.f) / fr;
  const heights = Array.from({ length: rows }, () => Math.round((B / rows) * (0.5 + rnd(40) / 100)));
  css.put("display", "grid");
  css.put("grid-template-columns", tracks.map((t) => t.text).join(" "));
  css.put("grid-template-rows", heights.map((h) => css.length(h, B)).join(" "));
  css.put("gap", `${css.length(gapB, B)} ${css.length(gapI, I)}`);
  const dense = rnd(2) === 0;
  if (dense) css.put("grid-auto-flow", "row dense");

  const taken = new Set();
  const free = (r, c, rs, cs) => {
    if (c + cs > cols || r + rs > rows) return false;
    for (let y = r; y < r + rs; y++) for (let x = c; x < c + cs; x++) if (taken.has(y * cols + x)) return false;
    return true;
  };
  const take = (it) => { for (let y = it.r; y < it.r + it.rs; y++) for (let x = it.c; x < it.c + it.cs; x++) taken.add(y * cols + x); };

  const items = [];
  const fixed = { set: true, r: rnd(rows), c: rnd(cols), rs: 1, cs: 1, order: 0 };
  fixed.cs += rnd(cols - fixed.c);
  take(fixed);
  let r = 0, c = 0;
  for (let k = 0; k < 3; k++) {
    const it = { rs: 1 + (rnd(4) === 0 ? 1 : 0), cs: 1 + rnd(2), order: k };
    if (dense) r = c = 0;
    while (r < rows && !free(r, c, it.rs, it.cs)) if (++c >= cols) { c = 0; r++; }
    if (r >= rows) break; // the grid is full
    it.r = r; it.c = c;
    take(it);
    items.push(it);
  }
  items.splice(rnd(items.length + 1), 0, fixed);

  const edge = (sizes, gap, from, span) => {
    let at = 0, size = -gap;
    for (let i = 0; i < from; i++) at += sizes[i] + gap;
    for (let i = from; i < from + span; i++) size += sizes[i] + gap;
    return [at, size];
  };
  // A different order in the tree than on the page, now and then.
  const mixed = rnd(2) === 0;
  for (const it of mixed ? shuffle(rnd, items) : items) {
    let [i, iw] = edge(tracks.map((t) => t.size), gapI, it.c, it.cs), [b, bh] = edge(heights, gapB, it.r, it.rs);
    const how = rnd(5), w = iw / 2, h = bh / 2;
    const box = how > 2 ? [i, b, iw, bh] : [i + [0, w / 2, w][how], b + [h, h / 2, 0][how], w, h];
    const el = item(box);
    if (how <= 2) {
      // Percentages are of the cell.
      el.size("inline-size", w, iw);
      el.size("block-size", h, bh);
      el.put("justify-self", ["start", "center", "end"][how]);
      el.put("align-self", ["end", "center", "start"][how]);
    }
    if (it.set) {
      const end = it.c + it.cs;
      el.put("grid-row", rnd(2) ? `${it.r + 1}` : `${it.r - rows - 1}`);
      el.put("grid-column", rnd(2) ? `${it.c + 1}/${end - cols - 1}` : `${it.c + 1}/span ${it.cs}`);
    } else {
      if (it.cs > 1) el.put("grid-column", `span ${it.cs}`);
      if (it.rs > 1) el.put("grid-row", `span ${it.rs}`);
    }
    if (mixed && it.order) el.put("order", it.order);
  }
}

// Boxes flowing like words, line after line.
function inline({ rnd, css, item, I, B, wm }) {
  const align = rnd(3);
  css.put("font-size", "0");
  css.put("line-height", "0");
  css.put("text-align", ["start", "center", "end"][align]);
  const items = Array.from({ length: 4 }, () => ({
    w: Math.round(I * (0.12 + rnd(35) / 100)), h: Math.round(B * (0.1 + rnd(18) / 100)), before: rnd(3) ? 0 : Math.round((I * rnd(10)) / 100), low: rnd(3) === 0,
  }));
  const lines = [];
  let used = Infinity;
  for (const it of items) {
    if (Math.abs(used + it.before + it.w - I) < NEAR) it.w += it.w > 20 ? -2 * NEAR : 2 * NEAR;
    if (used + it.before + it.w > I) { lines.push([]); used = 0; }
    lines[lines.length - 1].push(it);
    used += it.before + it.w;
  }
  let b = 0;
  for (const line of lines) {
    const height = Math.max(...line.map((it) => it.h));
    let i = ((I - line.reduce((s, it) => s + it.before + it.w, 0)) * align) / 2;
    for (const it of line) {
      i += it.before;
      // In vertical-lr the top of a line is on its right, which is where the line ends.
      it.r = [i, b + (it.low !== (wm === 2) ? height - it.h : 0), it.w, it.h];
      i += it.w;
    }
    b += height;
  }
  for (const it of items) {
    const raw = rnd(15) - 7, iDeg = raw === 0 ? (rnd(2) ? 2 : -2) : raw;
    const c = item(it.r, iDeg);
    c.put("transform", `rotate(${iDeg}deg)`); c.put("transform-origin", "center");
    c.put("display", "inline-block");
    c.put("vertical-align", it.low ? "bottom" : "top");
    c.size("inline-size", it.w, I);
    c.size("block-size", it.h, B);
    if (it.before) c.size("margin-inline-start", it.before, I);
  }
}

// Floats going as far up and to their side as there's room.
function float({ rnd, item, I, B, rtl }) {
  const placed = [];
  let top = 0;
  for (let k = 4; k > 0; k--) {
    const right = rnd(2), clear = rnd(4) === 0 ? 1 + rnd(3) : 0;
    let w = Math.max(12, Math.round(I * (0.12 + rnd(35) / 100)));
    let h = Math.round(B * (0.1 + rnd(20) / 100));
    let y0 = top;
    for (const p of placed) if (clear & (p.right ? 2 : 1)) y0 = Math.max(y0, p.y + p.h);
    let x, y = y0;
    for (;;) {
      const near = placed.filter((p) => p.y + p.h > y);
      const from = Math.max(0, ...near.filter((p) => !p.right).map((p) => p.x + p.w)), to = Math.min(I, ...near.filter((p) => p.right).map((p) => p.x));
      if (Math.abs(to - from - w) < NEAR) { w -= 2 * NEAR; y = y0; if (w < 10) break; }
      else if (w <= to - from) { x = right ? to - w : from; break; }
      else y = Math.min(...near.map((p) => p.y + p.h));
    }
    if (w < 10) continue;
    // Two that end level could end either way round, once rounded.
    while (placed.some((p) => Math.abs(p.y + p.h - y - h) < NEAR)) h += NEAR;
    top = y;
    placed.push({ right, x, y, w, h });
    const fRaw = rnd(15) - 7, fDeg = fRaw === 0 ? (rnd(2) ? 2 : -2) : fRaw;
    const c = item([rtl ? I - x - w : x, y, w, h], fDeg);
    c.put("transform", `rotate(${fDeg}deg)`); c.put("transform-origin", "center");
    c.put("float", right ? "right" : "left");
    if (clear) c.put("clear", ["", "left", "right", "both"][clear]);
    c.size("inline-size", w, I);
    c.size("block-size", h, B);
  }
}

// Stacked blocks whose margins collapse, also through empty ones.
function block({ rnd, item, I, B }) {
  let b = 0, more = 0, less = 0, first = true;
  for (let k = 4; k > 0; k--) {
    const empty = !first && rnd(4) === 0;
    const h = empty ? 0 : Math.round(B * (0.08 + rnd(12) / 100));
    const before = rnd(50) - 12, after = rnd(50) - 12;
    more = Math.max(more, before); less = Math.min(less, before);
    const how = rnd(4), start = Math.round((I * rnd(20)) / 100), w = how ? Math.round(I * (0.3 + rnd(40) / 100)) : I - start;
    const bRaw = rnd(15) - 7, bDeg = bRaw === 0 ? (rnd(2) ? 2 : -2) : bRaw;
    const r = empty ? null : [[start, start, (I - w) / 2, I - w][how], b + more + less, w, h];
    const c = item(r, r ? bDeg : undefined);
    if (r) { c.put("transform", `rotate(${bDeg}deg)`); c.put("transform-origin", "center"); }
    c.size("margin-block-start", before, I);
    c.size("margin-block-end", after, I);
    if (!empty) {
      first = false;
      b += more + less + h;
      more = less = 0;
      c.size("block-size", h, B);
      if (how) c.size("inline-size", w, I);
      if (how > 1) c.put("margin-inline-start", "auto");
      else c.size("margin-inline-start", start, I);
      if (how === 2) c.put("margin-inline-end", "auto");
    }
    more = Math.max(more, after); less = Math.min(less, after);
  }
}

// Boxes pinned to the edges of their container.
function absolute({ rnd, item, w, h, wm, rtl }) {
  for (let k = 3; k > 0; k--) {
    const axis = (size) => {
      const a = Math.round((size * rnd(45)) / 100), len = Math.round(size * (0.15 + rnd(35) / 100));
      return { how: rnd(4), a, len, z: size - a - len };
    };
    const X = axis(w), Y = axis(h);
    const at = ({ how, a, len, z }) => [a, a, a, a + z / 4][how]; // see below
    const x = at(X), y = at(Y);
    const i = wm === 0 ? (rtl ? w - x - X.len : x) : rtl ? h - y - Y.len : y;
    const b = wm === 0 ? y : wm === 1 ? w - x - X.len : x;
    const c = item(wm ? [i, b, Y.len, X.len] : [i, b, X.len, Y.len]);
    c.put("position", "absolute");
    for (const [{ how, a, len, z }, from, to, size, full] of [[X, "left", "right", "width", w], [Y, "top", "bottom", "height", h]]) {
      if (how !== 1) c.size(from, a, full);
      if (how !== 0) c.size(to, how === 3 ? z / 2 : z, full);
      if (how !== 2) c.size(size, len, full);
      // Pinned on both sides with room to spare: automatic margins share it.
      if (how === 3) { c.put(`margin-${from}`, "auto"); c.put(`margin-${to}`, "auto"); }
    }
  }
}
