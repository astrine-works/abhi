// Builds the challenge's tree of boxes and reports where this browser puts them.
// See ../server/probe.js.

const HOST = ["all:initial", "position:absolute", "top:0", "left:0", "width:0", "height:0", "overflow:hidden", "visibility:hidden", "direction:ltr"];

/** x, y, width and height of every box that's asked for, one after the other. */
export function measure(tree) {
  const read = [];
  const build = ([css, kids, wanted]) => {
    const el = document.createElement("div");
    el.style.cssText = css; // not a style attribute, which a Content Security Policy can refuse
    if (wanted) read.push(el);
    for (const kid of kids) el.appendChild(build(kid));
    return el;
  };
  // A shadow root keeps the page's own styles out. It's gone again before the browser paints.
  const host = document.createElement("div");
  host.style.cssText = HOST.map((d) => `${d}!important`).join(";");
  const root = build(tree);
  host.attachShadow({ mode: "closed" }).appendChild(root);
  document.documentElement.appendChild(host);
  // Relative to the root, in its own scale: the page may be zoomed or transformed.
  const at = root.getBoundingClientRect(), k = parseFloat(root.style.width) / at.width;
  const out = [];
  for (const el of read) {
    const r = el.getBoundingClientRect();
    for (const v of [r.left - at.left, r.top - at.top, r.width, r.height]) out.push(Math.round(v * k * 10) / 10);
  }
  host.remove();
  return out;
}
