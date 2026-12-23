// The admin panel at <prefix>/panel: what abhi has been doing since this
// instance started. Read-only, behind HTTP Basic auth. See ./panel-view.js.
//
//   abhi({ secret, panel: { password: process.env.ABHI_PANEL_PASSWORD } })

import { constantTimeEqual, b64u, fromUtf8, sha256, unb64u } from "./crypto.js";
import { renderPanel } from "./panel-view.js";
import { Reply } from "./reply.js";

const MIN_PASSWORD = 12;

export function createPanel(input) {
  if (!input) return null;
  const opt = { refresh: 3, ...(typeof input === "string" ? { password: input } : input) };
  if (typeof opt.password !== "string" || opt.password.length < MIN_PASSWORD) {
    throw new Error(`abhi: panel.password must be at least ${MIN_PASSWORD} characters`);
  }
  if (!(opt.refresh >= 0)) throw new Error("abhi: panel.refresh must be a number of seconds, or 0");
  let expected = null;
  const digest = async (s) => b64u(await sha256(s));

  const text = (status, body, headers = {}) => new Reply(body, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex", ...headers },
  });

  return {
    /** Resolves to null when the request carries the password, else the answer. `attempt` counts a guess. */
    async deny(ctx, attempt) {
      // Basic auth sends the password with every request.
      // Plain HTTP is for this machine only: a localhost name, a loopback address, and no proxy serving someone else.
      const proxied = ["x-forwarded-for", "x-forwarded-proto", "forwarded"].some((h) => ctx.headers.get(h));
      const remote = !!ctx.ip && ctx.ip !== "::1" && !ctx.ip.startsWith("127.");
      if (!ctx.https && (!ctx.secure || proxied || remote)) return text(403, "the abhi panel needs HTTPS");
      const challenge = () => text(401, "password required", { "www-authenticate": 'Basic realm="abhi panel", charset="UTF-8"' });
      const [scheme, encoded] = (ctx.headers.get("authorization") || "").split(" ");
      if (!/^basic$/i.test(scheme) || !encoded) return challenge();
      if (await attempt()) return text(429, "too many attempts", { "retry-after": "60" });
      let given;
      try { given = fromUtf8(unb64u(encoded)); } catch { return challenge(); }
      expected ??= await digest(opt.password);
      // Any user name. Digests, so the comparison doesn't leak the length.
      return constantTimeEqual(await digest(given.slice(given.indexOf(":") + 1)), expected) ? null : challenge();
    },
    page(data, nonce, query) {
      return new Reply(renderPanel(data, nonce, opt.refresh, query), {
        status: 200,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "no-store",
          "x-robots-tag": "noindex, nofollow",
          "x-frame-options": "DENY",
          "referrer-policy": "no-referrer",
          "x-content-type-options": "nosniff",
          "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`,
        },
      });
    },
  };
}
