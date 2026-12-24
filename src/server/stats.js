// Counters behind the panel. In memory and per instance, so a flood costs no
// store traffic. Everything is bounded: reasons and request fields are partly
// chosen by the client.

const MAX_REASONS = 200;
const RECENT = 50;
const SLOT_MS = 5000;
const SLOTS = 60; // the traffic chart: the last five minutes

// "sig:platform:Win32-vs-linux" -> "sig:platform"; UA and network rules keep their name.
const family = (reason) => String(reason).split(":", /^(?:ua|net):/.test(reason) ? 3 : 2).join(":").slice(0, 60);
const clip = (s, n) => String(s ?? "").slice(0, n);

export function createStats() {
  const since = Date.now();
  const totals = { challenge: 0, pass: 0, "step-up": 0, fail: 0, block: 0, allow: 0, ban: 0, attack: 0 };
  const reasons = new Map();
  const recent = new Array(RECENT);
  let next = 0;
  const slots = Array.from({ length: SLOTS }, () => ({ id: -1, served: 0, refused: 0 }));
  const counted = new WeakMap(); // request -> where it was counted as served

  return {
    /**
     * One request for the traffic chart. Served means it went on to the app;
     * anything abhi answered itself, a checking page included, is refused.
     * A request counts once, and a later middleware refusing it moves it over.
     */
    traffic(request, served) {
      const before = counted.get(request);
      if (before === null || (before && served)) return;
      const id = Math.floor(Date.now() / SLOT_MS), slot = slots[id % SLOTS];
      if (slot.id !== id) { slot.id = id; slot.served = 0; slot.refused = 0; }
      if (before && before.slot.id === before.id) before.slot.served--;
      slot[served ? "served" : "refused"]++;
      counted.set(request, served ? { slot, id } : null);
    },
    add(event) {
      totals[event.type]++;
      // Ordinary traffic would push everything worth reading out of the list.
      if (event.type === "challenge" || event.type === "pass") return;
      const why = (event.reasons || []).slice(0, 8);
      for (const r of why) {
        const k = family(r);
        if (reasons.has(k) || reasons.size < MAX_REASONS) reasons.set(k, (reasons.get(k) || 0) + 1);
      }
      recent[next % RECENT] = {
        id: next++, at: Date.now(), type: event.type, ip: clip(event.ip, 45), path: clip(event.path, 120), ua: clip(event.ua, 200),
        reasons: why.map((r) => clip(r, 80)),
      };
    },
    snapshot() {
      const list = [];
      for (let i = next - 1; i >= Math.max(0, next - RECENT); i--) list.push(recent[i % RECENT]);
      const last = Math.floor(Date.now() / SLOT_MS);
      const series = Array.from({ length: SLOTS }, (_, i) => {
        const id = last - SLOTS + 1 + i, slot = slots[id % SLOTS];
        return slot.id === id ? [slot.served, slot.refused] : [0, 0];
      });
      return {
        since,
        series,
        totals: { ...totals },
        reasons: [...reasons].sort((a, b) => b[1] - a[1]).slice(0, 15),
        recent: list,
      };
    },
  };
}
