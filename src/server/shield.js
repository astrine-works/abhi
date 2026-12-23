// Site-wide flood defence. It only ever looks at visitors who don't hold a
// pass yet: people who are already verified are never slowed down by it.
//
//   attack mode    more than `attackAt` new visitors in a minute raises the
//                  puzzle difficulty and shortens passes for `attackMs`.
//   load shedding  more than `maxNewPerSecond` new visitors in a second get a
//                  tiny "try again" answer instead of a challenge. It carries a
//                  signed ticket, and whoever comes back with one is counted
//                  separately, so a flood that ignores cookies can't crowd out
//                  the browsers that wait their turn. That lane is wider:
//                  a challenge costs us little more than turning someone away,
//                  and checking the answers has a limit of its own.
//
// Counting happens in memory, per instance, so a flood costs no store traffic.
// Only the "we're under attack" flag is shared through the store.

const DEFAULTS = { attackAt: 600, attackMs: 300_000, extraBits: 2, attackPassTTL: 900, maxNewPerSecond: 100 };
const FLAG = "sh:attack";
const REREAD_MS = 2000;
const TICKET_LANE = 10; // times maxNewPerSecond
const SHARE = 100; // clients it takes, at least, to start attack mode

export function createShield(input, store) {
  if (!input) return null;
  const opt = { ...DEFAULTS, ...(input === true ? {} : input) };
  for (const k of Object.keys(DEFAULTS)) {
    if (!(opt[k] >= 0)) throw new Error(`abhi: shield.${k} must be a number >= 0`);
  }

  const share = Math.max(1, Math.ceil(opt.attackAt / SHARE));
  let minute = 0, inMinute = 0, second = 0, newcomers = 0, returning = 0, blocks = 0, strangers = 0;
  let attack = false, readAt = 0;
  let from = new Map(); // client -> its part of inMinute, so never more than attackAt entries

  const tick = (now) => {
    const s = Math.floor(now / 1000);
    if (s !== second) { second = s; newcomers = returning = blocks = strangers = 0; }
  };

  // Count a visit towards attack mode. True for the one that tips it over.
  // A few busy addresses are for the rate limits: they must not be able to make
  // the puzzle harder for everyone.
  function tips(who, now) {
    if (now - minute >= 60_000) { minute = now; inMinute = 0; from = new Map(); }
    if (inMinute > opt.attackAt) return false;
    if (who) {
      const n = from.get(who) || 0;
      if (n >= share) return false;
      from.set(who, n + 1);
    }
    return ++inMinute > opt.attackAt;
  }

  async function underAttack() {
    const now = Date.now();
    if (now - readAt >= Math.min(REREAD_MS, opt.attackMs)) {
      readAt = now;
      attack = !!(await store.get(FLAG));
    }
    return attack;
  }

  return {
    extraBits: opt.extraBits,
    attackPassTTL: opt.attackPassTTL,
    underAttack,
    /** Count a blocked request. True: too many right now for the full blocked page. */
    blocksFlooding() {
      tick(Date.now());
      return ++blocks > opt.maxNewPerSecond;
    },
    /** Count a script's request without a pass. True: too many right now to look up who is banned. */
    scriptsFlooding() {
      tick(Date.now());
      return ++strangers > opt.maxNewPerSecond;
    },
    /** Is this lane used up for now? Doesn't count. */
    full(hasTicket) {
      tick(Date.now());
      return hasTicket ? returning >= opt.maxNewPerSecond * TICKET_LANE : newcomers >= opt.maxNewPerSecond;
    },
    /**
     * Count a new visitor. `who` is the address to hold it against, if it's one
     * client's. `shed`: turn them away for now. `started`: this one tipped the
     * site into attack mode.
     */
    async arrive(hasTicket, who) {
      const now = Date.now();
      tick(now);
      const shed = hasTicket ? ++returning > opt.maxNewPerSecond * TICKET_LANE : ++newcomers > opt.maxNewPerSecond;

      let started = false;
      // Once per minute at most, so a long flood keeps extending the flag.
      if (tips(who, now)) {
        started = !(await underAttack());
        attack = true;
        readAt = now;
        await store.set(FLAG, 1, opt.attackMs);
      }
      return { shed, started };
    },
  };
}
