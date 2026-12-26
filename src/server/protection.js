export const PROTECTION_LEVELS = ["relaxed", "balanced", "strict"];

export const PROTECTION_PRESETS = {
  relaxed: {
    guard: { clientLimit: 24000, passLimit: 4800, tokenTTL: 12 * 3600, strikes: 8 },
    pow: { bits: [7, 9, 10] },
    thresholds: { stepUp: 40, block: 85 },
    rateLimit: { challenges: 160, verifies: 120 },
    shield: { attackAt: 3000, extraBits: 2, attackPassTTL: 1800, maxNewPerSecond: 400, maxUnsolved: 120 },
    apiLimit: 240,
    harden: { maxConnections: 10000, perClient: 1000 },
  },
  balanced: {
    guard: {},
    pow: {},
    thresholds: {},
    rateLimit: {},
    shield: {},
    apiLimit: 60,
    harden: {},
  },
  strict: {
    guard: { clientLimit: 3000, passLimit: 600, tokenTTL: 3 * 3600, strikes: 3 },
    pow: { bits: [9, 11, 12] },
    thresholds: { stepUp: 25, block: 60 },
    rateLimit: { challenges: 20, verifies: 15 },
    shield: { attackAt: 300, extraBits: 3, attackPassTTL: 600, maxNewPerSecond: 50, maxUnsolved: 15 },
    apiLimit: 30,
    harden: { maxConnections: 2500, perClient: 100 },
  },
};
