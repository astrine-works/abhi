import type { Store } from "./index.js";

/** `command` sends one raw Redis command with your own client. */
export function redisStore(command: (...args: string[]) => unknown, options?: { prefix?: string }): Store;
