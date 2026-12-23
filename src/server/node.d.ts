import type { Server } from "node:net";
import type { Guard } from "./index.js";

export interface HardenOptions {
  maxConnections?: number;
  perClient?: number;
  headersMs?: number;
  stalledMs?: number;
}

export function harden<S extends Server>(server: S, guard: Guard, options?: HardenOptions): S;
