// Stand-in for the DurableObject base class from "cloudflare:workers".
// Only used by cloudflare.test.mjs, through workers-loader.mjs.
export class DurableObject {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }
}
