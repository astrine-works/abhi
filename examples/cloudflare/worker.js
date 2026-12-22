// abhi in front of your site as a Cloudflare Worker.
// Copy this folder, `npm install @astrine-works/abhi`, then:
//   npx wrangler secret put ABHI_SECRET
//   npx wrangler deploy
import { cloudflare, AbhiStore } from "@astrine-works/abhi/cloudflare";

export { AbhiStore };
const abhiFor = cloudflare({ shield: true });

export default {
  async fetch(request, env) {
    const blocked = await abhiFor(env).fetch(request);
    if (blocked) return blocked;
    return fetch(request); // verified: on to your site
  },
};
