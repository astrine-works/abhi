// Points the "cloudflare:workers" specifier at workers-stub.mjs so that
// src/server/cloudflare.js can be imported under Node. Registered from
// cloudflare.test.mjs; nothing else loads this file.
export async function resolve(specifier, context, nextResolve) {
  if (specifier === "cloudflare:workers") {
    return { url: new URL("./workers-stub.mjs", import.meta.url).href, shortCircuit: true };
  }
  return nextResolve(specifier, context);
}
