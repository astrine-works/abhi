// What the guard answers with internally: a Response without its streams.
// Building a web Response only for the Node adapter to read it back out took
// about a third of the time spent on a flooded request.
export class Reply {
  /** @param {string | Uint8Array | null} body */
  constructor(body, { status = 200, headers = {} } = {}) {
    this.body = body;
    this.status = status;
    this.headers = headers;
  }

  toResponse() {
    // Workers: encodeBody "manual" means a compressed body already is.
    return new Response(this.body, { status: this.status, headers: this.headers, encodeBody: "manual" });
  }
}

/** For web-standard callers. A custom blocked handler may have returned a real Response already. */
export const toResponse = (reply) => (reply instanceof Reply ? reply.toResponse() : reply);
