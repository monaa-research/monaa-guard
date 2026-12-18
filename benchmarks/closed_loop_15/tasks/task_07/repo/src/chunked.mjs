import { parseChunkSizeLine } from "./hex.mjs";

export class ChunkedDecoder {
  constructor() {
    this.buf = Buffer.alloc(0);
    this.chunks = [];
    this.done = false;
    this.expecting = "size";
    this.remaining = 0;
  }

  push(data) {
    if (this.done) return;
    this.buf = Buffer.concat([this.buf, Buffer.from(data)]);
    while (true) {
      if (this.expecting === "size") {
        const crlf = this.buf.indexOf("\r\n");
        if (crlf === -1) break;
        const line = this.buf.subarray(0, crlf).toString("ascii");
        this.buf = this.buf.subarray(crlf + 2);
        const sz = parseChunkSizeLine(line);
        if (sz === 0) {
          this.expecting = "trailers";
        } else {
          this.remaining = sz;
          this.expecting = "data";
        }
      } else if (this.expecting === "data") {
        if (this.buf.length < this.remaining) break;
        this.chunks.push(this.buf.subarray(0, this.remaining));
        // BUG 2: assumes CRLF is already present in buf and blindly drops 2 bytes
        this.buf = this.buf.subarray(this.remaining + 2);
        this.remaining = 0;
        this.expecting = "size";
      } else if (this.expecting === "trailers") {
        // BUG 3: ignores trailer lines and only checks buffer start for `\r\n`
        this.done = true;
        break;
      }
    }
  }

  text() {
    return Buffer.concat(this.chunks).toString("utf8");
  }
}
