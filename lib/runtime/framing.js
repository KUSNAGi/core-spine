'use strict';
const { TextDecoder } = require('node:util');
class FrameError extends Error { constructor(code) { super(code); this.code = code; } }
class JsonRpcFramer {
  constructor(max = 65536) { if (!Number.isSafeInteger(max) || max < 1) throw new TypeError('invalid bound'); this.max = max; this.pending = Buffer.alloc(0); this.closed = false; }
  push(chunk) {
    if (this.closed) throw new FrameError('FRAMER_CLOSED');
    if (!Buffer.isBuffer(chunk)) throw new TypeError('expected Buffer');
    const frames = []; let start = 0;
    try {
      for (let i = 0; i < chunk.length; i++) {
        if (chunk[i] !== 10) continue;
        const part = chunk.subarray(start, i);
        if (this.pending.length + part.length > this.max) throw new FrameError('FRAME_TOO_LARGE');
        let body = Buffer.concat([this.pending, part]); this.pending = Buffer.alloc(0);
        if (body.length && body[body.length - 1] === 13) body = body.subarray(0, -1);
        let text; try { text = new TextDecoder('utf-8', { fatal: true }).decode(body); } catch { throw new FrameError('INVALID_UTF8'); }
        try { frames.push(JSON.parse(text)); } catch { throw new FrameError('INVALID_JSON'); }
        start = i + 1;
      }
      const tail = chunk.subarray(start);
      if (this.pending.length + tail.length > this.max) throw new FrameError('FRAME_TOO_LARGE');
      this.pending = Buffer.concat([this.pending, tail]); return frames;
    } catch (error) { this.closed = true; this.pending = Buffer.alloc(0); throw error; }
  }
  end() { if (this.closed) throw new FrameError('FRAMER_CLOSED'); this.closed = true; if (this.pending.length) { this.pending = Buffer.alloc(0); throw new FrameError('TRUNCATED_FRAME'); } }
}
function encodeFrame(value, max = 65536) { const text = JSON.stringify(value); if (typeof text !== 'string') throw new FrameError('INVALID_JSON'); const body = Buffer.from(text, 'utf8'); if (body.length > max) throw new FrameError('FRAME_TOO_LARGE'); return Buffer.concat([body, Buffer.from('\n')]); }
function launchSupervised() { throw new FrameError('WINDOWS_NATIVE_BOUNDARY_UNAVAILABLE'); }
function openValidatedFixture() { throw new FrameError('WINDOWS_NATIVE_BOUNDARY_UNAVAILABLE'); }
module.exports = { FrameError, JsonRpcFramer, encodeFrame, launchSupervised, openValidatedFixture };
