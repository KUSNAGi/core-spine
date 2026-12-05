'use strict';
const { parseFrame } = require('../stdio-proxy');
const { encodeFrame } = require('./framing');

// Stream-only MCP client: caller supplies an already supervised transport.
class DownstreamClient {
  constructor({ input, output, stderr, terminate, timeoutMs = 5000, maxFrameBytes = 65536, maxDiagnosticsBytes = 4096 }) {
    if (!input || !output || typeof terminate !== 'function' || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || !Number.isSafeInteger(maxFrameBytes) || maxFrameBytes < 1 || !Number.isSafeInteger(maxDiagnosticsBytes) || maxDiagnosticsBytes < 0) throw new TypeError('invalid transport');
    Object.assign(this, { input, output, stderr, terminate, timeoutMs, maxFrameBytes, maxDiagnosticsBytes });
    this.buffer = Buffer.alloc(0); this.diagnostics = 0; this.pending = null; this.nextId = 1; this.state = 'new'; this.stopping = null;
    output.on('data', chunk => this.onData(chunk));
    output.on('end', () => this.fail('DOWNSTREAM_EOF'));
    output.on('error', () => this.fail('DOWNSTREAM_IO_ERROR'));
    input.on('error', () => this.fail('DOWNSTREAM_IO_ERROR'));
    if (stderr) { stderr.on('data', chunk => { if (!Buffer.isBuffer(chunk) || (this.diagnostics += chunk.length) > this.maxDiagnosticsBytes) this.fail('DOWNSTREAM_DIAGNOSTICS_LIMIT'); }); stderr.on('error', () => this.fail('DOWNSTREAM_IO_ERROR')); }
  }
  onData(chunk) {
    if (this.state === 'closed') return;
    try {
      if (!Buffer.isBuffer(chunk)) throw Error();
      let start = 0;
      for (let i = 0; i < chunk.length; i++) {
        if (chunk[i] !== 10) continue;
        const part = chunk.subarray(start, i); if (this.buffer.length + part.length > this.maxFrameBytes) throw Error();
        let frame = Buffer.concat([this.buffer, part]); this.buffer = Buffer.alloc(0); start = i + 1;
        if (frame.length && frame[frame.length - 1] === 13) frame = frame.subarray(0, -1);
        const { value } = parseFrame(frame);
        if (!value || Array.isArray(value) || value.jsonrpc !== '2.0' || Object.keys(value).some(k => !['jsonrpc','id','result','error'].includes(k)) || !this.pending || value.id !== this.pending.id || (Object.hasOwn(value,'result') === Object.hasOwn(value,'error'))) throw Error();
        const p = this.pending; this.pending = null; clearTimeout(p.timer);
        if (Object.hasOwn(value,'error')) { p.reject(new Error('DOWNSTREAM_RPC_ERROR')); } else p.resolve(value.result);
      }
      const tail = chunk.subarray(start); if (this.buffer.length + tail.length > this.maxFrameBytes) throw Error(); this.buffer = Buffer.concat([this.buffer, tail]);
    } catch { this.fail('DOWNSTREAM_PROTOCOL_ERROR'); }
  }
  fail(code) { if (this.state === 'closed') return; this.state = 'closed'; if (this.pending) { const p = this.pending; this.pending = null; clearTimeout(p.timer); p.reject(new Error(code)); } this.input.destroy(); this.output.destroy(); if (this.stderr) this.stderr.destroy(); this.stopping = Promise.resolve().then(() => this.terminate()).then(() => null, () => new Error('DOWNSTREAM_TERMINATION_FAILED')); }
  async close() { this.fail('DOWNSTREAM_CLOSED'); if (this.stopping) { const error = await this.stopping; if (error) throw error; } }
  async request(method, params) {
    if (this.state === 'closed' || this.pending) throw new Error('DOWNSTREAM_UNAVAILABLE');
    const id = this.nextId++; if (!Number.isSafeInteger(id)) { this.fail('DOWNSTREAM_ID_EXHAUSTED'); throw new Error('DOWNSTREAM_ID_EXHAUSTED'); }
    const frame = encodeFrame({ jsonrpc: '2.0', id, method, params }, this.maxFrameBytes);
    return new Promise((resolve,reject) => {
      const timer = setTimeout(() => this.fail('DOWNSTREAM_TIMEOUT'), this.timeoutMs);
      this.pending = { id, resolve, reject, timer };
      try { this.input.write(frame, err => { if (err) this.fail('DOWNSTREAM_IO_ERROR'); }); } catch { this.fail('DOWNSTREAM_IO_ERROR'); }
    });
  }
  async initialize() {
    if (this.state !== 'new') throw new Error('DOWNSTREAM_UNAVAILABLE');
    this.state = 'initializing';
    try {
      const result = await this.request('initialize', { protocolVersion:'2025-11-25', capabilities:{}, clientInfo:{name:'core-spine',version:'0.1'} });
      if (!result || result.protocolVersion !== '2025-11-25') throw new Error('DOWNSTREAM_VERSION_MISMATCH');
      const notification = encodeFrame({ jsonrpc:'2.0', method:'notifications/initialized' }, this.maxFrameBytes);
      await new Promise((resolve,reject) => { const timer=setTimeout(() => reject(new Error('DOWNSTREAM_TIMEOUT')),this.timeoutMs); try { this.input.write(notification, err => { clearTimeout(timer); err ? reject(err) : resolve(); }); } catch (error) { clearTimeout(timer); reject(error); } });
      if (this.state === 'closed') throw new Error('DOWNSTREAM_UNAVAILABLE');
      this.state = 'ready';
    } catch (error) { this.fail('DOWNSTREAM_INITIALIZATION_FAILED'); throw error; }
  }
  async call(toolId, args) {
    if (this.state !== 'ready' || typeof toolId !== 'string' || !toolId) throw new Error('DOWNSTREAM_UNAVAILABLE');
    return this.request('tools/call', { name:toolId, arguments:args });
  }
}
module.exports = { DownstreamClient };
