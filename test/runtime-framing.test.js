'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { JsonRpcFramer, encodeFrame, launchSupervised, openValidatedFixture } = require('../lib/runtime/framing');
test('split UTF-8 and multiple frames', () => { const p = new JsonRpcFramer(100); const b = Buffer.from('{"text":"€"}\n{}\n'); const i = b.indexOf(Buffer.from('€')); assert.deepEqual(p.push(b.subarray(0, i + 1)), []); assert.deepEqual(p.push(b.subarray(i + 1)), [{ text: '€' }, {}]); p.end(); });
test('invalid UTF-8, oversized and truncated frames fail closed', () => { let p = new JsonRpcFramer(4); assert.throws(() => p.push(Buffer.from([255, 10])), { code: 'INVALID_UTF8' }); assert.throws(() => p.push(Buffer.from('{}\n')), { code: 'FRAMER_CLOSED' }); p = new JsonRpcFramer(4); assert.throws(() => p.push(Buffer.from('12345')), { code: 'FRAME_TOO_LARGE' }); p = new JsonRpcFramer(4); p.push(Buffer.from('{}')); assert.throws(() => p.end(), { code: 'TRUNCATED_FRAME' }); });
test('invalid JSON and output bounds are rejected', () => { assert.throws(() => new JsonRpcFramer().push(Buffer.from('{\n')), { code: 'INVALID_JSON' }); assert.throws(() => encodeFrame({ x: 1 }, 2), { code: 'FRAME_TOO_LARGE' }); assert.equal(encodeFrame({ x: 1 }).toString(), '{"x":1}\n'); });
test('unimplemented native boundaries refuse operation', () => { assert.throws(launchSupervised, { code: 'WINDOWS_NATIVE_BOUNDARY_UNAVAILABLE' }); assert.throws(openValidatedFixture, { code: 'WINDOWS_NATIVE_BOUNDARY_UNAVAILABLE' }); });
