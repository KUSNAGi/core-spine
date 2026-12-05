'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { PassThrough } = require('node:stream');
const { DownstreamClient } = require('../lib/runtime/downstream-client');
function harness(onRequest, options = {}) {
  const input = new PassThrough(), output = new PassThrough(), stderr = new PassThrough(); let terminated = 0;
  const client = new DownstreamClient({ input, output, stderr, terminate: () => { terminated++; }, timeoutMs:50, ...options });
  let pending = '';
  input.on('data', bytes => { pending += bytes.toString(); let i; while ((i = pending.indexOf('\n')) >= 0) { const frame = JSON.parse(pending.slice(0,i)); pending = pending.slice(i+1); onRequest(frame, output); } });
  return { client, output, stderr, count:() => terminated };
}
const reply = (output, id, result) => output.write(JSON.stringify({jsonrpc:'2.0',id,result})+'\n');
test('pinned initialize, notification and correlated call', async () => {
  const seen = [];
  const h = harness((frame, out) => { seen.push(frame); if (frame.method === 'initialize') reply(out,frame.id,{protocolVersion:'2025-11-25'}); if (frame.method === 'tools/call') reply(out,frame.id,{content:[]}); });
  await h.client.initialize(); assert.deepEqual(await h.client.call('read_note',{path:'note.txt'}),{content:[]}); assert.deepEqual(seen.map(x=>x.method),['initialize','notifications/initialized','tools/call']); assert.notEqual(seen[0].id,seen[2].id); await h.client.close(); assert.equal(h.count(),1);
});
test('mismatched id and server requests fail closed', async () => {
  const h = harness((frame, out) => { if(frame.method==='initialize') reply(out,frame.id+1,{protocolVersion:'2025-11-25'}); });
  await assert.rejects(h.client.initialize(),/DOWNSTREAM_PROTOCOL_ERROR/); await h.client.close(); assert.equal(h.count(),1);
  const g = harness((frame, out) => { if(frame.method==='initialize') out.write('{"jsonrpc":"2.0","id":4,"method":"evil"}\n'); });
  await assert.rejects(g.client.initialize(),/DOWNSTREAM_PROTOCOL_ERROR/); await g.client.close(); assert.equal(g.count(),1);
});
test('wrong revision, timeout and EOF close the transport', async () => {
  let h = harness((frame,out)=> { if(frame.method==='initialize') reply(out,frame.id,{protocolVersion:'wrong'}); });
  await assert.rejects(h.client.initialize(),/DOWNSTREAM_VERSION_MISMATCH/); await h.client.close(); assert.equal(h.count(),1);
  h = harness(()=>{}); await assert.rejects(h.client.initialize(),/DOWNSTREAM_TIMEOUT/); await h.client.close(); assert.equal(h.count(),1);
  h = harness((frame,out)=> { if(frame.method==='initialize') out.end(); }); await assert.rejects(h.client.initialize(),/DOWNSTREAM_EOF/); await h.client.close(); assert.equal(h.count(),1);
});
test('oversized messages and duplicate keys fail closed', async () => {
  let h = harness((frame,out)=> { if(frame.method==='initialize') out.write(Buffer.alloc(1025,65)); },{maxFrameBytes:1024});
  await assert.rejects(h.client.initialize(),/DOWNSTREAM_PROTOCOL_ERROR/); await h.client.close();
  h = harness((frame,out)=> { if(frame.method==='initialize') out.write('{"jsonrpc":"2.0","id":1,"id":1,"result":{}}\n'); });
  await assert.rejects(h.client.initialize(),/DOWNSTREAM_PROTOCOL_ERROR/); await h.client.close();
});
test('termination failure is surfaced to the caller', async () => {
  const h = harness(()=>{}, { terminate: () => { throw new Error('termination failure'); } });
  await assert.rejects(h.client.close(),/DOWNSTREAM_TERMINATION_FAILED/);
});
