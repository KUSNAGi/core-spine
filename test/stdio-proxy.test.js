'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {Readable,Writable}=require('node:stream');
const {serve,parseFrame}=require('../lib/stdio-proxy');
const {parsePolicy}=require('../lib/policy-loader');
const {policy}=parsePolicy(fs.readFileSync(path.join(__dirname,'..','policy.yaml')));
function harness(lines, call=async()=>({denied:true,reason:'INVALID_ARGUMENTS',terminal:false})) {
  let out='',stopped=0;
  const input=Readable.from([Buffer.from(lines)]), output=new Writable({write(chunk,encoding,next){out+=chunk.toString();next();}});
  const session={call,stop:async()=>{stopped++;}};
  return {run:()=>serve({input,output,session,policy}),frames:()=>out.trim().split('\n').filter(Boolean).map(JSON.parse),stops:()=>stopped};
}
test('exact raw params retained and duplicate keys rejected',()=>{
  const x=parseFrame(Buffer.from('{"jsonrpc":"2.0","id":2,"method":"tools/call","params": { "name":"read_note", "arguments":{"path":"a\\u0062"}}}'));
  assert.equal(x.rawParams.toString(),'{ "name":"read_note", "arguments":{"path":"a\\u0062"}}');
  assert.throws(()=>parseFrame(Buffer.from('{"id":1,"\\u0069d":2}')));
});
test('MCP init, initialized, list and denied call use serialized framed stdio',async()=>{
  const seen=[]; const lines=[{jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}},{jsonrpc:'2.0',method:'notifications/initialized'},{jsonrpc:'2.0',id:2,method:'tools/list'},{jsonrpc:'2.0',id:3,method:'tools/call',params:{name:'read_note',arguments:{path:'wrong'}}}].map(JSON.stringify).join('\n')+'\n';
  const h=harness(lines,async p=>{seen.push(p);return {denied:true,reason:'INVALID_ARGUMENTS',terminal:false};}); await h.run();
  const frames=h.frames(); assert.equal(frames.length,3); assert.equal(frames[1].result.tools.length,2); assert.equal(frames[2].error.message,'INVALID_ARGUMENTS'); assert.equal(seen[0].rawParams.toString(),'{"name":"read_note","arguments":{"path":"wrong"}}'); assert.equal(h.stops(),1);
});
test('malformed framing fails closed',async()=>{
  const h=harness('{"jsonrpc":"2.0"'); await assert.rejects(h.run()); assert.equal(h.stops(),1);
});

test('stdio and real ledger coordinator deny before synthetic dispatch and latch',async()=>{
  const {Ledger}=require('../lib/ledger'), {PolicySession}=require('../lib/policy-session');
  const {policyHash}=parsePolicy(fs.readFileSync(path.join(__dirname,'..','policy.yaml')));
  const ledger=new Ledger(':memory:',{initialize:true,schemaPath:path.join(__dirname,'..','ledger.sql')});
  ledger.session({session_id:'s',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:policyHash,capture_mode:'FIXTURE'});
  let dispatches=0,stops=0;
  const session=new PolicySession({ledger,policy,policyHash,sessionId:'s',clock:()=>1000,operator:async()=>false,dispatch:async()=>{dispatches++;return {outcome:'TOOL_REPLY',payload:{}};},terminate:async()=>{stops++;}});
  const messages=[{jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}},{jsonrpc:'2.0',method:'notifications/initialized'},{jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'read_note'}},{jsonrpc:'2.0',id:3,method:'tools/call',params:{name:'read_note',arguments:{path:'wrong'}}}].map(JSON.stringify).join('\n')+'\n';
  let output=''; const sink=new Writable({write(c,e,next){output+=c.toString();next();}});
  await serve({input:Readable.from([Buffer.from(messages)]),output:sink,session,policy});
  assert.equal(dispatches,0); assert.equal(stops,1);
  assert.equal(JSON.parse(output.trim().split('\n').at(-1)).error.data.terminal,true);
  assert.deepEqual(ledger.events('s').map(e=>e.kind),['INTENT','RESULT','INTENT','RESULT','SEAL']); ledger.close();
});
