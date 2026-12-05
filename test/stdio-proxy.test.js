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

test('closed or broken output stops the session even with backpressure',async()=>{
  const init=JSON.stringify({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}})+'\n';
  for(const highWaterMark of [1,65536]) {
    let stopped=0;
    const output=new Writable({highWaterMark,write(chunk,encoding,callback){setImmediate(()=>callback(Object.assign(new Error('broken pipe'),{code:'EPIPE'})));}});
    await assert.rejects(serve({input:Readable.from([Buffer.from(init)]),output,session:{stop:async()=>{stopped++;}},policy}),/broken pipe/);
    assert.equal(stopped,1);
  }
  let stopped=0;
  const output=new Writable({highWaterMark:1,write(){this.destroy();}});
  await assert.rejects(serve({input:Readable.from([Buffer.from(init)]),output,session:{stop:async()=>{stopped++;}},policy}),/output closed/);
  assert.equal(stopped,1);
});

test('output failure while waiting for input stops the session',async()=>{
  const {PassThrough}=require('node:stream');
  for(const broken of [false,true]) {
    const input=new PassThrough(),output=new PassThrough(); let stopped=0;
    const serving=serve({input,output,session:{stop:async()=>{stopped++;}},policy});
    input.write(JSON.stringify({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}})+'\n');
    await new Promise(resolve=>output.once('data',resolve));
    output.destroy(broken ? new Error('idle EPIPE') : undefined);
    await assert.rejects(serving,broken ? /idle EPIPE/ : /output closed/);
    assert.equal(stopped,1);
  }
});

test('output closure during approval prevents a later consent from dispatching',async()=>{
  const {PassThrough}=require('node:stream');
  const {Ledger}=require('../lib/ledger'), {PolicySession}=require('../lib/policy-session');
  const {policyHash}=parsePolicy(fs.readFileSync(path.join(__dirname,'..','policy.yaml')));
  const ledger=new Ledger(':memory:',{initialize:true,schemaPath:path.join(__dirname,'..','ledger.sql')});
  ledger.session({session_id:'s',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:policyHash,capture_mode:'FIXTURE'});
  let consent, entered, dispatches=0, terminated=0;
  const waiting=new Promise(resolve=>{entered=resolve;});
  const session=new PolicySession({ledger,policy,policyHash,sessionId:'s',clock:()=>1000,operator:()=>{entered();return new Promise(resolve=>{consent=resolve;});},dispatch:async()=>{dispatches++;},terminate:async()=>{terminated++;}});
  const input=new PassThrough(), output=new PassThrough(); output.resume();
  const serving=serve({input,output,session,policy});
  const messages=[{jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}},{jsonrpc:'2.0',method:'notifications/initialized'},{jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'write_receipt',arguments:{path:'receipt.txt',text:'ok'}}}];
  input.write(messages.map(JSON.stringify).join('\n')+'\n');
  await waiting;
  output.destroy();
  await new Promise(resolve=>setImmediate(resolve));
  consent(true);
  await assert.rejects(serving,/CHANNEL_CLOSED/);
  assert.equal(dispatches,0); assert.equal(terminated,1);
  assert.equal(ledger.events('s').filter(e=>e.kind==='INTENT').length,0);
  ledger.close();
});

test('input EOF cancels pending approval and records denial before sealing',async()=>{
  const {PassThrough}=require('node:stream');
  const {Ledger}=require('../lib/ledger'), {PolicySession}=require('../lib/policy-session');
  const {policyHash}=parsePolicy(fs.readFileSync(path.join(__dirname,'..','policy.yaml')));
  const ledger=new Ledger(':memory:',{initialize:true,schemaPath:path.join(__dirname,'..','ledger.sql')});
  ledger.session({session_id:'s',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:policyHash,capture_mode:'FIXTURE'});
  let entered,dispatches=0; const waiting=new Promise(resolve=>{entered=resolve;});
  const session=new PolicySession({ledger,policy,policyHash,sessionId:'s',clock:()=>1000,operator:({signal})=>new Promise(resolve=>{signal.addEventListener('abort',()=>resolve(true),{once:true});entered();}),dispatch:async()=>{dispatches++;},terminate:async()=>{}});
  const input=new PassThrough(), output=new PassThrough(); output.resume();
  const serving=serve({input,output,session,policy});
  input.write([{jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}},{jsonrpc:'2.0',method:'notifications/initialized'},{jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'write_receipt',arguments:{path:'receipt.txt',text:'ok'}}}].map(JSON.stringify).join('\n')+'\n');
  await waiting; input.end(); await serving;
  assert.equal(dispatches,0); assert.deepEqual(ledger.events('s').map(e=>e.kind),['INTENT','RESULT','SEAL']);
  assert.equal(ledger.events('s')[0].authorization,'DENIED'); assert.equal(ledger.events('s')[1].outcome,'DENIED'); ledger.close();
});

test('input EOF after dispatch still delivers and records the reply',async()=>{
  const {PassThrough}=require('node:stream');
  const {Ledger}=require('../lib/ledger'), {PolicySession}=require('../lib/policy-session');
  const {policyHash}=parsePolicy(fs.readFileSync(path.join(__dirname,'..','policy.yaml')));
  const ledger=new Ledger(':memory:',{initialize:true,schemaPath:path.join(__dirname,'..','ledger.sql')});
  ledger.session({session_id:'s',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:policyHash,capture_mode:'FIXTURE'});
  let reply,entered; const waiting=new Promise(resolve=>{entered=resolve;});
  const session=new PolicySession({ledger,policy,policyHash,sessionId:'s',clock:()=>1000,operator:async()=>false,dispatch:()=>{entered();return new Promise(resolve=>{reply=resolve;});},terminate:async()=>{}});
  const input=new PassThrough(), output=new PassThrough(); let text=''; output.on('data',chunk=>{text+=chunk;});
  const serving=serve({input,output,session,policy});
  input.write([{jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}},{jsonrpc:'2.0',method:'notifications/initialized'},{jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'read_note',arguments:{path:'note.txt'}}}].map(JSON.stringify).join('\n')+'\n');
  await waiting; input.end(); await new Promise(resolve=>setImmediate(resolve)); reply({outcome:'TOOL_REPLY',payload:{content:[{type:'text',text:'synthetic'}]}}); await serving;
  assert.equal(JSON.parse(text.trim().split('\n')[1]).result.content[0].text,'synthetic');
  assert.deepEqual(ledger.events('s').map(e=>e.kind),['INTENT','TAINT','RESULT','SEAL']); ledger.close();
});

test('output closure after dispatch records the observed untrusted reply before cleanup',async()=>{
  const {PassThrough}=require('node:stream');
  const {Ledger}=require('../lib/ledger'), {PolicySession}=require('../lib/policy-session');
  const {policyHash}=parsePolicy(fs.readFileSync(path.join(__dirname,'..','policy.yaml')));
  const ledger=new Ledger(':memory:',{initialize:true,schemaPath:path.join(__dirname,'..','ledger.sql')});
  ledger.session({session_id:'s',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:policyHash,capture_mode:'FIXTURE'});
  let reply, entered, dispatches=0, terminated=0;
  const waiting=new Promise(resolve=>{entered=resolve;});
  const session=new PolicySession({ledger,policy,policyHash,sessionId:'s',clock:()=>1000,operator:async()=>false,dispatch:()=>{dispatches++;entered();return new Promise(resolve=>{reply=resolve;});},terminate:async()=>{terminated++;}});
  const input=new PassThrough(), output=new PassThrough(); output.resume();
  const serving=serve({input,output,session,policy});
  const messages=[{jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}},{jsonrpc:'2.0',method:'notifications/initialized'},{jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'read_note',arguments:{path:'note.txt'}}}];
  input.write(messages.map(JSON.stringify).join('\n')+'\n');
  await waiting;
  output.destroy();
  await new Promise(resolve=>setImmediate(resolve));
  reply({outcome:'TOOL_REPLY',payload:{content:[{type:'text',text:'synthetic'}]}});
  await assert.rejects(serving);
  assert.equal(dispatches,1); assert.equal(terminated,1);
  assert.deepEqual(ledger.events('s').map(e=>e.kind),['INTENT','TAINT','RESULT','SEAL']);
  assert.equal(ledger.events('s').find(e=>e.kind==='RESULT').outcome,'TOOL_REPLY');
  ledger.close();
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
