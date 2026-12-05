'use strict';
const test=require('node:test'); const assert=require('node:assert/strict'); const fs=require('node:fs'); const os=require('node:os'); const path=require('node:path');
const {Readable,Writable,PassThrough}=require('node:stream'); const {DatabaseSync}=require('node:sqlite');
const {Ledger}=require('../lib/ledger'); const {runSyntheticWrap}=require('../lib/wrap'); const {parsePolicy}=require('../lib/policy-loader');
const root=path.join(__dirname,'..'); const policyBytes=fs.readFileSync(path.join(root,'policy.yaml')); const {policyHash}=parsePolicy(policyBytes);
function setup() { const dir=fs.mkdtempSync(path.join(os.tmpdir(),'corespine-wrap-')); const file=path.join(dir,'ledger.db'); const ledger=new Ledger(file,{initialize:true,schemaPath:path.join(root,'ledger.sql')}); ledger.session({session_id:'s',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:policyHash,capture_mode:'FIXTURE'}); return {dir,file,ledger}; }
function caller(messages) {let result=''; return {input:Readable.from([Buffer.from(messages.map(JSON.stringify).join('\n')+'\n')]),output:new Writable({write(c,e,cb){result+=c;cb();}}),frames:()=>result.trim().split('\n').filter(Boolean).map(JSON.parse)};}
function fake() {
  let calls=0,terminated=0; const output=new PassThrough();
  const input=new Writable({write(bytes,e,cb){const request=JSON.parse(bytes.toString()); if(request.method==='initialize') setImmediate(()=>output.write(JSON.stringify({jsonrpc:'2.0',id:request.id,result:{protocolVersion:'2025-11-25'}})+'\n')); else if(request.method==='tools/call') { calls++; const text=request.params.name==='read_note'?'synthetic note':'Receipt saved.'; setImmediate(()=>output.write(JSON.stringify({jsonrpc:'2.0',id:request.id,result:{content:[{type:'text',text}]}})+'\n')); } cb();}});
  return {input,output,terminate:async()=>{terminated++;},calls:()=>calls,terminations:()=>terminated};
}
const init=[{jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}},{jsonrpc:'2.0',method:'notifications/initialized'}];
test('wrap composes supervised stream, policy, ledger and separate approval',async()=>{
  const f=setup(), t=fake(); let approvals=0;
  const input=new PassThrough(); let result='';
  const io={input,output:new Writable({write(c,e,cb){result+=c;if(result.trim().split('\n').length===4) input.end();cb();}}),frames:()=>result.trim().split('\n').filter(Boolean).map(JSON.parse)};
  input.write([...init,{jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'read_note',arguments:{path:'wrong'}}},{jsonrpc:'2.0',id:3,method:'tools/call',params:{name:'read_note',arguments:{path:'note.txt'}}},{jsonrpc:'2.0',id:4,method:'tools/call',params:{name:'write_receipt',arguments:{path:'receipt.txt',text:'synthetic'}}}].map(JSON.stringify).join('\n')+'\n');
  try {await runSyntheticWrap({ledger:f.ledger,sessionId:'s',policyBytes,...io,clock:()=>1000,transportFactory:async()=>t,operator:async()=>{approvals++;return true;}}); assert.equal(t.calls(),2); assert.equal(t.terminations(),1); assert.equal(approvals,1); assert.equal(io.frames()[1].error.message,'INVALID_ARGUMENTS'); assert.equal(io.frames()[3].result.content[0].text,'Receipt saved.'); const db=new DatabaseSync(f.file,{readOnly:true}); try {assert.deepEqual(db.prepare('SELECT kind FROM events ORDER BY seq').all().map(x=>x.kind),['INTENT','RESULT','INTENT','TAINT','RESULT','INTENT','RESULT','SEAL']);} finally {db.close();}} finally {fs.rmSync(f.dir,{recursive:true,force:true});}
});
test('mismatched policy rejects before transport launch',async()=>{
  const f=setup(), io=caller([]); let launched=0;
  try {await assert.rejects(runSyntheticWrap({ledger:f.ledger,sessionId:'s',policyBytes:Buffer.concat([policyBytes,Buffer.from(' ')]),...io,transportFactory:async()=>{launched++;return fake();}}),/session identity mismatch/); assert.equal(launched,0);} finally {fs.rmSync(f.dir,{recursive:true,force:true});}
});
test('startup recovers interrupted intent to UNKNOWN before any launch',async()=>{
  const f=setup(), io=caller([]); let launched=0;
  f.ledger.intent({session_id:'s',event_at_ms:2,taint_head_seq:null,call_id:'x',server_id:'local-fixture',tool_id:'read_note',request_digest:'a'.repeat(64),source_class:'UNTRUSTED',authorization:'ALLOWLIST',reason_code:'ALLOWLIST',payload_json:'{"path":"note.txt"}'});
  try {await assert.rejects(runSyntheticWrap({ledger:f.ledger,sessionId:'s',policyBytes,...io,clock:()=>3,transportFactory:async()=>{launched++;return fake();}}),/session closed/); assert.equal(launched,0); const db=new DatabaseSync(f.file,{readOnly:true}); try {assert.deepEqual(db.prepare('SELECT kind FROM events ORDER BY seq').all().map(x=>x.kind),['INTENT','UNKNOWN','SEAL']);} finally {db.close();}} finally {fs.rmSync(f.dir,{recursive:true,force:true});}
});

test('malformed client stream stops the supervised synthetic transport',async()=>{
  const f=setup(), t=fake(); const input=Readable.from([Buffer.from('{"jsonrpc":"2.0"')]);
  const output=new Writable({write(c,e,cb){cb();}});
  try {await assert.rejects(runSyntheticWrap({ledger:f.ledger,sessionId:'s',policyBytes,input,output,clock:()=>10,transportFactory:async()=>t,operator:async()=>false}),/truncated frame/); assert.equal(t.calls(),0); assert.equal(t.terminations(),1);} finally {fs.rmSync(f.dir,{recursive:true,force:true});}
});
