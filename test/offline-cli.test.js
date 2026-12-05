'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const {Ledger} = require('../lib/ledger');
const {parsePolicy} = require('../lib/policy-loader');
const {digestRequest} = require('../lib/policy-crypto');
const root = path.join(__dirname,'..'); const cli=path.join(root,'core-spine.js');
const policyPath=path.join(root,'policy.yaml'); const bytes=fs.readFileSync(policyPath); const hash=parsePolicy(bytes).policyHash;
function setup(callback, response={content:[{type:'text',text:'synthetic note'}]}) {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'core-cli-')); const db=path.join(dir,'session.db');
  try {
    const ledger=new Ledger(db,{initialize:true,schemaPath:path.join(root,'ledger.sql')});
    ledger.session({session_id:'s',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:hash,capture_mode:'FIXTURE'});
    const request={call_id:'r',method:'tools/call',serverId:'local-fixture',toolId:'read_note',args:{path:'note.txt'}};
    const intent=ledger.intent({session_id:'s',event_at_ms:2,taint_head_seq:null,call_id:'r',server_id:'local-fixture',tool_id:'read_note',request_digest:digestRequest(request),source_class:'UNTRUSTED',authorization:'ALLOWLIST',reason_code:'ALLOWLIST',payload_json:JSON.stringify(request.args)});
    ledger.result({session_id:'s',event_at_ms:3,intent_seq:intent,outcome:'TOOL_REPLY',reason_code:'OBSERVED',payload_json:JSON.stringify(response)}); ledger.seal('s',4); ledger.close();
    const script=path.join(dir,'script.json'); fs.writeFileSync(script,JSON.stringify({requests:[request],approvals:{}}));
    const guard=path.join(dir,'guard.js'); fs.writeFileSync(guard,"'use strict'; const Module=require('node:module'); const load=Module._load; Module._load=function(id,...rest){if(id==='child_process'||id==='node:child_process') throw new Error('child process import forbidden'); return load.call(this,id,...rest);};");
    const run=(...args)=>spawnSync(process.execPath,['--require',guard,cli,...args],{encoding:'utf8',timeout:10000});
    callback({db,script,request,run});
  } finally {fs.rmSync(dir,{recursive:true,force:true});}
}
test('offline inspect and replay use no child-process module or database mutation',()=>setup(({db,script,run})=>{
  const before=fs.readFileSync(db); const inspected=run('inspect',db,'s'); assert.equal(inspected.status,0,inspected.stderr);
  const metadata=JSON.parse(inspected.stdout); assert.equal(metadata.session.session_id,'s'); assert.equal(metadata.events.length,4); assert.ok(!inspected.stdout.includes('synthetic note')); assert.ok(!inspected.stdout.includes('payload_json'));
  const played=run('replay',db,'s',policyPath,script); assert.equal(played.status,0,played.stderr); assert.deepEqual(JSON.parse(played.stdout),[{call_id:'r',outcome:'TOOL_REPLY',payload:{content:[{type:'text',text:'synthetic note'}]}}]);
  assert.deepEqual(fs.readFileSync(db),before);
}));
test('offline CLI rejects request mismatch, unsafe response and wrap startup',()=>setup(({db,script,request,run})=>{
  fs.writeFileSync(script,JSON.stringify({requests:[{...request,args:{path:'bad'}}],approvals:{}}));
  assert.notEqual(run('replay',db,'s',policyPath,script).status,0);
  assert.notEqual(run('wrap').status,0);
}));
test('offline replay rejects malformed synthetic response',()=>setup(({db,script,run})=>{
  const result=run('replay',db,'s',policyPath,script); assert.notEqual(result.status,0); assert.match(result.stderr,/unsafe response/);
},{content:[{type:'text',text:'safe',extra:'unexpected'}]}));

test('response contract accepts only exact trusted write success',()=>{
  const {responseSafe}=require('../core-spine');
  const request={toolId:'write_receipt'};
  assert.equal(responseSafe({request,sourceClass:'TRUSTED',payload:{content:[{type:'text',text:'Receipt saved.'}]}}),true);
  assert.equal(responseSafe({request,sourceClass:'TRUSTED',payload:{content:[{type:'text',text:'Receipt saved. secret'}]}}),false);
  assert.equal(responseSafe({request,sourceClass:'UNTRUSTED',payload:{content:[{type:'text',text:'Receipt saved.'}]}}),false);
  assert.equal(responseSafe({request,sourceClass:'TRUSTED',payload:{content:[{type:'text',text:'Receipt saved.'}],extra:true}}),false);
});
