'use strict';
// Interactive integration check. Never supplies console input to the child.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const readline = require('node:readline');
const {DatabaseSync} = require('node:sqlite');
const {digestRequest} = require('../lib/policy-crypto');
const {parsePolicy} = require('../lib/policy-loader');

async function main([state, fixture, session]) {
  if (process.platform !== 'win32' || !process.stdin.isTTY || !process.stdout.isTTY) throw Error('run in an interactive Windows console');
  if (!state || !fixture || !session || !/^[a-zA-Z0-9_-]{1,100}$/.test(session) || [state,fixture].some(p => !/^[a-z]:\\/i.test(p) || path.resolve(p) !== p)) throw Error('usage: node test/manual-console-validation.js STATE FIXTURE FRESH_SESSION');
  if (fs.readdirSync(state).length || JSON.stringify(fs.readdirSync(fixture)) !== JSON.stringify(['note.txt']) || fs.readFileSync(path.join(fixture,'note.txt'),'utf8') !== 'synthetic audit note') throw Error('use an empty state directory and a fixture containing only note.txt with synthetic audit note');
  const child=spawn(process.execPath,[path.join(__dirname,'../core-spine.js'),'wrap',state,fixture,session],{stdio:['pipe','pipe','inherit'],windowsHide:false});
  const lines=readline.createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  const done=new Promise((resolve,reject)=>{ child.once('error',reject); child.once('close',(code,signal)=>resolve({code,signal})); });
  async function send(message) { child.stdin.write(JSON.stringify(message)+'\n'); }
  async function receive(id) {
    let timer;
    let next;
    try { next=await Promise.race([lines.next(),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('response timed out')),135000);})]); }
    finally { clearTimeout(timer); }
    if(next.done) throw Error('wrapper exited before response');
    const frame=JSON.parse(next.value); assert.equal(frame.id,id); return frame;
  }
  try {
    await send({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}});
    assert.equal((await receive(1)).result.protocolVersion,'2025-11-25');
    await send({jsonrpc:'2.0',method:'notifications/initialized'});
    await send({jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'read_note',arguments:{path:'note.txt'}}});
    assert.deepEqual((await receive(2)).result,{content:[{type:'text',text:'synthetic audit note'}]});
    const write={name:'write_receipt',arguments:{path:'receipt.txt',text:'synthetic receipt'}};
    process.stdout.write('For the FIRST prompt, inspect the scope and personally type APPROVE.\n');
    await send({jsonrpc:'2.0',id:3,method:'tools/call',params:write});
    assert.deepEqual((await receive(3)).result,{content:[{type:'text',text:'Receipt saved.'}]});
    assert.equal(fs.readFileSync(path.join(fixture,'receipt.txt'),'utf8'),'synthetic receipt');
    process.stdout.write('For the SECOND prompt, personally type DENY.\n');
    await send({jsonrpc:'2.0',id:4,method:'tools/call',params:write});
    const denied=await receive(4); assert.equal(denied.error.message,'APPROVAL_REQUIRED'); assert.equal(denied.error.data.terminal,false);
    assert.equal(fs.readFileSync(path.join(fixture,'receipt.txt'),'utf8'),'synthetic receipt');
    child.stdin.end(); const exit=await done; assert.equal(exit.code,0);
    const db=new DatabaseSync(path.join(state,'ledger.db'),{readOnly:true});
    try {
      db.exec('PRAGMA query_only=ON');
      const events=db.prepare('SELECT seq,event_at_ms,kind,server_id,tool_id,request_digest,authorization,grant_id,taint_head_seq,intent_seq,outcome FROM events WHERE session_id=? ORDER BY seq').all(session);
      assert.deepEqual(events.map(e=>e.kind),['INTENT','TAINT','RESULT','INTENT','RESULT','INTENT','RESULT','SEAL']);
      const [,taint,,approved,writeResult,denial,denialResult]=events;
      assert.equal(approved.tool_id,'write_receipt'); assert.equal(approved.authorization,'APPROVED'); assert.ok(approved.grant_id); assert.equal(approved.taint_head_seq,taint.seq);
      const digest=digestRequest({method:'tools/call',serverId:'local-fixture',toolId:'write_receipt',args:write.arguments});
      const policyHash=parsePolicy(fs.readFileSync(path.join(__dirname,'../policy.yaml'))).policyHash;
      assert.equal(approved.server_id,'local-fixture'); assert.equal(approved.request_digest,digest);
      const grants=db.prepare('SELECT session_id,server_id,tool_id,request_digest,policy_hash,taint_head_seq,issued_at_ms,expires_at_ms,consumed FROM local_grants WHERE grant_id=?').all(approved.grant_id);
      assert.equal(grants.length,1); const grant=grants[0];
      assert.equal(grant.session_id,session); assert.equal(grant.server_id,'local-fixture'); assert.equal(grant.tool_id,'write_receipt');
      assert.equal(grant.request_digest,digest); assert.equal(grant.policy_hash,policyHash); assert.equal(grant.taint_head_seq,taint.seq); assert.equal(grant.consumed,1);
      assert.ok(grant.issued_at_ms<=approved.event_at_ms && approved.event_at_ms<grant.expires_at_ms);
      assert.equal(writeResult.intent_seq,approved.seq); assert.equal(writeResult.outcome,'TOOL_REPLY');
      assert.equal(denial.tool_id,'write_receipt'); assert.equal(denial.authorization,'DENIED'); assert.equal(denial.grant_id,null); assert.equal(denial.taint_head_seq,taint.seq); assert.equal(denial.request_digest,digest);
      assert.equal(denialResult.intent_seq,denial.seq); assert.equal(denialResult.outcome,'DENIED');
      process.stdout.write(JSON.stringify({status:'PASS',scenario:'human-console-approval-and-decline',session,events:events.map(({seq,kind,tool_id,authorization,taint_head_seq,intent_seq,outcome})=>({seq,kind,tool_id,authorization,taint_head_seq,intent_seq,outcome}))})+'\n');
    } finally {db.close();}
  } finally { if(child.exitCode===null && child.signalCode===null) {child.stdin.destroy(); child.kill(); await done;} }
}
if (require.main===module) main(process.argv.slice(2)).catch(error=>{process.stderr.write('Validation failed: '+error.message+'\n');process.exitCode=1;});
module.exports={main};
