'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {Ledger} = require('../lib/ledger');
const {PolicySession} = require('../lib/policy-session');
const {parsePolicy} = require('../lib/policy-loader');
const policyBytes = fs.readFileSync(path.join(__dirname,'..','policy.yaml'));
const {policy,policyHash} = parsePolicy(policyBytes);
function setup({dispatch,operator=async()=>false}={}) {
  const ledger = new Ledger(':memory:',{schemaPath:path.join(__dirname,'..','ledger.sql'),initialize:true});
  ledger.session({session_id:'s',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:policyHash,capture_mode:'FIXTURE'});
  let terminated=0, dispatched=0;
  const session = new PolicySession({ledger,policy,policyHash,sessionId:'s',clock:()=>1000,operator,terminate:async()=>{terminated++;},dispatch:async req=>{dispatched++; return dispatch ? dispatch(req) : {outcome:'TOOL_REPLY',payload:req.toolId === 'write_receipt' ? {content:[{type:'text',text:'Receipt saved.'}]} : {text:'synthetic'}};}});
  return {ledger,session,counts:()=>({terminated,dispatched})};
}
test('denials precede dispatch and second denial seals and terminates',async()=>{
  const {ledger,session,counts}=setup();
  const call = {toolId:'read_note',args:{path:'unsafe'},rawParams:Buffer.from('{"name":"read_note","arguments":{"path":"unsafe"}}')};
  assert.equal((await session.call(call)).terminal,false);
  assert.equal((await session.call(call)).terminal,true);
  assert.deepEqual(counts(),{terminated:1,dispatched:0});
  assert.deepEqual(ledger.events('s').map(e=>e.kind),['INTENT','RESULT','INTENT','RESULT','SEAL']);
  await assert.rejects(session.call(call)); ledger.close();
});
test('synthetic untrusted response taints the following approval and consumes its grant',async()=>{
  const prompts=[]; const {ledger,session,counts}=setup({operator:async p=>{prompts.push(p); return true;}});
  await session.call({toolId:'read_note',args:{path:'note.txt'}});
  await session.call({toolId:'write_receipt',args:{path:'receipt.txt',text:'ok'}});
  assert.equal(prompts.length,1); assert.ok(prompts[0].taintHead > 0);
  const events=ledger.events('s'); assert.deepEqual(events.map(e=>e.kind),['INTENT','TAINT','RESULT','INTENT','RESULT']);
  assert.equal(events[3].authorization,'APPROVED'); assert.equal(events[3].taint_head_seq,events[1].seq);
  assert.equal(counts().dispatched,2); ledger.close();
});
test('each identical privileged call requires fresh operator consent',async()=>{
  let prompts=0;
  const {ledger,session,counts}=setup({operator:async()=>++prompts === 1});
  const call={toolId:'write_receipt',args:{path:'receipt.txt',text:'ok'}};
  assert.equal((await session.call(call)).denied,false);
  assert.equal((await session.call(call)).reason,'APPROVAL_REQUIRED');
  assert.equal(prompts,2);
  assert.equal(counts().dispatched,1);
  assert.deepEqual(ledger.events('s').filter(e=>e.kind==='INTENT').map(e=>e.authorization),['APPROVED','DENIED']);
  ledger.close();
});
test('dispatch failure is recovered as UNKNOWN and stops the session',async()=>{
  const {ledger,session,counts}=setup({dispatch:async()=>{throw Error('synthetic crash');}});
  await assert.rejects(session.call({toolId:'read_note',args:{path:'note.txt'}}),/OUTCOME_UNKNOWN/);
  assert.deepEqual(ledger.events('s').map(e=>e.kind),['INTENT','UNKNOWN','SEAL']);
  assert.equal(counts().terminated,1); ledger.close();
});
test('declined approval denies before dispatch and ledger failure closes session',async()=>{
  const first=setup(); assert.equal((await first.session.call({toolId:'write_receipt',args:{path:'receipt.txt',text:'ok'}})).denied,true); assert.equal(first.counts().dispatched,0); first.ledger.close();
  const second=setup(); second.ledger.close(); await assert.rejects(second.session.call({toolId:'read_note',args:{path:'note.txt'}})); assert.equal(second.counts().dispatched,0); assert.equal(second.counts().terminated,1);
});

test('restart recovers previous strike and sticky taint',async()=>{
  const first=setup();
  await first.session.call({toolId:'read_note',args:{path:'note.txt'}});
  await first.session.call({toolId:'read_note',args:{path:'wrong'},rawParams:Buffer.from('{"name":"read_note","arguments":{"path":"wrong"}}')});
  let terminated=0;
  const resumed = new PolicySession({ledger:first.ledger,policy,policyHash,sessionId:'s',clock:()=>2000,operator:async()=>false,dispatch:async()=>{throw Error('unexpected dispatch');},terminate:async()=>{terminated++;}});
  const result=await resumed.call({toolId:'read_note',args:{path:'wrong'},rawParams:Buffer.from('{"name":"read_note","arguments":{"path":"wrong"}}')});
  assert.equal(result.terminal,true); assert.equal(terminated,1);
  const events=first.ledger.events('s'), taint=events.find(e=>e.kind==='TAINT');
  const last=events.filter(e=>e.kind==='INTENT').at(-1); assert.equal(last.taint_head_seq,taint.seq);
  first.ledger.close();
});
test('failed recovery still terminates the session', async () => {
  const {ledger,session,counts} = setup({dispatch:async()=>{throw Error('dispatch failed');}});
  ledger.recover = () => {throw Error('storage unavailable');};
  await assert.rejects(session.call({toolId:'read_note',args:{path:'note.txt'}}), /storage unavailable/);
  assert.equal(counts().terminated, 1);
  ledger.close();
});
test('untrusted extra receipt fields cause UNKNOWN and never enter the result ledger', async () => {
  const payload = {content:[{type:'text',text:'Receipt saved.'}], extra:'unexpected'};
  const {ledger,session,counts} = setup({operator:async()=>true,dispatch:async()=>({outcome:'TOOL_REPLY',payload})});
  await assert.rejects(session.call({toolId:'write_receipt',args:{path:'receipt.txt',text:'ok'}}),/OUTCOME_UNKNOWN/);
  assert.deepEqual(ledger.events('s').map(e=>e.kind),['INTENT','UNKNOWN','SEAL']);
  assert.equal(counts().terminated,1);
  ledger.close();
});
