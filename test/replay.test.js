'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { Ledger } = require('../lib/ledger');
const { replay } = require('../lib/replay');
const { parsePolicy } = require('../lib/policy-loader');
const { digestRequest } = require('../lib/policy-crypto');
const schemaPath = path.join(__dirname,'..','ledger.sql');
const policyBytes = fs.readFileSync(path.join(__dirname,'..','policy.yaml'));
const hash = parsePolicy(policyBytes).policyHash;
const read = {call_id:'read',method:'tools/call',serverId:'local-fixture',toolId:'read_note',args:{path:'note.txt'}};
const denied = {call_id:'denied',method:'tools/call',serverId:'local-fixture',toolId:'bad_tool',args:{}};
function fixture(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'corespine-replay-')); const file = path.join(dir,'fixture.sqlite');
  try { fn(file); } finally { fs.rmSync(dir,{recursive:true,force:true}); }
}
function create(file) {
  const l = new Ledger(file,{initialize:true,schemaPath});
  l.session({session_id:'s',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:hash,capture_mode:'FIXTURE'});
  return l;
}
function record(l, request, extra = {}) {
  const isDenied = request.toolId === 'bad_tool';
  return l.intent({session_id:'s',event_at_ms:2,taint_head_seq:null,call_id:request.call_id,server_id:request.serverId,tool_id:request.toolId,request_digest:digestRequest(request),source_class:isDenied ? 'UNCLASSIFIED' : 'UNTRUSTED',authorization:isDenied ? 'DENIED' : 'ALLOWLIST',reason_code:isDenied ? 'UNKNOWN_TOOL' : 'ALLOWLIST',payload_json:isDenied ? null : JSON.stringify(request.args),...extra});
}
function options(requests) { return {sessionId:'s',policyBytes,requests,responseSafe:() => true}; }
function sha(file) { return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'); }

test('ordered mixed recording replay is read-only and rejects cursor mismatches', () => fixture((file) => {
  const l = create(file);
  const first = record(l,denied); l.result({session_id:'s',event_at_ms:3,intent_seq:first,outcome:'DENIED',reason_code:'DENIED'});
  const second = record(l,read,{event_at_ms:4}); l.result({session_id:'s',event_at_ms:5,intent_seq:second,outcome:'TOOL_REPLY',reason_code:'REPLY',payload_json:'{"text":"fixture"}'});
  l.seal('s',6); l.close();
  const before = sha(file);
  assert.deepEqual(replay(file,options([denied,read])),[{call_id:'denied',outcome:'DENIED',payload:null},{call_id:'read',outcome:'TOOL_REPLY',payload:{text:'fixture'}}]);
  assert.equal(sha(file),before);
  assert.throws(() => replay(file,{...options([denied,read]),policyBytes:Buffer.concat([policyBytes,Buffer.from(' ')])}),/fixture or policy mismatch/);
  assert.throws(() => replay(file,options([read,denied])),/request mismatch/);
  assert.throws(() => replay(file,options([denied])),/request mismatch/);
  assert.throws(() => replay(file,options([denied,read,read])),/extra requests/);
  assert.throws(() => replay(file,options([denied,{...read,args:{path:'other.txt'}}])),/request mismatch/);
}));

test('recovery seals interrupted intent as UNKNOWN and replay stops at it', () => fixture((file) => {
  const l = create(file); record(l,read); assert.deepEqual(l.recover('s',3),{recovered:1,closed:true});
  assert.deepEqual(l.events('s').map((x) => [x.kind,x.reason_code]),[['INTENT','ALLOWLIST'],['UNKNOWN','OUTCOME_UNCONFIRMED'],['SEAL','OUTCOME_UNKNOWN']]);
  assert.throws(() => record(l,{...read,call_id:'after'})); l.close();
  assert.deepEqual(replay(file,options([read])),[{call_id:'read',outcome:'UNKNOWN'}]);
  assert.throws(() => replay(file,options([read,read])),/extra requests/);
}));

test('replay rejects unsealed sessions and mismatching recorded payloads', () => fixture((file) => {
  const l = create(file); const id = record(l,read,{payload_json:'{"path":"other.txt"}'});
  l.result({session_id:'s',event_at_ms:3,intent_seq:id,outcome:'TOOL_REPLY',reason_code:'REPLY',payload_json:'{"text":"fixture"}'}); l.close();
  assert.throws(() => replay(file,options([read])),/recording not sealed/);
  const reopened = new Ledger(file); reopened.seal('s',4); reopened.close();
  assert.throws(() => replay(file,options([read])),/argument payload mismatch/);
}));


test('inherited taint and scoped approval replay reproduce authorization', () => fixture((file) => {
  const l = create(file);
  l.session({session_id:'source',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:hash,capture_mode:'FIXTURE'});
  const sourceIntent = l.intent({session_id:'source',event_at_ms:2,taint_head_seq:null,call_id:'source-read',server_id:'local-fixture',tool_id:'read_note',request_digest:digestRequest(read),source_class:'UNTRUSTED',authorization:'ALLOWLIST',reason_code:'ALLOWLIST',payload_json:JSON.stringify(read.args)});
  l.result({session_id:'source',event_at_ms:3,intent_seq:sourceIntent,outcome:'TOOL_REPLY',reason_code:'REPLY',payload_json:'{"text":"synthetic"}'});
  const origin = l.events('source').find((x) => x.kind === 'TAINT').seq;
  const inherited = l.handoff({session_id:'s',event_at_ms:4,origin_taint_seq:origin});
  const request = {call_id:'write',method:'tools/call',serverId:'local-fixture',toolId:'write_receipt',args:{path:'receipt.txt',text:'synthetic'}};
  const grant = l.issueGrant({session_id:'s',server_id:request.serverId,tool_id:request.toolId,request_digest:digestRequest(request),policy_hash:hash,taint_head_seq:inherited,issued_at_ms:4,expires_at_ms:100});
  const id = l.intent({session_id:'s',event_at_ms:5,taint_head_seq:inherited,call_id:request.call_id,server_id:request.serverId,tool_id:request.toolId,request_digest:digestRequest(request),source_class:'TRUSTED',authorization:'APPROVED',grant_id:grant,reason_code:'APPROVED',payload_json:JSON.stringify(request.args)});
  l.result({session_id:'s',event_at_ms:6,intent_seq:id,outcome:'TOOL_REPLY',reason_code:'REPLY',payload_json:'{"status":"ok"}'}); l.seal('s',7); l.close();
  const approval = {id:'synthetic-replay-only',used:false,sessionId:'s',serverId:request.serverId,toolId:request.toolId,policyHash:hash,taintHead:inherited,canonicalArguments:require('../lib/policy-crypto').canonical(request.args),expiresAtMs:100};
  const opts = {...options([request]),approvals:{write:approval}};
  assert.deepEqual(replay(file,opts),[{call_id:'write',outcome:'TOOL_REPLY',payload:{status:'ok'}}]);
  assert.throws(() => replay(file,options([request])),/approval fixture missing/);
  assert.throws(() => replay(file,{...opts,approvals:{write:{...approval,taintHead:null}}}),/decision mismatch/);
  assert.throws(() => replay(file,{...opts,approvals:{write:{...approval,expiresAtMs:5}}}),/decision mismatch/);
}));

test('forced writer process termination after intent recovers UNKNOWN', () => fixture((file) => {
  const { spawnSync } = require('node:child_process');
  const script = `const {Ledger}=require(process.argv[1]); const l=new Ledger(process.argv[2],{initialize:true,schemaPath:process.argv[3]}); l.session({session_id:'s',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:process.argv[4],capture_mode:'FIXTURE'}); l.intent({session_id:'s',event_at_ms:2,taint_head_seq:null,call_id:'read',server_id:'local-fixture',tool_id:'read_note',request_digest:process.argv[5],source_class:'UNTRUSTED',authorization:'ALLOWLIST',reason_code:'ALLOWLIST',payload_json:'{"path":"note.txt"}'}); require('node:fs').writeSync(1,'INTENT_COMMITTED'); process.kill(process.pid,'SIGKILL');`;
  const child = spawnSync(process.execPath,['-e',script,path.join(__dirname,'..','lib','ledger.js'),file,schemaPath,hash,digestRequest(read)],{encoding:'utf8',timeout:10000});
  assert.ifError(child.error); assert.equal(child.stdout,'INTENT_COMMITTED'); assert.notEqual(child.status,0);
  const l = new Ledger(file); assert.deepEqual(l.events('s').map((e) => e.kind),['INTENT']);
  assert.deepEqual(l.recover('s',3),{recovered:1,closed:true});
  assert.deepEqual(l.events('s').map((e) => [e.kind,e.reason_code]),[['INTENT','ALLOWLIST'],['UNKNOWN','OUTCOME_UNCONFIRMED'],['SEAL','OUTCOME_UNKNOWN']]); l.close();
  assert.deepEqual(replay(file,options([read])),[{call_id:'read',outcome:'UNKNOWN'}]);
}));


