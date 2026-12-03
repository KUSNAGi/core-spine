'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { Ledger } = require('../lib/ledger');
const { replay } = require('../lib/replay');
const schemaPath = path.join(__dirname,'..','ledger.sql');
const fs = require('node:fs');
const { parsePolicy } = require('../lib/policy-loader');
const { digestRequest } = require('../lib/policy-crypto');
const policyBytes = fs.readFileSync(path.join(__dirname,'..','policy.yaml'));
const hash = parsePolicy(policyBytes).policyHash;
function setup() {
  const l = new Ledger(':memory:',{initialize:true,schemaPath});
  l.session({session_id:'s',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:hash,capture_mode:'FIXTURE'});
  return l;
}
function intent(l, overrides = {}) {
  return l.intent({session_id:'s',event_at_ms:2,taint_head_seq:null,call_id:'1',server_id:'local-fixture',tool_id:'read_note',request_digest:hash,source_class:'UNTRUSTED',authorization:'ALLOWLIST',reason_code:'OK',payload_json:'{"path":"note.txt"}',...overrides});
}
test('taint and result commit atomically', () => {
  const l = setup(); const id = intent(l);
  assert.throws(() => l.result({session_id:'s',event_at_ms:3,intent_seq:id,outcome:'TOOL_REPLY',reason_code:'OK',payload_json:'bad json'}));
  assert.equal(l.events('s').filter((x) => x.kind === 'TAINT').length,0);
  l.result({session_id:'s',event_at_ms:3,intent_seq:id,outcome:'TOOL_REPLY',reason_code:'OK',payload_json:'{"text":"synthetic"}'});
  assert.deepEqual(l.events('s').map((x) => x.kind),['INTENT','TAINT','RESULT']);
  l.close();
});
test('interrupted accepted intent becomes sealed UNKNOWN', () => {
  const l = setup(); intent(l); assert.deepEqual(l.recover('s',4),{recovered:1,closed:true});
  assert.deepEqual(l.events('s').map((x) => x.kind),['INTENT','UNKNOWN','SEAL']);
  assert.deepEqual(l.recover('s',5),{recovered:0,closed:true}); l.close();
});
test('denied intent recovery records DENIED', () => {
  const l = setup(); intent(l,{authorization:'DENIED',source_class:'UNCLASSIFIED',payload_json:null});
  assert.deepEqual(l.recover('s',4),{recovered:1,closed:false});
  assert.equal(l.events('s').find((x) => x.kind === 'RESULT').outcome,'DENIED'); l.close();
});
test('grant identifiers cannot be reused', () => {
  const l = setup(); const grant = l.issueGrant({session_id:'s',server_id:'local-fixture',tool_id:'read_note',request_digest:hash,policy_hash:hash,taint_head_seq:null,issued_at_ms:1,expires_at_ms:100}); const id = intent(l,{authorization:'APPROVED',grant_id:grant});
  l.result({session_id:'s',event_at_ms:3,intent_seq:id,outcome:'FAILED_BEFORE_DISPATCH',reason_code:'FAIL'});
  assert.throws(() => intent(l,{call_id:'2',authorization:'APPROVED',grant_id:grant})); l.close();
});

test('sealed fixture replay checks request and decision without writing', () => {
  const fs = require('node:fs'); const os = require('node:os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'corespine-test-')); const file = path.join(dir,'ledger.sqlite');
  try {
    const l = new Ledger(file,{initialize:true,schemaPath});
    l.session({session_id:'s',opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:hash,capture_mode:'FIXTURE'});
    const request = {call_id:'1',method:'tools/call',serverId:'local-fixture',toolId:'read_note',args:{path:'note.txt'}}; const id = intent(l,{request_digest:digestRequest(request),reason_code:'ALLOWLIST'}); l.result({session_id:'s',event_at_ms:3,intent_seq:id,outcome:'TOOL_REPLY',reason_code:'OK',payload_json:'{"text":"synthetic"}'}); l.seal('s',4); l.close();
    const options = {sessionId:'s',policyBytes,requests:[request],responseSafe:() => true};
    assert.deepEqual(replay(file,options),[{call_id:'1',outcome:'TOOL_REPLY',payload:{text:'synthetic'}}]);
    assert.throws(() => replay(file,{...options,requests:[{...request,args:{path:'bad'}}]}),/request mismatch/);
    assert.throws(() => replay(file,{...options,responseSafe:() => false}),/unsafe response/);
  } finally { fs.rmSync(dir,{recursive:true,force:true}); }
});


test('approved intent fails closed on missing, mismatched or expired grant', () => {
  const l = setup();
  assert.throws(() => intent(l,{authorization:'APPROVED',grant_id:'missing'}),/grant missing/);
  const grant = l.issueGrant({session_id:'s',server_id:'local-fixture',tool_id:'read_note',request_digest:hash,policy_hash:hash,taint_head_seq:null,issued_at_ms:1,expires_at_ms:3});
  assert.throws(() => intent(l,{authorization:'APPROVED',grant_id:grant,request_digest:'b'.repeat(64)}),/grant missing/);
  assert.throws(() => intent(l,{authorization:'APPROVED',grant_id:grant,event_at_ms:3}),/grant missing/);
  const id = intent(l,{authorization:'APPROVED',grant_id:grant}); assert.ok(id > 0);
  l.close();
});

test('failed intent insertion rolls grant consumption back', () => {
  const l = setup();
  const grant = l.issueGrant({session_id:'s',server_id:'local-fixture',tool_id:'read_note',request_digest:hash,policy_hash:hash,taint_head_seq:null,issued_at_ms:1,expires_at_ms:100});
  assert.throws(() => intent(l,{authorization:'APPROVED',grant_id:grant,reason_code:''}));
  assert.ok(intent(l,{authorization:'APPROVED',grant_id:grant}) > 0); l.close();
});


test('ledger public API cannot insert an approved intent or execute arbitrary SQL', () => {
  const l = setup();
  assert.equal(l.insert,undefined);
  assert.equal(l.db,undefined);
  assert.equal(l.transaction,undefined);
  assert.throws(() => intent(l,{authorization:'APPROVED',grant_id:'forged'}),/grant missing/);
  assert.deepEqual(l.events('s'),[]);
  l.close();
});
