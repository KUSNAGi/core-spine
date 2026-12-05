'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {Ledger} = require('../lib/ledger');

test('handoff changes approval scope and stale grant cannot authorize an intent', () => {
  const hash = 'a'.repeat(64);
  const ledger = new Ledger(':memory:', {initialize:true, schemaPath:path.join(__dirname,'..','ledger.sql')});
  try {
    for (const session_id of ['source','receiver']) ledger.session({session_id,opened_at_ms:1,protocol_version:'2025-11-25',policy_hash:hash,capture_mode:'FIXTURE'});
    const read = ledger.intent({session_id:'source',event_at_ms:2,taint_head_seq:null,call_id:'read',server_id:'local-fixture',tool_id:'read_note',request_digest:hash,source_class:'UNTRUSTED',authorization:'ALLOWLIST',reason_code:'ALLOWLIST',payload_json:'{"path":"note.txt"}'});
    ledger.result({session_id:'source',event_at_ms:3,intent_seq:read,outcome:'TOOL_REPLY',reason_code:'OBSERVED',payload_json:'{"text":"synthetic"}'});
    const origin = ledger.events('source').find(event => event.kind === 'TAINT').seq;
    const scope = {session_id:'receiver',server_id:'local-fixture',tool_id:'write_receipt',request_digest:hash,policy_hash:hash,issued_at_ms:4,expires_at_ms:100};
    const stale = ledger.issueGrant({...scope,taint_head_seq:null});
    const inherited = ledger.handoff({session_id:'receiver',event_at_ms:5,origin_taint_seq:origin});
    const write = {session_id:'receiver',event_at_ms:6,taint_head_seq:inherited,call_id:'write',server_id:'local-fixture',tool_id:'write_receipt',request_digest:hash,source_class:'TRUSTED',authorization:'APPROVED',reason_code:'APPROVED',payload_json:'{"path":"receipt.txt","text":"synthetic"}'};
    assert.throws(() => ledger.intent({...write,grant_id:stale}), /grant missing/);
    assert.deepEqual(ledger.events('receiver').map(event => event.kind), ['TAINT']);
    const fresh = ledger.issueGrant({...scope,taint_head_seq:inherited});
    const id = ledger.intent({...write,grant_id:fresh});
    ledger.result({session_id:'receiver',event_at_ms:7,intent_seq:id,outcome:'TOOL_REPLY',reason_code:'OBSERVED',payload_json:'{"content":[{"type":"text","text":"Receipt saved."}]}'});
    assert.throws(() => ledger.intent({...write,call_id:'reuse',grant_id:fresh}), /grant missing/);
    const inheritedEvent = ledger.events('receiver')[0];
    assert.equal(inheritedEvent.origin_taint_seq, origin);
    assert.equal(ledger.events('receiver')[1].taint_head_seq, inherited);
  } finally { ledger.close(); }
});
