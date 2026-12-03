'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {canonical,digestRequest,scanValue,evaluate} = require('../lib/policy-crypto');
const policy = JSON.parse(fs.readFileSync(path.join(__dirname,'..','policy.yaml'),'utf8'));
const base = {policy,sessionId:'s',serverId:'local-fixture',toolId:'read_note',args:{path:'note.txt'},policyHash:'a'.repeat(64),taintHead:null,nowMs:1000};
test('canonical fingerprints', () => {
  assert.equal(canonical({z:1,a:'x'}), '{"a":"x","z":1}');
  assert.throws(() => canonical('\ud800')); assert.throws(() => canonical(Infinity));
  const q = {method:'tools/call',serverId:'s',toolId:'t',args:{b:2,a:1}};
  assert.equal(digestRequest(q),digestRequest({...q,args:{a:1,b:2}}));
  assert.notEqual(digestRequest(q),digestRequest({...q,key:Buffer.alloc(32)}));
  assert.notEqual(digestRequest(q),digestRequest({...q,rawInvalid:Buffer.from('{}')}));
});
test('scanner keys values and exact entropy', () => {
  const c = policy.outbound_secrets;
  assert.equal(scanValue({'password=abcdefgh':'x'},c),'SECRET_PATTERN');
  assert.equal(scanValue({x:['-----BEGIN PRIVATE KEY-----']},c),'SECRET_PATTERN');
  assert.equal(scanValue({x:'abcdefghijklmnopqrstuvwxyz012345'},c),'SECRET_ENTROPY');
  assert.equal(scanValue({x:'a'.repeat(129)},c),'SECRET_TOKEN_TOO_LONG');
  assert.equal(scanValue({x:'a'.repeat(24)},c),null);
});
test('policy and approval boundaries', () => {
  assert.equal(evaluate(base).authorization,'ALLOWLIST');
  assert.equal(evaluate({...base,taintHead:2}).authorization,'ALLOWLIST');
  assert.equal(evaluate({...base,toolId:'missing'}).reason,'UNKNOWN_TOOL');
  assert.equal(evaluate({...base,args:{path:'../note.txt'}}).reason,'INVALID_ARGUMENTS');
  const req = {...base,toolId:'write_receipt',args:{path:'receipt.txt',text:'ok'}};
  const approval = {id:'g',sessionId:'s',serverId:'local-fixture',toolId:'write_receipt',policyHash:req.policyHash,taintHead:null,canonicalArguments:canonical(req.args),expiresAtMs:2000};
  assert.equal(evaluate(req).reason,'APPROVAL_REQUIRED');
  assert.equal(evaluate({...req,approval}).authorization,'APPROVED');
  for (const x of [{used:true},{taintHead:5},{expiresAtMs:1000},{expiresAtMs:122000},{sessionId:'other'},{canonicalArguments:'{}'}]) assert.equal(evaluate({...req,approval:{...approval,...x}}).reason,'APPROVAL_REQUIRED');
  assert.equal(evaluate({...req,args:{...req.args,text:'password=abcdefgh'},approval}).reason,'SECRET_PATTERN');
});

test('additional guard branches', () => {
  const {validArguments} = require('../lib/policy-crypto');
  const schema = policy.servers['local-fixture'].tools.write_receipt.arguments;
  for (const v of [null, [], {}, {path:'receipt.txt'}, {path:'receipt.txt',text:5}, {path:'receipt.txt',text:''}, {path:'receipt.txt',text:'x'.repeat(1025)}, {path:'receipt.txt',text:'\ud800'}, {path:'receipt.txt',text:'ok',extra:1}]) assert.equal(validArguments(v,schema),false);
  assert.equal(evaluate({...base,serverId:'absent'}).reason,'UNKNOWN_TOOL');
  assert.equal(evaluate({...base,args:{path:'note.txt',extra:1}}).reason,'INVALID_ARGUMENTS');
  const modified = structuredClone(policy); modified.servers['local-fixture'].tools.read_note.clean = 'DENY';
  assert.equal(evaluate({...base,policy:modified}).reason,'POLICY_DENY');
  const req = {...base,toolId:'write_receipt',args:{path:'receipt.txt',text:'ok'}};
  const a = {id:'g',sessionId:'s',serverId:'local-fixture',toolId:'write_receipt',policyHash:req.policyHash,taintHead:null,canonicalArguments:canonical(req.args),expiresAtMs:2000};
  for (const patch of [{id:''},{id:3},{serverId:'x'},{toolId:'x'},{policyHash:'x'},{expiresAtMs:1.5}]) assert.equal(evaluate({...req,approval:{...a,...patch}}).reason,'APPROVAL_REQUIRED');
  assert.equal(evaluate({...req,nowMs:1.5,approval:a}).reason,'APPROVAL_REQUIRED');
  const d = {method:'tools/call',serverId:'s',toolId:'t',args:{}};
  assert.throws(() => digestRequest({...d,rawInvalid:'raw'}));
  assert.throws(() => digestRequest({...d,rawInvalid:Buffer.alloc(65537)}));
  assert.equal(scanValue({x:123},policy.outbound_secrets),null);
});

test('remaining evaluator decision branches', () => {
  assert.equal(canonical(null),'null'); assert.equal(canonical(false),'false');
  assert.equal(canonical([1,'x']), '[1,"x"]');
  assert.throws(() => canonical(Symbol('x')));
  assert.equal(scanValue(['password=abcdefgh'],policy.outbound_secrets),'SECRET_PATTERN');
  assert.equal(scanValue(['ok'],policy.outbound_secrets),null);
  assert.equal(scanValue({x:{'password=abcdefgh':1}},policy.outbound_secrets),'SECRET_PATTERN');
  const req = {...base,toolId:'write_receipt',args:{path:'receipt.txt',text:'ok'}};
  const approval = {id:'g',sessionId:'s',serverId:'local-fixture',toolId:'write_receipt',policyHash:req.policyHash,taintHead:null,canonicalArguments:canonical(req.args),expiresAtMs:2000};
  assert.equal(evaluate({...req,taintHead:2,approval:{...approval,taintHead:2}}).authorization,'APPROVED');
});
