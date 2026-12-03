'use strict';
const {createHash} = require('node:crypto');
const {TextDecoder} = require('node:util');

// JSON.parse validates grammar. This second traversal observes object keys
// before JSON.parse can discard duplicates, including equivalent escape forms.
function rejectDuplicateKeys(text) {
  let p = 0;
  const ws = () => { while (/[\x20\t\r\n]/.test(text[p] || '\0')) p++; };
  function string() {
    const start = p++;
    while (p < text.length) {
      if (text[p] === '\\') { p += 2; continue; }
      if (text[p++] === '"') return JSON.parse(text.slice(start, p));
    }
    throw new SyntaxError('unterminated string');
  }
  function value() {
    ws();
    if (text[p] === '{') {
      p++; ws(); const keys = new Set();
      if (text[p] === '}') { p++; return; }
      while (true) {
        ws(); const key = string();
        if (keys.has(key)) throw new SyntaxError('duplicate policy key');
        keys.add(key); ws(); p++; value(); ws();
        if (text[p++] === '}') break;
      }
    } else if (text[p] === '[') {
      p++; ws(); if (text[p] === ']') { p++; return; }
      while (true) { value(); ws(); if (text[p++] === ']') break; }
    } else if (text[p] === '"') string();
    else { while (p < text.length && !/[\x20\t\r\n,\]}]/.test(text[p])) p++; }
  }
  value();
}
function object(x, keys) {
  if (!x || typeof x !== 'object' || Array.isArray(x) || Object.keys(x).length !== keys.length || keys.some(k => !Object.hasOwn(x, k))) throw new TypeError('invalid policy shape');
}
function equal(actual, expected) { if (actual !== expected) throw new TypeError('unsupported policy value'); }
function schema(s, name) {
  object(s, ['type','properties','required','additionalProperties']); equal(s.type,'object'); equal(s.additionalProperties,false);
  if (name === 'read_note') {
    object(s.properties,['path']); object(s.properties.path,['const']); equal(s.properties.path.const,'note.txt');
    if (!Array.isArray(s.required) || s.required.length !== 1 || s.required[0] !== 'path') throw new TypeError('invalid required');
  } else {
    object(s.properties,['path','text']); object(s.properties.path,['const']); equal(s.properties.path.const,'receipt.txt');
    object(s.properties.text,['type','minLength','maxLength']); equal(s.properties.text.type,'string'); equal(s.properties.text.minLength,1); equal(s.properties.text.maxLength,1024);
    if (!Array.isArray(s.required) || s.required.length !== 2 || s.required[0] !== 'path' || s.required[1] !== 'text') throw new TypeError('invalid required');
  }
}
function validate(policy) {
  object(policy,['version','default','protocol','session','approval','outbound_secrets','servers']); equal(policy.version,1); equal(policy.default,'DENY');
  const p = policy.protocol; object(p,['transport','revision','max_frame_bytes']); equal(p.transport,'stdio'); equal(p.revision,'2025-11-25'); equal(p.max_frame_bytes,65536);
  const s = policy.session; object(s,['max_in_flight','taint','unknown_outcome','strike_limit','strike_action']); equal(s.max_in_flight,1); equal(s.taint,'STICKY'); equal(s.unknown_outcome,'STOP'); equal(s.strike_limit,2); equal(s.strike_action,'CLOSE_SESSION_AND_TERMINATE_JOB');
  const a = policy.approval; object(a,['channel','max_ttl_seconds','single_use','bound_to']); equal(a.channel,'LOCAL_OPERATOR'); equal(a.max_ttl_seconds,120); equal(a.single_use,true);
  if (!Array.isArray(a.bound_to) || JSON.stringify(a.bound_to) !== JSON.stringify(['session_id','server_id','tool_id','canonical_arguments','policy_hash','taint_head_seq','expires_at'])) throw new TypeError('invalid approval binding');
  const o = policy.outbound_secrets; object(o,['action','regex_engine','patterns','entropy']); equal(o.action,'DENY'); equal(o.regex_engine,'ECMAScript');
  if (!Array.isArray(o.patterns) || o.patterns.length !== 2) throw new TypeError('invalid patterns');
  for (const pattern of o.patterns) { object(pattern,['id','pattern','flags']); if (typeof pattern.id !== 'string' || typeof pattern.pattern !== 'string' || typeof pattern.flags !== 'string') throw new TypeError('invalid regex'); new RegExp(pattern.pattern,pattern.flags); }
  const expectedPatterns = [
    {id:'private-key-marker', pattern:'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----', flags:'u'},
    {id:'credential-assignment', pattern:'\\b(?:api[_-]?key|access[_-]?token|password|secret)\\s*[:=]\\s*\\S{8,}', flags:'iu'}
  ];
  for (let i = 0; i < expectedPatterns.length; i++) for (const k of ['id','pattern','flags']) equal(o.patterns[i][k], expectedPatterns[i][k]);
  const e = o.entropy; object(e,['token_alphabet','min_length','max_length','minimum_bits_per_character','over_max_length']); equal(e.token_alphabet,'[A-Za-z0-9_+/=-]'); equal(e.min_length,24); equal(e.max_length,128); equal(e.minimum_bits_per_character,3.5); equal(e.over_max_length,'DENY');
  object(policy.servers,['local-fixture']); const server = policy.servers['local-fixture']; object(server,['tools']); object(server.tools,['read_note','write_receipt']);
  for (const [name,t] of Object.entries(server.tools)) {
    object(t,['source_class','effect','clean','tainted','arguments']);
    if (name === 'read_note') { equal(t.source_class,'UNTRUSTED'); equal(t.effect,'READ'); equal(t.clean,'ALLOWLIST'); equal(t.tainted,'ALLOWLIST'); }
    else { equal(t.source_class,'TRUSTED'); equal(t.effect,'PRIVILEGED_WRITE'); equal(t.clean,'REQUIRE_APPROVAL'); equal(t.tainted,'REQUIRE_APPROVAL'); }
    schema(t.arguments,name);
  }
  return policy;
}
function parsePolicy(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length > 65536) throw new TypeError('invalid policy bytes');
  const text = new TextDecoder('utf-8',{fatal:true}).decode(bytes);
  const parsed = JSON.parse(text); rejectDuplicateKeys(text); validate(parsed);
  return {policy:parsed, policyHash:createHash('sha256').update(bytes).digest('hex')};
}
module.exports = {parsePolicy, rejectDuplicateKeys, validate};

