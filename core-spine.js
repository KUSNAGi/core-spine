'use strict';
const fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');
const { replay } = require('./lib/replay');

function keys(value, expected) {
  return value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === expected.length && expected.every(key => Object.hasOwn(value,key));
}
function responseSafe({request,sourceClass,payload}) {
  if (!keys(payload,['content']) || !Array.isArray(payload.content) || payload.content.length !== 1) return false;
  const item = payload.content[0];
  if (!keys(item,['type','text']) || item.type !== 'text' || typeof item.text !== 'string' || !item.text.isWellFormed()) return false;
  if (request.toolId === 'write_receipt') return sourceClass === 'TRUSTED' && item.text === 'Receipt saved.';
  return request.toolId === 'read_note' && sourceClass === 'UNTRUSTED' && Buffer.byteLength(item.text,'utf8') <= 16384;
}
function inspect(file, sessionId) {
  const db = new DatabaseSync(file,{readOnly:true});
  try {
    db.exec('PRAGMA query_only=ON; BEGIN;');
    if (db.prepare('PRAGMA user_version').get().user_version !== 1) throw new Error('unsupported ledger version');
    const session = db.prepare('SELECT session_id,opened_at_ms,protocol_version,policy_hash,capture_mode FROM sessions WHERE session_id=?').get(sessionId);
    if (!session) throw new Error('session not found');
    const events = db.prepare('SELECT seq,event_at_ms,kind,intent_seq,taint_head_seq,origin_taint_seq,call_id,server_id,tool_id,source_class,authorization,reason_code,outcome FROM events WHERE session_id=? ORDER BY seq').all(sessionId);
    return {session,events};
  } finally { db.close(); }
}
function decodeScript(bytes) {
  if (bytes.length > 1048576) throw new Error('script too large');
  const script = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  if (!keys(script,['requests','approvals']) || !Array.isArray(script.requests) || !script.approvals || typeof script.approvals !== 'object' || Array.isArray(script.approvals)) throw new Error('invalid replay script');
  const requests = script.requests.map(request => {
    if (!request || typeof request !== 'object' || Array.isArray(request)) throw new Error('invalid request');
    if (Object.hasOwn(request,'rawInvalidBase64')) {
      const value=request.rawInvalidBase64;
      if (typeof value !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw new Error('invalid raw request encoding');
      const rawInvalid=Buffer.from(value,'base64'); if (rawInvalid.length > 65536 || rawInvalid.toString('base64') !== value) throw new Error('invalid raw request encoding');
      const {rawInvalidBase64,...rest}=request; return {...rest,rawInvalid};
    }
    return request;
  });
  return {requests,approvals:script.approvals};
}
function main(argv) {
  const [command,...args] = argv;
  if (command === 'wrap' && args.length === 3) return require('./lib/bootstrap').wrap(...args);
  if (command === 'inspect' && args.length === 2) return inspect(args[0],args[1]);
  if (command === 'replay' && args.length === 4) {
    const [file,sessionId,policyPath,scriptPath] = args;
    const policyBytes=fs.readFileSync(policyPath); const script=decodeScript(fs.readFileSync(scriptPath));
    return replay(file,{sessionId,policyBytes,...script,responseSafe});
  }
  throw new Error(command === 'wrap' ? 'supervised Windows fixture bridge unavailable' : 'usage: core-spine.js inspect DB SESSION | replay DB SESSION POLICY SCRIPT');
}
if (require.main === module) {
  Promise.resolve().then(()=>main(process.argv.slice(2))).then(result=>{
    if (result !== undefined) process.stdout.write(JSON.stringify(result)+'\n');
  }).catch(error=>{process.stderr.write('Core Spine: '+error.message+'\n');process.exitCode=1;});
}
module.exports = {main,inspect,responseSafe,decodeScript};
