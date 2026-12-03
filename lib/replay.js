'use strict';
const { DatabaseSync } = require('node:sqlite');
const { parsePolicy } = require('./policy-loader');
const { canonical, digestRequest, evaluate } = require('./policy-crypto');

// Scripted inputs and approvals are synthetic replay fixtures, never live grants.
// responseSafe is a required caller-supplied response-contract check.
function replay(path, {sessionId, policyBytes, requests, approvals = {}, responseSafe}) {
  if (!Array.isArray(requests) || typeof responseSafe !== 'function') throw new Error('replay fixtures or response safety check missing');
  const {policy,policyHash} = parsePolicy(policyBytes);
  const db = new DatabaseSync(path, {readOnly:true});
  try {
    db.exec('PRAGMA query_only=ON; BEGIN;');
    if (db.prepare('PRAGMA user_version').get().user_version !== 1) throw new Error('unsupported ledger version');
    const session = db.prepare('SELECT * FROM sessions WHERE session_id=?').get(sessionId);
    if (!session || session.capture_mode !== 'FIXTURE' || session.policy_hash !== policyHash) throw new Error('fixture or policy mismatch');
    const events = db.prepare('SELECT * FROM events WHERE session_id=? ORDER BY seq').all(sessionId);
    if (!events.length || events[events.length - 1].kind !== 'SEAL') throw new Error('recording not sealed');
    let cursor = 0, taintHead = null; const output = [];
    const seal = events[events.length - 1];
    const unknowns = events.filter((e) => e.kind === 'UNKNOWN');
    if ((seal.reason_code === 'OUTCOME_UNKNOWN') !== (unknowns.length === 1)) throw new Error('invalid unknown seal');
    for (const event of events) {
      if (event.kind === 'TAINT') {
        if (event.origin_taint_seq !== null) {
          const origin = db.prepare("SELECT kind,session_id FROM events WHERE seq=?").get(event.origin_taint_seq);
          if (!origin || origin.kind !== 'TAINT' || origin.session_id === sessionId || event.origin_taint_seq >= event.seq) throw new Error('invalid provenance origin');
        }
        taintHead = event.seq;
        continue;
      }
      if (event.kind !== 'INTENT') continue;
      if (event.taint_head_seq !== taintHead) throw new Error('provenance mismatch');
      const request = requests[cursor++];
      if (!request || request.call_id !== event.call_id || request.method !== 'tools/call' || request.serverId !== event.server_id || request.toolId !== event.tool_id || digestRequest(request) !== event.request_digest) throw new Error('request mismatch');
      if (event.authorization !== 'DENIED') {
        if (event.payload_json === null) throw new Error('arguments unavailable');
        if (canonical(JSON.parse(event.payload_json)) !== canonical(request.args)) throw new Error('argument payload mismatch');
      }
      const approval = approvals[event.call_id];
      if (event.authorization === 'APPROVED' && approval === undefined) throw new Error('approval fixture missing');
      const decision = evaluate({policy,sessionId,serverId:request.serverId,toolId:request.toolId,args:request.args,policyHash,taintHead,nowMs:event.event_at_ms,approval});
      if (decision.authorization !== event.authorization || decision.reason !== event.reason_code || (decision.sourceClass && decision.sourceClass !== event.source_class)) throw new Error('decision mismatch');
      const terminal = events.find((e) => e.intent_seq === event.seq && (e.kind === 'RESULT' || e.kind === 'UNKNOWN'));
      if (!terminal || terminal.seq <= event.seq || terminal.seq >= seal.seq) throw new Error('terminal event missing or out of order');
      if ((event.authorization === 'DENIED') !== (terminal.kind === 'RESULT' && terminal.outcome === 'DENIED')) throw new Error('terminal authorization mismatch');
      if (terminal.kind === 'UNKNOWN') { output.push({call_id:event.call_id,outcome:'UNKNOWN'}); break; }
      let payload = null;
      if (['TOOL_REPLY','TOOL_ERROR'].includes(terminal.outcome)) {
        if (terminal.payload_json === null) throw new Error('response unavailable');
        if (event.source_class === 'UNTRUSTED' && !events.some((e) => e.kind === 'TAINT' && e.intent_seq === event.seq && e.seq > event.seq && e.seq < terminal.seq)) throw new Error('response provenance missing');
        payload = JSON.parse(terminal.payload_json);
        if (responseSafe({request,sourceClass:event.source_class,payload}) !== true) throw new Error('unsafe response');
      }
      output.push({call_id:event.call_id,outcome:terminal.outcome,payload});
    }
    if (cursor !== requests.length) throw new Error('extra requests');
    return output;
  } finally { db.close(); }
}
module.exports = { replay };


