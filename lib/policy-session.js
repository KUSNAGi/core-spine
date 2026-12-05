'use strict';
const crypto = require('node:crypto');
const {canonical,digestRequest,evaluate,validArguments} = require('./policy-crypto');

// One instance owns one serialized synthetic fixture session. Dependencies are
// trusted local components, not data supplied by an MCP client.
class PolicySession {
  #busy = false; #closed = false; #strikes = 0; #taintHead = null;
  constructor({ledger,policy,policyHash,sessionId,dispatch,operator,terminate,clock=Date.now}) {
    if (!ledger || typeof dispatch !== 'function' || typeof operator !== 'function' || typeof terminate !== 'function') throw new TypeError('trusted components required');
    Object.assign(this,{ledger,policy,policyHash,sessionId,dispatch,operator,terminate,clock});
    const recovery = ledger.recover(sessionId,clock());
    if (recovery.closed) { this.#closed = true; return; }
    const events = ledger.events(sessionId);
    this.#strikes = events.filter(e => e.kind === 'INTENT' && e.authorization === 'DENIED').length;
    const taints = events.filter(e => e.kind === 'TAINT');
    if (taints.length) this.#taintHead = taints[taints.length - 1].seq;
  }
  async #unknownOutcome() {
    this.#closed = true;
    try {
      this.ledger.recover(this.sessionId, this.clock());
    } finally {
      await this.terminate();
    }
    throw new Error('OUTCOME_UNKNOWN');
  }
  async stop() {
    if (this.#closed) return;
    this.#closed = true;
    try { this.ledger.seal(this.sessionId,this.clock()); } finally { await this.terminate(); }
  }
  async call({toolId,args,rawParams,signal,inputClosedSignal}) {
    if (this.#closed || this.#busy) throw new Error('SESSION_CLOSED_OR_BUSY');
    if (typeof toolId !== 'string' || !toolId) throw new Error('MALFORMED_ENVELOPE');
    this.#busy = true;
    try {
      if (signal?.aborted) throw new Error('CHANNEL_CLOSED');
      const serverId = 'local-fixture', method = 'tools/call';
      const tools = this.policy.servers[serverId].tools;
      const tool = Object.hasOwn(tools,toolId) ? tools[toolId] : null;
      const invalid = !tool || !validArguments(args,tool.arguments);
      if (invalid && !Buffer.isBuffer(rawParams)) throw new Error('RAW_PARAMS_REQUIRED');
      const digest = digestRequest({method,serverId,toolId,args,rawInvalid:invalid ? rawParams : undefined});
      let now = this.clock();
      let decision = evaluate({policy:this.policy,sessionId:this.sessionId,serverId,toolId,args,policyHash:this.policyHash,taintHead:this.#taintHead,nowMs:now});
      let grant;
      if (decision.reason === 'APPROVAL_REQUIRED') {
        const operatorSignal = inputClosedSignal && signal ? AbortSignal.any([signal,inputClosedSignal]) : inputClosedSignal || signal;
        const consent = inputClosedSignal?.aborted ? false : await this.operator({sessionId:this.sessionId,serverId,toolId,args,digest,policyHash:this.policyHash,taintHead:this.#taintHead,signal:operatorSignal});
        if (signal?.aborted) throw new Error('CHANNEL_CLOSED');
        now = this.clock();
        if (consent === true && !inputClosedSignal?.aborted) {
          const expiresAtMs = now + this.policy.approval.max_ttl_seconds * 1000;
          const id = this.ledger.issueGrant({session_id:this.sessionId,server_id:serverId,tool_id:toolId,request_digest:digest,policy_hash:this.policyHash,taint_head_seq:this.#taintHead,issued_at_ms:now,expires_at_ms:expiresAtMs});
          grant = {id,sessionId:this.sessionId,serverId,toolId,policyHash:this.policyHash,taintHead:this.#taintHead,canonicalArguments:canonical(args),expiresAtMs};
          decision = evaluate({policy:this.policy,sessionId:this.sessionId,serverId,toolId,args,policyHash:this.policyHash,taintHead:this.#taintHead,nowMs:now,approval:grant});
        }
      }
      const callId = crypto.randomUUID();
      const row = {session_id:this.sessionId,event_at_ms:now,taint_head_seq:this.#taintHead,call_id:callId,server_id:serverId,tool_id:toolId,request_digest:digest,source_class:tool ? tool.source_class : 'UNCLASSIFIED',authorization:decision.authorization,reason_code:decision.reason};
      if (grant && decision.authorization === 'APPROVED') row.grant_id = grant.id;
      if (decision.authorization !== 'DENIED') row.payload_json = canonical(args);
      const intent = this.ledger.intent(row);
      if (decision.authorization === 'DENIED') {
        this.ledger.result({session_id:this.sessionId,event_at_ms:this.clock(),intent_seq:intent,outcome:'DENIED',reason_code:decision.reason});
        this.#strikes++;
        if (this.#strikes >= 2) { this.ledger.seal(this.sessionId,this.clock(),'STRIKE_LIMIT'); this.#closed = true; await this.terminate(); }
        return {denied:true,reason:decision.reason,terminal:this.#closed};
      }
      let response;
      try { response = await this.dispatch({method,serverId,toolId,args}); }
      catch (error) { return await this.#unknownOutcome(); }
      if (!response || !['TOOL_REPLY','TOOL_ERROR'].includes(response.outcome) || response.payload === undefined) {
        return await this.#unknownOutcome();
      }
      if (toolId === 'write_receipt') {
        const expected = {content: [{type: 'text', text: 'Receipt saved.'}]};
        if (response.outcome !== 'TOOL_REPLY' || canonical(response.payload) !== canonical(expected)) {
          return await this.#unknownOutcome();
        }
      }
      this.ledger.result({session_id:this.sessionId,event_at_ms:this.clock(),intent_seq:intent,outcome:response.outcome,reason_code:'OBSERVED',payload_json:canonical(response.payload)});
      if (tool.source_class === 'UNTRUSTED') {
        const taints = this.ledger.events(this.sessionId).filter(e => e.kind === 'TAINT');
        this.#taintHead = taints[taints.length - 1].seq;
      }
      return {denied:false,response:response.payload};
    } catch (error) {
      if (!this.#closed) { this.#closed = true; try { await this.terminate(); } catch {} }
      throw error;
    } finally { this.#busy = false; }
  }
}
module.exports = {PolicySession};
