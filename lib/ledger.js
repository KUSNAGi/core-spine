'use strict';
const { DatabaseSync } = require('node:sqlite');
const fs = require('node:fs');
const crypto = require('node:crypto');

// Callers validate policy, approvals and digests. FIXTURE payloads must be synthetic.
class Ledger {
  #db;
  constructor(path, { schemaPath, initialize = false } = {}) {
    this.#db = new DatabaseSync(path);
    if (initialize) {
      this.#db.exec(fs.readFileSync(schemaPath, 'utf8'));
      this.#db.exec(`CREATE TABLE local_grants (
        grant_id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(session_id),
        server_id TEXT NOT NULL, tool_id TEXT NOT NULL, request_digest TEXT NOT NULL,
        policy_hash TEXT NOT NULL, taint_head_seq INTEGER, issued_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN (0,1))
      ) STRICT;`);
    }
    else {
      this.#db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;');
      if (this.#db.prepare('PRAGMA user_version').get().user_version !== 1) throw new Error('unsupported ledger version');
    }
  }
  #transaction(fn) {
    this.#db.exec('BEGIN IMMEDIATE');
    try { const value = fn(); this.#db.exec('COMMIT'); return value; }
    catch (error) { this.#db.exec('ROLLBACK'); throw error; }
  }
  session(r) {
    this.#db.prepare('INSERT INTO sessions (session_id,opened_at_ms,protocol_version,policy_hash,capture_mode) VALUES (?,?,?,?,?)').run(r.session_id,r.opened_at_ms,r.protocol_version,r.policy_hash,r.capture_mode);
  }
  #insert(r) {
    const cols = Object.keys(r);
    const allowed = new Set(['session_id','event_at_ms','kind','intent_seq','taint_head_seq','origin_taint_seq','call_id','server_id','tool_id','request_digest','source_class','authorization','grant_id','reason_code','outcome','source_pointer','payload_json']);
    if (cols.some((c) => !allowed.has(c))) throw new Error('invalid event field');
    return Number(this.#db.prepare(`INSERT INTO events (${cols.join(',')}) VALUES (${cols.map(() => '?').join(',')})`).run(...cols.map((c) => r[c])).lastInsertRowid);
  }
  // Only the trusted local operator component may invoke this method after consent.
  issueGrant({session_id,server_id,tool_id,request_digest,policy_hash,taint_head_seq,issued_at_ms,expires_at_ms}) {
    if (!Number.isSafeInteger(issued_at_ms) || !Number.isSafeInteger(expires_at_ms) || issued_at_ms < 0 || expires_at_ms <= issued_at_ms || expires_at_ms - issued_at_ms > 120000) throw new Error('invalid grant lifetime');
    const grant_id = crypto.randomUUID();
    this.#transaction(() => this.#db.prepare('INSERT INTO local_grants (grant_id,session_id,server_id,tool_id,request_digest,policy_hash,taint_head_seq,issued_at_ms,expires_at_ms) VALUES (?,?,?,?,?,?,?,?,?)').run(grant_id,session_id,server_id,tool_id,request_digest,policy_hash,taint_head_seq,issued_at_ms,expires_at_ms));
    return grant_id;
  }
  intent(r) {
    return this.#transaction(() => {
      if (r.authorization === 'APPROVED') {
        const session = this.#db.prepare('SELECT policy_hash FROM sessions WHERE session_id=?').get(r.session_id);
        if (!session) throw new Error('session not found');
        const changed = this.#db.prepare(`UPDATE local_grants SET consumed=1 WHERE grant_id=? AND session_id=? AND server_id=? AND tool_id=? AND request_digest=? AND policy_hash=? AND taint_head_seq IS ? AND issued_at_ms<=? AND expires_at_ms>? AND consumed=0`).run(r.grant_id,r.session_id,r.server_id,r.tool_id,r.request_digest,session.policy_hash,r.taint_head_seq,r.event_at_ms,r.event_at_ms);
        if (changed.changes !== 1) throw new Error('grant missing, expired, consumed or mismatched');
      }
      return this.#insert({...r,kind:'INTENT'});
    });
  }
  result({session_id,event_at_ms,intent_seq,outcome,reason_code,payload_json,source_pointer = ''}) {
    return this.#transaction(() => {
      const intent = this.#db.prepare("SELECT source_class FROM events WHERE seq=? AND session_id=? AND kind='INTENT'").get(intent_seq,session_id);
      if (!intent) throw new Error('intent not found');
      if (intent.source_class === 'UNTRUSTED' && ['TOOL_REPLY','TOOL_ERROR'].includes(outcome)) this.#insert({session_id,event_at_ms,kind:'TAINT',intent_seq,source_pointer,reason_code:'UNTRUSTED_RESPONSE'});
      const row = {session_id,event_at_ms,kind:'RESULT',intent_seq,outcome,reason_code};
      if (payload_json !== undefined) row.payload_json = payload_json;
      return this.#insert(row);
    });
  }
  handoff({session_id,event_at_ms,origin_taint_seq,source_pointer = ''}) {
    return this.#transaction(() => this.#insert({session_id,event_at_ms,kind:'TAINT',origin_taint_seq,source_pointer,reason_code:'INHERITED_TAINT'}));
  }
  recover(session_id,event_at_ms) {
    return this.#transaction(() => {
      const open = this.#db.prepare("SELECT i.seq,i.authorization FROM events i WHERE i.session_id=? AND i.kind='INTENT' AND NOT EXISTS (SELECT 1 FROM events t WHERE t.intent_seq=i.seq AND t.kind IN ('RESULT','UNKNOWN')) ORDER BY i.seq").all(session_id);
      for (const i of open) this.#insert(i.authorization === 'DENIED' ? {session_id,event_at_ms,kind:'RESULT',intent_seq:i.seq,outcome:'DENIED',reason_code:'RECOVERED_DENIAL'} : {session_id,event_at_ms,kind:'UNKNOWN',intent_seq:i.seq,reason_code:'OUTCOME_UNCONFIRMED'});
      const unknown = this.#db.prepare("SELECT 1 FROM events WHERE session_id=? AND kind='UNKNOWN' LIMIT 1").get(session_id);
      const count = this.#db.prepare("SELECT count(*) AS n FROM events WHERE session_id=? AND kind='INTENT' AND authorization='DENIED'").get(session_id).n;
      const sealed = this.#db.prepare("SELECT 1 FROM events WHERE session_id=? AND kind='SEAL'").get(session_id);
      if (!sealed && (unknown || count >= 2)) this.#insert({session_id,event_at_ms,kind:'SEAL',reason_code:unknown ? 'OUTCOME_UNKNOWN' : 'STRIKE_LIMIT'});
      return {recovered:open.length,closed:Boolean(sealed || unknown || count >= 2)};
    });
  }
  seal(session_id,event_at_ms,reason_code = 'SESSION_CLOSED') { return this.#transaction(() => this.#insert({session_id,event_at_ms,kind:'SEAL',reason_code})); }
  getSession(session_id) { return this.#db.prepare('SELECT * FROM sessions WHERE session_id=?').get(session_id) || null; }
  events(session_id) { return this.#db.prepare('SELECT * FROM events WHERE session_id=? ORDER BY seq').all(session_id); }
  close() { this.#db.close(); }
}
module.exports = { Ledger };
