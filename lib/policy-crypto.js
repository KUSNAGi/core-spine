'use strict';
const crypto = require('node:crypto');
function canonical(v) {
  if (v === null || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'number' && Number.isFinite(v)) return JSON.stringify(v);
  if (typeof v === 'string' && v.isWellFormed()) return JSON.stringify(v);
  if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) if (!Object.hasOwn(v, i)) throw new TypeError('sparse array'); return '[' + v.map(canonical).join(',') + ']'; }
  if (v && typeof v === 'object' && Object.getPrototypeOf(v) === Object.prototype) return '{' + Object.keys(v).sort().map(k => canonical(k) + ':' + canonical(v[k])).join(',') + '}';
  throw new TypeError('noncanonical JSON');
}
function digestRequest({ method, serverId, toolId, args, rawInvalid, key }) {
  let bytes;
  if (rawInvalid !== undefined) {
    if (!Buffer.isBuffer(rawInvalid) || rawInvalid.length > 65536) throw new TypeError('invalid raw params');
    const prefix = Buffer.from(canonical([method, serverId, toolId, 'RAW_INVALID']));
    const a = Buffer.alloc(4); a.writeUInt32BE(prefix.length);
    const b = Buffer.alloc(4); b.writeUInt32BE(rawInvalid.length);
    bytes = Buffer.concat([a, prefix, b, rawInvalid]);
  } else bytes = Buffer.from(canonical([method, serverId, toolId, args]));
  return (key === undefined ? crypto.createHash('sha256') : crypto.createHmac('sha256', key)).update(bytes).digest('hex');
}
function scanValue(value, config) {
  const expressions = config.patterns.map(p => new RegExp(p.pattern, p.flags));
  const { min_length: min, max_length: max, token_alphabet: alphabet } = config.entropy;
  function scan(s) {
    if (expressions.some(re => re.test(s))) return 'SECRET_PATTERN';
    for (const match of s.matchAll(new RegExp(alphabet + '+', 'g'))) {
      const token = match[0], n = token.length;
      if (n > max) return 'SECRET_TOKEN_TOO_LONG';
      if (n < min) continue;
      const counts = new Map();
      for (const c of token) counts.set(c, (counts.get(c) || 0) + 1);
      let rhs = 2n ** BigInt(7 * n);
      for (const c of counts.values()) rhs *= BigInt(c) ** BigInt(2 * c);
      if (BigInt(n) ** BigInt(2 * n) >= rhs) return 'SECRET_ENTROPY';
    }
    return null;
  }
  function walk(v) {
    if (typeof v === 'string') return scan(v);
    if (Array.isArray(v)) { for (const x of v) { const hit = walk(x); if (hit) return hit; } }
    else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { const hit = scan(k) || walk(x); if (hit) return hit; }
    return null;
  }
  return walk(value);
}
function validArguments(args, schema) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return false;
  const keys = Object.keys(args);
  if (schema.required.some(k => !Object.hasOwn(args, k)) || (!schema.additionalProperties && keys.some(k => !Object.hasOwn(schema.properties, k)))) return false;
  return keys.every(k => { const r = schema.properties[k], v = args[k];
    if (Object.hasOwn(r, 'const') && v !== r.const) return false;
    if (r.type === 'string' && (typeof v !== 'string' || !v.isWellFormed() || [...v].length < r.minLength || [...v].length > r.maxLength)) return false;
    return true;
  });
}
function evaluate({ policy, sessionId, serverId, toolId, args, policyHash, taintHead, nowMs, approval }) {
  const deny = reason => ({ authorization: 'DENIED', reason });
  const server = Object.hasOwn(policy.servers, serverId) && policy.servers[serverId];
  const tool = server && Object.hasOwn(server.tools, toolId) && server.tools[toolId];
  if (!tool) return deny('UNKNOWN_TOOL');
  if (!validArguments(args, tool.arguments)) return deny('INVALID_ARGUMENTS');
  const hit = scanValue(args, policy.outbound_secrets); if (hit) return deny(hit);
  const rule = taintHead === null ? tool.clean : tool.tainted;
  if (rule === 'ALLOWLIST') return { authorization: 'ALLOWLIST', sourceClass: tool.source_class, reason: 'ALLOWLIST' };
  if (rule !== 'REQUIRE_APPROVAL') return deny('POLICY_DENY');
  if (!approval || approval.used || typeof approval.id !== 'string' || !approval.id || approval.sessionId !== sessionId || approval.serverId !== serverId || approval.toolId !== toolId || approval.policyHash !== policyHash || approval.taintHead !== taintHead || approval.canonicalArguments !== canonical(args) || !Number.isSafeInteger(nowMs) || !Number.isSafeInteger(approval.expiresAtMs) || approval.expiresAtMs <= nowMs || approval.expiresAtMs > nowMs + policy.approval.max_ttl_seconds * 1000) return deny('APPROVAL_REQUIRED');
  return { authorization: 'APPROVED', sourceClass: tool.source_class, reason: 'APPROVED', grantId: approval.id };
}
module.exports = { canonical, digestRequest, scanValue, validArguments, evaluate };

