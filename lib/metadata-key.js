'use strict';
const { spawnSync } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const path = require('node:path');
const { digestRequest } = require('./policy-crypto');

// A primitive only: the caller must persist the protected blob in a verified,
// restricted state directory. Never pass plaintext key material on argv.
function dpapi(operation, bytes) {
  if (process.platform !== 'win32' || !['protect','unprotect'].includes(operation) || !Buffer.isBuffer(bytes) || !bytes.length || bytes.length > 16384) throw new TypeError('invalid DPAPI request');
  const root = process.env.SystemRoot;
  if (!root || !path.win32.isAbsolute(root)) throw new Error('SystemRoot unavailable');
  const exe = path.join(root, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = path.join(__dirname, 'dpapi.ps1');
  const result = spawnSync(exe, ['-NoLogo','-NoProfile','-NonInteractive','-File',script], {
    input: JSON.stringify({operation,data:bytes.toString('base64')}), encoding:'utf8', windowsHide:true,
    timeout:10000, maxBuffer:65536, env:{SystemRoot:root,WINDIR:root}
  });
  if (result.error || result.status !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(result.stdout)) throw new Error('DPAPI operation failed');
  const decoded = Buffer.from(result.stdout,'base64');
  if (decoded.toString('base64') !== result.stdout) throw new Error('invalid DPAPI result');
  return decoded;
}
function createProtectedKey() {
  const key = randomBytes(32);
  try { return dpapi('protect',key); } finally { key.fill(0); }
}
function metadataFingerprinter(protectedKey) {
  const key = dpapi('unprotect',protectedKey);
  if (key.length !== 32) { key.fill(0); throw new Error('invalid protected key'); }
  let closed = false;
  return {
    digest(request) { if (closed) throw new Error('fingerprinter closed'); return digestRequest({...request,key}); },
    close() { closed = true; key.fill(0); },
  };
}
// The store must provide verified handle-based ACL/reparse checks and atomic
// create-or-read across processes. This adapter does not validate that boundary.
function metadataFingerprinterFromStore(store) {
  if (!store || typeof store.getOrCreate !== 'function') throw new TypeError('invalid protected key store');
  const candidate = createProtectedKey();
  const protectedKey = store.getOrCreate(candidate);
  if (!Buffer.isBuffer(protectedKey) || protectedKey.length === 0 || protectedKey.length > 16384) throw new TypeError('invalid stored key');
  return metadataFingerprinter(protectedKey);
}
function openPersistentMetadataFingerprinter(options) {
  const {nativeStateStore} = require('./native-state-store');
  return metadataFingerprinterFromStore(nativeStateStore(options));
}
module.exports = {dpapi,createProtectedKey,metadataFingerprinter,metadataFingerprinterFromStore,openPersistentMetadataFingerprinter};



