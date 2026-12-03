'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {createProtectedKey,metadataFingerprinter,dpapi} = require('../lib/metadata-key');
const {digestRequest} = require('../lib/policy-crypto');
test('DPAPI round trip and keyed metadata digest', {skip:process.platform !== 'win32'}, () => {
  const blob = createProtectedKey();
  const first = metadataFingerprinter(blob), second = metadataFingerprinter(blob);
  const request = {method:'tools/call',serverId:'local-fixture',toolId:'read_note',args:{path:'note.txt'}};
  assert.equal(first.digest(request),second.digest(request));
  assert.notEqual(first.digest(request),digestRequest(request));
  assert.throws(() => dpapi('unprotect',Buffer.from('invalid')));
  first.close(); second.close(); assert.throws(() => first.digest(request));
});


test('store adapter uses the stable protected winner', {skip:process.platform !== 'win32'}, () => {
  const {metadataFingerprinterFromStore} = require('../lib/metadata-key');
  let stored;
  const store = {getOrCreate(candidate) { if (!stored) stored = Buffer.from(candidate); return Buffer.from(stored); }};
  const a = metadataFingerprinterFromStore(store), b = metadataFingerprinterFromStore(store);
  const request = {method:'tools/call',serverId:'s',toolId:'t',args:{path:'note.txt'}};
  assert.equal(a.digest(request),b.digest(request));
  a.close(); b.close();
  assert.throws(() => metadataFingerprinterFromStore({getOrCreate:() => Buffer.alloc(0)}));
});
