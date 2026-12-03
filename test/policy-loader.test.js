'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {parsePolicy} = require('../lib/policy-loader');
const {canonical} = require('../lib/policy-crypto');
const original = fs.readFileSync(path.join(__dirname,'..','policy.yaml'));
test('loads exact policy bytes and rejects duplicates, bad UTF-8 and unknown keys', () => {
  const loaded = parsePolicy(original);
  assert.match(loaded.policyHash,/^[a-f0-9]{64}$/);
  assert.throws(() => parsePolicy(Buffer.from('{"version":1,"version":1}')), /duplicate/);
  assert.throws(() => parsePolicy(Buffer.from('{"version":1,"\\u0076ersion":1}')), /duplicate/);
  assert.throws(() => parsePolicy(Buffer.from([0xff])));
  const p = JSON.parse(original); p.extra = 1;
  assert.throws(() => parsePolicy(Buffer.from(JSON.stringify(p))));
  delete p.extra; p.outbound_secrets.patterns[0].pattern = 'x';
  assert.throws(() => parsePolicy(Buffer.from(JSON.stringify(p))));
});
test('canonical JSON vectors and invalid inputs', () => {
  const value = {numbers:[333333333.33333329,1e30,4.50,2e-3,1e-27],string:'€$\u000f\nA\'B"\\"/'};
  assert.equal(canonical(value),'{"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\"/"}');
  assert.throws(() => canonical(Array(1)));
  assert.throws(() => canonical({x:undefined}));
});
