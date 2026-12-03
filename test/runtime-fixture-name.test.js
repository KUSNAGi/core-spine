'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { isExactFixtureName } = require('../lib/runtime/fixture-name');
test('accepts only the two exact policy filenames', () => {
  assert.equal(isExactFixtureName('note.txt', 'note.txt'), true);
  assert.equal(isExactFixtureName('receipt.txt', 'receipt.txt'), true);
  for (const path of ['../note.txt', 'C:note.txt', 'C:\\note.txt', '\\\\server\\share\\note.txt', 'note.txt:stream', '.\\note.txt', 'NOTE.TXT', 'note.txt.', 'note.txt ', 'NUL', 'note.txt\0']) assert.equal(isExactFixtureName(path, 'note.txt'), false, path);
  assert.equal(isExactFixtureName('other.txt', 'other.txt'), false);
  assert.equal(isExactFixtureName(null, 'note.txt'), false);
});
