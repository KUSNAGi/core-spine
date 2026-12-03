'use strict';
// This is a preliminary lexical check only. It is not an authoritative
// filesystem check and cannot authorize any file operation by itself.
function isExactFixtureName(candidate, expected) {
  if (typeof candidate !== 'string' || typeof expected !== 'string') return false;
  if (expected !== 'note.txt' && expected !== 'receipt.txt') return false;
  return candidate === expected;
}
module.exports = { isExactFixtureName };
