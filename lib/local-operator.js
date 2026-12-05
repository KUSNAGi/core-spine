'use strict';
const fs = require('node:fs');
const tty = require('node:tty');
const readline = require('node:readline');
const {spawn} = require('node:child_process');

// This helper owns the blocking console read. Killing it cancels that read.
function prompt() {
  const input = new tty.ReadStream(fs.openSync(String.raw`\\.\CONIN$`, 'r+'));
  const output = new tty.WriteStream(fs.openSync(String.raw`\\.\CONOUT$`, 'r+'));
  const lines = readline.createInterface({input, output, terminal:false});
  lines.question('Core Spine approval request: ' + process.argv[2] +
    '\nType APPROVE to authorize this single call: ', answer => process.exit(answer === 'APPROVE' ? 0 : 1));
  lines.on('close', () => process.exit(1));
}

async function requestLocalConsent(scope, timeoutMs = 60000) {
  if (scope.signal?.aborted || process.platform !== 'win32' || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120000) return false;
  const summary = JSON.stringify({session:scope.sessionId,server:scope.serverId,tool:scope.toolId,arguments:scope.args,requestDigest:scope.digest,policyHash:scope.policyHash,taintHead:scope.taintHead});
  // An IPC disconnect also ends the prompt when the wrapper exits unexpectedly.
  const helper = spawn(process.execPath,[__filename,summary],{stdio:['ignore','ignore','ignore','ipc'],env:{SystemRoot:process.env.SystemRoot}});
  return new Promise(resolve => {
    let cancelled = false;
    const cancel = () => { cancelled = true; helper.kill(); };
    const timer = setTimeout(cancel,timeoutMs);
    scope.signal?.addEventListener('abort',cancel,{once:true});
    helper.once('error', () => { cancelled = true; });
    helper.once('close',code => {
      clearTimeout(timer);
      scope.signal?.removeEventListener('abort',cancel);
      resolve(!cancelled && code === 0);
    });
    if (scope.signal?.aborted) cancel();
  });
}
if (require.main === module && process.connected) {
  process.once('disconnect', () => process.exit(1));
  try { prompt(); } catch { process.exit(1); }
}
module.exports = {requestLocalConsent};
