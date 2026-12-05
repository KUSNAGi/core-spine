'use strict';
const fs = require('node:fs');
const readline = require('node:readline');

// Separate Windows console device: no approval data is read from MCP stdio.
// A missing/unavailable console or timeout is a denial.
async function requestLocalConsent(scope, timeoutMs = 60000) {
  if (process.platform !== 'win32' || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120000) return false;
  let inputFd, outputFd, input, output, rl, timer;
  try {
    inputFd = fs.openSync('CONIN$','r'); outputFd = fs.openSync('CONOUT$','w');
    input = fs.createReadStream(null,{fd:inputFd,autoClose:true}); inputFd = undefined;
    output = fs.createWriteStream(null,{fd:outputFd,autoClose:true}); outputFd = undefined;
    rl = readline.createInterface({input,output,terminal:true});
    const summary = JSON.stringify({session:scope.sessionId,server:scope.serverId,tool:scope.toolId,arguments:scope.args,requestDigest:scope.digest,policyHash:scope.policyHash,taintHead:scope.taintHead});
    return await new Promise(resolve => {
      let done = false;
      const finish = value => { if (!done) { done = true; resolve(value); } };
      rl.once('close',() => finish(false)); input.once('error',() => finish(false)); output.once('error',() => finish(false));
      timer = setTimeout(() => finish(false),timeoutMs);
      rl.question('Core Spine approval request: ' + summary + '\nType APPROVE to authorize this single call: ',answer => finish(answer === 'APPROVE'));
    });
  } catch { return false; }
  finally { if (timer) clearTimeout(timer); if (rl) rl.close(); if (input) input.destroy(); if (output) output.end(); if (inputFd !== undefined) fs.closeSync(inputFd); if (outputFd !== undefined) fs.closeSync(outputFd); }
}
module.exports = {requestLocalConsent};
