'use strict';
const path = require('node:path');
const {spawnSync} = require('node:child_process');

// The caller supplies pre-existing state and fixture directories. Native code
// independently checks their handles, state ACL, and fixture containment.
function nativeStateStore({stateDir, fixtureDir}) {
  if (process.platform !== 'win32' || typeof stateDir !== 'string' || typeof fixtureDir !== 'string' || !path.win32.isAbsolute(stateDir) || !path.win32.isAbsolute(fixtureDir)) throw new TypeError('absolute Windows state and fixture directories required');
  const root = process.env.SystemRoot;
  if (!root || !path.win32.isAbsolute(root)) throw new Error('SystemRoot unavailable');
  const exe = path.join(root,'System32','WindowsPowerShell','v1.0','powershell.exe');
  const script = path.join(__dirname,'native-state-store.ps1');
  return Object.freeze({
    getOrCreate(candidate) {
      if (!Buffer.isBuffer(candidate) || candidate.length === 0 || candidate.length > 16384) throw new TypeError('invalid protected key candidate');
      const result = spawnSync(exe,['-NoLogo','-NoProfile','-NonInteractive','-File',script], {
        input:JSON.stringify({stateDir,fixtureDir,candidate:candidate.toString('base64')}),
        encoding:'utf8',windowsHide:true,timeout:20000,maxBuffer:131072,env:{SystemRoot:root,WINDIR:root}
      });
      if (result.error || result.status !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(result.stdout)) throw new Error('protected state operation failed');
      const blob = Buffer.from(result.stdout,'base64');
      if (!blob.length || blob.length > 16384 || blob.toString('base64') !== result.stdout) throw new Error('invalid protected state result');
      return blob;
    }
  });
}
module.exports = {nativeStateStore};
