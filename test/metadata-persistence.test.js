'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

function processResult(exe, args, options) {
  const r = spawnSync(exe,args,{encoding:'utf8',windowsHide:true,timeout:30000,...options});
  if (r.error || r.status !== 0) throw new Error('synthetic child failed: ' + (r.stderr || r.error || r.status));
  return r.stdout.trim();
}
test('protected key persists across independent Windows processes', {skip:process.platform !== 'win32'}, () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(),'corespine-key-test-'));
  const state = path.join(base,'state'), fixture = path.join(base,'fixture');
  fs.mkdirSync(state); fs.mkdirSync(fixture);
  const powershell = path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
  try {
    const aclScript = "$s=[System.Security.Principal.WindowsIdentity]::GetCurrent().User; $a=New-Object System.Security.AccessControl.DirectorySecurity; $a.SetOwner($s); $a.SetAccessRuleProtection($true,$false); $r=New-Object System.Security.AccessControl.FileSystemAccessRule($s,'FullControl','ContainerInherit,ObjectInherit','None','Allow'); $a.AddAccessRule($r); (New-Object System.IO.DirectoryInfo($env:CORESPINE_TEST_STATE)).SetAccessControl($a)";
    processResult(powershell,['-NoLogo','-NoProfile','-NonInteractive','-Command',aclScript],{env:{...process.env,CORESPINE_TEST_STATE:state}});
    const code = `const {openPersistentMetadataFingerprinter}=require(${JSON.stringify(path.join(__dirname,'..','lib','metadata-key.js'))}); const f=openPersistentMetadataFingerprinter({stateDir:process.argv[1],fixtureDir:process.argv[2]}); process.stdout.write(f.digest({method:'tools/call',serverId:'local-fixture',toolId:'read_note',args:{path:'note.txt'}})); f.close();`;
    const first = processResult(process.execPath,['-e',code,state,fixture]);
    const second = processResult(process.execPath,['-e',code,state,fixture]);
    assert.match(first,/^[0-9a-f]{64}$/); assert.equal(first,second);
    const blocked = spawnSync(process.execPath,['-e',code,state,state],{encoding:'utf8',windowsHide:true,timeout:30000});
    assert.notEqual(blocked.status,0);
  } finally { fs.rmSync(base,{recursive:true,force:true}); }
});



