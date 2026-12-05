'use strict';
const assert=require('node:assert/strict');
const path=require('node:path');
const {spawn,execFileSync}=require('node:child_process');
const {DatabaseSync}=require('node:sqlite');
const {once}=require('node:events');
const readline=require('node:readline');
async function main([project,state,fixture,mode]) {
  if(process.platform!=='win32' || !process.stdin.isTTY || !process.stdout.isTTY || !project || !state || !fixture) throw Error('interactive Windows console and project, state, fixture paths required');
  const child=spawn(process.execPath,['--require',path.join(__dirname,'manual-disconnect-preload.js'),path.join(project,'core-spine.js'),'wrap',state,fixture,'disconnect-test'],{stdio:['pipe','pipe','inherit','ipc'],windowsHide:false});
  const closed=once(child,'close');
  try {
    const lines=readline.createInterface({input:child.stdout})[Symbol.asyncIterator]();
    const send=x=>child.stdin.write(JSON.stringify(x)+'\n');
    send({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:'2025-11-25'}});
    assert.equal(JSON.parse((await lines.next()).value).id,1);
    send({jsonrpc:'2.0',method:'notifications/initialized'});
    send({jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'write_receipt',arguments:{path:'receipt.txt',text:'synthetic'}}});
    const [message]=await once(child,'message'); const pid=message.helperPid; assert.ok(pid>0);
    await new Promise(r=>setTimeout(r,1000));
    const powershell=path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
    const observed=JSON.parse(execFileSync(powershell,['-NoProfile','-NonInteractive','-Command',`$p=@(Get-CimInstance Win32_Process); $ids=@(${child.pid}); do {$old=$ids.Count; $ids+=@($p|Where-Object {$_.ParentProcessId -in $ids -and $_.ProcessId -notin $ids}|ForEach-Object {$_.ProcessId})} while($ids.Count -gt $old); ConvertTo-Json -Compress -InputObject @($ids)`],{encoding:'utf8'}));
    assert.ok(observed.includes(pid));
    child.stdin.destroy(); if(mode!=='stdin-only') child.stdout.destroy();
    const outcome=await Promise.race([closed.then(()=>true),new Promise(r=>setTimeout(()=>r(false),5000))]);
    if(!outcome) throw Error('wrapper did not close within five seconds of disconnect');
    let dead=false;try {process.kill(pid,0);} catch(e) {if(e.code==='ESRCH') dead=true; else throw e;}
    assert.ok(dead,'operator helper remains alive');
    for(const observedPid of observed) {try {process.kill(observedPid,0); throw Error('observed process remains alive: '+observedPid);} catch(e) {if(e.code!=='ESRCH') throw e;}}
    const db=new DatabaseSync(path.join(state,'ledger.db'),{readOnly:true});
    try {const rows=db.prepare("SELECT kind,authorization,outcome FROM events WHERE session_id='disconnect-test' ORDER BY seq").all();assert.deepEqual(rows.map(r=>r.kind),['INTENT','RESULT','SEAL']);assert.equal(rows[0].authorization,'DENIED');assert.equal(rows[1].outcome,'DENIED');assert.equal(db.prepare("SELECT count(*) AS n FROM local_grants WHERE session_id='disconnect-test'").get().n,0);} finally {db.close();}
    process.stdout.write('Wrapper and observed descendants exited; denial and seal recorded.\n');
  } finally {if(child.exitCode===null && child.signalCode===null){child.kill();await closed;}}
}
main(process.argv.slice(2)).catch(e=>{process.stderr.write('Disconnect validation failed: '+e.message+'\n');process.exitCode=1;});
