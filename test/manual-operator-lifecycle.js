'use strict';
// Real Windows console check; never inject console input.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const helper=require.resolve('../lib/local-operator');
const pause=ms=>new Promise(r=>setTimeout(r,ms));
async function gone(pid) {
  for(let i=0;i<100;i++) {
    try { process.kill(pid,0); } catch(e) { if(e.code==='ESRCH') return; throw e; }
    await pause(50);
  }
  throw Error('console helper remains alive: '+pid);
}
async function main() {
  if(process.platform!=='win32' || !process.stdin.isTTY || !process.stdout.isTTY) throw Error('interactive Windows console required');
  // Instrument only the spawned test parent: capture the actual helper PID.
  const script=`const cp=require('node:child_process');const original=cp.spawn;cp.spawn=(...args)=>{const child=original(...args);process.send({helperPid:child.pid});return child;};const {requestLocalConsent}=require(${JSON.stringify(helper)});const controller=new AbortController();process.on('message',m=>{if(m==='abort')controller.abort();});requestLocalConsent({sessionId:'lifecycle',serverId:'local-fixture',toolId:'write_receipt',args:{path:'receipt.txt',text:'synthetic'},digest:'synthetic',policyHash:'synthetic',taintHead:null,signal:controller.signal},Number(process.argv[1])).then(v=>{process.send({result:v});process.disconnect();}).catch(e=>{process.send({error:e.message});process.disconnect();process.exitCode=1;});`;
  for(const mode of ['timeout','abort','parent-kill']) {
    const child=spawn(process.execPath,['-e',script,mode==='timeout'?'3000':'60000'],{stdio:['ignore','ignore','inherit','ipc'],windowsHide:false});
    const closed=once(child,'close');
    try {
      const [ready]=await once(child,'message'); const pid=ready.helperPid; assert.ok(Number.isInteger(pid) && pid>0); process.kill(pid,0);
      // Allow the actual helper to display its prompt and wait for console input.
      await pause(1000);
      if(mode==='abort') child.send('abort');
      if(mode==='parent-kill') assert.equal(child.kill(),true);
      if(mode!=='parent-kill') {const [reply]=await once(child,'message'); assert.deepEqual(reply,{result:false});}
      await closed; await gone(pid);
      process.stdout.write(`${mode}: helper PID ${pid} exited\n`);
    } finally {if(child.exitCode===null && child.signalCode===null) child.kill();}
  }
}
main().catch(e=>{process.stderr.write('Lifecycle validation failed: '+e.message+'\n');process.exitCode=1;});
