'use strict';
// Test-only PowerShell in-memory host: direct unsigned EXEs are blocked locally.
const { spawn } = require('node:child_process');
const { createInterface } = require('node:readline');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const executable = path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
const child = spawn(executable,['-NoProfile','-File',process.env.CORE_FIXTURE_HARNESS],{stdio:['pipe','pipe','pipe'],windowsHide:true});
const lines = createInterface({input:child.stdout})[Symbol.asyncIterator]();
let stderr=''; child.stderr.on('data', chunk => { stderr += chunk.toString(); });
async function request(id,method,params) {
  child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');
  const next = await lines.next(); if (next.done) throw new Error('fixture EOF '+stderr);
  return JSON.parse(next.value);
}
(async () => {
  assert.equal((await request(1,'initialize',{protocolVersion:'2025-11-25'})).result.protocolVersion,'2025-11-25');
  assert.equal((await request(2,'tools/call',{name:'read_note',arguments:{path:'note.txt'}})).result.content[0].text,'Synthetic note');
  assert.equal((await request(3,'tools/call',{name:'read_note',arguments:{path:'../note.txt'}})).error.code,-32602);
  assert.equal((await request(4,'tools/call',{name:'write_receipt',arguments:{path:'receipt.txt',text:'fixture text'}})).result.content[0].text,'Receipt saved.');
  const receipt=path.join(process.env.CORE_FIXTURE_DIR,'receipt.txt');
  assert.equal(fs.readFileSync(receipt,'utf8'),'fixture text');
  assert.equal((await request(5,'tools/call',{name:'write_receipt',arguments:{path:'receipt.txt',text:'abc',extra:1}})).error.code,-32602);
  fs.unlinkSync(receipt); const target=path.join(process.env.CORE_FIXTURE_DIR,'target.txt'); fs.writeFileSync(target,'unchanged'); fs.linkSync(target,receipt);
  assert.equal((await request(6,'tools/call',{name:'write_receipt',arguments:{path:'receipt.txt',text:'changed'}})).error.code,-32603);
  assert.equal(fs.readFileSync(target,'utf8'),'unchanged');
  const exit = new Promise(resolve => child.on('close',resolve)); child.stdin.end(); assert.equal(await exit,0);
  process.stdout.write('PASS: in-memory fixture stdio, typed read/write, unsafe path and hardlink rejection\n');
})().catch(error => { child.kill(); process.stderr.write(String(error)+'\n'+stderr); process.exitCode=1; });
