'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');
const {DatabaseSync} = require('node:sqlite');
const {Ledger} = require('./ledger');
const {parsePolicy} = require('./policy-loader');
const {launchFixture} = require('./runtime/job-bridge');
const {runSyntheticWrap} = require('./wrap');

async function wrap(state,fixture,sessionId) {
  if (process.platform !== 'win32' || !/^[a-zA-Z0-9_-]{1,100}$/.test(sessionId)) throw Error('invalid session');
  const project = path.resolve(__dirname,'..');
  for (const dir of [state,fixture]) {
    if (!/^[a-z]:\\/i.test(dir) || path.resolve(dir) !== dir) throw Error('absolute canonical directory required');
  }
  const host = path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe');
  execFileSync(host,['-NoProfile','-NonInteractive','-File',path.join(__dirname,'runtime/verify-layout.ps1'),'-StateDir',state,'-FixtureDir',fixture,'-ProjectDir',project,'-NodePath',process.execPath],{windowsHide:true,timeout:15000,stdio:'pipe'});
  for (const dir of [state,fixture]) {
    for (const entry of fs.readdirSync(dir)) {
      const st = fs.lstatSync(path.join(dir,entry));
      if (!st.isFile() || st.nlink !== 1) throw Error('unsafe linked entry');
    }
  }
  const lock = new DatabaseSync(path.join(state,'wrapper.lock.db'));
  let ledger;
  try {
    lock.exec('PRAGMA busy_timeout=0; BEGIN EXCLUSIVE;');
    const db = path.join(state,'ledger.db');
    const policyBytes = fs.readFileSync(path.join(project,'policy.yaml'));
    const {policy,policyHash} = parsePolicy(policyBytes);
    ledger = new Ledger(db,{initialize:!fs.existsSync(db),schemaPath:path.join(project,'ledger.sql')});
    if (!ledger.getSession(sessionId)) ledger.session({session_id:sessionId,opened_at_ms:Date.now(),protocol_version:policy.protocol.revision,policy_hash:policyHash,capture_mode:'FIXTURE'});
    const owned = ledger;
    ledger = undefined;
    await runSyntheticWrap({ledger:owned,sessionId,policyBytes,input:process.stdin,output:process.stdout,transportFactory:()=>launchFixture(fixture)});
  } finally {try {if (ledger) ledger.close();} finally {lock.close();}}
}
module.exports = {wrap};
