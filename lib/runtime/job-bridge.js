'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
async function launchFixture(workspaceRoot) {
  const asset = path.join(__dirname, '../..');
  const config = JSON.parse(fs.readFileSync(path.join(asset,'launch.config.json'),'utf8'));
  if (Object.keys(config).length !== 4 || config.server !== 'local-fixture' || config.runtime !== 'process.execPath' || config.shell !== false || JSON.stringify(config.args) !== '["src/fixture/local-fixture-server.js","workspaceRoot"]') throw Error('invalid launch binding');
  if (process.platform !== 'win32' || path.basename(process.execPath).toLowerCase() !== 'node.exe' || !path.isAbsolute(workspaceRoot)) throw Error('invalid launch target');
  const systemRoot = process.env.SystemRoot;
  const child = spawn(path.join(systemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe'),['-NoLogo','-NoProfile','-NonInteractive','-File',path.join(__dirname,'job-host.ps1'),process.execPath,workspaceRoot],{shell:false,windowsHide:true,stdio:'pipe',env:{SystemRoot:systemRoot,WINDIR:systemRoot,TEMP:process.env.TEMP,TMP:process.env.TMP}});
  const exited = new Promise(resolve => child.once('close',resolve));
  await once(child,'spawn');
  return {input:child.stdin,output:child.stdout,stderr:child.stderr,async terminate(){ if(child.exitCode===null && child.signalCode===null) child.kill(); await exited; }};
}
module.exports={launchFixture};
