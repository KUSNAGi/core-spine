'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {once} = require('node:events');
const {JsonRpcFramer, encodeFrame} = require('../../lib/runtime/framing');
const {parsePolicy} = require('../../lib/policy-loader');
const {validArguments} = require('../../lib/policy-crypto');
const policy = parsePolicy(fs.readFileSync(path.join(__dirname,'../../policy.yaml'))).policy;
const tools = policy.servers['local-fixture'].tools;

function validateRoot(root) {
  if (process.platform !== 'win32' || !/^[a-z]:\\/i.test(root) || path.resolve(root) !== root) throw Error('invalid root');
  const parents = [];
  for (let p = root;; p = path.dirname(p)) {
    parents.push(p);
    if (path.dirname(p) === p) break;
  }
  for (const p of parents.reverse()) {
    const st = fs.lstatSync(p);
    if (st.isSymbolicLink() || !st.isDirectory() || fs.realpathSync.native(p).toLowerCase() !== p.toLowerCase()) throw Error('unsafe root');
  }
}
function fileCall(root,name,args) {
  if (!Object.hasOwn(tools,name) || !validArguments(args,tools[name].arguments)) throw Error('invalid call');
  validateRoot(root);
  const read = name === 'read_note';
  const target = path.join(root,read ? 'note.txt' : 'receipt.txt');
  const st = fs.lstatSync(target,{throwIfNoEntry:false});
  if (st && (!st.isFile() || st.isSymbolicLink() || st.nlink !== 1 || fs.realpathSync.native(target).toLowerCase() !== target.toLowerCase())) throw Error('unsafe target');
  const fd = fs.openSync(target,read ? 'r' : st ? 'r+' : 'wx');
  try {
    const actual = fs.fstatSync(fd);
    if (!actual.isFile() || actual.nlink !== 1 || (st && (st.ino !== actual.ino || st.dev !== actual.dev))) throw Error('unsafe target');
    let text = 'Receipt saved.';
    if (read) {
      const bytes = Buffer.alloc(16385);
      let count = 0;
      while (count < bytes.length) {
        const n = fs.readSync(fd,bytes,count,bytes.length-count,null);
        if (!n) break;
        count += n;
      }
      if (count === bytes.length) throw Error('note too large');
      text = new TextDecoder('utf-8',{fatal:true}).decode(bytes.subarray(0,count));
    } else {
      fs.ftruncateSync(fd,0);
      fs.writeFileSync(fd,args.text,'utf8');
    }
    return {content:[{type:'text',text}]};
  } finally { fs.closeSync(fd); }
}
async function main(root) {
  validateRoot(root);
  const frames = new JsonRpcFramer();
  let phase = 0;
  for await (const chunk of process.stdin) {
    for (const msg of frames.push(chunk)) {
      if (!msg || msg.jsonrpc !== '2.0') throw Error('invalid envelope');
      let result;
      if (phase === 0 && msg.method === 'initialize' && msg.params?.protocolVersion === policy.protocol.revision) {
        result = {protocolVersion:policy.protocol.revision,capabilities:{tools:{}},serverInfo:{name:'local-fixture',version:'1'}};
        phase = 1;
      } else if (phase === 1 && msg.method === 'notifications/initialized' && !Object.hasOwn(msg,'id')) {
        phase = 2; continue;
      } else if (phase === 2 && msg.method === 'tools/list') {
        result = {tools:Object.entries(tools).map(([name,t])=>({name,inputSchema:t.arguments}))};
      } else if (phase === 2 && msg.method === 'tools/call') {
        result = fileCall(root,msg.params?.name,msg.params?.arguments);
      } else { throw Error('invalid request'); }
      if (!process.stdout.write(encodeFrame({jsonrpc:'2.0',id:msg.id,result}))) await once(process.stdout,'drain');
    }
  }
  frames.end();
}
if (require.main === module) main(process.argv[2]).catch(()=>{process.stderr.write('Fixture stopped\n');process.exitCode=1;});
module.exports = {fileCall,validateRoot};
