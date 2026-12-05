'use strict';
const {TextDecoder} = require('node:util');
const {once} = require('node:events');
const {encodeFrame} = require('./runtime/framing');
const {rejectDuplicateKeys} = require('./policy-loader');

function parseFrame(bytes) {
  const text = new TextDecoder('utf-8',{fatal:true}).decode(bytes);
  const value = JSON.parse(text); rejectDuplicateKeys(text);
  // JSON grammar has already been checked. Locate the exact params value in
  // the original frame; escaped strings and nested arrays/objects are skipped.
  let i=0; const ws=()=>{while (/[\x20\t\r\n]/.test(text[i] || '\0')) i++;};
  function string() { const start=i++; while(i<text.length) { if(text[i]==='\\') {i+=2;continue;} if(text[i++]==='"') return JSON.parse(text.slice(start,i)); } throw Error('invalid string'); }
  function skip() { ws(); if(text[i]==='"') {string();return;} if(text[i]==='{' || text[i]==='[') { const open=text[i++], close=open==='{'?'}':']'; ws(); if(text[i]===close){i++;return;} while(true) { if(open==='{'){ws();string();ws();i++;} skip();ws();if(text[i++]===close)return; } } else {while(i<text.length && !/[\x20\t\r\n,\]}]/.test(text[i])) i++;} }
  ws(); if(text[i++]!=='{') throw Error('object required'); ws(); let rawParams;
  if(text[i]!=='}') while(true) { ws(); const k=string(); ws(); i++; ws(); const start=i; skip(); if(k==='params') rawParams=Buffer.from(text.slice(start,i),'utf8'); ws(); if(text[i++]==='}')break; }
  return {value,rawParams};
}
async function send(output,frame) { if (!output.write(encodeFrame(frame))) await once(output,'drain'); }
async function serve({input,output,session,policy}) {
  let buffer=Buffer.alloc(0), initialized=false, ready=false;
  async function handle(bytes) {
    const {value:v,rawParams} = parseFrame(bytes);
    if (!v || Array.isArray(v) || v.jsonrpc !== '2.0' || typeof v.method !== 'string' || Object.keys(v).some(k=>!['jsonrpc','id','method','params'].includes(k))) throw Error('malformed envelope');
    const notification = !Object.hasOwn(v,'id');
    if (!notification && !(typeof v.id === 'string' || (typeof v.id === 'number' && Number.isSafeInteger(v.id)))) throw Error('invalid id');
    if (notification) { if(v.method !== 'notifications/initialized' || !initialized || ready) throw Error('unsupported notification'); ready=true; return; }
    if (v.method === 'initialize') {
      if(initialized || !v.params || v.params.protocolVersion !== policy.protocol.revision) throw Error('unsupported initialize');
      initialized=true; await send(output,{jsonrpc:'2.0',id:v.id,result:{protocolVersion:policy.protocol.revision,capabilities:{tools:{}},serverInfo:{name:'core-spine',version:'0.1'}}}); return;
    }
    if(!ready) throw Error('not initialized');
    if(v.method==='tools/list') {
      if(v.params !== undefined && (typeof v.params !== 'object' || v.params === null || Array.isArray(v.params) || Object.keys(v.params).length)) throw Error('invalid list params');
      const tools=Object.entries(policy.servers['local-fixture'].tools).map(([name,t])=>({name,inputSchema:t.arguments}));
      await send(output,{jsonrpc:'2.0',id:v.id,result:{tools}}); return;
    }
    if(v.method==='tools/call') {
      if(!v.params || typeof v.params!=='object' || Array.isArray(v.params) || typeof v.params.name!=='string' || !v.params.name || Object.keys(v.params).some(k=>!['name','arguments'].includes(k))) throw Error('invalid call envelope');
      const result=await session.call({toolId:v.params.name,args:v.params.arguments,rawParams});
      if(result.denied) await send(output,{jsonrpc:'2.0',id:v.id,error:{code:-32000,message:result.reason,data:{terminal:result.terminal}}});
      else await send(output,{jsonrpc:'2.0',id:v.id,result:result.response});
      if(result.terminal) return false;
      return;
    }
    throw Error('unsupported method');
  }
  try {
    for await (const chunk of input) {
      if(!Buffer.isBuffer(chunk)) throw Error('invalid chunk');
      let start=0;
      for (let i=0;i<chunk.length;i++) {
        if(chunk[i]!==10) continue;
        const part=chunk.subarray(start,i);
        if(buffer.length+part.length>policy.protocol.max_frame_bytes) throw Error('oversized frame');
        let frame=Buffer.concat([buffer,part]); buffer=Buffer.alloc(0); start=i+1;
        if(frame.length && frame[frame.length-1]===13) frame=frame.subarray(0,-1);
        if(await handle(frame)===false) return;
      }
      const tail=chunk.subarray(start);
      if(buffer.length+tail.length>policy.protocol.max_frame_bytes) throw Error('oversized frame');
      buffer=Buffer.concat([buffer,tail]);
    }
    if(buffer.length) throw Error('truncated frame');
  } finally { await session.stop(); }
}
module.exports = {serve,parseFrame};
