'use strict';
const {parsePolicy} = require('./policy-loader');
const {PolicySession} = require('./policy-session');
const {serve} = require('./stdio-proxy');
const {DownstreamClient} = require('./runtime/downstream-client');
const {requestLocalConsent} = require('./local-operator');

// Internal composition seam for synthetic tests and, later, an independently
// approved fixed native capability. It accepts no paths, launch targets or
// executable arguments. All dependencies are trusted process components.
// The caller supplies an already securely opened sole-writer fixture ledger;
// this function owns and closes that ledger.
async function runSyntheticWrap({ledger,sessionId,policyBytes,input,output,transportFactory,operator=requestLocalConsent,clock=Date.now}) {
  let transport, client, terminated = false;
  const terminate = async () => {
    if (terminated) return;
    terminated = true;
    if (transport && typeof transport.terminate === 'function') await transport.terminate();
  };
  try {
    if (!ledger || typeof ledger.getSession !== 'function' || typeof ledger.recover !== 'function' || typeof ledger.close !== 'function' || typeof transportFactory !== 'function' || typeof operator !== 'function' || !input || !output) throw new TypeError('trusted components required');
    const {policy,policyHash}=parsePolicy(policyBytes);
    const saved=ledger.getSession(sessionId);
    if (!saved || saved.policy_hash !== policyHash || saved.protocol_version !== policy.protocol.revision || saved.capture_mode !== 'FIXTURE') throw new Error('session identity mismatch');
    // Recover and latch before launching any child, even if startup is retried.
    if (ledger.recover(sessionId,clock()).closed) throw new Error('session closed');
    transport=await transportFactory();
    if (!transport || !transport.input || !transport.output || typeof transport.terminate !== 'function') throw new Error('supervised transport unavailable');
    client=new DownstreamClient({input:transport.input,output:transport.output,stderr:transport.stderr,terminate});
    await client.initialize();
    const dispatch=async ({toolId,args}) => ({outcome:'TOOL_REPLY',payload:await client.call(toolId,args)});
    const session=new PolicySession({ledger,policy,policyHash,sessionId,dispatch,operator,terminate:()=>client.close(),clock});
    await serve({input,output,session,policy});
  } finally {
    try { if (client) await client.close(); else await terminate(); } finally { if (ledger && typeof ledger.close === 'function') ledger.close(); }
  }
}
module.exports = {runSyntheticWrap};
