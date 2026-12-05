'use strict';
// Test-only instrumentation: report the real operator child PID to the driver.
const cp=require('node:child_process');
const spawn=cp.spawn;
cp.spawn=(...args)=>{const child=spawn(...args);if(String(args[1]?.[0] || '').endsWith('local-operator.js') && process.send) process.send({helperPid:child.pid});return child;};
