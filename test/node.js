/* Node runner: `npm test` or `node test/node.js`. Exits 1 if any test fails. */
'use strict';
globalThis.Escalator = {
  engine: require('../js/engine.js'),
  iac: require('../js/iac.js'),
  samples: require('../js/samples.js')
};
require('./harness.js');
require('./engine.test.js');
require('./iac.test.js');

const results = globalThis.runTests();
for (const r of results) console.log(`${r.ok ? 'ok  ' : 'FAIL'} ${r.name}${r.ok ? '' : `\n     ${r.error}`}`);
const failed = results.filter(r => !r.ok).length;
console.log(`\n${results.length - failed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
