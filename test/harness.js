/* Tiny test harness that runs the same test files in Node and in the browser. */
;(function (g) {
  'use strict';
  const cases = [];
  const show = v => (typeof v === 'string' ? JSON.stringify(v) : JSON.stringify(v, null, 0));
  const fail = (msg) => { throw new Error(msg); };
  const assert = {
    ok: (v, msg) => { if (!v) fail(msg || `expected a truthy value, got ${show(v)}`); },
    equal: (a, b, msg) => { if (a !== b) fail(`${msg ? msg + ': ' : ''}expected ${show(b)}, got ${show(a)}`); },
    deepEqual: (a, b, msg) => { if (JSON.stringify(a) !== JSON.stringify(b)) fail(`${msg ? msg + ': ' : ''}expected ${show(b)}, got ${show(a)}`); },
    throws: (fn, re, msg) => {
      try { fn(); } catch (e) { if (re && !re.test(e.message)) fail(`${msg ? msg + ': ' : ''}error "${e.message}" doesn't match ${re}`); return; }
      fail(msg || 'expected an error');
    }
  };
  g.test = (name, fn) => cases.push({ name, fn });
  g.assert = assert;
  g.runTests = () => cases.map(c => {
    try { c.fn(); return { name: c.name, ok: true }; } catch (e) { return { name: c.name, ok: false, error: e.message }; }
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
