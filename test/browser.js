/* Browser runner for test/index.html. */
;(function () {
  'use strict';
  const results = window.runTests();
  const failed = results.filter(r => !r.ok);
  document.getElementById('sum').textContent = failed.length
    ? `${failed.length} of ${results.length} tests failed`
    : `All ${results.length} tests pass`;
  document.getElementById('out').innerHTML = results.map(r => {
    const li = document.createElement('li');
    li.className = r.ok ? 'pass' : 'fail';
    li.textContent = r.name;
    if (!r.ok) { const p = document.createElement('code'); p.textContent = r.error; li.append(p); }
    return li.outerHTML;
  }).join('');
  document.title = (failed.length ? '✗ ' : '✓ ') + document.title;
})();
