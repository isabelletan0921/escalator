/* Escalator UI: wires the engine and input readers to the page. */
;(function () {
  'use strict';
  const { engine: E, iac: I, samples: SAMPLES } = window.Escalator;
  const $ = s => document.querySelector(s);
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const clone = x => JSON.parse(JSON.stringify(x));
  const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

  const ta = $('#policy'), fig = $('#fig'), svg = $('#map'), caps = $('#caps'), pick = $('#pick'), tip = $('#tip');
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;

  /*
   * src       editor text the analysis started from (Reset returns here)
   * parsed    { format, policies, skipped } from the input readers
   * pi        index of the policy being analysed
   * orig/doc  that policy as read, and as rewritten so far
   * finds     open routes in doc; broken: routes closed by the rewrite
   * chosen    ids of the routes the user closed; doc is always fix(orig, chosen), so any of them can be reopened
   * hist      undo stack of { chosen, sel }
   */
  const S = { sample: 0, src: '', parsed: null, pi: 0, orig: null, doc: null, err: '', finds: [], broken: [], notes: [], chosen: [], hist: [], sel: null };

  const isPlainJson = () => S.parsed && S.parsed.format === 'json';
  const out = doc => I.render(S.parsed.format, doc);

  /* ---------- state changes ---------- */
  const analyse = () => {
    S.finds = S.doc ? E.analyze(S.doc) : [];
    S.broken = S.broken.filter(b => !S.finds.some(f => f.id === b.id));
    const all = S.finds.concat(S.broken);
    if (!all.some(f => f.id === S.sel)) S.sel = all.length ? all[0].id : null;
    render();
  };

  const choose = i => {
    S.pi = i;
    S.orig = clone(S.parsed.policies[i].doc);
    S.doc = clone(S.orig);
    S.notes = []; S.hist = []; S.broken = []; S.chosen = []; S.sel = null;
    analyse();
  };

  const read = text => {
    S.src = text;
    try {
      S.parsed = I.parseInput(text);
      S.err = '';
      choose(S.pi < S.parsed.policies.length ? S.pi : 0);
    } catch (e) {
      S.parsed = null; S.err = e.message; S.doc = null; S.orig = null;
      S.notes = []; S.hist = []; S.broken = []; S.chosen = [];
      analyse();
    }
  };

  const load = i => { S.sample = i; S.pi = 0; ta.value = SAMPLES[i].source; read(ta.value); };

  /* Rewrite the original policy for every chosen route, and list the routes that rewrite closes. */
  const rule = id => E.RULES.find(r => r.id === id);
  const rewrite = chosen => (chosen.length ? E.fix(S.orig, chosen.map(c => E.targetOf(rule(c))), S.src) : { doc: clone(S.orig), notes: [] });
  const rebuild = () => {
    const res = rewrite(S.chosen);
    S.doc = res.doc;
    S.notes = res.notes;
    const after = E.analyze(S.doc);
    S.broken = E.analyze(S.orig).filter(f => !after.some(g => g.id === f.id));
    if (isPlainJson()) ta.value = out(S.doc);
    analyse();
  };
  const remember = () => S.hist.push({ chosen: S.chosen.slice(), sel: S.sel });

  const close = list => {
    if (!S.doc) return;
    const ids = list.filter(E.targetOf).map(f => f.id).filter(id => !S.chosen.includes(id));
    if (!ids.length) return;
    remember();
    S.chosen = S.chosen.concat(ids);
    rebuild();
  };

  /* Reopen a closed route. If another closed route's fix also closed it, that one has to reopen too. */
  const reopen = id => {
    const f = S.broken.find(g => g.id === id);
    if (!f) return;
    remember();
    const needs = new Set(f.req.map(a => a.toLowerCase()));
    S.chosen = S.chosen.filter(c => c !== id);
    if (!E.analyze(rewrite(S.chosen).doc).some(g => g.id === id)) S.chosen = S.chosen.filter(c => !needs.has(E.targetOf(rule(c)).a.toLowerCase()));
    S.sel = id;
    rebuild();
  };

  const undo = () => {
    const h = S.hist.pop();
    if (!h) return;
    S.chosen = h.chosen;
    S.sel = h.sel;
    rebuild();
  };

  /* ---------- text ---------- */
  const noteHtml = n => {
    const a = `<code>${esc(n.action)}</code>`, short = n.arn ? `<code>${esc(n.arn.split(':').pop())}</code>` : '';
    if (n.type === 'removed') return `Removed ${a}.`;
    if (n.type === 'denied') return `Added an explicit Deny for ${a}, which a wildcard was granting.`;
    if (n.type === 'denied-except') return `Denied ${a} everywhere except ${short}; the wildcard grant still covers everything else.`;
    if (n.kind === 'pass') return `Scoped ${a} to ${short}, and only when passed to <code>${esc(n.svc)}.amazonaws.com</code>.`;
    if (n.kind === 'self') return `Limited ${a} to the caller’s own user, <code>\${aws:username}</code>.`;
    return `Limited ${a} to ${short}.`;
  };
  /* One button per route: Close route while it is open, Open route once it is closed. */
  const toggle = (f, isClosed) => (isClosed
    ? `<button class="btn" type="button" data-open="${f.id}">Open route</button>`
    : `<button class="btn" type="button" data-close="${f.id}">Close route</button>`);
  const act = b => (b.dataset.open ? reopen(b.dataset.open) : close(S.finds.filter(f => f.id === b.dataset.close)));
  const status = (f, isClosed) => (isClosed ? 'Closed by the rewrite' : f.status === 'conf' ? 'Confirmed' : f.weak ? 'Depends on trust policies' : 'Depends on conditions');
  const chain = req => req.map(a => (a === '*:*' ? '*' : a)).join(' → ');
  const split = a => (a === '*:*' ? ['any service', 'Action *'] : a.split(':'));

  /* ---------- route map ---------- */
  const draw = () => {
    const W = fig.clientWidth;
    if (!W) return;
    const rows = S.finds.map(f => ({ f, brk: -1 })).concat(S.broken.map(f => ({ f, brk: Math.max(f.brk, 0) })));
    const vert = W < 560;
    caps.hidden = vert;
    const live = S.finds.length > 0;
    const tok = k => (reduce ? '' : `<circle r="5.5" class="tok"><animateMotion dur="${(2 + k * 0.6).toFixed(1)}s" repeatCount="indefinite"><mpath href="#selp"/></animateMotion></circle>`);
    let H, h = '';

    if (vert) {
      const r = rows.find(x => x.f.id === S.sel) || rows[0], x = 14;
      if (!r) {
        H = 200;
        h = `<line class="none" x1="${x}" y1="24" x2="${x}" y2="${H - 24}"/><circle class="start" cx="${x}" cy="24" r="9"/><rect class="term off" x="${x - 11}" y="${H - 35}" width="22" height="22" rx="4"/>` +
          `<text class="nl" x="${x + 24}" y="29">Holder of this policy</text><text class="nl" x="${x + 24}" y="${H - 19}">Administrator access</text><text class="msg" x="${x + 24}" y="${H / 2 + 5}">No route connects them</text>`;
      } else {
        const k = r.f.req.length, y0 = 24, on = r.brk < 0;
        H = 86 * (k + 1) + 48;
        const y1 = H - 24;
        h = `<g class="rt ${on ? 'on' : 'closed'}" data-id="${r.f.id}"><path class="hit" d="M${x} ${y0}L${x} ${y1}"/><path class="ln" ${on ? 'id="selp"' : ''} d="M${x} ${y0}L${x} ${y1}"/>`;
        r.f.req.forEach((a, j) => {
          const y = y0 + (j + 1) * (y1 - y0) / (k + 1), [sv, ac] = split(a);
          h += r.brk === j ? `<line class="stop" x1="${x - 11}" y1="${y}" x2="${x + 11}" y2="${y}"/>` : `<circle class="stn" cx="${x}" cy="${y}" r="7"/>`;
          h += `<text class="sv" x="${x + 24}" y="${y - 5}">${esc(sv)}</text><text class="ac" x="${x + 24}" y="${y + 14}">${esc(ac)}</text>`;
        });
        h += `</g><circle class="start" cx="${x}" cy="${y0}" r="9"/><rect class="term${live ? '' : ' off'}" x="${x - 11}" y="${y1 - 11}" width="22" height="22" rx="4"/>` +
          `<text class="nl" x="${x + 24}" y="${y0 + 5}">Holder of this policy</text><text class="nl" x="${x + 24}" y="${y1 + 5}">Administrator access</text>` + (on ? tok(k) : '');
      }
    } else if (!rows.length) {
      H = 180;
      const y = H / 2;
      h = `<line class="none" x1="20" y1="${y}" x2="${W - 20}" y2="${y}"/><circle class="start" cx="12" cy="${y}" r="10"/><rect class="term off" x="${W - 23}" y="${y - 11}" width="22" height="22" rx="4"/>` +
        `<text class="msg" x="${W / 2}" y="${y - 20}" text-anchor="middle">No route connects them</text>`;
    } else {
      const n = rows.length, k = Math.max(...rows.map(r => r.f.req.length));
      const x0 = 12, xT = W - 12, F = Math.min(96, W * 0.09), xa = x0 + 14, xb = xT - 14, s0 = xa + F + 24, span = xb - F - 24 - s0;
      const widest = Math.max(...rows.flatMap(r => r.f.req.map(a => split(a)[1].length))) * 8.6;
      const alt = k > 1 && span / k < widest + 20, gap = alt ? 98 : 70;
      H = Math.max(220, (n - 1) * gap + (alt ? 168 : 124));
      const yc = H / 2, top = yc - (n - 1) * gap / 2;
      const order = rows.map((r, i) => i).sort((a, b) => (rows[a].f.id === S.sel) - (rows[b].f.id === S.sel));
      for (const i of order) {
        const { f, brk } = rows[i], y = top + i * gap, on = f.id === S.sel && brk < 0;
        const d = `M${x0} ${yc}L${xa} ${yc}L${xa + F} ${y}L${xb - F} ${y}L${xb} ${yc}L${xT} ${yc}`;
        h += `<g class="rt ${brk >= 0 ? 'closed' : on ? 'on' : 'off'}" data-id="${f.id}"><path class="hit" d="${d}"/><path class="ln" ${on ? 'id="selp"' : ''} d="${d}"/>`;
        const off = (k - f.req.length) / 2;
        f.req.forEach((a, j) => {
          const x = s0 + span * (j + off + 0.5) / k, below = alt && j % 2 === 1, [sv, ac] = split(a);
          h += brk === j ? `<line class="stop" x1="${x}" y1="${y - 11}" x2="${x}" y2="${y + 11}"/>` : `<circle class="stn" cx="${x}" cy="${y}" r="7"/>`;
          h += below
            ? `<text class="sv" x="${x}" y="${y + 28}" text-anchor="middle">${esc(sv)}</text><text class="ac" x="${x}" y="${y + 46}" text-anchor="middle">${esc(ac)}</text>`
            : `<text class="sv" x="${x}" y="${y - 34}" text-anchor="middle">${esc(sv)}</text><text class="ac" x="${x}" y="${y - 16}" text-anchor="middle">${esc(ac)}</text>`;
        });
        h += '</g>';
      }
      h += `<circle class="start" cx="${x0}" cy="${yc}" r="10"/><rect class="term${live ? '' : ' off'}" x="${xT - 11}" y="${yc - 11}" width="22" height="22" rx="4"/>`;
      if (rows.some(r => r.f.id === S.sel && r.brk < 0)) h += tok(k);
    }
    if (Math.abs(fig.clientHeight - H) > 1) fig.style.height = H + 'px';
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.innerHTML = h;
  };
  const resizeWatch = new ResizeObserver(draw);
  resizeWatch.observe(fig);

  /* ---------- route card: shown over the map while the pointer is on a route ---------- */
  let tipId = null, tipTimer = 0;
  const hideTip = () => { clearTimeout(tipTimer); tip.hidden = true; tipId = null; };
  const laterHideTip = () => { clearTimeout(tipTimer); tipTimer = setTimeout(hideTip, 220); };
  const fillTip = id => {
    const open = S.finds.find(f => f.id === id), f = open || S.broken.find(g => g.id === id);
    if (!f) return false;
    const kind = E.kindOf(f);
    const action = !open ? toggle(f, true) : kind === 'manual'
      ? '<p class="tf">Needs a hand-written replacement.</p>'
      : toggle(f, false);
    tip.innerHTML = `<h3>${esc(f.name)}</h3><p class="ts ${open ? f.status : ''}">${status(f, !open)}</p>` +
      `<ol>${f.steps.map(s => `<li>${esc(s)}.</li>`).join('')}</ol>` +
      (open && kind !== 'manual' ? `<p class="tf"><b>Fix:</b> ${esc(E.FIXTXT[kind])}</p>` : '') + action;
    tipId = id;
    return true;
  };
  const placeTip = (cx, cy) => {
    const r = fig.getBoundingClientRect(), x = cx - r.left, y = cy - r.top;
    const w = tip.offsetWidth, h = tip.offsetHeight;
    const left = Math.max(0, Math.min(x - w / 2, fig.clientWidth - w));
    const top = cy - h - 14 > 8 ? y - h - 14 : y + 22;
    tip.style.left = left + 'px';
    tip.style.top = top + 'px';
  };
  svg.addEventListener('pointermove', e => {
    if (e.pointerType !== 'mouse') return;
    const g = e.target.closest('.rt[data-id]');
    if (!g) return laterHideTip();
    clearTimeout(tipTimer);
    if (g.dataset.id !== tipId && !fillTip(g.dataset.id)) return;
    tip.hidden = false;
    placeTip(e.clientX, e.clientY);
  });
  svg.addEventListener('pointerleave', laterHideTip);
  tip.addEventListener('pointerenter', () => clearTimeout(tipTimer));
  tip.addEventListener('pointerleave', laterHideTip);
  tip.addEventListener('click', e => {
    const c = e.target.closest('[data-close],[data-open]');
    if (c) act(c);
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') hideTip(); });

  /* ---------- risk donut: share of routes by status, overall level in the middle ---------- */
  const donut = (risk, parts) => {
    const R0 = 40, C = 2 * Math.PI * R0, total = parts.reduce((s, p) => s + p.n, 0);
    const gap = parts.filter(p => p.n).length > 1 ? 3 : 0;
    let off = 0, arcs = '';
    for (const p of parts) {
      if (!p.n) continue;
      const len = C * p.n / total;
      arcs += `<circle class="seg ${p.k}" cx="50" cy="50" r="${R0}" stroke-dasharray="${(len - gap).toFixed(2)} ${C.toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}"><title>${p.label}: ${plural(p.n, 'route')}</title></circle>`;
      off += len;
    }
    const said = parts.map(p => `${p.n} ${p.label.toLowerCase()}`).join(', ');
    return `<div class="risk"><svg viewBox="0 0 100 100" role="img" aria-label="${risk} risk. Routes: ${said}.">` +
      (total ? '' : `<circle class="track" cx="50" cy="50" r="${R0}"/>`) + `<g transform="rotate(-90 50 50)">${arcs}</g>` +
      `<text class="lv" x="50" y="51" text-anchor="middle">${risk}</text><text class="lvs" x="50" y="66" text-anchor="middle">risk</text></svg>` +
      `<ul class="key" aria-hidden="true">${parts.map(p => `<li><i class="${p.k}"></i>${p.label}<em>${p.n}</em></li>`).join('')}</ul></div>`;
  };

  /* ---------- page ---------- */
  const render = () => {
    const n = S.finds.length, admin = n && S.finds[0].id === 'admin';
    const conf = S.finds.filter(f => f.status === 'conf').length, cond = n - conf, closed = S.broken.length;
    const many = S.parsed && S.parsed.policies.length > 1;
    const which = many ? ` (${S.parsed.policies[S.pi].name})` : '';

    $('#title').textContent = S.err ? 'This isn’t something Escalator can read yet.'
      : admin ? 'This policy is already an administrator.'
      : n ? `This policy has ${plural(n, 'route')} to administrator access.`
      : closed ? 'Every route to administrator access is closed.'
      : 'No route to administrator access found.';
    $('#sub').textContent = S.err ? 'Fix the input below and the map will redraw.'
      : admin ? 'Action * on Resource * needs a hand-written replacement listing the services this identity really uses.'
      : n ? `${conf} confirmed${cond ? `, ${cond} depending on conditions or trust policies` : ''}${which}. Point at a route on the map to see how an attacker would use it, then close it.`
      : closed ? `${plural(closed, 'route')} closed by the rewrite${which}. Copy the rewritten policy below and apply it.`
      : `None of the known escalation routes are open on broad resources${which}. Check the scoped permissions by hand.`;

    const perms = new Set(S.finds.flatMap(f => f.req));
    const risk = S.err ? 'Unknown' : admin ? 'Critical' : conf ? 'High' : cond ? 'Medium' : 'Low';
    $('#figs').innerHTML = `<div><b class="${n ? 'hot' : ''}">${n}</b><span>open route${n === 1 ? '' : 's'}</span></div><div><b>${perms.size}</b><span>permissions on a route</span></div><div><b>${E.RULES.length}</b><span>routes checked</span></div>` +
      donut(risk, [
        { k: 'conf', label: 'Confirmed', n: conf },
        { k: 'cond', label: 'Depends', n: cond },
        { k: 'closed', label: 'Closed', n: closed },
      ]);
    document.querySelectorAll('.tab').forEach((b, i) => b.setAttribute('aria-pressed', String(i === S.sample)));

    /* input source */
    $('#fmt').textContent = S.parsed ? `Read as ${I.LABEL[S.parsed.format]}${many ? ` · ${S.parsed.policies.length} policies` : ''}` : 'Waiting for a readable policy';
    pick.hidden = !many;
    if (many) pick.innerHTML = S.parsed.policies.map((p, i) => `<option value="${i}"${i === S.pi ? ' selected' : ''}>${esc(p.name)}</option>`).join('');
    const skipped = S.parsed ? S.parsed.skipped : [];
    $('#skipped').hidden = !skipped.length;
    $('#skipped').innerHTML = skipped.map(s => `<li>${esc(s)}</li>`).join('');
    $('#err').textContent = S.err;
    ta.setAttribute('aria-invalid', String(!!S.err));

    /* routes */
    const item = (f, isClosed) => {
      const on = f.id === S.sel, kind = E.kindOf(f), st = status(f, isClosed);
      const action = isClosed ? toggle(f, true) : kind === 'manual'
        ? '<button class="btn" type="button" disabled>Rewrite by hand</button>'
        : toggle(f, false);
      return `<li class="${on ? 'on' : ''} ${isClosed ? 'closed' : ''}"><button class="pick" type="button" data-id="${f.id}" aria-pressed="${on}">` +
        `<span class="rn"><i aria-hidden="true"></i>${esc(f.name)}<span class="st ${isClosed ? '' : f.status}">${st}</span></span>` +
        `<code class="chain">${esc(chain(f.req))}</code><span class="steps">${esc(E.sentence(f.steps))}</span></button>${action}</li>`;
    };
    $('#routes').innerHTML = S.finds.map(f => item(f, false)).join('') + S.broken.map(f => item(f, true)).join('') ||
      `<li class="empty">${S.err ? 'Nothing to show until the input can be read.' : 'No open routes. Try the Terraform CI runner sample to see a busy map.'}</li>`;
    const closable = S.finds.filter(f => f.brk >= 0);
    $('#fixall').disabled = !closable.length;
    $('#fixall').textContent = closable.length > 1 ? `Close all ${closable.length} routes` : 'Close every route';
    $('#undo').disabled = $('#undo2').disabled = !S.hist.length;

    /* rewrite */
    const changed = S.chosen.length > 0;
    $('#rwlede').textContent = changed
      ? `${plural(S.notes.length, 'change')} to the original policy. Each one closes a route while keeping the permissions the identity needs for its normal work.`
      : 'Close a route above and the rewritten policy appears here line by line, ready to paste back into IAM or your Terraform.';
    $('#changes').innerHTML = S.notes.map(nt => `<li>${noteHtml(nt)}</li>`).join('');
    $('#rwnote').hidden = !S.notes.some(nt => nt.arn);
    const base = S.orig ? out(S.orig) : '', now = S.doc ? out(S.doc) : '';
    const lines = changed ? diff(base, now) : now.split('\n').map(l => [' ', l]);
    const add = lines.filter(l => l[0] === '+').length, del = lines.filter(l => l[0] === '-').length;
    $('#dhead').textContent = !S.doc ? 'No policy read yet' : changed ? 'Original → rewritten' : 'Current policy, no changes yet';
    $('#dcount').textContent = changed ? `+${add} −${del} lines` : '';
    $('#diff').innerHTML = lines.map(([m, l]) => `<span class="${m === '+' ? 'a' : m === '-' ? 'd' : ''}">${esc(l) || ' '}</span>`).join('');
    $('#copy').disabled = !S.doc;
    hideTip();
    draw();
  };

  /* Line diff by longest common subsequence; policies are small enough for O(n·m). */
  const diff = (a, b) => {
    a = a.split('\n'); b = b.split('\n');
    const n = a.length, m = b.length, L = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = a[i] === b[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
    const o = [];
    let i = 0, j = 0;
    while (i < n && j < m) {
      if (a[i] === b[j]) { o.push([' ', a[i]]); i++; j++; }
      else if (L[i + 1][j] >= L[i][j + 1]) o.push(['-', a[i++]]);
      else o.push(['+', b[j++]]);
    }
    while (i < n) o.push(['-', a[i++]]);
    while (j < m) o.push(['+', b[j++]]);
    return o;
  };

  const renderRules = () => {
    const q = $('#q').value.trim().toLowerCase();
    const rows = E.RULES.filter(r => !q || [r.name, ...r.req, ...r.steps, E.FIXTXT[E.kindOf(r)]].join(' ').toLowerCase().includes(q));
    $('#rcount').textContent = `${E.RULES.length} routes Escalator checks`;
    $('#rtable tbody').innerHTML = rows.map(r => `<tr><td data-l="Route">${esc(r.name)}</td><td data-l="Permissions needed"><code>${esc(r.req.map(a => (a === '*:*' ? 'Action * on Resource *' : a)).join(' + '))}</code></td><td data-l="What an attacker does">${esc(E.sentence(r.steps))}</td><td data-l="Fix">${esc(E.FIXTXT[E.kindOf(r)])}</td></tr>`).join('') ||
      `<tr class="none"><td colspan="4">No route matches “${esc(q)}”.</td></tr>`;
  };

  /* ---------- events ---------- */
  $('#tabs').insertAdjacentHTML('beforeend', SAMPLES.map((s, i) => `<button class="tab" type="button" data-s="${i}" aria-pressed="false">${esc(s.name)}</button>`).join(''));
  $('#tabs').addEventListener('click', e => { const b = e.target.closest('[data-s]'); if (b) load(+b.dataset.s); });
  $('#routes').addEventListener('click', e => {
    const c = e.target.closest('[data-close],[data-open]');
    if (c) return act(c);
    const p = e.target.closest('[data-id]');
    if (p) { S.sel = p.dataset.id; render(); }
  });
  svg.addEventListener('click', e => { const g = e.target.closest('[data-id]'); if (g) { S.sel = g.dataset.id; render(); } });
  $('#fixall').addEventListener('click', () => close(S.finds));
  $('#undo').addEventListener('click', undo);
  $('#undo2').addEventListener('click', undo);
  $('#reset').addEventListener('click', () => { ta.value = S.src; read(S.src); });
  pick.addEventListener('change', () => choose(+pick.value));
  let typing;
  ta.addEventListener('input', () => {
    clearTimeout(typing);
    typing = setTimeout(() => { S.sample = -1; read(ta.value); }, 250);
  });
  $('#copy').addEventListener('click', async e => {
    const b = e.currentTarget;
    try { await navigator.clipboard.writeText(out(S.doc)); b.textContent = 'Copied'; }
    catch (err) { b.textContent = 'Copy blocked: select the text instead'; }
    setTimeout(() => { b.textContent = 'Copy policy'; }, 1800);
  });
  $('#q').addEventListener('input', renderRules);
  $('#intoggle').addEventListener('click', e => {
    const b = e.currentTarget, show = b.getAttribute('aria-expanded') !== 'true';
    $('#inbody').hidden = !show;
    b.setAttribute('aria-expanded', String(show));
    b.textContent = show ? 'Hide input' : 'Show input';
    if (show) ta.focus();
  });

  renderRules();
  load(0);
})();
