/*
 * Escalator input readers.
 * Turns whatever the user pastes into a list of IAM policy documents:
 *   - a policy document, its Statement array, or `aws iam get-policy-version` output
 *   - CloudFormation templates (JSON)
 *   - Terraform plan/state JSON (`terraform show -json`)
 *   - Terraform HCL: jsonencode({...}), heredoc JSON, aws_iam_policy_document data sources
 * Also writes a policy back out as Terraform (jsonencode) for the rewrite panel.
 */
;(function (g) {
  'use strict';

  const isObj = x => !!x && typeof x === 'object' && !Array.isArray(x);
  const isPolicy = x => isObj(x) && (Array.isArray(x.Statement) || isObj(x.Statement));
  const arr = x => (x == null ? [] : Array.isArray(x) ? x : [x]);
  const fail = (msg, line) => new Error(line ? `Line ${line}: ${msg}` : msg);

  /* CloudFormation intrinsic functions become readable strings so ARNs can still be judged. */
  const INTRINSIC = {
    'Fn::Sub': x => (typeof x === 'string' ? x : String(plain(x[0]))),
    'Ref': x => '${' + x + '}',
    'Fn::GetAtt': x => '${' + (Array.isArray(x) ? x.join('.') : x) + '}',
    'Fn::Join': x => arr(plain(x[1])).map(String).join(x[0]),
    'Fn::If': x => plain(x[1])
  };
  const plain = v => {
    if (Array.isArray(v)) return v.map(plain);
    if (!isObj(v)) return v;
    const keys = Object.keys(v);
    if (keys.length === 1 && INTRINSIC[keys[0]]) return INTRINSIC[keys[0]](v[keys[0]]);
    const o = {};
    for (const k of keys) o[k] = plain(v[k]);
    return o;
  };
  const normDoc = d => {
    d = plain(d);
    if (isObj(d.Statement)) d.Statement = [d.Statement];
    return d;
  };

  /* ---------- JSON inputs ---------- */
  const TRUST_KEYS = ['assume_role_policy', 'AssumeRolePolicyDocument'];

  const fromJson = j => {
    if (isObj(j) && isObj(j.PolicyVersion) && j.PolicyVersion.Document) {
      let d = j.PolicyVersion.Document;
      if (typeof d === 'string') d = JSON.parse(decodeURIComponent(d));
      return { format: 'json', policies: [{ name: 'Policy', doc: normDoc(d) }], skipped: [] };
    }
    if (isPolicy(j)) return { format: 'json', policies: [{ name: 'Policy', doc: normDoc(j) }], skipped: [] };
    if (Array.isArray(j) && j.length && j.every(s => isObj(s) && 'Effect' in s))
      return { format: 'json', policies: [{ name: 'Policy', doc: normDoc({ Version: '2012-10-17', Statement: j }) }], skipped: [] };

    if (isObj(j) && isObj(j.Resources)) {
      const policies = [];
      for (const [id, r] of Object.entries(j.Resources)) {
        const p = (r && r.Properties) || {};
        if (isPolicy(p.PolicyDocument)) policies.push({ name: id, doc: normDoc(p.PolicyDocument) });
        for (const pol of arr(p.Policies)) if (pol && isPolicy(pol.PolicyDocument)) policies.push({ name: `${id} / ${pol.PolicyName || 'inline'}`, doc: normDoc(pol.PolicyDocument) });
      }
      if (!policies.length) throw fail('This CloudFormation template has no IAM policy documents.');
      return { format: 'cloudformation', policies, skipped: [] };
    }

    // Anything else (Terraform plan/state JSON, wrappers): walk it and collect policy documents.
    const policies = [], seen = new Set();
    const add = (name, doc) => {
      const key = name + JSON.stringify(doc);
      if (!seen.has(key)) { seen.add(key); policies.push({ name, doc: normDoc(doc) }); }
    };
    const walk = (v, path, address) => {
      if (Array.isArray(v)) return v.forEach((x, i) => walk(x, `${path}[${i}]`, address));
      if (!isObj(v)) return;
      if (typeof v.address === 'string') address = v.address;
      if (isPolicy(v)) return add(address || path || 'Policy', v);
      for (const [k, x] of Object.entries(v)) {
        if (TRUST_KEYS.includes(k)) continue;
        if (typeof x === 'string' && /^\s*\{/.test(x) && x.includes('Statement')) {
          try { const d = JSON.parse(x); if (isPolicy(d)) add(address || `${path}.${k}`, d); } catch (e) { /* not JSON */ }
        } else walk(x, path ? `${path}.${k}` : k, address);
      }
    };
    walk(j, '', '');
    if (!policies.length) throw fail('No IAM policy found in this JSON. Paste a policy document, a CloudFormation template or `terraform show -json` output.');
    const tf = isObj(j) && ('format_version' in j || 'planned_values' in j || 'values' in j);
    return { format: tf ? 'tfplan' : 'json-bundle', policies, skipped: [] };
  };

  /* ---------- Terraform HCL ---------- */
  const lex = src => {
    const T = [];
    let i = 0, line = 1;
    const n = src.length;
    const push = (type, value) => T.push({ type, value, line });
    while (i < n) {
      const c = src[i];
      if (c === '\n') { push('nl'); line++; i++; continue; }
      if (c === ' ' || c === '\t' || c === '\r') { i++; continue; }
      if (c === '#' || (c === '/' && src[i + 1] === '/')) { while (i < n && src[i] !== '\n') i++; continue; }
      if (c === '/' && src[i + 1] === '*') {
        const e = src.indexOf('*/', i + 2), end = e < 0 ? n : e + 2;
        line += (src.slice(i, end).match(/\n/g) || []).length;
        i = end;
        continue;
      }
      if (c === '"') {
        let s = '', depth = 0;
        const start = line;
        i++;
        while (i < n) {
          const ch = src[i];
          if (depth === 0 && ch === '"') break;
          if (depth === 0 && ch === '\\') {
            const nx = src[i + 1];
            if (nx === 'u') { s += String.fromCharCode(parseInt(src.substr(i + 2, 4), 16)); i += 6; continue; }
            s += nx === 'n' ? '\n' : nx === 't' ? '\t' : nx === 'r' ? '\r' : nx;
            i += 2;
            continue;
          }
          // $${ and %%{ are escaped literals in HCL
          if (depth === 0 && (ch === '$' || ch === '%') && src[i + 1] === ch && src[i + 2] === '{') { s += ch + '{'; i += 3; continue; }
          if ((ch === '$' || ch === '%') && src[i + 1] === '{') { depth++; s += ch + '{'; i += 2; continue; }
          if (depth > 0 && ch === '{') depth++;
          if (depth > 0 && ch === '}') depth--;
          if (ch === '\n') line++;
          s += ch;
          i++;
        }
        if (i >= n) throw fail('A string is never closed', start);
        i++;
        push('str', s);
        continue;
      }
      if (c === '<' && src[i + 1] === '<') {
        const m = /^<<(-?)([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n/.exec(src.slice(i, i + 200));
        if (!m) throw fail('Unreadable heredoc', line);
        const start = line;
        i += m[0].length;
        line++;
        const lines = [];
        for (;;) {
          if (i >= n) throw fail(`Heredoc ${m[2]} is never closed`, start);
          let e = src.indexOf('\n', i);
          if (e < 0) e = n;
          const ln = src.slice(i, e).replace(/\r$/, '');
          i = e + 1;
          line++;
          if (ln.trim() === m[2]) break;
          lines.push(ln);
        }
        push('str', lines.join('\n'));
        push('nl');
        continue;
      }
      const num = /^-?\d+(\.\d+)?([eE][+-]?\d+)?/.exec(src.slice(i, i + 40));
      if (num && (c !== '-' || /\d/.test(src[i + 1] || ''))) { push('num', num[0]); i += num[0].length; continue; }
      const id = /^[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_*-]+|\[[^\]\n]*\])*/.exec(src.slice(i, i + 300));
      if (id) { push('id', id[0]); i += id[0].length; continue; }
      if ('{}[](),=:'.includes(c)) { push('p', c); i++; continue; }
      push('op', c);
      i++;
    }
    return T;
  };

  const parseHcl = src => {
    const T = lex(src);
    let p = 0;
    const last = T.length ? T[T.length - 1].line : 1;
    const peek = () => T[p] || { type: 'eof', line: last };
    const next = () => T[p++] || { type: 'eof', line: last };
    const skipNl = () => { while (peek().type === 'nl') p++; };
    const sep = close => {
      skipNl();
      if (peek().value === ',') p++;
      skipNl();
      if (peek().type === 'eof') throw fail(`Missing "${close}"`, last);
    };

    const expr = () => {
      const t = next();
      let v;
      if (t.type === 'str') v = t.value;
      else if (t.type === 'num') v = Number(t.value);
      else if (t.type === 'id') {
        if (t.value === 'true') v = true;
        else if (t.value === 'false') v = false;
        else if (t.value === 'null') v = null;
        else if (peek().value === '(') {
          p++;
          const args = [];
          skipNl();
          while (peek().value !== ')') { args.push(expr()); sep(')'); }
          p++;
          v = t.value === 'jsonencode' ? args[0] : { fn: t.value, args };
        } else v = '${' + t.value + '}';
      } else if (t.value === '{') {
        v = {};
        skipNl();
        while (peek().value !== '}') {
          const k = next();
          if (k.type !== 'id' && k.type !== 'str') throw fail(`Unexpected "${k.value || k.type}" in an object`, k.line);
          const eq = next();
          if (eq.value !== '=' && eq.value !== ':') throw fail(`Expected "=" after ${k.value}`, eq.line);
          v[k.value] = expr();
          sep('}');
        }
        p++;
      } else if (t.value === '[') {
        v = [];
        skipNl();
        while (peek().value !== ']') { v.push(expr()); sep(']'); }
        p++;
      } else throw fail(`Escalator can’t read the expression starting with "${t.value || t.type}"`, t.line);
      if (peek().type === 'op') throw fail('Expressions with operators or conditionals aren’t supported yet', peek().line);
      return v;
    };

    const body = closing => {
      const items = [];
      for (;;) {
        skipNl();
        const t = peek();
        if (closing && t.value === '}') { p++; return items; }
        if (t.type === 'eof') { if (closing) throw fail('A block is never closed with "}"', t.line); return items; }
        if (t.type !== 'id') throw fail(`Unexpected "${t.value || t.type}"`, t.line);
        p++;
        if (peek().value === '=') { p++; items.push({ kind: 'attr', name: t.value, value: expr(), line: t.line }); continue; }
        const labels = [];
        while (peek().type === 'str' || peek().type === 'id') labels.push(next().value);
        const open = next();
        if (open.value !== '{') throw fail(`Expected "{" after ${t.value}`, open.line);
        items.push({ kind: 'block', type: t.value, labels, body: body(true), line: t.line });
      }
    };
    return body(false);
  };

  const attr = (body, name) => { const a = body.find(x => x.kind === 'attr' && x.name === name); return a ? a.value : undefined; };
  const subs = (body, type) => body.filter(x => x.kind === 'block' && x.type === type);

  /* data "aws_iam_policy_document" -> policy JSON */
  const docFromData = body => ({
    Version: attr(body, 'version') || '2012-10-17',
    Statement: subs(body, 'statement').map(s => {
      const b = s.body, o = {};
      const sid = attr(b, 'sid');
      if (sid) o.Sid = sid;
      o.Effect = attr(b, 'effect') || 'Allow';
      for (const [k, K] of [['actions', 'Action'], ['not_actions', 'NotAction'], ['resources', 'Resource'], ['not_resources', 'NotResource']]) {
        const v = attr(b, k);
        if (v != null) o[K] = v;
      }
      const conds = subs(b, 'condition');
      if (conds.length) {
        o.Condition = {};
        for (const c of conds) {
          const test = attr(c.body, 'test'), variable = attr(c.body, 'variable');
          (o.Condition[test] = o.Condition[test] || {})[variable] = attr(c.body, 'values');
        }
      }
      return o;
    })
  });

  const POLICY_RESOURCES = ['aws_iam_policy', 'aws_iam_role_policy', 'aws_iam_user_policy', 'aws_iam_group_policy'];
  const dataRef = v => typeof v === 'string' && (/^\$\{data\.aws_iam_policy_document\.([A-Za-z0-9_-]+)\.json\}$/.exec(v) || [])[1];

  const fromHcl = src => {
    const items = parseHcl(src);
    const blocks = items.filter(x => x.kind === 'block');
    const data = {}, used = new Set(), trust = new Set(), policies = [], skipped = [];

    for (const b of blocks)
      if (b.type === 'data' && b.labels[0] === 'aws_iam_policy_document') data[b.labels[1]] = docFromData(b.body);
    for (const b of blocks)
      if (b.type === 'resource') { const r = dataRef(attr(b.body, 'assume_role_policy')); if (r) trust.add(r); }

    const resolve = (v, label) => {
      if (v === undefined) return null;
      if (isObj(v) && v.fn) { skipped.push(`${label} builds its policy with ${v.fn}(), which can’t be read here. Paste the policy itself.`); return null; }
      const r = dataRef(v);
      if (r) {
        used.add(r);
        if (data[r]) return data[r];
        skipped.push(`${label} uses data.aws_iam_policy_document.${r}, which isn’t in this file.`);
        return null;
      }
      if (isPolicy(v)) return normDoc(v);
      if (typeof v === 'string' && /^\s*\{/.test(v)) {
        try { const d = JSON.parse(v); if (isPolicy(d)) return normDoc(d); } catch (e) { /* fall through */ }
      }
      skipped.push(`${label}’s policy couldn’t be read.`);
      return null;
    };

    for (const x of items)
      if (x.kind === 'attr' && x.name === 'policy') { const d = resolve(x.value, 'policy'); if (d) policies.push({ name: 'policy', doc: d }); }

    for (const b of blocks) {
      if (b.type !== 'resource') continue;
      const label = b.labels.join('.');
      if (POLICY_RESOURCES.includes(b.labels[0])) { const d = resolve(attr(b.body, 'policy'), label); if (d) policies.push({ name: label, doc: d }); }
      if (b.labels[0] === 'aws_iam_role')
        for (const ip of subs(b.body, 'inline_policy')) {
          const nm = attr(ip.body, 'name') || 'inline';
          const d = resolve(attr(ip.body, 'policy'), `${label} (${nm})`);
          if (d) policies.push({ name: `${label} / ${nm}`, doc: d });
        }
    }
    for (const nm in data) if (!used.has(nm) && !trust.has(nm)) policies.push({ name: `data.aws_iam_policy_document.${nm}`, doc: data[nm] });

    if (!policies.length) throw fail(skipped[0] || 'No IAM policy found. Escalator reads aws_iam_policy, aws_iam_role_policy, aws_iam_user_policy, aws_iam_group_policy, inline_policy blocks and aws_iam_policy_document data sources.');
    return { format: 'terraform', policies, skipped };
  };

  /* Entry point: text in, { format, policies: [{ name, doc }], skipped: [messages] } out. */
  const parseInput = text => {
    const s = String(text).trim();
    if (!s) throw fail('Paste a policy to start.');
    if (s[0] === '{' || s[0] === '[') {
      let j;
      try { j = JSON.parse(s); } catch (e) { throw fail('This looks like JSON but doesn’t parse. ' + e.message); }
      return fromJson(j);
    }
    return fromHcl(s);
  };

  /* ---------- writing Terraform ---------- */
  const hclKey = k => (/^[A-Za-z_][A-Za-z0-9_-]*$/.test(k) ? k : JSON.stringify(k));
  // IAM policy variables such as ${aws:username} must be escaped as $${...} or Terraform tries to interpolate them.
  // Terraform references never contain ":", so they are left alone.
  const hclStr = s => '"' + String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n')
    .replace(/\$\{(?=[^}]*:)/g, () => '$${').replace(/%\{/g, () => '%%{') + '"';
  const hcl = (v, ind) => {
    const pad = '  '.repeat(ind), pad1 = '  '.repeat(ind + 1);
    if (Array.isArray(v)) {
      if (!v.length) return '[]';
      if (v.every(x => x === null || typeof x !== 'object')) {
        const one = '[' + v.map(x => hcl(x, 0)).join(', ') + ']';
        if (one.length + pad.length <= 80) return one;
      }
      return '[\n' + v.map(x => pad1 + hcl(x, ind + 1)).join(',\n') + '\n' + pad + ']';
    }
    if (isObj(v)) {
      const ks = Object.keys(v);
      if (!ks.length) return '{}';
      const w = Math.max(...ks.map(k => hclKey(k).length));
      return '{\n' + ks.map(k => pad1 + hclKey(k).padEnd(w) + ' = ' + hcl(v[k], ind + 1)).join('\n') + '\n' + pad + '}';
    }
    return typeof v === 'string' ? hclStr(v) : JSON.stringify(v);
  };
  const toHcl = doc => 'policy = jsonencode(' + hcl(doc, 0) + ')';

  /* How a policy is shown in the rewrite panel for each input format. */
  const render = (format, doc) => (format === 'terraform' ? toHcl(doc) : JSON.stringify(doc, null, 2));
  const LABEL = { json: 'IAM policy JSON', 'json-bundle': 'JSON', cloudformation: 'CloudFormation', tfplan: 'Terraform plan JSON', terraform: 'Terraform' };

  const api = { parseInput, parseHcl, toHcl, render, LABEL };
  if (typeof module === 'object' && module.exports) module.exports = api;
  else (g.Escalator = g.Escalator || {}).iac = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
