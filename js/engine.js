/*
 * Escalator rule engine.
 * Pure functions: no DOM, no network. Works as a browser script (window.Escalator.engine)
 * and as a CommonJS module (require('./js/engine.js')) for the Node test runner.
 */
;(function (g) {
  'use strict';

  const arr = x => (x == null ? [] : Array.isArray(x) ? x : [x]);
  const clone = x => JSON.parse(JSON.stringify(x));

  /* IAM wildcard pattern -> RegExp. "*" matches any run of characters, "?" exactly one. */
  const RX = new Map();
  const rx = p => {
    const k = String(p).toLowerCase();
    if (!RX.has(k)) RX.set(k, new RegExp('^' + k.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$'));
    return RX.get(k);
  };

  /* ---------- route catalogue ---------- */
  // brk: index of the permission the rewrite targets (-1 = cannot be fixed automatically)
  // svc: service principal used when scoping iam:PassRole
  // weak: the route also depends on something outside the policy (a trust policy)
  const R = (id, name, req, steps, brk = 0, svc = '', weak = false) => ({ id, name, req, steps, brk, svc, weak });
  const RULES = [
    R('admin', 'Unrestricted access', ['*:*'], ['Already allowed every action on every resource'], -1),
    R('policy-version', 'Rewrite an attached managed policy', ['iam:CreatePolicyVersion'], ['Publish a new default version of an attached policy that allows *']),
    R('default-version', 'Roll back to a looser policy version', ['iam:SetDefaultPolicyVersion'], ['Make an older, broader version of an attached policy the default']),
    R('attach-user', 'Attach admin to its own user', ['iam:AttachUserPolicy'], ['Attach AdministratorAccess to its own user']),
    R('attach-group', 'Attach admin to its own group', ['iam:AttachGroupPolicy'], ['Attach AdministratorAccess to a group it belongs to']),
    R('attach-role', 'Attach admin to a role, then assume it', ['iam:AttachRolePolicy', 'sts:AssumeRole'], ['Attach AdministratorAccess to a role', 'Assume that role']),
    R('put-user', 'Write an inline admin policy for itself', ['iam:PutUserPolicy'], ['Add an inline policy allowing * to its own user']),
    R('put-group', 'Write an inline admin policy on its group', ['iam:PutGroupPolicy'], ['Add an inline policy allowing * to its group']),
    R('put-role', 'Write an inline admin policy on a role', ['iam:PutRolePolicy', 'sts:AssumeRole'], ['Add an inline policy allowing * to a role', 'Assume that role']),
    R('add-to-group', 'Join an admin group', ['iam:AddUserToGroup'], ['Add its own user to a group that has admin rights']),
    R('trust', 'Rewrite a role’s trust policy', ['iam:UpdateAssumeRolePolicy', 'sts:AssumeRole'], ['Edit a privileged role so it trusts this identity', 'Assume that role']),
    R('access-key', 'Mint keys for another user', ['iam:CreateAccessKey'], ['Create access keys for a more privileged user and use them']),
    R('login-profile', 'Give another user a console password', ['iam:CreateLoginProfile'], ['Set a password on a privileged user who has none, then sign in']),
    R('reset-login', 'Reset another user’s password', ['iam:UpdateLoginProfile'], ['Change a privileged user’s console password, then sign in']),
    R('ec2', 'Launch an instance with a privileged role', ['iam:PassRole', 'ec2:RunInstances'], ['Pass a privileged role', 'Launch an instance with it and read the role’s credentials'], 0, 'ec2'),
    R('lambda-invoke', 'Run code as a privileged role through Lambda', ['iam:PassRole', 'lambda:CreateFunction', 'lambda:InvokeFunction'], ['Pass a privileged role', 'Create a function that runs as that role', 'Invoke it'], 0, 'lambda'),
    R('lambda-trigger', 'Trigger a privileged Lambda from a stream', ['iam:PassRole', 'lambda:CreateFunction', 'lambda:CreateEventSourceMapping'], ['Pass a privileged role', 'Create a function that runs as that role', 'Wire it to a stream so it runs on its own'], 0, 'lambda'),
    R('lambda-code', 'Replace an existing function’s code', ['lambda:UpdateFunctionCode'], ['Overwrite a function that already runs with a privileged role']),
    R('glue-new', 'Open a Glue dev endpoint with a privileged role', ['iam:PassRole', 'glue:CreateDevEndpoint'], ['Pass a privileged role', 'Create a dev endpoint and SSH in as that role'], 0, 'glue'),
    R('glue-update', 'Take over a Glue dev endpoint', ['glue:UpdateDevEndpoint'], ['Add its own SSH key to an existing endpoint and use its role']),
    R('cfn', 'Deploy a stack with a privileged role', ['iam:PassRole', 'cloudformation:CreateStack'], ['Pass a privileged role', 'Create a stack that provisions anything, as that role'], 0, 'cloudformation'),
    R('pipeline', 'Run commands through Data Pipeline', ['iam:PassRole', 'datapipeline:CreatePipeline', 'datapipeline:PutPipelineDefinition'], ['Pass a privileged role', 'Create a pipeline', 'Define a shell step that runs as that role'], 0, 'datapipeline'),
    R('ssm', 'Run commands on instances', ['ssm:SendCommand'], ['Run shell commands on an instance and use its instance role']),
    R('assume-any', 'Assume any role that trusts the account', ['sts:AssumeRole'], ['Assume roles whose trust policy allows this account'], 0, '', true)
  ];

  /* Resource type each sensitive action acts on: decides whether a wildcard ARN covers it. */
  const TYPES = {
    user: ['iam:createaccesskey', 'iam:createloginprofile', 'iam:updateloginprofile', 'iam:attachuserpolicy', 'iam:putuserpolicy'],
    group: ['iam:attachgrouppolicy', 'iam:putgrouppolicy', 'iam:addusertogroup'],
    role: ['iam:attachrolepolicy', 'iam:putrolepolicy', 'iam:updateassumerolepolicy', 'iam:passrole', 'sts:assumerole'],
    policy: ['iam:createpolicyversion', 'iam:setdefaultpolicyversion'],
    function: ['lambda:updatefunctioncode']
  };
  const typeOf = a => {
    a = a.toLowerCase();
    for (const t in TYPES) if (TYPES[t].includes(a)) return t;
    return '';
  };

  const resOf = s => arr(s.Resource != null ? s.Resource : s.NotResource ? '*' : []).map(String);
  const broadRes = (res, t) => res.some(r => r === '*' || (r.includes('*') &&
    (!t || r.includes(':' + t + '/') || r.includes(':' + t + ':') || /:\*$/.test(r))));
  const hits = (s, a) => {
    a = a.toLowerCase();
    if (s.Action != null) return arr(s.Action).some(p => rx(p).test(a));
    if (s.NotAction != null) return !arr(s.NotAction).some(p => rx(p).test(a));
    return false;
  };

  /* How a single action is granted: none < narrow (specific ARN) < cond (broad, with Condition) < broad */
  const RANK = { none: 0, narrow: 1, cond: 2, broad: 3 };
  const level = (statements, action) => {
    const t = typeOf(action);
    let best = 'none';
    for (const s of statements) {
      if (!hits(s, action)) continue;
      const broad = broadRes(resOf(s), t);
      if (s.Effect === 'Deny') { if (broad && !s.Condition) return 'none'; continue; }
      if (s.Effect !== 'Allow') continue;
      const l = broad ? (s.Condition ? 'cond' : 'broad') : 'narrow';
      if (RANK[l] > RANK[best]) best = l;
    }
    return best;
  };

  /* All open routes in a policy document, confirmed ones first. */
  const analyze = doc => {
    const st = arr(doc && doc.Statement);
    const out = [];
    for (const r of RULES) {
      const ls = r.req.map(a => level(st, a));
      if (ls.some(l => RANK[l] < RANK.cond)) continue;
      out.push(Object.assign({}, r, { status: r.weak || ls.includes('cond') ? 'cond' : 'conf' }));
    }
    const admin = out.find(f => f.id === 'admin');
    if (admin) return [admin];
    return out.sort((a, b) => (a.status === 'cond') - (b.status === 'cond'));
  };

  /* ---------- least-privilege rewrite ---------- */
  const FIXK = {
    'iam:passrole': 'pass', 'iam:createaccesskey': 'self', 'iam:createloginprofile': 'self',
    'iam:updateloginprofile': 'self', 'sts:assumerole': 'assume', 'lambda:updatefunctioncode': 'fn'
  };
  const FIXTXT = {
    pass: 'Scope to one named role and one service',
    self: 'Limit to the caller’s own user',
    assume: 'Limit to the roles it really assumes',
    fn: 'Limit to the functions it deploys',
    rm: 'Remove, or deny explicitly',
    manual: 'Rewrite by hand: list the services it really uses'
  };
  const ROLE = { lambda: 'orders-api-execution', ec2: 'app-instance-role', glue: 'glue-etl-role', cloudformation: 'cfn-deploy-role', datapipeline: 'datapipeline-resource-role' };
  const kindOf = r => (r.brk < 0 ? 'manual' : FIXK[r.req[r.brk].toLowerCase()] || 'rm');
  const sidFree = (st, base) => { let n = base, i = 2; while (st.some(s => s.Sid === n)) n = base + i++; return n; };
  const targetOf = f => (f.brk < 0 ? null : { a: f.req[f.brk], svc: f.svc });

  /*
   * fix(doc, targets, context) -> { doc, notes }
   * targets: [{ a: 'iam:PassRole', svc: 'lambda' }, ...]
   * context: any text (usually the source) used to find the account ID and region for scoped ARNs.
   * Notes are structured so the UI decides how to format them.
   */
  const fix = (doc, targets, context = '') => {
    const d = clone(doc);
    let st = arr(d.Statement);
    const notes = [], deny = [], notRes = {};
    const acct = (String(context).match(/arn:aws:[a-z0-9-]*:[a-z0-9-]*:(\d{12}):/) || [])[1] || '111122223333';
    const region = (String(context).match(/arn:aws:[a-z0-9-]+:([a-z]{2}-[a-z]+-\d):/) || [])[1] || 'us-east-1';
    const seen = new Set();

    for (const t of targets) {
      const key = t.a.toLowerCase() + '|' + (t.svc || '');
      if (seen.has(key)) continue;
      seen.add(key);
      const k = FIXK[t.a.toLowerCase()] || 'rm', ty = typeOf(t.a), lo = t.a.toLowerCase();
      const arn = k === 'pass' ? `arn:aws:iam::${acct}:role/service-role/${ROLE[t.svc] || 'app-role'}`
        : k === 'self' ? `arn:aws:iam::${acct}:user/\${aws:username}`
        : k === 'assume' ? `arn:aws:iam::${acct}:role/terraform-deploy`
        : k === 'fn' ? `arn:aws:lambda:${region}:${acct}:function:orders-api` : null;
      let wild = false, exact = false;

      st = st.flatMap(s => {
        if (s.Effect !== 'Allow' || !hits(s, t.a) || !broadRes(resOf(s), ty)) return [s];
        if (s.NotAction != null) { wild = true; return [s]; }
        const acts = arr(s.Action).map(String);
        if (acts.some(p => p.toLowerCase() !== lo && rx(p).test(lo))) wild = true;
        if (!acts.some(p => p.toLowerCase() === lo)) return [s];
        exact = true;
        const rest = acts.filter(p => p.toLowerCase() !== lo);
        const out = [];
        if (rest.length) out.push(Object.assign({}, s, { Action: rest.length === 1 ? rest[0] : rest }));
        if (arn) {
          const n = { Sid: rest.length ? sidFree(st, (s.Sid || 'Scoped') + 'Scoped') : s.Sid, Effect: 'Allow', Action: t.a, Resource: arn };
          if (!n.Sid) delete n.Sid;
          const c = s.Condition ? clone(s.Condition) : {};
          if (k === 'pass') c.StringEquals = Object.assign({}, c.StringEquals, { 'iam:PassedToService': t.svc + '.amazonaws.com' });
          if (Object.keys(c).length) n.Condition = c;
          out.push(n);
        }
        return out;
      });

      if (wild) { if (arn) (notRes[t.a] = notRes[t.a] || new Set()).add(arn); else deny.push(t.a); }
      if (exact) notes.push({ type: k === 'rm' ? 'removed' : 'scoped', kind: k, action: t.a, arn, svc: t.svc });
      if (wild) notes.push({ type: arn ? 'denied-except' : 'denied', kind: k, action: t.a, arn, svc: t.svc });
    }

    if (deny.length) st.push({ Sid: sidFree(st, 'DenyPrivilegeEscalation'), Effect: 'Deny', Action: [...new Set(deny)], Resource: '*' });
    for (const a in notRes) {
      const v = [...notRes[a]];
      st.push({ Sid: sidFree(st, 'Deny' + a.split(':')[1] + 'OutsideScope'), Effect: 'Deny', Action: a, NotResource: v.length === 1 ? v[0] : v });
    }
    d.Statement = st;
    return { doc: d, notes };
  };

  /* "Pass a role, then create a function, then invoke it" */
  const sentence = steps => steps.map((x, i) => (i ? x[0].toLowerCase() + x.slice(1) : x)).join(', then ') + '.';

  const api = { RULES, FIXTXT, analyze, fix, level, kindOf, targetOf, typeOf, sentence, matches: (p, a) => rx(p).test(a.toLowerCase()) };
  if (typeof module === 'object' && module.exports) module.exports = api;
  else (g.Escalator = g.Escalator || {}).engine = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
