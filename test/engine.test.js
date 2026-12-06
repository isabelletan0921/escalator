/* Rule engine tests. Uses the globals set up by harness.js and the Escalator scripts. */
;(function (g) {
  'use strict';
  const { engine: E, iac: I, samples: SAMPLES } = g.Escalator;
  const doc = (...Statement) => ({ Version: '2012-10-17', Statement });
  const allow = (Action, Resource = '*', extra = {}) => Object.assign({ Effect: 'Allow', Action, Resource }, extra);
  const ids = d => E.analyze(d).map(f => f.id).sort();

  test('wildcard matching follows IAM rules', () => {
    assert.ok(E.matches('iam:*', 'iam:PassRole'));
    assert.ok(E.matches('*', 'lambda:InvokeFunction'));
    assert.ok(E.matches('IAM:passrole', 'iam:PassRole'), 'actions are case-insensitive');
    assert.ok(E.matches('lambda:Create*', 'lambda:CreateFunction'));
    assert.ok(!E.matches('lambda:Create*', 'lambda:InvokeFunction'));
    assert.ok(E.matches('iam:?assRole', 'iam:PassRole'));
  });

  test('every sample finds exactly the routes it promises', () => {
    for (const s of SAMPLES) {
      const d = I.parseInput(s.source).policies[0].doc;
      assert.deepEqual(ids(d), s.expect.slice().sort(), s.name);
    }
  });

  test('Action * on Resource * reports only unrestricted access', () => {
    const f = E.analyze(doc(allow('*')));
    assert.equal(f.length, 1);
    assert.equal(f[0].id, 'admin');
  });

  test('a single route needs every permission it lists', () => {
    assert.deepEqual(ids(doc(allow(['iam:PassRole', 'lambda:CreateFunction']))), []);
    assert.deepEqual(ids(doc(allow(['iam:PassRole', 'lambda:CreateFunction', 'lambda:InvokeFunction']))), ['lambda-invoke']);
  });

  test('explicit Deny beats Allow, in any order', () => {
    const deny = { Effect: 'Deny', Action: 'iam:CreatePolicyVersion', Resource: '*' };
    assert.deepEqual(ids(doc(allow('iam:*', 'arn:aws:iam::111122223333:policy/*'), deny)), ['default-version']);
    assert.deepEqual(ids(doc(deny, allow('iam:CreatePolicyVersion'))), []);
  });

  test('a conditional Deny does not count as a block', () => {
    const deny = { Effect: 'Deny', Action: 'iam:CreatePolicyVersion', Resource: '*', Condition: { Bool: { 'aws:MultiFactorAuthPresent': 'false' } } };
    assert.deepEqual(ids(doc(allow('iam:CreatePolicyVersion'), deny)), ['policy-version']);
  });

  test('NotAction grants everything it does not list', () => {
    const f = E.analyze(doc({ Effect: 'Allow', NotAction: ['iam:*', 'organizations:*'], Resource: '*' }));
    assert.equal(f[0].id, 'admin', 'NotAction with everything else on * is effectively admin');
  });

  test('a resource wildcard only counts for the matching resource type', () => {
    // iam:* on roles cannot attach policies to users
    const d = doc(allow('iam:*', 'arn:aws:iam::111122223333:role/*'));
    const found = ids(d);
    assert.ok(!found.includes('attach-user'));
    assert.ok(!found.includes('access-key'));
    assert.ok(found.includes('trust') === false, 'trust also needs sts:AssumeRole');
  });

  test('a specific ARN is treated as scoped, not as a route', () => {
    assert.deepEqual(ids(doc(allow('iam:CreateAccessKey', 'arn:aws:iam::111122223333:user/${aws:username}'))), []);
  });

  test('conditions downgrade a route to "depends"', () => {
    const f = E.analyze(doc(allow('ssm:SendCommand', '*', { Condition: { StringEquals: { 'aws:ResourceTag/team': 'ops' } } })));
    assert.equal(f.length, 1);
    assert.equal(f[0].status, 'cond');
  });

  test('closing every route leaves none open, for every sample', () => {
    for (const s of SAMPLES) {
      const p = I.parseInput(s.source).policies[0].doc;
      const open = E.analyze(p);
      const fixed = E.fix(p, open.map(E.targetOf).filter(Boolean), s.source).doc;
      assert.deepEqual(ids(fixed), [], s.name);
    }
  });

  test('the fix does not touch unrelated permissions', () => {
    const p = doc(allow(['iam:PassRole', 's3:GetObject']), allow('logs:PutLogEvents'));
    const fixed = E.fix(p, [{ a: 'iam:PassRole', svc: 'lambda' }]).doc;
    const flat = JSON.stringify(fixed);
    assert.ok(flat.includes('s3:GetObject') && flat.includes('logs:PutLogEvents'));
    assert.equal(E.level(fixed.Statement, 's3:GetObject'), 'broad');
  });

  test('iam:PassRole is scoped to one role and one service', () => {
    const fixed = E.fix(doc(allow('iam:PassRole')), [{ a: 'iam:PassRole', svc: 'lambda' }], 'arn:aws:iam::444455556666:role/x').doc;
    const s = fixed.Statement[0];
    assert.equal(s.Resource, 'arn:aws:iam::444455556666:role/service-role/orders-api-execution', 'uses the account from the input');
    assert.equal(s.Condition.StringEquals['iam:PassedToService'], 'lambda.amazonaws.com');
  });

  test('permissions granted by a wildcard get an explicit Deny', () => {
    const fixed = E.fix(doc(allow('iam:*')), [{ a: 'iam:AttachUserPolicy' }]).doc;
    const deny = fixed.Statement.find(s => s.Effect === 'Deny');
    assert.deepEqual(deny.Action, ['iam:AttachUserPolicy']);
    assert.equal(fixed.Statement[0].Action, 'iam:*', 'the wildcard grant stays');
  });

  test('a fix keeps statement IDs unique', () => {
    const p = doc(allow(['iam:PassRole', 'ec2:RunInstances'], '*', { Sid: 'Launch' }), allow('s3:GetObject', '*', { Sid: 'LaunchScoped' }));
    const sids = E.fix(p, [{ a: 'iam:PassRole', svc: 'ec2' }]).doc.Statement.map(s => s.Sid);
    assert.equal(new Set(sids).size, sids.length, sids.join(', '));
  });

  test('the fix never changes its input', () => {
    const p = doc(allow('iam:PassRole'));
    const before = JSON.stringify(p);
    E.fix(p, [{ a: 'iam:PassRole', svc: 'lambda' }]);
    assert.equal(JSON.stringify(p), before);
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
