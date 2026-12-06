/* Input reader tests: JSON shapes, CloudFormation, Terraform HCL and plan JSON. */
;(function (g) {
  'use strict';
  const { iac: I, engine: E, samples: SAMPLES } = g.Escalator;
  const P = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 'iam:CreatePolicyVersion', Resource: '*' }] };
  const names = r => r.policies.map(p => p.name);

  test('reads a policy, a Statement array and get-policy-version output', () => {
    assert.equal(I.parseInput(JSON.stringify(P)).format, 'json');
    assert.deepEqual(I.parseInput(JSON.stringify(P.Statement)).policies[0].doc.Statement, P.Statement);
    const cli = { PolicyVersion: { Document: P, VersionId: 'v3', IsDefaultVersion: true } };
    assert.deepEqual(I.parseInput(JSON.stringify(cli)).policies[0].doc, P);
  });

  test('a single Statement object becomes an array', () => {
    const d = I.parseInput(JSON.stringify({ Version: '2012-10-17', Statement: P.Statement[0] })).policies[0].doc;
    assert.ok(Array.isArray(d.Statement));
  });

  test('broken JSON gives a readable error', () => {
    assert.throws(() => I.parseInput('{"Version": "2012-10-17",'), /doesn’t parse/);
    assert.throws(() => I.parseInput('   '), /Paste a policy/);
  });

  test('CloudFormation: managed, inline and role policies, intrinsics flattened, trust skipped', () => {
    const cfn = { Resources: {
      Ops: { Type: 'AWS::IAM::ManagedPolicy', Properties: { PolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: 'iam:PassRole', Resource: { 'Fn::Sub': 'arn:aws:iam::${AWS::AccountId}:role/*' } }] } } },
      Deployer: { Type: 'AWS::IAM::Role', Properties: {
        AssumeRolePolicyDocument: { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole' }] },
        Policies: [{ PolicyName: 'deploy', PolicyDocument: P }] } },
      Bucket: { Type: 'AWS::S3::Bucket' }
    } };
    const r = I.parseInput(JSON.stringify(cfn));
    assert.equal(r.format, 'cloudformation');
    assert.deepEqual(names(r), ['Ops', 'Deployer / deploy']);
    assert.equal(r.policies[0].doc.Statement[0].Resource, 'arn:aws:iam::${AWS::AccountId}:role/*');
  });

  test('Terraform plan JSON: policy strings found by address, trust policies ignored', () => {
    const plan = { format_version: '1.2', planned_values: { root_module: { resources: [
      { address: 'aws_iam_policy.ops', type: 'aws_iam_policy', values: { policy: JSON.stringify(P) } },
      { address: 'aws_iam_role.r', type: 'aws_iam_role', values: { assume_role_policy: JSON.stringify(P) } }
    ] } } };
    const r = I.parseInput(JSON.stringify(plan));
    assert.equal(r.format, 'tfplan');
    assert.deepEqual(names(r), ['aws_iam_policy.ops']);
  });

  test('Terraform sample: jsonencode and data sources, trust policy skipped', () => {
    const s = SAMPLES.find(x => x.name === 'Terraform module');
    const r = I.parseInput(s.source);
    assert.equal(r.format, 'terraform');
    assert.deepEqual(names(r), ['aws_iam_role_policy.deploy', 'aws_iam_policy.ops']);
    assert.equal(r.policies[0].doc.Statement[1].Resource, '${aws_s3_bucket.artifacts.arn}/*', 'references stay readable');
    assert.deepEqual(E.analyze(r.policies[1].doc).map(f => f.id), ['attach-user']);
  });

  test('Terraform heredoc JSON and inline_policy blocks', () => {
    const tf = `resource "aws_iam_user_policy" "u" {
  user   = "alice"
  policy = <<-EOT
    ${JSON.stringify(P)}
  EOT
}
resource "aws_iam_role" "r" {
  name = "r"
  inline_policy {
    name   = "boot"
    policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "ssm:SendCommand", Resource = "*" }] })
  }
}`;
    const r = I.parseInput(tf);
    assert.deepEqual(names(r), ['aws_iam_user_policy.u', 'aws_iam_role.r / boot']);
    assert.equal(r.policies[1].doc.Statement[0].Action, 'ssm:SendCommand');
  });

  test('Terraform conditions in a data source become an IAM Condition', () => {
    const tf = `data "aws_iam_policy_document" "d" {
  statement {
    actions   = ["iam:PassRole"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["lambda.amazonaws.com"]
    }
  }
}`;
    const st = I.parseInput(tf).policies[0].doc.Statement[0];
    assert.deepEqual(st.Condition, { StringEquals: { 'iam:PassedToService': ['lambda.amazonaws.com'] } });
    assert.equal(st.Effect, 'Allow');
  });

  test('Terraform comments, escapes and $${} literals', () => {
    const tf = `# comment
/* block
   comment */
resource "aws_iam_policy" "p" { // trailing
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:CreateAccessKey"
      Resource = "arn:aws:iam::111122223333:user/$\${aws:username}"
    }]
  })
}`;
    const st = I.parseInput(tf).policies[0].doc.Statement[0];
    assert.equal(st.Resource, 'arn:aws:iam::111122223333:user/${aws:username}');
  });

  test('Terraform: unreadable policies are reported, not silently dropped', () => {
    const tf = `resource "aws_iam_policy" "a" {
  policy = file("policy.json")
}
resource "aws_iam_policy" "b" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "iam:AttachUserPolicy", Resource = "*" }] })
}`;
    const r = I.parseInput(tf);
    assert.deepEqual(names(r), ['aws_iam_policy.b']);
    assert.ok(/file\(\)/.test(r.skipped[0]), r.skipped[0]);
    assert.throws(() => I.parseInput('resource "aws_iam_policy" "a" {\n  policy = file("x.json")\n}'), /file\(\)/);
  });

  test('Terraform syntax errors name the line', () => {
    assert.throws(() => I.parseInput('resource "aws_iam_policy" "a" {\n  policy = jsonencode({\n'), /Line \d+/);
  });

  test('toHcl output reads back to the same policy and escapes IAM variables', () => {
    const d = { Version: '2012-10-17', Statement: [
      { Sid: 'Self', Effect: 'Allow', Action: ['iam:CreateAccessKey'], Resource: 'arn:aws:iam::111122223333:user/${aws:username}' },
      { Effect: 'Allow', Action: 's3:GetObject', Resource: '${aws_s3_bucket.b.arn}/*', Condition: { StringEquals: { 'iam:PassedToService': 'lambda.amazonaws.com' } } }
    ] };
    const hcl = I.toHcl(d);
    assert.ok(hcl.includes('user/$${aws:username}'), 'IAM variable escaped');
    assert.ok(hcl.includes('"${aws_s3_bucket.b.arn}/*"'), 'Terraform reference left alone');
    const back = I.parseInput(`resource "aws_iam_policy" "x" {\n${hcl}\n}`).policies[0].doc;
    assert.deepEqual(back, d);
  });
})(typeof globalThis !== 'undefined' ? globalThis : this);
