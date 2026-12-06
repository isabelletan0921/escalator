# Escalator

Escalator reads an AWS IAM policy, or the Terraform or CloudFormation that defines it, and draws every route from the policy's holder to administrator access, like lines on a transit map. One click closes a route and writes a least-privilege version of the policy, shown line by line, in the same format you pasted.

**Live demo:** https://escalator-bice.vercel.app · **Tests:** https://escalator-bice.vercel.app/test/

## The problem

AI coding assistants now write a lot of cloud infrastructure. To "make it work", they often grant `lambda:*`, `iam:PassRole` on `*`, or `iam:*`. Small teams without a security engineer ship these policies as-is. A leaked key or compromised CI job holding one can climb to full admin in two or three API calls. Over-permissive IAM roles were a core factor in the 2019 Capital One breach.

## Who it helps

Startup and student teams on AWS who review their own IAM before merging, especially IAM written by AI tools.

## What it does

- **Reads what teams actually write:**
  - IAM policy JSON
  - `aws iam get-policy-version` output
  - Terraform: `jsonencode`, heredocs, `aws_iam_policy_document` data sources, `inline_policy` blocks
  - `terraform show -json`
  - CloudFormation JSON

  Trust policies are recognised and left out. Several policies in one file get a picker.
- **Route map.** 24 known privilege-escalation routes are checked. Each open route is drawn from "Holder of this policy" to "Administrator access", with one station per permission.
- **Confirmed vs. depends.** A route is *confirmed* when every permission it needs is allowed on a broad resource with no condition. It *depends* when a condition or a trust policy decides it.
- **Least-privilege rewrite.** Closing a route does one of three things:
  - removes the permission
  - scopes it (for example, `iam:PassRole` limited to one role and to one service through `iam:PassedToService`)
  - adds an explicit Deny when a wildcard grants it

  Terraform input gets a Terraform answer, with IAM variables escaped as `$${aws:username}`.
- **Private by design.** Analysis is pure client-side JavaScript. The deployed site sends a Content-Security-Policy with `connect-src 'none'`, so the browser itself prevents the page from sending a policy anywhere.

## Project layout

```
index.html          page markup
css/styles.css      all styles (no inline styles, so the CSP can forbid them)
js/engine.js        route catalogue, matching, analysis and rewrite. Pure, no DOM
js/iac.js           input readers (JSON, CloudFormation, Terraform HCL / plan JSON) and Terraform writer
js/samples.js       the demo inputs, each with the routes it should produce
js/app.js           UI: route map, route list, rewrite diff
test/               test harness, engine and reader tests, browser and Node runners
vercel.json         security headers for deployment
```

There is no build step and there are no dependencies. Each script works as a plain browser script and as a CommonJS module, so the same files run in the page and in Node.

## Running it

- **Open locally:** serve the folder with any static server, for example `npm start` (runs `npx serve`). Opening `index.html` straight from disk also works in most browsers.
- **Tests:** `npm test` (Node 18+), or open `/test/` in a browser. There are 28 tests covering wildcard matching, Deny precedence, NotAction, resource-type scoping, conditions, every sample's expected routes, "close every route leaves none open", and each input format.
- **Deploy:** import the repository in Vercel (framework preset "Other", no build command), or run `npx vercel`. Netlify and GitHub Pages work too, but they won't apply `vercel.json`'s headers.

## Adding a route

Add one line to `RULES` in `js/engine.js`: an id, a name, the permissions it needs, the attacker's steps and which permission the fix should target. If that permission acts on a specific resource type, add it to `TYPES` as well. Then add a test.

## Test data

All sample inputs are fictional and were written for this project. `111122223333` is the placeholder account ID from the AWS documentation. No real accounts or systems were scanned.

## Limitations

- This is static analysis of one policy at a time. Trust policies, permission boundaries, SCPs, resource policies and other policies on the same identity are not visible.
- A permission scoped to a specific ARN is treated as safe, so it should still be checked by a person.
- Terraform expressions with operators, conditionals or `for` loops aren't evaluated, and policies built with `file()` or `templatefile()` must be pasted directly.
- CloudFormation YAML isn't supported yet. Convert it to JSON first, for example with `cfn-flip`.

## Credits and declared tools

- Escalation routes are based on Rhino Security Labs' research, "AWS IAM Privilege Escalation – Methods and Mitigation", and the AWS IAM documentation.
- Fonts: Inter, Inter Tight and JetBrains Mono via Google Fonts (SIL Open Font License).
- No third-party JavaScript libraries are used.
- **AI tools:** Claude (Anthropic), used through Claude Code, helped with design, code, tests and copy. The team reviewed and tested the output.
