# Security policy

This plugin signs people in to a billing system, so security reports are welcome and taken seriously.

## Reporting a vulnerability

Report privately through GitHub: **Security > Report a vulnerability** on this repository
(<https://github.com/subtato/blesta-passkeys/security/advisories/new>). Please do not open a public issue.

Include the Blesta and plugin versions, what an attacker can do, and the steps to reproduce it. You should get a
first answer within a week. Fixes are released as soon as they are ready and credited in the advisory unless you
prefer otherwise.

## Supported versions

Only the latest release receives fixes.

## In scope

- Signing in as someone else, or to a portal the passkey's owner may not use (client vs staff)
- Adding a passkey to an account without its password (and one-time password)
- Opening the staff portal's superuser mode (step-up access) without one of the signed-in staff member's own passkeys
- Bypassing Blesta's login lockout, replaying a sign-in or registration, open redirects after sign-in
- Cross-site scripting or CSRF in anything the plugin adds to a page

Weaknesses in Blesta itself belong with Blesta; in the bundled `vendor/WebAuthn`, with
[lbuchs/WebAuthn](https://github.com/lbuchs/WebAuthn) (tell us too, so we can update it).

## How the code is checked

On pull requests, each check running only when the pull request changes something it covers (see `.github/workflows`):

- Tests on every PHP version from 8.1 to the newest php.net supports (the list is fetched on each run): the WebAuthn ceremonies with a software authenticator, the sign-in and registration
  flows with positive and negative cases (replay, other origins, lockout, wrong portal, missing one-time password,
  session fixation), redirect and name handling, randomly generated input, and the database queries on MariaDB
- Line coverage of everything that runs without Blesta (the controllers need Blesta), uploaded to GitHub
- Browser script tests (jsdom), including that names are never treated as HTML
- CodeQL (JavaScript, workflows; extended queries, default setup), Semgrep (PHP, JavaScript, secrets), zizmor (workflow security)
- `vendor/WebAuthn` compared byte for byte with the upstream release it claims to be
- Dependency review on pull requests, `composer audit` and `npm audit`; Dependabot keeps actions and test
  dependencies current, and a weekly run reports a newer WebAuthn release

Pull requests run the full suite once their author is a code owner (`.github/CODEOWNERS`) or Dependabot, or a maintainer
has added the `automation-approved` label since the last push; Semgrep and CodeQL, which only read the code,
run on every pull request. Workflow runs from outside contributors also need a maintainer's approval. Pull requests opened and last pushed
by the maintainer are approved automatically (`auto-approve.yml`).

Each workflow ends in one gate job (`Tests`, `Security`) that passes only if all of its jobs did;
those are the checks the `main` ruleset requires, and `scripts/check-gates.sh` keeps every job behind them.

On `main` and `dev`, the tests are not rerun: they passed on the pull request. Pushes run coverage (the baseline
pull requests are compared with), and on `main` the security checks; the weekly run repeats those and the
dependency audits. The Release workflow builds the archive on each merge into `dev` (a pre-release) or `main`
(a release). Only the release job can push to `main` and `dev` without a pull request: it holds the release deploy
key, the one bypass of the branch ruleset, in the `release` environment, which runs only for `main`, and it
pushes nothing but the version in `config.json` and the merge of that release back into `dev`.
