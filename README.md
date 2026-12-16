# Passkeys for Blesta

Sign in to the Blesta client and staff portals with a passkey (WebAuthn).

> **Status: early.** The WebAuthn checks, sign-in rules and database queries have automated tests, but the plugin
> has not yet been run end to end inside a live Blesta, and it has not had an independent security review. Try it
> on a staging install first.

## What it does

- Adds "Sign in with a passkey" to the client and staff login pages.
- Adds passkey setup to the Two Factor Authentication part of your account form, in both portals.
- A passkey replaces the password **and** the one-time password, so user verification (fingerprint, face or PIN)
  is always required. Password login is unchanged.
- Adding a passkey asks for the current password (and one-time password, if enabled) again.
- Adds "Verify with a passkey" to the staff portal's superuser mode (Blesta's step-up check before company and
  system settings), beside Blesta's own password or one-time password prompt. Only the signed-in staff member's
  own passkeys are accepted, failures count toward the login lockout, and access lasts as long as Blesta's
  (`Blesta.session_ttl`).

## Requirements

Blesta 6.0 (written against 6.0.6), PHP 8, and HTTPS. Passkeys are bound to the company's hostname as set in
Blesta, so the portals must be visited on that hostname.

## Install

Download the zip from [Releases](https://github.com/subtato/blesta-passkeys/releases) and unzip it into your Blesta
root directory, or clone:

```sh
cd /path/to/blesta/plugins
git clone https://github.com/subtato/blesta-passkeys passkeys
```

Then install **Passkeys** under Settings > Plugins.

## Worth knowing

- Blesta has no hook for other sign-in methods, so the plugin builds the session itself, mirroring Blesta's own
  login (`lib/PasskeyAccess.php`, `controllers/main.php`). Recheck it after upgrading Blesta.
- Changing or resetting a password does **not** remove passkeys. If an account is compromised, remove them in your
  account settings (or delete the user's rows from the `passkeys` table).
- No email is sent when a passkey is added.
- Login captchas do not apply to passkey sign-in. Failed attempts count toward Blesta's login lockout.

## Tests

```sh
tests/run.sh                                  # PHP tests (needs Docker); PHP=8.1 tests/run.sh for another version
scripts/php-versions.sh                       # the PHP versions CI tests
BLESTA=/path/to/unpacked/blesta tests/run.sh  # with Blesta's own copy of its database library
npm ci --prefix tests && node tests/ui.js     # browser script
scripts/check-vendor.sh                       # vendor/WebAuthn is the unmodified upstream release
```

## Security

See [SECURITY.md](SECURITY.md) for reporting a vulnerability and for what is checked on every change.

## Releasing

Merging into `main` releases. The version is the last release's, bumped by the highest `release:major`,
`release:minor` or `release:patch` label on the pull requests merged since (a patch release when none has one).
The Release workflow commits it to `config.json`, tags and pushes it, publishes the zip, and merges the release
back into `dev`. Merging into `dev` publishes a pre-release, `v<next version>-dev.<count>.<commit>`, with its zip.
Neither happens when nothing that ships changed. `VERSION=1.2.3 scripts/package.sh` builds a zip locally with
that version in its `config.json`; the version committed in `config.json` otherwise only matters to releases.

## Licenses

GPL-3.0 (see `LICENSE`). Includes [lbuchs/WebAuthn](https://github.com/lbuchs/WebAuthn) 2.2.0, MIT licensed, in
`vendor/WebAuthn`. Blesta itself is commercial software and is not included.
