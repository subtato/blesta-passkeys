PASSKEYS FOR BLESTA

Sign in to the Blesta client and staff portals with a passkey (WebAuthn).

- Adds "Sign in with a passkey" to the client and staff login pages.
- Adds passkey setup to the Two Factor Authentication part of your account form,
  in both portals.
- A passkey replaces the password and the one-time password, so user verification
  (fingerprint, face or PIN) is always required. Password login is unchanged.

Status: early. The plugin has automated tests but no independent security review.
Try it on a staging install first.

Worth knowing
- Changing or resetting a password does not remove passkeys.
- No email is sent when a passkey is added.
- Login captchas do not apply to passkey sign-in. Failed attempts count toward
  Blesta's login lockout.

Source and issues: https://github.com/subtato/blesta-passkeys
License: GPL-3.0 (LICENSE.txt). Includes lbuchs/WebAuthn (MIT), see vendor/WebAuthn.
Blesta itself is commercial software and is not included.
