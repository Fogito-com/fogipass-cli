# Security

## Reporting a vulnerability

Use GitHub's **Report a vulnerability** action on this repository's Security tab:

https://github.com/Fogito-com/fogipass-cli/security/advisories/new

Do not report security vulnerabilities through public issues. Do not include live
credentials, vault data, personal information or authorization codes in reports.
Use synthetic examples and revoke any credentials exposed during investigation.

## Security model

FogiPass uses server-managed encryption, not zero-knowledge encryption. The CLI
receives a scoped, revocable connection credential after explicit browser approval.
It stores that credential in the native OS keychain, not a configuration file.
Search and metadata commands do not return secret fields. Retrieving a secret or
TOTP code requires an explicit command and live server-side authorization.

New browser approvals last until revoked. Only an explicit `expires_at: null`
indicates an approval without a fixed expiry. Existing dated connections keep
their original deadline. Neither persistent approval nor refreshing the backing
Fogito session extends a pending login code or TOTP, changes scope, or permits
offline access.

Authentication failures stop the command. For `authentication_required`, the
pairing stays in the keychain. The same owner must sign in to the same company
on the web and use **FogiPass Settings > Authorized connections > Refresh session**.
The CLI cannot refresh a session. An expired or revoked approval
(`connection_expired`) requires a new browser approval.

The CLI is read-only. Authorize only connections you initiated, use the narrowest
scope and revoke connections you no longer need. Never run untrusted programs with
secrets provided by `fogipass run`, and remember that output from `--raw` is plaintext.

The CLI advertises support for incoming shares, but only explicit browser
approval selects the `shared` scope. It includes your items and incoming
read-only shares, not company-wide access. Existing approvals do not expand.
In this scope, missing or non-boolean item `can_manage` values stop the command
before the affected item can be revealed. The derived `shared_read_only` flag
is informational; neither flag authorizes a read or a write. The server checks
access again at reveal time. Revocation cannot recall values already returned.
No recipient lists, sharing controls or passkey operations are exposed.

The npm client requires a native keychain, explicitly selecting Secret Service on
Linux and rejecting native-library override/WASI environment flags. It does not
read the legacy Python client's credentials. No plaintext configuration, token
environment variable, installation script or browser session export is used.
Only fixed production/DEV HTTPS origins are allowed; redirects are rejected,
responses are size/time bounded and error output does not echo server/native errors.
Metadata output also uses a client-side field allowlist. Keychain writes are read
back before login succeeds. If login fails or is cancelled after receiving a
valid device-bound token, the CLI attempts to revoke it. An in-flight poll
may take up to 30 seconds to finish before cleanup. If the response is lost
or revocation cannot be confirmed, check Authorized connections in Settings
and revoke the unused approval. Logout requires a positive server result or
confirmed expiry and checks keychain deletion before reporting success.

Run only one login/logout operation per environment at a time. A login rechecks
the keychain after browser approval, but OS keychain reads and writes are not an
atomic cross-process transaction. Review Authorized connections after interrupted
or overlapping approvals. No persistent token lock file or local vault is created.

Temporary references used by `run` are cleared after success or failure. JavaScript
strings cannot be reliably zeroized; this is not a promise of immediate memory
erasure. Cancellation stops the direct child, not detached descendants. Secret
output is always deliberate, including JSON output from `get --field` and `totp`,
not only `--raw`. The recipient process is responsible for its own output handling.
The CLI rejects known unsafe Node tracing modes, but cannot stop a wrapper,
package manager or child process from logging its environment. Disable tracing
before starting any of them. A raw pipe is not sanitized; do not forward it
to a terminal. If a debug log captured secrets, restrict access to the log
and rotate the affected credentials.

The npm package has an explicit file allowlist. Runtime dependency versions are
pinned. Publication is manual initially; the subsequent GitHub workflow uses OIDC,
an exact version check and an npm environment approval gate configured by the owner.
These measures do not protect against a compromised OS, Node runtime, trusted
dependency or application server, and are not an independent security audit.

## Contributing safely

Never commit passwords, connection tokens, real vault exports, customer data,
environment files or keychain exports. Tests must use synthetic fixtures. Scan all
proposed commits for secrets before pushing; ignore rules alone are not protection.
Test changes using an isolated environment without production credentials.
