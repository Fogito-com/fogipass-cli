# FogiPass CLI Security Review

## 1.1.1 Review, 16 December 2026

Reviewed the public CLI at 1.1.0 (`09917f6`) using synthetic credentials.
Severity reflects potential impact and the conditions required, not evidence
of exploitation. The fixes apply to the CLI, not to the underlying operating
system, trusted programs or FogiPass server. No production vault data or
active credentials were used. This is not an independent penetration test.

| Severity | Finding and conditions | Fix |
| --- | --- | --- |
| High | With Node child-process debugging enabled, running a program with injected credentials printed the values to stderr. Logs could retain them. Reproduced with a synthetic marker. | Refuse unsafe Node process or HTTP tracing and disabled TLS verification before keychain access. Check again at child launch. |
| Medium | Raw values from a vault item, including one shared by a different user, could send control sequences to an interactive terminal. | Reject unsafe terminal controls and directional overrides on a TTY. Preserve escaped JSON and exact raw pipes. |
| Medium | Logout could report success after an ambiguous response or silent keychain deletion failure. The legacy client treated every HTTP 401 as revocation. | Require an explicit success acknowledgement or confirmed expiry, recheck which connection is stored and verify deletion. Keep the local pairing on an uncertain server result. |
| Medium | Cancellation or timeout during approval redemption or keychain writes could leave a usable connection after a cancelled login. A malformed approval could also leave a grant behind. | Let an in-flight poll finish within its timeout. Recheck cancellation and deadlines around storage, and attempt revocation only for tokens bound to this device request. Warn if cleanup cannot be confirmed. |
| Medium | Additional runtime-control environment variables could cause an interpreter to process a vault value as startup options or print it to logs. | Reject additional interpreter options, library paths and logging controls before reading the requested fields. This is not a sandbox. |
| Low | Incomplete timestamps, changed approval lifetimes and some non-string authorization fields could pass validation. | Require correctly typed codes and a bound grant. Require explicit null or a valid timestamp with time zone. Compare the scope and expiry reported by status to the saved approval. |
| Low | A completed secret or TOTP read could still be printed after cancellation. | Check cancellation again immediately before writing the result. |
| Low | Reading two different fields of the same item could mix revisions if the item changed between reads. | Pin the first revision per item within each run. Each field still requires a server-authorized reveal. A conflict prevents launch. Two fields now use three calls instead of four. |

### Verification

All 77 Node tests passed on macOS with Node 24 and 25. The 17 legacy Python
tests also passed. Python is excluded from npm. Native macOS Keychain
write/read/delete and the pre-login probe passed using disposable entries.
The nine-file npm allowlist, isolated global install, native module import and
offline npx execution from the package passed with install scripts disabled.
Full and production npm audits reported no known dependency vulnerabilities.
The unpacked npm tarball passed a secret scan.

### Operational limits

- Disable tracing in the parent shell, package manager and child programs.
  If previous debug logs captured values, restrict those logs and rotate the
  affected credentials. Normal use did not require debug logging.
- Do not forward raw pipes to an interactive terminal. Only inject secrets
  into programs you trust. A receiving process can retain or log them.
- Keychain updates across processes are not atomic. Run one login or logout
  per environment at a time. If the approval response is lost, the process is
  forcibly stopped or automatic revocation fails, review **FogiPass Settings >
  Authorized connections** and revoke any unused approval there.
- No live pairing, hosted jobs, Windows or Linux native keychain tests, or
  registry publication were part of this review.
