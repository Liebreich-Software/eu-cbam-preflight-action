# Security Policy

- **100% Zero-Egress & Zero Runtime Dependencies:** Runs purely inside your GitHub runner or local Node.js 20 shell (`0` npm dependencies, `0` outbound network requests).
- **Strict Workspace Path Jail:** Resolves `input-file` and `output-dir` via `fs.realpathSync` and fails closed (`exit 2`) on any path traversal or symlink escape outside `$GITHUB_WORKSPACE`.
- **Injection Neutralization:** CSV outputs neutralize OWASP CWE-1236 formula triggers; XML outputs escape all XML entities.

Report vulnerabilities to `support@liebreichsoftware.com` (48h acknowledgment).
