# Security Policy

## Reporting a vulnerability

Please report security issues **privately** — do not open a public issue
with exploit details. Use GitHub's private vulnerability reporting on
<https://github.com/RMDxRambod/RMD-Panel> if available, or contact the
maintainer through the repository.

Include: affected version/commit, impact, and a minimal reproduction.
Please do not include real credentials, tokens or user data.

## Scope notes

- Node management is outbound-only; join codes are one-time and short-lived.
- Reseller isolation, allowed plans/nodes and IP caps are enforced
  server-side.
- Imported subscription themes are sanitized and their JavaScript is not
  executed.
- Installers verify pinned SHA-256 checksums of release binaries.

See [docs/SECURITY.md](docs/SECURITY.md) for the longer threat model and
hardening checklist.
