# Security Policy

## Supported Versions

Only the latest version on the default branch is considered supported for security fixes.

## Reporting a Vulnerability

Please do not open public issues for sensitive vulnerabilities.

Report privately with:

- vulnerability type and impact,
- affected endpoint/page/module,
- reproduction steps,
- proof of concept (minimal),
- suggested mitigation (if available).

Preferred contact:

- Repository owner: Olivier Robert
- GitHub account: `Brainfeed-1996`

If you need encrypted exchange, request a secure channel first in a private message.

## Response Targets

- Acknowledgment target: within 72 hours
- Initial triage target: within 7 business days
- Fix timeline depends on severity and exploitability

## Scope

In scope:

- authentication/authorization bypass,
- tenant isolation failures,
- sensitive data exposure,
- remote code execution / injection,
- insecure defaults leading to production risk.

Out of scope:

- findings requiring local machine compromise first,
- social engineering against maintainers,
- denial-of-service via unrealistic infrastructure assumptions.

## Disclosure

After a fix is available, responsible disclosure can be coordinated with the maintainer.
