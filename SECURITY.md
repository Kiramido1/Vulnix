# Security policy

## Reporting a vulnerability in Vulnix

Please report it privately through the repository's **Security → Report a vulnerability** form
(GitHub private vulnerability reporting). Do not open a public issue for it. Include the Vulnix
version (`vulnix --version`), your operating system, and the smallest input that shows the problem.

Things we especially want to hear about:

- a scan that reads or sends something outside the authorized root or the authorized hosts;
- a secret value appearing in a report, a log, the audit trail or a request to the AI provider;
- model output that makes Vulnix run an operation outside its capability allowlist;
- a crafted project file that makes a scanner execute code or hang.

## Responsible use

Vulnix is for systems you own or are explicitly authorized to test. It performs no exploitation:
live checks use safe HTTP methods, and host audits are read-only. Reports describe weaknesses in
your own systems, so treat `vulnix-reports/` and the data directory as sensitive.

The design is described in `docs/SECURITY_MODEL.md` and `docs/AI_SECURITY_BOUNDARIES.md`.
