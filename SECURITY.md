# Reporting a vulnerability

Please [report vulnerabilities in `wpa_core` privately on GitHub](https://github.com/reanimus/wpa_core/security/advisories/new).
Keep security reports out of public issues and pull requests.

**Issues introduced by the port.** We will fix vulnerabilities introduced
by our changes to Fuchsia code or by code written specifically for
`wpa_core`. Reporting these issues here is sufficient.

**Issues shared with Fuchsia.** If the vulnerability also affects upstream
Fuchsia, please [notify Fuchsia Security](https://fuchsia.dev/fuchsia-src/contribute/report-security-issue)
as well. We will share the technical details privately with the upstream
Fuchsia maintainers. If you have a Fuchsia report ID, please include it
in your GitHub report so we can coordinate.

Include the affected `wpa_core` version or commit, the security impact
and steps to reproduce the issue. Please omit real credentials, keys
and identifying network details.
