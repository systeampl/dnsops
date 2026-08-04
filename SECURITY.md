# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's security
advisory form for this repository. Do not open a public issue containing
secrets, exploit details, private DNS data, or affected infrastructure.

Include the affected `dnsops` version or commit, operating system,
reproduction steps, impact, and any suggested mitigation. Reports will be
acknowledged and triaged as soon as practical.

## Operational guidance

- Treat zone specifications, resolver addresses, RDAP data, and generated
  reports as operational data.
- Review targets before enabling live, repeated, or high-volume checks.
- Keep `dnsops` and its Go toolchain updated; CI runs `govulncheck` on every
  change.
