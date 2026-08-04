# Changelog

All notable user-facing changes to `dnsops` are documented here. The project
uses semantic versioning once tagged releases begin.

## Unreleased

### Added

- `version` and `--version` with machine-readable build metadata
- YAML output for `soa` and `delegations`
- atomic HTML verify reports and tested OTLP/HTTP metrics export
- bounded, order-preserving batch execution with per-target deadlines
- strict DNS specification and application configuration parsing
- cross-platform release archives and checksums through GoReleaser
- supported, versioned Go engine at `pkg/dnsops`
- `schema_version` on reusable machine-readable DNS reports
- scheduled live integration coverage for the public lookup and DNSSEC API

### Changed

- moved the Go module and repository metadata to `github.com/systeampl/dnsops`
- aligned CI, releases, dependency updates, licensing, and build metadata with
  the SysTeam Ops Tools contract
- standardized `version` and `--version` text, JSON, and YAML output
- upgraded the supported toolchain and DNS/network dependencies
- DNS clients retry truncated UDP answers over TCP
- authoritative comparison, delegation checks, and verify checks execute
  independent queries concurrently
- delegation health now includes agreement across all reachable parent
  authoritative nameservers
- YAML schemas consistently use snake_case field names

### Fixed

- watch commands can exit successfully when their final bounded iteration is
  healthy
- large batches no longer share one deadline across every target
- RDAP responses and redirects are bounded and validated
- domain expiration selects the latest expiration event and reports already
  expired partial days correctly
