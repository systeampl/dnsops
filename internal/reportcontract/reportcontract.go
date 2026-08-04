// Package reportcontract defines the machine-readable contract shared by the
// dnsops command implementations and the supported public Go package.
package reportcontract

const (
	SchemaVersion    = "dnsops.report.v1"
	SeverityInfo     = "info"
	SeverityWarn     = "warn"
	SeverityCritical = "critical"
	SeverityError    = "error"
)
