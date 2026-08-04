// Package dnsops exposes the supported, versioned DNS checking engine.
//
// Consumers should use this package instead of packages below internal. New
// fields may be added within a schema version; breaking changes increment the
// major component of SchemaVersion.
package dnsops

import (
	"context"
	"net/http"
	"strings"

	"github.com/systeampl/dnsops/internal/authority"
	"github.com/systeampl/dnsops/internal/compare"
	"github.com/systeampl/dnsops/internal/delegation"
	"github.com/systeampl/dnsops/internal/dnsaddr"
	"github.com/systeampl/dnsops/internal/dnsquery"
	"github.com/systeampl/dnsops/internal/dnssec"
	"github.com/systeampl/dnsops/internal/expiry"
	"github.com/systeampl/dnsops/internal/mailcheck"
	"github.com/systeampl/dnsops/internal/propagation"
	"github.com/systeampl/dnsops/internal/rawdns"
	"github.com/systeampl/dnsops/internal/reportcontract"
	"github.com/systeampl/dnsops/internal/verify"
)

const (
	SchemaVersion    = reportcontract.SchemaVersion
	SeverityInfo     = reportcontract.SeverityInfo
	SeverityWarn     = reportcontract.SeverityWarn
	SeverityCritical = reportcontract.SeverityCritical
	SeverityError    = reportcontract.SeverityError
)

type (
	LookupReport              = dnsquery.Result
	Record                    = rawdns.Record
	SOAResult                 = rawdns.SOAResult
	DNSSECReport              = dnssec.Report
	ExpiryReport              = expiry.Report
	MailFinding               = mailcheck.Finding
	MailDKIMRow               = mailcheck.DKIMRow
	MailReport                = mailcheck.Report
	PropagationResolverResult = propagation.ResolverResult
	PropagationReport         = propagation.Report
	CompareResolverResult     = compare.ResolverResult
	CompareReport             = compare.Report
	AuthorityResolverResult   = authority.ResolverResult
	AuthorityResult           = authority.AuthorityResult
	AuthorityReport           = authority.Report
	DelegationNSCheck         = delegation.NSCheck
	DelegationReport          = delegation.Report
	VerifySpec                = verify.Spec
	VerifyCheck               = verify.Check
	VerifyCheckResult         = verify.CheckResult
	VerifyReport              = verify.Report
)

// RawLookupReport is the versioned facade for TTL-aware DNS answers.
type RawLookupReport struct {
	SchemaVersion string   `json:"schema_version" yaml:"schema_version"`
	Name          string   `json:"name" yaml:"name"`
	Type          string   `json:"type" yaml:"type"`
	Resolver      string   `json:"resolver" yaml:"resolver"`
	Answers       []Record `json:"answers" yaml:"answers"`
}

// SOAReport is the versioned facade for an SOA lookup.
type SOAReport struct {
	SchemaVersion string    `json:"schema_version" yaml:"schema_version"`
	Resolver      string    `json:"resolver" yaml:"resolver"`
	SOA           SOAResult `json:"soa" yaml:"soa"`
}

// RawDelegationReport is the versioned facade for parent NS and glue data.
type RawDelegationReport struct {
	SchemaVersion string              `json:"schema_version" yaml:"schema_version"`
	Resolver      string              `json:"resolver" yaml:"resolver"`
	Zone          string              `json:"zone" yaml:"zone"`
	NS            []string            `json:"ns" yaml:"ns"`
	Glue          map[string][]string `json:"glue,omitempty" yaml:"glue,omitempty"`
}

// Lookup resolves one supported high-level record type.
func Lookup(ctx context.Context, resolver, name, recordType string) (LookupReport, error) {
	return dnsquery.Query(ctx, resolver, name, recordType)
}

// LookupRaw resolves any record type supported by the raw DNS engine and
// preserves TTL values.
func LookupRaw(ctx context.Context, resolver, name, recordType string) (RawLookupReport, error) {
	records, err := rawdns.Query(ctx, resolver, name, recordType)
	if err != nil {
		return RawLookupReport{}, err
	}
	return RawLookupReport{
		SchemaVersion: SchemaVersion,
		Name:          strings.TrimSpace(name),
		Type:          strings.ToUpper(strings.TrimSpace(recordType)),
		Resolver:      dnsquery.NormalizeResolver(resolver),
		Answers:       records,
	}, nil
}

// LookupSOA returns SOA timing and serial information for a zone.
func LookupSOA(ctx context.Context, resolver, zone string) (SOAReport, error) {
	soa, err := rawdns.LookupSOA(ctx, resolver, zone)
	if err != nil {
		return SOAReport{}, err
	}
	return SOAReport{
		SchemaVersion: SchemaVersion,
		Resolver:      dnsquery.NormalizeResolver(resolver),
		SOA:           soa,
	}, nil
}

// LookupDelegation returns parent NS and glue data without performing the
// deeper consistency checks exposed by CheckDelegation.
func LookupDelegation(ctx context.Context, resolver, zone string) (RawDelegationReport, error) {
	result, err := rawdns.LookupDelegation(ctx, resolver, zone)
	if err != nil {
		return RawDelegationReport{}, err
	}
	return RawDelegationReport{
		SchemaVersion: SchemaVersion,
		Resolver:      dnsquery.NormalizeResolver(resolver),
		Zone:          strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), "."),
		NS:            result.NS,
		Glue:          result.Glue,
	}, nil
}

// CheckDNSSEC evaluates the child DNSKEY and parent DS relationship.
func CheckDNSSEC(ctx context.Context, resolver, domain string) (DNSSECReport, error) {
	return dnssec.Run(ctx, resolver, domain)
}

// CheckExpiry queries RDAP and classifies domain expiry thresholds.
func CheckExpiry(ctx context.Context, client *http.Client, domain string, warnDays, criticalDays int) (ExpiryReport, error) {
	return expiry.Lookup(ctx, client, domain, warnDays, criticalDays)
}

// CheckMail evaluates DNS-level MX, SPF, DKIM, DMARC, and MTA-STS presence.
// For deeper mail protocol and policy checks use the mailops module.
func CheckMail(ctx context.Context, resolver, domain string, selectors []string) MailReport {
	return mailcheck.Run(ctx, resolver, domain, selectors)
}

// CheckPropagation compares answers across recursive resolvers.
func CheckPropagation(ctx context.Context, resolvers []string, name, recordType string) PropagationReport {
	return propagation.Run(ctx, resolvers, name, recordType)
}

// Compare checks resolvers against one explicit baseline resolver.
func Compare(ctx context.Context, baseline string, resolvers []string, name, recordType string) (CompareReport, error) {
	return compare.Run(ctx, baseline, resolvers, name, recordType)
}

// CheckAuthority compares authoritative and recursive resolver answers.
func CheckAuthority(ctx context.Context, discoveryResolver string, resolvers []string, name, recordType string) (AuthorityReport, error) {
	return authority.Run(ctx, discoveryResolver, resolvers, name, recordType)
}

// CheckDelegation evaluates parent/child NS consistency, SOA serials, glue,
// reachability, and possible lame delegation signals.
func CheckDelegation(ctx context.Context, discoveryResolver, zone string) (DelegationReport, error) {
	return delegation.Run(ctx, discoveryResolver, zone)
}

// LoadVerifySpec loads and strictly validates an expected-state specification.
func LoadVerifySpec(path string) (VerifySpec, error) {
	return verify.Load(path)
}

// Verify evaluates an already loaded expected-state specification.
func Verify(ctx context.Context, resolver, file string, spec VerifySpec) VerifyReport {
	return verify.Run(ctx, resolver, file, spec)
}

// SupportedRecordTypes returns record types supported by Lookup.
func SupportedRecordTypes() []string {
	return dnsquery.SupportedTypes()
}

// NormalizeResolver normalizes a valid resolver to host:port form. Invalid
// input is returned trimmed for compatibility with CLI rendering.
func NormalizeResolver(resolver string) string {
	return dnsquery.NormalizeResolver(resolver)
}

// ValidateResolver validates and normalizes a resolver to host:port form.
func ValidateResolver(resolver string) (string, error) {
	return dnsaddr.Normalize(resolver)
}

// AvailableResolverProfiles returns the built-in propagation profile names.
func AvailableResolverProfiles() []string {
	return propagation.AvailableProfiles()
}

// ResolversForProfiles expands built-in propagation profiles.
func ResolversForProfiles(profiles []string) ([]string, error) {
	return propagation.ResolversForProfiles(profiles)
}
