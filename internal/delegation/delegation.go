package delegation

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/systeampl/dnsops/internal/dnsquery"
	"github.com/systeampl/dnsops/internal/rawdns"
	"github.com/systeampl/dnsops/internal/reportcontract"
)

var dnsqueryQuery = dnsquery.Query

type NSCheck struct {
	Nameserver    string              `json:"nameserver" yaml:"nameserver"`
	NS            []string            `json:"ns,omitempty" yaml:"ns,omitempty"`
	SOA           *rawdns.SOAResult   `json:"soa,omitempty" yaml:"soa,omitempty"`
	Glue          []string            `json:"glue,omitempty" yaml:"glue,omitempty"`
	GlueByNS      map[string][]string `json:"glue_by_ns,omitempty" yaml:"glue_by_ns,omitempty"`
	GlueExpected  bool                `json:"glue_expected,omitempty" yaml:"glue_expected,omitempty"`
	GlueMissing   bool                `json:"glue_missing,omitempty" yaml:"glue_missing,omitempty"`
	PossibleLame  bool                `json:"possible_lame,omitempty" yaml:"possible_lame,omitempty"`
	AddressErrors []string            `json:"address_errors,omitempty" yaml:"address_errors,omitempty"`
	LameReasons   []string            `json:"lame_reasons,omitempty" yaml:"lame_reasons,omitempty"`
	Error         string              `json:"error,omitempty" yaml:"error,omitempty"`
}

type Report struct {
	SchemaVersion              string    `json:"schema_version" yaml:"schema_version"`
	Zone                       string    `json:"zone" yaml:"zone"`
	DiscoveryResolver          string    `json:"discovery_resolver" yaml:"discovery_resolver"`
	ParentZone                 string    `json:"parent_zone,omitempty" yaml:"parent_zone,omitempty"`
	ParentNS                   []string  `json:"parent_ns,omitempty" yaml:"parent_ns,omitempty"`
	ParentChecks               []NSCheck `json:"parent_checks,omitempty" yaml:"parent_checks,omitempty"`
	ParentDelegation           []string  `json:"parent_delegation,omitempty" yaml:"parent_delegation,omitempty"`
	ChildApexNS                []string  `json:"child_apex_ns,omitempty" yaml:"child_apex_ns,omitempty"`
	ChildChecks                []NSCheck `json:"child_checks,omitempty" yaml:"child_checks,omitempty"`
	ParentDelegationConsistent bool      `json:"parent_delegation_consistent" yaml:"parent_delegation_consistent"`
	ParentMatchesChild         bool      `json:"parent_matches_child" yaml:"parent_matches_child"`
	ChildNSConsistent          bool      `json:"child_ns_consistent" yaml:"child_ns_consistent"`
	SOASerialConsistent        bool      `json:"soa_serial_consistent" yaml:"soa_serial_consistent"`
	GlueConsistent             bool      `json:"glue_consistent" yaml:"glue_consistent"`
	PossibleLame               bool      `json:"possible_lame" yaml:"possible_lame"`
}

func Run(ctx context.Context, discoveryResolver, zone string) (Report, error) {
	zone = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
	if zone == "" {
		return Report{}, fmt.Errorf("zone is required")
	}
	parentZone, err := parentZone(zone)
	if err != nil {
		return Report{}, err
	}
	parentApexNS, err := rawdns.Query(ctx, discoveryResolver, parentZone, "NS")
	if err != nil {
		return Report{}, err
	}
	parentResolvers := recordData(parentApexNS)
	report := Report{
		SchemaVersion:     reportcontract.SchemaVersion,
		Zone:              zone,
		DiscoveryResolver: dnsquery.NormalizeResolver(discoveryResolver),
		ParentZone:        parentZone,
		ParentNS:          parentResolvers,
		ParentChecks:      make([]NSCheck, len(parentResolvers)),
	}
	var wg sync.WaitGroup
	for i, ns := range parentResolvers {
		wg.Add(1)
		go func(i int, ns string) {
			defer wg.Done()
			check := NSCheck{Nameserver: ns}
			delegation, err := rawdns.LookupDelegation(ctx, ns, zone)
			if err != nil {
				check.Error = err.Error()
				report.ParentChecks[i] = check
				return
			}
			check.NS = delegation.NS
			check.GlueByNS = delegation.Glue
			for _, delegatedNS := range check.NS {
				check.Glue = append(check.Glue, delegation.Glue[strings.ToLower(delegatedNS)]...)
			}
			check.Glue = sortedUnique(check.Glue)
			report.ParentChecks[i] = check
		}(i, ns)
	}
	wg.Wait()
	report.ParentDelegation = majorityNS(report.ParentChecks)
	report.ParentDelegationConsistent = nsChecksConsistent(report.ParentChecks, report.ParentDelegation)
	report.ChildChecks = make([]NSCheck, len(report.ParentDelegation))
	for i, ns := range report.ParentDelegation {
		wg.Add(1)
		go func(i int, ns string) {
			defer wg.Done()
			check := NSCheck{
				Nameserver:   ns,
				GlueExpected: inBailiwick(zone, ns),
			}
			var glueComplete bool
			check.Glue, glueComplete = glueFor(report.ParentChecks, ns)
			check.GlueMissing = check.GlueExpected && !glueComplete
			check.AddressErrors = nameserverAddressErrors(ctx, discoveryResolver, ns)
			if len(check.AddressErrors) > 0 {
				check.LameReasons = append(check.LameReasons, check.AddressErrors...)
			}
			nsRecords, err := rawdns.Query(ctx, ns, zone, "NS")
			if err != nil {
				check.Error = err.Error()
				check.PossibleLame = true
				check.LameReasons = append(check.LameReasons, "zone NS query failed")
				report.ChildChecks[i] = check
				return
			}
			check.NS = recordData(nsRecords)
			if len(check.NS) == 0 {
				check.PossibleLame = true
				check.LameReasons = append(check.LameReasons, "zone NS query returned no answers")
			}
			soa, err := rawdns.LookupSOA(ctx, ns, zone)
			if err != nil {
				check.Error = err.Error()
				check.PossibleLame = true
				check.LameReasons = append(check.LameReasons, "SOA query failed")
			} else {
				check.SOA = &soa
			}
			if check.GlueMissing {
				check.LameReasons = append(check.LameReasons, "required parent-side glue is missing")
			}
			if addressReachabilityBroken(check.AddressErrors) {
				check.PossibleLame = true
			}
			report.ChildChecks[i] = check
		}(i, ns)
	}
	wg.Wait()
	report.ChildApexNS = majorityNS(report.ChildChecks)
	report.ChildNSConsistent = childNSConsistent(report.ChildChecks)
	report.ParentMatchesChild =
		stringSlicesEqual(sortedCopy(report.ParentDelegation), sortedCopy(report.ChildApexNS))
	report.SOASerialConsistent = soaSerialConsistent(report.ChildChecks)
	report.GlueConsistent = glueConsistent(report.ChildChecks)
	report.PossibleLame = possibleLame(report.ChildChecks)
	return report, nil
}

func parentZone(zone string) (string, error) {
	parts := strings.Split(zone, ".")
	if len(parts) < 2 {
		return "", fmt.Errorf("zone %q has no parent zone", zone)
	}
	return strings.Join(parts[1:], "."), nil
}

func recordData(in []rawdns.Record) []string {
	out := make([]string, 0, len(in))
	for _, r := range in {
		out = append(out, r.Data)
	}
	return out
}

func glueFor(parentChecks []NSCheck, nameserver string) ([]string, bool) {
	nameserver = strings.TrimSuffix(strings.ToLower(nameserver), ".")
	complete := len(parentChecks) > 0
	var out []string
	for _, check := range parentChecks {
		if check.Error != "" || len(check.NS) == 0 {
			complete = false
			continue
		}
		delegated := false
		for _, delegatedNS := range check.NS {
			if strings.TrimSuffix(strings.ToLower(delegatedNS), ".") == nameserver {
				delegated = true
				glue := check.GlueByNS[nameserver]
				if len(glue) == 0 {
					complete = false
				}
				out = append(out, glue...)
				break
			}
		}
		if !delegated {
			complete = false
		}
	}
	return sortedUnique(out), complete
}

func nsChecksConsistent(checks []NSCheck, expected []string) bool {
	if len(checks) == 0 || len(expected) == 0 {
		return false
	}
	expected = sortedCopy(expected)
	for _, check := range checks {
		if check.Error != "" || !stringSlicesEqual(sortedCopy(check.NS), expected) {
			return false
		}
	}
	return true
}

func soaSerialConsistent(checks []NSCheck) bool {
	var serial uint32
	seen := false
	for _, c := range checks {
		if c.SOA == nil {
			continue
		}
		if !seen {
			serial = c.SOA.Serial
			seen = true
			continue
		}
		if c.SOA.Serial != serial {
			return false
		}
	}
	return seen
}

func childNSConsistent(checks []NSCheck) bool {
	var baseline []string
	seen := false
	for _, c := range checks {
		if len(c.NS) == 0 {
			continue
		}
		current := sortedCopy(c.NS)
		if !seen {
			baseline = current
			seen = true
			continue
		}
		if !stringSlicesEqual(baseline, current) {
			return false
		}
	}
	return seen
}

func majorityNS(checks []NSCheck) []string {
	type bucket struct {
		values []string
		count  int
	}
	var buckets []bucket
	for _, c := range checks {
		if len(c.NS) == 0 {
			continue
		}
		current := sortedCopy(c.NS)
		found := false
		for i := range buckets {
			if stringSlicesEqual(buckets[i].values, current) {
				buckets[i].count++
				found = true
				break
			}
		}
		if !found {
			buckets = append(buckets, bucket{values: current, count: 1})
		}
	}
	if len(buckets) == 0 {
		return nil
	}
	best := buckets[0]
	for _, b := range buckets[1:] {
		if b.count > best.count {
			best = b
		}
	}
	return append([]string(nil), best.values...)
}

func inBailiwick(zone, nameserver string) bool {
	zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	nameserver = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(nameserver)), ".")
	return nameserver == zone || strings.HasSuffix(nameserver, "."+zone)
}

func sortedUnique(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := append([]string(nil), in...)
	sort.Strings(out)
	j := 1
	for i := 1; i < len(out); i++ {
		if out[i] != out[i-1] {
			out[j] = out[i]
			j++
		}
	}
	return out[:j]
}

func glueConsistent(checks []NSCheck) bool {
	for _, c := range checks {
		if c.GlueMissing {
			return false
		}
	}
	return true
}

func possibleLame(checks []NSCheck) bool {
	for _, c := range checks {
		if c.PossibleLame {
			return true
		}
	}
	return false
}

func nameserverAddressErrors(ctx context.Context, resolver, nameserver string) []string {
	var errs []string
	aRes, aErr := dnsqueryQuery(ctx, resolver, nameserver, "A")
	aaaaRes, aaaaErr := dnsqueryQuery(ctx, resolver, nameserver, "AAAA")
	if aErr != nil {
		errs = append(errs, "A lookup failed: "+aErr.Error())
	}
	if aaaaErr != nil {
		errs = append(errs, "AAAA lookup failed: "+aaaaErr.Error())
	}
	aOK := aErr == nil && len(aRes.Values) > 0
	aaaaOK := aaaaErr == nil && len(aaaaRes.Values) > 0
	if !aOK && !aaaaOK && aErr == nil && aaaaErr == nil {
		errs = append(errs, "no A/AAAA address records found for nameserver")
	}
	return errs
}

func addressReachabilityBroken(errs []string) bool {
	if len(errs) == 0 {
		return false
	}
	for _, err := range errs {
		if strings.Contains(err, "no A/AAAA address records found for nameserver") {
			return true
		}
	}
	aFailed := false
	aaaaFailed := false
	for _, err := range errs {
		if strings.HasPrefix(err, "A lookup failed:") {
			aFailed = true
		}
		if strings.HasPrefix(err, "AAAA lookup failed:") {
			aaaaFailed = true
		}
	}
	return aFailed && aaaaFailed
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
