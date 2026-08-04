package authority

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/systeampl/dnsops/internal/dnsquery"
	"github.com/systeampl/dnsops/internal/reportcontract"
)

type ResolverResult struct {
	Resolver string   `json:"resolver" yaml:"resolver"`
	Values   []string `json:"values,omitempty" yaml:"values,omitempty"`
	Error    string   `json:"error,omitempty" yaml:"error,omitempty"`
	Matches  bool     `json:"matches" yaml:"matches"`
}

type AuthorityResult struct {
	Nameserver string   `json:"nameserver" yaml:"nameserver"`
	Values     []string `json:"values,omitempty" yaml:"values,omitempty"`
	Error      string   `json:"error,omitempty" yaml:"error,omitempty"`
	Matches    bool     `json:"matches" yaml:"matches"`
}

type Report struct {
	SchemaVersion  string            `json:"schema_version" yaml:"schema_version"`
	Name           string            `json:"name" yaml:"name"`
	Type           string            `json:"type" yaml:"type"`
	Zone           string            `json:"zone" yaml:"zone"`
	Expected       []string          `json:"expected" yaml:"expected"`
	AuthConsistent bool              `json:"auth_consistent" yaml:"auth_consistent"`
	Authoritative  []AuthorityResult `json:"authoritative" yaml:"authoritative"`
	Resolvers      []ResolverResult  `json:"resolvers" yaml:"resolvers"`
	HealthyAuth    int               `json:"healthy_authoritative" yaml:"healthy_authoritative"`
	TotalAuth      int               `json:"total_authoritative" yaml:"total_authoritative"`
	HealthyRec     int               `json:"healthy_recursive" yaml:"healthy_recursive"`
	TotalRec       int               `json:"total_recursive" yaml:"total_recursive"`
}

func Run(ctx context.Context, discoveryResolver string, resolvers []string, name, rrType string) (Report, error) {
	zone, nss, err := discoverZone(ctx, discoveryResolver, name)
	if err != nil {
		return Report{}, err
	}
	report := Report{
		SchemaVersion: reportcontract.SchemaVersion,
		Name:          name,
		Type:          strings.ToUpper(rrType),
		Zone:          zone,
		Resolvers:     make([]ResolverResult, len(resolvers)),
		Authoritative: make([]AuthorityResult, len(nss)),
	}
	var wg sync.WaitGroup
	for i, ns := range nss {
		wg.Add(1)
		go func(i int, ns string) {
			defer wg.Done()
			res, err := dnsquery.Query(ctx, ns, name, rrType)
			row := AuthorityResult{Nameserver: dnsquery.NormalizeResolver(ns)}
			if err != nil {
				row.Error = err.Error()
			} else {
				row.Values = res.Values
			}
			report.Authoritative[i] = row
		}(i, ns)
	}
	wg.Wait()
	successfulAuth := make([][]string, 0, len(nss))
	for _, row := range report.Authoritative {
		if row.Error == "" {
			successfulAuth = append(successfulAuth, row.Values)
		}
	}
	report.Expected = majorityValues(successfulAuth)
	report.AuthConsistent = authConsistent(successfulAuth, report.Expected)
	for i := range report.Authoritative {
		if report.Authoritative[i].Error == "" && slices.Equal(report.Authoritative[i].Values, report.Expected) {
			report.Authoritative[i].Matches = true
			report.HealthyAuth++
		}
	}
	report.TotalAuth = len(report.Authoritative)
	for i, resolver := range resolvers {
		wg.Add(1)
		go func(i int, resolver string) {
			defer wg.Done()
			res, err := dnsquery.Query(ctx, resolver, name, rrType)
			row := ResolverResult{Resolver: dnsquery.NormalizeResolver(resolver)}
			if err != nil {
				row.Error = err.Error()
			} else {
				row.Values = res.Values
				row.Matches = slices.Equal(res.Values, report.Expected)
			}
			report.Resolvers[i] = row
		}(i, resolver)
	}
	wg.Wait()
	for _, row := range report.Resolvers {
		if row.Matches {
			report.HealthyRec++
		}
	}
	report.TotalRec = len(report.Resolvers)
	return report, nil
}

func discoverZone(ctx context.Context, resolver, name string) (string, []string, error) {
	for _, zone := range zoneCandidates(name) {
		res, err := dnsquery.Query(ctx, resolver, zone, "NS")
		if err == nil && len(res.Values) > 0 {
			return zone, res.Values, nil
		}
	}
	return "", nil, fmt.Errorf("could not discover authoritative NS for %s", name)
}

func zoneCandidates(name string) []string {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil
	}
	parts := strings.Split(name, ".")
	if len(parts) < 2 {
		return nil
	}
	out := make([]string, 0, len(parts))
	for i := 0; i < len(parts)-1; i++ {
		out = append(out, strings.Join(parts[i:], "."))
	}
	return out
}

func majorityValues(results [][]string) []string {
	type bucket struct {
		values []string
		count  int
	}
	var buckets []bucket
	for _, values := range results {
		found := false
		for i := range buckets {
			if slices.Equal(buckets[i].values, values) {
				buckets[i].count++
				found = true
				break
			}
		}
		if !found {
			copied := append([]string(nil), values...)
			buckets = append(buckets, bucket{values: copied, count: 1})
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
	return best.values
}

func authConsistent(results [][]string, expected []string) bool {
	if len(results) == 0 {
		return false
	}
	for _, values := range results {
		if !slices.Equal(values, expected) {
			return false
		}
	}
	return true
}
