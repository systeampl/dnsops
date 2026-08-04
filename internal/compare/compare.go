package compare

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/systeampl/dnsops/internal/dnsquery"
	"github.com/systeampl/dnsops/internal/reportcontract"
)

type queryFunc func(ctx context.Context, resolverAddr, name, rrType string) (dnsquery.Result, error)

type ResolverResult struct {
	Resolver string   `json:"resolver" yaml:"resolver"`
	Values   []string `json:"values,omitempty" yaml:"values,omitempty"`
	Error    string   `json:"error,omitempty" yaml:"error,omitempty"`
	Matches  bool     `json:"matches" yaml:"matches"`
}

type Report struct {
	SchemaVersion string           `json:"schema_version" yaml:"schema_version"`
	Name          string           `json:"name" yaml:"name"`
	Type          string           `json:"type" yaml:"type"`
	Baseline      string           `json:"baseline" yaml:"baseline"`
	Expected      []string         `json:"expected" yaml:"expected"`
	Resolvers     []ResolverResult `json:"resolvers" yaml:"resolvers"`
	Healthy       int              `json:"healthy" yaml:"healthy"`
	Total         int              `json:"total" yaml:"total"`
}

func Run(ctx context.Context, baseline string, resolvers []string, name, rrType string) (Report, error) {
	return run(ctx, dnsquery.Query, baseline, resolvers, name, rrType)
}

func run(ctx context.Context, query queryFunc, baseline string, resolvers []string, name, rrType string) (Report, error) {
	base, err := query(ctx, baseline, name, rrType)
	if err != nil {
		return Report{}, err
	}
	out := make([]ResolverResult, len(resolvers))
	var wg sync.WaitGroup
	for i, resolver := range resolvers {
		wg.Add(1)
		go func(i int, resolver string) {
			defer wg.Done()
			res, err := query(ctx, resolver, name, rrType)
			if err != nil {
				out[i] = ResolverResult{Resolver: resolver, Error: err.Error()}
				return
			}
			out[i] = ResolverResult{
				Resolver: resolver,
				Values:   res.Values,
				Matches:  slices.Equal(res.Values, base.Values),
			}
		}(i, resolver)
	}
	wg.Wait()

	healthy := 0
	for _, r := range out {
		if r.Matches {
			healthy++
		}
	}
	return Report{
		SchemaVersion: reportcontract.SchemaVersion,
		Name:          strings.TrimSpace(name),
		Type:          strings.ToUpper(strings.TrimSpace(rrType)),
		Baseline:      base.Resolver,
		Expected:      base.Values,
		Resolvers:     out,
		Healthy:       healthy,
		Total:         len(out),
	}, nil
}
