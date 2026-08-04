package verify

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/systeampl/dnsops/internal/dnsquery"
	"github.com/systeampl/dnsops/internal/rawdns"
	"github.com/systeampl/dnsops/internal/reportcontract"

	"gopkg.in/yaml.v3"
)

type Spec struct {
	Zone   string  `yaml:"zone" json:"zone"`
	Checks []Check `yaml:"checks" json:"checks"`
}

type Check struct {
	Name         string   `yaml:"name" json:"name"`
	Type         string   `yaml:"type" json:"type"`
	Values       []string `yaml:"values" json:"values"`
	Contains     []string `yaml:"contains" json:"contains"`
	Regex        string   `yaml:"regex" json:"regex"`
	MustExist    bool     `yaml:"must_exist" json:"must_exist"`
	MustNotExist bool     `yaml:"must_not_exist" json:"must_not_exist"`
	MinTTL       uint32   `yaml:"min_ttl" json:"min_ttl"`
	MaxTTL       uint32   `yaml:"max_ttl" json:"max_ttl"`
}

type CheckResult struct {
	Name         string   `json:"name" yaml:"name"`
	Type         string   `json:"type" yaml:"type"`
	Actual       []string `json:"actual,omitempty" yaml:"actual,omitempty"`
	Expected     []string `json:"expected,omitempty" yaml:"expected,omitempty"`
	Contains     []string `json:"contains,omitempty" yaml:"contains,omitempty"`
	Regex        string   `json:"regex,omitempty" yaml:"regex,omitempty"`
	MustExist    bool     `json:"must_exist,omitempty" yaml:"must_exist,omitempty"`
	MustNotExist bool     `json:"must_not_exist,omitempty" yaml:"must_not_exist,omitempty"`
	MinTTL       uint32   `json:"min_ttl,omitempty" yaml:"min_ttl,omitempty"`
	MaxTTL       uint32   `json:"max_ttl,omitempty" yaml:"max_ttl,omitempty"`
	ActualTTLs   []uint32 `json:"actual_ttls,omitempty" yaml:"actual_ttls,omitempty"`
	OK           bool     `json:"ok" yaml:"ok"`
	Error        string   `json:"error,omitempty" yaml:"error,omitempty"`
}

type Report struct {
	SchemaVersion string        `json:"schema_version" yaml:"schema_version"`
	File          string        `json:"file" yaml:"file"`
	Resolver      string        `json:"resolver" yaml:"resolver"`
	Zone          string        `json:"zone,omitempty" yaml:"zone,omitempty"`
	Results       []CheckResult `json:"results" yaml:"results"`
	Matched       int           `json:"matched" yaml:"matched"`
	Total         int           `json:"total" yaml:"total"`
	Errors        int           `json:"errors" yaml:"errors"`
}

func Load(path string) (Spec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Spec{}, err
	}
	var spec Spec
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&spec); err != nil {
		return Spec{}, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return Spec{}, fmt.Errorf("spec must contain exactly one YAML document")
		}
		return Spec{}, err
	}
	if len(spec.Checks) == 0 {
		return Spec{}, fmt.Errorf("spec has no checks")
	}
	spec.Zone = strings.TrimSuffix(strings.TrimSpace(spec.Zone), ".")
	for i := range spec.Checks {
		spec.Checks[i].Name = absoluteCheckName(spec.Checks[i].Name, spec.Zone)
		spec.Checks[i].Type = strings.ToUpper(strings.TrimSpace(spec.Checks[i].Type))
		c := spec.Checks[i]
		if err := validateCheck(c); err != nil {
			return Spec{}, fmt.Errorf("checks[%d]: %w", i, err)
		}
	}
	return spec, nil
}

func Run(ctx context.Context, resolver, file string, spec Spec) Report {
	report := Report{
		SchemaVersion: reportcontract.SchemaVersion,
		File:          file,
		Resolver:      dnsquery.NormalizeResolver(resolver),
		Zone:          spec.Zone,
		Results:       make([]CheckResult, len(spec.Checks)),
		Total:         len(spec.Checks),
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, chk := range spec.Checks {
		wg.Add(1)
		go func(i int, chk Check) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			report.Results[i] = runCheck(ctx, resolver, chk)
		}(i, chk)
	}
	wg.Wait()
	for _, row := range report.Results {
		if row.OK {
			report.Matched++
		} else {
			report.Errors++
		}
	}
	return report
}

func runCheck(ctx context.Context, resolver string, chk Check) CheckResult {
	row := CheckResult{
		Name:         chk.Name,
		Type:         strings.ToUpper(chk.Type),
		Expected:     cloneAndSort(chk.Values),
		Contains:     append([]string(nil), chk.Contains...),
		Regex:        chk.Regex,
		MustExist:    chk.MustExist,
		MustNotExist: chk.MustNotExist,
		MinTTL:       chk.MinTTL,
		MaxTTL:       chk.MaxTTL,
	}
	res, err := rawdns.Query(ctx, resolver, chk.Name, chk.Type)
	if err != nil {
		if chk.MustNotExist && isNotFoundErr(err) {
			row.OK = true
			return row
		}
		row.Error = err.Error()
		return row
	}
	row.Actual = recordValues(res)
	row.ActualTTLs = recordTTLs(res)
	if matchCheck(chk, res) {
		row.OK = true
	} else {
		row.Error = mismatchMessage(chk, res)
	}
	return row
}

func validateCheck(c Check) error {
	if strings.TrimSpace(c.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if strings.TrimSpace(c.Type) == "" {
		return fmt.Errorf("type is required")
	}
	if !rawdns.SupportsType(c.Type) {
		return fmt.Errorf("unsupported type %q", c.Type)
	}
	matchers := 0
	if len(c.Values) > 0 {
		matchers++
	}
	if len(c.Contains) > 0 {
		matchers++
		for _, fragment := range c.Contains {
			if fragment == "" {
				return fmt.Errorf("contains fragments must not be empty")
			}
		}
	}
	if strings.TrimSpace(c.Regex) != "" {
		matchers++
		if _, err := regexp.Compile(c.Regex); err != nil {
			return fmt.Errorf("invalid regex: %w", err)
		}
	}
	if c.MustExist {
		matchers++
	}
	if c.MustNotExist {
		matchers++
	}
	if c.MustExist && c.MustNotExist {
		return fmt.Errorf("must_exist and must_not_exist are mutually exclusive")
	}
	if matchers == 0 {
		return fmt.Errorf("one of values, contains, regex, must_exist or must_not_exist is required")
	}
	if len(c.Values) > 0 && (len(c.Contains) > 0 || strings.TrimSpace(c.Regex) != "" || c.MustExist || c.MustNotExist) {
		return fmt.Errorf("values is mutually exclusive with other matchers")
	}
	if len(c.Contains) > 0 && (strings.TrimSpace(c.Regex) != "" || c.MustExist || c.MustNotExist) {
		return fmt.Errorf("contains is mutually exclusive with other matchers")
	}
	if strings.TrimSpace(c.Regex) != "" && (c.MustExist || c.MustNotExist) {
		return fmt.Errorf("regex is mutually exclusive with existence matchers")
	}
	if c.MinTTL > 0 && c.MaxTTL > 0 && c.MinTTL > c.MaxTTL {
		return fmt.Errorf("min_ttl cannot be greater than max_ttl")
	}
	if c.MustNotExist && (c.MinTTL > 0 || c.MaxTTL > 0) {
		return fmt.Errorf("TTL constraints cannot be used with must_not_exist")
	}
	return nil
}

func absoluteCheckName(name, zone string) string {
	name = strings.TrimSpace(name)
	if name == "@" {
		return zone
	}
	if strings.HasSuffix(name, ".") {
		return strings.TrimSuffix(name, ".")
	}
	if zone == "" || name == zone || strings.HasSuffix(strings.ToLower(name), "."+strings.ToLower(zone)) {
		return name
	}
	return name + "." + zone
}

func matchCheck(c Check, actual []rawdns.Record) bool {
	values := recordValues(actual)
	if c.MustExist {
		return len(actual) > 0 && ttlOK(c, actual)
	}
	if c.MustNotExist {
		return len(actual) == 0
	}
	if len(c.Values) > 0 {
		return slices.Equal(cloneAndSort(c.Values), cloneAndSort(values)) && ttlOK(c, actual)
	}
	if len(c.Contains) > 0 {
		for _, got := range values {
			ok := true
			for _, fragment := range c.Contains {
				if !strings.Contains(got, fragment) {
					ok = false
					break
				}
			}
			if ok {
				return ttlOK(c, actual)
			}
		}
		return false
	}
	if strings.TrimSpace(c.Regex) != "" {
		re := regexp.MustCompile(c.Regex)
		for _, got := range values {
			if re.MatchString(got) {
				return ttlOK(c, actual)
			}
		}
	}
	return false
}

func ttlOK(c Check, actual []rawdns.Record) bool {
	if len(actual) == 0 {
		return c.MinTTL == 0 && c.MaxTTL == 0
	}
	for _, rec := range actual {
		if c.MinTTL > 0 && rec.TTL < c.MinTTL {
			return false
		}
		if c.MaxTTL > 0 && rec.TTL > c.MaxTTL {
			return false
		}
	}
	return true
}

func mismatchMessage(c Check, actual []rawdns.Record) string {
	values := recordValues(actual)
	if c.MustExist {
		if len(actual) == 0 {
			return "expected record to exist, got no answers"
		}
		return ttlMismatchMessage(c, actual, "record exists but TTL constraints failed")
	}
	if c.MustNotExist {
		return fmt.Sprintf("expected record to not exist, got %v", values)
	}
	if len(c.Values) > 0 {
		if !slices.Equal(cloneAndSort(c.Values), cloneAndSort(values)) {
			return fmt.Sprintf("expected exact values %v, got %v", cloneAndSort(c.Values), cloneAndSort(values))
		}
		return ttlMismatchMessage(c, actual, "expected values matched but TTL constraints failed")
	}
	if len(c.Contains) > 0 {
		for _, got := range values {
			ok := true
			for _, fragment := range c.Contains {
				if !strings.Contains(got, fragment) {
					ok = false
					break
				}
			}
			if ok {
				return ttlMismatchMessage(c, actual, "contains matched but TTL constraints failed")
			}
		}
		return fmt.Sprintf("expected one record containing all fragments %v in %v", c.Contains, values)
	}
	if strings.TrimSpace(c.Regex) != "" {
		re := regexp.MustCompile(c.Regex)
		for _, got := range values {
			if re.MatchString(got) {
				return ttlMismatchMessage(c, actual, "regex matched but TTL constraints failed")
			}
		}
		return fmt.Sprintf("expected one record matching regex %q in %v", c.Regex, values)
	}
	return "check did not match"
}

func ttlMismatchMessage(c Check, actual []rawdns.Record, prefix string) string {
	ttls := recordTTLs(actual)
	switch {
	case c.MinTTL > 0 && c.MaxTTL > 0:
		return fmt.Sprintf("%s: expected TTLs in range [%d,%d], got %v", prefix, c.MinTTL, c.MaxTTL, ttls)
	case c.MinTTL > 0:
		return fmt.Sprintf("%s: expected TTLs >= %d, got %v", prefix, c.MinTTL, ttls)
	case c.MaxTTL > 0:
		return fmt.Sprintf("%s: expected TTLs <= %d, got %v", prefix, c.MaxTTL, ttls)
	default:
		return prefix
	}
}

func isNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToUpper(err.Error())
	return strings.Contains(msg, "NXDOMAIN") || strings.Contains(msg, "NO SOA ANSWER")
}

func cloneAndSort(in []string) []string {
	out := append([]string(nil), in...)
	slices.Sort(out)
	return out
}

func recordValues(in []rawdns.Record) []string {
	out := make([]string, 0, len(in))
	for _, rec := range in {
		out = append(out, rec.Data)
	}
	return out
}

func recordTTLs(in []rawdns.Record) []uint32 {
	out := make([]uint32, 0, len(in))
	for _, rec := range in {
		out = append(out, rec.TTL)
	}
	return out
}
