package main

import (
	"strings"
	"testing"

	"github.com/systeampl/dnsops/internal/authority"
	"github.com/systeampl/dnsops/internal/expiry"
	"github.com/systeampl/dnsops/internal/verify"

	"gopkg.in/yaml.v3"
)

func TestStructuredYAMLUsesStableSnakeCaseFields(t *testing.T) {
	value := struct {
		Verify    verify.CheckResult `yaml:"verify"`
		Expiry    expiry.Report      `yaml:"expiry"`
		Authority authority.Report   `yaml:"authority"`
	}{
		Verify:    verify.CheckResult{MustExist: true, ActualTTLs: []uint32{300}},
		Expiry:    expiry.Report{Domain: "example.com", DaysRemaining: 30},
		Authority: authority.Report{AuthConsistent: true, HealthyAuth: 2},
	}
	data, err := yaml.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, want := range []string{"must_exist:", "actual_ttls:", "days_remaining:", "auth_consistent:", "healthy_authoritative:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("YAML output missing %q:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"mustexist:", "actualttls:", "daysremaining:", "authconsistent:"} {
		if strings.Contains(out, unwanted) {
			t.Fatalf("YAML output contains unstable field %q:\n%s", unwanted, out)
		}
	}
}
