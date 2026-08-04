package verify

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/systeampl/dnsops/internal/rawdns"
)

func TestValidateCheck(t *testing.T) {
	if err := validateCheck(Check{Name: "a", Type: "A", Values: []string{"1.1.1.1"}}); err != nil {
		t.Fatalf("valid check rejected: %v", err)
	}
	if err := validateCheck(Check{}); err == nil {
		t.Fatal("empty check should fail")
	}
	if err := validateCheck(Check{Name: "a", Type: "TXT", Values: []string{"x"}, Contains: []string{"y"}}); err == nil {
		t.Fatal("values+contains should fail")
	}
	if err := validateCheck(Check{Name: "a", Type: "TXT", Regex: "["}); err == nil {
		t.Fatal("invalid regex should fail")
	}
	if err := validateCheck(Check{Name: "a", Type: "A", MustExist: true, MustNotExist: true}); err == nil {
		t.Fatal("must_exist + must_not_exist should fail")
	}
	if err := validateCheck(Check{Name: "a", Type: "A", MinTTL: 500, MaxTTL: 100}); err == nil {
		t.Fatal("min_ttl > max_ttl should fail")
	}
	if err := validateCheck(Check{Name: "a", Type: "BOGUS", MustExist: true}); err == nil {
		t.Fatal("unsupported record type should fail")
	}
	if err := validateCheck(Check{Name: "a", Type: "TXT", Contains: []string{""}}); err == nil {
		t.Fatal("empty contains fragment should fail")
	}
	if err := validateCheck(Check{Name: "a", Type: "A", MustNotExist: true, MinTTL: 60}); err == nil {
		t.Fatal("TTL constraint with must_not_exist should fail")
	}
}

func TestLoadIsStrictAndExpandsRelativeNames(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.yaml")
	valid := "zone: example.com\nchecks:\n  - name: www\n    type: a\n    must_exist: true\n  - name: '@'\n    type: MX\n    must_exist: true\n"
	if err := os.WriteFile(validPath, []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	spec, err := Load(validPath)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Checks[0].Name != "www.example.com" || spec.Checks[0].Type != "A" {
		t.Fatalf("relative check not normalized: %+v", spec.Checks[0])
	}
	if spec.Checks[1].Name != "example.com" {
		t.Fatalf("apex check name = %q", spec.Checks[1].Name)
	}

	invalidPath := filepath.Join(dir, "invalid.yaml")
	invalid := "checks:\n  - name: example.com\n    type: A\n    must_exist: true\n    must_exits: true\n"
	if err := os.WriteFile(invalidPath, []byte(invalid), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(invalidPath); err == nil {
		t.Fatal("expected unknown field error")
	}
}

func TestMatchCheck(t *testing.T) {
	if !matchCheck(Check{Values: []string{"b", "a"}}, []rawdns.Record{{Data: "a"}, {Data: "b"}}) {
		t.Fatal("exact values should match irrespective of order")
	}
	if matchCheck(Check{Values: []string{"a"}}, []rawdns.Record{{Data: "b"}}) {
		t.Fatal("different exact values must not match")
	}
	if !matchCheck(Check{Contains: []string{"v=DMARC1", "p=reject"}}, []rawdns.Record{{Data: "v=DMARC1; p=reject; rua=mailto:x"}}) {
		t.Fatal("contains fragments should match")
	}
	if matchCheck(Check{Contains: []string{"v=DMARC1", "p=reject"}}, []rawdns.Record{{Data: "v=DMARC1"}, {Data: "p=reject"}}) {
		t.Fatal("fragments split across records must not match")
	}
	if matchCheck(Check{Contains: []string{"missing"}}, []rawdns.Record{{Data: "hello"}}) {
		t.Fatal("missing fragment should fail")
	}
	if !matchCheck(Check{Regex: `^v=spf1 .* -all$`}, []rawdns.Record{{Data: "v=spf1 include:_spf.example.com -all"}}) {
		t.Fatal("regex should match record")
	}
	if matchCheck(Check{Regex: `^nope$`}, []rawdns.Record{{Data: "hello"}}) {
		t.Fatal("regex mismatch should fail")
	}
	if !matchCheck(Check{MustExist: true}, []rawdns.Record{{Data: "1.1.1.1"}}) {
		t.Fatal("must_exist should pass on existing record")
	}
	if matchCheck(Check{MustExist: true}, nil) {
		t.Fatal("must_exist should fail on missing record")
	}
	if !matchCheck(Check{MustNotExist: true}, nil) {
		t.Fatal("must_not_exist should pass on missing record")
	}
	if matchCheck(Check{MustNotExist: true}, []rawdns.Record{{Data: "1.1.1.1"}}) {
		t.Fatal("must_not_exist should fail on existing record")
	}
	if !matchCheck(Check{Values: []string{"1.1.1.1"}, MinTTL: 60, MaxTTL: 300}, []rawdns.Record{{Data: "1.1.1.1", TTL: 120}}) {
		t.Fatal("TTL-bounded exact value should pass")
	}
	if matchCheck(Check{Values: []string{"1.1.1.1"}, MinTTL: 60}, []rawdns.Record{{Data: "1.1.1.1", TTL: 30}}) {
		t.Fatal("min_ttl should fail when record TTL is too low")
	}
	if matchCheck(Check{Values: []string{"1.1.1.1"}, MaxTTL: 60}, []rawdns.Record{{Data: "1.1.1.1", TTL: 120}}) {
		t.Fatal("max_ttl should fail when record TTL is too high")
	}
}
