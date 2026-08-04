package dnsops

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
)

func TestPublicContract(t *testing.T) {
	if SchemaVersion != "dnsops.report.v1" {
		t.Fatalf("SchemaVersion = %q", SchemaVersion)
	}
	if SeverityInfo != "info" || SeverityWarn != "warn" || SeverityCritical != "critical" || SeverityError != "error" {
		t.Fatal("unexpected severity contract")
	}
	if !slices.Contains(SupportedRecordTypes(), "A") {
		t.Fatal("A is not exposed as a supported record type")
	}
	if got := NormalizeResolver("1.1.1.1"); got != "1.1.1.1:53" {
		t.Fatalf("NormalizeResolver = %q", got)
	}
	if _, err := ValidateResolver("bad resolver"); err == nil {
		t.Fatal("ValidateResolver accepted an invalid address")
	}
}

func TestLookupRawErrorDoesNotClaimSchema(t *testing.T) {
	report, err := LookupRaw(context.Background(), "bad resolver", "example.com", "A")
	if err == nil {
		t.Fatal("expected resolver validation error")
	}
	if report.SchemaVersion != "" {
		t.Fatalf("failed report schema = %q", report.SchemaVersion)
	}
}

func TestVersionedFacadeReportsMarshalSchema(t *testing.T) {
	data, err := json.Marshal(RawLookupReport{SchemaVersion: SchemaVersion})
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"schema_version":"dnsops.report.v1","name":"","type":"","resolver":"","answers":null}` {
		t.Fatalf("unexpected JSON: %s", data)
	}
}
