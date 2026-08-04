//go:build integration

package integration

import (
	"context"
	"testing"
	"time"

	"github.com/systeampl/dnsops/pkg/dnsops"
)

func TestLivePublicDNS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	lookup, err := dnsops.Lookup(ctx, "1.1.1.1:53", "example.com", "A")
	if err != nil {
		t.Fatal(err)
	}
	if lookup.SchemaVersion != dnsops.SchemaVersion || len(lookup.Values) == 0 {
		t.Fatalf("unexpected lookup report: %#v", lookup)
	}

	dnssec, err := dnsops.CheckDNSSEC(ctx, "1.1.1.1:53", "cloudflare.com")
	if err != nil {
		t.Fatal(err)
	}
	if dnssec.SchemaVersion != dnsops.SchemaVersion || dnssec.Status != "signed" {
		t.Fatalf("unexpected DNSSEC report: %#v", dnssec)
	}
}
