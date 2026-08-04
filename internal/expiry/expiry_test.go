package expiry

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestExpirationDate(t *testing.T) {
	ts, ok := expirationDate([]rdapEvent{
		{Action: "registration", Date: "2024-01-01T00:00:00Z"},
		{Action: "expiration", Date: "2026-01-15T12:00:00Z"},
		{Action: "expiration", Date: "2027-01-15T12:00:00Z"},
	})
	if !ok {
		t.Fatal("expected expiration event")
	}
	if want := "2027-01-15T12:00:00Z"; ts.Format(time.RFC3339) != want {
		t.Fatalf("got %s, want %s", ts.Format(time.RFC3339), want)
	}
}

func TestDaysRemainingFloorsExpiredDurations(t *testing.T) {
	now := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	if got := daysRemaining(now.Add(-12*time.Hour), now); got != -1 {
		t.Fatalf("expired 12 hours ago => %d days, want -1", got)
	}
	if got := daysRemaining(now.Add(12*time.Hour), now); got != 0 {
		t.Fatalf("expires in 12 hours => %d days, want 0", got)
	}
}

func TestLookupValidatesAndNormalizesDomain(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if got := req.URL.String(); got != "https://rdap.org/domain/example.com" {
			t.Fatalf("request URL = %q", got)
		}
		body := `{"events":[{"eventAction":"expiration","eventDate":"2027-01-15T12:00:00Z"}]}`
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})}
	rep, err := Lookup(context.Background(), client, " Example.COM. ", 60, 14)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Domain != "example.com" {
		t.Fatalf("normalized domain = %q", rep.Domain)
	}
	invalid, err := Lookup(context.Background(), client, "../other", 60, 14)
	if err == nil {
		t.Fatal("expected invalid domain error")
	}
	if invalid.Domain != "../other" {
		t.Fatalf("invalid report domain = %q", invalid.Domain)
	}
	if _, err := Lookup(context.Background(), client, "example.com", 10, 20); err == nil {
		t.Fatal("expected invalid threshold error")
	}
}

func TestSecureHTTPClientRejectsHTTPRedirect(t *testing.T) {
	client := secureHTTPClient(&http.Client{})
	req, err := http.NewRequest(http.MethodGet, "http://registry.example/domain/example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.CheckRedirect(req, nil); err == nil {
		t.Fatal("expected non-HTTPS redirect rejection")
	}
}

func TestLookupRejectsOversizedResponse(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(strings.Repeat("x", maxRDAPResponseBytes+1))),
			Request:    req,
		}, nil
	})}
	if _, err := Lookup(context.Background(), client, "example.com", 60, 14); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized response error, got %v", err)
	}
}

func TestClassify(t *testing.T) {
	if got := classify(90, 60, 14); got != "ok" {
		t.Fatalf("90 days => %s", got)
	}
	if got := classify(30, 60, 14); got != "warn" {
		t.Fatalf("30 days => %s", got)
	}
	if got := classify(7, 60, 14); got != "critical" {
		t.Fatalf("7 days => %s", got)
	}
}

func TestRegistrarName(t *testing.T) {
	got := registrarName([]rdapEntity{{
		Roles: []string{"registrar"},
		VCardArray: []any{"vcard", []any{
			[]any{"fn", map[string]any{}, "text", "Namecheap"},
		}},
	}})
	if got != "Namecheap" {
		t.Fatalf("registrarName() = %q", got)
	}
}
