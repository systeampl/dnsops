package main

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type otelRoundTripFunc func(*http.Request) (*http.Response, error)

func (f otelRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestOTELAttributesAreStable(t *testing.T) {
	got := otelAttributes(map[string]string{"z": "last", "a": "first", "empty": ""})
	if len(got) != 2 || got[0].Key != "a" || got[1].Key != "z" {
		t.Fatalf("otelAttributes() = %+v", got)
	}
}

func TestPostOTLPBuildsMetricsEndpointAndPayload(t *testing.T) {
	client := &http.Client{Transport: otelRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "http://collector.example:4318/v1/metrics" {
			t.Fatalf("request URL = %q", req.URL.String())
		}
		if req.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("Content-Type = %q", req.Header.Get("Content-Type"))
		}
		data, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}
		body := string(data)
		for _, want := range []string{`"service.name"`, `"dnsops.verify.check_ok"`, `"asInt":"1"`} {
			if !strings.Contains(body, want) {
				t.Fatalf("OTLP payload missing %q: %s", want, body)
			}
		}
		return &http.Response{
			StatusCode: http.StatusAccepted,
			Status:     "202 Accepted",
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    req,
		}, nil
	})}
	metric := otelMetricInt("dnsops.verify.check_ok", "status", "", map[string]string{"name": "example.com"}, 1, time.Unix(1, 0))
	if err := postOTLPWithClient(client, "http://collector.example:4318", "dnsops", []otelMetric{metric}); err != nil {
		t.Fatal(err)
	}
}

func TestPostOTLPValidatesEndpointAndReportsResponseBody(t *testing.T) {
	if err := postOTLPWithClient(&http.Client{}, "collector:4318", "dnsops", nil); err == nil {
		t.Fatal("expected invalid endpoint error")
	}
	client := &http.Client{Transport: otelRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusBadRequest,
			Status:     "400 Bad Request",
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("invalid metrics")),
			Request:    req,
		}, nil
	})}
	err := postOTLPWithClient(client, "https://collector.example/v1/metrics", "dnsops", nil)
	if err == nil || !strings.Contains(err.Error(), "invalid metrics") {
		t.Fatalf("expected response detail, got %v", err)
	}
}
