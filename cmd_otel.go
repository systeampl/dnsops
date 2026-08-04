package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/systeampl/dnsops/internal/verify"
)

type otelPayload struct {
	ResourceMetrics []otelResourceMetric `json:"resourceMetrics"`
}

type otelResourceMetric struct {
	Resource     otelResource      `json:"resource"`
	ScopeMetrics []otelScopeMetric `json:"scopeMetrics"`
}

type otelResource struct {
	Attributes []otelAttribute `json:"attributes"`
}

type otelScopeMetric struct {
	Scope   otelScope    `json:"scope"`
	Metrics []otelMetric `json:"metrics"`
}

type otelScope struct {
	Name string `json:"name"`
}

type otelMetric struct {
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Unit        string    `json:"unit,omitempty"`
	Gauge       otelGauge `json:"gauge"`
}

type otelGauge struct {
	DataPoints []otelDataPoint `json:"dataPoints"`
}

type otelDataPoint struct {
	Attributes   []otelAttribute `json:"attributes,omitempty"`
	TimeUnixNano string          `json:"timeUnixNano"`
	AsInt        string          `json:"asInt"`
}

type otelAttribute struct {
	Key   string    `json:"key"`
	Value otelValue `json:"value"`
}

type otelValue struct {
	StringValue string `json:"stringValue,omitempty"`
}

func exportVerifyOTEL(endpoint string, report verify.Report) error {
	if strings.TrimSpace(endpoint) == "" {
		return nil
	}
	now := time.Now()
	metrics := make([]otelMetric, 0, len(report.Results)+3)
	for _, result := range report.Results {
		metrics = append(metrics, otelMetricInt("dnsops.verify.check_ok", "DNS verify check status", "", map[string]string{
			"file":     report.File,
			"resolver": report.Resolver,
			"name":     result.Name,
			"type":     result.Type,
		}, boolToFloat(result.OK), now))
	}
	metrics = append(metrics,
		otelMetricInt("dnsops.verify.summary.matched", "Number of matched checks", "", map[string]string{"file": report.File, "resolver": report.Resolver}, report.Matched, now),
		otelMetricInt("dnsops.verify.summary.total", "Total number of checks", "", map[string]string{"file": report.File, "resolver": report.Resolver}, report.Total, now),
		otelMetricInt("dnsops.verify.summary.errors", "Number of failed checks", "", map[string]string{"file": report.File, "resolver": report.Resolver}, report.Errors, now),
	)
	return postOTLP(endpoint, "dnsops", metrics)
}

func otelMetricInt(name, description, unit string, labels map[string]string, value int, ts time.Time) otelMetric {
	return otelMetric{
		Name:        name,
		Description: description,
		Unit:        unit,
		Gauge: otelGauge{DataPoints: []otelDataPoint{{
			Attributes:   otelAttributes(labels),
			TimeUnixNano: fmt.Sprintf("%d", ts.UnixNano()),
			AsInt:        fmt.Sprintf("%d", value),
		}}},
	}
}

func otelAttributes(labels map[string]string) []otelAttribute {
	keys := make([]string, 0, len(labels))
	for key, value := range labels {
		if strings.TrimSpace(value) == "" {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]otelAttribute, 0, len(keys))
	for _, key := range keys {
		value := labels[key]
		out = append(out, otelAttribute{Key: key, Value: otelValue{StringValue: value}})
	}
	return out
}

func postOTLP(endpoint, service string, metrics []otelMetric) error {
	return postOTLPWithClient(&http.Client{Timeout: 10 * time.Second}, endpoint, service, metrics)
}

func postOTLPWithClient(client *http.Client, endpoint, service string, metrics []otelMetric) error {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if !strings.HasSuffix(endpoint, "/v1/metrics") {
		endpoint += "/v1/metrics"
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("invalid OTLP endpoint %q", endpoint)
	}
	payload := otelPayload{ResourceMetrics: []otelResourceMetric{{
		Resource: otelResource{Attributes: []otelAttribute{
			{Key: "service.name", Value: otelValue{StringValue: service}},
		}},
		ScopeMetrics: []otelScopeMetric{{
			Scope:   otelScope{Name: service},
			Metrics: metrics,
		}},
	}}}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		detail := strings.TrimSpace(string(body))
		if detail != "" {
			return fmt.Errorf("otel export failed: %s: %s", resp.Status, detail)
		}
		return fmt.Errorf("otel export failed: %s", resp.Status)
	}
	return nil
}
