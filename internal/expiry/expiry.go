package expiry

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/systeampl/dnsops/internal/reportcontract"
)

const maxRDAPResponseBytes = 4 << 20

type Event struct {
	Action string    `json:"action"`
	Date   time.Time `json:"date"`
}

type Report struct {
	SchemaVersion string   `json:"schema_version" yaml:"schema_version"`
	Domain        string   `json:"domain" yaml:"domain"`
	RDAPURL       string   `json:"rdap_url" yaml:"rdap_url"`
	Registrar     string   `json:"registrar,omitempty" yaml:"registrar,omitempty"`
	Nameservers   []string `json:"nameservers,omitempty" yaml:"nameservers,omitempty"`
	Statuses      []string `json:"statuses,omitempty" yaml:"statuses,omitempty"`
	ExpiresAt     string   `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
	DaysRemaining int      `json:"days_remaining" yaml:"days_remaining"`
	Severity      string   `json:"severity,omitempty" yaml:"severity,omitempty"`
	Error         string   `json:"error,omitempty" yaml:"error,omitempty"`
}

type rdapResponse struct {
	Events      []rdapEvent  `json:"events"`
	Status      []string     `json:"status"`
	Nameservers []rdapNS     `json:"nameservers"`
	Entities    []rdapEntity `json:"entities"`
}

type rdapEvent struct {
	Action string `json:"eventAction"`
	Date   string `json:"eventDate"`
}

type rdapNS struct {
	LDHName string `json:"ldhName"`
}

type rdapEntity struct {
	Roles      []string       `json:"roles"`
	VCardArray []any          `json:"vcardArray"`
	PublicIDs  []rdapPublicID `json:"publicIds"`
	Handle     string         `json:"handle"`
	Entities   []rdapEntity   `json:"entities"`
}

type rdapPublicID struct {
	Type       string `json:"type"`
	Identifier string `json:"identifier"`
}

func Lookup(ctx context.Context, client *http.Client, domain string, warnDays, criticalDays int) (Report, error) {
	if warnDays < 0 || criticalDays < 0 {
		return Report{}, fmt.Errorf("expiry thresholds must be >= 0")
	}
	if criticalDays > warnDays {
		return Report{}, fmt.Errorf("critical-days cannot be greater than warn-days")
	}
	inputDomain := strings.TrimSpace(domain)
	domain, err := normalizeDomain(domain)
	if err != nil {
		return Report{Domain: inputDomain}, err
	}
	rdapURL := "https://rdap.org/domain/" + url.PathEscape(domain)
	rep := Report{SchemaVersion: reportcontract.SchemaVersion, Domain: domain, RDAPURL: rdapURL}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	client = secureHTTPClient(client)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rdapURL, nil)
	if err != nil {
		return rep, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	resp, err := client.Do(req)
	if err != nil {
		return rep, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return rep, fmt.Errorf("rdap lookup failed: %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRDAPResponseBytes+1))
	if err != nil {
		return rep, err
	}
	if len(body) > maxRDAPResponseBytes {
		return rep, fmt.Errorf("RDAP response exceeds %d bytes", maxRDAPResponseBytes)
	}
	var raw rdapResponse
	if err := json.Unmarshal(body, &raw); err != nil {
		return rep, err
	}
	rep.Registrar = registrarName(raw.Entities)
	rep.Nameservers = nameserverNames(raw.Nameservers)
	rep.Statuses = append([]string(nil), raw.Status...)
	expiresAt, ok := expirationDate(raw.Events)
	if !ok {
		return rep, fmt.Errorf("no expiration event in RDAP response")
	}
	rep.ExpiresAt = expiresAt.Format(time.RFC3339)
	rep.DaysRemaining = daysRemaining(expiresAt, time.Now().UTC())
	rep.Severity = classify(rep.DaysRemaining, warnDays, criticalDays)
	return rep, nil
}

func normalizeDomain(domain string) (string, error) {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return "", fmt.Errorf("domain is required")
	}
	for _, r := range domain {
		if r > 127 {
			return "", fmt.Errorf("invalid non-ASCII domain %q; use its punycode form", domain)
		}
	}
	if _, ok := dns.IsDomainName(domain); !ok || strings.Contains(domain, "_") {
		return "", fmt.Errorf("invalid domain %q", domain)
	}
	return domain, nil
}

func secureHTTPClient(client *http.Client) *http.Client {
	clone := *client
	prior := clone.CheckRedirect
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("refusing RDAP redirect to non-HTTPS URL %q", req.URL.String())
		}
		if prior != nil {
			return prior(req, via)
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		return nil
	}
	return &clone
}

func expirationDate(events []rdapEvent) (time.Time, bool) {
	var latest time.Time
	for _, ev := range events {
		action := strings.ToLower(strings.TrimSpace(ev.Action))
		if action != "expiration" && action != "expiry" && action != "expired" {
			continue
		}
		if ts, err := time.Parse(time.RFC3339, ev.Date); err == nil && ts.After(latest) {
			latest = ts
		}
	}
	return latest.UTC(), !latest.IsZero()
}

func nameserverNames(in []rdapNS) []string {
	out := make([]string, 0, len(in))
	for _, ns := range in {
		if ns.LDHName != "" {
			out = append(out, ns.LDHName)
		}
	}
	return out
}

func registrarName(entities []rdapEntity) string {
	for _, e := range entities {
		if hasRole(e.Roles, "registrar") {
			if name := vcardFN(e.VCardArray); name != "" {
				return name
			}
			if e.Handle != "" {
				return e.Handle
			}
		}
		if name := registrarName(e.Entities); name != "" {
			return name
		}
	}
	return ""
}

func hasRole(roles []string, want string) bool {
	for _, role := range roles {
		if strings.EqualFold(strings.TrimSpace(role), want) {
			return true
		}
	}
	return false
}

func vcardFN(vcard []any) string {
	if len(vcard) != 2 {
		return ""
	}
	rows, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	for _, row := range rows {
		cols, ok := row.([]any)
		if !ok || len(cols) < 4 {
			continue
		}
		key, _ := cols[0].(string)
		if strings.EqualFold(key, "fn") {
			if val, ok := cols[3].(string); ok {
				return val
			}
		}
	}
	return ""
}

func daysRemaining(expiresAt, now time.Time) int {
	return int(math.Floor(expiresAt.Sub(now).Hours() / 24))
}

func classify(days, warnDays, criticalDays int) string {
	switch {
	case days <= criticalDays:
		return "critical"
	case days <= warnDays:
		return "warn"
	default:
		return "ok"
	}
}
