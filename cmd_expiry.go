package main

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/systeampl/dnsops/internal/expiry"
)

func cmdExpiry(args []string) {
	args = normalizeFlagArgs(args, map[string]bool{"--warn-days": true, "--critical-days": true, "--input": true})
	fs := flag.NewFlagSet("expiry", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit JSON")
	yamlOut := fs.Bool("yaml", false, "emit YAML")
	promOut := fs.Bool("prom", false, "emit Prometheus text format")
	warnDays := fs.Int("warn-days", 60, "warning threshold in days")
	criticalDays := fs.Int("critical-days", 14, "critical threshold in days")
	input := fs.String("input", "", "file with domains to check, one per line")
	_ = fs.Parse(args)
	if len(fs.Args()) == 0 && *input == "" {
		fatal("usage: dnsops expiry <domain> [domain...] [--input path] [--warn-days 60] [--critical-days 14] [--json|--yaml|--prom]")
	}
	if *warnDays < 0 || *criticalDays < 0 {
		fatal("--warn-days and --critical-days must be >= 0")
	}
	if *criticalDays > *warnDays {
		fatal("--critical-days cannot be greater than --warn-days")
	}
	format, err := resolveStructuredOutput(*jsonOut, *yamlOut, *promOut)
	if err != nil {
		fatal(err.Error())
	}
	domains, err := mergeTargets(fs.Args(), *input)
	if err != nil {
		fatal(err.Error())
	}
	reports := runTargets(domains, 20*time.Second, func(ctx context.Context, domain string) expiry.Report {
		rep, err := expiry.Lookup(ctx, nil, domain, *warnDays, *criticalDays)
		if err != nil {
			if rep.Domain == "" {
				rep.Domain = strings.TrimSpace(domain)
			}
			rep.Severity = "error"
			rep.Error = err.Error()
		}
		return rep
	})
	hadErr := false
	for _, rep := range reports {
		if rep.Severity == "critical" || rep.Severity == "error" {
			hadErr = true
		}
	}
	switch format {
	case outputJSON:
		printJSON(reports)
		if hadErr {
			exitCode(1)
		}
		return
	case outputYAML:
		printYAML(reports)
		if hadErr {
			exitCode(1)
		}
		return
	case outputProm:
		printExpiryProm(reports)
		if hadErr {
			exitCode(1)
		}
		return
	}
	for _, rep := range reports {
		fmt.Printf("%s\n", rep.Domain)
		if rep.Error != "" {
			fmt.Printf("  error: %s\n\n", rep.Error)
			continue
		}
		if rep.Registrar != "" {
			fmt.Printf("  registrar: %s\n", rep.Registrar)
		}
		if rep.ExpiresAt != "" {
			fmt.Printf("  expires_at: %s\n", rep.ExpiresAt)
			fmt.Printf("  days_remaining: %d\n", rep.DaysRemaining)
			fmt.Printf("  severity: %s\n", rep.Severity)
		}
		if len(rep.Statuses) > 0 {
			fmt.Printf("  statuses: %s\n", strings.Join(rep.Statuses, ", "))
		}
		if len(rep.Nameservers) > 0 {
			fmt.Printf("  nameservers: %s\n", strings.Join(rep.Nameservers, ", "))
		}
		fmt.Println()
	}
	if hadErr {
		exitCode(1)
	}
}
