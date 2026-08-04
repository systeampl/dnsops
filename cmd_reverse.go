package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/systeampl/dnsops/internal/dnsquery"
	"github.com/systeampl/dnsops/internal/rawdns"
	"github.com/systeampl/dnsops/internal/reportcontract"

	"github.com/miekg/dns"
)

func cmdReverse(args []string) {
	args = normalizeFlagArgs(args, map[string]bool{"--resolver": true, "--input": true})
	fs := flag.NewFlagSet("reverse", flag.ExitOnError)
	resolver := fs.String("resolver", defaultResolver(), "DNS resolver to query")
	jsonOut := fs.Bool("json", false, "emit JSON")
	yamlOut := fs.Bool("yaml", false, "emit YAML")
	input := fs.String("input", "", "file with IPs to check, one per line")
	_ = fs.Parse(args)
	if len(fs.Args()) == 0 && *input == "" {
		fatal("usage: dnsops reverse <ip> [ip...] [--resolver IP:PORT] [--input path] [--json|--yaml]")
	}
	format, err := resolveOutputFormat(*jsonOut, *yamlOut)
	if err != nil {
		fatal(err.Error())
	}
	ips, err := mergeTargets(fs.Args(), *input)
	if err != nil {
		fatal(err.Error())
	}
	type report struct {
		SchemaVersion string          `json:"schema_version" yaml:"schema_version"`
		IP            string          `json:"ip" yaml:"ip"`
		Name          string          `json:"name,omitempty" yaml:"name,omitempty"`
		Resolver      string          `json:"resolver" yaml:"resolver"`
		Answers       []rawdns.Record `json:"answers,omitempty" yaml:"answers,omitempty"`
		Error         string          `json:"error,omitempty" yaml:"error,omitempty"`
	}
	reports := runTargets(ips, 8*time.Second, func(ctx context.Context, ip string) report {
		rep := report{
			SchemaVersion: reportcontract.SchemaVersion,
			IP:            ip,
			Resolver:      dnsquery.NormalizeResolver(*resolver),
		}
		ptrName, err := reverseName(ip)
		if err != nil {
			rep.Error = err.Error()
			return rep
		}
		rep.Name = ptrName
		records, err := rawdns.Query(ctx, *resolver, ptrName, "PTR")
		if err != nil {
			rep.Error = err.Error()
		} else {
			rep.Answers = records
		}
		return rep
	})
	hadErr := false
	for _, report := range reports {
		if report.Error != "" {
			hadErr = true
		}
	}
	switch format {
	case outputJSON:
		printJSON(reports)
	case outputYAML:
		printYAML(reports)
	default:
		for _, report := range reports {
			fmt.Printf("%s  PTR\n", report.IP)
			if report.Name != "" {
				fmt.Printf("name: %s\n", report.Name)
			}
			fmt.Printf("resolver: %s\n\n", report.Resolver)
			if report.Error != "" {
				fmt.Printf("error: %s\n\n", report.Error)
				continue
			}
			if len(report.Answers) == 0 {
				fmt.Println("(no PTR answers)")
				fmt.Println()
				continue
			}
			rows := make([][]string, 0, len(report.Answers))
			for _, rec := range report.Answers {
				rows = append(rows, []string{fmt.Sprintf("%d", rec.TTL), rec.Data})
			}
			renderTable([]string{"ttl", "ptr"}, rows)
			fmt.Println()
		}
	}
	if hadErr {
		exitCode(1)
	}
}

func reverseName(ip string) (string, error) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return "", fmt.Errorf("invalid IP %q", ip)
	}
	ptr, err := dns.ReverseAddr(parsed.String())
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(ptr, "."), nil
}
