package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/systeampl/dnsops/internal/verify"
)

func TestWriteVerifyHTMLEscapesContentAndWritesCompleteReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.html")
	report := verify.Report{
		File:     `<checks&".yaml>`,
		Resolver: "1.1.1.1:53",
		Matched:  1,
		Total:    2,
		Errors:   1,
		Results: []verify.CheckResult{
			{Name: "ok.example", Type: "A", Actual: []string{"192.0.2.1"}, OK: true},
			{Name: "<bad.example>", Type: "TXT", Error: `<script>alert("x")</script>`},
		},
	}
	if err := writeVerifyHTML(path, report); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, want := range []string{"<!doctype html>", "</html>", "1/2 matched", "&lt;bad.example&gt;", "&lt;script&gt;"} {
		if !strings.Contains(out, want) {
			t.Fatalf("HTML report missing %q", want)
		}
	}
	if strings.Contains(out, "<script>") {
		t.Fatal("HTML report contains unescaped script element")
	}
}

func TestWriteFileAtomicDoesNotLeaveTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.html")
	if err := writeFileAtomic(path, []byte("complete"), 0644); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "report.html" {
		t.Fatalf("unexpected files after atomic write: %v", entries)
	}
}
