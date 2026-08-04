package main

import "testing"

func TestBuildVersionReport(t *testing.T) {
	oldVersion, oldCommit, oldDate := version, commit, date
	defer func() { version, commit, date = oldVersion, oldCommit, oldDate }()
	version, commit, date = "v1.2.3", "abc123", "2026-08-04T12:00:00Z"
	report := buildVersionReport()
	if report.Version != version || report.Commit != commit || report.BuildDate != date {
		t.Fatalf("currentVersion() = %+v", report)
	}
	if report.GoVersion == "" || report.OS == "" || report.Arch == "" {
		t.Fatalf("runtime build metadata is incomplete: %+v", report)
	}
}
