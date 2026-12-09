package findings

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ehceyn/reportable/internal/feeds"
	"github.com/Ehceyn/reportable/internal/model"
	"github.com/Ehceyn/reportable/internal/scan"
)

// index builds a list of exploited vulnerabilities:
//
//	CVE-2021-44228   in KEV (with a title) and in the EUVD (with a GHSA alias)
//	CVE-2021-3156    in KEV only
//	CVE-2026-7777    in the EUVD only, so without a title
func index(t *testing.T) *feeds.Index {
	t.Helper()
	dir := t.TempDir()
	kev := `{"catalogVersion": "test", "vulnerabilities": [
	  {"cveID": "CVE-2021-44228", "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability", "dateAdded": "2021-12-10", "shortDescription": "Log4Shell."},
	  {"cveID": "CVE-2021-3156", "vulnerabilityName": "Sudo Heap-Based Buffer Overflow Vulnerability", "dateAdded": "2022-04-06", "shortDescription": "Baron Samedit."}]}`
	euvd := `[
	  {"id": "EUVD-2021-34768", "description": "Log4Shell", "aliases": "CVE-2021-44228\nGHSA-jfh8-c2jp-5v3q\n", "exploitedSince": "Dec 10, 2021, 12:00:00 AM"},
	  {"id": "EUVD-2026-7777", "description": "Something new", "aliases": "CVE-2026-7777\n", "exploitedSince": "Nov 1, 2026, 12:00:00 AM"}]`
	kevPath, euvdPath := filepath.Join(dir, "kev.json"), filepath.Join(dir, "euvd.json")
	if err := os.WriteFile(kevPath, []byte(kev), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(euvdPath, []byte(euvd), 0o644); err != nil {
		t.Fatal(err)
	}
	ix, err := (&feeds.Loader{KEVFile: kevPath, EUVDFile: euvdPath}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

var (
	log4j = model.Component{Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", Ecosystem: "Maven", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
	sudo  = model.Component{Name: "sudo", Version: "1.8.27-1+deb10u2", Ecosystem: "Debian:10", PURL: "pkg:deb/debian/sudo@1.8.27-1+deb10u2"}
	other = model.Component{Name: "left-pad", Version: "1.3.0", Ecosystem: "npm", PURL: "pkg:npm/left-pad@1.3.0"}
)

func ids(fs []Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return strings.Join(out, ",")
}

func TestKnownButNotExploitedIsNotAFinding(t *testing.T) {
	matches := []scan.Match{
		{Component: other, IDs: []string{"GHSA-0000-1111-2222", "CVE-2020-0001"}, Summary: "A vulnerability nobody exploits", Severity: "9.8"},
	}
	if got := Correlate(matches, index(t)); len(got) != 0 {
		t.Errorf("findings = %s, want none: a vulnerability on no exploited list is not a finding", ids(got))
	}
	if got := Correlate(nil, index(t)); len(got) != 0 {
		t.Errorf("findings from nothing = %s", ids(got))
	}
}

func TestExploitedVulnerabilityIsAFinding(t *testing.T) {
	matches := []scan.Match{
		{Component: log4j, IDs: []string{"GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"}, Summary: "Remote code injection in Log4j", Severity: "10.0"},
		{Component: other, IDs: []string{"GHSA-0000-1111-2222"}},
	}
	got := Correlate(matches, index(t))
	if len(got) != 1 {
		t.Fatalf("findings = %s, want exactly CVE-2021-44228", ids(got))
	}
	f := got[0]
	if f.ID != "CVE-2021-44228" {
		t.Errorf("ID = %q", f.ID)
	}
	if f.Title != "Apache Log4j2 Remote Code Execution Vulnerability" {
		t.Errorf("title = %q, want the catalogue's name", f.Title)
	}
	if f.Severity != "10.0" {
		t.Errorf("severity = %q", f.Severity)
	}
	if len(f.Components) != 1 || f.Components[0].PURL != log4j.PURL {
		t.Errorf("components = %+v", f.Components)
	}
	if len(f.Evidence) != 2 {
		t.Errorf("evidence = %+v, want KEV and EUVD", f.Evidence)
	}
	// The GHSA record is the same vulnerability, so it is an alias and not a
	// separate advisory.
	if len(f.Advisories) != 0 {
		t.Errorf("advisories = %v, want none", f.Advisories)
	}
}

// A distribution advisory can cover several CVEs. Each exploited one is a
// finding of its own, and the advisory's summary and score, which describe
// the whole bundle, are not attributed to any single one.
func TestAdvisoryCoveringSeveralCVEs(t *testing.T) {
	matches := []scan.Match{{
		Component: sudo,
		IDs:       []string{"DSA-9999-1", "CVE-2021-3156", "CVE-2019-0002", "CVE-2026-7777"},
		Summary:   "sudo security update",
		Severity:  "7.8",
	}}
	got := Correlate(matches, index(t))
	if ids(got) != "CVE-2021-3156,CVE-2026-7777" {
		t.Fatalf("findings = %s, want CVE-2021-3156 and CVE-2026-7777 (and not the unexploited CVE-2019-0002)", ids(got))
	}
	for _, f := range got {
		if strings.Join(f.Advisories, ",") != "DSA-9999-1" {
			t.Errorf("%s: advisories = %v, want the Debian advisory", f.ID, f.Advisories)
		}
		if f.Severity != "" {
			t.Errorf("%s: severity = %q, want none: the score belongs to the bundle", f.ID, f.Severity)
		}
		for _, a := range f.Aliases {
			if model.IsCVE(a) {
				t.Errorf("%s lists another CVE (%s) as an alias", f.ID, a)
			}
		}
	}
	if got[0].Title != "Sudo Heap-Based Buffer Overflow Vulnerability" {
		t.Errorf("title = %q", got[0].Title)
	}
	if got[1].Title != "" {
		t.Errorf("title of CVE-2026-7777 = %q, want none: the bundle's summary does not describe it", got[1].Title)
	}
}

func TestAdvisorySummaryUsedWhenItCoversOneVulnerability(t *testing.T) {
	matches := []scan.Match{
		{Component: other, IDs: []string{"GHSA-9999-8888-7777", "CVE-2026-7777"}, Summary: "Prototype pollution in left-pad", Severity: "5.3"},
	}
	got := Correlate(matches, index(t))
	if len(got) != 1 {
		t.Fatalf("findings = %s", ids(got))
	}
	if got[0].Title != "Prototype pollution in left-pad" || got[0].Severity != "5.3" {
		t.Errorf("title %q, severity %q; want them taken from the advisory", got[0].Title, got[0].Severity)
	}
	if strings.Join(got[0].Advisories, ",") != "GHSA-9999-8888-7777" {
		t.Errorf("advisories = %v", got[0].Advisories)
	}
}

func TestSameVulnerabilityInSeveralPlaces(t *testing.T) {
	second := log4j
	second.Version = "2.13.0"
	second.PURL = "pkg:maven/org.apache.logging.log4j/log4j-core@2.13.0"

	matches := []scan.Match{
		{Component: log4j, IDs: []string{"GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"}, Severity: "9.0"},
		// The same component reported again through a second record.
		{Component: log4j, IDs: []string{"OSV-2021-1", "CVE-2021-44228"}, Severity: "10.0"},
		{Component: second, IDs: []string{"CVE-2021-44228"}, Severity: "not a number"},
	}
	got := Correlate(matches, index(t))
	if len(got) != 1 {
		t.Fatalf("findings = %s, want one", ids(got))
	}
	f := got[0]
	if len(f.Components) != 2 {
		t.Fatalf("components = %+v, want the two versions, each once", f.Components)
	}
	if f.Components[0].Version != "2.13.0" || f.Components[1].Version != "2.14.1" {
		t.Errorf("components are not in a stable order: %+v", f.Components)
	}
	if f.Severity != "10.0" {
		t.Errorf("severity = %q, want the highest published score", f.Severity)
	}
	if strings.Join(f.Advisories, ",") != "OSV-2021-1" {
		t.Errorf("advisories = %v", f.Advisories)
	}
}

func TestHigher(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"9.8", "", true},
		{"9.8", "7.5", true},
		{"7.5", "9.8", false},
		{"10.0", "9.8", true}, // compared as numbers, not as text
		{"", "9.8", false},
		{"", "", false},
		{"high", "", false},
	}
	for _, tt := range tests {
		if got := higher(tt.a, tt.b); got != tt.want {
			t.Errorf("higher(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}
