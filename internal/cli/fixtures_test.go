package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Ehceyn/reportable/internal/cli"
	"github.com/Ehceyn/reportable/internal/osvreplay"
)

// The fixture tests run the whole check, including the real vulnerability
// scanner, against small SBOM files and compare the answer with the one
// written next to each file.
//
// To add a case, create a folder under testdata/fixtures with:
//
//	sbom.<anything>   the SBOM to check
//	expected.yaml     the answer you expect (see the expectation type below)
//
// then record the vulnerability data the scanner needs, once, with a network
// connection:
//
//	REPORTABLE_RECORD=1 go test ./internal/cli
//
// If the case involves an exploited vulnerability that is not yet in
// testdata/feeds/kev.json, copy its entry there from the CISA catalogue.
// Without REPORTABLE_RECORD the tests never touch the network.

const (
	fixturesDir = "../../testdata/fixtures"
	feedsDir    = "../../testdata/feeds"
	osvDir      = "../../testdata/osv"
)

// fixedNow is the moment the fixture tests pretend it is.
var fixedNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

// expectation is the content of a fixture's expected.yaml.
type expectation struct {
	// Answer is the overall answer: yes, no or needs-decision.
	Answer string `yaml:"answer"`
	// Cases are the vulnerabilities expected to be flagged.
	Cases []string `yaml:"cases"`
	// Checked is the number of components compared against vulnerability data.
	Checked int `yaml:"checked"`
	// Unchecked is the number of components that could not be compared.
	Unchecked int `yaml:"unchecked"`
	// Notes is the number of notes that qualify the answer, such as the one
	// about operating-system packages whose source package is unknown.
	Notes int `yaml:"notes"`
	// Product is the product name expected to be read from the SBOM.
	Product string `yaml:"product"`
}

// checkOutput is the part of the JSON report the tests look at.
type checkOutput struct {
	Answer  string `json:"answer"`
	Product struct {
		Name string `json:"name"`
	} `json:"product"`
	Components struct {
		Checked   int `json:"checked"`
		Unchecked []struct {
			Name   string `json:"name"`
			Reason string `json:"reason"`
		} `json:"unchecked"`
	} `json:"components"`
	Notes   []string `json:"notes"`
	Sources []struct {
		Name    string `json:"name"`
		Entries int    `json:"entries"`
		Warning string `json:"warning"`
	} `json:"sources"`
	Cases []caseOutput `json:"cases"`
}

type caseOutput struct {
	ID            string `json:"id"`
	Answer        string `json:"answer"`
	Rule          string `json:"rule"`
	New           bool   `json:"new"`
	ActionOpen    bool   `json:"action_needed"`
	FirstDetected string `json:"first_detected"`
	Present       bool   `json:"present_in_latest_check"`
	AwareAt       string `json:"aware_at"`
	Components    []struct {
		Name   string `json:"name"`
		Source string `json:"source"`
	} `json:"components"`
	Deadlines []struct {
		Stage string `json:"stage"`
		State string `json:"state"`
		Due   string `json:"due"`
	} `json:"deadlines"`
}

// find returns the case with the given ID, failing the test if it is absent.
func (o checkOutput) find(t *testing.T, id string) caseOutput {
	t.Helper()
	for _, c := range o.Cases {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("the report has no case %s", id)
	return caseOutput{}
}

// runner runs the program the way a user would, but offline and with a fixed
// clock.
type runner struct {
	t        *testing.T
	stateDir string
	replay   *osvreplay.Transport
	now      time.Time
	// env holds the environment variables the program sees.
	env map[string]string
}

func newRunner(t *testing.T) *runner {
	t.Helper()
	return &runner{
		t:        t,
		stateDir: filepath.Join(t.TempDir(), ".reportable"),
		replay:   &osvreplay.Transport{Dir: osvDir, Record: os.Getenv("REPORTABLE_RECORD") != ""},
		now:      fixedNow,
	}
}

// run executes the program and returns its exit code and output.
func (r *runner) run(args ...string) (code int, stdout, stderr string) {
	r.t.Helper()
	var out, errOut bytes.Buffer
	env := cli.Env{
		Stdout:     &out,
		Stderr:     &errOut,
		Now:        func() time.Time { return r.now },
		HTTPClient: &http.Client{Transport: r.replay},
		Getenv:     func(key string) string { return r.env[key] },
		CacheDir:   filepath.Join(r.t.TempDir(), "cache"),
	}
	full := append([]string{"--state-dir", r.stateDir}, args...)
	code = cli.Run(context.Background(), full, env)
	if missing := r.replay.Missing(); len(missing) > 0 {
		r.t.Fatalf("no recorded vulnerability data for:\n  %s\nrecord it, with a network connection, by running: REPORTABLE_RECORD=1 go test ./internal/cli",
			strings.Join(missing, "\n  "))
	}
	return code, out.String(), errOut.String()
}

// feedFlags make "check" read the lists of exploited vulnerabilities from the
// test data instead of downloading them.
var feedFlags = []string{
	"--kev-file", filepath.Join(feedsDir, "kev.json"),
	"--euvd-file", filepath.Join(feedsDir, "euvd.json"),
}

// check runs "check" on an SBOM with the test feeds and decodes the report.
func (r *runner) check(sbomPath string, extra ...string) (int, checkOutput) {
	r.t.Helper()
	return r.checkTarget(append([]string{"--sbom", sbomPath}, extra...)...)
}

// checkTarget runs "check" with the given target and flags, with the test
// feeds, and decodes the JSON report.
func (r *runner) checkTarget(extra ...string) (int, checkOutput) {
	r.t.Helper()
	args := append([]string{"check", "--format", "json"}, feedFlags...)
	code, stdout, stderr := r.run(append(args, extra...)...)
	if code == cli.ExitError {
		r.t.Fatalf("check failed: %s", stderr)
	}
	var out checkOutput
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		r.t.Fatalf("check did not print valid JSON: %v\n%s", err, stdout)
	}
	return code, out
}

func fixtureSBOM(t *testing.T, dir string) string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "sbom.*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 {
		t.Fatalf("%s must contain exactly one file named sbom.<something>, found %d", dir, len(matches))
	}
	return matches[0]
}

func TestFixtures(t *testing.T) {
	entries, err := os.ReadDir(fixturesDir)
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		ran++
		name := entry.Name()
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(fixturesDir, name)

			raw, err := os.ReadFile(filepath.Join(dir, "expected.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			var want expectation
			dec := yaml.NewDecoder(bytes.NewReader(raw))
			dec.KnownFields(true)
			if err := dec.Decode(&want); err != nil {
				t.Fatalf("expected.yaml: %v", err)
			}
			switch want.Answer {
			case "yes", "no", "needs-decision":
			default:
				t.Fatalf("expected.yaml: answer must be yes, no or needs-decision, not %q", want.Answer)
			}

			r := newRunner(t)
			code, got := r.check(fixtureSBOM(t, dir))

			if got.Answer != want.Answer {
				t.Errorf("answer = %q, want %q", got.Answer, want.Answer)
			}
			var gotCases []string
			for _, c := range got.Cases {
				gotCases = append(gotCases, c.ID)
			}
			sort.Strings(gotCases)
			wantCases := append([]string(nil), want.Cases...)
			sort.Strings(wantCases)
			if strings.Join(gotCases, ",") != strings.Join(wantCases, ",") {
				t.Errorf("cases = %v, want %v", gotCases, wantCases)
			}
			if got.Components.Checked != want.Checked {
				t.Errorf("checked components = %d, want %d", got.Components.Checked, want.Checked)
			}
			if len(got.Components.Unchecked) != want.Unchecked {
				t.Errorf("unchecked components = %d (%v), want %d", len(got.Components.Unchecked), got.Components.Unchecked, want.Unchecked)
			}
			if len(got.Notes) != want.Notes {
				t.Errorf("notes = %d %q, want %d", len(got.Notes), got.Notes, want.Notes)
			}
			if want.Product != "" && got.Product.Name != want.Product {
				t.Errorf("product = %q, want %q", got.Product.Name, want.Product)
			}

			wantCode := map[string]int{
				"no":             cli.ExitOK,
				"needs-decision": cli.ExitNeedsDecision,
				"yes":            cli.ExitReportable,
			}[want.Answer]
			if code != wantCode {
				t.Errorf("exit code = %d, want %d", code, wantCode)
			}
		})
	}
	if ran == 0 {
		t.Fatal("no fixtures found")
	}
}
