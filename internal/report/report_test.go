package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Ehceyn/reportable/internal/cases"
	"github.com/Ehceyn/reportable/internal/deadlines"
	"github.com/Ehceyn/reportable/internal/feeds"
	"github.com/Ehceyn/reportable/internal/findings"
	"github.com/Ehceyn/reportable/internal/model"
)

var (
	aware = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	now   = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
)

func rules(t *testing.T) *deadlines.Rules {
	t.Helper()
	r, err := deadlines.Load()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func finding(id, title string) findings.Finding {
	return findings.Finding{
		ID:         id,
		Title:      title,
		Components: []model.Component{{Name: "log4j-core", Version: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}},
		Evidence:   []feeds.Evidence{{Source: feeds.SourceKEV, Ref: id, Since: "2021-12-10", Detail: "known use in ransomware campaigns"}},
	}
}

// record builds a case file with three flagged cases in three states:
//
//	CVE-2021-3156    decided: not exploitable in the product
//	CVE-2021-44228   decided: exploited in the product (reportable)
//	CVE-2021-45046   not decided
func record(t *testing.T) *cases.File {
	t.Helper()
	f := &cases.File{}
	f.Apply([]findings.Finding{
		finding("CVE-2021-3156", "Sudo Heap-Based Buffer Overflow Vulnerability"),
		finding("CVE-2021-44228", "Apache Log4j2 Remote Code Execution Vulnerability"),
		finding("CVE-2021-45046", "Apache Log4j2 | Deserialization of Untrusted Data"),
	}, "2.4.1", aware.Add(-2*time.Hour))

	yes, no := model.Yes, model.No
	if err := f.Find("CVE-2021-3156").Decide(cases.Decision{Exploitable: &no}, now); err != nil {
		t.Fatal(err)
	}
	if err := f.Find("CVE-2021-44228").Decide(cases.Decision{Exploited: &yes, AwareAt: &aware}, now); err != nil {
		t.Fatal(err)
	}
	return f
}

func build(t *testing.T, f *cases.File, at time.Time) *Report {
	t.Helper()
	return &Report{
		ToolVersion:    "0.0.0-test",
		GeneratedAt:    at,
		Target:         "sbom.cdx.json (CycloneDX JSON)",
		ProductName:    "acme-gateway",
		ProductVersion: "2.4.1",
		Checked:        1234,
		Sources: []feeds.SourceStatus{
			{Name: feeds.SourceKEV, Entries: 1815, Version: "2026.12.08", Origin: "network"},
			{Name: feeds.SourceEUVD, Origin: "unavailable", Warning: "could not be loaded, so it was not consulted: timeout"},
		},
		Evaluations: f.EvaluateAll(rules(t), at),
		NewCaseIDs:  []string{"CVE-2021-45046"},
		StateDir:    ".reportable",
		Scanned:     true,
	}
}

// only keeps the named cases.
func only(f *cases.File, ids ...string) *cases.File {
	out := &cases.File{}
	for _, id := range ids {
		out.Cases = append(out.Cases, f.Find(id))
	}
	return out
}

func submitAll(t *testing.T, c *cases.Case) time.Time {
	t.Helper()
	r := rules(t)
	done := aware.Add(6 * time.Hour)
	if err := c.SetFixAvailable(aware.Add(time.Hour), done); err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{deadlines.EarlyWarning, deadlines.Notification, deadlines.FinalReport} {
		if err := c.MarkSubmitted(stage, done, done, r); err != nil {
			t.Fatal(err)
		}
	}
	return done
}

func TestOverall(t *testing.T) {
	f := record(t)

	if got := build(t, f, now).Overall(); got != OverallYes {
		t.Errorf("a report is outstanding: overall = %q, want yes", got)
	}
	if got := build(t, only(f, "CVE-2021-3156", "CVE-2021-45046"), now).Overall(); got != OverallNeedsDecision {
		t.Errorf("one case undecided: overall = %q, want needs-decision", got)
	}
	if got := build(t, only(f, "CVE-2021-3156"), now).Overall(); got != OverallNo {
		t.Errorf("only a closed case: overall = %q, want no", got)
	}
	if got := build(t, &cases.File{}, now).Overall(); got != OverallNo {
		t.Errorf("no cases: overall = %q, want no", got)
	}

	// Once every notification is submitted, the reportable case no longer
	// drives the answer; an undecided case still does.
	done := submitAll(t, f.Find("CVE-2021-44228"))
	if got := build(t, f, done).Overall(); got != OverallNeedsDecision {
		t.Errorf("all submitted, one undecided: overall = %q, want needs-decision", got)
	}
	if got := build(t, only(f, "CVE-2021-3156", "CVE-2021-44228"), done).Overall(); got != OverallNo {
		t.Errorf("all submitted: overall = %q, want no", got)
	}
}

func TestText(t *testing.T) {
	var b bytes.Buffer
	build(t, record(t), now).Text(&b)
	out := b.String()

	for _, want := range []string{
		"Product:  acme-gateway 2.4.1",
		"1,234 components compared against the OSV vulnerability database",
		"CISA KEV: 1,815 exploited vulnerabilities, release 2026.12.08",
		"ENISA EUVD: not consulted",

		"REPORTABLE (1)",
		"CVE-2021-44228  Apache Log4j2 Remote Code Execution Vulnerability",
		"You became aware: 2026-12-09 10:00 UTC",
		"Early warning:         due 2026-12-10 10:00 UTC, in 22 hours (Article 14(2)(a))",
		"72-hour notification:  due 2026-12-12 10:00 UTC, in 2 days 22 hours (Article 14(2)(b))",
		"Final report:          due 14 days after a fix or mitigation is available (none recorded yet)",
		"Drafts: .reportable/drafts/CVE-2021-44228/",
		"reportable mark CVE-2021-44228 --submitted <stage>",
		"reportable mark CVE-2021-44228 --fix-available <time>",

		"DECISION NEEDED (1)",
		"paragraph 218",
		"CVE-2021-45046  Apache Log4j2 | Deserialization of Untrusted Data  [new]",
		"In:        log4j-core 2.14.1",
		"Exploited: CISA KEV since 2021-12-10 (known use in ransomware campaigns)",
		"Flagged:   2026-12-09 08:00 UTC (4 hours ago)",
		"reportable decide CVE-2021-45046 --exploitable yes|no --exploited yes|no",

		"NOT REPORTABLE (1)",
		"CVE-2021-3156  ",

		"Reportable under Article 14: YES",
		"Note: ENISA EUVD could not be loaded, so it was not consulted: timeout.",
		Disclaimer,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the text report lacks %q", want)
		}
	}
	if strings.Count(out, "[new]") != 1 {
		t.Error("only the case opened by this check is marked as new")
	}
	if t.Failed() {
		t.Logf("report:\n%s", out)
	}
}

func TestTextStates(t *testing.T) {
	text := func(r *Report) string {
		var b bytes.Buffer
		r.Text(&b)
		return b.String()
	}
	f := record(t)

	t.Run("a decision is needed", func(t *testing.T) {
		out := text(build(t, only(f, "CVE-2021-45046"), now))
		if !strings.Contains(out, "Reportable under Article 14: NEEDS A HUMAN DECISION") {
			t.Errorf("report:\n%s", out)
		}
	})

	t.Run("nothing found", func(t *testing.T) {
		out := text(build(t, &cases.File{}, now))
		if !strings.Contains(out, "Reportable under Article 14: NO\n") ||
			!strings.Contains(out, "None of the checked components has a vulnerability that is publicly listed as exploited.") {
			t.Errorf("report:\n%s", out)
		}
		if strings.Contains(out, "This covers only") {
			t.Error("the report qualifies its answer although every component was checked")
		}
	})

	// A "no" that does not cover every component must say so.
	t.Run("nothing found, but not everything was checked", func(t *testing.T) {
		r := build(t, &cases.File{}, now)
		for i := 0; i < 20; i++ {
			r.Unchecked = append(r.Unchecked, Unchecked{Name: "blob", Version: "1", Reason: "it cannot be identified"})
		}
		out := text(r)
		for _, want := range []string{
			"NOT CHECKED (20)",
			"blob 1: it cannot be identified",
			"... and 5 more",
			"Reportable under Article 14: NO\n",
			"This covers only the components that could be checked.",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("the report lacks %q", want)
			}
		}
	})

	t.Run("overdue", func(t *testing.T) {
		out := text(build(t, f, aware.Add(30*time.Hour)))
		if !strings.Contains(out, "Early warning:         OVERDUE by 6 hours (was due 2026-12-10 10:00 UTC, Article 14(2)(a))") {
			t.Errorf("report:\n%s", out)
		}
	})

	t.Run("no longer in the product", func(t *testing.T) {
		g := record(t)
		g.Apply(nil, "2.5.0", now)
		out := text(build(t, g, now))
		if strings.Count(out, "not found in the latest check; versions you already shipped may still contain it") != 2 {
			t.Errorf("the report does not say that the open cases were not found again:\n%s", out)
		}
		if !strings.Contains(out, "Reportable under Article 14: YES") {
			t.Error("a reportable case stopped counting because the component was upgraded")
		}
	})

	// With everything submitted the final line must not read as if there had
	// been nothing to report.
	t.Run("everything submitted", func(t *testing.T) {
		g := record(t)
		done := submitAll(t, g.Find("CVE-2021-44228"))
		out := text(build(t, only(g, "CVE-2021-3156", "CVE-2021-44228"), done))
		for _, want := range []string{
			"REPORTABLE (1)",
			"Early warning:         submitted 2026-12-09 16:00 UTC",
			"Reportable under Article 14: NOTHING OUTSTANDING",
			"Every notification for the reportable case above is recorded as submitted.",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("the report lacks %q", want)
			}
		}
		if strings.Contains(out, "Drafts:") || strings.Contains(out, "After submitting") {
			t.Error("the report still asks for action on a finished case")
		}
	})

	t.Run("status without a scan", func(t *testing.T) {
		r := build(t, f, now)
		r.Scanned, r.Target, r.Sources = false, "", nil
		out := text(r)
		if strings.Contains(out, "Checked:") || strings.Contains(out, "compared against") {
			t.Errorf("a report built from the case file alone claims to have checked components:\n%s", out)
		}
	})
}

func TestMarkdown(t *testing.T) {
	var b bytes.Buffer
	build(t, record(t), now).Markdown(&b)
	out := b.String()
	for _, want := range []string{
		"## Reportable under CRA Article 14: YES",
		"Product: **acme-gateway 2.4.1**",
		"### Reportable (1)",
		"| Early warning | due 2026-12-10 10:00 UTC, in 22 hours (Article 14(2)(a)) |",
		"### Decision needed (1)",
		// A "|" in a title must not break the table.
		`| **CVE-2021-45046** Apache Log4j2 \| Deserialization of Untrusted Data | log4j-core 2.14.1 |`,
		"### Not reportable (1)",
		"> Note: ENISA EUVD could not be loaded",
		"_" + Disclaimer + "_",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the Markdown report lacks %q", want)
		}
	}

	b.Reset()
	g := record(t)
	done := submitAll(t, g.Find("CVE-2021-44228"))
	build(t, only(g, "CVE-2021-44228"), done).Markdown(&b)
	if !strings.Contains(b.String(), "## Reportable under CRA Article 14: nothing outstanding") {
		t.Errorf("report:\n%s", b.String())
	}

	b.Reset()
	build(t, &cases.File{}, now).Markdown(&b)
	if !strings.Contains(b.String(), "## Reportable under CRA Article 14: no\n") {
		t.Errorf("report:\n%s", b.String())
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := build(t, record(t), now).JSON(&b); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Tool        struct{ Name, Version string }
		GeneratedAt string `json:"generated_at"`
		Answer      string
		Product     struct{ Name, Version string }
		Components  struct {
			Checked   int
			Unchecked []any
		}
		Cases []struct {
			ID            string
			New           bool
			Answer, Rule  string
			Reason        string
			LegalBasis    string   `json:"legal_basis"`
			OpenQuestions []string `json:"open_questions"`
			ActionNeeded  bool     `json:"action_needed"`
			FirstDetected string   `json:"first_detected"`
			AwareAt       string   `json:"aware_at"`
			Deadlines     []struct {
				Stage, State, Due string
				LegalBasis        string `json:"legal_basis"`
			}
		}
		Disclaimer string
	}
	if err := json.Unmarshal(b.Bytes(), &out); err != nil {
		t.Fatalf("not valid JSON: %v\n%s", err, b.String())
	}
	if out.Answer != "yes" || out.Tool.Name != "reportable" || out.GeneratedAt != "2026-12-09T12:00:00Z" {
		t.Errorf("header = %+v", out)
	}
	if out.Product.Name != "acme-gateway" || out.Components.Checked != 1234 || out.Disclaimer != Disclaimer {
		t.Errorf("content = %+v", out)
	}
	if len(out.Cases) != 3 {
		t.Fatalf("cases = %d, want 3", len(out.Cases))
	}

	closed, reportable, open := out.Cases[0], out.Cases[1], out.Cases[2]
	if closed.ID != "CVE-2021-3156" || closed.Answer != "no" || closed.Rule != "not-exploitable-in-product" || closed.ActionNeeded || closed.LegalBasis == "" {
		t.Errorf("closed case = %+v", closed)
	}
	if reportable.ID != "CVE-2021-44228" || reportable.Answer != "yes" || !reportable.ActionNeeded || reportable.AwareAt != "2026-12-09T10:00:00Z" {
		t.Errorf("reportable case = %+v", reportable)
	}
	if len(reportable.Deadlines) != 3 ||
		reportable.Deadlines[0].Stage != "early-warning" || reportable.Deadlines[0].State != "pending" || reportable.Deadlines[0].Due != "2026-12-10T10:00:00Z" ||
		reportable.Deadlines[1].Due != "2026-12-12T10:00:00Z" ||
		reportable.Deadlines[2].State != "waiting" || reportable.Deadlines[2].Due != "" {
		t.Errorf("deadlines = %+v", reportable.Deadlines)
	}
	if open.ID != "CVE-2021-45046" || open.Answer != "needs-decision" || !open.New || !open.ActionNeeded || len(open.OpenQuestions) != 2 || open.FirstDetected != "2026-12-09T08:00:00Z" {
		t.Errorf("open case = %+v", open)
	}

	// Lists are never null, so that a consumer can iterate without checking.
	b.Reset()
	if err := (&Report{GeneratedAt: now}).JSON(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"unchecked": []`, `"sources": []`, `"cases": []`, `"answer": "no"`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("an empty report lacks %s:\n%s", want, b.String())
		}
	}
}

func TestAge(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0:                             "less than a minute",
		59 * time.Second:              "less than a minute",
		time.Minute:                   "1 minute",
		59 * time.Minute:              "59 minutes",
		time.Hour:                     "1 hour",
		90 * time.Minute:              "1 hour 30 minutes",
		22 * time.Hour:                "22 hours",
		47*time.Hour + 59*time.Minute: "47 hours 59 minutes",
		48 * time.Hour:                "2 days",
		// Hours are kept across the whole range in which deadlines fall.
		70 * time.Hour:                "2 days 22 hours",
		71*time.Hour + 59*time.Minute: "2 days 23 hours",
		72 * time.Hour:                "3 days",
		14*24*time.Hour - time.Minute: "13 days 23 hours",
		14 * 24 * time.Hour:           "14 days",
		15*24*time.Hour - time.Minute: "14 days 23 hours",
		15*24*time.Hour + 5*time.Hour: "15 days",
		400 * 24 * time.Hour:          "400 days",
		-3 * time.Hour:                "3 hours",
		-(24*time.Hour + time.Minute): "24 hours 1 minute",
	} {
		if got := age(d); got != want {
			t.Errorf("age(%s) = %q, want %q", d, got, want)
		}
	}
}

func TestThousands(t *testing.T) {
	for n, want := range map[int]string{
		0: "0", 7: "7", 999: "999", 1000: "1,000", 1815: "1,815", 12345: "12,345", 123456: "123,456", 1234567: "1,234,567",
	} {
		if got := thousands(n); got != want {
			t.Errorf("thousands(%d) = %q, want %q", n, got, want)
		}
	}
	if got := plural(1, "component"); got != "1 component" {
		t.Errorf("plural(1) = %q", got)
	}
	if got := plural(0, "component"); got != "0 components" {
		t.Errorf("plural(0) = %q", got)
	}
	if got := plural(2500, "component"); got != "2,500 components" {
		t.Errorf("plural(2500) = %q", got)
	}
}

func TestSourceLine(t *testing.T) {
	for want, s := range map[string]feeds.SourceStatus{
		"CISA KEV: 1,815 exploited vulnerabilities, release 2026.12.08":   {Name: "CISA KEV", Entries: 1815, Version: "2026.12.08", Origin: "network"},
		"CISA KEV: 1,815 exploited vulnerabilities (cached copy)":         {Name: "CISA KEV", Entries: 1815, Origin: "cache"},
		"ENISA EUVD: 1,860 exploited vulnerabilities (older cached copy)": {Name: "ENISA EUVD", Entries: 1860, Origin: "stale cache"},
		"ENISA EUVD: 5 exploited vulnerabilities (from a local file)":     {Name: "ENISA EUVD", Entries: 5, Origin: "file"},
		"ENISA EUVD: not consulted":                                       {Name: "ENISA EUVD", Origin: "skipped"},
	} {
		if got := sourceLine(s); got != want {
			t.Errorf("sourceLine = %q, want %q", got, want)
		}
	}
}

func TestLateSubmissionIsShown(t *testing.T) {
	f := record(t)
	c := f.Find("CVE-2021-44228")
	late := aware.Add(30 * time.Hour)
	if err := c.MarkSubmitted(deadlines.EarlyWarning, late, late, rules(t)); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	build(t, f, late).Text(&b)
	if want := "Early warning:         submitted 2026-12-10 16:00 UTC (after the deadline of 2026-12-10 10:00 UTC)"; !strings.Contains(b.String(), want) {
		t.Errorf("the report lacks %q:\n%s", want, b.String())
	}
}
