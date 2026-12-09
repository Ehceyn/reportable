package cases

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ehceyn/reportable/internal/deadlines"
	"github.com/Ehceyn/reportable/internal/feeds"
	"github.com/Ehceyn/reportable/internal/findings"
	"github.com/Ehceyn/reportable/internal/model"
	"github.com/Ehceyn/reportable/internal/verdict"
)

var (
	t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	log4j = model.Component{Name: "log4j-core", Version: "2.14.1", Ecosystem: "Maven", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
	kev   = feeds.Evidence{Source: feeds.SourceKEV, Ref: "CVE-2021-44228", Since: "2021-12-10"}
	euvd  = feeds.Evidence{Source: feeds.SourceEUVD, Ref: "EUVD-2021-34768", Since: "2021-12-10"}
)

func log4shell() findings.Finding {
	return findings.Finding{
		ID:         "CVE-2021-44228",
		Aliases:    []string{"GHSA-jfh8-c2jp-5v3q"},
		Title:      "Apache Log4j2 Remote Code Execution Vulnerability",
		Severity:   "10.0",
		Components: []model.Component{log4j},
		Evidence:   []feeds.Evidence{kev},
	}
}

func rules(t *testing.T) *deadlines.Rules {
	t.Helper()
	r, err := deadlines.Load()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func tri(v model.Tri) *model.Tri { return &v }

func at(t time.Time) *time.Time { return &t }

func events(c *Case) string {
	var types []string
	for _, e := range c.History {
		types = append(types, e.Type)
	}
	return strings.Join(types, ",")
}

// reportable returns a file with one case recorded as exploited in the
// product, with awareness at t0.
func reportable(t *testing.T) (*File, *Case) {
	t.Helper()
	f := &File{}
	f.Apply([]findings.Finding{log4shell()}, "2.4.1", t0.Add(-time.Hour))
	c := f.Cases[0]
	if err := c.Decide(Decision{Exploited: tri(model.Yes), AwareAt: at(t0)}, t0); err != nil {
		t.Fatal(err)
	}
	return f, c
}

func TestApplyOpensACaseOnce(t *testing.T) {
	f := &File{}

	added := f.Apply([]findings.Finding{log4shell()}, "2.4.1", t0)
	if len(added) != 1 || len(f.Cases) != 1 {
		t.Fatalf("added %d, cases %d; want one new case", len(added), len(f.Cases))
	}
	c := f.Cases[0]
	if c.ID != "CVE-2021-44228" || c.Origin != OriginScan || !c.Present {
		t.Errorf("case = %+v", c)
	}
	if !c.FirstDetected.Equal(t0) || !c.LastSeen.Equal(t0) {
		t.Errorf("first detected %s, last seen %s; want both %s", c.FirstDetected, c.LastSeen, t0)
	}
	if c.Assessment.Exploitable != model.Unknown || c.Assessment.Exploited != model.Unknown {
		t.Errorf("a new case must start undecided, got %+v", c.Assessment)
	}
	if events(c) != EventDetected {
		t.Errorf("history = %s", events(c))
	}

	// The next day's check finds it again: nothing new, and the time of first
	// detection, which the record relies on, does not move.
	later := t0.Add(24 * time.Hour)
	added = f.Apply([]findings.Finding{log4shell()}, "2.4.2", later)
	if len(added) != 0 || len(f.Cases) != 1 {
		t.Fatalf("a second check opened a case again: added %d, cases %d", len(added), len(f.Cases))
	}
	if !c.FirstDetected.Equal(t0) {
		t.Errorf("first detected moved to %s", c.FirstDetected)
	}
	if !c.LastSeen.Equal(later) {
		t.Errorf("last seen = %s, want %s", c.LastSeen, later)
	}
	if strings.Join(c.ProductVersions, ",") != "2.4.1,2.4.2" {
		t.Errorf("product versions = %v", c.ProductVersions)
	}
	if events(c) != EventDetected {
		t.Errorf("history = %s, want no new entry for an unchanged finding", events(c))
	}
}

func TestApplyTracksPresenceAndSources(t *testing.T) {
	f := &File{}
	f.Apply([]findings.Finding{log4shell()}, "", t0)
	c := f.Cases[0]

	// The component was upgraded: the case stays on record, marked absent.
	f.Apply(nil, "", t0.Add(1*time.Hour))
	if len(f.Cases) != 1 {
		t.Fatal("a case disappeared because the vulnerability was no longer found")
	}
	if c.Present {
		t.Error("the case is still marked as present")
	}
	f.Apply(nil, "", t0.Add(2*time.Hour))
	if events(c) != EventDetected+","+EventAbsent {
		t.Errorf("history = %s, want the absence noted once", events(c))
	}

	// It comes back, and a second source now lists it too.
	again := log4shell()
	again.Evidence = []feeds.Evidence{kev, euvd}
	f.Apply([]findings.Finding{again}, "", t0.Add(3*time.Hour))
	if !c.Present {
		t.Error("the case is not marked as present again")
	}
	if events(c) != strings.Join([]string{EventDetected, EventAbsent, EventPresentAgain, EventEvidence}, ",") {
		t.Errorf("history = %s", events(c))
	}
	if len(c.Evidence) != 2 {
		t.Errorf("evidence = %+v", c.Evidence)
	}
	if !c.FirstDetected.Equal(t0) {
		t.Errorf("first detected moved to %s", c.FirstDetected)
	}
}

// A check must never undo what a person recorded.
func TestApplyKeepsTheAssessment(t *testing.T) {
	f, c := reportable(t)
	if err := c.SetFixAvailable(t0.Add(time.Hour), t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := c.MarkSubmitted(deadlines.EarlyWarning, t0.Add(time.Hour), t0.Add(2*time.Hour), rules(t)); err != nil {
		t.Fatal(err)
	}

	f.Apply([]findings.Finding{log4shell()}, "2.4.1", t0.Add(24*time.Hour))
	f.Apply(nil, "2.5.0", t0.Add(48*time.Hour))

	if c.Assessment.Exploited != model.Yes || c.Assessment.Exploitable != model.Yes {
		t.Errorf("assessment = %+v", c.Assessment)
	}
	if c.AwareAt == nil || !c.AwareAt.Equal(t0) {
		t.Errorf("aware at = %v", c.AwareAt)
	}
	if c.FixAvailableAt == nil || len(c.Submitted) != 1 {
		t.Errorf("fix %v, submitted %v", c.FixAvailableAt, c.Submitted)
	}
	// Still reportable although the latest build no longer contains it.
	if ev := Evaluate(c, rules(t), t0.Add(48*time.Hour)); ev.Verdict.Answer != verdict.Reportable || !ev.Open() {
		t.Errorf("verdict = %s, open = %v; want it still reportable and open", ev.Verdict.Answer, ev.Open())
	}
}

func TestManualCasesAreNotMarkedAbsent(t *testing.T) {
	f := &File{}
	c := f.NewManual("acme-2026-001", "Auth bypass in the admin API", t0)
	if c.ID != "ACME-2026-001" || c.Origin != OriginManual {
		t.Errorf("case = %+v", c)
	}
	f.Apply(nil, "", t0.Add(time.Hour))
	if events(c) != EventDetected {
		t.Errorf("history = %s: a check must not report a hand-opened case as gone", events(c))
	}
	// Not publicly listed and not assessed: nothing to report, nothing open.
	if ev := Evaluate(c, rules(t), t0); ev.Verdict.Answer != verdict.NotReportable || ev.Open() {
		t.Errorf("verdict = %s, open = %v", ev.Verdict.Answer, ev.Open())
	}
}

func TestFind(t *testing.T) {
	f := &File{}
	f.Apply([]findings.Finding{log4shell()}, "", t0)
	for _, id := range []string{"CVE-2021-44228", "cve-2021-44228", " CVE-2021-44228 ", "GHSA-jfh8-c2jp-5v3q", "ghsa-JFH8-C2JP-5V3Q"} {
		if f.Find(id) != f.Cases[0] {
			t.Errorf("Find(%q) did not find the case", id)
		}
	}
	if f.Find("CVE-2021-4422") != nil {
		t.Error("a different identifier found the case")
	}
}

func TestDecide(t *testing.T) {
	newCase := func() *Case {
		f := &File{}
		f.Apply([]findings.Finding{log4shell()}, "", t0.Add(-time.Hour))
		return f.Cases[0]
	}

	t.Run("exploited in the product", func(t *testing.T) {
		c := newCase()
		aware := t0.Add(-10 * time.Minute)
		if err := c.Decide(Decision{Exploited: tri(model.Yes), AwareAt: at(aware), By: "A. Okafor", Note: "seen in the gateway logs"}, t0); err != nil {
			t.Fatal(err)
		}
		if c.Assessment.Exploited != model.Yes {
			t.Errorf("exploited = %s", c.Assessment.Exploited)
		}
		if c.Assessment.Exploitable != model.Yes {
			t.Errorf("exploitable = %s, want yes: what was exploited is exploitable", c.Assessment.Exploitable)
		}
		if c.AwareAt == nil || !c.AwareAt.Equal(aware) {
			t.Errorf("aware at = %v, want %s", c.AwareAt, aware)
		}
		if c.Assessment.DecidedBy != "A. Okafor" || c.Assessment.Note == "" || c.Assessment.DecidedAt == nil {
			t.Errorf("assessment = %+v", c.Assessment)
		}
		last := c.History[len(c.History)-1]
		if last.Type != EventDecided || !strings.Contains(last.Detail, "A. Okafor") || !strings.Contains(last.Detail, "seen in the gateway logs") {
			t.Errorf("history entry = %+v", last)
		}
	})

	t.Run("refuses what cannot be recorded", func(t *testing.T) {
		tests := []struct {
			name string
			d    Decision
		}{
			{"nothing given", Decision{By: "someone"}},
			{"not exploitable yet exploited", Decision{Exploitable: tri(model.No), Exploited: tri(model.Yes), AwareAt: at(t0)}},
			{"exploited without a time of awareness", Decision{Exploited: tri(model.Yes)}},
			{"awareness in the future", Decision{Exploited: tri(model.Yes), AwareAt: at(t0.Add(time.Hour))}},
			{"awareness without exploitation", Decision{Exploited: tri(model.No), AwareAt: at(t0)}},
			{"awareness alone on an undecided case", Decision{AwareAt: at(t0)}},
		}
		for _, tt := range tests {
			c := newCase()
			before := len(c.History)
			if err := c.Decide(tt.d, t0); err == nil {
				t.Errorf("%s: accepted", tt.name)
			}
			if c.Assessment.Exploitable != model.Unknown || c.Assessment.Exploited != model.Unknown || c.AwareAt != nil || len(c.History) != before {
				t.Errorf("%s: the refused decision changed the case: %+v", tt.name, c)
			}
		}
	})

	t.Run("a decision can be built up in steps", func(t *testing.T) {
		c := newCase()
		if err := c.Decide(Decision{Exploitable: tri(model.Yes)}, t0); err != nil {
			t.Fatal(err)
		}
		if c.Assessment.Exploitable != model.Yes || c.Assessment.Exploited != model.Unknown {
			t.Errorf("assessment = %+v", c.Assessment)
		}
		if err := c.Decide(Decision{Exploited: tri(model.No)}, t0); err != nil {
			t.Fatal(err)
		}
		if c.Assessment.Exploitable != model.Yes || c.Assessment.Exploited != model.No {
			t.Errorf("assessment = %+v, want the earlier answer kept", c.Assessment)
		}
	})

	t.Run("contradicting the recorded answer is refused", func(t *testing.T) {
		_, c := reportable(t)
		if err := c.Decide(Decision{Exploitable: tri(model.No)}, t0); err == nil {
			t.Error("\"not exploitable\" was accepted for a case recorded as exploited")
		}
		// Withdrawing both together is a legitimate correction.
		if err := c.Decide(Decision{Exploitable: tri(model.No), Exploited: tri(model.No), Note: "false alarm"}, t0); err != nil {
			t.Fatalf("a correction was refused: %v", err)
		}
		if c.AwareAt != nil {
			t.Error("the time of awareness outlived the exploitation it refers to")
		}
	})

	t.Run("the time of awareness can be corrected", func(t *testing.T) {
		_, c := reportable(t)
		earlier := t0.Add(-3 * time.Hour)
		if err := c.Decide(Decision{AwareAt: at(earlier)}, t0); err != nil {
			t.Fatal(err)
		}
		if !c.AwareAt.Equal(earlier) || c.Assessment.Exploited != model.Yes {
			t.Errorf("aware at = %v, exploited = %s", c.AwareAt, c.Assessment.Exploited)
		}
	})
}

func TestMarkSubmitted(t *testing.T) {
	r := rules(t)
	now := t0.Add(5 * time.Hour)

	t.Run("only for a reportable case", func(t *testing.T) {
		f := &File{}
		f.Apply([]findings.Finding{log4shell()}, "", t0)
		if err := f.Cases[0].MarkSubmitted(deadlines.EarlyWarning, now, now, r); err == nil {
			t.Error("a submission was recorded for an undecided case")
		}
	})

	t.Run("in the platform's order", func(t *testing.T) {
		_, c := reportable(t)
		if err := c.MarkSubmitted(deadlines.Notification, now, now, r); err == nil {
			t.Error("the 72-hour notification was recorded before the early warning")
		}
		if err := c.MarkSubmitted(deadlines.FinalReport, now, now, r); err == nil {
			t.Error("the final report was recorded before the early warning")
		}
		for i, stage := range []string{deadlines.EarlyWarning, deadlines.Notification, deadlines.FinalReport} {
			when := t0.Add(time.Duration(i+1) * time.Hour)
			if err := c.MarkSubmitted(stage, when, now, r); err != nil {
				t.Fatalf("%s: %v", stage, err)
			}
			if !c.Submitted[stage].Equal(when) {
				t.Errorf("%s: recorded at %s, want %s", stage, c.Submitted[stage], when)
			}
		}
		if ev := Evaluate(c, r, now); ev.Verdict.Answer != verdict.Reportable || ev.Open() {
			t.Errorf("verdict = %s, open = %v; want reportable with nothing outstanding", ev.Verdict.Answer, ev.Open())
		}
	})

	t.Run("refuses impossible times and unknown stages", func(t *testing.T) {
		_, c := reportable(t)
		if err := c.MarkSubmitted(deadlines.EarlyWarning, t0.Add(-time.Minute), now, r); err == nil {
			t.Error("a submission before the time of awareness was accepted")
		}
		if err := c.MarkSubmitted(deadlines.EarlyWarning, now.Add(time.Hour), now, r); err == nil {
			t.Error("a submission in the future was accepted")
		}
		if err := c.MarkSubmitted("press-release", now, now, r); err == nil {
			t.Error("an unknown stage was accepted")
		}
		if len(c.Submitted) != 0 {
			t.Errorf("submitted = %v, want nothing recorded", c.Submitted)
		}
	})
}

func TestSetFixAvailable(t *testing.T) {
	_, c := reportable(t)
	r := rules(t)
	now := t0.Add(48 * time.Hour)

	if err := c.SetFixAvailable(now.Add(24*time.Hour), now); err == nil {
		t.Error("a fix date in the future was accepted")
	}
	ev := Evaluate(c, r, now)
	if final := ev.Deadlines[2]; final.State != deadlines.Waiting || !final.Due.IsZero() {
		t.Errorf("final report = %+v, want it waiting for a fix", final)
	}

	fixed := t0.Add(30 * time.Hour)
	if err := c.SetFixAvailable(fixed, now); err != nil {
		t.Fatal(err)
	}
	ev = Evaluate(c, r, now)
	final := ev.Deadlines[2]
	if final.State != deadlines.Pending || !final.Due.Equal(fixed.AddDate(0, 0, 14)) {
		t.Errorf("final report = %+v, want it due 14 days after the fix", final)
	}
}

func TestEvaluate(t *testing.T) {
	r := rules(t)

	f := &File{}
	f.Apply([]findings.Finding{log4shell()}, "", t0)
	c := f.Cases[0]

	ev := Evaluate(c, r, t0)
	if ev.Verdict.Answer != verdict.NeedsDecision || !ev.Open() || len(ev.Deadlines) != 0 {
		t.Errorf("flagged case: verdict %s, open %v, deadlines %d; want an open decision and no deadlines", ev.Verdict.Answer, ev.Open(), len(ev.Deadlines))
	}

	if err := c.Decide(Decision{Exploitable: tri(model.No)}, t0); err != nil {
		t.Fatal(err)
	}
	ev = Evaluate(c, r, t0)
	if ev.Verdict.Answer != verdict.NotReportable || ev.Open() {
		t.Errorf("not exploitable: verdict %s, open %v", ev.Verdict.Answer, ev.Open())
	}

	_, c = reportable(t)
	now := t0.Add(30 * time.Hour)
	ev = Evaluate(c, r, now)
	if ev.Verdict.Answer != verdict.Reportable || !ev.Open() || len(ev.Deadlines) != 3 {
		t.Fatalf("exploited: verdict %s, open %v, deadlines %d", ev.Verdict.Answer, ev.Open(), len(ev.Deadlines))
	}
	want := []struct {
		state deadlines.State
		due   time.Time
	}{
		{deadlines.Overdue, t0.Add(24 * time.Hour)},
		{deadlines.Pending, t0.Add(72 * time.Hour)},
		{deadlines.Waiting, time.Time{}},
	}
	for i, w := range want {
		if d := ev.Deadlines[i]; d.State != w.state || !d.Due.Equal(w.due) {
			t.Errorf("%s: state %s, due %s; want %s, %s", d.Stage.ID, d.State, d.Due, w.state, w.due)
		}
	}

	// A reportable case whose deadlines cannot be worked out is never
	// treated as finished.
	if !(Evaluation{Verdict: verdict.Result{Answer: verdict.Reportable}}).Open() {
		t.Error("a reportable case without deadlines counts as closed")
	}
}

func TestEvaluateAllIsOrdered(t *testing.T) {
	f := &File{}
	second := log4shell()
	second.ID = "CVE-2021-3156"
	f.Apply([]findings.Finding{log4shell(), second}, "", t0)
	f.NewManual("ACME-1", "", t0)
	var ids []string
	for _, ev := range f.EvaluateAll(rules(t), t0) {
		ids = append(ids, ev.Case.ID)
	}
	if strings.Join(ids, ",") != "ACME-1,CVE-2021-3156,CVE-2021-44228" {
		t.Errorf("order = %v", ids)
	}
}

func TestSaveAndLoad(t *testing.T) {
	r := rules(t)
	f, c := reportable(t)
	f.Product = "acme-gateway"
	c.Description = "A description with: a colon, \"quotes\" and\na second line."
	if err := c.SetFixAvailable(t0.Add(2*time.Hour), t0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := c.MarkSubmitted(deadlines.EarlyWarning, t0.Add(time.Hour), t0.Add(3*time.Hour), r); err != nil {
		t.Fatal(err)
	}
	f.NewManual("ACME-2026-001", "Auth bypass", t0)

	dir := filepath.Join(t.TempDir(), "state", "nested")
	path := filepath.Join(dir, FileName)
	if err := f.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), "# Reportable case file.") {
		t.Error("the file does not start with its explanation")
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Product != "acme-gateway" || len(loaded.Cases) != 2 {
		t.Fatalf("loaded = %+v", loaded)
	}
	got := loaded.Find("CVE-2021-44228")
	if got == nil {
		t.Fatal("the case is missing after loading")
	}
	if got.Assessment.Exploited != model.Yes || got.AwareAt == nil || !got.AwareAt.Equal(t0) {
		t.Errorf("assessment = %+v, aware at = %v", got.Assessment, got.AwareAt)
	}
	if !got.FirstDetected.Equal(c.FirstDetected) || !got.Submitted[deadlines.EarlyWarning].Equal(t0.Add(time.Hour)) {
		t.Errorf("times were not kept: first detected %s, submitted %v", got.FirstDetected, got.Submitted)
	}
	if got.Description != c.Description || len(got.Components) != 1 || got.Components[0] != log4j {
		t.Errorf("content was not kept: %+v", got)
	}
	if len(got.History) != len(c.History) {
		t.Errorf("history has %d entries, want %d", len(got.History), len(c.History))
	}
	// The verdict and deadlines worked out from the loaded file are the same.
	now := t0.Add(4 * time.Hour)
	a, b := Evaluate(c, r, now), Evaluate(got, r, now)
	if a.Verdict.Answer != b.Verdict.Answer || len(a.Deadlines) != len(b.Deadlines) {
		t.Fatalf("the loaded case evaluates differently: %+v / %+v", a.Verdict, b.Verdict)
	}
	for i := range a.Deadlines {
		if a.Deadlines[i].State != b.Deadlines[i].State || !a.Deadlines[i].Due.Equal(b.Deadlines[i].Due) {
			t.Errorf("deadline %d differs after loading", i)
		}
	}

	// Saving what was loaded gives the same bytes: the file is stable in
	// version control.
	second := filepath.Join(dir, "again.yaml")
	if err := loaded.Save(second); err != nil {
		t.Fatal(err)
	}
	raw2, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(raw2) {
		t.Errorf("saving a loaded file changed it:\n--- first\n%s\n--- second\n%s", raw, raw2)
	}

	// No temporary files are left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("the directory holds %d files, want only the two saved", len(entries))
	}
}

func TestLoad(t *testing.T) {
	write := func(content string) string {
		path := filepath.Join(t.TempDir(), FileName)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("no file yet", func(t *testing.T) {
		f, err := Load(filepath.Join(t.TempDir(), FileName))
		if err != nil || len(f.Cases) != 0 {
			t.Errorf("file = %+v, err = %v; want an empty record", f, err)
		}
	})

	t.Run("edited by hand", func(t *testing.T) {
		f, err := Load(write(`
schema: 1
cases:
  - id: cve-2021-44228
    assessment:
      exploitable_in_product: Yes
      exploited_in_product: no
`))
		if err != nil {
			t.Fatal(err)
		}
		c := f.Cases[0]
		if c.ID != "CVE-2021-44228" || c.Origin != OriginScan {
			t.Errorf("case = %+v", c)
		}
		if c.Assessment.Exploitable != model.Yes || c.Assessment.Exploited != model.No {
			t.Errorf("assessment = %+v", c.Assessment)
		}
	})

	t.Run("a missing answer means unknown", func(t *testing.T) {
		f, err := Load(write("schema: 1\ncases:\n  - id: CVE-2021-44228\n"))
		if err != nil {
			t.Fatal(err)
		}
		if a := f.Cases[0].Assessment; a.Exploitable != model.Unknown || a.Exploited != model.Unknown {
			t.Errorf("assessment = %+v", a)
		}
	})

	for name, content := range map[string]string{
		"a case without an id":     "schema: 1\ncases:\n  - title: nameless\n",
		"the same case twice":      "schema: 1\ncases:\n  - id: CVE-2021-44228\n  - id: cve-2021-44228\n",
		"a newer schema":           "schema: 99\ncases: []\n",
		"an answer that is a typo": "schema: 1\ncases:\n  - id: CVE-2021-44228\n    assessment:\n      exploited_in_product: maybe\n",
		"invalid YAML":             "schema: 1\ncases: [\n",
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			if _, err := Load(write(content)); err == nil {
				t.Error("accepted")
			}
		})
	}
}
