package deadlines

import (
	"strings"
	"testing"
	"time"
)

// This test pins the legal deadlines. It fails if data/deadlines.yaml is
// edited without the same change being made here, so that a deadline cannot
// change by accident. If the law or its reading changes, change both, and
// quote the legal text in the pull request.
func TestBuiltInDeadlinesMatchArticle14(t *testing.T) {
	rules, err := Load()
	if err != nil {
		t.Fatal(err)
	}

	// Article 71(2): Article 14 applies from 11 September 2026.
	wantFrom := time.Date(2026, 9, 11, 0, 0, 0, 0, time.FixedZone("CEST", 2*60*60))
	if !rules.AppliesFrom.Equal(wantFrom) {
		t.Errorf("applies_from = %v, want %v", rules.AppliesFrom, wantFrom)
	}

	start := time.Date(2026, 12, 9, 14, 30, 0, 0, time.UTC)
	want := []struct {
		id, from, basis string
		due             time.Time
	}{
		// Article 14(2)(a): within 24 hours of becoming aware.
		{EarlyWarning, FromAware, "Article 14(2)(a)", time.Date(2026, 12, 10, 14, 30, 0, 0, time.UTC)},
		// Article 14(2)(b): within 72 hours of becoming aware.
		{Notification, FromAware, "Article 14(2)(b)", time.Date(2026, 12, 12, 14, 30, 0, 0, time.UTC)},
		// Article 14(2)(c): no later than 14 days after a corrective or
		// mitigating measure is available.
		{FinalReport, FromFixAvailable, "Article 14(2)(c)", time.Date(2026, 12, 23, 14, 30, 0, 0, time.UTC)},
	}
	if len(rules.Stages) != len(want) {
		t.Fatalf("got %d stages, want %d", len(rules.Stages), len(want))
	}
	for i, w := range want {
		s := rules.Stages[i]
		if s.ID != w.id {
			t.Errorf("stage %d: id = %q, want %q (stages must be in submission order)", i, s.ID, w.id)
		}
		if s.CountedFrom != w.from {
			t.Errorf("%s: counted_from = %q, want %q", s.ID, s.CountedFrom, w.from)
		}
		if s.LegalBasis != w.basis {
			t.Errorf("%s: legal_basis = %q, want %q", s.ID, s.LegalBasis, w.basis)
		}
		if got := s.Due(start); !got.Equal(w.due) {
			t.Errorf("%s: due = %v, want %v", s.ID, got, w.due)
		}
	}
}

func TestParseRejectsBrokenFiles(t *testing.T) {
	valid := `
applies_from: "2026-09-11T00:00:00+02:00"
stages:
  - {id: early-warning, name: Early warning, within: 24h, counted_from: aware, legal_basis: "Article 14(2)(a)"}
  - {id: notification, name: Notification, within: 72h, counted_from: aware, legal_basis: "Article 14(2)(b)"}
  - {id: final-report, name: Final report, within: 14d, counted_from: fix-available, legal_basis: "Article 14(2)(c)"}
`
	if _, err := Parse([]byte(valid)); err != nil {
		t.Fatalf("the valid file was rejected: %v", err)
	}

	broken := map[string]string{
		"a missing stage":         strings.Replace(valid, `  - {id: notification, name: Notification, within: 72h, counted_from: aware, legal_basis: "Article 14(2)(b)"}`+"\n", "", 1),
		"a period with no unit":   strings.Replace(valid, "within: 24h", "within: 24", 1),
		"a period of zero":        strings.Replace(valid, "within: 24h", "within: 0h", 1),
		"a negative period":       strings.Replace(valid, "within: 24h", "within: -24h", 1),
		"an unknown unit":         strings.Replace(valid, "within: 14d", "within: 14w", 1),
		"an unknown starting":     strings.Replace(valid, "counted_from: fix-available", "counted_from: whenever", 1),
		"a bad start date":        strings.Replace(valid, "2026-09-11T00:00:00+02:00", "11 September 2026", 1),
		"a misspelled field":      strings.Replace(valid, "applies_from", "applies_form", 1),
		"a missing legal basis":   strings.Replace(valid, `, legal_basis: "Article 14(2)(a)"`, "", 1),
		"a stage defined twice":   strings.Replace(valid, "id: notification", "id: early-warning", 1),
		"something that isn't it": "just some text",
	}
	for name, content := range broken {
		if content == valid {
			t.Fatalf("test setup: %s did not change the file", name)
		}
		if _, err := Parse([]byte(content)); err == nil {
			t.Errorf("a file with %s was accepted", name)
		}
	}
}

func TestCompute(t *testing.T) {
	rules, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	aware := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	fix := time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)

	state := func(ds []Deadline) [3]State { return [3]State{ds[0].State, ds[1].State, ds[2].State} }

	t.Run("needs the time of awareness", func(t *testing.T) {
		if _, err := rules.Compute(Inputs{}, aware); err != ErrNotAware {
			t.Errorf("err = %v, want ErrNotAware", err)
		}
	})

	t.Run("one hour after becoming aware", func(t *testing.T) {
		now := aware.Add(time.Hour)
		ds, err := rules.Compute(Inputs{AwareAt: aware}, now)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := state(ds), [3]State{Pending, Pending, Waiting}; got != want {
			t.Errorf("states = %v, want %v", got, want)
		}
		if got := ds[0].Remaining(now); got != 23*time.Hour {
			t.Errorf("early warning: %v left, want 23h", got)
		}
		if got := ds[1].Remaining(now); got != 71*time.Hour {
			t.Errorf("notification: %v left, want 71h", got)
		}
		if !ds[2].Due.IsZero() {
			t.Errorf("final report: due %v, want no date before a fix is available", ds[2].Due)
		}
		if !Open(ds) {
			t.Error("the case must count as open")
		}
	})

	t.Run("a deadline is met at the exact due time and missed a second later", func(t *testing.T) {
		ds, _ := rules.Compute(Inputs{AwareAt: aware}, aware.Add(24*time.Hour))
		if ds[0].State != Pending {
			t.Errorf("at exactly 24 hours: %s, want pending", ds[0].State)
		}
		ds, _ = rules.Compute(Inputs{AwareAt: aware}, aware.Add(24*time.Hour+time.Second))
		if ds[0].State != Overdue {
			t.Errorf("one second past 24 hours: %s, want overdue", ds[0].State)
		}
		if ds[1].State != Pending {
			t.Errorf("notification after 24 hours: %s, want pending", ds[1].State)
		}
	})

	t.Run("the final report is due 14 days after the fix, not after awareness", func(t *testing.T) {
		ds, _ := rules.Compute(Inputs{AwareAt: aware, FixAvailableAt: fix}, fix)
		want := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
		if !ds[2].Due.Equal(want) {
			t.Errorf("final report due %v, want %v", ds[2].Due, want)
		}
		if ds[2].State != Pending {
			t.Errorf("final report: %s, want pending", ds[2].State)
		}
	})

	t.Run("submitted stages, on time and late", func(t *testing.T) {
		in := Inputs{
			AwareAt:        aware,
			FixAvailableAt: fix,
			Submitted: map[string]time.Time{
				EarlyWarning: aware.Add(2 * time.Hour),  // on time
				Notification: aware.Add(80 * time.Hour), // 8 hours late
			},
		}
		ds, _ := rules.Compute(in, aware.Add(100*time.Hour))
		if got, want := state(ds), [3]State{Submitted, Submitted, Pending}; got != want {
			t.Errorf("states = %v, want %v", got, want)
		}
		if ds[0].Late {
			t.Error("the early warning was on time but is marked late")
		}
		if !ds[1].Late {
			t.Error("the notification was late but is not marked late")
		}
		if !Open(ds) {
			t.Error("the final report is outstanding, so the case must count as open")
		}

		in.Submitted[FinalReport] = fix.Add(24 * time.Hour)
		ds, _ = rules.Compute(in, aware.Add(100*time.Hour))
		if Open(ds) {
			t.Error("everything is submitted, so the case must count as closed")
		}
	})

	t.Run("14 days are calendar days across a clock change", func(t *testing.T) {
		// Times are kept in UTC, so a daylight-saving change cannot move a
		// deadline by an hour.
		start := time.Date(2027, 3, 20, 12, 0, 0, 0, time.UTC)
		ds, _ := rules.Compute(Inputs{AwareAt: aware, FixAvailableAt: start}, start)
		if want := time.Date(2027, 4, 3, 12, 0, 0, 0, time.UTC); !ds[2].Due.Equal(want) {
			t.Errorf("final report due %v, want %v", ds[2].Due, want)
		}
	})
}
