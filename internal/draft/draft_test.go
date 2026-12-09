package draft

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Ehceyn/reportable/internal/cases"
	"github.com/Ehceyn/reportable/internal/config"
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

// flagged returns a case as a check leaves it: flagged, not yet decided.
func flagged() *cases.Case {
	f := &cases.File{}
	f.Apply([]findings.Finding{{
		ID:          "CVE-2021-44228",
		Aliases:     []string{"GHSA-jfh8-c2jp-5v3q"},
		Title:       "Apache Log4j2 Remote Code Execution Vulnerability",
		Description: "Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP endpoints.",
		Severity:    "10.0",
		Components:  []model.Component{{Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1"}},
		Evidence: []feeds.Evidence{
			{Source: feeds.SourceKEV, Ref: "CVE-2021-44228", Since: "2021-12-10", Detail: "known use in ransomware campaigns"},
			{Source: feeds.SourceEUVD, Ref: "EUVD-2021-34768", Since: "2021-12-10"},
		},
	}}, "2.4.1", aware.Add(-time.Hour))
	return f.Cases[0]
}

// reportable returns the evaluation of a case recorded as exploited.
func reportable(t *testing.T) cases.Evaluation {
	t.Helper()
	c := flagged()
	yes := model.Yes
	if err := c.Decide(cases.Decision{Exploited: &yes, AwareAt: &aware, Note: "seen in the\ngateway logs"}, now); err != nil {
		t.Fatal(err)
	}
	return cases.Evaluate(c, rules(t), now)
}

var acme = config.Config{Manufacturer: "Acme GmbH", MemberStates: []string{"DE", "FR"}}

// wellFormed checks what must hold for every draft, whatever its content.
func wellFormed(t *testing.T, stage, text string) {
	t.Helper()
	for _, artefact := range []string{"<no value>", "{{", "}}", "%!", "<nil>"} {
		if strings.Contains(text, artefact) {
			t.Errorf("%s: the draft contains a template artefact (%s)", stage, artefact)
		}
	}
	for _, want := range []string{
		"CVE-2021-44228",
		"Nothing has been submitted",
		"This is not legal advice",
		PortalURL,
		"[FILL IN: ",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("%s: the draft lacks %q", stage, want)
		}
	}
	if strings.Contains(text, "\n\n\n\n") {
		t.Errorf("%s: the draft has runs of blank lines", stage)
	}
}

func TestRenderEarlyWarning(t *testing.T) {
	text, err := Render(deadlines.EarlyWarning, reportable(t), acme, "acme-gateway", now)
	if err != nil {
		t.Fatal(err)
	}
	wellFormed(t, "early warning", text)
	for _, want := range []string{
		"# Early warning: CVE-2021-44228",
		"**Due: 2026-12-10 10:00 UTC** (Article 14(2)(a)",
		"Active exploitation of CVE-2021-44228 affecting acme-gateway 2.4.1",
		"Acme GmbH",
		"Germany, France",
		"### 6. Product name (max. 255 characters)\n\nacme-gateway\n",
		"### 7. Product version (max. 255 characters)\n\n2.4.1\n",
		"### v26. Date and time when you became aware of the actively exploited vulnerability\n\n2026-12-09 10:00 UTC\n",
		"### 12. Component name (max. 255 characters)\n\norg.apache.logging.log4j:log4j-core 2.14.1\n",
		"### v19. CVE ID\n\nCVE-2021-44228\n",
		"### v20. EUVD ID\n\nEUVD-2021-34768\n",
		"- Listed as exploited by CISA KEV (CVE-2021-44228) since 2021-12-10; known use in ransomware campaigns",
		"- Listed as exploited by ENISA EUVD (EUVD-2021-34768) since 2021-12-10",
		"Your recorded note: seen in the gateway logs",
		"Article 14(8)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the early warning lacks %q", want)
		}
	}
	if strings.Contains(text, "**Warning:**") {
		t.Error("the draft warns about an unrecorded time of awareness, but it is recorded")
	}
}

func TestRenderNotification(t *testing.T) {
	text, err := Render(deadlines.Notification, reportable(t), acme, "acme-gateway", now)
	if err != nil {
		t.Fatal(err)
	}
	wellFormed(t, "72-hour notification", text)
	for _, want := range []string{
		"CVE-2021-44228",
		"**Due: 2026-12-12 10:00 UTC** (Article 14(2)(b)",
		"Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP endpoints.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the 72-hour notification lacks %q", want)
		}
	}
}

func TestRenderFinalReport(t *testing.T) {
	ev := reportable(t)

	// Before a fix exists the due date is not known, and the draft says so.
	text, err := Render(deadlines.FinalReport, ev, acme, "acme-gateway", now)
	if err != nil {
		t.Fatal(err)
	}
	wellFormed(t, "final report", text)
	for _, want := range []string{
		"**Due: 14 days after a corrective or mitigating measure is available** (Article 14(2)(c)).",
		"reportable mark CVE-2021-44228 --fix-available <time>",
		"[FILL IN: date and time the measure became available]",
		"Published severity score for this vulnerability: 10.0",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the final report lacks %q", want)
		}
	}

	// Once the fix is recorded, the date is worked out.
	fixed := time.Date(2026, 12, 11, 16, 0, 0, 0, time.UTC)
	later := fixed.Add(time.Hour)
	if err := ev.Case.SetFixAvailable(fixed, later); err != nil {
		t.Fatal(err)
	}
	text, err = Render(deadlines.FinalReport, cases.Evaluate(ev.Case, rules(t), later), acme, "acme-gateway", later)
	if err != nil {
		t.Fatal(err)
	}
	wellFormed(t, "final report", text)
	for _, want := range []string{
		"**Due: 2026-12-25 16:00 UTC** (Article 14(2)(c)",
		"### v22. Date when a corrective or mitigating measure became available\n\n2026-12-11 16:00 UTC\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the final report lacks %q", want)
		}
	}
	if strings.Contains(text, "No such date is recorded yet") {
		t.Error("the final report still says no fix date is recorded")
	}
}

// What the tool does not know is left for the user to fill in, never guessed.
func TestRenderWithoutSettings(t *testing.T) {
	c := flagged()
	c.ProductVersions = nil
	c.Components = nil
	c.Title, c.Description, c.Severity = "", "", ""
	yes := model.Yes
	if err := c.Decide(cases.Decision{Exploited: &yes, AwareAt: &aware}, now); err != nil {
		t.Fatal(err)
	}
	ev := cases.Evaluate(c, rules(t), now)

	for _, stage := range Stages {
		text, err := Render(stage, ev, config.Config{}, "", now)
		if err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
		wellFormed(t, stage, text)
	}
	text, _ := Render(deadlines.EarlyWarning, ev, config.Config{}, "", now)
	for _, want := range []string{
		"Active exploitation of CVE-2021-44228 affecting [FILL IN: product name]",
		"[FILL IN: the official name of the affected product]",
		"[FILL IN: every affected version, release, build or model]",
		"[FILL IN: every Member State where you know the product has been made available]",
		"Filled in by the platform from your registration.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the early warning lacks %q", want)
		}
	}
}

func TestSettingsOverrideTheSBOM(t *testing.T) {
	cfg := config.Config{Product: "Acme Gateway Pro", ProductVersion: "9.9"}
	text, err := Render(deadlines.EarlyWarning, reportable(t), cfg, "acme-gateway", now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "### 6. Product name (max. 255 characters)\n\nAcme Gateway Pro\n") {
		t.Error("the product name from the settings was not used")
	}
	// The versions actually seen by the checks are more specific than the setting.
	if !strings.Contains(text, "### 7. Product version (max. 255 characters)\n\n2.4.1\n") {
		t.Error("the product version recorded by the check was not used")
	}
}

// A case file edited by hand can say "exploited" without a time of awareness.
// The draft then uses the time of first detection, and says so loudly.
func TestRenderWarnsWhenAwarenessIsAssumed(t *testing.T) {
	c := flagged()
	c.Assessment.Exploited = model.Yes
	ev := cases.Evaluate(c, rules(t), now)
	if !ev.Verdict.AwareAtAssumed {
		t.Fatal("the verdict does not flag the assumed time of awareness")
	}
	text, err := Render(deadlines.EarlyWarning, ev, acme, "acme-gateway", now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "**Warning:** the time you became aware was not recorded") {
		t.Error("the draft does not warn that the time of awareness is assumed")
	}
	if !strings.Contains(text, "**Due: 2026-12-10 09:00 UTC**") {
		t.Error("the deadline is not counted from the time of first detection")
	}
}

func TestRenderRefusesWhenNothingIsDue(t *testing.T) {
	ev := cases.Evaluate(flagged(), rules(t), now)
	for _, stage := range Stages {
		if _, err := Render(stage, ev, acme, "acme-gateway", now); !errors.Is(err, ErrNotReportable) {
			t.Errorf("%s: error = %v, want ErrNotReportable for an undecided case", stage, err)
		}
	}
	if _, err := Render("press-release", reportable(t), acme, "acme-gateway", now); err == nil {
		t.Error("an unknown stage was rendered")
	}
}

// The platform cuts fields off at a fixed length; the suggested texts must fit.
func TestSuggestedTextsFitThePlatformLimits(t *testing.T) {
	ev := reportable(t)
	long := strings.Repeat("Übergrößenträger ", 40) // 680 characters, more bytes
	text, err := Render(deadlines.EarlyWarning, ev, config.Config{}, long, now)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "Active exploitation of") || strings.HasPrefix(line, "Übergrößenträger") {
			checked++
			if n := utf8.RuneCountInString(line); n > 255 {
				t.Errorf("a value for a 255-character field is %d characters long", n)
			}
			if !strings.HasSuffix(line, "…") {
				t.Errorf("a shortened value does not show that it was cut: %q", line[len(line)-20:])
			}
		}
	}
	if checked != 2 {
		t.Errorf("checked %d fields, want the title and the product name", checked)
	}
}

func TestLimit(t *testing.T) {
	tests := []struct {
		n    int
		in   string
		want string
	}{
		{10, "short", "short"},
		{5, "exact", "exact"},
		{5, "longer text", "long…"},
		{6, "word boundary", "word…"}, // no space left before the ellipsis
		{4, "äöüßé", "äöü…"},          // counted in characters, not bytes
		{255, "", ""},
	}
	for _, tt := range tests {
		got := limit(tt.n, tt.in)
		if got != tt.want {
			t.Errorf("limit(%d, %q) = %q, want %q", tt.n, tt.in, got, tt.want)
		}
		if utf8.RuneCountInString(got) > tt.n {
			t.Errorf("limit(%d, %q) is %d characters long", tt.n, tt.in, utf8.RuneCountInString(got))
		}
	}
}

func TestWriteNeverOverwritesWithoutForce(t *testing.T) {
	state := t.TempDir()
	ev := reportable(t)

	written, err := Write(state, Stages, ev, acme, "acme-gateway", now, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 3 {
		t.Fatalf("wrote %d drafts, want 3", len(written))
	}
	wantNames := []string{"1-early-warning.md", "2-72-hour-notification.md", "3-final-report.md"}
	for i, w := range written {
		if w.Kept || filepath.Base(w.Path) != wantNames[i] || filepath.Dir(w.Path) != Dir(state, "CVE-2021-44228") {
			t.Errorf("draft %d = %+v", i, w)
		}
		if w.Path != Path(state, "CVE-2021-44228", w.Stage) {
			t.Errorf("Path() disagrees with where the draft was written: %s", w.Path)
		}
	}

	// The user fills in the early warning.
	edited := []byte("my finished early warning\n")
	if err := os.WriteFile(written[0].Path, edited, 0o644); err != nil {
		t.Fatal(err)
	}

	again, err := Write(state, Stages, ev, acme, "acme-gateway", now.Add(time.Hour), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range again {
		if !w.Kept {
			t.Errorf("%s was written again although it existed", filepath.Base(w.Path))
		}
	}
	if got, _ := os.ReadFile(written[0].Path); string(got) != string(edited) {
		t.Error("the user's edited draft was overwritten")
	}

	// With force, and only with force, it is replaced.
	forced, err := Write(state, []string{deadlines.EarlyWarning}, ev, acme, "acme-gateway", now, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(forced) != 1 || forced[0].Kept {
		t.Errorf("forced = %+v", forced)
	}
	if got, _ := os.ReadFile(written[0].Path); !strings.HasPrefix(string(got), "# Early warning: CVE-2021-44228") {
		t.Error("--force did not replace the draft")
	}

	// Nothing is written for a case that is not reportable.
	other := t.TempDir()
	if _, err := Write(other, Stages, cases.Evaluate(flagged(), rules(t), now), acme, "", now, false); !errors.Is(err, ErrNotReportable) {
		t.Errorf("error = %v, want ErrNotReportable", err)
	}
	if entries, _ := os.ReadDir(other); len(entries) != 0 {
		t.Error("files were created for a case that is not reportable")
	}
}

// A case identifier comes from outside (a database, or the command line) and
// becomes a directory name. It must never lead out of the drafts directory.
func TestDraftDirectoryStaysInsideTheStateDirectory(t *testing.T) {
	state := filepath.Join("some", "state")
	base := filepath.Join(state, "drafts")
	for _, id := range []string{"CVE-2021-44228", "../../etc/passwd", `..\..\windows`, "..", ".", "", "a/b", "C:evil", "name with spaces", "con:"} {
		dir := Dir(state, id)
		if filepath.Dir(dir) != base {
			t.Errorf("Dir(%q) = %q, which is not directly inside %q", id, dir, base)
		}
		name := filepath.Base(dir)
		if name == "." || name == ".." || name == "" || strings.ContainsAny(name, `/\: `) {
			t.Errorf("Dir(%q) uses the unsafe name %q", id, name)
		}
	}
	// Names Windows reserves in every directory, and names too long for a
	// file system, are changed rather than left to fail later.
	for _, id := range []string{"CON", "nul", "COM1", "LPT9.txt", "aux.report"} {
		if name := filepath.Base(Dir(state, id)); !strings.HasPrefix(name, "case-") {
			t.Errorf("Dir(%q) uses the reserved name %q", id, name)
		}
	}
	if name := filepath.Base(Dir(state, "CONSOLE-2026-1")); name != "CONSOLE-2026-1" {
		t.Errorf("an identifier that merely starts like a reserved name was changed to %q", name)
	}
	if name := filepath.Base(Dir(state, strings.Repeat("x", 5000))); len(name) > 100 {
		t.Errorf("a very long identifier gives a name of %d characters", len(name))
	}
	// The real directory can be created for each of them.
	root := t.TempDir()
	for _, id := range []string{"CON", "NUL.txt", "../up", strings.Repeat("y", 5000)} {
		if err := os.MkdirAll(Dir(root, id), 0o755); err != nil {
			t.Errorf("the draft directory for %q cannot be created: %v", id[:min(len(id), 20)], err)
		}
	}
	if got := filepath.Base(Dir(state, "CVE-2021-44228")); got != "CVE-2021-44228" {
		t.Errorf("an ordinary identifier was changed to %q", got)
	}
	if Path(state, "CVE-2021-44228", "press-release") != "" {
		t.Error("Path returned a file for an unknown stage")
	}
}
