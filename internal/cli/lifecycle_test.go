package cli_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ehceyn/reportable/internal/cases"
	"github.com/Ehceyn/reportable/internal/cli"
)

const (
	log4shell = "CVE-2021-44228"
	followUp  = "CVE-2021-45046"
)

var log4shellSBOM = filepath.Join(fixturesDir, "log4shell-cyclonedx-json", "sbom.cdx.json")

func (r *runner) at(value string) {
	r.t.Helper()
	now, err := time.Parse(time.RFC3339, value)
	if err != nil {
		r.t.Fatal(err)
	}
	r.now = now
}

// ok runs a command that must succeed and returns what it printed.
func (r *runner) ok(args ...string) string {
	r.t.Helper()
	code, stdout, stderr := r.run(args...)
	if code != cli.ExitOK {
		r.t.Fatalf("reportable %s: exit code %d\n%s%s", strings.Join(args, " "), code, stdout, stderr)
	}
	return stdout
}

// fails runs a command that must be refused, and returns the error message.
func (r *runner) fails(args ...string) string {
	r.t.Helper()
	code, stdout, stderr := r.run(args...)
	if code != cli.ExitError {
		r.t.Fatalf("reportable %s: exit code %d, want an error\n%s", strings.Join(args, " "), code, stdout)
	}
	if !strings.HasPrefix(stderr, "reportable: ") {
		r.t.Errorf("reportable %s: the error message is %q, want it to start with \"reportable: \"", strings.Join(args, " "), stderr)
	}
	return stderr
}

func (r *runner) read(parts ...string) string {
	r.t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{r.stateDir}, parts...)...))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(data)
}

func (r *runner) exists(parts ...string) bool {
	_, err := os.Stat(filepath.Join(append([]string{r.stateDir}, parts...)...))
	return err == nil
}

func contains(t *testing.T, what, text string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("%s lacks %q:\n%s", what, want, text)
		}
	}
}

// TestLifecycle follows one product through the whole story: a vulnerability
// is flagged, assessed, found to be exploited, reported in three steps, and
// closed.
func TestLifecycle(t *testing.T) {
	r := newRunner(t)

	// --- 9 December, 12:00. The check flags two exploited vulnerabilities.
	code, out := r.check(log4shellSBOM)
	if code != cli.ExitNeedsDecision || out.Answer != "needs-decision" {
		t.Fatalf("first check: exit code %d, answer %q; want 2 and needs-decision", code, out.Answer)
	}
	for _, id := range []string{log4shell, followUp} {
		c := out.find(t, id)
		if !c.New || c.Answer != "needs-decision" || !c.ActionOpen || !c.Present || c.FirstDetected != "2026-12-09T12:00:00Z" {
			t.Errorf("first check, %s = %+v", id, c)
		}
		if len(c.Deadlines) != 0 || c.AwareAt != "" {
			t.Errorf("%s: a deadline is running before anyone decided anything: %+v", id, c)
		}
	}
	if r.exists("drafts") {
		t.Error("notification drafts were written before anything was found to be reportable")
	}
	record := r.read(cases.FileName)
	if strings.Contains(record, "reportable-sbom-") {
		t.Error("the case file names the temporary copy of the SBOM, not the user's file")
	}
	contains(t, "the case file", record, "sbom.cdx.json", "type: detected")

	// --- 13:00. The scheduled check runs again. Nothing is new, and the time
	// of first detection, which the record relies on, has not moved.
	r.at("2026-12-09T13:00:00Z")
	code, out = r.check(log4shellSBOM)
	if code != cli.ExitNeedsDecision {
		t.Errorf("second check: exit code %d", code)
	}
	for _, id := range []string{log4shell, followUp} {
		if c := out.find(t, id); c.New || c.FirstDetected != "2026-12-09T12:00:00Z" {
			t.Errorf("second check, %s: new = %v, first detected = %s", id, c.New, c.FirstDetected)
		}
	}

	// --- The team assesses the second one: it cannot be exploited here.
	stdout := r.ok("decide", followUp, "--exploitable", "no", "--by", "A. Okafor", "--note", "JNDI lookups are disabled in our build")
	contains(t, "decide", stdout, followUp+": not reportable.", "paragraph 218")

	// --- "Exploited" without saying when is refused, and changes nothing.
	before := r.read(cases.FileName)
	contains(t, "the error", r.fails("decide", log4shell, "--exploited", "yes"), "--aware-at")
	contains(t, "the error", r.fails("decide", log4shell, "--exploited", "yes", "--aware-at", "2026-12-09 10:00"), "time zone")
	contains(t, "the error", r.fails("decide", log4shell, "--exploited", "yes", "--aware-at", "2026-12-09T18:00:00Z"), "in the future")
	contains(t, "the error", r.fails("decide", log4shell, "--exploitable", "no", "--exploited", "yes", "--aware-at", "now"), "cannot be both")
	contains(t, "the error", r.fails("decide", log4shell, "CVE-2000-0001", "--exploitable", "no"), "there is no case CVE-2000-0001")
	if r.read(cases.FileName) != before {
		t.Error("a refused decision changed the case file")
	}

	// --- Evidence of exploitation in the product was found at 10:00 UTC
	// (given here as local time). The clock starts there, not now.
	stdout = r.ok("decide", log4shell, "--exploited", "yes", "--aware-at", "2026-12-09T11:00:00+01:00", "--by", "A. Okafor")
	contains(t, "decide", stdout,
		log4shell+": REPORTABLE under Article 14.",
		"You became aware: 2026-12-09 10:00 UTC",
		"due 2026-12-10 10:00 UTC, in 21 hours (Article 14(2)(a))",
		"due 2026-12-12 10:00 UTC",
		"1-early-warning.md (written)",
		"2-72-hour-notification.md (written)",
		"3-final-report.md (written)",
		"https://portal.cra-srp.enisa.europa.eu",
	)
	earlyWarning := []string{"drafts", log4shell, "1-early-warning.md"}
	finalReport := []string{"drafts", log4shell, "3-final-report.md"}
	contains(t, "the early-warning draft", r.read(earlyWarning...),
		"# Early warning: "+log4shell,
		"**Due: 2026-12-10 10:00 UTC**",
		"acme-gateway",
		"2026-12-09 10:00 UTC",
	)
	if r.exists("drafts", followUp) {
		t.Error("drafts were written for the case that is not reportable")
	}

	// The user fills in the early warning.
	const filledIn = "FILLED IN BY HAND\n"
	if err := os.WriteFile(filepath.Join(append([]string{r.stateDir}, earlyWarning...)...), []byte(filledIn), 0o644); err != nil {
		t.Fatal(err)
	}

	// --- The next check says a report is due, and leaves the drafts alone.
	code, out = r.check(log4shellSBOM)
	if code != cli.ExitReportable || out.Answer != "yes" {
		t.Fatalf("check after the decision: exit code %d, answer %q; want 3 and yes", code, out.Answer)
	}
	c := out.find(t, log4shell)
	if c.Answer != "yes" || c.Rule != "exploited-in-product" || !c.ActionOpen || c.AwareAt != "2026-12-09T10:00:00Z" {
		t.Errorf("%s = %+v", log4shell, c)
	}
	wantDeadlines := [][3]string{
		{"early-warning", "pending", "2026-12-10T10:00:00Z"},
		{"notification", "pending", "2026-12-12T10:00:00Z"},
		{"final-report", "waiting", ""},
	}
	if len(c.Deadlines) != len(wantDeadlines) {
		t.Fatalf("deadlines = %+v", c.Deadlines)
	}
	for i, w := range wantDeadlines {
		if d := c.Deadlines[i]; d.Stage != w[0] || d.State != w[1] || d.Due != w[2] {
			t.Errorf("deadline %d = %+v, want %v", i, d, w)
		}
	}
	if other := out.find(t, followUp); other.Answer != "no" || other.Rule != "not-exploitable-in-product" || other.ActionOpen {
		t.Errorf("%s = %+v", followUp, other)
	}
	if r.read(earlyWarning...) != filledIn {
		t.Error("a check overwrote the draft the user had filled in")
	}
	if code, _ := r.check(log4shellSBOM, "--fail-on", "never"); code != cli.ExitOK {
		t.Errorf("--fail-on never: exit code %d", code)
	}
	if code, _ := r.check(log4shellSBOM, "--fail-on", "reportable"); code != cli.ExitReportable {
		t.Errorf("--fail-on reportable: exit code %d, want 3", code)
	}

	// --- Submissions are recorded in the platform's order.
	contains(t, "the error", r.fails("mark", log4shell, "--submitted", "notification"), "early warning")
	contains(t, "the error", r.fails("mark", log4shell, "--submitted", "early-warning", "--at", "2026-12-09T09:00:00Z"), "before the time of awareness")
	contains(t, "the error", r.fails("mark", followUp, "--submitted", "early-warning"), "not recorded as exploited")
	contains(t, "the error", r.fails("mark", log4shell), "--submitted or --fix-available")
	stdout = r.ok("mark", log4shell, "--submitted", "early-warning", "--at", "2026-12-09T12:30:00Z")
	contains(t, "mark", stdout, "submitted 2026-12-09 12:30 UTC")

	// --- 10 December. The early warning is in; the 72-hour notification is next.
	r.at("2026-12-10T12:00:00Z")
	code, out = r.check(log4shellSBOM)
	if c := out.find(t, log4shell); code != cli.ExitReportable || c.Deadlines[0].State != "submitted" || c.Deadlines[1].State != "pending" {
		t.Errorf("exit code %d, deadlines %+v", code, c.Deadlines)
	}
	r.ok("mark", log4shell, "--submitted", "72h")

	// Still open: the final report is owed once a fix exists.
	code, out = r.check(log4shellSBOM)
	if c := out.find(t, log4shell); code != cli.ExitReportable || !c.ActionOpen || c.Deadlines[2].State != "waiting" {
		t.Errorf("waiting for a fix: exit code %d, case %+v", code, c)
	}

	// --- 11 December, 16:00. A fixed version ships.
	r.at("2026-12-11T16:00:00Z")
	stdout = r.ok("mark", log4shell, "--fix-available", "now")
	contains(t, "mark", stdout,
		"due 2026-12-25 16:00 UTC, in 14 days (Article 14(2)(c))",
		"reportable draft "+log4shell+" --stage final-report --force",
	)
	contains(t, "the final-report draft before it is refreshed", r.read(finalReport...), "No such date is recorded yet")
	stdout = r.ok("draft", log4shell, "--stage", "final-report", "--force")
	contains(t, "draft", stdout, "Wrote ")
	contains(t, "the refreshed final-report draft", r.read(finalReport...),
		"**Due: 2026-12-25 16:00 UTC**",
		"2026-12-11 16:00 UTC",
	)
	if r.read(earlyWarning...) != filledIn {
		t.Error("refreshing one draft replaced another")
	}

	// --- 20 December. The final report is submitted: nothing is outstanding.
	r.at("2026-12-20T09:00:00Z")
	stdout = r.ok("mark", log4shell, "--submitted", "final-report")
	contains(t, "mark", stdout, "All three notifications are recorded as submitted")

	code, out = r.check(log4shellSBOM)
	if code != cli.ExitOK || out.Answer != "no" {
		t.Errorf("after the final report: exit code %d, answer %q; want 0 and no", code, out.Answer)
	}
	if c := out.find(t, log4shell); c.Answer != "yes" || c.ActionOpen {
		t.Errorf("after the final report, %s = %+v; want it on record as reportable with nothing to do", log4shell, c)
	}

	stdout = r.ok("status")
	contains(t, "status", stdout,
		"REPORTABLE (1)",
		"Final report:          submitted 2026-12-20 09:00 UTC",
		"NOT REPORTABLE (1)",
		"Reportable under Article 14: NOTHING OUTSTANDING",
		"This is not legal advice.",
	)

	// --- The record tells the story in order.
	file, err := cases.Load(filepath.Join(r.stateDir, cases.FileName))
	if err != nil {
		t.Fatal(err)
	}
	var history []string
	for _, e := range file.Find(log4shell).History {
		history = append(history, e.At.Format("01-02 15:04")+" "+e.Type)
	}
	want := []string{
		"12-09 12:00 detected",
		"12-09 13:00 decided",
		"12-09 13:00 submitted",
		"12-10 12:00 submitted",
		"12-11 16:00 fix-available",
		"12-20 09:00 submitted",
	}
	if strings.Join(history, "\n") != strings.Join(want, "\n") {
		t.Errorf("history:\n%s\nwant:\n%s", strings.Join(history, "\n"), strings.Join(want, "\n"))
	}
	if file.Product != "acme-gateway" {
		t.Errorf("product on record = %q", file.Product)
	}
}

// A deadline that has passed is reported as overdue, by how much.
func TestOverdue(t *testing.T) {
	r := newRunner(t)
	r.check(log4shellSBOM)
	r.ok("decide", log4shell, "--exploited", "yes", "--aware-at", "2026-12-09T10:00:00Z")

	r.at("2026-12-10T16:00:00Z")
	code, out := r.check(log4shellSBOM)
	if c := out.find(t, log4shell); code != cli.ExitReportable || c.Deadlines[0].State != "overdue" || c.Deadlines[1].State != "pending" {
		t.Errorf("exit code %d, deadlines %+v", code, c.Deadlines)
	}
	contains(t, "status", r.ok("status"), "OVERDUE by 6 hours (was due 2026-12-10 10:00 UTC, Article 14(2)(a))")

	// Submitting late is recorded as late, not hidden.
	contains(t, "mark", r.ok("mark", log4shell, "--submitted", "ew"), "(after the deadline of 2026-12-10 10:00 UTC)")
}

// When the vulnerable component is upgraded, open cases stay open: versions
// already shipped may still contain the vulnerability.
func TestComponentNoLongerPresent(t *testing.T) {
	r := newRunner(t)
	r.check(log4shellSBOM)

	r.at("2026-12-10T12:00:00Z")
	clean := filepath.Join(fixturesDir, "clean-cyclonedx-xml", "sbom.xml")
	code, out := r.check(clean)
	if code != cli.ExitNeedsDecision || out.Answer != "needs-decision" || len(out.Cases) != 2 {
		t.Fatalf("exit code %d, answer %q, %d cases; want the two cases still open", code, out.Answer, len(out.Cases))
	}
	for _, c := range out.Cases {
		if c.Present || c.New || c.FirstDetected != "2026-12-09T12:00:00Z" {
			t.Errorf("%s = %+v", c.ID, c)
		}
	}
	_, stdout, _ := r.run(append([]string{"check", "--sbom", clean}, feedFlags...)...)
	contains(t, "the report", stdout, "not found in the latest check; versions you already shipped may still contain it")

	// It comes back in a later build: the same case, not a new one.
	r.at("2026-12-11T12:00:00Z")
	_, out = r.check(log4shellSBOM)
	if c := out.find(t, log4shell); !c.Present || c.New || c.FirstDetected != "2026-12-09T12:00:00Z" {
		t.Errorf("%s = %+v", log4shell, c)
	}
}

// A source directory is scanned for lockfiles, and the component list can be
// kept as an SBOM that gives the same answer when checked.
func TestCheckDirectory(t *testing.T) {
	r := newRunner(t)
	sbomOut := filepath.Join(t.TempDir(), "out.cdx.json")
	dir := filepath.Join("..", "..", "testdata", "dirs", "gradle-log4j")

	code, out := r.checkTarget("--dir", dir, "--sbom-out", sbomOut, "--product", "Acme Thing", "--product-version", "1.0")
	if code != cli.ExitNeedsDecision || out.Answer != "needs-decision" {
		t.Fatalf("exit code %d, answer %q", code, out.Answer)
	}
	if len(out.Cases) != 2 || out.Cases[0].ID != log4shell || out.Cases[1].ID != followUp {
		t.Errorf("cases = %+v", out.Cases)
	}
	if out.Components.Checked != 2 || len(out.Components.Unchecked) != 0 || out.Product.Name != "Acme Thing" {
		t.Errorf("checked %d, unchecked %d, product %q", out.Components.Checked, len(out.Components.Unchecked), out.Product.Name)
	}
	if src := out.find(t, log4shell).Components[0].Source; !strings.HasSuffix(filepath.ToSlash(src), "gradle.lockfile") {
		t.Errorf("the component's source is %q, want the lockfile", src)
	}

	// The SBOM that was written is one this tool reads, with the same result.
	second := newRunner(t)
	code, again := second.check(sbomOut)
	if code != cli.ExitNeedsDecision || len(again.Cases) != 2 || again.Components.Checked != 2 || again.Product.Name != "Acme Thing" {
		t.Errorf("checking the written SBOM: exit code %d, %d cases, %d components, product %q",
			code, len(again.Cases), again.Components.Checked, again.Product.Name)
	}

	// --sbom-out is for scans; with an SBOM as input it is a mistake.
	contains(t, "the error", r.fails("check", "--sbom", sbomOut, "--sbom-out", sbomOut+".2"), "--sbom-out")
}

func TestFailOn(t *testing.T) {
	for failOn, want := range map[string]int{
		"decision":   cli.ExitNeedsDecision,
		"reportable": cli.ExitOK,
		"never":      cli.ExitOK,
	} {
		r := newRunner(t)
		code, out := r.check(log4shellSBOM, "--fail-on", failOn)
		if code != want || out.Answer != "needs-decision" {
			t.Errorf("--fail-on %s: exit code %d (want %d), answer %q", failOn, code, want, out.Answer)
		}
	}
}

func TestGitHubActions(t *testing.T) {
	r := newRunner(t)
	dir := t.TempDir()
	summary, output := filepath.Join(dir, "summary.md"), filepath.Join(dir, "output.txt")
	// GitHub appends to these files across steps; what is there must stay.
	if err := os.WriteFile(output, []byte("earlier=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.env = map[string]string{"GITHUB_STEP_SUMMARY": summary, "GITHUB_OUTPUT": output}

	if code, _ := r.check(log4shellSBOM); code != cli.ExitNeedsDecision {
		t.Fatalf("exit code %d", code)
	}
	got, err := os.ReadFile(summary)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, "the job summary", string(got),
		"## Reportable under CRA Article 14: needs a human decision",
		"### Decision needed (2)",
		log4shell,
	)
	got, err = os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "earlier=1\nanswer=needs-decision\nopen-cases=2\n" {
		t.Errorf("step outputs = %q", got)
	}
}

func TestOutputFormats(t *testing.T) {
	r := newRunner(t)
	base := append([]string{"check", "--sbom", log4shellSBOM}, feedFlags...)

	code, text, _ := r.run(base...)
	if code != cli.ExitNeedsDecision {
		t.Fatalf("exit code %d", code)
	}
	contains(t, "the text report", text,
		"Product:  acme-gateway 2.4.1",
		"sbom.cdx.json (CycloneDX JSON)",
		"2 components compared against the OSV vulnerability database",
		"CISA KEV: 6 exploited vulnerabilities",
		"DECISION NEEDED (2)",
		"[new]",
		"Reportable under Article 14: NEEDS A HUMAN DECISION",
		"This is not legal advice.",
	)
	if strings.Contains(text, "reportable-sbom-") {
		t.Error("the report names the temporary copy of the SBOM")
	}

	// Written to a file, nothing goes to standard output.
	file := filepath.Join(t.TempDir(), "report.md")
	_, stdout, _ := r.run(append(base, "--format", "markdown", "--output", file)...)
	if stdout != "" {
		t.Errorf("with --output, standard output is %q", stdout)
	}
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, "the Markdown report", string(got), "## Reportable under CRA Article 14: needs a human decision")
}

func TestUncheckedComponentsAreReported(t *testing.T) {
	r := newRunner(t)
	sbom := filepath.Join(fixturesDir, "unidentified-components", "sbom.json")
	code, stdout, _ := r.run(append([]string{"check", "--sbom", sbom}, feedFlags...)...)
	if code != cli.ExitOK {
		t.Fatalf("exit code %d", code)
	}
	contains(t, "the report", stdout,
		"NOT CHECKED (3)",
		"mystery-lib 0.1: the SBOM gives no package URL or CPE for it",
		"openssl 1.0.1f: its package type (generic) is not covered by the OSV database",
		"vendor-blob 9.9: it has no package URL",
		"Reportable under Article 14: NO",
		"This covers only the components that could be checked.",
	)
	if r.exists(cases.FileName) {
		t.Error("a case file was created although nothing was flagged")
	}
}

func TestSources(t *testing.T) {
	r := newRunner(t)
	kev := filepath.Join(feedsDir, "kev.json")

	// Without the EUVD the check still works, and says what it left out.
	code, stdout, _ := r.run("check", "--sbom", log4shellSBOM, "--kev-file", kev, "--no-euvd")
	if code != cli.ExitNeedsDecision {
		t.Fatalf("exit code %d", code)
	}
	contains(t, "the report", stdout, "ENISA EUVD: not consulted", "Note: ENISA EUVD not consulted (skipped on request).")

	// A list the user named must be readable.
	contains(t, "the error", r.fails("check", "--sbom", log4shellSBOM, "--kev-file", filepath.Join(t.TempDir(), "none.json"), "--no-euvd"), "CISA KEV")
	contains(t, "the error", r.fails("check", "--sbom", log4shellSBOM, "--kev-file", kev, "--euvd-file", filepath.Join(t.TempDir(), "none.json")), "ENISA EUVD")
}

// A vulnerability in the manufacturer's own code is on no public list. The
// case is opened by hand.
func TestManualCase(t *testing.T) {
	r := newRunner(t)
	const id = "ACME-2026-001"

	contains(t, "the error", r.fails("decide", id, "--exploited", "yes", "--aware-at", "now"), "--new")
	if r.exists(cases.FileName) {
		t.Fatal("a refused command created the case file")
	}
	// A new case that cannot be recorded is not left behind half-made.
	r.fails("decide", id, "--new", "--exploited", "yes")
	if r.exists(cases.FileName) {
		t.Fatal("a refused command created the case file")
	}

	stdout := r.ok("decide", id, "--new", "--title", "Auth bypass in the admin API", "--exploited", "yes", "--aware-at", "now")
	contains(t, "decide", stdout, id+": REPORTABLE under Article 14.", "due 2026-12-10 12:00 UTC")
	if !r.exists("drafts", id, "1-early-warning.md") {
		t.Error("no drafts were written for the hand-opened case")
	}
	contains(t, "the error", r.fails("decide", id, "--new", "--exploited", "no"), "already exists")

	// A check of the product leaves the hand-opened case as it is.
	code, out := r.check(filepath.Join(fixturesDir, "clean-cyclonedx-xml", "sbom.xml"))
	if code != cli.ExitReportable || out.Answer != "yes" {
		t.Errorf("exit code %d, answer %q", code, out.Answer)
	}
	if c := out.find(t, id); c.Answer != "yes" || !c.ActionOpen {
		t.Errorf("%s = %+v", id, c)
	}
}

func TestDraftCommand(t *testing.T) {
	r := newRunner(t)
	r.check(log4shellSBOM)

	contains(t, "the error", r.fails("draft", log4shell), "not recorded as reportable")
	if r.exists("drafts") {
		t.Error("drafts were written for an undecided case")
	}

	r.ok("decide", log4shell, "--exploited", "yes", "--aware-at", "now")
	stdout := r.ok("draft", log4shell)
	if strings.Count(stdout, "Kept ") != 3 || strings.Contains(stdout, "Wrote") {
		t.Errorf("drafts that exist must be kept:\n%s", stdout)
	}
	stdout = r.ok("draft", log4shell, "--stage", "ew", "--stdout")
	contains(t, "draft --stdout", stdout, "# Early warning: "+log4shell)
	if strings.Contains(stdout, "# Final report") {
		t.Error("--stage did not limit the output to one notification")
	}
	contains(t, "the error", r.fails("draft", log4shell, "--stage", "press-release"), "unknown stage")
}

func TestInitAndSettings(t *testing.T) {
	r := newRunner(t)
	contains(t, "init", r.ok("init"), "Wrote ")
	contains(t, "init", r.ok("init"), "already exists")

	// The untouched template changes nothing.
	_, out := r.check(log4shellSBOM)
	if out.Product.Name != "acme-gateway" {
		t.Errorf("product = %q, want the name from the SBOM", out.Product.Name)
	}

	settings := "manufacturer: Acme GmbH\nproduct: Acme Gateway\nmember_states: [DE, FR]\n"
	if err := os.WriteFile(filepath.Join(r.stateDir, "config.yaml"), []byte(settings), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, out = r.check(log4shellSBOM); out.Product.Name != "Acme Gateway" {
		t.Errorf("product = %q, want the name from the settings", out.Product.Name)
	}
	if _, out = r.check(log4shellSBOM, "--product", "From The Flag"); out.Product.Name != "From The Flag" {
		t.Errorf("product = %q, want the name from the flag", out.Product.Name)
	}

	r.ok("decide", log4shell, "--exploited", "yes", "--aware-at", "now")
	contains(t, "the early-warning draft", r.read("drafts", log4shell, "1-early-warning.md"),
		"Acme GmbH", "Germany, France", "Acme Gateway")

	// A misspelt setting stops every command rather than being ignored.
	if err := os.WriteFile(filepath.Join(r.stateDir, "config.yaml"), []byte("manufacturor: Acme\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	contains(t, "the error", r.fails("status"), "manufacturor")
}

func TestStatus(t *testing.T) {
	r := newRunner(t)
	contains(t, "status", r.ok("status"), "No cases on record.")

	r.check(log4shellSBOM)
	stdout := r.ok("status", "--format", "json")
	contains(t, "status", stdout, `"answer": "needs-decision"`, `"id": "`+log4shell+`"`)
	stdout = r.ok("status")
	contains(t, "status", stdout, "DECISION NEEDED (2)")
	if strings.Contains(stdout, "Checked:") {
		t.Error("status claims to have checked components; it only reads the record")
	}
}

// Mistakes in how the program is called are reported and change nothing.
func TestUsageErrors(t *testing.T) {
	emptyDir := t.TempDir()
	notAnSBOM := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(notAnSBOM, []byte("just some notes\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"two targets", []string{"check", "--sbom", log4shellSBOM, "--dir", "."}, "only one of"},
		{"unknown format", []string{"check", "--sbom", log4shellSBOM, "--format", "xml"}, "--format must be"},
		{"unknown fail-on", []string{"check", "--sbom", log4shellSBOM, "--fail-on", "sometimes"}, "--fail-on must be"},
		{"missing SBOM", []string{"check", "--sbom", filepath.Join(emptyDir, "none.json")}, "none.json"},
		{"not an SBOM", []string{"check", "--sbom", notAnSBOM}, "unrecognised file"},
		{"a directory given as the SBOM", []string{"check", "--sbom", emptyDir}, "is a directory"},
		{"a file given as the directory", []string{"check", "--dir", notAnSBOM}, "is not a directory"},
		{"a directory with nothing in it", append([]string{"check", "--dir", emptyDir}, feedFlags...), "no components were found"},
		{"missing image archive", []string{"check", "--image-archive", filepath.Join(emptyDir, "none.tar")}, "none.tar"},
		{"unexpected argument", []string{"check", "sbom.json"}, "unknown command"},
		{"decide without a case", []string{"decide"}, "requires at least 1 arg"},
		{"decide with a bad answer", []string{"decide", log4shell, "--exploitable", "perhaps"}, "must be yes, no or unknown"},
		{"mark without a record", []string{"mark", log4shell, "--submitted", "early-warning"}, "there is no case"},
		{"draft without a record", []string{"draft", log4shell}, "there is no case"},
		{"status with a bad format", []string{"status", "--format", "xml"}, "--format must be"},
		{"unknown command", []string{"frobnicate"}, "unknown command"},
		{"unknown flag", []string{"check", "--frobnicate"}, "unknown flag"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRunner(t)
			contains(t, "the error", r.fails(tt.args...), tt.want)
			if _, err := os.Stat(r.stateDir); !errors.Is(err, os.ErrNotExist) {
				t.Error("a refused command created the state directory")
			}
		})
	}
}

func TestHelpAndVersion(t *testing.T) {
	r := newRunner(t)
	contains(t, "help", r.ok("--help"), "check", "decide", "mark", "status", "draft", "init", "It is not legal advice.")
	contains(t, "version", r.ok("--version"), "reportable version ")
	contains(t, "check --help", r.ok("check", "--help"), "--sbom", "--fail-on", "Exit codes")
}
