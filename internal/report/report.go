// Package report presents the result of a check: as plain text for a
// terminal, as Markdown for a CI job summary, or as JSON for other tools.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Ehceyn/reportable/internal/cases"
	"github.com/Ehceyn/reportable/internal/deadlines"
	"github.com/Ehceyn/reportable/internal/draft"
	"github.com/Ehceyn/reportable/internal/feeds"
	"github.com/Ehceyn/reportable/internal/model"
	"github.com/Ehceyn/reportable/internal/verdict"
)

// Disclaimer is shown with every report.
const Disclaimer = "This is not legal advice. The tool helps you find and track reporting duties; the decision and the report are yours."

// Unchecked is a component that could not be compared against vulnerability data.
type Unchecked struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Reason  string `json:"reason"`
}

// Report is everything a check produced.
type Report struct {
	ToolVersion string
	GeneratedAt time.Time
	// Target is what was checked: a file, a directory or an image.
	Target         string
	ProductName    string
	ProductVersion string
	// Checked is the number of components compared against vulnerability data.
	Checked   int
	Unchecked []Unchecked
	// Notes are limits of this check that qualify the answer.
	Notes   []string
	Sources []feeds.SourceStatus
	// Evaluations are all cases on record, including earlier ones.
	Evaluations []cases.Evaluation
	// NewCaseIDs are the cases this check opened.
	NewCaseIDs []string
	// StateDir is where the case file and the drafts are kept.
	StateDir string
	// Scanned is false for a report built from the case file alone.
	Scanned bool
}

// Overall is the single answer for the product.
type Overall string

const (
	OverallYes           Overall = "yes"
	OverallNeedsDecision Overall = "needs-decision"
	OverallNo            Overall = "no"
)

// Overall combines the cases into one answer. A reportable case counts only
// while a notification is still outstanding.
func (r *Report) Overall() Overall {
	needs := false
	for _, ev := range r.Evaluations {
		switch ev.Verdict.Answer {
		case verdict.Reportable:
			if ev.Open() {
				return OverallYes
			}
		case verdict.NeedsDecision:
			needs = true
		}
	}
	if needs {
		return OverallNeedsDecision
	}
	return OverallNo
}

func (r *Report) group(answer verdict.Answer) []cases.Evaluation {
	var out []cases.Evaluation
	for _, ev := range r.Evaluations {
		if ev.Verdict.Answer == answer {
			out = append(out, ev)
		}
	}
	return out
}

func (r *Report) isNew(id string) bool {
	for _, n := range r.NewCaseIDs {
		if n == id {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- text

// Text writes the report for a terminal.
func (r *Report) Text(w io.Writer) {
	now := r.GeneratedAt
	p := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }

	p("Reportable %s: check under Article 14 of the EU Cyber Resilience Act", r.ToolVersion)
	if product := r.productLine(); product != "" {
		p("Product:  %s", product)
	}
	if r.Scanned {
		p("Checked:  %s", r.Target)
		p("          %s compared against the OSV vulnerability database", plural(r.Checked, "component"))
		for _, s := range r.Sources {
			p("          %s", sourceLine(s))
		}
	}
	p("")

	reportable := r.group(verdict.Reportable)
	needs := r.group(verdict.NeedsDecision)
	closed := r.group(verdict.NotReportable)

	if len(reportable) > 0 {
		p("REPORTABLE (%d)", len(reportable))
		for _, ev := range reportable {
			r.textCase(w, ev)
			p("    %s", ev.Verdict.Reason)
			if ev.Verdict.AwareAtAssumed {
				p("    WARNING: the time you became aware is not recorded; the time of first detection is used.")
				p("             Record it: reportable decide %s --exploited yes --aware-at <time>", ev.Case.ID)
			}
			p("    You became aware: %s", fmtTime(ev.Verdict.AwareAt))
			for _, line := range r.DeadlineLines(ev) {
				p("      %s", line)
			}
			if ev.Open() {
				p("    Drafts: %s", draftDir(r.StateDir, ev.Case.ID))
				p("    After submitting: reportable mark %s --submitted <stage>", ev.Case.ID)
				if ev.Case.FixAvailableAt == nil {
					p("    When a fix or mitigation is available: reportable mark %s --fix-available <time>", ev.Case.ID)
				}
			}
			p("")
		}
	}

	if len(needs) > 0 {
		p("DECISION NEEDED (%d)", len(needs))
		p("  Each of these is publicly known to be exploited and affects a component of your product.")
		p("  You must report one only if it can be exploited in your product AND has been exploited")
		p("  in your product (Commission guidance C/2026/6013, paragraph 218). Only you can establish that.")
		p("")
		for _, ev := range needs {
			r.textCase(w, ev)
			p("    Flagged:   %s (%s ago). Assess it promptly.", fmtTime(ev.Case.FirstDetected), age(now.Sub(ev.Case.FirstDetected)))
			if ev.Verdict.Rule != verdict.RuleAssessmentIncomplete {
				p("    Problem:   %s", ev.Verdict.Reason)
			}
			p("    Open:      %s", strings.Join(ev.Verdict.Open, " "))
			p("    Decide:    reportable decide %s --exploitable yes|no --exploited yes|no", ev.Case.ID)
			p("")
		}
	}

	if len(closed) > 0 {
		p("NOT REPORTABLE (%d)", len(closed))
		for _, ev := range closed {
			p("  %s  %s", ev.Case.ID, ev.Verdict.Reason)
			if ev.Verdict.Rule == verdict.RuleNotExploited {
				p("    Still required: fix or mitigate the vulnerability, and tell the component's maintainer if they do not know.")
				p("    If evidence of exploitation in your product appears: reportable decide %s --exploited yes --aware-at <time>", ev.Case.ID)
			}
		}
		p("")
	}

	if len(r.Unchecked) > 0 {
		p("NOT CHECKED (%d)", len(r.Unchecked))
		p("  These components could not be compared against vulnerability data. The answer below does not cover them.")
		const show = 15
		for i, u := range r.Unchecked {
			if i == show {
				p("  ... and %d more (use --format json for the full list)", len(r.Unchecked)-show)
				break
			}
			p("  %s: %s", strings.TrimSpace(u.Name+" "+u.Version), u.Reason)
		}
		p("")
	}

	switch r.Overall() {
	case OverallYes:
		p("Reportable under Article 14: YES")
	case OverallNeedsDecision:
		p("Reportable under Article 14: NEEDS A HUMAN DECISION")
	default:
		switch {
		case len(reportable) > 0:
			// Every reportable case has all its notifications submitted.
			p("Reportable under Article 14: NOTHING OUTSTANDING")
			p("  Every notification for the %s above is recorded as submitted.", pluralNoun(len(reportable), "reportable case"))
		case len(r.Evaluations) == 0 && r.Scanned:
			p("Reportable under Article 14: NO")
			p("  None of the checked components has a vulnerability that is publicly listed as exploited.")
		default:
			p("Reportable under Article 14: NO")
		}
		if len(r.Unchecked) > 0 {
			p("  This covers only the components that could be checked.")
		}
	}
	for _, s := range r.Sources {
		if s.Warning != "" {
			p("  Note: %s %s.", s.Name, s.Warning)
		}
	}
	for _, note := range r.Notes {
		p("  Note: %s", note)
	}
	p("")
	p("%s", Disclaimer)
}

func (r *Report) textCase(w io.Writer, ev cases.Evaluation) {
	c := ev.Case
	title := c.Title
	if title == "" {
		title = "(no title)"
	}
	tag := ""
	if r.isNew(c.ID) {
		tag = "  [new]"
	}
	fmt.Fprintf(w, "  %s  %s%s\n", c.ID, title, tag)
	if len(c.Components) > 0 {
		fmt.Fprintf(w, "    In:        %s\n", componentList(c.Components))
	}
	if !c.Present && c.Origin == cases.OriginScan {
		fmt.Fprintf(w, "    Note:      not found in the latest check; versions you already shipped may still contain it\n")
	}
	if len(c.Evidence) > 0 {
		lines := make([]string, 0, len(c.Evidence))
		for _, e := range c.Evidence {
			lines = append(lines, evidenceLine(e))
		}
		fmt.Fprintf(w, "    Exploited: %s\n", strings.Join(lines, "; "))
	}
}

// ---------------------------------------------------------------- markdown

// Markdown writes the report as GitHub-flavoured Markdown.
func (r *Report) Markdown(w io.Writer) {
	now := r.GeneratedAt
	p := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }

	switch r.Overall() {
	case OverallYes:
		p("## Reportable under CRA Article 14: YES")
	case OverallNeedsDecision:
		p("## Reportable under CRA Article 14: needs a human decision")
	default:
		if len(r.group(verdict.Reportable)) > 0 {
			p("## Reportable under CRA Article 14: nothing outstanding")
			p("")
			p("Every notification for the reportable cases below is recorded as submitted.")
		} else {
			p("## Reportable under CRA Article 14: no")
		}
	}
	p("")
	if product := r.productLine(); product != "" {
		p("Product: **%s**", mdEscape(product))
		p("")
	}
	if r.Scanned {
		p("Checked `%s`: %s compared against the OSV vulnerability database.", r.Target, plural(r.Checked, "component"))
		p("")
		for _, s := range r.Sources {
			p("- %s", mdEscape(sourceLine(s)))
		}
		p("")
	}

	if reportable := r.group(verdict.Reportable); len(reportable) > 0 {
		p("### Reportable (%d)", len(reportable))
		p("")
		for _, ev := range reportable {
			p("**%s** %s", ev.Case.ID, mdEscape(ev.Case.Title))
			p("")
			p("%s", mdEscape(ev.Verdict.Reason))
			p("")
			p("You became aware: %s", fmtTime(ev.Verdict.AwareAt))
			p("")
			p("| Notification | Status |")
			p("|---|---|")
			for _, d := range ev.Deadlines {
				p("| %s | %s |", d.Stage.Name, mdEscape(deadlineLine(d, now)))
			}
			p("")
		}
	}

	if needs := r.group(verdict.NeedsDecision); len(needs) > 0 {
		p("### Decision needed (%d)", len(needs))
		p("")
		p("| Vulnerability | Component | Exploited in the wild | Flagged |")
		p("|---|---|---|---|")
		for _, ev := range needs {
			var evidence []string
			for _, e := range ev.Case.Evidence {
				evidence = append(evidence, evidenceLine(e))
			}
			p("| **%s** %s | %s | %s | %s |",
				ev.Case.ID, mdEscape(ev.Case.Title),
				mdEscape(componentList(ev.Case.Components)),
				mdEscape(strings.Join(evidence, "; ")),
				fmtTime(ev.Case.FirstDetected))
		}
		p("")
		p("Each of these is publicly known to be exploited and affects a component of the product. It must be reported only if it can be exploited in the product **and** has been exploited in the product. Record the assessment with:")
		p("")
		p("```")
		p("reportable decide <ID> --exploitable yes|no --exploited yes|no")
		p("```")
		p("")
	}

	if closed := r.group(verdict.NotReportable); len(closed) > 0 {
		p("### Not reportable (%d)", len(closed))
		p("")
		for _, ev := range closed {
			p("- **%s**: %s", ev.Case.ID, mdEscape(ev.Verdict.Reason))
		}
		p("")
	}

	if len(r.Unchecked) > 0 {
		p("### Not checked (%d)", len(r.Unchecked))
		p("")
		p("These components could not be compared against vulnerability data. The answer above does not cover them.")
		p("")
		const show = 15
		for i, u := range r.Unchecked {
			if i == show {
				p("- ... and %d more", len(r.Unchecked)-show)
				break
			}
			p("- %s: %s", mdEscape(strings.TrimSpace(u.Name+" "+u.Version)), mdEscape(u.Reason))
		}
		p("")
	}

	for _, s := range r.Sources {
		if s.Warning != "" {
			p("> Note: %s %s.", s.Name, mdEscape(s.Warning))
			p("")
		}
	}
	for _, note := range r.Notes {
		p("> Note: %s", mdEscape(note))
		p("")
	}
	p("_%s_", Disclaimer)
}

// ---------------------------------------------------------------- json

type jsonReport struct {
	Tool        jsonTool             `json:"tool"`
	GeneratedAt string               `json:"generated_at"`
	Answer      Overall              `json:"answer"`
	Target      string               `json:"target,omitempty"`
	Product     jsonProduct          `json:"product"`
	Components  jsonComponents       `json:"components"`
	Notes       []string             `json:"notes"`
	Sources     []feeds.SourceStatus `json:"sources"`
	Cases       []jsonCase           `json:"cases"`
	Disclaimer  string               `json:"disclaimer"`
}

type jsonTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type jsonProduct struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

type jsonComponents struct {
	Checked   int         `json:"checked"`
	Unchecked []Unchecked `json:"unchecked"`
}

type jsonCase struct {
	ID                 string            `json:"id"`
	Title              string            `json:"title,omitempty"`
	New                bool              `json:"new"`
	Answer             verdict.Answer    `json:"answer"`
	Rule               verdict.Rule      `json:"rule"`
	Reason             string            `json:"reason"`
	Basis              string            `json:"legal_basis,omitempty"`
	OpenQuestions      []string          `json:"open_questions,omitempty"`
	Open               bool              `json:"action_needed"`
	Components         []model.Component `json:"components"`
	PublicExploitation []feeds.Evidence  `json:"public_exploitation"`
	FirstDetected      string            `json:"first_detected"`
	PresentInCheck     bool              `json:"present_in_latest_check"`
	AwareAt            string            `json:"aware_at,omitempty"`
	AwareAtAssumed     bool              `json:"aware_at_assumed,omitempty"`
	Deadlines          []jsonDeadline    `json:"deadlines,omitempty"`
}

type jsonDeadline struct {
	Stage       string          `json:"stage"`
	Name        string          `json:"name"`
	LegalBasis  string          `json:"legal_basis"`
	State       deadlines.State `json:"state"`
	Due         string          `json:"due,omitempty"`
	SubmittedAt string          `json:"submitted_at,omitempty"`
	Late        bool            `json:"submitted_late,omitempty"`
}

// JSON writes the report for other programs.
func (r *Report) JSON(w io.Writer) error {
	out := jsonReport{
		Tool:        jsonTool{Name: "reportable", Version: r.ToolVersion},
		GeneratedAt: rfc3339(r.GeneratedAt),
		Answer:      r.Overall(),
		Target:      r.Target,
		Product:     jsonProduct{Name: r.ProductName, Version: r.ProductVersion},
		Components:  jsonComponents{Checked: r.Checked, Unchecked: r.Unchecked},
		Notes:       r.Notes,
		Sources:     r.Sources,
		Cases:       []jsonCase{},
		Disclaimer:  Disclaimer,
	}
	if out.Components.Unchecked == nil {
		out.Components.Unchecked = []Unchecked{}
	}
	if out.Sources == nil {
		out.Sources = []feeds.SourceStatus{}
	}
	if out.Notes == nil {
		out.Notes = []string{}
	}
	for _, ev := range r.Evaluations {
		c := ev.Case
		jc := jsonCase{
			ID:                 c.ID,
			Title:              c.Title,
			New:                r.isNew(c.ID),
			Answer:             ev.Verdict.Answer,
			Rule:               ev.Verdict.Rule,
			Reason:             ev.Verdict.Reason,
			Basis:              ev.Verdict.Basis,
			OpenQuestions:      ev.Verdict.Open,
			Open:               ev.Open(),
			Components:         c.Components,
			PublicExploitation: c.Evidence,
			FirstDetected:      rfc3339(c.FirstDetected),
			PresentInCheck:     c.Present,
			AwareAt:            rfc3339(ev.Verdict.AwareAt),
			AwareAtAssumed:     ev.Verdict.AwareAtAssumed,
		}
		if jc.Components == nil {
			jc.Components = []model.Component{}
		}
		if jc.PublicExploitation == nil {
			jc.PublicExploitation = []feeds.Evidence{}
		}
		for _, d := range ev.Deadlines {
			jc.Deadlines = append(jc.Deadlines, jsonDeadline{
				Stage:       d.Stage.ID,
				Name:        d.Stage.Name,
				LegalBasis:  d.Stage.LegalBasis,
				State:       d.State,
				Due:         rfc3339(d.Due),
				SubmittedAt: rfc3339(d.SubmittedAt),
				Late:        d.Late,
			})
		}
		out.Cases = append(out.Cases, jc)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}

// ---------------------------------------------------------------- helpers

// DeadlineLines renders the deadlines of one case, one line for each
// notification, relative to the report's time.
func (r *Report) DeadlineLines(ev cases.Evaluation) []string {
	out := make([]string, 0, len(ev.Deadlines))
	for _, d := range ev.Deadlines {
		out = append(out, fmt.Sprintf("%-22s %s", d.Stage.Name+":", deadlineLine(d, r.GeneratedAt)))
	}
	return out
}

func (r *Report) productLine() string {
	return strings.TrimSpace(r.ProductName + " " + r.ProductVersion)
}

func sourceLine(s feeds.SourceStatus) string {
	if s.Entries == 0 {
		return s.Name + ": not consulted"
	}
	line := fmt.Sprintf("%s: %s exploited vulnerabilities", s.Name, thousands(s.Entries))
	if s.Version != "" {
		line += ", release " + s.Version
	}
	switch s.Origin {
	case "cache":
		line += " (cached copy)"
	case "stale cache":
		line += " (older cached copy)"
	case "file":
		line += " (from a local file)"
	}
	return line
}

func evidenceLine(e feeds.Evidence) string {
	line := e.Source
	if e.Since != "" {
		line += " since " + e.Since
	}
	if e.Detail != "" {
		line += " (" + e.Detail + ")"
	}
	return line
}

func componentList(cs []model.Component) string {
	labels := model.Labels(cs)
	sort.Strings(labels)
	return strings.Join(labels, ", ")
}

func deadlineLine(d deadlines.Deadline, now time.Time) string {
	switch d.State {
	case deadlines.Submitted:
		line := "submitted " + fmtTime(d.SubmittedAt)
		if d.Late {
			line += " (after the deadline of " + fmtTime(d.Due) + ")"
		}
		return line
	case deadlines.Waiting:
		return "due 14 days after a fix or mitigation is available (none recorded yet)"
	case deadlines.Overdue:
		return fmt.Sprintf("OVERDUE by %s (was due %s, %s)", age(-d.Remaining(now)), fmtTime(d.Due), d.Stage.LegalBasis)
	default:
		return fmt.Sprintf("due %s, in %s (%s)", fmtTime(d.Due), age(d.Remaining(now)), d.Stage.LegalBasis)
	}
}

func draftDir(stateDir, id string) string {
	return filepath.ToSlash(draft.Dir(stateDir, id)) + "/"
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func rfc3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// age renders a duration the way a person would say it.
func age(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < time.Hour:
		return plural(int(d/time.Minute), "minute")
	case d < 48*time.Hour:
		h := int(d / time.Hour)
		m := int(d%time.Hour) / int(time.Minute)
		if m == 0 {
			return plural(h, "hour")
		}
		return fmt.Sprintf("%s %s", plural(h, "hour"), plural(m, "minute"))
	case d < 15*24*time.Hour:
		// Every deadline falls in this range, and there the hours matter:
		// "in 2 days" would hide up to a day of the time that is left.
		days := int(d / (24 * time.Hour))
		h := int(d%(24*time.Hour)) / int(time.Hour)
		if h == 0 {
			return plural(days, "day")
		}
		return fmt.Sprintf("%s %s", plural(days, "day"), plural(h, "hour"))
	default:
		return plural(int(d/(24*time.Hour)), "day")
	}
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return thousands(n) + " " + noun + "s"
}

// pluralNoun is plural without the number: "reportable case" or
// "reportable cases".
func pluralNoun(n int, noun string) string {
	if n == 1 {
		return noun
	}
	return noun + "s"
}

func thousands(n int) string {
	s := fmt.Sprintf("%d", n)
	if n < 0 || len(s) <= 3 {
		return s
	}
	var b strings.Builder
	lead := len(s) % 3
	if lead > 0 {
		b.WriteString(s[:lead])
	}
	for i := lead; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func mdEscape(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
