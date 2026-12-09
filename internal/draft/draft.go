// Package draft writes the notification drafts for a reportable case. The
// wording and field order live in data/templates, so they can be corrected
// without touching Go code.
package draft

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/template"
	"time"
	"unicode/utf8"

	"github.com/Ehceyn/reportable/data"
	"github.com/Ehceyn/reportable/internal/cases"
	"github.com/Ehceyn/reportable/internal/config"
	"github.com/Ehceyn/reportable/internal/deadlines"
	"github.com/Ehceyn/reportable/internal/feeds"
	"github.com/Ehceyn/reportable/internal/model"
	"github.com/Ehceyn/reportable/internal/verdict"
	"github.com/Ehceyn/reportable/internal/version"
)

// PortalURL is the ENISA Single Reporting Platform, where notifications are
// submitted by hand. The platform offers no upload and no API.
const PortalURL = "https://portal.cra-srp.enisa.europa.eu"

// stageFiles maps a stage to its template and to the file the draft is
// written to. The number keeps the drafts in submission order in a listing.
var stageFiles = map[string]struct{ template, output string }{
	deadlines.EarlyWarning: {"early-warning.md.tmpl", "1-early-warning.md"},
	deadlines.Notification: {"notification.md.tmpl", "2-72-hour-notification.md"},
	deadlines.FinalReport:  {"final-report.md.tmpl", "3-final-report.md"},
}

// Stages lists the stage IDs in submission order.
var Stages = []string{deadlines.EarlyWarning, deadlines.Notification, deadlines.FinalReport}

// view is what the templates see.
type view struct {
	ToolVersion string
	Generated   string
	PortalURL   string

	ID          string
	CVE         string
	EUVD        string
	Title       string
	Description string
	Severity    string
	Evidence    []feeds.Evidence

	Manufacturer    string
	MemberStates    string
	ProductName     string
	ProductVersions string
	Components      string

	AwareAt        string
	AwareAtAssumed bool
	FixAvailableAt string
	Due            string
	LegalBasis     string
	AssessmentNote string

	SuggestedTitle   string
	SuggestedSummary string
	SuggestedGeneral string
}

// timeLayout matches the date-time format the reporting platform shows.
const timeLayout = "2006-01-02 15:04 UTC"

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(timeLayout)
}

// ErrNotReportable is returned when drafts are requested for a case that has
// not been recorded as reportable.
var ErrNotReportable = errors.New("no notification is due for this case, so there is nothing to draft")

// Render produces the draft for one stage of a reportable case.
func Render(stageID string, ev cases.Evaluation, cfg config.Config, productName string, now time.Time) (string, error) {
	files, ok := stageFiles[stageID]
	if !ok {
		return "", fmt.Errorf("unknown stage %q", stageID)
	}
	if ev.Verdict.Answer != verdict.Reportable {
		return "", ErrNotReportable
	}

	c := ev.Case
	v := view{
		ToolVersion:     version.Version,
		Generated:       formatTime(now),
		PortalURL:       PortalURL,
		ID:              c.ID,
		Title:           oneLine(c.Title),
		Description:     strings.TrimSpace(c.Description),
		Severity:        c.Severity,
		Evidence:        c.Evidence,
		Manufacturer:    strings.TrimSpace(cfg.Manufacturer),
		MemberStates:    cfg.MemberStateList(),
		ProductName:     strings.TrimSpace(productName),
		ProductVersions: strings.Join(c.ProductVersions, ", "),
		AwareAt:         formatTime(ev.Verdict.AwareAt),
		AwareAtAssumed:  ev.Verdict.AwareAtAssumed,
		AssessmentNote:  oneLine(c.Assessment.Note),
	}
	if cfg.Product != "" {
		v.ProductName = strings.TrimSpace(cfg.Product)
	}
	if cfg.ProductVersion != "" && v.ProductVersions == "" {
		v.ProductVersions = strings.TrimSpace(cfg.ProductVersion)
	}
	if c.FixAvailableAt != nil {
		v.FixAvailableAt = formatTime(*c.FixAvailableAt)
	}

	v.Components = strings.Join(model.Labels(c.Components), ", ")

	ids := append([]string{c.ID}, c.Aliases...)
	for _, e := range c.Evidence {
		ids = append(ids, e.Ref)
	}
	for _, id := range ids {
		id = model.NormaliseID(id)
		if v.CVE == "" && model.IsCVE(id) {
			v.CVE = id
		}
		if v.EUVD == "" && strings.HasPrefix(id, "EUVD-") {
			v.EUVD = id
		}
	}

	for _, d := range ev.Deadlines {
		if d.Stage.ID == stageID {
			v.LegalBasis = d.Stage.LegalBasis
			v.Due = formatTime(d.Due)
		}
	}

	product := v.ProductName
	if product == "" {
		product = "[FILL IN: product name]"
	}
	if v.ProductVersions != "" {
		product += " " + v.ProductVersions
	}
	v.SuggestedTitle = "Active exploitation of " + c.ID + " affecting " + product

	var summary strings.Builder
	summary.WriteString("An actively exploited vulnerability (" + c.ID)
	if v.Title != "" {
		summary.WriteString(": " + v.Title)
	}
	summary.WriteString(") affects " + product + ".")
	if v.Components != "" {
		summary.WriteString(" The vulnerability is in the component " + v.Components + ".")
	}
	v.SuggestedSummary = summary.String()

	general := v.SuggestedSummary
	if v.Description != "" {
		general += "\n\n" + v.Description
	}
	v.SuggestedGeneral = general

	tmpl, err := template.New(files.template).Funcs(template.FuncMap{
		"limit": limit,
		"fill":  func(hint string) string { return "[FILL IN: " + hint + "]" },
	}).Option("missingkey=error").ParseFS(data.Templates, "templates/"+files.template)
	if err != nil {
		return "", fmt.Errorf("template %s: %w", files.template, err)
	}
	var b strings.Builder
	if err := tmpl.Execute(&b, v); err != nil {
		return "", fmt.Errorf("template %s: %w", files.template, err)
	}
	return b.String(), nil
}

// limit shortens s to at most n characters, the way the platform counts
// them, ending with an ellipsis when it had to cut.
func limit(n int, s string) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	runes := []rune(s)
	return strings.TrimRight(string(runes[:n-1]), " \t\r\n") + "…"
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// Dir is where the drafts for a case are kept, inside the state directory.
func Dir(stateDir, caseID string) string {
	return filepath.Join(stateDir, "drafts", safeName(caseID))
}

// Path is the file the draft for one stage of a case is written to. It is
// empty for an unknown stage.
func Path(stateDir, caseID, stageID string) string {
	files, ok := stageFiles[stageID]
	if !ok {
		return ""
	}
	return filepath.Join(Dir(stateDir, caseID), files.output)
}

// safeName makes an identifier usable as a directory name on every system.
func safeName(id string) string {
	var b strings.Builder
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	name := b.String()
	if len(name) > maxNameLength {
		name = name[:maxNameLength]
	}
	name = strings.Trim(name, ".")
	if name == "" {
		return "case"
	}
	// Windows reserves a few names (CON, NUL, COM1, ...), with or without an
	// extension, in every directory.
	stem, _, _ := strings.Cut(name, ".")
	if _, reserved := windowsReserved[strings.ToUpper(stem)]; reserved {
		return "case-" + name
	}
	return name
}

// maxNameLength keeps a draft directory's name well inside the limits of
// every file system.
const maxNameLength = 100

var windowsReserved = func() map[string]struct{} {
	m := map[string]struct{}{"CON": {}, "PRN": {}, "AUX": {}, "NUL": {}}
	for _, d := range "123456789" {
		m["COM"+string(d)] = struct{}{}
		m["LPT"+string(d)] = struct{}{}
	}
	return m
}()

// Written describes one draft file after a call to Write.
type Written struct {
	Stage string
	Path  string
	// Kept is true when a draft already existed and was left untouched.
	Kept bool
}

// Write creates the drafts for the given stages. A draft that already exists
// is never overwritten unless force is set, because the user may have filled
// it in.
func Write(stateDir string, stages []string, ev cases.Evaluation, cfg config.Config, productName string, now time.Time, force bool) ([]Written, error) {
	dir := Dir(stateDir, ev.Case.ID)
	var out []Written
	for _, stageID := range stages {
		files, ok := stageFiles[stageID]
		if !ok {
			return out, fmt.Errorf("unknown stage %q", stageID)
		}
		path := filepath.Join(dir, files.output)
		if !force {
			if _, err := os.Stat(path); err == nil {
				out = append(out, Written{Stage: stageID, Path: path, Kept: true})
				continue
			}
		}
		text, err := Render(stageID, ev, cfg, productName, now)
		if err != nil {
			return out, err
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return out, err
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			return out, err
		}
		out = append(out, Written{Stage: stageID, Path: path})
	}
	return out, nil
}
