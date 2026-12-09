// Package cases keeps the record of every exploited vulnerability the tool
// has flagged for a product: when it was first seen, what a person decided
// about it, when they became aware, and which notifications were sent.
//
// The record is a plain YAML file meant to be committed to version control.
// Its history then shows who changed what and when, which is the evidence a
// regulator may ask for later.
package cases

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Ehceyn/reportable/internal/deadlines"
	"github.com/Ehceyn/reportable/internal/feeds"
	"github.com/Ehceyn/reportable/internal/findings"
	"github.com/Ehceyn/reportable/internal/model"
	"github.com/Ehceyn/reportable/internal/verdict"
)

// FileName is the name of the case file inside the state directory.
const FileName = "cases.yaml"

// Where a case came from.
const (
	OriginScan   = "scan"
	OriginManual = "manual"
)

// History event types.
const (
	EventDetected     = "detected"
	EventEvidence     = "evidence-updated"
	EventAbsent       = "not-found-in-check"
	EventPresentAgain = "found-again"
	EventDecided      = "decided"
	EventFixAvailable = "fix-available"
	EventSubmitted    = "submitted"
)

// Assessment is what a person decided about a vulnerability.
type Assessment struct {
	// Exploitable: can the vulnerability be exploited in the product?
	Exploitable model.Tri `yaml:"exploitable_in_product"`
	// Exploited: is there reliable evidence it has been exploited in the product?
	Exploited model.Tri  `yaml:"exploited_in_product"`
	DecidedAt *time.Time `yaml:"decided_at,omitempty"`
	DecidedBy string     `yaml:"decided_by,omitempty"`
	Note      string     `yaml:"note,omitempty"`
}

// Event is one entry in a case's history. Entries are only ever appended.
type Event struct {
	At     time.Time `yaml:"at"`
	Type   string    `yaml:"type"`
	Detail string    `yaml:"detail,omitempty"`
}

// Case is the record for one vulnerability.
type Case struct {
	ID          string            `yaml:"id"`
	Aliases     []string          `yaml:"aliases,omitempty"`
	Advisories  []string          `yaml:"advisories,omitempty"`
	Title       string            `yaml:"title,omitempty"`
	Description string            `yaml:"description,omitempty"`
	Severity    string            `yaml:"severity,omitempty"`
	Origin      string            `yaml:"origin"`
	Components  []model.Component `yaml:"components,omitempty"`
	// Evidence is what public sources say about exploitation in the wild.
	Evidence []feeds.Evidence `yaml:"public_exploitation,omitempty"`

	FirstDetected time.Time `yaml:"first_detected"`
	LastSeen      time.Time `yaml:"last_seen"`
	// Present says whether the latest check still found the vulnerability.
	Present         bool     `yaml:"present_in_latest_check"`
	ProductVersions []string `yaml:"product_versions,omitempty"`

	Assessment Assessment `yaml:"assessment"`
	// AwareAt is when the manufacturer became aware of exploitation in its
	// product. The 24-hour and 72-hour deadlines are counted from it.
	AwareAt *time.Time `yaml:"aware_at,omitempty"`
	// FixAvailableAt is when a corrective or mitigating measure became
	// available. The final report's 14 days are counted from it.
	FixAvailableAt *time.Time `yaml:"fix_available_at,omitempty"`
	// Submitted maps a stage ID to when that notification was sent.
	Submitted map[string]time.Time `yaml:"submitted,omitempty"`

	History []Event `yaml:"history"`
}

// File is the content of the case file.
type File struct {
	Schema int `yaml:"schema"`
	// Product is the name of the product the cases belong to, as last seen
	// by a check. It pre-fills the notification drafts.
	Product string  `yaml:"product,omitempty"`
	Cases   []*Case `yaml:"cases"`
}

const schemaVersion = 1

const fileHeader = `# Reportable case file.
#
# One entry per exploited vulnerability flagged for this product. It records
# when each was first detected, what was decided about it and when, and which
# notifications were submitted.
#
# Commit this file. Change it with the "reportable decide" and "reportable
# mark" commands, which also keep the history at the end of each entry.
`

// Load reads the case file. A missing file is an empty record, not an error.
func Load(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &File{Schema: schemaVersion}, nil
	}
	if err != nil {
		return nil, err
	}
	var f File
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if f.Schema > schemaVersion {
		return nil, fmt.Errorf("%s was written by a newer version of this tool (schema %d); please upgrade", path, f.Schema)
	}
	f.Schema = schemaVersion

	seen := map[string]struct{}{}
	for i, c := range f.Cases {
		if c == nil || strings.TrimSpace(c.ID) == "" {
			return nil, fmt.Errorf("%s: case number %d has no id", path, i+1)
		}
		c.ID = model.NormaliseID(c.ID)
		if _, dup := seen[c.ID]; dup {
			return nil, fmt.Errorf("%s: case %s appears twice", path, c.ID)
		}
		seen[c.ID] = struct{}{}

		// The file can be edited by hand. An answer that is not yes, no or
		// unknown is a mistake to point out, not something to guess at.
		var ok bool
		if c.Assessment.Exploitable, ok = model.ParseTri(string(c.Assessment.Exploitable)); !ok {
			return nil, fmt.Errorf("%s: case %s: exploitable_in_product must be yes, no or unknown", path, c.ID)
		}
		if c.Assessment.Exploited, ok = model.ParseTri(string(c.Assessment.Exploited)); !ok {
			return nil, fmt.Errorf("%s: case %s: exploited_in_product must be yes, no or unknown", path, c.ID)
		}
		if c.Origin != OriginManual {
			c.Origin = OriginScan
		}
	}
	return &f, nil
}

// Save writes the case file, replacing it in one step so that a crash cannot
// leave a half-written record.
func (f *File) Save(path string) error {
	f.Schema = schemaVersion
	sort.SliceStable(f.Cases, func(i, j int) bool { return f.Cases[i].ID < f.Cases[j].ID })

	var b strings.Builder
	b.WriteString(fileHeader)
	b.WriteString("\n")
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(f); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, werr := tmp.WriteString(b.String())
	cerr := tmp.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmpName)
		return errors.Join(werr, cerr)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// Find returns the case with the given identifier or alias, or nil.
func (f *File) Find(id string) *Case {
	id = model.NormaliseID(id)
	for _, c := range f.Cases {
		if c.ID == id {
			return c
		}
	}
	for _, c := range f.Cases {
		for _, a := range c.Aliases {
			if model.NormaliseID(a) == id {
				return c
			}
		}
	}
	return nil
}

// stamp normalises a time for storage: UTC, whole seconds.
func stamp(t time.Time) time.Time {
	return t.UTC().Truncate(time.Second)
}

func (c *Case) log(at time.Time, typ, detail string) {
	c.History = append(c.History, Event{At: stamp(at), Type: typ, Detail: detail})
}

// Apply merges the findings of a check into the record and returns the cases
// that are new. Cases that came from an earlier check and are no longer found
// are kept, and marked as absent: a version already shipped to customers may
// still contain the vulnerability.
func (f *File) Apply(found []findings.Finding, productVersion string, now time.Time) (added []*Case) {
	now = stamp(now)
	present := map[string]struct{}{}

	for _, fd := range found {
		c := f.Find(fd.ID)
		if c == nil {
			c = &Case{
				ID:            model.NormaliseID(fd.ID),
				Origin:        OriginScan,
				FirstDetected: now,
				Assessment:    Assessment{Exploitable: model.Unknown, Exploited: model.Unknown},
			}
			c.log(now, EventDetected, "in "+componentList(fd.Components)+"; listed as exploited by "+sourceList(fd.Evidence))
			f.Cases = append(f.Cases, c)
			added = append(added, c)
		} else {
			switch {
			case c.Present:
			case c.Origin == OriginManual && len(c.Components) == 0:
				// A case opened by hand that a check now finds for the first time.
				c.log(now, EventDetected, "by a check, in "+componentList(fd.Components)+"; listed as exploited by "+sourceList(fd.Evidence))
			default:
				c.log(now, EventPresentAgain, "in "+componentList(fd.Components))
			}
			if newSources := addedSources(c.Evidence, fd.Evidence); len(newSources) > 0 {
				c.log(now, EventEvidence, "now also listed as exploited by "+strings.Join(newSources, ", "))
			}
		}
		present[c.ID] = struct{}{}

		c.Aliases = model.SortedUnique(append(c.Aliases, fd.Aliases...))
		c.Advisories = model.SortedUnique(append(c.Advisories, fd.Advisories...))
		if fd.Title != "" {
			c.Title = fd.Title
		}
		if fd.Description != "" {
			c.Description = fd.Description
		}
		if fd.Severity != "" {
			c.Severity = fd.Severity
		}
		c.Components = fd.Components
		if len(fd.Evidence) > 0 {
			c.Evidence = feeds.DedupeEvidence(append(append([]feeds.Evidence(nil), c.Evidence...), fd.Evidence...))
		}
		c.LastSeen = now
		c.Present = true
		if productVersion != "" {
			c.ProductVersions = model.SortedUnique(append(c.ProductVersions, productVersion))
		}
	}

	for _, c := range f.Cases {
		if _, ok := present[c.ID]; ok || c.Origin != OriginScan {
			continue
		}
		if c.Present {
			c.Present = false
			c.log(now, EventAbsent, "the latest check did not find this vulnerability; versions already shipped may still contain it")
		}
	}
	return added
}

func componentList(cs []model.Component) string {
	if len(cs) == 0 {
		return "an unknown component"
	}
	return strings.Join(model.Labels(cs), ", ")
}

func sourceList(ev []feeds.Evidence) string {
	names := []string{}
	for _, e := range ev {
		names = append(names, e.Source)
	}
	names = model.SortedUnique(names)
	if len(names) == 0 {
		return "no public source"
	}
	return strings.Join(names, " and ")
}

func addedSources(old, new []feeds.Evidence) []string {
	had := map[string]struct{}{}
	for _, e := range old {
		had[e.Source] = struct{}{}
	}
	var out []string
	for _, e := range new {
		if _, ok := had[e.Source]; !ok {
			out = append(out, e.Source)
		}
	}
	return model.SortedUnique(out)
}

// NewManual creates a case for a vulnerability the tool did not detect
// itself, for example one in the manufacturer's own code.
func (f *File) NewManual(id, title string, now time.Time) *Case {
	c := &Case{
		ID:            model.NormaliseID(id),
		Title:         title,
		Origin:        OriginManual,
		FirstDetected: stamp(now),
		LastSeen:      stamp(now),
		Assessment:    Assessment{Exploitable: model.Unknown, Exploited: model.Unknown},
	}
	c.log(now, EventDetected, "case opened by hand")
	f.Cases = append(f.Cases, c)
	return c
}

// Decision is a person's assessment, as given on the command line. A nil
// field leaves the stored value unchanged.
type Decision struct {
	Exploitable *model.Tri
	Exploited   *model.Tri
	AwareAt     *time.Time
	By          string
	Note        string
}

// clockSkew is how far in the future a recorded time may lie before it is
// rejected as a mistake.
const clockSkew = 5 * time.Minute

// Decide records an assessment. It refuses combinations that cannot be true
// and a "yes, exploited" without the time of awareness, because the reporting
// deadlines are counted from that time.
func (c *Case) Decide(d Decision, now time.Time) error {
	if d.Exploitable == nil && d.Exploited == nil && d.AwareAt == nil {
		return errors.New("nothing to record: give --exploitable, --exploited or --aware-at")
	}

	exploitable := c.Assessment.Exploitable.Normalised()
	exploited := c.Assessment.Exploited.Normalised()
	if d.Exploitable != nil {
		exploitable = d.Exploitable.Normalised()
	}
	if d.Exploited != nil {
		exploited = d.Exploited.Normalised()
	}

	if exploitable == model.No && exploited == model.Yes {
		return errors.New("a vulnerability cannot be both not exploitable in the product and exploited in the product")
	}
	// Exploited in the product implies exploitable in the product.
	if exploited == model.Yes {
		exploitable = model.Yes
	}

	awareAt := c.AwareAt
	if d.AwareAt != nil {
		t := stamp(*d.AwareAt)
		if t.After(now.Add(clockSkew)) {
			return fmt.Errorf("the time of awareness (%s) is in the future", t.Format(time.RFC3339))
		}
		awareAt = &t
	}
	if exploited == model.Yes && awareAt == nil {
		return errors.New("say when you became aware of the exploitation with --aware-at (a time such as 2026-12-09T14:30:00Z, or \"now\"); the 24-hour and 72-hour deadlines are counted from it")
	}
	if exploited != model.Yes {
		if d.AwareAt != nil {
			return errors.New("--aware-at only applies together with --exploited yes")
		}
		// No exploitation in the product, so no awareness of it either.
		awareAt = nil
	}

	c.Assessment.Exploitable = exploitable
	c.Assessment.Exploited = exploited
	at := stamp(now)
	c.Assessment.DecidedAt = &at
	if d.By != "" {
		c.Assessment.DecidedBy = d.By
	}
	if d.Note != "" {
		c.Assessment.Note = d.Note
	}
	c.AwareAt = awareAt

	detail := fmt.Sprintf("exploitable in product: %s; exploited in product: %s", exploitable, exploited)
	if awareAt != nil {
		detail += "; aware at " + awareAt.Format(time.RFC3339)
	}
	if d.By != "" {
		detail += "; by " + d.By
	}
	if d.Note != "" {
		detail += "; note: " + d.Note
	}
	c.log(now, EventDecided, detail)
	return nil
}

// SetFixAvailable records when a corrective or mitigating measure became
// available.
func (c *Case) SetFixAvailable(at, now time.Time) error {
	at = stamp(at)
	if at.After(now.Add(clockSkew)) {
		return fmt.Errorf("the time the fix became available (%s) is in the future; record it once the fix is available", at.Format(time.RFC3339))
	}
	c.FixAvailableAt = &at
	c.log(now, EventFixAvailable, "corrective or mitigating measure available since "+at.Format(time.RFC3339))
	return nil
}

// MarkSubmitted records that a notification was sent. The reporting platform
// takes the three notifications in order, so this does too.
func (c *Case) MarkSubmitted(stageID string, at, now time.Time, rules *deadlines.Rules) error {
	stage, ok := rules.Stage(stageID)
	if !ok {
		return fmt.Errorf("unknown stage %q", stageID)
	}
	if c.Assessment.Exploited.Normalised() != model.Yes || c.AwareAt == nil {
		return fmt.Errorf("%s is not recorded as exploited in your product, so no notification is due; record that first with \"reportable decide\"", c.ID)
	}
	at = stamp(at)
	if at.After(now.Add(clockSkew)) {
		return fmt.Errorf("the submission time (%s) is in the future", at.Format(time.RFC3339))
	}
	if at.Before(*c.AwareAt) {
		return fmt.Errorf("the submission time (%s) is before the time of awareness (%s)", at.Format(time.RFC3339), c.AwareAt.Format(time.RFC3339))
	}
	for _, earlier := range rules.Stages {
		if earlier.ID == stageID {
			break
		}
		if _, done := c.Submitted[earlier.ID]; !done {
			return fmt.Errorf("the %s has not been marked as submitted yet; the reporting platform takes the notifications in order", strings.ToLower(earlier.Name))
		}
	}
	if c.Submitted == nil {
		c.Submitted = map[string]time.Time{}
	}
	c.Submitted[stageID] = at
	c.log(now, EventSubmitted, strings.ToLower(stage.Name)+" submitted at "+at.Format(time.RFC3339))
	return nil
}

// Evaluation is a case together with its answer and its deadlines.
type Evaluation struct {
	Case    *Case
	Verdict verdict.Result
	// Deadlines is only set when the verdict is "reportable".
	Deadlines []deadlines.Deadline
}

// Open reports whether the case still needs action: a decision, or a
// notification that has not been submitted.
func (e Evaluation) Open() bool {
	switch e.Verdict.Answer {
	case verdict.NeedsDecision:
		return true
	case verdict.Reportable:
		// A reportable case whose deadlines could not be worked out is
		// never treated as finished.
		return len(e.Deadlines) == 0 || deadlines.Open(e.Deadlines)
	}
	return false
}

// Evaluate works out the answer and the deadlines for a case.
func Evaluate(c *Case, rules *deadlines.Rules, now time.Time) Evaluation {
	in := verdict.Input{
		PubliclyExploited: len(c.Evidence) > 0,
		Exploitable:       c.Assessment.Exploitable,
		Exploited:         c.Assessment.Exploited,
		FirstDetected:     c.FirstDetected,
		AppliesFrom:       rules.AppliesFrom,
	}
	if c.AwareAt != nil {
		in.AwareAt = *c.AwareAt
	}
	ev := Evaluation{Case: c, Verdict: verdict.Decide(in)}

	if ev.Verdict.Answer == verdict.Reportable {
		di := deadlines.Inputs{AwareAt: ev.Verdict.AwareAt, Submitted: c.Submitted}
		if c.FixAvailableAt != nil {
			di.FixAvailableAt = *c.FixAvailableAt
		}
		// The error is only possible without an awareness time, and a
		// reportable verdict always carries one.
		ev.Deadlines, _ = rules.Compute(di, now)
	}
	return ev
}

// EvaluateAll evaluates every case, ordered by ID.
func (f *File) EvaluateAll(rules *deadlines.Rules, now time.Time) []Evaluation {
	out := make([]Evaluation, 0, len(f.Cases))
	for _, c := range f.Cases {
		out = append(out, Evaluate(c, rules, now))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Case.ID < out[j].Case.ID })
	return out
}
