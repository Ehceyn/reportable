// Package deadlines turns the legal reporting deadlines, kept in
// data/deadlines.yaml, into concrete due times for a case.
package deadlines

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Ehceyn/reportable/data"
)

// Stage identifiers. They match the "id" values in data/deadlines.yaml.
const (
	EarlyWarning = "early-warning"
	Notification = "notification"
	FinalReport  = "final-report"
)

// What a stage's period is counted from.
const (
	FromAware        = "aware"
	FromFixAvailable = "fix-available"
)

// Stage is one of the notifications a manufacturer must submit.
type Stage struct {
	ID          string `yaml:"id"`
	Name        string `yaml:"name"`
	Within      string `yaml:"within"`
	CountedFrom string `yaml:"counted_from"`
	LegalBasis  string `yaml:"legal_basis"`

	hours int // set when Within is given in hours
	days  int // set when Within is given in days
}

// Rules is the parsed content of data/deadlines.yaml.
type Rules struct {
	AppliesFrom time.Time
	Stages      []Stage
}

type rulesFile struct {
	AppliesFrom string  `yaml:"applies_from"`
	Stages      []Stage `yaml:"stages"`
}

// Load parses the deadlines built into the program.
func Load() (*Rules, error) {
	return Parse(data.Deadlines)
}

// Parse reads a deadlines file and checks that it is complete and consistent.
func Parse(raw []byte) (*Rules, error) {
	var f rulesFile
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("deadlines: %w", err)
	}

	from, err := time.Parse(time.RFC3339, f.AppliesFrom)
	if err != nil {
		return nil, fmt.Errorf("deadlines: applies_from %q is not a valid date-time: %w", f.AppliesFrom, err)
	}
	rules := &Rules{AppliesFrom: from}

	seen := map[string]struct{}{}
	for _, s := range f.Stages {
		if s.ID == "" || s.Name == "" || s.LegalBasis == "" {
			return nil, fmt.Errorf("deadlines: stage %q needs an id, a name and a legal_basis", s.ID)
		}
		if _, dup := seen[s.ID]; dup {
			return nil, fmt.Errorf("deadlines: stage %q is defined twice", s.ID)
		}
		seen[s.ID] = struct{}{}
		if s.CountedFrom != FromAware && s.CountedFrom != FromFixAvailable {
			return nil, fmt.Errorf("deadlines: stage %q: counted_from must be %q or %q", s.ID, FromAware, FromFixAvailable)
		}
		if err := s.parseWithin(); err != nil {
			return nil, fmt.Errorf("deadlines: stage %q: %w", s.ID, err)
		}
		rules.Stages = append(rules.Stages, s)
	}
	for _, id := range []string{EarlyWarning, Notification, FinalReport} {
		if _, ok := seen[id]; !ok {
			return nil, fmt.Errorf("deadlines: stage %q is missing", id)
		}
	}
	return rules, nil
}

func (s *Stage) parseWithin() error {
	w := strings.TrimSpace(s.Within)
	if len(w) < 2 {
		return fmt.Errorf("within %q must look like 24h or 14d", s.Within)
	}
	n, err := strconv.Atoi(w[:len(w)-1])
	if err != nil || n <= 0 {
		return fmt.Errorf("within %q must look like 24h or 14d", s.Within)
	}
	switch w[len(w)-1] {
	case 'h':
		s.hours = n
	case 'd':
		s.days = n
	default:
		return fmt.Errorf("within %q must end in h (hours) or d (days)", s.Within)
	}
	return nil
}

// Due returns when the stage is due, given the moment its period starts.
func (s Stage) Due(start time.Time) time.Time {
	if s.days > 0 {
		return start.AddDate(0, 0, s.days)
	}
	return start.Add(time.Duration(s.hours) * time.Hour)
}

// Stage returns the stage with the given ID.
func (r *Rules) Stage(id string) (Stage, bool) {
	for _, s := range r.Stages {
		if s.ID == id {
			return s, true
		}
	}
	return Stage{}, false
}

// State is where a stage stands for one case.
type State string

const (
	// Submitted: the notification has been sent.
	Submitted State = "submitted"
	// Pending: the deadline is running and has not passed.
	Pending State = "pending"
	// Overdue: the deadline has passed and nothing was submitted.
	Overdue State = "overdue"
	// Waiting: the period has not started, because the event it is counted
	// from (a fix becoming available) has not happened yet.
	Waiting State = "waiting"
)

// Deadline is a stage worked out for one case.
type Deadline struct {
	Stage Stage
	State State
	// Due is zero while the stage is Waiting.
	Due time.Time
	// SubmittedAt is set when State is Submitted.
	SubmittedAt time.Time
	// Late is set for a Submitted stage that was sent after it was due.
	Late bool
}

// Remaining is the time left until Due, negative when overdue. It is only
// meaningful for Pending and Overdue deadlines.
func (d Deadline) Remaining(now time.Time) time.Duration {
	return d.Due.Sub(now)
}

// Inputs are the facts about a case that the deadlines depend on.
type Inputs struct {
	// AwareAt is when the manufacturer became aware of active exploitation.
	AwareAt time.Time
	// FixAvailableAt is when a corrective or mitigating measure became
	// available. Zero means not yet.
	FixAvailableAt time.Time
	// Submitted maps a stage ID to when that notification was sent.
	Submitted map[string]time.Time
}

// ErrNotAware is returned when deadlines are requested without an awareness time.
var ErrNotAware = errors.New("deadlines cannot be computed before the time of awareness is known")

// Compute works out every stage for a case, in order.
func (r *Rules) Compute(in Inputs, now time.Time) ([]Deadline, error) {
	if in.AwareAt.IsZero() {
		return nil, ErrNotAware
	}
	out := make([]Deadline, 0, len(r.Stages))
	for _, s := range r.Stages {
		d := Deadline{Stage: s}

		var start time.Time
		switch s.CountedFrom {
		case FromAware:
			start = in.AwareAt
		case FromFixAvailable:
			start = in.FixAvailableAt
		}
		if !start.IsZero() {
			d.Due = s.Due(start)
		}

		if at, ok := in.Submitted[s.ID]; ok && !at.IsZero() {
			d.State = Submitted
			d.SubmittedAt = at
			d.Late = !d.Due.IsZero() && at.After(d.Due)
		} else if d.Due.IsZero() {
			d.State = Waiting
		} else if now.After(d.Due) {
			d.State = Overdue
		} else {
			d.State = Pending
		}
		out = append(out, d)
	}
	return out, nil
}

// Open reports whether any stage still has to be submitted.
func Open(ds []Deadline) bool {
	for _, d := range ds {
		if d.State != Submitted {
			return true
		}
	}
	return false
}
