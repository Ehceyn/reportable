// Package findings joins the two halves of the check: the vulnerabilities
// that affect the product's components, and the vulnerabilities that are
// known to be exploited. The overlap is what needs attention.
package findings

import (
	"sort"
	"strconv"

	"github.com/Ehceyn/reportable/internal/feeds"
	"github.com/Ehceyn/reportable/internal/model"
	"github.com/Ehceyn/reportable/internal/scan"
)

// Finding is an exploited vulnerability that affects at least one component.
type Finding struct {
	// ID is the canonical identifier, a CVE where one exists.
	ID string
	// Aliases are other identifiers of the same vulnerability.
	Aliases []string
	// Advisories are the vulnerability-database records that matched. One
	// advisory can cover several vulnerabilities, so these are not aliases.
	Advisories  []string
	Title       string
	Description string
	// Severity is the highest published CVSS base score among the matching
	// records, as text, or empty when none is published.
	Severity   string
	Components []model.Component
	Evidence   []feeds.Evidence
}

// Correlate returns one Finding per exploited vulnerability, ordered by ID.
func Correlate(matches []scan.Match, ix *feeds.Index) []Finding {
	byID := map[string]*Finding{}
	components := map[string]map[string]struct{}{}

	for _, m := range matches {
		// A single advisory can name several CVEs. Each one that is
		// exploited is a finding in its own right.
		hit := map[string]*feeds.Exploited{}
		cves := 0
		for _, id := range m.IDs {
			if model.IsCVE(id) {
				cves++
			}
			if e := ix.Lookup(id); e != nil {
				hit[e.ID] = e
			}
		}

		for id, e := range hit {
			f := byID[id]
			if f == nil {
				f = &Finding{
					ID:          id,
					Aliases:     append([]string(nil), e.Aliases...),
					Title:       e.Title,
					Description: e.Description,
					Evidence:    feeds.DedupeEvidence(e.Evidence),
				}
				byID[id] = f
				components[id] = map[string]struct{}{}
			}
			// The advisory's summary describes this vulnerability only when
			// the advisory covers nothing else.
			if f.Title == "" && cves <= 1 {
				f.Title = m.Summary
			}
			if cves <= 1 && higher(m.Severity, f.Severity) {
				f.Severity = m.Severity
			}
			for _, mid := range m.IDs {
				key := model.NormaliseID(mid)
				if key != id && !model.IsCVE(key) && !contains(f.Aliases, key) {
					f.Advisories = append(f.Advisories, mid)
				}
			}
			if _, dup := components[id][m.Component.Key()]; !dup {
				components[id][m.Component.Key()] = struct{}{}
				f.Components = append(f.Components, m.Component)
			}
		}
	}

	out := make([]Finding, 0, len(byID))
	for _, f := range byID {
		f.Advisories = model.SortedUnique(f.Advisories)
		sort.SliceStable(f.Components, func(i, j int) bool {
			return f.Components[i].Label() < f.Components[j].Label()
		})
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// higher reports whether score a is a valid number greater than score b.
func higher(a, b string) bool {
	fa, err := strconv.ParseFloat(a, 64)
	if err != nil {
		return false
	}
	fb, err := strconv.ParseFloat(b, 64)
	if err != nil {
		return true
	}
	return fa > fb
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
