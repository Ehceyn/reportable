// Package model holds the small set of types shared by every other package.
package model

import (
	"regexp"
	"sort"
	"strings"
)

// Component is one piece of software found inside the product.
type Component struct {
	Name      string `json:"name" yaml:"name"`
	Version   string `json:"version,omitempty" yaml:"version,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty" yaml:"ecosystem,omitempty"`
	PURL      string `json:"purl,omitempty" yaml:"purl,omitempty"`
	// Source is the file the component was read from (an SBOM, a lockfile,
	// or a path inside a container image).
	Source string `json:"source,omitempty" yaml:"source,omitempty"`
}

// Label is the short human-readable form: "name version".
func (c Component) Label() string {
	if c.Version == "" {
		return c.Name
	}
	return c.Name + " " + c.Version
}

// Labels returns the distinct labels of the components, in their order.
func Labels(cs []Component) []string {
	seen := make(map[string]struct{}, len(cs))
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		label := c.Label()
		if _, dup := seen[label]; dup {
			continue
		}
		seen[label] = struct{}{}
		out = append(out, label)
	}
	return out
}

// Key identifies a component for de-duplication.
func (c Component) Key() string {
	if c.PURL != "" {
		return c.PURL
	}
	return c.Ecosystem + "|" + c.Name + "|" + c.Version
}

// Tri is a yes / no / unknown answer recorded by a person.
type Tri string

const (
	Unknown Tri = "unknown"
	Yes     Tri = "yes"
	No      Tri = "no"
)

// ParseTri reads a yes/no/unknown answer. The empty string means unknown.
func ParseTri(s string) (Tri, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "yes", "y", "true":
		return Yes, true
	case "no", "n", "false":
		return No, true
	case "", "unknown":
		return Unknown, true
	}
	return Unknown, false
}

// Normalised returns Unknown for the zero value, so that a hand-edited file
// with a missing field behaves the same as an explicit "unknown".
func (t Tri) Normalised() Tri {
	if t == Yes || t == No {
		return t
	}
	return Unknown
}

var cveRE = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)

// IsCVE reports whether id is exactly a CVE identifier.
func IsCVE(id string) bool {
	return cveRE.FindString(id) == id && id != ""
}

// NormaliseID returns the form of an identifier used to compare and look up
// identifiers without regard to case, so that "cve-2021-44228" finds
// "CVE-2021-44228". Everything is upper-cased, except the body of a GHSA
// identifier, which is conventionally written in lower case.
//
// Use CanonicalID for an identifier that will be shown or stored.
func NormaliseID(id string) string {
	id = strings.TrimSpace(id)
	up := strings.ToUpper(id)
	switch {
	case strings.HasPrefix(up, "GHSA-"):
		return "GHSA-" + strings.ToLower(id[5:])
	default:
		return up
	}
}

// CanonicalID returns an identifier in the spelling it is published under.
// CVE, GHSA and EUVD identifiers are case-insensitive and get their usual
// form; any other identifier (for example "openSUSE-SU-2021:0170-1") is kept
// as written, because its database treats case as significant.
func CanonicalID(id string) string {
	id = strings.TrimSpace(id)
	up := strings.ToUpper(id)
	for _, prefix := range []string{"CVE-", "GHSA-", "EUVD-"} {
		if strings.HasPrefix(up, prefix) {
			return NormaliseID(id)
		}
	}
	return id
}

// SortedUnique returns the distinct non-empty strings of in, sorted.
func SortedUnique(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
