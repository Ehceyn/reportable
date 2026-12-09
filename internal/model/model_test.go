package model

import (
	"strings"
	"testing"
)

func TestIsCVE(t *testing.T) {
	for _, id := range []string{"CVE-2021-44228", "cve-2021-3156", "CVE-2024-123456"} {
		if !IsCVE(id) {
			t.Errorf("IsCVE(%q) = false", id)
		}
	}
	for _, id := range []string{"", "CVE-2021-123", "CVE-21-44228", "GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228 and more", " CVE-2021-44228", "DSA-4839-1", "EUVD-2021-34768", "XCVE-2021-44228"} {
		if IsCVE(id) {
			t.Errorf("IsCVE(%q) = true", id)
		}
	}
}

func TestNormaliseID(t *testing.T) {
	for in, want := range map[string]string{
		"cve-2021-44228":          "CVE-2021-44228",
		"  CVE-2021-44228\n":      "CVE-2021-44228",
		"ghsa-JFH8-C2JP-5V3Q":     "GHSA-jfh8-c2jp-5v3q",
		"GHSA-jfh8-c2jp-5v3q":     "GHSA-jfh8-c2jp-5v3q",
		"euvd-2021-34768":         "EUVD-2021-34768",
		"dsa-4839-1":              "DSA-4839-1",
		"openSUSE-SU-2021:0170-1": "OPENSUSE-SU-2021:0170-1",
		"acme-2026-001":           "ACME-2026-001",
		"":                        "",
	} {
		if got := NormaliseID(in); got != want {
			t.Errorf("NormaliseID(%q) = %q, want %q", in, got, want)
		}
	}
}

// Identifiers that are shown or stored keep the spelling they are published
// under; only the families that are case-insensitive get their usual form.
func TestCanonicalID(t *testing.T) {
	for in, want := range map[string]string{
		"cve-2021-44228":          "CVE-2021-44228",
		"ghsa-JFH8-C2JP-5V3Q":     "GHSA-jfh8-c2jp-5v3q",
		"euvd-2021-34768":         "EUVD-2021-34768",
		"openSUSE-SU-2021:0170-1": "openSUSE-SU-2021:0170-1",
		" DSA-4839-1 ":            "DSA-4839-1",
		"GO-2021-0113":            "GO-2021-0113",
	} {
		if got := CanonicalID(in); got != want {
			t.Errorf("CanonicalID(%q) = %q, want %q", in, got, want)
		}
		// Both forms must lead to the same lookup key.
		if NormaliseID(CanonicalID(in)) != NormaliseID(in) {
			t.Errorf("CanonicalID(%q) changes the lookup key", in)
		}
	}
}

func TestParseTri(t *testing.T) {
	for in, want := range map[string]Tri{
		"yes": Yes, "YES": Yes, " y ": Yes, "true": Yes,
		"no": No, "No": No, "n": No, "false": No,
		"": Unknown, "unknown": Unknown, "Unknown": Unknown,
	} {
		if got, ok := ParseTri(in); !ok || got != want {
			t.Errorf("ParseTri(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"maybe", "yes and no", "1", "ja"} {
		if got, ok := ParseTri(in); ok {
			t.Errorf("ParseTri(%q) = %q, accepted", in, got)
		}
	}
	// A value that is neither yes nor no never counts as an answer.
	for _, v := range []Tri{"", "maybe", "YES", Unknown} {
		if v.Normalised() != Unknown {
			t.Errorf("Tri(%q).Normalised() = %q", v, v.Normalised())
		}
	}
}

func TestSortedUnique(t *testing.T) {
	got := SortedUnique([]string{"b", "", "a", "b", "c", "a"})
	if strings.Join(got, ",") != "a,b,c" {
		t.Errorf("SortedUnique = %v", got)
	}
	if got := SortedUnique(nil); got == nil || len(got) != 0 {
		t.Errorf("SortedUnique(nil) = %#v, want an empty list", got)
	}
}

func TestComponent(t *testing.T) {
	c := Component{Name: "log4j-core", Version: "2.14.1", Ecosystem: "Maven", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
	if c.Label() != "log4j-core 2.14.1" {
		t.Errorf("label = %q", c.Label())
	}
	if (Component{Name: "blob"}).Label() != "blob" {
		t.Error("a component without a version is labelled with a trailing space")
	}
	// The same package under two versions is two components; a component
	// without a package URL is told apart by ecosystem, name and version.
	other := c
	other.Version, other.PURL = "2.17.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"
	if c.Key() == other.Key() {
		t.Error("two versions share a key")
	}
	a, b := Component{Name: "x", Version: "1", Ecosystem: "npm"}, Component{Name: "x", Version: "1", Ecosystem: "PyPI"}
	if a.Key() == b.Key() {
		t.Error("the same name in two ecosystems shares a key")
	}
}

func TestLabels(t *testing.T) {
	cs := []Component{
		{Name: "libc6", Version: "2.36", PURL: "pkg:deb/debian/libc6@2.36"},
		{Name: "libc-bin", Version: "2.36", PURL: "pkg:deb/debian/libc-bin@2.36"},
		// The same package found in a second place reads the same.
		{Name: "libc6", Version: "2.36", PURL: "pkg:deb/debian/libc6@2.36?arch=arm64"},
	}
	if got := strings.Join(Labels(cs), ", "); got != "libc6 2.36, libc-bin 2.36" {
		t.Errorf("labels = %q", got)
	}
	if got := Labels(nil); got == nil || len(got) != 0 {
		t.Errorf("Labels(nil) = %#v, want an empty list", got)
	}
}
