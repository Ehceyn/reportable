package version

import (
	"strings"
	"testing"
)

func TestNormalise(t *testing.T) {
	for in, want := range map[string]string{
		// Installed with "go install ...@v0.1.0".
		"v0.1.0":      "0.1.0",
		"v1.2.3-rc.1": "1.2.3-rc.1",
		// Built from a checkout: at a release, with changes, and between
		// releases.
		"v0.1.0+dirty":                             "0.1.0+dirty",
		"v0.1.1-0.20261211153000-1e17365abcde":     "0.1.1-0.20261211153000-1e17365abcde",
		"v0.0.0-20261211153000-1e17365abcde+dirty": "0.0.0-20261211153000-1e17365abcde+dirty",
		// Nothing recorded.
		"":        Unknown,
		"(devel)": Unknown,
		"  ":      Unknown,
	} {
		if got := normalise(in); got != want {
			t.Errorf("normalise(%q) = %q, want %q", in, got, want)
		}
	}
}

// A report or a draft never names an empty version.
func TestVersionIsNeverEmpty(t *testing.T) {
	if Version == "" {
		t.Fatal("Version is empty after the program started")
	}
	if strings.HasPrefix(Version, "v") {
		t.Errorf("Version = %q, want it without a leading v, as in releases", Version)
	}
	if got, want := UserAgent(), "reportable/"+Version; got != want {
		t.Errorf("UserAgent() = %q, want %q", got, want)
	}
}
